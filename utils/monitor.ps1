param(
    [ValidateRange(2, 60)][int]$IntervalSeconds = 5,
    [ValidateRange(1, 48)][int]$Hours = 12,
    [string]$RunDirectory,
    [string]$ConfigPath = (Join-Path $PSScriptRoot 'monitor-config.json')
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$logRoot = Join-Path $PSScriptRoot 'monitor'
$config = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json
$serviceNames = @($config.services | ForEach-Object { $_.name })
if (@($serviceNames | Sort-Object -Unique).Count -ne $serviceNames.Count -or @($serviceNames | Where-Object { -not $_ }).Count) { throw 'Service names must be unique and non-empty.' }
$run = if ($RunDirectory) { $RunDirectory } else { Join-Path $logRoot (Get-Date -Format 'yyyyMMdd-HHmmss-fff') }
New-Item -ItemType Directory -Path $run -Force | Out-Null
$samples = Join-Path $run 'samples.jsonl'
$events = Join-Path $run 'events.jsonl'
$textEvents = Join-Path $run 'service-events.jsonl'
$status = Join-Path $logRoot 'current.json'
$deadline = (Get-Date).AddHours($Hours)
$utf8 = New-Object System.Text.UTF8Encoding($false)

function Write-JsonLine($Path, $Record) {
    [IO.File]::AppendAllText($Path, ($Record | ConvertTo-Json -Compress -Depth 8) + [Environment]::NewLine, $utf8)
}

function Write-Event($Type, $Detail) {
    Write-JsonLine $events @{ time = (Get-Date).ToString('o'); type = $Type; detail = $Detail }
}

function Initialize-LogReaders {
    foreach ($source in $config.text_logs) {
        $path = [Environment]::ExpandEnvironmentVariables($source.path)
        $item = Get-Item -LiteralPath $path -ErrorAction SilentlyContinue
        $rules = @(foreach ($rule in $source.patterns) {
            @{ event = $rule.event; regex = [regex]::new($rule.pattern); fields = @($rule.fields | Where-Object { $_ }); alert = [bool]$rule.alert }
        })
        @{ name = $source.name; path = $path; offset = if ($item) { [long]$item.Length } else { 0L }; creation = if ($item) { $item.CreationTimeUtc.Ticks } else { 0L }; rules = $rules; timestamp = if ($source.timestamp_pattern) { [regex]::new($source.timestamp_pattern) } else { $null } }
    }
}

function Read-LogEvents($readers) {
    foreach ($reader in $readers) {
        $stream = $null
        try {
            $item = Get-Item -LiteralPath $reader.path -ErrorAction SilentlyContinue
            if (-not $item) { continue }
            if ($item.CreationTimeUtc.Ticks -ne $reader.creation -or $item.Length -lt $reader.offset) {
                $reader.offset = 0L
                $reader.creation = $item.CreationTimeUtc.Ticks
            }
            if ($item.Length -le $reader.offset) { continue }
            $stream = [IO.File]::Open($reader.path, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
            [void]$stream.Seek($reader.offset, [IO.SeekOrigin]::Begin)
            $buffer = New-Object byte[] ([int][Math]::Min(1048576L, [Math]::Max(0L, $stream.Length - $reader.offset)))
            $count = $stream.Read($buffer, 0, $buffer.Length)
            $lastNewline = $count - 1
            while ($lastNewline -ge 0 -and $buffer[$lastNewline] -ne 10) { $lastNewline-- }
            if ($lastNewline -lt 0) {
                # A very long incomplete line must not stall future reads forever.
                if ($count -eq 1048576) { $reader.offset += $count }
                continue
            }
            $reader.offset += $lastNewline + 1
            $text = [Text.Encoding]::UTF8.GetString($buffer, 0, $lastNewline + 1)
            foreach ($line in ($text -split '\r?\n')) {
                foreach ($rule in $reader.rules) {
                    $match = $rule.regex.Match($line)
                    if (-not $match.Success) { continue }
                    $fields = @{}
                    foreach ($field in $rule.fields) { if ($match.Groups[$field].Success) { $fields[$field] = $match.Groups[$field].Value } }
                    $eventTime = if ($reader.timestamp) { $reader.timestamp.Match($line).Groups['time'].Value } else { $null }
                    Write-JsonLine $textEvents @{ time = (Get-Date).ToString('o'); source = $reader.name; event = $rule.event; logTime = $eventTime; data = $fields; alert = $rule.alert }
                }
            }
        } catch { Write-Event 'text_log_error' @{ source = $reader.name; error = $_.Exception.Message } }
        finally { if ($stream) { $stream.Dispose() } }
    }
}

function Get-Probes {
    $targets = @($config.probe_targets | Where-Object { $_ })
    $probes = @(
        foreach ($target in $targets) {
            $ping = New-Object Net.NetworkInformation.Ping
            @{ target = $target; ping = $ping; task = $ping.SendPingAsync($target, 1200) }
        }
    )
    foreach ($probe in $probes) {
        try {
            $reply = $probe.task.GetAwaiter().GetResult()
            @{ target = $probe.target; status = $reply.Status.ToString(); ms = if ($reply.Status -eq 'Success') { $reply.RoundtripTime } else { $null } }
        } catch {
            @{ target = $probe.target; status = 'Error'; error = $_.Exception.Message }
        } finally { $probe.ping.Dispose() }
    }
}

function Get-ProcessSummary($processes) {
    foreach ($process in $processes) {
        @{ name = $process.ProcessName; pid = $process.Id; cpuSeconds = $process.CPU; memoryBytes = $process.WorkingSet64; responding = $process.Responding }
    }
}

function Get-AdaptiveStatus($state, $lastSample, $detail) {
    $record = @{ pid = $PID; run = $run; state = $state; lastSample = $lastSample; detail = $detail; deadline = $deadline.ToString('o') }
    $json = $record | ConvertTo-Json -Depth 5
    for ($attempt = 1; $attempt -le 5; $attempt++) {
        try { [IO.File]::WriteAllText($status, $json, $utf8); break } catch [IO.IOException] {
            if ($attempt -eq 5) { throw }
            Start-Sleep -Milliseconds 100
        }
    }
}

foreach ($name in @($config.strategy_files | Where-Object { $_ })) {
    if ([IO.Path]::GetFileName($name) -ne $name) { throw "Invalid strategy filename: $name" }
    $strategy = Join-Path $root $name
    if (Test-Path -LiteralPath $strategy -PathType Leaf) { Copy-Item -LiteralPath $strategy -Destination $run }
}
foreach ($process in @(Get-Process -Name 'winws','winws2' -ErrorAction SilentlyContinue)) {
    if ($process.MainWindowTitle -match '^zapret: (?<name>[^\\/:]+)$') {
        $activeBat = Join-Path $root ($Matches.name + '.bat')
        if (Test-Path -LiteralPath $activeBat -PathType Leaf) { Copy-Item -LiteralPath $activeBat -Destination $run }
    }
}
$settings = @('lists\ipset-all.txt', 'lists\ipset-exclude.txt', 'lists\ipset-exclude-user.txt', 'utils\game_filter.enabled')
foreach ($name in $settings) {
    $path = Join-Path $root $name
    if (Test-Path -LiteralPath $path -PathType Leaf) { Copy-Item -LiteralPath $path -Destination $run }
}
$binaryPaths = @('bin\apex_stun.bin', 'bin\winws.exe', 'bin\winws2.exe') | ForEach-Object { Join-Path $root $_ } | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf }
$hashes = @(foreach ($path in $binaryPaths) {
    $sha = [Security.Cryptography.SHA256]::Create()
    $stream = [IO.File]::OpenRead($path)
    try { @{ Algorithm = 'SHA256'; Hash = [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', ''); Path = $path } }
    finally { $stream.Dispose(); $sha.Dispose() }
})
$hashes | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $run 'hashes.json') -Encoding UTF8

$previous = $null
$previousRoute = $null
$offlineCount = 0
$unresponsiveCounts = @{}
$nextCounters = Get-Date
$nextEvents = Get-Date
$eventCursor = (Get-Date).AddMinutes(-15)
$logReaders = @(Initialize-LogReaders)
Write-Event 'monitor_started' "Interval $IntervalSeconds seconds"
Get-AdaptiveStatus 'running' $null 'Starting'

try {
    while ((Get-Date) -lt $deadline -and -not (Test-Path -LiteralPath (Join-Path $run 'stop.flag'))) {
        $started = Get-Date
        try {
            $zapret = @(Get-Process -Name 'winws','winws2' -ErrorAction SilentlyContinue)
            $services = [ordered]@{}
            $trackedPids = @(
                foreach ($service in $config.services) {
                    $names = @($service.processes | Where-Object { $_ })
                    $processes = @(if ($names.Count) { Get-Process -Name $names -ErrorAction SilentlyContinue | Sort-Object Id -Unique })
                    $services[$service.name] = @{ processes = @(Get-ProcessSummary $processes); connections = @() }
                    $processes | ForEach-Object Id
                }
            )
            $connections = @(
                if ($trackedPids.Count) {
                    netstat -ano | ForEach-Object {
                        if ($_ -match '^\s*(TCP|UDP)\s+(\S+)\s+(\S+)\s+(?:(\S+)\s+)?(\d+)\s*$' -and [int]$Matches[5] -in $trackedPids) {
                            @{ protocol = $Matches[1]; local = $Matches[2]; remote = $Matches[3]; state = $Matches[4]; pid = [int]$Matches[5] }
                        }
                    }
                }
            )
            $probes = @(Get-Probes)
            foreach ($serviceName in $services.Keys) {
                $servicePids = @($services[$serviceName].processes | ForEach-Object { $_.pid })
                $services[$serviceName].connections = @($connections | Where-Object { $_.pid -in $servicePids })
            }
            $sample = @{ time = $started.ToString('o'); services = $services; zapret = @(Get-ProcessSummary $zapret); probes = $probes }

            if ($started -ge $nextCounters) {
                $nextCounters = $started.AddSeconds(15)
                try {
                    $sample.adapters = @(Get-NetAdapterStatistics | Select-Object Name,ReceivedBytes,SentBytes,ReceivedDiscardedPackets,ReceivedPacketErrors,OutboundDiscardedPackets,OutboundPacketErrors)
                    $sample.routes = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Select-Object InterfaceAlias,NextHop,RouteMetric,InterfaceMetric)
                    $sample.tcp = Get-CimInstance Win32_PerfFormattedData_Tcpip_TCPv4 | Select-Object SegmentsRetransmittedPersec,ConnectionsReset,ConnectionFailures
                    $sample.udp = Get-CimInstance Win32_PerfFormattedData_Tcpip_UDPv4 | Select-Object DatagramsReceivedErrors,DatagramsNoPortPersec,DatagramsReceivedPersec,DatagramsSentPersec
                    $routeSignature = ($sample.routes | Sort-Object InterfaceAlias | ForEach-Object { "$($_.InterfaceAlias):$($_.NextHop):$($_.RouteMetric):$($_.InterfaceMetric)" }) -join ';'
                    if ($null -ne $previousRoute -and $previousRoute -ne $routeSignature) { Write-Event 'default_route_changed' $sample.routes }
                    $previousRoute = $routeSignature
                } catch { Write-Event 'counter_error' $_.Exception.Message }
            }

            $allFailed = $probes.Count -gt 0 -and @($probes | Where-Object { $_.status -eq 'Success' }).Count -eq 0
            if ($allFailed) { $offlineCount++ } else {
                if ($offlineCount -ge 3) { Write-Event 'internet_probe_recovered' $probes }
                $offlineCount = 0
            }
            if ($offlineCount -eq 3) { Write-Event 'internet_probe_failed' $probes }

            foreach ($serviceName in $services.Keys) {
                $processes = $services[$serviceName].processes
                if (@($processes | Where-Object { -not $_.responding }).Count) {
                    $unresponsiveCounts[$serviceName] = 1 + [int]$unresponsiveCounts[$serviceName]
                } else {
                    if ([int]$unresponsiveCounts[$serviceName] -ge 3) { Write-Event 'service_window_recovered' @{ service = $serviceName; processes = $processes } }
                    $unresponsiveCounts[$serviceName] = 0
                }
                if ($unresponsiveCounts[$serviceName] -eq 3) { Write-Event 'service_window_unresponsive' @{ service = $serviceName; processes = $processes } }
                if ($previous -and (($previous.services[$serviceName].processes.pid -join ',') -ne ($processes.pid -join ','))) {
                    Write-Event 'service_process_changed' @{ service = $serviceName; processes = $processes }
                }
            }

            if ($previous) {
                if (($previous.zapret.pid -join ',') -ne ($sample.zapret.pid -join ',')) { Write-Event 'zapret_process_changed' $sample.zapret }
            }

            if ($started -ge $nextEvents) {
                $nextEvents = $started.AddSeconds(30)
                foreach ($logName in @('Application', 'System')) {
                    $logEntries = Get-WinEvent -FilterHashtable @{ LogName = $logName; StartTime = $eventCursor; Level = @(1, 2, 3) } -ErrorAction SilentlyContinue
                    foreach ($entry in $logEntries) {
                        if (($config.windows_event_provider_pattern -and $entry.ProviderName -match $config.windows_event_provider_pattern) -or ($config.windows_event_message_pattern -and $entry.Message -match $config.windows_event_message_pattern)) {
                            Write-Event 'windows_event' @{ time = $entry.TimeCreated.ToString('o'); provider = $entry.ProviderName; id = $entry.Id; message = $entry.Message }
                        }
                    }
                }
                $eventCursor = $started
            }

            Read-LogEvents $logReaders

            Write-JsonLine $samples $sample
            $previous = $sample
            $detail = if ($offlineCount -ge 3) { 'internet_probe_failed' } elseif (@($unresponsiveCounts.Values | Where-Object { $_ -ge 3 }).Count) { 'service_window_unresponsive' } else { 'monitoring' }
            Get-AdaptiveStatus 'running' $sample.time $detail
        } catch { Write-Event 'sample_error' $_.Exception.Message }
        $elapsed = ((Get-Date) - $started).TotalMilliseconds
        Start-Sleep -Milliseconds ([int][Math]::Max(200, ($IntervalSeconds * 1000) - $elapsed))
    }
} finally {
    Write-Event 'monitor_stopped' 'Stopped or session expired'
    Get-AdaptiveStatus 'stopped' (Get-Date).ToString('o') 'Stopped'
}
