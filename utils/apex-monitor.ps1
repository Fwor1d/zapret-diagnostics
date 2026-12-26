param(
    [ValidateRange(2, 60)][int]$IntervalSeconds = 5,
    [ValidateRange(1, 48)][int]$Hours = 12,
    [string]$RunDirectory
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$logRoot = Join-Path $PSScriptRoot 'apex-monitor'
$run = if ($RunDirectory) { $RunDirectory } else { Join-Path $logRoot (Get-Date -Format 'yyyyMMdd-HHmmss-fff') }
New-Item -ItemType Directory -Path $run -Force | Out-Null
$samples = Join-Path $run 'samples.jsonl'
$events = Join-Path $run 'events.jsonl'
$status = Join-Path $logRoot 'current.json'
$deadline = (Get-Date).AddHours($Hours)
$utf8 = New-Object System.Text.UTF8Encoding($false)

function Write-JsonLine($Path, $Record) {
    [IO.File]::AppendAllText($Path, ($Record | ConvertTo-Json -Compress -Depth 8) + [Environment]::NewLine, $utf8)
}

function Write-Event($Type, $Detail) {
    Write-JsonLine $events @{ time = (Get-Date).ToString('o'); type = $Type; detail = $Detail }
}

function Get-Probes {
    $targets = @('1.1.1.1', '8.8.8.8')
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

foreach ($name in @('message.bat', 'message-lobby-test.bat')) {
    $strategy = Join-Path $root $name
    if (Test-Path -LiteralPath $strategy -PathType Leaf) { Copy-Item -LiteralPath $strategy -Destination $run }
}
foreach ($process in @(Get-Process -Name 'winws' -ErrorAction SilentlyContinue)) {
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
$binaryPaths = @('bin\apex_stun.bin', 'bin\winws.exe') | ForEach-Object { Join-Path $root $_ } | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf }
Get-FileHash -LiteralPath $binaryPaths | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $run 'hashes.json') -Encoding UTF8

$previous = $null
$previousRoute = $null
$offlineCount = 0
$unresponsiveCount = 0
$nextCounters = Get-Date
$nextEvents = Get-Date
$eventCursor = (Get-Date).AddMinutes(-15)
Write-Event 'monitor_started' "Interval $IntervalSeconds seconds"
Get-AdaptiveStatus 'running' $null 'Starting'

try {
    while ((Get-Date) -lt $deadline -and -not (Test-Path -LiteralPath (Join-Path $run 'stop.flag'))) {
        $started = Get-Date
        try {
            $game = @(Get-Process -Name 'r5apex*' -ErrorAction SilentlyContinue)
            $zapret = @(Get-Process -Name 'winws' -ErrorAction SilentlyContinue)
            $discord = @(Get-Process -Name 'Discord' -ErrorAction SilentlyContinue)
            $gamePids = @($game | ForEach-Object Id)
            $discordPids = @($discord | ForEach-Object Id)
            $trackedPids = $gamePids + $discordPids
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
            $sample = @{ time = $started.ToString('o'); game = @(Get-ProcessSummary $game); zapret = @(Get-ProcessSummary $zapret); discord = @(Get-ProcessSummary $discord); probes = $probes; connections = @($connections | Where-Object { $_.pid -in $gamePids }); discordConnections = @($connections | Where-Object { $_.pid -in $discordPids }) }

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

            $allFailed = @($probes | Where-Object { $_.status -eq 'Success' }).Count -eq 0
            if ($allFailed) { $offlineCount++ } else {
                if ($offlineCount -ge 3) { Write-Event 'internet_probe_recovered' $probes }
                $offlineCount = 0
            }
            if ($offlineCount -eq 3) { Write-Event 'internet_probe_failed' $probes }

            if ($game.Count -and @($sample.game | Where-Object { -not $_.responding }).Count) { $unresponsiveCount++ } else {
                if ($unresponsiveCount -ge 3) { Write-Event 'game_window_recovered' $sample.game }
                $unresponsiveCount = 0
            }
            if ($unresponsiveCount -eq 3) { Write-Event 'game_window_unresponsive' $sample.game }

            if ($previous) {
                if (($previous.game.pid -join ',') -ne ($sample.game.pid -join ',')) { Write-Event 'game_process_changed' $sample.game }
                if (($previous.zapret.pid -join ',') -ne ($sample.zapret.pid -join ',')) { Write-Event 'zapret_process_changed' $sample.zapret }
            }

            if ($started -ge $nextEvents) {
                $nextEvents = $started.AddSeconds(30)
                foreach ($logName in @('Application', 'System')) {
                    $logEntries = Get-WinEvent -FilterHashtable @{ LogName = $logName; StartTime = $eventCursor; Level = @(1, 2, 3) } -ErrorAction SilentlyContinue
                    foreach ($entry in $logEntries) {
                        if ($entry.ProviderName -match 'Display|nvlddmkm|amdwddmg|Tcpip|NDIS|WLAN|Kernel-PnP|DNS Client' -or $entry.Message -match 'r5apex|winws|Apex Legends|WinDivert|Amnezia') {
                            Write-Event 'windows_event' @{ time = $entry.TimeCreated.ToString('o'); provider = $entry.ProviderName; id = $entry.Id; message = $entry.Message }
                        }
                    }
                }
                $eventCursor = $started
            }

            Write-JsonLine $samples $sample
            $previous = $sample
            $detail = if ($offlineCount -ge 3) { 'internet_probe_failed' } elseif ($unresponsiveCount -ge 3) { 'game_window_unresponsive' } elseif (-not $game.Count) { 'game_not_running' } elseif (-not $zapret.Count) { 'zapret_not_running' } else { 'processes_running' }
            Get-AdaptiveStatus 'running' $sample.time $detail
        } catch { Write-Event 'sample_error' $_.Exception.Message }
        $elapsed = ((Get-Date) - $started).TotalMilliseconds
        Start-Sleep -Milliseconds ([int][Math]::Max(200, ($IntervalSeconds * 1000) - $elapsed))
    }
} finally {
    Write-Event 'monitor_stopped' 'Stopped or session expired'
    Get-AdaptiveStatus 'stopped' (Get-Date).ToString('o') 'Stopped'
}
