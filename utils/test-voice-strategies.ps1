param(
    [Parameter(Mandatory = $true)][string[]]$Target,
    [switch]$Run,
    [ValidateRange(1, 5)][int]$Attempts = 2,
    [ValidateRange(1, 10)][double]$Timeout = 2,
    [int]$InterfaceIndex,
    [string]$PythonExe,
    [string]$EngineRoot
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if (-not $EngineRoot) { $EngineRoot = $root }
$EngineRoot = (Resolve-Path -LiteralPath $EngineRoot).Path
$bin = Join-Path $EngineRoot 'bin'
$engine2 = Test-Path -LiteralPath (Join-Path $bin 'winws2.exe') -PathType Leaf
$exeName = if ($engine2) { 'winws2.exe' } else { 'winws.exe' }
$probeScript = Join-Path $PSScriptRoot 'monitor-probe-udp.py'

$endpoints = @(foreach ($value in $Target) {
    if ($value -notmatch '^(?<ip>\d{1,3}(?:\.\d{1,3}){3}):(?<port>\d{1,5})$') { throw "Expected IPv4:port: $value" }
    $ip = $Matches.ip
    $port = [int]$Matches.port
    $address = $null
    if (-not [Net.IPAddress]::TryParse($ip, [ref]$address) -or $port -lt 1 -or $port -gt 65535) { throw "Invalid target: $value" }
    [pscustomobject]@{ IP = $address.ToString(); Port = $port; Text = "$($address):$port" }
})

function Get-VoiceProfiles {
    $catalog = [ordered]@{}
    foreach ($file in (Get-ChildItem -LiteralPath $EngineRoot -Filter '*.bat' | Sort-Object Name)) {
        if ($engine2) {
            $lines = Get-Content -LiteralPath $file.FullName
            for ($index = 0; $index -lt $lines.Count; $index++) {
                if ($lines[$index] -notmatch '^\s*--filter-udp=.*(?:19294|50000)') { continue }
                $options = @(
                    for ($next = $index + 1; $next -lt $lines.Count; $next++) {
                        if ($lines[$next] -match '^\s*--new') { break }
                        $lines[$next] -replace '\s*\^\s*$', ''
                    }
                ) -join ' '
                if ($options -match '--payload=discord_ip_discovery' -and -not $catalog.Contains($options)) { $catalog[$options] = $file.BaseName }
            }
            continue
        }
        foreach ($line in (Get-Content -LiteralPath $file.FullName)) {
            if ($line -notmatch '^\s*--filter-udp=.*--filter-l7=discord,stun') { continue }
            $options = [regex]::Match($line, '--filter-l7=.*?(?=\s+--new|\s*\^?$)').Value.Trim()
            if (-not $options -or $catalog.Contains($options)) { continue }
            $catalog[$options] = $file.BaseName
        }
    }
    $extra = [ordered]@{
        'Builtin fake' = '--filter-l7=discord,stun --dpi-desync=fake --dpi-desync-repeats=6'
        'Google fake auto TTL' = '--filter-l7=discord,stun --dpi-desync=fake --dpi-desync-fake-discord="%BIN%quic_initial_www_google_com.bin" --dpi-desync-fake-stun="%BIN%quic_initial_www_google_com.bin" --dpi-desync-autottl=2 --dpi-desync-repeats=2 --dpi-desync-cutoff=n6'
        'Fragment only' = '--filter-l7=discord,stun --dpi-desync=ipfrag2 --dpi-desync-ipfrag-pos-udp=16 --dpi-desync-cutoff=n8'
        'Fragment with small fake' = '--filter-l7=discord,stun --dpi-desync=fake,ipfrag2 --dpi-desync-fake-discord=0x00 --dpi-desync-fake-stun=0x00 --dpi-desync-autottl=2 --dpi-desync-repeats=3 --dpi-desync-ipfrag-pos-udp=16 --dpi-desync-cutoff=n16'
        'Fragment all initial packets' = '--dpi-desync=fake,ipfrag2 --dpi-desync-fake-discord="%BIN%quic_initial_www_google_com.bin" --dpi-desync-fake-stun="%BIN%quic_initial_www_google_com.bin" --dpi-desync-autottl=2 --dpi-desync-repeats=1 --dpi-desync-any-protocol=1 --dpi-desync-ipfrag-pos-udp=16 --dpi-desync-cutoff=n16'
        'Small fake' = '--filter-l7=discord,stun --dpi-desync=fake --dpi-desync-fake-discord=0x00 --dpi-desync-fake-stun=0x00 --dpi-desync-repeats=3'
        'Invalid checksum fake' = '--filter-l7=discord,stun --dpi-desync=fake --dpi-desync-fooling=badsum --dpi-desync-repeats=3'
        'Fragment with fake TTL fallback 10' = '--filter-l7=discord,stun --dpi-desync=fake,ipfrag2 --dpi-desync-fake-discord="%BIN%quic_initial_www_google_com.bin" --dpi-desync-fake-stun="%BIN%quic_initial_www_google_com.bin" --dpi-desync-autottl=2 --dpi-desync-ttl=10 --dpi-desync-repeats=2 --dpi-desync-ipfrag-pos-udp=16 --dpi-desync-cutoff=n16'
        'Fragment with checksum fake' = '--filter-l7=discord,stun --dpi-desync=fake,ipfrag2 --dpi-desync-fake-discord="%BIN%quic_initial_www_google_com.bin" --dpi-desync-fake-stun="%BIN%quic_initial_www_google_com.bin" --dpi-desync-fooling=badsum --dpi-desync-repeats=2 --dpi-desync-ipfrag-pos-udp=16 --dpi-desync-cutoff=n16'
    }
    if (-not $engine2) { foreach ($name in $extra.Keys) { if (-not $catalog.Contains($extra[$name])) { $catalog[$extra[$name]] = $name } } }
    [pscustomobject]@{ Name = 'Baseline'; Options = '' }
    foreach ($options in $catalog.Keys) { [pscustomobject]@{ Name = $catalog[$options]; Options = $options } }
}

function New-RawFilter($probes, [int]$index) {
    $outbound = @($probes | ForEach-Object { "(udp.SrcPort == $($_.LocalPort) and ip.DstAddr == $($_.IP) and udp.DstPort == $($_.Port))" }) -join ' or '
    $inbound = @($probes | ForEach-Object { "(udp.DstPort == $($_.LocalPort) and ip.SrcAddr == $($_.IP) and udp.SrcPort == $($_.Port))" }) -join ' or '
    "ip and udp and ifIdx == $index and ((outbound and ($outbound)) or (inbound and ($inbound)))"
}

$profiles = @(Get-VoiceProfiles)
if (-not $InterfaceIndex) { $InterfaceIndex = & (Join-Path $PSScriptRoot 'resolve-physical-interface.ps1') }
if ($InterfaceIndex -le 0) { throw 'No physical IPv4 interface found.' }

if (-not $Run) {
    Write-Host "Plan: $exeName, $($profiles.Count) unique strategies, $($endpoints.Count) targets, $Attempts attempts each, interface $InterfaceIndex"
    $profiles | Format-Table Name,Options -Wrap
    return
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Running winws strategy tests requires an elevated PowerShell window.' }
if (Get-Process -Name winws,winws2 -ErrorAction SilentlyContinue) { throw 'Stop the active winws instance first so the test filters do not overlap.' }
if (-not (Test-Path -LiteralPath (Join-Path $bin $exeName) -PathType Leaf)) { throw "Missing executable: $bin\$exeName" }
if (-not $PythonExe) {
    $pythonCommand = Get-Command python -CommandType Application -ErrorAction Stop | Select-Object -First 1
    $PythonExe = $pythonCommand.Source
}

$runDirectory = Join-Path $PSScriptRoot ('monitor\strategy-checks\' + $exeName.Replace('.exe', '') + '-' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
New-Item -ItemType Directory -Path $runDirectory -Force | Out-Null
$resultFile = Join-Path $runDirectory 'results.jsonl'
$profiles | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath (Join-Path $runDirectory 'profiles.json') -Encoding UTF8
$usedPorts = New-Object 'System.Collections.Generic.HashSet[int]'
Get-NetUDPEndpoint -ErrorAction SilentlyContinue | ForEach-Object { [void]$usedPorts.Add($_.LocalPort) }
$results = @()
$profileNumber = 0

foreach ($profile in $profiles) {
    $profileNumber++
    if (Test-Path -LiteralPath (Join-Path $runDirectory 'stop.flag')) { break }
    if (Get-Process -Name winws,winws2 -ErrorAction SilentlyContinue) { throw 'Another winws instance appeared during testing.' }
    $probes = @(
        foreach ($endpoint in $endpoints) {
            for ($attempt = 0; $attempt -lt $Attempts; $attempt++) {
                do { $localPort = Get-Random -Minimum 49152 -Maximum 65536 } until ($usedPorts.Add($localPort))
                [pscustomobject]@{ IP = $endpoint.IP; Port = $endpoint.Port; Text = $endpoint.Text; LocalPort = $localPort }
            }
        }
    )
    $prefix = 'profile-{0:D2}' -f $profileNumber
    $process = $null
    try {
        Write-Host "Testing $($profile.Name)"
        if ($profile.Options) {
            $filterPath = Join-Path $runDirectory "$prefix.filter.txt"
            [IO.File]::WriteAllText($filterPath, (New-RawFilter $probes $InterfaceIndex), [Text.Encoding]::ASCII)
            $ports = @($endpoints.Port | Sort-Object -Unique) -join ','
            $options = $profile.Options.Replace('%BIN%', $bin + '\')
            $initialization = if ($engine2) {
                $lua = Join-Path $EngineRoot 'lua'
                @('blobs.lua', 'zapret-lib.lua', 'zapret-antidpi.lua') | ForEach-Object { '"--lua-init=@' + (Join-Path $lua $_) + '"' }
            }
            $arguments = '"--wf-raw=@' + $filterPath + '" ' + ($initialization -join ' ') + ' --filter-udp=' + $ports + ' ' + $options
            [IO.File]::WriteAllText((Join-Path $runDirectory "$prefix.args.txt"), $arguments)
            $process = Start-Process -FilePath (Join-Path $bin $exeName) -ArgumentList $arguments -WorkingDirectory $bin -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $runDirectory "$prefix.stdout.log") -RedirectStandardError (Join-Path $runDirectory "$prefix.stderr.log")
            $startupDeadline = (Get-Date).AddSeconds(8)
            do {
                Start-Sleep -Milliseconds 500
                if ($process.HasExited) { throw "winws exited with code $($process.ExitCode)" }
                $started = Select-String -LiteralPath (Join-Path $runDirectory "$prefix.stdout.log") -Pattern 'windivert initialized' -Quiet -ErrorAction SilentlyContinue
            } until ($started -or (Get-Date) -ge $startupDeadline)
            if (-not $started) { throw 'winws did not report successful capture initialization.' }
        }
        foreach ($probe in $probes) {
            $json = & $PythonExe $probeScript --target $probe.Text --interface $InterfaceIndex --protocol discord --local-port $probe.LocalPort --timeout ($Timeout.ToString([Globalization.CultureInfo]::InvariantCulture))
            if ($LASTEXITCODE -ne 0 -or -not $json) { throw 'UDP probe did not run.' }
            $record = $json | ConvertFrom-Json
            $record | Add-Member -NotePropertyName strategy -NotePropertyValue $profile.Name
            $record | ConvertTo-Json -Compress | Add-Content -LiteralPath $resultFile -Encoding UTF8
            $results += $record
        }
    } catch {
        @{ strategy = $profile.Name; status = 'test_error'; error = $_.Exception.Message } | ConvertTo-Json -Compress | Add-Content -LiteralPath $resultFile -Encoding UTF8
        Write-Warning $_.Exception.Message
    } finally {
        if ($process -and -not $process.HasExited) { Stop-Process -Id $process.Id -Force; $process.WaitForExit(5000) | Out-Null }
    }
}

$summary = @($results | Group-Object strategy | ForEach-Object {
    [pscustomobject]@{ Strategy = $_.Name; Replies = @($_.Group | Where-Object status -eq 'discovery_response').Count; Attempts = $_.Count }
})
$summary | Sort-Object Replies -Descending | Format-Table -AutoSize
$summary | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $runDirectory 'summary.json') -Encoding UTF8
Write-Host "Results: $runDirectory"
