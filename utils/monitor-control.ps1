param(
    [ValidateSet('Start', 'Status', 'Stop', 'Report', 'Validate')][string]$Action = 'Status',
    [ValidateRange(1, 48)][int]$Hours = 12,
    [ValidateRange(2, 60)][int]$IntervalSeconds = 5,
    [ValidateRange(1, 120)][int]$Minutes = 10,
    [string]$PythonExe,
    [string]$ConfigPath,
    [switch]$SystemOnly,
    [switch]$NoAlerts
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$logRoot = Join-Path $PSScriptRoot 'monitor'
$currentPath = Join-Path $logRoot 'current.json'
$powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
if (-not $ConfigPath) {
    $localConfig = Join-Path $PSScriptRoot 'monitor-config.local.json'
    $ConfigPath = if (Test-Path -LiteralPath $localConfig) { $localConfig } else { Join-Path $PSScriptRoot 'monitor-config.json' }
}
$ConfigPath = (Resolve-Path -LiteralPath $ConfigPath).Path

function Read-Current {
    if (-not (Test-Path -LiteralPath $currentPath)) { return $null }
    for ($attempt = 0; $attempt -lt 5; $attempt++) {
        try { return Get-Content -LiteralPath $currentPath -Raw | ConvertFrom-Json }
        catch { Start-Sleep -Milliseconds 150 }
    }
    throw "Unable to read $currentPath"
}

function Test-Running($current) {
    return $current -and $current.state -eq 'running' -and (Get-Process -Id $current.pid -ErrorAction SilentlyContinue)
}

function Show-Status {
    $current = Read-Current
    if (-not $current) { Write-Host 'No diagnostics session.'; return }
    Write-Host "Run: $($current.run)"
    if (Test-Running $current) { Write-Host 'Network monitor: running' } else { Write-Host 'Network monitor: stopped' }
    Write-Host "Last sample: $($current.lastSample)"
    foreach ($stage in @('before', 'after')) {
        $name = "udp-$stage-status.log"
        $path = Join-Path $current.run $name
        $detail = if (Test-Path -LiteralPath $path) { Get-Content -LiteralPath $path -Tail 1 } else { 'not started' }
        Write-Host "UDP $stage - $detail"
    }
}

function Find-Python {
    if ($PythonExe) {
        if (-not (Test-Path -LiteralPath $PythonExe -PathType Leaf)) { throw "Python not found: $PythonExe" }
        return (Resolve-Path -LiteralPath $PythonExe).Path
    }
    foreach ($name in @('py', 'python')) {
        $command = Get-Command $name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $command) { continue }
        $arguments = @('-c', 'import sys; print(sys.executable)')
        if ($name -eq 'py') { $arguments = @('-3') + $arguments }
        $found = & $command.Source @arguments 2>$null | Select-Object -Last 1
        if ($LASTEXITCODE -eq 0 -and $found -and (Test-Path -LiteralPath $found -PathType Leaf)) { return $found }
    }
    return $null
}

function Test-Configuration {
    $config = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json
    foreach ($field in @('services', 'probe_targets', 'udp_filters')) {
        if ($field -notin $config.PSObject.Properties.Name) { throw "Missing configuration field: $field" }
    }
    $names = @($config.services | ForEach-Object { $_.name })
    if (@($names | Sort-Object -Unique).Count -ne $names.Count -or @($names | Where-Object { -not $_ }).Count) { throw 'Service names must be unique and non-empty.' }
    foreach ($source in $config.text_logs) {
        if (-not $source.name -or -not $source.path) { throw 'Text log sources require a name and path.' }
        if ($source.timestamp_pattern -and 'time' -notin ([regex]::new($source.timestamp_pattern).GetGroupNames())) { throw "Timestamp pattern in $($source.name) requires a named time group." }
        foreach ($rule in $source.patterns) {
            if (-not $rule.event -or -not $rule.pattern) { throw "Text log rule in $($source.name) requires an event and pattern." }
            $groups = [regex]::new($rule.pattern).GetGroupNames()
            foreach ($field in $rule.fields) { if ($field -notin $groups) { throw "Unknown capture field $field in $($rule.event)." } }
        }
    }
    $python = Find-Python
    if ($python) {
        & $python (Join-Path $PSScriptRoot 'monitor-udp.py') --config $ConfigPath --bin-dir (Join-Path $root 'bin') --validate-config
        if ($LASTEXITCODE -ne 0) { throw 'UDP configuration validation failed.' }
    } else { Write-Warning 'Python 3 not found. UDP monitoring is unavailable.' }
    Write-Host "Configuration valid: $ConfigPath"
}

function Start-Diagnostics {
    $current = Read-Current
    if (Test-Running $current) { Show-Status; return }
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $SystemOnly -and -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        $arguments = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $PSCommandPath + '"'), '-Action', 'Start', '-Hours', $Hours, '-IntervalSeconds', $IntervalSeconds, '-ConfigPath', ('"' + $ConfigPath + '"'))
        if ($PythonExe) { $arguments += @('-PythonExe', ('"' + $PythonExe + '"')) }
        if ($NoAlerts) { $arguments += '-NoAlerts' }
        $elevated = Start-Process -FilePath $powershell -ArgumentList $arguments -Verb RunAs -WindowStyle Hidden -PassThru
        $elevated.WaitForExit()
        Show-Status
        return
    }

    Test-Configuration
    $python = Find-Python
    $run = Join-Path $logRoot (Get-Date -Format 'yyyyMMdd-HHmmss-fff')
    New-Item -ItemType Directory -Path $run -Force | Out-Null
    $snapshot = Join-Path $run 'monitor-config.json'
    Copy-Item -LiteralPath $ConfigPath -Destination $snapshot
    $monitorScript = Join-Path $PSScriptRoot 'monitor.ps1'
    $network = Start-Process -FilePath $powershell -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $monitorScript + '"'), '-RunDirectory', ('"' + $run + '"'), '-ConfigPath', ('"' + $snapshot + '"'), '-Hours', $Hours, '-IntervalSeconds', $IntervalSeconds) -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $run 'network.stdout.log') -RedirectStandardError (Join-Path $run 'network.stderr.log')
    $deadline = (Get-Date).AddSeconds(20)
    do {
        Start-Sleep -Milliseconds 250
        $current = Read-Current
        if ($network.HasExited) { throw "Network monitor exited. See $run\network.stderr.log" }
    } until (($current -and $current.run -eq $run) -or (Get-Date) -ge $deadline)
    if (-not $current -or $current.run -ne $run) {
        New-Item -ItemType File -Path (Join-Path $run 'stop.flag') -Force | Out-Null
        throw "Network monitor did not initialize. See $run"
    }

    if ($SystemOnly) {
        foreach ($stage in @('before', 'after')) {
            Add-Content -LiteralPath (Join-Path $run "udp-$stage-status.log") -Value 'UDP disabled: system-only monitoring.'
        }
    } elseif ($python) {
        $flowScript = Join-Path $PSScriptRoot 'monitor-udp.py'
        $bin = Join-Path $root 'bin'
        foreach ($stage in @('after', 'before')) {
            $prefix = "udp-$stage"
            Start-Process -FilePath $python -ArgumentList @(('"' + $flowScript + '"'), '--run-dir', ('"' + $run + '"'), '--bin-dir', ('"' + $bin + '"'), '--config', ('"' + $snapshot + '"'), '--stage', $stage, '--hours', $Hours) -WindowStyle Hidden -RedirectStandardOutput (Join-Path $run "$prefix.stdout.log") -RedirectStandardError (Join-Path $run "$prefix.stderr.log")
        }
    } else {
        Write-Warning 'Python 3 not found; system/network monitoring started, UDP flow monitoring unavailable.'
        Add-Content -LiteralPath (Join-Path $run 'udp-after-status.log') -Value 'Python 3 not found.'
    }

    if (-not $NoAlerts) {
        $alertScript = Join-Path $PSScriptRoot 'monitor-alerts.ps1'
        Start-Process -FilePath $powershell -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $alertScript + '"'), '-RunDirectory', ('"' + $run + '"')) -WindowStyle Hidden -RedirectStandardOutput (Join-Path $run 'alerts.stdout.log') -RedirectStandardError (Join-Path $run 'alerts.stderr.log')
    }
    Start-Sleep -Seconds 2
    Show-Status
}

function Stop-Diagnostics {
    $current = Read-Current
    if (-not $current) { Write-Host 'No diagnostics session.'; return }
    New-Item -ItemType File -Path (Join-Path $current.run 'stop.flag') -Force | Out-Null
    $deadline = (Get-Date).AddSeconds(75)
    while ((Test-Running (Read-Current)) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
    Show-Status
}

function Show-Report {
    $current = Read-Current
    if (-not $current) { Write-Host 'No diagnostics session.'; return }
    $since = (Get-Date).AddMinutes(-$Minutes)
    $stats = @{}
    $path = Join-Path $current.run 'udp-before.jsonl'
    $lines = @(if (Test-Path -LiteralPath $path) { Get-Content -LiteralPath $path -Tail (60 * $Minutes + 10) })
    if (-not (Test-Path -LiteralPath $path)) { Write-Host 'UDP flow log is unavailable.' }
    foreach ($line in $lines) {
        try { $sample = $line | ConvertFrom-Json } catch { continue }
        if ([DateTimeOffset]::Parse($sample.time).LocalDateTime -lt $since) { continue }
        foreach ($flow in $sample.flows) {
            if (($flow.in_packets + $flow.out_packets) -eq 0) { continue }
            $key = "$($flow.filters -join ', ') | $($flow.local_ip) -> $($flow.remote_ip):$($flow.remote_port)"
            if (-not $stats.ContainsKey($key)) {
                $stats[$key] = [pscustomobject]@{ Endpoint = $key; Incoming = 0L; Outgoing = 0L; DiscoveryIn = 0L; DiscoveryOut = 0L; MaxIncomingGapMs = 0L }
            }
            $row = $stats[$key]
            $row.Incoming += $flow.in_packets
            $row.Outgoing += $flow.out_packets
            $row.DiscoveryIn += $flow.in_types.discovery
            $row.DiscoveryOut += $flow.out_types.discovery
            if ($null -ne $flow.in_idle_ms -and $flow.out_idle_ms -le 3000) {
                $row.MaxIncomingGapMs = [Math]::Max($row.MaxIncomingGapMs, [long]$flow.in_idle_ms)
            }
        }
    }
    Write-Host "UDP report for the last $Minutes minutes"
    if ($stats.Count) { $stats.Values | Sort-Object Outgoing -Descending | Format-Table -AutoSize }
    else { Write-Host 'No matching UDP traffic in the selected period.' }
    $events = Join-Path $current.run 'events.jsonl'
    if (Test-Path -LiteralPath $events) {
        Write-Host 'Recent network events:'
        Get-Content -LiteralPath $events -Tail 15 | ForEach-Object { try { $_ | ConvertFrom-Json | Select-Object time,type } catch {} } | Format-Table -AutoSize
    }
    $serviceEvents = Join-Path $current.run 'service-events.jsonl'
    if (Test-Path -LiteralPath $serviceEvents) {
        Write-Host 'Recent service log events:'
        Get-Content -LiteralPath $serviceEvents -Tail 20 | ForEach-Object {
            try {
                $event = $_ | ConvertFrom-Json
                [pscustomobject]@{ source = $event.source; event = $event.event; logTime = $event.logTime; data = $event.data | ConvertTo-Json -Compress }
            } catch {}
        } | Format-Table -AutoSize
    }
}

switch ($Action) {
    'Start' { Start-Diagnostics }
    'Status' { Show-Status }
    'Stop' { Stop-Diagnostics }
    'Report' { Show-Report }
    'Validate' { Test-Configuration }
}
