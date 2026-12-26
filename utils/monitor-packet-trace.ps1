param(
    [Parameter(Mandatory = $true)][string]$RunDirectory,
    [switch]$ExclusivePktmon,
    [switch]$Headers,
    [string]$RemoteIP,
    [ValidateRange(0, 65535)][int]$RemotePort,
    [ValidateRange(2,60)][int]$CounterIntervalSeconds = 15
)

$ErrorActionPreference = 'Stop'
if (-not $ExclusivePktmon) { throw 'Packet Monitor requires exclusive use. Verify that pktmon is idle and its filter list is empty before running with -ExclusivePktmon.' }
$config = Get-Content -LiteralPath (Join-Path $RunDirectory 'monitor-config.json') -Raw | ConvertFrom-Json
$pktmon = Join-Path $env:SystemRoot 'System32\pktmon.exe'
$trace = Join-Path $RunDirectory 'packets.etl'
$status = Join-Path $RunDirectory 'packet-status.txt'
$monitorStatus = Join-Path (Split-Path -Parent $RunDirectory) 'current.json'
$deadline = (Get-Date).AddHours(12)

function Write-TraceStatus($Message) {
    Add-Content -LiteralPath $status -Value "$(Get-Date -Format o) $Message" -Encoding UTF8
}

function Invoke-Pktmon([string[]]$Arguments) {
    $output = & $pktmon @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) { throw ($output -join ' ') }
    $output
}

$started = $false
$addedFilters = $false
try {
    # pktmon can only clear all filters, so this optional trace needs exclusive use.
    $networks = @($config.packet_trace.networks | Where-Object { $_ })
    if ($networks.Count -gt 31) { throw 'At most 31 configured networks are supported.' }
    $remainingFilters = 32
    foreach ($network in $networks) {
        Invoke-Pktmon @('filter','add',"MonitorNetwork$remainingFilters",'-t','UDP','-i',$network) | Out-Null
        $addedFilters = $true
        $remainingFilters--
    }
    if ($RemoteIP) {
        $remoteFilter = @('filter','add','MonitorRemote','-t','UDP','-i',$RemoteIP)
        if ($RemotePort -gt 0) { $remoteFilter += @('-p',"$RemotePort") }
        Invoke-Pktmon $remoteFilter | Out-Null
        $addedFilters = $true
        $remainingFilters--
        Write-TraceStatus "Remote filter: $RemoteIP; port: $RemotePort"
    }

    $processNames = @($config.packet_trace.processes | Where-Object { $_ })
    $processPids = @(if ($processNames.Count) { Get-Process -Name $processNames -ErrorAction SilentlyContinue | ForEach-Object Id })
    $ports = @(netstat -ano | ForEach-Object {
        if ($_ -match '^\s*UDP\s+\S+:(\d+)\s+\S+\s+(\d+)\s*$' -and [int]$Matches[2] -in $processPids) { [int]$Matches[1] }
    } | Sort-Object -Unique)
    # PktMon supports 32 total filters. Sample the current sockets across the port list.
    $selected = @()
    if ($remainingFilters -eq 1 -and $ports.Count) { $selected = @($ports[0]) } elseif ($ports.Count -le $remainingFilters) { $selected = $ports } elseif ($remainingFilters -gt 1) {
        for ($i = 0; $i -lt $remainingFilters; $i++) { $selected += $ports[[int][Math]::Floor($i * ($ports.Count - 1) / ($remainingFilters - 1))] }
    }
    foreach ($port in $selected) {
        Invoke-Pktmon @('filter','add',"MonitorSocket$port",'-t','UDP','-p',"$port") | Out-Null
        $addedFilters = $true
    }
    if (-not $addedFilters) { throw 'No filters configured; unfiltered packet capture was not started.' }
    Write-TraceStatus "Process UDP socket filters: $($selected -join ','); total detected sockets: $($ports.Count)"

    if (-not $Headers) {
        Invoke-Pktmon @('start','--capture','--counters-only','--comp','nics') | Out-Null
        Write-TraceStatus 'capture mode: counters only'
    } else {
        try {
            Invoke-Pktmon @('start','--capture','--comp','nics','--pkt-size','42','--file-name',$trace,'--file-size','128','--log-mode','circular') | Out-Null
            Write-TraceStatus 'capture mode: packet headers'
        } catch {
            Write-TraceStatus "header trace unavailable: $($_.Exception.Message)"
            Invoke-Pktmon @('start','--capture','--counters-only','--comp','nics') | Out-Null
            Write-TraceStatus 'capture mode: counters only'
        }
    }
    $started = $true
    Write-TraceStatus 'running'
    while ((Get-Date) -lt $deadline -and -not (Test-Path -LiteralPath (Join-Path $RunDirectory 'stop.flag')) -and -not (Test-Path -LiteralPath (Join-Path $RunDirectory 'freeze-trace.flag'))) {
        try {
            $monitor = Get-Content -LiteralPath $monitorStatus -Raw | ConvertFrom-Json
            if ($monitor.state -eq 'stopped' -or -not (Get-Process -Id $monitor.pid -ErrorAction SilentlyContinue)) { break }
        } catch { }
        $counters = & $pktmon counters --json 2>&1
        if ($LASTEXITCODE -eq 0) {
            $record = "$(Get-Date -Format o)`r`n$($counters -join "`r`n")`r`n"
            for ($attempt = 1; $attempt -le 5; $attempt++) {
                try {
                    [IO.File]::AppendAllText((Join-Path $RunDirectory 'packet-counters.log'), $record, (New-Object System.Text.UTF8Encoding($false)))
                    break
                } catch [IO.IOException] {
                    if ($attempt -eq 5) { Write-TraceStatus "counter write failed: $($_.Exception.Message)" }
                    else { Start-Sleep -Milliseconds 200 }
                }
            }
        }
        Start-Sleep -Seconds $CounterIntervalSeconds
    }
} catch {
    Write-TraceStatus "error $($_.Exception.Message)"
} finally {
    if ($started) {
        try { Invoke-Pktmon @('stop') | Out-Null; Write-TraceStatus 'stopped' } catch { Write-TraceStatus "stop error $($_.Exception.Message)" }
    }
    if ($addedFilters) {
        try { Invoke-Pktmon @('filter','remove') | Out-Null } catch { Write-TraceStatus "filter cleanup error $($_.Exception.Message)" }
    }
}
