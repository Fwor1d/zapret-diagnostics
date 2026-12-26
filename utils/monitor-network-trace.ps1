param([Parameter(Mandatory = $true)][string]$RunDirectory)

$ErrorActionPreference = 'Stop'
$session = 'ZapretNetworkMetadata_' + $PID
$trace = Join-Path $RunDirectory 'network-metadata.etl'
$status = Join-Path $RunDirectory 'trace-status.txt'
$monitorStatus = Join-Path (Split-Path -Parent $RunDirectory) 'current.json'
$logman = Join-Path $env:SystemRoot 'System32\logman.exe'
$deadline = (Get-Date).AddHours(12)

function Write-TraceStatus($Message) {
    Add-Content -LiteralPath $status -Value "$(Get-Date -Format o) $Message" -Encoding UTF8
}

# Kernel network events include endpoint addresses, ports, process IDs and
# timing information. The trace uses a bounded circular file and no packet capture.
$started = $false
try {
    $output = & $logman start $session -ets -p 'Microsoft-Windows-Kernel-Network' 0x30 4 -f bincirc -max 128 -o $trace 2>&1
    if ($LASTEXITCODE -ne 0) { throw ($output -join ' ') }
    $started = $true
    Write-TraceStatus "running $session"
    while ((Get-Date) -lt $deadline -and -not (Test-Path -LiteralPath (Join-Path $RunDirectory 'stop.flag')) -and -not (Test-Path -LiteralPath (Join-Path $RunDirectory 'freeze-trace.flag'))) {
        try {
            $monitor = Get-Content -LiteralPath $monitorStatus -Raw | ConvertFrom-Json
            if ($monitor.state -eq 'stopped' -or -not (Get-Process -Id $monitor.pid -ErrorAction SilentlyContinue)) { break }
        } catch { }
        Start-Sleep -Seconds 5
    }
} catch {
    Write-TraceStatus "error $($_.Exception.Message)"
} finally {
    if ($started) {
        $output = & $logman stop $session -ets 2>&1
        Write-TraceStatus "stopped ($LASTEXITCODE) $($output -join ' ')"
    }
}
