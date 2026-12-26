param([Parameter(Mandatory = $true)][string]$RunDirectory)

$ErrorActionPreference = 'Stop'
$alertsFile = Join-Path $RunDirectory 'alerts.jsonl'
$eventsFile = Join-Path $RunDirectory 'events.jsonl'
$countersFile = Join-Path $RunDirectory 'packet-counters.log'
$udpFlowFile = Join-Path $RunDirectory 'udp-before.jsonl'
$serviceEventsFile = Join-Path $RunDirectory 'service-events.jsonl'
$monitorFile = Join-Path (Split-Path -Parent $RunDirectory) 'current.json'
$utf8 = New-Object System.Text.UTF8Encoding($false)
$seenEvents = 0
$lastCounterTime = $null
$lastCounter = $null
$stallIntervals = 0
$lastUdpSample = [DateTimeOffset]::MinValue
$udpStalls = @{}
$seenServiceEvents = 0
$lastServiceAlerts = @{}

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$notification = New-Object System.Windows.Forms.NotifyIcon
$notification.Icon = [System.Drawing.SystemIcons]::Information
$notification.Text = 'Сетевой монитор'
$notification.Visible = $true

function Write-Alert($Kind, $Message, $Timestamp) {
    $record = @{ time = $Timestamp; type = $Kind; message = $Message }
    [IO.File]::AppendAllText($alertsFile, ($record | ConvertTo-Json -Compress) + [Environment]::NewLine, $utf8)
    $notification.ShowBalloonTip(10000, 'Сетевой монитор', $Message, [System.Windows.Forms.ToolTipIcon]::Warning)
}

try {
    while (-not (Test-Path -LiteralPath (Join-Path $RunDirectory 'stop.flag'))) {
        try {
            $monitor = Get-Content -LiteralPath $monitorFile -Raw | ConvertFrom-Json
            if ($monitor.state -eq 'stopped' -or -not (Get-Process -Id $monitor.pid -ErrorAction SilentlyContinue)) { break }
        } catch { Start-Sleep -Seconds 5; continue }

        $eventLines = @(Get-Content -LiteralPath $eventsFile -ErrorAction SilentlyContinue)
        while ($seenEvents -lt $eventLines.Count) {
            try {
                $event = $eventLines[$seenEvents] | ConvertFrom-Json
                switch ($event.type) {
                    'internet_probe_failed' { Write-Alert $event.type 'Оба контрольных адреса перестали отвечать.' $event.time }
                    'service_window_unresponsive' { Write-Alert $event.type "Окно $($event.detail.service) перестало отвечать." $event.time }
                    'zapret_process_changed' {
                        if (-not $event.detail.Count) { Write-Alert $event.type 'Процесс Zapret остановился.' $event.time }
                    }
                }
            } catch { }
            $seenEvents++
        }

        if (Test-Path -LiteralPath $countersFile) {
            $tail = (Get-Content -LiteralPath $countersFile -Tail 400) -join "`n"
            $entries = [regex]::Matches($tail, '(?ms)^(?<time>\d{4}-\d{2}-\d{2}T[^\r\n]+)\r?\n(?<json>\[.*?^\])')
            foreach ($entry in $entries) {
                $time = $entry.Groups['time'].Value
                if ($lastCounterTime -and [DateTimeOffset]::Parse($time) -le [DateTimeOffset]::Parse($lastCounterTime)) { continue }
                try {
                    $data = $entry.Groups['json'].Value | ConvertFrom-Json
                    $received = 0L
                    $sent = 0L
                    foreach ($counter in $data.Components.Counters) {
                        $received += [long]$counter.Inbound.Packets
                        $sent += [long]$counter.Outbound.Packets
                    }
                    if ($lastCounter -and $monitor.state -eq 'running') {
                        if ($received -eq $lastCounter.received -and $sent -gt $lastCounter.sent) { $stallIntervals++ } else { $stallIntervals = 0 }
                        if ($stallIntervals -eq 2) {
                            Write-Alert 'filtered_udp_receive_stall' '30 секунд нет входящих UDP-пакетов по фильтру, исходящие пакеты продолжаются.' $time
                        }
                    }
                    $lastCounter = @{ received = $received; sent = $sent }
                    $lastCounterTime = $time
                } catch { }
            }
        }

        if (Test-Path -LiteralPath $udpFlowFile) {
            foreach ($line in (Get-Content -LiteralPath $udpFlowFile -Tail 12)) {
                try {
                    $sample = $line | ConvertFrom-Json
                    $sampleTime = [DateTimeOffset]::Parse($sample.time)
                    if ($sampleTime -le $lastUdpSample) { continue }
                    $lastUdpSample = $sampleTime
                    foreach ($flow in $sample.flows) {
                        $key = "$($flow.local_ip):$($flow.local_port) -> $($flow.remote_ip):$($flow.remote_port)"
                        if ($flow.in_packets -gt 0 -or $flow.out_idle_ms -gt 10000) {
                            $udpStalls.Remove($key)
                        }
                        if ($flow.out_packets -gt 0 -and $null -ne $flow.in_idle_ms -and $flow.in_idle_ms -ge 5000 -and -not $udpStalls.ContainsKey($key)) {
                            $udpStalls[$key] = $true
                            $label = $flow.filters -join ', '
                            Write-Alert 'udp_receive_stall' "$($label): нет входящих UDP-пакетов более 5 секунд ($($flow.remote_ip):$($flow.remote_port))." $sample.time
                        }
                    }
                } catch { }
            }
        }

        if (Test-Path -LiteralPath $serviceEventsFile) {
            $serviceLines = @(Get-Content -LiteralPath $serviceEventsFile -ErrorAction SilentlyContinue)
            while ($seenServiceEvents -lt $serviceLines.Count) {
                try {
                    $event = $serviceLines[$seenServiceEvents] | ConvertFrom-Json
                    if ($event.alert) {
                        $key = "$($event.source):$($event.event)"
                        $eventTime = [DateTimeOffset]::Parse($event.time)
                        if (-not $lastServiceAlerts.ContainsKey($key) -or ($eventTime - $lastServiceAlerts[$key]).TotalSeconds -ge 30) {
                            $lastServiceAlerts[$key] = $eventTime
                            Write-Alert 'service_log_event' "$($event.source): $($event.event)" $event.time
                        }
                    }
                } catch {}
                $seenServiceEvents++
            }
        }

        [System.Windows.Forms.Application]::DoEvents()
        Start-Sleep -Seconds 5
    }
} finally {
    $notification.Visible = $false
    $notification.Dispose()
}
