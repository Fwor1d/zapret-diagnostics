$ErrorActionPreference = 'Stop'

$adapters = @(Get-NetAdapter -Physical | Where-Object { $_.Status -eq 'Up' })
if (-not $adapters.Count) { throw 'No active physical network adapter found.' }

$interfaces = @{}
foreach ($interface in (Get-NetIPInterface -AddressFamily IPv4)) {
    $interfaces[[int]$interface.InterfaceIndex] = [int]$interface.InterfaceMetric
}

$routes = @(
    Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' |
        Where-Object { $_.InterfaceIndex -in $adapters.ifIndex } |
        Sort-Object @{ Expression = { [int]$_.RouteMetric + [int]$interfaces[[int]$_.InterfaceIndex] } }, InterfaceIndex
)
if (-not $routes.Count) { throw 'No IPv4 default route on an active physical adapter.' }

[int]$routes[0].InterfaceIndex
