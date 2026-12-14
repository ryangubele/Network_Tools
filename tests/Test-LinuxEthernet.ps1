[CmdletBinding()]
param (
    [ValidateSet('All', 'Discovery', 'DHCP')][string]$Scenario = 'All',
    [ValidateSet('Run', 'Listen', 'Advertise', 'Server', 'Client')][string]$Role = 'Run',
    [string]$Namespace,
    [string]$LeaseReady
)

$ErrorActionPreference = 'Stop'
if (!$IsLinux) { throw 'The Ethernet integration checks require Linux network namespaces.' }

$clientInterface = 'nt-client'
$peerInterface = 'nt-peer'
$clientMac = '02:00:00:00:00:01'
$peerMac = '02:00:00:00:00:02'
$serverAddress = '192.0.2.1'
$leaseAddress = '192.0.2.20'

if ($Role -ne 'Run') {
    if (!$Namespace -or ((& ip netns identify $PID) -cnotcontains $Namespace)) {
        throw 'Run Ethernet peers inside the test network namespaces.'
    }
    $env:NETWORK_TOOLS_NO_AUTO_UPDATE = '1'
    Import-Module (Join-Path $PSScriptRoot '../Network-Tools.psd1') -Force

    switch ($Role) {
        Listen {
            $expected = @{ 'LLDP/Advertisement' = 6; 'CDP/Advertisement' = 6; 'LLDP/Shutdown' = 0 }
            $stop = [Threading.CancellationTokenSource]::new()
            try {
                $rows = Invoke-DiscoveryListener -InterfaceName $peerInterface -Protocol LLDP,CDP -Probe:$false `
                    -DurationSeconds 30 -StopToken $stop.Token -WarningAction Stop | ForEach-Object {
                    $eventName = "$($_.Protocol)/$($_.Summary)"
                    if ($expected.ContainsKey($eventName) -and $_.TtlSeconds -eq $expected[$eventName] -and
                        $_.InterfaceName -eq $peerInterface -and $_.SourceMac -eq $clientMac -and
                        $_.SourceMacOrigin -eq 'Frame' -and !$_.IsLocal -and $_.PortId -eq "NetworkTools:$clientInterface") {
                        $expected.Remove($eventName)
                        if (!$expected.Count) { $stop.Cancel() }
                    }
                    $_
                }
                if ($expected.Count) {
                    $details = $rows | Format-Table Protocol, Summary, TtlSeconds, InterfaceName, SourceMac, PortId | Out-String
                    throw "Discovery did not receive the expected $($expected.Keys -join ', ') on $peerInterface.$details"
                }
                Write-Host 'Discovery received LLDP and CDP advertisements and a zero-TTL LLDP shutdown over the veth link.'
            } finally { $stop.Dispose() }
        }
        Advertise {
            Send-DiscoveryAdvertisement -InterfaceName $clientInterface -Protocol LLDP,CDP -IntervalSeconds 2 `
                -DurationSeconds 1 -WarningAction Stop | Out-Null
        }
        Server {
            $stop = [Threading.CancellationTokenSource]::new([timespan]::FromSeconds(30))
            try {
                $bound = $released = $removed = $false
                Invoke-DhcpServer -InterfaceName $peerInterface -ServerAddress $serverAddress `
                    -PoolStart $leaseAddress -PoolEnd $leaseAddress -AsObject -LeaseSnapshot -StopToken $stop.Token | ForEach-Object {
                    if ($_.PSTypeNames[0] -eq 'NetworkTools.DhcpServerSnapshot') {
                        if ($_.Leases.Count) { $bound = $true }
                        elseif ($bound -and $released) { $removed = $true; $stop.Cancel() }
                        return
                    }
                    Write-Host "DHCP server $($_.Direction) $($_.Message) $($_.Source) -> $($_.Destination) $($_.Detail)"
                    if ($_.Direction -eq 'Received' -and $_.Message -eq 'DHCPRELEASE' -and
                        $_.Source -eq $leaseAddress -and $_.Destination -eq $serverAddress) {
                        $released = $true
                    }
                }
                if (!$removed) { throw 'The server did not retain the test lease until the client released it.' }
                Write-Host "DHCP server retained $leaseAddress through the link outage and processed its release."
            } finally { $stop.Dispose() }
        }
        Client {
            $rows = Invoke-DhcpClient -InterfaceName $clientInterface -QuietSeconds 6 -AsObject | ForEach-Object {
                if ($_.Direction -eq 'Received' -and $_.Message -eq 'DHCPACK' -and $_.Address -eq $leaseAddress) {
                    [IO.File]::WriteAllText($LeaseReady, '')
                }
                $_
            }
            $replies = @($rows | Where-Object {
                $_.Direction -eq 'Received' -and $_.Address -eq $leaseAddress -and $_.Server -eq $serverAddress -and
                    $_.EthernetSourceMac -eq $peerMac
            })
            if ('DHCPOFFER' -notin $replies.Message -or 'DHCPACK' -notin $replies.Message) {
                $details = $rows | Format-Table Direction, Message, Address, Server, EthernetSourceMac, Detail | Out-String -Width 160
                throw "The DHCP client did not receive an offer and ACK for $leaseAddress from $serverAddress.$details"
            }
            Write-Host "DHCP client received an offer and ACK for $leaseAddress over the veth link."
        }
    }
    return
}

if ((& id -u) -ne '0') { throw 'Run as root with network namespace privileges.' }

function Invoke-TestIp {
    $output = & ip @args 2>&1
    if ($LASTEXITCODE -ne 0) { throw "ip $args failed ($LASTEXITCODE). $output" }
    $output
}

function Start-EthernetPeer ($Name, $Netns) {
    $info = [Diagnostics.ProcessStartInfo]::new('ip')
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    foreach ($argument in 'netns', 'exec', $Netns, $pwsh, '-NoProfile', '-NonInteractive', '-File', $PSCommandPath,
        '-Role', $Name, '-Namespace', $Netns, '-LeaseReady', $leaseMarker) {
        $info.ArgumentList.Add($argument)
    }
    $process = [Diagnostics.Process]::Start($info)
    $peer = @{ Name = $Name; Process = $process; Output = $process.StandardOutput.ReadToEndAsync(); Error = $process.StandardError.ReadToEndAsync() }
    $peers.Add($peer)
    $peer
}

function Complete-EthernetPeer ($Peer) {
    if (!$Peer.Process.WaitForExit(40000)) { throw "Ethernet peer $($Peer.Name) timed out." }
    if ($Peer.Process.ExitCode -ne 0) { throw "Ethernet peer $($Peer.Name) exited with $($Peer.Process.ExitCode)." }
}

function Wait-EthernetCapture ($Peer, $InterfaceIndex) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $table = "/proc/$($Peer.Process.Id)/net/packet"
    # The Iface column confirms the listener has bound its packet socket before the sender starts.
    $boundSocket = "(?m)^\s*\S+\s+\d+\s+\d+\s+[0-9a-f]+\s+$InterfaceIndex\s+"
    while ($clock.Elapsed.TotalSeconds -lt 20) {
        if ($Peer.Process.HasExited) {
            Complete-EthernetPeer $Peer
            break
        }
        if ((Get-Content -LiteralPath $table -Raw -ErrorAction SilentlyContinue) -match $boundSocket) { return }
        Start-Sleep -Milliseconds 50
    }
    throw "Ethernet peer $($Peer.Name) did not bind its packet socket on $peerInterface."
}

$clientNamespace = "nt-ethernet-client-$PID"
$peerNamespace = "nt-ethernet-peer-$PID"
$leaseMarker = Join-Path ([IO.Path]::GetTempPath()) "network-tools-lease-$PID.ready"
$namespaces = [Collections.Generic.List[string]]::new()
$peers = [Collections.Generic.List[hashtable]]::new()
$pwsh = (Get-Process -Id $PID).Path
try {
    foreach ($ns in $clientNamespace, $peerNamespace) {
        Invoke-TestIp netns add $ns
        $namespaces.Add($ns)
        Invoke-TestIp -n $ns link set lo up
    }
    Invoke-TestIp -n $clientNamespace link add $clientInterface type veth peer name $peerInterface netns $peerNamespace
    Invoke-TestIp -n $clientNamespace link set $clientInterface address $clientMac up
    Invoke-TestIp -n $peerNamespace link set $peerInterface address $peerMac up
    Invoke-TestIp -n $peerNamespace addr add "$serverAddress/24" dev $peerInterface
    $peerIndex = (Invoke-TestIp -j -n $peerNamespace link show dev $peerInterface | ConvertFrom-Json).ifindex

    if ($Scenario -in 'All', 'Discovery') {
        $listener = Start-EthernetPeer Listen $peerNamespace
        Wait-EthernetCapture $listener $peerIndex
        Complete-EthernetPeer (Start-EthernetPeer Advertise $clientNamespace)
        Complete-EthernetPeer $listener
    }

    if ($Scenario -in 'All', 'DHCP') {
        $server = Start-EthernetPeer Server $peerNamespace
        Wait-EthernetCapture $server $peerIndex
        $client = Start-EthernetPeer Client $clientNamespace
        $clock = [Diagnostics.Stopwatch]::StartNew()
        while (!(Test-Path -LiteralPath $leaseMarker) -and !$client.Process.HasExited -and $clock.Elapsed.TotalSeconds -lt 20) {
            Start-Sleep -Milliseconds 40
        }
        if (!(Test-Path -LiteralPath $leaseMarker)) { throw 'The client did not obtain a lease before the link outage.' }
        Invoke-TestIp -n $peerNamespace link set $peerInterface down
        Start-Sleep -Milliseconds 250
        Invoke-TestIp -n $peerNamespace link set $peerInterface up
        Complete-EthernetPeer $client
        Complete-EthernetPeer $server
        if (Invoke-TestIp -n $clientNamespace -o -4 addr show dev $clientInterface) {
            throw 'The DHCP client applied an IPv4 address to the test adapter.'
        }
    }
} finally {
    try {
        foreach ($peer in $peers) {
            $process = $peer.Process
            try {
                if (!$process.HasExited) {
                    try { $process.Kill($true) }
                    catch [InvalidOperationException] { if (!$process.HasExited) { throw } }
                    $process.WaitForExit()
                }
                $output = $peer.Output.GetAwaiter().GetResult().Trim()
                $errors = $peer.Error.GetAwaiter().GetResult().Trim()
                if ($output) { Write-Host $output }
                if ($errors) { Write-Host $errors }
            } finally { $process.Dispose() }
        }
    } finally {
        foreach ($ns in $namespaces) { & ip netns del $ns }
        if (Test-Path -LiteralPath $leaseMarker) { Remove-Item -LiteralPath $leaseMarker -ErrorAction Stop }
    }
}
