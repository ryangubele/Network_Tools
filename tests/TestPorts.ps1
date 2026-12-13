function Get-TestDualProtocolPort {
    param ([Collections.Generic.HashSet[int]]$UsedPorts)

    # Windows can hand out consecutive UDP ports across a TCP exclusion range.
    $maxAttempts = 512
    for ($attempt = 1; $attempt -le $maxAttempts; $attempt++) {
        $tcp = $null
        $address = if ([Net.Sockets.Socket]::OSSupportsIPv6) { [ipaddress]::IPv6Any } else { [ipaddress]::Any }
        $udp = [Net.Sockets.UdpClient]::new($address.AddressFamily)
        try {
            if ($address -eq [ipaddress]::IPv6Any) { $udp.Client.DualMode = $true }
            $udp.Client.Bind([Net.IPEndPoint]::new($address, 0))
            $port = $udp.Client.LocalEndPoint.Port
            $tcp = if ($address -eq [ipaddress]::IPv6Any) { [Net.Sockets.TcpListener]::Create($port) }
                else { [Net.Sockets.TcpListener]::new($address, $port) }
            $tcp.Start()
            if ($null -eq $UsedPorts -or $UsedPorts.Add($port)) { return $port }
        } catch [Net.Sockets.SocketException] {
            $code = $_.Exception.GetBaseException().SocketErrorCode
            if ($attempt -eq $maxAttempts -or $code -notin 'AddressAlreadyInUse', 'AccessDenied') { throw }
        } finally {
            if ($tcp) { $tcp.Stop() }
            $udp.Dispose()
        }
    }
    throw "Could not select an unused TCP and UDP test port in $maxAttempts attempts."
}

function Invoke-TestBandwidthInstance {
    param ([hashtable]$Parameters)

    # Peer endpoints refer to the selected port, so allow transient bind conflicts to clear in place.
    for ($attempt = 1; ; $attempt++) {
        try {
            Invoke-BandwidthTest @Parameters -NoDisplay
            return
        } catch {
            if ($attempt -ge 3 -or $_.Exception.Message -notmatch "^Can't listen on (?:UDP )?port \d+:") { throw }
            Start-Sleep -Milliseconds 50
        }
    }
}
