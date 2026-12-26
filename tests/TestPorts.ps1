$script:TestEphemeralPortRanges = $null

function Get-TestEphemeralPortRanges {
    if ($null -eq $script:TestEphemeralPortRanges) {
        $script:TestEphemeralPortRanges = @(
            if ($IsWindows) {
                foreach ($family in 'ipv4', 'ipv6') {
                    foreach ($transport in 'tcp', 'udp') {
                        $output = & netsh.exe interface $family show dynamicport $transport 2>$null
                        $fields = @($output | Select-String ':\s*(\d+)\s*$' | Select-Object -First 2)
                        if ($LASTEXITCODE -eq 0 -and $fields.Count -eq 2) {
                            $start = [int]$fields[0].Matches[0].Groups[1].Value
                            $count = [int]$fields[1].Matches[0].Groups[1].Value
                            @{ Start = $start; End = $start + $count - 1 }
                        } else {
                            @{ Start = 49152; End = 65535 }
                        }
                    }
                }
            } elseif ($IsLinux -and [IO.File]::Exists('/proc/sys/net/ipv4/ip_local_port_range')) {
                $range = [IO.File]::ReadAllText('/proc/sys/net/ipv4/ip_local_port_range').Trim() -split '\s+'
                @{ Start = [int]$range[0]; End = [int]$range[1] }
            } else {
                @{ Start = 30000; End = 65535 }
            }
        )
    }
    return $script:TestEphemeralPortRanges
}

function Get-TestPortRange {
    $next = 1024
    $available = @(
        foreach ($range in (Get-TestEphemeralPortRanges | Sort-Object { $_.Start })) {
            if ($range.Start -gt $next) { @{ Start = $next; End = $range.Start - 1 } }
            $next = [Math]::Max($next, $range.End + 1)
        }
        if ($next -le 65535) { @{ Start = $next; End = 65535 } }
    )
    $range = $available | Where-Object { $_.End - $_.Start -ge 1023 } | Select-Object -First 1
    # If the OS leaves no usable pool outside its ephemeral ranges, rely on the bind probe.
    if (-not $range) { return @{ Start = 20000; End = 29999 } }
    $end = if ($range.Start -le 28000) { [Math]::Min(29999, $range.End) } else { $range.End }
    return @{ Start = [Math]::Max($range.Start, $end - 9999); End = $end }
}

function Get-AvailableTestPort {
    param (
        [ipaddress]$Address = [ipaddress]::Loopback,
        [ValidateSet('Tcp', 'Udp', 'Both')][string]$Protocol = 'Tcp',
        [Collections.Generic.HashSet[int]]$UsedPorts
    )

    # Keep the verified ports away from ports the OS can assign automatically.
    $range = Get-TestPortRange
    $maxAttempts = 512
    for ($attempt = 1; $attempt -le $maxAttempts; $attempt++) {
        $port = Get-Random -Minimum $range.Start -Maximum ($range.End + 1)
        if ($null -ne $UsedPorts -and $UsedPorts.Contains($port)) { continue }
        $tcp = $udp = $null
        try {
            if ($Protocol -ne 'Udp') {
                $tcp = if ($Address -eq [ipaddress]::IPv6Any) { [Net.Sockets.TcpListener]::Create($port) }
                    else { [Net.Sockets.TcpListener]::new($Address, $port) }
                $tcp.ExclusiveAddressUse = $true
                $tcp.Start()
            }
            if ($Protocol -ne 'Tcp') {
                $udp = [Net.Sockets.UdpClient]::new($Address.AddressFamily)
                if ($Address -eq [ipaddress]::IPv6Any) { $udp.Client.DualMode = $true }
                $udp.ExclusiveAddressUse = $true
                $udp.Client.Bind([Net.IPEndPoint]::new($Address, $port))
            }
            if ($null -eq $UsedPorts -or $UsedPorts.Add($port)) { return $port }
        } catch [Net.Sockets.SocketException] {
            $code = $_.Exception.GetBaseException().SocketErrorCode
            if ($code -notin 'AddressAlreadyInUse', 'AccessDenied') { throw }
        } finally {
            if ($tcp) { $tcp.Stop() }
            if ($udp) { $udp.Dispose() }
        }
    }
    throw "Could not select an unused '$Protocol' test port on $Address in $($range.Start)-$($range.End) after $maxAttempts attempts."
}

function Get-TestDualProtocolPort {
    param ([Collections.Generic.HashSet[int]]$UsedPorts)

    $address = if ([Net.Sockets.Socket]::OSSupportsIPv6) { [ipaddress]::IPv6Any } else { [ipaddress]::Any }
    Get-AvailableTestPort -Address $address -Protocol Both -UsedPorts $UsedPorts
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
