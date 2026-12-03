function Get-Iperf3InteropCases {
    foreach ($server in $false, $true) {
        $role = if ($server) { 'server' } else { 'client' }
        $forward = if ($server) { 'Receive' } else { 'Send' }
        $reverse = if ($server) { 'Send' } else { 'Receive' }
        @{
            Name = "iperf3 $role runs parallel TCP"
            Arguments = @{ ModuleServer = $server; Direction = $forward; ClientArgs = @('-t', '1', '-P', '2'); Record = !$server }
        }
        @{
            Name = "iperf3 $role runs reverse TCP"
            Arguments = @{ ModuleServer = $server; Direction = $reverse; ClientArgs = @('-t', '1', '-R') }
        }
        @{
            Name = "iperf3 $role runs parallel bidirectional TCP"
            Arguments = @{ ModuleServer = $server; Direction = 'Both'; ClientArgs = @('-t', '1', '--bidir', '-P', '2') }
        }
        @{
            Name = "iperf3 $role runs parallel UDP"
            Arguments = @{ ModuleServer = $server; Direction = $forward; ClientArgs = @('-u', '-t', '1', '-P', '2') }
        }
        @{
            Name = "iperf3 $role runs reverse UDP with 64-bit counters"
            Arguments = @{ ModuleServer = $server; Direction = $reverse; ClientArgs = @('-u', '-t', '1', '-R', '--udp-counters-64bit') }
        }
        @{
            Name = "iperf3 $role runs parallel bidirectional UDP"
            Arguments = @{ ModuleServer = $server; Direction = 'Both'; ClientArgs = @('-u', '-t', '1', '--bidir', '-P', '2') }
        }
    }
    @{
        Name = 'iperf3 client stops at the TCP byte limit'
        Arguments = @{ ModuleServer = $false; Direction = 'Send'; ClientArgs = @('-n', '64K'); ExpectedBytes = 64KB }
    }
    @{
        Name = 'iperf3 client stops at the TCP block limit'
        Arguments = @{ ModuleServer = $false; Direction = 'Send'; ClientArgs = @('-k', '16'); ExpectedBytes = 64KB }
    }
    @{
        Name = 'iperf3 server receives a block-limited TCP test'
        Arguments = @{ ModuleServer = $true; Direction = 'Receive'; ClientArgs = @('-k', '16') }
    }
    @{
        Name = 'iperf3 client connects over IPv6 and omits warmup'
        Arguments = @{ ModuleServer = $false; Direction = 'Send'; ClientArgs = @('-t', '1', '-O', '1', '-6'); Address = [ipaddress]::IPv6Loopback }
    }
    @{ Name = 'iperf3 Web UI reports the peer byte count'; Web = $true }
}

function Get-Iperf2InteropCases {
    foreach ($server in $false, $true) {
        $role = if ($server) { 'server' } else { 'client' }
        $forward = if ($server) { 'Receive' } else { 'Send' }
        $reverse = if ($server) { 'Send' } else { 'Receive' }
        @{
            Name = "iperf2 $role runs forward TCP"
            Arguments = @{ ModuleServer = $server; Direction = $forward; Options = @() }
        }
        @{
            Name = "iperf2 $role runs reverse TCP"
            Arguments = @{ ModuleServer = $server; Direction = $reverse; Options = @('-R') }
        }
        @{
            Name = "iperf2 $role runs full-duplex TCP"
            Arguments = @{ ModuleServer = $server; Direction = 'Both'; Options = @('--full-duplex') }
        }
        @{
            Name = "iperf2 $role uses concurrent TCP callbacks"
            Arguments = @{ ModuleServer = $server; Direction = 'Both'; Options = @('-d') }
        }
        @{
            Name = "iperf2 $role uses sequential TCP callbacks"
            Arguments = @{ ModuleServer = $server; Direction = 'Both'; Options = @('-r') }
        }
        @{
            Name = "iperf2 $role runs parallel TCP"
            Arguments = @{ ModuleServer = $server; Direction = $forward; Options = @('-P', '2') }
        }
        @{
            Name = "iperf2 $role runs forward UDP"
            Arguments = @{ ModuleServer = $server; Direction = $forward; Options = @('-u') }
        }
        @{
            Name = "iperf2 $role runs reverse UDP"
            Arguments = @{ ModuleServer = $server; Direction = $reverse; Options = @('-u', '-R') }
        }
        @{
            Name = "iperf2 $role runs full-duplex UDP"
            Arguments = @{ ModuleServer = $server; Direction = 'Both'; Options = @('-u', '--full-duplex') }
        }
        @{
            Name = "iperf2 $role runs multicast UDP"
            Arguments = @{ ModuleServer = $server; Direction = $forward; Options = @('-u', '-T', '0'); Multicast = $true }
        }
    }
}

function Get-BtestInteropCases {
    param ([switch]$ReferenceOneWayPaced)

    foreach ($server in $false, $true) {
        $role = if ($server) { 'server' } else { 'client' }
        foreach ($transport in 'TCP', 'UDP') {
            $udp = $transport -eq 'UDP'
            if (!$server -or $ReferenceOneWayPaced) {
                foreach ($direction in 'Send', 'Receive') {
                    @{
                        Name = "btest $role runs one-way $transport ($direction)"
                        Arguments = @{ ModuleServer = $server; Direction = $direction; Udp = $udp }
                    }
                }
            }
            @{
                Name = "btest $role runs bidirectional $transport"
                Arguments = @{ ModuleServer = $server; Direction = 'Both'; Udp = $udp }
            }
            $auth = if ($udp) { 'Ecsrp5' } else { 'Md5' }
            @{
                Name = "btest $role authenticates $transport with $auth"
                Arguments = @{ ModuleServer = $server; Direction = 'Both'; Udp = $udp; Auth = $auth }
            }
        }
    }
    @{
        Name = 'btest client opens two authenticated TCP connections to the reference server'
        Arguments = @{ ModuleServer = $false; Direction = 'Both'; Connections = 2; Auth = 'Ecsrp5' }
    }
    @{
        Name = 'btest server accepts two authenticated TCP connections'
        Arguments = @{ ModuleServer = $true; Direction = 'Both'; Connections = 2; Auth = 'Ecsrp5' }
    }
    @{
        Name = 'btest client sends on two UDP flows to the reference server'
        Arguments = @{ ModuleServer = $false; Direction = 'Send'; Udp = $true; Connections = 2 }
    }
    @{
        Name = 'btest server receives two UDP flows'
        Arguments = @{ ModuleServer = $true; Direction = 'Receive'; Udp = $true; Connections = 2 }
    }
    @{ Name = 'btest Web UI runs an authenticated test without echoing its password'; Web = $true }
}
