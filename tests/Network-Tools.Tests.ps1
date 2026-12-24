BeforeAll {
    $modulePath = Join-Path $PSScriptRoot '../Network-Tools.psd1'
    $testAgentPath = Join-Path $PSScriptRoot 'SnmpTestAgent.ps1'
    Remove-Module Network-Tools -ErrorAction SilentlyContinue
    Import-Module $modulePath -Force
    . $testAgentPath
    $testPortsPath = Join-Path $PSScriptRoot 'TestPorts.ps1'
    . $testPortsPath
    function Send-PktmonTestFrame($Link, [byte[]]$Frame, [int16]$PacketType) {
        $type = $Link.GetType()
        $dataType = $type.GetNestedType('StreamData', [Reflection.BindingFlags]::NonPublic)
        $capture = $type.GetMethod('Capture', [Reflection.BindingFlags]'Instance, NonPublic')
        $metadataSize = 48
        $memory = [Runtime.InteropServices.Marshal]::AllocHGlobal($metadataSize + $Frame.Length)
        try {
            [Runtime.InteropServices.Marshal]::WriteInt16($memory, 14, $PacketType)
            [Runtime.InteropServices.Marshal]::Copy($Frame, 0, [IntPtr]::Add($memory, $metadataSize), $Frame.Length)
            $data = [Activator]::CreateInstance($dataType)
            $dataType.GetField('Data').SetValue($data, $memory)
            $dataType.GetField('DataSize').SetValue($data, [uint32]($metadataSize + $Frame.Length))
            $dataType.GetField('PacketOffset').SetValue($data, [uint32]$metadataSize)
            $dataType.GetField('PacketLength').SetValue($data, [uint32]$Frame.Length)
            $capture.Invoke($Link, @([IntPtr]::Zero, $data))
        } finally { [Runtime.InteropServices.Marshal]::FreeHGlobal($memory) }
    }
    # Keep the suite offline: no automatic vendor-list refresh, and a throwaway per-user cache folder.
    $script:savedAutoUpdateEnv = @{
        NETWORK_TOOLS_NO_AUTO_UPDATE = $env:NETWORK_TOOLS_NO_AUTO_UPDATE
        NETWORK_TOOLS_CACHE_DIR = $env:NETWORK_TOOLS_CACHE_DIR
        NETWORK_TOOLS_UPDATE_TTL_DAYS = $env:NETWORK_TOOLS_UPDATE_TTL_DAYS
    }
    $env:NETWORK_TOOLS_NO_AUTO_UPDATE = '1'
    $env:NETWORK_TOOLS_CACHE_DIR = Join-Path ([IO.Path]::GetTempPath()) "network-tools-suite-cache-$([guid]::NewGuid().ToString('N'))"
    $env:NETWORK_TOOLS_UPDATE_TTL_DAYS = $null
}

AfterAll {
    if ($env:NETWORK_TOOLS_CACHE_DIR -and (Test-Path -LiteralPath $env:NETWORK_TOOLS_CACHE_DIR)) {
        Remove-Item -LiteralPath $env:NETWORK_TOOLS_CACHE_DIR -Recurse -Force -ErrorAction SilentlyContinue
    }
    foreach ($name in $script:savedAutoUpdateEnv.Keys) { Set-Item -Path "Env:$name" -Value $script:savedAutoUpdateEnv[$name] -ErrorAction SilentlyContinue }
}

Describe 'Strict network input' -Tag 'StrictNetworkInput' {
    It 'rejects <Value> in the shared parser' -ForEach @(
        @{ Value = '10'; Message = '*not a valid IPv4 address*' }
        @{ Value = '1.2'; Message = '*not a valid IPv4 address*' }
        @{ Value = '999'; Message = '*not a valid IPv4 address*' }
        @{ Value = '10.1.258'; Message = '*not a valid IPv4 address*' }
        @{ Value = '0x7f.1'; Message = '*not a valid IPv4 address*' }
        @{ Value = 'example.0x7f.'; Message = '*not a valid IPv4 address*' }
        @{ Value = '010.0.0.1'; Message = '*Did you mean 10.0.0.1?*' }
        @{ Value = '192.168.001.010'; Message = '*Did you mean 192.168.1.10?*' }
        @{ Value = 'example..com'; Message = '*empty label*' }
        @{ Value = 'example.com..'; Message = '*empty label*' }
        @{ Value = ('a' * 64 + '.com'); Message = '*63 characters*' }
        @{ Value = ((('a' * 63 + '.') * 3) + ('a' * 62)); Message = '*253 characters*' }
        @{ Value = 'fe80::1%network-tools-no-such-interface'; Message = '*IPv6 scope ID*' }
        @{ Value = '::ffff:127.0.0.1%12'; Message = '*scope ID*IPv4-mapped*' }
        @{ Value = '::ffff:010.0.0.1'; Message = '*Did you mean ::ffff:10.0.0.1?*' }
    ) {
        InModuleScope Network-Tools -Parameters @{ Value = $Value; Message = $Message } {
            { ConvertTo-NetworkInput $Value -AllowHostname } | Should -Throw $Message
        }
    }

    It 'preserves literal IPv6 scopes and accepts digit-prefixed names and service labels' {
        InModuleScope Network-Tools {
            (ConvertTo-NetworkInput '192.168.1.10').ToString() | Should -Be '192.168.1.10'
            (ConvertTo-NetworkInput '[fe80::1%12]').ScopeId | Should -Be 12
            $adapter = [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
                Where-Object { $_.Supports([Net.NetworkInformation.NetworkInterfaceComponent]::IPv6) } |
                Select-Object -First 1
            if ($adapter) {
                (ConvertTo-NetworkInput "fe80::1%$($adapter.Name)").ScopeId |
                    Should -Be $adapter.GetIPProperties().GetIPv6Properties().Index
            }
            foreach ($name in '1password.com', '3com.com', '_dmarc.example.com', '_ldap._tcp.example.com', '10.in-addr.arpa') {
                ConvertTo-NetworkInput $name -AllowHostname | Should -BeNullOrEmpty
            }
            { ConvertTo-NetworkInput 'fe80::1%eth0' -NoScope } | Should -Throw '*scope ID*not supported*'
        }
    }

    It 'uses the same parser rules in each compiled assembly' {
        InModuleScope Network-Tools {
            $namespaces = (Initialize-DnsClient).Namespace, (Initialize-BandwidthTestEngine).Wire.Namespace,
                (Initialize-Tftp), (Initialize-TlsInspector)
            if ($PSVersionTable.PSVersion -ge [version]'7.1') {
                $namespaces += (Initialize-CertificateTools).Namespace
            }
            foreach ($namespace in $namespaces) {
                $parser = "$namespace.StrictNetworkInput" -as [type]
                $parser | Should -Not -BeNullOrEmpty
                foreach ($inputText in '10', '1.2', '999', '10.1.258', '0x7f.1') {
                    { $parser::Parse($inputText, 'Host', $true) } | Should -Throw '*not a valid IPv4 address*'
                }
                { $parser::Parse('010.0.0.1', 'Host', $true) } | Should -Throw '*Did you mean 10.0.0.1?*'
                { $parser::Parse('fe80::1%eth0', 'Host', $true, $false, $false) } | Should -Throw '*scope ID*not supported*'
                $parser::Parse('fe80::1%12', 'Host', $true).ScopeId | Should -Be 12
                $parser::Parse('1password.com', 'Host', $true) | Should -BeNullOrEmpty
            }
        }
    }

    It 'rejects shorthand before binding Send-Stimulus' {
        { Send-Stimulus -InterfaceIP '10' -Count 1 -DelayMs 0 -ErrorAction Stop } |
            Should -Throw '*not a valid IPv4 address*'
    }

    It 'rejects shorthand in a scan <Field>' -ForEach @(
        @{ Field = 'target'; Target = '127.1/32' }
        @{ Field = 'mask'; Target = '127.0.0.1 0xffffffff' }
    ) {
        Mock Get-NetworkScanHostRange -ModuleName Network-Tools { }
        { Invoke-NetworkScan -Target $Target } | Should -Throw '*not a valid IPv4 address*'
    }

    It 'suggests decimal input in the subnet calculator <Field>' -ForEach @(
        @{ Field = 'address'; Target = '192.168.001.010/24'; Suggestion = '*Did you mean 192.168.1.10?*' }
        @{ Field = 'mask'; Target = '192.168.1.10/255.255.255.000'; Suggestion = '*Did you mean 255.255.255.0?*' }
    ) {
        { Invoke-SubnetCalculator $Target } | Should -Throw $Suggestion
    }

    It 'rejects a shorthand TCP host even with DNS reporting enabled' {
        { Test-TcpPort '127.1' 1 -ResolveDns -Quiet -TimeoutMs 50 } |
            Should -Throw '*not a valid IPv4 address*'
    }

    It 'rejects a shorthand host before querying SNMP' {
        Mock Get-SnmpInterfaceInventory -ModuleName Network-Tools { throw 'Reached SNMP inventory' }
        { Get-SnmpInterface '127.1' -Community public } | Should -Throw '*not a valid IPv4 address*'
    }

    It 'rejects a shorthand host before starting bandwidth monitoring' {
        Mock Test-BandwidthMonitorTerminal -ModuleName Network-Tools { $true }
        Mock Get-SnmpInterfaceInventory -ModuleName Network-Tools { throw 'Reached SNMP inventory' }
        { Invoke-BandwidthMonitor '127.1' -Community public } | Should -Throw '*not a valid IPv4 address*'
    }

    It 'rejects an ambiguous SNMP IpAddress value' {
        InModuleScope Network-Tools {
            { ConvertTo-SnmpValueTlv -Type IpAddress -Value '010.0.0.1' } |
                Should -Throw '*Did you mean 10.0.0.1?*'
        }
    }

    It 'rejects a bandwidth test <Field> before opening sockets' -ForEach @(
        @{ Field = 'peer'; Options = @{ Peer = '127.1:1' }; Message = '*not a valid IPv4 address*' }
        @{ Field = 'bind address'; Options = @{ Peer = '127.0.0.1:1'; LocalAddress = '127.1' }; Message = '*not a valid IPv4 address*' }
        @{ Field = 'multicast group'; Options = @{ Multicast = '239.255.077.077' }; Message = '*Did you mean 239.255.77.77?*' }
    ) {
        Mock Initialize-BandwidthTestEngine -ModuleName Network-Tools { throw 'Reached bandwidth engine setup' }
        { Invoke-BandwidthTest @Options -NoPlot -NoDisplay } | Should -Throw $Message
    }

    It 'rejects a shorthand hostname in the bandwidth resolver' {
        InModuleScope Network-Tools {
            { Resolve-BandwidthTestAddress '127.1' } | Should -Throw '*not a valid IPv4 address*'
        }
    }

    It 'validates the interoperability <Protocol> <Option> address' -ForEach @(
        @{ Protocol = 'iperf3'; Option = '-B' }
        @{ Protocol = 'iperf2'; Option = '-c' }
        @{ Protocol = 'btest'; Option = '-B' }
        @{ Protocol = 'btest'; Option = '-c' }
    ) {
        { Invoke-BandwidthTest -Interop $Protocol -InteropArgs @($Option, '127.1') -NoPlot -NoDisplay -OutputPath $TestDrive } |
            Should -Throw '*not a valid IPv4 address*'
    }

    It 'rejects shorthand in an explicit or implicit reverse DNS query' -ForEach @(
        @{ Options = @{ Reverse = $true } }
        @{ Options = @{ Type = 'PTR' } }
        @{ Options = @{ Type = 'A' } }
    ) {
        { Invoke-DnsQuery '127.1' @Options -Server '127.0.0.1:1' -TimeoutMs 100 -NoUpdate } |
            Should -Throw '*not a valid IPv4 address*'
    }

    It 'uses literal PTR owners and reverses only strict address literals' {
        InModuleScope Network-Tools {
            $client = Initialize-DnsClient
            foreach ($name in '_dmarc.example.com', '_ldap._tcp.example.com', '10.in-addr.arpa', '1password.com', '3com.com') {
                (Get-DnsQuestions $client $name PTR).Name | Should -Be "$name."
            }
            (Get-DnsQuestions $client '192.0.2.10' PTR).Name | Should -Be '10.2.0.192.in-addr.arpa.'
            (Get-DnsQuestions $client '::1' PTR).Name | Should -Match '^1\.(0\.){31}ip6\.arpa\.$'
        }
    }

    It 'rejects a shorthand DNS resolver in <Source>' -ForEach @(
        @{ Source = '127.1' }
        @{ Source = '127.1:1' }
        @{ Source = 'https://127.1:1/dns-query' }
    ) {
        { Invoke-DnsQuery example.test A -Server $Source -TimeoutMs 100 -NoUpdate } |
            Should -Throw '*not a valid IPv4 address*'
    }

    It 'validates direct DNS endpoints and authored zone addresses before starting the DNS listener' {
        Mock Start-DnsServerListener -ModuleName Network-Tools { throw 'Reached DNS listener' }
        { Invoke-DnsServer -Mode Authoritative -ListenAddress '127.1' } | Should -Throw '*not a valid IPv4 address*'
        { Invoke-DnsServer -Mode Forward -Forwarder '127.1:53' } | Should -Throw '*not a valid IPv4 address*'
        $zone = Join-Path $TestDrive 'strict.zone'
        Set-Content -LiteralPath $zone -Value 'test.example. IN A 192.168.001.010'
        { Invoke-DnsServer -Mode Authoritative -ZoneFile $zone } | Should -Throw '*Did you mean 192.168.1.10?*'
    }

    It 'rejects an ambiguous DHCP pool address before opening the packet listener' {
        Mock Get-DhcpAdapters -ModuleName Network-Tools {
            $adapter = [pscustomobject]@{ Id = 'Fixture'; Name = 'Fixture'; UnicastAddresses = @([pscustomobject]@{
                Address = [Net.IPAddress]::Parse('192.168.1.1'); PrefixLength = 24
            }) }
            $adapter | Add-Member ScriptMethod GetIPProperties { $this } -PassThru
        }
        { Invoke-DhcpServer -InterfaceName Fixture -PoolStart '192.168.001.010' -PoolEnd '192.168.1.15' } |
            Should -Throw '*Did you mean 192.168.1.10?*'
    }

    It 'uses the strict C# parser for reverse DNS' {
        InModuleScope Network-Tools {
            $client = Initialize-DnsClient
            { $client::ReverseName('192.168.001.010') } | Should -Throw '*Did you mean 192.168.1.10?*'
            { $client::ReverseName('fe80::1%12') } | Should -Throw '*scope ID*not supported*'
        }
    }

    It 'rejects shorthand in the TFTP client' {
        { Invoke-TftpClient '127.1' get missing (Join-Path $TestDrive 'download') -Port 1 -Retries 0 -TimeoutMs 100 } |
            Should -Throw '*not a valid IPv4 address*'
    }

    It 'rejects a shorthand TFTP bind address' {
        $cancel = [Threading.CancellationTokenSource]::new()
        try {
            $cancel.Cancel()
            { Start-TftpServer -Path $TestDrive -LocalAddress '127.1' -Port 0 -StopToken $cancel.Token } |
                Should -Throw '*not a valid IPv4 address*'
        } finally { $cancel.Dispose() }
    }

    It 'rejects shorthand in the TLS <Field>' -ForEach @(
        @{ Field = 'host'; Options = @{ ComputerName = 'https://127.1:1/' } }
        @{ Field = 'server name'; Options = @{ ComputerName = '127.0.0.1'; ServerName = '127.1'; Port = 1 } }
    ) {
        { Get-TlsCertificate @Options -TimeoutMs 100 } | Should -Throw '*not a valid IPv4 address*'
    }

    It 'passes the scoped IPv6 TLS endpoint through to the local connection' {
        Mock Get-TlsInspectorLocalView -ModuleName Network-Tools { }
        $result = Get-TlsCertificate '[fe80::1%12]:8443'
        $result.ComputerName | Should -Be 'fe80::1%12'
        $result.ServerName | Should -Be 'fe80::1'
        { Get-TlsCertificate '127.0.0.1' -ServerName 'fe80::1%12' } | Should -Throw '*scope ID*not supported*'
    }
}

Describe 'Invoke-SubnetCalculator' {
    It 'calculates addresses, masks, and notations for a /30' {
        $result = Invoke-SubnetCalculator '192.0.2.5/30'

        $result.IPAddress | Should -Be '192.0.2.5'
        $result.Cidr | Should -Be '192.0.2.4/30'
        $result.NetworkAddress | Should -Be '192.0.2.4'
        $result.FirstUsableAddress | Should -Be '192.0.2.5'
        $result.LastUsableAddress | Should -Be '192.0.2.6'
        $result.BroadcastAddress | Should -Be '192.0.2.7'
        $result.TotalAddresses | Should -Be 4
        $result.UsableHostCount | Should -Be 2
        $result.SubnetMask | Should -Be '255.255.255.252'
        $result.WildcardMask | Should -Be '0.0.0.3'
        $result.PrefixLength | Should -Be 30
        $result.BinarySubnetMask | Should -Be '11111111.11111111.11111111.11111100'
        $result.AddressClass | Should -Be 'C'
        $result.AddressType | Should -Be 'Documentation (192.0.2.0/24)'
        $result.BinaryAddress | Should -Be '11000000.00000000.00000010.00000101'
        $result.IntegerAddress | Should -Be 3221225989
        $result.HexAddress | Should -Be '0xc0000205'
        $result.ReverseDnsName | Should -Be '5.2.0.192.in-addr.arpa'
        $result.PSObject.Properties.Name | Should -Not -Contain 'Subnets'
        $result.PSObject.Properties.Name | Should -Not -Contain 'Hosts'
    }

    It 'formats valid IPv4-mapped and 6to4 addresses' {
        $result = Invoke-SubnetCalculator '192.0.2.5/30'

        $result.IPv4MappedAddress | Should -Be '::ffff:192.0.2.5'
        $result.SixToFourPrefix | Should -Be '2002:c000:205::/48'
        [ipaddress]::Parse($result.IPv4MappedAddress).AddressFamily | Should -Be 'InterNetworkV6'
        [ipaddress]::Parse($result.SixToFourPrefix.Split('/')[0]).AddressFamily | Should -Be 'InterNetworkV6'
    }

    It 'accepts the prefix as CIDR notation, -PrefixLength, or -SubnetMask' {
        (Invoke-SubnetCalculator '10.1.2.3' -PrefixLength 20).Cidr | Should -Be '10.1.0.0/20'
        (Invoke-SubnetCalculator '10.1.2.3' -SubnetMask '255.255.240.0').Cidr | Should -Be '10.1.0.0/20'
        (Invoke-SubnetCalculator '10.1.2.3/20' -PrefixLength 20 -SubnetMask '255.255.240.0').Cidr | Should -Be '10.1.0.0/20'
        @('10.0.0.5/8', '172.16.5.130/25' | Invoke-SubnetCalculator).Cidr | Should -Be @('10.0.0.0/8', '172.16.5.128/25')
    }

    It 'accepts an address and dotted mask in one value' {
        (Invoke-SubnetCalculator '10.1.2.3/255.255.240.0').Cidr | Should -Be '10.1.0.0/20'
        (Invoke-SubnetCalculator '10.1.2.3 255.255.240.0').Cidr | Should -Be '10.1.0.0/20'
        (Invoke-SubnetCalculator '10.1.2.3/0.0.0.0').Cidr | Should -Be '0.0.0.0/0'
        (Invoke-SubnetCalculator '10.1.2.3/255.255.255.255').Cidr | Should -Be '10.1.2.3/32'
        { Invoke-SubnetCalculator '10.1.2.3/255.0.255.0' } | Should -Throw '*not a valid subnet mask*'
        { Invoke-SubnetCalculator '10.1.2.3/255.255.240.0' -PrefixLength 24 } | Should -Throw '*conflict*/20*/24*'
    }

    It 'rejects a missing, conflicting, or invalid prefix' {
        { Invoke-SubnetCalculator '10.1.2.3' } | Should -Throw '*Specify a prefix length*'
        { Invoke-SubnetCalculator '10.1.2.3/24' -PrefixLength 16 } | Should -Throw '*conflict*/24*/16*'
        { Invoke-SubnetCalculator '10.1.2.3' -PrefixLength 24 -SubnetMask '255.255.0.0' } | Should -Throw '*conflict*'
        { Invoke-SubnetCalculator '10.1.2.3' -SubnetMask '255.0.255.0' } | Should -Throw '*not a valid subnet mask*'
        { Invoke-SubnetCalculator '10.1.2.3/33' } | Should -Throw '*Invalid prefix length*'
        { Invoke-SubnetCalculator '256.1.1.1/24' } | Should -Throw '*not a valid IPv4 address*'
        { Invoke-SubnetCalculator '10.1.2/24' } | Should -Throw '*not a valid IPv4 address*'
    }

    It 'treats /31 as a point-to-point link and /32 as one host' {
        $link = Invoke-SubnetCalculator '10.0.0.1/31' -ShowAllHosts
        $link.BroadcastAddress | Should -BeNullOrEmpty
        $link.UsableHostCount | Should -Be 2
        $link.Hosts | Should -Be @('10.0.0.0', '10.0.0.1')

        $single = Invoke-SubnetCalculator '10.0.0.9/32' -ShowAllHosts
        $single.BroadcastAddress | Should -BeNullOrEmpty
        $single.UsableHostCount | Should -Be 1
        $single.FirstUsableAddress | Should -Be '10.0.0.9'
        @($single.Hosts) | Should -Be @('10.0.0.9')
    }

    It 'covers the whole address space at /0' {
        $result = Invoke-SubnetCalculator '198.51.100.1/0' -ShowAllNetworks

        $result.Cidr | Should -Be '0.0.0.0/0'
        $result.TotalAddresses | Should -Be 4294967296
        $result.UsableHostCount | Should -Be 4294967294
        $result.WildcardMask | Should -Be '255.255.255.255'
        $result.SubnetParent | Should -Be '0.0.0.0/0'
        @($result.Subnets).Count | Should -Be 1
    }

    It 'classifies special-purpose addresses' -ForEach @(
        @{ Address = '10.9.8.7'; Type = 'Private (10.0.0.0/8)' }
        @{ Address = '172.31.0.1'; Type = 'Private (172.16.0.0/12)' }
        @{ Address = '172.32.0.1'; Type = 'Public' }
        @{ Address = '100.64.0.1'; Type = 'Shared address space (100.64.0.0/10)' }
        @{ Address = '169.254.1.1'; Type = 'Link-local (169.254.0.0/16)' }
        @{ Address = '127.0.0.1'; Type = 'Loopback (127.0.0.0/8)' }
        @{ Address = '203.0.113.9'; Type = 'Documentation (203.0.113.0/24)' }
        @{ Address = '198.19.0.1'; Type = 'Benchmarking (198.18.0.0/15)' }
        @{ Address = '239.1.1.1'; Type = 'Multicast (224.0.0.0/4)' }
        @{ Address = '250.0.0.1'; Type = 'Reserved (240.0.0.0/4)' }
        @{ Address = '255.255.255.255'; Type = 'Limited broadcast (255.255.255.255/32)' }
        @{ Address = '8.8.8.8'; Type = 'Public' }
    ) {
        (Invoke-SubnetCalculator $Address -PrefixLength 32).AddressType | Should -Be $Type
    }

    It 'lists networks of the same size within the enclosing octet block' -ForEach @(
        @{ Address = '192.0.2.5/30'; Parent = '192.0.2.0/24'; Count = 64; Second = '192.0.2.4/30' }
        @{ Address = '192.0.2.5/24'; Parent = '192.0.0.0/16'; Count = 256; Second = '192.0.1.0/24' }
        @{ Address = '10.1.2.3/23'; Parent = '10.1.0.0/16'; Count = 128; Second = '10.1.2.0/23' }
        @{ Address = '10.1.2.3/16'; Parent = '10.0.0.0/8'; Count = 256; Second = '10.1.0.0/16' }
        @{ Address = '10.1.2.3/1'; Parent = '0.0.0.0/0'; Count = 2; Second = '128.0.0.0/1' }
    ) {
        $result = Invoke-SubnetCalculator $Address -ShowAllNetworks

        $result.SubnetParent | Should -Be $Parent
        $result.Subnets.Count | Should -Be $Count
        $result.Subnets[1].Cidr | Should -Be $Second
        $result.Subnets.Cidr | Should -Contain $result.Cidr
    }

    It 'lists usable hosts up to a /16 and refuses larger networks' {
        $small = Invoke-SubnetCalculator '172.16.5.130' -SubnetMask '255.255.255.128' -ShowAllHosts
        $small.Hosts.Count | Should -Be 126
        $small.Hosts[0] | Should -Be '172.16.5.129'
        $small.Hosts[-1] | Should -Be '172.16.5.254'

        $largest = Invoke-SubnetCalculator '10.9.0.1/16' -ShowAllHosts
        $largest.Hosts.Count | Should -Be 65534
        $largest.Hosts[-1] | Should -Be '10.9.255.254'

        { Invoke-SubnetCalculator '10.0.0.1/15' -ShowAllHosts } | Should -Throw '*65,536*10.0.0.0/15*131,070*'
    }
}

Describe 'Send-Stimulus' {
    It 'supports selecting a local source port' {
        $result = Send-Stimulus -InterfaceIP '127.0.0.1' -LocalPort 45000 -Count 1 -DelayMs 0

        $result.LocalPort | Should -Be 45000
    }

    It 'reports the assigned local source port when LocalPort is zero' {
        $result = Send-Stimulus -InterfaceIP '127.0.0.1' -LocalPort 0 -Count 1 -DelayMs 0

        $result.LocalPort | Should -BeGreaterThan 0
    }

    It 'lists local IPv4 addresses when the interface address is not assigned' {
        $output = @(Send-Stimulus -InterfaceIP '192.0.2.1' -Count 3 -DelayMs 0 -ErrorAction Continue 2>&1)

        $output.Count | Should -Be 1
        $output[0] | Should -BeOfType ([System.Management.Automation.ErrorRecord])
        $output[0].ToString() | Should -Match "'192\.0\.2\.1' is not assigned as an IPv4 address to any local interface"
        $output[0].ToString() | Should -Match 'Choose a local IPv4 address for -InterfaceIP from .*127\.0\.0\.1'
    }

    It 'reports zero frames on bind failure and preserves the socket exception' {
        $listener = [System.Net.Sockets.UdpClient]::new([System.Net.IPEndPoint]::new([ipaddress]::Loopback, 0))
        try {
            $port = $listener.Client.LocalEndPoint.Port
            $output = @(Send-Stimulus -InterfaceIP '127.0.0.1' -LocalPort $port -Count 3 -DelayMs 0 -ErrorAction Continue 2>&1)
        }
        finally {
            $listener.Dispose()
        }

        $output.Count | Should -Be 1
        $output[0] | Should -BeOfType ([System.Management.Automation.ErrorRecord])
        $output[0].ToString() | Should -Match '0 of 3 frames'
        $output[0].Exception.InnerException | Should -BeOfType ([System.Net.Sockets.SocketException])
    }

    It 'does not silently substitute another port when the requested UDP port is in use' {
        $holder = [System.Net.Sockets.UdpClient]::new()
        try {
            $holder.ExclusiveAddressUse = $true
            $holder.Client.Bind([System.Net.IPEndPoint]::new([ipaddress]::Loopback, 0))
            $port = $holder.Client.LocalEndPoint.Port
            $output = @(Send-Stimulus -InterfaceIP '127.0.0.1' -LocalPort $port -Count 1 -DelayMs 0 -ErrorAction Continue 2>&1)

            $output.Count | Should -Be 1
            $output[0] | Should -BeOfType ([System.Management.Automation.ErrorRecord])
            $output[0].Exception.InnerException | Should -BeOfType ([System.Net.Sockets.SocketException])
            $output[0].ToString() | Should -Match '0 of 1 frames'
        }
        finally {
            $holder.Dispose()
        }
    }

    It 'reports the frames sent before an interruption between sends' {
        Mock Start-Sleep -ModuleName Network-Tools { throw 'Stimulus delay interrupted' }

        $output = @(Send-Stimulus -InterfaceIP '127.0.0.1' -Count 3 -DelayMs 1 -ErrorAction Continue 2>&1)

        $output.Count | Should -Be 1
        $output[0].ToString() | Should -Match '1 of 3 frames'
    }

    It 'validates LocalPort lower bound' {
        $thrown = $false
        try {
            Send-Stimulus -InterfaceIP '127.0.0.1' -LocalPort -1 -Count 1 -DelayMs 0 -ErrorAction Stop | Out-Null
        }
        catch {
            $thrown = $true
        }

        $thrown | Should -Be $true
    }

    It 'validates LocalPort upper bound' {
        $thrown = $false
        try {
            Send-Stimulus -InterfaceIP '127.0.0.1' -LocalPort 70000 -Count 1 -DelayMs 0 -ErrorAction Stop | Out-Null
        }
        catch {
            $thrown = $true
        }

        $thrown | Should -Be $true
    }

    It 'validates Count lower bound' {
        $thrown = $false
        try {
            Send-Stimulus -InterfaceIP '127.0.0.1' -Count 0 -DelayMs 0 -ErrorAction Stop | Out-Null
        }
        catch {
            $thrown = $true
        }

        $thrown | Should -Be $true
    }

    It 'validates DelayMs lower bound' {
        $thrown = $false
        try {
            Send-Stimulus -InterfaceIP '127.0.0.1' -Count 1 -DelayMs -1 -ErrorAction Stop | Out-Null
        }
        catch {
            $thrown = $true
        }

        $thrown | Should -Be $true
    }

    It 'emits a non-terminating error on invalid interface input' {
        $errorRecords = @()
        $result = Send-Stimulus -InterfaceIP 'not-an-ip' -Count 1 -DelayMs 0 -ErrorAction SilentlyContinue -ErrorVariable +errorRecords

        $result | Should -BeNullOrEmpty
        $errorRecords.Count | Should -BeGreaterThan 0
    }
}

Describe 'Invoke-NetworkScan' -Tag 'NetworkScan' {
    BeforeEach {
        Mock Get-NetworkScanInterface -ModuleName Network-Tools { throw 'Supply a scan interface fixture.' }
        Mock Invoke-NetworkScanProbe -ModuleName Network-Tools {
            if ($Addresses -contains '127.0.0.1') {
                [PSCustomObject]@{ IPAddress = '127.0.0.1'; LatencyMs = 0 }
            }
        }

        Mock New-NetworkScanLookupReader -ModuleName Network-Tools {
            $reader = [pscustomobject]@{ Kind = $Kind }
            Add-Member -InputObject $reader -MemberType ScriptMethod -Name BeginInvoke -Value {
                $polls = if ($this.Kind -eq 'Arp') { 3 } else { 0 }
                $job = [pscustomobject]@{ Polls = $polls }
                Add-Member -InputObject $job -MemberType ScriptProperty -Name IsCompleted -Value {
                    $this.Polls--
                    $this.Polls -lt 0
                }
                $job
            }
            Add-Member -InputObject $reader -MemberType ScriptMethod -Name Dispose -Value {}
            $reader
        }
        Mock Receive-NetworkScanLookup -ModuleName Network-Tools -ParameterFilter { $Reader.Kind -eq 'Arp' } {
            @{ '127.0.0.1' = '00:11:22:33:44:55' }
        }
        Mock Receive-NetworkScanLookup -ModuleName Network-Tools -ParameterFilter { $Reader.Kind -eq 'Oui' } {
            [pscustomobject]@{ Map = @{ '001122' = 'Contoso Ltd' }; OrderedPrefixLengths = @(6) }
        }
    }

    It 'gets each local IPv4 MAC address from the interface that owns it' {
        InModuleScope Network-Tools {
            $fixtures = @(
                @{ Status = 'Up'; Type = 'Ethernet'; Mac = '001122334455'; Addresses = @('192.0.2.4','192.0.2.5','2001:db8::1') }
                @{ Status = 'Up'; Type = 'Wireless80211'; Mac = '001122334466'; Addresses = @('198.51.100.3') }
                @{ Status = 'Up'; Type = 'Loopback'; Mac = '001122334477'; Addresses = @('127.0.0.1') }
                @{ Status = 'Down'; Type = 'Ethernet'; Mac = '001122334488'; Addresses = @('192.0.2.6') }
                @{ Status = 'Up'; Type = 'Tunnel'; Mac = '000000000000'; Addresses = @('192.0.2.7') }
            )
            $adapters = foreach ($fixture in $fixtures) {
                $adapter = [pscustomobject]@{
                    OperationalStatus = $fixture.Status
                    NetworkInterfaceType = $fixture.Type
                    PhysicalAddress = [Net.NetworkInformation.PhysicalAddress]::Parse($fixture.Mac)
                    UnicastAddresses = @($fixture.Addresses | ForEach-Object { [pscustomobject]@{ Address = [ipaddress]$_ } })
                }
                Add-Member -InputObject $adapter -MemberType ScriptMethod -Name GetPhysicalAddress -Value { $this.PhysicalAddress }
                Add-Member -InputObject $adapter -MemberType ScriptMethod -Name GetIPProperties -Value { $this } -PassThru
            }

            $macs = Get-NetworkScanLocalMacTable -Adapters $adapters
            $macs.Count | Should -Be 3
            $macs['192.0.2.4'] | Should -BeExactly '00:11:22:33:44:55'
            $macs['192.0.2.5'] | Should -BeExactly '00:11:22:33:44:55'
            $macs['198.51.100.3'] | Should -BeExactly '00:11:22:33:44:66'
        }
    }

    It 'uses the platform probe limit of <ProbeLimit> when no explicit throttle is supplied' -TestCases @(
        @{ ProbeLimit = 1024 }
        @{ ProbeLimit = 256 }
    ) {
        param($ProbeLimit)
        Mock Get-NetworkScanDefaultThrottleLimit -ModuleName Network-Tools { $ProbeLimit }
        $result = @(Invoke-NetworkScan -Target '127.0.0.0/30')

        $result.Count | Should -Be 1
        Should -Invoke Invoke-NetworkScanProbe -ModuleName Network-Tools -Times 1 -Exactly -ParameterFilter {
            $ThrottleLimit -eq $ProbeLimit -and $TimeoutMs -eq 300
        }
    }

    It 'scans the union of usable host ranges from active IPv4 interfaces' {
        Mock Get-NetworkScanInterface -ModuleName Network-Tools {
            $interfaces = @(
                @{ Status = 'Up'; Type = 'Ethernet'; Addresses = @('192.0.2.3/29', '192.0.2.5/30', '192.0.2.6/31', '::1/64', '192.0.2.99/0') }
                @{ Status = 'Up'; Type = 'Wireless80211'; Addresses = @('192.0.2.2/29', '198.51.100.66/30', '198.51.100.1/32', '0.0.0.0/24', '127.0.0.1/24', '224.0.0.1/24') }
                @{ Status = 'Down'; Type = 'Ethernet'; Addresses = @('203.0.113.1/30') }
                @{ Status = 'Up'; Type = 'Loopback'; Addresses = @('203.0.113.5/30') }
            )
            foreach ($fixture in $interfaces) {
                $adapter = [pscustomobject]@{
                    OperationalStatus = $fixture.Status
                    NetworkInterfaceType = $fixture.Type
                    UnicastAddresses = @(
                        foreach ($cidr in $fixture.Addresses) {
                            $address, $prefix = $cidr.Split('/')
                            [pscustomobject]@{ Address = [ipaddress]$address; PrefixLength = [int]$prefix }
                        }
                    )
                }
                Add-Member -InputObject $adapter -MemberType ScriptMethod -Name GetIPProperties -Value { $this } -PassThru
            }
        }
        Mock Invoke-NetworkScanProbe -ModuleName Network-Tools {
            [pscustomobject]@{ IPAddress = '192.0.2.3'; LatencyMs = 1 }
        }
        Mock Receive-NetworkScanLookup -ModuleName Network-Tools -ParameterFilter { $Reader.Kind -eq 'Arp' } { @{ '192.0.2.3' = '00:11:22:33:44:55' } }

        $result = @(Invoke-NetworkScan -TimeoutMs 25 -ThrottleLimit 3)
        $result.Count | Should -Be 1
        $result[0].IPAddress | Should -Be '192.0.2.3'
        $result[0].PSObject.TypeNames[0] | Should -Be 'NetworkTools.ScanResult'
        Should -Invoke Invoke-NetworkScanProbe -ModuleName Network-Tools -Times 1 -Exactly -ParameterFilter {
            $TimeoutMs -eq 25 -and $ThrottleLimit -eq 3 -and
                ($Addresses -join ',') -eq '192.0.2.1,192.0.2.2,192.0.2.3,192.0.2.4,192.0.2.5,192.0.2.6,192.0.2.7,198.51.100.65,198.51.100.66'
        }
    }

    It 'warns and returns no hosts when discovery finds no subnet for <Name>' -TestCases @(
        @{ Name = 'an omitted target'; ScanArguments = @{} }
        @{ Name = 'a blank target'; ScanArguments = @{ Target = '  ' } }
    ) {
        param ($ScanArguments)
        Mock Get-NetworkScanInterface -ModuleName Network-Tools {}

        $result = @(Invoke-NetworkScan @ScanArguments -WarningAction SilentlyContinue -WarningVariable warnings)
        $result.Count | Should -Be 0
        ($warnings -join ' ') | Should -Match 'No eligible attached IPv4 subnet'
        Should -Invoke Invoke-NetworkScanProbe -ModuleName Network-Tools -Times 0 -Exactly
        Should -Invoke New-NetworkScanLookupReader -ModuleName Network-Tools -Times 0 -Exactly
    }

    It 'accepts an explicit mask with <Name> without discovering subnets' -TestCases @(
        @{ Name = 'a space'; Target = '127.0.0.1 255.255.255.252' }
        @{ Name = 'a comma'; Target = '127.0.0.1,255.255.255.252' }
        @{ Name = 'a comma and a space'; Target = '127.0.0.1, 255.255.255.252' }
    ) {
        param ($Target)
        $result = @(Invoke-NetworkScan $Target -ThrottleLimit 4)
        $result.Count | Should -Be 1
        $result[0].IPAddress | Should -Be '127.0.0.1'
        Should -Invoke Get-NetworkScanInterface -ModuleName Network-Tools -Times 0 -Exactly
    }

    It 'uses the local /22 for larger attached subnets and deduplicates overlaps' {
        Mock Get-NetworkScanInterface -ModuleName Network-Tools {
            $adapter = [pscustomobject]@{
                OperationalStatus = 'Up'
                NetworkInterfaceType = 'Tunnel'
                UnicastAddresses = @(
                    [pscustomobject]@{ Address = [ipaddress]'10.10.5.23'; PrefixLength = 8 }
                    [pscustomobject]@{ Address = [ipaddress]'10.10.6.23'; PrefixLength = 16 }
                )
            }
            Add-Member -InputObject $adapter -MemberType ScriptMethod -Name GetIPProperties -Value { $this } -PassThru
        }

        Invoke-NetworkScan | Out-Null
        Should -Invoke Invoke-NetworkScanProbe -ModuleName Network-Tools -Times 1 -Exactly
        Should -Invoke Invoke-NetworkScanProbe -ModuleName Network-Tools -Times 1 -Exactly -ParameterFilter {
            $Addresses.Count -eq 1024 -and $Addresses[0] -eq '10.10.4.0' -and $Addresses[-1] -eq '10.10.7.255' -and
                $Addresses -contains '10.10.5.23' -and $Addresses -contains '10.10.6.23'
        }
    }

    It 'scans the expected endpoints on <Name>' -TestCases @(
        @{ Name = 'an Ethernet /22'; LinkType = 'Ethernet'; Address = '10.10.5.23'; Prefix = 22; Count = 1022; First = '10.10.4.1'; Last = '10.10.7.254' }
        @{ Name = 'a /22 inside an Ethernet subnet'; LinkType = 'Ethernet'; Address = '10.10.5.23'; Prefix = 16; Count = 1024; First = '10.10.4.0'; Last = '10.10.7.255' }
        @{ Name = 'the first /22 of an Ethernet subnet'; LinkType = 'FastEthernetT'; Address = '10.10.1.23'; Prefix = 16; Count = 1023; First = '10.10.0.1'; Last = '10.10.3.255' }
        @{ Name = 'the last /22 of an Ethernet subnet'; LinkType = 'GigabitEthernet'; Address = '10.10.253.23'; Prefix = 16; Count = 1023; First = '10.10.252.0'; Last = '10.10.255.254' }
        @{ Name = 'a tunnel /30'; LinkType = 'Tunnel'; Address = '10.10.5.23'; Prefix = 30; Count = 4; First = '10.10.5.20'; Last = '10.10.5.23' }
        @{ Name = 'a PPP /31'; LinkType = 'Ppp'; Address = '10.10.5.23'; Prefix = 31; Count = 2; First = '10.10.5.22'; Last = '10.10.5.23' }
        @{ Name = 'a PPP /32'; LinkType = 'Ppp'; Address = '10.10.5.23'; Prefix = 32; Count = 1; First = '10.10.5.23'; Last = '10.10.5.23' }
        @{ Name = 'a tunnel /32'; LinkType = 'Tunnel'; Address = '10.10.5.24'; Prefix = 32; Count = 1; First = '10.10.5.24'; Last = '10.10.5.24' }
    ) {
        param ($LinkType, $Address, $Prefix, $Count, $First, $Last)
        $adapter = [pscustomobject]@{
            OperationalStatus = 'Up'
            NetworkInterfaceType = [System.Net.NetworkInformation.NetworkInterfaceType]$LinkType
            UnicastAddresses = @([pscustomobject]@{ Address = [ipaddress]$Address; PrefixLength = $Prefix })
        }
        Add-Member -InputObject $adapter -MemberType ScriptMethod -Name GetIPProperties -Value { $this }
        Mock Get-NetworkScanInterface -ModuleName Network-Tools { $adapter }

        Invoke-NetworkScan | Out-Null
        Should -Invoke Invoke-NetworkScanProbe -ModuleName Network-Tools -Times 1 -Exactly -ParameterFilter {
            $Addresses.Count -eq $Count -and $Addresses[0] -eq $First -and $Addresses[-1] -eq $Last
        }
    }

    It 'scans the attached APIPA /22 and warns that the /16 was limited' {
        $adapter = [pscustomobject]@{
            OperationalStatus = 'Up'
            NetworkInterfaceType = 'Ethernet'
            UnicastAddresses = @([pscustomobject]@{ Address = [ipaddress]'169.254.10.5'; PrefixLength = 16 })
        }
        Add-Member -InputObject $adapter -MemberType ScriptMethod -Name GetIPProperties -Value { $this }
        Mock Get-NetworkScanInterface -ModuleName Network-Tools { $adapter }

        Invoke-NetworkScan -WarningAction SilentlyContinue -WarningVariable warnings | Out-Null
        @($warnings).Count | Should -Be 1
        $warnings[0].Message | Should -Match 'Automatic scan limited larger attached IPv4 subnets to /22'
        Should -Invoke Invoke-NetworkScanProbe -ModuleName Network-Tools -Times 1 -Exactly -ParameterFilter {
            $Addresses.Count -eq 1024 -and $Addresses[0] -eq '169.254.8.0' -and $Addresses[-1] -eq '169.254.11.255'
        }

        $web = @(Invoke-NetworkScan -StreamLookups -WarningAction SilentlyContinue -WarningVariable webWarnings)
        $web.Count | Should -Be 1
        $web[0].PSObject.TypeNames[0] | Should -BeExactly 'NetworkTools.ScanLimits'
        $web[0].PrefixCapped | Should -BeTrue
        $web[0].TotalCapped | Should -BeFalse
        $webWarnings | Should -BeNullOrEmpty
    }

    It 'caps automatic discovery across <SubnetCount> subnets after deduplication' -TestCases @(
        @{ SubnetCount = 2; ExpectedCount = 2048; Last = '10.10.7.255'; Limited = $false }
        @{ SubnetCount = 4; ExpectedCount = 4096; Last = '10.10.15.255'; Limited = $false }
        @{ SubnetCount = 5; ExpectedCount = 4096; Last = '10.10.15.255'; Limited = $true }
    ) {
        param ($SubnetCount, $ExpectedCount, $Last, $Limited)
        Mock Get-NetworkScanInterface -ModuleName Network-Tools {
            foreach ($i in @((0..($SubnetCount - 1)) + 0)) {
                $adapter = [pscustomobject]@{
                    OperationalStatus = 'Up'
                    NetworkInterfaceType = 'Tunnel'
                    UnicastAddresses = @([pscustomobject]@{
                        Address = [ipaddress]"10.10.$(4 * $i + 1).23"
                        PrefixLength = 22
                    })
                }
                Add-Member -InputObject $adapter -MemberType ScriptMethod -Name GetIPProperties -Value { $this } -PassThru
            }
        }

        Invoke-NetworkScan -WarningAction SilentlyContinue -WarningVariable warnings | Out-Null
        [bool]($warnings -match '4,096 unique IPv4 addresses') | Should -Be $Limited
        Should -Invoke Invoke-NetworkScanProbe -ModuleName Network-Tools -Times 1 -Exactly -ParameterFilter {
            $Addresses.Count -eq $ExpectedCount -and $Addresses[0] -eq '10.10.0.0' -and $Addresses[-1] -eq $Last -and
                @($Addresses | Sort-Object -Unique).Count -eq $ExpectedCount
        }

        $web = @(Invoke-NetworkScan -StreamLookups -WarningAction SilentlyContinue -WarningVariable webWarnings)
        if ($Limited) {
            $web.Count | Should -Be 1
            $web[0].PSObject.TypeNames[0] | Should -BeExactly 'NetworkTools.ScanLimits'
            $web[0].TotalCapped | Should -BeTrue
            $web[0].PrefixCapped | Should -BeFalse
        } else {
            $web | Should -BeNullOrEmpty
        }
        $webWarnings | Should -BeNullOrEmpty
    }

    It 'rejects an invalid IPv4 CIDR prefix <Prefix> before probing' -TestCases @(
        @{ Prefix = '33' }
        @{ Prefix = '-1' }
        @{ Prefix = 'bad' }
        @{ Prefix = '24/1' }
        @{ Prefix = '255.255.255.0' }
    ) {
        param ($Prefix)
        { Invoke-NetworkScan -Target "127.0.0.1/$Prefix" } | Should -Throw '*Invalid IPv4 prefix length*'
        Should -Invoke Invoke-NetworkScanProbe -ModuleName Network-Tools -Times 0 -Exactly
    }

    It 'reports an unsupported IPv6 address in <Target> before probing' -TestCases @(
        @{ Target = '2001:db8::/33' }
        @{ Target = '2001:db8::/24' }
        @{ Target = '::1/128' }
        @{ Target = '::1 255.255.255.252' }
        @{ Target = '127.0.0.1,ffff:ffff:ffff:ffff::' }
    ) {
        param ($Target)
        { Invoke-NetworkScan -Target $Target } | Should -Throw '*Network scan supports IPv4 targets and subnet masks*'
        Should -Invoke Invoke-NetworkScanProbe -ModuleName Network-Tools -Times 0 -Exactly
        Should -Invoke New-NetworkScanLookupReader -ModuleName Network-Tools -Times 0 -Exactly
    }

    It 'streams results from a bounded batch before probing the rest of an explicit /16' {
        Mock Invoke-NetworkScanProbe -ModuleName Network-Tools {
            [pscustomobject]@{ IPAddress = '127.0.0.1'; LatencyMs = 0 }
        }

        $result = Invoke-NetworkScan '127.0.0.1/16' -ThrottleLimit 4 | Select-Object -First 1
        $result.IPAddress | Should -Be '127.0.0.1'
        Should -Invoke Invoke-NetworkScanProbe -ModuleName Network-Tools -Times 1 -Exactly
        Should -Invoke Invoke-NetworkScanProbe -ModuleName Network-Tools -Times 1 -Exactly -ParameterFilter {
            $Addresses.Count -eq 10240 -and $Addresses[0] -eq '127.0.0.1' -and $Addresses[-1] -eq '127.0.40.0'
        }
    }

    It 'offers an optional subnet field in the web form' {
        $catalog = Get-Content (Join-Path $PSScriptRoot '../web/tools.json') -Raw | ConvertFrom-Json
        $tool = $catalog.tools | Where-Object id -eq 'scan'
        $tool.fields | Should -Contain 'Target'
        $tool.required | Should -BeNullOrEmpty
    }

    It 'rejects a noncontiguous explicit mask before starting a worker or probing' {
        Mock Get-NetworkScanAddressBatch -ModuleName Network-Tools { ,@('127.0.0.1') }
        Mock Start-NetworkScanWorker -ModuleName Network-Tools { throw 'Unexpected scan worker start.' }

        { Invoke-NetworkScan '127.1.2.3 255.0.255.0' -ThrottleLimit 4 -ResolveMacVendor -ErrorAction Stop } |
            Should -Throw '*one bits must be contiguous*'
        Should -Invoke New-NetworkScanLookupReader -ModuleName Network-Tools -Times 0 -Exactly
        Should -Invoke Start-NetworkScanWorker -ModuleName Network-Tools -Times 0 -Exactly
        Should -Invoke Invoke-NetworkScanProbe -ModuleName Network-Tools -Times 0 -Exactly
    }

    It 'probes the expected hosts for explicit target <Target>' -TestCases @(
        @{ Target = '127.0.0.5/32'; Expected = @('127.0.0.5') }
        @{ Target = '127.0.0.5 255.255.255.255'; Expected = @('127.0.0.5') }
        @{ Target = '127.0.0.0/31'; Expected = @('127.0.0.0', '127.0.0.1') }
        @{ Target = '127.0.0.1 255.255.255.254'; Expected = @('127.0.0.0', '127.0.0.1') }
        @{ Target = '127.0.0.5'; Expected = @('127.0.0.5') }
    ) {
        param ($Target, $Expected)
        Mock Invoke-NetworkScanProbe -ModuleName Network-Tools {
            foreach ($address in $Addresses) {
                [pscustomobject]@{ IPAddress = $address; LatencyMs = 0 }
            }
        }

        $result = @(Invoke-NetworkScan -Target $Target -ThrottleLimit 4 -ErrorAction Stop)
        $result.IPAddress | Sort-Object | Should -Be $Expected
    }

    It 'accepts ResolveMacVendor flag without errors' {
        $result = @(Invoke-NetworkScan -Target '127.0.0.1/30' -TimeoutMs 50 -ThrottleLimit 4 -ResolveMacVendor)

        $result.Count | Should -Be 1
    }

    It 'accepts ResolveDns flag without errors' {
        $result = @(Invoke-NetworkScan -Target '127.0.0.1/30' -TimeoutMs 50 -ThrottleLimit 4 -ResolveDns)

        $result.Count | Should -Be 1
    }

    It 'accepts DnsTimeout in seconds without errors' {
        $result = @(Invoke-NetworkScan -Target '127.0.0.1/30' -TimeoutMs 50 -ThrottleLimit 4 -ResolveDns -DnsTimeout 10)

        $result.Count | Should -Be 1
    }

    It 'emits ScanResult objects carrying a Hostname property' {
        $result = Invoke-NetworkScan -Target '127.0.0.1/30' -TimeoutMs 100 -ThrottleLimit 4 -ResolveDns

        $hosts = @($result)
        $hosts.Count | Should -BeGreaterThan 0
        foreach ($h in $hosts) {
            $h.PSObject.TypeNames[0] | Should -Be 'NetworkTools.ScanResult'
            $h.PSObject.Properties.Name -contains 'Hostname' | Should -Be $true
        }
    }

    It 'retries ARP lookup when the first snapshot is empty' {
        InModuleScope Network-Tools {
            $script:arpSnapshotCallCount = 0
            Mock Receive-NetworkScanLookup -ParameterFilter { $Reader.Kind -eq 'Arp' } {
                $script:arpSnapshotCallCount++
                if ($script:arpSnapshotCallCount -eq 1) {
                    @{}
                }
                else {
                    @{ '127.0.0.1' = '00:11:22:33:44:55' }
                }
            }


        }

        $result = Invoke-NetworkScan -Target '127.0.0.1/30' -TimeoutMs 100 -ThrottleLimit 4 -ResolveMacVendor

        $hostResult = @($result) | Where-Object { $_.IPAddress -eq '127.0.0.1' }
        $hostResult.Count | Should -Be 1
        Should -Invoke Receive-NetworkScanLookup -ModuleName Network-Tools -Scope It -Times 2 -Exactly -ParameterFilter { $Reader.Kind -eq 'Arp' }
        $hostResult[0].MACAddress | Should -Be '00:11:22:33:44:55'
        $hostResult[0].MACVendor | Should -Be 'Contoso Ltd'
    }

    It 'streams the IP and hostname while the first MAC snapshot is pending' {
        Mock Start-NetworkScanDnsLookup -ModuleName Network-Tools {
            [Threading.Tasks.Task]::FromResult([pscustomobject]@{ HostName = 'host.example' })
        }
        $records = @(Invoke-NetworkScan -Target '127.0.0.0/30' -ResolveDns -ResolveMacVendor -StreamLookups)
        $records[0].IPAddress | Should -Be '127.0.0.1'
        $records[0].Hostname | Should -BeNullOrEmpty
        $records[0].MACAddress | Should -BeNullOrEmpty
        $records[1].Hostname | Should -Be 'host.example'
        $records[1].MACAddress | Should -BeNullOrEmpty
        $records[-1].MACAddress | Should -Be '00:11:22:33:44:55'
        $records[-1].MACVendor | Should -Be 'Contoso Ltd'
        $records[-1].PSObject.TypeNames[0] | Should -Be 'NetworkTools.ScanUpdate'
        Should -Invoke Receive-NetworkScanLookup -ModuleName Network-Tools -Times 1 -Exactly -ParameterFilter { $Reader.Kind -eq 'Oui' }
    }

    It 'keeps a DNS result when lookup completion coincides with polling' {
        Mock Start-NetworkScanDnsLookup -ModuleName Network-Tools {
            $task = [pscustomobject]@{
                Finished = $false
                IsFaulted = $false
                Result = [pscustomobject]@{ HostName = 'host.example' }
            }
            Add-Member -InputObject $task -MemberType ScriptProperty -Name IsCompleted -Value {
                $this.Finished = $true
                $true
            }
            Add-Member -InputObject $task -MemberType ScriptProperty -Name IsCompletedSuccessfully -Value {
                $this.Finished
            }
            Add-Member -InputObject $task -MemberType ScriptProperty -Name Status -Value {
                if ($this.Finished) { 'RanToCompletion' } else { 'Running' }
            }
            $task
        }

        $result = @(Invoke-NetworkScan -Target '127.0.0.0/30' -ResolveDns)
        $result.Count | Should -Be 1
        $result[0].Hostname | Should -Be 'host.example'
    }

    It 'streams the next ping batch while web lookups from the first are pending' {
        Mock Get-NetworkScanAddressBatch -ModuleName Network-Tools {
            ,@('127.0.0.1')
            ,@('127.0.0.2')
        }
        Mock Invoke-NetworkScanProbe -ModuleName Network-Tools {
            [pscustomobject]@{ IPAddress = $Addresses[0]; LatencyMs = 1 }
        }

        $records = @(Invoke-NetworkScan -Target '127.0.0.0/30' -StreamLookups)
        $records[0].IPAddress | Should -Be '127.0.0.1'
        $records[1].IPAddress | Should -Be '127.0.0.2'
        $records[1].MACAddress | Should -BeNullOrEmpty
        $records[2].IPAddress | Should -Be '127.0.0.1'
        $records[2].MACAddress | Should -Be '00:11:22:33:44:55'
    }

    It 'shares the initial snapshot and three retries across all hosts without a MAC' {
        Mock Invoke-NetworkScanProbe -ModuleName Network-Tools {
            [pscustomobject]@{ IPAddress='127.0.0.1'; LatencyMs=1 }
            [pscustomobject]@{ IPAddress='127.0.0.2'; LatencyMs=1 }
        }
        Mock Receive-NetworkScanLookup -ModuleName Network-Tools -ParameterFilter { $Reader.Kind -eq 'Arp' } { @{} }

        $records = @(Invoke-NetworkScan -Target '127.0.0.0/30')
        $records.Count | Should -Be 2
        $records[0].MACAddress | Should -Be 'Unknown'
        $records[1].MACAddress | Should -Be 'Unknown'
        Should -Invoke Receive-NetworkScanLookup -ModuleName Network-Tools -Times 4 -Exactly -ParameterFilter { $Reader.Kind -eq 'Arp' }
    }

    It 'places Hostname before IPAddress in the object property order' {
        $result = @(Invoke-NetworkScan -Target '127.0.0.1/30' -TimeoutMs 100 -ThrottleLimit 4 -ResolveDns)

        $result.Count | Should -Be 1
        $names = @($result[0].PSObject.Properties.Name)
        $names[0] | Should -Be 'Hostname'
        $names[1] | Should -Be 'IPAddress'
    }

    It 'leaves Hostname null when ResolveDns is not specified' {
        $result = @(Invoke-NetworkScan -Target '127.0.0.1/30' -TimeoutMs 100 -ThrottleLimit 4)

        $result.Count | Should -Be 1
        $result[0].PSObject.Properties.Name -contains 'Hostname' | Should -Be $true
        $result[0].Hostname | Should -BeNullOrEmpty
    }
}

Describe 'IPv4 probe worker' -Tag 'NetworkScan' {
    It 'starts the real worker for one loopback probe and removes its assembly directory' {
        # Keep the worker lifecycle independent of explicit target selection.
        Mock Get-NetworkScanHostRange { [pscustomobject]@{ First = 0x7f000001; Last = 0x7f000001 } } -ModuleName Network-Tools
        $icmpAvailable = !$IsLinux
        if ($IsLinux) {
            foreach ($socketType in 'Raw', 'Dgram') {
                try {
                    $socket = [Net.Sockets.Socket]::new('InterNetwork', $socketType, 'Icmp')
                    $socket.Dispose()
                    $icmpAvailable = $true
                    break
                } catch [Net.Sockets.SocketException] {
                    # Raw ICMP and unprivileged ICMP echo sockets have separate permissions on Linux.
                }
            }
        }

        $scratch = Join-Path $TestDrive 'scan-worker-temp'
        [void][IO.Directory]::CreateDirectory($scratch)
        $savedTmp, $savedTmpDir = $env:TMP, $env:TMPDIR
        try {
            $env:TMP = $env:TMPDIR = $scratch
            $scan = @{ Target = '127.0.0.1/32'; ThrottleLimit = 1; TimeoutMs = 1000; ErrorAction = 'Stop' }
            if ($icmpAvailable) {
                # The startup helper must read the worker's ready line before it sends the probe.
                $results = @(Invoke-NetworkScan @scan | ForEach-Object {
                    @(Get-ChildItem -LiteralPath $scratch -Filter IPv4ProbeWorker.dll -Recurse).Count | Should -Be 1
                    $_
                })
                $results.Count | Should -Be 1
                $results[0].PSObject.TypeNames[0] | Should -BeExactly 'NetworkTools.ScanResult'
                $results[0].IPAddress | Should -Be '127.0.0.1'
                $results[0].LatencyMs | Should -BeGreaterOrEqual 0
            } else {
                { Invoke-NetworkScan @scan } | Should -Throw -ExpectedMessage (
                    'Linux ICMP sockets are unavailable. Allow the current group in net.ipv4.ping_group_range or run PowerShell with CAP_NET_RAW.')
            }
            @(Get-ChildItem -LiteralPath $scratch -Filter 'network-tools-scan-*' -Directory).Count | Should -Be 0
        } finally {
            $env:TMP = $savedTmp
            $env:TMPDIR = $savedTmpDir
        }
    }

    It 'restarts its probe worker and retries only incomplete addresses once' {
        InModuleScope Network-Tools {
            $script:probeRequests = [System.Collections.Generic.List[string]]::new()
            Mock Start-NetworkScanWorker {
                $reply = if ($script:probeRequests.Count) {
                    @('0 11', 'done [1]')
                } else {
                    @('0 7', 'done [1,2]')
                }
                $Worker.Process = [pscustomobject]@{
                    StandardInput = [IO.StringWriter]::new()
                    StandardOutput = [IO.StringReader]::new($reply -join [Environment]::NewLine)
                }
            }
            Mock Stop-NetworkScanWorker {
                $script:probeRequests.Add($Worker.Process.StandardInput.ToString())
                $Worker.Process = $null
            }
            try {
                $worker = @{}
                $result = @(Invoke-NetworkScanProbe -Addresses @('192.0.2.1','192.0.2.2','192.0.2.3') -TimeoutMs 300 -ThrottleLimit 1024 -Worker $worker)
                ($result.IPAddress -join ',') | Should -Be '192.0.2.1,192.0.2.2'
                ($result.LatencyMs -join ',') | Should -Be '7,11'
                $script:probeRequests.Count | Should -Be 2
                (($script:probeRequests[1] | ConvertFrom-Json).addresses -join ',') | Should -Be '192.0.2.2,192.0.2.3'
                Should -Invoke Start-NetworkScanWorker -Times 2 -Exactly
                Should -Invoke Stop-NetworkScanWorker -Times 2 -Exactly
            } finally {
                Remove-Variable -Name probeRequests -Scope Script -ErrorAction SilentlyContinue
            }
        }
    }
}

Describe 'Invoke-NetworkTraceroute' {
    BeforeAll {
        if (!('TraceTestLookup' -as [type])) {
            Add-Type -TypeDefinition @"
using System;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
public sealed class TraceTestLookup {
    public int Calls;
    public readonly TaskCompletionSource<string> Answer = new TaskCompletionSource<string>();
    public Func<IPAddress,Task<string>> Lookup => ip => {
        Interlocked.Increment(ref Calls);
        return Answer.Task;
    };
}
"@
        }
        function ConvertFrom-TraceTestHex([string]$Text) {
            return ,[byte[]]([regex]::Matches($Text,'..') | ForEach-Object { [Convert]::ToByte($_.Value,16) })
        }
    }

    It 'preserves the provider exception type for callers handling restricted ICMP sockets' {
        & (Get-Module Network-Tools) {
            function New-NetworkTraceTask { throw [UnauthorizedAccessException]::new('Choose UDP.') }
            try { Invoke-NetworkTraceroute 127.0.0.1 -Probe ICMP -Count 1 -AsObject }
            catch [UnauthorizedAccessException] { $_.Exception.Message }
        } | Should -Be 'Choose UDP.'
    }

    It 'keeps isolated destination loss on the learned hop and rediscovers a silent extension with <Mode>' -ForEach @(
        @{ Mode = 'Auto' }
        @{ Mode = 'Both' }
    ) {
        InModuleScope Network-Tools -Parameters $_ {
            param ($Mode)
            function New-NetworkTraceTask($Item, $Transport) {
                if (!$Item.Hop) { return [Threading.Tasks.Task]::CompletedTask }
                # UDP reaches the destination one hop later than ICMP. Both lose
                # isolated replies, then the old destination hop goes silent.
                $end = if ($Item.Protocol -eq 'ICMP') { 6 } else { 7 }
                $status = 'TtlExpired'
                $address = [ipaddress]"192.0.2.$($Item.Hop)"
                if (($Item.Hop -eq 3 -and $Item.Round -eq 1) -or
                    ($Item.Hop -eq $end -and $Item.Round -in 2,4,5,6)) {
                    $address = $null
                    $status = 'TimedOut'
                } elseif ($Item.Hop -ge $end) {
                    $address = $Transport.Target
                    $status = 'Success'
                }
                [Threading.Tasks.Task]::FromResult([pscustomobject]@{
                    Address = $address; Status = [Net.NetworkInformation.IPStatus]$status
                    RoundtripTime = 12; CaptureMethod = 'Fixture'
                })
            }
            $rows = @(Invoke-NetworkTraceroute 127.0.0.1 -Probe $Mode -Count 6 -MaxHops 10 -AsObject)
            $protocols = if ($Mode -eq 'Both') { 'ICMP','UDP' } else { 'ICMP' }
            @($rows.Protocol | Sort-Object -Unique) | Should -Be @($protocols)
            foreach ($protocol in $protocols) {
                $end = if ($protocol -eq 'ICMP') { 6 } else { 7 }
                $path = $rows.Where({ $_.Protocol -eq $protocol })
                $path.Hop | Should -Be (1..($end+1))
                $path[$end-1].Probes.Round | Should -Be (1..6)
                $path[$end-1].Probes.Status | Should -Be @('Success','TimedOut','Success','TimedOut','TimedOut','TimedOut')
                $path[$end-1].LossPercent | Should -Be 66.7
                $path[$end].Probes.Round | Should -Be @(5,6)
                $path[$end].DestinationReplies | Should -Be 2
            }
        }
    }

    It 'ends only the rejected round in <Mode> and preserves the reason' -ForEach @(
        @{ Mode = 'Auto' }
        @{ Mode = 'ICMP' }
        @{ Mode = 'UDP' }
        @{ Mode = 'Both' }
    ) -Skip:(!$IsWindows -and !$IsLinux) {
        InModuleScope Network-Tools -Parameters $_ {
            param ($Mode)
            function New-NetworkTraceTask($Item, $Transport) {
                if (!$Item.Hop) { return [Threading.Tasks.Task]::CompletedTask }
                $address = $Transport.Target
                $status = switch ($Item.Hop) {
                    1 { $address = $null; 'TimedOut' }
                    2 {
                        if ($Item.Round -eq 1) {
                            if ($Item.Protocol -eq 'ICMP') { $address = [ipaddress]'192.0.2.2' }
                            'DestinationProhibited'
                        } else { $address = [ipaddress]'192.0.2.2'; 'TtlExpired' }
                    }
                    3 { 'Success' }
                }
                [Threading.Tasks.Task]::FromResult(@{ Address = $address; Status = $status; RoundtripTime = 12 })
            }
            $rows = @(Invoke-NetworkTraceroute 127.0.0.1 -Probe $Mode -Count 2 -MaxHops 30 -AsObject)
            $rejections = @($rows.Where({ $_.RejectionStatus }))
            $rejections.Count | Should -Be $(if ($Mode -eq 'Both') { 2 } else { 1 })
            foreach ($rejection in $rejections) {
                $rejection.Hop | Should -Be 2
                $rejection.RejectionStatus | Should -Be 'DestinationProhibited'
                $rejection.RejectionAddress | Should -Be $(if ($rejection.Protocol -eq 'ICMP') { '192.0.2.2' } else { '127.0.0.1' })
                $rejection.DestinationReached | Should -BeFalse
                $rejection.Probes[0].Reached | Should -BeFalse
                $rejection.Probes[0].LatencyMs | Should -Be 12
            }
            $arrivals = @($rows.Where({ $_.DestinationReached }))
            $arrivals.Count | Should -Be $rejections.Count
            $arrivals.Hop | Should -Be (@(3) * $arrivals.Count)
            $arrivals.Probes.Round | Should -Be (@(2) * $arrivals.Count)
            $rows.Hop | Measure-Object -Maximum | Select-Object -ExpandProperty Maximum | Should -Be 3
        }
    }

    It 'records temporary route loss and continues both probe protocols' -Skip:(!$IsWindows -and !$IsLinux) {
        InModuleScope Network-Tools {
            function New-NetworkTraceTask($Item, $Transport) {
                if (!$Item.Hop) { return [Threading.Tasks.Task]::CompletedTask }
                if ($Item.Protocol -eq 'UDP' -and $Item.Round -eq 1 -and $Item.Hop -eq 1) {
                    throw [Net.Sockets.SocketException]::new([int][Net.Sockets.SocketError]::NetworkUnreachable)
                }
                if ($Item.Protocol -eq 'ICMP' -and $Item.Round -eq 1 -and $Item.Hop -eq 1) {
                    $errorTask = [Net.Sockets.SocketException]::new([int][Net.Sockets.SocketError]::HostUnreachable)
                    return [Threading.Tasks.Task]::FromException($errorTask)
                }
                [Threading.Tasks.Task]::FromResult(@{ Address = $Transport.Target; Status = 'Success'; RoundtripTime = 0 })
            }
            $rows = @(Invoke-NetworkTraceroute 127.0.0.1 -Probe Both -Count 2 -MaxHops 5 -AsObject)
            foreach ($protocol in 'ICMP','UDP') {
                $path = $rows.Where({ $_.Protocol -eq $protocol })
                $path.Hop | Should -Be @(1,2)
                $path[0].Probes.Status | Should -Be @('BadRoute','Success')
                $path[0].Probes[0].Address | Should -BeNullOrEmpty
                $path[0].LossPercent | Should -Be 50
                $path[1].Probes.Round | Should -Be 1
                $path[1].DestinationReached | Should -BeTrue
            }
        }
    }

    It 'uses the Windows ICMP target scope only when a matching link-local reply omits it' -Skip:(!$IsWindows) {
        InModuleScope Network-Tools {
            function New-NetworkTraceTask($Item, $Transport) {
                if (!$Item.Hop) { return [Threading.Tasks.Task]::CompletedTask }
                $address = if ($Item.Round -eq 1) { [ipaddress]'fe80::123' } else { [ipaddress]'fe80::123%8' }
                [Threading.Tasks.Task]::FromResult(@{ Address = $address; Status = 'Success'; RoundtripTime = 0 })
            }
            $row = Invoke-NetworkTraceroute 'fe80::123%7' -Probe ICMP -Count 2 -MaxHops 1 -AsObject
            ($row.Probes | ForEach-Object Address) | Should -Be @('fe80::123%7','fe80::123%8')
            $row.Probes.Reached | Should -Be @($true,$false)
            $row.DestinationReplies | Should -Be 1
        }
    }

    It 'times Npcap delivery independently of drifting packet timestamps' {
        $udp = & (Get-Module Network-Tools) { Initialize-NetworkTraceProbe WindowsTraceUdp }
        $read = $udp.GetMethod('ReadNpcapFrame',[Reflection.BindingFlags]'Static,NonPublic')
        $header = [Runtime.InteropServices.Marshal]::AllocHGlobal(16)
        try {
            [Runtime.InteropServices.Marshal]::WriteInt32($header,8,1)
            $frequency = [Diagnostics.Stopwatch]::Frequency
            foreach ($drift in -60,0,60) {
                [Runtime.InteropServices.Marshal]::WriteInt32($header,0,1700000000+$drift)
                $values = @($header,$header,[byte[]]::new(192),[long]$frequency,[long]($frequency*1.125),0.0)
                $read.Invoke($null,$values).Length | Should -Be 1
                $values[5] | Should -Be 125
            }
        } finally { [Runtime.InteropServices.Marshal]::FreeHGlobal($header) }
    }

    It 'uses a UDP socket for a local LAN address even with Npcap selected' -Skip:(!$IsWindows) {
        $address = [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces().Where({
            $_.OperationalStatus -eq 'Up' -and $_.NetworkInterfaceType -ne 'Loopback'
        }).GetIPProperties().UnicastAddresses.Address.Where({ $_.AddressFamily -eq 'InterNetwork' }) | Select-Object -First 1
        if (!$address) { Set-ItResult -Skipped -Because 'No local IPv4 adapter'; return }
        $row = Invoke-NetworkTraceroute $address -Probe UDP -UdpCapture Npcap -Count 1 -MaxHops 1 -AsObject
        $row.CaptureMethod | Should -Be 'Socket'
        $row.DestinationReached | Should -BeTrue
    }

    It 'matches only the current UDP probe in tagged Ethernet and Wi-Fi Packet Monitor errors' {
        $linkType = & (Get-Module Network-Tools) { "$(Initialize-DhcpClient).PktmonDiscoveryLink" -as [type] }
        $udp = & (Get-Module Network-Tools) { Initialize-NetworkTraceProbe WindowsTraceUdp }
        $parse = $udp.GetMethod('Parse',[Reflection.BindingFlags]'Static, NonPublic')
        $constructor = $linkType.GetConstructor([Reflection.BindingFlags]'Instance, NonPublic', $null,
            [type[]]@([bool],[bool],[int[]],[bool],[bool]), $null)
        $link = $constructor.Invoke(@($false,$false,[int[]]@(),$false,$true))
        function Read-TestQuote([byte[]]$Bytes, [ipaddress]$LocalIP, [ipaddress]$TargetIP, [int]$Size = 16) {
            $parse.Invoke($null,@([ReadOnlyMemory[byte]]::new($Bytes),$LocalIP,$TargetIP,49152,$Size))
        }
        try {
            $tagged = ConvertFrom-TraceTestHex (
                '000000000000000000000000810000180800' +
                '450000380000000040010000c0000201c0000202' + '0b00000000000000' +
                '4500002c0000000001110000c0000202cb007109' + 'c000829a00180000')
            Send-PktmonTestFrame $link $tagged[0..22] 1
            $echo = $tagged.Clone()
            $echo[38] = 8
            Send-PktmonTestFrame $link $echo 1
            $link.ReceiveTrace().Item1 | Should -BeNullOrEmpty
            $beforeCapture = [Diagnostics.Stopwatch]::GetTimestamp()
            Send-PktmonTestFrame $link $tagged 1
            $afterCapture = [Diagnostics.Stopwatch]::GetTimestamp()
            $reading = $link.ReceiveTrace()
            $reading.Item2 | Should -BeGreaterOrEqual $beforeCapture
            $reading.Item2 | Should -BeLessOrEqual $afterCapture
            $frame = $reading.Item1
            $reply = Read-TestQuote $frame '192.0.2.2' '203.0.113.9'
            $reply.Status | Should -Be 'TtlExpired'
            $reply.Address.ToString() | Should -Be '192.0.2.1'
            Read-TestQuote $frame '192.0.2.2' '203.0.113.9' 17 | Should -BeNullOrEmpty
            Read-TestQuote $frame '192.0.2.2' '203.0.113.8' | Should -BeNullOrEmpty
            $frame[33] = 3
            Read-TestQuote $frame '192.0.2.2' '203.0.113.9' | Should -BeNullOrEmpty

            $source = '20010db8000000000000000000000002'
            $target = '20010db8000000000000000000000009'
            $wifi = ConvertFrom-TraceTestHex ('08' + ('00' * 23) + 'aaaa0300000086dd' +
                '6000000000383a40' + $target + $source + '0104000000000000' +
                '6000000000181101' + $source + $target + 'c000829a00180000')
            Send-PktmonTestFrame $link $wifi 2
            $reply = Read-TestQuote $link.ReceiveTrace().Item1 '2001:db8::2' '2001:db8::9'
            $reply.Status | Should -Be 'Success'
            $reply.Address.ToString() | Should -Be '2001:db8::9'
            $link.ReceiveUdp() | Should -BeNullOrEmpty
        } finally { $link.Dispose() }
    }

    It 'keeps Windows loopback independent of capture drivers' -Skip:(!$IsWindows) {
        foreach ($provider in 'PacketMonitor','Npcap') {
            $row = Invoke-NetworkTraceroute 127.0.0.1 -Probe UDP -UdpCapture $provider -Count 1 -AsObject
            $row.CaptureMethod | Should -Be 'Socket'
            $row.DestinationReached | Should -BeTrue
        }
    }

    It 'reads Linux ICMP error queue addresses and rejects truncated or local errors' {
        $type = & (Get-Module Network-Tools) { Initialize-NetworkTraceProbe LinuxTraceProbe }
        $parse = $type.GetMethod('ReadError',[Reflection.BindingFlags]'Static, NonPublic')
        $reply = [Activator]::CreateInstance($type.GetNestedType('Reply'))
        $header = [IntPtr]::Size + 8
        $size = $header + 32
        $control = [Runtime.InteropServices.Marshal]::AllocHGlobal($size)
        try {
            [Runtime.InteropServices.Marshal]::WriteIntPtr($control,[IntPtr]$size)
            [Runtime.InteropServices.Marshal]::WriteInt32($control,[IntPtr]::Size,0)
            [Runtime.InteropServices.Marshal]::WriteInt32($control,[IntPtr]::Size+4,11)
            $data = ConvertFrom-TraceTestHex ('00000000020b0000000000000000000002000000c00002010000000000000000')
            [Runtime.InteropServices.Marshal]::Copy($data,0,[IntPtr]::Add($control,$header),32)
            $argsList = @($control,$size,[ipaddress]'203.0.113.9',$true,$reply)
            $parse.Invoke($null,$argsList) | Should -BeTrue
            $reply.Address.ToString() | Should -Be '192.0.2.1'
            $reply.Status | Should -Be 'TtlExpired'
            [Runtime.InteropServices.Marshal]::WriteByte($control,$header+5,3)
            [Runtime.InteropServices.Marshal]::WriteByte($control,$header+6,13)
            $parse.Invoke($null,$argsList) | Should -BeTrue
            $reply.Status | Should -Be 'DestinationProhibited'
            [Runtime.InteropServices.Marshal]::WriteByte($control,$header+6,3)
            $parse.Invoke($null,$argsList) | Should -BeTrue
            $reply.Status | Should -Be 'DestinationPortUnreachable'
            $argsList[2] = [ipaddress]'192.0.2.1'
            $parse.Invoke($null,$argsList) | Should -BeTrue
            $reply.Status | Should -Be 'Success'
            $argsList[1] = $size - 1
            $parse.Invoke($null,$argsList) | Should -BeFalse
            $argsList[1] = $size
            [Runtime.InteropServices.Marshal]::WriteByte($control,$header+4,1)
            $parse.Invoke($null,$argsList) | Should -BeFalse
        } finally { [Runtime.InteropServices.Marshal]::FreeHGlobal($control) }
    }

    It 'uses native Linux UDP and Auto probes without utilities on PATH' -Skip:(!$IsLinux) {
        $original = $env:PATH
        try {
            $env:PATH = '/nonexistent'
            foreach ($destination in '127.0.0.1','::1') {
                foreach ($mode in 'UDP','Auto') {
                    $row = Invoke-NetworkTraceroute $destination -Probe $mode -MaxHops 1 -Count 1 -AsObject
                    $row.DestinationReached | Should -BeTrue
                    $row.CaptureMethod | Should -BeIn 'Datagram socket','Raw socket'
                }
            }
        } finally { $env:PATH = $original }
    }

    It 'counts ICMP and UDP rounds separately and keeps separate hop rows' -Skip:(!$IsWindows -and !$IsLinux) {
        if ($IsLinux) {
            try { Invoke-NetworkTraceroute 127.0.0.1 -Probe ICMP -Count 1 -MaxHops 1 -AsObject | Out-Null }
            catch [UnauthorizedAccessException] { Set-ItResult -Skipped -Because 'ICMP sockets are restricted'; return }
        }
        $rows = @(Invoke-NetworkTraceroute 127.0.0.1 -Probe Both -Count 2 -AsObject -MaxHops 1)
        $rows.Protocol | Should -Be @('ICMP','UDP')
        $rows[0].Probes.Round | Should -Be @(1,2)
        $rows[1].Probes.Round | Should -Be @(1,2)
        foreach ($row in $rows) {
            $row.DestinationReplies | Should -Be 2
            $row.FirstProbeUTC | Should -Be $row.Probes[0].Time.UtcDateTime.ToString('o')
            $row.LastProbeUTC | Should -Be $row.Probes[-1].Time.UtcDateTime.ToString('o')
        }
        @($rows.Probes.Sequence | Sort-Object) | Should -Be @(1,2,3,4)
        $rows[1].DestinationReached | Should -BeTrue
        $rows[1].Probes[0].Protocol | Should -Be 'UDP'
    }

    It 'returns one hop with aggregate and individual samples from IPv4 loopback' {
        $rows = @(Invoke-NetworkTraceroute 127.0.0.1 -AsObject -Count 2 -MaxHops 2)
        $rows.Count | Should -Be 1
        $hop = $rows[0]
        $hop.PSTypeNames[0] | Should -Be 'NetworkTools.TraceHopResult'
        $hop.Hop | Should -Be 1
        $hop.DestinationReached | Should -BeTrue
        $hop.Sent | Should -Be 2
        $hop.Received | Should -Be 2
        $hop.LossPercent | Should -Be 0
        $hop.Responders.Count | Should -Be 1
        $hop.Responders[0].Address | Should -Be '127.0.0.1'
        $hop.Responders[0].Received | Should -Be 2
        $hop.Probes.Sequence | Should -Be @(1, 2)
        $statistics = $hop.Probes.LatencyMs | Measure-Object -Minimum -Average -Maximum
        $hop.MinMs | Should -Be $statistics.Minimum
        $hop.AvgMs | Should -Be ([Math]::Round($statistics.Average, 3))
        $hop.MaxMs | Should -Be $statistics.Maximum
    }

    It 'pipes a typed hop with a default table view without AsObject' {
        $job = Start-ThreadJob -ArgumentList $modulePath -ScriptBlock {
            param ($Manifest)
            Import-Module $Manifest
            Invoke-NetworkTraceroute 127.0.0.1 -Probe Auto -Count 1 -MaxHops 1
        }
        try {
            $rows = @(Receive-Job $job -Wait -ErrorAction Stop)
            $rows.Count | Should -Be 1
            $rows[0].PSTypeNames[0] | Should -Be 'NetworkTools.TraceHopResult'
            $rows[0].PSObject.Properties.Name | Should -Not -Contain 'Probes'
            ($rows | Where-Object DestinationReached).Hop | Should -Be 1
            $table = $rows | Out-String -Width 100
            $table | Should -Match 'Hop\s+Protocol\s+Responders'
            $table | Should -Match '127\.0\.0\.1'
        } finally { Remove-Job $job -Force }
    }

    It 'keeps addresses and latency readable at <Width> columns' -ForEach @(80,120 | ForEach-Object { @{Width=$_} }) {
        & (Get-Module Network-Tools) {
            param($Width)
            $row = [pscustomobject]@{
                PSTypeName='NetworkTools.TraceHopResult'; Hop=1; Protocol='UDP'
                Responders=@(@{Address='203.0.113.200'}); Sent=100; Received=100; LossPercent=0
                LastMs=123.456; MinMs=101.123; AvgMs=120.123; MaxMs=999.123; StdDevMs=100.123
            }
            $row | Out-String -Width $Width
            (Format-NetworkTraceFrame @{Scroll=0} $Width 15 'Traceroute' @($row)) -join "`n"
        } $Width | ForEach-Object {
            $_ | Should -Match '203\.0\.113\.200'
            $_ | Should -Not -Match '…'
            $_ | Should -Match '123[.,]456'
            if ($Width -eq 120) {
                $_ | Should -Match '101[.,]123'
                $_ | Should -Match '999[.,]123'
            }
        }
    }

    It 'scrolls the traceroute viewport by row and page and clamps it after resizing' {
        InModuleScope Network-Tools {
            $state = @{ Scroll = 0 }
            $hops = @{}
            $rows = @(foreach ($n in 1..10) {
                $hop = Add-NetworkTraceReading $hops $n ICMP ([DateTimeOffset]::UtcNow) "192.0.2.$n" 1 $false $null $false
                Get-NetworkTraceHopResult $hop '192.0.2.99' 10
            })
            $frame = Format-NetworkTraceFrame $state 100 7 'Traceroute' $rows
            $frame.Count | Should -Be 7
            $frame[-1] | Should -Match 'Esc/Q/Ctrl\+C quit.*rows 1-3 of 10'
            $frame[3] | Should -Match '192\.0\.2\.1\s'
            $keys = @(
                @{ Key = 'DownArrow'; First = 2; Last = 4 }
                @{ Key = 'PageDown'; First = 5; Last = 7 }
                @{ Key = 'UpArrow'; First = 4; Last = 6 }
                @{ Key = 'PageUp'; First = 1; Last = 3 }
                @{ Key = 'End'; First = 8; Last = 10 }
                @{ Key = 'Home'; First = 1; Last = 3 }
            )
            foreach ($test in $keys) {
                Invoke-NetworkToolsScrollKey $state ([ConsoleKeyInfo]::new([char]0, $test.Key, $false, $false, $false)) | Should -BeTrue
                $frame = Format-NetworkTraceFrame $state 100 7 'Traceroute' $rows
                $frame[-1] | Should -Match "rows $($test.First)-$($test.Last) of 10"
                $frame[3] | Should -Match "192\.0\.2\.$($test.First)\s"
            }
            $state.Scroll = 7
            $frame = Format-NetworkTraceFrame $state 55 12 'Traceroute' $rows
            $state.Scroll | Should -Be 2
            $frame[-1] | Should -Match 'rows 3-10 of 10'
            foreach ($key in 'Escape','Q','C') {
                Invoke-NetworkToolsScrollKey $state ([ConsoleKeyInfo]::new([char]0, $key, $false, $false, $key -eq 'C')) | Should -BeFalse
            }
        }
    }

    It 'keeps DNS opt-in on the command and identifies responders by address' {
        $plain = Invoke-NetworkTraceroute 127.0.0.1 -AsObject -Count 1
        $plain.Responders[0].HostName | Should -BeNullOrEmpty
        $named = & (Get-Module Network-Tools) {
            function New-NetworkTraceDns {
                $fake = [TraceTestLookup]::new()
                $fake.Answer.SetResult('local.test')
                ("$(Initialize-NetworkTraceHub).TraceDns" -as [type])::new($null,$fake.Lookup)
            }
            Invoke-NetworkTraceroute 127.0.0.1 -AsObject -Count 1 -ResolveDns
        }
        $named.Responders[0].Address | Should -Be '127.0.0.1'
        $named.Responders[0].HostName | Should -Be 'local.test'
        $named.LastMs | Should -Be $named.Probes[0].LatencyMs
    }

    It 'bounds DNS, caches replies, and keeps local-only names out of peer results' {
        $type = & (Get-Module Network-Tools) { "$(Initialize-NetworkTraceHub).TraceDns" -as [type] }
        $fake = [TraceTestLookup]::new()
        $fake.Answer.SetResult('local.test')
        $dns = $type::new($null,$fake.Lookup)
        foreach ($ip in '127.0.0.1','10.0.0.1','172.16.0.1','192.168.1.1','169.254.1.1','100.64.0.1','::ffff:10.0.0.1','::1','fe80::1','fc00::2') {
            $dns.Track($ip,$true)
        }
        $dns.Count | Should -Be 0
        $dns.Track('127.0.0.1',$false)
        $dns.Track('127.0.0.1',$false)
        $dns.Complete()
        $dns.Count | Should -Be 1
        $dns.Name('127.0.0.1',$false) | Should -Be 'local.test'
        $dns.Name('127.0.0.1',$true) | Should -BeNullOrEmpty
        $type::DisplayName('router.example.org.') | Should -Be 'router.example.org'
        foreach ($invalid in '<svg>','=SUM(A1)',"host`e[2J","hi`nthere",'10.0.0.1','-flag','x..example',('a'*64)) {
            $type::DisplayName($invalid) | Should -BeNullOrEmpty
        }
    }

    It 'rejects ambiguous IPv4 spellings before sending a probe' {
        { Invoke-NetworkTraceroute 127.1 -AsObject } | Should -Throw '*not a valid IPv4 address*'
    }
}

Describe 'Test-TcpPort' {
    Context 'Mixed loopback port results' {
        It 'distinguishes a listening TCP port from a bound port without a listener in both output modes' {
            $open = [Net.Sockets.TcpListener]::new([ipaddress]::Loopback, 0)
            $closed = [Net.Sockets.TcpClient]::new()
            try {
                $open.Start()
                $closed.Client.Bind([Net.IPEndPoint]::new([ipaddress]::Loopback, 0))
                $ports = @($open.LocalEndpoint.Port, $closed.Client.LocalEndPoint.Port)
                $rows = @(Test-TcpPort 127.0.0.1 -Port $ports -TimeoutMs 500 -ResolveDns -ErrorAction Stop)
                $rows.Port | Should -Be $ports
                $rows.Reachable | Should -Be @($true, $false)
                $rows[0].ResolvedAddress | Should -Be '127.0.0.1'
                $rows[0].Error | Should -BeNullOrEmpty
                $rows[1].Error | Should -Not -BeNullOrEmpty
                @(Test-TcpPort 127.0.0.1 -Port $ports -TimeoutMs 500 -Quiet -ErrorAction Stop) | Should -Be @($true, $false)
            } finally {
                $closed.Dispose()
                $open.Stop()
            }
        }
    }

    It 'returns Reachable true for an open local listener port' {
        $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
        try {
            $listener.Start()
            $openPort = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port

            $result = Test-TcpPort -ComputerName '127.0.0.1' -Port $openPort -TimeoutMs 500

            $result.Reachable | Should -Be $true
            $result.Port | Should -Be $openPort
            $result.ComputerName | Should -Be '127.0.0.1'
        }
        finally {
            $listener.Stop()
        }
    }

    It 'resolves DNS once for multiple ports and excludes it from connect latency' {
        InModuleScope Network-Tools {
            Mock Resolve-TcpPortAddress {
                Start-Sleep -Milliseconds 800
                [System.Net.IPAddress]::Loopback
            }

            $listeners = 1..3 | ForEach-Object {
                [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
            }
            try {
                $ports = foreach ($listener in $listeners) {
                    $listener.Start()
                    $listener.LocalEndpoint.Port
                }

                $results = @(Test-TcpPort -ComputerName '127.0.0.1' -Port $ports -TimeoutMs 1000 -ResolveDns)

                $results.Port | Should -Be $ports
                Should -Invoke Resolve-TcpPortAddress -Times 1 -Exactly
                foreach ($result in $results) {
                    $result.Reachable | Should -BeTrue
                    $result.ResolvedAddress | Should -Be '127.0.0.1'
                    $result.LatencyMs | Should -BeLessThan 400
                }
            }
            finally {
                foreach ($listener in $listeners) {
                    $listener.Stop()
                }
            }
        }
    }

    It 'returns boolean output when Quiet is used' {
        $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
        try {
            $listener.Start()
            $openPort = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port

            $result = Test-TcpPort -ComputerName '127.0.0.1' -Port $openPort -TimeoutMs 500 -Quiet
            $result.GetType().Name | Should -Be 'Boolean'
            $result | Should -Be $true
        }
        finally {
            $listener.Stop()
        }
    }

    It 'validates Port lower bound' {
        $thrown = $false
        try {
            Test-TcpPort -ComputerName '127.0.0.1' -Port 0 -TimeoutMs 200 -ErrorAction Stop | Out-Null
        }
        catch {
            $thrown = $true
        }

        $thrown | Should -Be $true
    }

    It 'validates Port upper bound' {
        $thrown = $false
        try {
            Test-TcpPort -ComputerName '127.0.0.1' -Port 70000 -TimeoutMs 200 -ErrorAction Stop | Out-Null
        }
        catch {
            $thrown = $true
        }

        $thrown | Should -Be $true
    }
}

Describe 'Get-TlsCertificate' -Tag 'TlsCertificate' {
    BeforeAll {

        Add-Type -Path (Join-Path $PSScriptRoot 'fixtures/TlsInspectorPeer.cs')
        $http = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
        $http.Start()
        $issuerPort = $http.LocalEndpoint.Port
        $fixtureId = [guid]::NewGuid().ToString('N')
        $now = [datetimeoffset]::UtcNow
        $keys = @(1..5 | ForEach-Object { [Security.Cryptography.RSA]::Create(2048) })
        $hash = [Security.Cryptography.HashAlgorithmName]::SHA256
        $padding = [Security.Cryptography.RSASignaturePadding]::Pkcs1
        $rootRequest = [Security.Cryptography.X509Certificates.CertificateRequest]::new("CN=TLS test root $fixtureId", $keys[0], $hash, $padding)
        $issuerRequest = [Security.Cryptography.X509Certificates.CertificateRequest]::new("CN=TLS test issuer $fixtureId", $keys[1], $hash, $padding)
        $leafRequest = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=tls-fixture.test', $keys[2], $hash, $padding)
        $extraRequest = [Security.Cryptography.X509Certificates.CertificateRequest]::new("CN=Unrelated certificate $fixtureId", $keys[3], $hash, $padding)
        $missingIssuerRequest = [Security.Cryptography.X509Certificates.CertificateRequest]::new("CN=TLS omitted issuer $fixtureId", $keys[4], $hash, $padding)
        foreach ($request in @($rootRequest, $issuerRequest, $missingIssuerRequest)) {
            $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
            $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new('KeyCertSign,CrlSign', $true))
        }
        $leafRequest.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false, $false, 0, $true))
        $san = [Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
        $san.AddDnsName('tls-fixture.test')
        $san.AddIpAddress([Net.IPAddress]::Loopback)
        $leafRequest.CertificateExtensions.Add($san.Build())
        $eku = [Security.Cryptography.OidCollection]::new()
        [void]$eku.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.1'))
        $leafRequest.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($eku, $false))
        $missingLeafRequest = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=tls-fixture.test', $keys[2], $hash, $padding)
        foreach ($extension in $leafRequest.CertificateExtensions) { $missingLeafRequest.CertificateExtensions.Add($extension) }
        $url = [Text.Encoding]::ASCII.GetBytes("http://127.0.0.1:$issuerPort/issuer.cer")
        $caIssuers = @(6, 8, 43, 6, 1, 5, 5, 7, 48, 2)
        $aia = [byte[]](@(48, ($url.Length + 14), 48, ($url.Length + 12)) + $caIssuers + @(134, $url.Length) + $url)
        $missingLeafRequest.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509Extension]::new('1.3.6.1.5.5.7.1.1', $aia, $false))

        $root = $rootRequest.CreateSelfSigned($now.AddDays(-1), $now.AddDays(30))
        $extra = $extraRequest.CreateSelfSigned($now.AddDays(-1), $now.AddDays(30))
        $issuerPublic = $issuerRequest.Create($root, $now.AddHours(-12), $now.AddDays(20), [byte[]]@(1))
        $issuer = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey($issuerPublic, $keys[1])
        $leafPublic = $leafRequest.Create($issuer, $now.AddHours(-6), $now.AddDays(5), [byte[]]@(2))
        $leafWithKey = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey($leafPublic, $keys[2])
        $missingIssuerPublic = $missingIssuerRequest.Create($root, $now.AddHours(-12), $now.AddDays(20), [byte[]]@(3))
        $missingIssuer = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey($missingIssuerPublic, $keys[4])
        $missingLeaf = $missingLeafRequest.Create($missingIssuer, $now.AddHours(-6), $now.AddDays(5), [byte[]]@(4))
        # Schannel requires a certificate key backed by an imported key container.
        $leaf = if ($IsWindows) { [Security.Cryptography.X509Certificates.X509Certificate2]::new($leafWithKey.Export('Pfx')) } else { $leafWithKey }

        $issuerDer = Join-Path $TestDrive 'issuer.der'
        [IO.File]::WriteAllBytes($issuerDer, $missingIssuerPublic.RawData)
        $chain = Join-Path $TestDrive 'chain.pem'
        $pem = foreach ($cert in @($issuerPublic, $root)) {
            '-----BEGIN CERTIFICATE-----'
            [Convert]::ToBase64String($cert.RawData, 'InsertLineBreaks')
            '-----END CERTIFICATE-----'
        }
        [IO.File]::WriteAllLines($chain, $pem)
        $issuers = [Security.Cryptography.X509Certificates.X509Certificate2Collection]::new()
        [void]$issuers.Add($issuerPublic)
        [void]$issuers.Add($root)

        $incompletePeer = [TlsInspectorPeer]::new([Security.Cryptography.X509Certificates.X509Certificate2[]]@($missingLeaf))
        $incompletePort = $incompletePeer.Port
        $completePeer = [TlsInspectorPeer]::new($leaf, $issuers, 'Tls12')
        $completePort = $completePeer.Port
        $tls13Peer = [TlsInspectorPeer]::new($leaf, $issuers, 'Tls13')
        $unusualList = [Security.Cryptography.X509Certificates.X509Certificate2[]]@($leafPublic, $extra, $root, $issuerPublic, $extra)
        $unusualPeer = [TlsInspectorPeer]::new($unusualList)

        function Start-TlsIssuerFixture {
            Start-ThreadJob -ArgumentList $http, $issuerDer -ScriptBlock {
                param ($listener, $path)
                $accept = $listener.AcceptTcpClientAsync()
                if (!$accept.Wait(15000)) { throw 'Timed out waiting for the issuer request.' }
                $client = $accept.Result
                try {
                    $client.ReceiveTimeout = 5000
                    $stream = $client.GetStream()
                    $reader = [IO.StreamReader]::new($stream)
                    while ($reader.ReadLine()) { }
                    $payload = [IO.File]::ReadAllBytes($path)
                    $header = [Text.Encoding]::ASCII.GetBytes("HTTP/1.1 200 OK`r`nContent-Type: application/pkix-cert`r`nContent-Length: $($payload.Length)`r`nConnection: close`r`n`r`n")
                    $stream.Write($header, 0, $header.Length)
                    $stream.Write($payload, 0, $payload.Length)
                } finally { $client.Dispose() }
            }
        }
    }

    AfterAll {
        if ($http) { $http.Stop() }
        foreach ($item in @($incompletePeer, $completePeer, $tls13Peer, $unusualPeer, $leaf, $leafWithKey, $leafPublic, $issuer, $issuerPublic, $root, $extra,
                $missingLeaf, $missingIssuer, $missingIssuerPublic) + $keys) {
            if ($item) { $item.Dispose() }
        }
    }

    It 'reports a missing issuer without contacting its URL by default' {
        $report = Get-TlsCertificate 127.0.0.1 -Port $incompletePort -ServerName tls-fixture.test
        $report.LocalError | Should -BeNullOrEmpty
        $report.Local.NameMatches | Should -BeTrue
        $report.Local.PresentedCount | Should -Be 1
        $report.Local.ChainStatus | Should -Contain 'PartialChain'
        $report.Local.Findings.Message -join ' ' | Should -Match 'Could not find the issuer'
        $http.Pending() | Should -BeFalse
    }

    It 'keeps sent order, duplicates, and unrelated certificates apart from the trust path' {
        $report = Get-TlsCertificate 127.0.0.1 -Port $unusualPeer.Port -ServerName tls-fixture.test
        $report.LocalError | Should -BeNullOrEmpty
        $report.Local.PresentedCount | Should -Be 5
        $report.Local.HandshakeSucceeded | Should -BeFalse
        ($report.Local.Certificates.PresentedPosition -join ',') | Should -Be '1,2,3,4,5'
        $expected = $unusualList | ForEach-Object { $_.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256) }
        ($report.Local.Certificates.Fingerprint -join ',') | Should -Be ($expected -join ',')
        $report.Local.Certificates[1].Role | Should -Be 'Extra certificate'
        $report.Local.Certificates[4].Role | Should -Be 'Extra certificate'
        ($report.Local.Certificates.PathPosition -join ',') | Should -Be '1,,3,2,'
        $report.Local.ChainStatus | Should -Contain 'UntrustedRoot'
    }

    It 'negotiates ordinary TLS 1.3 and reports the same cipher and SNI as the server' {
        $report = Get-TlsCertificate 127.0.0.1 -Port $tls13Peer.Port -ServerName tls-fixture.test
        $report.LocalError | Should -BeNullOrEmpty
        $report.Local.Protocol | Should -Be 'TLSv1.3'
        $report.Local.HandshakeSucceeded | Should -BeTrue
        $report.Local.NameMatches | Should -BeTrue
        $report.Local.PresentedCount | Should -BeGreaterOrEqual 2
        $tls13Peer.ServerName | Should -Be 'tls-fixture.test'
        $tls13Peer.CipherSuite | Should -Be $report.Local.CipherSuite
    }

    It 'matches an IP SAN and omits SNI when the target is an IP address' {
        $report = Get-TlsCertificate 127.0.0.1 -Port $completePort
        $report.LocalError | Should -BeNullOrEmpty
        $report.Local.NameMatches | Should -BeTrue
        $report.Local.Protocol | Should -Be 'TLSv1.2'
        $completePeer.ServerName | Should -BeNullOrEmpty
    }

    It 'marks a recovered intermediate as omitted without trusting an incomplete path' {
        $httpJob = Start-TlsIssuerFixture
        try {
            $report = Get-TlsCertificate 127.0.0.1 -Port $incompletePort -ServerName tls-fixture.test -FetchIssuers
            $report.LocalError | Should -BeNullOrEmpty
            $report.Local.PresentedCount | Should -Be 1
            $report.Local.Certificates[1].Name | Should -Be "TLS omitted issuer $fixtureId"
            $report.Local.Certificates[1].Source | Should -Be 'Missing from handshake'
            $report.Local.Certificates[1].PresentedPosition | Should -BeNullOrEmpty
            $report.Local.Trusted | Should -BeFalse
        } finally {
            Remove-Job $httpJob -Force
        }
    }

    It 'downloads peer certificates in sent order, the trust path separately, and a complete file bundle' -Tag 'WebTlsExport' {
        function Complete-TlsReport($request) {
            $start = Invoke-WebRequest "$base/tools/tls/start" -Method Post -Headers @{'X-Network-Tools'='1'} `
                -ContentType application/json -Body (ConvertTo-Json $request) -SkipHttpErrorCheck -TimeoutSec 10
            $start.StatusCode | Should -Be 202 -Because $start.Content
            $deadline = [datetime]::UtcNow.AddSeconds(25)
            while ([datetime]::UtcNow -lt $deadline) {
                $line = $events.ReadLineAsync()
                if (!$line.Wait(10000) -or $null -eq $line.Result) { throw 'TLS event stream stopped.' }
                if (!$line.Result.StartsWith('data: ')) { continue }
                $event = $line.Result.Substring(6) | ConvertFrom-Json
                foreach ($run in $event.runs) {
                    if ($run.slot -eq 'tls' -and $run.id -ne $oldId -and $run.status -in 'Completed','Failed') {
                        $run.status | Should -Be 'Completed' -Because $run.message
                        return $run
                    }
                }
            }
            throw 'Timed out waiting for the TLS report.'
        }

        $probe = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
        $probe.Start()
        $port = $probe.LocalEndpoint.Port
        $probe.Stop()
        $base = "http://127.0.0.1:$port"
        $web = Start-ThreadJob -ArgumentList (Resolve-Path $modulePath).Path, $port, $TestDrive {
            param ($manifest, $port, $folder)
            Import-Module $manifest -ErrorAction Stop
            Start-NetworkToolsWebUI -Port $port -NoBrowser -OutputPath $folder
        }
        $peer = [TlsInspectorPeer]::new([Security.Cryptography.X509Certificates.X509Certificate2[]]@($missingLeaf, $extra, $extra))
        $client = [Net.Http.HttpClient]::new()
        try {
            for ($i = 0; $i -lt 60; $i++) {
                try { $null = Invoke-WebRequest "$base/tools.json" -TimeoutSec 2; break }
                catch { if ($web.State -eq 'Failed') { Receive-Job $web -ErrorAction Stop }; Start-Sleep -Milliseconds 100 }
            }
            $events = [IO.StreamReader]::new($client.GetStreamAsync("$base/events").GetAwaiter().GetResult())
            $httpJob = Start-TlsIssuerFixture
            $handshake = Complete-TlsReport @{ ComputerName = "127.0.0.1:$($peer.Port)"; ServerName = 'tls-fixture.test'; FetchIssuers = $true }
            $local = $handshake.tls.Local
            $handshake.tls.LocalError | Should -BeNullOrEmpty
            $local.PresentedCount | Should -Be 3
            $local.Certificates.Source | Should -Contain 'Missing from handshake'
            # The fixture answers every ClientHello with a TLS 1.2 ServerHello.
            $handshake.tls.PostQuantum.KeyExchange.Status | Should -Be 'NoTls13'
            $handshake.tls.PostQuantum.KeyExchange.Groups.Count | Should -Be 4
            $handshake.tls.PostQuantum.Chain.Status | Should -Be 'Classical'
            @($local.Certificates.PostQuantum.Key) | Should -Contain 'RSA 2048 bits'
            $export = "$base/tools/tls/export/$($handshake.id)"
            $peerRows = @($local.Certificates | Where-Object Source -eq Presented)
            $pathRows = @($local.Certificates | Where-Object PathPosition -ne $null | Sort-Object PathPosition)
            $peerPem = $client.GetStringAsync("$export/all/pem").GetAwaiter().GetResult()
            $peerPem | Should -BeExactly ($peerRows.Pem -join '') -Because 'the peer bundle contains only the sent list, including duplicates' -ErrorAction Continue
            $pathResponse = Invoke-WebRequest "$export/path/pem" -SkipHttpErrorCheck -TimeoutSec 5
            $pathResponse.StatusCode | Should -Be 200 -Because 'the trust path has its own export' -ErrorAction Continue
            if ($pathResponse.StatusCode -eq 200) {
                [Text.Encoding]::ASCII.GetString($pathResponse.Content) | Should -BeExactly ($pathRows.Pem -join '')
            }

            $oldId = $handshake.id
            $file = Complete-TlsReport @{ TlsSource = 'Local file'; FileName = 'chain.pem'
                CertificateData = [Convert]::ToBase64String([IO.File]::ReadAllBytes($chain)) }
            $file.tls.File.Certificates.Count | Should -Be 2
            $file.tls.PostQuantum.Summary | Should -Be 'Certificate chain: classical only (deprecated after 2030, disallowed after 2035)'
            $fileExport = "$base/tools/tls/export/$($file.id)"
            $client.GetStringAsync("$fileExport/all/pem").GetAwaiter().GetResult() | Should -BeExactly ($file.tls.File.Certificates.Pem -join '')
            [Convert]::ToBase64String($client.GetByteArrayAsync("$fileExport/0/der").GetAwaiter().GetResult()) |
                Should -BeExactly ([Convert]::ToBase64String($issuerPublic.RawData))
            if ($PSVersionTable.PSVersion -ge [version]'7.1') {
                $oldId = $file.id
                $csrDer = $leafRequest.CreateSigningRequest()
                $csrText = "-----BEGIN CERTIFICATE REQUEST-----`n$([Convert]::ToBase64String($csrDer, 'InsertLineBreaks'))`n-----END CERTIFICATE REQUEST-----"
                $pasted = Complete-TlsReport @{ TlsSource = 'Pasted text'; FileName = 'Pasted text'
                    CertificateData = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($csrText)) }
                $pasted.settings.TlsSource | Should -Be 'Pasted text'
                $pasted.settings.PSObject.Properties.Name | Should -Not -Contain 'CertificateData'
                $pasted.tls.File.Request.SignatureValid | Should -BeTrue
                ($pasted.tls.File.Request.Extensions | Where-Object Oid -eq '2.5.29.17').Value | Should -Match 'dns: tls-fixture.test'
            }
        } finally {
            if ($events) { $events.Dispose() }
            $client.Dispose()
            $peer.Dispose()
            if ($httpJob) { Remove-Job $httpJob -Force }
            Remove-Job $web -Force
        }
    }

    It 'preserves presentation order, parses a chain, and returns X.509 detail for every certificate' {
        $report = Get-TlsCertificate 127.0.0.1 -Port $completePort -ServerName tls-fixture.test
        $report.LocalError | Should -BeNullOrEmpty
        $report.Local.NameMatches | Should -BeTrue
        $report.Local.Protocol | Should -Match '^TLSv1\.[23]$'
        $report.Local.PresentedCount | Should -BeGreaterOrEqual 2
        $report.Local.Trusted | Should -BeFalse
        $report.Local.ChainStatus.Count | Should -BeGreaterThan 0
        $sent = @($report.Local.Certificates | Where-Object Source -eq 'Presented')
        ($sent.PresentedPosition -join ',') | Should -Be ((1..$report.Local.PresentedCount) -join ',')
        $report.Local.Leaf.SubjectAltNames | Should -Match 'tls-fixture\.test'
        $report.Local.Leaf.ValidFrom | Should -BeLessThan $report.Local.Leaf.ValidTo
        $report.Local.Leaf.ValidityStatus | Should -Be 'ExpiresSoon'
        $report.Local.Leaf.Issues.Message | Should -Match '^Certificate expires in \d+ days\.$'
        foreach ($certificate in $report.Local.Certificates) {
            $certificate.CertificateText | Should -Match 'Certificate:'
            $certificate.CertificateText | Should -Match 'Signature value:'
            $certificate.Fingerprint | Should -Match '^[0-9A-F]{64}$'
        }
    }

    It 'accepts a TLS URL with an inline port and ignores the URL path' {
        $report = Get-TlsCertificate "https://127.0.0.1:$completePort/status?full=true" -ServerName tls-fixture.test
        $report.LocalError | Should -BeNullOrEmpty
        $report.Port | Should -Be $completePort
        $report.Local.Leaf.Name | Should -Be 'tls-fixture.test'
    }

    It 'accepts piped targets and a positional port and displays the effective SNI name' {
        $reports = @('127.0.0.1', "https://127.0.0.1:$completePort" |
            Get-TlsCertificate -Port $completePort -Sni tls-fixture.test)
        $reports.Count | Should -Be 2
        ($reports.Local.NameMatches -join ',') | Should -Be 'True,True'
        $reports[0] | Out-String | Should -Match '(?m)^Server name\s+: tls-fixture\.test'
        $reports[0] | Out-String | Should -Not -Match '(?m)^External\s+:'

        $leaf = Get-TlsCertificate -Target 127.0.0.1 $completePort -Sni tls-fixture.test -As Leaf
        $leaf.Fingerprint | Should -Be $reports[0].Local.Leaf.Fingerprint
        Get-TlsCertificate 127.0.0.1 $completePort -Sni tls-fixture.test -As Pem | Should -BeExactly $leaf.Pem
        $rows = @(Get-TlsCertificate 127.0.0.1 $completePort -Sni tls-fixture.test -As Certificates)
        ($rows.Fingerprint -join ',') | Should -Be ($reports[0].Local.Certificates.Fingerprint -join ',')
    }

    It 'reports local connection failures as PowerShell errors in direct output modes' {
        Mock Get-TlsInspectorLocalView -ModuleName Network-Tools { throw 'Fixture connection failed.' }
        $errors = @()
        $pem = 'first.test', 'second.test' | Get-TlsCertificate -As Pem -ErrorAction SilentlyContinue -ErrorVariable errors
        $pem | Should -BeNullOrEmpty
        @($errors | Where-Object FullyQualifiedErrorId -Like 'TlsCertificateUnavailable,*').Count | Should -Be 2
        (Get-TlsCertificate first.test).LocalError | Should -Be 'Fixture connection failed.'
        { Get-TlsCertificate first.test -As Leaf -ErrorAction Stop } | Should -Throw '*Fixture connection failed*'
        { Get-TlsCertificate first.test -External -As Pem } | Should -Throw '*requires -As Report*'
    }

    It 'resolves <Address> to <HostName> on port <Port>' -TestCases @(
        @{ Address = 'example.org:8443'; HostName = 'example.org'; Port = 8443 }
        @{ Address = 'ldaps://example.org'; HostName = 'example.org'; Port = 636 }
        @{ Address = '[::1]:9443'; HostName = '::1'; Port = 9443 }
        @{ Address = '2001:db8::1'; HostName = '2001:db8::1'; Port = 443 }
    ) {
        param ($Address, $HostName, $Port)
        InModuleScope Network-Tools -Parameters @{ Address = $Address; HostName = $HostName; Port = $Port } {
            $endpoint = Resolve-TlsInspectorEndpoint $Address
            $endpoint.ComputerName | Should -Be $HostName
            $endpoint.Port | Should -Be $Port
        }
    }

    It 'rejects ambiguous ports and non-TLS schemes before connecting' {
        { Get-TlsCertificate 'example.org:8443' -Port 443 } | Should -Throw '*different ports*'
        { Get-TlsCertificate 'example.org:65536' } | Should -Throw '*1 to 65535*'
        { Get-TlsCertificate 'smtp://example.org' } | Should -Throw '*STARTTLS*'
    }

    It 'reports the underlying TLS handshake timeout' {
        $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
        $listener.Start()
        try {
            $report = Get-TlsCertificate 127.0.0.1 -Port $listener.LocalEndpoint.Port -TimeoutMs 500
            $report.LocalError | Should -Be 'TLS handshake timed out after 500 ms.'
        } finally { $listener.Stop() }
    }

    It 'inspects a protected PKCS#12 file and keeps its key out of the report and downloads' {
        $inputFile = Join-Path $TestDrive 'protected.p12'
        $bundle = [Security.Cryptography.X509Certificates.X509Certificate2Collection]::new()
        $bundle.AddRange([Security.Cryptography.X509Certificates.X509Certificate2[]]@($leafWithKey, $issuerPublic, $root))
        [IO.File]::WriteAllBytes($inputFile, $bundle.Export('Pfx', 'local test password'))
        $password = ConvertTo-SecureString 'local test password' -AsPlainText -Force
        $report = Get-TlsCertificate -LiteralPath $inputFile -Password $password
        $report.File.Format | Should -Be 'PKCS#12'
        $report.File.Certificates.Count | Should -Be 3
        $report.File.Certificates.Name | Should -Contain 'tls-fixture.test'
        $report | ConvertTo-Json -Depth 8 | Should -Not -Match 'PRIVATE KEY|local test password'
        { Get-TlsCertificate -LiteralPath $inputFile } | Should -Throw '*Check the password*'
        InModuleScope Network-Tools -Parameters @{ Rows = $report.File.Certificates } {
            $data = Export-TlsInspectorCertificates $Rows pkcs12
            $collection = [Security.Cryptography.X509Certificates.X509Certificate2Collection]::new()
            try {
                $collection.Import($data, '', 'EphemeralKeySet')
                $collection.Count | Should -Be 3
                $collection.HasPrivateKey | Should -Not -Contain $true
            } finally { foreach ($cert in $collection) { $cert.Dispose() } }
        }
    }

    It 'accepts piped file objects and displays the file name, format, and certificates' {
        $path = Join-Path $TestDrive '[chain].pem'
        Copy-Item -LiteralPath $chain -Destination $path
        $files = Get-Item -LiteralPath $path, $chain
        $reports = @($files | Get-TlsCertificate)
        $reports.Count | Should -Be 2
        $reports[0].File.Name | Should -Be '[chain].pem'
        $display = $reports[0] | Out-String
        $display | Should -Match '(?m)^File\s+: \[chain\]\.pem'
        $display | Should -Match '(?m)^Format\s+: PEM'
        $display | Should -Match '(?m)^Certificates\s+: TLS test issuer '
        $display | Should -Not -Match '(?m)^Target\s+:'

        $certificates = @(Get-Item -LiteralPath $path | Get-TlsCertificate -As Certificates)
        ($certificates.Fingerprint -join ',') | Should -Be ($reports[0].File.Certificates.Fingerprint -join ',')
        $pem = @(Get-TlsCertificate -LiteralPath $path -As Pem)
        ($pem -join '') | Should -BeExactly ($certificates.Pem -join '')
        $text = @(Get-TlsCertificate -LiteralPath $path -As Text)
        ($text -join '') | Should -BeExactly ($certificates.CertificateText -join '')
    }

    It 'round trips the certificate fingerprints through <Format> export' -TestCases @(
        @{ Format = 'pem'; Label = 'PEM'; Bundle = $true }
        @{ Format = 'der'; Label = 'DER'; Bundle = $false }
        @{ Format = 'base64'; Label = 'Base64 DER'; Bundle = $false }
        @{ Format = 'pkcs7'; Label = 'PKCS#7'; Bundle = $true }
    ) {
        param ($Format, $Label, $Bundle)
        $rows = (Get-TlsCertificate -LiteralPath $chain).File.Certificates
        if (!$Bundle) { $rows = @($rows[0]) }
        $path = Join-Path $TestDrive "export.$Format"
        InModuleScope Network-Tools -Parameters @{ Rows = $rows; Format = $Format; Path = $path } {
            [IO.File]::WriteAllBytes($Path, (Export-TlsInspectorCertificates $Rows $Format))
        }
        $report = Get-TlsCertificate -LiteralPath $path
        $report.File.Format | Should -Be $Label
        ($report.File.Certificates.Fingerprint | Sort-Object) -join ',' | Should -Be (($rows.Fingerprint | Sort-Object) -join ',')
    }

    It 'returns an inspectable certificate when the expected name differs' {
        $report = Get-TlsCertificate 127.0.0.1 -Port $completePort -ServerName mismatch.test
        $report.Local.NameMatches | Should -BeFalse
        $report.Local.Leaf.Name | Should -Be 'tls-fixture.test'
        $report.Local.Findings.Message | Should -Contain 'The leaf certificate does not cover mismatch.test.'
    }

    It 'starts a CSR from the leaf of a loopback TLS endpoint' -Skip:($PSVersionTable.PSVersion -lt [version]'7.1') {
        $draft = New-CertificateRequest -FromEndpoint "127.0.0.1:$completePort" -Sni tls-fixture.test -AsSettings
        $draft.settings.subject.value | Should -Contain 'tls-fixture.test'
        $draft.settings.san.value | Should -Contain '127.0.0.1'
        $draft.settings.extendedKeyUsage | Should -Contain 'serverAuth'
    }

    It 'reports the external leaf separately and compares fingerprints' {
        Mock Invoke-RestMethod -ModuleName Network-Tools {
            $port = [int]([uri]::UnescapeDataString($Uri.Query) -split ':')[-1]
            @{ ok = $true; data = @{ host = 'public.example.org'; port = $port; authorized = $true
                fingerprint256 = 'AB' * 32; protocol = 'TLSv1.3'; subject = @{ CN = 'public.example.org' }
                issuer = @{ CN = 'Public issuer' }; chain = @()
                validFrom = [datetime]::UtcNow.AddDays(-3).ToString('o')
                validTo = [datetime]::UtcNow.AddDays(20).ToString('o') } }
        }
        $report = Get-TlsCertificate 127.0.0.1 -Port $completePort -ServerName public.example.org -External
        $report.Local.Leaf.Name | Should -Be 'tls-fixture.test'
        $report.External.IssuerName | Should -Be 'Public issuer'
        $report.External.ValidityStatus | Should -Be 'ExpiresSoon'
        $report.Comparison | Should -Be 'Different'
        Should -Invoke Invoke-RestMethod -ModuleName Network-Tools -Exactly 1 -ParameterFilter { $Uri -match 'host=public\.example\.org%3A\d+$' }
    }

    It 'keeps the local result when the external hostname is private' {
        Mock Invoke-RestMethod -ModuleName Network-Tools { throw 'unexpected request' }
        $report = Get-TlsCertificate 127.0.0.1 -Port $completePort -ServerName tls-fixture.test -External
        $report.Local.Leaf.Name | Should -Be 'tls-fixture.test'
        $report.ExternalError | Should -Match 'requires a public DNS hostname'
        Should -Invoke Invoke-RestMethod -ModuleName Network-Tools -Exactly 0
    }

    It 'reports an external certificate as expired when only the expired flag is present' {
        InModuleScope Network-Tools {
            Mock Invoke-RestMethod {
                @{ ok = $true; data = @{ host = 'public.example.org'; port = 443
                    fingerprint256 = 'AB' * 32; expired = $true; daysUntilExpiry = $null } }
            }
            $view = Get-TlsInspectorExternalView 'public.example.org' 443 500 30
            $view.ValidityStatus | Should -Be 'Expired'
        }
    }

    It 'adds a post-quantum readiness summary to the server report' {
        $report = Get-TlsCertificate 127.0.0.1 -Port $tls13Peer.Port -ServerName tls-fixture.test
        # The fixture uses the platform TLS stack, so its hybrid support depends on the runtime and OS.
        $report.PostQuantum.KeyExchange.Status | Should -BeIn 'Preferred', 'NotPreferred', 'NotSupported', 'Supported'
        $report.PostQuantum.Summary[0] | Should -BeLike 'Hybrid PQ key exchange: *'
        $report.PostQuantum.Chain.Status | Should -Be 'Classical'
        $report.PostQuantum.Summary[-1] | Should -Be 'Certificate chain: classical only (deprecated after 2030, disallowed after 2035)'
        $report.Local.Leaf.PostQuantum.Key | Should -Be 'RSA 2048 bits'
        $report | Out-String -Width 400 | Should -Match '(?m)^Post-quantum\s+: Hybrid PQ key exchange: '

        $skipped = Get-TlsCertificate 127.0.0.1 -Port $tls13Peer.Port -ServerName tls-fixture.test -SkipKeyExchangeProbe
        $skipped.PostQuantum.KeyExchange | Should -BeNullOrEmpty
        $skipped.PostQuantum.Summary | Should -Be 'Certificate chain: classical only (deprecated after 2030, disallowed after 2035)'
    }
}

Describe 'TLS post-quantum key exchange' -Tag 'TlsCertificate', 'TlsPostQuantum' {
    BeforeAll {
        if (!('TlsHybridPeer' -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot 'fixtures/TlsHybridPeer.cs') }
        function Invoke-KeyExchangeProbe([int]$Port, [int]$TimeoutMs = 3000) {
            InModuleScope Network-Tools -Parameters @{ Port = $Port; TimeoutMs = $TimeoutMs } {
                Get-TlsInspectorKeyExchange 127.0.0.1 pq-fixture.test $Port $TimeoutMs ([Threading.CancellationToken]::None)
            }
        }
    }

    It 'reports <Status> when the server <Behavior>' -TestCases @(
        @{ Status = 'Preferred'; Behavior = 'prefers X25519MLKEM768'; Groups = 0x11EC, 29
            Summary = 'Hybrid PQ key exchange: supported, preferred'; Preferred = 'X25519MLKEM768'; Supported = 'X25519MLKEM768' }
        @{ Status = 'Preferred'; Behavior = 'retries for a SecP256r1MLKEM768 share'; Groups = 0x11EB, 29, 0x11EC
            Summary = 'Hybrid PQ key exchange: supported, preferred'; Preferred = 'SecP256r1MLKEM768'
            Supported = 'X25519MLKEM768,SecP256r1MLKEM768' }
        @{ Status = 'NotPreferred'; Behavior = 'supports X25519MLKEM768 but prefers X25519'; Groups = 29, 0x11EC
            Summary = 'Hybrid PQ key exchange: supported, not preferred (server chose X25519)'; Preferred = 'X25519'
            Supported = 'X25519MLKEM768'; Advice = '*List X25519MLKEM768 ahead of classical groups*' }
        @{ Status = 'NotSupported'; Behavior = 'offers only classical groups'; Groups = 29, 23
            Summary = 'Hybrid PQ key exchange: not supported'; Supported = ''; Advice = '*Enable X25519MLKEM768*' }
        @{ Status = 'NotSupported'; Behavior = 'accepts only the obsolete Kyber draft'; Groups = 0x6399, 29
            Summary = 'Hybrid PQ key exchange: not supported'; Supported = 'X25519Kyber768Draft00 (obsolete)'
            Advice = '*X25519Kyber768Draft00, an obsolete pre-standard group*' }
        @{ Status = 'LargeHelloBlocked'; Behavior = 'sits behind a path that resets browser-sized ClientHellos'; Groups = 0x11EC, 29
            ResetAbove = 1024; Summary = 'Hybrid PQ key exchange: supported, but a browser-sized ClientHello got no reply'
            Supported = 'X25519MLKEM768'; Advice = '*Connection reset*firewall, load balancer, or intrusion prevention system*' }
        @{ Status = 'NoTls13'; Behavior = 'refuses TLS 1.3'; Groups = 29; RejectTls13 = $true
            Summary = 'Hybrid PQ key exchange: unavailable (the server did not accept TLS 1.3)'; Supported = ''
            Advice = '*protocol_version alert*enable TLS 1.3*' }
        @{ Status = 'Inconclusive'; Behavior = 'resets every connection'; Groups = 29; ResetAbove = 0
            Summary = 'Hybrid PQ key exchange: inconclusive (no reply to TLS 1.3 probes)'; Supported = ''
            Advice = '*Connection reset*another network*' }
    ) {
        $peer = [TlsHybridPeer]::new([int[]]$Groups)
        try {
            if ($null -ne $ResetAbove) { $peer.ResetAbove = $ResetAbove }
            $peer.RejectTls13 = [bool]$RejectTls13
            $result = Invoke-KeyExchangeProbe $peer.Port
            $result.Status | Should -Be $Status
            $result.Summary | Should -Be $Summary
            $result.SupportedGroups -join ',' | Should -Be $Supported
            if ($Preferred) { $result.PreferredGroup | Should -Be $Preferred }
            if ($Advice) { $result.Advice -join ' ' | Should -BeLike $Advice }
            else { $result.Advice | Should -BeNullOrEmpty }
            $peer.Connections | Should -Be 6
        } finally { $peer.Dispose() }
    }

    It 'lists each hybrid group with the reason it is unavailable' {
        $peer = [TlsHybridPeer]::new([int[]](0x11EC, 0x6399, 29))
        try { $result = Invoke-KeyExchangeProbe $peer.Port }
        finally { $peer.Dispose() }
        $result.Groups.Group | Should -Be 'X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024', 'X25519Kyber768Draft00'
        $result.Groups.Code | Should -Be '0x11EC', '0x11EB', '0x11ED', '0x6399'
        $result.Groups.Result | Should -Be 'Supported', 'Not supported', 'Not supported', 'Supported'
        $result.Groups[1].Detail | Should -Be 'handshake_failure alert'
        $result.Groups[3].Obsolete | Should -BeTrue
        ($result.Probes | Where-Object Name -eq 'Preference').Outcome | Should -Be 'ServerHello'
        ($result.Probes | Where-Object Name -eq 'X25519MLKEM768').Outcome | Should -Be 'HelloRetryRequest'
    }

    It 'sends small single-group probes and one browser-sized ClientHello' {
        $peer = [TlsHybridPeer]::new([int[]](0x11EC, 29))
        try {
            $result = Invoke-KeyExchangeProbe $peer.Port
            $sizes = @($peer.LargestHellos | Sort-Object)
        } finally { $peer.Dispose() }
        $sizes.Count | Should -Be 6
        @($sizes | Where-Object { $_ -gt 1400 }).Count | Should -Be 1
        @($sizes | Where-Object { $_ -lt 600 }).Count | Should -Be 5
        ($result.Probes | Where-Object Name -eq 'Preference').HelloBytes | Should -Be $sizes[-1]
    }

    It 'pads a ClientHello that would fall between 256 and 511 bytes' {
        $lengths = InModuleScope Network-Tools {
            $type = "$(Initialize-TlsInspector).KeyExchangeProbe" -as [type]
            foreach ($size in 1..12) {
                $name = (@('a' * 60) * $size -join '.').Substring(0, [math]::Min(250, 61 * $size - 1))
                $type::ClientHello($name, [int[]]@(0x11EC), $false).Length - 5
            }
        }
        $lengths | Where-Object { $_ -ge 256 -and $_ -lt 512 } | Should -BeNullOrEmpty
        $lengths | Should -Contain 512
    }

    It 'derives X25519 key shares from a scalar as RFC 7748 does' {
        # Servers that validate X25519 public keys reject random bytes, so the shares must be real keys.
        $keys = InModuleScope Network-Tools {
            $method = ("$(Initialize-TlsInspector).KeyExchangeProbe" -as [type]).GetMethod('X25519PublicKey', [Reflection.BindingFlags]'NonPublic, Static')
            foreach ($scalar in '77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a',
                '5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb') {
                [byte[]]$bytes = $scalar -split '(..)' -ne '' | ForEach-Object { [Convert]::ToByte($_, 16) }
                ([BitConverter]::ToString($method.Invoke($null, [object[]]@(, $bytes))) -replace '-').ToLowerInvariant()
            }
        }
        $keys | Should -Be '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a',
            'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f'
    }

    It 'reports a silent server as inconclusive' {
        $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
        $listener.Start()
        try { $result = Invoke-KeyExchangeProbe $listener.LocalEndpoint.Port 300 }
        finally { $listener.Stop() }
        $result.Status | Should -Be 'Inconclusive'
        ($result.Probes.Outcome | Sort-Object -Unique) | Should -Be 'Timeout'
    }

    It 'reports an unreachable server without throwing' {
        $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
        $listener.Start()
        $port = $listener.LocalEndpoint.Port
        $listener.Stop()
        $result = Invoke-KeyExchangeProbe $port
        $result.Status | Should -Be 'Unreachable'
        $result.Summary | Should -Be 'Hybrid PQ key exchange: not checked (could not reconnect)'
        $result.Advice | Should -Not -BeNullOrEmpty
    }
}

Describe 'TLS certificate post-quantum audit' -Tag 'TlsCertificate', 'TlsPostQuantum' {
    BeforeAll {
        if (!('RawCertificate' -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot 'fixtures/RawCertificate.cs') }
        $now = [datetimeoffset]::UtcNow
        $sha256 = [Security.Cryptography.HashAlgorithmName]::SHA256
        $pkcs1 = [Security.Cryptography.RSASignaturePadding]::Pkcs1
        $disposables = [Collections.Generic.List[IDisposable]]::new()
        function New-IssuedCertificate($Key, [string]$Name, $Issuer, [Security.Cryptography.HashAlgorithmName]$Hash = $sha256) {
            $request = if ($Key -is [Security.Cryptography.RSA]) {
                [Security.Cryptography.X509Certificates.CertificateRequest]::new("CN=$Name", $Key, $Hash, $pkcs1)
            } else { [Security.Cryptography.X509Certificates.CertificateRequest]::new("CN=$Name", $Key, $Hash) }
            $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
            $cert = if ($Issuer) { $request.Create($Issuer, $now.AddDays(-1), $now.AddDays(10), [byte[]](1..8)) }
                else { $request.CreateSelfSigned($now.AddDays(-1), $now.AddDays(10)) }
            $disposables.Add($cert)
            $cert.RawData
        }
        $rsaIssuerKey = [Security.Cryptography.RSA]::Create(2048)
        $ecIssuerKey = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP384)
        $disposables.AddRange([IDisposable[]]@($rsaIssuerKey, $ecIssuerKey))
        $rsaIssuer = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=Audit RSA issuer', $rsaIssuerKey, $sha256, $pkcs1)
        $rsaIssuer.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
        $rsaIssuer = $rsaIssuer.CreateSelfSigned($now.AddDays(-2), $now.AddDays(20))
        $ecIssuer = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=Audit EC issuer', $ecIssuerKey, [Security.Cryptography.HashAlgorithmName]::SHA384)
        $ecIssuer.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
        $ecIssuer = $ecIssuer.CreateSelfSigned($now.AddDays(-2), $now.AddDays(20))
        $disposables.AddRange([IDisposable[]]@($rsaIssuer, $ecIssuer))
        $keys = @{}
        foreach ($size in 1024, 2048, 3072) { $keys["RSA $size"] = [Security.Cryptography.RSA]::Create($size) }
        foreach ($curve in 'nistP256', 'nistP384', 'nistP521') {
            $keys[$curve] = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::$curve)
        }
        $disposables.AddRange([IDisposable[]]@($keys.Values))
        $sha1Rsa = '1.2.840.113549.1.1.5'
        $mlDsa65 = '2.16.840.1.101.3.4.3.18'
        $certificates = @{
            'RSA 2048' = New-IssuedCertificate $keys['RSA 2048'] 'RSA 2048 leaf' $rsaIssuer
            'RSA 3072' = New-IssuedCertificate $keys['RSA 3072'] 'RSA 3072 leaf' $rsaIssuer
            'RSA 1024' = New-IssuedCertificate $keys['RSA 1024'] 'RSA 1024 leaf' $rsaIssuer
            'P-256' = New-IssuedCertificate $keys['nistP256'] 'P-256 leaf' $ecIssuer ([Security.Cryptography.HashAlgorithmName]::SHA384)
            'P-384' = New-IssuedCertificate $keys['nistP384'] 'P-384 leaf' $ecIssuer ([Security.Cryptography.HashAlgorithmName]::SHA384)
            'P-521' = New-IssuedCertificate $keys['nistP521'] 'P-521 leaf' $ecIssuer ([Security.Cryptography.HashAlgorithmName]::SHA384)
            'RSA issuer' = $rsaIssuer.RawData
            'SHA-1 leaf' = [RawCertificate]::Build($keys['RSA 2048'].ExportSubjectPublicKeyInfo(), $sha1Rsa, 'SHA-1 leaf', 'Audit RSA issuer')
            'SHA-1 root' = [RawCertificate]::Build($keys['RSA 2048'].ExportSubjectPublicKeyInfo(), $sha1Rsa, 'SHA-1 root', 'SHA-1 root')
            'ML-DSA-65' = [RawCertificate]::Build($mlDsa65, 1952, $mlDsa65, 'ML-DSA leaf', 'SLH-DSA issuer')
            'SLH-DSA' = [RawCertificate]::Build('2.16.840.1.101.3.4.3.20', 32, '2.16.840.1.101.3.4.3.20', 'SLH-DSA issuer', 'SLH-DSA root')
            'Composite' = [RawCertificate]::Build('1.3.6.1.5.5.7.6.45', 2017, '1.3.6.1.5.5.7.6.45', 'Composite leaf', 'Composite issuer')
            'ML-DSA under RSA' = [RawCertificate]::Build($mlDsa65, 1952, '1.2.840.113549.1.1.11', 'ML-DSA leaf', 'Audit RSA issuer')
            'Unknown' = [RawCertificate]::Build('1.3.6.1.4.1.55555.1', 64, '1.3.6.1.4.1.55555.2', 'Unknown leaf', 'Unknown issuer')
        }
        function Get-AuditReport([string[]]$Names) {
            $path = Join-Path $TestDrive "$([guid]::NewGuid().ToString('N')).pem"
            [IO.File]::WriteAllLines($path, @(foreach ($name in $Names) {
                '-----BEGIN CERTIFICATE-----'
                [Convert]::ToBase64String($certificates[$name], 'InsertLineBreaks')
                '-----END CERTIFICATE-----'
            }))
            Get-TlsCertificate -LiteralPath $path
        }
    }

    AfterAll { foreach ($item in $disposables) { $item.Dispose() } }

    It 'rates <Name> as <Status>' -TestCases @(
        @{ Name = 'RSA 2048'; Key = 'RSA 2048 bits'; Signature = 'sha256RSA'; Status = 'Classical' }
        @{ Name = 'RSA 3072'; Key = 'RSA 3072 bits'; Signature = 'sha256RSA'; Status = 'Classical' }
        @{ Name = 'P-256'; Key = 'ECDSA P-256'; Signature = 'sha384ECDSA'; Status = 'Classical' }
        @{ Name = 'P-384'; Key = 'ECDSA P-384'; Signature = 'sha384ECDSA'; Status = 'Classical' }
        @{ Name = 'P-521'; Key = 'ECDSA P-521'; Signature = 'sha384ECDSA'; Status = 'Classical' }
        @{ Name = 'RSA 1024'; Key = 'RSA 1024 bits'; Signature = 'sha256RSA'; Status = 'Unacceptable'; Reason = 'RSA key under 2048 bits (1024)' }
        @{ Name = 'SHA-1 leaf'; Key = 'RSA 2048 bits'; Signature = 'sha1RSA'; Status = 'Unacceptable'; Reason = 'SHA-1 signature' }
        @{ Name = 'SHA-1 root'; Key = 'RSA 2048 bits'; Signature = 'sha1RSA'; Status = 'Classical'; SignatureStatus = 'Not relied on (self-signed)' }
        @{ Name = 'ML-DSA-65'; Key = 'ML-DSA-65'; Signature = 'ML-DSA-65'; Status = 'PostQuantum' }
        @{ Name = 'SLH-DSA'; Key = 'SLH-DSA-SHA2-128s'; Signature = 'SLH-DSA-SHA2-128s'; Status = 'PostQuantum' }
        @{ Name = 'Composite'; Key = 'Composite MLDSA65-ECDSA-P256-SHA512'; Signature = 'Composite MLDSA65-ECDSA-P256-SHA512'; Status = 'PostQuantum' }
        @{ Name = 'ML-DSA under RSA'; Key = 'ML-DSA-65'; Signature = 'sha256RSA'; Status = 'Classical' }
        @{ Name = 'Unknown'; Key = '1.3.6.1.4.1.55555.1'; Signature = '1.3.6.1.4.1.55555.2'; Status = 'Unknown' }
    ) {
        $audit = (Get-AuditReport $Name).File.Certificates[0].PostQuantum
        $audit.Key | Should -Be $Key
        $audit.Signature | Should -Be $Signature
        $audit.Status | Should -Be $Status
        $timeline = @{ Classical = 'Acceptable now; deprecated after 2030; disallowed after 2035'; Unacceptable = 'Unacceptable now'
            PostQuantum = 'Quantum-resistant'; Unknown = 'Algorithm not recognized' }
        $audit.Timeline | Should -Be $timeline[$Status]
        if ($Reason) { $audit.Reasons | Should -Be $Reason } else { $audit.Reasons | Should -BeNullOrEmpty }
        if ($SignatureStatus) { $audit.SignatureStatus | Should -Be $SignatureStatus }
    }

    It 'summarizes a <Kind> chain' -TestCases @(
        @{ Kind = 'classical'; Names = 'RSA 2048', 'RSA issuer'; Status = 'Classical'
            Summary = 'Certificate chain: classical only (deprecated after 2030, disallowed after 2035)' }
        @{ Kind = 'post-quantum'; Names = 'ML-DSA-65', 'SLH-DSA'; Status = 'PostQuantum'; Summary = 'Certificate chain: post-quantum' }
        @{ Kind = 'mixed'; Names = 'ML-DSA-65', 'RSA 2048'; Status = 'Mixed'
            Summary = 'Certificate chain: partly post-quantum (classical parts deprecated after 2030, disallowed after 2035)' }
        @{ Kind = 'post-quantum leaf under a classical issuer'; Names = 'ML-DSA under RSA', 'RSA issuer'; Status = 'Mixed'
            Summary = 'Certificate chain: partly post-quantum (classical parts deprecated after 2030, disallowed after 2035)' }
        @{ Kind = 'weak'; Names = 'RSA 1024', 'SHA-1 leaf', 'RSA issuer'; Status = 'Unacceptable'
            Summary = 'Certificate chain: already unacceptable (RSA key under 2048 bits (1024) on RSA 1024 leaf; SHA-1 signature on SHA-1 leaf)' }
        @{ Kind = 'unrecognized'; Names = 'Unknown', 'RSA issuer'; Status = 'Unknown'
            Summary = 'Certificate chain: includes algorithms the inspector does not recognize' }
    ) {
        $report = Get-AuditReport $Names
        $report.PostQuantum.Chain.Status | Should -Be $Status
        $report.PostQuantum.Chain.Summary | Should -Be $Summary
        $report.PostQuantum.KeyExchange | Should -BeNullOrEmpty
        $report.PostQuantum.Summary | Should -Be $Summary
        $report | Out-String -Width 400 | Should -Match "(?m)^Post-quantum\s+: $([regex]::Escape($Summary))"
    }
}

Describe 'New-CertificateRequest' -Tag 'CertificateRequests' -Skip:($PSVersionTable.PSVersion -lt [version]'7.1') {
    BeforeAll {
        $rsa = [Security.Cryptography.RSA]::Create(1024)
        $ec = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP256)
        $hash = [Security.Cryptography.HashAlgorithmName]::SHA256
        $padding = [Security.Cryptography.RSASignaturePadding]::Pkcs1
        $legacyRequest = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=*.fixture.test,O=Example', $rsa, $hash, $padding)
        $ecRequest = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=ec.fixture.test', $ec, $hash)
        $san = [Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
        $san.AddDnsName('*.fixture.test')
        $san.AddEmailAddress('admin@fixture.test')
        $legacyRequest.CertificateExtensions.Add($san.Build($true))
        $legacyRequest.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new('DigitalSignature,KeyEncipherment', $true))
        $legacyRequest.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false, $false, 0, $true))
        $purposes = [Security.Cryptography.OidCollection]::new()
        $null = $purposes.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.1'))
        $legacyRequest.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($purposes, $false))
        $legacyRequest.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509SubjectKeyIdentifierExtension]::new($legacyRequest.PublicKey, $false))
        $legacyRequest.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509Extension]::new('1.3.6.1.5.5.7.1.24', [byte[]](48,3,2,1,5), $false))
        $now = [datetimeoffset]::UtcNow
        $legacy = $legacyRequest.CreateSelfSigned($now.AddDays(-2), $now.AddDays(-1))
        $legacyPath = Join-Path $TestDrive 'legacy.cer'
        [IO.File]::WriteAllBytes($legacyPath, $legacy.RawData)

        function Read-CsrZip([IO.FileInfo]$File) {
            $zip = [IO.Compression.ZipFile]::OpenRead($File.FullName)
            try {
                $reader = [IO.StreamReader]::new($zip.GetEntry('request.csr').Open())
                try { $reader.ReadToEnd() } finally { $reader.Dispose() }
            } finally { $zip.Dispose() }
        }
    }

    AfterAll {
        foreach ($item in $legacy, $rsa, $ec) { if ($item) { $item.Dispose() } }
    }

    It 'inspects DER and pasted PKCS#10, including the requested extensions' {
        $path = Join-Path $TestDrive 'rsa.der'
        [IO.File]::WriteAllBytes($path, $legacyRequest.CreateSigningRequest())
        $report = Get-TlsCertificate -LiteralPath $path
        $report.File.Format | Should -Be 'DER (PKCS#10)'
        $request = $report.File.Request
        $request.Subject | Should -Match 'CN=\*\.fixture\.test'
        $request.KeyAlgorithm | Should -Be 'RSA'
        $request.KeySize | Should -Be 1024
        $request.SignatureAlgorithm | Should -Be 'RSA with SHA256'
        $request.SignatureValid | Should -BeTrue
        ($request.Extensions | Where-Object Oid -eq '2.5.29.17').Value | Should -Match 'dns: \*\.fixture\.test'
        ($request.Extensions | Where-Object Oid -eq '2.5.29.15').Value | Should -Match 'keyEncipherment'
        ($request.Extensions | Where-Object Oid -eq '2.5.29.37').Value | Should -Be 'serverAuth'
        ($request.Extensions | Where-Object Oid -eq '2.5.29.19').Critical | Should -BeTrue
        (Get-TlsCertificate -InputText ($request.Pem.Replace('CERTIFICATE REQUEST', 'NEW CERTIFICATE REQUEST')) -As Text) |
            Should -Match 'Self-signature: Verified'
    }

    It 'reports the curve and detects a changed ECDSA self-signature' {
        $path = Join-Path $TestDrive 'ec.csr'
        $bytes = $ecRequest.CreateSigningRequest()
        [IO.File]::WriteAllBytes($path, $bytes)
        $valid = (Get-TlsCertificate -LiteralPath $path).File.Request
        $valid.KeyAlgorithm | Should -Be 'ECDSA'
        $valid.Curve | Should -Be 'P-256'
        $valid.KeySize | Should -Be 256
        $valid.SignatureValid | Should -BeTrue
        $bytes[-1] = $bytes[-1] -bxor 1
        [IO.File]::WriteAllBytes($path, $bytes)
        (Get-TlsCertificate -LiteralPath $path).File.Request.SignatureValid | Should -BeFalse
    }

    It 'checks the self-signature of an RSA-PSS request' {
        $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=pss.fixture.test', $rsa, $hash,
            [Security.Cryptography.RSASignaturePadding]::Pss)
        $inspection = (Get-TlsCertificate -InputText ([Convert]::ToBase64String($request.CreateSigningRequest()))).File.Request
        $inspection.SignatureAlgorithm | Should -Be 'RSA-PSS with SHA256'
        $inspection.SignatureValid | Should -BeTrue
    }

    It 'guides the user to recopy a malformed PEM request' {
        { Get-TlsCertificate -InputText "-----BEGIN CERTIFICATE REQUEST-----`nMIIn" } | Should -Throw '*Copy the complete block*'
    }

    It 'copies request fields and upgrades an undersized RSA key when starting from a certificate' {
        $draft = New-CertificateRequest -FromPath $legacyPath -AsSettings
        $draft.messages | Should -Match '1024-bit RSA.*2048-bit RSA'
        $draft.settings.keyUsage | Should -Contain 'keyEncipherment'
        $draft.settings.extendedKeyUsage | Should -Contain 'serverAuth'
        $draft.settings.ski | Should -BeNullOrEmpty
        $draft.settings.otherExtensions.oid | Should -Be '1.3.6.1.5.5.7.1.24'
        $draft.settings.san.value | Should -Contain '*.fixture.test'
        $draft.settings.sanCritical | Should -BeTrue
        $draft.settings.ca | Should -BeFalse
        $draft.settings.subject.Where({ $_.name -eq 'O' })[0].value = 'Edited organization'
        $zip = New-CertificateRequest -Settings $draft -OutFile (Join-Path $TestDrive 'renew.zip') -UnencryptedPrivateKey
        $fresh = (Get-TlsCertificate -InputText (Read-CsrZip $zip)).File.Request
        $fresh.Subject | Should -Match 'O=Edited organization'
        $fresh.KeySize | Should -Be 2048
        $fresh.SignatureValid | Should -BeTrue
        $fresh.Extensions.Oid | Should -Not -Contain '2.5.29.14'
        $fresh.Extensions.Oid | Should -Contain '1.3.6.1.5.5.7.1.24'
        (New-CertificateRequest -FromCertificate $legacy -AsSettings).settings.subject.value | Should -Contain 'Example'
    }

    It 'can reuse a CSR as a source and keep its modern key algorithm for a new key' {
        $path = Join-Path $TestDrive 'source-ec.der'
        [IO.File]::WriteAllBytes($path, $ecRequest.CreateSigningRequest())
        $draft = New-CertificateRequest -FromPath $path -AsSettings
        $draft.keyMode | Should -Be 'ec256'
        $zip = New-CertificateRequest -Settings $draft -OutFile (Join-Path $TestDrive 'new-ec.zip') -UnencryptedPrivateKey
        $csr = Read-CsrZip $zip
        $der = [Convert]::FromBase64String(($csr -replace '-----[^-]+-----'))
        $info = [System.Formats.Asn1.AsnReader]::new($der, 'DER').ReadSequence().ReadSequence()
        $null = $info.ReadInteger()
        $null = $info.ReadEncodedValue() # Subject
        $generatedPublicKey = $info.ReadEncodedValue().ToArray()
        [Convert]::ToBase64String($generatedPublicKey) |
            Should -Not -BeExactly ([Convert]::ToBase64String($ec.ExportSubjectPublicKeyInfo()))
        (Get-TlsCertificate -InputText $csr).File.Request.Curve | Should -Be 'P-256'
    }

    It 'preserves the imported URI SAN spelling in the replacement request' {
        $uri = 'https://Service.Fixture.Test:443/path/%2f?Case=Keep'
        $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=uri.fixture.test', $ec, $hash)
        # A SAN sequence containing one URI GeneralName, using the original IA5String bytes.
        $encoded = [byte[]](@(0x30, ($uri.Length + 2), 0x86, $uri.Length) + [Text.Encoding]::ASCII.GetBytes($uri))
        $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509Extension]::new('2.5.29.17', $encoded, $false))
        $source = Join-Path $TestDrive 'uri-source.der'
        [IO.File]::WriteAllBytes($source, $request.CreateSigningRequest())
        $draft = New-CertificateRequest -FromPath $source -AsSettings
        $draft.settings.san[0].value | Should -BeExactly $uri
        $draft.settings.san += @(
            @{ name = 'uri'; value = 'https://service.fixture.test/one two' }
            @{ name = 'uri'; value = 'https://service.fixture.test/path/%ZZ' }
            @{ name = 'uri'; value = "https://service.fixture.test/caf`u{00E9}" }
        )

        $zip = New-CertificateRequest -Settings $draft -OutFile (Join-Path $TestDrive 'uri-renewal.zip') -UnencryptedPrivateKey
        $fresh = Join-Path $TestDrive 'uri-renewal.csr'
        [IO.File]::WriteAllText($fresh, (Read-CsrZip $zip))
        $sans = (New-CertificateRequest -FromPath $fresh -AsSettings).settings.san
        $sans.Count | Should -Be 4
        $sans[0].value | Should -BeExactly $uri
        $sans[1].value | Should -BeExactly 'https://service.fixture.test/one%20two'
        $sans[2].value | Should -BeExactly 'https://service.fixture.test/path/%25ZZ'
        $sans[3].value | Should -BeExactly 'https://service.fixture.test/caf%C3%A9'
    }

    It 'replaces a SHA-1 certificate signature digest with SHA-256 for the new request' {
        # Replace the two SHA-256 signature identifiers and sign the resulting TBSCertificate with SHA-1.
        $legacyDer = $legacy.RawData
        $reader = [System.Formats.Asn1.AsnReader]::new($legacyDer, 'DER').ReadSequence()
        $tbs = $reader.ReadEncodedValue().ToArray()
        $algorithm = $reader.ReadEncodedValue().ToArray()
        for ($i = 0; $i -le $tbs.Length - $algorithm.Length; $i++) {
            if ([Convert]::ToBase64String($tbs, $i, $algorithm.Length) -ceq [Convert]::ToBase64String($algorithm)) { break }
        }
        $i | Should -BeLessThan ($tbs.Length - $algorithm.Length)
        $tbs[$i + 12] = $algorithm[12] = 5
        $signature = $rsa.SignData($tbs, [Security.Cryptography.HashAlgorithmName]::SHA1, $padding)
        # The BIT STRING has one unused-bit-count byte plus the 128-byte RSA signature.
        $encoded = [byte[]](@(3, 129, ($signature.Length + 1), 0) + $signature)
        $content = [byte[]]($tbs + $algorithm + $encoded)
        $size = $content.Length
        $size | Should -BeGreaterThan 255
        $path = Join-Path $TestDrive 'sha1.cer'
        [IO.File]::WriteAllBytes($path, [byte[]](@(48, 130, ($size -shr 8), ($size -band 255)) + $content))
        $draft = New-CertificateRequest -FromPath $path -AsSettings
        ($draft.messages -join ' ') | Should -Match 'SHA1.*SHA256'
        $draft.settings.digest | Should -Be 'sha256'
    }

    It 'uses <Template> defaults' -ForEach @(
        @{ Template = 'tls-server'; Purposes = 'serverAuth'; Encipherment = $true }
        @{ Template = 'tls-client'; Purposes = 'clientAuth'; Encipherment = $false }
        @{ Template = 'tls-server-client'; Purposes = 'serverAuth,clientAuth'; Encipherment = $true }
        @{ Template = 'code-signing'; Purposes = 'codeSigning'; Encipherment = $false }
        @{ Template = 'smime'; Purposes = 'emailProtection'; Encipherment = $true }
    ) {
        $profile = (New-CertificateRequest -Template $Template -AsSettings).settings
        $profile.extendedKeyUsage -join ',' | Should -Be $Purposes
        $profile.keyUsage | Should -Contain 'digitalSignature'
        ($profile.keyUsage -contains 'keyEncipherment') | Should -Be $Encipherment
        $profile.ca | Should -BeFalse
        $profile.basicConstraintsCritical | Should -BeTrue
    }

    It 'requires a DNS or IP SAN for TLS server requests and mirrors a DNS common name' {
        $settings = (New-CertificateRequest -Template tls-server -KeyAlgorithm P-256 -AsSettings).settings
        $settings.keyUsage -join ',' | Should -Be 'digitalSignature'
        $file = Join-Path $TestDrive 'server.zip'
        { New-CertificateRequest -Template tls-server -Subject 'CN=Service Display Name' -OutFile $file -UnencryptedPrivateKey } |
            Should -Throw '*Add a DNS name or IP address*'
        $zip = New-CertificateRequest -Template tls-server-client -KeyAlgorithm P-256 -Subject 'CN=*.service.test' -OutFile $file -UnencryptedPrivateKey
        $report = (Get-TlsCertificate -InputText (Read-CsrZip $zip)).File.Request
        ($report.Extensions | Where-Object Oid -eq '2.5.29.17').Value | Should -Be 'dns: *.service.test'
        ($report.Extensions | Where-Object Oid -eq '2.5.29.37').Value | Should -Be 'serverAuth, clientAuth'
        $zip = New-CertificateRequest -Template tls-server -KeyAlgorithm P-256 -Subject 'CN=192.0.2.10' -OutFile $file -UnencryptedPrivateKey -Force
        $report = (Get-TlsCertificate -InputText (Read-CsrZip $zip)).File.Request
        ($report.Extensions | Where-Object Oid -eq '2.5.29.17').Value | Should -Be 'ip: 192.0.2.10'
    }

    It 'requires a valid SAN and skips the ineligible common name <CommonName>' -ForEach @(
        @{ CommonName = 'service!.example' }
        @{ CommonName = 'service.*.example' }
        @{ CommonName = '*.service!.example' }
        @{ CommonName = '*. example' }
    ) {
        $file = Join-Path $TestDrive 'server-with-explicit-san.zip'
        $params = @{ Template = 'tls-server'; KeyAlgorithm = 'P-256'; Subject = "CN=$CommonName"
            OutFile = $file; UnencryptedPrivateKey = $true; Force = $true }
        { New-CertificateRequest @params } | Should -Throw '*Add a DNS name or IP address*'
        { New-CertificateRequest @params -DnsName $CommonName } | Should -Throw '*DNS SAN*'
        $zip = New-CertificateRequest @params -DnsName 'valid.example.test'
        $report = (Get-TlsCertificate -InputText (Read-CsrZip $zip)).File.Request
        ($report.Extensions | Where-Object Oid -eq '2.5.29.17').Value | Should -BeExactly 'dns: valid.example.test'
    }
}

Describe 'Convert-Certificate' -Tag 'CertificateConversion' {
    BeforeAll {
        $conversionKey = [Security.Cryptography.RSA]::Create(2048)
        $conversionRequest = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
            'CN=certificate-conversion.test', $conversionKey, [Security.Cryptography.HashAlgorithmName]::SHA256,
            [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $conversionCert = $conversionRequest.CreateSelfSigned([datetimeoffset]::UtcNow.AddDays(-1), [datetimeoffset]::UtcNow.AddDays(1))
        $conversionSource = Join-Path $TestDrive 'input [certificate].bin'
        $conversionKeyPath = Join-Path $TestDrive 'input [key].der'
        [IO.File]::WriteAllBytes($conversionSource, $conversionCert.RawData)
        [IO.File]::WriteAllBytes($conversionKeyPath, $conversionKey.ExportPkcs8PrivateKey())
        $conversionPassword = ConvertTo-SecureString ('PFX test passphrase ' + [char]0x00e9) -AsPlainText -Force
        $newConversionPassword = ConvertTo-SecureString 'New PFX test passphrase' -AsPlainText -Force
    }

    AfterAll {
        if ($conversionCert) { $conversionCert.Dispose() }
        if ($conversionKey) { $conversionKey.Dispose() }
        if ($conversionPassword) { $conversionPassword.Dispose() }
        if ($newConversionPassword) { $newConversionPassword.Dispose() }
    }

    It 'infers the output format and honors relative literal paths' {
        Push-Location -LiteralPath $TestDrive
        try {
            $result = Convert-Certificate './input [certificate].bin' './output [cert].PEM'
            $result | Should -BeOfType ([IO.FileInfo])
            $result.Name | Should -BeExactly 'output [cert].PEM'
            $report = Get-TlsCertificate -LiteralPath $result.FullName
            $report.File.Format | Should -BeExactly 'PEM'
            $report.File.Certificates[0].SerialNumber | Should -BeExactly $conversionCert.SerialNumber
        } finally { Pop-Location }
    }

    It 'accepts explicit formats and refuses to replace an output unless requested' {
        $target = Join-Path $TestDrive 'existing.unknown'
        Set-Content -LiteralPath $target -Value 'sentinel' -NoNewline
        { Convert-Certificate $conversionSource $target } | Should -Throw '*Specify -Format*'
        { Convert-Certificate $conversionSource $target -Format Der } | Should -Throw '*Use -Force*'
        Convert-Certificate $conversionSource $target -Format Der -Force -WhatIf
        Get-Content -LiteralPath $target -Raw | Should -BeExactly 'sentinel'
        Convert-Certificate $conversionSource $target -Format Der -Force | Out-Null
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($target)) | Should -BeExactly ([Convert]::ToBase64String($conversionCert.RawData))
    }

    It 'reads a PKCS#7 PEM block with a BOM and CRLF line endings' {
        $bundle = Join-Path $TestDrive 'certificates.p7b'
        Convert-Certificate $conversionSource $bundle | Out-Null
        $base64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes($bundle), 'InsertLineBreaks')
        $pem = Join-Path $TestDrive 'p7b.pem'
        [IO.File]::WriteAllText($pem, "Exported certificates`r`n-----BEGIN PKCS7-----`r`n$base64`r`n-----END PKCS7-----`r`n",
            [Text.UTF8Encoding]::new($true))
        $result = Convert-Certificate $pem (Join-Path $TestDrive 'converted.b64')
        (Get-Content -LiteralPath $result.FullName -Raw).Trim() |
            Should -BeExactly ([Convert]::ToBase64String($conversionCert.RawData))
    }

    It 'assembles and repackages a PFX, then exports only certificates to PEM' {
        $pfx = Join-Path $TestDrive 'identity.p12'
        Convert-Certificate $conversionSource $pfx -PrivateKeyPath $conversionKeyPath -OutputPassword $conversionPassword | Out-Null
        $repacked = Join-Path $TestDrive 'repacked.data'
        Convert-Certificate $pfx $repacked -Format Pkcs12 -InputPassword $conversionPassword -OutputPassword $newConversionPassword | Out-Null
        $cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new($repacked, $newConversionPassword, 'EphemeralKeySet')
        try {
            $cert.HasPrivateKey | Should -BeTrue
            $cert.Thumbprint | Should -BeExactly $conversionCert.Thumbprint
        } finally { $cert.Dispose() }

        $pem = Join-Path $TestDrive 'public.pem'
        { Convert-Certificate $repacked $pem -InputPassword $conversionPassword } | Should -Throw '*Check the format and passphrase*'
        Test-Path -LiteralPath $pem | Should -BeFalse
        Convert-Certificate $repacked $pem -InputPassword $newConversionPassword | Out-Null
        $text = Get-Content -LiteralPath $pem -Raw
        $text | Should -Match 'BEGIN CERTIFICATE'
        $text | Should -Not -Match 'PRIVATE KEY'

        $extractedKey = Join-Path $TestDrive 'extracted.der'
        Convert-Certificate $repacked $extractedKey -Format KeyDer -InputPassword $newConversionPassword -Unencrypted | Out-Null
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($extractedKey)) |
            Should -BeExactly ([Convert]::ToBase64String([IO.File]::ReadAllBytes($conversionKeyPath)))
    }

    It 'selects the DER certificate from a passwordless PFX with one identity and a chain' {
        $chainKey = [Security.Cryptography.RSA]::Create(2048)
        $chainCert = $null
        $chainPublic = $null
        try {
            $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=conversion-chain.test',
                $chainKey, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
            $chainCert = $request.CreateSelfSigned([datetimeoffset]::UtcNow.AddDays(-1), [datetimeoffset]::UtcNow.AddDays(1))
            $chainPublic = [Security.Cryptography.X509Certificates.X509Certificate2]::new($chainCert.RawData)
            $certs = [Security.Cryptography.X509Certificates.X509Certificate2Collection]::new()
            $certs.Add($conversionCert) | Out-Null
            $certs.Add($chainPublic) | Out-Null
            $pfx = Join-Path $TestDrive 'passwordless-chain.pfx'
            [IO.File]::WriteAllBytes($pfx, $certs.Export('Pkcs12'))
            $der = Convert-Certificate $pfx (Join-Path $TestDrive 'passwordless-chain.der')
            [Convert]::ToBase64String([IO.File]::ReadAllBytes($der.FullName)) |
                Should -BeExactly ([Convert]::ToBase64String($conversionCert.RawData))
        } finally {
            if ($chainPublic) { $chainPublic.Dispose() }
            if ($chainCert) { $chainCert.Dispose() }
            $chainKey.Dispose()
        }
    }

    It 'rejects single-identity output from a PFX with two identities' {
        $otherKey = [Security.Cryptography.RSA]::Create(2048)
        $otherCert = $null
        $sha256 = [Security.Cryptography.HashAlgorithmName]::SHA256
        $fixturePassword = 'multi-identity test passphrase'
        $password = ConvertTo-SecureString $fixturePassword -AsPlainText -Force
        try {
            $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=other-conversion.test',
                $otherKey, $sha256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
            $otherCert = $request.CreateSelfSigned([datetimeoffset]::UtcNow.AddDays(-1), [datetimeoffset]::UtcNow.AddDays(1))
            $keys = [Security.Cryptography.Pkcs.Pkcs12SafeContents]::new()
            $certs = [Security.Cryptography.Pkcs.Pkcs12SafeContents]::new()
            $encryption = [Security.Cryptography.PbeParameters]::new('Aes256Cbc', $sha256, 1000)
            $id = [Security.Cryptography.Pkcs.Pkcs9LocalKeyId]::new([byte[]]@(1))
            $keys.AddShroudedKey($conversionKey, $fixturePassword, $encryption).Attributes.Add($id) | Out-Null
            $certs.AddCertificate($conversionCert).Attributes.Add($id) | Out-Null
            $id = [Security.Cryptography.Pkcs.Pkcs9LocalKeyId]::new([byte[]]@(2))
            $keys.AddShroudedKey($otherKey, $fixturePassword, $encryption).Attributes.Add($id) | Out-Null
            $certs.AddCertificate($otherCert).Attributes.Add($id) | Out-Null
            $builder = [Security.Cryptography.Pkcs.Pkcs12Builder]::new()
            $builder.AddSafeContentsEncrypted($keys, $fixturePassword, $encryption)
            $builder.AddSafeContentsUnencrypted($certs)
            $builder.SealWithMac($fixturePassword, $sha256, 1000)
            $pfx = Join-Path $TestDrive 'two-identities.pfx'
            [IO.File]::WriteAllBytes($pfx, $builder.Encode())

            $der = Join-Path $TestDrive 'single-identity.der'
            { Convert-Certificate $pfx $der -InputPassword $password } | Should -Throw '*single certificate and private key*'
            Test-Path -LiteralPath $der | Should -BeFalse
            $pem = Convert-Certificate $pfx (Join-Path $TestDrive 'two-identities.pem') -InputPassword $password
            [regex]::Matches([IO.File]::ReadAllText($pem.FullName), '-----BEGIN CERTIFICATE-----').Count | Should -Be 2
        } finally {
            if ($otherCert) { $otherCert.Dispose() }
            $otherKey.Dispose()
            $password.Dispose()
        }
    }

    It 'requires an explicit plaintext choice and preserves the key when converted' {
        $keyPem = Join-Path $TestDrive 'plain.key'
        { Convert-Certificate $conversionKeyPath $keyPem } | Should -Throw '*Supply -OutputPassword*'
        Test-Path -LiteralPath $keyPem | Should -BeFalse
        Convert-Certificate $conversionKeyPath $keyPem -Unencrypted | Out-Null
        if ($IsLinux -and [Environment]::Version.Major -ge 7) {
            [IO.File]::GetUnixFileMode($keyPem) | Should -Be ([IO.UnixFileMode]'UserRead, UserWrite')
        } elseif ($IsLinux) {
            (& stat -c '%a' -- $keyPem) | Should -BeExactly '600'
        }
        $keyDer = Join-Path $TestDrive 'encrypted.der'
        Convert-Certificate $keyPem $keyDer -Format KeyDer -OutputPassword $conversionPassword | Out-Null
        $plainDer = Join-Path $TestDrive 'plain.der'
        Convert-Certificate $keyDer $plainDer -Format KeyDer -InputPassword $conversionPassword -Unencrypted | Out-Null
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($plainDer)) |
            Should -BeExactly ([Convert]::ToBase64String([IO.File]::ReadAllBytes($conversionKeyPath)))
    }

    It 'reads RSA PKCS#1 PEM and rejects a file containing a second private key' {
        $pkcs1 = Join-Path $TestDrive 'pkcs1.key'
        $base64 = [Convert]::ToBase64String($conversionKey.ExportRSAPrivateKey())
        $block = "-----BEGIN RSA PRIVATE KEY-----`n$base64`n-----END RSA PRIVATE KEY-----`n"
        [IO.File]::WriteAllText($pkcs1, $block)
        $target = Join-Path $TestDrive 'from-pkcs1.der'
        Convert-Certificate $pkcs1 $target -Format KeyDer -Unencrypted | Out-Null
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($target)) |
            Should -BeExactly ([Convert]::ToBase64String([IO.File]::ReadAllBytes($conversionKeyPath)))

        [IO.File]::WriteAllText($pkcs1, $block + $block)
        { Convert-Certificate $pkcs1 $target -Format KeyDer -Unencrypted -Force } | Should -Throw '*one private key*'
    }
}

Describe 'Resolve-MacVendor' {
    It 'resolves known vendor from local OUI map file' {
        $result = Resolve-MacVendor -MacAddress '00-50-56-11-22-33'

        $result.Vendor | Should -Match 'VMware'
        $result.Source | Should -Be 'FileMap'
        $result.NormalizedMac | Should -Be '00:50:56:11:22:33'
    }

    It 'returns Unknown for unlisted OUI prefix' {
        $result = Resolve-MacVendor -MacAddress 'AA-BB-CC-11-22-33'

        $result.Vendor | Should -Be 'Unknown'
        $result.Source | Should -Be 'None'
    }

    It 'supports custom OUI map override' {
        $tempPath = [System.IO.Path]::GetTempFileName()
        try {
            @(
                'Prefix,Vendor'
                'AABBCC,Contoso Labs'
            ) | Set-Content -Path $tempPath

            $result = Resolve-MacVendor -MacAddress 'AA-BB-CC-00-11-22' -OuiMapPath $tempPath

            $result.Vendor | Should -Be 'Contoso Labs'
            $result.Source | Should -Be 'CustomMap'
        }
        finally {
            if (Test-Path $tempPath) {
                Remove-Item $tempPath -Force
            }
        }
    }

    It 'supports optional online API fallback for unknown OUIs' {
        Mock Invoke-RestMethod -ModuleName Network-Tools {
            'Mock Vendor'
        }

        $result = Resolve-MacVendor -MacAddress 'AA-BB-CC-11-22-33' -UseOnlineApi
        $result.Vendor | Should -Be 'Mock Vendor'
        $result.Source | Should -Be 'OnlineApi'
    }

    It 'prefers the most specific MAC vendor prefix and falls back through shorter matches' {
        $map = Join-Path $TestDrive 'vendors.csv'
        'Prefix,Vendor', '001122,Broad', '0011223,Mid', '001122334,Narrow' | Set-Content -LiteralPath $map
        $macs = '00:11:22:33:44:55', '00:11:22:30:00:00', '00:11:22:40:00:00', '00:11:FF:40:00:00'
        $rows = @(Resolve-MacVendor -MacAddress $macs -OuiMapPath $map)
        $rows.Vendor | Should -Be @('Narrow', 'Mid', 'Broad', 'Unknown')
    }

    It 'reloads a changed custom OUI map at the same path without calling the online API' {
        Mock Invoke-RestMethod -ModuleName Network-Tools { 'Online fixture vendor' }

        $map = Join-Path $TestDrive 'reload-vendors.csv'
        $lookup = @{ MacAddress = '00:11:22:33:44:55'; OuiMapPath = $map; UseOnlineApi = $true }
        'Prefix,Vendor', '001122,Original vendor' | Set-Content -LiteralPath $map
        $originalWriteTime = [IO.File]::GetLastWriteTimeUtc($map)
        (Resolve-MacVendor @lookup).Vendor | Should -Be 'Original vendor'

        'Prefix,Vendor', '001122,Updated vendor' | Set-Content -LiteralPath $map
        [IO.File]::SetLastWriteTimeUtc($map, $originalWriteTime.AddMinutes(1))
        (Resolve-MacVendor @lookup).Vendor | Should -Be 'Updated vendor'
        Should -Invoke Invoke-RestMethod -ModuleName Network-Tools -Times 0 -Exactly
    }

    It 'rejects invalid MAC address formats' {
        $thrown = $false
        try {
            Resolve-MacVendor -MacAddress '00:11:22:33:44' -ErrorAction Stop | Out-Null
        }
        catch {
            $thrown = $true
        }

        $thrown | Should -Be $true
    }
}

Describe 'SNMP BER encoding' {
    It 'round-trips OIDs including large arcs' {
        InModuleScope Network-Tools {
            foreach ($oid in '1.3.6.1.2.1.31.1.1.1.6.10101', '1.3.6.1.4.1.9.9.4294967295', '2.999.3') {
                $tlv = ConvertTo-SnmpBerOidTlv -Oid $oid
                $header = Read-SnmpBerHeader -Data $tlv -Offset 0 -Limit $tlv.Length
                ConvertFrom-SnmpBerOid -Data $tlv -Start $header[1] -Length $header[2] | Should -Be $oid
            }
        }
    }

    It 'encodes the canonical v2c GetRequest bytes' {
        InModuleScope Network-Tools {
            $pdu = ConvertTo-SnmpPduBytes -PduType 0xA0 -RequestId 1234 -Varbinds @('1.3.6.1.2.1.1.1.0')
            $message = ConvertTo-SnmpCommunityMessage -Version 1 -Community 'public' -Pdu $pdu
            [BitConverter]::ToString($message) | Should -Be '30-27-02-01-01-04-06-70-75-62-6C-69-63-A0-1A-02-02-04-D2-02-01-00-02-01-00-30-0E-30-0C-06-08-2B-06-01-02-01-01-01-00-05-00'
        }
    }

    It 'round-trips typed varbinds through a response message' {
        InModuleScope Network-Tools {
            $varbinds = @(
                [PSCustomObject]@{ Oid = '1.3.6.1.2.1.2.2.1.8.1'; Type = 'Integer'; Value = -42 }
                [PSCustomObject]@{ Oid = '1.3.6.1.2.1.31.1.1.1.6.1'; Type = 'Counter64'; Value = [uint64]::MaxValue }
                [PSCustomObject]@{ Oid = '1.3.6.1.2.1.2.2.1.10.1'; Type = 'Counter32'; Value = [uint64]4294967295 }
                [PSCustomObject]@{ Oid = '1.3.6.1.2.1.1.5.0'; Type = 'OctetString'; Value = 'core-sw1' }
                [PSCustomObject]@{ Oid = '1.3.6.1.2.1.4.20.1.1.10.0.0.1'; Type = 'IpAddress'; Value = '10.0.0.1' }
                [PSCustomObject]@{ Oid = '1.3.6.1.2.1.1.9.9'; Type = 'NoSuchInstance'; Value = $null }
            )
            $pdu = ConvertTo-SnmpPduBytes -PduType 0xA2 -RequestId 77 -Varbinds $varbinds
            $decoded = ConvertFrom-SnmpMessage -Data (ConvertTo-SnmpCommunityMessage -Version 1 -Community 'c' -Pdu $pdu)

            $decoded.Pdu.RequestId | Should -Be 77
            $decoded.Pdu.Varbinds[0].Value | Should -Be -42
            $decoded.Pdu.Varbinds[1].Value | Should -Be ([uint64]::MaxValue)
            $decoded.Pdu.Varbinds[1].Type | Should -Be 'Counter64'
            $decoded.Pdu.Varbinds[2].Value | Should -Be ([uint64]4294967295)
            ConvertTo-SnmpDisplayString $decoded.Pdu.Varbinds[3].Value | Should -Be 'core-sw1'
            $decoded.Pdu.Varbinds[4].Value | Should -Be '10.0.0.1'
            $decoded.Pdu.Varbinds[5].Type | Should -Be 'NoSuchInstance'
        }
    }

    It 'rejects truncated packets' {
        InModuleScope Network-Tools {
            $thrown = $false
            try {
                ConvertFrom-SnmpMessage -Data ([byte[]]@(0x30, 0x27, 0x02, 0x01)) | Out-Null
            }
            catch {
                $thrown = $true
            }
            $thrown | Should -Be $true
        }
    }
}

Describe 'SNMPv3 USM keys' {
    BeforeAll {
        $fixture = (Get-Module Network-Tools).NewBoundScriptBlock({
            # RFC 3414 Appendix A.3 test vectors.
            $password = [System.Text.Encoding]::ASCII.GetBytes('maplesyrup')
            $engineId = [byte[]](0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2)
        })
    }

    It 'derives the RFC 3414 MD5 localized key' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            $key = Get-SnmpLocalizedKey -HashName MD5 -Key (ConvertTo-SnmpUsmKey -HashName MD5 -Password $password) -EngineId $engineId
            [BitConverter]::ToString($key) | Should -Be '52-6F-5E-ED-9F-CC-E2-6F-89-64-C2-93-07-87-D8-2B'
        }
    }

    It 'derives the RFC 3414 SHA-1 localized key' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            $key = Get-SnmpLocalizedKey -HashName SHA1 -Key (ConvertTo-SnmpUsmKey -HashName SHA1 -Password $password) -EngineId $engineId
            [BitConverter]::ToString($key) | Should -Be '66-95-FE-BC-92-88-E3-62-82-23-5F-C7-15-1F-12-84-97-B3-8F-3F'
        }
    }

    It 'matches independent Blumenthal and Reeder AES-256 key extension values' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            # Net-SNMP keytools.c extension algorithms applied to the RFC 3414 SHA-1 vector.
            $master = ConvertTo-SnmpUsmKey -HashName SHA1 -Password $password
            $blumenthal = Get-SnmpPrivacyKey -HashName SHA1 -MasterKey $master -EngineId $engineId -PrivProtocol AES256
            $reeder = Get-SnmpPrivacyKey -HashName SHA1 -MasterKey $master -EngineId $engineId -PrivProtocol AES256C
            [BitConverter]::ToString($blumenthal) | Should -Be '66-95-FE-BC-92-88-E3-62-82-23-5F-C7-15-1F-12-84-97-B3-8F-3F-50-5E-07-EB-9A-F2-55-68-FA-1F-5D-BE'
            [BitConverter]::ToString($reeder) | Should -Be '66-95-FE-BC-92-88-E3-62-82-23-5F-C7-15-1F-12-84-97-B3-8F-3F-9B-8B-6D-78-93-6B-A6-E7-D1-9D-FD-9C'
        }
    }

    It 'round-trips AES-CFB with a partial final block' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            $key = [byte[]](1..16)
            $iv = [byte[]](101..116)
            $plain = [System.Text.Encoding]::ASCII.GetBytes('scoped pdu that is not a multiple of sixteen bytes')
            $cipher = Invoke-SnmpAesCfb -Key $key -Iv $iv -Data $plain
            $cipher.Length | Should -Be $plain.Length
            [System.Text.Encoding]::ASCII.GetString((Invoke-SnmpAesCfb -Key $key -Iv $iv -Data $cipher -Decrypt)) | Should -Be 'scoped pdu that is not a multiple of sixteen bytes'
        }
    }
}

Describe 'Interface counter math' {
    It 'handles Counter32 wrap' {
        InModuleScope Network-Tools {
            Get-SnmpCounterDelta ([uint64]4294967000) ([uint64]704) | Should -Be 1000
        }
    }

    It 'treats a Counter64 going backwards as a discontinuity' {
        InModuleScope Network-Tools {
            Get-SnmpCounterDelta ([uint64]5000) ([uint64]10) -Counter64 | Should -BeNullOrEmpty
        }
    }

    It 'formats bit rates with three significant digits' {
        InModuleScope Network-Tools {
            Format-SnmpBitRate 43210000 | Should -Be ('{0:0.0} Mbps' -f 43.2)
            Format-SnmpBitRate 7100000 | Should -Be ('{0:0.00} Mbps' -f 7.1)
            Format-SnmpBitRate 950000 -Compact | Should -Be '950k'
            Format-SnmpBitRate 0 | Should -Be '0 bps'
        }
    }
}

Describe 'Bandwidth bar rendering' {
    It 'renders an idle bar as blanks of the requested width' {
        InModuleScope Network-Tools {
            $bar = Format-BandwidthBar -InFraction 0 -OutFraction 0 -Width 40 -NoColor
            $bar.Length | Should -Be 40
            $bar.Trim() | Should -Be ''
        }
    }

    It 'grows inbound from the left edge and outbound from the right edge' {
        InModuleScope Network-Tools {
            $bar = Format-BandwidthBar -InFraction 0.5 -OutFraction 0.25 -Width 40 -NoColor
            $full = [string][char]0x2588
            $bar.Substring(0, 10) | Should -Be ($full * 10)
            $bar.Substring(10, 10).Trim() | Should -Be ''
            $bar.Substring(35, 5) | Should -Be ($full * 5)
            $bar.Substring(20, 15).Trim() | Should -Be ''
        }
    }

    It 'fills the whole bar at full utilization' {
        InModuleScope Network-Tools {
            $bar = Format-BandwidthBar -InFraction 1 -OutFraction 1 -Width 21 -NoColor
            $bar | Should -Be ([string][char]0x2588 * 21)
        }
    }

    It 'uses partial glyphs for fractional cells' {
        InModuleScope Network-Tools {
            $bar = Format-BandwidthBar -InFraction 0.05 -OutFraction (1 / 30) -Width 20 -Style Ascii -NoColor
            $bar[0] | Should -Be '%'
            $bar[19] | Should -Be '|'
        }
    }

    It 'keeps non-zero traffic visible' {
        InModuleScope Network-Tools {
            $bar = Format-BandwidthBar -InFraction 0.0001 -OutFraction 0 -Width 40 -NoColor
            $bar[0] | Should -Not -Be ' '
        }
    }

    It 'places rate labels on either side of the centre' {
        InModuleScope Network-Tools {
            $bar = Format-BandwidthBar -InFraction 0 -OutFraction 0 -Width 40 -InText '43 Mbps' -OutText '7 Mbps' -NoColor
            $bar | Should -Be ((' ' * 12) + '43 Mbps' + ' ' + ' ' + '7 Mbps' + (' ' * 13))
        }
    }

    It 'inverts label colours where the bar is underneath' {
        InModuleScope Network-Tools {
            $bar = Format-BandwidthBar -InFraction 1 -OutFraction 0 -Width 20 -InText 'IN' -OutText 'OUT'
            $bar | Should -Match ([regex]::Escape("$([char]27)[0;30;42mIN"))
            $bar | Should -Match ([regex]::Escape("$([char]27)[0;1;91mOUT"))
        }
    }

    It 'raises the clamped log fraction to the power of 2.5' {
        InModuleScope Network-Tools {
            Get-BandwidthFraction 999 1e9 -LogScale | Should -Be 0
            Get-BandwidthFraction 1000 1e9 -LogScale | Should -Be 0
            $fraction = Get-BandwidthFraction 1e6 1e9 -LogScale
            [Math]::Round($fraction, 6) | Should -Be 0.176777
            Get-BandwidthFraction 1e9 1e9 -LogScale | Should -Be 1
            Get-BandwidthFraction 2e9 1e9 -LogScale | Should -Be 1
        }
    }
}

Describe 'Bandwidth rate tracking' {
    It 'measures between counter changes so slow agent refreshes do not flicker' {
        InModuleScope Network-Tools {
            # Agent refreshes its counter once per second; we poll every 0.4 s. True rate 100 Mbps.
            $tracker = @{}
            $rates = [System.Collections.Generic.List[double]]::new()
            for ($poll = 0; $poll -le 40; $poll++) {
                $time = $poll * 0.4
                $counter = [uint64](12500000 * [Math]::Floor($time))
                Update-SnmpRateTracker -Tracker $tracker -Value $counter -Time $time -AverageSeconds 3 -Counter64
                if ($time -ge 4 -and $null -ne $tracker.Rate) { $rates.Add($tracker.Rate) }
            }
            $rates.Count | Should -BeGreaterThan 20
            ($rates | Measure-Object -Minimum).Minimum | Should -BeGreaterThan 85000000
            ($rates | Measure-Object -Maximum).Maximum | Should -BeLessThan 115000000
        }
    }

    It 'waits for two real counter changes before reporting a rate' {
        InModuleScope Network-Tools {
            $tracker = @{}
            Update-SnmpRateTracker -Tracker $tracker -Value ([uint64]0) -Time 0 -Counter64
            Update-SnmpRateTracker -Tracker $tracker -Value ([uint64]1000) -Time 0.5 -Counter64
            $tracker.Rate | Should -BeNullOrEmpty
            Update-SnmpRateTracker -Tracker $tracker -Value ([uint64]2000) -Time 1.5 -Counter64
            $tracker.Rate | Should -Be 8000
        }
    }

    It 'reports an idle counter as zero' {
        InModuleScope Network-Tools {
            $tracker = @{}
            Update-SnmpRateTracker -Tracker $tracker -Value ([uint64]5) -Time 0 -Counter64
            Update-SnmpRateTracker -Tracker $tracker -Value ([uint64]5) -Time 4 -Counter64
            $tracker.Rate | Should -Be 0
        }
    }

    It 'restarts after a Counter64 discontinuity' {
        InModuleScope Network-Tools {
            $tracker = @{}
            foreach ($step in 0..3) {
                Update-SnmpRateTracker -Tracker $tracker -Value ([uint64](1000 * $step + 100000)) -Time $step -Counter64
            }
            $tracker.Rate | Should -Be 8000
            Update-SnmpRateTracker -Tracker $tracker -Value ([uint64]10) -Time 4 -Counter64
            $tracker.Rate | Should -BeNullOrEmpty
        }
    }
}

Describe 'Bandwidth monitor state' {
    BeforeAll {
        $fixture = (Get-Module Network-Tools).NewBoundScriptBlock({
            $interface = [PSCustomObject]@{ Index = 1; Name = 'GigabitEthernet1/0/1'; Alias = 'uplink'; Description = 'GigabitEthernet1/0/1'; SpeedBps = 1e9; OperStatus = 1; HighCapacity = $true; TypeId = 6 }
            $counters = {
                param ($In, $Out, $InErrors)
                [PSCustomObject]@{ InOctets = [uint64]$In; OutOctets = [uint64]$Out; InErrors = [uint64]$InErrors; OutErrors = [uint64]0; InDiscards = [uint64]0; OutDiscards = [uint64]0; OperStatus = 1 }
            }
            $newState = {
                param ([object[]]$Interfaces = @($interface))
                @{
                    Target = 'sw'; SysName = 'sw'; SysDescr = ''; UpTime = 100; VersionLabel = 'v2c'; IntervalSeconds = 0.5; AverageSeconds = 3
                    View = 'Grid'; NameTruncation = 'Start'; BarStyle = 'Block'; LogScale = $false; ShowAll = $false; ShowTotals = $true
                    Sort = 'Index'; Scroll = 0; PageSize = 10; ScrollInfo = ''; PollMs = 0; PollCount = 0; Now = 0.0; LastError = $null; LastSample = $null
                    Rows = @($Interfaces | ForEach-Object { New-BandwidthMonitorRow $_ })
                }
            }
            $sample = {
                param ($Time, $UpTime, $Counter)
                [PSCustomObject]@{ Time = $Time; UpTime = $UpTime; Counters = @{ 1 = $Counter } }
            }
        })
    }

    It 'computes rates and tracks device totals plus errors since start' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            $state = & $newState
            Update-BandwidthMonitorState -State $state -Sample (& $sample 10.0 1000 (& $counters 0 0 50))
            Update-BandwidthMonitorState -State $state -Sample (& $sample 11.0 1100 (& $counters 12500000 1250000 52))
            Update-BandwidthMonitorState -State $state -Sample (& $sample 12.0 1200 (& $counters 25000000 2500000 53))

            $row = $state.Rows[0]
            $row.InBps | Should -Be 100000000
            $row.OutBps | Should -Be 10000000
            $row.InErrors | Should -Be 3
            $row.TotalInErrors | Should -Be 53
            Test-BandwidthFlash $row 'InErrors' 12.5 | Should -Be $true
            Test-BandwidthFlash $row 'InErrors' 20.0 | Should -Be $false
        }
    }

    It 'resets rates when the agent restarts' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            $state = & $newState
            Update-BandwidthMonitorState -State $state -Sample (& $sample 10.0 5000 (& $counters 9000 9000 0))
            Update-BandwidthMonitorState -State $state -Sample (& $sample 11.0 5100 (& $counters 19000 19000 0))
            Update-BandwidthMonitorState -State $state -Sample (& $sample 12.0 10 (& $counters 10 10 0))
            $state.Rows[0].InBps | Should -BeNullOrEmpty
        }
    }

    It 'renders a grid frame that fits the terminal' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            $state = & $newState
            $lines = Format-BandwidthMonitorFrame -State $state -Width 100 -Height 10 -NoColor
            $lines.Count | Should -Be 10
            foreach ($line in $lines) {
                $line.Length | Should -BeLessThan 100
            }
            ($lines -join "`n") | Should -Match 'Gi1/0/1'
        }
    }

    It 'fits a 52-port switch on a 30-line screen' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            $ports = foreach ($i in 1..52) {
                [PSCustomObject]@{ Index = $i; Name = "GigabitEthernet1/0/$i"; Alias = ''; Description = ''; SpeedBps = 1e9; OperStatus = $(if ($i -eq 7) { 2 } else { 1 }); HighCapacity = $true; TypeId = 6 }
            }
            $state = & $newState $ports
            $lines = Format-BandwidthMonitorFrame -State $state -Width 120 -Height 30 -NoColor
            $cells = @($lines | Where-Object { $_ -match '^\[' })
            $cells.Count | Should -Be 26
            ($lines -join "`n") | Should -Match 'Gi1/0/52'
            $state.ScrollInfo | Should -BeNullOrEmpty
        }
    }

    It 'renders the errors and list views' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            $state = & $newState
            Update-BandwidthMonitorState -State $state -Sample (& $sample 10.0 1000 (& $counters 0 0 50))
            $state.View = 'Errors'
            (Format-BandwidthMonitorFrame -State $state -Width 100 -Height 10 -NoColor) -join "`n" | Should -Match '50/0 Gi1/0/1 0/0'
            $state.View = 'List'
            (Format-BandwidthMonitorFrame -State $state -Width 120 -Height 10 -NoColor) -join "`n" | Should -Match 'InErr'
        }
    }

    It 'resets counters, peaks, and flash state for every row while preserving monitor settings' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            $secondInterface = $interface.PSObject.Copy()
            $secondInterface.Index = 2
            $secondInterface.Name = 'GigabitEthernet1/0/2'
            $state = & $newState @($interface, $secondInterface)
            $state.View = 'Errors'
            $state.IntervalSeconds = 2
            $state.LastError = 'Fixture poll error'
            $counterFields = 'InErrors', 'OutErrors', 'InDiscards', 'OutDiscards'
            foreach ($row in $state.Rows) {
                foreach ($field in $counterFields) { $row.$field = [uint64]$row.Index }
                $row.PeakInBps = 1000.0 * $row.Index
                $row.PeakOutBps = 2000.0 * $row.Index
                $row.ErrorFlash = @{ InErrors = 10.0; OutDiscards = 10.0 }
            }

            $key = [ConsoleKeyInfo]::new('R', [ConsoleKey]::R, $true, $false, $false)
            Invoke-BandwidthMonitorKey -State $state -Key $key | Should -BeTrue

            $state.Rows.Count | Should -Be 2
            foreach ($row in $state.Rows) {
                foreach ($field in $counterFields) { $row.$field | Should -Be 0 -Because "R clears $field on row $($row.Index)" }
                $row.PeakInBps | Should -Be 0
                $row.PeakOutBps | Should -Be 0
                $row.ErrorFlash.Count | Should -Be 0
            }
            $state.LastError | Should -BeNullOrEmpty
            $state.View | Should -Be 'Errors'
            $state.IntervalSeconds | Should -Be 2
        }
    }

    It 'renders the visible rows after navigation and exits on Escape or Ctrl+C' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            $ports = foreach ($index in 1..7) {
                $port = $interface.PSObject.Copy()
                $port.Index = $index
                $port.Name = "port-$index"
                $port
            }
            $state = & $newState $ports
            $state.View = 'List'
            $state.Scroll = 3
            $steps = @(
                @{ Key = [ConsoleKey]::Home; Visible = @('port-1', 'port-2') }
                @{ Key = [ConsoleKey]::PageDown; Visible = @('port-3', 'port-4') }
                @{ Key = [ConsoleKey]::End; Visible = @('port-6', 'port-7') }
                @{ Key = [ConsoleKey]::UpArrow; Visible = @('port-5', 'port-6') }
            )
            foreach ($step in $steps) {
                $key = [ConsoleKeyInfo]::new([char]0, $step.Key, $false, $false, $false)
                Invoke-BandwidthMonitorKey -State $state -Key $key | Should -BeTrue
                $frame = Format-BandwidthMonitorFrame -State $state -Width 120 -Height 6 -NoColor
                $visible = @([regex]::Matches(($frame -join "`n"), '(?m)^\s+(port-\d+)\s') | ForEach-Object { $_.Groups[1].Value })
                $visible | Should -Be $step.Visible -Because "$($step.Key) moves to these rows"
            }

            $escape = [ConsoleKeyInfo]::new([char]27, [ConsoleKey]::Escape, $false, $false, $false)
            $ctrlC = [ConsoleKeyInfo]::new([char]3, [ConsoleKey]::C, $false, $false, $true)
            Invoke-BandwidthMonitorKey -State $state -Key $escape | Should -BeFalse
            Invoke-BandwidthMonitorKey -State $state -Key $ctrlC | Should -BeFalse
        }
    }

    It 'handles monitor keys' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            $state = & $newState
            $key = { param ($Char, $ConsoleKey) [System.ConsoleKeyInfo]::new($Char, $ConsoleKey, $false, $false, $false) }
            Invoke-BandwidthMonitorKey -State $state -Key (& $key 's' ([System.ConsoleKey]::S)) | Should -Be $true
            $state.Sort | Should -Be 'Name'
            Invoke-BandwidthMonitorKey -State $state -Key (& $key 'v' ([System.ConsoleKey]::V)) | Out-Null
            $state.View | Should -Be 'Errors'
            Invoke-BandwidthMonitorKey -State $state -Key (& $key 'l' ([System.ConsoleKey]::L)) | Out-Null
            $state.LogScale | Should -Be $true
            Invoke-BandwidthMonitorKey -State $state -Key (& $key 'e' ([System.ConsoleKey]::E)) | Out-Null
            $state.ShowTotals | Should -Be $false
            Invoke-BandwidthMonitorKey -State $state -Key (& $key 'a' ([System.ConsoleKey]::A)) | Out-Null
            $state.AverageSeconds | Should -Be 5
            (Format-BandwidthMonitorFrame -State $state -Width 200 -Height 8 -NoColor)[0] | Should -Match 'avg 5s'
            foreach ($n in 1..3) { Invoke-BandwidthMonitorKey -State $state -Key (& $key 'a' ([System.ConsoleKey]::A)) | Out-Null }
            $state.AverageSeconds | Should -Be 0
            (Format-BandwidthMonitorFrame -State $state -Width 200 -Height 8 -NoColor)[0] | Should -Match 'avg off'
            Invoke-BandwidthMonitorKey -State $state -Key (& $key '+' ([System.ConsoleKey]::OemPlus)) | Out-Null
            $state.IntervalSeconds | Should -Be 1
            Invoke-BandwidthMonitorKey -State $state -Key (& $key '-' ([System.ConsoleKey]::OemMinus)) | Out-Null
            Invoke-BandwidthMonitorKey -State $state -Key (& $key '-' ([System.ConsoleKey]::OemMinus)) | Out-Null
            $state.IntervalSeconds | Should -Be 0.25
            Invoke-BandwidthMonitorKey -State $state -Key (& $key 'q' ([System.ConsoleKey]::Q)) | Should -Be $false
        }
    }

    It 'records link changes and shows them in the header' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            $state = & $newState
            Update-BandwidthMonitorState -State $state -Sample (& $sample 10.0 1000 (& $counters 0 0 0))
            $down = & $counters 0 0 0
            $down.OperStatus = 2
            Update-BandwidthMonitorState -State $state -Sample (& $sample 11.0 1100 $down)

            $state.Rows[0].LinkChangedAt | Should -Be 11.0
            $state.Events[-1].Text | Should -Be 'GigabitEthernet1/0/1 down'
            $state.Now = 23.0
            (Format-BandwidthMonitorFrame -State $state -Width 200 -Height 8 -NoColor)[1] | Should -Match 'GigabitEthernet1/0/1 down 12s ago'
        }
    }

    It 'alerts on ports whose errors are increasing' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            $state = & $newState
            Update-BandwidthMonitorState -State $state -Sample (& $sample 10.0 1000 (& $counters 0 0 50))
            Update-BandwidthMonitorState -State $state -Sample (& $sample 11.0 1100 (& $counters 0 0 60))
            Update-BandwidthMonitorState -State $state -Sample (& $sample 12.0 1200 (& $counters 0 0 65))

            $header = (Format-BandwidthMonitorFrame -State $state -Width 200 -Height 8 -NoColor)[1]
            $header | Should -Match 'GigabitEthernet1/0/1 \+15'
            $header | Should -Match 'err/disc in 65/0 out 0/0'
            $state.Now = 30.0
            (Format-BandwidthMonitorFrame -State $state -Width 200 -Height 8 -NoColor)[1] | Should -Not -Match '\+15'
        }
    }

    It 'flags an agent restart and stale data' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            $state = & $newState
            Update-BandwidthMonitorState -State $state -Sample (& $sample 10.0 5000 (& $counters 0 0 0))
            Update-BandwidthMonitorState -State $state -Sample (& $sample 11.0 10 (& $counters 0 0 0))
            (Format-BandwidthMonitorFrame -State $state -Width 200 -Height 8 -NoColor)[1] | Should -Match 'agent restarted'
            $state.Now = 30.0
            (Format-BandwidthMonitorFrame -State $state -Width 200 -Height 8 -NoColor)[0] | Should -Match 'STALE 19s'
        }
    }

    It 'fits header padding into zero, one, or two columns' {
        InModuleScope Network-Tools {
            (Join-BandwidthHeader -Width 0 -NoColor) | Should -BeExactly ''
            (Join-BandwidthHeader -Width 1 -NoColor) | Should -BeExactly ' '
            (Join-BandwidthHeader -Width 2 -NoColor) | Should -BeExactly '  '
        }
    }

    It 'shows CPU and memory and keeps the header inside narrow terminals' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            $state = & $newState
            $state.CpuLoads = @(10.0, 90.0)
            $state.MemUsedBytes = 128MB
            $state.MemTotalBytes = 256MB
            Update-BandwidthMonitorState -State $state -Sample (& $sample 10.0 1000 (& $counters 0 0 0))

            $wide = Format-BandwidthMonitorFrame -State $state -Width 220 -Height 8 -NoColor
            $wide[1] | Should -Match 'CPU \[.*\] +50%'
            $wide[1] | Should -Match 'Mem \[.*\] +50% 128M/256M'
            foreach ($width in 60, 80, 120) {
                foreach ($line in (Format-BandwidthMonitorFrame -State $state -Width $width -Height 8 -NoColor)[0..1]) {
                    $line.Length | Should -BeLessThan $width
                }
            }
        }
    }
}

Describe 'Grid labels' {
    It 'formats compact rates' {
        InModuleScope Network-Tools {
            Format-SnmpBitRateShort 5000 | Should -Be '5Kb'
            Format-SnmpBitRateShort 8300000 | Should -Be ('{0:0.#}Mb' -f 8.3)
            Format-SnmpBitRateShort 43210000 | Should -Be '43Mb'
            Format-SnmpBitRateShort 1e9 | Should -Be '1Gb'
            Format-SnmpBitRateShort 512 | Should -Be '512b'
            Format-SnmpBitRateShort 0 | Should -Be '0'
        }
    }

    It 'abbreviates well-known interface prefixes' {
        InModuleScope Network-Tools {
            Format-SnmpInterfaceLabel 'TenGigabitEthernet1/1/4' 20 -Abbreviate | Should -Be 'Te1/1/4'
            Format-SnmpInterfaceLabel 'GigabitEthernet1/0/12' 10 | Should -Be 'Gi1/0/12'
            Format-SnmpInterfaceLabel 'ether1' 20 -Abbreviate | Should -Be 'ether1'
        }
    }

    It 'keeps the end of long names by default and the start on request' {
        InModuleScope Network-Tools {
            Format-SnmpInterfaceLabel 'customer-uplink-ae12' 8 | Should -Be ([string][char]0x2026 + 'nk-ae12')
            Format-SnmpInterfaceLabel 'customer-uplink-ae12' 8 -Truncate End | Should -Be ('custome' + [char]0x2026)
        }
    }

    It 'drops rates before squeezing the port name too far' {
        InModuleScope Network-Tools {
            $text = Get-BandwidthCellText -Name 'Gi1/0/1' -Width 12 -InText '950Kb' -OutText '1.2Gb'
            $text.Label | Should -Be 'Gi1/0/1'
            $text.InText | Should -Be ''
        }
    }

    It 'aligns readouts across cells that share a label slot' {
        InModuleScope Network-Tools {
            $short = Format-BandwidthBar -InFraction 0 -OutFraction 0 -Width 40 -Label 'lo' -LabelWidth 10 -InText '5Kb' -OutText '1Gb' -NoColor
            $long = Format-BandwidthBar -InFraction 0 -OutFraction 0 -Width 40 -Label 'vlan2010' -LabelWidth 10 -InText '72Mb' -OutText '936Kb' -NoColor
            # Slot starts at column 15: in texts end at column 14, out texts start at column 26.
            $short.Substring(11, 3) | Should -Be '5Kb'
            $long.Substring(10, 4) | Should -Be '72Mb'
            $short.Substring(26, 3) | Should -Be '1Gb'
            $long.Substring(26, 5) | Should -Be '936Kb'
        }
    }

    It 'centres the label with rates beside it' {
        InModuleScope Network-Tools {
            $bar = Format-BandwidthBar -InFraction 0 -OutFraction 0 -Width 30 -Label 'Gi1/0/1' -InText '5Kb' -OutText '8Mb' -NoColor
            $bar | Should -Be ((' ' * 7) + '5Kb Gi1/0/1 8Mb' + (' ' * 8))
        }
    }
}

Describe 'SNMP test agent startup' {
    It 'reports a module import failure before returning an agent' {
        $failingModulePath = Join-Path $TestDrive 'FailingSnmpTestModule.psm1'
        Set-Content -LiteralPath $failingModulePath -Value "throw 'SNMP test module failed to import'"

        {
            $agent = $null
            try {
                $agent = Start-SnmpTestAgent -ModulePath $failingModulePath -Mib @{}
            }
            finally {
                Stop-SnmpTestAgent $agent
            }
        } | Should -Throw '*SNMP test module failed to import*'
    }

    It 'answers an SNMP request immediately after startup' {
        $agent = Start-SnmpTestAgent -ModulePath $modulePath -Mib (New-SnmpTestMib -InterfaceCount 1)
        try {
            $result = @(Get-SnmpInterface 127.0.0.1 -Port $agent.Port -V2c -Retries 0)
            $result.Name | Should -Contain 'Gi1/0/1'
        }
        finally {
            Stop-SnmpTestAgent $agent
        }
    }
}

Describe 'SNMP browser' -Tag 'SnmpBrowser' {
    BeforeAll {
        $mib = New-SnmpTestMib -InterfaceCount 3
        $agent = Start-SnmpTestAgent -ModulePath $modulePath -Mib $mib
    }
    AfterAll { Stop-SnmpTestAgent $agent }

    It 'opens only to the first fork, then reads scalars and refreshes one metric over v<Version>' -ForEach @(
        @{ Version = '1' }, @{ Version = '2c' }
    ) {
        InModuleScope Network-Tools -Parameters @{ TestPort = $agent.Port; Protocol = $Version } {
            param ($TestPort, $Protocol)
            $session = New-SnmpSession 127.0.0.1 -Port $TestPort -Version $Protocol
            try {
                $state = New-SnmpBrowserState $session (Get-SnmpBrowserLabels -Files @())
                Request-SnmpBrowserRead $state $state.Root -Follow
                $steps = 0
                while ($state.Active -or $state.Queue.Count) {
                    Update-SnmpBrowser $state
                    if (++$steps -gt 25) { throw 'Initial expansion walked past the fork.' }
                }
                $rows = (Get-SnmpBrowserFrame $state).Rows
                $rows[0].Oid | Should -BeExactly '1.3.6.1'
                $rows[0].Label | Should -BeExactly 'iso.org.dod.internet'
                $state.Root | Should -BeExactly '1'
                $state.Compact = $false
                (Get-SnmpBrowserFrame $state).Rows[0..3].Label | Should -Be @('iso','org','dod','internet')
                $state.Compact = $true
                $rows.Label | Should -Contain 'mgmt.mib-2'
                $rows.Label | Should -Contain 'interfaces'
                $rows.Label | Should -Not -Contain 'sysName.0'
                $branch = '1.3.6.1.2.1.1'
                Invoke-SnmpBrowserAction $state @{ kind = 'open'; oid = $branch }
                while ($state.Active -or $state.Queue.Count) { Update-SnmpBrowser $state }
                $rows = (Get-SnmpBrowserFrame $state).Rows
                $filtered = @(Select-SnmpBrowserRows $rows 'test-agent' 'OctetString')
                $filtered.Label | Should -Be @('iso.org.dod.internet','mgmt.mib-2','system','sysName.0')
                $filtered[-1].Oid | Should -Be "$branch.5.0"
                $state.Nodes["$branch.5.0"].Value = 'old'
                Invoke-SnmpBrowserAction $state @{ kind = 'refresh'; oid = "$branch.5.0" }
                Update-SnmpBrowser $state
                $state.Nodes["$branch.5.0"].Value | Should -Be 'test-agent'
                Invoke-SnmpBrowserAction $state @{ kind = 'close'; oid = $branch }
                (Get-SnmpBrowserFrame $state).Rows.Label | Should -Not -Contain 'sysName.0'
                Invoke-SnmpBrowserAction $state @{ kind = 'watch'; oid = $branch }
                Invoke-SnmpBrowserAction $state @{ kind = 'watch'; oid = "$branch.5.0" }
                Update-SnmpBrowser $state
                $state.Active.Oid | Should -Be $branch
                $state.Queue.Count | Should -Be 0
                $state.Nodes["$branch.5.0"].Value = 'old'
                while ($state.Active -or $state.Queue.Count) { Update-SnmpBrowser $state }
                $state.Nodes["$branch.5.0"].Value | Should -Be 'test-agent'
                $state.Nodes["$branch.5.0"].Value = 'old'
                Invoke-SnmpBrowserAction $state @{ kind = 'refresh'; oid = $state.Root }
                while ($state.Active -or $state.Queue.Count) { Update-SnmpBrowser $state }
                $state.Nodes["$branch.5.0"].Value | Should -Be 'test-agent'
                $state.Nodes['1.3.6.1.2.1.2'].Loaded | Should -BeNullOrEmpty
                $frame = Get-SnmpBrowserFrame $state
                $frame.Rows.Oid | Should -Not -Contain "$branch.5.0"
                $frame.Pins.Label | Should -Be @('system','sysName.0')
                $frame.Pins.Path | Should -Be @('iso.org.dod.internet.mgmt.mib-2.system','iso.org.dod.internet.mgmt.mib-2.system.sysName.0')
                $frame.Pins[1].Value | Should -Be 'test-agent'
                Invoke-SnmpBrowserAction $state @{ kind = 'unwatch'; oid = $branch }
                (Get-SnmpBrowserFrame $state).Pins.Oid | Should -Be "$branch.5.0"
                Invoke-SnmpBrowserAction $state @{ kind = 'clear-watches' }
                (Get-SnmpBrowserFrame $state).Pins.Count | Should -Be 0
            } finally { Close-SnmpSession $session }
        }
    }

    It 'resolves cross-file MIB assignments, excludes comments and preserves user copies' {
        InModuleScope Network-Tools -Parameters @{ Directory = $TestDrive } {
            param ($Directory)
            Mock Get-SnmpMibDirectory { $Directory }
            $vendor = 'VENDOR-MIB DEFINITIONS ::= BEGIN vendor OBJECT IDENTIFIER ::= { enterprises 99999 } END'
            Save-SnmpMib $vendor | Should -Be 'VENDOR-MIB'
            Save-SnmpMib ($vendor.Replace('99999','88888')) -Registry | Should -Be 'VENDOR-MIB'
            Save-SnmpMib 'DEVICE-MIB DEFINITIONS ::= BEGIN
                -- fake OBJECT IDENTIFIER ::= { enterprises 456 }
                load OBJECT-TYPE SYNTAX INTEGER DESCRIPTION "ignored ::= { vendor 5 }" ::= { vendor 7 }
                END' | Should -Be 'DEVICE-MIB'
            $labels = Get-SnmpBrowserLabels -Files @(Get-ChildItem $Directory -File | Sort-Object Name)
            $labels['1.3.6.1.4.1.99999.7'] | Should -Be 'load'
            $labels.ContainsKey('1.3.6.1.4.1.456') | Should -BeFalse
            { Save-SnmpMib '<html>oops</html>' } | Should -Throw
        }
    }

    It 'stops quietly on a repeated OID and keeps watched readings when a refresh wraps' {
        InModuleScope Network-Tools {
            Mock Invoke-SnmpExchange {
                param ($Session,$Requests)
                $oid = if ($Session.Wrap) { '0.39' } else { '1.5.0' }
                return ,@(@{ ErrorStatus=0; Varbinds=@(@{ Oid=$oid; Type='Integer'; Value=77 }) })
            }
            $state = New-SnmpBrowserState @{ Version=1; Clock=[Diagnostics.Stopwatch]::StartNew() } @{}
            Request-SnmpBrowserRead $state $state.Root
            Update-SnmpBrowser $state
            Update-SnmpBrowser $state
            $state.Active | Should -BeNullOrEmpty
            Invoke-SnmpBrowserAction $state @{ kind='watch'; oid='1.5.0' }
            $state.Session.Wrap = $true
            Request-SnmpBrowserRead $state $state.Root
            Update-SnmpBrowser $state
            $frame = Get-SnmpBrowserFrame $state
            $frame.Message | Should -BeNullOrEmpty
            $frame.Busy | Should -BeFalse
            $frame.Pins[0].Value | Should -Be '77'
            Should -Invoke Invoke-SnmpExchange -Exactly -Times 3
        }
    }

    It 'clears a timeout on the next valid reply and keeps stale pins marked until their value is read again' {
        InModuleScope Network-Tools {
            Mock Invoke-SnmpExchange {
                param ($Session,$Requests)
                if ($Session.Fail) { throw [TimeoutException]::new('No response from fixture.') }
                $binding = switch ($Requests[0].Oids[0]) {
                    '1.0' { @{ Oid='1.2'; Type='Integer'; Value=1 } }
                    '1.2' { @{ Oid='1.4.0'; Type='Integer'; Value=$Session.Sample } }
                    default { @{ Type='EndOfMibView' } }
                }
                return ,@(@{ ErrorStatus=0; Varbinds=@($binding) })
            }
            Mock Invoke-SnmpGet { throw [TimeoutException]::new('Metric unavailable.') }
            $state = New-SnmpBrowserState @{ Version=1; Clock=[Diagnostics.Stopwatch]::StartNew(); Fail=$true; Sample=7 } @{}
            Request-SnmpBrowserRead $state $state.Root
            Update-SnmpBrowser $state
            $state.Active.Cursor | Should -Be '1.3.6.1'
            Update-SnmpBrowser $state
            (Get-SnmpBrowserFrame $state).Message | Should -Be 'Timed out reading 1.'
            $state.Session.Fail = $false
            Request-SnmpBrowserRead $state $state.Root
            Update-SnmpBrowser $state
            (Get-SnmpBrowserFrame $state).Message | Should -BeNullOrEmpty
            while ($state.Active) { Update-SnmpBrowser $state }
            (Get-SnmpBrowserFrame $state).Rows[0].ReadError | Should -BeNullOrEmpty

            $oid = '1.4.0'
            Invoke-SnmpBrowserAction $state @{ kind='watch'; oid=$oid }
            Request-SnmpBrowserRead $state $oid
            Update-SnmpBrowser $state
            (Get-SnmpBrowserFrame $state).Message | Should -Be "Timed out reading $oid."
            $state.Session.Sample = 8
            $state.Message = 'Updated MIBs.'
            Request-SnmpBrowserRead $state $state.Root
            Update-SnmpBrowser $state
            $frame = Get-SnmpBrowserFrame $state
            $frame.Message | Should -Be 'Updated MIBs.'
            $frame.Pins[0].Value | Should -Be '7'
            $frame.Pins[0].ReadError | Should -Be 'Metric unavailable.'
            $frame.Rows[2].ReadError | Should -Be 'Metric unavailable.'
            while ($state.Active) { Update-SnmpBrowser $state }
            $frame = Get-SnmpBrowserFrame $state
            $frame.Pins[0].Value | Should -Be '8'
            $frame.Pins[0].ReadError | Should -BeNullOrEmpty
            $frame.Rows[2].ReadError | Should -BeNullOrEmpty
        }
    }

    It 'preserves the last pinned reading when a metric disappears and accepts its next valid value' {
        InModuleScope Network-Tools {
            Mock Invoke-SnmpGet {
                param ($Session,$Oid)
                @{ ($Oid[0]) = @{ Type=$Session.ReplyType; Value=42 } }
            }
            $state = New-SnmpBrowserState @{} @{}
            $oid = '1.3.6.1.2'
            $task = @{ Oid=$state.Root; Seen=[Collections.Generic.List[string]]::new() }
            Add-SnmpBrowserChild $state $task $oid @{ Oid=$oid; Type='Counter32'; Value=35 }
            $state.Nodes[$oid].Time = '12:34:56'
            Invoke-SnmpBrowserAction $state @{ kind='watch'; oid=$oid }
            foreach ($type in 'NoSuchName','NoSuchObject','NoSuchInstance','EndOfMibView') {
                $state.Session.ReplyType = $type
                Request-SnmpBrowserRead $state $oid
                Update-SnmpBrowser $state
                $pin = (Get-SnmpBrowserFrame $state).Pins[0]
                $pin.Value | Should -Be '35'
                $pin.Time | Should -Be '12:34:56'
                $pin.Type | Should -Be 'Counter32'
                $pin.ReadError | Should -Match $type
            }
            $state.Session.ReplyType = 'Counter32'
            Request-SnmpBrowserRead $state $oid
            Update-SnmpBrowser $state
            $pin = (Get-SnmpBrowserFrame $state).Pins[0]
            $pin.Value | Should -Be '42'
            $pin.ReadError | Should -BeNullOrEmpty
        }
    }

    It 'falls back to internet on v2c noSuchName and reuses the first reply down the compact path' {
        InModuleScope Network-Tools {
            Mock Invoke-SnmpExchange {
                param ($Session,$Requests)
                $cursor = $Requests[0].Oids[0]
                $Session.Cursors.Add($cursor)
                if ($cursor -eq '1.0') { return ,@(@{ ErrorStatus=2; Varbinds=@() }) }
                if ($cursor -notmatch '^1\.3\.6\.1(\.|$)') { throw [TimeoutException]::new('Outside internet.') }
                if ($cursor -eq '1.3.6.1') {
                    return ,@(@{ ErrorStatus=0; Varbinds=@(@{ Oid='1.3.6.1.2.1.1.1.0'; Type='OctetString'; Value='fixture' }) })
                }
                return ,@(@{ ErrorStatus=2; Varbinds=@() })
            }
            $state = New-SnmpBrowserState @{ Version=1; Clock=[Diagnostics.Stopwatch]::StartNew(); Cursors=[Collections.Generic.List[string]]::new() } @{}
            Request-SnmpBrowserRead $state $state.Root -Follow
            while ($state.Active -or $state.Queue.Count) { Update-SnmpBrowser $state }
            $state.Session.Cursors[0..1] | Should -Be @('1.0','1.3.6.1')
            $state.Session.Cursors.Where({ $_ -eq '1.3.6.1' }).Count | Should -Be 1
            $state.ReadMessage | Should -BeNullOrEmpty
            $state.Nodes['1.3.6.1'].Children | Should -Be @('1.3.6.1.2')
            $state.Nodes['1.3.6.1'].Loaded | Should -BeTrue
            $state.Nodes['1.3.6.1.2.1.1.1.0'].Value | Should -Be 'fixture'
        }
    }

    It 'finds LLDP and IEEE alongside internet without loading unopened subtrees' {
        $data = @{
            '1.0.8802.1.1.2.1.4.1.1.9.1.2.3' = @{ Type='OctetString'; Value='neighbor' }
            '1.3.6.1.2.1.1.5.0' = @{ Type='OctetString'; Value='router' }
            '1.3.111.2.802.1.1.2.1.1.1.1.2.1' = @{ Type='Integer'; Value=7 }
            '1.39.1.0' = @{ Type='Integer'; Value=39 }
            '2.0.1.0' = @{ Type='Integer'; Value=40 }
        }
        $mixed = Start-SnmpTestAgent -ModulePath $modulePath -Mib $data
        try {
            InModuleScope Network-Tools -Parameters @{ TestPort=$mixed.Port } {
                param ($TestPort)
                $session = New-SnmpSession 127.0.0.1 -Port $TestPort -Version 2c
                try {
                    $state = New-SnmpBrowserState $session (Get-SnmpBrowserLabels -Files @() -SkipVendors)
                    Request-SnmpBrowserRead $state $state.Root -Follow
                    while ($state.Active -or $state.Queue.Count) { Update-SnmpBrowser $state }
                    $state.ReadMessage | Should -BeNullOrEmpty
                    $state.Nodes.Count | Should -Be 4
                    (Get-SnmpBrowserFrame $state).Rows.Label | Should -Be @('iso','standard','org','39')
                    Invoke-SnmpBrowserAction $state @{ kind='open'; oid='1.3' }
                    while ($state.Active -or $state.Queue.Count) { Update-SnmpBrowser $state }
                    $state.Nodes['1.3'].Children | Should -Be @('1.3.6','1.3.111')
                    $state.Nodes.ContainsKey('1.3.6.1') | Should -BeFalse
                    foreach ($oid in '1.0','1.3.111') {
                        Invoke-SnmpBrowserAction $state @{ kind='open'; oid=$oid }
                        while ($state.Active -or $state.Queue.Count) { Update-SnmpBrowser $state }
                    }
                    $state.ReadMessage | Should -BeNullOrEmpty
                    $frame = Get-SnmpBrowserFrame $state
                    $frame.Rows.Value | Should -Contain 'neighbor'
                    $frame.Rows.Value | Should -Contain '7'
                    $frame.Rows.Value | Should -Not -Contain 'router'
                    Invoke-SnmpBrowserAction $state @{ kind='watch'; oid='1.0.8802.1.1.2.1.4.1.1.9.1.2.3' }
                    Invoke-SnmpBrowserAction $state @{ kind='close'; oid='1' }
                    $frame = Get-SnmpBrowserFrame $state
                    $frame.Rows.Count | Should -Be 1
                    $frame.Pins[0].Path | Should -Be 'iso.standard.iso8802.ieee802dot1.ieee802dot1mibs.lldpMIB.1.4.1.1.9.1.2.3'
                } finally { Close-SnmpSession $session }
            }
        } finally { Stop-SnmpTestAgent $mixed }
    }

    It 'skips unopened interface columns on agents that wrap at a maximum index' {
        InModuleScope Network-Tools {
            Mock Invoke-SnmpExchange {
                param ($Session,$Requests)
                $cursor = $Requests[0].Oids[0]
                $root = $Session.Entry
                $binding = if ($Requests[0].PduType -eq 0xA0) {
                    @{ Oid=$cursor; Type='NoSuchInstance' }
                } elseif ($cursor -eq $root -or $cursor.EndsWith('.4294967295')) {
                    @{ Oid="$root.1.1"; Type='OctetString'; Value='ether1' }
                } elseif ($cursor -eq "$root.2") {
                    @{ Oid="$root.6.1"; Type='Counter64'; Value=123 }
                } elseif ($cursor -eq "$root.7") {
                    @{ Oid="$root.10.1"; Type='Counter64'; Value=456 }
                } else { @{ Oid=$cursor; Type='EndOfMibView' } }
                return ,@(@{ ErrorStatus=0; Varbinds=@($binding) })
            }
            $entry = '1.3.6.1.2.1.31.1.1.1'
            $state = New-SnmpBrowserState @{ Entry=$entry; Clock=[Diagnostics.Stopwatch]::StartNew() } (Get-SnmpBrowserLabels -Files @() -SkipVendors)
            $state.Nodes[$entry] = @{ Oid=$entry; Open=$true; Children=[Collections.Generic.List[string]]::new() }
            Request-SnmpBrowserRead $state $entry -Follow
            while ($state.Active -or $state.Queue.Count) { Update-SnmpBrowser $state }
            $state.ReadMessage | Should -BeNullOrEmpty
            (Get-SnmpBrowserRows $state $entry).Label | Should -Be @('ifXEntry','ifName','ifHCInOctets','ifHCOutOctets')
            $state.Nodes.ContainsKey("$entry.1.1") | Should -BeFalse
            Should -Invoke Invoke-SnmpExchange -Exactly -Times 7
        }
    }

    It 'keeps a direct sibling immediately after an unopened branch at a page boundary over v<Version>' -ForEach @(
        @{ Version = '1' }, @{ Version = '2c' }
    ) {
        $data = @{}
        foreach ($i in 1..63) { $data["1.3.6.1.$i"] = @{ Type='Integer'; Value=$i } }
        $data['1.3.6.1.64.1'] = @{ Type='Integer'; Value=64 }
        $data['1.3.6.1.65'] = @{ Type='Integer'; Value=65 }
        $mixed = Start-SnmpTestAgent -ModulePath $modulePath -Mib $data
        try {
            InModuleScope Network-Tools -Parameters @{ TestPort=$mixed.Port; Protocol=$Version } {
                param ($TestPort,$Protocol)
                $session = New-SnmpSession 127.0.0.1 -Port $TestPort -Version $Protocol
                try {
                    $state = New-SnmpBrowserState $session @{}
                    Request-SnmpBrowserRead $state $state.Root -Follow
                    while ($state.Active -or $state.Queue.Count) { Update-SnmpBrowser $state }
                    $root = $state.Nodes['1.3.6.1']
                    $root.Children.Count | Should -Be 64
                    $root.More | Should -Not -BeNullOrEmpty
                    Invoke-SnmpBrowserAction $state @{ kind='more'; oid=$root.Oid }
                    while ($state.Active -or $state.Queue.Count) { Update-SnmpBrowser $state }
                    $root.Children.Count | Should -Be 65
                    $state.Nodes['1.3.6.1.65'].Value | Should -Be '65'
                    $root.More | Should -BeNullOrEmpty
                } finally { Close-SnmpSession $session }
            }
        } finally { Stop-SnmpTestAgent $mixed }
    }

    It 'discovers and opens high-capacity interface counters through the lazy tree' {
        InModuleScope Network-Tools -Parameters @{ TestPort=$agent.Port } {
            param ($TestPort)
            $session = New-SnmpSession 127.0.0.1 -Port $TestPort -Version 2c
            try {
                $state = New-SnmpBrowserState $session (Get-SnmpBrowserLabels -Files @() -SkipVendors)
                Request-SnmpBrowserRead $state $state.Root -Follow
                while ($state.Active -or $state.Queue.Count) { Update-SnmpBrowser $state }
                Invoke-SnmpBrowserAction $state @{ kind='open'; oid='1.3.6.1.2.1.31' }
                while ($state.Active -or $state.Queue.Count) { Update-SnmpBrowser $state }
                $frame = Get-SnmpBrowserFrame $state
                $frame.Rows.Label | Should -Contain 'ifHCInOctets'
                $frame.Rows.Label | Should -Contain 'ifHCOutOctets'
                $frame.Rows.Type | Should -Not -Contain 'Counter64'
                Invoke-SnmpBrowserAction $state @{ kind='open'; oid='1.3.6.1.2.1.31.1.1.1.6' }
                while ($state.Active -or $state.Queue.Count) { Update-SnmpBrowser $state }
                $state.Nodes['1.3.6.1.2.1.31.1.1.1.6.1'].Type | Should -Be 'Counter64'
                Invoke-SnmpBrowserAction $state @{ kind='watch'; oid='1.3.6.1.2.1.31.1.1.1.6.2' }
                Invoke-SnmpBrowserAction $state @{ kind='close'; oid=$state.Root }
                $pin = (Get-SnmpBrowserFrame $state).Pins[0]
                $pin.Label | Should -Be 'ifHCInOctets.2'
                $pin.Path | Should -Be 'iso.org.dod.internet.mgmt.mib-2.ifMIB.ifMIBObjects.ifXTable.ifXEntry.ifHCInOctets.2'
            } finally { Close-SnmpSession $session }
        }
    }

    It 'keeps index zero alongside its siblings and pages large tables over authenticated v3' {
        $data = @{}
        foreach ($i in 0..66) { $data["1.3.6.1.4.1.99999.7.$i"] = @{ Type = 'Integer'; Value = $i } }
        $user = @{ UserName = 'browser'; AuthPassword = 'fixture-password'; AuthProtocol = 'SHA256' }
        $paged = Start-SnmpTestAgent -ModulePath $modulePath -Mib $data -V3User $user
        try {
            InModuleScope Network-Tools -Parameters @{ TestPort = $paged.Port; Credentials = $user } {
                param ($TestPort,$Credentials)
                $session = New-SnmpSession 127.0.0.1 -Port $TestPort @Credentials
                try {
                    $state = New-SnmpBrowserState $session (Get-SnmpBrowserLabels -Files @() -SkipVendors)
                    Request-SnmpBrowserRead $state $state.Root -Follow
                    while ($state.Active -or $state.Queue.Count) { Update-SnmpBrowser $state }
                    $oid = '1.3.6.1.4.1.99999.7'
                    $state.Nodes[$oid].Children.Count | Should -Be 64
                    $state.Nodes["$oid.0"].Value | Should -BeExactly '0'
                    Invoke-SnmpBrowserAction $state @{ kind = 'more'; oid = $oid }
                    while ($state.Active -or $state.Queue.Count) { Update-SnmpBrowser $state }
                    $state.Nodes[$oid].Children.Count | Should -Be 67
                    $state.Nodes["$oid.66"].Value | Should -BeExactly '66'
                    $state.Nodes[$oid].More | Should -BeNullOrEmpty
                } finally { Close-SnmpSession $session }
            }
        } finally { Stop-SnmpTestAgent $paged }
    }

    It 'builds an offline vendor index with independent names and no extracted paths' {
        InModuleScope Network-Tools -Parameters @{ Directory = $TestDrive } {
            param ($Directory)
            $type = Get-SnmpMibCatalogType
            $inputPath = Join-Path $Directory 'source.zip'
            $outputPath = Join-Path $Directory 'vendors.zip'
            $archive = [IO.Compression.ZipFile]::Open($inputPath,'Create')
            try {
                foreach ($number in 12345,23456) {
                    $writer = [IO.StreamWriter]::new($archive.CreateEntry("librenms-master/mibs/$number/TEST-MIB").Open())
                    $writer.Write("TEST-MIB DEFINITIONS ::= BEGIN metric$number OBJECT IDENTIFIER ::= { product 7 } product OBJECT IDENTIFIER ::= { enterprises $number } END")
                    $writer.Dispose()
                }
                [void]$archive.CreateEntry('librenms-master/README.md')
            } finally { $archive.Dispose() }
            $labels = Get-SnmpBrowserLabels -Files @() -SkipVendors
            $type::BuildArchive($inputPath,$outputPath,$labels,[Threading.CancellationToken]::None) | Should -Be 2
            $type::LoadArchive($outputPath,$labels)
            $labels['1.3.6.1.4.1.12345.7'] | Should -Be 'metric12345'
            $labels['1.3.6.1.4.1.23456.7'] | Should -Be 'metric23456'
        }
    }

    It 'handles terminal navigation, inline filtering and watching' {
        InModuleScope Network-Tools {
            $state = New-SnmpBrowserState $null @{}
            $screen = @{ Index = 0; Rows = @(Get-SnmpBrowserRows $state); Type = ''; Filter = '' }
            Invoke-SnmpBrowserKey $state $screen @{ Key='A' }
            $state.Watch.Contains('1') | Should -BeTrue
            Invoke-SnmpBrowserKey $state $screen @{ Key='LeftArrow' }
            $state.Nodes['1'].Open | Should -BeFalse
            Invoke-SnmpBrowserKey $state $screen @{ Key='Oem2'; KeyChar='/' }
            Invoke-SnmpBrowserKey $state $screen @{ Key='Q'; KeyChar='q' }
            $screen.Filter | Should -Be 'q'
            $screen.Quit | Should -BeNullOrEmpty
            Invoke-SnmpBrowserKey $state $screen @{ Key='Escape' }
            Invoke-SnmpBrowserKey $state $screen @{ Key='T' }
            $screen.Type | Should -Be 'Counter32'
        }
    }

    It 'fits the bandwidth-style screen to the terminal and protects the display from data escape sequences' {
        InModuleScope Network-Tools {
            $state = New-SnmpBrowserState @{ ComputerName='router'; VersionLabel='v2c' } @{}
            $task = @{ Oid=$state.Root; Seen=[Collections.Generic.List[string]]::new() }
            foreach ($i in 1..12) {
                $oid = "$($state.Root).$i"
                Add-SnmpBrowserChild $state $task $oid @{ Oid=$oid; Type='OctetString'; Value="port$i$([char]27)[2J" }
            }
            $screen = @{ Index=1; Top=0; Filter=''; Type='' }
            $plain = Format-SnmpBrowserFrame $state $screen 120 9 -NoColor
            $plain.Count | Should -Be 9
            $plain[0] | Should -Match 'router  SNMP v2c.*compact  auto 0 / 5s'
            $plain[1] | Should -Match '12 objects.*2/13'
            $plain[2] | Should -Match 'Object.*Type.*Value.*Read.*Auto'
            $plain[4] | Should -Match '^>.*OctetString.*port1'
            $plain[-1] | Should -Match 'q quit.*r refresh.*a auto'
            ($plain -join '') | Should -Not -Match ([char]27)
            foreach ($width in 32,55,80,100,160) {
                $lines = Format-SnmpBrowserFrame $state $screen $width 9
                $lines[0] | Should -Match '\x1b\[0;30;46m'
                $lines[4] | Should -Match '\x1b\[7m'
                ($lines -join '') | Should -Not -Match '\x1b\[2J'
                $lines[-1] | Should -Not -Match '…'
                foreach ($line in $lines) {
                    ($line -replace '\x1b\[[0-9;]*m','').Length | Should -BeLessThan $width
                }
            }
            Invoke-SnmpBrowserKey $state $screen @{ Key='Oem2'; KeyChar='?' }
            $help = Format-SnmpBrowserFrame $state $screen 60 12 -NoColor
            $help.Count | Should -Be 12
            ($help -join ' ') | Should -Match 'Keyboard shortcuts.*v copy value.*close/parent'
            Invoke-SnmpBrowserKey $state $screen @{ Key='Escape' }
            $screen.Quit | Should -Not -BeTrue
            $null = Format-SnmpBrowserFrame $state $screen 80 9 -NoColor
            Invoke-SnmpBrowserKey $state $screen @{ Key='PageDown' }
            $lines = Format-SnmpBrowserFrame $state $screen 80 9 -NoColor
            $screen.Index | Should -Be 5
            $lines[6] | Should -Match '^>.*port5'
            Invoke-SnmpBrowserKey $state $screen @{ Key='PageUp' }
            $screen.Index | Should -Be 1
        }
    }

    It 'switches between the tree and pinned readings, adjusts the interval and quits with Ctrl+C' {
        InModuleScope Network-Tools {
            $state = New-SnmpBrowserState @{ ComputerName='router'; VersionLabel='v3' } @{}
            $screen = @{ Index=0; Top=0; Filter=''; Type='' }
            $null = Format-SnmpBrowserFrame $state $screen 100 10
            Invoke-SnmpBrowserKey $state $screen @{ Key='A' }
            Invoke-SnmpBrowserKey $state $screen @{ Key='Tab' }
            Invoke-SnmpBrowserKey $state $screen @{ Key='Add'; KeyChar='+' }
            $lines = Format-SnmpBrowserFrame $state $screen 100 10 -NoColor
            $lines[0] | Should -Match 'pins  auto 1 / 10s'
            $lines[3] | Should -Match 'iso.*\*'
            $lines[-1] | Should -Match 'Tab tree.*a unpin'
            Invoke-SnmpBrowserKey $state $screen @{ Key='Subtract'; KeyChar='-' }
            $state.Interval | Should -Be 5
            Invoke-SnmpBrowserKey $state $screen @{ Key='A' }
            $lines = Format-SnmpBrowserFrame $state $screen 100 10 -NoColor
            $lines[0] | Should -Match 'compact  auto 0'
            $lines[3] | Should -Match 'iso'
            Invoke-SnmpBrowserKey $state $screen ([ConsoleKeyInfo]::new([char]3,'C',$false,$false,$true))
            $screen.Quit | Should -BeTrue
        }
    }

    It 'preserves counter precision and renders binary data safely' {
        InModuleScope Network-Tools {
            $state = New-SnmpBrowserState $null @{}
            $row = @{}
            Set-SnmpBrowserValue $state $row @{ Type='Counter64'; Value=[uint64]::MaxValue }
            $row.Value | Should -BeExactly '18446744073709551615'
            Set-SnmpBrowserValue $state $row @{ Type='OctetString'; Value=[byte[]](27,0,255) }
            $row.Value | Should -BeExactly '0x1B00FF'
        }
    }
}

Describe 'Get-SnmpInterface' {
    BeforeAll {
        $agent = Start-SnmpTestAgent -ModulePath $modulePath -Mib (New-SnmpTestMib -InterfaceCount 3)
    }

    AfterAll {
        Stop-SnmpTestAgent $agent
    }

    It 'discovers interfaces over v2c with 64-bit counters where available' {
        $result = @(Get-SnmpInterface -ComputerName 127.0.0.1 -Port $agent.Port -V2c -Community public)

        $result.Count | Should -Be 4
        $result[0].PSObject.TypeNames[0] | Should -Be 'NetworkTools.SnmpInterface'
        $result[0].Name | Should -Be 'Gi1/0/1'
        $result[0].Alias | Should -Be 'test port 1'
        $result[0].SpeedMbps | Should -Be 1000
        $result[0].HighCapacity | Should -Be $true
        ($result | Where-Object Name -eq 'Vlan100').HighCapacity | Should -Be $false
        ($result | Where-Object Index -eq 3).OperStatus | Should -Be 'down'
        ($result | Where-Object Index -eq 2).InErrors | Should -BeGreaterThan 199
    }

    It 'filters interfaces by name pattern' {
        $result = @(Get-SnmpInterface 127.0.0.1 -Port $agent.Port -Interface 'Gi1/0/2', 'Vlan*')
        ($result.Name -join ',') | Should -Be 'Gi1/0/2,Vlan100'
    }

    It 'samples rates and error deltas' {
        $result = @(Get-SnmpInterface 127.0.0.1 -Port $agent.Port -Interface 'Gi1/0/2' -SampleSeconds 1)
        $result[0].InBitsPerSec | Should -BeGreaterThan 15000000
        $result[0].InBitsPerSec | Should -BeLessThan 25000000
        $result[0].InErrorsDelta | Should -BeGreaterThan 0
        $result[0].InRate | Should -Match 'Mbps$'
    }

    It 'omits rates and deltas when the agent restarts between samples' {
        InModuleScope Network-Tools -Parameters @{ Port = $agent.Port } {
            $samples = [System.Collections.Generic.Queue[object]]::new()
            foreach ($reading in @(@{ Time = 1; UpTime = 5000; Counter = 110 }, @{ Time = 2; UpTime = 10; Counter = 10 })) {
                $samples.Enqueue([PSCustomObject]@{
                    Time     = $reading.Time
                    UpTime   = $reading.UpTime
                    Counters = @{
                        2 = [PSCustomObject]@{
                            InOctets    = $reading.Counter
                            OutOctets   = $reading.Counter
                            InErrors    = $reading.Counter
                            OutErrors   = $reading.Counter
                            InDiscards  = $reading.Counter
                            OutDiscards = $reading.Counter
                            OperStatus  = 1
                        }
                    }
                })
            }
            Mock Get-SnmpInterfaceSample { $samples.Dequeue() }

            $result = @(Get-SnmpInterface 127.0.0.1 -Port $Port -V1 -Interface 'Gi1/0/2' -SampleSeconds 1 -WarningVariable warnings -WarningAction SilentlyContinue)

            $result.Count | Should -Be 1
            $result[0].InOctets | Should -Be 10
            $result[0].InErrors | Should -Be 10
            $result[0].SampleSeconds | Should -Be 1
            $result[0].InBitsPerSec | Should -Be $null
            foreach ($field in 'OutBitsPerSec', 'InRate', 'OutRate', 'InUtilizationPct', 'OutUtilizationPct',
                'InErrorsDelta', 'OutErrorsDelta', 'InDiscardsDelta', 'OutDiscardsDelta') {
                $result[0].$field | Should -Be $null -Because "$field spans an agent restart"
            }
            $warnings.Count | Should -Be 1
            $warnings[0].Message | Should -Match 'agent restarted during the sample'
        }
    }

    It 'works over SNMPv1 with 32-bit counters' {
        $result = @(Get-SnmpInterface 127.0.0.1 -Port $agent.Port -V1)
        $result.Count | Should -Be 4
        @($result | Where-Object HighCapacity).Count | Should -Be 0
    }

    It 'reads CPU, memory and location for the monitor header' {
        $result = & (Get-Module Network-Tools) {
            param ($Port)
            $session = New-SnmpSession -ComputerName 127.0.0.1 -Port $Port
            try {
                $inventory = Get-SnmpInterfaceInventory -Session $session -IncludeHostResources
                $sample = Get-SnmpInterfaceSample -Session $session -Interfaces $inventory.Interfaces -HostResources $inventory.HostResources
                [PSCustomObject]@{ Inventory = $inventory; Sample = $sample }
            }
            finally {
                Close-SnmpSession $session
            }
        } $agent.Port

        $result.Inventory.SysLocation | Should -Be 'lab rack 3'
        ($result.Inventory.HostResources.CpuIndexes -join ',') | Should -Be '1,2'
        $result.Inventory.HostResources.Ram.TotalBytes | Should -Be 268435456
        ($result.Sample.CpuLoads -join ',') | Should -Be '12,35'
        $result.Sample.MemUsedBytes | Should -Be 134217728
    }

    It 'reports a timeout for a wrong community' {
        $message = $null
        try {
            Get-SnmpInterface 127.0.0.1 -Port $agent.Port -Community wrong -TimeoutMs 200 -Retries 0 -ErrorAction Stop | Out-Null
        }
        catch {
            $message = $_.Exception.Message
        }
        $message | Should -Match 'No SNMP response'
    }

    It 'rejects conflicting version switches' {
        $thrown = $false
        try {
            Get-SnmpInterface 127.0.0.1 -Port $agent.Port -V1 -V2c -ErrorAction Stop | Out-Null
        }
        catch {
            $thrown = $true
        }
        $thrown | Should -Be $true
    }

    It 'splits requests when the agent answers tooBig' {
        $agent = Start-SnmpTestAgent -ModulePath $modulePath -Mib (New-SnmpTestMib -InterfaceCount 6) -MaxResponseVarbinds 10
        try {
            $result = @(Get-SnmpInterface 127.0.0.1 -Port $agent.Port)
            $result.Count | Should -Be 7
            $result[0].InOctets | Should -Not -BeNullOrEmpty
        }
        finally {
            Stop-SnmpTestAgent $agent
        }
    }
}

Describe 'Get-SnmpInterface over SNMPv3' {
    BeforeAll {
        $user = @{ UserName = 'monitor'; AuthProtocol = 'SHA256'; AuthPassword = 'authpass123'; PrivProtocol = 'AES'; PrivPassword = 'privpass123' }
        $agent = Start-SnmpTestAgent -ModulePath $modulePath -Mib (New-SnmpTestMib -InterfaceCount 2) -V3User $user -HideEngineTime
    }

    AfterAll {
        Stop-SnmpTestAgent $agent
    }

    It 'reads counters with authPriv (SHA-256/AES) after a time-window resync' {
        $result = @(Get-SnmpInterface 127.0.0.1 -Port $agent.Port @user)
        $result.Count | Should -Be 3
        $result[0].Name | Should -Be 'Gi1/0/1'
    }

    It 'recovers when its running clock estimate is ahead of a newer authenticated report' {
        & (Get-Module Network-Tools) {
            param ($Port, $Credentials)
            $session = New-SnmpSession -ComputerName 127.0.0.1 -Port $Port @Credentials
            try {
                $oid = $script:IfMib.SysName
                $null = Invoke-SnmpGet -Session $session -Oid $oid
                $lastTime = $session.LatestReceivedEngineTime
                $session.EngineTimeSyncedAt -= 201
                $estimate = Get-SnmpEngineTime $session
                Start-Sleep -Milliseconds 1100

                $values = Invoke-SnmpGet -Session $session -Oid $oid
                (ConvertTo-SnmpDisplayString $values[$oid].Value) | Should -Be 'test-agent'
                $session.LatestReceivedEngineTime | Should -BeGreaterThan $lastTime
                (Get-SnmpEngineTime $session) | Should -BeLessThan ($estimate - 150)
            }
            finally {
                Close-SnmpSession $session
            }
        } $agent.Port $user
    }

    It 'accepts SecureString passwords' {
        $secure = @{
            UserName     = 'monitor'
            AuthProtocol = 'SHA256'
            AuthPassword = ConvertTo-SecureString 'authpass123' -AsPlainText -Force
            PrivPassword = ConvertTo-SecureString 'privpass123' -AsPlainText -Force
        }
        @(Get-SnmpInterface 127.0.0.1 -Port $agent.Port @secure).Count | Should -Be 3
    }

    It 'reports a wrong auth password clearly' {
        $message = $null
        try {
            Get-SnmpInterface 127.0.0.1 -Port $agent.Port -UserName monitor -AuthProtocol SHA256 -AuthPassword 'wrongpass1' -PrivPassword 'privpass123' -TimeoutMs 1000 -Retries 0 -ErrorAction Stop | Out-Null
        }
        catch {
            $message = $_.Exception.Message
        }
        $message | Should -Match 'authentication failed'
    }

    It 'reports a wrong privacy password clearly' {
        $message = $null
        try {
            Get-SnmpInterface 127.0.0.1 -Port $agent.Port -UserName monitor -AuthProtocol SHA256 -AuthPassword 'authpass123' -PrivPassword 'wrongpriv1' -TimeoutMs 1000 -Retries 0 -ErrorAction Stop | Out-Null
        }
        catch {
            $message = $_.Exception.Message
        }
        $message | Should -Match 'decryption failed'
    }

    It 'reports an unknown user' {
        $message = $null
        try {
            Get-SnmpInterface 127.0.0.1 -Port $agent.Port -UserName nobody -AuthPassword 'authpass123' -TimeoutMs 1000 -Retries 0 -ErrorAction Stop | Out-Null
        }
        catch {
            $message = $_.Exception.Message
        }
        $message | Should -Match "user 'nobody' is not known"
    }


    It 'reads counters with MD5/DES' {
        $user = @{ UserName = 'legacy'; AuthProtocol = 'MD5'; AuthPassword = 'authpass123'; PrivProtocol = 'DES'; PrivPassword = 'privpass123' }
        $agent = Start-SnmpTestAgent -ModulePath $modulePath -Mib (New-SnmpTestMib -InterfaceCount 1) -V3User $user
        try {
            @(Get-SnmpInterface 127.0.0.1 -Port $agent.Port @user).Count | Should -Be 2
        }
        finally {
            Stop-SnmpTestAgent $agent
        }
    }
}

Describe 'Invoke-SnmpServer' -Tag SnmpServer {
    BeforeAll {
        function Get-TestServerReply($Table, $Names, $Operation = 0xA0, $First = 0, $Repeat = 0, $Version = 1) {
            & (Get-Module Network-Tools) {
                param($Table,$Names,$Operation,$First,$Repeat,$Version)
                $pdu = ConvertTo-SnmpPduBytes -PduType $Operation -RequestId -37 -ErrorStatus $First -ErrorIndex $Repeat -Varbinds $Names
                $request = ConvertFrom-SnmpMessage (ConvertTo-SnmpCommunityMessage $Version 'test' $pdu)
                $reply = New-SnmpServerReply $request $Table
                (ConvertFrom-SnmpMessage $reply).Pdu
            } $Table $Names $Operation $First $Repeat $Version
        }
        $rows = @(
            @{Oid='1.3.10'; Type='Counter64'; Value='18446744073709551615'}
            @{Oid='1.3.2'; Type='Integer'; Value=-7}
            @{Oid='1.3.11'; Type='IpAddress'; Value='192.0.2.1'}
        )
        function New-TestServerTable($Records) {
            & (Get-Module Network-Tools) { param($data) New-SnmpServerTable $data ([Threading.CancellationToken]::None) } $Records
        }
        $table = New-TestServerTable $rows
    }

    It 'walks numeric successors, respects non-repeaters and ends each bulk column independently' {
        $reply = Get-TestServerReply $table @('1.3','1.3.2','1.3.11') 0xA5 1 2147483647
        $reply.RequestId | Should -Be -37
        $reply.Varbinds.Oid | Should -Be @('1.3.2','1.3.10','1.3.11','1.3.11','1.3.11','1.3.11','1.3.11')
        $reply.Varbinds.Type | Should -Be @('Integer','Counter64','EndOfMibView','IpAddress','EndOfMibView','EndOfMibView','EndOfMibView')
        $reply.Varbinds[1].Value | Should -Be ([uint64]::MaxValue)
        (Get-TestServerReply $table @('1.3','1.3.2') 0xA5 1 0).Varbinds.Count | Should -Be 1
        (Get-TestServerReply $table '1.3.1').Varbinds[0].Type | Should -Be 'NoSuchInstance'
    }

    It 'skips Counter64 on v1 and returns the first missing binding index' {
        (Get-TestServerReply $table '1.3.2' 0xA1 -Version 0).Varbinds[0].Oid | Should -Be '1.3.11'
        $reply = Get-TestServerReply $table @('1.3.2','1.3.10') -Version 0
        $reply.ErrorStatus | Should -Be 2
        $reply.ErrorIndex | Should -Be 2
        $reply.Varbinds.Type | Should -Be @('Null','Null')
    }

    It 'preserves invalid content and the requested tag and identifies the fault' {
        $cases = @(
            @{Type='TimeTicks'; Value='-1'; Expected='43-01-FF'}
            @{Type='Counter32'; Value='4294967296'; Expected='41-05-01-00-00-00-00'}
            @{Type='Integer'; Value='bad'; Expected='02-03-62-61-64'}
            @{Type='IpAddress'; Hex='00 01 FF'; Expected='40-03-00-01-FF'}
            @{Type='ObjectIdentifier'; Value='x'; Expected='06-01-78'}
        )
        foreach ($case in $cases) {
            $encoded = & (Get-Module Network-Tools) {
                param($row)
                $fault = $null
                $bytes = ConvertTo-SnmpServerValue $row -Fault ([ref]$fault)
                @{ Bytes = $bytes; Fault = $fault }
            } $case
            [BitConverter]::ToString($encoded.Bytes) | Should -Be $case.Expected
            $encoded.Fault | Should -Not -BeNullOrEmpty
        }
    }

    It 'bounds bulk replies and uses tooBig for oversized Get responses' {
        $large = New-TestServerTable @(@{Oid='1.3.2';Type='OctetString';Value=('a' * 5000)})
        (Get-TestServerReply $large @('1.3.2','1.3.2')).ErrorStatus | Should -Be 1
        (Get-TestServerReply $large @('1.3','1.3') 0xA5 0 1000).Varbinds.Count | Should -Be 1
    }

    It 'rejects ambiguous identities and invalid input before binding' {
        { Invoke-SnmpServer -Port 0 -Object @($rows[0],@{Oid='.1.3.010';Type='Integer';Value=0}) } | Should -Throw '*Duplicate*'
        { Invoke-SnmpServer -Port 0 -AllowFaults -Object @{Oid='1.40';Type='Integer';Value=0} } | Should -Throw '*Invalid OID*'
        { Invoke-SnmpServer -Port 0 -AllowFaults -Object @{Oid='1.3';Type='Unknown';Value=0} } | Should -Throw '*supported SNMP type*'
        { Invoke-SnmpServer -Port 0 -OidJson '[]' } | Should -Throw '*at least one*'
        { Invoke-SnmpServer -Port 0 -Mode Custom } | Should -Throw '*records*'
        { Invoke-SnmpServer -Port 0 -AllowFaults -Object @{Oid='1.3';Type='Integer';Hex='abc'} } | Should -Throw '*pairs*'
    }

    It 'requires faults mode to serve an invalid typed value' {
        $stop = [Threading.CancellationTokenSource]::new([timespan]::FromSeconds(3))
        try {
            { Invoke-SnmpServer -Port 0 -Object @{Oid='1.3.2';Type='Integer';Value='lab-switch'} -StopToken $stop.Token } |
                Should -Throw -ExpectedMessage '1.3.2. Integer needs a whole number from -2147483648 to 2147483647. Fix the record or use -AllowFaults to serve invalid values on purpose.'
        } finally { $stop.Dispose() }
    }

    It 'keeps host data read-only and refuses mixed security modes' {
        { Invoke-SnmpServer -Port 0 -AllowWrite } | Should -Throw '*Custom*'
        { Invoke-SnmpServer -Port 0 -V3 } | Should -Throw '*UserName*'
        { Invoke-SnmpServer -Port 0 -Community test -UserName lab } | Should -Throw '*Community*'
        { Invoke-SnmpServer -Port 0 -Version '1/2c' -UserName lab } | Should -Throw '*SNMPv3 options*'
        { Invoke-SnmpServer -Port 0 -V3 -UserName lab -PrivPassword 'fixture-only' } | Should -Throw '*requires authentication*'
    }

    It 'applies SET atomically, preserves binary data and keeps both walk indexes current' {
        InModuleScope Network-Tools {
            $table = New-SnmpServerTable @() ([Threading.CancellationToken]::None) -AllowEmpty
            function Test-ServerSet($Bindings, $Version = 1, $Write = $true) {
                $bytes = ConvertTo-SnmpPduBytes -PduType 0xA3 -RequestId 7 -Varbinds $Bindings
                $message = ConvertFrom-SnmpMessage (ConvertTo-SnmpCommunityMessage $Version public $bytes) -Envelope
                $header = $message.Pdu
                $message.Pdu = Complete-SnmpPdu $header
                $transaction = Invoke-SnmpServerSet $message $header $table $Write
                (ConvertFrom-SnmpMessage $transaction.Packet).Pdu
            }
            $first = @{Oid='1.3.2';Type='Integer';Value=1}
            $second = @{Oid='1.3.10';Type='OctetString';Value=[byte[]]@(0,255,27)}
            (Test-ServerSet $first -Write $false).ErrorStatus | Should -Be 17
            (Test-ServerSet $first -Version 0 -Write $false).ErrorStatus | Should -Be 4
            $table.Entries.Count | Should -Be 0
            (Test-ServerSet @($second,$first)).ErrorStatus | Should -Be 0
            $table.Entries['1.3.10'].Display | Should -Be '0x00FF1B'
            $get = @{ Version=1; Community='public'; Pdu=@{PduType=0xA5;RequestId=1;ErrorIndex=3;ErrorStatus=0;Varbinds=@(@{Oid='1.3'})} }
            $walk = (ConvertFrom-SnmpMessage (New-SnmpServerReply $get $table)).Pdu
            $walk.Varbinds.Oid | Should -Be @('1.3.2','1.3.10','1.3.10')
            $walk.Varbinds[1].Value | Should -Be $second.Value
            $first.Value = 4
            $bad = Test-ServerSet @($first,@{Oid='1.3.10';Type='Integer';Value=2})
            $bad.ErrorStatus | Should -Be 7
            $bad.ErrorIndex | Should -Be 2
            $table.Entries['1.3.2'].Display | Should -Be '1'
            (Test-ServerSet @($first,$first)).ErrorStatus | Should -Be 18
            (Test-ServerSet $first -Version 0).ErrorStatus | Should -Be 0
            $table.V1[0].Display | Should -Be '4'
            $table.Ordered[0].Display | Should -Be '4'
        }
    }

    It 'checks v3 identity, flags, clock, MAC and context before accepting the scoped PDU' {
        InModuleScope Network-Tools {
            $s = New-SnmpSession 127.0.0.1 -NoSocket -V3 -UserName lab -AuthPassword 'fixture-auth' -PrivPassword 'fixture-priv'
            try {
                Set-SnmpV3Engine $s ([byte[]]@(128,0,126,217,5,1)) 1 1
                $s.Reports = [long[]]::new(7)
                $pdu = ConvertTo-SnmpPduBytes -PduType 0xA3 -RequestId 14 -Varbinds @(@{Oid='1.3.2';Type='Integer';Value=3})
                $bytes = ConvertTo-SnmpV3Message $s 41 $pdu
                $message = ConvertFrom-SnmpMessage $bytes -Envelope
                (Read-SnmpServerV3Request $s $message $bytes).RequestId | Should -Be 14
                $bytes[$message.AuthOffset] = $bytes[$message.AuthOffset] -bxor 1
                Read-SnmpServerV3Request $s (ConvertFrom-SnmpMessage $bytes -Envelope) $bytes | Should -BeNullOrEmpty
                $other = $s.Clone()
                $other.Context = 'different'
                $bytes = ConvertTo-SnmpV3Message $other 42 $pdu
                Read-SnmpServerV3Request $s (ConvertFrom-SnmpMessage $bytes -Envelope) $bytes | Should -BeNullOrEmpty
                foreach ($case in @(
                    @{ Options=@{SecurityLevel='NoAuthNoPriv'}; Code=1 }
                    @{ Options=@{UserName='LAB'}; Code=3 }
                    @{ Options=@{}; Code=2 }
                )) {
                    $options = $case.Options
                    $other.EngineTime = 300
                    $bytes = ConvertTo-SnmpV3Message $other 43 $pdu @options
                    $reply = Read-SnmpServerV3Request $s (ConvertFrom-SnmpMessage $bytes -Envelope) $bytes
                    $report = ConvertFrom-SnmpMessage $reply
                    $report.Pdu.PduType | Should -Be 0xA8
                    $report.Pdu.Varbinds[0].Oid | Should -Be "1.3.6.1.6.3.15.1.1.$($case.Code).0"
                    if ($case.Code -eq 2) { Test-SnmpV3Mac $s $reply $report | Should -BeTrue }
                }
            } finally { Close-SnmpSession $s }
        }
    }

    It 'serves <Source> over <Level> and releases its socket on cancellation' -ForEach @(
        @{ Source='Host'; Level='Community'; Security=@{} }
        @{ Source='File'; Level='Community'; Security=@{} }
        @{ Source='Faults'; Level='Community'; Security=@{} }
        @{ Source='Host'; Level='NoAuthNoPriv'; Security=@{UserName='lab'} }
        @{ Source='Host'; Level='AuthNoPriv'; Security=@{UserName='lab'; AuthPassword='fixture-auth'} }
        @{ Source='Host'; Level='AuthPriv'; Security=@{UserName='lab'; AuthPassword='fixture-auth'; PrivPassword='fixture-priv'} }
    ) {
        $settings = @{ Port = 0 } + $Security
        if ($Source -eq 'File') {
            $settings.Path = Join-Path $TestDrive 'oids.json'
            '[{"Oid":"1.3.6.1.2.1.1.5.0","Type":"OctetString","Value":"2026-01-01T00:00:00Z"}]' |
                Set-Content -LiteralPath $settings.Path -Encoding utf8
        } elseif ($Source -eq 'Faults') {
            $settings.AllowFaults = $true
            $settings.Object = @{Oid='1.3.6.1.2.1.1.5.0';Type='Integer';Value='lab-switch'}
        }
        $stop = [Threading.CancellationTokenSource]::new()
        $job = Start-ThreadJob -ArgumentList $modulePath,$settings,$stop.Token -ScriptBlock {
            param($module,$options,$token)
            Import-Module $module -Force
            Invoke-SnmpServer @options -StopToken $token
        }
        try {
            $deadline = [datetime]::UtcNow.AddSeconds(10)
            while (!$job.Output.Count -and $job.State -in 'NotStarted','Running' -and [datetime]::UtcNow -lt $deadline) {
                Start-Sleep -Milliseconds 30
            }
            if (!$job.Output.Count) { Receive-Job $job -ErrorAction Stop; throw 'No Listen event.' }
            $endpoint = [Net.IPEndPoint]::Parse($job.Output[0].Endpoint)
            $endpoint.Address | Should -Be ([ipaddress]::Loopback)
            if ($Source -eq 'Faults') {
                $faultsMessage = 'Faults mode is on. Invalid values are served as entered so you can test how clients handle them.'
                $job.Output[0].Result | Should -BeLike "*$faultsMessage"
                $job.Warning.Message | Should -Contain $faultsMessage
                $job.Warning.Message | Should -Contain '1.3.6.1.2.1.1.5.0. Integer needs a whole number from -2147483648 to 2147483647. Serving this value as entered.'
            }
            InModuleScope Network-Tools -Parameters @{Port=$endpoint.Port; Source=$Source; Security=$Security} {
                param($Port,$Source,$Security)
                if ($Source -eq 'Faults') {
                    $client = [Net.Sockets.UdpClient]::new()
                    try {
                        $client.Connect([ipaddress]::Loopback, $Port)
                        $client.Client.ReceiveTimeout = 2000
                        $pdu = ConvertTo-SnmpPduBytes -PduType 0xA0 -RequestId 123 -Varbinds $script:IfMib.SysName
                        $bytes = ConvertTo-SnmpCommunityMessage 1 'public' $pdu
                        [void]$client.Send($bytes,$bytes.Length)
                        $peer = $null
                        $reply = $client.Receive([ref]$peer)
                        [BitConverter]::ToString($reply) | Should -Match '02-0A-6C-61-62-2D-73-77-69-74-63-68$'
                    } finally { $client.Dispose() }
                    return
                }
                if ($Security.UserName) {
                    $community = New-SnmpSession 127.0.0.1 -Port $Port -Retries 0 -TimeoutMs 150
                    try {
                        { Invoke-SnmpGet $community $script:IfMib.SysName } | Should -Throw -ExceptionType ([TimeoutException])
                    } finally { Close-SnmpSession $community }
                }
                $session = New-SnmpSession 127.0.0.1 -Port $Port -Retries 0 @Security
                try {
                    $values = Invoke-SnmpGet $session @($script:IfMib.SysName,$script:IfMib.SysUpTime)
                    $name = ConvertTo-SnmpDisplayString $values[$script:IfMib.SysName].Value
                    if ($Source -eq 'Host') {
                        $name | Should -Be ([Net.Dns]::GetHostName())
                        $values[$script:IfMib.SysUpTime].Type | Should -Be 'TimeTicks'
                        @(Get-SnmpInterface 127.0.0.1 -Port $Port @Security).Count | Should -BeGreaterThan 0
                    } else {
                        $name | Should -BeExactly '2026-01-01T00:00:00Z'
                        $values[$script:IfMib.SysUpTime].Type | Should -Be 'NoSuchInstance'
                    }
                } finally { Close-SnmpSession $session }
            }
            $stop.Cancel()
            (Wait-Job $job -Timeout 5).State | Should -Be 'Completed'
            $probe = [Net.Sockets.UdpClient]::new($endpoint)
            $probe.Dispose()
        } finally {
            $stop.Cancel()
            Remove-Job $job -Force
            $stop.Dispose()
        }
    }
}

Describe 'Invoke-BandwidthMonitor' {
    It 'is exported with the Invoke-BwMon alias' {
        (Get-Command Invoke-BwMon).ResolvedCommand.Name | Should -Be 'Invoke-BandwidthMonitor'
    }

    It 'exposes v1, v2c and v3 options' {
        $parameters = (Get-Command Invoke-BandwidthMonitor).Parameters.Keys
        foreach ($name in 'V1', 'V2c', 'V3', 'Community', 'UserName', 'AuthProtocol', 'PrivProtocol', 'IntervalSeconds', 'BarStyle') {
            $parameters -contains $name | Should -Be $true
        }
    }

    It 'requires an interactive terminal before creating an SNMP session' {
        Mock Test-BandwidthMonitorTerminal -ModuleName Network-Tools { $false }
        Mock New-SnmpSession -ModuleName Network-Tools { throw 'Monitor reached session creation.' }

        { Invoke-BandwidthMonitor -ComputerName 127.0.0.1 } | Should -Throw -ExpectedMessage '*needs an interactive terminal*'
        Should -Invoke New-SnmpSession -ModuleName Network-Tools -Times 0 -Exactly -Scope It
    }
}

Describe 'SNMP custom record web validation' -Tag SnmpServer {
    It 'validates <Type> values against the server encoder' -ForEach @(
        @{ Type = 'Integer'; Good = @('-2147483648','2147483647'); Bad = @('lab-switch','1.2','-2147483649','2147483648'); Fix = 'a whole number from -2147483648 to 2147483647' }
        @{ Type = 'Counter32'; Good = @('0','4294967295'); Bad = @('-1','4294967296'); Fix = 'a whole number from 0 to 4294967295' }
        @{ Type = 'Gauge32'; Good = @('0','4294967295'); Bad = @('-1','4294967296'); Fix = 'a whole number from 0 to 4294967295' }
        @{ Type = 'TimeTicks'; Good = @('0','4294967295'); Bad = @('-1','4294967296'); Fix = 'a whole number from 0 to 4294967295' }
        @{ Type = 'Counter64'; Good = @('0','18446744073709551615'); Bad = @('-1','18446744073709551616'); Fix = 'a whole number from 0 to 18446744073709551615' }
        @{ Type = 'IpAddress'; Good = @('0.0.0.0','255.255.255.255'); Bad = @('192.0.2.256','127.1','::1','lab-switch'); Fix = 'a dotted IPv4 address' }
        @{ Type = 'ObjectIdentifier'; Good = @('.1.39','2.4294967295'); Bad = @('1.40','2.4294967296','1.3.'); Fix = 'OID' }
        @{ Type = 'OctetString'; Good = @('',' lab-switch ','cafe'); Bad = @(('a' * 7501)); Fix = 'Shorten the value' }
        @{ Type = 'Opaque'; Good = @('',' raw content '); Bad = @(('a' * 7501)); Fix = 'Shorten the value' }
        @{ Type = 'Null'; Good = @(''); Bad = @(' '); Fix = 'an empty value' }
        @{ Type = 'NoSuchInstance'; Good = @(''); Bad = @('1'); Fix = 'an empty value' }
        @{ Type = 'NoSuchObject'; Good = @(''); Bad = @('1'); Fix = 'an empty value' }
        @{ Type = 'EndOfMibView'; Good = @(''); Bad = @('1'); Fix = 'an empty value' }
    ) {
        InModuleScope Network-Tools -Parameters @{ Type = $Type; Good = $Good; Bad = $Bad; Fix = $Fix } {
            param ($Type, $Good, $Bad, $Fix)

            foreach ($value in $Good) {
                $json = @{ Oid = '1.3.6.1.2.1.1.5.0'; Type = $Type; Value = $value } | ConvertTo-Json -Compress
                (Test-NetworkToolsWebInput 'snmp-record' $json).ok | Should -BeTrue -Because "$Type accepts '$value'"
            }
            foreach ($value in $Bad) {
                $json = @{ Oid = '1.3.6.1.2.1.1.5.0'; Type = $Type; Value = $value } | ConvertTo-Json -Compress
                $result = Test-NetworkToolsWebInput 'snmp-record' $json
                $result.ok | Should -BeFalse
                $result.issues.Count | Should -Be 1
                $result.issues[0].field | Should -Be 'Value'
                $result.issues[0].message | Should -BeLike "*$Fix*"
                [bool]$result.issues[0].advisory | Should -Be ($Type -notin 'OctetString','Opaque')
            }
        }
    }

    It 'distinguishes invalid Hex content from invalid Hex syntax' {
        InModuleScope Network-Tools {
            $json = '[{"Oid":"1.3.2","Type":"IpAddress","Hex":"C0 00 02 01"},{"Oid":"1.3.3","Type":"IpAddress","Hex":"C0 00 02"},{"Oid":"1.3.4","Type":"IpAddress","Hex":"C0 0"}]'
            $result = Test-NetworkToolsWebInput 'snmp-records' $json
            $result.issues.record | Should -Be @(2,3)
            $result.issues.field | Should -Be @('Hex','Hex')
            $result.issues[0].advisory | Should -BeTrue
            $result.issues[1].advisory | Should -BeNullOrEmpty
        }
    }

    It 'reports only later occurrences of a normalized duplicate OID' {
        InModuleScope Network-Tools {
            $json = '[{"Oid":".1.03.002","Type":"Integer","Value":1},{"Oid":"1.3.2","Type":"Integer","Value":2},{"Oid":"1.3.3","Type":"Integer","Value":3}]'
            $result = Test-NetworkToolsWebInput 'snmp-records' $json
            $result.ok | Should -BeFalse
            $result.blocking | Should -BeTrue
            $result.total | Should -Be 1
            $result.issues[0].record | Should -Be 2
            $result.issues[0].field | Should -Be 'Oid'
            $result.issues[0].message | Should -Be 'Duplicate OID 1.3.2.'
            { Invoke-SnmpServer -Port 0 -OidJson $json -AllowFaults } | Should -Throw -ExpectedMessage $result.issues[0].message
        }
    }

    It 'caps SNMP record issues and includes blocking issues beyond the display limit' {
        InModuleScope Network-Tools {
            $rows = @(1..51 | ForEach-Object { @{ Oid = "1.3.$_"; Type = 'Integer'; Value = 'text' } })
            $advisories = Test-NetworkToolsWebInput 'snmp-records' (ConvertTo-Json -InputObject $rows -Compress)
            $advisories.issues.Count | Should -Be 50
            $advisories.total | Should -Be 51
            $advisories.blocking | Should -BeFalse

            $rows += @{ Oid = 'invalid'; Type = 'Integer'; Value = '0' }
            $result = Test-NetworkToolsWebInput 'snmp-records' (ConvertTo-Json -InputObject $rows -Compress)
            $result.issues.Count | Should -Be 50
            $result.issues[0..48].record | Should -Be (1..49)
            $result.issues[-1].record | Should -Be 52
            $result.issues[-1].field | Should -Be 'Oid'
            $result.issues[-1].advisory | Should -BeNullOrEmpty
            $result.total | Should -Be 52
            $result.blocking | Should -BeTrue
        }
    }

    It 'reports independent OID and type issues on a row' {
        InModuleScope Network-Tools {
            $result = Test-NetworkToolsWebInput 'snmp-record' '{"Oid":"3.6.1","Type":"Sequence","Value":12}'
            $result.ok | Should -BeFalse
            $result.issues.field | Should -Be @('Oid','Type')
            $result.issues[0].message | Should -BeLike 'Invalid OID*'
            $result.issues[1].message | Should -BeLike 'Choose a supported SNMP type*'
        }
    }

    It 'keeps exact JSON numbers, distinguishes text from raw Hex and identifies every affected record' {
        InModuleScope Network-Tools {
            $json = @'
[
  {"Oid":"2.4294967295","Type":"Counter64","Value":18446744073709551615},
  {"Oid":"1.3.1","Type":"OctetString","Value":"abc"},
  {"Oid":"1.3.2","Type":"OctetString","Hex":"00 aB FF"},
  {"Oid":"1.3.3","Type":"OctetString","Hex":""},
  {"Oid":"1.3.4","Type":"Null"},
  {"Oid":"1.3.5","Type":"OctetString","Hex":"abc"},
  {"Oid":"1.3.6","Type":"OctetString","Hex":"xz"},
  {"Oid":"1.3.7","Type":"OctetString","Hex":"ab","Value":"ab"},
  {"Oid":"1.3.8","Type":"Counter64","Value":18446744073709551616},
  {"Oid":"2.4294967296","Type":"Integer","Value":0},
  {"Oid":"1.3.9","Type":"OctetString"},
  {"Oid":"1.3.10","Type":"OctetString","VALUE":"a","Value":"b"}
]
'@
            $result = Test-NetworkToolsWebInput 'snmp-records' $json
            $result.ok | Should -BeFalse
            $result.issues.record | Should -Be @(6,7,8,9,10,11,12)
            $result.issues.field | Should -Be @('Hex','Hex','Hex','Value','Oid','Value','Record')
            @($result.issues.Where({ $_.advisory }).record) | Should -Be @(9)
            $result.issues[0].message | Should -BeLike '*pairs of hex digits*'
            $result.issues[3].message | Should -BeLike '*18446744073709551615*'
            (Test-NetworkToolsWebInput 'snmp-records' '[{"Oid":"1.3.1"').message | Should -BeLike '*valid JSON*'
            (Test-NetworkToolsWebInput 'snmp-records' '{}').message | Should -BeLike '*JSON array*'
        }
    }
}

Describe 'SNMP security diagnostic reports' {
    It 'reads discovery and unknown-user reports without decoding their varbind values' {
        $user = @{ UserName = 'monitor'; AuthPassword = 'authpass123' }
        $agent = Start-SnmpTestAgent -ModulePath $modulePath -Mib (New-SnmpTestMib -InterfaceCount 1) -V3User $user
        $module = Get-Module Network-Tools
        $session = $null
        try {
            $session = & $module {
                param ($Port)
                New-SnmpSession -ComputerName 127.0.0.1 -Port $Port -UserName nobody -AuthPassword 'authpass123' -TimeoutMs 1000 -Retries 0
            } $agent.Port
            Mock ConvertFrom-SnmpVarbindList -ModuleName Network-Tools { throw 'Diagnostic values were decoded.' }
            & $module { param ($Session) Initialize-SnmpV3Engine $Session } $session
            { & $module { param ($Session) Invoke-SnmpGet -Session $Session -Oid $script:IfMib.SysName } $session } |
                Should -Throw -ExpectedMessage "*user 'nobody' is not known*"
            Should -Invoke ConvertFrom-SnmpVarbindList -ModuleName Network-Tools -Times 0 -Exactly -Scope It
        }
        finally {
            & $module { param ($Session) Close-SnmpSession $Session } $session
            Stop-SnmpTestAgent $agent
        }
    }
}

Describe 'SNMP security delayed Reports' {
    BeforeAll {
        $credentials = @{ UserName = 'monitor'; AuthPassword = 'authpass123'; PrivPassword = 'privpass123' }
        $agent = Start-SnmpTestAgent -ModulePath $modulePath -Mib (New-SnmpTestMib) -V3User $credentials -HideEngineTime -ReportDelayMs 450
    }

    AfterAll {
        Stop-SnmpTestAgent $agent
    }

    It 'accepts a discovery reply after a later attempt has been sent' {
        & (Get-Module Network-Tools) {
            param ($Port, $Credentials, $ExpectedEngine)
            $session = New-SnmpSession 127.0.0.1 -Port $Port @Credentials -TimeoutMs 300 -Retries 4
            try {
                $nextId = $session.NextId
                Initialize-SnmpV3Engine -Session $session
                (Test-SnmpBytesEqual $session.EngineId $ExpectedEngine) | Should -Be $true
                ($session.NextId - $nextId) | Should -BeGreaterThan 1
            }
            finally {
                Close-SnmpSession $session
            }
        } $agent.Port $credentials $agent.Engine.Id
    }

    It 'resynchronizes from an authenticated time Report for an earlier attempt' {
        & (Get-Module Network-Tools) {
            param ($Port, $Credentials)
            $session = New-SnmpSession 127.0.0.1 -Port $Port @Credentials -TimeoutMs 2000 -Retries 6
            try {
                Initialize-SnmpV3Engine -Session $session
                $session.TimeoutMs = 300
                $oid = $script:IfMib.SysName
                $values = Invoke-SnmpGet -Session $session -Oid $oid
                (ConvertTo-SnmpDisplayString $values[$oid].Value) | Should -Be 'test-agent'
                $session.TimeTrusted | Should -Be $true
            }
            finally {
                Close-SnmpSession $session
            }
        } $agent.Port $credentials
    }

    It 'reports a stale authenticated clock without retrying' {
        $agent = Start-SnmpTestAgent -ModulePath $modulePath -Mib (New-SnmpTestMib) -V3User $credentials
        try {
            & (Get-Module Network-Tools) {
                param ($Port, $Credentials)
                $session = New-SnmpSession 127.0.0.1 -Port $Port @Credentials -TimeoutMs 700 -Retries 3
                try {
                    $oid = $script:IfMib.SysName
                    $null = Invoke-SnmpGet -Session $session -Oid $oid
                    $session.EngineTime += 220
                    $session.LatestReceivedEngineTime += 220
                    $nextId = $session.NextId
                    $watch = [System.Diagnostics.Stopwatch]::StartNew()
                    { Invoke-SnmpGet -Session $session -Oid $oid } | Should -Throw -ExpectedMessage '*Check the agent clock and engineBoots*'
                    ($session.NextId - $nextId) | Should -Be 2
                    $watch.ElapsedMilliseconds | Should -BeLessThan 1400
                }
                finally {
                    Close-SnmpSession $session
                }
            } $agent.Port $credentials
        }
        finally {
            Stop-SnmpTestAgent $agent
        }
    }
}

Describe 'SNMP security engine transitions' {
    It 'handles a genuine engine change while the client is <State>' -TestCases @(
        @{ State = 'unconfirmed'; Confirmed = $false }
        @{ State = 'confirmed'; Confirmed = $true }
    ) {
        param ($Confirmed)
        $credentials = @{ UserName = 'monitor'; AuthPassword = 'authpass123'; PrivPassword = 'privpass123' }
        $agent = Start-SnmpTestAgent -ModulePath $modulePath -Mib (New-SnmpTestMib) -V3User $credentials
        try {
            & (Get-Module Network-Tools) {
                param ($Agent, $Credentials, $Confirmed)
                $session = New-SnmpSession 127.0.0.1 -Port $Agent.Port @Credentials -TimeoutMs 500 -Retries 0
                try {
                    $oid = $script:IfMib.SysName
                    Initialize-SnmpV3Engine -Session $session
                    if ($Confirmed) {
                        $null = Invoke-SnmpGet -Session $session -Oid $oid
                    }
                    $session.TimeTrusted | Should -Be $Confirmed
                    $initialEngine = $session.EngineId
                    $initialAuth = $session.AuthKey
                    $initialPriv = $session.PrivKey
                    $lastSync = $session.EngineTimeSyncedAt
                    $Agent.Engine.Id = [byte[]](128, 0, 31, 136, 4, 12, 3)

                    if ($Confirmed) {
                        { Invoke-SnmpGet -Session $session -Oid $oid } | Should -Throw -ExpectedMessage '*Start a new session*'
                        $Agent.Engine.Discoveries | Should -Be 1
                        (Test-SnmpBytesEqual $session.EngineId $initialEngine) | Should -Be $true
                        [object]::ReferenceEquals($initialAuth, $session.AuthKey) | Should -Be $true
                        [object]::ReferenceEquals($initialPriv, $session.PrivKey) | Should -Be $true
                        $session.EngineTimeSyncedAt | Should -Be $lastSync
                    } else {
                        $values = Invoke-SnmpGet -Session $session -Oid $oid
                        (ConvertTo-SnmpDisplayString $values[$oid].Value) | Should -Be 'test-agent'
                        $session.TimeTrusted | Should -Be $true
                        (Test-SnmpBytesEqual $session.EngineId $Agent.Engine.Id) | Should -Be $true
                        $Agent.Engine.Discoveries | Should -Be 2
                        @($initialAuth | Where-Object { $_ -ne 0 }).Count | Should -Be 0
                        @($initialPriv | Where-Object { $_ -ne 0 }).Count | Should -Be 0
                    }
                }
                finally {
                    Close-SnmpSession $session
                }
            } $agent $credentials $Confirmed
        }
        finally {
            Stop-SnmpTestAgent $agent
        }
    }

    It 'advises opening a new session when authentication never confirms discovery' {
        $credentials = @{ UserName = 'monitor'; AuthPassword = 'authpass123' }
        $agent = Start-SnmpTestAgent -ModulePath $modulePath -Mib (New-SnmpTestMib) -V3User $credentials
        try {
            { Get-SnmpInterface 127.0.0.1 -Port $agent.Port -UserName unknown -AuthPassword 'authpass123' -TimeoutMs 500 -Retries 0 } |
                Should -Throw -ExpectedMessage '*Start a new session*'
        }
        finally {
            Stop-SnmpTestAgent $agent
        }
    }

    It 'preserves provisional state and clears candidate keys when rediscovery cannot authenticate' {
        $credentials = @{ UserName = 'monitor'; AuthPassword = 'authpass123'; PrivPassword = 'privpass123' }
        $agent = Start-SnmpTestAgent -ModulePath $modulePath -Mib (New-SnmpTestMib) -V3User $credentials
        Mock Test-SnmpV3Mac -ModuleName Network-Tools -ParameterFilter { $null -ne $Session.TestCandidateKeys } {
            param ($Session)
            $Session.TestCandidateKeys.Auth = $Session.AuthKey
            $Session.TestCandidateKeys.Priv = $Session.PrivKey
            return $false
        }
        try {
            & (Get-Module Network-Tools) {
                param ($Agent, $Credentials)
                $session = New-SnmpSession 127.0.0.1 -Port $Agent.Port @Credentials -TimeoutMs 500 -Retries 0
                try {
                    Initialize-SnmpV3Engine -Session $session
                    $initialEngine = $session.EngineId
                    $initialAuth = $session.AuthKey
                    $initialPriv = $session.PrivKey
                    $lastSync = $session.EngineTimeSyncedAt
                    $session.TestCandidateKeys = @{}
                    $Agent.Engine.Id = [byte[]](128, 0, 31, 136, 4, 12, 4)
                    { Invoke-SnmpGet -Session $session -Oid $script:IfMib.SysName } | Should -Throw -ExpectedMessage '*Start a new session*'

                    $Agent.Engine.Discoveries | Should -Be 2
                    $session.TimeTrusted | Should -Be $false
                    (Test-SnmpBytesEqual $session.EngineId $initialEngine) | Should -Be $true
                    [object]::ReferenceEquals($initialAuth, $session.AuthKey) | Should -Be $true
                    [object]::ReferenceEquals($initialPriv, $session.PrivKey) | Should -Be $true
                    $session.EngineTimeSyncedAt | Should -Be $lastSync
                    foreach ($buffer in $session.TestCandidateKeys.Auth, $session.TestCandidateKeys.Priv) {
                        $buffer.Length | Should -BeGreaterThan 0
                        @($buffer | Where-Object { $_ -ne 0 }).Count | Should -Be 0
                    }
                    { Invoke-SnmpGet -Session $session -Oid $script:IfMib.SysName } | Should -Throw -ExpectedMessage '*Start a new session*'
                    $Agent.Engine.Discoveries | Should -Be 2
                }
                finally {
                    Close-SnmpSession $session
                }
            } $agent $credentials
        }
        finally {
            Stop-SnmpTestAgent $agent
        }
    }

    It 'includes restart advice when rediscovery authenticates but the request times out' {
        $credentials = @{ UserName = 'monitor'; AuthPassword = 'authpass123'; PrivPassword = 'privpass123' }
        $agent = Start-SnmpTestAgent -ModulePath $modulePath -Mib (New-SnmpTestMib) -V3User $credentials -HideEngineTime -ResponseDelayMs 1100
        try {
            & (Get-Module Network-Tools) {
                param ($Agent, $Credentials)
                $session = New-SnmpSession 127.0.0.1 -Port $Agent.Port @Credentials -TimeoutMs 500 -Retries 0
                try {
                    Initialize-SnmpV3Engine -Session $session
                    $initialEngine = $session.EngineId
                    $nextId = $session.NextId
                    $Agent.Engine.Id = [byte[]](128, 0, 31, 136, 4, 12, 5)
                    { Invoke-SnmpGet -Session $session -Oid $script:IfMib.SysName } | Should -Throw -ExpectedMessage '*Start a new session*'
                    ($session.NextId - $nextId) | Should -Be 6
                    $session.TimeTrusted | Should -Be $false
                    (Test-SnmpBytesEqual $session.EngineId $initialEngine) | Should -Be $true
                }
                finally {
                    Close-SnmpSession $session
                }
            } $agent $credentials
        }
        finally {
            Stop-SnmpTestAgent $agent
        }
    }
}

Describe 'SNMP security credential validation' {
    BeforeDiscovery {
        $invalidOptions = @(
            @{ Scenario = 'an authentication protocol without a user'; Options = @{ AuthProtocol = 'SHA256' }; Parameter = 'UserName' }
            @{ Scenario = 'a privacy protocol without a user'; Options = @{ PrivProtocol = 'AES' }; Parameter = 'UserName' }
            @{ Scenario = 'an authentication password without a user'; Options = @{ AuthPassword = 'authpass123' }; Parameter = 'UserName' }
            @{ Scenario = 'a context without a user'; Options = @{ Context = 'test-context' }; Parameter = 'UserName' }
            @{ Scenario = 'USM options on v1'; Options = @{ V1 = $true; UserName = 'monitor'; AuthPassword = 'authpass123' }; Parameter = 'v1|v3|community' }
            @{ Scenario = 'USM options on v2c'; Options = @{ V2c = $true; UserName = 'monitor'; AuthPassword = 'authpass123' }; Parameter = 'v2c|v3|community' }
            @{ Scenario = 'a bound null authentication password'; Options = @{ UserName = 'monitor'; AuthPassword = $null }; Parameter = 'AuthPassword' }
            @{ Scenario = 'an empty privacy password'; Options = @{ UserName = 'monitor'; AuthPassword = 'authpass123'; PrivPassword = '' }; Parameter = 'PrivPassword' }
            @{ Scenario = 'an empty SecureString'; Options = @{ UserName = 'monitor'; AuthPassword = [System.Security.SecureString]::new() }; Parameter = 'AuthPassword' }
            @{ Scenario = 'a short authentication password'; Options = @{ UserName = 'monitor'; AuthPassword = 'seven77' }; Parameter = 'AuthPassword' }
            @{
                Scenario  = 'a short multibyte SecureString'
                Options   = @{
                    UserName     = 'monitor'
                    AuthPassword = 'authpass123'
                    PrivPassword = ConvertTo-SecureString (([string][char]0x00E9) * 4) -AsPlainText -Force
                }
                Parameter = 'PrivPassword'
            }
        )
    }

    It 'rejects <Scenario> before sending a request' -TestCases $invalidOptions {
        InModuleScope Network-Tools -Parameters $_ {
            param ($Options, $Parameter)

            Mock Send-SnmpDatagram { throw 'Credential validation reached the SNMP transport.' }
            $message = $null
            try {
                Get-SnmpInterface -ComputerName 127.0.0.1 @Options -ErrorAction Stop | Out-Null
            }
            catch {
                $message = $_.Exception.Message
            }

            Should -Invoke Send-SnmpDatagram -Times 0 -Exactly -Scope It
            $message | Should -Match $Parameter
        }
    }

    It 'preserves <VersionLabel> when deliberately selected' -TestCases @(
        @{ Options = @{}; VersionLabel = 'v2c' }
        @{ Options = @{ UserName = 'monitor' }; VersionLabel = 'v3 NoAuthNoPriv' }
        @{ Options = @{ UserName = 'monitor'; AuthPassword = 'authpass' }; VersionLabel = 'v3 AuthNoPriv' }
        @{ Options = @{ UserName = 'monitor'; AuthPassword = 'authpass'; PrivPassword = 'privpass' }; VersionLabel = 'v3 AuthPriv' }
    ) {
        InModuleScope Network-Tools -Parameters $_ {
            param ($Options, $VersionLabel)

            $session = New-SnmpSession -ComputerName 127.0.0.1 @Options
            try {
                $session.VersionLabel | Should -Be $VersionLabel
            }
            finally {
                Close-SnmpSession $session
            }
        }
    }

    It 'rejects a missing authentication password before the monitor sends a request' {
        InModuleScope Network-Tools {
            Mock Test-BandwidthMonitorTerminal { $true }
            Mock Send-SnmpDatagram { throw 'Credential validation reached the SNMP transport.' }

            { Invoke-BandwidthMonitor -ComputerName 127.0.0.1 -UserName monitor -AuthPassword $null } |
                Should -Throw -ExpectedMessage '*AuthPassword*'
            Should -Invoke Send-SnmpDatagram -Times 0 -Exactly -Scope It
        }
    }
}

Describe 'SNMP security outgoing v3 requests' {
    BeforeAll {
        $fixture = (Get-Module Network-Tools).NewBoundScriptBlock({
            $readPlainScopedPdu = {
                param ([byte[]]$Bytes)

                $message = Read-SnmpBerHeader -Data $Bytes -Offset 0 -Limit $Bytes.Length
                $offset = $message[1]
                $end = $offset + $message[2]
                # Skip the version, header data, and security parameters in the locally encoded request.
                for ($field = 0; $field -lt 3; $field++) {
                    $header = Read-SnmpBerHeader -Data $Bytes -Offset $offset -Limit $end
                    $offset = $header[1] + $header[2]
                }
                ConvertFrom-SnmpScopedPdu -Data $Bytes -Offset $offset -Limit $end
            }
        })
    }

    It 'omits the configured context from discovery and keeps it in the protected request' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            $context = 'inventory-test-context'
            $session = New-SnmpSession -ComputerName 127.0.0.1 -UserName monitor -AuthPassword 'authpass' -PrivPassword 'privpass' -Context $context
            try {
                $discoveryPdu = ConvertTo-SnmpPduBytes -PduType 0xA0 -RequestId 100 -Varbinds @()
                $discovery = ConvertTo-SnmpV3Message -Session $session -MsgId 100 -Pdu $discoveryPdu -Discovery
                $requestPdu = ConvertTo-SnmpPduBytes -PduType 0xA0 -RequestId 101 -Varbinds @('1.3.6.1.2.1.1.1.0')
                Set-SnmpV3Engine -Session $session -EngineId ([byte[]]@(128, 0, 0, 1, 2)) -Boots 1 -Time 10
                $request = ConvertTo-SnmpV3Message -Session $session -MsgId 101 -Pdu $requestPdu
                $encoded = ConvertFrom-SnmpMessage -Data $request
                $plain = Unprotect-SnmpScopedPdu -Session $session -Cipher $encoded.EncryptedPdu -Salt $encoded.PrivParams -Boots $encoded.EngineBoots -Time $encoded.EngineTime

                (ConvertFrom-SnmpScopedPdu -Data $plain -Offset 0 -Limit $plain.Length).ContextName | Should -Be $context
                ((& $readPlainScopedPdu $discovery).ContextName -ceq '') | Should -Be $true
            }
            finally {
                Close-SnmpSession $session
            }
        }
    }

    It 'assigns a fresh message ID to a timed-out attempt and keeps the logical request ID' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            Mock Send-SnmpDatagram -ParameterFilter { $null -ne $Session.TestSentMessages } {
                param ($Session, $Bytes)
                $Session.TestSentMessages.Add($Bytes)
            }
            Mock Receive-SnmpDatagram -ParameterFilter { $null -ne $Session.TestSentMessages } {
                param ($Session, $TimeoutMs)
                Start-Sleep -Milliseconds ([Math]::Max(0, $TimeoutMs))
                return $null
            }

            $session = New-SnmpSession -ComputerName 127.0.0.1 -UserName monitor -TimeoutMs 10 -Retries 1
            $session.TestSentMessages = [System.Collections.Generic.List[byte[]]]::new()
            try {
                Set-SnmpV3Engine -Session $session -EngineId ([byte[]]@(128, 0, 0, 1, 2)) -Boots 1 -Time 10
                $request = @{ PduType = 0xA0; Oids = @('1.3.6.1.2.1.1.1.0') }
                { Invoke-SnmpExchange -Session $session -Requests @($request) } | Should -Throw -ExpectedMessage '*after 2 attempts*'

                $session.TestSentMessages.Count | Should -Be 2
                $first = ConvertFrom-SnmpMessage -Data $session.TestSentMessages[0]
                $second = ConvertFrom-SnmpMessage -Data $session.TestSentMessages[1]
                ($first.MsgId -eq $second.MsgId) | Should -Be $false
                $firstScoped = & $readPlainScopedPdu $session.TestSentMessages[0]
                $secondScoped = & $readPlainScopedPdu $session.TestSentMessages[1]
                $secondScoped.Pdu.RequestId | Should -Be $firstScoped.Pdu.RequestId
            }
            finally {
                Close-SnmpSession $session
            }
        }
    }

    It 'accepts the first authenticated reply after sending a timeout retry' {
        $user = @{ UserName = 'monitor'; AuthPassword = 'authpass123'; PrivPassword = 'privpass123' }
        $agent = Start-SnmpTestAgent -ModulePath $modulePath -Mib (New-SnmpTestMib -InterfaceCount 1) -V3User $user -ResponseDelayMs 500
        try {
            & (Get-Module Network-Tools) {
                param ($Port, $Credentials)
                $session = New-SnmpSession -ComputerName 127.0.0.1 -Port $Port @Credentials -TimeoutMs 300 -Retries 3
                try {
                    Initialize-SnmpV3Engine -Session $session
                    $firstId = $session.NextId
                    $oid = $script:IfMib.SysName
                    $values = Invoke-SnmpGet -Session $session -Oid $oid
                    (ConvertTo-SnmpDisplayString $values[$oid].Value) | Should -Be 'test-agent'
                    ($session.NextId - $firstId) | Should -BeGreaterThan 2
                }
                finally {
                    Close-SnmpSession $session
                }
            } $agent.Port $user
        }
        finally {
            Stop-SnmpTestAgent $agent
        }
    }
}

Describe 'SNMP security table walks' {
    It 'finishes a paged table in numeric order across an OID arc boundary' {
        $agent = Start-SnmpTestAgent -ModulePath $modulePath -Mib (New-SnmpTestMib -InterfaceCount 10)
        try {
            $bindings = & (Get-Module Network-Tools) {
                param ($Port)

                $session = New-SnmpSession -ComputerName 127.0.0.1 -Port $Port -Retries 0
                $session.MaxRepetitions = 2
                try {
                    Invoke-SnmpWalk -Session $session -RootOid $script:IfMib.IfDescr
                }
                finally {
                    Close-SnmpSession $session
                }
            } $agent.Port
            (($bindings.Oid | ForEach-Object { ($_ -split '\.')[-1] }) -join ',') | Should -Be '1,2,3,4,5,6,7,8,9,10,100'
        }
        finally {
            Stop-SnmpTestAgent $agent
        }
    }
}

Describe 'SNMP security telemetry and display text' {
    It 'ignores an uptime varbind with the wrong MIB type' {
        InModuleScope Network-Tools {
            Mock Invoke-SnmpGet {
                @{ $script:IfMib.SysUpTime = [PSCustomObject]@{ Type = 'Counter32'; Value = 100 } }
            }
            $session = @{ Clock = [System.Diagnostics.Stopwatch]::StartNew() }
            $sample = Get-SnmpInterfaceSample -Session $session -Interfaces @()
            ($null -eq $sample.UpTime) | Should -Be $true
        }
    }

    It 'keeps valid CPU load and ignores an out-of-range reading' {
        InModuleScope Network-Tools {
            Mock Invoke-SnmpGet {
                @{
                    "$($script:IfMib.HrProcessorLoad).1" = [PSCustomObject]@{ Type = 'Integer'; Value = 101 }
                    "$($script:IfMib.HrProcessorLoad).2" = [PSCustomObject]@{ Type = 'Integer'; Value = 100 }
                }
            }
            $session = @{ Clock = [System.Diagnostics.Stopwatch]::StartNew() }
            $sample = Get-SnmpInterfaceSample -Session $session -Interfaces @() -HostResources @{ CpuIndexes = @(1, 2) }
            ($sample.CpuLoads -join ',') | Should -Be '100'
        }
    }

    It 'preserves the last good sample when a later row fails validation' {
        InModuleScope Network-Tools {
            $rows = @(1, 2 | ForEach-Object { New-BandwidthMonitorRow @{ Index = $_; Name = "port$_"; OperStatus = 1; HighCapacity = $true } })
            $state = @{ Rows = $rows; PollCount = 0 }
            $readings = {
                param ($Status, [uint64]$Octets)

                [PSCustomObject]@{
                    OperStatus = $Status
                    InOctets = $Octets; OutOctets = $Octets
                    InErrors = [uint64]0; OutErrors = [uint64]0
                    InDiscards = [uint64]0; OutDiscards = [uint64]0
                }
            }
            $good = [PSCustomObject]@{
                Time = 1.0; UpTime = 100
                Counters = @{ 1 = & $readings 1 1000; 2 = & $readings 1 1000 }
            }
            Update-BandwidthMonitorState -State $state -Sample $good

            $incomplete = [PSCustomObject]@{
                Time = 2.0; UpTime = 200
                Counters = @{ 1 = & $readings 2 2000; 2 = & $readings 'unknown' 2000 }
            }
            & {
                $ErrorActionPreference = 'Stop'
                try {
                    Update-BandwidthMonitorState -State $state -Sample $incomplete
                }
                catch {
                    # The test checks committed state whether rejection throws or returns.
                }
            }

            $state.LastSuccess | Should -Be 1
            $state.LastSample.Time | Should -Be 1
            $state.UpTime | Should -Be 100
            $state.PollCount | Should -Be 1
            ($state.Rows.OperStatus -join ',') | Should -Be '1,1'
            $state.Events.Count | Should -Be 0

            $recovered = [PSCustomObject]@{ Time = 3.0; UpTime = 300; Counters = $good.Counters }
            Update-BandwidthMonitorState -State $state -Sample $recovered
            $state.LastSuccess | Should -Be 3
            $state.PollCount | Should -Be 2
        }
    }

    It 'normalizes label separators and keeps international characters' {
        InModuleScope Network-Tools {
            $name = "r$([char]0x00E9)seau"
            $raw = [System.Text.Encoding]::UTF8.GetBytes("$name$([char]0x2028)port$([char]0x2029)1")
            $label = ConvertTo-SnmpDisplayString $raw
            $label.StartsWith($name, [StringComparison]::Ordinal) | Should -Be $true
            $label.Contains('port') | Should -Be $true
            ($label -match '[\p{Zl}\p{Zp}]') | Should -Be $false
        }
    }
}

Describe 'SNMP security key lifecycle' {
    It 'wipes the community buffer and releases the string reference on close' {
        InModuleScope Network-Tools {
            $session = New-SnmpSession -ComputerName 127.0.0.1 -Community 'test-community'
            $bytes = $session.CommunityBytes
            Close-SnmpSession $session
            ($null -eq $session.Community) | Should -Be $true
            @($bytes | Where-Object { $_ -ne 0 }).Count | Should -Be 0
        }
    }

    It 'wipes the DES IV if the cipher fails while encrypting or decrypting' -TestCases @(
        @{ Decrypt = $false }
        @{ Decrypt = $true }
    ) {
        InModuleScope Network-Tools -Parameters $_ {
            param ($Decrypt)

            Mock Invoke-SnmpDesCbc {
                param ($Iv)
                $script:observedTestIv = $Iv
                throw 'Synthetic DES failure'
            }
            $script:observedTestIv = $null
            $session = @{ PrivProtocol = 'DES'; PrivKey = [byte[]](1..16) }
            $block = [byte[]]::new(8)
            try {
                if ($Decrypt) {
                    { Unprotect-SnmpScopedPdu -Session $session -Cipher $block -Salt $block -Boots 1 -Time 1 } |
                        Should -Throw -ExpectedMessage '*Synthetic DES failure*'
                } else {
                    { Protect-SnmpScopedPdu -Session $session -Plain $block -Boots 1 -Time 1 -Allocator ([uint64[]]@(0)) } |
                        Should -Throw -ExpectedMessage '*Synthetic DES failure*'
                }
                $script:observedTestIv.Length | Should -Be 8
                @($script:observedTestIv | Where-Object { $_ -ne 0 }).Count | Should -Be 0
            }
            finally {
                $script:observedTestIv = $null
                Clear-SnmpBytes $session.PrivKey
            }
        }
    }
    It 'wipes the owned master and localized key arrays when the session closes' {
        InModuleScope Network-Tools {
            $session = New-SnmpSession -ComputerName 127.0.0.1 -UserName monitor -AuthPassword 'authpass' -PrivPassword 'privpass'
            try {
                Set-SnmpV3Engine -Session $session -EngineId ([byte[]]@(128, 0, 0, 1, 2)) -Boots 1 -Time 10
                $buffers = @($session.AuthMasterKey, $session.PrivMasterKey, $session.AuthKey, $session.PrivKey)
                foreach ($buffer in $buffers) {
                    @($buffer | Where-Object { $_ -ne 0 }).Count | Should -BeGreaterThan 0
                }
            }
            finally {
                Close-SnmpSession $session
            }
            foreach ($buffer in $buffers) {
                @($buffer | Where-Object { $_ -ne 0 }).Count | Should -Be 0
            }
        }
    }

    It 'wipes replaced localized keys and retains the new keys' {
        InModuleScope Network-Tools {
            $session = New-SnmpSession -ComputerName 127.0.0.1 -UserName monitor -AuthPassword 'authpass' -PrivPassword 'privpass'
            try {
                Set-SnmpV3Engine -Session $session -EngineId ([byte[]]@(128, 0, 0, 1, 2)) -Boots 1 -Time 10
                $oldAuth = $session.AuthKey
                $oldPriv = $session.PrivKey
                Set-SnmpV3Engine -Session $session -EngineId ([byte[]]@(128, 0, 0, 1, 3)) -Boots 1 -Time 10

                @($oldAuth | Where-Object { $_ -ne 0 }).Count | Should -Be 0
                @($oldPriv | Where-Object { $_ -ne 0 }).Count | Should -Be 0
                @($session.AuthKey | Where-Object { $_ -ne 0 }).Count | Should -BeGreaterThan 0
                @($session.PrivKey | Where-Object { $_ -ne 0 }).Count | Should -BeGreaterThan 0
            }
            finally {
                Close-SnmpSession $session
            }
        }
    }
}

Describe 'SNMP security AES-CFB allocation and correctness' {
    It 'matches the NIST CFB128 vector through a partial second block' {
        InModuleScope Network-Tools {
            # NIST SP 800-38A F.3.13/F.3.14, truncated to 21 bytes.
            $key = [byte[]]@(0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6, 0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C)
            $iv = [byte[]](0..15)
            $plaintext = [byte[]]@(0x6B, 0xC1, 0xBE, 0xE2, 0x2E, 0x40, 0x9F, 0x96, 0xE9, 0x3D, 0x7E, 0x11, 0x73, 0x93, 0x17, 0x2A, 0xAE, 0x2D, 0x8A, 0x57, 0x1E)
            $ciphertext = [byte[]]@(0x3B, 0x3F, 0xD9, 0x2E, 0xB7, 0x2D, 0xAD, 0x20, 0x33, 0x34, 0x49, 0xF8, 0xE8, 0x3C, 0xFB, 0x4A, 0xC8, 0xA6, 0x45, 0x37, 0xA0)
            $encrypted = Invoke-SnmpAesCfb -Key $key -Iv $iv -Data $plaintext
            $decrypted = Invoke-SnmpAesCfb -Key $key -Iv $iv -Data $ciphertext -Decrypt
            $usmDecrypted = Unprotect-SnmpScopedPdu -Session @{ PrivProtocol = 'AES'; PrivKey = $key } -Cipher $ciphertext -Salt ([byte[]](8..15)) -Boots 0x00010203 -Time 0x04050607

            [BitConverter]::ToString($encrypted) | Should -Be ([BitConverter]::ToString($ciphertext))
            [BitConverter]::ToString($decrypted) | Should -Be ([BitConverter]::ToString($plaintext))
            [BitConverter]::ToString($usmDecrypted) | Should -Be ([BitConverter]::ToString($plaintext))
        }
    }

    It 'allocates less than three times as much when doubling the buffer (<Direction>)' -TestCases @(
        @{ Direction = 'encrypt'; Decrypt = $false }
        @{ Direction = 'decrypt'; Decrypt = $true }
    ) {
        InModuleScope Network-Tools -Parameters $_ {
            param ($Decrypt)

            $key = [byte[]](1..16)
            $iv = [byte[]](17..32)
            $small = [byte[]]::new(2048)
            $large = [byte[]]::new(4096)
            $measure = {
                param ([byte[]]$Buffer)
                $start = [GC]::GetAllocatedBytesForCurrentThread()
                $null = Invoke-SnmpAesCfb -Key $key -Iv $iv -Data $Buffer -Decrypt:$Decrypt
                [GC]::GetAllocatedBytesForCurrentThread() - $start
            }

            $null = & $measure $small
            $null = & $measure $large
            $smallBytes = & $measure $small
            $largeBytes = & $measure $large
            ($largeBytes / $smallBytes) | Should -BeLessThan 3.0
        }
    }
}

Describe 'SNMP security v3 response policy' {
    BeforeAll {
        $fixture = (Get-Module Network-Tools).NewBoundScriptBlock({
            $engine = [byte[]](0x80, 0x00, 0x1F, 0x88, 0x04, 1, 2, 3)
            $credentials = @{ UserName = 'monitor'; AuthProtocol = 'SHA256'; AuthPassword = 'authpass123'; PrivProtocol = 'AES'; PrivPassword = 'privpass123' }
            $request = @{ PduType = 0xA0; Oids = @('1.3.6.1.2.1.1.5.0') }

            function New-PolicySession {
                param ([byte[]]$EngineId = $engine)
                $session = New-SnmpSession -ComputerName 127.0.0.1 @credentials
                Set-SnmpV3Engine -Session $session -EngineId $EngineId -Boots 7 -Time 1000
                $session
            }
            function New-PolicyReply {
                # A message from $Session (acting as the agent) answering msgID 900 / request-id 500.
                param ($Session, [int]$RequestId = 500, [string]$Level, [int]$PduType = 0xA2, [string]$Oid = '1.3.6.1.2.1.1.5.0', [string]$User, [int]$MsgId = 900)
                $type = if ($PduType -eq 0xA8) { 'Counter32' } else { 'OctetString' }
                $value = if ($PduType -eq 0xA8) { 1 } else { 'sw1' }
                $pdu = ConvertTo-SnmpPduBytes -PduType $PduType -RequestId $RequestId -Varbinds @([PSCustomObject]@{ Oid = $Oid; Type = $type; Value = $value })
                $parameters = @{ Session = $Session; MsgId = $MsgId; Pdu = $pdu; Reportable = $false }
                if ($Level) { $parameters.SecurityLevel = $Level }
                if ($PSBoundParameters.ContainsKey('User')) { $parameters.UserName = $User }
                ConvertTo-SnmpV3Message @parameters
            }
            function Read-PolicyReply {
                param ($Client, [byte[]]$Data)
                Read-SnmpExchangeReply -Session $Client -Data $Data -Pending @{ 900 = @{ Index = 0; Request = $request; RequestId = 500; Key = 900 } }
            }
        })
    }

    It 'completes a genuine AuthPriv response' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            $client = New-PolicySession
            $agent = New-PolicySession
            try {
                $reply = Read-PolicyReply $client (New-PolicyReply $agent)
                $reply.Action | Should -Be 'Complete'
                $reply.Pdu.Varbinds[0].Oid | Should -Be '1.3.6.1.2.1.1.5.0'
                $client.TimeTrusted | Should -Be $true
            }
            finally {
                Close-SnmpSession $client
                Close-SnmpSession $agent
            }
        }
    }

    It 'ignores a reply with <Scenario>' -TestCases @(
        @{ Scenario = 'no protection'; Reply = @{ Level = 'NoAuthNoPriv' } }
        @{ Scenario = 'authentication but no privacy'; Reply = @{ Level = 'AuthNoPriv' } }
        @{ Scenario = 'another user'; Reply = @{ User = 'other' } }
        @{ Scenario = 'a different request-id'; Reply = @{ RequestId = 501 } }
        @{ Scenario = 'a non-Response PDU'; Reply = @{ PduType = 0xA0 } }
        @{ Scenario = 'a substituted binding'; Reply = @{ Oid = '1.3.6.1.2.1.1.6.0' } }
    ) {
        InModuleScope Network-Tools -Parameters ($_ + @{ fixture = $fixture }) {
            param ($Reply)
            . $fixture

            $client = New-PolicySession
            $agent = New-PolicySession
            try {
                $bytes = New-PolicyReply $agent @Reply
                Read-PolicyReply $client $bytes | Should -BeNullOrEmpty
                $client.TimeTrusted | Should -Be $false
            }
            finally {
                Close-SnmpSession $client
                Close-SnmpSession $agent
            }
        }
    }

    It 'ignores replies from another engine, with another context, or with a bad MAC' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            $client = New-PolicySession
            $agent = New-PolicySession
            $other = New-PolicySession -EngineId ([byte[]](0x80, 0, 0, 9, 9, 9))
            try {
                Read-PolicyReply $client (New-PolicyReply $other) | Should -BeNullOrEmpty

                $agent.Context = 'other-context'
                $agent.ContextBytes = [System.Text.Encoding]::UTF8.GetBytes('other-context')
                Read-PolicyReply $client (New-PolicyReply $agent) | Should -BeNullOrEmpty
                $agent.Context = ''
                $agent.ContextBytes = [byte[]]::new(0)

                $tampered = New-PolicyReply $agent
                $parsed = ConvertFrom-SnmpMessage -Data $tampered -Envelope
                $last = $parsed.AuthOffset + $parsed.AuthParams.Length - 1
                $tampered[$last] = $tampered[$last] -bxor 1
                Read-PolicyReply $client $tampered | Should -BeNullOrEmpty

                # The genuine reply still completes afterwards.
                (Read-PolicyReply $client (New-PolicyReply $agent)).Action | Should -Be 'Complete'
            }
            finally {
                foreach ($session in $client, $agent, $other) { Close-SnmpSession $session }
            }
        }
    }

    It 'enforces the USM time window and follows a reboot without rewinding the clock' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            $client = New-PolicySession
            $agent = New-PolicySession
            $setAgentTime = { param ($Boots, $Time) $agent.EngineBoots = $Boots; $agent.EngineTime = $Time; $agent.EngineTimeSyncedAt = $agent.Clock.Elapsed.TotalSeconds }
            try {
                [void](Read-PolicyReply $client (New-PolicyReply $agent))
                $now = Get-SnmpEngineTime $client

                & $setAgentTime 6 $now
                Read-PolicyReply $client (New-PolicyReply $agent) | Should -BeNullOrEmpty
                & $setAgentTime 7 ($now - 151)
                Read-PolicyReply $client (New-PolicyReply $agent) | Should -BeNullOrEmpty
                & $setAgentTime 7 ($now - 150)
                (Read-PolicyReply $client (New-PolicyReply $agent)).Action | Should -Be 'Complete'
                (Get-SnmpEngineTime $client) -ge $now | Should -Be $true
                & $setAgentTime 2147483647 0
                Read-PolicyReply $client (New-PolicyReply $agent) | Should -BeNullOrEmpty
                & $setAgentTime 8 5
                (Read-PolicyReply $client (New-PolicyReply $agent)).Action | Should -Be 'Complete'
                $client.EngineBoots | Should -Be 8
            }
            finally {
                Close-SnmpSession $client
                Close-SnmpSession $agent
            }
        }
    }

    It 'treats an unauthenticated Report as a hint that changes no engine, key, or clock state' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            $client = New-PolicySession
            $rogue = New-PolicySession -EngineId ([byte[]](0x80, 0, 0, 9, 9, 9))
            try {
                $key = [BitConverter]::ToString($client.AuthKey)
                $reply = Read-PolicyReply $client (New-PolicyReply $rogue -PduType 0xA8 -Oid '1.3.6.1.6.3.15.1.1.2.0' -Level NoAuthNoPriv -User 'monitor')
                $reply.Action | Should -Be 'Hint'
                $reply.Hint | Should -Be 'notInTimeWindows'
                [BitConverter]::ToString($client.AuthKey) | Should -Be $key
                (Test-SnmpBytesEqual $client.EngineId $engine) | Should -Be $true
                $client.EngineBoots | Should -Be 7
                $client.TimeTrusted | Should -Be $false
            }
            finally {
                Close-SnmpSession $client
                Close-SnmpSession $rogue
            }
        }
    }

    It 'keeps the confirmed engine and keys when a diagnostic hint survives to timeout' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            Mock Send-SnmpDatagram -ParameterFilter { $Session.TestDiagnosticTimeout } {}
            Mock Receive-SnmpDatagram -ParameterFilter { $Session.TestDiagnosticTimeout } {
                param ($Session, $TimeoutMs)
                if (-not $Session.TestHintDelivered) {
                    $Session.TestHintDelivered = $true
                    return , ([byte[]]::new(1))
                }
                Start-Sleep -Milliseconds ([Math]::Max(0, $TimeoutMs))
                return $null
            }
            Mock Read-SnmpExchangeReply -ParameterFilter { $Session.TestDiagnosticTimeout } {
                param ($Pending)
                [PSCustomObject]@{ Action = 'Hint'; Hint = 'unknownEngineIDs'; Entry = @($Pending.Values)[0] }
            }
            Mock Find-SnmpV3Engine -ParameterFilter { $Session.TestDiagnosticTimeout } { throw 'Unexpected rediscovery' }
            $client = New-PolicySession
            $client.TestDiagnosticTimeout = $true
            $client.TimeoutMs = 250
            $client.Retries = 0
            try {
                Update-SnmpV3Clock -Session $client -Boots 7 -Time 1000
                $key = $client.AuthKey
                $lastSync = $client.EngineTimeSyncedAt
                { Invoke-SnmpExchange -Session $client -Requests @($request) } | Should -Throw -ExpectedMessage '*Start a new session*'
                Should -Invoke Find-SnmpV3Engine -Times 0 -Exactly -Scope It
                (Test-SnmpBytesEqual $client.EngineId $engine) | Should -Be $true
                [object]::ReferenceEquals($key, $client.AuthKey) | Should -Be $true
                $client.EngineTimeSyncedAt | Should -Be $lastSync
            }
            finally {
                Close-SnmpSession $client
            }
        }
    }

    It 'resynchronizes an AuthPriv session from a signed AuthNoPriv time Report' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            $client = New-PolicySession
            $agent = New-PolicySession
            try {
                $agent.EngineBoots = 9
                $agent.EngineTime = 77
                $agent.EngineTimeSyncedAt = $agent.Clock.Elapsed.TotalSeconds
                $reply = Read-PolicyReply $client (New-PolicyReply $agent -PduType 0xA8 -Oid '1.3.6.1.6.3.15.1.1.2.0' -Level AuthNoPriv)
                $reply.Action | Should -Be 'Resend'
                $client.EngineBoots | Should -Be 9
                $client.TimeTrusted | Should -Be $true
            }
            finally {
                Close-SnmpSession $client
                Close-SnmpSession $agent
            }
        }
    }

    It 'resends each pending request only until it has used the corrected clock' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            $client = New-PolicySession
            $agent = New-PolicySession
            try {
                Update-SnmpV3Clock -Session $client -Boots 7 -Time 1000
                $originalClock = $client.ClockVersion
                $first = @{ Key = 900; RequestId = 500; Request = $request; AttemptClocks = @{ 900 = $originalClock } }
                $second = @{ Key = 901; RequestId = 501; Request = $request; AttemptClocks = @{ 901 = $originalClock } }
                $other = @{ Key = 902; RequestId = 502; Request = $request; AttemptClocks = @{ 902 = $originalClock } }
                $pending = @{ 900 = $first; 901 = $second; 902 = $other }
                $timeReport = @{ Session = $agent; PduType = 0xA8; Oid = '1.3.6.1.6.3.15.1.1.2.0'; Level = 'AuthNoPriv' }

                $agent.EngineTime = 1010
                $reply = Read-SnmpExchangeReply -Session $client -Data (New-PolicyReply $agent -MsgId 902 -RequestId 502) -Pending $pending
                $reply.Action | Should -Be 'Complete'
                $client.ClockVersion | Should -Be $originalClock
                $reply = Read-SnmpExchangeReply -Session $client -Data (New-PolicyReply @timeReport -MsgId 900 -RequestId 500) -Pending $pending
                $reply.Action | Should -Be 'Resend'
                $correctedClock = $client.ClockVersion
                $correctedClock | Should -BeGreaterThan $originalClock

                $first.Key = 903
                $first.AttemptClocks[903] = $correctedClock
                $agent.EngineTime += 2
                Read-SnmpExchangeReply -Session $client -Data (New-PolicyReply @timeReport -MsgId 900 -RequestId 500) -Pending $pending |
                    Should -BeNullOrEmpty
                $reply = Read-SnmpExchangeReply -Session $client -Data (New-PolicyReply @timeReport -MsgId 901 -RequestId 501) -Pending $pending
                $reply.Action | Should -Be 'Resend'
                $client.ClockVersion | Should -Be $correctedClock
            }
            finally {
                Close-SnmpSession $client
                Close-SnmpSession $agent
            }
        }
    }

    It 'does not decode varbinds for an unmatched or badly authenticated message' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            Mock ConvertFrom-SnmpVarbindList { throw 'varbinds were decoded' }
            $client = New-PolicySession
            $agent = New-PolicySession
            try {
                Read-SnmpExchangeReply -Session $client -Data (New-PolicyReply $agent) -Pending @{} | Should -BeNullOrEmpty
                $tampered = New-PolicyReply $agent
                $parsed = ConvertFrom-SnmpMessage -Data $tampered -Envelope
                $tampered[$parsed.AuthOffset] = $tampered[$parsed.AuthOffset] -bxor 1
                Read-PolicyReply $client $tampered | Should -BeNullOrEmpty
                Should -Invoke ConvertFrom-SnmpVarbindList -Times 0 -Exactly -Scope It
            }
            finally {
                Close-SnmpSession $client
                Close-SnmpSession $agent
            }
        }
    }
}

Describe 'SNMP security community replies and peer binding' {
    BeforeAll {
        $fixture = (Get-Module Network-Tools).NewBoundScriptBlock({
            $request = @{ PduType = 0xA0; Oids = @('1.3.6.1.2.1.1.5.0') }
            $binding = [PSCustomObject]@{ Oid = '1.3.6.1.2.1.1.5.0'; Type = 'OctetString'; Value = 'sw1' }
            function Read-CommunityReply {
                param ($Session, [string]$Community, [int]$PduType = 0xA2, [object[]]$Varbinds = @($binding))
                $bytes = ConvertTo-SnmpCommunityMessage 1 $Community (ConvertTo-SnmpPduBytes -PduType $PduType -RequestId 500 -Varbinds $Varbinds)
                Read-SnmpExchangeReply -Session $Session -Data $bytes -Pending @{ 500 = @{ Index = 0; Request = $request; RequestId = 500; Key = 500 } }
            }
        })
    }

    It 'accepts only a Response with the exact community and the requested bindings' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            $session = New-SnmpSession -ComputerName 127.0.0.1 -Community 'Secret'
            try {
                (Read-CommunityReply $session 'Secret').Action | Should -Be 'Complete'
                Read-CommunityReply $session 'secret' | Should -BeNullOrEmpty
                Read-CommunityReply $session 'Secret' -PduType 0xA8 | Should -BeNullOrEmpty
                Read-CommunityReply $session 'Secret' -Varbinds @() | Should -BeNullOrEmpty
            }
            finally {
                Close-SnmpSession $session
            }
        }
    }

    It 'ignores a datagram from another port and still receives the agent reply' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            $fakeAgent = [System.Net.Sockets.UdpClient]::new([System.Net.IPEndPoint]::new([System.Net.IPAddress]::Loopback, 0))
            $rogue = [System.Net.Sockets.UdpClient]::new([System.Net.IPEndPoint]::new([System.Net.IPAddress]::Loopback, 0))
            $session = New-SnmpSession -ComputerName 127.0.0.1 -Port ([System.Net.IPEndPoint]$fakeAgent.Client.LocalEndPoint).Port
            try {
                Send-SnmpDatagram $session ([byte[]](1, 2, 3))
                $client = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Loopback, ([System.Net.IPEndPoint]$session.Socket.Client.LocalEndPoint).Port)
                [void]$rogue.Send([byte[]](9, 9, 9), 3, $client)
                Receive-SnmpDatagram $session 300 | Should -BeNullOrEmpty
                [void]$rogue.Send([byte[]](9, 9, 9), 3, $client)
                [void]$fakeAgent.Send([byte[]](7, 7, 7), 3, $client)
                $received = Receive-SnmpDatagram $session 1000
                $received[0] | Should -Be 7
            }
            finally {
                Close-SnmpSession $session
                $fakeAgent.Dispose()
                $rogue.Dispose()
            }
        }
    }
}

Describe 'SNMP security engine discovery' {
    BeforeAll {
        $fixture = (Get-Module Network-Tools).NewBoundScriptBlock({
            $engine = [byte[]](0x80, 0x00, 0x1F, 0x88, 0x04, 1, 2, 3)
        })
    }

    It 'accepts only the unknownEngineIDs Report and leaves the engine unset otherwise' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            Mock Send-SnmpDatagram {
                param ($Session, $Bytes)
                $Session.TestLastMsgId = (ConvertFrom-SnmpMessage -Data $Bytes).MsgId
            }
            Mock Receive-SnmpDatagram {
                param ($Session, $TimeoutMs)
                if ($Session.TestReplies.Count -eq 0) { return $null }
                $next = $Session.TestReplies.Dequeue()
                $pdu = ConvertTo-SnmpPduBytes -PduType $next.PduType -RequestId 1 -Varbinds @([PSCustomObject]@{ Oid = $next.Oid; Type = 'Counter32'; Value = 1 })
                return , (ConvertTo-SnmpV3Message -Session $Session.TestAgent -MsgId $Session.TestLastMsgId -Pdu $pdu -SecurityLevel NoAuthNoPriv -Reportable $false -UserName '')
            }

            $agent = New-SnmpSession -ComputerName 127.0.0.1 -UserName monitor
            Set-SnmpV3Engine -Session $agent -EngineId $engine -Boots 3 -Time 30
            $client = New-SnmpSession -ComputerName 127.0.0.1 -UserName monitor -TimeoutMs 200 -Retries 0
            $client.TestAgent = $agent
            $client.TestReplies = [System.Collections.Generic.Queue[object]]::new()
            try {
                $client.TestReplies.Enqueue(@{ PduType = 0xA2; Oid = '1.3.6.1.2.1.1.5.0' })
                $client.TestReplies.Enqueue(@{ PduType = 0xA8; Oid = '1.3.6.1.6.3.15.1.1.2.0' })
                $client.TestReplies.Enqueue(@{ PduType = 0xA8; Oid = '1.3.6.1.6.3.15.1.1.4.0' })
                $found = Find-SnmpV3Engine -Session $client
                (Test-SnmpBytesEqual $found.EngineId $engine) | Should -Be $true
                $client.TestReplies.Count | Should -Be 0

                $client.TestReplies.Enqueue(@{ PduType = 0xA2; Oid = '1.3.6.1.2.1.1.5.0' })
                { Initialize-SnmpV3Engine -Session $client } | Should -Throw -ExpectedMessage '*engine discovery timed out*'
                $client.EngineId | Should -BeNullOrEmpty
            }
            finally {
                Close-SnmpSession $client
                Close-SnmpSession $agent
            }
        }
    }
}

Describe 'SNMP security walk limits' {
    BeforeAll {
        $fixture = (Get-Module Network-Tools).NewBoundScriptBlock({
            $column = '1.3.6.1.2.1.2.2.1.2'
            function New-WalkSession {
                # Each page is a comma-separated list of the OID suffixes one GetBulk reply returns.
                param ([string[]]$Pages)
                $session = @{
                    Version = 1
                    MaxRepetitions = 25
                    ComputerName = 'fake'
                    WalkLimits = @{ Seconds = 60; Rows = 5; Bytes = 16MB }
                    Clock = [System.Diagnostics.Stopwatch]::StartNew()
                }
                $session.TestPages = [System.Collections.Generic.Queue[string[]]]::new()
                foreach ($page in $Pages) {
                    $session.TestPages.Enqueue([string[]]@($page.Split(',') | ForEach-Object { "$column.$_" }))
                }
                $session
            }
        })
    }

    BeforeEach {
        Mock Invoke-SnmpExchange -ModuleName Network-Tools -ParameterFilter { $null -ne $Session.TestPages } {
            param ($Session, $Requests)
            $page = $Session.TestPages.Dequeue()
            $bindings = @($page | ForEach-Object { [PSCustomObject]@{ Oid = $_; Type = 'OctetString'; Value = [byte[]](65) } })
            return , @([PSCustomObject]@{ ErrorStatus = 0; ErrorIndex = 0; Varbinds = $bindings })
        }
    }

    It 'rejects an OID that goes backwards after a numeric 9 to 10 step' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            $session = New-WalkSession -Pages '9,10,2'
            { Invoke-SnmpWalk -Session $session -RootOid $column -Name ifDescr } | Should -Throw -ExpectedMessage '*out of order*'
        }
    }

    It 'stops with an incomplete-table error when the row budget is exhausted' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            $session = New-WalkSession -Pages '1,2,3,4', '5,6,7,8'
            { Invoke-SnmpWalk -Session $session -RootOid $column -Name ifDescr } | Should -Throw -ExpectedMessage '*5-row limit*'
        }
    }

    It 'ends normally at the subtree boundary within budget' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            $session = New-WalkSession -Pages '1,2'
            $session.TestPages.Clear()
            $session.TestPages.Enqueue([string[]]@("$column.1", "$column.2", '1.3.6.1.2.1.2.2.1.3.1'))
            (Invoke-SnmpWalk -Session $session -RootOid $column).Count | Should -Be 2
        }
    }

    It 'rejects an empty page after retaining earlier rows' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            $session = New-WalkSession -Pages '1'
            $session.TestPages.Enqueue([string[]]@())
            { Invoke-SnmpWalk -Session $session -RootOid $column -Name ifDescr } | Should -Throw -ExpectedMessage '*empty page*'
        }
    }

    It 'applies one inventory <Limit> budget across columns' -TestCases @(
        @{ Limit = 'Rows'; Value = 3; Diagnostic = '3-row' }
        @{ Limit = 'Bytes'; Value = 350; Diagnostic = '350-byte' }
    ) {
        param ($Limit, $Value, $Diagnostic)
        $agent = Start-SnmpTestAgent -ModulePath $modulePath -Mib (New-SnmpTestMib -InterfaceCount 1)
        try {
            & (Get-Module Network-Tools) {
                param ($Port, $Limit, $Value, $Diagnostic)
                $session = New-SnmpSession -ComputerName 127.0.0.1 -Port $Port
                try {
                    $session.InventoryLimits[$Limit] = $Value
                    { Get-SnmpInterfaceInventory -Session $session } | Should -Throw -ExpectedMessage "*$Diagnostic limit walking IfType*"
                }
                finally {
                    Close-SnmpSession $session
                }
            } $agent.Port $Limit $Value $Diagnostic
        }
        finally {
            Stop-SnmpTestAgent $agent
        }
    }

    It 'bounds the initial inventory request by the shared deadline' {
        $agent = Start-SnmpTestAgent -ModulePath $modulePath -Mib (New-SnmpTestMib -InterfaceCount 1) -ResponseDelayMs 1500
        try {
            & (Get-Module Network-Tools) {
                param ($Port)
                $session = New-SnmpSession -ComputerName 127.0.0.1 -Port $Port
                try {
                    $session.InventoryLimits.Seconds = 0.1
                    $watch = [System.Diagnostics.Stopwatch]::StartNew()
                    { Get-SnmpInterfaceInventory -Session $session } | Should -Throw -ExpectedMessage '*the inventory is incomplete*'
                    $watch.ElapsedMilliseconds | Should -BeLessThan 1250
                }
                finally {
                    Close-SnmpSession $session
                }
            } $agent.Port
        }
        finally {
            Stop-SnmpTestAgent $agent
        }
    }

    It 'propagates the shared limit when an optional host-resource column exceeds both limits' {
        $agent = Start-SnmpTestAgent -ModulePath $modulePath -Mib (New-SnmpTestMib -InterfaceCount 1)
        try {
            & (Get-Module Network-Tools) {
                param ($Port)
                $session = New-SnmpSession -ComputerName 127.0.0.1 -Port $Port
                try {
                    $session.WalkLimits.Rows = 1
                    $budget = @{
                        Limits = @{ Rows = 1; Bytes = 16MB }
                        Deadline = @{ AtMs = $session.Clock.ElapsedMilliseconds + 5000; Message = 'Inventory deadline exceeded.' }
                        Rows = 0; Bytes = 0; Exhausted = $false
                    }
                    { Get-SnmpHostResources -Session $session -Budget $budget } |
                        Should -Throw -ExpectedMessage '*1-row limit walking hrProcessorLoad*'
                    $budget.Exhausted | Should -Be $true
                }
                finally {
                    Close-SnmpSession $session
                }
            } $agent.Port
        }
        finally {
            Stop-SnmpTestAgent $agent
        }
    }
}

Describe 'SNMP security strict BER decoding' {
    It 'rejects malformed OIDs' {
        InModuleScope Network-Tools {
            { ConvertFrom-SnmpBerOid ([byte[]](0x2B, 0x86)) 0 2 } | Should -Throw -ExpectedMessage '*unterminated*'
            { ConvertFrom-SnmpBerOid ([byte[]](0x2B, 0x80, 0x01)) 0 3 } | Should -Throw -ExpectedMessage '*non-minimal*'
            { ConvertFrom-SnmpBerOid ([byte[]](0x2B, 0x90, 0x80, 0x80, 0x80, 0x00)) 0 6 } | Should -Throw -ExpectedMessage '*out of range*'
            $long = [byte[]](@(0x2B) + @(1) * 130)
            { ConvertFrom-SnmpBerOid $long 0 $long.Length } | Should -Throw -ExpectedMessage '*128*'
        }
    }

    It 'rejects integers and counters of the wrong width' {
        InModuleScope Network-Tools {
            { ConvertFrom-SnmpBerSigned ([byte[]](0, 0, 0, 0, 1)) 0 5 } | Should -Throw -ExpectedMessage '*INTEGER*'
            { ConvertFrom-SnmpBerSigned ([byte[]]@(0)) 0 0 } | Should -Throw -ExpectedMessage '*INTEGER*'
            { ConvertFrom-SnmpBerUnsigned ([byte[]](0, 0, 0, 0, 0, 1)) 0 6 -Bits 32 } | Should -Throw -ExpectedMessage '*32-bit*'
            { ConvertFrom-SnmpBerUnsigned ([byte[]](1, 0, 0, 0, 0, 0, 0, 0, 0)) 0 9 -Bits 64 } | Should -Throw -ExpectedMessage '*64-bit*'
        }
    }

    It 'rejects malformed varbinds and trailing message data' {
        InModuleScope Network-Tools {
            $trailing = [byte[]](0x30, 0x07, 0x06, 0x01, 0x2B, 0x05, 0x00, 0x05, 0x00)
            { ConvertFrom-SnmpVarbindList $trailing 0 $trailing.Length } | Should -Throw -ExpectedMessage '*inside a varbind*'
            $wrongTag = [byte[]](0x30, 0x05, 0x04, 0x01, 0x2B, 0x05, 0x00)
            { ConvertFrom-SnmpVarbindList $wrongTag 0 $wrongTag.Length } | Should -Throw -ExpectedMessage '*varbind name*'
            $message = ConvertTo-SnmpCommunityMessage 1 'public' (ConvertTo-SnmpPduBytes -PduType 0xA2 -RequestId 1 -Varbinds @())
            { ConvertFrom-SnmpMessage ([byte[]]($message + 0)) } | Should -Throw -ExpectedMessage '*trailing data*'
        }
    }

    It 'still reads maximum counters encoded with a leading zero octet' {
        InModuleScope Network-Tools {
            ConvertFrom-SnmpBerUnsigned ([byte[]](0, 255, 255, 255, 255)) 0 5 -Bits 32 | Should -Be ([uint64][uint32]::MaxValue)
            ConvertFrom-SnmpBerUnsigned ([byte[]](0, 255, 255, 255, 255, 255, 255, 255, 255)) 0 9 -Bits 64 | Should -Be ([uint64]::MaxValue)
        }
    }
}

Describe 'SNMP security display text controls' {
    It 'strips bidirectional, C1 and escape controls from returned interface text' {
        $mib = New-SnmpTestMib -InterfaceCount 1
        $mib['1.3.6.1.2.1.31.1.1.1.18.1'].Value = "uplink$([char]0x202E)evil$([char]0x0085)x$([char]0x2066)y$([char]0x1B)[31mz Z$([char]0x00FC)rich"
        $agent = Start-SnmpTestAgent -ModulePath $modulePath -Mib $mib
        try {
            $result = @(Get-SnmpInterface 127.0.0.1 -Port $agent.Port -Interface 'Gi1/0/1')
            ($result[0].Alias -match '[\p{Cc}\u202E\u2066]') | Should -Be $false
            $result[0].Alias.EndsWith("Z$([char]0x00FC)rich") | Should -Be $true
        }
        finally {
            Stop-SnmpTestAgent $agent
        }
    }

    It 'preserves supplementary text while normalizing formatting marks and unpaired surrogates' {
        & (Get-Module Network-Tools) {
            $symbol = [char]::ConvertFromUtf32(0x1F4E1)
            $tag = [char]::ConvertFromUtf32(0xE0020)
            $inputLabel = "A$([char]0x200B)B$tag$symbol$([char]0xD800)C"
            ConvertTo-SnmpDisplayString $inputLabel | Should -Be "AB$symbol C"
        }
    }
}

Describe 'SNMP display label normalization' {
    It 'removes invisible formatting marks without inserting spaces into labels' {
        & (Get-Module Network-Tools) {
            foreach ($codePoint in 0x200B, 0x034F, 0x115F, 0x1160, 0x3164, 0xFFA0, 0xFE00, 0xFE0F, 0xE0100, 0xE01EF) {
                $mark = [char]::ConvertFromUtf32($codePoint)
                ConvertTo-SnmpDisplayString "label$($mark)1" | Should -Be (ConvertTo-SnmpDisplayString 'label1')
            }
            $letter = [char]0x0645
            ConvertTo-SnmpDisplayString "$letter$([char]0x200C)$letter" | Should -Be "$letter$letter"
            $symbol = [char]::ConvertFromUtf32(0x1F4E1)
            ConvertTo-SnmpDisplayString "$symbol$([char]0x200D)$symbol" | Should -Be "$symbol$symbol"
        }
    }

    It 'normalizes Unicode spaces to ASCII and collapses runs' {
        & (Get-Module Network-Tools) {
            ConvertTo-SnmpDisplayString "alpha$([char]0x00A0)$([char]0x2009) beta$([char]0x3000)gamma" |
                Should -Be 'alpha beta gamma'
        }
    }
}

Describe 'SNMP security privacy salts and MAC comparison' {
    It 'rolls the salt counter over from 2^64-1 to 0' {
        InModuleScope Network-Tools {
            $allocator = [uint64[]]@([uint64]::MaxValue)
            [BitConverter]::ToString((New-SnmpPrivacySalt -Allocator $allocator)) | Should -Be 'FF-FF-FF-FF-FF-FF-FF-FF'
            [BitConverter]::ToString((New-SnmpPrivacySalt -Allocator $allocator)) | Should -Be '00-00-00-00-00-00-00-00'
        }
    }

    It 'never repeats a salt across interleaved sessions sharing the process allocator' {
        InModuleScope Network-Tools {
            $seen = [System.Collections.Generic.HashSet[string]]::new()
            $repeated = $false
            foreach ($n in 1..300) {
                if (-not $seen.Add([BitConverter]::ToString((New-SnmpPrivacySalt)))) { $repeated = $true }
            }
            $repeated | Should -Be $false
            [object]::ReferenceEquals((Get-SnmpSaltAllocator), [System.AppDomain]::CurrentDomain.GetData('NetworkTools.Snmp.SaltAllocator')) | Should -Be $true
        }
    }

    It 'compares tags without regard to where they differ' {
        InModuleScope Network-Tools {
            $tag = [byte[]](1..24)
            $first = [byte[]]$tag.Clone(); $first[0] = 0
            $last = [byte[]]$tag.Clone(); $last[23] = 0
            Test-SnmpBytesEqual $tag ([byte[]]$tag.Clone()) | Should -Be $true
            Test-SnmpBytesEqual $tag $first | Should -Be $false
            Test-SnmpBytesEqual $tag $last | Should -Be $false
        }
    }
}

Describe 'SNMP security loopback agent bulk limit' {
    It 'caps a huge GetBulk reply and keeps answering' {
        $agent = Start-SnmpTestAgent -ModulePath $modulePath -Mib (New-SnmpTestMib -InterfaceCount 10) -MaxBulkVarbinds 5
        try {
            $result = & (Get-Module Network-Tools) {
                param ($Port)
                $session = New-SnmpSession -ComputerName 127.0.0.1 -Port $Port -Retries 0
                try {
                    $bulk = (Invoke-SnmpExchange -Session $session -Requests @(@{ PduType = 0xA5; Oids = @('1.3.6.1.2.1.2.2.1.2'); NonRepeaters = 0; MaxRepetitions = 100000 }))[0]
                    $next = Invoke-SnmpGet -Session $session -Oid @('1.3.6.1.2.1.1.5.0')
                    [PSCustomObject]@{ Count = @($bulk.Varbinds).Count; Name = ConvertTo-SnmpDisplayString $next['1.3.6.1.2.1.1.5.0'].Value }
                }
                finally {
                    Close-SnmpSession $session
                }
            } $agent.Port
            $result.Count | Should -Be 5
            $result.Name | Should -Be 'test-agent'
        }
        finally {
            Stop-SnmpTestAgent $agent
        }
    }

    It 'trims a two-binding bulk page and still answers the next request' {
        # A regression can hang inside the agent's cleanup as well as the exchange.
        $testScript = {
            $ErrorActionPreference = 'Stop'
            $module = Import-Module $env:NETWORKTOOLS_TEST_MODULE -PassThru
            . $env:NETWORKTOOLS_TEST_AGENT
            $mib = New-SnmpTestMib -InterfaceCount 2
            $column = '1.3.6.1.2.1.2.2.1.2'
            $mib["$column.1"].Value = 'a' * 30
            $mib["$column.2"].Value = 'b' * 30
            $agent = Start-SnmpTestAgent -ModulePath $env:NETWORKTOOLS_TEST_MODULE -Mib $mib -MaxBulkBytes 64
            try {
                & $module {
                    param ($Port, $Column)
                    $session = New-SnmpSession -ComputerName 127.0.0.1 -Port $Port -TimeoutMs 1000 -Retries 0
                    try {
                        $reply = (Invoke-SnmpExchange -Session $session -Requests @(@{
                            PduType = $script:SnmpPduTypes.GetBulk; Oids = @($Column); NonRepeaters = 0; MaxRepetitions = 2
                        }))[0]
                        if ($reply.Varbinds.Count -ne 1 -or $reply.Varbinds[0].Oid -ne "$Column.1") {
                            throw 'The trimmed bulk page did not return its first binding.'
                        }
                        $values = Invoke-SnmpGet -Session $session -Oid $script:IfMib.SysName
                        if ((ConvertTo-SnmpDisplayString $values[$script:IfMib.SysName].Value) -ne 'test-agent') {
                            throw 'The fixture did not answer the next request.'
                        }
                    }
                    finally {
                        Close-SnmpSession $session
                    }
                } $agent.Port $column
            }
            finally {
                Stop-SnmpTestAgent $agent
            }
        }
        $pwshName = if ($IsWindows) { 'pwsh.exe' } else { 'pwsh' }
        $start = [System.Diagnostics.ProcessStartInfo]::new((Join-Path $PSHOME $pwshName))
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardError = $true
        foreach ($argument in '-NoProfile', '-NonInteractive', '-Command', $testScript.ToString()) {
            $start.ArgumentList.Add($argument)
        }
        $start.Environment['NETWORKTOOLS_TEST_MODULE'] = (Resolve-Path -LiteralPath $modulePath).Path
        $start.Environment['NETWORKTOOLS_TEST_AGENT'] = $testAgentPath
        $process = [System.Diagnostics.Process]::Start($start)
        try {
            $errorOutput = $process.StandardError.ReadToEndAsync()
            if (-not $process.WaitForExit(15000)) {
                throw 'The bulk-response test exceeded its 15-second deadline.'
            }
            if ($process.ExitCode -ne 0) {
                throw "The bulk-response test failed: $($errorOutput.GetAwaiter().GetResult())"
            }
        }
        finally {
            if (-not $process.HasExited) {
                $process.Kill()
                [void]$process.WaitForExit(1000)
            }
            $process.Dispose()
        }
    }
}

Describe 'Receiver report batching on slow links' {
    It 'verifies two streams from batched reports while a focus flow is idle during warmup' {
        InModuleScope Network-Tools {
            $plan = New-BandwidthStreamPlan
            $previous = $null
            for ($i = 0; $i -le 36; $i++) {
                $time = 0.75 * $i
                $report = @{
                    Time = 100 + $time; Mark = $plan.Mark; Focus = 1; Streams = 2
                    Bytes = 6000L * $i; Flow = 3000L * [Math]::Max(0, $i - 12)
                    NetworkMetric = 'Link/1'; NetworkBytes = 6000L * $i; SinkBytes = 6000L * $i
                }
                Set-BandwidthTestMeasurementEpoch $report $previous
                $previous = $report
                if ($i % 2 -eq 0) {
                    $count = Update-BandwidthStreamPlan $plan $time $report -Ready $true -FlowIds @(1, 2)
                    $count | Should -Be 2
                }
            }
            $plan.VerifiedSteady | Should -BeTrue
            $plan.SteadyNetworkRate | Should -Be 64000
            $report = $previous.Clone()
            $report.Time += 3
            Set-BandwidthTestMeasurementEpoch $report $previous
            $null = Update-BandwidthStreamPlan $plan 30 $report -Ready $true -FlowIds @(1, 2)
            $plan.VerifiedSteady | Should -BeFalse
        }
    }
}
Describe 'Stream count predictions' {
    It 'walks down on the first receiver block within tolerance and restores the last passing count' {
        InModuleScope Network-Tools {
            $plan = New-BandwidthStreamPlan -Maximum 30
            $plan.Count = $plan.AcceptedCount = 30
            $null = Update-BandwidthEstimatePlan $plan 0 -Ready $false
            $baseline = @{ Metric = 'Link/1'; ScoreRate = 1e9; Rate = 950e6; SinkRate = 980e6 }
            $plan.Estimate.ShedTarget = 1e9
            Start-BandwidthEstimateShed $plan 0 $baseline 1e9

            $now = 0
            $bytes = 0L
            foreach ($case in @(
                @{ Count = 29; Blocks = @(978575373, 999997967); Accepted = 29; Next = 28 }
                @{ Count = 28; Blocks = @(995000000); Accepted = 28; Next = 27 }
                @{ Count = 27; Blocks = @(994999992, 992000000, 994999992); Accepted = 28; Next = 28 }
            )) {
                $plan.Estimate.Trial.Target | Should -Be 1e9
                $mark = $plan.Mark
                $flows = @(1..$case.Count)
                for ($tick = 0; $tick -le 2 + 4 * $case.Blocks.Count; $tick++) {
                    $blockIndex = [Math]::Max(0, [int][Math]::Floor(($tick - 3) / 4.0))
                    $bytes += [long]($case.Blocks[$blockIndex] / 8)
                    $report = @{ Time = $now; Epoch = 1; Mark = $mark; Focus = 1; Streams = $case.Count
                        NetworkMetric = 'Link/1'; NetworkBytes = $bytes; SinkBytes = [long]($bytes * 0.85)
                        Bytes = [long]($bytes * 0.80); Flow = [long]($bytes * 0.03) }
                    $null = Update-BandwidthEstimatePlan $plan $now $report 20 -FlowIds $flows
                    if ($tick -lt 2 + 4 * $case.Blocks.Count) { $plan.Count | Should -Be $case.Count }
                    $now++
                }
                $plan.AcceptedCount | Should -Be $case.Accepted
                $plan.Count | Should -Be $case.Next
            }
            $plan.LastDecision.Reason | Should -Be 'ShedDeficit'
            $plan.Phase | Should -Be 'EstimateRestore'
        }
    }

    It 'holds at two when a previous rate and RTT explain the current deficit' {
        InModuleScope Network-Tools {
            $plan = New-BandwidthStreamPlan
            $null = Update-BandwidthEstimatePlan $plan 0 -Ready $false
            $base = @{ Metric = 'Link/1'; Streams = 2; ScoreRate = 998e6; Rate = 950e6; Repeatable = 998e6
                Low = 996e6; High = 1000e6; RttMs = 62; Variation = 4e6 }
            Update-BandwidthEstimateSteady $plan 20 $base 2
            $observed = $base.Clone()
            $observed.ScoreRate = $observed.Low = $observed.High = $observed.Repeatable = 537e6
            $observed.Rate = 510e6
            $observed.RttMs = 118
            Update-BandwidthEstimateSteady $plan 40 $observed 2
            $plan.Estimate.Model.Basis | Should -Be 'QueueDelay'
            $plan.Estimate.Model.ReferenceRttMs | Should -Be 62
            $plan.Estimate.Model.Recommended | Should -Be 2
            $plan.Estimate.Trial | Should -BeNullOrEmpty
            $plan.VerifiedSteady | Should -BeTrue
        }
    }

    It 'stays at its count without a predicted gain even after the startup timer would have elapsed' {
        InModuleScope Network-Tools {
            $plan = New-BandwidthStreamPlan
            $null = Update-BandwidthEstimatePlan $plan 0 -Ready $false
            $rate = @{ Metric = 'Payload'; Streams = 2; ScoreRate = 24e6; Rate = 24e6; Repeatable = 24e6
                Low = 24e6; High = 24e6; Variation = 0; RttMs = 20 }
            foreach ($at in 15,30,90,180) { Update-BandwidthEstimateSteady $plan $at $rate 2 }
            $plan.Estimate.Model.PredictedRate | Should -Be 24e6
            $plan.Estimate.Model.Recommended | Should -Be 2
            $plan.StreamWant | Should -Be 2
            $plan.Estimate.Trial | Should -BeNullOrEmpty
        }
    }

    It 'retests a rejected reduction after sustained loss clears at unchanged throughput' {
        InModuleScope Network-Tools {
            $plan = New-BandwidthStreamPlan -Maximum 4
            $plan.Count = $plan.AcceptedCount = 4
            $null = Update-BandwidthEstimatePlan $plan 0 -Ready $false
            $plan.Estimate.ShedBlocked = $true
            $plan.Estimate.RejectedPath = @{ LossLower = 0.08; LossUpper = 0.12; TransportCount = 4 }
            $rate = @{ Metric = 'Payload'; Streams = 4; ScoreRate = 20e6; Rate = 20e6
                Repeatable = 20e6; Low = 20e6; High = 20e6; Variation = 0 }
            foreach ($now in 20,34) {
                $plan.EstimatePaths = @{}
                foreach ($id in 1..4) {
                    $plan.EstimatePaths[$id] = @{ Time = $now; Rtt = 0.005; Window = 250KB; Mss = 1440; Retransmitted = 0 }
                }
                foreach ($at in ($now - 12)..$now) {
                    Update-BandwidthEstimateLoss $plan $at @{ Time = $at; Expected = $at * 500; Received = $at * 500 }
                }
                Update-BandwidthEstimateSteady $plan $now $rate 4
                if ($now -eq 20) { $plan.Count | Should -Be 4 }
            }
            $plan.Count | Should -Be 3
            $plan.Estimate.Trial.Model.Basis | Should -Be 'SurvivingWindows'
            $plan.Estimate.Trial.Model.PredictedRate | Should -Be 20e6
            Update-BandwidthEstimateTrial $plan 50 $rate
            $plan.AcceptedCount | Should -Be 3
            $plan.LastDecision.PredictionError | Should -Be 0
        }
    }

    It 'remeasures pickup after a sustained rate increase at the allocated stream limit' {
        InModuleScope Network-Tools {
            $plan = New-BandwidthStreamPlan -Maximum 5
            $plan.Maximum = 2
            $null = Update-BandwidthEstimatePlan $plan 0 -Ready $false
            $base = @{ Metric = 'Payload'; Streams = 2; Rate = 8e6; ScoreRate = 8e6; Repeatable = 8e6;
                Low = 8e6; High = 8e6; Variation = 0 }
            Update-BandwidthEstimateSteady $plan 20 $base 2
            $higher = $base.Clone()
            foreach ($key in 'Rate','ScoreRate','Repeatable','Low','High') { $higher[$key] = 24e6 }
            Update-BandwidthEstimateSteady $plan 40 $higher 2
            $plan.Phase | Should -Be 'Steady'
            Update-BandwidthEstimateSteady $plan 55 $higher 2
            $plan.Phase | Should -Be 'EstimateObserve'
            $plan.Count | Should -Be 2
            $plan.StreamWant | Should -Be 2
            $plan.Estimate.Restricted = @{ Focus = $plan.Focus; High = 18e6; Before = 24e6
                FlowBytes = 3e6; Seconds = 4; Blocks = 4 }
            $higher.Flow = 12e6
            Update-BandwidthEstimateSteady $plan 80 $higher 2
            $plan.Count | Should -Be 2
            $plan.StreamWant | Should -Be 4
            $plan.Estimate.Model.PredictedRate | Should -Be 48e6
        }
    }

    It 'tests whether draining a shared queue lets five remaining windows sustain delivery' {
        InModuleScope Network-Tools {
            $plan = New-BandwidthStreamPlan -Maximum 10
            $plan.Count = $plan.AcceptedCount = 6
            $null = Update-BandwidthEstimatePlan $plan 0 -Ready $false
            $plan.EstimatePaths = @{}
            foreach ($id in 1..6) {
                $plan.EstimatePaths[$id] = @{ Time = 20; Rtt = 0.1; BaseRtt = 0.05; Window = 25000; Mss = 1440; Retransmitted = 0 }
            }
            foreach ($at in 8..20) {
                Update-BandwidthEstimateLoss $plan $at @{ Time = $at; Expected = $at * 500; Received = $at * 500 }
            }
            $rate = @{ Metric = 'Payload'; Streams = 6; Rate = 12e6; ScoreRate = 12e6; Repeatable = 12e6
                Low = 11.8e6; High = 12.2e6; Variation = 0.4e6; RttMs = 100 }
            Update-BandwidthEstimateSteady $plan 20 $rate 6
            $plan.Estimate.Trial.Model.Basis | Should -Be 'SurvivingWindowsAfterDrain'
            $plan.Estimate.Trial.Model.PredictedRate | Should -Be 12e6
            $plan.Count | Should -Be 5
            Update-BandwidthEstimateTrial $plan 38 $rate
            $plan.AcceptedCount | Should -Be 5
        }
    }

    It 'turns missing pickup into a quantitative forecast for the actual capped step' {
        InModuleScope Network-Tools {
            $plan = New-BandwidthStreamPlan -Maximum 3
            $null = Update-BandwidthEstimatePlan $plan 0 -Ready $false
            $plan.Focus = 1
            $plan.Estimate.Restricted = @{ Focus = 1; High = 18e6; Before = 24e6; FlowBytes = 3e6; Seconds = 4; Blocks = 4 }
            $base = @{ Metric = 'Payload'; ScoreRate = 24e6; Rate = 24e6; Flow = 12e6; Repeatable = 24e6
                Low = 24e6; High = 24e6; Variation = 0; RttMs = 20 }
            Update-BandwidthEstimateSteady $plan 20 $base 1
            $plan.Count | Should -Be 3
            $plan.Estimate.Trial.Model.Basis | Should -Be 'FlowPickup'
            $plan.Estimate.Trial.Model.PredictedRate | Should -Be 36e6
        }
    }
}
Describe 'Upward stream decision trace' {
    It 'accepts six streams when the gain repeats despite a wide spread at four' {
        InModuleScope Network-Tools {
            $plan = New-BandwidthStreamPlan -Maximum 8
            $plan.AcceptedCount = 4
            $null = Update-BandwidthEstimatePlan $plan 0 -Ready $false
            $ratings = foreach ($rates in (3.35e6, 4.60e6, 4.97e6), (5.87e6, 5.98e6, 6.18e6)) {
                $blocks = for ($i = 0; $i -lt 3; $i++) {
                    $bytes = $rates[$i] / 2
                    @{ Metric = 'Link/1'; ScoreRate = $rates[$i]; ReceiverStart = 4 * $i; Elapsed = 4
                        NetworkBytes = $bytes; SinkBytes = 0.98 * $bytes; Bytes = 0.95 * $bytes }
                }
                Get-BandwidthEstimateRating $blocks
            }
            $plan.Estimate.Trial = @{ Kind = 'Add'; Count = 6; Base = $ratings[0]; Start = 12 }
            Set-BandwidthEstimatePhase $plan 12 EstimateAdd 6
            Update-BandwidthEstimateTrial $plan 30 $ratings[1]
            $record = @{ Decision = $plan.LastDecision } | ConvertTo-Json -Depth 6 | ConvertFrom-Json
            $record.Decision.Result | Should -Be 'Accepted'
            $plan.AcceptedCount | Should -Be 6
            $record.Decision.From | Should -Be 4
            $record.Decision.Target | Should -Be 6
            $record.Decision.GainChecks.Count | Should -Be 1
            $check = $record.Decision.GainChecks[0]
            $check.Failed.Count | Should -Be 0
            $check.Reference.Variation | Should -Be 1.62e6
            $check.Margin | Should -Be (0.01 * $check.Reference.ScoreRate)
            $check.Reference.Blocks[2].ScoreRate | Should -Be 4.97e6
            $check.Candidate.Blocks[0].ScoreRate | Should -Be 5.87e6
            $check.Candidate.Blocks[1].Elapsed | Should -Be 4
        }
    }

    It 'rejects an ordinary add when only one candidate block lifts the mean' {
        InModuleScope Network-Tools {
            $reference = @{ Metric = 'Link/1'; ScoreRate = 4e6; Repeatable = 4e6; Rate = 3.8e6; SinkRate = 3.9e6 }
            $blocks = foreach ($rate in 4e6, 7e6, 4e6) {
                @{ Metric = 'Link/1'; Elapsed = 4; ScoreRate = $rate; NetworkBytes = $rate / 2
                    Bytes = 0.95 * $rate / 2; SinkBytes = 0.975 * $rate / 2 }
            }
            $candidate = Get-BandwidthEstimateRating $blocks
            $check = Get-BandwidthEstimateGain $candidate $reference
            $check.Passed | Should -BeFalse
            $check.Failed | Should -Be @('Repeatable')
            $check.Margin | Should -Be 40000
        }
    }

    It 'keeps six live through an overlapping trial and <Outcome> after a second observation' -ForEach @(
        @{ Later = 4e6; Outcome = 'rejects' }, @{ Later = 5.2e6; Outcome = 'accepts' }
    ) {
        InModuleScope Network-Tools -Parameters @{ Later = $Later; Outcome = $Outcome } {
            param ($Later, $Outcome)
            $plan = New-BandwidthStreamPlan -Maximum 8
            $plan.AcceptedCount = 4
            $null = Update-BandwidthEstimatePlan $plan 0 -Ready $false
            $base = @{ Metric = 'Payload'; Rate = 3.8e6; ScoreRate = 3.8e6; Repeatable = 3.8e6; Low = 3.5e6; High = 4.1e6 }
            $previous = $base.Clone()
            $previous.ScoreRate = $previous.Rate = $previous.Repeatable = 4e6
            $plan.Estimate.Trial = @{ Kind = 'Add'; Count = 6; Base = $base; PreviousBase = $previous; Start = 12 }
            Set-BandwidthEstimatePhase $plan 12 EstimateAdd 6
            $candidate = $base.Clone()
            $candidate.ScoreRate = $candidate.Rate = $candidate.Repeatable = 5e6
            $candidate.High = 6e6
            Update-BandwidthEstimateTrial $plan 28 $candidate
            $plan.Count | Should -Be 6
            $plan.AcceptedCount | Should -Be 4
            $plan.Estimate.Trial.Remeasured | Should -BeTrue
            $next = $candidate.Clone()
            $next.Rate = $next.ScoreRate = $next.Repeatable = $Later
            Update-BandwidthEstimateTrial $plan 40 $next
            $plan.LastDecision.GainChecks.Count | Should -Be 2
            $plan.LastDecision.GainChecks[1].Reference.ScoreRate | Should -Be 4e6
            $plan.AcceptedCount | Should -Be $(if ($Outcome -eq 'accepts') { 6 } else { 4 })
        }
    }

    It 'retains both model-directed checks and skips the sink comparison for payload measurements' {
        InModuleScope Network-Tools {
            $plan = New-BandwidthStreamPlan -Maximum 8
            $null = Update-BandwidthEstimatePlan $plan 0 -Ready $false
            $base = @{ Metric = 'Payload'; Rate = 1e6; ScoreRate = 1e6; Repeatable = 0.9e6; High = 1.3e6; Low = 0.8e6 }
            $candidate = $base.Clone()
            $plan.Estimate.Trial = @{ Kind = 'ModelFeedback'; Count = 4; Base = $base; Start = 0 }
            Set-BandwidthEstimatePhase $plan 0 EstimateAdd 4
            Update-BandwidthEstimateTrial $plan 15 $candidate
            $plan.Estimate.Trial.Remeasured | Should -BeTrue
            $better = $candidate.Clone()
            foreach ($key in 'Rate','ScoreRate','Repeatable') { $better[$key] = 1.2e6 }
            Update-BandwidthEstimateTrial $plan 28 $better
            $plan.LastDecision.Result | Should -Be 'Accepted'
            $checks = $plan.LastDecision.GainChecks
            $checks.Count | Should -Be 2
            $checks[0].Failed | Should -Be @('Mean','Repeatable','Payload')
            $checks[0].SinkMargin | Should -BeNullOrEmpty
            $checks[0].RepeatableReference | Should -Be 1e6
            $checks[1].Failed.Count | Should -Be 0
        }
    }
}
Describe 'Stream budget regressions' {
    It 'transfers slots when the other direction needs more, including an odd remaining budget' {
        InModuleScope Network-Tools {
            $peer = @{ Pumps = @(1..6); Sinks = @(1,2); PeerId = 'b'; Direction = 'Both'; RemoteStreamLimit = 128
                RemoteStats = @{ StreamLimit = 6; StreamWant = 2 }; Plan = (New-BandwidthStreamPlan) }
            $state = @{ MaxStreams = 128; MaxPerPeer = 128; Direction = 'Both'; InstanceId = 'a'; Peers = @($peer) }
            Get-BandwidthTestPumpLimit $state $peer | Should -Be 6
            $peer.RemoteStats.StreamWant = 6
            Get-BandwidthTestPumpLimit $state $peer | Should -Be 4
            $peer.Pumps = @(1..4)
            $peer.Sinks = @(1..3)
            $peer.RemoteStats.StreamLimit = 4
            Get-BandwidthTestPumpLimit $state $peer | Should -Be 4
            $state.InstanceId = 'c'
            Get-BandwidthTestPumpLimit $state $peer | Should -Be 3
        }
    }

    It 'retests one slot for a waiting sender and keeps <Expected> streams at <Delivery> bit/s' -ForEach @(
        @{ Delivery = 8e6; Expected = 2 }, @{ Delivery = 5e6; Expected = 3 }
    ) {
        InModuleScope Network-Tools -Parameters @{ Delivery = $Delivery; Expected = $Expected } {
            param ($Delivery, $Expected)
            $plan = New-BandwidthStreamPlan -Maximum 5
            $null = Update-BandwidthEstimatePlan $plan 0 -Ready $false
            $rate = @{ Metric = 'Payload'; Rate = 8e6; ScoreRate = 8e6; Repeatable = 8e6; Low = 8e6; High = 8e6; Variation = 0 }
            $prior = $rate.Clone()
            foreach ($field in 'Rate','ScoreRate','Repeatable','Low','High') { $prior[$field] = 24e6 }
            $plan.Estimate.Trial = @{ Kind = 'Add'; Count = 3; Base = $prior; Candidate = $prior }
            $plan.Count = 3
            Complete-BandwidthEstimateTrial $plan 20 Accepted AddGain $prior
            $plan.Maximum = 3
            Update-BandwidthEstimateSteady $plan 40 $rate 3
            $plan.Estimate.Trial | Should -BeNullOrEmpty
            $peer = @{ Plan = $plan; Pumps = @(1..3); Sinks = @(1,2); Direction = 'Both'; PeerId = 'b'
                RemoteStats = @{ StreamWant = 4; PairBudget = 5 } }
            $state = @{ Peers = @($peer); MaxStreams = 5; MaxPerPeer = 5; Direction = 'Both'; InstanceId = 'a' }
            Get-BandwidthTestPumpLimit $state $peer | Should -Be 3
            Update-BandwidthEstimateSteady $plan 52 $rate 3
            $plan.Count | Should -Be 2
            $plan.AcceptedCount | Should -Be 3
            $plan.Estimate.Trial.Target | Should -Be 8e6
            $delivered = $rate.Clone()
            foreach ($field in 'Rate','ScoreRate','Repeatable','Low','High') { $delivered[$field] = $Delivery }
            Update-BandwidthEstimateTrial $plan 70 $delivered
            $plan.AcceptedCount | Should -Be $Expected
            $plan.Count | Should -Be $Expected
            if ($Expected -eq 2) {
                $plan.Estimate.MarginalRate = 4e6
                Update-BandwidthEstimateSteady $plan 110 $rate 2
                $plan.StreamWant | Should -Be 2
                $plan.Estimate.Trial | Should -BeNullOrEmpty
                Update-BandwidthEstimateSteady $plan 125 $prior 2
                $plan.Estimate.Yielded | Should -BeNullOrEmpty
                $plan.StreamWant | Should -Be 2
            }
        }
    }

    It 'trims at the configured maximum when the next upward trial has no available slot' {
        InModuleScope Network-Tools {
            $plan = New-BandwidthStreamPlan -Maximum 8
            $plan.Count = $plan.AcceptedCount = 8
            $null = Update-BandwidthEstimatePlan $plan 0 -Ready $false
            $plan.Estimate.MarginalRate = 10e6
            $plan.EstimatePaths = @{}
            foreach ($id in 1..8) {
                $plan.EstimatePaths[$id] = @{ Time = 20; Window = 1MB; Rtt = 0.002; Mss = 1440; Retransmitted = 0 }
            }
            foreach ($time in 10..20) {
                Update-BandwidthEstimateLoss $plan $time @{ Time = $time; Expected = 1000 * $time; Received = 1000 * $time }
            }
            $rate = @{ Metric = 'Payload'; Rate = 88e6; ScoreRate = 88e6; Repeatable = 88e6; Low = 88e6; High = 88e6 }
            Update-BandwidthEstimateSteady $plan 20 $rate 8
            $plan.Estimate.Model.CanShed | Should -BeTrue
            $plan.Estimate.Trial.Kind | Should -Be 'Shed'
            $plan.Count | Should -Be 7
            $plan.Mode | Should -Be 'Steady'
        }
    }

    It 'predicts one gradual reduction from a measured plateau and restores a failed shed' {
        InModuleScope Network-Tools {
            $plan = New-BandwidthStreamPlan -Maximum 8
            $plan.Count = $plan.AcceptedCount = 6
            $null = Update-BandwidthEstimatePlan $plan 0 -Ready $false
            $rate = @{ Metric = 'Payload'; Rate = 60e6; ScoreRate = 60e6; Repeatable = 60e6; Low = 60e6; High = 60e6 }
            $plan.Estimate.Trial = @{ Kind = 'Add'; Count = 8; Base = $rate; Candidate = $rate }
            Complete-BandwidthEstimateTrial $plan 20 Rejected AddGain $rate
            Update-BandwidthEstimateSteady $plan 60 $rate 6
            $plan.Count | Should -Be 6
            Update-BandwidthEstimateSteady $plan 81 $rate 6
            $plan.Count | Should -Be 5
            $plan.Mode | Should -Be 'Steady'
            $lower = $rate.Clone()
            foreach ($field in 'Rate','ScoreRate','Repeatable','Low','High') { $lower[$field] = 50e6 }
            Update-BandwidthEstimateTrial $plan 96 $lower
            Update-BandwidthEstimateSteady $plan 111 $rate 6
            Update-BandwidthEstimateSteady $plan 360 $rate 6
            $plan.Count | Should -Be 6
            $plan.Estimate.ShedBlocked | Should -BeTrue
        }
    }

    It 'keeps a one-stream trim steady and <Outcome> after restoring the previous count' -ForEach @(
        @{ Restored = 100e6; Outcome = 'stays steady'; Mode = 'Steady' }
        @{ Restored = 90e6; Outcome = 'resumes adaptation'; Mode = 'Adapt' }
    ) {
        InModuleScope Network-Tools -Parameters @{ Restored = $Restored; Mode = $Mode } {
            param ($Restored, $Mode)
            $plan = New-BandwidthStreamPlan -Maximum 16
            $plan.Count = $plan.AcceptedCount = 8
            $null = Update-BandwidthEstimatePlan $plan 0 -Ready $false
            $base = @{ Metric = 'Payload'; Rate = 100e6; ScoreRate = 100e6; Repeatable = 100e6
                Low = 99e6; High = 101e6; Variation = 2e6 }
            $plan.Estimate.Refine = $true
            $plan.Estimate.PeakPerFlow = 25e6
            Update-BandwidthEstimateSteady $plan 20 $base 8
            $plan.Count | Should -Be 7
            $plan.Mode | Should -Be 'Steady'
            $candidate = $base.Clone()
            foreach ($field in 'Rate','ScoreRate','Repeatable','Low','High') { $candidate[$field] = 80e6 }
            Update-BandwidthEstimateTrial $plan 36 $candidate
            $plan.Count | Should -Be 8
            $plan.Mode | Should -Be 'Steady'
            $plan.Phase | Should -Be 'EstimateRestore'
            $plan.VerifiedSteady | Should -BeFalse
            $delivery = $base.Clone()
            foreach ($field in 'Rate','ScoreRate','Repeatable','Low','High') { $delivery[$field] = $Restored }
            Update-BandwidthEstimateSteady $plan 52 $delivery 8
            $plan.Count | Should -Be 8
            $plan.Mode | Should -Be $Mode
            $plan.VerifiedSteady | Should -Be ($Mode -eq 'Steady')
            $plan.Estimate.ShedBlocked | Should -Be ($Mode -eq 'Steady')
        }
    }

    It 'advertises a warranted trial beyond the available slots without starting that trial' {
        InModuleScope Network-Tools {
            $plan = New-BandwidthStreamPlan -Maximum 8
            $null = Update-BandwidthEstimatePlan $plan 0 -Ready $false
            $plan.Maximum = 2
            $plan.Estimate.MarginalRate = 10e6
            $result = @{ Metric = 'Payload'; Rate = 20e6; ScoreRate = 20e6; Repeatable = 20e6; Low = 20e6; High = 20e6 }
            Update-BandwidthEstimateSteady $plan 30 $result 2
            $plan.Count | Should -Be 2
            $plan.Estimate.Trial | Should -BeNullOrEmpty
            $plan.StreamWant | Should -Be 4
            $plan.Maximum = 4
            Update-BandwidthEstimateSteady $plan 32 $result 2
            $plan.Count | Should -Be 4
        }
    }

    It 'keeps both directions active when a spare slot is tied and the bidirectional peer sorts <Order>' -ForEach @(
        @{ Order = 'first'; PairName = 'a' }, @{ Order = 'last'; PairName = 'z' }
    ) {
        InModuleScope Network-Tools -Parameters @{ PairName = $PairName } {
            param ($PairName)
            $both = @{ Name = $PairName; Up = $true; Direction = 'Both'; RemoteStreamWant = 1
                Plan = (New-BandwidthStreamPlan -Fixed 2) }
            $receiver = @{ Name = 'm'; Up = $true; Direction = 'Receive'; RemoteStreamWant = 0
                Plan = (New-BandwidthStreamPlan -Fixed 2) }
            $state = @{ Direction = 'Both'; Peers = @($both,$receiver); MaxStreams = 3; MaxPerPeer = 2 }
            Update-BandwidthTestBudgetShares $state
            $both.PairBudget | Should -Be 2
            $receiver.PairBudget | Should -Be 1
        }
    }

    It 'gives a late peer capacity and lets the remaining peer reuse it after disconnect' {
        InModuleScope Network-Tools {
            $holder = @{ Up = $true; PeerId = 'a'; Name = 'first'; Pumps = @(1..6); Sinks = @(1,2)
                Direction = 'Both'; Plan = (New-BandwidthStreamPlan -Fixed 6); RemoteStreamWant = 2 }
            $late = @{ Up = $true; PeerId = 'b'; Name = 'second'; Pumps = @(); Sinks = @()
                Direction = 'Both'; Plan = (New-BandwidthStreamPlan -Fixed 2); RemoteStreamWant = 2 }
            $state = @{ MaxStreams = 8; MaxPerPeer = 8; Direction = 'Both'; Peers = @($holder,$late) }
            Update-BandwidthTestBudgetShares $state
            $holder.PairBudget | Should -Be 4
            $late.PairBudget | Should -Be 4
            $late.Up = $false
            Update-BandwidthTestBudgetShares $state
            $holder.PairBudget | Should -Be 8
        }
    }

    It 'starts fixed streams between measurement ticks and stops at the available budget' {
        InModuleScope Network-Tools {
            Mock Update-BandwidthTestConnect {}
            Mock Update-BandwidthTestControlChannel {}
            Mock New-BandwidthTestTcpPump {
                $pump = [pscustomobject]@{ State = 'Connecting' }
                $pump | Add-Member ScriptMethod Start {}
                return $pump
            }
            $peer = @{ Up = $true; PeerId = 'remote'; PeerToken = 1; PeerKey = 2; Direction = 'Receive'
                Plan = (New-BandwidthStreamPlan -Maximum 128 -Fixed 128); DataHello = @{}; NextFlowId = 0
                Channels = @(@{ Hello = @{ id = 'remote' }; Channel = @{ Closed = $false }; Token = 1; Key = 2 })
                Sinks = @(); Pumps = [Collections.Generic.List[object]]::new() }
            $state = @{ Direction = 'Send'; MaxStreams = 128; MaxPerPeer = 128; Peers = @($peer) }
            Set-BandwidthTestPumpCount $state $peer 128 0
            $peer.Pumps.Count | Should -Be 16
            foreach ($i in 1..7) { Update-BandwidthTestPeer $state $peer ($i / 100.0) }
            $peer.Pumps.Count | Should -Be 128
            $peer.RampPending | Should -BeFalse
            $peer.Pumps.Clear()
            $peer.RemoteStreamLimit = 35
            Set-BandwidthTestPumpCount $state $peer 128 1
            foreach ($i in 1..7) { Update-BandwidthTestPeer $state $peer (1 + $i / 100.0) }
            $peer.Pumps.Count | Should -Be 35
            $peer.RampPending | Should -BeFalse
        }
    }

    It 'keeps working legacy streams and spaces retries after a silent refusal' {
        InModuleScope Network-Tools {
            Mock New-BandwidthTestTcpPump {
                $pump = [pscustomobject]@{ State = 'Up' }
                $pump | Add-Member ScriptMethod Start {}
                $pump | Add-Member ScriptMethod Dispose {}
                return $pump
            }
            $peer = @{ Up = $true; Plan = (New-BandwidthStreamPlan -Fixed 3); DataHello = @{}; NextFlowId = 0
                Sinks = @(); Pumps = [Collections.Generic.List[object]]::new() }
            $state = @{ Direction = 'Send'; MaxStreams = 3; MaxPerPeer = 3; Peers = @($peer) }
            Set-BandwidthTestPumpCount $state $peer 3 0
            $first = $peer.Pumps[0]
            foreach ($failureTime in 1,7) {
                $peer.Pumps[2].State = 'Failed'
                Set-BandwidthTestPumpCount $state $peer 3 $failureTime
                foreach ($second in ($failureTime + 1)..([int]$peer.LegacyRetryAt - 1)) {
                    Set-BandwidthTestPumpCount $state $peer 3 $second
                    $peer.Pumps.Count | Should -Be 2
                }
                Set-BandwidthTestPumpCount $state $peer 3 $peer.LegacyRetryAt
                $peer.Pumps.Count | Should -Be 3
                $peer.Pumps[0] | Should -Be $first
            }
            $peer.LegacyRetryAt | Should -Be 17
        }
    }

    It 'records a zero budget once and lets a measuring peer start its steady window' {
        InModuleScope Network-Tools {
            $peer = @{ Name = 'west'; Up = $true; PairBudget = 0; Pumps = @(); Sinks = @()
                Plan = (New-BandwidthStreamPlan); TcpTxCounter = @{ Value = 500 } }
            $active = @{ Name = 'active'; Up = $true; Pumps = @(1,2); Sinks = @(); Plan = (New-BandwidthStreamPlan)
                TcpTxCounter = @{ Value = 100 }; RemoteStats = @{ Time = 5; TcpMeasurement = @{ Streams = 2 } } }
            $state = @{ Peers = @($active,$peer); MaxStreams = 2; MaxPerPeer = 2; Clock = [Diagnostics.Stopwatch]::StartNew()
                Events = [Collections.Generic.List[object]]::new(); RunWindow = (New-BandwidthTestRunWindow 10) }
            Set-BandwidthTestPlanLimit $peer.Plan 0 4
            Set-BandwidthTestPumpCount $state $peer 0 4
            Set-BandwidthTestPumpCount $state $peer 0 5
            $state.Events.Text | Should -Be 'west waiting for an outbound stream slot'
            $active.Plan.VerifiedSteady = $true
            Add-BandwidthTestRunSample $state 4.9 5 @{ active = (New-BandwidthTestSample -Dt 0.1) }
            $state.RunWindow.Begin | Should -Be 5
        }
    }

    It 'backs off an interrupted add and keeps its measurement history' {
        InModuleScope Network-Tools {
            $plan = New-BandwidthStreamPlan -Maximum 8
            $null = Update-BandwidthEstimatePlan $plan 0 -Ready $false
            $plan.Estimate.History.Add(@{ Time = 10; Repeatable = 90e6 })
            $plan.Estimate.Trial = @{ Kind = 'Add'; Count = 6; Base = @{ ScoreRate = 90e6 } }
            $plan.AcceptedCount = 4
            $plan.Count = 6
            Set-BandwidthTestPlanLimit $plan 4 60
            $plan.Count | Should -Be 4
            $plan.Estimate.Trial | Should -BeNullOrEmpty
            $plan.NextTrial | Should -BeGreaterOrEqual 80
            $plan.Estimate.History.Count | Should -Be 1
        }
    }

    It 'keeps queued control traffic and delivers the latest capacity refusal' {
        InModuleScope Network-Tools {
            $engine = Initialize-BandwidthTestEngine
            $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
            $client = [Net.Sockets.TcpClient]::new()
            try {
                $listener.Start()
                $client.Connect($listener.LocalEndpoint)
                $client.ReceiveTimeout = 3000
                $channel = $engine.ControlChannel::new($listener.AcceptSocket())
                $channel.Send('hello') | Should -BeTrue
                foreach ($id in 1..32) { [void]$channel.SendRefusal("refused $id") }
                $channel.Send('stats') | Should -BeTrue
                foreach ($id in 1..14) { $channel.Send("report $id") | Should -BeTrue }
                $channel.Send('queue is full') | Should -BeFalse
                $channel.Closed | Should -BeFalse
                $channel.Start()
                $reader = [IO.StreamReader]::new($client.GetStream())
                $reader.ReadLine() | Should -Be 'hello'
                $reader.ReadLine() | Should -Be 'stats'
                foreach ($id in 1..14) { $reader.ReadLine() | Should -Be "report $id" }
                $reader.ReadLine() | Should -Be 'refused 32'
                $channel.Send('resumed') | Should -BeTrue
                $reader.ReadLine() | Should -Be 'resumed'
                $channel.Closed | Should -BeFalse
            } finally {
                if ($channel) { $channel.Dispose() }
                $client.Dispose()
                $listener.Stop()
            }
        }
    }

    It 'selects reopened capacity by receiver time within the current session' {
        InModuleScope Network-Tools {
            $primary = @{ Hello = @{ id = 'peer' }; Key = 7; Token = 8; Channel = @{ Closed = $false }
                RemoteStats = @{ Time = 42.2; GoodputTime = 700; StreamLimit = 2 } }
            $backup = $primary.Clone()
            $backup.RemoteStats = @{ Time = 42.1; GoodputTime = 900; StreamLimit = 4 }
            $oldSession = $backup.Clone()
            $oldSession.Token = 11
            $oldSession.RemoteStats = @{ Time = 42.3; GoodputTime = 1200; StreamLimit = 1 }
            $peer = @{ Channels = @($primary, $backup, $oldSession); PeerId = 'peer'; PeerKey = 7; PeerToken = 8 }
            (Get-BandwidthTestLatestReport $peer $primary).StreamLimit | Should -Be 4
            $backup.Channel = @{ Closed = $true }
            (Get-BandwidthTestLatestReport $peer $primary).StreamLimit | Should -Be 2
        }
    }

    It 'keeps count transitions across <ReadPattern> control reads' -ForEach @(
        @{ ReadPattern = 'separate' }, @{ ReadPattern = 'batched' }, @{ ReadPattern = 'two channels' }
    ) {
        InModuleScope Network-Tools -Parameters @{ Layout = $ReadPattern } {
            param ($Layout)
            Mock Update-BandwidthTestConnect {}
            $channels = @(foreach ($n in 0,1) {
                $channel = [pscustomobject]@{ Closed = $false; Lines = @() }
                $channel | Add-Member ScriptMethod ReadLines { $lines = $this.Lines; $this.Lines = @(); return $lines }
                @{ Hello = @{ id = 'peer' }; Key = 7; Token = 8; Channel = $channel; Preferred = ($n -eq 0) }
            })
            $peer = @{ Up = $true; PeerId = 'peer'; PeerKey = 7; PeerToken = 8; Channels = $channels; Sinks = @() }
            $state = @{ Direction = 'Receive' }
            $lines = @(foreach ($i in 0..2) {
                @{ type = 'stats'; sent = 0; exp = 0; rcv = 0; pps = 0; tcp_rx = 10 + $i; tcp_us = 1000000 + $i * 100000
                    tcp_streams = @(2,1,2)[$i]; tcp_echo = 1; tcp_id = 1; tcp_bytes = 5 + $i } | ConvertTo-Json -Compress
            })
            $channels[0].Channel.Lines = @($lines[0])
            Update-BandwidthTestPeer $state $peer 1
            if ($Layout -eq 'batched') {
                $channels[0].Channel.Lines = $lines[1..2]
            } else {
                $channels[1].Channel.Lines = @($lines[1])
                if ($Layout -eq 'separate') { Update-BandwidthTestPeer $state $peer 1.1 }
                $channels[0].Channel.Lines = @($lines[2])
            }
            Update-BandwidthTestPeer $state $peer 1.2
            $peer.RemoteStats.TcpMeasurement.Epoch | Should -Be 1.2
        }
    }

    It 'keeps a continuous receiver sample when reports alternate channels and starts a new epoch after a gap' {
        InModuleScope Network-Tools {
            Mock Update-BandwidthTestConnect {}
            Mock Update-BandwidthTestControlChannel {}
            $primary = @{ Hello = @{ id = 'peer' }; Key = 7; Token = 8; Preferred = $true; Channel = @{ Closed = $false } }
            $backup = $primary.Clone()
            $backup.Preferred = $false
            $peer = @{ Up = $true; PeerId = 'peer'; PeerKey = 7; PeerToken = 8; Channels = @($primary,$backup); Sinks = @() }
            $state = @{ Direction = 'Receive' }
            foreach ($i in 10,11,12,32) {
                $channel = if ($i % 2) { $backup } else { $primary }
                $channel.RemoteStats = @{ Time = $i / 10.0; GoodputTime = $i * 100000
                    TcpMeasurement = @{ Time = $i / 10.0; Mark = 1; Focus = 2; Streams = 2; Bytes = $i * 20; Flow = $i * 10 } }
                Update-BandwidthTestPeer $state $peer ($i / 10.0)
                $peer.RemoteStats.GoodputTime | Should -Be ($i * 100000)
                $peer.RemoteStats.TcpMeasurement.Epoch | Should -Be $(if ($i -eq 32) { 3.2 } else { 1.0 })
            }
        }
    }

    It 'has a fresh retransmission delta for every flow at <Count> streams' -TestCases @(
        @{ Count = 128 }, @{ Count = 256 }
    ) {
        param ($Count)
        InModuleScope Network-Tools -Parameters @{ N = $Count } {
            param ($N)
            $plan = New-BandwidthStreamPlan -Maximum $N
            $plan.Count = $N
            $paths = foreach ($id in 1..$N) {
                $flow = [pscustomobject]@{ State = 'Up'; Id = $id; Counter = 0L }
                $flow | Add-Member ScriptMethod ReadPath {
                    @{ RttSeconds = 0.02; Mss = 1460; EffectiveWindowBytes = 65536; ReceiveWindowBytes = 65536
                        CongestionBytes = 65536; RetransmittedBytes = $this.Counter; InRecovery = $false }
                }
                $flow
            }
            $peer = @{ Plan = $plan; Pumps = $paths }
            foreach ($i in 0..30) { Update-BandwidthEstimatePaths $peer ($i * 0.22) }
            $plan.EstimatePaths.Count | Should -Be $N
            @($plan.EstimatePaths.Values | Where-Object { $null -eq $_.Retransmitted -or 6.6 - $_.Time -gt 2.5 }).Count | Should -Be 0
            $paths[-1].Counter = 8000
            $hit = foreach ($i in 31..42) {
                Update-BandwidthEstimatePaths $peer ($i * 0.22)
                if ($plan.EstimatePaths[$N].Retransmitted -gt 0) { $true }
            }
            @($hit).Count | Should -BeGreaterThan 0
        }
    }
}

Describe 'Bandwidth test settings' {
    It 'parses rates in bits per second with SI prefixes' {
        InModuleScope Network-Tools {
            ConvertFrom-BandwidthTestRate '1.5G' | Should -Be 1.5e9
            ConvertFrom-BandwidthTestRate '500k' | Should -Be 500000
            ConvertFrom-BandwidthTestRate '100Mbps' | Should -Be 1e8
            ConvertFrom-BandwidthTestRate 2000 | Should -Be 2000
        }
    }

    It 'rejects byte units, junk and zero' {
        InModuleScope Network-Tools {
            { ConvertFrom-BandwidthTestRate '100MB' } | Should -Throw '*bits per second*'
            { ConvertFrom-BandwidthTestRate 'fast' } | Should -Throw
            { ConvertFrom-BandwidthTestRate 0 } | Should -Throw
        }
    }

    It 'parses peers with and without ports, including IPv6' {
        InModuleScope Network-Tools {
            $plain = ConvertTo-BandwidthTestEndpoint 'host-b' 5301
            $plain.Host | Should -Be 'host-b'
            $plain.Port | Should -Be 5301
            (ConvertTo-BandwidthTestEndpoint '10.0.0.2:5302' 5301).Port | Should -Be 5302
            $v6 = ConvertTo-BandwidthTestEndpoint '[fe80::1]:5303' 5301
            $v6.Host | Should -Be 'fe80::1'
            $v6.Port | Should -Be 5303
            (ConvertTo-BandwidthTestEndpoint 'fe80::1' 5301).Host | Should -Be 'fe80::1'
            { ConvertTo-BandwidthTestEndpoint 'host:99999' 5301 } | Should -Throw
        }
    }

    It 'validates positive values for -<Option>' -TestCases @(
        @{ Option = 'Streams' }
        @{ Option = 'MaxStreams' }
        @{ Option = 'MaxPerPeer' }
    ) {
        param ($Option)
        $limit = @{ $Option = 0 }
        { Invoke-BandwidthTest -Peer 127.0.0.1 -LocalAddress 'invalid' -NoDisplay -NoPlot @limit } |
            Should -Throw "*$Option*"
    }

    It 'rejects a multicast address that is not a group before opening anything' {
        { Invoke-BandwidthTest -Multicast 10.0.0.1 -NoDisplay -Duration 1 } | Should -Throw '*multicast group*'
    }

    It 'allows 32 distinct peers and rejects a 33rd before resolving any names' {
        InModuleScope Network-Tools {
            Mock Resolve-BandwidthTestAddress { throw 'Reached peer resolution' }
            $names = (1..32 | ForEach-Object { "peer$_" }) -join ','
            { Invoke-BandwidthTest -Peer $names,'peer1:5302' -NoPlot -NoDisplay } |
                Should -Throw '*at most 32 distinct peers*'
            Should -Invoke Resolve-BandwidthTestAddress -Times 0 -Exactly
            { Invoke-BandwidthTest -Peer $names,'PEER1:5301' -NoPlot -NoDisplay } |
                Should -Throw '*Reached peer resolution*'
        }
    }
}

Describe 'Bandwidth test buckets' {
    It 'recovers the transferred bytes and probe counts in both directions from a partial CSV bucket' {
        InModuleScope Network-Tools {
            $aggregate = New-BandwidthTestAggregator 1
            $first = New-BandwidthTestSample -Dt 0.125 -InBytes 301 -OutBytes 77 -InExpected 8 -InReceived 7 -OutExpected 3 -OutReceived 3
            $second = New-BandwidthTestSample -Dt 0.375 -InBytes 710 -OutBytes 1220 -InExpected 2 -InReceived 2 -OutExpected 9 -OutReceived 7
            $null = Add-BandwidthTestSample $aggregate 'peer' 100 $first
            $null = Add-BandwidthTestSample $aggregate 'peer' 100.125 $second
            $row = @(Complete-BandwidthTestAggregator $aggregate)[0]
            $csv = ConvertFrom-Csv -InputObject @($script:BandwidthTestCsvHeader, (ConvertTo-BandwidthTestCsvLine $row))
            [double]$csv.IntervalSeconds | Should -Be 0.5
            ([double]$csv.InBpsAvg * [double]$csv.IntervalSeconds / 8) | Should -Be 1011
            ([double]$csv.OutBpsAvg * [double]$csv.IntervalSeconds / 8) | Should -Be 1297
            $csv.InPackets | Should -Be '10'
            $csv.InLost | Should -Be '1'
            $csv.OutPackets | Should -Be '12'
            $csv.OutLost | Should -Be '2'
        }
    }

    It 'reports min, average and max over the samples in each bucket' {
        InModuleScope Network-Tools {
            $aggregator = New-BandwidthTestAggregator 1
            $rows = @()
            for ($i = 0; $i -lt 10; $i++) {
                $sample = New-BandwidthTestSample -Dt 0.1 -InBytes (1000 * ($i % 2 + 1)) -OutBytes 500 -InExpected 10 -InReceived $(if ($i -eq 3) { 8 } else { 10 }) -OutExpected 10 -OutReceived 10
                $rows += Add-BandwidthTestSample -Aggregator $aggregator -Entity 'b' -Time (100 + $i * 0.1) -Sample $sample
            }
            $rows.Count | Should -Be 0
            $rows = @(Complete-BandwidthTestAggregator $aggregator)
            $rows.Count | Should -Be 1
            $row = $rows[0]
            $row.Time | Should -Be 100
            $row.InMin | Should -Be 80000
            $row.InMax | Should -Be 160000
            [Math]::Round($row.InAvg) | Should -Be 120000
            [Math]::Round($row.OutAvg) | Should -Be 40000
            $row.InLossMax | Should -Be 20
            $row.InLossMin | Should -Be 0
            $row.InLossAvg | Should -Be 2
            $row.InLost | Should -Be 2
            $row.OutLossAvg | Should -Be 0
        }
    }

    It 'completes a bucket when a sample lands in the next one' {
        InModuleScope Network-Tools {
            $aggregator = New-BandwidthTestAggregator 5
            $first = Add-BandwidthTestSample -Aggregator $aggregator -Entity 'b' -Time 1003 -Sample (New-BandwidthTestSample -Dt 1 -InBytes 100)
            $second = Add-BandwidthTestSample -Aggregator $aggregator -Entity 'b' -Time 1005 -Sample (New-BandwidthTestSample -Dt 1 -InBytes 100)
            $first.Count | Should -Be 0
            $second.Count | Should -Be 1
            $second[0].Time | Should -Be 1000
            $second[0].Seconds | Should -Be 1
        }
    }

    It 'leaves loss empty when nothing was expected and out empty when unknown' {
        InModuleScope Network-Tools {
            $aggregator = New-BandwidthTestAggregator 1
            [void](Add-BandwidthTestSample -Aggregator $aggregator -Entity 'b' -Time 50 -Sample (New-BandwidthTestSample -Dt 0.5 -InBytes 100 -OutBytes $null))
            $row = @(Complete-BandwidthTestAggregator $aggregator)[0]
            $row.InLossAvg | Should -BeNullOrEmpty
            $row.OutAvg | Should -BeNullOrEmpty
            $row.OutLossAvg | Should -BeNullOrEmpty
        }
    }

    It 'weights RTT by the number of packets measured and keeps the extrema' {
        InModuleScope Network-Tools {
            $aggregator = New-BandwidthTestAggregator 1
            $first = New-BandwidthTestSample -Dt 0.1 -Timing @{ RttCount = 1; RttSumMs = 1; RttMsMin = 1; RttMsMax = 1; InJitterMs = 0.1 }
            $second = New-BandwidthTestSample -Dt 0.1 -Timing @{ RttCount = 3; RttSumMs = 9; RttMsMin = 2; RttMsMax = 4; InJitterMs = 0.3 }
            [void](Add-BandwidthTestSample $aggregator 'peer' 100 $first)
            [void](Add-BandwidthTestSample $aggregator 'peer' 100.1 $second)
            $row = @(Complete-BandwidthTestAggregator $aggregator)[0]
            $row.RttMsMin | Should -Be 1
            $row.RttMsAvg | Should -Be 2.5
            $row.RttMsMax | Should -Be 4
            [Math]::Round($row.InJitterMs, 3) | Should -Be 0.2
            $row.OutJitterMs | Should -BeNullOrEmpty
        }
    }

    It 'credits packets arriving after the send report has already advanced' {
        InModuleScope Network-Tools {
            $aggregator = New-BandwidthTestAggregator 1
            [void](Add-BandwidthTestSample $aggregator 'peer' 100 (New-BandwidthTestSample -Dt 0.1 -InExpected 10 -InReceived 5 -OutExpected 10 -OutReceived 5))
            [void](Add-BandwidthTestSample $aggregator 'peer' 100.1 (New-BandwidthTestSample -Dt 0.1 -InExpected 0 -InReceived 5 -OutExpected 0 -OutReceived 5))
            $row = @(Complete-BandwidthTestAggregator $aggregator)[0]
            $row.InLost | Should -Be 0
            $row.OutLost | Should -Be 0
        }
    }
}

Describe 'Bandwidth test stream count' {
    It 'uses the estimate on captured ingress and keeps fixed counts pinned' {
        InModuleScope Network-Tools {
            $plan = New-BandwidthStreamPlan
            $fixed = New-BandwidthStreamPlan -Fixed 3
            Update-BandwidthStreamPlan $fixed 0 -FlowIds (1..3) | Should -Be 3
            $fixed.Estimate | Should -BeNullOrEmpty
            for ($i = 0; $i -le 120; $i++) {
                $t = $i / 4.0
                $report = @{ Mark = $plan.Mark; Focus = 1; Streams = 2; Time = $t; Epoch = 1
                    Bytes = $i * 10000; Flow = $i * 5000; NetworkMetric = 'IP/1'
                    NetworkBytes = $i * 12000; SinkBytes = $i * 11000 }
                $null = Update-BandwidthStreamPlan $plan $t $report -FlowIds (1,2)
            }
            $plan.Estimate.Sustained | Should -Be 384000
            $plan.VerifiedSteady | Should -BeTrue
            $plan.CaptureFallback | Should -BeFalse
        }
    }

    It 'samples initial delivery over the same receiver interval with and without capture' {
        InModuleScope Network-Tools {
            $packet = New-BandwidthStreamPlan
            $payload = New-BandwidthStreamPlan
            for ($i = 0; $i -le 20; $i++) {
                $now = $i / 4.0
                $report = @{ Time = $now; Epoch = 0; Mark = if ($now -ge $payload.MeasureAfter) { $payload.Mark } else { 0 }
                    Streams = 2; Focus = 1
                    Bytes = $i * 10000; Flow = $i * 5000 }
                $null = Update-BandwidthStreamPlan $payload $now $report -FlowIds (1,2)
                $captured = $report + @{ NetworkMetric = 'Link/1'; NetworkBytes = $i * 12000; SinkBytes = $i * 11000 }
                $captured.Mark = if ($now -ge $packet.MeasureAfter) { $packet.Mark } else { 0 }
                $null = Update-BandwidthStreamPlan $packet $now $captured -FlowIds (1,2)
            }
            $payload.Estimate.StartupHint | Should -Be 320000
            $packet.Estimate.StartupHint | Should -Be 384000
            $payload.Estimate.HintTime | Should -Be $packet.Estimate.HintTime
        }
    }

    It 'returns a temporary estimate count to the incumbent when only payload remains available' {
        InModuleScope Network-Tools {
            $plan = New-BandwidthStreamPlan
            $null = Update-BandwidthStreamPlan $plan 0 -FlowIds (1,2)
            Set-BandwidthEstimatePhase $plan 1 'EstimateAdd' 4
            $null = Update-BandwidthStreamPlan $plan 1 -FlowIds (1..4)
            $report = @{ Mark = $plan.Mark; Focus = $plan.Focus; Streams = 4; Time = 3; Bytes = 8000; Flow = 2000 }
            Update-BandwidthStreamPlan $plan 3 $report -FlowIds (1..4) | Should -Be 4
            Update-BandwidthStreamPlan $plan 4.5 $report -FlowIds (1..4) | Should -Be 4
            $report.Time = 4.5
            Update-BandwidthStreamPlan $plan 4.5 $report -FlowIds (1..4) | Should -Be 2
            $plan.Mark | Should -BeGreaterThan $report.Mark
            $plan.CaptureFallback | Should -BeTrue
            $plan.Estimate.History.Count | Should -Be 0
            $plan.VerifiedSteady | Should -BeFalse
            $plan.Phase | Should -Be 'EstimateObserve'
            $flowBytes = 95000
            for ($i = 20; $i -le 105; $i++) {
                $t = $i / 4.0
                $flowBytes += if ($plan.CalibrationRate -gt 0) { $plan.CalibrationRate / 4 } else { 5000 }
                $payload = @{ Mark = $plan.Mark; Focus = 1; Streams = 2; Time = $t; Epoch = 5
                    Bytes = 10000 * $i; Flow = $flowBytes }
                $null = Update-BandwidthStreamPlan $plan $t $payload -FlowIds (1,2)
            }
            $plan.ScoreMetric | Should -Be 'Payload'
            $plan.VerifiedSteady | Should -BeTrue
            $plan.Estimate.Sustained | Should -Be 320000
            $plan.NetworkScored | Should -BeFalse
            $plan.SteadyNetworkRate | Should -Be 0
        }
    }

    It 'starts negotiated plans at two and caps fixed plans at the maximum' {
        InModuleScope Network-Tools {
            (New-BandwidthStreamPlan).Count | Should -Be 2
            (New-BandwidthStreamPlan -Maximum 1).Count | Should -Be 1
            (New-BandwidthStreamPlan -Steering $false).Count | Should -Be 1
            (New-BandwidthStreamPlan -Fixed 3 -Maximum 4).Count | Should -Be 3
            (New-BandwidthStreamPlan -Fixed 3 -Maximum 1).Count | Should -Be 1
        }
    }

}
Describe 'Bandwidth test automatic short duration' {
    It 'selects the last connected interval when a peer leaves before the fallback window' {
        InModuleScope Network-Tools {
            $window = New-BandwidthTestRunWindow 10
            $plan = New-BandwidthStreamPlan
            $peer = @{ Name = 'peer'; Plan = $plan; Up = $true; TcpTxCounter = @{ Value = 100L } }
            $state = @{ RunWindow = $window; Peers = @($peer); ShowTotal = $false }
            foreach ($second in 1..31) {
                $peer.Up = $second -le 5
                $bytes = if ($peer.Up) { 250000 } else { 0 }
                Add-BandwidthTestRunSample $state ($second - 1) $second @{
                    peer = (New-BandwidthTestSample -Dt 1 -InBytes $bytes -OutBytes $bytes)
                } @{ peer = $peer.Up }
            }
            $window.Fallback | Should -BeTrue
            $window.Begin | Should -Be 1
            $window.End | Should -Be 5
            $summary = Get-BandwidthTestSummary $state
            $summary.Seconds | Should -Be 4
            $summary.OutAvgBps | Should -Be 2e6
        }
    }

    It 'counts only live samples for each peer inside a selected window' {
        InModuleScope Network-Tools {
            $window = New-BandwidthTestRunWindow 10
            $plan = New-BandwidthStreamPlan
            $plan.VerifiedSteady = $true
            $always = @{ Name = 'always'; Plan = $plan; Up = $true; TcpTxCounter = @{ Value = 100L }
                RemoteStats = @{ Time = 1.0; TcpMeasurement = @{ Streams = $plan.Count } } }
            $state = @{ RunWindow = $window; Peers = @($always); ShowTotal = $false }
            foreach ($tick in 1..101) {
                $sample = New-BandwidthTestSample -Dt 0.1 -InBytes 500 -OutBytes 1000
                Add-BandwidthTestRunSample $state (($tick - 1) / 10.0) ($tick / 10.0) @{ always = $sample; intermittent = $sample } @{
                    always = $true; intermittent = ($tick -ge 9 -and $tick -le 14)
                }
            }
            $result = Get-BandwidthTestSummary $state
            ($result | Where-Object Peer -eq 'always').Seconds | Should -Be 10
            $intermittent = $result | Where-Object Peer -eq 'intermittent'
            $intermittent.Seconds | Should -Be 0.6
            $intermittent.InAvgBps | Should -Be 40000
            $intermittent.OutAvgBps | Should -Be 80000
            $intermittent.InPeakBps | Should -Be 40000
            $intermittent.OutPeakBps | Should -Be 80000
        }
    }

    It 'reports a measured peak for an interval shorter than half a second' {
        InModuleScope Network-Tools {
            $peer = New-BandwidthTestView -Name 'peer'
            Add-BandwidthTestViewSample $peer (New-BandwidthTestSample -Dt 0.25 -InBytes 100 -OutBytes 300) -Count
            $summary = Get-BandwidthTestSummary @{ Views = @{ peer = $peer } }
            $summary.Seconds | Should -Be 0.2
            $summary.InPeakBps | Should -Be 3200
            $summary.OutPeakBps | Should -Be 9600
        }
    }

    It 'uses the stability deadline as an inclusive cutoff and keeps normal timers outside it' {
        InModuleScope Network-Tools {
            (New-BandwidthTestRunWindow 0) | Should -BeNullOrEmpty
            (New-BandwidthTestRunWindow 120) | Should -BeNullOrEmpty
            (New-BandwidthTestRunWindow 31) | Should -BeNullOrEmpty
            $window = New-BandwidthTestRunWindow 30
            Update-BandwidthTestRunWindow $window 100 $true $false
            Update-BandwidthTestRunWindow $window 130 $true $false
            $window.Begin | Should -Be 100
            $window.End | Should -Be 130
            $window.Fallback | Should -Be $true
        }
    }

    It 'starts an early window only after usable traffic and steady evidence' {
        InModuleScope Network-Tools {
            $window = New-BandwidthTestRunWindow 10
            Update-BandwidthTestRunWindow $window 2 $false $true
            $window.Begin | Should -BeNullOrEmpty
            Update-BandwidthTestRunWindow $window 5 $true $false
            $window.UsableAt | Should -Be 5
            Update-BandwidthTestRunWindow $window 9 $true $true
            $window.Begin | Should -Be 9
            $window.End | Should -Be 19
            $window.Fallback | Should -Be $false
        }
    }

    It 'keeps the 27-to-37 window after a late loss of steady evidence' {
        InModuleScope Network-Tools {
            $window = New-BandwidthTestRunWindow 10
            Update-BandwidthTestRunWindow $window 0 $true $false
            Update-BandwidthTestRunWindow $window 27 $true $true
            Update-BandwidthTestRunWindow $window 34 $true $false
            Update-BandwidthTestRunWindow $window 36 $true $true
            $window.Begin | Should -Be 27
            $window.End | Should -Be 37
            $window.Fallback | Should -Be $false
        }
    }

    It 'reports the sampled network rates in seconds 20 through 30 and warns once' {
        InModuleScope Network-Tools {
            $window = New-BandwidthTestRunWindow 10
            Update-BandwidthTestRunWindow $window 0 $true $false
            Update-BandwidthTestRunWindow $window 29.9 $true $false
            $window.Begin | Should -BeNullOrEmpty
            Update-BandwidthTestRunWindow $window 30 $true $false
            $window.Begin | Should -Be 20
            $window.End | Should -Be 30
            for ($second = 0; $second -lt 40; $second++) {
                $delivered = if ($second -ge 20 -and $second -lt 30) { 100 } else { 900 }
                Add-BandwidthTestRunFrame $window @{
                    Start = $second; End = $second + 1
                    Samples = @{ peer = (New-BandwidthTestSample -Dt 1 -InBytes $delivered -OutBytes 9999) }
                }
            }
            $summary = Get-BandwidthTestSummary @{ RunWindow = $window }
            $summary.Seconds | Should -Be 10
            $summary.InAvgBps | Should -Be 800
            $summary.OutAvgBps | Should -Be (9999 * 8)
            $notice = @(& { Write-BandwidthTestRunNotice $window; Write-BandwidthTestRunNotice $window } 3>&1)
            $notice.Count | Should -Be 1
            $notice[0].Message | Should -Be 'Failed to stabilize, consider a longer test.'
        }
    }

    It 'uses local throughput samples when control reports arrive at uneven intervals' {
        InModuleScope Network-Tools {
            $window = New-BandwidthTestRunWindow 10
            $plan = New-BandwidthStreamPlan
            $plan.VerifiedSteady = $true
            $peer = @{ Name = 'peer'; Plan = $plan; Up = $true; TcpTxCounter = @{ Value = 100L }
                RemoteStats = @{ Time = 20.0; TcpMeasurement = @{ Time = 100.0; Bytes = 50L; Streams = 2 } } }
            $state = @{ RunWindow = $window; Peers = @($peer); ShowTotal = $false }
            Add-BandwidthTestRunSample $state 19.9 20 @{ peer = (New-BandwidthTestSample -Dt 0.1) }
            $peer.RemoteStats.Time = 20.9
            $peer.RemoteStats.TcpMeasurement = @{ Time = 101.0; Bytes = 150L; Streams = 2 }
            Add-BandwidthTestRunSample $state 20 20.9 @{ peer = (New-BandwidthTestSample -Dt 0.9 -OutBytes 250) }
            $window.Views.peer.OutBytes | Should -Be 250
        }
    }

    It 'serves a later short peer within the local duration bound' {
        InModuleScope Network-Tools {
            $window = New-BandwidthTestRunWindow 10
            Update-BandwidthTestRunWindow $window 0 $true $false
            Update-BandwidthTestRunWindow $window 17 $true $true
            $peer = @{ Up = $true; RemoteStats = @{ Time = 27.0; TcpWaitUs = 10000000L } }
            Get-BandwidthTestRunStop $window 27 @($peer) | Should -Be 37
            $window.End | Should -Be 27
            $peer.RemoteStats.TcpWaitUs = 60000000L
            Get-BandwidthTestRunStop $window 27 @($peer) | Should -Be 40
            Get-BandwidthTestRunStop $window 29 @($peer) | Should -Be 27
        }
    }

    It 'continues serving a peer measuring seconds 27 to 37 after selecting its own fallback' {
        InModuleScope Network-Tools {
            $fallback = New-BandwidthTestRunWindow 10
            $measuring = New-BandwidthTestRunWindow 10
            Get-BandwidthTestRunWaitUs $fallback 0 | Should -Be 0
            Update-BandwidthTestRunWindow $fallback 0 $true $false
            Update-BandwidthTestRunWindow $measuring 0 $true $false
            Get-BandwidthTestRunWaitUs $fallback 29 | Should -Be 2000000
            Update-BandwidthTestRunWindow $measuring 27 $true $true
            Update-BandwidthTestRunWindow $fallback 30 $true $false
            $peer = @{ Up = $true; RemoteStats = @{ Time = 30; TcpWaitUs = Get-BandwidthTestRunWaitUs $measuring 30 } }
            Get-BandwidthTestRunStop $fallback 30 @($peer) | Should -Be 37
            $fallback.Begin | Should -Be 20
            $fallback.End | Should -Be 30
            Get-BandwidthTestRunWaitUs $fallback 30 | Should -Be 0
            $peer.RemoteStats = @{ Time = 37; TcpWaitUs = Get-BandwidthTestRunWaitUs $measuring 37 }
            Get-BandwidthTestRunStop $fallback 37 @($peer) | Should -Be 30
        }
    }
}

Describe 'Bandwidth test instrumentation' {
    It 'paces receive-only reports from their outbound direction and still echoes focus changes promptly' {
        InModuleScope Network-Tools {
            $channel = [pscustomobject]@{ Closed = $false; Reports = [System.Collections.Generic.List[string]]::new() }
            $channel | Add-Member ScriptMethod Send { param($report) $this.Reports.Add($report); $true }
            $link = @{ Channel = $channel; Hello = @{ id = 'peer' }; Key = 7; Preferred = $true }
            $peer = @{ Channels = @($link); PeerId = 'peer'; PeerKey = 7; InExpected = 0L
                UdpSequence = 0L; RxCounter = @{ Value = 8MB }
                Sinks = @(@{ Sink = @{ Alive = $true; Id = 3; Bytes = 8MB } })
                RemoteStats = @{ TcpActive = $true; TcpFocus = 3; TcpProbe = 2 } }
            $tracker = @{ BytesPerSecond = 0 }
            $cadence = Get-BandwidthTestStatsInterval $tracker $peer.RemoteStats.TcpActive $false
            $cadence | Should -Be 0.75
            Send-BandwidthTestStats $peer 0 $null 1000000 -Now 1.0 -Interval $cadence
            Send-BandwidthTestStats $peer 0 $null 1700000 -Now 1.7 -Interval $cadence
            $channel.Reports.Count | Should -Be 1
            Send-BandwidthTestStats $peer 0 $null 1750000 -Now 1.75 -Interval $cadence
            $channel.Reports.Count | Should -Be 2
            $peer.RemoteStats.TcpProbe = 5
            Send-BandwidthTestStats $peer 0 $null 1960000 -Now 1.96 -Interval $cadence
            $channel.Reports.Count | Should -Be 3
            $last = ConvertFrom-BandwidthTestMessage $channel.Reports[-1]
            $last.tcp_echo | Should -Be 5
            $last.tcp_id | Should -Be 3
            $last.tcp_bytes | Should -Be 8MB
            $last.tcp_us | Should -Be 1960000
            $tracker.BytesPerSecond = 62500
            $cadence = Get-BandwidthTestStatsInterval $tracker $true $false
            $cadence | Should -Be 0.25
            ([Text.Encoding]::UTF8.GetByteCount($channel.Reports[-1]) + 128) / $cadence |
                Should -BeLessThan (0.03 * $tracker.BytesPerSecond)
        }
    }

    It 'budgets automatic probes from independently received TCP delivery in each direction' {
        InModuleScope Network-Tools {
            $slow = @{}
            $fast = @{}
            $report = @{ GoodputTime = 1000000L; GoodputTcpBytes = 0L; GoodputUdpBytes = 1e9; Time = 0.0 }
            Update-BandwidthTestDeliveryRate $slow $report 0.0
            Update-BandwidthTestDeliveryRate $fast $report 0.0
            Get-BandwidthTestProbeRate $slow | Should -Be 1
            Get-BandwidthTestProbeRate $fast | Should -Be 1
            $report.GoodputTime = 1800000L
            $report.Time = 0.8
            $report.GoodputTcpBytes = 5600L
            Update-BandwidthTestDeliveryRate $slow $report 0.8
            Get-BandwidthTestProbeRate $slow | Should -Be 1
            Get-BandwidthTestStatsInterval $slow $true $false | Should -Be 0.75
            $report.GoodputTcpBytes = 20000000L
            Update-BandwidthTestDeliveryRate $fast $report 0.8
            Get-BandwidthTestProbeRate $fast | Should -Be 1000
            Get-BandwidthTestStatsInterval $fast $false $false | Should -Be 0.25
            Get-BandwidthTestStatsInterval $fast $true $false | Should -Be 0
            $report.GoodputTime = 2600000L
            $report.Time = 1.6
            $report.GoodputTcpBytes += 3000000L
            Update-BandwidthTestDeliveryRate $fast $report 1.6
            Get-BandwidthTestProbeRate $fast | Should -Be 878
            $report.GoodputTime = 3400000L
            $report.Time = 2.4
            $report.GoodputTcpBytes += 5600L
            Update-BandwidthTestDeliveryRate $fast $report 2.4
            Get-BandwidthTestProbeRate $fast | Should -Be 1
            Get-BandwidthTestStatsInterval $fast $true $false | Should -Be 0.75
            Get-BandwidthTestStatsInterval $fast $false $true | Should -Be 0
            Update-BandwidthTestDeliveryRate $fast $report 5.0
            Get-BandwidthTestProbeRate $fast | Should -Be 1
            $fast.Count | Should -Be 0
        }
    }

    It 'bounds steady reports and accelerates changed phase markers on the main connection' {
        InModuleScope Network-Tools {
            $last = @{ Marker = 'old'; Time = 0.0 }
            Test-BandwidthTestStatsDue $null 0.0 'old' $true | Should -BeTrue
            Test-BandwidthTestStatsDue $last 0.74 'old' $true | Should -BeFalse
            Test-BandwidthTestStatsDue $last 0.75 'old' $true | Should -BeTrue
            Test-BandwidthTestStatsDue $last 0.1 'new' $true | Should -BeFalse
            Test-BandwidthTestStatsDue $last 0.2 'new' $true | Should -BeTrue
            Test-BandwidthTestStatsDue $last 0.75 'new' $false | Should -BeFalse
            Test-BandwidthTestStatsDue $last 2.2 'new' $false | Should -BeTrue
            Test-BandwidthTestStatsDue $last 0.1 'old' $true -Interval 0 | Should -BeTrue
        }
    }

    It 'sends every eligible fast trial report on the elected connection with its sample timestamp' {
        InModuleScope Network-Tools {
            $reports = [System.Collections.Generic.List[string]]::new()
            $backupReports = [System.Collections.Generic.List[string]]::new()
            $channel = [pscustomobject]@{ Closed = $false; Reports = $reports }
            $backupChannel = [pscustomobject]@{ Closed = $false; Reports = $backupReports }
            $channel, $backupChannel | Add-Member ScriptMethod Send { param($report) $this.Reports.Add($report); $true }
            $hello = @{ id = 'peer' }
            $primary = @{ Channel = $channel; Hello = $hello; Key = 7; Preferred = $true }
            $backup = @{ Channel = $backupChannel; Hello = $hello; Key = 7 }
            $peer = @{ Channels = @($backup, $primary); PeerId = 'peer'; PeerKey = 7; InExpected = 0L
                UdpSequence = 0L; RxCounter = @{ Value = 500L }; Sinks = @() }
            $cadence = Get-BandwidthTestStatsInterval @{ BytesPerSecond = 250000 } $true $false
            Send-BandwidthTestStats $peer 0 $null 1000000 -Now 1.0 -Probe 7 -Interval $cadence -Active
            Send-BandwidthTestStats $peer 0 $null 1100000 -Now 1.1 -Probe 7 -Interval $cadence -Active
            $reports.Count | Should -Be 2
            $backupReports.Count | Should -Be 1
            $last = ConvertFrom-BandwidthTestMessage $reports[-1]
            $last.tcp_us | Should -Be 1100000
            $last.tcp_probe | Should -Be 7
            $last.tcp_active | Should -BeTrue
        }
    }

}
Describe 'Bandwidth test loss accounting' {
    It 'uses recent successful sends for the outage allowance at any configured pace' {
        InModuleScope Network-Tools {
            $engine = Initialize-BandwidthTestEngine
            $window = $engine.UdpSendWindow::new(8)
            foreach ($sentAt in 1000, 20000, 35000, 40000) {
                $window.RecordSent($sentAt)
            }
            $progress = $window.Snapshot(130000)
            $progress.Sent | Should -Be 12
            $progress.InFlight | Should -Be 2
            Get-BandwidthTestExpectedCount -Observed 0 -Sent $progress.Sent -Rate 1e6 -InFlight $progress.InFlight | Should -Be 10
        }
    }

    It 'counts only new TCP and UDP bytes when a peer replaces its UDP session' {
        InModuleScope Network-Tools {
            $before = @{ InTcpBytes = 5000; InUdpBytes = 700 }
            $after = @{ InTcpBytes = 5100; InUdpBytes = 50 }
            Get-BandwidthTestReceivedBytesDelta $before $after | Should -Be 150
        }
    }

    It 'retains exact packet counts through the summary and across peers' {
        InModuleScope Network-Tools {
            $view = New-BandwidthTestView Total -Kind Total
            $largest = [long]::MaxValue
            Add-BandwidthTestViewSample $view (New-BandwidthTestSample -Dt 1 -InExpected $largest -OutExpected $largest) -Count
            Add-BandwidthTestViewSample $view (New-BandwidthTestSample -Dt 1 -InExpected 3 -OutExpected 3) -Count
            $summary = Get-BandwidthTestSummary @{ Views = @{ Total = $view }; TotalView = $view; ShowTotal = $true }
            $summary.InPackets | Should -Be ([decimal]$largest + 3)
            $summary.OutLost | Should -Be ([decimal]$largest + 3)
        }
    }

    It 'counts gaps as loss and ignores duplicates' {
        InModuleScope Network-Tools {
            $engine = Initialize-BandwidthTestEngine
            $stream = $engine.RxStream::new(1, 'test')
            foreach ($sequence in 0, 1, 2, 5, 4, 4, 3, 10) {
                $stream.Accept([uint64]$sequence, 100)
            }
            $stream.Received | Should -Be 7
            $stream.Expected | Should -Be 11
            $stream.Duplicates | Should -Be 1
        }
    }

    It 'counts packets older than the duplicate window as late' {
        InModuleScope Network-Tools {
            $engine = Initialize-BandwidthTestEngine
            $stream = $engine.RxStream::new(1, 'test')
            $stream.Accept([uint64]0, 100)
            $stream.Accept([uint64]10000, 100)
            $stream.Accept([uint64]5, 100)
            $stream.Late | Should -Be 1
            $stream.Received | Should -Be 2
        }
    }

    It 'clears duplicate slots at the top of the sequence range' {
        InModuleScope Network-Tools {
            $engine = Initialize-BandwidthTestEngine
            $stream = $engine.RxStream::new(1, 'test')
            $last = [uint64]::MaxValue
            $stream.Accept(($last - [uint64]4096), 100)
            $stream.Accept(($last - [uint64]1), 100)
            $stream.Accept($last, 100)
            $stream.Accept($last, 100)
            $stream.Received | Should -Be 3
            $stream.Expected | Should -Be 4097
            $stream.Duplicates | Should -Be 1
        }
    }
}

Describe 'Bandwidth test missing packet loss data' {
    BeforeAll {
        $fixture = (Get-Module Network-Tools).NewBoundScriptBlock({
            $engine = Initialize-BandwidthTestEngine
            function New-LossTickState {
                $peer = @{
                    Name = 'peer-b'; Up = $true; EverUp = $true; Direction = 'Both'
                    RemoteDataTransport = 'udp'; Channels = @(); Pumps = @(); Sinks = @()
                    ReportStart = 0.0; LossSeen = $false; LossResync = $false; DeliveryTracker = @{}
                    RxStream = $engine.RxStream::new(1, 'peer-b', $true)
                    Transport = $engine.TransportMeter::new()
                    RxCounter = $engine.Counter::new()
                    UdpTxCounter = $engine.Counter::new()
                }
                @{
                    Engine = $engine; Clock = @{ Elapsed = [timespan]::Zero }
                    StartUnix = 0.0; LastTick = 0.0; Mode = 'Udp'; Direction = 'Both'; UdpSize = 64
                    MaxStreams = 2; MaxPerPeer = 2; Peers = @($peer)
                    Views = @{ 'peer-b' = New-BandwidthTestView -Name 'peer-b' -Peer $peer }
                    TotalView = New-BandwidthTestView -Name Total -Kind Total
                }
            }
            function Get-LossTick ($State, [double]$Time) {
                $State.Clock.Elapsed = [timespan]::FromSeconds($Time)
                Invoke-BandwidthTestTick $State
                $State.Views['peer-b'].Recent.ToArray()[-1]
            }

            # Loss fields are $null when the sample carried no loss measurement.
            function New-LossRow ([double]$Time, $InLoss, $OutLoss) {
                [PSCustomObject]@{
                    Time = $Time; Interval = 1.0; Entity = 'peer-b'; Seconds = 1.0
                    InMin = 1e6; InAvg = 1e6; InMax = 1e6; OutMin = 1e6; OutAvg = 1e6; OutMax = 1e6
                    InLossMin = $InLoss; InLossAvg = $InLoss; InLossMax = $InLoss
                    OutLossMin = $OutLoss; OutLossAvg = $OutLoss; OutLossMax = $OutLoss
                    InPackets = if ($null -ne $InLoss) { 100 }; InLost = if ($null -ne $InLoss) { $InLoss }
                    OutPackets = if ($null -ne $OutLoss) { 100 }; OutLost = if ($null -ne $OutLoss) { $OutLoss }
                    Streams = 2
                }
            }
        })
    }

    It 'shows N/A, not 0%, when no loss data has arrived' {
        InModuleScope Network-Tools {
            Format-BandwidthTestLoss $null | Should -BeExactly 'N/A'
            Format-BandwidthTestLoss 0 | Should -BeExactly '0%'
            Format-BandwidthTestLoss 100 | Should -BeExactly '100%'

            $view = New-BandwidthTestView -Name 'peer'
            Add-BandwidthTestViewSample $view (New-BandwidthTestSample -Dt 1 -InBytes 1000 -InLossUnknown) -Count
            $loss = Get-BandwidthTestViewLoss $view
            $loss.In | Should -BeNullOrEmpty
            $loss.Out | Should -BeNullOrEmpty
            Format-BandwidthTestLoss $loss.In | Should -BeExactly 'N/A'
            Format-BandwidthTestLoss $loss.Out | Should -BeExactly 'N/A'
        }
    }

    It 'keeps real 100% loss at 100% and real 0% at 0%' {
        InModuleScope Network-Tools {
            $dead = New-BandwidthTestView -Name 'dead'
            Add-BandwidthTestViewSample $dead (New-BandwidthTestSample -Dt 1 -InExpected 50 -InReceived 0 -OutExpected 50 -OutReceived 0) -Count
            $loss = Get-BandwidthTestViewLoss $dead
            $loss.In | Should -Be 100
            $loss.Out | Should -Be 100
            Format-BandwidthTestLoss $loss.In | Should -BeExactly '100%'

            $clean = New-BandwidthTestView -Name 'clean'
            Add-BandwidthTestViewSample $clean (New-BandwidthTestSample -Dt 1 -InExpected 50 -InReceived 50 -OutExpected 50 -OutReceived 50) -Count
            $loss = Get-BandwidthTestViewLoss $clean
            $loss.In | Should -Be 0
            $loss.Out | Should -Be 0
            Format-BandwidthTestLoss $loss.In | Should -BeExactly '0%'
        }
    }

    It 'does not show an older healthy window as current once reports stop' {
        InModuleScope Network-Tools {
            $view = New-BandwidthTestView -Name 'peer'
            Add-BandwidthTestViewSample $view (New-BandwidthTestSample -Dt 1 -InExpected 50 -InReceived 50 -OutExpected 50 -OutReceived 50) -Count
            (Get-BandwidthTestViewLoss $view).In | Should -Be 0
            Add-BandwidthTestViewSample $view (New-BandwidthTestSample -Dt 1 -InLossUnknown) -Count
            $loss = Get-BandwidthTestViewLoss $view
            $loss.In | Should -BeNullOrEmpty
            $loss.Out | Should -BeNullOrEmpty
            Add-BandwidthTestViewSample $view (New-BandwidthTestSample -Dt 1 -InExpected 50 -InReceived 25 -OutExpected 50 -OutReceived 25) -Count
            $loss = Get-BandwidthTestViewLoss $view
            $loss.In | Should -Be 25
            $loss.Out | Should -Be 25
        }
    }

    It 'leaves loss and packet counts empty in buckets, CSV and the summary when nothing was measured' {
        InModuleScope Network-Tools {
            $aggregator = New-BandwidthTestAggregator 1.0
            $null = Add-BandwidthTestSample $aggregator 'peer-b' 0.0 (New-BandwidthTestSample -Dt 1 -InBytes 1000 -InLossUnknown)
            $row = @(Complete-BandwidthTestAggregator $aggregator)[0]
            $row.InLossMin | Should -BeNullOrEmpty
            $row.InLossAvg | Should -BeNullOrEmpty
            $row.InLossMax | Should -BeNullOrEmpty
            $row.OutLossAvg | Should -BeNullOrEmpty
            $row.InPackets | Should -BeNullOrEmpty
            $row.InLost | Should -BeNullOrEmpty
            $row.OutPackets | Should -BeNullOrEmpty
            $csv = (ConvertTo-BandwidthTestCsvLine $row) -split ','
            $header = $script:BandwidthTestCsvHeader -split ','
            foreach ($column in 'InLossPctMin', 'InLossPctAvg', 'InLossPctMax', 'OutLossPctMin', 'OutLossPctAvg', 'OutLossPctMax', 'InPackets', 'InLost', 'OutPackets', 'OutLost') {
                $csv[[array]::IndexOf($header, $column)] | Should -BeExactly '' -Because $column
            }

            $view = New-BandwidthTestView Total -Kind Total
            Add-BandwidthTestViewSample $view (New-BandwidthTestSample -Dt 1 -InBytes 1000 -InLossUnknown) -Count
            $summary = Get-BandwidthTestSummary @{ Views = @{ Total = $view }; TotalView = $view; ShowTotal = $true }
            $summary.InLossPct | Should -BeNullOrEmpty
            $summary.OutLossPct | Should -BeNullOrEmpty
            $summary.InPackets | Should -BeNullOrEmpty
            $summary.InLost | Should -BeNullOrEmpty
        }
    }

    It 'counts only measured intervals in buckets and the summary' {
        InModuleScope Network-Tools {
            $aggregator = New-BandwidthTestAggregator 5.0
            $view = New-BandwidthTestView Total -Kind Total
            $samples = @(
                New-BandwidthTestSample -Dt 1 -InExpected 100 -InReceived 100
                New-BandwidthTestSample -Dt 1 -InReceived 7 -InLossUnknown
                New-BandwidthTestSample -Dt 1 -InExpected 100 -InReceived 50
            )
            $time = 0.0
            foreach ($sample in $samples) {
                $null = Add-BandwidthTestSample $aggregator 'peer-b' $time $sample
                Add-BandwidthTestViewSample $view $sample -Count
                $time += 1.0
            }
            $row = @(Complete-BandwidthTestAggregator $aggregator)[0]
            $row.InPackets | Should -Be 200
            $row.InLost | Should -Be 50
            $row.InLossAvg | Should -Be 25
            $row.InLossMin | Should -Be 0
            $row.InLossMax | Should -Be 50
            $summary = Get-BandwidthTestSummary @{ Views = @{ Total = $view }; TotalView = $view; ShowTotal = $true }
            $summary.InPackets | Should -Be 200
            $summary.InLossPct | Should -Be 25
        }
    }

    It 'reports N/A while peer reports are stale and re-baselines instead of dumping the gap into one sample' {
        InModuleScope Network-Tools {
            $peer = @{ LossSeen = $false; LossResync = $false }
            # No report yet: unknown, and nothing to resynchronise.
            Update-BandwidthTestLossGate $peer $false | Should -BeFalse
            $peer.LossResync | Should -BeFalse
            # First fresh report counts from the start of the session.
            Update-BandwidthTestLossGate $peer $true | Should -BeTrue
            Update-BandwidthTestLossGate $peer $true | Should -BeTrue
            # Reports stop: unknown for as long as they are stale.
            Update-BandwidthTestLossGate $peer $false | Should -BeFalse
            Update-BandwidthTestLossGate $peer $false | Should -BeFalse
            # Reports resume: the first interval only sets the baseline.
            Update-BandwidthTestLossGate $peer $true | Should -BeFalse
            Update-BandwidthTestLossGate $peer $true | Should -BeTrue
            # A second outage behaves the same way.
            Update-BandwidthTestLossGate $peer $false | Should -BeFalse
            Update-BandwidthTestLossGate $peer $true | Should -BeFalse
            Update-BandwidthTestLossGate $peer $true | Should -BeTrue
        }
    }

    It 're-baselines when a report gap is visible on the <ClockName> clock' -ForEach @(
        @{ ClockName = 'local'; PreviousTick = 14.98; ReportTime = 15.04; SenderTime = 11000000L }
        @{ ClockName = 'sender'; PreviousTick = 10.01; ReportTime = 10.02; SenderTime = 15040000L }
    ) {
        InModuleScope Network-Tools -Parameters @{
            fixture = $fixture; previousTick = $PreviousTick; reportTime = $ReportTime; senderTime = $SenderTime
        } {
            . $fixture
            $state = New-LossTickState
            $peer = $state.Peers[0]
            Set-BandwidthTestRemoteReport $peer @{ Time = 10.0; GoodputTime = 10000000L; Expected = 100; Received = 100; Sent = 100 }
            (Get-LossTick $state 10.0).OutExpected | Should -Be 100
            (Get-LossTick $state $previousTick).OutExpected | Should -Be 0

            Set-BandwidthTestRemoteReport $peer @{ Time = $reportTime; GoodputTime = $senderTime; Expected = 600; Received = 100; Sent = 600 }
            Set-BandwidthTestRemoteReport $peer @{
                Time = $reportTime + 0.01; GoodputTime = $senderTime + 10000L; Expected = 601; Received = 100; Sent = 601
            }
            $recovery = Get-LossTick $state ($reportTime + 0.03)
            $recovery.OutExpected | Should -BeNullOrEmpty
            $recovery.InLossKnown | Should -BeFalse

            Set-BandwidthTestRemoteReport $peer @{
                Time = $reportTime + 0.04; GoodputTime = $senderTime + 40000L; Expected = 606; Received = 100; Sent = 606
            }
            $measured = Get-LossTick $state ($reportTime + 0.05)
            $measured.OutExpected | Should -Be 5
            (Get-BandwidthTestLossPercent $measured.OutExpected $measured.OutReceived) | Should -Be 100
        }
    }

    It 'keeps new inbound sequence evidence and late arrivals while peer reports are stale' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            $state = New-LossTickState
            $peer = $state.Peers[0]
            $peer.RxStream.Accept(0, 64)
            $peer.RxStream.Accept(1, 64)
            Set-BandwidthTestRemoteReport $peer @{ Time = 1.0; Expected = 0; Received = 0; Sent = 6; InFlight = 0 }
            (Get-LossTick $state 1.1).InExpected | Should -Be 6
            (Get-LossTick $state 6.1).InLossKnown | Should -BeFalse

            $peer.RxStream.Accept(7, 64)
            $peer.RxStream.Accept(9, 64)
            $observed = Get-LossTick $state 6.2
            $observed.InLossKnown | Should -BeTrue
            $observed.InExpected | Should -Be 4
            $observed.InReceived | Should -Be 2
            $observed.OutExpected | Should -BeNullOrEmpty

            $peer.RxStream.Accept(8, 64)
            $reordered = Get-LossTick $state 6.3
            $reordered.InExpected | Should -Be 0
            $reordered.InReceived | Should -Be 1
            $reordered.InLossKnown | Should -BeTrue
            $view = $state.Views['peer-b']
            $view.InExpected | Should -Be 10
            $view.InReceived | Should -Be 5
            (Get-LossTick $state 6.4).InLossKnown | Should -BeFalse
        }
    }

    It 'plots unmeasured loss as a gap labelled N/A and keeps measured loss' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture; folder = $TestDrive } {
            . $fixture
            $path = Join-Path $folder 'loss-na.svg'
            $store = New-BandwidthTestPlotStore 1 $path
            foreach ($time in 1000..1004) {
                Add-BandwidthTestPlotRow $store (New-LossRow $time $null $null)
            }
            Save-BandwidthTestPlot $store 'test'
            $xml = [xml][IO.File]::ReadAllText($path)
            $panel = $xml.SelectSingleNode('//*[@data-panel="Loss"]')
            $text = ($panel.SelectNodes('.//*[local-name()="text"]') | ForEach-Object InnerText) -join '|'
            $text | Should -Match 'Inbound, N/A'
            $text | Should -Match 'Outbound, N/A'
            $text | Should -Not -Match 'peak'
            $panel.SelectNodes('.//*[local-name()="polyline"]').Count | Should -Be 0

            $path = Join-Path $folder 'loss-mixed.svg'
            $store = New-BandwidthTestPlotStore 1 $path
            foreach ($time in 1000..1004) {
                Add-BandwidthTestPlotRow $store (New-LossRow $time 0 $null)
            }
            Save-BandwidthTestPlot $store 'test'
            $xml = [xml][IO.File]::ReadAllText($path)
            $panel = $xml.SelectSingleNode('//*[@data-panel="Loss"]')
            $text = ($panel.SelectNodes('.//*[local-name()="text"]') | ForEach-Object InnerText) -join '|'
            $text | Should -Not -Match 'Inbound, N/A'
            $text | Should -Match 'Outbound, N/A'
            $panel.SelectNodes('.//*[local-name()="polyline"]').Count | Should -Be 1
        }
    }
}

Describe 'Bandwidth test UDP timing' {
    It 'uses protocol 2 and a 52 byte UDP header' {
        InModuleScope Network-Tools {
            $engine = Initialize-BandwidthTestEngine
            $engine.Wire::HeaderSize | Should -Be 52
            $engine.Wire::Magic | Should -Be 0x42575432
            $hello = New-BandwidthTestHello @{
                InstanceId = 'test'; Token = [uint64]1; Key = [uint64]2; Port = 5501; MaxStreams = 128; MaxPerPeer = 128
            } | ConvertFrom-Json
            $hello.v | Should -Be 2
            { Invoke-BandwidthTest -Peer 127.0.0.1 -PacketRate 5 -PacketSize 51 -NoDisplay -NoPlot -Duration 0.2 } | Should -Throw '*52*'
        }
    }

    It 'subtracts remote hold time and samples each genuine echo once' {
        InModuleScope Network-Tools {
            $engine = Initialize-BandwidthTestEngine
            $stream = $engine.RxStream::new(1, 'peer', $true)
            $stream.EnableEchoTracking(5)
            $stream.RecordSent(10000)
            $stream.RecordSent(11000)
            $stream.RecordSent(12000)
            $stream.AcceptTimed(0, 52, 8000000, 10000, 200000, 210350)
            $stream.AcceptTimed(1, 52, 8002000, 10000, 201000, 212350)
            $stream.AcceptTimed(2, 52, 8004000, 10001, 200000, 214350)
            $stream.AcceptTimed(3, 52, 8006000, 11000, 5000000, 5101350)
            $stream.AcceptTimed(4, 52, 8008000, 12000, 204000, 215350)
            $snapshot = $stream.TakeSnapshot()
            $snapshot.RttCount | Should -Be 1
            $snapshot.RttSumMs | Should -Be 0.35
            $snapshot.RttMsMin | Should -Be 0.35
            $snapshot.RttMsMax | Should -Be 0.35
            $stream.TakeSnapshot().RttCount | Should -Be 0
        }
    }

    It 'measures RFC 3550 jitter in arrival order and relative clock drift over a minute' {
        InModuleScope Network-Tools {
            $engine = Initialize-BandwidthTestEngine
            $stream = $engine.RxStream::new(1, 'peer', $true)
            $stream.AcceptTimed(1, 52, 2000000, 0, 0, 4000000)
            $stream.AcceptTimed(0, 52, 1999000, 0, 0, 4015000)
            $snapshot = $stream.TakeSnapshot()
            $snapshot.JitterMs | Should -Be 1
            $snapshot.Expected | Should -Be 2
            $snapshot.Received | Should -Be 2
            $snapshot.DriftPpm | Should -BeNullOrEmpty

            $drift = $engine.RxStream::new(2, 'peer', $false)
            foreach ($i in 0..90) {
                $drift.AcceptTimed([uint64]$i, 52, (1000000 + $i * 1000000), 0, 0, (5000000 + $i * 1000100))
            }
            [Math]::Round($drift.TakeSnapshot().DriftPpm, 1) | Should -Be 100
        }
    }

    It 'keeps sequence progress and allows for UDP packets still in flight' {
        InModuleScope Network-Tools {
            Get-BandwidthTestExpectedCount -Observed 0 -Sent 60 -Rate 100 | Should -Be 50
            Get-BandwidthTestExpectedCount -Observed 58 -Sent 60 -Rate 100 | Should -Be 58
            Get-BandwidthTestExpectedCount -Observed 0 -Sent 1 -Rate 5 | Should -Be 0
        }
    }
}

Describe 'Bandwidth test payload goodput' {
    BeforeAll { InModuleScope Network-Tools { [void](Initialize-BandwidthTestEngine) } }

    It 'counts the application payload of each accepted UDP sequence once' {
        InModuleScope Network-Tools {
            $engine = Initialize-BandwidthTestEngine
            $stream = $engine.RxStream::new([uint64]1, 'test', $true)
            $stream.Accept([uint64]0, 100)
            $stream.Accept([uint64]2, 52)
            $stream.Accept([uint64]0, 100)
            $stream.Accept([uint64]1, 80)
            $stream.TakeSnapshot().PayloadBytes | Should -Be (48 + 28)
        }
    }

    It 'uses the receiver clock and rebaselines when feedback is stale or the counter resets' {
        InModuleScope Network-Tools {
            $tracker = @{}
            Measure-BandwidthTestGoodput $tracker Out 100 1000000 5 | Should -BeNullOrEmpty
            $measurement = Measure-BandwidthTestGoodput $tracker Out 200 1250000 5.5
            $measurement.Rate | Should -Be 3200
            $measurement.Seconds | Should -Be 0.25
            Measure-BandwidthTestGoodput $tracker Out 100 1000000 5.6 | Should -BeNullOrEmpty
            $tracker.Out.Bytes | Should -Be 200
            Measure-BandwidthTestGoodput $tracker Out 200 1250000 7 5.5 | Should -BeNullOrEmpty
            (Measure-BandwidthTestGoodput $tracker Out 300 2250000 7.1).Rate | Should -Be 800
            Measure-BandwidthTestGoodput $tracker Out 50 2350000 7.2 | Should -BeNullOrEmpty
            (Measure-BandwidthTestGoodput $tracker Out 100 2450000 7.3).Rate | Should -Be 4000
            Measure-BandwidthTestGoodput $tracker Out $null 1700000 7.4 | Should -BeNullOrEmpty
            $tracker.Out | Should -BeNullOrEmpty
        }
    }

    It 'weights buckets by receiver time and adds the goodput panel only when requested' {
        InModuleScope Network-Tools {
            $aggregator = New-BandwidthTestAggregator 1
            $store = New-BandwidthTestPlotStore 1 'unused.svg'
            $a = New-BandwidthTestSample -Dt 0.1 -InGoodput @{ Rate = 1000; Seconds = 0.1 }
            $b = New-BandwidthTestSample -Dt 0.1 -InGoodput @{ Rate = 2000; Seconds = 0.3 }
            $null = Add-BandwidthTestSample $aggregator peer 10 $a
            $null = Add-BandwidthTestSample $aggregator peer 10.1 $b
            $row = Complete-BandwidthTestBucket $aggregator.Buckets.peer 1 peer
            $row.InGoodputMin | Should -Be 1000
            $row.InGoodputAvg | Should -Be 1750
            $row.InGoodputMax | Should -Be 2000
            $row.OutGoodputAvg | Should -BeNullOrEmpty
            Add-BandwidthTestPlotRow $store $row
            (ConvertTo-BandwidthTestSvg $store) | Should -Not -Match 'data-panel="Goodput"'
            $store.Goodput = $true
            $svg = ConvertTo-BandwidthTestSvg $store
            $svg | Should -Match 'data-panel="Rate"'
            $svg | Should -Match 'data-panel="Goodput"'
            $goodputTitle = ([xml]$svg).SelectSingleNode('//*[@data-panel="Goodput"]/*[local-name()="text"]')
            $goodputTitle.InnerText | Should -Match ', Goodput$'
        }
    }
}

Describe 'Bandwidth test connection admission' {
    It 'accepts multicast only on the selected group and interface' {
        InModuleScope Network-Tools {
            $engine = Initialize-BandwidthTestEngine
            $socket = [System.Net.Sockets.Socket]::new('InterNetwork', 'Dgram', 'Udp')
            try {
                $group = [System.Net.IPAddress]::Parse('239.255.77.77')
                $receiver = $engine.UdpReceiver::new($socket, [uint64[]]@(1), 0, $true)
                $receiver.SetMulticastDestination($group, 3)
                $receiver.MatchesMulticastDestination($group, 3) | Should -Be $true
                $receiver.MatchesMulticastDestination($group, 4) | Should -Be $false
                $receiver.MatchesMulticastDestination([System.Net.IPAddress]::Parse('239.255.77.78'), 3) | Should -Be $false
                $receiver.MatchesMulticastDestination([System.Net.IPAddress]::Loopback, 3) | Should -Be $false
            } finally {
                $socket.Dispose()
            }
        }
    }

    It 'binds outbound TCP to the local address and rejects peers of the wrong family' {
        InModuleScope Network-Tools {
            $engine = Initialize-BandwidthTestEngine
            $local = [System.Net.IPAddress]::Loopback
            $socket = $engine.Wire::NewTcpSocket([System.Net.Sockets.AddressFamily]::InterNetwork, $local)
            try {
                $socket.LocalEndPoint.Address | Should -Be $local
                $socket.LocalEndPoint.Port | Should -BeGreaterThan 0
                { Resolve-BandwidthTestAddress '::1' -LocalAddress $local } | Should -Throw '*address family*'
            } finally {
                $socket.Dispose()
            }
        }
    }

    It 'queues control writes before starting and sends complete lines in order' {
        InModuleScope Network-Tools {
            $engine = Initialize-BandwidthTestEngine
            $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
            $client = [System.Net.Sockets.TcpClient]::new()
            $channel = $null
            try {
                $listener.Start()
                $client.Connect($listener.LocalEndpoint)
                $client.ReceiveTimeout = 3000
                $channel = $engine.ControlChannel::new($listener.AcceptSocket())
                $channel.Send('{"type":"hello"}') | Should -Be $true
                $channel.Send('{"type":"stats"}') | Should -Be $true
                $client.Client.Poll(50000, [System.Net.Sockets.SelectMode]::SelectRead) | Should -Be $false
                $channel.Start()
                $reader = [System.IO.StreamReader]::new($client.GetStream())
                $reader.ReadLine() | Should -Be '{"type":"hello"}'
                $reader.ReadLine() | Should -Be '{"type":"stats"}'
            } finally {
                if ($channel) { $channel.Dispose() }
                $client.Dispose()
                $listener.Stop()
            }
        }
    }

    It 'tracks only the registered unicast stream and removes it on disconnect' {
        InModuleScope Network-Tools {
            $engine = Initialize-BandwidthTestEngine
            $socket = [System.Net.Sockets.Socket]::new('InterNetwork', 'Dgram', 'Udp')
            $receiver = $engine.UdpReceiver::new($socket, [uint64[]]@(1), 0, $false)
            $address = [System.Net.IPAddress]::Loopback
            try {
                $receiver.FindPeerStream(2, $address, 5501) | Should -BeNullOrEmpty
                $stream = $receiver.RegisterPeer(2, $address, 5501, $null)
                $receiver.FindPeerStream(2, $address, 5501) | Should -Be $stream
                $receiver.FindPeerStream(2, $address, 5502) | Should -BeNullOrEmpty
                $receiver.FindPeerStream(2, [System.Net.IPAddress]::Parse('192.0.2.2'), 5501) | Should -BeNullOrEmpty
                $receiver.UnregisterPeer(2, $address, 5501, $stream)
                $receiver.FindPeerStream(2, $address, 5501) | Should -BeNullOrEmpty
                $receiver.RegisterPeer(2, $address, 5501, $stream) | Should -Be $stream
            } finally {
                $receiver.Dispose()
                $socket.Dispose()
            }
        }
    }

    It 'retires idle multicast registrations while keeping active senders' {
        InModuleScope Network-Tools {
            $engine = Initialize-BandwidthTestEngine
            $socket = [System.Net.Sockets.Socket]::new('InterNetwork', 'Dgram', 'Udp')
            $receiver = $engine.UdpReceiver::new($socket, [uint64[]]@(1), 0, $true)
            $address = [System.Net.IPAddress]::Loopback
            try {
                $idle = $receiver.GetMulticastStream(2, $address, 1000)
                $active = $receiver.GetMulticastStream(3, $address, 300000000)
                $snapshot = $receiver.Snapshot(301000000)
                $snapshot.Key | Should -Be 3
                $receiver.GetMulticastStream(2, $address, 302000000) | Should -Not -Be $idle
                $receiver.GetMulticastStream(3, $address, 302000000) | Should -Be $active
            } finally {
                $receiver.Dispose()
                $socket.Dispose()
            }
        }
    }

    It 'leaves a jitter value outside the measurement range out of a valid report' {
        InModuleScope Network-Tools {
            [void](Initialize-BandwidthTestEngine)
            $channel = [pscustomobject]@{ Closed = $false; Lines = @('{"type":"stats","exp":12,"rcv":11,"sent":14,"pps":5,"jitter":61000}') }
            $channel | Add-Member ScriptMethod ReadLines { $this.Lines }
            $wrapper = @{ Channel = $channel; Hello = @{ id = 'peer' }; LastValidMessage = 0 }
            Update-BandwidthTestControlChannel @{} @{} $wrapper 4
            $wrapper.LastValidMessage | Should -Be 4
            $wrapper.RemoteStats.Received | Should -Be 11
            $wrapper.RemoteStats.JitterMs | Should -BeNullOrEmpty
        }
    }

    It 'accepts exact ingress counters only with a valid layer and epoch' {
        InModuleScope Network-Tools {
            [void](Initialize-BandwidthTestEngine)
            $stats = '{"type":"stats","exp":12,"rcv":11,"sent":14,"pps":5,"tcp_rx":1000,"tcp_us":1800000,"tcp_echo":1,"tcp_streams":2,"tcp_id":1,"tcp_bytes":500'
            $channel = [pscustomobject]@{ Closed = $false; Lines = @() }
            $channel | Add-Member ScriptMethod ReadLines { $this.Lines }
            $wrapper = @{ Channel = $channel; Hello = @{ id = 'peer' }; LastValidMessage = 0 }
            $channel.Lines = @($stats + ',"tcp_net_rx":1500,"tcp_sink_rx":1300,"tcp_layer":"Link","tcp_net_epoch":2}')
            Update-BandwidthTestControlChannel @{} @{} $wrapper 4
            $wrapper.RemoteStats.TcpMeasurement.NetworkMetric | Should -Be 'Link/2'
            $wrapper.RemoteStats.TcpMeasurement.NetworkBytes | Should -Be 1500
            $wrapper.RemoteStats.TcpMeasurement.SinkBytes | Should -Be 1300
            foreach ($invalid in @(
                ',"tcp_net_rx":1500,"tcp_layer":"transport","tcp_net_epoch":2}'
                ',"tcp_net_rx":1500,"tcp_layer":"Link","tcp_net_epoch":0}'
                ',"tcp_net_rx":"1500","tcp_layer":"IP","tcp_net_epoch":2}'
                ',"tcp_net_rx":1500,"tcp_sink_rx":1600,"tcp_layer":"IP","tcp_net_epoch":2}'
            )) {
                $channel.Lines = @($stats + $invalid)
                Update-BandwidthTestControlChannel @{} @{} $wrapper 5
                $wrapper.RemoteStats.TcpMeasurement.NetworkMetric | Should -BeNullOrEmpty
                $wrapper.RemoteStats.TcpMeasurement.Bytes | Should -Be 1000
            }
        }
    }

    It 'resumes packet rates after an interval with capture drops' {
        InModuleScope Network-Tools {
            $initial = @{ Valid = $true; Drops = 0 }
            $dropped = @{ Valid = $true; Drops = 4 }
            Test-BandwidthTestPacketInterval $null $initial | Should -BeTrue
            Test-BandwidthTestPacketInterval $initial $dropped | Should -BeFalse
            Test-BandwidthTestPacketInterval $dropped $dropped | Should -BeTrue
            Test-BandwidthTestPacketInterval $dropped @{ Valid = $false; Drops = 4 } | Should -BeFalse
        }
    }

    It 'binds the default unicast UDP socket on the supported address family' {
        InModuleScope Network-Tools {
            [void](Initialize-BandwidthTestEngine)
            $socket = New-BandwidthTestUdpSocket -Port 0
            try {
                if ([System.Net.Sockets.Socket]::OSSupportsIPv6) {
                    $socket.AddressFamily | Should -Be 'InterNetworkV6'
                    $socket.DualMode | Should -BeTrue
                } else {
                    $socket.AddressFamily | Should -Be 'InterNetwork'
                    $socket.LocalEndPoint.Address | Should -Be ([System.Net.IPAddress]::Any)
                }
            } finally {
                $socket.Dispose()
            }
        }
    }

    It 'resolves the IPv6 multicast interface from the local IPv6 address' {
        InModuleScope Network-Tools {
            $group = [System.Net.IPAddress]::Parse('ff02::114')
            Get-BandwidthTestMulticastInterface $group ([System.Net.IPAddress]::IPv6Loopback) |
                Should -Be ([System.Net.NetworkInformation.NetworkInterface]::IPv6LoopbackInterfaceIndex)
        }
    }

    It 'requires the data hello to match a live control session even when the stream budget is full' {
        InModuleScope Network-Tools {
            $engine = Initialize-BandwidthTestEngine
            $state = @{ Engine = $engine; Token = [uint64]42; MaxStreams = 1; MaxPerPeer = 1 }
            $peer = @{
                Port = 5501
                Channels = @(@{ Hello = @{ id = 'peer' }; Key = [uint64]7; Channel = @{ Closed = $false } })
                Sinks = @()
            }
            $data = [pscustomobject]@{ type = 'data'; v = 2; token = '000000000000002a'; key = '0000000000000007'; port = 5501 }

            Test-BandwidthTestDataHello $state $peer $data | Should -Be $true
            $state.Direction = 'Send'
            Test-BandwidthTestDataHello $state $peer $data | Should -Be $false
            $state.Direction = 'Both'
            $data.token = '2a'
            Test-BandwidthTestDataHello $state $peer $data | Should -Be $false
            $data.token = '000000000000002b'
            Test-BandwidthTestDataHello $state $peer $data | Should -Be $false
            $data.token = '000000000000002a'
            $data.key = '0000000000000008'
            Test-BandwidthTestDataHello $state $peer $data | Should -Be $false
            $data.key = '0000000000000007'
            $peer.Channels[0].Channel.Closed = $true
            Test-BandwidthTestDataHello $state $peer $data | Should -Be $false
            $peer.Channels[0].Channel.Closed = $false
            $peer.Sinks = @(1, 2, 3 | ForEach-Object { @{ Sink = @{ Alive = $true; Id = $_ } } })
            Test-BandwidthTestDataHello $state $peer $data | Should -BeTrue
            $data | Add-Member NoteProperty flow 2
            Test-BandwidthTestDataHello $state $peer $data | Should -BeFalse
        }
    }

    It 'bounds aborted accepts per tick and propagates listener faults' {
        InModuleScope Network-Tools {
            $listener = [pscustomobject]@{ Calls = 0; Failure = [Net.Sockets.SocketError]::ConnectionReset }
            $listener | Add-Member ScriptMethod Pending { $true }
            $listener | Add-Member ScriptMethod AcceptSocket {
                $this.Calls++
                throw [Net.Sockets.SocketException]::new([int]$this.Failure)
            }
            $state = @{ Listener = $listener; Pending = @() }
            Update-BandwidthTestAccepts $state 10
            $listener.Calls | Should -Be 16
            $listener.Failure = [Net.Sockets.SocketError]::AccessDenied
            { Update-BandwidthTestAccepts $state 11 } | Should -Throw
            $listener.Calls | Should -Be 17
        }
    }

    It 'counts pending sends against both budgets when admitting queued TCP hellos' {
        InModuleScope Network-Tools {
            $engine = Initialize-BandwidthTestEngine
            $local = [System.Net.IPAddress]::Loopback
            $listener = [System.Net.Sockets.TcpListener]::new($local, 0)
            $clients = [System.Collections.Generic.List[System.Net.Sockets.TcpClient]]::new()
            $reports = [System.Collections.Generic.List[string]]::new()
            $channel = [pscustomobject]@{ Closed = $false; Reports = $reports }
            $channel | Add-Member ScriptMethod SendRefusal { param ($Line); $this.Reports.Add($Line); $true }
            $peer = @{
                Name = 'test-peer'; Port = 5501; Endpoint = [System.Net.IPEndPoint]::new($local, 5501)
                Channels = @(@{ Hello = @{ id = 'peer'; stream_limit = 2 }; Channel = $channel; Key = [uint64]7 })
                Sinks = [System.Collections.Generic.List[object]]::new(); Pumps = @()
                RxCounter = $engine.Counter::new(); Transport = $engine.TransportMeter::new()
            }
            $other = @{
                Port = 5502; Endpoint = [System.Net.IPEndPoint]::new($local, 5502); Sinks = @()
                Pumps = @(@{ State = 'Connecting' }, @{ State = 'Connecting' })
            }
            $state = @{
                Engine = $engine; Listener = $listener; Direction = 'Both'; Token = [uint64]42; Key = [uint64]13
                InstanceId = 'local'; MaxStreams = 3; MaxPerPeer = 2; Peers = @($peer, $other)
                Pending = [System.Collections.Generic.List[object]]::new()
            }
            $connect = {
                param ([int]$Flow, [string]$Key = '0000000000000007')
                $hello = @{ type = 'data'; v = 2; token = '000000000000002a'; port = $peer.Port; flow = $Flow; key = $Key }
                $client = [System.Net.Sockets.TcpClient]::new()
                $clients.Add($client)
                $client.Connect($listener.LocalEndpoint)
                $bytes = [System.Text.Encoding]::UTF8.GetBytes(($hello | ConvertTo-Json -Compress) + "`n")
                $client.GetStream().Write($bytes, 0, $bytes.Length)
            }
            $drain = {
                $timeout = [Diagnostics.Stopwatch]::StartNew()
                do {
                    Update-BandwidthTestAccepts $state $timeout.Elapsed.TotalSeconds
                    if (-not $listener.Pending() -and -not $state.Pending.Count) { return }
                    Start-Sleep -Milliseconds 5
                } while ($timeout.Elapsed.TotalSeconds -lt 2)
                throw 'Queued data hellos did not finish'
            }
            try {
                $listener.Start()
                & $connect 1
                & $connect 2 -Key '0000000000000008'
                & $connect 3

                & $drain
                $peer.Sinks.Count | Should -Be 1
                $peer.Sinks[0].Sink.Id | Should -Be 1
                Get-BandwidthTestStreamRoom $state $peer | Should -Be 0
                $reports.Count | Should -Be 1
                $notice = $reports[0] | ConvertFrom-Json
                $notice.type | Should -Be 'stream_reject'
                $notice.flow | Should -Be 3
                $notice.id | Should -Be $state.InstanceId
                $notice.key | Should -Be $state.Key.ToString('x16')
                $notice.at_us | Should -BeGreaterThan 0

                $other.Pumps = @()
                Get-BandwidthTestStreamRoom $state $peer | Should -Be 1
                & $connect 3
                & $connect 4
                & $drain

                @($peer.Sinks | ForEach-Object { $_.Sink.Id }) | Should -Be @(1, 3)
                Get-BandwidthTestStreamRoom $state $peer | Should -Be 0
                Get-BandwidthTestStreamRoom $state $other | Should -Be 1
                $reports.Count | Should -Be 2
                ($reports[1] | ConvertFrom-Json).flow | Should -Be 4
                $peer.Channels[0].Hello.Remove('stream_limit')
                & $connect 5
                & $drain
                $peer.Sinks.Count | Should -Be 2
                $reports.Count | Should -Be 2
            } finally {
                foreach ($entry in $state.Pending) { $entry.Socket.Dispose() }
                foreach ($entry in $peer.Sinks) { $entry.Sink.Dispose() }
                foreach ($client in $clients) { $client.Dispose() }
                $listener.Stop()
            }
        }
    }

    It 'reserves one receive slot for a reverse request and rejects duplicates' {
        InModuleScope Network-Tools {
            $remote = [ipaddress]::Loopback
            $notices = [Collections.Generic.List[string]]::new()
            $channel = [pscustomobject]@{ Closed = $false; Notices = $notices }
            $channel | Add-Member ScriptMethod Send { param ($Line); $this.Notices.Add($Line); return $true }
            $wrapper = @{ Channel = $channel; Inbound = $false; Key = [uint64]7; Token = [uint64]8
                Hello = @{ id = 'remote'; reverse_tcp = 1 } }
            $peer = @{ Up = $true; ExpectTcpIn = $true; PeerId = 'remote'; PeerKey = [uint64]7; PeerToken = [uint64]8
                Endpoint = [net.IPEndPoint]::new($remote, 5501); ReverseLastFlow = 0
                Pumps = @(); Sinks = @(); ReverseDials = @{}; ReverseRequests = @{} }
            $state = @{ InstanceId = 'local'; Mode = 'Paced'; Port = 5502; Key = [uint64]9
                MaxStreams = 1; MaxPerPeer = 1; Peers = @($peer) }
            Mock New-BandwidthTestReverseDial { @{} }

            $message = @{ type = 'reverse_open'; flow = 1; rid = '1' * 32 }
            $wrapper.Token = [uint64]6
            Update-BandwidthTestReverseControl $state $peer $wrapper $message 1
            $peer.ReverseDials.Count | Should -Be 0
            $wrapper.Token = $peer.PeerToken
            Update-BandwidthTestReverseControl $state $peer $wrapper $message 2
            Update-BandwidthTestReverseControl $state $peer $wrapper $message 3
            $message.flow = 2
            Update-BandwidthTestReverseControl $state $peer $wrapper $message 4
            $peer.ReverseDials.Count | Should -Be 1
            $peer.ReverseDials[$message.rid].Flow | Should -Be 1
            Get-BandwidthTestStreamRoom $state $peer | Should -Be 0
            $notices.Count | Should -Be 0

            $message.rid = '2' * 32
            Update-BandwidthTestReverseControl $state $peer $wrapper $message 5
            $notice = $notices[0] | ConvertFrom-Json
            $notice.type | Should -Be 'reverse_failed'
            $notice.reason | Should -Be 'busy'
            $notice.flow | Should -Be 2
            Should -Invoke New-BandwidthTestReverseDial -Exactly -Times 1
        }
    }

    It 'removes the authenticated refused send and waits for a newer report with room' {
        InModuleScope Network-Tools {
            [void](Initialize-BandwidthTestEngine)
            $kept = [pscustomobject]@{ Id = 1; State = 'Up' }
            $refused = [pscustomobject]@{ Id = 2; State = 'Up' }
            $refused | Add-Member ScriptMethod Dispose { $this.State = 'Stopped' }
            $pumps = [System.Collections.Generic.List[object]]::new()
            $pumps.Add($kept)
            $pumps.Add($refused)
            $peer = @{
                PeerId = 'remote'; PeerKey = [uint64]7; Up = $true; NextFlowId = 2; NextPump = 0
                Pumps = $pumps; Sinks = @(); DataHello = @{ flow = 0 }
            }
            $state = @{ MaxStreams = 3; MaxPerPeer = 3; Peers = @($peer) }
            $channel = [pscustomobject]@{ Closed = $false; Lines = @() }
            $channel | Add-Member ScriptMethod ReadLines { $this.Lines }
            $wrapper = @{ Channel = $channel; Hello = @{ id = $peer.PeerId }; Key = $peer.PeerKey; LastValidMessage = 0 }
            $notice = @{ type = 'stream_reject'; flow = 2; at_us = 1000000; key = '0000000000000007'; id = 'remote' }
            foreach ($override in @(@{ key = '0000000000000008' }, @{ id = 'previous' }, @{ flow = 3 })) {
                $invalid = $notice.Clone()
                foreach ($field in $override.Keys) { $invalid[$field] = $override[$field] }
                $channel.Lines = @($invalid | ConvertTo-Json -Compress)
                Update-BandwidthTestControlChannel $state $peer $wrapper 1
                $pumps.Count | Should -Be 2
                $refused.State | Should -Be 'Up'
                $wrapper.LastValidMessage | Should -Be 0
            }

            $channel.Lines = @($notice | ConvertTo-Json -Compress)
            $wrapper.Key = [uint64]8
            Update-BandwidthTestControlChannel $state $peer $wrapper 2
            $pumps.Count | Should -Be 2
            $wrapper.LastValidMessage | Should -Be 0
            $wrapper.Key = $peer.PeerKey
            Update-BandwidthTestControlChannel $state $peer $wrapper 2
            $pumps.Count | Should -Be 1
            $pumps[0] | Should -Be $kept
            $refused.State | Should -Be 'Stopped'

            Mock New-BandwidthTestTcpPump {
                param ($State, $Peer, $Id, $Hello)
                $pump = [pscustomobject]@{ Id = $Id; State = 'Connecting' }
                $pump | Add-Member ScriptMethod Start { $this.State = 'Up' }
                return $pump
            }

            $stats = @{
                type = 'stats'; exp = 0; rcv = 0; sent = 0; pps = 0; tcp_rx = 100; tcp_echo = 0
                tcp_streams = 1; tcp_id = 0; tcp_bytes = 0
            }
            foreach ($report in @(
                @{ tcp_us = 1000000; stream_room = 1 }
                @{ tcp_us = 1100000; stream_room = 0 }
                @{ tcp_us = 1200000; stream_room = 1 }
            )) {
                $now = $report.tcp_us / 1e6 + 2
                $channel.Lines = @(($stats + $report) | ConvertTo-Json -Compress)
                Update-BandwidthTestControlChannel $state $peer $wrapper $now
                $peer.RemoteStats = $wrapper.RemoteStats
                Set-BandwidthTestPumpCount $state $peer 2 $now
                if ($report.tcp_us -lt 1200000) { $pumps.Count | Should -Be 1 }
            }

            Should -Invoke New-BandwidthTestTcpPump -Times 1 -Exactly
            @($pumps.Id) | Should -Be @(1, 3)
        }
    }

    It 'requires the control hello to use the wire field types' {
        InModuleScope Network-Tools {
            $state = @{ InstanceId = [guid]::NewGuid().ToString('N') }
            $peer = @{ Port = 5501 }
            $hello = [pscustomobject]@{
                type = 'hello'; v = 2; id = [guid]::NewGuid().ToString('N')
                token = '000000000000002a'; key = '0000000000000007'; port = 5501; name = 'peer'
            }
            Test-BandwidthTestHello $state $peer $hello | Should -Be $true
            $hello.port = '5501'
            Test-BandwidthTestHello $state $peer $hello | Should -Be $false
            $hello.port = 5501
            $hello.name = 17
            Test-BandwidthTestHello $state $peer $hello | Should -Be $false
        }
    }

    It 'closes an idle TCP data sink' {
        InModuleScope Network-Tools {
            $engine = Initialize-BandwidthTestEngine
            $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
            $client = [System.Net.Sockets.TcpClient]::new()
            $socket = $null
            $sink = $null
            try {
                $listener.Start()
                $client.Connect($listener.LocalEndpoint)
                $socket = $listener.AcceptSocket()
                $sink = $engine.TcpSink::new($socket, $engine.Counter::new(), 200)
                $sink.Start()
                [System.Threading.SpinWait]::SpinUntil([Func[bool]]{ -not $sink.Alive }, 3000) | Should -Be $true
            } finally {
                if ($sink) { $sink.Dispose() }
                if ($socket) { $socket.Dispose() }
                $client.Dispose()
                $listener.Stop()
            }
        }
    }

    It 'limits control channels per peer and across the listener' {
        InModuleScope Network-Tools {
            $peer = @{ Channels = @() }
            $other = @{ Channels = @() }
            $state = @{ Peers = @($peer, $other) }
            Test-BandwidthTestControlCapacity $state $peer | Should -Be $true
            $peer.Channels = @(1)
            Test-BandwidthTestControlCapacity $state $peer | Should -Be $true
            $peer.Connect = @{}
            Test-BandwidthTestControlCapacity $state $peer | Should -Be $false
            $peer.Connect = $null
            $peer.Channels = @(1, 2)
            Test-BandwidthTestControlCapacity $state $peer | Should -Be $false
            $state.Peers = @(1..64 | ForEach-Object { @{ Channels = @(1, 2) } }) + @($other)
            Test-BandwidthTestControlCapacity $state $other | Should -Be $false
        }
    }

    It 'identifies an occupied remote instance even after its refusal socket closes' {
        InModuleScope Network-Tools {
            $local = [ipaddress]::Loopback
            $listener = [Net.Sockets.TcpListener]::new($local, 0)
            $client = [Net.Sockets.TcpClient]::new($local.AddressFamily)
            try {
                $listener.Start()
                $client.Connect($listener.LocalEndpoint)
                $peer = @{ Up = $true; PeerId = [guid]::NewGuid().ToString('N'); PeerKey = 7; PeerToken = 42
                    Endpoint = $client.Client.LocalEndPoint; Port = $client.Client.LocalEndPoint.Port; Channels = @(1,2) }
                $state = @{ InstanceId = [guid]::NewGuid().ToString('N'); Peers = @($peer) }
                $hello = New-BandwidthTestHello @{ InstanceId = $peer.PeerId; Key = [uint64]7; Token = [uint64]42
                    Port = $peer.Port; Mode = 'Udp'; MaxStreams = 8; MaxPerPeer = 8 }
                Receive-BandwidthTestConnection $state $listener.AcceptSocket() $hello 1
                $client.ReceiveTimeout = 2000
                $reader = [IO.StreamReader]::new($client.GetStream())
                $line = $reader.ReadLine()
                ($line | ConvertFrom-Json).type | Should -BeExactly 'peer_busy'
                $channel = [pscustomobject]@{ Closed = $true; Line = $line }
                $channel | Add-Member ScriptMethod ReadLines { @($this.Line) }
                $channel | Add-Member ScriptMethod Close {}
                $wrapper = @{ Channel = $channel; RemoteAddress = $local }
                Update-BandwidthTestControlChannel @{} @{} $wrapper 1
                $wrapper.BusyId | Should -BeExactly $state.InstanceId
                $wrapper.Hello | Should -BeNullOrEmpty
                $peer.Channels.Count | Should -Be 2
            } finally {
                $client.Dispose()
                $listener.Stop()
            }
        }
    }

    It 'honors duplicate peer error preferences with interactive display <Interactive>' -ForEach @(
        @{ Interactive = $true }, @{ Interactive = $false }
    ) {
        InModuleScope Network-Tools -Parameters @{ Interactive = $Interactive } {
            param ($Interactive)
            $endpoint = [Net.IPEndPoint]::new([ipaddress]::Loopback, 5301)
            $owner = @{ Name = 'first'; Up = $true; PeerId = 'instance'; Endpoint = $endpoint; Port = 5301 }
            $peer = @{ Name = 'second'; Channels = [Collections.Generic.List[object]]::new(); Sinks = @(); Port = 5301 }
            $state = @{ Peers = @($owner, $peer); Interactive = $Interactive; Events = [Collections.Generic.List[object]]::new() }
            Mock Update-BandwidthTestConnect {}
            Mock Get-BandwidthTestLiveChannel { @{ Hello = @{ id = 'instance' }; RemoteAddress = [ipaddress]::Loopback } }
            $update = { [CmdletBinding()] param() Update-BandwidthTestPeer $state $peer 1 }
            & $update -ErrorAction SilentlyContinue -ErrorVariable reports
            @($reports).Count | Should -Be 1
            $reports[0].FullyQualifiedErrorId | Should -Match '^DuplicateBandwidthTestPeer'
            $reports[0].TargetObject | Should -Be 'second'
            $peer.DuplicateOf | Should -Be 'first'
            if ($Interactive) { $state.LastError | Should -Be $reports[0].ToString() }
            $peer.DuplicateOf = $null
            { & $update -ErrorAction Stop } | Should -Throw "*'second'*'first'*"
        }
    }

    It 'extends control liveness when a valid report arrives and lets it expire otherwise' {
        InModuleScope Network-Tools {
            [void](Initialize-BandwidthTestEngine)
            $channel = [pscustomobject]@{ Closed = $false; Lines = @('{"type":"stats","exp":12,"rcv":11,"sent":14,"pps":5,"jitter":0.25}') }
            $channel | Add-Member ScriptMethod ReadLines { $this.Lines }
            $channel | Add-Member ScriptMethod Close { $this.Closed = $true }
            $wrapper = @{ Channel = $channel; Hello = @{ id = 'peer' }; LastValidMessage = 0 }
            $peer = @{}

            Update-BandwidthTestControlChannel @{} $peer $wrapper 4
            $wrapper.LastValidMessage | Should -Be 4
            $wrapper.RemoteStats.Received | Should -Be 11
            $wrapper.RemoteStats.Sent | Should -Be 14
            $wrapper.RemoteStats.JitterMs | Should -Be 0.25
            $channel.Lines = @('{"type":"stats"}')
            Update-BandwidthTestControlChannel @{} $peer $wrapper 8
            $wrapper.LastValidMessage | Should -Be 4
            $wrapper.RemoteStats.Received | Should -Be 11
            Update-BandwidthTestControlChannel @{} $peer $wrapper 24
            $channel.Closed | Should -BeFalse
            $wrapper.LastValidMessage | Should -Be 4
            $channel.Lines = @('{"type":"stats","exp":14,"rcv":13,"sent":16,"pps":5}')
            Update-BandwidthTestControlChannel @{} $peer $wrapper 25
            $wrapper.RemoteStats.Received | Should -Be 13
            $wrapper.LastValidMessage | Should -Be 25
            $channel.Lines = @()
            Update-BandwidthTestControlChannel @{} $peer $wrapper 55
            $channel.Closed | Should -BeFalse
            Update-BandwidthTestControlChannel @{} $peer $wrapper 56
            $channel.Closed | Should -BeTrue
        }
    }

    It 'bounds each control read to 16 lines and accepts a 2 KiB line' {
        InModuleScope Network-Tools {
            $engine = Initialize-BandwidthTestEngine
            $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
            $client = [System.Net.Sockets.TcpClient]::new()
            $channel = $null
            try {
                $listener.Start()
                $client.Connect($listener.LocalEndpoint)
                $channel = $engine.ControlChannel::new($listener.AcceptSocket())
                $channel.Start()

                $stats = '{"type":"stats","exp":12,"rcv":11}'
                $lines = @($stats.PadRight(2048)) + (@($stats) * 19)
                $bytes = [System.Text.Encoding]::UTF8.GetBytes(($lines -join "`n") + "`n")
                $client.GetStream().Write($bytes, 0, $bytes.Length)
                $client.Client.Shutdown([System.Net.Sockets.SocketShutdown]::Send)
                [System.Threading.SpinWait]::SpinUntil([Func[bool]]{ $channel.Closed }, 3000) | Should -Be $true

                $received = $channel.ReadLines()
                $received.Count | Should -Be 16
                $received[0].Length | Should -Be 2048
                $channel.ReadLines().Count | Should -Be 0
            } finally {
                if ($channel) { $channel.Dispose() }
                $client.Dispose()
                $listener.Stop()
            }
        }
    }

    It 'admits resolved addresses while connecting and pins the established peer address and port' {
        InModuleScope Network-Tools {
            $primary = [System.Net.IPAddress]::Parse('192.0.2.1')
            $secondary = [System.Net.IPAddress]::Parse('192.0.2.2')
            $peer = @{
                Port = 5501
                Endpoint = [System.Net.IPEndPoint]::new($primary, 5501)
                Addresses = @($primary, $secondary)
            }
            $state = @{ Peers = @($peer) }
            (Find-BandwidthTestPeer $state $primary 5501).Endpoint | Should -Be $peer.Endpoint
            (Find-BandwidthTestPeer $state ($primary.MapToIPv6()) 5501).Endpoint | Should -Be $peer.Endpoint
            (Find-BandwidthTestPeer $state $secondary 5501).Port | Should -Be 5501
            Find-BandwidthTestPeer $state $secondary 5502 | Should -BeNullOrEmpty
            Find-BandwidthTestPeer $state ([ipaddress]'192.0.2.3') 5501 | Should -BeNullOrEmpty
            $peer.Channels = @(@{ Hello = @{ id = 'peer' }; RemoteAddress = $secondary; Channel = @{ Closed = $false } })
            Find-BandwidthTestPeer $state $primary 5501 | Should -BeNullOrEmpty
            (Find-BandwidthTestPeer $state $secondary 5501).Port | Should -Be 5501
            $peer.Up = $true
            $peer.Endpoint = [net.IPEndPoint]::new($secondary, 5501)
            Find-BandwidthTestPeer $state $primary 5501 | Should -BeNullOrEmpty
            $alias = @{ Port = 5501; Endpoint = $peer.Endpoint; Addresses = @($secondary) }
            foreach ($order in @(@($alias, $peer), @($peer, $alias))) {
                $state.Peers = $order
                [object]::ReferenceEquals((Find-BandwidthTestPeer $state $secondary 5501), $peer) | Should -BeTrue
            }
        }
    }
}

Describe 'Bandwidth peer admission and reporting' {
    It 'reads a partial hello without consuming bytes from the next message' {
        InModuleScope Network-Tools {
            $engine = Initialize-BandwidthTestEngine
            $reader = $engine.LineReader::new(4)
            $listener = [Net.Sockets.TcpListener]::new([ipaddress]::Loopback, 0)
            $sender = [Net.Sockets.TcpClient]::new()
            try {
                $listener.Start()
                $sender.Connect($listener.LocalEndpoint)
                $socket = $listener.AcceptSocket()
                $null = $sender.Client.Send([Text.Encoding]::ASCII.GetBytes('pi'))
                $socket.Poll(1000000, 'SelectRead') | Should -BeTrue
                $reader.Poll($socket) | Should -BeFalse
                $null = $sender.Client.Send([Text.Encoding]::ASCII.GetBytes("ng`nnext"))
                $until = [Diagnostics.Stopwatch]::StartNew()
                while (!$reader.Poll($socket) -and $until.Elapsed.TotalSeconds -lt 2) { Start-Sleep -Milliseconds 5 }
                $reader.Line | Should -BeExactly 'ping'
                $stream = [Net.Sockets.NetworkStream]::new($socket)
                $stream.ReadTimeout = 2000
                $tail = [IO.BinaryReader]::new($stream).ReadBytes(4)
                [Text.Encoding]::ASCII.GetString($tail) | Should -BeExactly 'next'
            } finally {
                if ($stream) { $stream.Dispose() }
                if ($socket) { $socket.Dispose() }
                $sender.Dispose()
                $listener.Stop()
            }
        }
    }

    It 'reserves pending handshake slots for another configured peer' {
        InModuleScope Network-Tools {
            $listener = [Net.Sockets.TcpListener]::new([ipaddress]::Loopback, 0)
            $state = @{
                Engine = Initialize-BandwidthTestEngine
                Listener = $listener
                Pending = [Collections.Generic.List[object]]::new()
                Peers = @('127.0.0.1','127.0.0.2' | ForEach-Object { @{ Endpoint = [Net.IPEndPoint]::new([ipaddress]$_, 5301) } })
            }
            $clients = [Collections.Generic.List[object]]::new()
            $limit = $script:BandwidthTestMaxPendingConnections
            try {
                $script:BandwidthTestMaxPendingConnections = 4
                $listener.Start()
                foreach ($addr in '127.0.0.1','127.0.0.1','127.0.0.1','127.0.0.2') {
                    $client = [Net.Sockets.TcpClient]::new([Net.IPEndPoint]::new([ipaddress]$addr, 0))
                    $clients.Add($client)
                    $client.Connect($listener.LocalEndpoint)
                    Update-BandwidthTestAccepts $state 1
                }
                @($state.Pending | Where-Object { $_.Address -eq '127.0.0.1' }).Count | Should -Be 2
                @($state.Pending | Where-Object { $_.Address -eq '127.0.0.2' }).Count | Should -Be 1
                Update-BandwidthTestAccepts $state 5
                $state.Pending.Count | Should -Be 0
            } finally {
                $script:BandwidthTestMaxPendingConnections = $limit
                foreach ($entry in $state.Pending) { $entry.Socket.Dispose() }
                foreach ($client in $clients) { $client.Dispose() }
                $listener.Stop()
            }
        }
    }

    It 'continues from the last plausible packet counters after a bad report' {
        InModuleScope Network-Tools {
            foreach ($field in 'Sent','Expected','Received') {
                $peer = @{ ReportStart = 9; RemoteStats = $null }
                $good = @{ Time = 10; Sent = 20; Expected = 24; Received = 22 }
                $bad = $good.Clone()
                $bad[$field] = [long]::MaxValue
                Set-BandwidthTestRemoteReport $peer $bad
                $peer.RemoteStats | Should -BeNullOrEmpty
                Set-BandwidthTestRemoteReport $peer $good
                $bad.Time = 11
                Set-BandwidthTestRemoteReport $peer $bad
                $peer.RemoteStats.Time | Should -Be 10
                $next = @{ Time = 20; Sent = 70000000; Expected = 70000000; Received = 70000000 }
                Set-BandwidthTestRemoteReport $peer $next
                $peer.RemoteStats.Time | Should -Be 20
            }
        }
    }
}

Describe 'Bandwidth test plots and CSV' {
    BeforeAll {
        $fixture = (Get-Module Network-Tools).NewBoundScriptBlock({
            [void](Initialize-BandwidthTestEngine)
            function New-TestRow ([double]$Time, [string]$Entity = 'peer-b', [double]$Rate = 1e6) {
                [PSCustomObject]@{
                    Time = $Time; Interval = 1.0; Entity = $Entity; Seconds = 1.0
                    InMin = $Rate * 0.5; InAvg = $Rate; InMax = $Rate * 1.5
                    OutMin = $Rate * 0.4; OutAvg = $Rate * 0.8; OutMax = $Rate
                    InLossMin = 0; InLossAvg = 0.5; InLossMax = 2
                    OutLossMin = 0; OutLossAvg = 0; OutLossMax = 0
                    InPackets = 1000; InLost = 5; OutPackets = 1000; OutLost = 0; Streams = 2
                }
            }
        })
    }

    It 'labels the measured layer and preserves source changes when resuming a plot' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture; folder = $TestDrive } {
            . $fixture
            $path = Join-Path $folder 'sources.svg'
            $store = New-BandwidthTestPlotStore 1 $path
            foreach ($time in 1000, 1001) {
                $row = New-TestRow $time
                $row | Add-Member -NotePropertyMembers @{ InLayer = 'Link'; OutLayer = 'Link' }
                Add-BandwidthTestPlotRow $store $row
            }
            Save-BandwidthTestPlot $store 'test'
            $xml = [xml][IO.File]::ReadAllText($path)
            $panel = $xml.SelectSingleNode('//*[@data-panel="Rate"]')
            $panel.SelectSingleNode('./*[local-name()="text"]').InnerText | Should -BeExactly 'peer-b, Throughput'
            $panel.SelectSingleNode('./*[local-name()="title"]').InnerText | Should -BeExactly 'Link-layer capture'
            $xml.SelectNodes('//*[@data-source-change]').Count | Should -Be 0
            $oldLayers = $xml.SelectSingleNode('//*[@id="bwtest-layers"]').FirstChild
            $oldLayers.Value = '{"peer-b":{"In":"Link","Out":"Link"}}'
            $xml.Save($path)
            $next = New-BandwidthTestPlotStore 1 $path
            Import-BandwidthTestPlot $next
            $row = New-TestRow 1010
            $row | Add-Member -NotePropertyMembers @{ InLayer = 'TCP unique payload + UDP'; OutLayer = 'TCP payload + UDP' }
            Add-BandwidthTestPlotRow $next $row
            $row.Time++
            Add-BandwidthTestPlotRow $next $row
            Save-BandwidthTestPlot $next 'test'
            $saved = New-BandwidthTestPlotStore 1 $path
            Import-BandwidthTestPlot $saved
            $history = $saved.Layers['peer-b'].Changes
            $history.Count | Should -Be 2
            $history[0].Time | Should -Be 1000
            $history[1].Time | Should -Be 1010
            $xml = [xml](ConvertTo-BandwidthTestSvg $saved)
            $markers = $xml.SelectNodes('//*[@data-panel="Rate"]//*[@data-source-change]')
            $markers.Count | Should -Be 2
            $markers[1].InnerText | Should -Match 'Inbound: TCP unique payload \+ UDP · Outbound: TCP payload \+ UDP'
            $xml.SelectNodes('//*[@data-panel="Loss"]//*[@data-source-change]').Count | Should -Be 0
        }
    }

    It 'draws a line per run segment and keeps the data for the next run' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture; folder = $TestDrive } {
            . $fixture
            $path = Join-Path $folder 'plot-1s.svg'
            $store = New-BandwidthTestPlotStore -Interval 1 -Path $path
            foreach ($time in 1000..1009) { Add-BandwidthTestPlotRow -Store $store -Row (New-TestRow $time) }
            Save-BandwidthTestPlot -Store $store -Title 'test'

            $next = New-BandwidthTestPlotStore -Interval 1 -Path $path
            Import-BandwidthTestPlot -Store $next
            $next.Series['peer-b'].Count | Should -Be 10
            foreach ($time in 4600..4604) { Add-BandwidthTestPlotRow -Store $next -Row (New-TestRow $time) }
            Save-BandwidthTestPlot -Store $next -Title 'test'

            $svg = Get-Content -LiteralPath $path -Raw
            ([xml]$svg).svg | Should -Not -BeNullOrEmpty
            $last = New-BandwidthTestPlotStore -Interval 1 -Path $path
            Import-BandwidthTestPlot -Store $last
            $last.Series['peer-b'].Count | Should -Be 15
            ([regex]::Matches($svg, '<polyline')).Count | Should -Be 8
        }
    }

    It 'round trips multi-chunk histories and rejects a reserved delimiter in an imported name' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture; folder = $TestDrive } {
            . $fixture
            $path = Join-Path $folder 'long-history.svg'
            $store = New-BandwidthTestPlotStore 1 $path
            foreach ($time in 1000..1520) { Add-BandwidthTestPlotRow $store (New-TestRow $time 'rack & west') }
            Save-BandwidthTestPlot $store 'test'
            $saved = New-BandwidthTestPlotStore 1 $path
            Import-BandwidthTestPlot $saved
            $saved.Series['rack & west'].Count | Should -Be 521
            $saved.Series['rack & west'].LastTime | Should -Be 1520
            $text = [IO.File]::ReadAllText($path).Replace('rack & west,', 'rack]]]]><![CDATA[>west,')
            [IO.File]::WriteAllText($path, $text)
            { Import-BandwidthTestPlot (New-BandwidthTestPlotStore 1 $path) } | Should -Throw '*series name*'
            [IO.File]::ReadAllText($path) | Should -BeExactly $text
        }
    }

    It 'refuses linked output files without modifying their targets' {
        InModuleScope Network-Tools -Parameters @{ folder = $TestDrive } {
            $engine = Initialize-BandwidthTestEngine
            $original = Join-Path $folder 'original'
            [IO.File]::WriteAllText($original, '')
            foreach ($name in 'linked.csv','linked.svg.lock','linked.svg') {
                $link = Join-Path $folder $name
                $null = New-Item -ItemType HardLink -Path $link -Value $original
                { $engine.OutputFile::Open($link, $name -ne 'linked.svg', $name -like '*.lock') } | Should -Throw '*single link*'
                [IO.File]::ReadAllText($original) | Should -BeExactly ''
            }
            if ($IsLinux) {
                $target = Join-Path $folder 'absent'
                $link = Join-Path $folder 'symbolic.csv'
                $null = [IO.File]::CreateSymbolicLink($link, $target)
                { Open-BandwidthTestCsv $link } | Should -Throw
                [IO.File]::Exists($target) | Should -BeFalse
            }
        }
    }

    It 'rejects an oversized CSV header with a matching prefix' {
        InModuleScope Network-Tools -Parameters @{ folder = $TestDrive } {
            $path = Join-Path $folder 'long-header.csv'
            $text = $script:BandwidthTestCsvHeader + ('x' * 100000)
            [IO.File]::WriteAllText($path, $text)
            { Open-BandwidthTestCsv $path } | Should -Throw '*different columns*'
            [IO.File]::ReadAllText($path) | Should -BeExactly $text
        }
    }

    It 'allows a CSV reader while excluding a second writer in the same process' {
        InModuleScope Network-Tools -Parameters @{ folder = $TestDrive } {
            $path = Join-Path $folder 'recording.csv'
            $engine = Initialize-BandwidthTestEngine
            $first = $engine.CsvFile::new($path, 'sample')
            try {
                $first.WriteLine('first')
                $reader = [IO.File]::Open($path, 'Open', 'Read', 'ReadWrite')
                $reader.Dispose()
                { $engine.CsvFile::new($path, 'sample').Dispose() } | Should -Throw
                $first.WriteLine('second')
            } finally { $first.Dispose() }
            "$path.lock" | Should -Not -Exist
            $next = $engine.CsvFile::new($path, 'sample')
            try { $next.WriteLine('third') } finally { $next.Dispose() }
            [IO.File]::ReadAllLines($path) | Should -Be @('sample','first','second','third')
        }
    }

    It 'reserves one UTC timestamp per recording set even when two runs start at the same instant' {
        InModuleScope Network-Tools -Parameters @{ folder = $TestDrive; fixture = $fixture } {
            . $fixture
            $start = [DateTimeOffset]'2026-11-30T10:45:12.037-08:00'
            $suffixes = @('5s.svg', '1s.csv')
            $first = New-BandwidthTestRecordings $folder 'new' $suffixes $start
            $path = $first['5s.svg'].Path
            $a = New-BandwidthTestPlotStore 5 $path
            try {
                $second = New-BandwidthTestRecordings $folder 'new' $suffixes $start
                try {
                    foreach ($suffix in $suffixes) {
                        $first[$suffix].Path | Should -Be (Join-Path $folder "new-20261130T184512.037Z-$suffix")
                        $second[$suffix].Path | Should -Be (Join-Path $folder "new-20261130T184512.038Z-$suffix")
                    }
                } finally { foreach ($file in $second.Values) { $file.Lock.Dispose() } }
                Add-BandwidthTestPlotRow $a (New-TestRow 1000)
                Save-BandwidthTestPlot $a 'test'
            } finally { foreach ($file in $first.Values) { $file.Lock.Dispose() } }
            $saved = Open-BandwidthTestPlot ([double]::NaN) $path
            try {
                $saved.Interval | Should -Be 5
                $saved.Series['peer-b'].Count | Should -Be 1
            } finally { $saved.Lock.Dispose() }
        }
    }

    It 'refuses to overwrite a file that is not one of its plots' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture; folder = $TestDrive } {
            . $fixture
            $path = Join-Path $folder 'foreign.svg'
            Set-Content -LiteralPath $path -Value '<svg xmlns="http://www.w3.org/2000/svg"/>'
            { Import-BandwidthTestPlot -Store (New-BandwidthTestPlotStore -Interval 1 -Path $path) } | Should -Throw '*isn''t a bandwidth test plot*'
        }
    }

    It 'keeps sub-bucket stream transitions, same-count state changes and gaps across checkpoints and append' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture; folder = $TestDrive } {
            . $fixture
            $path = Join-Path $folder 'stream-history.svg'
            $store = New-BandwidthTestPlotStore 10 $path
            Add-BandwidthTestPlotRow $store (New-TestRow 1000)
            $series = $store.Series['peer-b']
            $series.RecordStreams(1000, 1001, 2, 'adapting')
            $series.RecordStreams(1001, 1002, 2, 'adapting')
            $series.RecordStreams(1002, 1003, 4, 'adapting')
            $series.RecordStreams(1003, 1004, 4, 'steady')
            $copy = $series.Copy()
            $series.RecordStreams(1006, 1007, 4, 'steady')
            $copy.StreamCounts.Length | Should -Be 3
            Save-BandwidthTestPlot $store 'test'
            $next = New-BandwidthTestPlotStore 10 $path
            Import-BandwidthTestPlot $next
            $spans = $next.Series['peer-b'].StreamCounts
            $spans.Length | Should -Be 4
            $spans[0].End | Should -Be 1002
            $spans[2].State | Should -BeExactly 'steady'
            $spans[3].Start | Should -Be 1006
            $svg = [xml](ConvertTo-BandwidthTestSvg $next)
            $paths = $svg.SelectNodes('//*[local-name()="path" and *[local-name()="title"]]')
            $paths.Count | Should -Be 4
            $paths[0].ParentNode.ParentNode.GetAttribute('data-panel') | Should -BeExactly 'Rate'
            $svg.SelectNodes('//*[@data-panel="Loss"]//*[local-name()="title"]').Count | Should -Be 0
            $svg.svg.style | Should -Match 'prefers-color-scheme: dark'
            $paths[0].stroke | Should -Not -Be $paths[2].stroke
            $paths[0].GetAttribute('stroke-dasharray') | Should -Be '1 4'
            $paths[2].GetAttribute('stroke-dasharray') | Should -Be '12 4'
            $legend = $paths[0].ParentNode.SelectNodes('./*[local-name()="path" and not(@fill) and @stroke-width]')
            $legend.Count | Should -Be 2
            foreach ($i in 0, 1) {
                $legend[$i].GetAttribute('stroke-dasharray') | Should -Be $paths[2 * $i].GetAttribute('stroke-dasharray')
                $legend[$i].stroke | Should -Be $paths[2 * $i].stroke
            }
            $paths[1].d | Should -Match ' V '
            $paths[3].d | Should -Not -Match ' V '
        }
    }

    It 'marks an exceptional RTT bucket on the left axis while jitter stays on the right' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture; folder = $TestDrive } {
            . $fixture
            $store = New-BandwidthTestPlotStore 1 (Join-Path $folder 'peak.svg')
            foreach ($i in 0..9) {
                $row = New-TestRow (1000 + $i)
                $timing = @{ RttMsMin = 0.01; RttMsAvg = 0.05; RttMsMax = $(if ($i -eq 7) { 95.296 } else { 0.1 })
                    InJitterMs = 0.01; OutJitterMs = 0.02 }
                foreach ($key in $timing.Keys) { $row | Add-Member -NotePropertyName $key -NotePropertyValue $timing[$key] }
                Add-BandwidthTestPlotRow $store $row
            }
            $svg = [xml](ConvertTo-BandwidthTestSvg $store)
            $panel = $svg.SelectSingleNode('//*[@data-panel="Timing"]')
            $panel.InnerText | Should -Match 'RTT \(left\), peak 95\.296 ms'
            $panel.InnerText | Should -Match 'Inbound jitter \(right\)'
            $dots = $panel.SelectNodes('*[local-name()="circle"]')
            $dots.Count | Should -Be 1
            $dots[0].fill | Should -Be 'var(--rtt)'
            $dots[0].cx | Should -Be '1160'
            $traces = $panel.SelectNodes('*[local-name()="polyline"]')
            $traces[1].stroke | Should -Be 'var(--in-jitter)'
            $traces[2].stroke | Should -Be 'var(--out-jitter)'
            $traces[1].HasAttribute('stroke-dasharray') | Should -BeFalse
            $traces[2].HasAttribute('stroke-dasharray') | Should -BeFalse
        }
    }

    It 'scales loss from rare events through outages and uses the timing measurements available' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture; folder = $TestDrive } {
            . $fixture
            foreach ($case in @(
                @{ Loss = 0.0; Ceiling = '0.01%'; Timing = @{ InJitterMs = 0.12 }; Title = 'jitter' }
                @{ Loss = 0.0001; Ceiling = '0.00011%'; Timing = @{ RttMsMin = 25; RttMsAvg = 26; RttMsMax = 28 }; Title = 'RTT' }
                @{ Loss = 0.00001234; Ceiling = '1.36E-05%'; Timing = @{} }
                @{ Loss = 0.002; Ceiling = '0.0022%'; Timing = @{ OutJitterMs = 0.2 }; Title = 'jitter' }
                @{ Loss = 0.1; Ceiling = '0.11%'; Timing = @{} }
                @{ Loss = 1.0; Ceiling = '1.1%'; Timing = @{} }
                @{ Loss = 30.0; Ceiling = '33%'; Timing = @{} }
                @{ Loss = 95.0; Ceiling = '100%'; Timing = @{} }
                @{ Loss = 100.0; Ceiling = '100%'; Timing = @{} }
            )) {
                $store = New-BandwidthTestPlotStore 1 (Join-Path $folder 'scale.svg')
                $row = New-TestRow 1000
                $row.InLossMin = $row.InLossAvg = $row.InLossMax = $case.Loss
                foreach ($key in $case.Timing.Keys) {
                    Add-Member -InputObject $row -NotePropertyName $key -NotePropertyValue $case.Timing[$key]
                }
                Add-BandwidthTestPlotRow $store $row
                Save-BandwidthTestPlot $store 'scale test'
                $store = New-BandwidthTestPlotStore 1 $store.Path
                Import-BandwidthTestPlot $store
                $store.Series['peer-b'].Value(0, 7) | Should -Be $case.Loss
                $svg = [xml](ConvertTo-BandwidthTestSvg $store)
                $labels = $svg.SelectNodes('//*[@data-panel="Loss"]/*[local-name()="text" and contains(text(), "%")]')
                $labels[-1].InnerText | Should -Be $case.Ceiling
                $svg.SelectSingleNode('//*[@data-panel="Loss"]').InnerText.Contains('(log scale)') | Should -Be ($case.Loss -gt 1)
                $timing = $svg.SelectNodes('//*[@data-panel="Timing"]')
                if ($case.Title) {
                    $timing.Count | Should -Be 1
                    $timing[0].InnerText | Should -Match "peer-b, $($case.Title)"
                    $timing[0].InnerText | Should -Not -Match '\(right\)'
                    $timing[0].SelectNodes('*[local-name()="polyline"]').Count | Should -Be 1
                } else {
                    $timing.Count | Should -Be 0
                }
            }
        }
    }

    It 'plots zero, rare loss and severe spikes against the same labeled log ticks' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture; folder = $TestDrive } {
            . $fixture
            $store = New-BandwidthTestPlotStore 1 (Join-Path $folder 'mixed-loss.svg')
            $time = 1000
            foreach ($loss in 0, 0.001, 1, 20, 90, 0.001) {
                $row = New-TestRow $time
                $row.InLossMin = 0
                $row.InLossAvg = $row.InLossMax = $loss
                Add-BandwidthTestPlotRow $store $row
                $time++
            }
            $panel = ([xml](ConvertTo-BandwidthTestSvg $store)).SelectSingleNode('//*[@data-panel="Loss"]')
            $points = $panel.SelectSingleNode('*[local-name()="polyline"]').GetAttribute('points').Trim().Split(' ')
            $y = @($points | ForEach-Object { [double]($_.Split(',')[1]) })
            $tick = $panel.SelectSingleNode('*[local-name()="text" and text()="0.001%"]')
            $ticks = $panel.SelectNodes('*[local-name()="text" and @text-anchor="end" and contains(text(), "%")]')
            ($ticks | ForEach-Object InnerText) -join ',' | Should -Be '0%,0.001%,0.01%,0.1%,1%,10%,30%,99%'
            ([double]$ticks[-3].y - [double]$ticks[-2].y) | Should -BeGreaterOrEqual 14
            ([double]$ticks[-2].y - [double]$ticks[-1].y) | Should -BeGreaterOrEqual 14
            [Math]::Abs(([double]$tick.y - 4) - $y[1]) | Should -BeLessThan 0.11
            $y[5] | Should -Be $y[1]
            $span = $y[0] - $y[4]
            (($y[0] - $y[2]) / $span) | Should -BeGreaterThan 0.65
            (($y[3] - $y[4]) / $span) | Should -BeLessThan 0.12
            $band = $panel.SelectSingleNode('*[local-name()="polygon"]').GetAttribute('points')
            $band.StartsWith(($points -join ' ')) | Should -BeTrue
        }
    }

    It 'keeps v<Version> plots intact when they use older throughput accounting' -TestCases @(@{ Version = 2 }, @{ Version = 3 }) {
        param ($Version)
        InModuleScope Network-Tools -Parameters @{ folder = $TestDrive; version = $Version } {
            $path = Join-Path $folder "v$version.svg"
            $legacy = '<svg><metadata id="bwtest-data"><![CDATA[' + "bwtest-plot v$version interval=1`n" +
                'entity,time,InMin,InAvg,InMax,OutMin,OutAvg,OutMax,InLossMin,InLossAvg,InLossMax,OutLossMin,OutLossAvg,OutLossMax,RttMsMin,RttMsAvg,RttMsMax,InJitterMs,OutJitterMs' +
                "`n]]></metadata></svg>"
            [IO.File]::WriteAllText($path, $legacy)
            { Open-BandwidthTestPlot 1 $path } | Should -Throw "*v$version*"
            [IO.File]::ReadAllText($path) | Should -BeExactly $legacy
        }
    }

    It 'preserves the configured cadence in file names and SVG and the measured duration in CSV' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture; folder = $TestDrive } {
            . $fixture
            $interval = 1.0004
            Format-BandwidthTestInterval $interval | Should -Be '1.0004s'
            $path = Join-Path $folder 'precise.svg'
            $store = New-BandwidthTestPlotStore $interval $path
            $row = New-TestRow 1000
            $row.Interval = $interval
            $row.Seconds = 0.83004
            Add-BandwidthTestPlotRow $store $row
            Save-BandwidthTestPlot $store 'precise'
            Import-BandwidthTestPlot (New-BandwidthTestPlotStore $interval $path)
            ((ConvertTo-BandwidthTestCsvLine $row) -split ',')[1] | Should -Be '0.83004'
        }
    }

    It 'keeps sequential partial runs in the same aligned plot bucket' {
        InModuleScope Network-Tools -Parameters @{ folder = $TestDrive } {
            [void](Initialize-BandwidthTestEngine)
            $store = New-BandwidthTestPlotStore 60 (Join-Path $folder 'overlap.svg')
            foreach ($time in 1000.1, 1005.3) {
                $aggregator = New-BandwidthTestAggregator 60
                [void](Add-BandwidthTestSample $aggregator 'peer' $time (New-BandwidthTestSample -Dt 0.2 -InBytes 500))
                Add-BandwidthTestPlotRow $store @(Complete-BandwidthTestAggregator $aggregator)[0]
            }
            $store.Series['peer'].Count | Should -Be 2
            $store.Series['peer'].LastTime | Should -Be 1005.3
        }
    }

    It 'locks a plot for one run and releases it for the next run' {
        InModuleScope Network-Tools -Parameters @{ folder = $TestDrive } {
            $path = Join-Path $folder 'owned.svg'
            $first = Open-BandwidthTestPlot 1 $path
            try {
                { Open-BandwidthTestPlot 1 $path } | Should -Throw '*already in use*'
            } finally {
                $first.Lock.Dispose()
            }
            "$path.lock" | Should -Not -Exist
            $second = Open-BandwidthTestPlot 1 $path
            $second.Lock.Dispose()
        }
    }

    It 'submits checkpoints without saving a plot on the foreground runspace' {
        InModuleScope Network-Tools {
            $state = @{ Outputs = @(@{ Plot = @{ Series = @{ a = 'row' } } }); Clock = [Diagnostics.Stopwatch]::StartNew() }
            Mock Save-BandwidthTestPlot { throw 'This write belongs in the checkpoint worker' }
            Mock Start-BandwidthTestPlotCheckpoint { }
            Save-BandwidthTestOutputs -State $state
            Should -Invoke Start-BandwidthTestPlotCheckpoint -Times 1 -Exactly
            Should -Invoke Save-BandwidthTestPlot -Times 0 -Exactly
        }
    }

    It 'writes a checkpoint on its worker and reports completion' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture; folder = $TestDrive } {
            . $fixture
            $path = Join-Path $folder 'checkpoint.svg'
            $store = New-BandwidthTestPlotStore 1 $path
            Add-BandwidthTestPlotRow $store (New-TestRow 1000)
            $state = @{
                Outputs = @(@{ Interval = 1; Plot = $store }); PlotTitle = 'checkpoint'
                Clock = [Diagnostics.Stopwatch]::StartNew()
            }
            Save-BandwidthTestOutputs $state
            Complete-BandwidthTestPlotCheckpoint $state -Wait
            $state.LastError | Should -BeNullOrEmpty
            $state.LastSave | Should -Not -BeNullOrEmpty
            $path | Should -Exist
        }
    }

    It 'recovers a failed SVG checkpoint while a second plot keeps saving' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture; folder = $TestDrive } {
            . $fixture
            $path = Join-Path $folder 'blocked.svg'
            [void][IO.Directory]::CreateDirectory($path)
            $blocked = @{ Plot = (New-BandwidthTestPlotStore 1 $path); Interval = 1 }
            $good = @{ Plot = (New-BandwidthTestPlotStore 1 (Join-Path $folder 'healthy.svg')); Interval = 1 }
            $state = @{ Outputs = @($blocked,$good); OutputLimit = 8192; Clock = [Diagnostics.Stopwatch]::StartNew() }
            foreach ($output in $state.Outputs) { Write-BandwidthTestRow $state $output (New-TestRow 1000) }
            Start-BandwidthTestPlotCheckpoint $state
            Complete-BandwidthTestPlotCheckpoint $state -Wait
            $blocked.PlotError | Should -Not -BeNullOrEmpty
            $good.PlotError | Should -BeNullOrEmpty
            $good.Plot.Path | Should -Exist
            Write-BandwidthTestRow $state $blocked (New-TestRow 1001)
            $state.BufferedBytes | Should -BeGreaterThan 0
            [IO.Directory]::Delete($path)
            $blocked.PlotRetry = 0
            Start-BandwidthTestPlotCheckpoint $state -FailedOnly
            Complete-BandwidthTestPlotCheckpoint $state -Wait
            $blocked.PlotError | Should -BeNullOrEmpty
            $state.BufferedBytes | Should -Be 0
            $reopened = Open-BandwidthTestPlot 1 $path
            try { $reopened.Series['peer-b'].Count | Should -Be 2 } finally { $reopened.Lock.Dispose() }
        }
    }

    It 'reports a final SVG write failure to a headless caller' {
        InModuleScope Network-Tools {
            Mock Save-BandwidthTestPlot { throw 'Fixture write failure' }
            $state = @{
                Outputs = @(@{ Plot = @{ Series = @{ a = 'row' }; Path = 'fixture.svg' }; Aggregator = (New-BandwidthTestAggregator 1) })
                Clock = [Diagnostics.Stopwatch]::StartNew()
            }
            { Save-BandwidthTestOutputs -State $state -Final } | Should -Throw '*fixture.svg*Fixture write failure*'
        }
    }

    It 'attempts every final plot save and releases locks after an independent CSV failure' {
        InModuleScope Network-Tools {
            Mock Write-BandwidthTestRow { throw 'Fixture row failure' }
            Mock Save-BandwidthTestPlot { }
            $aggregator = New-BandwidthTestAggregator 1
            [void](Add-BandwidthTestSample $aggregator 'peer' 1000 (New-BandwidthTestSample -Dt 0.2))
            $csv = [pscustomobject]@{}
            $csv | Add-Member ScriptMethod Dispose { throw 'Fixture close failure' }
            $lock = [pscustomobject]@{ Closed = $false }
            $lock | Add-Member ScriptMethod Dispose { $this.Closed = $true }
            $state = @{
                Outputs = @(
                    @{ Interval = 1; Csv = $csv; Aggregator = $aggregator }
                    @{ Interval = 2; Plot = @{ Series = @{ a = 'row' }; Path = 'survivor.svg'; Lock = $lock }; Aggregator = (New-BandwidthTestAggregator 2) }
                )
                Clock = [Diagnostics.Stopwatch]::StartNew()
            }
            { Save-BandwidthTestOutputs $state -Final } | Should -Throw '*Fixture row failure*'
            Should -Invoke Save-BandwidthTestPlot -Times 1 -Exactly
            (Close-BandwidthTestOutputs $state.Outputs) | Should -Match 'Fixture close failure'
            $lock.Closed | Should -Be $true
        }
    }

    It 'preserves the final unsaved file and omitted count for reporting after the UI closes' {
        InModuleScope Network-Tools {
            Mock Save-BandwidthTestOutputs { throw 'capture.csv: disk full (2 unsaved rows)' }
            $state = @{ Omitted = 3 }
            $notices = @(Complete-BandwidthTestOutputSave $state $false)
            $notices.Count | Should -Be 2
            $notices[0] | Should -Match 'capture.csv.*2 unsaved rows'
            $notices[1] | Should -Match '3 output records were omitted'
        }
    }

    It 'recovers CSV rows in order while another output and the live summary continue' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            $sink = [pscustomobject]@{ Offline = $true; Lines = [Collections.Generic.List[string]]::new() }
            $sink | Add-Member ScriptMethod WriteLine { param ($line)
                if ($this.Offline) { throw [IO.IOException]::new('disk full') }
                $this.Lines.Add($line)
            }
            $out = @{ Csv = $sink; CsvPath = 'recover.csv'; Summary = $true }
            $healthy = @{ Csv = [IO.StringWriter]::new() }
            $view = New-BandwidthTestView 'peer-b'
            $state = @{ Outputs = @($out,$healthy); Views = @{ 'peer-b' = $view }; OutputLimit = 1048576
                Clock = [Diagnostics.Stopwatch]::StartNew() }
            $expected = @(foreach ($t in 1000..1004) {
                $row = New-TestRow $t
                Write-BandwidthTestRow $state $out $row
                Write-BandwidthTestRow $state $healthy $row
                ConvertTo-BandwidthTestCsvLine $row
            })
            $view.PeakIn1s | Should -Be 1e6
            $healthy.Csv.ToString().TrimEnd() -split '\r?\n' | Should -Be $expected
            $out.PendingCsv.Count | Should -Be 5
            $state.BufferedBytes | Should -BeGreaterThan 0
            ((Get-BandwidthTestOutputStatus $state) -join ' ') | Should -Match 'recover.csv.*disk full'
            $ctrlC = [ConsoleKeyInfo]::new([char]3, [ConsoleKey]::C, $false, $false, $true)
            Invoke-BandwidthTestKey $state $ctrlC | Should -BeTrue
            $state.ConfirmQuit | Should -BeTrue
            Invoke-BandwidthTestKey $state ([ConsoleKeyInfo]::new('n','N',$false,$false,$false)) | Should -BeTrue
            $state.ConfirmQuit | Should -BeFalse
            Invoke-BandwidthTestKey $state $ctrlC | Should -BeTrue
            $sink.Offline = $false
            Restore-BandwidthTestCsv $state $out -Final
            $sink.Lines.ToArray() | Should -Be $expected
            $state.BufferedBytes | Should -Be 0
            $out.CsvError | Should -BeNullOrEmpty
            Invoke-BandwidthTestKey $state $ctrlC | Should -BeFalse
        }
    }

    It 'bounds the shared output backlog and requires an explicit yes to abandon pending data' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            $sink = [pscustomobject]@{}
            $sink | Add-Member ScriptMethod WriteLine { throw 'disk full' }
            $a = @{ Csv = $sink; CsvPath = 'a.csv' }
            $b = @{ Csv = $sink; CsvPath = 'b.csv' }
            $row = New-TestRow 1000
            $state = @{ Outputs = @($a,$b); OutputLimit = 64 + 2 * (ConvertTo-BandwidthTestCsvLine $row).Length
                Clock = [Diagnostics.Stopwatch]::StartNew() }
            Write-BandwidthTestRow $state $a $row
            Write-BandwidthTestRow $state $b $row
            $a.PendingCsv.Count | Should -Be 1
            $b.PendingCsv.Count | Should -Be 0
            $state.BufferedBytes | Should -BeLessOrEqual $state.OutputLimit
            $state.Omitted | Should -Be 1
            $quit = [ConsoleKeyInfo]::new('q','Q',$false,$false,$false)
            Invoke-BandwidthTestKey $state $quit | Should -BeTrue
            Invoke-BandwidthTestKey $state $quit | Should -BeTrue
            Invoke-BandwidthTestKey $state ([ConsoleKeyInfo]::new('y','Y',$false,$false,$false)) | Should -BeFalse
            $state.DiscardConfirmed | Should -BeTrue
        }
    }

    It 'writes the CSV row even when appending the same row to a plot fails' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture } {
            . $fixture
            Mock Add-BandwidthTestPlotRow { throw 'Fixture plot append failure' }
            $writer = [IO.StringWriter]::new()
            try {
                $output = @{ Plot = @{ Path = 'fixture.svg' }; Csv = $writer }
                $state = @{}
                Write-BandwidthTestRow $state $output (New-TestRow 1000)
                $state.LastError | Should -Match 'Fixture plot append failure'
                $state.Omitted | Should -Be 1
                $writer.ToString() | Should -Match 'peer-b'
            } finally {
                $writer.Dispose()
            }
        }
    }

    It 'refuses malformed plot chronology without touching the existing file' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture; folder = $TestDrive } {
            . $fixture
            $path = Join-Path $folder 'chronology.svg'
            $store = New-BandwidthTestPlotStore 1 $path
            Add-BandwidthTestPlotRow $store (New-TestRow 1000)
            Save-BandwidthTestPlot $store 'chronology'
            $text = [IO.File]::ReadAllText($path)
            $record = @($text -split "`n" | Where-Object { $_ -like 'peer-b,*' })[0]
            $fixtureText = $text.Replace(']]></metadata>', "$record`n]]></metadata>")
            [IO.File]::WriteAllText($path, $fixtureText)
            { Import-BandwidthTestPlot (New-BandwidthTestPlotStore 1 $path) } | Should -Throw '*timestamp*'
            [IO.File]::ReadAllText($path) | Should -Be $fixtureText
        }
    }

    It 'refuses to mix bucket intervals in one plot' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture; folder = $TestDrive } {
            . $fixture
            $path = Join-Path $folder 'interval.svg'
            $store = New-BandwidthTestPlotStore -Interval 1 -Path $path
            Add-BandwidthTestPlotRow -Store $store -Row (New-TestRow 1000)
            Save-BandwidthTestPlot -Store $store -Title 'test'
            { Import-BandwidthTestPlot -Store (New-BandwidthTestPlotStore -Interval 5 -Path $path) } | Should -Throw '*not 5s*'
        }
    }

    It 'writes the CSV header once and appends later runs' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture; folder = $TestDrive } {
            . $fixture
            $path = Join-Path $folder 'log-5s.csv'
            foreach ($run in 1, 2) {
                $writer = Open-BandwidthTestCsv -Path $path
                $writer.WriteLine((ConvertTo-BandwidthTestCsvLine (New-TestRow (1000 * $run))))
                $file = [IO.File]::Open($path, 'Open', 'Read', 'ReadWrite')
                try { $file.Length | Should -BeGreaterThan $script:BandwidthTestCsvHeader.Length }
                finally { $file.Dispose() }
                $writer.Dispose()
            }
            $lines = @(Get-Content -LiteralPath $path)
            $lines.Count | Should -Be 3
            $lines[0] | Should -Be $script:BandwidthTestCsvHeader
            $rows = @(Import-Csv -LiteralPath $path)
            $rows[1].Peer | Should -Be 'peer-b'
            $rows[1].InBpsAvg | Should -Be '1000000'
            $rows[1].InLossPctMax | Should -Be '2'
        }
    }

    It 'appends a complete CSV row after a final row without a line terminator' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture; folder = $TestDrive } {
            . $fixture
            $path = Join-Path $folder 'no-newline.csv'
            $first = ConvertTo-BandwidthTestCsvLine (New-TestRow 1000 'original')
            [IO.File]::WriteAllText($path, "$script:BandwidthTestCsvHeader" + [char]10 + $first)
            $writer = Open-BandwidthTestCsv $path
            try {
                $writer.WriteLine((ConvertTo-BandwidthTestCsvLine (New-TestRow 1001 'later')))
            } finally {
                $writer.Dispose()
            }
            $rows = @(Import-Csv -LiteralPath $path)
            $rows.Count | Should -Be 2
            $rows[0].Peer | Should -Be 'original'
            $rows[1].Peer | Should -Be 'later'
        }
    }

    It 'refuses future-dated <History> before capture or socket startup and leaves it intact' -TestCases @(
        @{ History = 'measurements' }
        @{ History = 'stream spans' }
    ) {
        param ($History)
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture; folder = $TestDrive; History = $History } {
            . $fixture
            $path = Join-Path $folder 'future-1s.svg'
            $store = New-BandwidthTestPlotStore 1 $path
            $future = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() + 3600
            if ($History -eq 'measurements') {
                Add-BandwidthTestPlotRow $store (New-TestRow $future)
            } else {
                Add-BandwidthTestPlotRow $store (New-TestRow ($future - 7200))
                $store.Series['peer-b'].RecordStreams(($future - 2), $future, 2, 'steady')
            }
            Save-BandwidthTestPlot $store 'future'
            $before = [IO.File]::ReadAllText($path)
            Mock Open-BandwidthTestPacketObserver { throw 'Capture should never open' }
            {
                Invoke-BandwidthTest -Peer 127.0.0.1 -PacketRate 50 -Duration 1 -NoDisplay `
                    -OutputPath $folder -PlotFile 'future-1s.svg' -OutputPrefix 'future' -CsvInterval 1
            } | Should -Throw '*dated after the start of this run*'
            Should -Invoke Open-BandwidthTestPacketObserver -Times 0 -Exactly
            [IO.File]::ReadAllText($path) | Should -Be $before
            @(Get-ChildItem -LiteralPath $folder -Filter 'future-*.csv*').Count | Should -Be 0
            "$path.lock" | Should -Not -Exist
        }
    }

    It 'refuses to append to a CSV with other columns' {
        InModuleScope Network-Tools -Parameters @{ folder = $TestDrive } {
            $path = Join-Path $folder 'other.csv'
            Set-Content -LiteralPath $path -Value 'a,b,c'
            { Open-BandwidthTestCsv -Path $path } | Should -Throw '*different columns*'
        }
    }

    It 'requests Windows Npcap capture only after an available explicit opt-in' {
        InModuleScope Network-Tools {
            Mock Open-BandwidthTestPacketObserver { throw 'Stop before opening test sockets' }
            Mock Test-DhcpPacketPrivileges { $false }
            Mock Get-NpcapAccess { @{ available = $true } }
            $options = @{ Peer = '127.0.0.1'; PacketRate = 50; Duration = 1; NoDisplay = $true; NoPlot = $true }
            { Invoke-BandwidthTest @options } | Should -Throw '*Stop before opening test sockets*'
            Should -Invoke Get-NpcapAccess -Times 0 -Exactly
            Should -Invoke Open-BandwidthTestPacketObserver -Times 1 -Exactly -ParameterFilter { !$UseNpcap }
            { Invoke-BandwidthTest @options -UseNpcap } | Should -Throw '*Stop before opening test sockets*'
            Should -Invoke Get-NpcapAccess -Times 1 -Exactly
            Should -Invoke Open-BandwidthTestPacketObserver -Times 1 -Exactly -ParameterFilter { $UseNpcap }
        }
    }

    It 'preserves v1 plots and logs when their timing columns are missing' {
        InModuleScope Network-Tools -Parameters @{ fixture = $fixture; folder = $TestDrive } {
            . $fixture
            $path = Join-Path $folder 'legacy.svg'
            $legacy = '<svg><metadata id="bwtest-data"><![CDATA[bwtest-plot v1 interval=1' + "`nentity,time`n" + ']]></metadata></svg>'
            [IO.File]::WriteAllText($path, $legacy)
            { Import-BandwidthTestPlot -Store (New-BandwidthTestPlotStore 1 $path) } | Should -Throw '*v1*timing*'
            [IO.File]::ReadAllText($path) | Should -Be $legacy

            $csv = Join-Path $folder 'legacy.csv'
            $legacyHeader = 'Time,IntervalSeconds,Peer,InBpsMin,InBpsAvg,InBpsMax,OutBpsMin,OutBpsAvg,OutBpsMax,InLossPctMin,InLossPctAvg,InLossPctMax,OutLossPctMin,OutLossPctAvg,OutLossPctMax,InPackets,InLost,OutPackets,OutLost,Streams'
            [IO.File]::WriteAllText($csv, $legacyHeader)
            { Open-BandwidthTestCsv -Path $csv } | Should -Throw '*different columns*measurement layers*'
            [IO.File]::ReadAllText($csv) | Should -Be $legacyHeader
        }
    }
}

Describe 'Bandwidth test display' {
    It 'renders a connected peer before the first stream and timing samples arrive' {
        InModuleScope Network-Tools {
            $view = New-BandwidthTestView -Name 'peer' -Peer @{ Up = $true }
            $columns = [ordered]@{ 'RTT (ms)' = 8; 'In jitter (ms)' = 14; 'Out jitter (ms)' = 15; Streams = 7; State = 8 }
            $row = Format-BandwidthTestRow @{ BarStyle = 'Ascii' } $view 120 4 10 $columns ' ' -NoColor
            $row | Should -Match '^peer\s+0 \[ {10}\] 0\s*$'
        }
    }

    It 'shows TCP waiting and retry details despite a nonzero wire rate' {
        InModuleScope Network-Tools {
            $peer = @{ Up = $true; ExpectTcpIn = $true; ExpectTcpOut = $true; Sinks = @() }
            $view = New-BandwidthTestView -Name 'remote-peer-with-a-long-name' -Peer $peer
            Add-BandwidthTestViewSample $view (New-BandwidthTestSample -Dt 1 -InBytes 625 -OutBytes 625)
            $state = @{ BarStyle = 'Ascii' }
            $row = Format-BandwidthTestRow $state $view 32 28 10 @{} ' ' -NoColor
            $row | Should -Match 'TCP in/out waiting'
            $row.Length | Should -BeLessThan 32

            $peer.Sinks = @(@{ Sink = @{ Alive = $true } })
            $peer.PumpError = 'Connection refused'
            $row = Format-BandwidthTestRow $state $view 120 28 10 @{} ' ' -NoColor
            $row | Should -Match 'TCP out retrying\. Connection refused'
            $row | Should -Match (Format-SnmpBitRateShort 5000)

            $peer.TcpOutUp = $true
            $row = Format-BandwidthTestRow $state $view 120 28 10 @{} ' ' -NoColor
            $row | Should -Not -Match 'waiting|retrying|Connection refused'
        }
    }

    It 'divides the meter by directional rate and leaves idle meters empty' {
        InModuleScope Network-Tools {
            foreach ($case in @(
                @{ In = 100; Out = 100; Meter = '#####:::::' }
                @{ In = 300; Out = 100; Meter = '########::' }
                @{ In = 0; Out = 100; Meter = '::::::::::' }
                @{ In = 100; Out = 0; Meter = '##########' }
                @{ In = 0; Out = 0; Meter = '          ' }
            )) {
                $view = New-BandwidthTestView -Name 'test'
                Add-BandwidthTestViewSample $view (New-BandwidthTestSample -Dt 1 -InBytes $case.In -OutBytes $case.Out)
                $row = Format-BandwidthTestRow @{ BarStyle = 'Ascii' } $view 80 4 10 @{} ' ' -NoColor
                $row | Should -BeExactly ('test {0,5} [{1}] {2,-5}' -f (Format-SnmpBitRateShort ($case.In * 8)), $case.Meter, (Format-SnmpBitRateShort ($case.Out * 8)))
            }
        }
    }

    It 'renders peers, loss and the total within the terminal width' {
        InModuleScope Network-Tools {
            $engine = Initialize-BandwidthTestEngine
            $peerUp = @{ Name = 'core-a'; Up = $true; EverUp = $true; DownSince = 0.0 }
            $peerDown = @{ Name = 'core-b'; Up = $false; EverUp = $true; DownSince = 0.0 }
            $total = New-BandwidthTestView -Name 'Total' -Kind Total
            $views = [ordered]@{
                'core-a' = New-BandwidthTestView -Name 'core-a' -Peer $peerUp
                'core-b' = New-BandwidthTestView -Name 'core-b' -Peer $peerDown
                'Total'  = $total
            }
            $sample = New-BandwidthTestSample -Dt 1 -InBytes 1.25e7 -OutBytes 6e6 -InExpected 1000 -InReceived 990 -OutExpected 1000 -OutReceived 1000 -Streams 4 -StreamState 'adapting' -Timing @{
                RttCount = 2; RttSumMs = 0.5; RttMsMin = 0.2; RttMsMax = 0.3; InJitterMs = 0.012; OutJitterMs = 0.023
            }
            Add-BandwidthTestViewSample -View $views['core-a'] -Sample $sample -Count
            Add-BandwidthTestViewSample -View $total -Sample $sample -Count
            $state = @{
                Mode = 'Saturate'; ModeText = 'TCP saturate'; LocalName = 'here'; ListenText = 'listening on 5301'
                Clock = [System.Diagnostics.Stopwatch]::StartNew(); Views = $views; TotalView = $total; ShowTotal = $true
                Peers = @($peerUp, $peerDown); Events = [System.Collections.Generic.List[object]]::new()
                PlotIntervals = @(1.0); CsvIntervals = @(); LastSave = $null; LastError = $null; BarStyle = 'Block'
            }
            foreach ($size in @(120, 30), @(105, 6), @(60, 12), @(40, 8), @(12, 2), @(11, 8), @(3, 10), @(1, 1)) {
                $lines = Format-BandwidthTestFrame -State $state -Width $size[0] -Height $size[1] -NoColor
                $lines.Count | Should -BeLessOrEqual $size[1]
                foreach ($line in $lines) {
                    $line.Length | Should -BeLessOrEqual $size[0]
                }
            }
            $text = (Format-BandwidthTestFrame -State $state -Width 120 -Height 30 -NoColor) -join "`n"
            $text | Should -Match 'core-a'
            $text | Should -Match '100Mb'
            $text | Should -Match '1\.00%'
            $text | Should -Match 'RTT \(ms\)'
            $text | Should -Match '0\.25\s+0\.012\s+0\.023'
            $text | Should -Match '4\s+adapting'
            ((Format-BandwidthTestFrame -State $state -Width 60 -Height 12 -NoColor) -join "`n") | Should -Not -Match 'jitter'
            foreach ($width in 120, 160, 220) {
                $frame = Format-BandwidthTestFrame $state $width 12 -NoColor
                $heading, $row = $frame[2..3]
                foreach ($field in @{ 'RTT (ms)' = '0.25'; 'In jitter (ms)' = '0.012'; 'Out jitter (ms)' = '0.023'; 'Streams' = '4' }.GetEnumerator()) {
                    $offset = $heading.IndexOf($field.Key) + $field.Key.Length - $field.Value.Length
                    $row.Substring($offset, $field.Value.Length) | Should -BeExactly $field.Value
                }
                $row.IndexOf('adapting') | Should -Be $heading.IndexOf('State')
                $row.Length | Should -BeLessThan $width
                $row.IndexOf(']') | Should -BeLessOrEqual 81
                $colored = Format-BandwidthTestFrame $state $width 12
                ($colored[3] -replace '\x1b\[[0-9;]*m', '') | Should -BeExactly $row
            }
            $text | Should -Match 'lost'
            $text | Should -Match 'total'
            $text | Should -Not -Match ([char]27)
        }
    }
}

Describe 'Invoke-BandwidthTest on loopback' {
    BeforeAll {
        InModuleScope Network-Tools { [void](Initialize-BandwidthTestEngine) }

        function Get-FreeTestPort {
            Get-TestDualProtocolPort -UsedPorts $fixturePorts
        }

        function Start-TestInstance ([hashtable]$Parameters, [switch]$DropUdp, [int]$FlowBitsPerSecond, [switch]$TrackStreams,
            [hashtable]$ResolvedAddresses, [switch]$InboundControlOnly, [double]$RejectTcpDataSeconds,
            [int]$FailedDirectPort, [int]$FailedReversePort, [switch]$LegacyTcp) {
            if (-not ($Parameters.PacketRate -or $Parameters.Bandwidth -or $Parameters.Direction -eq 'Receive')) {
                $maximum = if ($Parameters.Streams) { $Parameters.Streams } else { $Parameters.MaxStreams }
                if ($FlowBitsPerSecond -lt 1 -or $FlowBitsPerSecond -gt 1200000 -or $maximum -lt 1 -or $maximum -gt 8) {
                    throw 'The loopback fixture requires a cap of eight flows at up to 1.2 Mbit/s each before opening sockets.'
                }
            }
            $shell = [powershell]::Create()
            $metrics = [System.Collections.Concurrent.ConcurrentDictionary[string, bool]]::new()
            $latest = [hashtable]::Synchronized(@{})
            [void]$shell.AddScript({
                    param ($ModulePath, $Parameters, $DropUdp, $FlowBitsPerSecond, $Metrics, $TrackStreams, $Latest,
                        $ResolvedAddresses, $InboundControlOnly, $RejectTcpDataSeconds, $FailedDirectPort, $FailedReversePort, $LegacyTcp, $TestPortsPath)
                    $ErrorActionPreference = 'Stop'
                    $module = Import-Module $ModulePath -Force -PassThru
                    . $TestPortsPath
                    if ($FailedDirectPort -or $FailedReversePort -or $LegacyTcp) {
                        & $module {
                            param ($DirectPort, $ReversePort, $Legacy)
                            if ($DirectPort) {
                                $script:FailedDirectPort = $DirectPort
                                function script:Update-BandwidthTestConnect {}
                                function script:New-BandwidthTestTcpPump {
                                    param ($State, $Peer, $Id, $Hello)
                                    $target = [net.IPEndPoint]::new($Peer.Endpoint.Address, $script:FailedDirectPort)
                                    return $State.Engine.TcpPump::new($target, $Hello, $Peer.TcpTxCounter, $Peer.Limiter,
                                        $State.LocalAddress, $Id, $Peer.Transport, $State.PacketObserver, $Peer.Name)
                                }
                            }
                            if ($ReversePort) {
                                $script:FailedReversePort = $ReversePort
                                $script:OriginalReverseDial = ${function:New-BandwidthTestReverseDial}
                                function script:New-BandwidthTestReverseDial {
                                    param ($State, $Endpoint, $Header)
                                    $target = [net.IPEndPoint]::new($Endpoint.Address, $script:FailedReversePort)
                                    & $script:OriginalReverseDial $State $target $Header
                                }
                            }
                            if ($Legacy) {
                                $script:OriginalHello = ${function:New-BandwidthTestHello}
                                function script:New-BandwidthTestHello {
                                    param ($State)
                                    $hello = (& $script:OriginalHello $State) | ConvertFrom-Json -AsHashtable
                                    $hello.Remove('reverse_tcp')
                                    $hello | ConvertTo-Json -Compress
                                }
                            }
                        } $FailedDirectPort $FailedReversePort $LegacyTcp
                    }
                    if ($RejectTcpDataSeconds) {
                        & $module {
                            param ($Seconds)
                            $script:RejectTcpDataUntil = $Seconds
                            $script:OriginalTestDataHello = ${function:Test-BandwidthTestDataHello}
                            function script:Test-BandwidthTestDataHello {
                                param ($State, $Peer, $Message)
                                if ($State.Clock.Elapsed.TotalSeconds -lt $script:RejectTcpDataUntil) { return $false }
                                & $script:OriginalTestDataHello @PSBoundParameters
                            }
                        } $RejectTcpDataSeconds
                    }
                    if ($ResolvedAddresses) {
                        & $module {
                            param ($Addresses, $InboundOnly)
                            $script:FixtureAddresses = $Addresses
                            function script:Resolve-BandwidthTestAddress {
                                param ($HostName, $LocalAddress)
                                return ,([ipaddress[]]$script:FixtureAddresses[$HostName])
                            }
                            if ($InboundOnly) { function script:Update-BandwidthTestConnect {} }
                        } $ResolvedAddresses $InboundControlOnly
                    }
                    if ($DropUdp) {
                        & (Get-Module Network-Tools) {
                            $script:OpenTestUdpSocket = ${function:New-BandwidthTestUdpSocket}
                            function script:New-BandwidthTestUdpSocket {
                                & $script:OpenTestUdpSocket -Port 0
                            }
                        }
                    }
                    if ($TrackStreams) {
                        & $module {
                            param ($Metrics, $Latest)
                            $script:LatestStreams = $Latest
                            $script:StreamMetrics = $Metrics
                            $script:OriginalBandwidthTick = (Get-Item Function:Invoke-BandwidthTestTick).ScriptBlock
                            function script:Open-BandwidthTestPacketObserver { }
                            function script:Invoke-BandwidthTestTick {
                                param ($State)
                                & $script:OriginalBandwidthTick @PSBoundParameters
                                $sample = foreach ($entry in $State.Peers) {
                                    $inbound = @($entry.Sinks | Where-Object { $_.Sink.Alive }).Count
                                    $outbound = @($entry.Pumps | Where-Object State -eq 'Up').Count
                                    "$inbound/$outbound/$($entry.Pumps.Count)"
                                }
                                $shape = $sample -join ' '
                                $wants = @($State.Peers | ForEach-Object { [int]$_.RemoteStats.StreamWant }) -join ' '
                                $script:LatestStreams.Sample = @{ Shape = $shape; Wants = $wants; Time = $State.Clock.Elapsed.TotalSeconds }
                                [void]$script:StreamMetrics.TryAdd($shape, $true)
                                [void]$script:StreamMetrics.TryAdd("limits=$($State.MaxStreams)/$($State.MaxPerPeer)/$($State.Streams)", $true)
                            }
                        } $Metrics $Latest
                    }
                    if ($FlowBitsPerSecond) {
                        & $module {
                            param ($FlowBitsPerSecond, $Metrics)
                            $script:FixtureFlowRate = $FlowBitsPerSecond / 8.0
                            $script:FixtureMetrics = $Metrics
                            $script:OriginalTcpPump = (Get-Item Function:New-BandwidthTestTcpPump).ScriptBlock
                            $script:OriginalStreamPlan = (Get-Item Function:Update-BandwidthStreamPlan).ScriptBlock
                            function script:Open-BandwidthTestPacketObserver { }
                            function script:New-BandwidthTestTcpPump {
                                param ($State, $Peer, [int]$Id, [byte[]]$Hello)
                                $Peer.Limiter = $State.Engine.RateLimiter::new($script:FixtureFlowRate)
                                & $script:OriginalTcpPump @PSBoundParameters
                            }
                            function script:Update-BandwidthEstimatePaths {
                                param ($Peer, [double]$Now)
                                $paths = @{}
                                foreach ($flow in $Peer.Pumps) {
                                    if ($flow.State -eq 'Up') {
                                        $paths[$flow.Id] = @{
                                            Rtt = 0.020; Window = $script:FixtureFlowRate * 0.020; Mss = 1440
                                            Time = $Now; Retransmitted = 0L; Recovery = $false
                                        }
                                    }
                                }
                                $Peer.Plan.EstimatePaths = $paths
                            }
                            function script:Update-BandwidthStreamPlan {
                                param ($Plan, [double]$Now, $Measurement, $RttMs, [bool]$Ready = $true,
                                    [int[]]$FlowIds = @(), $ProbeReport)
                                $count = & $script:OriginalStreamPlan @PSBoundParameters
                                if ($Plan.VerifiedSteady) { [void]$script:FixtureMetrics.TryAdd($Plan.ScoreMetric, $true) }
                                return $count
                            }
                        } $FlowBitsPerSecond $Metrics
                    }
                    Invoke-TestBandwidthInstance $Parameters
                }).AddArgument($modulePath).AddArgument($Parameters).AddArgument([bool]$DropUdp).
                    AddArgument($FlowBitsPerSecond).AddArgument($metrics).AddArgument([bool]$TrackStreams).AddArgument($latest).
                    AddArgument($ResolvedAddresses).AddArgument([bool]$InboundControlOnly).AddArgument($RejectTcpDataSeconds).
                    AddArgument($FailedDirectPort).AddArgument($FailedReversePort).AddArgument([bool]$LegacyTcp).AddArgument($testPortsPath)
            $inputBuffer = [Management.Automation.PSDataCollection[psobject]]::new()
            $inputBuffer.Complete()
            $output = [Management.Automation.PSDataCollection[psobject]]::new()
            $handle = $shell.BeginInvoke($inputBuffer, $output)
            $instance = @{ Shell = $shell; Handle = $handle; Output = $output; Metrics = $metrics; Latest = $latest }
            $loopbackFixtures.Add($instance)
            return $instance
        }

        function Wait-TestInstance ($Instance, [int]$TimeoutSeconds = 30, [switch]$AllowErrors) {
            try {
                if (-not $Instance.Handle.AsyncWaitHandle.WaitOne($TimeoutSeconds * 1000)) {
                    $Instance.Shell.Stop()
                    throw "A bandwidth test instance didn't finish within $TimeoutSeconds seconds."
                }
                [void]$Instance.Shell.EndInvoke($Instance.Handle)
                $Instance.Errors = @($Instance.Shell.Streams.Error)
                if (!$AllowErrors -and $Instance.Errors.Count) {
                    throw $Instance.Shell.Streams.Error[0]
                }
                $Instance.Warnings = @($Instance.Shell.Streams.Warning | ForEach-Object Message)
                return , @($Instance.Output)
            } finally {
                [void]$loopbackFixtures.Remove($Instance)
                $Instance.Shell.Dispose()
            }
        }

        function Wait-TestStreamSample ($Instance, [string]$Pattern) {
            $clock = [Diagnostics.Stopwatch]::StartNew()
            do {
                $sample = $Instance.Metrics.Keys | Where-Object { $_ -match $Pattern } | Select-Object -First 1
                if ($sample) { return $sample }
                if ($Instance.Handle.IsCompleted) {
                    [void](Wait-TestInstance $Instance)
                    break
                }
                Start-Sleep -Milliseconds 50
            } while ($clock.Elapsed.TotalSeconds -lt 8)
            throw "No stream sample matched '$Pattern'. Observed: $($Instance.Metrics.Keys -join ', ')"
        }

        function Wait-TestSustainedStreams ($Instance, [string]$Shape, [string]$Wants) {
            $clock = [Diagnostics.Stopwatch]::StartNew()
            $since = $null
            do {
                $row = $Instance.Latest.Sample
                if ($row -and $row.Shape -eq $Shape -and (-not $Wants -or $row.Wants -eq $Wants)) {
                    if ($null -eq $since) { $since = $row.Time }
                    if ($row.Time - $since -ge 1.5) { return }
                } else { $since = $null }
                if ($Instance.Handle.IsCompleted) { [void](Wait-TestInstance $Instance); break }
                Start-Sleep -Milliseconds 80
            } while ($clock.Elapsed.TotalSeconds -lt 15)
            throw "Expected sustained streams $Shape (peer wants $Wants), observed $($row.Shape) (peer wants $($row.Wants))"
        }

        function Assert-TestStreamLimits ($Instance, [int]$Total, [int]$PerPeer) {
            foreach ($sample in $Instance.Metrics.Keys) {
                if ($sample.StartsWith('limits=')) { continue }
                $reserved = 0
                foreach ($link in ($sample -split ' ')) {
                    $inbound, $outbound, $attempts = $link -split '/'
                    $combined = [int]$inbound + [int]$attempts
                    $combined | Should -BeLessOrEqual $PerPeer -Because "the observed stream sample was $sample"
                    $reserved += $combined
                }
                $reserved | Should -BeLessOrEqual $Total -Because "the observed stream sample was $sample"
            }
        }

        function Wait-TestCheckpoint ([string]$Plot, [int]$MinimumRows = 2, $Process) {
            $clock = [Diagnostics.Stopwatch]::StartNew()
            do {
                if ($Process -and $Process.HasExited) {
                    throw "The checkpoint fixture exited with code $($Process.ExitCode). $($Process.StandardError.ReadToEnd())"
                }
                try {
                    $text = [IO.File]::ReadAllText($Plot)
                    $rows = [regex]::Matches($text, '(?m)^127[.]0[.]0[.]1:[0-9]+,[0-9]+[.]?[0-9]*,[^\r\n]+').Value
                    if ($rows.Count -ge $MinimumRows) { return , $rows }
                } catch [IO.IOException] { }
                Start-Sleep -Milliseconds 100
            } while ($clock.Elapsed.TotalSeconds -lt 20)
            throw "No checkpoint with at least $MinimumRows rows appeared at $Plot."
        }

        function Open-TestPlot ([string]$Path) {
            & (Get-Module Network-Tools) {
                param ($PlotPath)
                $store = Open-BandwidthTestPlot 1 $PlotPath
                try { $store.Series.Values | ForEach-Object Count } finally { $store.Lock.Dispose() }
            } $Path
        }
    }

    BeforeEach {
        $loopbackFixtures = [System.Collections.Generic.List[hashtable]]::new()
        $fixturePorts = [System.Collections.Generic.HashSet[int]]::new()
    }
    AfterEach {
        foreach ($instance in $loopbackFixtures) {
            try {
                if (-not $instance.Handle.IsCompleted) { $instance.Shell.Stop() }
            } finally { $instance.Shell.Dispose() }
        }
    }

    It 'passes <Case> TCP budgets through the public command without opening data streams' -TestCases @(
        @{ Case = 'default'; Limits = @{}; Expected = '128/128/0' }
        @{ Case = 'explicit large'; Limits = @{ MaxStreams = 6001; MaxPerPeer = 5003; Streams = 5002 }; Expected = '6001/5003/5002' }
    ) {
        param ($Case, $Limits, $Expected)
        $portA = Get-FreeTestPort
        $portB = Get-FreeTestPort
        $settings = @{
            Peer = "127.0.0.1:$portB"; Port = $portA; Bandwidth = '100k'; NoPlot = $true; Duration = 0.6
        }
        $instance = Start-TestInstance ($settings + $Limits) -TrackStreams
        [void](Wait-TestInstance $instance)
        $instance.Metrics.Keys | Should -Contain "limits=$Expected"
        @($instance.Metrics.Keys | Where-Object { $_ -notlike 'limits=*' }) | Should -Be @('0/0/0')
    }

    It 'shares each endpoint budget across peers and directions with fixed and automatic sends' {
        $hubPort = Get-FreeTestPort
        $bothPort = Get-FreeTestPort
        $receivePort = Get-FreeTestPort
        $common = @{ Bandwidth = '300k'; ProbeRate = 10; Duration = 20; NoPlot = $true }
        $both = Start-TestInstance (@{
            Peer = "127.0.0.1:$hubPort"; Port = $bothPort; MaxStreams = 4; MaxPerPeer = 3
        } + $common) -TrackStreams
        $hub = Start-TestInstance (@{
            Peer = "127.0.0.1:$bothPort", "127.0.0.1:$receivePort"; Port = $hubPort
            Streams = 2; MaxStreams = 3; MaxPerPeer = 2
        } + $common) -TrackStreams

        [void](Wait-TestStreamSample $hub '^1/1/1 0/0/0$')
        [void](Wait-TestStreamSample $both '^1/1/1$')
        $receive = Start-TestInstance (@{
            Peer = "127.0.0.1:$hubPort"; Port = $receivePort; Direction = 'Receive'; MaxStreams = 4; MaxPerPeer = 4
        } + $common) -TrackStreams
        [void](Wait-TestStreamSample $hub '^1/1/1 0/1/1$')
        [void](Wait-TestStreamSample $receive '^1/0/0$')
        Assert-TestStreamLimits $hub 3 2
        Assert-TestStreamLimits $both 4 3
        Assert-TestStreamLimits $receive 4 4
    }

    It 'redistributes slots limited by remote contention and restores them when demand changes' {
        $a,$b,$c,$d,$e = @(1..5 | ForEach-Object { Get-FreeTestPort })
        $common = @{ Bandwidth = '300k'; MaxStreams = 6; MaxPerPeer = 6; NoPlot = $true; ProbeRate = 10 }
        $hub = Start-TestInstance (@{ Port = $b; Peer = "127.0.0.1:$a","127.0.0.1:$d","127.0.0.1:$e"; Direction = 'Receive' } + $common) -TrackStreams
        $null = Start-TestInstance (@{ Port = $c; Peer = "127.0.0.1:$a"; Direction = 'Receive' } + $common)
        $first = Start-TestInstance (@{ Port = $d; Peer = "127.0.0.1:$b"; Direction = 'Send'; Streams = 6 } + $common)
        $null = Start-TestInstance (@{ Port = $e; Peer = "127.0.0.1:$b"; Direction = 'Send'; Streams = 6 } + $common)
        $sender = Start-TestInstance (@{ Port = $a; Peer = "127.0.0.1:$b","127.0.0.1:$c"; Direction = 'Send'; Streams = 6 } + $common) -TrackStreams
        Wait-TestSustainedStreams $sender '0/2/2 0/4/4'
        Wait-TestSustainedStreams $hub '2/0/0 2/0/0 2/0/0'
        $first.Shell.Stop()
        Wait-TestSustainedStreams $sender '0/3/3 0/3/3'
        Assert-TestStreamLimits $sender 6 6
        Assert-TestStreamLimits $hub 6 6
    }

    It 'clears outbound demand when a receiver restarts as send-only on the same port' {
        $a,$b,$c = @(1..3 | ForEach-Object { Get-FreeTestPort })
        $common = @{ Bandwidth = '300k'; MaxStreams = 6; MaxPerPeer = 6; NoPlot = $true; ProbeRate = 10 }
        $old = Start-TestInstance (@{ Port = $b; Peer = "127.0.0.1:$a"; Direction = 'Receive' } + $common)
        $null = Start-TestInstance (@{ Port = $c; Peer = "127.0.0.1:$a"; Direction = 'Receive' } + $common)
        $hub = Start-TestInstance (@{ Port = $a; Peer = "127.0.0.1:$b","127.0.0.1:$c"; Streams = 6 } + $common) -TrackStreams
        Wait-TestSustainedStreams $hub '0/3/3 0/3/3'
        $old.Shell.Stop()
        $new = Start-TestInstance (@{ Port = $b; Peer = "127.0.0.1:$a"; Direction = 'Send'; Streams = 1 } + $common) -TrackStreams
        Wait-TestSustainedStreams $new '0/1/1' '0'
        Wait-TestSustainedStreams $hub '1/0/0 0/5/5'
        Assert-TestStreamLimits $hub 6 6
    }

    It 'lets a waiting fixed sender fill a slot released by a different peer' {
        $hubPort = Get-FreeTestPort
        $leftPort = Get-FreeTestPort
        $rightPort = Get-FreeTestPort
        $common = @{ Bandwidth = '300k'; ProbeRate = 10; Duration = 20; NoPlot = $true }
        $hub = Start-TestInstance (@{
            Peer = "127.0.0.1:$leftPort", "127.0.0.1:$rightPort"; Port = $hubPort
            Direction = 'Receive'; MaxStreams = 3; MaxPerPeer = 2
        } + $common) -TrackStreams
        $left = Start-TestInstance (@{
            Peer = "127.0.0.1:$hubPort"; Port = $leftPort; Direction = 'Send'; Streams = 2; MaxStreams = 2; MaxPerPeer = 2
        } + $common) -TrackStreams
        $right = Start-TestInstance (@{
            Peer = "127.0.0.1:$hubPort"; Port = $rightPort; Direction = 'Send'; Streams = 2; MaxStreams = 2; MaxPerPeer = 2
        } + $common) -TrackStreams

        $full = Wait-TestStreamSample $hub '^(2/0/0 1/0/0|1/0/0 2/0/0)$'
        if ($full.StartsWith('2/')) {
            $left.Shell.Stop()
            [void](Wait-TestStreamSample $hub '^0/0/0 2/0/0$')
        } else {
            $right.Shell.Stop()
            [void](Wait-TestStreamSample $hub '^2/0/0 0/0/0$')
        }
        Assert-TestStreamLimits $hub 3 2
        Assert-TestStreamLimits $left 2 2
        Assert-TestStreamLimits $right 2 2
    }

    It 'steers both directions over real control channels with a per-flow loopback cap' {
        $portA = Get-FreeTestPort
        $portB = Get-FreeTestPort
        $common = @{ Duration = 84; MaxStreams = 8; MaxPerPeer = 8; CsvInterval = 1; CsvFile = 'bwtest-1s.csv'; NoPlot = $true }
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $a = Start-TestInstance (@{ Peer = "127.0.0.1:$portB"; Port = $portA; OutputPath = (Join-Path $TestDrive steer-a) } + $common) -FlowBitsPerSecond 1200000
        $b = Start-TestInstance (@{ Peer = "127.0.0.1:$portA"; Port = $portB; OutputPath = (Join-Path $TestDrive steer-b) } + $common) -FlowBitsPerSecond 1200000
        foreach ($entry in @(@{ Instance = $a; Name = 'steer-a' }, @{ Instance = $b; Name = 'steer-b' })) {
            $result = (Wait-TestInstance $entry.Instance 105)[0]
            $result.Seconds | Should -BeGreaterThan 79
            $result.Seconds | Should -BeLessOrEqual 85
            $result.OutAvgBps | Should -BeGreaterThan 2.6e6
            $result.OutAvgBps | Should -BeLessThan 10e6
            $result.InLayer | Should -Match 'TCP.*UDP'
            @($entry.Instance.Metrics.Keys) | Should -Be @('Payload')
            $csv = Join-Path $TestDrive "$($entry.Name)/bwtest-1s.csv"
            $rows = @(Import-Csv -LiteralPath $csv | Where-Object Peer -ne 'Total')
            @($rows | Where-Object Streams -eq 2).Count | Should -BeGreaterThan 0
            $last = @($rows | Where-Object { [double]$_.OutBpsAvg -gt 0 } | Select-Object -Last 5)
            @($last | Where-Object { $_.StreamState -eq 'steady' -and [int]$_.Streams -ge 3 }).Count |
                Should -BeGreaterOrEqual 4
        }
        $clock.Elapsed.TotalSeconds | Should -BeLessThan 105
    }

    It 'measures a full short window through a receive-only peer with a longer local duration' {
        $portA = Get-FreeTestPort
        $portB = Get-FreeTestPort
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $a = Start-TestInstance @{
            Peer = "127.0.0.1:$portB"; Port = $portA; Duration = 10; MaxStreams = 2; Direction = 'Send'; NoPlot = $true
        } -FlowBitsPerSecond 1200000
        $b = Start-TestInstance @{
            Peer = "127.0.0.1:$portA"; Port = $portB; Duration = 36; Direction = 'Receive'; NoPlot = $true
        } -FlowBitsPerSecond 1200000
        $result = (Wait-TestInstance $a 43)[0]
        $clock.Elapsed.TotalSeconds | Should -BeLessThan 43
        $result.Seconds | Should -BeGreaterOrEqual 9.5
        $result.Seconds | Should -BeLessOrEqual 10.5
        $result.OutAvgBps | Should -BeGreaterThan 2.0e6
        $result.InPackets | Should -Be 0
        @($a.Warnings | Where-Object { $_ -like '*Failed to stabilize*' }).Count | Should -Be 0
        @($a.Metrics.Keys) | Should -Be @('Payload')
        $receiver = (Wait-TestInstance $b 13)[0]
        $receiver.InAvgBps | Should -BeGreaterThan 2e6
        $receiver.OutAvgBps | Should -BeLessThan 100000
        $clock.Elapsed.TotalSeconds | Should -BeLessThan 43
    }

    It 'reports only connected time with a <Mode> peer that reaches its explicit duration' -TestCases @(
        @{ Mode = 'receive-only'; Settings = @{ Direction = 'Receive' } }
        @{ Mode = 'fixed-stream'; Settings = @{ Streams = 1 } }
        @{ Mode = 'paced'; Settings = @{ Bandwidth = '800k'; Streams = 1 } }
    ) {
        param ($Mode, $Settings)
        $portA = Get-FreeTestPort
        $portB = Get-FreeTestPort
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $a = Start-TestInstance @{
            Peer = "127.0.0.1:$portB"; Port = $portA; Duration = 10; MaxStreams = 5; NoPlot = $true
        } -FlowBitsPerSecond 1200000
        $b = Start-TestInstance (@{
            Peer = "127.0.0.1:$portA"; Port = $portB; Duration = 4; NoPlot = $true
        } + $Settings) -FlowBitsPerSecond 1200000
        $receiver = (Wait-TestInstance $b 9)[0]
        $clock.Elapsed.TotalSeconds | Should -BeLessThan 9
        $receiver.Seconds | Should -BeLessOrEqual 4.3
        $result = (Wait-TestInstance $a 37)[0]
        $clock.Elapsed.TotalSeconds | Should -BeLessThan 43
        $result.Seconds | Should -BeGreaterThan 1.5
        $result.Seconds | Should -BeLessOrEqual 4.5
        $result.OutAvgBps | Should -BeGreaterThan 2e6
        @($a.Warnings | Where-Object { $_ -like '*Failed to stabilize*' }).Count | Should -Be 1
    }

    It 'flushes the final partial bucket on orderly headless stop and emits no summary' {
        $portA = Get-FreeTestPort
        $portB = Get-FreeTestPort
        $folder = Join-Path $TestDrive orderly-stop
        $a = Start-TestInstance @{
            Peer = "127.0.0.1:$portB"; Port = $portA; PacketRate = 50; OutputPath = $folder
            CsvInterval = 1; CheckpointSeconds = 2; PlotFile = 'bwtest-1s.svg'; CsvFile = 'bwtest-1s.csv'
        }
        $b = Start-TestInstance @{ Peer = "127.0.0.1:$portA"; Port = $portB; PacketRate = 50; NoPlot = $true }
        $plot = Join-Path $folder 'bwtest-1s.svg'
        $before = Wait-TestCheckpoint $plot
        Start-Sleep -Milliseconds 500
        $csv = Join-Path $folder 'bwtest-1s.csv'
        $beforeCsv = @(Import-Csv -LiteralPath $csv).Count
        $a.Shell.Stop()
        try {
            [void]$a.Shell.EndInvoke($a.Handle)
            throw 'The stopped fixture unexpectedly completed.'
        } catch [Management.Automation.MethodInvocationException] {
            $_.Exception.InnerException | Should -BeOfType ([Management.Automation.PipelineStoppedException])
        }
        $a.Output.Count | Should -Be 0
        $finalRows = Open-TestPlot $plot
        $finalRows | Should -BeGreaterThan $before.Count
        $finalRows | Should -BeGreaterThan $beforeCsv
        @(Import-Csv -LiteralPath $csv).Count | Should -Be $finalRows
    }

    It 'preserves the last checkpoint after an abrupt process kill and resumes the same series' {
        $portA = Get-FreeTestPort
        $portB = Get-FreeTestPort
        $folder = Join-Path $TestDrive abrupt-stop
        $b = Start-TestInstance @{ Peer = "127.0.0.1:$portA"; Port = $portB; PacketRate = 50; NoPlot = $true }
        $startInfo = [Diagnostics.ProcessStartInfo]::new((Get-Process -Id $PID).Path)
        $startInfo.UseShellExecute = $false
        $startInfo.RedirectStandardError = $true
        $startInfo.RedirectStandardOutput = $true
        $fixture = Join-Path $PSScriptRoot 'Invoke-BandwidthFixturePeer.ps1'
        foreach ($argument in '-NoProfile', '-File', $fixture, $modulePath, $folder, "$portA", "$portB") {
            $startInfo.ArgumentList.Add($argument)
        }
        $child = [Diagnostics.Process]::Start($startInfo)
        $plot = Join-Path $folder 'bwtest-1s.svg'
        try {
            $checkpoint = Wait-TestCheckpoint $plot -Process $child
        } finally {
            if (-not $child.HasExited) { $child.Kill() }
            if (-not $child.WaitForExit(5000)) { throw 'The fixture process did not exit after kill.' }
            $child.Dispose()
        }
        Open-TestPlot $plot | Should -BeGreaterOrEqual $checkpoint.Count
        $csv = Join-Path $folder 'bwtest-1s.csv'
        $savedCsv = [IO.File]::ReadAllText($csv)
        Start-Sleep -Seconds 2
        $resumed = Start-TestInstance @{
            Peer = "127.0.0.1:$portB"; Port = $portA; PacketRate = 50; OutputPath = $folder
            PlotFile = $plot; CsvFile = $csv; CsvInterval = 1; Duration = 3
        }
        $result = (Wait-TestInstance $resumed)[0]
        $result.InPackets | Should -BeGreaterThan 50
        $final = Wait-TestCheckpoint $plot ($checkpoint.Count + 2)
        $final[0..($checkpoint.Count - 1)] | Should -Be $checkpoint
        $svg = [IO.File]::ReadAllText($plot)
        ([xml]$svg).SelectNodes("//*[local-name()='g' and @data-panel='Rate']").Count | Should -Be 1
        $ratePanel = ([xml]$svg).SelectNodes("//*[local-name()='g' and @data-panel='Rate']//*[local-name()='polyline']")
        $ratePanel.Count | Should -Be 4
        $continuedCsv = [IO.File]::ReadAllText($csv)
        $continuedCsv.StartsWith($savedCsv, [StringComparison]::Ordinal) | Should -BeTrue
        $continuedCsv.Length | Should -BeGreaterThan $savedCsv.Length
        @(Get-Content -LiteralPath $csv | Where-Object { $_ -like 'Time,*' }).Count | Should -Be 1
        @(Import-Csv -LiteralPath $csv | Where-Object Peer -ne "127.0.0.1:$portB").Count | Should -Be 0
    }

    It 'plots receiver goodput independently for paced TCP and header-only UDP directions' {
        $portA = Get-FreeTestPort
        $portB = Get-FreeTestPort
        $a = Start-TestInstance @{
            Peer = "127.0.0.1:$portB"; Port = $portA; PacketRate = 100; PacketSize = 52
            Duration = 4; Goodput = $true; OutputPath = $TestDrive; PlotFile = 'mixed-goodput-1s.svg'
        }
        $b = Start-TestInstance @{
            Peer = "127.0.0.1:$portA"; Port = $portB; Bandwidth = '100k'; Streams = 1
            ProbeRate = 1000; Duration = 4; NoPlot = $true
        }
        $null = Wait-TestInstance $a
        $null = Wait-TestInstance $b
        @($a.Warnings + $b.Warnings) | Should -BeNullOrEmpty
        $path = Join-Path $TestDrive 'mixed-goodput-1s.svg'
        $svg = Get-Content -LiteralPath $path -Raw
        $svg | Should -Match 'data-panel="Goodput"'
        InModuleScope Network-Tools -Parameters @{ path = $path } {
            $store = New-BandwidthTestPlotStore 1 $path
            Import-BandwidthTestPlot $store
            $series = @($store.Series.Values)[0]
            $series.HasData(18) | Should -BeTrue
            $series.HasData(21) | Should -BeTrue
            $inbound = for ($i = 0; $i -lt $series.Count; $i++) {
                $rate = $series.Value($i, 18)
                if (-not [double]::IsNaN($rate)) { $rate }
                $rate = $series.Value($i, 21)
                if (-not [double]::IsNaN($rate)) { $rate | Should -Be 0 }
            }
            ($inbound | Measure-Object -Maximum).Maximum | Should -BeGreaterThan 50000
        }
    }

    It 'measures sub-millisecond-scale RTT and both jitter directions at five packets per second' {
        $portA = Get-FreeTestPort
        $portB = Get-FreeTestPort
        $common = @{ PacketRate = 5; PacketSize = 52; Duration = 4; NoPlot = $true }
        $a = Start-TestInstance (@{ Peer = "127.0.0.1:$portB"; Port = $portA } + $common)
        $b = Start-TestInstance (@{ Peer = "127.0.0.1:$portA"; Port = $portB } + $common)
        foreach ($instance in $a, $b) {
            $row = (Wait-TestInstance $instance)[0]
            $row.RttMsAvg | Should -Not -BeNullOrEmpty
            $row.RttMsAvg | Should -BeLessThan 5
            $row.RttMsMin | Should -BeLessOrEqual $row.RttMsAvg
            $row.RttMsMax | Should -BeGreaterOrEqual $row.RttMsAvg
            $row.InJitterMs | Should -Not -BeNullOrEmpty
            $row.OutJitterMs | Should -Not -BeNullOrEmpty
        }
    }

    It 'leaves a gap in all timing traces between two sessions on the same port' {
        $portA = Get-FreeTestPort
        $portB = Get-FreeTestPort
        $path = Join-Path $TestDrive 'timing.svg'
        $recorder = Start-TestInstance @{ LocalAddress = '127.0.0.1'; Peer = "127.0.0.1:$portB"; Port = $portA
            PacketRate = 50; Duration = 16; PlotInterval = 0.5; PlotFile = $path }
        $short = @{ LocalAddress = '127.0.0.1'; Peer = "127.0.0.1:$portA"; Port = $portB; PacketRate = 50; Duration = 4; NoPlot = $true }
        [void](Wait-TestInstance (Start-TestInstance $short))
        $stopped = [datetimeoffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0
        Start-Sleep -Milliseconds 1600
        [void](Wait-TestInstance (Start-TestInstance $short))
        [void](Wait-TestInstance $recorder)
        $svg = [xml](Get-Content -LiteralPath $path -Raw)
        $data = $svg.SelectSingleNode('//*[@id="bwtest-data"]').InnerText.Trim() -split '\r?\n' | Select-Object -Skip 1 | ConvertFrom-Csv
        $gap = @($data | Where-Object { [double]$_.time -ge $stopped -and [double]$_.time + 0.5 -le $stopped + 1.6 })
        $gap.Count | Should -BeGreaterThan 0
        foreach ($row in $gap) {
            $row.InJitterMs | Should -BeNullOrEmpty
            $row.OutJitterMs | Should -BeNullOrEmpty
            $row.RttMsAvg | Should -BeNullOrEmpty
        }
        foreach ($stroke in 'var(--rtt)', 'var(--in-jitter)', 'var(--out-jitter)') {
            $svg.SelectNodes("//*[@data-panel='Timing']/*[local-name()='polyline' and @stroke='$stroke']").Count | Should -BeGreaterOrEqual 2
        }
    }

    It 'reports all packets lost when UDP is dropped and TCP control stays up' {
        $portA = Get-FreeTestPort
        $portB = Get-FreeTestPort
        $common = @{ PacketRate = 100; Duration = 3; NoPlot = $true }
        $discard = [System.Net.Sockets.UdpClient]::new($portB)
        try {
            $a = Start-TestInstance (@{ Peer = "127.0.0.1:$portB"; Port = $portA } + $common)
            $b = Start-TestInstance (@{ Peer = "127.0.0.1:$portA"; Port = $portB; Direction = 'Receive' } + $common) -DropUdp
            $sender = (Wait-TestInstance $a)[0]
            $receiver = (Wait-TestInstance $b)[0]
            $sender.OutLossPct | Should -Be 100
            $receiver.InLossPct | Should -Be 100
            $receiver.InPackets | Should -BeGreaterThan 100
            $receiver.InLost | Should -Be $receiver.InPackets
            $receiver.RttMsAvg | Should -BeNullOrEmpty
        } finally {
            $discard.Dispose()
        }
    }

    It 'reports jitter and loss with a receive-only peer and leaves RTT empty' {
        $portA = Get-FreeTestPort
        $portB = Get-FreeTestPort
        $common = @{ PacketRate = 50; Duration = 3; NoPlot = $true }
        $a = Start-TestInstance (@{ Peer = "127.0.0.1:$portB"; Port = $portA } + $common)
        $b = Start-TestInstance (@{ Peer = "127.0.0.1:$portA"; Port = $portB; Direction = 'Receive' } + $common)
        $sender = (Wait-TestInstance $a)[0]
        $receiver = (Wait-TestInstance $b)[0]
        $sender.OutLossPct | Should -Be 0
        $sender.OutJitterMs | Should -Not -BeNullOrEmpty
        $sender.RttMsAvg | Should -BeNullOrEmpty
        $receiver.InLossPct | Should -Be 0
        $receiver.InJitterMs | Should -Not -BeNullOrEmpty
        $receiver.RttMsAvg | Should -BeNullOrEmpty
    }

    It 'keeps test traffic one-way when a send-only peer meets a default peer' {
        $portA = Get-FreeTestPort
        $portB = Get-FreeTestPort
        $common = @{ Bandwidth = '2M'; ProbeRate = 100; Duration = 3; NoPlot = $true }
        $a = Start-TestInstance (@{ Peer = "127.0.0.1:$portB"; Port = $portA; Direction = 'Send' } + $common)
        $b = Start-TestInstance (@{ Peer = "127.0.0.1:$portA"; Port = $portB } + $common)
        $sender = (Wait-TestInstance $a)[0]
        $receiver = (Wait-TestInstance $b)[0]
        @($a.Warnings + $b.Warnings) | Should -BeNullOrEmpty
        $sender.InAvgBps | Should -BeGreaterThan 0
        $sender.InPackets | Should -Be 0
        $sender.OutAvgBps | Should -BeGreaterThan 1e6
        $sender.OutLossPct | Should -Be 0
        $receiver.InAvgBps | Should -BeGreaterThan 1e6
        $receiver.OutAvgBps | Should -BeGreaterThan 0
        $receiver.OutAvgBps | Should -BeLessThan $receiver.InAvgBps
    }

    It 'reports only TCP directions that never came up when data hellos are <Case>' -ForEach @(
        @{ Case = 'rejected throughout'; RejectFor = 30; Recovers = $false }
        @{ Case = 'accepted after retries'; RejectFor = 2; Recovers = $true }
    ) {
        $portA = Get-FreeTestPort
        $portB = Get-FreeTestPort
        $common = @{ Bandwidth = '500k'; Streams = 1; ProbeRate = 10; Duration = 5; NoPlot = $true }
        $a = Start-TestInstance (@{ Peer = "127.0.0.1:$portB"; Port = $portA } + $common)
        $b = Start-TestInstance (@{ Peer = "127.0.0.1:$portA"; Port = $portB } + $common) -RejectTcpDataSeconds $RejectFor
        $dialer = (Wait-TestInstance $a)[0]
        $receiver = (Wait-TestInstance $b)[0]
        $dialer.InAvgBps | Should -BeGreaterThan 2e5
        $dialer.OutAvgBps | Should -BeGreaterThan 0
        if ($Recovers) {
            $receiver.InAvgBps | Should -BeGreaterThan 5e4
            @($a.Warnings + $b.Warnings) | Should -BeNullOrEmpty
        } else {
            $receiver.InAvgBps | Should -BeLessThan 5e4
            $a.Warnings.Count | Should -Be 1
            $a.Warnings[0] | Should -Match '^127\.0\.0\.1:\d+ TCP out data never came up\. \S'
            $b.Warnings.Count | Should -Be 1
            $b.Warnings[0] | Should -Match '^127\.0\.0\.1:\d+ TCP in data never came up$'
        }
    }

    It 'reports <Case> when one TCP peer cannot dial' -ForEach @(
        @{ Case = 'bidirectional delivery after reverse setup'; ReverseFails = $false; Legacy = $false }
        @{ Case = 'the reverse dial failure'; ReverseFails = $true; Legacy = $false }
        @{ Case = 'the direct dial failure with an older peer'; ReverseFails = $false; Legacy = $true }
    ) {
        $portA = Get-FreeTestPort
        $portB = Get-FreeTestPort
        $refusedPort = Get-FreeTestPort
        $common = @{ Bandwidth = '500k'; Streams = 2; MaxStreams = 4; MaxPerPeer = 4; Duration = 6; NoPlot = $true; LiveSnapshot = $true }
        $reversePort = if ($ReverseFails) { $refusedPort } else { 0 }
        if ($ReverseFails) { $common.Duration = 16 }
        $a = Start-TestInstance (@{ Peer = "127.0.0.1:$portB"; Port = $portA } + $common) -FailedReversePort $reversePort -LegacyTcp:$Legacy
        $b = Start-TestInstance (@{ Peer = "127.0.0.1:$portA"; Port = $portB } + $common) -FailedDirectPort $refusedPort -TrackStreams
        $recordsA = Wait-TestInstance $a
        $recordsB = Wait-TestInstance $b
        $resultA = $recordsA.Where({ $_.Peer -eq "127.0.0.1:$portB" })[0]
        $resultB = $recordsB.Where({ $_.Peer -eq "127.0.0.1:$portA" })[0]
        $snapshotsA = @($recordsA.Rows | Where-Object { $_.Kind -eq 'Peer' -and $_.Status -eq 'Up' })
        $snapshotsB = @($recordsB.Rows | Where-Object { $_.Kind -eq 'Peer' -and $_.Status -eq 'Up' })
        $resultA.OutAvgBps | Should -BeGreaterThan 2e5
        $resultB.InAvgBps | Should -BeGreaterThan 2e5
        if ($Legacy -or $ReverseFails) {
            $b.Warnings.Count | Should -Be 1
            $b.Warnings[0] | Should -Match 'TCP out data never came up\. '
            $resultA.InAvgBps | Should -BeLessThan 5e4
            if ($ReverseFails) {
                $b.Warnings[0] | Should -Match 'Reverse TCP failed: peer could not open the data socket'
                $a.Warnings[0] | Should -Match 'TCP in data never came up\. Reverse TCP could not open the data socket'
                $snapshotsB[-1].TcpStatus | Should -Match 'Reverse TCP failed'
                $snapshotsA[-1].TcpStatus | Should -Match 'Reverse TCP could not open the data socket'
            } else {
                $b.Warnings[0] | Should -Not -Match 'Reverse TCP'
            }
        } else {
            $resultA.InAvgBps | Should -BeGreaterThan 2e5
            $resultB.OutAvgBps | Should -BeGreaterThan 2e5
            $b.Metrics.Keys | Should -Contain '2/2/2'
            foreach ($snapshots in @($snapshotsA, $snapshotsB)) {
                $snapshots[0].TcpStatus | Should -Match '(waiting|retrying)'
                $snapshots[-1].TcpStatus | Should -BeNullOrEmpty
            }
            @($a.Warnings + $b.Warnings) | Should -BeNullOrEmpty
        }
    }

    It 'measures UDP throughput and loss both ways at a fixed packet rate' {
        $portA = Get-FreeTestPort
        $portB = Get-FreeTestPort
        $common = @{ PacketRate = 200; PacketSize = 200; Duration = 4; NoPlot = $true }
        $a = Start-TestInstance (@{ Peer = "127.0.0.1:$portB"; Port = $portA } + $common)
        $b = Start-TestInstance (@{ Peer = "127.0.0.1:$portA"; Port = $portB } + $common)
        $resultA = Wait-TestInstance $a
        $resultB = Wait-TestInstance $b

        foreach ($result in $resultA, $resultB) {
            $result.Count | Should -Be 1
            $result[0].InLayer | Should -Not -BeNullOrEmpty
            $result[0].OutLayer | Should -Not -BeNullOrEmpty
            $result[0].InPackets | Should -BeGreaterThan 400
            $result[0].InLost | Should -Be 0
            $result[0].OutLossPct | Should -Be 0

            $result[0].InAvgBps | Should -BeGreaterThan 250000
            $result[0].InAvgBps | Should -BeLessThan 400000
        }
        $resultA[0].Peer | Should -Be "127.0.0.1:$portB"
    }

    It 'treats equivalent endpoint spellings as one peer and one UDP sequence space' {
        $portA = Get-FreeTestPort
        $portB = Get-FreeTestPort
        $common = @{ PacketRate = 60; Duration = 3; NoPlot = $true }
        $a = Start-TestInstance (@{ Peer = @("127.0.0.1:$portB", "[::ffff:127.0.0.1]:$portB"); Port = $portA } + $common)
        $b = Start-TestInstance (@{ Peer = "127.0.0.1:$portA"; Port = $portB } + $common)
        $sender = Wait-TestInstance $a
        $receiver = Wait-TestInstance $b
        $sender.Count | Should -Be 1
        $sender[0].InPackets | Should -BeGreaterThan 60
        $receiver[0].InLost | Should -Be 0
    }

    It 'paces TCP to -Bandwidth, probes loss alongside, and writes plots and CSV' {
        $portA = Get-FreeTestPort
        $portB = Get-FreeTestPort
        $folderA = Join-Path $TestDrive 'a'
        $folderB = Join-Path $TestDrive 'b'
        $common = @{ Bandwidth = '4M'; ProbeRate = 200; Duration = 5; PlotInterval = 1, 2; CsvInterval = 1 }
        $a = Start-TestInstance (@{ Peer = "127.0.0.1:$portB"; Port = $portA; OutputPath = $folderA } + $common)
        $b = Start-TestInstance (@{ Peer = "127.0.0.1:$portA"; Port = $portB; OutputPath = $folderB } + $common)
        $resultA = Wait-TestInstance $a
        [void](Wait-TestInstance $b)

        $resultA[0].InAvgBps | Should -BeGreaterThan 2.5e6
        $resultA[0].InAvgBps | Should -BeLessThan 5e6
        $resultA[0].OutAvgBps | Should -BeLessThan 5e6
        $resultA[0].InPackets | Should -BeGreaterThan 500
        $resultA[0].InLost | Should -Be 0

        $csv = Get-ChildItem -LiteralPath $folderA -Filter '*.csv'
        $csv.Name | Should -Match '^bwtest-\d{8}T\d{6}\.\d{3}Z-1s\.csv$'
        $recording = $csv.FullName -replace '-1s\.csv$'
        "$recording-2s.svg" | Should -Exist
        $svg = Get-Content -LiteralPath "$recording-1s.svg" -Raw
        $svg | Should -Match '<polyline'
        $svg | Should -Match "127\.0\.0\.1:$portB"
        $svg | Should -Match 'bwtest-plot v4'
        $svg | Should -Match 'Outbound TCP streams'
        $svg | Should -Match ', RTT and jitter'
        $svg | Should -Match 'Inbound jitter \(right\)'
        $svg | Should -Match 'Outbound jitter \(right\)'
        $rows = @(Import-Csv -LiteralPath $csv.FullName)
        $rows.Count | Should -BeGreaterThan 2
        @($rows | Where-Object StreamState -CEQ 'steady').Count | Should -BeGreaterThan 0
        ($rows | Where-Object { [double]$_.InBpsAvg -gt 2e6 }).Count | Should -BeGreaterThan 0
        ($rows | Where-Object { $_.RttMsAvg -and $_.InJitterMs -and $_.OutJitterMs }).Count | Should -BeGreaterThan 0
    }

    It 'creates separate SVG and CSV recordings on the next run' {
        $folder = Join-Path $TestDrive 'extend'
        foreach ($run in 1, 2) {
            $portA = Get-FreeTestPort
            $portB = Get-FreeTestPort
            $common = @{ PacketRate = 50; PacketSize = 100; Duration = 2.5; CsvInterval = 1 }
            $a = Start-TestInstance (@{ Peer = "127.0.0.1:$portB"; Port = $portA; OutputPath = $folder; OutputPrefix = 'shared' } + $common)
            $b = Start-TestInstance (@{ Peer = "127.0.0.1:$portA"; Port = $portB; OutputPath = (Join-Path $folder 'other') } + $common)
            [void](Wait-TestInstance $a)
            [void](Wait-TestInstance $b)
            $plots = @(Get-ChildItem -LiteralPath $folder -Filter '*.svg' | Sort-Object Name)
            @(Get-ChildItem -LiteralPath $folder -Filter '*.lock').Count | Should -Be 0
            $plots.Count | Should -Be $run
            $plots[-1].Name | Should -Match '^shared-\d{8}T\d{6}\.\d{3}Z-1s\.svg$'
            $csv = [IO.Path]::ChangeExtension($plots[-1].FullName, 'csv')
            if ($run -eq 1) {
                $firstCsvPath = $csv
                $firstPlot = [IO.File]::ReadAllText($plots[0].FullName)
                $firstCsv = [IO.File]::ReadAllText($firstCsvPath)
            }
        }
        [IO.File]::ReadAllText($firstCsvPath) | Should -BeExactly $firstCsv
        @(Import-Csv -LiteralPath $csv).Count | Should -BeGreaterThan 0
        @(Get-Content -LiteralPath $csv | Where-Object { $_ -like 'Time,*' }).Count | Should -Be 1
        [IO.File]::ReadAllText($plots[0].FullName) | Should -BeExactly $firstPlot
        $svg = [xml][IO.File]::ReadAllText($plots[1].FullName)
        $svg.SelectNodes("//*[local-name()='g' and @data-panel='Rate']").Count | Should -Be 1
    }

    It 'delivers traffic over secondary addresses and records a peer named Total' {
        $port = Get-FreeTestPort
        $common = @{ PacketRate = 50; Port = $port; Duration = 7 }
        $folder = Join-Path $TestDrive 'dns'
        $b = Start-TestInstance ($common + @{
            Peer = 'Total'; LocalAddress = '127.0.0.2'; CsvInterval = 1; OutputPath = $folder
        }) -ResolvedAddresses @{ Total = '127.0.0.4','127.0.0.1' } -InboundControlOnly
        $a = Start-TestInstance ($common + @{
            Peer = 'other'; LocalAddress = '127.0.0.1'; NoPlot = $true
        }) -ResolvedAddresses @{ other = '127.0.0.3','127.0.0.2' }
        $sender = Wait-TestInstance $a
        $receiver = Wait-TestInstance $b
        $receiver.Count | Should -Be 1
        $receiver[0].Peer | Should -Be "Total:$port"
        $receiver[0].InPackets | Should -BeGreaterThan 10
        $sender[0].InPackets | Should -BeGreaterThan 10
        $csv = Get-ChildItem -LiteralPath $folder -Filter '*.csv'
        @(Import-Csv $csv.FullName | Select-Object -ExpandProperty Peer -Unique) | Should -Be @("Total:$port")
        $svg = Get-ChildItem -LiteralPath $folder -Filter '*.svg'
        [IO.File]::ReadAllText($svg.FullName) | Should -Match "Total:$port"
    }

    It 'delivers traffic to both peers when they share an unreachable first DNS address' {
        $common = @{ PacketRate = 50; Port = Get-FreeTestPort; Duration = 8; NoPlot = $true }
        $leaves = foreach ($address in '127.0.0.2','127.0.0.3') {
            Start-TestInstance ($common + @{ Peer = 'hub'; LocalAddress = $address }) -ResolvedAddresses @{
                hub = '127.0.0.1'
            } -InboundControlOnly
        }
        $hub = Start-TestInstance ($common + @{ Peer = 'alpha','beta'; LocalAddress = '127.0.0.1' }) -ResolvedAddresses @{
            alpha = '127.0.0.4','127.0.0.2'
            beta  = '127.0.0.4','127.0.0.3'
        }
        $received = @((Wait-TestInstance $hub) | Where-Object Peer -ne 'Total')
        @($received.Peer | Sort-Object) | Should -Be @('alpha', 'beta')
        foreach ($peer in $received) { $peer.InPackets | Should -BeGreaterThan 10 }
        foreach ($leaf in $leaves) { (Wait-TestInstance $leaf)[0].InPackets | Should -BeGreaterThan 10 }
    }

    It 'dials overlapping DNS answers independently in <Order> order' -ForEach @(
        @{ Order = 'alpha,beta'; SharedOnly = $false }
        @{ Order = 'beta,alpha'; SharedOnly = $false }
        @{ Order = 'example.com,www.example.com'; SharedOnly = $true }
    ) {
        $port = Get-FreeTestPort
        $listeners = @{}
        $sockets = [Collections.Generic.List[Net.Sockets.Socket]]::new()
        $accept = {
            param ($octet)
            $pending = $listeners[$octet].AcceptSocketAsync()
            $pending.Wait(5000) | Should -BeTrue -Because "both DNS lists must be dialed independently, including 127.0.0.$octet"
            $sockets.Add($pending.Result)
            $pending.Result
        }
        try {
            foreach ($octet in 2,3,4) {
                $listener = [Net.Sockets.TcpListener]::new([ipaddress]"127.0.0.$octet", $port)
                $listeners[$octet] = $listener
                $listener.Start()
            }
            $answers = @{
                alpha = '127.0.0.4','127.0.0.2','127.0.0.3'
                beta  = '127.0.0.4','127.0.0.3'
            }
            if ($SharedOnly) {
                $answers = @{ 'example.com' = '127.0.0.4'; 'www.example.com' = '127.0.0.4' }
            }
            $null = Start-TestInstance @{
                Peer = $Order; Port = $port; LocalAddress = '127.0.0.1'; NoPlot = $true; PacketRate = 50
            } -ResolvedAddresses $answers
            $first = & $accept 4
            $second = & $accept 4
            $first.Dispose()
            $second.Dispose()
            if (!$SharedOnly) {
                (& $accept 2).Dispose()
                $null = & $accept 3
                $null = & $accept 3
            }
        } finally {
            foreach ($listener in $listeners.Values) { $listener.Stop() }
            foreach ($socket in $sockets) { $socket.Dispose() }
        }
    }

    It 'reports a duplicate remote instance once and measures only the established peer' {
        $common = @{ Port = Get-FreeTestPort; Duration = 6; PacketRate = 100; NoPlot = $true }
        $server = Start-TestInstance ($common + @{ Peer = '127.0.0.1'; LocalAddress = '127.0.0.2' })
        $client = Start-TestInstance ($common + @{
            Peer = 'example.com','www.example.com'; LocalAddress = '127.0.0.1'; ErrorAction = 'Continue'
        }) -ResolvedAddresses @{ 'example.com' = '127.0.0.2'; 'www.example.com' = '127.0.0.2' }
        $result = Wait-TestInstance $client -AllowErrors
        $remote = Wait-TestInstance $server
        $client.Errors.Count | Should -Be 1
        $client.Errors[0].FullyQualifiedErrorId | Should -Match '^DuplicateBandwidthTestPeer'
        $client.Errors[0].ToString() | Should -Match "'example\.com'"
        $client.Errors[0].ToString() | Should -Match "'www\.example\.com'"
        $measured = @($result | Where-Object Peer -ne Total)
        $measured.Count | Should -Be 1
        $measured[0].InPackets | Should -BeGreaterThan 100
        $remote[0].InPackets | Should -BeGreaterThan 100
        ($result | Where-Object Peer -eq Total).InPackets | Should -Be $measured[0].InPackets
    }

    It 'tests several peers at once and adds a total' {
        $ports = 1..3 | ForEach-Object { Get-FreeTestPort }
        $instances = for ($i = 0; $i -lt 3; $i++) {
            $others = @($ports | Where-Object { $_ -ne $ports[$i] } | ForEach-Object { "127.0.0.1:$_" })
            Start-TestInstance @{ Peer = $others; Port = $ports[$i]; PacketRate = 100; PacketSize = 100; Duration = 4; NoPlot = $true }
        }
        $results = @($instances | ForEach-Object { , (Wait-TestInstance $_) })
        foreach ($result in $results) {
            $result.Count | Should -Be 3
            $total = $result | Where-Object Peer -eq 'Total'
            $total | Should -Not -BeNullOrEmpty
            $peerRows = @($result | Where-Object Peer -ne 'Total')
            $total.InPackets | Should -Be (($peerRows | Measure-Object InPackets -Sum).Sum)
            $total.InLost | Should -Be 0
        }
    }

    It 'measures loss and plots inbound payload goodput for a multicast sender and total' {
        $port = Get-FreeTestPort

        $common = @{ Multicast = "239.255.77.77:$port"; PacketRate = 100; PacketSize = 100; Duration = 4; MulticastTtl = 0 }
        $a = Start-TestInstance ($common + @{ Goodput = $true; OutputPath = $TestDrive; PlotFile = 'multicast-goodput-1s.svg' })
        $b = Start-TestInstance ($common + @{ NoPlot = $true })
        $resultA = Wait-TestInstance $a
        $resultB = Wait-TestInstance $b
        @($a.Warnings + $b.Warnings) | Should -BeNullOrEmpty
        foreach ($result in $resultA, $resultB) {
            $sender = @($result | Where-Object Peer -ne 'Total')
            $sender.Count | Should -Be 1 -Because 'each instance should receive multicast traffic from the other sender'
            $sender[0].InPackets | Should -BeGreaterThan 200
            $sender[0].InLost | Should -Be 0
            $sender[0].InJitterMs | Should -Not -BeNullOrEmpty
            $sender[0].OutJitterMs | Should -BeNullOrEmpty
            $sender[0].RttMsAvg | Should -BeNullOrEmpty
        }
        $path = Join-Path $TestDrive 'multicast-goodput-1s.svg'
        InModuleScope Network-Tools -Parameters @{ path = $path } {
            $store = New-BandwidthTestPlotStore 1 $path
            Import-BandwidthTestPlot $store
            $store.Series.Count | Should -Be 2
            foreach ($series in $store.Series.Values) {
                $series.HasData(18) | Should -BeTrue
                $series.HasData(21) | Should -BeFalse
            }
        }
    }
}

Describe 'Invoke-BandwidthTest interoperability on loopback' {
    BeforeAll {
        . (Join-Path $PSScriptRoot 'Test-LegacyBandwidthInterop.ps1') -SkipIperf2 -FixtureOnly
        InModuleScope Network-Tools { [void](Initialize-BandwidthTestEngine) }
    }

    BeforeDiscovery {
        $interopCases = @(foreach ($protocol in 'iperf3', 'iperf2', 'btest') {
            foreach ($transport in 'TCP', 'UDP') {
                foreach ($direction in 'Send', 'Receive', 'Both') {
                    @{ Protocol = $protocol; Transport = $transport; Direction = $direction }
                }
            }
        })
    }

    It '<Protocol> <Transport> transfers payload for <Direction>' -ForEach $interopCases {
        $port = Get-LegacyTestPort
        $udp = $Transport -eq 'UDP'
        $portOption = if ($Protocol -eq 'btest') { '-P' } else { '-p' }
        $bindAddress = if ($Protocol -eq 'iperf2' -and $udp -and $Direction -ne 'Send') { '0.0.0.0' } else { '127.0.0.1' }
        $serverArguments = @('-s', '-1', '-B', $bindAddress, $portOption, "$port")
        if ($Protocol -eq 'iperf2' -and $udp) { $serverArguments += '-u' }

        $clientArguments = @('-c', '127.0.0.1', $portOption, "$port", '-b', '2M')
        if ($udp) { $clientArguments += @('-u', '-l', '1200') }
        else { $clientArguments += @('-l', '4K') }
        if ($Protocol -eq 'btest') {
            $clientArguments += @('-d', '1')
            if ($Direction -in 'Send', 'Both') { $clientArguments += '-t' }
            if ($Direction -in 'Receive', 'Both') { $clientArguments += '-r' }
        } else {
            $clientArguments += @('-t', '1')
            if ($Direction -eq 'Receive') { $clientArguments += '-R' }
            if ($Direction -eq 'Both') {
                $clientArguments += if ($Protocol -eq 'iperf2') { '--full-duplex' } else { '--bidir' }
            }
        }

        $job = Start-LegacyModuleServer $Protocol $serverArguments
        try {
            Wait-LegacyListener $port ($Protocol -eq 'iperf2' -and $udp) { $job.State -in 'Completed', 'Failed', 'Stopped' }
            $clientOptions = @{ Interop = $Protocol; InteropArgs = $clientArguments; NoDisplay = $true; LiveSnapshot = $true }
            $record = $udp -and $Direction -eq 'Send'
            if ($record) {
                $clientOptions.OutputPath = $TestDrive
                $clientOptions.PlotFile = "$Protocol.svg"
                $clientOptions.CsvFile = "$Protocol.csv"
                $clientOptions.CsvInterval = 0.2
            } else {
                $clientOptions.NoPlot = $true
            }
            $clientRecords = @(Invoke-BWTest @clientOptions)
            $peerReport = $udp -and $Protocol -ne 'btest' -and $Direction -in 'Send', 'Both'
            $clientResult = Assert-LegacyResult $clientRecords $Direction $udp 'client' $peerReport

            Wait-Job $job -Timeout 12 | Should -Not -BeNullOrEmpty
            $serverRecords = @(Receive-Job $job -ErrorAction Stop)
            $job.State | Should -Be 'Completed'
            $serverDirection = switch ($Direction) { 'Send' { 'Receive' } 'Receive' { 'Send' } default { 'Both' } }
            $serverResult = Assert-LegacyResult $serverRecords $serverDirection $udp 'server' $false

            if ($Direction -eq 'Send') { $clientResult.InBps | Should -Be 0 }
            if ($Direction -eq 'Receive') { $serverResult.InBps | Should -Be 0 }
            if ($record) {
                $csv = Import-Csv (Join-Path $TestDrive "$Protocol.csv")
                $csv | Where-Object { [double]$_.OutBpsAvg -gt 0 } | Should -Not -BeNullOrEmpty
                [xml]$plot = Get-Content (Join-Path $TestDrive "$Protocol.svg") -Raw
                $plot.SelectSingleNode('//*[@id="bwtest-data"]') | Should -Not -BeNullOrEmpty
            }
        } finally {
            Remove-Job $job -Force
        }
    }

    It 'btest rejects a wrong password and accepts the next client using <Auth>' -TestCases @(
        @{ Auth = 'MD5'; ServerOptions = @('--md5-auth') }
        @{ Auth = 'EC-SRP5'; ServerOptions = @() }
    ) {
        param ($Auth, $ServerOptions)
        $port = Get-LegacyTestPort
        $good = [pscredential]::new('bwtest-fixture', (ConvertTo-SecureString 'fixture-password' -AsPlainText -Force))
        $bad = [pscredential]::new($good.UserName, (ConvertTo-SecureString 'wrong-fixture-password' -AsPlainText -Force))
        $job = Start-LegacyModuleServer btest (@('-s', '-1', '-B', '127.0.0.1', '-P', "$port") + $ServerOptions) $good
        try {
            Wait-LegacyListener $port $false { $job.State -in 'Completed', 'Failed', 'Stopped' }
            $options = @{
                Interop = 'btest'; InteropArgs = @('-c', '127.0.0.1', '-P', "$port", '-d', '1', '-b', '2M', '-t')
                NoDisplay = $true; NoPlot = $true; LiveSnapshot = $true
            }
            { Invoke-BWTest @options -InteropCredential $bad } | Should -Throw '*authentication*'
            $records = @(Invoke-BWTest @options -InteropCredential $good)
            [void](Assert-LegacyResult $records Send $false 'authenticated client' $false)
            Wait-Job $job -Timeout 12 | Should -Not -BeNullOrEmpty
            $job.State | Should -Be 'Completed'
        } finally {
            Remove-Job $job -Force
        }
    }

    It 'passes arguments after -- to the selected interop protocol' {
        { Invoke-BWTest -Interop iperf3 -NoDisplay -NoPlot -- -c 127.0.0.1 -t 1 -n 64K } | Should -Throw '*mutually exclusive*'
    }

    It '<Protocol> validates <Setting> before running a test' -TestCases @(
        @{ Protocol = 'iperf3'; Setting = 'conflicting traffic limits'; Cli = @('-c', '127.0.0.1', '-t', '1', '-n', '64K'); Message = '*mutually exclusive*' }
        @{ Protocol = 'iperf3'; Setting = 'UDP counters on TCP'; Cli = @('-c', '127.0.0.1', '--udp-counters-64bit'); Message = '*iperf3*' }
        @{ Protocol = 'iperf2'; Setting = 'parallel UDP'; Cli = @('-c', '127.0.0.1', '-u', '-P', '2'); Message = '*one stream per direction*' }
        @{ Protocol = 'iperf2'; Setting = 'callback port without callback mode'; Cli = @('-c', '127.0.0.1', '-L', '61234'); Message = '*return-connection mode*' }
        @{ Protocol = 'btest'; Setting = 'NAT probing over TCP'; Cli = @('-c', '127.0.0.1', '-n'); Message = '*requires UDP*' }
        @{ Protocol = 'btest'; Setting = 'MD5 listener without credentials'; Cli = @('-s', '--md5-auth'); Message = '*requires -InteropCredential*' }
    ) {
        param ($Protocol, $Setting, $Cli, $Message)
        { Invoke-BWTest -Interop $Protocol -InteropArgs $Cli -NoDisplay -NoPlot } | Should -Throw $Message
    }
}

Describe 'Bandwidth link acceptance checker' {
    It 'checks simultaneous stream counts and receiver gains on a slow runner (<Case>, <Fault>)' -ForEach @(
        @{ Case = 'per-flow'; Fault = 'none' }
        @{ Case = 'per-flow'; Fault = 'no receiver gain' }
        @{ Case = 'reverse-demand'; Fault = 'none' }
        @{ Case = 'reverse-demand'; Fault = 'counts never reversed' }
    ) {
        $checker = Join-Path $PSScriptRoot 'Check-BandwidthLink.ps1'
        $work = Join-Path $TestDrive "$Case-$Fault"
        foreach ($side in 'a','b') {
            $folder = [IO.Directory]::CreateDirectory((Join-Path $work $side)).FullName
            $rows = foreach ($t in 0..79) {
                if ($Case -eq 'per-flow') {
                    $streams = if ($t -lt 20) { 2 } else { 4 }
                    $outRate = $streams * 1e6
                    $inRate = if ($Fault -eq 'no receiver gain') { 2e6 } else { $outRate }
                } else {
                    $fast = ($side -eq 'a') -eq ($t -lt 40)
                    $streams = if ($fast) { 3 } else { 2 }
                    $outRate = if ($fast) { 3e6 } else { 1e6 }
                    $inRate = if ($fast) { 1e6 } else { 3e6 }
                    if ($Fault -eq 'counts never reversed') { $streams = if ($side -eq 'a') { 3 } else { 2 } }
                }
                [pscustomobject]@{ Peer = 'peer'; Time = [DateTimeOffset]::FromUnixTimeSeconds($t).ToString('o')
                    Streams = $streams; StreamState = 'steady'; InLayer = 'Link'; InBpsAvg = $inRate; OutBpsAvg = $outRate }
            }
            $rows | Export-Csv -LiteralPath (Join-Path $folder test.csv)
            Set-Content -LiteralPath (Join-Path $folder summary.json) -Value '[{"InLayer":"Link"}]'
            Set-Content -LiteralPath (Join-Path $folder test.svg) -Value '<svg/>'
            Set-Content -LiteralPath (Join-Path $folder metrics) -Value 'Link/1'
        }
        Set-Content -LiteralPath (Join-Path $work switched) -Value 40
        if ($Fault -eq 'no receiver gain') { { & $checker $Case $work } | Should -Throw '*without a sustained receiver gain*' }
        elseif ($Fault -eq 'counts never reversed') { { & $checker $Case $work } | Should -Throw '*after reversal: 0/*' }
        else { { & $checker $Case $work } | Should -Not -Throw }
    }

    It 'requires sustained delivery in the final chronological window (<Label>)' -ForEach @(
        @{ Label = 'sustained'; TailCount = 2; Stalled = $false }
        @{ Label = 'active but stalled'; TailCount = 2; Stalled = $true }
        @{ Label = 'zero streams'; TailCount = 0; Stalled = $true }
        @{ Label = 'missing count'; TailCount = ''; Stalled = $true }
    ) {
        $checker = Join-Path $PSScriptRoot 'Check-BandwidthLink.ps1'
        $good = [pscustomobject]@{ Peer = 'peer'; Streams = 2; StreamState = 'steady'; OutBpsAvg = 48e6 }
        $stall = [pscustomobject]@{ Peer = 'peer'; Streams = $TailCount; StreamState = 'adapting'; OutBpsAvg = 0 }
        $rows = if ($Stalled) { @($good) * 20 + @($stall) * 60 } else { @($good) * 40 }
        foreach ($side in 'a','b') {
            $folder = Join-Path $TestDrive "$Label/$side"
            $null = [IO.Directory]::CreateDirectory($folder)
            $rows | Export-Csv -LiteralPath (Join-Path $folder test.csv)
            Set-Content -LiteralPath (Join-Path $folder summary.json) -Value '[{"InLayer":"Link"}]'
            Set-Content -LiteralPath (Join-Path $folder test.svg) -Value '<svg/>'
        }
        $work = Join-Path $TestDrive $Label
        if ($Stalled) { { & $checker aggregate $work } | Should -Throw '*0/20 final samples*' }
        else { { & $checker aggregate $work } | Should -Not -Throw }
    }
}


Describe 'Bandwidth matrix profiles' {
    It 'defaults to the lossy 64 kbit/s case from the development matrix' {
        $scriptPath = Join-Path $PSScriptRoot 'bandwidth/Get-BandwidthMatrix.ps1'
        $ci = @(& $scriptPath)
        $full = @(& $scriptPath -Profile Development)
        $ci.Count | Should -Be 1
        $ci[0].Name | Should -Be 'dirty-64k'
        $ci[0].RateBps | Should -Be 64000
        $ci[0].LossPercent | Should -Be 1
        $ci[0].AddedRttMs | Should -Be 100
        $full.Count | Should -Be 120
        ($full.RateBps | Measure-Object -Minimum).Minimum | Should -Be 64000
        @(& $scriptPath -Profile Development -Include10Gigabit).Count | Should -Be 140
        foreach ($case in $ci) {
            $match = @($full | Where-Object Name -eq $case.Name)
            $match.Count | Should -Be 1
            $match[0].RateBps | Should -Be $case.RateBps
            $match[0].LossPercent | Should -Be $case.LossPercent
            $match[0].AddedRttMs | Should -Be $case.AddedRttMs
            $match[0].DurationSeconds | Should -Be 600
        }
    }

    It 'checks live measurement integrity (<Fault>)' -ForEach @(
        @{ Fault = 'below fixed reference'; Rx = 185e6; Payload = 175e6; Flows = 2; Mode = 'steady' }
        @{ Fault = 'control traffic only'; Rx = 925e6; Payload = 0; Flows = 32; Mode = 'steady' }
        @{ Fault = 'excess streams'; Rx = 925e6; Payload = 880e6; Flows = 129; Mode = 'steady' }
        @{ Fault = 'inactive sender'; Rx = 925e6; Payload = 880e6; Flows = 0; Mode = 'adapting' }
        @{ Fault = 'stalled final block'; Rx = 925e6; Payload = 880e6; Flows = 4; Mode = 'steady' }
        @{ Fault = 'nonfinite rate'; Rx = [double]::NaN; Payload = 880e6; Flows = 4; Mode = 'steady' }
        @{ Fault = 'missing SVG second'; Rx = 925e6; Payload = 880e6; Flows = 4; Mode = 'steady' }
        @{ Fault = 'duplicate SVG second'; Rx = 925e6; Payload = 880e6; Flows = 4; Mode = 'steady' }
        @{ Fault = 'wrong SVG peer'; Rx = 925e6; Payload = 880e6; Flows = 4; Mode = 'steady' }
        @{ Fault = 'gap in both files'; Rx = 925e6; Payload = 880e6; Flows = 4; Mode = 'steady' }
        @{ Fault = 'reordered stalled SVG block'; Rx = 925e6; Payload = 880e6; Flows = 4; Mode = 'steady' }
        @{ Fault = '64k above configured rate'; Rx = 66000; Payload = 38000; Flows = 2; Mode = 'steady' }
        @{ Fault = 'dirty link still adapting'; Rx = 925e6; Payload = 880e6; Flows = 32; Mode = 'adapting' }
        @{ Fault = '64k clean link still adapting'; Rx = 64000; Payload = 38000; Flows = 2; Mode = 'adapting' }
        @{ Fault = '64k inside tolerance'; Rx = 60000; Payload = 38000; Flows = 2; Mode = 'steady' }
        @{ Fault = '64k unequal block durations'; Rx = 64000; Payload = 38000; Flows = 2; Mode = 'steady' }
        @{ Fault = '64k below tolerance'; Rx = 58000; Payload = 38000; Flows = 2; Mode = 'steady' }
        @{ Fault = 'none'; Rx = 925e6; Payload = 880e6; Flows = 32; Mode = 'steady' }
    ) {
        $folder = Join-Path $TestDrive $Fault
        foreach ($side in 'a','b','reference/a','reference/b') {
            $path = [IO.Directory]::CreateDirectory((Join-Path $folder $side)).FullName
            $reference = $side -like 'reference/*'
            $rate = if ($reference) { 925e6 } else { $Rx }
            $goodput = if ($reference) { 880e6 } else { $Payload }
            $row = [pscustomobject]@{ Peer = 'peer'; InBpsAvg = $rate; IntervalSeconds = 1; StreamState = $Mode; Streams = $Flows }
            $rows = if ($Fault -eq '64k unequal block durations') {
                foreach ($i in 0..29) {
                    $sample = $row.PSObject.Copy()
                    $sample.IntervalSeconds = if ($i -lt 10) { 0.85 } else { 1.075 }
                    $sample.InBpsAvg = 64000 / $sample.IntervalSeconds
                    $sample
                }
            } elseif ($Fault -eq 'stalled final block' -and !$reference) {
                @($row) * 20
                $stall = $row.PSObject.Copy()
                $stall.InBpsAvg = 0
                @($stall) * 10
            } else { @($row) * 30 }
            $start = [DateTimeOffset]'2026-12-01T09:00:00-08:00'
            $seconds = @(0..30)
            $csvSeconds = if ($Fault -eq 'gap in both files' -and !$reference) { $seconds -ne 15 } else { $seconds }
            $csvRows = foreach ($i in $csvSeconds) {
                $sample = $rows[[Math]::Max(0, $i - 1)].PSObject.Copy()
                $sample | Add-Member Time $start.AddSeconds($i).ToString('yyyy-MM-ddTHH:mm:ss.fffzzz', [CultureInfo]::InvariantCulture)
                $sample
            }
            $csvRows | Export-Csv -LiteralPath (Join-Path $path 'bwtest-1s.csv')
            $svgSeconds = $csvSeconds
            if (!$reference) {
                switch ($Fault) {
                    'missing SVG second' { $svgSeconds = $seconds -ne 15 }
                    'duplicate SVG second' { $svgSeconds = @($seconds -ne 15) + 16 }
                    'reordered stalled SVG block' { $svgSeconds = @($seconds.Where({ $_ % 2 -eq 0 })) + $seconds.Where({ $_ % 2 -eq 1 }) }
                }
            }
            $samples = foreach ($i in $svgSeconds) {
                $name = if ($Fault -eq 'wrong SVG peer' -and $i -eq 15 -and !$reference) { 'other' } else { 'peer' }
                $payloadRate = if ($Fault -eq 'reordered stalled SVG block' -and $i -gt 20 -and !$reference) { 0 } else { $goodput }
                "$name,$($start.AddSeconds($i).ToUnixTimeSeconds()),$payloadRate"
            }
            "<svg><metadata id='bwtest-data'><![CDATA[bwtest-plot v4 interval=1`nentity,time,InGoodputAvg`n$($samples -join "`n")]]></metadata></svg>" |
                Set-Content -LiteralPath (Join-Path $path 'bwtest-1s.svg')
        }
        $cell = @{ Name = 'dirty-1g'; RateBps = 1000000000; LossPercent = 0.1; ReferenceStreams = 32 }
        $checker = Join-Path $PSScriptRoot 'bandwidth/Check-BandwidthMatrixCase.ps1'
        if ($Fault -like '64k*') { $cell = @{ Name = 'clean-64k'; RateBps = 64000; LossPercent = 0; ReferenceStreams = 0 } }
        $expectedError = switch ($Fault) {
            'missing SVG second' { '*Missing matching SVG bucket*' }
            'duplicate SVG second' { '*duplicate SVG bucket*' }
            'wrong SVG peer' { '*SVG bucket for other*' }
            'gap in both files' { '*Nonconsecutive CSV buckets*' }
            'reordered stalled SVG block' { '*Missing live streams, delivery or TCP payload in tail block 20*' }
        }
        if ($expectedError) {
            { & $checker $cell $folder } | Should -Throw $expectedError
        } elseif ($Fault -in 'control traffic only','excess streams','inactive sender','stalled final block','nonfinite rate') {
            { & $checker $cell $folder } | Should -Throw
        } else {
            $report = (& $checker $cell $folder 6>&1) -join [Environment]::NewLine
            if ($Fault -eq '64k unequal block durations') { $report | Should -Match 'measured 64000 bit/s' }
        }
    }
}

Describe 'DNS TXT verification provider data file' -Tag 'Dns' {
    BeforeAll {
        InModuleScope Network-Tools {
            function global:New-TestProviderJson {
                param ([string]$Name = 'Fixture Vendor', [string]$Value = 'fixture-domain-verification', [string]$Match = 'exact',
                    [string]$Updated = '2026-12-01', $Schema = 1, $Latest = $null)
                $data = [ordered]@{ schemaVersion = $Schema }
                if ($null -ne $Latest) { $data.latestSchemaVersion = $Latest }
                $data.updated = $Updated
                $data.providers = @([ordered]@{ name = $Name; match = $Match; value = $Value })
                $data | ConvertTo-Json -Depth 5
            }
            function global:Get-TestProviderLabel {
                param ([string]$Text, [switch]$NoUpdate)
                $record = [pscustomobject]@{ Name = 'x.test.'; Text = $Text; TxtKind = $null; TxtLabel = $null }
                Set-DnsTxtClassification $record 'x.test.' (Get-DnsTxtProviderIndex -NoUpdate:$NoUpdate)
                $record.TxtLabel
            }
        }
    }

    BeforeEach {
        $script:savedEnv = @{
            NETWORK_TOOLS_NO_AUTO_UPDATE = $env:NETWORK_TOOLS_NO_AUTO_UPDATE
            NETWORK_TOOLS_CACHE_DIR = $env:NETWORK_TOOLS_CACHE_DIR
            NETWORK_TOOLS_UPDATE_TTL_DAYS = $env:NETWORK_TOOLS_UPDATE_TTL_DAYS
        }
        $script:providerRoot = Join-Path ([IO.Path]::GetTempPath()) "network-tools-providers-$([guid]::NewGuid().ToString('N'))"
        $null = New-Item -ItemType Directory -Path $script:providerRoot
        $env:NETWORK_TOOLS_CACHE_DIR = Join-Path $script:providerRoot 'cache'
        $env:NETWORK_TOOLS_NO_AUTO_UPDATE = $null
        $env:NETWORK_TOOLS_UPDATE_TTL_DAYS = $null
        $script:bundledFile = Join-Path $script:providerRoot 'bundled.json'
        InModuleScope Network-Tools -Parameters @{ bundledFile = $script:bundledFile } {
            Set-Content -LiteralPath $bundledFile -Value (New-TestProviderJson -Name 'Bundled Vendor' -Value 'bundled-verification' -Updated '2020-01-01' -Latest 1)
            $script:savedBundledPath = $script:DnsTxtProviderBundledPath
            $script:DnsTxtProviderBundledPath = $bundledFile
            $script:DnsTxtProviderMemo = $null
            $script:DnsTxtProviderAttemptedAt = [datetime]::MinValue
            $script:DnsTxtProviderUpgradeWarned = $false
        }
    }

    AfterAll {
        Remove-Item Function:\New-TestProviderJson, Function:\Get-TestProviderLabel -ErrorAction SilentlyContinue
    }

    AfterEach {
        InModuleScope Network-Tools {
            $script:DnsTxtProviderBundledPath = $script:savedBundledPath
            $script:DnsTxtProviderMemo = $null
        }
        foreach ($name in $script:savedEnv.Keys) { Set-Item -Path "Env:$name" -Value $script:savedEnv[$name] }
        Remove-Item -LiteralPath $script:providerRoot -Recurse -Force -ErrorAction SilentlyContinue
    }

    It 'ships a valid schema 1 data file that covers every match type' {
        $path = Join-Path $PSScriptRoot '../data/txt-verification-providers.v1.json'
        $data = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
        $data.schemaVersion | Should -Be 1
        $data.latestSchemaVersion | Should -BeGreaterOrEqual 1
        $data.updated | Should -Match '^\d{4}-\d{2}-\d{2}$'
        ($data.providers.match | Sort-Object -Unique) -join ',' | Should -Be 'exact,regex,suffix'
        InModuleScope Network-Tools -Parameters @{ path = $path } {
            $list = ConvertFrom-DnsTxtProviderJson ([IO.File]::ReadAllText($path))
            $list | Should -Not -BeNullOrEmpty
            @($list.Providers).Count | Should -BeGreaterThan 35
            foreach ($entry in @($list.Providers).Where({ $_.match -eq 'regex' })) {
                New-DnsTxtProviderRegex $entry.value | Should -Not -BeNullOrEmpty -Because "$($entry.name) must compile"
            }
        }
    }

    It 'keeps the stricter matching for <Label> tokens' -ForEach @(
        @{ Label = 'Microsoft 365'; Accept = @('MS=ms12345678', 'ms=MS1'); Reject = @('MS=ms', 'MS=msabc', 'MS=ms123 extra') }
        @{ Label = 'Zoom'; Accept = @('ZOOM_verify_Fixture-0_Token'); Reject = @('ZOOM_verify_', 'zoom_verify_Fixture', 'ZOOM_verify_bad token', 'ZOOM_verify_a.b') }
        @{ Label = 'Tailscale'; Accept = @('tailscale-Fixture0', 'TAILSCALE-Fixture0'); Reject = @('tailscale-', 'tailscale-abc_def', 'tailscale-abc def') }
        @{ Label = 'MCP Registry'; Accept = @('v=MCPv1', 'v=MCPv1; k=ed25519; p=Key', 'V=mcpv1;p=Key'); Reject = @('v=MCPv10', 'v=MCPv1x;', 'v=MCPv1 ; p=Key') }
    ) {
        $path = Join-Path $PSScriptRoot '../data/txt-verification-providers.v1.json'
        InModuleScope Network-Tools -Parameters @{ path = $path; Label = $Label; Accept = $Accept; Reject = $Reject } {
            $index = New-DnsTxtProviderIndex (ConvertFrom-DnsTxtProviderJson ([IO.File]::ReadAllText($path)))
            foreach ($text in $Accept) {
                $key = ($text -split '=', 2)[0].Trim()
                Find-DnsTxtProvider $index $text $key ($text -match '=\s*\S') | Should -Be $Label -Because "'$text' should match"
            }
            foreach ($text in $Reject) {
                $key = ($text -split '=', 2)[0].Trim()
                Find-DnsTxtProvider $index $text $key ($text -match '=\s*\S') | Should -BeNullOrEmpty -Because "'$text' should not match"
            }
        }
    }

    It 'matches regex entries ignoring case' {
        InModuleScope Network-Tools {
            $list = ConvertFrom-DnsTxtProviderJson (@{
                schemaVersion = 1; updated = '2026-12-01'
                providers = @(
                    @{ name = 'Regex Co'; match = 'regex'; value = '^regexco-\d{4}$' }
                    @{ name = 'Exact Co'; match = 'exact'; value = 'exact-co-verification' }
                )
            } | ConvertTo-Json -Depth 5)
            $list | Should -Not -BeNullOrEmpty
            $index = New-DnsTxtProviderIndex $list
            $index.Regex.Count | Should -Be 1
            Find-DnsTxtProvider $index 'REGEXCO-1234' 'REGEXCO-1234' $false | Should -Be 'Regex Co'
            Find-DnsTxtProvider $index 'regexco-12345' 'regexco-12345' $false | Should -BeNullOrEmpty
            Find-DnsTxtProvider $index 'exact-co-verification=abc' 'exact-co-verification' $true | Should -Be 'Exact Co'
        }
    }

    It 'treats a regex match timeout as no match and keeps checking other entries' {
        InModuleScope Network-Tools {
            # Use the backtracking engine with a 1 ms budget so the pathological pattern always times out.
            $savedOptions = $script:DnsTxtProviderRegexOptions
            $savedTimeout = $script:DnsTxtProviderRegexTimeout
            try {
                $script:DnsTxtProviderRegexOptions = [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant'
                $script:DnsTxtProviderRegexTimeout = [timespan]::FromMilliseconds(1)
                $list = ConvertFrom-DnsTxtProviderJson (@{
                    schemaVersion = 1; updated = '2026-12-01'
                    providers = @(
                        @{ name = 'Slow Co'; match = 'regex'; value = '^(a+)+$' }
                        @{ name = 'Fallback Co'; match = 'regex'; value = '^a+!$' }
                    )
                } | ConvertTo-Json -Depth 5)
                $index = New-DnsTxtProviderIndex $list
                $text = ('a' * 40) + '!'
                $timedOut = $false
                try { $null = $index.Regex[0].Regex.IsMatch($text) } catch [Text.RegularExpressions.RegexMatchTimeoutException] { $timedOut = $true }
                $timedOut | Should -BeTrue
                Find-DnsTxtProvider $index $text $text $false | Should -Be 'Fallback Co'
            } finally {
                $script:DnsTxtProviderRegexOptions = $savedOptions
                $script:DnsTxtProviderRegexTimeout = $savedTimeout
            }
        }
    }

    It 'compiles regexes with the non-backtracking engine when this .NET version has it' {
        InModuleScope Network-Tools {
            $available = [Enum]::GetNames([Text.RegularExpressions.RegexOptions]) -contains 'NonBacktracking'
            $script:DnsTxtProviderRegexOptions.ToString() -match 'NonBacktracking' | Should -Be $available
            (New-DnsTxtProviderRegex '^x$').MatchTimeout | Should -Be ([timespan]::FromMilliseconds(100))
            # Lookarounds aren't supported by the non-backtracking engine and fall back to the timeout alone.
            (New-DnsTxtProviderRegex '^(?=x)x$').IsMatch('X') | Should -BeTrue
        }
    }

    It 'rejects a pulled list with <Case> and falls back to the cache' -ForEach @(
        @{ Case = 'an unknown match type'; Entry = @{ name = 'Future Co'; match = 'future-type'; value = 'future-verification' } }
        @{ Case = 'a regex that does not compile'; Entry = @{ name = 'Broken Co'; match = 'regex'; value = '^broken-(' } }
    ) {
        $cache = Join-Path $env:NETWORK_TOOLS_CACHE_DIR 'txt-verification-providers.v1.json'
        $null = New-Item -ItemType Directory -Path $env:NETWORK_TOOLS_CACHE_DIR
        InModuleScope Network-Tools -Parameters @{ cache = $cache; Entry = $Entry } {
            Set-Content -LiteralPath $cache -Value (New-TestProviderJson -Name 'Stale Vendor' -Value 'stale-verification' -Updated '2026-11-01')
            (Get-Item -LiteralPath $cache).LastWriteTimeUtc = [datetime]::UtcNow.AddDays(-30)
            $pulled = @{ schemaVersion = 1; updated = '2026-12-03'; providers = @(
                @{ name = 'Fetched Vendor'; match = 'exact'; value = 'fetched-verification' }
                $Entry
            ) } | ConvertTo-Json -Depth 5
            ConvertFrom-DnsTxtProviderJson $pulled | Should -BeNullOrEmpty
            Mock Invoke-DnsTxtProviderFetch { $pulled }
            Get-TestProviderLabel 'stale-verification=abc' | Should -Be 'Stale Vendor'
            Get-TestProviderLabel 'fetched-verification=abc' | Should -BeNullOrEmpty
            (Get-Content -LiteralPath $cache -Raw) | Should -Not -Match 'Fetched Vendor'
            $script:DnsTxtProviderMemo = $null
            Get-TestProviderLabel 'stale-verification=abc' | Should -Be 'Stale Vendor'
            Should -Invoke Invoke-DnsTxtProviderFetch -Times 1 -Exactly
        }
    }

    It 'ignores a cached list with <Case> and uses the bundled list' -ForEach @(
        @{ Case = 'an unknown match type'; Entry = @{ name = 'Future Co'; match = 'future-type'; value = 'future-verification' } }
        @{ Case = 'a regex that does not compile'; Entry = @{ name = 'Broken Co'; match = 'regex'; value = '^broken-(' } }
    ) {
        $cache = Join-Path $env:NETWORK_TOOLS_CACHE_DIR 'txt-verification-providers.v1.json'
        $null = New-Item -ItemType Directory -Path $env:NETWORK_TOOLS_CACHE_DIR
        InModuleScope Network-Tools -Parameters @{ cache = $cache; Entry = $Entry } {
            Set-Content -LiteralPath $cache -Value (@{ schemaVersion = 1; updated = '2026-12-03'; providers = @(
                @{ name = 'Cached Vendor'; match = 'exact'; value = 'cached-verification' }
                $Entry
            ) } | ConvertTo-Json -Depth 5)
            Get-TestProviderLabel 'bundled-verification=abc' -NoUpdate | Should -Be 'Bundled Vendor'
            Get-TestProviderLabel 'cached-verification=abc' -NoUpdate | Should -BeNullOrEmpty
        }
    }

    It 'matches exact, suffix, prefix and value-prefix entries' {
        InModuleScope Network-Tools {
            $list = ConvertFrom-DnsTxtProviderJson (@{
                schemaVersion = 1; updated = '2026-12-01'
                providers = @(
                    @{ name = 'Exact Co'; match = 'exact'; value = 'exact-co-verification' }
                    @{ name = 'Suffix Co'; match = 'suffix'; value = 'suffix-co-verification' }
                    @{ name = 'Prefix Co'; match = 'prefix'; value = 'prefixco-' }
                    @{ name = 'Bare Co'; match = 'value-prefix'; value = 'BARE_token_' }
                )
            } | ConvertTo-Json -Depth 5)
            $index = New-DnsTxtProviderIndex $list
            Find-DnsTxtProvider $index 'exact-co-verification=abc' 'exact-co-verification' $true | Should -Be 'Exact Co'
            Find-DnsTxtProvider $index 'exact-co-verification=' 'exact-co-verification' $false | Should -BeNullOrEmpty
            Find-DnsTxtProvider $index 'suffix-co-verification-a1b2=abc' 'suffix-co-verification-a1b2' $true | Should -Be 'Suffix Co'
            Find-DnsTxtProvider $index 'prefixco-anything=abc' 'prefixco-anything' $true | Should -Be 'Prefix Co'
            Find-DnsTxtProvider $index 'bare_token_Fixture' 'bare_token_Fixture' $false | Should -Be 'Bare Co'
            Find-DnsTxtProvider $index 'unrelated=abc' 'unrelated' $true | Should -BeNullOrEmpty
        }
    }

    It 'rejects unusable provider data' -ForEach @(
        @{ Case = 'not JSON'; Json = 'not json' }
        @{ Case = 'wrong schema'; Json = '{"schemaVersion":2,"updated":"2026-12-01","providers":[{"name":"A","match":"exact","value":"a-verification"}]}' }
        @{ Case = 'missing date'; Json = '{"schemaVersion":1,"providers":[{"name":"A","match":"exact","value":"a-verification"}]}' }
        @{ Case = 'no providers'; Json = '{"schemaVersion":1,"updated":"2026-12-01","providers":[]}' }
        @{ Case = 'unknown match type'; Json = '{"schemaVersion":1,"updated":"2026-12-01","providers":[{"name":"A","match":"future-type","value":"a-verification"},{"name":"B","match":"exact","value":"b-verification"}]}' }
        @{ Case = 'regex that does not compile'; Json = '{"schemaVersion":1,"updated":"2026-12-01","providers":[{"name":"A","match":"regex","value":"^a-("},{"name":"B","match":"exact","value":"b-verification"}]}' }
        @{ Case = 'regex with control characters'; Json = '{"schemaVersion":1,"updated":"2026-12-01","providers":[{"name":"A","match":"regex","value":"^a\u0001$"}]}' }
        @{ Case = 'regex characters in value'; Json = '{"schemaVersion":1,"updated":"2026-12-01","providers":[{"name":"A","match":"exact","value":"(a+)+"}]}' }
        @{ Case = 'blank name'; Json = '{"schemaVersion":1,"updated":"2026-12-01","providers":[{"name":"","match":"exact","value":"a-verification"}]}' }
        @{ Case = 'latest older than schema'; Json = '{"schemaVersion":1,"latestSchemaVersion":0,"updated":"2026-12-01","providers":[{"name":"A","match":"exact","value":"a-verification"}]}' }
    ) {
        InModuleScope Network-Tools -Parameters @{ Json = $Json } {
            ConvertFrom-DnsTxtProviderJson $Json | Should -BeNullOrEmpty
        }
    }

    It 'uses a fresh cache without touching the network' {
        $cache = Join-Path $env:NETWORK_TOOLS_CACHE_DIR 'txt-verification-providers.v1.json'
        $null = New-Item -ItemType Directory -Path $env:NETWORK_TOOLS_CACHE_DIR
        InModuleScope Network-Tools -Parameters @{ cache = $cache } {
            Set-Content -LiteralPath $cache -Value (New-TestProviderJson -Name 'Cached Vendor' -Value 'cached-verification' -Updated '2026-12-02')
            Mock Invoke-DnsTxtProviderFetch { throw 'the network must not be used' }
            Get-TestProviderLabel 'cached-verification=abc' | Should -Be 'Cached Vendor'
            Get-TestProviderLabel 'bundled-verification=abc' | Should -BeNullOrEmpty
            Should -Invoke Invoke-DnsTxtProviderFetch -Times 0 -Exactly
        }
    }

    It 'pulls a newer list when the cache is older than the TTL and keeps it' {
        $cache = Join-Path $env:NETWORK_TOOLS_CACHE_DIR 'txt-verification-providers.v1.json'
        $null = New-Item -ItemType Directory -Path $env:NETWORK_TOOLS_CACHE_DIR
        InModuleScope Network-Tools -Parameters @{ cache = $cache } {
            Set-Content -LiteralPath $cache -Value (New-TestProviderJson -Name 'Stale Vendor' -Value 'stale-verification' -Updated '2026-11-01')
            (Get-Item -LiteralPath $cache).LastWriteTimeUtc = [datetime]::UtcNow.AddDays(-30)
            Mock Invoke-DnsTxtProviderFetch { New-TestProviderJson -Name 'Fetched Vendor' -Value 'fetched-verification' -Updated '2026-12-03' -Latest 1 }
            Get-TestProviderLabel 'fetched-verification=abc' | Should -Be 'Fetched Vendor'
            Get-TestProviderLabel 'stale-verification=abc' | Should -BeNullOrEmpty
            Should -Invoke Invoke-DnsTxtProviderFetch -Times 1 -Exactly -ParameterFilter {
                $Uri -eq 'https://raw.githubusercontent.com/stevenservo-hub/Network_Tools/main/data/txt-verification-providers.v1.json'
            }
            (Get-Content -LiteralPath $cache -Raw) | Should -Match 'Fetched Vendor'
            # The refreshed cache is fresh, so a new session does not fetch again.
            $script:DnsTxtProviderMemo = $null
            $script:DnsTxtProviderAttemptedAt = [datetime]::MinValue
            Get-TestProviderLabel 'fetched-verification=abc' | Should -Be 'Fetched Vendor'
            Should -Invoke Invoke-DnsTxtProviderFetch -Times 1 -Exactly
        }
    }

    It 'pulls when no cache exists and the bundled list is older than the TTL' {
        InModuleScope Network-Tools {
            Mock Invoke-DnsTxtProviderFetch { New-TestProviderJson -Name 'Fetched Vendor' -Value 'fetched-verification' -Updated '2026-12-03' }
            Get-TestProviderLabel 'fetched-verification=abc' | Should -Be 'Fetched Vendor'
            Should -Invoke Invoke-DnsTxtProviderFetch -Times 1 -Exactly
        }
    }

    It 'honors a configured TTL' {
        $cache = Join-Path $env:NETWORK_TOOLS_CACHE_DIR 'txt-verification-providers.v1.json'
        $null = New-Item -ItemType Directory -Path $env:NETWORK_TOOLS_CACHE_DIR
        $env:NETWORK_TOOLS_UPDATE_TTL_DAYS = '60'
        InModuleScope Network-Tools -Parameters @{ cache = $cache } {
            Set-Content -LiteralPath $cache -Value (New-TestProviderJson -Name 'Cached Vendor' -Value 'cached-verification' -Updated '2026-11-01')
            (Get-Item -LiteralPath $cache).LastWriteTimeUtc = [datetime]::UtcNow.AddDays(-30)
            Mock Invoke-DnsTxtProviderFetch { throw 'the network must not be used' }
            Get-TestProviderLabel 'cached-verification=abc' | Should -Be 'Cached Vendor'
            Should -Invoke Invoke-DnsTxtProviderFetch -Times 0 -Exactly
        }
    }

    It 'falls back silently to the cache when the fetch fails and does not retry right away' {
        $cache = Join-Path $env:NETWORK_TOOLS_CACHE_DIR 'txt-verification-providers.v1.json'
        $null = New-Item -ItemType Directory -Path $env:NETWORK_TOOLS_CACHE_DIR
        InModuleScope Network-Tools -Parameters @{ cache = $cache } {
            Set-Content -LiteralPath $cache -Value (New-TestProviderJson -Name 'Stale Vendor' -Value 'stale-verification' -Updated '2026-11-01')
            (Get-Item -LiteralPath $cache).LastWriteTimeUtc = [datetime]::UtcNow.AddDays(-30)
            Mock Invoke-DnsTxtProviderFetch { throw 'offline' }
            Mock Write-Warning { }
            Get-TestProviderLabel 'stale-verification=abc' | Should -Be 'Stale Vendor'
            Get-TestProviderLabel 'stale-verification=abc' | Should -Be 'Stale Vendor'
            $script:DnsTxtProviderAttemptedAt = [datetime]::MinValue
            Get-TestProviderLabel 'stale-verification=abc' | Should -Be 'Stale Vendor'
            Should -Invoke Invoke-DnsTxtProviderFetch -Times 1 -Exactly
            Should -Invoke Write-Warning -Times 0 -Exactly
            (Get-Content -LiteralPath $cache -Raw) | Should -Match 'Stale Vendor'
        }
    }

    It 'falls back to the bundled list when the fetch fails and there is no cache' {
        InModuleScope Network-Tools {
            Mock Invoke-DnsTxtProviderFetch { throw 'offline' }
            Get-TestProviderLabel 'bundled-verification=abc' | Should -Be 'Bundled Vendor'
        }
    }

    It 'rejects a pulled list with a different schema version and keeps the old cache' {
        $cache = Join-Path $env:NETWORK_TOOLS_CACHE_DIR 'txt-verification-providers.v1.json'
        $null = New-Item -ItemType Directory -Path $env:NETWORK_TOOLS_CACHE_DIR
        InModuleScope Network-Tools -Parameters @{ cache = $cache } {
            Set-Content -LiteralPath $cache -Value (New-TestProviderJson -Name 'Stale Vendor' -Value 'stale-verification' -Updated '2026-11-01')
            (Get-Item -LiteralPath $cache).LastWriteTimeUtc = [datetime]::UtcNow.AddDays(-30)
            Mock Invoke-DnsTxtProviderFetch { New-TestProviderJson -Name 'Future Vendor' -Value 'future-verification' -Updated '2026-12-03' -Schema 2 -Latest 2 }
            Mock Write-Warning { }
            Get-TestProviderLabel 'stale-verification=abc' | Should -Be 'Stale Vendor'
            Get-TestProviderLabel 'future-verification=abc' | Should -BeNullOrEmpty
            (Get-Content -LiteralPath $cache -Raw) | Should -Not -Match 'Future Vendor'
            Should -Invoke Invoke-DnsTxtProviderFetch -Times 1 -Exactly
        }
    }

    It 'ignores a corrupt cache and uses the bundled list' {
        $cache = Join-Path $env:NETWORK_TOOLS_CACHE_DIR 'txt-verification-providers.v1.json'
        $null = New-Item -ItemType Directory -Path $env:NETWORK_TOOLS_CACHE_DIR
        InModuleScope Network-Tools -Parameters @{ cache = $cache } {
            Set-Content -LiteralPath $cache -Value '{ truncated'
            Mock Invoke-DnsTxtProviderFetch { throw 'offline' }
            Get-TestProviderLabel 'bundled-verification=abc' | Should -Be 'Bundled Vendor'
        }
    }

    It 'never fetches when automatic updates are switched off by environment variable or -NoUpdate' {
        InModuleScope Network-Tools {
            Mock Invoke-DnsTxtProviderFetch { throw 'the network must not be used' }
            Get-TestProviderLabel 'bundled-verification=abc' -NoUpdate | Should -Be 'Bundled Vendor'
            $env:NETWORK_TOOLS_NO_AUTO_UPDATE = '1'
            $script:DnsTxtProviderMemo = $null
            Get-TestProviderLabel 'bundled-verification=abc' | Should -Be 'Bundled Vendor'
            $env:NETWORK_TOOLS_NO_AUTO_UPDATE = '0'
            Mock Invoke-DnsTxtProviderFetch { New-TestProviderJson -Name 'Fetched Vendor' -Value 'fetched-verification' -Updated '2026-12-03' }
            Get-TestProviderLabel 'fetched-verification=abc' | Should -Be 'Fetched Vendor'
            Should -Invoke Invoke-DnsTxtProviderFetch -Times 1 -Exactly
        }
    }

    It 'warns once per session when a newer schema exists and keeps using the compatible list' {
        InModuleScope Network-Tools {
            Mock Invoke-DnsTxtProviderFetch { New-TestProviderJson -Name 'Fetched Vendor' -Value 'fetched-verification' -Updated '2026-12-03' -Latest 2 }
            Mock Write-Warning { }
            Get-TestProviderLabel 'fetched-verification=abc' | Should -Be 'Fetched Vendor'
            Get-TestProviderLabel 'fetched-verification=abc' | Should -Be 'Fetched Vendor'
            $script:DnsTxtProviderMemo = $null
            Get-TestProviderLabel 'fetched-verification=abc' | Should -Be 'Fetched Vendor'
            Should -Invoke Write-Warning -Times 1 -Exactly -ParameterFilter { $Message -match 'newer version of Network-Tools' }
        }
    }

    It 'does not warn when the data file is on the supported schema' {
        InModuleScope Network-Tools {
            Mock Invoke-DnsTxtProviderFetch { New-TestProviderJson -Name 'Fetched Vendor' -Value 'fetched-verification' -Updated '2026-12-03' -Latest 1 }
            Mock Write-Warning { }
            Get-TestProviderLabel 'fetched-verification=abc' | Should -Be 'Fetched Vendor'
            Should -Invoke Write-Warning -Times 0 -Exactly
        }
    }

    It 'refreshes on demand even when automatic updates are off and the cache is fresh' {
        $env:NETWORK_TOOLS_NO_AUTO_UPDATE = '1'
        InModuleScope Network-Tools {
            Mock Invoke-DnsTxtProviderFetch { New-TestProviderJson -Name 'Fetched Vendor' -Value 'fetched-verification' -Updated '2026-12-03' }
            $result = Update-DnsTxtProviderList
            $result.Updated | Should -Be '2026-12-03'
            $result.Providers | Should -Be 1
            Test-Path -LiteralPath $result.Path | Should -BeTrue
            Get-TestProviderLabel 'fetched-verification=abc' -NoUpdate | Should -Be 'Fetched Vendor'
        }
    }

    It 'reports a failed or invalid on-demand refresh and leaves the cache alone' {
        InModuleScope Network-Tools {
            Mock Invoke-DnsTxtProviderFetch { throw 'offline' }
            { Update-DnsTxtProviderList } | Should -Throw '*Could not update the TXT provider list*offline*'
            Mock Invoke-DnsTxtProviderFetch { New-TestProviderJson -Schema 2 }
            { Update-DnsTxtProviderList } | Should -Throw '*not valid for schema version 1*'
            Test-Path -LiteralPath (Get-DnsTxtProviderCachePath) | Should -BeFalse
        }
    }
}

Describe 'DNS client' -Tag 'Dns' {
    BeforeAll {
        . (Join-Path $PSScriptRoot 'DnsTestServer.ps1')
        $dns = [NetworkTools.Tests.DnsServer]::new('127.0.0.1', 0, 0, 0, 0, $true)
        $dnsEndpoint = $dns.Endpoint.ToString()
    }
    AfterAll { if ($dns) { $dns.Dispose() } }

    It 'starts DNS fixtures on ports shared by UDP and TCP' {
        for ($i = 0; $i -lt 2048; $i++) {
            $fixture = [NetworkTools.Tests.DnsServer]::new()
            $fixture.Dispose()
        }
    }

    It 'decodes <Type> records from the loopback server' -ForEach @(
        @{ Type='A'; Expected='192.0.2.7' }
        @{ Type='AAAA'; Expected='2001:db8::7' }
        @{ Type='CNAME'; Expected='target.example.test.' }
        @{ Type='DNAME'; Expected='target.example.test.' }
        @{ Type='MX'; Expected='10 mx.example.test.' }
        @{ Type='NS'; Expected='ns.example.test.' }
        @{ Type='TXT'; Expected='"v=sp" "f1 mx -all"' }
        @{ Type='PTR'; Expected='ptr.example.test.' }
        @{ Type='SOA'; Expected='ns.example.test. hostmaster.example.test. 23 3600 600 86400 19' }
        @{ Type='SRV'; Expected='10 20 5060 sip.example.test.' }
        @{ Type='CAA'; Expected='0 issue "ca.example.test"' }
        @{ Type='NAPTR'; Expected='10 20 "S" "SIP+D2U" "" _sip._udp.example.test.' }
        @{ Type='DS'; Expected='321 13 2 ABCD' }
        @{ Type='CDS'; Expected='321 13 2 ABCD' }
        @{ Type='DNSKEY'; Expected='257 3 13 AQID' }
        @{ Type='CDNSKEY'; Expected='257 3 13 AQID' }
        @{ Type='NSEC'; Expected='next.example.test. A NS' }
        @{ Type='NSEC3'; Expected='\# 10 010000000001AF000140' }
        @{ Type='NSEC3PARAM'; Expected='\# 5 0100000000' }
        @{ Type='SSHFP'; Expected='1 2 ABCD' }
        @{ Type='TLSA'; Expected='3 1 1 ABCD' }
        @{ Type='HTTPS'; Expected='1 . alpn="h2" port=443' }
        @{ Type='SVCB'; Expected='1 . alpn="h2" port=443' }
        @{ Type='URI'; Expected='10 1 "https://example.test/"' }
        @{ Type='ANY'; Expected='192.0.2.7' }
        @{ Type='TYPE65280'; Expected='\# 3 010203' }
    ) {
        $snapshot = Invoke-DnsQuery EXAMPLE.test $Type -Server $dnsEndpoint -AsObject
        $question = $snapshot.Queries[0]
        $question.Name | Should -BeExactly 'example.test.'
        $question.Type | Should -BeExactly $Type
        $reply = $question.Responses[0]
        $reply.Status | Should -Be 'NOERROR' -Because ($reply.Error ?? 'the test server answered')
        $reply.Answer[0].Data | Should -BeExactly $Expected
        $reply.Answer[0].Ttl | Should -Be 60
        if ($Type -eq 'MX') {
            $reply.Answer[0].Preference | Should -Be 10
            $reply.Answer[0].Exchange | Should -Be 'mx.example.test.'
        }
    }

    It 'requests the common bundle and shows validation alongside TXT and DMARC' {
        $bundle = Invoke-DnsQuery example.test -Server $dnsEndpoint -AsObject
        ($bundle.Queries.Request -join ',') | Should -Be 'A,AAAA,MX,NS,TXT,DMARC'
        $bundle.Queries[4].Responses[0].Answer.Count | Should -Be 2
        $bundle.Queries[4].Responses[0].Answer[0].TxtKind | Should -Be 'SPF'
        $bundle.Queries[4].Responses[0].Checks[0] | Should -Match 'No issues found.*SPF'
        $bundle.Queries[5].Name | Should -Be '_dmarc.example.test.'
        $bundle.Queries[5].Responses[0].Answer[0].TxtKind | Should -Be 'DMARC'
        $bundle.Queries[5].Responses[0].Checks[0] | Should -Match 'No issues found.*DMARC'
        (Invoke-DnsQuery example.test MX -Server $dnsEndpoint) | Should -Match '10 mx.example.test\.'
    }

    It 'labels known verification tokens, marks heuristics, and keeps unrecognized TXT' {
        $answer = (Invoke-DnsQuery classified.example.test TXT -Server $dnsEndpoint -AsObject).Queries[0].Responses[0].Answer
        ($answer.Where({ $_.TxtKind -eq 'Domain verification' }).TxtLabel -join ',') |
            Should -Be 'Google,Microsoft 365,Apple,Adobe,Meta,Docusign,Sophos,Arcules,Cisco Webex,OneTrust,OneTrust,GlobalSign,GlobalSign S/MIME,HubSpot,Zoom,Zoom'
        ($answer.Where({ $_.TxtKind -eq 'Possible verification' }).Text -join ',') |
            Should -Be 'acme-example-domain-verification=fixture,work-accounts-domain-verification=fixture'
        $answer.Where({ $_.TxtKind -eq 'Other TXT' }).Count | Should -Be 3
        $answer.Where({ $_.Text -eq 'v=spf10 -all' }).TxtKind | Should -Be 'Other TXT'
    }

    It 'labels <Label> verification token <Text>' -ForEach @(
        @{ Text='1password-site-verification=FIXTURE0TOKEN'; Label='1Password' }
        @{ Text='airalo-domain-verification=fixture'; Label='Airalo' }
        @{ Text='airtable-verification=00000000000000000000000000000000'; Label='Airtable' }
        @{ Text='anthropic-domain-verification-abc123=fixture'; Label='Anthropic' }
        @{ Text='autodesk-domain-verification=fixture'; Label='Autodesk' }
        @{ Text='box-domain-verification=00000000'; Label='Box' }
        @{ Text='calendly-site-verification=fixture'; Label='Calendly' }
        @{ Text='canva-site-verification=fixture'; Label='Canva' }
        @{ Text='d365mktkey=fixture'; Label='Dynamics 365 Marketing' }
        @{ Text='docker-verification=00000000-0000-4000-8000-000000000000'; Label='Docker' }
        @{ Text='dropbox-domain-verification=fixture'; Label='Dropbox' }
        @{ Text='figma-domain-verification=00000000-1700000000'; Label='Figma' }
        @{ Text='google-gws-recovery-domain-verification=00000000'; Label='Google Workspace recovery' }
        @{ Text='hcp-domain-verification=00000000'; Label='HashiCorp Cloud Platform' }
        @{ Text='hibp-verify=dweb_fixture'; Label='Have I Been Pwned' }
        @{ Text='hpe-greenlake-domain-verification=00000000'; Label='HPE GreenLake' }
        @{ Text='jamf-site-verification=fixture'; Label='Jamf' }
        @{ Text='linear-domain-verification=fixture'; Label='Linear' }
        @{ Text='liveramp-site-verification=fixture'; Label='LiveRamp' }
        @{ Text='ms-domain-verification=00000000-0000-4000-8000-000000000000'; Label='Microsoft' }
        @{ Text='miro-verification=00000000'; Label='Miro' }
        @{ Text='mixpanel-domain-verify=00000000-0000-4000-8000-000000000000'; Label='Mixpanel' }
        @{ Text='mongodb-site-verification=fixture'; Label='MongoDB' }
        @{ Text='notion-domain-verification=fixture'; Label='Notion' }
        @{ Text='parsec-domain-verification=td_fixture'; Label='Parsec' }
        @{ Text='pax8-verification=00000000-0000-4000-8000-000000000000'; Label='Pax8' }
        @{ Text='postman-domain-verification=00000000'; Label='Postman' }
        @{ Text='pylon-domain-verification-abc123=fixture'; Label='Pylon' }
        @{ Text='sitecore-domain-verification=00000000'; Label='Sitecore' }
        @{ Text='smartsheet-site-validation=fixture'; Label='Smartsheet' }
        @{ Text='synthreo-domain-verification=fixture'; Label='Synthreo' }
        @{ Text='TAILSCALE-Fixture0Token'; Label='Tailscale' }
        @{ Text='twilio-domain-verification=00000000'; Label='Twilio' }
        @{ Text='uber-domain-verification=00000000-0000-4000-8000-000000000000'; Label='Uber' }
        @{ Text='workplace-domain-verification=fixture'; Label='Meta Workplace' }
        @{ Text='wrike-verification=fixture'; Label='Wrike' }
        @{ Text='ZOOM_verify_Fixture0Token'; Label='Zoom' }
        @{ Text='v=MCPv1; k=ed25519; p=Fixture0Key'; Label='MCP Registry' }
) {
        $answer = (Invoke-DnsQuery vendors.example.test TXT -Server $dnsEndpoint -AsObject).Queries[0].Responses[0].Answer
        $record = $answer.Where({ $_.Text -ceq $Text })
        $record.Count | Should -Be 1
        $record[0].TxtKind | Should -Be 'Domain verification'
        $record[0].TxtLabel | Should -Be $Label
    }

    It 'recognizes <Kind> TXT at <Owner>' -ForEach @(
        @{ Owner='s1._domainkey.example.test'; Kind='DKIM'; Label=$null }
        @{ Owner='_mta-sts.example.test'; Kind='MTA-STS'; Label=$null }
        @{ Owner='_smtp._tls.example.test'; Kind='SMTP TLS reporting'; Label=$null }
        @{ Owner='default._bimi.example.test'; Kind='BIMI'; Label=$null }
        @{ Owner='sending.test._report._dmarc.example.test'; Kind='DMARC reporting authorization'; Label=$null }
        @{ Owner='_acme-challenge.example.test'; Kind='Domain verification'; Label='ACME DNS-01' }
        @{ Owner='_github-pages-challenge-user.example.test'; Kind='Domain verification'; Label='GitHub Pages' }
        @{ Owner='_amazonses.example.test'; Kind='Domain verification'; Label='Amazon SES' }
    ) {
        $record = (Invoke-DnsQuery $Owner TXT -Server $dnsEndpoint -AsObject).Queries[0].Responses[0].Answer[0]
        $record.TxtKind | Should -Be $Kind
        $record.TxtLabel | Should -Be $Label
    }

    It 'translates <Shortcut> into <WireType> at <Owner>' -ForEach @(
        @{ Shortcut='SPF'; Choices=@{}; WireType='TXT'; Owner='example.test.' }
        @{ Shortcut='DMARC'; Choices=@{}; WireType='TXT'; Owner='_dmarc.example.test.' }
        @{ Shortcut='DKIM'; Choices=@{Selector='s1'}; WireType='TXT'; Owner='s1._domainkey.example.test.' }
        @{ Shortcut='DKIM'; Choices=@{Selector='rsa'}; WireType='TXT'; Owner='rsa._domainkey.example.test.' }
        @{ Shortcut='SRV'; Choices=@{Service='_sip'; Protocol='_udp'}; WireType='SRV'; Owner='_sip._udp.example.test.' }
        @{ Shortcut='SRV'; Choices=@{Service='sip'}; WireType='SRV'; Owner='_sip._tcp.example.test.' }
    ) {
        $snapshot = Invoke-DnsQuery example.test $Shortcut @Choices -Server $dnsEndpoint -AsObject
        $q = $snapshot.Queries[0]
        $q.Name | Should -Be $Owner
        $q.Type | Should -Be $WireType
        $q.Explanation | Should -Not -BeNullOrEmpty
        $q.Responses[0].Answer.Count | Should -Be 1
        if ($Shortcut -ne 'SRV') { $q.Responses[0].Checks[0] | Should -Match "No issues found.*$Shortcut" }
    }

    It 'reports SPF mechanism and prefix errors, DKIM revocation, and invalid DMARC tags' {
        $spf = (Invoke-DnsQuery invalid.example.test SPF -Server $dnsEndpoint -AsObject).Queries[0].Responses[0]
        $spf.Checks -join ' ' | Should -Match 'Found 2 SPF records.*Invalid SPF address or prefix.*authorizes every sender.*unknown SPF mechanism'
        $dkim = (Invoke-DnsQuery invalid.example.test -Selector s1 -Server $dnsEndpoint -AsObject).Queries[0].Responses[0]
        $dkim.Checks -join ' ' | Should -Match 'revokes this DKIM key'
        $dmarc = (Invoke-DnsQuery invalid.example.test DMARC -Server $dnsEndpoint -AsObject).Queries[0].Responses[0]
        $dmarc.Checks -join ' ' | Should -Match 'must begin with v=DMARC1.*p must be none.*aspf must be r'
        { Invoke-DnsQuery example.test DKIM -Server $dnsEndpoint } | Should -Throw '*DKIM selector*'
    }

    It 'follows SPF includes and redirects, shares repeated queries, and refreshes at the first dependency expiry' {
        $before = $dns.Requests.Where({ $_.Name -eq 'spf-hop.example.test.' }).Count
        $result = Invoke-DnsQuery spf-root.example.test SPF -Server $dnsEndpoint -AsObject
        $reply = $result.Queries[0].Responses[0]
        $refs = $reply.SpfReferences
        $reply.Status | Should -Be 'NOERROR'
        $refs.Where({ $_.Target -eq 'spf-hop.example.test.' }).Count | Should -Be 2
        $dns.Requests.Where({ $_.Name -eq 'spf-hop.example.test.' }).Count | Should -Be ($before + 1)
        $leaf = $refs.Where({ $_.Target -eq 'spf-leaf.example.test.' })[0]
        $leaf.Depth | Should -Be 1
        $leaf.Policies[0] | Should -BeExactly 'v=spf1 ip4:192.0.2.7 -all'
        $leaf.Ttl | Should -Be 4
        $result.RefreshAt | Should -Be $leaf.ExpiresAt
        $refs.Where({ $_.Target -eq 'missing.example.test.' }).Status | Should -Be 'NXDOMAIN'
        $refs.Where({ $_.Term -like 'include:%*' }).Status | Should -Be 'Macro'
        $refs.Where({ $_.Target -eq 'spf-root.example.test.' }).Status | Should -Be 'Cycle'
        $refs.Where({ $_.Term -like 'redirect=*' }).Policies | Should -Be 'v=spf1 ip6:2001:db8::7 -all'
        (Invoke-DnsQuery spf-root.example.test SPF -Server $dnsEndpoint) | Should -Match 'SPF references[\s\S]*v=spf1 ip4:192\.0\.2\.7 -all'
    }

    It 'compares the referenced policies for both common and explicit TXT lookups' {
        $variant = [NetworkTools.Tests.DnsServer]::new('127.0.0.1', 0, 2, 0, 0, $false)
        try {
            $sources = @($dnsEndpoint, $variant.Endpoint.ToString())
            $bundle = Invoke-DnsQuery spf-root.example.test -Server $sources -AsObject
            $explicit = Invoke-DnsQuery spf-root.example.test TXT -Server $sources -AsObject
            foreach ($q in $bundle.Queries[4], $explicit.Queries[0]) {
                $q.Comparison | Should -Be 'Different'
                $q.Responses[0].Answer[0].Data | Should -BeExactly $q.Responses[1].Answer[0].Data
                $q.Responses[1].SpfReferences.Where({ $_.Target -eq 'spf-leaf.example.test.' }).Policies |
                    Should -Be 'v=spf1 ip4:192.0.2.99 -all'
            }
        } finally { $variant.Dispose() }
    }

    It 'caps SPF lookups and skips references overridden by all' {
        $limited = (Invoke-DnsQuery spf-limit.example.test SPF -Server $dnsEndpoint -AsObject).Queries[0].Responses[0]
        $limited.SpfReferences.Where({ $_.Status -eq 'SPF found' }).Count | Should -Be 10
        $limited.SpfReferences.Where({ $_.Status -eq 'Lookup limit' }).Count | Should -Be 2
        $dns.Requests.Where({ $_.Name -like 'spfnode*.example.test.' }).Count | Should -Be 10
        $ignored = (Invoke-DnsQuery spf-ignored.example.test SPF -Server $dnsEndpoint -AsObject).Queries[0].Responses[0]
        $ignored.SpfReferences.Count | Should -Be 2
        $ignored.SpfReferences.Status | Should -Not -Contain 'SPF found'
        $dns.Requests.Where({ $_.Name -eq 'unqueried.example.test.' }).Count | Should -Be 0
    }

    It 'builds IPv4 and IPv6 reverse names and accepts a full SRV owner' {
        (Invoke-DnsQuery 192.0.2.7 -Reverse -Server $dnsEndpoint -AsObject).Queries[0].Name | Should -Be '7.2.0.192.in-addr.arpa.'
        (Invoke-DnsQuery 2001:db8::7 PTR -Server $dnsEndpoint -AsObject).Queries[0].Name | Should -Be '7.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.'
        (Invoke-DnsQuery _sip._tcp.example.test SRV -Server $dnsEndpoint -AsObject).Queries[0].Name | Should -Be '_sip._tcp.example.test.'
        (Invoke-DnsQuery bücher.example.test A -Server $dnsEndpoint -AsObject).Queries[0].Name | Should -Be 'xn--bcher-kva.example.test.'
    }

    It 'compares unordered answer sets independently of TTL and marks differing records' {
        $same = [NetworkTools.Tests.DnsServer]::new('127.0.0.1', 0, 1, 0, 0, $false)
        $different = [NetworkTools.Tests.DnsServer]::new('127.0.0.1', 0, 2, 0, 0, $false)
        $servfail = [NetworkTools.Tests.DnsServer]::new('127.0.0.1', 0, 3, 0, 0, $false)
        try {
            $names = @($dnsEndpoint, $same.Endpoint.ToString())
            (Invoke-DnsQuery example.test A -Server $names -AsObject).Queries[0].Comparison | Should -Be 'Match'
            $q = (Invoke-DnsQuery example.test A -Server ($names + $different.Endpoint.ToString()) -AsObject).Queries[0]
            $q.Comparison | Should -Be 'Different'
            $q.Responses[2].Answer.Where({$_.Different}).Data | Should -Be '192.0.2.99'
            $q.Responses[0].Answer.Where({$_.Different}).Data | Should -Be '192.0.2.7'
            $q = (Invoke-DnsQuery empty.example.test A -Server @($dnsEndpoint, $servfail.Endpoint.ToString()) -AsObject).Queries[0]
            $q.Comparison | Should -Be 'Different'
            $q.Responses[1].Status | Should -Be 'SERVFAIL'
        } finally { $same.Dispose(); $different.Dispose(); $servfail.Dispose() }
    }

    It 'uses the SOA minimum for NXDOMAIN and NODATA refresh and keeps timed-out sources visible' {
        foreach ($test in @{ 'missing.example.test'='NXDOMAIN'; 'empty.example.test'='NODATA' }.GetEnumerator()) {
            $snap = Invoke-DnsQuery $test.Key A -Server $dnsEndpoint -AsObject
            $r = $snap.Queries[0].Responses[0]
            $r.Status | Should -Be $test.Value
            $r.Ttl | Should -Be 19
            $r.Authority[0].Ttl | Should -Be 40
            $snap.RefreshAt | Should -Be $r.ExpiresAt
        }
        $silent = Invoke-DnsQuery silent.example.test A -Server $dnsEndpoint -TimeoutMs 200 -AsObject
        $r = $silent.Queries[0]
        $r.Responses[0].Status | Should -Be 'TIMEOUT'
        $r.Comparison | Should -Be 'Unavailable'
        $r.Missing | Should -Be 1
        $silent.RefreshAt | Should -Be $silent.Time.AddSeconds(30)
        $zero = Invoke-DnsQuery zero.example.test A -Server $dnsEndpoint -AsObject
        $r = $zero.Queries[0].Responses[0]
        $r.Ttl | Should -Be 0
        ($zero.RefreshAt - $r.ReceivedAt).TotalSeconds | Should -Be 1
    }

    It 'matches the transaction and question, retries truncation over TCP, and supports forced TCP' {
        $reply = (Invoke-DnsQuery mismatch.example.test A -Server $dnsEndpoint -AsObject).Queries[0].Responses[0]
        $reply.Status | Should -Be 'NOERROR'
        $reply = (Invoke-DnsQuery truncated.example.test A -Server $dnsEndpoint -AsObject).Queries[0].Responses[0]
        $reply.Transport | Should -Be 'TCP'
        ($dns.Requests.Where({$_.Name -eq 'truncated.example.test.'}).Transport -join ',') | Should -Be 'UDP,TCP'
        (Invoke-DnsQuery example.test AAAA -Tcp -Server $dnsEndpoint -AsObject).Queries[0].Responses[0].Transport | Should -Be 'TCP'
    }

    It 'requests DNSSEC and presents the resolver AD bit and returned signatures' {
        $r = (Invoke-DnsQuery example.test A -Dnssec -Server $dnsEndpoint -AsObject).Queries[0].Responses[0]
        $r.AuthenticatedData | Should -BeTrue
        $r.Flags | Should -Match '\bad\b'
        $r.Answer.Where({$_.Type -eq 'RRSIG'}).Data | Should -Match '^A 13 2 60 .*321 example.test\. AQID$'
        $direct = (Invoke-DnsQuery example.test RRSIG -Server $dnsEndpoint -AsObject).Queries[0].Responses[0]
        $direct.Answer[0].Type | Should -Be 'RRSIG'
        $dns.Requests.Where({$_.Type -eq 1})[-1].Dnssec | Should -BeTrue
    }

    It 'posts a wire-format DoH query over TLS and subtracts HTTP Age from TTL' {
        $http = $dns.CreateDohClient()
        try {
            $module = Get-Module Network-Tools
            $client = & $module { Initialize-DnsClient }
            $r = $client::QueryDoh($http, 'Fixture DoH', $dns.DohUri, 'example.test.', 1, $true, 4000, [Threading.CancellationToken]::None).GetAwaiter().GetResult()
            $r.Status | Should -Be 'NOERROR' -Because ($dns.TlsError ?? $r.Error ?? 'the TLS server answered')
            $r.Transport | Should -Be 'DoH'
            $r.Ttl | Should -Be 53
            $r.Answer[0].Data | Should -Be '192.0.2.7'
            $dns.Requests[-1].Dnssec | Should -BeTrue
            $dns.Requests[-1].Transport | Should -Be 'DoH'
        } finally { $http.Dispose() }
    }

    It 'traces referrals, aliases, and out-of-zone nameserver addresses without recursion desired' {
        $root = [NetworkTools.Tests.DnsServer]::new('127.0.0.1', 0, 0, 0, 1, $false)
        try {
            $tld = [NetworkTools.Tests.DnsServer]::new('127.0.0.2', $root.Endpoint.Port, 0, 0, 2, $false)
            $leaf = [NetworkTools.Tests.DnsServer]::new('127.0.0.3', $root.Endpoint.Port, 0, 0, 3, $false)
            $client = & (Get-Module Network-Tools) { Initialize-DnsClient }
            $reply = $client::Trace('glueless.example.test.', 1, $false, $true, 4500, @($root.Endpoint), [Threading.CancellationToken]::None).GetAwaiter().GetResult()
            $reply.Status | Should -Be 'NOERROR' -Because ($reply.Error ?? 'the test authority answered')
            $reply.Trace.Name | Should -Contain 'ns.other.net.'
            $reply.Trace.Server | Should -Not -Contain "127.0.0.9:$($root.Endpoint.Port)"
            $reply.Answer[0].Data | Should -Be '192.0.2.7'
            $sibling = $client::Trace('sibling.example.test.', 1, $false, $false, 4500, @($root.Endpoint), [Threading.CancellationToken]::None).GetAwaiter().GetResult()
            $sibling.Trace.Count | Should -Be 3
            $sibling.Answer[0].Data | Should -Be '192.0.2.7'
            $alias = $client::Trace('alias.example.test.', 1, $false, $false, 4500, @($root.Endpoint), [Threading.CancellationToken]::None).GetAwaiter().GetResult()
            $alias.Answer.Type | Should -Contain 'CNAME'
            $alias.Answer.Type | Should -Contain 'A'
            $alias.Ttl | Should -BeLessOrEqual 17
            $root.Requests.Rd | Should -Not -Contain $true
            $root.Requests.Dnssec | Should -Contain $true
        } finally {
            $root.Dispose()
            if ($tld) { $tld.Dispose() }
            if ($leaf) { $leaf.Dispose() }
        }
    }

    It 'chooses the three public sources alongside a single configured server' {
        InModuleScope Network-Tools {
            Mock Get-DnsLocalEndpoints { [Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 53) }
            @(Get-DnsSources).Name -join ',' | Should -Be 'Local,Cloudflare,Google,Quad9'
            @(Get-DnsSources -LocalOnly).Count | Should -Be 1
        }
    }

    It 'queries every configured local DNS server as an independent source' {
        InModuleScope Network-Tools {
            $first = [NetworkTools.Tests.DnsServer]::new('127.0.0.1', 0, 0, 1, 0, $false)
            $second = [NetworkTools.Tests.DnsServer]::new('127.0.0.1', 0, 2, 0, 0, $false)
            try {
                $script:fixtureLocalDnsEndpoints = @($first.Endpoint, $second.Endpoint)
                Mock Get-DnsLocalEndpoints { $script:fixtureLocalDnsEndpoints }
                @(Get-DnsSources).Name -join ',' | Should -Be "Local ($($first.Endpoint)),Local ($($second.Endpoint)),Cloudflare,Google,Quad9"
                $result = Invoke-DnsQuery example.test A -LocalOnly -AsObject
                $query = $result.Queries[0]
                $query.Comparison | Should -Be 'Different'
                $query.Responses.Server -join ',' | Should -Be "$($first.Endpoint),$($second.Endpoint)"
                $query.Responses[0].Answer[0].Data | Should -Be '192.0.2.7'
                $query.Responses[1].Answer[0].Data | Should -Be '192.0.2.99'
                $result.RefreshAt | Should -Be $query.Responses[0].ExpiresAt

                $custom = Invoke-DnsQuery example.test A -Server @('local', $first.Endpoint.ToString()) -AsObject
                $custom.Queries[0].Responses.Count | Should -Be 2
                $first.Requests.Count | Should -Be 2
                $second.Requests.Count | Should -Be 2
            } finally {
                Remove-Variable fixtureLocalDnsEndpoints -Scope Script -ErrorAction SilentlyContinue
                $first.Dispose()
                $second.Dispose()
            }
        }
    }
}

Describe 'DHCP client' -Tag 'Dhcp' {
    BeforeAll {
        $module = Get-Module Network-Tools
        $fixture = @'
namespace NetworkTools.Dhcp.Tests {
    public sealed class FailingLink : DhcpLink {
        public int DisposeCount { get; private set; }
        public override byte[] Receive() { throw new DhcpTransportException("Fixture DHCP receive failed."); }
        public override void Send(byte[] frame) { throw new InvalidOperationException("Unexpected DHCP send."); }
        public override void Dispose() {
            DisposeCount++;
            throw new DhcpTransportException("Fixture DHCP disposal failed.");
        }
    }

    public sealed class Fixture : DhcpLink {
        private readonly System.Collections.Generic.Queue<byte[]> replies = new System.Collections.Generic.Queue<byte[]>();
        private readonly System.Collections.Generic.List<byte[]> requests = new System.Collections.Generic.List<byte[]>();
        public Client Client { get; }
        public double Time { get; set; }
        public byte[] Latest { get { return requests[requests.Count - 1]; } }
        public byte[] LatestFrame { get; private set; }
        public PktmonDiscoveryLink PacketMonitor { get; }
        public DhcpLink Transport { get; }
        public int DisposeCount { get; private set; }
        public override uint SourceAddress { get; }
        public override bool HasEthernetHeader { get { return SourceAddress == 0; } }
        public override byte[] EthernetMac { get; }
        public Fixture(double quiet, bool hostSource = false, byte[] ethernetMac = null, byte[] adapterMac = null) {
            SourceAddress = hostSource ? 0xc00002c8u : 0u;
            EthernetMac = ethernetMac;
            DhcpLink link = this;
            if (adapterMac != null) {
                PacketMonitor = new PktmonDiscoveryLink(false, false, Array.Empty<int>(), true);
                link = new WindowsXdpDhcpLink(Send, this, PacketMonitor, adapterMac, ethernetMac != null);
            }
            Transport = link;
            Client = new Client(link, quiet, () => Time);
        }
        public override bool IsHostAddress(uint address) { return address == SourceAddress; }
        public override byte[] Receive() { return replies.Count == 0 ? null : replies.Dequeue(); }
        public override void Send(byte[] frame) {
            LatestFrame = frame;
            if (Wire.U16(frame, 12) == 0x800) requests.Add(frame);
        }
        public override void Dispose() { DisposeCount++; }
        public DhcpEvent[] Drain() {
            var events = new System.Collections.Generic.List<DhcpEvent>();
            for (var item = Client.NextEvent(); item != null; item = Client.NextEvent()) events.Add(item);
            return events.ToArray();
        }
        public DhcpEvent[] Step(double at) { Time = at; Client.Update(); return Drain(); }
        public void Reply(int type, int server, int host, bool overloaded = false, bool mismatched = false, bool timers = true) {
            replies.Enqueue(ReplyFrame(type, server, host, null, overloaded, mismatched, timers));
        }
        public byte[] ReplyFrame(int type, int server, int host, byte[] destination,
                                 bool overloaded = false, bool mismatched = false, bool timers = true) {
            uint serverIp = 0xc0000200u + (uint)server;
            var from = new byte[] { 2, 1, 2, 3, 4, (byte)server };
            var hardware = Wire.Slice(Latest, 70, 6);
            if (mismatched) hardware[5] ^= 1;
            var response = new Message { Id = Wire.U32(Latest, 46), Address = host == 0 ? 0 : 0xc0000200u + (uint)host };
            response.Options.Add(53, new[] { (byte)type });
            response.AddAddress(54, serverIp);
            if (type == 2 || type == 5) {
                response.AddAddress(51, 30);
                if (timers) {
                    response.AddAddress(58, 5);
                    response.AddAddress(59, 12);
                }
                response.AddAddress(1, 0xffffff00);
            }
            if (overloaded) {
                response.Options.Add(52, new byte[] { 1 });
                response.Options.Add(119, new byte[] { 3, 108, 97, 110, 0 });
                response.Options.Add(224, new byte[] { 0xde, 0xad });
            }
            var payload = response.Encode(hardware, false, 0);
            payload[0] = 2;
            Wire.Set32(payload, 16, response.Address);
            if (overloaded) new byte[] { 119, 6, 3, 115, 117, 98, 192, 0, 255 }.CopyTo(payload, 108);
            var frame = Wire.Datagram(from, destination ?? EthernetMac ?? hardware, serverIp, Wire.All, payload);
            Wire.Set16(frame, 34, 67);
            Wire.Set16(frame, 36, 68);
            return frame;
        }
        public byte[] ConflictFrame(byte[] destination) {
            return Wire.Arp(new byte[] { 2, 1, 2, 3, 4, 99 }, destination, 0xc000020au, 0, true);
        }
        public byte[] ServerArpRequest() {
            return Wire.Arp(new byte[] { 2, 1, 2, 3, 4, 1 }, null, 0xc0000201u, 0xc000020au);
        }
    }
}
'@
        if (!('NetworkTools.Dhcp.Tests.Fixture' -as [type])) {
            $source = & $module { $script:DhcpClientSource }
            Add-Type -TypeDefinition ($source.Replace('__NAMESPACE__', 'NetworkTools.Dhcp.Tests') + "`n" + $fixture) -ErrorAction Stop
        }
    }

    It 'requests one offer, displays late offers and options, and releases after the quiet window' {
        $fixture = [NetworkTools.Dhcp.Tests.Fixture]::new(15)
        $discover = $fixture.Step(0)[0]
        $discover.Message | Should -Be 'DHCPDISCOVER'
        $discover.Source | Should -Be '0.0.0.0'
        $discover.EthernetSourceMac | Should -Be $discover.ClientMac
        $discover.Destination | Should -Be '255.255.255.255'
        ($discover.Options | Where-Object Code -eq 55).Value | Should -Match 'Domain Name Server \(6\)'
        $fixture.Reply(2, 1, 10)
        $first = $fixture.Step(1)
        $first.Message -join ',' | Should -Be 'DHCPOFFER,DHCPREQUEST'
        $first[0].EthernetDestinationMac | Should -Be $discover.ClientMac
        $first[1].TransactionId | Should -Be $discover.TransactionId
        $fixture.Latest[51] | Should -Be 0
        $fixture.Latest[58..61] -join ',' | Should -Be '0,0,0,0'
        ($first[1].Options | Where-Object Code -eq 50).Value | Should -Be '192.0.2.10'
        $fixture.Reply(5, 2, 10)
        $fixture.Reply(5, 1, 10, $true)
        $ack = $fixture.Step(2)
        $ack[0].ExpiresAt | Should -BeNullOrEmpty
        $ack[1].ExpiresAt | Should -Not -BeNullOrEmpty
        ($ack[1].Options | Where-Object Code -eq 119).Value | Should -Be 'lan, sub.lan'
        ($ack[1].Options | Where-Object Code -eq 224).Value | Should -Be 'DE:AD'
        $fixture.Reply(2, 2, 20)
        $fixture.Step(3)[0].Message | Should -Be 'DHCPOFFER'
        $fixture.Reply(5, 1, 10, $false, $true)
        @($fixture.Step(4)).Count | Should -Be 0
        @($fixture.Step(17.9)).Count | Should -Be 0
        $fixture.Client.Finished | Should -BeFalse
        $fixture.Step(18) | Out-Null
        $fixture.Client.Finished | Should -BeTrue
        $fixture.Client.Dispose()
        $release = $fixture.Drain()[0]
        $release.Message | Should -Be 'DHCPRELEASE'
        $release.Source | Should -Be '192.0.2.10'
        $release.Destination | Should -Be '192.0.2.1'
        $release.ClientMac | Should -Be $discover.ClientMac
        $fixture.Client.Dispose()
        @($fixture.Drain()).Count | Should -Be 0
    }

    It 'renews with a fresh transaction and rebinds when the original server does not answer' {
        $fixture = [NetworkTools.Dhcp.Tests.Fixture]::new(0)
        $discover = $fixture.Step(0)[0]
        $fixture.Reply(2, 1, 10)
        $fixture.Step(1) | Out-Null
        $fixture.Reply(5, 1, 10)
        $fixture.Step(2) | Out-Null
        $renew = $fixture.Step(6)[0]
        $renew.Phase | Should -Be 'Renewing'
        $renew.TransactionId | Should -Not -Be $discover.TransactionId
        $renew.Source | Should -Be '192.0.2.10'
        $renew.Destination | Should -Be '192.0.2.1'
        $renew.Options.Code | Should -Not -Contain 50
        $renew.Options.Code | Should -Not -Contain 54
        $rebind = $fixture.Step(13)[0]
        $rebind.Phase | Should -Be 'Rebinding'
        $rebind.TransactionId | Should -Be $renew.TransactionId
        $rebind.Destination | Should -Be '255.255.255.255'
        $fixture.Reply(5, 2, 0)
        $fixture.Step(14)[0].ExpiresAt | Should -Not -BeNullOrEmpty
        $fixture.Client.Dispose()
        $fixture.Drain()[0].Destination | Should -Be '192.0.2.2'
    }

    It 'explains what to check after a timeout and gives simultaneous clients distinct identities' {
        $first = [NetworkTools.Dhcp.Tests.Fixture]::new(0.5)
        $second = [NetworkTools.Dhcp.Tests.Fixture]::new(0.5)
        $first.Step(0)[0].ClientMac | Should -Not -Be $second.Step(0)[0].ClientMac
        $timeout = $first.Step(0.5)[0]
        $timeout.Message | Should -Be 'No DHCP response'
        $timeout.Detail | Should -Match 'Check that the selected adapter'
        $first.Client.Dispose()
        $second.Client.Dispose()
        @($first.Drain()).Count | Should -Be 0
    }

    It 'reports the configured source while keeping the temporary address in DHCP fields' {
        $fixture = [NetworkTools.Dhcp.Tests.Fixture]::new(0, $true)
        $discover = $fixture.Step(0)[0]
        $discover.Source | Should -Be '192.0.2.200'
        $discover.EthernetSourceMac | Should -BeNullOrEmpty
        $discover.EthernetDestinationMac | Should -BeNullOrEmpty
        $fixture.Reply(2, 1, 200)
        $fixture.Step(0.5).Message | Should -Be 'DHCPOFFER'
        $fixture.Reply(2, 1, 10)
        $fixture.Step(1) | Out-Null
        $fixture.Reply(5, 1, 10)
        $fixture.Step(2) | Out-Null
        $renew = $fixture.Step(6)[0]
        $renew.Source | Should -Be '192.0.2.200'
        $renew.Address | Should -Be '192.0.2.10'
        [BitConverter]::ToString($fixture.Latest[54..57]) | Should -Be 'C0-00-02-0A'
        $fixture.Client.Dispose()
        $fixture.Drain()[0].Source | Should -Be '192.0.2.200'
    }

    It 'keeps the adapter MAC separate from the DHCP identity through acquisition, renewal, and release' {
        $adapterMac = [byte[]]@(0, 1, 2, 3, 4, 5)
        $fixture = [NetworkTools.Dhcp.Tests.Fixture]::new(0, $false, $adapterMac)
        $discover = $fixture.Step(0)[0]
        $discover.EthernetSourceMac | Should -Be '00:01:02:03:04:05'
        $discover.EthernetDestinationMac | Should -Be 'FF:FF:FF:FF:FF:FF'
        $discover.ClientMac | Should -Not -Be $discover.EthernetSourceMac
        [BitConverter]::ToString($fixture.Latest, 70, 6).Replace('-', ':') | Should -Be $discover.ClientMac
        $fixture.Reply(2, 1, 10)
        $offer = $fixture.Step(1)[0]
        $offer.ClientMac | Should -Be $discover.ClientMac
        $offer.EthernetSourceMac | Should -Be '02:01:02:03:04:01'
        $offer.EthernetDestinationMac | Should -Be $discover.EthernetSourceMac
        $fixture.Reply(5, 1, 10)
        $fixture.Step(2)[0].ExpiresAt | Should -Not -BeNullOrEmpty
        [BitConverter]::ToString($fixture.LatestFrame, 22, 6) | Should -Be '00-01-02-03-04-05'
        $renew = $fixture.Step(6)[0]
        $renew.Phase | Should -Be 'Renewing'
        $renew.EthernetSourceMac | Should -Be $discover.EthernetSourceMac
        $fixture.Reply(5, 1, 10)
        $fixture.Step(7)[0].ExpiresAt | Should -Not -BeNullOrEmpty
        $fixture.Client.Dispose()
        $release = $fixture.Drain()[0]
        $release.EthernetSourceMac | Should -Be $discover.EthernetSourceMac
        $release.EthernetDestinationMac | Should -Be $offer.EthernetSourceMac
        $release.ClientMac | Should -Be $discover.ClientMac
    }

    It 'uses the standard renewal and rebinding times when the server omits timers' {
        $fixture = [NetworkTools.Dhcp.Tests.Fixture]::new(0)
        $fixture.Step(0) | Out-Null
        $fixture.Reply(2, 1, 10)
        $fixture.Step(1) | Out-Null
        $fixture.Reply(5, 1, 10, $false, $false, $false)
        $ack = $fixture.Step(2)[0]
        ($ack.ExpiresAt - $ack.RenewAt).TotalSeconds | Should -Be 15
        ($ack.ExpiresAt - $ack.RebindAt).TotalSeconds | Should -Be 3.75
        $fixture.Client.Dispose()
    }

    It 'explains how to get packet privileges before selecting an adapter' {
        InModuleScope Network-Tools {
            Mock Test-DhcpPacketPrivileges { $false }
            Mock Get-DhcpAdapter { throw 'The preflight should stop before adapter selection.' }
            $action = if ($IsWindows) { 'Open PowerShell as administrator' } else { 'Run PowerShell as root or with CAP_NET_RAW' }
            { Invoke-DhcpClient } | Should -Throw "*$action*"
            Should -Invoke Get-DhcpAdapter -Times 0 -Exactly
        }
    }

    It 'feeds broadcast and directed DHCP replies through Packet Monitor for <Media>' -TestCases @(
        @{ Media = 'wired'; Wireless = $false }
        @{ Media = 'Wi-Fi'; Wireless = $true }
    ) {
        param ($Wireless)
        [byte[]]$adapterMac = 2,3,4,5,6,7
        $ethernetMac = if ($Wireless) { ,$adapterMac }
        $fixture = [NetworkTools.Dhcp.Tests.Fixture]::new(0, $false, $ethernetMac, $adapterMac)
        try {
            $discover = $fixture.Step(0)[0]
            $discover.Source | Should -Be '0.0.0.0'
            $discover.EthernetSourceMac | Should -Be $(if ($Wireless) { '02:03:04:05:06:07' } else { $discover.ClientMac })
            [byte[]]$foreign = 2,3,4,5,6,8
            Send-PktmonTestFrame $fixture.PacketMonitor ($fixture.ReplyFrame(2, 1, 10, $foreign)) 1
            $fixture.Step(0.5) | Should -BeNullOrEmpty

            [byte[]]$broadcast = 255,255,255,255,255,255
            Send-PktmonTestFrame $fixture.PacketMonitor ($fixture.ReplyFrame(2, 1, 10, $broadcast)) 1
            ($fixture.Step(1)).Message | Should -Be @('DHCPOFFER','DHCPREQUEST')
            [byte[]]$recipient = $discover.EthernetSourceMac.Split(':').ForEach({ [Convert]::ToByte($_, 16) })
            $ack = $fixture.ReplyFrame(5, 1, 10, $recipient)
            if ($Wireless) {
                $header = [byte[]]::new(24)
                $header[0] = 8
                $header[1] = 2
                [Array]::Copy($ack, 0, $header, 4, 6)
                [Array]::Copy($ack, 6, $header, 16, 6)
                $wifi = [byte[]]($header + @(0xaa,0xaa,3,0,0,0) + $ack[12..($ack.Length - 1)])
                Send-PktmonTestFrame $fixture.PacketMonitor $wifi 2
            } else {
                $tagged = [byte[]]($ack[0..11] + @(0x81,0,0,42) + $ack[12..($ack.Length - 1)])
                Send-PktmonTestFrame $fixture.PacketMonitor $tagged 1
            }
            $lease = $fixture.Step(2)[0]
            $lease.ExpiresAt | Should -Not -BeNullOrEmpty
            $lease.EthernetDestinationMac | Should -Be $discover.EthernetSourceMac
            if ($Wireless) {
                Send-PktmonTestFrame $fixture.PacketMonitor ($fixture.ConflictFrame($recipient)) 1
                ($fixture.Step(2.5)).Message | Should -Be @('Address conflict','DHCPDECLINE')
            } else {
                Send-PktmonTestFrame $fixture.PacketMonitor ($fixture.ServerArpRequest()) 1
                $fixture.Step(3.5) | Should -BeNullOrEmpty
                $reply = $fixture.LatestFrame
                [BitConverter]::ToString($reply[0..5]) | Should -Be '02-01-02-03-04-01'
                [BitConverter]::ToString($reply[6..11]) | Should -Be ([BitConverter]::ToString($recipient))
                [BitConverter]::ToString($reply[20..21]) | Should -Be '00-02'
                [BitConverter]::ToString($reply[22..27]) | Should -Be ([BitConverter]::ToString($recipient))
                [BitConverter]::ToString($reply[28..31]) | Should -Be 'C0-00-02-0A'

                $renewal = $fixture.Step(6)[0]
                $renewal.Phase | Should -Be 'Renewing'
                $renewal.EthernetSourceMac | Should -Be $discover.ClientMac
                Send-PktmonTestFrame $fixture.PacketMonitor ($fixture.ReplyFrame(5, 1, 10, $recipient)) 1
                $renewed = $fixture.Step(7)[0]
                $renewed.Message | Should -Be 'DHCPACK'
                $renewed.EthernetDestinationMac | Should -Be $discover.ClientMac
            }
        } finally { $fixture.Client.Dispose() }
        if (!$Wireless) { $fixture.Drain()[0].Message | Should -Be 'DHCPRELEASE' }
        $fixture.Client.Dispose()
        $fixture.DisposeCount | Should -Be 1
    }

    It 'opens only the selected Windows DHCP Ethernet transport and finds the interface index without IPv4' -Skip:(!$IsWindows) {
        InModuleScope Network-Tools {
            Mock Test-DhcpPacketPrivileges { $true }
            Mock Get-DhcpAdapters {
                $adapter = [pscustomobject]@{ Name = 'Selected'; Id = 'fixture' }
                $adapter | Add-Member -MemberType ScriptMethod -Name GetIPProperties -Value {
                    $properties = [pscustomobject]@{ UnicastAddresses = @() }
                    $properties | Add-Member -MemberType ScriptMethod -Name GetIPv4Properties -Value {
                        throw [Net.NetworkInformation.NetworkInformationException]::new()
                    }
                    $properties | Add-Member -MemberType ScriptMethod -Name GetIPv6Properties -Value { @{ Index = 7 } }
                    $properties
                }
                $adapter
            }
            Mock Get-DhcpXdpAccess { @{ available = $true } }
            Mock Get-NpcapAccess { @{ available = $true } }
            Mock New-DhcpXdpLink { throw "fixture index $(Get-DhcpXdpInterfaceIndex $Adapter)" }
            Mock New-DhcpNpcapLink { throw 'fixture Npcap' }
            { Invoke-DhcpClient -InterfaceName Selected } | Should -Throw '*require an IPv4 address*'
            { Invoke-DhcpClient -InterfaceName Selected -UseXdp -UseNpcap } | Should -Throw '*Choose one DHCP Ethernet transport*'
            { Invoke-DhcpClient -InterfaceName Selected -UseXdp } | Should -Throw '*fixture index 7*'
            { Invoke-DhcpClient -InterfaceName Selected -UseNpcap } | Should -Throw '*fixture Npcap*'
            { Invoke-DhcpClient -InterfaceName Selected -UseEthernet } | Should -Throw '*fixture index 7*'
            Should -Invoke New-DhcpXdpLink -Times 2 -Exactly -ParameterFilter { $Adapter.Name -eq 'Selected' }
            Should -Invoke New-DhcpNpcapLink -Times 1 -Exactly -ParameterFilter { $Adapter.Name -eq 'Selected' }

            $stop = [Threading.CancellationTokenSource]::new()
            try {
                $stop.Cancel()
                Invoke-DhcpClientSession -InterfaceName Selected -UseXdp -StopToken $stop.Token
                Should -Invoke New-DhcpXdpLink -Times 2 -Exactly
            } finally { $stop.Dispose() }
        }
    }

    It 'prefers a usable XDP link and disposes it when stopping before the first send' -Skip:(!$IsWindows) {
        InModuleScope Network-Tools {
            $stop = [Threading.CancellationTokenSource]::new()
            $fixture = [NetworkTools.Dhcp.Tests.Fixture]::new(0, $false, $null, [byte[]](2,3,4,5,6,7))
            try {
                Mock Test-DhcpPacketPrivileges { $true }
                Mock Get-DhcpAdapter { @{ Name = 'fixture' } }
                Mock Initialize-DhcpClient { 'NetworkTools.Dhcp.Tests' }
                Mock Get-DhcpXdpAccess { @{ available = $true } }
                Mock New-DhcpXdpLink { $stop.Cancel(); $fixture.Transport }
                Mock New-DhcpNpcapLink { throw 'Unexpected Npcap fallback' }
                Invoke-DhcpClientSession -InterfaceName fixture -UseEthernet -StopToken $stop.Token
                Should -Invoke New-DhcpXdpLink -Times 1 -Exactly
                Should -Invoke New-DhcpNpcapLink -Times 0 -Exactly
                $fixture.LatestFrame | Should -BeNullOrEmpty
                $fixture.DisposeCount | Should -Be 1
            } finally { $stop.Dispose() }
        }
    }

    It 'preserves the session failure when disposing the DHCP client also fails' {
        InModuleScope Network-Tools {
            $fixture = [NetworkTools.Dhcp.Tests.FailingLink]::new()
            Mock Test-DhcpPacketPrivileges { $true }
            Mock Get-DhcpAdapter { @{ Name = 'fixture' } }
            Mock Initialize-DhcpClient { 'NetworkTools.Dhcp.Tests' }
            Mock New-DhcpClientSocketLink { $fixture }

            { Invoke-DhcpClient -InterfaceName fixture -AsObject -ErrorAction Stop } |
                Should -Throw -ExceptionType ([NetworkTools.Dhcp.Tests.DhcpTransportException]) `
                    -ExpectedMessage 'Fixture DHCP receive failed.'
            $fixture.DisposeCount | Should -Be 1
        }
    }

    It 'offers XDP setup only if the driver is absent and setup can run' -Skip:(!$IsWindows) {
        InModuleScope Network-Tools {
            Mock Get-NetworkToolsXdpStatus { @{ installed = $false; usable = $false; canInstall = $true; reason = 'Driver missing' } }
            (Get-DhcpXdpAccess -Elevated $false).canInstall | Should -BeTrue
            (Get-DhcpXdpAccess -Elevated $false -PendingRestart).canInstall | Should -BeFalse
            Mock Get-NetworkToolsXdpStatus { @{ installed = $false; usable = $false; canInstall = $false; reason = 'Setup unavailable' } }
            (Get-DhcpXdpAccess -Elevated $false).canInstall | Should -BeFalse
            Mock Get-NetworkToolsXdpStatus { @{ installed = $true; usable = $false; canInstall = $false; reason = 'Access denied' } }
            $access = Get-DhcpXdpAccess -Elevated $false
            $access.installed | Should -BeTrue
            $access.canInstall | Should -BeFalse
            $access.reason | Should -Be 'Access denied'
        }
    }

    It 'stages the shared signed XDP runtime from disk without downloading or installing' -Skip:(!$IsWindows) {
        $folder = Join-Path $TestDrive 'xdp-fixture'
        [void][IO.Directory]::CreateDirectory($folder)
        InModuleScope Network-Tools -Parameters @{ Folder = $folder } {
            param ($Folder)
            Mock Invoke-WebRequest { throw 'Unexpected runtime download' }
            Mock Start-NetworkToolsXdpInstall { throw 'Unexpected installation' }
            $files = [Collections.Generic.List[IO.Stream]]::new()
            try {
                Save-NetworkToolsXdpDriver $Folder $files
                $files.Count | Should -Be 4
                (Get-ChildItem $Folder -Name | Sort-Object) | Should -Be @('xdp.cat','xdp.inf','xdp.sys','xdpapi.dll')
            } finally { foreach ($file in $files) { $file.Dispose() } }
            Should -Invoke Invoke-WebRequest -Times 0 -Exactly
            Should -Invoke Start-NetworkToolsXdpInstall -Times 0 -Exactly
        }
    }

    It 'explains how to recover when the Windows Npcap library is missing' -Skip:(!$IsWindows) {
        InModuleScope Network-Tools -Parameters @{ SystemDirectory = $TestDrive } {
            param ($SystemDirectory)

            Mock Get-DhcpAdapter { [pscustomobject]@{ Id = 'Diagnostic'; Name = 'Diagnostic'; NetworkInterfaceType = [Net.NetworkInformation.NetworkInterfaceType]::Ethernet } }
            $source = $script:DhcpClientSource
            $isolatedSource = $source.Replace('Environment.SystemDirectory', (ConvertTo-Json -InputObject $SystemDirectory -Compress))
            if ($isolatedSource -ceq $source) { throw 'Could not isolate the Npcap system directory lookup.' }
            try {
                $script:DhcpClientSource = $isolatedSource
                $namespace = Initialize-DhcpClient
                $pcapType = "$namespace.PcapLink" -as [type]
                $pcapType::IsAvailable | Should -BeFalse
                { Invoke-DhcpClient -UseNpcap } |
                    Should -Throw 'The Npcap capture library is missing.*Install or repair Npcap*omit -UseNpcap to use Windows sockets*'
            } finally {
                $script:DhcpClientSource = $source
            }
        }
    }
}

Describe 'Get-NetworkHostInfo' -Tag 'HostInfo' {
    It 'returns structured local data and filters addresses and routes without dropping system data' {
        $hostInfo = Get-NetworkHostInfo
        $hostInfo.PSObject.TypeNames | Should -Contain 'NetworkTools.HostInfo'
        $hostInfo.Hostname | Should -Be ([Net.Dns]::GetHostName())
        $hostInfo.System.LogicalProcessors | Should -BeGreaterThan 0
        $hostInfo.Interfaces.Count | Should -BeGreaterThan 0
        ($hostInfo | Out-String) | Should -Match 'Primary address'

        $pattern = [WildcardPattern]::Escape($hostInfo.Interfaces[0].InterfaceName)
        $filtered = Get-NetworkHostInfo -InterfaceName $pattern -AddressFamily IPv4
        $filtered.Interfaces.Count | Should -Be 1
        $filtered.Interfaces[0].InterfaceName | Should -Be $hostInfo.Interfaces[0].InterfaceName
        @($filtered.Interfaces[0].Addresses.Where({ $_.AddressFamily -ne 'IPv4' })).Count | Should -Be 0
        @($filtered.Routes.Where({ $_.AddressFamily -ne 'IPv4' -or $_.InterfaceName -ne $filtered.Interfaces[0].InterfaceName })).Count | Should -Be 0
        (Get-NetworkHostInfo -InterfaceName 'missing-adapter-for-test-*').Primary | Should -BeNullOrEmpty
    }

    It 'reads active Windows loopback routes with PATH cleared' -Skip:(!$IsWindows) {
        $savedPath = $env:PATH
        try {
            $env:PATH = ''
            $info = Get-NetworkHostInfo -ErrorAction Stop
        } finally { $env:PATH = $savedPath }

        $loopback = $info.Interfaces | Where-Object Type -eq 'Loopback'
        $ipv4 = @($info.Routes.Where({ $_.Destination -eq '127.0.0.1/32' -and $_.InterfaceIndex -in $loopback.IPv4Index }))
        $ipv4.Count | Should -BeGreaterThan 0
        $ipv4[0].PreferredSource | Should -Be '127.0.0.1'
        $ipv4[0].EffectiveMetric | Should -Not -BeNullOrEmpty
        $ipv4[0].NextHop | Should -BeNullOrEmpty

        if ('::1' -in $loopback.Addresses.IPAddress) {
            $ipv6 = @($info.Routes.Where({ $_.Destination -eq '::1/128' -and $_.InterfaceIndex -in $loopback.IPv6Index }))
            $ipv6.Count | Should -BeGreaterThan 0
            $ipv6[0].EffectiveMetric | Should -Not -BeNullOrEmpty
            $ipv6[0].NextHop | Should -BeNullOrEmpty
        }
    }

    It 'returns the Windows CPU model when reading the entire processor key fails' -Skip:(!$IsWindows) {
        InModuleScope Network-Tools {
            Mock Get-ItemProperty {
                throw [InvalidCastException]::new("Unable to cast object of type 'System.Byte[]' to type 'System.Int32'.")
            } -ParameterFilter {
                $LiteralPath -eq 'HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor\0' -and !$Name
            }
            Mock Get-ItemPropertyValue { ' Test CPU ' } -ParameterFilter {
                $LiteralPath -eq 'HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor\0' -and $Name -eq 'ProcessorNameString'
            }

            $hostInfo = Get-NetworkHostInfo -ErrorAction Stop
            $hostInfo.System.CpuModel | Should -Be 'Test CPU'
        }
    }

    It 'returns Windows host information when the processor name is unavailable' -Skip:(!$IsWindows) {
        InModuleScope Network-Tools {
            Mock Get-ItemPropertyValue {
                throw [System.Management.Automation.PSArgumentException]::new('ProcessorNameString does not exist.')
            } -ParameterFilter {
                $LiteralPath -eq 'HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor\0' -and $Name -eq 'ProcessorNameString'
            }

            $hostInfo = Get-NetworkHostInfo -ErrorAction Stop
            $hostInfo.System.CpuModel | Should -BeNullOrEmpty
            $hostInfo.System.LogicalProcessors | Should -BeGreaterThan 0
        }
    }

    It 'uses the lowest metric among usable default routes and honors a preferred source' {
        InModuleScope Network-Tools {
            $interfaces = @(
                [pscustomobject]@{ InterfaceName = 'lan'; Status = 'Up'; Type = 'Ethernet'; Addresses = @(
                    @{ IPAddress = '192.0.2.2'; Usable = $true; AddressFamily = 'IPv4' }
                    @{ IPAddress = '192.0.2.3'; Usable = $true; AddressFamily = 'IPv4' }
                ) }
                [pscustomobject]@{ InterfaceName = 'wifi'; Status = 'Up'; Type = 'Wireless80211'; Addresses = @(
                    @{ IPAddress = '2001:db8::1'; Usable = $true; AddressFamily = 'IPv6' }
                ) }
                [pscustomobject]@{ InterfaceName = 'other'; Status = 'Down'; Type = 'Ethernet'; Addresses = @(
                    @{ IPAddress = '198.51.100.1'; Usable = $true; AddressFamily = 'IPv4' }
                ) }
            )
            $routes = @(
                @{ InterfaceName = 'other'; Destination = '0.0.0.0/0'; AddressFamily = 'IPv4'; EffectiveMetric = 1 }
                @{ InterfaceName = 'wifi'; Destination = '::/0'; AddressFamily = 'IPv6'; EffectiveMetric = 2; Unusable = $true }
                @{ InterfaceName = 'lan'; Destination = '0.0.0.0/0'; AddressFamily = 'IPv4'; EffectiveMetric = 5; PreferredSource = '192.0.2.3' }
                @{ InterfaceName = 'wifi'; Destination = '::/0'; AddressFamily = 'IPv6'; EffectiveMetric = 10 }
            )
            (Select-NetworkHostPrimary $interfaces $routes).IPAddress | Should -Be '192.0.2.3'
            $routes[2].EffectiveMetric = 20
            (Select-NetworkHostPrimary $interfaces $routes).IPAddress | Should -Be '2001:db8::1'
        }
    }
}

Describe 'Get-LocalSocket' -Tag 'LocalSockets' {
    It 'decodes procfs addresses, TCP state, and missing owners' {
        $reader = & (Get-Module Network-Tools) { Initialize-LocalSocketReader }
        $loopback = if ([BitConverter]::IsLittleEndian) { '00000000000000000000000001000000' }
            else { '00000000000000000000000000000001' }
        [string[]]$table = @(
            '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode'
            "   0: ${loopback}:1F90 00000000000000000000000000000000:0000 0A 0:0 0:0 0 1000 0 12345"
            "   1: ${loopback}:1F90 ${loopback}:C350 06 0:0 0:0"
        )
        $rows = @($reader::ParseLinuxTable($table, $true, $true))
        $rows.Count | Should -Be 2
        $rows[0].Local.ToString() | Should -Be '[::1]:8080'
        $rows[0].Remote | Should -BeNullOrEmpty
        $rows[0].State.ToString() | Should -Be 'Listen'
        $rows[0].Inode | Should -Be 12345
        $rows[1].Remote.ToString() | Should -Be '[::1]:50000'
        $rows[1].State.ToString() | Should -Be 'TimeWait'
        $rows[1].Inode | Should -Be 0
    }

    It 'returns TCP listeners, connections, and UDP bindings on <Family>' -ForEach @(
        @{ Family = 'IPv4'; Address = [Net.IPAddress]::Loopback }
        @{ Family = 'IPv6'; Address = [Net.IPAddress]::IPv6Loopback }
    ) {
        if ($Family -eq 'IPv6' -and ![Net.Sockets.Socket]::OSSupportsIPv6) {
            Set-ItResult -Skipped -Because 'the host has IPv6 disabled'
            return
        }
        $listener = [Net.Sockets.TcpListener]::new($Address, 0)
        $client = [Net.Sockets.TcpClient]::new($Address.AddressFamily)
        $accepted = $null
        $udp = $null
        try {
            $listener.Start()
            $port = $listener.LocalEndpoint.Port
            $client.Connect($Address, $port)
            $accepted = $listener.AcceptTcpClient()
            $udp = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new($Address, 0))
            $udpPort = $udp.Client.LocalEndPoint.Port
            $processName = (Get-Process -Id $PID).ProcessName

            $rows = @(Get-LocalSocket -Protocol TCP -AddressFamily $Family -LocalPort $port -ProcessId $PID)
            $rows.Count | Should -Be 2
            $listening = $rows | Where-Object State -eq Listen
            $listening.PSObject.TypeNames[0] | Should -Be 'NetworkTools.LocalSocket'
            $listening.AddressFamily | Should -Be $Family
            $listening.LocalAddress | Should -Be $Address.ToString()
            $listening.LocalPort | Should -BeOfType ([int])
            $listening.RemoteAddress | Should -BeNullOrEmpty
            $listening.RemotePort | Should -BeNullOrEmpty
            $listening.ProcessName | Should -Be $processName

            $connection = $rows | Where-Object State -eq Established
            $connection.RemoteAddress | Should -Be $Address.ToString()
            $connection.RemotePort | Should -Be $client.Client.LocalEndPoint.Port
            $connection.ProcessId | Should -BeOfType ([int])
            $connection | ConvertTo-Csv | ConvertFrom-Csv | Select-Object -ExpandProperty RemotePort | Should -Be ([string]$client.Client.LocalEndPoint.Port)
            $listening | Out-String -Width 180 | Should -Match 'Local endpoint'
            @(Get-LocalSocket -State Listen -AddressFamily $Family -LocalPort $port -ProcessName "${processName}*").Count | Should -Be 1

            $binding = @(Get-LocalSocket -Protocol UDP -AddressFamily $Family -LocalPort $udpPort -ProcessId $PID)
            $binding.Count | Should -Be 1
            $binding[0].LocalAddress | Should -Be $Address.ToString()
            $binding[0].State | Should -BeNullOrEmpty
            $binding[0].RemoteAddress | Should -BeNullOrEmpty
            $binding[0].RemotePort | Should -BeNullOrEmpty
            $binding[0].ProcessId | Should -Be $PID
            @(Get-LocalSocket -Protocol UDP -AddressFamily $Family -LocalPort $udpPort -State Listen).Count | Should -Be 0

            if ($IsLinux) {
                $udp.Connect($Address, $port)
                $connectedUdp = Get-LocalSocket -Protocol UDP -AddressFamily $Family -LocalPort $udpPort -ProcessId $PID
                $connectedUdp.RemoteAddress | Should -Be $Address.ToString()
                $connectedUdp.RemotePort | Should -Be $port
                $connectedUdp.State | Should -BeNullOrEmpty
            }
        } finally {
            if ($udp) { $udp.Dispose() }
            if ($accepted) { $accepted.Dispose() }
            $client.Dispose()
            $listener.Stop()
        }
    }
}

Describe 'TFTP transfers' -Tag 'TFTP' {
    BeforeAll {
        function Start-TestTftpServer($path, $writable) {
            Start-ThreadJob -ArgumentList $modulePath,$path,$writable -ScriptBlock {
                param($module,$share,$allowWrite)
                Import-Module $module -ErrorAction Stop
                Start-TftpServer $share -Port 0 -AllowWrite:$allowWrite -TimeoutMs 200 -ErrorAction Stop
            }
        }
        function Get-TestTftpPort($job) {
            for ($i = 0; $i -lt 100; $i++) {
                $ready = Receive-Job $job -ErrorAction Stop
                if ($ready.Port) { return $ready.Port }
                Start-Sleep -Milliseconds 50
            }
            throw 'The TFTP server did not start.'
        }
        function New-TestTftpPeer {
            $peer = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Loopback,0))
            $peer.Client.ReceiveTimeout = 5000
            $peer
        }
        function Send-TestTftpPacket($peer, [byte[]]$packet, $endpoint) {
            [void]$peer.Send($packet, $packet.Length, $endpoint)
        }
        function New-TestTftpRequest([byte]$opcode, $name, $mode) {
            [byte[]]@(0,$opcode) + [Text.Encoding]::ASCII.GetBytes("$name$([char]0)$mode$([char]0)")
        }
        function Start-TestTftpClient($peer, $action, $source, $destination) {
            Start-ThreadJob -ArgumentList $modulePath,$peer.Client.LocalEndPoint.Port,$action,$source,$destination -ScriptBlock {
                param($module,$port,$action,$source,$destination)
                Import-Module $module -ErrorAction Stop
                Invoke-TftpClient 127.0.0.1 $action $source $destination -Port $port -Mode NetAscii -TimeoutMs 500
            }
        }
        $ascii = [Text.Encoding]::ASCII
        $textSource = ('a' * 511) + "`n" + ('b' * 510) + "`rZ`r`nQ`r"
        $textExpected = ('a' * 511) + [Environment]::NewLine + ('b' * 510) + "`rZ" + [Environment]::NewLine + "Q`r"
        $textData1 = [byte[]]@(0,3,0,1) + $ascii.GetBytes(('a' * 511) + "`r")
        $textData2 = [byte[]]@(0,3,0,2) + $ascii.GetBytes("`n" + ('b' * 510) + "`r")
        $textData3 = [byte[]]@(0,3,0,3,0,90,13,10,81,13,0)
    }

    It 'downloads only the named binary from a file share and preserves local files by default' {
        $shareRoot = [IO.Directory]::CreateDirectory((Join-Path $TestDrive 'share-root')).FullName
        $link = Join-Path $TestDrive 'share-link'
        $linkType = if ($IsWindows) { 'Junction' } else { 'SymbolicLink' }
        $null = New-Item -ItemType $linkType -Path $link -Target $shareRoot
        $share = Join-Path $link 'router image.bin'
        $local = Join-Path $TestDrive 'download.bin'
        [IO.File]::WriteAllBytes($share, [byte[]](0..255))
        $job = Start-TestTftpServer $share $false
        try {
            $port = Get-TestTftpPort $job
            $argsMap = @{ Server='127.0.0.1'; Port=$port; TimeoutMs=200 }
            (Invoke-TftpClient @argsMap get 'router image.bin' $local).Bytes | Should -Be 256
            (Get-FileHash $local).Hash | Should -Be (Get-FileHash $share).Hash
            { Invoke-TftpClient @argsMap get 'router image.bin' $local } | Should -Throw '*already exists*'
            { Invoke-TftpClient @argsMap get 'other.bin' $local -Force } | Should -Throw '*File not found*'
            (Get-FileHash $local).Hash | Should -Be (Get-FileHash $share).Hash
            { Invoke-TftpClient @argsMap put $local 'write.bin' } | Should -Throw '*read-only*'
        } finally { Remove-Job $job -Force }
    }

    It 'uploads and downloads files in a folder with exact block sizes and empty files' {
        $share = [IO.Directory]::CreateDirectory((Join-Path $TestDrive 'share/nested')).Parent.FullName
        $source = Join-Path $TestDrive 'exact.bin'
        $local = Join-Path $TestDrive 'roundtrip.bin'
        $empty = Join-Path $TestDrive 'empty.bin'
        [IO.File]::WriteAllBytes($source, [byte[]]((0..255) * 4))
        [IO.File]::WriteAllBytes($empty, [byte[]]::new(0))
        $job = Start-TestTftpServer $share $true
        try {
            $port = Get-TestTftpPort $job
            $argsMap = @{ Server='127.0.0.1'; Port=$port; TimeoutMs=200 }
            (Invoke-TftpClient @argsMap put $source 'nested/exact.bin').Bytes | Should -Be 1024
            (Invoke-TftpClient @argsMap get 'nested/exact.bin' $local).Bytes | Should -Be 1024
            (Get-FileHash $local).Hash | Should -Be (Get-FileHash $source).Hash
            { Invoke-TftpClient @argsMap put $empty 'nested/exact.bin' } | Should -Throw '*File already exists*'
            (Invoke-TftpClient @argsMap put $empty).Bytes | Should -Be 0
            if ($IsLinux -and $PSVersionTable.PSVersion -ge [version]'7.3') {
                [IO.File]::SetUnixFileMode($local, 'UserRead, UserWrite')
            }
            (Invoke-TftpClient @argsMap get 'empty.bin' $local -Force).Bytes | Should -Be 0
            if ($IsLinux -and $PSVersionTable.PSVersion -ge [version]'7.3') {
                [IO.File]::GetUnixFileMode($local) | Should -Be ([IO.UnixFileMode]'UserRead, UserWrite')
            }
            (Get-Item -LiteralPath $local).Length | Should -Be 0
            Get-ChildItem -LiteralPath $share -Recurse -Force -Filter '.network-tools-tftp-*' | Should -BeNullOrEmpty
        } finally { Remove-Job $job -Force }
    }

    It 'keeps quoted paths intact at the interactive prompt' {
        InModuleScope Network-Tools {
            $words = @(Split-TftpCommand 'get "images/router image.bin" ''local image.bin''')
            $words | Should -HaveCount 3
            $words[1] | Should -Be 'images/router image.bin'
            $words[2] | Should -Be 'local image.bin'
            { Split-TftpCommand 'get "unfinished' } | Should -Throw '*matching quotes*'
        }
    }

    It 'switches the interactive mode for subsequent transfers and reports it in status' {
        InModuleScope Network-Tools {
            $commands = [Collections.Generic.Queue[string]]::new()
            foreach ($command in 'status','mode NetAscii','get "remote file.txt" local.txt','mode octet','put local.txt','quit') {
                $commands.Enqueue($command)
            }
            Mock Read-Host { $commands.Dequeue() }
            Mock Write-Host {}
            Mock Invoke-TftpTransfer { [pscustomobject]@{ Bytes = 1; RemoteFile = 'remote file.txt' } }

            Invoke-TftpClient 127.0.0.1 -Mode OCTET

            Should -Invoke Write-Host -ParameterFilter { $Object -eq 'Mode octet' } -Times 2 -Exactly
            Should -Invoke Write-Host -ParameterFilter { $Object -eq 'Mode netascii' } -Times 1 -Exactly
            Should -Invoke Invoke-TftpTransfer -ParameterFilter { $Action -eq 'get' -and $Mode -ceq 'netascii' -and $Source -eq 'remote file.txt' } -Times 1 -Exactly
            Should -Invoke Invoke-TftpTransfer -ParameterFilter { $Action -eq 'put' -and $Mode -ceq 'octet' } -Times 1 -Exactly
        }
    }

    It 'encodes server downloads at both CRLF and CR NUL packet boundaries and resends the same bytes' {
        $source = Join-Path $TestDrive 'read.txt'
        [IO.File]::WriteAllBytes($source, $ascii.GetBytes($textSource))
        $job = Start-TestTftpServer $source $false
        $peer = New-TestTftpPeer
        try {
            $listener = [Net.IPEndPoint]::new([Net.IPAddress]::Loopback,(Get-TestTftpPort $job))
            $remote = [Net.IPEndPoint]::new([Net.IPAddress]::Any,0)
            Send-TestTftpPacket $peer (New-TestTftpRequest 1 read.txt NeTaScIi) $listener
            $peer.Receive([ref]$remote) | Should -Be $textData1
            $peer.Receive([ref]$remote) | Should -Be $textData1
            Send-TestTftpPacket $peer @(0,4,0,1) $remote
            $peer.Receive([ref]$remote) | Should -Be $textData2
            Send-TestTftpPacket $peer @(0,4,0,2) $remote
            $peer.Receive([ref]$remote) | Should -Be $textData3
            Send-TestTftpPacket $peer @(0,4,0,3) $remote
        } finally {
            $peer.Dispose()
            Remove-Job $job -Force
        }
    }

    It 'decodes server uploads across packet boundaries and acknowledges duplicate data without writing it again' {
        $share = [IO.Directory]::CreateDirectory((Join-Path $TestDrive 'text-share')).FullName
        $target = Join-Path $share 'write.txt'
        $job = Start-TestTftpServer $share $true
        $peer = New-TestTftpPeer
        try {
            $listener = [Net.IPEndPoint]::new([Net.IPAddress]::Loopback,(Get-TestTftpPort $job))
            $remote = [Net.IPEndPoint]::new([Net.IPAddress]::Any,0)
            Send-TestTftpPacket $peer (New-TestTftpRequest 2 write.txt netascii) $listener
            $peer.Receive([ref]$remote) | Should -Be ([byte[]]@(0,4,0,0))
            Send-TestTftpPacket $peer $textData1 $remote
            $peer.Receive([ref]$remote) | Should -Be ([byte[]]@(0,4,0,1))
            Send-TestTftpPacket $peer $textData1 $remote
            $peer.Receive([ref]$remote) | Should -Be ([byte[]]@(0,4,0,1))
            Send-TestTftpPacket $peer $textData2 $remote
            $peer.Receive([ref]$remote) | Should -Be ([byte[]]@(0,4,0,2))
            Send-TestTftpPacket $peer $textData3 $remote
            $peer.Receive([ref]$remote) | Should -Be ([byte[]]@(0,4,0,3))
            Send-TestTftpPacket $peer $textData3 $remote
            $peer.Receive([ref]$remote) | Should -Be ([byte[]]@(0,4,0,3))
            [IO.File]::ReadAllBytes($target) | Should -Be ($ascii.GetBytes($textExpected))
            { Invoke-TftpClient 127.0.0.1 put $target write.txt -Port $listener.Port -Mode netascii } | Should -Throw '*File already exists*'
        } finally {
            $peer.Dispose()
            Remove-Job $job -Force
        }
    }

    It 'sends a zero-length final DATA packet for <scenario>' -ForEach @(
        @{ scenario = 'exactly 512 encoded bytes'; fullBlock = $true }
        @{ scenario = 'an empty text file'; fullBlock = $false }
    ) {
        $source = Join-Path $TestDrive 'exact.txt'
        $text = if ($fullBlock) { ('a' * 510) + "`n" } else { '' }
        [IO.File]::WriteAllBytes($source, $ascii.GetBytes($text))
        $peer = New-TestTftpPeer
        $job = Start-TestTftpClient $peer put $source exact.txt
        try {
            $remote = [Net.IPEndPoint]::new([Net.IPAddress]::Any,0)
            $peer.Receive([ref]$remote) | Should -Be (New-TestTftpRequest 2 exact.txt netascii)
            Send-TestTftpPacket $peer @(0,4,0,0) $remote
            $lastBlock = 1
            $expectedBytes = 0
            if ($fullBlock) {
                $full = [byte[]]@(0,3,0,1) + $ascii.GetBytes(('a' * 510) + "`r`n")
                $peer.Receive([ref]$remote) | Should -Be $full
                $peer.Receive([ref]$remote) | Should -Be $full
                Send-TestTftpPacket $peer @(0,4,0,1) $remote
                $lastBlock = 2
                $expectedBytes = 512
            }
            $peer.Receive([ref]$remote) | Should -Be ([byte[]]@(0,3,0,$lastBlock))
            Send-TestTftpPacket $peer @(0,4,0,$lastBlock) $remote
            (Receive-Job $job -Wait -ErrorAction Stop).Bytes | Should -Be $expectedBytes
        } finally {
            $peer.Dispose()
            Remove-Job $job -Force
        }
    }

    It 'requests and decodes a netascii CLI download from an independent peer' {
        $target = Join-Path $TestDrive 'received.txt'
        $peer = New-TestTftpPeer
        $job = Start-TestTftpClient $peer get first.txt $target
        try {
            $remote = [Net.IPEndPoint]::new([Net.IPAddress]::Any,0)
            $peer.Receive([ref]$remote) | Should -Be (New-TestTftpRequest 1 first.txt netascii)
            Send-TestTftpPacket $peer $textData1 $remote
            $peer.Receive([ref]$remote) | Should -Be ([byte[]]@(0,4,0,1))
            Send-TestTftpPacket $peer $textData1 $remote
            $peer.Receive([ref]$remote) | Should -Be ([byte[]]@(0,4,0,1))
            Send-TestTftpPacket $peer $textData2 $remote
            $peer.Receive([ref]$remote) | Should -Be ([byte[]]@(0,4,0,2))
            Send-TestTftpPacket $peer $textData3 $remote
            $peer.Receive([ref]$remote) | Should -Be ([byte[]]@(0,4,0,3))
            (Receive-Job $job -Wait -ErrorAction Stop).Bytes | Should -Be 1031
            [IO.File]::ReadAllBytes($target) | Should -Be ($ascii.GetBytes($textExpected))
        } finally {
            $peer.Dispose()
            Remove-Job $job -Force
        }
    }

    It 'discards an upload when the final DATA packet contains <scenario>' -ForEach @(
        @{ scenario = 'no CR suffix'; finalData = [byte[]]@(0,3,0,2) }
        @{ scenario = 'an invalid CR suffix'; finalData = [byte[]]@(0,3,0,2,90) }
    ) {
        $share = [IO.Directory]::CreateDirectory((Join-Path $TestDrive 'incomplete-text')).FullName
        $job = Start-TestTftpServer $share $true
        $peer = New-TestTftpPeer
        try {
            $listener = [Net.IPEndPoint]::new([Net.IPAddress]::Loopback,(Get-TestTftpPort $job))
            $remote = [Net.IPEndPoint]::new([Net.IPAddress]::Any,0)
            Send-TestTftpPacket $peer (New-TestTftpRequest 2 incomplete.txt netascii) $listener
            $peer.Receive([ref]$remote) | Should -Be ([byte[]]@(0,4,0,0))
            Send-TestTftpPacket $peer $textData1 $remote
            $peer.Receive([ref]$remote) | Should -Be ([byte[]]@(0,4,0,1))
            Send-TestTftpPacket $peer $finalData $remote
            ($peer.Receive([ref]$remote))[0..3] | Should -Be ([byte[]]@(0,5,0,4))
            Get-ChildItem -LiteralPath $share -Force | Should -BeNullOrEmpty
        } finally {
            $peer.Dispose()
            Remove-Job $job -Force
        }
    }

    It 'requires a specific TFTP server interface address' {
        { Start-TftpServer $TestDrive -LocalAddress '0.0.0.0' -Port 0 -ErrorAction Stop } | Should -Throw '*one local interface address*'
    }

    It 'keeps the first completed upload when two clients choose the same name' {
        $share = [IO.Directory]::CreateDirectory((Join-Path $TestDrive 'concurrent-share')).FullName
        $source1 = Join-Path $TestDrive 'first.bin'
        $source2 = Join-Path $TestDrive 'second.bin'
        [IO.File]::WriteAllBytes($source1, [byte[]](1,2,3))
        [IO.File]::WriteAllBytes($source2, [byte[]](4,5,6))
        $job = Start-TestTftpServer $share $true
        try {
            $port = Get-TestTftpPort $job
            $namespace = & (Get-Module Network-Tools) { Initialize-Tftp }
            $client = "$namespace.Client" -as [type]
            $token = [Threading.CancellationToken]::None
            $first = $client::StartFileTransfer('127.0.0.1', $port, 'one.bin', $source1, $false, $true, $false, 1000, 4, $token)
            $second = $client::StartFileTransfer('127.0.0.1', $port, 'one.bin', $source2, $false, $true, $false, 1000, 4, $token)
            $finished = [Threading.Tasks.Task]::WhenAll([Threading.Tasks.Task[]]@($first, $second))
            try { [void]$finished.Wait(5000) } catch [AggregateException] {}
            $finished.IsCompleted | Should -BeTrue
            @(@($first, $second).Where({ $_.IsCompletedSuccessfully })).Count | Should -Be 1
            $winner = if ($first.IsCompletedSuccessfully) { $source1 } else { $source2 }
            $loser = if ($first.IsCompletedSuccessfully) { $second } else { $first }
            $loser.Exception.GetBaseException().Message | Should -Match 'File already exists'
            (Get-FileHash (Join-Path $share 'one.bin')).Hash | Should -Be (Get-FileHash $winner).Hash
        } finally { Remove-Job $job -Force }
    }

    It 'repeats the final ACK for a peer with a longer retry interval' {
        $share = [IO.Directory]::CreateDirectory((Join-Path $TestDrive 'final-ack')).FullName
        $job = Start-TestTftpServer $share $true
        $peer = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Loopback,0))
        try {
            $peer.Client.ReceiveTimeout = 4000
            $port = Get-TestTftpPort $job
            $request = [byte[]]@(0,2) + [Text.Encoding]::ASCII.GetBytes("late.bin$([char]0)octet$([char]0)")
            [void]$peer.Send($request, $request.Length, [Net.IPEndPoint]::new([Net.IPAddress]::Loopback,$port))
            $transferPeer = [Net.IPEndPoint]::new([Net.IPAddress]::Any,0)
            $peer.Receive([ref]$transferPeer) | Should -Be ([byte[]]@(0,4,0,0))
            $data = [byte[]]@(0,3,0,1,42)
            [void]$peer.Send($data, $data.Length, $transferPeer)
            $peer.Receive([ref]$transferPeer) | Should -Be ([byte[]]@(0,4,0,1))
            Start-Sleep -Milliseconds 1200
            [void]$peer.Send($data, $data.Length, $transferPeer)
            $peer.Receive([ref]$transferPeer) | Should -Be ([byte[]]@(0,4,0,1))
            [IO.File]::ReadAllBytes((Join-Path $share 'late.bin')) | Should -Be ([byte[]]@(42))
        } finally {
            $peer.Dispose()
            Remove-Job $job -Force
        }
    }

    It 'cancels a CLI download in <mode> mode when the PowerShell pipeline stops' -ForEach @(
        @{ mode = 'octet' }
        @{ mode = 'netascii' }
    ) {
        $peer = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Loopback,0))
        $folder = [IO.Directory]::CreateDirectory((Join-Path $TestDrive "cli-tftp-stop-$mode")).FullName
        $pipeline = [powershell]::Create()
        try {
            $requested = $peer.ReceiveAsync()
            [void]$pipeline.AddScript({
                param($manifest, $port, $folder, $mode)
                Import-Module $manifest -ErrorAction Stop
                Invoke-TftpClient 127.0.0.1 get waiting.bin $folder -Port $port -Mode $mode -TimeoutMs 10000 -Retries 0
            }).AddArgument($modulePath).AddArgument($peer.Client.LocalEndPoint.Port).AddArgument($folder).AddArgument($mode)
            $running = $pipeline.BeginInvoke()
            $requested.Wait(5000) | Should -BeTrue
            if ($mode -eq 'netascii') {
                $acked = $peer.ReceiveAsync()
                Send-TestTftpPacket $peer $textData1 $requested.Result.RemoteEndPoint
                $acked.Wait(5000) | Should -BeTrue
                $acked.Result.Buffer | Should -Be ([byte[]]@(0,4,0,1))
            }
            $stopping = $pipeline.BeginStop($null, $null)
            $stopping.AsyncWaitHandle.WaitOne(3000) | Should -BeTrue
            $pipeline.EndStop($stopping)
            $running.IsCompleted | Should -BeTrue
            Get-ChildItem -LiteralPath $folder -Force | Should -BeNullOrEmpty
        } finally {
            $pipeline.Dispose()
            $peer.Dispose()
        }
    }
}

Describe 'DNS record parsing and display' -Tag 'Dns' {
    BeforeDiscovery {
        $wireCases = @((Get-Content -LiteralPath (Join-Path $PSScriptRoot 'fixtures/dns-wire-cases.json') -Raw -Encoding utf8 | ConvertFrom-Json).cases |
            ForEach-Object { @{ Name = $_.name; Case = $_ } })
        $nameServerCases = @($wireCases | Where-Object { $_.Case.expect.PSObject.Properties['nameServers'] })
    }

    BeforeAll {
        . (Join-Path $PSScriptRoot 'DnsWireCases.ps1')
        $dnsModule = Get-Module Network-Tools
        $client = & $dnsModule { Initialize-DnsClient }
        $typeCodes = @{ A = 1; NS = 2; CNAME = 5; SOA = 6; PTR = 12; MX = 15; TXT = 16; AAAA = 28; SRV = 33; CAA = 257; ANY = 255 }

        # Every expected record's fields must match the record the module produced, in the same order.
        function Assert-DnsRecordsMatch($Actual, $Expected, [string]$Section) {
            $Expected = @($Expected | Where-Object { $_ })
            $Actual = @($Actual | Where-Object { $_ })
            $Actual.Count | Should -Be $Expected.Count -Because "the $Section section has the expected number of records"
            for ($i = 0; $i -lt $Expected.Count; $i++) {
                $want = $Expected[$i]
                $got = $Actual[$i]
                foreach ($field in 'Name', 'Type', 'Class', 'Ttl', 'Data', 'Preference', 'Exchange') {
                    if ($want.PSObject.Properties[$field]) { $got.$field | Should -BeExactly $want.$field -Because "$Section record $($i + 1) $field" }
                }
                if ($want.PSObject.Properties['Soa']) {
                    foreach ($property in $want.Soa.PSObject.Properties) {
                        $got.Soa.($property.Name) | Should -BeExactly $property.Value -Because "$Section record $($i + 1) SOA $($property.Name)"
                    }
                } else {
                    $got.Soa | Should -BeNullOrEmpty -Because "$Section record $($i + 1) is not an SOA, so it must not carry SOA fields"
                }
            }
        }
    }

    Context 'crafted wire replies with compression pointers' {
        It '<Name>: reads every record in wire order with its own fields' -ForEach $wireCases {
            $packet = ConvertTo-DnsWirePacket $Case
            $reply = $client::Decode($packet, $Case.question.name, [uint16]$typeCodes[$Case.question.type], [uint16]0x1234, 0)
            Assert-DnsRecordsMatch $reply.Answer $Case.expect.answer 'answer'
            Assert-DnsRecordsMatch $reply.Authority $Case.expect.authority 'authority'
            Assert-DnsRecordsMatch $reply.Additional $Case.expect.additional 'additional'
        }

        # Replies shaped like real hosted-DNS answers: two NS records in another zone, and an SOA whose primary name server is one
        # of them and whose contact is a mailbox, not a name server.
        It '<Name>: lists exactly the expected NS records and never an SOA name as an NS' -ForEach $nameServerCases {
            $packet = ConvertTo-DnsWirePacket $Case
            $reply = $client::Decode($packet, $Case.question.name, [uint16]$typeCodes[$Case.question.type], [uint16]0x1234, 0)
            $records = @($reply.Answer) + @($reply.Authority) + @($reply.Additional)
            $nameServers = @($records | Where-Object Type -eq 'NS').Data
            $nameServers | Should -Be @($Case.expect.nameServers)
            $soaRecords = @($records | Where-Object Type -eq 'SOA')
            foreach ($soa in $soaRecords) {
                $want = @($Case.expect.answer) + @($Case.expect.authority) | Where-Object { $_.Type -eq 'SOA' } | Select-Object -First 1
                $soa.Soa.Mailbox | Should -BeExactly $want.Soa.Mailbox
                $soa.Soa.Contact | Should -BeExactly $want.Soa.Contact
                $nameServers | Should -Not -Contain $soa.Soa.Mailbox -Because 'the SOA contact is a mailbox, never a name server'
            }
        }

        It 'builds packets that really use compression pointers, including pointers to names inside record data' {
            $case = (Get-DnsWireCase | Where-Object name -like 'three-ns-in-answer*')
            $packet = ConvertTo-DnsWirePacket $case
            $uncompressed = 12 + 'example.test'.Length + 2 + 4 + 4 * 0
            $packet.Length | Should -BeLessThan 260
            @(0..($packet.Length - 2) | Where-Object { ($packet[$_] -band 0xc0) -eq 0xc0 -and $packet[$_ + 1] -lt $_ }).Count | Should -BeGreaterThan 5
            # The SOA's primary name points into the second NS record's data, which itself ends in a pointer.
            $reply = $client::Decode($packet, 'example.test.', [uint16]2, [uint16]0x1234, 0)
            $reply.Authority[0].Soa.PrimaryNameServer | Should -Be 'ns2.example.test.'
        }

        It 'keeps the SOA names apart from the NS names when both share compressed names' {
            $case = (Get-DnsWireCase | Where-Object name -like 'three-ns-in-answer*')
            $reply = $client::Decode((ConvertTo-DnsWirePacket $case), 'example.test.', [uint16]2, [uint16]0x1234, 0)
            $reply.Answer.Data | Should -Be @('ns1.example.test.', 'ns2.example.test.', 'ns3.example.test.')
            $soa = $reply.Authority[0].Soa
            $soa.PrimaryNameServer | Should -Be 'ns2.example.test.' -Because 'MNAME comes from the SOA, not from the first NS record'
            $soa.Mailbox | Should -Be 'hostmaster.example.test.' -Because 'RNAME comes from the SOA, not from the second NS record'
            $soa.Contact | Should -Be 'hostmaster@example.test'
            $reply.Authority[0].Data | Should -Be 'ns2.example.test. hostmaster.example.test. 2026121501 7200 900 1209600 300'
        }

        It 'lists SOA and all three NS records when they are mixed across the answer and authority sections' {
            $case = (Get-DnsWireCase | Where-Object name -like 'soa-and-three-ns-mixed*')
            $reply = $client::Decode((ConvertTo-DnsWirePacket $case), 'example.test.', [uint16]255, [uint16]0x1234, 0)
            foreach ($section in $reply.Answer, $reply.Authority) {
                @($section | Where-Object Type -eq 'NS').Data | Should -Be @('ns1.example.test.', 'ns2.example.test.', 'ns3.example.test.')
                $soa = @($section | Where-Object Type -eq 'SOA')
                $soa.Count | Should -Be 1
                $soa[0].Soa.PrimaryNameServer | Should -Be 'ns1.example.test.'
                $soa[0].Soa.Contact | Should -Be 'hostmaster@example.test'
                $soa[0].Soa.Serial | Should -Be 2026121501
            }
        }
    }

    Context 'the Invoke-DnsQuery command against a server that sends the crafted replies' {
        BeforeAll {
            $responder = Start-DnsWireResponder (Get-DnsWireCase)
            function Invoke-WireQuery($Case, [switch]$AsObject) {
                $parameters = @{ Name = $Case.question.name.TrimEnd('.'); Type = $Case.question.type; Server = "127.0.0.1:$($responder.Port)"; NoUpdate = $true; TimeoutMs = 4000 }
                Invoke-DnsQuery @parameters -AsObject:$AsObject
            }
            function Get-ReportRecords([string]$Report) {
                $sections = @{ Answer = @(); Authority = @(); Additional = @() }
                $current = $null
                foreach ($line in $Report -split '\r?\n') {
                    if ($line -match '^   (Answer|Authority|Additional)$') { $current = $Matches[1]; continue }
                    if ($current -and $line -match '^ .  ?\S.*\t') { $sections[$current] += $line.Substring(3); continue }
                    if ($line -notmatch '^ ') { $current = $null }
                }
                $sections
            }
        }
        AfterAll { & $responder.Stop }

        It '<Name>: returns the same records and status as the parser' -ForEach $wireCases {
            $reply = (Invoke-WireQuery $Case -AsObject).Queries[0].Responses[0]
            $reply.Error | Should -BeNullOrEmpty
            $reply.Status | Should -BeExactly $Case.status
            $reply.Flags | Should -Be ((@('qr') + @($Case.flags | Sort-Object { @('aa', 'rd', 'ra').IndexOf($_) })) -join ' ')
            Assert-DnsRecordsMatch $reply.Answer $Case.expect.answer 'answer'
            Assert-DnsRecordsMatch $reply.Authority $Case.expect.authority 'authority'
            Assert-DnsRecordsMatch $reply.Additional $Case.expect.additional 'additional'
        }

        It '<Name>: reports exactly the expected NS records from the server, never an SOA name' -ForEach $nameServerCases {
            $reply = (Invoke-WireQuery $Case -AsObject).Queries[0].Responses[0]
            $records = @($reply.Answer) + @($reply.Authority) + @($reply.Additional)
            $nameServers = @($records | Where-Object Type -eq 'NS').Data
            $nameServers | Should -Be @($Case.expect.nameServers)
            foreach ($soa in @($records | Where-Object Type -eq 'SOA')) { $nameServers | Should -Not -Contain $soa.Soa.Mailbox }
            $printed = Get-ReportRecords (Invoke-WireQuery $Case)
            $nsLines = @($printed.Values | ForEach-Object { $_ } | Where-Object { ($_ -split "\t")[3] -eq 'NS' } | ForEach-Object { ($_ -split "\t")[4] })
            $nsLines | Should -Be @($Case.expect.nameServers) -Because 'the printed report lists each NS record once and nothing else as an NS'
        }

        It '<Name>: prints every record on its own line, in order, under its section' -ForEach $wireCases {
            $report = Invoke-WireQuery $Case
            $report | Should -BeOfType [string]
            $report | Should -Match ";; $([regex]::Escape($Case.question.name)) IN $($Case.question.type)"
            $report | Should -Match "\s·\s$($Case.status)\s·"
            $printed = Get-ReportRecords $report
            foreach ($section in 'answer', 'authority', 'additional') {
                $want = @($Case.expect.$section | Where-Object { $_ } | ForEach-Object { "$($_.Name)$([char]9)$($_.Ttl)$([char]9)$($_.Class)$([char]9)$($_.Type)$([char]9)$($_.Data)" })
                $got = @($printed[(Get-Culture).TextInfo.ToTitleCase($section)])
                $got | Should -Be $want -Because "the $section section is printed record by record"
            }
        }
    }
}

Describe 'DNS server' -Tag 'Dns','DnsServer' {
    BeforeAll {
        . (Join-Path $PSScriptRoot 'DnsTestServer.ps1')
        $dnsModule = Get-Module Network-Tools
        function Read-DnsServerAnswer($Endpoint, $Name, $Type, [switch]$Tcp, [switch]$Dnssec, $TimeoutMs = 4500) {
            (Invoke-DnsQuery $Name $Type -Server $Endpoint -Tcp:$Tcp -Dnssec:$Dnssec -TimeoutMs $TimeoutMs -NoUpdate -AsObject).Queries[0].Responses[0]
        }
    }

    It 'imports a master file through the CLI and answers authoritatively over UDP and TCP' {
        $zonePath = Join-Path $TestDrive 'lab.zone'
        @'
$ORIGIN lab.test.
$TTL 5m
@ IN SOA ns hostmaster ( 1 1h 15m 1d 45 )
  IN NS ns
ns IN A 192.0.2.53
adopt IN A 192.0.2.10
      IN AAAA 2001:db8::10
alias IN CNAME adopt
node.branch IN A 192.0.2.11
*.lab.test. IN A 192.0.2.20
child IN NS ns.child
ns.child IN A 192.0.2.30
'@ | Set-Content -LiteralPath $zonePath -Encoding utf8
        $job = Start-ThreadJob -ArgumentList (Resolve-Path $modulePath).Path,$zonePath,$testPortsPath {
            param ($manifest, $zone, $portHelpers)
            Import-Module $manifest -ErrorAction Stop
            . $portHelpers
            for ($attempt = 1; ; $attempt++) {
                $port = Get-TestDualProtocolPort
                try {
                    Invoke-DnsServer -Mode Authoritative -Port $port -ZoneFile $zone -ErrorAction Stop
                    break
                } catch {
                    if ($attempt -ge 3 -or $_.Exception.Message -notlike 'Could not bind DNS over UDP and TCP at *') { throw }
                }
            }
        }
        try {
            $startup = @()
            for ($i = 0; $i -lt 100 -and !$startup; $i++) {
                Receive-Job $job -InformationVariable startup -InformationAction Ignore -ErrorAction Stop
                if (!$startup) { Start-Sleep -Milliseconds 100 }
            }
            $address = [regex]::Match(($startup -join "`n"), 'DNS is listening on (127\.0\.0\.1:(\d+))')
            $address.Success | Should -BeTrue
            $endpoint = $address.Groups[1].Value
            $dnsPort = [int]$address.Groups[2].Value
            $a = Read-DnsServerAnswer $endpoint adopt.lab.test A
            $a.Answer.Data | Should -Be '192.0.2.10'
            $a.Answer.Ttl | Should -Be 300
            $a.Flags | Should -Match '\baa\b'
            $a.Flags | Should -Not -Match '\bra\b'
            (Read-DnsServerAnswer $endpoint adopt.lab.test AAAA -Tcp).Answer.Data | Should -Be '2001:db8::10'
            (Read-DnsServerAnswer $endpoint alias.lab.test A).Answer.Type | Should -Be @('CNAME','A')
            (Read-DnsServerAnswer $endpoint some.lab.test A).Answer.Data | Should -Be '192.0.2.20'
            (Read-DnsServerAnswer $endpoint a.b.lab.test A).Answer.Data | Should -Be '192.0.2.20'
            (Read-DnsServerAnswer $endpoint branch.lab.test A).Status | Should -Be 'NODATA'
            $missing = Read-DnsServerAnswer $endpoint missing.branch.lab.test A
            $missing.Status | Should -Be 'NXDOMAIN'
            $missing.Authority[0].Type | Should -Be 'SOA'
            $missing.Authority[0].Ttl | Should -Be 45
            $referral = Read-DnsServerAnswer $endpoint host.child.lab.test A
            $referral.Status | Should -Be 'REFERRAL'
            $referral.Additional[0].Data | Should -Be '192.0.2.30'
            (Read-DnsServerAnswer $endpoint outside.test A).Status | Should -Be 'REFUSED'
        } finally { Remove-Job $job -Force }
        $probe = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, $dnsPort)
        try { $probe.Start() } finally { $probe.Stop() }
    }

    It 'serves overrides, forwards other requests, and retries truncated replies on TCP' {
        $upstream = [NetworkTools.Tests.DnsServer]::new('127.0.0.1', 0, 0, 0, 0, $false)
        $config = & $dnsModule {
            param($forwarder)
            $large = (1..8).ForEach({ 'large.test. TXT "' + $_ + ('x' * 200) + '"' }) -join "`n"
            New-DnsServerSettings Forward -Forwarder $forwarder -ZoneText @("adopt.example.test. 30 A 192.0.2.10`n$large")
        } $upstream.Endpoint.ToString()
        $listener = & $dnsModule { param($settings) Start-DnsServerListener ([ipaddress]::Loopback) 0 $settings } $config
        try {
            $endpoint = $listener.Endpoint.ToString()
            (Read-DnsServerAnswer $endpoint adopt.example.test A).Answer.Data | Should -Be '192.0.2.10'
            $upstream.Requests.Count | Should -Be 0
            (Read-DnsServerAnswer $endpoint adopt.example.test AAAA).Answer.Data | Should -Be '2001:db8::7'
            (Read-DnsServerAnswer $endpoint missing.example.test A).Status | Should -Be 'NXDOMAIN'
            (Read-DnsServerAnswer $endpoint truncated.example.test A).Answer.Data | Should -Contain '192.0.2.7'
            $upstream.Requests.Where({ $_.Name -eq 'truncated.example.test.' }).Transport | Should -Be @('UDP','TCP')
            $largeReply = Read-DnsServerAnswer $endpoint large.test TXT
            $largeReply.Transport | Should -Be 'TCP'
            $largeReply.Answer.Count | Should -Be 8
        } finally { $listener.Dispose(); $upstream.Dispose() }
    }

    It 'uses the first useful parallel reply and falls back to upstream TCP when UDP is silent' {
        $silent = [NetworkTools.Tests.DnsServer]::new('127.0.0.1', 0, 4, 0, 0, $false)
        $upstream = [NetworkTools.Tests.DnsServer]::new('127.0.0.1', 0, 0, 0, 0, $false)
        try {
            $listener = & $dnsModule {
                param($first, $second)
                $settings = New-DnsServerSettings Forward -Forwarder @($first, $second) -ZoneText @('alias.lab.test. CNAME parallel.example.test.')
                Start-DnsServerListener ([ipaddress]::Loopback) 0 $settings
            } $silent.Endpoint.ToString() $upstream.Endpoint.ToString()
            $endpoint = $listener.Endpoint.ToString()
            (Read-DnsServerAnswer $endpoint parallel.example.test A -TimeoutMs 1200).Answer.Data | Should -Contain '192.0.2.7'
            (Read-DnsServerAnswer $endpoint alias.lab.test A -TimeoutMs 1200).Answer.Type | Should -Be @('CNAME','A','A')
            $forwarded = Read-DnsServerAnswer $endpoint tcp-only.example.test A -TimeoutMs 3000
            $forwarded.Answer.Data | Should -Contain '192.0.2.7'
            $forwarded.Transport | Should -Be 'UDP'
            $requests = $silent.Requests + $upstream.Requests
            $requests.Where({ $_.Name -eq 'tcp-only.example.test.' }).Transport | Should -Contain 'TCP'
            (Read-DnsServerAnswer $endpoint example.test A -Dnssec).AuthenticatedData | Should -BeFalse
        } finally {
            if ($listener) { $listener.Dispose() }
            $upstream.Dispose()
            $silent.Dispose()
        }
    }

    It 'serves a near-limit TCP response that fits with owner compression' {
        $owner = ('a' * 60) + '.' + ('b' * 60) + '.' + ('c' * 60) + '.example.test.'
        $zone = (1..190).ForEach({ "$owner TXT `"" + $_ + ('x' * 220) + '"' }) -join "`n"
        $listener = & $dnsModule {
            param($text)
            $settings = New-DnsServerSettings Authoritative -ZoneText @($text)
            Start-DnsServerListener ([ipaddress]::Loopback) 0 $settings
        } $zone
        try {
            (Read-DnsServerAnswer $listener.Endpoint.ToString() $owner TXT -Tcp).Answer.Count | Should -Be 190
        } finally { $listener.Dispose() }
    }

    It 'keeps waiting for usable UDP when fallback TCP fails first (fixture <Variant>)' -ForEach @(
        @{ Variant = 5 }
        @{ Variant = 6 }
    ) {
        $upstream = [NetworkTools.Tests.DnsServer]::new('127.0.0.1', 0, $Variant, 0, 0, $false)
        try {
            $listener = & $dnsModule {
                param($forwarder)
                $settings = New-DnsServerSettings Forward -Forwarder $forwarder
                Start-DnsServerListener ([ipaddress]::Loopback) 0 $settings
            } $upstream.Endpoint.ToString()
            (Read-DnsServerAnswer $listener.Endpoint.ToString() example.test A).Answer.Data | Should -Contain '192.0.2.7'
            $upstream.Requests.Transport | Should -Contain 'TCP'
        } finally {
            if ($listener) { $listener.Dispose() }
            $upstream.Dispose()
        }
    }

    It 'compresses a long UDP answer owner against the question without EDNS' {
        $labels = @(('a' * 63), ('b' * 63), ('c' * 63), ('d' * 57))
        $owner = ($labels -join '.') + '.'
        $listener = & $dnsModule {
            param($name)
            $settings = New-DnsServerSettings Authoritative -ZoneText @("$name A 192.0.2.10")
            Start-DnsServerListener ([ipaddress]::Loopback) 0 $settings
        } $owner
        $peer = [Net.Sockets.UdpClient]::new()
        try {
            $peer.Connect($listener.Endpoint)
            $peer.Client.ReceiveTimeout = 1500
            $query = [Collections.Generic.List[byte]]::new()
            $query.AddRange([byte[]](0,1,0,0,0,1,0,0,0,0,0,0))
            foreach ($label in $labels) {
                $query.Add([byte]$label.Length)
                $query.AddRange([Text.Encoding]::ASCII.GetBytes($label))
            }
            $query.AddRange([byte[]](0,0,1,0,1))
            [void]$peer.Send($query.ToArray(), $query.Count)
            $source = [Net.IPEndPoint]::new([ipaddress]::Any, 0)
            $reply = $peer.Receive([ref]$source)
            ($reply[2] -band 2) | Should -Be 0
            $reply[7] | Should -Be 1
            $reply.Length | Should -BeLessOrEqual 512
        } finally { $peer.Dispose(); $listener.Dispose() }
    }

    It 'answers wildcard UDP queries from the address the client contacted' {
        $addresses = @([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
            Where-Object OperationalStatus -eq Up |
            ForEach-Object { $_.GetIPProperties().UnicastAddresses } |
            ForEach-Object Address |
            Where-Object { $_.AddressFamily -eq 'InterNetwork' -and ![ipaddress]::IsLoopback($_) })
        if (!$addresses.Count) { Set-ItResult -Skipped -Because 'No active non-loopback IPv4 address'; return }
        $listener = & $dnsModule {
            $settings = New-DnsServerSettings Authoritative -ZoneText @('host.lab.test. A 192.0.2.10')
            Start-DnsServerListener ([ipaddress]::Any) 0 $settings
        }
        try {
            $flags = [Reflection.BindingFlags]'Instance, NonPublic'
            $binds = $listener.GetType().GetField('udp', $flags).GetValue($listener)
            $boundAddresses = @(foreach ($address in $binds.Keys) { $address.ToString() })
            $boundAddresses | Should -Contain $addresses[0].ToString()
            $boundAddresses | Should -Contain '127.0.0.1'
            $boundAddresses | Should -Not -Contain '0.0.0.0'
            $sync = $listener.GetType().GetMethod('RefreshUdp', $flags)
            $sync | Should -Not -BeNullOrEmpty
            $retired = $binds[$addresses[0]].Item2
            $sync.Invoke($listener, @([ipaddress[]]@([ipaddress]::Loopback), $false))
            $binds.ContainsKey($addresses[0]) | Should -BeFalse
            $sync.Invoke($listener, @([ipaddress[]]@([ipaddress]::Loopback, $addresses[0]), $false))
            $binds.ContainsKey($addresses[0]) | Should -BeTrue
            [Threading.Tasks.Task]::WaitAny([Threading.Tasks.Task[]]@($retired), 5000) | Should -Be 0
            $listener.Error | Should -BeNullOrEmpty
            $listener.Failure.IsCompleted | Should -BeFalse
            $peer = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new($addresses[0], 0))
            try {
                $destination = [Net.IPEndPoint]::new($addresses[0], $listener.Endpoint.Port)
                $peer.Client.ReceiveTimeout = 1500
                $query = [byte[]](0,1,0,0,0,1,0,0,0,0,0,0,4,104,111,115,116,3,108,97,98,4,116,101,115,116,0,0,1,0,1)
                [void]$peer.Send($query, $query.Length, $destination)
                $source = [Net.IPEndPoint]::new([ipaddress]::Any, 0)
                [void]$peer.Receive([ref]$source)
                $source.ToString() | Should -Be $destination.ToString()
            } finally { $peer.Dispose() }
        } finally { $listener.Dispose() }
    }

    It 'classifies transient TCP accept errors without needing a failing live socket' {
        $client = & $dnsModule { Initialize-DnsClient }
        $serverType = "$($client.Namespace).DnsServer" -as [type]
        $classify = $serverType.GetMethod('ShouldRetryTcpAccept', [Reflection.BindingFlags]'Static, NonPublic')
        $classify | Should -Not -BeNullOrEmpty
        $classify.Invoke($null, @([Net.Sockets.SocketError]::ConnectionReset)) | Should -BeTrue
        $classify.Invoke($null, @([Net.Sockets.SocketError]::ConnectionAborted)) | Should -BeTrue
        $classify.Invoke($null, @([Net.Sockets.SocketError]::TooManyOpenSockets)) | Should -BeTrue
        $classify.Invoke($null, @([Net.Sockets.SocketError]::NotSocket)) | Should -BeFalse
    }

    It 'expands legacy compressed NAPTR replacement data before rebuilding the response' {
        $client = & $dnsModule { Initialize-DnsClient }
        $readerType = $client.GetNestedType('Reader', [Reflection.BindingFlags]::NonPublic)
        $flags = [Reflection.BindingFlags]'Instance, NonPublic'
        $reader = $readerType.GetConstructors($flags)[0].Invoke(@(,[byte[]](
            0,0,0,0,0,0,0,0,0,0,0,0,3,108,97,98,0,0,1,0,1,0,0,0,192,12
        )))
        $readerType.GetField('Position', $flags).SetValue($reader, 17)
        $read = $client.GetMethod('ReadWireData', [Reflection.BindingFlags]'Static, NonPublic')
        $read.Invoke($null, @($reader, [uint16]35)) | Should -Be @(0,1,0,1,0,0,0,3,108,97,98,0)
    }

    Context 'SOA records with compressed names and a mailbox label that contains a dot' {
        BeforeAll {
            $script:soaData = 'ns1.example.test. john\.doe.example.test. 4294967295 2147483648 3000000000 4294967294 2147483649'
            # A reply for example.test SOA. The question name is at offset 12. MNAME is ns1 plus a pointer to it
            # (offset 42), and RNAME is the one label "john.doe" plus a pointer to the pointer inside MNAME.
            function New-SoaPacket([int]$Rcode, [switch]$InAuthority) {
                $u32 = { param([uint32]$Value) [byte[]]@((($Value -shr 24) -band 255), (($Value -shr 16) -band 255), (($Value -shr 8) -band 255), ($Value -band 255)) }
                $rdata = [byte[]]@(3) + [Text.Encoding]::ASCII.GetBytes('ns1') + [byte[]]@(0xc0, 12) +
                    [byte[]]@(8) + [Text.Encoding]::ASCII.GetBytes('john.doe') + [byte[]]@(0xc0, 46) +
                    (& $u32 4294967295) + (& $u32 2147483648) + (& $u32 3000000000) + (& $u32 4294967294) + (& $u32 2147483649)
                $record = [byte[]]@(0xc0, 12, 0, 6, 0, 1) + (& $u32 3600) + [byte[]]@(0, $rdata.Length) + $rdata
                $answers, $authority = $(if ($InAuthority) { 0, 1 } else { 1, 0 })
                [byte[]]@(0x12, 0x34, 0x84, $Rcode, 0, 1, 0, $answers, 0, $authority, 0, 0) +
                    [byte[]]@(7) + [Text.Encoding]::ASCII.GetBytes('example') + [byte[]]@(4) + [Text.Encoding]::ASCII.GetBytes('test') + [byte[]]@(0, 0, 6, 0, 1) +
                    $record
            }
        }

        It 'reads all five 32-bit fields above 2^31 and follows pointers, including a pointer to a pointer' {
            $client = & $dnsModule { Initialize-DnsClient }
            $reply = $client::Decode([byte[]](New-SoaPacket 0), 'example.test.', [uint16]6, [uint16]0x1234, 0)
            $reply.Answer.Count | Should -Be 1
            $reply.Answer[0].Name | Should -Be 'example.test.'
            $reply.Answer[0].Data | Should -Be $soaData
            $soa = $reply.Answer[0].Soa
            $soa.PrimaryNameServer | Should -Be 'ns1.example.test.'
            $soa.Mailbox | Should -Be 'john\.doe.example.test.'
            $soa.Contact | Should -Be 'john.doe@example.test'
            $soa.Serial | Should -Be ([uint32]4294967295)
            $soa.Refresh | Should -Be ([uint32]2147483648)
            $soa.Retry | Should -Be ([uint32]3000000000)
            $soa.Expire | Should -Be ([uint32]4294967294)
            $soa.Minimum | Should -Be ([uint32]2147483649)
            [Convert]::ToHexString([Convert]::FromBase64String($reply.WireBase64)) | Should -Be ([Convert]::ToHexString([byte[]](New-SoaPacket 0)))
        }

        It 'keeps the SOA fields in the JSON the web page receives, in the same nesting the web server sends' {
            $client = & $dnsModule { Initialize-DnsClient }
            $reply = $client::Decode([byte[]](New-SoaPacket 3 -InAuthority), 'example.test.', [uint16]6, [uint16]0x1234, 0)
            $view = [ordered]@{ tool = 'dns'; dns = @{ Queries = @(@{ Responses = @($reply) }) } }
            $json = ConvertTo-Json -InputObject @{ runs = @($view) } -Depth 10 -Compress
            $soa = (ConvertFrom-Json $json).runs[0].dns.Queries[0].Responses[0].Authority[0].Soa
            $soa.Serial | Should -Be 4294967295
            $soa.Contact | Should -Be 'john.doe@example.test'
            $soa.Minimum | Should -Be 2147483649
        }

        It 'turns an SOA mailbox name into an address' -ForEach @(
            @{ Name = 'hostmaster.example.com.'; Expected = 'hostmaster@example.com' }
            @{ Name = 'first\.last.example.com.'; Expected = 'first.last@example.com' }
            @{ Name = 'a\@b.example.com.'; Expected = 'a@b@example.com' }
            @{ Name = 'hostmaster.'; Expected = 'hostmaster' }
            @{ Name = '.'; Expected = $null }
        ) {
            $client = & $dnsModule { Initialize-DnsClient }
            $method = $client.GetMethod('MailboxAddress', [Reflection.BindingFlags]'Static, NonPublic')
            $method.Invoke($null, @($Name)) | Should -Be $Expected
        }

        It 'shows the SOA in the authority section of an NXDOMAIN reply and uses the unsigned minimum' {
            $client = & $dnsModule { Initialize-DnsClient }
            $reply = $client::Decode([byte[]](New-SoaPacket 3 -InAuthority), 'example.test.', [uint16]6, [uint16]0x1234, 0)
            $reply.Answer.Count | Should -Be 0
            $reply.Authority[0].Data | Should -Be $soaData
            $reply.Ttl | Should -Be 3600
        }

        It 'expands both SOA names when rebuilding the record for a forwarded reply' {
            $client = & $dnsModule { Initialize-DnsClient }
            $readerType = $client.GetNestedType('Reader', [Reflection.BindingFlags]::NonPublic)
            $flags = [Reflection.BindingFlags]'Instance, NonPublic'
            $reader = $readerType.GetConstructors($flags)[0].Invoke(@(,[byte[]](New-SoaPacket 0)))
            $readerType.GetField('Position', $flags).SetValue($reader, 42)
            $read = $client.GetMethod('ReadWireData', [Reflection.BindingFlags]'Static, NonPublic')
            $wire = [byte[]]$read.Invoke($null, @($reader, [uint16]6))
            $names = [byte[]]@(3) + [Text.Encoding]::ASCII.GetBytes('ns1') + [byte[]]@(7) + [Text.Encoding]::ASCII.GetBytes('example') + [byte[]]@(4) + [Text.Encoding]::ASCII.GetBytes('test') + [byte[]]@(0) +
                [byte[]]@(8) + [Text.Encoding]::ASCII.GetBytes('john.doe') + [byte[]]@(7) + [Text.Encoding]::ASCII.GetBytes('example') + [byte[]]@(4) + [Text.Encoding]::ASCII.GetBytes('test') + [byte[]]@(0)
            $wire.Length | Should -Be ($names.Length + 20)
            [Convert]::ToHexString($wire[0..($names.Length - 1)]) | Should -Be ([Convert]::ToHexString($names))
            [Convert]::ToHexString($wire[$names.Length..($wire.Length - 1)]) | Should -Be 'FFFFFFFF80000000B2D05E00FFFFFFFE80000001'
        }

        It 'serves a zone SOA whose mailbox has an escaped dot in its local part' {
            $client = & $dnsModule { Initialize-DnsClient }
            $settingsType = "$($client.Namespace).DnsServerSettings" -as [type]
            $zone = "`$ORIGIN lab.test.`n@ IN SOA ns john\.doe ( 4294967295 7200 3600 1209600 45 )`n  IN NS ns`nns IN A 192.0.2.53"
            $settings = $settingsType::new('Authoritative', @($zone), @(), @())
            $listener = & $dnsModule { param($settings) Start-DnsServerListener ([ipaddress]::Loopback) 0 $settings } $settings
            try {
                $endpoint = $listener.Endpoint.ToString()
                $expected = 'ns.lab.test. john\.doe.lab.test. 4294967295 7200 3600 1209600 45'
                (Read-DnsServerAnswer $endpoint lab.test SOA).Answer.Data | Should -Be $expected
                $missing = Read-DnsServerAnswer $endpoint missing.lab.test A
                $missing.Status | Should -Be 'NXDOMAIN'
                $missing.Authority[0].Data | Should -Be $expected
                (Read-DnsServerAnswer $endpoint lab.test SOA -Tcp).Answer.Data | Should -Be $expected
            } finally { $listener.Dispose() }
        }

        It 'rejects an SOA mailbox label that is empty or longer than 63 bytes' {
            $client = & $dnsModule { Initialize-DnsClient }
            $settingsType = "$($client.Namespace).DnsServerSettings" -as [type]
            $long = 'a' * 64
            foreach ($mailbox in "$long\.b", '.a\.b') {
                $zone = "lab.test. SOA ns.lab.test. $mailbox.lab.test. (1 300 300 300 30)"
                { $settingsType::new('Authoritative', @($zone), @(), @()) } | Should -Throw '*Invalid DNS label*'
            }
        }
    }

    It 'recurses through referrals and rebuilds a CNAME chain without recursion desired upstream' {
        $root = [NetworkTools.Tests.DnsServer]::new('127.0.0.1', 0, 0, 0, 1, $false)
        try {
            $tld = [NetworkTools.Tests.DnsServer]::new('127.0.0.2', $root.Endpoint.Port, 0, 1, 2, $false)
            $leaf = [NetworkTools.Tests.DnsServer]::new('127.0.0.3', $root.Endpoint.Port, 0, 0, 3, $false)
            $client = & $dnsModule { Initialize-DnsClient }
            $configType = "$($client.Namespace).DnsServerSettings" -as [type]
            $config = $configType::new('Recursive', @(), @(), @($root.Endpoint))
            $listener = & $dnsModule { param($settings) Start-DnsServerListener ([ipaddress]::Loopback) 0 $settings } $config
            $endpoint = $listener.Endpoint.ToString()
            $alias = Read-DnsServerAnswer $endpoint alias.example.test A
            $alias.Answer.Type | Should -Be @('CNAME','A','A')
            $alias.Answer[0].Data | Should -Be 'example.test.'
            $alias.Flags | Should -Match '\bra\b'
            $alias.Flags | Should -Not -Match '\baa\b'
            $rootQueries = $root.Requests.Count
            $cached = Read-DnsServerAnswer $endpoint alias.example.test A
            $cached.Answer.Data | Should -Be $alias.Answer.Data
            $cached.Answer[0].Ttl | Should -BeLessThan $alias.Answer[0].Ttl
            $root.Requests.Count | Should -Be $rootQueries
            (Read-DnsServerAnswer $endpoint glueless.example.test MX).Answer[0].Data | Should -Be '10 mx.example.test.'
            $addressQueries = $tld.Requests.Where({ $_.Name -eq 'ns.other.net.' }).Count
            $address = Read-DnsServerAnswer $endpoint ns.other.net A
            $address.Answer[0].Data | Should -Be '127.0.0.3'
            $address.Answer[0].Ttl | Should -Be 0
            $tld.Requests.Where({ $_.Name -eq 'ns.other.net.' }).Count | Should -Be $addressQueries
            Start-Sleep -Milliseconds 1100
            (Read-DnsServerAnswer $endpoint ns.other.net A).Answer[0].Ttl | Should -Be 1
            $tld.Requests.Where({ $_.Name -eq 'ns.other.net.' }).Count | Should -Be ($addressQueries + 1)
            (Read-DnsServerAnswer $endpoint sibling.example.test A).Answer.Data | Should -Contain '192.0.2.7'
            (Read-DnsServerAnswer $endpoint missing.example.test A).Status | Should -Be 'NXDOMAIN'
            $negative = Read-DnsServerAnswer $endpoint missing.example.test A -Dnssec
            $negative.Authority.Type | Should -Contain 'NSEC'
            $negative.Authority.Type | Should -Contain 'NSEC3'
            $negative.Authority.Where({ $_.Type -eq 'RRSIG' }).Count | Should -Be 2
            $root.Requests.Rd | Should -Not -Contain $true
            $tld.Requests.Name | Should -Contain 'ns.other.net.'
        } finally {
            if ($listener) { $listener.Dispose() }
            if ($leaf) { $leaf.Dispose() }
            if ($tld) { $tld.Dispose() }
            $root.Dispose()
        }
    }

    It 'follows a local delegation in Forward and Recursive modes' {
        $leaf = [NetworkTools.Tests.DnsServer]::new('127.0.0.1', 0, 0, 0, 3, $false)
        try {
            foreach ($mode in 'Forward','Recursive') {
                $listener = & $dnsModule {
                    param($mode, $upstream)
                    $client = Initialize-DnsClient
                    $settingsType = "$($client.Namespace).DnsServerSettings" -as [type]
                    $zone = "test. SOA ns.test. hostmaster.test. (1 300 300 300 30)`nexample.test. NS ns.example.test.`nns.example.test. A 127.0.0.1`nalias.test. CNAME example.test.`nlocal-service.test. A 192.0.2.10"
                    $settings = $settingsType::new($mode, @($zone), @($upstream), @($upstream))
                    Start-DnsServerListener ([ipaddress]::Loopback) 0 $settings
                } $mode $leaf.Endpoint
                try {
                    (Read-DnsServerAnswer $listener.Endpoint.ToString() host.example.test A).Answer.Data | Should -Contain '192.0.2.7'
                    if ($mode -eq 'Recursive') {
                        $childQueries = $leaf.Requests.Count
                        (Read-DnsServerAnswer $listener.Endpoint.ToString() host.example.test A).Answer.Data | Should -Contain '192.0.2.7'
                        $leaf.Requests.Count | Should -Be $childQueries
                        (Read-DnsServerAnswer $listener.Endpoint.ToString() local-edge.example.test A).Answer.Data | Should -Be @('local-service.test.','192.0.2.10')
                        $aliasQueries = $leaf.Requests.Count
                        (Read-DnsServerAnswer $listener.Endpoint.ToString() local-edge.example.test A).Answer.Data | Should -Be @('local-service.test.','192.0.2.10')
                        $leaf.Requests.Count | Should -Be $aliasQueries
                    }
                    (Read-DnsServerAnswer $listener.Endpoint.ToString() alias.test A).Answer.Type | Should -Be @('CNAME','A','A')
                    $leaf.Requests.Rd | Should -Not -Contain $true
                } finally { $listener.Dispose() }
            }
        } finally { $leaf.Dispose() }
    }

    It 'serves local answers while remote recursion is busy and shares the source limit across transports' {
        $client = & $dnsModule { Initialize-DnsClient }
        $settingsType = "$($client.Namespace).DnsServerSettings" -as [type]
        $zone = @'
local.test. A 192.0.2.7
home.test. SOA ns.home.test. hostmaster.home.test. (1 300 300 300 30)
empty.home.test. NS missing.home.test.
'@
        $config = $settingsType::new('Recursive', @($zone), @(), $null)
        $listener = & $dnsModule { param($settings) Start-DnsServerListener ([ipaddress]::Loopback) 0 $settings } $config
        try {
            $question = $client.GetMethod('Question', [Reflection.BindingFlags]'Static, NonPublic')
            $flags = [Reflection.BindingFlags]'Instance, NonPublic'
            $answer = $listener.GetType().GetMethod('Answer', $flags)
            $slots = $listener.GetType().GetField('recursiveSlots', $flags).GetValue($listener)
            while ($slots.Wait(0)) { }
            $source = [ipaddress]'192.0.2.100'
            $query = $question.Invoke($null, @('local.test.', [uint16]1, [uint16]42, $true, $false, $false))
            $reply = $answer.Invoke($listener, @($query, $source, $false, [Threading.CancellationToken]::None)).GetAwaiter().GetResult()
            ($reply[3] -band 15) | Should -Be 0
            $query = $question.Invoke($null, @('host.empty.home.test.', [uint16]1, [uint16]45, $true, $false, $false))
            $reply = $answer.Invoke($listener, @($query, $source, $false, [Threading.CancellationToken]::None)).GetAwaiter().GetResult()
            ($reply[3] -band 15) | Should -Be 2
            $query = $question.Invoke($null, @('upstream.test.', [uint16]1, [uint16]43, $true, $false, $false))
            $reply = $answer.Invoke($listener, @($query, $source, $true, [Threading.CancellationToken]::None)).GetAwaiter().GetResult()
            ($reply[3] -band 15) | Should -Be 5
            $query = $question.Invoke($null, @('local.test.', [uint16]1, [uint16]44, $true, $false, $false))
            $codes = foreach ($attempt in 1..20) {
                $reply = $answer.Invoke($listener, @($query, $source, [bool]($attempt % 2), [Threading.CancellationToken]::None)).GetAwaiter().GetResult()
                $reply[3] -band 15
            }
            $codes | Should -Contain 5
        } finally { $listener.Dispose() }
    }

    It 'uses the parent zone for delegation addresses and applies Forward mode to aliases leaving the child' {
        $leaf = [NetworkTools.Tests.DnsServer]::new('127.0.0.1', 0, 7, 0, 3, $false)
        $forwarder = [NetworkTools.Tests.DnsServer]::new('127.0.0.1', 0, 2, 0, 0, $false)
        try {
            $grandchild = [NetworkTools.Tests.DnsServer]::new('127.0.0.2', $leaf.Endpoint.Port, 0, 0, 3, $false)
            $listener = & $dnsModule {
                param($child, $forwarder)
                $client = Initialize-DnsClient
                $settingsType = "$($client.Namespace).DnsServerSettings" -as [type]
                $zone = @'
test. SOA ns.test. hostmaster.test. (1 300 300 300 30)
example.test. NS ns.test.
ns.test. A 127.0.0.1
local-service.test. A 192.0.2.10
service.test. A 127.0.0.2
'@
                $settings = $settingsType::new('Forward', @($zone), @($forwarder), @($child))
                Start-DnsServerListener ([ipaddress]::Loopback) 0 $settings
            } $leaf.Endpoint $forwarder.Endpoint
            $endpoint = $listener.Endpoint.ToString()
            (Read-DnsServerAnswer $endpoint host.example.test A).Answer.Data | Should -Contain '192.0.2.7'
            (Read-DnsServerAnswer $endpoint local-edge.example.test A).Answer.Data | Should -Be @('local-service.test.','192.0.2.10')
            (Read-DnsServerAnswer $endpoint forward-edge.example.test A).Answer.Data | Should -Be @('forward.lab.','192.0.2.99','192.0.2.8')
            (Read-DnsServerAnswer $endpoint host.grand.example.test A).Answer.Data | Should -Contain '192.0.2.7'
            $grandchild.Requests.Name | Should -Be 'host.grand.example.test.'
            $forwarder.Requests.Name | Should -Be 'forward.lab.'
        } finally {
            if ($listener) { $listener.Dispose() }
            if ($grandchild) { $grandchild.Dispose() }
            $leaf.Dispose()
            $forwarder.Dispose()
        }
    }
}

Describe 'Invoke-SyslogServer' -Tag Syslog {
    BeforeAll {
        $namespace = & (Get-Module Network-Tools) { Initialize-Syslog }
        $messageType = "$namespace.SyslogMessage" -as [type]
        $logType = "$namespace.SyslogLog" -as [type]
        function Read-SyslogSample([string]$Text, [switch]$Web) {
            $messageType::new('2026-01-01T00:00:00Z','127.0.0.1:1234',[Text.Encoding]::UTF8.GetBytes($Text),$Web.IsPresent)
        }
    }

    It 'keeps sender time, origin and structured data separate from receipt metadata' {
        $packet = '<165>1 2026-06-01T19:01:59.001+02:00 router app 19 ID42 [a x="one\]two"][b y="hi"] café'
        $row = Read-SyslogSample $packet
        $row.Raw | Should -BeExactly $packet
        $row.Timestamp | Should -BeExactly '2026-06-01T19:01:59.001+02:00'
        $row.Hostname | Should -Be 'router'
        $row.AppName | Should -Be 'app'
        $row.ProcId | Should -Be '19'
        $row.MsgId | Should -Be 'ID42'
        $row.StructuredData | Should -BeExactly '[a x="one\]two"][b y="hi"]'
        $row.Facility | Should -Be 'local4'
        $row.Severity | Should -Be 'Notice'
        $row.Message | Should -BeExactly 'café'
        (Read-SyslogSample '<0>1 - - - - - -').Hostname | Should -BeNullOrEmpty
    }

    It 'understands legacy, ISO, tag-only and Cisco headers' {
        $row = Read-SyslogSample '<34>Oct  5 13:14:15 box sshd[42]: hello'
        $row.Hostname | Should -Be 'box'
        $row.AppName | Should -Be 'sshd'
        $row.ProcId | Should -Be '42'
        $row.Message | Should -Be 'hello'
        (Read-SyslogSample '<191>2026-03-01T10:11:12Z box app: hello').Format | Should -Be 'ISO 8601'
        (Read-SyslogSample '<11>dhcp: renew').AppName | Should -Be 'dhcp'
        $ios = Read-SyslogSample '<189>42: *Mar  1 00:01:02.003: %LINK-3-UPDOWN: Port up'
        $ios.MsgId | Should -Be '%LINK-3-UPDOWN'
        $ios.Message | Should -Be 'Port up'
    }

    It 'falls back to raw text and escapes controls for display' {
        foreach ($text in '<192>bad', '<14>1 - - - - - [broken', '<script>alert(1)</script>', "one`n`e[31mtwo") {
            $row = Read-SyslogSample $text
            $row.Message | Should -BeExactly ($text.Replace("`n",'\u000A').Replace("`e",'\u001B'))
            [Text.Encoding]::UTF8.GetString($row.Bytes) | Should -BeExactly $text
            $row.ToString() | Should -Not -Match '[\r\n\e]'
        }
    }

    It 'uses one percent of system memory with a 64 MiB floor and a 64-bit capacity' {
        InModuleScope Network-Tools {
            Get-NetworkToolsMemoryLimit 0 | Should -Be 64MB
            Get-NetworkToolsMemoryLimit 1GB | Should -Be 64MB
            Get-NetworkToolsMemoryLimit 10GB | Should -Be 107374182
            Get-NetworkToolsMemoryLimit 400GB | Should -Be 4GB
        }
        $logType::new(4GB).Capacity | Should -Be 4GB
    }

    It 'keeps terminal controls out of parsed properties and preserves the original datagram' {
        $text = "<13>Mar  1 13:14:15 h`eost app[4`t2]: line`n`e[31m`u{E0001}`r`n`0"
        $row = Read-SyslogSample $text
        $row.Hostname | Should -BeExactly 'h\u001Bost'
        $row.ProcId | Should -BeExactly '4\u00092'
        $row.Message | Should -BeExactly 'line\u000A\u001B[31m\U000E0001'
        $row.Raw | Should -Not -Match '[\r\n\e\t\x00]'
        $row.Raw | Should -Match '\\U000E0001$'
        [Text.Encoding]::UTF8.GetString($row.Bytes) | Should -BeExactly $text
    }

    It 'expires each accepted message separately across arbitrary minute boundaries' {
        $window = ("$namespace.SlidingWindow" -as [type])::new(3)
        $window.Accept(27000) | Should -BeTrue
        $window.Accept(59000) | Should -BeTrue
        $window.Accept(59000) | Should -BeTrue
        $window.Accept(60000) | Should -BeFalse
        $window.Accept(86999) | Should -BeFalse
        $window.Accept(87000) | Should -BeTrue
        $window.Accept(87001) | Should -BeFalse
        $window.Count(119000) | Should -Be 1
        $window.Count(147000) | Should -Be 0
    }

    It 'downloads original bytes spanning blocks and starts a fresh log on clear' {
        $log = $logType::new(64MB)
        $change = $log.Changed
        $change.IsCompleted | Should -BeFalse
        $data = [byte[]]::new(70000)
        $data[65535] = 255
        $log.Append($data, (Read-SyslogSample 'sample'))
        $change.IsCompleted | Should -BeTrue
        $null = $log.TakeChanges()
        $log.Changed.IsCompleted | Should -BeFalse
        $out = [IO.MemoryStream]::new()
        try {
            [void]$log.Download($out).GetAwaiter().GetResult()
            $out.Length | Should -Be $data.Length
            $out.ToArray()[65535] | Should -Be 255
            $log.Clear()
            $log.Length | Should -Be 0
        } finally { $out.Dispose() }
    }

    It 'evicts whole records across block boundaries and retains the newest bytes in order' {
        $log = $logType::new(70000)
        $a = [byte[]]::new(65535)
        $b = [byte[]]::new(4465)
        $b[0] = 12
        $b[4464] = 13
        $log.Append($a, (Read-SyslogSample 'first'))
        $log.Append($b, (Read-SyslogSample 'second'))
        $log.TakeChanges().Evicted | Should -Be 0
        $log.Append([byte[]]@(14), (Read-SyslogSample 'third'))
        $view = $log.TakeChanges()
        $view.Evicted | Should -Be 1
        $view.Rows.Raw | Should -Be @('second','third')
        $out = [IO.MemoryStream]::new()
        try {
            [void]$log.Download($out).GetAwaiter().GetResult()
            $out.Length | Should -Be 4466
            $out.ToArray()[0,4464,4465] | Should -Be @(12,13,14)
        } finally { $out.Dispose() }
        $log.Append([byte[]]::new(70000), (Read-SyslogSample 'last'))
        $log.TakeChanges().Evicted | Should -Be 3
        $log.Clear()
        $log.TakeChanges().Evicted | Should -Be 0
    }

    It 'records more than the buffer capacity in order without losing the live preview' {
        $path = Join-Path $TestDrive 'long.log'
        $log = $logType::new(70000)
        $expected = [Collections.Generic.List[byte]]::new()
        $log.StartRecording($path,$false)
        try {
            foreach ($i in 1..5) {
                $packet = [byte[]]::new(40000)
                $packet[0] = $i
                $packet[-1] = 255
                $record = $logType::Record('2026-01-01T12:00:00.0000000Z',$packet)
                $expected.AddRange($record)
                $log.Append($record,(Read-SyslogSample "packet $i"))
                $deadline = [datetime]::UtcNow.AddSeconds(4)
                do {
                    $view = $log.TakeChanges($true)
                    if (!$view.Bytes -or $view.Error) { break }
                    Start-Sleep -Milliseconds 10
                } while ([datetime]::UtcNow -lt $deadline)
                $view.Error | Should -BeNullOrEmpty
                $view.Bytes | Should -Be 0
                $view.Saved | Should -Be $i
                $view.Evicted | Should -Be 0
                $view.Rows.Count | Should -Be $i
            }
        } finally { $log.FinishRecording() }
        [Linq.Enumerable]::SequenceEqual([IO.File]::ReadAllBytes($path),$expected.ToArray()) | Should -BeTrue
    }

    It 'protects the disk reserve and leaves unsaved data intact when append is refused' {
        $path = Join-Path $TestDrive 'existing.log'
        [IO.File]::WriteAllText($path,"unrelated`n")
        $log = $logType::new(64MB)
        $log.Append([byte[]]@(1,2,3),(Read-SyslogSample 'unsaved'))
        { $logType::CheckSpace($path,[long]::MaxValue) } | Should -Throw '*1 GiB*'
        { $log.StartRecording($path,$true) } | Should -Throw '*Network Tools syslog file*'
        [IO.File]::ReadAllText($path) | Should -BeExactly "unrelated`n"
        $log.Length | Should -Be 3
    }

    It 'rolls back a partial batch so retry appends each record once' -Skip:(!$IsWindows) {
        $path = Join-Path $TestDrive 'retry.log'
        $stamp = '2026-01-01T12:00:00.0000000Z'
        $first = "$stamp existing`n"
        [IO.File]::WriteAllText($path,$first)
        $log = $logType::new(64MB)
        $record = $logType::Record($stamp,[Text.Encoding]::ASCII.GetBytes('x' * 40000))
        1..2 | ForEach-Object { $log.Append($record,(Read-SyslogSample 'batch')) }
        # Windows enforces byte-range locks. Fail the tail write after one complete block.
        $reader = [IO.File]::Open($path,'Open','Read','ReadWrite')
        try {
            $reader.Lock(70000,1)
            $log.StartRecording($path,$true)
            $log.FinishRecording()
        } finally { $reader.Dispose() }
        $log.TakeChanges().Error | Should -Not -BeNullOrEmpty
        [IO.File]::ReadAllText($path) | Should -BeExactly $first
        $log.StartRecording($path,$true)
        $log.FinishRecording()
        $log.Length | Should -Be 0
        [IO.File]::ReadAllText($path) | Should -BeExactly ($first + [Text.Encoding]::ASCII.GetString($record) * 2)
    }

    It 'bounds pending web previews without losing the full download' {
        $log = $logType::new(64MB)
        $text = "`t" * 60000
        $sample = Read-SyslogSample $text -Web
        $sample.Raw | Should -BeNullOrEmpty
        $sample.Bytes | Should -BeNullOrEmpty
        $sample.Message | Should -Match '\[truncated\]$'
        foreach ($i in 1..40) { $log.Append([Text.Encoding]::UTF8.GetBytes($text),$sample) }
        $view = $log.TakeChanges()
        $view.Rows.Count | Should -BeGreaterThan 0
        ($view | ConvertTo-Json -Compress -Depth 4).Length | Should -BeLessThan 200000
        $view.Bytes | Should -Be 2400000
        $view.Retained | Should -Be 40
        $log.TakeChanges() | Should -BeNullOrEmpty
    }

    It 'prints each datagram, appends original bytes and releases the UDP port (capped = <capped>)' -ForEach @(
        @{ capped = $true }, @{ capped = $false }
    ) {
        $path = Join-Path $TestDrive 'server.log'
        [IO.File]::WriteAllText($path, $(if ($capped) { 'previous' } else { "previous`n" }))
        $port = Get-TestDualProtocolPort
        $stop = [Threading.CancellationTokenSource]::new(12000)
        $sender = [Net.Sockets.UdpClient]::new()
        $job = Start-ThreadJob -ArgumentList $modulePath,$path,$port,$stop.Token,$capped {
            param($module,$path,$port,$token,$capped)
            Import-Module $module -Force
            $options = @{}
            if ($capped) { $options.MaxFileBytes = 43 }
            Invoke-SyslogServer -Port $port -Count 3 -Path $path @options -StopToken $token -Verbose
        }
        try {
            while (!$job.Verbose.Count -and !$stop.IsCancellationRequested -and !$job.Finished.WaitOne(20)) {}
            $packet = [byte[]](65,27,255,66)
            foreach ($i in 1..3) { [void]$sender.Send($packet,$packet.Length,'127.0.0.1',$port) }
            $job.Finished.WaitOne(5000) | Should -BeTrue
            $lines = @(Receive-Job $job -ErrorAction Stop -WarningVariable fileWarnings -WarningAction SilentlyContinue)
            $lines.Count | Should -Be 3
            if ($capped) {
                $fileWarnings.Count | Should -Be 1
                $fileWarnings[0].Message | Should -Match 'MaxFileBytes'
            } else { $fileWarnings | Should -BeNullOrEmpty }
            $lines[0] | Should -Match '^\S+Z 127.0.0.1:\d+ A\\u001B'
            $bytes = [IO.File]::ReadAllBytes($path)
            $bytes.Length | Should -Be $(if ($capped) { 43 } else { 111 })
            [Text.Encoding]::ASCII.GetString($bytes,0,38) | Should -BeExactly "previous`n$($lines[0].Split(' ')[0]) "
            $bytes[-5..-1] | Should -Be @(65,27,255,66,10)
            $second = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([ipaddress]::Loopback,$port))
            $second.Dispose()
        } finally {
            $stop.Cancel()
            $sender.Dispose()
            Remove-Job $job -Force
            $stop.Dispose()
        }
    }
}

Describe 'NTP' -Tag 'Ntp' {
    BeforeAll {
        $ntpManifest = (Resolve-Path $modulePath).Path
        function Start-NtpTestServer([hashtable]$Settings) {
            $stop = [Threading.CancellationTokenSource]::new()
            $Settings.Port = 0
            $Settings.AsObject = $true
            $Settings.StopToken = $stop.Token
            $events = [Collections.Concurrent.ConcurrentQueue[object]]::new()
            $job = Start-ThreadJob -ArgumentList $ntpManifest, $Settings, $events {
                param ($manifest, $settings, $events)
                Import-Module $manifest -ErrorAction Stop
                Invoke-NtpServer @settings | ForEach-Object { $events.Enqueue($_) }
            }
            $listening = $null
            for ($i = 0; $i -lt 100 -and !$listening; $i++) {
                $item = $null
                if ($events.TryDequeue([ref]$item)) { $listening = $item }
                elseif ($job.State -eq 'Failed') { Receive-Job $job -ErrorAction Stop }
                else { Start-Sleep -Milliseconds 100 }
            }
            if (!$listening) { throw 'The NTP test server did not start.' }
            @{ Stop = $stop; Job = $job; Events = $events; Endpoint = $listening.Endpoint; Listening = $listening }
        }
        function Stop-NtpTestServer($Server) {
            $Server.Stop.Cancel()
            [void]$Server.Job.Finished.WaitOne(5000)
            Remove-Job $Server.Job -Force
            $Server.Stop.Dispose()
        }
        function Read-NtpTestEvents($Server, [int]$Count) {
            $items = [Collections.Generic.List[object]]::new()
            for ($i = 0; $i -lt 50 -and $items.Count -lt $Count; $i++) {
                $item = $null
                while ($events = $Server.Events.TryDequeue([ref]$item)) { $items.Add($item) }
                if ($items.Count -lt $Count) { Start-Sleep -Milliseconds 100 }
            }
            $items
        }
    }

    It 'encodes timestamps across the 2036 era boundary' {
        InModuleScope Network-Tools {
            $time = "$(Initialize-Ntp).NtpTime" -as [type]
            $before = [datetime]::new(2036, 2, 7, 6, 28, 15, [DateTimeKind]::Utc)
            $after = $before.AddSeconds(2)
            $time::Era($before) | Should -Be 0
            $time::Era($after) | Should -Be 1
            ($time::Encode($after) -shr 32) | Should -Be 1
            $era = 0
            $time::Decode($time::Encode($after), $before, [ref]$era) | Should -Be $after
            $era | Should -Be 1
            $time::Difference($time::Encode($after), $time::Encode($before)) | Should -Be 2
            $precise = [datetime]::new(2026, 12, 13, 1, 2, 3, [DateTimeKind]::Utc).AddTicks(1234567)
            $time::Decode($time::Encode($precise), $precise, [ref]$era) | Should -Be $precise
        }
    }

    It 'parses fault settings, explains nonconforming values, and suggests corrections' {
        InModuleScope Network-Tools {
            $plan = ConvertFrom-NtpFaultText @("kiss RATE", "origin random  # bogus", "delay 200ms jitter 50ms", "rootdelay 4") -Server
            $plan.Stratum | Should -Be 0
            $plan.Leap | Should -Be 3
            $plan.DelayMs | Should -Be 200
            $plan.JitterMs | Should -Be 50
            ($plan.Warnings -join "`n") | Should -Match 'kiss-o''-death RATE'
            ($plan.Warnings -join "`n") | Should -Match 'origin doesn''t echo'
            ($plan.Warnings -join "`n") | Should -Match 'root distance past 1\.5 s'
            { ConvertFrom-NtpFaultText 'stratm 0' -Server } | Should -Throw "*Did you mean 'stratum'*"
            { ConvertFrom-NtpFaultText "version 5`nversion 6" -Server } | Should -Throw '*more than once*'
            { ConvertFrom-NtpFaultText 'drop 30%' } | Should -Throw '*Invoke-NtpServer -Fault*'
            { ConvertFrom-NtpFaultText 'transmit soon' -Server } | Should -Throw '*now+SECONDS*'
            { ConvertFrom-NtpFaultText 'raw 0A1' -Server } | Should -Throw '*complete pairs*'
            ConvertFrom-NtpFaultText "  `n# only a comment" -Server | Should -BeNullOrEmpty
        }
    }

    It 'serves this computer''s clock and checks the reply like a client' {
        $server = Start-NtpTestServer @{}
        try {
            $result = Invoke-NtpQuery $server.Endpoint -AsObject
            $result.PSObject.TypeNames | Should -Contain 'NetworkTools.NtpQueryResult'
            $result.Status | Should -Be 'OK'
            $result.Usable | Should -BeTrue
            $result.Stratum | Should -Be 1
            $result.ReferenceId | Should -Be 'LOCL'
            [Math]::Abs($result.OffsetMs) | Should -BeLessThan 250
            $result.DelayMs | Should -BeGreaterOrEqual 0
            $result.Reply.Fields.Name | Should -Contain 'Transmit time'
            $logged = Read-NtpTestEvents $server 1
            $logged[0].Event | Should -Be 'Replied'
            $logged[0].Request.Mode | Should -Be 3
            $logged[0].Reply.Mode | Should -Be 4
        } finally { Stop-NtpTestServer $server }
    }

    It 'answers on every interface address when bound to the wildcard address' {
        $server = Start-NtpTestServer @{ ListenAddress = [Net.IPAddress]::Any }
        try {
            $port = ([Net.IPEndPoint]::Parse($server.Endpoint)).Port
            (Invoke-NtpQuery "127.0.0.1:$port" -AsObject).Status | Should -Be 'OK'
        } finally { Stop-NtpTestServer $server }
    }

    It 'sends faults only to the listed clients' {
        $server = Start-NtpTestServer @{ Fault = @('origin random', 'duplicate 1', 'sourceport other'); FaultClient = '127.0.0.2' }
        try {
            $server.Listening.Warnings -join "`n" | Should -Match '^Fault for 127\.0\.0\.2'
            $clean = Invoke-NtpQuery $server.Endpoint -AsObject
            $clean.Status | Should -Be 'OK'
            $clean.Duplicates | Should -Be 0
            $faulted = Invoke-NtpQuery $server.Endpoint -LocalAddress 127.0.0.2 -AsObject
            $faulted.Usable | Should -BeFalse
            $faulted.Status | Should -Be 'Rejected'
            $faulted.Duplicates | Should -Be 1
            $faulted.ReplyFrom | Should -Not -Match ":$(([Net.IPEndPoint]::Parse($server.Endpoint)).Port)$"
            ($faulted.Warnings -join "`n") | Should -Match 'origin timestamp doesn''t match'
            $logged = Read-NtpTestEvents $server 2
            ($logged | Where-Object Faulted).Client | Should -Match '^127\.0\.0\.2:'
            @($logged | Where-Object { !$_.Faulted }).Count | Should -Be 1
        } finally { Stop-NtpTestServer $server }
    }

    It 'serves a custom clock in NTP era 1 and warns about era handling' {
        $server = Start-NtpTestServer @{ StartTime = '2036-02-07T07:00:00Z'; Frozen = $true }
        try {
            ($server.Listening.Warnings -join "`n") | Should -Match 'NTP era 1'
            $result = Invoke-NtpQuery $server.Endpoint -AsObject
            $result.ServerTime | Should -Be ([datetime]::new(2036, 2, 7, 7, 0, 0, [DateTimeKind]::Utc))
            ($result.Warnings -join "`n") | Should -Match 'era 1\. Clients without era handling read 1900-01-01T00:31:44'
        } finally { Stop-NtpTestServer $server }
    }

    It 'follows an upstream server without changing the local clock' {
        $upstream = Start-NtpTestServer @{ ClockOffsetSeconds = 3600; Stratum = 2; ReferenceId = '192.0.2.1' }
        $server = $null
        try {
            $server = Start-NtpTestServer @{ Upstream = $upstream.Endpoint; UpstreamPollSeconds = 16 }
            $synced = $null
            for ($i = 0; $i -lt 50 -and !$synced; $i++) {
                $synced = (Read-NtpTestEvents $server 1) | Where-Object Event -eq 'Synchronized'
            }
            $synced | Should -Not -BeNullOrEmpty
            $result = Invoke-NtpQuery $server.Endpoint -AsObject
            $result.Stratum | Should -Be 3
            $result.ReferenceId | Should -Be '127.0.0.1'
            [Math]::Abs($result.OffsetMs - 3600000) | Should -BeLessThan 500
            [Math]::Abs(([datetime]::UtcNow - (Get-Date).ToUniversalTime()).TotalSeconds) | Should -BeLessThan 5
        } finally {
            if ($server) { Stop-NtpTestServer $server }
            Stop-NtpTestServer $upstream
        }
    }

    It 'reports an unsynchronized upstream server before the first reply' {
        $silent = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 0))
        $server = $null
        try {
            $server = Start-NtpTestServer @{ Upstream = "127.0.0.1:$($silent.Client.LocalEndPoint.Port)" }
            $result = Invoke-NtpQuery $server.Endpoint -AsObject
            $result.Status | Should -Be 'Kiss INIT'
            $result.Leap | Should -Be 3
            $result.Usable | Should -BeFalse
        } finally {
            if ($server) { Stop-NtpTestServer $server }
            $silent.Dispose()
        }
    }

    It 'rejects settings that would mislead every client and guides the fix' {
        { Invoke-NtpServer -Port 0 -Fault 'kiss DENY' } | Should -Throw '*-FaultClient*'
        { Invoke-NtpServer -Port 0 -FaultClient 192.0.2.50 } | Should -Throw '*Add -Fault*'
        { Invoke-NtpServer -Port 0 -Upstream 127.0.0.1:1123 -Stratum 2 } | Should -Throw '*Remove -Stratum*'
        { Invoke-NtpServer -Port 0 -TimeSource System -StartTime 2030-01-01T00:00:00Z } | Should -Throw '*-TimeSource Custom*'
        { Invoke-NtpServer -Port 0 -StartTime 2030-01-01T00:00:00Z -ClockOffsetSeconds 5 } | Should -Throw '*Choose -StartTime or -ClockOffsetSeconds*'
        { Invoke-NtpServer -Port 0 -FaultClient 10.1 -Fault 'drop 10%' } | Should -Throw '*isn''t an IP address*'
        (Invoke-NtpQuery 10.1 -AsObject).Error | Should -Match 'four decimal octets'
    }

    It 'computes the AES-CMAC and AES-SIV test vectors from RFC 4493 and RFC 5297' {
        InModuleScope Network-Tools {
            $ns = Initialize-Ntp
            function ConvertFrom-NtpTestHex([string]$Text) {
                $clean = $Text -replace '\s', ''
                [byte[]]@(for ($i = 0; $i -lt $clean.Length; $i += 2) { [Convert]::ToByte($clean.Substring($i, 2), 16) })
            }
            function ConvertTo-NtpTestHex([byte[]]$Bytes) { [BitConverter]::ToString($Bytes).Replace('-', '') }
            $cmac = ("$ns.AesCmac" -as [type])::new((ConvertFrom-NtpTestHex '2b7e151628aed2a6abf7158809cf4f3c'))
            ConvertTo-NtpTestHex $cmac.Compute([byte[]]@()) | Should -Be 'BB1D6929E95937287FA37D129B756746'
            ConvertTo-NtpTestHex $cmac.Compute((ConvertFrom-NtpTestHex '6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411')) |
                Should -Be 'DFA66747DE9AE63030CA32611497C827'
            $siv = "$ns.AesSiv" -as [type]
            $key = ConvertFrom-NtpTestHex '7f7e7d7c7b7a79787776757473727170404142434445464748494a4b4c4d4e4f'
            $ad1 = ConvertFrom-NtpTestHex '00112233445566778899aabbccddeeffdeaddadadeaddadaffeeddccbbaa99887766554433221100'
            $ad2 = ConvertFrom-NtpTestHex '102030405060708090a0'
            $nonce = ConvertFrom-NtpTestHex '09f911029d74e35bd84156c5635688c0'
            $plain = ConvertFrom-NtpTestHex '7468697320697320736f6d6520706c61696e7465787420746f20656e6372797074207573696e67205349562d414553'
            $sealed = $siv::Seal($key, $nonce, $plain, [byte[][]]@($ad1, $ad2))
            ConvertTo-NtpTestHex $sealed | Should -Be '7BDB6E3B432667EB06F4D14BFF2FBD0FCB900F2FDDBE404326601965C889BF17DBA77CEB094FA663B7A3F748BA8AF829EA64AD544A272E9C485B62A3FD5C0D'
            ConvertTo-NtpTestHex $siv::Open($key, $nonce, $sealed, [byte[][]]@($ad1, $ad2)) | Should -Be (ConvertTo-NtpTestHex $plain)
            $sealed[20] = $sealed[20] -bxor 1
            $siv::Open($key, $nonce, $sealed, [byte[][]]@($ad1, $ad2)) | Should -BeNullOrEmpty
        }
    }

    It 'reads ntpd and chrony key formats and explains invalid keys' {
        InModuleScope Network-Tools {
            $keys = Read-NtpKeys -Key "1 M lab-secret; 2 SHA1 HEX:00112233445566778899AABBCCDDEEFF00112233`n3 AES128 HEX:00112233445566778899AABBCCDDEEFF # comment" -KeyFile $null
            $keys.Count | Should -Be 3
            $keys[[uint32]1].Type | Should -Be 'MD5'
            $keys[[uint32]2].DigestLength | Should -Be 20
            $keys[[uint32]3].Type | Should -Be 'AES128CMAC'
            $keys[[uint32]1].Mac([byte[]]::new(48), 1).Length | Should -Be 20
            { Read-NtpKeys -Key '4 AES128 HEX:0011' } | Should -Throw '*16-byte key*'
            { Read-NtpKeys -Key '5 SHA512 abc' } | Should -Throw '*supported key type*'
            { Read-NtpKeys -Key '6 MD5 a; 6 MD5 b' } | Should -Throw '*listed twice*'
        }
    }

    It 'signs replies with the request''s key and sends a crypto-NAK for a key it doesn''t have' {
        $key = '7 AES128CMAC HEX:00112233445566778899AABBCCDDEEFF'
        $server = Start-NtpTestServer @{ Key = @($key, '3 SHA1 HEX:00112233445566778899AABBCCDDEEFF00112233'); RequireAuthentication = $true }
        try {
            $signed = Invoke-NtpQuery $server.Endpoint -Key $key -AsObject
            $signed.Status | Should -Be 'OK'
            $signed.Authentication | Should -Be 'Key 7 (AES128CMAC) verified'
            ($signed.Reply.Fields | Where-Object Name -eq 'MAC').Value | Should -Match '^Key ID 7, 16-byte digest'
            $wrong = Invoke-NtpQuery $server.Endpoint -Key '7 AES128CMAC HEX:00112233445566778899AABBCCDDEEF0' -AsObject
            $wrong.Status | Should -Be 'Not authenticated'
            $wrong.Authentication | Should -Be 'Key 7: crypto-NAK'
            $wrong.Usable | Should -BeFalse
            (Invoke-NtpQuery $server.Endpoint -TimeoutMs 400 -AsObject).Status | Should -Be 'No reply'
            $logged = Read-NtpTestEvents $server 3
            ($logged | Where-Object Event -eq 'Ignored').Summary | Should -Match 'unauthenticated'
            ($logged | Where-Object Authentication -eq 'Key 7: MAC failed').Notes | Should -Match 'crypto-NAK'
        } finally { Stop-NtpTestServer $server }
    }

    It 'runs NTS key exchange and authenticated NTP with a pinned temporary certificate' {
        $server = Start-NtpTestServer @{ Nts = $true; NtsPort = 0 }
        try {
            $server.Listening.CertificateFingerprint | Should -Match '^[0-9A-F]{64}$'
            $server.Listening.CertificatePem | Should -Match 'BEGIN CERTIFICATE'
            $ntsPort = ([Net.IPEndPoint]::Parse($server.Listening.NtsEndpoint)).Port
            $result = Invoke-NtpQuery $server.Endpoint -Nts -NtsPort $ntsPort -CertificateFingerprint $server.Listening.CertificateFingerprint -AsObject
            $result.Status | Should -Be 'OK'
            $result.Authentication | Should -Be 'NTS verified, 1 new cookie'
            $result.Nts.CookieCount | Should -Be 8
            $result.Nts.Alpn | Should -Be 'ntske/1'
            $result.Nts.NtpPort | Should -Be ([Net.IPEndPoint]::Parse($server.Endpoint)).Port
            $result.Reply.Fields.Name | Should -Contain 'NTS Authenticator and Encrypted Extension Fields'
            $untrusted = Invoke-NtpQuery $server.Endpoint -Nts -NtsPort $ntsPort -AsObject
            $untrusted.Status | Should -Be 'NTS-KE failed'
            $untrusted.Error | Should -Match "CertificateFingerprint $($server.Listening.CertificateFingerprint)"
            (Invoke-NtpQuery $server.Endpoint -Nts -NtsPort $ntsPort -SkipCertificateCheck -AsObject).Status | Should -Be 'OK'
            $badCookie = Invoke-NtpQuery $server.Endpoint -Nts -NtsPort $ntsPort -SkipCertificateCheck -Fault 'nts cookie bad' -AsObject
            $badCookie.Status | Should -Be 'Kiss NTSN'
            $logged = Read-NtpTestEvents $server 6
            @($logged | Where-Object Event -eq 'NTS-KE').Count | Should -Be 3
            ($logged | Where-Object Event -eq 'NTS-KE failed').Summary | Should -Match 'bad_certificate'
        } finally { Stop-NtpTestServer $server }
    }

    It 'retries the TLS handshake when the client opens with a key share the server can''t use' {
        $server = Start-NtpTestServer @{ Nts = $true; NtsPort = 0 }
        $field = $null
        try {
            $tls = "$(& (Get-Module Network-Tools) { Initialize-Ntp }).Tls13" -as [type]
            $field = $tls.GetField('FirstShareGroup', [Reflection.BindingFlags]'NonPublic, Static')
            $field.SetValue($null, 29)
            $ntsPort = ([Net.IPEndPoint]::Parse($server.Listening.NtsEndpoint)).Port
            $result = Invoke-NtpQuery $server.Endpoint -Nts -NtsPort $ntsPort -CertificateFingerprint $server.Listening.CertificateFingerprint -AsObject
            $result.Status | Should -Be 'OK'
            $result.Nts.Tls | Should -Match 'P-256 after a HelloRetryRequest'
        } finally {
            if ($field) { $field.SetValue($null, 23) }
            Stop-NtpTestServer $server
        }
    }

    It 'sends NTS and key exchange faults only to the listed clients' {
        $server = Start-NtpTestServer @{ Nts = $true; NtsPort = 0; Fault = @('nts nak', 'ke cookies 2'); FaultClient = '127.0.0.2' }
        try {
            $ntsPort = ([Net.IPEndPoint]::Parse($server.Listening.NtsEndpoint)).Port
            $settings = @{ Nts = $true; NtsPort = $ntsPort; SkipCertificateCheck = $true; AsObject = $true }
            $clean = Invoke-NtpQuery $server.Endpoint @settings
            $clean.Status | Should -Be 'OK'
            $clean.Nts.CookieCount | Should -Be 8
            $faulted = Invoke-NtpQuery $server.Endpoint @settings -LocalAddress 127.0.0.2
            $faulted.Status | Should -Be 'Kiss NTSN'
            $faulted.Nts.CookieCount | Should -Be 2
            ($faulted.Warnings -join "`n") | Should -Match 'sent 2 cookies'
        } finally { Stop-NtpTestServer $server }
    }

    It 'reports key exchange errors and refuses TLS without the ntske/1 protocol' {
        $server = Start-NtpTestServer @{ Nts = $true; NtsPort = 0; Fault = 'ke error 1'; FaultClient = '127.0.0.2' }
        try {
            $ntsPort = ([Net.IPEndPoint]::Parse($server.Listening.NtsEndpoint)).Port
            $settings = @{ Nts = $true; NtsPort = $ntsPort; SkipCertificateCheck = $true; AsObject = $true }
            $error1 = Invoke-NtpQuery $server.Endpoint @settings -LocalAddress 127.0.0.2
            $error1.Status | Should -Be 'NTS-KE failed'
            $error1.Error | Should -Match 'Bad Request'
            $noAlpn = Invoke-NtpQuery $server.Endpoint @settings -Fault 'ke alpn none'
            $noAlpn.Status | Should -Be 'NTS-KE failed'
            $noAlpn.Error | Should -Match 'no_application_protocol'
        } finally { Stop-NtpTestServer $server }
        $silent = Start-NtpTestServer @{ Nts = $true; NtsPort = 0; Fault = 'ke alpn none'; FaultClient = '127.0.0.1' }
        try {
            $ntsPort = ([Net.IPEndPoint]::Parse($silent.Listening.NtsEndpoint)).Port
            $result = Invoke-NtpQuery $silent.Endpoint -Nts -NtsPort $ntsPort -SkipCertificateCheck -AsObject
            $result.Error | Should -Match 'without selecting the ntske/1'
        } finally { Stop-NtpTestServer $silent }
    }

    It 'serves NTS with a password-protected PFX and with a PEM certificate and separate key' {
        $ecdsa = [Security.Cryptography.ECDsa]::Create()
        $ecdsa.GenerateKey([Security.Cryptography.ECCurve+NamedCurves]::nistP256)
        $rsa = [Security.Cryptography.RSA]::Create(2048)
        $san = [Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
        $san.AddIpAddress([Net.IPAddress]::Loopback)
        $now = [DateTimeOffset]::UtcNow
        $ecdsaRequest = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=ntp-pfx', $ecdsa, [Security.Cryptography.HashAlgorithmName]::SHA256)
        $ecdsaRequest.CertificateExtensions.Add($san.Build())
        $pfxCertificate = $ecdsaRequest.CreateSelfSigned($now.AddMinutes(-5), $now.AddDays(1))
        $pfxPath = Join-Path $TestDrive 'ntp.pfx'
        [IO.File]::WriteAllBytes($pfxPath, $pfxCertificate.Export('Pfx', 'lab "pass", 1'))
        $rsaRequest = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=ntp-pem', $rsa, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $rsaRequest.CertificateExtensions.Add($san.Build())
        $pemCertificate = $rsaRequest.CreateSelfSigned($now.AddMinutes(-5), $now.AddDays(1))
        $pemPath = Join-Path $TestDrive 'ntp.crt'
        $keyPath = Join-Path $TestDrive 'ntp.key'
        Set-Content -LiteralPath $pemPath -Value ("-----BEGIN CERTIFICATE-----`n" + [Convert]::ToBase64String($pemCertificate.RawData, 'InsertLineBreaks') + "`n-----END CERTIFICATE-----")
        Set-Content -LiteralPath $keyPath -Value ("-----BEGIN PRIVATE KEY-----`n" + [Convert]::ToBase64String($rsa.ExportPkcs8PrivateKey(), 'InsertLineBreaks') + "`n-----END PRIVATE KEY-----")
        $password = ConvertTo-SecureString -String 'lab "pass", 1' -AsPlainText -Force
        foreach ($case in @(@{ Certificate = $pfxPath; CertificatePassword = $password; Expected = $pfxCertificate }, @{ Certificate = $pemPath; CertificateKey = $keyPath; Expected = $pemCertificate })) {
            $expected = $case.Expected
            $case.Remove('Expected')
            $server = Start-NtpTestServer (@{ Nts = $true; NtsPort = 0 } + $case)
            try {
                $server.Listening.CertificateFingerprint | Should -Be $expected.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256)
                $ntsPort = ([Net.IPEndPoint]::Parse($server.Listening.NtsEndpoint)).Port
                $result = Invoke-NtpQuery $server.Endpoint -Nts -NtsPort $ntsPort -CertificateFingerprint $server.Listening.CertificateFingerprint -AsObject
                $result.Authentication | Should -Be 'NTS verified, 1 new cookie'
            } finally { Stop-NtpTestServer $server }
        }
        { Invoke-NtpServer -Port 0 -Nts -NtsPort 0 -Certificate $pfxPath -CertificatePassword (ConvertTo-SecureString 'wrong' -AsPlainText -Force) } |
            Should -Throw '*Check -CertificatePassword*'
        $otherKey = Join-Path $TestDrive 'other.key'
        Set-Content -LiteralPath $otherKey -Value ("-----BEGIN PRIVATE KEY-----`n" + [Convert]::ToBase64String([Security.Cryptography.RSA]::Create(2048).ExportPkcs8PrivateKey(), 'InsertLineBreaks') + "`n-----END PRIVATE KEY-----")
        { Invoke-NtpServer -Port 0 -Nts -NtsPort 0 -Certificate $pemPath -CertificateKey $otherKey } | Should -Throw '*doesn''t belong*'
    }

    It 'carries a PFX password to the elevated helper and rebuilds it as a SecureString' {
        InModuleScope Network-Tools {
            $token = [Threading.CancellationTokenSource]::new()
            $arguments = @{ Nts = $true; Port = 123; StopToken = $token.Token
                CertificatePassword = ConvertTo-SecureString -String 'lab "pass", 1' -AsPlainText -Force }
            $wire = ConvertTo-Json -InputObject (ConvertTo-UdpElevationSettings $arguments) -Compress
            $wire | Should -Not -Match 'StopToken'
            $settings = ConvertFrom-UdpElevationSettings ($wire | ConvertFrom-Json -AsHashtable)
            $settings.CertificatePassword | Should -BeOfType ([securestring])
            [Net.NetworkCredential]::new('', $settings.CertificatePassword).Password | Should -Be 'lab "pass", 1'
            $settings.Port | Should -Be 123
            $token.Dispose()
        }
    }

    It 'explains authentication settings that can''t work' {
        { Invoke-NtpServer -Port 0 -RequireAuthentication } | Should -Throw '*Add -Key, -KeyFile, or -Nts*'
        { Invoke-NtpServer -Port 0 -Certificate ./missing.pfx } | Should -Throw '*Add -Nts*'
        { Invoke-NtpServer -Port 0 -Fault 'nts nak' -FaultClient 192.0.2.50 } | Should -Throw '*Add -Nts*'
        { Invoke-NtpServer -Port 0 -Fault 'mac bad' -FaultClient 192.0.2.50 } | Should -Throw '*Add -Key or -KeyFile*'
        { Invoke-NtpQuery 127.0.0.1 -Nts -Key '1 MD5 secret' } | Should -Throw '*Choose -Nts or a symmetric key*'
        { Invoke-NtpQuery 127.0.0.1 -Key '1 MD5 a; 2 MD5 b' } | Should -Throw '*Choose one with -KeyId*'
        { Invoke-NtpQuery 127.0.0.1 -Fault 'nts auth bad' } | Should -Throw '*Add -Nts*'
        { Invoke-NtpQuery 127.0.0.1 -Fault 'nts nak' } | Should -Throw '*Invoke-NtpServer -Fault*'
    }

    It 'queries in rounds and reuses NTS cookies instead of repeating key exchange' {
        $server = Start-NtpTestServer @{ Nts = $true; NtsPort = 0 }
        try {
            $ntsPort = ([Net.IPEndPoint]::Parse($server.Listening.NtsEndpoint)).Port
            $rounds = @(Invoke-NtpQuery $server.Endpoint -Count 3 -IntervalSeconds 1 -Nts -NtsPort $ntsPort -CertificateFingerprint $server.Listening.CertificateFingerprint -AsObject)
            $rounds.Count | Should -Be 3
            $rounds.Round | Should -Be @(1, 2, 3)
            @($rounds | Where-Object Status -eq 'OK').Count | Should -Be 3
            ($rounds[2].Time - $rounds[0].Time).TotalSeconds | Should -BeGreaterOrEqual 1.8
            $logged = Read-NtpTestEvents $server 4
            @($logged | Where-Object Event -eq 'NTS-KE').Count | Should -Be 1
        } finally { Stop-NtpTestServer $server }
    }

    It 'delays faulted replies precisely even below the system timer interval' {
        $server = Start-NtpTestServer @{ Fault = 'delay 40ms'; FaultClient = '127.0.0.1' }
        try {
            $delays = @(Invoke-NtpQuery $server.Endpoint -Count 3 -IntervalSeconds 1 -AsObject | Select-Object -Skip 1 | ForEach-Object DelayMs)
            foreach ($delay in $delays) { $delay | Should -BeGreaterOrEqual 40 }
            # A late system timer delays every reply, so the fastest one shows it without failing on one slow sample.
            ($delays | Measure-Object -Minimum).Minimum | Should -BeLessThan 52
        } finally { Stop-NtpTestServer $server }
    }

    It 'answers control queries with system and upstream peer variables' {
        $upstream = Start-NtpTestServer @{ ClockOffsetSeconds = 1 }
        $server = $null
        try {
            $server = Start-NtpTestServer @{ Upstream = $upstream.Endpoint; UpstreamPollSeconds = 16; ControlQueries = $true }
            for ($i = 0; $i -lt 50 -and !((Read-NtpTestEvents $server 1) | Where-Object Event -eq 'Synchronized'); $i++) {}
            $result = Invoke-NtpControlQuery $server.Endpoint -AsObject
            $result.PSObject.TypeNames | Should -Contain 'NetworkTools.NtpControlResult'
            $result.Status | Should -Be 'OK'
            $result.System['stratum'] | Should -Be '2'
            $result.System['version'] | Should -Be 'Network Tools NTP server'
            $result.Peers.Count | Should -Be 1
            $result.Peers[0].Selection | Should -Be 'system peer'
            $result.Peers[0].Variables['srcadr'] | Should -Be '127.0.0.1'
            [double]$result.Peers[0].Variables['offset'] | Should -BeGreaterThan 900
            $filtered = Invoke-NtpControlQuery $server.Endpoint -Variable offset, stratum -AsObject
            @($filtered.System.Keys) | Should -Be @('stratum', 'offset')
            $unknown = Invoke-NtpControlQuery $server.Endpoint -Variable nosuch -AsObject
            ($unknown.Warnings -join "`n") | Should -Match 'Unknown variable name \(5\)'
            $disabled = Invoke-NtpControlQuery $upstream.Endpoint -TimeoutMs 400 -AsObject
            $disabled.Status | Should -Be 'No reply'
            ((Read-NtpTestEvents $upstream 2) | Where-Object Event -eq 'Ignored').Summary | Should -Match 'mode 6'
        } finally {
            if ($server) { Stop-NtpTestServer $server }
            Stop-NtpTestServer $upstream
        }
    }

    It 'reassembles control replies that arrive in fragments out of order' {
        $responder = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 0))
        $port = $responder.Client.LocalEndPoint.Port
        $job = Start-ThreadJob -ArgumentList $responder {
            param ($responder)
            $text = [Text.Encoding]::ASCII.GetBytes('version="fragment test", stratum=3, offset=1.500, refid=192.0.2.1')
            for ($request = 0; $request -lt 2; $request++) {
                $remote = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
                $data = $responder.Receive([ref]$remote)
                $sequence = ([int]$data[2] -shl 8) -bor $data[3]
                $parts = [Collections.Generic.List[byte[]]]::new()
                if (($data[1] -band 0x1F) -eq 1) { $parts.Add([byte[]]::new(0)) }
                else { $parts.Add([byte[]]$text[0..19]); $parts.Add([byte[]]$text[20..($text.Length - 1)]) }
                $packets = [Collections.Generic.List[byte[]]]::new()
                for ($i = 0; $i -lt $parts.Count; $i++) {
                    $part = [byte[]]$parts[$i]
                    $offset = if ($i -eq 0) { 0 } else { 20 }
                    $more = $i -lt $parts.Count - 1
                    $padded = [Math]::Ceiling($part.Length / 4) * 4
                    $packet = [byte[]]::new(12 + $padded)
                    $packet[0] = (2 -shl 3) -bor 6
                    $packet[1] = 0x80 -bor $(if ($more) { 0x20 } else { 0 }) -bor ($data[1] -band 0x1F)
                    $packet[2] = $sequence -shr 8; $packet[3] = $sequence -band 0xFF
                    $packet[8] = 0; $packet[9] = $offset
                    $packet[10] = $part.Length -shr 8; $packet[11] = $part.Length -band 0xFF
                    [Array]::Copy($part, 0, $packet, 12, $part.Length)
                    $packets.Add($packet)
                }
                $packets.Reverse()
                foreach ($packet in $packets) { [void]$responder.Send($packet, $packet.Length, $remote) }
            }
        }
        try {
            $result = Invoke-NtpControlQuery "127.0.0.1:$port" -AsObject
            $result.Status | Should -Be 'OK'
            $result.System['version'] | Should -Be 'fragment test'
            $result.System['refid'] | Should -Be '192.0.2.1'
            ($result.Exchanges -join "`n") | Should -Match 'READVAR: \d+ bytes in 2 packets'
        } finally {
            # Closing the socket first ends a Receive that is still waiting, so the job can stop.
            $responder.Dispose()
            Remove-Job $job -Force
        }
    }

    It 'broadcasts signed packets that a listener receives and checks' {
        $probe = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 0))
        $listenPort = $probe.Client.LocalEndPoint.Port
        $probe.Dispose()
        $key = '9 SHA1 HEX:00112233445566778899AABBCCDDEEFF00112233'
        $stop = [Threading.CancellationTokenSource]::new()
        $listener = Start-ThreadJob -ArgumentList $ntpManifest, $listenPort, $key, $stop.Token {
            param ($manifest, $port, $key, $token)
            Import-Module $manifest
            Invoke-NtpListener -ListenAddress 127.0.0.1 -Port $port -Key $key -Count 2 -AsObject -StopToken $token
        }
        Start-Sleep -Milliseconds 800
        $server = Start-NtpTestServer @{ Broadcast = "127.0.0.1:$listenPort"; BroadcastIntervalSeconds = 1; Key = $key; BroadcastKeyId = 9; BroadcastFault = 'stratum 16' }
        try {
            ($server.Listening.Warnings -join "`n") | Should -Match 'Every listener on 127\.0\.0\.1'
            [void]$listener.Finished.WaitOne(8000)
            $packets = @(Receive-Job $listener | Where-Object Source)
            $packets.Count | Should -Be 2
            $packets[0].PSObject.TypeNames | Should -Contain 'NetworkTools.NtpListenerEvent'
            $packets[0].Summary | Should -Match '^v4 broadcast, stratum 16'
            $packets[0].Authentication | Should -Be 'Key 9 (SHA1) verified'
            ($packets[0].Warnings -join "`n") | Should -Match 'Stratum 16'
            [Math]::Abs($packets[0].OffsetMs) | Should -BeLessThan 250
        } finally {
            $stop.Cancel()
            Remove-Job $listener -Force
            Stop-NtpTestServer $server
        }
    }

    It 'explains broadcast and listener settings that can''t work' {
        { Invoke-NtpServer -Port 0 -Broadcast 127.0.0.1:1 -BroadcastFault 'delay 5ms' } | Should -Throw '*doesn''t apply to broadcasts*'
        { Invoke-NtpServer -Port 0 -Broadcast 127.0.0.1:1 -BroadcastKeyId 4 } | Should -Throw '*Add it with -Key or -KeyFile*'
        { Invoke-NtpServer -Port 0 -BroadcastFault 'stratum 16' } | Should -Throw '*need -Broadcast*'
        { Invoke-NtpServer -Port 0 -Broadcast ntp.example } | Should -Throw '*Host names aren''t accepted*'
        { Invoke-NtpListener -Port 0 -MulticastGroup 192.0.2.1 } | Should -Throw '*isn''t a multicast address*'
        { Invoke-NtpControlQuery 127.0.0.1 -Variable 'bad name' } | Should -Throw '*valid variable name*'
    }

    It 'sends nonconforming requests and reports how the server treats them' {
        $server = Start-NtpTestServer @{}
        try {
            $ignored = Invoke-NtpQuery $server.Endpoint -Fault 'version 7' -TimeoutMs 400 -AsObject
            $ignored.Status | Should -Be 'No reply'
            $ignored.Request.Version | Should -Be 7
            $zero = Invoke-NtpQuery $server.Endpoint -Fault 'transmit zero' -AsObject
            $zero.Reply.OriginTime | Should -BeNullOrEmpty
            $zero.Status | Should -Be 'OK'
            $logged = Read-NtpTestEvents $server 2
            ($logged | Where-Object Event -eq 'Ignored').Summary | Should -Match 'version 7'
            ($logged | Where-Object Event -eq 'Replied').Notes | Should -Match 'transmit timestamp is zero'
        } finally { Stop-NtpTestServer $server }
    }
}

Describe 'DHCP server' -Tag 'Dhcp' {
    BeforeAll {
        if (!('NetworkTools.Dhcp.ServerTests.Fixture' -as [type])) {
            $source = & (Get-Module Network-Tools) { $script:DhcpClientSource }
            $fixtureSource = @'
namespace NetworkTools.Dhcp.ServerTests {
    public sealed class Fixture : DhcpLink {
        private static readonly byte[] ServerMac = { 2, 0, 0, 0, 0, 1 };
        private const uint Network = 0xc0000200;
        private byte[] incoming;
        public readonly Server Server;
        public DateTime Time = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        public byte[] Sent { get; private set; }
        public DhcpEvent Status { get; private set; }
        public int DisposeCount { get; private set; }
        public bool FailNextSend { get; set; }
        public byte EthernetClient { get; set; }
        public ushort UdpChecksum { get; set; }
        public bool CorruptIpChecksum { get; set; }
        public Fixture(bool largeOptions = false, bool drainStartup = true) {
            var options = new Dictionary<byte, byte[]> {
                { 3, new byte[] { 192, 0, 2, 1 } }, { 6, new byte[] { 192, 0, 2, 53 } },
                { 42, new byte[] { 192, 0, 2, 123 } }, { 66, Encoding.ASCII.GetBytes("boot.example") },
                { 67, Encoding.ASCII.GetBytes("bootx64.efi") }, { 224, new byte[] { 0xde, 0xad } }
            };
            if (largeOptions) {
                options[67] = Encoding.ASCII.GetBytes(new string('x', 255));
                options[224] = new byte[255];
            }
            Server = new Server(this, ServerMac, IPAddress.Parse("192.0.2.1"), IPAddress.Parse("192.0.2.100"),
                IPAddress.Parse("192.0.2.101"), 24, 60, IPAddress.Parse("192.0.2.10"), 1500, options, () => Time);
            if (drainStartup) Server.NextEvent();
        }
        public override byte[] Receive() { var frame = incoming; incoming = null; return frame; }
        public override void Send(byte[] frame) {
            if (FailNextSend) {
                FailNextSend = false;
                throw new DhcpTransportException("The fixture could not send the reply.");
            }
            Sent = frame;
        }
        public override void Dispose() { DisposeCount++; }
        public void QueueRequest(byte type, byte client, uint transaction, int requested = 0, int selected = 0,
            int current = 0, bool broadcast = true, bool relay = false, bool foreign = false, bool malformed = false) {
            byte[] mac = { 2, 0, 0, 0, 1, client };
            var request = new Message { Id = transaction, ClientAddress = current == 0 ? 0 : Network + (uint)current };
            request.Options.Add(53, new[] { type });
            request.Options.Add(61, new byte[] { 0, client });
            if (requested != 0) request.AddAddress(50, Network + (uint)requested);
            if (selected != 0) request.AddAddress(54, Network + (uint)selected);
            var payload = request.Encode(mac, broadcast, 0);
            if (relay) Wire.Set32(payload, 24, Network + 2);
            if (malformed) payload[241] = 255;
            byte[] target = foreign ? new byte[] { 2, 0, 0, 0, 0, 2 } : broadcast ? Wire.Broadcast : ServerMac;
            byte[] source = EthernetClient == 0 ? mac : new byte[] { 2, 0, 0, 0, 1, EthernetClient };
            if (UdpChecksum != 0) Array.Resize(ref payload, payload.Length + 1);
            incoming = Wire.Datagram(source, target, request.ClientAddress, broadcast ? Wire.All : Network + 1, payload);
            Wire.Set16(incoming, 40, UdpChecksum);
            if (CorruptIpChecksum) incoming[24] ^= 1;
        }
        public DhcpEvent Exchange(byte type, byte client, uint transaction, int requested = 0, int selected = 0,
            int current = 0, bool broadcast = true, bool relay = false, bool foreign = false, bool malformed = false) {
            QueueRequest(type, client, transaction, requested, selected, current, broadcast, relay, foreign, malformed);
            Sent = null;
            Status = null;
            Server.Update();
            DhcpEvent result = null;
            for (var record = Server.NextEvent(); record != null; record = Server.NextEvent()) {
                if (record.Direction == "Sent") result = record;
                if (record.Direction == "Status") Status = record;
            }
            return result;
        }
        public void Advance(double seconds) { Time = Time.AddSeconds(seconds); Server.Update(); }

        public static string CheckWindowsUdp() {
            int loopback = NetworkInterface.LoopbackInterfaceIndex;
            using (var client = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp)) {
                client.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.PacketInformation, true);
                client.Bind(new IPEndPoint(IPAddress.Any, 0));
                client.ReceiveTimeout = 1500;
                int clientPort = ((IPEndPoint)client.LocalEndPoint).Port;
                using (var server = new WindowsDhcpServerLink(IPAddress.Loopback, loopback, 0, clientPort))
                using (var other = new WindowsDhcpServerLink(IPAddress.Loopback, loopback + 1, 0, clientPort)) {
                    var transport = (IDhcpServerLink)server;
                    var otherTransport = (IDhcpServerLink)other;
                    var request = new Message { Id = 12 };
                    request.Options.Add(53, new byte[] { 1 });
                    var payload = request.Encode(ServerMac, false, 0);
                    client.SendTo(payload, new IPEndPoint(IPAddress.Loopback, server.LocalPort));
                    var wait = Stopwatch.StartNew();
                    Message received = null;
                    while (received == null && wait.ElapsedMilliseconds < 1500) {
                        otherTransport.Read(out var wrong, out _);
                        if (wrong != null) throw new InvalidOperationException("The request reached a different adapter.");
                        transport.Read(out received, out _);
                        if (received == null) Thread.Sleep(10);
                    }
                    if (received == null || received.Id != 12 || received.Type != 1 || received.Destination != 0x7f000001)
                        throw new InvalidOperationException("The selected adapter did not receive the DHCP datagram.");
                    var response = new Message { Id = received.Id };
                    response.Options.Add(53, new byte[] { 5 });
                    byte[] reply = response.Encode(received.ClientMac, false, 0, true);
                    transport.Send(received, reply, 0x7f000001, 0x7f000001);
                    EndPoint sender = new IPEndPoint(IPAddress.Any, 0);
                    var data = new byte[4096];
                    int size = client.ReceiveFrom(data, ref sender);
                    var decoded = Message.DecodePayload(data, 0, size, true);
                    if (decoded == null || decoded.Id != 12 || decoded.Type != 5)
                        throw new InvalidOperationException("The client did not receive the DHCP reply.");
                    if (!sender.Equals(new IPEndPoint(IPAddress.Loopback, server.LocalPort)))
                        throw new InvalidOperationException("The reply did not use the selected source address and server port.");
                    var offered = IPAddress.Parse("127.0.0.100");
                    using (var engine = new Server(server, IPAddress.Loopback, offered, offered, 24,
                        60, null, 1500, new Dictionary<byte, byte[]>())) {
                        client.SendTo(payload, new IPEndPoint(IPAddress.Loopback, server.LocalPort));
                        var now = Stopwatch.StartNew();
                        do {
                            engine.Update();
                            if (client.Poll(10000, SelectMode.SelectRead)) break;
                        } while (now.ElapsedMilliseconds < 1500);
                        SocketFlags flags = SocketFlags.None;
                        size = client.ReceiveMessageFrom(data, 0, data.Length, ref flags, ref sender, out var info);
                        if (info.Interface != loopback || !info.Address.Equals(IPAddress.Broadcast) ||
                            !sender.Equals(new IPEndPoint(IPAddress.Loopback, server.LocalPort)))
                            throw new InvalidOperationException("The broadcast reply did not use the selected interface and source.");
                        decoded = Message.DecodePayload(data, 0, size, true);
                        if (decoded == null || decoded.Type != 2 || decoded.Address != 0x7f000064)
                            throw new InvalidOperationException("The server did not broadcast the expected DHCP offer.");
                        return Message.TypeName(decoded.Type);
                    }
                }
            }
        }
    }
}
'@
            Add-Type -TypeDefinition ($source.Replace('__NAMESPACE__', 'NetworkTools.Dhcp.ServerTests') + "`n" + $fixtureSource) -ErrorAction Stop
        }
    }

    It 'receives and sends DHCP through Windows UDP on the selected interface' -Skip:(!$IsWindows) {
        [NetworkTools.Dhcp.ServerTests.Fixture]::CheckWindowsUdp() | Should -Be 'DHCPOFFER'
    }

    It 'offers and acknowledges a lease with standard, PXE, and custom options' {
        $fixture = [NetworkTools.Dhcp.ServerTests.Fixture]::new()
        $offer = $fixture.Exchange(1, 4, 12, 101)
        $offer.Message | Should -Be 'DHCPOFFER'
        $offer.Address | Should -Be '192.0.2.101'
        $offer.Destination | Should -Be '255.255.255.255'
        $offer.Options.Code -join ',' | Should -Be '53,54,51,58,59,61,1,3,6,42,66,67,224'
        ($offer.Options | Where-Object Code -eq 61).Hex | Should -Be '00:04'
        ($offer.Options | Where-Object Code -eq 224).Hex | Should -Be 'DE:AD'
        $fixture.Sent[62..65] -join ',' | Should -Be '192,0,2,10'
        [Text.Encoding]::ASCII.GetString($fixture.Sent, 150, 11) | Should -Be 'bootx64.efi'
        $fixture.Sent[34..37] -join ',' | Should -Be '0,67,0,68'
        $fixture.Server.GetLeases().Count | Should -Be 0
        $ack = $fixture.Exchange(3, 4, 12, 101, 1, 0, $false)
        $ack.Message | Should -Be 'DHCPACK'
        $ack.Destination | Should -Be '192.0.2.101'
        $ack.EthernetDestinationMac | Should -Be '02:00:00:00:01:04'
        $fixture.Server.GetLeases()[0].ExpiresAt | Should -Be ($fixture.Time.AddSeconds(60))
        $fixture.Advance(30)
        $renewed = $fixture.Exchange(3, 4, 13, 0, 0, 101, $false)
        $renewed.Message | Should -Be 'DHCPACK'
        $fixture.Advance(59)
        $fixture.Server.GetLeases().Count | Should -Be 1
        $fixture.Advance(2)
        $fixture.Server.GetLeases().Count | Should -Be 0
    }

    It 'reuses offers after timeout and a different server selection, and quarantines declined addresses' {
        $fixture = [NetworkTools.Dhcp.ServerTests.Fixture]::new()
        $fixture.Exchange(1, 1, 1).Address | Should -Be '192.0.2.100'
        $fixture.Exchange(1, 2, 2, 100).Address | Should -Be '192.0.2.101'
        $fixture.Exchange(1, 3, 3) | Should -BeNullOrEmpty
        $fixture.Exchange(3, 1, 1, 100, 2) | Should -BeNullOrEmpty
        $fixture.Exchange(1, 3, 3).Address | Should -Be '192.0.2.100'
        $fixture.Exchange(3, 3, 3, 100, 1).Message | Should -Be 'DHCPACK'
        $fixture.Exchange(4, 3, 3, 100, 1) | Should -BeNullOrEmpty
        $fixture.Server.GetLeases().Count | Should -Be 0
        $fixture.Exchange(1, 1, 4) | Should -BeNullOrEmpty
        $fixture.Advance(46)
        $fixture.Exchange(1, 1, 4, 100).Address | Should -Be '192.0.2.101'
        $fixture.Exchange(3, 1, 4, 101, 1).Message | Should -Be 'DHCPACK'
        $fixture.Exchange(7, 1, 5, 0, 1, 101, $false) | Should -BeNullOrEmpty
        $fixture.Server.GetLeases().Count | Should -Be 0
        $fixture.Advance(555)
        $fixture.Exchange(1, 2, 6, 100).Address | Should -Be '192.0.2.100'
    }

    It 'handles INIT-REBOOT and INFORM and ignores relayed, foreign, and malformed packets' {
        $fixture = [NetworkTools.Dhcp.ServerTests.Fixture]::new()
        $fixture.Exchange(1, 1, 1, 0, 0, 0, $true, $true) | Should -BeNullOrEmpty
        $fixture.Exchange(1, 1, 1, 0, 0, 0, $true, $false, $true) | Should -BeNullOrEmpty
        $fixture.Exchange(1, 1, 1, 0, 0, 0, $true, $false, $false, $true) | Should -BeNullOrEmpty
        $fixture.Exchange(3, 1, 1, 100) | Should -BeNullOrEmpty
        $nak = $fixture.Exchange(3, 1, 1, 255)
        $nak.Message | Should -Be 'DHCPNAK'
        $nak.Destination | Should -Be '255.255.255.255'
        $nak.Options.Code -join ',' | Should -Be '53,54,61'
        $inform = $fixture.Exchange(8, 1, 2, 0, 0, 30, $false)
        $inform.Message | Should -Be 'DHCPACK'
        $inform.Destination | Should -Be '192.0.2.30'
        $inform.Options.Code | Should -Not -Contain 51
        $fixture.Sent[58..61] -join ',' | Should -Be '0,0,0,0'
        $fixture.Server.GetLeases().Count | Should -Be 0
    }

    It 'keeps the existing lease through a failed renewal reply and uses the Ethernet peer on retry' {
        $fixture = [NetworkTools.Dhcp.ServerTests.Fixture]::new()
        $fixture.Exchange(1, 4, 12, 101).Message | Should -Be 'DHCPOFFER'
        $fixture.Exchange(3, 4, 12, 101, 1).Message | Should -Be 'DHCPACK'
        $expiry = $fixture.Server.GetLeases()[0].ExpiresAt
        $fixture.Advance(30)
        $fixture.EthernetClient = 0x45
        $fixture.FailNextSend = $true
        $fixture.Exchange(3, 4, 13, 0, 0, 101, $false) | Should -BeNullOrEmpty
        $fixture.Status.Message | Should -Be 'DHCP reply could not be sent'
        $fixture.Server.GetLeases()[0].ExpiresAt | Should -Be $expiry
        $reply = $fixture.Exchange(3, 4, 13, 0, 0, 101, $false)
        $reply.Message | Should -Be 'DHCPACK'
        $reply.EthernetDestinationMac | Should -Be '02:00:00:00:01:45'
        $fixture.Sent[70..75] -join ',' | Should -Be '2,0,0,0,1,4'
        $fixture.Server.GetLeases()[0].ExpiresAt | Should -Be ($fixture.Time.AddSeconds(60))
    }

    It 'declines an INIT-REBOOT address with another current binding' {
        $fixture = [NetworkTools.Dhcp.ServerTests.Fixture]::new()
        $fixture.Exchange(1, 4, 12, 101).Message | Should -Be 'DHCPOFFER'
        $fixture.Exchange(3, 4, 12, 101, 1).Message | Should -Be 'DHCPACK'
        $fixture.Exchange(3, 5, 13, 101).Message | Should -Be 'DHCPNAK'
        $fixture.Exchange(3, 5, 14, 100) | Should -BeNullOrEmpty
        $fixture.Exchange(3, 4, 15, 101).Message | Should -Be 'DHCPACK'
        $fixture.Advance(61)
        $fixture.Exchange(3, 5, 16, 101) | Should -BeNullOrEmpty
    }

    It 'validates raw IPv4 headers and nonzero UDP checksums' {
        $fixture = [NetworkTools.Dhcp.ServerTests.Fixture]::new()
        # The DHCPINFORM fixture uses a 309-byte UDP datagram when checksummed.
        $fixture.UdpChecksum = 0xb497
        $fixture.Exchange(8, 1, 2, 0, 0, 30, $false).Message | Should -Be 'DHCPACK'
        $fixture.UdpChecksum = 0xb496
        $fixture.Exchange(8, 1, 2, 0, 0, 30, $false) | Should -BeNullOrEmpty
        $fixture.UdpChecksum = 0
        $fixture.CorruptIpChecksum = $true
        $fixture.Exchange(8, 1, 2, 0, 0, 30, $false) | Should -BeNullOrEmpty
        $fixture.CorruptIpChecksum = $false
        $fixture.Exchange(8, 1, 2, 0, 0, 30, $false).Message | Should -Be 'DHCPACK'
    }

    It 'reports configured options omitted from a reply to fit the default message size' {
        $fixture = [NetworkTools.Dhcp.ServerTests.Fixture]::new($true)
        $offer = $fixture.Exchange(1, 4, 12, 101)
        $offer.Message | Should -Be 'DHCPOFFER'
        $offer.Options.Code | Should -Not -Contain 67
        $offer.Options.Code | Should -Not -Contain 224
        $offer.Detail | Should -Match '67, 224'
        ($fixture.Sent.Length - 14) | Should -BeLessOrEqual 576
    }

    It 'emits changed lease snapshots once and can restart the DHCP server after cancellation' {
        InModuleScope Network-Tools {
            $adapter = [pscustomobject]@{ Id = [guid]::NewGuid().ToString(); Name = 'fixture' }
            $adapter | Add-Member ScriptMethod GetIPProperties {
                [pscustomobject]@{
                    UnicastAddresses = @([pscustomobject]@{ Address = [ipaddress]'192.0.2.1'; PrefixLength = 24 })
                    GatewayAddresses = @()
                } | Add-Member ScriptMethod GetIPv4Properties { @{ Mtu = 1500; Index = 1 } } -PassThru
            }
            Mock Get-DhcpAdapters { $adapter }
            Mock Test-DhcpPacketPrivileges { $true }
            Mock New-DhcpServerEngine { $run.Fixture.Server }
            Mock Start-Sleep {
                $run.Tick++
                if ($run.Restart) { $run.Stop.Cancel(); return }
                switch ($run.Tick) {
                    1 { $run.Fixture.QueueRequest(1, 1, 42, 100) }
                    2 { $run.Fixture.QueueRequest(3, 1, 42, 100, 1); [Threading.Thread]::Sleep(1100) }
                    # Let an unchanged lease pass the one-second snapshot throttle.
                    3 { [Threading.Thread]::Sleep(1100) }
                    4 { $run.Stop.Cancel() }
                }
            }

            foreach ($restart in $false, $true) {
                $run = @{
                    Fixture = [NetworkTools.Dhcp.ServerTests.Fixture]::new($false, $false)
                    Stop = [Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds(20))
                    Tick = 0
                    Restart = $restart
                }
                try {
                    $events = @(Invoke-DhcpServer -InterfaceName fixture -PoolStart 192.0.2.100 -PoolEnd 192.0.2.101 `
                        -AsObject -LeaseSnapshot -StopToken $run.Stop.Token -ErrorAction Stop)
                    $events[0].Message | Should -BeExactly 'Listening'
                    $snapshots = @($events | Where-Object { $_.PSObject.TypeNames[0] -eq 'NetworkTools.DhcpServerSnapshot' })
                    if ($restart) {
                        $run.Tick | Should -Be 1
                        $snapshots.Count | Should -Be 1
                    } else {
                        $run.Tick | Should -Be 4
                        $snapshots.Count | Should -Be 2
                        $snapshots[1].Leases.Count | Should -Be 1
                        $snapshots[1].Leases[0].Address | Should -Be '192.0.2.100'
                    }
                    $snapshots[0].Leases.Count | Should -Be 0
                    $run.Fixture.DisposeCount | Should -Be 1
                } finally {
                    $run.Stop.Dispose()
                }
            }
        }
    }

    It 'rejects pools containing a known gateway or configured service address' {
        InModuleScope Network-Tools {
            Mock Get-DhcpAdapters {
                $adapter = [pscustomobject]@{ Id = 'fixture'; Name = 'fixture' }
                $adapter | Add-Member ScriptMethod GetIPProperties {
                    [pscustomobject]@{
                        UnicastAddresses = @([pscustomobject]@{ Address = [ipaddress]'192.0.2.1'; PrefixLength = 24 })
                        GatewayAddresses = @([pscustomobject]@{ Address = [ipaddress]'192.0.2.100' })
                    } | Add-Member ScriptMethod GetIPv4Properties { throw 'Pool validation passed.' } -PassThru
                }
                $adapter
            }
            { Invoke-DhcpServer -InterfaceName fixture -PoolStart 192.0.2.100 -PoolEnd 192.0.2.105 } |
                Should -Throw '*192.0.2.100*adapter gateway*'
            foreach ($service in 'DnsServer','NtpServer','NextServer','TftpServerName') {
                $options = @{ InterfaceName = 'fixture'; PoolStart = '192.0.2.110'; PoolEnd = '192.0.2.120'; $service = '192.0.2.115' }
                { Invoke-DhcpServer @options } | Should -Throw "*192.0.2.115*$service*"
            }
            foreach ($custom in '3 ipv4 192.0.2.115','6 ipv4 192.0.2.53,192.0.2.115','42 ipv4 192.0.2.115',
                '66 text 192.0.2.115','150 hex C0:00:02:73') {
                $code = ($custom -split ' ', 2)[0]
                { Invoke-DhcpServer -InterfaceName fixture -PoolStart 192.0.2.110 -PoolEnd 192.0.2.120 -CustomOptions $custom } |
                    Should -Throw "*192.0.2.115*DHCP option $code*"
            }
            { Invoke-DhcpServer -InterfaceName fixture -PoolStart 192.0.2.110 -PoolEnd 192.0.2.120 `
                    -TftpServerName boot.example -CustomOptions '150 ipv4 192.0.2.10' } | Should -Throw '*Pool validation passed.*'
        }
    }

    It 'encodes custom option values and rejects invalid input before opening the adapter' {
        InModuleScope Network-Tools {
            (ConvertTo-DhcpOptionData hex 'de:ad BE-ef' 'Option 224') -join ',' | Should -Be '222,173,190,239'
            (ConvertTo-DhcpOptionData ipv4 '192.0.2.10, 192.0.2.11' 'Option 150') -join ',' | Should -Be '192,0,2,10,192,0,2,11'
            (ConvertTo-DhcpOptionData uint32 '4294967295' 'Option 224') -join ',' | Should -Be '255,255,255,255'
            { ConvertTo-DhcpOptionData uint16 '65536' 'Option 224' } | Should -Throw '*16-bit*'
            { ConvertTo-DhcpOptionData text 'café' 'Option 224' } | Should -Throw '*ASCII*'
            { Invoke-DhcpServer -InterfaceName 'network-tools-no-such-interface' -PoolStart 192.0.2.10 -PoolEnd 192.0.2.11 } |
                Should -Throw '*matched 0*'
        }
    }
}

Describe 'Linux Ethernet integration' -Tag 'LinuxEthernet' -Skip:(!$IsLinux -or $env:NETWORK_TOOLS_TEST_LINUX_ETHERNET -ne '1') {
    It 'exchanges <Scenario> frames across a veth pair' -ForEach @(
        @{ Scenario = 'Discovery' }
        @{ Scenario = 'DHCP' }
    ) {
        $script = Join-Path $PSScriptRoot 'Test-LinuxEthernet.ps1'
        $pwsh = (Get-Process -Id $PID).Path
        $output = & sudo -n -- $pwsh -NoProfile -NonInteractive -File $script -Scenario $Scenario 2>&1
        if ($LASTEXITCODE -ne 0) {
            $details = $output -join [Environment]::NewLine
            throw "$Scenario Ethernet check failed with exit code $LASTEXITCODE.$([Environment]::NewLine)$details"
        }
    }
}

Describe 'Discovery listener' -Tag 'Discovery' {
    BeforeAll {
        $discoveryModule = Get-Module Network-Tools
        $namespace = & $discoveryModule { Initialize-DhcpClient }
        $wire = "$namespace.DiscoveryWire" -as [type]
        $pktmon = "$namespace.PktmonDiscoveryLink" -as [type]
        $udpType = "$namespace.DiscoveryDatagramSocket" -as [type]
        $dns = & $discoveryModule { Initialize-DnsClient }
        function Read-DiscoveryTestBytes([string]$Hex) {
            [byte[]]($Hex -split '\s+' | Where-Object { $_ } | ForEach-Object { [Convert]::ToByte($_,16) })
        }
        [byte[]]$lldpFrame = Read-DiscoveryTestBytes @'
01 80 c2 00 00 0e 02 01 02 03 04 05 88 cc 02 07 04 02 01 02 03 04 05
04 12 07 4e 65 74 77 6f 72 6b 54 6f 6f 6c 73 3a 65 74 68 30 06 02 00 2d
0a 09 74 65 73 74 2d 68 6f 73 74 0e 04 00 80 00 80 00 00
'@
        $cdpFrames = @{
            even = [byte[]](Read-DiscoveryTestBytes @'
01 00 0c cc cc cc 02 01 02 03 04 05 00 53 aa aa 03 00 00 0c 20 00 02 2d fa ce
00 01 00 08 65 76 65 6e 00 03 00 15 4e 65 74 77 6f 72 6b 54 6f 6f 6c 73 3a 65 74 68 30
00 04 00 08 00 00 00 10 00 05 00 11 4e 65 74 77 6f 72 6b 20 54 6f 6f 6c 73
00 06 00 11 4e 65 74 77 6f 72 6b 20 54 6f 6f 6c 73
'@)
            odd = [byte[]](Read-DiscoveryTestBytes @'
01 00 0c cc cc cc 02 01 02 03 04 05 00 52 aa aa 03 00 00 0c 20 00 02 2d 86 bb
00 01 00 07 6f 64 64 00 03 00 15 4e 65 74 77 6f 72 6b 54 6f 6f 6c 73 3a 65 74 68 30
00 04 00 08 00 00 00 10 00 05 00 11 4e 65 74 77 6f 72 6b 20 54 6f 6f 6c 73
00 06 00 11 4e 65 74 77 6f 72 6b 20 54 6f 6f 6c 73
'@)
        }
    }

    It 'decodes a tagged LLDP advertisement and its shutdown with the same identity' {
        $frame = $lldpFrame
        $tagged = [byte[]]($frame[0..11] + @(0x88,0xa8,0,25,0x81,0,0,42) + $frame[12..($frame.Length - 1)])
        $entry = $wire::ReadEthernet($tagged)
        $entry.Protocol | Should -Be 'LLDP'
        $entry.Name | Should -Be 'test-host'
        $entry.SourceMac | Should -Be '02:01:02:03:04:05'
        $entry.PortId | Should -Be 'NetworkTools:eth0'
        $entry.TtlSeconds | Should -Be 45
        $entry.Details['VlanTags'] | Should -Be '25, 42'
        $portVlan = [byte[]]($frame[0..($frame.Length - 3)] + @(0xfe,6,0,0x80,0xc2,1,0,37,0,0))
        $wire::ReadEthernet($portVlan).Details['PortVlanId'] | Should -Be '37'
        $shutdownFrame = [byte[]]($frame[0..45] + @(0,0,0))
        $shutdown = $wire::ReadEthernet($shutdownFrame)
        $shutdown.Summary | Should -Be 'Shutdown'
        $shutdown.PortId | Should -Be $entry.PortId
        $shutdown.Details['ChassisId'] | Should -Be $entry.Details['ChassisId']
        $tagged[23] = 0xff
        $wire::ReadEthernet($tagged) | Should -BeNullOrEmpty
    }

    It 'decodes CDP SNAP frames with a valid checksum for both payload parities' {
        foreach ($hostname in 'even','odd') {
            $frame = $cdpFrames[$hostname].Clone()
            $frame[0..5] | Should -Be @(1,0,12,204,204,204)
            $frame[14..21] | Should -Be @(170,170,3,0,0,12,32,0)
            $end = 14 + $frame[12] * 256 + $frame[13]
            $sum = 0
            for ($i = 22; $i -lt $end - 1; $i += 2) { $sum += $frame[$i] * 256 + $frame[$i + 1] }
            if (($end - 22) % 2) { $sum += $frame[$end - 1] }
            $sum % 65535 | Should -Be 0
            $entry = $wire::ReadEthernet($frame)
            $entry.Name | Should -Be $hostname
            $entry.PortId | Should -Be 'NetworkTools:eth0'
            $entry.TtlSeconds | Should -Be 45
            $frame[27] = 3
            $wire::ReadEthernet($frame) | Should -BeNullOrEmpty
        }
    }

    It 'marks discovery from the selected local adapter and preserves the Ethernet source when present' {
        & $discoveryModule {
            $local = @{ Mac = '02:01:02:03:04:05'; Addresses = [Collections.Generic.HashSet[string]]::new() }
            [void]$local.Addresses.Add('192.0.2.10')
            $message = [pscustomobject]@{ Protocol = 'MDNS'; Summary = 'Query'; Details = @{} }
            $datagram = @{ Source = [Net.IPEndPoint]::new([ipaddress]'192.0.2.10',5353); Destination = [ipaddress]'224.0.0.251' }
            $own = ConvertTo-DiscoveryObservation $message 'test' $datagram -LocalAdapter $local
            $own.IsLocal | Should -BeTrue
            $own.SourceMac | Should -Be $local.Mac
            $own.SourceMacOrigin | Should -Be 'LocalAdapter'
            $forwarded = ConvertTo-DiscoveryObservation $message 'test' $datagram -FrameMac '02:01:02:03:04:06' -LocalAdapter $local
            $forwarded.IsLocal | Should -BeFalse
            $forwarded.SourceMacOrigin | Should -Be 'Frame'
            $message = [pscustomobject]@{ Protocol = 'LLDP'; PortId = 'NetworkTools:test'; SourceMac = $local.Mac; Details = @{} }
            (ConvertTo-DiscoveryObservation $message 'test' -LocalAdapter $local).IsLocal | Should -BeTrue
        }
    }

    It 'marks captured discovery sources on the selected link' {
        & $discoveryModule {
            $local = @{ Addresses = [Collections.Generic.HashSet[string]]::new(); UnicastAddresses = @(
                @{ Address = [ipaddress]'192.0.2.5'; IPv4Mask = [ipaddress]'255.255.255.0'; PrefixLength = 24 }
                @{ Address = [ipaddress]'2001:db8::1'; PrefixLength = 65 }
            ) }
            foreach ($test in @(
                @{ Source = '192.0.2.10'; OnLink = $true }
                @{ Source = '192.0.2.255'; OnLink = $false }
                @{ Source = '198.51.100.10'; OnLink = $false }
                @{ Source = 'fe80::10'; OnLink = $true }
                @{ Source = '2001:db8::10'; OnLink = $true }
                @{ Source = '2001:db8:0:0:8000::10'; OnLink = $false }
                @{ Source = '192.0.2.10'; OnLink = $false; Ambiguous = $true }
            )) {
                $message = [pscustomobject]@{ Protocol = 'MDNS'; Summary = 'Query'; Details = @{} }
                $address = [ipaddress]$test.Source
                $datagram = @{
                    Source = [Net.IPEndPoint]::new($address,5353)
                    Destination = if ($address.AddressFamily -eq 'InterNetwork') { [ipaddress]'224.0.0.251' } else { [ipaddress]'ff02::fb' }
                }
                $observation = ConvertTo-DiscoveryObservation $message 'test' $datagram -LocalAdapter $local `
                    -FrameMac '02:01:02:03:04:06' -AmbiguousFrame:([bool]$test.Ambiguous)
                $observation.SourceMacOnLink | Should -Be $test.OnLink -Because $test.Source
            }
        }
    }

    It 'decodes DNS-SD compression and the mDNS cache-flush bit' {
        $bytes = Read-DiscoveryTestBytes @'
00 00 84 00 00 00 00 01 00 00 00 01
04 5f 69 70 70 04 5f 74 63 70 05 6c 6f 63 61 6c 00
00 0c 00 01 00 00 00 78 00 0a 07 50 72 69 6e 74 65 72 c0 0c
07 70 72 69 6e 74 65 72 05 6c 6f 63 61 6c 00
00 01 80 01 00 00 00 78 00 04 c0 00 02 0a
'@
        $entry = & $discoveryModule { param($data,$w,$d) Read-DiscoveryDatagram 'MDNS' @{ Bytes = $data } $w $d } $bytes $wire $dns
        $entry.Details.Records | Should -Be @(
            '_ipp._tcp.local. PTR printer._ipp._tcp.local. (TTL 120s)',
            'printer.local. A 192.0.2.10 (TTL 120s)'
        )
        & $discoveryModule { param($data,$w,$d) Read-DiscoveryDatagram 'MDNS' @{ Bytes = $data } $w $d } $bytes[0..20] $wire $dns |
            Should -BeNullOrEmpty
    }

    It 'separates SSDP and WS-Discovery messages and discards invalid input' {
        $ssdp = [Text.Encoding]::UTF8.GetBytes("NOTIFY * HTTP/1.1`r`nNT: upnp:rootdevice`r`nNTS: ssdp:alive`r`nLOCATION: http://192.0.2.1/device.xml`r`n`r`n")
        $entry = $wire::ReadSsdp($ssdp)
        $entry.Name | Should -Be 'upnp:rootdevice'
        $entry.Summary | Should -Be 'NOTIFY ssdp:alive'
        $entry.Details['LOCATION'] | Should -Be 'http://192.0.2.1/device.xml'
        $xml = '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><d:Hello xmlns:d="http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01"><d:Types>Printer</d:Types><d:Scopes>lab</d:Scopes><d:XAddrs>http://192.0.2.1/</d:XAddrs></d:Hello></s:Body></s:Envelope>'
        $entry = $wire::ReadWsd([Text.Encoding]::UTF8.GetBytes($xml))
        $entry.Summary | Should -Be 'Hello'
        $entry.Details['Types'] | Should -Be 'Printer'
        $entry.Details['Scopes'] | Should -Be 'lab'
        $wire::ReadWsd([Text.Encoding]::UTF8.GetBytes('<!DOCTYPE x [<!ENTITY y "example">]><x>&y;</x>')) | Should -BeNullOrEmpty
        $mfd = '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><d:Hello xmlns:d="http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01" xmlns:p="http://schemas.microsoft.com/windows/2006/08/wdp/print" xmlns:c="http://schemas.microsoft.com/windows/2006/08/wdp/scan"><d:Types>p:PrintDeviceType c:ScanDeviceType</d:Types></d:Hello></s:Body></s:Envelope>'
        $entry = $wire::ReadWsd([Text.Encoding]::UTF8.GetBytes($mfd))
        $entry.Details['PrintDevice'] | Should -Be 'true'
        $entry.Details['ScanDevice'] | Should -Be 'true'
    }

    It 'reads a UPnP NAS identity and restricts description URLs to the announcing host on the selected subnet' {
        & $discoveryModule {
            $source = [ipaddress]'192.0.2.10'
            $local = @{ Address = [ipaddress]'192.0.2.1'; IPv4Mask = [ipaddress]'255.255.255.0'; PrefixLength = 24 }
            (Get-DiscoverySsdpLocation 'http://192.0.2.10/root.xml' $source @($local)).AbsolutePath | Should -Be '/root.xml'
            Get-DiscoverySsdpLocation 'http://192.0.2.11/root.xml' $source @($local) | Should -BeNullOrEmpty
            Get-DiscoverySsdpLocation 'http://198.51.100.10/root.xml' ([ipaddress]'198.51.100.10') @($local) | Should -BeNullOrEmpty
            $xml = '<root xmlns="urn:schemas-upnp-org:device-1-0"><device><deviceType>urn:schemas-upnp-org:device:NAS:1</deviceType><manufacturer>Example Storage</manufacturer><modelName>NAS-100</modelName></device></root>'
            $result = ConvertFrom-DiscoverySsdpDescription $xml
            $result.DeviceType | Should -Be 'urn:schemas-upnp-org:device:NAS:1'
            $result.Manufacturer | Should -Be 'Example Storage'
            $result.ModelName | Should -Be 'NAS-100'
            { ConvertFrom-DiscoverySsdpDescription '<!DOCTYPE root><root/>' } | Should -Throw
        }
    }

    It 'decodes MikroTik advertisements and Ubiquiti queries and announcements' {
        $mndp = Read-DiscoveryTestBytes @'
00 00 00 0a 00 01 00 06 02 01 02 03 04 05 00 05 00 09 74 65 73 74 2d 68 6f 73 74
00 08 00 0d 4e 65 74 77 6f 72 6b 20 54 6f 6f 6c 73 00 10 00 04 65 74 68 30
00 11 00 04 c0 00 02 01
'@
        $entry = $wire::ReadVendorUdp('MNDP',$mndp)
        $entry.Name | Should -Be 'test-host'
        $entry.PortId | Should -Be 'eth0'
        $entry.Details['IPv4Address'] | Should -Be '192.0.2.1'
        $packet = Read-DiscoveryTestBytes '02 06 00 0e 01 00 06 02 01 02 03 04 05 0b 00 02 61 70'
        $entry = $wire::ReadVendorUdp('UBNT',$packet)
        $entry.Name | Should -Be 'ap'
        $entry.SourceMac | Should -Be '02:01:02:03:04:05'
        $wire::ReadVendorUdp('UBNT',[byte[]](2,8,0,0)).Summary | Should -Be 'Query'
        $packet[6] = 7
        $wire::ReadVendorUdp('UBNT',$packet) | Should -BeNullOrEmpty
        foreach ($version in 1,2) {
            [byte[]]$reply = Read-DiscoveryTestBytes @'
02 09 00 32 01 00 06 02 01 02 03 04 05 02 00 0a 02 01 02 03 04 05 c0 00 02 0a
0b 00 09 74 65 73 74 2d 68 6f 73 74 0c 00 0d 4e 65 74 77 6f 72 6b 20 54 6f 6f 6c 73
'@
            if ($version -eq 1) { $reply[0] = 1; $reply[1] = 0 }
            $advertisement = $wire::ReadVendorUdp('UBNT',$reply)
            $advertisement.Summary | Should -Be 'Advertisement'
            $advertisement.Name | Should -Be 'test-host'
            $advertisement.SourceMac | Should -Be '02:01:02:03:04:05'
            $advertisement.Details['IPv4Addresses'] | Should -Be '192.0.2.10'
            $advertisement.Details['Platform'] | Should -Be 'Network Tools'
            $advertisement.Details['Command'] | Should -Be $(if ($version -eq 1) { '0' } else { '9' })
        }
    }

    It 'decodes OSPFv2 and OSPFv3 Hellos with matching lengths and skips other packet types' {
        $v2 = Read-DiscoveryTestBytes @'
02 01 00 30 c0 00 02 01 00 00 00 01 00 00 00 00 00 00 00 00 00 00 00 00
ff ff ff 00 00 0a 02 01 00 00 00 28 c0 00 02 01 00 00 00 00 c0 00 02 02
'@
        $v3 = Read-DiscoveryTestBytes @'
03 01 00 28 c0 00 02 01 00 00 00 01 00 00 42 00
00 00 00 07 01 00 00 13 00 0a 00 28 c0 00 02 01 00 00 00 00 c0 00 02 02
'@
        foreach ($hello in @($wire::ReadOspfHello($v2,$false), $wire::ReadOspfHello($v3,$true))) {
            $hello.Protocol | Should -Be 'OSPF'
            $hello.Summary | Should -Be 'Hello'
            $hello.Name | Should -Be '192.0.2.1'
            $hello.TtlSeconds | Should -Be 40
            $hello.Details['AreaId'] | Should -Be '0.0.0.1'
            $hello.Details['HelloIntervalSeconds'] | Should -Be '10'
            $hello.Details['NeighborRouterIds'] | Should -Be '192.0.2.2'
        }
        $wire::ReadOspfHello($v2,$false).Details['NetworkMask'] | Should -Be '255.255.255.0'
        $wire::ReadOspfHello($v3,$true).Details['InstanceId'] | Should -Be '66'
        $wire::ReadOspfHello($v3,$true).Details['InterfaceId'] | Should -Be '7'
        $headers = Read-DiscoveryTestBytes '01 00 5e 00 00 05 02 01 02 03 04 05 81 00 00 25 08 00 45 00 00 44 00 00 00 00 01 59 00 00 c0 00 02 01 e0 00 00 05'
        [byte[]]$ospfFrame = $headers + $v2
        $frame = $wire::ReadEthernet($ospfFrame)
        $frame.SourceAddress.ToString() | Should -Be '192.0.2.1'
        $frame.DestinationAddress.ToString() | Should -Be '224.0.0.5'
        $frame.Details['VlanTags'] | Should -Be '37'
        $frame.Details['AreaId'] | Should -Be '0.0.0.1'
        $constructor = $pktmon.GetConstructor([Reflection.BindingFlags]'Instance, NonPublic', $null, [type[]]@([bool],[bool],[int[]],[bool]), $null)
        $ospfOnly = $constructor.Invoke(@($false, $true, [int[]]@(), $false))
        Send-PktmonTestFrame $ospfOnly $lldpFrame 1
        Send-PktmonTestFrame $ospfOnly $ospfFrame 1
        $wire::ReadEthernet($ospfOnly.Receive()).Protocol | Should -Be 'OSPF'
        $topologyOnly = $constructor.Invoke(@($true, $false, [int[]]@(), $false))
        Send-PktmonTestFrame $topologyOnly $ospfFrame 1
        $topologyOnly.Receive() | Should -BeNullOrEmpty
        $wire::ReadOspfHello($v2,$true) | Should -BeNullOrEmpty
        $wire::ReadOspfHello($v3[0..38],$true) | Should -BeNullOrEmpty
        $v3[1] = 2
        $wire::ReadOspfHello($v3,$true) | Should -BeNullOrEmpty
    }

    It 'accepts MikroTik advertisements with nonzero header bytes and valid TLVs' {
        $packet = Read-DiscoveryTestBytes 'bf 6e 00 00 00 01 00 06 02 01 02 03 04 05 00 05 00 04 74 65 73 74'
        $entry = $wire::ReadVendorUdp('MNDP',$packet)
        $entry.Name | Should -Be 'test'
        $entry.SourceMac | Should -Be '02:01:02:03:04:05'
        $wire::ReadVendorUdp('MNDP',$packet[0..19]) | Should -BeNullOrEmpty
        $wire::ReadVendorUdp('MNDP',[byte[]](0,0,0,0)) | Should -BeNullOrEmpty
    }

    It 'retains separate discovery evidence for address advertisements and queries' {
        $evidence = & $discoveryModule {
            $entries = [Collections.Specialized.OrderedDictionary]::new()
            $record = @{
                Time = 1; InterfaceName = 'test'; Protocol = 'MDNS'; Source = '192.0.2.1'
                Summary = 'Response'; Details = @{ Records = @('host.local. A 192.0.2.1 (TTL 120s)') }
            }
            Add-DiscoveryEvidence $entries $record
            $query = $record.Clone()
            $query.Time = 2
            $query.Summary = 'Query: Question A host.local.'
            Add-DiscoveryEvidence $entries $query
            $updated = $record.Clone()
            $updated.Time = 3
            Add-DiscoveryEvidence $entries $updated
            @($entries.Values)
        }
        $evidence.Time | Should -Be @(3,2)
    }

    It 'constructs discovery requests for the active protocols' {
        & $discoveryModule {
            $ipv4 = [Net.IPEndPoint]::new([ipaddress]'239.255.255.250',1900)
            $mndp = @(New-DiscoveryProbePayload MNDP $ipv4)
            $mndp.Count | Should -Be 1
            $mndp[0] | Should -Be @(0,0,0,0)
            $ubnt = @(New-DiscoveryProbePayload UBNT $ipv4)
            $ubnt.Count | Should -Be 2
            $ubnt[1] | Should -Be @(2,8,0,0)
            $ssdp = @(New-DiscoveryProbePayload SSDP $ipv4)
            [Text.Encoding]::ASCII.GetString($ssdp[0]) | Should -Match 'HOST: 239\.255\.255\.250:1900\r\n'
            [Text.Encoding]::ASCII.GetString($ssdp[1]) | Should -Match 'ST: roku:ecp\r\n\r\n$'
            $service = '_airplay._tcp.local.'
            $dnsType = Initialize-DnsClient
            $mdns = @(New-DiscoveryProbePayload MDNS $ipv4 $dnsType $service)
            $dnsType::DecodeDiscoveryDns($mdns[0]) | Should -Be "Question PTR $service"
            foreach ($packet in @(New-DiscoveryProbePayload WSD $ipv4)) {
                $xml = [xml][Text.Encoding]::UTF8.GetString($packet)
                $xml.SelectSingleNode("//*[local-name()='Probe']").LocalName | Should -Be 'Probe'
            }
            $probe = @(New-DiscoveryProbePayload WSD $ipv4)[1]
            $wireType = "$(Initialize-DhcpClient).DiscoveryWire" -as [type]
            $wireType::ReadWsd($probe).Details['NetworkRole'] | Should -Be 'Computer'
        }
    }

    It 'receives unicast discovery replies on the interface-bound probe socket' {
        $responder = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([ipaddress]::Loopback,0))
        $responder.Client.ReceiveTimeout = 2000
        $probe = $null
        try {
            $index = [Net.NetworkInformation.NetworkInterface]::LoopbackInterfaceIndex
            $probe = $udpType::new('InterNetwork',0,$null,$index,[ipaddress]::Loopback)
            $probe.SendProbe([byte[]](1,0,0,0),$responder.Client.LocalEndPoint)
            $sender = [Net.IPEndPoint]::new([ipaddress]::Any,0)
            $responder.Receive([ref]$sender) | Should -Be @(1,0,0,0)
            $sender.Port | Should -Be $probe.LocalPort
            [void]$responder.Send([byte[]](2,9,0,0),4,$sender)
            $deadline = [datetime]::UtcNow.AddSeconds(2)
            do {
                $reply = $probe.Receive()
                if (!$reply) { Start-Sleep -Milliseconds 15 }
            } while (!$reply -and [datetime]::UtcNow -lt $deadline)
            $reply.Bytes | Should -Be @(2,9,0,0)
        } finally {
            $responder.Dispose()
            if ($probe) { $probe.Dispose() }
        }
    }

    It 'rejects unknown signature schemas and match fields and reads the bundled catalog offline' {
        & $discoveryModule {
            $catalog = Get-DiscoverySignatureCatalog
            $catalog.schemaVersion | Should -Be 1
            $catalog.rules.label | Should -Contain 'Roku Streambar'
            $catalog.rules.label | Should -Contain 'uHoo'
            $catalog.services.type | Should -Contain '_airplay._tcp.local.'
            $catalog.schemaVersion = 2
            ConvertFrom-DiscoverySignatureCatalog (ConvertTo-Json $catalog -Depth 8) | Should -BeNullOrEmpty
            $catalog.schemaVersion = 1
            $catalog.rules[0].all[0].field = 'arbitraryField'
            ConvertFrom-DiscoverySignatureCatalog (ConvertTo-Json $catalog -Depth 8) | Should -BeNullOrEmpty
        }
    }

    It 'keeps the last compatible discovery catalog after an incompatible refresh' {
        $savedPath = $env:NETWORK_TOOLS_CACHE_DIR
        $savedUpdate = $env:NETWORK_TOOLS_NO_AUTO_UPDATE
        $savedTtl = $env:NETWORK_TOOLS_UPDATE_TTL_DAYS
        $env:NETWORK_TOOLS_CACHE_DIR = Join-Path $TestDrive 'discovery-catalog'
        $env:NETWORK_TOOLS_NO_AUTO_UPDATE = '0'
        $env:NETWORK_TOOLS_UPDATE_TTL_DAYS = '0'
        try {
            Mock Invoke-DnsTxtProviderFetch -ModuleName Network-Tools {
                '{"schemaVersion":1,"updated":"2027-01-01","rules":[],"services":[{"type":"_test._tcp.local.","label":"Test service"}]}'
            }
            $first = & $discoveryModule { Get-DiscoverySignatureCatalog }
            $first.services.label | Should -Be 'Test service'
            $cachePath = Join-Path $env:NETWORK_TOOLS_CACHE_DIR 'discovery-signatures.v1.json'
            Test-Path -LiteralPath $cachePath | Should -BeTrue
            [IO.File]::SetLastWriteTimeUtc("$cachePath.attempt", [datetime]::UtcNow.AddHours(-2))
            Mock Invoke-DnsTxtProviderFetch -ModuleName Network-Tools {
                '{"schemaVersion":2,"updated":"2027-01-02","rules":[],"services":[]}'
            }
            $second = & $discoveryModule { Get-DiscoverySignatureCatalog }
            $second.services.label | Should -Be 'Test service'
            (Get-Content -LiteralPath $cachePath -Raw | ConvertFrom-Json).schemaVersion | Should -Be 1
        } finally {
            $env:NETWORK_TOOLS_CACHE_DIR = $savedPath
            $env:NETWORK_TOOLS_NO_AUTO_UPDATE = $savedUpdate
            $env:NETWORK_TOOLS_UPDATE_TTL_DAYS = $savedTtl
        }
    }

    It 'receives an IPv4 UDP datagram on the selected interface and releases the port' {
        $sender = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([ipaddress]::Loopback,0))
        $probe = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([ipaddress]::Loopback,0))
        $port = $probe.Client.LocalEndPoint.Port
        $probe.Dispose()
        try {
            $index = [Net.NetworkInformation.NetworkInterface]::LoopbackInterfaceIndex
            $receiver = $udpType::new('InterNetwork',$port,$null,$index)
            $target = [Net.IPEndPoint]::new([ipaddress]::Loopback,$port)
            [void]$sender.Send([byte[]](1,2,3),3,$target)
            $deadline = [datetime]::UtcNow.AddSeconds(2)
            do {
                $entry = $receiver.Receive()
                if (!$entry) { Start-Sleep -Milliseconds 15 }
            } while (!$entry -and [datetime]::UtcNow -lt $deadline)
            $entry.Source.Port | Should -Be $sender.Client.LocalEndPoint.Port
            $entry.Destination | Should -Be ([ipaddress]::Loopback)
            $entry.Bytes | Should -Be @(1,2,3)
        } finally {
            $sender.Dispose()
            if ($receiver) { $receiver.Dispose() }
        }
        $probe = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([ipaddress]::Loopback,$port))
        $probe.Dispose()
    }

    It 'correlates tagged IPv4 and scoped IPv6 Packet Monitor frames with UDP sockets' {
        $datagramType = "$namespace.DiscoveryDatagram" -as [type]
        $constructor = $pktmon.GetConstructor([Reflection.BindingFlags]'Instance, NonPublic', $null, [type[]]@([bool],[bool],[int[]],[bool]), $null)
        $link = $constructor.Invoke(@($true, $false, [int[]]@(49152,5353), $false))
        foreach ($fixture in @(
            @{
                Source = '192.0.2.10'
                Destination = '224.0.0.251'
                Port = 5353
                VlanTags = '24'
                Frame = '01 00 5e 00 00 fb 00 50 56 11 22 33 81 00 00 18 08 00 45 00 00 20 00 00 00 00 01 11 00 00 c0 00 02 0a e0 00 00 fb 14 e9 14 e9 00 0c 00 00 01 02 03 04'
            }
            @{
                Source = 'fe80::1234%17'
                Destination = 'fe80::abcd%17'
                Port = 49152
                Frame = '02 00 00 00 00 01 00 50 56 11 22 33 86 dd 60 00 00 00 00 0c 11 ff fe 80 00 00 00 00 00 00 00 00 00 00 00 00 12 34 fe 80 00 00 00 00 00 00 00 00 00 00 00 00 ab cd 14 e9 c0 00 00 0c 00 00 01 02 03 04'
            }
        )) {
            $frame = Read-DiscoveryTestBytes $fixture.Frame
            $packet = $datagramType::new()
            $packet.Source = [Net.IPEndPoint]::new([ipaddress]$fixture.Source,5353)
            $packet.Destination = [ipaddress]$fixture.Destination
            $packet.DestinationPort = $fixture.Port
            $packet.Bytes = [byte[]](1,2,3,4)
            Send-PktmonTestFrame $link $lldpFrame 1
            Send-PktmonTestFrame $link $frame 1
            $wire::ReadEthernet($link.Receive()).Protocol | Should -Be 'LLDP'
            $link.Receive() | Should -BeNullOrEmpty
            $metadata = $wire::ReadUdpFrameSource($link.ReceiveUdp())
            $metadata.Mac | Should -Be '00:50:56:11:22:33'
            $metadata.VlanTags | Should -Be $fixture.VlanTags
            $metadata.Key | Should -Be ($wire::DatagramKey($packet))
            $packet.Destination = $packet.Source.Address
            $metadata.Key | Should -Not -Be ($wire::DatagramKey($packet))
            $packet.Destination = [ipaddress]$fixture.Destination
            $packet.DestinationPort = 5355
            $metadata.Key | Should -Not -Be ($wire::DatagramKey($packet))
            $wire::ReadUdpFrameSource($frame[0..($frame.Length-2)]) | Should -BeNullOrEmpty
            $unmatched = $frame.Clone()
            $unmatched[$unmatched.Length - 10] = 0
            Send-PktmonTestFrame $link $unmatched 1
            $link.ReceiveUdp() | Should -BeNullOrEmpty

            $header = [byte[]]::new(24)
            $header[0] = 8
            $header[1] = 2
            [Array]::Copy($frame, 0, $header, 4, 6)
            [Array]::Copy($frame, 6, $header, 16, 6)
            [byte[]]$wifi = $header + @(0xaa,0xaa,3,0,0,0) + $frame[12..($frame.Length-1)]
            Send-PktmonTestFrame $link $wifi 2
            $fromWifi = $wire::ReadUdpFrameSource($link.ReceiveUdp())
            $fromWifi.Key | Should -Be $metadata.Key
            $fromWifi.Mac | Should -Be $metadata.Mac
            $fromWifi.VlanTags | Should -Be $metadata.VlanTags
        }
    }

    It 'labels hardware addresses from the bundled OUI table and skips local addresses' {
        & $discoveryModule {
            $memo = @{}
            Get-DiscoveryMacVendor '00:50:56:11:22:33' $memo | Should -Match 'VMware'
            Get-DiscoveryMacVendor '02:50:56:11:22:33' $memo | Should -BeNullOrEmpty
            $memo.Count | Should -Be 1
        }
    }

    It 'returns with a warning when the requested Windows Ethernet protocols are unavailable' -Skip:(!$IsWindows) {
        InModuleScope Network-Tools {
            Mock Get-DhcpAdapter { @{ Name = 'fixture' } }
            Mock Test-DhcpPacketPrivileges { $false }
            Invoke-DiscoveryListener -Protocol CDP,LLDP -Probe:$false -DurationSeconds 1 3>&1 |
                Should -Match 'Packet Monitor'
        }
    }

    It 'decodes CDP and LLDP from Packet Monitor Wi-Fi data frames' {
        $constructor = $pktmon.GetConstructor([Reflection.BindingFlags]'Instance, NonPublic', $null, [type[]]@([bool],[bool],[int[]],[bool]), $null)
        $link = $constructor.Invoke(@($true, $false, [int[]]@(), $false))
        foreach ($protocol in 'LLDP','CDP') {
            $ethernet = if ($protocol -eq 'LLDP') { $lldpFrame } else { $cdpFrames.even }
            $header = [byte[]]::new(24)
            $header[0] = 8
            $header[1] = 1
            [Array]::Copy($ethernet,0,$header,16,6)
            [Array]::Copy($ethernet,6,$header,10,6)
            $body = $ethernet[14..($ethernet.Length-1)]
            if ($protocol -eq 'LLDP') { $body = @(0xaa,0xaa,3,0,0,0,0x88,0xcc) + $body }
            [byte[]]$wifi = $header + $body
            Send-PktmonTestFrame $link $wifi 2
            $decoded = $wire::ReadEthernet($link.Receive())
            $decoded.Protocol | Should -Be $protocol
            $decoded.SourceMac | Should -Be '02:01:02:03:04:05'
            $decoded.Name | Should -Be $(if ($protocol -eq 'LLDP') { 'test-host' } else { 'even' })
            Send-PktmonTestFrame $link $wifi[0..30] 2
            $link.Receive() | Should -BeNullOrEmpty
        }
    }

    It 'pages a device history past the old live buffer and skips unrelated packets' {
        & $discoveryModule {
            $archive = [Collections.Generic.Queue[object]]::new()
            foreach ($number in 1..2250) {
                $archive.Enqueue(@{ PacketNumber = $number; HistorySource = if ($number % 2) { 'device' } else { 'other' } })
            }
            $before = [long]::MaxValue
            $packets = [Collections.Generic.List[int]]::new()
            do {
                $page = Get-DiscoverySightingsPage $archive @('device') $before
                $page.rows.Count | Should -BeLessOrEqual 100
                foreach ($row in $page.rows) { $packets.Add($row.PacketNumber) }
                $before = $page.next
            } while ($before)
            $packets.Count | Should -Be 1125
            $packets.ToArray() | Should -Be @(2249..1 | Where-Object { $_ % 2 })
        }
    }
}

Describe 'Expanded discovery receiver' -Tag 'Discovery' {
    BeforeAll {
        $discoveryModule = Get-Module Network-Tools
        $namespace = & $discoveryModule { Initialize-DhcpClient }
        $wire = "$namespace.DiscoveryWire" -as [type]
        $pktmon = "$namespace.PktmonDiscoveryLink" -as [type]
        $constructor = $pktmon.GetConstructor([Reflection.BindingFlags]'Instance, NonPublic', $null, [type[]]@([bool],[bool],[int[]],[bool]), $null)
        $packetMonitor = $constructor.Invoke(@($true, $false, [int[]]@(), $false))
        function Read-DiscoveryFixtureBytes([string]$Value) {
            [byte[]]@([regex]::Matches($Value, '[a-fA-F0-9]{2}') | ForEach-Object { [Convert]::ToByte($_.Value, 16) })
        }
    }

    It 'decodes <name> and handles every truncated prefix' -ForEach @(
        Get-Content -Raw (Join-Path $PSScriptRoot 'fixtures/discovery-receiver.json') | ConvertFrom-Json -AsHashtable
    ) {
        [byte[]]$bytes = Read-DiscoveryFixtureBytes $hex
        $entry = if ($path -eq 'Ethernet') { $wire::ReadEthernet($bytes) }
            else { $wire::ReadService($protocol, $bytes, $port) }
        $entry | Should -Not -BeNullOrEmpty
        $entry.Protocol | Should -BeExactly $protocol
        $entry.Details[$field] | Should -BeExactly $value
        [bool]$entry.ClaimId | Should -Be ([bool]$claim)
        if ($protocol -eq 'GVCP') {
            $entry.IdentityMac | Should -Be '02:01:02:03:04:05'
            $entry.IdentityAddresses | Should -Be '192.0.2.42'
        }
        if ($summary) { $entry.Summary | Should -BeExactly $summary }
        if ($protocol -eq 'DOIP') { $entry.Details.Keys | Should -Not -Contain 'VIN' }
        if ($path -eq 'Ethernet') {
            Send-PktmonTestFrame $packetMonitor $bytes 1
            $wire::ReadEthernet($packetMonitor.Receive()).Protocol | Should -BeExactly $protocol
        }

        for ($length = 0; $length -lt $bytes.Length; $length++) {
            $prefix = [byte[]]::new($length)
            [Array]::Copy($bytes, $prefix, $length)
            if ($path -eq 'Ethernet') { $null = $wire::ReadEthernet($prefix) }
            else { $null = $wire::ReadService($protocol, $prefix, $port) }
        }
    }

    It 'preserves VLAN-scoped virtual identity without replacing the physical or frame source' {
        $address = '4500002000000000FF700000C000020AE0000012312A640100640000C000022A'
        [byte[]]$frame = Read-DiscoveryFixtureBytes ('01005E00001200005E00012A810000250800' + $address)
        & $discoveryModule {
            param ([byte[]]$frame)
            $wire = "$(Initialize-DhcpClient).DiscoveryWire" -as [type]
            $observation = ConvertTo-DiscoveryObservation ($wire::ReadEthernet($frame)) 'test'
            $observation.Source | Should -Be '192.0.2.10'
            $observation.SourceMac | Should -Be '00:00:5E:00:01:2A'
            $observation.SourceMacOrigin | Should -Be 'Frame'
            $observation.IdentityAddresses | Should -Be '192.0.2.42'
            $observation.Details['VlanTags'] | Should -Be '37'
            $history = [Collections.Specialized.OrderedDictionary]::new()
            Add-DiscoveryEvidence $history $observation
            $other = $observation.PSObject.Copy()
            $other.Source = '192.0.2.11'
            Add-DiscoveryEvidence $history $other
            $history.Count | Should -Be 1
            $history[0].Source | Should -Be '192.0.2.11'
            $frame[15] = 38
            $differentVlan = ConvertTo-DiscoveryObservation ($wire::ReadEthernet($frame)) 'test'
            Add-DiscoveryEvidence $history $differentVlan
            $history.Count | Should -Be 2
        } $frame
    }

    It 'retains discovery subjects from the same sender and separates tagged evidence' {
        & $discoveryModule {
            $evidence = [Collections.Specialized.OrderedDictionary]::new()
            foreach ($subject in 'uuid:00112233-4455-6677-8899-aabbccddeeff','uuid:10112233-4455-6677-8899-aabbccddeeff') {
                $message = [pscustomobject]@{ Protocol = 'SSDP'; Summary = 'Response'; Details = @{ USN = $subject } }
                $observation = ConvertTo-DiscoveryObservation $message 'test' -FrameMac '02:01:02:03:04:05' -VlanTags 24
                Add-DiscoveryEvidence $evidence $observation
            }
            $evidence.Count | Should -Be 2
            $other = ConvertTo-DiscoveryObservation $message 'test' -FrameMac '02:01:02:03:04:05' -VlanTags 25
            Add-DiscoveryEvidence $evidence $other
            $evidence.Count | Should -Be 3
        }
    }

    It 'correlates ARP request and reply frames from the same host without merging proxy ARP claims' {
        $arpRequestHex = 'FFFFFFFFFFFF' + '00005E005301' + '0806' +
            '0001080006040001' + '00005E005301' + 'C000020A' + '000000000000' + 'C0000201'
        $arpReplyHex = '00005E005302' + '00005E005301' + '0806' +
            '0001080006040002' + '00005E005301' + 'C000020A' + '00005E005302' + 'C0000201'
        $proxyReplyHex = '00005E005302' + '00005E005301' + '0806' +
            '0001080006040002' + '00005E005301' + 'C0000263' + '00005E005302' + 'C0000201'

        [byte[]]$reqBytes = Read-DiscoveryFixtureBytes $arpRequestHex
        [byte[]]$repBytes = Read-DiscoveryFixtureBytes $arpReplyHex
        [byte[]]$proxyBytes = Read-DiscoveryFixtureBytes $proxyReplyHex

        $payload = & $discoveryModule {
            param ([byte[]]$Req, [byte[]]$Rep, [byte[]]$Proxy)
            $wireType = "$(Initialize-DhcpClient).DiscoveryWire" -as [type]
            $vendorMemo = @{ '00:00:5E:00:53:01' = 'Example Registry' }
            $baseTime = [datetime]::UtcNow
            $reqObs = ConvertTo-DiscoveryObservation ($wireType::ReadEthernet($Req)) 'Ethernet' -VendorMemo $vendorMemo
            $repObs = ConvertTo-DiscoveryObservation ($wireType::ReadEthernet($Rep)) 'Ethernet' -VendorMemo $vendorMemo
            $proxyObs = ConvertTo-DiscoveryObservation ($wireType::ReadEthernet($Proxy)) 'Ethernet' -VendorMemo $vendorMemo
            $reqObs.Time = $baseTime.AddSeconds(-10)
            $repObs.Time = $baseTime.AddSeconds(-56)
            $proxyObs.Time = $baseTime.AddSeconds(-5)
            $reqObs | Add-Member -NotePropertyName HistorySource -NotePropertyValue 'arp-req' -Force
            $repObs | Add-Member -NotePropertyName HistorySource -NotePropertyValue 'arp-rep' -Force
            $proxyObs | Add-Member -NotePropertyName HistorySource -NotePropertyValue 'arp-proxy' -Force

            $reqObs.ClaimId | Should -BeNullOrEmpty
            $repObs.ClaimId | Should -Not -BeNullOrEmpty
            $proxyObs.ClaimId | Should -Not -BeNullOrEmpty

            $evidence = [Collections.Specialized.OrderedDictionary]::new()
            Add-DiscoveryEvidence $evidence $reqObs
            Add-DiscoveryEvidence $evidence $repObs
            $evidence.Count | Should -Be 2

            @{
                pair  = @($evidence.Values)
                all   = @($reqObs, $repObs, $proxyObs)
            } | ConvertTo-Json -Depth 8 -Compress
        } $reqBytes $repBytes $proxyBytes

        $discoveryJsPath = Join-Path $PSScriptRoot '../web/discovery.js'
        $script = @'
const { readFileSync } = require('node:fs');
const { runInNewContext } = require('node:vm');
const model = { URL };
runInNewContext(readFileSync(process.argv[1], 'utf8'), model);
const input = JSON.parse(readFileSync(0, 'utf8'));
const now = Date.now();
const fwd = model.discoveryInventory(input.pair, input.pair, {}, 60, now).groups;
const rev = model.discoveryInventory([...input.pair].reverse(), [...input.pair].reverse(), {}, 60, now).groups;
const withProxy = model.discoveryInventory(input.all, input.all, {}, 60, now).groups;
const summarize = groups => groups.map(g => ({
    mac: g.mac,
    macVendor: g.macVendor ?? null,
    claim: g.claim,
    addresses: [...g.addresses],
    protocols: [...g.protocols].sort(),
    historySources: [...g.historySources].sort(),
    first: g.first,
    last: g.last
}));
console.log(JSON.stringify({ fwd: summarize(fwd), rev: summarize(rev), withProxy: summarize(withProxy) }));
'@
        $resultJson = $payload | & node -e $script $discoveryJsPath
        $LASTEXITCODE | Should -Be 0
        $result = $resultJson | ConvertFrom-Json

        foreach ($groups in @($result.fwd, $result.rev)) {
            $groups.Count | Should -Be 1
            $groups[0].mac | Should -Be '00:00:5e:00:53:01'
            $groups[0].macVendor | Should -Be 'Example Registry'
            $groups[0].claim | Should -BeFalse
            $groups[0].addresses | Should -Be @('192.0.2.10')
            $groups[0].protocols | Should -Be @('ARP')
            $groups[0].historySources | Should -Be @('arp-rep', 'arp-req')
        }

        $result.withProxy.Count | Should -Be 2
        $hostGroup = $result.withProxy | Where-Object { -not $_.claim }
        $proxyGroup = $result.withProxy | Where-Object { $_.claim }
        $hostGroup.addresses | Should -Be @('192.0.2.10')
        $proxyGroup.addresses | Should -Be @('192.0.2.99')
        $proxyGroup.macVendor | Should -Be 'Example Registry'
    }

    It 'keeps quiet IP-only sightings and claims within the interface and VLAN that owns them' {
        function New-DiscoveryTestArpFrame([string]$SenderMac, [string]$SenderIp, [int]$Operation, [string]$Vlan = '') {
            $sender = ($SenderMac -replace ':', '')
            $ip = (@(([ipaddress]$SenderIp).GetAddressBytes()) | ForEach-Object { $_.ToString('X2') }) -join ''
            $destination = if ($Operation -eq 1) { 'FFFFFFFFFFFF' } else { '00005E005302' }
            $targetMac = if ($Operation -eq 1) { '000000000000' } else { '00005E005302' }
            $tag = if ($Vlan) { '8100' + ([int]$Vlan).ToString('X4') } else { '' }
            $destination + $sender + $tag + '0806' + '000108000604' + $Operation.ToString('X4') +
                $sender + $ip + $targetMac + 'C0000201'
        }
        $frames = [ordered]@{
            Owner        = New-DiscoveryTestArpFrame '00:00:5E:00:53:03' '203.0.113.30' 1
            OtherOwner   = New-DiscoveryTestArpFrame '00:00:5E:00:53:04' '203.0.113.30' 1
            OwnerVlan20  = New-DiscoveryTestArpFrame '00:00:5E:00:53:03' '203.0.113.30' 1 '20'
            Host         = New-DiscoveryTestArpFrame '00:00:5E:00:53:01' '192.0.2.10' 1
            Reply        = New-DiscoveryTestArpFrame '00:00:5E:00:53:01' '192.0.2.10' 2
            ReplyVlan20  = New-DiscoveryTestArpFrame '00:00:5E:00:53:01' '192.0.2.10' 2 '20'
            ProxyReply   = New-DiscoveryTestArpFrame '00:00:5E:00:53:01' '192.0.2.99' 2
            NdpOwner     = '3333FF000001' + '00005E005301' + '86DD' + '60000000' + '0020' + '3AFF' +
                '20010DB8000000000000000000000010' + 'FF0200000000000000000001FF000001' +
                '8700' + '0000' + '00000000' + '20010DB8000000000000000000000001' + '0101' + '00005E005301'
            NdpClaim     = '3333FF000001' + '00005E005301' + '86DD' + '60000000' + '0018' + '3AFF' +
                '20010DB8000000000000000000000010' + 'FF0200000000000000000001FF000001' +
                '8800' + '0000' + '60000000' + '20010DB8000000000000000000000010'
            Vrrp         = '01005E000012' + '00005E005301' + '0800' + '45000020' + '0000' + '0000' + 'FF' + '70' + '0000' +
                'C000020A' + 'E0000012' + '31' + '2A' + '64' + '01' + '0064' + '0000' + 'C000020A'
            Carp         = '01005E000012' + '00005E005301' + '0800' + '45000038' + '0000' + '0000' + 'FF' + '70' + '0000' +
                'C000020A' + 'E0000012' + '212A0A070001000000000000000000000000000000000000000000000000000000000000'
        }
        $udp = [ordered]@{
            Hsrp = '00' + '00' + '10' + '03' + '0A' + '64' + '2A' + '00' + '00000000' + '00000000' + 'C000020A'
            Glbp = '01' + '00' + '00' + '2A' + '0000' + '00005E005301' + '01' + '1C' + '00' + '10' + '00' + '64' +
                '0000' + '0000' + '0BB8' + '0000' + '2710' + '00000000' + '0000' + '01' + '04' + 'C000020A'
        }
        $frameBytes = @{}
        foreach ($name in $frames.Keys) { $frameBytes[$name] = [byte[]](Read-DiscoveryFixtureBytes $frames[$name]) }
        foreach ($name in $udp.Keys) { $frameBytes[$name] = [byte[]](Read-DiscoveryFixtureBytes $udp[$name]) }

        $payload = & $discoveryModule {
            param ([hashtable]$Bytes)
            $wireType = "$(Initialize-DhcpClient).DiscoveryWire" -as [type]
            $baseTime = [datetime]::UtcNow
            $observations = [ordered]@{}
            function Add-TestObservation([string]$Name, $Message, [string]$InterfaceName, $Datagram, [string]$FrameMac, [int]$Age) {
                $observation = ConvertTo-DiscoveryObservation $Message $InterfaceName $Datagram $null $FrameMac
                $observation.Time = $baseTime.AddSeconds($Age)
                $observation | Add-Member -NotePropertyName HistorySource -NotePropertyValue $Name -Force
                $observations[$Name] = $observation
            }
            foreach ($name in 'Owner', 'OtherOwner', 'OwnerVlan20', 'Host', 'Reply', 'ReplyVlan20', 'ProxyReply', 'NdpOwner', 'NdpClaim', 'Vrrp', 'Carp') {
                Add-TestObservation $name ($wireType::ReadEthernet($Bytes[$name])) 'Ethernet' $null $null -5
            }
            Add-TestObservation 'ReplyOtherInterface' ($wireType::ReadEthernet($Bytes['Reply'])) 'USB Ethernet' $null $null -5
            Add-TestObservation 'NdpClaimVlan20' ($wireType::ReadEthernet($Bytes['NdpClaim'])) 'Ethernet' $null $null -5
            $observations['NdpClaimVlan20'].Details = [Collections.Generic.Dictionary[string,string]]::new($observations['NdpClaimVlan20'].Details)
            $observations['NdpClaimVlan20'].Details['VlanTags'] = '20'
            foreach ($name in 'Hsrp', 'Glbp') {
                $port = if ($name -eq 'Hsrp') { 1985 } else { 3222 }
                Add-TestObservation $name ($wireType::ReadService($name.ToUpperInvariant(), $Bytes[$name], $port)) 'Ethernet' $null '00:00:5E:00:53:01' -5
            }
            $ssdpBytes = [Text.Encoding]::ASCII.GetBytes("NOTIFY * HTTP/1.1`r`nHOST: 239.255.255.250:1900`r`n" +
                "NT: upnp:rootdevice`r`nNTS: ssdp:alive`r`n`r`n")
            $datagram = [pscustomobject]@{
                Bytes = $ssdpBytes
                Source = [Net.IPEndPoint]::new([ipaddress]'203.0.113.30', 1900)
                Destination = [ipaddress]'239.255.255.250'
            }
            $ssdp = Read-DiscoveryDatagram 'SSDP' $datagram $wireType $null
            Add-TestObservation 'Quiet' $ssdp 'Ethernet' $datagram $null -400
            Add-TestObservation 'QuietOtherInterface' $ssdp 'USB Ethernet' $datagram $null -400
            Add-TestObservation 'QuietVlan20' $ssdp 'Ethernet' $datagram $null -400
            $observations['QuietVlan20'].Details = [Collections.Generic.Dictionary[string,string]]::new($observations['QuietVlan20'].Details)
            $observations['QuietVlan20'].Details['VlanTags'] = '20'

            $observations['Quiet'].SourceMac | Should -BeNullOrEmpty
            $observations['Reply'].ClaimId | Should -Not -BeNullOrEmpty
            $observations['NdpOwner'].ClaimId | Should -BeNullOrEmpty
            $observations['NdpClaim'].ClaimId | Should -Not -BeNullOrEmpty
            $observations['NdpClaim'].IdentityAddresses | Should -Be '2001:db8::10'
            foreach ($name in 'Vrrp', 'Hsrp', 'Glbp', 'Carp') {
                $observations[$name].ClaimId | Should -Not -BeNullOrEmpty
            }
            $observations['ReplyVlan20'].Details['VlanTags'] | Should -Be '20'

            $scenarios = [ordered]@{
                quietJoinsOwner          = @('Quiet', 'Owner')
                quietTwoOwners           = @('Quiet', 'Owner', 'OtherOwner')
                quietOtherInterface      = @('QuietOtherInterface', 'Owner')
                quietOtherVlan           = @('QuietVlan20', 'Owner')
                ownerOtherVlan           = @('Quiet', 'OwnerVlan20')
                arpReplyJoins            = @('Host', 'Reply')
                ndpClaimJoins            = @('NdpOwner', 'NdpClaim')
                arpReplyOtherInterface   = @('Host', 'ReplyOtherInterface')
                arpReplyOtherVlan        = @('Host', 'ReplyVlan20')
                ndpClaimOtherVlan        = @('NdpOwner', 'NdpClaimVlan20')
                proxyArp                 = @('Host', 'ProxyReply')
                vrrp                     = @('Host', 'Reply', 'Vrrp')
                hsrp                     = @('Host', 'Reply', 'Hsrp')
                glbp                     = @('Host', 'Reply', 'Glbp')
                carp                     = @('Host', 'Reply', 'Carp')
            }
            $result = [ordered]@{}
            foreach ($name in $scenarios.Keys) {
                $result[$name] = @($scenarios[$name] | ForEach-Object { $observations[$_] })
            }
            $result | ConvertTo-Json -Depth 8 -Compress
        } $frameBytes

        $discoveryJsPath = Join-Path $PSScriptRoot '../web/discovery.js'
        $script = @'
const { readFileSync } = require('node:fs');
const { runInNewContext } = require('node:vm');
const model = { URL };
runInNewContext(readFileSync(process.argv[1], 'utf8'), model);
const input = JSON.parse(readFileSync(0, 'utf8'));
const now = Date.now();
const result = {};
for (const [name, rows] of Object.entries(input)) {
    const list = Array.isArray(rows) ? rows : [rows];
    for (const row of list) if (Array.isArray(row.Details)) row.Details = {};
    result[name] = model.discoveryInventory(list, list, {}, 60, now).groups.map(g => ({
        mac: g.mac,
        claim: g.claim,
        addresses: [...g.addresses],
        historySources: [...g.historySources].sort()
    }));
}
console.log(JSON.stringify(result));
'@
        $resultJson = $payload | & node -e $script $discoveryJsPath
        $LASTEXITCODE | Should -Be 0
        $result = $resultJson | ConvertFrom-Json

        $result.quietJoinsOwner.Count | Should -Be 1
        $result.quietJoinsOwner[0].historySources | Should -Be @('Owner', 'Quiet')

        $result.quietTwoOwners.Count | Should -Be 3
        ($result.quietTwoOwners | Where-Object { $_.historySources -contains 'Quiet' }).historySources | Should -Be @('Quiet')
        ($result.quietTwoOwners | Where-Object { $_.historySources -contains 'Owner' }).historySources | Should -Be @('Owner')
        ($result.quietTwoOwners | Where-Object { $_.historySources -contains 'OtherOwner' }).historySources | Should -Be @('OtherOwner')

        foreach ($case in @(
            @{ Name = 'quietOtherInterface'; Quiet = 'QuietOtherInterface'; Owner = 'Owner' }
            @{ Name = 'quietOtherVlan'; Quiet = 'QuietVlan20'; Owner = 'Owner' }
            @{ Name = 'ownerOtherVlan'; Quiet = 'Quiet'; Owner = 'OwnerVlan20' }
        )) {
            $groups = @($result.($case.Name))
            $groups.Count | Should -Be 2 -Because $case.Name
            ($groups | Where-Object { $_.historySources -contains $case.Quiet }).historySources | Should -Be @($case.Quiet) -Because $case.Name
            ($groups | Where-Object { $_.historySources -contains $case.Owner }).historySources | Should -Be @($case.Owner) -Because $case.Name
        }

        $result.arpReplyJoins.Count | Should -Be 1
        $result.arpReplyJoins[0].historySources | Should -Be @('Host', 'Reply')
        $result.ndpClaimJoins.Count | Should -Be 1
        $result.ndpClaimJoins[0].claim | Should -BeFalse
        $result.ndpClaimJoins[0].historySources | Should -Be @('NdpClaim', 'NdpOwner')

        foreach ($case in @(
            @{ Name = 'arpReplyOtherInterface'; Owner = 'Host'; Claim = 'ReplyOtherInterface' }
            @{ Name = 'arpReplyOtherVlan'; Owner = 'Host'; Claim = 'ReplyVlan20' }
            @{ Name = 'ndpClaimOtherVlan'; Owner = 'NdpOwner'; Claim = 'NdpClaimVlan20' }
            @{ Name = 'proxyArp'; Owner = 'Host'; Claim = 'ProxyReply' }
        )) {
            $groups = @($result.($case.Name))
            $groups.Count | Should -Be 2 -Because $case.Name
            ($groups | Where-Object { -not $_.claim }).historySources | Should -Be @($case.Owner) -Because $case.Name
            $claimGroup = $groups | Where-Object { $_.claim }
            $claimGroup.historySources | Should -Be @($case.Claim) -Because $case.Name
        }

        foreach ($case in @(
            @{ Name = 'vrrp'; Gateway = 'Vrrp' }
            @{ Name = 'hsrp'; Gateway = 'Hsrp' }
            @{ Name = 'glbp'; Gateway = 'Glbp' }
            @{ Name = 'carp'; Gateway = 'Carp' }
        )) {
            $groups = @($result.($case.Name))
            $groups.Count | Should -Be 2 -Because $case.Name
            ($groups | Where-Object { $_.historySources -contains $case.Gateway }).historySources | Should -Be @($case.Gateway) -Because $case.Name
            ($groups | Where-Object { $_.historySources -contains 'Host' }).historySources | Should -Be @('Host', 'Reply') -Because $case.Name
        }
    }

    It 'reads LLDP-MED inventory TLVs through the existing LLDP parser' {
        [byte[]]$bytes = Read-DiscoveryFixtureBytes ('0180C200000E02010203040588CC020704020102030405040307703106020078' +
            'FE070012BB09414243FE070012BB0A6D6F640000')
        $entry = $wire::ReadEthernet($bytes)
        $entry.Protocol | Should -Be 'LLDP'
        $entry.Details['Manufacturer'] | Should -Be 'ABC'
        $entry.Details['Model'] | Should -Be 'mod'
    }

    It 'builds conventional queries only for the supported UDP probes' {
        & $discoveryModule {
            $wire = "$(Initialize-DhcpClient).DiscoveryWire" -as [type]
            foreach ($name in 'BACNET','ENIP','GVCP','ARTNET','BLUOS','ROON','KASA','DOIP','SLP') {
                $definition = $script:DiscoveryUdpProtocols[$name]
                $ports = @($definition.Port, $definition.AdditionalPort).Where({ $_ })
                foreach ($port in $ports) {
                    $target = [Net.IPEndPoint]::new([ipaddress]'192.0.2.255', $port)
                    $queryBytes = @(New-DiscoveryProbePayload $name $target)
                    $queryBytes.Count | Should -Be $(if ($name -eq 'SLP') { 2 } else { 1 })
                    foreach ($bytes in $queryBytes) {
                        $query = $wire::ReadService($name, $bytes, $port)
                        $query.Summary | Should -Match '^Query '
                    }
                }
            }
            foreach ($name in $script:DiscoveryCaptureProtocols + @('HSRP','GLBP','OSPF','PTP','ALLJOYN')) {
                @(New-DiscoveryProbePayload $name $null).Count | Should -Be 0
            }
        }
    }

    It 'honors the probe setting for <case>' -ForEach @(
        @{ case = 'Automatic with probes on'; settings = @{}; expected = 'ARTNET','BACNET','BLUOS','DOIP','ENIP',
            'GVCP','KASA','MDNS','MNDP','ROON','SLP','SSDP','UBNT','WSD' }
        @{ case = 'an explicit subset with probes on'; settings = @{ Protocol = 'SLP','ARP','HSRP' }; expected = @('SLP') }
        @{ case = 'Automatic with probes off'; settings = @{ Probe = $false }; expected = @() }
        @{ case = 'an explicit subset with probes off'; settings = @{ Protocol = 'SLP','ARP','HSRP'; Probe = $false }; expected = @() }
    ) {
        InModuleScope Network-Tools -Parameters @{ Selection = $settings; ExpectedProtocols = $expected } {
            param ($Selection, $ExpectedProtocols)
            Mock Get-DhcpAdapter {
                [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces().Where({
                    $_.NetworkInterfaceType -eq 'Loopback'
                })[0]
            }
            Mock Test-DhcpPacketPrivileges { $false }
            Mock New-DiscoveryMacCapture {}
            Mock New-DiscoveryProbeTransport {
                $socket = [pscustomobject]@{ LocalPort = $Port }
                $socket | Add-Member -MemberType ScriptMethod -Name Receive -Value { $null }
                $socket | Add-Member -MemberType ScriptMethod -Name Dispose -Value {}
                @{ Protocol = $Protocol; Socket = $socket; Source = [ipaddress]::Loopback }
            }
            Mock Send-DiscoveryProbeRound {}

            Invoke-DiscoveryListener @Selection -DurationSeconds 1 -WarningAction SilentlyContinue
            if ($ExpectedProtocols.Count) {
                Should -Invoke Send-DiscoveryProbeRound -ParameterFilter {
                    (($Transports.Protocol | Sort-Object -Unique) -join ',') -eq ($ExpectedProtocols -join ',')
                } -Times 1 -Exactly
            } else {
                Should -Invoke Send-DiscoveryProbeRound -Times 0 -Exactly
            }
        }
    }
}

Describe 'Discovery sender' -Tag 'Discovery', 'DiscoverySender' {
    BeforeAll {
        $module = Get-Module Network-Tools
        $namespace = & $module { Initialize-DhcpClient }
        $wire = "$namespace.DiscoveryWire" -as [type]
        $mac = [byte[]](2,1,2,3,4,5)
    }

    It 'encodes LLDP identity and a padded, zero-TTL shutdown' {
        $frame = $wire::BuildAdvertisement('LLDP', $mac, 'test-host', 'eth0', 45, 0, $null)
        $frame[0..5] | Should -Be @(1,128,194,0,0,14)
        $frame[6..11] | Should -Be $mac
        $frame[12..13] | Should -Be @(0x88,0xcc)
        $entry = $wire::ReadEthernet($frame)
        $entry.Name | Should -Be 'test-host'
        $entry.PortId | Should -Be 'NetworkTools:eth0'
        $entry.TtlSeconds | Should -Be 45
        $shutdown = $wire::BuildAdvertisement('LLDP', $mac, 'test-host', 'eth0', 0, 0, $null)
        $shutdown.Length | Should -Be 60
        $decoded = $wire::ReadEthernet($shutdown)
        $decoded.Summary | Should -Be 'Shutdown'
        $decoded.PortId | Should -Be $entry.PortId
        $decoded.Details['ChassisId'] | Should -Be $entry.Details['ChassisId']
    }

    It 'encodes CDP SNAP frames with valid checksums for both payload parities' {
        foreach ($name in 'even','odd') {
            $frame = $wire::BuildAdvertisement('CDP', $mac, $name, 'eth0', 45, 0, $null)
            $frame[0..5] | Should -Be @(1,0,12,204,204,204)
            $frame[14..21] | Should -Be @(170,170,3,0,0,12,32,0)
            $end = 14 + $frame[12] * 256 + $frame[13]
            $sum = 0
            for ($i = 22; $i -lt $end - 1; $i += 2) { $sum += $frame[$i] * 256 + $frame[$i+1] }
            if (($end - 22) % 2) { $sum += $frame[$end-1] }
            $sum % 65535 | Should -Be 0
            $entry = $wire::ReadEthernet($frame)
            $entry.Name | Should -Be $name
            $entry.TtlSeconds | Should -Be 45
        }
    }

    It 'encodes an MNDP advertisement and both UBDP reply versions' {
        $ip = [ipaddress]'192.0.2.10'
        $packet = $wire::BuildAdvertisement('MNDP', $mac, 'test-host', 'eth0', 45, 258, $ip)
        $packet[0..3] | Should -Be @(0,0,1,2)
        $entry = $wire::ReadVendorUdp('MNDP', $packet)
        $entry.Name | Should -Be 'test-host'
        $entry.PortId | Should -Be 'eth0'
        $entry.Details['IPv4Address'] | Should -Be "$ip"
        foreach ($version in 1,2) {
            $reply = $wire::BuildUbdpReply($version, $mac, 'test-host', $ip)
            $reply[0] | Should -Be $version
            $reply[1] | Should -Be $(if ($version -eq 1) { 0 } else { 9 })
            ($reply[2] * 256 + $reply[3]) | Should -Be ($reply.Length - 4)
            $entry = $wire::ReadVendorUdp('UBNT', $reply)
            $entry.Name | Should -Be 'test-host'
            $entry.SourceMac | Should -Be '02:01:02:03:04:05'
            $entry.Details['IPv4Addresses'] | Should -Be "$ip"
        }
    }

    It 'reports the host identity and sends LLDP shutdown when cancellation stops the sender' {
        $adapter = [pscustomobject]@{ Name = 'discovery-fixture'; Mac = $mac }
        $adapter | Add-Member -MemberType ScriptMethod -Name GetPhysicalAddress -Value {
            [Net.NetworkInformation.PhysicalAddress]::new($this.Mac)
        }
        $link = [pscustomobject]@{ Frames = [Collections.Generic.List[byte[]]]::new(); Closed = $false }
        $link | Add-Member -MemberType ScriptMethod -Name Send -Value { param($frame) $this.Frames.Add($frame) }
        $link | Add-Member -MemberType ScriptMethod -Name Dispose -Value { $this.Closed = $true }
        Mock Get-DhcpAdapter { $adapter } -ModuleName Network-Tools
        Mock Get-NetworkToolsXdpStatus { @{ usable = $true } } -ModuleName Network-Tools
        Mock New-NetworkToolsEthernetTransmitter { $link } -ModuleName Network-Tools
        $stop = [Threading.CancellationTokenSource]::new()
        try {
            $sent = Send-DiscoveryAdvertisement -Protocol LLDP -UseXdp:$IsWindows -StopToken $stop.Token |
                ForEach-Object { $stop.Cancel(); $_ }
            $sent.Name | Should -Be ([Environment]::MachineName)
            [Math]::Abs(($sent.NextSend - $sent.Time).TotalSeconds - 30) | Should -BeLessThan 1
            $link.Frames.Count | Should -Be 2
            $wire::ReadEthernet($link.Frames[0]).TtlSeconds | Should -Be 90
            $wire::ReadEthernet($link.Frames[1]).Summary | Should -Be 'Shutdown'
            $link.Closed | Should -BeTrue
        } finally { $stop.Dispose() }
    }

    It 'reports an Ethernet send failure before cleaning up the transmitter' {
        $adapter = [pscustomobject]@{ Name = 'discovery-fixture'; Mac = $mac }
        $adapter | Add-Member -MemberType ScriptMethod -Name GetPhysicalAddress -Value {
            [Net.NetworkInformation.PhysicalAddress]::new($this.Mac)
        }
        $link = [pscustomobject]@{ Disposed = $false }
        $link | Add-Member -MemberType ScriptMethod -Name Send -Value { param($frame) throw 'Adapter disconnected' }
        $link | Add-Member -MemberType ScriptMethod -Name Dispose -Value { $this.Disposed = $true }
        Mock Get-DhcpAdapter { $adapter } -ModuleName Network-Tools
        Mock Get-NetworkToolsXdpStatus { @{ usable = $true } } -ModuleName Network-Tools
        Mock New-NetworkToolsEthernetTransmitter { $link } -ModuleName Network-Tools
        $rows = @(Send-DiscoveryAdvertisement -Protocol LLDP -AutomaticXdp:$IsWindows -DurationSeconds 2 -WarningAction SilentlyContinue |
            ForEach-Object {
                $link.Disposed | Should -BeFalse
                $_
            })
        $rows.Count | Should -Be 1
        $rows[0].Summary | Should -Match 'Sending stopped.*Adapter disconnected'
        $rows[0].NextSend | Should -BeNullOrEmpty
        $link.Disposed | Should -BeTrue
    }

    It 'reports an access-denied XDP socket as unauthorized so setup can offer elevation' -Skip:(!$IsWindows) {
        $failure = ("$namespace.WindowsXdpTransmitter" -as [type]).GetMethod('Error', [Reflection.BindingFlags]'Static, NonPublic')
        $failure | Should -Not -BeNullOrEmpty
        # Native status codes: STATUS_ACCESS_DENIED and STATUS_OBJECT_NAME_NOT_FOUND.
        $failure.Invoke($null, @('Opening the XDP socket', 0xC0000022)) | Should -BeOfType [UnauthorizedAccessException]
        $failure.Invoke($null, @('Opening the XDP socket', 0xC0000034)) | Should -BeOfType [InvalidOperationException]
    }

    It 'releases the original XDP socket off the sender thread after a queued-frame failure' -Skip:(!$IsWindows) {
        if (!('NetworkTools.Tests.XdpCleanupGate' -as [type])) {
            Add-Type -TypeDefinition @'
using System;
using System.Threading;
using System.Threading.Tasks;

namespace NetworkTools.Tests {
    public sealed class XdpCleanupGate : IDisposable {
        private readonly TaskCompletionSource<bool> release = new TaskCompletionSource<bool>();
        private readonly AsyncLocal<bool> hold;

        public XdpCleanupGate() {
            int sender = Environment.CurrentManagedThreadId;
            hold = new AsyncLocal<bool>(change => {
                if (change.ThreadContextChanged && change.CurrentValue && Environment.CurrentManagedThreadId != sender)
                    release.Task.GetAwaiter().GetResult();
            });
            hold.Value = true;
        }

        public void Dispose() {
            hold.Value = false;
            release.TrySetResult(true);
        }
    }
}
'@ -ErrorAction Stop
        }
        $type = "$namespace.WindowsXdpTransmitter" -as [type]
        $flags = [Reflection.BindingFlags]'Instance, NonPublic'
        # An invalid handle can report disposal without closing a native handle.
        $socket = [Microsoft.Win32.SafeHandles.SafeFileHandle]::new([IntPtr]::Zero, $true)
        $transmitter = [Runtime.Serialization.FormatterServices]::GetUninitializedObject($type)
        $type.GetField('gate', $flags).SetValue($transmitter, [object]::new())
        $ring = [Runtime.InteropServices.Marshal]::AllocHGlobal(16)
        try {
            # TX producer, TX consumer, TX flags, and completion flags.
            [Runtime.InteropServices.Marshal]::Copy([int[]]@(0, 1, 0, 0), 0, $ring, 4)
            $txField = $type.GetField('tx', $flags)
            $tx = $txField.GetValue($transmitter)
            $tx.Ring = $ring
            $tx.Consumer = 4
            $tx.Flags = 8
            $txField.SetValue($transmitter, $tx)
            $completionField = $type.GetField('completion', $flags)
            $completion = $completionField.GetValue($transmitter)
            $completion.Ring = [IntPtr]::Add($ring, 12)
            $completionField.SetValue($transmitter, $completion)
            $socketField = $type.GetField('socket', $flags)
            $socketField.SetValue($transmitter, $socket)

            # QueueUserWorkItem flows the execution context to the cleanup worker.
            $cleanupGate = [NetworkTools.Tests.XdpCleanupGate]::new()
            try {
                { $transmitter.Send([byte[]]::new(60)) } | Should -Throw -ExpectedMessage '*The previous XDP frame is still queued.*'
                $socket.IsClosed | Should -BeFalse -Because 'Send must return control while the cleanup worker is blocked'
                $socketField.GetValue($transmitter) | Should -BeNullOrEmpty
            } finally {
                $cleanupGate.Dispose()
            }
            [Threading.SpinWait]::SpinUntil([Func[bool]]{ $socket.IsClosed }, 3000) | Should -BeTrue
        } finally {
            $transmitter.Dispose()
            $socket.Dispose()
            [Runtime.InteropServices.Marshal]::FreeHGlobal($ring)
        }
    }

    It 'keeps Windows UDP available with XDP disabled or unavailable' -Skip:(!$IsWindows) {
        $adapter = [pscustomobject]@{ Name = 'discovery-loopback'; Mac = $mac }
        $adapter | Add-Member -MemberType ScriptMethod -Name GetPhysicalAddress -Value {
            [Net.NetworkInformation.PhysicalAddress]::new($this.Mac)
        }
        $adapter | Add-Member -MemberType ScriptMethod -Name GetIPProperties -Value {
            [pscustomobject]@{ UnicastAddresses = @([pscustomobject]@{ Address = [ipaddress]::Loopback; PrefixLength = 32 }) }
        }
        Mock Get-DhcpAdapter { $adapter } -ModuleName Network-Tools
        Mock Get-DiscoveryBroadcast { [ipaddress]::Loopback } -ModuleName Network-Tools
        Mock Get-NetworkToolsXdpStatus { @{ usable = $false; reason = 'Fixture has no XDP driver.' } } -ModuleName Network-Tools
        Mock Get-NpcapAccess { @{ available = $false } } -ModuleName Network-Tools
        Mock New-NetworkToolsEthernetTransmitter { throw 'Unexpected Ethernet socket' } -ModuleName Network-Tools
        $rows = @(Send-DiscoveryAdvertisement -Protocol LLDP,MNDP -UseXdp -DurationSeconds 1 -WarningAction SilentlyContinue)
        $rows.Where({ $_.Protocol -eq 'LLDP' }).Summary | Should -Match 'Fixture has no XDP driver'
        $rows.Where({ $_.Protocol -eq 'MNDP' }).Source | Should -Be '127.0.0.1'
        $rows = @(Send-DiscoveryAdvertisement -Protocol MNDP -DurationSeconds 1)
        $rows.Protocol | Should -Be 'MNDP'
        Should -Invoke Get-NetworkToolsXdpStatus -ModuleName Network-Tools -Times 1 -Exactly
        Should -Invoke New-NetworkToolsEthernetTransmitter -ModuleName Network-Tools -Times 0 -Exactly
    }

    It 'prefers usable XDP and falls back to Npcap when XDP is missing or cannot open the adapter' {
        InModuleScope Network-Tools {
            $fixture = @{ Name = 'discovery-fixture' }
            $xdp = @{ usable = $true }
            $npcap = @{ available = $true }
            Mock New-NetworkToolsEthernetTransmitter { 'XDP fixture' }
            Mock New-DiscoveryNpcapTransmitter { 'Npcap fixture' }
            (Open-DiscoveryWindowsTransmitter $fixture 'fixture' $xdp $npcap).transport | Should -Be 'XDP'
            Should -Invoke New-DiscoveryNpcapTransmitter -Times 0 -Exactly

            $xdp.usable = $false
            (Open-DiscoveryWindowsTransmitter $fixture 'fixture' $xdp $npcap).transport | Should -Be 'Npcap'
            Should -Invoke New-NetworkToolsEthernetTransmitter -Times 1 -Exactly

            $xdp.usable = $true
            Mock New-NetworkToolsEthernetTransmitter { throw 'XDP adapter fixture error' }
            $opened = Open-DiscoveryWindowsTransmitter $fixture 'fixture' $xdp $npcap
            $opened.link | Should -Be 'Npcap fixture'
            $opened.xdpReason | Should -Match 'XDP adapter fixture error'
        }
    }

    It 'lists visible Windows adapters and asks for a choice when two have gateways' -Skip:(!$IsWindows) {
        InModuleScope Network-Tools {
            $gateway = [ipaddress]'192.0.2.1'
            $adapters = @(
                foreach ($name in 'Ethernet 2','Wi-Fi','vEthernet (VM)','Ethernet 2-XDP Lightweight Filter-0000') {
                    $adapter = [pscustomobject]@{ Name = $name; Id = [guid]::NewGuid().ToString('B')
                        Gateway = if ($name -in 'Ethernet 2','Wi-Fi') { $gateway } else { [ipaddress]::Any } }
                    $adapter | Add-Member -MemberType ScriptMethod -Name GetIpProperties -Value {
                        @{ GatewayAddresses = @([pscustomobject]@{ Address = $this.Gateway }) }
                    }
                    $adapter | Add-Member -MemberType ScriptMethod -Name Supports -Value {
                        param($family)
                        $this.Name -notlike '*Lightweight Filter*'
                    }
                    $adapter
                }
            )
            Mock Get-DhcpAdapters { $adapters }
            Mock Get-NetAdapter {
                $adapters[0..2] | ForEach-Object { [pscustomobject]@{ InterfaceGuid = [guid]$_.Id } }
            }
            Mock Get-DiscoverySenderXdpAccess { throw 'Unexpected XDP probe' }

            (Get-DiscoverySenderAdapters).Name | Should -Be @('Ethernet 2','Wi-Fi','vEthernet (VM)')
            (Get-DhcpAdapter 'Wi-Fi' -ForDiscoverySender).Name | Should -Be 'Wi-Fi'
            { Get-DhcpAdapter $adapters[3].Name -ForDiscoverySender } | Should -Throw '*choose an active adapter*'
            $access = Get-DiscoverySenderAccess -ProbeTransports
            $access.adapterReason | Should -Be 'Choose the adapter connected to the network you want to advertise on.'
            $access.xdp | Should -BeNullOrEmpty
            Should -Invoke Get-DiscoverySenderXdpAccess -Times 0 -Exactly

            Mock Get-NetAdapter { throw 'Windows adapter inventory unavailable' }
            (Get-DiscoverySenderAdapters).Name | Should -Be @('Ethernet 2','Wi-Fi','vEthernet (VM)')
        }
    }

    It 'offers Npcap on Wi-Fi only when it can open the selected adapter' -Skip:(!$IsWindows) {
        InModuleScope Network-Tools {
            $wireless = [pscustomobject]@{ Name = 'Wi-Fi'; NetworkInterfaceType = 'Wireless80211' }
            $wireless | Add-Member -MemberType ScriptMethod -Name GetIpProperties -Value {
                @{ UnicastAddresses = @([pscustomobject]@{ Address = [ipaddress]::Loopback }) }
            }
            Mock Get-DhcpAdapter { $wireless }
            Mock Get-NetworkToolsXdpStatus { @{ installed = $true; usable = $true } }
            Mock New-NetworkToolsEthernetTransmitter { throw 'Unexpected XDP socket' }
            Mock Get-NpcapAccess { @{ available = $true } }
            $link = [pscustomobject]@{}
            $link | Add-Member -MemberType ScriptMethod -Name Dispose -Value {}
            Mock New-DiscoveryNpcapTransmitter { $link }
            $access = Get-DiscoverySenderAccess 'Wi-Fi' -ProbeTransports
            $access.ethernetReason | Should -Match 'select the wired adapter'
            $access.udpReason | Should -BeNullOrEmpty
            $access.npcapAvailable | Should -BeTrue
            Should -Invoke New-NetworkToolsEthernetTransmitter -Times 0 -Exactly
            Should -Invoke New-DiscoveryNpcapTransmitter -Times 1 -Exactly
            Mock New-DiscoveryNpcapTransmitter { throw 'Npcap could not open this adapter' }
            (Get-DiscoverySenderAccess 'Wi-Fi' -ProbeTransports).npcapAvailable | Should -BeFalse
        }
    }

    It 'skips Npcap when XDP can open the selected wired adapter' -Skip:(!$IsWindows) {
        InModuleScope Network-Tools {
            $wired = [pscustomobject]@{ Name = 'Ethernet'; NetworkInterfaceType = 'Ethernet' }
            $wired | Add-Member -MemberType ScriptMethod -Name GetIpProperties -Value {
                @{ UnicastAddresses = @([pscustomobject]@{ Address = [ipaddress]::Loopback }) }
            }
            $link = [pscustomobject]@{}
            $link | Add-Member -MemberType ScriptMethod -Name Dispose -Value {}
            Mock Get-DhcpAdapter { $wired }
            Mock Get-NetworkToolsXdpStatus { @{ installed = $true; usable = $true } }
            Mock New-NetworkToolsEthernetTransmitter { $link }
            Mock Get-NpcapAccess { throw 'Unexpected Npcap probe' }
            $access = Get-DiscoverySenderAccess 'Ethernet' -ProbeTransports
            $access.ethernetReason | Should -BeNullOrEmpty
            $access.npcapAvailable | Should -BeFalse
            Should -Invoke Get-NpcapAccess -Times 0 -Exactly
        }
    }

    It 'sends via Npcap from the Windows web path only when explicitly chosen' -Skip:(!$IsWindows) {
        $adapter = [pscustomobject]@{ Name = 'discovery-fixture'; Mac = $mac }
        $adapter | Add-Member -MemberType ScriptMethod -Name GetPhysicalAddress -Value {
            [Net.NetworkInformation.PhysicalAddress]::new($this.Mac)
        }
        $link = [pscustomobject]@{}
        $link | Add-Member -MemberType ScriptMethod -Name Send -Value { param($frame) }
        $link | Add-Member -MemberType ScriptMethod -Name Dispose -Value {}
        Mock Get-DhcpAdapter { $adapter } -ModuleName Network-Tools
        Mock Get-NetworkToolsXdpStatus { @{ usable = $false; reason = 'XDP is unavailable' } } -ModuleName Network-Tools
        Mock Get-NpcapAccess { @{ available = $true } } -ModuleName Network-Tools
        Mock New-DiscoveryNpcapTransmitter { $link } -ModuleName Network-Tools
        { Send-DiscoveryAdvertisement -AutomaticXdp -Protocol CDP -DurationSeconds 1 -WarningAction SilentlyContinue } |
            Should -Throw '*No requested discovery sender protocol is available*'
        Should -Invoke New-DiscoveryNpcapTransmitter -ModuleName Network-Tools -Times 0 -Exactly

        $rows = @(Send-DiscoveryAdvertisement -AutomaticXdp -UseNpcap -Protocol CDP -DurationSeconds 1)
        $rows.Protocol | Should -Be 'CDP'
        Should -Invoke New-DiscoveryNpcapTransmitter -ModuleName Network-Tools -Times 1 -Exactly
    }

    It 'sends an early announcement and schedules the next send from that round' {
        $adapter = [pscustomobject]@{ Name = 'discovery-fixture'; Mac = $mac }
        $adapter | Add-Member -MemberType ScriptMethod -Name GetPhysicalAddress -Value {
            [Net.NetworkInformation.PhysicalAddress]::new($this.Mac)
        }
        $link = [pscustomobject]@{ Frames = [Collections.Generic.List[byte[]]]::new() }
        $link | Add-Member -MemberType ScriptMethod -Name Send -Value { param($frame) $this.Frames.Add($frame) }
        $link | Add-Member -MemberType ScriptMethod -Name Dispose -Value {}
        Mock Get-DhcpAdapter { $adapter } -ModuleName Network-Tools
        Mock Get-NetworkToolsXdpStatus { @{ usable = $true } } -ModuleName Network-Tools
        Mock New-NetworkToolsEthernetTransmitter { $link } -ModuleName Network-Tools
        Mock Get-NpcapAccess { throw 'Unexpected Npcap fallback' } -ModuleName Network-Tools
        $stop = [Threading.CancellationTokenSource]::new()
        $signal = [Threading.AutoResetEvent]::new($false)
        try {
            $sent = @(Send-DiscoveryAdvertisement -Protocol CDP -AutomaticXdp:$IsWindows -SendEarly $signal `
                    -IntervalSeconds 10 -DurationSeconds 15 -StopToken $stop.Token |
                ForEach-Object {
                    if ($link.Frames.Count -eq 1) { [void]$signal.Set() }
                    else { $stop.Cancel() }
                    $_
                })
            $sent.Count | Should -Be 2
            $sent[1].Time | Should -BeLessThan $sent[0].NextSend
            [Math]::Abs(($sent[1].NextSend - $sent[1].Time).TotalSeconds - 10) | Should -BeLessThan 1
            $link.Frames.Count | Should -Be 2
            Should -Invoke Get-NpcapAccess -ModuleName Network-Tools -Times 0 -Exactly
        } finally { $signal.Dispose(); $stop.Dispose() }
    }

    It 'exports the local XDP installer and ships the pinned runtime and MIT license' {
        $installer = Get-Command Install-NetworkToolsXdp -Module Network-Tools -ErrorAction Stop
        $installer.Parameters.Keys | Should -Contain 'EnableForCurrentUser'
        $moduleRoot = Split-Path (Get-Module Network-Tools).Path
        (Import-PowerShellDataFile (Join-Path $moduleRoot 'Network-Tools.psd1')).FunctionsToExport |
            Should -Contain 'Install-NetworkToolsXdp'
        (Get-FileHash (Join-Path $moduleRoot 'data/xdp/microsoft-xdp-runtime-x64-1.4.0.zip')).Hash |
            Should -Be 'F78F091C3EDA1D17D2BF4F7E0DDC593FBEA1DAAC6A53CA69DE2F1854E8070D23'
        (Get-Content (Join-Path $moduleRoot 'data/xdp/LICENSE.txt') -Raw) | Should -Match 'Copyright \(c\) Microsoft Corporation'
    }

    It 'adds only the requesting account to the socket ACL and preserves existing entries' -Skip:(!$IsWindows) {
        InModuleScope Network-Tools {
            if (!('NetworkToolsXdpSocketAccess' -as [type])) { Add-Type -TypeDefinition $script:XdpSocketAccessSource }
            $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new('D:P(D;;GW;;;BG)(A;;GA;;;SY)(A;;GA;;;BA)')
            $user = [Security.Principal.SecurityIdentifier]::new('S-1-5-21-1-2-3-1001')
            [NetworkToolsXdpSocketAccess]::HasSocketAccess($descriptor.DiscretionaryAcl,$user) | Should -BeFalse
            [NetworkToolsXdpSocketAccess]::AddSocketAccess($descriptor,$user) | Should -BeTrue
            [NetworkToolsXdpSocketAccess]::HasSocketAccess($descriptor.DiscretionaryAcl,$user) | Should -BeTrue
            $descriptor.GetSddlForm('All') | Should -Be 'D:P(D;;GW;;;BG)(A;;GA;;;SY)(A;;GA;;;BA)(A;;0xc0100000;;;S-1-5-21-1-2-3-1001)'
            [NetworkToolsXdpSocketAccess]::AddSocketAccess($descriptor,$user) | Should -BeFalse
            $descriptor.DiscretionaryAcl.Count | Should -Be 4
        }
    }

    It 'builds one elevated setup command with the original user SID' -Skip:(!$IsWindows) {
        InModuleScope Network-Tools {
            Mock Test-DhcpPacketPrivileges { $false }
            $sid = [Security.Principal.SecurityIdentifier]::new('S-1-5-21-1-2-3-1001')
            $launch = New-NetworkToolsXdpInstallStartInfo "C:\Setup\user's runtime\xdp.inf" $sid
            $launch.Verb | Should -Be 'runas'
            $command = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($launch.ArgumentList[2]))
            $tokens = $parseErrors = $null
            $null = [Management.Automation.Language.Parser]::ParseInput($command,[ref]$tokens,[ref]$parseErrors)
            $parseErrors | Should -BeNullOrEmpty
            $command | Should -Match ([regex]::Escape("C:\Setup\user''s runtime\xdp.inf"))
            $command | Should -Match ([regex]::Escape("Grant('S-1-5-21-1-2-3-1001')"))
            $launch = New-NetworkToolsXdpInstallStartInfo $null $sid
            $command = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($launch.ArgumentList[2]))
            $command | Should -Not -Match 'netcfg'
        }
    }

    It 'configures current-user access on an installed XDP driver without staging another driver' -Skip:(!$IsWindows) {
        $fixtureProcess = [pscustomobject]@{ ExitCode = 0x20000001 }
        $fixtureProcess | Add-Member -MemberType ScriptMethod -Name WaitForExit -Value {}
        $fixtureProcess | Add-Member -MemberType ScriptMethod -Name Dispose -Value {}
        Mock Get-NetworkToolsXdpStatus { @{ installed = $true; canEnableForCurrentUser = $true } } -ModuleName Network-Tools
        Mock Save-NetworkToolsXdpDriver { throw 'Unexpected driver staging' } -ModuleName Network-Tools
        Mock Start-NetworkToolsXdpInstall { $fixtureProcess } -ModuleName Network-Tools
        (Install-NetworkToolsXdp -EnableForCurrentUser -Confirm:$false).state | Should -Be 'PendingDriverRestart'
        Should -Invoke Start-NetworkToolsXdpInstall -ModuleName Network-Tools -Times 1 -Exactly -ParameterFilter { !$InfPath -and $UserSid }
        Should -Invoke Save-NetworkToolsXdpDriver -ModuleName Network-Tools -Times 0 -Exactly
    }

    It 'requests elevation for XDP restart and restarts only the xdp service' {
        InModuleScope Network-Tools {
            Mock Test-DhcpPacketPrivileges { $false }
            $launch = New-NetworkToolsXdpRestartStartInfo
            $launch.Verb | Should -Be 'runas'
            $command = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($launch.ArgumentList[2]))
            $tokens = $parseErrors = $null
            $null = [Management.Automation.Language.Parser]::ParseInput($command,[ref]$tokens,[ref]$parseErrors)
            $parseErrors | Should -BeNullOrEmpty
            $command | Should -Match 'stop xdp'
            $command | Should -Match 'start xdp'
            $command | Should -Not -Match 'Restart-Computer|shutdown|Force'
        }
    }

    It 'rechecks the requesting session after an XDP restart and reports driver start failure' {
        InModuleScope Network-Tools {
            $fixture = [pscustomobject]@{ ExitCode = 0 }
            $fixture | Add-Member -MemberType ScriptMethod -Name WaitForExit -Value {}
            $fixture | Add-Member -MemberType ScriptMethod -Name Dispose -Value {}
            Mock Start-NetworkToolsXdpRestart { $fixture }
            Mock Get-NetworkToolsXdpStatus { @{ usable = $true } }
            (Restart-NetworkToolsXdpDriver).state | Should -Be 'Ready'
            $fixture.ExitCode = 11
            (Restart-NetworkToolsXdpDriver).message | Should -Match 'did not start'
            Should -Invoke Get-NetworkToolsXdpStatus -Times 1 -Exactly
        }
    }

    It 'rejects missing and modified bundled XDP packages before requesting elevation' {
        $fixture = Join-Path $TestDrive 'runtime.zip'
        InModuleScope Network-Tools -Parameters @{ Fixture = $fixture } {
            param($Fixture)
            Mock Get-NetworkToolsXdpStatus { @{ canInstall = $true } }
            Mock Start-NetworkToolsXdpInstall { throw 'Unexpected installer launch' }
            Mock Invoke-WebRequest { throw 'Unexpected runtime download' }
            $original = $script:NetworkToolsXdpRuntimePath
            try {
                $script:NetworkToolsXdpRuntimePath = $Fixture
                (Install-NetworkToolsXdp -Confirm:$false).message | Should -Match 'package is missing'
                [IO.File]::WriteAllText($Fixture,'modified runtime')
                (Install-NetworkToolsXdp -Confirm:$false).message | Should -Match 'checksum did not match'
            } finally { $script:NetworkToolsXdpRuntimePath = $original }
            Should -Invoke Start-NetworkToolsXdpInstall -Times 0 -Exactly
            Should -Invoke Invoke-WebRequest -Times 0 -Exactly
        }
    }

    It 'stages the four signed driver files from the bundle without downloading' -Skip:(!$IsWindows) {
        $fixture = Join-Path $TestDrive 'driver'
        [void][IO.Directory]::CreateDirectory($fixture)
        InModuleScope Network-Tools -Parameters @{ Fixture = $fixture } {
            param($Fixture)
            Mock Invoke-WebRequest { throw 'Unexpected runtime download' }
            $files = [Collections.Generic.List[IO.Stream]]::new()
            try {
                Save-NetworkToolsXdpDriver $Fixture $files
                $files.Count | Should -Be 4
                (Get-ChildItem $Fixture -Name | Sort-Object) | Should -Be @('xdp.cat','xdp.inf','xdp.sys','xdpapi.dll')
            } finally { foreach ($file in $files) { $file.Dispose() } }
            Should -Invoke Invoke-WebRequest -Times 0 -Exactly
        }
    }

    It 'waits for probes and replies from UDP port 10001 to both UBDP versions on loopback' {
        $adapter = [pscustomobject]@{ Name = 'discovery-loopback'; Mac = $mac }
        $adapter | Add-Member -MemberType ScriptMethod -Name GetPhysicalAddress -Value {
            [Net.NetworkInformation.PhysicalAddress]::new($this.Mac)
        }
        $adapter | Add-Member -MemberType ScriptMethod -Name GetIPProperties -Value {
            $properties = [pscustomobject]@{ UnicastAddresses = @([pscustomobject]@{
                Address = [ipaddress]::Loopback; PrefixLength = 8; IPv4Mask = [ipaddress]'255.0.0.0'
            }) }
            $properties | Add-Member -MemberType ScriptMethod -Name GetIPv4Properties -Value {
                @{ Index = [Net.NetworkInformation.NetworkInterface]::LoopbackInterfaceIndex }
            }
            $properties
        }
        Mock Get-DhcpAdapter { $adapter } -ModuleName Network-Tools
        Mock New-NetworkToolsEthernetTransmitter { throw 'Unexpected Ethernet socket' } -ModuleName Network-Tools
        $peer = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([ipaddress]::Loopback,0))
        $stop = [Threading.CancellationTokenSource]::new()
        $destination = [Net.IPEndPoint]::new([ipaddress]::Loopback,10001)
        try {
            $peer.Client.ReceiveTimeout = 1000
            $rows = @(Send-DiscoveryAdvertisement -Protocol UBNT -StopToken $stop.Token -DurationSeconds 5 |
                ForEach-Object {
                    switch ($_.Summary) {
                        'Waiting for probe' { [void]$peer.Send([byte[]](1,0,0,0),4,$destination) }
                        'Discovery v1 reply sent' { [void]$peer.Send([byte[]](2,8,0,0),4,$destination) }
                        'Discovery v2 reply sent' { $stop.Cancel() }
                    }
                    $_
                })
            $rows.Summary | Should -Be @('Waiting for probe','Discovery v1 reply sent','Discovery v2 reply sent')
            $rows[0].Time | Should -BeNullOrEmpty
            $rows[1].Time | Should -BeLessThan $rows[2].Time
            $rows.Where({ !$_.AwaitingProbe }) | Should -BeNullOrEmpty
            foreach ($expected in 1,2) {
                $source = [Net.IPEndPoint]::new([ipaddress]::Any,0)
                $reply = $peer.Receive([ref]$source)
                $source.Port | Should -Be 10001
                $source.Address | Should -Be ([ipaddress]::Loopback)
                $reply[0] | Should -Be $expected
                $wire::ReadVendorUdp('UBNT', $reply).SourceMac | Should -Be '02:01:02:03:04:05'
            }
        } finally {
            $stop.Dispose()
            $peer.Dispose()
        }
        Should -Invoke New-NetworkToolsEthernetTransmitter -ModuleName Network-Tools -Times 0 -Exactly
    }

    It 'distinguishes network setup restart, cancellation, and failure codes' {
        InModuleScope Network-Tools {
            (Get-NetworkToolsXdpInstallResult 0).state | Should -Be 'Installed'
            (Get-NetworkToolsXdpInstallResult 0x0004a020).state | Should -Be 'PendingRestart'
            (Get-NetworkToolsXdpInstallResult 0x8004a025).message | Should -Match 'then retry'
            (Get-NetworkToolsXdpInstallResult 1223).state | Should -Be 'Canceled'
            (Get-NetworkToolsXdpInstallResult 0x8004a029).message | Should -Match '0x8004A029'
        }
    }

    It 'handles declined elevation after staging the signed driver' {
        Mock Get-NetworkToolsXdpStatus { @{ canInstall = $true } } -ModuleName Network-Tools
        Mock Save-NetworkToolsXdpDriver {} -ModuleName Network-Tools
        Mock Start-NetworkToolsXdpInstall { throw [ComponentModel.Win32Exception]::new(1223) } -ModuleName Network-Tools
        $result = Install-NetworkToolsXdp -Confirm:$false
        $result.state | Should -Be 'Canceled'
        Should -Invoke Save-NetworkToolsXdpDriver -ModuleName Network-Tools -Times 1 -Exactly
        Should -Invoke Start-NetworkToolsXdpInstall -ModuleName Network-Tools -Times 1 -Exactly
    }

    It 'avoids staging and process startup with WhatIf for <operation>' -ForEach @(
        @{ operation = 'install'; fixtureStatus = @{ installed = $false; canInstall = $true }; enableAccess = $false }
        @{ operation = 'current-user access'; fixtureStatus = @{ installed = $true; canEnableForCurrentUser = $true }; enableAccess = $true }
    ) {
        Mock Get-NetworkToolsXdpStatus { $fixtureStatus } -ModuleName Network-Tools
        Mock Save-NetworkToolsXdpDriver {} -ModuleName Network-Tools
        Mock Start-NetworkToolsXdpInstall { throw 'Unexpected installer launch' } -ModuleName Network-Tools

        Install-NetworkToolsXdp -EnableForCurrentUser:$enableAccess -WhatIf -ErrorAction Stop | Out-Null

        Should -Invoke Save-NetworkToolsXdpDriver -ModuleName Network-Tools -Times 0 -Exactly
        Should -Invoke Start-NetworkToolsXdpInstall -ModuleName Network-Tools -Times 0 -Exactly
    }

    It 'never requests elevation if package verification fails' {
        Mock Get-NetworkToolsXdpStatus { @{ canInstall = $true } } -ModuleName Network-Tools
        Mock Save-NetworkToolsXdpDriver { throw 'The Microsoft XDP package checksum did not match.' } -ModuleName Network-Tools
        Mock Start-NetworkToolsXdpInstall { throw 'Unexpected installer launch' } -ModuleName Network-Tools
        $result = Install-NetworkToolsXdp -Confirm:$false
        $result.state | Should -Be 'Failed'
        $result.message | Should -Match 'checksum'
        Should -Invoke Start-NetworkToolsXdpInstall -ModuleName Network-Tools -Times 0 -Exactly
    }

    It 'keeps an installed but unavailable XDP driver out of the installer' {
        Mock Get-NetworkToolsXdpStatus {
            @{ installed = $true; usable = $false; reason = 'Run PowerShell as administrator to access XDP.' }
        } -ModuleName Network-Tools
        Mock Save-NetworkToolsXdpDriver { throw 'Unexpected driver staging' } -ModuleName Network-Tools
        $result = Install-NetworkToolsXdp -Confirm:$false
        $result.state | Should -Be 'Unavailable'
        $result.message | Should -Match 'administrator'
        Should -Invoke Save-NetworkToolsXdpDriver -ModuleName Network-Tools -Times 0 -Exactly
    }

    It 'checks the XDP socket after a successful install and reports a requested restart' {
        $process = [pscustomobject]@{ ExitCode = 0; Waited = $false; Closed = $false }
        $process | Add-Member -MemberType ScriptMethod -Name WaitForExit -Value { $this.Waited = $true }
        $process | Add-Member -MemberType ScriptMethod -Name Dispose -Value { $this.Closed = $true }
        Mock Get-NetworkToolsXdpStatus { @{ canInstall = $true; usable = $process.Waited } } -ModuleName Network-Tools
        Mock Save-NetworkToolsXdpDriver {} -ModuleName Network-Tools
        Mock Start-NetworkToolsXdpInstall { $process } -ModuleName Network-Tools
        (Install-NetworkToolsXdp -Confirm:$false).state | Should -Be 'Ready'
        $process.Closed | Should -BeTrue
        $process.ExitCode = 0x0004a020
        (Install-NetworkToolsXdp -Confirm:$false).state | Should -Be 'PendingRestart'
        Should -Invoke Get-NetworkToolsXdpStatus -ModuleName Network-Tools -Times 3 -Exactly
    }
}

Describe 'Network Tools agent prefill tickets' -Tag 'Agent' {
    It 'ends an undelivered prefill wait at expiry and keeps an applied prefill pending' {
        InModuleScope Network-Tools {
            $agent = New-NetworkToolsAgentState
            $created = [datetime]::UtcNow.AddMinutes(-11)
            $agent.Tickets['undelivered'] = @{ Id = 'undelivered'; Tool = 'subnetcalc'; Created = $created }
            $agent.Tickets['applied'] = @{ Id = 'applied'; Tool = 'tcp'; Created = $created; Applied = $true }
            $context = @{ Agent = $agent; Runs = @{}; Transfers = @{} }

            Update-NetworkToolsAgentPrefills $agent
            Update-NetworkToolsAgentPrefills $agent

            $state = Get-NetworkToolsAgentRunState $context 'undelivered'
            $state.status | Should -Be 'Expired'
            $state.final | Should -BeTrue
            $state.event.type | Should -Be 'prefill-expired'
            $agent.Events.Count | Should -Be 1
            Test-NetworkToolsAgentWaitEvent @{ Ref = 'undelivered' } $agent.Events[0] | Should -BeTrue
            (Get-NetworkToolsAgentRunState $context 'applied').status | Should -Be 'Pending'
        }
    }

    It 'trims retired tickets only after their MCP and HTTP waits have finished' {
        InModuleScope Network-Tools {
            $agent = New-NetworkToolsAgentState
            $agent.Tickets['pending'] = @{ Id = 'pending' }
            $agent.Tickets['mcp'] = @{ Id = 'mcp'; Superseded = 'pending' }
            $agent.Tickets['http'] = @{ Id = 'http'; Superseded = 'pending' }
            $agent.Tickets['retired'] = @{ Id = 'retired'; Expired = 'Expired' }
            $context = @{ Agent = $agent; Waits = @(@{ Ref = 'mcp' }); Streams = @(@{ Ref = 'http' }) }

            (Find-NetworkToolsAgentTicketToTrim $context @()).Id | Should -Be 'retired'
            $agent.Tickets.Remove('retired')
            Find-NetworkToolsAgentTicketToTrim $context @() | Should -BeNullOrEmpty
            $context.Streams = @()
            (Find-NetworkToolsAgentTicketToTrim $context @()).Id | Should -Be 'http'
        }
    }
}

Describe 'Linux web tool elevation' -Tag 'WebUI' {
    It 'checks the original account, groups and all five capability sets' {
        InModuleScope Network-Tools {
            $status = @"
Uid: 1001 1001 1001 1001
Gid: 1002 1002 1002 1002
Groups: 10 1002
CapInh: 0000000000002000
CapPrm: 0000000000002000
CapEff: 0000000000002000
CapBnd: 0000000000002000
CapAmb: 0000000000002000
"@
            $identity = [uint32[]](1001,1002,10,1002)
            (Get-LinuxToolIdentity $status) | Should -Be $identity
            Assert-LinuxToolAccess $status $identity 0x2000
            Assert-LinuxToolAccess ($status.Replace('2000','2400')) $identity 0x2400
            { Assert-LinuxToolAccess $status (1001,1002,10) 0x2000 } | Should -Throw '*requesting account*'
            { Assert-LinuxToolAccess ($status.Replace('1001 1001 1001 1001','1001 1001 0 1001')) $identity 0x2000 } |
                Should -Throw '*requesting account*'
            { Get-LinuxToolIdentity ($status.Replace('1001','0')) } | Should -Throw '*regular user*'
            { Get-LinuxToolIdentity '' } | Should -Throw '*regular user*'
            foreach ($field in 'CapInh','CapPrm','CapEff','CapBnd','CapAmb') {
                foreach ($value in '0000','2400') {
                    $wrong = $status -replace "${field}: [0-9]+", "${field}: $value"
                    { Assert-LinuxToolAccess $wrong $identity 0x2000 } | Should -Throw "*$field*"
                }
            }
        }
    }

    It 'rejects commands outside the Linux elevation allowlist before launching anything' {
        InModuleScope Network-Tools {
            { Start-LinuxToolElevation '' '' @{} 'Invoke-NetworkScan' } | Should -Throw '*ValidateSet*'
        }
    }
}

Describe 'Network Tools web UI' -Tag 'WebUI' {
    BeforeAll {
        $webFixturePorts = [Collections.Generic.HashSet[int]]::new()
        function Get-WebTestPort {
            Get-TestDualProtocolPort -UsedPorts $webFixturePorts
        }
        function Send-WebToolRequest($path,$values) {
            Invoke-RestMethod "$base/tools/$path" -Method Post -ContentType application/json -Headers @{'X-Network-Tools'='1'} -Body (ConvertTo-Json -InputObject $values)
        }
        function Wait-WebTool($id,$condition,$timeoutSeconds = 25,[int]$FailOnPort) {
            $deadline = [datetime]::UtcNow.AddSeconds($timeoutSeconds)
            while ([datetime]::UtcNow -lt $deadline) {
                $run = $observed[$id]
                if ($run -and (& $condition $run)) { return $run }
                if ($FailOnPort -and $run.status -eq 'Failed' -and $run.settings.Port -eq $FailOnPort) {
                    throw "Web tool '$id' failed on port ${FailOnPort}: $($run.message)"
                }
                $line = $reader.ReadLineAsync()
                if (!$line.Wait([timespan]::FromSeconds(12)) -or $null -eq $line.Result) { throw 'Event stream stopped.' }
                if (!$line.Result.StartsWith('data: ')) { continue }
                $event = $line.Result.Substring(6) | ConvertFrom-Json
                if ($event.reset) { $observed.Clear() }
                foreach ($run in $event.runs) { $observed[$run.slot] = $run }
                foreach ($transfer in $event.tftp) { $observed[$transfer.id] = $transfer }
            }
            throw "Timed out waiting for $id. Last update: $($observed[$id] | ConvertTo-Json -Depth 2 -Compress)"
        }
        $port = Get-WebTestPort
        $base = "http://127.0.0.1:$port"
        $manifest = (Resolve-Path $modulePath).Path
        $server = Start-ThreadJob { param($manifest,$port,$folder)
            Import-Module $manifest
            Start-NetworkToolsWebUI -Port $port -NoBrowser -OutputPath $folder
        } -ArgumentList $manifest,$port,$TestDrive
        $http = [Net.Http.HttpClient]::new()
        $observed = @{}
        for ($i = 0; $i -lt 60; $i++) {
            try { $catalog = $http.GetStringAsync("$base/tools.json").GetAwaiter().GetResult() | ConvertFrom-Json; break }
            catch { if ($server.State -eq 'Failed') { Receive-Job $server -ErrorAction Stop }; Start-Sleep -Milliseconds 100 }
        }
        $reader = [IO.StreamReader]::new($http.GetStreamAsync("$base/events").GetAwaiter().GetResult())
    }
    AfterAll {
        if ($reader) { $reader.Dispose() }
        if ($http) { $http.Dispose() }
        if ($server) { Stop-Job $server; Remove-Job $server -Force }
    }

    It 'serves idle assets promptly with a content length and conditional caching' -Tag 'WebStartup' {
        $initial = $http.GetAsync("$base/app.js").GetAwaiter().GetResult()
        try {
            $initial.EnsureSuccessStatusCode() | Out-Null
            $initial.Content.Headers.ContentLength | Should -BeGreaterThan 0
            $initial.Headers.TransferEncodingChunked | Should -Not -BeTrue
            $initial.Headers.CacheControl.NoCache | Should -BeTrue
            $initial.Headers.ETag | Should -Not -BeNullOrEmpty
            $check = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get, "$base/app.js")
            try {
                $check.Headers.IfNoneMatch.Add($initial.Headers.ETag)
                $result = $http.SendAsync($check).GetAwaiter().GetResult()
                try { $result.StatusCode | Should -Be ([Net.HttpStatusCode]::NotModified) }
                finally { $result.Dispose() }
            } finally { $check.Dispose() }
        } finally { $initial.Dispose() }
        $times = @(1..5 | ForEach-Object {
            $watch = [Diagnostics.Stopwatch]::StartNew()
            $null = $http.GetByteArrayAsync("$base/app.js").GetAwaiter().GetResult()
            $watch.Elapsed.TotalMilliseconds
        } | Sort-Object)
        $times[2] | Should -BeLessThan 75
        $http.GetStringAsync("$base/").GetAwaiter().GetResult() | Should -Match '<script id="startup-catalog" type="application/json">\{'
    }

    It 'selects web bandwidth ports that accept UDP as well as TCP' {
        for ($i = 0; $i -lt 256; $i++) {
            $port = Get-WebTestPort
            try {
                $udp = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Loopback, $port))
                $udp.Dispose()
            } catch {
                throw "Web fixture port $port rejected UDP: $($_.Exception.GetBaseException().Message)"
            }
        }
    }

    Context 'PEM certificate bundles' {
        BeforeAll {
            $key = [Security.Cryptography.RSA]::Create(2048)
            $now = [datetimeoffset]::UtcNow
            try {
                $base64 = @(1..3 | ForEach-Object {
                    $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new("CN=PEM bundle test $_", $key,
                        [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
                    $certificate = $request.CreateSelfSigned($now.AddMinutes(-1), $now.AddDays(1))
                    try { [Convert]::ToBase64String($certificate.RawData, 'InsertLineBreaks') }
                    finally { $certificate.Dispose() }
                })
            } finally { $key.Dispose() }
            $pemBlocks = @($base64 | ForEach-Object { "-----BEGIN CERTIFICATE-----`n$_`n-----END CERTIFICATE-----`n" })
            $bagAttributes = "Bag Attributes`n    friendlyName: test certificate`nsubject=CN=PEM bundle test`n"
            $annotatedBundle = $bagAttributes + ($pemBlocks -join $bagAttributes) + "issuer=CN=PEM bundle test`n"
            $bundlePath = Join-Path $TestDrive 'bundle.pem'

            function Invoke-WebCertificateConversion([string]$Pem) {
                $bytes = [Text.Encoding]::ASCII.GetBytes($Pem)
                $buffer = [IO.MemoryStream]::new()
                $writer = [IO.BinaryWriter]::new($buffer)
                try {
                    $writer.Write($bytes.Length)
                    1..4 | ForEach-Object { $writer.Write(0) }
                    $writer.Write($bytes)
                    $body = $buffer.ToArray()
                } finally { $writer.Dispose() }
                $headers = @{ Origin = $base; 'X-Network-Tools' = '1'
                    'X-Certificate-Operation' = 'convert'; 'X-Certificate-Output' = 'pem' }
                Invoke-WebRequest "$base/certificate-tools/convert" -Method Post -Headers $headers -Body $body `
                    -ContentType 'application/octet-stream' -SkipHttpErrorCheck -TimeoutSec 20
            }
        }

        Context 'with a truncated <Position> certificate block' -ForEach @(
            @{ Position = 'first'; Index = 0 }
            @{ Position = 'middle'; Index = 1 }
            @{ Position = 'final'; Index = 2 }
        ) {
            BeforeAll {
                $blocks = $pemBlocks.Clone()
                $blocks[$Index] = "-----BEGIN CERTIFICATE-----`n$($base64[$Index].Substring(0, 13))`n"
                $truncatedBundle = $blocks -join ''
                $truncationError = "Certificate $($Index + 1) of the bundle starts but has no matching END CERTIFICATE line. " +
                    'The file may have been cut off or copied only partly. Re-export or recopy the full certificate chain.'
            }

            It 'rejects the bundle in the inspector' {
                [IO.File]::WriteAllText($bundlePath, $truncatedBundle)
                { Get-TlsCertificate -LiteralPath $bundlePath } | Should -Throw $truncationError
            }

            It 'rejects the bundle in the converter' -Skip:($PSVersionTable.PSVersion -lt [version]'7.1') {
                $reply = Invoke-WebCertificateConversion $truncatedBundle
                $reply.StatusCode | Should -Be 400
                $reply.Content | Should -BeExactly $truncationError
            }

            It 'publishes the inspector error for the uploaded file' {
                $previousTlsRun = $observed.tls.id
                Send-WebToolRequest 'tls/start' @{ TlsSource = 'Local file'; FileName = 'bundle.pem'
                    CertificateData = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($truncatedBundle)) }
                $run = Wait-WebTool tls { param($state) $state.status -eq 'Failed' -and $state.id -ne $previousTlsRun }
                $run.settings.TlsSource | Should -Be 'Local file'
                $run.message | Should -BeExactly $truncationError
            }
        }

        It 'inspects all certificate blocks surrounded by OpenSSL metadata' {
            [IO.File]::WriteAllText($bundlePath, $annotatedBundle)
            (Get-TlsCertificate -LiteralPath $bundlePath).File.Certificates.Count | Should -Be 3
        }

        It 'converts all certificate blocks surrounded by OpenSSL metadata' -Skip:($PSVersionTable.PSVersion -lt [version]'7.1') {
            $reply = Invoke-WebCertificateConversion $annotatedBundle
            $reply.StatusCode | Should -Be 200
            [regex]::Matches([Text.Encoding]::ASCII.GetString($reply.Content), '-----BEGIN CERTIFICATE-----').Count | Should -Be 3
        }
    }

    It 'rejects ambiguous IPv4 in the DNS server listen form' -Tag 'StrictNetworkInput' {
        $headers = @{ 'X-Network-Tools' = '1' }
        $body = @{ ListenAddress = '127.000.000.001'; Mode = 'Authoritative'; Port = (Get-WebTestPort) } | ConvertTo-Json
        try {
            $reply = Invoke-WebRequest "$base/tools/dnsserver/start" -Method Post -Headers $headers -ContentType application/json -Body $body -SkipHttpErrorCheck
            $reply.StatusCode | Should -Be 400
            $reply.Content | Should -Match 'Did you mean 127\.0\.0\.1\?'
        } finally {
            if ($reply.StatusCode -eq 202) { Send-WebToolRequest 'dnsserver/stop' @{} }
        }
    }

    It 'rejects a shorthand TFTP server before starting a web transfer' -Tag 'StrictNetworkInput' {
        $transferId = [guid]::NewGuid().ToString('N')
        $target = [uri]::EscapeDataString($TestDrive)
        $request = "$base/tftp/client/get?server=127.1&port=1&id=$transferId&file=missing.bin&folder=$target"
        $reply = Invoke-WebRequest $request -Method Post -Headers @{ 'X-Network-Tools' = '1' } -SkipHttpErrorCheck
        $reply.StatusCode | Should -Be 400
        $reply.Content | Should -Match 'not a valid IPv4 address'
    }

    It 'validates address fields on the loopback web endpoint' -Tag 'StrictNetworkInput' {
        $headers = @{ 'X-Network-Tools' = '1'; Origin = $base }
        $invalid = @{ kind = 'scan-target'; value = '127.000.000.001/32' } | ConvertTo-Json
        $reply = Invoke-RestMethod "$base/tools/validate" -Method Post -Headers $headers -ContentType application/json -Body $invalid
        $reply.ok | Should -BeFalse
        $reply.message | Should -Match 'Did you mean 127\.0\.0\.1/32\?'
        $reply.suggestion | Should -Be '127.0.0.1/32'
        $valid = @{ kind = 'dns-name'; value = '_ldap._tcp.example.com' } | ConvertTo-Json
        (Invoke-RestMethod "$base/tools/validate" -Method Post -Headers $headers -ContentType application/json -Body $valid).ok |
            Should -BeTrue
        foreach ($blocked in @(@{ Origin = $base }, @{ 'X-Network-Tools' = '1'; Origin = 'https://example.com' })) {
            (Invoke-WebRequest "$base/tools/validate" -Method Post -Headers $blocked -ContentType application/json -Body $valid -SkipHttpErrorCheck).StatusCode |
                Should -Be 403
        }
    }

    It 'rejects a noncontiguous scan target mask on the loopback endpoint' {
        $reply = Send-WebToolRequest 'validate' @{ kind = 'scan-target'; value = '127.0.0.1, 255.0.255.0' }
        $reply.ok | Should -BeFalse
        $reply.message | Should -Match '255\.0\.255\.0.*one bits must be contiguous'
    }

    It 'accepts a scan target in <Form> form on the loopback endpoint' -ForEach @(
        @{ Form = 'blank'; Target = '' }
        @{ Form = 'whitespace'; Target = '  ' }
        @{ Form = 'single address'; Target = '127.0.0.1' }
        @{ Form = '/31 CIDR'; Target = '127.0.0.0/31' }
        @{ Form = '/32 CIDR'; Target = '127.0.0.1/32' }
        @{ Form = 'comma and spaced mask'; Target = '127.0.0.1, 255.255.255.254' }
    ) {
        $reply = Send-WebToolRequest 'validate' @{ kind = 'scan-target'; value = $Target }
        $reply.ok | Should -BeTrue -Because $reply.message
    }

    It 'serves and refreshes the local socket table' -Tag 'LocalSockets' {
        $tool = $catalog.tools | Where-Object id -eq sockets
        $tool.group | Should -Be 'Measure'
        $tool.action | Should -Be 'Refresh sockets'
        $tool.columns | Should -Contain 'ProcessName'
        $udp = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 0))
        try {
            $filter = @{ Protocol = 'UDP'; AddressFamily = 'IPv4'; LocalPort = $udp.Client.LocalEndPoint.Port; ProcessId = $PID }
            Send-WebToolRequest 'sockets/start' $filter
            $initial = Wait-WebTool sockets { param($run) $run.status -in 'Completed', 'Failed' }
            $initial.status | Should -Be 'Completed' -Because $initial.message
            $initial.rows.Count | Should -Be 1
            $initial.rows[0].Protocol | Should -Be 'UDP'
            $initial.rows[0].LocalPort | Should -Be $filter.LocalPort
            $initial.rows[0].ProcessId | Should -Be $PID
        } finally { $udp.Dispose() }
        Send-WebToolRequest 'sockets/start' $filter
        $refreshed = Wait-WebTool sockets {
            param($run) $run.id -ne $initial.id -and $run.status -in 'Completed', 'Failed'
        }
        $refreshed.status | Should -Be 'Completed' -Because $refreshed.message
        $refreshed.rows.Count | Should -Be 0
    }

    It 'serves the web UI on an OS-assigned port when all default ports are busy' {
        $blockers = @()
        $fallbackServer = $null
        try {
            foreach ($blockedPort in 13579, 17080) {
                $blocker = [Net.HttpListener]::new()
                $blockers += $blocker
                $blocker.Prefixes.Add("http://127.0.0.1:$blockedPort/")
                try {
                    $blocker.Start()
                } catch [Net.HttpListenerException] {
                    if ($_.Exception.GetBaseException().NativeErrorCode -notin 183, 32, 10048, 400, 98) { throw }
                }
            }
            $fallbackServer = Start-ThreadJob -ArgumentList $manifest,$TestDrive {
                param($manifest,$folder)
                Import-Module $manifest -ErrorAction Stop
                Start-NetworkToolsWebUI -NoBrowser -OutputPath $folder
            }
            for ($i = 0; $i -lt 60; $i++) {
                $messages = @()
                Receive-Job $fallbackServer -InformationVariable messages -InformationAction SilentlyContinue -ErrorAction Stop
                $startup = [regex]::Match(($messages -join ' '), 'listening at (http://127\.0\.0\.1:\d+)/')
                if ($startup.Success) { break }
                Start-Sleep -Milliseconds 100
            }
            $startup.Success | Should -BeTrue
            $fallbackBase = [uri]$startup.Groups[1].Value
            ($fallbackBase.Port -in 13579, 17080) | Should -BeFalse
            $fallbackCatalog = Invoke-RestMethod ([uri]::new($fallbackBase, 'tools.json')) -TimeoutSec 5
            $fallbackCatalog.agent.port | Should -Be $fallbackBase.Port
            $fallbackCatalog.tools.Count | Should -Be $catalog.tools.Count
            $request = Invoke-WebRequest ([uri]::new($fallbackBase, 'tools/subnetcalc/start')) -Method Post -ContentType application/json `
                -Headers @{'X-Network-Tools'='1'; Origin=$fallbackBase.GetLeftPart([UriPartial]::Authority)} -Body '{"SubnetAddress":"10.2.3.4/20"}' -TimeoutSec 5
            $request.StatusCode | Should -Be 202
        } finally {
            if ($fallbackServer) { Remove-Job $fallbackServer -Force }
            foreach ($blocker in $blockers) { $blocker.Close() }
        }
    }

    It 'reports a listener conflict for an explicitly requested busy port' {
        $duplicate = Start-ThreadJob -ArgumentList $manifest,$port,$TestDrive {
            param($manifest,$port,$folder)
            Import-Module $manifest -ErrorAction Stop
            Start-NetworkToolsWebUI -Port $port -NoBrowser -OutputPath $folder
        }
        try {
            $null = Wait-Job $duplicate -Timeout 6
            $duplicate.State | Should -Be 'Failed'
            $listenerError = try { Receive-Job $duplicate -ErrorAction Stop } catch { $_.Exception.GetBaseException() }
            $listenerError | Should -BeOfType ([Net.HttpListenerException])
        } finally {
            Remove-Job $duplicate -Force
        }
    }

    It 'shuts down from the local origin <Scenario>' -Tag 'WebShutdown' -TestCases @(
        @{ Scenario = 'with no active inspection'; InspectTls = $false }
        @{ Scenario = 'with a TLS handshake awaiting a response'; InspectTls = $true }
    ) {
        param ($Scenario, $InspectTls)
        $shutdownPort = Get-WebTestPort
        $shutdownBase = "http://127.0.0.1:$shutdownPort"
        $shutdownServer = Start-ThreadJob -ArgumentList $manifest,$shutdownPort,$TestDrive {
            param($manifest,$port,$folder)
            Import-Module $manifest -ErrorAction Stop
            Start-NetworkToolsWebUI -Port $port -NoBrowser -OutputPath $folder
        }
        try {
            for ($i = 0; $i -lt 60; $i++) {
                try { $null = Invoke-WebRequest "$shutdownBase/tools.json" -TimeoutSec 2; break }
                catch { if ($shutdownServer.State -eq 'Failed') { Receive-Job $shutdownServer -ErrorAction Stop }; Start-Sleep -Milliseconds 100 }
            }
            (Invoke-WebRequest "$shutdownBase/shutdown" -Method Post -Headers @{'X-Network-Tools'='1'} -SkipHttpErrorCheck -TimeoutSec 5).StatusCode | Should -Be 403
            (Invoke-WebRequest "$shutdownBase/shutdown" -Method Post -Headers @{'X-Network-Tools'='1'; Origin='http://other.invalid'} -SkipHttpErrorCheck -TimeoutSec 5).StatusCode | Should -Be 403
            (Invoke-WebRequest "$shutdownBase/shutdown" -Method Post -Headers @{Origin=$shutdownBase} -SkipHttpErrorCheck -TimeoutSec 5).StatusCode | Should -Be 403
            $shutdownServer.State | Should -Be 'Running'
            if ($InspectTls) {
                $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
                $listener.Start()
                $request = @{ ComputerName = "127.0.0.1:$($listener.LocalEndpoint.Port)"; TimeoutMs = 60000 }
                $start = Invoke-WebRequest "$shutdownBase/tools/tls/start" -Method Post -Headers @{'X-Network-Tools'='1'} `
                    -ContentType application/json -Body (ConvertTo-Json $request) -SkipHttpErrorCheck -TimeoutSec 5
                $start.StatusCode | Should -Be 202 -Because $start.Content
                $accept = $listener.AcceptTcpClientAsync()
                $accept.Wait(15000) | Should -BeTrue -Because 'the TLS inspector must connect before shutdown'
                $peer = $accept.Result
                $peer.ReceiveTimeout = 5000
                $peer.GetStream().ReadByte() | Should -Be 22 -Because 'the client sent a TLS handshake record'
                # Leave the connection open and silent until shutdown completes.
            }
            (Invoke-WebRequest "$shutdownBase/shutdown" -Method Post -Headers @{'X-Network-Tools'='1'; Origin=$shutdownBase} -TimeoutSec 5).StatusCode | Should -Be 202
            $null = Wait-Job $shutdownServer -Timeout 5
            $shutdownServer.State | Should -Be 'Completed' -Because 'shutdown should finish within five seconds'
            $messages = @()
            Receive-Job $shutdownServer -InformationVariable messages -InformationAction SilentlyContinue -ErrorAction Stop
            ($messages -join ' ') | Should -Match 'shut down from the web UI'
        } finally {
            if ($peer) { $peer.Dispose() }
            if ($listener) { $listener.Stop() }
            Remove-Job $shutdownServer -Force
        }
    }

    It 'defaults the SNMP server to UDP 161 and guards privileged starts' -Tag SnmpServer {
        $catalog.tools.Where({ $_.id -eq 'snmpserver' })[0].overrides.Port.placeholder | Should -Be '161'
        $catalog.udpBind.available | Should -BeOfType ([bool])
        $catalog.udpBind.canElevate | Should -BeOfType ([bool])
        $request = @{
            Method = 'Post'; ContentType = 'application/json'; Headers = @{ 'X-Network-Tools' = '1' }
            Body = '{"Mode":"Host","ListenAddress":"127.0.0.1"}'; SkipHttpErrorCheck = $true
        }
        (Invoke-WebRequest "$base/tools/snmpserver/elevate" @request).StatusCode | Should -Be 403
        if (!$catalog.udpBind.available -and $catalog.udpBind.firstUnprivilegedPort -gt 161) {
            $response = Invoke-WebRequest "$base/tools/snmpserver/start" @request
            $response.StatusCode | Should -Be 403
            $response.Content | Should -Match 'UDP port 161 requires CAP_NET_BIND_SERVICE'
            $timeout = [Threading.CancellationTokenSource]::new(5000)
            try { { Invoke-SnmpServer -StopToken $timeout.Token } | Should -Throw '*CAP_NET_BIND_SERVICE*' }
            finally { $timeout.Dispose() }
        }
    }

    It 'keeps the dashboard responsive and supersedes SNMP validation for the same editor' -Tag SnmpServer {
        $editor = [guid]::NewGuid().ToString('N')
        $largeJson = '[' + ((1..20000 | ForEach-Object { '{"Oid":"1.3.' + $_ + '","Type":"Integer","Value":0}' }) -join ',') + ']'
        $requests = foreach ($value in $largeJson, '[{"Oid":"1.3.1","Type":"Integer","Value":0}]') {
            $request = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Post, "$base/tools/validate")
            $request.Headers.Add('X-Network-Tools', '1')
            $request.Headers.Add('X-Network-Tools-Validation', $editor)
            $body = @{ kind = 'snmp-records'; value = $value } | ConvertTo-Json -Compress
            $request.Content = [Net.Http.StringContent]::new($body, [Text.Encoding]::UTF8, 'application/json')
            $request
        }
        try {
            $first = $http.SendAsync($requests[0])
            Start-Sleep -Milliseconds 250
            $catalogRequest = $http.GetStringAsync("$base/tools.json")
            $catalogRequest.Wait(5000) | Should -BeTrue -Because 'the request loop must stay responsive during batch validation'
            $first.IsCompleted | Should -BeFalse
            $newer = $http.SendAsync($requests[1])
            $first.Wait(5000) | Should -BeTrue
            [int]$first.Result.StatusCode | Should -Be 409
            $newer.Wait(10000) | Should -BeTrue
            [int]$newer.Result.StatusCode | Should -Be 200
            $result = $newer.Result.Content.ReadAsStringAsync().GetAwaiter().GetResult() | ConvertFrom-Json
            $result.ok | Should -BeTrue
            $result.total | Should -Be 0
        } finally {
            foreach ($request in $requests) { $request.Dispose() }
            if ($first -and $first.IsCompletedSuccessfully) { $first.Result.Dispose() }
            if ($newer -and $newer.IsCompletedSuccessfully) { $newer.Result.Dispose() }
        }
    }

    It 'frees a SNMP validation slot on <Close>' -Tag SnmpServer -ForEach @(
        @{ Close = 'editor teardown' }
        @{ Close = 'client disconnect' }
    ) {
        $largeJson = '[' + ((1..20000 | ForEach-Object { '{"Oid":"1.3.' + $_ + '","Type":"Integer","Value":0}' }) -join ',') + ']'
        $editors = @(1..4 | ForEach-Object { [guid]::NewGuid().ToString('N') })
        $validationOwner = [guid]::NewGuid().ToString('N')
        $requests = [Collections.Generic.List[Net.Http.HttpRequestMessage]]::new()
        $responses = [Collections.Generic.List[Threading.Tasks.Task[Net.Http.HttpResponseMessage]]]::new()
        function Send-ValidationRequest($method, $editor, $value) {
            $request = [Net.Http.HttpRequestMessage]::new($method, "$base/tools/validate")
            $requests.Add($request)
            $request.Headers.Add('X-Network-Tools', '1')
            $request.Headers.Add('X-Network-Tools-Validation', $editor)
            if ($editor -ceq $editors[0]) { $request.Headers.Add('X-Network-Tools-Owner', $validationOwner) }
            if ($method -eq [Net.Http.HttpMethod]::Post) {
                $body = @{ kind = 'snmp-records'; value = $value } | ConvertTo-Json -Compress
                $request.Content = [Net.Http.StringContent]::new($body, [Text.Encoding]::UTF8, 'application/json')
            }
            $task = $http.SendAsync($request)
            $responses.Add($task)
            return $task
        }
        $post = [Net.Http.HttpMethod]::Post
        $delete = [Net.Http.HttpMethod]::Delete
        $next = [guid]::NewGuid().ToString('N')
        $valid = '[{"Oid":"1.3.1","Type":"Integer","Value":0}]'
        $eventsClient = $null
        try {
            if ($Close -eq 'client disconnect') {
                $eventsUri = [uri]$base
                $eventsClient = [Net.Sockets.TcpClient]::new()
                $eventsClient.ReceiveTimeout = 5000
                $eventsClient.LingerState = [Net.Sockets.LingerOption]::new($true, 0)
                $eventsClient.Connect($eventsUri.Host, $eventsUri.Port)
                $stream = $eventsClient.GetStream()
                $packet = [Text.Encoding]::ASCII.GetBytes("GET /events?owner=$validationOwner HTTP/1.1`r`nHost: $($eventsUri.Authority)`r`n`r`n")
                $stream.Write($packet, 0, $packet.Length)
                $stream.ReadByte() | Should -Be ([int][char]'H')
            }
            $batches = @(foreach ($editor in $editors) { Send-ValidationRequest $post $editor $largeJson })
            Start-Sleep -Milliseconds 250
            $full = Send-ValidationRequest $post $next $valid
            $full.Wait(5000) | Should -BeTrue
            [int]$full.Result.StatusCode | Should -Be 429
            if ($eventsClient) {
                $eventsClient.Dispose()
            } else {
                $closed = Send-ValidationRequest $delete $editors[0]
                $closed.Wait(5000) | Should -BeTrue
                [int]$closed.Result.StatusCode | Should -Be 204
            }
            $batches[0].Wait(5000) | Should -BeTrue
            [int]$batches[0].Result.StatusCode | Should -Be 409

            $timer = [Diagnostics.Stopwatch]::StartNew()
            do {
                $newer = Send-ValidationRequest $post $next $valid
                $newer.Wait(5000) | Should -BeTrue
                if ([int]$newer.Result.StatusCode -ne 429) { break }
                Start-Sleep -Milliseconds 100
            } while ($timer.ElapsedMilliseconds -lt 5000)
            [int]$newer.Result.StatusCode | Should -Be 200
            ($newer.Result.Content.ReadAsStringAsync().GetAwaiter().GetResult() | ConvertFrom-Json).ok | Should -BeTrue
        } finally {
            if ($eventsClient) { $eventsClient.Dispose() }
            foreach ($editor in $editors) {
                $null = (Send-ValidationRequest $delete $editor).Wait(5000)
            }
            foreach ($request in $requests) { $request.Dispose() }
            foreach ($response in $responses) {
                if ($response.IsCompletedSuccessfully) { $response.Result.Dispose() }
            }
        }
    }

    It 'logs SNMP faults mode and serves invalid values without exposing the community in events' -Tag SnmpServer {
        $catalog.tools.Where({ $_.id -eq 'snmpserver' })[0].group | Should -Be 'Servers'
        $settings = @{
            Mode = 'Custom'; Community = 'fixture-only'; ListenAddress = '127.0.0.1'; Port = 0; AllowFaults = $true
            OidJson = '[{"Oid":"1.3.6.1.2.1.1.3.0","Type":"TimeTicks","Value":-1}]'
        }
        $validation = Invoke-RestMethod "$base/tools/validate" -Method Post -ContentType application/json `
            -Headers @{ 'X-Network-Tools' = '1' } -Body (@{ kind = 'snmp-records'; value = $settings.OidJson } | ConvertTo-Json)
        $validation.ok | Should -BeFalse
        $validation.issues[0].field | Should -Be 'Value'
        $validation.issues[0].advisory | Should -BeTrue
        $validation.issues[0].message | Should -Be 'TimeTicks needs a whole number from 0 to 4294967295.'
        Send-WebToolRequest 'snmpserver/start' $settings
        try {
            $run = Wait-WebTool snmpserver { param($r) $r.rows.Count -or $r.status -eq 'Failed' }
            $run.status | Should -Be 'Running' -Because $run.message
            $faultsMessage = 'Faults mode is on. Invalid values are served as entered so you can test how clients handle them.'
            $run.rows[0].Result | Should -BeLike "*$faultsMessage"
            $run.settings.AllowFaults | Should -BeTrue
            $run.settings.Mode | Should -Be 'Custom'
            $run.settings.Port | Should -Be 0
            $run.settings.OidJson | Should -BeNullOrEmpty
            ($run | ConvertTo-Json -Depth 6) | Should -Not -Match 'fixture-only'
            $endpoint = [Net.IPEndPoint]::Parse($run.rows[0].Endpoint)
            InModuleScope Network-Tools -Parameters @{Endpoint=$endpoint} {
                param($Endpoint)
                $client = [Net.Sockets.UdpClient]::new()
                try {
                    $client.Connect($Endpoint)
                    $client.Client.ReceiveTimeout = 2000
                    $peer = $null
                    $pdu = ConvertTo-SnmpPduBytes -PduType 0xA0 -RequestId 123 -Varbinds $script:IfMib.SysUpTime
                    foreach ($community in 'wrong','fixture-only') {
                        $bytes = ConvertTo-SnmpCommunityMessage 1 $community $pdu
                        [void]$client.Send($bytes,$bytes.Length)
                    }
                    $reply = $client.Receive([ref]$peer)
                    (ConvertFrom-SnmpMessage $reply -Envelope).Community | Should -Be 'fixture-only'
                    [BitConverter]::ToString($reply) | Should -Match '43-01-FF$'
                } finally { $client.Dispose() }
            }
            $query = Wait-WebTool snmpserver { param($r) $r.rows.Count -gt 1 }
            $query.rows[1].Operation | Should -Be 'Get'
        } finally {
            Send-WebToolRequest 'snmpserver/stop' @{}
            $null = Wait-WebTool snmpserver { param($r) $r.status -in 'Stopped','Failed' }
        }
    }

    It 'streams encrypted v3 SET creations, updates and rejections without exposing USM secrets' -Tag SnmpServer {
        $settings = @{
            Mode='Custom'; Version='3'; UserName='lab'; ListenAddress='127.0.0.1'; Port=0
            AuthProtocol='SHA256'; AuthPassword='test-auth-pass'; PrivPassword='test-priv-pass'; Context='rack'
            AllowWrite=$true; OidJson='[]'
        }
        $previous = $observed['snmpserver'].id
        Send-WebToolRequest 'snmpserver/start' $settings
        try {
            $run = Wait-WebTool snmpserver { param($r) $r.id -ne $previous -and ($r.rows.Count -or $r.status -eq 'Failed') }
            $run.status | Should -Be 'Running' -Because $run.message
            $run.rows[0].Result | Should -Be 'SET enabled'
            $endpoint = [Net.IPEndPoint]::Parse($run.rows[0].Endpoint)
            InModuleScope Network-Tools -Parameters @{Port=$endpoint.Port} {
                param($Port)
                $s = New-SnmpSession 127.0.0.1 -Port $Port -UserName lab -AuthProtocol SHA256 -AuthPassword 'test-auth-pass' -PrivPassword 'test-priv-pass' -Context rack
                try {
                    Initialize-SnmpV3Engine $s
                    foreach ($value in 1,2,'wrong') {
                        $id = New-SnmpRequestId $s
                        $row = @{ Oid='1.3.6.1';Type=if ($value -is [string]) { 'OctetString' } else { 'Integer' };Value=$value }
                        $pdu = ConvertTo-SnmpPduBytes -PduType 0xA3 -RequestId $id -Varbinds $row
                        Send-SnmpDatagram $s (ConvertTo-SnmpV3Message $s $id $pdu)
                        $data = Receive-SnmpDatagram $s 2000
                        $message = ConvertFrom-SnmpMessage $data -Envelope
                        $message.Flags | Should -Be 3
                        $message.MsgId | Should -Be $id
                        $reply = (Resolve-SnmpV3Message $s $data $message).Pdu
                        $reply.RequestId | Should -Be $id
                        $reply.ErrorStatus | Should -Be $(if ($value -is [string]) { 7 } else { 0 })
                    }
                    (Invoke-SnmpGet $s '1.3.6.1')['1.3.6.1'].Value | Should -Be 2
                } finally { Close-SnmpSession $s }
            }
            $run = Wait-WebTool snmpserver { param($r) $r.rows.Count -ge 5 }
            $run.rows[1..3].Result | Should -Be @('Created','Updated','wrongType')
            $run.rows[2].OldValue | Should -Be '1'
            $run.rows[2].NewValue | Should -Be '2'
            $run.rows[3].OldValue | Should -Be '2'
            ($run | ConvertTo-Json -Depth 8) | Should -Not -Match 'test-(auth|priv)-pass'
        } finally {
            Send-WebToolRequest 'snmpserver/stop' @{}
            $null = Wait-WebTool snmpserver { param($r) $r.status -in 'Stopped','Failed' }
        }
    }

    It 'lets an agent read tools, fill in a form and follow the run the user starts' -Tag 'Agent' {
        $script:mcpId = 0
        $invokeMcp = {
            param ($method, $params)
            $script:mcpId++
            $body = ConvertTo-Json -InputObject ([ordered]@{ jsonrpc = '2.0'; id = $script:mcpId; method = $method; params = $params }) -Depth 10 -Compress
            Invoke-RestMethod "$base/mcp" -Method Post -ContentType application/json -Body $body -TimeoutSec 15
        }
        $callTool = { param ($name, $arguments = @{}) (& $invokeMcp 'tools/call' @{ name = $name; arguments = $arguments }).result }
        $readTool = { param ($name, $arguments = @{}) (& $callTool $name $arguments).content[0].text | ConvertFrom-Json }

        $init = & $invokeMcp 'initialize' @{ protocolVersion = '2025-03-26'; capabilities = @{}; clientInfo = @{ name = 'pester'; version = '1' } }
        $init.result.protocolVersion | Should -Be '2025-03-26'
        $init.result.serverInfo.name | Should -Be 'network-tools'
        (& $invokeMcp 'tools/list' @{}).result.tools.name |
            Should -Be @('get_status', 'list_tools', 'describe_tool', 'read_doc', 'get_run', 'prefill_form', 'wait_for_run', 'get_events', 'stop_run', 'stop_all')
        (Invoke-RestMethod "$base/agent/info").name | Should -Be 'network-tools'
        (Invoke-WebRequest "$base/agents/skill.md").Content | Should -Match 'Security model'
        (& $invokeMcp 'resources/read' @{ uri = 'network-tools://skill' }).result.contents[0].text | Should -Match 'Never run'
        (Invoke-WebRequest "$base/mcp" -SkipHttpErrorCheck).StatusCode | Should -Be 405
        (Invoke-WebRequest "$base/mcp" -Method Post -ContentType application/json -Body '{"jsonrpc":"2.0","method":"notifications/initialized"}').StatusCode |
            Should -Be 202

        $description = & $readTool describe_tool @{ tool = 'subnetcalc' }
        $description.fields.name | Should -Contain 'SubnetAddress'
        $description.document | Should -Be 'tools/invoke-subnetcalculator'
        $rejected = & $callTool prefill_form @{ tool = 'monitor'; values = @{ ComputerName = '192.0.2.1'; AuthPassword = 'secret' } }
        $rejected.isError | Should -BeTrue
        $rejected.content[0].text | Should -Match 'Leave AuthPassword for the user'
        (& $callTool prefill_form @{ tool = 'subnetcalc'; values = @{ subnetaddress = '10.0.0.0/8' } }).content[0].text | Should -Match 'case-sensitive'
        $numericPorts = & $readTool prefill_form @{ tool = 'tcp'; values = @{ ComputerName = '127.0.0.1'; Port = @(13579, 17080) } }
        $numericPorts.ticket | Should -Match '^t[a-f0-9]{32}$'
        # The browser reports fields its settings hide, and the agent sees them before the user starts.
        Invoke-WebRequest "$base/agent/prefill/$($numericPorts.ticket)" -Method Post -ContentType application/json `
            -Headers @{ 'X-Network-Tools' = '1'; Origin = $base } -Body '{"tab":"tcp","hidden":["Port","NotSet"]}' -TimeoutSec 5 | Out-Null
        $hiddenState = & $readTool get_run @{ run = $numericPorts.ticket }
        $hiddenState.hiddenFields | Should -Be @('Port')
        $hiddenState.summary | Should -Match 'hides Port'
        # A newer prefill of the same form retires the older one, which ends its waits.
        $newer = & $readTool prefill_form @{ tool = 'tcp'; values = @{ ComputerName = '127.0.0.1'; Port = @(13579) } }
        $replaced = & $readTool wait_for_run @{ run = $numericPorts.ticket; seconds = 0 }
        $replaced.status | Should -Be 'Replaced'
        $replaced.summary | Should -Match $newer.ticket

        $prefill = & $readTool prefill_form @{ tool = 'subnetcalc'; values = @{ SubnetAddress = '10.9.8.7/16' } }
        $prefill.ticket | Should -Match '^t[a-f0-9]{32}$'
        $prefill.waitCommand | Should -Match "Wait-NetworkToolsRun -Port $port -Run $($prefill.ticket)"
        $prefill.watchCommand | Should -Match "Watch-NetworkToolsEvent -Port $port"
        $prefill.waiting | Should -Match 'start watchCommand once'
        $prefill.waitUrl | Should -Be "$base/agent/wait?run=$($prefill.ticket)"
        (& $readTool wait_for_run @{ run = $prefill.ticket; seconds = 0 }).status | Should -Be 'Pending'

        $applied = Invoke-WebRequest "$base/agent/prefill/$($prefill.ticket)" -Method Post -ContentType application/json `
            -Headers @{ 'X-Network-Tools' = '1'; Origin = $base } -Body '{}' -TimeoutSec 5
        $applied.StatusCode | Should -Be 204
        # The server holds starts for a moment after the browser applies a prefill, whoever sends them.
        $held = Invoke-WebRequest "$base/tools/subnetcalc/start" -Method Post -ContentType application/json -Body '{"SubnetAddress":"10.9.8.7/16"}' `
            -Headers @{ 'X-Network-Tools' = '1' } -SkipHttpErrorCheck -TimeoutSec 5
        $held.StatusCode | Should -Be 409
        $held.Content | Should -Match 'An agent just changed this form'
        $holdEnds = [datetime]::UtcNow.AddSeconds(3.2)
        while ([datetime]::UtcNow -lt $holdEnds) { Start-Sleep -Milliseconds 100 }
        $waiter = Start-ThreadJob -ArgumentList $manifest, $port, $prefill.ticket {
            param ($manifest, $port, $ticket)
            Import-Module $manifest -ErrorAction Stop
            Wait-NetworkToolsRun -Port $port -Run $ticket
        }
        try {
            # The browser sends the ticket of the prefill the user starts.
            Invoke-RestMethod "$base/tools/subnetcalc/start" -Method Post -ContentType application/json -Body '{"SubnetAddress":"10.9.8.7/16"}' `
                -Headers @{ 'X-Network-Tools' = '1'; 'X-Network-Tools-Ticket' = $prefill.ticket } | Out-Null
            $finished = & $readTool wait_for_run @{ run = $prefill.ticket }
            $finished.status | Should -Be 'Completed'
            $finished.ticket | Should -Be $prefill.ticket
            # Read this run off the shared event stream and forget it, so later tests that wait for a subnetcalc run see only their own.
            (Wait-WebTool subnetcalc { param($r) $r.id -eq $finished.run -and $r.status -eq 'Completed' }).rows[0].SubnetMask | Should -Be '255.255.0.0'
            $observed.Remove('subnetcalc')
            $null = Wait-Job $waiter -Timeout 20
            $line = Receive-Job $waiter -ErrorAction Stop
            @($line).Count | Should -Be 1
            ($line | ConvertFrom-Json).run | Should -Be $finished.run
        } finally { Remove-Job $waiter -Force }
        # The curl-friendly wait endpoint answers at once for a finished run.
        $waited = $http.GetStringAsync($prefill.waitUrl).GetAwaiter().GetResult() | ConvertFrom-Json
        # A wait with a timeout ends with a wait-timeout line while the run is still pending.
        $pendingTicket = (& $readTool prefill_form @{ tool = 'subnetcalc'; values = @{ SubnetAddress = '10.1.0.0/16' } }).ticket
        $expired = $http.GetStringAsync("$base/agent/wait?run=$pendingTicket&timeout=1").GetAwaiter().GetResult() | ConvertFrom-Json
        $expired.type | Should -Be 'wait-timeout'
        $expired.status | Should -Be 'Pending'
        (Wait-NetworkToolsRun -Port $port -Run $pendingTicket -TimeoutSeconds 1 | ConvertFrom-Json).type | Should -Be 'wait-timeout'
        $waited.type | Should -Be 'run-finished'
        $waited.run | Should -Be $finished.run
        $detail = & $readTool get_run @{ run = $prefill.ticket }
        $detail.rows[0].SubnetMask | Should -Be '255.255.0.0'
        $detail.settings.SubnetAddress | Should -Be '10.9.8.7/16'
        $events = (& $readTool get_events @{ since = 0 }).events
        @($events.Where({ $_.ticket -eq $prefill.ticket }).type) | Should -Be @('prefill-applied', 'run-started', 'run-finished')
        (& $readTool get_status).runs.Where({ $_.run -eq $finished.run }).ticket | Should -Be $prefill.ticket

        # The command-line client reaches the same tools.
        $listing = Invoke-NetworkToolsMcpClient -Port $port
        $listing | Should -Match "Network Tools MCP tools at $([regex]::Escape($base))/"
        $listing | Should -Match '(?m)^prefill_form\r?$'
        $listing | Should -Match 'tool \(string, required\)'
        (Invoke-NetworkToolsMcpClient get_run @{ run = $prefill.ticket } -Port $port | ConvertFrom-Json).run | Should -Be $finished.run
        (Invoke-NetworkToolsMcpClient describe_tool '{"tool":"subnetcalc"}' -Port $port | ConvertFrom-Json).fields.name | Should -Contain 'SubnetAddress'
        { Invoke-NetworkToolsMcpClient prefill_form @{ tool = 'subnetcalc'; values = @{ subnetaddress = 'x' } } -Port $port } | Should -Throw '*case-sensitive*'
        { Invoke-NetworkToolsMcpClient bogus -Port $port } | Should -Throw '*Unknown tool: bogus. Run Invoke-NetworkToolsMcpClient without a tool name*'
    }

    It 'blocks agents except for stopping, and only the page can change the block' -Tag 'Agent' {
        $script:mcpId = 100
        $callTool = {
            param ($name, $arguments = @{})
            $script:mcpId++
            $body = ConvertTo-Json -InputObject ([ordered]@{ jsonrpc = '2.0'; id = $script:mcpId; method = 'tools/call'; params = @{ name = $name; arguments = $arguments } }) -Depth 10 -Compress
            (Invoke-RestMethod "$base/mcp" -Method Post -ContentType application/json -Body $body -TimeoutSec 15).result
        }
        $setBlocked = {
            param ([bool]$blocked)
            Invoke-WebRequest "$base/agent/block" -Method Post -ContentType application/json -Headers @{ 'X-Network-Tools' = '1'; Origin = $base } `
                -Body (ConvertTo-Json @{ blocked = $blocked } -Compress) -TimeoutSec 5
        }
        $share = [IO.Directory]::CreateDirectory((Join-Path $TestDrive 'agent-block-tftp')).FullName
        (Invoke-WebRequest "$base/agent/block" -Method Post -ContentType application/json -Headers @{ 'X-Network-Tools' = '1' } `
            -Body '{"blocked":true}' -SkipHttpErrorCheck -TimeoutSec 5).StatusCode | Should -Be 403
        $since = ((& $callTool get_status).content[0].text | ConvertFrom-Json).lastEvent
        $watcher = Start-ThreadJob -ArgumentList $manifest, $port, $since {
            param ($manifest, $port, $since)
            Import-Module $manifest -ErrorAction Stop
            Watch-NetworkToolsEvent -Port $port -Since $since
        }
        Send-WebToolRequest 'tftpserver/start' @{ Path = $share; Port = 0 }
        try {
            $running = Wait-WebTool tftpserver { param($r) $r.status -eq 'Running' -and $r.rows.Count -and $r.rows[0].Operation -eq 'Listen' }
            for ($i = 0; $i -lt 100 -and !(@(Receive-Job $watcher -Keep) -match 'run-started'); $i++) { Start-Sleep -Milliseconds 100 }
            (& $setBlocked $true).StatusCode | Should -Be 204
            $blocked = & $callTool get_status
            $blocked.isError | Should -BeTrue
            $blocked.content[0].text | Should -Match 'Block agents switch'
            $blocked.content[0].text | Should -Match 'stop_run and stop_all still work'
            (Invoke-WebRequest "$base/agent/wait?run=$($running.id)" -SkipHttpErrorCheck -TimeoutSec 5).StatusCode | Should -Be 403
            $stopped = (& $callTool stop_run @{ tool = 'tftpserver' }).content[0].text | ConvertFrom-Json
            $stopped.message | Should -Match 'Stopping'
            Wait-WebTool tftpserver { param($r) $r.status -eq 'Stopped' } | Out-Null
            for ($i = 0; $i -lt 50 -and !(@(Receive-Job $watcher -Keep) -match 'agent-blocked'); $i++) { Start-Sleep -Milliseconds 100 }
            $lines = @(Receive-Job $watcher -Keep)
            ($lines -match '"type":"run-started"').Count | Should -BeGreaterThan 0
            ($lines -match '"type":"agent-blocked"').Count | Should -Be 1
            # Nothing the user does while agents are blocked reaches the event stream.
            ($lines -match '"type":"run-finished"').Count | Should -Be 0
        } finally {
            & $setBlocked $false | Out-Null
            Remove-Job $watcher -Force
            Send-WebToolRequest 'tftpserver/stop' @{}
        }
        (& $callTool get_status).isError | Should -BeFalse
        ((& $callTool get_run @{ run = $running.id }).content[0].text | ConvertFrom-Json).status | Should -Be 'Stopped'
    }

    It 'follows a TFTP client transfer that the user starts from an agent prefill' -Tag 'Agent' {
        $callTool = {
            param ($name, $arguments = @{})
            $body = ConvertTo-Json -InputObject ([ordered]@{ jsonrpc = '2.0'; id = 1; method = 'tools/call'; params = @{ name = $name; arguments = $arguments } }) -Depth 10 -Compress
            (Invoke-RestMethod "$base/mcp" -Method Post -ContentType application/json -Body $body -TimeoutSec 15).result.content[0].text | ConvertFrom-Json
        }
        $share = [IO.Directory]::CreateDirectory((Join-Path $TestDrive 'agent-tftp-share')).FullName
        $folder = [IO.Directory]::CreateDirectory((Join-Path $TestDrive 'agent-tftp-local')).FullName
        [IO.File]::WriteAllText((Join-Path $share 'agent.txt'), 'agent transfer')
        Send-WebToolRequest 'tftpserver/start' @{ Path = $share; Port = 0 }
        try {
            $listening = Wait-WebTool tftpserver { param($r) $r.status -eq 'Running' -and $r.rows.Count -and $r.rows[0].Operation -eq 'Listen' }
            $tftpPort = $listening.rows[0].Port
            $prefill = & $callTool prefill_form @{ tool = 'tftpclient'; values = @{ TftpHost = '127.0.0.1'; Port = $tftpPort; TftpRemoteFile = 'agent.txt'; TftpFolder = $folder } }
            $transferId = [guid]::NewGuid().ToString('N')
            $query = "server=127.0.0.1&port=$tftpPort&folder=$([uri]::EscapeDataString($folder))&id=$transferId&file=agent.txt"
            (Invoke-WebRequest "$base/tftp/client/get?$query" -Method Post -Headers @{ 'X-Network-Tools' = '1'; 'X-Network-Tools-Ticket' = $prefill.ticket } -TimeoutSec 10).StatusCode |
                Should -Be 202
            $finished = & $callTool wait_for_run @{ run = $prefill.ticket }
            $finished.status | Should -Be 'Completed'
            $finished.run | Should -Be $transferId
            Wait-WebTool $transferId { param($r) $r.status -eq 'Completed' } | Out-Null
            $transfer = & $callTool get_run @{ run = $prefill.ticket }
            $transfer.tool | Should -Be 'tftpclient'
            $transfer.rowsTotal | Should -Be 0
            $transfer.bytes | Should -Be 14
            $transfer.operation | Should -Be 'get'
        } finally {
            Send-WebToolRequest 'tftpserver/stop' @{}
            Wait-WebTool tftpserver { param($r) $r.status -eq 'Stopped' } | Out-Null
        }
    }

    It 'connects an MCP client through the stdio bridge' -Tag 'Agent' {
        $startBridge = {
            param ([string]$arguments)
            $info = [Diagnostics.ProcessStartInfo]::new((Join-Path $PSHOME ($IsWindows ? 'pwsh.exe' : 'pwsh')))
            foreach ($value in '-NoProfile', '-NonInteractive', '-Command', "Import-Module '$manifest'; Start-NetworkToolsMcpBridge $arguments") {
                $info.ArgumentList.Add($value)
            }
            $info.RedirectStandardInput = $info.RedirectStandardOutput = $info.RedirectStandardError = $true
            $info.UseShellExecute = $false
            [Diagnostics.Process]::Start($info)
        }
        $exchange = {
            param ($process, [string]$json)
            $process.StandardInput.WriteLine($json)
            $process.StandardInput.Flush()
            $line = $process.StandardOutput.ReadLineAsync()
            if (!$line.Wait(60000)) { throw 'The bridge did not reply.' }
            $line.Result | ConvertFrom-Json
        }
        $unused = Get-WebTestPort
        $bridge = & $startBridge "-Port $unused -SearchPort $unused"
        try {
            $init = & $exchange $bridge '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"pester","version":"1"}}}'
            $init.result.serverInfo.name | Should -Be 'network-tools'
            $bridge.StandardInput.WriteLine('{"jsonrpc":"2.0","method":"notifications/initialized"}')
            (& $exchange $bridge '{"jsonrpc":"2.0","id":2,"method":"tools/list"}').result.tools.name | Should -Contain 'connect'
            $missing = & $exchange $bridge '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_status","arguments":{}}}'
            $missing.result.isError | Should -BeTrue
            $missing.result.content[0].text | Should -Match "port $unused"
            $missing.result.content[0].text | Should -Match 'call connect'
            (& $exchange $bridge '{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"network-tools://skill"}}').result.contents[0].text |
                Should -Match 'Working with Network Tools'
            (& $exchange $bridge '{not json').error.code | Should -Be -32700
            $connected = & $exchange $bridge "{`"jsonrpc`":`"2.0`",`"id`":5,`"method`":`"tools/call`",`"params`":{`"name`":`"connect`",`"arguments`":{`"port`":$port}}}"
            $connected.result.isError | Should -BeFalse
            $status = & $exchange $bridge '{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"get_status","arguments":{}}}'
            $status.id | Should -Be 6
            ($status.result.content[0].text | ConvertFrom-Json).url | Should -Be "$base/"
            $bridge.StandardInput.Close()
            $bridge.WaitForExit(15000) | Should -BeTrue
            $bridge.ExitCode | Should -Be 0
        } finally {
            if (!$bridge.HasExited) { $bridge.Kill() }
            $bridge.Dispose()
        }
    }

    It 'refuses an excess agent stream and keeps the first watcher connected' -Tag 'Agent' {
        $streamHttp = [Net.Http.HttpClient]::new()
        $streamHttp.Timeout = [timespan]::FromSeconds(10)
        $responses = [Collections.Generic.List[Net.Http.HttpResponseMessage]]::new()
        $firstReader = $null
        $headers = @{ 'X-Network-Tools' = '1'; Origin = $base }
        $blockChanged = $false
        try {
            $deadline = [datetime]::UtcNow.AddSeconds(15)
            foreach ($connection in 1..16) {
                while ($true) {
                    $response = $streamHttp.GetAsync("$base/agent/events", [Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
                    if ([int]$response.StatusCode -ne 503 -or [datetime]::UtcNow -ge $deadline) { break }
                    $response.Dispose()
                    Start-Sleep -Milliseconds 100
                }
                $responses.Add($response)
                [int]$response.StatusCode | Should -Be 200
            }
            $rejected = $streamHttp.GetAsync("$base/agent/events", [Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
            $responses.Add($rejected)
            [int]$rejected.StatusCode | Should -Be 503
            $rejected.Content.ReadAsStringAsync().GetAwaiter().GetResult() | Should -Match '16 agent event and wait connections'

            $firstReader = [IO.StreamReader]::new($responses[0].Content.ReadAsStreamAsync().GetAwaiter().GetResult())
            $heartbeat = $firstReader.ReadLineAsync()
            $heartbeat.Wait(5000) | Should -BeTrue
            ($null -ne $heartbeat.Result -and $heartbeat.Result -ceq '') | Should -BeTrue
            Invoke-WebRequest "$base/agent/block" -Method Post -ContentType application/json -Headers $headers -Body '{"blocked":true}' -TimeoutSec 5 | Out-Null
            $blockChanged = $true
            # More heartbeats can queue while we wait for all 16 stream slots.
            $timer = [Diagnostics.Stopwatch]::StartNew()
            do {
                $remaining = 5000 - $timer.ElapsedMilliseconds
                if ($remaining -le 0) { throw 'Timed out waiting for agent-blocked.' }
                $line = $firstReader.ReadLineAsync()
                if (!$line.Wait([int]$remaining)) { throw 'Timed out waiting for agent-blocked.' }
                if ($null -eq $line.Result) { throw 'First agent stream closed.' }
            } while ($line.Result -ceq '')
            ($line.Result | ConvertFrom-Json).type | Should -Be 'agent-blocked'
        } finally {
            if ($firstReader) { $firstReader.Dispose() }
            foreach ($response in $responses) { $response.Dispose() }
            $streamHttp.Dispose()
            if ($blockChanged) {
                Invoke-WebRequest "$base/agent/block" -Method Post -ContentType application/json -Headers $headers -Body '{"blocked":false}' -TimeoutSec 5 | Out-Null
            }
        }
    }

    It 'serves the tool catalog and refuses cross-origin starts and unknown arguments' {
        $catalog.tools.command | Should -Contain 'Invoke-DhcpClient'
        $catalog.tools.id | Should -Contain 'certificate-tools'
        $catalog.tools.Where({ $_.navTitle -eq 'DNS' -and $_.group -eq 'Discover' }).id | Should -Be 'dns'
        $catalog.tools.Where({ $_.navTitle -eq 'DHCP' -and $_.group -eq 'Discover' }).id | Should -Be 'dhcp'
        $webCommands = @(Get-Command -Module Network-Tools -CommandType Function).Name.Where({
            # The Certificate tools panel uses its own upload and download endpoints.
            $_ -notin 'Start-NetworkToolsWebUI', 'Update-DnsTxtProviderList', 'Update-SnmpMib', 'Get-NetworkHostInfo',
                'Install-NetworkToolsXdp', 'Convert-Certificate', 'New-CertificateRequest', 'Start-NetworkToolsMcpBridge', 'Wait-NetworkToolsRun',
                'Watch-NetworkToolsEvent', 'Invoke-NetworkToolsMcpClient', 'Invoke-NetworkTraceroute'
        })
        $catalogCommands = @($catalog.tools | Where-Object command | ForEach-Object command)
        $catalogCommands.Count | Should -Be $webCommands.Count
        @($catalogCommands | Sort-Object) | Should -Be ($webCommands | Sort-Object)
        $catalog.tools.command | Should -Contain 'Invoke-BandwidthTest'
        $r = Invoke-WebRequest "$base/tools/subnetcalc/start" -Method Post -ContentType application/json -Body '{"SubnetAddress":"10.0.0.1/8"}' -Headers @{'X-Network-Tools'='1'; Origin='http://other.invalid'} -SkipHttpErrorCheck
        $r.StatusCode | Should -Be 403
        $r = Invoke-WebRequest "$base/tools/subnetcalc/start" -Method Post -ContentType application/json -Body '{"SubnetAddress":"10.0.0.1/8","OutputPath":"invalid"}' -Headers @{'X-Network-Tools'='1'} -SkipHttpErrorCheck
        $r.StatusCode | Should -Be 400
    }

    It 'streams lazy SNMP expansion, rejects stale actions and excludes credentials' -Tag 'SnmpBrowser' {
        $agent = Start-SnmpTestAgent -ModulePath $modulePath -Mib (New-SnmpTestMib -InterfaceCount 2)
        try {
            (Invoke-WebRequest "$base/snmp.js").StatusCode | Should -Be 200
            Send-WebToolRequest snmp/start @{ ComputerName='127.0.0.1'; Port=$agent.Port; Community='public' }
            $run = Wait-WebTool snmp { param($r) $r.browser -and !$r.browser.Busy }
            $run.browser.Rows[0].Oid | Should -BeExactly '1.3.6.1'
            $run.settings.PSObject.Properties.Name | Should -Not -Contain 'Community'
            $run.browser.Rows.Oid | Should -Not -Contain '1.3.6.1.2.1.1.5.0'
            $headers = @{ 'X-Network-Tools'='1'; Origin=$base }
            $action = @{ id='stale'; kind='open'; oid='1.3.6.1.2.1.1' }
            $url = "$base/tools/snmp/browse"
            (Invoke-WebRequest $url -Method Post -ContentType application/json -Headers $headers -Body ($action | ConvertTo-Json) -SkipHttpErrorCheck).StatusCode | Should -Be 409
            $action.id = $run.id
            (Invoke-WebRequest $url -Method Post -ContentType application/json -Headers $headers -Body ($action | ConvertTo-Json)).StatusCode | Should -Be 202
            $run = Wait-WebTool snmp { param($r) $r.browser.Rows.Oid -contains '1.3.6.1.2.1.1.5.0' }
            $run.browser.Rows.Value | Should -Contain 'test-agent'
            $action.kind = 'watch'
            (Invoke-WebRequest $url -Method Post -ContentType application/json -Headers $headers -Body ($action | ConvertTo-Json)).StatusCode | Should -Be 202
            $run = Wait-WebTool snmp { param($r) $r.browser.Watches -eq 1 }
            $run.browser.Rows.Where({ $_.Watch }).Oid | Should -Be $action.oid
            $action.kind = 'update'
            $action.vendors = 'false'
            (Invoke-WebRequest $url -Method Post -ContentType application/json -Headers $headers -Body ($action | ConvertTo-Json) -SkipHttpErrorCheck).StatusCode | Should -Be 400
            $slot = (Send-WebToolRequest snmp/add @{}).slot
            try {
                Send-WebToolRequest "snmp/$slot/start" @{ ComputerName='127.0.0.1'; Port=$agent.Port }
                $other = Wait-WebTool $slot { param($r) $r.browser -and !$r.browser.Busy }
                $other.browser.Watches | Should -Be 0
                $other.browser.Rows.Oid | Should -Not -Contain '1.3.6.1.2.1.1.5.0'
                $otherUrl = "$base/tools/snmp/$slot/browse"
                $action = @{ id=$run.id; kind='close'; oid='1.3.6.1' }
                (Invoke-WebRequest $otherUrl -Method Post -ContentType application/json -Headers $headers -Body ($action | ConvertTo-Json) -SkipHttpErrorCheck).StatusCode | Should -Be 409
                $action.id = $other.id
                (Invoke-WebRequest $otherUrl -Method Post -ContentType application/json -Headers $headers -Body ($action | ConvertTo-Json)).StatusCode | Should -Be 202
                $null = Wait-WebTool $slot { param($r) $r.browser.Rows.Count -eq 1 }
            } finally { Send-WebToolRequest "snmp/$slot/close" @{} }
            $action = @{ id=$run.id; kind='compact'; oid='1.3.6.1' }
            (Invoke-WebRequest $url -Method Post -ContentType application/json -Headers $headers -Body ($action | ConvertTo-Json)).StatusCode | Should -Be 202
            $first = Wait-WebTool snmp { param($r) !$r.browser.Compact }
            $first.browser.Rows[0].Oid | Should -Be '1'
            $first.browser.Watches | Should -Be 1
            $first.browser.Rows.Value | Should -Contain 'test-agent'
            $first.browser.Pins[0].Oid | Should -Be '1.3.6.1.2.1.1'
            $action.kind = 'clear-watches'
            (Invoke-WebRequest $url -Method Post -ContentType application/json -Headers $headers -Body ($action | ConvertTo-Json)).StatusCode | Should -Be 202
            $first = Wait-WebTool snmp { param($r) $r.browser.Watches -eq 0 }
            $first.browser.Pins.Count | Should -Be 0
        } finally {
            Stop-SnmpTestAgent $agent
            Send-WebToolRequest snmp/stop @{}
        }
    }

    It 'lists the discovery listener and serves its web assets' -Tag 'Discovery' {
        $listener = $catalog.tools.Where({ $_.id -eq 'discovery' })[0]
        $listener.group | Should -Be 'Discover'
        $listener.overrides.Probe.defaultValue | Should -BeTrue
        $options = @($listener.overrides.Protocol.options.value | Sort-Object)
        $cli = (Get-Command Invoke-DiscoveryListener).Parameters['Protocol'].Attributes |
            Where-Object { $_ -is [Management.Automation.ValidateSetAttribute] }
        $options | Should -Be @($cli.ValidValues | Sort-Object)
        $catalog.discoveryAccess.captureProtocols | Should -Contain 'ARP'
        $catalog.discoveryAccess.captureProtocols | Should -Contain 'LACP'
        $catalog.discoveryAccess.captureProtocols | Should -Not -Contain 'SLP'
        $options | Should -Not -Contain 'TIVO'
        $options | Should -Not -Contain 'BITTORRENT'
        (Invoke-WebRequest "$base/discovery.js" -TimeoutSec 5).StatusCode | Should -Be 200
        (Invoke-RestMethod "$base/discovery-signatures.json" -TimeoutSec 5).schemaVersion | Should -Be 1
    }

    It 'serves startup requests while local capability checks populate the headless MCP catalog' -Tag 'WebStartup' {
        $fixtureRoot = Join-Path $TestDrive 'slow-sender-adapters'
        [void][IO.Directory]::CreateDirectory((Join-Path $fixtureRoot 'web'))
        $source = Split-Path -Parent $manifest
        foreach ($file in 'Network-Tools.psd1','Network-Tools.psm1','Network-Tools.Format.ps1xml','web/tools.json','web/app.js','web/index.html') {
            [IO.File]::Copy((Join-Path $source $file), (Join-Path $fixtureRoot $file))
        }
        Copy-Item -LiteralPath (Join-Path $source 'src') -Destination $fixtureRoot -Recurse
        $fixture = @'
function Wait-FixtureRelease ($Name) {
    $release = Join-Path $PSScriptRoot $Name
    $deadline = [datetime]::UtcNow.AddSeconds(15)
    while (![IO.File]::Exists($release)) {
        if ([datetime]::UtcNow -ge $deadline) { throw "The fixture did not create $Name." }
        Start-Sleep -Milliseconds 5
    }
}
function Wait-FixtureCapabilityCheck ($Marker) {
    [IO.File]::AppendAllText((Join-Path $PSScriptRoot $Marker), '1')
    Wait-FixtureRelease 'probe-release'
}
function Get-DiscoverySenderAdapters ($Adapters) {
    if ($Adapters) { [pscustomobject]@{ Name = 'Fixture sender adapter' } }
    else { Wait-FixtureCapabilityCheck 'sender-started' }
}
function Get-DhcpAdapters {
    Wait-FixtureCapabilityCheck 'details-started'
    [pscustomobject]@{ Name = 'Fixture adapter'; OperationalStatus = 'Up' }
}
function Get-NpcapAccess { @{ available = $false; reason = 'Fixture Npcap status.' } }
function Get-LocalSocket {
    Wait-FixtureRelease 'result-release'
    [pscustomobject]@{ EmittedTicks = [datetime]::UtcNow.Ticks }
    Wait-FixtureRelease 'completion-release'
}
'@
        $fixtureModule = Join-Path $fixtureRoot 'Network-Tools.psm1'
        # Record when a live worker reaches the event loop's long idle wait.
        $wait = '[void][Threading.Tasks.Task]::WaitAny($tasks, $timeout)'
        $observeWait = @'
if ($timeout -ge 2000 -and $runs.sockets.View.status -eq 'Running') {
                    [IO.File]::WriteAllText((Join-Path $PSScriptRoot 'waiting-for-result'), '')
                }
'@
        $fixtureSource = [IO.File]::ReadAllText($fixtureModule).Replace($wait, "$observeWait`n                $wait")
        [IO.File]::WriteAllText($fixtureModule, "$fixtureSource`n$fixture`n")
        $fixturePort = Get-WebTestPort
        $fixtureBase = "http://127.0.0.1:$fixturePort"
        $fixtureServer = Start-ThreadJob -ArgumentList (Join-Path $fixtureRoot 'Network-Tools.psd1'),$fixturePort {
            param ($ModulePath, $Port)
            Import-Module $ModulePath -ErrorAction Stop
            Start-NetworkToolsWebUI -Port $Port -NoBrowser
        }
        $client = [Net.Http.HttpClient]::new()
        $client.Timeout = [timespan]::FromSeconds(8)
        $senderStarted = Join-Path $fixtureRoot 'sender-started'
        $detailsStarted = Join-Path $fixtureRoot 'details-started'
        $release = Join-Path $fixtureRoot 'probe-release'
        try {
            for ($i = 0; $i -lt 60; $i++) {
                try { $null = $client.GetStringAsync("$fixtureBase/agent/info").GetAwaiter().GetResult(); break }
                catch {
                    if ($fixtureServer.State -eq 'Failed' -or $i -eq 59) { Receive-Job $fixtureServer; throw }
                    Start-Sleep -Milliseconds 100
                }
            }
            $deadline = [datetime]::UtcNow.AddSeconds(4)
            while (![IO.File]::Exists($detailsStarted) -and [datetime]::UtcNow -lt $deadline) {
                Start-Sleep -Milliseconds 25
            }
            [IO.File]::Exists($detailsStarted) | Should -BeTrue
            $retry = 'Local adapter checks are still running; retry in a moment.'
            {
                Invoke-NetworkToolsMcpClient describe_tool @{ tool = 'dhcp' } -Port $fixturePort
            } | Should -Throw $retry
            {
                Invoke-NetworkToolsMcpClient describe_tool @{ tool = 'discovery-sender' } -Port $fixturePort
            } | Should -Throw $retry
            {
                Invoke-NetworkToolsMcpClient prefill_form @{ tool = 'dhcp'; values = @{ InterfaceName = 'Unknown adapter' } } -Port $fixturePort
            } | Should -Throw $retry
            (Invoke-NetworkToolsMcpClient describe_tool @{ tool = 'tcp' } -Port $fixturePort | ConvertFrom-Json).tool | Should -Be 'tcp'
            (Invoke-NetworkToolsMcpClient get_status -Port $fixturePort | ConvertFrom-Json).browserOpen | Should -BeFalse

            $capabilities = $client.GetStringAsync("$fixtureBase/tools/discovery-sender/capabilities")
            $deadline = [datetime]::UtcNow.AddSeconds(4)
            while (![IO.File]::Exists($senderStarted) -and !$capabilities.IsCompleted -and [datetime]::UtcNow -lt $deadline) {
                Start-Sleep -Milliseconds 25
            }
            [IO.File]::Exists($senderStarted) | Should -BeTrue

            $asset = $client.GetStringAsync("$fixtureBase/app.js")
            $startup = $client.GetStringAsync("$fixtureBase/tools.json?startup=1")
            $asset.GetAwaiter().GetResult() | Should -Match 'function openTool'
            $fastCatalog = $startup.GetAwaiter().GetResult() | ConvertFrom-Json
            $fastCatalog.tools.id | Should -Contain 'discovery-sender'
            $fastCatalog.fields.InterfaceName.options | Should -BeNullOrEmpty
            $capabilities.IsCompleted | Should -BeFalse
            $catalogPattern = '<script id="startup-catalog" type="application/json">(.*?)</script>'
            $coldPage = $client.GetAsync("$fixtureBase/").GetAwaiter().GetResult()
            try {
                $coldTag = $coldPage.Headers.ETag
                $coldHtml = $coldPage.Content.ReadAsStringAsync().GetAwaiter().GetResult()
                $coldCatalog = [regex]::Match($coldHtml, $catalogPattern).Groups[1].Value | ConvertFrom-Json
                $coldCatalog.capabilitiesPending | Should -BeTrue
            } finally { $coldPage.Dispose() }

            [IO.File]::WriteAllText($release, '')
            ($capabilities.GetAwaiter().GetResult() | ConvertFrom-Json).adapterReason | Should -Match 'No active Ethernet adapter'
            $deadline = [datetime]::UtcNow.AddSeconds(4)
            while ($true) {
                try {
                    $dhcpFields = (Invoke-NetworkToolsMcpClient describe_tool '{"tool":"dhcp"}' -Port $fixturePort | ConvertFrom-Json).fields
                    break
                } catch {
                    if ($_.Exception.Message -ne $retry -or [datetime]::UtcNow -ge $deadline) { throw }
                    Start-Sleep -Milliseconds 25
                }
            }
            ($dhcpFields | Where-Object name -eq 'InterfaceName').options | Should -Be @('Fixture adapter')
            ($dhcpFields | Where-Object name -eq 'UseNpcap').disabledReason | Should -Be 'Fixture Npcap status.'
            $reload = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get, "$fixtureBase/")
            try {
                $reload.Headers.IfNoneMatch.Add($coldTag)
                $warmPage = $client.SendAsync($reload).GetAwaiter().GetResult()
                try {
                    $warmPage.StatusCode | Should -Be ([Net.HttpStatusCode]::OK)
                    $warmTag = $warmPage.Headers.ETag
                    $warmTag | Should -Not -Be $coldTag
                    $warmHtml = $warmPage.Content.ReadAsStringAsync().GetAwaiter().GetResult()
                    $warmCatalog = [regex]::Match($warmHtml, $catalogPattern).Groups[1].Value | ConvertFrom-Json
                    $warmCatalog.capabilitiesPending | Should -Not -BeTrue
                    $warmCatalog.capabilitiesRefreshAfter | Should -BeGreaterThan ([datetimeoffset]::UtcNow.ToUnixTimeMilliseconds())
                    $warmCatalog.fields.InterfaceName.options | Should -Be @('Fixture adapter')
                } finally { $warmPage.Dispose() }
            } finally { $reload.Dispose() }
            $reload = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get, "$fixtureBase/")
            try {
                $reload.Headers.IfNoneMatch.Add($warmTag)
                $cachedPage = $client.SendAsync($reload).GetAwaiter().GetResult()
                try { $cachedPage.StatusCode | Should -Be ([Net.HttpStatusCode]::NotModified) }
                finally { $cachedPage.Dispose() }
            } finally { $reload.Dispose() }
            {
                Invoke-NetworkToolsMcpClient prefill_form '{"tool":"dhcp","values":{"InterfaceName":"Unknown adapter"}}' -Port $fixturePort
            } | Should -Throw '*InterfaceName accepts: Fixture adapter*'

            $describeSender = {
                $senderFields = (Invoke-NetworkToolsMcpClient describe_tool '{"tool":"discovery-sender"}' -Port $fixturePort | ConvertFrom-Json).fields
                ($senderFields | Where-Object name -eq 'InterfaceName').options
            }
            & $describeSender | Should -Be @('Fixture sender adapter')
            (Invoke-NetworkToolsMcpClient get_status -Port $fixturePort | ConvertFrom-Json).browserOpen | Should -BeFalse

            & {
                $base = $fixtureBase
                $observed = @{}
                $reader = [IO.StreamReader]::new($client.GetStreamAsync("$base/events").GetAwaiter().GetResult())
                try {
                    Send-WebToolRequest 'sockets/start' @{ Protocol = 'TCP' }
                    $null = Wait-WebTool sockets { param($run) $run.status -eq 'Running' }
                    $waiting = Join-Path $fixtureRoot 'waiting-for-result'
                    $deadline = [datetime]::UtcNow.AddSeconds(4)
                    while (![IO.File]::Exists($waiting) -and [datetime]::UtcNow -lt $deadline) {
                        Start-Sleep -Milliseconds 10
                    }
                    [IO.File]::Exists($waiting) | Should -BeTrue
                    [IO.File]::WriteAllText((Join-Path $fixtureRoot 'result-release'), '')
                    $update = Wait-WebTool sockets { param($run) $run.rows.Count -eq 1 }
                    $received = [datetime]::UtcNow
                    $update.status | Should -Be 'Running'
                    ($received - [datetime]::new([long]$update.rows[0].EmittedTicks, [DateTimeKind]::Utc)).TotalMilliseconds | Should -BeLessThan 1000
                    [IO.File]::WriteAllText((Join-Path $fixtureRoot 'completion-release'), '')
                    $null = Wait-WebTool sockets { param($run) $run.status -eq 'Completed' }
                } finally { $reader.Dispose() }
            }

            [IO.File]::ReadAllText($detailsStarted) | Should -Be '1'
            ($client.GetStringAsync("$fixtureBase/tools.json?details=1").GetAwaiter().GetResult() | ConvertFrom-Json).adapters |
                Should -Be @('Fixture adapter')
            $fullCatalog = $client.GetStringAsync("$fixtureBase/tools.json").GetAwaiter().GetResult() | ConvertFrom-Json
            ($fullCatalog.tools | Where-Object id -eq 'discovery-sender').overrides.InterfaceName.options | Should -Be @('Fixture sender adapter')
            & $describeSender | Should -Be @('Fixture sender adapter')
        } finally {
            [IO.File]::WriteAllText($release, '')
            [IO.File]::WriteAllText((Join-Path $fixtureRoot 'result-release'), '')
            [IO.File]::WriteAllText((Join-Path $fixtureRoot 'completion-release'), '')
            $client.Dispose()
            Remove-Job $fixtureServer -Force
        }
    }

    It 'puts the sender under Servers and reports capability and route errors without sending' -Tag 'DiscoverySender' {
        $sender = $catalog.tools.Where({ $_.id -eq 'discovery-sender' })[0]
        $sender.group | Should -Be 'Servers'
        $localAdapters = @(& (Get-Module Network-Tools) { Get-DiscoverySenderAdapters | Sort-Object Name })
        $sender.overrides.InterfaceName.options -join ',' | Should -Be ($localAdapters.Name -join ',')
        $sender.overrides.Protocol.options.value | Should -Be @('LLDP','CDP','MNDP','UBNT')
        $sender.overrides.IntervalSeconds.placeholder | Should -Be '30'
        $sender.columns | Should -Contain 'LastSend'
        $sender.columns | Should -Contain 'NextSend'
        $sender.fields | Should -Not -Contain 'UseEthernet'
        $sender.fields | Should -Contain 'UseNpcap'
        $capabilities = Invoke-RestMethod "$base/tools/discovery-sender/capabilities?interface=discovery-nonexistent-fixture" -TimeoutSec 5
        $capabilities.udpReason | Should -Match 'choose an active adapter'
        $capabilities.ethernetReason | Should -Match 'choose an active adapter'
        $reply = Invoke-WebRequest "$base/tools/discovery-sender/install-xdp" -Method Post -ContentType application/json `
            -Headers @{'X-Network-Tools'='1'; Origin='http://other.invalid'} -Body '{}' -SkipHttpErrorCheck
        $reply.StatusCode | Should -Be 403
        $reply = Invoke-WebRequest "$base/tools/discovery-sender/send-early" -Method Post -ContentType application/json `
            -Headers @{'X-Network-Tools'='1'; Origin=$base} -Body '{}' -SkipHttpErrorCheck
        $reply.StatusCode | Should -Be 409
        $reply = Invoke-WebRequest "$base/tools/discovery-sender/install-xdp" -Method Post -ContentType application/json `
            -Headers @{Origin=$base} -Body '{}' -SkipHttpErrorCheck
        $reply.StatusCode | Should -Be 403
        $reply = Invoke-WebRequest "$base/tools/discovery-sender/install-xdp" -Method Post -ContentType application/json `
            -Headers @{'X-Network-Tools'='1'} -Body '{}' -SkipHttpErrorCheck
        $reply.StatusCode | Should -Be 403
        $reply = Invoke-WebRequest "$base/tools/discovery-sender/elevate" -Method Post -ContentType application/json `
            -Headers @{'X-Network-Tools'='1'} -Body '{}' -SkipHttpErrorCheck
        $reply.StatusCode | Should -Be 403
        $reply = Invoke-WebRequest "$base/tools/discovery-sender/elevate" -Method Post -ContentType application/json `
            -Headers @{Origin=$base} -Body '{}' -SkipHttpErrorCheck
        $reply.StatusCode | Should -Be 403
        $reply = Invoke-WebRequest "$base/tools/discovery-sender/restart-xdp" -Method Post -ContentType application/json `
            -Headers @{'X-Network-Tools'='1'} -Body '{}' -SkipHttpErrorCheck
        $reply.StatusCode | Should -Be 403
        $reply = Invoke-WebRequest "$base/tools/discovery-sender/restart-xdp" -Method Post -ContentType application/json `
            -Headers @{Origin=$base} -Body '{}' -SkipHttpErrorCheck
        $reply.StatusCode | Should -Be 403
        $reply = Invoke-WebRequest "$base/tools/discovery-sender/start" -Method Post -ContentType application/json `
            -Headers @{'X-Network-Tools'='1'} -Body '{"Protocol":["invalid"]}' -SkipHttpErrorCheck
        $reply.StatusCode | Should -Be 202
        $failed = Wait-WebTool 'discovery-sender' { param($run) $run.status -eq 'Failed' }
        $failed.message | Should -Match 'LLDP'
        (Invoke-WebRequest "$base/tools/discovery-sender/packets.csv" -TimeoutSec 5 -SkipHttpErrorCheck).StatusCode | Should -Be 404
    }

    It 'serves read-only host information for the header through the local origin' -Tag 'HostInfo' {
        $catalog.tools.command | Should -Not -Contain 'Get-NetworkHostInfo'
        $headers = @{ 'X-Network-Tools' = '1'; Origin = $base }
        (Invoke-WebRequest "$base/" -TimeoutSec 5).Content | Should -Match 'id="host-dialog"'
        (Invoke-WebRequest "$base/host-info.js" -TimeoutSec 5).StatusCode | Should -Be 200
        (Invoke-WebRequest "$base/host-info.css" -TimeoutSec 5).StatusCode | Should -Be 200
        (Invoke-WebRequest "$base/host-info" -TimeoutSec 5 -SkipHttpErrorCheck).StatusCode | Should -Be 403
        $otherOrigin = @{ 'X-Network-Tools' = '1'; Origin = 'http://other.invalid' }
        (Invoke-WebRequest "$base/host-info" -Headers $otherOrigin -TimeoutSec 5 -SkipHttpErrorCheck).StatusCode | Should -Be 403
        (Invoke-WebRequest "$base/host-info" -Headers $headers -Method Post -TimeoutSec 5 -SkipHttpErrorCheck).StatusCode | Should -Be 404
        $response = Invoke-WebRequest "$base/host-info?wait=1" -Headers $headers -TimeoutSec 20
        $response.StatusCode | Should -Be 200
        $response.Headers['Cache-Control'] | Should -Be 'no-store'
        $hostInfo = $response.Content | ConvertFrom-Json
        $hostInfo.Hostname | Should -Be ([Net.Dns]::GetHostName())
        $hostInfo.Interfaces.Count | Should -BeGreaterThan 0
        $hostInfo.PSObject.Properties.Name | Should -Contain 'Dhcp'
        $hostInfo.PSObject.Properties.Name | Should -Contain 'Routes'
        if ($IsWindows) {
            $cpuName = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\HARDWARE\DESCRIPTION\System\CentralProcessor\0', 'ProcessorNameString', $null)
            $expectedCpuModel = if ($cpuName) { $cpuName.Trim() }
            $hostInfo.System.CpuModel | Should -Be $expectedCpuModel
        }
        (Invoke-RestMethod "$base/host-info" -Headers $headers -TimeoutSec 5).CapturedAt | Should -Be $hostInfo.CapturedAt
    }

    It 'lists host paths for the TFTP folder and share choosers' -Tag 'TFTP' {
        $root = [IO.Directory]::CreateDirectory((Join-Path $TestDrive 'path chooser')).FullName
        $folder = [IO.Directory]::CreateDirectory((Join-Path $root 'router & switch')).FullName
        $file = Join-Path $root 'router #1.bin'
        [IO.File]::WriteAllText($file, 'firmware')
        $endpoint = "$base/tftp/paths"
        $query = "path=$([uri]::EscapeDataString($root))"
        $headers = @{ 'X-Network-Tools' = '1' }

        (Invoke-WebRequest "$($endpoint)?$query" -SkipHttpErrorCheck -TimeoutSec 5).StatusCode | Should -Be 403
        $catalog.fields.Path.browse | Should -Be 'file-or-folder'
        $catalog.fields.TftpFolder.browse | Should -Be 'folder'
        $catalog.fields.TftpFolder.confirmOverwrite | Should -BeTrue
        $catalog.fields.TftpUpload.browse | Should -Be 'file'
        $folders = Invoke-RestMethod "$($endpoint)?$query" -Headers $headers -TimeoutSec 5
        $folders.path | Should -Be $root
        $folders.parent | Should -Be ([IO.Path]::GetDirectoryName($root))
        $folders.entries.Count | Should -Be 1
        $folders.entries[0].path | Should -Be $folder
        $folders.entries[0].directory | Should -BeTrue

        $shareItems = Invoke-RestMethod "$($endpoint)?path=$([uri]::EscapeDataString($file))&files=1" -Headers $headers -TimeoutSec 5
        $shareItems.path | Should -Be $root
        $shareItems.entries.Count | Should -Be 2
        $shareItems.entries[1].path | Should -Be $file
        $shareItems.entries[1].directory | Should -BeFalse
        $locations = Invoke-RestMethod "$($endpoint)?locations=1" -Headers $headers -TimeoutSec 5
        $locations.entries.Count | Should -BeGreaterThan 0
        $locations.path | Should -BeNullOrEmpty
        (Invoke-WebRequest "$($endpoint)?$query&offset=-1" -Headers $headers -SkipHttpErrorCheck -TimeoutSec 5).StatusCode | Should -Be 400
    }

    It 'runs a TFTP share and transfers binary browser files through the local web UI' -Tag 'TFTP' {
        $share = [IO.Directory]::CreateDirectory((Join-Path $TestDrive 'web-tftp')).FullName
        $folder = [IO.Directory]::CreateDirectory((Join-Path $TestDrive 'web-tftp-local')).FullName
        $payload = [byte[]](0..255)
        $catalog.tools.Where({ $_.navTitle -eq 'TFTP' -and $_.group -eq 'Servers' }).id | Should -Be 'tftpserver'
        $catalog.tools.Where({ $_.navTitle -eq 'TFTP' -and $_.group -eq 'Discover' }).id | Should -Be 'tftpclient'
        Send-WebToolRequest 'tftpserver/start' @{ Path=$share; Port=0; AllowWrite=$true }
        try {
            $ready = Wait-WebTool tftpserver { param($r) $r.status -eq 'Running' -and $r.rows.Count -and $r.rows[0].Operation -eq 'Listen' }
            $tftpPort = $ready.rows[0].Port
            $query = "server=127.0.0.1&port=$tftpPort&folder=$([uri]::EscapeDataString($folder))"
            $headers = @{ 'X-Network-Tools'='1' }
            $uploadId = [guid]::NewGuid().ToString('N')
            $upload = Invoke-WebRequest "$base/tftp/client/put?$query&id=$uploadId&file=browser%20upload.bin" -Method Post -Headers $headers -ContentType application/octet-stream -Body $payload -TimeoutSec 10
            $upload.StatusCode | Should -Be 202
            (Wait-WebTool $uploadId { param($r) $r.status -eq 'Completed' }).bytes | Should -Be $payload.Length
            [IO.File]::ReadAllBytes((Join-Path $share 'browser upload.bin')) | Should -Be $payload
            $downloadId = [guid]::NewGuid().ToString('N')
            $download = Invoke-WebRequest "$base/tftp/client/get?$query&id=$downloadId&file=browser%20upload.bin" -Method Post -Headers $headers -TimeoutSec 10
            $download.StatusCode | Should -Be 202
            $download.Content | Should -BeNullOrEmpty
            $saved = Wait-WebTool $downloadId { param($r) $r.status -eq 'Completed' }
            $saved.localFile | Should -Be (Join-Path $folder 'browser upload.bin')
            [IO.File]::ReadAllBytes($saved.localFile) | Should -Be $payload
            if ($IsWindows) {
                $xdp = (Invoke-RestMethod "$base/tools.json" -TimeoutSec 5).dhcpAccess.xdp
                $xdp.reason | Should -Be $catalog.dhcpAccess.xdp.reason
                $xdp.available | Should -Be $catalog.dhcpAccess.xdp.available
            }
            $rejected = Invoke-WebRequest "$base/tftp/client/get?$query&id=$downloadId&file=browser%20upload.bin" -Method Post -SkipHttpErrorCheck -TimeoutSec 5
            $rejected.StatusCode | Should -Be 403
            $missingId = [guid]::NewGuid().ToString('N')
            $missing = Invoke-WebRequest "$base/tftp/client/get?$query&id=$missingId&file=missing.bin" -Method Post -Headers $headers -TimeoutSec 5
            $missing.StatusCode | Should -Be 202
            (Wait-WebTool $missingId { param($r) $r.status -eq 'Failed' }).message | Should -Match 'File not found'
        } finally {
            Send-WebToolRequest 'tftpserver/stop' @{}
            $stopped = Wait-WebTool tftpserver { param($r) $r.status -eq 'Stopped' }
            $stopped.rows.Operation | Should -Contain 'Upload'
            $stopped.rows.Operation | Should -Contain 'Download'
        }
    }

    It 'uploads a host file and downloads it under a new local name' -Tag 'TFTP' {
        $share = [IO.Directory]::CreateDirectory((Join-Path $TestDrive 'web-tftp-share-path')).FullName
        $local = [IO.Directory]::CreateDirectory((Join-Path $TestDrive 'web-tftp-client-path')).FullName
        $source = Join-Path $local 'upload #1.bin'
        $destination = Join-Path $local 'renamed & saved.bin'
        $payload = [byte[]](0..255)
        [IO.File]::WriteAllBytes($source, $payload)
        $headers = @{ 'X-Network-Tools' = '1' }
        Send-WebToolRequest 'tftpserver/start' @{ Path=$share; Port=0; AllowWrite=$true }
        try {
            $ready = Wait-WebTool tftpserver { param($r) $r.status -eq 'Running' -and $r.rows.Count -and $r.rows[0].Operation -eq 'Listen' }
            $query = "server=127.0.0.1&port=$($ready.rows[0].Port)&file=remote.bin"
            $uploadId = [guid]::NewGuid().ToString('N')
            $upload = Invoke-WebRequest "$base/tftp/client/put?$query&id=$uploadId&source=$([uri]::EscapeDataString($source))" -Method Post -Headers $headers -TimeoutSec 5
            $upload.StatusCode | Should -Be 202
            $sent = Wait-WebTool $uploadId { param($r) $r.status -eq 'Completed' }
            $sent.localFile | Should -Be $source
            [IO.File]::ReadAllBytes((Join-Path $share 'remote.bin')) | Should -Be $payload

            $target = [uri]::EscapeDataString($destination)
            $check = "$base/tftp/destination?path=$target&file=remote.bin"
            (Invoke-WebRequest $check -SkipHttpErrorCheck -TimeoutSec 5).StatusCode | Should -Be 403
            (Invoke-RestMethod $check -Headers $headers -TimeoutSec 5).exists | Should -BeFalse
            $downloadId = [guid]::NewGuid().ToString('N')
            (Invoke-WebRequest "$base/tftp/client/get?$query&id=$downloadId&folder=$target" -Method Post -Headers $headers -TimeoutSec 5).StatusCode | Should -Be 202
            (Wait-WebTool $downloadId { param($r) $r.status -eq 'Completed' }).localFile | Should -Be $destination
            [IO.File]::ReadAllBytes($destination) | Should -Be $payload

            $existing = [byte[]]@(255, 3, 17)
            [IO.File]::WriteAllBytes($destination, $existing)
            $collision = Invoke-RestMethod $check -Headers $headers -TimeoutSec 5
            $collision.exists | Should -BeTrue
            $collision.path | Should -Be $destination
            $folderPath = [uri]::EscapeDataString($local)
            $folderCollision = Invoke-RestMethod "$base/tftp/destination?path=$folderPath&file=renamed%20%26%20saved.bin" -Headers $headers -TimeoutSec 5
            $folderCollision.exists | Should -BeTrue
            $folderCollision.path | Should -Be $destination
            $retryId = [guid]::NewGuid().ToString('N')
            (Invoke-WebRequest "$base/tftp/client/get?$query&id=$retryId&folder=$target" -Method Post -Headers $headers -TimeoutSec 5).StatusCode | Should -Be 202
            (Wait-WebTool $retryId { param($r) $r.status -eq 'Failed' }).message | Should -Match 'Destination already exists'
            [IO.File]::ReadAllBytes($destination) | Should -Be $existing

            $replaceId = [guid]::NewGuid().ToString('N')
            $replaceRequest = "$base/tftp/client/get?$query&id=$replaceId&folder=$target"
            $otherPath = [uri]::EscapeDataString($source)
            (Invoke-WebRequest "$replaceRequest&overwrite=$otherPath" -Method Post -Headers $headers -SkipHttpErrorCheck -TimeoutSec 5).StatusCode | Should -Be 400
            [IO.File]::ReadAllBytes($destination) | Should -Be $existing
            (Invoke-WebRequest "$replaceRequest&overwrite=$target" -Method Post -Headers $headers -TimeoutSec 5).StatusCode | Should -Be 202
            (Wait-WebTool $replaceId { param($r) $r.status -eq 'Completed' }).localFile | Should -Be $destination
            [IO.File]::ReadAllBytes($destination) | Should -Be $payload

            $missing = [uri]::EscapeDataString((Join-Path $local 'missing') + [IO.Path]::DirectorySeparatorChar)
            $missingId = [guid]::NewGuid().ToString('N')
            (Invoke-WebRequest "$base/tftp/client/get?$query&id=$missingId&folder=$missing" -Method Post -Headers $headers -SkipHttpErrorCheck -TimeoutSec 5).StatusCode | Should -Be 400
        } finally {
            Send-WebToolRequest 'tftpserver/stop' @{}
            $null = Wait-WebTool tftpserver { param($r) $r.status -eq 'Stopped' }
        }
    }

    It 'uses the selected netascii mode for browser uploads, host uploads, and downloads' -Tag 'TFTP' {
        $share = [IO.Directory]::CreateDirectory((Join-Path $TestDrive 'web-text-share')).FullName
        $folder = [IO.Directory]::CreateDirectory((Join-Path $TestDrive 'web-text-local')).FullName
        $ascii = [Text.Encoding]::ASCII
        $payload = $ascii.GetBytes("first`r`nsecond`nlast`r")
        $expected = $ascii.GetBytes(('first','second',"last`r" -join [Environment]::NewLine))
        $source = Join-Path $folder 'source.txt'
        [IO.File]::WriteAllBytes($source, $payload)
        [IO.File]::WriteAllBytes((Join-Path $share 'download.txt'), $payload)
        $headers = @{ 'X-Network-Tools' = '1' }
        $catalog.tools.Where({ $_.id -eq 'tftpclient' }).fields | Should -Contain 'TftpMode'
        $catalog.fields.TftpMode.defaultValue | Should -Be 'octet'
        $catalog.fields.TftpMode.options | Should -Contain 'netascii'
        Send-WebToolRequest 'tftpserver/start' @{ Path=$share; Port=0; AllowWrite=$true }
        try {
            $ready = Wait-WebTool tftpserver { param($r) $r.status -eq 'Running' -and $r.rows.Count -and $r.rows[0].Operation -eq 'Listen' }
            $query = "server=127.0.0.1&port=$($ready.rows[0].Port)&folder=$([uri]::EscapeDataString($folder))"
            $browserId = [guid]::NewGuid().ToString('N')
            $browserUpload = "$base/tftp/client/put?$query&id=$browserId&file=browser.txt&mode=netascii"
            (Invoke-WebRequest $browserUpload -Method Post -Headers $headers -ContentType application/octet-stream -Body $payload -TimeoutSec 5).StatusCode | Should -Be 202
            (Wait-WebTool $browserId { param($r) $r.status -eq 'Completed' }).bytes | Should -Be 21
            [IO.File]::ReadAllBytes((Join-Path $share 'browser.txt')) | Should -Be $expected

            $hostId = [guid]::NewGuid().ToString('N')
            $hostUpload = "$base/tftp/client/put?$query&id=$hostId&file=host.txt&mode=netascii&source=$([uri]::EscapeDataString($source))"
            (Invoke-WebRequest $hostUpload -Method Post -Headers $headers -TimeoutSec 5).StatusCode | Should -Be 202
            (Wait-WebTool $hostId { param($r) $r.status -eq 'Completed' }).bytes | Should -Be 21
            [IO.File]::ReadAllBytes((Join-Path $share 'host.txt')) | Should -Be $expected

            $downloadId = [guid]::NewGuid().ToString('N')
            $download = "$base/tftp/client/get?$query&id=$downloadId&file=download.txt"
            (Invoke-WebRequest "$download&mode=mail" -Method Post -Headers $headers -SkipHttpErrorCheck -TimeoutSec 5).StatusCode | Should -Be 400
            (Invoke-WebRequest "$download&mode=netascii" -Method Post -Headers $headers -TimeoutSec 5).StatusCode | Should -Be 202
            $saved = Wait-WebTool $downloadId { param($r) $r.status -eq 'Completed' }
            $saved.bytes | Should -Be 21
            [IO.File]::ReadAllBytes($saved.localFile) | Should -Be $expected
        } finally {
            Send-WebToolRequest 'tftpserver/stop' @{}
            $null = Wait-WebTool tftpserver { param($r) $r.status -eq 'Stopped' }
        }
    }

    It 'stops a browser download after the request has returned' -Tag 'TFTP' {
        $peer = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Loopback,0))
        $folder = [IO.Directory]::CreateDirectory((Join-Path $TestDrive 'web-tftp-stop')).FullName
        try {
            $id = [guid]::NewGuid().ToString('N')
            $headers = @{ 'X-Network-Tools'='1' }
            $query = "id=$id&server=127.0.0.1&port=$($peer.Client.LocalEndPoint.Port)&folder=$([uri]::EscapeDataString($folder))&file=cancel.bin"
            (Invoke-WebRequest "$base/tftp/client/get?$query" -Method Post -Headers $headers -TimeoutSec 5).StatusCode | Should -Be 202
            (Invoke-WebRequest "$base/tftp/client/stop?id=$id" -Method Post -Headers $headers -TimeoutSec 5).StatusCode | Should -Be 202
            (Wait-WebTool $id { param($r) $r.status -eq 'Stopped' }).message | Should -Be 'Transfer stopped.'
            Get-ChildItem -LiteralPath $folder -Force | Should -BeNullOrEmpty
        } finally { $peer.Dispose() }
    }

    It 'explains an occupied TFTP port in the web UI and CLI' -Tag 'TFTP' {
        $peer = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 0))
        try {
            $occupiedPort = $peer.Client.LocalEndPoint.Port
            $expected = "TFTP could not start because UDP port $occupiedPort on 127.0.0.1 is already in use. Stop the other listener or choose a different port. Port 0 picks a free port automatically."
            { Start-TftpServer $TestDrive -Port $occupiedPort -ErrorAction Stop } | Should -Throw $expected
            Send-WebToolRequest 'tftpserver/start' @{ Path=$TestDrive; Port=$occupiedPort }
            $failed = Wait-WebTool tftpserver { param($r) $r.status -eq 'Failed' }
            $failed.message | Should -Be $expected
        } finally { $peer.Dispose() }
    }

    It 'reports TFTP bind permissions and guards the elevation route' -Tag 'TFTP' {
        $catalog.tftpBind.available | Should -BeOfType ([bool])
        $catalog.tftpBind.canElevate | Should -BeOfType ([bool])
        $settings = @{ Path = $TestDrive; Port = 1 } | ConvertTo-Json -Compress
        $headers = @{ 'X-Network-Tools' = '1' }
        $response = Invoke-WebRequest "$base/tools/tftpserver/elevate" -Method Post -ContentType application/json -Body $settings -Headers $headers -SkipHttpErrorCheck
        $response.StatusCode | Should -Be 403
        if (!$catalog.tftpBind.available -and $catalog.tftpBind.firstUnprivilegedPort -gt 1) {
            $response = Invoke-WebRequest "$base/tools/tftpserver/start" -Method Post -ContentType application/json -Body $settings -Headers $headers -SkipHttpErrorCheck
            $response.StatusCode | Should -Be 403
            $response.Content | Should -Match 'UDP port 1 requires CAP_NET_BIND_SERVICE.*sudo'
            { Start-TftpServer $TestDrive -Port 1 -ErrorAction Stop } | Should -Throw '*CAP_NET_BIND_SERVICE*'
        }
    }

    It 'runs independent DNS server tabs and applies valid edits without changing their sockets' -Tag 'DnsServer' {
        $dnsPort = Get-WebTestPort
        $slot = (Send-WebToolRequest 'dnsserver/add' @{}).slot
        $slot | Should -Match '^[a-f0-9]{32}$'
        try {
            $catalog.tools.Where({ $_.id -eq 'dnsserver' })[0].group | Should -Be 'Servers'
            $catalog.tools.Where({ $_.id -eq 'dnsserver' })[0].overrides.Port.placeholder | Should -Be '53'
            Send-WebToolRequest 'dnsserver/start' @{ Mode = 'Authoritative'; Port = $dnsPort; ZoneText = 'adopt. A 192.0.2.10' }
            $initial = Wait-WebTool dnsserver {param($r) $r.status -eq 'Running'}
            $initial.endpoint | Should -Be "127.0.0.1:$dnsPort"
            $settings = @{ Mode = 'Authoritative'; Port = $dnsPort; ListenAddress = '::1'; ZoneText = 'adopt. A 192.0.2.20' }
            Send-WebToolRequest "dnsserver/$slot/start" $settings
            $other = Wait-WebTool $slot {param($r) $r.status -eq 'Running'}
            $other.endpoint | Should -Be "[::1]:$dnsPort"
            $bad = Invoke-WebRequest "$base/tools/dnsserver/apply" -Method Post -ContentType application/json `
                -Headers @{'X-Network-Tools'='1'} -Body (@{Mode='Authoritative'; ZoneText='adopt. A invalid'; BaseRevision="$($initial.id):$($initial.revision)"} | ConvertTo-Json) -SkipHttpErrorCheck
            $bad.StatusCode | Should -Be 400
            $bad.Content | Should -Match '^Zone file 1, line 1: Invalid address'
            $reply = Invoke-DnsQuery adopt A -Server $initial.endpoint -AsObject
            $reply.Queries[0].Responses[0].Answer[0].Data | Should -Be '192.0.2.10'
            Send-WebToolRequest 'dnsserver/apply' @{ Mode = 'Authoritative'; ZoneText = 'adopt. A 192.0.2.11'; BaseRevision = "$($initial.id):$($initial.revision)" }
            $updated = Wait-WebTool dnsserver {param($r) $r.settings.ZoneText -match '192\.0\.2\.11$'}
            $updated.id | Should -Be $initial.id
            $updated.endpoint | Should -Be $initial.endpoint
            $stale = Invoke-WebRequest "$base/tools/dnsserver/apply" -Method Post -ContentType application/json `
                -Headers @{'X-Network-Tools'='1'} -Body (@{Mode='Authoritative'; ZoneText='adopt. A 192.0.2.99'; BaseRevision="$($initial.id):$($initial.revision)"} | ConvertTo-Json) -SkipHttpErrorCheck
            $stale.StatusCode | Should -Be 409
            $reply = Invoke-DnsQuery adopt A -Server @($updated.endpoint, $other.endpoint) -AsObject
            $reply.Queries[0].Responses[0].Answer[0].Data | Should -Be '192.0.2.11'
            $reply.Queries[0].Responses[1].Answer[0].Data | Should -Be '192.0.2.20'
        } finally {
            Send-WebToolRequest 'dnsserver/stop' @{}
            Send-WebToolRequest "dnsserver/$slot/close" @{}
        }
        (Wait-WebTool dnsserver {param($r) $r.status -eq 'Stopped'}).status | Should -Be 'Stopped'
    }

    It 'rejects a forwarding cycle at Apply while leaving the last configuration in service' -Tag 'DnsServer' {
        $slot = (Send-WebToolRequest 'dnsserver/add' @{}).slot
        try {
            Send-WebToolRequest 'dnsserver/start' @{ Mode = 'Authoritative'; Port = (Get-WebTestPort); ZoneText = 'adopt. A 192.0.2.10' }
            $first = Wait-WebTool dnsserver {param($r) $r.status -eq 'Running'}
            Send-WebToolRequest "dnsserver/$slot/start" @{ Mode = 'Forward'; Port = (Get-WebTestPort); Forwarder = @($first.endpoint) }
            $second = Wait-WebTool $slot {param($r) $r.status -eq 'Running'}
            $cycle = Invoke-WebRequest "$base/tools/dnsserver/apply" -Method Post -ContentType application/json `
                -Headers @{'X-Network-Tools'='1'} -Body (@{Mode='Forward'; Forwarder=@($second.endpoint); BaseRevision="$($first.id):$($first.revision)"} | ConvertTo-Json) -SkipHttpErrorCheck
            $cycle.StatusCode | Should -Be 400
            $cycle.Content | Should -Match 'forwarding cycle'
            (Invoke-DnsQuery adopt A -Server $first.endpoint -NoUpdate -AsObject).Queries[0].Responses[0].Answer.Data | Should -Be '192.0.2.10'
        } finally {
            Send-WebToolRequest 'dnsserver/stop' @{}
            Send-WebToolRequest "dnsserver/$slot/close" @{}
        }
        [void](Wait-WebTool dnsserver {param($r) $r.status -eq 'Stopped'})
    }

    It 'serves NTP from a server tab and faults only the listed client' -Tag 'Ntp' {
        $tool = $catalog.tools | Where-Object id -eq ntpserver
        $tool.group | Should -Be 'Servers'
        ($catalog.tools | Where-Object id -eq ntp).group | Should -Be 'Discover'
        $slot = (Send-WebToolRequest 'ntpserver/add' @{}).slot
        try {
            Send-WebToolRequest "ntpserver/$slot/start" @{ Port = 0; TimeSource = 'Custom'; ClockOffsetSeconds = 30; Fault = 'kiss RATE'; FaultClient = @('127.0.0.2') }
            $run = Wait-WebTool $slot {param($r) $r.status -eq 'Running' -and $r.listening}
            $endpoint = $run.listening.Endpoint
            $run.listening.Warnings -join "`n" | Should -Match 'kiss-o''-death RATE'
            $clean = Invoke-NtpQuery $endpoint -AsObject
            $clean.Status | Should -Be 'OK'
            [Math]::Abs($clean.OffsetMs - 30000) | Should -BeLessThan 1000
            (Invoke-NtpQuery $endpoint -LocalAddress 127.0.0.2 -AsObject).KissCode | Should -Be 'RATE'
            $log = Wait-WebTool $slot {param($r) @($r.rows.Where({ $_.Event -eq 'Faulted reply' })).Count -eq 1 -and @($r.rows.Where({ $_.Event -eq 'Replied' })).Count -eq 1}
            $log.rows.Where({ $_.Event -eq 'Faulted reply' })[0].Client | Should -Match '^127\.0\.0\.2:'
            $log.rows.Where({ $_.Event -eq 'Faulted reply' })[0].Reply.KissCode | Should -Be 'RATE'
        } finally {
            Send-WebToolRequest "ntpserver/$slot/stop" @{}
            [void](Wait-WebTool $slot {param($r) $r.status -in 'Stopped','Completed'})
            Send-WebToolRequest "ntpserver/$slot/close" @{}
        }
        $bad = (Send-WebToolRequest 'ntpserver/add' @{}).slot
        try {
            Send-WebToolRequest "ntpserver/$bad/start" @{ Port = 0; Fault = 'kiss DENY' }
            (Wait-WebTool $bad {param($r) $r.status -eq 'Failed'}).message | Should -Match 'FaultClient'
        } finally { Send-WebToolRequest "ntpserver/$bad/close" @{} }
    }

    It 'offers NTS from a server tab without sharing key or password fields' -Tag 'Ntp' {
        $slot = (Send-WebToolRequest 'ntpserver/add' @{}).slot
        try {
            Send-WebToolRequest "ntpserver/$slot/start" @{ Port = 0; Nts = $true; NtsPort = 0; Key = '7 SHA1 HEX:00112233445566778899AABBCCDDEEFF00112233' }
            $run = Wait-WebTool $slot {param($r) $r.status -eq 'Running' -and $r.listening}
            $run.settings.Nts | Should -BeTrue
            $run.settings.PSObject.Properties.Name | Should -Not -Contain 'Key'
            $run.listening.CertificateFingerprint | Should -Match '^[0-9A-F]{64}$'
            $ntsPort = ([Net.IPEndPoint]::Parse($run.listening.NtsEndpoint)).Port
            $result = Invoke-NtpQuery $run.listening.Endpoint -Nts -NtsPort $ntsPort -CertificateFingerprint $run.listening.CertificateFingerprint -AsObject
            $result.Authentication | Should -Be 'NTS verified, 1 new cookie'
            (Invoke-NtpQuery $run.listening.Endpoint -Key '7 SHA1 HEX:00112233445566778899AABBCCDDEEFF00112233' -AsObject).Authentication | Should -Be 'Key 7 (SHA1) verified'
        } finally {
            Send-WebToolRequest "ntpserver/$slot/stop" @{}
            [void](Wait-WebTool $slot {param($r) $r.status -in 'Stopped','Completed'})
            Send-WebToolRequest "ntpserver/$slot/close" @{}
        }
    }

    It 'restricts elevation to supported tools, same-origin requests and owned DHCP tabs' {
        $catalog.dhcpAccess.canElevate | Should -BeOfType ([bool])
        $catalog.dhcpServerAccess.canElevate | Should -BeOfType ([bool])
        $catalog.discoveryAccess.canElevate | Should -Be $catalog.dhcpAccess.canElevate
        if ($IsLinux -and !$catalog.udpBind.available -and $catalog.udpBind.firstUnprivilegedPort -gt 67) {
            $catalog.dhcpServerAccess.available | Should -BeFalse
        }
        $request = @{ Method = 'Post'; ContentType = 'application/json'; Body = '{}'; SkipHttpErrorCheck = $true
            Headers = @{'X-Network-Tools'='1'; Origin=$base} }
        (Invoke-WebRequest "$base/tools/scan/elevate" @request).StatusCode | Should -Be 404
        if ($IsLinux -and $catalog.discoveryAccess.canElevate) {
            $slot = [guid]::NewGuid().ToString('N')
            foreach ($id in 'dhcp','dhcpserver') {
                (Invoke-WebRequest "$base/tools/$id/$slot/elevate" @request).StatusCode | Should -Be 403
            }
            $request.Headers['X-Network-Tools-Owner'] = $slot
            $request.Headers.Origin = 'http://other.invalid'
            foreach ($path in "dhcp/$slot","dhcpserver/$slot",'discovery','discovery-sender') {
                (Invoke-WebRequest "$base/tools/$path/elevate" @request).StatusCode | Should -Be 403
            }
            $request.Headers.Origin = $base
            foreach ($id in 'discovery','discovery-sender') {
                $request.Body = '{"Protocol":["MNDP"]}'
                (Invoke-WebRequest "$base/tools/$id/elevate" @request).StatusCode | Should -Be 400
            }
        }
        if ($IsLinux -and !$catalog.discoveryAccess.raw) {
            $request.Body = '{"Protocol":["LLDP"]}'
            foreach ($id in 'discovery','discovery-sender') {
                (Invoke-WebRequest "$base/tools/$id/start" @request).StatusCode | Should -Be 403
            }
        }
    }

    It 'defaults syslog to UDP 514 and guards Linux authorization requests' -Tag Syslog {
        $catalog.tools.Where({ $_.id -eq 'syslog' })[0].overrides.Port.defaultValue | Should -Be 514
        $request = @{
            Method = 'Post'; ContentType = 'application/json'; Headers = @{ 'X-Network-Tools' = '1' }
            Body = '{"ListenAddress":"127.0.0.1","MessagesPerSecond":100}'; SkipHttpErrorCheck = $true
        }
        (Invoke-WebRequest "$base/tools/syslog/elevate" @request).StatusCode | Should -Be 403
        if (!$catalog.udpBind.available -and $catalog.udpBind.firstUnprivilegedPort -gt 514) {
            $response = Invoke-WebRequest "$base/tools/syslog/start" @request
            $response.StatusCode | Should -Be 403
            $response.Content | Should -Match 'UDP port 514 requires CAP_NET_BIND_SERVICE'
            $timeout = [Threading.CancellationTokenSource]::new(3000)
            try { { Invoke-SyslogServer -StopToken $timeout.Token } | Should -Throw '*CAP_NET_BIND_SERVICE*' }
            finally { $timeout.Dispose() }
        }
    }

    It 'keeps the raw syslog available through stop and restart, and clears independently of rate limiting' -Tag Syslog {
        $sender = [Net.Sockets.UdpClient]::new()
        $settings = @{ ListenAddress='127.0.0.1'; Port=0; MessagesPerSecond=1 }
        $raw = '<img src=x onerror=alert(1)>'
        $data = [Text.Encoding]::UTF8.GetBytes($raw)
        try {
            Send-WebToolRequest 'syslog/start' $settings
            $first = Wait-WebTool syslog { param($r) $r.listening -or $r.status -eq 'Failed' }
            $first.status | Should -Be 'Running' -Because $first.message
            $first.listening.Limit | Should -Be 60
            $systemBytes = [GC]::GetGCMemoryInfo().TotalAvailableMemoryBytes
            $first.logCapacity | Should -Be ([Math]::Max([long]64MB, [long][Math]::Floor($systemBytes / 100.0)))
            foreach ($i in 1..51) { [void]$sender.Send($data,$data.Length,'127.0.0.1',$first.listening.Port) }
            $near = Wait-WebTool syslog { param($r) $r.rate.Used -eq 51 }
            $near.rows[0].Message | Should -BeExactly $raw
            foreach ($i in 1..10) { [void]$sender.Send($data,$data.Length,'127.0.0.1',$first.listening.Port) }
            $full = Wait-WebTool syslog { param($r) $r.rate.Dropped -eq 1 }
            $full.rate.Used | Should -Be 60
            $full.rate.Dropped | Should -Be 1
            $full.rows.Count | Should -Be 60
            $snapshot = $http.GetStringAsync("$base/syslog.log").GetAwaiter().GetResult()
            ($snapshot.TrimEnd() -split "`n").Count | Should -Be 60
            $snapshot | Should -Match ('^\S+Z ' + [regex]::Escape($raw))
            Send-WebToolRequest 'syslog/stop' @{}
            $null = Wait-WebTool syslog { param($r) $r.status -eq 'Stopped' }
            $http.GetStringAsync("$base/syslog.log").GetAwaiter().GetResult() | Should -BeExactly $snapshot
            $settings.MessagesPerSecond = 5
            Send-WebToolRequest 'syslog/start' $settings
            $next = Wait-WebTool syslog { param($r) $r.id -ne $first.id -and $r.listening }
            $next.rows.Count | Should -Be 60
            $next.logCapacity | Should -Be $first.logCapacity
            foreach ($i in 1..150) { [void]$sender.Send($data,$data.Length,'127.0.0.1',$next.listening.Port) }
            $wrapped = Wait-WebTool syslog { param($r) $r.omitted -eq 10 }
            $wrapped.rows.Count | Should -Be 200
            $all = $http.GetStringAsync("$base/syslog.log").GetAwaiter().GetResult()
            $all.StartsWith($snapshot) | Should -BeTrue
            ($all.TrimEnd() -split "`n").Count | Should -Be 210
            Send-WebToolRequest 'syslog/reset' @{}
            $null = Wait-WebTool syslog { param($r) !$r.rows.Count -and !$r.logBytes }
            $http.GetStringAsync("$base/syslog.log").GetAwaiter().GetResult() | Should -BeNullOrEmpty
            [void]$sender.Send($data,$data.Length,'127.0.0.1',$next.listening.Port)
            $null = Wait-WebTool syslog { param($r) $r.rows.Count -eq 1 }
        } finally {
            $sender.Dispose()
            Send-WebToolRequest 'syslog/stop' @{}
            $null = Wait-WebTool syslog { param($r) $r.status -in 'Stopped','Failed' }
        }
    }

    It 'drains syslog on save, every five seconds and on stop, then appends a stopped capture' -Tag Syslog {
        $sender = [Net.Sockets.UdpClient]::new()
        $settings = @{ ListenAddress='127.0.0.1'; Port=0; MessagesPerSecond=100 }
        $file = Join-Path $TestDrive 'capture.log'
        $save = @{ directory=$TestDrive; file='capture.log'; append=$false }
        $request = @{
            Method='Post'; ContentType='application/json'; SkipHttpErrorCheck=$true
            Headers=@{ 'X-Network-Tools'='1'; Origin=$base }
        }
        function Save-TestSyslog {
            (Invoke-WebRequest "$base/tools/syslog/save" @request -Body ($save | ConvertTo-Json)).StatusCode
        }
        function Send-TestSyslog([string]$text) {
            $bytes = [Text.Encoding]::UTF8.GetBytes($text)
            [void]$sender.Send($bytes,$bytes.Length,'127.0.0.1',$capture.listening.Port)
        }
        try {
            $old = $observed.syslog.id
            Send-WebToolRequest 'syslog/start' $settings
            $capture = Wait-WebTool syslog { param($r) $r.id -ne $old -and $r.listening }
            Send-WebToolRequest 'syslog/reset' @{}
            $null = Wait-WebTool syslog { param($r) !$r.rows.Count -and !$r.logBytes }
            Send-TestSyslog 'before'
            $null = Wait-WebTool syslog { param($r) $r.rows[0].Message -eq 'before' }
            $snapshot = $http.GetStringAsync("$base/syslog.log").GetAwaiter().GetResult()
            $save.id = 'stale'
            Save-TestSyslog | Should -Be 409
            $save.id = $capture.id
            $save.file = '../capture.log'
            Save-TestSyslog | Should -Be 400
            $save.file = 'capture.log'
            Save-TestSyslog | Should -Be 204
            $flushed = Wait-WebTool syslog { param($r) $r.recording.saved -eq 1 }
            $flushed.recording.active | Should -BeTrue
            $flushed.logBytes | Should -Be 0
            $flushed.rows[0].Message | Should -Be 'before'
            $readerForLog = [IO.StreamReader]::new([IO.File]::Open($file, 'Open', 'Read', 'ReadWrite'))
            try { $readerForLog.ReadToEnd() | Should -BeExactly $snapshot }
            finally { $readerForLog.Dispose() }
            Save-TestSyslog | Should -Be 409
            Send-TestSyslog 'during'
            $batch = Wait-WebTool syslog { param($r) $r.recording.saved -eq 2 } 12
            $batch.logBytes | Should -Be 0
            $http.GetStringAsync("$base/syslog.log").GetAwaiter().GetResult() | Should -BeNullOrEmpty
            Send-TestSyslog 'final'
            $null = Wait-WebTool syslog { param($r) $r.rows.Count -eq 3 }
            Send-WebToolRequest 'syslog/stop' @{}
            $stopped = Wait-WebTool syslog { param($r) $r.status -eq 'Stopped' }
            $stopped.recording.active | Should -BeFalse
            $stopped.recording.saved | Should -Be 3
            $stopped.logBytes | Should -Be 0
            ([IO.File]::ReadAllLines($file) -replace '^\S+Z ') | Should -Be @('before','during','final')
            $old = $capture.id
            Send-WebToolRequest 'syslog/start' $settings
            $capture = Wait-WebTool syslog { param($r) $r.id -ne $old -and $r.listening }
            Send-TestSyslog 'later'
            $null = Wait-WebTool syslog { param($r) $r.unsaved -eq 1 }
            Send-WebToolRequest 'syslog/stop' @{}
            $null = Wait-WebTool syslog { param($r) $r.status -eq 'Stopped' }
            $save.id = $capture.id
            Save-TestSyslog | Should -Be 400
            $save.append = $true
            Save-TestSyslog | Should -Be 204
            $done = Wait-WebTool syslog { param($r) $r.recording.saved -eq 4 }
            $done.recording.active | Should -BeFalse
            $done.logBytes | Should -Be 0
            ([IO.File]::ReadAllLines($file) -replace '^\S+Z ') | Should -Be @('before','during','final','later')
        } finally {
            $sender.Dispose()
            Send-WebToolRequest 'syslog/stop' @{}
            $null = Wait-WebTool syslog { param($r) $r.status -in 'Stopped','Failed' }
            Send-WebToolRequest 'syslog/reset' @{}
            $null = Wait-WebTool syslog { param($r) !$r.rows.Count }
        }
    }

    It 'lists the NTP control query and broadcast listener after the NTP client' -Tag 'Ntp' {
        $ids = @($catalog.tools.id)
        $ids.IndexOf('ntpcontrol') | Should -Be ($ids.IndexOf('ntp') + 1)
        $ids.IndexOf('ntplistener') | Should -Be ($ids.IndexOf('ntp') + 2)
        ($catalog.tools | Where-Object id -eq ntpcontrol).required | Should -Be @('Server')
        ($catalog.tools | Where-Object id -eq ntplistener).overrides.ListenAddress.defaultValue | Should -Be '0.0.0.0'
    }

    It 'lists the DHCP server under Servers and requires browser ownership of server tabs' {
        $tool = $catalog.tools | Where-Object id -eq dhcpserver
        $tool.group | Should -Be 'Servers'
        $tool.overrides.InterfaceName.defaultLabel | Should -Be 'Select an interface'
        $tool.overrides.CustomOptions.type | Should -Be 'textarea'
        $catalog.dhcpServerAccess.available | Should -BeOfType ([bool])
        if ($IsWindows) {
            $catalog.dhcpServerAccess.available | Should -BeTrue
            $tool.warning | Should -Match 'Allow inbound UDP 67'
        }
        $catalog.dhcpTabLimit | Should -Be 16
        $slot = [guid]::NewGuid().ToString('N')
        $headers = @{'X-Network-Tools' = '1'}
        $response = Invoke-WebRequest "$base/tools/dhcpserver/$slot/start" -Method Post -ContentType application/json -Body '{}' -Headers $headers -SkipHttpErrorCheck
        $response.StatusCode | Should -Be 403
        $headers['X-Network-Tools-Owner'] = [guid]::NewGuid().ToString('N')
        $response = Invoke-WebRequest "$base/tools/dhcpserver/$slot/start" -Method Post -ContentType application/json -Body '{}' -Headers $headers -SkipHttpErrorCheck
        $response.StatusCode | Should -Be $(if ($catalog.dhcpServerAccess.available) { 400 } else { 403 })
        $response = Invoke-WebRequest "$base/tools/dhcpserver/$slot/close" -Method Post -ContentType application/json -Body '{}' -Headers $headers -SkipHttpErrorCheck
        $response.StatusCode | Should -Be 204
        $response = Invoke-WebRequest "$base/tools/dhcpserver/v-$slot/start" -Method Post -ContentType application/json -Body '{}' -Headers $headers -SkipHttpErrorCheck
        $response.StatusCode | Should -Be 404
        $owner = $headers['X-Network-Tools-Owner']
        $ownerEvents = [IO.StreamReader]::new($http.GetStreamAsync("$base/events?owner=$owner").GetAwaiter().GetResult())
        try {
            $line = $ownerEvents.ReadLineAsync()
            $line.Wait([timespan]::FromSeconds(5)) | Should -BeTrue
            $line.Result | Should -Match '^data: '
            ($line.Result.Substring(6) | ConvertFrom-Json).dhcpSlotsAvailable | Should -Be $catalog.dhcpTabLimit
        } finally { $ownerEvents.Dispose() }
    }

    It 'offers Automatic and active DHCP adapters and rejects unelevated starts before launching a job' {
        $catalog.fields.InterfaceName.type | Should -Be 'select'
        $catalog.fields.InterfaceName.defaultLabel | Should -Be 'Automatic'
        $catalog.fields.UseNpcap.label | Should -BeExactly 'Use Npcap'
        $catalog.fields.UseNpcap.help | Should -Match 'DHCP'
        $npcapAvailable = $catalog.discoveryAccess.npcap.available
        $bandwidth = $catalog.tools | Where-Object id -eq 'bandwidth'
        $bandwidth.fields | Should -Contain 'UseNpcap'
        ($catalog.tools | Where-Object id -eq 'dhcp').fields | Should -Contain 'UseEthernet'
        if ($catalog.dhcpAccess.xdp.installed) { $catalog.dhcpAccess.xdp.canInstall | Should -BeFalse }
        if (!$IsWindows) { $catalog.dhcpAccess.xdp.canInstall | Should -BeFalse }
        $setup = Invoke-WebRequest "$base/tools/discovery-sender/install-xdp" -Method Post -Body '{}' `
            -ContentType application/json -Headers @{'X-Network-Tools'='1'} -SkipHttpErrorCheck
        $setup.StatusCode | Should -Be 403
        $catalog.fields.UseNpcap.disabled | Should -Be (!$npcapAvailable)
        $bandwidth.overrides.UseNpcap.disabled | Should -Be (!$npcapAvailable)
        if (!$npcapAvailable) {
            $catalog.fields.UseNpcap.disabledReason | Should -Not -BeNullOrEmpty
            $bandwidth.overrides.UseNpcap.disabledReason | Should -Be $catalog.fields.UseNpcap.disabledReason
        }
        $local = @(& (Get-Module Network-Tools) { Get-DhcpAdapters | Sort-Object Name })
        $catalog.fields.InterfaceName.options -join ',' | Should -Be ($local.Name -join ',')
        $automatic = try { & (Get-Module Network-Tools) { Get-DhcpAdapter } } catch {}
        $catalog.dhcpAccess.automaticAdapter | Should -Be $automatic.Name
        $catalog.dhcpAccess.available | Should -BeOfType ([bool])
        $owner = [guid]::NewGuid().ToString('N')
        $headers = @{'X-Network-Tools' = '1'; 'X-Network-Tools-Owner' = $owner}
        $elevation = Invoke-WebRequest "$base/tools/dhcp/elevate" -Method Post -ContentType application/json -Body '{}' -Headers $headers -SkipHttpErrorCheck
        $elevation.StatusCode | Should -Be 403
        if (!$catalog.dhcpAccess.available) {
            $response = Invoke-WebRequest "$base/tools/dhcp/$owner/start" -Method Post -ContentType application/json -Body '{}' -Headers $headers -SkipHttpErrorCheck
            $response.StatusCode | Should -Be 403
            $response.Content | Should -Match 'requires (administrator access|CAP_NET_RAW)'
            $response.Content | Should -Match 'restart the web UI|Choose Start as administrator'
        }
    }

    It 'refreshes every DNS source and question at the 30-second minimum without refreshing another tab' {
        . (Join-Path $PSScriptRoot 'DnsTestServer.ps1')
        $first = [NetworkTools.Tests.DnsServer]::new('127.0.0.1', 0, 0, 15, 0, $false)
        $second = [NetworkTools.Tests.DnsServer]::new('127.0.0.1', 0, 1, 0, 0, $false)
        $withoutTtl = [NetworkTools.Tests.DnsServer]::new('127.0.0.1', 0, 3, 0, 0, $false)
        $slot = (Send-WebToolRequest 'dns/add' @{}).slot
        try {
            $slot | Should -Match '^[a-f0-9]{32}$'
            $servers = @($first.Endpoint.ToString(), $second.Endpoint.ToString())
            Send-WebToolRequest 'dns/start' @{ Name='example.test'; Server=$servers }
            Send-WebToolRequest "dns/$slot/start" @{ Name='other.example.test'; Type='AAAA'; Server=($servers + $withoutTtl.Endpoint.ToString()) }
            $initial = Wait-WebTool dns {param($r) $r.dns }
            $initial.dns.Queries.Count | Should -Be 6
            $initial.dns.Queries[0].Responses[0].Answer[0].Data | Should -Be '192.0.2.7'
            $mx = $initial.dns.Queries[2].Responses[0]
            $mx.Ttl | Should -Be 1
            $mx.Answer[0].ExpiresAt | Should -Be $mx.ExpiresAt
            $initial.dns.RefreshAt | Should -Be ([datetime]$initial.dns.Time).AddSeconds(30)
            $initial.dns.RefreshAt | Should -BeGreaterThan $mx.ExpiresAt
            $other = Wait-WebTool $slot {param($r) $r.dns }
            $other.dns.Queries[0].Name | Should -Be 'other.example.test.'
            $other.dns.Queries[0].Responses[2].Status | Should -Be 'SERVFAIL'
            $other.dns.Queries[0].Responses[2].Ttl | Should -BeNullOrEmpty
            $other.dns.RefreshAt | Should -Be $other.dns.Queries[0].Responses[0].ExpiresAt
            ($other.dns.RefreshAt - $other.dns.Time).TotalSeconds | Should -BeGreaterThan 30
            $next = Wait-WebTool dns {param($r) $r.dns -and $r.dns.Time -gt $initial.dns.Time } 45
            $next.dns.Time | Should -BeGreaterOrEqual $initial.dns.RefreshAt
            $next.status | Should -Be 'Running'
            foreach ($fixture in $first,$second) {
                foreach ($wireType in 1,28,15,2,16) {
                    $fixture.Requests.Where({ $_.Type -eq $wireType -and $_.Name -eq 'example.test.' }).Count | Should -BeGreaterOrEqual 2
                }
                $fixture.Requests.Where({ $_.Name -eq '_dmarc.example.test.' }).Count | Should -BeGreaterOrEqual 2
                $fixture.Requests.Where({ $_.Name -eq 'other.example.test.' }).Count | Should -Be 1
            }
            Send-WebToolRequest 'dns/stop' @{}
            (Wait-WebTool dns {param($r) $r.status -eq 'Stopped'}).dns.Queries.Count | Should -Be 6
            Send-WebToolRequest "dns/$slot/close" @{}
            $gone = Invoke-WebRequest "$base/tools/dns/$slot/start" -Method Post -ContentType application/json -Headers @{'X-Network-Tools'='1'} -Body '{}' -SkipHttpErrorCheck
            $gone.StatusCode | Should -Be 404
        } finally { $first.Dispose(); $second.Dispose(); $withoutTtl.Dispose() }
    }

    It 'stops a scan before its first reply without interrupting lookup cleanup' {
        $fixtureRoot = Join-Path $TestDrive 'scan-stop'
        $fixtureWeb = Join-Path $fixtureRoot 'web'
        [void][IO.Directory]::CreateDirectory($fixtureWeb)
        $source = Split-Path -Parent $manifest
        foreach ($file in 'Network-Tools.psd1','Network-Tools.psm1','Network-Tools.Format.ps1xml','web/tools.json') {
            [IO.File]::Copy((Join-Path $source $file), (Join-Path $fixtureRoot $file))
        }
        Copy-Item -LiteralPath (Join-Path $source 'src') -Destination $fixtureRoot -Recurse
        $fixture = @"
function Invoke-NetworkScanProbe {
    param(`$Addresses,`$TimeoutMs,`$ThrottleLimit,`$Worker,`$OnIdle,[Threading.CancellationToken]`$StopToken)
    [IO.File]::WriteAllText((Join-Path `$PSScriptRoot 'probe-started'), '')
    if (`$StopToken.WaitHandle.WaitOne(3000)) {
        [IO.File]::WriteAllText((Join-Path `$PSScriptRoot 'probe-stopped'), '')
    }
}
function Get-OuiLookupData {
    param(`$MapPath)
    `$root = Split-Path -Parent (Split-Path -Parent `$MapPath)
    [Threading.Thread]::Sleep(600)
    [IO.File]::WriteAllText((Join-Path `$root 'lookup-finished'), '')
    [pscustomobject]@{ Map = @{}; OrderedPrefixLengths = @() }
}
"@
        [IO.File]::AppendAllText((Join-Path $fixtureRoot 'Network-Tools.psm1'), "`n$fixture`n")

        $fixturePort = Get-WebTestPort
        $fixtureBase = "http://127.0.0.1:$fixturePort"
        $fixtureServer = Start-ThreadJob -ArgumentList (Join-Path $fixtureRoot 'Network-Tools.psd1'),$fixturePort,$fixtureRoot {
            param($module,$port,$folder)
            Import-Module $module -ErrorAction Stop
            Start-NetworkToolsWebUI -Port $port -NoBrowser -OutputPath $folder
        }
        $client = [Net.Http.HttpClient]::new()
        $client.Timeout = [timespan]::FromSeconds(5)
        $events = $null
        try {
            for ($attempt = 0; $attempt -lt 40; $attempt++) {
                try { $null = $client.GetStringAsync("$fixtureBase/tools.json").GetAwaiter().GetResult(); break }
                catch { if ($fixtureServer.State -eq 'Failed') { Receive-Job $fixtureServer -ErrorAction Stop }; Start-Sleep -Milliseconds 100 }
            }
            $events = [IO.StreamReader]::new($client.GetStreamAsync("$fixtureBase/events").GetAwaiter().GetResult())
            $headers = @{'X-Network-Tools'='1'}
            $start = Invoke-WebRequest "$fixtureBase/tools/scan/start" -Method Post -ContentType application/json -Headers $headers -Body '{"Target":"127.0.0.0/30","TimeoutMs":5000,"ResolveDns":true,"ResolveMacVendor":true}' -TimeoutSec 5
            $start.StatusCode | Should -Be 202

            $probeStarted = Join-Path $fixtureRoot 'probe-started'
            $deadline = [datetime]::UtcNow.AddSeconds(5)
            while (!(Test-Path -LiteralPath $probeStarted) -and [datetime]::UtcNow -lt $deadline) {
                Start-Sleep -Milliseconds 10
            }
            $probeStarted | Should -Exist
            $stop = Invoke-WebRequest "$fixtureBase/tools/scan/stop" -Method Post -ContentType application/json -Headers $headers -Body '{}' -TimeoutSec 5
            $stop.StatusCode | Should -Be 202

            $stopped = $null
            $deadline = [datetime]::UtcNow.AddSeconds(8)
            while (!$stopped -and [datetime]::UtcNow -lt $deadline) {
                $read = $events.ReadLineAsync()
                if (!$read.Wait(5000) -or $null -eq $read.Result) { throw 'Scan event stream closed during Stop.' }
                if (!$read.Result.StartsWith('data: ')) { continue }
                $stopped = (ConvertFrom-Json $read.Result.Substring(6)).runs |
                    Where-Object { $_.tool -eq 'scan' -and $_.status -eq 'Stopped' }
            }
            $stopped.status | Should -BeExactly 'Stopped'
            $stopped.rows.Count | Should -Be 0
            (Join-Path $fixtureRoot 'probe-stopped') | Should -Exist
            (Join-Path $fixtureRoot 'lookup-finished') | Should -Exist
            $client.GetStringAsync("$fixtureBase/tools.json").GetAwaiter().GetResult() | Should -Match 'Invoke-NetworkScan'
        } finally {
            if ($events) { $events.Dispose() }
            $client.Dispose()
            Stop-Job $fixtureServer
            Remove-Job $fixtureServer -Force
        }
    }

    It 'stops a DNS watch while its requests are waiting for a reply' {
        . (Join-Path $PSScriptRoot 'DnsTestServer.ps1')
        $fixture = [NetworkTools.Tests.DnsServer]::new('127.0.0.1', 0, 0, 0, 0, $false)
        $slot = (Send-WebToolRequest 'dns/add' @{}).slot
        try {
            Send-WebToolRequest "dns/$slot/start" @{ Name='silent.example.test'; Type='A'; Server=@($fixture.Endpoint.ToString()); TimeoutMs=30000 }
            $deadline = [datetime]::UtcNow.AddSeconds(8)
            while (!$fixture.Requests.Length -and [datetime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 20 }
            $fixture.Requests.Length | Should -Be 1
            $timer = [Diagnostics.Stopwatch]::StartNew()
            Send-WebToolRequest "dns/$slot/stop" @{}
            (Wait-WebTool $slot {param($r) $r.status -eq 'Stopped'}).status | Should -Be 'Stopped'
            $timer.Elapsed.TotalSeconds | Should -BeLessThan 5
        } finally {
            Send-WebToolRequest "dns/$slot/close" @{}
            $fixture.Dispose()
        }
    }

    It 'streams SPF references and uses their minimum TTL for a watch' {
        . (Join-Path $PSScriptRoot 'DnsTestServer.ps1')
        $fixture = [NetworkTools.Tests.DnsServer]::new('127.0.0.1', 0, 0, 0, 0, $false)
        $slot = (Send-WebToolRequest 'dns/add' @{}).slot
        try {
            Send-WebToolRequest "dns/$slot/start" @{ Name='spf-root.example.test'; Type='SPF'; Server=@($fixture.Endpoint.ToString()) }
            $watch = Wait-WebTool $slot {param($r) $r.dns }
            $reply = $watch.dns.Queries[0].Responses[0]
            $leaf = $reply.SpfReferences.Where({ $_.Target -eq 'spf-leaf.example.test.' })[0]
            $leaf.Policies[0] | Should -BeExactly 'v=spf1 ip4:192.0.2.7 -all'
            $leaf.Ttl | Should -Be 4
            $watch.dns.RefreshAt | Should -Be ([datetime]$watch.dns.Time).AddSeconds(30)
        } finally {
            Send-WebToolRequest "dns/$slot/close" @{}
            $fixture.Dispose()
        }
    }

    It 'runs the subnet calculator with list switches and reports refused host lists' {
        Send-WebToolRequest 'subnetcalc/start' @{ SubnetAddress='10.2.3.4/255.255.255.252'; ShowAllNetworks=$true; ShowAllHosts=$true }
        $subnet = Wait-WebTool subnetcalc { param($r) $r.status -eq 'Completed' }
        $row = $subnet.rows[0]
        $row.Cidr | Should -Be '10.2.3.4/30'
        $row.SixToFourPrefix | Should -Be '2002:a02:304::/48'
        $row.SubnetParent | Should -Be '10.2.3.0/24'
        $row.Subnets.Count | Should -Be 64
        $row.Subnets[1].FirstUsableAddress | Should -Be '10.2.3.5'
        $row.Hosts | Should -Be @('10.2.3.5', '10.2.3.6')
        $catalog.tools.Where({ $_.id -eq 'subnetcalc' }).columns | ForEach-Object { $row.PSObject.Properties.Name | Should -Contain $_ }

        Send-WebToolRequest 'subnetcalc/start' @{ SubnetAddress='10.2.3.4'; SubnetMaskInput='255.255.255.252' }
        $legacy = Wait-WebTool subnetcalc { param($r) $r.status -eq 'Completed' -and $r.id -ne $subnet.id }
        $legacy.rows[0].Cidr | Should -Be '10.2.3.4/30'

        Send-WebToolRequest 'subnetcalc/start' @{ SubnetAddress='10.2.3.4/30' }
        $cidr = Wait-WebTool subnetcalc { param($r) $r.status -eq 'Completed' -and $r.id -ne $legacy.id }
        $cidr.rows[0].SubnetMask | Should -Be '255.255.255.252'

        Send-WebToolRequest 'subnetcalc/start' @{ SubnetAddress='10.2.3.4/255.0.255.0' }
        $invalid = Wait-WebTool subnetcalc { param($r) $r.status -eq 'Failed' -and $r.id -ne $cidr.id }
        $invalid.message | Should -BeLike '*not a valid subnet mask*'

        Send-WebToolRequest 'subnetcalc/start' @{ SubnetAddress='10.2.3.4/8'; ShowAllHosts=$true }
        $refused = Wait-WebTool subnetcalc { param($r) $r.status -eq 'Failed' -and $r.id -ne $invalid.id }
        $refused.message | Should -BeLike '*65,536*10.0.0.0/8*'
    }

    It 'pushes scaled interface rates while another command completes and stops only the selected tool' {
        $mib = New-SnmpTestMib
        $mib['1.3.6.1.2.1.2.2.1.5.4'].Value = 0
        $mib['1.3.6.1.2.1.31.1.1.1.15.4'].Value = 0
        $agent = Start-SnmpTestAgent -ModulePath $manifest -Mib $mib
        try {
            $snapshot = Invoke-BandwidthMonitor 127.0.0.1 -Port $agent.Port -AsObject | Select-Object -First 1
            $snapshot.Rows[0].PSObject.Properties.Name | Should -Not -Contain 'InFraction'
            $snapshot.Rows[0].PSObject.Properties.Name | Should -Not -Contain 'OutFraction'
            $snapshot.Rows[0].PSObject.Properties.Name | Should -Not -Contain 'InLogFraction'
            $snapshot.Rows[0].PSObject.Properties.Name | Should -Not -Contain 'OutLogFraction'
            Send-WebToolRequest 'monitor/start' @{ ComputerName='127.0.0.1'; Port=$agent.Port; IntervalSeconds=0.25 }
            Send-WebToolRequest 'subnetcalc/start' @{ SubnetAddress='10.2.3.4/20' }
            $subnet = Wait-WebTool subnetcalc { param($r) $r.status -eq 'Completed' -and $r.rows[0].Cidr -eq '10.2.0.0/20' }
            $subnet.rows[0].SubnetMask | Should -Be '255.255.240.0'
            $monitor = Wait-WebTool monitor { param($r) $r.monitor -and $null -ne $r.monitor.Rows[0].InBps }
            $monitor.status | Should -Be 'Running'
            $monitor.monitor.Device | Should -Be 'test-agent'
            $monitor.monitor.Rows.Count | Should -BeGreaterThan 1
            $scaledRows = @(
                @{ Index = 1; ScaleBps = 1e9 }
                @{ Index = 4; ScaleBps = 1e9 }
                @{ Index = 100; ScaleBps = 1e8 }
            )
            foreach ($expected in $scaledRows) {
                $row = $monitor.monitor.Rows | Where-Object Index -eq $expected.Index
                $row.InFraction | Should -BeGreaterThan 0
                $row.OutFraction | Should -BeGreaterThan 0
                $row.InFraction | Should -Be ($row.InBps / $expected.ScaleBps)
                $row.OutFraction | Should -Be ($row.OutBps / $expected.ScaleBps)
                $expectedIn, $expectedOut = & (Get-Module Network-Tools) {
                    param($inBps, $outBps, $scale)
                    Get-BandwidthFraction $inBps $scale -LogScale
                    Get-BandwidthFraction $outBps $scale -LogScale
                } $row.InBps $row.OutBps $expected.ScaleBps
                $row.InLogFraction | Should -BeGreaterThan 0
                $row.OutLogFraction | Should -BeGreaterThan 0
                $row.InLogFraction | Should -Be $expectedIn
                $row.OutLogFraction | Should -Be $expectedOut
            }
            $down = $monitor.monitor.Rows | Where-Object Index -eq 3
            $down.InFraction | Should -Be 0
            $down.OutFraction | Should -Be 0
            $down.InLogFraction | Should -Be 0
            $down.OutLogFraction | Should -Be 0
            $otherSlot = (Send-WebToolRequest 'monitor/add' @{}).slot
            $otherSlot | Should -Match '^[a-f0-9]{32}$'
            Send-WebToolRequest "monitor/$otherSlot/start" @{ ComputerName='127.0.0.1'; Community='public'; Port=$agent.Port; IntervalSeconds=0.5 }
            $other = Wait-WebTool $otherSlot { param($r) $r.monitor }
            $other.id | Should -Not -Be $monitor.id
            $other.monitor.Device | Should -Be 'test-agent'
            $other.settings.Port | Should -Be $agent.Port
            $other.settings.PSObject.Properties.Name | Should -Not -Contain 'Community'
            Send-WebToolRequest "monitor/$otherSlot/close" @{}
            $gone = Invoke-WebRequest "$base/tools/monitor/$otherSlot/start" -Method Post -ContentType application/json -Headers @{'X-Network-Tools'='1'} -Body '{}' -SkipHttpErrorCheck
            $gone.StatusCode | Should -Be 404
            $stillRunning = Wait-WebTool monitor { param($r) $r.monitor.Time -gt $monitor.monitor.Time }
            $stillRunning.status | Should -Be 'Running'
            Send-WebToolRequest 'monitor/stop' @{}
            (Wait-WebTool monitor {param($r) $r.status -eq 'Stopped'}).status | Should -Be 'Stopped'
        } finally { Stop-SnmpTestAgent $agent }
    }

    It 'refreshes the live SVG without saving to disk and offers both downloads after <ending>' -ForEach @(
        @{ ending = 'a timed run'; stopRun = $false }
        @{ ending = 'Stop'; stopRun = $true }
    ) {
        $a = Get-WebTestPort
        $b = Get-WebTestPort
        $other = Start-ThreadJob { param($manifest,$a,$b,$portHelpers)
            Import-Module $manifest
            . $portHelpers
            Invoke-TestBandwidthInstance @{ LocalAddress='127.0.0.1'; Port=$b; Peer="127.0.0.1:$a"; PacketRate=10; NoPlot=$true; Duration=20 }
        } -ArgumentList $manifest,$a,$b,$testPortsPath
        try {
            [void]$observed.Remove('bandwidth')
            $arguments = @{ LocalAddress='127.0.0.1'; Peer=@("127.0.0.1:$b"); Port=$a; PacketRate=10 }
            if (!$stopRun) { $arguments.Duration = 12 }
            Send-WebToolRequest 'bandwidth/start' $arguments
            $live = Wait-WebTool bandwidth {param($r) $r.live -and $r.live.Rows.Where({ $_.Kind -eq 'Peer' -and $_.InBps -gt 0 }).Count } -FailOnPort $a
            $live.status | Should -Be 'Running'
            $first = Wait-WebTool bandwidth {param($r) $r.plot}
            $firstSvg = [xml]$http.GetStringAsync("$base$($first.plot)").GetAwaiter().GetResult()
            $firstSvg.DocumentElement.LocalName | Should -Be 'svg'
            $next = Wait-WebTool bandwidth {param($r) $r.plot -and $r.plot -ne $first.plot}
            $next.status | Should -Be 'Running'
            $nextSvg = [xml]$http.GetStringAsync("$base$($next.plot)").GetAwaiter().GetResult()
            $nextSvg.SelectSingleNode('//*[@id="bwtest-data"]').InnerText.Length |
                Should -BeGreaterThan $firstSvg.SelectSingleNode('//*[@id="bwtest-data"]').InnerText.Length
            $next.files | Should -Contain 'samples.csv'
            $liveCsv = $http.GetStringAsync("$base/recordings/$($next.id)/samples.csv").GetAwaiter().GetResult() | ConvertFrom-Csv
            $liveCsv.Where({ [double]$_.InBpsAvg -gt 0 }).Count | Should -BeGreaterThan 0
            Get-ChildItem -LiteralPath $TestDrive -Filter 'bwtest-*' | Should -BeNullOrEmpty
            $status = if ($stopRun) { 'Stopped' } else { 'Completed' }
            if ($stopRun) { Send-WebToolRequest 'bandwidth/stop' @{} }
            $done = Wait-WebTool bandwidth {param($r) $r.status -eq $status}
            $done.rows[0].InAvgBps | Should -BeGreaterThan 0
            $done.plot | Should -Not -Be $next.plot
            $done.files | Should -Contain 'plot.svg'
            $done.files | Should -Contain 'samples.csv'
            $svg = [xml]$http.GetStringAsync("$base/recordings/$($done.id)/plot.svg").GetAwaiter().GetResult()
            $svg.DocumentElement.LocalName | Should -Be 'svg'
            $svg.SelectSingleNode('//*[@id="bwtest-data"]').InnerText | Should -Match ([regex]::Escape("127.0.0.1:$b"))
            $csv = $http.GetStringAsync("$base/recordings/$($done.id)/samples.csv").GetAwaiter().GetResult() | ConvertFrom-Csv
            $csv.Where({ [double]$_.InBpsAvg -gt 0 }).Count | Should -BeGreaterThan 0
            Get-ChildItem -LiteralPath $TestDrive -Filter 'bwtest-*' | Should -BeNullOrEmpty
        } finally { Stop-Job $other; Remove-Job $other -Force }
    }

    It 'publishes successive valid bandwidth SVG checkpoints and a downloadable CSV when saving is enabled' {
        $a = Get-WebTestPort
        $b = Get-WebTestPort
        $other = Start-ThreadJob { param($manifest,$a,$b,$portHelpers)
            Import-Module $manifest
            . $portHelpers
            Invoke-TestBandwidthInstance @{ LocalAddress='127.0.0.1'; Port=$b; Peer="127.0.0.1:$a"; PacketRate=10; NoPlot=$true; Duration=25 }
        } -ArgumentList $manifest,$a,$b,$testPortsPath
        try {
            [void]$observed.Remove('bandwidth')
            Send-WebToolRequest 'bandwidth/start' @{ LocalAddress='127.0.0.1'; Peer=@("127.0.0.1:$b"); Port=$a; PacketRate=10; Duration=18; SaveRecordings=$true }
            $live = Wait-WebTool bandwidth {param($r) $r.live -and $r.live.Rows.Where({ $_.Kind -eq 'Peer' -and $_.InBps -gt 0 -and $_.OutBps -gt 0 }).Count } -FailOnPort $a
            $live.rows.Count | Should -Be 0
            $live.live.Rows.Where({ $_.Kind -eq 'Peer' })[0].Status | Should -Be 'Up'
            $first = Wait-WebTool bandwidth {param($r) $r.plot}
            $next = Wait-WebTool bandwidth {param($r) $r.plot -and $r.plot -ne $first.plot}
            $next.status | Should -Be 'Running'
            $next.files | Should -Contain 'samples.csv'
            ([xml]$http.GetStringAsync("$base$($next.plot)").GetAwaiter().GetResult()).DocumentElement.LocalName | Should -Be 'svg'
            $csv = $http.GetStringAsync("$base/recordings/$($next.id)/samples.csv").GetAwaiter().GetResult()
            $csv | Should -Match 'InBpsAvg'
            $done = Wait-WebTool bandwidth {param($r) $r.status -eq 'Completed'}
            $done.rows[0].InAvgBps | Should -BeGreaterThan 0
            $folder = Get-ChildItem -LiteralPath $TestDrive -Directory -Filter 'bwtest-*'
            $folder.Count | Should -Be 1
            Get-ChildItem -LiteralPath $folder.FullName -Name | Should -Contain 'plot.svg'
            Get-ChildItem -LiteralPath $folder.FullName -Name | Should -Contain 'samples.csv'
        } finally { Stop-Job $other; Remove-Job $other -Force }
    }
}
