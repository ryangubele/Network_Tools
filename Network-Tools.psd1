@{
    RootModule = 'Network-Tools.psm1'
    ModuleVersion = '1.3.1'
    GUID = 'f8fceb5b-c4b5-4702-b622-08561fcb6b39'
    Author = 'Network Engineering Tools, Ryan Gubele'
    CompanyName = 'Community'
    Description = @'
Network Tools 1.3.1 is a PowerShell 7 toolkit for network engineers on Windows and Linux.

Measure network bandwidth with Invoke-BandwidthTest (Invoke-BWTest), including bidirectional TCP or UDP throughput, packet loss, round-trip time, jitter, and optional SVG and CSV recordings. Test against Network Tools, iperf3, iperf2, and MikroTik btest peers. Thank you to Ryan Gubele (https://github.com/ryangubele) for writing the network bandwidth test.

Use Invoke-BandwidthMonitor (Invoke-BwMon) for live SNMP interface monitoring with bandwidth meters, error and discard counters, alerts, and grid, errors, and list views. Get-SnmpInterface provides interface inventory, sampled traffic rates, and error deltas for scripts. Both support SNMP v1, v2c, and v3.

Discover hosts with Invoke-NetworkScan, a parallel ping sweep that streams results and can resolve DNS names and MAC vendors. Test TCP connectivity with Test-TcpPort, identify MAC vendors with Resolve-MacVendor, convert CIDR prefixes with Convert-FromCidr, and send UDP broadcast traffic with Send-Stimulus.

Find local devices and services with Invoke-DiscoveryListener. Announce this host with Send-DiscoveryAdvertisement.

Compare DNS and DNS-over-HTTPS answers with Invoke-DnsQuery, trace delegations from the roots, and check mail policy records. Domain-verification TXT records are labeled from a schema-versioned vendor list that refreshes itself (opt out with NETWORK_TOOLS_NO_AUTO_UPDATE=1; refresh on demand with Update-DnsTxtProviderList). Start-NetworkToolsWebUI runs independent DNS watches alongside the other tools.

Run a temporary DNS server with Invoke-DnsServer. Serve authoritative zones or individual overrides, forward queries to existing resolvers, or resolve them from the public roots. The web UI can run and edit multiple DNS listeners.

Inspect DHCPv4 exchanges with Invoke-DhcpClient. Run Invoke-DhcpServer on a local interface to assign leases and advertise network and PXE boot settings.

Transfer files with Start-TftpServer and Invoke-TftpClient. Inspect local connections with Get-LocalSocket and host details with Get-NetworkHostInfo.

Inspect TLS certificates with Get-TlsCertificate and calculate IPv4 subnet details with Invoke-SubnetCalculator, using an address with a prefix or subnet mask in one field. Install-NetworkToolsXdp installs the optional Windows XDP runtime.
'@
    PowerShellVersion = '7.0'

    FunctionsToExport = @(
        'Get-TlsCertificate',
        'Get-NetworkHostInfo',
        'Send-Stimulus',
        'Test-TcpPort',
        'Resolve-MacVendor',
        'Convert-FromCidr',
        'Invoke-NetworkScan',
        'Get-SnmpInterface',
        'Invoke-BandwidthMonitor',
        'Invoke-BandwidthTest',
        'Start-NetworkToolsWebUI',
        'Invoke-DnsQuery',
        'Invoke-DnsServer',
        'Update-DnsTxtProviderList',
        'Invoke-DhcpClient',
        'Start-TftpServer',
        'Invoke-TftpClient',
        'Get-LocalSocket',
        'Invoke-DhcpServer',
        'Invoke-DiscoveryListener',
        'Send-DiscoveryAdvertisement',
        'Install-NetworkToolsXdp',
        'Invoke-SubnetCalculator'
    )

    AliasesToExport = @(
        'Send-InterfaceStimulus',
        'Invoke-BwMon',
        'Invoke-BWTest'
    )

    FormatsToProcess = @(
        'Network-Tools.Format.ps1xml'
    )

    CmdletsToExport = @()
    VariablesToExport = '*'
    PrivateData = @{
        PSData = @{
            Tags = @('Networking', 'NetworkEngineering', 'NetworkTools', 'CIDR', 'Ping', 'Discovery', 'TCP', 'MAC', 'OUI', 'SNMP', 'DNS', 'Bandwidth', 'PowerShell')
            LicenseUri = 'https://opensource.org/licenses/MIT'
            ReleaseNotes = 'Simplifies the subnet calculator to one address field supporting CIDR prefixes and dotted subnet masks.'
        }
    }
}
