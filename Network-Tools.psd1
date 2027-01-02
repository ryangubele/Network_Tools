@{
    RootModule = 'Network-Tools.psm1'
    ModuleVersion = '1.4.0'
    GUID = 'f8fceb5b-c4b5-4702-b622-08561fcb6b39'
    Author = 'Network Engineering Tools, Ryan Gubele'
    CompanyName = 'Community'
    Description = @'
Network Tools 1.4.0 is a PowerShell 7 toolkit for network engineers on Windows and Linux.

Measure network bandwidth with Invoke-BandwidthTest (Invoke-BWTest), including bidirectional TCP or UDP throughput, packet loss, round-trip time, jitter, and optional SVG and CSV recordings. Test against Network Tools, iperf3, iperf2, and MikroTik btest peers. Thank you to Ryan Gubele (https://github.com/ryangubele) for writing the network bandwidth test.

Use Invoke-BandwidthMonitor (Invoke-BwMon) for live SNMP interface monitoring with bandwidth meters, error and discard counters, alerts, and grid, errors, and list views. Get-SnmpInterface provides interface inventory, sampled traffic rates, and error deltas for scripts. Both support SNMP v1, v2c, and v3.

Discover hosts with Invoke-NetworkScan, a parallel ping sweep that streams results and can resolve DNS names and MAC vendors. Test TCP connectivity with Test-TcpPort, identify MAC vendors with Resolve-MacVendor, and send UDP broadcast stimulus from a selected local IPv4 address and source port with Send-Stimulus.

Explore SNMP objects on demand with Invoke-SnmpBrowser (Beta) and refresh local MIB labels with Update-SnmpMib. Find local devices and services with Invoke-DiscoveryListener. Announce this host with Send-DiscoveryAdvertisement.

Compare DNS and DNS-over-HTTPS answers with Invoke-DnsQuery, trace delegations from the roots, and check mail policy records. Domain-verification TXT records are labeled from a schema-versioned vendor list that refreshes itself (opt out with NETWORK_TOOLS_NO_AUTO_UPDATE=1; refresh on demand with Update-DnsTxtProviderList). Start-NetworkToolsWebUI runs independent DNS watches alongside the other tools.

Receive UDP syslog messages with Invoke-SyslogServer. Append timestamped messages to a file or download the in-memory log from the web UI.

Serve host counters or custom OIDs over SNMP v1, v2c and v3 with Invoke-SnmpServer (Beta). Custom mode can accept SET requests and serve deliberately invalid values with AllowFaults.

Let an AI agent help from the web UI through MCP with Start-NetworkToolsMcpBridge (alpha). Agents can read results, fill in forms for you to review, and stop runs. Only you start runs. Wait-NetworkToolsRun and Watch-NetworkToolsEvent let agents follow runs in the background, and Invoke-NetworkToolsMcpClient calls the same tools from the command line.

Run a temporary DNS server with Invoke-DnsServer. Serve authoritative zones or individual overrides, forward queries to existing resolvers, or resolve them from the public roots. The web UI can run and edit multiple DNS listeners.

Inspect DHCPv4 exchanges with Invoke-DhcpClient. Run Invoke-DhcpServer on a local interface to assign leases and advertise network and PXE boot settings.

Transfer files with Start-TftpServer and Invoke-TftpClient. Inspect local connections with Get-LocalSocket and host details with Get-NetworkHostInfo.

Inspect TLS certificates with Get-TlsCertificate and convert certificate and private-key files with Convert-Certificate. Calculate IPv4 subnet details with Invoke-SubnetCalculator, using an address with a prefix or subnet mask in one field. Install-NetworkToolsXdp installs the optional Windows XDP runtime.
'@
    PowerShellVersion = '7.0'

    FunctionsToExport = @(
        'Get-TlsCertificate',
        'New-CertificateRequest',
        'Convert-Certificate',
        'Test-CertificatePassword',
        'Get-NetworkHostInfo',
        'Send-Stimulus',
        'Test-TcpPort',
        'Resolve-MacVendor',
        'Invoke-NetworkScan',
        'Invoke-NetworkTraceroute',
        'Start-NetworkToolsElevation',
        'Stop-NetworkToolsElevation',
        'Get-NetworkToolsElevation',
        'Get-NetworkToolsPeer',
        'Set-NetworkToolsPeer',
        'Remove-NetworkToolsPeer',
        'Get-SnmpInterface',
        'Invoke-SnmpBrowser',
        'Update-SnmpMib',
        'Invoke-BandwidthMonitor',
        'Invoke-BandwidthTest',
        'Start-NetworkToolsWebUI',
        'Start-NetworkToolsMcpBridge',
        'Wait-NetworkToolsRun',
        'Watch-NetworkToolsEvent',
        'Invoke-NetworkToolsMcpClient',
        'Invoke-DnsQuery',
        'Invoke-WhoisQuery',
        'Invoke-SnmpServer',
        'Invoke-SyslogServer',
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
        'Invoke-SubnetCalculator',
        'Invoke-NtpQuery',
        'Invoke-NtpServer',
        'Invoke-NtpControlQuery',
        'Invoke-NtpListener'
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
            Tags = @('Networking', 'NetworkEngineering', 'NetworkTools', 'CIDR', 'Ping', 'Discovery', 'TCP', 'MAC', 'OUI', 'SNMP', 'DNS', 'NTP', 'Bandwidth', 'PowerShell')
            LicenseUri = 'https://opensource.org/licenses/MIT'
            ReleaseNotes = 'Adds the 1.4.0 release with corrected Send-Stimulus Web UI and gallery descriptions for its configurable local source port.'
        }
    }
}
