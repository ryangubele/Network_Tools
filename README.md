# Network Tools

A PowerShell 7 module for everyday network checks and lab tasks on Windows and Linux. It includes SNMP bandwidth and error monitoring, an SNMP test server, bandwidth testing, local socket snapshots, DNS queries, a DNS server, NTP queries and an NTP server, DHCPv4 diagnostics and provisioning, TFTP transfers, local discovery, network scanning, TCP port tests, TLS certificate inspection, MAC vendor lookup, subnet calculation, UDP stimulus traffic, and a browser UI.

## Quick start

```powershell
Install-Module Network-Tools
Import-Module Network-Tools
Start-NetworkToolsWebUI   # or run a command, such as Invoke-BandwidthTest
```

Needs PowerShell 7.2 or later. See [Setup](docs/setup.md) for requirements and details.

## Documentation

| Document | Contents |
|---|---|
| [Overview](docs/overview.md) | What the module does, its commands, and the repository layout |
| [Setup](docs/setup.md) | Requirements, installation, importing the module, launching the web UI |
| [Web UI](docs/web-ui.md) | `Start-NetworkToolsWebUI` |
| [Agent access (Alpha)](docs/web-ui.md#agent-access-alpha) | `Start-NetworkToolsMcpBridge`, `Invoke-NetworkToolsMcpClient`, `Wait-NetworkToolsRun`, `Watch-NetworkToolsEvent` |
| [Local host information](docs/tools/get-networkhostinfo.md) | `Get-NetworkHostInfo` and the web header |
| [Bandwidth test](docs/tools/invoke-bandwidthtest.md) | `Invoke-BandwidthTest` (`Invoke-BWTest`) |
| [Bandwidth test interoperability](docs/bandwidth-test-interoperability.md) | iperf3, iperf2, and MikroTik btest |
| [Bandwidth monitor](docs/tools/invoke-bandwidthmonitor.md) | `Invoke-BandwidthMonitor` (`Invoke-BwMon`) |
| [SNMP interfaces](docs/tools/get-snmpinterface.md) | `Get-SnmpInterface` |
| [SNMP browser (Beta)](docs/tools/invoke-snmpbrowser.md) | `Invoke-SnmpBrowser`, `Update-SnmpMib` |
| [Local sockets](docs/tools/get-localsocket.md) | `Get-LocalSocket` |
| [Network scan](docs/tools/invoke-networkscan.md) | `Invoke-NetworkScan` |
| [Traceroute](docs/tools/invoke-networktraceroute.md) | `Invoke-NetworkTraceroute` |
| [Network access](docs/setup.md#network-access) | `Start-NetworkToolsElevation`, `Stop-NetworkToolsElevation`, `Get-NetworkToolsElevation` |
| [Saved peers](docs/tools/invoke-networktraceroute.md#managing-saved-peers) | `Get-NetworkToolsPeer`, `Set-NetworkToolsPeer`, `Remove-NetworkToolsPeer` |
| [Discovery](docs/tools/discovery.md) | `Invoke-DiscoveryListener`, `Send-DiscoveryAdvertisement` |
| [DNS client](docs/tools/invoke-dnsquery.md) | `Invoke-DnsQuery` |
| [SNMP server (Beta)](docs/tools/invoke-snmpserver.md) | `Invoke-SnmpServer` |
| [Syslog server](docs/tools/invoke-syslogserver.md) | `Invoke-SyslogServer` |
| [DNS server](docs/tools/invoke-dnsserver.md) | `Invoke-DnsServer` |
| [NTP](docs/tools/ntp.md) | `Invoke-NtpQuery`, `Invoke-NtpServer`, `Invoke-NtpControlQuery`, and `Invoke-NtpListener` |
| [WHOIS and RDAP](docs/tools/whois.md) | `Invoke-WhoisQuery` |
| [DHCP client](docs/tools/invoke-dhcpclient.md) | `Invoke-DhcpClient` |
| [TFTP](docs/tools/tftp.md) | `Start-TftpServer` and `Invoke-TftpClient` |
| [DHCP server](docs/tools/invoke-dhcpserver.md) | `Invoke-DhcpServer` |
| [TCP ports](docs/tools/test-tcpport.md) | `Test-TcpPort` |
| [TLS certificate inspector](docs/tools/get-tlscertificate.md) | `Get-TlsCertificate` |
| [Certificate conversion](docs/tools/convert-certificate.md) | `Convert-Certificate` |
| [Certificate and private-key passwords](docs/tools/test-certificatepassword.md) | `Test-CertificatePassword` |
| [Certificate signing requests](docs/tools/new-certificaterequest.md) | `New-CertificateRequest` |
| [MAC lookup](docs/tools/resolve-macvendor.md) | `Resolve-MacVendor` |
| [Subnet calculator](docs/tools/invoke-subnetcalculator.md) | `Invoke-SubnetCalculator` |
| [UDP stimulus](docs/tools/send-stimulus.md) | `Send-Stimulus` (`Send-InterfaceStimulus`) |
| [CI and testing](docs/ci-and-testing.md) | Pester suite, test helpers, and GitHub Actions workflows |
| [Contributing](docs/contributing.md) | Development workflow, pull requests, maintenance scripts |

## Credits

Thank you to [Ryan Gubele](https://github.com/ryangubele) for writing the network bandwidth test, `Invoke-BandwidthTest`.
