# Overview

Network Tools is a PowerShell 7 module for everyday network checks and lab tasks. It runs cross platform on Windows and Linux.

## Commands

The module provides network tools, local host information, and a browser UI.
| Command | Alias | Group | What it does | Guide |
|---|---|---|---|---|
| `Invoke-BandwidthTest` | `Invoke-BWTest` | Measure | Measures sustainable throughput between peers in both directions, with packet loss, round-trip time, and jitter. | [Bandwidth test](tools/invoke-bandwidthtest.md) |
| `Invoke-BandwidthMonitor` | `Invoke-BwMon` | Measure | Live, htop-style SNMP bandwidth and error-counter monitor for every interface on a device. | [Bandwidth monitor](tools/invoke-bandwidthmonitor.md) |
| `Get-SnmpInterface` | | Measure | Reads interface inventory plus traffic, error, and discard counters over SNMP v1/v2c/v3, optionally sampling rates. | [SNMP interfaces](tools/get-snmpinterface.md) |
| `Get-LocalSocket` | | Measure | Lists local TCP connections and listeners and bound UDP sockets, with process details when available. | [Local sockets](tools/get-localsocket.md) |
| `Invoke-NetworkScan` | | Discover | Parallel ping sweep that returns each host's IP address, MAC address, latency, and optional hostname and MAC vendor as soon as it is discovered. | [Network scan](tools/invoke-networkscan.md) |
| `Invoke-NetworkTraceroute` | | Discover | Traces ICMP and UDP paths and shows per-hop reply counts and latency statistics. | [Traceroute](tools/invoke-networktraceroute.md) |
| `Start-NetworkToolsElevation`, `Stop-NetworkToolsElevation`, `Get-NetworkToolsElevation` | | | Starts, releases or reports the terminal's elevation grant. | [Network access](setup.md#network-access) |
| `Get-NetworkToolsPeer` | | | Shows your local fingerprint and verification words or lists verified peers and saved auto-accept settings. | [Saved peers](tools/invoke-networktraceroute.md#managing-saved-peers) |
| `Set-NetworkToolsPeer` | | | Enables or withdraws saved trace auto-accept for a verified key. | [Saved peers](tools/invoke-networktraceroute.md#managing-saved-peers) |
| `Remove-NetworkToolsPeer` | | | Forgets a verified peer by full fingerprint and ends sharing with that key. | [Saved peers](tools/invoke-networktraceroute.md#managing-saved-peers) |
| `Invoke-DiscoveryListener` | | Discover | Streams link-layer neighbors, OSPF Hellos, and local service discovery from one adapter. | [Discovery listener](tools/discovery.md#listen-for-discovery) |
| `Send-DiscoveryAdvertisement` | | Servers | Advertises the local host over LLDP, CDP, and MNDP and answers Ubiquiti discovery probes. | [Discovery sender](tools/discovery.md#advertise-this-host) |
| `Invoke-DnsQuery` | | Discover | Compares answers across DNS resolvers and traces delegations from the root servers. | [DNS client](tools/invoke-dnsquery.md) |
| `Invoke-DhcpClient` | | Discover | Runs a DHCPv4 exchange with a temporary client identity and shows each packet and its options. | [DHCP client](tools/invoke-dhcpclient.md) |
| `Invoke-DhcpServer` | | Servers | Assigns DHCPv4 leases and advertises network and boot settings on a selected adapter. | [DHCP server](tools/invoke-dhcpserver.md) |
| `Invoke-SnmpBrowser` | | Discover | Browse a device's SNMP tree and watch selected OIDs. | [SNMP browser (Beta)](tools/invoke-snmpbrowser.md) |
| `Update-SnmpMib` | | Discover | Refresh standard MIBs and optionally download vendor modules. | [MIB updates](tools/invoke-snmpbrowser.md#update-snmpmib) |
| `Test-TcpPort` | | Discover | Tests TCP connectivity to one or more ports with timeout and latency details. | [TCP ports](tools/test-tcpport.md) |
| `Get-TlsCertificate` | | Discover | Inspects a server's TLS certificates, checks post-quantum readiness, and compares local and optional public handshakes. | [TLS certificate inspector](tools/get-tlscertificate.md) |
| `Convert-Certificate` | | Utilities | Converts local certificates, bundles, and private keys between formats. | [Certificate conversion](tools/convert-certificate.md) |
| `Test-CertificatePassword` | | Utilities | Checks one passphrase for a PFX or private key. | [Certificate and private-key passwords](tools/test-certificatepassword.md) |
| `Resolve-MacVendor` | | Utilities | Normalizes MAC addresses and maps OUI prefixes to likely vendors. | [MAC lookup](tools/resolve-macvendor.md) |
| `Invoke-SubnetCalculator` | | Utilities | Calculates network, broadcast, and usable host addresses, masks, and other notations for an IPv4 address and prefix. | [Subnet calculator](tools/invoke-subnetcalculator.md) |
| `Send-Stimulus` | `Send-InterfaceStimulus` | Utilities | Sends UDP broadcast traffic from a chosen local interface and source port. | [UDP stimulus](tools/send-stimulus.md) |
| `Start-TftpServer` | | Servers | Shares a file or folder over TFTP, with optional uploads to folders. | [TFTP](tools/tftp.md) |
| `Invoke-TftpClient` | | Discover | Downloads and uploads files by remote path, with a one-shot command or an interactive prompt. | [TFTP](tools/tftp.md) |
| `Invoke-SnmpServer` | | Servers | Serves host data or custom OIDs over SNMP v1, v2c and v3 with optional writes to custom OIDs. | [SNMP server (Beta)](tools/invoke-snmpserver.md) |
| `Invoke-SyslogServer` | | Servers | Receives UDP syslog and timestamps each message. | [Syslog server](tools/invoke-syslogserver.md) |
| `Invoke-DnsServer` | | Servers | Listens on UDP and TCP, serves local zones and overrides, and can forward or resolve queries recursively. | [DNS server](tools/invoke-dnsserver.md) |
| `Get-NetworkHostInfo` | | | Reports local interfaces, addresses, routes, and system information. | [Host information](tools/get-networkhostinfo.md) |
| `Start-NetworkToolsWebUI` | | | Opens the network tools in a browser. | [Web UI](web-ui.md) |
| `Start-NetworkToolsMcpBridge` | | | Connects an AI agent to the web UI as a stdio MCP server. | [Agent access (Alpha)](web-ui.md#agent-access-alpha) |
| `Wait-NetworkToolsRun` | | | Waits for a web UI run to finish and writes its final event as JSON. | [Agent access (Alpha)](web-ui.md#agent-access-alpha) |
| `Watch-NetworkToolsEvent` | | | Writes each web UI event as a line of JSON. | [Agent access (Alpha)](web-ui.md#agent-access-alpha) |
| `Invoke-NetworkToolsMcpClient` | | | Calls the web UI's MCP tools from the command line, or lists them. | [Agent access (Alpha)](web-ui.md#agent-access-alpha) |
| `Update-DnsTxtProviderList` | | | Refreshes the domain verification vendor list that `Invoke-DnsQuery` uses to label TXT records. | [Vendor list](tools/invoke-dnsquery.md#domain-verification-vendor-list) |

The groups match the sections of the web UI's tool menu.

## Repository layout

| Path | Contents |
|---|---|
| `Network-Tools.psd1` | Module manifest: version, exported functions and aliases, PowerShell 7.0 minimum. |
| `Network-Tools.psm1` | Loads the files in `features/` and exports the public commands and aliases. |
| `features/` | The module's PowerShell code, one file for each feature. See [Feature files](#feature-files). |
| `Network-Tools.Format.ps1xml` | Default table formatting for the module's output objects. |
| `data/oui-map.csv` | Local OUI-to-vendor map used by `Resolve-MacVendor` and `Invoke-NetworkScan -ResolveMacVendor`. |
| `data/txt-verification-providers.v1.json` | Domain verification vendor list for `Invoke-DnsQuery`, shipped as an initial cache and refreshed from `main`. |
| `web/` | Static web UI (`index.html`, `app.js`, `app.css`), `tools.json`, which describes each tool's form fields and result columns, and `agent-skill.md`, the instructions for agents. |
| `scripts/` | Maintenance scripts: OUI map refresh and PowerShell Gallery publishing. See [Contributing](contributing.md#maintenance-scripts). |
| `tests/` | Pester suite, loopback SNMP test agent, and bandwidth link and smoke tests. See [CI and testing](ci-and-testing.md). |
| `.github/workflows/` | GitHub Actions workflows `ci.yml` and `bandwidth-smoke.yml`. |

### Feature files

| Files in `features/` | Contents |
|---|---|
| `Common.ps1`, `UserFiles.ps1`, `Terminal.ps1`, `Elevation.ps1` | Helpers that several features share: address parsing and the cache folder, saving files, terminal drawing and keys, and administrator or Linux authorization. |
| `NeighborCache.ps1`, `Connectivity.ps1`, `Subnet.ps1`, `NetworkScan.ps1` | Neighbor cache and MAC vendors, TCP port tests and UDP stimulus, the subnet calculator, and the network scan. |
| `HostInfo.ps1`, `LocalSocket.ps1` | Local host details and open sockets. |
| `SnmpClient.ps1`, `SnmpInterface.ps1`, `SnmpBrowser.ps1`, `SnmpServer.ps1`, `BandwidthMonitor.ps1` | The SNMP client and the tools built on it. |
| `BandwidthTest.ps1`, `BandwidthTestEngine.ps1` | `Invoke-BandwidthTest` and its embedded C# engine. |
| `Dns.ps1`, `Dhcp.ps1`, `Ntp.ps1`, `Syslog.ps1`, `Tftp.ps1` | DNS, DHCP, NTP and TFTP clients and servers, plus the UDP syslog receiver. |
| `Discovery.ps1`, `Xdp.ps1` | The Discovery listener and sender, Windows XDP setup, and the shared Ethernet transmitter for Windows and Linux. |
| `Certificates.ps1` | The TLS inspector, certificate conversion, and certificate requests. |
| `Traceroute.ps1`, `Peers.ps1` | Traceroute, and the identity and trust used to compare paths with other machines. |
| `WebUI.ps1`, `AgentAccess.ps1` | The web UI server, and agent access through MCP. |

## How it fits together

- Diagnostic tools that return objects can be filtered, sorted, and exported with standard PowerShell cmdlets. The DNS server runs in the foreground until stopped.
- The SNMP browser, interface inventory and bandwidth monitor use the built-in SNMP v1/v2c/v3 client.
- `Invoke-BandwidthTest` runs on both endpoints and talks to its peers over TCP and UDP (port 5301 by default).
- `Start-NetworkToolsWebUI` serves the `web/` folder on IPv4 loopback and runs the same commands in the PowerShell process, streaming results to the browser.

## Next steps

- [Setup](setup.md) to install and import the module.
- [Web UI](web-ui.md) to use the tools from a browser.
