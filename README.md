# Network Tools

This is a small PowerShell module for everyday network checks and lab tasks.

It is built to run cross platform on Windows and Linux with PowerShell 7.

The module includes these commands.

- Send-Stimulus: sends UDP broadcast traffic from a chosen local interface and source port.
- Test-TcpPort: tests TCP connectivity to one or more ports with timeout and latency details.
- Resolve-MacVendor: normalizes MAC addresses and maps OUI prefixes to likely vendors.
- Convert-FromCidr: converts CIDR notation into a dotted subnet mask.
- Invoke-NetworkScan: runs a parallel ping sweep and returns each host's IP address, MAC address, latency, and optional MAC vendor as soon as it discovers the host.
- Get-SnmpInterface: reads interface inventory plus traffic, error, and discard counters over SNMP v1/v2c/v3, optionally sampling rates.
- Invoke-BandwidthMonitor (alias Invoke-BwMon): a live, htop-style SNMP bandwidth and error-counter monitor for every interface on a device.
- Invoke-BandwidthTest (alias Invoke-BWTest): measures sustainable throughput between peers in both directions, along with packet loss, round-trip time, and jitter.
- [Invoke-DnsQuery](docs/tools/invoke-dnsquery.md) compares answers across DNS resolvers and traces delegations from the root servers.
- Start-NetworkToolsWebUI opens the local web UI.

## Credits

Thank you to [Ryan Gubele](https://github.com/ryangubele) for writing the network bandwidth test, `Invoke-BandwidthTest`.

## Requirements

- PowerShell 7+
- Windows or Linux

## Quick Start

Import the module from this folder:

```powershell
Import-Module .\Network-Tools.psm1 -Force
```

## Web UI

```powershell
Import-Module ./Network-Tools.psd1
Start-NetworkToolsWebUI
```

The web UI tries port 8080 by default and looks for another if it's busy. Use `-Port` to choose your own. The command prints the URL it uses.

Each tool has its own form, results, and Stop button. A scan can discover hosts while the bandwidth test is running and the SNMP monitor is polling. Switching tools or refreshing the browser keeps those runs alive. Closing the PowerShell server stops them all.

On the bandwidth monitor page, use **+** to open another monitor and **×** to close it. Each tab polls its own device. **Download table CSV** exports the displayed columns and rows in their current order, including any interface filter.

The bandwidth test shows each peer’s inbound and outbound rates on a shared meter. The center mark indicates an even split. Loss, RTT, jitter, and stream counts update once per second. The live SVG refreshes every three seconds.

Download the SVG and CSV from the results after the test finishes or you click **Stop**. These downloads are available until you start another bandwidth test or close the web UI server.

To also keep copies on disk, check **Save SVG and CSV to disk** under **More options** before starting the test. The web UI saves both files in a new folder under the current directory. Use `-OutputPath` to choose another directory.

Use `-Port` to choose a port or `-NoBrowser` to print the URL without opening a browser. The server binds to IPv4 loopback and executes tools with the permissions of the PowerShell process. Local processes and browser tabs on the web UI's origin can control the same runs.

## Examples

Send stimulus frames:

```powershell
Send-Stimulus -InterfaceIP 192.168.1.10 -LocalPort 40000 -Count 25 -DelayMs 10
```

Convert CIDR to subnet mask:

```powershell
Convert-FromCidr -Cidr 192.168.10.0/24
```

Test TCP ports:

```powershell
Test-TcpPort -ComputerName 192.168.1.20 -Port 22,443 -TimeoutMs 800
```

Resolve MAC vendor:

```powershell
Resolve-MacVendor -MacAddress 00-50-56-11-22-33
```

Resolve MAC vendor with optional API fallback:

```powershell
Resolve-MacVendor -MacAddress AA-BB-CC-11-22-33 -UseOnlineApi
```

Scan a subnet:

```powershell
Invoke-NetworkScan -Target 192.168.1.0/24 -TimeoutMs 300 -ThrottleLimit 50
```

Scan a subnet and resolve MAC vendors:

```powershell
Invoke-NetworkScan -Target 192.168.1.0/24 -ResolveMacVendor
```

## SNMP bandwidth and error monitoring

Watch every interface on a switch live (SNMPv2c):

```powershell
Invoke-BwMon 10.0.0.1 -V2c -Community public
```

The default **grid** view packs one meter per interface into as many columns as it takes to fit the whole switch on one screen. A 52-port switch fits in two columns on a 30-line terminal and in three columns at 80×24.

Inbound traffic (green) grows from the left edge of each meter toward the centre, and outbound traffic (red) grows from the right edge toward the centre. Both are scaled to the interface speed, so the edges are 0 and the centre is line rate. The port name sits in the middle with compact rates beside it:

```
[██▓                    70Mb Gi1/0/1 198Mb       ▓███████] [█░                     34Mb Gi1/0/27 93Mb          ▓███]
[██████████████████████859Mb Gi1/0/3 253Mb     ▓█████████] [                          Gi1/0/28                     ]
[░                     8.9Mb Gi1/0/5 265Mb     ░█████████] [████████████████████▒  511Mb Gi1/0/30 81Mb         ░███]
```

Long names are abbreviated (`GigabitEthernet` becomes `Gi`, `TenGigabitEthernet` becomes `Te`, and so on). If a name still doesn't fit, its start is cut off so the distinguishing end stays visible (`…ink-ae12`). Use `-NameTruncation End` or the `n` key to keep the start instead.

A meter's brackets turn yellow when the port has errors or discards, and red while they are increasing. A port's name turns magenta for a minute after its link goes up or down.

The two header lines are built for working an incident:

```
 lab-edge  192.0.2.10  Example 24-port switch  up 6d 01:02:39  v2c  poll 120ms        grid  0.5s avg 3s  sort index
 CPU [▓         ]  8% ▁▁▁▁  Σ in 78Kb out 218Kb  ports up 3/5  err/disc in 0/0 out 47466/4345  ▲ vpn +138  ⇅ ether4 down 12s ago
```

- **Line 1, device and data health.**
  - Name, address, model, uptime, SNMP version and poll latency.
  - Uptime turns red under an hour (a likely reboot) and yellow under a day.
  - The poll field turns red (`poll failing`, or `STALE 12s`) when the screen can no longer be trusted.
- **Line 2, what is happening now.**
  - CPU and memory from HOST-RESOURCES-MIB, when the device provides them. The sparkline shows each core.
  - Total throughput across physical ports, ports up, and total errors/discards.
  - Live alerts: ports whose errors are climbing (with the count added in the current burst), link changes from the last five minutes, and agent restarts.
- **Narrow terminals** drop the least important items first. Alerts stay the longest.

Press `v` to cycle through the views:
- **Grid**: bandwidth meters, as above.
- **Errors**: the same grid, showing `in errors/discards  port  out errors/discards`.
- **List**: one wide row per interface, with alias, speed, full rates and separate error columns.

Error counts show the device's totals by default. Press `e` (or start with `-ErrorsSinceStart`) to count only from when the monitor started.

The monitor polls every 0.5 s by default. Rates are measured between the polls at which a counter actually changed, then averaged over the last 3 seconds (`-AverageSeconds`, or the `a` key). `-AverageSeconds 0` turns averaging off, and the header shows `avg off`; each rate then covers only the latest counter refresh. Many agents refresh their counters only every second or so (RouterOS) or every few seconds (many switches). Without this, fast polling would flicker between 0 and double the real rate. Raise `-IntervalSeconds` on switches with weak management CPUs.

Ports that are down stay in their positions, shown dimmed. Virtual interfaces that are down are hidden until you press `d`. Partial cells use shaded blocks (`░ ▒ ▓`). Use `-BarStyle Ascii` for `| % #` on terminals without block glyphs.

Keys:

| Key | Action |
|---|---|
| `q` | Quit |
| `v` | Cycle views: grid, errors, list |
| `s` | Cycle sort: index, name, in, out, total, errors |
| `l` | Toggle log scale |
| `a` | Cycle averaging: off, 1, 3, 5, 10, 30 s |
| `+` / `-` | Change poll interval |
| `d` | Show every interface |
| `e` | Error totals or since start |
| `n` | Keep the start or end of long names |
| `r` | Reset since-start counts |
| Arrows, PgUp/PgDn | Scroll |

Interfaces are discovered from IF-MIB, and only those with readable in/out octet counters are shown. 64-bit `ifHC*` counters are used where available (v2c/v3), with a fallback to 32-bit counters, including wrap handling.

SNMPv3 (USM) with authentication and privacy:

```powershell
$auth = Read-Host -AsSecureString 'Auth password'
$priv = Read-Host -AsSecureString 'Priv password'
Invoke-BwMon core1 -V3 -UserName monitor -AuthProtocol SHA256 -AuthPassword $auth -PrivProtocol AES -PrivPassword $priv
```

- Auth protocols: MD5, SHA (SHA-1), SHA256, SHA384, SHA512.
- Privacy protocols: DES, AES (128), AES192/AES256 (Blumenthal key extension, net-snmp `AES192`/`AES256`), and AES192C/AES256C (Reeder key extension, used by Cisco).
- Omitting `-PrivPassword` gives authNoPriv. Passwords can be strings or SecureStrings, must be at least 8 characters, and can't be empty when given. Inconsistent options are rejected before anything is sent: v3 options without `-UserName`, or with `-V1`/`-V2c`, are errors rather than a silent fallback to v2c.
- Replies must match the request's security level, user, engine, context and request ID, and must come from the agent's address and port. Anything else is ignored.
- An unauthenticated report can explain a timeout, for example when the agent rejects the username or credentials. A protected session keeps its confirmed engine and keys. If the agent's engine ID changes, open a new session to verify it.
- Interface discovery enforces time, row, and size limits for each column and for the inventory as a whole. An incomplete interface column produces an error.
- Verified against MikroTik RouterOS 7.25.1 over v2c and over v3 authPriv (SHA256/AES). Other combinations are tested against the RFC 3414 key test vectors and the loopback test agent.

Limit the view to some interfaces (by index, name, description, or alias; wildcards are allowed):

```powershell
Invoke-BwMon 10.0.0.1 -Community public -Interface 'Te1/1/*', 'Po*' -IntervalSeconds 5
```

Interface discovery reads the full IF-MIB table and can time out after 60 seconds on very large or slow devices. The `-Interface` filter applies after discovery.

Scripted counters, for example to find ports that are taking errors:

```powershell
Get-SnmpInterface 10.0.0.1 -Community public | Where-Object { $_.InErrors -gt 0 -or $_.OutErrors -gt 0 }
```

Sample rates and error deltas over 10 seconds:

```powershell
Get-SnmpInterface 10.0.0.1 -Community public -SampleSeconds 10 | Sort-Object InBitsPerSec -Descending
```

To try the monitor without a device, the tests include a loopback SNMP agent:

```powershell
. .\tests\SnmpTestAgent.ps1
$agent = Start-SnmpTestAgent -ModulePath .\Network-Tools.psm1 -Mib (New-SnmpTestMib -InterfaceCount 8)
Invoke-BwMon 127.0.0.1 -Port $agent.Port
Stop-SnmpTestAgent $agent
```

## Bandwidth testing

`Invoke-BWTest` measures throughput between Network Tools peers or between Network Tools and a compatible endpoint. The terminal and Web UI show live rates, and both modes support SVG plots and CSV recordings.

### Peer bandwidth testing

Run `Invoke-BWTest` on both hosts, giving each one the other host's address. Both listen on TCP and UDP port 5301 by default.

You can list up to 32 distinct host and port pairs per instance. If two entries connect to the same running instance at the same address and port, the test reports a non-terminating error for the duplicate and continues with the established peer by default. To test every address behind a DNS name concurrently, list the addresses separately.

Like other speed tests, this one assumes you control both endpoints or are working with a trusted peer. It trusts the peer's IP address, so another process on the same host can impersonate the peer. In multicast mode, anyone who can send to the group can appear as multiple senders and crowd out legitimate traffic.

```powershell
# On 192.0.2.10
Invoke-BWTest -Peer 192.0.2.20

# On 192.0.2.20
Invoke-BWTest -Peer 192.0.2.10
```

The default test drives traffic in both directions until you press Ctrl+C. Each sender adjusts its own TCP stream count, so an asymmetric link can settle at different rates and counts in each direction. The throughput graph draws the local sender's stream count alongside the rates. **Adapting** means the sender is evaluating the count. **Steady** means it has settled on a count and is watching for changes. Packet loss, round-trip time, and jitter come from UDP probes. When the packet counts needed to measure loss are unavailable, the live display shows `N/A`, CSV fields are blank, and the SVG has a gap. Incoming probe sequence numbers can still reveal inbound loss while peer reports are missing.

If both peers support reverse TCP, a sender that cannot open a data connection can ask the other peer to open it over the existing control channel. One host must be able to open new TCP connections to the other host's configured test port. The live display shows any expected TCP direction that is still waiting, and the test warns at exit if that direction never came up. Allow time for the initial connection attempt and any reverse retries when setting a short duration. UDP probes still require their own network path.

Automatic stream selection is experimental. On lossy paths it can report **steady** even when more streams would deliver higher throughput. After conditions improve, it can also keep more streams than the link needs. PRs that improve either behavior are welcome. A comparison of automatic mode and a fixed `-Streams` count on the same path is especially useful.

The minimum supported link speed is 64 kbit/s. We hope to support slower links in a future release.

For an unpaced TCP sender using automatic stream counts, durations of 30 seconds or less allow up to 30 extra seconds for adaptation when both stream limits permit at least two streams. With `-Duration 10`, the sender measures 10 seconds after settling. If adaptation reaches its deadline, the sender warns and summarizes up to the last 10 seconds of connected measurements. Paced, fixed-stream, UDP, and receive-only runs use the ordinary timer. For a one-way test, set `-Duration` on the sender and leave the receiver running until the sender finishes.

Use `-Streams` for a fixed count. `-MaxStreams` limits all inbound and outbound data streams combined across the instance. `-MaxPerPeer` limits the share any one peer can use, counting both directions. Both limits default to 128.

### Reading and saving results

The live meter shows the share of traffic in each direction. Inbound fills from the left with solid blocks, outbound fills from the right with shading, and the rates appear beside the meter. Equal rates meet in the middle.

In the SVG, solid blue and orange lines show inbound and outbound traffic. The stream count uses red dots while adapting and green dashes while steady. On the timing graph, RTT uses the left axis and jitter uses the right when both are present. A dot marks a trace’s highest bucket value if it exceeds the mean of its bucket highs by more than two standard deviations. The legend gives the peak value.

**Throughput** counts traffic belonging to this test at the lowest layer the host can observe. With packet capture, that includes visible headers, retransmissions, control traffic, and UDP probes. Capture access can depend on privileges. With socket counters, the rate counts TCP data and UDP datagrams. The CSV records the source separately for each direction in `InLayer` and `OutLayer`.

**Goodput** counts test payload delivered to the destination. A retransmitted TCP segment contributes payload only once. Use `-Goodput` to add a second graph showing delivered payload in both directions alongside the throughput graph.

Each run starts a new SVG in the current directory. Its filename includes the UTC start time and sample interval, for example `bwtest-20261130T184512.037Z-1s.svg`. Use `-PlotFile name.svg` to continue a recording at its saved interval. A new named plot defaults to one-second samples. Relative plot filenames are resolved under `-OutputPath`.

Add `-Csv` to start a fresh CSV with one-second samples. CSVs and SVGs from the same run share the timestamp. Use `-CsvFile name.csv` to append to a specific file under `-OutputPath`. Use `-CsvInterval 5` to record five-second samples, including when appending to an existing five-second CSV. Each row's `IntervalSeconds` gives the elapsed time used to calculate its throughput.

For long runs, a larger `-PlotInterval` reduces the number of samples kept in memory. Use `-NoPlot -Csv` to record samples without retaining plot history.

```powershell
Invoke-BWTest -Peer 192.0.2.20 -Goodput -Csv -OutputPath ./results -OutputPrefix vpn
```

### Interoperability with other bandwidth tools

Use `-Interop` to run Network Tools as a client or server for any of these protocols.

- **iperf3** for TCP and UDP, including reverse, bidirectional, and parallel tests.
- **iperf2** for TCP and UDP, including classic TCP callback modes and UDP multicast.
- **MikroTik btest** for TCP and UDP, with send, receive, and bidirectional tests and optional authentication.

See the [bandwidth test interoperability guide](docs/bandwidth-test-interoperability.md) for commands, supported flags, default ports, and interoperability tests.

## Tests

The tests require Pester 5.9.1 on Windows and Linux. Install it, then load it explicitly so the Pester 3.4 that ships with Windows isn't used instead:

```powershell
Install-Module Pester -RequiredVersion 5.9.1 -Scope CurrentUser -SkipPublisherCheck
```

```powershell
Import-Module Pester -RequiredVersion 5.9.1
Invoke-Pester -Path ./tests/Network-Tools.Tests.ps1
```

## Notes

This module is focused on practical network workflows. If behavior needs to be stricter for production use, the tests are already set up so changes can be validated quickly.

OUI vendor mappings are stored in a separate file at data/oui-map.csv. You can provide your own map with Resolve-MacVendor -OuiMapPath.
