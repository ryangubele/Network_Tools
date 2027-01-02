# Invoke-NetworkScan

Runs a parallel IPv4 ping sweep and returns each responding host's IP address, MAC address, and latency. Local IPs use their interface MAC address. Other hosts use the neighbor cache when available. Results stream as lookups for each host finish. It can also resolve hostnames and MAC vendors.

Requires PowerShell 7.

On Linux, the scan reads the kernel's IPv4 neighbor cache. It uses raw ICMP sockets or, for users permitted by `net.ipv4.ping_group_range`, ICMP echo sockets. If neither socket is available, the scan uses the network access helper. An interactive terminal can request access when the scan starts. To run the scan from a script, first run `Start-NetworkToolsElevation` in the same PowerShell session. In the web UI, choose **Start with network access**.

## Parameters

| Parameter | Type | Default | Description |
|---|---|---|---|
| `-Target` | string | Attached IPv4 subnets, position 0 | A single IPv4 address (`192.168.1.5`), a CIDR network (`192.168.1.0/24`), or an address and contiguous subnet mask separated by a space or comma (`'192.168.1.0, 255.255.255.0'`). Enter each IPv4 address and mask as four decimal octets without leading zeros. |
| `-TimeoutMs` | int | `300` | Native ICMP timeout. The worker retries a probe once if it is still pending 50 ms after this timeout. |
| `-ThrottleLimit` | int | 1,024 on Windows and Linux with raw ICMP access, 256 with Linux ICMP echo sockets, 50 on other platforms | Maximum concurrent pings, up to 1,024. Linux scans through the helper use up to 24 concurrent pings. |
| `-ResolveMacVendor` | switch | | Look up the vendor of each discovered MAC address (see [Resolve-MacVendor](resolve-macvendor.md)). |
| `-ResolveDns` | switch | | Reverse DNS (PTR) lookup for each host. |
| `-DnsTimeout` | int | `5` | Timeout in seconds for each reverse DNS lookup. Increase it if hostnames are missed on slow DNS. |

A bare IPv4 address is treated as `/32` and probes one host. Explicit `/31` targets probe both addresses, and explicit `/32` targets probe their single address. The same applies to the equivalent masks `255.255.255.254` and `255.255.255.255`. Explicit targets with shorter prefixes skip the network and broadcast addresses.

## Attached subnets

Omit `-Target` or leave the subnet field blank in the web form to scan from the computer running Network Tools. The scan reads unicast IPv4 addresses and prefix lengths from interfaces that are up, including virtual interfaces and IPv4 link-local addresses. Discovery skips loopback, interface addresses in `0.0.0.0/8` or `224.0.0.0/3`, and `/0` prefixes.

For any attached subnet larger than a `/22`, the scan uses the `/22` that contains the interface address. This cutoff applies per local address. If the combined set exceeds 4,096 unique addresses, the scan uses the first 4,096 in numeric IPv4 order. The CLI emits a warning for an applied limit. The web UI shows each applied limit under the subnet field. Supply an explicit target such as `192.168.0.0/16` to scan a larger subnet.

On Ethernet and Wi-Fi, the scan skips the attached subnet's network and broadcast addresses. A `/22` window inside a larger subnet can include its first and last addresses when they are host addresses on that subnet. Tunnels, point-to-point links, and attached `/31` subnets contribute both endpoints. An attached `/32` on a non-broadcast interface contributes its single address. Overlapping attached ranges are deduplicated.

If discovery finds no eligible subnet, the scan issues a warning and returns no rows. Supply `-Target` to choose a network in that case.

## Probe worker

A single worker handles batches of up to 10,240 addresses. If an ICMP request is still pending after `-TimeoutMs + 50 ms`, the worker sets that slot aside and finishes work in its other slots. The scan waits for the worker to exit, then starts a fresh worker to retry unfinished addresses once. An ordinary ICMP timeout finishes the probe on the first attempt.

## Output

In PowerShell, one completed object per responding host with `Hostname`, `IPAddress`, `MACAddress`, `MACVendor`, and `LatencyMs`.

The web UI shows each IP address and latency as soon as the host replies. The vendor table loads in the background as the sweep starts. Reverse DNS and neighbor-cache reads run independently of each other and the ping sweep. As each lookup finishes, the web UI fills in that row. The Scanning indicator stays visible until the scan and lookups finish. Hosts waiting for a MAC share up to three refreshes after their initial snapshot.

The web form prefills **Timeout (ms)** under **More options** with 5,000. The PowerShell default is 300 ms.

After the scan finishes or you stop it, use the copy buttons to copy an available IP address, hostname, MAC address, or vendor from the results table.

## Examples

Scan attached IPv4 subnets.

```powershell
Invoke-NetworkScan
```

```powershell
Invoke-NetworkScan -Target 192.168.1.0/24 -TimeoutMs 300 -ThrottleLimit 50
```

Resolve MAC vendors and hostnames:

```powershell
Invoke-NetworkScan -Target 192.168.1.0/24 -ResolveMacVendor -ResolveDns
```

Back to [Overview](../overview.md#commands).
