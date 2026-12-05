# Invoke-NetworkScan

Runs a parallel ping sweep and returns each responding host's IP address, MAC address (from the local ARP/neighbor cache), and latency. Results stream as hosts are discovered. It can also resolve hostnames and MAC vendors.

Requires PowerShell 7 (`ForEach-Object -Parallel`).

## Parameters

| Parameter | Type | Default | Description |
|---|---|---|---|
| `-Target` | string | Attached IPv4 subnets, position 0 | Network as CIDR (`192.168.1.0/24`) or address plus mask (`'192.168.1.0 255.255.255.0'`). |
| `-TimeoutMs` | int | `300` | ICMP timeout for each host. |
| `-ThrottleLimit` | int | `50` | Maximum concurrent pings. |
| `-ResolveMacVendor` | switch | | Look up the vendor of each discovered MAC address (see [Resolve-MacVendor](resolve-macvendor.md)). |
| `-ResolveDns` | switch | | Reverse DNS (PTR) lookup for each host. |
| `-DnsTimeout` | int | `5` | Timeout in seconds for each reverse DNS lookup. Increase it if hostnames are missed on slow DNS. |

## Attached subnets

Omit `-Target` or leave the subnet field blank in the web form to scan from the computer running Network Tools. The scan reads unicast IPv4 addresses and prefix lengths from interfaces that are up, including link-local addresses and virtual interfaces. Discovery skips loopback, interface addresses in `0.0.0.0/8` or `224.0.0.0/3`, and `/0` and `/32` prefixes.

Each eligible subnet contributes its usable host addresses, including the computer's own address. An attached `/31` contributes both endpoints. Explicit targets retain the existing network and broadcast exclusion, so explicit `/31` and `/32` targets return no hosts. Overlapping attached ranges probe each address at most once.

The scanner processes addresses in batches of up to 1,024, so broad prefixes can take time without allocating a list for the entire range. If discovery finds no eligible subnet, the scan issues a warning and returns no rows. Supply `-Target` to choose a network in that case.

## Output

One object per responding host with `Hostname`, `IPAddress`, `MACAddress`, `MACVendor`, and `LatencyMs`.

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
