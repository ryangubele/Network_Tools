# Invoke-NetworkScan

Runs a parallel ping sweep of a subnet and returns each responding host's IP address, MAC address (from the local ARP/neighbor cache), and latency. Results stream as hosts are discovered rather than after the whole scan finishes. It can also resolve hostnames and MAC vendors.

Requires PowerShell 7 (`ForEach-Object -Parallel`).

## Parameters

| Parameter | Type | Default | Description |
|---|---|---|---|
| `-Target` | string | required, position 0 | Network as CIDR (`192.168.1.0/24`) or address plus mask (`'192.168.1.0 255.255.255.0'`). |
| `-TimeoutMs` | int | `300` | ICMP timeout for each host. |
| `-ThrottleLimit` | int | `50` | Maximum concurrent pings. |
| `-ResolveMacVendor` | switch | | Look up the vendor of each discovered MAC address (see [Resolve-MacVendor](resolve-macvendor.md)). |
| `-ResolveDns` | switch | | Reverse DNS (PTR) lookup for each host. |
| `-DnsTimeout` | int | `5` | Timeout in seconds for each reverse DNS lookup. Increase it if hostnames are missed on slow DNS. |

## Output

One object per responding host with `Hostname`, `IPAddress`, `MACAddress`, `MACVendor`, and `LatencyMs`.

## Examples

```powershell
Invoke-NetworkScan -Target 192.168.1.0/24 -TimeoutMs 300 -ThrottleLimit 50
```

Resolve MAC vendors and hostnames:

```powershell
Invoke-NetworkScan -Target 192.168.1.0/24 -ResolveMacVendor -ResolveDns
```

Back to [Overview](../overview.md#commands).
