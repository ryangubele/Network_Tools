# Test-TcpPort

Tests TCP connectivity to one or more ports on a host. It uses .NET sockets, so behavior is the same on Windows and Linux.

## Parameters

| Parameter | Type | Default | Description |
|---|---|---|---|
| `-ComputerName` (aliases `Host`, `IPAddress`) | string | required, position 0 | DNS hostname or IP address. Enter IPv4 as four decimal octets without leading zeros. IPv6 accepts a local interface name or numeric scope ID. Accepts pipeline input. |
| `-Port` | int[] (1–65535) | required, position 1 | One or more TCP ports. |
| `-TimeoutMs` | int (50–60000) | `1000` | Connection timeout for each port. |
| `-Quiet` | switch | | Return only `True`/`False` for each port. |
| `-ResolveDns` | switch | | Resolve the name and include the first IPv4 address. |

## Output

One object per port with `ComputerName`, `Port`, `Reachable`, `LatencyMs`, `ResolvedAddress`, and `Error` (for example `Timed out`). With `-Quiet`, one boolean per port.

## Examples

```powershell
Test-TcpPort -ComputerName 192.168.1.20 -Port 22,443 -TimeoutMs 800
```

```powershell
'server01' | Test-TcpPort -Port 3389 -Quiet
```

Back to [Overview](../overview.md#commands).
