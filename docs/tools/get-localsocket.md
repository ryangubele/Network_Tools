# Local sockets

`Get-LocalSocket` takes a read-only snapshot of TCP connections, TCP listeners, and bound UDP sockets on the computer running PowerShell. It works on Windows and Linux with PowerShell 7 and runs with your current permissions.

```powershell
Get-LocalSocket -AddressFamily IPv6 -State Listen
Get-LocalSocket -Protocol UDP -LocalPort 5353
Get-LocalSocket -ProcessName 'pwsh*' | Export-Csv ./sockets.csv -NoTypeInformation
```

| Parameter | Filter |
|---|---|
| `-Protocol` | `TCP` or `UDP`. |
| `-AddressFamily` | `IPv4` or `IPv6`. |
| `-State` | A [TCP state](https://learn.microsoft.com/dotnet/api/system.net.networkinformation.tcpstate), such as `Listen` or `Established`. |
| `-LocalPort` | The numeric local port. |
| `-ProcessId` | The owning PID. |
| `-ProcessName` | The owning process name. Supports PowerShell wildcards. |

The command returns `NetworkTools.LocalSocket` objects with `Protocol`, `AddressFamily`, `LocalAddress`, `LocalPort`, `RemoteAddress`, `RemotePort`, `State`, `ProcessId`, and `ProcessName` properties. Addresses are numeric strings and ports and PIDs are integers. Remote fields are empty for listeners and when the OS supplies no peer. Windows reports the local binding for UDP. TCP state is empty for UDP.

PID and process name can be empty if permissions restrict access or if a process exits during the snapshot. On Linux, shared sockets can produce a row for each visible owner.
