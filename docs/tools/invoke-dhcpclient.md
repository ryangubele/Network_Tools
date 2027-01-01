# Invoke-DhcpClient

Use `Invoke-DhcpClient` to see how DHCPv4 servers answer on a local network. The client broadcasts discovery, requests the first valid offer, and displays the packets it sends and the replies it receives. Each option shows its numeric code and, when known, its name. The client decodes common values such as DNS servers, lease timers, and routes. Unknown options and opaque values appear in hex.

## Requirements

- On Windows, the built-in reply capture requires administrator access. The adapter needs a configured IPv4 address and exclusive use of UDP port 68 on that address. Outgoing IP headers use the adapter's IPv4 address. The DHCP messages carry the temporary client identity. Sessions using the same grant or an already elevated terminal share the socket.
- On Linux, approve packet access with `Start-NetworkToolsElevation`, or use a session with `CAP_NET_RAW`. The kernel packet socket can test an adapter before it has an IPv4 address.
- Windows Ethernet mode uses XDP for transmission and built-in Packet Monitor to read DHCP and ARP frames without redirecting them. Packet Monitor requires administrator access. Ethernet mode can start before the adapter has an IPv4 address.
- Windows Ethernet mode and Linux packet sockets use the temporary MAC in wired Ethernet frames. On Windows Wi-Fi, XDP and [Npcap](https://npcap.com/) use the adapter's MAC in Ethernet headers. DHCP uses a temporary MAC and client ID in all modes.
- On wired Windows, XDP sends from the temporary MAC while Windows keeps the adapter's normal MAC. The DHCP session requests promiscuous receive through a socket bound to an existing local IPv4 or IPv6 address. If Windows cannot enable it, the client warns and Packet Monitor still captures frames the adapter accepts. Unicast replies to the temporary MAC require the switch and adapter to pass those frames.

## Install XDP on Windows

Run this from an interactive PowerShell 7 session on x64 Windows.

```powershell
Install-NetworkToolsXdp
```

The command checks the bundled package checksum before requesting approval. The setup worker verifies the package again and checks the Microsoft catalog signature before installing. It reports when Windows requires a restart. The DHCP web UI offers the same command through **Install XDP** when the driver is absent and the bundled installer can run.

## Command line

```powershell
Invoke-DhcpClient
Invoke-DhcpClient -InterfaceName eth0 -QuietSeconds 30
Invoke-DhcpClient -InterfaceName Ethernet -UseEthernet
Invoke-DhcpClient -InterfaceName Ethernet -AsObject
```

| Parameter | Default | Use |
| --- | --- | --- |
| `-InterfaceName` | Automatic | Select an adapter by name or ID. Automatic selection uses the sole active Ethernet adapter or the sole one with an IPv4 gateway. |
| `-QuietSeconds` | `15` | End after this many seconds without a matching response. Each response resets the timer. If no server answers, the timer starts with discovery. |
| `-UseEthernet` | Off | On Windows, use XDP with Packet Monitor. Equivalent to `-UseXdp`. |
| `-UseXdp` | Off | On Windows, select XDP with Packet Monitor and report any startup failure. |
| `-UseNpcap` | Off | Use an installed Npcap driver as an alternate Windows Ethernet transport. |
| `-AsObject` | Off | Return a structured object for every packet or status event. Each option includes its numeric code, name, decoded value, and raw hex. |

The client uses a temporary MAC and client identifier for each run. It leaves the operating system's addresses, routes, and DNS settings alone. A successful exchange reserves a real server lease until the client releases it or it expires. The client sends DHCPRELEASE on exit, including Ctrl+C.

Npcap may require a license. You are responsible for complying with the terms for your use. [Npcap licensing requirements](https://npcap.com/oem/)

### Lease renewal on Windows

The built-in Windows socket mode can acquire a lease and miss unicast replies during renewal or rebinding. It leaves the temporary lease address off the adapter, so Windows does not answer ARP for that address. Use `-UseEthernet` to test renewal through XDP and Packet Monitor. The Ethernet modes can answer captured ARP requests for the temporary address without applying the lease to Windows.

## Web UI

Open **DHCP client** under **Discover**. Use **+** to open another client tab. Each tab keeps receiving replies, renews and rebinds according to the lease timers, and starts discovery again if its lease expires. Choose **Stop and release**, close the client or browser tab, or press Ctrl+C in the PowerShell session to end the DHCP session. If a browser disconnects without notifying the server, the server releases its lease after a reconnect window of about 20 seconds.

The adapter list defaults to **Automatic**. Choose [**Start with network access**](../web-ui.md#network-access-on-windows-and-linux) to approve DHCP packet access for this web UI. In an interactive terminal, `Invoke-DhcpClient` can request access for that terminal. Use `Stop-NetworkToolsElevation` to release terminal access. Offer details start expanded. The packet list shows local dates and times and expresses offered and granted lease durations in days, hours, minutes, and seconds as appropriate. Option 51 shows finite leases in seconds.

On Windows, **Use XDP with Packet Monitor** under **More options** selects the same transport as `-UseEthernet`. The **Use Npcap** option corresponds to `-UseNpcap`. If **Automatic** finds no single adapter, select one explicitly. The options show their availability before you start a session.

The packet details show the DHCP client MAC and any available Ethernet source and destination MACs.

See [RFC 2131](https://www.rfc-editor.org/rfc/rfc2131.html) for the DHCPv4 exchange and the [IANA DHCP options registry](https://www.iana.org/assignments/bootp-dhcp-parameters) for option codes.
