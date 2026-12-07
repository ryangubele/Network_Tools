# Invoke-DhcpClient

Use `Invoke-DhcpClient` to see how DHCPv4 servers answer on a local network. The client broadcasts discovery, requests the first valid offer, and displays the packets it sends and the replies it receives. Each option shows its numeric code and, when known, its name. The client decodes common values such as DNS servers, lease timers, and routes. Unknown options and opaque values appear in hex.

## Requirements

- On Windows, the built-in sockets require an administrator PowerShell session, an adapter with a configured IPv4 address, and exclusive use of UDP port 68 on that address. Outgoing IP headers use the adapter's IPv4 address. The DHCP messages carry the temporary client identity. DHCP sessions in the same PowerShell process share the socket.
- On Linux, run with `CAP_NET_RAW` or use a root PowerShell session. The kernel packet socket can test an adapter before it has an IPv4 address.
- Linux packet sockets and [Npcap](https://npcap.com/) on wired adapters use the temporary MAC in Ethernet frames. The link must pass frames from that MAC. Some managed switch ports and virtual adapters filter those frames. On Windows Wi-Fi, Npcap uses the adapter's MAC in Ethernet frames. DHCP uses a temporary MAC and client ID in all modes.

## Command line

```powershell
Invoke-DhcpClient
Invoke-DhcpClient -InterfaceName eth0 -QuietSeconds 30
Invoke-DhcpClient -InterfaceName Ethernet -AsObject
```

| Parameter | Default | Use |
| --- | --- | --- |
| `-InterfaceName` | Automatic | Select an adapter by name or ID. Automatic selection uses the sole active Ethernet adapter or the sole one with an IPv4 gateway. |
| `-QuietSeconds` | `15` | End after this many seconds without a matching response. Each response resets the timer. If no server answers, the timer starts with discovery. |
| `-UseNpcap` | Off | On Windows, use an installed Npcap driver to send and capture Ethernet frames. |
| `-AsObject` | Off | Return a structured object for every packet or status event. Each option includes its numeric code, name, decoded value, and raw hex. |

The client uses a temporary MAC and client identifier for each run. It leaves the operating system's addresses, routes, and DNS settings alone. A successful exchange reserves a real server lease until the client releases it or it expires. The client sends DHCPRELEASE on exit, including Ctrl+C.

### Lease renewal on Windows

The built-in Windows socket mode can acquire a lease and miss unicast replies during renewal or rebinding. It leaves the temporary lease address off the adapter, so Windows does not answer ARP for that address. Use the optional `-UseNpcap` mode to test renewal. That mode can answer ARP for the temporary address without applying the lease to Windows.

## Web UI

Open **DHCP** under **Discover**. Use **+** to open another client tab. Each tab keeps receiving replies, renews and rebinds according to the lease timers, and starts discovery again if its lease expires. Choose **Stop and release**, close the client or browser tab, or press Ctrl+C in the PowerShell session to end the DHCP session. If a browser disconnects without notifying the server, the server releases its lease after a reconnect window of about 20 seconds.

The adapter list defaults to **Automatic**. On Windows, **Open as administrator** requests UAC and opens DHCP in a separate web UI. Offer details start expanded. The packet list shows local dates and times and expresses offered and granted lease durations in days, hours, minutes, and seconds as appropriate. Option 51 shows finite leases in seconds.

Under **More options**, **Use Npcap for additional detail on Windows (Ethernet framing)** selects the same transport as `-UseNpcap`. The web UI shows when the driver is unavailable. If **Automatic** finds no single adapter, select one explicitly. After installing Npcap, reload the page to detect it.

The packet details show the DHCP client MAC. When Ethernet headers are available through Npcap or Linux packet sockets, they also show the Ethernet source and destination MACs. Npcap presents Ethernet-format headers on connected Wi-Fi.

See [RFC 2131](https://www.rfc-editor.org/rfc/rfc2131.html) for the DHCPv4 exchange and the [IANA DHCP options registry](https://www.iana.org/assignments/bootp-dhcp-parameters) for option codes.
