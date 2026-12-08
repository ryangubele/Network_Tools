# Discovery

Use **Discovery listener** under **Discover** to build an inventory of devices and their advertised services on a local network.

The listener runs until you stop it in the web UI, press Ctrl+C, or reach an optional time limit.

## Select an adapter

The tools use an active adapter with a six-byte MAC address. Automatic selection uses the only eligible adapter or the only one with an IPv4 gateway. If several adapters qualify, choose the one connected to the network you want to use. On the command line, pass its name or ID with `-InterfaceName`.

UDP discovery uses built-in .NET sockets on Windows and Linux.

CDP and LLDP use Ethernet frames. On Linux, the listener uses native packet sockets with `CAP_NET_RAW`. On Windows, it uses built-in Packet Monitor when its streaming API is available and PowerShell runs as administrator. Select **Open as administrator** to open a separate elevated listener without interrupting the current web UI.

Packet Monitor correlates UDP datagrams delivered to discovery and probe sockets with the source MACs in captured frames. On Windows, **Allow Npcap capture fallback** (or `-UseNpcap`) lets the listener use an installed Npcap driver if Packet Monitor cannot open. The checkbox starts off and is disabled when the driver is unavailable. Npcap may require a license. You are responsible for complying with the terms for your use. [Npcap licensing requirements](https://npcap.com/oem/)

## Listen for discovery

```powershell
Invoke-DiscoveryListener -InterfaceName Ethernet
Invoke-DiscoveryListener -InterfaceName eth0 -Protocol LLDP,CDP -DurationSeconds 90
Invoke-DiscoveryListener -InterfaceName Ethernet -Probe:$false
```

| Protocol | Use |
|---|---|
| `LLDP`, `CDP` | Observe the adjacent device's advertised name, port ID, hold time, VLAN tags, and management addresses when present. |
| `MDNS` | Read multicast DNS and DNS-SD queries and records from Avahi, Bonjour, and other Zeroconf implementations. |
| `SSDP`, `WSD` | See UPnP and WS-Discovery activity from devices such as printers and media servers. |
| `MNDP`, `UBNT` | Observe MikroTik and Ubiquiti discovery traffic. |
| `LLMNR`, `NBNS` | See local multicast or broadcast name lookups and visible replies. |
| `OSPF` | Listen for OSPFv2 and OSPFv3 Hello packets and see router ID, area, timers, and advertised neighbors. The listener tries raw IP capture first, which requires administrator privileges on Windows or `CAP_NET_RAW` on Linux. On Windows, it can also find Hellos in frames from Packet Monitor or opt-in Npcap. |

`-Protocol` defaults to all. The listener reports a warning for each requested transport that cannot open and uses the available transports. Another local service can reserve a UDP port. The socket must receive the datagram on the selected adapter. Unicast replies addressed to another host or another application can be absent. Joining multicast groups may generate the OS's normal IGMP or MLD traffic.

**Send discovery probes** is on by default. It sends MNDP and Ubiquiti neighbor requests, mDNS service enumeration and browse requests, SSDP searches, and WS-Discovery probes on the selected adapter. A round runs on startup and every 60 seconds by default. Use **Probe interval** or `-ProbeIntervalSeconds` to change that interval. CDP and LLDP announce on their own schedules. LLMNR and NBNS look up particular names. The listener observes those four protocols as traffic arrives.

Each observation includes its time, protocol, source, destination, and available discovery fields. Use `Format-List *` or inspect `Details` for DNS records, URLs, and protocol-specific fields. Which frames reach the adapter depends on the link and network policy.

CDP and LLDP port IDs appear in the inventory row with copy buttons. Expand the device for the advertised VLAN, platform, port description, management addresses, and hold time when present.

The web listener correlates sightings using advertised device IDs, matching DNS-SD endpoints, and addresses. A DNS-SD reply can use a link-local source and advertise a different IPv6 address. The listener can join it to other sightings when its Ethernet source and service endpoint match a reply that identified the host. Sightings from the selected local adapter are grouped under **Local host**.

The listener can match UDP packets to their Ethernet source MAC when packet capture is available. It also checks the selected adapter's IPv4 and IPv6 neighbor cache. Raw protocol details distinguish the source of the MAC, and the bundled OUI database shows its registry organization when known. A frame's source MAC can belong to a forwarding neighbor.

Hosts with limited identity evidence stay in the same inventory, labeled by their addresses. WS-Discovery includes the Windows Network computer query. The filter searches device names, addresses, protocols, and services. Sort by name, numeric IP address, or most recent sighting. First seen keeps devices in their original order.

Entries stay on the board across Stop and Start. An entry becomes **Quiet** when its discovery evidence expires. For mDNS, the inventory tracks advertised lifetimes per record and gives positive announcements at least three probe intervals or three minutes, whichever is longer. A zero-TTL goodbye expires its matching record after one second. Other protocols use the advertised hold time when present and the same grace period when absent.

**Download CSV** defaults to the filtered and sorted inventory. The server keeps the latest 100,000 observations. Expand a device's **Sightings** to load a page of its packets. Use **Older** to go back and **Newest** to refresh. Select **Packets** to download the archive as CSV. **Reset inventory** clears the inventory and archive while leaving the listener in its current running or stopped state.

Expand a device to see its advertised services, including AirPlay and Google Cast, and details such as model, port, or serial number when supplied. **Raw protocol details** shows the original records. The web UI reads `data/discovery-signatures.v1.json` from the repository to label recognizable devices and services. It starts with the bundled catalog, caches compatible updates per user, and follows the same refresh interval and `NETWORK_TOOLS_NO_AUTO_UPDATE` setting as the DNS provider catalog. A new schema version requires module support.

The inventory uses IPP and WS-Discovery to identify printers and scanners. An IPP device can advertise its model, print queue, and scan or fax capabilities. With probing enabled, the listener can also read a UPnP device description from the same on-link IPv4 address that advertised its URL. The description can identify a NAS and name its manufacturer and model.

Matter DNS-SD shows operational fabric and node IDs, or commissioning details when advertised. The Thread Border Agent announces **MeshCoP**, the Mesh Commissioning Protocol. Its service details can include the Thread network name, version, extended PAN ID, and role. Use the copy buttons for names, addresses, service types, advertised IDs and ports, and raw record lists.

Nearby Presence shows the advertised port and the framing of its public and encrypted sections. Quick Share can expose the device type and a device name when the sender includes one.

The [version 1 schema](../../data/discovery-signatures.schema.v1.json) defines the supported fields. Rules run in file order and require every condition to match. Match service and vendor tokens exactly, and combine hostname prefixes with service evidence for device families such as eero.

## Find the switch port for a host

Select the host's wired adapter and listen for LLDP or CDP. When the switch advertises on that port, the listener shows the switch name and port ID in the device row.

## Advertise this host

Open **Discovery sender** under **Servers** and select an adapter. **Automatic** uses the available protocols, or you can choose them individually. The sender uses the computer's hostname and the selected adapter's addresses.

| CLI protocol | What the sender does |
|---|---|
| `LLDP` | Sends an Ethernet announcement and sends a zero-TTL shutdown frame when stopped. |
| `CDP` | Sends an Ethernet announcement. |
| `MNDP` | Broadcasts MikroTik Neighbor Discovery on IPv4 UDP port 5678. |
| `UBNT` | Waits on IPv4 UDP port 10001 and replies to Ubiquiti Discovery v1 and v2 probes from the adapter's subnet. |

Announcements run every 30 seconds by default. LLDP and CDP advertise a hold time of three intervals (90 seconds by default). Select **Send early** while announcements are scheduled to send them immediately and begin a fresh interval. Ubiquiti Discovery still waits for probes. Set `-DurationSeconds` to stop automatically, or use **Stop** in the web UI or Ctrl+C in PowerShell. The status table shows each protocol's last send and next scheduled send.

```powershell
Send-DiscoveryAdvertisement -InterfaceName Ethernet -Protocol MNDP,UBNT -DurationSeconds 60
Send-DiscoveryAdvertisement -InterfaceName eth0 -Protocol LLDP,CDP -IntervalSeconds 60
```

MNDP and Ubiquiti Discovery use .NET sockets and require an IPv4 address on the adapter. On Linux, Ethernet transmission uses native packet sockets with `CAP_NET_RAW`.

### Enable Ethernet announcements on Windows

The web sender enables LLDP and CDP when Microsoft XDP can open the selected wired adapter. If XDP cannot use that adapter and your Npcap installation can, select **Use my Npcap installation** to send LLDP and CDP. The **?** beside the option links to Npcap’s licensing terms so you can check whether your use requires a paid license. MNDP and Ubiquiti Discovery can also use Wi-Fi. In PowerShell, `-UseEthernet` tries XDP first and can use an existing Npcap installation as a fallback.

On eligible x64 Windows hosts without XDP, select the inline **Install XDP** action and approve the Windows elevation prompt. Network Tools checks the bundled runtime and signed driver catalog. Windows loads the driver as part of installation or startup. Select **Check availability** to see if the driver is ready. [Bundled runtime and license](../../data/xdp/README.md)

Select **Enable XDP for this Windows account** in the setup dialog to let apps under your account use XDP without running as administrator. For an existing XDP 1.4 or later installation that denies access, select **enable XDP for your account**. When prompted, select **Restart the driver** and approve the Windows prompt. Run `Install-NetworkToolsXdp` without the switch to use the default permissions.

```powershell
Install-NetworkToolsXdp -EnableForCurrentUser
Send-DiscoveryAdvertisement -InterfaceName Ethernet -UseEthernet -Protocol LLDP,CDP
```

The one-click and CLI installers use the official x64 runtime. To use an existing compatible Arm64 XDP installation, run native Arm64 PowerShell. If Windows denies a standard session access to XDP, select **Open as administrator** to open a separate Discovery sender session. Adapter binding and switch policy determine whether announcements reach a neighbor. [Microsoft XDP installation and platform details](https://github.com/microsoft/xdp-for-windows/blob/main/docs/usage.md)

To remove the bundled XDP installation, stop tools using it and run `netcfg.exe /u ms_xdp` from administrator PowerShell. Follow any Windows restart prompt. [Microsoft netcfg reference](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netcfg)
