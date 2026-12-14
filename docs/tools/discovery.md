# Discovery

Use **Discovery listener** under **Discover** to build an inventory of devices and their advertised services on a local network.

The listener runs until you stop it in the web UI, press Ctrl+C, or reach an optional time limit.

## Select an adapter

The tools use an active adapter with a six-byte MAC address. Automatic selection uses the only eligible adapter or the only one with an IPv4 gateway. If several adapters qualify, choose the one connected to the network you want to use. On the command line, pass its name or ID with `-InterfaceName`.

UDP discovery uses .NET sockets on Windows and Linux. An existing service may reserve a UDP port. Linux configurations that restrict low-numbered ports may also require permission to bind ports 320 (PTP) and 427 (SLP).

Ethernet discovery uses a Linux packet socket with `CAP_NET_RAW` or the built-in Windows Packet Monitor streaming API with administrator access. On a Linux desktop, choose [**Start as administrator**](../web-ui.md#linux-permissions-for-dhcp-and-discovery) to approve capture for one run. On Windows, select **Open as administrator** to open a separate elevated listener without interrupting the current web UI. Unavailable capture modes are disabled in the protocol picker. When you select them explicitly in the CLI, the listener warns and opens the other requested transports.

Packet Monitor receives Ethernet discovery and correlates UDP datagrams delivered to the listener with the source MACs in captured frames. On Windows, **Use Npcap** (or `-UseNpcap`) lets the listener use an installed Npcap driver for both paths if Packet Monitor is unavailable or cannot open. The checkbox starts off and is disabled when the driver is unavailable. Npcap may require a license. You are responsible for complying with the terms for your use. [Npcap licensing requirements](https://npcap.com/oem/)

## Listen for discovery

```powershell
Invoke-DiscoveryListener -InterfaceName Ethernet
Invoke-DiscoveryListener -InterfaceName eth0 -Protocol LLDP,ARP,NDP,DHCPV4,STP -DurationSeconds 90
Invoke-DiscoveryListener -InterfaceName Ethernet -Protocol SLP,ENIP -DurationSeconds 30
Invoke-DiscoveryListener -InterfaceName Ethernet -Probe:$false
```

| Protocol | Receive path | Signal |
|---|---|---|
| `LLDP`, `CDP` | Ethernet | Adjacent chassis, port, hold time, VLAN tags, management addresses, and LLDP-MED inventory fields when advertised. |
| `ARP`, `NDP` | Ethernet | ARP sender claims, IPv6 router and neighbor messages, and tentative addresses. IPv6 router advertisements include prefix flags and lifetimes. |
| `DHCPV4`, `DHCPV6` | Ethernet | DHCP address acquisition and relay traffic. IPv4 can expose the client hardware address, hostname, class, option list, server ID and lease. IPv6 can expose DUIDs, client FQDN, address assignments and delegated prefixes. |
| `OSPF` | Raw IP, with Ethernet fallback | OSPFv2 and OSPFv3 Hellos with router and area IDs, timers, and advertised neighbors. Raw IP requires administrator access on Windows or `CAP_NET_RAW` on Linux. |
| `HSRP`, `GLBP` | UDP | Gateway groups, role and timers, advertised virtual addresses, and virtual MAC evidence. |
| `VRRP`, `CARP` | Ethernet | Redundancy advertisements on IP protocol 112. VRRP carries protected addresses. CARP exposes the virtual host ID and timing. |
| `STP`, `LACP`, `UDLD` | Ethernet | Spanning Tree bridge and root IDs, LACP actor and partner, and Cisco UDLD port and device IDs. |
| `PIM`, `EIGRP`, `ISIS` | Ethernet | Router Hellos with hold times, designated router or system identifiers, and EIGRP autonomous system. |
| `PPPOE` | Ethernet | Discovery exchanges and access concentrator and service names from offers. |
| `DCP`, `IEEE1905`, `LLTD` | Ethernet | PROFINET Identify and Hello, EasyMesh/IEEE 1905 topology messages, and Microsoft LLTD Discover and Hello. |
| `MERAKI`, `EDP`, `FDP`, `SONMP` | Ethernet | Meraki, Extreme, Foundry, and Nortel discovery advertisements. |
| `MDNS`, `SSDP`, `WSD` | UDP | DNS-SD, UPnP, and WS-Discovery names and services. |
| `MNDP`, `UBNT`, `LLMNR`, `NBNS` | UDP | MikroTik and Ubiquiti discovery and local name lookups. |
| `BACNET`, `ENIP`, `GVCP` | UDP | BACnet/IP device instances and vendor IDs, EtherNet/IP ListIdentity, and GigE Vision camera discovery. |
| `ADP` | UDP | Aruba AP discovery queries and visible controller replies. |
| `ARTNET`, `SACN`, `SAP` | UDP | ArtPollReply node and port data, sACN source and universes, and cleartext SDP session announcements. |
| `PTP` | UDP or Ethernet | PTPv2 Announce clock domain, sending clock, and advertised grandmaster. |
| `BLUOS`, `ROON`, `STEAM` | UDP | Lenbrook LSDP, SOOD, and Steam Remote Play discovery and status. |
| `COAP`, `KASA` | UDP | Shelly Gen1 CoIoT device identity, CoRE resource links, and TP-Link Kasa/Tapo identity visible on ports 9999 and 20002. |
| `RTPS`, `SOMEIP`, `DOIP` | UDP | DDS participant discovery, SOME/IP-SD service offers, and DoIP vehicle identification. DoIP observations omit the VIN. Packet CSV exports also omit the DoIP entity and group IDs. |
| `SLP`, `ALLJOYN` | UDP | SLPv2 service URLs, agents and attributes, and legacy AllJoyn Name Service bus names and endpoints. |

The CLI default and the web UI's **Automatic** mode listen for all available protocols. Pass `-Protocol` or select individual protocols in the picker to limit the listener. A UDP socket receives packets delivered to it on the selected adapter. An Ethernet capture receives frames the network and adapter deliver to the capture path. A switched port normally misses other ports' unicast traffic. A mirror or TAP can expose more Ethernet traffic. Wi-Fi bridges, drivers and virtual adapters may suppress or rewrite link control frames. Joining a UDP multicast group can generate the OS's normal IGMP or MLD traffic.

**Send discovery probes** is on by default. In **Automatic** mode it sends every supported discovery query available on the selected adapter. When you select specific protocols, it sends only their supported queries. Turn off the checkbox or use `-Probe:$false` to listen passively. Queries include MNDP and Ubiquiti neighbor requests, mDNS browse queries, SSDP searches, WS-Discovery probes, and read-only discovery for BACnet/IP, EtherNet/IP, GVCP, Art-Net, BluOS, Roon, Kasa/Tapo, DoIP, and SLP directory agents and printers. Select the adapter connected to the segment you intend to query. A round runs on startup and every 60 seconds by default. Use **Probe interval** or `-ProbeIntervalSeconds` to change that interval. Routing, link control and other protocols in the table are passive. DCP and LLTD depend on announcements or discovery traffic from other devices.

The sockets use standard or common ports and multicast groups. Custom UDP ports or multicast destinations can reduce coverage, including DDS domains beyond the default SPDP group and port and site-specific SOME/IP-SD and SAP groups. The listener reads cleartext BACnet/IP and CoAP. BACnet/SC over TLS, DTLS-protected CoAP, encrypted TP-Link identity fields, and compressed or encrypted SAP announcements require other tooling. Bluetooth LE, Wi-Fi NAN and Zigbee need radio capture. Matter over DNS-SD is visible on the existing mDNS path.

Each observation includes its time, protocol, source, destination, and available discovery fields. Use `Format-List *` or inspect `Details` for DNS records, URLs, and protocol-specific fields. Which frames reach the adapter depends on the link and network policy.

CDP and LLDP port IDs appear in the inventory row with copy buttons. Expand the device for the advertised VLAN, platform, port description, management addresses, and hold time when present.

The web listener correlates sightings using advertised device IDs, manufacturer-scoped hardware serials, DHCP client IDs, and DNS-SD endpoints. Fresh IP addresses and hostnames can also join sightings within the same adapter and observed VLAN. Conflicting device identities keep sightings apart. A DNS-SD reply can use a link-local source and advertise a different IPv6 address. The listener can join it to other sightings when its Ethernet source and service endpoint match a reply that identified the host. Sightings attributed to the computer running the listener are grouped under **Local host**.

The listener can match UDP packets to their Ethernet source MAC when packet capture is available. It also checks the selected adapter's IPv4 and IPv6 neighbor cache. Raw protocol details distinguish the source of the MAC, and the bundled OUI database shows its registry organization when known. A frame's source MAC can belong to a forwarding neighbor.

Redundancy group observations keep the virtual addresses separate from the packet sender and group updates across router failover. Relayed DHCP and BACnet traffic retains the relay or forwarding source in **Raw protocol details** and **Sightings**. ARP probes and IPv6 duplicate-address detection show tentative addresses in protocol details. A DHCP offer, DHCPv6 DUID, IPv6 router prefix, or PTP grandmaster ID does not establish ownership of the sender's interface.

DHCP requests and replies with the same client ID or DUID can appear under one client. The details label advertised lease addresses separately. BACnet device instances, OSPF router IDs, and virtual gateway groups each have their own inventory entries. When the sender or forwarded origin matches a single known host on the same network, the entry also shows that host.

Hosts with limited identity evidence stay in the same inventory, labeled by their addresses. WS-Discovery includes the Windows Network computer query. The filter searches device names, addresses, protocols, and services. Sort by name, numeric IP address, or most recent sighting. First seen keeps devices in their original order.

Entries stay on the board across Stop and Start. An entry becomes **Quiet** when its discovery evidence expires. For mDNS, the inventory tracks advertised lifetimes per record and gives positive announcements at least three probe intervals or three minutes, whichever is longer. A zero-TTL goodbye expires its matching record after one second. Other protocols use the advertised hold time when present and the same grace period when absent.

**Download CSV** defaults to the filtered and sorted inventory. The server keeps the latest 100,000 observations. Expand a device's **Sightings** to load a page of its packets. Use **Older** to go back and **Newest** to refresh. Select **Packets** to download the archive as CSV. **Reset inventory** clears the inventory and archive while leaving the listener in its current running or stopped state.

Expand a device to see its advertised services, including AirPlay and Google Cast, and details such as model, port, or serial number when supplied. **Raw protocol details** shows the original records. The web UI reads `data/discovery-signatures.v1.json` from the repository to label recognizable devices and services. It starts with the bundled catalog, caches compatible updates per user, and follows the same refresh interval and `NETWORK_TOOLS_NO_AUTO_UPDATE` setting as the DNS provider catalog. A new schema version requires module support.

The inventory uses IPP and WS-Discovery to identify printers and scanners. An IPP device can advertise its model, print queue, and scan or fax capabilities. With probing enabled, the listener can also read a UPnP device description from the same on-link IPv4 address that advertised its URL. The description can identify a NAS and name its manufacturer and model.

Matter DNS-SD shows operational fabric and node IDs, or commissioning details when advertised. The Thread Border Agent announces **MeshCoP**, the Mesh Commissioning Protocol. Its service details can include the Thread network name, version, extended PAN ID, and role. Use the copy buttons for names, addresses, service types, advertised IDs and ports, and raw record lists.

Nearby Presence shows the advertised port and the framing of its public and encrypted sections. Quick Share can expose the device type and a device name when the sender includes one.

The [version 1 schema](../../data/discovery-signatures.schema.v1.json) defines the supported fields. Rules run in file order and require every condition to match. Match service and vendor tokens exactly, and combine hostname prefixes with service evidence for device families such as eero.

## Find the switch port for a host

Select the host's wired adapter in **Discovery listener** and listen for LLDP or CDP. The device row and the **Local host** box show the advertised port ID. Both can use a fuller name from a sighting with the same system MAC, hardware serial, or fresh management address in the same VLAN. Open **Local host** to see the interface and the protocol that advertised the port under **Link neighbors**. Host Info clears the port when its advertisement expires or you reset the inventory.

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

The web sender enables LLDP and CDP when Microsoft XDP can open the selected wired adapter. If XDP cannot use that adapter and your Npcap installation can, select **Use Npcap** to send LLDP and CDP. The **?** beside the option links to Npcap’s licensing terms so you can check whether your use requires a paid license. MNDP and Ubiquiti Discovery can also use Wi-Fi. In PowerShell, `-UseEthernet` tries XDP first and can use an existing Npcap installation as a fallback.

On eligible x64 Windows hosts without XDP, select the inline **Install XDP** action and approve the Windows elevation prompt. Network Tools checks the bundled runtime and signed driver catalog. Windows loads the driver as part of installation or startup. Select **Check availability** to see if the driver is ready. [Bundled runtime and license](../../data/xdp/README.md)

Select **Enable XDP for this Windows account** in the setup dialog to let apps under your account use XDP without running as administrator. For an existing XDP 1.4 or later installation that denies access, select **enable XDP for your account**. When prompted, select **Restart the driver** and approve the Windows prompt. Run `Install-NetworkToolsXdp` without the switch to use the default permissions.

```powershell
Install-NetworkToolsXdp -EnableForCurrentUser
Send-DiscoveryAdvertisement -InterfaceName Ethernet -UseEthernet -Protocol LLDP,CDP
```

The one-click and CLI installers use the official x64 runtime. To use an existing compatible Arm64 XDP installation, run native Arm64 PowerShell. If Windows denies a standard session access to XDP, select **Open as administrator** to open a separate Discovery sender session. Adapter binding and switch policy determine whether announcements reach a neighbor. [Microsoft XDP installation and platform details](https://github.com/microsoft/xdp-for-windows/blob/main/docs/usage.md)

To remove the bundled XDP installation, stop tools using it and run `netcfg.exe /u ms_xdp` from administrator PowerShell. Follow any Windows restart prompt. [Microsoft netcfg reference](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netcfg)
