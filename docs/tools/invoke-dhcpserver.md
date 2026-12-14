# Invoke-DhcpServer

Enter IPv4 pool and option addresses as four decimal octets without leading zeros.

Use `Invoke-DhcpServer` to assign IPv4 addresses and provide network settings when testing or deploying devices on a directly connected network. Run one instance per local adapter. Each instance has its own address pool, options, and leases.

Connect the adapter to the provisioning link and give it a static IPv4 address. Use a pool reserved for this server on a link where it is the sole DHCP server. For example, assign `192.0.2.1/24` to the adapter and reserve `192.0.2.100` through `192.0.2.120` for clients.

Windows uses built-in UDP sockets and broadcasts replies on the selected adapter for clients that have yet to configure an address. Allow inbound UDP 67 for the PowerShell executable on the provisioning adapter's active Windows Firewall profile. The server reserves UDP port 67 across all adapters. To serve multiple adapters on Windows, start the server tabs from the same web UI.

On a Linux desktop, choose [**Start as administrator**](../web-ui.md#linux-permissions-for-dhcp-and-discovery) in the web UI. For the Linux CLI, run as root or grant `CAP_NET_RAW` and permission to bind UDP port 67, typically `CAP_NET_BIND_SERVICE`.

## Command line

```powershell
Import-Module ./Network-Tools.psd1
$options = @'
150 ipv4 192.0.2.10
224 hex DE:AD:BE:EF
'@
Invoke-DhcpServer -InterfaceName Ethernet -PoolStart 192.0.2.100 -PoolEnd 192.0.2.120 `
    -DnsServer 192.0.2.53 -DomainName lab.example -NtpServer 192.0.2.123 `
    -NextServer 192.0.2.10 -TftpServerName 192.0.2.10 -BootFileName bootx64.efi -CustomOptions $options
```

Use `-Router` to advertise one or more gateways on the subnet when clients need to reach other networks. If clients boot over the network, set the boot filename they expect and make it available on the boot server. The DNS, NTP, gateway, and boot addresses you advertise must point to services already available on the provisioning network.

| Parameter | Use |
| --- | --- |
| `-InterfaceName` | Required adapter name or ID. |
| `-PoolStart`, `-PoolEnd` | Required inclusive range. Use up to 4,096 usable addresses in the adapter's subnet. Keep the host, gateway, DNS, NTP, and boot server addresses outside this range. |
| `-ServerAddress` | Select the local IPv4 address to use when the adapter has several. Its prefix supplies option 1 (subnet mask) and option 28 (broadcast address). |
| `-LeaseSeconds` | Lease length. Defaults to 600. The server derives renewal and rebinding times. |
| `-Router`, `-DnsServer`, `-DomainName`, `-NtpServer` | Options 3, 6, 15, and 42. Pass multiple addresses as a PowerShell array. |
| `-NextServer` | Boot server IPv4 address in the BOOTP `siaddr` field. |
| `-TftpServerName`, `-BootFileName` | Options 66 and 67. Filenames under 128 bytes also populate the BOOTP `file` field. Use one boot filename per interface. |
| `-CustomOptions` | One line per additional option. |
| `-AsObject` | Emit structured packet and status events, including decoded options and raw hex. |

Enter custom options as `CODE ENCODING VALUE`. Use `text` for printable ASCII, `hex` for complete byte pairs, `ipv4` for one or more comma-separated IPv4 addresses, or `uint8`, `uint16`, and `uint32` for unsigned decimal integers encoded in network byte order. For example, `150 ipv4 192.0.2.10` advertises a TFTP server address and `43 hex 01:04:C0:00:02:0A` sends vendor-specific bytes. Use up to 255 bytes per option. Each code can be configured once. The server manages protocol options such as the message type, server ID, and lease timers. Requested options take priority when a client's maximum packet size limits the reply. The packet details list the codes of any configured options that did not fit.

Pool validation also checks addresses in custom router, DNS, NTP, and TFTP options.

## Web UI

Run `Start-NetworkToolsWebUI` and open **Servers → DHCP server**. Select an interface, enter the pool, and use **More options** for network, boot, and custom options. Click **Start server**. The results show active leases and DHCP packets with their options. Use **+** to serve another interface with its own settings.

**Stop** ends the selected server. Closing its tab or the browser page also ends that session. Network Tools stops sessions after a 20-second reconnect window when the page disconnects without notifying it. Ctrl+C stops the command or web UI.

The server handles directly connected DHCPv4 clients. It sends a DHCPNAK if a restarting client requests an address that the server currently leases to another client. Leases live in memory for one run. When restarting on the same pool, disconnect clients or allow existing leases to expire before handing the same addresses out again.

When testing renewal with `Invoke-DhcpClient` on Windows, use its optional `-UseNpcap` mode. See [Lease renewal on Windows](invoke-dhcpclient.md#lease-renewal-on-windows).

See [RFC 2131](https://www.rfc-editor.org/rfc/rfc2131.html) and the [IANA DHCP options registry](https://www.iana.org/assignments/bootp-dhcp-parameters).
