# Local host information

`Get-NetworkHostInfo` reports the local computer's interface addresses, link state, MAC addresses, error and discard counters, routes, DNS configuration, DHCP leases, and basic system capacity.

```powershell
Get-NetworkHostInfo
$info = Get-NetworkHostInfo -InterfaceName 'Ethernet*', 'eth*' -AddressFamily IPv4
$info.Interfaces
$info.Routes | Sort-Object EffectiveMetric
$info.Dhcp
```

`-InterfaceName` accepts wildcard patterns. `-AddressFamily` accepts `IPv4`, `IPv6`, and `Any` (the default). The filters apply to interfaces or their addresses, routes, and per-interface DNS and DHCP data. The host name and system information are always included.

The snapshot has `Hostname`, `CapturedAt`, `Primary`, `Interfaces`, `Routes`, `Dns`, `Dhcp`, and `System` properties. Optional values that the operating system does not expose are `$null`. Windows reports the combined route and interface metric. Linux reports the kernel's route metric and uses the main table for the default route selection. Among usable defaults, the command picks the lowest metric and favors IPv4 on a tie. If there is no usable default, it can still show an address from an active adapter.

Windows reads per-interface DNS from the OS and IPv4 DHCP lease data from TCP/IP configuration. Linux reads the system resolver from `/etc/resolv.conf`, which may name a local stub. Where available, `resolvectl` and NetworkManager supply per-interface DNS, and NetworkManager and systemd-networkd supply DHCP lease data. DHCP fields vary by OS, network manager, address family, and permissions.

## Web UI

The upper-right header identifies the computer running `Start-NetworkToolsWebUI`. Use **Copy IP** to copy its primary address while a bandwidth test runs, or open the host dialog to copy an individual interface address, MAC address, or resolver. The dialog also shows the route table, counters, leases, and system data. Press Escape or choose **Close** to return to the tool.

The server collects the snapshot in a background job and reuses it for up to 30 seconds. **Refresh** requests a new snapshot when the last one is at least five seconds old. The details are read-only and available through the web UI's loopback server.
