# Invoke-SubnetCalculator

Calculates IPv4 subnet details for an address and prefix length: the network, broadcast, and usable host addresses, the masks, the address class and type, and other notations of the address.

## Parameters

| Parameter | Type | Default | Description |
|---|---|---|---|
| `-Address` | string | required, position 0 | IPv4 address, optionally with a prefix or mask, such as `192.168.1.10/24` or `192.168.1.10/255.255.255.0`. Accepts pipeline input. |
| `-PrefixLength` (alias `Prefix`) | int | | Prefix length, 0–32. Position 1. |
| `-SubnetMask` (alias `Mask`) | string | | Subnet mask, such as `255.255.255.0`. The one bits must be contiguous. |
| `-ShowAllNetworks` | switch | off | Adds `Subnets` and `SubnetParent`. See [Listing networks and hosts](#listing-networks-and-hosts). |
| `-ShowAllHosts` | switch | off | Adds `Hosts`, every usable address in the network. |

Give the prefix or mask on the address, with `-PrefixLength`, or with `-SubnetMask`. A space may separate the address and dotted mask instead of `/` (quote the whole value in PowerShell). If you give more than one, they must agree, or the command stops with an error that names each value.

Enter IPv4 addresses and masks as four decimal octets without leading zeros. For a value such as `192.168.001.010`, the error suggests `192.168.1.10`.

## Output

One object per address:

| Property | Example for `192.0.2.5/30` |
|---|---|
| `IPAddress` | `192.0.2.5` |
| `Cidr` | `192.0.2.4/30` |
| `NetworkAddress` | `192.0.2.4` |
| `FirstUsableAddress`, `LastUsableAddress` | `192.0.2.5`, `192.0.2.6` |
| `BroadcastAddress` | `192.0.2.7` |
| `TotalAddresses`, `UsableHostCount` | `4`, `2` |
| `SubnetMask`, `WildcardMask` | `255.255.255.252`, `0.0.0.3` |
| `PrefixLength` | `30` |
| `BinarySubnetMask` | `11111111.11111111.11111111.11111100` |
| `AddressClass` | `C` |
| `AddressType` | `Documentation (192.0.2.0/24)` |
| `BinaryAddress` | `11000000.00000000.00000010.00000101` |
| `IntegerAddress`, `HexAddress` | `3221225989`, `0xc0000205` |
| `ReverseDnsName` | `5.2.0.192.in-addr.arpa` |
| `IPv4MappedAddress` | `::ffff:192.0.2.5` |
| `SixToFourPrefix` | `2002:c000:205::/48` |

`AddressType` is `Public` unless the address is in an IPv4 special-purpose block (RFC 6890), such as `Private`, `Shared address space` (carrier-grade NAT), `Loopback`, `Link-local`, `Documentation`, `Benchmarking`, `Multicast`, or `Reserved`. The block follows in parentheses.

A /31 network has two usable addresses for point-to-point links (RFC 3021), and a /32 network has one. Neither has a broadcast address, so `BroadcastAddress` is empty.

## Listing networks and hosts

`-ShowAllNetworks` lists every network of the same size within the enclosing /24, /16, /8, or /0 block, so the list never has more than 256 entries. For `192.0.2.5/30`, `SubnetParent` is `192.0.2.0/24` and `Subnets` holds its 64 /30 networks. For `10.1.2.3/16`, `SubnetParent` is `10.0.0.0/8`, with 256 /16 networks. Each entry has `Cidr`, `NetworkAddress`, `FirstUsableAddress`, `LastUsableAddress`, and `BroadcastAddress`.

`-ShowAllHosts` lists networks of up to 65,536 addresses, which is a /16 or longer prefix. Larger networks are refused with an error that gives their host count.

## Examples

```powershell
Invoke-SubnetCalculator 192.168.1.10/24
```

```powershell
(Invoke-SubnetCalculator 192.168.1.10/24).SubnetMask
```

```powershell
Invoke-SubnetCalculator -Address 172.16.5.130 -SubnetMask 255.255.255.128 -ShowAllHosts |
    Select-Object -ExpandProperty Hosts
```

```powershell
(Invoke-SubnetCalculator 192.0.2.5/30 -ShowAllNetworks).Subnets | Format-Table
```

```powershell
'10.0.0.5/8', '100.64.1.1/10' | Invoke-SubnetCalculator | Select-Object IPAddress, Cidr, AddressType
```

## Web UI

The **Subnet calculator** tool under **Utilities** takes one address field, such as `192.168.1.1/24` or `192.168.1.1/255.255.255.0`, and the two list switches. You can also separate the address and mask with a space. The results show each property with a copy button, followed by tables of the listed networks and hosts. Each table can be downloaded as CSV.

Back to [Overview](../overview.md#commands).
