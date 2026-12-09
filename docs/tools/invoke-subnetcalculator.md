# Invoke-SubnetCalculator

Calculate comprehensive IPv4 subnet information including network/broadcast addresses, usable host ranges, binary representations, and IPv6 mappings.

## Synopsis

```
Invoke-SubnetCalculator [-Address] <string> [[-Prefix] <int>] [-ShowAllNetworks] [-ShowAllHosts] [<CommonParameters>]
Invoke-SubnetCalculator [-Address] <string> -Mask <string> [-ShowAllNetworks] [-ShowAllHosts] [<CommonParameters>]
```

## Description

Provides a full-service subnet calculator that works as a first-class citizen in both the PowerShell terminal and the Network Tools web UI. The function calculates:

- **Network and broadcast addresses** for the given subnet
- **Usable host IP range** (excluding network and broadcast addresses)
- **Subnet mask, wildcard mask, and binary representations**
- **IP classification** (Class A/B/C/D/E)
- **IP type** (Public, Private, Reserved, Loopback, Link Local, etc.)
- **Multiple address formats**: CIDR notation, integer representation, hexadecimal, binary
- **IPv6 mappings**: IPv4-mapped IPv6 addresses and 6to4 prefix
- **Reverse DNS notation** (in-addr.arpa)
- **Optional all subnets** in the range (useful for network planning)
- **Optional all usable hosts** in the specified subnet

## Parameters

### -Address

The IPv4 address to calculate. Supports three input formats:
1. CIDR notation: `192.0.2.5/30`
2. Plain IP address (requires `-Prefix` or `-Mask`): `192.0.2.5`
3. Pipeline input in any supported format

**Type**: `String`  
**Position**: 0  
**Default value**: None  
**Required**: True  
**Accept pipeline input**: True  
**Parameter Sets**: `Cidr`, `Mask`

### -Prefix

The prefix length (0-32) for CIDR notation. Specifies the number of bits in the network portion of the address.

**Type**: `Int32`  
**Position**: 1  
**Default value**: None  
**Required**: False (if address contains CIDR notation or Mask is provided)  
**Accept pipeline input**: False  
**Parameter Sets**: `Cidr`  
**Valid values**: 0-32

Examples:
- `/24` = 256 total addresses (Class C, 254 usable hosts)
- `/30` = 4 total addresses (2 usable hosts, often used for point-to-point links)
- `/32` = 1 address (single host)

### -Mask

The subnet mask in dotted-decimal notation (e.g., `255.255.255.0`). The function validates that this is a valid CIDR mask (continuous 1s followed by continuous 0s).

**Type**: `String`  
**Position**: Named  
**Default value**: None  
**Required**: False  
**Accept pipeline input**: False  
**Parameter Sets**: `Mask`  
**Validation**: Valid CIDR subnet mask format

Examples:
- `255.255.255.0` = /24
- `255.255.255.252` = /30
- `255.0.0.0` = /8

### -ShowAllNetworks

When specified, adds an `AllNetworks` property to the output containing all possible subnets within the specified prefix length for the network's last octet.

Useful for:
- Network planning and documentation
- Identifying available subnets in a range
- Verifying subnet allocation

**Type**: `SwitchParameter`  
**Default value**: False  
**Example output**: Shows all 64 possible /30 networks in `97.186.114.0/24`

### -ShowAllHosts

When specified, adds a `UsableHosts` property containing all usable host IP addresses within the subnet.

**Type**: `SwitchParameter`  
**Default value**: False  
**Example output**: For a /30 network with 2 usable hosts, lists those 2 addresses

## Outputs

Returns a custom object with the following properties:

| Property | Description | Example |
|----------|-------------|---------|
| IP Address | The input IP address | 97.186.114.110 |
| Network Address | The network address for the subnet | 97.186.114.108 |
| Usable Host IP Range | First and last usable addresses | 97.186.114.109 - 97.186.114.110 |
| Broadcast Address | The broadcast address | 97.186.114.111 |
| Total Number of Hosts | Total addresses in subnet | 4 |
| Number of Usable Hosts | Addresses available for hosts | 2 |
| Subnet Mask | Standard dotted-decimal mask | 255.255.255.252 |
| Wildcard Mask | Inverse of subnet mask | 0.0.0.3 |
| Binary Subnet Mask | Mask in binary (dots between octets) | 11111111.11111111.11111111.11111100 |
| IP Class | RFC classful address class | A, B, C, D, or E |
| CIDR Notation | Network address with prefix | 97.186.114.108/30 |
| IP Type | Classification of the address | Public, Private, Reserved, etc. |
| Short | Input address with prefix | 97.186.114.110/30 |
| Binary ID | IP address in binary | 01100001.10111010.01110010.01101110 |
| Integer ID | IP address as 32-bit unsigned integer | 1639608942 |
| Hex ID | IP address in hexadecimal | 0x61ba726e |
| in-addr.arpa | Reverse DNS name | 110.114.186.97.in-addr.arpa |
| IPv4 Mapped Address | IPv6-mapped IPv4 address | ::ffff:61ba.726e |
| 6to4 Prefix | 6to4 transition prefix | 2002:61ba.726e::/48 |
| AllNetworks* | All subnets in the range (if `-ShowAllNetworks`) | Array of network objects |
| UsableHosts* | All usable host addresses (if `-ShowAllHosts`) | Array of IP addresses |

*Optional properties only included when flags are specified

## Examples

### Example 1: Basic CIDR Notation

```powershell
Invoke-SubnetCalculator -Address "192.0.2.5/30"
```

Calculates subnet information for a /30 network:
```
IP Address             : 192.0.2.5
Network Address        : 192.0.2.4
Usable Host IP Range   : 192.0.2.5 - 192.0.2.6
Broadcast Address      : 192.0.2.7
Total Number of Hosts  : 4
Number of Usable Hosts : 2
Subnet Mask            : 255.255.255.252
...
```

### Example 2: Using Prefix Length Parameter

```powershell
Invoke-SubnetCalculator -Address "192.168.1.1" -Prefix 24
```

Calculates subnet information for a /24 network with separate prefix parameter.

### Example 3: Using Subnet Mask

```powershell
Invoke-SubnetCalculator -Address "172.16.5.130" -Mask "255.255.255.128"
```

Calculates subnet information using traditional subnet mask notation (/25).

### Example 4: Show All Subnets in Range

```powershell
Invoke-SubnetCalculator -Address "97.186.114.110/30" -ShowAllNetworks
```

Returns the main calculation plus an `AllNetworks` property containing all 64 possible /30 networks in the `97.186.114.0/24` range:

```
Network Address | Usable Host Range               | Broadcast Address
97.186.114.0    | 97.186.114.1 - 97.186.114.2    | 97.186.114.3
97.186.114.4    | 97.186.114.5 - 97.186.114.6    | 97.186.114.7
97.186.114.8    | 97.186.114.9 - 97.186.114.10   | 97.186.114.11
...
```

### Example 5: Show All Usable Hosts

```powershell
Invoke-SubnetCalculator -Address "192.168.1.0/28" -ShowAllHosts
```

Returns the main calculation plus a `UsableHosts` property with all 14 usable addresses:

```
192.168.1.1
192.168.1.2
192.168.1.3
192.168.1.4
192.168.1.5
192.168.1.6
192.168.1.7
192.168.1.8
192.168.1.9
192.168.1.10
192.168.1.11
192.168.1.12
192.168.1.13
192.168.1.14
```

### Example 6: Pipeline Input

```powershell
"10.0.0.5/8", "192.168.1.1/24" | Invoke-SubnetCalculator
```

Processes multiple subnets through the pipeline.

### Example 7: Check if Address is Public or Private

```powershell
$result = Invoke-SubnetCalculator -Address "10.0.0.1/8"
$result.'IP Type'  # Output: Private (10.0.0.0/8)
```

## IP Type Classification

The tool classifies addresses as follows:

| Range | Type |
|-------|------|
| 10.0.0.0/8 | Private (10.0.0.0/8) |
| 172.16.0.0/12 | Private (172.16.0.0/12) |
| 192.168.0.0/16 | Private (192.168.0.0/16) |
| 127.0.0.0/8 | Reserved (Loopback) |
| 169.254.0.0/16 | Reserved (Link Local) |
| 224.0.0.0 - 255.255.255.255 | Reserved (Multicast/Reserved) |
| 0.0.0.0 | Reserved (This Network) |
| 255.255.255.255 | Reserved (Broadcast) |
| All others | Public |

## Bounds Checking

The function validates:
- **IP address format**: Must be valid dotted-decimal IPv4 notation
- **Prefix length**: Must be 0-32
- **Subnet mask**: Must be a valid CIDR mask (continuous 1s followed by continuous 0s)
- **Input ambiguity**: Cannot specify both CIDR notation in address AND the `-Prefix` parameter

Invalid inputs throw descriptive errors:
```
Invoke-SubnetCalculator -Address "invalid"
# Error: Invalid IP address: invalid

Invoke-SubnetCalculator -Address "192.0.2.1" -Prefix 33
# Error: Cannot validate argument on parameter 'Prefix'. The 33 argument is greater than the maximum allowed range of 32.

Invoke-SubnetCalculator -Address "192.0.2.1/24" -Prefix 30
# Error: Cannot specify both CIDR notation in address and -Prefix parameter
```

## Terminal vs Web UI Usage

### PowerShell Terminal

Use the standard PowerShell function with full parameter control:
```powershell
Invoke-SubnetCalculator -Address "192.168.1.0/24" -ShowAllNetworks | Export-Csv subnets.csv
```

### Web UI

Access through the Network Tools web UI at `http://localhost:8080` (or configured port):
1. Navigate to **Utilities** > **Subnet calculator**
2. Enter IP address (with or without /prefix)
3. Enter prefix length (0-32) or subnet mask
4. Check boxes for additional options
5. Click **Calculate**

The web UI displays results in a sortable table format and allows exporting to CSV.

## Performance Considerations

- **ShowAllNetworks**: For small prefix lengths (like /8), this can generate thousands of subnets. Use judiciously.
- **ShowAllHosts**: For large subnets (like /8), this can generate millions of addresses. The function may take time and consume significant memory.
- **Recommended limits**:
  - ShowAllNetworks: Safe up to /20 networks (4,096 subnets)
  - ShowAllHosts: Safe up to /20 networks (4,096 hosts)

## Related Commands

- `Convert-FromCidr`: Simple CIDR notation parser (returns just IP, prefix, and mask)
- `Test-NetConnection`: Test connectivity to network addresses
- `Get-NetIPAddress`: Query local network interface configurations
- `Resolve-DnsName`: Resolve hostnames to IP addresses

## Notes

- All calculations assume IPv4 addresses. IPv6 is not supported.
- The function handles both pipeline input and parameter input.
- Results are returned as custom objects for easy pipeline integration.
- The `AllNetworks` and `UsableHosts` properties are only included when explicitly requested via switches.
- Binary representations use dots between octets for readability (e.g., `11111111.11111111.11111111.00000000`).

## See Also

- PowerShell Help: `about_IPv4Address`
- RFC 791: Internet Protocol
- RFC 1918: Private Internet Addresses
- RFC 5735: Special Use IPv4 Addresses
