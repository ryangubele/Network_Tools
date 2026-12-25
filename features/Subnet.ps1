$script:SubnetHostListLimit = 65536

# PowerShell 7.0 reads the literal 0xFFFFFFFFL as -1.
$script:SubnetAllBits = [long][uint32]::MaxValue

# IPv4 special-purpose blocks (RFC 6890 and the IANA registry), most specific first.
$script:SubnetSpecialRanges = @(
    @('255.255.255.255/32', 'Limited broadcast'),
    @('0.0.0.0/8', 'This network'),
    @('10.0.0.0/8', 'Private'),
    @('100.64.0.0/10', 'Shared address space'),
    @('127.0.0.0/8', 'Loopback'),
    @('169.254.0.0/16', 'Link-local'),
    @('172.16.0.0/12', 'Private'),
    @('192.0.0.0/24', 'IETF protocol assignments'),
    @('192.0.2.0/24', 'Documentation'),
    @('192.88.99.0/24', '6to4 relay anycast'),
    @('192.168.0.0/16', 'Private'),
    @('198.18.0.0/15', 'Benchmarking'),
    @('198.51.100.0/24', 'Documentation'),
    @('203.0.113.0/24', 'Documentation'),
    @('224.0.0.0/4', 'Multicast'),
    @('240.0.0.0/4', 'Reserved')
)

function Invoke-SubnetCalculator {
    <#
    .SYNOPSIS
    Calculates IPv4 subnet details for an address and prefix length.

    .DESCRIPTION
    Accepts an IPv4 address with a prefix length (192.168.1.10/24 or -PrefixLength 24) or a subnet mask
    (192.168.1.10/255.255.255.0 or -SubnetMask 255.255.255.0). Returns the network, broadcast, and usable host addresses, the subnet and
    wildcard masks, the address class and special-purpose type, and binary, integer, hexadecimal, reverse DNS,
    and IPv6 notations of the address.

    A /31 network has two usable addresses (RFC 3021) and a /32 network has one. Neither has a broadcast address.

    .PARAMETER Address
    IPv4 address, optionally followed by /prefix, /subnet mask, or a space and subnet mask. Accepts pipeline input.

    .PARAMETER PrefixLength
    Prefix length from 0 to 32.

    .PARAMETER SubnetMask
    Subnet mask in dotted-decimal notation, such as 255.255.255.0.

    .PARAMETER ShowAllNetworks
    Adds Subnets, every network of the same size within the enclosing /24, /16, /8, or /0 block, and
    SubnetParent, that block. The list has at most 256 networks.

    .PARAMETER ShowAllHosts
    Adds Hosts, every usable address in the network. Networks with more than 65,536 addresses are refused.

    .EXAMPLE
    Invoke-SubnetCalculator 192.168.1.10/24

    .EXAMPLE
    Invoke-SubnetCalculator -Address 172.16.5.130 -SubnetMask 255.255.255.128 -ShowAllHosts

    .EXAMPLE
    (Invoke-SubnetCalculator 192.0.2.5/30 -ShowAllNetworks).Subnets
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true)]
        [Alias('SubnetAddress')]
        [string]$Address,

        [Parameter(Position = 1)]
        [Alias('Prefix', 'SubnetPrefix')]
        [ValidateRange(0, 32)]
        [int]$PrefixLength,

        [Alias('Mask', 'SubnetMaskInput')]
        [string]$SubnetMask,

        [switch]$ShowAllNetworks,
        [switch]$ShowAllHosts
    )

    process {
        $addressText = $Address.Trim()
        $prefixSources = [ordered]@{}
        if ($addressText.Contains('/')) {
            $addressText, $prefixText = $addressText.Split('/', 2)
            $addressText = $addressText.Trim()
            $prefixText = $prefixText.Trim()
            if ($prefixText.Contains('.')) {
                $prefixSources["the subnet mask in '$Address'"] = Get-SubnetMaskPrefixLength $prefixText '-Address subnet mask'
            } elseif ($prefixText -notmatch '^\d{1,2}$' -or [int]$prefixText -gt 32) {
                throw "Invalid prefix length in '$Address'. Use a value from 0 to 32, such as 192.168.1.10/24."
            } else {
                $prefixSources["the prefix in '$Address'"] = [int]$prefixText
            }
        } elseif ($addressText -match '^(\S+)\s+(\S+)$') {
            $addressText = $Matches[1]
            $prefixSources["the subnet mask in '$Address'"] = Get-SubnetMaskPrefixLength $Matches[2] '-Address subnet mask'
        }
        $addressNumber = ConvertTo-SubnetIPv4Number $addressText '-Address'
        if ($PSBoundParameters.ContainsKey('PrefixLength')) { $prefixSources['-PrefixLength'] = $PrefixLength }
        if ($SubnetMask) { $prefixSources['-SubnetMask'] = Get-SubnetMaskPrefixLength $SubnetMask }
        if (!$prefixSources.Count) {
            throw 'Specify a prefix length or subnet mask, such as 192.168.1.10/24 or 192.168.1.10/255.255.255.0, -PrefixLength, or -SubnetMask.'
        }
        $prefixes = @($prefixSources.Values | Sort-Object -Unique)
        if ($prefixes.Count -gt 1) {
            $detail = @($prefixSources.GetEnumerator() | ForEach-Object { "$($_.Key) gives /$($_.Value)" }) -join ', '
            throw "The prefix lengths conflict: $detail."
        }
        $prefix = [int]$prefixes[0]

        $range = Get-SubnetRange $addressNumber $prefix
        $dotted = ConvertFrom-SubnetIPv4Number $addressNumber
        $ip = [ipaddress]::Parse($dotted)
        $sixToFour = [byte[]]::new(16)
        $sixToFour[0] = 0x20
        $sixToFour[1] = 0x02
        [Array]::Copy($ip.GetAddressBytes(), 0, $sixToFour, 2, 4)
        $firstOctet = $addressNumber -shr 24
        $class = if ($firstOctet -lt 128) { 'A' } elseif ($firstOctet -lt 192) { 'B' } elseif ($firstOctet -lt 224) { 'C' }
            elseif ($firstOctet -lt 240) { 'D' } else { 'E' }

        $result = [ordered]@{
            IPAddress          = $dotted
            Cidr               = '{0}/{1}' -f (ConvertFrom-SubnetIPv4Number $range.Network), $prefix
            NetworkAddress     = ConvertFrom-SubnetIPv4Number $range.Network
            FirstUsableAddress = ConvertFrom-SubnetIPv4Number $range.FirstUsable
            LastUsableAddress  = ConvertFrom-SubnetIPv4Number $range.LastUsable
            BroadcastAddress   = if ($null -ne $range.Broadcast) { ConvertFrom-SubnetIPv4Number $range.Broadcast }
            TotalAddresses     = $range.Size
            UsableHostCount    = $range.UsableCount
            SubnetMask         = ConvertFrom-SubnetIPv4Number $range.Mask
            WildcardMask       = ConvertFrom-SubnetIPv4Number ($script:SubnetAllBits -bxor $range.Mask)
            PrefixLength       = $prefix
            BinarySubnetMask   = ConvertTo-SubnetBinaryText $range.Mask
            AddressClass       = $class
            AddressType        = Get-SubnetAddressType $addressNumber
            BinaryAddress      = ConvertTo-SubnetBinaryText $addressNumber
            IntegerAddress     = [uint32]$addressNumber
            HexAddress         = '0x{0:x8}' -f [uint32]$addressNumber
            ReverseDnsName     = '{3}.{2}.{1}.{0}.in-addr.arpa' -f $dotted.Split('.')
            IPv4MappedAddress  = $ip.MapToIPv6().ToString()
            SixToFourPrefix    = ([ipaddress]::new($sixToFour)).ToString() + '/48'
        }

        if ($ShowAllNetworks) {
            $parentPrefix = if ($prefix -eq 0) { 0 } else { [int](8 * [Math]::Floor(($prefix - 1) / 8)) }
            $parent = Get-SubnetRange $addressNumber $parentPrefix
            $subnets = [Collections.Generic.List[object]]::new()
            for ($network = $parent.Network; $network -le $parent.Last; $network += $range.Size) {
                $subnet = Get-SubnetRange $network $prefix
                $networkText = ConvertFrom-SubnetIPv4Number $network
                $subnets.Add([pscustomobject]@{
                    Cidr               = "$networkText/$prefix"
                    NetworkAddress     = $networkText
                    FirstUsableAddress = ConvertFrom-SubnetIPv4Number $subnet.FirstUsable
                    LastUsableAddress  = ConvertFrom-SubnetIPv4Number $subnet.LastUsable
                    BroadcastAddress   = if ($null -ne $subnet.Broadcast) { ConvertFrom-SubnetIPv4Number $subnet.Broadcast }
                })
            }
            $result.SubnetParent = '{0}/{1}' -f (ConvertFrom-SubnetIPv4Number $parent.Network), $parentPrefix
            $result.Subnets = $subnets.ToArray()
        }

        if ($ShowAllHosts) {
            if ($range.UsableCount -gt $script:SubnetHostListLimit) {
                throw ('-ShowAllHosts lists networks of up to {0:N0} addresses (a /16 or longer prefix). {1} has {2:N0} usable hosts.' -f
                    $script:SubnetHostListLimit, $result.Cidr, $range.UsableCount)
            }
            $result.Hosts = [string[]]@(for ($n = $range.FirstUsable; $n -le $range.LastUsable; $n++) {
                '{0}.{1}.{2}.{3}' -f ($n -shr 24), (($n -shr 16) -band 255), (($n -shr 8) -band 255), ($n -band 255)
            })
        }

        [pscustomobject]$result
    }
}

function ConvertTo-SubnetIPv4Number {
    param ([string]$Text, [string]$Name)

    $address = ConvertTo-NetworkInput $Text $Name -IPv4Only
    $number = 0L
    foreach ($part in $address.GetAddressBytes()) { $number = $number * 256 + $part }
    $number
}

function ConvertFrom-SubnetIPv4Number {
    param ([long]$Number)

    '{0}.{1}.{2}.{3}' -f ($Number -shr 24), (($Number -shr 16) -band 255), (($Number -shr 8) -band 255), ($Number -band 255)
}

function Get-SubnetMaskPrefixLength {
    param ([string]$Text, [string]$Field = '-SubnetMask')

    $wildcard = $script:SubnetAllBits -bxor (ConvertTo-SubnetIPv4Number $Text $Field)
    if (($wildcard -band ($wildcard + 1)) -ne 0) {
        throw "'$Text' is not a valid subnet mask. Its one bits must be contiguous from the left, as in 255.255.255.0."
    }
    32 - [Numerics.BitOperations]::PopCount([uint64]$wildcard)
}

function Get-SubnetRange {
    param ([long]$Number, [int]$PrefixLength)

    $mask = if ($PrefixLength -eq 0) { 0L } else { ($script:SubnetAllBits -shl (32 - $PrefixLength)) -band $script:SubnetAllBits }
    $network = $Number -band $mask
    $last = $network -bor ($script:SubnetAllBits -bxor $mask)
    $pointToPoint = $PrefixLength -ge 31
    [pscustomobject]@{
        Mask        = $mask
        Network     = $network
        Last        = $last
        Size        = $last - $network + 1
        Broadcast   = if ($pointToPoint) { $null } else { $last }
        FirstUsable = if ($pointToPoint) { $network } else { $network + 1 }
        LastUsable  = if ($pointToPoint) { $last } else { $last - 1 }
        UsableCount = if ($pointToPoint) { $last - $network + 1 } else { $last - $network - 1 }
    }
}

function Get-SubnetAddressType {
    param ([long]$Number)

    foreach ($entry in $script:SubnetSpecialRanges) {
        $block, $blockPrefix = $entry[0].Split('/')
        if ((Get-SubnetRange $Number ([int]$blockPrefix)).Network -eq (ConvertTo-SubnetIPv4Number $block 'address')) {
            return '{0} ({1})' -f $entry[1], $entry[0]
        }
    }
    'Public'
}

function ConvertTo-SubnetBinaryText {
    param ([long]$Number)

    $bits = [Convert]::ToString($Number, 2).PadLeft(32, '0')
    ($bits.Substring(0, 8), $bits.Substring(8, 8), $bits.Substring(16, 8), $bits.Substring(24, 8)) -join '.'
}
