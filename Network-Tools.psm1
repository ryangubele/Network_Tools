function Get-ArpTable {
    [CmdletBinding()]
    param ()

    $arpTable = @{}

    if ($IsWindows) {
        $getNetNeighbor = Get-Command -Name Get-NetNeighbor -ErrorAction SilentlyContinue
        if ($null -ne $getNetNeighbor) {
            try {
                Get-NetNeighbor -AddressFamily IPv4 -ErrorAction Stop |
                    Where-Object State -ne 'Unreachable' |
                    ForEach-Object {
                        $arpTable[$_.IPAddress] = $_.LinkLayerAddress -replace '-', ':'
                    }
            }
            catch {
            }
        }
    } elseif ($IsLinux) {
        $ipCommand = Get-Command -Name ip -ErrorAction SilentlyContinue
        if ($null -ne $ipCommand) {
            try {
                (ip neigh show) | ForEach-Object {
                    if ($_ -match '(\d+\.\d+\.\d+\.\d+)\s+dev\s+\S+\s+lladdr\s+([a-fA-F0-9:]+)') {
                        $arpTable[$matches[1]] = $matches[2]
                    }
                }
            }
            catch {
            }
        }
    }

    return $arpTable
}

if ($null -eq $script:OuiLookupCache) {
    $script:OuiLookupCache = @{}
}

function Get-OuiLookupData {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$MapPath
    )

    $resolvedPath = [System.IO.Path]::GetFullPath($MapPath)
    if (-not (Test-Path -Path $resolvedPath)) {
        throw "OUI map file not found: $resolvedPath"
    }

    $lastWriteTicks = (Get-Item -Path $resolvedPath).LastWriteTimeUtc.Ticks
    if ($script:OuiLookupCache.ContainsKey($resolvedPath)) {
        $cached = $script:OuiLookupCache[$resolvedPath]
        if ($cached.LastWriteTicks -eq $lastWriteTicks) {
            return $cached
        }
    }

    $ouiMap = @{}
    $prefixLengths = [System.Collections.Generic.HashSet[int]]::new()

    $rows = Import-Csv -Path $resolvedPath -ErrorAction Stop
    foreach ($row in $rows) {
        if ($null -eq $row.Prefix -or $null -eq $row.Vendor) {
            continue
        }

        $prefix = (($row.Prefix -replace '[^0-9A-Fa-f]', '').ToUpper())
        if ($prefix.Length -ge 6) {
            $ouiMap[$prefix] = [string]$row.Vendor
            [void]$prefixLengths.Add($prefix.Length)
        }
    }

    $cacheEntry = [PSCustomObject]@{
        Map                = $ouiMap
        OrderedPrefixLengths = ($prefixLengths | Sort-Object -Descending)
        LastWriteTicks     = $lastWriteTicks
    }

    $script:OuiLookupCache[$resolvedPath] = $cacheEntry
    return $cacheEntry
}

function Send-Stimulus {
    <#
    .SYNOPSIS
    Sends UDP broadcast stimulus frames from a specific local interface and optional local port.

    .DESCRIPTION
    Binds a UDP socket to the local interface IP address and sends a configurable number of
    broadcast UDP frames. This is useful for generating deterministic traffic for
    switch port tests, capture validation, and basic path stimulation in lab or field networks.

    .PARAMETER InterfaceIP
    IPv4 address of the local interface to bind for outbound stimulus traffic.

    .PARAMETER LocalPort
    Local UDP source port used when binding the socket. Use 0 for an ephemeral OS-assigned port.

    .PARAMETER Count
    Number of stimulus frames to send.

    .PARAMETER DelayMs
    Delay in milliseconds between each transmitted frame.

    .EXAMPLE
    Send-Stimulus -InterfaceIP 192.168.1.10 -LocalPort 40000 -Count 50 -DelayMs 10
    Sends 50 broadcast frames from interface 192.168.1.10 using source port 40000.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$InterfaceIP,

        [ValidateRange(0, 65535)]
        [int]$LocalPort = 0,

        [ValidateRange(1, 1000000)]
        [int]$Count = 100,

        [ValidateRange(0, 60000)]
        [int]$DelayMs = 50
    )

    $target = [System.Net.IPAddress]::Broadcast
    $port = 9
    $payload = [System.Text.Encoding]::ASCII.GetBytes("STIMULUS")

    $client = $null
    try {
        $localEndPoint = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Parse($InterfaceIP), $LocalPort)
        $client = [System.Net.Sockets.UdpClient]::new($localEndPoint)
        $targetEndPoint = [System.Net.IPEndPoint]::new($target, $port)

        1..$Count | ForEach-Object {
            [void]$client.Send($payload, $payload.Length, $targetEndPoint)
            Write-Verbose "Frame $_ sent from $InterfaceIP"
            if ($DelayMs -gt 0) {
                Start-Sleep -Milliseconds $DelayMs
            }
        }

        [PSCustomObject]@{
            InterfaceIP = $InterfaceIP
            LocalPort   = $localEndPoint.Port
            Count       = $Count
            Target      = $target.IPAddressToString
            Port        = $port
            PayloadSize = $payload.Length
        }
    }
    catch {
        Write-Error $_.Exception.Message
    }
    finally {
        if ($null -ne $client) {
            $client.Close()
        }
    }
}

function Test-TcpPort {
    <#
    .SYNOPSIS
    Tests TCP connectivity to one or more ports on a target host.

    .DESCRIPTION
    Attempts a TCP connection using .NET sockets so behavior is consistent across Windows and Linux.
    Returns reachability and latency details for each tested port.

    .PARAMETER ComputerName
    Hostname or IP address of the remote target.

    .PARAMETER Port
    One or more TCP ports to test.

    .PARAMETER TimeoutMs
    Connection timeout in milliseconds for each TCP probe.

    .PARAMETER Quiet
    Returns only boolean reachability values instead of detailed objects.

    .PARAMETER ResolveDns
    Attempts DNS resolution and includes the first IPv4 address in the output.

    .EXAMPLE
    Test-TcpPort -ComputerName 192.168.1.20 -Port 22,443 -TimeoutMs 800
    Tests SSH and HTTPS reachability and returns latency details.

    .EXAMPLE
    'server01' | Test-TcpPort -Port 3389 -Quiet
    Returns True or False for TCP 3389 reachability on server01.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('Host', 'IPAddress')]
        [ValidateNotNullOrEmpty()]
        [string]$ComputerName,

        [Parameter(Mandatory = $true, Position = 1)]
        [ValidateRange(1, 65535)]
        [int[]]$Port,

        [ValidateRange(50, 60000)]
        [int]$TimeoutMs = 1000,

        [switch]$Quiet,

        [switch]$ResolveDns
    )

    process {
        foreach ($targetPort in $Port) {
            $client = [System.Net.Sockets.TcpClient]::new()
            $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
            $reachable = $false
            $errorMessage = $null
            $resolvedAddress = $null

            if ($ResolveDns) {
                try {
                    $resolvedAddress = [System.Net.Dns]::GetHostAddresses($ComputerName) |
                        Where-Object AddressFamily -eq ([System.Net.Sockets.AddressFamily]::InterNetwork) |
                        Select-Object -ExpandProperty IPAddressToString -First 1
                }
                catch {
                }
            }

            try {
                $connectTask = $client.ConnectAsync($ComputerName, $targetPort)
                if ($connectTask.Wait($TimeoutMs) -and $client.Connected) {
                    $reachable = $true
                } else {
                    $errorMessage = 'Timed out'
                }
            }
            catch {
                $errorMessage = $_.Exception.Message
            }
            finally {
                $stopwatch.Stop()
                $client.Dispose()
            }

            if ($Quiet) {
                $reachable
            } else {
                [PSCustomObject]@{
                    ComputerName    = $ComputerName
                    Port            = $targetPort
                    Reachable       = $reachable
                    LatencyMs       = [int]$stopwatch.ElapsedMilliseconds
                    ResolvedAddress = $resolvedAddress
                    Error           = if ($reachable) { $null } else { $errorMessage }
                }
            }
        }
    }
}

function Resolve-MacVendor {
    <#
    .SYNOPSIS
    Resolves a MAC address to a likely hardware vendor based on OUI prefix.

    .DESCRIPTION
    Normalizes MAC address input and matches its OUI prefix against a local CSV database.
    You can also supply a custom CSV map file with Prefix and Vendor columns.
    If enabled, optional online lookup is used when no local match is found.

    .PARAMETER MacAddress
    One or more MAC addresses to resolve. Supports common formats with colons, hyphens, or dots.

    .PARAMETER OuiMapPath
    Optional path to a CSV file containing Prefix and Vendor columns.

    .PARAMETER UseOnlineApi
    If set, attempts an online lookup for unknown OUIs.

    .PARAMETER ApiBaseUri
    Base URI for online lookup requests. Default uses api.macvendors.com.

    .EXAMPLE
    Resolve-MacVendor -MacAddress '00:1A:2B:AA:BB:CC'
    Resolves the vendor for a single MAC address.

    .EXAMPLE
    '00-50-56-11-22-33','AA:BB:CC:00:11:22' | Resolve-MacVendor
    Resolves vendor names for multiple MAC addresses from pipeline input.

    .EXAMPLE
    Resolve-MacVendor -MacAddress '40:b0:34:00:11:22' -UseOnlineApi
    Uses local database first, then online lookup if no local match is found.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('MAC', 'Address')]
        [ValidateNotNullOrEmpty()]
        [string[]]$MacAddress,

        [Parameter()]
        [string]$OuiMapPath,

        [Parameter()]
        [switch]$UseOnlineApi,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$ApiBaseUri = 'https://api.macvendors.com'
    )

    begin {
        $defaultMapPath = Join-Path -Path $PSScriptRoot -ChildPath 'data\\oui-map.csv'
        $selectedMapPath = if ($OuiMapPath) { $OuiMapPath } else { $defaultMapPath }

        try {
            $lookupData = Get-OuiLookupData -MapPath $selectedMapPath
        }
        catch {
            throw "Failed to read OUI map file '$selectedMapPath': $($_.Exception.Message)"
        }

        $ouiMap = $lookupData.Map
        $orderedPrefixLengths = $lookupData.OrderedPrefixLengths
    }

    process {
        foreach ($mac in $MacAddress) {
            $hex = ($mac -replace '[^0-9A-Fa-f]', '').ToUpper()
            if ($hex.Length -ne 12) {
                throw "Invalid MAC address format: $mac"
            }

            $normalized = '{0}:{1}:{2}:{3}:{4}:{5}' -f $hex.Substring(0, 2), $hex.Substring(2, 2), $hex.Substring(4, 2), $hex.Substring(6, 2), $hex.Substring(8, 2), $hex.Substring(10, 2)
            $prefix = $hex.Substring(0, 6)

            $vendor = 'Unknown'
            $source = 'None'

            foreach ($length in $orderedPrefixLengths) {
                if ($length -le $hex.Length) {
                    $candidate = $hex.Substring(0, $length)
                    if ($ouiMap.ContainsKey($candidate)) {
                        $vendor = $ouiMap[$candidate]
                        $source = if ($OuiMapPath) { 'CustomMap' } else { 'FileMap' }
                        break
                    }
                }
            }

            if ($source -eq 'None' -and $UseOnlineApi) {
                try {
                    $uri = ('{0}/{1}' -f $ApiBaseUri.TrimEnd('/'), $normalized)
                    $onlineResult = Invoke-RestMethod -Uri $uri -Method Get -TimeoutSec 5 -ErrorAction Stop
                    $onlineVendor = [string]$onlineResult
                    if (-not [string]::IsNullOrWhiteSpace($onlineVendor)) {
                        $vendor = $onlineVendor.Trim()
                        $source = 'OnlineApi'
                    }
                }
                catch {
                }
            }

            [PSCustomObject]@{
                InputMac      = $mac
                NormalizedMac = $normalized
                OuiPrefix     = '{0}:{1}:{2}' -f $hex.Substring(0, 2), $hex.Substring(2, 2), $hex.Substring(4, 2)
                Vendor        = $vendor
                Source        = $source
            }
        }
    }
}

function Convert-FromCidr {
    <#
    .SYNOPSIS
    Converts CIDR notation into an IPv4 subnet mask.

    .DESCRIPTION
    Accepts an IPv4 CIDR string such as 192.168.10.0/24 and returns the source network address,
    prefix length, and dotted-decimal subnet mask. This helps network engineers translate between
    prefix and mask formats when documenting or validating network configurations.

    .PARAMETER Cidr
    IPv4 CIDR input in address/prefix format, such as 192.168.10.0/24.

    .EXAMPLE
    Convert-FromCidr -Cidr 10.10.0.0/16
    Returns IPAddress, PrefixLength, and SubnetMask for the specified CIDR block.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true)]
        [ValidatePattern('^(?:\d{1,3}\.){3}\d{1,3}/(?:[0-9]|[12][0-9]|3[0-2])$')]
        [Alias('InputObject')]
        [string]$Cidr
    )

    process {
        $ip, $prefixLength = $Cidr.Split('/')

        $parsedIp = $null
        if (-not [System.Net.IPAddress]::TryParse($ip, [ref]$parsedIp) -or
            $parsedIp.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
            throw "Invalid IPv4 address in CIDR input: $ip"
        }

        $maskInt = if ([int]$prefixLength -eq 0) {
            [uint32]0
        } else {
            [uint32]((0xFFFFFFFFL -shl (32 - [int]$prefixLength)) -band 0xFFFFFFFFL)
        }

        $maskBytes = [System.BitConverter]::GetBytes($maskInt)
        [array]::Reverse($maskBytes)

        [PSCustomObject]@{
            IPAddress    = $parsedIp.IPAddressToString
            PrefixLength = [int]$prefixLength
            SubnetMask   = ([ipaddress]$maskBytes).IPAddressToString
        }
    }
}

function Invoke-NetworkScanProbe {
    param (
        [System.Collections.Generic.IEnumerable[string]]$Addresses,
        [int]$TimeoutMs,
        [int]$ThrottleLimit
    )

    $Addresses |
        ForEach-Object -Parallel {
            $ping = [System.Net.NetworkInformation.Ping]::new()
            try {
                $reply = $ping.Send($_, $using:TimeoutMs)
                if ($reply.Status -eq 'Success') {
                    [PSCustomObject]@{
                        IPAddress = $_
                        LatencyMs = $reply.RoundtripTime
                    }
                }
            }
            catch {
            }
            finally {
                $ping.Dispose()
            }
        } -ThrottleLimit $ThrottleLimit
}

function Invoke-NetworkScan {
    <#
    .SYNOPSIS
    Performs a parallel ping sweep and attempts to retrieve MAC addresses from the local ARP cache.

    .DESCRIPTION
    Accepts CIDR (e.g., 192.168.1.0/24) or standard mask (e.g., 192.168.1.0 255.255.255.0).
    Requires PowerShell 7+ for the ForEach-Object -Parallel switch.
    Emits result objects as hosts are discovered instead of waiting for full scan completion.

    .PARAMETER Target
    Target network expressed as CIDR (192.168.1.0/24) or address plus subnet mask.

    .PARAMETER TimeoutMs
    ICMP timeout in milliseconds for each host probe.

    .PARAMETER ThrottleLimit
    Maximum number of concurrent ping operations.

    .PARAMETER ResolveMacVendor
    When set, resolves discovered MAC addresses to likely vendors using Resolve-MacVendor.

    .PARAMETER ResolveDns
    When set, performs a reverse DNS (PTR) lookup for each discovered host and includes its hostname.

    .PARAMETER DnsTimeout
    Timeout in seconds for each reverse DNS lookup. Increase if hostnames are being missed on slow DNS.

    .EXAMPLE
    Invoke-NetworkScan -Target 192.168.1.0/24 -TimeoutMs 300 -ThrottleLimit 50
    Scans the target subnet for reachable hosts and returns IP, MAC, and latency details.

    .EXAMPLE
    Invoke-NetworkScan -Target 192.168.1.0/24 -ResolveMacVendor
    Scans the target subnet and includes vendor lookups for discovered MAC addresses.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true, Position = 0)]
        [ValidateNotNullOrEmpty()]
        [string]$Target,

        [int]$TimeoutMs = 300,
        [int]$ThrottleLimit = 50,
        [int]$DnsTimeout = 5,
        [switch]$ResolveMacVendor,
        [switch]$ResolveDns
    )

    $ipStr = ""
    $maskBits = 0
    $maskInt = 0

    if ($Target -match '/') {
        $ipStr, $maskStr = $Target.Split('/')
        $maskBits = [int]$maskStr
        # Shift, mask the upper 32 bits to prevent overflow, then cast.
        $maskInt = [uint32]((0xFFFFFFFFL -shl (32 - $maskBits)) -band 0xFFFFFFFFL)
    } else {
        $ipStr, $maskStr = $Target -split '\s+|,', 2
        $maskBytes = [System.Net.IPAddress]::Parse($maskStr).GetAddressBytes()
        if ([BitConverter]::IsLittleEndian) {
            [Array]::Reverse($maskBytes)
        }

        $maskInt = [BitConverter]::ToUInt32($maskBytes, 0)

        # Calculate CIDR bits by counting 1 bits in the mask.
        $maskBits = [Convert]::ToString($maskInt, 2).Replace("0", "").Length
    }

    $ipBytes = [System.Net.IPAddress]::Parse($ipStr).GetAddressBytes()
    if ([BitConverter]::IsLittleEndian) {
        [Array]::Reverse($ipBytes)
    }
    $ipInt = [BitConverter]::ToUInt32($ipBytes, 0)

    # Base network and broadcast addresses as 32-bit integers.
    $networkInt = $ipInt -band $maskInt
    $broadcastInt = $networkInt -bor (-bnot $maskInt)

    $ipList = [System.Collections.Generic.List[string]]::new()
    for ($i = $networkInt + 1; $i -lt $broadcastInt; $i++) {
        $bytes = [BitConverter]::GetBytes([uint32]$i)
        if ([BitConverter]::IsLittleEndian) {
            [Array]::Reverse($bytes)
        }
        $ipList.Add([System.Net.IPAddress]::new($bytes).IPAddressToString)
    }

    Write-Verbose "Pinging $($ipList.Count) IPs..."

    $arpTable = Get-ArpTable
    $vendorCache = @{}
    $ouiMap = $null
    $orderedPrefixLengths = @()

    if ($ResolveMacVendor) {
        try {
            $lookupData = Get-OuiLookupData -MapPath (Join-Path -Path $PSScriptRoot -ChildPath 'data\\oui-map.csv')
            $ouiMap = $lookupData.Map
            $orderedPrefixLengths = $lookupData.OrderedPrefixLengths
        }
        catch {
            Write-Verbose "OUI map load failed. MAC vendor lookup will fall back to Unknown."
        }
    }

    Invoke-NetworkScanProbe -Addresses $ipList -TimeoutMs $TimeoutMs -ThrottleLimit $ThrottleLimit |
        ForEach-Object {
            $mac = if ($arpTable.ContainsKey($_.IPAddress)) {
                $arpTable[$_.IPAddress]
            } else {
                'Unknown'
            }

            if ($mac -eq 'Unknown') {
                foreach ($retry in 1..3) {
                    Start-Sleep -Milliseconds 100
                    $freshArp = Get-ArpTable
                    if ($freshArp.ContainsKey($_.IPAddress)) {
                        $mac = $freshArp[$_.IPAddress]
                        break
                    }
                }
            }

            $vendor = $null
            if ($ResolveMacVendor -and $mac -ne 'Unknown') {
                if ($vendorCache.ContainsKey($mac)) {
                    $vendor = $vendorCache[$mac]
                }
                else {
                    $vendor = 'Unknown'
                    if ($null -ne $ouiMap) {
                        $macHex = ($mac -replace '[^0-9A-Fa-f]', '').ToUpper()
                        foreach ($length in $orderedPrefixLengths) {
                            if ($length -le $macHex.Length) {
                                $candidate = $macHex.Substring(0, $length)
                                if ($ouiMap.ContainsKey($candidate)) {
                                    $vendor = $ouiMap[$candidate]
                                    break
                                }
                            }
                        }
                    }

                    $vendorCache[$mac] = $vendor
                }
            }

            [PSCustomObject]@{
                Hostname   = $null
                IPAddress  = $_.IPAddress
                MACAddress = $mac
                MACVendor  = $vendor
                LatencyMs  = $_.LatencyMs
            }
        } |
        ForEach-Object -Parallel {
            if ($using:ResolveDns) {
                $dnsTimeout = $using:DnsTimeout * 1000
                try {
                    $result = [System.Net.Dns]::BeginGetHostEntry($_.IPAddress, $null, $null)
                    if ($result.AsyncWaitHandle.WaitOne($dnsTimeout)) {
                        $entry = [System.Net.Dns]::EndGetHostEntry($result)
                        if ($null -ne $entry -and -not [string]::IsNullOrWhiteSpace($entry.HostName)) {
                            $_.Hostname = $entry.HostName
                        }
                    }
                }
                catch {
                }
            }
            $_.PSObject.TypeNames.Insert(0, 'NetworkTools.ScanResult')
            $_
        } -ThrottleLimit $ThrottleLimit
}
#
# A small, dependency-free SNMP manager: BER encoding, community (v1/v2c) and
# USM (v3) message security, and a pipelined UDP request engine. Only what the
# interface-counter tooling needs (Get, GetNext, GetBulk) is implemented.

$script:SnmpTypeTags = @{
    Integer          = 0x02
    OctetString      = 0x04
    Null             = 0x05
    ObjectIdentifier = 0x06
    Sequence         = 0x30
    IpAddress        = 0x40
    Counter32        = 0x41
    Gauge32          = 0x42
    TimeTicks        = 0x43
    Opaque           = 0x44
    Counter64        = 0x46
    NoSuchObject     = 0x80
    NoSuchInstance   = 0x81
    EndOfMibView     = 0x82
}
$script:SnmpTagNames = @{}
foreach ($snmpTypeEntry in $script:SnmpTypeTags.GetEnumerator()) {
    $script:SnmpTagNames[[int]$snmpTypeEntry.Value] = $snmpTypeEntry.Key
}

$script:SnmpPduTypes = @{
    Get      = 0xA0
    GetNext  = 0xA1
    Response = 0xA2
    GetBulk  = 0xA5
    Report   = 0xA8
}

$script:SnmpErrorNames = @(
    'noError', 'tooBig', 'noSuchName', 'badValue', 'readOnly', 'genErr', 'noAccess', 'wrongType',
    'wrongLength', 'wrongEncoding', 'wrongValue', 'noCreation', 'inconsistentValue',
    'resourceUnavailable', 'commitFailed', 'undoFailed', 'authorizationError', 'notWritable',
    'inconsistentName'
)

$script:SnmpUsmReports = @{
    '1.3.6.1.6.3.15.1.1.1.0' = 'unsupportedSecLevels'
    '1.3.6.1.6.3.15.1.1.2.0' = 'notInTimeWindows'
    '1.3.6.1.6.3.15.1.1.3.0' = 'unknownUserNames'
    '1.3.6.1.6.3.15.1.1.4.0' = 'unknownEngineIDs'
    '1.3.6.1.6.3.15.1.1.5.0' = 'wrongDigests'
    '1.3.6.1.6.3.15.1.1.6.0' = 'decryptionErrors'
}

# RFC 3414 (MD5/SHA-1) and RFC 7860 (SHA-2) HMAC authentication protocols.
$script:SnmpAuthProtocols = @{
    MD5    = @{ Hash = 'MD5';    MacLength = 12 }
    SHA    = @{ Hash = 'SHA1';   MacLength = 12 }
    SHA256 = @{ Hash = 'SHA256'; MacLength = 24 }
    SHA384 = @{ Hash = 'SHA384'; MacLength = 32 }
    SHA512 = @{ Hash = 'SHA512'; MacLength = 48 }
}

# RFC 3414 DES-CBC, RFC 3826 AES-CFB128. AES192/AES256 use the Blumenthal key
# extension (net-snmp "AES192"/"AES256"); the C variants use the Reeder
# extension used by Cisco (net-snmp "AES192C"/"AES256C").
$script:SnmpPrivProtocols = @{
    DES     = @{ Cipher = 'DES'; KeyLength = 16; Extend = 'None' }
    AES     = @{ Cipher = 'AES'; KeyLength = 16; Extend = 'None' }
    AES192  = @{ Cipher = 'AES'; KeyLength = 24; Extend = 'Blumenthal' }
    AES256  = @{ Cipher = 'AES'; KeyLength = 32; Extend = 'Blumenthal' }
    AES192C = @{ Cipher = 'AES'; KeyLength = 24; Extend = 'Reeder' }
    AES256C = @{ Cipher = 'AES'; KeyLength = 32; Extend = 'Reeder' }
}

function Join-SnmpBytes {
    $list = [System.Collections.Generic.List[byte]]::new()
    foreach ($part in $args) {
        if ($null -ne $part) {
            $list.AddRange([byte[]]$part)
        }
    }
    return , $list.ToArray()
}

function Get-SnmpByteSlice {
    param ([byte[]]$Data, [int]$Start, [int]$Length)

    $slice = [byte[]]::new([Math]::Max(0, $Length))
    if ($Length -gt 0) {
        [Array]::Copy($Data, $Start, $slice, 0, $Length)
    }
    return , $slice
}

function ConvertTo-SnmpBerTlv {
    param ([int]$Tag, [byte[]]$Content)

    if ($null -eq $Content) {
        $Content = [byte[]]::new(0)
    }

    $length = $Content.Length
    $list = [System.Collections.Generic.List[byte]]::new($length + 6)
    $list.Add([byte]$Tag)
    if ($length -lt 0x80) {
        $list.Add([byte]$length)
    } else {
        $lengthBytes = [System.Collections.Generic.List[byte]]::new()
        $remaining = $length
        while ($remaining -gt 0) {
            $lengthBytes.Insert(0, [byte]($remaining -band 0xFF))
            $remaining = $remaining -shr 8
        }
        $list.Add([byte](0x80 -bor $lengthBytes.Count))
        $list.AddRange($lengthBytes)
    }
    $list.AddRange($Content)
    return , $list.ToArray()
}

function ConvertTo-SnmpBerIntegerTlv {
    param ([int]$Tag = 0x02, [System.Numerics.BigInteger]$Value)

    # BigInteger produces minimal two's complement (little-endian), which is
    # exactly BER for signed values and adds the leading 0x00 unsigned types need.
    $content = $Value.ToByteArray()
    [Array]::Reverse($content)
    return , (ConvertTo-SnmpBerTlv -Tag $Tag -Content $content)
}

function ConvertTo-SnmpBerOctetStringTlv {
    param ($Value)

    $bytes = if ($null -eq $Value) {
        [byte[]]::new(0)
    } elseif ($Value -is [byte[]]) {
        $Value
    } else {
        [System.Text.Encoding]::UTF8.GetBytes([string]$Value)
    }
    return , (ConvertTo-SnmpBerTlv -Tag 0x04 -Content $bytes)
}

function ConvertTo-SnmpBerOidTlv {
    param ([Parameter(Mandatory = $true)][string]$Oid)

    $parts = $Oid.Trim().TrimStart('.').Split('.')
    if ($parts.Count -lt 2) {
        throw "Invalid OID '$Oid'"
    }

    try {
        [uint64[]]$arcs = $parts
    }
    catch {
        throw "Invalid OID '$Oid'"
    }

    $values = [System.Collections.Generic.List[uint64]]::new()
    $values.Add([uint64]($arcs[0] * 40 + $arcs[1]))
    for ($i = 2; $i -lt $arcs.Count; $i++) {
        $values.Add($arcs[$i])
    }

    $content = [System.Collections.Generic.List[byte]]::new()
    foreach ($value in $values) {
        $chunk = [System.Collections.Generic.List[byte]]::new()
        $remaining = $value
        $chunk.Add([byte]($remaining -band 0x7F))
        $remaining = $remaining -shr 7
        while ($remaining -gt 0) {
            $chunk.Insert(0, [byte](($remaining -band 0x7F) -bor 0x80))
            $remaining = $remaining -shr 7
        }
        $content.AddRange($chunk)
    }
    return , (ConvertTo-SnmpBerTlv -Tag 0x06 -Content $content.ToArray())
}

function Read-SnmpBerHeader {
    # Returns @(tag, contentStart, contentLength) for the TLV at $Offset, which must lie entirely
    # within $Limit. With -Tag the element must carry that tag; $What names it in errors.
    param ([byte[]]$Data, [int]$Offset, [int]$Limit, [int]$Tag = -1, [string]$What = 'element')

    if ($Offset -lt 0 -or $Limit -gt $Data.Length -or $Offset + 2 -gt $Limit) {
        throw "Malformed SNMP packet: truncated $What."
    }

    $actualTag = [int]$Data[$Offset]
    if (($actualTag -band 0x1F) -eq 0x1F) {
        throw "Malformed SNMP packet: unsupported multi-octet tag in $What."
    }
    if ($Tag -ge 0 -and $actualTag -ne $Tag) {
        throw ('Malformed SNMP packet: expected tag 0x{0:X2} for {1}, found 0x{2:X2}.' -f $Tag, $What, $actualTag)
    }

    [long]$length = $Data[$Offset + 1]
    $position = $Offset + 2
    if ($length -band 0x80) {
        # 0x80 on its own is the indefinite form, which SNMP does not use.
        $count = [int]($length -band 0x7F)
        if ($count -lt 1 -or $count -gt 4 -or $position + $count -gt $Limit) {
            throw "Malformed SNMP packet: invalid length for $What."
        }
        $length = 0
        for ($i = 0; $i -lt $count; $i++) {
            $length = ($length -shl 8) -bor $Data[$position + $i]
        }
        $position += $count
    }

    if ($position + $length -gt $Limit) {
        throw "Malformed SNMP packet: $What extends past its container."
    }
    return [int[]]@($actualTag, $position, [int]$length)
}

function ConvertFrom-SnmpBerSigned {
    # INTEGER values in SNMP are Integer32, so one to four content octets.
    param ([byte[]]$Data, [int]$Start, [int]$Length)

    if ($Length -lt 1 -or $Length -gt 4) {
        throw "Malformed SNMP packet: INTEGER with $Length content octets."
    }
    [long]$value = 0
    if ($Data[$Start] -band 0x80) {
        $value = -1
    }
    for ($i = $Start; $i -lt $Start + $Length; $i++) {
        $value = ($value -shl 8) -bor [long]$Data[$i]
    }
    return $value
}

function ConvertFrom-SnmpBerUnsigned {
    # Counter32/Gauge32/TimeTicks ($Bits = 32) or Counter64 ($Bits = 64). A value with its top bit
    # set needs a leading zero octet, so Bits/8 + 1 octets are legal when the first one is zero.
    # Agents that omit that octet are still read as unsigned, since these types cannot be negative.
    param ([byte[]]$Data, [int]$Start, [int]$Length, [int]$Bits = 64)

    $octets = [int]($Bits / 8)
    if ($Length -lt 1 -or $Length -gt $octets + 1 -or ($Length -eq $octets + 1 -and $Data[$Start] -ne 0)) {
        throw "Malformed SNMP packet: $Bits-bit unsigned value with $Length content octets."
    }
    [uint64]$value = 0
    for ($i = $Start; $i -lt $Start + $Length; $i++) {
        $value = ($value -shl 8) -bor [uint64]$Data[$i]
    }
    return $value
}

function ConvertFrom-SnmpBerOid {
    # Decodes an OBJECT IDENTIFIER, rejecting encodings that could alias another OID: an
    # unterminated last sub-identifier, a non-minimal sub-identifier (leading 0x80 octet), a
    # sub-identifier wider than 32 bits, or more than 128 sub-identifiers (RFC 2578 §3.5).
    param ([byte[]]$Data, [int]$Start, [int]$Length)

    if ($Length -lt 1) {
        throw 'Malformed SNMP packet: empty OBJECT IDENTIFIER.'
    }
    $end = $Start + $Length
    if ($Data[$end - 1] -band 0x80) {
        throw 'Malformed SNMP packet: unterminated OBJECT IDENTIFIER.'
    }

    $builder = [System.Text.StringBuilder]::new()
    [uint64]$current = 0
    $arcs = 0
    $startOfArc = $true
    for ($i = $Start; $i -lt $end; $i++) {
        $byte = $Data[$i]
        if ($startOfArc -and $byte -eq 0x80) {
            throw 'Malformed SNMP packet: non-minimal OBJECT IDENTIFIER sub-identifier.'
        }
        $startOfArc = $false
        $current = ($current -shl 7) -bor [uint64]($byte -band 0x7F)
        # The first sub-identifier packs two arcs (X * 40 + Y), so it may exceed 2^32 - 1 by 80.
        $maximum = if ($arcs -eq 0) { [uint64]4294967375 } else { [uint64][uint32]::MaxValue }
        if ($current -gt $maximum) {
            throw 'Malformed SNMP packet: OBJECT IDENTIFIER sub-identifier out of range.'
        }
        if (-not ($byte -band 0x80)) {
            if ($arcs -eq 0) {
                if ($current -lt 40) {
                    [void]$builder.Append('0.').Append($current)
                } elseif ($current -lt 80) {
                    [void]$builder.Append('1.').Append($current - 40)
                } else {
                    [void]$builder.Append('2.').Append($current - 80)
                }
                $arcs = 2
            } else {
                [void]$builder.Append('.').Append($current)
                $arcs++
            }
            $current = 0
            $startOfArc = $true
        }
    }
    if ($arcs -gt 128) {
        throw 'Malformed SNMP packet: OBJECT IDENTIFIER has more than 128 sub-identifiers.'
    }
    return $builder.ToString()
}

function ConvertFrom-SnmpBerValue {
    param ([byte[]]$Data, [int]$Tag, [int]$Start, [int]$Length)

    switch ($Tag) {
        0x02 { return ConvertFrom-SnmpBerSigned -Data $Data -Start $Start -Length $Length }
        0x04 { return , (Get-SnmpByteSlice -Data $Data -Start $Start -Length $Length) }
        0x05 {
            if ($Length -ne 0) { throw 'Malformed SNMP packet: NULL with content.' }
            return $null
        }
        0x06 { return ConvertFrom-SnmpBerOid -Data $Data -Start $Start -Length $Length }
        0x40 {
            if ($Length -ne 4) { throw 'Malformed SNMP packet: IpAddress must be four octets.' }
            return ('{0}.{1}.{2}.{3}' -f $Data[$Start], $Data[$Start + 1], $Data[$Start + 2], $Data[$Start + 3])
        }
        { $_ -in 0x41, 0x42, 0x43 } { return ConvertFrom-SnmpBerUnsigned -Data $Data -Start $Start -Length $Length -Bits 32 }
        0x46 { return ConvertFrom-SnmpBerUnsigned -Data $Data -Start $Start -Length $Length -Bits 64 }
        0x44 { return , (Get-SnmpByteSlice -Data $Data -Start $Start -Length $Length) }
        { $_ -in 0x80, 0x81, 0x82 } {
            if ($Length -ne 0) { throw 'Malformed SNMP packet: exception value with content.' }
            return $null
        }
    }
    # Unknown application types are kept untyped; typed readers ignore them.
    return $null
}

function ConvertTo-SnmpDisplayString {
    # Check complete surrogate pairs before replacing unpaired code units.
    param ($Value)

    if ($null -eq $Value) {
        return $null
    }
    $text = if ($Value -is [byte[]]) { [System.Text.Encoding]::UTF8.GetString($Value) } else { [string]$Value }
    $replaceControl = [System.Text.RegularExpressions.MatchEvaluator]{
        param ($Match)
        if ($Match.Groups['invisible'].Success) {
            return ''
        }
        if ($Match.Length -eq 2) {
            if ([System.Globalization.CharUnicodeInfo]::GetUnicodeCategory($Match.Value, 0) -eq [System.Globalization.UnicodeCategory]::Format) {
                return ''
            }
            return $Match.Value
        }
        return ' '
    }
    $pattern = '(?<invisible>[\p{Cf}\u034F\u115F\u1160\u3164\uFE00-\uFE0F\uFFA0]|\uDB40[\uDC00-\uDC7F\uDD00-\uDDEF])|' +
        '[\uD800-\uDBFF][\uDC00-\uDFFF]|[\p{Cc}\p{Cs}\p{Zl}\p{Zp}\p{Zs}]'
    $text = [regex]::Replace($text, $pattern, $replaceControl)
    return ($text -replace ' {2,}', ' ').Trim()
}

function ConvertTo-SnmpValueTlv {
    param ([string]$Type = 'Null', $Value)

    switch ($Type) {
        'Null' { return , [byte[]]@(0x05, 0x00) }
        'Integer' { return , (ConvertTo-SnmpBerIntegerTlv -Tag 0x02 -Value $Value) }
        'OctetString' { return , (ConvertTo-SnmpBerOctetStringTlv -Value $Value) }
        'ObjectIdentifier' { return , (ConvertTo-SnmpBerOidTlv -Oid $Value) }
        'IpAddress' { return , (ConvertTo-SnmpBerTlv -Tag 0x40 -Content ([System.Net.IPAddress]::Parse([string]$Value).GetAddressBytes())) }
        { $_ -in 'Counter32', 'Gauge32', 'TimeTicks', 'Counter64' } {
            return , (ConvertTo-SnmpBerIntegerTlv -Tag $script:SnmpTypeTags[$Type] -Value $Value)
        }
        { $_ -in 'NoSuchObject', 'NoSuchInstance', 'EndOfMibView' } {
            return , [byte[]]@([byte]$script:SnmpTypeTags[$Type], 0x00)
        }
    }
    throw "Unsupported SNMP value type '$Type'"
}

function ConvertTo-SnmpPduBytes {
    # Varbinds are OID strings (encoded with a NULL value) or objects with Oid/Type/Value.
    # For GetBulk, ErrorStatus/ErrorIndex carry non-repeaters/max-repetitions.
    param (
        [int]$PduType,
        [int]$RequestId,
        [int]$ErrorStatus = 0,
        [int]$ErrorIndex = 0,
        [object[]]$Varbinds = @(),
        # Pre-encoded varbind SEQUENCE (from ConvertTo-SnmpVarbindListTlv); skips re-encoding repeated polls.
        [byte[]]$VarbindList
    )

    if ($null -eq $VarbindList) {
        $VarbindList = ConvertTo-SnmpVarbindListTlv -Varbinds $Varbinds
    }
    $body = Join-SnmpBytes `
        (ConvertTo-SnmpBerIntegerTlv -Value $RequestId) `
        (ConvertTo-SnmpBerIntegerTlv -Value $ErrorStatus) `
        (ConvertTo-SnmpBerIntegerTlv -Value $ErrorIndex) `
        $VarbindList
    return , (ConvertTo-SnmpBerTlv -Tag $PduType -Content $body)
}

function ConvertTo-SnmpVarbindListTlv {
    param ([object[]]$Varbinds = @())

    $varbindBytes = [System.Collections.Generic.List[byte]]::new()
    foreach ($varbind in $Varbinds) {
        if ($varbind -is [string]) {
            $oid = $varbind
            $type = 'Null'
            $value = $null
        } else {
            $oid = $varbind.Oid
            $type = $varbind.Type ?? 'Null'
            $value = $varbind.Value
        }
        $pair = Join-SnmpBytes (ConvertTo-SnmpBerOidTlv -Oid $oid) (ConvertTo-SnmpValueTlv -Type $type -Value $value)
        $varbindBytes.AddRange((ConvertTo-SnmpBerTlv -Tag 0x30 -Content $pair))
    }
    return , (ConvertTo-SnmpBerTlv -Tag 0x30 -Content $varbindBytes.ToArray())
}

function Read-SnmpPduHeader {
    # Reads a PDU's type and integer fields and locates its varbind list without decoding the
    # bindings (see Complete-SnmpPdu). The PDU must end exactly at $Limit.
    param ([byte[]]$Data, [int]$Offset, [int]$Limit)

    $header = Read-SnmpBerHeader -Data $Data -Offset $Offset -Limit $Limit -What 'PDU'
    $pduType = $header[0]
    if ($pduType -lt 0xA0 -or $pduType -gt 0xA8 -or $pduType -eq 0xA4) {
        throw ('Malformed SNMP packet: unsupported PDU type 0x{0:X2}.' -f $pduType)
    }
    $end = $header[1] + $header[2]
    if ($end -ne $Limit) {
        throw 'Malformed SNMP packet: trailing data after the PDU.'
    }

    $position = $header[1]
    $numbers = [long[]]::new(3)
    $names = 'request-id', 'error-status', 'error-index'
    for ($i = 0; $i -lt 3; $i++) {
        $field = Read-SnmpBerHeader -Data $Data -Offset $position -Limit $end -Tag 0x02 -What $names[$i]
        $numbers[$i] = ConvertFrom-SnmpBerSigned -Data $Data -Start $field[1] -Length $field[2]
        $position = $field[1] + $field[2]
    }
    $list = Read-SnmpBerHeader -Data $Data -Offset $position -Limit $end -Tag 0x30 -What 'varbind list'
    if ($list[1] + $list[2] -ne $end) {
        throw 'Malformed SNMP packet: trailing data after the varbind list.'
    }

    [PSCustomObject]@{
        PduType        = $pduType
        RequestId      = [int]$numbers[0]
        ErrorStatus    = [int]$numbers[1]
        ErrorIndex     = [int]$numbers[2]
        Varbinds       = $null
        Source         = $Data
        VarbindsOffset = $list[1]
        VarbindsEnd    = $list[1] + $list[2]
    }
}

function ConvertFrom-SnmpVarbindList {
    param ([byte[]]$Data, [int]$Offset, [int]$End)

    $varbinds = [System.Collections.Generic.List[object]]::new()
    $cursor = $Offset
    while ($cursor -lt $End) {
        $pair = Read-SnmpBerHeader -Data $Data -Offset $cursor -Limit $End -Tag 0x30 -What 'varbind'
        $pairEnd = $pair[1] + $pair[2]
        $oidHeader = Read-SnmpBerHeader -Data $Data -Offset $pair[1] -Limit $pairEnd -Tag 0x06 -What 'varbind name'
        $oid = ConvertFrom-SnmpBerOid -Data $Data -Start $oidHeader[1] -Length $oidHeader[2]
        $valueHeader = Read-SnmpBerHeader -Data $Data -Offset ($oidHeader[1] + $oidHeader[2]) -Limit $pairEnd -What 'varbind value'
        if ($valueHeader[1] + $valueHeader[2] -ne $pairEnd) {
            throw 'Malformed SNMP packet: trailing data inside a varbind.'
        }
        $value = ConvertFrom-SnmpBerValue -Data $Data -Tag $valueHeader[0] -Start $valueHeader[1] -Length $valueHeader[2]
        $varbinds.Add([PSCustomObject]@{
            Oid   = $oid
            Type  = $script:SnmpTagNames[[int]$valueHeader[0]] ?? ('0x{0:X2}' -f $valueHeader[0])
            Value = $value
        })
        $cursor = $pairEnd
    }
    return , $varbinds.ToArray()
}

function Complete-SnmpPdu {
    # Decodes the varbinds of a PDU header from Read-SnmpPduHeader (no-op if already decoded).
    param ($Header)

    if ($null -ne $Header.Varbinds) {
        return $Header
    }
    [PSCustomObject]@{
        PduType     = $Header.PduType
        RequestId   = $Header.RequestId
        ErrorStatus = $Header.ErrorStatus
        ErrorIndex  = $Header.ErrorIndex
        Varbinds    = ConvertFrom-SnmpVarbindList -Data $Header.Source -Offset $Header.VarbindsOffset -End $Header.VarbindsEnd
    }
}

function ConvertFrom-SnmpPdu {
    param ([byte[]]$Data, [int]$Offset, [int]$Limit)

    return Complete-SnmpPdu (Read-SnmpPduHeader -Data $Data -Offset $Offset -Limit $Limit)
}

function ConvertFrom-SnmpScopedPdu {
    # $Padding allows that many trailing octets after the scoped PDU (DES pads the plaintext to a
    # multiple of eight). -HeaderOnly leaves the varbinds undecoded.
    param ([byte[]]$Data, [int]$Offset, [int]$Limit, [int]$Padding = 0, [switch]$HeaderOnly)

    $header = Read-SnmpBerHeader -Data $Data -Offset $Offset -Limit $Limit -Tag 0x30 -What 'scoped PDU'
    $end = $header[1] + $header[2]
    if ($Limit - $end -gt $Padding) {
        throw 'Malformed SNMPv3 message: trailing data after the scoped PDU.'
    }
    $engineHeader = Read-SnmpBerHeader -Data $Data -Offset $header[1] -Limit $end -Tag 0x04 -What 'contextEngineID'
    $nameHeader = Read-SnmpBerHeader -Data $Data -Offset ($engineHeader[1] + $engineHeader[2]) -Limit $end -Tag 0x04 -What 'contextName'
    $pdu = Read-SnmpPduHeader -Data $Data -Offset ($nameHeader[1] + $nameHeader[2]) -Limit $end
    if (-not $HeaderOnly) {
        $pdu = Complete-SnmpPdu $pdu
    }

    [PSCustomObject]@{
        ContextEngineId  = Get-SnmpByteSlice -Data $Data -Start $engineHeader[1] -Length $engineHeader[2]
        ContextName      = [System.Text.Encoding]::UTF8.GetString($Data, $nameHeader[1], $nameHeader[2])
        ContextNameBytes = Get-SnmpByteSlice -Data $Data -Start $nameHeader[1] -Length $nameHeader[2]
        Pdu              = $pdu
    }
}

function Read-SnmpNonNegativeInteger {
    param ([byte[]]$Data, [int]$Offset, [int]$Limit, [string]$What)

    $header = Read-SnmpBerHeader -Data $Data -Offset $Offset -Limit $Limit -Tag 0x02 -What $What
    $value = ConvertFrom-SnmpBerSigned -Data $Data -Start $header[1] -Length $header[2]
    if ($value -lt 0) {
        throw "Malformed SNMP packet: negative $What."
    }
    return [PSCustomObject]@{ Value = $value; End = $header[1] + $header[2] }
}

function ConvertFrom-SnmpMessage {
    # Decodes an SNMP message. -Envelope stops at what is needed to correlate and authenticate it:
    # the PDU header is read, but its varbinds are left for Complete-SnmpPdu.
    param ([byte[]]$Data, [switch]$Envelope)

    $outer = Read-SnmpBerHeader -Data $Data -Offset 0 -Limit $Data.Length -Tag 0x30 -What 'message'
    $end = $outer[1] + $outer[2]
    if ($end -ne $Data.Length) {
        throw 'Malformed SNMP packet: trailing data after the message.'
    }
    $versionHeader = Read-SnmpBerHeader -Data $Data -Offset $outer[1] -Limit $end -Tag 0x02 -What 'version'
    $version = [int](ConvertFrom-SnmpBerSigned -Data $Data -Start $versionHeader[1] -Length $versionHeader[2])
    $position = $versionHeader[1] + $versionHeader[2]

    if ($version -in 0, 1) {
        $communityHeader = Read-SnmpBerHeader -Data $Data -Offset $position -Limit $end -Tag 0x04 -What 'community'
        $pdu = Read-SnmpPduHeader -Data $Data -Offset ($communityHeader[1] + $communityHeader[2]) -Limit $end
        if (-not $Envelope) {
            $pdu = Complete-SnmpPdu $pdu
        }
        return [PSCustomObject]@{
            Version        = $version
            Community      = [System.Text.Encoding]::UTF8.GetString($Data, $communityHeader[1], $communityHeader[2])
            CommunityBytes = Get-SnmpByteSlice -Data $Data -Start $communityHeader[1] -Length $communityHeader[2]
            MsgId          = $pdu.RequestId
            Pdu            = $pdu
        }
    }
    if ($version -ne 3) {
        throw "Unsupported SNMP version $version."
    }

    # msgGlobalData
    $global = Read-SnmpBerHeader -Data $Data -Offset $position -Limit $end -Tag 0x30 -What 'msgGlobalData'
    $globalEnd = $global[1] + $global[2]
    $msgId = Read-SnmpNonNegativeInteger -Data $Data -Offset $global[1] -Limit $globalEnd -What 'msgID'
    $maxSize = Read-SnmpNonNegativeInteger -Data $Data -Offset $msgId.End -Limit $globalEnd -What 'msgMaxSize'
    if ($maxSize.Value -lt 484) {
        throw 'Malformed SNMPv3 message: msgMaxSize below 484.'
    }
    $flagsHeader = Read-SnmpBerHeader -Data $Data -Offset $maxSize.End -Limit $globalEnd -Tag 0x04 -What 'msgFlags'
    if ($flagsHeader[2] -ne 1) {
        throw 'Malformed SNMPv3 message: msgFlags must be one octet.'
    }
    $model = Read-SnmpNonNegativeInteger -Data $Data -Offset ($flagsHeader[1] + 1) -Limit $globalEnd -What 'msgSecurityModel'
    if ($model.End -ne $globalEnd) {
        throw 'Malformed SNMPv3 message: trailing data in msgGlobalData.'
    }
    if ($model.Value -ne 3) {
        throw "Unsupported SNMPv3 security model $($model.Value)."
    }

    # msgSecurityParameters: an OCTET STRING holding exactly one UsmSecurityParameters sequence.
    $security = Read-SnmpBerHeader -Data $Data -Offset $globalEnd -Limit $end -Tag 0x04 -What 'msgSecurityParameters'
    $securityEnd = $security[1] + $security[2]
    $usm = Read-SnmpBerHeader -Data $Data -Offset $security[1] -Limit $securityEnd -Tag 0x30 -What 'USM security parameters'
    $usmEnd = $usm[1] + $usm[2]
    if ($usmEnd -ne $securityEnd) {
        throw 'Malformed SNMPv3 message: trailing data in msgSecurityParameters.'
    }
    $engineHeader = Read-SnmpBerHeader -Data $Data -Offset $usm[1] -Limit $usmEnd -Tag 0x04 -What 'msgAuthoritativeEngineID'
    if ($engineHeader[2] -gt 32) {
        throw 'Malformed SNMPv3 message: engine ID longer than 32 octets.'
    }
    $boots = Read-SnmpNonNegativeInteger -Data $Data -Offset ($engineHeader[1] + $engineHeader[2]) -Limit $usmEnd -What 'msgAuthoritativeEngineBoots'
    $time = Read-SnmpNonNegativeInteger -Data $Data -Offset $boots.End -Limit $usmEnd -What 'msgAuthoritativeEngineTime'
    $userHeader = Read-SnmpBerHeader -Data $Data -Offset $time.End -Limit $usmEnd -Tag 0x04 -What 'msgUserName'
    if ($userHeader[2] -gt 32) {
        throw 'Malformed SNMPv3 message: user name longer than 32 octets.'
    }
    $authHeader = Read-SnmpBerHeader -Data $Data -Offset ($userHeader[1] + $userHeader[2]) -Limit $usmEnd -Tag 0x04 -What 'msgAuthenticationParameters'
    $privHeader = Read-SnmpBerHeader -Data $Data -Offset ($authHeader[1] + $authHeader[2]) -Limit $usmEnd -Tag 0x04 -What 'msgPrivacyParameters'
    if ($privHeader[1] + $privHeader[2] -ne $usmEnd) {
        throw 'Malformed SNMPv3 message: trailing data in USM security parameters.'
    }

    $dataHeader = Read-SnmpBerHeader -Data $Data -Offset $securityEnd -Limit $end -What 'msgData'
    if ($dataHeader[1] + $dataHeader[2] -ne $end) {
        throw 'Malformed SNMPv3 message: trailing data after msgData.'
    }
    $scopedPdu = $null
    $encryptedPdu = $null
    if ($dataHeader[0] -eq 0x30) {
        $scopedPdu = ConvertFrom-SnmpScopedPdu -Data $Data -Offset $securityEnd -Limit $end -HeaderOnly:$Envelope
    } elseif ($dataHeader[0] -eq 0x04) {
        $encryptedPdu = Get-SnmpByteSlice -Data $Data -Start $dataHeader[1] -Length $dataHeader[2]
    } else {
        throw 'Malformed SNMPv3 message data.'
    }

    [PSCustomObject]@{
        Version       = 3
        MsgId         = [int]$msgId.Value
        MsgMaxSize    = $maxSize.Value
        Flags         = [int]$Data[$flagsHeader[1]]
        SecurityModel = [int]$model.Value
        EngineId      = Get-SnmpByteSlice -Data $Data -Start $engineHeader[1] -Length $engineHeader[2]
        EngineBoots   = $boots.Value
        EngineTime    = $time.Value
        UserName      = [System.Text.Encoding]::UTF8.GetString($Data, $userHeader[1], $userHeader[2])
        UserNameBytes = Get-SnmpByteSlice -Data $Data -Start $userHeader[1] -Length $userHeader[2]
        AuthParams    = Get-SnmpByteSlice -Data $Data -Start $authHeader[1] -Length $authHeader[2]
        AuthOffset    = $authHeader[1]
        PrivParams    = Get-SnmpByteSlice -Data $Data -Start $privHeader[1] -Length $privHeader[2]
        ScopedPdu     = $scopedPdu
        EncryptedPdu  = $encryptedPdu
        Pdu           = if ($null -ne $scopedPdu) { $scopedPdu.Pdu } else { $null }
    }
}

function ConvertTo-SnmpCommunityMessage {
    param ([int]$Version, [string]$Community, [byte[]]$Pdu)

    $content = Join-SnmpBytes (ConvertTo-SnmpBerIntegerTlv -Value $Version) (ConvertTo-SnmpBerOctetStringTlv -Value $Community) $Pdu
    return , (ConvertTo-SnmpBerTlv -Tag 0x30 -Content $content)
}

function New-SnmpHashAlgorithm {
    param ([string]$Name)

    switch ($Name) {
        'MD5' { return [System.Security.Cryptography.MD5]::Create() }
        'SHA1' { return [System.Security.Cryptography.SHA1]::Create() }
        'SHA256' { return [System.Security.Cryptography.SHA256]::Create() }
        'SHA384' { return [System.Security.Cryptography.SHA384]::Create() }
        'SHA512' { return [System.Security.Cryptography.SHA512]::Create() }
    }
    throw "Unsupported hash algorithm '$Name'"
}

function Get-SnmpHash {
    param ([string]$HashName, [byte[]]$Data)

    $hash = New-SnmpHashAlgorithm -Name $HashName
    try {
        return , $hash.ComputeHash($Data)
    }
    finally {
        $hash.Dispose()
    }
}

function Get-SnmpHmac {
    param ([string]$HashName, [byte[]]$Key, [byte[]]$Data, [int]$Length)

    $hmac = switch ($HashName) {
        'MD5' { [System.Security.Cryptography.HMACMD5]::new($Key) }
        'SHA1' { [System.Security.Cryptography.HMACSHA1]::new($Key) }
        'SHA256' { [System.Security.Cryptography.HMACSHA256]::new($Key) }
        'SHA384' { [System.Security.Cryptography.HMACSHA384]::new($Key) }
        'SHA512' { [System.Security.Cryptography.HMACSHA512]::new($Key) }
        default { throw "Unsupported HMAC algorithm '$HashName'" }
    }
    try {
        $mac = $hmac.ComputeHash($Data)
        return , (Get-SnmpByteSlice -Data $mac -Start 0 -Length $Length)
    }
    finally {
        $hmac.Dispose()
    }
}

function Clear-SnmpBytes {
    # Zeroes a module-owned buffer that held key or password material.
    param ($Buffer)

    if ($Buffer -is [byte[]]) {
        [Array]::Clear($Buffer, 0, $Buffer.Length)
    } elseif ($Buffer -is [char[]]) {
        [Array]::Clear($Buffer, 0, $Buffer.Length)
    }
}

function Test-SnmpBytesEqual {
    # Compares two byte arrays without returning early at the first difference, so the time taken
    # does not depend on where they differ (used for MACs and identifiers).
    param ([byte[]]$Left, [byte[]]$Right)

    if ($null -eq $Left -or $null -eq $Right) {
        return ($null -eq $Left -and $null -eq $Right)
    }
    if ($Left.Length -ne $Right.Length) {
        return $false
    }
    $difference = 0
    for ($i = 0; $i -lt $Left.Length; $i++) {
        $difference = $difference -bor ($Left[$i] -bxor $Right[$i])
    }
    return $difference -eq 0
}

function ConvertTo-SnmpUsmKey {
    # RFC 3414 A.2 password-to-key: hash the password repeated to 1 MiB. The repetition is fed to
    # the hash from one small buffer holding a whole number of password copies, so every chunk
    # starts on a password boundary; the buffer is cleared afterwards. Callers enforce password
    # policy: the Reeder key extension also passes binary key material through here.
    param ([string]$HashName, [byte[]]$Password)

    if ($null -eq $Password -or $Password.Length -eq 0) {
        throw 'SNMPv3 passwords cannot be empty.'
    }

    $total = 1048576
    $copies = [Math]::Max(1, [int][Math]::Ceiling(4096 / $Password.Length))
    $chunk = [byte[]]::new($Password.Length * $copies)
    $hash = New-SnmpHashAlgorithm -Name $HashName
    try {
        for ($i = 0; $i -lt $copies; $i++) {
            [Array]::Copy($Password, 0, $chunk, $i * $Password.Length, $Password.Length)
        }
        $remaining = $total
        while ($remaining -gt $chunk.Length) {
            [void]$hash.TransformBlock($chunk, 0, $chunk.Length, $null, 0)
            $remaining -= $chunk.Length
        }
        [void]$hash.TransformFinalBlock($chunk, 0, $remaining)
        return , $hash.Hash
    }
    finally {
        Clear-SnmpBytes $chunk
        $hash.Dispose()
    }
}

function Get-SnmpLocalizedKey {
    # RFC 3414 A.2 key localization: H(Ku || engineID || Ku).
    param ([string]$HashName, [byte[]]$Key, [byte[]]$EngineId)

    $buffer = Join-SnmpBytes $Key $EngineId $Key
    try {
        return , (Get-SnmpHash -HashName $HashName -Data $buffer)
    }
    finally {
        Clear-SnmpBytes $buffer
    }
}

function Get-SnmpPrivacyKey {
    param ([string]$HashName, [byte[]]$MasterKey, [byte[]]$EngineId, [string]$PrivProtocol)

    $spec = $script:SnmpPrivProtocols[$PrivProtocol]
    $key = Get-SnmpLocalizedKey -HashName $HashName -Key $MasterKey -EngineId $EngineId
    try {
        while ($key.Length -lt $spec.KeyLength) {
            switch ($spec.Extend) {
                'Blumenthal' {
                    $digest = Get-SnmpHash -HashName $HashName -Data $key
                    $extended = Join-SnmpBytes $key $digest
                    Clear-SnmpBytes $digest
                }
                'Reeder' {
                    $master = ConvertTo-SnmpUsmKey -HashName $HashName -Password $key
                    try {
                        $digest = Get-SnmpLocalizedKey -HashName $HashName -Key $master -EngineId $EngineId
                    }
                    finally {
                        Clear-SnmpBytes $master
                    }
                    $extended = Join-SnmpBytes $key $digest
                    Clear-SnmpBytes $digest
                }
                default {
                    throw "The auth protocol hash is too short to derive a $PrivProtocol privacy key."
                }
            }
            Clear-SnmpBytes $key
            $key = $extended
        }
        return , (Get-SnmpByteSlice -Data $key -Start 0 -Length $spec.KeyLength)
    }
    finally {
        Clear-SnmpBytes $key
    }
}

function ConvertTo-SnmpUInt32Bytes {
    param ([uint64]$Value)

    # Note: the literal 0xFFFFFFFF is [int] -1 in PowerShell, so mask with an explicit uint64.
    $bytes = [BitConverter]::GetBytes([uint32]($Value -band [uint64][uint32]::MaxValue))
    if ([BitConverter]::IsLittleEndian) {
        [Array]::Reverse($bytes)
    }
    return , $bytes
}

function Invoke-SnmpAesCfb {
    # AES-CFB128 built from an ECB block encryptor so it works on every .NET runtime PowerShell 7 ships on.
    param ([byte[]]$Key, [byte[]]$Iv, [byte[]]$Data, [switch]$Decrypt)

    $aes = [System.Security.Cryptography.Aes]::Create()
    try {
        $aes.Mode = [System.Security.Cryptography.CipherMode]::ECB
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::None
        $aes.Key = $Key
        $encryptor = $aes.CreateEncryptor()
        try {
            $output = [byte[]]::new($Data.Length)
            $feedback = [byte[]]$Iv.Clone()
            $keystream = [byte[]]::new(16)
            # The next feedback block is the ciphertext: the input when decrypting, the output when
            # encrypting. Plain assignments keep this a reference (an if-expression would enumerate
            # the whole array into a new one).
            $cipherText = $output
            if ($Decrypt) {
                $cipherText = $Data
            }
            for ($offset = 0; $offset -lt $Data.Length; $offset += 16) {
                [void]$encryptor.TransformBlock($feedback, 0, 16, $keystream, 0)
                $count = [Math]::Min(16, $Data.Length - $offset)
                for ($i = 0; $i -lt $count; $i++) {
                    $output[$offset + $i] = $Data[$offset + $i] -bxor $keystream[$i]
                }
                if ($count -eq 16) {
                    [Array]::Copy($cipherText, $offset, $feedback, 0, 16)
                }
            }
            return , $output
        }
        finally {
            Clear-SnmpBytes $keystream
            $encryptor.Dispose()
        }
    }
    finally {
        $aes.Dispose()
    }
}

function Invoke-SnmpDesCbc {
    param ([byte[]]$Key, [byte[]]$Iv, [byte[]]$Data, [switch]$Decrypt)

    $des = [System.Security.Cryptography.DES]::Create()
    try {
        $des.Mode = [System.Security.Cryptography.CipherMode]::CBC
        $des.Padding = [System.Security.Cryptography.PaddingMode]::None
        $transform = if ($Decrypt) { $des.CreateDecryptor($Key, $Iv) } else { $des.CreateEncryptor($Key, $Iv) }
        try {
            return , $transform.TransformFinalBlock($Data, 0, $Data.Length)
        }
        finally {
            $transform.Dispose()
        }
    }
    catch [System.Security.Cryptography.CryptographicException] {
        throw "SNMPv3 DES privacy failed: $($_.Exception.Message). DES may be unavailable on this platform; use AES if the agent supports it."
    }
    finally {
        $des.Dispose()
    }
}

function Get-SnmpSaltAllocator {
    # The 64-bit privacy salt counter is shared by every session in the process, including other
    # runspaces that load this module, and starts from the platform CSPRNG. One counter means
    # concurrent and successive sessions never hand out the same salt under the same key, and a
    # random start makes reuse across process restarts negligibly likely.
    $name = 'NetworkTools.Snmp.SaltAllocator'
    $domain = [System.AppDomain]::CurrentDomain
    $allocator = $domain.GetData($name)
    if ($null -eq $allocator) {
        [System.Threading.Monitor]::Enter($domain)
        try {
            $allocator = $domain.GetData($name)
            if ($null -eq $allocator) {
                $seed = [byte[]]::new(8)
                $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
                try {
                    $rng.GetBytes($seed)
                }
                finally {
                    $rng.Dispose()
                }
                $allocator = [uint64[]]@([BitConverter]::ToUInt64($seed, 0))
                $domain.SetData($name, $allocator)
            }
        }
        finally {
            [System.Threading.Monitor]::Exit($domain)
        }
    }
    return , $allocator
}

function New-SnmpPrivacySalt {
    # Returns the next 8-octet salt (big-endian counter value) and advances the counter, wrapping
    # at 2^64. -Allocator takes a one-element [uint64[]] so tests can supply deterministic state.
    param ($Allocator)

    if ($null -eq $Allocator) {
        $Allocator = Get-SnmpSaltAllocator
    }
    [System.Threading.Monitor]::Enter($Allocator)
    try {
        [uint64]$value = $Allocator[0]
        $Allocator[0] = if ($value -eq [uint64]::MaxValue) { [uint64]0 } else { [uint64]($value + 1) }
    }
    finally {
        [System.Threading.Monitor]::Exit($Allocator)
    }
    return , (Join-SnmpBytes (ConvertTo-SnmpUInt32Bytes ($value -shr 32)) (ConvertTo-SnmpUInt32Bytes $value))
}

function Protect-SnmpScopedPdu {
    # DES (RFC 3414 §8.1.1.1) and AES (RFC 3826 §3.1.2.1). Both take their salt from the sender-side
    # allocator. For DES the RFC suggests the sender's boots plus a counter; this manager has no
    # persistent boots, so the whole 64-bit allocator value is the salt, which gives the same
    # uniqueness guarantee. The AES IV keeps the mandated authoritative boots/time layout.
    param ([hashtable]$Session, [byte[]]$Plain, [long]$Boots, [long]$Time, $Allocator)

    $spec = $script:SnmpPrivProtocols[$Session.PrivProtocol]
    $salt = New-SnmpPrivacySalt -Allocator $Allocator

    if ($spec.Cipher -eq 'DES') {
        $iv = [byte[]]::new(8)
        for ($i = 0; $i -lt 8; $i++) {
            $iv[$i] = $Session.PrivKey[8 + $i] -bxor $salt[$i]
        }
        $padded = $Plain
        if ($Plain.Length % 8 -ne 0) {
            $padded = [byte[]]::new($Plain.Length + (8 - $Plain.Length % 8))
            [Array]::Copy($Plain, $padded, $Plain.Length)
        }
        $desKey = Get-SnmpByteSlice $Session.PrivKey 0 8
        try {
            $cipher = Invoke-SnmpDesCbc -Key $desKey -Iv $iv -Data $padded
        }
        finally {
            Clear-SnmpBytes $desKey
            Clear-SnmpBytes $iv
        }
    } else {
        $iv = Join-SnmpBytes (ConvertTo-SnmpUInt32Bytes $Boots) (ConvertTo-SnmpUInt32Bytes $Time) $salt
        $cipher = Invoke-SnmpAesCfb -Key $Session.PrivKey -Iv $iv -Data $Plain
    }

    [PSCustomObject]@{
        Cipher = $cipher
        Salt   = $salt
    }
}

function Unprotect-SnmpScopedPdu {
    param ([hashtable]$Session, [byte[]]$Cipher, [byte[]]$Salt, [long]$Boots, [long]$Time)

    $spec = $script:SnmpPrivProtocols[$Session.PrivProtocol]
    if ($Salt.Length -ne 8) {
        throw 'SNMPv3 decryption failed: invalid privacy parameters.'
    }

    if ($spec.Cipher -eq 'DES') {
        if ($Cipher.Length % 8 -ne 0) {
            throw 'SNMPv3 decryption failed: DES ciphertext is not block aligned.'
        }
        $iv = [byte[]]::new(8)
        for ($i = 0; $i -lt 8; $i++) {
            $iv[$i] = $Session.PrivKey[8 + $i] -bxor $Salt[$i]
        }
        $desKey = Get-SnmpByteSlice $Session.PrivKey 0 8
        try {
            return , (Invoke-SnmpDesCbc -Key $desKey -Iv $iv -Data $Cipher -Decrypt)
        }
        finally {
            Clear-SnmpBytes $desKey
            Clear-SnmpBytes $iv
        }
    }

    $iv = Join-SnmpBytes (ConvertTo-SnmpUInt32Bytes $Boots) (ConvertTo-SnmpUInt32Bytes $Time) $Salt
    return , (Invoke-SnmpAesCfb -Key $Session.PrivKey -Iv $iv -Data $Cipher -Decrypt)
}

function Get-SnmpEngineTime {
    param ([hashtable]$Session)

    return [long]($Session.EngineTime + [Math]::Floor($Session.Clock.Elapsed.TotalSeconds - $Session.EngineTimeSyncedAt))
}

function ConvertTo-SnmpV3Message {
    param (
        [hashtable]$Session,
        [int]$MsgId,
        [byte[]]$Pdu,
        [string]$SecurityLevel,
        [bool]$Reportable = $true,
        [switch]$Discovery,
        [string]$UserName
    )

    if (-not $SecurityLevel) {
        $SecurityLevel = $Session.SecurityLevel
    }
    if (-not $PSBoundParameters.ContainsKey('UserName')) {
        $UserName = $Session.UserName
    }

    if ($Discovery) {
        # Discovery is unauthenticated plaintext: it carries no user and no context name.
        $engineId = [byte[]]::new(0)
        $boots = 0
        $time = 0
        $UserName = ''
        $context = ''
        $SecurityLevel = 'NoAuthNoPriv'
    } else {
        $engineId = $Session.EngineId
        $boots = $Session.EngineBoots
        $time = Get-SnmpEngineTime -Session $Session
        $context = $Session.Context ?? ''
    }

    $useAuth = $SecurityLevel -ne 'NoAuthNoPriv'
    $usePriv = $SecurityLevel -eq 'AuthPriv'
    $flags = 0
    if ($useAuth) { $flags = $flags -bor 0x01 }
    if ($usePriv) { $flags = $flags -bor 0x02 }
    if ($Reportable) { $flags = $flags -bor 0x04 }

    $scoped = ConvertTo-SnmpBerTlv -Tag 0x30 -Content (Join-SnmpBytes `
        (ConvertTo-SnmpBerOctetStringTlv -Value $engineId) `
        (ConvertTo-SnmpBerOctetStringTlv -Value $context) `
        $Pdu)

    $privParams = [byte[]]::new(0)
    if ($usePriv) {
        $protected = Protect-SnmpScopedPdu -Session $Session -Plain $scoped -Boots $boots -Time $time
        $msgData = ConvertTo-SnmpBerOctetStringTlv -Value $protected.Cipher
        $privParams = $protected.Salt
    } else {
        $msgData = $scoped
    }

    $authSpec = $script:SnmpAuthProtocols[$Session.AuthProtocol ?? 'SHA']
    $macLength = if ($useAuth) { $authSpec.MacLength } else { 0 }
    $authField = ConvertTo-SnmpBerOctetStringTlv -Value ([byte[]]::new($macLength))
    $beforeAuth = Join-SnmpBytes `
        (ConvertTo-SnmpBerOctetStringTlv -Value $engineId) `
        (ConvertTo-SnmpBerIntegerTlv -Value $boots) `
        (ConvertTo-SnmpBerIntegerTlv -Value $time) `
        (ConvertTo-SnmpBerOctetStringTlv -Value $UserName)
    $usmContent = Join-SnmpBytes $beforeAuth $authField (ConvertTo-SnmpBerOctetStringTlv -Value $privParams)
    $usm = ConvertTo-SnmpBerTlv -Tag 0x30 -Content $usmContent
    $securityParams = ConvertTo-SnmpBerOctetStringTlv -Value $usm

    $globalData = ConvertTo-SnmpBerTlv -Tag 0x30 -Content (Join-SnmpBytes `
        (ConvertTo-SnmpBerIntegerTlv -Value $MsgId) `
        (ConvertTo-SnmpBerIntegerTlv -Value 65507) `
        (ConvertTo-SnmpBerOctetStringTlv -Value ([byte[]]@([byte]$flags))) `
        (ConvertTo-SnmpBerIntegerTlv -Value 3))

    $message = ConvertTo-SnmpBerTlv -Tag 0x30 -Content (Join-SnmpBytes `
        (ConvertTo-SnmpBerIntegerTlv -Value 3) $globalData $securityParams $msgData)

    if ($useAuth) {
        # Locate the zeroed msgAuthenticationParameters by walking back from the end of the message.
        $offset = $message.Length - $msgData.Length - $securityParams.Length +
            ($securityParams.Length - $usm.Length) +
            ($usm.Length - $usmContent.Length) +
            $beforeAuth.Length +
            ($authField.Length - $macLength)
        $mac = Get-SnmpHmac -HashName $authSpec.Hash -Key $Session.AuthKey -Data $message -Length $macLength
        [Array]::Copy($mac, 0, $message, $offset, $macLength)
    }

    return , $message
}

function Test-SnmpV3Mac {
    # True when the message's msgAuthenticationParameters is the expected HMAC under the session's
    # localized authentication key.
    param ([hashtable]$Session, [byte[]]$Data, $Message)

    if ($null -eq $Session.AuthKey -or $null -eq $Session.AuthProtocol) {
        return $false
    }
    $authSpec = $script:SnmpAuthProtocols[$Session.AuthProtocol]
    if ($Message.AuthParams.Length -ne $authSpec.MacLength) {
        return $false
    }
    $copy = [byte[]]$Data.Clone()
    [Array]::Clear($copy, $Message.AuthOffset, $Message.AuthParams.Length)
    $expected = Get-SnmpHmac -HashName $authSpec.Hash -Key $Session.AuthKey -Data $copy -Length $authSpec.MacLength
    return Test-SnmpBytesEqual $expected $Message.AuthParams
}

function Get-SnmpV3DecryptedScopedPdu {
    param ([hashtable]$Session, $Message, [switch]$HeaderOnly)

    if ($null -eq $Session.PrivKey) {
        throw 'Received an encrypted SNMPv3 message but no privacy key is configured.'
    }
    if ($null -eq $Message.EncryptedPdu) {
        throw 'SNMPv3 message is flagged as encrypted but carries a plaintext PDU.'
    }
    $plain = Unprotect-SnmpScopedPdu -Session $Session -Cipher $Message.EncryptedPdu -Salt $Message.PrivParams -Boots $Message.EngineBoots -Time $Message.EngineTime
    $padding = if ($script:SnmpPrivProtocols[$Session.PrivProtocol].Cipher -eq 'DES') { 7 } else { 0 }
    return ConvertFrom-SnmpScopedPdu -Data $plain -Offset 0 -Limit $plain.Length -Padding $padding -HeaderOnly:$HeaderOnly
}

function Resolve-SnmpV3Message {
    # Verifies the MAC (when flagged) before decrypting (when flagged) and returns the scoped PDU.
    # The loopback test agent uses this for incoming requests; the client applies its stricter
    # response rules in Read-SnmpExchangeReply.
    param ([hashtable]$Session, [byte[]]$Data, $Message, [switch]$HeaderOnly)

    $auth = ($Message.Flags -band 0x01) -ne 0
    $priv = ($Message.Flags -band 0x02) -ne 0
    if ($priv -and -not $auth) {
        throw 'SNMPv3 message requests privacy without authentication.'
    }
    if ($auth -and -not (Test-SnmpV3Mac -Session $Session -Data $Data -Message $Message)) {
        throw 'SNMPv3 authentication failed: message digest mismatch.'
    }
    if ($priv) {
        return Get-SnmpV3DecryptedScopedPdu -Session $Session -Message $Message -HeaderOnly:$HeaderOnly
    }
    if ($null -eq $Message.ScopedPdu) {
        throw 'SNMPv3 message is encrypted but privacy is not configured.'
    }
    if ($HeaderOnly) {
        return $Message.ScopedPdu
    }
    $scoped = $Message.ScopedPdu
    [PSCustomObject]@{
        ContextEngineId  = $scoped.ContextEngineId
        ContextName      = $scoped.ContextName
        ContextNameBytes = $scoped.ContextNameBytes
        Pdu              = Complete-SnmpPdu $scoped.Pdu
    }
}

function Test-SnmpV3ClockAdvance {
    param ([hashtable]$Session, [long]$Boots, [long]$Time)

    return (-not $Session.TimeTrusted -or $Boots -gt $Session.EngineBoots -or
        ($Boots -eq $Session.EngineBoots -and $Time -gt $Session.LatestReceivedEngineTime))
}

function Test-SnmpV3Timeliness {
    # RFC 3414 §3.2 step 7(b) applies the window after advancing to a newer authenticated
    # engine time. Evaluate that advance here and commit it only after validating the PDU.
    param ([hashtable]$Session, [long]$Boots, [long]$Time)

    if ($Boots -ge 2147483647 -or ($Session.TimeTrusted -and $Boots -lt $Session.EngineBoots)) {
        return $false
    }
    if (Test-SnmpV3ClockAdvance -Session $Session -Boots $Boots -Time $Time) {
        return $true
    }
    return ($Time -ge (Get-SnmpEngineTime -Session $Session) - 150)
}

function Update-SnmpV3Clock {
    # A newer received time can correct a running estimate that has moved too far ahead.
    param ([hashtable]$Session, [long]$Boots, [long]$Time, [switch]$Resynchronize)

    $advance = Test-SnmpV3ClockAdvance -Session $Session -Boots $Boots -Time $Time
    # Ordinary time updates within one authenticated boot do not supersede pending attempts.
    if ($Resynchronize -or ($advance -and (-not $Session.TimeTrusted -or $Boots -ne $Session.EngineBoots))) {
        $Session.ClockVersion++
    }
    if ($advance) {
        $Session.EngineBoots = $Boots
        $Session.EngineTime = $Time
        $Session.LatestReceivedEngineTime = $Time
        $Session.EngineTimeSyncedAt = $Session.Clock.Elapsed.TotalSeconds
        $Session.TimeTrusted = $true
    }
}

function Set-SnmpV3Engine {
    # Adopts an engine ID with a provisional boots/time estimate (trusted only once an
    # authenticated message confirms it; see Update-SnmpV3Clock). When the engine ID changes the
    # old localized keys are wiped and new ones derived from the master keys.
    param ([hashtable]$Session, [byte[]]$EngineId, [long]$Boots, [long]$Time)

    $changed = $null -eq $Session.EngineId -or -not (Test-SnmpBytesEqual $Session.EngineId $EngineId)

    $Session.EngineId = $EngineId
    $Session.EngineBoots = $Boots
    $Session.EngineTime = $Time
    $Session.LatestReceivedEngineTime = $null
    $Session.EngineTimeSyncedAt = $Session.Clock.Elapsed.TotalSeconds
    $Session.TimeTrusted = $false
    $Session.ClockVersion++

    if ($changed) {
        Clear-SnmpBytes $Session.AuthKey
        Clear-SnmpBytes $Session.PrivKey
        $Session.AuthKey = $null
        $Session.PrivKey = $null
        if ($EngineId.Length -gt 0 -and $Session.AuthMasterKey) {
            $hashName = $script:SnmpAuthProtocols[$Session.AuthProtocol].Hash
            $Session.AuthKey = Get-SnmpLocalizedKey -HashName $hashName -Key $Session.AuthMasterKey -EngineId $EngineId
            if ($Session.PrivMasterKey) {
                $Session.PrivKey = Get-SnmpPrivacyKey -HashName $hashName -MasterKey $Session.PrivMasterKey -EngineId $EngineId -PrivProtocol $Session.PrivProtocol
            }
        }
    }
}

function ConvertTo-SnmpPasswordBytes {
    # Returns @{ Bytes (UTF-8, module-owned: clear after use); Characters } or $null for $null.
    # SecureString input is copied through a zeroed unmanaged buffer into a char array that is
    # cleared here, so no immutable plaintext string is created. Plain strings are the caller's.
    param ($Value)

    if ($null -eq $Value) {
        return $null
    }
    if ($Value -is [System.Management.Automation.PSCredential]) {
        $Value = $Value.Password
    }

    $chars = $null
    try {
        if ($Value -is [System.Security.SecureString]) {
            $chars = [char[]]::new($Value.Length)
            if ($Value.Length -gt 0) {
                $pointer = [System.Runtime.InteropServices.Marshal]::SecureStringToGlobalAllocUnicode($Value)
                try {
                    [System.Runtime.InteropServices.Marshal]::Copy($pointer, $chars, 0, $chars.Length)
                }
                finally {
                    [System.Runtime.InteropServices.Marshal]::ZeroFreeGlobalAllocUnicode($pointer)
                }
            }
        } else {
            $chars = ([string]$Value).ToCharArray()
        }

        # Count characters (Unicode scalar values), not UTF-16 units or UTF-8 bytes.
        $characters = 0
        foreach ($char in $chars) {
            if (-not [char]::IsLowSurrogate($char)) {
                $characters++
            }
        }
        [PSCustomObject]@{
            Bytes      = [System.Text.Encoding]::UTF8.GetBytes($chars)
            Characters = $characters
        }
    }
    finally {
        Clear-SnmpBytes $chars
    }
}

function Clear-SnmpSessionSecrets {
    param ([hashtable]$Session)

    foreach ($name in 'AuthMasterKey', 'PrivMasterKey', 'AuthKey', 'PrivKey', 'CommunityBytes') {
        Clear-SnmpBytes $Session[$name]
        $Session[$name] = $null
    }
    # The string is immutable. Release our reference after wiping the owned octets.
    $Session.Community = $null
}

function New-SnmpSession {
    # Builds a session after validating every security option against the requested version.
    # Validation runs before name resolution or socket creation, so an inconsistent or empty
    # credential can never fall back to a weaker protocol or reach the network.
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$ComputerName,
        [string]$Community = 'public',
        [string]$Version,
        [switch]$V1,
        [switch]$V2c,
        [switch]$V3,
        [string]$UserName,
        [string]$AuthProtocol,
        $AuthPassword,
        [string]$PrivProtocol,
        $PrivPassword,
        [string]$Context = '',
        [int]$Port = 161,
        [int]$TimeoutMs = 2000,
        [int]$Retries = 2
    )

    $bound = $PSBoundParameters

    $switches = @()
    if ($V1) { $switches += '1' }
    if ($V2c) { $switches += '2c' }
    if ($V3) { $switches += '3' }
    if ($switches.Count -gt 1) {
        throw 'Specify only one of -V1, -V2c, or -V3.'
    }
    if ($Version -eq '2') {
        $Version = '2c'
    }
    if ($switches.Count -eq 1) {
        if ($Version -and $Version -ne $switches[0]) {
            throw "-Version $Version conflicts with -V$($switches[0])."
        }
        $Version = $switches[0]
    }

    # SNMPv3-only options: an explicit empty context is harmless and ignored.
    $usmOptions = @('UserName', 'AuthProtocol', 'AuthPassword', 'PrivProtocol', 'PrivPassword', 'Context') |
        Where-Object { $bound.ContainsKey($_) -and -not ($_ -eq 'Context' -and [string]::IsNullOrEmpty($Context)) }
    $usmList = (@($usmOptions) | ForEach-Object { "-$_" }) -join ', '

    if ($Version -in '1', '2c' -and @($usmOptions).Count -gt 0) {
        throw "$usmList are SNMPv3 options and cannot be used with SNMP v$Version. Remove them, or use -V3."
    }
    if (@($usmOptions | Where-Object { $_ -ne 'UserName' }).Count -gt 0 -and -not $bound.ContainsKey('UserName')) {
        throw "-UserName is required with $usmList."
    }
    if ($bound.ContainsKey('UserName') -and [string]::IsNullOrEmpty($UserName)) {
        throw '-UserName cannot be empty.'
    }
    if (-not $Version) {
        $Version = if ($bound.ContainsKey('UserName')) { '3' } else { '2c' }
    }
    if ($Version -eq '3') {
        if (-not $bound.ContainsKey('UserName')) {
            throw 'SNMPv3 requires -UserName.'
        }
        if ($bound.ContainsKey('Community')) {
            throw '-Community applies to SNMP v1/v2c; SNMPv3 authenticates with -UserName and its passwords.'
        }
        if ([System.Text.Encoding]::UTF8.GetByteCount($UserName) -gt 32) {
            throw '-UserName must be at most 32 octets (UTF-8).'
        }
    }

    $versionNumber = switch ($Version) {
        '1' { 0 }
        '2c' { 1 }
        '3' { 3 }
        default { throw "Unsupported SNMP version '$Version'." }
    }

    $session = @{
        ComputerName   = $ComputerName
        Version        = $versionNumber
        VersionLabel   = @{ 0 = 'v1'; 1 = 'v2c'; 3 = 'v3' }[$versionNumber]
        Community      = $Community
        CommunityBytes = [System.Text.Encoding]::UTF8.GetBytes($Community)
        Context        = $Context
        ContextBytes   = [System.Text.Encoding]::UTF8.GetBytes($Context)
        TimeoutMs      = $TimeoutMs
        Retries        = $Retries
        Window         = 8
        MaxVarbinds    = 24
        MaxRepetitions = 25
        # Individual column and cumulative inventory limits.
        WalkLimits      = @{ Seconds = 60; Rows = 50000; Bytes = 16MB }
        InventoryLimits = @{ Seconds = 60; Rows = 100000; Bytes = 32MB }
        NextId         = [System.Random]::new().Next(1, 0x3FFFFFFF)
        Clock          = [System.Diagnostics.Stopwatch]::StartNew()
        Socket         = $null
    }

    $authSecret = $null
    $privSecret = $null
    try {
        if ($versionNumber -eq 3) {
            $session.CommunityBytes = $null
            $session.Community = $null
            foreach ($name in 'AuthPassword', 'PrivPassword') {
                if (-not $bound.ContainsKey($name)) { continue }
                $secret = ConvertTo-SnmpPasswordBytes $bound[$name]
                if ($null -eq $secret -or $secret.Characters -eq 0) {
                    if ($null -ne $secret) { Clear-SnmpBytes $secret.Bytes }
                    throw "-$name was supplied but is empty. Omit it to use a lower security level deliberately."
                }
                if ($secret.Characters -lt 8) {
                    Clear-SnmpBytes $secret.Bytes
                    throw "-$name must be at least 8 characters (RFC 3414)."
                }
                if ($name -eq 'AuthPassword') { $authSecret = $secret } else { $privSecret = $secret }
            }
            if ($privSecret -and -not $authSecret) {
                throw 'SNMPv3 privacy (-PrivPassword) requires authentication (-AuthPassword).'
            }
            if ($bound.ContainsKey('AuthProtocol') -and -not $authSecret) {
                throw '-AuthProtocol was given without -AuthPassword.'
            }
            if ($bound.ContainsKey('PrivProtocol') -and -not $privSecret) {
                throw '-PrivProtocol was given without -PrivPassword.'
            }

            $session.UserName = $UserName
            $session.UserNameBytes = [System.Text.Encoding]::UTF8.GetBytes($UserName)
            $session.SecurityLevel = 'NoAuthNoPriv'
            $session.EngineId = $null
            $session.EngineBoots = 0
            $session.EngineTime = 0
            $session.LatestReceivedEngineTime = $null
            $session.EngineTimeSyncedAt = 0.0
            $session.TimeTrusted = $false
            $session.ClockVersion = 0
            $session.RediscoveryAttempted = $false

            if ($authSecret) {
                # [string] parameters default to '' rather than $null, so ?? would never apply here.
                $authName = $(if ($AuthProtocol) { $AuthProtocol } else { 'SHA' }).ToUpperInvariant() -replace '^SHA1$', 'SHA'
                if (-not $script:SnmpAuthProtocols.ContainsKey($authName)) {
                    throw "Unsupported SNMPv3 auth protocol '$AuthProtocol'."
                }
                $session.AuthProtocol = $authName
                $session.AuthMasterKey = ConvertTo-SnmpUsmKey -HashName $script:SnmpAuthProtocols[$authName].Hash -Password $authSecret.Bytes
                $session.SecurityLevel = 'AuthNoPriv'
            }
            if ($privSecret) {
                $privName = $(if ($PrivProtocol) { $PrivProtocol } else { 'AES' }).ToUpperInvariant() -replace '^AES128$', 'AES'
                if (-not $script:SnmpPrivProtocols.ContainsKey($privName)) {
                    throw "Unsupported SNMPv3 privacy protocol '$PrivProtocol'."
                }
                $session.PrivProtocol = $privName
                $session.PrivMasterKey = ConvertTo-SnmpUsmKey -HashName $script:SnmpAuthProtocols[$session.AuthProtocol].Hash -Password $privSecret.Bytes
                $session.SecurityLevel = 'AuthPriv'
            }
            $session.VersionLabel = "v3 $($session.SecurityLevel)"
        }

        $address = $null
        if (-not [System.Net.IPAddress]::TryParse($ComputerName, [ref]$address)) {
            $candidates = @([System.Net.Dns]::GetHostAddresses($ComputerName))
            $address = ($candidates | Where-Object AddressFamily -eq ([System.Net.Sockets.AddressFamily]::InterNetwork) | Select-Object -First 1) ?? $candidates[0]
            if ($null -eq $address) {
                throw "Could not resolve '$ComputerName'."
            }
        }
        $session.Endpoint = [System.Net.IPEndPoint]::new($address, $Port)

        # A connected socket only receives datagrams from the agent's address and port; the
        # receive path checks the sender again in case the platform does not filter.
        $socket = [System.Net.Sockets.UdpClient]::new($address.AddressFamily)
        $session.Socket = $socket
        if ($IsWindows) {
            # Stop ICMP port-unreachable from surfacing as ConnectionReset on later receives (SIO_UDP_CONNRESET).
            try {
                [void]$socket.Client.IOControl(-1744830452, [byte[]]@(0, 0, 0, 0), $null)
            }
            catch {
            }
        }
        $socket.Connect($session.Endpoint)
        return $session
    }
    catch {
        Clear-SnmpSessionSecrets $session
        if ($null -ne $session.Socket) {
            $session.Socket.Dispose()
            $session.Socket = $null
        }
        throw
    }
    finally {
        foreach ($secret in $authSecret, $privSecret) {
            if ($null -ne $secret) { Clear-SnmpBytes $secret.Bytes }
        }
    }
}

function Close-SnmpSession {
    # Disposes the socket and wipes the session's key and community buffers.
    param ([hashtable]$Session)

    if ($null -eq $Session) {
        return
    }
    if ($null -ne $Session.Socket) {
        $Session.Socket.Dispose()
        $Session.Socket = $null
    }
    Clear-SnmpSessionSecrets $Session
}

function New-SnmpRequestId {
    param ([hashtable]$Session)

    $Session.NextId = if ($Session.NextId -ge 0x7FFFFFF0) { 1 } else { $Session.NextId + 1 }
    return [int]$Session.NextId
}

function Send-SnmpDatagram {
    param ([hashtable]$Session, [byte[]]$Bytes)

    # The socket is connected to the agent, so the endpoint-less overload is used. On Linux an ICMP
    # port-unreachable for an earlier datagram is reported by the next send as ConnectionRefused
    # (Windows has this switched off with SIO_UDP_CONNRESET). That reports the earlier datagram, so
    # send again; if the port keeps refusing, drop the datagram and let the request time out with
    # the usual message rather than surfacing a raw socket error.
    for ($attempt = 0; $attempt -lt 2; $attempt++) {
        try {
            [void]$Session.Socket.Send($Bytes, $Bytes.Length)
            return
        }
        catch [System.Net.Sockets.SocketException] {
            $code = $_.Exception.SocketErrorCode
            if ($code -ne [System.Net.Sockets.SocketError]::ConnectionRefused -and $code -ne [System.Net.Sockets.SocketError]::ConnectionReset) {
                throw
            }
            Write-Verbose "The agent at $($Session.Endpoint) refused an earlier datagram (ICMP port unreachable)."
        }
    }
}

function Receive-SnmpDatagram {
    # Returns the next datagram from the session's agent (address and port), or $null at the
    # deadline. Datagrams from anywhere else are discarded unread.
    param ([hashtable]$Session, [long]$TimeoutMs)

    $deadline = $Session.Clock.ElapsedMilliseconds + [Math]::Max(0, $TimeoutMs)
    $anyAddress = if ($Session.Endpoint.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
        [System.Net.IPAddress]::IPv6Any
    } else {
        [System.Net.IPAddress]::Any
    }

    while ($true) {
        $remaining = [Math]::Max(0, $deadline - $Session.Clock.ElapsedMilliseconds)
        if (-not $Session.Socket.Client.Poll([int]($remaining * 1000), [System.Net.Sockets.SelectMode]::SelectRead)) {
            return $null
        }
        try {
            $remote = [System.Net.IPEndPoint]::new($anyAddress, 0)
            $bytes = $Session.Socket.Receive([ref]$remote)
        }
        catch [System.Net.Sockets.SocketException] {
            # ICMP errors (port unreachable) surface here on some platforms; keep waiting.
            if ($remaining -le 0) {
                return $null
            }
            continue
        }
        if ($remote.Port -eq $Session.Endpoint.Port -and $remote.Address.Equals($Session.Endpoint.Address)) {
            return , $bytes
        }
        Write-Verbose "Ignoring a datagram from $remote (expected $($Session.Endpoint))."
        if ($remaining -le 0) {
            return $null
        }
    }
}

function ConvertTo-SnmpRequestMessage {
    # Encodes one attempt of a request. For v3 the outer msgID ($MsgId) is fresh per attempt while
    # the PDU request-id ($RequestId) stays the same for the logical request.
    param ([hashtable]$Session, $Request, [int]$RequestId, [int]$MsgId)

    $errorStatus = 0
    $errorIndex = 0
    if ($Request.PduType -eq $script:SnmpPduTypes.GetBulk) {
        $errorStatus = $Request.NonRepeaters ?? 0
        $errorIndex = $Request.MaxRepetitions ?? $Session.MaxRepetitions
    }
    # Polls repeat the same OID batches, so cache their encoded varbind lists; only the
    # request ID (and, for v3, the security wrapper) changes between polls.
    if ($null -eq $Session.VarbindCache) {
        $Session.VarbindCache = @{}
    }
    $cacheKey = @($Request.Oids) -join ' '
    $varbindList = $Session.VarbindCache[$cacheKey]
    if ($null -eq $varbindList) {
        if ($Session.VarbindCache.Count -ge 512) {
            $Session.VarbindCache.Clear()
        }
        $varbindList = ConvertTo-SnmpVarbindListTlv -Varbinds @($Request.Oids)
        $Session.VarbindCache[$cacheKey] = $varbindList
    }
    $pdu = ConvertTo-SnmpPduBytes -PduType $Request.PduType -RequestId $RequestId -ErrorStatus $errorStatus -ErrorIndex $errorIndex -VarbindList $varbindList

    if ($Session.Version -eq 3) {
        return , (ConvertTo-SnmpV3Message -Session $Session -MsgId $MsgId -Pdu $pdu)
    }
    return , (ConvertTo-SnmpCommunityMessage -Version $Session.Version -Community $Session.Community -Pdu $pdu)
}

function Get-SnmpReportMessage {
    param ([hashtable]$Session, [string]$Report)

    $target = $Session.ComputerName
    switch ($Report) {
        'unknownUserNames' { return "SNMPv3 user '$($Session.UserName)' is not known to $target." }
        'wrongDigests' { return "SNMPv3 authentication failed on $target (wrong auth password or auth protocol)." }
        'decryptionErrors' { return "SNMPv3 decryption failed on $target (wrong privacy password or privacy protocol)." }
        'unsupportedSecLevels' { return "$target does not allow security level $($Session.SecurityLevel) for user '$($Session.UserName)'." }
        'unknownEngineIDs' { return "$target reported an unknown SNMPv3 engine ID (the agent's engine may have changed)." }
        'notInTimeWindows' { return "$target reported the request as outside its SNMPv3 time window." }
    }
    return "SNMP agent $target returned report $Report."
}

$script:SnmpNewSessionAdvice = ' Start a new session to verify the agent engine.'

function Get-SnmpTimeoutMessage {
    param ([hashtable]$Session, [hashtable]$Entry)

    $target = "$($Session.ComputerName):$($Session.Endpoint.Port)"
    $advice = ''
    if ($Session.Version -eq 3 -and $Session.SecurityLevel -ne 'NoAuthNoPriv' -and $null -ne $Session.EngineId -and
        (-not $Session.TimeTrusted -or $Entry.Hint -eq 'unknownEngineIDs')) {
        $advice = $script:SnmpNewSessionAdvice
    }
    if ($Entry.Hint) {
        $detail = Get-SnmpReportMessage -Session $Session -Report $Entry.Hint
        return "$detail No authenticated reply from $target after $($Entry.Attempts) attempts; the agent's report was not authenticated.$advice"
    }
    return "No SNMP response from $target after $($Entry.Attempts) attempts (check reachability, version, and credentials).$advice"
}

function Test-SnmpResponseShape {
    # Does a Response-PDU carry the bindings its request allows (RFC 3416 §4.2)? A successful GET
    # must return exactly the requested OIDs in order; GetNext one binding per name; GetBulk no
    # more than non-repeaters + max-repetitions * repeaters. Error responses only need an
    # error-index that points into the request.
    param ($Request, $Pdu)

    $requested = @($Request.Oids)
    if ($Pdu.ErrorStatus -lt 0 -or $Pdu.ErrorStatus -ge $script:SnmpErrorNames.Count) {
        return $false
    }
    if ($Pdu.ErrorStatus -ne 0) {
        return ($Pdu.ErrorIndex -ge 0 -and $Pdu.ErrorIndex -le $requested.Count)
    }

    $bindings = @($Pdu.Varbinds)
    switch ($Request.PduType) {
        0xA0 {
            if ($bindings.Count -ne $requested.Count) {
                return $false
            }
            for ($i = 0; $i -lt $requested.Count; $i++) {
                if ($bindings[$i].Oid -cne ([string]$requested[$i]).TrimStart('.')) {
                    return $false
                }
            }
            return $true
        }
        0xA1 {
            return $bindings.Count -eq $requested.Count
        }
        0xA5 {
            $nonRepeaters = [Math]::Min([Math]::Max(0, [int]($Request.NonRepeaters ?? 0)), $requested.Count)
            $repetitions = [Math]::Max(0, [int]($Request.MaxRepetitions ?? 0))
            return $bindings.Count -le ($nonRepeaters + $repetitions * ($requested.Count - $nonRepeaters))
        }
    }
    return $true
}

function Read-SnmpReportName {
    # Only the first OID is needed to classify a diagnostic. Bound the work before decoding it.
    param ($Header, [switch]$Discovery)

    if ($Header.VarbindsOffset -eq $Header.VarbindsEnd) {
        return 'an empty report'
    }
    $pair = Read-SnmpBerHeader -Data $Header.Source -Offset $Header.VarbindsOffset -Limit $Header.VarbindsEnd -Tag 0x30 -What 'report varbind'
    $pairEnd = $pair[1] + $pair[2]
    $oid = Read-SnmpBerHeader -Data $Header.Source -Offset $pair[1] -Limit $pairEnd -Tag 0x06 -What 'report OID'
    if ($oid[2] -gt 32) {
        return 'an unrecognized report'
    }
    $name = ConvertFrom-SnmpBerOid -Data $Header.Source -Start $oid[1] -Length $oid[2]
    if ($Discovery) {
        # A discovery Report carries one USM statistics counter. Validate its field without
        # constructing any varbind values from the unauthenticated PDU.
        $counter = Read-SnmpBerHeader -Data $Header.Source -Offset ($oid[1] + $oid[2]) -Limit $pairEnd -Tag 0x41 -What 'discovery counter'
        if ($pairEnd -ne $Header.VarbindsEnd -or $counter[1] + $counter[2] -ne $pairEnd -or
            $counter[2] -lt 1 -or $counter[2] -gt 5 -or
            ($counter[2] -eq 5 -and $Header.Source[$counter[1]] -ne 0)) {
            throw 'Malformed SNMPv3 discovery report counter.'
        }
    }
    return ($script:SnmpUsmReports[$name] ?? $name)
}

function Read-SnmpExchangeReply {
    <#
    Decides what one datagram from the agent means for the pending requests. Returns $null to
    ignore it (the request stays pending), or an object with Entry and Action:
      Complete  - Pdu answers the request
      Resend    - resend the request with a fresh msgID (authenticated time resync, or engine
                  rediscovery on a noAuthNoPriv session)
      Hint      - an unauthenticated Report; kept only to explain a later timeout
      Fail      - Message is an authoritative error

    Order of checks: correlate (community or msgID) -> authenticate (engine, user, MAC,
    freshness) -> decrypt -> PDU type, security level, identity, context, request-id -> decode
    varbinds -> binding shape. The first Report OID may be read for a timeout diagnostic.
    #>
    param ([hashtable]$Session, [byte[]]$Data, [hashtable]$Pending)

    $message = ConvertFrom-SnmpMessage -Data $Data -Envelope
    if ($message.Version -ne $Session.Version) {
        return $null
    }

    if ($Session.Version -ne 3) {
        if (-not (Test-SnmpBytesEqual $message.CommunityBytes $Session.CommunityBytes)) {
            return $null
        }
        $header = $message.Pdu
        $entry = $Pending[[int]$header.RequestId]
        # Reports are an SNMPv3 mechanism; only a Response answers a community request.
        if ($null -eq $entry -or $header.PduType -ne $script:SnmpPduTypes.Response) {
            return $null
        }
        $pdu = Complete-SnmpPdu $header
        if (-not (Test-SnmpResponseShape -Request $entry.Request -Pdu $pdu)) {
            return $null
        }
        return [PSCustomObject]@{ Entry = $entry; Action = 'Complete'; Pdu = $pdu }
    }

    $msgId = [int]$message.MsgId
    $entry = $Pending[$msgId]
    if ($null -eq $entry) {
        return $null
    }
    $auth = ($message.Flags -band 0x01) -ne 0
    $priv = ($message.Flags -band 0x02) -ne 0
    $currentAttempt = $msgId -eq [int]$entry.Key
    if ($priv -and -not $auth) {
        return $null
    }
    $sameEngine = $null -ne $Session.EngineId -and (Test-SnmpBytesEqual $message.EngineId $Session.EngineId)
    $sameUser = Test-SnmpBytesEqual $message.UserNameBytes $Session.UserNameBytes

    if ($auth) {
        if (-not ($sameEngine -and $sameUser)) {
            return $null
        }
        if (-not (Test-SnmpV3Mac -Session $Session -Data $Data -Message $message)) {
            return $null
        }
        $attemptClock = $Session.ClockVersion
        if ($null -ne $entry.AttemptClocks) {
            $attemptClock = $entry.AttemptClocks[$msgId]
        }
        $sameClock = $attemptClock -eq $Session.ClockVersion
        if (-not (Test-SnmpV3Timeliness -Session $Session -Boots $message.EngineBoots -Time $message.EngineTime)) {
            $header = $message.ScopedPdu.Pdu
            if ($sameClock -and -not $priv -and $header.PduType -eq $script:SnmpPduTypes.Report -and
                (Read-SnmpReportName $header) -eq 'notInTimeWindows') {
                $target = "$($Session.ComputerName):$($Session.Endpoint.Port)"
                return [PSCustomObject]@{
                    Entry = $entry
                    Action = 'Fail'
                    Message = "$target sent an authenticated SNMPv3 time-window Report outside the trusted window. Check the agent clock and engineBoots."
                }
            }
            Write-Verbose 'Ignoring an authenticated SNMPv3 message outside the time window.'
            return $null
        }
        $scoped = if ($priv) { Get-SnmpV3DecryptedScopedPdu -Session $Session -Message $message -HeaderOnly } else { $message.ScopedPdu }
    } else {
        $scoped = $message.ScopedPdu
    }
    if ($null -eq $scoped) {
        return $null
    }
    $header = $scoped.Pdu

    if ($header.PduType -eq $script:SnmpPduTypes.Report) {
        if (-not $auth -and -not $currentAttempt) {
            return $null
        }
        if (-not $auth -and $Session.SecurityLevel -ne 'NoAuthNoPriv') {
            return [PSCustomObject]@{ Entry = $entry; Action = 'Hint'; Hint = (Read-SnmpReportName $header) }
        }
        $bindings = @((Complete-SnmpPdu $header).Varbinds)
        $report = if ($bindings.Count -gt 0) { $script:SnmpUsmReports[$bindings[0].Oid] ?? $bindings[0].Oid } else { 'an empty report' }

        if ($auth) {
            # Authenticated for this engine and user (an authNoPriv Report may answer an authPriv
            # request), so it can be acted on.
            if ($report -eq 'notInTimeWindows') {
                # A late Report can also cover a pending request that has not used the correction.
                if ($null -ne $entry.AttemptClocks -and $entry.AttemptClocks[$entry.Key] -gt $attemptClock) {
                    return $null
                }
                if ($sameClock) {
                    Update-SnmpV3Clock -Session $Session -Boots $message.EngineBoots -Time $message.EngineTime -Resynchronize
                }
                return [PSCustomObject]@{ Entry = $entry; Action = 'Resend' }
            }
            return [PSCustomObject]@{ Entry = $entry; Action = 'Fail'; Message = (Get-SnmpReportMessage -Session $Session -Report $report) }
        }

        # noAuthNoPriv sessions have no authenticated engine to preserve.
        if ($report -eq 'unknownEngineIDs' -and $message.EngineId.Length -ge 5) {
            Set-SnmpV3Engine -Session $Session -EngineId $message.EngineId -Boots $message.EngineBoots -Time $message.EngineTime
            return [PSCustomObject]@{ Entry = $entry; Action = 'Resend' }
        }
        return [PSCustomObject]@{ Entry = $entry; Action = 'Fail'; Message = (Get-SnmpReportMessage -Session $Session -Report $report) }
    }

    if ($header.PduType -ne $script:SnmpPduTypes.Response) {
        return $null
    }
    $level = if ($priv) { 'AuthPriv' } elseif ($auth) { 'AuthNoPriv' } else { 'NoAuthNoPriv' }
    if ($level -ne $Session.SecurityLevel -or -not $sameEngine -or -not $sameUser) {
        return $null
    }
    if (-not (Test-SnmpBytesEqual $scoped.ContextEngineId $Session.EngineId) -or
        -not (Test-SnmpBytesEqual $scoped.ContextNameBytes $Session.ContextBytes)) {
        return $null
    }
    if ([int]$header.RequestId -ne [int]$entry.RequestId) {
        return $null
    }
    $pdu = Complete-SnmpPdu $header
    if (-not (Test-SnmpResponseShape -Request $entry.Request -Pdu $pdu)) {
        return $null
    }
    if ($auth) {
        Update-SnmpV3Clock -Session $Session -Boots $message.EngineBoots -Time $message.EngineTime
    }
    return [PSCustomObject]@{ Entry = $entry; Action = 'Complete'; Pdu = $pdu }
}

function Find-SnmpV3Engine {
    # RFC 3414 §4 discovery: an empty noAuthNoPriv request should draw a usmStatsUnknownEngineIDs
    # Report naming the agent's engine. Match any attempt ID sent in this discovery exchange.
    # The boots and time stay provisional until an authenticated reply.
    param ([hashtable]$Session, [hashtable]$Deadline)

    $sent = [System.Collections.Generic.HashSet[int]]::new()
    for ($attempt = 0; $attempt -le $Session.Retries; $attempt++) {
        if ($null -ne $Deadline -and $Session.Clock.ElapsedMilliseconds -ge $Deadline.AtMs) {
            throw $Deadline.Message
        }
        $id = New-SnmpRequestId -Session $Session
        [void]$sent.Add($id)
        $pdu = ConvertTo-SnmpPduBytes -PduType $script:SnmpPduTypes.Get -RequestId $id -Varbinds @()
        Send-SnmpDatagram -Session $Session -Bytes (ConvertTo-SnmpV3Message -Session $Session -MsgId $id -Pdu $pdu -Discovery)

        $attemptEndsAt = $Session.Clock.ElapsedMilliseconds + $Session.TimeoutMs
        if ($null -ne $Deadline) {
            $attemptEndsAt = [Math]::Min($attemptEndsAt, $Deadline.AtMs)
        }
        while ($Session.Clock.ElapsedMilliseconds -lt $attemptEndsAt) {
            $data = Receive-SnmpDatagram -Session $Session -TimeoutMs ($attemptEndsAt - $Session.Clock.ElapsedMilliseconds)
            if ($null -ne $Deadline -and $Session.Clock.ElapsedMilliseconds -ge $Deadline.AtMs) {
                throw $Deadline.Message
            }
            if ($null -eq $data) {
                break
            }
            try {
                $message = ConvertFrom-SnmpMessage -Data $data -Envelope
                if ($message.Version -ne 3 -or -not $sent.Contains([int]$message.MsgId) -or ($message.Flags -band 0x03) -ne 0 -or
                    $null -eq $message.ScopedPdu -or $message.ScopedPdu.Pdu.PduType -ne $script:SnmpPduTypes.Report -or
                    $message.EngineId.Length -lt 5) {
                    continue
                }
                if ((Read-SnmpReportName -Header $message.ScopedPdu.Pdu -Discovery) -eq 'unknownEngineIDs') {
                    return [PSCustomObject]@{ EngineId = $message.EngineId; Boots = $message.EngineBoots; Time = $message.EngineTime }
                }
            }
            catch {
                Write-Verbose "Ignoring SNMP datagram during engine discovery: $($_.Exception.Message)"
            }
        }
    }
    if ($null -ne $Deadline -and $Session.Clock.ElapsedMilliseconds -ge $Deadline.AtMs) {
        throw $Deadline.Message
    }
    throw [System.TimeoutException]::new("No SNMPv3 response from $($Session.ComputerName):$($Session.Endpoint.Port) (engine discovery timed out).")
}

function Initialize-SnmpV3Engine {
    param ([hashtable]$Session, [hashtable]$Deadline)

    $engine = Find-SnmpV3Engine -Session $Session -Deadline $Deadline
    Set-SnmpV3Engine -Session $Session -EngineId $engine.EngineId -Boots $engine.Boots -Time $engine.Time
}

function Invoke-SnmpExchange {
    param ([hashtable]$Session, [object[]]$Requests, [hashtable]$Deadline)

    if ($Session.Version -eq 3 -and $null -eq $Session.EngineId) {
        Initialize-SnmpV3Engine -Session $Session -Deadline $Deadline
    }

    try {
        return , (Invoke-SnmpExchangeCore -Session $Session -Requests $Requests -Deadline $Deadline)
    }
    catch [System.TimeoutException] {
        if ($Session.Version -ne 3 -or $Session.SecurityLevel -eq 'NoAuthNoPriv' -or $Session.TimeTrusted -or $Session.RediscoveryAttempted) {
            throw
        }
        $initialTimeout = $_
        $Session.RediscoveryAttempted = $true
        try {
            $engine = Find-SnmpV3Engine -Session $Session -Deadline $Deadline
        }
        catch [System.TimeoutException] {
            throw $initialTimeout
        }
        if (Test-SnmpBytesEqual $engine.EngineId $Session.EngineId) {
            throw $initialTimeout
        }

        # The candidate shares the socket and master keys. It owns only its localized keys.
        $candidate = $Session.Clone()
        $candidate.AuthKey = $null
        $candidate.PrivKey = $null
        try {
            Set-SnmpV3Engine -Session $candidate -EngineId $engine.EngineId -Boots $engine.Boots -Time $engine.Time
            try {
                $responses = Invoke-SnmpExchangeCore -Session $candidate -Requests $Requests -Deadline $Deadline
            }
            catch [System.TimeoutException] {
                $detail = $_.Exception.Message
                if (-not $detail.EndsWith($script:SnmpNewSessionAdvice, [StringComparison]::Ordinal)) {
                    throw [System.TimeoutException]::new($detail + $script:SnmpNewSessionAdvice, $_.Exception)
                }
                throw
            }
            if (-not $candidate.TimeTrusted) {
                throw $initialTimeout
            }
            Clear-SnmpBytes $Session.AuthKey
            Clear-SnmpBytes $Session.PrivKey
            foreach ($name in 'EngineId', 'EngineBoots', 'EngineTime', 'LatestReceivedEngineTime', 'EngineTimeSyncedAt',
                'TimeTrusted', 'ClockVersion', 'AuthKey', 'PrivKey') {
                $Session[$name] = $candidate[$name]
            }
            $candidate.AuthKey = $null
            $candidate.PrivKey = $null
            return , $responses
        }
        finally {
            # Retire the candidate's request IDs even when verification fails.
            $Session.NextId = $candidate.NextId
            Clear-SnmpBytes $candidate.AuthKey
            Clear-SnmpBytes $candidate.PrivKey
        }
    }
}

function Invoke-SnmpExchangeCore {
    # Pipeline up to $Session.Window requests with a fresh msgID per attempt. Each logical
    # request keeps its PDU request-id and accepts replies for all of its active attempt IDs.
    param ([hashtable]$Session, [object[]]$Requests, [hashtable]$Deadline)

    $count = $Requests.Count
    $results = [object[]]::new($count)
    $pending = @{}
    $active = [System.Collections.Generic.List[hashtable]]::new()
    $next = 0
    $completed = 0

    $send = {
        param ([hashtable]$Entry)
        if ($null -ne $Deadline -and $Session.Clock.ElapsedMilliseconds -ge $Deadline.AtMs) {
            throw $Deadline.Message
        }
        $msgId = if ($Session.Version -eq 3) { New-SnmpRequestId -Session $Session } else { $Entry.RequestId }
        $bytes = ConvertTo-SnmpRequestMessage -Session $Session -Request $Entry.Request -RequestId $Entry.RequestId -MsgId $msgId
        if (-not $pending.ContainsKey($msgId)) {
            $Entry.AttemptClocks[$msgId] = $Session.ClockVersion
            $pending[$msgId] = $Entry
        }
        $Entry.Key = $msgId
        $Entry.DeadlineMs = $Session.Clock.ElapsedMilliseconds + $Session.TimeoutMs
        Send-SnmpDatagram -Session $Session -Bytes $bytes
    }

    while ($completed -lt $count) {
        while ($active.Count -lt $Session.Window -and $next -lt $count) {
            $entry = @{
                Index      = $next
                Request    = $Requests[$next]
                RequestId  = New-SnmpRequestId -Session $Session
                Key        = $null
                AttemptClocks = @{}
                Attempts   = 1
                Reports    = 0
                Hint       = $null
                DeadlineMs = 0
            }
            $active.Add($entry)
            & $send $entry
            $next++
        }

        $nearest = [long](($active | ForEach-Object { $_.DeadlineMs } | Measure-Object -Minimum).Minimum)
        if ($null -ne $Deadline) {
            $nearest = [Math]::Min($nearest, $Deadline.AtMs)
        }
        $data = Receive-SnmpDatagram -Session $Session -TimeoutMs ($nearest - $Session.Clock.ElapsedMilliseconds)
        if ($null -ne $Deadline -and $Session.Clock.ElapsedMilliseconds -ge $Deadline.AtMs) {
            throw $Deadline.Message
        }
        if ($null -ne $data) {
            $reply = $null
            try {
                $reply = Read-SnmpExchangeReply -Session $Session -Data $data -Pending $pending
            }
            catch {
                Write-Verbose "Ignoring SNMP datagram: $($_.Exception.Message)"
            }

            if ($null -ne $reply) {
                $entry = $reply.Entry
                switch ($reply.Action) {
                    'Complete' {
                        $results[$entry.Index] = $reply.Pdu
                        foreach ($key in $entry.AttemptClocks.Keys) {
                            $pending.Remove($key)
                        }
                        [void]$active.Remove($entry)
                        $completed++
                    }
                    'Resend' {
                        $entry.Reports++
                        if ($entry.Reports -gt 3) {
                            throw "SNMPv3 agent $($Session.ComputerName) keeps rejecting requests (time window / engine ID never converged)."
                        }
                        & $send $entry
                    }
                    'Hint' {
                        $entry.Hint = $reply.Hint
                    }
                    'Fail' {
                        throw $reply.Message
                    }
                }
            }
        }

        $now = $Session.Clock.ElapsedMilliseconds
        foreach ($entry in @($active)) {
            if ($now -lt $entry.DeadlineMs) {
                continue
            }
            if ($entry.Attempts -gt $Session.Retries) {
                throw [System.TimeoutException]::new((Get-SnmpTimeoutMessage -Session $Session -Entry $entry))
            }
            $entry.Attempts++
            & $send $entry
        }
    }

    return , $results
}

function Get-SnmpErrorName {
    param ([int]$Status)

    if ($Status -ge 0 -and $Status -lt $script:SnmpErrorNames.Count) {
        return $script:SnmpErrorNames[$Status]
    }
    return "error $Status"
}

function Invoke-SnmpGet {
    # Fetches many OIDs, batching varbinds per request. Returns a hashtable of OID -> varbind.
    # Each successful batch has already been checked to contain exactly its requested OIDs.
    param ([hashtable]$Session, [string[]]$Oid, [hashtable]$Deadline)

    $results = @{}
    $queue = [System.Collections.Generic.List[object]]::new()
    $size = [Math]::Max(1, $Session.MaxVarbinds)
    for ($i = 0; $i -lt $Oid.Count; $i += $size) {
        $last = [Math]::Min($i + $size, $Oid.Count) - 1
        $queue.Add([string[]]@($Oid[$i..$last]))
    }

    while ($queue.Count -gt 0) {
        $batches = $queue.ToArray()
        $queue.Clear()
        $requests = foreach ($batch in $batches) {
            @{ PduType = $script:SnmpPduTypes.Get; Oids = $batch }
        }
        $responses = Invoke-SnmpExchange -Session $Session -Requests @($requests) -Deadline $Deadline

        for ($i = 0; $i -lt $batches.Count; $i++) {
            $batch = $batches[$i]
            $pdu = $responses[$i]
            switch ($pdu.ErrorStatus) {
                0 {
                    foreach ($varbind in $pdu.Varbinds) {
                        $results[$varbind.Oid] = $varbind
                    }
                }
                1 {
                    if ($batch.Count -le 1) {
                        throw "SNMP agent $($Session.ComputerName) reported tooBig for a single varbind."
                    }
                    $half = [int][Math]::Floor($batch.Count / 2)
                    $Session.MaxVarbinds = [Math]::Max(1, $half)
                    $queue.Add([string[]]@($batch[0..($half - 1)]))
                    $queue.Add([string[]]@($batch[$half..($batch.Count - 1)]))
                }
                2 {
                    # SNMPv1 fails the whole request for one missing OID; drop it and retry the rest.
                    $bad = $pdu.ErrorIndex - 1
                    if ($bad -lt 0 -or $bad -ge $batch.Count) {
                        throw "SNMP agent $($Session.ComputerName) returned noSuchName without a valid error index."
                    }
                    $results[$batch[$bad]] = [PSCustomObject]@{ Oid = $batch[$bad]; Type = 'NoSuchName'; Value = $null }
                    $rest = @(for ($j = 0; $j -lt $batch.Count; $j++) { if ($j -ne $bad) { $batch[$j] } })
                    if ($rest.Count -gt 0) {
                        $queue.Add([string[]]$rest)
                    }
                }
                default {
                    throw "SNMP agent $($Session.ComputerName) returned error '$(Get-SnmpErrorName $pdu.ErrorStatus)'."
                }
            }
        }
    }

    return $results
}

function ConvertTo-SnmpOidArcs {
    param ([string]$Oid)

    return , [uint64[]]($Oid.TrimStart('.').Split('.'))
}

function Compare-SnmpOid {
    # Numeric (not string) OID order: -1, 0 or 1.
    param ([uint64[]]$Left, [uint64[]]$Right)

    $shared = [Math]::Min($Left.Count, $Right.Count)
    for ($i = 0; $i -lt $shared; $i++) {
        if ($Left[$i] -lt $Right[$i]) { return -1 }
        if ($Left[$i] -gt $Right[$i]) { return 1 }
    }
    return $Left.Count.CompareTo($Right.Count)
}

function Invoke-SnmpWalk {
    # Check each column's limits and the shared inventory budget before retaining a page.
    param ([hashtable]$Session, [string]$RootOid, [string]$Name, [hashtable]$Budget)

    $root = $RootOid.TrimStart('.')
    $label = if ($Name) { "$Name ($root)" } else { $root }
    $rootArcs = ConvertTo-SnmpOidArcs $root
    $limits = $Session.WalkLimits ?? @{ Seconds = 60; Rows = 50000; Bytes = 16MB }
    $deadline = @{
        AtMs    = $Session.Clock.ElapsedMilliseconds + [long][Math]::Ceiling($limits.Seconds * 1000)
        Message = "SNMP walk of $label on $($Session.ComputerName) exceeded its $($limits.Seconds)-second limit; the table is incomplete."
    }
    if ($null -ne $Budget -and $Budget.Deadline.AtMs -le $deadline.AtMs) {
        $deadline = $Budget.Deadline
    }
    $results = [System.Collections.Generic.List[object]]::new()
    $retainedBytes = 0L
    $current = $root
    $lastArcs = $rootArcs

    while ($true) {
        $request = if ($Session.Version -eq 0) {
            @{ PduType = $script:SnmpPduTypes.GetNext; Oids = @($current) }
        } else {
            @{ PduType = $script:SnmpPduTypes.GetBulk; Oids = @($current); NonRepeaters = 0; MaxRepetitions = $Session.MaxRepetitions }
        }
        $pdu = (Invoke-SnmpExchange -Session $Session -Requests @($request) -Deadline $deadline)[0]

        if ($Session.Version -eq 0 -and $pdu.ErrorStatus -eq 2) {
            break
        }
        if ($pdu.ErrorStatus -eq 1 -and $Session.Version -ne 0 -and $Session.MaxRepetitions -gt 1) {
            $Session.MaxRepetitions = [Math]::Max(1, [int][Math]::Floor($Session.MaxRepetitions / 2))
            continue
        }
        if ($pdu.ErrorStatus -ne 0) {
            throw "SNMP agent $($Session.ComputerName) returned error '$(Get-SnmpErrorName $pdu.ErrorStatus)' walking $label."
        }
        if ($pdu.Varbinds.Count -eq 0) {
            throw "SNMP agent $($Session.ComputerName) returned an empty page walking $label; the table is incomplete."
        }

        $batch = [System.Collections.Generic.List[object]]::new()
        $batchBytes = 0L
        $finished = $false
        foreach ($varbind in $pdu.Varbinds) {
            if ($varbind.Type -in 'EndOfMibView', 'NoSuchObject', 'NoSuchInstance') {
                $finished = $true
                break
            }
            $arcs = ConvertTo-SnmpOidArcs $varbind.Oid
            $prefix = [uint64[]]($arcs[0..($rootArcs.Count - 1)])
            $inSubtree = $arcs.Count -gt $rootArcs.Count -and (Compare-SnmpOid $prefix $rootArcs) -eq 0
            if (-not $inSubtree) {
                $finished = $true
                break
            }
            if ((Compare-SnmpOid $arcs $lastArcs) -le 0) {
                throw "SNMP agent $($Session.ComputerName) returned $($varbind.Oid) out of order while walking $label; the table is incomplete."
            }
            $lastArcs = $arcs
            $valueBytes = if ($varbind.Value -is [byte[]]) { $varbind.Value.Length } else { 16 }
            $batchBytes += 2 * $varbind.Oid.Length + $valueBytes + 64
            $batch.Add($varbind)
        }

        # Report aggregate exhaustion even if this optional column also exceeded its own limit.
        if ($null -ne $Budget) {
            $rows = $Budget.Rows + $batch.Count
            $bytes = $Budget.Bytes + $batchBytes
            if ($rows -gt $Budget.Limits.Rows -or $bytes -gt $Budget.Limits.Bytes) {
                $Budget.Exhausted = $true
                $limit = if ($rows -gt $Budget.Limits.Rows) { "$($Budget.Limits.Rows)-row" } else { "$($Budget.Limits.Bytes)-byte" }
                throw "SNMP inventory on $($Session.ComputerName) exceeded its $limit limit walking $label; the inventory is incomplete."
            }
        }
        if ($results.Count + $batch.Count -gt $limits.Rows) {
            throw "SNMP walk of $label on $($Session.ComputerName) exceeded its $($limits.Rows)-row limit; the table is incomplete."
        }
        if ($retainedBytes + $batchBytes -gt $limits.Bytes) {
            throw "SNMP walk of $label on $($Session.ComputerName) exceeded its $($limits.Bytes)-byte limit; the table is incomplete."
        }
        if ($Session.Clock.ElapsedMilliseconds -ge $deadline.AtMs) {
            throw $deadline.Message
        }
        if ($null -ne $Budget) {
            $Budget.Rows = $rows
            $Budget.Bytes = $bytes
        }
        $results.AddRange($batch)
        $retainedBytes += $batchBytes
        if ($finished) {
            break
        }
        $current = $batch[$batch.Count - 1].Oid
    }

    return , $results.ToArray()
}

$script:IfMib = @{
    SysDescr     = '1.3.6.1.2.1.1.1.0'
    SysUpTime    = '1.3.6.1.2.1.1.3.0'
    SysName      = '1.3.6.1.2.1.1.5.0'
    SysLocation  = '1.3.6.1.2.1.1.6.0'
    IfDescr      = '1.3.6.1.2.1.2.2.1.2'
    IfType       = '1.3.6.1.2.1.2.2.1.3'
    IfSpeed      = '1.3.6.1.2.1.2.2.1.5'
    IfAdmin      = '1.3.6.1.2.1.2.2.1.7'
    IfOper       = '1.3.6.1.2.1.2.2.1.8'
    InOctets     = '1.3.6.1.2.1.2.2.1.10'
    InDiscards   = '1.3.6.1.2.1.2.2.1.13'
    InErrors     = '1.3.6.1.2.1.2.2.1.14'
    OutOctets    = '1.3.6.1.2.1.2.2.1.16'
    OutDiscards  = '1.3.6.1.2.1.2.2.1.19'
    OutErrors    = '1.3.6.1.2.1.2.2.1.20'
    IfName       = '1.3.6.1.2.1.31.1.1.1.1'
    HCInOctets   = '1.3.6.1.2.1.31.1.1.1.6'
    HCOutOctets  = '1.3.6.1.2.1.31.1.1.1.10'
    IfHighSpeed  = '1.3.6.1.2.1.31.1.1.1.15'
    IfAlias      = '1.3.6.1.2.1.31.1.1.1.18'
    # HOST-RESOURCES-MIB
    HrProcessorLoad = '1.3.6.1.2.1.25.3.3.1.2'
    HrStorageType   = '1.3.6.1.2.1.25.2.3.1.2'
    HrStorageUnits  = '1.3.6.1.2.1.25.2.3.1.4'
    HrStorageSize   = '1.3.6.1.2.1.25.2.3.1.5'
    HrStorageUsed   = '1.3.6.1.2.1.25.2.3.1.6'
    HrStorageRam    = '1.3.6.1.2.1.25.2.1.2'
}

$script:IfStatusNames = @{
    1 = 'up'; 2 = 'down'; 3 = 'testing'; 4 = 'unknown'; 5 = 'dormant'; 6 = 'notPresent'; 7 = 'lowerLayerDown'
}

$script:IfTypeNames = @{
    1 = 'other'; 6 = 'ethernetCsmacd'; 23 = 'ppp'; 24 = 'softwareLoopback'; 53 = 'propVirtual'; 71 = 'ieee80211'
    117 = 'gigabitEthernet'; 131 = 'tunnel'; 135 = 'l2vlan'; 136 = 'l3ipvlan'; 161 = 'ieee8023adLag'; 209 = 'bridge'
}

$script:SnmpSessionParameterNames = @(
    'ComputerName', 'Community', 'Version', 'V1', 'V2c', 'V3', 'UserName', 'AuthProtocol', 'AuthPassword',
    'PrivProtocol', 'PrivPassword', 'Context', 'Port', 'TimeoutMs', 'Retries'
)

function Get-SnmpSessionParameter {
    param ([hashtable]$BoundParameters)

    $selected = @{}
    foreach ($name in $script:SnmpSessionParameterNames) {
        if ($BoundParameters.ContainsKey($name)) {
            $selected[$name] = $BoundParameters[$name]
        }
    }
    return $selected
}

function Get-SnmpTypedValue {
    # Returns a varbind's value only when it has the SMI type the MIB defines for the object and,
    # for numbers, lies within the given range. Anything else is $null and treated as unavailable.
    param ($Varbind, [string[]]$Type, $Minimum = $null, $Maximum = $null)

    if ($null -eq $Varbind -or $Varbind.Type -notin $Type) {
        return $null
    }
    $value = $Varbind.Value
    if ($null -ne $Minimum -and $value -lt $Minimum) {
        return $null
    }
    if ($null -ne $Maximum -and $value -gt $Maximum) {
        return $null
    }
    return , $value
}

function Get-SnmpColumn {
    # Walks a table column and returns a hashtable of index -> value, keeping only values with the
    # expected SMI type and range.
    param ([hashtable]$Session, [string]$ColumnOid, [string[]]$Type, $Minimum = $null, $Maximum = $null, [string]$Name, [hashtable]$Budget)

    $map = @{}
    foreach ($varbind in (Invoke-SnmpWalk -Session $Session -RootOid $ColumnOid -Name $Name -Budget $Budget)) {
        $index = 0
        $suffix = $varbind.Oid.Substring($ColumnOid.Length + 1)
        if (-not [int]::TryParse($suffix, [System.Globalization.NumberStyles]::None, [cultureinfo]::InvariantCulture, [ref]$index) -or $index -lt 1) {
            continue
        }
        $value = Get-SnmpTypedValue -Varbind $varbind -Type $Type -Minimum $Minimum -Maximum $Maximum
        if ($null -ne $value) {
            $map[$index] = $value
        }
    }
    return $map
}

function Get-SnmpHostResources {
    # HOST-RESOURCES-MIB: per-CPU load (hrProcessorLoad) and the RAM entry of hrStorageTable.
    # Returns $null when the agent exposes neither, so callers can simply skip CPU/memory.
    param ([hashtable]$Session, [hashtable]$Budget)

    $cpuIndexes = @()
    $ram = $null
    try {
        $loads = Get-SnmpColumn -Session $Session -ColumnOid $script:IfMib.HrProcessorLoad -Type Integer -Minimum 0 -Maximum 100 -Name 'hrProcessorLoad' -Budget $Budget
        $cpuIndexes = @($loads.Keys | Sort-Object)
        $storageTypes = Get-SnmpColumn -Session $Session -ColumnOid $script:IfMib.HrStorageType -Type ObjectIdentifier -Name 'hrStorageType' -Budget $Budget
        $ramIndex = @($storageTypes.Keys | Where-Object { $storageTypes[$_] -eq $script:IfMib.HrStorageRam } | Sort-Object | Select-Object -First 1)
        if ($ramIndex.Count -gt 0) {
            $i = $ramIndex[0]
            $values = Invoke-SnmpGet -Session $Session -Oid @("$($script:IfMib.HrStorageUnits).$i", "$($script:IfMib.HrStorageSize).$i") -Deadline $Budget.Deadline
            $units = Get-SnmpTypedValue $values["$($script:IfMib.HrStorageUnits).$i"] -Type Integer -Minimum 1
            $size = Get-SnmpTypedValue $values["$($script:IfMib.HrStorageSize).$i"] -Type Integer -Minimum 1
            if ($null -ne $units -and $null -ne $size) {
                $ram = [PSCustomObject]@{ Index = $i; Units = [double]$units; Size = [double]$size; TotalBytes = [double]$units * [double]$size }
            }
        }
    }
    catch {
        if ($null -ne $Budget -and ($Budget.Exhausted -or $Session.Clock.ElapsedMilliseconds -ge $Budget.Deadline.AtMs)) {
            throw
        }
        Write-Verbose "HOST-RESOURCES-MIB unavailable: $($_.Exception.Message)"
    }

    if ($cpuIndexes.Count -eq 0 -and $null -eq $ram) {
        return $null
    }
    [PSCustomObject]@{
        CpuIndexes = $cpuIndexes
        Ram        = $ram
    }
}

function Get-SnmpInterfaceInventory {
    param ([hashtable]$Session, [switch]$IncludeHostResources)

    $limits = $Session.InventoryLimits
    $budget = @{
        Limits = $limits
        Deadline = @{
            AtMs = $Session.Clock.ElapsedMilliseconds + [long][Math]::Ceiling($limits.Seconds * 1000)
            Message = "SNMP inventory on $($Session.ComputerName) exceeded its $($limits.Seconds)-second limit; the inventory is incomplete."
        }
        Rows = 0L
        Bytes = 0L
        Exhausted = $false
    }
    $system = Invoke-SnmpGet -Session $Session -Oid @($script:IfMib.SysDescr, $script:IfMib.SysUpTime, $script:IfMib.SysName, $script:IfMib.SysLocation) -Deadline $budget.Deadline

    $column = {
        param ([string]$Name, [string[]]$Type, $Minimum = $null, $Maximum = $null)
        Get-SnmpColumn -Session $Session -ColumnOid $script:IfMib[$Name] -Type $Type -Minimum $Minimum -Maximum $Maximum -Name $Name -Budget $budget
    }
    $descr = & $column IfDescr OctetString
    $type = & $column IfType Integer 1
    $speed = & $column IfSpeed Gauge32
    $admin = & $column IfAdmin Integer 1 3
    $oper = & $column IfOper Integer 1 7
    $name = & $column IfName OctetString
    $alias = & $column IfAlias OctetString
    $highSpeed = & $column IfHighSpeed Gauge32

    # Counter64 needs v2c or v3; prefer the 64-bit counters wherever the agent has them.
    $hcIn = if ($Session.Version -ne 0) { & $column HCInOctets Counter64 } else { @{} }
    $in32 = @{}
    $allIndexes = @($descr.Keys) + @($name.Keys) | Sort-Object -Unique
    if (@($allIndexes | Where-Object { -not $hcIn.ContainsKey($_) }).Count -gt 0) {
        $in32 = & $column InOctets Counter32
    }

    $interfaces = foreach ($index in $allIndexes) {
        if ($Session.Clock.ElapsedMilliseconds -ge $budget.Deadline.AtMs) {
            throw $budget.Deadline.Message
        }
        $highCapacity = $hcIn.ContainsKey($index)
        if (-not $highCapacity -and -not $in32.ContainsKey($index)) {
            continue
        }

        $description = ConvertTo-SnmpDisplayString $descr[$index]
        $ifName = ConvertTo-SnmpDisplayString $name[$index]
        $speedBps = if ($highSpeed[$index] -gt 0) {
            [double]$highSpeed[$index] * 1e6
        } elseif ($null -ne $speed[$index]) {
            [double]$speed[$index]
        } else {
            0.0
        }
        $typeNumber = [int]($type[$index] ?? 0)

        [PSCustomObject]@{
            Index        = [int]$index
            Name         = if ($ifName) { $ifName } elseif ($description) { $description } else { "if$index" }
            Description  = $description
            Alias        = ConvertTo-SnmpDisplayString $alias[$index]
            Type         = $script:IfTypeNames[$typeNumber] ?? [string]$typeNumber
            TypeId       = $typeNumber
            SpeedBps     = $speedBps
            AdminStatus  = [int]($admin[$index] ?? 0)
            OperStatus   = [int]($oper[$index] ?? 0)
            HighCapacity = $highCapacity
        }
    }

    $hostResources = if ($IncludeHostResources) { Get-SnmpHostResources -Session $Session -Budget $budget } else { $null }
    $inventory = [PSCustomObject]@{
        SysName       = ConvertTo-SnmpDisplayString (Get-SnmpTypedValue $system[$script:IfMib.SysName] -Type OctetString)
        SysDescr      = ConvertTo-SnmpDisplayString (Get-SnmpTypedValue $system[$script:IfMib.SysDescr] -Type OctetString)
        SysLocation   = ConvertTo-SnmpDisplayString (Get-SnmpTypedValue $system[$script:IfMib.SysLocation] -Type OctetString)
        SysUpTime     = Get-SnmpTypedValue $system[$script:IfMib.SysUpTime] -Type TimeTicks
        HostResources = $hostResources
        Interfaces    = @($interfaces)
    }
    if ($Session.Clock.ElapsedMilliseconds -ge $budget.Deadline.AtMs) {
        throw $budget.Deadline.Message
    }
    return $inventory
}

function Get-SnmpInterfaceSample {
    # One poll of the per-interface counters (plus sysUpTime and, when known, CPU and memory).
    # Every value is read with the SMI type and range its MIB defines; anything else is $null.
    param ([hashtable]$Session, [object[]]$Interfaces, $HostResources)

    $oids = [System.Collections.Generic.List[string]]::new()
    $oids.Add($script:IfMib.SysUpTime)
    if ($null -ne $HostResources) {
        foreach ($cpu in $HostResources.CpuIndexes) {
            $oids.Add("$($script:IfMib.HrProcessorLoad).$cpu")
        }
        if ($HostResources.Ram) {
            $oids.Add("$($script:IfMib.HrStorageUsed).$($HostResources.Ram.Index)")
        }
    }
    foreach ($interface in $Interfaces) {
        $i = $interface.Index
        if ($interface.HighCapacity) {
            $oids.Add("$($script:IfMib.HCInOctets).$i")
            $oids.Add("$($script:IfMib.HCOutOctets).$i")
        } else {
            $oids.Add("$($script:IfMib.InOctets).$i")
            $oids.Add("$($script:IfMib.OutOctets).$i")
        }
        $oids.Add("$($script:IfMib.InErrors).$i")
        $oids.Add("$($script:IfMib.OutErrors).$i")
        $oids.Add("$($script:IfMib.InDiscards).$i")
        $oids.Add("$($script:IfMib.OutDiscards).$i")
        $oids.Add("$($script:IfMib.IfOper).$i")
    }

    $values = Invoke-SnmpGet -Session $Session -Oid $oids.ToArray()
    $time = $Session.Clock.Elapsed.TotalSeconds

    $counters = @{}
    foreach ($interface in $Interfaces) {
        $i = $interface.Index
        if ($interface.HighCapacity) {
            $inValue = Get-SnmpTypedValue $values["$($script:IfMib.HCInOctets).$i"] -Type Counter64
            $outValue = Get-SnmpTypedValue $values["$($script:IfMib.HCOutOctets).$i"] -Type Counter64
        } else {
            $inValue = Get-SnmpTypedValue $values["$($script:IfMib.InOctets).$i"] -Type Counter32
            $outValue = Get-SnmpTypedValue $values["$($script:IfMib.OutOctets).$i"] -Type Counter32
        }
        $counters[$i] = [PSCustomObject]@{
            InOctets    = $inValue
            OutOctets   = $outValue
            InErrors    = Get-SnmpTypedValue $values["$($script:IfMib.InErrors).$i"] -Type Counter32
            OutErrors   = Get-SnmpTypedValue $values["$($script:IfMib.OutErrors).$i"] -Type Counter32
            InDiscards  = Get-SnmpTypedValue $values["$($script:IfMib.InDiscards).$i"] -Type Counter32
            OutDiscards = Get-SnmpTypedValue $values["$($script:IfMib.OutDiscards).$i"] -Type Counter32
            OperStatus  = Get-SnmpTypedValue $values["$($script:IfMib.IfOper).$i"] -Type Integer -Minimum 1 -Maximum 7
        }
    }

    $cpuLoads = $null
    $memUsedBytes = $null
    if ($null -ne $HostResources) {
        $cpuLoads = @(foreach ($cpu in $HostResources.CpuIndexes) {
            $load = Get-SnmpTypedValue $values["$($script:IfMib.HrProcessorLoad).$cpu"] -Type Integer -Minimum 0 -Maximum 100
            if ($null -ne $load) { [double]$load }
        })
        if ($HostResources.Ram) {
            $used = Get-SnmpTypedValue $values["$($script:IfMib.HrStorageUsed).$($HostResources.Ram.Index)"] -Type Integer -Minimum 0 -Maximum $HostResources.Ram.Size
            if ($null -ne $used) { $memUsedBytes = [double]$used * $HostResources.Ram.Units }
        }
    }

    [PSCustomObject]@{
        Time         = $time
        UpTime       = Get-SnmpTypedValue $values[$script:IfMib.SysUpTime] -Type TimeTicks
        CpuLoads     = $cpuLoads
        MemUsedBytes = $memUsedBytes
        Counters     = $counters
    }
}

function Get-SnmpCounterDelta {
    # Difference between two counter readings, handling Counter32 wrap. A Counter64 that
    # goes backwards is treated as a discontinuity (agent/interface reset) and yields $null.
    param ($Previous, $Current, [switch]$Counter64)

    if ($null -eq $Previous -or $null -eq $Current) {
        return $null
    }
    $p = [uint64]$Previous
    $c = [uint64]$Current
    if ($c -ge $p) {
        return [uint64]($c - $p)
    }
    if ($Counter64 -or $p -gt [uint32]::MaxValue) {
        return $null
    }
    return [uint64]([decimal]4294967296 - $p + $c)
}

function Test-SnmpInterfaceMatch {
    param ($Interface, [string[]]$Pattern)

    if (-not $Pattern) {
        return $true
    }
    foreach ($item in $Pattern) {
        if ([string]$Interface.Index -eq $item -or
            $Interface.Name -like $item -or
            $Interface.Description -like $item -or
            ($Interface.Alias -and $Interface.Alias -like $item)) {
            return $true
        }
    }
    return $false
}

function Format-SnmpBitRate {
    param ([double]$BitsPerSecond, [switch]$Compact)

    $long = 'bps', 'kbps', 'Mbps', 'Gbps', 'Tbps'
    $short = '', 'k', 'M', 'G', 'T'
    $value = [Math]::Max(0.0, $BitsPerSecond)
    $unit = 0
    while ($value -ge 999.5 -and $unit -lt 4) {
        $value /= 1000
        $unit++
    }
    $number = if ($unit -eq 0) {
        '{0:0}' -f $value
    } elseif ($value -lt 9.995) {
        '{0:0.00}' -f $value
    } elseif ($value -lt 99.95) {
        '{0:0.0}' -f $value
    } else {
        '{0:0}' -f $value
    }
    if ($Compact) {
        return "$number$($short[$unit])"
    }
    return "$number $($long[$unit])"
}

function Format-SnmpSpeed {
    param ([double]$BitsPerSecond)

    if ($BitsPerSecond -le 0) { return '?' }
    if ($BitsPerSecond -ge 1e12) { return ('{0:0.#}T' -f ($BitsPerSecond / 1e12)) }
    if ($BitsPerSecond -ge 1e9) { return ('{0:0.#}G' -f ($BitsPerSecond / 1e9)) }
    if ($BitsPerSecond -ge 1e6) { return ('{0:0.#}M' -f ($BitsPerSecond / 1e6)) }
    if ($BitsPerSecond -ge 1e3) { return ('{0:0.#}k' -f ($BitsPerSecond / 1e3)) }
    return ('{0:0}' -f $BitsPerSecond)
}

function Format-SnmpUpTime {
    param ($TimeTicks)

    # TimeTicks is an unsigned 32-bit count of hundredths of a second.
    if ($null -eq $TimeTicks -or -not (Test-BandwidthNumber $TimeTicks 0 ([double][uint32]::MaxValue))) {
        return '?'
    }
    $span = [TimeSpan]::FromSeconds([double]$TimeTicks / 100)
    return ('{0}d {1:hh\:mm\:ss}' -f [int][Math]::Floor($span.TotalDays), $span)
}

function Format-SnmpCount {
    param ([double]$Value)

    if ($Value -lt 100000) { return ('{0:0}' -f $Value) }
    if ($Value -lt 1e7) { return ('{0:0}k' -f ($Value / 1e3)) }
    if ($Value -lt 1e10) { return ('{0:0}M' -f ($Value / 1e6)) }
    return ('{0:0}G' -f ($Value / 1e9))
}

$script:BandwidthBarGlyphs = @{
    # Index = filled fraction of a cell in steps of 1/(Count-1); the last entry is a full cell.
    Block = @(' ', [char]0x2591, [char]0x2592, [char]0x2593, [char]0x2588)   # ' ' ░ ▒ ▓ █
    Ascii = @(' ', '|', '%', '#')
}

$script:BandwidthViews = @('Grid', 'Errors', 'List')
$script:BandwidthSortOrders = @('Index', 'Name', 'In', 'Out', 'Total', 'Errors')
$script:BandwidthIntervalSteps = @(0.2, 0.25, 0.5, 1, 2, 5, 10, 30, 60)
$script:BandwidthAverageSteps = @(0, 1, 3, 5, 10, 30)
$script:BandwidthErrorFields = @('InErrors', 'OutErrors', 'InDiscards', 'OutDiscards')
$script:BandwidthFlashSeconds = 3.0
# How long error bursts and link changes stay in the header (and link-changed labels stay magenta).
$script:BandwidthAlertSeconds = 10.0
$script:BandwidthLinkAlertSeconds = 300.0
$script:BandwidthLinkHighlightSeconds = 60.0

# ethernetCsmacd, fastEther, fastEtherFX, gigabitEthernet: kept on screen even when down so a
# switch's front-panel ports hold their positions in the grid.
$script:PhysicalIfTypes = @(6, 62, 69, 117)

$script:InterfaceNameAbbreviations = [ordered]@{
    '^HundredGig(abit)?E(thernet)?'    = 'Hu'
    '^FortyGig(abit)?E(thernet)?'      = 'Fo'
    '^TwentyFiveGig(abit)?E(thernet)?' = 'Twe'
    '^TenGig(abit)?E(thernet)?'        = 'Te'
    '^FiveGig(abit)?E(thernet)?'       = 'Fi'
    '^TwoGig(abit)?E(thernet)?'        = 'Tw'
    '^GigabitEthernet'                 = 'Gi'
    '^FastEthernet'                    = 'Fa'
    '^Ethernet'                        = 'Eth'
    '^Port-channel'                    = 'Po'
}

function Format-BandwidthBar {
    <#
    Renders one split bar: inbound grows from the left edge toward the centre (green),
    outbound grows from the right edge toward the centre (red). An optional label is centred
    with the in/out texts beside it; without a label the texts sit either side of the centre.
    Text drawn over a filled part of the bar is inverted so it stays readable.
    #>
    param (
        [double]$InFraction,
        [double]$OutFraction,
        [int]$Width,
        [string]$InText = '',
        [string]$OutText = '',
        [string]$Label = '',
        # Width of the centred slot the label sits in. Giving every cell in a grid the same slot
        # lines the in texts up on their right edge and the out texts on their left edge.
        [int]$LabelWidth = 0,
        # SGR overrides for text that is not over the bar (used by the errors view).
        [string]$InTextCode = '1;92',
        [string]$OutTextCode = '1;91',
        [string]$LabelCode = '1',
        [ValidateSet('Block', 'Ascii')]
        [string]$Style = 'Block',
        [switch]$NoColor
    )

    $Width = [Math]::Max(1, $Width)
    $glyphs = $script:BandwidthBarGlyphs[$Style]
    $levels = $glyphs.Count - 1
    $leftWidth = [int][Math]::Floor($Width / 2)
    $rightWidth = $Width - $leftWidth

    $chars = [char[]]::new($Width)
    $codes = [string[]]::new($Width)
    $onBar = [bool[]]::new($Width)

    foreach ($side in 'In', 'Out') {
        $fraction = if ($side -eq 'In') { $InFraction } else { $OutFraction }
        $sideWidth = if ($side -eq 'In') { $leftWidth } else { $rightWidth }
        if ([double]::IsNaN($fraction)) { $fraction = 0.0 }
        $fraction = [Math]::Max(0.0, [Math]::Min(1.0, [double]$fraction))
        $units = [int][Math]::Round($fraction * $sideWidth * $levels)
        if ($fraction -gt 0 -and $units -eq 0) {
            # Keep any non-zero traffic visible as a sliver at the edge.
            $units = 1
        }

        for ($distance = 0; $distance -lt $sideWidth; $distance++) {
            $cellUnits = [Math]::Max(0, [Math]::Min($levels, $units - $distance * $levels))
            $position = if ($side -eq 'In') { $distance } else { $Width - 1 - $distance }
            $chars[$position] = [char]$glyphs[$cellUnits]
            $onBar[$position] = ($cellUnits * 2) -ge $levels -and $cellUnits -gt 0
            $codes[$position] = if ($cellUnits -gt 0) { if ($side -eq 'In') { '32' } else { '31' } } else { '' }
        }
    }

    if ($Label) {
        if ($Label.Length -gt $Width) { $Label = $Label.Substring(0, $Width) }
        $slot = [Math]::Min($Width, [Math]::Max($LabelWidth, $Label.Length))
        $slotStart = [int][Math]::Floor(($Width - $slot) / 2)
        $labelStart = $slotStart + [int][Math]::Floor(($slot - $Label.Length) / 2)
        $inEnd = $slotStart - 1
        $outStart = $slotStart + $slot + 1
    } else {
        $labelStart = 0
        $inEnd = $leftWidth - 1
        $outStart = $leftWidth + 1
    }

    $inMax = [Math]::Max(0, $inEnd)
    $outMax = [Math]::Max(0, $Width - $outStart)
    if ($InText.Length -gt $inMax) { $InText = $InText.Substring(0, $inMax) }
    if ($OutText.Length -gt $outMax) { $OutText = $OutText.Substring(0, $outMax) }

    for ($i = 0; $i -lt $InText.Length; $i++) {
        $position = $inEnd - $InText.Length + $i
        $chars[$position] = $InText[$i]
        $codes[$position] = if ($onBar[$position]) { '30;42' } else { $InTextCode }
    }
    for ($i = 0; $i -lt $OutText.Length; $i++) {
        $position = $outStart + $i
        $chars[$position] = $OutText[$i]
        $codes[$position] = if ($onBar[$position]) { '1;97;41' } else { $OutTextCode }
    }
    for ($i = 0; $i -lt $Label.Length; $i++) {
        $position = $labelStart + $i
        $chars[$position] = $Label[$i]
        $codes[$position] = if ($onBar[$position]) {
            if ($position -lt $leftWidth) { '30;42' } else { '1;97;41' }
        } else {
            $LabelCode
        }
    }

    if ($NoColor) {
        return [string]::new($chars)
    }

    $escape = [char]27
    $builder = [System.Text.StringBuilder]::new($Width * 4)
    $current = ''
    for ($i = 0; $i -lt $Width; $i++) {
        if ($codes[$i] -ne $current) {
            [void]$builder.Append($(if ($codes[$i]) { "$escape[0;$($codes[$i])m" } else { "$escape[0m" }))
            $current = $codes[$i]
        }
        [void]$builder.Append($chars[$i])
    }
    if ($current) {
        [void]$builder.Append("$escape[0m")
    }
    return $builder.ToString()
}

function Get-BandwidthFraction {
    param ($BitsPerSecond, [double]$ScaleBps, [switch]$LogScale)

    if ($null -eq $BitsPerSecond -or $BitsPerSecond -le 0 -or $ScaleBps -le 0) {
        return 0.0
    }
    if ($LogScale) {
        # 1 kbps sits at the edge, link speed at the centre.
        $floor = [Math]::Log10(1000)
        $top = [Math]::Log10([Math]::Max($ScaleBps, 10000.0))
        $fraction = ([Math]::Log10([Math]::Max([double]$BitsPerSecond, 1.0)) - $floor) / ($top - $floor)
        $fraction = [Math]::Max(0.0, [Math]::Min(1.0, $fraction))
        return [Math]::Pow($fraction, 2.5)
    }
    return [Math]::Min(1.0, [double]$BitsPerSecond / $ScaleBps)
}

function Get-BandwidthScale {
    # Returns @(scaleBps, speedLabel). Interfaces that report no speed (bridges, PPPoE, tunnels)
    # are scaled to the fastest speed the device reports, not to their own peak, which would
    # make any steady trickle look like a saturated link.
    param ($Row, [double]$DeviceSpeed)

    if ($Row.SpeedBps -gt 0) {
        return @([double]$Row.SpeedBps, (Format-SnmpSpeed $Row.SpeedBps))
    }
    if ($DeviceSpeed -gt 0) {
        return @($DeviceSpeed, ('~' + (Format-SnmpSpeed $DeviceSpeed)))
    }
    return @([Math]::Max(1000.0, [Math]::Max([double]$Row.PeakInBps, [double]$Row.PeakOutBps)), 'peak')
}

function Get-BandwidthMonitorDeviceSpeed {
    param ($Rows)

    return [double](@($Rows | ForEach-Object { [double]$_.SpeedBps }) + 0.0 | Measure-Object -Maximum).Maximum
}

function Format-SnmpBitRateShort {
    # Compact rate for grid cells: 512b, 5Kb, 8.3Mb, 43Mb, 1Gb.
    param ($BitsPerSecond)

    $units = 'b', 'Kb', 'Mb', 'Gb', 'Tb'
    $value = [Math]::Max(0.0, [double]$BitsPerSecond)
    if ($value -lt 0.5) {
        return '0'
    }
    $unit = 0
    while ($value -ge 999.5 -and $unit -lt 4) {
        $value /= 1000
        $unit++
    }
    $number = if ($value -lt 9.95) { '{0:0.#}' -f $value } else { '{0:0}' -f $value }
    return "$number$($units[$unit])"
}

function Get-SnmpFitText {
    param ([string]$Text, [int]$Width, [switch]$AlignRight)

    $Text = $Text ?? ''
    if ($Width -le 0) {
        return ''
    }
    if ($Text.Length -gt $Width) {
        return $Text.Substring(0, [Math]::Max(0, $Width - 1)) + [char]0x2026
    }
    if ($AlignRight) {
        return $Text.PadLeft($Width)
    }
    return $Text.PadRight($Width)
}

function Format-SnmpInterfaceLabel {
    # Fits an interface name into $Width: first abbreviates well-known prefixes
    # (GigabitEthernet -> Gi, ...), then truncates. 'Start' drops leading characters, keeping
    # the end of the name (Gi1/0/48), which is usually the part that tells ports apart.
    param ([string]$Name, [int]$Width, [ValidateSet('Start', 'End')][string]$Truncate = 'Start', [switch]$Abbreviate)

    $Name = $Name ?? ''
    if ($Width -le 0) {
        return ''
    }
    if ($Name.Length -le $Width -and -not $Abbreviate) {
        return $Name
    }
    foreach ($entry in $script:InterfaceNameAbbreviations.GetEnumerator()) {
        if ($Name -match $entry.Key) {
            $Name = $Name -replace $entry.Key, $entry.Value
            break
        }
    }
    if ($Name.Length -le $Width) {
        return $Name
    }
    if ($Width -eq 1) {
        return [string][char]0x2026
    }
    if ($Truncate -eq 'Start') {
        return [string][char]0x2026 + $Name.Substring($Name.Length - ($Width - 1))
    }
    return $Name.Substring(0, $Width - 1) + [char]0x2026
}

function Get-BandwidthCellText {
    # Decides what fits in a grid cell: a centred label with the in/out texts beside it.
    # The label gets squeezed (abbreviated/truncated) first; if it would drop below 6 chars
    # the side texts are dropped instead so the port stays identifiable.
    param (
        [string]$Name,
        [int]$Width,
        [string]$Truncate = 'Start',
        [string]$InText = '',
        [string]$OutText = '',
        # Minimum room kept for each side text, so cells with and without rates (e.g. down
        # ports) shorten their labels the same way and the grid lines up.
        [int]$Reserve = 0
    )

    $side = [Math]::Max([Math]::Max($InText.Length, $OutText.Length), $Reserve)
    $room = if ($side -gt 0) { $Width - 2 * ($side + 1) } else { $Width }
    if ($side -gt 0 -and $room -lt [Math]::Min(6, $Name.Length)) {
        $InText = ''
        $OutText = ''
        $room = $Width
    }

    [PSCustomObject]@{
        Label   = Format-SnmpInterfaceLabel -Name $Name -Width $room -Truncate $Truncate -Abbreviate
        InText  = $InText
        OutText = $OutText
    }
}

function Update-SnmpRateTracker {
    <#
    Tracks one octet counter and keeps $Tracker.Rate (bits/s) current.

    Agents refresh their counters on their own schedule (about once a second on RouterOS, every
    few seconds on some switches), so a rate taken between two arbitrary polls flickers between
    zero and double. Instead, the tracker records the polls at which the counter actually changed
    and measures between those, averaged over the last $AverageSeconds of changes. A counter that
    stays still for well past its usual update gap is reported as idle (0).
    #>
    param ([hashtable]$Tracker, $Value, [double]$Time, [double]$AverageSeconds = 3, [switch]$Counter64)

    if ($null -eq $Value) {
        $Tracker.Rate = $null
        return
    }

    if ($null -eq $Tracker.Events) {
        # Events are @(time, cumulative octets). The first one is only an anchor: the agent's
        # counter did not necessarily change at that moment, so it is not used as a start point.
        $Tracker.Events = [System.Collections.Generic.List[double[]]]::new()
        $Tracker.Events.Add([double[]]@($Time, 0.0))
        $Tracker.Anchor = $true
        $Tracker.Value = $Value
        $Tracker.Total = 0.0
        $Tracker.Rate = $null
        $Tracker.Started = $Time
        return
    }

    $events = $Tracker.Events
    if ($Value -ne $Tracker.Value) {
        $delta = Get-SnmpCounterDelta $Tracker.Value $Value -Counter64:$Counter64
        $Tracker.Value = $Value
        if ($null -eq $delta) {
            # Discontinuity (counter reset): start over from here.
            $events.Clear()
            $events.Add([double[]]@($Time, 0.0))
            $Tracker.Anchor = $true
            $Tracker.Total = 0.0
            $Tracker.Rate = $null
            return
        }

        $Tracker.Total += [double]$delta
        $events.Add([double[]]@($Time, $Tracker.Total))
        # Keep just enough history to span the averaging window (at least two points).
        while ($events.Count -gt 2 -and ($Time - $events[1][0]) -ge $AverageSeconds) {
            $events.RemoveAt(0)
            $Tracker.Anchor = $false
        }

        $first = if ($Tracker.Anchor) { 1 } else { 0 }
        if ($events.Count - $first -ge 2) {
            $oldest = $events[$first]
            $newest = $events[$events.Count - 1]
            if ($newest[0] -gt $oldest[0]) {
                $Tracker.Rate = ($newest[1] - $oldest[1]) * 8.0 / ($newest[0] - $oldest[0])
            }
        }
        return
    }

    # Unchanged since the last poll.
    $lastChange = $events[$events.Count - 1][0]
    $gap = if ($events.Count -ge 2) { $lastChange - $events[$events.Count - 2][0] } else { 1.0 }
    if (($Time - $lastChange) -gt [Math]::Max(3.0, 2.5 * $gap)) {
        $Tracker.Rate = 0.0
        if ($events.Count -gt 1) {
            # Idle: restart history at the last real change so a burst after a quiet spell is
            # not averaged against the quiet period.
            $last = $events[$events.Count - 1]
            $events.Clear()
            $events.Add($last)
            $Tracker.Anchor = $true
        }
    }
}

function New-BandwidthMonitorRow {
    param ($Interface)

    [PSCustomObject]@{
        Index            = $Interface.Index
        Name             = $Interface.Name
        Alias            = $Interface.Alias
        Description      = $Interface.Description
        SpeedBps         = $Interface.SpeedBps
        OperStatus       = $Interface.OperStatus
        HighCapacity     = $Interface.HighCapacity
        Physical         = [int]($Interface.TypeId ?? 0) -in $script:PhysicalIfTypes
        InBps            = $null
        OutBps           = $null
        PeakInBps        = 0.0
        PeakOutBps       = 0.0
        InTracker        = @{}
        OutTracker       = @{}
        InErrors         = [uint64]0
        OutErrors        = [uint64]0
        InDiscards       = [uint64]0
        OutDiscards      = [uint64]0
        TotalInErrors    = $null
        TotalOutErrors   = $null
        TotalInDiscards  = $null
        TotalOutDiscards = $null
        # Field -> time until which the cell is highlighted after the counter increased.
        ErrorFlash       = @{}
        # Errors+discards added during the current burst (reset once the port goes quiet).
        ErrorBurst       = [uint64]0
        ErrorBurstUntil  = 0.0
        # Monitor-clock time of the last oper-status change seen while monitoring.
        LinkChangedAt    = $null
        LinkChanges      = 0
    }
}

function Update-BandwidthMonitorState {
    param ([hashtable]$State, $Sample)

    # Validate the whole sample before changing anything, so a bad value cannot leave some rows
    # updated, others stale, and a fresh success time on screen.
    Assert-BandwidthSample -State $State -Sample $Sample

    $previous = $State.LastSample
    if ($null -eq $State.Events) {
        $State.Events = [System.Collections.Generic.List[object]]::new()
    }
    $addEvent = {
        param ([string]$Text, [string]$Kind)
        $State.Events.Add([PSCustomObject]@{ Time = $Sample.Time; Text = $Text; Kind = $Kind })
        while ($State.Events.Count -gt 100) { $State.Events.RemoveAt(0) }
    }

    # sysUpTime going backwards means the agent restarted and its counters reset.
    $restarted = $null -ne $previous -and $null -ne $Sample.UpTime -and $null -ne $previous.UpTime -and $Sample.UpTime -lt $previous.UpTime
    if ($restarted) {
        & $addEvent 'agent restarted (counters reset)' 'Restart'
    }
    $average = [double]($State.AverageSeconds ?? 3)

    foreach ($row in $State.Rows) {
        $current = $Sample.Counters[$row.Index]
        if ($null -eq $current) { continue }
        if ($null -ne $current.OperStatus) {
            $status = [int]$current.OperStatus
            if ($null -ne $previous -and $status -ne $row.OperStatus) {
                $row.LinkChangedAt = $Sample.Time
                $row.LinkChanges++
                $label = if ($status -eq 1) { 'up' } else { $script:IfStatusNames[$status] ?? 'down' }
                & $addEvent "$($row.Name) $label" $(if ($status -eq 1) { 'LinkUp' } else { 'LinkDown' })
            }
            $row.OperStatus = $status
        }

        if ($restarted) {
            $row.InTracker = @{}
            $row.OutTracker = @{}
        }
        Update-SnmpRateTracker -Tracker $row.InTracker -Value $current.InOctets -Time $Sample.Time -AverageSeconds $average -Counter64:$row.HighCapacity
        Update-SnmpRateTracker -Tracker $row.OutTracker -Value $current.OutOctets -Time $Sample.Time -AverageSeconds $average -Counter64:$row.HighCapacity
        $row.InBps = $row.InTracker.Rate
        $row.OutBps = $row.OutTracker.Rate
        if ($row.InBps -gt $row.PeakInBps) { $row.PeakInBps = $row.InBps }
        if ($row.OutBps -gt $row.PeakOutBps) { $row.PeakOutBps = $row.OutBps }

        $before = if ($null -ne $previous -and -not $restarted) { $previous.Counters[$row.Index] } else { $null }
        foreach ($field in $script:BandwidthErrorFields) {
            $row."Total$field" = $current.$field
            if ($null -ne $before) {
                $delta = Get-SnmpCounterDelta $before.$field $current.$field
                if ($delta) {
                    $row.$field = [uint64]($row.$field + $delta)
                    $row.ErrorFlash[$field] = $Sample.Time + $script:BandwidthFlashSeconds
                    # Header alert: running total for this burst, kept while errors keep arriving.
                    $row.ErrorBurst = if ($row.ErrorBurstUntil -gt $Sample.Time) { [uint64]($row.ErrorBurst + $delta) } else { [uint64]$delta }
                    $row.ErrorBurstUntil = $Sample.Time + $script:BandwidthAlertSeconds
                }
            }
        }
    }

    $State.LastSample = $Sample
    $State.Now = $Sample.Time
    if ($null -ne $Sample.UpTime) {
        $State.UpTime = $Sample.UpTime
    }
    if ($null -ne $Sample.CpuLoads) {
        $State.CpuLoads = $Sample.CpuLoads
    }
    if ($null -ne $Sample.MemUsedBytes) {
        $State.MemUsedBytes = $Sample.MemUsedBytes
    }
    $State.LastSuccess = $Sample.Time
    $State.PollCount++
}

function Test-BandwidthNumber {
    # True for $null (unavailable) or a finite number of a numeric .NET type within the range.
    param ($Value, [double]$Minimum, [double]$Maximum, [switch]$Integral)

    if ($null -eq $Value) {
        return $true
    }
    if ($Value.GetType() -notin [byte], [sbyte], [int16], [uint16], [int], [uint32], [long], [uint64], [single], [double], [decimal]) {
        return $false
    }
    $number = [double]$Value
    if ([double]::IsNaN($number) -or [double]::IsInfinity($number) -or $number -lt $Minimum -or $number -gt $Maximum) {
        return $false
    }
    return -not $Integral -or $number -eq [Math]::Floor($number)
}

function Assert-BandwidthSample {
    # Throws if any value in a sample has the wrong type or is out of range for its MIB object.
    param ([hashtable]$State, $Sample)

    $counterMax = [double][uint64]::MaxValue
    if ($null -eq $Sample.Time -or -not (Test-BandwidthNumber $Sample.Time 0 ([double]::MaxValue))) {
        throw 'Rejected SNMP sample: invalid sample time.'
    }
    if (-not (Test-BandwidthNumber $Sample.UpTime 0 ([double][uint32]::MaxValue) -Integral)) {
        throw 'Rejected SNMP sample: invalid sysUpTime.'
    }
    foreach ($load in @($Sample.CpuLoads)) {
        if ($null -ne $load -and -not (Test-BandwidthNumber $load 0 100)) {
            throw 'Rejected SNMP sample: invalid CPU load.'
        }
    }
    if (-not (Test-BandwidthNumber $Sample.MemUsedBytes 0 ([double]::MaxValue))) {
        throw 'Rejected SNMP sample: invalid memory usage.'
    }
    foreach ($row in $State.Rows) {
        $current = $Sample.Counters[$row.Index]
        if ($null -eq $current) {
            continue
        }
        if (-not (Test-BandwidthNumber $current.OperStatus 1 7 -Integral)) {
            throw "Rejected SNMP sample: invalid ifOperStatus for interface $($row.Index)."
        }
        foreach ($field in @('InOctets', 'OutOctets') + $script:BandwidthErrorFields) {
            if (-not (Test-BandwidthNumber $current.$field 0 $counterMax -Integral)) {
                throw "Rejected SNMP sample: invalid $field for interface $($row.Index)."
            }
        }
    }
}

function Get-BandwidthErrorValue {
    param ($Row, [string]$Field, [bool]$Totals)

    if ($Totals) {
        return $Row."Total$Field"
    }
    return $Row.$Field
}

function Test-BandwidthFlash {
    param ($Row, [string[]]$Field, [double]$Now)

    foreach ($name in $Field) {
        if ($Row.ErrorFlash[$name] -gt $Now) {
            return $true
        }
    }
    return $false
}

function Get-BandwidthMonitorVisibleRows {
    param ([hashtable]$State)

    $rows = @($State.Rows | Where-Object { $State.ShowAll -or $_.OperStatus -eq 1 -or $_.Physical })
    $totals = [bool]$State.ShowTotals
    switch ($State.Sort) {
        'Name' { return @($rows | Sort-Object -Property Name, Index) }
        'In' { return @($rows | Sort-Object -Property @{ Expression = { $_.InBps ?? 0 }; Descending = $true }, Index) }
        'Out' { return @($rows | Sort-Object -Property @{ Expression = { $_.OutBps ?? 0 }; Descending = $true }, Index) }
        'Total' { return @($rows | Sort-Object -Property @{ Expression = { ($_.InBps ?? 0) + ($_.OutBps ?? 0) }; Descending = $true }, Index) }
        'Errors' {
            $errorSum = {
                $sum = 0.0
                foreach ($field in $script:BandwidthErrorFields) { $sum += [double]((Get-BandwidthErrorValue $_ $field $totals) ?? 0) }
                $sum
            }
            return @($rows | Sort-Object -Property @{ Expression = $errorSum; Descending = $true }, Index)
        }
    }
    return @($rows | Sort-Object -Property Index)
}

function Get-BandwidthErrorTexts {
    # Returns @(inText, outText) for the errors view: "errors/discards" per direction.
    param ($Row, [bool]$Totals)

    $count = {
        param ($Field)
        $value = Get-BandwidthErrorValue $Row $Field $Totals
        if ($null -eq $value) { '-' } else { Format-SnmpCount $value }
    }
    return @("$(& $count 'InErrors')/$(& $count 'InDiscards')", "$(& $count 'OutErrors')/$(& $count 'OutDiscards')")
}

function Format-BandwidthGridCell {
    param (
        [hashtable]$State,
        $Row,
        [int]$CellWidth,
        [double]$DeviceSpeed,
        # Side-text room and label slot shared by every cell in the grid (see Format-BandwidthMonitorGrid).
        [int]$Reserve = 5,
        [int]$LabelWidth = 0,
        [switch]$Errors,
        [switch]$NoColor
    )

    $escape = [char]27
    $inner = [Math]::Max(1, $CellWidth - 2)
    $isUp = $Row.OperStatus -eq 1
    $now = [double]$State.Now
    $totals = [bool]$State.ShowTotals
    $truncate = $State.NameTruncation ?? 'Start'

    $hasErrors = $false
    foreach ($field in $script:BandwidthErrorFields) {
        if ((Get-BandwidthErrorValue $Row $field $totals) -gt 0) { $hasErrors = $true }
    }
    $flashing = Test-BandwidthFlash $Row $script:BandwidthErrorFields $now
    $bracketCode = if ($flashing) { '1;91' } elseif ($hasErrors) { '33' } elseif ($isUp) { '1' } else { '2' }
    $linkChanged = $null -ne $Row.LinkChangedAt -and ($now - $Row.LinkChangedAt) -lt $script:BandwidthLinkHighlightSeconds
    $labelCode = if ($linkChanged) { '1;95' } elseif ($isUp) { '1' } else { '2' }

    if ($Errors) {
        $severity = {
            param ([string[]]$Fields)
            if (Test-BandwidthFlash $Row $Fields $now) { return '1;97;41' }
            foreach ($field in $Fields) {
                if ((Get-BandwidthErrorValue $Row $field $totals) -gt 0) { return '1;33' }
            }
            return '2'
        }
        $inText, $outText = Get-BandwidthErrorTexts $Row $totals
        $text = Get-BandwidthCellText -Name $Row.Name -Width $inner -Truncate $truncate -InText $inText -OutText $outText -Reserve $Reserve
        $body = Format-BandwidthBar -InFraction 0 -OutFraction 0 -Width $inner -Label $text.Label -LabelWidth $LabelWidth `
            -InText $text.InText -OutText $text.OutText `
            -InTextCode (& $severity @('InErrors', 'InDiscards')) -OutTextCode (& $severity @('OutErrors', 'OutDiscards')) `
            -LabelCode $labelCode -Style $State.BarStyle -NoColor:$NoColor
    } else {
        $scale = (Get-BandwidthScale $Row $DeviceSpeed)[0]
        if ($isUp) {
            $inText = if ($null -ne $Row.InBps) { Format-SnmpBitRateShort $Row.InBps } else { '-' }
            $outText = if ($null -ne $Row.OutBps) { Format-SnmpBitRateShort $Row.OutBps } else { '-' }
        } else {
            $inText = ''
            $outText = ''
        }
        $text = Get-BandwidthCellText -Name $Row.Name -Width $inner -Truncate $truncate -InText $inText -OutText $outText -Reserve $Reserve
        $inFraction = if ($isUp) { Get-BandwidthFraction $Row.InBps $scale -LogScale:$State.LogScale } else { 0.0 }
        $outFraction = if ($isUp) { Get-BandwidthFraction $Row.OutBps $scale -LogScale:$State.LogScale } else { 0.0 }
        $body = Format-BandwidthBar -InFraction $inFraction -OutFraction $outFraction `
            -Width $inner -Label $text.Label -LabelWidth $LabelWidth -InText $text.InText -OutText $text.OutText `
            -LabelCode $labelCode -Style $State.BarStyle -NoColor:$NoColor
    }

    if ($NoColor) {
        return "[$body]"
    }
    $bracket = "$escape[0;${bracketCode}m"
    return "$bracket[$escape[0m$body$bracket]$escape[0m"
}

function Format-BandwidthMonitorGrid {
    # htop-style meter grid, filled column by column. Picks the fewest columns that fit every
    # interface on screen (wider cells = finer bars), within min/max cell widths.
    param (
        [hashtable]$State,
        [object[]]$Rows,
        [int]$Usable,
        [int]$BodyHeight,
        [double]$DeviceSpeed,
        [switch]$Errors,
        [switch]$NoColor
    )

    $count = $Rows.Count
    if ($count -eq 0) {
        return , [string[]]@()
    }
    $minCell = 18
    $maxCell = 100
    $BodyHeight = [Math]::Max(1, $BodyHeight)

    $colsForWidth = [Math]::Max(1, [int][Math]::Floor(($Usable + 1) / ($minCell + 1)))
    $colsForHeight = [int][Math]::Ceiling($count / $BodyHeight)
    $colsForMaxCell = [int][Math]::Ceiling(($Usable + 1) / ($maxCell + 1))
    $columns = [Math]::Min($colsForWidth, [Math]::Max($colsForHeight, $colsForMaxCell))
    $columns = [Math]::Max(1, [Math]::Min($columns, $count))
    $cellWidth = [Math]::Min($maxCell, [int][Math]::Floor(($Usable - ($columns - 1)) / $columns))
    $rowsPerColumn = [int][Math]::Ceiling($count / $columns)

    $maxScroll = [Math]::Max(0, $rowsPerColumn - $BodyHeight)
    $State.Scroll = [Math]::Max(0, [Math]::Min($State.Scroll, $maxScroll))
    $State.PageSize = $BodyHeight
    $State.ScrollInfo = if ($maxScroll -gt 0) { "rows $($State.Scroll + 1)-$([Math]::Min($rowsPerColumn, $State.Scroll + $BodyHeight)) of $rowsPerColumn" } else { '' }

    # Every cell shares one label slot (the longest fitted name) and one side-text reserve, so
    # in readouts line up on their right edge and out readouts on their left edge, grid-wide.
    $inner = [Math]::Max(1, $cellWidth - 2)
    $truncate = $State.NameTruncation ?? 'Start'
    $reserve = 5
    if ($Errors) {
        $reserve = 3
        foreach ($row in $Rows) {
            foreach ($text in (Get-BandwidthErrorTexts $row ([bool]$State.ShowTotals))) {
                $reserve = [Math]::Max($reserve, $text.Length)
            }
        }
    }
    $labelWidth = 0
    foreach ($row in $Rows) {
        $fitted = Get-BandwidthCellText -Name $row.Name -Width $inner -Truncate $truncate -Reserve $reserve
        $labelWidth = [Math]::Max($labelWidth, $fitted.Label.Length)
    }

    $lines = [System.Collections.Generic.List[string]]::new()
    $last = [Math]::Min($rowsPerColumn, $State.Scroll + $BodyHeight)
    for ($r = $State.Scroll; $r -lt $last; $r++) {
        $builder = [System.Text.StringBuilder]::new()
        for ($c = 0; $c -lt $columns; $c++) {
            $i = $c * $rowsPerColumn + $r
            if ($i -ge $count) { break }
            if ($c -gt 0) { [void]$builder.Append(' ') }
            [void]$builder.Append((Format-BandwidthGridCell -State $State -Row $Rows[$i] -CellWidth $cellWidth -DeviceSpeed $DeviceSpeed -Reserve $reserve -LabelWidth $labelWidth -Errors:$Errors -NoColor:$NoColor))
        }
        $lines.Add($builder.ToString())
    }
    return , $lines.ToArray()
}

function Format-BandwidthMonitorList {
    # One wide row per interface with name, alias, speed, bar and separate error columns.
    param (
        [hashtable]$State,
        [object[]]$Rows,
        [int]$Usable,
        [int]$BodyHeight,
        [double]$DeviceSpeed,
        [switch]$NoColor
    )

    $escape = [char]27
    $sgr = { param ([string]$Code) if ($NoColor) { '' } else { "$escape[${Code}m" } }
    $reset = & $sgr '0'
    $totals = [bool]$State.ShowTotals
    $now = [double]$State.Now

    $nameWidth = [Math]::Min(24, [Math]::Max(9, (@($Rows | ForEach-Object { $_.Name.Length }) + 9 | Measure-Object -Maximum).Maximum))
    $aliasWidth = [Math]::Min(24, (@($Rows | ForEach-Object { ($_.Alias ?? '').Length }) + 0 | Measure-Object -Maximum).Maximum)
    $errorMode = 'Full'
    $minimumBar = 24
    $layout = {
        $errorWidth = switch ($errorMode) { 'Full' { 32 } 'Combined' { 8 } default { 0 } }
        $aliasPart = if ($aliasWidth -gt 0) { $aliasWidth + 1 } else { 0 }
        $Usable - (1 + $nameWidth + 1 + $aliasPart + 6 + 1 + 2 + $errorWidth)
    }
    $barWidth = & $layout
    if ($barWidth -lt $minimumBar -and $aliasWidth -gt 0) { $aliasWidth = 0; $barWidth = & $layout }
    if ($barWidth -lt $minimumBar) { $errorMode = 'Combined'; $barWidth = & $layout }
    if ($barWidth -lt $minimumBar) { $nameWidth = 9; $barWidth = & $layout }
    if ($barWidth -lt $minimumBar) { $errorMode = 'None'; $barWidth = & $layout }
    $barWidth = [Math]::Max(10, $barWidth)
    $compactRates = ([Math]::Floor($barWidth / 2) - 1) -lt 10

    $lines = [System.Collections.Generic.List[string]]::new()
    $leftWidth = [int][Math]::Floor($barWidth / 2)
    $rightWidth = $barWidth - $leftWidth
    $header = ' ' + (Get-SnmpFitText 'Interface' $nameWidth) + ' '
    if ($aliasWidth -gt 0) { $header += (Get-SnmpFitText 'Alias' $aliasWidth) + ' ' }
    $header += ' Speed [' + (Get-SnmpFitText 'In ' $leftWidth -AlignRight) + (Get-SnmpFitText ' Out' $rightWidth) + ']'
    switch ($errorMode) {
        'Full' { $header += '  InErr  OutErr  InDisc OutDisc' }
        'Combined' { $header += '  Err+Dsc' }
    }
    $lines.Add((& $sgr '7') + (Get-SnmpFitText $header $Usable) + $reset)

    $rowArea = [Math]::Max(1, $BodyHeight - 1)
    $maxScroll = [Math]::Max(0, $Rows.Count - $rowArea)
    $State.Scroll = [Math]::Max(0, [Math]::Min($State.Scroll, $maxScroll))
    $State.PageSize = $rowArea
    $State.ScrollInfo = if ($maxScroll -gt 0) { "rows $($State.Scroll + 1)-$([Math]::Min($Rows.Count, $State.Scroll + $rowArea)) of $($Rows.Count)" } else { '' }

    $errorCell = {
        param ($Value, [bool]$Flash, [int]$CellWidth)
        $text = if ($null -eq $Value) { '-' } else { Format-SnmpCount $Value }
        $text = (' ' + $text.PadLeft($CellWidth - 1))
        $code = if ($Flash) { '1;97;41' } elseif ($null -ne $Value -and $Value -gt 0) { '33' } else { '2' }
        return (& $sgr $code) + $text + $reset
    }

    foreach ($row in @($Rows | Select-Object -Skip $State.Scroll -First $rowArea)) {
        $isUp = $row.OperStatus -eq 1
        $line = ' ' + (& $sgr $(if ($isUp) { '1' } else { '2' })) + (Get-SnmpFitText $row.Name $nameWidth) + $reset + ' '
        if ($aliasWidth -gt 0) {
            $line += (& $sgr '36') + (Get-SnmpFitText $row.Alias $aliasWidth) + $reset + ' '
        }
        $scale, $speedText = Get-BandwidthScale $row $DeviceSpeed
        $line += $speedText.PadLeft(6) + ' ['

        if (-not $isUp) {
            $inText = 'down'
            $outText = ''
        } else {
            $inText = if ($null -ne $row.InBps) { Format-SnmpBitRate $row.InBps -Compact:$compactRates } else { '...' }
            $outText = if ($null -ne $row.OutBps) { Format-SnmpBitRate $row.OutBps -Compact:$compactRates } else { '...' }
        }
        $line += Format-BandwidthBar -InFraction (Get-BandwidthFraction $row.InBps $scale -LogScale:$State.LogScale) `
            -OutFraction (Get-BandwidthFraction $row.OutBps $scale -LogScale:$State.LogScale) `
            -Width $barWidth -InText $inText -OutText $outText -Style $State.BarStyle -NoColor:$NoColor
        $line += ']'

        switch ($errorMode) {
            'Full' {
                $line += ' '
                foreach ($field in $script:BandwidthErrorFields) {
                    $line += & $errorCell (Get-BandwidthErrorValue $row $field $totals) (Test-BandwidthFlash $row $field $now) 7
                }
            }
            'Combined' {
                $sum = 0.0
                foreach ($field in $script:BandwidthErrorFields) { $sum += [double]((Get-BandwidthErrorValue $row $field $totals) ?? 0) }
                $line += ' ' + (& $errorCell $sum (Test-BandwidthFlash $row $script:BandwidthErrorFields $now) 7)
            }
        }
        $lines.Add($line)
    }
    return , $lines.ToArray()
}

function New-BandwidthPart {
    param ([string]$Text, [string]$Code = '')

    [PSCustomObject]@{ Text = $Text; Code = $Code }
}

function New-BandwidthSegment {
    # One header item made of coloured parts. On narrow terminals segments with the highest
    # Priority number are dropped first.
    param ([object[]]$Parts, [double]$Priority = 5)

    [PSCustomObject]@{
        Parts    = $Parts
        Priority = $Priority
        Length   = [int](($Parts | ForEach-Object { $_.Text.Length } | Measure-Object -Sum).Sum)
    }
}

function Join-BandwidthHeader {
    # Lays out header segments on one line of $Width visible characters (one space of padding at
    # each end): left segments from the left, right segments flush right. Segments are admitted
    # in priority order and admission stops at the first one that does not fit, so a less
    # important item never displaces a more important one.
    param (
        [object[]]$Left = @(),
        [object[]]$Right = @(),
        [int]$Width,
        [string]$BaseCode = '',
        [string]$Separator = '  ',
        [switch]$NoColor
    )

    if ($Width -lt 2) { return (' ' * [Math]::Max(0, $Width)) }
    $inner = $Width - 2
    $all = @($Left) + @($Right)
    $order = @{}
    for ($i = 0; $i -lt $all.Count; $i++) { $order[$all[$i]] = $i }
    $kept = [System.Collections.Generic.HashSet[object]]::new()
    $used = 0
    foreach ($segment in ($all | Sort-Object -Property Priority, @{ Expression = { $order[$_] } })) {
        $extra = $segment.Length + $(if ($kept.Count -gt 0) { $Separator.Length } else { 0 })
        if ($used + $extra -gt $inner) {
            break
        }
        [void]$kept.Add($segment)
        $used += $extra
    }

    $escape = [char]27
    $render = {
        param ([object[]]$Segments)
        $builder = [System.Text.StringBuilder]::new()
        $visible = 0
        $first = $true
        foreach ($segment in $Segments) {
            if (-not $kept.Contains($segment)) { continue }
            if (-not $first) {
                if (-not $NoColor) { [void]$builder.Append("$escape[0;$(if ($BaseCode) { $BaseCode } else { '0' })m") }
                [void]$builder.Append($Separator)
                $visible += $Separator.Length
            }
            $first = $false
            foreach ($part in $segment.Parts) {
                if (-not $NoColor) {
                    $code = (@($BaseCode, $part.Code) | Where-Object { $_ }) -join ';'
                    [void]$builder.Append("$escape[0;$(if ($code) { $code } else { '0' })m")
                }
                [void]$builder.Append($part.Text)
                $visible += $part.Text.Length
            }
        }
        [PSCustomObject]@{ Text = $builder.ToString(); Length = $visible }
    }

    $leftText = & $render $Left
    $rightText = & $render $Right
    $gap = [Math]::Max(0, $inner - $leftText.Length - $rightText.Length)
    $base = if ($NoColor) { '' } else { "$escape[0;$(if ($BaseCode) { $BaseCode } else { '0' })m" }
    $end = if ($NoColor) { '' } else { "$escape[0m" }
    return $base + ' ' + $leftText.Text + $base + (' ' * $gap) + $rightText.Text + $base + ' ' + $end
}

function Get-BandwidthLoadCode {
    param ([double]$Percent)

    if ($Percent -ge 85) { return '1;31' }
    if ($Percent -ge 60) { return '33' }
    return '32'
}

function New-BandwidthMeterSegment {
    # htop-style meter: "CPU [▓▓░       ] 12%" with an optional suffix.
    param ([string]$Label, [double]$Percent, [int]$Width = 10, [object[]]$Suffix = @(), [double]$Priority = 5)

    $Percent = [Math]::Max(0.0, [Math]::Min(100.0, $Percent))
    $glyphs = $script:BandwidthBarGlyphs['Block']
    $levels = $glyphs.Count - 1
    $units = [int][Math]::Round($Percent / 100 * $Width * $levels)
    if ($Percent -gt 0 -and $units -eq 0) { $units = 1 }
    $bar = -join @(for ($cell = 0; $cell -lt $Width; $cell++) {
        $glyphs[[Math]::Max(0, [Math]::Min($levels, $units - $cell * $levels))]
    })
    $parts = @(
        (New-BandwidthPart "$Label " '1')
        (New-BandwidthPart '[')
        (New-BandwidthPart $bar (Get-BandwidthLoadCode $Percent))
        (New-BandwidthPart (']{0,4}' -f ('{0:0}%' -f $Percent)))
    ) + @($Suffix)
    return New-BandwidthSegment -Parts $parts -Priority $Priority
}

function Format-SnmpBytes {
    param ([double]$Bytes)

    $units = 'B', 'K', 'M', 'G', 'T'
    $unit = 0
    while ($Bytes -ge 1024 -and $unit -lt 4) {
        $Bytes /= 1024
        $unit++
    }
    $number = if ($Bytes -lt 9.95 -and $unit -gt 0) { '{0:0.#}' -f $Bytes } else { '{0:0}' -f $Bytes }
    return "$number$($units[$unit])"
}

function Format-BandwidthAge {
    param ([double]$Seconds)

    if ($Seconds -lt 90) { return '{0:0}s' -f [Math]::Max(0, $Seconds) }
    if ($Seconds -lt 5400) { return '{0:0}m' -f ($Seconds / 60) }
    return '{0:0}h' -f ($Seconds / 3600)
}

function Get-BandwidthMonitorHeader {
    # Two header lines, built for someone working an incident:
    #   1. which device this is and whether the data can be trusted (uptime, poll health), with
    #      the current view settings on the right;
    #   2. what is happening right now: CPU/memory, aggregate port throughput, ports up, error and
    #      discard totals, then live alerts (ports taking errors, link changes, agent restarts).
    param ([hashtable]$State, [int]$Width, [switch]$NoColor)

    $now = [double]$State.Now
    $totals = [bool]$State.ShowTotals

    # Line 1: identity and data health.
    $name = if ($State.SysName) { $State.SysName } else { $State.Target }
    $left = [System.Collections.Generic.List[object]]::new()
    $left.Add((New-BandwidthSegment -Parts @(New-BandwidthPart $name '1') -Priority 1))
    if ($State.SysName -and $State.SysName -ne $State.Target) {
        $left.Add((New-BandwidthSegment -Parts @(New-BandwidthPart $State.Target) -Priority 3))
    }
    $descr = (($State.SysDescr ?? '') -split '\r?\n')[0].Trim()
    if ($descr) {
        if ($descr.Length -gt 48) { $descr = $descr.Substring(0, 47) + [char]0x2026 }
        $left.Add((New-BandwidthSegment -Parts @(New-BandwidthPart $descr) -Priority 7))
    }
    if ($State.SysLocation) {
        $left.Add((New-BandwidthSegment -Parts @(New-BandwidthPart "@ $($State.SysLocation)") -Priority 8))
    }
    $upSeconds = if ($null -ne $State.UpTime) { [double]$State.UpTime / 100 } else { $null }
    # A short uptime during an incident usually means the box just rebooted.
    $upCode = if ($null -ne $upSeconds -and $upSeconds -lt 3600) { '1;97;41' } elseif ($null -ne $upSeconds -and $upSeconds -lt 86400) { '30;43' } else { '' }
    $left.Add((New-BandwidthSegment -Parts @(New-BandwidthPart "up $(Format-SnmpUpTime $State.UpTime)" $upCode) -Priority 2))
    $left.Add((New-BandwidthSegment -Parts @(New-BandwidthPart $State.VersionLabel) -Priority 6))
    $lastGood = $State.LastSuccess
    $staleAfter = 3 * [double]$State.IntervalSeconds + 2
    if ($null -ne $lastGood -and ($now - $lastGood) -gt $staleAfter) {
        $pollPart = New-BandwidthPart " STALE $(Format-BandwidthAge ($now - $lastGood)) " '1;97;41'
    } elseif ($State.LastError) {
        $pollPart = New-BandwidthPart ' poll failing ' '1;97;41'
    } else {
        $pollPart = New-BandwidthPart "poll $($State.PollMs)ms"
    }
    $left.Add((New-BandwidthSegment -Parts @($pollPart) -Priority 2))

    $averageLabel = if ($State.AverageSeconds -gt 0) { "avg $($State.AverageSeconds)s" } else { 'avg off' }
    $right = @(
        (New-BandwidthSegment -Parts @(New-BandwidthPart ($State.View ?? 'Grid').ToLowerInvariant() '1') -Priority 9)
        (New-BandwidthSegment -Parts @(New-BandwidthPart "$($State.IntervalSeconds)s $averageLabel") -Priority 9)
        (New-BandwidthSegment -Parts @(New-BandwidthPart "sort $($State.Sort.ToLowerInvariant())") -Priority 10)
        (New-BandwidthSegment -Parts @(New-BandwidthPart $(if ($State.LogScale) { 'log' } else { 'linear' })) -Priority 11)
        (New-BandwidthSegment -Parts @(New-BandwidthPart $(if ($totals) { 'err totals' } else { 'err since start' })) -Priority 10)
    )
    $line1 = Join-BandwidthHeader -Left $left -Right $right -Width $Width -BaseCode '30;46' -NoColor:$NoColor

    # Line 2: live state.
    $items = [System.Collections.Generic.List[object]]::new()
    $loads = @($State.CpuLoads)
    if ($loads.Count -gt 0) {
        $average = ($loads | Measure-Object -Average).Average
        $suffix = @()
        if ($loads.Count -gt 1 -and $loads.Count -le 16) {
            # Per-core sparkline so one pegged core is visible behind a calm average.
            $suffix = @(New-BandwidthPart ' ')
            foreach ($load in $loads) {
                # Bound the reading before converting it, so a bad value cannot overflow the cast.
                $level = [int][Math]::Floor([Math]::Min(100.0, [Math]::Max(0.0, [double]$load)) / 12.5)
                $level = [Math]::Min(7, $level)
                $suffix += New-BandwidthPart ([string][char](0x2581 + $level)) (Get-BandwidthLoadCode $load)
            }
        }
        $items.Add((New-BandwidthMeterSegment -Label 'CPU' -Percent $average -Suffix $suffix -Priority 5))
    }
    if ($null -ne $State.MemUsedBytes -and $State.MemTotalBytes -gt 0) {
        $percent = 100.0 * $State.MemUsedBytes / $State.MemTotalBytes
        $suffix = @(New-BandwidthPart " $(Format-SnmpBytes $State.MemUsedBytes)/$(Format-SnmpBytes $State.MemTotalBytes)")
        $items.Add((New-BandwidthMeterSegment -Label 'Mem' -Percent $percent -Suffix $suffix -Priority 6))
    }

    # Aggregate throughput over physical ports (summing bridges/VLANs/tunnels would double count),
    # falling back to every interface on devices that report no physical ports.
    $physical = @($State.Rows | Where-Object Physical)
    $pool = if ($physical.Count -gt 0) { $physical } else { @($State.Rows) }
    $poolLabel = if ($physical.Count -gt 0) { 'ports' } else { 'ifaces' }
    $sumIn = [double](($pool | ForEach-Object { [double]($_.InBps ?? 0) } | Measure-Object -Sum).Sum)
    $sumOut = [double](($pool | ForEach-Object { [double]($_.OutBps ?? 0) } | Measure-Object -Sum).Sum)
    $items.Add((New-BandwidthSegment -Priority 3 -Parts @(
        (New-BandwidthPart "$([char]0x03A3) in ")
        (New-BandwidthPart (Format-SnmpBitRateShort $sumIn) '1;92')
        (New-BandwidthPart ' out ')
        (New-BandwidthPart (Format-SnmpBitRateShort $sumOut) '1;91')
    )))
    $up = @($pool | Where-Object { $_.OperStatus -eq 1 }).Count
    $items.Add((New-BandwidthSegment -Parts @(New-BandwidthPart "$poolLabel up $up/$($pool.Count)") -Priority 4))

    $sum = @{}
    foreach ($field in $script:BandwidthErrorFields) {
        $sum[$field] = [double](($State.Rows | ForEach-Object { [double]((Get-BandwidthErrorValue $_ $field $totals) ?? 0) } | Measure-Object -Sum).Sum)
    }
    $anyErrors = ($sum.Values | Measure-Object -Sum).Sum -gt 0
    $errorText = "err/disc in $(Format-SnmpCount $sum.InErrors)/$(Format-SnmpCount $sum.InDiscards) out $(Format-SnmpCount $sum.OutErrors)/$(Format-SnmpCount $sum.OutDiscards)"
    $items.Add((New-BandwidthSegment -Parts @(New-BandwidthPart $errorText $(if ($anyErrors) { '33' } else { '2' })) -Priority 2))

    # Alerts, most urgent first: ports taking errors right now, then recent link/agent events.
    $alertPriority = 1.0
    $bursting = @($State.Rows | Where-Object { $_.ErrorBurstUntil -gt $now } | Sort-Object -Property ErrorBurst -Descending)
    foreach ($row in $bursting) {
        $items.Add((New-BandwidthSegment -Parts @(New-BandwidthPart "$([char]0x25B2) $($row.Name) +$(Format-SnmpCount $row.ErrorBurst)" '1;91') -Priority $alertPriority))
        $alertPriority += 0.01
    }
    $recent = @($State.Events | Where-Object { ($now - $_.Time) -lt $script:BandwidthLinkAlertSeconds } | Sort-Object -Property Time -Descending)
    foreach ($entry in $recent) {
        $code = if ($entry.Kind -in 'LinkUp', 'LinkDown') { '1;95' } else { '1;91' }
        $items.Add((New-BandwidthSegment -Parts @(New-BandwidthPart "$([char]0x21C5) $($entry.Text) $(Format-BandwidthAge ($now - $entry.Time)) ago" $code) -Priority $alertPriority))
        $alertPriority += 0.01
    }
    $line2 = Join-BandwidthHeader -Left $items -Width $Width -NoColor:$NoColor

    return , [string[]]@($line1, $line2)
}

function Format-BandwidthMonitorFrame {
    # Returns the screen as an array of lines (ANSI-coloured unless -NoColor), each at most $Width-1 visible chars.
    param ([hashtable]$State, [int]$Width, [int]$Height, [switch]$NoColor)

    $escape = [char]27
    $sgr = { param ([string]$Code) if ($NoColor) { '' } else { "$escape[${Code}m" } }
    $reset = & $sgr '0'
    $usable = [Math]::Max(40, $Width) - 1
    $Height = [Math]::Max(6, $Height)
    $rows = Get-BandwidthMonitorVisibleRows -State $State
    $deviceSpeed = Get-BandwidthMonitorDeviceSpeed $State.Rows
    $view = $State.View ?? 'Grid'

    $lines = [System.Collections.Generic.List[string]]::new()
    foreach ($line in (Get-BandwidthMonitorHeader -State $State -Width $usable -NoColor:$NoColor)) {
        $lines.Add($line)
    }

    $footerLines = if ($State.LastError) { 2 } else { 1 }
    $bodyHeight = [Math]::Max(1, $Height - $lines.Count - $footerLines)
    $body = switch ($view) {
        'List' { Format-BandwidthMonitorList -State $State -Rows $rows -Usable $usable -BodyHeight $bodyHeight -DeviceSpeed $deviceSpeed -NoColor:$NoColor }
        'Errors' { Format-BandwidthMonitorGrid -State $State -Rows $rows -Usable $usable -BodyHeight $bodyHeight -DeviceSpeed $deviceSpeed -Errors -NoColor:$NoColor }
        default { Format-BandwidthMonitorGrid -State $State -Rows $rows -Usable $usable -BodyHeight $bodyHeight -DeviceSpeed $deviceSpeed -NoColor:$NoColor }
    }
    foreach ($line in @($body)) {
        $lines.Add($line)
    }
    if ($rows.Count -eq 0) {
        $lines.Add((& $sgr '2') + (Get-SnmpFitText '  No interfaces to show (press d to include every interface).' $usable) + $reset)
    }
    while ($lines.Count -lt $Height - $footerLines) {
        $lines.Add('')
    }

    if ($State.LastError) {
        $lines.Add((& $sgr '1;91') + (Get-SnmpFitText (' ! ' + $State.LastError) $usable) + $reset)
    }
    $keys = ' q quit  v view  s sort  l log  a avg  +/- rate  d all  e totals  n names  r reset'
    $more = if ($State.ScrollInfo) { "$($State.ScrollInfo) " } else { '' }
    $gap = [Math]::Max(1, $usable - $keys.Length - $more.Length)
    $lines.Add((& $sgr '7') + (Get-SnmpFitText ($keys + (' ' * $gap) + $more) $usable) + $reset)

    return , $lines.ToArray()
}

function Get-BandwidthNextStep {
    # Next/previous value in a list of steps relative to $Current (which may not be in the list).
    param ([double[]]$Steps, [double]$Current, [switch]$Down)

    if ($Down) {
        $lower = @($Steps | Where-Object { $_ -lt $Current - 1e-9 })
        if ($lower.Count -gt 0) { return $lower[-1] }
        return $Steps[0]
    }
    $higher = @($Steps | Where-Object { $_ -gt $Current + 1e-9 })
    if ($higher.Count -gt 0) { return $higher[0] }
    return $Steps[-1]
}

function Invoke-BandwidthMonitorKey {
    # Applies a keypress to the monitor state. Returns $false when the monitor should exit.
    param ([hashtable]$State, [System.ConsoleKeyInfo]$Key)

    $control = ($Key.Modifiers -band [System.ConsoleModifiers]::Control) -ne 0
    if ($control -and $Key.Key -eq [System.ConsoleKey]::C) {
        return $false
    }

    switch ($Key.Key) {
        'Escape' { return $false }
        'Q' { return $false }
        'UpArrow' { $State.Scroll-- }
        'DownArrow' { $State.Scroll++ }
        'PageUp' { $State.Scroll -= [Math]::Max(1, $State.PageSize) }
        'PageDown' { $State.Scroll += [Math]::Max(1, $State.PageSize) }
        'Home' { $State.Scroll = 0 }
        'End' { $State.Scroll = [int]::MaxValue }
        'V' {
            $views = $script:BandwidthViews
            $State.View = $views[([Array]::IndexOf($views, ($State.View ?? 'Grid')) + 1) % $views.Count]
            $State.Scroll = 0
        }
        'S' {
            $orders = $script:BandwidthSortOrders
            $State.Sort = $orders[([Array]::IndexOf($orders, $State.Sort) + 1) % $orders.Count]
            $State.Scroll = 0
        }
        'L' { $State.LogScale = -not $State.LogScale }
        'D' { $State.ShowAll = -not $State.ShowAll }
        'E' { $State.ShowTotals = -not $State.ShowTotals }
        'N' { $State.NameTruncation = if ($State.NameTruncation -eq 'End') { 'Start' } else { 'End' } }
        'A' {
            $steps = $script:BandwidthAverageSteps
            $index = [Array]::IndexOf($steps, [int]$State.AverageSeconds)
            $State.AverageSeconds = $steps[($index + 1) % $steps.Count]
        }
        'R' {
            foreach ($row in $State.Rows) {
                foreach ($field in $script:BandwidthErrorFields) {
                    $row.$field = [uint64]0
                }
                $row.PeakInBps = 0.0
                $row.PeakOutBps = 0.0
                $row.ErrorFlash = @{}
            }
            $State.LastError = $null
        }
        default {
            if ($Key.KeyChar -in '+', '=') {
                $State.IntervalSeconds = Get-BandwidthNextStep $script:BandwidthIntervalSteps $State.IntervalSeconds
            } elseif ($Key.KeyChar -in '-', '_') {
                $State.IntervalSeconds = Get-BandwidthNextStep $script:BandwidthIntervalSteps $State.IntervalSeconds -Down
            }
        }
    }
    return $true
}

function Get-SnmpInterface {
    <#
    .SYNOPSIS
    Reads interface inventory and traffic/error counters from a device over SNMP.

    .DESCRIPTION
    Walks IF-MIB (ifTable/ifXTable) on the target and returns one object per interface whose
    octet counters are readable: name, alias, speed, admin/oper status, and the raw in/out octet,
    error, and discard counters. 64-bit (ifHC*) counters are used when the agent provides them.

    With -SampleSeconds, the counters are read twice and the result includes bit rates,
    utilization, and how many errors/discards occurred during the sample window.

    Supports SNMP v1, v2c (default), and v3 (USM: MD5/SHA/SHA-2 auth, DES/AES privacy).

    .PARAMETER ComputerName
    Hostname or IP address of the SNMP agent.

    .PARAMETER Community
    Community string for v1/v2c. Defaults to 'public'.

    .PARAMETER Version
    SNMP version: 1, 2c, or 3. Defaults to 2c, or 3 when -UserName is given. -V1/-V2c/-V3 are shorthands.

    .PARAMETER UserName
    SNMPv3 USM user name.

    .PARAMETER AuthProtocol
    SNMPv3 authentication protocol: MD5, SHA (SHA-1), SHA256, SHA384, or SHA512. Defaults to SHA when -AuthPassword is set.

    .PARAMETER AuthPassword
    SNMPv3 authentication password (string or SecureString).

    .PARAMETER PrivProtocol
    SNMPv3 privacy protocol: DES, AES (AES-128), AES192, AES256, or AES192C/AES256C for the
    Cisco-style (Reeder) key extension. Defaults to AES when -PrivPassword is set.

    .PARAMETER PrivPassword
    SNMPv3 privacy password (string or SecureString).

    .PARAMETER Context
    SNMPv3 context name (for example a VLAN or VRF context on some platforms).

    .PARAMETER Interface
    Only return interfaces whose index, name, description, or alias matches one of these (wildcards allowed).

    .PARAMETER SampleSeconds
    Read the counters twice this many seconds apart and include rates and deltas.

    .EXAMPLE
    Get-SnmpInterface 10.0.0.1 -Community public | Where-Object InErrors -gt 0
    Lists interfaces with non-zero input errors since the counters were last cleared.

    .EXAMPLE
    Get-SnmpInterface core1 -V3 -UserName monitor -AuthPassword $auth -PrivPassword $priv -SampleSeconds 5
    Samples rates and error deltas over 5 seconds using SNMPv3 authPriv (SHA/AES).
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('Host', 'IPAddress', 'Target')]
        [ValidateNotNullOrEmpty()]
        [string]$ComputerName,

        [Parameter(Position = 1)]
        [string]$Community = 'public',

        [ValidateSet('1', '2', '2c', '3')]
        [string]$Version,
        [switch]$V1,
        [switch]$V2c,
        [switch]$V3,

        [string]$UserName,
        [ValidateSet('MD5', 'SHA', 'SHA1', 'SHA256', 'SHA384', 'SHA512')]
        [string]$AuthProtocol,
        [object]$AuthPassword,
        [ValidateSet('DES', 'AES', 'AES128', 'AES192', 'AES256', 'AES192C', 'AES256C')]
        [string]$PrivProtocol,
        [object]$PrivPassword,
        [string]$Context = '',

        [string[]]$Interface,

        [ValidateRange(0, 3600)]
        [double]$SampleSeconds = 0,

        [ValidateRange(1, 65535)]
        [int]$Port = 161,
        [ValidateRange(100, 60000)]
        [int]$TimeoutMs = 2000,
        [ValidateRange(0, 10)]
        [int]$Retries = 2
    )

    process {
        $sessionParameters = Get-SnmpSessionParameter -BoundParameters $PSBoundParameters
        $session = New-SnmpSession @sessionParameters
        try {
            $inventory = Get-SnmpInterfaceInventory -Session $session
            $interfaces = @($inventory.Interfaces | Where-Object { Test-SnmpInterfaceMatch -Interface $_ -Pattern $Interface })
            if ($interfaces.Count -eq 0) {
                Write-Warning "No readable interfaces on $ComputerName matched."
                return
            }

            $first = Get-SnmpInterfaceSample -Session $session -Interfaces $interfaces
            $second = $null
            if ($SampleSeconds -gt 0) {
                Start-Sleep -Milliseconds ([int]($SampleSeconds * 1000))
                $second = Get-SnmpInterfaceSample -Session $session -Interfaces $interfaces
            }
            $latest = $second ?? $first
            $elapsed = if ($second) { $second.Time - $first.Time } else { 0 }

            foreach ($entry in $interfaces) {
                $now = $latest.Counters[$entry.Index]
                $before = $first.Counters[$entry.Index]
                $inBps = $null
                $outBps = $null
                $deltas = @{}
                if ($second -and $elapsed -gt 0) {
                    $inDelta = Get-SnmpCounterDelta $before.InOctets $now.InOctets -Counter64:$entry.HighCapacity
                    $outDelta = Get-SnmpCounterDelta $before.OutOctets $now.OutOctets -Counter64:$entry.HighCapacity
                    if ($null -ne $inDelta) { $inBps = [Math]::Round($inDelta * 8.0 / $elapsed, 1) }
                    if ($null -ne $outDelta) { $outBps = [Math]::Round($outDelta * 8.0 / $elapsed, 1) }
                    foreach ($field in 'InErrors', 'OutErrors', 'InDiscards', 'OutDiscards') {
                        $deltas[$field] = Get-SnmpCounterDelta $before.$field $now.$field
                    }
                }
                $utilization = {
                    param ($Bps)
                    if ($null -eq $Bps -or $entry.SpeedBps -le 0) { return $null }
                    return [Math]::Round(100.0 * $Bps / $entry.SpeedBps, 2)
                }
                $operStatus = [int]($now.OperStatus ?? $entry.OperStatus)

                $result = [PSCustomObject]@{
                    ComputerName      = $ComputerName
                    Index             = $entry.Index
                    Name              = $entry.Name
                    Alias             = $entry.Alias
                    Description       = $entry.Description
                    Type              = $entry.Type
                    OperStatus        = $script:IfStatusNames[$operStatus] ?? [string]$operStatus
                    AdminStatus       = $script:IfStatusNames[$entry.AdminStatus] ?? [string]$entry.AdminStatus
                    SpeedMbps         = [Math]::Round($entry.SpeedBps / 1e6, 3)
                    HighCapacity      = $entry.HighCapacity
                    InOctets          = $now.InOctets
                    OutOctets         = $now.OutOctets
                    InErrors          = $now.InErrors
                    OutErrors         = $now.OutErrors
                    InDiscards        = $now.InDiscards
                    OutDiscards       = $now.OutDiscards
                    SampleSeconds     = if ($second) { [Math]::Round($elapsed, 2) } else { $null }
                    InBitsPerSec      = $inBps
                    OutBitsPerSec     = $outBps
                    InRate            = if ($null -ne $inBps) { Format-SnmpBitRate $inBps } else { $null }
                    OutRate           = if ($null -ne $outBps) { Format-SnmpBitRate $outBps } else { $null }
                    InUtilizationPct  = & $utilization $inBps
                    OutUtilizationPct = & $utilization $outBps
                    InErrorsDelta     = $deltas['InErrors']
                    OutErrorsDelta    = $deltas['OutErrors']
                    InDiscardsDelta   = $deltas['InDiscards']
                    OutDiscardsDelta  = $deltas['OutDiscards']
                }
                $result.PSObject.TypeNames.Insert(0, 'NetworkTools.SnmpInterface')
                $result
            }
        }
        finally {
            Close-SnmpSession -Session $session
        }
    }
}

function Test-BandwidthMonitorTerminal {
    return (-not ([Console]::IsInputRedirected -or [Console]::IsOutputRedirected))
}

function Invoke-BandwidthMonitor {
    <#
    .SYNOPSIS
    Live, htop-style SNMP bandwidth and error-counter monitor for every interface on a device.

    .DESCRIPTION
    Discovers the interfaces whose in/out octet counters are readable over SNMP, polls them, and
    draws a full-screen view sized to fit a 48/52-port switch on one screen.

    Grid view (default): one meter per interface, packed into as many columns as needed. Inbound
    (green) grows from the left edge toward the centre and outbound (red) from the right edge
    toward the centre, scaled to the interface speed. The port name is centred in the meter with
    compact rates (5Kb, 8.3Mb, 1Gb) beside it. A meter's brackets turn yellow when the port has
    errors/discards and red while they are increasing. A port's name turns magenta for a minute
    after its link state changes.

    Errors view: the same grid showing in and out errors/discards per port.
    List view: one wide row per interface with alias, speed, full rates and error columns.

    Header line 1: device name, address, model/OS, uptime, SNMP version and poll latency, with the
    current view settings on the right. Uptime is red under an hour (likely reboot) and yellow
    under a day. The poll field turns red ("poll failing", or "STALE" with the age of the last good
    sample) when the data on screen can no longer be trusted.

    Header line 2: CPU (average, plus a per-core sparkline) and memory from HOST-RESOURCES-MIB
    when the device provides them, total throughput across physical ports, ports up, total
    errors/discards (in/out), then live alerts: ports whose errors are increasing with the count
    added in the current burst, link up/down changes from the last five minutes, and agent
    restarts. On narrow terminals the least important items are dropped first; alerts are kept
    the longest.

    Rates are measured between the polls at which each counter actually changed and averaged
    over -AverageSeconds, so fast polling against agents that refresh counters about once a
    second (RouterOS) or less often (many switches) stays steady instead of flickering.

    Keys: q/Esc quit, v cycle view (grid/errors/list), s cycle sort (index/name/in/out/total/errors),
    l toggle log scale, a cycle averaging window, +/- poll faster/slower, d show every interface
    (not just up or physical ones), e toggle error totals vs since-start, n toggle keeping the
    start/end of long names, r reset since-start counts and peaks, arrows/PgUp/PgDn/Home/End scroll.

    The live display requires an interactive terminal. Use -AsObject to stream structured monitor snapshots.

    .PARAMETER ComputerName
    Hostname or IP address of the SNMP agent.

    .PARAMETER Community
    Community string for v1/v2c. Defaults to 'public'.

    .PARAMETER Version
    SNMP version: 1, 2c, or 3. Defaults to 2c, or 3 when -UserName is given. -V1/-V2c/-V3 are shorthands.

    .PARAMETER UserName
    SNMPv3 USM user name.

    .PARAMETER AuthProtocol
    SNMPv3 authentication protocol: MD5, SHA (SHA-1), SHA256, SHA384, or SHA512. Defaults to SHA.

    .PARAMETER AuthPassword
    SNMPv3 authentication password (string or SecureString).

    .PARAMETER PrivProtocol
    SNMPv3 privacy protocol: DES, AES, AES192, AES256, AES192C, or AES256C. Defaults to AES.

    .PARAMETER PrivPassword
    SNMPv3 privacy password (string or SecureString).

    .PARAMETER Interface
    Only monitor interfaces whose index, name, description, or alias matches one of these (wildcards allowed).

    .PARAMETER IntervalSeconds
    Poll interval (0.1 to 3600). Defaults to 0.5. Polling faster than the agent refreshes its
    counters only makes the display react sooner; raise it for switches with weak management CPUs.

    .PARAMETER AverageSeconds
    Window over which rates are averaged. Defaults to 3. Use 0 to turn averaging off (shown as
    "avg off"): each rate then covers only the most recent counter refresh, so it reacts fastest
    but jumps the most. The 'a' key cycles off, 1, 3, 5, 10 and 30 seconds.

    .PARAMETER View
    Starting view: Grid (default), Errors, or List.

    .PARAMETER NameTruncation
    How long interface names are shortened after abbreviation: Start (default) keeps the end of
    the name, e.g. ...1/0/48; End keeps the beginning.

    .PARAMETER AsObject
    Emit a device and interface snapshot after each poll until stopped.

    .PARAMETER ErrorsSinceStart
    Start with error/discard counts since the monitor started instead of the device totals.

    .PARAMETER BarStyle
    Block uses full/shaded block characters; Ascii uses #, % and | for terminals without box glyphs.

    .PARAMETER LogScale
    Start with a logarithmic bar scale (1 kbps at the edge, link speed at the centre).

    .PARAMETER IncludeDown
    Start with every interface shown. By default only interfaces that are up, plus physical
    Ethernet ports (so a switch's ports keep their positions), are shown.

    .PARAMETER NoColor
    Disable ANSI colours.

    .EXAMPLE
    Invoke-BwMon 10.0.0.1 -V2c -Community public
    Monitors every readable interface on 10.0.0.1 using SNMPv2c.

    .EXAMPLE
    Invoke-BandwidthMonitor core1 -V3 -UserName monitor -AuthProtocol SHA256 -AuthPassword $a -PrivProtocol AES -PrivPassword $p -Interface 'Te1/1/*'
    Monitors the TenGig uplinks on core1 over SNMPv3 authPriv.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true, Position = 0)]
        [Alias('Host', 'IPAddress', 'Target')]
        [ValidateNotNullOrEmpty()]
        [string]$ComputerName,

        [Parameter(Position = 1)]
        [string]$Community = 'public',

        [ValidateSet('1', '2', '2c', '3')]
        [string]$Version,
        [switch]$V1,
        [switch]$V2c,
        [switch]$V3,

        [string]$UserName,
        [ValidateSet('MD5', 'SHA', 'SHA1', 'SHA256', 'SHA384', 'SHA512')]
        [string]$AuthProtocol,
        [object]$AuthPassword,
        [ValidateSet('DES', 'AES', 'AES128', 'AES192', 'AES256', 'AES192C', 'AES256C')]
        [string]$PrivProtocol,
        [object]$PrivPassword,
        [string]$Context = '',

        [string[]]$Interface,

        [ValidateRange(0.1, 3600)]
        [double]$IntervalSeconds = 0.5,

        [ValidateRange(0, 300)]
        [double]$AverageSeconds = 3,

        [ValidateSet('Grid', 'Errors', 'List')]
        [string]$View = 'Grid',

        [ValidateSet('Start', 'End')]
        [string]$NameTruncation = 'Start',

        [switch]$AsObject,
        [Parameter(DontShow)]
        [switch]$IncludeBarFractions,
        [switch]$ErrorsSinceStart,

        [ValidateSet('Block', 'Ascii')]
        [string]$BarStyle = 'Block',

        [switch]$LogScale,
        [Alias('All')]
        [switch]$IncludeDown,
        [switch]$NoColor,

        [ValidateRange(1, 65535)]
        [int]$Port = 161,
        [ValidateRange(100, 60000)]
        [int]$TimeoutMs = 2000,
        [ValidateRange(0, 10)]
        [int]$Retries = 1
    )

    if (!$AsObject -and -not (Test-BandwidthMonitorTerminal)) {
        throw 'Invoke-BandwidthMonitor needs an interactive terminal. Use Get-SnmpInterface -SampleSeconds for scripted output.'
    }

    $sessionParameters = Get-SnmpSessionParameter -BoundParameters $PSBoundParameters
    $sessionParameters['Retries'] = $Retries
    $session = New-SnmpSession @sessionParameters
    $escape = [char]27
    $screenActive = $false
    if (!$AsObject) {
        $savedTreatControlC = [Console]::TreatControlCAsInput
        $savedEncoding = [Console]::OutputEncoding
    }

    try {
        if (!$AsObject) { Write-Host "Discovering interfaces on $ComputerName ($($session.VersionLabel))..." }
        $inventory = Get-SnmpInterfaceInventory -Session $session -IncludeHostResources
        $interfaces = @($inventory.Interfaces | Where-Object { Test-SnmpInterfaceMatch -Interface $_ -Pattern $Interface })
        if ($interfaces.Count -eq 0) {
            throw "No interfaces with readable octet counters on $ComputerName matched."
        }
        $hostResources = $inventory.HostResources

        $state = @{
            Target          = $ComputerName
            SysName         = $inventory.SysName
            SysDescr        = $inventory.SysDescr
            SysLocation     = $inventory.SysLocation
            UpTime          = $inventory.SysUpTime
            CpuLoads        = $null
            MemUsedBytes    = $null
            MemTotalBytes   = $hostResources.Ram.TotalBytes
            Events          = [System.Collections.Generic.List[object]]::new()
            LastSuccess     = $null
            VersionLabel    = $session.VersionLabel
            IntervalSeconds = $IntervalSeconds
            AverageSeconds  = $AverageSeconds
            View            = $View
            NameTruncation  = $NameTruncation
            BarStyle        = $BarStyle
            LogScale        = [bool]$LogScale
            ShowAll         = [bool]$IncludeDown
            ShowTotals      = -not $ErrorsSinceStart
            Sort            = 'Index'
            Scroll          = 0
            PageSize        = 10
            ScrollInfo      = ''
            PollMs          = 0
            PollCount       = 0
            Now             = 0.0
            LastError       = $null
            LastSample      = $null
            Rows            = @($interfaces | ForEach-Object { New-BandwidthMonitorRow $_ })
        }

        $poll = {
            $watch = [System.Diagnostics.Stopwatch]::StartNew()
            try {
                $sample = Get-SnmpInterfaceSample -Session $session -Interfaces $interfaces -HostResources $hostResources
                Update-BandwidthMonitorState -State $state -Sample $sample
                $state.LastError = $null
            }
            catch {
                $state.LastError = "$(Get-Date -Format 'HH:mm:ss') $($_.Exception.Message)"
            }
            $state.PollMs = $watch.ElapsedMilliseconds
        }

        if ($AsObject) {
            while ($true) {
                & $poll
                $snapshotRows = @($state.Rows | Select-Object Index, Name, Alias, OperStatus, InBps, OutBps, TotalInErrors, TotalOutErrors, TotalInDiscards, TotalOutDiscards)
                if ($IncludeBarFractions) {
                    $deviceSpeed = Get-BandwidthMonitorDeviceSpeed $state.Rows
                    for ($i = 0; $i -lt $snapshotRows.Count; $i++) {
                        $row = $state.Rows[$i]
                        $inFraction = $outFraction = $inLogFraction = $outLogFraction = 0.0
                        if ($row.OperStatus -eq 1) {
                            $scale = (Get-BandwidthScale $row $deviceSpeed)[0]
                            $inLogFraction = Get-BandwidthFraction $row.InBps $scale -LogScale
                            $outLogFraction = Get-BandwidthFraction $row.OutBps $scale -LogScale
                            if ($state.LogScale) {
                                $inFraction = $inLogFraction
                                $outFraction = $outLogFraction
                            } else {
                                $inFraction = Get-BandwidthFraction $row.InBps $scale
                                $outFraction = Get-BandwidthFraction $row.OutBps $scale
                            }
                        }
                        $snapshotRows[$i] | Add-Member -NotePropertyMembers @{
                            InFraction = $inFraction; OutFraction = $outFraction
                            InLogFraction = $inLogFraction; OutLogFraction = $outLogFraction
                        }
                    }
                }
                [pscustomobject]@{
                    Device = $state.SysName
                    Address = $state.Target
                    Time = [datetime]::UtcNow.ToString('o')
                    PollMs = $state.PollMs
                    Error = $state.LastError
                    CpuLoads = $state.CpuLoads
                    MemoryUsed = $state.MemUsedBytes
                    MemoryTotal = $state.MemTotalBytes
                    Events = @($state.Events | Select-Object -Last 8 -Property Text)
                    Rows = $snapshotRows
                }
                Start-Sleep -Milliseconds ([int][Math]::Max(50, $IntervalSeconds * 1000 - $state.PollMs))
            }
        }
        & $poll
        $nextPoll = $session.Clock.Elapsed.TotalSeconds + $state.IntervalSeconds

        [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
        [Console]::TreatControlCAsInput = $true
        [Console]::Write("$escape[?1049h$escape[?25l$escape[2J")
        $screenActive = $true

        $lastSize = ''
        $dirty = $true
        $running = $true
        while ($running) {
            while ([Console]::KeyAvailable) {
                $running = Invoke-BandwidthMonitorKey -State $state -Key ([Console]::ReadKey($true))
                $dirty = $true
                if (-not $running) { break }
            }
            if (-not $running) { break }

            $now = $session.Clock.Elapsed.TotalSeconds
            if ($now -ge $nextPoll) {
                & $poll
                # If a poll overruns the interval, poll again right away but never fall behind a backlog.
                $nextPoll = [Math]::Max($nextPoll + $state.IntervalSeconds, $session.Clock.Elapsed.TotalSeconds + 0.05)
                $dirty = $true
            }

            $width = [Console]::WindowWidth
            $height = [Console]::WindowHeight
            $size = "$width x $height"
            if ($size -ne $lastSize) {
                [Console]::Write("$escape[2J")
                $lastSize = $size
                $dirty = $true
            }

            if ($dirty) {
                $state.Now = $session.Clock.Elapsed.TotalSeconds
                $lines = Format-BandwidthMonitorFrame -State $state -Width $width -Height $height -NoColor:$NoColor
                $frame = [System.Text.StringBuilder]::new()
                for ($i = 0; $i -lt [Math]::Min($lines.Count, $height); $i++) {
                    [void]$frame.Append("$escape[$($i + 1);1H").Append($lines[$i]).Append("$escape[0m$escape[K")
                }
                [void]$frame.Append("$escape[J")
                [Console]::Write($frame.ToString())
                $dirty = $false
            }

            $wait = [int][Math]::Min(50, [Math]::Max(5, ($nextPoll - $session.Clock.Elapsed.TotalSeconds) * 1000))
            Start-Sleep -Milliseconds $wait
        }
    }
    finally {
        if ($screenActive) {
            [Console]::Write("$escape[0m$escape[?25h$escape[?1049l")
        }
        if (!$AsObject) {
            [Console]::TreatControlCAsInput = $savedTreatControlC
            [Console]::OutputEncoding = $savedEncoding
        }
        Close-SnmpSession -Session $session
    }
}

$script:BandwidthTestEngineSource = @'
using System;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Xml;
using Microsoft.Win32.SafeHandles;

namespace NetworkTools.BandwidthTest
{

    public static class Wire
    {
        public const uint Magic = 0x42575432;
        public const int HeaderSize = 52;
        public const int MaxControlLineBytes = 2048;
        public const long MaxRttMicroseconds = 3000000;
        public const int MaxJitterMilliseconds = 60000;
        private static readonly Stopwatch Clock = Stopwatch.StartNew();

        public static long NowMicroseconds()
        {
            return 1 + (long)(Clock.ElapsedTicks * (1000000.0 / Stopwatch.Frequency));
        }

        public static ulong NewId()
        {
            var bytes = new byte[8];
            RandomNumberGenerator.Fill(bytes);
            return BitConverter.ToUInt64(bytes, 0);
        }

        public static Socket NewTcpSocket(AddressFamily family, IPAddress localAddress)
        {
            var socket = new Socket(family, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                if (localAddress != null) { socket.Bind(new IPEndPoint(localAddress, 0)); }
                return socket;
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }

        public static async Task ConnectAndSendAsync(Socket socket, IPEndPoint target, byte[] header)
        {
            await socket.ConnectAsync(target).ConfigureAwait(false);
            for (int sent = 0; sent < header.Length;)
            {
                int size = await socket.SendAsync(header.AsMemory(sent), SocketFlags.None).ConfigureAwait(false);
                if (size <= 0) { throw new SocketException(); }
                sent += size;
            }
        }

        public static bool TokensEqual(ulong expected, ulong actual)
        {
            Span<byte> expectedBytes = stackalloc byte[sizeof(ulong)];
            Span<byte> actualBytes = stackalloc byte[sizeof(ulong)];
            BinaryPrimitives.WriteUInt64BigEndian(expectedBytes, expected);
            BinaryPrimitives.WriteUInt64BigEndian(actualBytes, actual);
            return CryptographicOperations.FixedTimeEquals(expectedBytes, actualBytes);
        }

        public static void DisableUdpConnectionReset(Socket socket)
        {
            if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) { return; }
            const int SIO_UDP_CONNRESET = -1744830452;
            try { socket.IOControl(SIO_UDP_CONNRESET, new byte[] { 0, 0, 0, 0 }, null); }
            catch (SocketException) { }
        }
    }

    public sealed class LineReader
    {
        private readonly byte[] _bytes;
        private int _used;

        public LineReader(int maxBytes) { _bytes = new byte[maxBytes + 1]; }

        public string Line { get; private set; }
        public bool Failed { get; private set; }

        public bool Poll(Socket socket)
        {
            if (Line != null) { return true; }
            if (Failed) { return false; }
            try
            {
                if (!socket.Poll(0, SelectMode.SelectRead)) { return false; }
                int peeked = socket.Receive(_bytes, _used, _bytes.Length - _used, SocketFlags.Peek);
                if (peeked == 0) { Failed = true; return false; }
                int newline = Array.IndexOf(_bytes, (byte)'\n', _used, peeked);
                int consume = newline < 0 ? peeked : newline - _used + 1;
                int read = socket.Receive(_bytes, _used, consume, SocketFlags.None);
                if (read == 0) { Failed = true; return false; }
                _used += read;
                if (newline >= 0 && _used > newline)
                {
                    Line = Encoding.UTF8.GetString(_bytes, 0, newline);
                    return true;
                }
                Failed = _used == _bytes.Length;
            }
            catch (SocketException) { Failed = true; }
            catch (ObjectDisposedException) { Failed = true; }
            return false;
        }
    }

    public sealed class BandwidthInteropSettings
    {
        public string Protocol { get; set; } = "iperf3";
        public string Host { get; set; }
        public IPAddress BindAddress { get; set; }
        public int Family { get; set; }
        public int Port { get; set; } = 5201;
        public bool OneOff { get; set; }
        public bool Reverse { get; set; }
        public bool Bidirectional { get; set; }
        public bool NoDelay { get; set; }
        public int Duration { get; set; } = 10;
        public int Omit { get; set; }
        public int Parallel { get; set; } = 1;
        public int Length { get; set; } = 131072;
        public int Window { get; set; }
        public bool Udp { get; set; }
        public bool WideCounter { get; set; }
        public string User { get; set; }
        public SecureString Password { get; set; }
        public bool LegacyAuth { get; set; }
        public bool Nat { get; set; }
        public bool RandomData { get; set; } = true;
        public bool NoUdpFin { get; set; }
        internal bool Iperf2UdpPair { get; set; }
        public int Classic { get; set; }
        public int ReturnPort { get; set; }
        public int MulticastTtl { get; set; } = 1;
        public long RemoteBandwidth { get; set; }
        public long Bandwidth { get; set; }
        public long Bytes { get; set; }
        public long Blocks { get; set; }

        internal int StreamCount => Parallel * (Bidirectional ? 2 : 1);

        public void Validate()
        {
            if (Duration < 0 || Duration > 86400 || Omit < 0 || Omit > 60 ||
                Parallel < 1 || Parallel > 128 || Length < 1 || Length > 1048576 ||
                Window < 0 || Window > 16777216 || Bandwidth < 0 || Bytes < 0 || Blocks < 0 ||
                RemoteBandwidth < 0 ||
                (Protocol == "btest" && (Length > ushort.MaxValue || Bandwidth > uint.MaxValue || RemoteBandwidth > uint.MaxValue)) ||
                (Udp && (Length < (Protocol == "btest" ? 4 : (WideCounter ? 16 : 12)) || Length > 65507 || NoDelay)) ||
                (!Udp && WideCounter) || (Protocol == "iperf2" && Udp && Length < 76) ||
                Port < 1 || Port > 65535 || ReturnPort < 0 || ReturnPort > 65535 || (Reverse && Bidirectional) ||
                (Classic > 0 && (Udp || Reverse || Bidirectional)) || MulticastTtl < 0 || MulticastTtl > 255 ||
                ((Duration > 0 ? 1 : 0) + (Bytes > 0 ? 1 : 0) + (Blocks > 0 ? 1 : 0)) != 1)
                throw new ArgumentException("Invalid or unsupported " + Protocol + " test parameters.");
        }

        internal bool IsSender(bool server, int streamIndex)
        {
            // The client opens its outbound streams first in a bidirectional test.
            return server == (Bidirectional ? streamIndex >= Parallel : Reverse);
        }
    }

    public sealed class BandwidthInteropRun
    {
        internal sealed class Flow
        {
            internal Socket Socket;
            internal bool Send;
            internal long Bytes;
            internal long Blocks;
            internal int Id;
            internal Task Worker;
            internal IPEndPoint DatagramPeer;
            internal long Sequence;
            internal long SequenceFloor;
            internal long Missing;
            internal bool FinReceived;
            internal long? PreviousTransit;
            internal double Jitter;
        }

        private readonly Flow[] _flows;
        private Task _datagramReader;
        private readonly BandwidthInteropSettings _settings;
        private readonly CancellationTokenSource _stopSending = new CancellationTokenSource();
        private long _stopping;
        private long _stopped;
        private long _reserved;
        private long _pacing;
        private string _failure;
        private readonly int _senderCount;

        public string Peer { get; }
        public string Protocol => _settings.Protocol;
        public long StartUs { get; }
        public long EndUs => Interlocked.Read(ref _stopped);
        public bool Finishing => Interlocked.Read(ref _stopping) != 0;
        public bool Receives { get; }
        public bool Sends { get; }
        public int Streams => _flows.Length;
        public long Received => Sum(false, false);
        public long Sent => Sum(true, false);
        public long? RemoteSent { get; private set; }
        public long? RemoteReceived { get; private set; }
        public long? RemoteLost { get; private set; }
        public long? RemoteExpected { get; private set; }
        public double? RemoteJitterMs { get; private set; }
        public bool IsUdp => _settings.Udp;
        public long Expected => GetDatagramCount(false);
        public long Missing => GetDatagramCount(true);
        public double? JitterMs
        {
            get
            {
                double sum = 0;
                int count = 0;
                foreach (Flow flow in _flows)
                {
                    if (flow.Send || _settings.Protocol == "btest" || Interlocked.Read(ref flow.Blocks) < 2) continue;
                    sum += Volatile.Read(ref flow.Jitter);
                    count++;
                }
                return count > 0 ? (double?)(sum * 1000 / count) : null;
            }
        }

        private long GetDatagramCount(bool missing)
        {
            long count = 0;
            foreach (Flow flow in _flows)
            {
                if (flow.Send) continue;
                count += missing ? Interlocked.Read(ref flow.Missing) :
                    Math.Max(0, Interlocked.Read(ref flow.Sequence) - Interlocked.Read(ref flow.SequenceFloor));
            }
            return count;
        }
        internal string Failure => Volatile.Read(ref _failure);

        internal BandwidthInteropRun(BandwidthInteropSettings settings, string peer, List<Socket> sockets, bool server,
            List<IPEndPoint> datagramPeers = null, bool[] directions = null)
        {
            _settings = settings;
            _pacing = settings.Bandwidth;
            Peer = peer;
            _flows = new Flow[sockets.Count];
            for (int i = 0; i < sockets.Count; i++)
            {
                bool send = directions == null ? settings.IsSender(server, i) : directions[i];
                Sends |= send;
                Receives |= !send;
                if (send) _senderCount++;
                // iperf3 wire IDs are 1, 3, 4, ... for historical compatibility.
                _flows[i] = new Flow {
                    Socket = sockets[i], Send = send, Id = i == 0 ? 1 : i + 2,
                    DatagramPeer = datagramPeers == null ? null : datagramPeers[i]
                };
            }
            SetPacing(settings.Bandwidth);
            StartUs = Wire.NowMicroseconds() + settings.Omit * 1000000L;
        }

        internal void Start()
        {
            var receivers = new Dictionary<IPEndPoint, Flow>();
            foreach (Flow flow in _flows)
            {
                if (!flow.Send && flow.DatagramPeer != null)
                    receivers.Add(flow.DatagramPeer, flow);
                else
                    flow.Worker = Task.Factory.StartNew(() => Transfer(flow), CancellationToken.None,
                        TaskCreationOptions.LongRunning, TaskScheduler.Default);
            }
            if (receivers.Count > 0)
                _datagramReader = Task.Factory.StartNew(() => ReadSharedDatagrams(receivers), CancellationToken.None,
                    TaskCreationOptions.LongRunning, TaskScheduler.Default);
        }

        private long Sum(bool send, bool blocks)
        {
            long sum = 0;
            foreach (Flow flow in _flows)
                if (flow.Send == send)
                    sum += blocks ? Interlocked.Read(ref flow.Blocks) : Interlocked.Read(ref flow.Bytes);
            return sum;
        }

        private bool ReserveBlock()
        {
            long limit = _settings.Blocks;
            if (_settings.Bytes != 0)
                limit = (_settings.Bytes - 1) / _settings.Length + 1;
            return limit == 0 || Interlocked.Increment(ref _reserved) <= limit;
        }

        private void Transfer(Flow flow)
        {
            byte[] buffer = new byte[_settings.Length];
            try
            {
                if (flow.Send)
                {
                    if (_settings.RandomData) RandomNumberGenerator.Fill(buffer);
                    if (_settings.Protocol == "btest" && !_settings.Udp) buffer[0] = 7;
                    if (_settings.Protocol == "iperf2" && _settings.Udp)
                        Iperf2Wire.WriteHeader(buffer.AsSpan(Iperf2Wire.UdpHeaderSize), _settings);
                    // Schedule whole blocks so receivers can complete their negotiated reads.
                    double next = Wire.NowMicroseconds();
                    while (!_stopSending.IsCancellationRequested)
                    {
                        long pacing = Interlocked.Read(ref _pacing);
                        double spacing = pacing > 0 ? buffer.Length * 8000000.0 / pacing : 0;
                        long now = Wire.NowMicroseconds();
                        if (next > now)
                        {
                            _stopSending.Token.WaitHandle.WaitOne((int)Math.Min(100, Math.Ceiling((next - now) / 1000)));
                            continue;
                        }
                        if (now >= StartUs && !ReserveBlock()) break;
                        if (_settings.Udp)
                        {
                            SendDatagram(flow, buffer, now);
                            next = Math.Max(next + spacing, now);
                            continue;
                        }
                        for (int offset = 0; offset < buffer.Length;)
                        {
                            int sent = flow.Socket.Send(buffer, offset, buffer.Length - offset, SocketFlags.None);
                            if (sent == 0) throw new IOException("Data stream closed during a send.");
                            offset += sent;
                            if (now >= StartUs) Interlocked.Add(ref flow.Bytes, sent);
                        }
                        if (now >= StartUs) Interlocked.Increment(ref flow.Blocks);
                        next = Math.Max(next + spacing, now);
                    }
                    if (!_settings.Udp && _stopSending.IsCancellationRequested)
                        flow.Socket.Shutdown(SocketShutdown.Send);
                }
                else if (_settings.Udp)
                {
                    buffer = new byte[65536];
                    while (!_stopSending.IsCancellationRequested && !flow.FinReceived)
                    {
                        if (!flow.Socket.Poll(20000, SelectMode.SelectRead)) continue;
                        try
                        {
                            int read = flow.Socket.Receive(buffer);
                            ReadDatagram(flow, buffer, read);
                        }
                        catch (SocketException e) when (IsBtestUdpStartupError(e))
                        {
                            // The server can start transmitting before the client binds the UDP port.
                        }
                    }
                }
                else
                {
                    int pending = 0;
                    while (true)
                    {
                        int read = flow.Socket.Receive(buffer, pending, buffer.Length - pending, SocketFlags.None);
                        if (read == 0)
                        {
                            if (Wire.NowMicroseconds() >= StartUs) Interlocked.Add(ref flow.Bytes, pending);
                            break;
                        }
                        pending += read;
                        if (pending != buffer.Length) continue;
                        if (Wire.NowMicroseconds() >= StartUs)
                        {
                            Interlocked.Add(ref flow.Bytes, pending);
                            Interlocked.Increment(ref flow.Blocks);
                        }
                        pending = 0;
                    }
                }
            }
            catch (Exception e) when (e is SocketException || e is ObjectDisposedException || e is IOException)
            {
                if (!_stopSending.IsCancellationRequested)
                    Interlocked.CompareExchange(ref _failure, e.Message, null);
            }
        }

        private bool IsBtestUdpStartupError(SocketException error)
        {
            return _settings.Protocol == "btest" && Wire.NowMicroseconds() - StartUs < 500000 &&
                (error.SocketErrorCode == SocketError.ConnectionRefused || error.SocketErrorCode == SocketError.ConnectionReset ||
                    error.SocketErrorCode == SocketError.AccessDenied);
        }

        private void SendDatagram(Flow flow, byte[] buffer, long now)
        {
            long sequence = Interlocked.Increment(ref flow.Sequence);
            if (_settings.Protocol == "iperf2") Iperf2Wire.WriteSequence(buffer, sequence);
            else if (_settings.Protocol == "btest") BinaryPrimitives.WriteUInt32BigEndian(buffer, unchecked((uint)sequence));
            else
            {
                long wall = Wire.NowMicroseconds();
                BinaryPrimitives.WriteUInt32BigEndian(buffer, unchecked((uint)(wall / 1000000)));
                BinaryPrimitives.WriteUInt32BigEndian(buffer.AsSpan(4), (uint)(wall % 1000000));
                if (_settings.WideCounter) BinaryPrimitives.WriteInt64BigEndian(buffer.AsSpan(8), sequence);
                else BinaryPrimitives.WriteUInt32BigEndian(buffer.AsSpan(8), unchecked((uint)sequence));
            }
            int sent;
            try
            {
                sent = flow.DatagramPeer == null ? flow.Socket.Send(buffer) : flow.Socket.SendTo(buffer, flow.DatagramPeer);
            }
            catch (SocketException e) when (_settings.Protocol == "btest" &&
                (e.SocketErrorCode == SocketError.ConnectionRefused || e.SocketErrorCode == SocketError.ConnectionReset ||
                    e.SocketErrorCode == SocketError.NoBufferSpaceAvailable || IsBtestUdpStartupError(e)))
            {
                Interlocked.Decrement(ref flow.Sequence);
                _stopSending.Token.WaitHandle.WaitOne(1);
                return;
            }
            if (sent != buffer.Length) throw new IOException("Incomplete " + _settings.Protocol + " UDP send.");
            if (now >= StartUs)
            {
                Interlocked.Add(ref flow.Bytes, sent);
                Interlocked.Increment(ref flow.Blocks);
            }
            else Interlocked.Exchange(ref flow.SequenceFloor, sequence);
        }

        private void ReadSharedDatagrams(Dictionary<IPEndPoint, Flow> receivers)
        {
            var socket = _flows[0].Socket;
            byte[] buffer = new byte[65536];
            EndPoint peer = BandwidthInteropSession.AnyEndpoint(socket.AddressFamily);
            try
            {
                while (!_stopSending.IsCancellationRequested)
                {
                    if (!socket.Poll(20000, SelectMode.SelectRead)) continue;
                    int read = socket.ReceiveFrom(buffer, ref peer);
                    if (receivers.TryGetValue((IPEndPoint)peer, out Flow flow)) ReadDatagram(flow, buffer, read);
                }
            }
            catch (Exception e) when (e is IOException || e is SocketException || e is ObjectDisposedException)
            {
                if (!_stopSending.IsCancellationRequested)
                    Interlocked.CompareExchange(ref _failure, e.Message, null);
            }
        }

        private void ReadDatagram(Flow flow, byte[] buffer, int length)
        {
            bool iperf2 = _settings.Protocol == "iperf2";
            bool btest = _settings.Protocol == "btest";
            if (length < (btest ? 4 : (_settings.WideCounter ? 16 : 12)) || flow.FinReceived) return;
            long sequence;
            bool fin = false;
            if (iperf2)
            {
                sequence = Iperf2Wire.ReadSequence(buffer, _settings.WideCounter);
                if (sequence == long.MinValue) return;
                fin = sequence < 0;
                sequence = Math.Abs(sequence);
            }
            else if (btest)
            {
                sequence = BinaryPrimitives.ReadUInt32BigEndian(buffer) + 1L;
                if (flow.Sequence == 0)
                {
                    Interlocked.Exchange(ref flow.SequenceFloor, sequence - 1);
                    Interlocked.Exchange(ref flow.Sequence, sequence - 1);
                }
            }
            else
                sequence = _settings.WideCounter ? BinaryPrimitives.ReadInt64BigEndian(buffer.AsSpan(8)) :
                    BinaryPrimitives.ReadUInt32BigEndian(buffer.AsSpan(8));
            if (sequence <= 0 || sequence > long.MaxValue / 256) return;
            long now = Wire.NowMicroseconds();
            if (now < StartUs)
            {
                if (sequence > flow.Sequence)
                {
                    Interlocked.Exchange(ref flow.SequenceFloor, sequence);
                    Interlocked.Exchange(ref flow.Sequence, sequence);
                }
                return;
            }
            if (sequence <= flow.SequenceFloor) return;

            long previous = Interlocked.Read(ref flow.Sequence);
            if (sequence > previous)
            {
                Interlocked.Add(ref flow.Missing, sequence - previous - 1);
                Interlocked.Exchange(ref flow.Sequence, sequence);
            }
            else if (flow.Missing > 0) Interlocked.Decrement(ref flow.Missing);

            if (!btest)
            {
                int offset = iperf2 ? 4 : 0;
                long seconds = BinaryPrimitives.ReadUInt32BigEndian(buffer.AsSpan(offset));
                long microseconds = BinaryPrimitives.ReadUInt32BigEndian(buffer.AsSpan(offset + 4));
                long transit = now - (seconds * 1000000 + microseconds);
                if (flow.PreviousTransit.HasValue)
                {
                    double difference = Math.Abs(transit - flow.PreviousTransit.Value) / 1000000.0;
                    Volatile.Write(ref flow.Jitter, flow.Jitter + (difference - flow.Jitter) / 16.0);
                }
                flow.PreviousTransit = transit;
            }
            Interlocked.Add(ref flow.Bytes, length);
            Interlocked.Increment(ref flow.Blocks);
            if (fin) Volatile.Write(ref flow.FinReceived, true);
        }

        internal bool AllReceiversStopped
        {
            get
            {
                foreach (Flow flow in _flows)
                    if (!flow.Send && (flow.Worker == null || !flow.Worker.IsCompleted)) return false;
                return Receives;
            }
        }

        internal long FirstSequence => Interlocked.Read(ref _flows[0].Sequence);

        internal bool DatagramFinished
        {
            get
            {
                foreach (Flow flow in _flows)
                    if (!flow.Send && Volatile.Read(ref flow.FinReceived)) return true;
                return false;
            }
        }

        internal void SeedDatagramSender(long sequence)
        {
            foreach (Flow flow in _flows)
                if (flow.Send) Interlocked.Exchange(ref flow.Sequence, sequence);
        }

        internal void AddReceivedHeader(long bytes)
        {
            if (bytes == 0) return;
            foreach (Flow flow in _flows)
            {
                if (flow.Send) continue;
                Interlocked.Add(ref flow.Bytes, bytes);
                return;
            }
        }

        internal void RecordFirstDatagram(byte[] data, int length)
        {
            foreach (Flow flow in _flows)
            {
                if (flow.Send) continue;
                ReadDatagram(flow, data, length);
                return;
            }
        }

        internal void SetRemoteUdpStats(long? bytes, long? expected, long? lost, double? jitterMs)
        {
            RemoteReceived = bytes;
            RemoteExpected = expected;
            RemoteLost = lost;
            RemoteJitterMs = jitterMs;
        }

        internal void SetPacing(long bitsPerSecond)
        {
            if (_settings.Protocol == "btest" && bitsPerSecond > 0 && _senderCount > 1)
                bitsPerSecond = Math.Max(1, bitsPerSecond / _senderCount);
            Interlocked.Exchange(ref _pacing, bitsPerSecond);
        }

        internal bool LimitReached(long now)
        {
            if (_settings.Duration > 0) return now >= StartUs + _settings.Duration * 1000000L;
            if (_settings.Bytes > 0)
                return (!Sends || Sent >= _settings.Bytes) && (!Receives || Received >= _settings.Bytes);
            return (!Sends || Sum(true, true) >= _settings.Blocks) &&
                (!Receives || Sum(false, true) >= _settings.Blocks);
        }

        internal void Stop()
        {
            long stop = Wire.NowMicroseconds();
            if (Interlocked.CompareExchange(ref _stopping, stop, 0) != 0) return;
            _stopSending.Cancel();
            var workers = new List<Task>();
            if (_datagramReader != null) workers.Add(_datagramReader);
            foreach (Flow flow in _flows)
                if (flow.Worker != null) workers.Add(flow.Worker);
            try
            {
                if (!Task.WaitAll(workers.ToArray(), 250))
                {
                    foreach (Flow flow in _flows)
                    {
                        try
                        {
                            if (_settings.Udp) flow.Socket.Dispose();
                            else flow.Socket.Shutdown(SocketShutdown.Both);
                        }
                        catch (SocketException) { }
                        catch (ObjectDisposedException) { }
                    }
                    Task.WaitAll(workers.ToArray());
                }
            }
            finally
            {
                _stopSending.Dispose();
                Interlocked.Exchange(ref _stopped, stop);
            }
        }

        internal Dictionary<string, object> GetResults()
        {
            double seconds = Math.Max(0, EndUs - StartUs) / 1000000.0;
            var streams = new List<Dictionary<string, object>>();
            foreach (Flow flow in _flows)
            {
                streams.Add(new Dictionary<string, object> {
                    ["id"] = flow.Id, ["bytes"] = Interlocked.Read(ref flow.Bytes), ["retransmits"] = -1,
                    ["jitter"] = flow.Jitter, ["errors"] = flow.Missing, ["packets"] = flow.Sequence,
                    ["omitted_errors"] = 0, ["omitted_packets"] = flow.SequenceFloor,
                    ["start_time"] = 0, ["end_time"] = seconds
                });
            }
            return new Dictionary<string, object> {
                ["cpu_util_total"] = 0, ["cpu_util_user"] = 0, ["cpu_util_system"] = 0,
                ["sender_has_retransmits"] = Sends ? 0 : -1, ["streams"] = streams
            };
        }

        internal void VerifyResults(JsonElement result)
        {
            if (!result.TryGetProperty("streams", out JsonElement streams) || streams.ValueKind != JsonValueKind.Array ||
                streams.GetArrayLength() != _flows.Length)
                throw new IOException("Invalid iperf3 result stream count.");
            var ids = new HashSet<int>();
            long received = 0, sent = 0, remoteExpected = 0, remoteLost = 0;
            double remoteJitter = 0;
            int remoteReports = 0;
            foreach (JsonElement stream in streams.EnumerateArray())
            {
                long id = BandwidthInteropSession.Number(stream, "id", -1);
                long bytes = BandwidthInteropSession.Number(stream, "bytes", -1);
                int index = id == 1 ? 0 : (id >= 3 && id <= _flows.Length + 1 ? (int)id - 2 : -1);
                if (index < 0 || !ids.Add(index) || bytes < 0 ||
                    bytes > long.MaxValue - (received + sent))
                    throw new IOException("Invalid iperf3 result stream.");
                if (_flows[index].Send)
                {
                    received += bytes;
                    if (_settings.Udp)
                    {
                        long packets = BandwidthInteropSession.Number(stream, "packets", 0);
                        long omit = BandwidthInteropSession.Number(stream, "omitted_packets", _flows[index].SequenceFloor);
                        long errors = BandwidthInteropSession.Number(stream, "errors", 0);
                        long omittedErrors = BandwidthInteropSession.Number(stream, "omitted_errors", 0);
                        if (packets < 0 || packets > long.MaxValue / 256 || omit < 0 || errors < 0 ||
                            omittedErrors < 0 || errors > packets)
                            throw new IOException("Invalid iperf3 UDP result counters.");
                        remoteExpected += Math.Max(0, packets - omit);
                        remoteLost += Math.Min(Math.Max(0, packets - omit), Math.Max(0, errors - omittedErrors));
                        if (stream.TryGetProperty("jitter", out JsonElement jitter) &&
                            jitter.ValueKind == JsonValueKind.Number && jitter.TryGetDouble(out double value) &&
                            double.IsFinite(value) && value >= 0 && value <= 60)
                        {
                            remoteJitter += value * 1000;
                            remoteReports++;
                        }
                    }
                }
                else sent += bytes;
            }
            RemoteSent = Receives ? (long?)sent : null;
            RemoteReceived = Sends ? (long?)received : null;
            if (_settings.Udp && Sends)
            {
                RemoteExpected = remoteExpected;
                RemoteLost = remoteLost;
                RemoteJitterMs = remoteReports > 0 ? (double?)(remoteJitter / remoteReports) : null;
            }
        }
    }

    public sealed partial class BandwidthInteropSession : IDisposable
    {
        private const int HandshakeMs = 5000;
        private const int MaxFrame = 65536;
        private const int CookieSize = 37;
        private const uint UdpConnect = 0x36373839, UdpReply = 0x39383736;
        private const uint LegacyUdpConnect = 123456789, LegacyUdpReply = 987654321;
        private const byte TestStart = 1, TestRunning = 2, TestEnd = 4, Parameters = 9,
            CreateStreams = 10, ServerTerminate = 11, ExchangeResults = 13, DisplayResults = 14, Done = 16,
            AccessDenied = 255;
        private readonly BandwidthInteropSettings _settings;
        private readonly CancellationTokenSource _cancel = new CancellationTokenSource();
        private readonly ConcurrentQueue<BandwidthInteropRun> _runs = new ConcurrentQueue<BandwidthInteropRun>();
        private readonly ConcurrentQueue<BandwidthInteropRun> _results = new ConcurrentQueue<BandwidthInteropRun>();
        private readonly TcpListener _listener;
        private readonly Task _worker;
        private string _error;

        public bool Completed => _worker.IsCompleted;
        public string Error => Volatile.Read(ref _error);

        public BandwidthInteropSession(BandwidthInteropSettings settings)
        {
            settings.Validate();
            _settings = settings;
            if (settings.Host == null)
            {
                IPAddress address = settings.BindAddress ??
                    (settings.Family == 4 || !Socket.OSSupportsIPv6 ? IPAddress.Any : IPAddress.IPv6Any);
                bool dual = address.Equals(IPAddress.IPv6Any) && settings.Family != 6 && settings.BindAddress == null;
                if (settings.Protocol == "iperf2" && settings.Udp)
                {
                    _iperf2UdpListener = new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
                    try
                    {
                        if (dual) _iperf2UdpListener.DualMode = true;
                        ConfigureDataSocket(_iperf2UdpListener, settings);
                        if (IsMulticastAddress(address))
                        {
                            IPAddress any = address.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any;
                            _iperf2UdpListener.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                            _iperf2UdpListener.Bind(new IPEndPoint(any, settings.Port));
                            if (address.AddressFamily == AddressFamily.InterNetworkV6)
                                _iperf2UdpListener.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.AddMembership, new IPv6MulticastOption(address, address.ScopeId));
                            else
                                _iperf2UdpListener.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.AddMembership, new MulticastOption(address));
                        }
                        else _iperf2UdpListener.Bind(new IPEndPoint(address, settings.Port));
                    }
                    catch { _iperf2UdpListener.Dispose(); _cancel.Dispose(); throw; }
                }
                else
                {
                    _listener = new TcpListener(address, settings.Port);
                    if (dual) _listener.Server.DualMode = true;
                    try { _listener.Start(128); }
                    catch { _listener.Stop(); _cancel.Dispose(); throw; }
                }
            }
            _worker = Task.Factory.StartNew(Run, CancellationToken.None,
                TaskCreationOptions.LongRunning, TaskScheduler.Default);
        }

        public BandwidthInteropRun TakeRun()
        {
            return _runs.TryDequeue(out BandwidthInteropRun run) ? run : null;
        }

        public BandwidthInteropRun TakeResult()
        {
            return _results.TryDequeue(out BandwidthInteropRun run) ? run : null;
        }

        internal static long Number(JsonElement root, string key, long fallback)
        {
            if (root.ValueKind != JsonValueKind.Object) throw new IOException("Invalid iperf3 JSON object.");
            if (!root.TryGetProperty(key, out JsonElement value)) return fallback;
            if (value.ValueKind == JsonValueKind.Number)
            {
                if (value.TryGetInt64(out long result)) return result;
                // cJSON may render an integer as scientific notation.
                if (value.TryGetDecimal(out decimal precise) &&
                    precise >= long.MinValue && precise <= long.MaxValue && precise == decimal.Truncate(precise))
                    return (long)precise;
            }
            throw new IOException("Invalid iperf3 number: " + key);
        }

        private static bool Flag(JsonElement root, string key)
        {
            if (!root.TryGetProperty(key, out JsonElement value)) return false;
            return value.ValueKind == JsonValueKind.True;
        }

        private static long NumberIfPresent(JsonElement root, string key)
        {
            return root.TryGetProperty(key, out JsonElement value) && value.ValueKind == JsonValueKind.Number ?
                Number(root, key, 0) : 0;
        }

        private static BandwidthInteropSettings ReadParameters(JsonElement data)
        {
            if (data.ValueKind != JsonValueKind.Object || Flag(data, "tcp") == Flag(data, "udp") || Flag(data, "sctp"))
                throw new IOException("Expected an iperf3 TCP or UDP test.");
            foreach (string excluded in new[] { "authtoken", "fqrate", "TOS", "flowlabel", "mptcp", "congestion",
                "MSS", "zerocopy", "skip_rx_copy", "get_server_output", "repeating_payload", "server_affinity" })
                if (data.TryGetProperty(excluded, out _))
                    throw new IOException("Unsupported iperf3 parameter: " + excluded);
            if (Number(data, "burst", 0) != 0)
                throw new IOException("iperf3 burst pacing is unsupported.");

            var settings = new BandwidthInteropSettings {
                Duration = checked((int)Number(data, "time", 0)),
                Omit = checked((int)Number(data, "omit", 0)),
                Parallel = checked((int)Number(data, "parallel", 1)),
                Length = checked((int)Number(data, "len", 131072)),
                Window = checked((int)Number(data, "window", 0)),
                Udp = Flag(data, "udp"),
                WideCounter = Flag(data, "udp_counters_64bit") || NumberIfPresent(data, "udp_counters_64bit") != 0,
                Bandwidth = Number(data, "bandwidth", 0),
                Bytes = Number(data, "num", 0),
                Blocks = Number(data, "blockcount", 0),
                Reverse = Flag(data, "reverse"),
                Bidirectional = Flag(data, "bidirectional"),
                NoDelay = Flag(data, "nodelay")
            };
            settings.Validate();
            return settings;
        }

        private static Dictionary<string, object> WriteParameters(BandwidthInteropSettings settings)
        {
            var data = new Dictionary<string, object> {
                [settings.Udp ? "udp" : "tcp"] = true, ["time"] = settings.Duration, ["parallel"] = settings.Parallel,
                ["len"] = settings.Length, ["bandwidth"] = settings.Bandwidth, ["omit"] = settings.Omit
            };
            if (settings.Bytes > 0) data["num"] = settings.Bytes;
            if (settings.Blocks > 0) data["blockcount"] = settings.Blocks;
            if (settings.Window > 0) data["window"] = settings.Window;
            if (settings.Reverse) data["reverse"] = true;
            if (settings.Bidirectional) data["bidirectional"] = true;
            if (settings.NoDelay) data["nodelay"] = true;
            if (settings.WideCounter) data["udp_counters_64bit"] = 1;
            return data;
        }

        private void Run()
        {
            try
            {
                if (_settings.Host != null)
                {
                    if (_settings.Protocol == "iperf2") RunIperf2Client();
                    else if (_settings.Protocol == "btest") RunBtestClient();
                    else RunClient();
                }
                else if (_iperf2UdpListener != null) ServeIperf2Udp();
                else
                {
                    while (!_cancel.IsCancellationRequested)
                    {
                        if (_runs.Count >= 16 || _results.Count >= 16 || !_listener.Pending())
                        {
                            _cancel.Token.WaitHandle.WaitOne(20);
                            continue;
                        }
                        try
                        {
                            using (Socket socket = _listener.AcceptSocket())
                            using (_cancel.Token.Register(socket.Dispose))
                            {
                                if (_settings.Protocol == "iperf2") RunIperf2TcpServer(socket);
                                else if (_settings.Protocol == "btest") RunBtestServer(socket);
                                else RunServer(socket);
                            }
                            Volatile.Write(ref _error, null);
                            if (_settings.OneOff) break;
                        }
                        catch (Exception e) when (e is IOException || e is SocketException ||
                            e is TimeoutException || e is JsonException || e is ArgumentException || e is OverflowException)
                        {
                            if (!_cancel.IsCancellationRequested) Volatile.Write(ref _error, e.Message);
                        }
                    }
                }
            }
            catch (Exception e)
            {
                if (!_cancel.IsCancellationRequested) Volatile.Write(ref _error, e.Message);
            }
        }

        private Socket Connect(IPAddress address, int? port = null)
        {
            var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                if (address.IsIPv4MappedToIPv6) socket.DualMode = true;
                if (_settings.BindAddress != null) socket.Bind(new IPEndPoint(_settings.BindAddress, 0));
                Task task = socket.ConnectAsync(new IPEndPoint(address, port ?? _settings.Port));
                if (!task.Wait(HandshakeMs, _cancel.Token)) throw new TimeoutException("iperf3 connect timed out.");
                return socket;
            }
            catch { socket.Dispose(); throw; }
        }

        private Socket ConnectControl()
        {
            IPAddress[] addresses = IPAddress.TryParse(_settings.Host, out IPAddress parsed) ?
                new[] { parsed } : Dns.GetHostAddresses(_settings.Host);
            Exception last = null;
            foreach (IPAddress address in addresses)
            {
                if (!MatchesFamily(address)) continue;
                try { return Connect(address); }
                catch (Exception e) when (e is SocketException || e is AggregateException || e is TimeoutException) { last = e; }
            }
            throw new IOException("Unable to connect to the iperf3 server." +
                (last == null ? "" : " " + last.GetBaseException().Message), last);
        }

        private bool MatchesFamily(IPAddress address)
        {
            return (_settings.Family != 4 || address.AddressFamily == AddressFamily.InterNetwork) &&
                (_settings.Family != 6 || address.AddressFamily == AddressFamily.InterNetworkV6) &&
                (_settings.BindAddress == null || _settings.BindAddress.AddressFamily == address.AddressFamily);
        }

        private static int RemainingMs(long deadline)
        {
            long left = (deadline - Wire.NowMicroseconds() + 999) / 1000;
            if (left <= 0) throw new TimeoutException("Bandwidth test protocol timed out.");
            return (int)Math.Min(left, HandshakeMs);
        }

        private static byte[] ReadExactly(Socket socket, int length, long deadline)
        {
            var bytes = new byte[length];
            for (int offset = 0; offset < length;)
            {
                socket.ReceiveTimeout = RemainingMs(deadline);
                int read = socket.Receive(bytes, offset, length - offset, SocketFlags.None);
                if (read == 0) throw new IOException("Peer closed the control or setup connection.");
                offset += read;
            }
            return bytes;
        }

        private static void Write(Socket socket, byte[] bytes)
        {
            socket.SendTimeout = HandshakeMs;
            for (int offset = 0; offset < bytes.Length;)
            {
                int sent = socket.Send(bytes, offset, bytes.Length - offset, SocketFlags.None);
                if (sent == 0) throw new IOException("Peer closed the control or setup connection.");
                offset += sent;
            }
        }

        private static long HandshakeDeadline() => Wire.NowMicroseconds() + HandshakeMs * 1000L;
        private static void SendState(Socket socket, byte value) => Write(socket, new[] { value });

        private static void Expect(Socket socket, byte expected)
        {
            byte received = ReadExactly(socket, 1, HandshakeDeadline())[0];
            if (received != expected)
                throw new IOException("Unexpected iperf3 control state " + unchecked((sbyte)received) + " (expected " + expected + ").");
        }

        private static JsonDocument ReceiveJson(Socket socket)
        {
            long deadline = HandshakeDeadline();
            int length = BinaryPrimitives.ReadInt32BigEndian(ReadExactly(socket, 4, deadline));
            if (length < 2 || length > MaxFrame) throw new IOException("Invalid iperf3 JSON frame length.");
            return JsonDocument.Parse(ReadExactly(socket, length, deadline));
        }

        private static void SendJson(Socket socket, Dictionary<string, object> data)
        {
            byte[] payload = JsonSerializer.SerializeToUtf8Bytes(data);
            var length = new byte[4];
            BinaryPrimitives.WriteInt32BigEndian(length, payload.Length);
            Write(socket, length);
            Write(socket, payload);
        }

        private static void ConfigureDataSocket(Socket socket, BandwidthInteropSettings settings)
        {
            if (!settings.Udp) socket.NoDelay = settings.NoDelay;
            socket.ReceiveTimeout = 0;
            socket.SendTimeout = 1000;
            if (settings.Window > 0)
            {
                socket.SendBufferSize = settings.Window;
                socket.ReceiveBufferSize = settings.Window;
            }
        }

        internal static EndPoint AnyEndpoint(AddressFamily family)
        {
            return new IPEndPoint(family == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
        }

        private static bool IsMulticastAddress(IPAddress address)
        {
            return address.IsIPv6Multicast ||
                (address.AddressFamily == AddressFamily.InterNetwork && (address.GetAddressBytes()[0] & 0xf0) == 0xe0);
        }

        private static IPAddress NormalizeAddress(IPAddress address)
        {
            return address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
        }

        private Socket ConnectUdp(IPEndPoint endpoint)
        {
            var socket = new Socket(endpoint.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            try
            {
                using (_cancel.Token.Register(socket.Dispose))
                {
                    if (_settings.BindAddress != null) socket.Bind(new IPEndPoint(_settings.BindAddress, 0));
                    socket.Connect(endpoint);
                    ConfigureDataSocket(socket, _settings);
                    byte[] hello = new byte[4];
                    BinaryPrimitives.WriteUInt32LittleEndian(hello, UdpConnect);
                    socket.Send(hello);
                    byte[] response = new byte[Math.Max(_settings.Length, 4)];
                    long deadline = HandshakeDeadline();
                    while (true)
                    {
                        socket.ReceiveTimeout = RemainingMs(deadline);
                        if (socket.Receive(response) != 4) continue;
                        uint answer = BinaryPrimitives.ReadUInt32LittleEndian(response);
                        if (answer == UdpReply || answer == LegacyUdpReply) break;
                    }
                    socket.ReceiveTimeout = 0;
                    return socket;
                }
            }
            catch { socket.Dispose(); throw; }
        }

        private void RunUdpServer(Socket control, BandwidthInteropSettings settings, IPAddress address)
        {
            var local = (IPEndPoint)control.LocalEndPoint;
            IPAddress bind = NormalizeAddress(local.Address);
            using (var socket = new Socket(bind.AddressFamily, SocketType.Dgram, ProtocolType.Udp))
            using (_cancel.Token.Register(socket.Dispose))
            {
                ConfigureDataSocket(socket, settings);
                socket.Bind(new IPEndPoint(bind, local.Port));
                SendState(control, CreateStreams);
                var peers = new List<IPEndPoint>();
                var accepted = new HashSet<IPEndPoint>();
                var sockets = new List<Socket>();
                long deadline = HandshakeDeadline();
                byte[] buffer = new byte[65536];
                EndPoint endpoint = AnyEndpoint(socket.AddressFamily);
                while (peers.Count < settings.StreamCount)
                {
                    socket.ReceiveTimeout = RemainingMs(deadline);
                    int read = socket.ReceiveFrom(buffer, ref endpoint);
                    var peer = (IPEndPoint)endpoint;
                    if (read != 4 || !NormalizeAddress(peer.Address).Equals(NormalizeAddress(address))) continue;
                    uint hello = BinaryPrimitives.ReadUInt32LittleEndian(buffer);
                    if (hello != UdpConnect && hello != LegacyUdpConnect) continue;
                    BinaryPrimitives.WriteUInt32LittleEndian(buffer, hello == LegacyUdpConnect ? LegacyUdpReply : UdpReply);
                    socket.SendTo(buffer, 0, 4, SocketFlags.None, peer);
                    if (!accepted.Add(peer)) continue;
                    peers.Add(peer);
                    sockets.Add(socket);
                }
                socket.ReceiveTimeout = 0;
                SendState(control, TestStart);
                SendState(control, TestRunning);
                RunTransfer(control, settings, sockets, NormalizeAddress(address).ToString(), true, peers);
            }
        }

        private void RunClient()
        {
            using (Socket control = ConnectControl())
            using (_cancel.Token.Register(control.Dispose))
            {
                control.NoDelay = true;
                var endpoint = (IPEndPoint)control.RemoteEndPoint;
                byte[] cookie = Encoding.ASCII.GetBytes(Guid.NewGuid().ToString("D") + "\0");
                Write(control, cookie);
                Expect(control, Parameters);
                SendJson(control, WriteParameters(_settings));
                Expect(control, CreateStreams);
                var sockets = new List<Socket>();
                try
                {
                    for (int i = 0; i < _settings.StreamCount; i++)
                    {
                        Socket socket = _settings.Udp ? ConnectUdp(endpoint) : Connect(endpoint.Address);
                        sockets.Add(socket);
                        if (!_settings.Udp)
                        {
                            ConfigureDataSocket(socket, _settings);
                            Write(socket, cookie);
                        }
                    }
                    Expect(control, TestStart);
                    Expect(control, TestRunning);
                    RunTransfer(control, _settings, sockets, endpoint.Address.ToString(), false);
                }
                finally { foreach (Socket socket in sockets) socket.Dispose(); }
            }
        }

        private void RunServer(Socket control)
        {
            control.NoDelay = true;
            IPAddress address = ((IPEndPoint)control.RemoteEndPoint).Address;
            byte[] cookie = ReadExactly(control, CookieSize, HandshakeDeadline());
            SendState(control, Parameters);
            BandwidthInteropSettings request;
            try
            {
                using (JsonDocument data = ReceiveJson(control))
                    request = ReadParameters(data.RootElement);
            }
            catch (Exception e) when (e is IOException || e is JsonException || e is ArgumentException || e is OverflowException)
            {
                try { SendState(control, ServerTerminate); } catch (SocketException) { }
                throw;
            }
            if (request.Udp)
            {
                RunUdpServer(control, request, address);
                return;
            }
            SendState(control, CreateStreams);
            var sockets = new List<Socket>();
            long deadline = HandshakeDeadline();
            try
            {
                while (sockets.Count < request.StreamCount)
                {
                    _cancel.Token.ThrowIfCancellationRequested();
                    if (!_listener.Server.Poll(RemainingMs(deadline) * 1000, SelectMode.SelectRead))
                        throw new TimeoutException("Timed out waiting for iperf3 data streams.");
                    Socket socket = _listener.AcceptSocket();
                    try
                    {
                        using (_cancel.Token.Register(socket.Dispose))
                        {
                            IPAddress peer = ((IPEndPoint)socket.RemoteEndPoint).Address;
                            if (!peer.Equals(address) ||
                                !CryptographicOperations.FixedTimeEquals(ReadExactly(socket, CookieSize, deadline), cookie))
                            {
                                SendState(socket, AccessDenied);
                                continue;
                            }
                            ConfigureDataSocket(socket, request);
                            sockets.Add(socket);
                            socket = null;
                        }
                    }
                    finally { socket?.Dispose(); }
                }
                SendState(control, TestStart);
                SendState(control, TestRunning);
                RunTransfer(control, request, sockets, address.IsIPv4MappedToIPv6 ? address.MapToIPv4().ToString() : address.ToString(), true);
            }
            finally { foreach (Socket socket in sockets) socket.Dispose(); }
        }

        private void RunTransfer(Socket control, BandwidthInteropSettings request, List<Socket> sockets, string peer, bool server,
            List<IPEndPoint> datagramPeers = null)
        {
            var run = new BandwidthInteropRun(request, peer, sockets, server, datagramPeers);
            _runs.Enqueue(run);
            try
            {
                run.Start();
                long deadline = run.StartUs + (request.Duration > 0 ? request.Duration + 15L : 86400L) * 1000000;
                while (true)
                {
                    _cancel.Token.ThrowIfCancellationRequested();
                    long now = Wire.NowMicroseconds();
                    // A timed client owns the test-end transition in both directions.
                    if (!server && run.LimitReached(now))
                    {
                        SendState(control, TestEnd);
                        break;
                    }
                    if (now >= deadline) throw new TimeoutException("iperf3 test did not finish in time.");
                    if (control.Poll(5000, SelectMode.SelectRead))
                    {
                        if (server)
                        {
                            Expect(control, TestEnd);
                            break;
                        }
                        byte state = ReadExactly(control, 1, HandshakeDeadline())[0];
                        throw new IOException("iperf3 server ended the test early (state " + unchecked((sbyte)state) + ").");
                    }
                    if (run.Failure != null) throw new IOException("iperf3 data stream: " + run.Failure);
                }
            }
            finally { run.Stop(); }

            if (server)
            {
                SendState(control, ExchangeResults);
                using (JsonDocument result = ReceiveJson(control)) run.VerifyResults(result.RootElement);
                SendJson(control, run.GetResults());
                SendState(control, DisplayResults);
                Expect(control, Done);
            }
            else
            {
                Expect(control, ExchangeResults);
                SendJson(control, run.GetResults());
                using (JsonDocument result = ReceiveJson(control)) run.VerifyResults(result.RootElement);
                Expect(control, DisplayResults);
                SendState(control, Done);
            }
            _results.Enqueue(run);
        }

        public void Dispose()
        {
            _cancel.Cancel();
            _listener?.Stop();
            _iperf2UdpListener?.Dispose();
            _worker.GetAwaiter().GetResult();
            _cancel.Dispose();
        }
    }

    internal static class Iperf2Wire
    {
        internal const int HeaderSize = 60, UdpHeaderSize = 16, ReportSize = 128;
        private const uint Version1 = 0x80000000, Extend = 0x40000000, UdpTests = 0x20000000,
            PermitKey = 0x10000000, Wide = 0x08000000, Version2 = 0x04000000, PeerDetect = 0x02000000,
            Bounceback = 0x00800000, HasLength = 0x00010000, LengthMask = 0x1fe;
        private const ushort Reverse = 0x0400, FullDuplex = 0x0800, NoUdpFin = 0x0008;

        internal static int GetHeaderSize(uint flags)
        {
            if ((flags & (PermitKey | Bounceback)) != 0)
                throw new IOException("Unsupported iperf2 test header features.");
            if ((flags & HasLength) != 0)
            {
                int size = (int)((flags & LengthMask) >> 1);
                if (size >= 24 && size <= 256) return size;
                throw new IOException("Invalid iperf2 test header length.");
            }
            if ((flags & (Extend | Version2)) != 0) return HeaderSize;
            return (flags & Version1) != 0 ? 24 : 4;
        }

        internal static bool RequestsTcpAck(uint flags)
        {
            return (flags & PeerDetect) != 0 || (flags & (Version2 | Extend)) == Extend;
        }

        internal static byte[] MakeTcpAck()
        {
            byte[] ack = new byte[28];
            BinaryPrimitives.WriteInt32BigEndian(ack, 2);
            BinaryPrimitives.WriteInt32BigEndian(ack.AsSpan(4), ack.Length);
            BinaryPrimitives.WriteUInt32BigEndian(ack.AsSpan(12), 0x00020001);
            BinaryPrimitives.WriteUInt32BigEndian(ack.AsSpan(16), 0x00090000);
            return ack;
        }

        internal static void WriteHeader(Span<byte> header, BandwidthInteropSettings settings)
        {
            header.Slice(0, HeaderSize).Clear();
            bool turns = settings.Reverse || settings.Bidirectional;
            int length = HeaderSize + (settings.Udp ? UdpHeaderSize : 0);
            uint flags = Extend | HasLength | (uint)(length << 1);
            if (settings.Classic > 0) flags |= Version1 | (settings.Classic == 1 ? 1U : 0);
            if (settings.Udp && settings.WideCounter) flags |= Wide;
            if (turns) flags |= Version2 | (settings.Udp ? UdpTests : 0);
            if (settings.Udp && settings.NoUdpFin) flags |= UdpTests;
            BinaryPrimitives.WriteUInt32BigEndian(header, flags);
            BinaryPrimitives.WriteInt32BigEndian(header.Slice(4), settings.Parallel);
            BinaryPrimitives.WriteInt32BigEndian(header.Slice(8), settings.ReturnPort > 0 ? settings.ReturnPort : settings.Port);
            BinaryPrimitives.WriteInt32BigEndian(header.Slice(12), settings.Length);
            BinaryPrimitives.WriteInt32BigEndian(header.Slice(20),
                settings.Bytes > 0 ? checked((int)settings.Bytes) : -settings.Duration * 100);
            ushort options = settings.Reverse ? Reverse : (settings.Bidirectional ? FullDuplex : (ushort)0);
            if (settings.Udp && settings.NoUdpFin) options |= NoUdpFin;
            BinaryPrimitives.WriteUInt16BigEndian(header.Slice(32), options);
            BinaryPrimitives.WriteUInt32BigEndian(header.Slice(36), 0x00020001);
            BinaryPrimitives.WriteUInt32BigEndian(header.Slice(40), 0x00090000);
            BinaryPrimitives.WriteUInt32BigEndian(header.Slice(48), (uint)settings.Bandwidth);
            BinaryPrimitives.WriteUInt32BigEndian(header.Slice(52), (uint)((settings.Bandwidth >> 32) << 8));
        }

        internal static BandwidthInteropSettings ReadHeader(ReadOnlySpan<byte> header, bool udp)
        {
            if (header.Length < 4) throw new IOException("Missing iperf2 test header.");
            uint flags = BinaryPrimitives.ReadUInt32BigEndian(header);
            int length = GetHeaderSize(flags) - (udp && (flags & HasLength) != 0 ? UdpHeaderSize : 0);
            if (length < 4 || length > header.Length) throw new IOException("Truncated iperf2 test header.");
            var request = new BandwidthInteropSettings { Protocol = "iperf2", Udp = udp, Duration = 86400, Length = udp ? 1470 : 131072 };
            if (header.Length >= 24 && length >= 24)
            {
                request.Parallel = BinaryPrimitives.ReadInt32BigEndian(header.Slice(4));
                if ((flags & Version1) != 0 && (flags & Version2) == 0)
                {
                    request.Classic = (flags & 1) != 0 ? 1 : 2;
                    request.ReturnPort = BinaryPrimitives.ReadInt32BigEndian(header.Slice(8));
                    if (request.ReturnPort < 1 || request.ReturnPort > 65535)
                        throw new IOException("Invalid iperf2 return port.");
                }
                if (request.Parallel < 1 || request.Parallel > 128) throw new IOException("Invalid iperf2 stream count.");
                int size = BinaryPrimitives.ReadInt32BigEndian(header.Slice(12));
                if (size > 0) request.Length = size;
                int amount = BinaryPrimitives.ReadInt32BigEndian(header.Slice(20));
                if (amount < 0) request.Duration = (int)Math.Min(86400, (-((long)amount) + 99) / 100);
                else if (amount > 0) { request.Bytes = amount; request.Duration = 0; }
            }
            if ((flags & Extend) != 0)
            {
                if (length < HeaderSize) throw new IOException("Incomplete iperf2 extended header.");
                ushort options = BinaryPrimitives.ReadUInt16BigEndian(header.Slice(32));
                if ((options & ~(Reverse | FullDuplex | NoUdpFin | 0x0100)) != 0)
                    throw new IOException("Unsupported iperf2 test options in peer header.");
                request.Reverse = (options & Reverse) != 0;
                request.Bidirectional = (options & FullDuplex) != 0;
                request.NoUdpFin = (options & NoUdpFin) != 0;
                request.Bandwidth = BinaryPrimitives.ReadUInt32BigEndian(header.Slice(48)) |
                    ((long)(BinaryPrimitives.ReadUInt32BigEndian(header.Slice(52)) >> 8) << 32);
            }
            if (udp && request.Parallel != 1)
                throw new IOException("This iperf2 UDP endpoint supports one stream per direction.");
            request.WideCounter = udp && (flags & Wide) != 0;
            request.Iperf2UdpPair = udp && request.Reverse && request.NoUdpFin &&
                (flags & (Version1 | Version2)) == (Version1 | Version2);
            request.Validate();
            return request;
        }

        internal static void WriteSequence(Span<byte> buffer, long sequence)
        {
            long micros = (DateTime.UtcNow.Ticks - 621355968000000000L) / 10;
            BinaryPrimitives.WriteUInt32BigEndian(buffer, unchecked((uint)sequence));
            BinaryPrimitives.WriteUInt32BigEndian(buffer.Slice(4), (uint)(micros / 1000000));
            BinaryPrimitives.WriteUInt32BigEndian(buffer.Slice(8), (uint)(micros % 1000000));
            if (buffer.Length >= UdpHeaderSize)
                BinaryPrimitives.WriteInt32BigEndian(buffer.Slice(12), (int)(sequence >> 32));
        }

        internal static long ReadSequence(ReadOnlySpan<byte> buffer, bool wide)
        {
            return wide ? BinaryPrimitives.ReadUInt32BigEndian(buffer) |
                ((long)BinaryPrimitives.ReadInt32BigEndian(buffer.Slice(12)) << 32) :
                BinaryPrimitives.ReadInt32BigEndian(buffer);
        }

        internal static byte[] MakeReport(BandwidthInteropRun run, bool wide)
        {
            var bytes = new byte[ReportSize];
            Span<byte> header = bytes.AsSpan(UdpHeaderSize);
            double elapsed = Math.Max(0, run.EndUs - run.StartUs) / 1000000.0;
            double jitter = (run.JitterMs ?? 0) / 1000.0;
            BinaryPrimitives.WriteUInt32BigEndian(header, Version1 | (wide ? Wide : 0));
            BinaryPrimitives.WriteInt64BigEndian(header.Slice(4), run.Received);
            BinaryPrimitives.WriteInt32BigEndian(header.Slice(12), (int)elapsed);
            BinaryPrimitives.WriteInt32BigEndian(header.Slice(16), (int)((elapsed % 1) * 1000000));
            BinaryPrimitives.WriteUInt32BigEndian(header.Slice(20), unchecked((uint)run.Missing));
            BinaryPrimitives.WriteUInt32BigEndian(header.Slice(28), unchecked((uint)run.Expected));
            BinaryPrimitives.WriteInt32BigEndian(header.Slice(32), (int)jitter);
            BinaryPrimitives.WriteInt32BigEndian(header.Slice(36), (int)((jitter % 1) * 1000000));
            BinaryPrimitives.WriteUInt32BigEndian(header.Slice(100), (uint)(run.Missing >> 32));
            BinaryPrimitives.WriteUInt32BigEndian(header.Slice(108), (uint)(run.Expected >> 32));
            return bytes;
        }

        internal static bool ReadReport(BandwidthInteropRun run, ReadOnlySpan<byte> report)
        {
            if (report.Length < UdpHeaderSize + 40) return false;
            ReadOnlySpan<byte> header = report.Slice(UdpHeaderSize);
            uint flags = BinaryPrimitives.ReadUInt32BigEndian(header);
            if ((flags & Version1) == 0) return false;
            long bytes = BinaryPrimitives.ReadInt64BigEndian(header.Slice(4));
            long lost = BinaryPrimitives.ReadUInt32BigEndian(header.Slice(20));
            long expected = BinaryPrimitives.ReadUInt32BigEndian(header.Slice(28));
            if ((flags & Wide) != 0 && report.Length >= ReportSize)
            {
                lost |= (long)BinaryPrimitives.ReadUInt32BigEndian(header.Slice(100)) << 32;
                expected |= (long)BinaryPrimitives.ReadUInt32BigEndian(header.Slice(108)) << 32;
            }
            if (bytes < 0 || lost < 0 || expected < 0 || expected > long.MaxValue / 256 || lost > expected)
                throw new IOException("Invalid iperf2 UDP receiver report.");
            uint seconds = BinaryPrimitives.ReadUInt32BigEndian(header.Slice(32));
            uint micros = BinaryPrimitives.ReadUInt32BigEndian(header.Slice(36));
            double? jitter = seconds < 60 && micros < 1000000 ? (double?)(seconds * 1000.0 + micros / 1000.0) : null;
            run.SetRemoteUdpStats(bytes, expected, lost, jitter);
            return true;
        }
    }

    public sealed partial class BandwidthInteropSession
    {
        private readonly Socket _iperf2UdpListener;

        private static (List<Socket>, bool[]) GetLegacyFlows(List<Socket> connections, BandwidthInteropSettings request, bool server)
        {
            var sockets = new List<Socket>();
            var directions = new List<bool>();
            foreach (Socket socket in connections)
            {
                if (request.Bidirectional || request.IsSender(server, 0))
                {
                    sockets.Add(socket);
                    directions.Add(true);
                }
                if (request.Bidirectional || !request.IsSender(server, 0))
                {
                    sockets.Add(socket);
                    directions.Add(false);
                }
            }
            return (sockets, directions.ToArray());
        }

        private BandwidthInteropRun RunLegacyTcp(List<Socket> connections, BandwidthInteropSettings request,
            string peer, bool server, long receivedHeaderBytes = 0, List<Socket> returnConnections = null)
        {
            (List<Socket> sockets, bool[] directions) = GetLegacyFlows(connections, request, server);
            if (returnConnections != null)
            {
                (List<Socket> returns, bool[] reverseDirections) = GetLegacyFlows(returnConnections, request, !server);
                sockets.AddRange(returns);
                var bothDirections = new List<bool>(directions);
                bothDirections.AddRange(reverseDirections);
                directions = bothDirections.ToArray();
            }
            var run = new BandwidthInteropRun(request, peer, sockets, server, directions: directions);
            run.AddReceivedHeader(receivedHeaderBytes);
            _runs.Enqueue(run);
            try
            {
                run.Start();
                long deadline = run.StartUs + ((server && request.Duration == 0 ? 86400 : request.Duration) + 10L) * 1000000;
                while (!_cancel.IsCancellationRequested)
                {
                    long now = Wire.NowMicroseconds();
                    if ((run.Sends || !server) && run.LimitReached(now)) break;
                    if (run.AllReceiversStopped || now >= deadline) break;
                    if (!run.Receives && connections.TrueForAll(socket => socket.Poll(0, SelectMode.SelectRead) && socket.Available == 0)) break;
                    if (run.Failure != null)
                    {
                        if (run.Sent > 0 || run.Received > 0) break;
                        throw new IOException(request.Protocol + " data stream: " + run.Failure);
                    }
                    _cancel.Token.WaitHandle.WaitOne(5);
                }
            }
            finally { run.Stop(); }
            _results.Enqueue(run);
            return run;
        }

        private void RunIperf2Client()
        {
            if (_settings.Udp)
            {
                RunIperf2UdpClient();
                return;
            }
            var connections = new List<Socket>();
            var returnSockets = new List<Socket>();
            TcpListener callback = null;
            try
            {
                Socket first = ConnectControl();
                connections.Add(first);
                var endpoint = (IPEndPoint)first.RemoteEndPoint;
                if (_settings.Classic > 0)
                {
                    var local = (IPEndPoint)first.LocalEndPoint;
                    int port = _settings.ReturnPort > 0 ? _settings.ReturnPort : _settings.Port;
                    callback = new TcpListener(local.Address, port);
                    callback.Start(_settings.Parallel);
                }
                byte[] header = new byte[Iperf2Wire.HeaderSize];
                Iperf2Wire.WriteHeader(header, _settings);
                for (int i = 0; i < _settings.Parallel; i++)
                {
                    Socket socket = i == 0 ? first : Connect(endpoint.Address);
                    if (i != 0) connections.Add(socket);
                    ConfigureDataSocket(socket, _settings);
                    Write(socket, header);
                }
                if (_settings.Classic != 1) RunLegacyTcp(connections, _settings, endpoint.Address.ToString(), false);
                if (callback != null)
                {
                    long deadline = HandshakeDeadline();
                    while (returnSockets.Count < _settings.Parallel)
                    {
                        _cancel.Token.ThrowIfCancellationRequested();
                        if (!callback.Server.Poll(RemainingMs(deadline) * 1000, SelectMode.SelectRead))
                            throw new TimeoutException("Timed out waiting for the iperf2 return connection.");
                        Socket returned = callback.AcceptSocket();
                        try
                        {
                            using (_cancel.Token.Register(returned.Dispose))
                            {
                                if (!((IPEndPoint)returned.RemoteEndPoint).Address.Equals(endpoint.Address)) continue;
                                // Classic return connections start directly with test data.
                                ConfigureDataSocket(returned, _settings);
                                returnSockets.Add(returned);
                                returned = null;
                            }
                        }
                        finally { returned?.Dispose(); }
                    }
                    if (_settings.Classic == 1)
                        RunLegacyTcp(connections, _settings, endpoint.Address.ToString(), false, returnConnections: returnSockets);
                    else
                        RunLegacyTcp(returnSockets, _settings, endpoint.Address.ToString(), true);
                }
            }
            finally
            {
                callback?.Stop();
                foreach (Socket socket in connections) socket.Dispose();
                foreach (Socket socket in returnSockets) socket.Dispose();
            }
        }

        private static BandwidthInteropSettings ReadIperf2TcpHeader(Socket socket, out int measured)
        {
            long deadline = HandshakeDeadline();
            byte[] head = ReadExactly(socket, 4, deadline);
            uint flags = BinaryPrimitives.ReadUInt32BigEndian(head);
            int length = Iperf2Wire.GetHeaderSize(flags);
            measured = 0;
            if (length == 4) return Iperf2Wire.ReadHeader(head, false);
            var header = new byte[length];
            head.CopyTo(header, 0);
            ReadExactly(socket, length - 4, deadline).CopyTo(header, 4);
            var settings = Iperf2Wire.ReadHeader(header, false);
            if (Iperf2Wire.RequestsTcpAck(flags)) Write(socket, Iperf2Wire.MakeTcpAck());
            if (!settings.Reverse) measured = length;
            return settings;
        }

        private void RunIperf2TcpServer(Socket first)
        {
            IPAddress address = ((IPEndPoint)first.RemoteEndPoint).Address;
            BandwidthInteropSettings request = ReadIperf2TcpHeader(first, out int measured);
            var connections = new List<Socket> { first };
            long received = measured;
            long deadline = HandshakeDeadline();
            try
            {
                ConfigureDataSocket(first, request);
                while (connections.Count < request.Parallel)
                {
                    _cancel.Token.ThrowIfCancellationRequested();
                    if (!_listener.Server.Poll(RemainingMs(deadline) * 1000, SelectMode.SelectRead))
                        throw new TimeoutException("Timed out waiting for iperf2 parallel streams.");
                    Socket socket = _listener.AcceptSocket();
                    try
                    {
                        using (_cancel.Token.Register(socket.Dispose))
                        {
                            if (!((IPEndPoint)socket.RemoteEndPoint).Address.Equals(address)) continue;
                            var candidate = ReadIperf2TcpHeader(socket, out measured);
                            if (candidate.Parallel != request.Parallel || candidate.Reverse != request.Reverse ||
                                candidate.Bidirectional != request.Bidirectional || candidate.Duration != request.Duration ||
                                candidate.Classic != request.Classic || candidate.ReturnPort != request.ReturnPort) continue;
                            ConfigureDataSocket(socket, request);
                            received += measured;
                            connections.Add(socket);
                            socket = null;
                        }
                    }
                    finally { socket?.Dispose(); }
                }
                string peer = NormalizeAddress(address).ToString();
                if (request.Classic != 1) RunLegacyTcp(connections, request, peer, true, received);
                if (request.Classic > 0)
                {
                    var callback = new BandwidthInteropSettings {
                        Protocol = "iperf2", Port = request.ReturnPort, Parallel = request.Parallel,
                        Duration = request.Duration, Bytes = request.Bytes, Length = request.Length, Bandwidth = request.Bandwidth
                    };
                    var sends = new List<Socket>();
                    try
                    {
                        for (int i = 0; i < callback.Parallel; i++)
                        {
                            Socket socket = Connect(address, callback.Port);
                            sends.Add(socket);
                            ConfigureDataSocket(socket, callback);
                        }
                        if (request.Classic == 1) RunLegacyTcp(connections, request, peer, true, received, sends);
                        else RunLegacyTcp(sends, callback, peer, false);
                    }
                    finally { foreach (Socket socket in sends) socket.Dispose(); }
                }
            }
            finally
            {
                for (int i = 1; i < connections.Count; i++) connections[i].Dispose();
            }
        }

        private void RunIperf2UdpClient()
        {
            using (Socket resolver = ConnectDatagramPeer(_settings.Port))
            using (_cancel.Token.Register(resolver.Dispose))
            {
                var peer = (IPEndPoint)resolver.RemoteEndPoint;
                byte[] first = null;
                if (IsMulticastAddress(peer.Address))
                {
                    if (_settings.Reverse || _settings.Bidirectional)
                        throw new IOException("iperf2 multicast supports forward UDP traffic.");
                    _settings.NoUdpFin = true;
                }
                if (_settings.Reverse || _settings.Bidirectional)
                {
                    first = new byte[_settings.Length];
                    Iperf2Wire.WriteHeader(first.AsSpan(Iperf2Wire.UdpHeaderSize), _settings);
                    Iperf2Wire.WriteSequence(first, 1);
                    resolver.Send(first);
                }
                RunIperf2Datagrams(resolver, null, peer, _settings, false, null, 0, first != null);
            }
        }

        private Socket ConnectDatagramPeer(int port)
        {
            IPAddress[] addresses = IPAddress.TryParse(_settings.Host, out IPAddress ip) ?
                new[] { ip } : Dns.GetHostAddresses(_settings.Host);
            foreach (IPAddress address in addresses)
            {
                if (!MatchesFamily(address)) continue;
                var socket = new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
                try
                {
                    if (_settings.BindAddress != null) socket.Bind(new IPEndPoint(_settings.BindAddress, 0));
                    if (IsMulticastAddress(address))
                    {
                        SocketOptionLevel level = address.AddressFamily == AddressFamily.InterNetwork ? SocketOptionLevel.IP : SocketOptionLevel.IPv6;
                        socket.SetSocketOption(level, SocketOptionName.MulticastTimeToLive, _settings.MulticastTtl);
                    }
                    socket.Connect(new IPEndPoint(address, port));
                    ConfigureDataSocket(socket, _settings);
                    return socket;
                }
                catch { socket.Dispose(); throw; }
            }
            throw new IOException("No address of the requested family was found.");
        }

        private void ServeIperf2Udp()
        {
            byte[] buffer = new byte[65536];
            EndPoint peer = AnyEndpoint(_iperf2UdpListener.AddressFamily);
            while (!_cancel.IsCancellationRequested)
            {
                if (_runs.Count >= 16 || _results.Count >= 16 || !_iperf2UdpListener.Poll(100000, SelectMode.SelectRead)) continue;
                int read = _iperf2UdpListener.ReceiveFrom(buffer, ref peer);
                if (read < Iperf2Wire.UdpHeaderSize + 4) continue;
                var endpoint = (IPEndPoint)peer;
                try
                {
                    var request = Iperf2Wire.ReadHeader(buffer.AsSpan(Iperf2Wire.UdpHeaderSize, read - Iperf2Wire.UdpHeaderSize), true);
                    if (Iperf2Wire.ReadSequence(buffer, request.WideCounter) <= 0) continue;
                    request.Length = read;
                    if (_settings.BindAddress != null && IsMulticastAddress(_settings.BindAddress))
                    {
                        if (request.Reverse || request.Bidirectional)
                            throw new IOException("iperf2 multicast supports forward UDP traffic.");
                        request.NoUdpFin = true;
                    }
                    IPEndPoint forward = null;
                    if (request.Iperf2UdpPair)
                    {
                        forward = FindIperf2UdpForward(endpoint, request, buffer, out read);
                        if (forward != null)
                        {
                            request.Reverse = false;
                            request.Bidirectional = true;
                        }
                    }
                    RunIperf2Datagrams(_iperf2UdpListener, endpoint, endpoint, request, true, buffer, read, forwardPeer: forward);
                    Volatile.Write(ref _error, null);
                    if (_settings.OneOff) break;
                }
                catch (Exception e) when (e is IOException || e is ArgumentException || e is TimeoutException || e is SocketException)
                {
                    if (!_cancel.IsCancellationRequested) Volatile.Write(ref _error, e.Message);
                }
            }
        }

        private IPEndPoint FindIperf2UdpForward(IPEndPoint reverse, BandwidthInteropSettings request, byte[] buffer, out int length)
        {
            // iperf2 2.2.2 opens the reverse flow first and then sends from a separate socket.
            long deadline = Wire.NowMicroseconds() + 250000;
            EndPoint from = AnyEndpoint(_iperf2UdpListener.AddressFamily);
            while (!_cancel.IsCancellationRequested && Wire.NowMicroseconds() < deadline)
            {
                if (!_iperf2UdpListener.Poll(10000, SelectMode.SelectRead)) continue;
                int read = _iperf2UdpListener.ReceiveFrom(buffer, ref from);
                var endpoint = (IPEndPoint)from;
                if (read < Iperf2Wire.UdpHeaderSize + 4 || endpoint.Port == reverse.Port ||
                    !endpoint.Address.Equals(reverse.Address)) continue;
                try
                {
                    var forward = Iperf2Wire.ReadHeader(buffer.AsSpan(Iperf2Wire.UdpHeaderSize, read - Iperf2Wire.UdpHeaderSize), true);
                    if (!forward.NoUdpFin || forward.Reverse || forward.Bidirectional || forward.Classic > 0 ||
                        forward.Duration != request.Duration || forward.Bytes != request.Bytes ||
                        forward.WideCounter != request.WideCounter || Iperf2Wire.ReadSequence(buffer, forward.WideCounter) <= 0) continue;
                    length = read;
                    return endpoint;
                }
                catch (IOException) { }
                catch (ArgumentException) { }
            }
            length = 0;
            return null;
        }

        private void RunIperf2Datagrams(Socket socket, IPEndPoint unconnectedPeer, IPEndPoint peer,
            BandwidthInteropSettings request, bool server, byte[] first, int firstLength, bool sentSetup = false,
            IPEndPoint forwardPeer = null)
        {
            (List<Socket> sockets, bool[] directions) = GetLegacyFlows(new List<Socket> { socket }, request, server);
            List<IPEndPoint> peers = null;
            if (unconnectedPeer != null)
            {
                peers = new List<IPEndPoint>();
                foreach (bool send in directions) peers.Add(send ? unconnectedPeer : forwardPeer ?? unconnectedPeer);
            }
            var run = new BandwidthInteropRun(request, NormalizeAddress(peer.Address).ToString(), sockets, server, peers, directions);
            if (firstLength > 0 && run.Receives) run.RecordFirstDatagram(first, firstLength);
            if (sentSetup) run.SeedDatagramSender(1);
            _runs.Enqueue(run);
            try
            {
                run.Start();
                long deadline = run.StartUs + (request.Duration > 0 ? request.Duration + 5L : 86400L) * 1000000;
                while (!_cancel.IsCancellationRequested)
                {
                    long now = Wire.NowMicroseconds();
                    if ((run.Sends && run.LimitReached(now)) || (!run.Sends && run.DatagramFinished) || now >= deadline) break;
                    if (run.Failure != null) throw new IOException("iperf2 UDP data stream: " + run.Failure);
                    _cancel.Token.WaitHandle.WaitOne(5);
                }
            }
            finally { run.Stop(); }

            if (!_cancel.IsCancellationRequested)
            {
                try
                {
                    if (!request.NoUdpFin && run.Receives && run.DatagramFinished)
                        SendIperf2Report(socket, unconnectedPeer, request, run);
                    if (run.Sends) FinishIperf2Sender(socket, unconnectedPeer, request, run);
                }
                catch (SocketException e) when ((run.Sent > 0 || run.Received > 0) &&
                    (e.SocketErrorCode == SocketError.ConnectionRefused || e.SocketErrorCode == SocketError.ConnectionReset))
                {
                    // The peer can close its UDP socket after exchanging the last report.
                }
            }
            _results.Enqueue(run);
        }

        private static void SendIperf2Report(Socket socket, IPEndPoint peer, BandwidthInteropSettings request, BandwidthInteropRun run)
        {
            byte[] report = Iperf2Wire.MakeReport(run, request.WideCounter);
            if (peer == null) socket.Send(report);
            else socket.SendTo(report, peer);
        }

        private void FinishIperf2Sender(Socket socket, IPEndPoint unconnectedPeer, BandwidthInteropSettings request, BandwidthInteropRun run)
        {
            var fin = new byte[request.Length];
            Iperf2Wire.WriteHeader(fin.AsSpan(Iperf2Wire.UdpHeaderSize), request);
            var report = new byte[65536];
            bool receivedReport = false;
            for (int attempt = 1; attempt <= 4 && !_cancel.IsCancellationRequested; attempt++)
            {
                Iperf2Wire.WriteSequence(fin, -(run.FirstSequence + attempt));
                if (unconnectedPeer == null) socket.Send(fin);
                else socket.SendTo(fin, unconnectedPeer);
                if (request.NoUdpFin) break;
                long deadline = Wire.NowMicroseconds() + 200000;
                while (!_cancel.IsCancellationRequested && Wire.NowMicroseconds() < deadline)
                {
                    if (!socket.Poll(10000, SelectMode.SelectRead)) continue;
                    EndPoint from = AnyEndpoint(socket.AddressFamily);
                    int length = unconnectedPeer == null ? socket.Receive(report) : socket.ReceiveFrom(report, ref from);
                    if (unconnectedPeer != null && !unconnectedPeer.Equals(from)) continue;
                    if (Iperf2Wire.ReadReport(run, report.AsSpan(0, length)))
                    {
                        if (!run.Receives) return;
                        // The peer may still be waiting for its report and retransmit the FIN.
                        if (!receivedReport) deadline = Wire.NowMicroseconds() + 250000;
                        receivedReport = true;
                    }
                    else if (run.Receives && length >= Iperf2Wire.UdpHeaderSize &&
                        Iperf2Wire.ReadSequence(report, request.WideCounter) < 0)
                    {
                        SendIperf2Report(socket, unconnectedPeer, request, run);
                    }
                }
                if (receivedReport) return;
            }
        }
    }

    public sealed partial class BandwidthInteropSession
    {
        private const int BtestPortOffset = 256;
        private const byte BtestHello = 1, BtestMd5 = 2, BtestEcSrp5 = 3, BtestStatus = 7;

        private static byte ReadBtestMarker(Socket socket, out ushort token)
        {
            byte[] marker = ReadExactly(socket, 4, HandshakeDeadline());
            token = BinaryPrimitives.ReadUInt16BigEndian(marker.AsSpan(1));
            if (marker[3] != 0 || (marker[0] != BtestHello && token != 0))
                throw new IOException("Unsupported MikroTik btest handshake marker.");
            return marker[0];
        }

        private static void WriteBtestMarker(Socket socket, byte marker, ushort token = 0)
        {
            Write(socket, new byte[] { marker, (byte)(token >> 8), (byte)token, 0 });
        }

        private static byte[] MakeBtestCommand(BandwidthInteropSettings settings)
        {
            var command = new byte[16];
            command[0] = settings.Udp ? (byte)0 : (byte)1;
            command[1] = settings.Bidirectional ? (byte)3 : (settings.Reverse ? (byte)2 : (byte)1);
            command[2] = settings.RandomData ? (byte)0 : (byte)1;
            command[3] = settings.Parallel > 1 ? (byte)settings.Parallel : (byte)0;
            BinaryPrimitives.WriteUInt16LittleEndian(command.AsSpan(4), (ushort)settings.Length);
            BinaryPrimitives.WriteUInt32LittleEndian(command.AsSpan(8), (uint)settings.RemoteBandwidth);
            BinaryPrimitives.WriteUInt32LittleEndian(command.AsSpan(12), (uint)settings.Bandwidth);
            return command;
        }

        private static BandwidthInteropSettings ReadBtestCommand(Socket control)
        {
            byte[] message = ReadExactly(control, 16, HandshakeDeadline());
            if (message[0] > 1 || message[1] < 1 || message[1] > 3 || message[2] > 1 || message[3] > 128)
                throw new IOException("Unsupported MikroTik btest mode or connection count.");
            var request = new BandwidthInteropSettings {
                Protocol = "btest", Udp = message[0] == 0, Reverse = message[1] == 2,
                Bidirectional = message[1] == 3, RandomData = message[2] == 0, Duration = 86400,
                Parallel = Math.Max(1, (int)message[3]),
                Length = BinaryPrimitives.ReadUInt16LittleEndian(message.AsSpan(4)),
                Bandwidth = BinaryPrimitives.ReadUInt32LittleEndian(message.AsSpan(8)),
                RemoteBandwidth = BinaryPrimitives.ReadUInt32LittleEndian(message.AsSpan(12))
            };
            if (request.Length == 0) request.Length = request.Udp ? 1500 : 32768;
            request.Validate();
            return request;
        }

        private void RunBtestClient()
        {
            using (Socket control = ConnectControl())
            using (_cancel.Token.Register(control.Dispose))
            {
                control.NoDelay = true;
                if (ReadBtestMarker(control, out ushort greetingToken) != BtestHello || greetingToken != 0)
                    throw new IOException("Expected MikroTik btest greeting.");
                Write(control, MakeBtestCommand(_settings));
                byte auth = ReadBtestMarker(control, out ushort token);
                if (auth != BtestHello)
                {
                    try
                    {
                        BtestAuthenticateClient(control, auth);
                        if (ReadBtestMarker(control, out token) != BtestHello)
                            throw new IOException("The server did not accept the credentials.");
                    }
                    catch (Exception e) when (e is IOException || e is SocketException || e is TimeoutException)
                    {
                        throw new IOException("MikroTik btest authentication failed: " + e.Message, e);
                    }
                }

                var peer = (IPEndPoint)control.RemoteEndPoint;
                if (!_settings.Udp)
                {
                    RunBtestTcpClient(control, peer, token);
                    return;
                }

                int serverPort = BinaryPrimitives.ReadUInt16BigEndian(ReadExactly(control, 2, HandshakeDeadline()));
                int count = _settings.Reverse ? 1 : _settings.Parallel;
                if (serverPort == 0 || serverPort > 65536 - BtestPortOffset - count)
                    throw new IOException("Invalid MikroTik btest UDP port.");

                var local = (IPEndPoint)control.LocalEndPoint;
                var sockets = new List<Socket>();
                var directions = new List<bool>();
                try
                {
                    for (int i = 0; i < count; i++)
                    {
                        Socket udp = OpenBtestUdp(local.Address, serverPort + BtestPortOffset + i);
                        if (!_settings.Reverse) { sockets.Add(udp); directions.Add(true); }
                        if (i == 0 && (_settings.Reverse || _settings.Bidirectional)) { sockets.Add(udp); directions.Add(false); }
                        udp.Connect(new IPEndPoint(peer.Address, serverPort));
                        if (_settings.Nat) udp.Send(Array.Empty<byte>());
                    }
                    RunBtestUdp(control, _settings, peer.Address.ToString(), false, sockets, directions.ToArray());
                }
                finally { foreach (Socket socket in sockets) socket.Dispose(); }
            }
        }

        private void RunBtestServer(Socket control)
        {
            control.NoDelay = true;
            WriteBtestMarker(control, BtestHello);
            BandwidthInteropSettings request = ReadBtestCommand(control);
            if (_settings.User != null) BtestAuthenticateServer(control);
            ushort token = 0;
            if (!request.Udp && request.Parallel > 1)
            {
                var tokenBytes = new byte[2];
                RandomNumberGenerator.Fill(tokenBytes);
                token = (ushort)(BinaryPrimitives.ReadUInt16BigEndian(tokenBytes) | 0x0101);
            }
            WriteBtestMarker(control, BtestHello, token);

            var peer = (IPEndPoint)control.RemoteEndPoint;
            if (!request.Udp)
            {
                RunBtestTcpServer(control, peer, request, token);
                return;
            }

            var local = (IPEndPoint)control.LocalEndPoint;
            IPAddress bind = NormalizeAddress(local.Address);
            IPAddress remote = NormalizeAddress(peer.Address);
            using (Socket udp = OpenBtestServerUdp(bind, request.Parallel))
            using (_cancel.Token.Register(udp.Dispose))
            {
                int port = ((IPEndPoint)udp.LocalEndPoint).Port;
                var sockets = new List<Socket>();
                var directions = new List<bool>();
                var peers = new List<IPEndPoint>();
                int clientPort = port + BtestPortOffset;
                if (request.Reverse || request.Bidirectional)
                {
                    sockets.Add(udp); directions.Add(true); peers.Add(new IPEndPoint(remote, clientPort));
                }
                if (!request.Reverse)
                {
                    for (int i = 0; i < request.Parallel; i++)
                    {
                        sockets.Add(udp); directions.Add(false); peers.Add(new IPEndPoint(remote, clientPort + i));
                    }
                }
                if (request.Parallel == 1)
                {
                    udp.Connect(peers[0]);
                    peers = null;
                }
                var reply = new byte[2];
                BinaryPrimitives.WriteUInt16BigEndian(reply, (ushort)port);
                Write(control, reply);
                RunBtestUdp(control, request, remote.ToString(), true, sockets, directions.ToArray(), peers);
            }
        }

        private void RunBtestTcpClient(Socket control, IPEndPoint peer, ushort token)
        {
            if (_settings.Parallel > 1 && token == 0) throw new IOException("The MikroTik btest server did not negotiate multiple TCP streams.");
            var connections = new List<Socket> { control };
            try
            {
                for (int i = 1; i < _settings.Parallel; i++)
                {
                    Socket socket = Connect(peer.Address);
                    connections.Add(socket);
                    using (_cancel.Token.Register(socket.Dispose))
                    {
                        if (ReadBtestMarker(socket, out ushort hello) != BtestHello || hello != 0)
                            throw new IOException("Expected a secondary MikroTik btest greeting.");
                        var join = new byte[16];
                        BinaryPrimitives.WriteUInt16BigEndian(join, token);
                        join[2] = 2;
                        Write(socket, join);
                        if (ReadBtestMarker(socket, out ushort echoed) != BtestHello || echoed != token)
                            throw new IOException("MikroTik btest rejected a secondary TCP stream.");
                    }
                }
                RunLegacyTcp(connections, _settings, peer.Address.ToString(), false);
            }
            finally { for (int i = 1; i < connections.Count; i++) connections[i].Dispose(); }
        }

        private void RunBtestTcpServer(Socket control, IPEndPoint peer, BandwidthInteropSettings request, ushort token)
        {
            var connections = new List<Socket> { control };
            long deadline = HandshakeDeadline();
            try
            {
                while (connections.Count < request.Parallel)
                {
                    _cancel.Token.ThrowIfCancellationRequested();
                    if (!_listener.Server.Poll(RemainingMs(deadline) * 1000, SelectMode.SelectRead))
                        throw new TimeoutException("Timed out waiting for MikroTik btest TCP streams.");
                    Socket socket = _listener.AcceptSocket();
                    try
                    {
                        using (_cancel.Token.Register(socket.Dispose))
                        {
                            if (!((IPEndPoint)socket.RemoteEndPoint).Address.Equals(peer.Address)) continue;
                            WriteBtestMarker(socket, BtestHello);
                            byte[] join = ReadExactly(socket, 16, deadline);
                            if (join[2] != 2 || BinaryPrimitives.ReadUInt16BigEndian(join) != token) continue;
                            WriteBtestMarker(socket, BtestHello, token);
                            connections.Add(socket);
                            socket = null;
                        }
                    }
                    finally { socket?.Dispose(); }
                }
                RunLegacyTcp(connections, request, NormalizeAddress(peer.Address).ToString(), true);
            }
            finally { for (int i = 1; i < connections.Count; i++) connections[i].Dispose(); }
        }

        private static Socket OpenBtestServerUdp(IPAddress address, int connections)
        {
            // The client derives its own ports from the server port.
            int lastPort = 65536 - BtestPortOffset - connections;
            for (int attempt = 0; attempt < 8; attempt++)
            {
                Socket socket = OpenBtestUdp(address, 0);
                if (((IPEndPoint)socket.LocalEndPoint).Port <= lastPort) return socket;
                socket.Dispose();
            }
            throw new IOException("Cannot allocate a valid MikroTik btest UDP port.");
        }

        private static Socket OpenBtestUdp(IPAddress address, int port)
        {
            var socket = new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            try
            {
                socket.Bind(new IPEndPoint(address, port));
                Wire.DisableUdpConnectionReset(socket);
                socket.SendTimeout = 500;
                socket.ReceiveBufferSize = 1024 * 1024;
                return socket;
            }
            catch { socket.Dispose(); throw; }
        }

        private void RunBtestUdp(Socket control, BandwidthInteropSettings request, string peer, bool server,
            List<Socket> sockets, bool[] directions, List<IPEndPoint> datagramPeers = null)
        {
            var run = new BandwidthInteropRun(request, peer, sockets, server, datagramPeers, directions);
            _runs.Enqueue(run);
            try
            {
                run.Start();
                long nextStatus = Wire.NowMicroseconds() + 1000000;
                long lastBytes = 0;
                uint sequence = 0;
                while (!_cancel.IsCancellationRequested)
                {
                    long now = Wire.NowMicroseconds();
                    if (run.LimitReached(now)) break;
                    if (control.Poll(10000, SelectMode.SelectRead))
                    {
                        if (control.Available == 0) break;
                        if (control.Available < 12)
                        {
                            _cancel.Token.WaitHandle.WaitOne(5);
                            continue;
                        }
                        byte[] feedback = ReadExactly(control, 12, HandshakeDeadline());
                        if (feedback[0] != BtestStatus) throw new IOException("Invalid MikroTik btest status message.");
                        if (request.Bandwidth == 0 && run.Sends)
                        {
                            uint amount = BinaryPrimitives.ReadUInt32LittleEndian(feedback.AsSpan(8));
                            if (amount > 0) run.SetPacing(Math.Min(uint.MaxValue, amount * 12L));
                        }
                    }
                    if (run.Failure != null) throw new IOException("MikroTik btest UDP data stream: " + run.Failure);
                    if (now < nextStatus) continue;
                    byte[] status = new byte[12];
                    long received = run.Received;
                    status[0] = BtestStatus;
                    status[1] = 0x80;
                    BinaryPrimitives.WriteUInt32LittleEndian(status.AsSpan(4), ++sequence);
                    BinaryPrimitives.WriteUInt32LittleEndian(status.AsSpan(8), (uint)Math.Min(uint.MaxValue, received - lastBytes));
                    Write(control, status);
                    lastBytes = received;
                    nextStatus = now + 1000000;
                }
            }
            catch (SocketException e) when ((run.Sent > 0 || run.Received > 0) &&
                (e.SocketErrorCode == SocketError.ConnectionReset || e.SocketErrorCode == SocketError.ConnectionAborted ||
                    e.SocketErrorCode == SocketError.Shutdown))
            {
                // A timed client can close while the server sends the final status update.
            }
            finally { run.Stop(); }
            _results.Enqueue(run);
        }

        private void BtestAuthenticateClient(Socket control, byte mode)
        {
            if (_settings.User == null || _settings.Password == null)
                throw new IOException("MikroTik btest requires -InteropCredential.");
            byte[] secret = GetBtestPassword();
            try
            {
                if (mode == BtestMd5)
                {
                    byte[] challenge = ReadExactly(control, 16, HandshakeDeadline());
                    byte[] reply = BtestMd5Reply(_settings.User, secret, challenge);
                    try { Write(control, reply); }
                    finally { CryptographicOperations.ZeroMemory(reply); }
                }
                else if (mode == BtestEcSrp5)
                    BtestExchangeSrp(control, secret, false);
                else throw new IOException("Unsupported MikroTik btest authentication mode.");
            }
            finally { CryptographicOperations.ZeroMemory(secret); }
        }

        private void BtestAuthenticateServer(Socket control)
        {
            byte[] secret = GetBtestPassword();
            try
            {
                if (_settings.LegacyAuth)
                {
                    var challenge = new byte[16];
                    RandomNumberGenerator.Fill(challenge);
                    WriteBtestMarker(control, BtestMd5);
                    Write(control, challenge);
                    byte[] received = ReadExactly(control, 48, HandshakeDeadline());
                    byte[] expected = BtestMd5Reply(_settings.User, secret, challenge);
                    bool match;
                    try { match = CryptographicOperations.FixedTimeEquals(received, expected); }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(received);
                        CryptographicOperations.ZeroMemory(expected);
                    }
                    if (!match) throw new IOException("MikroTik btest credentials do not match.");
                }
                else
                {
                    WriteBtestMarker(control, BtestEcSrp5);
                    BtestExchangeSrp(control, secret, true);
                }
            }
            finally { CryptographicOperations.ZeroMemory(secret); }
        }

        private byte[] GetBtestPassword()
        {
            var chars = new char[_settings.Password.Length];
            IntPtr pointer = Marshal.SecureStringToGlobalAllocUnicode(_settings.Password);
            try
            {
                for (int i = 0; i < chars.Length; i++) chars[i] = (char)Marshal.ReadInt16(pointer, i * 2);
                return Encoding.UTF8.GetBytes(chars);
            }
            finally
            {
                Array.Clear(chars, 0, chars.Length);
                Marshal.ZeroFreeGlobalAllocUnicode(pointer);
            }
        }

        private static byte[] BtestMd5Reply(string user, byte[] secret, byte[] challenge)
        {
            var bytes = new byte[secret.Length + 16];
            var reply = new byte[48];
            byte[] hashed = null;
            try
            {
                secret.CopyTo(bytes, 0);
                challenge.CopyTo(bytes, secret.Length);
                using (MD5 md5 = MD5.Create())
                {
                    hashed = md5.ComputeHash(bytes);
                    hashed.CopyTo(bytes, secret.Length);
                    byte[] result = md5.ComputeHash(bytes);
                    try { result.CopyTo(reply, 0); }
                    finally { CryptographicOperations.ZeroMemory(result); }
                }
                byte[] name = Encoding.UTF8.GetBytes(user);
                if (name.Length > 32) throw new IOException("MikroTik legacy btest usernames must fit in 32 bytes.");
                name.CopyTo(reply, 16);
                return reply;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
                if (hashed != null) CryptographicOperations.ZeroMemory(hashed);
            }
        }
    }

    internal static class BtestSrp
    {
        private static readonly BigInteger Prime = (BigInteger.One << 255) - 19;
        private static readonly BigInteger Order = (BigInteger.One << 252) +
            BigInteger.Parse("27742317777372353535851937790883648493", CultureInfo.InvariantCulture);
        private static readonly BigInteger Shift = Mod(486662 * Invert(3));
        private static readonly BigInteger CurveA = Mod(1 - 486662 * Shift);
        private static readonly BigInteger RootOfMinusOne = BigInteger.ModPow(2, (Prime - 1) / 4, Prime);
        private static readonly Point Generator = Lift(9, false);

        internal readonly struct Point
        {
            internal BigInteger X { get; }
            internal BigInteger Y { get; }
            internal bool IsFinite { get; }

            internal Point(BigInteger x, BigInteger y)
            {
                X = x;
                Y = y;
                IsFinite = true;
            }
        }

        private static BigInteger Mod(BigInteger value)
        {
            BigInteger reduced = value % Prime;
            return reduced.Sign < 0 ? reduced + Prime : reduced;
        }

        private static BigInteger Invert(BigInteger value)
        {
            return BigInteger.ModPow(Mod(value), Prime - 2, Prime);
        }

        private static Point Lift(BigInteger u, bool odd)
        {
            u = Mod(u);
            BigInteger square = Mod(u * (u * (u + 486662) + 1));
            BigInteger y = BigInteger.ModPow(square, (Prime + 3) / 8, Prime);
            if (Mod(y * y) != square) y = Mod(y * RootOfMinusOne);
            if (Mod(y * y) != square || (y.IsZero && odd)) return default;
            if (y.IsEven == odd) y = Prime - y;
            return new Point(Mod(u + Shift), y);
        }

        internal static Point Add(Point p, Point q)
        {
            if (!p.IsFinite) return q;
            if (!q.IsFinite) return p;
            if (p.X == q.X && (p.Y != q.Y || p.Y.IsZero)) return default;
            BigInteger slope = p.X == q.X ? Mod((3 * p.X * p.X + CurveA) * Invert(2 * p.Y)) :
                Mod((q.Y - p.Y) * Invert(q.X - p.X));
            BigInteger x = Mod(slope * slope - p.X - q.X);
            return new Point(x, Mod(slope * (p.X - x) - p.Y));
        }

        internal static Point Multiply(Point point, BigInteger scalar)
        {
            Point result = default;
            for (; scalar > 0; scalar >>= 1)
            {
                if (!scalar.IsEven) result = Add(result, point);
                point = Add(point, point);
            }
            return result;
        }

        internal static Point PublicKey(BigInteger scalar) => Multiply(Generator, scalar);

        internal static BigInteger Integer(ReadOnlySpan<byte> bytes) => new BigInteger(bytes, isUnsigned: true, isBigEndian: true);

        private static byte[] FixedWidth(BigInteger integer)
        {
            byte[] raw = integer.ToByteArray(isUnsigned: true, isBigEndian: true);
            var result = new byte[32];
            raw.AsSpan(Math.Max(0, raw.Length - result.Length)).CopyTo(result.AsSpan(Math.Max(0, result.Length - raw.Length)));
            CryptographicOperations.ZeroMemory(raw);
            return result;
        }

        internal static byte[] Encode(Point point)
        {
            if (!point.IsFinite) throw new IOException("Invalid MikroTik EC-SRP5 point.");
            return FixedWidth(Mod(point.X - Shift));
        }

        internal static Point Decode(ReadOnlySpan<byte> bytes, byte parity)
        {
            BigInteger x = Integer(bytes);
            Point point = parity <= 1 && x < Prime ? Lift(x, parity == 1) : default;
            if (!point.IsFinite || !Multiply(point, 8).IsFinite)
                throw new IOException("Invalid MikroTik EC-SRP5 public key.");
            return point;
        }

        internal static void RequirePrimeSubgroup(Point point)
        {
            if (!point.IsFinite || Multiply(point, Order).IsFinite)
                throw new IOException("Invalid MikroTik EC-SRP5 public key subgroup.");
        }

        internal static BigInteger Nonce()
        {
            var random = new byte[32];
            try
            {
                BigInteger scalar;
                do
                {
                    RandomNumberGenerator.Fill(random);
                    random[0] &= 0x1F;
                    scalar = Integer(random);
                } while (scalar.IsZero || scalar >= Order);
                return scalar;
            }
            finally { CryptographicOperations.ZeroMemory(random); }
        }

        internal static byte[] Digest(byte[] first, byte[] second = null, byte[] third = null)
        {
            using (var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
            {
                hash.AppendData(first);
                if (second != null) hash.AppendData(second);
                if (third != null) hash.AppendData(third);
                return hash.GetHashAndReset();
            }
        }

        internal static BigInteger PasswordScalar(string user, byte[] secret, byte[] salt)
        {
            byte[] prefix = Encoding.UTF8.GetBytes(user + ":");
            byte[] inner = Digest(prefix, secret);
            byte[] digest = null;
            try
            {
                digest = Digest(salt, inner);
                return Integer(digest) % Order;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(inner);
                if (digest != null) CryptographicOperations.ZeroMemory(digest);
            }
        }

        internal static Point PasswordMask(Point validator, bool odd)
        {
            byte[] seed = Digest(Encode(validator));
            for (int attempt = 0; attempt < 256; attempt++)
            {
                Point point = Lift(Integer(Digest(seed)), odd);
                if (point.IsFinite) return point;
                seed = FixedWidth(Integer(seed) + 1);
            }
            throw new IOException("Could not derive the MikroTik EC-SRP5 password mask.");
        }

        internal static BigInteger ClientScalar(BigInteger secret, BigInteger validator, byte[] transcript)
        {
            return (secret + validator * Integer(transcript)) % Order;
        }
    }

    public sealed partial class BandwidthInteropSession
    {
        private static byte[] BtestReadSrp(Socket control, int minimum, int maximum)
        {
            long deadline = HandshakeDeadline();
            int size = ReadExactly(control, 1, deadline)[0];
            if (size < minimum || size > maximum) throw new IOException("Invalid MikroTik EC-SRP5 frame length.");
            return ReadExactly(control, size, deadline);
        }

        private static void BtestWriteSrp(Socket control, byte[] frame)
        {
            Write(control, new[] { checked((byte)frame.Length) });
            Write(control, frame);
        }

        private void BtestExchangeSrp(Socket control, byte[] password, bool server)
        {
            byte[] user = Encoding.UTF8.GetBytes(_settings.User);
            if (user.Length == 0 || user.Length > 221 || Array.IndexOf(user, (byte)0) >= 0)
                throw new IOException("Invalid MikroTik EC-SRP5 username.");

            BigInteger ephemeral = BtestSrp.Nonce();
            BtestSrp.Point local = BtestSrp.PublicKey(ephemeral);
            byte[] transcript;
            BtestSrp.Point sharedPoint;

            if (server)
            {
                byte[] hello = BtestReadSrp(control, 35, 255);
                int nameLength = hello.Length - 34;
                if (hello[nameLength] != 0 || !CryptographicOperations.FixedTimeEquals(hello.AsSpan(0, nameLength), user))
                    throw new IOException("MikroTik btest credentials do not match.");
                byte[] clientX = hello.AsSpan(nameLength + 1, 32).ToArray();
                BtestSrp.Point client = BtestSrp.Decode(clientX, hello[hello.Length - 1]);
                BtestSrp.RequirePrimeSubgroup(client);
                var salt = new byte[16];
                RandomNumberGenerator.Fill(salt);
                BtestSrp.Point validator = BtestSrp.PublicKey(BtestSrp.PasswordScalar(_settings.User, password, salt));
                BtestSrp.Point blinded = BtestSrp.Add(local, BtestSrp.PasswordMask(validator, false));
                byte[] serverX = BtestSrp.Encode(blinded);
                var challenge = new byte[49];
                serverX.CopyTo(challenge, 0);
                challenge[32] = blinded.Y.IsEven ? (byte)0 : (byte)1;
                salt.CopyTo(challenge, 33);
                BtestWriteSrp(control, challenge);
                transcript = BtestSrp.Digest(clientX, serverX);
                BtestSrp.Point verifiedClient = BtestSrp.Add(client, BtestSrp.Multiply(validator, BtestSrp.Integer(transcript)));
                sharedPoint = BtestSrp.Multiply(verifiedClient, ephemeral);
            }
            else
            {
                byte[] clientX = BtestSrp.Encode(local);
                var hello = new byte[user.Length + 34];
                user.CopyTo(hello, 0);
                clientX.CopyTo(hello, user.Length + 1);
                hello[hello.Length - 1] = local.Y.IsEven ? (byte)0 : (byte)1;
                BtestWriteSrp(control, hello);
                byte[] challenge = BtestReadSrp(control, 49, 49);
                var serverX = challenge.AsSpan(0, 32).ToArray();
                byte[] salt = challenge.AsSpan(33, 16).ToArray();
                BigInteger scalar = BtestSrp.PasswordScalar(_settings.User, password, salt);
                BtestSrp.Point validator = BtestSrp.PublicKey(scalar);
                BtestSrp.Point unblinded = BtestSrp.Add(BtestSrp.Decode(serverX, challenge[32]),
                    BtestSrp.PasswordMask(validator, true));
                BtestSrp.RequirePrimeSubgroup(unblinded);
                transcript = BtestSrp.Digest(clientX, serverX);
                sharedPoint = BtestSrp.Multiply(unblinded, BtestSrp.ClientScalar(ephemeral, scalar, transcript));
            }

            byte[] shared = BtestSrp.Encode(sharedPoint);
            byte[] clientProof = BtestSrp.Digest(transcript, shared);
            byte[] serverProof = BtestSrp.Digest(transcript, clientProof, shared);
            byte[] received = null;
            try
            {
                if (server)
                {
                    received = BtestReadSrp(control, 32, 32);
                    if (!CryptographicOperations.FixedTimeEquals(received, clientProof))
                        throw new IOException("MikroTik btest credentials do not match.");
                    BtestWriteSrp(control, serverProof);
                }
                else
                {
                    BtestWriteSrp(control, clientProof);
                    received = BtestReadSrp(control, 32, 32);
                    if (!CryptographicOperations.FixedTimeEquals(received, serverProof))
                        throw new IOException("MikroTik btest server proof does not match.");
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(shared);
                CryptographicOperations.ZeroMemory(clientProof);
                CryptographicOperations.ZeroMemory(serverProof);
                if (received != null) CryptographicOperations.ZeroMemory(received);
            }
        }
    }

    public sealed class Counter
    {
        private long _value;
        public long Value { get { return Interlocked.Read(ref _value); } }
        public void Add(long amount) { Interlocked.Add(ref _value, amount); }
    }

    public sealed partial class PacketObservation : IDisposable
    {
        public sealed class Totals
        {
            public string Layer { get; internal set; }
            public long InBytes { get; internal set; }
            public long TcpSinkIngressBytes { get; internal set; }
            public long OutBytes { get; internal set; }
            public long InPackets { get; internal set; }
            public long OutPackets { get; internal set; }
            public long Drops { get; internal set; }
            public bool Valid { get; internal set; }
        }

        private sealed class Owner
        {
            public readonly Totals Counts = new Totals();
            public bool Failed;
            public bool ExpectIn, ExpectOut;
        }

        private readonly struct Address : IEquatable<Address>
        {
            public readonly ulong High, Low;

            public Address(byte[] bytes, int offset, bool ipv6)
            {
                High = ipv6 ? BinaryPrimitives.ReadUInt64BigEndian(new ReadOnlySpan<byte>(bytes, offset, 8)) : 0;
                Low = ipv6 ? BinaryPrimitives.ReadUInt64BigEndian(new ReadOnlySpan<byte>(bytes, offset + 8, 8)) :
                    0xffff00000000UL | BinaryPrimitives.ReadUInt32BigEndian(new ReadOnlySpan<byte>(bytes, offset, 4));
            }

            public bool Equals(Address other) { return High == other.High && Low == other.Low; }
            public override bool Equals(object other) { return other is Address && Equals((Address)other); }
            public override int GetHashCode() { return HashCode.Combine(High, Low); }
        }

        private readonly struct Flow : IEquatable<Flow>
        {
            public readonly Address Source, Destination;
            public readonly int SourcePort, DestinationPort, Protocol, Interface;

            public Flow(Address from, int fromPort, Address to, int toPort, int protocol, int index)
            {
                Source = from; Destination = to; SourcePort = fromPort; DestinationPort = toPort;
                Protocol = protocol; Interface = index;
            }

            public bool Equals(Flow other)
            {
                return Source.Equals(other.Source) && Destination.Equals(other.Destination) &&
                    SourcePort == other.SourcePort && DestinationPort == other.DestinationPort &&
                    Protocol == other.Protocol && Interface == other.Interface;
            }
            public override bool Equals(object other) { return other is Flow && Equals((Flow)other); }
            public override int GetHashCode() { return HashCode.Combine(Source, Destination, SourcePort, DestinationPort, Protocol, Interface); }
        }

        private sealed class Binding
        {
            public Owner Owner;
            public bool Outgoing, Multicast, TcpSinkIngress, Removed;
            public ulong Token, Key;
        }

        private sealed class Fragments
        {
            public long Created, PendingBytes, PendingPackets;
            public List<Binding> Matches;
            private int contiguous, end = -1;
            private System.Collections.BitArray later;

            public bool Complete(int offset, int size, bool more)
            {
                int limit = (offset + size + 7) / 8;
                int start = offset / 8;
                if (!more) end = limit;
                if (start <= contiguous)
                {
                    contiguous = Math.Max(contiguous, limit);
                    while (later != null && contiguous < later.Length && later[contiguous]) contiguous++;
                }
                else
                {
                    if (later == null) later = new System.Collections.BitArray(8192);
                    for (int i = start; i < limit; ++i) later[i] = true;
                }
                return end >= 0 && contiguous >= end;
            }
        }

        private sealed class Registration : IDisposable
        {
            public PacketObservation Observer;
            public Flow Forward, Reverse;
            public Binding Outgoing, Incoming;
            public string RemoveOwner;

            public void Dispose()
            {
                var observer = Interlocked.Exchange(ref Observer, null);
                if (observer == null) { return; }
                lock (observer._gate)
                {
                    if (Outgoing != null) { observer.Remove(Forward, Outgoing); }
                    if (Incoming != null) { observer.Remove(Reverse, Incoming); }
                    if (RemoveOwner != null) { observer._owners.Remove(RemoveOwner); }
                }
            }
        }

        [StructLayout(LayoutKind.Sequential, Size = 20)]
        private struct PacketAddress
        {
            public ushort Family, Protocol;
            public int Interface;
            public ushort Hardware;
            public byte Type, Length;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PacketFilter
        {
            public ushort Code;
            public byte True, False;
            public uint Value;
            public PacketFilter(ushort code, byte yes, byte no, uint value)
            {
                Code = code; True = yes; False = no; Value = value;
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PacketProgram
        {
            public ushort Length;
            public IntPtr Instructions;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PollDescriptor
        {
            public int Fd;
            public short Events, Reply;
        }

        private static class Linux
        {
            [DllImport("libc", SetLastError = true)]
            public static extern int socket(int domain, int type, int protocol);
            [DllImport("libc", SetLastError = true)]
            public static extern int setsockopt(int fd, int level, int option, ref int value, uint length);
            [DllImport("libc", SetLastError = true)]
            public static extern int setsockopt(int fd, int level, int option, ref PacketProgram value, uint length);
            [DllImport("libc", SetLastError = true)]
            public static extern int getsockopt(int fd, int level, int option, [Out] uint[] stats, ref uint length);
            [DllImport("libc", SetLastError = true)]
            public static extern int poll(ref PollDescriptor descriptor, UIntPtr count, int timeout);
            [DllImport("libc", SetLastError = true)]
            public static extern IntPtr recvfrom(int fd, [Out] byte[] bytes, UIntPtr size, int flags, out PacketAddress address, ref uint length);
            [DllImport("libc", SetLastError = true)]
            public static extern int close(int fd);
        }

        private sealed class WindowsCapture
        {
            public Socket Socket;
            public Thread Thread;
        }

        private readonly object _gate = new object();
        private readonly Dictionary<string, Owner> _owners = new Dictionary<string, Owner>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<Flow, List<Binding>> _flows = new Dictionary<Flow, List<Binding>>();
        private readonly Dictionary<(Address, Address, int), int> _udpPaths = new Dictionary<(Address, Address, int), int>();
        private readonly Dictionary<(Flow, uint), (Fragments Data, LinkedListNode<(Flow, uint)> Order)> _fragments =
            new Dictionary<(Flow, uint), (Fragments, LinkedListNode<(Flow, uint)>)>();
        private readonly LinkedList<(Flow, uint)> _fragmentOrder = new LinkedList<(Flow, uint)>();
        private readonly Dictionary<IPAddress, WindowsCapture> _windows = new Dictionary<IPAddress, WindowsCapture>();
        private readonly Dictionary<IPAddress, int> _interfaces = new Dictionary<IPAddress, int>();
        private readonly HashSet<int> _ports = new HashSet<int>();
        private readonly uint[] _linuxStats = new uint[2];
        private volatile bool _stopped, _failed;
        private int _disposeStarted;
        private int _fd = -1;
        private Thread _linuxThread;
        private long _drops;

        public static PacketObservation TryOpen(int testPort)
        {
            return TryOpen(testPort, null);
        }

        public static PacketObservation TryOpen(int testPort, int[] remoteTestPorts)
        {
            if (testPort < 1 || testPort > 65535) { return null; }
            var observer = new PacketObservation();
            observer._ports.Add(testPort);
            if (remoteTestPorts != null)
            {
                foreach (int port in remoteTestPorts)
                {
                    if (port >= 1 && port <= 65535) { observer._ports.Add(port); }
                    if (observer._ports.Count > 256) { return null; }
                }
            }
            try
            {
                if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
                {

                    observer._fd = Linux.socket(17, 3 | 0x80000, (ushort)IPAddress.HostToNetworkOrder((short)3));
                    if (observer._fd < 0) { return null; }
                    int receiveBuffer = 8 * 1024 * 1024;

                    if (Linux.setsockopt(observer._fd, 1, 33, ref receiveBuffer, 4) != 0)
                        Linux.setsockopt(observer._fd, 1, 8, ref receiveBuffer, 4);
                    if (!observer.InstallLinuxFilter()) { observer.Dispose(); return null; }
                    observer._linuxThread = new Thread(observer.RunLinux) { IsBackground = true, Name = "bwtest-packet-observation" };
                    observer._linuxThread.Start();
                }
                else if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) { return null; }
                return observer;
            }
            catch (Exception ex) when (ex is SocketException || ex is DllNotFoundException || ex is EntryPointNotFoundException)
            {
                observer.Dispose();
                return null;
            }
        }

        private bool InstallLinuxFilter()
        {
            var filter = new List<PacketFilter>();
            var labels = new Dictionary<string, int>();
            var jumps = new List<KeyValuePair<int, string>>();

            void Emit(ushort instruction, uint value)
            {
                filter.Add(new PacketFilter(instruction, 0, 0, value));
            }

            void Jump(string destination)
            {
                jumps.Add(new KeyValuePair<int, string>(filter.Count, destination));
                Emit(0x05, 0);
            }

            void Equal(uint value, string destination)
            {
                filter.Add(new PacketFilter(0x15, 0, 1, value));
                Jump(destination);
            }

            void Mark(string label) { labels.Add(label, filter.Count); }

            Emit(0x20, unchecked((uint)(-4096 + 28)));
            Equal(1, "Ethernet");
            Equal(772, "Ethernet");
            Emit(0x01, 0);
            Jump("Version");
            Mark("Ethernet");
            Emit(0x28, 12);
            Equal(0x0800, "L3");
            Equal(0x86dd, "L3");
            Equal(0x8100, "Vlan");
            Equal(0x88a8, "Vlan");
            Jump("Reject");
            Mark("Vlan");
            Emit(0x28, 16);
            Equal(0x0800, "L3Vlan");
            Equal(0x86dd, "L3Vlan");
            Equal(0x8100, "DoubleVlan");
            Equal(0x88a8, "DoubleVlan");
            Jump("Reject");
            Mark("DoubleVlan");
            Emit(0x28, 20);
            Equal(0x0800, "L3DoubleVlan");
            Equal(0x86dd, "L3DoubleVlan");
            Jump("Reject");
            Mark("L3");
            Emit(0x01, 14);
            Jump("Version");
            Mark("L3Vlan");
            Emit(0x01, 18);
            Jump("Version");
            Mark("L3DoubleVlan");
            Emit(0x01, 22);

            Mark("Version");
            Emit(0x50, 0);
            Emit(0x54, 0xf0);
            Equal(0x40, "IPv4");
            Equal(0x60, "IPv6");
            Jump("Reject");
            Mark("IPv4");
            Emit(0x50, 9);
            Equal(6, "IPv4Ports");
            Equal(17, "IPv4Udp");
            Jump("Reject");
            Mark("IPv4Udp");
            Emit(0x48, 6);
            Emit(0x54, 0x3fff);
            Equal(0, "IPv4Ports");
            Jump("Accept");
            Mark("IPv4Ports");
            Emit(0x50, 0);
            Emit(0x54, 15);
            Emit(0x64, 2);
            Emit(0x0c, 0);
            Emit(0x07, 0);
            Jump("Ports");
            Mark("IPv6");
            Emit(0x50, 6);
            Equal(6, "IPv6Ports");
            Equal(17, "IPv6Ports");

            Equal(0, "Accept");
            Equal(43, "Accept");
            Equal(44, "Accept");
            Equal(51, "Accept");
            Equal(60, "Accept");
            Jump("Reject");
            Mark("IPv6Ports");
            Emit(0x00, 40);
            Emit(0x0c, 0);
            Emit(0x07, 0);
            Mark("Ports");
            Emit(0x48, 0);
            foreach (int port in _ports) { Equal((uint)port, "Accept"); }
            Emit(0x48, 2);
            foreach (int port in _ports) { Equal((uint)port, "Accept"); }
            Mark("Reject");
            Emit(0x06, 0);
            Mark("Accept");
            Emit(0x06, uint.MaxValue);
            foreach (var jump in jumps)
            {
                filter[jump.Key] = new PacketFilter(0x05, 0, 0, (uint)(labels[jump.Value] - jump.Key - 1));
            }
            var pin = GCHandle.Alloc(filter.ToArray(), GCHandleType.Pinned);
            try
            {
                var program = new PacketProgram { Length = (ushort)filter.Count, Instructions = pin.AddrOfPinnedObject() };
                return Linux.setsockopt(_fd, 1, 26, ref program, (uint)Marshal.SizeOf<PacketProgram>()) == 0;
            }
            finally { pin.Free(); }
        }

        private Owner GetOwner(string owner)
        {
            if (!_owners.TryGetValue(owner, out var result))
            {
                result = new Owner();
                _owners.Add(owner, result);
            }
            return result;
        }

        private static IPAddress Normalize(IPAddress address)
        {
            return address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
        }

        private int GetInterface(IPAddress address)
        {
            if (_interfaces.TryGetValue(address, out int index)) { return index; }
            index = 0;
            try
            {
                foreach (var item in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
                {
                    var properties = item.GetIPProperties();
                    foreach (var local in properties.UnicastAddresses)
                    {
                        var candidate = Normalize(local.Address);
                        if (!candidate.Equals(address)) { continue; }
                        var ipv4 = address.AddressFamily == AddressFamily.InterNetwork;
                        int found = ipv4 ? properties.GetIPv4Properties().Index : properties.GetIPv6Properties().Index;
                        if (index != 0 && found != index) { return 0; }
                        index = found;
                    }
                }
            }
            catch (System.Net.NetworkInformation.NetworkInformationException) { return 0; }
            _interfaces[address] = index;
            return index;
        }

        private bool OpenWindows(IPAddress address, int index)
        {
            if (OpenNpcap(address, index)) { return true; }
            if (_windows.ContainsKey(address)) { return true; }
            if (_windows.Count >= 32 || address.AddressFamily != AddressFamily.InterNetwork || IPAddress.IsLoopback(address)) { return false; }
            Socket socket = null;
            try
            {
                socket = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.IP);
                socket.ReceiveTimeout = 200;
                socket.ReceiveBufferSize = 4 * 1024 * 1024;
                socket.Bind(new IPEndPoint(address, 0));
                socket.IOControl(IOControlCode.ReceiveAll, BitConverter.GetBytes(1), null);
                var capture = new WindowsCapture { Socket = socket };
                capture.Thread = new Thread(() => RunWindows(socket, address)) { IsBackground = true, Name = "bwtest-packet-observation" };
                capture.Thread.Start();
                _windows.Add(address, capture);
                return true;
            }
            catch (SocketException)
            {
                socket?.Dispose();
                return false;
            }
        }

        public IDisposable RegisterTcp(string owner, Socket socket, bool tcpSink = false)
        {
            try
            {
                return Register(owner, (IPEndPoint)socket.LocalEndPoint, (IPEndPoint)socket.RemoteEndPoint, 6, 0, 0, 0, 0, tcpSink);
            }
            catch (SocketException) { return null; }
            catch (ObjectDisposedException) { return null; }
        }

        public IDisposable RegisterUdp(string owner, IPEndPoint local, IPEndPoint remote, ulong localToken, ulong remoteToken, ulong localKey, ulong remoteKey)
        {
            if (local != null && remote != null && (local.Address.Equals(IPAddress.Any) || local.Address.Equals(IPAddress.IPv6Any)))
            {
                var address = FindLocalAddress(remote);
                local = address == null ? null : new IPEndPoint(address, local.Port);
            }
            return Register(owner, local, remote, 17, localToken, remoteToken, localKey, remoteKey);
        }

        private static IPAddress FindLocalAddress(IPEndPoint remote)
        {
            try
            {

                using (var route = new Socket(remote.AddressFamily, SocketType.Dgram, ProtocolType.Udp))
                {
                    route.Connect(remote);
                    return ((IPEndPoint)route.LocalEndPoint).Address;
                }
            }
            catch (SocketException) { return null; }
        }

        public IDisposable RegisterMulticast(string ownerName, IPAddress sourceAddress, IPAddress group, int port,
            IPAddress localAddress, int interfaceIndex, ulong token, ulong key, bool outgoing)
        {
            if (String.IsNullOrEmpty(ownerName) || group == null || port < 1 || port > 65535) { return null; }
            if (localAddress == null && (outgoing || interfaceIndex == 0))
            {
                localAddress = FindLocalAddress(new IPEndPoint(group, port));
            }
            if (outgoing) { sourceAddress = localAddress; }
            if (sourceAddress == null || sourceAddress.AddressFamily != group.AddressFamily) { return null; }
            lock (_gate)
            {

                if (_stopped || _fd < 0 || !_ports.Contains(port) || _owners.ContainsKey(ownerName)) { return null; }
                int index = interfaceIndex == 0 && localAddress != null ? GetInterface(localAddress) : interfaceIndex;
                if (index == 0) { return null; }
                bool ipv6 = group.AddressFamily == AddressFamily.InterNetworkV6;
                var source = new Address(sourceAddress.GetAddressBytes(), 0, ipv6);
                var destination = new Address(group.GetAddressBytes(), 0, ipv6);
                var flow = new Flow(source, port, destination, port, 17, index);
                var owner = GetOwner(ownerName);
                owner.ExpectIn = !outgoing;
                owner.ExpectOut = outgoing;
                var binding = new Binding { Owner = owner, Outgoing = outgoing, Token = token, Key = key, Multicast = true };
                Add(flow, binding);
                return new Registration
                {
                    Observer = this, Forward = flow, Reverse = flow, RemoveOwner = ownerName,
                    Outgoing = outgoing ? binding : null, Incoming = outgoing ? null : binding
                };
            }
        }

        private IDisposable Register(string ownerName, IPEndPoint local, IPEndPoint remote, int protocol,
            ulong localToken, ulong remoteToken, ulong localKey, ulong remoteKey, bool tcpSink = false)
        {
            if (String.IsNullOrEmpty(ownerName)) { return null; }
            lock (_gate)
            {
                if (_stopped) { return null; }
                var owner = GetOwner(ownerName);
                if (local == null || remote == null) { owner.Failed = true; return null; }
                var localAddress = Normalize(local.Address);
                var remoteAddress = Normalize(remote.Address);
                bool ipv6 = localAddress.AddressFamily == AddressFamily.InterNetworkV6;
                int index = GetInterface(localAddress);
                if (localAddress.AddressFamily != remoteAddress.AddressFamily || index == 0 ||
                    (_fd < 0 && !OpenWindows(localAddress, index)))
                {
                    owner.Failed = true;
                    return null;
                }

                if (_fd >= 0 && !_ports.Contains(local.Port) && !_ports.Contains(remote.Port))
                {
                    if (_ports.Count >= 256) { owner.Failed = true; return null; }
                    _ports.Add(remote.Port);
                    if (!InstallLinuxFilter()) { _ports.Remove(remote.Port); owner.Failed = true; return null; }
                }

                var localKeyAddress = new Address(localAddress.GetAddressBytes(), 0, ipv6);
                var remoteKeyAddress = new Address(remoteAddress.GetAddressBytes(), 0, ipv6);
                var registration = new Registration
                {
                    Observer = this,
                    Forward = new Flow(localKeyAddress, local.Port, remoteKeyAddress, remote.Port, protocol, index),
                    Reverse = new Flow(remoteKeyAddress, remote.Port, localKeyAddress, local.Port, protocol, index),
                    Outgoing = new Binding { Owner = owner, Outgoing = true, Token = remoteToken, Key = localKey },
                    Incoming = new Binding { Owner = owner, Token = localToken, Key = remoteKey, TcpSinkIngress = tcpSink }
                };
                Add(registration.Forward, registration.Outgoing);
                Add(registration.Reverse, registration.Incoming);
                owner.ExpectIn = true;
                owner.ExpectOut = true;
                return registration;
            }
        }

        private void Add(Flow flow, Binding binding)
        {
            if (!_flows.TryGetValue(flow, out var list))
            {
                list = new List<Binding>(2);
                _flows.Add(flow, list);
            }
            list.Add(binding);
            if (flow.Protocol == 17)
            {
                var path = (flow.Source, flow.Destination, flow.Interface);
                _udpPaths.TryGetValue(path, out int count);
                _udpPaths[path] = count + 1;
            }
        }

        private void Remove(Flow flow, Binding binding)
        {
            var list = _flows[flow];
            list.Remove(binding);
            binding.Removed = true;
            if (flow.Protocol == 17)
            {
                var path = (flow.Source, flow.Destination, flow.Interface);
                if (--_udpPaths[path] == 0) _udpPaths.Remove(path);
            }
            if (list.Count == 0) { _flows.Remove(flow); }
        }

        public Totals Snapshot(string ownerName)
        {
            lock (_gate)
            {
                if (_fd >= 0)
                {
                    uint length = 8;
                    if (Linux.getsockopt(_fd, 263, 6, _linuxStats, ref length) == 0) { _drops += _linuxStats[1]; }
                    else { _failed = true; }
                }
                if (!_owners.TryGetValue(ownerName, out var owner)) { return new Totals { Drops = _fd >= 0 ? _drops : -1 }; }
                var counts = owner.Counts;
                long drops = _fd >= 0 ? _drops : counts.Layer == "Link" ? NpcapDrops() : -1;
                return new Totals
                {
                    Layer = counts.Layer, InBytes = counts.InBytes, OutBytes = counts.OutBytes,
                    TcpSinkIngressBytes = counts.TcpSinkIngressBytes,
                    InPackets = counts.InPackets, OutPackets = counts.OutPackets, Drops = drops,
                    Valid = !_failed && !owner.Failed &&
                        (!owner.ExpectIn || counts.InPackets > 0) && (!owner.ExpectOut || counts.OutPackets > 0)
                };
            }
        }

        private void RunLinux()
        {
            var buffer = new byte[256];
            var poll = new PollDescriptor { Fd = _fd, Events = 1 };
            while (!_stopped)
            {
                int ready = Linux.poll(ref poll, (UIntPtr)1, 100);
                if (ready == 0 || (ready < 0 && Marshal.GetLastWin32Error() == 4)) { continue; }
                if (ready < 0 || (poll.Reply & 1) == 0) { _failed = true; return; }
                while (!_stopped)
                {
                    uint addressSize = (uint)Marshal.SizeOf<PacketAddress>();
                    int size = Linux.recvfrom(_fd, buffer, (UIntPtr)buffer.Length, 0x60, out var address, ref addressSize).ToInt32();
                    if (size < 0)
                    {
                        int error = Marshal.GetLastWin32Error();
                        if (error == 4) { continue; }
                        if (error == 11) { break; }
                        _failed = true;
                        return;
                    }

                    if (address.Type == 3 || (address.Hardware == 772 && address.Type == 4)) { continue; }
                    Observe(buffer, Math.Min(size, buffer.Length), size, address.Interface, address.Hardware, null, address.Type == 4);
                }
            }
        }

        private void RunWindows(Socket socket, IPAddress local)
        {
            var buffer = new byte[65536];
            int index;
            lock (_gate) { index = GetInterface(local); }
            var bytes = local.GetAddressBytes();
            var bound = new Address(bytes, 0, false);
            while (!_stopped)
            {
                try
                {
                    int size = socket.Receive(buffer);
                    Observe(buffer, size, size, index, 0, bound, false);
                }
                catch (SocketException ex) when (ex.SocketErrorCode == SocketError.TimedOut || ex.SocketErrorCode == SocketError.WouldBlock) { }
                catch (SocketException) { if (!_stopped) { _failed = true; } return; }
                catch (ObjectDisposedException) { return; }
            }
        }

        private static int ReadPort(byte[] buffer, int offset)
        {
            return BinaryPrimitives.ReadUInt16BigEndian(new ReadOnlySpan<byte>(buffer, offset, 2));
        }

        private void Observe(byte[] buffer, int copied, int captured, int index, ushort hardware, Address? bound,
            bool outgoing, int ipv6Index = 0)
        {
            int ip = 0;
            string layer = "IP";
            if (hardware == 1 || hardware == 772)
            {
                if (copied < 14) { return; }
                ip = 14;
                int type = ReadPort(buffer, 12);
                while ((type == 0x8100 || type == 0x88a8) && ip + 4 <= copied)
                {
                    type = ReadPort(buffer, ip + 2);
                    ip += 4;
                }
                if (type != 0x0800 && type != 0x86dd) { return; }
                if (hardware == 1) { layer = "Link"; }
            }

            if (ip >= copied) { return; }
            int version = buffer[ip] >> 4;
            bool ipv6 = version == 6;
            if (ipv6 && ipv6Index != 0) { index = ipv6Index; }
            bool more = false;
            uint fragmentId = 0;
            int offset = 0, fragmentStart = 0, fragmentProtocol = 0;
            int src, dst, transport, protocol, length;
            if (version == 4)
            {
                if (copied < ip + 20) { return; }
                int fragment = ReadPort(buffer, ip + 6);
                offset = (fragment & 0x1fff) * 8;
                more = (fragment & 0x2000) != 0;
                fragmentId = (uint)ReadPort(buffer, ip + 4);
                src = ip + 12; dst = ip + 16;
                transport = ip + ((buffer[ip] & 0x0f) * 4);
                if (transport < ip + 20) { return; }
                protocol = buffer[ip + 9];
                fragmentProtocol = protocol;
                fragmentStart = transport;
                length = ReadPort(buffer, ip + 2);
            }
            else if (ipv6)
            {
                if (copied < ip + 40) { return; }
                src = ip + 8; dst = ip + 24;
                transport = ip + 40;
                protocol = buffer[ip + 6];
                length = 40 + ReadPort(buffer, ip + 4);
                while (protocol == 0 || protocol == 43 || protocol == 60 || protocol == 51 || protocol == 44)
                {
                    if (transport + 2 > copied) { return; }
                    int size = (buffer[transport + 1] + 1) * 8;
                    if (protocol == 51) { size = (buffer[transport + 1] + 2) * 4; }
                    if (protocol == 44)
                    {
                        if (transport + 8 > copied) { return; }
                        int fragment = ReadPort(buffer, transport + 2);
                        offset = fragment & 0xfff8;
                        more = (fragment & 1) != 0;
                        fragmentId = BinaryPrimitives.ReadUInt32BigEndian(new ReadOnlySpan<byte>(buffer, transport + 4, 4));
                        fragmentProtocol = buffer[transport];
                        fragmentStart = transport + 8;
                        size = 8;
                    }
                    protocol = buffer[transport];
                    transport += size;
                    if (offset != 0) break;
                }
            }
            else { return; }

            if (ip + length > captured || transport > ip + length) return;
            var source = new Address(buffer, src, ipv6);
            var destination = new Address(buffer, dst, ipv6);
            if (bound.HasValue && !source.Equals(bound.Value) && !destination.Equals(bound.Value)) { return; }
            int bytes = layer == "Link" ? captured : length;
            if (offset != 0 || (more && protocol == 17))
            {
                if (fragmentProtocol == 6) return;
                int size = ip + length - fragmentStart;
                if (size <= 0 || offset + size > 65535 || (more && size % 8 != 0)) return;
                var identity = new Flow(source, outgoing ? 1 : 0, destination, ipv6 ? 6 : 4, fragmentProtocol, index);
                lock (_gate)
                {
                    if (!_udpPaths.ContainsKey((source, destination, index))) return;
                    List<Binding> matches = null;
                    if (offset == 0 && transport + 28 <= copied && transport + 28 <= ip + length &&
                        ReadPort(buffer, transport + 4) >= Wire.HeaderSize + 8 &&
                        BinaryPrimitives.ReadUInt32BigEndian(new ReadOnlySpan<byte>(buffer, transport + 8, 4)) == Wire.Magic)
                    {
                        var first = new Flow(source, ReadPort(buffer, transport), destination, ReadPort(buffer, transport + 2), 17, index);
                        if (_flows.TryGetValue(first, out var candidates))
                        {
                            ulong firstToken = BinaryPrimitives.ReadUInt64BigEndian(new ReadOnlySpan<byte>(buffer, transport + 12, 8));
                            ulong firstKey = BinaryPrimitives.ReadUInt64BigEndian(new ReadOnlySpan<byte>(buffer, transport + 20, 8));
                            matches = candidates.FindAll(b => b.Token == firstToken && b.Key == firstKey && (!b.Multicast || b.Outgoing == outgoing));
                        }
                    }
                    ObserveFragment((identity, fragmentId), offset, size, more, bytes, layer, matches);
                }
                return;
            }
            int minimum = protocol == 6 ? 20 : 28;
            if ((protocol != 6 && protocol != 17) || transport + minimum > copied || transport + minimum > ip + length) return;
            var flow = new Flow(source, ReadPort(buffer, transport), destination, ReadPort(buffer, transport + 2), protocol, index);
            ulong token = 0, key = 0;
            if (protocol == 17)
            {
                int payload = transport + 8;
                int udpLength = ReadPort(buffer, transport + 4);
                if (udpLength < Wire.HeaderSize + 8 || transport + udpLength > ip + length) { return; }
                if (BinaryPrimitives.ReadUInt32BigEndian(new ReadOnlySpan<byte>(buffer, payload, 4)) != Wire.Magic) { return; }
                token = BinaryPrimitives.ReadUInt64BigEndian(new ReadOnlySpan<byte>(buffer, payload + 4, 8));
                key = BinaryPrimitives.ReadUInt64BigEndian(new ReadOnlySpan<byte>(buffer, payload + 12, 8));
            }

            lock (_gate)
            {
                if (!_flows.TryGetValue(flow, out var bindings)) { return; }
                foreach (var binding in bindings)
                {
                    if (protocol == 17 && (binding.Token != token || binding.Key != key)) { continue; }
                    if (binding.Multicast && binding.Outgoing != outgoing) { continue; }

                    CountPackets(binding, layer, 1, bytes);
                }
            }
        }

        private static void CountPackets(Binding binding, string layer, long packets, long bytes)
        {
            if (binding.Removed) return;
            var counts = binding.Owner.Counts;
            if (counts.Layer == null) counts.Layer = layer;
            else if (counts.Layer != layer) { binding.Owner.Failed = true; return; }
            if (binding.Outgoing) { counts.OutPackets += packets; counts.OutBytes += bytes; }
            else
            {
                counts.InPackets += packets;
                counts.InBytes += bytes;
                if (binding.TcpSinkIngress) counts.TcpSinkIngressBytes += bytes;
            }
        }

        private void ObserveFragment((Flow, uint) key, int offset, int size, bool more, int bytes, string layer, List<Binding> matches)
        {
            long now = Environment.TickCount64;
            while (_fragmentOrder.First != null && now - _fragments[_fragmentOrder.First.Value].Data.Created >= 30000)
                ForgetFragment(_fragmentOrder.First);
            bool found = _fragments.TryGetValue(key, out var entry);
            if (found && offset == 0 && entry.Data.Matches != null)
            {
                ForgetFragment(entry.Order);
                found = false;
            }
            if (!found)
            {
                if (_fragments.Count == 4096) ForgetFragment(_fragmentOrder.First);
                entry = (new Fragments { Created = now }, _fragmentOrder.AddLast(key));
                _fragments.Add(key, entry);
            }
            var data = entry.Data;
            if (offset == 0) data.Matches = matches ?? new List<Binding>(0);
            data.PendingBytes += bytes;
            data.PendingPackets++;
            if (data.Matches != null)
            {
                foreach (var binding in data.Matches) CountPackets(binding, layer, data.PendingPackets, data.PendingBytes);
                data.PendingPackets = data.PendingBytes = 0;
            }
            if (data.Complete(offset, size, more)) ForgetFragment(entry.Order);
        }

        private void ForgetFragment(LinkedListNode<(Flow, uint)> node)
        {
            _fragments.Remove(node.Value);
            _fragmentOrder.Remove(node);
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposeStarted, 1) != 0) { return; }
            _stopped = true;
            lock (_gate)
            {
                foreach (var capture in _windows.Values) { capture.Socket.Dispose(); }
            }
            _linuxThread?.Join();
            foreach (var capture in _windows.Values) { capture.Thread.Join(); }
            CloseNpcap();
            if (_fd >= 0) { Linux.close(_fd); _fd = -1; }
        }
    }

    public sealed partial class PacketObservation
    {
        private readonly Dictionary<string, NpcapCapture> _npcapCaptures = new Dictionary<string, NpcapCapture>();
        private readonly HashSet<string> _npcapAttempts = new HashSet<string>();
        private readonly HashSet<(AddressFamily, int)> _npcapRoutes = new HashSet<(AddressFamily, int)>();
        private NpcapApi _npcap;

        private sealed class NpcapApi : IDisposable
        {
            [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
            private static extern IntPtr LoadLibraryExW(string path, IntPtr reserved, uint flags);
            [DllImport("kernel32.dll", CharSet = CharSet.Ansi, ExactSpelling = true)]
            private static extern IntPtr GetProcAddress(IntPtr module, string name);
            [DllImport("kernel32.dll", ExactSpelling = true)]
            private static extern bool FreeLibrary(IntPtr module);

            [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
            internal delegate IntPtr CreateCapture(string device, [Out] byte[] error);
            [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
            internal delegate int ConfigureCapture(IntPtr capture, int value);
            [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
            internal delegate int CaptureOperation(IntPtr capture);
            [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
            internal delegate int ConfigureNonblock(IntPtr capture, int enabled, [Out] byte[] error);
            [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
            internal delegate int CompileFilter(IntPtr capture, ref FilterProgram program, string expression, int optimize, uint mask);
            [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
            internal delegate int SetFilter(IntPtr capture, ref FilterProgram program);
            [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
            internal delegate void FreeFilter(ref FilterProgram program);
            [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
            internal delegate int NextPacket(IntPtr capture, out IntPtr header, out IntPtr bytes);
            [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
            internal delegate int ReadStatistics(IntPtr capture, ref Statistics stats);
            [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
            internal delegate void CloseCapture(IntPtr capture);

            [StructLayout(LayoutKind.Sequential)]
            internal struct FilterProgram
            {
                public uint Length;
                public IntPtr Instructions;
            }

            [StructLayout(LayoutKind.Sequential)]
            internal struct Statistics
            {
                public uint Received, Dropped, InterfaceDropped, Captured, Sent, NetworkDropped;
            }

            private IntPtr _library;
            internal readonly CreateCapture Create;
            internal readonly ConfigureCapture SetSnaplen, SetBufferSize, SetTimeout;
            internal readonly CaptureOperation Activate, Datalink;
            internal readonly ConfigureNonblock SetNonblock;
            internal readonly CompileFilter Compile;
            internal readonly SetFilter Filter;
            internal readonly FreeFilter Free;
            internal readonly NextPacket Next;
            internal readonly ReadStatistics Stats;
            internal readonly CloseCapture Close;

            private NpcapApi(IntPtr library)
            {
                _library = library;
                Create = Resolve<CreateCapture>("pcap_create");
                SetSnaplen = Resolve<ConfigureCapture>("pcap_set_snaplen");
                SetBufferSize = Resolve<ConfigureCapture>("pcap_set_buffer_size");
                SetTimeout = Resolve<ConfigureCapture>("pcap_set_timeout");
                Activate = Resolve<CaptureOperation>("pcap_activate");
                Datalink = Resolve<CaptureOperation>("pcap_datalink");
                SetNonblock = Resolve<ConfigureNonblock>("pcap_setnonblock");
                Compile = Resolve<CompileFilter>("pcap_compile");
                Filter = Resolve<SetFilter>("pcap_setfilter");
                Free = Resolve<FreeFilter>("pcap_freecode");
                Next = Resolve<NextPacket>("pcap_next_ex");
                Stats = Resolve<ReadStatistics>("pcap_stats");
                Close = Resolve<CloseCapture>("pcap_close");
            }

            internal static NpcapApi TryLoad()
            {
                string path = System.IO.Path.Combine(Environment.SystemDirectory, "Npcap", "wpcap.dll");
                if (!System.IO.File.Exists(path) || !CanOpenNpcap()) { return null; }

                const uint LoadDirectoryAndSystem32 = 0x00000100 | 0x00000800;
                IntPtr library = LoadLibraryExW(path, IntPtr.Zero, LoadDirectoryAndSystem32);
                if (library == IntPtr.Zero) { return null; }
                try { return new NpcapApi(library); }
                catch (EntryPointNotFoundException) { FreeLibrary(library); return null; }
            }

            private static bool CanOpenNpcap()
            {
                try
                {

                    const string key = @"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\npcap";
                    object setting = Microsoft.Win32.Registry.GetValue(key + @"\Parameters", "AdminOnly", null)
                        ?? Microsoft.Win32.Registry.GetValue(key, "AdminOnly", 0);
                    if (!(setting is int value) || value == 0) { return true; }
                    using (var identity = System.Security.Principal.WindowsIdentity.GetCurrent())
                    {
                        return new System.Security.Principal.WindowsPrincipal(identity)
                            .IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
                    }
                }
                catch (UnauthorizedAccessException) { return false; }
                catch (System.Security.SecurityException) { return false; }
            }

            private T Resolve<T>(string name) where T : Delegate
            {
                IntPtr address = GetProcAddress(_library, name);
                if (address == IntPtr.Zero) { throw new EntryPointNotFoundException(name); }
                return Marshal.GetDelegateForFunctionPointer<T>(address);
            }

            public void Dispose()
            {
                IntPtr library = Interlocked.Exchange(ref _library, IntPtr.Zero);
                if (library != IntPtr.Zero) { FreeLibrary(library); }
            }
        }

        private sealed class NpcapCapture
        {
            internal readonly IntPtr Handle;
            internal readonly int IPv4Index, IPv6Index;
            internal readonly object Gate = new object();
            internal Thread Thread;
            internal volatile bool Failed;
            internal NpcapCapture(IntPtr handle, int ipv4Index, int ipv6Index)
            {
                Handle = handle; IPv4Index = ipv4Index; IPv6Index = ipv6Index;
            }
        }

        private const int NpcapHeaderBytes = 256;
        private bool _npcapLoadAttempted;

        private bool OpenNpcap(IPAddress address, int index)
        {
            if (IPAddress.IsLoopback(address)) { return false; }
            if (_npcapRoutes.Contains((address.AddressFamily, index))) { return true; }
            if (!_npcapLoadAttempted)
            {
                _npcapLoadAttempted = true;
                _npcap = NpcapApi.TryLoad();
            }
            if (_npcap == null) { return false; }
            string adapter = FindNpcapAdapter(address, index, out int ipv4Index, out int ipv6Index);
            if (adapter == null) { return false; }
            if (_npcapCaptures.ContainsKey(adapter)) { return true; }
            if (_npcapAttempts.Count >= 32 || !_npcapAttempts.Add(adapter)) { return false; }
            var error = new byte[256];
            IntPtr handle = _npcap.Create(adapter, error);
            if (handle == IntPtr.Zero) { return false; }
            bool started = false;
            try
            {
                if (_npcap.SetSnaplen(handle, NpcapHeaderBytes) != 0 || _npcap.SetBufferSize(handle, 4 * 1024 * 1024) != 0 ||
                    _npcap.SetTimeout(handle, 10) != 0 || _npcap.Activate(handle) < 0 ||
                    _npcap.Datalink(handle) != 1 || _npcap.SetNonblock(handle, 1, error) != 0) { return false; }

                const string filter = "ip proto 6 or ip proto 17 or ip6 or ether proto 0x8100 or ether proto 0x88a8";
                var program = new NpcapApi.FilterProgram();
                if (_npcap.Compile(handle, ref program, filter, 1, uint.MaxValue) != 0) { return false; }
                try { if (_npcap.Filter(handle, ref program) != 0) { return false; } }
                finally { _npcap.Free(ref program); }
                var capture = new NpcapCapture(handle, ipv4Index, ipv6Index);
                capture.Thread = new Thread(() => RunNpcap(capture)) { IsBackground = true, Name = "bwtest-npcap-observation" };
                capture.Thread.Start();
                _npcapCaptures.Add(adapter, capture);
                if (ipv4Index > 0) { _npcapRoutes.Add((AddressFamily.InterNetwork, ipv4Index)); }
                if (ipv6Index > 0) { _npcapRoutes.Add((AddressFamily.InterNetworkV6, ipv6Index)); }
                started = true;
                return true;
            }
            finally { if (!started) { _npcap.Close(handle); } }
        }

        private static string FindNpcapAdapter(IPAddress address, int index, out int ipv4Index, out int ipv6Index)
        {
            ipv4Index = ipv6Index = -1;
            try
            {
                foreach (var adapter in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (!Guid.TryParse(adapter.Id, out var id) || adapter.OperationalStatus !=
                        System.Net.NetworkInformation.OperationalStatus.Up) { continue; }
                    var properties = adapter.GetIPProperties();
                    int candidate4 = adapter.Supports(System.Net.NetworkInformation.NetworkInterfaceComponent.IPv4) ?
                        properties.GetIPv4Properties()?.Index ?? -1 : -1;
                    int candidate6 = adapter.Supports(System.Net.NetworkInformation.NetworkInterfaceComponent.IPv6) ?
                        properties.GetIPv6Properties()?.Index ?? -1 : -1;
                    if ((address.AddressFamily == AddressFamily.InterNetwork ? candidate4 : candidate6) != index) { continue; }
                    ipv4Index = candidate4;
                    ipv6Index = candidate6;
                    return @"\Device\NPF_" + id.ToString("B");
                }
            }
            catch (System.Net.NetworkInformation.NetworkInformationException) { }
            return null;
        }

        private void RunNpcap(NpcapCapture capture)
        {
            var buffer = new byte[NpcapHeaderBytes];
            while (!_stopped)
            {
                int result, copied = 0, frameLength = 0;
                lock (capture.Gate)
                {
                    result = _npcap.Next(capture.Handle, out var header, out var bytes);
                    if (result == 1 && !TryCopyNpcapHeader(header, bytes, buffer, out copied, out frameLength))
                    {
                        result = -1;
                    }
                }
                if (result == 0) { Thread.Sleep(2); continue; }
                if (result != 1) { capture.Failed = !_stopped; return; }
                Observe(buffer, copied, frameLength, capture.IPv4Index, 1, null, false, capture.IPv6Index);
            }
        }

        private static bool TryCopyNpcapHeader(IntPtr header, IntPtr bytes, byte[] buffer, out int copied, out int frameLength)
        {
            copied = frameLength = 0;
            if (header == IntPtr.Zero || bytes == IntPtr.Zero) { return false; }

            int capturedLength = Marshal.ReadInt32(header, 8);
            frameLength = Marshal.ReadInt32(header, 12);
            if (capturedLength <= 0 || frameLength < capturedLength) { return false; }
            copied = Math.Min(capturedLength, buffer.Length);
            Marshal.Copy(bytes, buffer, 0, copied);
            return true;
        }

        private long NpcapDrops()
        {
            long dropped = 0;
            foreach (var capture in _npcapCaptures.Values)
            {
                var stats = new NpcapApi.Statistics();
                lock (capture.Gate)
                {
                    if (_npcap.Stats(capture.Handle, ref stats) != 0) { capture.Failed = true; }
                }
                if (capture.Failed) { _failed = true; }
                dropped += (long)stats.Dropped + stats.InterfaceDropped;
            }
            _drops = Math.Max(_drops, dropped);
            return _drops;
        }

        private void CloseNpcap()
        {
            foreach (var capture in _npcapCaptures.Values) { capture.Thread.Join(); }
            lock (_gate)
            {
                foreach (var capture in _npcapCaptures.Values) { _npcap.Close(capture.Handle); }
                _npcapCaptures.Clear();
                _npcap?.Dispose();
                _npcap = null;
            }
        }
    }

    public sealed class RateLimiter
    {
        private readonly object _gate = new object();
        private readonly Stopwatch _clock = Stopwatch.StartNew();
        private double _rate;
        private double _tokens;
        private double _last;

        public RateLimiter(double bytesPerSecond) { _rate = bytesPerSecond; }

        public double BytesPerSecond
        {
            get { lock (_gate) { return _rate; } }
            set { lock (_gate) { _rate = value; } }
        }

        public bool Take(int bytes, CancellationToken cancel)
        {
            while (!cancel.IsCancellationRequested)
            {
                double wait;
                lock (_gate)
                {
                    if (_rate <= 0) { return true; }
                    double now = _clock.Elapsed.TotalSeconds;

                    double cap = Math.Max(bytes, _rate * 0.05);
                    _tokens = Math.Min(cap, _tokens + (now - _last) * _rate);
                    _last = now;
                    if (_tokens >= bytes) { _tokens -= bytes; return true; }
                    wait = (bytes - _tokens) / _rate;
                }
                cancel.WaitHandle.WaitOne(TimeSpan.FromSeconds(Math.Max(0.001, Math.Min(wait, 0.05))));
            }
            return false;
        }
    }

    public sealed class TcpPathSample
    {
        public uint Mss { get; private set; }
        public double RttSeconds { get; private set; }
        public double MinimumRttSeconds { get; private set; }
        public long CongestionBytes { get; private set; }
        public long ReceiveWindowBytes { get; private set; }
        public long RetransmittedBytes { get; private set; }
        public bool InRecovery { get; private set; }
        public bool Backlogged { get; private set; }

        public long EffectiveWindowBytes
        {
            get
            {
                if (ReceiveWindowBytes == 0) { return CongestionBytes; }
                return Math.Min(CongestionBytes, ReceiveWindowBytes);
            }
        }

        private TcpPathSample(uint rtt, uint minimumRtt, long cwnd, uint receiveWindow, long retransmitted, bool recovery,
            uint mss, bool backlogged = false)
        {
            Mss = mss;
            RttSeconds = rtt / 1000000.0;
            MinimumRttSeconds = minimumRtt / 1000000.0;
            CongestionBytes = cwnd;
            ReceiveWindowBytes = receiveWindow;
            RetransmittedBytes = retransmitted;
            InRecovery = recovery;
            Backlogged = backlogged;
        }

        [DllImport("libc", EntryPoint = "getsockopt")]
        private static extern int GetSocketOption(int socket, int level, int option, byte[] value, ref uint length);

        private static uint Read(byte[] value, int offset) { return BitConverter.ToUInt32(value, offset); }

        internal static TcpPathSample Read(Socket socket)
        {
            if (socket == null) { return null; }
            try
            {
                var bytes = new byte[256];
                if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                {
                    const int SioTcpInfo = unchecked((int)0xD8000027);
                    int length = socket.IOControl(SioTcpInfo, new byte[4], bytes);
                    if (length < 72) { return null; }
                    return new TcpPathSample(Read(bytes, 20), Read(bytes, 24), Read(bytes, 32), Read(bytes, 36), Read(bytes, 68), false, Read(bytes, 4));
                }
                if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
                {
                    const int IpProtoTcp = 6, TcpInfo = 11;
                    var handle = socket.SafeHandle;
                    bool acquired = false;
                    uint length = (uint)bytes.Length;
                    try
                    {
                        handle.DangerousAddRef(ref acquired);
                        if (GetSocketOption(handle.DangerousGetHandle().ToInt32(), IpProtoTcp, TcpInfo, bytes, ref length) != 0 ||
                            length < 104) { return null; }
                    }
                    finally { if (acquired) { handle.DangerousRelease(); } }
                    uint mss = Read(bytes, 16);
                    long retrans = length >= 216 ? (long)BitConverter.ToUInt64(bytes, 208) : (long)mss * Read(bytes, 100);
                    return new TcpPathSample(Read(bytes, 68), length >= 152 ? Read(bytes, 148) : 0, (long)mss * Read(bytes, 80),
                        length >= 232 ? Read(bytes, 228) : 0, retrans, bytes[1] >= 3, mss,
                        length >= 148 && Read(bytes, 144) != 0);
                }
            }
            catch (SocketException) { }
            catch (ObjectDisposedException) { }
            catch (PlatformNotSupportedException) { }
            return null;
        }
    }

    public sealed class TransportSample
    {
        public long TxBytes { get; internal set; }
        public long RxBytes { get; internal set; }
        public string TxSource { get; internal set; }
        public string RxSource { get; internal set; }
    }

    public sealed class TransportMeter
    {
        private readonly object _gate = new object();
        private readonly HashSet<Flow> _active = new HashSet<Flow>();
        private long _closedTx, _closedRx, _fallbackTx, _fallbackRx;
        private bool _native, _fallback, _incomplete;
        private static readonly bool IsWindows = RuntimeInformation.IsOSPlatform(OSPlatform.Windows);
        private static readonly bool IsLinux = RuntimeInformation.IsOSPlatform(OSPlatform.Linux);
        private static readonly byte[] WindowsInfoVersion = new byte[4];

        [DllImport("libc", EntryPoint = "getsockopt")]
        private static extern int GetSocketOption(int socket, int level, int option, byte[] value, ref uint length);

        internal sealed class Flow : IDisposable
        {
            private readonly TransportMeter _meter;
            private readonly Socket _socket;
            private readonly byte[] _nativeInfo = new byte[216];
            internal readonly bool Native;
            internal long Tx, Rx;
            private bool _closed;

            internal Flow(TransportMeter meter, Socket socket)
            {
                _meter = meter;
                _socket = socket;
                Native = Refresh();
            }

            internal bool Refresh()
            {
                try
                {
                    int txOffset, rxOffset;
                    if (IsWindows)
                    {

                        const int SioTcpInfo = unchecked((int)0xD8000027);
                        txOffset = 48;
                        rxOffset = 56;
                        if (_socket.IOControl(SioTcpInfo, WindowsInfoVersion, _nativeInfo) < 64) { return false; }
                    }
                    else if (IsLinux)
                    {

                        const int IpProtoTcp = 6, TcpInfo = 11;
                        txOffset = 200;
                        rxOffset = 128;
                        uint length = (uint)_nativeInfo.Length;
                        var handle = _socket.SafeHandle;
                        bool acquired = false;
                        try
                        {
                            handle.DangerousAddRef(ref acquired);
                            if (GetSocketOption(handle.DangerousGetHandle().ToInt32(), IpProtoTcp,
                                TcpInfo, _nativeInfo, ref length) != 0 || length < 208) { return false; }
                        }
                        finally { if (acquired) { handle.DangerousRelease(); } }
                    }
                    else { return false; }
                    long rx = (long)BitConverter.ToUInt64(_nativeInfo, rxOffset);

                    if (IsLinux && rx > 0 && (_nativeInfo[0] == 6 || _nativeInfo[0] == 8 ||
                        _nativeInfo[0] == 9 || _nativeInfo[0] == 11)) { rx--; }
                    Tx = Math.Max(Tx, (long)BitConverter.ToUInt64(_nativeInfo, txOffset));
                    Rx = Math.Max(Rx, rx);
                    return true;
                }
                catch (SocketException) { return false; }
                catch (ObjectDisposedException) { return false; }
                catch (PlatformNotSupportedException) { return false; }
            }

            internal void AddTx(int bytes)
            {
                if (!Native) { Interlocked.Add(ref _meter._fallbackTx, bytes); }
            }

            internal void AddRx(int bytes)
            {
                if (!Native) { Interlocked.Add(ref _meter._fallbackRx, bytes); }
            }

            public void Dispose()
            {
                lock (_meter._gate)
                {
                    if (_closed) { return; }
                    _closed = true;
                    if (!Native) { return; }
                    if (!Refresh()) { _meter._incomplete = true; }
                    _meter._closedTx += Tx;
                    _meter._closedRx += Rx;
                    _meter._active.Remove(this);
                }
            }
        }

        internal Flow Attach(Socket socket)
        {
            var flow = new Flow(this, socket);
            lock (_gate)
            {
                if (flow.Native)
                {
                    _native = true;
                    _active.Add(flow);
                }
                else { _fallback = true; }
            }
            return flow;
        }

        public TransportSample Read()
        {
            lock (_gate)
            {
                long tx = _closedTx + Interlocked.Read(ref _fallbackTx);
                long rx = _closedRx + Interlocked.Read(ref _fallbackRx);
                bool incomplete = _incomplete;
                foreach (var flow in _active)
                {
                    if (!flow.Refresh()) { incomplete = true; }
                    tx += flow.Tx;
                    rx += flow.Rx;
                }
                return new TransportSample
                {
                    TxBytes = tx, RxBytes = rx,
                    TxSource = Source("TCP payload", incomplete),
                    RxSource = Source(IsLinux ? "TCP unique payload" : "TCP payload", incomplete)
                };
            }
        }

        private string Source(string nativeSource, bool incomplete)
        {
            if (!_native) { return _fallback ? "Socket bytes (fallback)" : "None"; }
            if (incomplete) { nativeSource += " (partial)"; }
            return _fallback ? nativeSource + " + socket fallback" : nativeSource;
        }
    }

    public sealed class TcpPump : IDisposable
    {
        private readonly IPEndPoint _target;
        private readonly IPAddress _localAddress;
        private readonly byte[] _hello;
        private readonly Counter _sent;
        private readonly RateLimiter _limiter;
        private readonly TransportMeter _meter;
        private readonly PacketObservation _observer;
        private readonly string _owner;
        private readonly object _socketGate = new object();
        private readonly CancellationTokenSource _cancel = new CancellationTokenSource();
        private volatile Socket _socket;
        private volatile string _state = "Connecting";
        private volatile string _error;
        private volatile bool _connectFailed;
        private Thread _thread;
        private readonly RateLimiter _calibration = new RateLimiter(0);
        public double CalibrationBytesPerSecond
        {
            get { return _calibration.BytesPerSecond; }
            set { _calibration.BytesPerSecond = value; }
        }
        private TransportMeter.Flow _transportFlow;
        private IDisposable _observation;

        public TcpPump(IPEndPoint target, byte[] hello, Counter sent, RateLimiter limiter, IPAddress localAddress, int id,
            TransportMeter meter = null, PacketObservation observer = null, string owner = null)
        {
            _target = target;
            _localAddress = localAddress;
            _hello = hello;
            _sent = sent;
            _limiter = limiter;
            _meter = meter;
            _observer = observer;
            _owner = owner;
            Id = id;
        }

        public TcpPump(Socket socket, byte[] hello, Counter sent, RateLimiter limiter, int id,
            TransportMeter meter = null, PacketObservation observer = null, string owner = null)
            : this(null, hello, sent, limiter, null, id, meter, observer, owner)
        {
            _socket = socket;
        }

        public int Id { get; private set; }
        public int LocalPort
        {
            get
            {
                var socket = _socket;
                try { return (socket?.LocalEndPoint as IPEndPoint)?.Port ?? 0; }
                catch (SocketException) { return 0; }
                catch (ObjectDisposedException) { return 0; }
            }
        }
        public string State { get { return _state; } }
        public string Error { get { return _error; } }
        public bool ConnectFailed { get { return _connectFailed; } }
        public TcpPathSample ReadPath() { return TcpPathSample.Read(_socket); }

        public void Start()
        {
            _thread = new Thread(Run) { IsBackground = true, Name = "bwtest-tcp-send" };
            _thread.Start();
        }

        private void Run()
        {
            try
            {
                var socket = _socket;
                if (socket == null)
                {
                    try
                    {
                        socket = Wire.NewTcpSocket(_target.AddressFamily, _localAddress);
                        lock (_socketGate)
                        {
                            if (_cancel.IsCancellationRequested) { socket.Dispose(); return; }
                            _socket = socket;
                        }
                        var connect = socket.ConnectAsync(_target);
                        if (!connect.Wait(5000, _cancel.Token)) { throw new TimeoutException("connect timed out"); }
                    }
                    catch
                    {
                        _connectFailed = !_cancel.IsCancellationRequested;
                        throw;
                    }
                }
                lock (_socketGate)
                {
                    if (_cancel.IsCancellationRequested) { return; }
                    _transportFlow = _meter?.Attach(socket);
                    _observation = _observer?.RegisterTcp(_owner, socket);
                }
                for (int sent = 0; sent < _hello.Length;)
                {
                    int size = socket.Send(_hello, sent, _hello.Length - sent, SocketFlags.None);
                    if (size <= 0) { throw new SocketException(); }
                    _transportFlow?.AddTx(size);
                    sent += size;
                }
                _state = "Up";
                var buffer = new byte[131072];
                while (!_cancel.IsCancellationRequested)
                {
                    double rate = _limiter.BytesPerSecond;

                    int chunk = buffer.Length;
                    if (rate > 0)
                    {

                        double pacedChunk = Math.Max(Math.Min(1024, rate), rate * 0.01);
                        chunk = (int)Math.Max(1, Math.Min(buffer.Length, pacedChunk));
                    }
                    double calibration = CalibrationBytesPerSecond;
                    if (calibration > 0)
                    {
                        chunk = Math.Min(chunk, (int)Math.Clamp(calibration * 0.05, 1, buffer.Length));
                        if (!_calibration.Take(chunk, _cancel.Token)) { break; }
                    }
                    if (!_limiter.Take(chunk, _cancel.Token)) { break; }
                    int sent = socket.Send(buffer, 0, chunk, SocketFlags.None);
                    _transportFlow?.AddTx(sent);
                    _sent.Add(sent);
                }
            }
            catch (Exception e)
            {
                if (!_cancel.IsCancellationRequested)
                {
                    var inner = e is AggregateException && e.InnerException != null ? e.InnerException : e;
                    _error = inner.Message;
                }
            }
            finally
            {
                CloseSocket();
                _state = _cancel.IsCancellationRequested ? "Stopped" : "Failed";
            }
        }

        private void CloseSocket()
        {
            lock (_socketGate)
            {
                _transportFlow?.Dispose();
                try { _socket?.Dispose(); } catch (Exception) { }
                _observation?.Dispose();
                _observation = null;
            }
        }

        public void Dispose()
        {
            _cancel.Cancel();
            CloseSocket();
            if (_thread != null && _thread.IsAlive) { _thread.Join(2000); }
        }
    }

    public sealed class TcpSink : IDisposable
    {
        private readonly Socket _socket;
        private readonly Counter _received;
        private readonly TransportMeter.Flow _transportFlow;
        private readonly IDisposable _observation;
        private long _flowBytes;
        private volatile bool _alive = true;
        private Thread _thread;

        public TcpSink(Socket socket, Counter received, int idleMilliseconds, int id = 0,
            TransportMeter meter = null, PacketObservation observer = null, string owner = null)
        {
            _socket = socket;
            _socket.ReceiveTimeout = idleMilliseconds;
            _received = received;
            _transportFlow = meter?.Attach(socket);
            _observation = observer?.RegisterTcp(owner, socket, true);
            Id = id;
        }

        public int Id { get; private set; }
        public long Bytes { get { return Interlocked.Read(ref _flowBytes); } }
        public bool Alive { get { return _alive; } }

        public void Start()
        {
            _thread = new Thread(Run) { IsBackground = true, Name = "bwtest-tcp-recv" };
            _thread.Start();
        }

        private void Run()
        {
            var buffer = new byte[131072];
            try
            {
                while (true)
                {
                    int n = _socket.Receive(buffer);
                    if (n <= 0) { break; }
                    _transportFlow?.AddRx(n);
                    _received.Add(n);
                    Interlocked.Add(ref _flowBytes, n);
                }
            }
            catch (Exception) { }
            finally
            {
                CloseSocket();
                _alive = false;
            }
        }

        private void CloseSocket()
        {
            _transportFlow?.Dispose();
            try { _socket.Shutdown(SocketShutdown.Both); } catch (Exception) { }
            try { _socket.Dispose(); } catch (Exception) { }
            _observation?.Dispose();
        }

        public void Dispose()
        {
            CloseSocket();
            if (_thread != null && _thread.IsAlive) { _thread.Join(2000); }
        }
    }

    public sealed class ControlChannel : IDisposable
    {
        public const int IdleTimeoutSeconds = 30;
        private const int MaxQueued = 16;
        private readonly Socket _socket;
        private readonly Queue<string> _lines = new Queue<string>(MaxQueued);
        private readonly Queue<byte[]> _outbound = new Queue<byte[]>(MaxQueued);
        private readonly object _receiveGate = new object();
        private readonly object _sendGate = new object();
        private readonly TransportMeter.Flow _transportFlow;
        private readonly IDisposable _observation;
        private volatile bool _closed;
        private bool _started, _writing;
        private byte[] _latestRefusal;
        private Thread _thread;

        public ControlChannel(Socket socket, TransportMeter meter = null, PacketObservation observer = null, string owner = null)
        {
            _socket = socket;
            _socket.NoDelay = true;
            _transportFlow = meter?.Attach(socket);
            _observation = observer?.RegisterTcp(owner, socket);
        }

        public bool Closed { get { return _closed; } }

        public void Start()
        {
            bool startWriter;
            lock (_sendGate)
            {
                _started = true;
                startWriter = TryStartWriter();
            }
            _thread = new Thread(Run) { IsBackground = true, Name = "bwtest-control" };
            _thread.Start();
            if (startWriter) { _ = WriteAsync(); }
        }

        private void Run()
        {
            var buffer = new byte[8192];
            var line = new List<byte>(256);
            try
            {
                while (!_closed)
                {
                    int n = _socket.Receive(buffer);
                    if (n <= 0) { break; }
                    _transportFlow?.AddRx(n);
                    for (int i = 0; i < n; i++)
                    {
                        if (buffer[i] == (byte)'\n')
                        {
                            lock (_receiveGate)
                            {
                                if (_lines.Count < MaxQueued) { _lines.Enqueue(Encoding.UTF8.GetString(line.ToArray())); }
                            }
                            line.Clear();
                        }
                        else if (line.Count < Wire.MaxControlLineBytes)
                        {
                            line.Add(buffer[i]);
                        }
                        else
                        {
                            return;
                        }
                    }
                }
            }
            catch (Exception) { }
            finally { Close(); }
        }

        public string[] ReadLines()
        {
            lock (_receiveGate)
            {
                if (_lines.Count == 0) { return Array.Empty<string>(); }
                var lines = _lines.ToArray();
                _lines.Clear();
                return lines;
            }
        }

        public bool Send(string line)
        {
            bool startWriter;
            lock (_sendGate)
            {
                if (_closed || _outbound.Count >= MaxQueued) { return false; }
                _outbound.Enqueue(Encoding.UTF8.GetBytes(line + "\n"));
                startWriter = TryStartWriter();
            }
            if (startWriter) { _ = WriteAsync(); }
            return true;
        }

        public bool SendRefusal(string line)
        {
            bool startWriter;
            lock (_sendGate)
            {
                if (_closed) { return false; }
                _latestRefusal = Encoding.UTF8.GetBytes(line + "\n");
                startWriter = TryStartWriter();
            }
            if (startWriter) { _ = WriteAsync(); }
            return true;
        }

        private bool TryStartWriter()
        {
            if (!_started || _closed || _writing || (_outbound.Count == 0 && _latestRefusal == null)) { return false; }
            _writing = true;
            return true;
        }

        private async Task WriteAsync()
        {
            try
            {
                while (true)
                {
                    byte[] bytes;
                    lock (_sendGate)
                    {
                        if (_closed || (_outbound.Count == 0 && _latestRefusal == null))
                        {
                            _writing = false;
                            return;
                        }
                        if (_outbound.Count > 0) { bytes = _outbound.Dequeue(); }
                        else
                        {
                            bytes = _latestRefusal;
                            _latestRefusal = null;
                        }
                    }
                    Task deadline = null;
                    int offset = 0;
                    while (offset < bytes.Length)
                    {
                        var pending = _socket.SendAsync(new ArraySegment<byte>(bytes, offset, bytes.Length - offset), SocketFlags.None);
                        if (!pending.IsCompleted)
                        {
                            if (deadline == null) { deadline = Task.Delay(TimeSpan.FromSeconds(IdleTimeoutSeconds)); }
                            if (await Task.WhenAny(pending, deadline).ConfigureAwait(false) != pending)
                            {
                                Close();
                                await pending.ConfigureAwait(false);
                                return;
                            }
                        }
                        int sent = await pending.ConfigureAwait(false);
                        if (sent == 0) { Close(); return; }
                        _transportFlow?.AddTx(sent);
                        offset += sent;
                    }
                }
            }
            catch (Exception) { Close(); }
        }

        public void Close()
        {
            lock (_sendGate)
            {
                if (_closed) { return; }
                _closed = true;
                _outbound.Clear();
                _latestRefusal = null;
            }
            _transportFlow?.Dispose();
            try { _socket.Shutdown(SocketShutdown.Both); } catch (Exception) { }
            try { _socket.Dispose(); } catch (Exception) { }
            _observation?.Dispose();
        }

        public void Dispose()
        {
            Close();
            if (_thread != null && _thread.IsAlive && _thread != Thread.CurrentThread) { _thread.Join(1000); }
        }
    }

    public sealed class UdpSendProgress
    {
        public long Sent;
        public long InFlight;
    }

    public sealed class UdpSendWindow
    {
        private const long BucketUs = 10000;
        private const long WindowUs = 100000;
        private const int BucketCount = (int)(WindowUs / BucketUs) + 1;
        private readonly long[] _tags = new long[BucketCount];
        private readonly long[] _counts = new long[BucketCount];
        private readonly object _gate = new object();
        private long _nextSequence;

        public UdpSendWindow(long firstSequence) { _nextSequence = firstSequence; }

        public long NextSequence { get { return Interlocked.Read(ref _nextSequence); } }

        public void RecordSent(long sentAt)
        {
            long bucket = sentAt / BucketUs;
            int slot = (int)(bucket % BucketCount);
            lock (_gate)
            {
                if (_tags[slot] != bucket)
                {
                    _tags[slot] = bucket;
                    _counts[slot] = 0;
                }
                _counts[slot]++;
                Interlocked.Increment(ref _nextSequence);
            }
        }

        public UdpSendProgress Snapshot(long nowUs)
        {
            lock (_gate)
            {
                long oldest = Math.Max(0, nowUs - WindowUs) / BucketUs;
                long recent = 0;
                for (int i = 0; i < BucketCount; i++)
                {
                    if (_tags[i] >= oldest) { recent += _counts[i]; }
                }
                return new UdpSendProgress { Sent = _nextSequence, InFlight = recent };
            }
        }
    }

    public sealed class UdpSender : IDisposable
    {
        private readonly Socket _socket;
        private readonly EndPoint _target;
        private readonly ulong _token;
        private readonly ulong _key;
        private readonly int _size;
        private readonly Counter _bytes;
        private readonly RxStream _returnStream;
        private readonly CancellationTokenSource _cancel = new CancellationTokenSource();
        private readonly UdpSendWindow _sendWindow;
        private long _dropped;
        private double _rate;
        private Thread _thread;

        public UdpSender(Socket socket, EndPoint target, ulong token, ulong key, int size, double packetsPerSecond, long firstSequence, Counter bytes, RxStream returnStream)
        {
            _socket = socket;
            _target = target;
            _token = token;
            _key = key;
            _size = Math.Max(Wire.HeaderSize, size);
            _rate = packetsPerSecond;
            _sendWindow = new UdpSendWindow(firstSequence);
            _bytes = bytes;
            _returnStream = returnStream;
        }

        public double PacketsPerSecond
        {
            get { return Volatile.Read(ref _rate); }
            set { Volatile.Write(ref _rate, value); }
        }

        public long NextSequence { get { return _sendWindow.NextSequence; } }
        public UdpSendProgress GetSendProgress() { return _sendWindow.Snapshot(Wire.NowMicroseconds()); }
        public long Dropped { get { return Interlocked.Read(ref _dropped); } }

        public void Start(double echoTrackingRate = 0)
        {
            if (_returnStream != null) { _returnStream.EnableEchoTracking(Math.Max(echoTrackingRate, PacketsPerSecond)); }
            _thread = new Thread(Run) { IsBackground = true, Name = "bwtest-udp-send" };
            _thread.Start();
        }

        private void Run()
        {
            var packet = new byte[_size];
            BinaryPrimitives.WriteUInt32BigEndian(new Span<byte>(packet, 0, 4), Wire.Magic);
            BinaryPrimitives.WriteUInt64BigEndian(new Span<byte>(packet, 4, 8), _token);
            BinaryPrimitives.WriteUInt64BigEndian(new Span<byte>(packet, 12, 8), _key);
            var clock = Stopwatch.StartNew();
            double last = 0;
            double due = 1;
            while (!_cancel.IsCancellationRequested)
            {
                double rate = PacketsPerSecond;
                double now = clock.Elapsed.TotalSeconds;

                due = Math.Min(due + (now - last) * rate, Math.Max(1.0, rate * 0.05));
                last = now;
                while (due >= 1 && !_cancel.IsCancellationRequested)
                {
                    long sequence = _sendWindow.NextSequence;
                    BinaryPrimitives.WriteUInt64BigEndian(new Span<byte>(packet, 20, 8), (ulong)sequence);
                    long echoTime = 0, echoReceived = 0;
                    if (_returnStream != null) { _returnStream.GetEcho(out echoTime, out echoReceived); }
                    long sentAt = Wire.NowMicroseconds();
                    BinaryPrimitives.WriteInt64BigEndian(new Span<byte>(packet, 28, 8), sentAt);
                    BinaryPrimitives.WriteInt64BigEndian(new Span<byte>(packet, 36, 8), echoTime);
                    BinaryPrimitives.WriteInt64BigEndian(new Span<byte>(packet, 44, 8), echoTime == 0 ? 0 : sentAt - echoReceived);
                    try
                    {
                        _socket.SendTo(packet, _target);
                        if (_returnStream != null) { _returnStream.RecordSent(sentAt); }
                        _bytes.Add(packet.Length);
                        _sendWindow.RecordSent(Wire.NowMicroseconds());
                    }
                    catch (SocketException) { Interlocked.Increment(ref _dropped); }
                    catch (ObjectDisposedException) { return; }
                    due -= 1;
                }
                double gap = rate > 0 ? (1 - due) / rate : 0.05;

                if (gap > 0.002 || rate < 20000)
                {
                    _cancel.Token.WaitHandle.WaitOne(TimeSpan.FromSeconds(Math.Max(0.001, Math.Min(gap, 0.05))));
                }
                else
                {
                    Thread.Yield();
                }
            }
        }

        public void Dispose()
        {
            _cancel.Cancel();
            if (_thread != null) { _thread.Join(2000); }
            if (_returnStream != null) { _returnStream.DisableEchoTracking(); }
        }
    }

    public sealed class RxStream
    {
        private const int Window = 4096;
        private const long DriftBucketUs = 10000000;
        private const int DriftBuckets = 12;
        private readonly ulong[] _seen = new ulong[Window / 64];
        private readonly bool _fromZero;
        private bool _started;
        private ulong _first;
        private ulong _max;

        private long _lastTxTime, _lastReceive;
        private double _lastTransit, _jitterUs;
        private bool _haveJitter;
        private readonly long[] _minimumAt = new long[DriftBuckets];
        private readonly double[] _minimumTransit = new double[DriftBuckets];
        private long[] _sentTimes;
        private int _sentWrite, _sentCount;
        private long _lastEcho;
        private int _rttCount;
        private double _rttSumMs, _rttMinMs, _rttMaxMs;

        public RxStream(ulong key, string source) : this(key, source, false) { }

        public RxStream(ulong key, string source, bool fromZero)
        {
            Key = key;
            Source = source;
            _fromZero = fromZero;
        }

        public ulong Key { get; private set; }
        public string Source { get; private set; }
        public long Received { get; private set; }
        public long Bytes { get; private set; }
        public long PayloadBytes { get; private set; }
        public long Duplicates { get; private set; }
        public long Late { get; private set; }
        public long Expected { get { return _started ? (long)(_max - _first + 1) : 0; } }

        public void Accept(ulong sequence, int length)
        {
            AcceptPacket(sequence, length);
        }

        private bool AcceptPacket(ulong sequence, int length)
        {
            if (_fromZero && sequence >= (ulong)long.MaxValue) { return false; }
            Bytes += length;
            if (!_fromZero && _started && sequence > _max && sequence - _max > (1UL << 32))
            {

                _started = false;
            }
            if (!_started)
            {
                _started = true;
                _first = _fromZero ? 0 : sequence;
                _max = sequence;
                Array.Clear(_seen, 0, _seen.Length);
                Mark(sequence);
                Received++;
                PayloadBytes += Math.Max(0, length - Wire.HeaderSize);
                return true;
            }
            if (sequence > _max)
            {
                ulong advance = sequence - _max;
                if (advance >= Window)
                {
                    Array.Clear(_seen, 0, _seen.Length);
                }
                else
                {
                    for (ulong offset = 1; offset <= advance; offset++) { Unmark(_max + offset); }
                }
                _max = sequence;
                Mark(sequence);
                Received++;
                PayloadBytes += Math.Max(0, length - Wire.HeaderSize);
                return true;
            }
            if (sequence < _first || _max - sequence >= Window)
            {
                Late++;
                return false;
            }
            if (IsMarked(sequence))
            {
                Duplicates++;
                return false;
            }
            Mark(sequence);
            Received++;
            PayloadBytes += Math.Max(0, length - Wire.HeaderSize);
            return true;
        }

        public void EnableEchoTracking(double packetsPerSecond)
        {

            int capacity = (int)Math.Max(64, Math.Min(131072, Math.Ceiling(packetsPerSecond * 6)));
            lock (this)
            {
                _sentTimes = new long[capacity];
                _sentWrite = _sentCount = 0;
                _lastEcho = 0;
            }
        }

        public void DisableEchoTracking()
        {
            lock (this)
            {
                _sentTimes = null;
                _sentWrite = _sentCount = 0;
            }
        }

        public void GetEcho(out long txTime, out long receivedAt)
        {
            lock (this)
            {
                txTime = _lastTxTime;
                receivedAt = _lastReceive;
            }
        }

        public void RecordSent(long sentAt)
        {
            lock (this)
            {
                if (_sentTimes == null) { return; }
                int length = _sentTimes.Length;
                if (_sentCount > 0 && sentAt <= _sentTimes[(_sentWrite + length - 1) % length]) { return; }
                _sentTimes[_sentWrite] = sentAt;
                _sentWrite = (_sentWrite + 1) % length;
                if (_sentCount < length) { _sentCount++; }
            }
        }

        private bool WasSent(long echoTime)
        {
            if (_sentCount == 0) { return false; }
            int length = _sentTimes.Length;
            int first = (_sentWrite + length - _sentCount) % length;
            int low = 0, high = _sentCount - 1;
            while (low <= high)
            {
                int middle = low + (high - low) / 2;
                long sentAt = _sentTimes[(first + middle) % length];
                if (sentAt == echoTime) { return true; }
                if (sentAt < echoTime) { low = middle + 1; }
                else { high = middle - 1; }
            }
            return false;
        }

        public void AcceptTimed(ulong sequence, int length, long txTime, long echoTime, long echoHold, long receivedAt)
        {
            lock (this)
            {
                if (!AcceptPacket(sequence, length) || txTime <= 0) { return; }
                double transit = receivedAt - (double)txTime;
                if (_lastTxTime != 0)
                {

                    double variation = Math.Abs(transit - _lastTransit);
                    if (variation <= Wire.MaxJitterMilliseconds * 1000.0)
                    {
                        _jitterUs += (variation - _jitterUs) / 16;
                        _haveJitter = true;
                    }
                }
                _lastTransit = transit;
                _lastTxTime = txTime;
                _lastReceive = receivedAt;
                long bucket = receivedAt / DriftBucketUs;
                int slot = (int)(bucket % DriftBuckets);
                if (_minimumAt[slot] == 0 || _minimumAt[slot] / DriftBucketUs != bucket || transit < _minimumTransit[slot])
                {
                    _minimumAt[slot] = receivedAt;
                    _minimumTransit[slot] = transit;
                }

                if (echoTime <= _lastEcho || echoTime > receivedAt || echoHold < 0 || echoHold > Wire.MaxRttMicroseconds) { return; }
                long rtt = receivedAt - echoTime - echoHold;
                if (rtt < 0 || rtt > Wire.MaxRttMicroseconds || !WasSent(echoTime)) { return; }
                double ms = rtt / 1000.0;
                _lastEcho = echoTime;
                _rttSumMs += ms;
                _rttMinMs = _rttCount == 0 ? ms : Math.Min(_rttMinMs, ms);
                _rttMaxMs = _rttCount == 0 ? ms : Math.Max(_rttMaxMs, ms);
                _rttCount++;
            }
        }

        private double? GetDriftPpm()
        {
            int oldest = -1, newest = -1;
            long currentBucket = _lastReceive / DriftBucketUs;
            for (int i = 0; i < DriftBuckets; i++)
            {
                if (_minimumAt[i] == 0 || currentBucket - _minimumAt[i] / DriftBucketUs >= DriftBuckets) { continue; }
                if (oldest < 0 || _minimumAt[i] < _minimumAt[oldest]) { oldest = i; }
                if (newest < 0 || _minimumAt[i] > _minimumAt[newest]) { newest = i; }
            }
            if (oldest < 0 || _minimumAt[newest] - _minimumAt[oldest] < 60000000) { return null; }
            return (_minimumTransit[newest] - _minimumTransit[oldest]) * 1000000.0 / (_minimumAt[newest] - _minimumAt[oldest]);
        }

        public RxSnapshot TakeSnapshot()
        {
            lock (this)
            {
                var snapshot = new RxSnapshot
                {
                    Key = Key, Source = Source, Received = Received, Expected = Expected, Bytes = Bytes,
                    Datagrams = Received + Duplicates + Late,
                    PayloadBytes = PayloadBytes,
                    RttCount = _rttCount, RttSumMs = _rttSumMs,
                    RttMsMin = _rttCount > 0 ? (double?)_rttMinMs : null,
                    RttMsMax = _rttCount > 0 ? (double?)_rttMaxMs : null,
                    JitterMs = _haveJitter ? (double?)(_jitterUs / 1000.0) : null,
                    DriftPpm = GetDriftPpm(), LastReceive = _lastReceive
                };
                _rttCount = 0;
                _rttSumMs = 0;
                return snapshot;
            }
        }

        private void Mark(ulong sequence) { int bit = (int)(sequence % Window); _seen[bit >> 6] |= 1UL << (bit & 63); }
        private void Unmark(ulong sequence) { int bit = (int)(sequence % Window); _seen[bit >> 6] &= ~(1UL << (bit & 63)); }
        private bool IsMarked(ulong sequence) { int bit = (int)(sequence % Window); return (_seen[bit >> 6] & (1UL << (bit & 63))) != 0; }
    }

    public sealed class RxSnapshot
    {
        public ulong Key;
        public string Source;
        public long Received;
        public long Expected;
        public long Datagrams;
        public long Bytes;
        public long PayloadBytes;
        public int RttCount;
        public double RttSumMs;
        public double? RttMsMin;
        public double? RttMsMax;
        public double? JitterMs;
        public double? DriftPpm;
        public long LastReceive;
    }

    public sealed class UdpReceiver : IDisposable
    {
        private const int MaxStreams = 1024;
        private const long MulticastIdleUs = 300000000;
        private readonly Socket _socket;
        private readonly HashSet<ulong> _tokens;
        private readonly ulong _ignoreKey;
        private readonly bool _multicast;
        private IPAddress _multicastGroup;
        private int _multicastInterface;
        private readonly Dictionary<(ulong, IPAddress, int), RxStream> _peers = new Dictionary<(ulong, IPAddress, int), RxStream>();
        private readonly Dictionary<(ulong, IPAddress), (RxStream Stream, long Seen)> _sources = new Dictionary<(ulong, IPAddress), (RxStream, long)>();
        private readonly object _gate = new object();
        private volatile bool _stop;
        private long _rejected;
        private Thread _thread;

        public UdpReceiver(Socket socket, ulong[] tokens, ulong ignoreKey, bool multicast)
        {
            _socket = socket;
            _tokens = new HashSet<ulong>(tokens);
            _ignoreKey = ignoreKey;
            _multicast = multicast;
        }

        public long Rejected { get { return Interlocked.Read(ref _rejected); } }

        public void Start()
        {
            _thread = new Thread(Run) { IsBackground = true, Name = "bwtest-udp-recv" };
            _thread.Start();
        }

        public void SetMulticastDestination(IPAddress group, int interfaceIndex)
        {
            _multicastGroup = new IPAddress(group.GetAddressBytes());
            _multicastInterface = interfaceIndex;
            var level = group.AddressFamily == AddressFamily.InterNetworkV6 ? SocketOptionLevel.IPv6 : SocketOptionLevel.IP;
            _socket.SetSocketOption(level, SocketOptionName.PacketInformation, true);
        }

        public bool MatchesMulticastDestination(IPAddress address, int interfaceIndex)
        {
            return _multicastGroup != null && _multicastGroup.Equals(address)
                && (_multicastInterface == 0 || _multicastInterface == interfaceIndex);
        }

        private IPAddress SocketAddress(IPAddress address)
        {
            return _socket.AddressFamily == AddressFamily.InterNetworkV6 && address.AddressFamily == AddressFamily.InterNetwork
                ? address.MapToIPv6() : address;
        }

        private static string AddressText(IPAddress address)
        {
            return (address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address).ToString();
        }

        public RxStream RegisterPeer(ulong key, IPAddress address, int port, RxStream previous)
        {
            var endpoint = (key, SocketAddress(address), port);
            lock (_gate)
            {
                RxStream stream;
                if (_peers.TryGetValue(endpoint, out stream)) { return stream; }
                stream = previous ?? new RxStream(key, AddressText(address), true);
                _peers[endpoint] = stream;
                return stream;
            }
        }

        public void UnregisterPeer(ulong key, IPAddress address, int port, RxStream stream)
        {
            var endpoint = (key, SocketAddress(address), port);
            lock (_gate)
            {
                RxStream current;
                if (_peers.TryGetValue(endpoint, out current) && current == stream) { _peers.Remove(endpoint); }
            }
        }

        public RxStream FindPeerStream(ulong key, IPAddress address, int port)
        {
            var endpoint = (key, SocketAddress(address), port);
            lock (_gate)
            {
                RxStream stream;
                return _peers.TryGetValue(endpoint, out stream) ? stream : null;
            }
        }

        public RxStream GetMulticastStream(ulong key, IPAddress address, long nowUs)
        {
            var source = (key, address);
            lock (_gate)
            {
                (RxStream Stream, long Seen) entry;
                if (!_sources.TryGetValue(source, out entry))
                {
                    if (_sources.Count >= MaxStreams) { return null; }
                    entry.Stream = new RxStream(key, AddressText(address));
                }
                _sources[source] = (entry.Stream, nowUs);
                return entry.Stream;
            }
        }

        private void Run()
        {
            var buffer = new byte[65536];
            var any = new IPEndPoint(_socket.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
            while (!_stop)
            {
                EndPoint remote = any;
                int length;
                long receivedAt;
                try
                {
                    if (_multicast)
                    {
                        SocketFlags flags = SocketFlags.None;
                        IPPacketInformation packet;
                        length = _socket.ReceiveMessageFrom(buffer, 0, buffer.Length, ref flags, ref remote, out packet);
                        if (!MatchesMulticastDestination(packet.Address, packet.Interface)) { continue; }
                    }
                    else { length = _socket.ReceiveFrom(buffer, ref remote); }
                    receivedAt = Wire.NowMicroseconds();
                }
                catch (SocketException e)
                {
                    if (e.SocketErrorCode != SocketError.TimedOut && e.SocketErrorCode != SocketError.ConnectionReset) { Thread.Sleep(1); }
                    continue;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
                if (length < Wire.HeaderSize || BinaryPrimitives.ReadUInt32BigEndian(new ReadOnlySpan<byte>(buffer, 0, 4)) != Wire.Magic)
                {
                    Interlocked.Increment(ref _rejected);
                    continue;
                }
                ulong token = BinaryPrimitives.ReadUInt64BigEndian(new ReadOnlySpan<byte>(buffer, 4, 8));
                ulong key = BinaryPrimitives.ReadUInt64BigEndian(new ReadOnlySpan<byte>(buffer, 12, 8));
                ulong sequence = BinaryPrimitives.ReadUInt64BigEndian(new ReadOnlySpan<byte>(buffer, 20, 8));
                if (!_tokens.Contains(token) || key == _ignoreKey)
                {
                    Interlocked.Increment(ref _rejected);
                    continue;
                }
                var endpoint = (IPEndPoint)remote;
                var stream = _multicast ? GetMulticastStream(key, endpoint.Address, receivedAt)
                    : FindPeerStream(key, endpoint.Address, endpoint.Port);
                if (stream == null) { Interlocked.Increment(ref _rejected); continue; }
                long txTime = BinaryPrimitives.ReadInt64BigEndian(new ReadOnlySpan<byte>(buffer, 28, 8));
                long echoTime = _multicast ? 0 : BinaryPrimitives.ReadInt64BigEndian(new ReadOnlySpan<byte>(buffer, 36, 8));
                long echoHold = _multicast ? 0 : BinaryPrimitives.ReadInt64BigEndian(new ReadOnlySpan<byte>(buffer, 44, 8));
                stream.AcceptTimed(sequence, length, txTime, echoTime, echoHold, receivedAt);
            }
        }

        public RxSnapshot[] Snapshot(long nowUs)
        {
            var streams = new List<RxStream>();
            lock (_gate)
            {
                var expired = new List<(ulong, IPAddress)>();
                foreach (var source in _sources)
                {
                    if (nowUs - source.Value.Seen >= MulticastIdleUs) { expired.Add(source.Key); }
                    else { streams.Add(source.Value.Stream); }
                }
                foreach (var source in expired) { _sources.Remove(source); }
            }
            var result = new RxSnapshot[streams.Count];
            for (int i = 0; i < streams.Count; i++)
            {
                result[i] = streams[i].TakeSnapshot();
            }
            return result;
        }

        public void Dispose()
        {
            _stop = true;
            if (_thread != null) { _thread.Join(2000); }
        }
    }

    public sealed class PlotSegment
    {
        public double[] T;
        public double[] Lo;
        public double[] Mid;
        public double[] Hi;
    }

    public struct StreamCountSpan
    {
        public double Start { get; set; }
        public double End { get; set; }
        public int Count { get; set; }
        public string State { get; set; }
    }

    public static class OutputFile
    {
        [StructLayout(LayoutKind.Explicit, Size = 256)]
        private struct LinuxStat
        {
            [FieldOffset(0)] public uint Mask;
            [FieldOffset(16)] public uint Links;
            [FieldOffset(28)] public ushort Mode;
            [FieldOffset(32)] public ulong Inode;
            [FieldOffset(136)] public uint DeviceMajor;
            [FieldOffset(140)] public uint DeviceMinor;
        }

        [StructLayout(LayoutKind.Explicit, Size = 52)]
        private struct WindowsFileInfo
        {
            [FieldOffset(0)] public uint Attributes;
            [FieldOffset(40)] public uint Links;
        }

        [DllImport("libc", SetLastError = true)]
        private static extern int open(string path, int flags, uint mode);
        [DllImport("libc", SetLastError = true)]
        private static extern int statx(SafeFileHandle fd, string path, int flags, uint mask, out LinuxStat stat);
        [DllImport("libc", SetLastError = true, EntryPoint = "statx")]
        private static extern int statPath(int fd, string path, int flags, uint mask, out LinuxStat stat);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security,
            uint disposition, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle file, out WindowsFileInfo info);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetFileInformationByHandle(SafeFileHandle file, int kind, ref byte info, uint size);

        private sealed class LinuxRecordingLock : FileStream
        {
            private string path;
            private LinuxStat identity;

            public LinuxRecordingLock(string descriptor, string path)
                : base(descriptor, FileMode.Open, FileAccess.ReadWrite, FileShare.None, 1)
            {
                if (statx(SafeFileHandle, "", 0x1000, 0x104, out identity) != 0 ||
                    (identity.Mask & 0x104) != 0x104 || identity.Links != 1)
                {
                    Dispose();
                    throw new IOException("Recording lock was replaced: " + path);
                }
                this.path = path;
            }

            protected override void Dispose(bool disposing)
            {
                try
                {
                    string owned = Interlocked.Exchange(ref path, null);
                    if (disposing && owned != null && statPath(-100, owned, 0x100, 0x100, out var current) == 0 &&
                        current.Inode == identity.Inode && current.DeviceMajor == identity.DeviceMajor &&
                        current.DeviceMinor == identity.DeviceMinor)
                        File.Delete(owned);
                }
                finally { base.Dispose(disposing); }
            }
        }

        private static IOException OpenError(string path)
        {
            return new IOException("Cannot open " + path, new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error()));
        }

        public static FileStream Open(string path, bool write, bool exclusive, bool createNew = false)
        {
            bool windows = RuntimeInformation.IsOSPlatform(OSPlatform.Windows);
            SafeFileHandle handle;
            if (windows)
            {
                const uint openReparsePoint = 0x00200000;
                handle = CreateFileW(Path.GetFullPath(path), exclusive ? 0xc0010000u : write ? 0xc0000000u : 0x80000000u,
                    exclusive ? 0u : 1u, IntPtr.Zero, createNew ? 1u : write ? 4u : 3u, openReparsePoint, IntPtr.Zero);
            }
            else
            {
                var arch = RuntimeInformation.ProcessArchitecture;
                int noFollow = arch == Architecture.Arm || arch == Architecture.Arm64 ? 0x8000 : 0x20000;
                const int closeOnExec = 0x80000, nonBlock = 0x800, createReadWrite = 0x42;
                int fd = open(path, noFollow | closeOnExec | nonBlock | (write ? createReadWrite : 0) | (createNew ? 0x80 : 0), 438);
                handle = new SafeFileHandle((IntPtr)fd, true);
            }
            try
            {
                if (handle.IsInvalid)
                {
                    int error = Marshal.GetLastWin32Error();
                    if (createNew && (windows ? error == 80 || error == 183 ||
                        ((error == 5 || error == 32) && File.Exists(path)) : error == 17)) return null;
                    if (!write && (error == 2 || (windows && error == 3))) { handle.Dispose(); return null; }
                    throw OpenError(path);
                }
                bool regular;
                if (windows)
                {
                    if (!GetFileInformationByHandle(handle, out var info)) throw OpenError(path);
                    regular = (info.Attributes & (0x400 | 0x10 | 0x40)) == 0 && info.Links == 1;
                }
                else
                {
                    const uint typeAndLinks = 5;
                    if (statx(handle, "", 0x1000, typeAndLinks, out var info) != 0) throw OpenError(path);
                    regular = (info.Mask & typeAndLinks) == typeAndLinks && (info.Mode & 0xf000) == 0x8000 && info.Links == 1;
                }
                if (!regular) throw new IOException("Expected a regular file with a single link at " + path);
                var access = write ? FileAccess.ReadWrite : FileAccess.Read;
                if (windows)
                {
                    byte deleteOnClose = 1;
                    if (exclusive && !SetFileInformationByHandle(handle, 4, ref deleteOnClose, 1)) throw OpenError(path);
                    return new FileStream(handle, access);
                }
                string descriptor = "/proc/self/fd/" + handle.DangerousGetHandle();
                var file = exclusive ? new LinuxRecordingLock(descriptor, path) :
                    new FileStream(descriptor, FileMode.Open, access, FileShare.Read, 1);
                handle.Dispose();
                return file;
            }
            catch { handle.Dispose(); throw; }
        }
    }

    public sealed class CsvFile : IDisposable
    {
        private readonly FileStream file;
        private readonly FileStream writerLock;
        private long committed;
        private bool interrupted;

        public string FilePath { get; }

        public CsvFile(string path, string header) : this(path, header, null) { }

        public CsvFile(string path, string header, FileStream reservation)
        {
            FilePath = path;
            writerLock = reservation ?? OutputFile.Open(path + ".lock", true, true);
            try
            {
                file = OutputFile.Open(path, true, false);
                committed = file.Length;
                if (committed == 0) { WriteLine(header); }
                else
                {
                    using (var reader = new StreamReader(file, Encoding.UTF8, true, 4096, true))
                    {
                        var chars = new char[header.Length];
                        int read = reader.ReadBlock(chars, 0, chars.Length);
                        int terminator = reader.Read();
                        if (read != chars.Length || (terminator != -1 && terminator != '\r' && terminator != '\n') ||
                            !string.Equals(new string(chars), header, StringComparison.OrdinalIgnoreCase))
                            throw new InvalidDataException(path + " already exists with different columns. The current columns include the inbound and outbound measurement layers. Move the file or choose another -OutputPath or -OutputPrefix.");
                    }
                    file.Position = committed - 1;
                    if (file.ReadByte() != 10) { WriteLine(""); }
                }
            }
            catch { Dispose(); throw; }
        }

        private void Rollback()
        {
            if (!interrupted) return;
            file.SetLength(committed);
            file.Position = committed;
            interrupted = false;
        }

        public void WriteLine(string line)
        {
            Rollback();
            byte[] bytes = Encoding.UTF8.GetBytes(line + "\n");
            interrupted = true;
            file.Write(bytes, 0, bytes.Length);
            file.Flush();
            committed += bytes.Length;
            interrupted = false;
        }

        public void Dispose()
        {
            try { Rollback(); }
            finally
            {
                try { file?.Dispose(); }
                finally { writerLock?.Dispose(); }
            }
        }
    }

    public sealed class PlotSeries
    {
        public const int ColumnCount = 23;
        private readonly List<double> _t = new List<double>();
        private readonly List<double>[] _columns = new List<double>[ColumnCount];
        private readonly bool[] _hasData = new bool[ColumnCount];
        private readonly List<StreamCountSpan> _streams = new List<StreamCountSpan>();
        private readonly object _gate = new object();

        public PlotSeries(string name)
        {
            XmlConvert.VerifyXmlChars(name);
            if (string.IsNullOrEmpty(name) || name.IndexOfAny(new[] { ',', '\r', '\n' }) >= 0 || name.Contains("]]>"))
                throw new FormatException("Invalid plot series name");
            Name = name;
            for (int i = 0; i < ColumnCount; i++) { _columns[i] = new List<double>(); }
        }

        public string Name { get; private set; }
        public int Count { get { return _t.Count; } }
        public double FirstTime { get { return _t.Count > 0 ? _t[0] : double.NaN; } }
        public double LastTime { get { return _t.Count > 0 ? _t[_t.Count - 1] : double.NaN; } }

        public StreamCountSpan[] StreamCounts { get { lock (_gate) { return _streams.ToArray(); } } }
        public bool HasStreamCounts { get { lock (_gate) { return _streams.Count > 0; } } }

        public void RecordStreams(double start, double end, int count, string state)
        {
            TryRecordStreams(start, end, count, state, true);
        }

        public int TryRecordStreams(double start, double end, int count, string state, bool allowNew)
        {
            if (!double.IsFinite(start) || !double.IsFinite(end) || end <= start || count < 0 ||
                (state != "adapting" && state != "steady"))
                throw new ArgumentException("Invalid TCP stream interval");
            lock (_gate)
            {
                if (_streams.Count > 0)
                {
                    int last = _streams.Count - 1;
                    var previous = _streams[last];
                    if (start < previous.End) throw new ArgumentException("Overlapping TCP stream intervals");
                    if (start == previous.End && previous.Count == count && previous.State == state)
                    {
                        previous.End = end;
                        _streams[last] = previous;
                        return 0;
                    }
                }
                if (!allowNew) return -1;
                _streams.Add(new StreamCountSpan { Start = start, End = end, Count = count, State = state });
                return 1;
            }
        }

        public bool Add(double time, double[] values)
        {
            if (values == null || values.Length != ColumnCount) { throw new ArgumentException("expected " + ColumnCount + " values"); }
            lock (_gate)
            {
                if (_t.Count > 0 && time <= _t[_t.Count - 1]) { return false; }
                _t.Add(time);
                for (int i = 0; i < ColumnCount; i++)
                {
                    _columns[i].Add(values[i]);
                    if (!double.IsNaN(values[i])) { _hasData[i] = true; }
                }
                return true;
            }
        }

        public PlotSeries Copy()
        {
            var copy = new PlotSeries(Name);
            lock (_gate)
            {
                copy._t.AddRange(_t);
                copy._streams.AddRange(_streams);
                for (int i = 0; i < ColumnCount; i++) { copy._columns[i].AddRange(_columns[i]); }
                Array.Copy(_hasData, copy._hasData, ColumnCount);
            }
            return copy;
        }

        public double Value(int row, int column) { return _columns[column][row]; }
        public double Time(int row) { return _t[row]; }

        public int FindExceptionalPeak(int column)
        {
            int count = 0, peak = -1;
            double mean = 0, squaredDeviations = 0;
            var values = _columns[column];
            for (int i = 0; i < values.Count; i++)
            {
                double value = values[i];
                if (!double.IsFinite(value)) continue;
                if (peak < 0 || value > values[peak]) peak = i;
                double delta = value - mean;
                mean += delta / ++count;
                squaredDeviations += delta * (value - mean);
            }
            return count > 1 && values[peak] - mean > 2 * Math.Sqrt(squaredDeviations / count) ? peak : -1;
        }
        public bool HasData(int column) { return _hasData[column]; }

        public void WriteRows(StringBuilder builder)
        {
            for (int r = 0; r < _t.Count; r++)
            {
                if (r > 0 && r % 256 == 0) builder.Append("]]><![CDATA[");
                builder.Append(Name).Append(',').Append(_t[r].ToString("R", CultureInfo.InvariantCulture));
                for (int i = 0; i < ColumnCount; i++)
                {
                    builder.Append(',');
                    double v = _columns[i][r];
                    if (!double.IsNaN(v))
                    {
                        string format = i < 6 || i >= 17 ? "0" : i < 12 ? "R" : "0.####";
                        builder.Append(v.ToString(format, CultureInfo.InvariantCulture));
                    }
                }
                builder.Append('\n');
            }
        }

        public sealed class History
        {
            public double Interval { get; internal set; }
            public Dictionary<string, PlotSeries> Series { get; } = new Dictionary<string, PlotSeries>(StringComparer.Ordinal);
            public string Layers { get; internal set; }
            public string Streams { get; internal set; }
        }

        public static History ReadHistory(Stream input, string columns, double interval)
        {
            var result = new History();
            long budget = Math.Max(1L << 20, GC.GetGCMemoryInfo().TotalAvailableMemoryBytes / 8);
            var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null,
                MaxCharactersInDocument = budget };
            using var xml = XmlReader.Create(input, settings);
            if (xml.MoveToContent() != XmlNodeType.Element || xml.LocalName != "svg")
                throw new InvalidDataException("This isn't a bandwidth test plot");
            var seen = new HashSet<string>();
            var chunk = new char[4096];
            var value = new StringBuilder();
            int lines = 0;
            long remaining = budget;
            void ReadRow(string line)
            {
                if (++lines == 1)
                {
                    if (line.StartsWith("bwtest-plot v1 ")) throw new InvalidDataException("v1 plot has no timing columns");
                    if (line.StartsWith("bwtest-plot v2 ") || line.StartsWith("bwtest-plot v3 "))
                        throw new InvalidDataException("v2/v3 plots store application rates");
                    const string prefix = "bwtest-plot v4 interval=";
                    if (!line.StartsWith(prefix, StringComparison.Ordinal) || !double.TryParse(line.Substring(prefix.Length),
                        NumberStyles.Float, CultureInfo.InvariantCulture, out double saved))
                        throw new InvalidDataException("Unknown bandwidth test plot format");
                    if (!double.IsFinite(saved) || saved < 0.1 || saved > 86400) throw new InvalidDataException("Invalid saved plot interval");
                    if (!double.IsNaN(interval) && saved != interval) throw new InvalidDataException("Saved interval is " + saved + "s, not " + interval + "s");
                    result.Interval = saved;
                    return;
                }
                if (lines == 2)
                {
                    if (line != columns) throw new InvalidDataException("Incompatible bandwidth test plot columns");
                    return;
                }
                if (line.Length == 0) return;
                remaining -= 512;
                if (remaining < 0) throw new InvalidDataException("Plot history exceeds the resume memory budget");
                var fields = line.Split(',');
                if (fields.Length != ColumnCount + 2) throw new FormatException("Wrong number of fields in plot row " + lines);
                double time = double.Parse(fields[1], NumberStyles.Float, CultureInfo.InvariantCulture);
                var values = new double[ColumnCount];
                for (int i = 0; i < ColumnCount; i++)
                {
                    var field = fields[i + 2];
                    values[i] = field.Length == 0 ? double.NaN : double.Parse(field, NumberStyles.Float, CultureInfo.InvariantCulture);
                }
                PlotSeries series;
                if (!result.Series.TryGetValue(fields[0], out series))
                {
                    remaining -= 2048 + 2L * fields[0].Length;
                    series = new PlotSeries(fields[0]);
                    result.Series.Add(fields[0], series);
                }
                if (!double.IsFinite(time) || !series.Add(time, values))
                {
                    throw new FormatException("invalid or out-of-order timestamp at data row " + lines);
                }
            }
            while (xml.Read())
            {
                if (xml.NodeType != XmlNodeType.Element || xml.Depth != 1 || xml.LocalName != "metadata") continue;
                string id = xml.GetAttribute("id");
                if (id != "bwtest-data" && id != "bwtest-streams" && id != "bwtest-layers") continue;
                if (!seen.Add(id) || xml.IsEmptyElement) throw new InvalidDataException("Invalid " + id + " metadata");
                value.Clear();
                bool rows = id == "bwtest-data";
                while (xml.Read() && xml.NodeType != XmlNodeType.EndElement)
                {
                    if (xml.NodeType != XmlNodeType.CDATA && xml.NodeType != XmlNodeType.Text)
                        throw new InvalidDataException("Unexpected markup in " + id);
                    int count;
                    while ((count = xml.ReadValueChunk(chunk, 0, chunk.Length)) > 0)
                    {
                        if (!rows)
                        {
                            remaining -= count * 16L;
                            if (remaining < 0) throw new InvalidDataException("Plot metadata exceeds the resume memory budget");
                            value.Append(chunk, 0, count);
                            continue;
                        }
                        int start = 0;
                        while (start < count)
                        {
                            int end = Array.IndexOf(chunk, '\n', start, count - start);
                            value.Append(chunk, start, (end < 0 ? count : end) - start);
                            if (value.Length > 16384) throw new InvalidDataException("Plot row too long");
                            if (end < 0) break;
                            ReadRow(value.ToString().TrimEnd('\r'));
                            value.Clear();
                            start = end + 1;
                        }
                    }
                }
                if (rows && value.Length > 0) ReadRow(value.ToString().TrimEnd('\r'));
                else if (id == "bwtest-streams") result.Streams = value.ToString();
                else if (id == "bwtest-layers") result.Layers = value.ToString();
            }
            if (!seen.Contains("bwtest-data")) throw new InvalidDataException("This isn't a bandwidth test plot");
            if (lines < 2 || result.Streams == null || result.Layers == null)
                throw new InvalidDataException("Missing bandwidth test plot metadata");
            return result;
        }

        public PlotSegment[] Reduce(int lo, int mid, int hi, double gapSeconds, double t0, double t1, int columns)
        {
            var segments = new List<PlotSegment>();
            var st = new List<double>();
            var sl = new List<double>();
            var sm = new List<double>();
            var sh = new List<double>();
            double span = Math.Max(t1 - t0, 1e-9);
            int column = int.MinValue;
            double sumT = 0, sumMid = 0, minLo = 0, maxHi = 0;
            int count = 0;
            double previous = double.NaN;

            void FlushColumn()
            {
                if (count == 0) { return; }
                st.Add(sumT / count);
                sm.Add(sumMid / count);
                sl.Add(minLo);
                sh.Add(maxHi);
                count = 0;
                sumT = 0;
                sumMid = 0;
            }

            void FlushSegment()
            {
                FlushColumn();
                if (st.Count > 0)
                {
                    segments.Add(new PlotSegment { T = st.ToArray(), Lo = sl.ToArray(), Mid = sm.ToArray(), Hi = sh.ToArray() });
                }
                st.Clear();
                sl.Clear();
                sm.Clear();
                sh.Clear();
                column = int.MinValue;
            }

            var cl = _columns[lo];
            var cm = _columns[mid];
            var ch = _columns[hi];
            for (int r = 0; r < _t.Count; r++)
            {
                double t = _t[r];
                double m = cm[r];
                if (double.IsNaN(m))
                {
                    FlushSegment();
                    previous = double.NaN;
                    continue;
                }
                if (!double.IsNaN(previous) && t - previous > gapSeconds) { FlushSegment(); }
                previous = t;
                int c = (int)Math.Floor((t - t0) / span * columns);
                if (c != column)
                {
                    FlushColumn();
                    column = c;
                }
                double l = double.IsNaN(cl[r]) ? m : cl[r];
                double h = double.IsNaN(ch[r]) ? m : ch[r];
                if (count == 0)
                {
                    minLo = l;
                    maxHi = h;
                }
                else
                {
                    minLo = Math.Min(minLo, l);
                    maxHi = Math.Max(maxHi, h);
                }
                sumT += t;
                sumMid += m;
                count++;
            }
            FlushSegment();
            return segments.ToArray();
        }
    }
}
'@

$script:BandwidthTestEngine = $null

$script:BandwidthTestProtocolVersion = 2

$script:BandwidthTestTickSeconds = 0.1

$script:BandwidthTestProbeSize = 64

$script:BandwidthTestMaximumProbeRate = 1000.0

$script:BandwidthTestStatsInterval = 0.75

$script:BandwidthTestStatsUrgentInterval = 0.2

$script:BandwidthTestBackupStatsInterval = 2.2

$script:BandwidthTestInFlightSeconds = 0.1

$script:BandwidthTestJitterFreshUs = 5000000

$script:BandwidthTestReportFreshSeconds = 5.0

$script:BandwidthTestStabilitySeconds = 30.0

$script:BandwidthTestDataIdleMilliseconds = 30000
$script:BandwidthTestReverseBatchSize = 4
$script:BandwidthTestReverseDialSeconds = 8.0
$script:BandwidthTestReverseRequestSeconds = 10.0

$script:BandwidthTestMaxControlChannels = 128

$script:BandwidthTestMaxPendingConnections = 128

$script:BandwidthTestTotalName = 'Total'

$script:BandwidthTestMulticastToken = [uint64]0x4D43415354425754

$script:BandwidthTestInvariant = [System.Globalization.CultureInfo]::InvariantCulture

$script:BandwidthTestPlotColumns = @(
    'InMin', 'InAvg', 'InMax', 'OutMin', 'OutAvg', 'OutMax',
    'InLossMin', 'InLossAvg', 'InLossMax', 'OutLossMin', 'OutLossAvg', 'OutLossMax',
    'RttMsMin', 'RttMsAvg', 'RttMsMax', 'InJitterMs', 'OutJitterMs',
    'InGoodputMin', 'InGoodputAvg', 'InGoodputMax', 'OutGoodputMin', 'OutGoodputAvg', 'OutGoodputMax'
)

$script:BandwidthTestCsvHeader = 'Time,IntervalSeconds,Peer,InBpsMin,InBpsAvg,InBpsMax,OutBpsMin,OutBpsAvg,OutBpsMax,InLossPctMin,InLossPctAvg,InLossPctMax,OutLossPctMin,OutLossPctAvg,OutLossPctMax,InPackets,InLost,OutPackets,OutLost,Streams,RttMsMin,RttMsAvg,RttMsMax,InJitterMs,OutJitterMs,StreamState,InLayer,OutLayer'

function Initialize-BandwidthTestEngine {

    if ($script:BandwidthTestEngine) {
        return $script:BandwidthTestEngine
    }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $digest = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($script:BandwidthTestEngineSource))
    } finally {
        $sha.Dispose()
    }
    $namespace = 'NetworkTools.BandwidthTest.E' + ([BitConverter]::ToString($digest, 0, 6) -replace '-', '')
    if (-not ("$namespace.Wire" -as [type])) {
        $source = $script:BandwidthTestEngineSource.Replace('namespace NetworkTools.BandwidthTest', "namespace $namespace")
        try {
            $referenceDir = Join-Path $PSHOME 'ref'
            $missingReferences = @(foreach ($assembly in 'Microsoft.Win32.Registry.dll', 'System.Security.Principal.Windows.dll') {
                if (![IO.File]::Exists((Join-Path $referenceDir $assembly))) { Join-Path $PSHOME $assembly }
            })
            $compiler = @{}
            if ($missingReferences.Count) {
                $compiler.ReferencedAssemblies = [IO.Directory]::GetFiles($referenceDir, '*.dll') + $missingReferences
            }
            Add-Type -TypeDefinition $source -Language CSharp -ErrorAction Stop @compiler
        } catch {

            if (-not ("$namespace.Wire" -as [type])) {
                throw
            }
        }
    }
    $engine = @{}
    foreach ($name in 'Wire', 'BandwidthInteropSettings', 'BandwidthInteropSession', 'LineReader', 'Counter', 'RateLimiter', 'TcpPump', 'TcpSink', 'ControlChannel', 'UdpSender', 'UdpSendWindow', 'RxStream', 'UdpReceiver', 'OutputFile', 'CsvFile', 'PlotSeries', 'TransportMeter', 'PacketObservation') {
        $engine[$name] = "$namespace.$name" -as [type]
    }
    $script:BandwidthTestEngine = $engine
    return $engine
}

function ConvertFrom-BandwidthTestRate {

    param ([Parameter(Mandatory = $true)] $Value, [string]$Name = 'Bandwidth')

    if ($Value -is [string]) {
        $text = $Value.Trim()
        if ($text -cmatch 'B') {
            throw "$Name '$Value' looks like bytes. Rates are in bits per second: use 100M or 100Mbps."
        }
        if ($text -notmatch '^(?<n>[0-9]*\.?[0-9]+(?:e[+-]?[0-9]+)?)\s*(?<p>[kmgt]?)(?:b|bps|bit/s)?$') {
            throw "$Name '$Value' isn't a rate. Use a number of bits per second, or 500k, 100M, 1.5G."
        }
        $multiplier = @{ '' = 1.0; 'k' = 1e3; 'm' = 1e6; 'g' = 1e9; 't' = 1e12 }[$Matches['p'].ToLowerInvariant()]
        $bps = [double]::Parse($Matches['n'], $script:BandwidthTestInvariant) * $multiplier
    } else {
        $bps = [double]$Value
    }
    if (-not ($bps -gt 0) -or [double]::IsInfinity($bps)) {
        throw "$Name must be greater than zero."
    }
    return $bps
}

function ConvertTo-BandwidthTestEndpoint {

    param ([string]$Spec, [int]$DefaultPort)

    $text = "$Spec".Trim()
    $hostPart = $text
    $portText = ''
    if ($text -match '^\[(?<h>[^\]]+)\](?::(?<p>\d+))?$') {
        $hostPart = $Matches['h']
        $portText = $Matches['p']
    } elseif ($text -match '^(?<h>[^:]+):(?<p>\d+)$') {
        $hostPart = $Matches['h']
        $portText = $Matches['p']
    }
    $portNumber = [long]$DefaultPort
    if ($portText) {
        $portNumber = if ($portText.Length -le 5) { [long]$portText } else { 0 }
    }
    if (-not $hostPart -or $portNumber -lt 1 -or $portNumber -gt 65535) {
        throw "'$Spec' isn't a valid host, host:port or [IPv6]:port."
    }
    [PSCustomObject]@{ Spec = $text; Host = $hostPart; Port = [int]$portNumber }
}

function Get-BandwidthTestAddressText {
    param ([System.Net.IPAddress]$Address)

    if ($Address.IsIPv4MappedToIPv6) {
        $Address = $Address.MapToIPv4()
    }
    return $Address.ToString()
}

function Resolve-BandwidthTestAddress {
    param ([string]$HostName, [System.Net.IPAddress]$LocalAddress)

    $parsed = $null
    if ([System.Net.IPAddress]::TryParse($HostName, [ref]$parsed)) {
        $addresses = @($parsed)
    } else {
        try {
            $addresses = @([System.Net.Dns]::GetHostAddresses($HostName))
        } catch {
            $reason = if ($_.Exception.InnerException) { $_.Exception.InnerException.Message } else { $_.Exception.Message }
            throw "Can't resolve '$HostName': $reason"
        }
    }
    if ($LocalAddress) {
        $addresses = @(foreach ($address in $addresses) {
            if ($address.IsIPv4MappedToIPv6) { $address.MapToIPv4() } else { $address }
        })
        $addresses = @($addresses.Where({ $_.AddressFamily -eq $LocalAddress.AddressFamily }))
        if ($addresses.Count -eq 0) { throw "'$HostName' has no address in the address family of -LocalAddress '$LocalAddress'." }
    }
    $addresses = @($addresses | Sort-Object { if ($_.AddressFamily -eq 'InterNetwork') { 0 } else { 1 } })
    if ($addresses.Count -eq 0) {
        throw "'$HostName' has no addresses."
    }
    return , $addresses
}

function Format-BandwidthTestInterval {
    param ([double]$Seconds)

    return $Seconds.ToString('R', $script:BandwidthTestInvariant) + 's'
}

function Format-BandwidthTestElapsed {
    param ([TimeSpan]$Span)

    if ($Span.TotalDays -ge 1) {
        return ('{0}d {1:hh\:mm\:ss}' -f [int][Math]::Floor($Span.TotalDays), $Span)
    }
    return ('{0:hh\:mm\:ss}' -f $Span)
}

function New-BandwidthTestSample {
    param (
        [double]$Dt,
        [double]$InBytes = 0,
        $OutBytes = 0,
        [decimal]$InExpected = 0,
        [decimal]$InReceived = 0,
        $OutExpected = $null,
        $OutReceived = $null,
        [switch]$InLossUnknown,
        [int]$Streams = 0,
        $Timing,
        [string]$StreamState,
        $InGoodput,
        $OutGoodput
    )

    @{
        Dt          = $Dt
        InBytes     = $InBytes
        OutBytes    = $OutBytes
        InExpected  = $InExpected
        InReceived  = $InReceived
        InLossKnown = -not $InLossUnknown
        OutExpected = $OutExpected
        OutReceived = $OutReceived
        Streams     = $Streams
        StreamState = $StreamState
        Timing      = $Timing
        InGoodput   = $InGoodput
        OutGoodput  = $OutGoodput
    }
}

function Merge-BandwidthTestLayer {
    param ([string]$Previous, [string]$Current)
    if (-not $Previous) { return $Current }
    if (-not $Current -or $Current -eq $Previous) { return $Previous }
    return ((($Previous -split ' / ') + ($Current -split ' / ') | Sort-Object -Unique) -join ' / ')
}

function New-BandwidthTestAggregator {
    param ([double]$Interval)

    @{ Interval = $Interval; Buckets = @{} }
}

function Update-BandwidthTestRange {

    param ($Bucket, [string]$Field, [double]$Value)

    $minName = "${Field}Min"
    $maxName = "${Field}Max"
    if ($null -eq $Bucket[$minName]) {
        $Bucket[$minName] = $Value
        $Bucket[$maxName] = $Value
        return
    }
    if ($Value -lt $Bucket[$minName]) { $Bucket[$minName] = $Value }
    if ($Value -gt $Bucket[$maxName]) { $Bucket[$maxName] = $Value }
}

function Get-BandwidthTestLossPercent {
    param ($Expected, $Received)

    if ($null -eq $Expected -or $null -eq $Received -or $Expected -le 0) {
        return $null
    }
    return [double]([Math]::Max([decimal]0, [decimal]$Expected - [decimal]$Received) / [decimal]$Expected * 100)
}

function ConvertTo-BandwidthTestSummaryCount {
    param ([decimal]$Count)

    if ($Count -le [long]::MaxValue) { return [long]$Count }
    return $Count
}

function Add-BandwidthTestTiming {
    param ($Target, $Timing, [double]$Seconds)

    if (-not $Timing) { return }
    if ($Timing.RttCount -gt 0) {
        $Target.RttCount += $Timing.RttCount
        $Target.RttSumMs += $Timing.RttSumMs
        if ($null -eq $Target.RttMsMin -or $Timing.RttMsMin -lt $Target.RttMsMin) { $Target.RttMsMin = $Timing.RttMsMin }
        if ($null -eq $Target.RttMsMax -or $Timing.RttMsMax -gt $Target.RttMsMax) { $Target.RttMsMax = $Timing.RttMsMax }
    }
    foreach ($direction in 'In', 'Out') {
        $jitter = $Timing["${direction}JitterMs"]
        if ($null -ne $jitter) {
            $Target["${direction}JitterSum"] += $jitter * $Seconds
            $Target["${direction}JitterSeconds"] += $Seconds
        }
    }
    if ($null -ne $Timing.ClockDriftPpm) { $Target.ClockDriftPpm = $Timing.ClockDriftPpm }
}

function Get-BandwidthTestJitterAverage {
    param ($Timing, [string]$Direction)

    $seconds = $Timing["${Direction}JitterSeconds"]
    if ($seconds -gt 0) { return $Timing["${Direction}JitterSum"] / $seconds }
    return $null
}

function Complete-BandwidthTestBucket {
    param ($Bucket, [double]$Interval, [string]$Entity)

    $seconds = [double]$Bucket.Seconds
    [PSCustomObject]@{
        Time       = [Math]::Round($Bucket.Index * $Interval, 6)
        SampleStart = $Bucket.SampleStart
        Interval   = $Interval
        Entity     = $Entity
        Seconds    = $seconds
        InLayer    = $Bucket.InLayer
        OutLayer   = $Bucket.OutLayer
        InMin      = $Bucket.InMin
        InAvg      = $Bucket.InBytes * 8.0 / $seconds
        InMax      = $Bucket.InMax
        OutMin     = $Bucket.OutMin
        OutAvg     = if ($Bucket.OutKnown) { $Bucket.OutBytes * 8.0 / $seconds } else { $null }
        OutMax     = $Bucket.OutMax
        InLossMin  = $Bucket.InLossMin
        InLossAvg  = if ($Bucket.InLossKnown) { Get-BandwidthTestLossPercent $Bucket.InExpected $Bucket.InReceived } else { $null }
        InLossMax  = $Bucket.InLossMax
        OutLossMin = $Bucket.OutLossMin
        OutLossAvg = if ($Bucket.OutLossKnown) { Get-BandwidthTestLossPercent $Bucket.OutExpected $Bucket.OutReceived } else { $null }
        OutLossMax = $Bucket.OutLossMax
        RttMsMin   = $Bucket.Timing.RttMsMin
        RttMsAvg   = if ($Bucket.Timing.RttCount -gt 0) { $Bucket.Timing.RttSumMs / $Bucket.Timing.RttCount } else { $null }
        RttMsMax   = $Bucket.Timing.RttMsMax
        InJitterMs = Get-BandwidthTestJitterAverage $Bucket.Timing In
        OutJitterMs = Get-BandwidthTestJitterAverage $Bucket.Timing Out
        InPackets  = if ($Bucket.InLossKnown) { $Bucket.InExpected } else { $null }
        InLost     = if ($Bucket.InLossKnown) { [Math]::Max([decimal]0, $Bucket.InExpected - $Bucket.InReceived) } else { $null }
        OutPackets = if ($Bucket.OutLossKnown) { $Bucket.OutExpected } else { $null }
        OutLost    = if ($Bucket.OutLossKnown) { [Math]::Max([decimal]0, $Bucket.OutExpected - $Bucket.OutReceived) } else { $null }
        Streams    = $Bucket.Streams
        StreamState = $Bucket.StreamState
        InGoodputMin = $Bucket.InGoodputMin
        InGoodputAvg = if ($Bucket.InGoodputSeconds -gt 0) { $Bucket.InGoodputBits / $Bucket.InGoodputSeconds } else { $null }
        InGoodputMax = $Bucket.InGoodputMax
        OutGoodputMin = $Bucket.OutGoodputMin
        OutGoodputAvg = if ($Bucket.OutGoodputSeconds -gt 0) { $Bucket.OutGoodputBits / $Bucket.OutGoodputSeconds } else { $null }
        OutGoodputMax = $Bucket.OutGoodputMax
    }
}

function Add-BandwidthTestSample {

    param ($Aggregator, [string]$Entity, [double]$Time, $Sample)

    $rows = [System.Collections.Generic.List[object]]::new()
    if (-not ($Sample.Dt -gt 0)) {
        return , $rows.ToArray()
    }
    $index = [long][Math]::Floor($Time / $Aggregator.Interval + 1e-9)
    $bucket = $Aggregator.Buckets[$Entity]
    if ($bucket -and $bucket.Index -ne $index) {
        $rows.Add((Complete-BandwidthTestBucket -Bucket $bucket -Interval $Aggregator.Interval -Entity $Entity))
        $bucket = $null
    }
    if (-not $bucket) {
        $bucket = @{
            Index = $index; SampleStart = $Time; Seconds = 0.0; Streams = 0
            InBytes = 0.0; OutBytes = 0.0; OutKnown = $false
            InExpected = [decimal]0; InReceived = [decimal]0; OutExpected = [decimal]0; OutReceived = [decimal]0; InLossKnown = $false; OutLossKnown = $false
            InMin = $null; InMax = $null; OutMin = $null; OutMax = $null
            InLossMin = $null; InLossMax = $null; OutLossMin = $null; OutLossMax = $null
            Timing = @{}
        }
        $Aggregator.Buckets[$Entity] = $bucket
    }

    $bucket.InLayer = Merge-BandwidthTestLayer $bucket.InLayer $Sample.InLayer
    $bucket.OutLayer = Merge-BandwidthTestLayer $bucket.OutLayer $Sample.OutLayer
    $bucket.Seconds += $Sample.Dt
    foreach ($field in 'InGoodput', 'OutGoodput') {
        $measurement = $Sample[$field]
        if ($measurement) {
            $bucket["${field}Seconds"] += $measurement.Seconds
            $bucket["${field}Bits"] += $measurement.Rate * $measurement.Seconds
            Update-BandwidthTestRange $bucket $field $measurement.Rate
        }
    }
    Add-BandwidthTestTiming $bucket.Timing $Sample.Timing $Sample.Dt
    $bucket.Streams = [Math]::Max($bucket.Streams, [int]$Sample.Streams)
    if ($Sample.StreamState -and $bucket.StreamState -ne 'adapting') { $bucket.StreamState = $Sample.StreamState }
    $bucket.InBytes += $Sample.InBytes
    Update-BandwidthTestRange $bucket 'In' ($Sample.InBytes * 8.0 / $Sample.Dt)
    if ($null -ne $Sample.OutBytes) {
        $bucket.OutKnown = $true
        $bucket.OutBytes += $Sample.OutBytes
        Update-BandwidthTestRange $bucket 'Out' ($Sample.OutBytes * 8.0 / $Sample.Dt)
    }
    if ($Sample.InLossKnown -ne $false) {
        $bucket.InLossKnown = $true
        $bucket.InExpected += $Sample.InExpected
        $bucket.InReceived += $Sample.InReceived
        if ($Sample.InExpected -gt 0) {
            Update-BandwidthTestRange $bucket 'InLoss' (Get-BandwidthTestLossPercent $Sample.InExpected $Sample.InReceived)
        }
    }
    if ($null -ne $Sample.OutExpected) {
        $bucket.OutLossKnown = $true
        $bucket.OutExpected += $Sample.OutExpected
        $bucket.OutReceived += $Sample.OutReceived
        if ($Sample.OutExpected -gt 0) {
            Update-BandwidthTestRange $bucket 'OutLoss' (Get-BandwidthTestLossPercent $Sample.OutExpected $Sample.OutReceived)
        }
    }
    return , $rows.ToArray()
}

function Complete-BandwidthTestAggregator {

    param ($Aggregator)

    $rows = foreach ($entry in @($Aggregator.Buckets.GetEnumerator() | Sort-Object { $_.Value.Index })) {
        Complete-BandwidthTestBucket -Bucket $entry.Value -Interval $Aggregator.Interval -Entity $entry.Key
    }
    $Aggregator.Buckets.Clear()
    return , @($rows)
}

function New-BandwidthStreamPlan {
    param ([int]$Maximum = 128, [int]$Fixed = 0, [long]$PreviousMark = 0, [bool]$Steering = $true)

    $minimum = if ($Steering) { [Math]::Min(2, $Maximum) } else { 1 }
    $count = if ($Fixed -gt 0) { [Math]::Min($Maximum, $Fixed) } else { $minimum }
    $pinned = $Fixed -gt 0 -or -not $Steering -or $Maximum -lt 2
    @{
        Mode = if ($pinned) { 'Steady' } else { 'Adapt' }
        Phase = if ($pinned) { 'Steady' } else { 'Reference' }
        Count = $count; AcceptedCount = $count; Minimum = $minimum; Maximum = $Maximum; Fixed = $pinned
        ConfiguredMaximum = $Maximum; StreamWant = $count
        Mark = $PreviousMark + 1; Focus = 0; Ready = $false; PhaseStart = 0.0; MeasureAfter = 0.0
        CaptureChanges = [System.Collections.Generic.Queue[double]]::new(); CaptureFallback = $false
        ScoreMetric = 'Payload'; NetworkScored = $false; SteadyNetworkRate = 0.0; SteadyRate = 0.0
        NextTrial = 0.0; Backoff = 20; VerifiedSteady = $false
    }
}

function Get-BandwidthStreamTolerance {
    param ([double]$Rate)

    return [Math]::Min(5e6, 0.01 * $Rate)
}

function Get-BandwidthStreamPhaseRate {
    param ($Windows)

    $bytes = 0.0
    $elapsed = 0.0
    $flow = 0.0
    $networkBytes = 0.0
    $sinkBytes = 0.0
    $recovery = 0.0
    foreach ($window in $Windows) {
        $bytes += $window.Bytes
        $flow += $window.FlowBytes
        $elapsed += $window.Elapsed
        $networkBytes += $window.NetworkBytes
        $sinkBytes += $window.SinkBytes
        $recovery += $window.ScoreRecovery
    }
    return @{ Rate = 8 * $bytes / $elapsed; Flow = 8 * $flow / $elapsed; Elapsed = $elapsed
        NetworkRate = 8 * $networkBytes / $elapsed; SinkRate = 8 * $sinkBytes / $elapsed; Recovery = $recovery / $elapsed }
}

function Get-BandwidthStreamLossRange {
    param ([double]$Lost, [double]$Packets)

    $z = 1.96
    $p = $Lost / $Packets
    $center = $Lost + $z * $z / 2
    $spread = $z * [Math]::Sqrt($Lost * (1 - $p) + $z * $z / 4)
    $denominator = $Packets + $z * $z
    return @{ Low = [Math]::Max(0.0, ($center - $spread) / $denominator)
        High = [Math]::Min(1.0, ($center + $spread) / $denominator) }
}

function Update-BandwidthEstimatePaths {
    param ($Peer, [double]$Now)

    $plan = $Peer.Plan
    if ($plan.Fixed -or $Now -lt $plan.EstimateNextPath) { return }
    $plan.EstimateNextPath = $Now + 0.18

    $flows = @($Peer.Pumps | Where-Object State -EQ 'Up')
    if ($flows.Count -ne $plan.Count -or $flows.Count -lt 2) {
        $plan.EstimatePaths = @{}
        $plan.EstimatePathCursor = 0
        return
    }
    if ($null -eq $plan.EstimatePaths) { $plan.EstimatePaths = @{} }
    $paths = $plan.EstimatePaths
    if ($paths.Count) {
        $active = @{}
        foreach ($flow in $flows) { $active[$flow.Id] = $true }
        foreach ($id in @($paths.Keys)) {
            if (-not $active.ContainsKey($id)) { $paths.Remove($id) }
        }
    }

    $start = [int]$plan.EstimatePathCursor % $flows.Count
    $budget = [Math]::Min($flows.Count, [Math]::Max(8, [int][Math]::Ceiling($flows.Count / 8.0)))
    for ($i = 0; $i -lt $budget; $i++) {
        $flow = $flows[($start + $i) % $flows.Count]
        $sample = $flow.ReadPath()
        if (-not $sample -or $sample.RttSeconds -le 0 -or $sample.ReceiveWindowBytes -le 0 -or
            $sample.CongestionBytes -le 0 -or $sample.Mss -le 0) {
            $paths.Remove($flow.Id)
            continue
        }
        $prior = $paths[$flow.Id]
        $window = $sample.EffectiveWindowBytes
        $rtt = $sample.RttSeconds
        $windowLimit = $window
        $loadedRtt = $rtt
        $measured = $prior -and $Now - $prior.Time -le 2.5 -and $sample.RetransmittedBytes -ge $prior.Counter
        if ($measured) {
            $windowLimit = [Math]::Min($window, $prior.LatestWindow)
            $loadedRtt = [Math]::Max($rtt, $prior.LatestRtt)
        }
        $paths[$flow.Id] = @{
            Time = $Now; Rtt = $loadedRtt; BaseRtt = $sample.MinimumRttSeconds; Window = $windowLimit; Mss = $sample.Mss
            Recovery = $sample.InRecovery -or $prior.LatestRecovery
            Retransmitted = if ($measured) { $sample.RetransmittedBytes - $prior.Counter }
            LatestWindow = $window; LatestRtt = $rtt; LatestRecovery = $sample.InRecovery
            Counter = $sample.RetransmittedBytes; Pump = $flow
        }
    }
    $plan.EstimatePathCursor = ($start + $budget) % $flows.Count
}

function Update-BandwidthEstimateLoss {
    param ($Plan, [double]$Now, $ProbeReport)

    $reportTime = $ProbeReport.Time
    if ($null -eq $reportTime -or $reportTime -lt 0 -or $reportTime -gt $Now -or $Now - $reportTime -gt 2.5 -or
        $null -eq $ProbeReport.Expected -or $null -eq $ProbeReport.Received -or
        $ProbeReport.Expected -lt 0 -or $ProbeReport.Received -lt 0) {
        $Plan.EstimateLoss = $null
        return
    }
    if ($null -eq $Plan.EstimateLoss) {
        $Plan.EstimateLoss = [System.Collections.Generic.List[object]]::new()
    }
    $history = $Plan.EstimateLoss
    if ($history.Count) {
        $last = $history[-1]
        $age = $reportTime - $last.Time
        if ($age -lt 0 -or $age -gt 2.5 -or
            $ProbeReport.Expected -lt $last.Expected -or $ProbeReport.Received -lt $last.Received) {
            $history.Clear()
        } elseif ($age -lt 0.5) { return }
    }
    $history.Add(@{ Time = $reportTime; Expected = $ProbeReport.Expected; Received = $ProbeReport.Received })
    while ($reportTime - $history[0].Time -gt 12) { $history.RemoveAt(0) }
}

function Get-BandwidthEstimateHeadroom {
    param ($Plan, [double]$Now, [double]$Target, $Observed, [int]$ShedFlow)

    $estimate = @{
        Ready = $false; RecommendedCount = $null
        CanShed = $false; Reason = 'RateUnavailable'; ShedFlow = $ShedFlow
        TargetPayload = $null; Capacity = $null; WindowRate = $null; LossRate = $null
        AggregateCapacity = $null; ForecastCapacity = $null; WeakestFlowRate = $null
        Packets = $null; Lost = $null; LossUpper = $null; TcpLoss = $false; UncreditedFlows = 0
    }
    $payload = [double]$Observed.Rate
    $reference = if ($Observed.NetworkRate -gt 0) { [double]$Observed.NetworkRate }
        elseif ($Observed.SinkRate -gt 0) { [double]$Observed.SinkRate } else { $payload }
    if ($Target -le 0 -or $payload -le 0 -or $reference -lt $payload -or
        -not [double]::IsFinite($Target) -or -not [double]::IsFinite($reference)) { return $estimate }
    $estimate.TargetPayload = [Math]::Max($payload, $Target * ($payload / $reference))

    $estimate.Reason = 'ProbeSampleUnavailable'
    $history = $Plan.EstimateLoss
    if ($history.Count -lt 3 -or $history[-1].Time -gt $Now -or $Now - $history[-1].Time -gt 2.5 -or
        $history[-1].Time - $history[0].Time -lt 4) { return $estimate }
    $packets = $history[-1].Expected - $history[0].Expected
    $lost = $packets - ($history[-1].Received - $history[0].Received)
    if ($packets -lt 128 -or $lost -lt 0 -or $lost -gt $packets) { return $estimate }
    $estimate.Packets = $packets
    $estimate.Lost = $lost
    $lossRange = Get-BandwidthStreamLossRange $lost $packets
    $estimate.LossLower = $lossRange.Low
    $lossUpper = $lossRange.High
    $estimate.LossUpper = $lossUpper

    $estimate.Reason = 'PathSampleUnavailable'
    $paths = $Plan.EstimatePaths
    if ($Plan.Count -lt 2 -or $paths.Count -ne $Plan.Count -or -not $paths.ContainsKey($ShedFlow)) { return $estimate }
    $capacity = $windowCapacity = $lossCapacity = $aggregateCapacity = 0.0
    $weakestFlowRate = [double]::PositiveInfinity
    $renoSegments = 1.22 / [Math]::Sqrt($lossUpper)
    foreach ($id in $paths.Keys) {
        $flow = $paths[$id]
        if ($flow.Time -gt $Now -or $Now - $flow.Time -gt 2.5 -or $flow.Rtt -le 0 -or
            $flow.Window -le 0 -or $flow.Mss -le 0 -or $null -eq $flow.Retransmitted -or
            $flow.Retransmitted -lt 0 -or ($flow.Pump -and $flow.Pump.State -ne 'Up')) { return $estimate }
        if ($flow.Recovery -or $flow.Retransmitted -gt 0) { $estimate.TcpLoss = $true }
        $windowRate = 8.0 * $flow.Window / $flow.Rtt
        $cubicSegments = 1.05 * [Math]::Pow($flow.Rtt / $lossUpper, 0.75)
        $lossRate = 8.0 * $flow.Mss * [Math]::Max($renoSegments, $cubicSegments) / $flow.Rtt
        $flowCapacity = [Math]::Min($windowRate, $lossRate)
        $aggregateCapacity += $flowCapacity
        $weakestFlowRate = [Math]::Min($weakestFlowRate, $flowCapacity)
        if ($id -eq $ShedFlow) { continue }

        if ($flow.Recovery -or $flow.Retransmitted -gt 0) {
            $estimate.UncreditedFlows++
            continue
        }
        $windowCapacity += $windowRate
        $lossCapacity += $lossRate
        $capacity += $flowCapacity
    }
    $estimate.WindowRate = $windowCapacity
    $estimate.LossRate = $lossCapacity
    $estimate.Capacity = $capacity
    $estimate.AggregateCapacity = $aggregateCapacity
    $estimate.WeakestFlowRate = $weakestFlowRate

    $forecast = [Math]::Max($payload, $aggregateCapacity)
    $estimate.ForecastCapacity = $forecast
    $estimate.Ready = $true
    $estimate.RecommendedCount = $Plan.Count

    $required = $estimate.TargetPayload + $estimate.TargetPayload / 10.0
    $estimate.CanShed = $Plan.Count -gt 2 -and $capacity -ge $required
    if ($estimate.CanShed) {
        $estimate.RecommendedCount = $Plan.Count - 1
        $estimate.Reason = 'ShedTrialWarranted'
    } elseif ($estimate.TargetPayload - $forecast -gt (Get-BandwidthStreamTolerance $estimate.TargetPayload) -and
        $Plan.Count -lt ($Plan.ConfiguredMaximum ?? $Plan.Maximum)) {

        $additional = [Math]::Ceiling(($estimate.TargetPayload - $forecast) / $weakestFlowRate)
        $estimate.RecommendedCount = [int][Math]::Min([double]($Plan.ConfiguredMaximum ?? $Plan.Maximum), $Plan.Count + $additional)
        $estimate.Reason = 'LargerTrialWarranted'
    } elseif ($estimate.UncreditedFlows -gt 0 -and $Plan.Count -gt 2) {
        $estimate.Reason = 'RecentTcpLoss'
    } else {
        $estimate.Reason = 'KeepCurrentCount'
    }
    return $estimate
}

function Set-BandwidthEstimatePhase {
    param ($Plan, [double]$Now, [string]$Phase, [int]$Count)

    $Plan.Count = $Count
    $Plan.Mode = if ($Phase -in 'Steady', 'EstimateShed', 'EstimateRestore') { 'Steady' } else { 'Adapt' }
    $Plan.VerifiedSteady = $false
    $Plan.Estimate.Blocks.Clear()
    $Plan.Estimate.Sample = $Plan.Estimate.Origin = $null
    $Plan.Estimate.WarmBlocks = if ($Phase -in 'EstimateObserve', 'EstimateAdd') { 2 } else { 0 }
    $Plan.CalibrationRate = 0.0
    $Plan.Estimate.CalibrationSettle = $false
    $Plan.Estimate.Restricted = $null
    $Plan.Estimate.WarmFirst = 0.0
    $Plan.Estimate.DeficitGroups = 0
    $Plan.Estimate.LastSampleAt = $Now
    $Plan.Phase = $Phase
    $Plan.Mark++
    $Plan.PhaseStart = $Now
    $Plan.Ready = $false
    $Plan.MeasureAfter = $Now + 2.0
}

function Get-BandwidthEstimateBlock {
    param ($Plan, [double]$Now, $Measurement, $RttMs)

    $estimate = $Plan.Estimate
    if (-not $Measurement -or $Measurement.Mark -ne $Plan.Mark) { return }

    $initialPayload = $Plan.Phase -eq 'EstimateObserve' -and -not $Measurement.NetworkMetric -and
        (-not $estimate.Metric -or $estimate.Metric -eq 'Payload')
    $captured = -not ($Plan.CaptureFallback -or $initialPayload)
    if ($Measurement.Streams -ne $Plan.Count -or $Measurement.Focus -ne $Plan.Focus -or
        ($captured -and $Measurement.NetworkMetric -cnotmatch '^(IP|Link)/[1-9][0-9]*$') -or $null -eq $Measurement.Epoch) {
        $estimate.Interrupted = [bool]$estimate.Sample
        return
    }
    $metric = if ($captured) { $Measurement.NetworkMetric } else { 'Payload' }
    if (-not [double]::IsFinite($Measurement.Time) -or $Measurement.Time -lt 0 -or
        $Measurement.Bytes -lt 0 -or $Measurement.Flow -lt 0 -or
        ($captured -and ($Measurement.SinkBytes -lt 0 -or $Measurement.NetworkBytes -lt $Measurement.SinkBytes))) {
        $estimate.Interrupted = $true
        return
    }
    if ($estimate.Metric -and $metric -cne $estimate.Metric) {
        $estimate.Interrupted = $true
        return
    }
    $estimate.Metric = $Plan.ScoreMetric = $metric
    $previous = $estimate.Sample
    if ($previous) {
        if ($Measurement.Epoch -ne $previous.Epoch -or $Measurement.Time -lt $previous.Time -or
            $Measurement.Time - $previous.Time -gt 5.0 -or
            $Measurement.Bytes -lt $previous.Bytes -or $Measurement.Flow -lt $previous.Flow -or
            ($captured -and ($Measurement.SinkBytes -lt $previous.SinkBytes -or $Measurement.NetworkBytes -lt $previous.NetworkBytes))) {
            $estimate.Interrupted = $true
            return
        }
        if ($Measurement.Time -eq $previous.Time) { return }
    }
    $estimate.Sample = $Measurement
    $estimate.LastSampleAt = $Now
    if (-not $estimate.Origin) { $estimate.Origin = $Measurement; return }
    $origin = $estimate.Origin
    $elapsed = $Measurement.Time - $origin.Time
    $duration = if ($estimate.WarmBlocks -gt 0) { 1.0 } else { 4.0 }
    if ($elapsed -lt $duration) { return }
    $estimate.Origin = $Measurement
    $bytes = $Measurement.Bytes - $origin.Bytes
    $network = if ($captured) { $Measurement.NetworkBytes - $origin.NetworkBytes }
    $sink = if ($captured) { $Measurement.SinkBytes - $origin.SinkBytes }
    $flow = $Measurement.Flow - $origin.Flow
    $scoreBytes = if ($captured) { $network } else { $bytes }
    if ($bytes -le 0 -or ($captured -and ($sink -lt 0.90 * $bytes -or $network -lt $sink)) -or
        $scoreBytes -gt 1e12 * $elapsed) {
        $estimate.Interrupted = $true
        return
    }
    if ($flow -eq 0 -and $estimate.WarmBlocks -eq 0) {
        $estimate.FocusStalled = $true
        return
    }
    if ($estimate.WarmBlocks -gt 0) {
        $rate = 8.0 * $scoreBytes / $elapsed
        if ($Plan.CalibrationRate -gt 0) {
            if ($estimate.CalibrationSettle) {
                $estimate.CalibrationSettle = $false
                return
            }
            $restricted = $estimate.Restricted
            $observedFlow = $flow / $elapsed
            if ($observedFlow - $Plan.CalibrationRate -gt $restricted.BeforeFlow - $observedFlow) { return }
            $restricted.High = [Math]::Max($restricted.High, 8.0 * $bytes / $elapsed)
            $restricted.FlowBytes += $flow
            $restricted.Seconds += $elapsed
            $restricted.Blocks++
            if ($restricted.Blocks -lt 4) { return }
            $Plan.CalibrationRate = 0.0
            $estimate.WarmBlocks = 0
            return
        }
        if ($estimate.WarmBlocks -eq 2) {
            $estimate.WarmFirst = $rate
        } else {
            $hint = [Math]::Min($rate, $estimate.WarmFirst)
            if ($hint -ge $estimate.StartupHint -or $Now - $estimate.HintTime -gt 90.0) {
                $estimate.StartupHint = $hint
                $estimate.HintTime = $Now
            }
        }
        if ($estimate.WarmBlocks -eq 1 -and $Plan.Phase -eq 'EstimateObserve' -and $Plan.Count -lt $Plan.ConfiguredMaximum -and $flow -gt 0) {
            $path = if ($Plan.EstimatePaths) { $Plan.EstimatePaths[$Plan.Focus] }
            $drained = Get-BandwidthEstimateDrainedRate $Plan $Now @{ ScoreRate = $rate; RttMs = $RttMs }
            $mss = if ($path.Mss -gt 0) { $path.Mss } else { 1460 }
            $resolvable = 4 * (Get-BandwidthStreamTolerance $rate) / 8 -ge $mss
            if ($resolvable -and $drained -lt $rate * (1 + 2.0 / $Plan.Count)) {
                $estimate.Restricted = @{ High = 0.0; FlowBytes = 0.0; Seconds = 0.0; Blocks = 0
                    Before = 8.0 * $bytes / $elapsed; BeforeFlow = $flow / $elapsed; Focus = $Plan.Focus }
                $Plan.CalibrationRate = 0.5 * $flow / $elapsed
                $estimate.CalibrationUntil = $Now + 12.0
                $estimate.CalibrationSettle = $true
                return
            }
        }
        $estimate.WarmBlocks--
        return
    }
    return @{
        ReceiverStart = $origin.Time; Metric = $metric; ScoreRate = 8.0 * $scoreBytes / $elapsed
        Bytes = $bytes; NetworkBytes = $network; SinkBytes = $sink; FlowBytes = $flow
        Elapsed = $elapsed; Time = $Now; RttMs = $RttMs; Rate = 8.0 * $bytes / $elapsed
        Flow = 8.0 * $flow / $elapsed; ScoreRecovery = 0.0
    }
}

function Get-BandwidthEstimateRating {
    param ($Blocks)

    $result = Get-BandwidthStreamPhaseRate $Blocks
    $result.Metric = $Blocks[0].Metric
    $result.ScoreRate = if ($result.Metric -eq 'Payload') { $result.Rate } else { $result.NetworkRate }
    $rtts = @($Blocks | ForEach-Object RttMs | Where-Object { $_ -gt 0 } | Sort-Object)
    if ($rtts.Count) {
        $result.RttMs = $rtts[[int][Math]::Floor($rtts.Count / 2)]
        $result.HighRttMs = $rtts[-1]
        $result.LowRttMs = $rtts[0]
    }
    $result.Blocks = @(foreach ($block in $Blocks) {
        @{ ReceiverStart = $block.ReceiverStart; Elapsed = $block.Elapsed; ScoreRate = $block.ScoreRate }
    })
    $rates = @($Blocks | ForEach-Object ScoreRate | Sort-Object)
    $result.Low = $rates[0]
    $result.High = $rates[-1]
    $result.Repeatable = $rates[-2]
    $result.Variation = $result.High - $result.Low
    return $result
}

function Get-BandwidthEstimateGain {
    param ($Candidate, $Reference, [switch]$Directed)

    $tolerance = Get-BandwidthStreamTolerance $Reference.ScoreRate
    $repeatableReference = if ($Directed) { $Reference.ScoreRate } else { $Reference.Repeatable }
    $payloadMargin = Get-BandwidthStreamTolerance $Reference.Rate
    $sinkMargin = if ($Candidate.Metric -ne 'Payload') { Get-BandwidthStreamTolerance $Reference.SinkRate }
    $failed = @(
        if (-not ($Candidate.ScoreRate - $Reference.ScoreRate -gt $tolerance)) { 'Mean' }
        if (-not ($Candidate.Repeatable -gt $repeatableReference + $tolerance)) { 'Repeatable' }
        if (-not ($Candidate.Rate -gt $Reference.Rate + $payloadMargin)) { 'Payload' }
        if ($null -ne $sinkMargin -and -not ($Candidate.SinkRate -gt $Reference.SinkRate + $sinkMargin)) { 'Sink' }
    )
    return @{
        Passed = $failed.Count -eq 0; Failed = $failed; Directed = [bool]$Directed
        Reference = $Reference; Candidate = $Candidate; RepeatableReference = $repeatableReference
        Tolerance = $tolerance; Margin = $tolerance; PayloadMargin = $payloadMargin; SinkMargin = $sinkMargin
    }
}

function Start-BandwidthEstimateShed {
    param ($Plan, [double]$Now, $Reference, [double]$Target, [bool]$RetestSmaller = $false)

    $count = $Plan.AcceptedCount - 1
    $Plan.Estimate.Trial = @{ Kind = 'Shed'; Count = $count; Base = $Reference; Target = $Target
        RetestSmaller = $RetestSmaller; Model = $Plan.Estimate.Model; Start = $Now; Deadline = $Now + 45.0 }
    Set-BandwidthEstimatePhase $Plan $Now 'EstimateShed' $count
}

function Complete-BandwidthEstimateTrial {
    param ($Plan, [double]$Now, [string]$Result, [string]$Reason, $Observed)

    $estimate = $Plan.Estimate
    $trial = $estimate.Trial
    $estimate.Trial = $null
    if ($Result -eq 'Rejected' -and $trial.Kind -ne 'Shed' -and $trial.Base.HighRttMs -gt 0 -and
        $Observed.LowRttMs -gt $trial.Base.HighRttMs) {
        $estimate.Drain = @{ Base = $trial.Base; Until = $Now + ($Now - $trial.Start) }
    }
    $fromCount = $Plan.AcceptedCount
    $Plan.StreamWant = $Plan.AcceptedCount
    if ($Result -eq 'Accepted') {
        $estimate.Anchor = $trial.Candidate
        $estimate.SmallerReference = if ($trial.Kind -ne 'Shed') {
            @{ Count = $Plan.AcceptedCount; Low = $trial.Base.Low; Metric = $trial.Base.Metric }
        }
        if ($trial.RetestSmaller) {
            $estimate.Yielded = $Observed
            $estimate.History.Clear()
            $estimate.StartupHint = 0.0
        }
        $estimate.MarginalRate = 0.0
        $estimate.ShedSlope = $null
        if ($trial.Kind -ne 'Shed') {
            $added = $trial.Count - $Plan.AcceptedCount
            $perFlow = $trial.Base.ScoreRate / $Plan.AcceptedCount
            $estimate.PeakPerFlow = [Math]::Max($estimate.PeakPerFlow, $trial.Base.High / $Plan.AcceptedCount)
            $gain = [Math]::Min($trial.Candidate.ScoreRate - $trial.Base.ScoreRate,
                $trial.Candidate.Repeatable - $trial.Base.Repeatable)
            $margin = Get-BandwidthStreamTolerance $trial.Base.ScoreRate
            $estimate.MarginalRate = [Math]::Max(0.0, $gain / $added)
            $earned = [Math]::Floor(($gain + $margin) / $perFlow)
            $estimate.AddStep = [int][Math]::Clamp(2.0 * [Math]::Min($added, $earned), 2.0, 8.0)
            $estimate.Refine = $trial.Count -ge $Plan.Maximum
            $estimate.ShedTarget = 0.0
            $estimate.ShedBlocked = $false
        }
        $Plan.AcceptedCount = $Plan.StreamWant = $trial.Count
        $Plan.Backoff = 20
        $Plan.NextTrial = $Now
    } else {
        $estimate.Anchor = $trial.Base
        $estimate.AddStep = 2
        $estimate.MarginalRate = 0.0
        $Plan.NextTrial = $Now + $Plan.Backoff
        $Plan.Backoff = [Math]::Min(150, 2 * $Plan.Backoff)
        if ($Result -eq 'Rejected') {
            $estimate.RejectedPath = $trial.Model
            $estimate.PathShift = $null
            if ($trial.Kind -eq 'Shed') {
                $estimate.ShedBlocked = $true
                $estimate.Refine = $false
            } else {
                $estimate.AddBlocked = $true
                if ($trial.Count -gt $fromCount -and $Observed) {
                    $estimate.ShedSlope = [Math]::Max(0.0, ($Observed.ScoreRate - $trial.Base.ScoreRate) / ($trial.Count - $fromCount))
                    $estimate.TrimAfter = $Now + 60
                }
                $estimate.Refine = $Plan.AcceptedCount -gt $Plan.Minimum
                if ($estimate.Refine) {
                    $Plan.NextTrial = $Now
                }
                if ($Observed.High -le $trial.Base.High + (Get-BandwidthStreamTolerance $trial.Base.ScoreRate)) {
                    $estimate.StartupHint = 0.0
                }
            }
        }
    }
    $Plan.LastDecision = @{
        Result = $Result; Reason = $Reason; From = $fromCount; Target = $trial.Count; Kind = $trial.Kind
        Metric = $estimate.Metric; Baseline = $trial.Base.ScoreRate; Candidate = $trial.Candidate.ScoreRate
        TargetRate = $trial.Target; Observed = $Observed.ScoreRate; CompareSeconds = $Now - $trial.Start
        Model = $trial.Model
        PredictionError = if ($Observed -and $null -ne $trial.Model.PredictedRate) { $Observed.ScoreRate - $trial.Model.PredictedRate }
    }
    if ($trial.GainChecks) { $Plan.LastDecision.GainChecks = $trial.GainChecks }
    if ($Result -eq 'Accepted' -and $trial.Kind -ne 'Shed') {
        $Plan.Phase = 'Steady'
        $Plan.Mode = 'Adapt'
        $Plan.VerifiedSteady = $false
        $Plan.NetworkScored = $Observed.Metric -ne 'Payload'
        $Plan.SteadyRate = $Observed.Rate
        $Plan.SteadyNetworkRate = $Observed.NetworkRate
        $estimate.Sustained = $Observed.ScoreRate
        $estimate.Target = [Math]::Max($estimate.Target, $Observed.Repeatable)
        $Observed.Time = $Now
        $estimate.History.Add($Observed)
        $estimate.Blocks.Clear()
        $estimate.DeficitGroups = 0
    } elseif ($trial.Kind -eq 'Shed' -and $Result -eq 'Accepted' -and $Plan.AcceptedCount -gt $Plan.Minimum) {
        $estimate.Model = @{ Ready = $true; Count = $Plan.AcceptedCount; Recommended = $Plan.AcceptedCount - 1
            Basis = 'TargetPreserved'; Observed = $Observed.ScoreRate; Target = $trial.Target
            PredictedRate = $Observed.High; LowRttMs = $Observed.LowRttMs; HighRttMs = $Observed.HighRttMs }
        Start-BandwidthEstimateShed $Plan $Now $Observed $trial.Target
    } elseif ($trial.Kind -eq 'Shed' -and $Result -eq 'Rejected') {
        Set-BandwidthEstimatePhase $Plan $Now 'EstimateRestore' $Plan.AcceptedCount
    } else {
        Set-BandwidthEstimatePhase $Plan $Now 'Steady' $Plan.AcceptedCount
    }
}

function Update-BandwidthEstimateTrial {
    param ($Plan, [double]$Now, $Result)

    $estimate = $Plan.Estimate
    $trial = $estimate.Trial
    switch ($Plan.Phase) {
        'EstimateAdd' {
            $trial.Candidate = $result
            $directed = $trial.Kind -in 'InitialModel', 'ModelFeedback'
            $reference = if ($trial.Remeasured -and $trial.PreviousBase) { $trial.PreviousBase } else { $trial.Base }
            $gain = Get-BandwidthEstimateGain $result $reference -Directed:$directed
            if (-not $trial.GainChecks) { $trial.GainChecks = @() }
            $trial.GainChecks += $gain
            if ($gain.Passed -and -not $directed -and -not $trial.Remeasured -and
                $result.Low -le $trial.Base.High + $gain.Tolerance) {
                $trial.Remeasured = $true
                $estimate.Blocks.Clear()
                return
            }
            if ($gain.Passed) {
                $reason = if ($directed) { 'ModelGain' } else { 'AddGain' }
                Complete-BandwidthEstimateTrial $Plan $Now 'Accepted' $reason $result
            } elseif ($directed -and -not $trial.Remeasured -and
                $result.High -gt $trial.Base.ScoreRate + (Get-BandwidthStreamTolerance $trial.Base.ScoreRate)) {
                $trial.Remeasured = $true
                $estimate.Blocks.Clear()
            } else {
                Complete-BandwidthEstimateTrial $Plan $Now 'Rejected' 'AddGain' $result
            }
        }
        'EstimateShed' {
            $trial.Candidate = $result
            $trial.GainChecks = @(@{ Reference = $trial.Base; Candidate = $result; Target = $trial.Target
                Tolerance = Get-BandwidthStreamTolerance $trial.Target })
            if ($result.High -ge $trial.Target - $trial.GainChecks[0].Tolerance) {
                Complete-BandwidthEstimateTrial $Plan $Now 'Accepted' 'TargetPreserved' $result
            } else {
                Complete-BandwidthEstimateTrial $Plan $Now 'Rejected' 'ShedDeficit' $result
            }
        }
    }
}

function Get-BandwidthEstimateDrainedRate {
    param ($Plan, [double]$Now, $Result)

    if ($Plan.Count -lt 1 -or $Plan.EstimatePaths.Count -ne $Plan.Count -or $Result.RttMs -le 0) { return }
    $factor = [double]::PositiveInfinity
    foreach ($path in $Plan.EstimatePaths.Values) {
        if ($path.BaseRtt -le 0 -or $path.Rtt -lt $path.BaseRtt -or $Now - $path.Time -gt 2.5) { return }
        $sharedDelay = [Math]::Clamp($Result.RttMs / 1000.0 - $path.BaseRtt, 0.0, $path.Rtt - $path.BaseRtt)
        $factor = [Math]::Min($factor, $path.Rtt / ($path.Rtt - $sharedDelay))
    }
    return $Result.ScoreRate * $factor
}

function Update-BandwidthEstimateSteady {
    param ($Plan, [double]$Now, $Result, [int]$ShedFlow)

    $estimate = $Plan.Estimate
    $estimate.Blocks.Clear()
    $restoreMiss = $false
    if ($Plan.Phase -eq 'EstimateRestore') {
        $restoreMiss = $result.High -lt $estimate.ShedTarget - (Get-BandwidthStreamTolerance $estimate.ShedTarget)
        $Plan.Phase = 'Steady'
    }
    if ($Plan.Phase -eq 'EstimateObserve') {
        $Plan.Phase = $Plan.Mode = 'Steady'
    }
    $Plan.Mode = 'Steady'
    $Plan.VerifiedSteady = $true
    $Plan.SteadyRate = $result.Rate
    $Plan.SteadyNetworkRate = $result.NetworkRate
    $Plan.NetworkScored = $result.Metric -ne 'Payload'
    $history = $estimate.History
    while ($history.Count -and $Now - $history[0].Time -gt 120.0) { $history.RemoveAt(0) }
    $result.Time = $Now
    $history.Add($result)
    $target = 0.0
    $targetVariation = 0.0
    foreach ($rating in $history) {
        if ($rating.Repeatable -ge $target) {
            $target = $rating.Repeatable
            $targetVariation = $rating.Variation
        }
    }
    $estimate.Target = $target
    $estimate.Sustained = $result.ScoreRate
    $tolerance = Get-BandwidthStreamTolerance $target
    $margin = [Math]::Max($tolerance, [Math]::Max($targetVariation, $result.Variation))
    $modelTarget = $target
    if ($estimate.StartupHint -gt 0 -and $Now - $estimate.HintTime -le 90.0) {
        $modelTarget = [Math]::Max($modelTarget, $estimate.StartupHint)
    }
    $model = Get-BandwidthEstimateHeadroom -Plan $Plan -Now $Now -Target $target -Observed $result -ShedFlow $ShedFlow
    $targetModel = $model
    if ($modelTarget -gt $target + $tolerance) {
        $targetModel = Get-BandwidthEstimateHeadroom -Plan $Plan -Now $Now -Target $modelTarget -Observed $result -ShedFlow $ShedFlow
    }
    $rejected = $estimate.RejectedPath
    if ($rejected -and ($estimate.AddBlocked -or $estimate.ShedBlocked)) {
        $lossShift = $null -ne $model.LossUpper -and $null -ne $rejected.LossUpper -and
            ($model.LossLower -gt $rejected.LossUpper -or $model.LossUpper -lt $rejected.LossLower)
        $rttShift = $model.RecommendedCount -ne $rejected.TransportCount -and
            $rejected.LowRttMs -gt 0 -and $result.LowRttMs -gt 0 -and
            ($result.LowRttMs -gt $rejected.HighRttMs -or $result.HighRttMs -lt $rejected.LowRttMs)
        $shift = if ($lossShift) {
            if ($model.LossLower -gt $rejected.LossUpper) { 'MoreLoss' } else { 'LessLoss' }
        } elseif ($rttShift) {
            if ($result.LowRttMs -gt $rejected.HighRttMs) { 'LongerRtt' } else { 'ShorterRtt' }
        }
        if ($shift -and $shift -eq $estimate.PathShift) {
            $estimate.RejectedPath = $null
            $estimate.AddBlocked = $estimate.ShedBlocked = $false
        }
        $estimate.PathShift = $shift
    }
    $yielded = $estimate.Yielded
    $deferAdd = $yielded -and $Plan.BudgetInUse -and $yielded.Metric -ceq $result.Metric -and
        $result.Low -le $yielded.High + $tolerance -and $result.High -ge $yielded.Low - $tolerance
    if ($yielded -and -not $deferAdd) {
        $estimate.Yielded = $null
        $estimate.AddBlocked = $false
        $estimate.AddStep = 2
    }
    $anchor = $estimate.Anchor
    $wake = $restoreMiss -or ($anchor -and $anchor.Metric -ceq $result.Metric -and
        ($result.Low -gt $anchor.High + $margin -or $result.High -lt $anchor.Low - $margin))
    if ($wake) {
        $estimate.RiseReference = if ($anchor -and $result.Low -gt $anchor.High + $margin) { $anchor.High + $margin }
        $estimate.InitialModelUsed = $true
        $estimate.AddStep = 2
        $estimate.MarginalRate = 0.0
        $estimate.AddBlocked = $estimate.ShedBlocked = $false
        $estimate.Refine = $false
        $estimate.ShedSlope = $null
        $estimate.ShedTarget = 0.0
        $estimate.PeakPerFlow = 0.0
        $history.Clear()
        $history.Add($result)
        $estimate.Target = $target = $result.Repeatable
        $estimate.StartupHint = 0.0
        $Plan.NextTrial = $Now
        $Plan.Backoff = 20
    }
    if ($wake -or -not $anchor) { $estimate.Anchor = $result }
    if ($restoreMiss) {
        Set-BandwidthEstimatePhase $Plan $Now 'EstimateObserve' $Plan.AcceptedCount
        return
    }
    $tolerance = Get-BandwidthStreamTolerance $result.ScoreRate
    $restricted = $estimate.Restricted
    if ($restricted.Blocks -eq 4 -and $restricted.Focus -eq $Plan.Focus -and $result.Rate -gt 0) {
        $released = $result.Flow - 8.0 * $restricted.FlowBytes / $restricted.Seconds
        $lowPayload = [Math]::Min($restricted.Before, $result.Low * $result.Rate / $result.ScoreRate)
        $unfilled = [Math]::Min($released, $lowPayload - $restricted.High)
        if ($released -gt $tolerance -and $unfilled -gt $tolerance) {
            $estimate.MarginalRate = ($result.ScoreRate / $Plan.Count) * ($unfilled / $released)
        }
    }
    $estimate.Restricted = $null
    $deficit = $modelTarget - $result.ScoreRate -gt (Get-BandwidthStreamTolerance $modelTarget)
    $estimate.DeficitGroups = if ($deficit) { $estimate.DeficitGroups + 1 } else { 0 }
    $directed = $targetModel.Ready -and $targetModel.RecommendedCount -gt $Plan.Count -and
        ($estimate.DeficitGroups -ge 2 -or ($wake -and $deficit))
    $perFlow = $result.ScoreRate / $Plan.Count
    $slope = [double]$estimate.MarginalRate
    $basis = if ($slope -gt 0) { 'ObservedMarginalGain' } else { 'AtTarget' }
    if ($directed -or (-not $estimate.InitialModelUsed -and $targetModel.Ready -and $targetModel.RecommendedCount -gt $Plan.Count)) {
        $basis = 'TransportDeficit'
        $slope = $targetModel.WeakestFlowRate * $result.ScoreRate / $result.Rate
    } elseif ($slope -le 0 -and $targetModel.Ready -and $targetModel.Lost -gt 0 -and $targetModel.TcpLoss) {
        $basis = 'LossLimitedFlow'
        $slope = [Math]::Min($perFlow, $targetModel.WeakestFlowRate * $result.ScoreRate / $result.Rate)
    } elseif ($slope -le 0 -and $deficit -and ($modelTarget -gt $result.High + $tolerance) -and
        (-not $targetModel.Ready -and ($wake -or $estimate.DeficitGroups -ge 2 -or $estimate.StartupHint -ge $modelTarget))) {
        $basis = 'PriorDelivery'
        $slope = [Math]::Min($perFlow, ($modelTarget - $result.ScoreRate) / 2.0)
    } elseif ($restricted -and $slope -gt 0) { $basis = 'FlowPickup' }

    $queueReference = $estimate.QueueReference
    if ($queueReference -and ($Now - $queueReference.Time -gt 120 -or $queueReference.Streams -ne $Plan.Count -or
        $queueReference.Metric -cne $result.Metric)) { $queueReference = $estimate.QueueReference = $null }
    $queued = $queueReference -and $result.RttMs -gt $queueReference.RttMs -and
        $result.ScoreRate -lt $queueReference.ScoreRate - $tolerance -and
        $result.ScoreRate + $tolerance -ge $queueReference.ScoreRate * $queueReference.RttMs / $result.RttMs
    if ($result.RttMs -gt 0 -and (-not $queueReference -or ($result.ScoreRate -ge $queueReference.ScoreRate - $tolerance -and
        $result.RttMs -le $queueReference.RttMs))) { $estimate.QueueReference = $result }
    if ($estimate.Drain) {
        $before = $estimate.Drain.Base
        if ($Now -ge $estimate.Drain.Until -or $result.Metric -cne $before.Metric -or
            $result.LowRttMs -le $before.HighRttMs -or $result.ScoreRate -ge $before.ScoreRate - $tolerance) {
            $estimate.Drain = $null
        } else { $queued = $true }
    }
    if ($queued) { $basis = 'QueueDelay'; $slope = 0.0 }
    $drainedRate = Get-BandwidthEstimateDrainedRate $Plan $Now $result
    if ($slope -gt 0 -and $drainedRate -gt $result.ScoreRate + $tolerance -and
        $drainedRate -ge [Math]::Max($modelTarget, $result.ScoreRate + $estimate.AddStep * $slope)) {
        $basis = 'QueueDelay'
        $slope = 0.0
        $estimate.MarginalRate = 0.0
    }
    $survivors = if ($model.Ready -and $result.Rate -gt 0 -and $drainedRate -gt $result.ScoreRate + $tolerance) {
        $model.Capacity * $drainedRate / $result.Rate
    }
    $queueShed = $Plan.Count -gt 2 * $Plan.Minimum -and $survivors -ge $target - $tolerance -and $survivors -gt 0
    $estimate.Model = @{
        Count = $Plan.Count; Observed = $result.ScoreRate; Target = $target; StartupHint = $estimate.StartupHint
        ModelTarget = $modelTarget; Ready = $true; Recommended = $Plan.Count
        TransportCount = $targetModel.RecommendedCount; TransportReason = $targetModel.Reason; CanShed = $model.CanShed
        DeficitGroups = $estimate.DeficitGroups; Basis = $basis; PredictedRate = $result.ScoreRate
        SurvivingRateAfterDrain = $survivors; LossLower = $model.LossLower; LossUpper = $model.LossUpper
        LowRttMs = $result.LowRttMs; HighRttMs = $result.HighRttMs
        RttMs = $result.RttMs; ReferenceRttMs = $queueReference.RttMs; DrainedRate = $drainedRate
    }
    if ($targetModel.Ready -and $targetModel.RecommendedCount -le $Plan.Count) { $estimate.InitialModelUsed = $true }
    if (-not $wake -and $null -ne $estimate.RiseReference) {
        $previousRate = $estimate.RiseReference
        $estimate.RiseReference = $null
        if (-not $queued -and $slope -le 0 -and $result.Low -gt $previousRate -and
            $Plan.Count -lt $Plan.ConfiguredMaximum -and $Plan.Count -ge 2) {
            Set-BandwidthEstimatePhase $Plan $Now 'EstimateObserve' $Plan.Count
            return
        }
    }
    if ($Now -lt $Plan.NextTrial) { return }
    $phase = $null
    $firstModel = -not $estimate.InitialModelUsed -and $Plan.Count -eq $Plan.Minimum -and $targetModel.Ready
    $configured = $Plan.ConfiguredMaximum ?? $Plan.Maximum
    $smaller = $estimate.SmallerReference
    $perFlow = [Math]::Max($estimate.PeakPerFlow, $result.High / $Plan.Count)
    $plateau = $null -ne $estimate.ShedSlope -and $estimate.ShedSlope -le $tolerance -and
        $Plan.Count -gt 2 * $Plan.Minimum -and $Now -ge $estimate.TrimAfter
    $canRefine = $estimate.Refine -and (($Plan.Count - 1) * $perFlow -ge $target - $tolerance -or $plateau)
    $retestSmaller = $Plan.PeerWaiting -and $Plan.Count -gt 2 -and $smaller -and
        $smaller.Count -lt $Plan.Count -and $smaller.Metric -ceq $result.Metric -and
        $result.High + (Get-BandwidthStreamTolerance $smaller.Low) -lt $smaller.Low
    $Plan.StreamWant = $Plan.Count
    if ($retestSmaller) {
        $phase = 'EstimateShed'
        $kind = 'Shed'
        $count = $Plan.Count - 1
        $target = $result.Repeatable
    } elseif ((-not $queued -or $queueShed) -and -not $wake -and -not $estimate.ShedBlocked -and -not $deficit -and $Plan.Count -gt $Plan.Minimum -and
        $result.Repeatable -ge $target - $tolerance -and ($canRefine -or (($model.CanShed -or $queueShed) -and ($slope -le 0 -or $Plan.Count -ge $configured)))) {
        $phase = 'EstimateShed'
        $kind = 'Shed'
        $count = $Plan.Count - 1
    } elseif (-not $deferAdd -and -not $estimate.AddBlocked -and $Plan.Count -lt $configured -and $slope -gt 0) {
        $kind = 'Add'
        $step = $estimate.AddStep
        if ($basis -eq 'TransportDeficit') {
            $kind = if ($firstModel) { 'InitialModel' } else { 'ModelFeedback' }
            $step = [Math]::Min($(if ($firstModel) { 8 } else { $step }), [Math]::Max(2, $targetModel.RecommendedCount - $Plan.Count))
        }
        $count = [Math]::Min([long]$configured, [long]$Plan.Count + $step)
        $gain = ($count - $Plan.Count) * $slope
        if ($basis -in 'TransportDeficit','PriorDelivery') { $gain = [Math]::Min($gain, $modelTarget - $result.ScoreRate) }
        if ($gain -le $tolerance) { return }
        $estimate.Model.Recommended = $Plan.StreamWant = $count
        $estimate.Model.PredictedRate = $result.ScoreRate + $gain
        $count = [Math]::Min($count, $Plan.Maximum)
        if ($count -le $Plan.Count) { return }
        $phase = 'EstimateAdd'
        $estimate.Model.PredictedRate = $result.ScoreRate + $gain * ($count - $Plan.Count) / ($Plan.StreamWant - $Plan.Count)
    }
    if ($firstModel) { $estimate.InitialModelUsed = $true }
    if ($phase) {
        $estimate.Model.Recommended = $count
        if ($kind -eq 'Shed') {
            $estimate.ShedTarget = if ($retestSmaller) { $target } else { [Math]::Max($estimate.ShedTarget, $target) }
            $target = $estimate.ShedTarget
            $estimate.Model.Basis = if ($retestSmaller) { 'MeasuredSmallerCount' } elseif ($plateau) { 'MeasuredPlateau' } elseif ($canRefine) { 'MeasuredPerFlowRate' } elseif ($queueShed -and -not $model.CanShed) { 'SurvivingWindowsAfterDrain' } else { 'SurvivingWindows' }
            $estimate.Model.PredictedRate = if ($plateau) { $result.ScoreRate - $estimate.ShedSlope } else { [Math]::Min($result.ScoreRate, $target) }
            Start-BandwidthEstimateShed $Plan $Now $result $target $retestSmaller
            return
        }
        $estimate.InitialModelUsed = $true
        $estimate.Trial = @{ Kind = $kind; Count = $count; Base = $result; Target = $target
            Model = $estimate.Model; Start = $Now; Deadline = $Now + 45.0 }
        if ($kind -eq 'Add' -and $history.Count -ge 2) {
            $previous = $history[$history.Count - 2]
            if ($previous.Streams -eq $Plan.AcceptedCount -and $previous.Metric -ceq $result.Metric) {
                $estimate.Trial.PreviousBase = $previous
            }
        }
        Set-BandwidthEstimatePhase $Plan $Now $phase $count
    }
}

function Update-BandwidthEstimatePlan {
    param ($Plan, [double]$Now, $Measurement, $RttMs, [bool]$Ready = $true, [int[]]$FlowIds = @(),
        $ProbeReport)

    if ($Plan.Fixed) { return $Plan.Count }
    if (-not $Plan.Estimate) {
        $Plan.Estimate = @{
            Blocks = [System.Collections.Generic.List[object]]::new()
            History = [System.Collections.Generic.List[object]]::new()
            MarginalRate = 0.0; StartupHint = 0.0; AddStep = 2
            ShedTarget = 0.0; PeakPerFlow = 0.0
        }
        Set-BandwidthEstimatePhase $Plan $Now 'EstimateObserve' $Plan.AcceptedCount
    }
    $estimate = $Plan.Estimate
    Update-BandwidthEstimateLoss -Plan $Plan -Now $Now -ProbeReport $ProbeReport
    if ($Plan.CalibrationRate -gt 0 -and $Now -ge $estimate.CalibrationUntil) {
        $Plan.CalibrationRate = 0.0
        $estimate.WarmBlocks = 0
        $estimate.Sample = $estimate.Origin = $null
    }
    $trial = $estimate.Trial
    $estimate.Interrupted = $estimate.FocusStalled = $false
    $block = $null
    if ($Plan.Focus -notin $FlowIds -and $FlowIds.Count) {
        $estimate.Interrupted = $Plan.Ready
        $Plan.Focus = $FlowIds[0]
    }

    $healthy = $Ready -and $FlowIds.Count -eq $Plan.Count -and $Plan.Focus -in $FlowIds
    if (-not $healthy) {
        if ($Plan.Ready -and -not $Ready) { $estimate.Interrupted = $true }
        $estimate.Sample = $estimate.Origin = $null
        $estimate.Blocks.Clear()
    } elseif (-not $estimate.Interrupted) {
        if (-not $Plan.Ready) {
            $Plan.Ready = $true
            $Plan.MeasureAfter = [Math]::Max($Plan.MeasureAfter, $Now + 2.0)
        }
        if ($Now -ge $Plan.MeasureAfter) {
            $block = Get-BandwidthEstimateBlock $Plan $Now $Measurement $RttMs
            if ($Now - $estimate.LastSampleAt -gt 5.0 -and ($estimate.Sample -or $Plan.VerifiedSteady)) {
                $estimate.Interrupted = $true
            }
        }
    }
    if ($estimate.FocusStalled -and $FlowIds.Count -gt 1) {
        $next = ([array]::IndexOf($FlowIds, $Plan.Focus) + 1) % $FlowIds.Count
        $Plan.Focus = $FlowIds[$next]
        Set-BandwidthEstimatePhase $Plan $Now $Plan.Phase $Plan.Count
        return $Plan.Count
    }
    $abandon = $estimate.Interrupted -or ($trial -and $Now -ge $trial.Deadline)
    if ($abandon -or (-not $healthy -and $Now - $estimate.LastSampleAt -gt 5.0)) {
        $Plan.VerifiedSteady = $false
        $estimate.History.Clear()
        $Plan.CalibrationRate = 0.0
        $estimate.Restricted = $null
        $estimate.MarginalRate = 0.0
        $estimate.RiseReference = $estimate.QueueReference = $estimate.Drain = $null
        $estimate.StartupHint = 0.0
        $estimate.Target = $estimate.Sustained = $null
        $estimate.AddStep = 2
        $estimate.ShedTarget = 0.0
        $estimate.PeakPerFlow = 0.0
        $estimate.Model = @{ Count = $Plan.AcceptedCount; Ready = $false; Reason = 'ReceiverTelemetryUnavailable' }
        if ($abandon) {
            $estimate.Metric = $null
            if ($trial) {
                Complete-BandwidthEstimateTrial $Plan $Now 'Inconclusive' 'Telemetry' $null
            } elseif ($Plan.Phase -eq 'EstimateObserve') {
                Set-BandwidthEstimatePhase $Plan $Now 'EstimateObserve' $Plan.AcceptedCount
            } else {
                Set-BandwidthEstimatePhase $Plan $Now 'Steady' $Plan.AcceptedCount
            }
            $estimate.Anchor = $null
        }
        return $Plan.Count
    }
    if (-not $block) { return $Plan.Count }
    $Plan.LastWindow = $block
    $estimate.Blocks.Add($block)
    if ($estimate.Blocks.Count -lt 3) {
        if ($Plan.Phase -ne 'EstimateShed' -or $block.ScoreRate -lt $trial.Target - (Get-BandwidthStreamTolerance $trial.Target)) {
            return $Plan.Count
        }
    }
    $result = Get-BandwidthEstimateRating $estimate.Blocks
    $result.Streams = $Plan.Count
    if ($trial) {
        Update-BandwidthEstimateTrial $Plan $Now $result
    } else {
        Update-BandwidthEstimateSteady $Plan $Now $result $FlowIds[-1]
    }
    return $Plan.Count
}

function Test-BandwidthStreamCaptureChurn {
    param ($Plan, [double]$Now)

    $changes = $Plan.CaptureChanges
    while ($changes.Count -and $Now - $changes.Peek() -gt 60) { [void]$changes.Dequeue() }
    $changes.Enqueue($Now)
    return $changes.Count -ge 4
}

function Update-BandwidthStreamPlan {
    param ($Plan, [double]$Now, $Measurement, $RttMs, [bool]$Ready = $true, [int[]]$FlowIds = @(),
        $ProbeReport)

    if ($Plan.Fixed) { return $Plan.Count }
    if ($Plan.CaptureFallback) { return Update-BandwidthEstimatePlan @PSBoundParameters }

    if ($Measurement -and $Ready -and $Plan.Ready -and $Measurement.Mark -eq $Plan.Mark -and
        $Measurement.Focus -eq $Plan.Focus -and $Measurement.Streams -eq $Plan.Count -and $Measurement.Flow -gt 0) {
        $metric = $Measurement.NetworkMetric
        if ($metric -cne $Plan.ReportedMetric) {
            $Plan.CaptureFallback = Test-BandwidthStreamCaptureChurn $Plan $Now
            $Plan.ReportedMetric = $metric
        }
        if ($metric) {
            $Plan.PayloadOnlySince = $null
        } elseif ($null -eq $Plan.PayloadOnlySince -or $Measurement.Time -lt $Plan.PayloadOnlySince) {
            $Plan.PayloadOnlySince = $Measurement.Time
        } elseif ($Measurement.Time - $Plan.PayloadOnlySince -ge 1.25) {
            $Plan.CaptureFallback = $true
        }
        if ($Plan.CaptureFallback -and $Plan.Estimate.Metric -ne 'Payload') {

            $Plan.Estimate = $null
            $Plan.Count = $Plan.AcceptedCount
            $Plan.VerifiedSteady = $false
            $Plan.ScoreMetric = 'Payload'
            $Plan.NetworkScored = $false
            $Plan.SteadyRate = $Plan.SteadyNetworkRate = 0.0
            $Plan.Backoff = 20
            $Plan.NextTrial = 0.0
        }
    }
    return Update-BandwidthEstimatePlan @PSBoundParameters
}

function ConvertTo-BandwidthTestSeriesName {

    param ([string]$Name)

    return ($Name -replace '[,\r\n]', '_').Replace(']]>', ']]_')
}

function New-BandwidthTestPlotStore {
    param ([double]$Interval, [string]$Path)

    @{ Interval = $Interval; Path = $Path; Series = [ordered]@{}; Layers = @{} }
}

function New-BandwidthTestRecordings {
    param ([string]$Directory, [string]$Prefix, [string[]]$Suffixes, [DateTimeOffset]$Start)

    $engine = Initialize-BandwidthTestEngine
    while ($true) {
        $stamp = $Start.UtcDateTime.ToString("yyyyMMdd'T'HHmmss.fff'Z'", $script:BandwidthTestInvariant)
        $files = @{}
        try {
            foreach ($suffix in $Suffixes) {
                $path = Join-Path $Directory "$Prefix-$stamp-$suffix"
                if ([IO.File]::Exists($path)) { break }
                $lock = $engine.OutputFile::Open("$path.lock", $true, $true, $true)
                if (!$lock) { break }
                $files[$suffix] = @{ Path = $path; Lock = $lock }
                if ([IO.File]::Exists($path)) {
                    $lock.Dispose()
                    $files.Remove($suffix)
                    break
                }
            }
            if ($files.Count -eq $Suffixes.Count) { return $files }
        } finally {
            if ($files.Count -ne $Suffixes.Count) {
                foreach ($file in $files.Values) { $file.Lock.Dispose() }
            }
        }
        $Start = $Start.AddMilliseconds(1)
    }
}

function Open-BandwidthTestPlot {
    param ([double]$Interval, [string]$Path, [double]$Start = [double]::PositiveInfinity)

    $store = New-BandwidthTestPlotStore $Interval $Path
    try {

        $engine = Initialize-BandwidthTestEngine
        $store.Lock = $engine.OutputFile::Open("$Path.lock", $true, $true)
    } catch [System.IO.IOException] {
        throw "$Path is already in use or its lock could not be opened. Choose another -OutputPrefix or -OutputPath. $($_.Exception.Message)"
    }
    try {
        Import-BandwidthTestPlot $store
        if ([double]::IsNaN($store.Interval)) { $store.Interval = 1.0 }
        foreach ($series in $store.Series.Values) {
            $streamCounts = $series.StreamCounts
            if ($series.LastTime -gt $Start -or ($streamCounts.Count -and $streamCounts[-1].End -gt $Start)) {
                throw "$Path contains measurements dated after the start of this run. Choose another -OutputPrefix or -OutputPath."
            }
        }
        return $store
    } catch {
        $store.Lock.Dispose()
        throw
    }
}

function Import-BandwidthTestPlot {

    param ($Store)

    $engine = Initialize-BandwidthTestEngine
    $file = $engine.OutputFile::Open($Store.Path, $false, $false)
    if (!$file) { return }
    try {
        $columns = 'entity,time,' + ($script:BandwidthTestPlotColumns -join ',')
        $history = $engine.PlotSeries::ReadHistory($file, $columns, $Store.Interval)
    } catch {
        throw "Can't read the data in $($Store.Path): $($_.Exception.GetBaseException().Message)"
    } finally {
        $file.Dispose()
    }
    $loaded = $history.Series.Values
    $Store.Interval = $history.Interval
    foreach ($series in $loaded) {
        $Store.Series[$series.Name] = $series
        if ($series.HasData(18) -or $series.HasData(21)) { $Store.Goodput = $true }
    }
    $Store.Layers = ConvertFrom-Json -AsHashtable -InputObject $history.Layers -ErrorAction Stop
    foreach ($series in $loaded) {
        $layers = $Store.Layers[$series.Name]
        if (-not $layers) { continue }
        $changes = [Collections.Generic.List[object]]::new()
        if ($layers.Changes) {
            $changes.AddRange([object[]]$layers.Changes)
        } elseif ($layers.In -or $layers.Out) {
            $changes.Add(@{ Time = $series.FirstTime; In = $layers.In; Out = $layers.Out })
        }
        $layers.Changes = $changes
    }
    $spans = ConvertFrom-Json -AsHashtable -InputObject $history.Streams -ErrorAction Stop
    foreach ($name in $spans.Keys) {
        foreach ($span in $spans[$name]) {
            $Store.Series[$name].RecordStreams($span.Start, $span.End, $span['Count'], $span.State)
        }
    }
}

function Get-BandwidthTestPlotSeries {
    param ($Store, [string]$Entity)
    $name = ConvertTo-BandwidthTestSeriesName $Entity
    $series = $Store.Series[$name]
    if (-not $series) {
        $seriesType = $script:BandwidthTestEngine.PlotSeries
        $series = $seriesType::new($name)
        $Store.Series[$name] = $series
    }
    return $series
}

function Add-BandwidthTestPlotRow {
    param ($Store, $Row)

    $series = Get-BandwidthTestPlotSeries $Store $Row.Entity
    $values = [double[]]::new($script:BandwidthTestPlotColumns.Count)
    for ($i = 0; $i -lt $values.Length; $i++) {
        $value = $Row.($script:BandwidthTestPlotColumns[$i])
        $values[$i] = if ($null -eq $value) { [double]::NaN } else { [double]$value }
    }
    $time = [double]$Row.Time
    if ($time -le $series.LastTime -and $null -ne $Row.SampleStart) {
        $time = [double]$Row.SampleStart
    }
    if (-not $series.Add($time, $values)) {
        throw "Can't append a measurement at $time to $($Store.Path) because it overlaps existing data. Choose another -OutputPrefix."
    }
    if ($Row.InLayer -or $Row.OutLayer) {
        $layers = $Store.Layers[$series.Name]
        if (-not $layers) {
            $layers = @{ Changes = [Collections.Generic.List[object]]::new() }
            $Store.Layers[$series.Name] = $layers
        }
        $previous = $layers.Changes[-1]
        if (-not $previous -or $previous.In -cne $Row.InLayer -or $previous.Out -cne $Row.OutLayer) {
            $layers.Changes.Add(@{ Time = $time; In = $Row.InLayer; Out = $Row.OutLayer })
            $layers.In = Merge-BandwidthTestLayer $layers.In $Row.InLayer
            $layers.Out = Merge-BandwidthTestLayer $layers.Out $Row.OutLayer
        }
    }
}

function Get-BandwidthTestNiceStep {
    param ([double]$Raw)

    if (-not ($Raw -gt 0)) {
        return 1.0
    }
    $base = [Math]::Pow(10, [Math]::Floor([Math]::Log10($Raw)))
    $fraction = $Raw / $base
    $nice = if ($fraction -le 1) { 1 } elseif ($fraction -le 2) { 2 } elseif ($fraction -le 5) { 5 } else { 10 }
    return $nice * $base
}

function Get-BandwidthTestTimeStep {
    param ([double]$Span, [int]$MaxTicks = 8)

    foreach ($step in 1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400, 172800, 604800) {
        if ($Span / $step -le $MaxTicks) {
            return [double]$step
        }
    }
    return 604800.0 * [Math]::Ceiling($Span / 604800 / $MaxTicks)
}

function ConvertTo-BandwidthTestLocalTime {
    param ([double]$UnixSeconds)

    return [DateTimeOffset]::FromUnixTimeMilliseconds([long][Math]::Round($UnixSeconds * 1000)).ToLocalTime()
}

function Format-BandwidthTestSvgNumber {
    param ([double]$Value)

    return $Value.ToString('0.#', $script:BandwidthTestInvariant)
}

function Format-BandwidthTestLayerLabel {
    param ($Layers)

    $names = foreach ($value in $Layers.In, $Layers.Out) {
        switch ($value) {
            'Link' { 'Link-layer capture' }
            'IP' { 'IP-layer capture' }
            default { [string]$value }
        }
    }
    if ($names[0] -and $names[0] -ceq $names[1]) { return $names[0] }
    $labels = @(
        if ($names[0]) { "Inbound: $($names[0])" }
        if ($names[1]) { "Outbound: $($names[1])" }
    )
    return $labels -join ' · '
}

function Add-BandwidthTestSvgPanel {

    param (
        [System.Text.StringBuilder]$Builder,
        $Series,
        [string]$Title,
        [ValidateSet('Rate', 'Goodput', 'Loss', 'Timing')]
        [string]$Kind,
        [double]$Top,
        [double]$Height,
        [double]$Left,
        [double]$Width,
        [double]$T0,
        [double]$T1,
        [double]$Interval,
        $Layers
    )

    $inv = $script:BandwidthTestInvariant
    $directions = @(switch ($Kind) {
            'Timing' {
                if ($Series.HasData(13)) {
                    @{ Name = 'RTT'; Column = @(12, 13, 14); Color = 'var(--rtt)' }
                }
                if ($Series.HasData(15)) {
                    @{ Name = 'Inbound jitter'; Column = @(15, 15, 15); Color = 'var(--in-jitter)'; Secondary = $Series.HasData(13) }
                }
                if ($Series.HasData(16)) {
                    @{ Name = 'Outbound jitter'; Column = @(16, 16, 16); Color = 'var(--out-jitter)'; Secondary = $Series.HasData(13) }
                }
            }
            'Goodput' {
                if ($Series.HasData(18)) {
                    @{ Name = 'in'; Column = @(17, 18, 19); Color = 'var(--in)' }
                }
                if ($Series.HasData(21)) {
                    @{ Name = 'out'; Column = @(20, 21, 22); Color = 'var(--out)' }
                }
            }
            default {
                $first = if ($Kind -eq 'Rate') { 0 } else { 6 }
                @{ Name = 'in'; Column = @($first, ($first + 1), ($first + 2)); Color = 'var(--in)' }
                @{ Name = 'out'; Column = @(($first + 3), ($first + 4), ($first + 5)); Color = 'var(--out)' }
            }
        })
    $columns = [int][Math]::Max(1, [Math]::Floor($Width))
    $maxValue = 0.0
    $secondaryPeak = 0.0
    foreach ($direction in $directions) {
        $direction.PeakRow = $Series.FindExceptionalPeak($direction.Column[2])
        $direction.Segments = $Series.Reduce($direction.Column[0], $direction.Column[1], $direction.Column[2], $Interval * 1.5, $T0, $T1, $columns)
        foreach ($segment in $direction.Segments) {
            foreach ($value in $segment.Hi) {
                if ($direction.Secondary) {
                    $secondaryPeak = [Math]::Max($secondaryPeak, $value)
                } else {
                    $maxValue = [Math]::Max($maxValue, $value)
                }
            }
        }
    }
    $logLoss = $Kind -eq 'Loss' -and $maxValue -gt 1.0
    if ($Kind -eq 'Loss') {
        $yMax = if ($maxValue -gt 0) { [Math]::Min(100.0, 1.1 * $maxValue) } else { 0.01 }
        if ($logLoss) {

            $lossKnee = 0.0001
            $logMax = [Math]::Log10(1.0 + $yMax / $lossKnee)
            $candidates = 0.001, 0.01, 0.1, 1.0, 10.0, 30.0
        } else {
            $step = Get-BandwidthTestNiceStep ($yMax / 5.0)
            $candidates = for ($i = 1; $i * $step -lt $yMax; $i++) { $i * $step }
        }
        $lastPixel = 0.0
        $ticks = @(
            0.0
            foreach ($candidate in $candidates) {
                if ($candidate -ge $yMax) { break }
                $fraction = if ($logLoss) { [Math]::Log10(1.0 + $candidate / $lossKnee) / $logMax } else { $candidate / $yMax }
                $pixel = $fraction * $Height
                if ($pixel - $lastPixel -ge 14 -and $Height - $pixel -ge 14) {
                    $candidate
                    $lastPixel = $pixel
                }
            }
            $yMax
        )
    } else {
        $minimumMax = if ($Kind -in 'Rate', 'Goodput') { 1000.0 } else { 0.01 }
        $maxValue = [Math]::Max($maxValue, $minimumMax)
        $step = Get-BandwidthTestNiceStep ($maxValue / 4)
        $tickCount = [int][Math]::Clamp([Math]::Ceiling($maxValue / $step - 1e-9), 1.0, 8.0)
        $yMax = $tickCount * $step
        if (-not [double]::IsFinite($yMax)) { $yMax = $maxValue }
        $ticks = for ($i = 0; $i -le $tickCount; $i++) { ($i / $tickCount) * $yMax }
    }
    $dualTiming = $directions.Secondary -contains $true
    if ($dualTiming) {
        $secondaryStep = Get-BandwidthTestNiceStep ([Math]::Max(0.01, $secondaryPeak) / $tickCount)
        $secondaryMax = $secondaryStep * $tickCount
    }
    $span = [Math]::Max($T1 - $T0, 1e-9)
    $xScale = $Width / $span
    $bottom = $Top + $Height

    $overlay = $Kind -eq 'Rate' -and $Series.HasStreamCounts
    $legendRow = $overlay -or $Kind -eq 'Timing'
    $titleY = if ($legendRow) { $Top - 32 } else { $Top - 9 }
    [void]$Builder.Append("<g data-panel=`"$Kind`">")
    $title = [System.Security.SecurityElement]::Escape($Title)
    if ($logLoss) { $title += ' (log scale)' }
    if ($Layers) {
        $source = [Security.SecurityElement]::Escape((Format-BandwidthTestLayerLabel $Layers))
        [void]$Builder.Append("<title>$source</title>")
    }
    [void]$Builder.Append("<text x=`"$(Format-BandwidthTestSvgNumber $Left)`" y=`"$(Format-BandwidthTestSvgNumber $titleY)`" font-weight=`"600`">$title</text>")
    $legendX = if ($legendRow) { $Left } else { $Left + $Width - 420 }
    $swatchWidth = if ($Kind -eq 'Timing') { 28 } else { 15 }
    foreach ($direction in $directions) {
        $label = switch ($direction.Name) { 'in' { 'Inbound' } 'out' { 'Outbound' } default { $direction.Name } }
        if ($dualTiming) {
            $label += if ($direction.Secondary) { ' (right)' } else { ' (left)' }
        }
        if ($direction.PeakRow -ge 0) {
            $peak = $Series.Value($direction.PeakRow, $direction.Column[2])
            $valueText = switch ($Kind) {
                'Timing' { $peak.ToString('0.###', $inv) + ' ms' }
                'Loss' { $peak.ToString('G3', $inv) + '%' }
                default { Format-SnmpBitRateShort $peak }
            }
            $label += ", peak $valueText"
        } elseif ($Kind -eq 'Loss' -and -not $Series.HasData($direction.Column[1])) {
            $label += ', N/A'
        }
        [void]$Builder.Append("<path d=`"M $(Format-BandwidthTestSvgNumber $legendX) $(Format-BandwidthTestSvgNumber ($Top - 14)) h $swatchWidth`" stroke=`"$($direction.Color)`" stroke-width=`"2`"/>")
        [void]$Builder.Append("<text x=`"$(Format-BandwidthTestSvgNumber ($legendX + $swatchWidth + 4))`" y=`"$(Format-BandwidthTestSvgNumber ($Top - 9))`">$label</text>")
        $legendX += $swatchWidth + 17 + 8 * $label.Length
    }
    [void]$Builder.Append("<rect x=`"$(Format-BandwidthTestSvgNumber $Left)`" y=`"$(Format-BandwidthTestSvgNumber $Top)`" width=`"$(Format-BandwidthTestSvgNumber $Width)`" height=`"$(Format-BandwidthTestSvgNumber $Height)`" fill=`"var(--panel)`" stroke=`"var(--edge)`"/>")

    foreach ($value in $ticks) {
        $fraction = if ($logLoss) { [Math]::Log10(1.0 + $value / $lossKnee) / $logMax } else { $value / $yMax }
        $y = $bottom - $fraction * $Height
        $label = switch ($Kind) {
            'Rate' { Format-SnmpBitRateShort $value }
            'Goodput' { Format-SnmpBitRateShort $value }
            'Loss' { $value.ToString('G3', $inv) + '%' }
            default { $value.ToString('0.###', $inv) + ' ms' }
        }
        [void]$Builder.Append("<line x1=`"$(Format-BandwidthTestSvgNumber $Left)`" x2=`"$(Format-BandwidthTestSvgNumber ($Left + $Width))`" y1=`"$(Format-BandwidthTestSvgNumber $y)`" y2=`"$(Format-BandwidthTestSvgNumber $y)`" stroke=`"var(--grid)`"/>")
        [void]$Builder.Append("<text x=`"$(Format-BandwidthTestSvgNumber ($Left - 6))`" y=`"$(Format-BandwidthTestSvgNumber ($y + 4))`" text-anchor=`"end`" fill=`"var(--muted)`">$label</text>")
        if ($dualTiming) {
            $rightLabel = ($fraction * $secondaryMax).ToString('0.###', $inv) + ' ms'
            [void]$Builder.Append("<text x=`"$($Left + $Width + 9)`" y=`"$(Format-BandwidthTestSvgNumber ($y + 4))`" fill=`"var(--muted)`">$rightLabel</text>")
        }
    }

    $timeStep = Get-BandwidthTestTimeStep $span
    $offset = (ConvertTo-BandwidthTestLocalTime $T0).Offset.TotalSeconds
    $format = if ($span -gt 86400) { 'MM-dd HH:mm' } elseif ($timeStep -lt 60) { 'HH:mm:ss' } else { 'HH:mm' }
    for ($tick = [Math]::Ceiling(($T0 + $offset) / $timeStep) * $timeStep - $offset; $tick -le $T1; $tick += $timeStep) {
        $x = $Left + ($tick - $T0) * $xScale
        $label = (ConvertTo-BandwidthTestLocalTime $tick).ToString($format, $inv)
        [void]$Builder.Append("<line x1=`"$(Format-BandwidthTestSvgNumber $x)`" x2=`"$(Format-BandwidthTestSvgNumber $x)`" y1=`"$(Format-BandwidthTestSvgNumber $Top)`" y2=`"$(Format-BandwidthTestSvgNumber $bottom)`" stroke=`"var(--grid)`"/>")

        $anchor = if ($x -gt $Left + $Width - 30) { 'end' } elseif ($x -lt $Left + 30) { 'start' } else { 'middle' }
        [void]$Builder.Append("<text x=`"$(Format-BandwidthTestSvgNumber $x)`" y=`"$(Format-BandwidthTestSvgNumber ($bottom + 15))`" text-anchor=`"$anchor`" fill=`"var(--muted)`">$label</text>")
    }

    foreach ($direction in $directions) {
        $axisMax = if ($direction.Secondary) { $secondaryMax } elseif ($logLoss) { $logMax } else { $yMax }
        foreach ($segment in $direction.Segments) {
            $count = $segment.T.Length

            $times = if ($count -eq 1) { @($segment.T[0], ($segment.T[0] + $Interval)) } else { @($segment.T | ForEach-Object { $_ + $Interval / 2 }) }
            $indexes = if ($count -eq 1) { @(0, 0) } else { 0..($count - 1) }
            $line = [System.Text.StringBuilder]::new()
            $upper = [System.Text.StringBuilder]::new()
            $lower = [System.Collections.Generic.List[string]]::new()
            $band = $false
            for ($i = 0; $i -lt $times.Count; $i++) {
                $row = $indexes[$i]
                $x = Format-BandwidthTestSvgNumber ($Left + ($times[$i] - $T0) * $xScale)
                $mid = $segment.Mid[$row]
                $hi = $segment.Hi[$row]
                $lo = $segment.Lo[$row]
                if ($logLoss) {
                    $mid = [Math]::Log10(1.0 + $mid / $lossKnee)
                    $hi = [Math]::Log10(1.0 + $hi / $lossKnee)
                    $lo = [Math]::Log10(1.0 + $lo / $lossKnee)
                }
                $yMid = Format-BandwidthTestSvgNumber ($bottom - [Math]::Min(1.0, $mid / $axisMax) * $Height)
                $yHi = Format-BandwidthTestSvgNumber ($bottom - [Math]::Min(1.0, $hi / $axisMax) * $Height)
                $yLo = Format-BandwidthTestSvgNumber ($bottom - [Math]::Min(1.0, $lo / $axisMax) * $Height)
                if ($segment.Hi[$row] -ne $segment.Lo[$row]) { $band = $true }
                [void]$line.Append("$x,$yMid ")
                [void]$upper.Append("$x,$yHi ")
                $lower.Add("$x,$yLo")
            }
            if ($band) {
                $lower.Reverse()
                [void]$Builder.Append("<polygon points=`"$($upper.ToString())$($lower -join ' ')`" fill=`"$($direction.Color)`" fill-opacity=`"0.18`" stroke=`"none`"/>")
            }
            [void]$Builder.Append("<polyline points=`"$($line.ToString().TrimEnd())`" fill=`"none`" stroke=`"$($direction.Color)`" stroke-width=`"2`" stroke-linejoin=`"round`"/>")
        }
    }
    foreach ($direction in $directions) {
        if ($direction.PeakRow -lt 0) { continue }
        $time = $Series.Time($direction.PeakRow)
        $peak = $Series.Value($direction.PeakRow, $direction.Column[2])
        $fraction = if ($logLoss) { [Math]::Log10(1.0 + $peak / $lossKnee) / $logMax }
                    elseif ($direction.Secondary) { $peak / $secondaryMax } else { $peak / $yMax }
        $x = Format-BandwidthTestSvgNumber ($Left + ($time + $Interval / 2 - $T0) * $xScale)
        $y = Format-BandwidthTestSvgNumber ($bottom - $fraction * $Height)
        $when = (ConvertTo-BandwidthTestLocalTime $time).ToString('yyyy-MM-dd HH:mm:ss', $inv)
        [void]$Builder.Append("<circle cx=`"$x`" cy=`"$y`" r=`"4`" fill=`"$($direction.Color)`" stroke=`"var(--panel)`"><title>$($direction.Name) peak, $when</title></circle>")
    }
    if ($Layers.Changes.Count -gt 1) {
        for ($i = 0; $i -lt $Layers.Changes.Count; $i++) {
            $change = $Layers.Changes[$i]
            $position = $Left + ($change.Time - $T0) * $xScale
            $x = Format-BandwidthTestSvgNumber $position
            $when = (ConvertTo-BandwidthTestLocalTime $change.Time).ToString('yyyy-MM-dd HH:mm:ss', $inv)
            $label = Format-BandwidthTestLayerLabel $change
            $caption = [Security.SecurityElement]::Escape("$when · $label")
            [void]$Builder.Append("<g data-source-change=`"$i`"><title>$caption</title><path d=`"M $x $(Format-BandwidthTestSvgNumber $Top) l 4 0 -4 7 -4 -7 Z`" fill=`"var(--muted)`"/><rect x=`"$(Format-BandwidthTestSvgNumber ($position - 5))`" y=`"$(Format-BandwidthTestSvgNumber $Top)`" width=`"10`" height=`"12`" fill=`"transparent`"/></g>")
        }
    }
    if ($overlay) {
        Add-BandwidthTestStreamOverlay $Builder $Series.StreamCounts $Top $Height $Left $Width $T0 $T1
    }
    [void]$Builder.Append('</g>')
}

function Add-BandwidthTestStreamOverlay {
    param ($Builder, $Spans, [double]$Top, [double]$Height, [double]$Left, [double]$Width, [double]$T0, [double]$T1)

    $bottom = $Top + $Height
    $maximum = 1
    foreach ($span in $Spans) { $maximum = [Math]::Max($maximum, $span.Count) }
    $xScale = $Width / ($T1 - $T0)
    $step = [int](Get-BandwidthTestNiceStep ([Math]::Max(1.0, $maximum / 5.0)))
    $axisMax = [Math]::Ceiling($maximum / $step) * $step
    $yScale = $Height / ($axisMax + 0.25 * $step)
    $right = $Left + $Width
    [void]$Builder.Append('<g aria-label="Outbound TCP stream count">')
    [void]$Builder.Append("<text x=`"$($right - 217)`" y=`"$($Top - 9)`" text-anchor=`"end`">Outbound TCP streams</text>")
    [void]$Builder.Append("<text x=`"$($right + 9)`" y=`"$($Top - 9)`" fill=`"var(--muted)`">Streams</text>")
    $styles = @{
        adapting = 'stroke="var(--adapting)" stroke-dasharray="1 4" stroke-linecap="round"'
        steady = 'stroke="var(--steady)" stroke-dasharray="12 4"'
    }
    $legendX = $right - 204
    foreach ($state in 'adapting', 'steady') {
        [void]$Builder.Append("<path d=`"M $legendX $($Top - 13) h 28`" $($styles[$state]) stroke-width=`"2`"/>")
        [void]$Builder.Append("<text x=`"$($legendX + 33)`" y=`"$($Top - 9)`">$state</text>")
        $legendX += 102
    }
    for ($tick = 0; $tick -le $axisMax; $tick += $step) {
        $y = $bottom - $tick * $yScale
        [void]$Builder.Append("<path d=`"M $right $(Format-BandwidthTestSvgNumber $y) h 5`" stroke=`"var(--edge)`"/>")
        [void]$Builder.Append("<text x=`"$($right + 9)`" y=`"$(Format-BandwidthTestSvgNumber ($y + 4))`" fill=`"var(--muted)`">$tick</text>")
    }
    $previous = $null
    foreach ($span in $Spans) {
        if ($span.Start -ge $T1) { break }
        $x = Format-BandwidthTestSvgNumber ($Left + ($span.Start - $T0) * $xScale)
        $end = Format-BandwidthTestSvgNumber ($Left + ([Math]::Min($span.End, $T1) - $T0) * $xScale)
        $y = Format-BandwidthTestSvgNumber ($bottom - $span.Count * $yScale)
        $path = "M $x $y"
        if ($null -ne $previous -and $previous.End -eq $span.Start -and $previous.Count -ne $span.Count) {
            $lastY = Format-BandwidthTestSvgNumber ($bottom - $previous.Count * $yScale)
            $path = "M $x $lastY V $y"
        }
        [void]$Builder.Append("<path d=`"$path H $end`" fill=`"none`" $($styles[$span.State]) stroke-width=`"2`"><title>$($span.Count) streams, $($span.State)</title></path>")
        $previous = $span
    }
    [void]$Builder.Append('</g>')
}

function ConvertTo-BandwidthTestSvg {

    param ($Store, [string]$Title = 'Bandwidth test')

    $inv = $script:BandwidthTestInvariant
    $all = @($Store.Series.Values | Where-Object { $_.Count -gt 0 })
    $ordered = @($all | Where-Object { $_.Name -ne $script:BandwidthTestTotalName }) + @($all | Where-Object { $_.Name -eq $script:BandwidthTestTotalName })
    $width = 1600.0
    $left = 80.0
    $plotWidth = $width - $left - 80.0
    $rateHeight = 180.0
    $lossHeight = 180.0
    $timingHeight = 145.0
    $titleGap = 30.0
    $axisGap = 30.0
    $block = $titleGap + $rateHeight + $axisGap + $titleGap + $lossHeight + $axisGap + 10
    $goodputBlock = $titleGap + $rateHeight + $axisGap
    $legendHeight = 23.0
    $timingBlock = $legendHeight + $titleGap + $timingHeight + $axisGap
    $top = 70.0
    $height = $top + $ordered.Count * $block
    $panelCount = 2 * $ordered.Count
    if ($Store.Goodput) {
        $height += $ordered.Count * $goodputBlock
        $panelCount += $ordered.Count
    }
    foreach ($series in $ordered) {
        if ($series.HasStreamCounts) { $height += $legendHeight }
        if ($series.HasData(13) -or $series.HasData(15) -or $series.HasData(16)) {
            $height += $timingBlock
            $panelCount++
        }
    }
    if ($height -lt 900) {
        $extra = (900.0 - $height) / [Math]::Max(1, $panelCount)
        $rateHeight += $extra
        $lossHeight += $extra
        $timingHeight += $extra
        $block += 2 * $extra
        $goodputBlock += $extra
        $timingBlock += $extra
        $height = 900.0
    }

    $builder = [System.Text.StringBuilder]::new()
    [void]$builder.Append('<?xml version="1.0" encoding="UTF-8"?>' + "`n")
    [void]$builder.Append("<svg class=`"bwtest-plot`" xmlns=`"http://www.w3.org/2000/svg`" width=`"$(Format-BandwidthTestSvgNumber $width)`" height=`"$(Format-BandwidthTestSvgNumber $height)`" viewBox=`"0 0 $(Format-BandwidthTestSvgNumber $width) $(Format-BandwidthTestSvgNumber $height)`" font-family=`"system-ui, -apple-system, 'Segoe UI', sans-serif`" font-size=`"13`" fill=`"var(--ink)`">`n")
    [void]$builder.Append(@'
<style>
.bwtest-plot {
  color-scheme: light dark;
  --canvas: #f5f7fa; --panel: #ffffff; --ink: #202c38; --muted: #485b70;
  --edge: #91a1b1; --grid: #dbe2e9;
  --blue: #4128db; --orange: #a24d00; --red: #d10202; --green: #008329;
  --in: var(--blue); --out: var(--orange); --rtt: var(--blue);
  --in-jitter: var(--green); --out-jitter: var(--red);
  --adapting: var(--red); --steady: var(--green);
}
@media (prefers-color-scheme: dark) {
  .bwtest-plot {
    --canvas: #121820; --panel: #19222d; --ink: #e3ebf4; --muted: #acbacb;
    --edge: #66778b; --grid: #303e4d;
    --blue: #8070ff; --orange: #ffb34f; --red: #f14040; --green: #00ff3c;
  }
}
</style>
'@)
    [void]$builder.Append("<rect width=`"100%`" height=`"100%`" fill=`"var(--canvas)`"/>`n")
    [void]$builder.Append("<text x=`"$left`" y=`"28`" font-size=`"17`" font-weight=`"600`">$([System.Security.SecurityElement]::Escape($Title))</text>`n")

    if ($ordered.Count -eq 0) {
        [void]$builder.Append("<text x=`"$left`" y=`"52`" fill=`"var(--muted)`">No data yet.</text>`n")
    } else {
        $t0 = [double]::MaxValue
        $t1 = [double]::MinValue
        foreach ($series in $ordered) {
            $t0 = [Math]::Min($t0, $series.FirstTime)
            $t1 = [Math]::Max($t1, $series.LastTime + $Store.Interval)
        }
        $from = (ConvertTo-BandwidthTestLocalTime $t0).ToString('yyyy-MM-dd HH:mm:ss', $inv)
        $to = (ConvertTo-BandwidthTestLocalTime $t1).ToString('yyyy-MM-dd HH:mm:ss zzz', $inv)
        $subtitle = "$(Format-BandwidthTestInterval $Store.Interval) buckets, line = average, band = min to max.  $from to $to"
        [void]$builder.Append("<text x=`"$left`" y=`"48`" fill=`"var(--muted)`">$([System.Security.SecurityElement]::Escape($subtitle))</text>`n")
        $blockTop = $top
        foreach ($series in $ordered) {
            $name = if ($series.Name -eq $script:BandwidthTestTotalName) { 'All peers' } else { $series.Name }
            if ($series.HasStreamCounts) { $blockTop += $legendHeight }
            $layers = $Store.Layers[$series.Name]
            Add-BandwidthTestSvgPanel -Builder $builder -Series $series -Title "$name, Throughput" -Layers $layers -Kind Rate -Top ($blockTop + $titleGap) -Height $rateHeight -Left $left -Width $plotWidth -T0 $t0 -T1 $t1 -Interval $Store.Interval
            [void]$builder.Append("`n")
            if ($Store.Goodput) {
                Add-BandwidthTestSvgPanel -Builder $builder -Series $series -Title "$name, Goodput" -Kind Goodput -Top ($blockTop + $titleGap + $goodputBlock) -Height $rateHeight -Left $left -Width $plotWidth -T0 $t0 -T1 $t1 -Interval $Store.Interval
                [void]$builder.Append("`n")
                $blockTop += $goodputBlock
            }
            Add-BandwidthTestSvgPanel -Builder $builder -Series $series -Title "$name, packet loss" -Kind Loss -Top ($blockTop + $titleGap + $rateHeight + $axisGap + $titleGap) -Height $lossHeight -Left $left -Width $plotWidth -T0 $t0 -T1 $t1 -Interval $Store.Interval
            [void]$builder.Append("`n")
            $blockTop += $block - 10
            $hasRtt = $series.HasData(13)
            $hasJitter = $series.HasData(15) -or $series.HasData(16)
            if ($hasRtt -or $hasJitter) {
                $metric = if ($hasRtt -and $hasJitter) { 'RTT and jitter' } elseif ($hasRtt) { 'RTT' } else { 'jitter' }
                Add-BandwidthTestSvgPanel -Builder $builder -Series $series -Title "$name, $metric" -Kind Timing -Top ($blockTop + $titleGap + $legendHeight) -Height $timingHeight -Left $left -Width $plotWidth -T0 $t0 -T1 $t1 -Interval $Store.Interval
                [void]$builder.Append("`n")
                $blockTop += $timingBlock
            }
            $blockTop += 10
        }
    }

    $layerJson = ConvertTo-Json -InputObject $Store.Layers -Depth 5 -Compress -EscapeHandling EscapeHtml
    [void]$builder.Append('<metadata id="bwtest-layers"><![CDATA[').Append($layerJson).AppendLine(']]></metadata>')
    [void]$builder.Append('<metadata id="bwtest-data"><![CDATA[')
    [void]$builder.Append("bwtest-plot v4 interval=$($Store.Interval.ToString('R', $inv))`n")
    [void]$builder.Append('entity,time,' + ($script:BandwidthTestPlotColumns -join ',') + "`n")
    foreach ($series in $Store.Series.Values) {
        $series.WriteRows($builder)
    }
    [void]$builder.Append("]]></metadata>`n")
    $history = [ordered]@{}
    foreach ($series in $ordered) {
        if ($series.HasStreamCounts) { $history[$series.Name] = $series.StreamCounts }
    }
    $json = ConvertTo-Json -InputObject $history -Depth 4 -Compress -EscapeHandling EscapeHtml
    [void]$builder.Append("<metadata id=`"bwtest-streams`"><![CDATA[$json]]></metadata>`n</svg>`n")
    return $builder.ToString()
}

function Save-BandwidthTestPlot {

    param ($Store, [string]$Title)

    $svg = ConvertTo-BandwidthTestSvg -Store $Store -Title $Title
    $temp = "$($Store.Path).$([guid]::NewGuid().ToString('N')).tmp"
    $file = [IO.File]::Open($temp, 'CreateNew', 'Write', 'None')
    try {
        try {
            $writer = [IO.StreamWriter]::new($file, [Text.UTF8Encoding]::new($false))
            try { $writer.Write($svg) } finally { $writer.Dispose() }
        } finally { $file.Dispose() }
        [System.IO.File]::Move($temp, $Store.Path, $true)
    } finally {
        [System.IO.File]::Delete($temp)
    }
}

function Open-BandwidthTestCsv {

    param ([string]$Path)

    $engine = Initialize-BandwidthTestEngine
    return $engine.CsvFile::new($Path, $script:BandwidthTestCsvHeader)
}

function ConvertTo-BandwidthTestCsvLine {
    param ($Row)

    $inv = $script:BandwidthTestInvariant
    $number = {
        param ($Value, [string]$Format)
        if ($null -eq $Value) { '' } else { ([double]$Value).ToString($Format, $inv) }
    }
    $name = [string]$Row.Entity
    if ($name -match '[",\r\n]') {
        $name = '"' + $name.Replace('"', '""') + '"'
    }
    $fields = @(
        (ConvertTo-BandwidthTestLocalTime $Row.Time).ToString('yyyy-MM-ddTHH:mm:ss.fffzzz', $inv)
        ([double]$Row.Seconds).ToString('R', $inv)
        $name
    )
    foreach ($field in 'InMin', 'InAvg', 'InMax', 'OutMin', 'OutAvg', 'OutMax') {
        $fields += & $number $Row.$field '0'
    }
    foreach ($field in 'InLossMin', 'InLossAvg', 'InLossMax', 'OutLossMin', 'OutLossAvg', 'OutLossMax') {
        $fields += & $number $Row.$field '0.####'
    }
    foreach ($field in 'InPackets', 'InLost', 'OutPackets', 'OutLost', 'Streams') {
        $fields += if ($null -ne $Row.$field) { ([decimal]$Row.$field).ToString('0', $inv) } else { '' }
    }
    foreach ($field in 'RttMsMin', 'RttMsAvg', 'RttMsMax', 'InJitterMs', 'OutJitterMs') {
        $fields += & $number $Row.$field '0.######'
    }
    $fields += [string]$Row.StreamState, [string]$Row.InLayer, [string]$Row.OutLayer
    return $fields -join ','
}

function New-BandwidthTestView {

    param ([string]$Name, [string]$Kind = 'Peer', $Peer = $null)

    @{
        Name        = $Name
        Kind        = $Kind
        Peer        = $Peer
        Recent      = [System.Collections.Generic.Queue[object]]::new()
        RecentSpan  = 0.0
        Seconds     = 0.0
        InBytes     = 0.0
        OutBytes    = 0.0
        OutKnown    = $false
        InExpected  = [decimal]0
        InReceived  = [decimal]0
        OutExpected = [decimal]0
        OutReceived = [decimal]0
        InLossKnown = $false
        OutLossKnown = $false
        PeakIn1s    = 0.0
        PeakOut1s   = 0.0
        Streams     = 0
        Timing      = @{}
    }
}

function Add-BandwidthTestViewSample {
    param ($View, $Sample, [switch]$Count)

    $View.CurrentLayer = if ($Sample.InLayer -eq $Sample.OutLayer) { $Sample.InLayer }
        elseif ($Sample.InLayer -and $Sample.OutLayer) { "in $($Sample.InLayer) / out $($Sample.OutLayer)" }
        else { $Sample.InLayer + $Sample.OutLayer }
    $View.Recent.Enqueue($Sample)
    $View.RecentSpan += $Sample.Dt
    while ($View.Recent.Count -gt 1 -and $View.RecentSpan - $View.Recent.Peek().Dt -ge 5.0) {
        $View.RecentSpan -= $View.Recent.Dequeue().Dt
    }
    $View.Streams = $Sample.Streams
    $View.StreamState = $Sample.StreamState
    if (-not $Count) {
        return
    }
    Add-BandwidthTestViewTotals $View $Sample
}

function Add-BandwidthTestViewTotals {
    param ($View, $Sample)

    $View.InLayer = Merge-BandwidthTestLayer $View.InLayer $Sample.InLayer
    $View.OutLayer = Merge-BandwidthTestLayer $View.OutLayer $Sample.OutLayer
    $View.Seconds += $Sample.Dt
    Add-BandwidthTestTiming $View.Timing $Sample.Timing $Sample.Dt
    $View.InBytes += $Sample.InBytes
    if ($Sample.InLossKnown -ne $false) {
        $View.InLossKnown = $true
        $View.InExpected += $Sample.InExpected
        $View.InReceived += $Sample.InReceived
    }
    if ($null -ne $Sample.OutBytes) {
        $View.OutKnown = $true
        $View.OutBytes += $Sample.OutBytes
    }
    if ($null -ne $Sample.OutExpected) {
        $View.OutLossKnown = $true
        $View.OutExpected += $Sample.OutExpected
        $View.OutReceived += $Sample.OutReceived
    }
}

function Get-BandwidthTestViewRates {

    param ($View, [double]$Seconds = 1.0)

    $items = $View.Recent.ToArray()
    $time = 0.0
    $in = 0.0
    $out = 0.0
    $outKnown = $false
    for ($i = $items.Count - 1; $i -ge 0 -and $time -lt $Seconds - 1e-6; $i--) {
        $time += $items[$i].Dt
        $in += $items[$i].InBytes
        if ($null -ne $items[$i].OutBytes) {
            $out += $items[$i].OutBytes
            $outKnown = $true
        }
    }
    if ($time -le 0) {
        return @{ In = 0.0; Out = 0.0 }
    }
    return @{ In = $in * 8.0 / $time; Out = $(if ($outKnown) { $out * 8.0 / $time } else { 0.0 }) }
}

function Get-BandwidthTestViewTiming {
    param ($View)

    $timing = @{}
    foreach ($sample in $View.Recent) {
        Add-BandwidthTestTiming $timing $sample.Timing $sample.Dt
    }
    return $timing
}

function Get-BandwidthTestViewLoss {

    param ($View)

    $inExpected = [decimal]0
    $inReceived = [decimal]0
    $outExpected = [decimal]0
    $outReceived = [decimal]0
    $inKnown = $false
    $outKnown = $false
    foreach ($item in $View.Recent) {
        if ($item.InLossKnown -ne $false) {
            $inKnown = $true
            $inExpected += $item.InExpected
            $inReceived += $item.InReceived
        }
        if ($null -ne $item.OutExpected) {
            $outKnown = $true
            $outExpected += $item.OutExpected
            $outReceived += $item.OutReceived
        }
    }
    # When the newest sample carries no loss data (no fresh report from the peer), the current
    # loss is unknown. Do not show an older, healthy-looking window as if it were current.
    $newest = $null
    foreach ($item in $View.Recent) { $newest = $item }
    if ($newest) {
        if ($newest.InLossKnown -eq $false) { $inKnown = $false }
        if ($outKnown -and $null -eq $newest.OutExpected) { $outKnown = $false }
    }
    @{
        In  = if ($inKnown) { Get-BandwidthTestLossPercent $inExpected $inReceived } else { $null }
        Out = if ($outKnown) { Get-BandwidthTestLossPercent $outExpected $outReceived } else { $null }
    }
}

function Format-BandwidthTestLoss {
    param ($Percent)

    if ($null -eq $Percent) { return 'N/A' }
    if ($Percent -le 0) { return '0%' }
    if ($Percent -lt 0.01) { return '<0.01%' }
    if ($Percent -lt 10) { return ('{0:0.00}%' -f $Percent) }
    return ('{0:0.#}%' -f $Percent)
}

function Get-BandwidthTestLossCode {
    param ($Percent)

    if ($null -eq $Percent) { return '2' }
    if ($Percent -le 0) { return '32' }
    if ($Percent -lt 1) { return '33' }
    return '1;31'
}

function Get-BandwidthTestPeerStatus {
    param ($View)

    if (-not $View.Peer) { return 'Up' }
    if ($View.Peer.DuplicateOf) { return 'Duplicate' }
    if ($View.Peer.Up) { return 'Up' }
    if ($View.Peer.EverUp) { return 'Lost' }
    return 'Connecting'
}

function Get-BandwidthTestTcpStatus {
    param ($Peer, [switch]$Final)

    $missingIn = $Peer.ExpectTcpIn -and $(if ($Final) { -not $Peer.TcpInEverUp }
        else { -not ($Peer.Sinks | Where-Object { $_.Sink.Alive } | Select-Object -First 1) })
    $missingOut = $Peer.ExpectTcpOut -and $(if ($Final) { -not $Peer.TcpOutEverUp } else { -not $Peer.TcpOutUp })
    if (-not ($missingIn -or $missingOut)) { return }

    $direction = if ($missingIn -and $missingOut) { 'in/out' } elseif ($missingIn) { 'in' } else { 'out' }
    $message = if ($Final) { "TCP $direction data never came up" } else { "TCP $direction waiting" }
    if ($missingOut -and $Peer.PumpError) {
        if (-not $Final) {
            $message = if ($missingIn) { 'TCP in waiting, out retrying' } else { 'TCP out retrying' }
        }
        $message += '. ' + ($Peer.PumpError -replace '\p{Cc}', ' ')
    } elseif ($missingOut -and $Peer.BudgetBlocked) {
        $message += '. No outbound stream slot'
    } elseif ($missingIn -and $Peer.ReverseInError) {
        $message += '. ' + $Peer.ReverseInError
    }
    return $message
}

function Format-BandwidthTestRow {
    param ($State, $View, [int]$Width, [int]$LabelWidth, [int]$BarWidth, $Columns, [string]$Gap, [switch]$NoColor)

    if ($Width -lt 12) { return (Get-SnmpFitText -Text $View.Name -Width $Width) }
    $escape = [char]27
    $status = Get-BandwidthTestPeerStatus -View $View
    $tcpStatus = if ($status -eq 'Up') { Get-BandwidthTestTcpStatus $View.Peer }
    $rates = Get-BandwidthTestViewRates $View
    $loss = Get-BandwidthTestViewLoss $View
    $label = (Format-SnmpInterfaceLabel -Name $View.Name -Width $LabelWidth).PadRight($LabelWidth)
    $inText = ''
    $outText = ''
    if ($status -eq 'Up') {
        $inText = Format-SnmpBitRateShort $rates.In
        if ($View.Kind -ne 'Source') {
            $outText = Format-SnmpBitRateShort $rates.Out
        }
    }
    if ($tcpStatus) {
        $rateWidth = $LabelWidth + $BarWidth + 15 + $Gap.Length
        if ($BarWidth -le 0 -or $rateWidth + $tcpStatus.Length -ge $Width) {
            $statusLabel = Format-SnmpInterfaceLabel -Name $View.Name -Width ([Math]::Min($LabelWidth, [Math]::Max(1, $Width - 30)))
            $message = (Get-SnmpFitText $tcpStatus ($Width - $statusLabel.Length - 2)).TrimEnd()
            if (-not $NoColor) { $message = "$escape[33m$message$escape[0m" }
            return "$statusLabel $message"
        }
    }
    if ($BarWidth -le 0) {
        return (Get-SnmpFitText "$label $inText $outText" ($Width - 1))
    }
    $bar = ' ' * $BarWidth
    $combined = $rates.In + $rates.Out
    if ($status -eq 'Up' -and $combined -gt 0) {
        $inWidth = [int][Math]::Round($BarWidth * $rates.In / $combined)
        $inGlyph, $outGlyph = if ($State.BarStyle -eq 'Ascii') { '#', ':' } else { '█', '░' }
        $inBar = $inGlyph * $inWidth
        $outBar = $outGlyph * ($BarWidth - $inWidth)
        $bar = if ($NoColor) { $inBar + $outBar } else { "$escape[96m${inBar}$escape[93m${outBar}$escape[0m" }
    }

    $worst = @($loss.In, $loss.Out) | Where-Object { $null -ne $_ } | Measure-Object -Maximum
    $bracketCode = switch ($status) {
        'Duplicate' { '1;31' }
        'Lost' { '1;31' }
        'Connecting' { '2' }
        default { if ($worst.Count -gt 0 -and $worst.Maximum -ge 1) { '1;31' } elseif ($worst.Count -gt 0 -and $worst.Maximum -gt 0) { '33' } else { '' } }
    }
    $open = if ($NoColor -or -not $bracketCode) { '[' } else { "$escape[0;${bracketCode}m[$escape[0m" }
    $close = if ($NoColor -or -not $bracketCode) { ']' } else { "$escape[0;${bracketCode}m]$escape[0m" }
    $line = "$label $($inText.PadLeft(5)) $open$bar$close $($outText.PadRight(5))"
    if ($tcpStatus) {
        return $line + $Gap + $(if ($NoColor) { $tcpStatus } else { "$escape[33m$tcpStatus$escape[0m" })
    }
    if (-not $Columns.Count) {
        return $line
    }

    if ($status -ne 'Up') {
        $message = switch ($status) {
            'Duplicate' { 'duplicate peer' }
            'Lost' { 'lost ' + (Format-BandwidthAge ($State.Clock.Elapsed.TotalSeconds - $View.Peer.DownSince)) }
            default { 'connecting' }
        }
        return $line + $Gap + $(if ($NoColor) { $message } else { "$escape[0;${bracketCode}m$message$escape[0m" })
    }
    $timing = Get-BandwidthTestViewTiming $View
    $values = @{
        'In loss' = Format-BandwidthTestLoss $loss.In
        'Out loss' = Format-BandwidthTestLoss $loss.Out
        'RTT (ms)' = if ($timing.RttCount -gt 0) { $timing.RttSumMs / $timing.RttCount }
        'In jitter (ms)' = Get-BandwidthTestJitterAverage $timing In
        'Out jitter (ms)' = Get-BandwidthTestJitterAverage $timing Out
        Streams = if ($View.Streams -gt 0) { [string]$View.Streams }
        State = [string]$View.StreamState
    }
    $codes = @{
        'In loss' = Get-BandwidthTestLossCode $loss.In
        'Out loss' = Get-BandwidthTestLossCode $loss.Out
        State = switch ($View.StreamState) { 'adapting' { '1;33' } 'steady' { '36' } }
    }
    foreach ($name in $Columns.Keys) {
        $value = $values[$name]
        $fieldWidth = $Columns[$name]
        $text = if ($null -eq $value) { '' } elseif ($name.EndsWith('(ms)')) {
            $number = $value.ToString('0.###', $script:BandwidthTestInvariant)
            if ($number.Length -gt $fieldWidth) { $value.ToString('0.0e+0', $script:BandwidthTestInvariant) } else { $number }
        } else { [string]$value }
        $line += $Gap
        if ($name -ne 'State') { $text = $text.PadLeft($fieldWidth) }
        $code = $codes[$name]
        $line += if ($NoColor -or !$code) { $text } else { "$escape[0;${code}m$text$escape[0m" }
    }
    return $line
}

function Get-BandwidthTestLiveSnapshot {
    param ($State)

    $rows = foreach ($view in $State.Views.Values) {
        $status = Get-BandwidthTestPeerStatus $view
        $row = [ordered]@{ Peer = $view.Name; Kind = $view.Kind; Status = $status }
        if ($status -eq 'Up' -and $view.Peer) {
            $row.TcpStatus = Get-BandwidthTestTcpStatus $view.Peer
        }
        if ($status -eq 'Up' -and $view.Recent.Count) {
            $rates = Get-BandwidthTestViewRates $view
            $loss = Get-BandwidthTestViewLoss $view
            $timing = Get-BandwidthTestViewTiming $view
            $row.InBps = $rates.In
            if ($view.Kind -ne 'Source') { $row.OutBps = $rates.Out }
            $row.InLossPct = $loss.In
            $row.OutLossPct = $loss.Out
            $row.RttMsAvg = if ($timing.RttCount -gt 0) { $timing.RttSumMs / $timing.RttCount }
            $row.InJitterMs = Get-BandwidthTestJitterAverage $timing In
            $row.OutJitterMs = Get-BandwidthTestJitterAverage $timing Out
            $row.Streams = $view.Streams
            $row.StreamState = $view.StreamState
            $row.Layer = $view.CurrentLayer
        }
        [pscustomobject]$row
    }
    [pscustomobject]@{
        PSTypeName = 'NetworkTools.BandwidthTestSnapshot'
        Time = [datetime]::UtcNow.ToString('o')
        Elapsed = $State.Clock.Elapsed.TotalSeconds
        Mode = $State.ModeText
        Listen = $State.ListenText
        Rows = @($rows)
        Events = @($State.Events | Select-Object -Last 5 | ForEach-Object { $_.Text })
        Error = $State.LastError
    }
}

function Format-BandwidthTestFrame {

    param ($State, [int]$Width, [int]$Height, [switch]$NoColor)

    $lines = [System.Collections.Generic.List[string]]::new()
    $total = $State.Views[$script:BandwidthTestTotalName]
    $rates = Get-BandwidthTestViewRates $total
    $loss = Get-BandwidthTestViewLoss $total
    $now = $State.Clock.Elapsed.TotalSeconds

    $outputs = @()
    if ($State.PlotIntervals.Count) { $outputs += 'svg ' + (($State.PlotIntervals | ForEach-Object { Format-BandwidthTestInterval $_ }) -join ',') }
    if ($State.CsvIntervals.Count) { $outputs += 'csv ' + (($State.CsvIntervals | ForEach-Object { Format-BandwidthTestInterval $_ }) -join ',') }
    $right1 = @()
    if ($outputs.Count) {
        $right1 += New-BandwidthSegment -Parts @((New-BandwidthPart ($outputs -join '  '))) -Priority 5
        if ($State.PlotIntervals.Count) {
            $saved = if ($null -ne $State.LastSave) { 'saved ' + (Format-BandwidthAge ($now - $State.LastSave)) + ' ago' } else { 'not saved yet' }
            $right1 += New-BandwidthSegment -Parts @((New-BandwidthPart $saved '2')) -Priority 7
        }
    }
    $right1 += New-BandwidthSegment -Parts @((New-BandwidthPart 'q quit' '2')) -Priority 8
    $left1 = @(
        (New-BandwidthSegment -Parts @((New-BandwidthPart 'bwtest' '1')) -Priority 0)
        (New-BandwidthSegment -Parts @((New-BandwidthPart $State.LocalName)) -Priority 4)
        (New-BandwidthSegment -Parts @((New-BandwidthPart $State.ModeText '36')) -Priority 1)
        (New-BandwidthSegment -Parts @((New-BandwidthPart $State.ListenText '2')) -Priority 6)
        (New-BandwidthSegment -Parts @((New-BandwidthPart (Format-BandwidthTestElapsed $State.Clock.Elapsed))) -Priority 2)
    )
    $lines.Add((Join-BandwidthHeader -Left $left1 -Right $right1 -Width $Width -NoColor:$NoColor))

    $left2 = @(
        (New-BandwidthSegment -Parts @(
                (New-BandwidthPart 'total ' '1')
                (New-BandwidthPart 'in ')
                (New-BandwidthPart (Format-SnmpBitRateShort $rates.In) '96')
                (New-BandwidthPart ' out ')
                (New-BandwidthPart (Format-SnmpBitRateShort $rates.Out) '93')
            ) -Priority 0)
        (New-BandwidthSegment -Parts @(
                (New-BandwidthPart 'loss 5s in ')
                (New-BandwidthPart (Format-BandwidthTestLoss $loss.In) (Get-BandwidthTestLossCode $loss.In))
                (New-BandwidthPart ' out ')
                (New-BandwidthPart (Format-BandwidthTestLoss $loss.Out) (Get-BandwidthTestLossCode $loss.Out))
            ) -Priority 1)
    )
    if ($total.Recent.Count) {
        $last = $total.CurrentLayer
        if ($last) { $left2 += New-BandwidthSegment -Parts @((New-BandwidthPart $last '2')) -Priority 2 }
    }
    if ($State.Mode -eq 'Interop') {
        $status = if ($State.BandwidthInteropRun) { 'test connected' } else { 'waiting for test' }
        $left2 += New-BandwidthSegment -Parts @((New-BandwidthPart $status)) -Priority 2
    } elseif ($State.Mode -eq 'Multicast') {
        $sources = @($State.Views.Values | Where-Object { $_.Kind -eq 'Source' }).Count
        $left2 += New-BandwidthSegment -Parts @((New-BandwidthPart "senders $sources")) -Priority 3
    } else {
        $up = @($State.Peers | Where-Object { $_.Up }).Count
        $left2 += New-BandwidthSegment -Parts @((New-BandwidthPart "control up $up/$($State.Peers.Count)" $(if ($up -lt $State.Peers.Count) { '33' } else { '' }))) -Priority 2
    }
    $right2 = @()
    $recent = @($State.Events | Where-Object { $now - $_.Time -lt 30 })
    if ($recent.Count) {
        $latest = $recent[-1]
        $right2 += New-BandwidthSegment -Parts @((New-BandwidthPart $latest.Text $latest.Code)) -Priority 0.5
    }
    $lines.Add((Join-BandwidthHeader -Left $left2 -Right $right2 -Width $Width -NoColor:$NoColor))

    $rows = @($State.Views.Values | Where-Object { $_.Kind -ne 'Total' })
    $labelWidth = 4
    foreach ($view in $rows) {
        $labelWidth = [Math]::Max($labelWidth, $view.Name.Length)
    }
    $labelWidth = [Math]::Min($labelWidth, 32)
    $columns = [ordered]@{}
    $gap = if ($Width -ge 105) { '  ' } else { ' ' }
    if ($Width -ge 60) {
        $columns['In loss'] = 7
        $columns['Out loss'] = 8
        if ($Width -ge 76 -and $State.Mode -ne 'Multicast' -and $State.Direction -ne 'Receive') { $columns['RTT (ms)'] = 8 }
        if ($Width -ge 120) {
            $columns['In jitter (ms)'] = 14
            $columns['Out jitter (ms)'] = 15
        }
        if ($Width -ge 76) { $columns['Streams'] = 7 }
        $columns['State'] = 8
    }
    $metricsWidth = ($columns.Values | Measure-Object -Sum).Sum + $gap.Length * $columns.Count
    $available = $Width - 1 - $metricsWidth
    $labelWidth = [Math]::Min($labelWidth, [Math]::Max(4, $available - 23))
    $barWidth = [Math]::Min(48, $available - $labelWidth - 15)
    if ($barWidth -gt 0) {
        $heading = 'Peer'.PadRight($labelWidth) + '    In ' + (' ' * ($barWidth + 2)) + ' Out  '
        foreach ($name in $columns.Keys) {
            $heading += $gap + $(if ($name -eq 'State') { $name } else { $name.PadLeft($columns[$name]) })
        }
        $lines.Add($heading)
    } else { $lines.Add('') }
    $layout = @{ Width = $Width; LabelWidth = $labelWidth; BarWidth = $barWidth; Columns = $columns; Gap = $gap; NoColor = $NoColor }
    if ($rows.Count -eq 0) {
        $waiting = if ($State.Mode -eq 'Multicast') { ' Waiting for packets from other senders...' } else { ' Waiting for peers...' }
        $lines.Add((Get-SnmpFitText -Text $waiting -Width $Width))
    }
    $room = [Math]::Max(1, $Height - $lines.Count - $(if ($State.ShowTotal) { 2 } else { 0 }) - 1)
    foreach ($view in ($rows | Select-Object -First $room)) {
        $lines.Add((Format-BandwidthTestRow -State $State -View $view @layout))
    }
    if ($rows.Count -gt $room) {
        $lines.Add((Get-SnmpFitText -Text " ... $($rows.Count - $room) more (make the terminal taller)" -Width $Width))
    }
    if ($State.ShowTotal -and $total) {
        $lines.Add('')
        $totalView = $total.Clone()
        $totalView.Name = 'total'
        $lines.Add((Format-BandwidthTestRow -State $State -View $totalView @layout))
    }
    $status = @(Get-BandwidthTestOutputStatus $State)
    if ($State.ConfirmQuit -and -not $status.Count) { $State.ConfirmQuit = $false }
    $alerts = @(
        if ($State.ConfirmQuit) { 'Quit? [Y] discard unsaved data   [N] keep retrying (default)' }
        if ($State.Omitted) { "$($State.Omitted) output records omitted" }
        if ($status.Count) {
            "Retrying output | $([Math]::Ceiling($State.BufferedBytes / 1KB)) KiB buffered"
            $status
        }
        if ($State.LastError) { $State.LastError }
    )
    for ($i = $alerts.Count - 1; $i -ge 0; $i--) {
        $message = Get-SnmpFitText -Text $alerts[$i] -Width $Width
        $lines.Insert(0, $(if ($NoColor) { $message } else { "$([char]27)[1;31m$message$([char]27)[0m" }))
    }
    return , @($lines | Select-Object -First ([Math]::Max(0, $Height)))
}

function Invoke-BandwidthTestKey {

    param ($State, [System.ConsoleKeyInfo]$Key)

    $quit = $Key.Key -in [ConsoleKey]::Escape, [ConsoleKey]::Q -or
        ($Key.Key -eq [ConsoleKey]::C -and ($Key.Modifiers -band [ConsoleModifiers]::Control))
    if ($State.ConfirmQuit -or $quit) {
        $atRisk = @(Get-BandwidthTestOutputStatus $State).Count -gt 0
        if ($State.ConfirmQuit -and $atRisk) {
            if ($Key.Key -eq [ConsoleKey]::Y) {
                $State.DiscardConfirmed = $true
                return $false
            }
            if ($Key.Key -in [ConsoleKey]::N, [ConsoleKey]::Enter, [ConsoleKey]::Escape) { $State.ConfirmQuit = $false }
            return $true
        }
        $State.ConfirmQuit = $quit -and $atRisk
        if ($quit) { return $atRisk }
    }
    return $true
}

function Add-BandwidthTestEvent {
    param ($State, [string]$Text, [string]$Code = '')

    $State.Events.Add(@{ Time = $State.Clock.Elapsed.TotalSeconds; Text = $Text; Code = $Code })
    while ($State.Events.Count -gt 50) {
        $State.Events.RemoveAt(0)
    }
    Write-Verbose $Text
}

function ConvertFrom-BandwidthTestMessage {
    param ([string]$Line)

    try {
        $message = ConvertFrom-Json -InputObject $Line -NoEnumerate -Depth 8 -ErrorAction Stop
    } catch {
        return $null
    }
    if ($message -isnot [PSCustomObject] -or $message.type -isnot [string] -or
        $message.type -cnotmatch '\A(?:hello|data|stats|stream_reject|peer_busy|bye|reverse_open|reverse_data|reverse_ready|reverse_failed)\z') {
        return $null
    }
    return $message
}

function ConvertFrom-BandwidthTestHex {
    param ($Text)

    $value = [uint64]0
    if ($Text -is [string] -and $Text -cmatch '\A[0-9a-fA-F]{16}\z' -and
        [uint64]::TryParse($Text, [System.Globalization.NumberStyles]::HexNumber, $script:BandwidthTestInvariant, [ref]$value)) {
        return $value
    }
    return $null
}

function New-BandwidthTestHello {
    param ($State)

    $limit = [Math]::Min([int]$State.MaxStreams, [int]$State.MaxPerPeer)
    [ordered]@{
        type      = 'hello'
        v         = $script:BandwidthTestProtocolVersion
        id        = $State.InstanceId
        token     = $State.Token.ToString('x16')
        key       = $State.Key.ToString('x16')
        port      = $State.Port
        name      = [Environment]::MachineName
        direction = $State.Direction ?? 'Both'
        transport = if ($State.Mode -eq 'Udp') { 'udp' } else { 'tcp' }
        steer     = 1
        reverse_tcp = 1
        stream_limit = $limit
        stream_want = if ($State.Direction -eq 'Receive' -or $State.Mode -eq 'Udp') { 0 } elseif ($State.Streams) {
            [Math]::Min($State.Streams, $limit)
        } elseif ($State.Mode -eq 'Saturate') { [Math]::Min(2, $limit) } else { 1 }
    } | ConvertTo-Json -Compress
}

function Test-BandwidthTestHello {
    param ($State, $Peer, $Hello)

    if ((Test-BandwidthTestInteger $Hello.v) -and $Hello.v -ne $script:BandwidthTestProtocolVersion) {
        Add-BandwidthTestEvent $State "$($Peer.Name) speaks protocol version $($Hello.v), expected $script:BandwidthTestProtocolVersion" '1;31'
        return $false
    }
    if (-not (Test-BandwidthTestHelloHeader $Hello 'hello' $Peer.Port) -or
        $Hello.id -isnot [string] -or $Hello.id -cnotmatch '\A[0-9a-fA-F]{32}\z' -or
        $Hello.name -isnot [string] -or $Hello.name.Length -lt 1 -or $Hello.name.Length -gt 255 -or
        $Hello.name -match '\p{Cc}' -or
        ($null -ne $Hello.direction -and ($Hello.direction -isnot [string] -or $Hello.direction -notin 'Both', 'Send', 'Receive'))) {
        return $false
    }
    if ($Hello.id -eq $State.InstanceId) {
        Add-BandwidthTestEvent $State "$($Peer.Name) is this instance; give the other end's address" '1;31'
        return $false
    }
    if ($null -eq (ConvertFrom-BandwidthTestHex $Hello.token) -or $null -eq (ConvertFrom-BandwidthTestHex $Hello.key)) {
        return $false
    }
    return $true
}

function Test-BandwidthTestInteger {
    param ($Value)

    return ($Value -is [int] -or $Value -is [long])
}

function Test-BandwidthTestNonnegativeNumber {
    param ($Value)

    return (($Value -is [double] -or (Test-BandwidthTestInteger $Value)) -and
        [double]::IsFinite([double]$Value) -and $Value -ge 0)
}

function Test-BandwidthTestHelloHeader {
    param ($Message, [string]$Type, [int]$PeerPort)

    return ($Message.type -is [string] -and $Message.type -ceq $Type -and
        (Test-BandwidthTestInteger $Message.v) -and $Message.v -eq $script:BandwidthTestProtocolVersion -and
        (Test-BandwidthTestInteger $Message.port) -and $Message.port -eq $PeerPort)
}

function Get-BandwidthTestLiveChannel {
    param ($Peer)

    $fallback = $null
    foreach ($wrapper in $Peer.Channels) {
        if (-not $wrapper.Hello -or $wrapper.Channel.Closed) { continue }
        if (-not $fallback) { $fallback = $wrapper }
        if ($wrapper.Preferred -and $wrapper.Hello.id -eq $fallback.Hello.id -and
            $wrapper.Key -eq $fallback.Key -and $wrapper.Token -eq $fallback.Token) { return $wrapper }
    }
    return $fallback
}

function Set-BandwidthTestBudgetShares {
    param ($State, $Requests, [string]$DemandField, [string]$ShareField)

    $remaining = [long]$State.MaxStreams
    $waiting = $Requests.Count
    foreach ($request in ($Requests | Sort-Object $DemandField, @{ Expression = "Bidirectional"; Descending = $true }, Name)) {
        $share = [Math]::Min($request.$DemandField, [long][Math]::Ceiling($remaining / $waiting))
        $request.Peer[$ShareField] = [int]$share
        $remaining -= $share
        $waiting--
    }
    if ($remaining -gt 0) {
        foreach ($request in $Requests) {
            $request.Peer[$ShareField] = [int][Math]::Min([long]$State.MaxPerPeer, $request.Peer[$ShareField] + $remaining)
        }
    }
}

function Update-BandwidthTestBudgetShares {
    param ($State)

    $requests = @(foreach ($peer in $State.Peers) {
        if (-not $peer.Up) { $peer.PairBudget = $peer.PairOffer = $null; continue }
        $outgoing = [int]$peer.Plan.StreamWant
        $incoming = $peer.RemoteStats.StreamWant ?? $peer.RemoteStreamWant
        if ($null -eq $incoming -and $State.Direction -ne 'Send' -and $peer.Direction -ne 'Receive' -and $peer.RemoteDataTransport -ne 'udp') {
            $incoming = [Math]::Max(2, $peer.Sinks.Count)
        }
        $demand = [Math]::Min([long]$State.MaxPerPeer, [long]$outgoing + [long]$incoming)
        if ($null -ne $peer.RemoteStreamLimit) { $demand = [Math]::Min($demand, [long]$peer.RemoteStreamLimit) }
        $feasible = if ($null -ne $peer.RemoteStats.PairBudget) {
            [Math]::Min($demand, [long]$peer.RemoteStats.PairBudget)
        } else { $demand }
        [pscustomobject]@{ Peer = $peer; Demand = $demand; Feasible = $feasible
            Bidirectional = $outgoing -gt 0 -and $incoming -gt 0; Name = $peer.Name }
    })
    if (-not $requests.Count) { return }
    Set-BandwidthTestBudgetShares $State $requests Demand PairOffer
    if (@($requests | Where-Object { $_.Feasible -lt $_.Demand }).Count) {
        Set-BandwidthTestBudgetShares $State $requests Feasible PairBudget
        foreach ($request in $requests) {
            $peer = $request.Peer
            $peer.PairOffer = [Math]::Max([int]$peer.PairOffer, [int]$peer.PairBudget)
        }
    } else {
        foreach ($request in $requests) { $request.Peer.PairBudget = $request.Peer.PairOffer }
    }
}

function Get-BandwidthTestStreamRoom {
    param ($State, $Peer)

    $used = 0L
    foreach ($other in $State.Peers) {
        $used += $other.Pumps.Count + $other.Sinks.Count + $other.ReverseRequests.Count + $other.ReverseDials.Count
    }
    $pairRoom = [long]($Peer.PairBudget ?? $State.MaxPerPeer) - $Peer.Pumps.Count - $Peer.Sinks.Count -
        $Peer.ReverseRequests.Count - $Peer.ReverseDials.Count
    return [int][Math]::Max(0L, [Math]::Min(([long]$State.MaxStreams - $used), $pairRoom))
}

function Get-BandwidthTestPumpLimit {
    param ($State, $Peer)

    $room = Get-BandwidthTestStreamRoom $State $Peer
    $sending = $Peer.Pumps.Count + $Peer.ReverseRequests.Count
    $receiving = $Peer.Sinks.Count + $Peer.ReverseDials.Count
    $capacity = [long]($Peer.PairBudget ?? ($sending + $receiving + $room))
    if ($null -ne $Peer.RemoteStreamLimit) { $capacity = [Math]::Min($capacity, [long]$Peer.RemoteStreamLimit) }
    $stats = $Peer.RemoteStats
    if ($null -ne $stats.PairBudget) { $capacity = [Math]::Min($capacity, [long]$stats.PairBudget) }
    elseif ($null -ne $stats.StreamLimit) {
        $capacity = [Math]::Min($capacity, [long]$receiving + [Math]::Max($sending, [int]$stats.StreamLimit))
    }

    $share = $capacity
    $want = $stats.StreamWant ?? $Peer.RemoteStreamWant
    if ($Peer.Plan) {
        $bidirectional = $State.Direction -eq 'Both' -and $Peer.Direction -eq 'Both'
        $Peer.Plan.PeerWaiting = $bidirectional -and $want -gt $receiving -and [long]$sending + $want -gt $capacity
        $Peer.Plan.BudgetInUse = $bidirectional -and [long]$sending + [Math]::Max($receiving, [int]$want) -ge $capacity
    }
    if ($State.Direction -eq 'Both' -and $Peer.Direction -eq 'Both' -and $want -gt 0) {
        $half = [long][Math]::Floor($capacity / 2)
        if ($capacity % 2 -and [string]::CompareOrdinal($State.InstanceId, $Peer.PeerId) -lt 0) { $half++ }
        $share = [Math]::Max($half, $capacity - $want)
    }
    $available = $sending + $room
    if ($null -ne $Peer.RejectedAtUs -and
        ($null -eq $stats.StreamLimit -or $stats.GoodputTime -le $Peer.RejectedAtUs)) {
        $available = $sending
    } elseif ($null -ne $stats.StreamLimit) {
        $available = [Math]::Min($available, [Math]::Max($sending, [int]$stats.StreamLimit))
    }
    if ($null -ne $Peer.LegacyStreamLimit) { $available = [Math]::Min($available, [int]$Peer.LegacyStreamLimit) }
    return [int][Math]::Min($share, [long]$available)
}

function Test-BandwidthTestDataHello {
    param ($State, $Peer, $Message)

    if ($State.Direction -eq 'Send' -or -not (Test-BandwidthTestHelloHeader $Message 'data' $Peer.Port)) {
        return $false
    }
    if ($null -ne $Message.flow) {
        if (-not (Test-BandwidthTestInteger $Message.flow) -or $Message.flow -le 0 -or $Message.flow -gt [int]::MaxValue) {
            return $false
        }
        foreach ($entry in $Peer.Sinks) {
            if ($entry.Sink.Alive -and $entry.Sink.Id -eq $Message.flow) { return $false }
        }
    }
    $live = Get-BandwidthTestLiveChannel $Peer
    $key = ConvertFrom-BandwidthTestHex $Message.key
    if (-not $live -or $live.Hello.direction -eq 'Receive' -or $null -eq $key -or $key -ne $live.Key) {
        return $false
    }
    $token = ConvertFrom-BandwidthTestHex $Message.token
    return ($null -ne $token -and $State.Engine.Wire::TokensEqual($State.Token, $token))
}

function Find-BandwidthTestPeer {
    param ($State, [System.Net.IPAddress]$Address, $PeerPort)

    $address = [ipaddress](Get-BandwidthTestAddressText $Address)
    $unconnected = $null
    foreach ($candidate in $State.Peers) {
        if ($candidate.DuplicateOf) { continue }
        if ($null -ne $PeerPort -and $candidate.Port -ne $PeerPort) { continue }
        if ($candidate.Up) {
            if ($candidate.Endpoint.Address.Equals($address)) { return $candidate }
            continue
        }
        if ($candidate.Channels.Count) {
            $live = Get-BandwidthTestLiveChannel $candidate
            if ($live.RemoteAddress) {
                if ($live.RemoteAddress.Equals($address)) { return $candidate }
                continue
            }
        }
        if (!$unconnected -and ($candidate.Endpoint.Address.Equals($address) -or $candidate.Addresses -contains $address)) {
            $unconnected = $candidate
        }
    }
    return $unconnected
}

function Test-BandwidthTestControlCapacity {
    param ($State, $Peer)

    if ($Peer.Channels.Count + [int]($null -ne $Peer.Connect) -ge 2) {
        return $false
    }
    $count = 0
    foreach ($candidate in $State.Peers) {
        $count += $candidate.Channels.Count + [int]($null -ne $candidate.Connect)
        if ($count -ge $script:BandwidthTestMaxControlChannels) {
            return $false
        }
    }
    return $true
}

function Add-BandwidthTestControlChannel {
    param ($State, $Peer, [System.Net.Sockets.Socket]$Socket, $Hello, [double]$Now)

    $remoteAddress = [ipaddress](Get-BandwidthTestAddressText $Socket.RemoteEndPoint.Address)
    if ($Peer.Up -and !$remoteAddress.Equals($Peer.Endpoint.Address)) { return $false }
    if (-not (Test-BandwidthTestControlCapacity $State $Peer)) {
        if ($Hello -and $Peer.Up -and $Hello.id -ceq $Peer.PeerId -and
            (ConvertFrom-BandwidthTestHex $Hello.key) -eq $Peer.PeerKey -and
            (ConvertFrom-BandwidthTestHex $Hello.token) -eq $Peer.PeerToken) {
            $notice = @{ type = 'peer_busy'; id = $State.InstanceId } | ConvertTo-Json -Compress
            $Socket.Blocking = $false
            try { [void]$Socket.Send([Text.Encoding]::UTF8.GetBytes($notice + "`n")) }
            catch [Net.Sockets.SocketException] { }
        }
        return $false
    }
    $channel = $State.Engine.ControlChannel::new($Socket, $Peer.Transport, $State.PacketObserver, $Peer.Name)
    if (-not $channel.Send((New-BandwidthTestHello $State))) {
        $channel.Dispose()
        return $false
    }
    $wrapper = @{
        LocalAddress     = $Socket.LocalEndPoint.Address
        RemoteAddress    = $remoteAddress
        Channel          = $channel
        Hello            = $Hello
        Token            = ConvertFrom-BandwidthTestHex $Hello.token
        Key              = ConvertFrom-BandwidthTestHex $Hello.key

        Preferred        = $Hello -and [string]::CompareOrdinal($State.InstanceId, $Hello.id) -gt 0
        Inbound          = $null -ne $Hello
        LastValidMessage = $Now
        RemoteStats      = $null
    }
    try { $channel.Start() } catch { $channel.Dispose(); throw }
    $Peer.Channels.Add($wrapper)
    return $true
}

function Update-BandwidthTestAccepts {

    param ($State, [double]$Now)

    $accepted = 0
    $byAddress = @{}
    foreach ($pending in $State.Pending) { $byAddress[$pending.Address]++ }
    $perAddress = [Math]::Max(1, [Math]::Min(16, [int][Math]::Floor($script:BandwidthTestMaxPendingConnections / [Math]::Max(1, $State.Peers.Count))))
    while ($accepted -lt 16 -and $State.Listener.Pending()) {
        $accepted++
        $socket = $null
        try {
            $socket = $State.Listener.AcceptSocket()
            $address = $socket.RemoteEndPoint.Address
            $addressKey = Get-BandwidthTestAddressText $address
            if ($State.Pending.Count -lt $script:BandwidthTestMaxPendingConnections -and $byAddress[$addressKey] -lt $perAddress -and
                (Find-BandwidthTestPeer -State $State -Address $address -PeerPort $null)) {
                $readerType = $State.Engine.LineReader
                $State.Pending.Add(@{ Socket = $socket; Reader = $readerType::new($State.Engine.Wire::MaxControlLineBytes); Since = $Now; Address = $addressKey })
                $byAddress[$addressKey]++
                $socket = $null
            }
        } catch {
            if (-not (Test-BandwidthTestConnectionReset $_.Exception)) { throw }
        } finally {
            if ($socket) { $socket.Dispose() }
        }
    }
    foreach ($pending in @($State.Pending)) {
        if ($Now - $pending.Since -gt 3 -or $pending.Reader.Failed) {
            [void]$State.Pending.Remove($pending)
            $pending.Socket.Dispose()
        } elseif ($pending.Reader.Poll($pending.Socket)) {
            [void]$State.Pending.Remove($pending)
            try { Receive-BandwidthTestConnection -State $State -Socket $pending.Socket -Line $pending.Reader.Line -Now $Now }
            catch { if (-not (Test-BandwidthTestConnectionReset $_.Exception)) { throw } }
        }
    }
}

function Test-BandwidthTestConnectionReset {
    param ([Exception]$Exception)
    $cause = $Exception.GetBaseException()
    return ($cause -is [Net.Sockets.SocketException] -and $cause.SocketErrorCode -in 'ConnectionAborted', 'ConnectionReset')
}

function Add-BandwidthTestTcpSink {
    param ($State, $Peer, [System.Net.Sockets.Socket]$Socket, [int]$Flow, [uint64]$Key)

    $sink = $State.Engine.TcpSink::new($Socket, $Peer.RxCounter, $script:BandwidthTestDataIdleMilliseconds, $Flow,
        $Peer.Transport, $State.PacketObserver, $Peer.Name)
    try { $sink.Start() } catch {
        $sink.Dispose()
        throw
    }
    $Peer.Sinks.Add(@{ Sink = $sink; Key = $Key })
    $Peer.TcpInEverUp = $true
    $Peer.ReverseInError = $null
}

function Receive-BandwidthTestConnection {

    param ($State, [System.Net.Sockets.Socket]$Socket, [string]$Line, [double]$Now)

    $keep = $false
    try {
        $remote = $Socket.RemoteEndPoint
        $message = if ($Line) { ConvertFrom-BandwidthTestMessage $Line } else { $null }
        if (-not $message -or -not (Test-BandwidthTestInteger $message.port)) {
            return
        }
        $target = Find-BandwidthTestPeer -State $State -Address $remote.Address -PeerPort $message.port
        if (-not $target) {
            return
        }
        if ($message.type -ceq 'hello' -and (Test-BandwidthTestHello $State $target $message)) {
            $keep = Add-BandwidthTestControlChannel $State $target $Socket $message $Now
        } elseif ($message.type -ceq 'data' -and (Test-BandwidthTestDataHello $State $target $message)) {
            if ((Get-BandwidthTestStreamRoom $State $target) -eq 0) {
                $live = Get-BandwidthTestLiveChannel $target
                if ($message.flow -and (Test-BandwidthTestInteger $live.Hello.stream_limit) -and $live.Hello.stream_limit -gt 0) {
                    $notice = @{ type = 'stream_reject'; flow = $message.flow; at_us = $State.Engine.Wire::NowMicroseconds()
                        key = $State.Key.ToString('x16'); id = $State.InstanceId }
                    [void]$live.Channel.SendRefusal(($notice | ConvertTo-Json -Compress))
                }
                return
            }
            Add-BandwidthTestTcpSink $State $target $Socket $message.flow (ConvertFrom-BandwidthTestHex $message.key)
            $keep = $true
        } elseif ($message.type -ceq 'reverse_data') {
            $keep = Receive-BandwidthTestReverseData $State $target $Socket $message $Now
        }
    } finally {
        if (-not $keep) {
            $Socket.Dispose()
        }
    }
}

function Update-BandwidthTestConnect {

    param ($State, $Peer, [double]$Now)

    $attempt = $Peer.Connect
    if ($attempt) {
        if (-not $attempt.Task.IsCompleted) {
            if ($Now - $attempt.Started -gt 10) {
                $attempt.Socket.Dispose()
                $Peer.Connect = $null
                $Peer.NextConnect = $Now + 1
            }
            return
        }
        $Peer.Connect = $null
        $transferred = $false
        try {
            $transferred = $attempt.Task.IsCompletedSuccessfully -and (Add-BandwidthTestControlChannel $State $Peer $attempt.Socket $null $Now)
        } catch {
            if (-not (Test-BandwidthTestConnectionReset $_.Exception)) { throw }
        } finally {
            if (-not $transferred) {
                $attempt.Socket.Dispose()
                $Peer.NextConnect = $Now + 1
            }
        }
        return
    }
    if ($Peer.Channels.Count -eq 0 -and $Now -ge $Peer.NextConnect -and
        (Test-BandwidthTestControlCapacity $State $Peer)) {
        $address = $Peer.Addresses[$Peer.NextAddress]
        $Peer.NextAddress = ($Peer.NextAddress + 1) % $Peer.Addresses.Count
        $target = [net.IPEndPoint]::new($address, $Peer.Port)
        $socket = $null
        try {
            $socket = $State.Engine.Wire::NewTcpSocket($target.AddressFamily, $State.LocalAddress)
            $Peer.Connect = @{ Socket = $socket; Task = [Net.Sockets.SocketTaskExtensions]::ConnectAsync($socket, $target); Started = $Now }
        } catch [net.sockets.SocketException] {
            if ($socket) { $socket.Dispose() }
            $Peer.NextConnect = $Now + 1
        }
    }
}

function New-BandwidthTestTcpPump {
    param ($State, $Peer, [int]$Id, [byte[]]$Hello)

    $pumpType = $State.Engine.TcpPump
    return $pumpType::new($Peer.Endpoint, $Hello, $Peer.TcpTxCounter, $Peer.Limiter, $State.LocalAddress, $Id, $Peer.Transport, $State.PacketObserver, $Peer.Name)
}

function Test-BandwidthTestReverseFrame {
    param ($Message)

    return ($Message.rid -is [string] -and $Message.rid -cmatch '\A[0-9a-f]{32}\z' -and
        (Test-BandwidthTestInteger $Message.flow) -and $Message.flow -gt 0 -and $Message.flow -le [int]::MaxValue)
}

function Test-BandwidthTestReverseChannel {
    param ($Peer, $Wrapper)

    return ($Peer.Up -and $Wrapper.Hello.id -ceq $Peer.PeerId -and -not $Wrapper.Channel.Closed -and
        $Wrapper.Key -eq $Peer.PeerKey -and $Wrapper.Token -eq $Peer.PeerToken -and
        (Test-BandwidthTestInteger $Wrapper.Hello.reverse_tcp) -and $Wrapper.Hello.reverse_tcp -eq 1)
}

function Get-BandwidthTestReverseChannel {
    param ($Peer)

    foreach ($wrapper in $Peer.Channels) {
        if ($wrapper.Inbound -and (Test-BandwidthTestReverseChannel $Peer $wrapper)) { return $wrapper }
    }
}

function Receive-BandwidthTestReverseData {
    param ($State, $Peer, [System.Net.Sockets.Socket]$Socket, $Message, [double]$Now)

    if (-not $Peer.Up -or -not $Peer.ReverseMode -or
        -not (Test-BandwidthTestHelloHeader $Message 'reverse_data' $Peer.Port) -or
        -not (Test-BandwidthTestReverseFrame $Message) -or $Message.id -cne $Peer.PeerId -or
        (ConvertFrom-BandwidthTestHex $Message.key) -ne $Peer.PeerKey) { return $false }
    $token = ConvertFrom-BandwidthTestHex $Message.token
    if ($null -eq $token -or -not $State.Engine.Wire::TokensEqual($State.Token, $token)) { return $false }
    $request = $Peer.ReverseRequests[$Message.rid]
    if (-not $request -or $request.Flow -ne $Message.flow -or $Now -ge $request.Deadline) { return $false }

    $Peer.ReverseRequests.Remove($Message.rid)
    $ready = @{ type = 'reverse_ready'; rid = $Message.rid; flow = $request.Flow } | ConvertTo-Json -Compress
    $header = [Text.Encoding]::UTF8.GetBytes($ready + [char]10)
    $pump = $State.Engine.TcpPump::new($Socket, $header, $Peer.TcpTxCounter, $Peer.Limiter, $request.Flow,
        $Peer.Transport, $State.PacketObserver, $Peer.Name)
    try { $pump.Start() } catch {
        $pump.Dispose()
        throw
    }
    $Peer.Pumps.Add($pump)
    return $true
}

function New-BandwidthTestReverseDial {
    param ($State, [net.IPEndPoint]$Endpoint, [byte[]]$Header)

    $socket = $State.Engine.Wire::NewTcpSocket($Endpoint.AddressFamily, $State.LocalAddress)
    try {
        return @{ Socket = $socket; Task = $State.Engine.Wire::ConnectAndSendAsync($socket, $Endpoint, $Header)
            Reader = $State.Engine.LineReader::new($State.Engine.Wire::MaxControlLineBytes) }
    } catch {
        $socket.Dispose()
        throw
    }
}

function Send-BandwidthTestReverseFailure {
    param ($Wrapper, [string]$RequestId, [int]$Flow, [string]$Reason)

    if ($Wrapper) {
        $notice = @{ type = 'reverse_failed'; rid = $RequestId; flow = $Flow; reason = $Reason }
        [void]$Wrapper.Channel.Send(($notice | ConvertTo-Json -Compress))
    }
}

function Update-BandwidthTestReverseControl {
    param ($State, $Peer, $Wrapper, $Message, [double]$Now)

    if (-not (Test-BandwidthTestReverseChannel $Peer $Wrapper) -or
        -not (Test-BandwidthTestReverseFrame $Message)) { return }

    if ($Message.type -ceq 'reverse_failed') {
        if ($Message.reason -isnot [string]) { return }
        $request = $Peer.ReverseRequests[$Message.rid]
        $reason = switch -CaseSensitive ($Message.reason) {
            'busy' { 'peer has no receive stream slot' }
            'connect' { 'peer could not open the data socket' }
            'handshake' { 'data socket setup did not complete' }
        }
        if ($request -and $request.Flow -eq $Message.flow -and $reason) {
            $Peer.ReverseRequests.Remove($Message.rid)
            $Peer.PumpError = "Reverse TCP failed: $reason"
            $Peer.NextPump = $Now + 1 + 0.5 * [Random]::Shared.NextDouble()
            $Wrapper.LastValidMessage = $Now
        }
        return
    }
    if ($Wrapper.Inbound -or $State.Mode -eq 'Udp' -or -not $Peer.ExpectTcpIn -or
        $Message.flow -le $Peer.ReverseLastFlow -or $Peer.ReverseDials.ContainsKey($Message.rid)) { return }
    $Peer.ReverseLastFlow = $Message.flow
    $Wrapper.LastValidMessage = $Now
    if ($Peer.ReverseDials.Count -ge $script:BandwidthTestReverseBatchSize -or
        (Get-BandwidthTestStreamRoom $State $Peer) -eq 0) {
        Send-BandwidthTestReverseFailure $Wrapper $Message.rid $Message.flow 'busy'
        return
    }
    foreach ($entry in $Peer.Sinks) {
        if ($entry.Sink.Alive -and $entry.Sink.Id -eq $Message.flow) { return }
    }

    $hello = @{ type = 'reverse_data'; v = $script:BandwidthTestProtocolVersion; id = $State.InstanceId
        token = $Peer.PeerToken.ToString('x16'); key = $State.Key.ToString('x16'); port = $State.Port
        rid = $Message.rid; flow = $Message.flow } | ConvertTo-Json -Compress
    try {
        $attempt = New-BandwidthTestReverseDial $State $Peer.Endpoint ([Text.Encoding]::UTF8.GetBytes($hello + [char]10))
    } catch [Net.Sockets.SocketException] {
        $Peer.ReverseInError = 'Reverse TCP could not open the data socket'
        Send-BandwidthTestReverseFailure $Wrapper $Message.rid $Message.flow 'connect'
        return
    }
    $attempt.Flow = $Message.flow
    $attempt.Deadline = $Now + $script:BandwidthTestReverseDialSeconds
    $Peer.ReverseDials[$Message.rid] = $attempt
}

function Update-BandwidthTestReverseDials {
    param ($State, $Peer, $Live, [double]$Now)

    foreach ($requestId in @($Peer.ReverseDials.Keys)) {
        $attempt = $Peer.ReverseDials[$requestId]
        $failure = $null
        if ($attempt.Task.IsFaulted -or $attempt.Task.IsCanceled) {
            if ($attempt.Task.IsFaulted) { $null = $attempt.Task.Exception }
            $failure = 'connect'
        } elseif ($Now -ge $attempt.Deadline) {
            $failure = if ($attempt.Task.IsCompletedSuccessfully) { 'handshake' } else { 'connect' }
        } elseif ($attempt.Task.IsCompletedSuccessfully -and $attempt.Reader.Poll($attempt.Socket)) {
            $ready = ConvertFrom-BandwidthTestMessage $attempt.Reader.Line
            if ($ready.type -ceq 'reverse_ready' -and $ready.rid -ceq $requestId -and
                (Test-BandwidthTestReverseFrame $ready) -and $ready.flow -eq $attempt.Flow) {
                $Peer.ReverseDials.Remove($requestId)
                try { Add-BandwidthTestTcpSink $State $Peer $attempt.Socket $attempt.Flow $Peer.PeerKey } catch {
                    $attempt.Socket.Dispose()
                    throw
                }
                continue
            }
            $failure = 'handshake'
        } elseif ($attempt.Reader.Failed) {
            $failure = 'handshake'
        }
        if ($failure) {
            $Peer.ReverseDials.Remove($requestId)
            $attempt.Socket.Dispose()
            $Peer.ReverseInError = if ($failure -eq 'connect') { 'Reverse TCP could not open the data socket' }
                else { 'Reverse TCP data socket setup did not complete' }
            Send-BandwidthTestReverseFailure $Live $requestId $attempt.Flow $failure
        }
    }
}

function Set-BandwidthTestPumpCount {
    param ($State, $Peer, [int]$Count, [double]$Now)

    if ($null -ne $Peer.LegacyStreamLimit -and $Now -ge $Peer.LegacyRetryAt) { $Peer.LegacyStreamLimit = $null }
    $failed = $false
    foreach ($pump in @($Peer.Pumps)) {
        if ($pump.State -eq 'Failed' -or $pump.State -eq 'Stopped') {
            if ($pump.Error) {
                $Peer.PumpError = if ($Peer.ReverseMode) { "Reverse TCP failed: $($pump.Error)" } else { $pump.Error }
            }
            if ($pump.ConnectFailed) { $Peer.DirectConnectFailed = $true }
            $pump.Dispose()
            [void]$Peer.Pumps.Remove($pump)
            $Peer.NextPump = $Now + 1
            $failed = $true
        }
    }
    $reverseChannel = if ($Peer.RemoteDataTransport -ceq 'tcp' -and $Peer.DirectConnectFailed) {
        Get-BandwidthTestReverseChannel $Peer
    }
    if (-not $Peer.ReverseMode -and $reverseChannel -and $Peer.Pumps.Count -eq 0) {
        $Peer.ReverseMode = $true
        $Peer.PumpError = "Trying reverse TCP. $($Peer.PumpError)"
    }
    if ($Peer.ReverseMode) {
        foreach ($requestId in @($Peer.ReverseRequests.Keys)) {
            if ($Now -lt $Peer.ReverseRequests[$requestId].Deadline) { continue }
            $Peer.ReverseRequests.Remove($requestId)
            $Peer.PumpError = 'Reverse TCP failed: request timed out'
            $Peer.NextPump = $Now + 1 + 0.5 * [Random]::Shared.NextDouble()
        }
    }
    if ($failed -and $Peer.Up -and $null -eq $Peer.RemoteStreamLimit) {
        $Peer.LegacyStreamLimit = $Peer.Pumps.Count
        $Peer.LegacyDelay = [Math]::Clamp(2.0 * $Peer.LegacyDelay, 5.0, 60.0)
        $Peer.LegacyRetryAt = $Now + $Peer.LegacyDelay
    } elseif ($Peer.LegacyDelay -and $Now -gt $Peer.LegacyRetryAt + 60) {
        $Peer.LegacyDelay = 0
    }
    $available = Get-BandwidthTestPumpLimit $State $Peer
    $target = [Math]::Min($available, $Count)
    $blocked = $available -eq 0 -and $Peer.Plan.StreamWant -gt 0
    if ($blocked -and -not $Peer.BudgetBlocked) {
        Add-BandwidthTestEvent $State "$($Peer.Name) waiting for an outbound stream slot"
    }
    $Peer.BudgetBlocked = $blocked
    $Peer.RampPending = $false
    if ($Peer.Pumps.Count -gt $available) {
        if ($Now -lt $Peer.NextBudgetRelease) { return }
        $Peer.NextBudgetRelease = $Now + $script:BandwidthTestStatsInterval
        $target = [Math]::Max($target, $Peer.Pumps.Count - 1)
    }
    if ($Peer.ReverseRequests.Count) {
        foreach ($requestId in @($Peer.ReverseRequests.Keys)) {
            if ($Peer.Pumps.Count + $Peer.ReverseRequests.Count -le $target) { break }
            $Peer.ReverseRequests.Remove($requestId)
        }
    }
    while ($Peer.Pumps.Count -gt $target) {
        $index = $Peer.Pumps.Count - 1
        $Peer.Pumps[$index].Dispose()
        $Peer.Pumps.RemoveAt($index)
    }
    if ($Peer.Pumps.Count -ge $target -or $Now -lt $Peer.NextPump) { return }
    if ($Peer.ReverseMode) {
        if (-not $reverseChannel) { return }
        if ($Peer.NextFlowId -eq [int]::MaxValue) {
            $Peer.PumpError = 'Reverse TCP failed: flow ID limit reached'
            return
        }
        $pending = $Peer.ReverseRequests.Count
        $limit = if ($Peer.Pumps.Count) { $script:BandwidthTestReverseBatchSize } else { 1 }
        $batch = [Math]::Min($limit - $pending, $target - $Peer.Pumps.Count - $pending)
        for ($i = 0; $i -lt $batch -and $Peer.NextFlowId -lt [int]::MaxValue; $i++) {
            $id = ++$Peer.NextFlowId
            $requestId = [guid]::NewGuid().ToString('N')
            $request = @{ type = 'reverse_open'; rid = $requestId; flow = $id }
            $Peer.ReverseRequests[$requestId] = @{ Flow = $id; Deadline = $Now + $script:BandwidthTestReverseRequestSeconds }
            if (-not $reverseChannel.Channel.Send(($request | ConvertTo-Json -Compress))) {
                $Peer.ReverseRequests.Remove($requestId)
                break
            }
        }
        return
    }
    $Peer.RampPending = $Peer.Plan.Fixed -and $target - $Peer.Pumps.Count -gt 16
    $batch = [Math]::Min(16, $target - $Peer.Pumps.Count)
    for ($i = 0; $i -lt $batch; $i++) {
        if ($Peer.NextFlowId -ge [int]::MaxValue) { $Peer.NextFlowId = 0 }
        $id = ++$Peer.NextFlowId
        $Peer.DataHello.flow = $id
        $hello = [System.Text.Encoding]::UTF8.GetBytes(($Peer.DataHello | ConvertTo-Json -Compress) + "`n")
        $pump = New-BandwidthTestTcpPump $State $Peer $id $hello
        try { $pump.Start() } catch {
            $pump.Dispose()
            throw
        }
        $Peer.Pumps.Add($pump)
    }
}

function Set-BandwidthTestPlanLimit {
    param ($Plan, [int]$Limit, [double]$Now)

    $Plan.Maximum = $Limit
    $Plan.Minimum = [Math]::Min(2, $Limit)
    if ($Plan.Count -ge $Plan.Minimum -and $Plan.Count -le $Limit) { return }
    if ($Plan.Estimate.Trial) {
        Complete-BandwidthEstimateTrial $Plan $Now 'Interrupted' 'StreamBudget' $null
    }
    $count = [Math]::Clamp([int]$Plan.AcceptedCount, [int]$Plan.Minimum, $Limit)
    $Plan.StreamWant = [Math]::Max($Plan.StreamWant, [Math]::Min(2, $Plan.ConfiguredMaximum))
    $Plan.Count = $Plan.AcceptedCount = $count
    if ($Plan.Estimate) {
        $Plan.Estimate.AddStep = 2
        $Plan.Estimate.Anchor = $null
        $Plan.Estimate.MarginalRate = 0.0
        $Plan.Estimate.Refine = $false
        $Plan.Estimate.AddBlocked = $Plan.Estimate.ShedBlocked = $false
        $Plan.Estimate.ShedTarget = 0.0
        $Plan.Estimate.PeakPerFlow = 0.0
        Set-BandwidthEstimatePhase $Plan $Now 'EstimateObserve' $count
    }
}

function Start-BandwidthTestPeerTraffic {
    param ($State, $Peer, [double]$Now)

    if ($State.Direction -eq 'Receive' -or $Peer.Direction -eq 'Send') {
        return
    }
    if ($State.Mode -ne 'Udp') {
        $Peer.DataHello = [ordered]@{ type = 'data'; v = $script:BandwidthTestProtocolVersion
            token = $Peer.PeerToken.ToString('x16'); key = $State.Key.ToString('x16'); port = $State.Port; flow = 0 }
        $live = Get-BandwidthTestLiveChannel $Peer
        $steering = $State.Mode -eq 'Saturate' -and (Test-BandwidthTestInteger $live.Hello.steer) -and $live.Hello.steer -eq 1
        $maximum = [Math]::Min($State.MaxStreams, $State.MaxPerPeer)
        $Peer.Plan = New-BandwidthStreamPlan -Maximum $maximum -Fixed $State.Streams -PreviousMark $Peer.Plan.Mark `
            -Steering $steering
        $Peer.NextPump = 0
        Set-BandwidthTestPumpCount -State $State -Peer $Peer -Count $Peer.Plan.Count -Now $Now
    }
}

function Start-BandwidthTestUdpTraffic {
    param ($State, $Peer)

    $senderType = $State.Engine.UdpSender
    $Peer.UdpSender = $senderType::new($State.Udp, $Peer.Endpoint, $Peer.PeerToken, $State.Key, $State.UdpSize, $State.UdpRate, $Peer.UdpSequence, $Peer.UdpTxCounter, $Peer.RxStream)
    $Peer.UdpSender.Start($(if ($State.AutoProbeRate) { $script:BandwidthTestMaximumProbeRate } else { 0.0 }))
}

function Update-BandwidthTestDeliveryRate {
    param ($Tracker, $Report, [double]$Now)

    if ($null -eq $Report.GoodputTime -or $null -eq $Report.GoodputTcpBytes -or $Now - $Report.Time -gt 2.5) {
        $Tracker.Clear()
        return
    }
    $time = $Report.GoodputTime
    $bytes = $Report.GoodputTcpBytes
    if ($null -eq $Tracker.Time -or $time -lt $Tracker.Time -or $bytes -lt $Tracker.Bytes) { $Tracker.Clear() }
    $seconds = ($time - $Tracker.Time) / 1e6
    if ($null -eq $Tracker.Time -or $seconds -gt 2.5) {
        $Tracker.Clear()
    } elseif ($seconds -lt 0.5) {
        return
    } else {
        $Tracker.BytesPerSecond = ($bytes - $Tracker.Bytes) / $seconds
        if ($Tracker.BytesPerSecond -ge $Tracker.PeakBytesPerSecond -or $time - $Tracker.PeakTime -gt 5e6) {
            $Tracker.PeakBytesPerSecond = $Tracker.BytesPerSecond
            $Tracker.PeakTime = $time
        }
    }
    $Tracker.Time = $time
    $Tracker.Bytes = $bytes
}

function Get-BandwidthTestProbeRate {
    param ($Tracker)

    $bytesPerSecond = [Math]::Min(0.01 * $Tracker.PeakBytesPerSecond, 0.03 * $Tracker.BytesPerSecond)
    $rate = $bytesPerSecond / ($script:BandwidthTestProbeSize + 64)
    return [Math]::Clamp([Math]::Floor($rate), 1.0, $script:BandwidthTestMaximumProbeRate)
}

function Get-BandwidthTestStatsInterval {
    param ($Tracker, [bool]$Active, [bool]$UdpData)

    if ($UdpData) { return 0.0 }
    if ($Active -and $Tracker.BytesPerSecond -ge 250000) { return 0.0 }
    if ($Tracker.BytesPerSecond -ge 62500) { return 0.25 }
    return $script:BandwidthTestStatsInterval
}

function Stop-BandwidthTestPeerTraffic {
    param ($Peer)

    if ($Peer.UdpObservation) {
        $Peer.UdpObservation.Dispose()
        $Peer.UdpObservation = $null
    }

    foreach ($pump in $Peer.Pumps) {
        $pump.Dispose()
    }
    $Peer.Pumps.Clear()
    foreach ($attempt in $Peer.ReverseDials.Values) { $attempt.Socket.Dispose() }
    if ($Peer.ReverseDials) { $Peer.ReverseDials.Clear() }
    if ($Peer.ReverseRequests) { $Peer.ReverseRequests.Clear() }
    $Peer.DirectConnectFailed = $false
    $Peer.ReverseMode = $false
    if ($Peer.UdpSender) {
        $Peer.UdpSender.Dispose()
        $Peer.UdpSequence = $Peer.UdpSender.NextSequence
        $Peer.UdpSender = $null
    }
    if ($Peer.DeliveryTracker) { $Peer.DeliveryTracker.Clear() }
}

function Set-BandwidthTestMeasurementEpoch {
    param ($Measurement, $Previous)

    $Measurement.Epoch = if ($Previous -and $Measurement.Time -gt $Previous.Time -and
        $Measurement.Time - $Previous.Time -le 1.25 -and $Measurement.Mark -eq $Previous.Mark -and
        $Measurement.Streams -eq $Previous.Streams -and $Measurement.Focus -eq $Previous.Focus -and
        $Measurement.Bytes -ge $Previous.Bytes -and $Measurement.Flow -ge $Previous.Flow) {
        $Previous.Epoch
    } else { $Measurement.Time }
}

function Update-BandwidthTestControlChannel {
    param ($State, $Peer, $Wrapper, [double]$Now, $ReadReports)

    if ($Wrapper.Channel.Closed -and $Wrapper.Hello) {
        return
    }
    foreach ($line in $Wrapper.Channel.ReadLines()) {
        $message = ConvertFrom-BandwidthTestMessage $line
        if ($message.type -ceq 'peer_busy' -and !$Wrapper.Hello -and $message.id -is [string] -and
            $message.id -cmatch '\A[0-9a-fA-F]{32}\z') {
            $Wrapper.BusyId = $message.id
            $Wrapper.Channel.Close()
            return
        } elseif ($message.type -ceq 'hello' -and -not $Wrapper.Hello) {
            if (-not (Test-BandwidthTestHello $State $Peer $message)) {
                $Wrapper.Channel.Close()
                return
            }
            $Wrapper.Hello = $message
            $Wrapper.Token = ConvertFrom-BandwidthTestHex $message.token
            $Wrapper.Key = ConvertFrom-BandwidthTestHex $message.key
            $Wrapper.Preferred = [string]::CompareOrdinal($State.InstanceId, $message.id) -lt 0
            $Wrapper.LastValidMessage = $Now
        } elseif ($message.type -cin 'reverse_open', 'reverse_failed') {
            Update-BandwidthTestReverseControl $State $Peer $Wrapper $message $Now
        } elseif ($message.type -ceq 'stream_reject' -and $Peer.Up -and $Wrapper.Hello -and
            $message.id -ceq $Peer.PeerId -and $Wrapper.Hello.id -ceq $Peer.PeerId -and
            $Wrapper.Key -eq $Peer.PeerKey -and (ConvertFrom-BandwidthTestHex $message.key) -eq $Peer.PeerKey -and
            (Test-BandwidthTestInteger $message.at_us) -and $message.at_us -gt 0 -and
            (Test-BandwidthTestInteger $message.flow) -and $message.flow -gt 0 -and $message.flow -le $Peer.NextFlowId) {
            foreach ($pump in @($Peer.Pumps)) {
                if ($pump.Id -eq $message.flow) {
                    $pump.Dispose()
                    [void]$Peer.Pumps.Remove($pump)
                    break
                }
            }
            $Peer.RejectedAtUs = [Math]::Max([long]$Peer.RejectedAtUs, [long]$message.at_us)
            $Wrapper.LastValidMessage = $Now
        } elseif ($message.type -ceq 'stats' -and $Wrapper.Hello -and
            (Test-BandwidthTestInteger $message.exp) -and $message.exp -ge 0 -and
            (Test-BandwidthTestInteger $message.rcv) -and $message.rcv -ge 0 -and $message.rcv -le $message.exp -and
            (Test-BandwidthTestInteger $message.sent) -and $message.sent -ge 0 -and
            (Test-BandwidthTestNonnegativeNumber $message.pps) -and $message.pps -le 1e7 -and
            ($null -eq $message.jitter -or (Test-BandwidthTestNonnegativeNumber $message.jitter)) -and
            ($null -eq $message.flight -or ((Test-BandwidthTestInteger $message.flight) -and $message.flight -ge 0 -and $message.flight -le $message.sent))) {
            $tcpMeasurement = if ((Test-BandwidthTestInteger $message.tcp_rx) -and $message.tcp_rx -ge 0 -and
                (Test-BandwidthTestInteger $message.tcp_us) -and $message.tcp_us -gt 0 -and
                (Test-BandwidthTestInteger $message.tcp_echo) -and $message.tcp_echo -ge 0 -and
                (Test-BandwidthTestInteger $message.tcp_streams) -and $message.tcp_streams -ge 0 -and $message.tcp_streams -le [int]::MaxValue -and
                (Test-BandwidthTestInteger $message.tcp_id) -and $message.tcp_id -ge 0 -and $message.tcp_id -le [int]::MaxValue -and
                (Test-BandwidthTestInteger $message.tcp_bytes) -and $message.tcp_bytes -ge 0 -and $message.tcp_bytes -le $message.tcp_rx) {
                @{ Bytes = $message.tcp_rx; Time = $message.tcp_us / 1e6; Mark = $message.tcp_echo
                    Streams = $message.tcp_streams; Focus = [int]$message.tcp_id; Flow = $message.tcp_bytes }
            }
            if ($tcpMeasurement -and $message.tcp_layer -is [string] -and $message.tcp_layer -cin 'Link', 'IP' -and
                (Test-BandwidthTestInteger $message.tcp_net_epoch) -and $message.tcp_net_epoch -gt 0 -and
                (Test-BandwidthTestInteger $message.tcp_net_rx) -and $message.tcp_net_rx -gt 0 -and
                (Test-BandwidthTestInteger $message.tcp_sink_rx) -and $message.tcp_sink_rx -gt 0 -and
                $message.tcp_sink_rx -le $message.tcp_net_rx) {
                $tcpMeasurement.NetworkMetric = "$($message.tcp_layer)/$($message.tcp_net_epoch)"
                $tcpMeasurement.NetworkBytes = $message.tcp_net_rx
                $tcpMeasurement.SinkBytes = $message.tcp_sink_rx
            }
            $Wrapper.RemoteStats = @{
                Expected = $message.exp; Received = $message.rcv; Sent = $message.sent; Rate = $message.pps
                InFlight = $message.flight
                TcpMeasurement = $tcpMeasurement
                StreamLimit = if ($tcpMeasurement -and (Test-BandwidthTestInteger $message.stream_room) -and
                    $message.stream_room -ge 0 -and $message.stream_room -le [int]::MaxValue - $tcpMeasurement.Streams) {
                    $message.stream_room + $tcpMeasurement.Streams
                }
                PairBudget = if ((Test-BandwidthTestInteger $message.stream_pair) -and
                    $message.stream_pair -ge 0 -and $message.stream_pair -le [int]::MaxValue) { $message.stream_pair }
                StreamWant = if ((Test-BandwidthTestInteger $message.stream_want) -and
                    $message.stream_want -ge 0 -and $message.stream_want -le [int]::MaxValue) { $message.stream_want }
                GoodputTime = if ((Test-BandwidthTestInteger $message.tcp_us) -and $message.tcp_us -gt 0) { $message.tcp_us } else { $null }
                GoodputTcpBytes = if ((Test-BandwidthTestInteger $message.tcp_rx) -and $message.tcp_rx -ge 0) { $message.tcp_rx } else { $null }
                GoodputUdpBytes = if ((Test-BandwidthTestInteger $message.udp_payload) -and $message.udp_payload -ge 0) { $message.udp_payload } else { $null }
                TcpActive = $message.tcp_active -is [bool] -and $message.tcp_active
                TcpProbe = if ((Test-BandwidthTestInteger $message.tcp_probe) -and $message.tcp_probe -ge 0) { $message.tcp_probe } else { 0 }
                TcpFocus = if ((Test-BandwidthTestInteger $message.tcp_focus) -and $message.tcp_focus -gt 0 -and
                    $message.tcp_focus -le [int]::MaxValue) { [int]$message.tcp_focus } else { 0 }
                TcpWaitUs = if ((Test-BandwidthTestInteger $message.tcp_wait) -and $message.tcp_wait -ge 0 -and
                    $message.tcp_wait -le 2e6 * $script:BandwidthTestStabilitySeconds) { $message.tcp_wait } else { 0 }
                JitterMs = if ($null -ne $message.jitter -and $message.jitter -le $script:BandwidthTestEngine.Wire::MaxJitterMilliseconds) { $message.jitter } else { $null }
                Time = $Now
            }
            if ($null -ne $ReadReports) {
                $ReadReports.Add(@{ Wrapper = $Wrapper; Report = $Wrapper.RemoteStats })
            }
            $Wrapper.LastValidMessage = $Now
        } elseif ($message.type -ceq 'bye') {
            $Wrapper.Channel.Close()
            return
        }
    }
    $idleLimit = if ($Wrapper.Hello) { $script:BandwidthTestEngine.ControlChannel::IdleTimeoutSeconds } else { 5.0 }
    if ($Now - $Wrapper.LastValidMessage -gt $idleLimit) {
        $Wrapper.Channel.Close()
    }
}

function Get-BandwidthTestLatestReport {
    param ($Peer, $Live)

    $report = $Live.RemoteStats
    foreach ($wrapper in $Peer.Channels) {
        if ($wrapper -eq $Live -or $wrapper.Channel.Closed -or $wrapper.Hello.id -ne $Peer.PeerId -or
            $wrapper.Key -ne $Peer.PeerKey -or $wrapper.Token -ne $Peer.PeerToken) { continue }
        $candidate = $wrapper.RemoteStats
        if (-not $candidate) { continue }
        if (-not $report -or $(if ($candidate.GoodputTime -and $report.GoodputTime) {
                    $candidate.GoodputTime -gt $report.GoodputTime
                } else { $candidate.Time -gt $report.Time })) {
            $report = $candidate
        }
    }
    return $report
}

function Set-BandwidthTestRemoteReport {
    param ($Peer, $Report)

    $previous = $Peer.RemoteStats
    $since = if ($previous) { $previous.Time } else { $Peer.ReportStart }
    $advance = 1e7 * (1.0 + [Math]::Max(0.0, $Report.Time - $since))
    $sessionLimit = 1e7 * (1.0 + [Math]::Max(0.0, $Report.Time - $Peer.ReportStart))
    foreach ($field in 'Sent', 'Expected', 'Received') {
        if ($Report[$field] -gt $sessionLimit -or [decimal]$Report[$field] - [decimal]$previous.$field -gt $advance) { return }
    }
    if ($previous) {
        $hasReportClock = $Report.GoodputTime -and $previous.GoodputTime
        $older = if ($hasReportClock) {
            $Report.GoodputTime -le $previous.GoodputTime
        } else { $Report.Time -lt $previous.Time }
        if ($older -or $Report.Sent -lt $previous.Sent -or $Report.Expected -lt $previous.Expected -or
            $Report.Received -lt $previous.Received) { return }
        # Latch the gap before replacing the report, even when no tick saw it go stale.
        if ($Report.Time - $previous.Time -gt $script:BandwidthTestReportFreshSeconds -or
            ($hasReportClock -and ($Report.GoodputTime - $previous.GoodputTime) / 1e6 -gt $script:BandwidthTestReportFreshSeconds)) {
            $Peer.LossResync = $true
        }
    }
    if ($Report.TcpMeasurement) { Set-BandwidthTestMeasurementEpoch $Report.TcpMeasurement $previous.TcpMeasurement }
    $Peer.RemoteStats = $Report
    if ($Peer.ExpectTcpOut -and ($Report.TcpMeasurement.Streams -gt 0 -or $Report.GoodputTcpBytes -gt 0)) {
        $Peer.TcpOutEverUp = $true
    }
    if (-not $Peer.RemoteDataTransport -and $Report.StreamWant -gt 0 -and $Peer.ReceiveData) {
        $Peer.ExpectTcpIn = $true
    }
}

function Update-BandwidthTestPeer {

    param ($State, $Peer, [double]$Now)

    if ($Peer.DuplicateOf) { return }
    Update-BandwidthTestConnect -State $State -Peer $Peer -Now $Now
    if ($null -eq $Peer.ReadReports) { $Peer.ReadReports = [Collections.Generic.List[object]]::new() }
    $readReports = $Peer.ReadReports
    $readReports.Clear()
    $busy = $null
    foreach ($wrapper in @($Peer.Channels)) {
        Update-BandwidthTestControlChannel $State $Peer $wrapper $Now $readReports
        if ($wrapper.BusyId) { $busy = $wrapper }
        if ($wrapper.Channel.Closed) {
            $wrapper.Channel.Dispose()
            [void]$Peer.Channels.Remove($wrapper)
        }
    }
    $live = Get-BandwidthTestLiveChannel $Peer
    $claim = $live ?? $busy
    $remoteId = $live.Hello.id ?? $busy.BusyId
    if ($claim.RemoteAddress -and $remoteId -and (!$Peer.Up -or $Peer.PeerId -cne $remoteId)) {
        foreach ($owner in $State.Peers) {
            if (!$owner.Up -or $owner.PeerId -cne $remoteId -or $owner.Port -ne $Peer.Port -or
                !$owner.Endpoint.Address.Equals($claim.RemoteAddress)) { continue }
            $Peer.DuplicateOf = $owner.Name
            foreach ($channel in $Peer.Channels) { $channel.Channel.Dispose() }
            $Peer.Channels.Clear()
            if ($Peer.Connect) { $Peer.Connect.Socket.Dispose(); $Peer.Connect = $null }
            $live = $null
            $message = "Skipping peer '$($Peer.Name)': '$($owner.Name)' is already testing the same instance at $($owner.Endpoint)."
            Add-BandwidthTestEvent $State $message '1;31'
            if ($State.Interactive) { $State.LastError = $message }
            Write-Error -Message $message -ErrorId DuplicateBandwidthTestPeer -Category ResourceExists -TargetObject $Peer.Name
            break
        }
    }
    $hello = $live.Hello
    $newSession = $live -and ($Peer.PeerId -ne $hello.id -or $Peer.PeerToken -ne $live.Token -or $Peer.PeerKey -ne $live.Key)
    foreach ($entry in @($Peer.Sinks)) {
        if (-not $entry.Sink.Alive -or -not $live -or ($Peer.Up -and $newSession) -or $entry.Key -ne $live.Key) {
            $entry.Sink.Dispose()
            [void]$Peer.Sinks.Remove($entry)
        }
    }

    if ($live) {
        if (-not $Peer.Up -or $newSession) {
            if ($Peer.Up) {
                Stop-BandwidthTestPeerTraffic -Peer $Peer
                if ($Peer.RxStream) { $State.Receiver.UnregisterPeer($Peer.PeerKey, $Peer.Endpoint.Address, $Peer.Port, $Peer.RxStream) }
            }
            if ($newSession) {

                $Peer.Plan = $null
                $Peer.RampPending = $false
                $Peer.UdpSequence = [long]0
                $Peer.InExpected = [long]0
                $Peer.LossSeen = $false
                $Peer.LossResync = $false
                $Peer.RemoteStats = $null
                $Peer.ReportStart = $Now
                $Peer.RxStream = $null
                $Peer.ReverseLastFlow = 0
                if ($Peer.Last) {
                    foreach ($field in 'InUdpBytes', 'InExpected', 'InReceived', 'OutExpected', 'OutReceived') { $Peer.Last[$field] = $null }
                }
            }
            if ($live.RemoteAddress) {
                $Peer.Endpoint = [net.IPEndPoint]::new($live.RemoteAddress, $Peer.Port)
                $Peer.NextAddress = [array]::IndexOf($Peer.Addresses, $live.RemoteAddress)
                foreach ($other in $Peer.Channels) {
                    if (!$other.RemoteAddress.Equals($live.RemoteAddress)) { $other.Channel.Close() }
                }
            }
            if ($State.PacketObserver) {
                $local = [System.Net.IPEndPoint]::new($live.LocalAddress, $State.Port)
                $Peer.UdpObservation = $State.PacketObserver.RegisterUdp($Peer.Name, $local, $Peer.Endpoint, $State.Token, $live.Token, $State.Key, $live.Key)
            }
            $Peer.PeerId = $hello.id
            $Peer.PeerToken = $live.Token
            $Peer.PeerKey = $live.Key
            $Peer.RejectedAtUs = $null
            $Peer.PairBudget = $Peer.PairOffer = $null
            $Peer.LegacyStreamLimit = $null
            $Peer.LegacyDelay = 0
            $Peer.NextBudgetRelease = 0
            $Peer.BudgetBlocked = $false
            $Peer.RemoteStreamLimit = if ((Test-BandwidthTestInteger $hello.stream_limit) -and
                $hello.stream_limit -gt 0 -and $hello.stream_limit -le [int]::MaxValue) { $hello.stream_limit }
            $Peer.RemoteStreamWant = if ((Test-BandwidthTestInteger $hello.stream_want) -and
                $hello.stream_want -ge 0 -and $hello.stream_want -le [int]::MaxValue) { $hello.stream_want }
            $Peer.PeerName = [string]$hello.name
            $Peer.Direction = $hello.direction ?? 'Both'
            $Peer.RemoteDataTransport = if ($hello.transport -is [string] -and $hello.transport -cin 'tcp', 'udp') { $hello.transport }
            $Peer.ReceiveData = $State.Direction -ne 'Send' -and $Peer.Direction -ne 'Receive'
            $Peer.ExpectTcpIn = $Peer.ReceiveData -and ($Peer.RemoteDataTransport -eq 'tcp' -or
                (-not $Peer.RemoteDataTransport -and $Peer.RemoteStreamWant -gt 0))
            $Peer.ExpectTcpOut = $State.Mode -ne 'Udp' -and $State.Direction -ne 'Receive' -and $Peer.Direction -ne 'Send'
            $Peer.TcpOutUp = $false
            $Peer.PumpError = $null
            $Peer.ReverseInError = $null
            $Peer.Goodput = @{}
            if ($Peer.ReceiveData) {
                $Peer.RxStream = $State.Receiver.RegisterPeer($Peer.PeerKey, $Peer.Endpoint.Address, $Peer.Port, $Peer.RxStream)
            }
            $Peer.Up = $true
            $Peer.EverUp = $true
            Add-BandwidthTestEvent $State "$($Peer.Name) control up" '32'
            Start-BandwidthTestPeerTraffic -State $State -Peer $Peer -Now $Now
        }
        $report = Get-BandwidthTestLatestReport $Peer $live

        if ($report -and -not $Peer.UdpSender -and $State.Direction -ne 'Receive' -and $Peer.Direction -ne 'Send') {
            Start-BandwidthTestUdpTraffic $State $Peer
        }
        if ($readReports.Count -gt 1) {
            foreach ($item in ($readReports | Sort-Object { $_.Report.GoodputTime }, { $_.Report.Time })) {
                $wrapper = $item.Wrapper
                if (-not $wrapper.Channel.Closed -and $wrapper.Hello.id -eq $Peer.PeerId -and
                    $wrapper.Key -eq $Peer.PeerKey -and $wrapper.Token -eq $Peer.PeerToken) {
                    Set-BandwidthTestRemoteReport $Peer $item.Report
                }
            }
        }
        if ($report -and $report -ne $Peer.RemoteStats) { Set-BandwidthTestRemoteReport $Peer $report }
        if ($Peer.ReverseDials.Count) { Update-BandwidthTestReverseDials $State $Peer $live $Now }
        if ($Peer.RampPending) {
            Set-BandwidthTestPumpCount $State $Peer $Peer.Plan.Count $Now
        }
    } elseif ($Peer.Up) {
        Stop-BandwidthTestPeerTraffic -Peer $Peer
        if ($Peer.RxStream) { $State.Receiver.UnregisterPeer($Peer.PeerKey, $Peer.Endpoint.Address, $Peer.Port, $Peer.RxStream) }
        $Peer.Up = $false
        $Peer.DownSince = $Now
        Add-BandwidthTestEvent $State "$($Peer.Name) lost" '1;31'
    }
}

function Get-BandwidthTestDelta {

    param ($Previous, $Current, [string]$Field)

    $now = $Current[$Field]
    if ($null -eq $now) { return $null }
    $before = if ($Previous) { $Previous[$Field] } else { $null }
    if ($null -eq $before) { return $now }
    if ($now -ge $before) { return ($now - $before) }
    return $now
}

function Test-BandwidthTestPacketInterval {
    param ($Previous, $Current)
    if (-not $Current.Valid) { return $false }
    if (-not $Previous) { return $Current.Drops -le 0 }
    return $Previous.Valid -and $Previous.Drops -eq $Current.Drops
}

function Get-BandwidthTestReceivedBytesDelta {
    param ($Previous, $Current)

    return (Get-BandwidthTestDelta $Previous $Current 'InTcpBytes') + (Get-BandwidthTestDelta $Previous $Current 'InUdpBytes')
}

function Measure-BandwidthTestGoodput {

    param ($Tracker, [string]$Direction, $Bytes, $TimeUs, [double]$Now, $ReportTime = $Now)

    $previous = $Tracker[$Direction]
    if ($null -eq $Bytes -or $null -eq $TimeUs -or $Now - $ReportTime -gt $script:BandwidthTestReportFreshSeconds) {
        $Tracker.Remove($Direction)
        return
    }
    if ($previous -and $TimeUs -le $previous.TimeUs) { return }
    $current = @{ Bytes = $Bytes; TimeUs = $TimeUs; ReportTime = $ReportTime }
    $Tracker[$Direction] = $current
    if ($previous -and $Bytes -ge $previous.Bytes -and $ReportTime - $previous.ReportTime -le $script:BandwidthTestReportFreshSeconds) {
        $seconds = ($TimeUs - $previous.TimeUs) / 1e6
        if ($seconds -le $script:BandwidthTestReportFreshSeconds) {
            $current.Measurement = @{ Rate = ($Bytes - $previous.Bytes) * 8.0 / $seconds; Seconds = $seconds }
            return $current.Measurement
        }
    }
}

function Update-BandwidthTestLossGate {
    param ($Peer, [bool]$StatsFresh)

    if (-not $StatsFresh) {
        if ($Peer.LossSeen) { $Peer.LossResync = $true }
        return $false
    }
    if ($Peer.LossResync) {
        $Peer.LossResync = $false
        return $false
    }
    $Peer.LossSeen = $true
    return $true
}

function Get-BandwidthTestExpectedCount {
    param ([long]$Observed, [long]$Sent, [double]$Rate, $InFlight)

    $allowance = if ($null -ne $InFlight) { [long]$InFlight } else { [long][Math]::Ceiling($Rate * $script:BandwidthTestInFlightSeconds) }
    return [Math]::Max($Observed, $Sent - $allowance)
}

function Get-BandwidthTestTimingSample {
    param ($Snapshot, [long]$NowUs, $OutJitterMs)

    return @{
        RttCount      = $Snapshot.RttCount
        RttSumMs      = $Snapshot.RttSumMs
        RttMsMin      = $Snapshot.RttMsMin
        RttMsMax      = $Snapshot.RttMsMax
        InJitterMs    = if ($Snapshot.LastReceive -gt 0 -and $NowUs - $Snapshot.LastReceive -le $script:BandwidthTestJitterFreshUs) { $Snapshot.JitterMs } else { $null }
        OutJitterMs   = $OutJitterMs
        ClockDriftPpm = $Snapshot.DriftPpm
    }
}

function Test-BandwidthTestStatsDue {
    param ($Last, [double]$Now, [string]$Marker, [bool]$Primary, [double]$Interval = $script:BandwidthTestStatsInterval)

    if (-not $Last) { return $true }
    $elapsed = $Now - $Last.Time
    if (-not $Primary) { return $elapsed -ge $script:BandwidthTestBackupStatsInterval }
    return $elapsed -ge $Interval -or
        ($elapsed -ge $script:BandwidthTestStatsUrgentInterval -and $Marker -cne $Last.Marker)
}

function Send-BandwidthTestStats {
    param ($Peer, [long]$Received, $InJitterMs, [long]$NowUs, [long]$Probe = 0, [int]$Focus = 0, [long]$WaitUs = 0,
        [long]$UdpPayloadBytes = 0, [double]$Now, $Packets, [long]$PacketEpoch = 0,
        [double]$Interval = $script:BandwidthTestStatsInterval, [switch]$Active, [int]$StreamRoom = 0)

    $tcpStreams = 0
    $flowId = 0
    $flowBytes = 0L
    foreach ($entry in $Peer.Sinks) {
        if (-not $entry.Sink.Alive) { continue }
        $tcpStreams++
        if ($Peer.RemoteStats.TcpFocus -and $entry.Sink.Id -eq $Peer.RemoteStats.TcpFocus) {
            $flowId = $entry.Sink.Id
            $flowBytes = $entry.Sink.Bytes
        }
    }
    $tcpBytes = $Peer.RxCounter.Value
    $echo = [long]$Peer.RemoteStats.TcpProbe
    $want = [int]($Peer.Plan.StreamWant ?? $Peer.Plan.Count)
    $marker = "$Probe/$Focus/$echo/$flowId/$tcpStreams/$($WaitUs -gt 0)/$Active/$($StreamRoom -gt 0)/$want/$($Peer.PairOffer)"
    $primary = Get-BandwidthTestLiveChannel $Peer
    $targets = @(foreach ($wrapper in $Peer.Channels) {
        if ($wrapper.Hello.id -eq $Peer.PeerId -and $wrapper.Key -eq $Peer.PeerKey -and -not $wrapper.Channel.Closed -and
            (Test-BandwidthTestStatsDue $wrapper.LastStatsSent $Now $marker ($wrapper -eq $primary) $Interval)) {
            $wrapper
        }
    })
    if ($targets.Count -eq 0) { return }

    $progress = if ($Peer.UdpSender) { $Peer.UdpSender.GetSendProgress() } else { $null }
    $sent = if ($progress) { $progress.Sent } else { $Peer.UdpSequence }
    $flight = [long]$progress.InFlight
    $rate = [Math]::Min(1e7, $flight / $script:BandwidthTestInFlightSeconds).ToString('R', $script:BandwidthTestInvariant)
    $jitter = if ($null -ne $InJitterMs) { $InJitterMs.ToString('R', $script:BandwidthTestInvariant) } else { 'null' }
    $report = "{`"type`":`"stats`",`"exp`":$($Peer.InExpected),`"rcv`":$Received,`"sent`":$sent,`"pps`":$rate,`"flight`":$flight,`"jitter`":$jitter,`"tcp_rx`":$tcpBytes,`"tcp_us`":$NowUs,`"tcp_echo`":$echo,`"tcp_streams`":$tcpStreams,`"tcp_probe`":$Probe,`"tcp_focus`":$Focus,`"tcp_id`":$flowId,`"tcp_bytes`":$flowBytes,`"udp_payload`":$UdpPayloadBytes,`"stream_room`":$StreamRoom,`"stream_want`":$want}"
    if ($null -ne $Peer.PairOffer) { $report = $report.Substring(0, $report.Length - 1) + ',"stream_pair":' + $Peer.PairOffer + '}' }
    if ($WaitUs -gt 0) { $report = $report.Substring(0, $report.Length - 1) + ",`"tcp_wait`":$WaitUs}" }
    if ($Active) { $report = $report.Substring(0, $report.Length - 1) + ',"tcp_active":true}' }
    if ($PacketEpoch -gt 0) {
        $report = $report.Substring(0, $report.Length - 1) +
            ",`"tcp_net_rx`":$($Packets.InBytes),`"tcp_sink_rx`":$($Packets.TcpSinkIngressBytes),`"tcp_layer`":`"$($Packets.Layer)`",`"tcp_net_epoch`":$PacketEpoch}"
    }
    foreach ($wrapper in $targets) {
        if ($wrapper.Channel.Send($report)) {
            $wrapper.LastStatsSent = @{ Time = $Now; Marker = $marker }
        }
    }
}

function Invoke-BandwidthTestTick {

    param ($State)

    $now = $State.StartUnix + $State.Clock.Elapsed.TotalSeconds
    $monotonic = $State.Clock.Elapsed.TotalSeconds
    $start = $State.LastTick
    $dt = $now - $start
    $State.LastTick = $now
    if ($dt -le 0) {
        return
    }
    $nowUs = $State.Engine.Wire::NowMicroseconds()
    $waitUs = if ($State.RunWindow) { Get-BandwidthTestRunWaitUs $State.RunWindow $monotonic } else { 0L }

    $samples = [ordered]@{}
    $counted = @{}
    if ($State.Mode -eq 'Multicast') {
        $active = @{}
        foreach ($snapshot in $State.Receiver.Snapshot($nowUs)) {
            $active["$($snapshot.Source)|$($snapshot.Key)"] = $snapshot
        }
        foreach ($key in @($State.Sources.Keys)) {
            if ($active.ContainsKey($key)) { continue }
            $name = $State.Sources[$key].Name
            foreach ($output in $State.Outputs) {
                $bucket = $output.Aggregator.Buckets[$name]
                if ($bucket) {
                    Write-BandwidthTestRow $State $output (Complete-BandwidthTestBucket $bucket $output.Interval $name)
                    $output.Aggregator.Buckets.Remove($name)
                }
            }
            if ($State.Sources[$key].Observation) { $State.Sources[$key].Observation.Dispose() }
            $State.Views.Remove($name)
            $State.Sources.Remove($key)
        }
        foreach ($key in $active.Keys) {
            $snapshot = $active[$key]
            $source = $State.Sources[$key]
            if (-not $source) {
                $name = $snapshot.Source
                $suffix = 2
                while ($State.Views.Contains($name)) {
                    $name = "$($snapshot.Source) #$suffix"
                    $suffix++
                }
                $source = @{ Name = $name; Last = $null; Goodput = @{} }
                if ($State.PacketObserver) {
                    $source.Observation = $State.PacketObserver.RegisterMulticast($name, [ipaddress]$snapshot.Source, $State.Group, $State.GroupPort, $State.LocalAddress, $State.GroupInterface, $script:BandwidthTestMulticastToken, $snapshot.Key, $false)
                }
                $State.Sources[$key] = $source
                $State.Views[$name] = New-BandwidthTestView -Name $name -Kind Source
                $State.Views.Remove($script:BandwidthTestTotalName)
                $State.Views[$script:BandwidthTestTotalName] = $State.TotalView
                Add-BandwidthTestEvent $State "sender $name joined" '32'
            }
            $current = @{ Bytes = $snapshot.Bytes + 8L * $snapshot.Datagrams; Expected = $snapshot.Expected; Received = $snapshot.Received }
            $samples[$source.Name] = New-BandwidthTestSample -Dt $dt `
                -InBytes (Get-BandwidthTestDelta $source.Last $current 'Bytes') -OutBytes $null `
                -InExpected (Get-BandwidthTestDelta $source.Last $current 'Expected') `
                -InReceived (Get-BandwidthTestDelta $source.Last $current 'Received') `
                -Timing (Get-BandwidthTestTimingSample $snapshot $nowUs)
            if ($State.Goodput) {
                $sample = $samples[$source.Name]
                $sample.InGoodput = Measure-BandwidthTestGoodput $source.Goodput In $snapshot.PayloadBytes $nowUs $monotonic
                $sample.InGoodputExpected = $true
                $sample.InGoodputLatest = $source.Goodput.In.Measurement
            }
            $samples[$source.Name].InLayer = 'UDP datagram'
            if ($source.Observation) {
                $observed = $State.PacketObserver.Snapshot($source.Name)
                if ($source.LastPackets -and (Test-BandwidthTestPacketInterval $source.LastPackets $observed)) {
                    $samples[$source.Name].InBytes = $observed.InBytes - $source.LastPackets.InBytes
                    $samples[$source.Name].InLayer = $observed.Layer
                }
                $source.LastPackets = $observed
            }
            $counted[$source.Name] = $true
            $source.Last = $current
        }
    } else {
        Update-BandwidthTestBudgetShares $State
        foreach ($entry in $State.Peers) {
            $snapshot = if ($entry.RxStream) { $entry.RxStream.TakeSnapshot() } else { $null }
            $stats = $entry.RemoteStats
            $statsFresh = [bool]($stats -and $monotonic - $stats.Time -le $script:BandwidthTestReportFreshSeconds)
            $timing = if ($entry.Up) {
                $outJitter = if ($statsFresh) { $stats.JitterMs }
                Get-BandwidthTestTimingSample $snapshot $nowUs $outJitter
            }
            $expected = if ($State.Direction -ne 'Send') {
                Get-BandwidthTestExpectedCount -Observed $snapshot.Expected -Sent $stats.Sent -Rate $stats.Rate -InFlight $stats.InFlight
            } else { [long]0 }
            $entry.InExpected = [Math]::Max([long]$entry.InExpected, $expected)
            $packets = if ($entry.EverUp -and $State.PacketObserver) { $State.PacketObserver.Snapshot($entry.Name) }
            $packetEpoch = 0L
            if ($entry.Up -and $entry.RemoteDataTransport -ne 'udp' -and $packets.Valid -and
                $packets.Layer -cin 'Link', 'IP' -and $packets.TcpSinkIngressBytes -gt 0) {
                $previousPackets = $entry.Last.Capture
                if (-not $entry.PacketEpoch -or -not $entry.PacketCaptureUsable -or
                    -not (Test-BandwidthTestPacketInterval $previousPackets $packets) -or
                    $previousPackets.Layer -cne $packets.Layer -or
                    $previousPackets.InBytes -gt $packets.InBytes -or $previousPackets.TcpSinkIngressBytes -gt $packets.TcpSinkIngressBytes) {
                    $entry.PacketEpoch = [long]$entry.PacketEpoch + 1
                }
                $packetEpoch = $entry.PacketEpoch
            }
            $entry.PacketCaptureUsable = $packetEpoch -gt 0

            $streams = @($entry.Pumps | Where-Object { $_.State -eq 'Up' }).Count
            $streamState = if ($entry.Up -and $entry.Plan -and $State.Direction -ne 'Receive' -and $entry.Direction -ne 'Send') {
                if ($entry.Plan.Mode -eq 'Adapt') { 'adapting' } else { 'steady' }
            }
            if ($entry.Up) {
                Update-BandwidthTestDeliveryRate $entry.DeliveryTracker $stats $monotonic
                if ($State.AutoProbeRate -and $entry.UdpSender) {
                    $entry.UdpSender.PacketsPerSecond = Get-BandwidthTestProbeRate $entry.DeliveryTracker
                }
                $probe = 0
                $focus = 0
                if ($entry.Plan -and $State.Direction -ne 'Receive' -and $entry.Direction -ne 'Send') {
                    $count = $entry.Plan.Count
                    if (-not $entry.Plan.Fixed) {
                        $limit = Get-BandwidthTestPumpLimit $State $entry
                        Set-BandwidthTestPlanLimit $entry.Plan $limit $monotonic
                        $count = $entry.Plan.Count
                        $flowIds = @($entry.Pumps | Where-Object State -EQ 'Up' | ForEach-Object Id)
                        $ready = $flowIds.Count -eq $count
                        $measurement = if ($stats -and $monotonic - $stats.Time -le 1) { $stats.TcpMeasurement }
                        Update-BandwidthEstimatePaths $entry $monotonic
                        $count = Update-BandwidthStreamPlan -Plan $entry.Plan -Now $monotonic -Measurement $measurement `
                            -RttMs $timing.RttMsMin -Ready $ready -FlowIds $flowIds -ProbeReport $stats
                        $calibration = $entry.Plan.CalibrationRate
                        if ($entry.CalibrationPump -and ($calibration -le 0 -or $entry.CalibrationPump.Id -ne $entry.Plan.Focus)) {
                            $entry.CalibrationPump.CalibrationBytesPerSecond = 0.0
                            $entry.CalibrationPump = $null
                        }
                        if ($calibration -gt 0 -and -not $entry.CalibrationPump) {
                            $entry.CalibrationPump = $entry.Pumps | Where-Object Id -eq $entry.Plan.Focus | Select-Object -First 1
                            if ($entry.CalibrationPump) { $entry.CalibrationPump.CalibrationBytesPerSecond = $calibration }
                        }
                        if ($entry.Plan.Ready -and $monotonic -ge $entry.Plan.MeasureAfter) {
                            $probe = $entry.Plan.Mark
                            $focus = $entry.Plan.Focus
                        }
                    }
                    Set-BandwidthTestPumpCount -State $State -Peer $entry -Count $count -Now $monotonic
                }

                $active = $entry.Plan.Mode -eq 'Adapt' -or $entry.Plan.Phase -in 'EstimateShed', 'EstimateRestore'
                $udpData = $State.Mode -eq 'Udp' -or $entry.RemoteDataTransport -ceq 'udp'
                $statsInterval = Get-BandwidthTestStatsInterval $entry.DeliveryTracker ($active -or $stats.TcpActive) $udpData
                Send-BandwidthTestStats $entry $snapshot.Received $timing.InJitterMs $nowUs $probe $focus $waitUs $snapshot.PayloadBytes `
                    -Now $monotonic -Packets $packets -PacketEpoch $packetEpoch -Interval $statsInterval -Active:$active -StreamRoom (Get-BandwidthTestStreamRoom $State $entry)
            }
            if (-not $entry.EverUp) {
                continue
            }
            if ($entry.Up -and $entry.ExpectTcpOut) {
                # A pump can connect before the peer accepts its data hello.
                $entry.TcpOutUp = $streams -gt 0 -and $stats -and
                    $monotonic - $stats.Time -le $script:BandwidthTestReportFreshSeconds -and
                    (-not $stats.TcpMeasurement -or $stats.TcpMeasurement.Streams -gt 0)
                if ($entry.TcpOutUp) {
                    $entry.TcpOutEverUp = $true
                    $entry.PumpError = $null
                }
            }
            $transport = $entry.Transport.Read()
            $lossUsable = Update-BandwidthTestLossGate $entry $statsFresh
            $current = @{
                InTcpBytes  = $transport.RxBytes
                InUdpBytes  = if ($snapshot) { $snapshot.Bytes + 8L * $snapshot.Datagrams } else { 0L }
                OutBytes    = $transport.TxBytes + $entry.UdpTxCounter.Value * (1.0 + 8.0 / $State.UdpSize)
                Capture     = $packets
                InExpected  = $entry.InExpected
                InReceived  = if ($snapshot) { $snapshot.Received } else { [long]0 }
                OutExpected = if ($statsFresh) { $stats.Expected } else { $null }
                OutReceived = if ($statsFresh) { $stats.Received } else { $null }
            }
            $inLossKnown = $lossUsable
            $inExpected = 0L
            $inReceived = 0L
            if ($lossUsable) {
                $inExpected = Get-BandwidthTestDelta $entry.Last $current 'InExpected'
                $inReceived = Get-BandwidthTestDelta $entry.Last $current 'InReceived'
            } elseif (-not $statsFresh -and $snapshot) {
                # Sequences can extend the known span without a report. The prior expected count
                # already includes any packets accounted for by earlier reports.
                $inExpected = [Math]::Max(0L, $snapshot.Expected - [long]$entry.Last.InExpected)
                $inReceived = Get-BandwidthTestDelta $entry.Last $current 'InReceived'
                $inLossKnown = $inExpected -gt 0 -or $inReceived -gt 0
            }
            $samples[$entry.Name] = New-BandwidthTestSample -Dt $dt `
                -InBytes (Get-BandwidthTestReceivedBytesDelta $entry.Last $current) `
                -OutBytes (Get-BandwidthTestDelta $entry.Last $current 'OutBytes') `
                -InExpected $inExpected -InReceived $inReceived -InLossUnknown:(-not $inLossKnown) `
                -OutExpected $(if ($lossUsable) { Get-BandwidthTestDelta $entry.Last $current 'OutExpected' } else { $null }) `
                -OutReceived $(if ($lossUsable) { Get-BandwidthTestDelta $entry.Last $current 'OutReceived' } else { $null }) `
                -Streams $streams -Timing $timing -StreamState $streamState
            $sample = $samples[$entry.Name]
            if (Test-BandwidthTestPacketInterval $entry.Last.Capture $packets) {
                $sample.InBytes = $packets.InBytes - $entry.Last.Capture.InBytes
                $sample.OutBytes = $packets.OutBytes - $entry.Last.Capture.OutBytes
                $sample.InLayer = $sample.OutLayer = $packets.Layer
            } else {
                $sample.InLayer = "$($transport.RxSource) + UDP"
                $sample.OutLayer = "$($transport.TxSource) + UDP"
            }
            if ($State.Goodput -and $entry.Up) {
                $sample = $samples[$entry.Name]
                if ($State.Direction -ne 'Send' -and $entry.Direction -ne 'Receive') {

                    if (-not $entry.RemoteDataTransport -and $entry.Sinks.Count -gt 0) {
                        $entry.RemoteDataTransport = 'tcp'
                    }
                    $inBytes = if ($entry.RemoteDataTransport -eq 'udp') {
                        $snapshot.PayloadBytes ?? 0L
                    } elseif ($entry.RemoteDataTransport -eq 'tcp') {
                        $entry.RxCounter.Value
                    }
                    $sample.InGoodput = Measure-BandwidthTestGoodput $entry.Goodput In $inBytes $nowUs $monotonic
                    $sample.InGoodputExpected = $true
                    $sample.InGoodputLatest = $entry.Goodput.In.Measurement
                }
                if ($State.Direction -ne 'Receive' -and $entry.Direction -ne 'Send') {
                    $outBytes = if ($State.Mode -eq 'Udp') { $stats.GoodputUdpBytes } else { $stats.GoodputTcpBytes }
                    $sample.OutGoodput = Measure-BandwidthTestGoodput $entry.Goodput Out $outBytes $stats.GoodputTime $monotonic $stats.Time
                    $sample.OutGoodputExpected = $true
                    if ($monotonic - $entry.Goodput.Out.ReportTime -le 1.0) {
                        $sample.OutGoodputLatest = $entry.Goodput.Out.Measurement
                    }
                }
            }
            $counted[$entry.Name] = [bool]$entry.Up
            $entry.Last = $current
        }
    }

    $total = New-BandwidthTestSample -Dt $dt -OutBytes $null -Timing @{} -InLossUnknown
    $goodputTotals = @{}
    foreach ($sample in @($samples.GetEnumerator() | Where-Object { $counted[$_.Key] } | ForEach-Object { $_.Value })) {
        $total.InLayer = Merge-BandwidthTestLayer $total.InLayer $sample.InLayer
        $total.OutLayer = Merge-BandwidthTestLayer $total.OutLayer $sample.OutLayer
        $total.InBytes += $sample.InBytes
        if ($sample.InLossKnown -ne $false) {
            $total.InLossKnown = $true
            $total.InExpected += $sample.InExpected
            $total.InReceived += $sample.InReceived
        }
        $total.Streams += $sample.Streams
        if ($sample.StreamState -and $total.StreamState -ne 'adapting') { $total.StreamState = $sample.StreamState }
        Add-BandwidthTestTiming $total.Timing $sample.Timing 1.0
        if ($null -ne $sample.OutBytes) {
            $total.OutBytes = [double]$total.OutBytes + $sample.OutBytes
        }
        if ($null -ne $sample.OutExpected) {
            $total.OutExpected = [decimal]$total.OutExpected + $sample.OutExpected
            $total.OutReceived = [decimal]$total.OutReceived + $sample.OutReceived
        }
        if ($State.Goodput) {
            foreach ($field in 'InGoodput', 'OutGoodput') {
                if (-not $sample["${field}Expected"]) { continue }
                if (-not $goodputTotals[$field]) { $goodputTotals[$field] = @{ Rate = 0.0; Complete = $true } }
                $measurement = $sample["${field}Latest"]
                if ($measurement) {
                    $goodputTotals[$field].Rate += $measurement.Rate
                } else {
                    $goodputTotals[$field].Complete = $false
                }
            }
        }
    }
    foreach ($field in $goodputTotals.Keys) {
        if ($goodputTotals[$field].Complete) {
            $total[$field] = @{ Rate = $goodputTotals[$field].Rate; Seconds = $dt }
        }
    }
    $total.Timing.InJitterMs = Get-BandwidthTestJitterAverage $total.Timing In
    $total.Timing.OutJitterMs = Get-BandwidthTestJitterAverage $total.Timing Out
    $total.Timing.Remove('ClockDriftPpm')
    if ($State.Mode -eq 'Multicast') {
        $sent = [double]$State.MulticastTx.Value
        $total.OutBytes = ($sent - $State.MulticastTxLast) * (1.0 + 8.0 / $State.UdpSize)
        $total.OutLayer = 'UDP datagram'
        if ($State.OutObservation) {
            $observed = $State.PacketObserver.Snapshot($script:BandwidthTestTotalName)
            if ($State.LastOutPackets -and (Test-BandwidthTestPacketInterval $State.LastOutPackets $observed)) {
                $total.OutBytes = $observed.OutBytes - $State.LastOutPackets.OutBytes
                $total.OutLayer = $observed.Layer
            }
            $State.LastOutPackets = $observed
        }
        $State.MulticastTxLast = $sent
    }

    foreach ($entry in $samples.GetEnumerator()) {
        Add-BandwidthTestViewSample -View $State.Views[$entry.Key] -Sample $entry.Value -Count:$counted[$entry.Key]
    }
    $anyCounted = @($counted.Values | Where-Object { $_ }).Count -gt 0
    Add-BandwidthTestViewSample -View $State.TotalView -Sample $total -Count:($anyCounted -or $State.Mode -eq 'Multicast')
    if ($State.ShowTotal -and ($samples.Count -gt 0 -or $State.Mode -eq 'Multicast')) {
        $samples[$script:BandwidthTestTotalName] = $total
    }
    if ($State.RunWindow) {
        Add-BandwidthTestRunSample $State ($start - $State.StartUnix) $monotonic $samples $counted
    }

    Write-BandwidthTestSamples $State $samples $start $now
}

function Write-BandwidthTestSamples {
    param ($State, $Samples, [double]$Start, [double]$Now)

    foreach ($output in $State.Outputs) {
        foreach ($entry in $Samples.GetEnumerator()) {
            if ($output.Plot -and $entry.Value.StreamState) {
                $bounded = $State.MemoryRecording -or $output.PlotError
                $allow = -not $bounded -or $State.BufferedBytes + 128 -le $State.OutputLimit
                $series = if ($allow) { Get-BandwidthTestPlotSeries $output.Plot $entry.Key }
                    else { $output.Plot.Series[(ConvertTo-BandwidthTestSeriesName $entry.Key)] }
                $added = -1
                if ($series) {
                    try { $added = $series.TryRecordStreams($start, $now, $entry.Value.Streams, $entry.Value.StreamState, $allow) }
                    catch { $State.LastError = "$($output.Plot.Path): $($_.Exception.GetBaseException().Message)" }
                }
                if ($added -lt 0) { Add-BandwidthTestOmission $State $output.Plot.Path }
                elseif ($bounded -and $added) {
                    $output.PlotBufferedBytes += 128L
                    $State.BufferedBytes += 128L
                }
            }
            $rows = Add-BandwidthTestSample -Aggregator $output.Aggregator -Entity $entry.Key -Time $start -Sample $entry.Value
            foreach ($row in $rows) {
                Write-BandwidthTestRow -State $State -Output $output -Row $row
            }
        }
    }
}

function Add-BandwidthTestOmission {
    param ($State, $Path)

    $State.Omitted++
    if ($State.Omitted -eq 1 -and $State.Interactive -eq $false) {
        Write-Warning "Output records are being omitted. First affected output: $Path"
    }
}

function Restore-BandwidthTestCsv {
    param ($State, $Output, [switch]$Final)

    $now = $State.Clock.Elapsed.TotalSeconds
    if (-not $Output.CsvError -or (-not $Final -and $now -lt $Output.CsvRetry)) { return }
    $timer = [Diagnostics.Stopwatch]::StartNew()
    try {
        while ($Output.PendingCsv.Count) {
            $line = $Output.PendingCsv.Peek()
            $Output.Csv.WriteLine($line)
            [void]$Output.PendingCsv.Dequeue()
            $State.BufferedBytes -= 64L + 2L * $line.Length
            if (-not $Final -and $timer.ElapsedMilliseconds -ge 8 -and $Output.PendingCsv.Count) { return }
        }
        $Output.PendingCsv = $null
        $Output.CsvError = $null
    } catch {
        $Output.CsvError = $_.Exception.GetBaseException().Message
        $Output.CsvRetry = $now + 2
    }
}

function Write-BandwidthTestCsvRow {
    param ($State, $Output, [string]$Line)

    if ($State.MemoryRecording) {
        $bytes = 64L + 2L * $Line.Length
        if ($State.BufferedBytes + $bytes -gt $State.OutputLimit) {
            Add-BandwidthTestOmission $State $Output.CsvPath
            return
        }
        [Threading.Monitor]::Enter($Output.Csv)
        try { $Output.Csv.WriteLine($Line) } finally { [Threading.Monitor]::Exit($Output.Csv) }
        $State.BufferedBytes += $bytes
        return
    }
    if (-not $Output.CsvError) {
        try {
            $Output.Csv.WriteLine($Line)
            return
        } catch {
            $Output.CsvError = $_.Exception.GetBaseException().Message
            $Output.CsvRetry = $State.Clock.Elapsed.TotalSeconds + 2
            if ($State.Interactive -eq $false) { Write-Warning "$($Output.CsvPath): $($Output.CsvError). Buffering and retrying." }
        }
    }
    $bytes = 64L + 2L * $Line.Length
    if ($State.BufferedBytes + $bytes -gt $State.OutputLimit) {
        Add-BandwidthTestOmission $State $Output.CsvPath
        return
    }
    if ($null -eq $Output.PendingCsv) { $Output.PendingCsv = [Collections.Generic.Queue[string]]::new() }
    $Output.PendingCsv.Enqueue($Line)
    $State.BufferedBytes += $bytes
}

function Get-BandwidthTestOutputStatus {
    param ($State)

    if ($State.FinalError) { $State.FinalError }
    foreach ($output in $State.Outputs) {
        if ($output.CsvError) { "$($output.CsvPath): $($output.CsvError) ($($output.PendingCsv.Count) rows queued)" }
        if ($output.PlotError) { "$($output.Plot.Path): $($output.PlotError)" }
    }
}

function Write-BandwidthTestRow {
    param ($State, $Output, $Row)

    if ($Output.Plot) {
        $bytes = 512L + 2L * $Row.Entity.Length
        $bounded = $State.MemoryRecording -or $Output.PlotError
        if ($bounded -and $State.BufferedBytes + $bytes -gt $State.OutputLimit) {
            Add-BandwidthTestOmission $State $Output.Plot.Path
        } else {
            try {
                Add-BandwidthTestPlotRow -Store $Output.Plot -Row $Row
                if ($bounded) {
                    $Output.PlotBufferedBytes += $bytes
                    $State.BufferedBytes += $bytes
                }
            } catch {
                $State.LastError = "$($Output.Plot.Path): $($_.Exception.GetBaseException().Message)"
                Add-BandwidthTestOmission $State $Output.Plot.Path
            }
        }
    }
    if ($Output.Csv) {
        Write-BandwidthTestCsvRow $State $Output (ConvertTo-BandwidthTestCsvLine $Row)
    }
    if ($Output.Summary) {
        $view = if ($Row.Entity -eq $script:BandwidthTestTotalName) { $State.TotalView } else { $State.Views[$Row.Entity] }
        if ($view -and $Row.Seconds -ge 0.5) {
            $view.PeakIn1s = [Math]::Max($view.PeakIn1s, [double]$Row.InAvg)
            if ($null -ne $Row.OutAvg) {
                $view.PeakOut1s = [Math]::Max($view.PeakOut1s, [double]$Row.OutAvg)
            }
        }
    }
}

function Set-BandwidthTestPlotError {
    param ($State, $Output, [string]$Message)

    if ($Message) {
        if (-not $Output.PlotError -and $State.Interactive -eq $false) {
            Write-Warning "$($Output.Plot.Path): $Message. Retrying."
        }
        $Output.PlotError = $Message
        $Output.PlotRetry = $State.Clock.Elapsed.TotalSeconds + 2
    } else {
        if (!$State.MemoryRecording) {
            $State.BufferedBytes -= [long]$Output.PlotBufferedBytes
            $Output.PlotBufferedBytes = 0L
        }
        $Output.PlotError = $null
    }
}

function Start-BandwidthTestPlotCheckpoint {
    param ($State, [switch]$FailedOnly)

    if ($State.PlotJob) { return }
    $targets = @{}
    $plots = @(foreach ($output in $State.Outputs) {
            if ($FailedOnly -and (-not $output.PlotError -or $State.Clock.Elapsed.TotalSeconds -lt $output.PlotRetry)) { continue }
            if ($output.Plot -and $output.Plot.Series.Count -gt 0) {
                $checkpoint = New-BandwidthTestPlotStore $output.Interval $output.Plot.Path
                foreach ($name in $output.Plot.Layers.Keys) {
                    $layers = $output.Plot.Layers[$name]
                    $checkpoint.Layers[$name] = @{ In = $layers.In; Out = $layers.Out; Changes = $layers.Changes.ToArray() }
                }
                $targets[$output.Plot.Path] = $output
                $checkpoint.Goodput = $output.Plot.Goodput
                foreach ($name in $output.Plot.Series.Keys) {
                    $checkpoint.Series[$name] = $output.Plot.Series[$name]
                }
                $checkpoint
            }
        })
    if ($plots.Count -eq 0) { return }

    $shell = [powershell]::Create()
    try {
        [void]$shell.AddScript({
                param ($ModulePath, $Plots, $Title, $MemoryRecording)

                $module = Import-Module $ModulePath -PassThru -ErrorAction Stop
                & $module {
                    param ($Plots, $Title, $MemoryRecording)
                    foreach ($plot in $Plots) {
                        try {
                            foreach ($name in @($plot.Series.Keys)) {
                                $plot.Series[$name] = $plot.Series[$name].Copy()
                            }
                            if ($MemoryRecording) {
                                $bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-BandwidthTestSvg $plot $Title))
                                @{ Path = $plot.Path; Error = $null; Bytes = $bytes }
                            } else {
                                Save-BandwidthTestPlot $plot $Title
                                @{ Path = $plot.Path; Error = $null }
                            }
                        } catch {
                            @{ Path = $plot.Path; Error = $_.Exception.GetBaseException().Message }
                        }
                    }
                } $Plots $Title $MemoryRecording
            }).AddArgument($ExecutionContext.SessionState.Module.Path).AddArgument($plots).AddArgument($State.PlotTitle).AddArgument($State.MemoryRecording)
        $State.PlotJob = @{ Shell = $shell; Handle = $shell.BeginInvoke(); Targets = $targets }
    } catch {
        $shell.Dispose()
        foreach ($output in $targets.Values) { Set-BandwidthTestPlotError $State $output $_.Exception.Message }
    }
}

function Complete-BandwidthTestPlotCheckpoint {
    param ($State, [switch]$Wait)

    $job = $State.PlotJob
    if (-not $job -or (-not $Wait -and -not $job.Handle.IsCompleted)) { return }
    try {
        $results = $job.Shell.EndInvoke($job.Handle)
        if ($job.Shell.Streams.Error.Count) { throw $job.Shell.Streams.Error[0] }
        foreach ($result in $results) {
            Set-BandwidthTestPlotError $State $job.Targets[$result.Path] $result.Error
            if ($result.Bytes) {
                [pscustomobject]@{ PSTypeName = 'NetworkTools.BandwidthTestRecording'; Files = @{ 'plot.svg' = $result.Bytes } }
            }
        }
        if (-not @($job.Targets.Values | Where-Object PlotError).Count) { $State.LastSave = $State.Clock.Elapsed.TotalSeconds }
    } catch {
        foreach ($output in $job.Targets.Values) { Set-BandwidthTestPlotError $State $output $_.Exception.Message }
    } finally {
        $job.Shell.Dispose()
        $State.PlotJob = $null
    }
}

function Save-BandwidthTestOutputs {
    param ($State, [switch]$Final)

    if (-not $Final) {
        Start-BandwidthTestPlotCheckpoint $State
        return
    }
    Complete-BandwidthTestPlotCheckpoint $State -Wait | Out-Null
    $failures = @()
    foreach ($output in $State.Outputs) {
        foreach ($row in (Complete-BandwidthTestAggregator -Aggregator $output.Aggregator)) {
            try {
                Write-BandwidthTestRow -State $State -Output $output -Row $row
            } catch {
                $failures += "Couldn't write the final $(Format-BandwidthTestInterval $output.Interval) bucket: $($_.Exception.Message)"
            }
        }
    }
    foreach ($output in $State.Outputs) {
        if ($output.CsvError) {
            Restore-BandwidthTestCsv $State $output -Final
            if ($output.CsvError) { $failures += "$($output.CsvPath): $($output.CsvError) ($($output.PendingCsv.Count) unsaved rows)" }
        }
        if (!$State.MemoryRecording -and $output.Plot -and $output.Plot.Series.Count -gt 0) {
            try {
                Save-BandwidthTestPlot -Store $output.Plot -Title $State.PlotTitle
                Set-BandwidthTestPlotError $State $output $null
            } catch {
                Set-BandwidthTestPlotError $State $output $_.Exception.GetBaseException().Message
                $failures += "Couldn't save $($output.Plot.Path): $($output.PlotError)"
            }
        }
    }
    if ($failures.Count) { throw ($failures -join [Environment]::NewLine) }
    $State.LastSave = $State.Clock.Elapsed.TotalSeconds
}

function Complete-BandwidthTestOutputSave {
    param ($State, [bool]$CanPrompt)

    $first = $true
    while ($true) {
        try {
            Save-BandwidthTestOutputs $State -Final
            break
        } catch {
            $State.FinalError = $_.Exception.Message
            if (-not $CanPrompt -or $State.DiscardConfirmed) {
                "Measurement finished with unsaved output. $($State.FinalError)"
                break
            }
        }
        if ($first) { $State.ConfirmQuit = $true; $first = $false }
        $until = $State.Clock.Elapsed.TotalSeconds + 2
        do {
            $width = [Math]::Max(1, [Console]::WindowWidth)
            $choice = if ($State.ConfirmQuit) { 'Quit? [Y] discard unsaved data   [N] keep retrying (default)' }
                else { 'Ctrl+C to quit' }
            $messages = @($choice, 'Measurement finished. Retrying the final save.', $State.FinalError)
            $display = @($messages | ForEach-Object { Get-SnmpFitText -Text $_ -Width $width }) -join [Environment]::NewLine
            [Console]::Write("$([char]27)[H$display$([char]27)[J")
            while ([Console]::KeyAvailable) {
                if (-not (Invoke-BandwidthTestKey $State ([Console]::ReadKey($true)))) { break }
            }
            if (-not $State.DiscardConfirmed) { Start-Sleep -Milliseconds 100 }
        } while (-not $State.DiscardConfirmed -and $State.Clock.Elapsed.TotalSeconds -lt $until)
    }
    if ($State.Omitted) { "$($State.Omitted) output records were omitted during this run." }
}

function Close-BandwidthTestOutputs {
    param ($Outputs)

    foreach ($output in $Outputs) {
        foreach ($handle in $output.Csv, $output.Plot.Lock) {
            if (-not $handle) { continue }
            try {
                $handle.Dispose()
            } catch {
                "Couldn't close a $(Format-BandwidthTestInterval $output.Interval) output: $($_.Exception.Message)"
            }
        }
    }
}

function New-BandwidthTestRunWindow {
    param ([double]$Duration)

    if ($Duration -le 0 -or $Duration -gt $script:BandwidthTestStabilitySeconds) { return $null }
    @{
        Duration = $Duration; UsableAt = $null; ConnectedThrough = $null; Begin = $null; End = $null
        Fallback = $false; NoticeSent = $false; RecordedThrough = 0.0
        Pending = [System.Collections.Generic.Queue[object]]::new()
        Views = [ordered]@{}; Peaks = @{}
    }
}

function Update-BandwidthTestRunWindow {
    param ($Window, [double]$Now, [bool]$Usable, [bool]$Steady)

    if ($null -eq $Window.UsableAt -and $Usable) { $Window.UsableAt = $Now }
    if ($null -eq $Window.UsableAt -or $null -ne $Window.Begin) { return }

    $deadline = $Window.UsableAt + $script:BandwidthTestStabilitySeconds
    if ($Steady -and $Now -le $deadline) {
        $Window.Begin = $Now
    } elseif ($Now -ge $deadline) {
        $Window.Fallback = $true
        $Window.Begin = $deadline - $Window.Duration
    }
    if ($null -ne $Window.Begin) { $Window.End = $Window.Begin + $Window.Duration }
}

function Write-BandwidthTestRunNotice {
    param ($Window)

    if ($Window.Fallback -and -not $Window.NoticeSent) {
        $Window.NoticeSent = $true
        Write-Warning 'Failed to stabilize, consider a longer test.'
    }
}

function Get-BandwidthTestRunWaitUs {
    param ($Window, [double]$Now)

    if ($null -eq $Window.UsableAt) { return 0L }

    $end = $Window.End ?? ($Window.UsableAt + $script:BandwidthTestStabilitySeconds + 1.0)
    return [long](1e6 * [Math]::Max(0.0, $end - $Now))
}

function Get-BandwidthTestRunStop {
    param ($Window, [double]$Now, $Peers)

    $end = $Window.End
    if ($null -eq $end -or $Now -lt $end) { return $end }
    $limit = $Window.UsableAt + $script:BandwidthTestStabilitySeconds + $Window.Duration
    foreach ($peer in $Peers) {
        $stats = $peer.RemoteStats
        if ($peer.Up -and $stats.TcpWaitUs -gt 0 -and $Now - $stats.Time -le 1.0) {
            $end = [Math]::Max($end, [Math]::Min($limit, $stats.Time + $stats.TcpWaitUs / 1e6))
        }
    }
    return $end
}

function Get-BandwidthTestRunView {
    param ($Window, [string]$Name)

    if (-not $Window.Views[$Name]) {
        $kind = if ($Name -eq $script:BandwidthTestTotalName) { 'Total' } else { 'Peer' }
        $Window.Views[$Name] = New-BandwidthTestView -Name $Name -Kind $kind
    }
    return $Window.Views[$Name]
}

function Add-BandwidthTestRunPeak {
    param ($Window, [string]$Name, [double]$Start, [double]$End, $InBytes, $OutBytes)

    $duration = $End - $Start
    $index = [long][Math]::Floor($Start - $Window.Begin + 1e-9)
    while ($Start -lt $End - 1e-9) {
        $limit = [Math]::Min($End, $Window.Begin + $index + 1)
        $fraction = ($limit - $Start) / $duration
        if (-not $Window.Peaks.ContainsKey($index)) { $Window.Peaks[$index] = @{} }
        $byName = $Window.Peaks[$index]
        if (-not $byName[$Name]) { $byName[$Name] = @{ In = 0.0; Out = 0.0; Seconds = 0.0 } }
        $bucket = $byName[$Name]
        $bucket.Seconds += $limit - $Start
        if ($null -ne $InBytes) { $bucket.In += $InBytes * $fraction }
        if ($null -ne $OutBytes) { $bucket.Out += $OutBytes * $fraction }
        $Start = $limit
        $index++
    }
}

function Complete-BandwidthTestRunPeaks {
    param ($Window, [double]$Through)

    foreach ($index in @($Window.Peaks.Keys)) {
        $start = $Window.Begin + $index
        $end = [Math]::Min($Window.End, $start + 1)
        if ($end -gt $Through) { continue }
        foreach ($name in $Window.Peaks[$index].Keys) {
            $view = $Window.Views[$name]
            $bucket = $Window.Peaks[$index][$name]
            $view.PeakIn1s = [Math]::Max($view.PeakIn1s, $bucket.In * 8 / $bucket.Seconds)
            $view.PeakOut1s = [Math]::Max($view.PeakOut1s, $bucket.Out * 8 / $bucket.Seconds)
        }
        $Window.Peaks.Remove($index)
    }
}

function Add-BandwidthTestRunFrame {
    param ($Window, $Frame)

    $start = [Math]::Max($Window.Begin, $Frame.Start)
    $end = [Math]::Min($Window.End, $Frame.End)
    if ($end -gt $start) {
        $fraction = ($end - $start) / ($Frame.End - $Frame.Start)
        foreach ($name in $Frame.Samples.Keys) {
            $view = Get-BandwidthTestRunView $Window $name
            $sample = $Frame.Samples[$name].Clone()
            $sample.Dt = $end - $start
            foreach ($field in 'InBytes', 'OutBytes', 'InExpected', 'InReceived', 'OutExpected', 'OutReceived') {
                if ($null -ne $sample[$field]) { $sample[$field] *= $fraction }
            }
            if ($sample.Timing -and $fraction -lt 1.0) {
                $sample.Timing = $sample.Timing.Clone()
                $sample.Timing.RttCount *= $fraction
                $sample.Timing.RttSumMs *= $fraction
            }
            Add-BandwidthTestViewTotals $view $sample
            Add-BandwidthTestRunPeak $Window $name $start $end $sample.InBytes $sample.OutBytes
        }
    }

}

function Add-BandwidthTestRunSample {
    param ($State, [double]$Start, [double]$Now, $Samples, $Counted)

    $window = $State.RunWindow
    if (-not $window) { return }
    $active = @($State.Peers | Where-Object { $_.Up -and $_.Plan -and $_.Plan.Count -gt 0 -and -not $_.Plan.Fixed -and $_.TcpTxCounter.Value -gt 0 })
    $steady = $active.Count -gt 0
    foreach ($peer in $active) {
        if (-not $peer.Plan.VerifiedSteady -or -not $peer.RemoteStats.TcpMeasurement -or
            $Now - $peer.RemoteStats.Time -gt 1.0 -or $peer.RemoteStats.TcpMeasurement.Streams -ne $peer.Plan.Count) {
            $steady = $false
            break
        }
    }
    $selecting = $null -eq $window.Begin
    if ($active.Count) { $window.ConnectedThrough = $Now }
    Update-BandwidthTestRunWindow $window $Now ($active.Count -gt 0) $steady
    if ($null -eq $window.UsableAt) { return }
    if ($selecting -and $window.Fallback -and $window.ConnectedThrough -lt $window.End) {
        $window.End = $window.ConnectedThrough
        $window.Begin = [Math]::Max($window.UsableAt, $window.End - $window.Duration)
    }

    if ($null -ne $Counted) {
        $liveSamples = @{}
        foreach ($name in $Samples.Keys) {
            if ($Counted[$name] -or ($name -eq $script:BandwidthTestTotalName -and $Counted.ContainsValue($true))) {
                $liveSamples[$name] = $Samples[$name]
            }
        }
        $Samples = $liveSamples
    }
    $frame = @{ Start = $Start; End = $Now; Samples = $Samples }
    if ($null -eq $window.Begin) {
        $window.Pending.Enqueue($frame)
        return
    }
    while ($window.Pending.Count) {
        Add-BandwidthTestRunFrame $window ($window.Pending.Dequeue())
    }
    Add-BandwidthTestRunFrame $window $frame
    Complete-BandwidthTestRunPeaks $window ($Now - 2)
    $window.RecordedThrough = $Now
}

function Get-BandwidthTestSummary {
    param ($State)

    if ($State.RunWindow -and $null -ne $State.RunWindow.Begin) {
        Complete-BandwidthTestRunPeaks $State.RunWindow ([double]::PositiveInfinity)
        $views = @($State.RunWindow.Views.Values)
    } else {
        $views = @($State.Views.Values | Where-Object { $_.Kind -ne 'Total' })
        if ($State.ShowTotal) { $views += $State.TotalView }
    }
    foreach ($view in $views) {
        if ($view.Seconds -le 0) {
            continue
        }
        $inPeak = if ($view.Seconds -lt 0.5) { $view.InBytes * 8 / $view.Seconds } else { $view.PeakIn1s }
        $outPeak = if ($view.Seconds -lt 0.5) { $view.OutBytes * 8 / $view.Seconds } else { $view.PeakOut1s }
        $row = [ordered]@{
            PSTypeName = 'NetworkTools.BandwidthTestResult'
            Peer       = if ($view.Kind -eq 'Total') { $script:BandwidthTestTotalName } else { $view.Name }
            Seconds    = [Math]::Round($view.Seconds, 1)
            InLayer    = $view.InLayer
            OutLayer   = $view.OutLayer
            InAvgBps   = [Math]::Round($view.InBytes * 8 / $view.Seconds)
            OutAvgBps  = if ($view.OutKnown) { [Math]::Round($view.OutBytes * 8 / $view.Seconds) } else { $null }
            InPeakBps  = [Math]::Round($inPeak)
            OutPeakBps = if ($view.OutKnown) { [Math]::Round($outPeak) } else { $null }
            InLossPct  = if ($view.InLossKnown) { Get-BandwidthTestLossPercent $view.InExpected $view.InReceived } else { $null }
            OutLossPct = if ($view.OutLossKnown) { Get-BandwidthTestLossPercent $view.OutExpected $view.OutReceived } else { $null }
            RttMsMin   = $view.Timing.RttMsMin
            RttMsAvg   = if ($view.Timing.RttCount -gt 0) { $view.Timing.RttSumMs / $view.Timing.RttCount } else { $null }
            RttMsMax   = $view.Timing.RttMsMax
            InJitterMs = Get-BandwidthTestJitterAverage $view.Timing In
            OutJitterMs = Get-BandwidthTestJitterAverage $view.Timing Out
            ClockDriftPpm = $view.Timing.ClockDriftPpm
            InPackets  = if ($view.InLossKnown) { ConvertTo-BandwidthTestSummaryCount $view.InExpected } else { $null }
            InLost     = if ($view.InLossKnown) { ConvertTo-BandwidthTestSummaryCount ([Math]::Max([decimal]0, $view.InExpected - $view.InReceived)) } else { $null }
            OutPackets = if ($view.OutLossKnown) { ConvertTo-BandwidthTestSummaryCount $view.OutExpected } else { $null }
            OutLost    = if ($view.OutLossKnown) { ConvertTo-BandwidthTestSummaryCount ([Math]::Max([decimal]0, $view.OutExpected - $view.OutReceived)) } else { $null }
        }
        if ($State.Mode -eq 'Interop') {
            $totals = $State.BandwidthInteropTotals[$view.Name]
            if ($totals -and $null -ne $totals.RemoteExpected) {
                $row.OutPackets = ConvertTo-BandwidthTestSummaryCount $totals.RemoteExpected
                $row.OutLost = ConvertTo-BandwidthTestSummaryCount $totals.RemoteLost
                $row.OutLossPct = Get-BandwidthTestLossPercent $totals.RemoteExpected ($totals.RemoteExpected - $totals.RemoteLost)
                $row.OutJitterMs = $totals.RemoteJitterMs
            }
            $row.RemoteSentBytes = if ($totals) { $totals.RemoteSent }
            $row.RemoteReceivedBytes = if ($totals) { $totals.RemoteReceived }
        }
        [pscustomobject]$row
    }
}

function Open-BandwidthTestPacketObserver {
    param ($Engine, [int]$Port, [int[]]$PeerPorts)

    if ($PeerPorts) { return $Engine.PacketObservation::TryOpen($Port, $PeerPorts) }
    return $Engine.PacketObservation::TryOpen($Port)
}

function New-BandwidthTestUdpSocket {
    param ([System.Net.IPAddress]$LocalAddress, [System.Net.Sockets.AddressFamily]$Family = [System.Net.Sockets.AddressFamily]::Unspecified, [int]$Port, [switch]$Reuse)

    $dualMode = $false
    if ($LocalAddress) {
        $Family = $LocalAddress.AddressFamily
        $bind = $LocalAddress
    } elseif ($Family -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6 -or ($Family -eq [System.Net.Sockets.AddressFamily]::Unspecified -and [System.Net.Sockets.Socket]::OSSupportsIPv6)) {
        $Family = [System.Net.Sockets.AddressFamily]::InterNetworkV6
        $bind = [System.Net.IPAddress]::IPv6Any
        $dualMode = $true
    } else {
        $Family = [System.Net.Sockets.AddressFamily]::InterNetwork
        $bind = [System.Net.IPAddress]::Any
    }
    $socket = [System.Net.Sockets.Socket]::new($Family, [System.Net.Sockets.SocketType]::Dgram, [System.Net.Sockets.ProtocolType]::Udp)
    try {
        if ($dualMode) {
            $socket.DualMode = $true
        }
        if ($Reuse) {
            $socket.SetSocketOption([System.Net.Sockets.SocketOptionLevel]::Socket, [System.Net.Sockets.SocketOptionName]::ReuseAddress, $true)
        }
        $socket.ReceiveBufferSize = 4MB
        $socket.SendBufferSize = 1MB
        $socket.ReceiveTimeout = 250
        $socket.Bind([System.Net.IPEndPoint]::new($bind, $Port))
        $wire = $script:BandwidthTestEngine.Wire
        $wire::DisableUdpConnectionReset($socket)
    } catch {
        $socket.Dispose()
        throw
    }
    return $socket
}

function Get-BandwidthTestMulticastInterface {
    param ([System.Net.IPAddress]$Group, [System.Net.IPAddress]$LocalAddress)

    $ipv6 = $Group.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6
    $scope = if ($ipv6) { [int]$Group.ScopeId } else { 0 }
    if (-not $LocalAddress) { return $scope }
    if ($LocalAddress.AddressFamily -ne $Group.AddressFamily) {
        throw 'The multicast group and -LocalAddress must have the same address family.'
    }
    if ($LocalAddress.Equals([System.Net.IPAddress]::Any) -or $LocalAddress.Equals([System.Net.IPAddress]::IPv6Any)) { return $scope }

    $unscoped = [System.Net.IPAddress]::new($LocalAddress.GetAddressBytes())
    $component = if ($ipv6) { 'IPv6' } else { 'IPv4' }
    foreach ($adapter in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if (-not $adapter.Supports($component)) { continue }
        $properties = $adapter.GetIPProperties()
        $index = if ($ipv6) { $properties.GetIPv6Properties().Index } else { $properties.GetIPv4Properties().Index }
        if ($ipv6 -and $LocalAddress.ScopeId -and $LocalAddress.ScopeId -ne $index) { continue }
        foreach ($address in $properties.UnicastAddresses) {
            $ip = $address.Address
            if ($ip.AddressFamily -ne $LocalAddress.AddressFamily -or
                -not ([System.Net.IPAddress]::new($ip.GetAddressBytes())).Equals($unscoped)) { continue }
            if ($scope -and $scope -ne $index) {
                throw 'The IPv6 multicast group scope and -LocalAddress select different interfaces.'
            }
            return $index
        }
    }
    throw "No multicast interface has the local address '$LocalAddress'."
}

function ConvertFrom-BandwidthInteropQuantity {
    param ([string]$Text, [string]$Option, [int]$Base)

    if ($Text -notmatch '^(?<number>[0-9]+(?:\.[0-9]+)?)(?<suffix>[KMGT]?)$') {
        throw "Invalid value for $($Option): $Text"
    }
    $factor = switch ($Matches.suffix.ToUpperInvariant()) {
        K { $Base }
        M { [decimal]$Base * $Base }
        G { [decimal]$Base * $Base * $Base }
        T { [decimal]$Base * $Base * $Base * $Base }
        default { 1 }
    }
    $amount = [decimal]::Truncate([decimal]::Parse($Matches.number, $script:BandwidthTestInvariant) * $factor)
    if ($amount -gt [long]::MaxValue) { throw "Value for $Option is too large." }
    return [long]$amount
}

function Get-BtestInteropSettings {
    param ($Engine, [string[]]$Arguments, [pscredential]$Credential)

    $settings = $Engine.BandwidthInteropSettings::new()
    $settings.Protocol = 'btest'
    $settings.Port = 2000
    $settings.Duration = 10
    $settings.Length = 32768
    $settings.RandomData = $false
    if ($Credential) {
        $settings.User = $Credential.UserName
        $settings.Password = $Credential.Password
    }
    $server = $false
    $transmit = $false
    $receive = $false
    $length = $null
    $bothRates = 0L
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    for ($i = 0; $i -lt $Arguments.Count; $i++) {
        $option = $Arguments[$i]
        $value = $null
        if ($option -cmatch '^(--[^=]+)=(.*)$') {
            $option = $Matches[1]
            $value = $Matches[2]
        }
        $option = switch -CaseSensitive ($option) {
            '--server' { '-s' }
            '--client' { '-c' }
            '--port' { '-P' }
            '--listen' { '-B' }
            '--duration' { '-d' }
            '--transmit' { '-t' }
            '--receive' { '-r' }
            '--bandwidth' { '-b' }
            '--length' { '-l' }
            '--udp' { '-u' }
            '--nat' { '-n' }
            '--one-off' { '-1' }
            default { $option }
        }
        if (-not $seen.Add($option)) { throw "Duplicate btest option: $option" }
        if ($option -cin '-c', '-P', '-B', '-d', '-b', '-l', '--tx-rate', '--rx-rate', '--connections') {
            if ($null -eq $value) {
                if (++$i -ge $Arguments.Count) { throw "btest option $option requires a value." }
                $value = $Arguments[$i]
            }
            if (-not $value -or $value.StartsWith('-')) { throw "btest option $option requires a value." }
        } elseif ($null -ne $value) { throw "btest option $option does not take a value." }
        switch -CaseSensitive ($option) {
            '-s' { $server = $true }
            '-c' { $settings.Host = $value }
            '-P' { $settings.Port = [int]::Parse($value, $script:BandwidthTestInvariant) }
            '-B' {
                $bind = $null
                if (-not [ipaddress]::TryParse($value, [ref]$bind)) { throw 'MikroTik btest -B requires a local IP address.' }
                $settings.BindAddress = $bind
            }
            '-d' { $settings.Duration = [int]::Parse($value, $script:BandwidthTestInvariant) }
            '-b' { $bothRates = ConvertFrom-BandwidthInteropQuantity $value $option 1000 }
            '-l' { $length = ConvertFrom-BandwidthInteropQuantity $value $option 1024 }
            '--connections' { $settings.Parallel = [int]::Parse($value, $script:BandwidthTestInvariant) }
            '-t' { $transmit = $true }
            '-r' { $receive = $true }
            '--both' { $transmit = $true; $receive = $true }
            '--tx-rate' { $settings.Bandwidth = ConvertFrom-BandwidthInteropQuantity $value $option 1000 }
            '--rx-rate' { $settings.RemoteBandwidth = ConvertFrom-BandwidthInteropQuantity $value $option 1000 }
            '-u' { $settings.Udp = $true }
            '-n' { $settings.Nat = $true }
            '-1' { $settings.OneOff = $true }
            '--md5-auth' { $settings.LegacyAuth = $true }
            '--random-data' { $settings.RandomData = $true }
            default { throw "Unsupported MikroTik btest option: $option" }
        }
    }
    if ($server -eq [bool]$settings.Host) { throw 'Specify btest -s or -c HOST.' }
    if (($settings.OneOff -and -not $server) -or ($settings.LegacyAuth -and (-not $server -or -not $Credential))) {
        throw 'btest -1 and --md5-auth apply to the server. MD5 authentication requires -InteropCredential.'
    }
    if ($server -and @($seen | Where-Object { $_ -cnotin '-s', '-1', '-B', '-P', '--md5-auth' }).Count) {
        throw 'Specify btest test settings on the client.'
    }
    if ($settings.Nat -and -not $settings.Udp) { throw 'btest NAT probing requires UDP.' }
    if (-not $seen.Contains('--tx-rate')) { $settings.Bandwidth = $bothRates }
    if (-not $seen.Contains('--rx-rate')) { $settings.RemoteBandwidth = $bothRates }
    if ($null -ne $length) { $settings.Length = $length }
    elseif ($settings.Udp) { $settings.Length = 1500 }
    if ($settings.Duration -eq 0) { $settings.Duration = 86400 }
    $settings.Bidirectional = $transmit -and $receive
    $settings.Reverse = $receive -and -not $transmit
    $settings.Validate()
    return @{ Settings = $settings; Interval = 1 }
}

function Get-BandwidthInteropSettings {
    param ($Engine, [string]$Protocol, [string[]]$Arguments, [pscredential]$Credential)

    if ($Protocol -eq 'btest') { return (Get-BtestInteropSettings $Engine $Arguments $Credential) }
    if ($Credential) { throw '-InteropCredential is available for MikroTik btest.' }
    $settings = $Engine.BandwidthInteropSettings::new()
    $settings.Protocol = $Protocol
    if ($Protocol -eq 'iperf2') { $settings.Port = 5001 }
    $server = $false
    $interval = 1.0
    $options = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    for ($i = 0; $i -lt $Arguments.Count; $i++) {
        $option = $Arguments[$i]
        $value = $null
        if ($option -cmatch '^(--[^=]+)=(.*)$' -or $option -cmatch '^(-[cpBtlPbnkOwiLT])(.+)$') {
            $option = $Matches[1]
            $value = $Matches[2]
        }
        $option = switch -CaseSensitive ($option) {
            '--server' { '-s' }
            '--client' { '-c' }
            '--one-off' { '-1' }
            '--port' { '-p' }
            '--bind' { '-B' }
            '--time' { '-t' }
            '--length' { '-l' }
            '--parallel' { '-P' }
            '--bitrate' { '-b' }
            '--bandwidth' { '-b' }
            '--bytes' { '-n' }
            '--blockcount' { '-k' }
            '--omit' { '-O' }
            '--window' { '-w' }
            '--udp' { '-u' }
            '--interval' { '-i' }
            '--reverse' { '-R' }
            '--full-duplex' { '--bidir' }
            '--dualtest' { '-d' }
            '--tradeoff' { '-r' }
            '--listenport' { '-L' }
            '--ttl' { '-T' }
            '--ipv6_domain' { '-V' }
            '--no-delay' { '-N' }
            '--version4' { '-4' }
            '--version6' { '-6' }
            default { $option }
        }
        if (-not $options.Add($option)) { throw "Duplicate $Protocol option: $option" }
        if ($option -cin '-c', '-p', '-B', '-t', '-l', '-P', '-b', '-n', '-k', '-O', '-w', '-i', '-L', '-T') {
            if ($null -eq $value) {
                if (++$i -ge $Arguments.Count) { throw "$Protocol option $option requires a value." }
                $value = $Arguments[$i]
            }
            if (-not $value -or $value.StartsWith('-')) { throw "$Protocol option $option requires a value." }
        } elseif ($null -ne $value) { throw "$Protocol option $option does not take a value." }
        switch -CaseSensitive ($option) {
            '-s' { $server = $true }
            '-c' { $settings.Host = $value }
            '-1' { $settings.OneOff = $true }
            '-p' { $settings.Port = [int]::Parse($value, $script:BandwidthTestInvariant) }
            '-B' {
                $address = $null
                if (-not [ipaddress]::TryParse($value, [ref]$address)) { throw "$Protocol -B requires a local IP address: $value" }
                $settings.BindAddress = $address
            }
            '-t' { $settings.Duration = [int]::Parse($value, $script:BandwidthTestInvariant) }
            '-l' { $settings.Length = ConvertFrom-BandwidthInteropQuantity $value $option 1024 }
            '-P' { $settings.Parallel = [int]::Parse($value, $script:BandwidthTestInvariant) }
            '-b' { $settings.Bandwidth = ConvertFrom-BandwidthInteropQuantity $value $option 1000 }
            '-n' { $settings.Bytes = ConvertFrom-BandwidthInteropQuantity $value $option 1024 }
            '-k' { $settings.Blocks = ConvertFrom-BandwidthInteropQuantity $value $option 1024 }
            '-O' { $settings.Omit = [int]::Parse($value, $script:BandwidthTestInvariant) }
            '-w' { $settings.Window = ConvertFrom-BandwidthInteropQuantity $value $option 1024 }
            '-i' {
                if (-not [double]::TryParse($value, [Globalization.NumberStyles]::AllowDecimalPoint, $script:BandwidthTestInvariant, [ref]$interval) -or
                    ($interval -ne 0 -and ($interval -lt 0.1 -or $interval -gt 60))) {
                    throw "$Protocol -i accepts 0 or an interval from 0.1 to 60 seconds."
                }
            }
            '-R' { $settings.Reverse = $true }
            '-d' { $settings.Classic = 1 }
            '-r' { $settings.Classic = 2 }
            '-L' { $settings.ReturnPort = [int]::Parse($value, $script:BandwidthTestInvariant) }
            '-T' { $settings.MulticastTtl = [int]::Parse($value, $script:BandwidthTestInvariant) }
            '--no-udp-fin' { $settings.NoUdpFin = $true }
            '-u' { $settings.Udp = $true }
            '--udp-counters-64bit' { $settings.WideCounter = $true }
            '-N' { $settings.NoDelay = $true }
            '-4' { $settings.Family = 4 }
            '-6' { $settings.Family = 6 }
            '-V' {
                if ($Protocol -ne 'iperf2') { throw 'This protocol mode uses -6 for IPv6.' }
                $settings.Family = 6
            }
            '--bidir' { $settings.Bidirectional = $true }
            default { throw "Unsupported $Protocol option: $option" }
        }
    }
    if ($server -eq [bool]$settings.Host) { throw "Specify $Protocol -s or -c HOST." }
    if ($settings.OneOff -and -not $server) { throw "$Protocol -1 requires -s." }
    $clientOptions = @('-t', '-l', '-P', '-b', '-n', '-k', '-O', '-w', '-R', '-N', '--bidir', '--udp-counters-64bit', '-d', '-r', '-L', '-T', '--no-udp-fin')
    if ($Protocol -eq 'iperf3') { $clientOptions += '-u' }
    if ($server -and @($options | Where-Object { $_ -cin $clientOptions }).Count) {
        throw "Specify $Protocol test settings on the client."
    }
    if (($options.Contains('-4') -and $options.Contains('-6')) -or
        ($settings.BindAddress -and $settings.Family -and
            ($settings.BindAddress.AddressFamily -eq 'InterNetwork') -ne ($settings.Family -eq 4))) {
        throw "Conflicting $Protocol address families."
    }
    $limits = @('-t', '-n', '-k' | Where-Object { $options.Contains($_) })
    if ($limits.Count -gt 1) { throw "$Protocol -t, -n and -k are mutually exclusive." }
    if ($options.Contains('-n') -or $options.Contains('-k')) { $settings.Duration = 0 }
    if ($settings.Udp) {
        if (-not $options.Contains('-l')) { $settings.Length = if ($Protocol -eq 'iperf2') { 1470 } else { 1200 } }
        if (-not $options.Contains('-b')) { $settings.Bandwidth = 1MB }
    }
    if (($settings.NoUdpFin -or $options.Contains('-T')) -and ($Protocol -ne 'iperf2' -or -not $settings.Udp)) {
        throw 'Multicast TTL and UDP finish options apply to iperf2 UDP.'
    }
    if ($settings.Classic -or $settings.ReturnPort) {
        if ($Protocol -ne 'iperf2' -or ($options.Contains('-d') -and $options.Contains('-r')) -or
            ($settings.ReturnPort -and -not $settings.Classic)) {
            throw 'Use one iperf2 TCP return-connection mode with an optional -L port.'
        }
    }
    if ($Protocol -eq 'iperf2') {
        if ($settings.Omit -or $settings.Blocks -or $settings.Bytes -gt [int]::MaxValue -or $options.Contains('--udp-counters-64bit')) {
            throw 'Unsupported iperf2 duration, block, byte, or sequence option.'
        }
        if ($settings.Udp) {
            if ($settings.Parallel -ne 1) {
                throw 'This iperf2 UDP endpoint supports one stream per direction.'
            }
            $settings.WideCounter = $true
        }
    }
    $settings.Validate()
    return @{ Settings = $settings; Interval = $interval }
}

function Update-BandwidthInteropTest {
    param ($State)

    $session = $State.BandwidthInteropSession
    $errorText = $session.Error
    if ($errorText -and $errorText -ne $State.LastError) {
        $State.LastError = $errorText
        Add-BandwidthTestEvent $State $errorText '33'
    } elseif (-not $errorText -and $State.BandwidthInteropError -and $State.LastError -eq $State.BandwidthInteropError) {
        $State.LastError = $null
    }
    $State.BandwidthInteropError = $errorText
    while ($result = $session.TakeResult()) {
        $totals = $State.BandwidthInteropTotals[$result.Peer]
        if (-not $totals) {
            $totals = @{ RemoteSent = $null; RemoteReceived = $null }
            $State.BandwidthInteropTotals[$result.Peer] = $totals
        }
        if ($null -ne $result.RemoteSent) { $totals.RemoteSent = [decimal]$totals.RemoteSent + $result.RemoteSent }
        if ($null -ne $result.RemoteReceived) { $totals.RemoteReceived = [decimal]$totals.RemoteReceived + $result.RemoteReceived }
        if ($null -ne $result.RemoteExpected) {
            $totals.RemoteExpected = [decimal]$totals.RemoteExpected + $result.RemoteExpected
            $totals.RemoteLost = [decimal]$totals.RemoteLost + $result.RemoteLost
            $totals.RemoteJitterMs = $result.RemoteJitterMs
        }
    }
    while ($true) {
        if (-not $State.BandwidthInteropRun) {
            $run = $session.TakeRun()
            if (-not $run) { break }
            $view = $State.Views[$run.Peer]
            if (-not $view) {
                $view = New-BandwidthTestView $run.Peer
                $State.Views[$run.Peer] = $view
            } else {
                $view.Recent.Clear()
                $view.RecentSpan = 0.0
            }
            Add-BandwidthTestEvent $State "$($run.Protocol) connected to $($run.Peer)" '32'
            $State.BandwidthInteropRun = @{ Test = $run; At = $run.StartUs; In = 0L; Out = 0L; Expected = 0L; Received = 0L }
        }

        $current = $State.BandwidthInteropRun
        $run = $current.Test
        $end = $run.EndUs
        if (-not $end -and $run.Finishing) { break }
        $at = if ($end) { $end } else { $State.Engine.Wire::NowMicroseconds() }
        if ($at -gt $current.At) {
            $received = $run.Received
            $sent = $run.Sent
            $span = ($at - $current.At) / 1000000.0
            $start = $State.StartUnix + ($current.At - $State.BandwidthInteropEpoch) / 1000000.0
            $outBytes = if ($run.Sends) { $sent - $current.Out }
            $lossKnown = $run.IsUdp -and $run.Receives
            $expected = if ($lossKnown) { $run.Expected } else { 0L }
            $accepted = if ($lossKnown) { [Math]::Max(0L, $expected - $run.Missing) } else { 0L }
            $sampleArgs = @{
                Dt = $span; InBytes = $received - $current.In; OutBytes = $outBytes; Streams = $run.Streams
                InLossUnknown = -not $lossKnown
                InExpected = [Math]::Max(0L, $expected - $current.Expected)
                InReceived = [Math]::Max(0L, $accepted - $current.Received)
            }
            if ($lossKnown) { $sampleArgs.Timing = @{ InJitterMs = $run.JitterMs } }
            if (-not $run.IsUdp) { $sampleArgs.StreamState = 'steady' }
            $sample = New-BandwidthTestSample @sampleArgs
            $layer = if ($run.IsUdp) { 'UDP payload' } else { 'TCP payload' }
            if ($run.Receives) { $sample.InLayer = $layer }
            if ($run.Sends) { $sample.OutLayer = $layer }
            $current.Expected = $expected
            $current.Received = $accepted
            if ($run.Receives -and $State.Goodput) {
                $sample.InGoodput = @{ Rate = $sample.InBytes * 8 / $span; Seconds = $span }
            }
            Add-BandwidthTestViewSample $State.Views[$run.Peer] $sample -Count
            Add-BandwidthTestViewSample $State.TotalView $sample -Count
            $sampleEnd = $State.StartUnix + ($at - $State.BandwidthInteropEpoch) / 1000000.0
            Write-BandwidthTestSamples $State @{ $run.Peer = $sample } $start $sampleEnd
            $current.At = $at
            $current.In = $received
            $current.Out = $sent
        }
        if (-not $end) { break }
        $State.BandwidthInteropRun = $null
    }
}

function Invoke-BandwidthTest {
    <#
    .SYNOPSIS
    Measures throughput, packet loss, and timing between network peers.
    .DESCRIPTION
    Run the command on both endpoints, giving each the other's address. By default
    both send TCP traffic, adjust their own stream counts, and exchange UDP timing
    probes. Press Ctrl+C to finish, or set a duration for an unattended test.
    .PARAMETER Interop
    Speak iperf3, iperf2, or MikroTik btest with a compatible endpoint.
    .PARAMETER InteropArgs
    Protocol arguments. Put Network Tools options before --, or pass the arguments as a string array.
    .PARAMETER InteropCredential
    Credentials for a MikroTik btest client or an authenticated btest server.
    .PARAMETER Peer
    Up to 32 peer names or addresses, optionally with ports. Use [address]:port for IPv6.
    .PARAMETER Multicast
    UDP multicast group address and optional port. Each participant sends to the
    group and records the traffic it receives from other senders.
    .PARAMETER Port
    Local listening port and default destination port. Defaults to 5301.
    .PARAMETER LocalAddress
    Local IP address to bind. In multicast mode it selects the interface.
    .PARAMETER Bandwidth
    Outbound test rate in bits per second per peer, for example 10M. Selects paced
    TCP by default. With UDP, it limits the rate at the configured packet size.
    .PARAMETER PacketRate
    Sends UDP test datagrams at the requested packets per second.
    .PARAMETER PacketSize
    UDP test datagram payload size in bytes, including the test header. Defaults to 1200.
    .PARAMETER ProbeRate
    UDP timing probes per second during a TCP test. Omit to adjust the rate automatically.
    .PARAMETER Streams
    Fixed number of outbound TCP streams per peer, subject to both stream limits.
    .PARAMETER MaxStreams
    Maximum combined inbound and outbound TCP data streams across all peers. Defaults to 128.
    .PARAMETER MaxPerPeer
    Maximum combined inbound and outbound TCP data streams for one peer. Defaults to 128.
    .PARAMETER Direction
    Direction of unicast test traffic from this host. Accepts Both (default), Send, or Receive.
    .PARAMETER MulticastTtl
    Multicast hop limit. Defaults to 16.
    .PARAMETER Duration
    Measurement duration in seconds. For durations up to 30 seconds, unpaced TCP
    senders using automatic stream selection with both limits above one can spend
    up to 30 additional seconds settling. Omit for an open-ended test.
    .PARAMETER PlotInterval
    SVG bucket duration in seconds. Supply multiple intervals for separate plots.
    New recordings default to one second.
    .PARAMETER PlotFile
    Filename for a single SVG interval. Resumes the history if the named plot exists.
    .PARAMETER NoPlot
    Disables SVG recording.
    .PARAMETER Goodput
    Adds an SVG graph of delivered test payload in each measured direction.
    .PARAMETER CsvInterval
    Enables CSV recording at the specified bucket durations in seconds.
    .PARAMETER Csv
    Writes CSV measurements in one-second buckets by default.
    .PARAMETER CsvFile
    Filename for a single CSV interval. Appends to an existing compatible recording.
    Defaults to one-second buckets when CsvInterval is omitted.
    .PARAMETER OutputPath
    Directory for recordings. Defaults to the current directory.
    .PARAMETER OutputPrefix
    Prefix for timestamped recording filenames. Defaults to bwtest.
    .PARAMETER CheckpointSeconds
    Seconds between SVG saves during a run. Defaults to 60.
    .PARAMETER BarStyle
    Directional meter glyphs. Select Block (default) or Ascii.
    .PARAMETER NoColor
    Displays the terminal UI without color.
    .PARAMETER LiveSnapshot
    Emit structured live readings once per second as well as the final summary.
    .PARAMETER NoDisplay
    Runs without the terminal UI. Use with Duration for scripted measurements.
    .EXAMPLE
    PS> Invoke-BWTest -Peer 192.0.2.20

    Run this on 192.0.2.10. On 192.0.2.20, run Invoke-BWTest -Peer 192.0.2.10.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Peer')]
    param (
        [Parameter(Mandatory = $true, Position = 0, ParameterSetName = 'Peer')]
        [ValidateNotNullOrEmpty()]
        [string[]]$Peer,

        [Parameter(Mandatory = $true, ParameterSetName = 'Multicast')]
        [ValidateNotNullOrEmpty()]
        [string]$Multicast,

        [Parameter(Mandatory = $true, ParameterSetName = 'Interop')]
        [ValidateSet('iperf3', 'iperf2', 'btest')]
        [string]$Interop,

        [Parameter(ParameterSetName = 'Interop', ValueFromRemainingArguments = $true)]
        [string[]]$InteropArgs,

        [Parameter(ParameterSetName = 'Interop')]
        [pscredential]$InteropCredential,

        [Parameter(ParameterSetName = 'Peer')]
        [Parameter(ParameterSetName = 'Multicast')]
        [ValidateRange(1, 65535)]
        [int]$Port = 5301,

        [Parameter(ParameterSetName = 'Peer')]
        [Parameter(ParameterSetName = 'Multicast')]
        [string]$LocalAddress,

        [Parameter(ParameterSetName = 'Peer')]
        [Parameter(ParameterSetName = 'Multicast')]
        [object]$Bandwidth,

        [Parameter(ParameterSetName = 'Peer')]
        [Parameter(ParameterSetName = 'Multicast')]
        [ValidateRange(1, 10000000)]
        [int]$PacketRate,

        [Parameter(ParameterSetName = 'Peer')]
        [Parameter(ParameterSetName = 'Multicast')]
        [ValidateRange(52, 65000)]
        [int]$PacketSize = 1200,

        [Parameter(ParameterSetName = 'Peer')]
        [ValidateRange(1, 100000)]
        [int]$ProbeRate,

        [Parameter(ParameterSetName = 'Peer')]
        [ValidateRange('Positive')]
        [int]$Streams,

        [Parameter(ParameterSetName = 'Peer')]
        [ValidateRange('Positive')]
        [int]$MaxStreams = 128,

        [Parameter(ParameterSetName = 'Peer')]
        [ValidateRange('Positive')]
        [int]$MaxPerPeer = 128,

        [Parameter(ParameterSetName = 'Peer')]
        [ValidateSet('Both', 'Send', 'Receive')]
        [string]$Direction = 'Both',

        [Parameter(ParameterSetName = 'Multicast')]
        [ValidateRange(0, 255)]
        [int]$MulticastTtl = 16,

        [Parameter(ParameterSetName = 'Peer')]
        [Parameter(ParameterSetName = 'Multicast')]
        [ValidateRange(0.1, 31536000)]
        [double]$Duration,

        [ValidateRange(0.1, 86400)]
        [double[]]$PlotInterval = @(1),

        [ValidateNotNullOrEmpty()]
        [string]$PlotFile,

        [switch]$NoPlot,

        [switch]$Goodput,

        [ValidateRange(0.1, 86400)]
        [double[]]$CsvInterval,

        [switch]$Csv,

        [ValidateNotNullOrEmpty()]
        [string]$CsvFile,

        [string]$OutputPath = '.',

        [ValidatePattern('^[^\\/:*?"<>|]+$')]
        [string]$OutputPrefix = 'bwtest',

        [ValidateRange(1, 86400)]
        [double]$CheckpointSeconds = 60,

        [ValidateSet('Block', 'Ascii')]
        [string]$BarStyle = 'Block',

        [switch]$NoColor,
        [switch]$LiveSnapshot,
        [switch]$NoDisplay,
        [Parameter(DontShow)]
        [IO.StringWriter]$MemoryCsv,
        [Parameter(DontShow)]
        [System.Threading.CancellationToken]$StopToken = [System.Threading.CancellationToken]::None
    )

    $MemoryRecording = $null -ne $MemoryCsv
    $bandwidthBps = $null
    if ($PSBoundParameters.ContainsKey('Bandwidth')) {
        $bandwidthBps = ConvertFrom-BandwidthTestRate -Value $Bandwidth -Name 'Bandwidth'
    }
    $localIp = $null
    if ($LocalAddress -and -not [System.Net.IPAddress]::TryParse($LocalAddress, [ref]$localIp)) {
        throw "-LocalAddress '$LocalAddress' isn't an IP address."
    }

    $udpSize = $PacketSize
    $udpRate = 0.0
    $autoProbeRate = $false
    $group = $null
    if ($Interop) {
        $mode = 'Interop'
        $modeText = $Interop
    } elseif ($PSCmdlet.ParameterSetName -eq 'Multicast') {
        $mode = 'Multicast'
        $groupSpec = ConvertTo-BandwidthTestEndpoint -Spec $Multicast -DefaultPort $Port
        if (-not [System.Net.IPAddress]::TryParse($groupSpec.Host, [ref]$group) -or
            -not ($group.IsIPv6Multicast -or ($group.AddressFamily -eq 'InterNetwork' -and ($group.GetAddressBytes()[0] -band 0xF0) -eq 0xE0))) {
            throw "-Multicast '$Multicast' isn't a multicast group address (224.0.0.0/4 or ff00::/8)."
        }
        $udpRate = if ($PSBoundParameters.ContainsKey('PacketRate')) { [double]$PacketRate } else { 1e6 / ($udpSize * 8) }
        if ($bandwidthBps) {
            $byBandwidth = $bandwidthBps / ($udpSize * 8)
            $udpRate = if ($PSBoundParameters.ContainsKey('PacketRate')) { [Math]::Min($udpRate, $byBandwidth) } else { $byBandwidth }
        }
        $modeText = "multicast $($group) $(Format-SnmpBitRateShort ($udpRate * $udpSize * 8))"
    } elseif ($PSBoundParameters.ContainsKey('PacketRate')) {
        $mode = 'Udp'
        $udpRate = [double]$PacketRate
        if ($bandwidthBps) {
            $udpRate = [Math]::Min($udpRate, $bandwidthBps / ($udpSize * 8))
        }
        $modeText = "UDP $([Math]::Round($udpRate))pps x $($udpSize)B"
    } else {
        $mode = if ($bandwidthBps) { 'Paced' } else { 'Saturate' }
        $udpSize = $script:BandwidthTestProbeSize
        $autoProbeRate = -not $PSBoundParameters.ContainsKey('ProbeRate')
        $udpRate = if ($autoProbeRate) { 1.0 } else { [double]$ProbeRate }
        $modeText = if ($bandwidthBps) { "TCP paced $(Format-SnmpBitRateShort $bandwidthBps)" } else { 'TCP saturate' }
        $modeText += if ($Streams) { ", $Streams streams" } else { ', auto streams' }
    }
    if ($Direction -eq 'Receive') {
        $modeText = 'receive only'
    } elseif ($Direction -eq 'Send') {
        $modeText = "send only $modeText"
    }

    $peerSpecs = @()
    if ($mode -ne 'Multicast' -and -not $Interop) {
        $seen = @{}
        foreach ($spec in $Peer) {
            foreach ($item in ($spec -split ',')) {
                if (-not $item.Trim()) { continue }
                $endpointSpec = ConvertTo-BandwidthTestEndpoint -Spec $item -DefaultPort $Port
                $literal = $null
                $hostKey = if ([ipaddress]::TryParse($endpointSpec.Host, [ref]$literal)) { Get-BandwidthTestAddressText $literal } else { $endpointSpec.Host }
                $key = "${hostKey}:$($endpointSpec.Port)"
                if ($seen.ContainsKey($key)) { continue }
                if ($peerSpecs.Count -ge 32) { throw '-Peer accepts at most 32 distinct peers per instance.' }
                $seen[$key] = $true
                $peerSpecs += $endpointSpec
            }
        }
        if ($peerSpecs.Count -eq 0) {
            throw '-Peer needs at least one host.'
        }
    }

    $outputDirectory = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
    if ($PlotFile -and ($NoPlot -or $PlotInterval.Count -ne 1 -or [IO.Path]::GetExtension($PlotFile) -ne '.svg')) {
        throw '-PlotFile requires an SVG filename and a single plot interval with plotting enabled.'
    }
    $plotIntervals = if ($NoPlot) { @() } else { @($PlotInterval | Sort-Object -Unique) }
    $csvIntervals = if ($PSBoundParameters.ContainsKey('CsvInterval')) { @($CsvInterval | Sort-Object -Unique) } elseif ($Csv -or $CsvFile) { @(1.0) } else { @() }
    if ($CsvFile -and ($csvIntervals.Count -ne 1 -or [IO.Path]::GetExtension($CsvFile) -ne '.csv')) {
        throw '-CsvFile requires a CSV filename and a single CSV interval.'
    }
    $interactive = -not $NoDisplay -and (Test-BandwidthMonitorTerminal)

    $engine = Initialize-BandwidthTestEngine
    if ($Interop) {
        $interopTest = Get-BandwidthInteropSettings $engine $Interop $InteropArgs $InteropCredential
        $interopSettings = $interopTest.Settings
        $modeText += if ($interopSettings.Host) {
            if ($interopSettings.Udp) { ' UDP client' } else { ' TCP client' }
        } elseif ($Interop -in 'iperf3', 'btest') { ' TCP/UDP server' }
        elseif ($interopSettings.Udp) { ' UDP server' } else { ' TCP server' }
    }
    $peers = [System.Collections.Generic.List[object]]::new()
    foreach ($endpointSpec in $peerSpecs) {
        $seenAddresses = [System.Collections.Generic.HashSet[ipaddress]]::new()
        $addresses = [ipaddress[]]@(foreach ($address in (Resolve-BandwidthTestAddress $endpointSpec.Host -LocalAddress $localIp)) {
            if ($address.IsIPv4MappedToIPv6) { $address = $address.MapToIPv4() }
            if ($seenAddresses.Add($address)) { $address }
        })
        $endpoint = [System.Net.IPEndPoint]::new($addresses[0], $endpointSpec.Port)
        $name = if ($endpointSpec.Host -eq $script:BandwidthTestTotalName) { "$($endpointSpec.Host):$($endpointSpec.Port)" }
                elseif ($endpointSpec.Port -eq $Port) { $endpointSpec.Host } else { $endpointSpec.Spec }
        $peers.Add(@{
                Name         = $name
                Port         = $endpointSpec.Port
                Endpoint     = $endpoint
                Addresses    = $addresses
                NextAddress  = 0
                Channels     = [System.Collections.Generic.List[object]]::new()
                Connect      = $null
                NextConnect  = 0.0
                Up           = $false
                EverUp       = $false
                DownSince    = 0.0
                PeerId       = $null
                PeerToken    = $null
                PeerKey      = $null
                PeerName     = $null
                Direction    = 'Both'
                RemoteStats  = $null
                Transport    = $engine.TransportMeter::new()
                TcpTxCounter = $engine.Counter::new()
                UdpTxCounter = $engine.Counter::new()
                RxCounter    = $engine.Counter::new()
                RxStream     = $null
                Limiter      = $engine.RateLimiter::new($(if ($mode -eq 'Paced') { $bandwidthBps / 8 } else { 0.0 }))
                Pumps        = [System.Collections.Generic.List[object]]::new()
                Sinks        = [System.Collections.Generic.List[object]]::new()
                NextPump     = 0.0
                NextFlowId   = 0
                PumpError    = $null
                ReverseDials = @{}
                ReverseRequests = @{}
                ReverseLastFlow = 0
                Plan         = $null
                DataHello    = $null
                UdpSender    = $null
                DeliveryTracker = @{}
                UdpSequence  = [long]0
                InExpected   = [long]0
                LossSeen     = $false
                LossResync   = $false
                Last         = $null
            })
    }
    if ($mode -eq 'Saturate' -and @($peers | Where-Object { $_.Addresses.Where({ [System.Net.IPAddress]::IsLoopback($_) }).Count }).Count) {
        Write-Warning 'Saturating a loopback peer only measures how fast this machine can copy data, and keeps its CPUs busy. Use -Bandwidth or -PacketRate for local tests.'
    }

    $outputs = [System.Collections.Generic.List[object]]::new()
    if (!$MemoryRecording -and ($plotIntervals.Count -or $csvIntervals.Count)) {
        [void](New-Item -ItemType Directory -Path $outputDirectory -Force)
    }
    try {
        $recordingStart = [DateTimeOffset]::UtcNow
        $recordings = @{}
        $namedPlot = $null
        if (!$MemoryRecording -and $PlotFile) {
            $plotPath = [IO.Path]::GetFullPath($PlotFile, $outputDirectory)
            [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($plotPath))
            $requested = if ($PSBoundParameters.ContainsKey('PlotInterval')) { $PlotInterval[0] } else { [double]::NaN }
            $namedPlot = Open-BandwidthTestPlot $requested $plotPath ($recordingStart.ToUnixTimeMilliseconds() / 1000.0)
            $plotIntervals = @($namedPlot.Interval)
        }
        if (!$MemoryRecording) {
            $suffixes = @(
                if (!$PlotFile) { foreach ($i in $plotIntervals) { "$(Format-BandwidthTestInterval $i).svg" } }
                if (!$CsvFile) { foreach ($i in $csvIntervals) { "$(Format-BandwidthTestInterval $i).csv" } }
            )
            $recordings = New-BandwidthTestRecordings $outputDirectory $OutputPrefix $suffixes $recordingStart
        }
        $intervals = @($plotIntervals) + @($csvIntervals) + @(1.0) | Sort-Object -Unique
        foreach ($interval in $intervals) {
            $label = Format-BandwidthTestInterval $interval
            $output = @{ Interval = $interval; Aggregator = (New-BandwidthTestAggregator $interval); Plot = $null; Csv = $null; Summary = ($interval -eq 1.0) }
            $outputs.Add($output)
            if ($plotIntervals -contains $interval) {
                if ($MemoryRecording) { $output.Plot = New-BandwidthTestPlotStore $interval 'plot.svg' }
                elseif ($namedPlot) { $output.Plot = $namedPlot; $namedPlot = $null }
                else {
                    $file = $recordings["$label.svg"]
                    $output.Plot = New-BandwidthTestPlotStore $interval $file.Path
                    $output.Plot.Lock = $file.Lock
                    $recordings.Remove("$label.svg")
                }
                $output.Plot.Goodput = $output.Plot.Goodput -or $Goodput
            }
            if ($csvIntervals -contains $interval) {
                if ($MemoryRecording) {
                    $output.Csv = $MemoryCsv
                } elseif ($CsvFile) {
                    $csvPath = [IO.Path]::GetFullPath($CsvFile, $outputDirectory)
                    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($csvPath))
                    $output.Csv = Open-BandwidthTestCsv $csvPath
                } else {
                    $file = $recordings["$label.csv"]
                    $output.Csv = $engine.CsvFile::new($file.Path, $script:BandwidthTestCsvHeader, $file.Lock)
                    $recordings.Remove("$label.csv")
                }
                $output.CsvPath = if ($MemoryRecording) { 'samples.csv' } else { $output.Csv.FilePath }
            }
        }
    } catch {
        if ($namedPlot) { $namedPlot.Lock.Dispose() }
        [void](Close-BandwidthTestOutputs $outputs)
        throw
    } finally {
        foreach ($file in $recordings.Values) { $file.Lock.Dispose() }
    }

    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $startUnix = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0
    $interopEpoch = if ($Interop) { $engine.Wire::NowMicroseconds() }
    $totalView = New-BandwidthTestView -Name $script:BandwidthTestTotalName -Kind Total
    $views = [ordered]@{}
    foreach ($entry in $peers) {
        $views[$entry.Name] = New-BandwidthTestView -Name $entry.Name -Kind Peer -Peer $entry
    }
    $views[$script:BandwidthTestTotalName] = $totalView
    $localName = [Environment]::MachineName
    $state = @{
        Mode            = $mode
        ModeText        = $modeText
        LocalName       = $localName
        ListenText      = if ($Interop) {
            if ($interopSettings.Host) { "connecting to $($interopSettings.Host) port $($interopSettings.Port)" }
            else { "listening on $($interopSettings.Port)" }
        } elseif ($mode -eq 'Multicast') { "group port $($groupSpec.Port)" } else { "listening on $Port" }
        BandwidthInteropEpoch     = $interopEpoch
        BandwidthInteropTotals    = @{}
        Clock           = $clock
        StartUnix       = $startUnix
        LastTick        = $startUnix
        Engine          = $engine
        InstanceId      = ([guid]::NewGuid()).ToString('N')
        Token           = $engine.Wire::NewId()
        Key             = $engine.Wire::NewId()
        Port            = $Port
        LocalAddress    = $localIp
        Direction       = $Direction
        Goodput         = $Goodput -and -not $NoPlot
        Streams         = $Streams
        MaxStreams      = $MaxStreams
        MaxPerPeer      = $MaxPerPeer
        RunWindow       = if ($mode -eq 'Saturate' -and $Direction -ne 'Receive' -and
            $Streams -eq 0 -and $MaxStreams -gt 1 -and $MaxPerPeer -gt 1) { New-BandwidthTestRunWindow $Duration }
        UdpSize         = $udpSize
        UdpRate         = $udpRate
        AutoProbeRate   = $autoProbeRate
        Peers           = $peers
        Pending         = [System.Collections.Generic.List[object]]::new()
        Sources         = @{}
        Views           = $views
        TotalView       = $totalView
        ShowTotal       = ($mode -eq 'Multicast' -or $peers.Count -gt 1)
        Events          = [System.Collections.Generic.List[object]]::new()
        Outputs         = $outputs
        PlotIntervals   = $plotIntervals
        CsvIntervals    = $csvIntervals
        PlotTitle       = "Bandwidth test from $localName"
        PlotJob         = $null
        LastSave        = $null
        OutputLimit     = [long]([GC]::GetGCMemoryInfo().TotalAvailableMemoryBytes / 50)
        MemoryRecording = $MemoryRecording
        BufferedBytes   = 0L
        Omitted         = 0L
        Interactive     = $interactive
        LastError       = $null
        BarStyle        = $BarStyle
        Listener        = $null
        Udp             = $null
        Receiver        = $null
        MulticastSender = $null
        MulticastTx     = $engine.Counter::new()
        MulticastTxLast = 0.0
    }

    $escape = [char]27
    $screenActive = $false
    $savedTreatControlC = $false
    $savedEncoding = $null
    $completed = $false
    try {
        if ($Interop) {
            $state.BandwidthInteropSession = $engine.BandwidthInteropSession::new($interopSettings)
        } elseif ($mode -eq 'Multicast') {
            $family = $group.AddressFamily
            $interfaceIndex = Get-BandwidthTestMulticastInterface $group $localIp
            try {
                $state.Udp = New-BandwidthTestUdpSocket -Family $family -Port $groupSpec.Port -Reuse
            } catch {
                throw "Can't listen on UDP port $($groupSpec.Port): $($_.Exception.Message)"
            }
            if ($family -eq 'InterNetwork') {
                $membership = if ($localIp) { [System.Net.Sockets.MulticastOption]::new($group, $localIp) } else { [System.Net.Sockets.MulticastOption]::new($group) }
                $state.Udp.SetSocketOption([System.Net.Sockets.SocketOptionLevel]::IP, [System.Net.Sockets.SocketOptionName]::AddMembership, $membership)
                $state.Udp.SetSocketOption([System.Net.Sockets.SocketOptionLevel]::IP, [System.Net.Sockets.SocketOptionName]::MulticastTimeToLive, $MulticastTtl)
                if ($localIp) {
                    $state.Udp.SetSocketOption([System.Net.Sockets.SocketOptionLevel]::IP, [System.Net.Sockets.SocketOptionName]::MulticastInterface, $localIp.GetAddressBytes())
                }
            } else {
                $membership = [System.Net.Sockets.IPv6MulticastOption]::new($group, [long]$interfaceIndex)
                $state.Udp.SetSocketOption([System.Net.Sockets.SocketOptionLevel]::IPv6, [System.Net.Sockets.SocketOptionName]::AddMembership, $membership)
                if ($interfaceIndex) {
                    $state.Udp.SetSocketOption([System.Net.Sockets.SocketOptionLevel]::IPv6, [System.Net.Sockets.SocketOptionName]::MulticastInterface, $interfaceIndex)
                    $group = [System.Net.IPAddress]::new($group.GetAddressBytes(), [long]$interfaceIndex)
                }
                $state.Udp.SetSocketOption([System.Net.Sockets.SocketOptionLevel]::IPv6, [System.Net.Sockets.SocketOptionName]::MulticastTimeToLive, $MulticastTtl)
            }
            $state.Receiver = $engine.UdpReceiver::new($state.Udp, [uint64[]]@($script:BandwidthTestMulticastToken), $state.Key, $true)
            $state.Group = $group
            $state.GroupPort = $groupSpec.Port
            $state.GroupInterface = $interfaceIndex
            $state.PacketObserver = Open-BandwidthTestPacketObserver $engine $groupSpec.Port
            if ($state.PacketObserver) {
                $state.OutObservation = $state.PacketObserver.RegisterMulticast($script:BandwidthTestTotalName, $null, $group, $groupSpec.Port, $localIp, $interfaceIndex, $script:BandwidthTestMulticastToken, $state.Key, $true)
            }
            $state.Receiver.SetMulticastDestination($group, $interfaceIndex)
            $state.Receiver.Start()
            $state.MulticastSender = $engine.UdpSender::new($state.Udp, [System.Net.IPEndPoint]::new($group, $groupSpec.Port), $script:BandwidthTestMulticastToken, $state.Key, $udpSize, $udpRate, [long]0, $state.MulticastTx, $null)
            $state.MulticastSender.Start()
        } else {
            try {
                $state.PacketObserver = Open-BandwidthTestPacketObserver $engine $Port @($peers | ForEach-Object Port)
                $state.Listener = if ($localIp) { [System.Net.Sockets.TcpListener]::new($localIp, $Port) } else { [System.Net.Sockets.TcpListener]::Create($Port) }
                $state.Listener.Start()
                $state.Udp = New-BandwidthTestUdpSocket -LocalAddress $localIp -Port $Port
            } catch {
                throw "Can't listen on port ${Port}: $($_.Exception.Message). Choose another -Port."
            }
            $state.Receiver = $engine.UdpReceiver::new($state.Udp, [uint64[]]@($state.Token), [uint64]0, $false)
            $state.Receiver.Start()
        }

        if ($interactive) {
            $savedTreatControlC = [Console]::TreatControlCAsInput
            $savedEncoding = [Console]::OutputEncoding
            [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
            [Console]::TreatControlCAsInput = $true
            [Console]::Write("$escape[?1049h$escape[?25l$escape[2J")
            $screenActive = $true
        }

        $tick = $script:BandwidthTestTickSeconds
        $nextTick = $tick
        $nextOutputRetry = 0.0
        $nextCheckpoint = $CheckpointSeconds
        $nextSnapshot = 0.0
        $nextRender = 0.0
        $lastSize = ''
        $running = $true
        while ($running -and !$StopToken.IsCancellationRequested) {
            if ($interactive) {
                while ([Console]::KeyAvailable) {
                    $running = Invoke-BandwidthTestKey -State $state -Key ([Console]::ReadKey($true))
                    $nextRender = 0.0
                    if (-not $running) { break }
                }
                if (-not $running) { break }
            }

            $now = $clock.Elapsed.TotalSeconds
            foreach ($entry in $peers) {
                Update-BandwidthTestPeer -State $state -Peer $entry -Now $now
            }
            if ($state.Listener) {
                Update-BandwidthTestAccepts -State $state -Now $now
            }

            $runWindow = $state.RunWindow
            $windowDeadline = if ($runWindow -and $null -ne $runWindow.UsableAt) {
                (Get-BandwidthTestRunStop $runWindow $now $peers) ?? ($runWindow.UsableAt + $script:BandwidthTestStabilitySeconds)
            }
            if ($now -ge $nextTick -or ($null -ne $windowDeadline -and $now -ge $windowDeadline)) {
                if ($Interop) { Update-BandwidthInteropTest $state }
                else { Invoke-BandwidthTestTick -State $state }
                if ($LiveSnapshot -and $now -ge $nextSnapshot) {
                    Get-BandwidthTestLiveSnapshot $state
                    $nextSnapshot = if ($Interop -and $interopTest.Interval -eq 0) { [double]::PositiveInfinity }
                        elseif ($Interop) { $now + $interopTest.Interval } else { $now + 1 }
                }
                $nextTick = [Math]::Max($nextTick + $tick, $clock.Elapsed.TotalSeconds + 0.01)
            }
            if ($state.PlotJob) { Complete-BandwidthTestPlotCheckpoint $state }
            if ($now -ge $nextOutputRetry) {
                $retryPlot = $false
                foreach ($output in $outputs) {
                    if ($output.CsvError) { Restore-BandwidthTestCsv $state $output }
                    if ($output.PlotError -and $now -ge $output.PlotRetry) { $retryPlot = $true }
                }
                if ($retryPlot -and $now -lt $nextCheckpoint) { Start-BandwidthTestPlotCheckpoint $state -FailedOnly }
                $nextOutputRetry = $now + 0.1
            }
            if ($plotIntervals.Count -and $now -ge $nextCheckpoint) {
                Save-BandwidthTestOutputs -State $state
                $nextCheckpoint = $clock.Elapsed.TotalSeconds + $CheckpointSeconds
            }
            if ($state.BandwidthInteropSession -and $state.BandwidthInteropSession.Completed) {
                Update-BandwidthInteropTest $state
                if ($state.BandwidthInteropSession.Error) { throw $state.BandwidthInteropSession.Error }
                if ($LiveSnapshot) { Get-BandwidthTestLiveSnapshot $state }
                break
            }
            if ($PSBoundParameters.ContainsKey('Duration')) {
                if ($runWindow -and $null -ne $runWindow.UsableAt) {
                    $stop = Get-BandwidthTestRunStop $runWindow $now $peers
                    if ($null -ne $stop -and $now -ge $stop -and $runWindow.RecordedThrough -ge $runWindow.End) { break }
                } elseif ($now -ge $Duration) { break }
            }

            if ($interactive -and $now -ge $nextRender) {
                $width = [Console]::WindowWidth
                $height = [Console]::WindowHeight
                if ("$width x $height" -ne $lastSize) {
                    [Console]::Write("$escape[2J")
                    $lastSize = "$width x $height"
                }
                $lines = Format-BandwidthTestFrame -State $state -Width $width -Height $height -NoColor:$NoColor
                $frame = [System.Text.StringBuilder]::new()
                for ($i = 0; $i -lt [Math]::Min($lines.Count, $height); $i++) {
                    [void]$frame.Append("$escape[$($i + 1);1H").Append($lines[$i]).Append("$escape[0m$escape[K")
                }
                [void]$frame.Append("$escape[J")
                [Console]::Write($frame.ToString())
                $nextRender = $now + 0.25
            }
            Start-Sleep -Milliseconds 10
        }
        if ($StopToken.IsCancellationRequested) { Invoke-BandwidthTestTick -State $state }
        $completed = $true
    } finally {
        if ($state.BandwidthInteropSession) {
            $state.BandwidthInteropSession.Dispose()
            Update-BandwidthInteropTest $state
        }
        foreach ($entry in $peers) {
            Stop-BandwidthTestPeerTraffic -Peer $entry
            if ($entry.Connect) {
                $entry.Connect.Socket.Dispose()
            }
            foreach ($wrapper in $entry.Channels) {
                $wrapper.Channel.Dispose()
            }
            foreach ($sink in $entry.Sinks) {
                $sink.Sink.Dispose()
            }
        }
        foreach ($pending in $state.Pending) {
            $pending.Socket.Dispose()
        }
        if ($state.PacketObserver) { $state.PacketObserver.Dispose() }
        if ($state.MulticastSender) { $state.MulticastSender.Dispose() }
        if ($state.Listener) { $state.Listener.Stop() }
        if ($state.Udp) { $state.Udp.Dispose() }
        if ($state.Receiver) { $state.Receiver.Dispose() }
        $outputFailures = @()
        try {
            $outputFailures += @(Complete-BandwidthTestOutputSave $state ($screenActive -and $completed))
        } catch {
            $outputFailures += $_.Exception.Message
        } finally {
            try {
                $outputFailures += @(Close-BandwidthTestOutputs $outputs)
            } finally {
                if ($screenActive) {
                    [Console]::Write("$escape[0m$escape[?25h$escape[?1049l")
                    [Console]::TreatControlCAsInput = $savedTreatControlC
                    [Console]::OutputEncoding = $savedEncoding
                }
            }
        }
        if ($outputFailures.Count) { Write-Warning ($outputFailures -join [Environment]::NewLine) }
    }

    if ($completed) {
        foreach ($entry in $peers) {
            if ($entry.DuplicateOf) { continue }
            $tcpStatus = Get-BandwidthTestTcpStatus $entry -Final
            if ($tcpStatus) { Write-Warning "$($entry.Name) $tcpStatus" }
        }
        if ($state.RunWindow) { Write-BandwidthTestRunNotice $state.RunWindow }
        if ($MemoryRecording) {
            $files = @{}
            foreach ($output in $outputs) {
                if ($output.Plot) {
                    try { $files['plot.svg'] = [Text.Encoding]::UTF8.GetBytes((ConvertTo-BandwidthTestSvg $output.Plot $state.PlotTitle)) }
                    catch { Write-Warning "Couldn't render the SVG download: $($_.Exception.Message)" }
                }
            }
            [pscustomobject]@{ PSTypeName = 'NetworkTools.BandwidthTestRecording'; Files = $files }
        } else {
            foreach ($output in $outputs) {
                if ($output.Plot) { Write-Verbose "Plot: $($output.Plot.Path)" }
            }
        }
        Get-BandwidthTestSummary -State $state
    }
}

Set-Alias -Name Send-InterfaceStimulus -Value Send-Stimulus
Set-Alias -Name Invoke-BwMon -Value Invoke-BandwidthMonitor
Set-Alias -Name Invoke-BWTest -Value Invoke-BandwidthTest

#region DNS client

$script:DnsClientSource = @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace NetworkTools.DnsClient
{
    public enum RecordType : ushort
    {
        A = 1, NS = 2, CNAME = 5, SOA = 6, PTR = 12, MX = 15, TXT = 16, AAAA = 28,
        SRV = 33, NAPTR = 35, DNAME = 39, OPT = 41, DS = 43, SSHFP = 44, RRSIG = 46,
        NSEC = 47, DNSKEY = 48, NSEC3 = 50, NSEC3PARAM = 51, TLSA = 52, CDS = 59,
        CDNSKEY = 60, SVCB = 64, HTTPS = 65, ANY = 255, URI = 256, CAA = 257
    }

    public sealed class Record
    {
        public string Name { get; set; }
        public string Type { get; set; }
        public string Class { get; set; }
        public long Ttl { get; set; }
        public DateTime ExpiresAt { get; set; }
        public string Data { get; set; }
        public ushort? Preference { get; set; }
        public string Exchange { get; set; }
        public string Text { get; set; }
        public string TxtKind { get; set; }
        public string TxtLabel { get; set; }
        public bool Different { get; set; }
        internal ushort Code;
        internal uint? Minimum;
        internal string Target;
        internal string Key { get { return Name + "\t" + Class + "\t" + Type + "\t" + Data; } }
    }

    public sealed class Response
    {
        public string Resolver { get; set; }
        public string Server { get; set; }
        public string Transport { get; set; }
        public string Status { get; set; }
        public string Flags { get; set; }
        public bool AuthenticatedData { get; set; }
        public double? LatencyMs { get; set; }
        public DateTime ReceivedAt { get; set; }
        public DateTime? ExpiresAt { get; set; }
        public long? Ttl { get; set; }
        public string Error { get; set; }
        public Record[] Answer { get; set; } = new Record[0];
        public Record[] Authority { get; set; } = new Record[0];
        public Record[] Additional { get; set; } = new Record[0];
        public TraceStep[] Trace { get; set; } = new TraceStep[0];
        public SpfReference[] SpfReferences { get; set; } = new SpfReference[0];
        public bool SpfReferencesTruncated { get; set; }
        public string[] Checks { get; set; } = new string[0];
        internal int Rcode;
        internal bool Authoritative;
    }

    public sealed class SpfReference
    {
        public string Parent { get; set; }
        public string Term { get; set; }
        public string Target { get; set; }
        public int Depth { get; set; }
        public string Status { get; set; }
        public long? Ttl { get; set; }
        public DateTime? ExpiresAt { get; set; }
        public string Error { get; set; }
        public string[] Policies { get; set; } = new string[0];
        internal string Key { get { return Parent + "\t" + Term + "\t" + Status + "\t" +
            string.Join("\n", Policies.OrderBy(p => p, StringComparer.Ordinal)); } }
    }

    public sealed class TraceStep
    {
        public string Name { get; set; }
        public string Type { get; set; }
        public string Server { get; set; }
        public string Transport { get; set; }
        public string Status { get; set; }
        public string Detail { get; set; }
    }

    public static class Client
    {
        private const string MediaType = "application/dns-message";
        private static readonly HttpClient Http = new HttpClient(new HttpClientHandler {
            AllowAutoRedirect = false, UseCookies = false
        }) { Timeout = Timeout.InfiniteTimeSpan };

        public static string TypeName(ushort code)
        {
            return Enum.GetName(typeof(RecordType), code) ?? "TYPE" + code;
        }

        public static ushort TypeCode(string value)
        {
            ushort code;
            string number = value.StartsWith("TYPE", StringComparison.OrdinalIgnoreCase) ? value.Substring(4) : value;
            if (ushort.TryParse(number, NumberStyles.None, CultureInfo.InvariantCulture, out code) ||
                value.All(c => c >= '0' && c <= '9' || c >= 'A' && c <= 'Z') &&
                Enum.TryParse<RecordType>(value, false, out var named) && (code = (ushort)named) != 0)
            {
                if (code != 0 && code != 41 && (code < 249 || code >= 255)) return code;
            }
            throw new ArgumentException("Unsupported DNS record type: " + value);
        }

        public static string Normalize(string name)
        {
            if (name == ".") return name;
            if (name.EndsWith(".", StringComparison.Ordinal)) name = name.Substring(0, name.Length - 1);
            var idn = new IdnMapping();
            var labels = name.Split('.');
            for (int i = 0; i < labels.Length; i++)
            {
                string label = labels[i];
                if (label.Any(c => c > 127)) label = idn.GetAscii(label);
                if (label.Length == 0 || label.Length > 63 ||
                    (label != "*" && label.Any(c => !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' ||
                        c >= '0' && c <= '9' || c == '-' || c == '_'))))
                    throw new ArgumentException("Invalid DNS label: " + labels[i]);
                labels[i] = label.ToLowerInvariant();
            }
            name = string.Join(".", labels) + ".";
            if (name.Length > 254) throw new ArgumentException("DNS names are limited to 255 wire bytes.");
            return name;
        }

        public static string ReverseName(string value)
        {
            if (!IPAddress.TryParse(value, out var ip)) throw new ArgumentException("Enter an IPv4 or IPv6 address.");
            byte[] bytes = ip.GetAddressBytes();
            if (ip.AddressFamily == AddressFamily.InterNetwork)
                return string.Join(".", bytes.Reverse()) + ".in-addr.arpa.";
            string hex = BitConverter.ToString(bytes).Replace("-", "").ToLowerInvariant();
            return string.Join(".", hex.Reverse()) + ".ip6.arpa.";
        }

        public static string DkimKeyIssue(string value, string algorithm)
        {
            byte[] bytes;
            try { bytes = Convert.FromBase64String(value); }
            catch (FormatException) { return "The DKIM p= value is not valid base64."; }
            if (algorithm.Equals("ed25519", StringComparison.OrdinalIgnoreCase))
                return bytes.Length == 32 ? null : "An Ed25519 public key must contain 32 bytes.";
            if (!algorithm.Equals("rsa", StringComparison.OrdinalIgnoreCase))
                return "Unrecognized DKIM key algorithm '" + algorithm + "'.";
            using (var rsa = RSA.Create())
            {
                try
                {
                    int read;
                    try { rsa.ImportSubjectPublicKeyInfo(bytes, out read); }
                    catch (CryptographicException) { rsa.ImportRSAPublicKey(bytes, out read); }
                    if (read != bytes.Length) return "The DKIM RSA public key contains trailing data.";
                    if (rsa.KeySize < 1024) return "The DKIM RSA public key is smaller than 1024 bits.";
                    return null;
                }
                catch (CryptographicException) { return "The DKIM p= value does not encode an RSA public key."; }
            }
        }

        private static void Write16(Stream stream, int value)
        {
            stream.WriteByte((byte)(value >> 8));
            stream.WriteByte((byte)value);
        }

        private static byte[] Question(string name, ushort type, ushort id, bool rd, bool dnssec, bool edns)
        {
            using (var stream = new MemoryStream())
            {
                Write16(stream, id);
                Write16(stream, rd ? 0x100 : 0);
                Write16(stream, 1);
                Write16(stream, 0);
                Write16(stream, 0);
                Write16(stream, edns ? 1 : 0);
                if (name != ".")
                {
                    foreach (string label in name.Substring(0, name.Length - 1).Split('.'))
                    {
                        stream.WriteByte((byte)label.Length);
                        byte[] bytes = Encoding.ASCII.GetBytes(label);
                        stream.Write(bytes, 0, bytes.Length);
                    }
                }
                stream.WriteByte(0);
                Write16(stream, type);
                Write16(stream, 1);
                if (edns)
                {
                    stream.WriteByte(0);
                    Write16(stream, 41);
                    Write16(stream, 1232);
                    Write16(stream, 0);
                    Write16(stream, dnssec ? 0x8000 : 0);
                    Write16(stream, 0);
                }
                return stream.ToArray();
            }
        }

        private sealed class Reader
        {
            internal readonly byte[] Bytes;
            internal int Position;
            internal int End;

            internal Reader(byte[] bytes) { Bytes = bytes; End = bytes.Length; }

            internal void Require(int count)
            {
                if (count < 0 || count > End - Position) throw new InvalidDataException("Short DNS message field.");
            }

            internal byte Byte() { Require(1); return Bytes[Position++]; }
            internal ushort U16() { return (ushort)((Byte() << 8) | Byte()); }
            internal uint U32() { return ((uint)U16() << 16) | U16(); }
            internal byte[] Take(int count)
            {
                Require(count);
                var result = new byte[count];
                Buffer.BlockCopy(Bytes, Position, result, 0, count);
                Position += count;
                return result;
            }

            internal string Hex(int count) { return BitConverter.ToString(Take(count)).Replace("-", ""); }
            internal string Rest64() { return Convert.ToBase64String(Take(End - Position)); }
            internal string CharString() { return Escape(Take(Byte()), false); }

            internal string Name()
            {
                int cursor = Position, limit = End, length = 1, hops = 0;
                bool jumped = false;
                var name = new StringBuilder();
                while (cursor < limit)
                {
                    int size = Bytes[cursor++];
                    if (size == 0)
                    {
                        if (!jumped) Position = cursor;
                        return name.Length == 0 ? "." : name.ToString();
                    }
                    if ((size & 0xc0) == 0xc0 && cursor < limit)
                    {
                        int target = ((size & 0x3f) << 8) | Bytes[cursor];
                        if (target < 12 || target >= cursor - 1 || ++hops > 128) break;
                        if (!jumped) Position = cursor + 1;
                        jumped = true;
                        limit = cursor - 1;
                        cursor = target;
                        continue;
                    }
                    length += size + 1;
                    if (size > 63 || size > limit - cursor || length > 255) break;
                    name.Append(Escape(new ArraySegment<byte>(Bytes, cursor, size), true)).Append('.');
                    cursor += size;
                }
                throw new InvalidDataException("Invalid compressed DNS name.");
            }
        }

        private static string Escape(IEnumerable<byte> bytes, bool label)
        {
            var result = new StringBuilder();
            foreach (byte code in bytes)
            {
                char ch = (char)code;
                if (label && ch >= 'A' && ch <= 'Z') ch = char.ToLowerInvariant(ch);
                if (ch < 32 || ch >= 127 || label && " .;()@".Contains(ch))
                    result.Append('\\').Append(code.ToString("D3", CultureInfo.InvariantCulture));
                else
                {
                    if (ch == '\\' || ch == '"') result.Append('\\');
                    result.Append(ch);
                }
            }
            return result.ToString();
        }

        private static string Quote(string value) { return "\"" + value + "\""; }

        private static string ReadData(Reader reader, Record record, int length)
        {
            string prefix;
            switch (record.Code)
            {
                case 1:
                case 28:
                    return new IPAddress(reader.Take(record.Code == 1 ? 4 : 16)).ToString();
                case 2: case 5: case 12: case 39:
                    return record.Target = reader.Name();
                case 6:
                    string primary = reader.Name(), mailbox = reader.Name();
                    uint serial = reader.U32(), refresh = reader.U32(), retry = reader.U32(), expire = reader.U32();
                    uint minimum = reader.U32();
                    record.Minimum = minimum;
                    return $"{primary} {mailbox} {serial} {refresh} {retry} {expire} {minimum}";
                case 15:
                    record.Preference = reader.U16();
                    record.Exchange = reader.Name();
                    return $"{record.Preference} {record.Exchange}";
                case 16: case 99:
                    var chunks = new List<string>();
                    while (reader.Position < reader.End) chunks.Add(reader.CharString());
                    record.Text = string.Concat(chunks);
                    return string.Join(" ", chunks.Select(Quote));
                case 33:
                    return $"{reader.U16()} {reader.U16()} {reader.U16()} {reader.Name()}";
                case 35:
                    return $"{reader.U16()} {reader.U16()} {Quote(reader.CharString())} {Quote(reader.CharString())} {Quote(reader.CharString())} {reader.Name()}";
                case 43: case 59:
                    prefix = $"{reader.U16()} {reader.Byte()} {reader.Byte()}";
                    return prefix + " " + reader.Hex(reader.End - reader.Position);
                case 44:
                    prefix = $"{reader.Byte()} {reader.Byte()}";
                    return prefix + " " + reader.Hex(reader.End - reader.Position);
                case 46:
                    prefix = $"{TypeName(reader.U16())} {reader.Byte()} {reader.Byte()} {reader.U32()}";
                    const string format = "yyyyMMddHHmmss";
                    var expires = DateTimeOffset.FromUnixTimeSeconds(reader.U32()).ToString(format, CultureInfo.InvariantCulture);
                    var inception = DateTimeOffset.FromUnixTimeSeconds(reader.U32()).ToString(format, CultureInfo.InvariantCulture);
                    return $"{prefix} {expires} {inception} {reader.U16()} {reader.Name()} {reader.Rest64()}";
                case 47:
                    return reader.Name() + " " + ReadTypeBitmap(reader);
                case 48: case 60:
                    return $"{reader.U16()} {reader.Byte()} {reader.Byte()} {reader.Rest64()}";
                case 52:
                    prefix = $"{reader.Byte()} {reader.Byte()} {reader.Byte()}";
                    return prefix + " " + reader.Hex(reader.End - reader.Position);
                case 64: case 65:
                    var parameters = new List<string> { reader.U16().ToString(), reader.Name() };
                    int last = -1;
                    while (reader.Position < reader.End)
                    {
                        int key = reader.U16(), size = reader.U16();
                        if (key <= last) throw new InvalidDataException("Invalid SVCB parameter order.");
                        last = key;
                        parameters.Add(ReadSvcParameter(reader, key, size));
                    }
                    return string.Join(" ", parameters);
                case 256:
                    return $"{reader.U16()} {reader.U16()} {Quote(Escape(reader.Take(reader.End - reader.Position), false))}";
                case 257:
                    return $"{reader.Byte()} {reader.CharString()} {Quote(Escape(reader.Take(reader.End - reader.Position), false))}";
                default:
                    return length == 0 ? "\\# 0" : $"\\# {length} {reader.Hex(length)}";
            }
        }

        private static string ReadTypeBitmap(Reader reader)
        {
            var types = new List<string>();
            int last = -1;
            while (reader.Position < reader.End)
            {
                int window = reader.Byte(), length = reader.Byte();
                if (window <= last || length < 1 || length > 32) throw new InvalidDataException("Invalid DNS type bitmap.");
                last = window;
                byte[] bitmap = reader.Take(length);
                for (int bit = 0; bit < bitmap.Length * 8; bit++)
                    if ((bitmap[bit / 8] & (0x80 >> (bit % 8))) != 0) types.Add(TypeName((ushort)(window * 256 + bit)));
            }
            return string.Join(" ", types);
        }

        private static string ReadSvcParameter(Reader reader, int key, int size)
        {
            byte[] bytes = reader.Take(size);
            var value = new Reader(bytes);
            switch (key)
            {
                case 0:
                    var keys = new List<string>();
                    while (value.Position < size) keys.Add(SvcName(value.U16()));
                    return "mandatory=" + string.Join(",", keys);
                case 1:
                    var protocols = new List<string>();
                    while (value.Position < size) protocols.Add(value.CharString().Replace(",", "\\044"));
                    return "alpn=" + Quote(string.Join(",", protocols));
                case 2: if (size == 0) return "no-default-alpn"; break;
                case 3: if (size == 2) return "port=" + value.U16(); break;
                case 4: case 6:
                    var ips = new List<string>();
                    while (value.Position < size) ips.Add(new IPAddress(value.Take(key == 4 ? 4 : 16)).ToString());
                    return SvcName(key) + "=" + string.Join(",", ips);
                case 5: return "ech=" + value.Rest64();
                case 7: return "dohpath=" + Quote(Escape(bytes, false));
            }
            return SvcName(key) + "=" + Quote(string.Concat(bytes.Select(b => "\\" + b.ToString("D3", CultureInfo.InvariantCulture))));
        }

        private static string SvcName(int key)
        {
            string[] names = { "mandatory", "alpn", "no-default-alpn", "port", "ipv4hint", "ech", "ipv6hint", "dohpath" };
            return key < names.Length ? names[key] : "key" + key;
        }

        private static Record[] ReadRecords(Reader reader, int count, DateTime receivedAt, long age, bool additional, ref int extended)
        {
            var records = new List<Record>();
            for (int i = 0; i < count; i++)
            {
                string name = reader.Name();
                ushort type = reader.U16(), @class = reader.U16();
                uint ttl = reader.U32();
                int length = reader.U16();
                reader.Require(length);
                if (type == 41)
                {
                    if (!additional || name != "." || extended >= 0) throw new InvalidDataException("Invalid EDNS record.");
                    extended = (int)(ttl >> 24);
                    reader.Position += length;
                    continue;
                }
                int end = reader.End;
                reader.End = reader.Position + length;
                var record = new Record { Name = name, Code = type, Type = TypeName(type),
                    Class = @class == 1 ? "IN" : "CLASS" + @class, Ttl = Math.Max(0, (ttl & 0x80000000u) == 0 ? ttl - age : 0) };
                record.ExpiresAt = receivedAt.AddSeconds(record.Ttl);
                record.Data = @class == 1 ? ReadData(reader, record, length) : $"\\# {length} {reader.Hex(length)}";
                if (reader.Position != reader.End) throw new InvalidDataException("Invalid DNS record data length.");
                reader.End = end;
                records.Add(record);
            }
            return records.ToArray();
        }

        private static Reader CheckQuestion(byte[] bytes, string name, ushort type, ushort id, out ushort flags)
        {
            var reader = new Reader(bytes);
            if (reader.U16() != id) throw new InvalidDataException("DNS transaction ID did not match.");
            flags = reader.U16();
            if ((flags & 0xf800) != 0x8000 || reader.U16() != 1)
                throw new InvalidDataException("Invalid DNS response header.");
            reader.Position = 12;
            if (reader.Name() != name || reader.U16() != type || reader.U16() != 1)
                throw new InvalidDataException("DNS response question did not match.");
            return reader;
        }

        public static Response Decode(byte[] bytes, string name, ushort type, ushort id, long age)
        {
            Reader reader = CheckQuestion(bytes, name, type, id, out var flags);
            if ((flags & 0x200) != 0) throw new InvalidDataException("DNS reply was truncated.");
            ushort answers = (ushort)((bytes[6] << 8) | bytes[7]);
            ushort authority = (ushort)((bytes[8] << 8) | bytes[9]);
            ushort additional = (ushort)((bytes[10] << 8) | bytes[11]);
            if (answers + authority + additional > (bytes.Length - reader.Position) / 11)
                throw new InvalidDataException("Invalid DNS record counts.");
            int extended = -1;
            var result = new Response { ReceivedAt = DateTime.UtcNow, Authoritative = (flags & 0x400) != 0,
                AuthenticatedData = (flags & 0x20) != 0, Flags = string.Join(" ", new[] {
                    "qr", (flags & 0x400) != 0 ? "aa" : null, (flags & 0x100) != 0 ? "rd" : null,
                    (flags & 0x80) != 0 ? "ra" : null, (flags & 0x20) != 0 ? "ad" : null,
                    (flags & 0x10) != 0 ? "cd" : null }.Where(f => f != null)) };
            result.Answer = ReadRecords(reader, answers, result.ReceivedAt, age, false, ref extended);
            result.Authority = ReadRecords(reader, authority, result.ReceivedAt, age, false, ref extended);
            result.Additional = ReadRecords(reader, additional, result.ReceivedAt, age, true, ref extended);
            if (reader.Position != bytes.Length) throw new InvalidDataException("Trailing bytes in DNS response.");
            result.Rcode = (flags & 15) | (Math.Max(0, extended) << 4);
            SetLifetime(result, type, age);
            return result;
        }

        private static void SetLifetime(Response result, ushort type, long age)
        {
            bool requested = result.Answer.Any(r => r.Class == "IN" && (r.Code == type || type == 255 && r.Code != 46));
            bool referral = result.Rcode == 0 && !requested && !result.Authoritative &&
                result.Authority.Any(r => r.Code == 2) && !result.Authority.Any(r => r.Code == 6);
            string[] codes = { "NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED", "YXDOMAIN", "YXRRSET", "NXRRSET", "NOTAUTH", "NOTZONE" };
            result.Status = result.Rcode == 0 && !requested ? (referral ? "REFERRAL" : "NODATA") :
                result.Rcode < codes.Length ? codes[result.Rcode] : result.Rcode == 16 ? "BADVERS" : "RCODE" + result.Rcode;
            if (result.Rcode != 0 && result.Rcode != 3) return;
            var ttls = result.Answer.Select(r => r.Ttl).ToList();
            if (result.Rcode == 3 || !requested)
                ttls.AddRange(result.Authority.Where(r => r.Minimum.HasValue)
                    .Select(r => Math.Min(r.Ttl, Math.Max(0, r.Minimum.Value - age))));
            if (referral) ttls.AddRange(result.Authority.Where(r => r.Code == 2).Select(r => r.Ttl));
            if (ttls.Count > 0)
            {
                result.Ttl = ttls.Min();
                result.ExpiresAt = result.ReceivedAt.AddSeconds(result.Ttl.Value);
            }
        }

        public static string Compare(Response[] results)
        {
            var replies = results.Where(r => r.Error == null).ToArray();
            if (replies.Length < 2) return replies.Length == 0 ? "Unavailable" : "Single response";
            var sets = replies.Select(r => new HashSet<string>(r.Answer.Select(a => a.Key), StringComparer.Ordinal)).ToArray();
            var common = new HashSet<string>(sets[0], StringComparer.Ordinal);
            foreach (var set in sets.Skip(1)) common.IntersectWith(set);
            foreach (var reply in replies)
                foreach (var record in reply.Answer) record.Different = !common.Contains(record.Key);
            var referenceSet = new HashSet<string>(replies[0].SpfReferences.Select(r => r.Key), StringComparer.Ordinal);
            return sets.Any(s => !sets[0].SetEquals(s)) || replies.Any(r => r.Status != replies[0].Status ||
                r.SpfReferencesTruncated != replies[0].SpfReferencesTruncated ||
                !referenceSet.SetEquals(r.SpfReferences.Select(s => s.Key))) ? "Different" : "Match";
        }

        private static async Task ReadExactly(Stream stream, byte[] bytes, CancellationToken token)
        {
            int read = 0;
            while (read < bytes.Length)
            {
                int count = await stream.ReadAsync(bytes, read, bytes.Length - read, token).ConfigureAwait(false);
                if (count == 0) throw new EndOfStreamException("Incomplete DNS response.");
                read += count;
            }
        }

        private static async Task<byte[]> Tcp(IPEndPoint endpoint, byte[] question, CancellationToken token)
        {
            using (var client = new TcpClient(endpoint.AddressFamily))
            using (token.Register(client.Dispose))
            {
                await client.ConnectAsync(endpoint.Address, endpoint.Port).ConfigureAwait(false);
                using (var stream = client.GetStream())
                {
                    var frame = new byte[question.Length + 2];
                    frame[0] = (byte)(question.Length >> 8);
                    frame[1] = (byte)question.Length;
                    Buffer.BlockCopy(question, 0, frame, 2, question.Length);
                    await stream.WriteAsync(frame, 0, frame.Length, token).ConfigureAwait(false);
                    var prefix = new byte[2];
                    await ReadExactly(stream, prefix, token).ConfigureAwait(false);
                    var message = new byte[(prefix[0] << 8) | prefix[1]];
                    await ReadExactly(stream, message, token).ConfigureAwait(false);
                    return message;
                }
            }
        }

        private static async Task<byte[]> Udp(IPEndPoint endpoint, byte[] question, string name, ushort type, ushort id, CancellationToken token)
        {
            using (var client = new UdpClient(endpoint.AddressFamily))
            using (token.Register(client.Dispose))
            {
                client.Connect(endpoint);
                await client.SendAsync(question, question.Length).ConfigureAwait(false);
                while (true)
                {
                    token.ThrowIfCancellationRequested();
                    var reply = await client.ReceiveAsync().ConfigureAwait(false);
                    try { CheckQuestion(reply.Buffer, name, type, id, out _); }
                    catch (InvalidDataException) { continue; }
                    return reply.Buffer;
                }
            }
        }

        private static async Task<Response> Plain(IPEndPoint endpoint, string name, ushort type, bool tcp, bool rd, bool dnssec, CancellationToken token)
        {
            var timer = Stopwatch.StartNew();
            bool edns = true;
            while (true)
            {
                ushort id = (ushort)RandomNumberGenerator.GetInt32(65536);
                byte[] question = Question(name, type, id, rd, dnssec, edns);
                bool usedTcp = tcp;
                byte[] bytes = usedTcp ? await Tcp(endpoint, question, token).ConfigureAwait(false) :
                    await Udp(endpoint, question, name, type, id, token).ConfigureAwait(false);
                if (!usedTcp && (bytes[2] & 2) != 0)
                {
                    bytes = await Tcp(endpoint, question, token).ConfigureAwait(false);
                    usedTcp = true;
                }
                var reply = Decode(bytes, name, type, id, 0);
                if (edns && !dnssec && (reply.Rcode == 1 || reply.Rcode == 4 || reply.Rcode == 16))
                {
                    edns = false;
                    continue;
                }
                reply.Server = endpoint.ToString();
                reply.Transport = usedTcp ? "TCP" : "UDP";
                reply.LatencyMs = Math.Round(timer.Elapsed.TotalMilliseconds, 1);
                return reply;
            }
        }

        private static async Task<Response> Doh(HttpClient http, Uri uri, string name, ushort type, bool dnssec, CancellationToken token)
        {
            var timer = Stopwatch.StartNew();
            using (var request = new HttpRequestMessage(HttpMethod.Post, uri))
            {
                request.Version = HttpVersion.Version20;
                request.Content = new ByteArrayContent(Question(name, type, 0, true, dnssec, true));
                request.Content.Headers.ContentType = new MediaTypeHeaderValue(MediaType);
                request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(MediaType));
                using (var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false))
                {
                    response.EnsureSuccessStatusCode();
                    if (!string.Equals(response.Content.Headers.ContentType?.MediaType, MediaType, StringComparison.OrdinalIgnoreCase))
                        throw new InvalidDataException("Expected an application/dns-message response.");
                    const int max = 65535;
                    if (response.Content.Headers.ContentLength > max) throw new InvalidDataException("DNS response exceeds 65535 bytes.");
                    using (var input = await response.Content.ReadAsStreamAsync().ConfigureAwait(false))
                    using (var buffer = new MemoryStream())
                    {
                        byte[] chunk = new byte[4096];
                        int length;
                        while ((length = await input.ReadAsync(chunk, 0, chunk.Length, token).ConfigureAwait(false)) != 0)
                        {
                            if (buffer.Length + length > max) throw new InvalidDataException("DNS response exceeds 65535 bytes.");
                            buffer.Write(chunk, 0, length);
                        }
                        var result = Decode(buffer.ToArray(), name, type, 0, (long)(response.Headers.Age?.TotalSeconds ?? 0));
                        result.Server = uri.AbsoluteUri;
                        result.Transport = "DoH";
                        result.LatencyMs = Math.Round(timer.Elapsed.TotalMilliseconds, 1);
                        return result;
                    }
                }
            }
        }

        private static Response Failure(string resolver, string server, string transport, string message, bool timedOut)
        {
            return new Response { Resolver = resolver, Server = server, Transport = transport, ReceivedAt = DateTime.UtcNow,
                Status = timedOut ? "TIMEOUT" : "ERROR", Error = message };
        }

        public static async Task<Response> Inspect(string resolver, IPEndPoint endpoint, Uri uri, string name, ushort type,
            bool tcp, bool dnssec, bool trace, bool inspectSpf, int timeoutMs, CancellationToken cancel)
        {
            Task<Response> Lookup(string owner, ushort code, CancellationToken token)
            {
                return trace ? Trace(owner, code, tcp, dnssec, timeoutMs, null, token) :
                    Query(resolver, endpoint, uri, owner, code, tcp, dnssec, timeoutMs, token);
            }

            var result = await Lookup(name, type, cancel).ConfigureAwait(false);
            if (!inspectSpf || result.Error != null || result.Rcode != 0) return result;
            using (var deadline = QueryDeadline(cancel, timeoutMs))
            {
                var walk = new SpfWalk(target => Lookup(target, 16, deadline.Token), deadline.Token);
                await walk.Visit(name, SpfPolicies(result), 0).ConfigureAwait(false);
                result.SpfReferences = walk.References.ToArray();
                result.SpfReferencesTruncated = walk.Truncated;
            }
            return result;
        }

        private static string[] SpfPolicies(Response result)
        {
            return result.Answer.Where(r => r.Code == 16 && r.Class == "IN" &&
                (string.Equals(r.Text, "v=spf1", StringComparison.OrdinalIgnoreCase) ||
                 r.Text?.StartsWith("v=spf1 ", StringComparison.OrdinalIgnoreCase) == true)).Select(r => r.Text).ToArray();
        }

        private sealed class SpfWalk
        {
            private const int LookupLimit = 10;
            private const int ReferenceLimit = 64;
            private readonly Func<string, Task<Response>> lookup;
            private readonly CancellationToken deadline;
            private readonly Dictionary<string, Response> replies = new Dictionary<string, Response>(StringComparer.Ordinal);
            private readonly HashSet<string> path = new HashSet<string>(StringComparer.Ordinal);
            internal readonly List<SpfReference> References = new List<SpfReference>();
            internal bool Truncated { get; private set; }

            internal SpfWalk(Func<string, Task<Response>> lookup, CancellationToken deadline)
            {
                this.lookup = lookup;
                this.deadline = deadline;
            }

            private static string Unqualified(string term)
            {
                return "+-~?".IndexOf(term[0]) >= 0 ? term.Substring(1) : term;
            }

            internal async Task Visit(string owner, string[] policies, int depth)
            {
                if (policies.Length != 1) return;
                string[] terms = policies[0].Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
                bool hasAll = terms.Skip(1).Any(t => Unqualified(t).Equals("all", StringComparison.OrdinalIgnoreCase));
                bool afterAll = false;
                path.Add(owner);
                try
                {
                    foreach (string term in terms.Skip(1))
                    {
                        string mechanism = Unqualified(term);
                        if (mechanism.Equals("all", StringComparison.OrdinalIgnoreCase)) afterAll = true;
                        bool include = mechanism.StartsWith("include:", StringComparison.OrdinalIgnoreCase);
                        bool redirect = term.StartsWith("redirect=", StringComparison.OrdinalIgnoreCase);
                        if (!include && !redirect) continue;
                        if (References.Count >= ReferenceLimit) { Truncated = true; return; }
                        var reference = new SpfReference { Parent = owner, Term = term, Depth = depth };
                        References.Add(reference);
                        if (include && afterAll || redirect && hasAll)
                        {
                            reference.Status = "Ignored";
                            reference.Error = redirect ? "An all mechanism overrides redirect." : "The preceding all mechanism always matches.";
                            continue;
                        }
                        string target = include ? mechanism.Substring("include:".Length) : term.Substring("redirect=".Length);
                        if (target.Contains('%')) { reference.Status = "Macro"; reference.Error = "The target uses SPF macros."; continue; }
                        try
                        {
                            target = Normalize(target);
                            if (target == "." || target.Contains('*')) throw new ArgumentException();
                        }
                        catch (ArgumentException) { reference.Status = "Invalid target"; continue; }
                        reference.Target = target;
                        if (path.Contains(target)) { reference.Status = "Cycle"; continue; }
                        bool fresh = !replies.TryGetValue(target, out var result);
                        if (fresh)
                        {
                            if (replies.Count >= LookupLimit) { reference.Status = "Lookup limit"; continue; }
                            if (deadline.IsCancellationRequested) { reference.Status = "Time limit"; continue; }
                            result = await lookup(target).ConfigureAwait(false);
                            replies.Add(target, result);
                        }
                        reference.Policies = SpfPolicies(result);
                        reference.Status = result.Status == "NOERROR" ?
                            reference.Policies.Length == 0 ? "No SPF" : reference.Policies.Length > 1 ? "Multiple SPF records" : "SPF found" : result.Status;
                        reference.Ttl = result.Ttl;
                        reference.ExpiresAt = result.ExpiresAt;
                        reference.Error = result.Error;
                        if (fresh && result.Rcode == 0 && result.Error == null)
                            await Visit(target, reference.Policies, depth + 1).ConfigureAwait(false);
                    }
                }
                finally { path.Remove(owner); }
            }
        }

        public static Task<Response> Query(string resolver, IPEndPoint endpoint, Uri uri, string name, ushort type,
            bool tcp, bool dnssec, int timeoutMs, CancellationToken cancel)
        {
            return uri == null ? QueryPlain(resolver, endpoint, name, type, tcp, dnssec, timeoutMs, cancel) :
                QueryDoh(Http, resolver, uri, name, type, dnssec, timeoutMs, cancel);
        }

        private static CancellationTokenSource QueryDeadline(CancellationToken cancel, int timeoutMs)
        {
            var stop = CancellationTokenSource.CreateLinkedTokenSource(cancel);
            stop.CancelAfter(timeoutMs);
            return stop;
        }

        public static async Task<Response> QueryDoh(HttpClient http, string resolver, Uri uri, string name, ushort type,
            bool dnssec, int timeoutMs, CancellationToken cancel)
        {
            using (var stop = QueryDeadline(cancel, timeoutMs))
            {
                try
                {
                    var result = await Doh(http, uri, name, type, dnssec, stop.Token).ConfigureAwait(false);
                    result.Resolver = resolver;
                    return result;
                }
                catch (Exception error) when (IsQueryError(error))
                { return Failure(resolver, uri.AbsoluteUri, "DoH", ErrorMessage(error, stop), stop.IsCancellationRequested); }
            }
        }

        private static async Task<Response> QueryPlain(string resolver, IPEndPoint endpoint, string name, ushort type,
            bool tcp, bool dnssec, int timeoutMs, CancellationToken cancel)
        {
            if (endpoint == null) return Failure(resolver, null, null, "No configured DNS server found.", false);
            using (var stop = QueryDeadline(cancel, timeoutMs))
            {
                try
                {
                    var result = await Plain(endpoint, name, type, tcp, true, dnssec, stop.Token).ConfigureAwait(false);
                    result.Resolver = resolver;
                    return result;
                }
                catch (Exception error) when (IsQueryError(error))
                { return Failure(resolver, endpoint.ToString(), tcp ? "TCP" : "UDP", ErrorMessage(error, stop), stop.IsCancellationRequested); }
            }
        }

        private static bool IsQueryError(Exception error)
        {
            return error is IOException || error is InvalidDataException || error is SocketException ||
                error is ObjectDisposedException || error is HttpRequestException || error is OperationCanceledException;
        }

        private static string ErrorMessage(Exception error, CancellationTokenSource stop)
        {
            if (stop.IsCancellationRequested) return "DNS query timed out.";
            return error.InnerException == null ? error.Message : error.Message + " " + error.GetBaseException().Message;
        }

        private static readonly string[] RootAddresses = {
            "198.41.0.4", "170.247.170.2", "192.33.4.12", "199.7.91.13", "192.203.230.10", "192.5.5.241", "192.112.36.4",
            "198.97.190.53", "192.36.148.17", "192.58.128.30", "193.0.14.129", "199.7.83.42", "202.12.27.33",
            "2001:503:ba3e::2:30", "2801:1b8:10::b", "2001:500:2::c", "2001:500:2d::d", "2001:500:a8::e", "2001:500:2f::f",
            "2001:500:12::d0d", "2001:500:1::53", "2001:7fe::53", "2001:503:c27::2:30", "2001:7fd::1", "2001:500:9f::42", "2001:dc3::35"
        };

        public static async Task<Response> Trace(string name, ushort type, bool tcp, bool dnssec, int timeoutMs,
            IPEndPoint[] roots, CancellationToken cancel)
        {
            using (var stop = QueryDeadline(cancel, timeoutMs))
            {
                bool fixture = roots != null;
                if (roots == null) roots = RootAddresses.Select(ip => new IPEndPoint(IPAddress.Parse(ip), 53)).ToArray();
                var walk = new Walker(roots, fixture, tcp, dnssec, stop.Token);
                var timer = Stopwatch.StartNew();
                var result = await walk.Resolve(name, type, 0).ConfigureAwait(false) ??
                    Failure("Root trace", null, null, stop.IsCancellationRequested ? "Trace timed out." :
                        "No authoritative answer before the trace exhausted its servers or query limit.", stop.IsCancellationRequested);
                result.Resolver = "Root trace";
                result.LatencyMs = Math.Round(timer.Elapsed.TotalMilliseconds, 1);
                result.Trace = walk.Steps.ToArray();
                return result;
            }
        }

        private sealed class Walker
        {
            private readonly IPEndPoint[] roots;
            private readonly bool fixture, tcp, dnssec;
            private readonly CancellationToken stop;
            private readonly HashSet<string> resolving = new HashSet<string>(StringComparer.Ordinal);
            internal readonly List<TraceStep> Steps = new List<TraceStep>();

            internal Walker(IPEndPoint[] roots, bool fixture, bool tcp, bool dnssec, CancellationToken stop)
            {
                this.roots = roots;
                this.fixture = fixture;
                this.tcp = tcp;
                this.dnssec = dnssec;
                this.stop = stop;
            }

            private static bool Within(string name, string zone)
            {
                return zone == "." || name == zone || name.EndsWith("." + zone, StringComparison.Ordinal);
            }

            private IPEndPoint Address(Record record)
            {
                if (!IPAddress.TryParse(record.Data, out var ip)) return null;
                if (!fixture)
                {
                    byte[] bytes = ip.GetAddressBytes();
                    if (bytes.Length == 4 && (bytes[0] == 0 || bytes[0] == 10 || bytes[0] == 127 || bytes[0] >= 224 ||
                        bytes[0] == 169 && bytes[1] == 254 || bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31 ||
                        bytes[0] == 192 && bytes[1] == 168 || bytes[0] == 100 && bytes[1] >= 64 && bytes[1] <= 127)) return null;
                    if (bytes.Length == 16 && (bytes[0] & 0xe0) != 0x20) return null;
                }
                return new IPEndPoint(ip, roots[0].Port);
            }

            internal async Task<Response> Resolve(string name, ushort type, int depth)
            {
                if (depth >= 12 || stop.IsCancellationRequested) return null;
                string key = name + " " + type;
                if (!resolving.Add(key)) return null;
                try { return await Follow(name, type, ".", roots, new HashSet<IPEndPoint>(), depth, 0).ConfigureAwait(false); }
                finally { resolving.Remove(key); }
            }

            private async Task<Response> Follow(string name, ushort type, string zone, IEnumerable<IPEndPoint> endpoints,
                HashSet<IPEndPoint> visited, int depth, int delegations)
            {
                if (delegations >= 24) return null;
                foreach (var endpoint in endpoints)
                {
                    if (Steps.Count >= 64 || stop.IsCancellationRequested) break;
                    if (!visited.Add(endpoint)) continue;
                    var step = new TraceStep { Name = name, Type = TypeName(type), Server = endpoint.ToString(), Transport = tcp ? "TCP" : "UDP" };
                    Steps.Add(step);
                    Response reply;
                    using (var attempt = QueryDeadline(stop, 1400))
                    {
                        try { reply = await Plain(endpoint, name, type, tcp, false, dnssec, attempt.Token).ConfigureAwait(false); }
                        catch (Exception error) when (IsQueryError(error))
                        {
                            step.Status = attempt.IsCancellationRequested ? "TIMEOUT" : "ERROR";
                            step.Detail = ErrorMessage(error, attempt);
                            continue;
                        }
                    }
                    step.Status = reply.Status;
                    step.Transport = reply.Transport;
                    if (reply.Authoritative && (reply.Rcode == 0 || reply.Rcode == 3))
                    {
                        if (reply.Rcode == 3 || type == 5 || type == 255 || reply.Answer.Any(r => r.Code == type)) return reply;
                        var alias = reply.Answer.FirstOrDefault(r => r.Code == 5 && r.Name == name && r.Target != null);
                        if (alias == null) return reply;
                        step.Detail = "CNAME → " + alias.Target;
                        string target;
                        try { target = Normalize(alias.Target); }
                        catch (ArgumentException) { continue; }
                        var final = await Resolve(target, type, depth + 1).ConfigureAwait(false);
                        if (final == null) continue;
                        final.Answer = reply.Answer.Concat(final.Answer).ToArray();
                        if (reply.ExpiresAt.HasValue && (!final.ExpiresAt.HasValue || reply.ExpiresAt < final.ExpiresAt))
                        {
                            final.ExpiresAt = reply.ExpiresAt;
                            final.Ttl = Math.Max(0, (long)Math.Ceiling((reply.ExpiresAt.Value - final.ReceivedAt).TotalSeconds));
                        }
                        return final;
                    }
                    if (reply.Rcode != 0) continue;
                    var referral = reply.Authority.Where(r => r.Code == 2 && r.Target != null && r.Name != zone &&
                        Within(r.Name, zone) && Within(name, r.Name)).GroupBy(r => r.Name)
                        .OrderByDescending(g => g.Key.Length).FirstOrDefault();
                    if (referral == null) continue;
                    string child = referral.Key;
                    var servers = new HashSet<string>(referral.Select(r => r.Target), StringComparer.Ordinal);
                    step.Detail = child + " → " + string.Join(", ", servers);
                    var glue = reply.Additional.Where(r => (r.Code == 1 || r.Code == 28) && Within(r.Name, zone) && servers.Contains(r.Name))
                        .OrderByDescending(r => Within(r.Name, child)).ThenBy(r => r.Code).Select(Address).Where(ip => ip != null);
                    var answer = await Follow(name, type, child, glue, visited, depth, delegations + 1).ConfigureAwait(false);
                    if (answer != null) return answer;
                    foreach (string server in servers.Where(s => !Within(s, child)))
                    {
                        string host;
                        try { host = Normalize(server); }
                        catch (ArgumentException) { continue; }
                        foreach (ushort addressType in new ushort[] { 1, 28 })
                        {
                            var resolved = await Resolve(host, addressType, depth + 1).ConfigureAwait(false);
                            if (resolved == null || resolved.Rcode != 0) continue;
                            var ips = resolved.Answer.Where(r => r.Code == addressType).Select(Address).Where(ip => ip != null);
                            answer = await Follow(name, type, child, ips, visited, depth, delegations + 1).ConfigureAwait(false);
                            if (answer != null) return answer;
                        }
                    }
                }
                return null;
            }
        }
    }
}
'@

function Initialize-DnsClient {
    if ($script:DnsClient) { return $script:DnsClient }
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $hash = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($script:DnsClientSource)) }
    finally { $sha.Dispose() }
    $namespace = 'NetworkTools.DnsClient.D' + ([BitConverter]::ToString($hash, 0, 6) -replace '-', '')
    $compileLock = [string]::Intern($namespace)
    [Threading.Monitor]::Enter($compileLock)
    try {
        if (!("$namespace.Client" -as [type])) {
            Add-Type -TypeDefinition $script:DnsClientSource.Replace('namespace NetworkTools.DnsClient', "namespace $namespace") -ErrorAction Stop
        }
    } finally { [Threading.Monitor]::Exit($compileLock) }
    $script:DnsClient = "$namespace.Client" -as [type]
    $script:DnsClient
}

function Get-DnsLocalEndpoints {
    $addresses = if ($IsLinux) {
        foreach ($line in Get-Content -LiteralPath /etc/resolv.conf -ErrorAction SilentlyContinue) {
            if ($line -match '^\s*nameserver\s+([^\s#;]+)') { $Matches[1] }
        }
    } elseif ($IsWindows) {
        foreach ($adapter in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
            if ($adapter.OperationalStatus -eq 'Up') {
                foreach ($address in $adapter.GetIPProperties().DnsAddresses) {
                    $value = $address.ToString()
                    # Windows can report legacy IPv6 discovery addresses as DNS servers.
                    if ($value -notmatch '^fec0:0:0:ffff::[1-3](?:%\d+)?$') { $value }
                }
            }
        }
    }
    $seen = [Collections.Generic.HashSet[Net.IPAddress]]::new()
    foreach ($value in $addresses) {
        $address = $null
        if ([Net.IPAddress]::TryParse($value, [ref]$address) -and $seen.Add($address)) {
            [Net.IPEndPoint]::new($address, 53)
        }
    }
}

function Get-DnsSources {
    param ([string[]]$Server, [switch]$LocalOnly)

    if ($Server) { $Server = @($Server.ForEach({ $_.Trim() })) }
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    if (!$Server -or $Server -contains 'local') {
        $local = @(Get-DnsLocalEndpoints)
        if (!$local.Count) { [pscustomobject]@{ Name = 'Local'; Endpoint = $null; Uri = $null } }
        foreach ($endpoint in $local) {
            if (!$seen.Add($endpoint.ToString())) { continue }
            $label = if ($local.Count -eq 1) { 'Local' } else { "Local ($endpoint)" }
            [pscustomobject]@{ Name = $label; Endpoint = $endpoint; Uri = $null }
        }
    }
    if ($LocalOnly) { return }
    if (!$Server) {
        [pscustomobject]@{ Name = 'Cloudflare'; Endpoint = $null; Uri = [uri]'https://cloudflare-dns.com/dns-query' }
        [pscustomobject]@{ Name = 'Google'; Endpoint = $null; Uri = [uri]'https://dns.google/dns-query' }
        [pscustomobject]@{ Name = 'Quad9'; Endpoint = $null; Uri = [uri]'https://dns.quad9.net/dns-query' }
        return
    }
    foreach ($source in $Server) {
        $value = $source
        if ($value -eq 'local') { continue }
        $uri = $null
        $endpoint = $null
        $address = $null
        if ([Net.IPAddress]::TryParse($value, [ref]$address)) {
            $endpoint = [Net.IPEndPoint]::new($address, 53)
        } elseif ([Net.IPEndPoint]::TryParse($value, [ref]$endpoint) -and $endpoint.Port -gt 0) {
            $value = $endpoint.ToString()
        } elseif ([uri]::TryCreate($value, [UriKind]::Absolute, [ref]$uri) -and $uri.Scheme -eq 'https' -and
            $uri.Host -and !$uri.UserInfo -and !$uri.Fragment) {
            $value = $uri.AbsoluteUri
        } else {
            throw "Invalid DNS server '$source'. Enter an IP address, IP address and port, HTTPS URL, or 'local'."
        }
        $identity = if ($endpoint) { $endpoint.ToString() } else { $value }
        if (!$seen.Add($identity)) { continue }
        [pscustomobject]@{ Name = $value; Endpoint = $endpoint; Uri = $uri }
    }
}

function Get-DnsQuestions {
    param ($Client, [string]$Name, [string]$Type, [string]$Selector, [string]$Service, [string]$Protocol, [switch]$Reverse)

    if ($Selector -and !$Type) { $Type = 'DKIM' }
    if ($Service -and !$Type) { $Type = 'SRV' }
    if ($Selector -and $Type -ne 'DKIM') { throw 'A selector requires a DKIM query.' }
    if (($Service -or $Protocol) -and $Type -ne 'SRV') { throw 'A service or protocol requires an SRV query.' }
    if ($Protocol -and !$Service) { throw 'Specify a service with the SRV protocol.' }
    if ($Reverse -and $Type -and $Type -ne 'PTR') { throw 'A reverse lookup queries PTR records.' }
    $ip = $null
    if ($Reverse -or ($Type -eq 'PTR' -and [Net.IPAddress]::TryParse($Name, [ref]$ip))) {
        $Name = $Client::ReverseName($Name)
        $Type = 'PTR'
    }
    $owner = $Client::Normalize($Name)
    $suffix = if ($owner -ne '.') { $owner }
    $requests = if (!$Type) { 'A', 'AAAA', 'MX', 'NS', 'TXT', 'DMARC' } else { @($Type.ToUpperInvariant()) }
    foreach ($request in $requests) {
        $target = $owner
        $wire = $request
        $policy = switch ($request) {
            'SPF' { $wire = 'TXT'; 'SPF' }
            'DMARC' { $wire = 'TXT'; $target = $Client::Normalize("_dmarc.$suffix"); 'DMARC' }
            'DKIM' {
                if (!$Selector -or $Selector.TrimEnd('.') -notmatch '^[a-z0-9_-]+(?:\.[a-z0-9_-]+)*$') {
                    throw 'Enter a DKIM selector such as selector1.'
                }
                $wire = 'TXT'
                $target = $Client::Normalize("$($Selector.TrimEnd('.'))._domainkey.$suffix")
                'DKIM'
            }
            'TXT' {
                if ($owner -like '_dmarc.*') { 'DMARC' }
                elseif ($owner -like '*._domainkey.*') { 'DKIM' }
                else { 'SPF' }
            }
            'SRV' {
                if ($Service) {
                    if ($Service -notmatch '^_?[a-z0-9-]+$' -or ($Protocol -and $Protocol -notmatch '^_?[a-z0-9-]+$')) {
                        throw 'Enter a single SRV service and protocol label.'
                    }
                    $transport = if ($Protocol) { $Protocol.TrimStart('_') } else { 'tcp' }
                    $target = $Client::Normalize("_$($Service.TrimStart('_'))._$transport.$suffix")
                }
            }
        }
        $code = $Client::TypeCode($wire)
        [pscustomobject]@{ Name = $target; Type = $Client::TypeName($code); Request = $request; Code = $code; Policy = $policy }
    }
}

# Domain-verification TXT providers live in data/txt-verification-providers.v<N>.json. The copy shipped with the
# module is only an initial cache: lookups refresh a per-user cache from the repository when it is older than the TTL.
$script:DnsTxtProviderSchemaVersion = 1
$script:DnsTxtProviderBundledPath = Join-Path -Path $PSScriptRoot -ChildPath "data/txt-verification-providers.v$($script:DnsTxtProviderSchemaVersion).json"
$script:DnsTxtProviderUri = "https://raw.githubusercontent.com/stevenservo-hub/Network_Tools/main/data/txt-verification-providers.v$($script:DnsTxtProviderSchemaVersion).json"
$script:DnsTxtProviderMemo = $null
$script:DnsTxtProviderAttemptedAt = [datetime]::MinValue
$script:DnsTxtProviderUpgradeWarned = $false

function Get-DnsTxtProviderCachePath {
    $directory = $env:NETWORK_TOOLS_CACHE_DIR
    if (!$directory) {
        $base = if ($IsWindows -and $env:LOCALAPPDATA) { $env:LOCALAPPDATA }
        elseif ($env:XDG_CACHE_HOME) { $env:XDG_CACHE_HOME }
        elseif ($HOME) { Join-Path $HOME '.cache' }
        else { [IO.Path]::GetTempPath() }
        $directory = Join-Path $base 'Network-Tools'
    }
    Join-Path $directory "txt-verification-providers.v$($script:DnsTxtProviderSchemaVersion).json"
}

function Test-DnsTxtProviderAutoUpdateDisabled {
    $flag = $env:NETWORK_TOOLS_NO_AUTO_UPDATE
    [bool]($flag -and $flag -notmatch '^(?:0|false|no|off)$')
}

function Get-DnsTxtProviderTtl {
    $days = 0.0
    if ([double]::TryParse($env:NETWORK_TOOLS_UPDATE_TTL_DAYS, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$days) -and $days -ge 0 -and $days -le 3650) {
        return [timespan]::FromDays($days)
    }
    [timespan]::FromDays(7)
}

# Parses and validates provider data. Returns $null for anything this module version cannot safely use.
function ConvertFrom-DnsTxtProviderJson {
    param ([string]$Json)

    if ([string]::IsNullOrWhiteSpace($Json) -or $Json.Length -gt 262144) { return $null }
    try { $data = $Json | ConvertFrom-Json -ErrorAction Stop } catch { return $null }
    if ($data -isnot [pscustomobject]) { return $null }
    if ($data.schemaVersion -isnot [int] -and $data.schemaVersion -isnot [long]) { return $null }
    if ($data.schemaVersion -ne $script:DnsTxtProviderSchemaVersion) { return $null }
    # Older PowerShell 7 releases turn ISO date strings into DateTime values while parsing.
    $dateText = if ($data.updated -is [datetime]) { $data.updated.ToString('yyyy-MM-dd') } else { $data.updated }
    $updated = [datetime]::MinValue
    if ($dateText -isnot [string] -or ![datetime]::TryParseExact($dateText, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal, [ref]$updated)) { return $null }
    $latest = [int]$script:DnsTxtProviderSchemaVersion
    if ($null -ne $data.latestSchemaVersion) {
        if (($data.latestSchemaVersion -isnot [int] -and $data.latestSchemaVersion -isnot [long]) -or $data.latestSchemaVersion -lt $script:DnsTxtProviderSchemaVersion -or $data.latestSchemaVersion -gt 1000) { return $null }
        $latest = [int]$data.latestSchemaVersion
    }
    $entries = @($data.providers)
    if (!$entries.Count -or $entries.Count -gt 5000) { return $null }
    foreach ($entry in $entries) {
        if ($entry -isnot [pscustomobject]) { return $null }
        if ($entry.name -isnot [string] -or $entry.name -notmatch '^[\x20-\x7E]{1,80}$' -or $entry.name -ne $entry.name.Trim()) { return $null }
        if ($entry.match -isnot [string]) { return $null }
        if ($entry.value -isnot [string]) { return $null }
        switch -CaseSensitive ($entry.match) {
            { $_ -in 'exact', 'suffix', 'prefix' } { if ($entry.value -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$') { return $null } }
            'value-prefix' { if ($entry.value -notmatch '^[\x21-\x7E]{2,100}$') { return $null } }
            'regex' {
                if ($entry.value -notmatch '^[\x20-\x7E]{1,500}$' -or !(New-DnsTxtProviderRegex $entry.value)) { return $null }
            }
            # A new match type needs a new schema version, so an unknown type means the file isn't valid for this schema.
            default { return $null }
        }
    }
    [pscustomobject]@{ SchemaVersion = [int]$data.schemaVersion; LatestSchemaVersion = $latest; Updated = $updated; Providers = $entries }
}

function Read-DnsTxtProviderFile {
    param ([string]$Path)

    if (!$Path -or !(Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    try { ConvertFrom-DnsTxtProviderJson ([IO.File]::ReadAllText($Path)) } catch { $null }
}

# Regex entries run with a match timeout, and with the non-backtracking engine where .NET provides it (7.3+).
$script:DnsTxtProviderRegexTimeout = [timespan]::FromMilliseconds(100)
$script:DnsTxtProviderRegexOptions = [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant'
if ([Enum]::GetNames([Text.RegularExpressions.RegexOptions]) -contains 'NonBacktracking') {
    $script:DnsTxtProviderRegexOptions = $script:DnsTxtProviderRegexOptions -bor [Text.RegularExpressions.RegexOptions]'NonBacktracking'
}

function New-DnsTxtProviderRegex {
    param ([string]$Pattern)

    $options = $script:DnsTxtProviderRegexOptions
    try { return [regex]::new($Pattern, $options, $script:DnsTxtProviderRegexTimeout) }
    catch [NotSupportedException] {
        # The non-backtracking engine rejects a few constructs, such as lookarounds. Fall back to the timeout alone.
        $options = $options -band -bnot [Text.RegularExpressions.RegexOptions]'NonBacktracking'
        try { return [regex]::new($Pattern, $options, $script:DnsTxtProviderRegexTimeout) } catch { return $null }
    }
    catch { return $null }
}

function New-DnsTxtProviderIndex {
    param ($List)

    $index = @{
        Exact = @{}; Suffix = @{}; Prefix = [Collections.Generic.List[object]]::new()
        ValuePrefix = [Collections.Generic.List[object]]::new(); Regex = [Collections.Generic.List[object]]::new()
    }
    foreach ($entry in @($List.Providers)) {
        switch -CaseSensitive ($entry.match) {
            'regex' {
                $compiled = New-DnsTxtProviderRegex $entry.value
                if ($compiled) { $index.Regex.Add([pscustomobject]@{ name = $entry.name; Regex = $compiled }) }
            }
            'exact' { if (!$index.Exact.ContainsKey($entry.value)) { $index.Exact[$entry.value] = $entry.name } }
            'suffix' { if (!$index.Suffix.ContainsKey($entry.value)) { $index.Suffix[$entry.value] = $entry.name } }
            'prefix' { $index.Prefix.Add($entry) }
            'value-prefix' { $index.ValuePrefix.Add($entry) }
        }
    }
    $index
}

# Loads the bundled and cached lists (memoized on file timestamps) and picks the newer valid one.
function Get-DnsTxtProviderState {
    $bundledPath = $script:DnsTxtProviderBundledPath
    $cachePath = Get-DnsTxtProviderCachePath
    $stamps = foreach ($path in $bundledPath, $cachePath) {
        $item = Get-Item -LiteralPath $path -ErrorAction Ignore
        if ($item) { "$($item.LastWriteTimeUtc.Ticks):$($item.Length)" } else { '-' }
    }
    $key = "$bundledPath|$cachePath|$($stamps -join '|')"
    if ($script:DnsTxtProviderMemo -and $script:DnsTxtProviderMemo.Key -eq $key) { return $script:DnsTxtProviderMemo }

    $bundled = Read-DnsTxtProviderFile $bundledPath
    $cache = Read-DnsTxtProviderFile $cachePath
    $active = if ($cache -and (!$bundled -or $cache.Updated -ge $bundled.Updated)) { $cache } else { $bundled }
    $cacheItem = if ($cache) { Get-Item -LiteralPath $cachePath } else { $null }
    $newest = [datetime]::MinValue
    foreach ($candidate in $cacheItem.LastWriteTimeUtc, $bundled.Updated) {
        if ($candidate -and $candidate -gt $newest) { $newest = $candidate }
    }
    $latest = $script:DnsTxtProviderSchemaVersion
    foreach ($list in $bundled, $cache) { if ($list -and $list.LatestSchemaVersion -gt $latest) { $latest = $list.LatestSchemaVersion } }
    $script:DnsTxtProviderMemo = [pscustomobject]@{
        Key = $key; Active = $active; Index = New-DnsTxtProviderIndex $active
        FreshAsOf = $newest; LatestSchemaVersion = $latest
    }
    $script:DnsTxtProviderMemo
}

function Invoke-DnsTxtProviderFetch {
    param ([string]$Uri, [int]$TimeoutSec = 3)

    $response = Invoke-WebRequest -Uri $Uri -Method Get -TimeoutSec $TimeoutSec -MaximumRedirection 2 -ErrorAction Stop
    [string]$response.Content
}

# Downloads the provider list for the supported schema, validates it, and replaces the cache. Throws on any failure.
function Invoke-DnsTxtProviderUpdate {
    param ([int]$TimeoutSec = 3)

    $cachePath = Get-DnsTxtProviderCachePath
    $script:DnsTxtProviderAttemptedAt = [datetime]::UtcNow
    $directory = Split-Path -Parent $cachePath
    if (!(Test-Path -LiteralPath $directory)) { $null = New-Item -ItemType Directory -Path $directory -Force }
    # The attempt marker keeps an unreachable network from costing a timeout in every new session.
    [IO.File]::WriteAllText("$cachePath.attempt", [datetime]::UtcNow.ToString('o'))

    $json = Invoke-DnsTxtProviderFetch -Uri $script:DnsTxtProviderUri -TimeoutSec $TimeoutSec
    $list = ConvertFrom-DnsTxtProviderJson $json
    if (!$list) { throw "The downloaded provider list is not valid for schema version $($script:DnsTxtProviderSchemaVersion)." }
    $temporary = "$cachePath.$([guid]::NewGuid().ToString('N')).tmp"
    try {
        [IO.File]::WriteAllText($temporary, $json)
        [IO.File]::Move($temporary, $cachePath, $true)
    } finally {
        if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Force -ErrorAction Ignore }
    }
    [pscustomobject]@{
        Path = $cachePath; SchemaVersion = $list.SchemaVersion; LatestSchemaVersion = $list.LatestSchemaVersion
        Updated = $list.Updated.ToString('yyyy-MM-dd'); Providers = @($list.Providers).Count
    }
}

function Get-DnsTxtProviderIndex {
    param ([switch]$NoUpdate)

    $state = Get-DnsTxtProviderState
    if (!$NoUpdate -and !(Test-DnsTxtProviderAutoUpdateDisabled)) {
        $now = [datetime]::UtcNow
        $stale = $now - $state.FreshAsOf -gt (Get-DnsTxtProviderTtl)
        if ($stale -and $now - $script:DnsTxtProviderAttemptedAt -gt [timespan]::FromHours(1)) {
            $attempt = Get-Item -LiteralPath "$(Get-DnsTxtProviderCachePath).attempt" -ErrorAction Ignore
            if (!$attempt -or $now - $attempt.LastWriteTimeUtc -gt [timespan]::FromHours(1)) {
                try { $null = Invoke-DnsTxtProviderUpdate } catch { Write-Verbose "TXT provider list update skipped: $($_.Exception.Message)" }
                $state = Get-DnsTxtProviderState
            }
        }
    }
    if ($state.LatestSchemaVersion -gt $script:DnsTxtProviderSchemaVersion -and !$script:DnsTxtProviderUpgradeWarned) {
        $script:DnsTxtProviderUpgradeWarned = $true
        Write-Warning 'A newer version of Network-Tools is available with updated domain-verification vendor data. This session keeps using the compatible vendor list. Update the module to get the newer list.'
    }
    $state.Index
}

function Update-DnsTxtProviderList {
    <#
    .SYNOPSIS
    Refresh the domain-verification TXT provider list from the Network_Tools repository.
    .DESCRIPTION
    Downloads the provider list for the schema version this module supports from the repository's main branch,
    validates it, and replaces the per-user cache. The cache is also refreshed automatically by Invoke-DnsQuery
    when it is older than 7 days (NETWORK_TOOLS_UPDATE_TTL_DAYS changes the interval). Set
    NETWORK_TOOLS_NO_AUTO_UPDATE=1 to turn the automatic refresh off. This command always refreshes.
    .PARAMETER TimeoutSec
    Seconds to wait for the download.
    .EXAMPLE
    Update-DnsTxtProviderList
    #>
    [CmdletBinding()]
    param ([ValidateRange(1, 120)][int]$TimeoutSec = 10)

    try { Invoke-DnsTxtProviderUpdate -TimeoutSec $TimeoutSec }
    catch { throw "Could not update the TXT provider list: $($_.Exception.Message)" }
}

function Find-DnsTxtProvider {
    param ($Index, [string]$Text, [string]$Key, [bool]$HasValue)

    if ($HasValue) {
        if ($Index.Exact.ContainsKey($Key)) { return $Index.Exact[$Key] }
        if ($Key -match '^(?<base>[a-z0-9-]+)-[a-z0-9]+$' -and $Index.Suffix.ContainsKey($Matches.base)) { return $Index.Suffix[$Matches.base] }
        foreach ($entry in $Index.Prefix) {
            if ($Key.StartsWith($entry.value, [StringComparison]::OrdinalIgnoreCase)) { return $entry.name }
        }
    }
    foreach ($entry in $Index.ValuePrefix) {
        if ($Text.StartsWith($entry.value, [StringComparison]::OrdinalIgnoreCase)) { return $entry.name }
    }
    foreach ($entry in $Index.Regex) {
        try { if ($entry.Regex.IsMatch($Text)) { return $entry.name } }
        catch [Text.RegularExpressions.RegexMatchTimeoutException] { }
    }
}

function Set-DnsTxtClassification {
    param ($Record, [string]$QuestionName, $ProviderIndex)

    $text = $Record.Text.Trim()
    $owners = @($Record.Name, $QuestionName)
    $kind = switch -Regex ($text) {
        '^v=spf1(?: |$)' { 'SPF'; break }
        '(?:^|;)\s*v\s*=\s*DMARC1(?:\s*;|\s*$)' {
            if ($owners -match '(?:^|\.)_report\._dmarc\.') { 'DMARC reporting authorization' }
            else { 'DMARC' }
            break
        }
        '^v\s*=\s*DKIM1(?:\s*;|\s*$)' { 'DKIM'; break }
        '^v\s*=\s*STSv1(?:\s*;|\s*$)' { 'MTA-STS'; break }
        '^v\s*=\s*TLSRPTv1(?:\s*;|\s*$)' { 'SMTP TLS reporting'; break }
        '^v\s*=\s*BIMI1(?:\s*;|\s*$)' { 'BIMI'; break }
    }
    if (!$kind -and ($owners -match '(?:^|\.)_domainkey\.') -and $text -match '(?:^|;)\s*p\s*=') { $kind = 'DKIM' }
    if ($kind) { $Record.TxtKind = $kind; return }

    $key, $value = $text -split '=', 2
    $key = $key.Trim()
    if (!$ProviderIndex) { $ProviderIndex = Get-DnsTxtProviderIndex }
    $provider = Find-DnsTxtProvider $ProviderIndex $text $key ($value -match '\S')
    if (!$provider) {
        if (($owners -match '^_acme-challenge\.') -and $text -cmatch '^[A-Za-z0-9_-]{43}$') { $provider = 'ACME DNS-01' }
        elseif ($owners -match '^_github-pages-challenge-[^.]+\.') { $provider = 'GitHub Pages' }
        elseif ($owners -match '^_github-challenge-[^.]+\.') { $provider = 'GitHub' }
        elseif ($owners -match '^_amazonses\.') { $provider = 'Amazon SES' }
    }
    if ($provider) {
        $Record.TxtKind = 'Domain verification'
        $Record.TxtLabel = $provider
    } elseif ($value -match '\S' -and $key -match '^(?:(?:[a-z0-9][a-z0-9_-]*[-_])?(?:domain|site)[-_])?verification$') {
        $Record.TxtKind = 'Possible verification'
    } else {
        $Record.TxtKind = 'Other TXT'
    }
}

function Get-DnsPolicyChecks {
    param ($Client, [string]$Policy, [string[]]$Texts, [switch]$Required)

    if ($Policy -eq 'SPF') { $Texts = @($Texts.Where({ $_ -match '^v=spf1(?: |$)' })) }
    if ($Policy -eq 'DMARC') { $Texts = @($Texts.Where({ $_ -cmatch '(?:^|;)\s*v\s*=\s*DMARC1(?:\s*;|\s*$)' })) }
    if (!$Texts.Count) {
        if ($Required) { "No $Policy record found at this name." }
        return
    }
    $issues = [Collections.Generic.List[string]]::new()
    if ($Texts.Count -gt 1) { $issues.Add("Found $($Texts.Count) $Policy records. Publish one at this name.") }
    foreach ($record in $Texts) {
        if ($Policy -eq 'SPF') {
            $terms = @($record -split ' +' | Select-Object -Skip 1)
            $modifiers = @($terms.Where({ $_ -match '^[a-z][a-z0-9_.-]*=' }))
            $mechanisms = @($terms.Where({ $_ -and $_ -notmatch '^[a-z][a-z0-9_.-]*=' }))
            foreach ($duplicate in $modifiers | ForEach-Object { ($_ -split '=',2)[0] } | Group-Object | Where-Object Count -gt 1) {
                $issues.Add("SPF modifier '$($duplicate.Name)' appears more than once.")
            }
            foreach ($term in $mechanisms) {
                if ($term -notmatch '^[+?~-]?(?:all$|(?:include|exists|ip4|ip6):[^ ]+$|(?:a|mx)(?:[:/][^ ]+)?$|ptr(?::[^ ]+)?$)') {
                    $issues.Add("Invalid or unknown SPF mechanism '$term'.")
                }
                if ($term -match '^[+?~-]?ip([46]):([^/]+)(?:/([0-9]+))?$') {
                    $family = $Matches[1]; $address = $Matches[2]; $prefix = $Matches[3]
                    $parsed = $null
                    $validIp = [Net.IPAddress]::TryParse($address, [ref]$parsed)
                    $bits = if ($family -eq '4') { 32 } else { 128 }
                    if (!$validIp -or $parsed.GetAddressBytes().Length * 8 -ne $bits -or ($prefix -and [double]$prefix -gt $bits)) {
                        $issues.Add("Invalid SPF address or prefix '$term'.")
                    }
                }
            }
            if ($mechanisms -contains '+all' -or $mechanisms -contains 'all') { $issues.Add('An unqualified all or +all authorizes every sender that reaches it.') }
            if ($mechanisms -match '^[+?~-]?ptr(?:$|:)') { $issues.Add('The SPF ptr mechanism is discouraged.') }
            if (@($mechanisms -match '^[+?~-]?(?:include|a|mx|ptr|exists)(?:[:/]|$)').Count + @($modifiers -match '^redirect=').Count -gt 10) {
                $issues.Add('More than 10 terms can trigger DNS lookups before following includes and redirects.')
            }
            continue
        }

        $tags = [Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
        foreach ($part in $record -split ';') {
            if (!$part.Trim()) { continue }
            if ($part -cnotmatch '^\s*([a-zA-Z][a-zA-Z0-9_]*)\s*=\s*(.*?)\s*$') { $issues.Add("Malformed $Policy tag '$part'."); continue }
            $key = $Matches[1]; $value = $Matches[2]
            if ($tags.Contains($key)) { $issues.Add("Duplicate $Policy tag '$key'."); continue }
            $tags.Add($key, $value)
        }
        if ($Policy -eq 'DMARC') {
            if (@($tags.Keys)[0] -cne 'v' -or $tags['v'] -cne 'DMARC1') { $issues.Add('The DMARC record must begin with v=DMARC1.') }
            if (!$tags.Contains('p')) { $issues.Add('No p= policy is declared. Receivers can treat it as p=none under RFC 9989.') }
            foreach ($key in 'p','sp','np') {
                if ($tags.Contains($key) -and $tags[$key] -cnotin 'none','quarantine','reject') { $issues.Add("DMARC $key must be none, quarantine, or reject.") }
            }
            foreach ($key in 'adkim','aspf') {
                if ($tags.Contains($key) -and $tags[$key] -cnotin 'r','s') { $issues.Add("DMARC $key must be r (relaxed) or s (strict).") }
            }
            if ($tags.Contains('t') -and $tags['t'] -cnotin 'y','n') { $issues.Add('DMARC t must be y or n.') }
            if ($tags.Contains('pct')) { $issues.Add('The pct tag was retired in RFC 9989. Older receivers may still use it.') }
        } else {
            if ($tags.Contains('v') -and (@($tags.Keys)[0] -cne 'v' -or $tags['v'] -cne 'DKIM1')) { $issues.Add('If present, v=DKIM1 must be the first tag.') }
            if (!$tags.Contains('p')) { $issues.Add('The DKIM key record is missing p=.'); continue }
            if (!$tags['p']) { $issues.Add('An empty p= revokes this DKIM key.'); continue }
            $algorithm = if ($tags.Contains('k')) { $tags['k'] } else { 'rsa' }
            $issue = $Client::DkimKeyIssue($tags['p'], $algorithm)
            if ($issue) { $issues.Add($issue) }
        }
    }
    if ($issues.Count) { $issues | Select-Object -Unique }
    else { "No issues found in the $Policy record checks." }
}

function Format-DnsQueryReport {
    param ($Result)

    $lines = [Collections.Generic.List[string]]::new()
    if ($Result.Dnssec) { $lines.Add(';; DNSSEC requested. The resolver reports validation with AD.') }
    foreach ($question in $Result.Queries) {
        if ($lines.Count) { $lines.Add('') }
        $label = if ($question.Request -ne $question.Type) { " ($($question.Request))" }
        $missing = if ($question.Missing) { "  |  $($question.Missing) source(s) unavailable" }
        $lines.Add(";; $($question.Name) IN $($question.Type)$label  |  $($question.Comparison)$missing")
        if ($question.Explanation) { $lines.Add(";; $($question.Explanation)") }
        foreach ($reply in $question.Responses) {
            $latency = if ($null -ne $reply.LatencyMs) { " · $($reply.LatencyMs) ms" }
            $ttl = if ($null -ne $reply.Ttl) { " · TTL $($reply.Ttl)s" }
            $transport = if ($reply.Transport) { " · $($reply.Transport) $($reply.Server)" }
            $flags = if ($reply.Flags) { " · $($reply.Flags)" }
            $lines.Add(";; $($reply.Resolver) · $($reply.Status)$transport$latency$ttl$flags")
            if ($reply.Error) { $lines.Add("   $($reply.Error)") }
            foreach ($step in $reply.Trace) {
                $lines.Add("   $($step.Server) $($step.Transport)  $($step.Name) $($step.Type)  $($step.Status) $($step.Detail)".TrimEnd())
            }
            foreach ($section in 'Answer','Authority','Additional') {
                if (!$reply.$section.Count) { continue }
                $lines.Add("   $section")
                foreach ($record in $reply.$section) {
                    $marker = if ($record.Different) { '*' } else { ' ' }
                    $lines.Add(" $marker $($record.Name)`t$($record.Ttl)`t$($record.Class)`t$($record.Type)`t$($record.Data)")
                }
            }
            foreach ($check in $reply.Checks) { $lines.Add("   $check") }
            if ($reply.SpfReferences.Count) { $lines.Add('   SPF references') }
            foreach ($ref in $reply.SpfReferences) {
                $indent = '     ' + ('  ' * $ref.Depth)
                $ttl = if ($null -ne $ref.Ttl) { " · TTL $($ref.Ttl)s" }
                $errorDetail = if ($ref.Error) { " · $($ref.Error)" }
                $lines.Add("$indent$($ref.Parent) $($ref.Term) · $($ref.Status)$ttl$errorDetail")
                foreach ($policy in $ref.Policies) { $lines.Add("$indent  $policy") }
            }
            if ($reply.SpfReferencesTruncated) { $lines.Add('   SPF reference display limit reached.') }
        }
        if ($question.Comparison -eq 'Different') { $lines.Add(';; * Answer record is absent from at least one reply.') }
    }
    $lines -join [Environment]::NewLine
}

function Invoke-DnsQuery {
    <#
    .SYNOPSIS
    Query DNS records and compare resolver answers.
    .DESCRIPTION
    Compare each configured local DNS server with Cloudflare, Google, and Quad9 over HTTPS. With no Type,
    query A, AAAA, MX, NS and TXT at Name, plus DMARC. Default comparisons send Name to public resolvers.
    Use LocalOnly for internal names. SPF queries follow literal include and redirect targets through the same source.
    Trace follows delegations from the public root servers.
    .PARAMETER Type
    An RR type, a numeric type such as TYPE257, or the SPF, DKIM, DMARC and SRV shortcuts.
    .PARAMETER Server
    Query only these sources. Use an IP address, IP and port, HTTPS URL, or local.
    .PARAMETER Selector
    DKIM selector. Queries TXT at selector._domainkey.Name.
    .PARAMETER Service
    SRV service. Queries _service._protocol.Name. Protocol defaults to tcp.
    .PARAMETER Dnssec
    Set the DNSSEC OK flag and display the responding resolver's AD bit.
    .PARAMETER NoUpdate
    Do not refresh the domain-verification vendor list from the repository during this query. The bundled or cached
    list is used instead. Set NETWORK_TOOLS_NO_AUTO_UPDATE=1 to turn the refresh off for every query.
    .PARAMETER AsObject
    Return the questions, per-resolver replies and the next refresh time as an object.
    .EXAMPLE
    Invoke-DnsQuery example.org MX
    .EXAMPLE
    Invoke-DnsQuery example.org DKIM -Selector selector1 -LocalOnly
    .EXAMPLE
    Invoke-DnsQuery example.org A -Trace -Dnssec
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory, Position = 0)][ValidateNotNullOrEmpty()][string]$Name,
        [Parameter(Position = 1)][string]$Type,
        [ValidateCount(1, 8)][ValidateNotNullOrEmpty()][string[]]$Server,
        [string]$Selector,
        [string]$Service,
        [string]$Protocol,
        [switch]$Reverse,
        [switch]$LocalOnly,
        [switch]$Tcp,
        [switch]$Dnssec,
        [Alias('Iterative')][switch]$Trace,
        [ValidateRange(100, 60000)][int]$TimeoutMs = 4000,
        [switch]$NoUpdate,
        [switch]$AsObject
    )

    if (($Server -and $LocalOnly) -or ($Trace -and ($Server -or $LocalOnly))) {
        throw 'Choose one of Server, LocalOnly, or Trace.'
    }
    if ($Trace -and !$PSBoundParameters.ContainsKey('TimeoutMs')) { $TimeoutMs = 12000 }
    $client = Initialize-DnsClient
    $questions = @(Get-DnsQuestions $client $Name.Trim() $Type.Trim() $Selector $Service $Protocol -Reverse:$Reverse)
    $sources = if ($Trace) { @{ Name = 'Root trace'; Endpoint = $null; Uri = $null } }
    else { @(Get-DnsSources -Server $Server -LocalOnly:$LocalOnly) }
    $cancel = [Threading.CancellationTokenSource]::new()
    try {
        $pending = @(foreach ($question in $questions) {
            $tasks = foreach ($source in $sources) {
                $client::Inspect($source.Name, $source.Endpoint, $source.Uri, $question.Name, $question.Code,
                    $Tcp, $Dnssec, $Trace, ($question.Policy -eq 'SPF'), $TimeoutMs, $cancel.Token)
            }
            @{ Question = $question; Tasks = @($tasks) }
        })
        $batch = [Threading.Tasks.Task]::WhenAll([Threading.Tasks.Task[]]@($pending.Tasks))
        while (!$batch.IsCompleted) { Start-Sleep -Milliseconds 20 }
    } finally {
        $cancel.Cancel()
        $cancel.Dispose()
    }
    $refreshAt = $null
    $providerIndex = $null
    $results = @(foreach ($entry in $pending) {
        $question = $entry.Question
        $explanation = $null
        $responses = @(foreach ($task in $entry.Tasks) {
            $reply = $task.GetAwaiter().GetResult()
            foreach ($reading in @($reply) + $reply.SpfReferences) {
                if ($null -eq $reading.ExpiresAt) { continue }
                $expiry = if ($reading.Ttl -eq 0) { $reading.ExpiresAt.AddSeconds(1) } else { $reading.ExpiresAt }
                if ($null -eq $refreshAt -or $expiry -lt $refreshAt) { $refreshAt = $expiry }
            }
            foreach ($record in $reply.Answer) {
                if ($record.Type -eq 'TXT' -and $record.Class -eq 'IN') {
                    if (!$providerIndex) { $providerIndex = Get-DnsTxtProviderIndex -NoUpdate:$NoUpdate }
                    Set-DnsTxtClassification $record $question.Name $providerIndex
                }
            }
            if ($question.Policy -and !$reply.Error -and $reply.Status -in 'NOERROR','NXDOMAIN','NODATA') {
                $texts = @($reply.Answer.Where({ $_.Type -eq 'TXT' }) | ForEach-Object Text)
                $reply.Checks = @(Get-DnsPolicyChecks $client $question.Policy $texts -Required:($question.Request -ne 'TXT' -or $question.Policy -ne 'SPF'))
                if ($question.Request -eq 'SPF') {
                    $reply.Answer = @($reply.Answer.Where({ $_.Type -ne 'TXT' -or $_.Text -match '^v=spf1(?: |$)' }))
                    if ($reply.Status -eq 'NOERROR' -and !$reply.Answer.Where({ $_.Type -eq 'TXT' }).Count) { $reply.Status = 'NO SPF' }
                }
            }
            $reply
        })
        if ($question.Request -eq 'SPF' -or ($question.Policy -eq 'SPF' -and $responses.Where({ $_.Checks.Count }).Count)) {
            $explanation = 'SPF lists permitted senders for the envelope domain. A final -all requests fail and ~all requests softfail. Reference lookups show the published policies. Evaluating a message also requires the sender IP.'
        } elseif ($question.Policy -eq 'DKIM') {
            $explanation = 'DKIM publishes a public key under a selector. A mail receiver uses the key to verify a signature on a message.'
        } elseif ($question.Policy -eq 'DMARC') {
            $explanation = 'DMARC checks alignment with the From domain through SPF or DKIM. The p= tag tells receivers to monitor, quarantine, or reject failures. This query checks the exact name. Receivers may discover policy at a parent domain.'
        } elseif ($question.Type -eq 'SRV') {
            $explanation = 'SRV lists service priority, weight, port, and target. Lower priorities are tried first. Weight applies within a priority. A dot target means the service is unavailable.'
        }
        [pscustomobject]@{
            Name = $question.Name; Type = $question.Type; Request = $question.Request; Explanation = $explanation
            Comparison = $client::Compare($responses); Missing = @($responses.Where({ $_.Error })).Count; Responses = $responses
        }
    })
    $finished = [datetime]::UtcNow
    $result = [pscustomobject]@{ Name = $Name; Time = $finished; RefreshAt = ($refreshAt ?? $finished.AddSeconds(30)); Dnssec = [bool]$Dnssec; Queries = $results }
    if ($AsObject) { $result } else { Format-DnsQueryReport $result }
}

#endregion DNS client

#region DHCP client

$script:DhcpClientSource = @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace __NAMESPACE__ {
    public sealed class DhcpTransportException : IOException {
        public DhcpTransportException(string message, Exception cause = null) : base(message, cause) { }
    }

    public abstract class DhcpLink : IDisposable {
        public virtual uint SourceAddress { get { return 0; } }
        public virtual bool HasEthernetHeader { get { return true; } }
        public virtual byte[] EthernetMac { get { return null; } }
        public virtual bool IsHostAddress(uint address) { return false; }
        public virtual void Register(byte[] mac) { }
        public abstract byte[] Receive();
        public abstract void Send(byte[] frame);
        public abstract void Dispose();
    }

    public sealed class PcapLink : DhcpLink {
        private const string Library = "network-tools-pcap";
        private const uint SearchDllDirectory = 0x100, SearchSystem32 = 0x800;
        private const string Fallback = "Clear the Npcap checkbox or omit -UseNpcap to use Windows sockets.";
        private readonly string adapter;
        private IntPtr handle;

        private static string CaptureLibraryPath {
            get {
                string system = Environment.SystemDirectory;
                return string.IsNullOrEmpty(system) ? null : Path.Combine(system, "Npcap", "wpcap.dll");
            }
        }

        public static bool IsAvailable { get { return File.Exists(CaptureLibraryPath); } }

        static PcapLink() {
            NativeLibrary.SetDllImportResolver(typeof(PcapLink).Assembly, Resolve);
        }

        private static IntPtr Resolve(string name, Assembly assembly, DllImportSearchPath? path) {
            if (name != Library) return IntPtr.Zero;
            string candidate = CaptureLibraryPath;
            if (candidate == null)
                throw new DhcpTransportException("Windows did not report the system folder for Npcap. " + Fallback);
            if (!File.Exists(candidate))
                throw new DhcpTransportException("The Npcap capture library is missing. Install or repair Npcap for Ethernet framing. " + Fallback);
            IntPtr library = LoadLibraryExW(candidate, IntPtr.Zero, SearchDllDirectory | SearchSystem32);
            if (library != IntPtr.Zero) return library;
            throw new DhcpTransportException("Windows could not load the Npcap capture library. Repair or reinstall Npcap. " + Fallback,
                new Win32Exception(Marshal.GetLastWin32Error()));
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern IntPtr LoadLibraryExW(string fileName, IntPtr file, uint flags);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern IntPtr pcap_open_live([MarshalAs(UnmanagedType.LPUTF8Str)] string device,
            int snaplen, int promisc, int timeout, StringBuilder error);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int pcap_setnonblock(IntPtr capture, int nonblock, StringBuilder error);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int pcap_datalink(IntPtr capture);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int pcap_compile(IntPtr capture, ref Filter filter, string expression, int optimize, uint mask);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int pcap_setfilter(IntPtr capture, ref Filter filter);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern void pcap_freecode(ref Filter filter);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int pcap_next_ex(IntPtr capture, out IntPtr header, out IntPtr data);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int pcap_sendpacket(IntPtr capture, byte[] data, int length);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern IntPtr pcap_geterr(IntPtr capture);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern void pcap_close(IntPtr capture);

        [StructLayout(LayoutKind.Sequential)]
        private struct Filter {
            public uint Length;
            public IntPtr Instructions;
        }

        public PcapLink(string device, string adapter, byte[] ethernetMac) {
            this.adapter = adapter;
            EthernetMac = ethernetMac;
            var error = new StringBuilder(256);
            try { handle = pcap_open_live(device, 65535, 1, 10, error); }
            catch (EntryPointNotFoundException ex) {
                throw new DhcpTransportException("The Npcap capture library is incompatible. Update or reinstall Npcap. " + Fallback, ex);
            }
            if (handle == IntPtr.Zero) throw new DhcpTransportException("Npcap could not open adapter '" + adapter + "'. " +
                "Check that the adapter is connected and the Npcap driver is running. If Npcap is restricted to administrators, run PowerShell as administrator. " + Fallback,
                new IOException(error.ToString()));
            try {
                if (pcap_datalink(handle) != 1)
                    throw new DhcpTransportException("Npcap did not provide Ethernet frames on '" + adapter + "'. Select an Ethernet adapter. " + Fallback);
                if (pcap_setnonblock(handle, 1, error) != 0)
                    throw Error("set up capture", error.ToString());
                var filter = new Filter();
                if (pcap_compile(handle, ref filter, "arp or (ip and udp src port 67 and dst port 68)", 1, uint.MaxValue) != 0)
                    throw Error("set up the DHCP capture filter");
                try {
                    if (pcap_setfilter(handle, ref filter) != 0) throw Error("apply the DHCP capture filter");
                } finally { pcap_freecode(ref filter); }
            } catch {
                Dispose();
                throw;
            }
        }

        public override byte[] EthernetMac { get; }
        public override bool IsHostAddress(uint address) { return Wire.IsHostAddress(address); }

        private DhcpTransportException Error(string action, string detail = null) {
            return new DhcpTransportException("Npcap could not " + action + ". Check the adapter connection and Npcap installation. " + Fallback,
                new IOException(detail ?? Marshal.PtrToStringAnsi(pcap_geterr(handle))));
        }

        public override byte[] Receive() {
            int result = pcap_next_ex(handle, out var header, out var data);
            if (result == 0) return null;
            if (result != 1) throw Error("receive DHCP frames");
            int length = Marshal.ReadInt32(header, 8);
            if (length < 0 || length > 65535) throw Error("read the captured DHCP frame length", "The capture length was invalid.");
            var bytes = new byte[length];
            Marshal.Copy(data, bytes, 0, length);
            return bytes;
        }

        public override void Send(byte[] frame) {
            if (pcap_sendpacket(handle, frame, frame.Length) == 0) return;
            string detail = Marshal.PtrToStringAnsi(pcap_geterr(handle));
            string message = "Npcap could not send a DHCP frame on '" + adapter +
                "'. Check that the adapter is connected or select another adapter. " + Fallback;
            if (!string.IsNullOrWhiteSpace(detail)) message += " Driver reported \"" + detail.Trim() + "\".";
            throw new DhcpTransportException(message, new IOException(detail));
        }

        public override void Dispose() {
            if (handle == IntPtr.Zero) return;
            pcap_close(handle);
            handle = IntPtr.Zero;
        }
    }

    public sealed class WindowsSocketLink : DhcpLink {
        private static readonly object RegistryGate = new object();
        private static readonly Dictionary<uint, AdapterSockets> Registry = new Dictionary<uint, AdapterSockets>();
        private readonly IPAddress local;
        private readonly Queue<byte[]> frames = new Queue<byte[]>();
        private AdapterSockets sockets;
        private ulong clientKey;

        public WindowsSocketLink(IPAddress local) {
            this.local = local;
            SourceAddress = Wire.U32(local.GetAddressBytes(), 0);
        }

        public override uint SourceAddress { get; }
        public override bool HasEthernetHeader { get { return false; } }

        public override bool IsHostAddress(uint address) {
            return address == SourceAddress || Wire.IsHostAddress(address);
        }

        private static ulong ClientKey(byte[] bytes, int offset) {
            return ((ulong)Wire.U32(bytes, offset) << 16) | Wire.U16(bytes, offset + 4);
        }

        public override void Register(byte[] mac) {
            clientKey = ClientKey(mac, 0);
            lock (RegistryGate) {
                if (!Registry.TryGetValue(SourceAddress, out var endpoint)) {
                    endpoint = new AdapterSockets(local);
                    Registry.Add(SourceAddress, endpoint);
                }
                lock (endpoint.Gate) endpoint.Clients.Add(clientKey, frames);
                sockets = endpoint;
            }
        }

        public override byte[] Receive() {
            lock (sockets.Gate) {
                if (sockets.Failure != null) throw new DhcpTransportException("Windows stopped receiving DHCP replies on " + local +
                    ". Check that the adapter is connected and still has this IPv4 address, then retry.", sockets.Failure);
                return frames.Count == 0 ? null : frames.Dequeue();
            }
        }

        public override void Send(byte[] frame) {
            var payload = Wire.Slice(frame, 42, frame.Length - 42);
            var destination = new IPEndPoint(new IPAddress(Wire.Slice(frame, 30, 4)), 67);
            lock (sockets.Gate) {
                try { sockets.Sender.SendTo(payload, destination); }
                catch (SocketException ex) {
                    throw new DhcpTransportException("Windows could not send a DHCP packet from " + local + " to " + destination.Address +
                        ". Check that the adapter is connected and can reach that network, then retry.", ex);
                }
            }
        }

        public override void Dispose() {
            lock (RegistryGate) {
                var endpoint = sockets;
                if (endpoint == null) return;
                sockets = null;
                lock (endpoint.Gate) endpoint.Clients.Remove(clientKey);
                if (endpoint.Clients.Count == 0) {
                    Registry.Remove(SourceAddress);
                    endpoint.Dispose();
                }
            }
        }

        private sealed class AdapterSockets : IDisposable {
            internal readonly object Gate = new object();
            internal readonly Dictionary<ulong, Queue<byte[]>> Clients = new Dictionary<ulong, Queue<byte[]>>();
            internal readonly Socket Sender;
            internal SocketException Failure;
            private readonly Socket receiver;
            private readonly Thread reader;
            private volatile bool stopping;

            internal AdapterSockets(IPAddress local) {
                try {
                    receiver = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.IP);
                    receiver.Bind(new IPEndPoint(local, 0));
                    receiver.IOControl(IOControlCode.ReceiveAll, BitConverter.GetBytes(3), null);
                    receiver.ReceiveBufferSize = 1024 * 1024;
                } catch (SocketException ex) {
                    receiver?.Dispose();
                    string action = ex.SocketErrorCode == SocketError.AccessDenied
                        ? "Confirm PowerShell is running as administrator. If access is still denied, check local security policy or use Npcap if installed."
                        : "Check that the adapter is connected and still has this IPv4 address, or select a different adapter.";
                    throw new DhcpTransportException("Windows could not open the DHCP reply socket on " + local + ". " + action, ex);
                } catch {
                    receiver?.Dispose();
                    throw;
                }
                try {
                    Sender = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                    Sender.ExclusiveAddressUse = true;
                    Sender.EnableBroadcast = true;
                    Sender.SendTimeout = 1000;
                    Sender.Bind(new IPEndPoint(local, 68));
                    reader = new Thread(ReadReplies) { IsBackground = true, Name = "DHCP IPv4 replies" };
                    reader.Start();
                } catch (SocketException ex) {
                    Dispose();
                    string action = ex.SocketErrorCode == SocketError.AddressAlreadyInUse || ex.SocketErrorCode == SocketError.AccessDenied
                        ? "The port may be in use or reserved. Close any other DHCP test using this adapter, select another adapter, or use Npcap if installed."
                        : "Check that the adapter is connected and still has this IPv4 address, or select a different adapter.";
                    throw new DhcpTransportException("Windows could not bind DHCP client port UDP 68 on " + local + ". " + action, ex);
                } catch {
                    Dispose();
                    throw;
                }
            }

            private void ReadReplies() {
                var packet = new byte[8192];
                while (!stopping) {
                    int length;
                    try { length = receiver.Receive(packet); }
                    catch (ObjectDisposedException) when (stopping) { return; }
                    catch (SocketException ex) {
                        if (stopping) return;
                        if (ex.SocketErrorCode == SocketError.MessageSize || ex.SocketErrorCode == SocketError.Interrupted) continue;
                        lock (Gate) Failure = ex;
                        return;
                    }
                    if (length < 269 || (packet[0] >> 4) != 4 || packet[9] != 17 ||
                        (Wire.U16(packet, 6) & 0x3fff) != 0) continue;
                    int udp = (packet[0] & 15) * 4;
                    int start = udp + 8;
                    if (udp < 20 || length < start + 241 || Wire.U16(packet, udp) != 67 || Wire.U16(packet, udp + 2) != 68 ||
                        packet[start] != 2 || packet[start + 1] != 1 || packet[start + 2] != 6) continue;
                    ulong key = ClientKey(packet, start + 28);
                    lock (Gate) {
                        if (!Clients.TryGetValue(key, out var queue)) continue;
                        // Winsock delivers IPv4. The shared decoder expects a link header before it.
                        var frame = new byte[length + 14];
                        Wire.Set16(frame, 12, 0x800);
                        Buffer.BlockCopy(packet, 0, frame, 14, length);
                        if (queue.Count == 128) queue.Dequeue();
                        queue.Enqueue(frame);
                    }
                }
            }

            public void Dispose() {
                stopping = true;
                receiver?.Dispose();
                Sender?.Dispose();
                if (reader != null && reader.IsAlive) reader.Join(250);
            }
        }
    }

    public sealed class LinuxPacketLink : DhcpLink {
        private const int PacketFamily = 17, RawSocket = 3, CloseOnExec = 0x80000, DontWait = 0x40;
        private const ushort AllProtocols = 3;
        private const int SocketLevel = 1, AttachFilter = 26, PacketLevel = 263, AddMembership = 1;
        private const ushort PromiscuousMembership = 1;
        private const int PermissionDenied = 1, Interrupted = 4, WouldBlock = 11, AccessDenied = 13;
        private readonly byte[] buffer = new byte[8192];
        private readonly int index;
        private int fd = -1;

        [StructLayout(LayoutKind.Sequential, Size = 20)]
        private struct PacketAddress {
            public ushort Family, Protocol;
            public int Interface;
        }

        [StructLayout(LayoutKind.Sequential, Size = 16)]
        private struct Membership {
            public int Interface;
            public ushort Type;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PacketInstruction {
            public ushort Code;
            public byte True, False;
            public uint Value;

            public PacketInstruction(ushort code, uint value, byte yes = 0, byte no = 0) {
                Code = code; True = yes; False = no; Value = value;
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PacketProgram {
            public ushort Length;
            public IntPtr Instructions;
        }

        [DllImport("libc", SetLastError = true)]
        private static extern uint if_nametoindex([MarshalAs(UnmanagedType.LPUTF8Str)] string name);
        [DllImport("libc", SetLastError = true)]
        private static extern int socket(int domain, int type, int protocol);
        [DllImport("libc", SetLastError = true)]
        private static extern int bind(int socket, ref PacketAddress address, uint length);
        [DllImport("libc", SetLastError = true)]
        private static extern int setsockopt(int socket, int level, int option, ref Membership value, uint length);
        [DllImport("libc", SetLastError = true)]
        private static extern int setsockopt(int socket, int level, int option, ref PacketProgram value, uint length);
        [DllImport("libc", SetLastError = true)]
        private static extern IntPtr recv(int socket, [Out] byte[] bytes, UIntPtr length, int flags);
        [DllImport("libc", SetLastError = true)]
        private static extern IntPtr sendto(int socket, byte[] bytes, UIntPtr length, int flags, ref PacketAddress address, uint addressLength);
        [DllImport("libc", SetLastError = true)]
        private static extern int close(int socket);

        public LinuxPacketLink(string name) {
            index = (int)if_nametoindex(name);
            if (index == 0) throw Error("Linux could not find adapter '" + name + "'. Reconnect it or select an active adapter.");
            fd = socket(PacketFamily, RawSocket | CloseOnExec, 0);
            if (fd < 0) {
                int error = Marshal.GetLastWin32Error();
                string action = error == PermissionDenied || error == AccessDenied
                    ? "Run PowerShell with CAP_NET_RAW and check that the environment allows raw packet sockets."
                    : "Check that the Linux environment supports packet sockets, then retry.";
                throw new DhcpTransportException("Linux could not open the DHCP packet socket. " + action, new Win32Exception(error));
            }
            try {
                InstallFilter();
                var address = LinkAddress(AllProtocols);
                if (bind(fd, ref address, (uint)Marshal.SizeOf<PacketAddress>()) != 0)
                    throw Error("Linux could not bind the DHCP packet socket to '" + name + "'. Check the adapter connection or select another adapter.");
                var membership = new Membership { Interface = index, Type = PromiscuousMembership };
                if (setsockopt(fd, PacketLevel, AddMembership, ref membership, (uint)Marshal.SizeOf<Membership>()) != 0)
                    throw Error("Linux could not enable capture for the temporary DHCP client on '" + name +
                        "'. Check that the adapter supports promiscuous mode or select another adapter.");
            } catch {
                Dispose();
                throw;
            }
        }

        private PacketAddress LinkAddress(ushort protocol) {
            return new PacketAddress { Family = PacketFamily, Protocol = (ushort)IPAddress.HostToNetworkOrder((short)protocol), Interface = index };
        }

        private void InstallFilter() {
            // Accept Ethernet ARP and unfragmented IPv4 UDP from port 67 to port 68.
            var instructions = new[] {
                new PacketInstruction(0x28, 12),
                new PacketInstruction(0x15, 0x806, 10),
                new PacketInstruction(0x15, 0x800, 0, 10),
                new PacketInstruction(0x30, 23),
                new PacketInstruction(0x15, 17, 0, 8),
                new PacketInstruction(0x28, 20),
                new PacketInstruction(0x45, 0x3fff, 6),
                new PacketInstruction(0xb1, 14),
                new PacketInstruction(0x48, 14),
                new PacketInstruction(0x15, 67, 0, 3),
                new PacketInstruction(0x48, 16),
                new PacketInstruction(0x15, 68, 0, 1),
                new PacketInstruction(0x06, (uint)buffer.Length),
                new PacketInstruction(0x06, 0)
            };
            var pinned = GCHandle.Alloc(instructions, GCHandleType.Pinned);
            try {
                var program = new PacketProgram { Length = (ushort)instructions.Length, Instructions = pinned.AddrOfPinnedObject() };
                if (setsockopt(fd, SocketLevel, AttachFilter, ref program, (uint)Marshal.SizeOf<PacketProgram>()) != 0)
                    throw Error("Linux could not attach the DHCP packet filter. Check that the environment allows classic BPF socket filters, then retry.");
            } finally { pinned.Free(); }
        }

        private static DhcpTransportException Error(string message) {
            return new DhcpTransportException(message, new Win32Exception(Marshal.GetLastWin32Error()));
        }

        public override byte[] Receive() {
            long count = recv(fd, buffer, (UIntPtr)(uint)buffer.Length, DontWait).ToInt64();
            if (count >= 0) return Wire.Slice(buffer, 0, (int)count);
            int error = Marshal.GetLastWin32Error();
            if (error == WouldBlock || error == Interrupted) return null;
            throw new DhcpTransportException("Linux could not receive a DHCP frame. Check the adapter connection, then retry.", new Win32Exception(error));
        }

        public override void Send(byte[] frame) {
            var address = LinkAddress(Wire.U16(frame, 12));
            long count = sendto(fd, frame, (UIntPtr)(uint)frame.Length, DontWait, ref address, (uint)Marshal.SizeOf<PacketAddress>()).ToInt64();
            if (count < 0) throw Error("Linux could not send a DHCP frame. Check the adapter connection, then retry.");
            if (count != frame.Length) throw new DhcpTransportException("Linux sent only part of the DHCP frame. Check the adapter connection, then retry.");
        }

        public override void Dispose() {
            if (fd < 0) return;
            close(fd);
            fd = -1;
        }
    }

    internal static class Wire {
        internal static readonly byte[] Broadcast = { 255, 255, 255, 255, 255, 255 };
        internal const uint Any = 0, All = uint.MaxValue;

        internal static ushort U16(byte[] bytes, int i) { return (ushort)((bytes[i] << 8) | bytes[i + 1]); }
        internal static uint U32(byte[] bytes, int i) { return ((uint)U16(bytes, i) << 16) | U16(bytes, i + 2); }
        internal static void Set16(byte[] bytes, int i, int value) {
            bytes[i] = (byte)(value >> 8);
            bytes[i + 1] = (byte)value;
        }
        internal static void Set32(byte[] bytes, int i, uint value) {
            Set16(bytes, i, (int)(value >> 16));
            Set16(bytes, i + 2, (int)value);
        }
        internal static byte[] Slice(byte[] bytes, int i, int count) {
            var result = new byte[count];
            Buffer.BlockCopy(bytes, i, result, 0, count);
            return result;
        }
        internal static string Address(uint value) {
            return new IPAddress(new[] { (byte)(value >> 24), (byte)(value >> 16), (byte)(value >> 8), (byte)value }).ToString();
        }
        internal static string Hex(byte[] bytes) { return BitConverter.ToString(bytes).Replace('-', ':'); }
        internal static bool IsHostAddress(uint address) {
            return NetworkInterface.GetAllNetworkInterfaces().Any(adapter => adapter.GetIPProperties().UnicastAddresses.Any(item =>
                item.Address.AddressFamily == AddressFamily.InterNetwork && U32(item.Address.GetAddressBytes(), 0) == address));
        }
        internal static bool IsUnicast(uint address) {
            return (address >> 24) > 0 && (address >> 24) != 127 && (address >> 24) < 224;
        }
        internal static bool Matches(byte[] bytes, int offset, byte[] value) {
            for (int i = 0; i < value.Length; i++) if (bytes[offset + i] != value[i]) return false;
            return true;
        }

        private static byte[] Ethernet(byte[] mac, byte[] target, int protocol, int length) {
            var frame = new byte[length];
            target.CopyTo(frame, 0);
            mac.CopyTo(frame, 6);
            Set16(frame, 12, protocol);
            return frame;
        }

        internal static byte[] Datagram(byte[] mac, byte[] target, uint from, uint to, byte[] payload) {
            int ipLength = 28 + payload.Length;
            var frame = Ethernet(mac, target, 0x800, 14 + ipLength);
            frame[14] = 0x45;
            Set16(frame, 16, ipLength);
            Set16(frame, 20, 0x4000);
            frame[22] = 64;
            frame[23] = 17;
            Set32(frame, 26, from);
            Set32(frame, 30, to);
            int sum = 0;
            for (int i = 14; i < 34; i += 2) sum += U16(frame, i);
            while ((sum >> 16) != 0) sum = (sum & 65535) + (sum >> 16);
            Set16(frame, 24, ~sum);
            Set16(frame, 34, 68);
            Set16(frame, 36, 67);
            Set16(frame, 38, 8 + payload.Length);
            payload.CopyTo(frame, 42);
            return frame;
        }

        internal static byte[] Arp(byte[] mac, byte[] targetMac, uint from, uint target, bool reply = false) {
            var frame = Ethernet(mac, reply ? targetMac : Broadcast, 0x806, 60);
            Set16(frame, 14, 1);
            Set16(frame, 16, 0x800);
            frame[18] = 6;
            frame[19] = 4;
            Set16(frame, 20, reply ? 2 : 1);
            mac.CopyTo(frame, 22);
            Set32(frame, 28, from);
            if (reply) targetMac.CopyTo(frame, 32);
            Set32(frame, 38, target);
            return frame;
        }
    }

    public sealed class DhcpOption {
        public int Code { get; internal set; }
        public string Name { get; internal set; }
        public string Value { get; internal set; }
        public string Hex { get; internal set; }
    }

    public sealed class DhcpEvent {
        public DateTime Time { get; internal set; } = DateTime.UtcNow;
        public string Direction { get; internal set; }
        public string Message { get; internal set; }
        public string Phase { get; internal set; }
        public string Source { get; internal set; }
        public string Destination { get; internal set; }
        public string Server { get; internal set; }
        public string Address { get; internal set; }
        public string ClientMac { get; internal set; }
        public string EthernetSourceMac { get; internal set; }
        public string EthernetDestinationMac { get; internal set; }
        public string TransactionId { get; internal set; }
        public string Detail { get; internal set; }
        public DateTime? RenewAt { get; internal set; }
        public DateTime? RebindAt { get; internal set; }
        public DateTime? ExpiresAt { get; internal set; }
        public DhcpOption[] Options { get; internal set; } = Array.Empty<DhcpOption>();
    }

    internal sealed class Message {
        internal uint Id, Address, ClientAddress, Server, Source, Destination;
        internal int Type;
        internal byte[] SourceMac;
        internal readonly Dictionary<byte, byte[]> Options = new Dictionary<byte, byte[]>();

        internal static readonly string[] Types = { "", "DHCPDISCOVER", "DHCPOFFER", "DHCPREQUEST", "DHCPDECLINE",
            "DHCPACK", "DHCPNAK", "DHCPRELEASE", "DHCPINFORM", "DHCPFORCERENEW", "DHCPLEASEQUERY",
            "DHCPLEASEUNASSIGNED", "DHCPLEASEUNKNOWN", "DHCPLEASEACTIVE", "DHCPBULKLEASEQUERY", "DHCPLEASEQUERYDONE",
            "DHCPACTIVELEASEQUERY", "DHCPLEASEQUERYSTATUS", "DHCPTLS" };

        internal static string TypeName(int type) { return type > 0 && type < Types.Length ? Types[type] : "DHCP type " + type; }

        private bool ReadOptions(byte[] bytes, int start, int end) {
            for (int i = start; i < end;) {
                byte code = bytes[i++];
                if (code == 255) return true;
                if (code == 0) continue;
                if (i == end) return false;
                int length = bytes[i++];
                if (i + length > end) return false;
                var value = Wire.Slice(bytes, i, length);
                if (Options.TryGetValue(code, out var first)) value = first.Concat(value).ToArray();
                Options[code] = value;
                i += length;
            }
            return false;
        }

        internal uint Integer(byte code) {
            return Options.TryGetValue(code, out var value) && value.Length == 4 ? Wire.U32(value, 0) : 0;
        }

        internal static Message Reply(byte[] frame, byte[] mac) {
            if (frame.Length < 283 || Wire.U16(frame, 12) != 0x800 || (frame[14] >> 4) != 4 || frame[23] != 17 ||
                (Wire.U16(frame, 20) & 0x3fff) != 0) return null;
            int header = (frame[14] & 15) * 4;
            int udp = 14 + header;
            int start = udp + 8;
            int ipEnd = 14 + Wire.U16(frame, 16);
            if (header < 20 || start + 241 > ipEnd || ipEnd > frame.Length ||
                Wire.U16(frame, udp) != 67 || Wire.U16(frame, udp + 2) != 68) return null;
            int end = udp + Wire.U16(frame, udp + 4);
            if (end > ipEnd || end < start + 241 || end - start > 4096 || frame[start] != 2 || frame[start + 1] != 1 || frame[start + 2] != 6 ||
                !Wire.Matches(frame, start + 28, mac) || Wire.U32(frame, start + 236) != 0x63825363) return null;
            var message = new Message {
                Id = Wire.U32(frame, start + 4), ClientAddress = Wire.U32(frame, start + 12), Address = Wire.U32(frame, start + 16),
                Source = Wire.U32(frame, 26), Destination = Wire.U32(frame, 30), SourceMac = Wire.Slice(frame, 6, 6)
            };
            if (!message.ReadOptions(frame, start + 240, end)) return null;
            if (message.Options.TryGetValue(52, out var mask)) {
                if (mask.Length != 1 || mask[0] < 1 || mask[0] > 3) return null;
                if ((mask[0] & 1) != 0 && !message.ReadOptions(frame, start + 108, start + 236)) return null;
                if ((mask[0] & 2) != 0 && !message.ReadOptions(frame, start + 44, start + 108)) return null;
            }
            if (!message.Options.TryGetValue(53, out var type) || type.Length != 1 || type[0] == 0) return null;
            if (message.Options.TryGetValue(61, out var client) && (client.Length != 7 || client[0] != 1 || !Wire.Matches(client, 1, mac)))
                return null;
            message.Type = type[0];
            message.Server = message.Integer(54);
            return message;
        }

        internal byte[] Encode(byte[] mac, bool broadcast, double elapsed) {
            var bytes = new byte[Math.Max(300, 241 + Options.Sum(option => option.Value.Length + 2))];
            bytes[0] = 1;
            bytes[1] = 1;
            bytes[2] = 6;
            Wire.Set32(bytes, 4, Id);
            Wire.Set16(bytes, 8, (int)Math.Min(65535, elapsed));
            bytes[10] = broadcast ? (byte)0x80 : (byte)0;
            Wire.Set32(bytes, 12, ClientAddress);
            mac.CopyTo(bytes, 28);
            Wire.Set32(bytes, 236, 0x63825363);
            int i = 240;
            foreach (var option in Options) {
                bytes[i++] = option.Key;
                bytes[i++] = (byte)option.Value.Length;
                option.Value.CopyTo(bytes, i);
                i += option.Value.Length;
            }
            bytes[i] = 255;
            return bytes;
        }

        internal void AddAddress(byte code, uint address) {
            var bytes = new byte[4];
            Wire.Set32(bytes, 0, address);
            Options.Add(code, bytes);
        }

        internal DhcpEvent Describe(byte[] mac, string direction, string phase, byte[] ethernetFrame) {
            return new DhcpEvent {
                Direction = direction, Phase = phase, Message = TypeName(Type), Source = Wire.Address(Source),
                Destination = Wire.Address(Destination), Address = Wire.Address(Address != 0 ? Address : ClientAddress),
                Server = Server == 0 ? null : Wire.Address(Server), ClientMac = Wire.Hex(mac), TransactionId = Id.ToString("X8"),
                EthernetSourceMac = ethernetFrame == null ? null : Wire.Hex(Wire.Slice(ethernetFrame, 6, 6)),
                EthernetDestinationMac = ethernetFrame == null ? null : Wire.Hex(Wire.Slice(ethernetFrame, 0, 6)),
                Options = Options.Select(option => OptionNames.Describe(option.Key, option.Value)).ToArray()
            };
        }
    }

    internal static class OptionNames {
        private static readonly string[] Standard = (
            "Pad|Subnet Mask|Time Offset|Router|Time Server|IEN-116 Name Server|Domain Name Server|Log Server|Cookie Server|LPR Server|" +
            "Impress Server|Resource Location Server|Host Name|Boot File Size|Merit Dump File|Domain Name|Swap Server|Root Path|Extensions Path|IP Forwarding|" +
            "Non-Local Source Routing|Policy Filter|Maximum Datagram Reassembly Size|Default IP TTL|Path MTU Aging Timeout|Path MTU Plateau Table|Interface MTU|All Subnets Local|Broadcast Address|Perform Mask Discovery|" +
            "Mask Supplier|Perform Router Discovery|Router Solicitation Address|Static Route|Trailer Encapsulation|ARP Cache Timeout|Ethernet Encapsulation|TCP Default TTL|TCP Keepalive Interval|TCP Keepalive Garbage|" +
            "NIS Domain|NIS Servers|NTP Servers|Vendor-Specific Information|NetBIOS Name Servers|NetBIOS Datagram Distribution Servers|NetBIOS Node Type|NetBIOS Scope|X Window Font Servers|X Window Display Managers|" +
            "Requested IP Address|IP Address Lease Time|Option Overload|DHCP Message Type|DHCP Server Identifier|Parameter Request List|DHCP Message|Maximum DHCP Message Size|Renewal Time (T1)|Rebinding Time (T2)|" +
            "Vendor Class Identifier|Client Identifier|NetWare/IP Domain|NetWare/IP Information|NIS+ Domain|NIS+ Servers|TFTP Server Name|Boot File Name|Mobile IP Home Agents|SMTP Servers|" +
            "POP3 Servers|NNTP Servers|WWW Servers|Finger Servers|IRC Servers|StreetTalk Servers|StreetTalk Directory Assistance Servers|User Class|SLP Directory Agent|SLP Service Scope|" +
            "Rapid Commit|Client FQDN|Relay Agent Information|iSNS||NDS Servers|NDS Tree Name|NDS Context|BCMCS Controller Domain Names|BCMCS Controller IPv4 Addresses|" +
            "Authentication|Client Last Transaction Time|Associated IP Addresses|Client System Architecture|Client Network Device Interface|LDAP||Client Machine Identifier|User Authentication|Civic Location|" +
            "POSIX Time Zone|Time Zone Database Name").Split('|');
        private static readonly Dictionary<int, string> Extended = new Dictionary<int, string> {
            {108,"IPv6-Only Preferred"}, {109,"Softwire Source Address"}, {112,"NetInfo Parent Server Address"},
            {113,"NetInfo Parent Server Tag"}, {114,"Captive Portal"}, {116,"Auto-Configure"}, {117,"Name Service Search"},
            {118,"Subnet Selection"}, {119,"Domain Search"}, {120,"SIP Servers"}, {121,"Classless Static Route"},
            {122,"CableLabs Client Configuration"}, {123,"Geographic Location"}, {124,"Vendor-Identifying Vendor Class"},
            {125,"Vendor-Identifying Vendor-Specific Information"}, {136,"PANA Agent"}, {137,"LoST Server Domain Name"},
            {138,"CAPWAP Access Controller Addresses"}, {139,"MoS IPv4 Addresses"}, {140,"MoS Domain Names"},
            {141,"SIP UA Configuration Service Domains"}, {142,"ANDSF IPv4 Addresses"}, {143,"Secure Zero Touch Provisioning Redirect"},
            {144,"Geospatial Location with Uncertainty"}, {145,"Force Renew Nonce Capable"}, {146,"RDNSS Selection"},
            {147,"DOTS Agent Domain Name"}, {148,"DOTS Agent IPv4 Addresses"}, {150,"TFTP Server Addresses"},
            {151,"Leasequery Status Code"}, {152,"Leasequery Base Time"}, {153,"Start Time of State"},
            {154,"Query Start Time"}, {155,"Query End Time"}, {156,"DHCP State"}, {157,"Leasequery Data Source"},
            {158,"PCP Servers"}, {159,"Port Parameters"}, {161,"Manufacturer Usage Description URL"}, {162,"Encrypted DNS Servers"},
            {175,"Etherboot (vendor-specific)"}, {176,"IP Telephone (vendor-specific)"}, {177,"Etherboot / PacketCable (vendor-specific)"},
            {208,"PXELINUX Magic"}, {209,"Configuration File"}, {210,"Path Prefix"}, {211,"Reboot Time"},
            {212,"6rd"}, {213,"Access Network Domain Name"}, {220,"Subnet Allocation"}, {221,"Virtual Subnet Selection"},
            {249,"Microsoft Classless Static Route"}, {252,"Web Proxy Auto-Discovery"}, {255,"End"}
        };
        private static readonly HashSet<int> Addresses = new HashSet<int> {
            1,3,4,5,6,7,8,9,10,11,16,28,32,41,42,44,45,48,49,50,54,65,68,69,70,71,72,73,74,75,76,85,89,92,112,118,138,142,148,150
        };
        private static readonly HashSet<int> Text = new HashSet<int> {
            12,14,15,17,18,40,47,56,60,62,64,66,67,86,87,95,100,101,113,114,161,209,210,252
        };

        private static string Name(int code) {
            if (code < Standard.Length && Standard[code].Length != 0) return Standard[code];
            if (Extended.TryGetValue(code, out var name)) return name;
            if (code >= 224 && code <= 254) return "Private Use";
            if (code >= 128 && code <= 135) return "Vendor-Specific";
            return "Unknown Option";
        }

        internal static bool TryRoute(byte[] data, ref int i, out int prefix, out uint destination, out uint gateway) {
            prefix = data[i++];
            destination = gateway = 0;
            int octets = (prefix + 7) / 8;
            if (prefix > 32 || i + octets + 4 > data.Length) return false;
            for (int octet = 0; octet < octets; octet++) destination |= (uint)data[i++] << (24 - 8 * octet);
            if (prefix > 0) destination &= uint.MaxValue << (32 - prefix);
            gateway = Wire.U32(data, i);
            i += 4;
            return true;
        }

        private static string DomainSearch(byte[] data) {
            var names = new List<string>();
            for (int next = 0; next < data.Length;) {
                var labels = new List<string>();
                int position = next, limit = next, wireLength = 1;
                bool followed = false;
                while (true) {
                    if (position >= data.Length) return null;
                    int length = data[position++];
                    if (length == 0) {
                        if (!followed) next = position;
                        break;
                    }
                    if ((length & 192) == 192) {
                        if (position >= data.Length) return null;
                        int pointer = ((length & 63) << 8) | data[position++];
                        if (pointer >= limit) return null;
                        if (!followed) next = position;
                        limit = position = pointer;
                        followed = true;
                    } else {
                        wireLength += length + 1;
                        if (length > 63 || wireLength > 255 || position + length > data.Length) return null;
                        labels.Add(DecodeText(Wire.Slice(data, position, length)));
                        position += length;
                    }
                }
                names.Add(labels.Count == 0 ? "." : string.Join(".", labels));
            }
            return string.Join(", ", names);
        }

        private static string DecodeText(byte[] data) {
            return string.Concat(Encoding.UTF8.GetString(data).TrimEnd('\0').Select(c =>
                char.IsControl(c) || char.GetUnicodeCategory(c) == System.Globalization.UnicodeCategory.Format
                    ? "\\u" + ((int)c).ToString("X4") : c.ToString()));
        }

        private static string Value(int code, byte[] data) {
            if (Text.Contains(code)) return DecodeText(data);
            if (Addresses.Contains(code) && data.Length > 0 && data.Length % 4 == 0)
                return string.Join(", ", Enumerable.Range(0, data.Length / 4).Select(i => Wire.Address(Wire.U32(data, i * 4))));
            if (code == 53 && data.Length == 1) return Message.TypeName(data[0]);
            if (code == 55) return string.Join(", ", data.Select(value => Name(value) + " (" + value + ")"));
            if (code == 61 && data.Length == 7 && data[0] == 1) return "Ethernet " + Wire.Hex(Wire.Slice(data, 1, 6));
            if (code == 52 && data.Length == 1 && data[0] >= 1 && data[0] <= 3)
                return new[] { "", "Boot file", "Server name", "Boot file and server name" }[data[0]];
            if ((code == 13 || code == 26 || code == 57) && data.Length == 2) return Wire.U16(data, 0).ToString();
            if ((code == 2 || code == 24 || code == 35 || code == 38 || code == 51 || code == 58 || code == 59 || code == 108 || code == 211) && data.Length == 4) {
                uint seconds = Wire.U32(data, 0);
                if (seconds == uint.MaxValue && code == 51) return "Infinite";
                return (code == 2 ? ((int)seconds).ToString() : seconds.ToString()) + " s";
            }
            if (code == 119) return DomainSearch(data);
            if (code == 121 || code == 249) {
                var routes = new List<string>();
                for (int i = 0; i < data.Length;) {
                    if (!TryRoute(data, ref i, out var prefix, out var destination, out var gateway)) return null;
                    routes.Add(Wire.Address(destination) + "/" + prefix + " via " + Wire.Address(gateway));
                }
                return string.Join(", ", routes);
            }
            return data.Length == 0 ? "Present" : null;
        }

        internal static DhcpOption Describe(int code, byte[] data) {
            string hex = Wire.Hex(data);
            return new DhcpOption { Code = code, Name = Name(code), Value = Value(code, data) ?? hex, Hex = hex };
        }
    }

    public sealed class Client : IDisposable {
        private enum Phase { Discovering, Requesting, Bound, Renewing, Rebinding }
        private readonly DhcpLink link;
        private readonly Func<double> seconds;
        private readonly byte[] mac = new byte[6];
        private readonly byte[] ethernetMac;
        private readonly byte[] clientId = new byte[7];
        private readonly double quiet;
        private readonly Queue<DhcpEvent> events = new Queue<DhcpEvent>();
        private readonly Dictionary<uint, Phase> transactions = new Dictionary<uint, Phase>();
        private readonly Queue<uint> recentIds = new Queue<uint>();
        private Phase phase = Phase.Discovering;
        private uint xid, offerAddress, offerServer, address, server, relay, nextHop;
        private byte[] serverMac;
        private double nextSend, deadline, started, discoverSeconds, requestedAt, renewAt, rebindAt, expireAt, probeUntil;
        private int tries;
        private bool startedRequest, closed, received;

        public Client(DhcpLink link, double quiet) : this(link, quiet, Stopwatch.StartNew()) { }
        private Client(DhcpLink link, double quiet, Stopwatch clock) : this(link, quiet, () => clock.Elapsed.TotalSeconds) { }

        public Client(DhcpLink link, double quiet, Func<double> seconds) {
            this.link = link;
            this.seconds = seconds;
            this.quiet = quiet;
            RandomNumberGenerator.Fill(mac);
            mac[0] = (byte)((mac[0] & 0xfc) | 2);
            ethernetMac = link.EthernetMac ?? mac;
            mac.CopyTo(clientId, 1);
            clientId[0] = 1;
            link.Register(mac);
        }

        private uint NewTransactionId() {
            var id = new byte[4];
            uint candidate;
            do {
                RandomNumberGenerator.Fill(id);
                candidate = Wire.U32(id, 0);
            } while (candidate == 0 || transactions.ContainsKey(candidate));
            return candidate;
        }

        private void Begin(Phase state, double now) {
            xid = NewTransactionId();
            if (recentIds.Count == 16) transactions.Remove(recentIds.Dequeue());
            recentIds.Enqueue(xid);
            transactions.Add(xid, state);
            tries = 0;
            phase = state;
            started = nextSend = now;
        }

        private void Send(int type, double now) {
            bool choosing = type == 3 && phase == Phase.Requesting;
            bool broadcast = type == 1 || type == 4 || choosing || phase == Phase.Rebinding && type == 3;
            var packet = new Message {
                Id = xid, Type = type, Source = link.SourceAddress != 0 ? link.SourceAddress : type == 7 || type == 3 && !choosing ? address : 0,
                Destination = broadcast ? Wire.All : server, Address = choosing ? offerAddress : 0,
                ClientAddress = type == 7 || type == 3 && !choosing ? address : 0,
                Server = choosing ? offerServer : type == 4 || type == 7 ? server : 0
            };
            packet.Options.Add(53, new[] { (byte)type });
            packet.Options.Add(61, clientId);
            if (choosing || type == 4) packet.AddAddress(50, choosing ? offerAddress : address);
            if (packet.Server != 0) packet.AddAddress(54, packet.Server);
            if (type == 1 || type == 3) {
                packet.Options.Add(57, new byte[] { 2, 64 });
                packet.Options.Add(55, new byte[] { 1, 3, 6, 12, 15, 26, 28, 42, 51, 58, 59, 119, 121, 114, 252 });
            }
            double elapsed = type == 4 || type == 7 ? 0 : choosing ? discoverSeconds : Math.Max(0, now - started);
            if (type == 1) discoverSeconds = elapsed;
            var payload = packet.Encode(mac, broadcast && packet.ClientAddress == 0, elapsed);
            var frame = Wire.Datagram(ethernetMac, broadcast ? Wire.Broadcast : serverMac, packet.Source, packet.Destination, payload);
            link.Send(frame);
            events.Enqueue(packet.Describe(mac, "Sent", type == 7 ? "Release" : type == 4 ? "Address conflict" : phase.ToString(),
                link.HasEthernetHeader ? frame : null));
            if (type == 3) requestedAt = now;
            tries++;
        }

        private void Note(string message, string detail) {
            events.Enqueue(new DhcpEvent { Direction = "Status", Message = message, Detail = detail,
                ClientMac = Wire.Hex(mac), Phase = phase.ToString(), Address = address == 0 ? null : Wire.Address(address) });
        }

        private uint NextHop(Message packet) {
            if (packet.Source == server) return server;
            if (packet.Options.TryGetValue(121, out var routes)) {
                int best = -1;
                uint hop = 0;
                for (int i = 0; i < routes.Length && OptionNames.TryRoute(routes, ref i, out var prefix, out var network, out var router);) {
                    uint mask = prefix == 0 ? 0 : uint.MaxValue << (32 - prefix);
                    if (prefix <= best || (server & mask) != network) continue;
                    best = prefix;
                    hop = router == 0 ? server : router;
                }
                if (hop != 0) return hop;
            }
            uint subnet = packet.Integer(1);
            if (subnet != 0 && (server & subnet) == (address & subnet)) return server;
            if (packet.Options.TryGetValue(3, out var routers) && routers.Length >= 4) {
                uint router = Wire.U32(routers, 0);
                if (Wire.IsUnicast(router)) return router;
            }
            return relay;
        }

        private void Bind(Message packet, DhcpEvent record, double now) {
            bool newLease = address == 0;
            if (newLease) address = packet.Address;
            server = packet.Server;
            relay = packet.Source;
            serverMac = packet.SourceMac;
            nextHop = NextHop(packet);
            uint duration = packet.Integer(51);
            if (duration == uint.MaxValue) {
                renewAt = rebindAt = expireAt = double.PositiveInfinity;
            } else {
                double renewal = packet.Integer(58), rebinding = packet.Integer(59);
                if (rebinding <= 0 || rebinding >= duration) rebinding = duration * 0.875;
                if (renewal <= 0 || renewal >= rebinding) {
                    renewal = duration * 0.5;
                    if (renewal >= rebinding) renewal = rebinding * 0.5;
                }
                renewAt = requestedAt + renewal;
                rebindAt = requestedAt + rebinding;
                expireAt = requestedAt + duration;
                record.RenewAt = record.Time.AddSeconds(renewAt - now);
                record.RebindAt = record.Time.AddSeconds(rebindAt - now);
                record.ExpiresAt = record.Time.AddSeconds(expireAt - now);
            }
            phase = Phase.Bound;
            if (newLease && link.SourceAddress == 0) {
                probeUntil = now + 1;
                link.Send(Wire.Arp(ethernetMac, null, 0, address));
            }
            if (link.SourceAddress == 0 && nextHop != relay && Wire.IsUnicast(nextHop)) link.Send(Wire.Arp(ethernetMac, null, 0, nextHop));
        }

        private void Reply(Message packet, double now, byte[] ethernetFrame) {
            if (packet.Type == 9 && address != 0 && packet.Source == server && packet.Destination == address) {
                var force = packet.Describe(mac, "Received", phase.ToString(), ethernetFrame);
                force.Detail = "Server-initiated renewal requires authentication.";
                events.Enqueue(force);
                received = true;
                deadline = now + quiet;
                return;
            }
            if (!transactions.TryGetValue(packet.Id, out var sentPhase)) return;
            bool active = packet.Id == xid;
            var record = packet.Describe(mac, "Received", (active ? phase : sentPhase).ToString(), ethernetFrame);
            bool expectedServer = tries > 0 && Wire.IsUnicast(packet.Server) && (phase == Phase.Requesting ? packet.Server == offerServer :
                phase == Phase.Renewing ? packet.Server == server : phase == Phase.Rebinding);
            received = true;
            deadline = now + quiet;
            events.Enqueue(record);
            if (!active) return;
            if (packet.Type == 2 && phase == Phase.Discovering && Wire.IsUnicast(packet.Address) && Wire.IsUnicast(packet.Server)) {
                if (link.IsHostAddress(packet.Address)) {
                    record.Detail = "The offered address is already configured on this host.";
                    return;
                }
                offerAddress = packet.Address;
                offerServer = packet.Server;
                phase = Phase.Requesting;
                tries = 0;
                nextSend = now;
            } else if (packet.Type == 5 && expectedServer && (phase == Phase.Requesting ? packet.Address == offerAddress :
                packet.Address == 0 || packet.Address == address)) {
                if (packet.Integer(51) == 0) record.Detail = "The ACK did not supply a valid lease time.";
                else Bind(packet, record, now);
            } else if (packet.Type == 6 && expectedServer) {
                address = 0;
                Begin(Phase.Discovering, now + 1);
            }
        }

        private void Arp(byte[] frame, double now) {
            if (address == 0 || now >= expireAt || frame.Length < 42 || Wire.U16(frame, 14) != 1 || Wire.U16(frame, 16) != 0x800 ||
                frame[18] != 6 || frame[19] != 4 || !Wire.Matches(frame, 6, Wire.Slice(frame, 22, 6)) ||
                Wire.Matches(frame, 22, ethernetMac)) return;
            int operation = Wire.U16(frame, 20);
            if (operation != 1 && operation != 2) return;
            uint sender = Wire.U32(frame, 28), target = Wire.U32(frame, 38);
            if (sender == address || sender == 0 && target == address && now < probeUntil) {
                Note("Address conflict", "Another client is using or probing the leased address.");
                Send(4, now);
                address = 0;
                Begin(Phase.Discovering, now + 10);
                return;
            }
            var senderMac = Wire.Slice(frame, 22, 6);
            if (sender == nextHop && operation == 2 && Wire.Matches(frame, 32, ethernetMac)) serverMac = senderMac;
            if (now >= probeUntil && target == address && operation == 1 && (sender == server || sender == relay || sender == nextHop))
                link.Send(Wire.Arp(ethernetMac, senderMac, address, sender, true));
        }

        public bool Finished { get; private set; }
        public DhcpEvent NextEvent() { return events.Count == 0 ? null : events.Dequeue(); }

        public void Update() {
            double now = seconds();
            if (closed || Finished) return;
            if (!startedRequest) {
                startedRequest = true;
                Begin(Phase.Discovering, now);
                deadline = now + quiet;
            }
            for (int i = 0; i < 128; i++) {
                var frame = link.Receive();
                if (frame == null) break;
                if (frame.Length < 14) continue;
                if (Wire.U16(frame, 12) == 0x806) Arp(frame, now);
                else {
                    var packet = Message.Reply(frame, mac);
                    if (packet != null) Reply(packet, now, link.HasEthernetHeader ? frame : null);
                }
            }
            if (quiet > 0 && now >= deadline) {
                if (!received) Note("No DHCP response", "The response window expired. Check that the selected adapter is on the network served by DHCP, then retry.");
                else if (phase == Phase.Requesting) Note("No DHCPACK", "The selected server did not confirm the lease. Check the DHCP server logs or retry with a longer -QuietSeconds window.");
                Finished = true;
                return;
            }
            if (address != 0 && now >= expireAt) {
                Note("Lease expired", quiet == 0 ? "Starting discovery again." : null);
                address = 0;
                if (quiet == 0) Begin(Phase.Discovering, now);
            } else if (quiet == 0 && address != 0 && phase != Phase.Rebinding && now >= rebindAt) {
                if (phase == Phase.Bound) Begin(Phase.Rebinding, now);
                else { phase = Phase.Rebinding; nextSend = now; }
            } else if (quiet == 0 && phase == Phase.Bound && now >= renewAt) {
                Begin(Phase.Renewing, now);
            }
            if (phase == Phase.Bound || now < nextSend) return;
            if (phase == Phase.Requesting && tries == 4) Begin(Phase.Discovering, now);
            Send(phase == Phase.Discovering ? 1 : 3, now);
            if (phase == Phase.Renewing || phase == Phase.Rebinding) {
                double boundary = phase == Phase.Renewing ? rebindAt : expireAt;
                nextSend = now + Math.Max(1, (boundary - now) / 2);
            } else {
                nextSend = now + Math.Min(64, 4 * Math.Pow(2, Math.Min(tries - 1, 4))) + mac[5] / 255.0 - 0.5;
            }
        }

        public void Dispose() {
            if (closed) return;
            closed = true;
            try {
                double now = seconds();
                if (address != 0 && now < expireAt && !link.IsHostAddress(address)) {
                    xid = NewTransactionId();
                    Send(7, now);
                }
            } finally { link.Dispose(); }
        }
    }
}
'@

function Initialize-DhcpClient {
    $hash = [Security.Cryptography.SHA256]::Create()
    try { $digest = [BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($script:DhcpClientSource))).Replace('-', '') }
    finally { $hash.Dispose() }
    $namespace = 'NetworkTools.Dhcp.N' + $digest.Substring(0, 16)
    $typeName = "$namespace.Client"
    if (!($typeName -as [type])) {
        [Threading.Monitor]::Enter([string]::Intern($typeName))
        try {
            if (!($typeName -as [type])) { Add-Type -TypeDefinition ($script:DhcpClientSource.Replace('__NAMESPACE__', $namespace)) -ErrorAction Stop }
        } finally { [Threading.Monitor]::Exit([string]::Intern($typeName)) }
    }
    $namespace
}

function Get-DhcpAdapters {
    [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces().Where({
        $_.OperationalStatus -eq 'Up' -and $_.NetworkInterfaceType -notin 'Loopback','Tunnel' -and
        $_.GetPhysicalAddress().GetAddressBytes().Length -eq 6
    })
}

function Select-DhcpAutomaticAdapter {
    param ([object[]]$Adapters)

    if ($Adapters.Count -eq 1) { return $Adapters[0] }
    $withGateway = @($Adapters.Where({
        $_.GetIPProperties().GatewayAddresses.Where({ $_.Address.AddressFamily -eq 'InterNetwork' -and $_.Address -ne [ipaddress]::Any }).Count -gt 0
    }))
    if ($withGateway.Count -eq 1) { return $withGateway[0] }
}

function Get-DhcpAdapter {
    param ([string]$InterfaceName)

    $adapters = @(Get-DhcpAdapters)
    if ($InterfaceName) {
        $adapters = @($adapters.Where({ $_.Name -eq $InterfaceName -or $_.Id -eq $InterfaceName }))
        if ($adapters.Count -eq 1) { return $adapters[0] }
        throw "No active Ethernet adapter matched '$InterfaceName'. Connect or enable it, or choose an active adapter."
    }
    if (!$adapters.Count) { throw 'No active Ethernet adapter is available. Connect or enable an adapter, then retry.' }
    $automatic = Select-DhcpAutomaticAdapter $adapters
    if ($automatic) { return $automatic }
    throw "Automatic selection found multiple eligible adapters ($($adapters.Name -join ', ')). Choose an adapter in the web UI or pass its name with -InterfaceName."
}

function Test-DhcpPacketPrivileges {
    if ($IsWindows) {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try {
            return [Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        } finally { $identity.Dispose() }
    }
    if ($IsLinux) {
        try { $status = [IO.File]::ReadAllText('/proc/self/status') }
        catch [IO.IOException], [UnauthorizedAccessException] { return $false }
        if ($status -match '(?m)^CapEff:[ \t]+([0-9a-f]+)') {
            return ([Convert]::ToUInt64($Matches[1], 16) -band 0x2000) -ne 0
        }
    }
    return $false
}

function Start-DhcpElevation {
    param ([string]$Manifest, [string]$OutputPath)

    $executable = Join-Path $PSHOME 'pwsh.exe'
    $escapedManifest = $Manifest.Replace("'", "''")
    $escapedOutput = $OutputPath.Replace("'", "''")
    $webUiCommand = "Import-Module -Name '$escapedManifest' -ErrorAction Stop; Start-NetworkToolsWebUI -OutputPath '$escapedOutput' -InitialTool dhcp"
    $webUiArgs = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($webUiCommand))
    $request = @"
try {
    Start-Process -FilePath '$($executable.Replace("'", "''"))' -Verb RunAs -ArgumentList '-NoProfile','-EncodedCommand','$webUiArgs' -ErrorAction Stop
} catch {
    `$errorCode = `$_.Exception.GetBaseException().NativeErrorCode
    if (`$errorCode -eq 1223) { exit 2 }
    exit 1
}
"@
    $launch = [Diagnostics.ProcessStartInfo]@{ FileName = $executable; UseShellExecute = $false; CreateNoWindow = $true }
    $launch.ArgumentList.Add('-NoProfile')
    $launch.ArgumentList.Add('-EncodedCommand')
    $launch.ArgumentList.Add([Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($request)))
    [Diagnostics.Process]::Start($launch)
}

function Format-DhcpClientEvent {
    param ($Event)

    $text = [Text.StringBuilder]::new()
    [void]$text.Append($Event.Time.ToLocalTime().ToString('HH:mm:ss.fff')).Append('  ').Append($Event.Direction).Append('  ').Append($Event.Message)
    if ($Event.TransactionId) {
        [void]$text.Append("  $($Event.Source) -> $($Event.Destination)  XID $($Event.TransactionId)  DHCP MAC $($Event.ClientMac)")
    }
    if ($Event.EthernetSourceMac) {
        [void]$text.AppendLine().Append("  Ethernet $($Event.EthernetSourceMac) -> $($Event.EthernetDestinationMac)")
    }
    if ($Event.Address -and $Event.Address -ne '0.0.0.0') { [void]$text.Append("  Address $($Event.Address)") }
    if ($Event.Detail) { [void]$text.AppendLine().Append('  ').Append($Event.Detail) }
    foreach ($option in $Event.Options) {
        [void]$text.AppendLine().Append(('  {0,3}  {1,-30} {2}' -f $option.Code, $option.Name, $option.Value))
    }
    $text.ToString()
}

function Invoke-DhcpClientSession {
    param ([string]$InterfaceName, [double]$QuietSeconds, [switch]$UseNpcap, [switch]$AsObject, [Threading.CancellationToken]$StopToken)

    if ($StopToken.IsCancellationRequested) { return }
    if ($UseNpcap -and !$IsWindows) { throw 'Npcap is available on Windows. Clear the Npcap checkbox or omit -UseNpcap to use the Linux packet socket.' }
    if (!$UseNpcap -and !(Test-DhcpPacketPrivileges)) {
        if ($IsWindows) { throw 'The DHCP reply socket requires administrator access. Open PowerShell as administrator and run Invoke-DhcpClient again.' }
        throw 'The DHCP packet socket requires CAP_NET_RAW. Run PowerShell as root or with CAP_NET_RAW, then run Invoke-DhcpClient again.'
    }
    $adapter = Get-DhcpAdapter $InterfaceName
    $namespace = Initialize-DhcpClient
    $clientType = "$namespace.Client" -as [type]
    if ($StopToken.IsCancellationRequested) { return }
    $client = $null
    $link = $null
    $transportError = "$namespace.DhcpTransportException" -as [type]
    $sessionFailure = $null
    try {
        if ($UseNpcap) {
            $linkType = "$namespace.PcapLink" -as [type]
            [byte[]]$ethernetMac = if ($adapter.NetworkInterfaceType -eq 'Wireless80211') {
                $adapter.GetPhysicalAddress().GetAddressBytes()
            }
            $link = $linkType::new(('\Device\NPF_' + $adapter.Id), $adapter.Name, $ethernetMac)
        } elseif ($IsWindows) {
            $local = $adapter.GetIPProperties().UnicastAddresses.Where({
                $_.Address.AddressFamily -eq 'InterNetwork' -and $_.Address -ne [ipaddress]::Any
            }) | Sort-Object { $_.PrefixOrigin -ne 'Dhcp' } | Select-Object -First 1
            if (!$local) {
                throw "Windows sockets require an IPv4 address on '$($adapter.Name)'. Select an adapter with IPv4 configured, or use Npcap if installed."
            }
            $linkType = "$namespace.WindowsSocketLink" -as [type]
            $link = $linkType::new($local.Address)
        } else {
            $linkType = "$namespace.LinuxPacketLink" -as [type]
            $link = $linkType::new($adapter.Name)
        }
        $client = $clientType::new($link, $QuietSeconds)
        while (!$client.Finished -and !$StopToken.IsCancellationRequested) {
            $client.Update()
            while ($event = $client.NextEvent()) {
                if ($AsObject) { $event } else { Format-DhcpClientEvent $event }
            }
            if (!$client.Finished) { Start-Sleep -Milliseconds 40 }
        }
        $client.Dispose()
        while ($event = $client.NextEvent()) {
            if ($AsObject) { $event } else { Format-DhcpClientEvent $event }
        }
    } catch {
        $sessionFailure = $_
    } finally {
        try {
            if ($client) { $client.Dispose() } elseif ($link) { $link.Dispose() }
        } catch {
            if (!$sessionFailure) { $sessionFailure = $_ }
            else { Write-Verbose "DHCP cleanup failed. $($_.Exception.GetBaseException().Message)" }
        }
    }
    if ($sessionFailure) {
        for ($cause = $sessionFailure.Exception; $cause; $cause = $cause.InnerException) {
            if ($transportError.IsInstanceOfType($cause)) { throw $cause }
        }
        throw $sessionFailure
    }
}

function Invoke-DhcpClient {
    <#
    .SYNOPSIS
    Watches a DHCPv4 exchange without applying the lease to the operating system.
    .DESCRIPTION
    Broadcasts DHCPDISCOVER, requests the first valid offer, and displays DHCP packets and their options.
    The test client uses a temporary MAC and releases its lease on exit, including Ctrl+C.
    The Windows socket mode requires administrator privileges and uses the adapter's configured source IP.
    Linux uses the kernel's Ethernet packet socket and requires CAP_NET_RAW.
    .PARAMETER InterfaceName
    Local adapter name or ID. Defaults to the sole active Ethernet adapter or the sole one with an IPv4 gateway.
    .PARAMETER QuietSeconds
    Seconds to wait after the last matching server response. With no responses, waits this long from the start. Defaults to 15.
    .PARAMETER UseNpcap
    On Windows, use Npcap for Ethernet framing. On Wi-Fi, the Ethernet header uses the adapter's MAC and DHCP uses a temporary MAC and client ID.
    .PARAMETER AsObject
    Emits one object per DHCP packet or status event, with structured options and their original bytes in hex.
    .EXAMPLE
    Invoke-DhcpClient -InterfaceName 'Ethernet' -QuietSeconds 30
    #>
    [CmdletBinding()]
    param (
        [string]$InterfaceName,
        [ValidateRange(0.1, 3600.0)][double]$QuietSeconds = 15,
        [switch]$UseNpcap,
        [switch]$AsObject
    )

    Invoke-DhcpClientSession -InterfaceName $InterfaceName -QuietSeconds $QuietSeconds -UseNpcap:$UseNpcap -AsObject:$AsObject
}

#endregion DHCP client

#region Local host information

function Read-NetworkHostFile {
    param ([string]$Path)
    try { [IO.File]::ReadAllText($Path) } catch { $null }
}

function Invoke-NetworkHostProgram {
    param ([string]$Name, [string[]]$Arguments)

    $command = Get-Command $Name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (!$command) { return }
    $start = [Diagnostics.ProcessStartInfo]@{
        FileName = $command.Source
        UseShellExecute = $false
        CreateNoWindow = $true
        RedirectStandardOutput = $true
        RedirectStandardError = $true
    }
    $start.Environment['LC_ALL'] = 'C'
    foreach ($argument in $Arguments) { $start.ArgumentList.Add($argument) }
    try {
        $process = [Diagnostics.Process]::Start($start)
        $output = $process.StandardOutput.ReadToEndAsync()
        [void]$process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit(3000)) { $process.Kill(); return }
        if ($process.ExitCode -eq 0 -and $output.Wait(250)) { return $output.Result }
    } catch {
        Write-Verbose "Could not read host data from ${Name}: $_"
    } finally {
        if ($process) { $process.Dispose() }
    }
}

function Get-NetworkHostRoutes {
    param ([object[]]$Interfaces, [string[]]$Families)

    foreach ($family in $Families) {
        $ipv4 = $family -eq 'IPv4'
        $indexField = if ($ipv4) { 'IPv4Index' } else { 'IPv6Index' }
        $version = if ($ipv4) { '-4' } else { '-6' }
        $default = if ($ipv4) { '0.0.0.0/0' } else { '::/0' }
        if ($IsWindows) {
            $output = Invoke-NetworkHostProgram route.exe @('print', $version)
            if (!$output) { continue }
            # The separators delimit the active table independently of the display language.
            $active = ($output -split '(?m)^={5,}\r?$')[3]
            if ($ipv4) {
                foreach ($line in $active -split '\r?\n') {
                    if ($line -notmatch '^\s*([\d.]+)\s+([\d.]+)\s+(\S+)\s+([\d.]+)\s+(\d+)\s*$') { continue }
                    $destination, $mask, $gateway, $source, $metric = $Matches[1..5]
                    $prefix = 0
                    foreach ($octet in $mask.Split('.')) {
                        $prefix += [Convert]::ToString([int]$octet, 2).Replace('0', '').Length
                    }
                    $adapter = $Interfaces.Where({ $_.Addresses.IPAddress -contains $source }, 'First')[0]
                    [pscustomobject]@{
                        AddressFamily = $family; Destination = "$destination/$prefix"
                        NextHop = if ($gateway -match '^[\d.]+$') { $gateway }
                        InterfaceName = $adapter.InterfaceName; InterfaceIndex = $adapter.$indexField
                        EffectiveMetric = [long]$metric; PreferredSource = $source; Table = 'Active'; Type = $null; Unusable = $false
                    }
                }
            } else {
                # Long IPv6 prefixes can wrap the gateway onto the following line.
                foreach ($row in [regex]::Matches($active, '(?m)^[ \t]*(\d+)[ \t]+(\d+)[ \t]+([\da-f:]+/\d+)[ \t\r\n]+(\S+)', 'IgnoreCase')) {
                    $index, $metric, $destination, $gateway = $row.Groups[1..4].Value
                    $adapter = $Interfaces.Where({ $_.$indexField -eq [int]$index }, 'First')[0]
                    [pscustomobject]@{
                        AddressFamily = $family; Destination = $destination
                        NextHop = if ($gateway -like '*:*') { $gateway }
                        InterfaceName = $adapter.InterfaceName; InterfaceIndex = [int]$index
                        EffectiveMetric = [long]$metric; PreferredSource = $null; Table = 'Active'; Type = $null; Unusable = $false
                    }
                }
            }
        } elseif ($IsLinux) {
            $output = Invoke-NetworkHostProgram ip @('-j', $version, 'route', 'show', 'table', 'all')
            if ($output) {
                foreach ($route in ConvertFrom-Json $output) {
                    $destination = if ($route.dst -eq 'default') { $default } elseif ($route.dst -like '*/*') { $route.dst }
                        elseif ($ipv4) { "$($route.dst)/32" } else { "$($route.dst)/128" }
                    $table = if ($route.table) { [string]$route.table } else { 'main' }
                    $type = if ($route.type) { $route.type } else { 'unicast' }
                    $hops = if ($route.nexthops) { $route.nexthops } else { $route }
                    foreach ($hop in $hops) {
                        $adapter = $Interfaces.Where({ $_.InterfaceName -ceq $hop.dev }, 'First')[0]
                        [pscustomobject]@{
                            AddressFamily = $family; Destination = $destination; NextHop = ($hop.gateway ?? $hop.via.host)
                            InterfaceName = $hop.dev; InterfaceIndex = $adapter.$indexField
                            EffectiveMetric = [long]$route.metric; PreferredSource = $route.prefsrc
                            Table = $table; Type = $type; Unusable = 'linkdown' -in $route.flags -or 'linkdown' -in $hop.flags -or 'dead' -in $hop.flags
                        }
                    }
                }
                continue
            }
            # Minimal Linux installs can expose the kernel route tables without iproute2.
            $file = if ($ipv4) { '/proc/net/route' } else { '/proc/net/ipv6_route' }
            foreach ($line in (Read-NetworkHostFile $file) -split '\n') {
                $fields = $line.Trim() -split '\s+'
                if ($ipv4 -and $fields.Count -ge 8 -and $fields[1] -match '^[0-9A-Fa-f]{8}$') {
                    $name, $destination, $gateway, $flags, $metric, $mask = $fields[0,1,2,3,6,7]
                    $prefix = [Convert]::ToString([long][Convert]::ToUInt32($mask, 16), 2).Replace('0','').Length
                    $destination = [ipaddress]::new([long][Convert]::ToUInt32($destination, 16)).ToString()
                    $gateway = if ($gateway -ne '00000000') { [ipaddress]::new([long][Convert]::ToUInt32($gateway, 16)).ToString() }
                    $metric = [long]$metric
                } elseif (!$ipv4 -and $fields.Count -eq 10) {
                    $destination, $prefix, $gateway, $metric, $flags, $name = $fields[0,1,4,5,8,9]
                    $destination = [ipaddress]::Parse(($destination -replace '(.{4})(?!$)', '$1:')).ToString()
                    $gateway = if ($gateway -ne ('0' * 32)) { [ipaddress]::Parse(($gateway -replace '(.{4})(?!$)', '$1:')).ToString() }
                    $prefix = [Convert]::ToInt32($prefix, 16)
                    $metric = [long][Convert]::ToUInt32($metric, 16)
                } else { continue }
                $flags = [Convert]::ToUInt32($flags, 16)
                $adapter = $Interfaces.Where({ $_.InterfaceName -ceq $name }, 'First')[0]
                [pscustomobject]@{
                    AddressFamily = $family; Destination = "$destination/$prefix"; NextHop = $gateway
                    InterfaceName = $name; InterfaceIndex = $adapter.$indexField
                    EffectiveMetric = $metric; PreferredSource = $null; Table = $null; Type = $null
                    Unusable = !($flags -band 1) -or [bool]($flags -band 0x200)
                }
            }
        }
    }
}

function ConvertTo-NetworkHostLeaseTime {
    param ($Seconds)
    $number = 0L
    if ([long]::TryParse([string]$Seconds, [ref]$number) -and $number -gt 0 -and $number -lt 253402300800L) {
        [datetimeoffset]::FromUnixTimeSeconds($number).UtcDateTime
    }
}

function Get-NetworkHostDhcp {
    param ([object[]]$Interfaces, [string[]]$Families, [string]$NetworkManager)

    $nmDevices = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    foreach ($line in $NetworkManager -split '\r?\n') {
        if ($line -match '^GENERAL\.DEVICE:(.+)$') {
            $device = @{}
            $nmDevices[$Matches[1]] = $device
        } elseif ($null -ne $device -and $line -match '^DHCP([46])\.OPTION\[\d+\]:\s*(\w+)\s*=\s*(.+)$') {
            $device["$($Matches[1])/$($Matches[2])"] = $Matches[3]
        }
    }
    foreach ($adapter in $Interfaces) {
        if ($IsWindows -and 'IPv4' -in $Families -and $adapter.IPv4Index) {
            $key = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$($adapter.Id)"
            $config = Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
            if (!$config -or $null -eq $config.EnableDHCP) { continue }
            $active = $config.EnableDHCP -eq 1 -and $config.DhcpIPAddress -in $adapter.Addresses.IPAddress
            [pscustomobject]@{
                InterfaceName = $adapter.InterfaceName; AddressFamily = 'IPv4'; Enabled = $config.EnableDHCP -eq 1
                IPAddress = if ($active) { $config.DhcpIPAddress }
                Server = if ($active -and $config.DhcpServer -ne '255.255.255.255') { $config.DhcpServer }
                LeaseObtained = if ($active) { ConvertTo-NetworkHostLeaseTime $config.LeaseObtainedTime }
                LeaseExpires = if ($active) { ConvertTo-NetworkHostLeaseTime $config.LeaseTerminatesTime }
                LeaseSeconds = if ($active -and [long]$config.Lease -gt 0) { [long]$config.Lease }
                Source = 'Windows TCP/IP'
            }
        } elseif ($IsLinux) {
            $config = $nmDevices[$adapter.InterfaceName]
            foreach ($family in $Families) {
                $version = if ($family -eq 'IPv4') { '4' } else { '6' }
                $nmLease = $null -ne $config -and @($config.Keys -like "$version/*").Count -gt 0
                if ($nmLease) {
                    $expiry = ConvertTo-NetworkHostLeaseTime $config["$version/expiry"]
                    $duration = 0L
                    $hasDuration = [long]::TryParse($config["$version/dhcp_lease_time"], [ref]$duration) -and $duration -gt 0 -and $duration -lt 4294967295L
                    [pscustomobject]@{
                        InterfaceName = $adapter.InterfaceName; AddressFamily = $family; Enabled = $true
                        IPAddress = $config["$version/ip_address"]; Server = $config["$version/dhcp_server_identifier"]
                        LeaseObtained = if ($expiry -and $hasDuration) { $expiry.AddSeconds(-$duration) }
                        LeaseExpires = $expiry; LeaseSeconds = if ($hasDuration) { $duration }
                        Source = 'NetworkManager'
                    }
                } elseif ($family -eq 'IPv4' -and $adapter.IPv4Index) {
                    $lease = @{}
                    foreach ($line in (Read-NetworkHostFile "/run/systemd/netif/leases/$($adapter.IPv4Index)") -split '\n') {
                        if ($line -match '^(ADDRESS|SERVER_ADDRESS|LIFETIME)=(.+)$') { $lease[$Matches[1]] = $Matches[2].Trim() }
                    }
                    if (!$lease.ADDRESS -or $lease.ADDRESS -notin $adapter.Addresses.IPAddress) { continue }
                    $duration = 0L
                    $hasDuration = [long]::TryParse($lease.LIFETIME, [ref]$duration) -and $duration -gt 0 -and $duration -lt 4294967295L
                    [pscustomobject]@{
                        InterfaceName = $adapter.InterfaceName; AddressFamily = 'IPv4'; Enabled = $true
                        IPAddress = $lease.ADDRESS; Server = $lease.SERVER_ADDRESS
                        LeaseObtained = $null; LeaseExpires = $null; LeaseSeconds = if ($hasDuration) { $duration }
                        Source = 'systemd-networkd'
                    }
                }
            }
        }
    }
}

function Get-NetworkHostDns {
    param ([object[]]$Interfaces, [string[]]$Families, [string]$NetworkManager)

    if ($IsWindows) {
        $parameters = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' -ErrorAction SilentlyContinue
        $policies = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -ErrorAction SilentlyContinue
        $search = if ($policies.SearchList) { $policies.SearchList } else { $parameters.SearchList }
        if (!$search) { $search = $parameters.Domain }
        return [pscustomobject]@{
            Servers = $null; SearchDomains = @($search -split '[,\s]+' | Where-Object { $_ })
            Source = 'Windows DNS client'
        }
    }
    if ($IsLinux) {
        $servers = @()
        $search = @()
        $configuration = Read-NetworkHostFile '/etc/resolv.conf'
        foreach ($line in $configuration -split '\n') {
            $line = ($line -split '[#;]', 2)[0].Trim()
            if ($line -match '^nameserver\s+(\S+)') {
                $server = [ipaddress]::None
                if ([ipaddress]::TryParse($Matches[1], [ref]$server)) {
                    $family = if ($server.AddressFamily -eq 'InterNetwork') { 'IPv4' } else { 'IPv6' }
                    if ($family -in $Families) { $servers += $Matches[1] }
                }
            } elseif ($line -match '^(?:search|domain)\s+(.+)$') { $search = @($Matches[1] -split '\s+') }
        }
        foreach ($line in $NetworkManager -split '\r?\n') {
            if ($line -match '^GENERAL\.DEVICE:(.+)$') {
                $adapter = $Interfaces.Where({ $_.InterfaceName -ceq $Matches[1] }, 'First')[0]
            } elseif ($adapter -and $line -match '^IP([46])\.(DNS|DOMAIN)\[\d+\]:(.+)$' -and "IPv$($Matches[1])" -in $Families) {
                if ($Matches[2] -eq 'DNS') { $adapter.DnsServers = @($adapter.DnsServers | Where-Object { $_ }) + $Matches[3] }
                else { $adapter.DnsSearchDomains = @($adapter.DnsSearchDomains | Where-Object { $_ }) + $Matches[3] }
            }
        }
        foreach ($setting in 'dns', 'domain') {
            $resolved = Invoke-NetworkHostProgram resolvectl @($setting)
            foreach ($line in $resolved -split '\r?\n') {
                if ($line -notmatch '^Link (\d+) \(.+\):\s+(.+)$') { continue }
                $index = [int]$Matches[1]
                $values = $Matches[2] -split '\s+'
                $adapter = $Interfaces.Where({ $_.IPv4Index -eq $index -or $_.IPv6Index -eq $index }, 'First')[0]
                if (!$adapter) { continue }
                if ($setting -eq 'dns') {
                    $adapter.DnsServers = @(foreach ($value in $values) {
                        $family = if ($value -like '*:*') { 'IPv6' } else { 'IPv4' }
                        if ($family -in $Families) { $value }
                    })
                } else { $adapter.DnsSearchDomains = @($values) }
            }
        }
        return [pscustomobject]@{
            Servers = if ($null -ne $configuration) { ,$servers }
            SearchDomains = if ($null -ne $configuration) { ,$search }
            Source = if ($null -ne $configuration) { '/etc/resolv.conf' }
        }
    }
    [pscustomobject]@{ Servers = $null; SearchDomains = $null; Source = $null }
}

function Get-NetworkHostSystem {
    $cpu = $null
    $total = $available = $null
    if ($IsLinux) {
        $cpuInfo = Read-NetworkHostFile '/proc/cpuinfo'
        if ($cpuInfo -match '(?m)^(?:model name|Hardware)\s*:\s*(.+)$') { $cpu = $Matches[1].Trim() }
        $memory = Read-NetworkHostFile '/proc/meminfo'
        if ($memory -match '(?m)^MemTotal:\s+(\d+)\s+kB') { $total = [long]$Matches[1] * 1KB }
        if ($memory -match '(?m)^MemAvailable:\s+(\d+)\s+kB') { $available = [long]$Matches[1] * 1KB }
    } elseif ($IsWindows) {
        $cpu = (Get-ItemProperty -LiteralPath 'HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor\0' -ErrorAction SilentlyContinue).ProcessorNameString
        if (!('NetworkTools.HostMemory' -as [type])) {
            try {
                Add-Type -ErrorAction Stop -TypeDefinition @'
using System.Runtime.InteropServices;
namespace NetworkTools {
    public static class HostMemory {
        [StructLayout(LayoutKind.Sequential)]
        public struct Status {
            public uint Length, Load;
            public ulong TotalPhysical, AvailablePhysical, TotalPageFile, AvailablePageFile;
            public ulong TotalVirtual, AvailableVirtual, AvailableExtendedVirtual;
        }
        [DllImport("kernel32.dll")]
        private static extern bool GlobalMemoryStatusEx(ref Status status);
        public static Status Read() {
            var status = new Status { Length = (uint)Marshal.SizeOf<Status>() };
            return GlobalMemoryStatusEx(ref status) ? status : default(Status);
        }
    }
}
'@
            } catch { Write-Verbose "Could not load the Windows memory reader: $_" }
        }
        if ('NetworkTools.HostMemory' -as [type]) {
            $memory = [NetworkTools.HostMemory]::Read()
            if ($memory.TotalPhysical) { $total = $memory.TotalPhysical; $available = $memory.AvailablePhysical }
        }
    }
    [pscustomobject]@{
        OS = [Runtime.InteropServices.RuntimeInformation]::OSDescription
        CpuModel = if ($cpu) { $cpu.Trim() }
        LogicalProcessors = [Environment]::ProcessorCount
        MemoryTotalBytes = $total
        MemoryAvailableBytes = $available
        Disks = @(foreach ($drive in [IO.DriveInfo]::GetDrives()) {
            try {
                if ($drive.DriveType -ne 'Fixed' -or !$drive.IsReady) { continue }
                [pscustomobject]@{ Mount = $drive.Name; FileSystem = $drive.DriveFormat; TotalBytes = $drive.TotalSize; AvailableBytes = $drive.AvailableFreeSpace }
            } catch { Write-Verbose "Could not read disk data for $($drive.Name): $_" }
        })
    }
}

function Get-NetworkHostInfo {
    <#
    .SYNOPSIS
    Reports the local host's network configuration and system capacity.
    .PARAMETER InterfaceName
    Include interfaces whose names match any of these wildcard patterns.
    .PARAMETER AddressFamily
    Include IPv4, IPv6, or both (Any).
    .EXAMPLE
    (Get-NetworkHostInfo -InterfaceName 'Ethernet*' -AddressFamily IPv4).Routes
    #>
    [CmdletBinding()]
    param (
        [ValidateNotNullOrEmpty()][string[]]$InterfaceName,
        [ValidateSet('Any', 'IPv4', 'IPv6')][string]$AddressFamily = 'Any'
    )

    $families = if ($AddressFamily -eq 'Any') { @('IPv4', 'IPv6') } else { @($AddressFamily) }
    $interfaces = @(foreach ($adapter in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        $properties = try { $adapter.GetIPProperties() } catch { $null }
        $ipv4Index = try { $properties.GetIPv4Properties().Index } catch { $null }
        $ipv6Index = try { $properties.GetIPv6Properties().Index } catch { $null }
        $statistics = try { $adapter.GetIPStatistics() } catch { $null }
        $mac = $adapter.GetPhysicalAddress().ToString()
        [pscustomobject]@{
            Id = $adapter.Id; InterfaceName = $adapter.Name; Status = $adapter.OperationalStatus.ToString()
            Type = $adapter.NetworkInterfaceType.ToString()
            MACAddress = if ($mac) { $mac -replace '(..)(?=.)', '$1:' }
            IPv4Index = $ipv4Index; IPv6Index = $ipv6Index
            Addresses = @(foreach ($address in $properties.UnicastAddresses) {
                $ip = $address.Address
                $family = if ($ip.AddressFamily -eq 'InterNetwork') { 'IPv4' } else { 'IPv6' }
                if ($family -notin $families) { continue }
                $linkLocal = $ip.IsIPv6LinkLocal -or ($family -eq 'IPv4' -and $ip.ToString().StartsWith('169.254.'))
                $usable = ![ipaddress]::IsLoopback($ip) -and $ip -notin [ipaddress]::Any, [ipaddress]::IPv6Any
                if ($IsWindows) { $usable = $usable -and $address.DuplicateAddressDetectionState -eq 'Preferred' }
                [pscustomobject]@{
                    IPAddress = $ip.ToString(); PrefixLength = $address.PrefixLength; AddressFamily = $family
                    LinkLocal = $linkLocal; Usable = $usable
                }
            })
            DnsServers = if ($IsWindows) {
                ,@(foreach ($ip in $properties.DnsAddresses) {
                    $family = if ($ip.AddressFamily -eq 'InterNetwork') { 'IPv4' } else { 'IPv6' }
                    if ($family -in $families -and $ip.ToString() -notmatch '^fec0:0:0:ffff::[123](?:%\d+)?$') { $ip.ToString() }
                })
            }
            DnsSearchDomains = if ($IsWindows) { ,@($properties.DnsSuffix | Where-Object { $_ }) }
            ReceiveErrors = $(try { $statistics.IncomingPacketsWithErrors } catch { $null })
            TransmitErrors = $(try { $statistics.OutgoingPacketsWithErrors } catch { $null })
            ReceiveDiscards = $(try { $statistics.IncomingPacketsDiscarded } catch { $null })
            TransmitDiscards = $(try { $statistics.OutgoingPacketsDiscarded } catch { $null })
        }
    })
    $routes = @(Get-NetworkHostRoutes $interfaces $families)
    if ($InterfaceName) {
        $interfaces = @(foreach ($adapter in $interfaces) {
            if ($InterfaceName.Where({ $adapter.InterfaceName -like $_ }, 'First').Count) { $adapter }
        })
        $routes = @($routes.Where({ $_.InterfaceName -cin $interfaces.InterfaceName }))
    }
    $networkManager = if ($IsLinux) {
        Invoke-NetworkHostProgram nmcli @('--terse', '--escape', 'no', '--fields', 'GENERAL.DEVICE,IP4.DNS,IP4.DOMAIN,IP6.DNS,IP6.DOMAIN,DHCP4.OPTION,DHCP6.OPTION', 'device', 'show')
    }
    $dns = Get-NetworkHostDns $interfaces $families $networkManager
    $dhcp = @(Get-NetworkHostDhcp $interfaces $families $networkManager)
    $primary = Select-NetworkHostPrimary $interfaces $routes
    $system = Get-NetworkHostSystem
    [pscustomobject]@{
        PSTypeName = 'NetworkTools.HostInfo'
        Hostname = [Net.Dns]::GetHostName()
        CapturedAt = [datetime]::UtcNow
        Primary = $primary
        Interfaces = $interfaces
        Routes = $routes
        Dns = $dns
        Dhcp = $dhcp
        System = $system
    }
}

function Select-NetworkHostPrimary {
    param ([object[]]$Interfaces, [object[]]$Routes)

    $active = @($Interfaces.Where({ $_.Status -eq 'Up' -and $_.Type -ne 'Loopback' }))
    $defaults = @($Routes.Where({
        $_.Destination -in '0.0.0.0/0', '::/0' -and !$_.Unusable -and $_.Type -in $null, 'unicast' -and
        $_.Table -in $null, 'main', '254', 'Active' -and $null -ne $_.EffectiveMetric
    }) | Sort-Object EffectiveMetric, AddressFamily, InterfaceName, NextHop)
    $chosen = $null
    $chosenRoute = $null
    foreach ($route in $defaults) {
        $adapter = $active.Where({ $_.InterfaceName -ceq $route.InterfaceName }, 'First')[0]
        if (!$adapter) { continue }
        $address = $adapter.Addresses.Where({ $_.Usable -and !$_.LinkLocal -and $_.AddressFamily -eq $route.AddressFamily }) |
            Sort-Object { ($_.IPAddress -split '%', 2)[0] -ne ($route.PreferredSource -split '%', 2)[0] }, IPAddress |
            Select-Object -First 1
        if ($address) {
            $chosen = @{ Adapter = $adapter; Address = $address }
            $chosenRoute = $route
            break
        }
    }
    if (!$chosen) {
        $chosen = $(foreach ($adapter in $active) {
            foreach ($address in $adapter.Addresses.Where({ $_.Usable })) { @{ Adapter = $adapter; Address = $address } }
        }) | Sort-Object { $_.Address.LinkLocal }, { $_.Address.AddressFamily }, { $_.Adapter.InterfaceName }, { $_.Address.IPAddress } |
            Select-Object -First 1
    }
    if ($chosen) {
        [pscustomobject]@{
            InterfaceName = $chosen.Adapter.InterfaceName; MACAddress = $chosen.Adapter.MACAddress
            IPAddress = $chosen.Address.IPAddress; AddressFamily = $chosen.Address.AddressFamily; DefaultRoute = $chosenRoute
        }
    }
}

#endregion Local host information

function Start-NetworkToolsWebUI {
    <#
    .SYNOPSIS
    Opens the Network Tools web UI on the IPv4 loopback interface.
    .DESCRIPTION
    Each tool runs independently as the current user. The browser receives results, status changes,
    and recording updates while the command is running. Press Ctrl+C to stop the server and its tools.
    .PARAMETER Port
    Use this exact TCP port. By default, the web UI tries port 8080 and looks for another if it is busy.
    .PARAMETER OutputPath
    Directory for bandwidth recordings. Each test with recording enabled gets a new folder. Defaults to the current directory.
    .PARAMETER NoBrowser
    Print the local address without opening the default browser.
    #>
    [CmdletBinding()]
    param ([ValidateRange(1, 65535)][int]$Port = 8080, [string]$OutputPath = '.', [switch]$NoBrowser,
        [Parameter(DontShow)][ValidateSet('dhcp')][string]$InitialTool)

    $ErrorActionPreference = 'Stop'
    $explicitPort = $PSBoundParameters.ContainsKey('Port')
    $maxAttempts = if ($explicitPort) { 1 } else { 21 }
    # HTTP.sys reports a duplicate registration or a sharing violation. On Linux,
    # HttpListener reports 400 for a duplicate prefix or EADDRINUSE for a busy socket.
    $portConflictCodes = if ($IsWindows) { 183, 32, 10048 } else { 400, 98 }
    $assets = Join-Path $PSScriptRoot 'web'
    $manifest = Join-Path $PSScriptRoot 'Network-Tools.psd1'
    $catalog = Get-Content (Join-Path $assets 'tools.json') -Raw | ConvertFrom-Json -AsHashtable
    $dhcpAvailable = Test-DhcpPacketPrivileges
    $canElevateDhcp = $IsWindows -and !$dhcpAvailable -and [Environment]::UserInteractive
    $catalog.dhcpAccess = @{ available = $dhcpAvailable; canElevate = $canElevateDhcp; windows = $IsWindows }
    $npcapAvailable = $false
    if ($IsWindows) {
        $namespace = Initialize-DhcpClient
        $pcapType = "$namespace.PcapLink" -as [type]
        $npcapAvailable = $pcapType::IsAvailable
    }
    $catalog.fields.UseNpcap.disabled = !$npcapAvailable
    if (!$npcapAvailable) {
        $catalog.fields.UseNpcap.disabledReason = if ($IsWindows) { 'Install Npcap, then restart the web UI.' }
            else { 'Npcap is available on Windows.' }
    }
    $listener = $null
    $elevation = $null
    $hostJob = $null
    $hostBytes = $null
    $hostCollectedAt = [datetime]::MinValue
    $clients = [Collections.Generic.List[object]]::new()
    $runs = @{}
    $tabLists = @{ monitor = [Collections.Generic.List[string]]::new(); dns = [Collections.Generic.List[string]]::new() }
    foreach ($key in $tabLists.Keys) { $tabLists[$key].Add($key) }
    $version = 0L
    $folder = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
    $downloads = [Collections.Generic.List[object]]::new()
    $capacity = $catalog.tools.Count - $tabLists.Count + (9 * $tabLists.Count) + 16 + 1
    $worker = {
        param ($module, $command, $arguments)
        $ErrorActionPreference = 'Stop'
        $loaded = Import-Module $module -PassThru -ErrorAction Stop
        if ($command -eq 'Invoke-DhcpClient') {
            & $loaded { param ($settings) Invoke-DhcpClientSession @settings -AsObject } $arguments
            return
        }
        if ($command -ne 'Invoke-DnsQuery') {
            & ("Network-Tools\" + $command) @arguments
            return
        }
        while ($true) {
            $result = Network-Tools\Invoke-DnsQuery @arguments -AsObject
            $earliestRefresh = $result.Time.AddSeconds(30)
            if ($result.RefreshAt -lt $earliestRefresh) { $result.RefreshAt = $earliestRefresh }
            $result
            while ($result.RefreshAt -gt [datetime]::UtcNow) {
                $remaining = ($result.RefreshAt - [datetime]::UtcNow).TotalMilliseconds
                Start-Sleep -Milliseconds ([int][Math]::Clamp([Math]::Ceiling($remaining), 1, 60000))
            }
        }
    }

    try {
        for ($attempt = 0; $attempt -lt $maxAttempts; $attempt++) {
            $listenPort = $Port + $attempt
            if ($listenPort -gt 8090 -and !$explicitPort) {
                # HttpListener requires a concrete port, so ask a temporary TCP socket
                # for an OS-assigned port and let the HTTP bind detect any race.
                $probe = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
                try {
                    $probe.Start()
                    $listenPort = $probe.LocalEndpoint.Port
                } finally {
                    $probe.Stop()
                }
            }
            $address = "http://127.0.0.1:$listenPort"
            $listener = [Net.HttpListener]::new()
            $listener.Prefixes.Add("$address/")
            try {
                $listener.Start()
                break
            } catch [Net.HttpListenerException] {
                $code = $_.Exception.GetBaseException().NativeErrorCode
                if ($explicitPort -or $code -notin $portConflictCodes) { throw }
                if ($attempt -eq $maxAttempts - 1) {
                    throw 'Could not find an available port for the web UI. Specify a port with -Port.'
                }
                $listener.Close()
            }
        }
        $authority = ([uri]$address).Authority
        Write-Host "Network Tools is listening at $address/  (Ctrl+C to stop)"
        if (!$NoBrowser) {
            $browserUrl = if ($InitialTool) { "$address/#$InitialTool" } else { "$address/" }
            try { [void][Diagnostics.Process]::Start([Diagnostics.ProcessStartInfo]@{ FileName = $browserUrl; UseShellExecute = $true }) }
            catch { Write-Warning "Open $browserUrl in a browser." }
        }
        $pending = $listener.GetContextAsync()
        while ($listener.IsListening) {
            if ($elevation -and $elevation.Process.HasExited) {
                try {
                    switch ($elevation.Process.ExitCode) {
                        0 { $elevation.Response.StatusCode = 204 }
                        2 { $elevation.Response.StatusCode = 409; $elevation.Response.StatusDescription = 'Windows elevation was canceled' }
                        default { $elevation.Response.StatusCode = 500; $elevation.Response.StatusDescription = 'Could not start the web UI as administrator' }
                    }
                    $elevation.Response.Close()
                } catch { $elevation.Response.Abort() }
                finally {
                    $elevation.Process.Dispose()
                    $elevation = $null
                }
            }
            foreach ($download in $downloads.ToArray()) {
                if ($download.Copy.IsCompleted) {
                    try { [void]$download.Copy.GetAwaiter().GetResult(); $download.Response.Close() } catch { $download.Response.Abort() }
                    $download.File.Dispose()
                    [void]$downloads.Remove($download)
                }
            }
            foreach ($run in @($runs.Values)) {
                $before = $version
                if ($run.Owner) {
                    $now = [datetime]::UtcNow
                    if ($clients.Where({ $_.Owner -ceq $run.Owner }, 'First').Count) { $run.OwnerUntil = $now.AddSeconds(20) }
                    if (!$run.Closing -and $now -ge $run.OwnerUntil) {
                        if (!$run.Job) { $runs.Remove($run.View.slot); continue }
                        $run.Closing = $true
                        $run.StopSource.Cancel()
                        $version++
                    }
                }
                if (!$run.Job) { continue }
                $job = $run.Job
                $warnings = @()
                $errorsSeen = @()
                $complete = $job.State -in 'Failed','Stopped','Completed'
                $records = @(Receive-Job $job -ErrorAction SilentlyContinue -ErrorVariable errorsSeen -WarningAction SilentlyContinue -WarningVariable warnings)
                foreach ($msg in @($errorsSeen) + @($warnings)) {
                    if ($msg) { $run.View.message = [string]$msg; $version++ }
                }
                foreach ($record in $records) {
                    if ($run.View.tool -eq 'monitor') {
                        $run.View.monitor = $record
                    } elseif ($run.View.tool -eq 'dns') {
                        $run.View.dns = $record
                    } elseif ($record.PSObject.TypeNames -contains 'NetworkTools.BandwidthTestSnapshot') {
                        $run.View.live = $record
                    } elseif ($record.PSObject.TypeNames -contains 'NetworkTools.BandwidthTestRecording') {
                        foreach ($name in $record.Files.Keys) {
                            $run.Recording[$name] = $record.Files[$name]
                            if ($name -notin $run.View.files) { $run.View.files += $name }
                        }
                        if ($record.Files.ContainsKey('plot.svg')) {
                            $run.Stamp++
                            $run.View.plot = "/recordings/$($run.View.id)/plot.svg?v=$($run.Stamp)"
                        }
                    } else {
                        if ($run.View.rows.Count -eq $run.RowLimit) { [void]$run.View.rows.Dequeue(); $run.View.omitted++ }
                        $run.View.rows.Enqueue($record)
                    }
                    $version++
                }
                if ($run.Plot) {
                    $file = [IO.FileInfo]::new($run.Plot)
                    if ($file.Exists -and $file.LastWriteTimeUtc.Ticks -ne $run.Stamp) {
                        $run.Stamp = $file.LastWriteTimeUtc.Ticks
                        $run.View.plot = "/recordings/$($run.View.id)/plot.svg?v=$($run.Stamp)"
                        $version++
                    }
                }
                if ($run.View.live -and 'samples.csv' -notin $run.View.files -and
                    ($run.MemoryCsv -or ($run.Folder -and [IO.File]::Exists((Join-Path $run.Folder 'samples.csv'))))) {
                    $run.View.files += 'samples.csv'
                    $version++
                }
                if ($complete) {
                    if ($job.State -eq 'Failed' -and $job.JobStateInfo.Reason) { $run.View.message = $job.JobStateInfo.Reason.Message }
                    $run.View.status = if ($run.StopSource -and $run.StopSource.IsCancellationRequested -and $job.State -eq 'Completed') {
                        'Stopped'
                    } else { $job.State.ToString() }
                    if ($run.StopSource) { $run.StopSource.Dispose(); $run.StopSource = $null }
                    $run.Job = $null
                    Remove-Job $job -Force
                    if ($run.Closing) { $runs.Remove($run.View.slot) }
                    $version++
                }
                if ($version -ne $before) { $run.Version = $version }
            }

            foreach ($client in $clients.ToArray()) {
                try {
                    if ($client.Write -and !$client.Write.IsCompleted) {
                        if (([datetime]::UtcNow - $client.Last).TotalSeconds -gt 15) { throw 'Client write timed out' }
                        continue
                    }
                    if ($client.Write) { [void]$client.Write.GetAwaiter().GetResult(); $client.Write = $null }
                    if ($client.Version -ne $version) {
                        $views = @(foreach ($r in $runs.Values) {
                            if (!$r.Closing -and (!$r.Owner -or $r.Owner -ceq $client.Owner) -and $r.Version -gt $client.Version) { $r.View }
                        })
                        $json = ConvertTo-Json -InputObject @{
                            reset = ($client.Version -lt 0); monitors = $tabLists.monitor.ToArray(); dnsTabs = $tabLists.dns.ToArray(); runs = $views
                        } -Depth 10 -Compress
                        $packet = "data: $json`n`n"
                    } elseif (([datetime]::UtcNow - $client.Last).TotalSeconds -ge 10) {
                        $packet = ": keepalive`n`n"
                    } else { continue }
                    $bytes = [Text.Encoding]::UTF8.GetBytes($packet)
                    $client.Write = $client.Response.OutputStream.WriteAsync($bytes, 0, $bytes.Length)
                    $client.Last = [datetime]::UtcNow
                    $client.Version = $version
                } catch {
                    $client.Response.Abort()
                    [void]$clients.Remove($client)
                }
            }

            if (!$pending.Wait(100)) { continue }
            $context = $pending.GetAwaiter().GetResult()
            $pending = $listener.GetContextAsync()
            $request = $context.Request
            $response = $context.Response
            $isStream = $false
            try {
                $response.Headers['Cache-Control'] = 'no-store'
                $response.Headers['X-Content-Type-Options'] = 'nosniff'
                $response.Headers['Content-Security-Policy'] = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
                if ($request.Headers['Host'] -cnotin $authority,"127.0.0.1:$listenPort" -or
                    ($request.Headers['Origin'] -and $request.Headers['Origin'] -cnotin "http://$authority",$address) -or
                    $request.Headers['Sec-Fetch-Site'] -eq 'cross-site') {
                    $response.StatusCode = 403
                    continue
                }
                $path = $request.Url.AbsolutePath
                if ($request.HttpMethod -eq 'GET') {
                    if ($path -ceq '/host-info') {
                        if ($request.Headers['X-Network-Tools'] -cne '1') { $response.StatusCode = 403; continue }
                        if ($hostJob -and $hostJob.State -in 'Completed','Failed','Stopped') {
                            $hostBytes = Receive-Job $hostJob -ErrorAction SilentlyContinue -WarningAction SilentlyContinue
                            Remove-Job $hostJob -Force
                            $hostJob = $null
                            $hostCollectedAt = [datetime]::UtcNow
                        }
                        $maxAge = if (!$hostBytes -or $request.QueryString['refresh'] -ceq '1') { 5 } else { 30 }
                        if (!$hostJob -and [datetime]::UtcNow -ge $hostCollectedAt.AddSeconds($maxAge)) {
                            $hostBytes = $null
                            $hostJob = Start-ThreadJob -ThrottleLimit $capacity -ArgumentList $manifest -ScriptBlock {
                                param ($modulePath)
                                $ErrorActionPreference = 'Stop'
                                Import-Module $modulePath
                                $json = ConvertTo-Json -InputObject (Network-Tools\Get-NetworkHostInfo) -Depth 8 -Compress
                                ,([Text.Encoding]::UTF8.GetBytes($json))
                            }
                        }
                        if ($hostJob) { $response.StatusCode = 202; continue }
                        if (!$hostBytes -or $downloads.Count -ge 32) { $response.StatusCode = 503; continue }
                        $response.ContentType = 'application/json; charset=utf-8'
                        $response.ContentLength64 = $hostBytes.Length
                        $file = [IO.MemoryStream]::new($hostBytes, $false)
                        try {
                            $downloads.Add(@{ File = $file; Response = $response; Copy = $file.CopyToAsync($response.OutputStream) })
                            $isStream = $true
                        } catch { $file.Dispose(); throw }
                        continue
                    }
                    if ($path -eq '/tools.json') {
                        $adapters = @(Get-DhcpAdapters | Sort-Object -Property Name)
                        $catalog.fields.InterfaceName.options = @($adapters | ForEach-Object Name)
                        $automatic = Select-DhcpAutomaticAdapter $adapters
                        $catalog.dhcpAccess.automaticAdapter = $automatic.Name
                        $response.ContentType = 'application/json; charset=utf-8'
                        $bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $catalog -Depth 10 -Compress))
                        $response.OutputStream.Write($bytes,0,$bytes.Length)
                        continue
                    }
                    if ($path -eq '/events') {
                        if ($clients.Count -ge 16) { $response.StatusCode = 503; continue }
                        $owner = $request.QueryString['owner']
                        if ($owner -and $owner -cnotmatch '^[a-f0-9]{32}$') { $response.StatusCode = 400; continue }
                        $response.ContentType = 'text/event-stream; charset=utf-8'
                        $response.SendChunked = $true
                        $clients.Add(@{ Response = $response; Owner = $owner; Version = -1; Write = $null; Last = [datetime]::UtcNow })
                        $isStream = $true
                        continue
                    }
                    $static = @{ '/'='index.html'; '/app.js'='app.js'; '/app.css'='app.css'; '/host-info.js'='host-info.js'; '/host-info.css'='host-info.css' }
                    if ($downloads.Count -ge 32) { $response.StatusCode = 503; continue }
                    $filePath = $null
                    $recording = $null
                    if ($static.ContainsKey($path)) {
                        $name = $static[$path]
                        $filePath = Join-Path $assets $name
                    } elseif ($path -cmatch '^/recordings/([a-f0-9]{32})/(plot\.svg|samples\.csv)$' -and
                              $runs.bandwidth -and $runs.bandwidth.View.id -ceq $Matches[1]) {
                        $name = $Matches[2]
                        if ($runs.bandwidth.Folder) { $filePath = Join-Path $runs.bandwidth.Folder $name }
                        elseif ($name -eq 'samples.csv') {
                            $writer = $runs.bandwidth.MemoryCsv
                            [Threading.Monitor]::Enter($writer)
                            try { $csvText = $writer.ToString() } finally { [Threading.Monitor]::Exit($writer) }
                            $recording = [Text.Encoding]::UTF8.GetBytes($csvText)
                        }
                        else { $recording = $runs.bandwidth.Recording[$name] }
                    } else { $response.StatusCode = 404; continue }
                    if ($null -eq $recording -and ![IO.File]::Exists($filePath)) { $response.StatusCode = 404; continue }
                    $response.ContentType = switch ([IO.Path]::GetExtension($name)) {
                        '.html' {'text/html; charset=utf-8'} '.js' {'text/javascript; charset=utf-8'}
                        '.css' {'text/css; charset=utf-8'} '.json' {'application/json'} '.svg' {'image/svg+xml'} '.csv' {'text/csv'}
                    }
                    $file = if ($null -ne $recording) { [IO.MemoryStream]::new($recording, $false) }
                        else { [IO.FileStream]::new($filePath,'Open','Read',([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete)) }
                    try {
                        $response.SendChunked = $true
                        $downloads.Add(@{ File = $file; Response = $response; Copy = $file.CopyToAsync($response.OutputStream) })
                        $isStream = $true
                    } catch { $file.Dispose(); throw }
                } elseif ($request.HttpMethod -eq 'POST' -and $path -ceq '/tools/dhcp/elevate') {
                    if (!$canElevateDhcp -or $request.Headers['Origin'] -cne $address -or $request.Headers['X-Network-Tools'] -cne '1') {
                        $response.StatusCode = 403
                        continue
                    }
                    if ($elevation) { $response.StatusCode = 409; continue }
                    $elevation = @{ Process = Start-DhcpElevation -Manifest $manifest -OutputPath $folder; Response = $response }
                    $isStream = $true
                } elseif ($request.HttpMethod -eq 'POST' -and $path -cmatch '^/tools/([a-z]+)(?:/([mdh]-[a-f0-9]{32}))?/(start|stop|add|close|leave)$') {
                    $id = $Matches[1]
                    $slot = if ($Matches[2]) { $Matches[2] } else { $id }
                    $action = $Matches[3]
                    $tool = $catalog.tools.Where({ $_.id -ceq $id }) | Select-Object -First 1
                    if (!$tool) { $response.StatusCode = 404; continue }
                    if ($request.Headers['X-Network-Tools'] -cne '1' -or $request.ContentType -notmatch '^application/json(;|$)') {
                        $response.StatusCode = 403; continue
                    }
                    $tabs = $tabLists[$id]
                    $owner = $null
                    if ($id -eq 'dhcp') {
                        $owner = $request.Headers['X-Network-Tools-Owner']
                        if ($owner -cnotmatch '^[a-f0-9]{32}$') { $response.StatusCode = 403; continue }
                        if ($action -eq 'start' -and !$dhcpAvailable) {
                            $response.StatusCode = 403
                            $response.ContentType = 'text/plain; charset=utf-8'
                            $reason = if ($IsWindows) {
                                'The DHCP reply socket requires administrator access. Open PowerShell as administrator and restart the web UI.'
                            } else {
                                'The DHCP packet socket requires CAP_NET_RAW. Run PowerShell as root or with CAP_NET_RAW and restart the web UI.'
                            }
                            $bytes = [Text.Encoding]::UTF8.GetBytes($reason)
                            $response.OutputStream.Write($bytes, 0, $bytes.Length)
                            continue
                        }
                        if ($action -eq 'leave' -and $slot -eq $id) {
                            foreach ($owned in @($runs.Values.Where({ $_.Owner -ceq $owner }))) {
                                if ($owned.Job) { $owned.Closing = $true; $owned.StopSource.Cancel() }
                                else { $runs.Remove($owned.View.slot) }
                            }
                            $version++
                            $response.StatusCode = 204
                            continue
                        }
                        if ($slot -cnotmatch '^h-' -or $action -notin 'start','stop','close') { $response.StatusCode = 404; continue }
                        if ($runs[$slot] -and $runs[$slot].Owner -cne $owner) { $response.StatusCode = 404; continue }
                    } elseif ($action -eq 'leave' -or ($null -eq $tabs -and ($slot -ne $id -or $action -in 'add','close'))) {
                        $response.StatusCode = 404; continue
                    }
                    if ($null -ne $tabs -and $action -ne 'add' -and !$tabs.Contains($slot)) { $response.StatusCode = 404; continue }
                    if ($action -eq 'add') {
                        if ($slot -ne $id) { $response.StatusCode = 404; continue }
                        if ($tabs.Count -ge 9) { throw 'Nine tabs are already open for this tool.' }
                        $newSlot = $id.Substring(0,1) + '-' + [guid]::NewGuid().ToString('N')
                        $tabs.Add($newSlot)
                        $version++
                        $response.ContentType = 'application/json'
                        $bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json @{ slot=$newSlot } -Compress))
                        $response.OutputStream.Write($bytes,0,$bytes.Length)
                        continue
                    }
                    $run = $runs[$slot]
                    if ($action -eq 'close') {
                        if ($run.Job) {
                            $run.Closing = $true
                            if ($run.StopSource) { $run.StopSource.Cancel() }
                            elseif ($run.Job.State -in 'Running','NotStarted') { $run.Job.StopJobAsync() }
                        } else { $runs.Remove($slot) }
                        if ($null -ne $tabs) {
                            [void]$tabs.Remove($slot)
                            if (!$tabs.Count) { $tabs.Add($id.Substring(0,1) + '-' + [guid]::NewGuid().ToString('N')) }
                        }
                        $version++
                        $response.StatusCode = 204
                        continue
                    }
                    if ($action -eq 'stop') {
                        if ($run.Job -and $run.View.status -ne 'Stopping' -and $run.Job.State -in 'Running','NotStarted') {
                            $run.View.status = 'Stopping'
                            if ($run.StopSource) { $run.StopSource.Cancel() }
                            else { $run.Job.StopJobAsync() }
                            $version++
                            $run.Version = $version
                        }
                    } else {
                        if ($run.Job) { $response.StatusCode = 409; continue }
                        if ($request.ContentLength64 -lt 2 -or $request.ContentLength64 -gt 16384) { $response.StatusCode = 400; continue }
                        $reader = [IO.StreamReader]::new($request.InputStream,[Text.Encoding]::UTF8)
                        try {
                            $read = $reader.ReadToEndAsync()
                            if (!$read.Wait(2000)) { $response.StatusCode = 408; continue }
                            $argsMap = ConvertFrom-Json -InputObject $read.Result -AsHashtable -Depth 4
                        } finally { $reader.Dispose() }
                        if ($argsMap -isnot [Collections.IDictionary]) { throw 'Expected a JSON object.' }
                        foreach ($key in $argsMap.Keys) {
                            if ($key -cnotin $tool.fields) { throw "Unknown field: $key" }
                            $field = if ($tool.overrides -and $tool.overrides[$key]) { $tool.overrides[$key] } else { $catalog.fields[$key] }
                            $v = $argsMap[$key]
                            switch ($field.type) {
                                'list' { if ($v -isnot [array] -or !$v.Count -or @($v.Where({ $_ -isnot [string] -or !$_ })).Count) { throw "Invalid list: $key" } }
                                'switch' { if ($v -isnot [bool]) { throw "Invalid switch: $key" } }
                                'number' { if ($v -isnot [long] -and $v -isnot [int] -and $v -isnot [double]) { throw "Invalid number: $key" } }
                                default { if ($v -isnot [string]) { throw "Invalid text: $key" } }
                            }
                        }
                        foreach ($key in $tool.required) { if (!$argsMap[$key]) { throw "Missing field: $key" } }
                        $runId = [guid]::NewGuid().ToString('N')
                        $dir = $null
                        $stopSource = $null
                        $memoryCsv = $null
                        if ($id -eq 'bandwidth') {
                            if ($argsMap.Interop) {
                                if ($argsMap.Interop -cnotin 'iperf3', 'iperf2', 'btest' -or !$argsMap.InteropArgs -or $argsMap.Peer -or $argsMap.Multicast) {
                                    throw 'Specify protocol arguments for the interoperability test.'
                                }
                            } elseif ($argsMap.InteropArgs -or ((!$argsMap.Peer) -eq (!$argsMap.Multicast))) {
                                throw 'Specify peers or one multicast group.'
                            }
                            if ($argsMap.Contains('InteropUsername') -or $argsMap.Contains('InteropPassword')) {
                                if ($argsMap.Interop -cne 'btest' -or -not $argsMap.InteropUsername -or -not $argsMap.Contains('InteropPassword')) {
                                    throw 'Supply both credential fields for a MikroTik btest.'
                                }
                                $secret = if ($argsMap.InteropPassword.Length) {
                                    ConvertTo-SecureString -String $argsMap.InteropPassword -AsPlainText -Force
                                } else { [System.Security.SecureString]::new() }
                                $argsMap.InteropCredential = [pscredential]::new($argsMap.InteropUsername, $secret)
                                [void]$argsMap.Remove('InteropUsername')
                                [void]$argsMap.Remove('InteropPassword')
                            }
                            $stopSource = [System.Threading.CancellationTokenSource]::new()
                            $argsMap.StopToken = $stopSource.Token
                            $argsMap.LiveSnapshot = $true
                            $argsMap.NoDisplay = $true
                            $argsMap.Csv = $true
                            $argsMap.CheckpointSeconds = 3
                            if ($argsMap.SaveRecordings) {
                                $dir = Join-Path $folder ("bwtest-" + [datetime]::UtcNow.ToString('yyyyMMddTHHmmssZ') + '-' + $runId.Substring(0,8))
                                [void][IO.Directory]::CreateDirectory($dir)
                                $argsMap.OutputPath = $dir
                                $argsMap.PlotFile = 'plot.svg'
                                $argsMap.CsvFile = 'samples.csv'
                            } else {
                                $memoryCsv = [IO.StringWriter]::new()
                                $memoryCsv.NewLine = "`n"
                                $memoryCsv.WriteLine($script:BandwidthTestCsvHeader)
                                $argsMap.MemoryCsv = $memoryCsv
                            }
                            [void]$argsMap.Remove('SaveRecordings')
                        }
                        $settings = @{}
                        if ($null -ne $tabs -or $owner) {
                            foreach ($key in $argsMap.Keys) {
                                if ($catalog.fields[$key].type -ne 'password') { $settings[$key] = $argsMap[$key] }
                            }
                        }
                        if ($id -eq 'monitor') {
                            $argsMap.AsObject = $true
                            $argsMap.IncludeBarFractions = $true
                        }
                        if ($owner) {
                            if (!$run -and $runs.Values.Where({ $_.Owner }).Count -ge 16) { throw 'Sixteen DHCP tabs already have sessions.' }
                            $stopSource = [Threading.CancellationTokenSource]::new()
                            $argsMap.StopToken = $stopSource.Token
                        }
                        try { $job = Start-ThreadJob -ScriptBlock $worker -ArgumentList $manifest,$tool.command,$argsMap -ThrottleLimit $capacity }
                        catch { if ($stopSource) { $stopSource.Dispose() }; throw }
                        $runs[$slot] = @{
                            Job = $job; Folder = $dir; Version = $version + 1; Stamp = 0; Plot = if ($dir) { Join-Path $dir 'plot.svg' }
                            StopSource = $stopSource; Recording = @{}; MemoryCsv = $memoryCsv
                            Owner = $owner; OwnerUntil = [datetime]::UtcNow.AddSeconds(20)
                            RowLimit = if ($owner) { 200 } else { 2000 }
                            View = @{ id=$runId; tool=$id; slot=$slot; settings=$settings; status='Running'; started=[datetime]::UtcNow.ToString('o')
                                rows=[Collections.Generic.Queue[object]]::new(); omitted=0; message=''; monitor=$null; plot=$null; files=@() }
                        }
                        $version++
                    }
                    $response.StatusCode = 202
                } else { $response.StatusCode = 404 }

            } catch {
                try {
                    $response.StatusCode = 400
                    $body = [Text.Encoding]::UTF8.GetBytes($_.Exception.Message)
                    $response.OutputStream.Write($body,0,$body.Length)
                } catch {}
            } finally {
                if (!$isStream) { try { $response.Close() } catch {} }
            }
        }
    } finally {
        if ($listener) { $listener.Close() }
        if ($hostJob) { Remove-Job $hostJob -Force -ErrorAction SilentlyContinue }
        if ($elevation) { $elevation.Response.Abort(); $elevation.Process.Dispose() }
        foreach ($r in $runs.Values) { if ($r.Owner -and $r.StopSource) { $r.StopSource.Cancel() } }
        foreach ($r in $runs.Values) {
            if ($r.Job) {
                if ($r.Owner) { [void]$r.Job.Finished.WaitOne(1000) }
                Remove-Job $r.Job -Force -ErrorAction SilentlyContinue
            }
            if ($r.StopSource) { $r.StopSource.Dispose() }
        }
        foreach ($download in $downloads) { $download.Response.Abort(); $download.File.Dispose() }
    }
}

Export-ModuleMember -Function Start-NetworkToolsWebUI, Send-Stimulus, Test-TcpPort, Resolve-MacVendor, Convert-FromCidr, Invoke-NetworkScan, Get-SnmpInterface, Invoke-BandwidthMonitor, Invoke-BandwidthTest, Invoke-DnsQuery, Update-DnsTxtProviderList, Invoke-DhcpClient -Alias Send-InterfaceStimulus, Invoke-BwMon, Invoke-BWTest
Export-ModuleMember -Function Get-NetworkHostInfo
