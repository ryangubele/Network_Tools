function Get-DiscoverySenderAdapters {
    param ([object[]]$Adapters = @(Get-DhcpAdapters))

    if (!$IsWindows -or !$Adapters.Count) { return $Adapters }

    try {
        $visibleIds = @(Get-NetAdapter -ErrorAction Stop | ForEach-Object { [guid]$_.InterfaceGuid })
        return $Adapters.Where({ [guid]$_.Id -in $visibleIds })
    } catch {
        Write-Verbose "Could not read visible Windows adapters. $($_.Exception.GetBaseException().Message)"
        $Adapters.Where({ $_.Supports('IPv4') -or $_.Supports('IPv6') })
    }
}

#region Discovery

$script:DiscoveryUdpProtocols = [ordered]@{
    MDNS  = @{ Port = 5353; IPv4 = '224.0.0.251'; IPv6 = 'ff02::fb'; Probe = $true }
    SSDP  = @{ Port = 1900; IPv4 = '239.255.255.250'; IPv6 = 'ff02::c'; Probe = $true }
    WSD   = @{ Port = 3702; IPv4 = '239.255.255.250'; IPv6 = 'ff02::c'; Probe = $true }
    MNDP  = @{ Port = 5678; IPv4 = $true; IPv6 = 'ff02::1'; Probe = $true }
    UBNT  = @{ Port = 10001; IPv4 = '233.89.188.1'; Probe = $true }
    LLMNR = @{ Port = 5355; IPv4 = '224.0.0.252'; IPv6 = 'ff02::1:3' }
    NBNS  = @{ Port = 137; IPv4 = $true }
    HSRP  = @{ Port = 1985; IPv4 = @('224.0.0.2','224.0.0.102'); IPv6 = 'ff02::66'; IPv6Port = 2029 }
    GLBP  = @{ Port = 3222; IPv4 = '224.0.0.102'; IPv6 = 'ff02::66' }
    BACNET = @{ Port = 47808; IPv4 = $true; Probe = $true; Broadcast = $true; SamePort = $true }
    ENIP  = @{ Port = 44818; IPv4 = $true; Probe = $true; Broadcast = $true }
    GVCP  = @{ Port = 3956; IPv4 = $true; Probe = $true; Broadcast = $true }
    ADP   = @{ Port = 8200; IPv4 = '239.0.82.11' }
    ARTNET = @{ Port = 6454; IPv4 = $true; Probe = $true; Broadcast = $true; SamePort = $true }
    SACN  = @{ Port = 5568; IPv4 = '239.255.250.214'; IPv6 = 'ff18::8300:fad6' }
    SAP   = @{ Port = 9875; IPv4 = @('224.2.127.254','239.255.255.255'); IPv6 = @('ff02::2:7ffe','ff0e::2:7ffe') }
    PTP   = @{ Port = 320; IPv4 = '224.0.1.129'; IPv6 = @('ff02::181','ff0e::181') }
    BLUOS = @{ Port = 11430; IPv4 = $true; Probe = $true; Broadcast = $true }
    ROON  = @{ Port = 9003; IPv4 = '239.255.90.90'; Probe = $true; Broadcast = $true }
    STEAM = @{ Port = 27036; IPv4 = $true }
    COAP  = @{ Port = 5683; IPv4 = '224.0.1.187'; IPv6 = 'ff02::fd' }
    KASA  = @{ Port = 9999; AdditionalPort = 20002; IPv4 = $true; Probe = $true; Broadcast = $true }
    RTPS  = @{ Port = 7400; IPv4 = '239.255.0.1' }
    SOMEIP = @{ Port = 30490; IPv4 = '224.244.224.245' }
    DOIP  = @{ Port = 13400; IPv4 = $true; IPv6 = 'ff02::1'; Probe = $true; Broadcast = $true }
    SLP   = @{ Port = 427; IPv4 = '239.255.255.253'; Probe = $true }
    ALLJOYN = @{ Port = 9956; IPv4 = '224.0.0.113'; IPv6 = 'ff02::13a' }
}

$script:DiscoveryCaptureProtocols = @('CDP','LLDP','ARP','NDP','DHCPV4','DHCPV6','VRRP','CARP',
    'STP','LACP','UDLD','PIM','EIGRP','ISIS','PPPOE','DCP','IEEE1905','MERAKI','EDP','FDP','SONMP','LLTD')

$script:DiscoverySignatureSchema = 1
$script:DiscoverySignatureName = "discovery-signatures.v$($script:DiscoverySignatureSchema).json"
$script:DiscoverySignatureUri = "https://raw.githubusercontent.com/stevenservo-hub/Network_Tools/main/data/$($script:DiscoverySignatureName)"

function ConvertFrom-DiscoverySignatureCatalog {
    param ([string]$Json)

    if ([string]::IsNullOrWhiteSpace($Json) -or $Json.Length -gt 131072) { return }
    try { $data = ConvertFrom-Json -InputObject $Json -AsHashtable -Depth 8 -ErrorAction Stop } catch { return }
    if ($data -isnot [Collections.IDictionary] -or
        ($data.schemaVersion -isnot [int] -and $data.schemaVersion -isnot [long]) -or
        $data.schemaVersion -ne $script:DiscoverySignatureSchema) { return }
    $date = [datetime]::MinValue
    if ($data.updated -isnot [string] -or ![datetime]::TryParseExact($data.updated, 'yyyy-MM-dd',
            [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$date)) { return }
    if ($data.services -isnot [array] -or $data.services.Count -gt 256 -or
        $data.rules -isnot [array] -or $data.rules.Count -gt 256) { return }
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($service in $data.services) {
        if ($service -isnot [Collections.IDictionary] -or $service.type -isnot [string] -or
            $service.type -cnotmatch '^_[a-z0-9-]{1,63}\._(?:tcp|udp)\.local\.$' -or
            $service.label -isnot [string] -or $service.label -notmatch '^[^\p{C}]{1,80}$' -or
            !$seen.Add($service.type)) { return }
    }
    foreach ($rule in $data.rules) {
        if ($rule -isnot [Collections.IDictionary] -or $rule.label -isnot [string] -or
            $rule.label -notmatch '^[^\p{C}]{1,80}$' -or $rule.kind -isnot [string] -or
            $rule.kind -notmatch '^[^\p{C}]{1,80}$' -or $rule.all -isnot [array] -or $rule.all.Count -lt 1 -or
            $rule.all.Count -gt 6) { return }
        foreach ($condition in $rule.all) {
            if ($condition -isnot [Collections.IDictionary] -or
                $condition.field -cnotin 'hostname','hostnameMacPrefix','mdnsService','ssdpType','mndpPlatform','airplayManufacturer','airplayModel','castModel' -or
                $condition.value -isnot [string] -or $condition.value -notmatch '^[^\p{C}]{1,120}$' -or
                $condition.match -cnotin 'exact','prefix' -or
                ($condition.match -ceq 'prefix' -and ($condition.field -cne 'hostname' -or $condition.value -cnotmatch '^[a-z0-9]{3,20}-?$'))) { return }
        }
    }
    $data
}

function Read-DiscoverySignatureCatalog {
    param ([string]$Path)

    try { ConvertFrom-DiscoverySignatureCatalog ([IO.File]::ReadAllText($Path)) } catch { }
}

function Get-DiscoverySignatureCatalog {
    $path = Get-NetworkToolsCachePath $script:DiscoverySignatureName
    $bundled = Read-DiscoverySignatureCatalog (Join-Path $script:NetworkToolsRoot "data/$($script:DiscoverySignatureName)")
    $cached = Read-DiscoverySignatureCatalog $path
    $catalog = if ($cached -and (!$bundled -or $cached.updated -cge $bundled.updated)) { $cached } else { $bundled }
    if (!(Test-DnsTxtProviderAutoUpdateDisabled)) {
        $now = [datetime]::UtcNow
        $freshness = if ($cached) { [IO.File]::GetLastWriteTimeUtc($path) }
            elseif ($bundled) { [datetime]$bundled.updated } else { [datetime]::MinValue }
        if ($now - $freshness -ge (Get-DnsTxtProviderTtl) -and
            $now - [IO.File]::GetLastWriteTimeUtc("$path.attempt") -ge [timespan]::FromHours(1)) {
            try {
                Save-NetworkToolsUserFile "$path.attempt" ($now.ToString('o'))
                $json = Invoke-DnsTxtProviderFetch -Uri $script:DiscoverySignatureUri
                $download = ConvertFrom-DiscoverySignatureCatalog $json
                if ($download -and (!$catalog -or $download.updated -cge $catalog.updated)) {
                    Save-NetworkToolsUserFile $path $json
                    $catalog = $download
                }
            } catch { Write-Verbose "Discovery signature refresh skipped. $($_.Exception.Message)" }
        }
    }
    if ($catalog) { return $catalog }
    @{ schemaVersion = $script:DiscoverySignatureSchema; services = @(); rules = @() }
}

function Get-NpcapAccess {
    param ([bool]$Elevated)

    if (!$IsWindows) { return @{ available = $false; reason = 'Npcap is available on Windows.' } }
    $system = [Environment]::SystemDirectory
    if (!$system -or !(Test-Path -LiteralPath ([IO.Path]::Combine($system, 'Npcap', 'wpcap.dll')) -PathType Leaf -ErrorAction SilentlyContinue)) {
        return @{ available = $false; install = $true
            reason = 'The Npcap capture library is missing. Install or repair Npcap for Ethernet framing.' }
    }
    $driver = Get-Service -Name npcap -ErrorAction SilentlyContinue
    if (!$driver) {
        return @{ available = $false; install = $true
            reason = 'The Npcap driver service is missing. Install or repair Npcap.' }
    }
    if ($driver.Status -ne 'Running') {
        return @{ available = $false; reason = 'The Npcap driver service is stopped. Start the Npcap service or repair Npcap.' }
    }
    if (!$Elevated) {
        $key = 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\npcap'
        try {
            $adminOnly = [Microsoft.Win32.Registry]::GetValue("$key\Parameters", 'AdminOnly', $null)
            if ($null -eq $adminOnly) { $adminOnly = [Microsoft.Win32.Registry]::GetValue($key, 'AdminOnly', 0) }
        } catch [UnauthorizedAccessException], [Security.SecurityException] { $adminOnly = $true }
        if ($adminOnly) {
            return @{ available = $false; requiresElevation = $true
                reason = 'This Npcap installation requires administrator network access.' }
        }
    }
    @{ available = $true }
}

function New-DiscoveryEthernetLink {
    param ($Adapter, [string]$Namespace, [string[]]$OspfFamilies)

    if ($IsWindows) {
        $linkType = "$Namespace.PcapLink" -as [type]
        if (!$linkType::IsAvailable) { throw 'Install Npcap to use this Ethernet capture fallback.' }
        $wire = "$Namespace.DiscoveryWire" -as [type]
        $filter = $wire::EthernetCaptureFilter([bool]$OspfFamilies)
        return $linkType::new(('\Device\NPF_' + $Adapter.Id), $Adapter.Name, $null, $filter)
    }
    if (!(Test-DhcpPacketPrivileges)) { throw 'Ethernet capture on Linux requires CAP_NET_RAW.' }
    $modeType = "$Namespace.EthernetCapture" -as [type]
    $linkType = "$Namespace.LinuxPacketLink" -as [type]
    $linkType::new($Adapter.Name, $modeType::Discovery)
}

function New-DiscoveryMacCapture {
    param ($Adapter, [string]$Namespace, [int[]]$Ports)

    if (!$Ports.Count) { return }
    if ($IsWindows) {
        $linkType = "$Namespace.PcapLink" -as [type]
        if ($linkType::IsAvailable) {
            $filter = ($Ports | ForEach-Object { "udp port $_" }) -join ' or '
            return $linkType::new(('\Device\NPF_' + $Adapter.Id), $Adapter.Name, $null, $filter)
        }
    } elseif ($IsLinux -and (Test-DhcpPacketPrivileges)) {
        $linkType = "$Namespace.LinuxPacketLink" -as [type]
        $modeType = "$Namespace.EthernetCapture" -as [type]
        $linkType::new($Adapter.Name, $modeType::DiscoveryUdp, $Ports)
    }
}

function Get-DiscoveryMacVendor {
    param ([string]$Mac, [hashtable]$Memo)

    if ($Mac -notmatch '^(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}$' -or
        ([Convert]::ToInt32($Mac.Substring(0,2),16) -band 3) -or $Mac -eq '00:00:00:00:00:00') { return }
    if (!$Memo.ContainsKey($Mac) -and $Memo.Count -lt 2048) {
        try {
            $resolved = Resolve-MacVendor -MacAddress $Mac -ErrorAction Stop
            $Memo[$Mac] = if ($resolved.Source -eq 'FileMap') { $resolved.Vendor }
        } catch {
            $Memo[$Mac] = $null
        }
    }
    $Memo[$Mac]
}

function ConvertTo-DiscoveryObservation {
    param ($Message, [string]$InterfaceName, $Datagram, [string]$CachedMac, [string]$FrameMac, [hashtable]$VendorMemo, $LocalAdapter,
        [string]$VlanTags, [switch]$AmbiguousFrame)

    if ($VlanTags) { $Message.Details['VlanTags'] = $VlanTags }
    if ($AmbiguousFrame) { $Message.Details['VlanScopeAmbiguous'] = 'true' }
    $sourceAddress = if ($Datagram) { $Datagram.Source.Address } else { $Message.SourceAddress }
    $source = if ($sourceAddress) { $sourceAddress.ToString() } else { $Message.SourceMac }
    $isLocal = if ($LocalAdapter -and $Datagram) {
        !$AmbiguousFrame -and $LocalAdapter.Addresses.Contains(($source -replace '%\d+$','')) -and
            (!$FrameMac -or $FrameMac -eq $LocalAdapter.Mac)
    } elseif ($LocalAdapter.Mac -and $Message.SourceMac) {
        $Message.SourceMac -eq $LocalAdapter.Mac
    } else { $false }
    $sourceMac = if ($Message.SourceMac) { $Message.SourceMac } elseif ($FrameMac) { $FrameMac }
        elseif ($isLocal -and $LocalAdapter.Mac) { $LocalAdapter.Mac } elseif ($CachedMac) { $CachedMac }
    $origin = if ($Message.SourceMac) { if ($Datagram) { 'Advertisement' } else { 'Frame' } }
        elseif ($FrameMac) { 'Frame' } elseif ($isLocal -and $LocalAdapter.Mac) { 'LocalAdapter' }
        elseif ($CachedMac) { 'NeighborCache' }
    [pscustomobject]@{
        PSTypeName = 'NetworkTools.DiscoveryObservation'
        Time = [datetime]::UtcNow
        InterfaceName = $InterfaceName
        Protocol = $Message.Protocol
        Source = $source
        SourcePort = if ($Datagram -and $Message.Protocol -ne 'OSPF') { $Datagram.Source.Port } else { $Message.SourcePort }
        Destination = if ($Datagram) { $Datagram.Destination.ToString() }
            elseif ($Message.DestinationAddress) { $Message.DestinationAddress.ToString() } else { $Message.Details['DestinationMac'] }
        SourceMac = $sourceMac
        SourceMacOrigin = $origin
        SourceMacOnLink = $origin -eq 'Frame' -and !$AmbiguousFrame -and $null -ne $sourceAddress -and
            (Test-DiscoveryOnLinkSource $sourceAddress $LocalAdapter.UnicastAddresses)
        FrameSourceMac = if ($FrameMac -and $FrameMac -ne $sourceMac) { $FrameMac }
        IsLocal = $isLocal
        ClaimId = if ($Message.ClaimId) {
            $scope = @($Message.Protocol, $Message.Details['VlanTags'], $Message.ClaimId) -join [char]0
            $hash = [Security.Cryptography.SHA256]::Create()
            try { [Convert]::ToBase64String($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($scope))) }
            finally { $hash.Dispose() }
        }
        IdentityMac = $Message.IdentityMac
        IdentityAddresses = $Message.IdentityAddresses
        MacVendor = if ($null -ne $VendorMemo -and $sourceMac) { Get-DiscoveryMacVendor $sourceMac $VendorMemo }
        Name = $Message.Name
        PortId = $Message.PortId
        TtlSeconds = $Message.TtlSeconds
        Summary = $Message.Summary
        Details = $Message.Details
    }
}

function Read-DiscoveryDatagram {
    param ([string]$Protocol, $Datagram, [type]$Wire, [type]$Dns)

    switch ($Protocol) {
        OSPF { return $Wire::ReadOspfHello($Datagram.Bytes, $Datagram.Source.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetworkV6) }
        SSDP { return $Wire::ReadSsdp($Datagram.Bytes) }
        WSD { return $Wire::ReadWsd($Datagram.Bytes) }
        MNDP { return $Wire::ReadVendorUdp('MNDP', $Datagram.Bytes) }
        UBNT { return $Wire::ReadVendorUdp('UBNT', $Datagram.Bytes) }
    }
    if ($Protocol -notin 'MDNS','LLMNR','NBNS') {
        return $Wire::ReadService($Protocol, $Datagram.Bytes, $Datagram.Source.Port)
    }
    try {
        $records = if ($Protocol -eq 'NBNS') { $Dns::DecodeDiscoveryNbns($Datagram.Bytes) }
            else { $Dns::DecodeDiscoveryDns($Datagram.Bytes) }
    } catch [System.IO.InvalidDataException] { return }
    if (!$records) { return }
    $message = if ($Datagram.Bytes[2] -band 0x80) { 'Response' } else { 'Query' }
    [pscustomobject]@{
        Protocol = $Protocol
        Name = $null
        SourceMac = $null
        PortId = $null
        TtlSeconds = $null
        Summary = $message + ': ' + @($records)[0]
        Details = @{ Records = @($records) }
    }
}

function Get-DiscoverySsdpLocation {
    param ([string]$Location, [ipaddress]$Source, $LocalAddresses)

    $uri = $null
    if ($Source.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or [ipaddress]::IsLoopback($Source) -or
        ![uri]::TryCreate($Location, [UriKind]::Absolute, [ref]$uri) -or $uri.Scheme -ne 'http' -or
        $uri.UserInfo -or $uri.Host -cne $Source.ToString()) { return }
    foreach ($local in $LocalAddresses) {
        if (Test-DiscoveryOnLinkIpv4 $Source $local) { return $uri }
    }
}

function Test-DiscoveryOnLinkIpv4 {
    param ([ipaddress]$Source, $Local)

    $bytes = $Source.GetAddressBytes()
    if ($bytes.Length -ne 4 -or !$bytes[0] -or $bytes[0] -ge 224) { return $false }
    $remote = [BitConverter]::ToUInt32($bytes)
    $mask = [BitConverter]::ToUInt32($Local.IPv4Mask.GetAddressBytes())
    $network = [BitConverter]::ToUInt32($Local.Address.GetAddressBytes()) -band $mask
    ($remote -band $mask) -eq $network -and
        ((Get-NetworkAddressPrefixLength $Local) -ge 31 -or ($remote -ne $network -and $Source -ne (Get-DiscoveryBroadcast $Local)))
}

function Test-DiscoveryOnLinkSource {
    param ([ipaddress]$Source, $UnicastAddresses)

    if ($Source.IsIPv6LinkLocal) { return $true }
    if ($Source.IsIPv6Multicast -or $Source.Equals([ipaddress]::IPv6Any) -or [ipaddress]::IsLoopback($Source)) { return $false }

    $bytes = $Source.GetAddressBytes()
    foreach ($local in $UnicastAddresses) {
        if ($local.Address.AddressFamily -ne $Source.AddressFamily) { continue }
        $bits = [int](Get-NetworkAddressPrefixLength $local)
        if ($bits -le 0) { continue }
        if ($bytes.Length -eq 4) {
            if (Test-DiscoveryOnLinkIpv4 $Source $local) { return $true }
            continue
        }
        $localBytes = $local.Address.GetAddressBytes()
        for ($i = 0; $bits -gt 0; $i++) {
            $mask = 0xff -shl [Math]::Max(0, 8 - $bits)
            if ((($bytes[$i] -bxor $localBytes[$i]) -band $mask) -ne 0) { break }
            $bits -= 8
        }
        if ($bits -le 0) { return $true }
    }
    return $false
}

function ConvertFrom-DiscoverySsdpDescription {
    param ([string]$Text)

    $settings = [Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $settings.MaxCharactersInDocument = 65536
    $textReader = [IO.StringReader]::new($Text)
    $reader = [Xml.XmlReader]::Create($textReader, $settings)
    try {
        $document = [Xml.XmlDocument]::new()
        $document.XmlResolver = $null
        $document.Load($reader)
        $namespaces = [Xml.XmlNamespaceManager]::new($document.NameTable)
        $namespaces.AddNamespace('upnp', 'urn:schemas-upnp-org:device-1-0')
        $device = $document.SelectSingleNode('/upnp:root/upnp:device', $namespaces)
        if (!$device) { return }
        $fields = @{}
        foreach ($name in 'DeviceType','Manufacturer','ModelName') {
            $element = $device.SelectSingleNode("upnp:$($name.Substring(0,1).ToLowerInvariant())$($name.Substring(1))", $namespaces)
            $value = if ($element) { $element.InnerText.Trim() }
            if ($value -and $value.Length -le 160 -and $value -notmatch '\p{Cc}') { $fields[$name] = $value }
        }
        if ($fields.DeviceType) { $fields }
    } finally { $reader.Dispose(); $textReader.Dispose() }
}

function Get-DiscoveryBroadcast {
    param ($Local)

    if ((Get-NetworkAddressPrefixLength $Local) -ge 31) { return [ipaddress]::Broadcast }
    $octets = $Local.Address.GetAddressBytes()
    $mask = $Local.IPv4Mask.GetAddressBytes()
    for ($i = 0; $i -lt 4; $i++) { $octets[$i] = $octets[$i] -bor (255 -bxor $mask[$i]) }
    [ipaddress]::new($octets)
}

function New-DiscoveryProbeTransport {
    param ([string]$Protocol, $Definition, $Family, $Properties, [type]$SocketType, [int]$Port = $Definition.Port, $PortLease)

    $v6 = $Family.Family -eq [Net.Sockets.AddressFamily]::InterNetworkV6
    $local = $Properties.UnicastAddresses | Where-Object {
        $_.Address.AddressFamily -eq $Family.Family -and (!$v6 -or $_.Address.IsIPv6LinkLocal)
    } | Select-Object -First 1
    if (!$local) { return }
    $source = $local.Address
    $destinations = @(
        foreach ($group in @($Definition[$Family.Key]).Where({ $_ -is [string] })) {
            $target = [ipaddress]$group
            if ($v6) { $target.ScopeId = $Family.Index }
            [Net.IPEndPoint]::new($target, $Port)
        }
        if (!$v6 -and (Get-NetworkAddressPrefixLength $local) -lt 31 -and ($Protocol -in 'MNDP','UBNT' -or $Definition.Broadcast)) {
            [Net.IPEndPoint]::new((Get-DiscoveryBroadcast $local), $Port)
        }
    )
    if (!$destinations.Count) { return }
    if ($v6 -and !$source.ScopeId) { $source = [ipaddress]::new($source.GetAddressBytes(), $Family.Index) }
    $sourcePort = if ($Protocol -eq 'MNDP' -or $Definition.SamePort) { $Port } else { 0 }
    $preBound = $null
    if (Test-NetworkToolsProtectedPort $sourcePort) {
        if (!$PortLease) { throw "Network access is required to use UDP port $sourcePort." }
        $preBound = $PortLease.OpenLinuxSocket([Net.IPEndPoint]::new($source, $sourcePort), $false, 'ReuseAddress,PacketInformation', 0)
    }
    $socket = $SocketType::new($Family.Family, $sourcePort, $null, $Family.Index, $source, $preBound)
    @{ Socket = $socket; Protocol = $Protocol; Targets = $destinations; Source = $source; Protected = $null -ne $preBound }
}

function New-DiscoveryProbePayload {
    param ([string]$Protocol, [Net.IPEndPoint]$Destination, [type]$Dns, [string]$BrowseName = '_services._dns-sd._udp.local.')

    switch ($Protocol) {
        MNDP { return ,([byte[]]::new(4)) }
        UBNT {
            ,([byte[]](1,0,0,0))
            ,([byte[]](2,8,0,0))
        }
        BACNET { return ,([byte[]](0x81,0x0b,0,8,1,0,0x10,8)) }
        ENIP {
            $request = [byte[]]::new(24)
            $request[0] = 0x63
            return ,$request
        }
        GVCP { return ,([byte[]](0x42,0x11,0,2,0,0,0xff,0xff)) }
        ARTNET {
            $id = [Text.Encoding]::ASCII.GetBytes("Art-Net`0")
            return ,([byte[]]($id + @(0,0x20,0,14,0,0)))
        }
        BLUOS { return ,([byte[]](6,0x4c,0x53,0x44,0x50,1,5,0x52,1,0xff,0xff)) }
        ROON {
            $packet = [Collections.Generic.List[byte]]::new()
            $packet.AddRange([Text.Encoding]::ASCII.GetBytes("SOOD`u{2}Q"))
            foreach ($field in @(
                @{ Name = 'query_service_id'; Value = '00720724-5143-4a9b-abac-0e50cba674bb' }
                @{ Name = '_tid'; Value = [guid]::NewGuid().ToString() }
            )) {
                $packet.Add([byte]$field.Name.Length)
                $packet.AddRange([Text.Encoding]::ASCII.GetBytes($field.Name))
                $packet.Add(0)
                $packet.Add([byte]$field.Value.Length)
                $packet.AddRange([Text.Encoding]::ASCII.GetBytes($field.Value))
            }
            return ,($packet.ToArray())
        }
        KASA {
            if ($Destination.Port -eq 20002) { return ,([byte[]](2,0,0,1,0,0,0,0,0,0,0,0,0x46,0x3c,0xb5,0xd3)) }
            $request = [Text.Encoding]::ASCII.GetBytes('{"system":{"get_sysinfo":{}}}')
            $key = 171
            for ($i = 0; $i -lt $request.Length; $i++) {
                $key = $request[$i] -bxor $key
                $request[$i] = $key
            }
            return ,$request
        }
        DOIP { return ,([byte[]](255,0,0,1,0,0,0,0)) }
        SLP {
            foreach ($query in @(
                @{ Type = 'service:directory-agent'; Scope = '' }
                @{ Type = 'service:printer'; Scope = 'DEFAULT' }
            )) {
                $service = [Text.Encoding]::ASCII.GetBytes($query.Type)
                $scope = [Text.Encoding]::ASCII.GetBytes($query.Scope)
                $length = 16 + 10 + $service.Length + $scope.Length
                $xid = Get-Random -Minimum 1 -Maximum 65536
                $header = [byte[]](2,1,0,0,$length,0x20,0,0,0,0,($xid -shr 8),($xid -band 255),0,2,0x65,0x6e)
                ,([byte[]]($header + @(0,0,0,$service.Length) + $service + @(0,$scope.Length) + $scope + @(0,0,0,0)))
            }
        }
        MDNS { return ,($Dns::BuildDiscoveryDnsQuery($BrowseName)) }
        SSDP {
            $hostHeader = if ($Destination.AddressFamily -eq 'InterNetworkV6') {
                $bytes = $Destination.Address.GetAddressBytes()
                "[$([ipaddress]::new($bytes))]:$($Destination.Port)"
            } else { $Destination.ToString() }
            foreach ($type in 'ssdp:all','roku:ecp') {
                $search = @('M-SEARCH * HTTP/1.1', "HOST: $hostHeader", 'MAN: "ssdp:discover"', 'MX: 2', "ST: $type", '', '')
                ,([Text.Encoding]::ASCII.GetBytes($search -join "`r`n"))
            }
        }
        WSD {
            foreach ($revision in @(
                @{ Addressing = 'http://schemas.xmlsoap.org/ws/2004/08/addressing'
                   Discovery = 'http://schemas.xmlsoap.org/ws/2005/04/discovery'
                   Destination = 'urn:schemas-xmlsoap-org:ws:2005:04:discovery' }
                @{ Addressing = 'http://schemas.xmlsoap.org/ws/2004/08/addressing'
                   Discovery = 'http://schemas.xmlsoap.org/ws/2005/04/discovery'
                   Destination = 'urn:schemas-xmlsoap-org:ws:2005:04:discovery'
                   Type = '<d:Types xmlns:pub="http://schemas.microsoft.com/windows/pub/2005/07">pub:Computer</d:Types>' }
                @{ Addressing = 'http://www.w3.org/2005/08/addressing'
                   Discovery = 'http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01'
                   Destination = 'urn:docs-oasis-open-org:ws-dd:ns:discovery:2009:01' }
            )) {
                $id = [guid]::NewGuid()
                $xml = @"
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="$($revision.Addressing)" xmlns:d="$($revision.Discovery)">
  <s:Header><a:Action>$($revision.Discovery)/Probe</a:Action><a:MessageID>urn:uuid:$id</a:MessageID><a:To>$($revision.Destination)</a:To></s:Header>
  <s:Body><d:Probe>$($revision.Type)</d:Probe></s:Body>
</s:Envelope>
"@
                ,([Text.Encoding]::UTF8.GetBytes($xml))
            }
        }
    }
}

function Send-DiscoveryProbeRound {
    param ($Transports, [type]$Dns, [string]$BrowseName = '_services._dns-sd._udp.local.')

    foreach ($probeTransport in $Transports) {
        foreach ($target in $probeTransport.Targets) {
            foreach ($packet in @(New-DiscoveryProbePayload $probeTransport.Protocol $target $Dns $BrowseName)) {
                try { $probeTransport.Socket.SendProbe($packet, $target) }
                catch {
                    if (!$probeTransport.SendWarning) {
                        Write-Warning "$($probeTransport.Protocol) probe to $target failed. $($_.Exception.GetBaseException().Message)"
                        $probeTransport.SendWarning = $true
                    }
                }
            }
        }
    }
}

function Get-DiscoveryUdpPorts {
    param ($Definition, [string]$Family)

    if ($Family -eq 'IPv6' -and $Definition.IPv6Port) { $Definition.IPv6Port } else { $Definition.Port }
    if ($Definition.AdditionalPort) { $Definition.AdditionalPort }
}

function Get-DiscoveryAddressFamilies {
    param ($Adapter, $Properties)

    if ($Adapter.Supports([Net.NetworkInformation.NetworkInterfaceComponent]::IPv4)) {
        @{ Key = 'IPv4'; Family = [Net.Sockets.AddressFamily]::InterNetwork; Index = $Properties.GetIPv4Properties().Index }
    }
    if ($Adapter.Supports([Net.NetworkInformation.NetworkInterfaceComponent]::IPv6)) {
        @{ Key = 'IPv6'; Family = [Net.Sockets.AddressFamily]::InterNetworkV6; Index = $Properties.GetIPv6Properties().Index }
    }
}

function Get-DiscoveryListenerUdpPorts {
    param ($Adapter, $Properties)

    $families = @(Get-DiscoveryAddressFamilies $Adapter $Properties | Where-Object Index)
    $portsByProtocol = @{}
    foreach ($protocol in $script:DiscoveryUdpProtocols.GetEnumerator()) {
        $definition = $protocol.Value
        $ports = @(foreach ($family in $families.Where({ $definition[$_.Key] })) {
            Get-DiscoveryUdpPorts $definition $family.Key
        })
        if ($ports.Count) { $portsByProtocol[$protocol.Key] = $ports }
    }
    $portsByProtocol
}

function Invoke-DiscoveryListener {
    <#
    .SYNOPSIS
    Watches device and service discovery on a local adapter.
    .DESCRIPTION
    Streams device, service, and topology observations on the selected adapter. UDP uses built-in sockets.
    Ethernet capture uses CAP_NET_RAW on Linux and Packet Monitor in an administrator session on Windows.
    Packet Monitor can also match UDP datagrams to their Ethernet source MACs.
    Passive OSPF uses native raw IP sockets with Ethernet capture as a fallback.
    .PARAMETER InterfaceName
    Local adapter name or ID. Automatically selects a single active adapter or one with an IPv4 gateway.
    .PARAMETER Protocol
    Select one or more protocols. Use Tab to list the protocol names. Defaults to all available protocols.
    .PARAMETER DurationSeconds
    Optional run time limit in seconds. Zero runs until Ctrl+C or Stop in the web UI.
    .PARAMETER Probe
    Send supported conventional discovery queries for the available protocols on the selected adapter.
    Automatic and explicit selections both use this setting. Use -Probe:$false for passive listening.
    .PARAMETER ProbeIntervalSeconds
    Time between probe rounds. Defaults to 60 seconds.
    .PARAMETER UseNpcap
    Allow an installed Npcap driver to capture Ethernet discovery and UDP source MACs when
    Packet Monitor is unavailable or cannot open on Windows.
    Npcap may require a license. Check the terms for your use at https://npcap.com/oem/.
    .EXAMPLE
    Invoke-DiscoveryListener -InterfaceName Ethernet -Protocol CDP,LLDP,MDNS
    #>
    [CmdletBinding()]
    param (
        [string]$InterfaceName,
        [ValidateNotNullOrEmpty()][ValidateSet('CDP','LLDP','MDNS','SSDP','WSD','MNDP','UBNT','LLMNR','NBNS','OSPF',
            'ARP','NDP','DHCPV4','DHCPV6','HSRP','VRRP','GLBP','CARP','STP','LACP','UDLD','PIM','EIGRP','ISIS','PPPOE',
            'DCP','IEEE1905','MERAKI','EDP','FDP','SONMP','LLTD','BACNET','ENIP','GVCP','ADP','ARTNET','SACN','SAP',
            'PTP','BLUOS','ROON','STEAM','COAP','KASA','RTPS','SOMEIP','DOIP','SLP','ALLJOYN')]
        [string[]]$Protocol = @($script:DiscoveryCaptureProtocols) + @($script:DiscoveryUdpProtocols.Keys) + @('OSPF'),
        [ValidateRange(0,86400)][int]$DurationSeconds = 0,
        [bool]$Probe = $true,
        [ValidateRange(10,3600)][int]$ProbeIntervalSeconds = 60,
        [switch]$UseNpcap,
        [Parameter(DontShow)]$ElevationGrant,
        [Parameter(DontShow)][switch]$NoElevationPrompt,
        [Parameter(DontShow)][Threading.CancellationToken]$StopToken
    )

    $pipelineStopToken = Get-NetworkToolsPipelineStopToken $PSCmdlet
    $adapter = Get-DhcpAdapter $InterfaceName
    $properties = $families = $null
    $namespace = Initialize-DhcpClient
    $wire = "$namespace.DiscoveryWire" -as [type]
    $udpType = "$namespace.DiscoveryDatagramSocket" -as [type]
    $automatic = !$PSBoundParameters.ContainsKey('Protocol')
    $selectedProtocols = $Protocol
    $raw = Test-DhcpPacketPrivileges
    $pktmonType = "$namespace.PktmonDiscoveryLink" -as [type]
    $pktmonAvailable = $IsWindows -and $pktmonType::IsAvailable
    $npcap = if ($UseNpcap) { Get-NpcapAccess $raw }
    if (($IsWindows -or $IsLinux) -and !$NoElevationPrompt -and !$ElevationGrant) {
        $packetApproval = !$raw -and !$npcap.available -and ($IsLinux -or $pktmonAvailable -or $npcap.requiresElevation)
        $ordinaryProtocol = $false
        $protectedPacket = $false
        $protectedPort = $false
        foreach ($name in $selectedProtocols) {
            if ($name -in $script:DiscoveryCaptureProtocols -or $name -eq 'OSPF') {
                if ($packetApproval) { $protectedPacket = $true }
                else { $ordinaryProtocol = $true }
                continue
            }
            $definition = $script:DiscoveryUdpProtocols[$name]
            if (!$definition) { continue }
            if (!$IsLinux) { $ordinaryProtocol = $true; continue }
            if ($null -eq $families) {
                $properties = $adapter.GetIPProperties()
                $families = @(Get-DiscoveryAddressFamilies $adapter $properties)
            }
            $ports = @(foreach ($family in $families.Where({ $_.Index -and $definition[$_.Key] })) {
                Get-DiscoveryUdpPorts $definition $family.Key
            })
            $restricted = @($ports.Where({ Test-NetworkToolsProtectedPort $_ }))
            if ($restricted.Count) { $protectedPort = $true }
            if ($restricted.Count -lt $ports.Count -or ($name -eq 'PTP' -and $raw)) {
                $ordinaryProtocol = $true
            }
        }
        if (!$raw -or $protectedPort) {
            $ElevationGrant = Get-NetworkToolsTerminalGrant -Required:(!$automatic -and !$ordinaryProtocol -and ($protectedPacket -or $protectedPort))
        }
    }
    $relayed = $IsWindows -and !$raw -and $ElevationGrant -and $ElevationGrant.GetStatus().State -eq 'Active'
    $linuxRelay = $IsLinux -and !$raw -and $ElevationGrant -and $ElevationGrant.GetStatus().State -eq 'Active'
    $pktmon = $pktmonAvailable -and ($raw -or $relayed)
    if ($UseNpcap -and !$npcap.available -and !($relayed -and $npcap.requiresElevation)) { Write-Warning $npcap.reason }
    $captureAvailable = $pktmon -or $npcap.available -or ($relayed -and $npcap.requiresElevation) -or ($IsLinux -and $raw) -or $linuxRelay
    if (!$captureAvailable) {
        $unavailable = @($selectedProtocols | Where-Object { $_ -in $script:DiscoveryCaptureProtocols })
        if (!$automatic -and $unavailable.Count) {
            $action = if ($pktmonAvailable) { 'Run Start-NetworkToolsElevation for Packet Monitor, or pass -UseNpcap with an installed driver.' }
                elseif ($IsWindows) { 'Packet Monitor streaming is unavailable. Pass -UseNpcap with an installed driver.' }
                else { 'Run Start-NetworkToolsElevation for Ethernet capture.' }
            Write-Warning "Ethernet capture is unavailable for $($unavailable -join ', '). $action"
        }
        $selectedProtocols = @($selectedProtocols | Where-Object { $_ -notin $script:DiscoveryCaptureProtocols })
    }
    if ($automatic -and !$captureAvailable) { $selectedProtocols = @($selectedProtocols -ne 'OSPF') }
    if (!$selectedProtocols.Count) { return }
    $dns = if ('MDNS' -in $selectedProtocols -or 'LLMNR' -in $selectedProtocols -or 'NBNS' -in $selectedProtocols) { Initialize-DnsClient }
    if ($null -eq $families) {
        $properties = $adapter.GetIPProperties()
        $families = @(Get-DiscoveryAddressFamilies $adapter $properties)
    }
    $localAdapter = @{
        Mac = ($adapter.GetPhysicalAddress().GetAddressBytes() | ForEach-Object { $_.ToString('x2') }) -join ':'
        Addresses = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        UnicastAddresses = $properties.UnicastAddresses
    }
    foreach ($localAddress in $properties.UnicastAddresses) {
        [void]$localAdapter.Addresses.Add(($localAddress.Address.ToString() -replace '%\d+$',''))
    }
    $udp = [Collections.Generic.List[object]]::new()
    $probes = [Collections.Generic.List[object]]::new()
    $ethernet = $null
    $macCapture = $null
    $monitor = $null
    $monitorMac = $false
    $ouiMemo = @{}
    $frameSources = @{}
    $ssdpHttp = $null
    $ssdpPending = @{}
    $ssdpDescriptions = @{}
    $failures = [Collections.Generic.List[string]]::new()
    $ospfRawErrors = @{}
    $helperCaptures = [Collections.Generic.HashSet[object]]::new()
    $lease = $portLease = $null
    try {
        if ('OSPF' -in $selectedProtocols) {
            foreach ($family in $families.Where({ $_.Index })) {
                if (!($properties.UnicastAddresses | Where-Object { $_.Address.AddressFamily -eq $family.Family } | Select-Object -First 1)) { continue }
                try {
                    $udp.Add(@{ Protocol = 'OSPF'; Socket = $udpType::ListenOspf($family.Family, $family.Index) })
                } catch {
                    $ospfRawErrors[$family.Key] = $_.Exception.GetBaseException().Message
                }
            }
            if (!$udp.Count -and !$ospfRawErrors.Count) {
                $failures.Add("OSPF requires an IP address on '$($adapter.Name)'.")
            }
        }
        foreach ($name in ($selectedProtocols | Select-Object -Unique)) {
            $definition = $script:DiscoveryUdpProtocols[$name]
            if (!$definition) { continue }
            $opened = $false
            foreach ($family in $families) {
                if (!$definition[$family.Key] -or !$family.Index) { continue }
                $groups = [ipaddress[]]@($definition[$family.Key] | Where-Object { $_ -is [string] })
                foreach ($port in @(Get-DiscoveryUdpPorts $definition $family.Key)) {
                    try {
                        $preBound = $null
                        if (Test-NetworkToolsProtectedPort $port) {
                            if (!$ElevationGrant) { throw 'Start with network access to use this port.' }
                            if (!$portLease) { $portLease = $ElevationGrant.BeginRun($false) }
                            $address = if ($family.Key -eq 'IPv6') { [ipaddress]::IPv6Any } else { [ipaddress]::Any }
                            $preBound = $portLease.OpenLinuxSocket([Net.IPEndPoint]::new($address, $port), $false, 'ReuseAddress,PacketInformation', 0)
                        }
                        $socket = $udpType::ListenUdp($family.Family, $port, $groups, $family.Index, $preBound)
                        $udp.Add(@{ Protocol = $name.ToUpperInvariant(); Socket = $socket; Protected = $null -ne $preBound })
                        $opened = $true
                    } catch {
                        $failures.Add("$name $($family.Key) UDP ${port} is unavailable. $($_.Exception.GetBaseException().Message)")
                    }
                    if ($Probe -and $definition.Probe) {
                        try {
                            $transport = New-DiscoveryProbeTransport $name.ToUpperInvariant() $definition $family $properties $udpType $port $portLease
                            if ($transport) { $probes.Add($transport); $udp.Add($transport) }
                        } catch {
                            $failures.Add("$name $($family.Key) probes are unavailable. $($_.Exception.GetBaseException().Message)")
                        }
                    }
                }
            }
            if (!$opened -and !$families.Where({ $_.Index -and $definition[$_.Key] }).Count) {
                $failures.Add("$name requires an IP interface on '$($adapter.Name)'.")
            }
        }
        if ($portLease -and !$udp.Where({ $_.Protected }, 'First').Count) {
            $portLease.Dispose()
            $portLease = $null
        }
        [int[]]$ports = @($udp | Where-Object Protocol -ne OSPF | ForEach-Object { $_.Socket.LocalPort } | Sort-Object -Unique)
        $ospfFallback = if ($captureAvailable) { @($ospfRawErrors.Keys) }
        $captureRequested = @($selectedProtocols | Where-Object { $_ -in $script:DiscoveryCaptureProtocols })
        $topology = $captureAvailable -and ($captureRequested.Count -or 'PTP' -in $selectedProtocols)
        $linkRequested = $topology -or $ospfFallback
        $captureErrors = @()
        if ($pktmon -and ($linkRequested -or $ports.Count)) {
            try {
                $monitor = if ($relayed) {
                    if (!$lease) { $lease = $ElevationGrant.BeginRun($false) }
                    $lease.OpenDiscovery($adapter, $false, $topology, [bool]$ospfFallback, $ports)
                } else {
                    $pktmonType::new($adapter.Id, $adapter.Description, $adapter.GetPhysicalAddress().GetAddressBytes(),
                        $topology, [bool]$ospfFallback, $ports)
                }
                if ($relayed -and $monitor) { [void]$helperCaptures.Add($monitor) }
                $monitorMac = $ports.Count -gt 0
                if ($linkRequested) { $ethernet = $monitor }
            } catch {
                $failure = $_.Exception.GetBaseException().Message
                $captureErrors += $failure
            }
        }
        if (!$monitor -and $ports.Count -and (!$IsWindows -or $npcap.available -or ($relayed -and $npcap.requiresElevation))) {
            try {
                $macCapture = if ($linuxRelay) {
                    if (!$lease) { $lease = $ElevationGrant.BeginRun($false) }
                    $lease.OpenLinuxDiscovery($adapter.Name, $ports)
                } elseif ($relayed -and $npcap.requiresElevation) {
                    if (!$lease) { $lease = $ElevationGrant.BeginRun($false) }
                    $lease.OpenDiscovery($adapter, $true, $false, $false, $ports)
                } else { New-DiscoveryMacCapture $adapter $namespace $ports }
                if ($macCapture -and ($linuxRelay -or ($relayed -and $npcap.requiresElevation))) {
                    [void]$helperCaptures.Add($macCapture)
                }
            }
            catch { Write-Verbose "Frame source addresses are unavailable. $($_.Exception.GetBaseException().Message)" }
        }
        if ($linkRequested -and !$ethernet -and (!$IsWindows -or $npcap.available -or ($relayed -and $npcap.requiresElevation))) {
            try {
                $ethernet = if ($linuxRelay) {
                    if (!$lease) { $lease = $ElevationGrant.BeginRun($false) }
                    $lease.OpenLinuxDiscovery($adapter.Name, [int[]]@())
                } elseif ($relayed -and $npcap.requiresElevation) {
                    if (!$lease) { $lease = $ElevationGrant.BeginRun($false) }
                    $lease.OpenDiscovery($adapter, $true, $topology, [bool]$ospfFallback, [int[]]@())
                } else { New-DiscoveryEthernetLink $adapter $namespace -OspfFamilies $ospfFallback }
                if ($ethernet -and ($linuxRelay -or ($relayed -and $npcap.requiresElevation))) {
                    [void]$helperCaptures.Add($ethernet)
                }
            }
            catch { $captureErrors += $_.Exception.GetBaseException().Message }
        }
        if ($linkRequested -and !$ethernet) {
            $unavailable = $captureRequested + @(
                if ('PTP' -in $selectedProtocols) { 'PTP over Ethernet' }
                if ($ospfFallback) { 'OSPF Ethernet fallback' }
            )
            $failures.Add("Ethernet capture is unavailable for $($unavailable -join ', '). $($captureErrors -join ' ')")
        } else {
            foreach ($failure in $captureErrors) { Write-Verbose $failure }
        }
        foreach ($familyKey in $ospfRawErrors.Keys) {
            if (!$ethernet -or $familyKey -notin $ospfFallback) {
                $failures.Add("OSPF $familyKey raw capture is unavailable on '$($adapter.Name)'. $($ospfRawErrors[$familyKey])")
            }
        }
        if ($lease -and !$helperCaptures.Count) {
            $lease.Dispose()
            $lease = $null
        }
        foreach ($failure in $failures) { Write-Warning $failure }
        if (!$ethernet -and !$udp.Count) { return }
        if ($probes.Where({ $_.Protocol -eq 'SSDP' }).Count) {
            $ssdpLocal = @($properties.UnicastAddresses | Where-Object { $_.Address.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork })
            $ssdpHandler = [Net.Http.HttpClientHandler]::new()
            $ssdpHandler.AllowAutoRedirect = $false
            $ssdpHandler.UseProxy = $false
            $ssdpHandler.UseCookies = $false
            $ssdpHttp = [Net.Http.HttpClient]::new($ssdpHandler)
            $ssdpHttp.Timeout = [timespan]::FromSeconds(2)
            $ssdpHttp.MaxResponseContentBufferSize = 65536
        }
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $mdnsProbes = @($probes.Where({ $_.Protocol -eq 'MDNS' }))
        $localProbes = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($transport in $probes) { [void]$localProbes.Add("$($transport.Source)/$($transport.Socket.LocalPort)") }
        $types = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($service in '_airplay._tcp','_raop._tcp','_googlecast._tcp','_ipp._tcp','_ipps._tcp','_trel._udp','_roku-ecp._tcp',
            '_home-assistant._tcp','_smb._tcp','_workstation._tcp','_matter._tcp','_matterc._udp','_matterd._udp','_meshcop._udp',
            '_shelly._tcp','_esphomelib._tcp','_hap._tcp','_uscan._tcp','_uscans._tcp','_printer._tcp') {
            [void]$types.Add("$service.local.")
        }
        $browse = [Collections.Generic.Queue[string]]::new()
        $nextProbe = $nextBrowse = $nextArpRead = 0.0
        $nextFramePrune = 0.0
        $pendingUdp = [Collections.Generic.Queue[object]]::new()
        $arp = @{}
        while (($ethernet -or $udp.Count) -and !$StopToken.IsCancellationRequested -and !$pipelineStopToken.IsCancellationRequested -and
            (!$DurationSeconds -or $clock.Elapsed.TotalSeconds -lt $DurationSeconds)) {
            if ($portLease -and $portLease.StopRequested.IsCancellationRequested) {
                Write-Warning "Protected Discovery UDP listeners stopped. $($portLease.StopReason)"
                foreach ($entry in @($udp.Where({ $_.Protected }))) {
                    $entry.Socket.Dispose()
                    [void]$udp.Remove($entry)
                    [void]$probes.Remove($entry)
                }
                $portLease.Dispose()
                $portLease = $null
            }
            if ($lease -and $lease.StopRequested.IsCancellationRequested) {
                Write-Warning "Elevated Discovery captures stopped. $($lease.StopReason)"
                if ($helperCaptures.Contains($ethernet)) { $ethernet = $null }
                if ($helperCaptures.Contains($macCapture)) { $macCapture = $null }
                if ($helperCaptures.Contains($monitor)) {
                    $monitor = $null
                    $monitorMac = $false
                }
                $lease.Dispose()
                $lease = $null
                $helperCaptures.Clear()
                if (!$ethernet -and !$udp.Count) { break }
            }
            $elapsed = $clock.Elapsed.TotalSeconds
            foreach ($location in @($ssdpPending.Keys)) {
                $lookup = $ssdpPending[$location]
                if (!$lookup.Task.IsCompleted) { continue }
                $ssdpPending.Remove($location)
                try {
                    $description = ConvertFrom-DiscoverySsdpDescription ($lookup.Task.GetAwaiter().GetResult())
                    if (!$description) { continue }
                    $ssdpDescriptions[$location] = $description
                    $lookup.Result.Summary = 'Device description'
                    foreach ($field in $description.Keys) { $lookup.Result.Details[$field] = $description[$field] }
                    $lookup.Result
                } catch { Write-Verbose "SSDP description skipped. $($_.Exception.GetBaseException().Message)" }
            }
            if ($probes.Count -and $elapsed -ge $nextProbe) {
                Send-DiscoveryProbeRound $probes $dns
                $nextProbe = $elapsed + $ProbeIntervalSeconds
                $browse.Clear()
                if ($mdnsProbes.Count) { foreach ($service in $types) { $browse.Enqueue($service) } }
                $nextBrowse = $elapsed + 0.2
            }
            if ($browse.Count -and $elapsed -ge $nextBrowse) {
                Send-DiscoveryProbeRound $mdnsProbes $dns ($browse.Dequeue())
                $nextBrowse = $elapsed + 0.15
            }
            $received = $false
            if ($macCapture -or $monitorMac) {
                try {
                    if ($elapsed -ge $nextFramePrune) {
                        foreach ($key in @($frameSources.Keys)) {
                            if ($elapsed - $frameSources[$key].At -gt 2) { $frameSources.Remove($key) }
                        }
                        $nextFramePrune = $elapsed + 1
                    }
                    for ($i = 0; $i -lt 32; $i++) {
                        if ($monitorMac) { $frame = $monitor.ReceiveUdp() } else { $frame = $macCapture.Receive() }
                        if ($null -eq $frame) { break }
                        $frameSource = $wire::ReadUdpFrameSource($frame)
                        if (!$frameSource -or ($frameSources.Count -ge 2048 -and !$frameSources.ContainsKey($frameSource.Key))) { continue }
                        $prior = $frameSources[$frameSource.Key]
                        $ambiguous = $prior -and $elapsed - $prior.At -le 2 -and
                            ($prior.Ambiguous -or $prior.Mac -ne $frameSource.Mac -or $prior.VlanTags -ne $frameSource.VlanTags)
                        $frameSources[$frameSource.Key] = @{
                            At = $elapsed
                            Ambiguous = $ambiguous
                            Mac = if (!$ambiguous) { $frameSource.Mac }
                            VlanTags = if (!$ambiguous) { $frameSource.VlanTags }
                        }
                    }
                } catch {
                    Write-Verbose "Frame source capture stopped. $($_.Exception.GetBaseException().Message)"
                    if ($macCapture) {
                        [void]$helperCaptures.Remove($macCapture)
                        $macCapture.Dispose()
                    }
                    $monitorMac = $false
                    $macCapture = $null
                    $frameSources.Clear()
                }
            }
            if ($ethernet) {
                $frame = $null
                try { $frame = $ethernet.Receive() }
                catch {
                    Write-Warning "Ethernet capture stopped. $($_.Exception.GetBaseException().Message)"
                    if ($ethernet -ne $monitor) {
                        [void]$helperCaptures.Remove($ethernet)
                        $ethernet.Dispose()
                    }
                    $ethernet = $null
                }
                if ($null -ne $frame) {
                    $received = $true
                    $message = $wire::ReadEthernet($frame)
                    if ($message.Protocol -eq 'OSPF') {
                        $familyKey = if ($message.SourceAddress.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork) { 'IPv4' } else { 'IPv6' }
                        if ($familyKey -notin $ospfFallback) { $message = $null }
                    }
                    if ($message -and $message.Protocol -in $selectedProtocols) {
                        ConvertTo-DiscoveryObservation $message $adapter.Name -VendorMemo $ouiMemo -LocalAdapter $localAdapter
                    }
                }
            }
            if ($monitor -and !$monitorMac -and $ethernet -ne $monitor) {
                [void]$helperCaptures.Remove($monitor)
                $monitor.Dispose()
                $monitor = $null
            }
            if ($lease -and !$helperCaptures.Count) {
                $lease.Dispose()
                $lease = $null
            }
            $datagrams = @(
                while ($pendingUdp.Count) {
                    $pending = $pendingUdp.Peek()
                    if ($monitorMac -and $elapsed -lt $pending.Deadline -and !$frameSources.ContainsKey($pending.Key)) { break }
                    $pendingUdp.Dequeue()
                }
                foreach ($inputSocket in $udp) {
                    try { $datagram = $inputSocket.Socket.Receive() }
                    catch [ObjectDisposedException], [Net.Sockets.SocketException] {
                        # The grant may close an adopted socket after the loop checks cancellation.
                        $cause = $_.Exception.GetBaseException()
                        if (!$inputSocket.Protected -or !$portLease.StopRequested.IsCancellationRequested -or
                            ($cause -is [Net.Sockets.SocketException] -and $cause.SocketErrorCode -notin 'OperationAborted','Interrupted','NotSocket')) {
                            throw
                        }
                        continue
                    }
                    if (!$datagram) { continue }
                    $received = $true
                    $entry = @{ Protocol = $inputSocket.Protocol; Datagram = $datagram }
                    if ($monitorMac -and $entry.Protocol -ne 'OSPF') {
                        $entry.Key = $wire::DatagramKey($datagram)
                        # The user-mode Packet Monitor callback can arrive after the socket receives the same packet.
                        if ($pendingUdp.Count -lt 128 -and (!$DurationSeconds -or $elapsed + 0.15 -lt $DurationSeconds) -and
                            !$frameSources.ContainsKey($entry.Key)) {
                            $entry.Deadline = $elapsed + 0.1
                            $pendingUdp.Enqueue($entry)
                            continue
                        }
                    }
                    $entry
                }
            )
            foreach ($entry in $datagrams) {
                $datagram = $entry.Datagram
                $message = Read-DiscoveryDatagram $entry.Protocol $datagram $wire $dns
                if (!$message) { continue }
                $sourceAddress = $datagram.Source.Address
                if ($message.Summary -match '^(Query\b|M-SEARCH\b|Probe$)' -and
                    $localProbes.Contains("$sourceAddress/$($datagram.Source.Port)")) { continue }
                if ($mdnsProbes.Count -and $message.Protocol -eq 'MDNS') {
                    foreach ($record in $message.Details.Records) {
                        if ($types.Count -ge 40) { break }
                        if ($record -match '^_services\._dns-sd\._udp\.local\. PTR (_[a-z0-9-]{1,15}\._(?:tcp|udp)\.local\.) \(TTL [0-9]+s\)$' -and
                            $types.Add($Matches[1])) { $browse.Enqueue($Matches[1]) }
                    }
                }
                $frameMatch = if ($frameSources.Count -and $message.Protocol -ne 'OSPF') {
                    $matched = $frameSources[($entry.Key ?? $wire::DatagramKey($datagram))]
                    if ($matched -and $elapsed - $matched.At -le 2) { $matched }
                }
                $cachedMac = if (!$message.SourceMac -and !$frameMatch) {
                    if ($elapsed -ge $nextArpRead) {
                        $arp = Get-ArpTable -InterfaceName $adapter.Name -IncludeIPv6
                        $nextArpRead = $elapsed + 30
                    }
                    $arp[($sourceAddress.ToString() -replace '%\d+$','')]
                }
                $observation = ConvertTo-DiscoveryObservation $message $adapter.Name $datagram $cachedMac $frameMatch.Mac $ouiMemo $localAdapter `
                    -VlanTags $frameMatch.VlanTags -AmbiguousFrame:([bool]$frameMatch.Ambiguous)
                if ($ssdpHttp -and $message.Protocol -eq 'SSDP' -and $message.Summary -match '^(Response|NOTIFY ssdp:alive)$' -and
                    $message.Details.ContainsKey('LOCATION')) {
                    $uri = Get-DiscoverySsdpLocation $message.Details['LOCATION'] $sourceAddress $ssdpLocal
                    if ($uri) {
                        $location = $uri.AbsoluteUri
                        if ($ssdpDescriptions[$location]) {
                            foreach ($field in $ssdpDescriptions[$location].Keys) { $observation.Details[$field] = $ssdpDescriptions[$location][$field] }
                        } elseif (!$ssdpDescriptions.ContainsKey($location) -and $ssdpDescriptions.Count -lt 128 -and $ssdpPending.Count -lt 4) {
                            $ssdpDescriptions[$location] = $null
                            $copy = $observation.PSObject.Copy()
                            $copy.Details = @{}
                            foreach ($field in $observation.Details.Keys) { $copy.Details[$field] = $observation.Details[$field] }
                            $ssdpPending[$location] = @{ Task = $ssdpHttp.GetStringAsync($uri); Result = $copy }
                        }
                    }
                }
                $observation
            }
            if (!$received) { Start-Sleep -Milliseconds 25 }
        }
    } finally {
        if ($ssdpHttp) { $ssdpHttp.Dispose() }
        if ($ethernet -and $ethernet -ne $monitor) { $ethernet.Dispose() }
        if ($monitor) { $monitor.Dispose() }
        if ($macCapture) { $macCapture.Dispose() }
        foreach ($inputSocket in $udp) { $inputSocket.Socket.Dispose() }
        if ($lease) { $lease.Dispose() }
        if ($portLease) { $portLease.Dispose() }
    }
}

function Get-DiscoverySenderXdpAccess {
    param ([string]$Namespace = (Initialize-DhcpClient), [switch]$PendingRestart)

    $status = Get-NetworkToolsXdpStatus $Namespace
    if ($PendingRestart) {
        $status.reason = 'Windows requires a restart to finish XDP setup.'
        $status.canInstall = $status.usable = $status.canElevate = $status.canEnableForCurrentUser = $status.canRestartDriver = $false
    }
    $status
}

function New-DiscoveryNpcapTransmitter {
    param ($Adapter, [string]$Namespace)

    $type = "$Namespace.PcapLink" -as [type]
    $type::OpenTransmitter(('\Device\NPF_' + $Adapter.Id), $Adapter.Name)
}

function Open-DiscoveryWindowsTransmitter {
    param ($Adapter, [string]$Namespace, [hashtable]$Xdp, [hashtable]$Npcap, [switch]$WiredXdp,
        [switch]$UseNpcap, $ElevationGrant, [switch]$NoElevationPrompt, [switch]$RequireElevation)

    $xdpReason = if (!$UseNpcap) { $Xdp.reason }
    if (!$UseNpcap -and $Xdp.usable) {
        try {
            $link = if ($WiredXdp) { New-DiscoveryXdpTransmitter $Adapter $Namespace }
                else { New-NetworkToolsEthernetTransmitter $Adapter $Namespace }
            return @{ link = $link; transport = 'XDP' }
        } catch {
            $detail = $_.Exception.GetBaseException().Message
            $xdpReason = if ($WiredXdp) { $detail } else { "XDP could not open '$($Adapter.Name)'. $detail" }
        }
    }
    $npcapReason = $Npcap.reason
    if ($Npcap.available) {
        try {
            return @{ link = (New-DiscoveryNpcapTransmitter $Adapter $Namespace); transport = 'Npcap'; xdpReason = $xdpReason }
        } catch { $npcapReason = "Npcap could not open '$($Adapter.Name)'. $($_.Exception.Message)" }
    }
    $wireless = $Adapter.NetworkInterfaceType -eq 'Wireless80211'
    $canElevateXdp = !$UseNpcap -and !$Xdp.usable -and $Xdp.canElevate -and !($WiredXdp -and $wireless)
    if (!$Npcap.available -and ($canElevateXdp -or $Npcap.requiresElevation)) {
        if (!$ElevationGrant -and !$NoElevationPrompt) {
            $ElevationGrant = Get-NetworkToolsTerminalGrant -Required:$RequireElevation
        }
        if (!$ElevationGrant) { throw 'Ethernet announcements require administrator access.' }
        $lease = $ElevationGrant.BeginRun($false)
        try {
            $elevateNpcap = $Npcap.requiresElevation -and (!$canElevateXdp -or $wireless)
            $link = $lease.OpenDiscoverySender($Adapter, $elevateNpcap)
            if ($elevateNpcap) { return @{ link = $link; lease = $lease; transport = 'Npcap'; xdpReason = $xdpReason } }
            return @{ link = $link; lease = $lease; transport = 'XDP' }
        } catch {
            $lease.Dispose()
            throw
        }
    }
    if ($Npcap) { throw "LLDP and CDP require XDP or Npcap. $xdpReason $npcapReason".Trim() }
    throw $xdpReason
}

function New-DiscoveryXdpTransmitter {
    param ($Adapter, [string]$Namespace)

    if ($Adapter.NetworkInterfaceType -eq 'Wireless80211') {
        throw 'To use XDP for LLDP and CDP, connect an Ethernet cable and select the wired adapter.'
    }
    try { New-NetworkToolsEthernetTransmitter $Adapter $Namespace }
    catch {
        Write-Verbose $_.Exception.GetBaseException().Message
        throw "XDP could not open '$($Adapter.Name)'. Select another wired adapter for LLDP and CDP."
    }
}

function Get-DiscoverySenderAccess {
    param ([string]$InterfaceName, [switch]$ProbeTransports, [switch]$PendingRestart, [object[]]$AdapterList)

    $selection = @{ ForDiscoverySender = $true }
    if ($PSBoundParameters.ContainsKey('AdapterList')) { $selection.AdapterList = $AdapterList }
    $adapter = $null
    try { $adapter = Get-DhcpAdapter $InterfaceName @selection }
    catch { $adapterReason = $_.Exception.Message }
    $udpReason = $adapterReason
    if ($adapter -and !$adapter.GetIPProperties().UnicastAddresses.Where({ $_.Address.AddressFamily -eq 'InterNetwork' }, 'First').Count) {
        $udpReason = "MNDP and UBDP require an IPv4 address on '$($adapter.Name)'."
    }
    $ethernetReason = $adapterReason
    $xdp = $npcap = $null
    $xdpEligible = $false
    $npcapAvailable = $false
    if ($IsWindows -and $adapter) {
        $xdpEligible = $adapter.NetworkInterfaceType -ne 'Wireless80211'
        $namespace = Initialize-DhcpClient
        $xdp = Get-DiscoverySenderXdpAccess $namespace -PendingRestart:$PendingRestart
        if (!$xdp.usable) {
            $ethernetReason = if ($xdpEligible) { 'LLDP and CDP require XDP.' }
                else { 'Select Npcap to send LLDP and CDP on Wi-Fi.' }
        } elseif (!$ProbeTransports) {
            $ethernetReason = 'Check XDP availability on the selected adapter.'
        } else {
            try {
                $transmitter = New-DiscoveryXdpTransmitter $adapter $namespace
                $transmitter.Dispose()
            } catch { $ethernetReason = $_.Exception.Message }
        }
        if ($ethernetReason -and $ProbeTransports) {
            $npcap = Get-NpcapAccess (Test-DhcpPacketPrivileges)
            if ($npcap.available) {
                try {
                    $transmitter = New-DiscoveryNpcapTransmitter $adapter $namespace
                    $transmitter.Dispose()
                    $npcapAvailable = $true
                } catch { Write-Verbose $_.Exception.GetBaseException().Message }
            }
        }
    }
    if ($IsLinux -and $adapter -and !(Test-DhcpPacketPrivileges)) {
        $ethernetReason = 'LLDP and CDP need packet access. Choose Start with network access when available.'
    }
    if ($adapter -and !$ethernetReason -and !$IsWindows) {
        try {
            $transmitter = New-NetworkToolsEthernetTransmitter $adapter
            $transmitter.Dispose()
        } catch {
            $ethernetReason = "Ethernet transmission is unavailable on '$($adapter.Name)'. $($_.Exception.GetBaseException().Message) Check the adapter connection or select another adapter."
        }
    }
    @{
        windows = $IsWindows; xdp = $xdp; pendingRestart = [bool]$PendingRestart
        xdpEligible = $xdpEligible
        npcapAvailable = $npcapAvailable
        npcapRequiresElevation = [bool]$npcap.requiresElevation
        npcapReason = [string]$npcap.reason
        ethernetReason = [string]$ethernetReason; udpReason = [string]$udpReason; adapterReason = [string]$adapterReason
    }
}

function Send-DiscoveryAdvertisement {
    <#
    .SYNOPSIS
    Advertises the local host over LLDP, CDP, MikroTik Neighbor Discovery, or Ubiquiti Discovery.
    .DESCRIPTION
    Periodically advertises the selected adapter's MAC address and the local hostname.
    If the run sent LLDP, it sends a zero-TTL LLDP shutdown frame on stop.
    .PARAMETER InterfaceName
    Local adapter name or ID. Automatically selects a single active adapter or one with an IPv4 gateway.
    .PARAMETER Protocol
    LLDP, CDP, MNDP, or UBNT. By default, select every protocol the adapter can support. UBNT replies to discovery probes.
    .PARAMETER IntervalSeconds
    Time between announcements. Defaults to 30 seconds. LLDP and CDP hold times are three intervals.
    .PARAMETER DurationSeconds
    Optional run time limit in seconds. Zero runs until Ctrl+C or Stop in the web UI.
    .PARAMETER UseEthernet
    Opt in to Windows LLDP and CDP transmission. The sender tries XDP first, then Npcap.
    Install the bundled XDP runtime with Install-NetworkToolsXdp. UseXdp is an alias.
    .EXAMPLE
    Send-DiscoveryAdvertisement -InterfaceName eth0 -DurationSeconds 600
    #>
    [CmdletBinding()]
    param (
        [string]$InterfaceName,
        [ValidateNotNullOrEmpty()][ValidateSet('LLDP','CDP','MNDP','UBNT')][string[]]$Protocol,
        [ValidateRange(1,85)][int]$IntervalSeconds = 30,
        [ValidateRange(0,86400)][int]$DurationSeconds = 0,
        [Alias('UseXdp')][switch]$UseEthernet,
        [Parameter(DontShow)][switch]$AutomaticXdp,
        [Parameter(DontShow)][switch]$UseNpcap,
        [Parameter(DontShow)][switch]$XdpPendingRestart,
        [Parameter(DontShow)]$ElevationGrant,
        [Parameter(DontShow)][switch]$NoElevationPrompt,
        [Parameter(DontShow)][Threading.AutoResetEvent]$SendEarly,
        [Parameter(DontShow)][Threading.CancellationToken]$StopToken
    )

    $pipelineStopToken = Get-NetworkToolsPipelineStopToken $PSCmdlet
    $adapter = Get-DhcpAdapter $InterfaceName -ForDiscoverySender
    $namespace = Initialize-DhcpClient
    $wire = "$namespace.DiscoveryWire" -as [type]
    $ethernet = $null
    $udp = $null
    $ubdpReceiver = $null
    $ubdpSender = $null
    $local = $null
    $advertisedLldp = $false
    $mac = $adapter.GetPhysicalAddress().GetAddressBytes()
    $hostname = [Environment]::MachineName
    $ttl = $IntervalSeconds * 3
    $macString = [BitConverter]::ToString($mac).Replace('-',':')
    $automatic = !$PSBoundParameters.ContainsKey('Protocol')
    $requested = if ($automatic) { 'LLDP','CDP','MNDP','UBNT' }
        else { $Protocol | ForEach-Object { $_.ToUpperInvariant() } | Select-Object -Unique }
    $requested = @($requested)
    $failures = @{}
    $states = @{}
    $lease = $null
    $portLease = $null
    $ethernetProtocols = @($requested.Where({ $_ -in 'LLDP','CDP' }))
    $udpProtocols = @($requested.Where({ $_ -in 'MNDP','UBNT' }))
    $neededPorts = @($udpProtocols | ForEach-Object { $script:DiscoveryUdpProtocols[$_].Port } |
        Where-Object { Test-NetworkToolsProtectedPort $_ })
    $needsPacketAccess = $IsLinux -and $ethernetProtocols.Count -and !(Test-DhcpPacketPrivileges)
    if (!$ElevationGrant -and !$NoElevationPrompt -and ($needsPacketAccess -or $neededPorts.Count)) {
        $needsApproval = $neededPorts.Count
        if ($needsPacketAccess) { $needsApproval += $ethernetProtocols.Count }
        $ElevationGrant = Get-NetworkToolsTerminalGrant -Required:(!$automatic -and $needsApproval -eq $requested.Count)
    }
    $protectedMndp = $script:DiscoveryUdpProtocols.MNDP.Port -in $neededPorts
    $protectedUbnt = $script:DiscoveryUdpProtocols.UBNT.Port -in $neededPorts
    try {
        if ($IsWindows -and !$UseEthernet -and !$AutomaticXdp) {
            if (!$automatic) {
                foreach ($name in $ethernetProtocols) { $failures[$name] = 'Enable -UseEthernet to send LLDP and CDP on Windows.' }
            }
        } elseif ($ethernetProtocols.Count) {
            try {
                if ($IsWindows) {
                    $xdp = if (!$UseNpcap) { Get-DiscoverySenderXdpAccess $namespace -PendingRestart:$XdpPendingRestart }
                    if (!$AutomaticXdp -and $xdp.canInstall) { $xdp.reason += ' Run Install-NetworkToolsXdp.' }
                    $npcap = if (!$AutomaticXdp -or $UseNpcap) {
                        Get-NpcapAccess (Test-DhcpPacketPrivileges)
                    }
                    $opened = Open-DiscoveryWindowsTransmitter $adapter $namespace $xdp $npcap -WiredXdp:$AutomaticXdp `
                        -UseNpcap:$UseNpcap -ElevationGrant $ElevationGrant -NoElevationPrompt:$NoElevationPrompt `
                        -RequireElevation:(!$automatic -or $UseNpcap -or $UseEthernet)
                    $ethernet = $opened.link
                    $lease = $opened.lease
                    if ($opened.xdpReason) { Write-Verbose "$($opened.xdpReason) Using Npcap." }
                } elseif ($needsPacketAccess) {
                    if (!$ElevationGrant) { throw 'Run Start-NetworkToolsElevation to send Ethernet announcements.' }
                    $lease = $ElevationGrant.BeginRun($false)
                    $ethernet = $lease.OpenLinuxDiscoverySender($adapter.Name)
                } else {
                    $ethernet = New-NetworkToolsEthernetTransmitter $adapter $namespace
                }
            } catch {
                $reason = $_.Exception.GetBaseException().Message
                if ($lease -and !$ethernet) {
                    $lease.Dispose()
                    $lease = $null
                }
                if (!$automatic -or $UseNpcap -or ($UseEthernet -and !$AutomaticXdp)) {
                    foreach ($name in $ethernetProtocols) { $failures[$name] = $reason }
                } else { Write-Verbose $reason }
            }
        }

        if ($udpProtocols.Count) {
            $properties = $adapter.GetIPProperties()
            $local = $properties.UnicastAddresses |
                Where-Object { $_.Address.AddressFamily -eq 'InterNetwork' } | Select-Object -First 1
            if (!$local -and !$automatic) {
                foreach ($name in $udpProtocols) { $failures[$name] = "Select an adapter with an IPv4 address." }
            }
        }
        if ($local -and 'MNDP' -in $requested) {
            try {
                $port = $script:DiscoveryUdpProtocols.MNDP.Port
                $endpoint = [Net.IPEndPoint]::new($local.Address, $port)
                if ($protectedMndp) {
                    if (!$ElevationGrant) { throw 'Start with network access to use this Discovery port.' }
                    if (!$portLease) { $portLease = $ElevationGrant.BeginRun($false) }
                    $udp = $portLease.OpenLinuxSocket($endpoint, $false, 'ReuseAddress,Broadcast', 0)
                } else {
                    $udp = [Net.Sockets.Socket]::new('InterNetwork','Dgram','Udp')
                    if ($IsWindows) { $udp.ExclusiveAddressUse = $false }
                    $udp.SetSocketOption('Socket','ReuseAddress',$true)
                    $udp.EnableBroadcast = $true
                    $udp.Bind($endpoint)
                }
                $destination = [Net.IPEndPoint]::new((Get-DiscoveryBroadcast $local), $port)
            } catch {
                if ($udp) { $udp.Dispose(); $udp = $null }
                $failures['MNDP'] = $_.Exception.GetBaseException().Message
            }
        }
        if ($local -and 'UBNT' -in $requested) {
            try {
                $udpType = "$namespace.DiscoveryDatagramSocket" -as [type]
                $definition = $script:DiscoveryUdpProtocols.UBNT
                $index = $properties.GetIPv4Properties().Index
                $family = [Net.Sockets.AddressFamily]::InterNetwork
                $group = [ipaddress]$definition.IPv4
                $broadcast = Get-DiscoveryBroadcast $local
                if ($protectedUbnt) {
                    if (!$ElevationGrant) { throw 'Start with network access to use this Discovery port.' }
                    if (!$portLease) { $portLease = $ElevationGrant.BeginRun($false) }
                    $rx = $portLease.OpenLinuxSocket([Net.IPEndPoint]::new([ipaddress]::Any, $definition.Port), $false, 'ReuseAddress,PacketInformation', 0)
                    $ubdpReceiver = $udpType::new($family, $definition.Port, $group, $index, $null, $rx)
                    $tx = $portLease.OpenLinuxSocket([Net.IPEndPoint]::new($local.Address, $definition.Port), $false, 'ReuseAddress,PacketInformation', 0)
                    $ubdpSender = $udpType::new($family, $definition.Port, $null, $index, $local.Address, $tx)
                } else {
                    $ubdpReceiver = $udpType::new($family, $definition.Port, $group, $index)
                    $ubdpSender = $udpType::new($family, $definition.Port, $null, $index, $local.Address)
                }
            } catch {
                if ($ubdpReceiver) { $ubdpReceiver.Dispose(); $ubdpReceiver = $null }
                $failures['UBNT'] = $_.Exception.GetBaseException().Message
            }
        }
        if ($portLease -and !(($protectedMndp -and $udp) -or ($protectedUbnt -and $ubdpSender))) {
            $portLease.Dispose()
            $portLease = $null
        }
        $protocols = @($requested.Where({ ($_ -in 'LLDP','CDP' -and $ethernet) -or ($_ -eq 'MNDP' -and $udp) }))
        foreach ($name in $requested) {
            $layer2 = $name -in 'LLDP','CDP'
            $states[$name] = @{
                Protocol = $name; InterfaceName = $adapter.Name; Name = $hostname
                Source = if ($layer2) { $macString } elseif ($local) { $local.Address.ToString() }
                PortId = if ($layer2) { 'NetworkTools:' + $adapter.Name } elseif ($name -eq 'MNDP') { $adapter.Name }
                TtlSeconds = if ($layer2) { $ttl }
                Time = $null; NextSend = $null; AwaitingProbe = $false; Summary = ''
            }
            if ($failures.ContainsKey($name)) {
                $states[$name].Summary = "Unavailable. $($failures[$name])"
                [pscustomobject](@{ PSTypeName = 'NetworkTools.DiscoveryAdvertisement' } + $states[$name])
                Write-Warning "$name is unavailable on '$($adapter.Name)'. $($failures[$name])"
            }
        }
        if (!$protocols.Count -and !$ubdpSender) {
            throw "No requested discovery sender protocol is available on '$($adapter.Name)'."
        }
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $nextSend = $nextReply = 0.0
        $sequence = 0
        $released = [ordered]@{}
        if ($ubdpSender) {
            $replies = @{
                1 = $wire::BuildUbdpReply(1, $mac, $hostname, $local.Address)
                2 = $wire::BuildUbdpReply(2, $mac, $hostname, $local.Address)
            }
            $replyStatus = $states['UBNT']
            $replyStatus.AwaitingProbe = $true
            $replyStatus.Summary = 'Waiting for probe'
            [pscustomobject](@{ PSTypeName = 'NetworkTools.DiscoveryAdvertisement' } + $replyStatus)
        }
        while (($protocols.Count -or $ubdpSender) -and !$StopToken.IsCancellationRequested -and !$pipelineStopToken.IsCancellationRequested -and
            (!$DurationSeconds -or $clock.Elapsed.TotalSeconds -lt $DurationSeconds)) {
            if ($portLease -and $portLease.StopRequested.IsCancellationRequested) {
                Write-Warning "Protected Discovery UDP announcements stopped. $($portLease.StopReason)"
                if ($protectedMndp -and $udp) {
                    $released['MNDP'] = $portLease.StopReason
                    $protocols = @($protocols -ne 'MNDP')
                    $udp.Dispose()
                    $udp = $null
                }
                if ($protectedUbnt) {
                    if ($ubdpReceiver) { $ubdpReceiver.Dispose(); $ubdpReceiver = $null }
                    if ($ubdpSender) {
                        $released['UBNT'] = $portLease.StopReason
                        $ubdpSender.Dispose()
                        $ubdpSender = $null
                    }
                }
                $portLease.Dispose()
                $portLease = $null
            }
            if ($portLease -and !(($protectedMndp -and $udp) -or ($protectedUbnt -and $ubdpSender))) {
                $portLease.Dispose()
                $portLease = $null
            }
            if ($lease -and ($lease.StopRequested.IsCancellationRequested -or !$protocols.Where({ $_ -in 'LLDP','CDP' }, 'First').Count)) {
                if ($lease.StopRequested.IsCancellationRequested) {
                    Write-Warning "Elevated Discovery announcements stopped. $($lease.StopReason)"
                    foreach ($name in $protocols.Where({ $_ -in 'LLDP','CDP' })) {
                        $released[$name] = $lease.StopReason
                    }
                }
                if ($advertisedLldp -and $ethernet) {
                    try { $ethernet.Send($wire::BuildAdvertisement('LLDP', $mac, $hostname, $adapter.Name, 0, 0, $null)) }
                    catch { Write-Verbose $_.Exception.GetBaseException().Message }
                }
                $lease.Dispose()
                $lease = $null
                $ethernet = $null
                $advertisedLldp = $false
                $protocols = @($protocols.Where({ $_ -notin 'LLDP','CDP' }))
            }
            foreach ($release in $released.GetEnumerator()) {
                $state = $states[$release.Key]
                $state.NextSend = $null
                $state.AwaitingProbe = $false
                $state.Summary = "Stopped. $($release.Value)"
                [pscustomobject](@{ PSTypeName = 'NetworkTools.DiscoveryAdvertisement' } + $state)
            }
            $released.Clear()
            if (!$protocols.Count -and !$ubdpSender) { break }
            $elapsed = $clock.Elapsed.TotalSeconds
            if ($ubdpSender -and $elapsed -ge $nextReply) {
                try {
                    $probe = $ubdpSender.Receive()
                    if (!$probe) { $probe = $ubdpReceiver.Receive() }
                } catch {
                    $replyStatus.AwaitingProbe = $false
                    $replyStatus.Summary = "Receiving stopped. $($_.Exception.GetBaseException().Message)"
                    [pscustomobject](@{ PSTypeName = 'NetworkTools.DiscoveryAdvertisement' } + $replyStatus)
                    Write-Warning "UBDP $($replyStatus.Summary)"
                    $ubdpSender.Dispose()
                    $ubdpSender = $null
                    $ubdpReceiver.Dispose()
                    $ubdpReceiver = $null
                    $probe = $null
                }
                if ($probe -and $probe.Bytes.Length -eq 4 -and $probe.Source.Port -gt 0 -and
                    $probe.Destination -in $local.Address,$broadcast,$group,[ipaddress]::Broadcast -and
                    (Test-DiscoveryOnLinkIpv4 $probe.Source.Address $local)) {
                    $query = $wire::ReadVendorUdp('UBNT', $probe.Bytes)
                    if ($query.Summary -eq 'Query') {
                        $nextReply = $elapsed + 0.25
                        try {
                            $ubdpSender.SendProbe($replies[[int]$query.Details['Version']], $probe.Source)
                            $replyStatus.Time = [datetime]::UtcNow
                            $replyStatus.Summary = "Discovery v$($query.Details['Version']) reply sent"
                        } catch { $replyStatus.Summary = "Could not send the reply. $($_.Exception.GetBaseException().Message)" }
                        [pscustomobject](@{ PSTypeName = 'NetworkTools.DiscoveryAdvertisement' } + $replyStatus)
                    }
                }
            }
            $advance = $protocols.Count -and $SendEarly -and $SendEarly.WaitOne(0)
            if (!$protocols.Count -or ($elapsed -lt $nextSend -and !$advance)) {
                Start-Sleep -Milliseconds $(if ($ubdpSender) { 25 } else { 100 })
                continue
            }
            $nextSend = $clock.Elapsed.TotalSeconds + $IntervalSeconds
            $nextTime = if (!$DurationSeconds -or $nextSend -lt $DurationSeconds) { [datetime]::UtcNow.AddSeconds($IntervalSeconds) }
            foreach ($name in $protocols) {
                if ($StopToken.IsCancellationRequested) { break }
                $state = $states[$name]
                $frame = $wire::BuildAdvertisement($name, $mac, $hostname, $adapter.Name, $ttl, $sequence, $local.Address)
                try {
                    if ($name -eq 'MNDP') { [void]$udp.SendTo($frame, $destination) }
                    else { $ethernet.Send($frame) }
                    if ($name -eq 'LLDP') { $advertisedLldp = $true }
                    $state.Time = [datetime]::UtcNow
                    $state.NextSend = $nextTime
                    $state.Summary = 'Advertisement sent'
                } catch {
                    $state.NextSend = $null
                    $state.Summary = "Sending stopped. $($_.Exception.GetBaseException().Message)"
                    Write-Warning "$name $($state.Summary)"
                    $protocols = @($protocols -ne $name)
                    if ($name -eq 'MNDP') { $udp.Dispose(); $udp = $null }
                }
                [pscustomobject](@{ PSTypeName = 'NetworkTools.DiscoveryAdvertisement' } + $state)
            }
            $sequence = ($sequence + 1) -band 0xffff
        }
    } finally {
        if ($ubdpSender) { $ubdpSender.Dispose() }
        if ($ubdpReceiver) { $ubdpReceiver.Dispose() }
        if ($udp) { $udp.Dispose() }
        if ($ethernet) {
            try {
                if ($advertisedLldp) {
                    $ethernet.Send($wire::BuildAdvertisement('LLDP', $mac, $hostname, $adapter.Name, 0, 0, $null))
                }
            } catch { Write-Verbose "Could not send the LLDP shutdown frame. $($_.Exception.GetBaseException().Message)" }
            finally { $ethernet.Dispose() }
        }
        if ($lease) { $lease.Dispose() }
        if ($portLease) { $portLease.Dispose() }
    }
}

function Get-DiscoveryEvidenceSubject {
    param ($Observation)
    $details = $Observation.Details
    $subject = switch ($Observation.Protocol) {
        SSDP { if ($details.USN) { ($details.USN -split '::',2)[0] } }
        WSD { $Observation.Name }
        DHCPV4 { $details.ClientIdentifier }
        DHCPV6 { $details.ClientDuid }
        BACNET { $details.DeviceInstance; $details.BacnetSource }
        OSPF { $details.RouterId; $details.Version; $details.AreaId; $details.InstanceId }
        LLDP { $details.ChassisId; $details.Manufacturer; $details.SerialNumber }
        GVCP { $details.Manufacturer; $details.SerialNumber }
        ENIP { $details.VendorId; $details.SerialNumber }
    }
    if ($null -ne $subject) { (@($Observation.Protocol) + @($subject)) -join [char]0 }
}

function Add-DiscoveryEvidence {
    param ([Collections.Specialized.OrderedDictionary]$Evidence, $Observation)

    $kind = if ($Observation.Summary -match '^(Query\b|M-SEARCH\b|Probe$|Resolve$)') { 'query' }
        elseif ($Observation.Protocol -eq 'SSDP' -and $Observation.Summary -eq 'Device description') { 'description' }
        elseif ($Observation.Protocol -eq 'MDNS' -and $Observation.Details.Records -match '^\S+ (A|AAAA) ') { 'addresses' }
        elseif ($Observation.Protocol -in 'DHCPV4','DHCPV6') { $Observation.Summary }
        else { 'announcement' }
    $hints = if ($Observation.Protocol -eq 'MDNS') {
        foreach ($line in $Observation.Details.Records) {
            if ($line -match '^(\S+) (?:A|AAAA) (\S+) \(TTL [0-9]+s\)$') { "$($Matches[1])=$($Matches[2])" }
            elseif ($line -match '^(\S+) (TXT|SRV) ') { "$($Matches[2]):$($Matches[1])" }
            elseif ($line -match '(_[a-z0-9-]+\._(?:tcp|udp)\.local\.)') { $Matches[1].ToLowerInvariant() }
        }
    }
    $signature = @($hints | Sort-Object -Unique | Select-Object -First 24) -join ','
    $identity = if ($Observation.ClaimId) { $Observation.ClaimId }
        else { @($Observation.Source, $Observation.SourceMac, (Get-DiscoveryEvidenceSubject $Observation)) -join [char]0 }
    $key = @($Observation.InterfaceName, $Observation.Details.VlanTags, $Observation.Protocol, $identity, $kind, $signature) -join [char]0
    if ($Evidence.Contains($key) -or $Evidence.Count -lt 2048) { $Evidence[$key] = $Observation }
}

function Get-DiscoverySightingsPage {
    param ([Collections.Generic.Queue[object]]$Archive, [string[]]$Sources, [long]$Before)

    $wanted = [Collections.Generic.HashSet[string]]::new($Sources, [StringComparer]::Ordinal)
    $packets = $Archive.ToArray()
    $page = [Collections.Generic.List[object]]::new()
    $next = $null
    for ($i = $packets.Length - 1; $i -ge 0; $i--) {
        $packet = $packets[$i]
        if ($packet.PacketNumber -ge $Before -or !$wanted.Contains($packet.HistorySource)) { continue }
        if ($page.Count -eq 100) { $next = $page[-1].PacketNumber; break }
        $page.Add($packet)
    }
    @{ rows = $page; next = $next }
}

#endregion Discovery
