$script:WhoisHttpsRuntimeRequirement = 'HTTPS RDAP requires a runtime that can disable certificate issuer downloads.'

function Get-WhoisTransport {
    if (!$script:WhoisTransport) {
        $source = [IO.File]::ReadAllText((Join-Path $script:NetworkToolsRoot 'src/WhoisTransport.cs'))
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $id = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($source)), 0, 8).Replace('-', '') }
        finally { $sha.Dispose() }
        $namespace = "NetworkTools.Whois.N$id"
        Import-NetworkToolsCompiledType -Engine whois -TypeName "$namespace.LookupTransport" -TypeDefinition $source.Replace('namespace NetworkTools.Whois', "namespace $namespace")
        $script:WhoisTransport = "$namespace.LookupTransport" -as [type]
    }
    $script:WhoisTransport
}

function ConvertTo-WhoisTarget {
    param ([string]$Value)
    $value = $Value.Trim()
    if (!$value -or $value.Length -gt 254 -or $value -match '\s|\p{C}') {
        throw 'Enter a domain name, IP address, CIDR prefix, or ASN such as AS13335.'
    }
    if ($value -match '\A(?:AS)?([0-9]+)\z') {
        $number = [uint32]0
        if (![uint32]::TryParse($Matches[1], [ref]$number)) { throw 'Enter an ASN from 0 to 4294967295.' }
        return @{ Kind = 'ASN'; Registry = 'asn'; Text = "AS$number"; Number = $number; Path = "autnum/$number" }
    }
    $segments = $value.Split('/')
    if ($segments.Count -gt 1) {
        if ($segments.Count -ne 2 -or $segments[1] -notmatch '\A[0-9]{1,3}\z') {
            throw 'Enter a CIDR prefix such as 192.0.2.0/24 or 2001:db8::/32.'
        }
        $address = ConvertTo-NetworkInput $segments[0] -Field 'Prefix address' -NoScope
        $bits = [int]$segments[1]
        $length = $address.GetAddressBytes().Length * 8
        if ($bits -gt $length) { throw "Enter a prefix length from 0 to $length." }
        $network = (Get-WhoisTransport)::NetworkAddress($address, $bits)
        $text = "$network/$bits"
        $registry = if ($length -eq 32) { 'ipv4' } else { 'ipv6' }
        return @{ Kind = 'Prefix'; Registry = $registry; Address = $network; Bits = $bits; Text = $text; Path = "ip/$text" }
    }
    $normalized = ConvertTo-NetworkInput $value -Field 'Lookup target' -AllowHostname -NormalizeHostname -NoScope
    if ($normalized -is [Net.IPAddress]) {
        $bits = $normalized.GetAddressBytes().Length * 8
        $registry = if ($bits -eq 32) { 'ipv4' } else { 'ipv6' }
        return @{ Kind = 'IP'; Registry = $registry; Address = $normalized; Bits = $bits; Text = "$normalized"; Path = "ip/$normalized" }
    }
    if (!$normalized.Contains('.')) { throw 'Enter a fully qualified domain such as example.com, or an IP address, CIDR prefix, or ASN.' }
    @{ Kind = 'Domain'; Registry = 'dns'; Text = $normalized.ToLowerInvariant(); Path = "domain/$($normalized.ToLowerInvariant())" }
}

function ConvertTo-WhoisHttpUri {
    param ([string]$Value, [switch]$PublicOnly, [switch]$Base)
    $uri = $null
    if ($Value.Length -gt 2048 -or $Value -match '\s|\p{C}|\\' -or
        ![uri]::TryCreate($Value, [UriKind]::Absolute, [ref]$uri) -or
        $uri.Scheme -notin 'https','http' -or $uri.Fragment -or ($Base -and $uri.Query) -or
        $Value -notmatch '\Ahttps?://([^/?#]+)' -or $Matches[1].Contains('@') -or $Matches[1].Contains('%') -or
        $uri.Port -lt 1) {
        throw 'Enter an HTTP or HTTPS RDAP URL without credentials or a fragment. A server base URL also excludes a query string.'
    }
    $null = ConvertTo-NetworkInput $Value -Field 'RDAP server' -Uri
    if ($PublicOnly -and !$uri.IsDefaultPort) { throw 'An automatic RDAP server must use the standard HTTP or HTTPS port.' }
    $uri
}

function Get-WhoisEndpoint {
    param ([string]$Server, [ValidateSet('Auto','Rdap','Whois')][string]$Protocol = 'Auto', [int]$Port)
    $Server = $Server.Trim()
    if (!$Server) {
        if ($Port) { throw 'Use -Server with -Port.' }
        return
    }
    if ($Server.Length -gt 2048 -or $Server -match '\s|\p{C}') {
        throw 'Enter a WHOIS server name or a RDAP base URL.'
    }
    $isUrl = $Server.Contains('://')
    if ($Protocol -eq 'Auto') { $Protocol = if ($isUrl) { 'Rdap' } else { 'Whois' } }
    if ($Protocol -eq 'Whois' -and $isUrl) { throw 'Enter a WHOIS hostname or address, or select RDAP to use a URL.' }
    if ($Protocol -eq 'Rdap' -and $isUrl) {
        $uri = ConvertTo-WhoisHttpUri $Server -Base
        if ($Port) {
            if ($Server -match '\Ahttps?://(?:\[[^\]]+\]|[^:/?#]+):[0-9]+' -and $Port -ne $uri.Port) {
                throw 'Use the same port in -Server and -Port, or specify it once.'
            }
            $uri = [UriBuilder]::new($uri)
            $uri.Port = $Port
            $uri = $uri.Uri
        }
        return @{ Protocol = $Protocol; Uri = $uri }
    }
    $parts = Split-NetworkEndpoint $Server
    $hostName = ConvertTo-NetworkInput $parts.Host -Field 'Lookup server' -AllowHostname -NormalizeHostname -NoScope
    if ($parts.PortText) {
        $inlinePort = 0
        if (![int]::TryParse($parts.PortText, [ref]$inlinePort) -or $inlinePort -lt 1 -or $inlinePort -gt 65535) {
            throw 'Enter a port from 1 to 65535.'
        }
        if ($Port -and $Port -ne $inlinePort) { throw 'Use the same port in -Server and -Port, or specify it once.' }
        $Port = $inlinePort
    }
    if ($Protocol -eq 'Rdap') {
        $uri = [UriBuilder]::new('https', [string]$hostName, $(if ($Port) { $Port } else { 443 })).Uri
        return @{ Protocol = $Protocol; Uri = $uri }
    }
    @{ Protocol = $Protocol; Host = [string]$hostName; Port = $(if ($Port) { $Port } else { 43 }) }
}

function Resolve-WhoisRequestEndpoint {
    param ([string]$Server, [string]$Protocol = 'Auto',
        [Nullable[double]]$Port, [Nullable[double]]$TimeoutSeconds)

    if ($null -ne $Port -and (!($Port -ge 1 -and $Port -le 65535) -or $Port -ne [Math]::Truncate($Port))) {
        throw 'Enter a whole-number port from 1 to 65535.'
    }
    if ($null -ne $TimeoutSeconds -and (!($TimeoutSeconds -ge 1 -and $TimeoutSeconds -le 30) -or
        $TimeoutSeconds -ne [Math]::Truncate($TimeoutSeconds))) {
        throw 'Enter a whole-number timeout from 1 to 30 seconds.'
    }
    Get-WhoisEndpoint $Server $Protocol ([int]$Port)
}

function ConvertFrom-WhoisJson {
    param ([string]$Text)
    if (!$Text -or $Text.TrimStart([char]0xfeff).TrimStart() -notmatch '\A\{') { throw 'Expected a JSON object from the RDAP server.' }
    try {
        $value = ConvertFrom-Json -InputObject $Text.TrimStart([char]0xfeff) -AsHashtable -Depth 32 -ErrorAction Stop
        if ($value -is [Collections.IDictionary]) { return $value }
    } catch { }
    throw 'The RDAP server returned invalid JSON.'
}

function Invoke-WhoisNetworkHop {
    param ([uri]$Uri, [string]$HostName, [int]$Port, [string]$Query, [switch]$PublicOnly,
        [int]$TimeoutSeconds, [Threading.CancellationToken]$StopToken)
    $type = Get-WhoisTransport
    $deadline = [Threading.CancellationTokenSource]::CreateLinkedTokenSource($StopToken, [Threading.CancellationToken]::None)
    try {
        $deadline.CancelAfter([timespan]::FromSeconds($TimeoutSeconds))
        $pending = if ($Uri) { $type::ReadHttp($Uri, $PublicOnly.IsPresent, $deadline.Token) }
                   else { $type::ReadWhois($HostName, $Port, $Query, $deadline.Token, $PublicOnly.IsPresent) }
        # Poll while awaiting on PowerShell releases without PipelineStopToken so Ctrl+C still runs finally.
        while (!$pending.IsCompleted) { $null = ([IAsyncResult]$pending).AsyncWaitHandle.WaitOne(50) }
        $pending.GetAwaiter().GetResult()
    } catch {
        $StopToken.ThrowIfCancellationRequested()
        if ($deadline.IsCancellationRequested) {
            $unit = if ($TimeoutSeconds -eq 1) { 'second' } else { 'seconds' }
            throw "The registration server did not finish within $TimeoutSeconds $unit."
        }
        # Network exceptions can include arbitrary text, including malformed response headers.
        $detail = $_.Exception.GetBaseException()
        if ($detail -is [IO.InvalidDataException]) { throw $detail.Message }
        if ($detail -is [PlatformNotSupportedException] -and
            $detail.Message -eq $script:WhoisHttpsRuntimeRequirement) {
            throw $detail.Message
        }
        if ($Uri) { throw "Could not read an RDAP response from $($Uri.Authority)." }
        throw "Could not read a WHOIS response from $HostName on port $Port."
    } finally {
        $deadline.Cancel()
        $deadline.Dispose()
    }
}

function ConvertFrom-WhoisBootstrapEntry {
    param ($Entry, [string]$Registry)
    if ($Entry -isnot [string] -or $Entry.Length -gt 253) { return }
    if ($Registry -eq 'dns') {
        if ($Entry -eq '' -or $Entry -match '\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\z') {
            return @{ Suffix = $Entry }
        }
        return
    }
    if ($Registry -eq 'asn') {
        if ($Entry -match '\A([0-9]{1,10})(?:-([0-9]{1,10}))?\z') {
            $first = [long]$Matches[1]
            $last = if ($Matches.ContainsKey(2)) { [long]$Matches[2] } else { $first }
            if ($first -le $last -and $last -le [uint32]::MaxValue) { return @{ First = $first; Last = $last } }
        }
        return
    }
    if ($Entry -notmatch '\A([^/%]+)/([0-9]{1,3})\z') { return }
    $prefix = $null
    $bits = [int]$Matches[2]
    $width = if ($Registry -eq 'ipv4') { 32 } else { 128 }
    if ($bits -le $width -and [Net.IPAddress]::TryParse($Matches[1], [ref]$prefix) -and
        $prefix.GetAddressBytes().Length * 8 -eq $width) {
        return @{ Prefix = $prefix; Bits = $bits }
    }
}

function Get-WhoisBootstrapUrls {
    param ($Urls)
    foreach ($url in $Urls) {
        if ($url -isnot [string]) { continue }
        try { $uri = ConvertTo-WhoisHttpUri $url -PublicOnly -Base } catch { continue }
        $address = $null
        if ([Net.IPAddress]::TryParse($uri.IdnHost, [ref]$address)) {
            if (!((Get-WhoisTransport)::IsPublic($address))) { continue }
        } elseif (!$uri.IdnHost.TrimEnd('.').Contains('.')) { continue }
        $uri
    }
}

function Get-WhoisBootstrapEntryId {
    param ($Entry, [string]$Registry)

    $key = ConvertFrom-WhoisBootstrapEntry $Entry $Registry
    if (!$key) { return }
    if ($Registry -eq 'dns') { return "dns:$($key.Suffix)" }
    if ($Registry -eq 'asn') { return "$($key.First)-$($key.Last)" }
    if ((Get-WhoisTransport)::NetworkAddress($key.Prefix, $key.Bits).Equals($key.Prefix)) {
        "$($key.Prefix)/$($key.Bits)"
    }
}

function Merge-WhoisBootstrapRefresh {
    param ($Fresh, $Cached, [string]$Registry)

    $usable = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $malformed = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    if ($Fresh.services -is [array]) {
        foreach ($service in $Fresh.services) {
            if ($service -isnot [array] -or !$service.Count -or $service[0] -isnot [array]) { continue }
            $entryIds = @(foreach ($entry in $service[0]) { Get-WhoisBootstrapEntryId $entry $Registry })
            if (!$entryIds.Count) { continue }
            $group = if ($service.Count -eq 2 -and $service[1] -is [array] -and
                (Get-WhoisBootstrapUrls $service[1] | Select-Object -First 1)) { ,$usable } else { ,$malformed }
            foreach ($id in $entryIds) { [void]$group.Add($id) }
        }
    }
    if (!$usable.Count) { throw 'The IANA bootstrap response has no usable services.' }

    # An omitted key was removed. Retain a cached mapping only when the refresh lists its
    # scope but every replacement for that scope is malformed.
    $malformed.ExceptWith($usable)
    if (!$malformed.Count -or $Cached.services -isnot [array]) { return $false }
    $retained = [Collections.Generic.List[object]]::new()
    foreach ($service in $Cached.services) {
        if ($service -isnot [array] -or $service.Count -ne 2 -or $service[0] -isnot [array] -or $service[1] -isnot [array]) { continue }
        $entries = @(foreach ($entry in $service[0]) {
            $id = Get-WhoisBootstrapEntryId $entry $Registry
            if ($id -and $malformed.Contains($id)) { $entry }
        })
        if ($entries.Count -and (Get-WhoisBootstrapUrls $service[1] | Select-Object -First 1)) {
            $retained.Add(@($entries, $service[1]))
        }
    }
    if (!$retained.Count) { return $false }
    $Fresh.services = $Fresh.services + $retained.ToArray()
    $true
}

function Find-WhoisBootstrapService {
    param ($Target, $Catalog)
    if ($Catalog.services -isnot [array]) { return }
    $best = -1L
    foreach ($service in $Catalog.services) {
        if ($service -isnot [array] -or $service.Count -ne 2 -or $service[0] -isnot [array] -or $service[1] -isnot [array]) { continue }
        $match = -1L
        foreach ($entry in $service[0]) {
            $key = ConvertFrom-WhoisBootstrapEntry $entry $Target.Registry
            if (!$key) { continue }
            if ($Target.Kind -eq 'Domain') {
                if (!$key.Suffix -or $Target.Text -eq $key.Suffix -or $Target.Text.EndsWith(".$($key.Suffix)", [StringComparison]::OrdinalIgnoreCase)) {
                    $match = [Math]::Max($match, [long]$key.Suffix.Length)
                }
            } elseif ($Target.Kind -eq 'ASN') {
                if ($Target.Number -ge $key.First -and $Target.Number -le $key.Last) {
                    $match = [Math]::Max($match, [long][uint32]::MaxValue - ($key.Last - $key.First))
                }
            } elseif ($key.Bits -le $Target.Bits -and (Get-WhoisTransport)::NetworkAddress($Target.Address, $key.Bits).Equals($key.Prefix)) {
                $match = [Math]::Max($match, [long]$key.Bits)
            }
        }
        if ($match -lt 0 -or $match -lt $best) { continue }
        $urls = @(Get-WhoisBootstrapUrls $service[1])
        if (!$urls) { continue }
        if ($match -gt $best) { $best = $match; $selected = @() }
        $selected += @($urls)
    }
    if ($best -ge 0) {
        $https = @($selected | Where-Object { $_.Scheme -eq 'https' })
        if ($https.Count) { $selected = $https }
        $selected | Select-Object -Unique -First 3
    }
}

function Get-WhoisBootstrap {
    param ($Target, [int]$TimeoutSeconds, [Threading.CancellationToken]$StopToken, [ref]$RefreshProblem)
    $name = "$($Target.Registry).json"
    $path = Get-NetworkToolsCachePath "rdap-$name"
    $cached = $null
    $file = [IO.FileInfo]::new($path)
    if ($file.Exists -and $file.Length -le 1MB) {
        try { $cached = ConvertFrom-WhoisJson ([IO.File]::ReadAllText($path)) } catch { }
    }
    if (!(Test-DnsTxtProviderAutoUpdateDisabled) -and (!$cached -or $file.LastWriteTimeUtc -lt [datetime]::UtcNow.AddDays(-1))) {
        try {
            $http = Invoke-WhoisNetworkHop -Uri "https://data.iana.org/rdap/$name" -PublicOnly -TimeoutSeconds $TimeoutSeconds -StopToken $StopToken
            if ($http.Status -eq 200) {
                $fresh = ConvertFrom-WhoisJson $http.Body
                $repaired = Merge-WhoisBootstrapRefresh $fresh $cached $Target.Registry
                $cached = $fresh
                try {
                    $folder = Get-NetworkToolsModuleFolder
                    if (!(Find-NetworkToolsOwnFolder -Path $path -OwnFolder @($folder))) {
                        $cacheText = if ($repaired) { ConvertTo-Json -InputObject $fresh -Depth 32 -Compress } else { $http.Body }
                        if ([Text.Encoding]::UTF8.GetByteCount($cacheText) -le 1MB) {
                            Save-NetworkToolsUserFile $path $cacheText
                        }
                    }
                } catch { Write-Verbose 'Could not save the IANA RDAP bootstrap cache.' }
            }
        } catch {
            $StopToken.ThrowIfCancellationRequested()
            # Keep resolving cached services while reporting why the refresh could not run.
            if ($RefreshProblem -and $_.Exception.Message -eq $script:WhoisHttpsRuntimeRequirement) {
                $RefreshProblem.Value = $_.Exception.Message
            }
            Write-Verbose 'Could not refresh the IANA RDAP bootstrap cache.'
        }
    }
    if ($cached) { Find-WhoisBootstrapService $Target $cached }
}

function Get-WhoisRegistryName {
    param ([string]$HostName)
    if ($HostName -match '(?:^|\.)(arin\.net|ripe\.net|apnic\.net|lacnic\.net|afrinic\.net)\.?$') {
        return $Matches[1].Split('.')[0].ToUpperInvariant()
    }
}

function New-WhoisResult {
    param ($Target, [string]$Protocol)
    [pscustomobject]@{
        PSTypeName = 'NetworkTools.WhoisResult'
        Target = $Target.Text; TargetType = $Target.Kind; Protocol = $Protocol; Server = $null
        LookupStatus = 'Found'; Name = $null; Handle = $null; Registrar = $null; Organization = $null
        Registry = $null; Country = $null; Range = $null; Cidr = @(); Status = @()
        Created = $null; Updated = $null; Expires = $null; NameServers = @(); Dnssec = $null
        AbuseContact = @(); ReferralChain = @(); Notices = @(); Raw = $null
    }
}

function Get-WhoisDisplayValue {
    param ($Value, [int]$Maximum = 1024)
    if ($Value -is [datetime]) { return $Value.ToString('o') }
    if ($Value -isnot [string] -or !$Value.Trim()) { return }
    (Get-WhoisTransport)::Display($Value.Substring(0, [Math]::Min($Value.Length, $Maximum)).Trim(), $false)
}

function Get-RdapContact {
    param ($Entity, [string[]]$Field)
    if ($Entity -isnot [Collections.IDictionary] -or $Entity.vcardArray -isnot [array] -or
        $Entity.vcardArray.Count -ne 2 -or $Entity.vcardArray[1] -isnot [array]) { return }
    $properties = $Entity.vcardArray[1]
    for ($i = 0; $i -lt [Math]::Min($properties.Count, 32); $i++) {
        $property = $properties[$i]
        if ($property -is [array] -and $property.Count -ge 4 -and $property[0] -is [string] -and $property[0] -in $Field) {
            $values = @($property[3])
            for ($j = 0; $j -lt [Math]::Min($values.Count, 16); $j++) { Get-WhoisDisplayValue $values[$j] }
        }
    }
}

function Read-RdapEntity {
    param ($Entities, $Result, [int]$Depth = 0, [bool]$Abuse = $false, [ref]$Budget)
    if ($Entities -isnot [array] -or $Depth -ge 4) { return }
    foreach ($entity in ($Entities | Select-Object -First 32)) {
        if ($Budget.Value -le 0) { return }
        $Budget.Value--
        if ($entity -isnot [Collections.IDictionary]) { continue }
        if ('registrar' -in $entity.roles -and !$Result.Registrar) {
            $Result.Registrar = @(Get-RdapContact $entity 'fn'; Get-WhoisDisplayValue $entity.handle)[0]
        }
        if ('registrant' -in $entity.roles -and !$Result.Organization) {
            $Result.Organization = @(Get-RdapContact $entity 'org'; Get-RdapContact $entity 'fn')[0]
        }
        $isAbuse = $Abuse -or 'abuse' -in $entity.roles
        if ($isAbuse -and $Result.AbuseContact.Count -lt 16) {
            $Result.AbuseContact = @($Result.AbuseContact + @(Get-RdapContact $entity @('email','tel','contact-uri')) |
                Select-Object -Unique -First 16)
        }
        Read-RdapEntity $entity.entities $Result ($Depth + 1) $isAbuse $Budget
    }
}

function ConvertTo-RdapResult {
    param ($Target, $Data, [uri]$Uri, [string]$Raw)
    $result = New-WhoisResult $Target Rdap
    $result.Server = $Uri.Authority
    if ($Target.Kind -ne 'Domain') { $result.Registry = Get-WhoisRegistryName $Uri.IdnHost }
    $result.Raw = (Get-WhoisTransport)::Display($Raw, $true)
    $result.Name = @(Get-WhoisDisplayValue $Data.unicodeName; Get-WhoisDisplayValue $Data.ldhName; Get-WhoisDisplayValue $Data.name)[0]
    $result.Handle = Get-WhoisDisplayValue $Data.handle
    $result.Country = Get-WhoisDisplayValue $Data.country
    if ($Data.startAddress -is [string] -and $Data.endAddress -is [string]) {
        $result.Range = (Get-WhoisDisplayValue $Data.startAddress) + ' - ' + (Get-WhoisDisplayValue $Data.endAddress)
    } elseif (($Data.startAutnum -is [long] -or $Data.startAutnum -is [int]) -and
              ($Data.endAutnum -is [long] -or $Data.endAutnum -is [int])) {
        $result.Range = "AS$($Data.startAutnum) - AS$($Data.endAutnum)"
    }
    $result.Cidr = @(foreach ($block in ($Data.cidr0_cidrs | Select-Object -First 32)) {
        if ($block -isnot [Collections.IDictionary] -or ($block.length -isnot [int] -and $block.length -isnot [long])) { continue }
        $prefix = @(Get-WhoisDisplayValue $block.v4prefix; Get-WhoisDisplayValue $block.v6prefix)[0]
        if ($prefix) { "$prefix/$($block.length)" }
    })
    $result.Status = @($Data.status | Select-Object -First 32 | ForEach-Object { Get-WhoisDisplayValue $_ })
    $result.NameServers = @(foreach ($entry in ($Data.nameservers | Select-Object -First 64)) {
        if ($entry -is [Collections.IDictionary]) {
            $name = @(Get-WhoisDisplayValue $entry.unicodeName; Get-WhoisDisplayValue $entry.ldhName)[0]
            if ($name) { $name }
        }
    })
    if ($Data.secureDNS -is [Collections.IDictionary] -and $Data.secureDNS.delegationSigned -is [bool]) {
        $result.Dnssec = if ($Data.secureDNS.delegationSigned) { 'Signed' } else { 'Unsigned' }
    }
    foreach ($event in ($Data.events | Select-Object -First 64)) {
        if ($event -isnot [Collections.IDictionary]) { continue }
        if ($event.eventAction -isnot [string]) { continue }
        $field = switch ($event.eventAction) { 'registration' { 'Created' }; 'last changed' { 'Updated' }; 'expiration' { 'Expires' } }
        if ($field -and !$result.$field) { $result.$field = Get-WhoisDisplayValue $event.eventDate }
    }
    $entityBudget = 128
    Read-RdapEntity $Data.entities $result -Budget ([ref]$entityBudget)
    $result
}


function ConvertTo-ClassicWhoisResult {
    param ($Target, [string]$HostName, [string]$Text)
    $result = New-WhoisResult $Target Whois
    $result.Server = $HostName
    if ($Target.Kind -ne 'Domain') { $result.Registry = Get-WhoisRegistryName $HostName }
    $result.Raw = (Get-WhoisTransport)::Display($Text, $true)
    $fields = @{}
    $notFound = $false
    foreach ($line in ($Text -split '\r\n|\n|\r')) {
        if (!$notFound -and $line -match '^[ \t%#]*(?:no match(?: for|[ \t]*(?:\.[ \t]*)?$)|not found\b|no entries found\b|no data found\b|error:[ \t]*101:[ \t]*no entries found\b|domain not found\b|status:[ \t]*(?:free|available)[ \t]*$)') {
            $notFound = $true
        }
        if ($line -notmatch '\A[ \t]*([a-z][a-z0-9 _-]{0,60}):[ \t]*(.{1,1024})\z') { continue }
        $key = $Matches[1].Trim(); $value = $Matches[2].Trim()
        if (!$fields.ContainsKey($key) -and $fields.Count -lt 128) { $fields[$key] = [Collections.Generic.List[string]]::new() }
        if ($fields.ContainsKey($key) -and $fields[$key].Count -lt 64) { $fields[$key].Add($value) }
    }
    $mapping = @{
        Registrar = @('Registrar','Registrar Name','Sponsoring Registrar')
        Organization = @('Registrant Organization','OrgName','Organization','org-name','owner','descr')
        Name = @('Domain Name','domain','NetName','netname','ASName','as-name')
        Handle = @('Registry Domain ID','NetHandle','ASHandle','nic-hdl')
        Country = @('Country','Registrant Country')
        Range = @('NetRange','inetnum','inet6num','ASNumber','aut-num')
        Created = @('Creation Date','Created Date','Registration Time','Registered On','Registered','created','RegDate')
        Updated = @('Updated Date','Last Modified','Last Update','last-modified','updated','changed')
        Expires = @('Registry Expiry Date','Registrar Registration Expiration Date','Expiration Date','Registry Expiration','Expiry Date','Expiry','paid-till')
        Dnssec = @('DNSSEC','DNSSEC Status')
    }
    foreach ($property in $mapping.Keys) {
        foreach ($key in $mapping[$property]) {
            if (!$fields[$key]) { continue }
            $result.$property = Get-WhoisDisplayValue $fields[$key][0]
            break
        }
    }
    $prefixes = foreach ($entry in $fields['CIDR']) {
        foreach ($prefix in ($entry -split ',[ \t]*')) { Get-WhoisDisplayValue $prefix }
    }
    $result.Cidr = @($prefixes | Select-Object -Unique -First 32)
    if (!$result.Cidr.Count -and $result.Range -match '/[0-9]+\z') { $result.Cidr = @($result.Range) }
    $statusLines = foreach ($key in 'Domain Status','status') { $fields[$key] }
    $result.Status = @($statusLines | ForEach-Object {
        if ($_ -match '^\s*(\S+)') { Get-WhoisDisplayValue $Matches[1] }
    } | Select-Object -Unique -First 32)
    $nameLines = foreach ($key in 'Name Server','Name Servers','nserver','nameserver') { $fields[$key] }
    $result.NameServers = @($nameLines |
        ForEach-Object { if ($_ -match '^\s*(\S+)') { Get-WhoisDisplayValue $Matches[1] } } | Select-Object -Unique -First 64)
    $contacts = foreach ($key in 'Registrar Abuse Contact Email','Registrar Abuse Contact Phone','OrgAbuseEmail','OrgAbusePhone','abuse-mailbox','abuse-email','abuse-c') {
        foreach ($item in $fields[$key]) { Get-WhoisDisplayValue $item }
    }
    $result.AbuseContact = @($contacts | Select-Object -Unique -First 16)
    if ($notFound) {
        $result.LookupStatus = 'NotFound'
    } elseif (!$result.Name -and !$result.Range -and !$result.Registrar -and !$result.Handle -and !$result.Organization) {
        $result.LookupStatus = 'Unparsed'
    }
    # Accept referrals only from dedicated fields, never from prose or arbitrary URLs in the reply.
    $referral = $null
    foreach ($key in 'Registrar WHOIS Server','ReferralServer','refer','whois') {
        foreach ($destination in $fields[$key]) {
            if ($destination -match '\A(?:whois://)?([a-z0-9][a-z0-9.-]*(?::43)?|\[[0-9a-f:]+\](?::43)?)/?\z') {
                $referral = $Matches[1]
                break
            }
        }
        if ($referral) { break }
    }
    @{ Result = $result; Referral = $referral }
}

function Join-WhoisResult {
    param ($Result, $Extra, [switch]$Registrar)
    foreach ($field in 'Name','Handle','Registrar','Organization','Registry','Country','Range','Cidr','Status',
        'Created','Updated','Expires','NameServers','Dnssec','AbuseContact') {
        if (!$Result.$field -or ($Registrar -and $field -eq 'AbuseContact' -and $Extra.$field)) { $Result.$field = $Extra.$field }
    }
}

function Invoke-RdapRegistrationLookup {
    param ($Target, [uri]$Base, [switch]$Explicit, [int]$TimeoutSeconds, [Threading.CancellationToken]$StopToken)
    $uri = [uri]($Base.AbsoluteUri.TrimEnd('/') + '/' + $Target.Path)
    $visited = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $chain = [Collections.Generic.List[string]]::new()
    $result = $null
    for ($hop = 0; $hop -lt 5; $hop++) {
        try {
            if (!$visited.Add($uri.AbsoluteUri)) { throw 'The RDAP servers returned a redirect or referral loop.' }
            $chain.Add((Get-WhoisTransport)::Display($uri.AbsoluteUri, $false))
            $reply = Invoke-WhoisNetworkHop -Uri $uri -PublicOnly:(!$Explicit -or $hop -gt 0) -TimeoutSeconds $TimeoutSeconds -StopToken $StopToken
            if ($reply.Status -in 301,302,303,307,308) {
                $next = $null
                if (!$reply.Location -or ![uri]::TryCreate($uri, $reply.Location, [ref]$next)) { throw 'The RDAP server did not give a valid redirect location.' }
                $next = ConvertTo-WhoisHttpUri $next.OriginalString -PublicOnly
                if ($uri.Scheme -eq 'https' -and $next.Scheme -ne 'https') { throw 'The RDAP server redirected HTTPS to HTTP.' }
                $uri = $next
                continue
            }
            if ($reply.Status -ne 200 -and $reply.Status -notin 404,410) { throw "The RDAP server returned HTTP $($reply.Status)." }
            $data = ConvertFrom-WhoisJson $reply.Body
            if ($reply.Status -in 404,410) {
                $hasConformance = $data.rdapConformance -is [array] -and $data.rdapConformance.Count -gt 0
                $matchesErrorCode = ($data.errorCode -is [int] -or $data.errorCode -is [long]) -and
                    $data.errorCode -eq $reply.Status
                if (!$matchesErrorCode -and !($null -eq $data.errorCode -and $hasConformance)) {
                    throw 'The server returned a non-RDAP error response.'
                }
                if (!$result) {
                    $result = ConvertTo-RdapResult $Target $data $uri $reply.Body
                    $result.LookupStatus = 'NotFound'
                }
                break
            }
            $expectedClass = switch ($Target.Kind) { Domain { 'domain' }; ASN { 'autnum' }; default { 'ip network' } }
            if ($data.objectClassName -isnot [string] -or $data.objectClassName -cne $expectedClass) {
                throw "The RDAP response did not describe a $expectedClass registration."
            }
            $entry = ConvertTo-RdapResult $Target $data $uri $reply.Body
            if ($result) { Join-WhoisResult $result $entry -Registrar; break }
            $result = $entry
            if ($Target.Kind -ne 'Domain') { break }

            # A domain may refer to a registrar's RDAP representation of the same registration.
            $related = $null
            foreach ($link in ($data.links | Select-Object -First 32)) {
                if ($link -isnot [Collections.IDictionary] -or $link.rel -isnot [string] -or
                    $link.rel -cne 'related' -or $link.type -isnot [string] -or
                    $link.type -ine 'application/rdap+json' -or $link.href -isnot [string]) { continue }
                try { $next = ConvertTo-WhoisHttpUri $link.href -PublicOnly }
                catch { continue }
                if ($next.AbsolutePath.EndsWith("/$($Target.Path)", [StringComparison]::OrdinalIgnoreCase) -and
                    $next.Scheme -eq 'https' -and !$visited.Contains($next.AbsoluteUri)) {
                    $related = $next
                    break
                }
            }
            if (!$related) { break }
            if ($hop -eq 4) { $result.Notices += 'The RDAP referral limit was reached.'; break }
            $uri = $related
        } catch {
            $StopToken.ThrowIfCancellationRequested()
            if (!$result) { throw }
            $result.Notices += Get-WhoisDisplayValue $_.Exception.Message
            break
        }
    }
    if (!$result) { throw 'The RDAP redirect limit was reached.' }
    $result.ReferralChain = $chain.ToArray()
    $result
}

function Invoke-ClassicRegistrationLookup {
    param ($Target, $Endpoint, [int]$TimeoutSeconds, [Threading.CancellationToken]$StopToken)
    $hostName = if ($Endpoint) { $Endpoint.Host } else { 'whois.iana.org' }
    $port = if ($Endpoint) { $Endpoint.Port } else { 43 }
    $visited = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $chain = [Collections.Generic.List[string]]::new()
    $result = $null
    $ianaResult = $null
    for ($hop = 0; $hop -lt 5; $hop++) {
        $location = if ($hostName.Contains(':')) { "[$hostName]:$port" } else { "$($hostName):$port" }
        if (!$visited.Add($location)) { ($result ?? $ianaResult).Notices += 'The WHOIS servers returned a referral loop.'; break }
        $chain.Add($location)
        $iana = !$Endpoint -and $hop -eq 0
        $query = $Target.Text
        if ($iana) {
            if ($Target.Kind -eq 'Domain') { $query = $Target.Text.Split('.')[-1] }
            if ($Target.Kind -eq 'Prefix') { $query = "$($Target.Address)" }
        } elseif ($hostName -ieq 'whois.arin.net') {
            if ($Target.Kind -eq 'ASN') { $query = "a $($Target.Number)" }
            if ($Target.Kind -in 'IP','Prefix') { $query = "n $($Target.Address)" }
        }
        try {
            $text = Invoke-WhoisNetworkHop -HostName $hostName -Port $port -Query $query -PublicOnly:(!$Endpoint -or $hop -gt 0) -TimeoutSeconds $TimeoutSeconds -StopToken $StopToken
            if (!$text.Trim()) { throw 'The WHOIS server closed the connection without a response.' }
            $entry = ConvertTo-ClassicWhoisResult $Target $hostName $text
            if ($iana) {
                $ianaResult = $entry.Result
                if (!$entry.Referral -and $ianaResult.LookupStatus -ne 'NotFound') {
                    $ianaResult.LookupStatus = 'Unparsed'
                    $ianaResult.Notices += 'IANA did not list a WHOIS server for this target.'
                }
            } elseif (!$result -or $entry.Result.LookupStatus -eq 'Found') {
                if ($result) { Join-WhoisResult $entry.Result $result; $entry.Result.Notices += $result.Notices }
                $result = $entry.Result
            } else {
                $result.Notices += 'The referred WHOIS server did not return registration details.'
            }
            if (!$entry.Referral -or $entry.Result.LookupStatus -eq 'NotFound') { break }
            if ($hop -eq 4) { ($result ?? $ianaResult).Notices += 'The WHOIS referral limit was reached.'; break }
            $next = Get-WhoisEndpoint $entry.Referral Whois
            $hostName = $next.Host
            $port = $next.Port
        } catch {
            $StopToken.ThrowIfCancellationRequested()
            if (!$result) { throw }
            $result.Notices += Get-WhoisDisplayValue $_.Exception.Message
            break
        }
    }
    $result = $result ?? $ianaResult
    $result.ReferralChain = $chain.ToArray()
    if ($Target.Kind -ne 'Domain' -and !$result.Registry) {
        foreach ($server in $chain) {
            $result.Registry = Get-WhoisRegistryName ($server -replace ':[0-9]+$')
            if ($result.Registry) { break }
        }
    }
    $result
}

function Invoke-WhoisQuery {
    <#
    .SYNOPSIS
    Look up registration data for a domain, IP address, CIDR prefix, or autonomous system.
    .DESCRIPTION
    Auto tries RDAP through the IANA bootstrap registry before using classic WHOIS. Choose Rdap
    or Whois to use only that protocol. Public lookups follow bounded referrals to public servers.

    HTTPS RDAP, including IANA bootstrap refreshes, requires a runtime that can disable certificate
    issuer downloads. If this requirement prevents RDAP, Rdap reports it as an error. With no
    explicit server, Auto falls back to WHOIS and includes the requirement in the result notices.
    .PARAMETER Target
    A domain name (Unicode or punycode), IPv4 or IPv6 address, CIDR prefix, or ASN such as AS13335.
    .PARAMETER Protocol
    Auto, Rdap, or Whois. With -Server, Auto uses RDAP for an HTTP(S) URL and WHOIS for a bare server.
    .PARAMETER Server
    A WHOIS host name or IP address, or an RDAP base URL such as https://rdap.example.net/rdap/.
    An explicitly selected server can be on a private network.
    .PARAMETER Port
    Override the TCP port of an explicit server with a whole number from 1 to 65535. WHOIS defaults to TCP 43.
    .PARAMETER TimeoutSeconds
    Whole seconds from 1 to 30 for each request, including DNS, connection, and response. Defaults to 5.
    .PARAMETER Raw
    Return the server's JSON or text as a string, escaping terminal control characters.
    .PARAMETER AsObject
    Return the structured result. The result includes the raw response in its Raw property.
    .PARAMETER StopToken
    Optional cancellation token for the lookup.
    .EXAMPLE
    Invoke-WhoisQuery example.com
    .EXAMPLE
    Invoke-WhoisQuery 2001:4860::/32 -Protocol Rdap
    .EXAMPLE
    Invoke-WhoisQuery AS13335 -Protocol Whois -Server whois.arin.net -Raw
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory, Position = 0, ValueFromPipeline)][string]$Target,
        [ValidateSet('Auto','Rdap','Whois')][string]$Protocol = 'Auto',
        [string]$Server,
        [ValidateRange(1,65535)][double]$Port,
        [ValidateRange(1,30)][double]$TimeoutSeconds = 5,
        [switch]$Raw,
        [switch]$AsObject,
        [Threading.CancellationToken]$StopToken = [Threading.CancellationToken]::None
    )
    begin {
        $endpoint = Resolve-WhoisRequestEndpoint $Server $Protocol $PSBoundParameters['Port'] $TimeoutSeconds
        if ($endpoint) { $Protocol = $endpoint.Protocol }
        $pipelineStop = if ($PSCmdlet.PSObject.Properties['PipelineStopToken']) { $PSCmdlet.PipelineStopToken }
                        else { [Threading.CancellationToken]::None }
    }
    process {
        $spec = ConvertTo-WhoisTarget $Target
        $cancel = [Threading.CancellationTokenSource]::CreateLinkedTokenSource($StopToken, $pipelineStop)
        $result = $null
        $rdapOtherProblem = $null
        $rdapRuntimeProblem = $null
        $rdapProblems = @()
        try {
            if ($Protocol -ne 'Whois') {
                $bases = if ($endpoint) { $endpoint.Uri }
                         else { Get-WhoisBootstrap $spec $TimeoutSeconds $cancel.Token -RefreshProblem ([ref]$rdapRuntimeProblem) }
                foreach ($base in $bases) {
                    try { $result = Invoke-RdapRegistrationLookup $spec $base -Explicit:([bool]$endpoint) -TimeoutSeconds $TimeoutSeconds -StopToken $cancel.Token; break }
                    catch {
                        $cancel.Token.ThrowIfCancellationRequested()
                        $problem = Get-WhoisDisplayValue $_.Exception.Message
                        if ($problem -eq $script:WhoisHttpsRuntimeRequirement) { $rdapRuntimeProblem = $problem }
                        else { $rdapOtherProblem = $problem }
                    }
                }
                if (!$result) {
                    $rdapProblems = @($rdapRuntimeProblem, $rdapOtherProblem).Where({ $_ })
                    if (!$rdapProblems.Count) { $rdapProblems = @('No IANA RDAP service was available for this target.') }
                    if ($Protocol -eq 'Rdap') { throw ($rdapProblems -join ' ') }
                }
            }
            if (!$result) {
                try { $result = Invoke-ClassicRegistrationLookup $spec $endpoint $TimeoutSeconds $cancel.Token }
                catch {
                    if ($rdapProblems.Count -and !$cancel.IsCancellationRequested) {
                        throw "$($rdapProblems -join ' ') $($_.Exception.Message)"
                    }
                    throw
                }
                if ($rdapProblems.Count) { $result.Notices = @($rdapProblems) + $result.Notices }
            }
            if ($Raw) { $result.Raw } else { $result }
        } catch {
            if (!$cancel.IsCancellationRequested) { throw }
        } finally { $cancel.Dispose() }
    }
}
