function Get-ArpTable {
    [CmdletBinding()]
    param ([string]$InterfaceName, [switch]$IncludeIPv6, [string]$LinuxSourcePath)

    $arpTable = @{}

    if ($IsWindows) {
        $getNetNeighbor = Get-Command -Name Get-NetNeighbor -ErrorAction SilentlyContinue
        if ($null -ne $getNetNeighbor) {
            try {
                $interfaceFilter = if ($InterfaceName) { @{ InterfaceAlias = $InterfaceName } } else { @{} }
                if (!$IncludeIPv6) { $interfaceFilter.AddressFamily = 'IPv4' }
                Get-NetNeighbor @interfaceFilter -ErrorAction Stop |
                    Where-Object State -notin 'Unreachable','Incomplete' |
                    ForEach-Object {
                        $key = $_.IPAddress -replace '%\d+$',''
                        $arpTable[$key] = $_.LinkLayerAddress -replace '-', ':'
                    }
            }
            catch {
            }
        }
    } elseif ($IsLinux) {
        try {
            if (!('NetworkTools.LinuxNeighborCache' -as [type])) {
                if (!$LinuxSourcePath) { $LinuxSourcePath = Join-Path $script:NetworkToolsRoot 'src/LinuxNeighborCache.cs' }
                $compileLock = [string]::Intern('NetworkTools.LinuxNeighborCache')
                [Threading.Monitor]::Enter($compileLock)
                try {
                    if (!('NetworkTools.LinuxNeighborCache' -as [type])) {
                        Add-Type -Path $LinuxSourcePath -ErrorAction Stop
                    }
                } finally {
                    [Threading.Monitor]::Exit($compileLock)
                }
            }
            foreach ($entry in [NetworkTools.LinuxNeighborCache]::Read($InterfaceName, [bool]$IncludeIPv6).GetEnumerator()) {
                $arpTable[$entry.Key] = $entry.Value
            }
        } catch {
            Write-Verbose "Could not read the Linux neighbor cache: $($_.Exception.GetBaseException().Message)"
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
        $defaultMapPath = Join-Path -Path $script:NetworkToolsRoot -ChildPath 'data\\oui-map.csv'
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
