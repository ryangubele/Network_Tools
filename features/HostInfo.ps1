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
            try {
                if (!('NetworkTools.WindowsRouteTable' -as [type])) {
                    $compileLock = [string]::Intern('NetworkTools.WindowsRouteTable')
                    [Threading.Monitor]::Enter($compileLock)
                    try {
                        if (!('NetworkTools.WindowsRouteTable' -as [type])) {
                            $source = [IO.File]::ReadAllText((Join-Path $script:NetworkToolsRoot 'src/WindowsRouteTable.cs'))
                            Import-NetworkToolsCompiledType -Engine windows-routes -TypeName NetworkTools.WindowsRouteTable -TypeDefinition $source
                        }
                    } finally {
                        [Threading.Monitor]::Exit($compileLock)
                    }
                }
                $windowsRoutes = [NetworkTools.WindowsRouteTable]::Read($ipv4)
            } catch {
                Write-Verbose "Could not read Windows $family routes: $($_.Exception.GetBaseException().Message)"
                continue
            }
            foreach ($row in $windowsRoutes) {
                $adapter = $Interfaces.Where({ $_.$indexField -eq $row.InterfaceIndex }, 'First')[0]
                [pscustomobject]@{
                    AddressFamily = $family; Destination = $row.Destination; NextHop = $row.NextHop
                    InterfaceName = $adapter.InterfaceName; InterfaceIndex = [int]$row.InterfaceIndex
                    EffectiveMetric = $row.EffectiveMetric; PreferredSource = $row.PreferredSource
                    Table = 'Active'; Type = $null; Unusable = $false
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

function Get-NetworkdDhcpLease {
    # Returns systemd-networkd's DHCPv4 lease for an adapter, or nothing if it has none.
    param ([int]$InterfaceIndex)

    $address = $server = $seconds = $null
    $ntp = @()
    $file = Read-NetworkHostFile "/run/systemd/netif/leases/$InterfaceIndex"
    if ($file) {
        $fields = @{}
        foreach ($line in $file -split '\n') {
            if ($line -match '^(ADDRESS|SERVER_ADDRESS|LIFETIME|NTP)=(.+)$') { $fields[$Matches[1]] = $Matches[2].Trim() }
        }
        $address = $fields.ADDRESS
        $server = $fields.SERVER_ADDRESS
        $ntp = @($fields.NTP -split '\s+' | Where-Object { $_ })
        # The lifetime is a number of seconds or, in newer versions, text such as "1d 12h 30min".
        $units = @{ '' = 1; s = 1; min = 60; h = 3600; d = 86400; w = 604800; month = 2629800; y = 31557600 }
        if ($fields.LIFETIME -cmatch '^(?:\d{1,10}(?:y|month|w|d|h|min|s)?(?: |$))+$') {
            foreach ($part in $fields.LIFETIME -split ' ') {
                $number = $part -replace '\D'
                $seconds += [long]$number * $units[$part.Substring($number.Length)]
            }
        }
    } else {
        # systemd 261 and later keep no lease file, but networkctl can show the server's reply.
        if (!(Test-Path -LiteralPath '/run/systemd/netif')) { return }
        if ((Read-NetworkHostFile "/run/systemd/netif/links/$InterfaceIndex") -match '(?m)^ADMIN_STATE=unmanaged$') { return }
        $json = Invoke-NetworkHostProgram networkctl @('dhcp-lease', '--json=short', "$InterfaceIndex")
        if (!$json) { return }
        try {
            $reply = ConvertFrom-Json $json -ErrorAction Stop
            $readAddresses = {
                param ([string]$Hex)
                for ($i = 0; $i + 8 -le $Hex.Length; $i += 8) {
                    @(0, 2, 4, 6 | ForEach-Object { [Convert]::ToByte($Hex.Substring($i + $_, 2), 16) }) -join '.'
                }
            }
            $address = & $readAddresses $reply.yiaddr
            foreach ($option in $reply.options) {
                switch ($option.tag) {
                    42 { $ntp += @(& $readAddresses $option.data) }
                    51 { $seconds = [long][Convert]::ToUInt32($option.data, 16) }
                    54 { $server = & $readAddresses $option.data }
                }
            }
        } catch {
            Write-Verbose "Could not read the DHCP lease from networkctl: $_"
            return
        }
    }
    if (!$address) { return }
    [pscustomobject]@{
        Address = $address
        Server = $server
        LeaseSeconds = if ($seconds -gt 0 -and $seconds -lt 4294967295L) { $seconds }
        NtpServers = [string[]]$ntp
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
                    $lease = Get-NetworkdDhcpLease $adapter.IPv4Index
                    if (!$lease -or $lease.Address -notin $adapter.Addresses.IPAddress) { continue }
                    [pscustomobject]@{
                        InterfaceName = $adapter.InterfaceName; AddressFamily = 'IPv4'; Enabled = $true
                        IPAddress = $lease.Address; Server = $lease.Server
                        LeaseObtained = $null; LeaseExpires = $null; LeaseSeconds = $lease.LeaseSeconds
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

function Get-NetworkToolsMemoryLimit {
    # Use 1% of total system memory with a 64 MiB minimum.
    param ([long]$SystemBytes = [GC]::GetGCMemoryInfo().TotalAvailableMemoryBytes)
    [Math]::Max([long]64MB, [long][Math]::Floor($SystemBytes / 100.0))
}

function Get-NetworkHostOSName {
    # Returns a name people recognize, such as "Windows 11 Home" or "Ubuntu 26.04 LTS".
    if ($IsWindows) {
        try {
            $version = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name ProductName, CurrentBuildNumber -ErrorAction Stop
            $name = $version.ProductName
            # Windows 11 still calls itself Windows 10 here. Older .NET versions can report a compatibility build.
            $build = 0
            if ([int]::TryParse($version.CurrentBuildNumber, [ref]$build) -and $build -ge 22000) {
                $name = $name -replace '^Windows 10\b', 'Windows 11'
            }
            $name
        } catch { Write-Verbose "Could not read the Windows product name: $_" }
    } elseif ($IsLinux) {
        $release = Read-NetworkHostFile '/etc/os-release'
        if (!$release) { $release = Read-NetworkHostFile '/usr/lib/os-release' }
        if ($release -match '(?m)^PRETTY_NAME=(["'']?)([^\r\n]*?)\1[ \t]*\r?$' -and $Matches[2]) {
            switch ($Matches[1]) {
                "'" { $Matches[2] }
                '"' { $Matches[2] -replace '\\([\\"$`])', '$1' }
                default { $Matches[2] -replace '\\(.)', '$1' }
            }
        }
    }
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
        try {
            $cpu = Get-ItemPropertyValue -LiteralPath 'HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor\0' -Name ProcessorNameString -ErrorAction Stop
        } catch { Write-Verbose "Could not read the Windows processor name: $_" }
        if (!('NetworkTools.HostMemory' -as [type])) {
            try {
                Import-NetworkToolsCompiledType -Engine host-memory -TypeName NetworkTools.HostMemory -TypeDefinition @'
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
        OSName = Get-NetworkHostOSName
        OS = [Runtime.InteropServices.RuntimeInformation]::OSDescription
        NetworkToolsVersion = $ExecutionContext.SessionState.Module.Version.ToString()
        PowerShellVersion = $PSVersionTable.PSVersion.ToString()
        DotNetVersion = [Runtime.InteropServices.RuntimeInformation]::FrameworkDescription -replace '^\D+'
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
            Id = $adapter.Id; InterfaceName = $adapter.Name; Status = if (Test-NetworkAdapterUp $adapter) { 'Up' } else { $adapter.OperationalStatus.ToString() }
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
                    IPAddress = $ip.ToString(); PrefixLength = Get-NetworkAddressPrefixLength $address; AddressFamily = $family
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
