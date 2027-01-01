#region NTP

$script:NtpSource = & {
    # Merge the NTP sources into one compilation unit, with every using directive at the top.
    $usings = [Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal)
    $bodies = foreach ($file in 'Ntp.cs', 'NtpSecurity.cs', 'Nts.cs', 'NtpExtras.cs', 'NtpDhcp.cs', 'NtpAssociation.cs') {
        $text = [IO.File]::ReadAllText((Join-Path $script:NetworkToolsRoot "src/$file"))
        $start = $text.IndexOf('namespace NetworkTools.Ntp')
        foreach ($line in $text.Substring(0, $start) -split "`r?`n") { if ($line.Trim()) { [void]$usings.Add($line.Trim()) } }
        $text.Substring($start)
    }
    (@($usings) -join "`n") + "`n`n" + ($bodies -join "`n")
}

function Initialize-Ntp {
    if ($script:NtpNamespace) { return $script:NtpNamespace }
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $hash = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($script:NtpSource)) }
    finally { $sha.Dispose() }
    $namespace = 'NetworkTools.Ntp.N' + ([BitConverter]::ToString($hash, 0, 8) -replace '-', '')
    $compileLock = [string]::Intern($namespace)
    [Threading.Monitor]::Enter($compileLock)
    try {
        if (!("$namespace.NtpServer" -as [type])) {
            Import-NetworkToolsCompiledType -Engine ntp -TypeName "$namespace.NtpServer" -TypeDefinition $script:NtpSource.Replace('namespace NetworkTools.Ntp', "namespace $namespace")
        }
    } finally { [Threading.Monitor]::Exit($compileLock) }
    $script:NtpNamespace = $namespace
    $namespace
}

function Invoke-NtpParser {
    param ([scriptblock]$Script)
    try { & $Script }
    catch [Management.Automation.MethodInvocationException] {
        $detail = $_.Exception.InnerException
        if ($detail -is [FormatException] -or $detail -is [ArgumentException]) { throw $detail.Message }
        throw
    }
}

function ConvertFrom-NtpFaultText {
    param ([string[]]$Fault, [switch]$Server)
    $text = ($Fault | Where-Object { $null -ne $_ }) -join "`n"
    if ([string]::IsNullOrWhiteSpace($text)) { return $null }
    $planType = "$(Initialize-Ntp).FaultPlan" -as [type]
    $plan = Invoke-NtpParser { $planType::Parse($text, $Server.IsPresent) }
    if (!$plan.Rules.Count) { return $null }
    $plan
}

function Test-NtpIPv4Literal {
    param ([string]$Text)
    # Reject inet_aton shorthand such as 10.1 or 010.0.0.1 instead of reading it as a different address.
    if ($Text -notmatch '^[0-9.]+$') { return $false }
    $octets = $Text.Split('.')
    if ($octets.Count -ne 4 -or @($octets.Where({ $_ -notmatch '^(0|[1-9][0-9]{0,2})$' -or [int]$_ -gt 255 })).Count) {
        throw "'$Text' isn't a valid IPv4 address. Enter four decimal octets such as 192.0.2.10."
    }
    $true
}

function Split-NtpServerText {
    param ([string]$Text, [int]$DefaultPort)
    $parts = Split-NetworkEndpoint $Text.Trim() -AllowBracketsInHost
    $hostName = $parts.Host
    $portText = $parts.PortText
    $port = $DefaultPort
    if ($portText) {
        if ($portText.Length -gt 5 -or [int]$portText -lt 1 -or [int]$portText -gt 65535) { throw "'$Text' has an invalid port. Use 1 to 65535." }
        $port = [int]$portText
    }
    if (!$hostName -or $hostName -match '\s') { throw "Enter an NTP server name or IP address instead of '$Text'." }
    @{ Host = $hostName; Port = $port }
}

function Get-NtpEndpointSpec {
    param ([string]$Text, [int]$DefaultPort, [string]$LiteralPurpose)

    $spec = Split-NtpServerText $Text $DefaultPort
    $address = $null
    if ($spec.Host.Contains(':')) {
        if (![Net.IPAddress]::TryParse($spec.Host, [ref]$address)) {
            if ($LiteralPurpose) { throw "'$($spec.Host)' isn't a valid IPv6 address for $LiteralPurpose." }
            throw "'$($spec.Host)' isn't a valid IPv6 address."
        }
    } elseif (Test-NtpIPv4Literal $spec.Host) {
        $address = [Net.IPAddress]::Parse($spec.Host)
    } elseif ($LiteralPurpose) {
        throw "Enter an IP address for $LiteralPurpose, such as 192.0.2.255 or 224.0.1.1. Host names aren't accepted here."
    }
    $spec.Address = $address
    $spec
}

function Resolve-NtpEndpoint {
    param ([string]$Text, [int]$DefaultPort)

    $spec = Get-NtpEndpointSpec $Text $DefaultPort
    $address = $spec.Address
    if (!$address) {
        try { $addresses = [Net.Dns]::GetHostAddresses($spec.Host) }
        catch { throw "Could not resolve NTP server '$($spec.Host)'. $($_.Exception.GetBaseException().Message)" }
        $address = @($addresses.Where({ $_.AddressFamily -eq 'InterNetwork' }) + $addresses.Where({ $_.AddressFamily -eq 'InterNetworkV6' }))[0]
        if (!$address) { throw "NTP server '$($spec.Host)' has no IPv4 or IPv6 address." }
    }
    [Net.IPEndPoint]::new($address, $spec.Port)
}

function Get-NtpLocalServers {
    # The NTP servers this computer's time service is configured to use. Read-only.
    $names = [Collections.Generic.List[string]]::new()
    if ($IsWindows) {
        foreach ($key in 'HKLM:\SOFTWARE\Policies\Microsoft\W32Time\Parameters', 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters') {
            $value = (Get-ItemProperty -LiteralPath $key -Name NtpServer -ErrorAction SilentlyContinue).NtpServer
            if (!$value) { continue }
            foreach ($entry in $value -split '\s+') {
                $name = ($entry -split ',')[0].Trim()
                if ($name) { $names.Add($name) }
            }
            if ($names.Count) { break }
        }
    } elseif ($IsLinux) {
        $chrony = @('/etc/chrony/chrony.conf', '/etc/chrony.conf') +
            @(Get-ChildItem -Path '/etc/chrony/sources.d', '/etc/chrony/conf.d', '/run/chrony-dhcp' -File -ErrorAction SilentlyContinue | ForEach-Object FullName)
        foreach ($path in $chrony + @('/etc/ntp.conf', '/etc/ntpsec/ntp.conf')) {
            foreach ($line in Get-Content -LiteralPath $path -ErrorAction SilentlyContinue) {
                if ($line -match '^\s*(server|pool|peer)\s+(\S+)') { $names.Add($Matches[2]) }
            }
        }
        $timesyncd = @('/etc/systemd/timesyncd.conf') +
            @(Get-ChildItem -Path '/etc/systemd/timesyncd.conf.d', '/run/systemd/timesyncd.conf.d' -Filter *.conf -File -ErrorAction SilentlyContinue | ForEach-Object FullName)
        foreach ($path in $timesyncd) {
            foreach ($line in Get-Content -LiteralPath $path -ErrorAction SilentlyContinue) {
                if ($line -match '^\s*(NTP|FallbackNTP)\s*=\s*(.+)$') { foreach ($name in $Matches[2].Trim() -split '\s+') { if ($name) { $names.Add($name) } } }
            }
        }
    }
    @($names | Select-Object -Unique)
}

function Test-NtpPoolName {
    param ([string]$Name)
    $Name.TrimEnd('.') -match '(^|\.)pool\.ntp\.org$'
}

function Get-NtpDhcpAdapters {
    # Active adapters in the order of their default routes. Adapters without a default route come last.
    $adapters = @(foreach ($adapter in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if (!(Test-NetworkAdapterUp $adapter) -or $adapter.NetworkInterfaceType -eq 'Loopback') { continue }
        $properties = try { $adapter.GetIPProperties() } catch { $null }
        if (!$properties) { continue }
        $ipv4 = try { $properties.GetIPv4Properties() } catch { $null }
        $ipv6Index = try { $properties.GetIPv6Properties().Index } catch { $null }
        $hasLease = $IsWindows -and $ipv4 -and $ipv4.IsDhcpEnabled -and $properties.DhcpServerAddresses.Count -gt 0
        $leaseIdentity = if ($hasLease) {
            $leaseKey = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$($adapter.Id)"
            $obtained = Get-ItemPropertyValue -LiteralPath $leaseKey -Name LeaseObtainedTime -ErrorAction SilentlyContinue
            $addresses = @($properties.UnicastAddresses.Where({ $_.Address.AddressFamily -eq 'InterNetwork' }).Address | Sort-Object { $_.ToString() })
            "$obtained|$($properties.DhcpServerAddresses -join ',')|$($addresses -join ',')"
        }
        [pscustomobject]@{
            Id = $adapter.Id; InterfaceName = $adapter.Name; IPv4Index = $ipv4.Index; IPv6Index = $ipv6Index
            Addresses = @($properties.UnicastAddresses | ForEach-Object { $_.Address.ToString() })
            # Without a DHCP server address, Windows has no lease and nobody to ask.
            HasLease = $hasLease; LeaseIdentity = [string]$leaseIdentity
        }
    })
    $defaults = @(Get-NetworkHostRoutes $adapters @('IPv4', 'IPv6') | Where-Object {
        $_.Destination -in '0.0.0.0/0', '::/0' -and !$_.Unusable -and $null -ne $_.EffectiveMetric -and $_.Table -in $null, 'main', '254', 'Active'
    } | Sort-Object EffectiveMetric | ForEach-Object InterfaceName)
    $rank = { $index = [array]::IndexOf($defaults, $_.InterfaceName); if ($index -lt 0) { [int]::MaxValue } else { $index } }
    $adapters | Sort-Object $rank, InterfaceName
}

function Read-NtpDhclientLeases {
    # The NTP servers in each interface's newest dhclient lease, if this computer still has the leased address.
    param ([object[]]$Adapters, [string[]]$Path = @('/var/lib/dhcp/*.leases', '/var/lib/dhclient/*.leases'))
    $servers = @{}
    foreach ($file in Get-ChildItem -Path $Path -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTimeUtc) {
        # dhclient appends each renewal, so a later lease replaces an earlier one.
        foreach ($lease in [regex]::Matches([string](Read-NetworkHostFile $file.FullName), '(?ms)^lease\s*\{(.*?)^\}')) {
            $text = $lease.Groups[1].Value
            if ($text -notmatch '(?m)^\s*interface\s+"([^"]+)";') { continue }
            $name = $Matches[1]
            $servers.Remove($name)
            $address = if ($text -match '(?m)^\s*fixed-address\s+(\S+);') { $Matches[1] }
            $adapter = $Adapters.Where({ $_.InterfaceName -ceq $name }, 'First')[0]
            if (!$address -or $address -notin $adapter.Addresses) { continue }
            if ($text -match '(?m)^\s*option\s+ntp-servers\s+([^;]+);') { $servers[$name] = @($Matches[1] -split '[,\s]+' | Where-Object { $_ }) }
        }
    }
    $servers
}

function Get-NtpDhcpAnswers {
    # What DHCP said about NTP servers on each adapter. Windows doesn't keep the answer, so ask its DHCP client.
    param ([object[]]$Adapters, [int]$TimeoutMs)
    if ($IsWindows) {
        $leased = @($Adapters.Where({ $_.HasLease }))
        if (!$leased.Count) { return }
        $dhcpType = "$(Initialize-Ntp).NtpDhcp" -as [type]
        $task = $dhcpType::Ask([string[]]$leased.Id, [string[]]@($leased.ForEach({ [string]$_.LeaseIdentity })), $TimeoutMs)
        while (!$task.Wait(100)) {}
        foreach ($answer in $task.Result) {
            $name = $leased.Where({ $_.Id -eq $answer.AdapterId }, 'First')[0].InterfaceName
            $problem = if ($answer.TimedOut) { "The DHCP server on $name didn't answer." }
                elseif ($answer.Error) { "Windows couldn't ask the DHCP server on ${name}: $([ComponentModel.Win32Exception]::new($answer.Error).Message.TrimEnd('.'))." }
            @{ InterfaceName = $name; Servers = $answer.Servers; Problem = $problem }
        }
        return
    }
    if (!$IsLinux) { return }
    $managed = @{}
    $device = $null
    foreach ($line in (Invoke-NetworkHostProgram nmcli @('--terse', '--escape', 'no', '--fields', 'GENERAL.DEVICE,DHCP4.OPTION,DHCP6.OPTION', 'device', 'show')) -split '\r?\n') {
        if ($line -match '^GENERAL\.DEVICE:(.+)$') { $device = $Matches[1] }
        elseif ($device -and $line -match '^DHCP[46]\.OPTION\[\d+\]:\s*(?:ntp_servers|dhcp6_ntp_servers|dhcp6_sntp_servers)\s*=\s*(.+)$') {
            $managed[$device] = @($managed[$device]) + @($Matches[1].Trim() -split '\s+')
        }
    }
    $dhclient = Read-NtpDhclientLeases $Adapters
    foreach ($adapter in $Adapters) {
        $networkd = if ($adapter.IPv4Index) { Get-NetworkdDhcpLease -InterfaceIndex $adapter.IPv4Index }
        $networkdServers = if ($networkd.Address -in $adapter.Addresses) { $networkd.NtpServers }
        @{ InterfaceName = $adapter.InterfaceName; Problem = $null
            Servers = @(@($managed[$adapter.InterfaceName]) + @($networkdServers) + @($dhclient[$adapter.InterfaceName]) | Where-Object { $_ }) }
    }
}

function Test-NtpDhcpAddress {
    param ([Net.IPAddress]$Address)
    if ($address.IsIPv4MappedToIPv6) { $address = $address.MapToIPv4() }
    if ([Net.IPAddress]::IsLoopback($address) -or $address.IsIPv6Multicast) { return $false }
    if ($address.AddressFamily -eq 'InterNetworkV6') { return !$address.Equals([Net.IPAddress]::IPv6Any) }
    $first = $address.GetAddressBytes()[0]
    $first -ne 0 -and $first -lt 224
}

function ConvertTo-NtpDhcpServer {
    # DHCP options contain plain addresses and host names. An IPv6 link-local
    # address needs the scope of the adapter that supplied it.
    param ([string]$Value, [int]$InterfaceIndex)
    if ($Value -notmatch '^[A-Za-z0-9:.-]{1,254}$') { return }
    $address = $null
    if ([Net.IPAddress]::TryParse($Value, [ref]$address)) {
        if (!(Test-NtpDhcpAddress $address)) { return }
        if ($address.AddressFamily -eq 'InterNetwork') {
            try { if (!(Test-NtpIPv4Literal $Value)) { return } } catch { return }
        }
        if ($address.IsIPv6LinkLocal) {
            if (!$InterfaceIndex) { return }
            $address.ScopeId = $InterfaceIndex
        }
        return $address.ToString()
    }
    $hostName = $Value.TrimEnd('.')
    if ($hostName.Length -gt 253 -or $Value.EndsWith('..') -or $hostName -match '(^|\.)localhost$|^[0-9.]+$') { return }
    if ($hostName -match '^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$') { $Value }
}

function Get-NtpDhcpServers {
    # Every NTP server DHCP supplied, the default route's first. Problem says why there are none.
    param ([int]$TimeoutMs = 5000)
    $sources = [Collections.Specialized.OrderedDictionary]::new([StringComparer]::OrdinalIgnoreCase)
    $problems = [Collections.Generic.List[string]]::new()
    $pool = $false
    $adapters = @(Get-NtpDhcpAdapters)
    foreach ($answer in Get-NtpDhcpAnswers $adapters $TimeoutMs) {
        if ($answer.Problem) { $problems.Add($answer.Problem) }
        $index = $adapters.Where({ $_.InterfaceName -ceq $answer.InterfaceName }, 'First')[0].IPv6Index
        foreach ($value in $answer.Servers) {
            $server = ConvertTo-NtpDhcpServer $value $index
            if (!$server) { continue }
            if (Test-NtpPoolName $server) { $pool = $true; continue }
            if (!$sources.Contains($server)) { $sources[$server] = [Collections.Generic.List[string]]::new() }
            if (!$sources[$server].Contains($answer.InterfaceName)) { $sources[$server].Add($answer.InterfaceName) }
        }
    }
    [pscustomobject]@{
        Servers = @(foreach ($server in $sources.Keys) { [pscustomobject]@{ Server = $server; Source = "DHCP on $($sources[$server] -join ', ')" } })
        Problem = if (!$sources.Count) {
            if ($problems.Count) { $problems -join ' ' }
            elseif ($pool) { 'DHCP supplied only names in the public NTP pool, which are queried only when you enter them.' }
            else { "DHCP didn't supply an NTP server." }
        }
    }
}

function Resolve-NtpServerList {
    # The servers to query, with the source of each one that nobody typed.
    param ([string[]]$Server, [bool]$UseDhcp)
    $names = @(foreach ($entry in $Server) { foreach ($name in $entry -split ',') { if ($name.Trim()) { $name.Trim() } } })
    $advice = "Enter a server such as 192.0.2.123, or local for the servers this computer's time service uses."
    if (!$names.Count) {
        if (!$UseDhcp) { throw "No NTP server was given, and using DHCP is turned off. $advice" }
        $dhcp = Get-NtpDhcpServers
        if (!$dhcp.Servers.Count) { throw "No NTP server was given. $($dhcp.Problem) $advice" }
        return $dhcp.Servers
    }
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $localProblem = $null
    $resolved = @(foreach ($name in $names) {
        if ($name -ne 'local') {
            if ($seen.Add($name)) { [pscustomobject]@{ Server = $name; Source = $null } }
            continue
        }
        $configured = @(Get-NtpLocalServers)
        if (!$configured.Count) {
            $localProblem = "This computer's time service has no NTP servers configured. Enter a server such as 192.0.2.123."
            continue
        }
        $usable = @($configured.Where({ !(Test-NtpPoolName $_) }))
        $skipped = $configured.Count - $usable.Count
        if (!$usable.Count) {
            $localProblem = "This computer's time service uses only the public NTP pool ($($configured -join ', ')). Pool servers are queried only when you enter their names. Enter a server such as 192.0.2.123."
            continue
        }
        $source = 'time service' + $(if ($skipped) { ", skipped $skipped pool $(if ($skipped -eq 1) { 'name' } else { 'names' })" })
        foreach ($item in $usable) { if ($seen.Add($item)) { [pscustomobject]@{ Server = $item; Source = $source } } }
    })
    if (!$resolved.Count) { throw $localProblem }
    $resolved
}

function Get-NtpPortOwnerMessage {
    param ([int]$Port)
    $owners = try { @(Get-LocalSocket -Protocol UDP -LocalPort $Port -ErrorAction Stop | Where-Object ProcessId) } catch { @() }
    $owner = $owners | Select-Object -First 1
    if (!$owner) { return "Another program is using UDP port $Port." }
    $name = if ($owner.ProcessName) { "$($owner.ProcessName) (PID $($owner.ProcessId))" } else { "PID $($owner.ProcessId)" }
    $service = if ($IsWindows -and $owner.ProcessName -eq 'svchost') {
        ' This is usually the Windows Time service. To free the port, run Stop-Service w32time from an administrator PowerShell, and start it again with Start-Service w32time when you finish.'
    } elseif ($IsLinux -and $owner.ProcessName -match '^(chronyd|ntpd|systemd-timesyn|ntpsec)') {
        " This is the system time service. Stop it with sudo systemctl stop $(@{ chronyd = 'chrony'; ntpd = 'ntp'; ntpsec = 'ntpsec' }[$owner.ProcessName] ?? 'systemd-timesyncd'), and start it again when you finish."
    } else { '' }
    "UDP port $Port is in use by $name.$service"
}

function Read-NtpKeys {
    # Returns key ID -> key from -Key entries and an ntpd or chrony key file.
    param ([string[]]$Key, [string]$KeyFile)
    $keyType = "$(Initialize-Ntp).NtpKey" -as [type]
    $text = [Collections.Generic.List[string]]::new()
    if ($KeyFile) {
        $path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($KeyFile)
        if (![IO.File]::Exists($path)) { throw "The key file $path doesn't exist." }
        $text.Add([IO.File]::ReadAllText($path))
    }
    foreach ($entry in $Key) { if ($entry) { $text.Add($entry) } }
    Invoke-NtpParser { $keyType::ParseKeys(($text -join "`n")) }
}

function Get-NtsServerCertificate {
    # Loads a PFX or PEM certificate and its private key, or makes an in-memory certificate for a lab.
    # Nothing is written to disk or to a certificate store.
    param ([string]$Certificate, [string]$CertificateKey, [securestring]$CertificatePassword, [Net.IPAddress]$ListenAddress)
    $certificates = "$(Initialize-Ntp).NtsCertificates" -as [type]
    if (!$Certificate) {
        if ($CertificateKey) { throw '-CertificateKey needs -Certificate with the matching certificate.' }
        $names = [Collections.Generic.List[string]]::new()
        $wildcard = $ListenAddress.Equals([Net.IPAddress]::Any) -or $ListenAddress.Equals([Net.IPAddress]::IPv6Any)
        if ($wildcard) {
            foreach ($adapter in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
                foreach ($ip in $adapter.GetIPProperties().UnicastAddresses) {
                    if ($ip.Address.AddressFamily -eq $ListenAddress.AddressFamily -and !$ip.Address.IsIPv6LinkLocal) { $names.Add($ip.Address.ToString()) }
                }
            }
        } else { $names.Add($ListenAddress.ToString()) }
        foreach ($name in [Net.Dns]::GetHostName(), 'localhost', '127.0.0.1', '::1') { if (!$names.Contains($name)) { $names.Add($name) } }
        $key = $null
        $leaf = $certificates::CreateEphemeral([string[]]$names, [ref]$key)
        return @{ Chain = [Security.Cryptography.X509Certificates.X509Certificate2[]]@($leaf); Key = $key; Ephemeral = $true; Names = $names }
    }
    $path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Certificate)
    if (![IO.File]::Exists($path)) { throw "The certificate file $path doesn't exist." }
    $extension = [IO.Path]::GetExtension($path).ToLowerInvariant()
    if ($extension -in '.pfx', '.p12') {
        if ($CertificateKey) { throw 'A PFX file already holds its private key. Remove -CertificateKey.' }
        $password = if ($CertificatePassword) { [Net.NetworkCredential]::new('', $CertificatePassword).Password } else { $null }
        $key = $null
        try { $chain = $certificates::LoadPfx($path, $password, [ref]$key) }
        catch {
            $detail = $_.Exception.GetBaseException()
            if ($detail -is [FormatException]) { throw $detail.Message }
            throw "Could not open $path. $($detail.Message) Check -CertificatePassword."
        }
        return @{ Chain = $chain; Key = $key; Ephemeral = $false }
    }
    $text = [IO.File]::ReadAllText($path)
    if ($CertificateKey) {
        $keyPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($CertificateKey)
        if (![IO.File]::Exists($keyPath)) { throw "The key file $keyPath doesn't exist." }
        $text += "`n" + [IO.File]::ReadAllText($keyPath)
    }
    $key = $null
    $chain = Invoke-NtpParser { $certificates::ReadPem($text, [ref]$key) }
    if (!$chain.Count) { throw "$path has no PEM certificate. Use a PEM file with a CERTIFICATE block, or a PFX file." }
    if (!$key) { throw "No private key was found for $path. Add the key to the PEM file, or pass it with -CertificateKey." }
    if (!$certificates::KeyMatches($chain[0], $key)) { throw "The private key doesn't belong to the first certificate in $path." }
    @{ Chain = $chain; Key = $key; Ephemeral = $false }
}

function Test-NtpInteractiveConsole {
    $Host.Name -eq 'ConsoleHost' -and [Environment]::UserInteractive -and
        ![Console]::IsInputRedirected -and ![Console]::IsOutputRedirected -and !(Test-NetworkTraceNonInteractive)
}

function Invoke-NtpQuery {
    <#
    .SYNOPSIS
    Query NTP servers and check their replies.
    .DESCRIPTION
    Maintains an association with each server and applies the RFC 5905 clock filter, selection,
    clustering and combining algorithms. Reports the combined offset, jitter, root distance and why
    each server was selected or rejected. The local clock is never changed.
    Full NTP collects an initial burst and keeps polling in an interactive terminal. Use -Sntp for a single exchange.
    .PARAMETER Server
    NTP server names or IP addresses, with an optional port such as 192.0.2.123:1123 or [2001:db8::123]:123.
    Use local for the servers this computer's time service uses. Names in the public NTP pool are skipped there, and queried only if you enter them.
    With no server, the command queries every server that DHCP supplied, starting with the default route's adapter.
    .PARAMETER UseDhcp
    With no server given, use the NTP servers from DHCP. On by default. Windows doesn't keep them, so the command asks the DHCP server with a
    DHCPINFORM message, which doesn't change the lease. Use -UseDhcp:$false to turn this off.
    .PARAMETER Sntp
    Send one request per server in each round and report every reply as received, without keeping associations.
    .PARAMETER Port
    Default UDP port for servers without one. Defaults to 123.
    .PARAMETER Version
    NTP version in the request. Defaults to 4.
    .PARAMETER TimeoutMs
    How long to wait for each reply. Defaults to 2000.
    .PARAMETER Fault
    Test settings that change the request, one per line, such as 'version 7' or 'transmit zero'. See the NTP documentation.
    .PARAMETER LocalAddress
    Send from this local address, such as a lab interface or a test address that a server's fault list matches.
    .PARAMETER Key
    A symmetric key as ID TYPE SECRET, such as '1 SHA1 HEX:0123...'. The request is signed and the reply's MAC is checked.
    Types are MD5, SHA1, SHA256, AES128CMAC, and AES256CMAC.
    .PARAMETER KeyFile
    An ntpd (ntp.keys) or chrony (chrony.keys) key file. Use -KeyId to choose a key when the file has several.
    .PARAMETER KeyId
    The key to sign with from -Key or -KeyFile.
    .PARAMETER Nts
    Use Network Time Security: run NTS key exchange over TLS 1.3, then send an authenticated request.
    .PARAMETER NtsPort
    TCP port for NTS key exchange. Defaults to 4460.
    .PARAMETER CertificateFingerprint
    Trust the NTS-KE server certificate with this SHA-256 fingerprint instead of checking its chain and name.
    .PARAMETER SkipCertificateCheck
    Accept any NTS-KE server certificate. Use only for lab servers.
    .PARAMETER FetchIssuers
    Allow the operating system to download missing issuer certificates during NTS validation. The report also shows whether the server's own chain was incomplete.
    .PARAMETER Count
    Number of reports. Full NTP defaults to 0 in an interactive terminal. The default is 1 with -AsObject,
    -Sntp, a downstream pipeline command, redirected console input or output, or a noninteractive host.
    In an interactive terminal, use -AsObject or -Count 1 when capturing a single report by assignment,
    in a parenthesized expression or with PowerShell's > operator. Use -Count 0 to stream results until stopped.
    .PARAMETER IntervalSeconds
    Set a fixed poll interval in seconds after the startup burst. Full NTP otherwise adapts its interval, starting at 64 seconds.
    Servers can request a slower interval. With -Sntp, this is the interval between rounds and defaults to 16 seconds.
    .PARAMETER AsObject
    Return results without terminal progress or warnings. Defaults to one report after startup in full NTP mode.
    Use -Count to change the number of reports, or -Count 0 to stream until stopped.
    .EXAMPLE
    Invoke-NtpQuery
    .EXAMPLE
    Invoke-NtpQuery 192.0.2.123, 198.51.100.123
    .EXAMPLE
    Invoke-NtpQuery 192.0.2.123 -Count 1
    .EXAMPLE
    Invoke-NtpQuery 192.0.2.123 -Sntp
    .EXAMPLE
    Invoke-NtpQuery 192.0.2.123 -Fault 'version 5'
    .EXAMPLE
    Invoke-NtpQuery nts.netnod.se -Nts
    .EXAMPLE
    Invoke-NtpQuery 192.0.2.123 -Key '1 SHA1 HEX:5A1C9EDB4F2B3C9D8E7F6A5B4C3D2E1F0A9B8C7D'
    #>
    [CmdletBinding()]
    param (
        [Parameter(Position = 0)][string[]]$Server,
        [bool]$UseDhcp = $true,
        [switch]$Sntp,
        [ValidateRange(1, 65535)][int]$Port = 123,
        [ValidateRange(1, 4)][int]$Version = 4,
        [ValidateRange(100, 60000)][int]$TimeoutMs = 2000,
        [string[]]$Fault,
        [Net.IPAddress]$LocalAddress,
        [string]$Key,
        [string]$KeyFile,
        [ValidateRange(1, [uint32]::MaxValue)][uint32]$KeyId,
        [switch]$Nts,
        [ValidateRange(1, 65535)][int]$NtsPort = 4460,
        [string]$CertificateFingerprint,
        [switch]$SkipCertificateCheck,
        [switch]$FetchIssuers,
        [ValidateRange(0, [int]::MaxValue)][int]$Count = 0,
        [ValidateRange(1, 86400)][double]$IntervalSeconds = 16,
        [switch]$AsObject,
        [Parameter(DontShow)][switch]$StreamSamples,
        [Parameter(DontShow)][Threading.CancellationToken]$StopToken = [Threading.CancellationToken]::None
    )

    $pipelineStopToken = Get-NetworkToolsPipelineStopToken $PSCmdlet
    $ErrorActionPreference = 'Stop'
    if (!$PSBoundParameters.ContainsKey('Count')) {
        if ($Sntp -or (!$StreamSamples -and ($AsObject -or
            $MyInvocation.PipelinePosition -lt $MyInvocation.PipelineLength -or !(Test-NtpInteractiveConsole)))) {
            $Count = 1
        }
    }
    $namespace = Initialize-Ntp
    $plan = ConvertFrom-NtpFaultText $Fault
    $options = ("$namespace.NtpQueryOptions" -as [type])::new()
    $options.Version = $Version
    $options.TimeoutMs = $TimeoutMs
    $options.Fault = $plan
    $options.LocalAddress = $LocalAddress
    $options.Nts = $Nts.IsPresent
    $options.NtsPort = $NtsPort
    $options.CertificateFingerprint = $CertificateFingerprint
    $options.SkipCertificateCheck = $SkipCertificateCheck.IsPresent
    $options.FetchIssuers = $FetchIssuers.IsPresent
    if (($Key -or $KeyFile) -and $Nts) { throw 'Choose -Nts or a symmetric key. NTS replaces the MAC with its own authentication.' }
    if ($FetchIssuers -and ($CertificateFingerprint -or $SkipCertificateCheck)) {
        throw '-FetchIssuers checks the certificate chain. Remove -CertificateFingerprint or -SkipCertificateCheck to use it.'
    }
    $options.Key = Select-NtpKey -Key $Key -KeyFile $KeyFile -KeyId $KeyId
    if (!$Nts -and ($CertificateFingerprint -or $SkipCertificateCheck -or $FetchIssuers -or $PSBoundParameters.ContainsKey('NtsPort'))) {
        throw 'Certificate and NTS port settings apply to NTS. Add -Nts.'
    }
    if ($plan) {
        $ntsRules = @($plan.Rules | Where-Object { $_.Keyword -match '^(nts|ke) ' })
        $macRules = @($plan.Rules | Where-Object { $_.Keyword -in 'mac', 'keyid' })
        if ($ntsRules.Count -and !$Nts) { throw "'$($ntsRules[0].Text)' changes an NTS request. Add -Nts." }
        if ($macRules.Count -and !$options.Key) { throw "'$($macRules[0].Text)' changes the MAC. Add -Key or -KeyFile." }
    }
    if ($plan -and !$AsObject) { foreach ($warning in $plan.Warnings) { Write-Warning $warning } }
    $sources = @{}
    $unique = @(foreach ($item in Resolve-NtpServerList $Server $UseDhcp) { $sources[$item.Server] = $item.Source; $item.Server })
    $failed = @{}
    $targets = [Collections.Generic.List[object]]::new()
    foreach ($name in $unique) {
        try {
            $endpoint = Resolve-NtpEndpoint $name $Port
            if ($sources[$name] -like 'DHCP on *' -and (!(Test-NtpDhcpAddress $endpoint.Address) -or
                ($endpoint.Address.IsIPv6LinkLocal -and !$endpoint.Address.ScopeId))) {
                throw "DHCP's NTP server '$name' did not resolve to a usable unicast address."
            }
            $targets.Add(@{ Name = $name; Endpoint = $endpoint })
        }
        catch { $failed[$name] = $_.Exception.Message }
    }
    $resultType = "$namespace.NtpQueryResult" -as [type]
    if ($Count -ne 1 -and $IntervalSeconds -lt 16) {
        $public = @($targets.Where({ !(Test-NtpPrivateAddress $_.Endpoint.Address) }))
        if ($public.Count -and !$AsObject) {
            Write-Warning "Polling $($public[0].Name) every $IntervalSeconds s. Public servers may answer polls more often than every 16 s with kiss-o'-death RATE, or stop answering."
        }
    }
    $publish = {
        param ($item)
        if ($Nts -and $item.Status -eq 'No reply' -and $item.Port -eq 123) {
            $item.Error += ' Key exchange succeeded, so the server is reachable. Some networks drop NTP packets larger than 48 bytes on UDP port 123, which blocks NTS but not plain NTP. Try another network, or a server that negotiates a different port.'
        }
        $item.Source = $sources[$item.Server]
        $output = [psobject]::AsPSObject($item)
        $output.PSObject.TypeNames.Insert(0, 'NetworkTools.NtpQueryResult')
        if ($item.ResultKind -eq 'Association') { $output.PSObject.TypeNames.Insert(0, 'NetworkTools.NtpAssociationResult') }
        if (!$AsObject) {
            if ($item.Error) { Write-Warning "$($item.Server): $($item.Error)" }
            if ($item.Nts -and $item.Nts.FetchedChainStatus -and $item.Nts.OfflineChainStatus -match 'PartialChain') {
                Write-Warning "$($item.Server): the offline chain could not locate issuer $($item.Nts.MissingIssuer). $($item.Nts.OfflineChainStatus). $($item.Nts.FetchedChainStatus). CA Issuers: $($item.Nts.CaIssuerUris -join ', ')"
            }
            foreach ($warning in $item.Warnings) { Write-Warning "$($item.Server): $warning" }
        }
        $output
    }
    if (!$Sntp) {
        $fullClientType = "$namespace.NtpFullClient" -as [type]
        $endpoints = @{}
        foreach ($target in $targets) { $endpoints[$target.Name] = $target.Endpoint }
        $addresses = [Net.IPEndPoint[]]::new($unique.Count)
        $errors = [string[]]::new($unique.Count)
        for ($i = 0; $i -lt $unique.Count; $i++) {
            $addresses[$i] = $endpoints[$unique[$i]]
            $errors[$i] = $failed[$unique[$i]]
        }
        $interval = if ($PSBoundParameters.ContainsKey('IntervalSeconds')) { $IntervalSeconds } else { 0 }
        $client = $fullClientType::new([string[]]$unique, $addresses, $errors, $options, $interval)
        $cancel = [Threading.CancellationTokenSource]::CreateLinkedTokenSource($StopToken, $pipelineStopToken)
        $task = $null
        try {
            $task = $client.Run($Count, $cancel.Token)
            do {
                if ($cancel.IsCancellationRequested) { return }
                $complete = $task.IsCompleted
                $reading = $null
                while ($client.TryTake([ref]$reading)) {
                    if ($reading.Sample) {
                        $sample = $reading.Sample
                        if (!$AsObject) {
                            $offset = if ($null -ne $sample.OffsetMs) { '  Offset {0:+0.###;-0.###;0} ms' -f $sample.OffsetMs }
                            Write-Information "Sample $($sample.Round)  $($sample.Server)  $($sample.Status)$offset" -InformationAction Continue
                        }
                        if ($StreamSamples) {
                            $sample.ResultKind = 'Sample'
                            & $publish $sample
                        }
                        continue
                    }
                    if (!$AsObject -and $reading.Results.Count) {
                        $system = $reading.Results[0].System
                        $summary = if ($system) {
                            $agreement = if ($system.CrossChecked) { "$($system.Survivors) of $($system.Associations) servers combined" }
                                else { 'not cross-checked' }
                            'System offset {0:+0.###;-0.###;0} ms  Jitter {1:0.###} ms  Root distance {2:0.###} ms  {3}' -f
                                $system.OffsetMs, $system.JitterMs, $system.RootDistanceMs, $agreement
                        } else { $reading.Results[0].SystemStatus }
                        Write-Information $summary -InformationAction Continue
                        if ($system) { Write-Information "Simulated clock  $($system.ClockAction)" -InformationAction Continue }
                    }
                    foreach ($result in $reading.Results) { & $publish $result }
                }
                if (!$complete) { $null = $task.Wait(100) }
            } until ($complete)
            $null = $task.GetAwaiter().GetResult()
        } catch {
            if (!$cancel.IsCancellationRequested) { throw $_.Exception.GetBaseException() }
        } finally {
            $cancel.Cancel()
            if ($task) { try { $null = $task.Wait(5000) } catch {} }
            $cancel.Dispose()
        }
        return
    }
    $clientType = "$namespace.NtpClient" -as [type]
    for ($round = 1; $Count -eq 0 -or $round -le $Count; $round++) {
        if ($StopToken.IsCancellationRequested -or $pipelineStopToken.IsCancellationRequested) { return }
        $started = [datetime]::UtcNow
        $options.Round = $round
        $results = @{}
        if ($targets.Count) {
            $cancel = [Threading.CancellationTokenSource]::CreateLinkedTokenSource($StopToken, $pipelineStopToken)
            $task = $null
            try {
                $task = $clientType::QueryAll([string[]]$targets.Name, [Net.IPEndPoint[]]$targets.Endpoint, $options, $cancel.Token)
                while (!$cancel.IsCancellationRequested -and !$task.Wait(100)) {}
                if ($cancel.IsCancellationRequested) { return }
                $index = 0
                foreach ($result in $task.Result) { $results[$targets[$index++].Name] = $result }
            } catch {
                if ($cancel.IsCancellationRequested) { return }
                throw $_.Exception.GetBaseException()
            } finally {
                $cancel.Cancel()
                if ($task) { try { $null = $task.Wait(500) } catch {} }
                $cancel.Dispose()
            }
        }
        foreach ($name in $unique) {
            $result = $results[$name]
            if (!$result) {
                $result = $resultType::new()
                $result.Server = $name
                $result.Status = 'Not resolved'
                $result.Error = $failed[$name]
                $result.Warnings = [string[]]@()
                $result.Faults = [string[]]@()
                $result.Authentication = 'None'
                $result.Round = $round
                $result.Time = $started
            }
            & $publish $result
        }
        if ($Count -ne 0 -and $round -ge $Count) { break }
        $next = $started.AddSeconds($IntervalSeconds)
        while ([datetime]::UtcNow -lt $next -and !$StopToken.IsCancellationRequested -and !$pipelineStopToken.IsCancellationRequested) {
            Start-Sleep -Milliseconds ([int][Math]::Min(200, [Math]::Max(1, ($next - [datetime]::UtcNow).TotalMilliseconds)))
        }
    }
}

function Test-NtpPrivateAddress {
    param ([Net.IPAddress]$Address)
    if ($Address.IsIPv4MappedToIPv6) { $Address = $Address.MapToIPv4() }
    if ([Net.IPAddress]::IsLoopback($Address)) { return $true }
    $bytes = $Address.GetAddressBytes()
    if ($Address.AddressFamily -eq 'InterNetwork') {
        return $bytes[0] -eq 10 -or ($bytes[0] -eq 172 -and ($bytes[1] -band 0xF0) -eq 16) -or ($bytes[0] -eq 192 -and $bytes[1] -eq 168) -or
            ($bytes[0] -eq 169 -and $bytes[1] -eq 254) -or ($bytes[0] -eq 100 -and ($bytes[1] -band 0xC0) -eq 64) -or
            ($bytes[0] -eq 192 -and $bytes[1] -eq 0 -and $bytes[2] -eq 2) -or ($bytes[0] -eq 198 -and ($bytes[1] -band 0xFE) -eq 18)
    }
    $Address.IsIPv6LinkLocal -or $Address.IsIPv6SiteLocal -or ($bytes[0] -band 0xFE) -eq 0xFC
}

function Resolve-NtpLiteralEndpoint {
    # An IP address with an optional port, for broadcast destinations and multicast groups. Host names aren't resolved.
    param ([string]$Text, [int]$DefaultPort, [string]$Purpose)
    $spec = Get-NtpEndpointSpec $Text $DefaultPort $Purpose
    [Net.IPEndPoint]::new($spec.Address, $spec.Port)
}

function Resolve-NtpMulticastGroup {
    param ([string]$Text, [int]$Port)

    $group = (Resolve-NtpLiteralEndpoint $Text $Port 'a multicast group').Address
    if (!$group.IsIPv6Multicast -and ($group.AddressFamily -ne 'InterNetwork' -or
        ($group.GetAddressBytes()[0] -band 0xF0) -ne 0xE0)) {
        throw "$group isn't a multicast address. NTP uses 224.0.1.1 and ff0X::101."
    }
    $group
}

function New-NtpServerSettings {
    param (
        [string]$TimeSource, [string[]]$Upstream, [int]$Stratum, [string]$ReferenceId, [double]$ClockOffsetSeconds,
        $StartTime, [bool]$Frozen, [double]$ClockRatePpm, [int]$UpstreamPollSeconds, [string[]]$Fault, [string[]]$FaultClient,
        [Collections.IDictionary]$Bound, [int]$Port, [string[]]$Key, [string]$KeyFile, [bool]$RequireAuthentication, [bool]$Nts,
        [int]$NtsPort, [string]$Certificate, [string]$CertificateKey, [securestring]$CertificatePassword, [Net.IPAddress]$ListenAddress,
        [bool]$ControlQueries, [string[]]$Broadcast, [int]$BroadcastIntervalSeconds, [int]$BroadcastTtl, [uint32]$BroadcastKeyId, [string[]]$BroadcastFault
    )
    $namespace = Initialize-Ntp
    $settings = ("$namespace.NtpServerSettings" -as [type])::new()
    $warnings = [Collections.Generic.List[string]]::new()
    $custom = @('ClockOffsetSeconds', 'StartTime', 'Frozen', 'ClockRatePpm').Where({ $Bound.Contains($_) })
    $identity = @('Stratum', 'ReferenceId').Where({ $Bound.Contains($_) })
    if (!$Bound.Contains('TimeSource') -or !$TimeSource) {
        $TimeSource = if ($Upstream) { 'Upstream' } elseif ($custom.Count) { 'Custom' } else { 'System' }
    }
    if ($TimeSource -eq 'Upstream') {
        if (!$Upstream) { throw 'Upstream mode needs servers to follow. Add -Upstream, for example -Upstream 192.0.2.123.' }
        if ($custom.Count) { throw "-$($custom[0]) sets a custom clock. Remove it, or use -TimeSource Custom without -Upstream." }
        if ($identity.Count) { throw "Upstream mode takes the stratum and reference ID from the upstream server. Remove -$($identity[0])." }
    } else {
        if ($Upstream) { throw "-Upstream needs -TimeSource Upstream. Remove -TimeSource $TimeSource or the upstream servers." }
        if ($TimeSource -eq 'System' -and $custom.Count) { throw "-$($custom[0]) needs -TimeSource Custom. Use -TimeSource Custom, or omit -TimeSource." }
    }
    if ($Bound.Contains('StartTime') -and $Bound.Contains('ClockOffsetSeconds')) {
        throw 'Choose -StartTime or -ClockOffsetSeconds. -StartTime sets the time directly.'
    }
    $settings.TimeSource = $TimeSource
    $settings.Stratum = $Stratum
    if ($Bound.Contains('UpstreamPollSeconds')) { $settings.UpstreamPollSeconds = $UpstreamPollSeconds }
    if ($ReferenceId) {
        $planType = "$namespace.FaultPlan" -as [type]
        $settings.ReferenceId = Invoke-NtpParser { $planType::ParseReferenceId($ReferenceId) }
        $ascii = $ReferenceId -notmatch '^\d+\.\d+\.\d+\.\d+$' -and $ReferenceId -notmatch '^hex'
        if ($Stratum -eq 1 -and !$ascii) { $warnings.Add('A stratum 1 reference ID is normally a short ASCII source name such as GPS, PPS, or LOCL.') }
        if ($Stratum -gt 1 -and $ascii) { $warnings.Add("At stratum $Stratum, clients expect the reference ID to be the IPv4 address of the upstream server.") }
    }
    if ($TimeSource -eq 'Custom') {
        $settings.ClockOffsetSeconds = $ClockOffsetSeconds
        $settings.Frozen = $Frozen
        $settings.ClockRatePpm = $ClockRatePpm
        if ($Bound.Contains('StartTime')) {
            $start = if ($StartTime -is [datetime]) { $StartTime } else {
                $parsed = [DateTimeOffset]::MinValue
                if (![DateTimeOffset]::TryParse([string]$StartTime, [cultureinfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$parsed)) {
                    throw "Enter the start time as an ISO 8601 UTC time, such as 2036-02-07T06:28:00Z."
                }
                $parsed.UtcDateTime
            }
            $settings.StartTime = if ($start.Kind -eq 'Unspecified') { [datetime]::SpecifyKind($start, 'Utc') } else { $start.ToUniversalTime() }
        }
        if ([Math]::Abs($ClockRatePpm) -gt 500) { $warnings.Add("A rate of $ClockRatePpm ppm exceeds the 500 ppm that RFC 5905 clients tolerate. They won't discipline to this clock.") }
        $now = [datetime]::UtcNow
        $served = if ($settings.StartTime) { $settings.StartTime } else { $now.AddSeconds($ClockOffsetSeconds) }
        $skew = ($served - $now).TotalSeconds
        if ([Math]::Abs($skew) -ge 1) {
            $direction = if ($skew -gt 0) { 'ahead of' } else { 'behind' }
            $warnings.Add("Every client is served a time $(Format-NtpDuration ([Math]::Abs($skew))) $direction this computer's clock.")
        }
        $timeType = "$namespace.NtpTime" -as [type]
        $era = $timeType::Era($served)
        if ($era -ne 0) { $warnings.Add("The served time is in NTP era $era. Clients without era handling read it as a date in the $(if ($era -gt 0) { '1900s' } else { 'far future' }).") }
    }
    if ($TimeSource -eq 'Upstream') {
        $endpoints = foreach ($name in $Upstream) { Resolve-NtpEndpoint $name 123 }
        $settings.Upstreams = [Net.IPEndPoint[]]@($endpoints)
        $settings.UpstreamNames = [string[]]@($Upstream)
    }
    if ($Key -or $KeyFile) { $settings.Keys = Read-NtpKeys -Key $Key -KeyFile $KeyFile }
    $settings.RequireAuthentication = $RequireAuthentication
    if ($RequireAuthentication -and !$settings.Keys.Count -and !$Nts) {
        throw '-RequireAuthentication needs a way to authenticate. Add -Key, -KeyFile, or -Nts.'
    }
    $ntsCertificate = $null
    if ($Nts) {
        $settings.Nts = $true
        $settings.NtsPort = $NtsPort
        $ntsCertificate = Get-NtsServerCertificate -Certificate $Certificate -CertificateKey $CertificateKey -CertificatePassword $CertificatePassword -ListenAddress $ListenAddress
        $settings.CertificateChain = $ntsCertificate.Chain
        $settings.CertificateKey = $ntsCertificate.Key
        if ($ntsCertificate.Ephemeral) {
            $warnings.Add("NTS uses a temporary self-signed certificate for $($ntsCertificate.Names -join ', '). Clients must trust its fingerprint, shown with the listening address, or the PEM certificate in the output.")
        } else {
            $leaf = $ntsCertificate.Chain[0]
            if ($leaf.NotAfter.ToUniversalTime() -lt [datetime]::UtcNow) { $warnings.Add("The NTS certificate expired on $($leaf.NotAfter.ToUniversalTime().ToString('u')). Clients reject it.") }
        }
    } elseif ($Certificate -or $CertificateKey -or $CertificatePassword) {
        throw 'Certificate settings apply to NTS. Add -Nts.'
    }
    $plan = ConvertFrom-NtpFaultText $Fault -Server
    if ($plan) {
        $ntsRules = @($plan.Rules | Where-Object { $_.Keyword -match '^(nts|ke) ' })
        if ($ntsRules.Count -and !$Nts) { throw "'$($ntsRules[0].Text)' changes NTS replies. Add -Nts." }
        $macRules = @($plan.Rules | Where-Object { $_.Keyword -in 'mac', 'keyid' -and $_.Text -notmatch '^mac\s+nak' })
        if ($macRules.Count -and !$settings.Keys.Count) { throw "'$($macRules[0].Text)' changes signed replies. Add -Key or -KeyFile with the keys clients use." }
    }
    $settings.ControlQueries = $ControlQueries
    if ($ControlQueries) {
        $warnings.Add('Control queries (mode 6) are answered for any client that reaches this server. Replies can be larger than requests, so keep the server on a lab network.')
    }
    $destinations = @(foreach ($entry in $Broadcast) { foreach ($item in $entry -split ',') { if ($item.Trim()) { Resolve-NtpLiteralEndpoint $item.Trim() 123 'a broadcast destination' } } })
    if ($destinations.Count) {
        $settings.Broadcasts = [Net.IPEndPoint[]]$destinations
        $settings.BroadcastIntervalSeconds = $BroadcastIntervalSeconds
        $settings.BroadcastTtl = $BroadcastTtl
        foreach ($destination in $destinations) {
            if ($destination.AddressFamily -ne $ListenAddress.AddressFamily) {
                throw "The broadcast destination $destination and the listen address $ListenAddress are different address families. Listen on an address of the same family."
            }
            $multicast = $destination.Address.IsIPv6Multicast -or ($destination.AddressFamily -eq 'InterNetwork' -and ($destination.Address.GetAddressBytes()[0] -band 0xF0) -eq 0xE0)
            if (($multicast -or $destination.Address.Equals([Net.IPAddress]::Broadcast)) -and [Net.IPAddress]::IsLoopback($ListenAddress)) {
                $warnings.Add("Broadcasts to $destination leave from the loopback address, so other devices won't receive them. Listen on a LAN address or 0.0.0.0.")
            }
        }
        if ($BroadcastKeyId) {
            if (!$settings.Keys.ContainsKey($BroadcastKeyId)) { throw "-BroadcastKeyId $BroadcastKeyId isn't one of the configured keys. Add it with -Key or -KeyFile." }
            $settings.BroadcastKeyId = $BroadcastKeyId
        }
        if ($BroadcastFault) {
            $broadcastPlan = ConvertFrom-NtpFaultText $BroadcastFault -Server
            if ($broadcastPlan) {
                $unsupported = @($broadcastPlan.Rules | Where-Object { $_.Keyword -match '^(nts|ke) ' -or $_.Keyword -in 'delay', 'hold', 'sourceport' })
                if ($unsupported.Count) { throw "'$($unsupported[0].Text)' doesn't apply to broadcasts. Broadcast faults take packet fields, timestamps, length, append, raw, mac, keyid, drop, and duplicate." }
                $settings.BroadcastFault = $broadcastPlan
                $warnings.Add("Every listener on $($destinations -join ', ') receives the faulted broadcasts, not only the devices you test.")
                foreach ($warning in $broadcastPlan.Warnings) { $warnings.Add("Broadcast fault - $warning") }
            }
        }
    } elseif ($BroadcastFault -or $BroadcastKeyId) { throw 'Broadcast settings need -Broadcast with at least one destination, such as 192.0.2.255 or 224.0.1.1.' }
    if ($plan -and !$FaultClient) {
        throw 'Faults apply only to the clients you list, so other clients keep getting correct time. Add -FaultClient with the device under test, for example -FaultClient 192.0.2.50.'
    }
    if ($FaultClient -and !$plan) { throw '-FaultClient selects which clients get faulted replies. Add -Fault with at least one setting, or remove -FaultClient.' }
    if ($plan) {
        $prefixType = "$namespace.NetworkPrefix" -as [type]
        $prefixes = foreach ($entry in $FaultClient) {
            foreach ($item in $entry -split ',') { if ($item.Trim()) { Invoke-NtpParser { $prefixType::Parse($item) } } }
        }
        $settings.FaultClients = @($prefixes)
        foreach ($prefix in $prefixes) {
            if ($prefix.PrefixLength -eq 0) { $warnings.Add("$prefix matches every $(if ($prefix.Network.AddressFamily -eq 'InterNetwork') { 'IPv4' } else { 'IPv6' }) client, so all of them get faulted replies.") }
        }
        $settings.Fault = $plan
        $clients = ($prefixes | ForEach-Object ToString) -join ', '
        foreach ($warning in $plan.Warnings) { $warnings.Add("Fault for $clients - $warning") }
    }
    @{ Settings = $settings; Warnings = $warnings.ToArray(); TimeSource = $TimeSource; Certificate = $ntsCertificate }
}

function Format-NtpDuration {
    param ([double]$Seconds)
    ("$(Initialize-Ntp).NtpTime" -as [type])::Duration($Seconds)
}

function Invoke-NtpServer {
    <#
    .SYNOPSIS
    Serve NTP time to clients until stopped.
    .DESCRIPTION
    Answers SNTP and NTP client requests over UDP. Serves this computer's clock, a custom clock, or this computer's clock
    corrected by the offset measured from upstream servers. The local clock is never changed.
    Faults make replies deliberately nonconforming for testing, and apply only to the clients in -FaultClient.
    Press Ctrl+C to stop the server.
    .PARAMETER ListenAddress
    IPv4 or IPv6 address of a local interface. Defaults to 127.0.0.1. Use 0.0.0.0 or :: to answer on every interface.
    Enter all four decimal octets for IPv4, without leading zeros.
    .PARAMETER Port
    UDP port. Defaults to 123. Use 0 to have the operating system choose one.
    .PARAMETER TimeSource
    System serves this computer's clock, Upstream follows -Upstream servers, and Custom serves a clock set with
    -StartTime, -ClockOffsetSeconds, -Frozen, or -ClockRatePpm. Inferred from the other parameters when omitted.
    .PARAMETER Upstream
    NTP servers to follow in Upstream mode. The full NTP client filters and combines their samples before the server advertises synchronized time.
    .PARAMETER Stratum
    Stratum for System and Custom modes. Defaults to 1.
    .PARAMETER ReferenceId
    Reference ID for System and Custom modes, such as GPS, or an IPv4 address. Defaults to LOCL.
    .PARAMETER ClockOffsetSeconds
    Serve this computer's clock shifted by this many seconds.
    .PARAMETER StartTime
    Serve this time when the server starts, then let it advance. Include Z or an offset to make the time zone explicit.
    .PARAMETER Frozen
    Serve the same time in every reply.
    .PARAMETER ClockRatePpm
    Make the custom clock run fast (positive) or slow (negative) by this many parts per million.
    .PARAMETER UpstreamPollSeconds
    Fixed poll interval after the startup burst. By default the upstream associations adapt their poll intervals, starting at 64 seconds.
    .PARAMETER Fault
    Test settings, one per line, such as 'stratum 0', 'origin random', or 'drop 30%'. See the NTP documentation.
    .PARAMETER FaultClient
    Client addresses or prefixes that get faulted replies. Required with -Fault.
    .PARAMETER Key
    Symmetric keys as ID TYPE SECRET entries, such as '1 SHA1 HEX:0123...'. Requests signed with a listed key get signed replies.
    .PARAMETER KeyFile
    An ntpd (ntp.keys) or chrony (chrony.keys) key file.
    .PARAMETER RequireAuthentication
    Ignore requests that aren't signed with a configured key or protected by NTS.
    .PARAMETER Nts
    Offer Network Time Security: NTS key exchange over TLS 1.3 on -NtsPort, and authenticated NTP.
    .PARAMETER NtsPort
    TCP port for NTS key exchange. Defaults to 4460.
    .PARAMETER Certificate
    PFX or PEM certificate for NTS key exchange. Without it, the server makes a temporary self-signed certificate in memory.
    .PARAMETER CertificateKey
    PEM private key for a PEM certificate that doesn't include its key.
    .PARAMETER CertificatePassword
    Password for a PFX certificate.
    .PARAMETER ControlQueries
    Answer mode 6 control queries (readstat and readvar) from tools such as ntpq. Off by default.
    .PARAMETER Broadcast
    Send broadcast (mode 5) packets to these addresses, such as 192.0.2.255, 255.255.255.255, 224.0.1.1, or ff02::101, with an optional port.
    .PARAMETER BroadcastIntervalSeconds
    Seconds between broadcasts. Defaults to 64.
    .PARAMETER BroadcastTtl
    Multicast time to live (hop limit). Defaults to 1.
    .PARAMETER BroadcastKeyId
    Sign broadcasts with this configured key.
    .PARAMETER BroadcastFault
    Test settings for broadcasts, one per line. Every listener receives them, not only the devices you test.
    .PARAMETER AsObject
    Write events without writing configuration warnings to the warning stream.
    .EXAMPLE
    Invoke-NtpServer -ListenAddress 192.0.2.1
    .EXAMPLE
    Invoke-NtpServer -ListenAddress 192.0.2.1 -Broadcast 192.0.2.255 -BroadcastIntervalSeconds 16
    .EXAMPLE
    Invoke-NtpServer -ListenAddress 192.0.2.1 -Nts -Certificate ./ntp.pfx -CertificatePassword (Read-Host -AsSecureString)
    .EXAMPLE
    Invoke-NtpServer -ListenAddress 192.0.2.1 -KeyFile ./ntp.keys -RequireAuthentication
    .EXAMPLE
    Invoke-NtpServer -ListenAddress 192.0.2.1 -Upstream 192.0.2.123, 198.51.100.123
    .EXAMPLE
    Invoke-NtpServer -ListenAddress 192.0.2.1 -StartTime 2036-02-07T06:27:00Z
    .EXAMPLE
    Invoke-NtpServer -ListenAddress 192.0.2.1 -Fault 'kiss RATE' -FaultClient 192.0.2.50
    #>
    [CmdletBinding()]
    param (
        [string]$ListenAddress = '127.0.0.1',
        [ValidateRange(0, 65535)][int]$Port = 123,
        [ValidateSet('System', 'Upstream', 'Custom')][string]$TimeSource,
        [string[]]$Upstream,
        [ValidateRange(1, 15)][int]$Stratum = 1,
        [string]$ReferenceId,
        [double]$ClockOffsetSeconds,
        $StartTime,
        [switch]$Frozen,
        [double]$ClockRatePpm,
        [ValidateRange(16, 86400)][int]$UpstreamPollSeconds = 64,
        [string[]]$Fault,
        [string[]]$FaultClient,
        [string[]]$Key,
        [string]$KeyFile,
        [switch]$RequireAuthentication,
        [switch]$Nts,
        [ValidateRange(0, 65535)][int]$NtsPort = 4460,
        [string]$Certificate,
        [string]$CertificateKey,
        [securestring]$CertificatePassword,
        [switch]$ControlQueries,
        [string[]]$Broadcast,
        [ValidateRange(1, 3600)][int]$BroadcastIntervalSeconds = 64,
        [ValidateRange(1, 255)][int]$BroadcastTtl = 1,
        [ValidateRange(1, [uint32]::MaxValue)][uint32]$BroadcastKeyId,
        [string[]]$BroadcastFault,
        [switch]$AsObject,
        [Parameter(DontShow)][Threading.CancellationToken]$StopToken = [Threading.CancellationToken]::None,
        [Parameter(DontShow)]$ElevationGrant,
        [Parameter(DontShow)][switch]$NoElevationPrompt
    )

    $pipelineStopToken = Get-NetworkToolsPipelineStopToken $PSCmdlet
    $ErrorActionPreference = 'Stop'
    $bound = @{}
    foreach ($parameter in $PSBoundParameters.Keys) {
        $value = $PSBoundParameters[$parameter]
        if ($null -eq $value -or ($value -is [string] -and $value -eq '') -or ($value -is [switch] -and !$value)) { continue }
        $bound[$parameter] = $value
    }
    $listenIP = ConvertTo-NetworkInput $ListenAddress '-ListenAddress'
    $Upstream = @($Upstream | ForEach-Object { $_ -split ',' } | ForEach-Object Trim | Where-Object { $_ })
    $portLease = $portStop = $null
    try {
        $config = New-NtpServerSettings -TimeSource $TimeSource -Upstream $Upstream -Stratum $Stratum -ReferenceId $ReferenceId `
            -ClockOffsetSeconds $ClockOffsetSeconds -StartTime $StartTime -Frozen $Frozen.IsPresent -ClockRatePpm $ClockRatePpm `
            -UpstreamPollSeconds $UpstreamPollSeconds -Fault $Fault -FaultClient $FaultClient -Bound $bound -Port $Port `
            -Key $Key -KeyFile $KeyFile -RequireAuthentication $RequireAuthentication.IsPresent -Nts $Nts.IsPresent -NtsPort $NtsPort `
            -Certificate $Certificate -CertificateKey $CertificateKey -CertificatePassword $CertificatePassword -ListenAddress $listenIP `
            -ControlQueries $ControlQueries.IsPresent -Broadcast $Broadcast -BroadcastIntervalSeconds $BroadcastIntervalSeconds -BroadcastTtl $BroadcastTtl `
            -BroadcastKeyId $BroadcastKeyId -BroadcastFault $BroadcastFault
        $namespace = Initialize-Ntp
        foreach ($endpoint in $config.Settings.Upstreams) {
            $self = $endpoint.Port -eq $Port -and ($endpoint.Address.Equals($listenIP) -or
                ([Net.IPAddress]::IsLoopback($endpoint.Address) -and ([Net.IPAddress]::IsLoopback($listenIP) -or $listenIP.Equals([Net.IPAddress]::Any) -or $listenIP.Equals([Net.IPAddress]::IPv6Any))))
            if ($self) { throw "The upstream server $endpoint is this server. Choose a different upstream server or port." }
        }
        if (!$AsObject) { foreach ($warning in $config.Warnings) { Write-Warning $warning } }
        $serverType = "$namespace.NtpServer" -as [type]
        $requestedPorts = @($Port; if ($Nts) { $NtsPort }; if ($config.Settings.Fault.SourcePort) { $config.Settings.Fault.SourcePort })
        $restrictedPort = $requestedPorts.Where({ Test-NetworkToolsProtectedPort $_ }, 'First')
        if ($restrictedPort.Count) {
            $portLease = New-NetworkToolsProtectedPortLease $restrictedPort[0] $ElevationGrant -NoElevationPrompt:$NoElevationPrompt
            $portStop = [Threading.CancellationTokenSource]::CreateLinkedTokenSource($StopToken, $portLease.StopRequested)
            $StopToken = $portStop.Token
            $factory = $portLease.LinuxSocketFactory((Get-UdpServerBindAccess).firstUnprivilegedPort)
            $server = $serverType::new($listenIP, $Port, $config.Settings, $null, $factory)
        }
        else { $server = $serverType::new($listenIP, $Port, $config.Settings) }
    }
    catch {
        if ($portStop) { $portStop.Dispose() }
        if ($portLease) { $portLease.Dispose() }
        $cause = $_.Exception.GetBaseException()
        if ($cause -is [Net.Sockets.SocketException]) {
            $endpointText = [Net.IPEndPoint]::new($listenIP, $Port)
            switch ($cause.SocketErrorCode) {
                'AddressAlreadyInUse' {
                    $udpFree = $true
                    try { $probe = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new($listenIP, $Port)); $probe.Dispose() } catch { $udpFree = $Port -eq 0 }
                    if ($Nts -and $udpFree) { throw "Could not start NTS key exchange on TCP $([Net.IPEndPoint]::new($listenIP, $NtsPort)). Another program is using the port. Choose a different -NtsPort." }
                    throw "Could not start NTP on $endpointText. $(Get-NtpPortOwnerMessage $Port) Or choose a different -Port."
                }
                'AccessDenied' {
                    if ($IsLinux) {
                        $access = Get-UdpServerBindAccess
                        throw (Get-UdpServerBindMessage $Port $access.firstUnprivilegedPort)
                    }
                    throw "Could not start NTP on $endpointText. $(Get-NtpPortOwnerMessage $Port)"
                }
                'AddressNotAvailable' { throw "$listenIP isn't an address on this computer. Choose a local interface address, or 127.0.0.1." }
            }
            throw "Could not start NTP on $endpointText. $($cause.Message)"
        }
        throw
    }
    try {
        $listening = ("$namespace.NtpServerEvent" -as [type])::new()
        $listening.Time = [datetime]::UtcNow
        $listening.Event = 'Listening'
        $listening.Endpoint = $server.Endpoint.ToString()
        $listening.Summary = "Listening on $($server.Endpoint) over UDP. $($server.Describe())."
        $notes = [Collections.Generic.List[string]]::new()
        if ($server.NtsEndpoint) {
            $listening.NtsEndpoint = $server.NtsEndpoint.ToString()
            $fingerprint = ("$namespace.NtsCertificates" -as [type])::Fingerprint($config.Certificate.Chain[0])
            $listening.Summary += " NTS key exchange on TCP $($server.NtsEndpoint)."
            $notes.Add("NTS certificate SHA-256 fingerprint: $fingerprint")
        }
        if ($config.Settings.Keys.Count) {
            $notes.Add("Keys: $(@($config.Settings.Keys.Values | Sort-Object Id | ForEach-Object { "$($_.Id) ($($_.Type))" }) -join ', ')$(if ($RequireAuthentication) { '. Unauthenticated requests are ignored.' })")
        }
        $listening.Warnings = $config.Warnings
        $listening.Faults = if ($config.Settings.Fault) { [string[]]$config.Settings.Fault.Rules.Text } else { [string[]]@() }
        if ($config.Settings.Fault) { $notes.Add("Faulted clients: $(($config.Settings.FaultClients | ForEach-Object ToString) -join ', ')") }
        if ($config.Settings.Broadcasts.Count) {
            $notes.Add("Broadcasting to $(($config.Settings.Broadcasts | ForEach-Object ToString) -join ', ') every $BroadcastIntervalSeconds s$(if ($config.Settings.BroadcastKeyId) { ", signed with key $($config.Settings.BroadcastKeyId)" }).")
        }
        if ($ControlQueries) { $notes.Add('Answering control queries (mode 6).') }
        $listening.Notes = $notes.ToArray()
        $output = [psobject]::AsPSObject($listening)
        if ($server.NtsEndpoint) {
            $output | Add-Member -NotePropertyName CertificateFingerprint -NotePropertyValue $fingerprint
            $output | Add-Member -NotePropertyName CertificatePem -NotePropertyValue (("$namespace.NtsCertificates" -as [type])::Pem($config.Certificate.Chain[0]))
        }
        $output.PSObject.TypeNames.Insert(0, 'NetworkTools.NtpServerEvent')
        $output
        while (!$StopToken.IsCancellationRequested -and !$pipelineStopToken.IsCancellationRequested) {
            if ($server.Error) { throw $server.Error }
            $activity = $server.NextEvent()
            if (!$activity) { Start-Sleep -Milliseconds 50; continue }
            $output = [psobject]::AsPSObject($activity)
            $output.PSObject.TypeNames.Insert(0, 'NetworkTools.NtpServerEvent')
            $output
        }
        Assert-NetworkToolsLeaseAvailable $portLease
    } catch {
        Assert-NetworkToolsLeaseAvailable $portLease
        throw
    } finally {
        $server.Dispose()
        if ($portStop) { $portStop.Dispose() }
        if ($portLease) { $portLease.Dispose() }
    }
}

function Select-NtpKey {
    # Picks one key from -Key or -KeyFile for a client, or returns $null when neither is given.
    param ([string]$Key, [string]$KeyFile, [uint32]$KeyId)
    if (!$Key -and !$KeyFile) {
        if ($KeyId) { throw '-KeyId selects a key from -Key or -KeyFile. Add one of them.' }
        return $null
    }
    $keys = Read-NtpKeys -Key $Key -KeyFile $KeyFile
    if ($KeyId) {
        if (!$keys.ContainsKey($KeyId)) { throw "Key ID $KeyId isn't in the key list. Available IDs: $(@($keys.Keys | Sort-Object) -join ', ')." }
        return $keys[$KeyId]
    }
    if ($keys.Count -eq 1) { return @($keys.Values)[0] }
    if ($keys.Count -eq 0) { throw 'The key list is empty. Add an entry such as 1 SHA1 HEX:0123456789ABCDEF0123456789ABCDEF01234567.' }
    throw "The key list has $($keys.Count) keys. Choose one with -KeyId: $(@($keys.Keys | Sort-Object) -join ', ')."
}

function Invoke-NtpControlQuery {
    <#
    .SYNOPSIS
    Read an NTP server's system and peer variables with mode 6 control queries.
    .DESCRIPTION
    Sends READSTAT and READVAR control messages (RFC 9327), as ntpq does, and reports the server's own state and each
    association: what it synchronizes to, reachability, offset, delay, and jitter. Many servers refuse control queries
    from other hosts. Nothing on the server or this computer is changed.
    .PARAMETER Server
    NTP server name or IP address, with an optional port.
    .PARAMETER Port
    UDP port when the server has none. Defaults to 123.
    .PARAMETER AssociationId
    Read only these associations instead of the system variables and every association.
    .PARAMETER Variable
    Read only these variable names, such as offset, stratum, or refid.
    .PARAMETER Key
    A symmetric key as ID TYPE SECRET, for servers that require authenticated control queries.
    .PARAMETER KeyFile
    An ntpd or chrony key file. Use -KeyId to choose a key when the file has several.
    .PARAMETER KeyId
    The key to sign with from -Key or -KeyFile.
    .PARAMETER Version
    NTP version in the control messages. Defaults to 2, as ntpq uses.
    .PARAMETER TimeoutMs
    How long to wait for each reply. Defaults to 2000.
    .PARAMETER AsObject
    Return the result without writing warnings.
    .EXAMPLE
    Invoke-NtpControlQuery 192.0.2.1
    .EXAMPLE
    Invoke-NtpControlQuery 192.0.2.1 -Variable offset, stratum, refid
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory, Position = 0)][string]$Server,
        [ValidateRange(1, 65535)][int]$Port = 123,
        [ValidateRange(1, 65534)][int[]]$AssociationId,
        [string[]]$Variable,
        [string]$Key,
        [string]$KeyFile,
        [ValidateRange(1, [uint32]::MaxValue)][uint32]$KeyId,
        [ValidateRange(1, 4)][int]$Version = 2,
        [ValidateRange(100, 60000)][int]$TimeoutMs = 2000,
        [switch]$AsObject,
        [Parameter(DontShow)][Threading.CancellationToken]$StopToken = [Threading.CancellationToken]::None
    )

    $ErrorActionPreference = 'Stop'
    $namespace = Initialize-Ntp
    $signingKey = Select-NtpKey -Key $Key -KeyFile $KeyFile -KeyId $KeyId
    $names = @($Variable | ForEach-Object { $_ -split ',' } | ForEach-Object Trim | Where-Object { $_ })
    foreach ($name in $names) {
        if ($name -notmatch '^[A-Za-z0-9_.\-]{1,64}$') { throw "'$name' isn't a valid variable name. Use names such as offset or stratum." }
    }
    $endpoint = Resolve-NtpEndpoint $Server $Port
    $clientType = "$namespace.NtpControlClient" -as [type]
    $pipelineStopToken = Get-NetworkToolsPipelineStopToken $PSCmdlet
    $cancel = [Threading.CancellationTokenSource]::CreateLinkedTokenSource($StopToken, $pipelineStopToken)
    try {
        $result = $clientType::Query($Server, $endpoint, $TimeoutMs, $signingKey, $(if ($AssociationId) { [int[]]$AssociationId } else { $null }), [string[]]$names, $Version, $cancel.Token)
    } catch {
        if ($cancel.IsCancellationRequested) { return }
        throw $_.Exception.GetBaseException()
    } finally {
        $cancel.Dispose()
    }
    $output = [psobject]::AsPSObject($result)
    $output.PSObject.TypeNames.Insert(0, 'NetworkTools.NtpControlResult')
    if (!$AsObject) {
        if ($result.Error) { Write-Warning "$($result.Server): $($result.Error)" }
        foreach ($warning in $result.Warnings) { Write-Warning "$($result.Server): $warning" }
    }
    $output
}

function Invoke-NtpListener {
    <#
    .SYNOPSIS
    Listen for broadcast and multicast NTP (mode 5) packets and check them.
    .DESCRIPTION
    Receives NTP packets on a UDP port, joins any multicast groups you list, and reports each packet's source, decoded
    fields, and the checks a broadcast client applies. The offset shown is the sender's time minus this computer's
    receive time, without a delay correction. The local clock is never changed. Press Ctrl+C to stop.
    .PARAMETER ListenAddress
    Local address to receive on. Defaults to 0.0.0.0, which receives broadcasts on every IPv4 interface.
    Enter all four decimal octets for IPv4, without leading zeros.
    .PARAMETER Port
    UDP port. Defaults to 123.
    .PARAMETER MulticastGroup
    Multicast groups to join, such as 224.0.1.1 or ff02::101.
    .PARAMETER InterfaceAddress
    Local IPv4 address of the interface that joins IPv4 multicast groups. Defaults to the system's choice.
    .PARAMETER Key
    Symmetric keys as ID TYPE SECRET entries, to verify signed broadcasts.
    .PARAMETER KeyFile
    An ntpd or chrony key file, to verify signed broadcasts.
    .PARAMETER Count
    Stop after this many packets. Defaults to 0, which listens until stopped.
    .PARAMETER AsObject
    Write packets without writing warnings to the warning stream.
    .EXAMPLE
    Invoke-NtpListener
    .EXAMPLE
    Invoke-NtpListener -MulticastGroup 224.0.1.1 -InterfaceAddress 192.0.2.10
    #>
    [CmdletBinding()]
    param (
        [string]$ListenAddress = '0.0.0.0',
        [ValidateRange(0, 65535)][int]$Port = 123,
        [string[]]$MulticastGroup,
        [Net.IPAddress]$InterfaceAddress,
        [string[]]$Key,
        [string]$KeyFile,
        [ValidateRange(0, [int]::MaxValue)][int]$Count = 0,
        [switch]$AsObject,
        [Parameter(DontShow)][Threading.CancellationToken]$StopToken = [Threading.CancellationToken]::None,
        [Parameter(DontShow)]$ElevationGrant,
        [Parameter(DontShow)][switch]$NoElevationPrompt
    )

    $pipelineStopToken = Get-NetworkToolsPipelineStopToken $PSCmdlet
    $ErrorActionPreference = 'Stop'
    $listenIP = ConvertTo-NetworkInput $ListenAddress '-ListenAddress'
    $namespace = Initialize-Ntp
    $groups = @(foreach ($entry in $MulticastGroup) {
        foreach ($item in $entry -split ',') {
            if (!$item.Trim()) { continue }
            $group = Resolve-NtpMulticastGroup $item.Trim() $Port
            if ($group.AddressFamily -ne $listenIP.AddressFamily) { throw "Listen on an IPv6 address such as :: to join $group." }
            $group
        }
    })
    $listenerType = "$namespace.NtpListener" -as [type]
    $portLease = $portStop = $null
    try {
        $preBound = $null
        if (Test-NetworkToolsProtectedPort $Port) {
            $portLease = New-NetworkToolsProtectedPortLease $Port $ElevationGrant -NoElevationPrompt:$NoElevationPrompt
            $portStop = [Threading.CancellationTokenSource]::CreateLinkedTokenSource($StopToken, $portLease.StopRequested)
            $StopToken = $portStop.Token
            $preBound = $portLease.OpenLinuxSocket([Net.IPEndPoint]::new($listenIP, $Port), $false, 'ReuseAddress', 0)
        }
        $keys = if ($Key -or $KeyFile) { Read-NtpKeys -Key $Key -KeyFile $KeyFile } else { $null }
        $listener = $listenerType::new($listenIP, $Port, [Net.IPAddress[]]$groups, $InterfaceAddress, $keys, $preBound)
    }
    catch {
        if ($preBound) { $preBound.Dispose() }
        if ($portStop) { $portStop.Dispose() }
        if ($portLease) { $portLease.Dispose() }
        $cause = $_.Exception.GetBaseException()
        if ($cause -is [Net.Sockets.SocketException]) {
            $endpointText = [Net.IPEndPoint]::new($listenIP, $Port)
            if ($IsLinux -and $cause.SocketErrorCode -eq 'AccessDenied') {
                $access = Get-UdpServerBindAccess
                throw (Get-UdpServerBindMessage $Port $access.firstUnprivilegedPort)
            }
            if ($cause.SocketErrorCode -in 'AddressAlreadyInUse', 'AccessDenied') { throw "Could not listen on $endpointText. $(Get-NtpPortOwnerMessage $Port) Or choose a different -Port." }
            throw "Could not listen on $endpointText. $($cause.Message)"
        }
        throw
    }
    try {
        $eventType = "$namespace.NtpListenerEvent" -as [type]
        $listening = $eventType::new()
        $listening.Time = [datetime]::UtcNow
        $listening.Summary = "Listening on $($listener.Endpoint)$(if ($groups) { " in $($groups -join ', ')" })."
        $listening.Authentication = if ($keys) { "Keys: $(@($keys.Keys | Sort-Object) -join ', ')" } else { 'None' }
        $listening.Warnings = [string[]]@()
        $output = [psobject]::AsPSObject($listening)
        $output.PSObject.TypeNames.Insert(0, 'NetworkTools.NtpListenerEvent')
        $output
        $received = 0
        while (!$StopToken.IsCancellationRequested -and !$pipelineStopToken.IsCancellationRequested -and ($Count -eq 0 -or $received -lt $Count)) {
            if ($listener.Error) { throw $listener.Error }
            $packet = $listener.NextEvent()
            if (!$packet) { Start-Sleep -Milliseconds 50; continue }
            $received++
            $output = [psobject]::AsPSObject($packet)
            $output.PSObject.TypeNames.Insert(0, 'NetworkTools.NtpListenerEvent')
            if (!$AsObject) { foreach ($warning in $packet.Warnings) { Write-Warning "$($packet.Source): $warning" } }
            $output
        }
        Assert-NetworkToolsLeaseAvailable $portLease
    } catch {
        Assert-NetworkToolsLeaseAvailable $portLease
        throw
    } finally {
        $listener.Dispose()
        if ($portStop) { $portStop.Dispose() }
        if ($portLease) { $portLease.Dispose() }
    }
}

#endregion NTP
