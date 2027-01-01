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
    catch [OperationCanceledException] { throw }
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
        $Session.StopToken.ThrowIfCancellationRequested()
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
        $Session.StopToken.ThrowIfCancellationRequested()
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
        $Session.StopToken.ThrowIfCancellationRequested()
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
            $restarted = $null -ne $second -and $null -ne $first.UpTime -and $null -ne $second.UpTime -and $second.UpTime -lt $first.UpTime
            if ($restarted) {
                Write-Warning "The SNMP agent restarted during the sample on $ComputerName. Rates and deltas are unavailable."
            }

            foreach ($entry in $interfaces) {
                $now = $latest.Counters[$entry.Index]
                $before = $first.Counters[$entry.Index]
                $inBps = $null
                $outBps = $null
                $deltas = @{}
                if ($second -and $elapsed -gt 0 -and -not $restarted) {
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
