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
                foreach ($field in $script:BandwidthErrorFields) { $sum += [double](Get-BandwidthErrorValue $_ $field $totals) }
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
                foreach ($field in $script:BandwidthErrorFields) { $sum += [double](Get-BandwidthErrorValue $row $field $totals) }
                $line += ' ' + (& $errorCell $sum (Test-BandwidthFlash $row $script:BandwidthErrorFields $now) 7)
            }
        }
        $lines.Add($line)
    }
    return , $lines.ToArray()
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
        $sum[$field] = [double](($State.Rows | ForEach-Object { [double](Get-BandwidthErrorValue $_ $field $totals) } | Measure-Object -Sum).Sum)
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

function Invoke-BandwidthMonitorKey {
    # Applies a keypress to the monitor state. Returns $false when the monitor should exit.
    param ([hashtable]$State, [System.ConsoleKeyInfo]$Key)

    $scroll = Invoke-NetworkToolsScrollKey $State $Key
    if ($null -ne $scroll) { return $scroll }

    switch ($Key.Key) {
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

    Keys:
    - q/Esc quit
    - v cycle view (grid/errors/list)
    - s cycle sort (index/name/in/out/total/errors)
    - l toggle log scale
    - a cycle averaging window
    - +/- poll faster/slower
    - d show every interface (not just up or physical ones)
    - e toggle error totals vs since-start
    - n toggle keeping the start/end of long names
    - r reset since-start counts and peaks
    - arrows/PgUp/PgDn/Home/End scroll

    The live display requires an interactive terminal. Use -AsObject to stream structured monitor snapshots.
    Press Ctrl+C or select Stop in the web UI to cancel discovery or a pending poll without waiting for SNMP retries.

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
        [int]$Retries = 1,
        [Parameter(DontShow)][Threading.CancellationToken]$StopToken = [Threading.CancellationToken]::None
    )

    $pipelineStopToken = Get-NetworkToolsPipelineStopToken $PSCmdlet
    $pipelineStopToken ??= [Threading.CancellationToken]::None
    if (!$AsObject -and -not (Test-BandwidthMonitorTerminal)) {
        throw 'Invoke-BandwidthMonitor needs an interactive terminal. Use Get-SnmpInterface -SampleSeconds for scripted output.'
    }

    $sessionParameters = Get-SnmpSessionParameter -BoundParameters $PSBoundParameters
    $sessionParameters['Retries'] = $Retries
    $session = $null
    $escape = [char]27
    $screenActive = $false
    $controlCChanged = $false
    $encodingChanged = $false

    $cancel = [Threading.CancellationTokenSource]::CreateLinkedTokenSource($StopToken, $pipelineStopToken)
    try {
        if ($cancel.IsCancellationRequested) { return }
        $session = New-SnmpSession @sessionParameters -StopToken $cancel.Token
        # Let the host stop the pipeline during discovery and every poll.
        if (!$AsObject -and [Console]::TreatControlCAsInput) {
            [Console]::TreatControlCAsInput = $false
            $controlCChanged = $true
        }
        if (!$AsObject) { Write-Host "Discovering interfaces on $ComputerName ($($session.VersionLabel))..." }
        $inventory = Get-SnmpInterfaceInventory -Session $session -IncludeHostResources
        $cancel.Token.ThrowIfCancellationRequested()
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
                $cancel.Token.ThrowIfCancellationRequested()
                Update-BandwidthMonitorState -State $state -Sample $sample
                $state.LastError = $null
            }
            catch [OperationCanceledException] { throw }
            catch {
                $state.LastError = "$(Get-Date -Format 'HH:mm:ss') $($_.Exception.Message)"
            }
            $state.PollMs = $watch.ElapsedMilliseconds
        }

        if ($AsObject) {
            while (!$cancel.IsCancellationRequested) {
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
                if ($cancel.IsCancellationRequested) { return }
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
                $wait = [int][Math]::Max(50, $IntervalSeconds * 1000 - $state.PollMs)
                if ($pipelineStopToken.CanBeCanceled) {
                    [void]$cancel.Token.WaitHandle.WaitOne($wait)
                } elseif (!$StopToken.CanBeCanceled) {
                    Start-Sleep -Milliseconds $wait
                } else {
                    # Older hosts cannot signal the external token when Stop-Job stops this pipeline.
                    $pause = [Diagnostics.Stopwatch]::StartNew()
                    while (($remaining = $wait - [int]$pause.ElapsedMilliseconds) -gt 0) {
                        if ($PSCmdlet.Stopping -or $cancel.Token.WaitHandle.WaitOne([Math]::Min(100, $remaining))) { return }
                    }
                }
            }
            return
        }
        & $poll
        $nextPoll = $session.Clock.Elapsed.TotalSeconds + $state.IntervalSeconds

        $savedEncoding = [Console]::OutputEncoding
        [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
        $encodingChanged = $true
        # Restore the screen if the write stops after only part of the sequence.
        $screenActive = $true
        [Console]::Write("$escape[?1049h$escape[?25l$escape[2J")

        $lastSize = ''
        $dirty = $true
        $running = $true
        while ($running -and !$cancel.IsCancellationRequested) {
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
                Write-NetworkToolsTerminalFrame $lines $height
                $dirty = $false
            }

            $wait = [int][Math]::Min(50, [Math]::Max(5, ($nextPoll - $session.Clock.Elapsed.TotalSeconds) * 1000))
            Start-Sleep -Milliseconds $wait
        }
    }
    catch [OperationCanceledException] {
        # The web UI marks a clean exit with a cancelled token as Stopped.
        if (!$cancel.IsCancellationRequested) { throw }
    }
    finally {
        try {
            $cancel.Dispose()
            Close-SnmpSession -Session $session
        }
        finally {
            try {
                if ($screenActive) {
                    [Console]::Write("$escape[0m$escape[?25h$escape[?1049l")
                }
            }
            finally {
                try {
                    if ($encodingChanged) { [Console]::OutputEncoding = $savedEncoding }
                }
                finally {
                    if ($controlCChanged) { [Console]::TreatControlCAsInput = $true }
                }
            }
        }
    }
}
