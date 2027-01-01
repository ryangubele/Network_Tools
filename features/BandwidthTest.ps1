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
$script:BandwidthTestTcpDropGraceSeconds = 2.0
$script:BandwidthTestEventSeconds = 30.0

$script:BandwidthTestStabilitySeconds = 30.0
$script:BandwidthTestSmallerCountEvidenceSeconds = 240.0

$script:BandwidthTestDataIdleMilliseconds = 30000
$script:BandwidthTestReverseBatchSize = 4
$script:BandwidthTestReverseDialSeconds = 8.0
$script:BandwidthTestReverseRequestSeconds = 10.0

$script:BandwidthTestMaxControlChannels = 128

$script:BandwidthTestMaxPendingConnections = 128

$script:BandwidthTestTotalName = 'Total'

$script:BandwidthTestRandom = [Random]::new()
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
    $engineSource = $script:BandwidthTestEngineSource + [Environment]::NewLine +
        [IO.File]::ReadAllText((Join-Path $script:NetworkToolsRoot 'src/NpcapApi.cs')).Replace('namespace NetworkTools', 'namespace NetworkTools.BandwidthTest') + [Environment]::NewLine +
        [IO.File]::ReadAllText((Join-Path $script:NetworkToolsRoot 'src/LinuxBandwidthFilter.cs')) + [Environment]::NewLine +
        $script:NetworkInputSource.Replace('namespace NetworkTools', 'namespace NetworkTools.BandwidthTest')

    if ($script:BandwidthTestEngine) {
        return $script:BandwidthTestEngine
    }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $digest = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($engineSource))
    } finally {
        $sha.Dispose()
    }
    $namespace = 'NetworkTools.BandwidthTest.E' + ([BitConverter]::ToString($digest, 0, 6) -replace '-', '')
    if (-not ("$namespace.Wire" -as [type])) {
        $source = $engineSource.Replace('namespace NetworkTools.BandwidthTest', "namespace $namespace")
        try {
            $referenceDir = Join-Path $PSHOME 'ref'
            $missingReferences = @(foreach ($assembly in 'Microsoft.Win32.Registry.dll', 'System.Security.Principal.Windows.dll') {
                if (![IO.File]::Exists((Join-Path $referenceDir $assembly))) { Join-Path $PSHOME $assembly }
            })
            $compiler = @{}
            if ($missingReferences.Count) {
                $compiler.ReferencedAssemblies = [IO.Directory]::GetFiles($referenceDir, '*.dll') + $missingReferences
            }
            Import-NetworkToolsCompiledType -Engine bandwidth -TypeName "$namespace.Wire" -TypeDefinition $source @compiler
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

    param ([string]$Spec, [int]$DefaultPort, [string]$Field = '-Peer')

    $text = "$Spec".Trim()
    $parts = Split-NetworkEndpoint $text -AllowBracketsInHost -UnicodePortDigits
    $portText = $parts.PortText
    $portNumber = [long]$DefaultPort
    if ($portText) {
        $portNumber = if ($portText.Length -le 5) { [long]$portText } else { 0 }
    }
    if (-not $parts.Host -or $portNumber -lt 1 -or $portNumber -gt 65535) {
        throw "$Field '$Spec' needs a host, host:port, or [IPv6]:port with a port from 1 to 65535."
    }
    [PSCustomObject]@{ Spec = $text; Host = $parts.Host; Port = [int]$portNumber }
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

    $HostName = $HostName.Trim()
    $parsed = ConvertTo-NetworkInput $HostName '-Peer' -AllowHostname
    if ($parsed) {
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
        Saved      = @{ Plot = @{}; Csv = @{} }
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

    param ($Aggregator, [string]$Entity, [double]$Time, $Sample, $UpdateId)

    if (-not ($Sample.Dt -gt 0)) {
        return , @()
    }
    $index = [long][Math]::Floor($Time / $Aggregator.Interval + 1e-9)
    $bucket = $Aggregator.Buckets[$Entity]
    if ($UpdateId -and [object]::ReferenceEquals($bucket.UpdateId, $UpdateId)) {
        if ($bucket.FinishedRow) { return , @($bucket.FinishedRow) }
        return , @()
    }
    $finished = $null
    if ($bucket -and $bucket.Index -ne $index) {
        $finished = Complete-BandwidthTestBucket -Bucket $bucket -Interval $Aggregator.Interval -Entity $Entity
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
    } elseif ($UpdateId) {
        $bucket = $bucket.Clone()
        $bucket.Timing = $bucket.Timing.Clone()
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
    if ($UpdateId) {
        $bucket.UpdateId = $UpdateId
        $bucket.FinishedRow = $finished
        $bucket.StreamWrite = $null
    }
    # Publish the new bucket and its finished row together.
    $Aggregator.Buckets[$Entity] = $bucket
    if ($finished) { return , @($finished) }
    return , @()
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
    $Plan.Estimate.AddRetry = $null
    $Plan.Estimate.Trial = @{ Kind = 'Shed'; Count = $count; Base = $Reference; Target = $Target
        RetestSmaller = $RetestSmaller; Model = $Plan.Estimate.Model; Start = $Now; Deadline = $Now + 45.0 }
    Set-BandwidthEstimatePhase $Plan $Now 'EstimateShed' $count
}

function Test-BandwidthSmallerCountDeficit {
    param ($Reference, [double]$Now, [int]$Count, [string]$Metric, [double]$Target)

    return $Reference -and $Reference.Count -eq $Count -and $Reference.Metric -ceq $Metric -and
        $Now -ge $Reference.Time -and $Now - $Reference.Time -le $script:BandwidthTestSmallerCountEvidenceSeconds -and
        $Reference.High -lt $Target - (Get-BandwidthStreamTolerance $Target)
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
        if ($trial.Kind -ne 'Shed') {
            $estimate.SmallerReference = @{
                Count = $Plan.AcceptedCount; Low = $trial.Base.Low; Metric = $trial.Base.Metric
                High = [Math]::Max([double]$trial.Base.High, [double]$trial.PreviousBase.High)
                Time = $trial.Base.Time ?? $trial.Start ?? $Now
            }
        } elseif ($estimate.SmallerReference -and $estimate.SmallerReference.Count -ge $trial.Count) {
            $estimate.SmallerReference = $null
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
                # A good block followed by worse delay can hide a gain in the trial average.
                $baseHigh = [Math]::Max([double]$trial.Base.High, [double]$trial.PreviousBase.High)
                if (!$trial.RecoveryRetry -and $trial.Base.HighRttMs -gt 0 -and $Observed.RttMs -gt $trial.Base.HighRttMs -and
                    $trial.PeakRate -gt $baseHigh + (Get-BandwidthStreamTolerance $baseHigh)) {
                    $estimate.AddRetry = @{ From = $fromCount; Count = $trial.Count; Metric = $trial.Base.Metric
                        BaseRtt = $trial.Base.HighRttMs; TrialRtt = $Observed.RttMs; PeakRate = $trial.PeakRate
                        Until = $Plan.NextTrial + 45.0 }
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
        if (Test-BandwidthSmallerCountDeficit $estimate.SmallerReference $Now ($Plan.AcceptedCount - 1) $Observed.Metric $trial.Target) {
            Set-BandwidthEstimatePhase $Plan $Now 'Steady' $Plan.AcceptedCount
            return
        }
        $estimate.Model = @{ Ready = $true; Count = $Plan.AcceptedCount; Recommended = $Plan.AcceptedCount - 1
            Basis = 'TargetPreserved'; Observed = $Observed.ScoreRate; Target = $trial.Target
            PredictedRate = $Observed.High; LowRttMs = $Observed.LowRttMs; HighRttMs = $Observed.HighRttMs }
        Start-BandwidthEstimateShed $Plan $Now $Observed $trial.Target
    } elseif ($trial.Kind -eq 'Shed' -and $Result -eq 'Rejected') {
        Set-BandwidthEstimatePhase $Plan $Now 'EstimateRestore' $Plan.AcceptedCount
    } elseif ($trial.Kind -ne 'Shed' -and $Result -eq 'Inconclusive') {
        # Recheck for headroom once reports recover. The interrupted trial never measured the gain.
        Set-BandwidthEstimatePhase $Plan $Now 'EstimateObserve' $Plan.AcceptedCount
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
            $trial.PeakRate = [Math]::Max([double]$trial.PeakRate, [double]$result.High)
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
    $retry = $estimate.AddRetry
    if ($retry -and ($wake -or $Now -ge $retry.Until -or $Plan.Count -ne $retry.From -or $result.Metric -cne $retry.Metric)) {
        $retry = $estimate.AddRetry = $null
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
    $deferredGrowth = $estimate.DeferredGrowth
    if ($deferredGrowth -and (-not $queueReference -or $Now -ge $deferredGrowth.Deadline -or
        $deferredGrowth.Count -ne $Plan.Count -or $deferredGrowth.Metric -cne $result.Metric -or
        ($wake -and $result.Low -gt $queueReference.High + $margin))) {
        $deferredGrowth = $estimate.DeferredGrowth = $null
    }
    if ($deferredGrowth -and $slope -le 0 -and $result.RttMs -gt 0 -and $result.RttMs -le $queueReference.RttMs) {
        $basis = 'DeferredGrowth'
        $slope = $deferredGrowth.Slope
    }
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
    # Prefer recent delivery at the same count over an optimistic transport-window estimate.
    $smaller = $estimate.SmallerReference
    $smallerMissedTarget = Test-BandwidthSmallerCountDeficit $smaller $Now ($Plan.Count - 1) $result.Metric $target
    $windowShed = $model.CanShed -and -not $smallerMissedTarget
    $queueShed = -not $smallerMissedTarget -and $Plan.Count -gt 2 * $Plan.Minimum -and
        $survivors -ge $target - $tolerance -and $survivors -gt 0
    $estimate.Model = @{
        Count = $Plan.Count; Observed = $result.ScoreRate; Target = $target; StartupHint = $estimate.StartupHint
        ModelTarget = $modelTarget; Ready = $true; Recommended = $Plan.Count
        TransportCount = $targetModel.RecommendedCount; TransportReason = $targetModel.Reason; CanShed = $model.CanShed
        SmallerCountMissedTarget = $smallerMissedTarget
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
    $perFlow = [Math]::Max($estimate.PeakPerFlow, $result.High / $Plan.Count)
    $plateau = $null -ne $estimate.ShedSlope -and $estimate.ShedSlope -le $tolerance -and
        $Plan.Count -gt 2 * $Plan.Minimum -and $Now -ge $estimate.TrimAfter
    $canRefine = $estimate.Refine -and (($Plan.Count - 1) * $perFlow -ge $target - $tolerance -or $plateau)
    $retestSmaller = $Plan.PeerWaiting -and $Plan.Count -gt 2 -and $smaller -and
        $smaller.Count -lt $Plan.Count -and $smaller.Metric -ceq $result.Metric -and
        $result.High + (Get-BandwidthStreamTolerance $smaller.Low) -lt $smaller.Low
    $wasRequestingGrowth = $Plan.StreamWant -gt $Plan.Count
    $Plan.StreamWant = $Plan.Count
    if ($retestSmaller) {
        $phase = 'EstimateShed'
        $kind = 'Shed'
        $count = $Plan.Count - 1
        $target = $result.Repeatable
    } elseif ((-not $queued -or $queueShed) -and -not $wake -and -not $estimate.ShedBlocked -and -not $deficit -and $Plan.Count -gt $Plan.Minimum -and
        $result.Repeatable -ge $target - $tolerance -and ($canRefine -or (($windowShed -or $queueShed) -and ($slope -le 0 -or $Plan.Count -ge $configured)))) {
        $phase = 'EstimateShed'
        $kind = 'Shed'
        $count = $Plan.Count - 1
    } elseif ($retry -and -not $deferAdd -and $basis -ne 'QueueDelay' -and $retry.Count -le $Plan.Maximum -and
        $result.LowRttMs -gt 0 -and $result.LowRttMs -le $retry.BaseRtt -and $result.HighRttMs -lt $retry.TrialRtt) {
        $phase = 'EstimateAdd'
        $kind = 'Add'
        $count = $Plan.StreamWant = $retry.Count
        $estimate.AddBlocked = $false
        $estimate.Model.Basis = 'RecoveredTrialDelay'
        $estimate.Model.PredictedRate = $retry.PeakRate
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
        if ($count -le $Plan.Count) {
            # Keep the reason to try growth without reserving slots while a queue holds it back.
            if ($Plan.BudgetInUse -and -not $deferredGrowth -and $basis -in 'ObservedMarginalGain', 'FlowPickup') {
                $estimate.DeferredGrowth = @{ Count = $Plan.Count; Metric = $result.Metric; Slope = $slope; Deadline = $Now + 45.0 }
            } elseif ($Plan.BudgetInUse -and $deferredGrowth -and -not $wasRequestingGrowth -and
                -not $deferredGrowth.Reissued -and $deferredGrowth.Deadline -lt $Now + 18.0) {
                # Once reissued, allow time for the peer to yield and for another rating.
                $deferredGrowth.Deadline = $Now + 18.0
                $deferredGrowth.Reissued = $true
            }
            return
        }
        $phase = 'EstimateAdd'
        $estimate.Model.PredictedRate = $result.ScoreRate + $gain * ($count - $Plan.Count) / ($Plan.StreamWant - $Plan.Count)
    }
    if ($firstModel) { $estimate.InitialModelUsed = $true }
    if ($phase) {
        $estimate.DeferredGrowth = $null
        $estimate.Model.Recommended = $count
        if ($kind -eq 'Shed') {
            $estimate.ShedTarget = if ($retestSmaller) { $target } else { [Math]::Max($estimate.ShedTarget, $target) }
            $target = $estimate.ShedTarget
            $estimate.Model.Basis = if ($retestSmaller) { 'MeasuredSmallerCount' } elseif ($plateau) { 'MeasuredPlateau' } elseif ($canRefine) { 'MeasuredPerFlowRate' } elseif ($queueShed -and -not $windowShed) { 'SurvivingWindowsAfterDrain' } else { 'SurvivingWindows' }
            $estimate.Model.PredictedRate = if ($plateau) { $result.ScoreRate - $estimate.ShedSlope } else { [Math]::Min($result.ScoreRate, $target) }
            Start-BandwidthEstimateShed $Plan $Now $result $target $retestSmaller
            return
        }
        $estimate.InitialModelUsed = $true
        $estimate.AddRetry = $null
        $estimate.Trial = @{ Kind = $kind; Count = $count; Base = $result; Target = $target
            Model = $estimate.Model; Start = $Now; Deadline = $Now + 45.0
            RecoveryRetry = $estimate.Model.Basis -eq 'RecoveredTrialDelay' }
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
        $deferredGrowth = $estimate.DeferredGrowth
        $recheckGrowth = $Plan.AcceptedCount -lt $Plan.ConfiguredMaximum -and ($estimate.MarginalRate -gt 0 -or
            ($deferredGrowth -and $deferredGrowth.Count -eq $Plan.AcceptedCount -and $Now -lt $deferredGrowth.Deadline))
        $Plan.VerifiedSteady = $false
        $estimate.AddRetry = $null
        $estimate.History.Clear()
        $Plan.CalibrationRate = 0.0
        $estimate.Restricted = $null
        $estimate.MarginalRate = 0.0
        $estimate.DeferredGrowth = $null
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
            } elseif ($recheckGrowth -or $Plan.Phase -eq 'EstimateObserve') {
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
    $saved = $Row.Saved.Plot ?? @{}
    if ($null -eq $saved.RowCount) {
        $time = [double]$Row.Time
        if ($time -le $series.LastTime -and $null -ne $Row.SampleStart) { $time = [double]$Row.SampleStart }
        $saved.Time = $time
        $saved.RowCount = $series.Count
    }
    if ($series.Count -eq $saved.RowCount -and -not $series.Add($saved.Time, $values)) {
        throw "Can't append a measurement at $($saved.Time) to $($Store.Path) because it overlaps existing data. Choose another -OutputPrefix."
    }
    if ($Row.InLayer -or $Row.OutLayer) {
        $layers = $Store.Layers[$series.Name]
        if (-not $layers) {
            $layers = @{ Changes = [Collections.Generic.List[object]]::new() }
            $Store.Layers[$series.Name] = $layers
        }
        $previous = $layers.Changes[-1]
        if (-not $previous -or $previous.In -cne $Row.InLayer -or $previous.Out -cne $Row.OutLayer) {
            $layers.Changes.Add(@{ Time = $saved.Time; In = $Row.InLayer; Out = $Row.OutLayer })
        }
        $layers.In = Merge-BandwidthTestLayer $layers.In $Row.InLayer
        $layers.Out = Merge-BandwidthTestLayer $layers.Out $Row.OutLayer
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

    if ($View.Peer.DuplicateOf) { return 'Duplicate' }
    if ($View.Finished -or $View.Peer.Finished) { return 'Finished' }
    if (-not $View.Peer -or $View.Peer.Up) { return 'Up' }
    if ($View.Peer.EverUp) {
        if ($View.Peer.FinishCapable) { return 'Lost' }
        return 'Disconnected'
    }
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

function Get-BandwidthTestTcpDropWarning {
    param ($Peer, [double]$Now)

    if (!$Peer.FinishCapable) { return }
    $end = if ($Peer.Finished) { [Math]::Min($Peer.DownSince, $Now) } else { $Now }
    $inDropped = $null -ne $Peer.TcpInMissingSince -and $end - $Peer.TcpInMissingSince -ge $script:BandwidthTestTcpDropGraceSeconds
    $outDropped = $null -ne $Peer.TcpOutMissingSince -and $end - $Peer.TcpOutMissingSince -ge $script:BandwidthTestTcpDropGraceSeconds
    if ($inDropped -or $outDropped) {
        $direction = if ($inDropped -and $outDropped) { 'in/out' } elseif ($inDropped) { 'in' } else { 'out' }
        return "TCP $direction data dropped and did not recover"
    }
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
    if ($status -in 'Up', 'Finished') {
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
        if ($status -in 'Finished', 'Disconnected') { return (Get-SnmpFitText "$label $status $inText $outText" ($Width - 1)) }
        return (Get-SnmpFitText "$label $inText $outText" ($Width - 1))
    }
    $bar = ' ' * $BarWidth
    $combined = $rates.In + $rates.Out
    if ($status -in 'Up', 'Finished' -and $combined -gt 0) {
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
        'Disconnected' { '2' }
        'Finished' { '2' }
        default { if ($worst.Count -gt 0 -and $worst.Maximum -ge 1) { '1;31' } elseif ($worst.Count -gt 0 -and $worst.Maximum -gt 0) { '33' } else { '' } }
    }
    $open = if ($NoColor -or -not $bracketCode) { '[' } else { "$escape[0;${bracketCode}m[$escape[0m" }
    $close = if ($NoColor -or -not $bracketCode) { ']' } else { "$escape[0;${bracketCode}m]$escape[0m" }
    $line = "$label $($inText.PadLeft(5)) $open$bar$close $($outText.PadRight(5))"
    if ($tcpStatus) {
        return $line + $Gap + $(if ($NoColor) { $tcpStatus } else { "$escape[33m$tcpStatus$escape[0m" })
    }
    if (-not $Columns.Count) {
        if ($status -in 'Finished', 'Disconnected') { return (Get-SnmpFitText "$label $status $inText $outText" ($Width - 1)) }
        return $line
    }

    if ($status -ne 'Up') {
        $message = switch ($status) {
            'Duplicate' { 'duplicate peer' }
            'Lost' { 'lost ' + (Format-BandwidthAge ($State.Clock.Elapsed.TotalSeconds - $View.Peer.DownSince)) }
            'Disconnected' { 'disconnected' }
            'Finished' { 'finished' }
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
        if ($status -in 'Up', 'Finished' -and $view.Recent.Count) {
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
    $elapsed = $State.Clock.Elapsed.TotalSeconds
    [pscustomobject]@{
        PSTypeName = 'NetworkTools.BandwidthTestSnapshot'
        Time = [datetime]::UtcNow.ToString('o')
        Elapsed = $elapsed
        Mode = $State.ModeText
        Listen = $State.ListenText
        Rows = @($rows)
        Events = @($State.Events | Where-Object { $elapsed - $_.Time -lt $script:BandwidthTestEventSeconds } |
            Select-Object -Last 5 | ForEach-Object { $_.Text })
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
    if ($State.UseNpcap) {
        $left2 += New-BandwidthSegment -Parts @((New-BandwidthPart 'Npcap opt-in' '2')) -Priority 4
    }
    if ($State.Mode -eq 'Interop') {
        $status = if ($State.BandwidthInteropRun) { 'test connected' } else { 'waiting for test' }
        $left2 += New-BandwidthSegment -Parts @((New-BandwidthPart $status)) -Priority 2
    } elseif ($State.Mode -eq 'Multicast') {
        $sources = @($State.Views.Values | Where-Object { $_.Kind -eq 'Source' }).Count
        $left2 += New-BandwidthSegment -Parts @((New-BandwidthPart "senders $sources")) -Priority 3
    } else {
        $up = 0
        $finished = 0
        foreach ($peer in $State.Peers) {
            if ($peer.Up) { $up++ }
            if ($peer.Finished) { $finished++ }
        }
        $remaining = $State.Peers.Count - $finished
        if ($remaining) {
            $left2 += New-BandwidthSegment -Parts @((New-BandwidthPart "control up $up/$remaining" $(if ($up -lt $remaining) { '33' } else { '' }))) -Priority 2
        }
        if ($finished) {
            $left2 += New-BandwidthSegment -Parts @((New-BandwidthPart "$finished finished" '2')) -Priority 2
        }
    }
    $right2 = @()
    $recent = @($State.Events | Where-Object { $now - $_.Time -lt $script:BandwidthTestEventSeconds })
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
        $message.type -cnotmatch '\A(?:hello|data|stats|stream_reject|peer_busy|bye|finish|reverse_open|reverse_data|reverse_ready|reverse_failed)\z') {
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
        finish    = 1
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

function Test-BandwidthTestFinishChannel {
    param ($Peer, $Wrapper)

    return ($Wrapper.Hello.id -ceq $Peer.PeerId -and
        $Wrapper.Key -eq $Peer.PeerKey -and $Wrapper.Token -eq $Peer.PeerToken -and
        $Peer.Endpoint.Address.Equals($Wrapper.RemoteAddress) -and
        (Test-BandwidthTestInteger $Wrapper.Hello.finish) -and $Wrapper.Hello.finish -eq 1)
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

    $endpoint = $Socket.RemoteEndPoint
    if (-not $endpoint) { return $false }
    $remoteAddress = [ipaddress](Get-BandwidthTestAddressText $endpoint.Address)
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
    while ($accepted -lt 16 -and $State.Listener.Poll(0, 'SelectRead')) {
        $accepted++
        $socket = $null
        try {
            $socket = $State.Listener.Accept()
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
        # A new invocation can start here while the local test is still running.
        if ($target.Finished -and ($message.type -cne 'hello' -or $message.id -eq $target.PeerId)) {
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
        $Peer.NextConnect = $Now + 1
        $address = $Peer.Addresses[$Peer.NextAddress]
        $Peer.NextAddress = ($Peer.NextAddress + 1) % $Peer.Addresses.Count
        $target = [net.IPEndPoint]::new($address, $Peer.Port)
        $socket = $null
        try {
            $socket = $State.Engine.Wire::NewTcpSocket($target.AddressFamily, $State.LocalAddress)
            $Peer.Connect = @{ Socket = $socket; Task = [Net.Sockets.SocketTaskExtensions]::ConnectAsync($socket, $target); Started = $Now }
        } catch [net.sockets.SocketException] {
            if ($socket) { $socket.Dispose() }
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
            $Peer.NextPump = $Now + 1 + 0.5 * $script:BandwidthTestRandom.NextDouble()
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
            $Peer.NextPump = $Now + 1 + 0.5 * $script:BandwidthTestRandom.NextDouble()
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
    $Peer.TcpOutPaused = $target -le 0
    $blocked = $available -eq 0 -and $Peer.Plan.StreamWant -gt 0
    if ($blocked -and -not $Peer.BudgetBlocked) {
        Add-BandwidthTestEvent $State "$($Peer.Name) waiting for an outbound stream slot"
        $Peer.BudgetWaitEvent = $State.Events[$State.Events.Count - 1]
    } elseif (!$blocked -and $Peer.BudgetWaitEvent) {
        [void]$State.Events.Remove($Peer.BudgetWaitEvent)
        $Peer.BudgetWaitEvent = $null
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
        $Plan.Estimate.AddRetry = $null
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

function Send-BandwidthTestFinish {
    param ($State)

    $closing = [Collections.Generic.List[Threading.Tasks.Task]]::new()
    foreach ($peer in $State.Peers) {
        if (!$peer.Up -or !$peer.FinishCapable) { continue }
        foreach ($wrapper in $peer.Channels) {
            if (Test-BandwidthTestFinishChannel $peer $wrapper) {
                $closing.Add($wrapper.Channel.SendFinish())
            }
        }
    }
    # Give every channel the same short deadline, including those with a blocked writer.
    if ($closing.Count) { [void][Threading.Tasks.Task]::WhenAll($closing.ToArray()).Wait(250) }

    # The peer can confirm TCP reception in a report that arrived during shutdown.
    $now = $State.Clock.Elapsed.TotalSeconds
    foreach ($peer in $State.Peers) {
        if (!$peer.Up -or !$peer.FinishCapable -or !$peer.ExpectTcpOut -or $peer.TcpOutEverUp) { continue }
        foreach ($wrapper in $peer.Channels) {
            if (Test-BandwidthTestFinishChannel $peer $wrapper) {
                Update-BandwidthTestControlChannel $State $peer $wrapper $now -FinishReports
                if ($wrapper.RemoteStats) { Set-BandwidthTestRemoteReport $peer $wrapper.RemoteStats }
                if ($peer.TcpOutEverUp) { break }
            }
        }
    }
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
    param ($State, $Peer, $Wrapper, [double]$Now, $ReadReports, [bool]$ClosedAtRead = $Wrapper.Channel.Closed, [switch]$FinishReports)

    $closed = $ClosedAtRead -and $Wrapper.Hello
    foreach ($line in $Wrapper.Channel.ReadLines()) {
        $message = ConvertFrom-BandwidthTestMessage $line
        if ($FinishReports -and $message.type -cne 'stats') { continue }
        if ($message.type -ceq 'finish') {
            if ($Peer.Up -and !$Peer.Finished -and $Peer.FinishCapable -and
                (Test-BandwidthTestFinishChannel $Peer $Wrapper)) {
                $Peer.Finished = $true
                return
            }
            continue
        }
        if ($closed -and !$FinishReports) { continue }
        if ($message.type -ceq 'peer_busy' -and !$Wrapper.Hello -and $message.id -is [string] -and
            $message.id -cmatch '\A[0-9a-fA-F]{32}\z') {
            if ($Peer.Finished -and $message.id -eq $Peer.PeerId) {
                $Peer.NextConnect = $Now + 1
            } else {
                $Wrapper.BusyId = $message.id
            }
            $Wrapper.Channel.Close()
            return
        } elseif ($message.type -ceq 'hello' -and -not $Wrapper.Hello) {
            if (-not (Test-BandwidthTestHello $State $Peer $message)) {
                $Wrapper.Channel.Close()
                return
            }
            if ($Peer.Finished -and $message.id -eq $Peer.PeerId) {
                $Peer.NextConnect = $Now + 1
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
                TcpPaused = $message.tcp_paused -is [bool] -and $message.tcp_paused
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
    if ($FinishReports) { return }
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
    if ($Peer.Finished -and !$Peer.Channels.Count) { return }
    if ($null -eq $Peer.ReadReports) { $Peer.ReadReports = [Collections.Generic.List[object]]::new() }
    $readReports = $Peer.ReadReports
    $readReports.Clear()
    $busy = $null
    foreach ($wrapper in @($Peer.Channels)) {
        $closedAtRead = $wrapper.Channel.Closed
        Update-BandwidthTestControlChannel $State $Peer $wrapper $Now $readReports $closedAtRead
        if ($Peer.Up -and $Peer.Finished) { break }
        if ($wrapper.BusyId) { $busy = $wrapper }
        if ($closedAtRead) {
            $wrapper.Channel.Dispose()
            [void]$Peer.Channels.Remove($wrapper)
        }
    }
    if ($Peer.Up -and $Peer.Finished) {
        foreach ($wrapper in $Peer.Channels) { $wrapper.Channel.Dispose() }
        $Peer.Channels.Clear()
        if ($Peer.Connect) { $Peer.Connect.Socket.Dispose(); $Peer.Connect = $null }
        $Peer.NextConnect = $Now + 1
    }
    $live = Get-BandwidthTestLiveChannel $Peer
    if (!$live -and $Peer.Up -and !$Peer.Finished) {
        foreach ($wrapper in $Peer.Channels) {
            # EOF can follow ReadLines before channel selection. Drain that channel again before marking loss.
            if ($wrapper.Channel.Closed -and $wrapper.Hello.id -ceq $Peer.PeerId -and
                $wrapper.Key -eq $Peer.PeerKey -and $wrapper.Token -eq $Peer.PeerToken) { return }
        }
    }
    $claim = $live ?? $busy
    $remoteId = $live.Hello.id ?? $busy.BusyId
    if ($claim.RemoteAddress -and $remoteId -and (!$Peer.Up -or $Peer.PeerId -cne $remoteId)) {
        foreach ($owner in $State.Peers) {
            if ([object]::ReferenceEquals($owner, $Peer) -or (!$owner.Up -and !$owner.Finished) -or
                $owner.PeerId -cne $remoteId -or $owner.Port -ne $Peer.Port -or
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
                $Peer.Finished = $false
                $Peer.TcpInMonitored = $Peer.TcpOutMonitored = $false
                $Peer.TcpInMissingSince = $Peer.TcpOutMissingSince = $null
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
            $Peer.FinishCapable = (Test-BandwidthTestInteger $hello.finish) -and $hello.finish -eq 1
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
            $Peer.TcpOutPaused = $false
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
        if ($Peer.Finished) { Add-BandwidthTestEvent $State "$($Peer.Name) finished" '2' }
        elseif ($Peer.FinishCapable) { Add-BandwidthTestEvent $State "$($Peer.Name) lost" '1;31' }
        else { Add-BandwidthTestEvent $State "$($Peer.Name) disconnected" '2' }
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
    $Peer.TcpInUp = $tcpStreams -gt 0
    $tcpBytes = $Peer.RxCounter.Value
    $echo = [long]$Peer.RemoteStats.TcpProbe
    $want = [int]($Peer.Plan.StreamWant ?? $Peer.Plan.Count)
    $marker = "$Probe/$Focus/$echo/$flowId/$tcpStreams/$($WaitUs -gt 0)/$Active/$($StreamRoom -gt 0)/$want/$($Peer.PairOffer)"
    $paused = $Peer.FinishCapable -and $Peer.TcpOutPaused
    if ($paused) { $marker += '/paused' }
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
    if ($paused) { $report = $report.Substring(0, $report.Length - 1) + ',"tcp_paused":true}' }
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

function Update-BandwidthTestTcpDrop {
    param ($Peer, [int]$Streams, [bool]$StatsFresh, [double]$Now)

    if (!$Peer.ExpectTcpIn -or $Peer.RemoteStats.TcpPaused) {
        $Peer.TcpInMonitored = $false
        $Peer.TcpInMissingSince = $null
    } elseif ($Peer.Up -and $Peer.TcpInUp) {
        $Peer.TcpInMonitored = $true
        $Peer.TcpInMissingSince = $null
    } elseif ($Peer.TcpInMonitored) {
        $Peer.TcpInMissingSince ??= $Now
    }

    if (!$Peer.ExpectTcpOut -or $Peer.TcpOutPaused) {
        $Peer.TcpOutMonitored = $false
        $Peer.TcpOutMissingSince = $null
    } elseif ($Peer.Up -and $Peer.TcpOutUp) {
        $Peer.TcpOutMonitored = $true
        $Peer.TcpOutMissingSince = $null
    } elseif ($Peer.TcpOutMonitored) {
        $measurement = $Peer.RemoteStats.TcpMeasurement
        if (!$Peer.Up -or !$Streams -or ($StatsFresh -and $measurement -and $measurement.Streams -eq 0)) {
            $Peer.TcpOutMissingSince ??= $Now
        } else {
            # A pump with no fresh report may still be delivering data.
            $Peer.TcpOutMissingSince = $null
        }
    }
}

function Invoke-BandwidthTestTick {

    param ($State)

    $monotonic = $State.Clock.Elapsed.TotalSeconds
    $now = $State.StartUnix + $monotonic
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
    $allFinished = $false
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
                    Write-BandwidthTestLastBucket $State $output $name $bucket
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
            if ($State.PacketObserver -and $source.Observation) {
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
        $allFinished = $State.Peers.Count -gt 0
        foreach ($entry in $State.Peers) {
            if ($allFinished -and !$entry.Finished -and !$entry.DuplicateOf) { $allFinished = $false }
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
                $entry.TcpOutUp = $streams -gt 0 -and $statsFresh -and
                    (-not $stats.TcpMeasurement -or $stats.TcpMeasurement.Streams -gt 0)
                if ($entry.TcpOutUp) {
                    $entry.TcpOutEverUp = $true
                    $entry.PumpError = $null
                }
            }
            if ($entry.FinishCapable -and !$entry.Finished -and !$State.FinalSample) {
                Update-BandwidthTestTcpDrop $entry $streams $statsFresh $monotonic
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
        if ($State.PacketObserver -and $State.OutObservation) {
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
        $view = $State.Views[$entry.Key]
        if (!$view.Peer.Finished) {
            Add-BandwidthTestViewSample -View $view -Sample $entry.Value -Count:$counted[$entry.Key]
        }
    }
    $anyCounted = @($counted.Values | Where-Object { $_ }).Count -gt 0
    $State.TotalView.Finished = $allFinished
    if (!$allFinished) {
        Add-BandwidthTestViewSample -View $State.TotalView -Sample $total -Count:($anyCounted -or $State.Mode -eq 'Multicast')
    }
    if ($State.ShowTotal -and ($samples.Count -gt 0 -or $State.Mode -eq 'Multicast')) {
        $samples[$script:BandwidthTestTotalName] = $total
    }
    if ($State.RunWindow) {
        Add-BandwidthTestRunSample $State ($start - $State.StartUnix) $monotonic $samples $counted
    }

    Write-BandwidthTestSamples $State $samples $start $now
    if (!$State.FinalSample) { $State.LastFullPass = $monotonic }
}

function Write-BandwidthTestSamples {
    param ($State, $Samples, [double]$Start, [double]$Now, $Interop)

    $State.SampleUpdate = @{ Id = [object]::new(); Samples = $Samples; Start = $Start; Now = $Now; Interop = $Interop }
    Complete-BandwidthTestSampleUpdate $State
}

function Complete-BandwidthTestSampleUpdate {
    param ($State)

    $update = $State.SampleUpdate
    if ($update.Interop) { $State.BandwidthInteropRun = $update.Interop }
    foreach ($output in $State.Outputs) {
        foreach ($entry in $update.Samples.GetEnumerator()) {
            $rows = Add-BandwidthTestSample $output.Aggregator $entry.Key $update.Start $entry.Value $update.Id
            $bucket = $output.Aggregator.Buckets[$entry.Key]
            if ($output.Plot -and $entry.Value.StreamState -and $entry.Value.Dt -gt 0) {
                Write-BandwidthTestStreamSample $State $output $entry $bucket $update
            }
            foreach ($row in $rows) {
                Write-BandwidthTestRow -State $State -Output $output -Row $row
                $bucket.FinishedRow = $null
            }
        }
    }
    $State.SampleUpdate = $null
}

function Write-BandwidthTestStreamSample {
    param ($State, $Output, $Entry, $Bucket, $Update)

    if ($Bucket.StreamWrite.Done) { return }
    if (-not $Bucket.StreamWrite) {
        $bounded = $State.MemoryRecording -or $Output.PlotError
        $Bucket.StreamWrite = @{
            Bounded = $bounded; Allow = -not $bounded -or $State.BufferedBytes + 128 -le $State.OutputLimit
            PlotBytes = $Output.PlotBufferedBytes + 128L; TotalBytes = $State.BufferedBytes + 128L
        }
    }
    $saved = $Bucket.StreamWrite
    if ($null -eq $saved.Added) {
        $series = if ($saved.Allow) { Get-BandwidthTestPlotSeries $Output.Plot $Entry.Key }
            else { $Output.Plot.Series[(ConvertTo-BandwidthTestSeriesName $Entry.Key)] }
        if ($series) {
            try { $saved.Added = $series.TryRecordStreams($Update.Start, $Update.Now, $Entry.Value.Streams, $Entry.Value.StreamState, $saved.Allow) }
            catch { $State.LastError = "$($Output.Plot.Path): $($_.Exception.GetBaseException().Message)"; $saved.Added = -1 }
        } else { $saved.Added = -1 }
    }
    if ($saved.Added -lt 0) { Add-BandwidthTestOmission $State $Output.Plot.Path $saved }
    elseif ($saved.Bounded -and $saved.Added) {
        $Output.PlotBufferedBytes = $saved.PlotBytes
        $State.BufferedBytes = $saved.TotalBytes
    }
    $saved.Done = $true
}

function Write-BandwidthTestLastBucket {
    param ($State, $Output, [string]$Name, $Bucket)

    if (-not $Bucket.FinalRow) { $Bucket.FinalRow = Complete-BandwidthTestBucket $Bucket $Output.Interval $Name }
    Write-BandwidthTestRow $State $Output $Bucket.FinalRow
    $Output.Aggregator.Buckets.Remove($Name)
}

function Add-BandwidthTestOmission {
    param ($State, $Path, $Saved = @{})

    if ($null -eq $Saved.OmittedAt) { $Saved.OmittedAt = $State.Omitted + 1L }
    $State.Omitted = $Saved.OmittedAt
    if ($State.Omitted -eq 1 -and $State.Interactive -eq $false -and -not $Saved.Warned) {
        $Saved.Warned = $true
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

function Write-BandwidthTestCsvLine {
    param ($Csv, [string]$Line, $Saved)

    if ($Saved.Written) { return }
    if ($Csv -is [IO.StringWriter]) {
        $locked = $false
        try {
            [Threading.Monitor]::Enter($Csv, [ref]$locked)
            $length = $Csv.GetStringBuilder().Length
            if ($null -eq $Saved.Offset) { $Saved.Offset = $length }
            if ($length -eq $Saved.Offset) { $Csv.WriteLine($Line) }
        } finally {
            if ($locked) { [Threading.Monitor]::Exit($Csv) }
        }
    } elseif ($null -ne $Csv.CommittedLength) {
        # A successful file write advances this offset within the same .NET call as the write.
        if ($null -eq $Saved.Offset) { $Saved.Offset = $Csv.CommittedLength }
        if ($Csv.CommittedLength -eq $Saved.Offset) { $Csv.WriteLine($Line) }
    } else {
        $Csv.WriteLine($Line)
    }
    $Saved.Written = $true
}

function Write-BandwidthTestCsvRow {
    param ($State, $Output, [string]$Line, $Saved)

    if ($State.MemoryRecording) {
        if ($null -eq $Saved.BufferedBytes) { $Saved.BufferedBytes = $State.BufferedBytes + 64L + 2L * $Line.Length }
        if ($Saved.BufferedBytes -gt $State.OutputLimit) {
            Add-BandwidthTestOmission $State $Output.CsvPath $Saved
            return
        }
        Write-BandwidthTestCsvLine $Output.Csv $Line $Saved
        $State.BufferedBytes = $Saved.BufferedBytes
        return
    }
    if (-not $Output.CsvError) {
        try {
            Write-BandwidthTestCsvLine $Output.Csv $Line $Saved
            return
        } catch {
            $Output.CsvError = $_.Exception.GetBaseException().Message
            $Output.CsvRetry = $State.Clock.Elapsed.TotalSeconds + 2
            $Saved.Warning = "$($Output.CsvPath): $($Output.CsvError). Buffering and retrying."
        }
    }
    if ($null -eq $Saved.BufferedBytes) { $Saved.BufferedBytes = $State.BufferedBytes + 64L + 2L * $Line.Length }
    if ($Saved.BufferedBytes -gt $State.OutputLimit) {
        Add-BandwidthTestOmission $State $Output.CsvPath $Saved
    } else {
        if ($null -eq $Output.PendingCsv) { $Output.PendingCsv = [Collections.Generic.Queue[string]]::new() }
        if ($null -eq $Saved.QueueCount) { $Saved.QueueCount = $Output.PendingCsv.Count }
        if ($Output.PendingCsv.Count -eq $Saved.QueueCount) { $Output.PendingCsv.Enqueue($Line) }
        $State.BufferedBytes = $Saved.BufferedBytes
    }
    if ($Saved.Warning -and $State.Interactive -eq $false -and -not $Saved.WarnedOfFailure) {
        $Saved.WarnedOfFailure = $true
        Write-Warning $Saved.Warning
    }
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

    $plot = $Row.Saved.Plot ?? @{}
    if ($Output.Plot -and -not $plot.Done) {
        if ($null -eq $plot.TotalBytes) {
            $bytes = 512L + 2L * $Row.Entity.Length
            $plot.Bounded = $State.MemoryRecording -or $Output.PlotError
            $plot.PlotBytes = $Output.PlotBufferedBytes + $bytes
            $plot.TotalBytes = $State.BufferedBytes + $bytes
        }
        if ($plot.Bounded -and $plot.TotalBytes -gt $State.OutputLimit) {
            Add-BandwidthTestOmission $State $Output.Plot.Path $plot
        } else {
            try {
                Add-BandwidthTestPlotRow -Store $Output.Plot -Row $Row
                if ($plot.Bounded) {
                    $Output.PlotBufferedBytes = $plot.PlotBytes
                    $State.BufferedBytes = $plot.TotalBytes
                }
            } catch {
                $State.LastError = "$($Output.Plot.Path): $($_.Exception.GetBaseException().Message)"
                Add-BandwidthTestOmission $State $Output.Plot.Path $plot
            }
        }
        $plot.Done = $true
    }
    $csv = $Row.Saved.Csv ?? @{}
    if ($Output.Csv -and -not $csv.Done) {
        Write-BandwidthTestCsvRow $State $Output (ConvertTo-BandwidthTestCsvLine $Row) $csv
        $csv.Done = $true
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
    $failures = @()
    if ($State.SampleUpdate) {
        try { Complete-BandwidthTestSampleUpdate $State }
        catch { $failures += "Couldn't record the pending sample: $($_.Exception.Message)" }
    }
    if ($State.BandwidthInteropSession) {
        try {
            $State.BandwidthInteropSession.Dispose()
            Update-BandwidthInteropTest $State -DeferWarnings
            $State.BandwidthInteropSession = $null
        } catch {
            $failures += "Couldn't finish the interoperability recording: $($_.Exception.Message)"
        }
    }
    Complete-BandwidthTestPlotCheckpoint $State -Wait | Out-Null
    foreach ($output in $State.Outputs) {
        foreach ($entry in @($output.Aggregator.Buckets.GetEnumerator() | Sort-Object { $_.Value.Index })) {
            try {
                Write-BandwidthTestLastBucket $State $output $entry.Key $entry.Value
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
    $State.OutputSaveFinished = $true
}

function Complete-BandwidthTestOutputSave {
    param ($State, [bool]$CanPrompt, [Threading.CancellationToken]$PipelineStopToken)

    $first = $true
    while ($true) {
        try {
            Save-BandwidthTestOutputs $State -Final
            break
        } catch {
            $State.FinalError = $_.Exception.Message
            if (-not $CanPrompt -or $State.DiscardConfirmed -or $PipelineStopToken.IsCancellationRequested) {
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
        } while (-not $PipelineStopToken.IsCancellationRequested -and -not $State.DiscardConfirmed -and $State.Clock.Elapsed.TotalSeconds -lt $until)
    }
    if ($State.Omitted) { "$($State.Omitted) output records were omitted during this run." }
}

function Close-BandwidthTestConnections {
    param ($State)

    $failures = [Collections.Generic.List[Exception]]::new()
    $close = {
        param ($Resource)
        if (!$Resource) { return }
        try { $Resource.Dispose() }
        catch [Management.Automation.PipelineStoppedException] { throw }
        catch { $failures.Add($_.Exception) }
    }
    foreach ($entry in $State.Peers) {
        try { Stop-BandwidthTestPeerTraffic -Peer $entry }
        catch [Management.Automation.PipelineStoppedException] { throw }
        catch { $failures.Add($_.Exception) }
        & $close $entry.Connect.Socket
        foreach ($wrapper in $entry.Channels) { & $close $wrapper.Channel }
        foreach ($sink in $entry.Sinks) { & $close $sink.Sink }
    }
    foreach ($pending in $State.Pending) { & $close $pending.Socket }
    foreach ($resource in $State.PacketObserver, $State.MulticastSender, $State.Listener, $State.Udp, $State.Receiver) {
        & $close $resource
    }
    $State.ConnectionsClosed = $true
    if ($failures.Count) {
        throw [AggregateException]::new('Could not close all bandwidth test connections.', $failures.ToArray())
    }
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
            # Totals aggregate by peer, while TCP completion describes its last run.
            if ($totals -and $totals['TcpCompletion']) { $row.TcpCompletion = $totals.TcpCompletion }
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
    param ($Engine, [int]$Port, [int[]]$PeerPorts, [switch]$UseNpcap, $Lease, [switch]$RestrictedNpcap)

    if ($Lease) {
        $factory = if ($IsLinux) { $Lease.LinuxBandwidthFactory() } else { $Lease.BandwidthFactory() }
        return $Engine.PacketObservation::TryOpen($Port, $PeerPorts, [bool]$UseNpcap, [bool]$RestrictedNpcap, $factory)
    }
    return $Engine.PacketObservation::TryOpen($Port, $PeerPorts, [bool]$UseNpcap)
}

function New-BandwidthTestUdpSocket {
    param ([System.Net.IPAddress]$LocalAddress, [System.Net.Sockets.AddressFamily]$Family = [System.Net.Sockets.AddressFamily]::Unspecified, [int]$Port, [switch]$Reuse, $PortLease)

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
    $endpoint = [Net.IPEndPoint]::new($bind, $Port)
    $preBound = $PortLease -and (Test-NetworkToolsProtectedPort $Port)
    $socket = if ($preBound) {
        $options = $(if ($Reuse) { 1 } else { 0 }) -bor $(if ($dualMode) { 4 } else { 0 })
        $PortLease.OpenLinuxSocket($endpoint, $false, $options, 0)
    } else { [Net.Sockets.Socket]::new($Family, 'Dgram', 'Udp') }
    try {
        if ($dualMode -and !$preBound) {
            $socket.DualMode = $true
        }
        if ($Reuse -and !$preBound) {
            $socket.SetSocketOption([System.Net.Sockets.SocketOptionLevel]::Socket, [System.Net.Sockets.SocketOptionName]::ReuseAddress, $true)
        }
        $socket.ReceiveBufferSize = 4MB
        $socket.SendBufferSize = 1MB
        $socket.ReceiveTimeout = 250
        if (!$preBound) { $socket.Bind($endpoint) }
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
            '-c' {
                $literal = ConvertTo-NetworkInput $value '-InteropArgs -c' -AllowHostname
                $settings.Host = if ($literal) { $literal.ToString() } else { $value.Trim() }
            }
            '-P' { $settings.Port = [int]::Parse($value, $script:BandwidthTestInvariant) }
            '-B' {
                $settings.BindAddress = ConvertTo-NetworkInput $value '-InteropArgs -B'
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
            '-c' {
                $literal = ConvertTo-NetworkInput $value '-InteropArgs -c' -AllowHostname
                $settings.Host = if ($literal) { $literal.ToString() } else { $value.Trim() }
            }
            '-1' { $settings.OneOff = $true }
            '-p' { $settings.Port = [int]::Parse($value, $script:BandwidthTestInvariant) }
            '-B' {
                $settings.BindAddress = ConvertTo-NetworkInput $value '-InteropArgs -B'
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
    param ($State, [switch]$DeferWarnings)

    if ($State.SampleUpdate) { Complete-BandwidthTestSampleUpdate $State }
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
        $totals.TcpCompletion = $result.TcpCompletion
        if ($result.TcpCompletion -and $result.TcpCompletion.Error) {
            $message = "$($result.Peer) $($result.TcpCompletion.Error)"
            Add-BandwidthTestEvent $State $message '33'
            if ($State.Interactive -or $DeferWarnings) {
                if ($State.BandwidthInteropWarnings.Count -ge 50) { [void]$State.BandwidthInteropWarnings.Dequeue() }
                $State.BandwidthInteropWarnings.Enqueue($message)
            } else {
                Write-Warning $message
            }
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
            $State.BandwidthInteropRun = @{ Test = $run; At = $run.StartUs; In = 0L; Out = 0L; Expected = 0L; Received = 0L }
        }

        $current = $State.BandwidthInteropRun
        $run = $current.Test
        if (-not $current.Announced) {
            $view = $State.Views[$run.Peer]
            if (-not $view) {
                $view = New-BandwidthTestView $run.Peer
                $State.Views[$run.Peer] = $view
            } else {
                $view.Recent.Clear()
                $view.RecentSpan = 0.0
            }
            Add-BandwidthTestEvent $State "$($run.Protocol) connected to $($run.Peer)" '32'
            $current.Announced = $true
        }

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
            if ($run.Receives -and $State.Goodput) {
                $sample.InGoodput = @{ Rate = $sample.InBytes * 8 / $span; Seconds = $span }
            }
            Add-BandwidthTestViewSample $State.Views[$run.Peer] $sample -Count
            Add-BandwidthTestViewSample $State.TotalView $sample -Count
            $sampleEnd = $State.StartUnix + ($at - $State.BandwidthInteropEpoch) / 1000000.0
            $next = @{ Test = $run; At = $at; In = $received; Out = $sent; Expected = $expected; Received = $accepted; Announced = $true }
            Write-BandwidthTestSamples $State @{ $run.Peer = $sample } $start $sampleEnd -Interop $next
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
    Directory for recordings. Defaults to the current directory. Use a folder outside the module's own.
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
    .PARAMETER UseNpcap
    Explicitly enable an installed Npcap driver for link-layer counts in Windows peer or multicast tests.
    Npcap may require a license. Check the terms for your use at https://npcap.com/oem/.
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
        [Parameter(ParameterSetName = 'Peer')]
        [Parameter(ParameterSetName = 'Multicast')]
        [switch]$UseNpcap,
        [Parameter(DontShow)]
        [IO.StringWriter]$MemoryCsv,
        [Parameter(DontShow)]
        $ElevationGrant,
        [Parameter(DontShow)]
        [switch]$NoElevationPrompt,
        [Parameter(DontShow)]
        [System.Threading.CancellationToken]$StopToken = [System.Threading.CancellationToken]::None
    )

    $pipelineStopToken = Get-NetworkToolsPipelineStopToken $PSCmdlet
    $MemoryRecording = $null -ne $MemoryCsv
    $useLinkCapture = $false
    $restrictedNpcap = $false
    $observeViaHelper = ($IsWindows -or $IsLinux) -and !$Interop -and !(Test-DhcpPacketPrivileges)
    if ($UseNpcap) {
        $access = Get-NpcapAccess (!$observeViaHelper)
        $restrictedNpcap = [bool]$access.requiresElevation
        if ($restrictedNpcap -and !$Multicast -and !$NoElevationPrompt -and !$ElevationGrant) {
            $ElevationGrant = Get-NetworkToolsTerminalGrant -Required
        }
        $useLinkCapture = $access.available -or ($restrictedNpcap -and !$Multicast -and $null -ne $ElevationGrant)
        if (!$useLinkCapture) { Write-Warning $access.reason }
    }
    if ($observeViaHelper -and !$NoElevationPrompt -and !$ElevationGrant) {
        $ElevationGrant = Get-NetworkToolsTerminalGrant
    }
    $observeViaHelper = $observeViaHelper -and (!$useLinkCapture -or $restrictedNpcap)
    $bandwidthBps = $null
    if ($PSBoundParameters.ContainsKey('Bandwidth')) {
        $bandwidthBps = ConvertFrom-BandwidthTestRate -Value $Bandwidth -Name 'Bandwidth'
    }
    $localIp = if ($LocalAddress) { ConvertTo-NetworkInput $LocalAddress '-LocalAddress' }

    $udpSize = $PacketSize
    $udpRate = 0.0
    $autoProbeRate = $false
    $group = $null
    if ($Interop) {
        $mode = 'Interop'
        $modeText = $Interop
    } elseif ($PSCmdlet.ParameterSetName -eq 'Multicast') {
        $mode = 'Multicast'
        $groupSpec = ConvertTo-BandwidthTestEndpoint -Spec $Multicast -DefaultPort $Port -Field '-Multicast'
        $group = ConvertTo-NetworkInput $groupSpec.Host '-Multicast'
        if (-not ($group.IsIPv6Multicast -or ($group.AddressFamily -eq 'InterNetwork' -and ($group.GetAddressBytes()[0] -band 0xF0) -eq 0xE0))) {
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
                $literal = ConvertTo-NetworkInput $endpointSpec.Host '-Peer' -AllowHostname
                $hostKey = if ($literal) { Get-BandwidthTestAddressText $literal } else { $endpointSpec.Host }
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
    $files = @{}
    if ($plotIntervals.Count -and $PlotFile) { $files.PlotFile = [IO.Path]::GetFullPath($PlotFile, $outputDirectory) }
    if ($csvIntervals.Count -and $CsvFile) { $files.CsvFile = [IO.Path]::GetFullPath($CsvFile, $outputDirectory) }
    $timestamped = ($plotIntervals.Count -and !$PlotFile) -or ($csvIntervals.Count -and !$CsvFile)
    if (!$MemoryRecording) {
        $check = @{ Command = $MyInvocation.MyCommand.Name; Bound = $PSBoundParameters; OtherFile = $files }
        if ($timestamped) { Assert-NetworkToolsOutputPath $outputDirectory @check -Parameter OutputPath -Folder }
        foreach ($name in $files.Keys) {
            Assert-NetworkToolsOutputPath $files[$name] @check -Parameter $name
        }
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
                Host         = $endpointSpec.Host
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
    $userFiles = Get-NetworkToolsUserFiles
    if (!$MemoryRecording -and $timestamped) { $userFiles::CreateFolder($outputDirectory) }
    try {
        $recordingStart = [DateTimeOffset]::UtcNow
        $recordings = @{}
        $namedPlot = $null
        if (!$MemoryRecording -and $PlotFile) {
            $plotPath = [IO.Path]::GetFullPath($PlotFile, $outputDirectory)
            $userFiles::CreateFolder([IO.Path]::GetDirectoryName($plotPath))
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
                    $userFiles::CreateFolder([IO.Path]::GetDirectoryName($csvPath))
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
        UseNpcap        = $useLinkCapture
        LocalName       = $localName
        ListenText      = if ($Interop) {
            if ($interopSettings.Host) { "connecting to $($interopSettings.Host) port $($interopSettings.Port)" }
            else { "listening on $($interopSettings.Port)" }
        } elseif ($mode -eq 'Multicast') { "group port $($groupSpec.Port)" } else { "listening on $Port" }
        BandwidthInteropEpoch     = $interopEpoch
        BandwidthInteropTotals    = @{}
        BandwidthInteropWarnings  = [System.Collections.Generic.Queue[string]]::new()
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

    $outputFailures = @()
    $outputsClosed = $false
    # Keep the measurement and its normal shutdown in one scope so a stop in either can finish saving.
    try {
    $escape = [char]27
    $screenActive = $false
    $savedTreatControlC = $false
    $savedEncoding = $null
    $completed = $false
    $failed = $false
    $observationLease = $null
    $portLease = $portStop = $null
    try {
        $listenPort = if ($Interop) {
            if (!$interopSettings.Host) { $interopSettings.Port }
            elseif ($Interop -eq 'iperf2' -and $interopSettings.Classic -and !$interopSettings.Udp) {
                if ($interopSettings.ReturnPort) { $interopSettings.ReturnPort } else { $interopSettings.Port }
            }
        } elseif ($mode -eq 'Multicast') { $groupSpec.Port } else { $Port }
        $portLease = New-NetworkToolsProtectedPortLease $listenPort $ElevationGrant -NoElevationPrompt:$NoElevationPrompt
        if ($portLease) {
            $portStop = [Threading.CancellationTokenSource]::CreateLinkedTokenSource($StopToken, $portLease.StopRequested)
            $StopToken = $portStop.Token
            if ($Interop) { $interopSettings.BindProtected = $portLease.LinuxSocketFactory((Get-UdpServerBindAccess).firstUnprivilegedPort) }
            elseif (!$ElevationGrant -and !$NoElevationPrompt) { $ElevationGrant = Get-NetworkToolsTerminalGrant }
        }
        if ($observeViaHelper -and $ElevationGrant -and ($IsLinux -or $mode -ne 'Multicast')) {
            try { $observationLease = $ElevationGrant.BeginRun($false) }
            catch { Write-Warning "Packet observation is unavailable. Using socket counters. $($_.Exception.GetBaseException().Message)" }
        }
        if ($Interop) {
            $state.BandwidthInteropSession = $engine.BandwidthInteropSession::new($interopSettings)
        } elseif ($mode -eq 'Multicast') {
            $family = $group.AddressFamily
            $interfaceIndex = Get-BandwidthTestMulticastInterface $group $localIp
            try {
                $state.Udp = New-BandwidthTestUdpSocket -Family $family -Port $groupSpec.Port -Reuse -PortLease $portLease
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
            $state.PacketObserver = Open-BandwidthTestPacketObserver $engine $groupSpec.Port -UseNpcap:$useLinkCapture -Lease $observationLease
            if ($state.PacketObserver) {
                $state.OutObservation = $state.PacketObserver.RegisterMulticast($script:BandwidthTestTotalName, $null, $group, $groupSpec.Port, $localIp, $interfaceIndex, $script:BandwidthTestMulticastToken, $state.Key, $true)
            }
            $state.Receiver.SetMulticastDestination($group, $interfaceIndex)
            $state.Receiver.Start()
            $state.MulticastSender = $engine.UdpSender::new($state.Udp, [System.Net.IPEndPoint]::new($group, $groupSpec.Port), $script:BandwidthTestMulticastToken, $state.Key, $udpSize, $udpRate, [long]0, $state.MulticastTx, $null)
            $state.MulticastSender.Start()
        } else {
            try {
                $observeSettings = @{ UseNpcap = $useLinkCapture; Lease = $observationLease; RestrictedNpcap = $restrictedNpcap }
                $state.PacketObserver = Open-BandwidthTestPacketObserver $engine $Port @($peers | ForEach-Object Port) @observeSettings
                if ($portLease) {
                    $tcpIp = if ($localIp) { $localIp }
                        elseif ([Net.Sockets.Socket]::OSSupportsIPv6) { [ipaddress]::IPv6Any } else { [ipaddress]::Any }
                    $tcpOptions = if (!$localIp -and $tcpIp.AddressFamily -eq 'InterNetworkV6') { 'DualMode' } else { 'None' }
                    $state.Listener = $portLease.OpenLinuxSocket([Net.IPEndPoint]::new($tcpIp, $Port), $true, $tcpOptions, 128)
                } else {
                    $listener = if ($localIp) { [Net.Sockets.TcpListener]::new($localIp, $Port) } else { [Net.Sockets.TcpListener]::Create($Port) }
                    try { $listener.Start(); $state.Listener = $listener.Server } catch { $listener.Stop(); throw }
                }
                $state.Udp = New-BandwidthTestUdpSocket -LocalAddress $localIp -Port $Port -PortLease $portLease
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
        while ($running -and !$StopToken.IsCancellationRequested -and !$pipelineStopToken.IsCancellationRequested) {
            if ($observationLease -and ($observationLease.StopRequested.IsCancellationRequested -or !$state.PacketObserver -or $state.PacketObserver.RelayError)) {
                $reason = if ($observationLease.StopRequested.IsCancellationRequested) { $observationLease.StopReason } else { $state.PacketObserver.RelayError }
                Write-Warning "Packet observation stopped. Using socket counters. $reason"
                try {
                    # Keep the socket baselines so the next tick counts only the new datagrams.
                    foreach ($source in $state.Sources.Values) {
                        if ($source.Observation) { $source.Observation.Dispose() }
                        $source.Observation = $source.LastPackets = $null
                    }
                    if ($state.OutObservation) { $state.OutObservation.Dispose() }
                    $state.OutObservation = $state.LastOutPackets = $null
                    if ($state.PacketObserver) { $state.PacketObserver.Dispose() }
                }
                finally {
                    try { $observationLease.Dispose() }
                    finally { $observationLease = $null; $state.PacketObserver = $null }
                }
            }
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
                $runStop = Get-BandwidthTestRunStop $runWindow $now $peers
                $runStop ?? ($runWindow.UsableAt + $script:BandwidthTestStabilitySeconds)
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
                Write-NetworkToolsTerminalFrame $lines $height
                $nextRender = $now + 0.25
            }
            Start-Sleep -Milliseconds 10
        }
        if ($StopToken.IsCancellationRequested -and !$pipelineStopToken.IsCancellationRequested) {
            $state.FinalSample = $true
            Invoke-BandwidthTestTick -State $state
        }
        Assert-NetworkToolsLeaseAvailable $portLease
        $completed = !$pipelineStopToken.IsCancellationRequested
    } catch {
        $failed = $_.Exception -isnot [Management.Automation.PipelineStoppedException]
        Assert-NetworkToolsLeaseAvailable $portLease
        throw
    } finally {
        # PowerShell can stop the pipeline without running catch, for example on Ctrl+C.
        if (!$failed -and $peers.Count) {
            try { Send-BandwidthTestFinish $state } catch {
                # Even a failed notice must leave the local sockets and output files closed.
            }
        }
        if ($state.BandwidthInteropSession) {
            $state.BandwidthInteropSession.Dispose()
            Update-BandwidthInteropTest $state -DeferWarnings
            $state.BandwidthInteropSession = $null
        }
        Close-BandwidthTestConnections $state
        $outputFailures += @(Complete-BandwidthTestOutputSave $state ($screenActive -and $completed) $pipelineStopToken)
        $state.OutputSaveFinished = $true
    }
    } finally {
        try {
            try {
                if (-not $state.ConnectionsClosed) { Close-BandwidthTestConnections $state }
            } finally {
                if (-not $state.OutputSaveFinished) {
                    $outputFailures += @(Complete-BandwidthTestOutputSave $state $false $pipelineStopToken)
                }
            }
        } finally {
            try {
                foreach ($resource in $observationLease, $portStop, $portLease) {
                    if (!$resource) { continue }
                    try { $resource.Dispose() }
                    catch { $outputFailures += "Couldn't release network access: $($_.Exception.Message)" }
                }
                $outputFailures += @(Close-BandwidthTestOutputs $outputs)
                $outputsClosed = $true
            } finally {
                if (-not $outputsClosed) { $outputFailures += @(Close-BandwidthTestOutputs $outputs) }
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
        foreach ($message in $state.BandwidthInteropWarnings) { Write-Warning $message }
        foreach ($entry in $peers) {
            if ($entry.DuplicateOf) { continue }
            if (!$entry.EverUp) {
                Write-Warning "Never connected to $($entry.Host) port $($entry.Port). Check that the test is running there, that both peers have the right address and port, and that a firewall isn't blocking the port."
                continue
            }
            $tcpStatus = Get-BandwidthTestTcpStatus $entry -Final
            if ($tcpStatus) { Write-Warning "$($entry.Name) $tcpStatus" }
            $tcpDrop = Get-BandwidthTestTcpDropWarning $entry $state.LastFullPass
            if ($tcpDrop) { Write-Warning "$($entry.Name) $tcpDrop" }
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
