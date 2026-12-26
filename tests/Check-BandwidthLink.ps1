[CmdletBinding()]
param (
    [Parameter(Mandatory)]
    [ValidateSet('per-flow', 'payload', 'asymmetric', 'reverse-demand', 'aggregate', 'one-way', 'delay', 'jitter', 'loss', 'reorder')]
    [string]$Scenario,
    [Parameter(Mandatory)][string]$Directory
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3

function Get-LinkMedian ($Values) {
    $sorted = @($Values | Sort-Object)
    if (!$sorted.Count) { return 0 }
    $middle = $sorted.Count -shr 1
    if ($sorted.Count % 2) { return $sorted[$middle] }
    return ($sorted[$middle - 1] + $sorted[$middle]) / 2
}

function Read-LinkResult ($Side) {
    $folder = Join-Path $Directory $Side
    $csv = @(Get-ChildItem -LiteralPath $folder -Filter '*.csv' -File)
    $plots = @(Get-ChildItem -LiteralPath $folder -Filter '*.svg' -File)
    $summary = @(Get-Content -LiteralPath (Join-Path $folder 'summary.json') -Raw | ConvertFrom-Json)
    if ($csv.Count -ne 1 -or !$plots.Count -or $summary.Count -ne 1) { throw "Missing or ambiguous results for $Side in $folder" }
    @{
        Rows = @(Import-Csv -LiteralPath $csv[0].FullName | Where-Object Peer -ne 'Total')
        Summary = $summary[0]
        Folder = $folder
    }
}

function Write-LinkStreamStates ($Side, $Rows) {
    $groups = $Rows | Group-Object Streams, StreamState | ForEach-Object { "$($_.Count)x ($($_.Name))" }
    Write-Host "$Side samples by stream count and state $($groups -join ', ')"
}

function Test-LinkStreams ($Side, $Data, $Minimum, $Maximum, $MinimumRate, $MaxChanges, $Metric) {
    $rows = $Data.Rows
    $tail = @($rows | Select-Object -Last 20)
    $passing = @($tail | Where-Object {
        $_.StreamState -eq 'steady' -and [int]$_.Streams -ge $Minimum -and
            [int]$_.Streams -le $Maximum -and [double]$_.OutBpsAvg -ge ($MinimumRate * 1e6)
    }).Count
    $changes = 0
    $previous = 0
    foreach ($row in $rows) {
        $count = [int]$row.Streams
        if ($count -gt 0) {
            if ($previous -and $previous -ne $count) { $changes++ }
            $previous = $count
        }
    }
    $medianCount = Get-LinkMedian @($tail | ForEach-Object { [int]$_.Streams })
    $medianRate = (Get-LinkMedian @($tail | ForEach-Object { [double]$_.OutBpsAvg })) / 1e6
    $description = '{0} {1}: {2}/{3} final samples met the steady count and rate, median {4} streams at {5:F2} Mbit/s, {6} count changes, {7}' -f
        $Scenario, $Side, $passing, $tail.Count, $medianCount, $medianRate, $changes, $Data.Summary.InLayer
    Write-Host $description
    if (!@($rows | Where-Object { [int]$_.Streams -eq 2 }).Count) { throw "$Scenario $Side never sampled two streams" }
    if ($tail.Count -lt 8 -or $passing -lt 0.8 * $tail.Count) {
        Write-LinkStreamStates "$Scenario $Side" $tail
        throw $description
    }
    if ($null -ne $MaxChanges) {
        $oversized = @($rows | Where-Object {
            [int]$_.Streams -gt $Maximum -and ([int]$_.Streams -gt 2 * $Minimum -or $_.StreamState -ne 'adapting')
        })
        if ($changes -gt $MaxChanges -or $oversized.Count) { throw "Unexpected stream transitions. $description" }
    }
    if ($Metric) {
        $metrics = @(Get-Content -LiteralPath (Join-Path $Data.Folder metrics))
        if ($Metric -eq 'Payload') {
            if (!$metrics.Count -or $metrics[-1] -ne 'Payload' -or $Data.Summary.InLayer -in 'Link','IP') {
                throw "$Side expected payload accounting, observed $metrics and $($Data.Summary.InLayer)"
            }
        } elseif (!@($metrics -match '^(Link|IP)/').Count -or !@($rows | Where-Object InLayer -in 'Link','IP').Count) {
            throw "$Side expected capture accounting, observed $metrics"
        }
    }
}

function Get-LinkSeconds ($Rows) {
    $bySecond = @{}
    foreach ($row in $Rows) {
        $time = [DateTimeOffset]::Parse($row.Time, [cultureinfo]::InvariantCulture)
        $bySecond[$time.ToUnixTimeSeconds()] = $row
    }
    return $bySecond
}

function Test-LinkReversal ($Label, $Times, $End, $Fast, $Slow) {
    $window = @($Times | Where-Object { $_ -ge $End - 19 -and $_ -le $End })
    $passing = @($window | Where-Object {
        [double]$Slow[$_].InBpsAvg -gt [double]$Fast[$_].InBpsAvg -and [double]$Fast[$_].InBpsAvg -gt 0 -and
            [int]$Fast[$_].Streams -eq 3 -and [int]$Slow[$_].Streams -eq 2
    }).Count
    $rates = foreach ($receiver in $Slow, $Fast) {
        (Get-LinkMedian @($window | ForEach-Object { [double]$receiver[$_].InBpsAvg })) / 1e6
    }
    $description = '{0} reversal: {1}/{2} common seconds met both counts and rates, medians {3:F2} and {4:F2} Mbit/s' -f
        $Label, $passing, $window.Count, $rates[0], $rates[1]
    Write-Host $description
    if ($window.Count -lt 16 -or $passing -lt 0.8 * $window.Count) {
        Write-LinkStreamStates "$Label reversal, faster sender" @($window | ForEach-Object { $Fast[$_] })
        Write-LinkStreamStates "$Label reversal, slower sender" @($window | ForEach-Object { $Slow[$_] })
        throw $description
    }
}

$a = Read-LinkResult a
$b = Read-LinkResult b
switch ($Scenario) {
    { $_ -in 'per-flow', 'payload' } {
        $metric = if ($Scenario -eq 'payload') { 'Payload' } else { 'Capture' }
        foreach ($side in 'a','b') {
            $sender, $receiver = if ($side -eq 'a') { $a, $b } else { $b, $a }
            Test-LinkStreams $side $sender 3 4 0 -Metric $metric
            $tx = Get-LinkSeconds $sender.Rows
            $rx = Get-LinkSeconds $receiver.Rows
            $times = @($tx.Keys | Where-Object { $rx.ContainsKey($_) } | Sort-Object)
            $baseline = @(foreach ($t in $times) {
                if ([int]$tx[$t].Streams -gt 2) { break }
                if ([int]$tx[$t].Streams -eq 2 -and [double]$rx[$t].InBpsAvg -gt 0) { [double]$rx[$t].InBpsAvg }
            })
            if ($baseline.Count -lt 3) { throw "$side has insufficient two-stream receiver samples" }
            $before = Get-LinkMedian $baseline
            $after = Get-LinkMedian @($times | Select-Object -Last 20 | ForEach-Object { [double]$rx[$_].InBpsAvg })
            if ($after -le $before + [math]::Clamp(0.01 * $before, 5000.0, 5e6)) {
                throw "$side grew its stream count without a sustained receiver gain ($before -> $after bit/s)"
            }
        }
    }
    'asymmetric' {
        Test-LinkStreams a $a 4 5 32
        Test-LinkStreams b $b 2 3 6.8
    }
    'reverse-demand' {
        $switched = [long](Get-Content -LiteralPath (Join-Path $Directory switched) -Raw)
        $left = Get-LinkSeconds $a.Rows
        $right = Get-LinkSeconds $b.Rows
        $times = @($left.Keys | Where-Object { $right.ContainsKey($_) } | Sort-Object)
        if (!$times.Count) { throw 'The two endpoints have no samples in the same second' }
        Test-LinkReversal before $times ($switched - 1) $left $right
        Test-LinkReversal after $times ($times[-1] - 1) $right $left
    }
    'aggregate' {
        Test-LinkStreams a $a 2 3 43 -MaxChanges 4
        Test-LinkStreams b $b 2 3 43 -MaxChanges 4
    }
    'one-way' {
        Test-LinkStreams a $a 3 4 26.01
        if ($b.Summary.InAvgBps -le 26e6 -or $b.Summary.OutAvgBps -ge 1e6 -or
            $a.Summary.InPackets -ne 0 -or $a.Summary.InAvgBps -ge 1e6) { throw 'Unexpected one-way throughput or reverse packets' }
    }
    default {
        foreach ($side in 'a', 'b') {
            $s = if ($side -eq 'a') { $a.Summary } else { $b.Summary }
            $description = "$Scenario $side RTT=$($s.RttMsAvg) ms jitter=$($s.InJitterMs) ms loss=$($s.InLossPct)% lost=$($s.InLost) drift=$($s.ClockDriftPpm) ppm"
            Write-Host $description
            $valid = switch ($Scenario) {
                'delay' { $s.RttMsAvg -ge 49 -and $s.RttMsAvg -le 60 -and $s.InLost -eq 0 }
                'jitter' { $s.RttMsAvg -ge 49 -and $s.RttMsAvg -le 60 -and $s.InJitterMs -ge 2 -and $s.InJitterMs -le 5 -and
                        $null -ne $s.ClockDriftPpm -and [Math]::Abs($s.ClockDriftPpm) -lt 50 }
                'loss' { $s.InPackets -gt 18000 -and $s.InLossPct -ge 0.7 -and $s.InLossPct -le 1.3 }
                'reorder' { $s.InPackets -gt 15000 -and $s.InJitterMs -gt 5 -and $s.InLost -eq 0 }
            }
            if (!$valid) { throw $description }
        }
    }
}
