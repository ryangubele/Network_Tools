[CmdletBinding()]
param (
    [Parameter(Mandatory)]$Cell,
    [Parameter(Mandatory)][string]$Directory
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3

function Read-Tail ($Folder) {
    $rows = @(Import-Csv -LiteralPath (Join-Path $Folder 'bwtest-1s.csv') | Where-Object Peer -ne 'Total' | Select-Object -Last 30)
    [xml]$plot = Get-Content -LiteralPath (Join-Path $Folder 'bwtest-1s.svg') -Raw
    $data = $plot.SelectSingleNode("//*[local-name()='metadata' and @id='bwtest-data']").InnerText
    if ($rows.Count -ne 30) { throw "Incomplete final 30-second window in $Folder" }
    $peer = $rows[0].Peer
    $times = @(foreach ($row in $rows) {
        $instant = [DateTimeOffset]::ParseExact($row.Time, 'yyyy-MM-ddTHH:mm:ss.fffzzz', [CultureInfo]::InvariantCulture)
        if (!$peer -or $row.Peer -cne $peer -or $instant.Millisecond -ne 0) { throw "Invalid CSV bucket in $Folder" }
        $instant.ToUnixTimeSeconds()
    })
    for ($i = 1; $i -lt $times.Count; $i++) {
        if ($times[$i] -ne $times[0] + $i) { throw "Nonconsecutive CSV buckets in $Folder" }
    }
    $buckets = @{}
    foreach ($bucket in ($data.Trim() -split '\r?\n' | Select-Object -Skip 1 | ConvertFrom-Csv | Where-Object entity -ne 'Total')) {
        $time = [long]::Parse($bucket.time, [CultureInfo]::InvariantCulture)
        if ($time -lt $times[0]) { continue }
        if ($bucket.entity -cne $peer -or $time -gt $times[-1] -or $buckets.ContainsKey($time)) {
            throw "Unexpected or duplicate SVG bucket for $($bucket.entity) at $time in $Folder"
        }
        $buckets[$time] = $bucket
    }
    if ($buckets.Count -ne $times.Count) { throw "Missing matching SVG bucket for $peer in $Folder" }
    $windowBits = 0.0
    $windowSeconds = 0.0
    $blocks = foreach ($start in 0, 10, 20) {
        $bits = 0.0
        $seconds = 0.0
        $payload = 0.0
        $live = $false
        for ($i = $start; $i -lt $start + 10; $i++) {
            $dt = [double]$rows[$i].IntervalSeconds
            $rate = [double]$rows[$i].InBpsAvg
            $goodput = [double]$buckets[$times[$i]].InGoodputAvg
            if (![double]::IsFinite($dt) -or $dt -le 0 -or ![double]::IsFinite($rate) -or $rate -lt 0 -or
                ![double]::IsFinite($goodput) -or $goodput -lt 0) { throw "Invalid rate or duration in $Folder" }
            $count = 0
            if (![int]::TryParse($rows[$i].Streams, [ref]$count) -or $count -lt 0 -or $count -gt 128) {
                throw "Invalid stream count in $Folder"
            }
            $live = $live -or $count -gt 0
            $bits += $rate * $dt
            $seconds += $dt
            $payload += $goodput
        }
        if (!$live -or $bits -le 0 -or $payload -le 0) { throw "Missing live streams, delivery or TCP payload in tail block $start of $Folder" }
        $windowBits += $bits
        $windowSeconds += $seconds
        $bits / $seconds
    }
    $counts = @($rows | ForEach-Object { [int]$_.Streams } | Sort-Object)
    [pscustomobject]@{
        Bps = $windowBits / $windowSeconds
        LowestBlock = ($blocks | Measure-Object -Minimum).Minimum
        Streams = $counts[15]
        SteadyRows = @($rows | Where-Object StreamState -eq 'steady').Count
    }
}

$failures = foreach ($side in 'a', 'b') {
    try {
        $other = if ($side -eq 'a') { 'b' } else { 'a' }
        $sender = Read-Tail (Join-Path $Directory $side)
        $received = Read-Tail (Join-Path $Directory $other)
        if (!$Cell.ReferenceStreams) {
            $target = $Cell.RateBps
        } else {
            $fixed = Read-Tail (Join-Path $Directory "reference/$other")
            $target = $fixed.LowestBlock
        }
        $basis = if ($Cell.ReferenceStreams) { "fixed-$($Cell.ReferenceStreams) lowest block" } else { 'configured rate' }
        Write-Host "$($Cell.Name) $side to $other measured $([long]$received.Bps) bit/s, $basis $([long]$target), $($sender.Streams) streams, $($sender.SteadyRows)/30 steady"
    } catch { "$($Cell.Name) $side to $other failed: $($_.Exception.Message)" }
}
if ($failures) { throw ($failures -join [Environment]::NewLine) }
