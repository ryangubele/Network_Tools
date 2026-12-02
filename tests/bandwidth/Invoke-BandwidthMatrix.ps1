[CmdletBinding()]
param (
    [string]$OutputDirectory = (Join-Path ([IO.Path]::GetTempPath()) ('bwtest-' + [guid]::NewGuid().ToString('N'))),
    [ValidateSet('CI', 'Development')][string]$Profile = 'CI',
    [string]$Case,
    [ValidateRange(0, 159)][int]$WorkerIndex = 0,
    [ValidateRange(1, 160)][int]$WorkerCount = 1,
    [switch]$Include10Gigabit
)

$ErrorActionPreference = 'Stop'
if ($WorkerIndex -ge $WorkerCount) { throw 'WorkerIndex must be less than WorkerCount.' }
$cells = @(& "$PSScriptRoot/Get-BandwidthMatrix.ps1" -Profile $Profile -Include10Gigabit:$Include10Gigabit)
if ($Case) {
    $cells = @($cells | Where-Object Name -eq $Case)
    if (!$cells.Count) { throw "Unknown case '$Case' for profile $Profile" }
}
$root = [IO.Directory]::CreateDirectory((Join-Path $OutputDirectory $Profile)).FullName
Write-Host "$Profile matrix results in $root"

$failed = @()
for ($index = $WorkerIndex; $index -lt $cells.Count; $index += $WorkerCount) {
    $cell = $cells[$index]
    $id = 'rate-{0}-loss-{1}-rtt-{2}' -f $cell.RateBps, $cell.LossPercent.ToString([CultureInfo]::InvariantCulture), $cell.AddedRttMs
    $destination = Join-Path $root $id
    $recordFile = Join-Path $destination 'result.json'
    if (Test-Path -LiteralPath $recordFile) {
        if ((Get-Content -Raw -LiteralPath $recordFile | ConvertFrom-Json).State -eq 'Failed') { $failed += $id }
        continue
    }
    if (Test-Path -LiteralPath $destination) { throw "Incomplete case already exists: $destination" }
    $started = [DateTimeOffset]::UtcNow
    $record = [ordered]@{ Case = $id; Parameters = $cell; Started = $started; State = 'Completed'; Peers = @() }
    try {
        $arguments = @{ RateBps = $cell.RateBps; LossPercent = $cell.LossPercent; AddedRttMs = $cell.AddedRttMs
            DurationSeconds = $cell.DurationSeconds; ResultDirectory = $destination }
        $arguments.MeasureGoodput = $Profile -eq 'CI'
        & "$PSScriptRoot/../Test-BandwidthLinks.ps1" @arguments
        foreach ($side in 'a', 'b') {
            $csv = @(Get-ChildItem -LiteralPath (Join-Path $destination $side) -Filter '*.csv')
            $rows = @(foreach ($file in $csv) { Import-Csv -LiteralPath $file.FullName | Where-Object Peer -ne 'Total' })
            $tail = @($rows | Select-Object -Last 30)
            $rates = @($tail | Where-Object { $_.OutBpsAvg -ne '' } | ForEach-Object { [double]$_.OutBpsAvg })
            $record.Peers += [ordered]@{
                Side = $side; Samples = $rows.Count; TailSamples = $rates.Count
                FinalOutBps = ($rates | Measure-Object -Average).Average
                FinalStreams = $(if ($tail.Count) { $tail[-1].Streams })
                FinalState = $(if ($tail.Count) { $tail[-1].StreamState })
                Layers = @($tail.OutLayer | Where-Object { $_ } | Sort-Object -Unique)
            }
            if (!$rates.Count -or ($rates | Measure-Object -Maximum).Maximum -le 0) { $record.State = 'NoDelivery' }
        }

        if ($Profile -eq 'CI') {
            if ($record.State -eq 'NoDelivery') { throw 'Missing delivered traffic at the end of the run' }
            if ($cell.ReferenceStreams) {
                $arguments.FixedStreams = $cell.ReferenceStreams
                $arguments.DurationSeconds = 60
                $arguments.ResultDirectory = Join-Path $destination 'reference'
                & "$PSScriptRoot/../Test-BandwidthLinks.ps1" @arguments
            }
            & "$PSScriptRoot/Check-BandwidthMatrixCase.ps1" -Cell $cell -Directory $destination
        }
    } catch {
        Write-Warning "$id failed: $($_.Exception.Message)"
        $record.State = 'Failed'
        $record.Error = $_.Exception.Message
        $failed += $id
    }
    $record.Finished = [DateTimeOffset]::UtcNow
    $null = [IO.Directory]::CreateDirectory($destination)
    $record | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath "$recordFile.tmp"
    [IO.File]::Move("$recordFile.tmp", $recordFile)
    Write-Output "$id $($record.State)"
}

if ($failed.Count) { throw "Matrix cases failed: $($failed -join ', ')" }
