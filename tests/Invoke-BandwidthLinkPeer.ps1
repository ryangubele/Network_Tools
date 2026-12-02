param ($Repo, $Local, $Peer, $Folder, $Direction, [double]$Duration, [int]$Maximum, [int]$Packets, $Capture, $CaseName, [int]$FixedStreams, [int]$MeasureGoodput)
$ErrorActionPreference = 'Stop'
$module = Import-Module (Join-Path $Repo Network-Tools.psd1) -PassThru
if ($CaseName -eq 'accounting') {
    & "$PSScriptRoot/bandwidth/Test-PeerCounters.ps1" $module $Local $Peer $Folder
    return
}
& $module {
    param ($Capture, $MetricFile, $CaseName, $Local)
    if ($CaseName -eq 'reverse-demand') {
        $script:TestInstanceId = if ($Local -eq '192.0.2.1') { '1' * 32 } else { '2' * 32 }
        $script:OriginalHello = (Get-Item Function:New-BandwidthTestHello).ScriptBlock
        function script:New-BandwidthTestHello {
            param ($State)
            $State.InstanceId = $script:TestInstanceId
            & $script:OriginalHello $State
        }
    }
    if ($Capture -eq 'off') { function script:Open-BandwidthTestPacketObserver { } }
    $script:MeasuredMetrics = [System.Collections.Generic.HashSet[string]]::new()
    $script:OriginalStreamPlan = (Get-Item Function:Update-BandwidthStreamPlan).ScriptBlock
    $script:MetricDestination = $MetricFile
    if ($CaseName -eq 'matrix') { $script:DecisionFile = Join-Path (Split-Path $MetricFile) 'decisions.jsonl' }
    function script:Update-BandwidthStreamPlan {
        param ($Plan, [double]$Now, $Measurement, $RttMs, [bool]$Ready = $true, [int[]]$FlowIds = @(), $ProbeReport)
        $count = & $script:OriginalStreamPlan @PSBoundParameters
        if ($script:DecisionFile -and $Plan.Estimate.Model.Ready -and
            ![object]::ReferenceEquals($script:LastPrediction, $Plan.Estimate.Model)) {
            $script:LastPrediction = $Plan.Estimate.Model
            [ordered]@{ Time = $Now; Model = $Plan.Estimate.Model } | ConvertTo-Json -Depth 4 -Compress |
                Add-Content -LiteralPath (Join-Path (Split-Path $script:DecisionFile) 'predictions.jsonl')
        }
        if ($Plan.VerifiedSteady -and $script:MeasuredMetrics.Add($Plan.ScoreMetric)) {
            Add-Content -LiteralPath $script:MetricDestination -Value $Plan.ScoreMetric
        }
        if ($script:DecisionFile -and $Plan.LastDecision -and
            ![object]::ReferenceEquals($script:LastMatrixDecision, $Plan.LastDecision)) {
            $script:LastMatrixDecision = $Plan.LastDecision
            [ordered]@{ Time = $Now; Accepted = $Plan.AcceptedCount; Live = $count; Decision = $Plan.LastDecision } |
                ConvertTo-Json -Depth 6 -Compress | Add-Content -LiteralPath $script:DecisionFile
        }
        return $count
    }
} $Capture (Join-Path $Folder metrics) $CaseName $Local
$settings = @{ Peer = $Peer; LocalAddress = $Local; Port = 5501; Direction = $Direction
    Duration = $Duration; MaxStreams = $Maximum; MaxPerPeer = $Maximum; CsvInterval = 1; OutputPath = $Folder; NoDisplay = $true }
if ($FixedStreams) { $settings.Streams = $FixedStreams }
if ($CaseName -eq 'matrix') { $settings.PlotFile = 'bwtest-1s.svg'; $settings.CsvFile = 'bwtest-1s.csv' }
if ($MeasureGoodput) { $settings.Goodput = $true }
if ($Packets) { $settings.PacketRate = $Packets; $settings.PacketSize = 128 }
Invoke-BandwidthTest @settings | ConvertTo-Json -AsArray | Set-Content -LiteralPath (Join-Path $Folder summary.json)
