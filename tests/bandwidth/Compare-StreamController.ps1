param (
    [string]$CandidateModule = (Join-Path $PSScriptRoot '../../Network-Tools.psm1')
)
$ErrorActionPreference = 'Stop'
$trace = Join-Path $PSScriptRoot '../development/Test-StreamControllerEstimate.ps1'
$baseline = @(Import-Csv -LiteralPath (Join-Path $PSScriptRoot 'controller-baseline.csv'))
$candidate = @(& $trace -ScoreOnly -ModulePath $CandidateModule)
if (!$baseline.Count -or $candidate.Count -ne $baseline.Count -or
    @($candidate.Scenario | Sort-Object -Unique).Count -ne $candidate.Count) { throw 'Incomplete controller comparison' }
$failures = foreach ($current in $candidate) {
    $prior = @($baseline | Where-Object Scenario -eq $current.Scenario)
    if ($prior.Count -ne 1) { throw "Missing or ambiguous baseline for $($current.Scenario)" }
    $prior = $prior[0]
    Write-Host "$($current.Scenario) (baseline -> candidate)"
    foreach ($metric in 'TailBps','AverageBps','FinalStreams') {
        foreach ($value in $prior.$metric,$current.$metric) {
            if (![double]::IsFinite([double]$value) -or [double]$value -le 0) { throw "Invalid $metric for $($current.Scenario)" }
        }
        Write-Host "  $metric $($prior.$metric) -> $($current.$metric)"
    }
    $tail = [double]$prior.TailBps
    $average = [double]$prior.AverageBps
    $tolerance = [math]::Clamp(0.01 * $tail, 5000.0, 5e6)
    if ($current.TailBps -lt $tail - $tolerance) {
        "$($current.Scenario) lost more than $tolerance bit/s in the final 30 simulated seconds"
    }
    $averageTolerance = [math]::Clamp(0.01 * $average, 5000.0, 5e6)
    if ($current.AverageBps -lt $average - $averageTolerance) {
        "$($current.Scenario) lost more than $averageTolerance bit/s over the whole simulated run"
    }
    if ($current.FinalStreams -gt 2 * [int]$prior.FinalStreams -and $current.TailBps -le $tail + $tolerance) {
        "$($current.Scenario) retained more than twice the baseline streams without a meaningful throughput gain"
    }
}
if ($failures) { throw ($failures -join [Environment]::NewLine) }
