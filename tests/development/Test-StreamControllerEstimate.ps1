param (
    [string]$ModulePath = (Join-Path $PSScriptRoot '../../Network-Tools.psm1'),
    [switch]$ScoreOnly
)
$ErrorActionPreference = 'Stop'
$module = Import-Module $ModulePath -Force -PassThru

& $module {
    param ($ScoreOnly)

    & {
        $block = @{ Rate = 100e6 }
        $plan = New-BandwidthStreamPlan
        $null = Update-BandwidthStreamPlan $plan 0 $null -Ready $false
        if ($plan.Estimate.Blocks.Count) { throw 'The controller recorded a block before receiving any reports.' }
    }

    function Invoke-EstimateTrace {
        param ($Case)

        $plan = New-BandwidthStreamPlan -Maximum ($Case.Maximum ?? 8)
        if ($Case.Initial) {
            $plan.Count = $Case.Initial
            $plan.AcceptedCount = $Case.Initial
        }
        $changes = [System.Collections.Generic.List[object]]::new()
        $bytes = 0L
        $bytesBeforeTail = 0L
        $streamSeconds = 0.0
        $flowBytes = @{}
        $lastCount = $plan.Count
        $countSince = 0.0
        $lastReport = $null
        $previousMeasurement = $null
        $faultTime = $Case.FaultTime
        $slowdowns = $Case.TrialSlowdowns
        $slowdownAt = $null
        $firstSteady = $null
        $firstModel = $null
        $expected = 0L
        $received = 0L
        $interruptions = [System.Collections.Generic.List[double]]::new()
        $gapReports = [System.Collections.Generic.List[double]]::new()
        $steadyTimes = [System.Collections.Generic.List[double]]::new()
        $wasSteady = $false
        $previousReportTime = $null
        $nextReport = 0.0
        $nextGap = $Case.GapStart ?? 30.0
        $random = [Random]::new(($Case.Seed ?? 1))
        $ticksPerSecond = if ($Case.Cadence) { 20 } else { 4 }
        for ($tick = 0; $tick -le $Case.Duration * $ticksPerSecond; $tick++) {
            $now = $tick / [double]$ticksPerSecond
            if ($tick) { $streamSeconds += $plan.Count / [double]$ticksPerSecond }
            $flows = @(1..$plan.Count)
            if ($plan.Count -ne $lastCount) {
                $countSince = $now
                $lastCount = $plan.Count
                if ($lastCount -gt $plan.AcceptedCount) {
                    if ($Case.Fault -and $null -eq $faultTime) { $faultTime = $now + 7 }
                    if ($slowdowns -gt 0) {
                        $slowdownAt = $now + 7
                        $slowdowns--
                    }
                }
            }
            if ($Case.Fault -eq 'Reset' -and $faultTime -eq $now) {
                $bytes = 0L
                $flowBytes.Clear()
            }
            $rate = & $Case.Rate $plan.Count ($now - $countSince) $now
            $slowed = $null -ne $slowdownAt -and $now -ge $slowdownAt -and $now -lt $slowdownAt + 15
            if ($slowed) { $rate = [Math]::Min($rate, 20e6) }
            if ($Case.Noise) { $rate *= 1 + $Case.Noise * (2 * $random.NextDouble() - 1) }
            $perFlow = [long]($rate / (8.0 * $ticksPerSecond * $plan.Count))
            if ($plan.CalibrationRate -gt 0) {
                if ($null -eq $calibrationStart) { $calibrationStart = $now }
            } else { $calibrationStart = $null }
            foreach ($id in $flows) {
                if ($id -eq 1 -and $Case.StallFocus -and $now -ge $Case.StallFocus) { continue }
                $delivered = $perFlow
                if ($plan.CalibrationRate -gt 0 -and $now - $calibrationStart -ge $Case.CalibrationLag) {
                    $limited = [Math]::Min($perFlow, $plan.CalibrationRate / $ticksPerSecond)
                    $survivors = (& $Case.Rate ($plan.Count - 1) ($now - $countSince) $now) / (8.0 * $ticksPerSecond)
                    $delivered = if ($id -eq $plan.Focus) { $limited } else {
                        [Math]::Min($survivors, $perFlow * $plan.Count - $limited) / ($plan.Count - 1)
                    }
                }
                $flowBytes[$id] += [long]$delivered
                $bytes += [long]$delivered
            }

            if (!$tick) { $initialBytes = $bytes }
            if ($now -eq $Case.Duration - 30) { $bytesBeforeTail = $bytes }
            $paths = @{}
            foreach ($id in $flows) {
                if ($Case.Telemetry -eq 'None') { break }
                if ($Case.Telemetry -eq 'Missing' -and $id -eq $flows[-1]) { continue }
                $paths[$id] = @{
                    Id = $id; Time = $now; BaseRtt = 0.002; Rtt = 0.002
                    Window = 1MB; Mss = 1440; Recovery = $false
                    Retransmitted = 0L; Backlogged = $true
                }
                if ($Case.Telemetry -eq 'Window') { $paths[$id].Window = 7KB }
                if ($Case.Telemetry -eq 'Rtt') { $paths[$id].Rtt = 1.0 }
                if ($Case.Telemetry -eq 'Recovery' -or ($Case.Telemetry -eq 'OneRecovery' -and $id -eq $flows[0])) {
                    $paths[$id].Recovery = $true
                }
                if ($Case.PathWindow) { $paths[$id].Window = $Case.PathWindow }
                if ($Case.LimitedFrom -and $now -ge $Case.LimitedFrom) { $paths[$id].Window = $Case.LimitedWindow }
                if ($Case.PathRtt) { $paths[$id].BaseRtt = $paths[$id].Rtt = $Case.PathRtt }
            }
            $expected += 250
            $received += if ($Case.Telemetry -eq 'Loss') { 237 } else { 250 }
            $probeReport = if ($Case.Telemetry -notin 'None', 'NoProbe') {
                $probeTime = if ($Case.Telemetry -eq 'FutureProbe') { $now + 60 } else { $now }
                @{ Time = $probeTime; Expected = $expected; Received = $received }
            }
            $plan.EstimatePaths = $paths
            $measurement = $lastReport
            if ($now + 1e-9 -ge $nextReport) {
                $reportTime = if ($Case.Cadence) { $nextReport } else { $now }
                $sampleLag = $now - $reportTime
                $focus = if ($plan.Focus -in $flows) { $plan.Focus } else { $flows[0] }
                $plan.Path = $paths[$focus]
                $measurement = @{
                    Mark = if ($plan.Ready -and $now -ge $plan.MeasureAfter) { $plan.Mark } else { 0 }
                    Time = 700.0 + $reportTime; Streams = $plan.Count
                    Focus = $focus; Bytes = $bytes - [long]($perFlow * $plan.Count * $sampleLag * $ticksPerSecond)
                    Flow = [long]$flowBytes[$focus] - [long]($perFlow * $sampleLag * $ticksPerSecond)
                }
                $measurement.NetworkMetric = 'Link/1'
                $measurement.NetworkBytes = $measurement.SinkBytes = $measurement.Bytes
                if ($Case.StallFocus -and $now -ge $Case.StallFocus) {
                    $measurement.Bytes = $measurement.NetworkBytes = $measurement.SinkBytes = $bytes
                    $measurement.Flow = [long]$flowBytes[$focus]
                }
                if ($Case.Fault -eq 'Inconsistent' -and $faultTime -eq $now) {
                    $measurement.NetworkBytes = $measurement.SinkBytes - 1
                }
                if ($Case.PayloadOnly -or ($Case.CaptureFrom -and $now -lt $Case.CaptureFrom)) {
                    foreach ($key in 'NetworkMetric', 'NetworkBytes', 'SinkBytes') { $measurement.Remove($key) }
                }
                Set-BandwidthTestMeasurementEpoch $measurement $previousMeasurement
                $previousMeasurement = $measurement
                if ($Case.Fault -eq 'Stalled' -and $null -ne $faultTime -and $now -ge $faultTime) {
                    $measurement = $lastReport
                } else {
                    $lastReport = $measurement
                }
                if ($Case.Cadence) {
                    if ($Case.Gaps -and $previousReportTime -and $reportTime - $previousReportTime -gt 1.25) {
                        $gapReports.Add([Math]::Ceiling($now * 10 - 1e-9) / 10)
                    }
                    $previousReportTime = $reportTime
                    $nextReport = $reportTime + $Case.Cadence * (0.6 + 0.8 * $random.NextDouble())
                    if ($Case.Gaps -and $now -ge $nextGap) {
                        $nextReport = $reportTime + 1.3
                        $nextGap += 30
                    }
                }
            }

            if ($Case.Cadence -and $tick % 2) { continue }
            if ($Case.Fault -eq 'Gap' -and $null -ne $faultTime -and $now -ge $faultTime -and $now -lt $faultTime + 7) {
                $measurement = $null
            }
            $priorCount = $plan.Count
            $priorAccepted = $plan.AcceptedCount
            $priorMark = $plan.Mark
            $rtt = if ($slowed) { 4.0 } else { 2.0 }
            $count = Update-BandwidthStreamPlan $plan $now $measurement $rtt -Ready $true -FlowIds $flows -ProbeReport $probeReport
            if ($null -eq $firstModel -and $plan.Estimate.Model.Ready) { $firstModel = $plan.Estimate.Model }
            if ($count -ne $plan.Count -or $count -lt $plan.Minimum -or $count -gt $plan.Maximum) {
                throw "$($Case.Name) returned invalid count $count at $now seconds."
            }
            if ($plan.Phase -in 'EstimateShed', 'EstimateRestore' -and $plan.Mode -ne 'Steady') {
                throw "$($Case.Name) reported adapting during steady stream maintenance."
            }
            if ($priorCount -ne $count -or $priorAccepted -ne $plan.AcceptedCount) {
                if ($priorCount -ne $count -and $plan.Mark -le $priorMark) {
                    throw "$($Case.Name) changed the target count without a new report marker."
                }
                $changes.Add(@{
                    Time = $now; From = $priorCount; To = $count
                    PriorAccepted = $priorAccepted; Accepted = $plan.AcceptedCount; Phase = $plan.Phase
                    Kind = $plan.Estimate.Trial.Kind; Reason = $plan.LastDecision.Reason
                    Target = $plan.Estimate.Trial.Target; Recommended = $plan.Estimate.Model.Recommended
                    BaseRate = $plan.Estimate.Trial.Base.ScoreRate; BaseHigh = $plan.Estimate.Trial.Base.High
                })
            }
            if ($plan.Estimate.Interrupted) { $interruptions.Add($now) }
            if ($plan.VerifiedSteady -and -not $wasSteady) { $steadyTimes.Add($now) }
            $wasSteady = $plan.VerifiedSteady
            if ($plan.VerifiedSteady -and $null -eq $firstSteady) { $firstSteady = $now }
            if ($Case.Fault -and $Case.Fault -ne 'Gap' -and $null -ne $faultTime -and
                $now -ge $faultTime -and $plan.LastDecision.Reason -eq 'Telemetry') {
                break
            }
        }
        return @{ Plan = $plan; Changes = $changes; FirstSteady = $firstSteady; FirstModel = $firstModel
            TailBps = ($bytes - $bytesBeforeTail) * 8.0 / 30
            StreamSeconds = $streamSeconds; Bytes = $bytes - $initialBytes
            Interruptions = $interruptions; GapReports = $gapReports; SteadyTimes = $steadyTimes
            Headroom = Get-BandwidthEstimateHeadroom -Plan $plan -Now $now -Target $plan.Estimate.Target -Observed @{
                Rate = $plan.SteadyRate; NetworkRate = $plan.SteadyNetworkRate
            } -ShedFlow $flows[-1]
        }
    }

    if ($ScoreOnly) {
        foreach ($case in @(
            @{ Name = 'Shared plateau'; Rate = { 100e6 } }
            @{ Name = 'Per-flow cap'; Rate = { param ($n) [math]::Min(100e6, 25e6 * $n) }; Telemetry = 'None' }
            @{ Name = 'Loss-limited flows'; Maximum = 64; Telemetry = 'Loss'
                Rate = { param ($n) [math]::Min(900e6, 25e6 * $n) } }
            @{ Name = 'Surplus after recovery'; Initial = 8; Noise = 0; Rate = { param ($n,$age,$t)
                if ($t -lt 120) { [math]::Min(60e6, 8e6 * $n) } else { 100e6 }
            } }
        )) {
            $case.Duration = 360
            $case.Maximum = $case.Maximum ?? 8
            $case.Noise = $case.Noise ?? 0.02
            $case.Seed = 17
            $run = Invoke-EstimateTrace $case
            [pscustomobject]@{ Scenario = $case.Name; TailBps = $run.TailBps; DeliveredBytes = $run.Bytes
                AverageBps = $run.Bytes * 8.0 / $case.Duration
                StreamSeconds = $run.StreamSeconds; FinalStreams = $run.Plan.AcceptedCount
                CountChanges = $run.Changes.Where({ $_.From -ne $_.To }).Count }
        }
        return
    }

    $repeatable = { param ($count) [Math]::Min(100e6, $count * 25e6) }
    $gain = Invoke-EstimateTrace @{
        Name = 'Repeatable gain'; Duration = 120; Maximum = 4; Telemetry = 'NoProbe'; Rate = $repeatable
    }
    if ($gain.Plan.AcceptedCount -ne 4 -or $null -eq $gain.FirstSteady -or
        -not $gain.Changes.Where({ $_.From -eq 4 -and $_.To -eq 4 -and $_.PriorAccepted -eq 2 -and $_.Accepted -eq 4 }).Count -or
        $gain.Changes.Where({ $_.From -eq 4 -and $_.To -lt 4 -and $_.PriorAccepted -eq 2 }).Count) {
        throw 'An upward trial that sustained a gain must keep the extra streams active.'
    }

    $recovered = Invoke-EstimateTrace @{
        Name = 'Receiver reports resume after an interrupted increase'; Duration = 120; Maximum = 3
        Fault = 'Gap'; Telemetry = 'NoProbe'; Rate = $repeatable
    }
    $rollback = $recovered.Changes.Where({ $_.From -eq 3 -and $_.To -eq 2 -and $_.Reason -eq 'Telemetry' }, 'First')
    if (!$rollback -or $recovered.Plan.AcceptedCount -ne 3 -or !$recovered.Plan.VerifiedSteady) {
        throw 'The controller did not verify a fresh gain after receiver reports recovered from an interrupted increase.'
    }

    foreach ($case in @(
        @{ Name = 'A brief slowdown interrupts the gain from the third stream'; TrialSlowdowns = 1
            Ceiling = 32e6; ExpectedCount = 3; ExpectedRejections = 1 }
        @{ Name = 'A slowdown with no evidence of gain'; TrialSlowdowns = 1
            Ceiling = 24e6; ExpectedCount = 2; ExpectedRejections = 1 }
        @{ Name = 'A slowdown also affects the retry'; TrialSlowdowns = 4
            Ceiling = 32e6; ExpectedCount = 2; ExpectedRejections = 2 }
    )) {
        $case.Maximum = 3
        $case.Duration = 175
        $case.Telemetry = 'NoProbe'
        $case.Rate = { param ($count) [Math]::Min($case.Ceiling, 12e6 * $count) }
        $slowTrial = Invoke-EstimateTrace $case
        $rejections = $slowTrial.Changes.Where({ $_.From -eq 3 -and $_.To -eq 2 -and $_.Reason -eq 'AddGain' })
        if ($rejections.Count -ne $case.ExpectedRejections -or $slowTrial.Plan.AcceptedCount -ne $case.ExpectedCount -or
            !$slowTrial.Plan.VerifiedSteady) {
            throw "$($case.Name) ended at $($slowTrial.Plan.AcceptedCount) streams after $($rejections.Count) rejections. $($slowTrial.Changes | ConvertTo-Json -Compress)"
        }
    }

    $betweenTrials = Invoke-EstimateTrace @{
        Name = 'Receiver reports resume between increases'; Duration = 300; Maximum = 8
        Fault = 'Gap'; FaultTime = 42; Telemetry = 'NoProbe'
        Rate = { param ($count) [Math]::Min(200e6, $count * 25e6) }
    }
    if (!$betweenTrials.Interruptions.Count -or $betweenTrials.Plan.AcceptedCount -ne 8 -or !$betweenTrials.Plan.VerifiedSteady) {
        throw 'The controller lost the opportunity to grow after receiver reports were interrupted between trials.'
    }

    $lagged = Invoke-EstimateTrace @{
        Name = 'Buffered data delays the focus flow response'; Duration = 120; Maximum = 4
        Telemetry = 'None'; Rate = $repeatable; CalibrationLag = 3
    }
    if ($lagged.Plan.AcceptedCount -ne 4) { throw 'The controller scored a flow restriction before it reached the receiver.' }

    $startupModelRate = {
        param ($count, $age, $now)
        if ($count -gt 2) { 200e6 }
        elseif ($now -lt 5.0) { 300e6 }
        else { 65e6 }
    }
    $direct = Invoke-EstimateTrace @{
        Name = 'Initial model respects the eight-stream step limit'; Maximum = 13; Duration = 120
        PathWindow = 5KB; Rate = $startupModelRate
    }
    $firstJump = $direct.Changes.Where({ $_.To -gt $_.From }, 'First')
    if (-not $firstJump -or $firstJump[0].To -ne 10 -or -not ($direct.Changes.Where({ $_.Accepted -eq 10 })).Count) {
        throw "The initial model did not recommend the capped count or failed to verify its gain within two minutes. $($direct.Changes | ConvertTo-Json -Compress)"
    }
    $initialAcceptance = $direct.Changes.Where({ $_.Accepted -eq 10 }, 'First')[0]
    if (($direct.Changes.Where({ $_.Time -lt $initialAcceptance.Time -and $_.To -lt $_.From })).Count) {
        throw 'The first model setting was interrupted despite a clear sustained gain.'
    }

    $clean = Invoke-EstimateTrace @{
        Name = 'Clean-link variation within tolerance'; Maximum = 64; Duration = 120
        PathRtt = 0.0005; PathWindow = 31240
        Rate = { param ($count, $age, $now) if ($now -lt 5) { 999.87e6 } else { 999.61e6 } }
    }
    if ($clean.Plan.AcceptedCount -ne 2 -or ($clean.Changes.Where({ $_.Kind -eq 'InitialModel' -or $_.To -gt 4 })).Count) {
        throw 'Clean-link variation within the throughput tolerance triggered model-sized growth.'
    }
    $withoutModel = Invoke-EstimateTrace @{
        Name = 'Missing initial model telemetry'; Maximum = 13; Duration = 120
        PathWindow = 5KB; Telemetry = 'NoProbe'; Rate = $startupModelRate
    }
    $firstProbe = $withoutModel.Changes.Where({ $_.To -gt $_.From }, 'First')
    if (-not $firstProbe -or $firstProbe[0].To -gt 4 -or $withoutModel.Plan.AcceptedCount -le 2) {
        throw 'Missing telemetry either enabled an initial model jump or disabled bounded discovery.'
    }
    $feedback = Invoke-EstimateTrace @{
        Name = 'Bounded feedback after a repeatable deficit'; Maximum = 32; Duration = 420
        PathWindow = 5KB
        Rate = {
            param ($count, $age, $now)
            if ($count -le 2) {
                if ($now -lt 5.0) { 300e6 } else { 65e6 }
            } elseif ($now -lt 150.0) {
                200e6
            } else {
                [Math]::Min(220e6, $count * 12e6)
            }
        }
    }
    $probeGrowth = $feedback.Changes.Where({ $_.To -gt $_.From -and $_.Accepted -eq $_.PriorAccepted })
    $laterProbes = $probeGrowth.Where({ $_.Time -gt 150 -and $_.Phase -eq 'EstimateAdd' })
    if ($probeGrowth.Count -lt 2 -or $probeGrowth[0].To - $probeGrowth[0].From -ne 8 -or -not $laterProbes.Count -or
        $laterProbes[0].To - $laterProbes[0].From -ne 2 -or
        ($laterProbes.Where({ $_.To - $_.From -gt 8 })).Count -or
        $feedback.Plan.Estimate.Target -lt 215e6 -or $feedback.Plan.AcceptedCount -lt 19) {
        throw "The wake after a sustained change did not restart at two and recover the new target. $($feedback.Changes | ConvertTo-Json -Compress)"
    }

    $modelHold = Invoke-EstimateTrace @{
        Name = 'Later deficit after an initial recommendation to hold'; Maximum = 32; Duration = 155
        LimitedFrom = 58; LimitedWindow = 4KB
        Rate = {
            param ($count, $age, $now)
            if ($now -lt 35) { 200e6 }
            elseif ($now -lt 58 -or $count -gt 2) { 300e6 }
            else { 45e6 }
        }
    }
    $corrections = $modelHold.Changes.Where({ $_.To -gt $_.From -and $_.Time -ge 58 })
    if ($modelHold.FirstModel.Recommended -ne 2 -or
        -not ($corrections.Where({ $_.Kind -eq 'ModelFeedback' })).Count -or
        ($corrections.Where({ $_.Kind -eq 'InitialModel' -or $_.To - $_.From -gt [Math]::Min(8, $_.From) })).Count) {
        throw "A later target reused the initial model's uncapped setting. $($modelHold.Changes | ConvertTo-Json -Compress)"
    }

    $variableDeficit = Invoke-EstimateTrace @{
        Name = 'Below-target average with periodic full-rate blocks'; Maximum = 16; Duration = 145
        LimitedFrom = 59; LimitedWindow = 8KB
        Rate = {
            param ($count, $age, $now)
            if ($now -lt 59 -or $count -gt 2 -or ($now - 59) % 12 -lt 8) { 200e6 }
            else { 40e6 }
        }
    }
    $correction = $variableDeficit.Changes.Where({ $_.Kind -eq 'ModelFeedback' -and $_.To -gt $_.From }, 'First')
    $acceptance = $variableDeficit.Changes.Where({ $_.Reason -eq 'ModelGain' -and $_.Accepted -gt $_.PriorAccepted }, 'First')
    $trial = $correction | Select-Object -First 1
    $tolerance = Get-BandwidthStreamTolerance $trial.Target
    if (-not $correction -or -not $acceptance -or $correction[0].Time -lt 59 -or
        $trial.Recommended -le $trial.From -or $trial.BaseHigh -lt $trial.Target - $tolerance -or
        $trial.BaseRate -ge $trial.Target - $tolerance -or
        ($variableDeficit.Changes.Where({
            $_.From -gt $_.To -and $_.Time -gt $correction[0].Time -and $_.Time -lt $acceptance[0].Time
        })).Count) {
        throw "Periodic full-rate blocks prevented direct correction of a sustained deficit. $($variableDeficit.Changes | ConvertTo-Json -Compress)"
    }

    $startup = Invoke-EstimateTrace @{
        Name = 'Startup-only gain'; Duration = 120; Maximum = 4; Telemetry = 'NoProbe'
        Rate = { param ($count, $age) if ($count -eq 1) { 25e6 } elseif ($count -gt 2 -and $age -lt 8) { 100e6 } else { 50e6 } }
    }
    if ($startup.Plan.AcceptedCount -ne 2 -or -not ($startup.Changes.Where({
        $_.From -gt 2 -and $_.To -eq 2 -and $_.Reason -eq 'AddGain'
    })).Count) {
        throw 'A startup-only gain was either accepted or never tried and rolled back.'
    }

    $flat = { 100e6 }
    $wake = Invoke-EstimateTrace @{
        Name = 'Fresh upward search from eight'; Initial = 8; Maximum = 24; Duration = 560
        Telemetry = 'NoProbe'
        Rate = {
            param ($count, $age, $now)
            if ($now -lt 210) { return [Math]::Min(90e6, $count * 12e6) }
            return [Math]::Min(95e6, 32e6 + $count * 5e6)
        }
    }
    $opens = @($wake.Changes | Where-Object { $_.Time -gt 210 -and $_.Phase -eq 'EstimateAdd' })
    if ($opens.Count -lt 3 -or $opens[0].From -ne 8 -or $opens[0].To -ne 10 -or
        $opens[1].From -ne 10 -or $opens[1].To -ne 12 -or $opens[2].From -ne 12 -or $opens[2].To -ne 14 -or
        $wake.Plan.AcceptedCount -ne 13 -or $wake.Changes.Where({ $_.Time -gt 500 }).Count) {
        throw "A wake failed to repeat two-stream gains, walk back, or stay steady. $($wake.Changes | ConvertTo-Json -Compress)"
    }
    $scaling = Invoke-EstimateTrace @{
        Name = 'Widen after proportional gains'; Duration = 350; Maximum = 32; Telemetry = 'NoProbe'
        Rate = { param ($count) [Math]::Min(200e6, $count * 10e6) }
    }
    $steps = @($scaling.Changes | Where-Object Phase -eq 'EstimateAdd' | ForEach-Object { $_.To - $_.From })
    if ($steps.Count -lt 3 -or $steps[0] -ne 2 -or $steps[1] -ne 4 -or $steps[2] -ne 8 -or
        ($steps | Where-Object { $_ -gt 8 })) {
        throw "Strong measured gains did not widen the next trial within its cap: $steps"
    }
    $taper = Invoke-EstimateTrace @{
        Name = 'Narrow the opening as marginal gains fall'; Duration = 300; Maximum = 24; Telemetry = 'NoProbe'
        Rate = { param ($count) [Math]::Min(90e6, $count * 10e6) }
    }
    $afterWideGain = @($taper.Changes | Where-Object { $_.From -eq 16 -and $_.Phase -eq 'EstimateAdd' })
    if ($afterWideGain.Count -ne 1 -or $afterWideGain[0].To -ne 18) {
        throw 'A tapering gain from eight additional streams did not reduce the next opening to two.'
    }
    $giveback = Invoke-EstimateTrace @{
        Name = 'One tolerance across consecutive sheds'; Initial = 8; Maximum = 8; Duration = 280
        Rate = { param ($count) 100e6 - (8 - $count) * 0.65e6 }
    }
    if ($giveback.Plan.AcceptedCount -ne 7 -or $giveback.Changes.Where({ $_.Accepted -lt 7 }).Count) {
        throw 'Successive one-stream reductions gave back more than one tolerance.'
    }
    foreach ($cap in 36e6, 40e6) {
        $knee = Invoke-EstimateTrace @{
            Name = 'Refinement at a per-flow ceiling'; Duration = 200; Maximum = 12; Telemetry = 'NoProbe'
            Rate = { param ($count) [Math]::Min($cap, $count * 12e6) }
        }
        $sheds = @($knee.Changes | Where-Object Phase -eq 'EstimateShed')
        if (($cap -eq 40e6 -and ($knee.Plan.AcceptedCount -ne 4 -or $sheds.Count)) -or
            ($cap -eq 36e6 -and $knee.Plan.AcceptedCount -ne 3)) {
            throw "Incorrect one-stream refinement at $cap bit/s. $($knee.Changes | ConvertTo-Json -Compress)"
        }
    }
    $shed = Invoke-EstimateTrace @{ Name = 'Verified shedding'; Initial = 4; Maximum = 4; Duration = 180; Rate = $flat }
    $reductions = $shed.Changes.Where({ $_.Accepted -lt $_.PriorAccepted })
    if ($shed.Plan.AcceptedCount -ne 2 -or $reductions.Count -ne 2 -or
        $reductions[0].To -ne 2 -or $reductions[0].Phase -ne 'EstimateShed' -or
        ($reductions.Where({ $_.PriorAccepted - $_.Accepted -ne 1 })).Count) {
        throw "A flat target with headroom ended at $($shed.Plan.AcceptedCount) after $($reductions.Count) reductions. $($shed.Headroom | ConvertTo-Json -Compress)"
    }
    foreach ($constraint in 'Loss', 'Window', 'Rtt', 'Recovery', 'Missing', 'NoProbe', 'FutureProbe') {
        $blocked = Invoke-EstimateTrace @{
            Name = "No shrink with $constraint"; Initial = 4; Maximum = 4; Duration = 120
            Telemetry = $constraint; Rate = $flat
        }
        if ($null -eq $blocked.FirstSteady -or $blocked.Changes.Count -ne 0) {
            throw "$constraint telemetry allowed shedding or prevented collection of the steady receiver rate."
        }
    }
    $partialRecovery = Invoke-EstimateTrace @{
        Name = 'Sufficient healthy capacity during partial recovery'; Initial = 4; Maximum = 4; Duration = 120
        Telemetry = 'OneRecovery'; Rate = $flat
    }
    if (-not ($partialRecovery.Changes.Where({ $_.PriorAccepted -eq 4 -and $_.Accepted -eq 3 })).Count) {
        throw 'One recovering survivor blocked a reduction even though the healthy survivors could carry the target.'
    }

    $failed = Invoke-EstimateTrace @{
        Name = 'Failed shedding'; Initial = 4; Maximum = 4; Duration = 120
        Rate = { param ($count) if ($count -eq 4) { 100e6 } else { 75e6 } }
    }
    if ($failed.Plan.AcceptedCount -ne 4 -or -not ($failed.Changes.Where({
        $_.From -eq 3 -and $_.To -eq 4 -and $_.Reason -eq 'ShedDeficit'
    })).Count) {
        throw 'A one-stream shed that lowered delivery did not restore the accepted count.'
    }

    foreach ($condition in @(
        @{ Name = 'Receiver epoch reset'; Fault = 'Reset' }
        @{ Name = 'Inconsistent capture counters'; Fault = 'Inconsistent' }
        @{ Name = 'Stalled receiver reports'; Fault = 'Stalled' }
    )) {
        $condition.Duration = 100
        $condition.Maximum = 4
        $condition.Telemetry = 'NoProbe'
        $condition.Rate = $repeatable
        $interrupted = Invoke-EstimateTrace $condition
        if ($interrupted.Plan.AcceptedCount -ne 2 -or -not ($interrupted.Changes.Where({
            $_.From -eq 4 -and $_.To -eq 2 -and $_.Reason -eq 'Telemetry'
        })).Count) {
            throw "$($condition.Name) contributed to a trial decision or failed to release the extra streams."
        }
    }

    $refresh = Invoke-EstimateTrace @{
        Name = 'Expired target'; Maximum = 2; Duration = 245
        Rate = {
            param ($count, $age, $now)
            if ($now -lt 40) { 50e6 }
            elseif ($now -lt 100) { 100e6 }
            else { 60e6 }
        }
    }
    if ($refresh.Plan.Estimate.Target -lt 59e6 -or $refresh.Plan.Estimate.Target -gt 61e6) {
        throw 'The old sustained peak survived beyond its evidence horizon.'
    }

    $lateCapture = Invoke-EstimateTrace @{
        Name = 'Capture arrives during the first payload block'; CaptureFrom = 2.75; Duration = 80
        Rate = $flat; Maximum = 2
    }
    if ($lateCapture.Plan.CaptureFallback -or $lateCapture.Plan.Estimate.Metric -ne 'Link/1' -or
        -not $lateCapture.Plan.VerifiedSteady) {
        throw 'A provisional payload block prevented a fresh captured baseline.'
    }

    foreach ($case in @(
        @{ Name = 'Payload-limited streams'; Rate = $repeatable; Accepted = 4 }
        @{ Name = 'Payload plateau'; Rate = $flat; Accepted = 2 }
        @{ Name = 'Payload reduction'; Rate = $flat; Initial = 4; Accepted = 2 }
        @{ Name = 'Payload reduction loses delivery'; Initial = 4; Accepted = 4
            Rate = { param ($count) [Math]::Min(100e6, $count * 25e6) } }
        @{ Name = 'Payload receiver counter resets'; Fault = 'Reset'; Rate = $repeatable; Accepted = 2 }
        @{ Name = 'Payload receiver clock stops'; Fault = 'Stalled'; Rate = $repeatable; Accepted = 2 }
    )) {
        $case.PayloadOnly = $true
        $case.Duration = 240
        $case.Maximum = 4
        if ($case.Fault -or $case.Name -eq 'Payload-limited streams') { $case.Telemetry = 'NoProbe' }
        $run = Invoke-EstimateTrace $case
        if ($run.Plan.ScoreMetric -ne 'Payload' -or $run.Plan.NetworkScored -or
            $run.Plan.AcceptedCount -ne $case.Accepted -or
            ($case.Fault -and $run.Plan.LastDecision.Reason -ne 'Telemetry')) {
            throw "$($case.Name) ended at $($run.Plan.AcceptedCount) with $($run.Plan.LastDecision.Reason)."
        }
    }
    $stalled = Invoke-EstimateTrace @{
        Name = 'Stalled focus with live aggregate delivery'; Initial = 4; Maximum = 4
        Duration = 100; StallFocus = 40; Telemetry = 'NoProbe'; Rate = $repeatable
    }
    if ($stalled.Plan.Focus -eq 1 -or $stalled.Plan.AcceptedCount -lt 3 -or
        -not $stalled.SteadyTimes.Where({ $_ -ge 40 -and $_ -le 60 }).Count -or
        $stalled.Plan.SteadyRate -ne 75e6) {
        throw "The estimator did not recover from a stalled focus: $($stalled.SteadyTimes -join ', '), focus $($stalled.Plan.Focus)."
    }

    $mostPlateauTransitions = 0
    foreach ($noise in 0.02, 0.05, 0.10) {
        foreach ($seed in 1..20) {
            $plateau = Invoke-EstimateTrace @{
                Name = 'Noisy aggregate plateau'; Duration = 300; Maximum = 8
                Rate = $flat; Noise = $noise; Seed = $seed
            }
            if ($null -eq $plateau.FirstSteady -or $plateau.FirstSteady -gt 25 -or
                $plateau.Plan.AcceptedCount -ne 2 -or $plateau.Changes.Where({
                    $_.Accepted -ne 2 -or $_.To -gt 4
                }).Count) {
                throw "The aggregate plateau retained an unnecessary flow at noise $noise and seed $seed. $($plateau.Changes | ConvertTo-Json -Compress)"
            }
            $trials = $plateau.Changes.Where({ $_.To -gt $_.From })
            for ($i = 1; $i -lt $trials.Count; $i++) {
                if ($trials[$i].Time - $trials[$i - 1].Time -lt 36) {
                    throw "Aggregate-plateau trials did not back off at noise $noise and seed $seed."
                }
            }
            $mostPlateauTransitions = [Math]::Max($mostPlateauTransitions, $plateau.Changes.Count)
            $growth = Invoke-EstimateTrace @{
                Name = 'Noisy per-flow limit followed by an aggregate plateau'; Duration = 300; Maximum = 8
                Rate = $repeatable; Noise = $noise; Seed = $seed; Telemetry = 'None'
            }
            if (-not $growth.Changes.Where({ $_.Accepted -eq 4 -and $_.Time -le 90 }).Count -or
                $growth.Plan.AcceptedCount -ne 4 -or -not $growth.Plan.VerifiedSteady -or
                $growth.Changes.Where({ $_.Accepted -gt 4 -or ($_.Time -gt 60 -and $_.Accepted -lt 4) }).Count) {
                throw "The per-flow limit did not converge at noise $noise and seed $seed. $($growth.Changes | ConvertTo-Json -Compress)"
            }
        }
    }

    foreach ($cadence in 0.1, 0.25, 0.8) {
        $run = Invoke-EstimateTrace @{
            Name = 'Independent jittered reports'; Duration = 120; Maximum = 4
            Rate = $repeatable; Cadence = $cadence; Seed = 159; Telemetry = 'None'
        }
        if ($null -eq $run.FirstSteady -or $run.Plan.AcceptedCount -ne 4 -or
            -not $run.Plan.VerifiedSteady -or $run.Interruptions.Count) {
            throw "The controller did not settle with independent $cadence second reports. $($run.Changes | ConvertTo-Json -Compress)"
        }
    }

    $gaps = Invoke-EstimateTrace @{
        Name = 'Periodic gaps after growing the incumbent'; Duration = 178; Maximum = 4
        Rate = $repeatable; Cadence = 0.8; Seed = 159; Gaps = $true; GapStart = 90; Telemetry = 'None'
    }
    if ($gaps.GapReports.Count -ne 3 -or "$($gaps.Interruptions)" -cne "$($gaps.GapReports)" -or
        $gaps.Plan.AcceptedCount -ne 4 -or $gaps.Changes.Where({ $_.Time -ge 90 }).Count -or
        -not $gaps.Plan.VerifiedSteady) {
        throw "Expected one interruption per report gap and recovery at the incumbent. Gaps: $($gaps.GapReports). Interruptions: $($gaps.Interruptions)."
    }

    foreach ($maximum in 2, 3, 4) {
        $run = Invoke-EstimateTrace @{
            Name = 'Bounded discovery without path or probe telemetry'; Duration = 120
            Maximum = $maximum; Rate = $repeatable; Telemetry = 'None'
        }
        if ($run.Plan.AcceptedCount -ne $maximum -or -not $run.Plan.VerifiedSteady -or
            $run.Changes.Where({ $_.To - $_.From -gt [Math]::Min(8, $_.From) }).Count -or
            $run.Changes.Where({ $_.Accepted -lt $_.PriorAccepted }).Count) {
            throw "Discovery without path or probe telemetry did not settle at the limit $maximum."
        }
    }

    "Estimate controller model checks passed. Most aggregate-plateau count transitions: $mostPlateauTransitions."
} $ScoreOnly
