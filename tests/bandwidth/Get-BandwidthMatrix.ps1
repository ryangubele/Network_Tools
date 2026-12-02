[CmdletBinding()]
param (
    [ValidateSet('Development', 'CI')][string]$Profile = 'CI',
    [switch]$Include10Gigabit
)

if ($Include10Gigabit -and $Profile -ne 'Development') { throw '10 Gbit/s requires the Development profile.' }
$rates = 64000L, 128000L, 1000000L, 10000000L, 100000000L, 1000000000L
if ($Include10Gigabit) { $rates += 10000000000L }
$caseNames = @{
    '64000-0-0'         = 'clean-64k'
    '64000-1-100'       = 'dirty-64k'
    '100000000-0-0'     = 'clean-100m'
    '1000000000-0-0'    = 'clean-1g'
    '1000000000-0.1-20' = 'dirty-1g'
}
foreach ($loss in 0, 0.1, 1, 10) {
    foreach ($rtt in 0, 20, 50, 100, 500) {
        foreach ($rate in $rates) {
            $lossText = $loss.ToString([CultureInfo]::InvariantCulture)
            $key = "$rate-$lossText-$rtt"
            $name = $caseNames[$key] ?? $key
            if ($Profile -eq 'CI' -and $name -ne 'dirty-64k') { continue }
            [pscustomobject]@{
                Name = $name
                ReferenceStreams = if ($Profile -eq 'CI') { 2 } else { 0 }
                RateBps = $rate
                LossPercent = $loss
                AddedRttMs = $rtt
                DurationSeconds = if ($Profile -eq 'CI') { 105 } else { 600 }
            }
        }
    }
}
