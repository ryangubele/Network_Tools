$env:NETWORK_TOOLS_TEST_NO_ELEVATION = '1'

class DnsQueryTestClient {
    static [Threading.Tasks.Task] Inspect($name, $endpoint, $uri, $question, $code, $tcp, $dnssec, $trace, $spf, $timeout, $stopToken) {
        $reply = @{
            Status = 'NOERROR'
            Answer = @(@{ Name = $question; Type = 'TXT'; Class = 'IN'; Text = 'vendor-verification=sample' })
        }
        return [Threading.Tasks.Task]::FromResult($reply)
    }

    static [string] Compare($responses) { return 'Same' }
}

Describe 'DNS TXT provider refresh cancellation' {
    BeforeAll { Import-Module (Join-Path $PSScriptRoot '../Network-Tools.psd1') -Force }

    It 'propagates the <Signal> stop signal to a pending provider refresh' -ForEach @(
        @{ Signal = 'watch' }
        @{ Signal = 'pipeline' }
    ) {
        InModuleScope Network-Tools -Parameters @{ Cache = (Join-Path $TestDrive "$Signal.json"); Signal = $Signal; Client = [DnsQueryTestClient] } {
            param ($Cache, $Signal, $Client)

            function Initialize-DnsClient { $Client }
            function Get-DnsQuestions { @{ Name = 'example.test'; Type = 'TXT'; Code = 16; Request = 'TXT' } }
            function Get-DnsSources { @{ Name = 'Synthetic' } }
            function Get-DnsTxtProviderCachePath { $Cache }
            function Test-DnsTxtProviderAutoUpdateDisabled { $false }

            $stop = [Threading.CancellationTokenSource]::new()
            $watchToken = [Threading.CancellationToken]::None
            $pipelineToken = [Threading.CancellationToken]::None
            if ($Signal -eq 'watch') { $watchToken = $stop.Token }
            else { $pipelineToken = $stop.Token }
            function Get-NetworkToolsPipelineStopToken { $pipelineToken }

            $probe = @{ Started = $false; Canceled = $false }
            function Invoke-DnsTxtProviderFetch {
                param ([string]$Uri, [int]$TimeoutSec, [Threading.CancellationToken]$StopToken = [Threading.CancellationToken]::None)

                # Start the pending work before firing Stop, so the test needs no scheduling or timing assumptions.
                $pending = [Threading.Tasks.Task]::Delay([Threading.Timeout]::Infinite, $StopToken)
                $probe.Started = !$pending.IsCompleted
                $stop.Cancel()
                $probe.Canceled = $pending.IsCanceled
                if ($pending.IsCanceled) { $pending.GetAwaiter().GetResult() }
                '{"schemaVersion":1,"updated":"2099-01-01","providers":[{"name":"Test vendor","match":"exact","value":"vendor-verification"}]}'
            }

            $originalAttempt = $script:DnsTxtProviderAttemptedAt
            $originalBundledPath = $script:DnsTxtProviderBundledPath
            $originalMemo = $script:DnsTxtProviderMemo
            try {
                $script:DnsTxtProviderAttemptedAt = [datetime]::MinValue
                $script:DnsTxtProviderBundledPath = "$Cache.missing"
                $result = Invoke-DnsQuery example.test TXT -StopToken $watchToken -AsObject
                $probe.Started | Should -BeTrue
                $probe.Canceled | Should -BeTrue
                $result | Should -BeNullOrEmpty
                Test-Path -LiteralPath $Cache | Should -BeFalse
                Test-Path -LiteralPath "$Cache.attempt" | Should -BeTrue
            } finally {
                $stop.Dispose()
                $script:DnsTxtProviderAttemptedAt = $originalAttempt
                $script:DnsTxtProviderBundledPath = $originalBundledPath
                $script:DnsTxtProviderMemo = $originalMemo
            }
        }
    }
}
