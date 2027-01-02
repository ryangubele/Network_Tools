param (
    [ValidateSet('iperf3', 'iperf2', 'btest')]
    [string]$Protocol,
    [string]$Reference,
    [string]$Client,
    [switch]$BtestReferenceOneWayPaced
)

$env:NETWORK_TOOLS_TEST_NO_ELEVATION = '1'

BeforeDiscovery {
    . (Join-Path $PSScriptRoot '../BandwidthInteropCases.ps1')
    $cases = switch ($Protocol) {
        'iperf3' { Get-Iperf3InteropCases }
        'iperf2' { Get-Iperf2InteropCases }
        'btest' { Get-BtestInteropCases -ReferenceOneWayPaced:$BtestReferenceOneWayPaced }
    }
    $cases = @($cases | ForEach-Object { @{ Name = $_.Name; Case = $_ } })
}

Describe 'Bandwidth interoperability with <Protocol>' -ForEach @(@{ Protocol = $Protocol; Reference = $Reference; Client = $Client }) {
    BeforeAll {
        if (!$IsLinux) { throw 'Run the reference interoperability suite on Linux.' }
        $fixtures = Join-Path $PSScriptRoot '..'
        switch ($Protocol) {
            'iperf3' {
                . (Join-Path $fixtures 'Test-Iperf3Interop.ps1') -Iperf3 $Reference -FixtureOnly -OutputDirectory $TestDrive
                $runCase = 'Invoke-Iperf3InteropCase'
            }
            'iperf2' {
                . (Join-Path $fixtures 'Test-LegacyBandwidthInterop.ps1') -Iperf2 $Reference -FixtureOnly
                $runCase = 'Invoke-Iperf2InteropCase'
            }
            'btest' {
                . (Join-Path $fixtures 'Test-LegacyBandwidthInterop.ps1') -SkipIperf2 -BtestServer $Reference -BtestClient $Client -FixtureOnly
                $runCase = 'Invoke-BtestInteropCase'
            }
        }
    }

    It '<Name>' -ForEach $cases {
        & $runCase $Case | Out-Null
    }
}
