[CmdletBinding()]
param (
    [Parameter(Mandatory)]
    [ValidateSet('iperf2-ubuntu', 'iperf2-2.2.2', 'iperf3-ubuntu', 'iperf3-3.22.1', 'btest')]
    [string]$Profile,

    [Parameter(Mandatory)]
    [string]$ReferenceDirectory,

    [switch]$PassThru
)

$ErrorActionPreference = 'Stop'
Import-Module Pester -RequiredVersion 5.9.1
$bin = Join-Path $ReferenceDirectory 'bin'
$data = switch -Wildcard ($Profile) {
    'iperf2-*' { @{ Protocol = 'iperf2'; Reference = Join-Path $bin 'iperf' } }
    'iperf3-*' { @{ Protocol = 'iperf3'; Reference = Join-Path $bin 'iperf3' } }
    'btest' {
        @{
            Protocol = 'btest'
            Reference = Join-Path $bin 'btest-server'
            Client = Join-Path $bin 'btest-client'
            BtestReferenceOneWayPaced = $true
        }
    }
}
& $data.Reference --version | Out-Host
if ($LASTEXITCODE -ne 0) { throw "Unable to run the $Profile reference program." }

$config = New-PesterConfiguration
$config.Run.Container = New-PesterContainer -Path (Join-Path $PSScriptRoot 'BandwidthInterop.Tests.ps1') -Data $data
$config.Run.Exit = !$PassThru
$config.Run.PassThru = [bool]$PassThru
$config.Output.Verbosity = 'Detailed'
Invoke-Pester -Configuration $config
