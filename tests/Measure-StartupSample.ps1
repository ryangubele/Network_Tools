#Requires -Version 7.0
param(
    [Parameter(Mandatory)][string]$Manifest,
    [Parameter(Mandatory)][string]$Folder,
    [Parameter(Mandatory)][string]$Name
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$certificate = Join-Path $Folder 'certificate.der'
$socket = $null
$password = $null
try {
    if ($Name -eq 'web') {
        Import-Module $Manifest
        [Console]::WriteLine([Diagnostics.Stopwatch]::GetTimestamp())
        Start-NetworkToolsWebUI -OutputPath $Folder -NoBrowser
        return
    }

    # Fixture preparation and result checks are outside the measured interval.
    $sample = switch ($Name) {
        'subnet' {
            @{
                Run = { Invoke-SubnetCalculator '192.0.2.9/28' }
                Check = { param($Result) $Result.Cidr -eq '192.0.2.0/28' }
            }
        }
        'MAC vendor lookup' {
            @{
                Run = { Resolve-MacVendor -MacAddress '00:00:00:12:34:56' }
                Check = { param($Result) $Result.Vendor -eq 'XEROX CORPORATION' }
            }
        }
        'certificate inspection' {
            @{
                Run = { Get-TlsCertificate -LiteralPath $certificate }
                Check = { param($Result) !$Result.LocalError -and @($Result.File.Certificates).Count -eq 1 }
            }
        }
        'certificate conversion' {
            $destination = Join-Path $Folder 'certificate.pem'
            @{
                Run = { Convert-Certificate $certificate $destination }
                Check = { param($Result) $Result.Length -gt 0 }
            }
        }
        'certificate request' {
            $destination = Join-Path $Folder 'request.zip'
            $password = ConvertTo-SecureString 'startup-test-fixture' -AsPlainText -Force
            @{
                Run = { New-CertificateRequest -Subject 'CN=localhost' -KeyAlgorithm P-256 -OutFile $destination -Password $password }
                Check = { param($Result) $Result.Length -gt 0 }
            }
        }
        'local sockets' {
            $socket = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
            $socket.Start()
            $port = $socket.LocalEndpoint.Port
            @{
                Run = { Get-LocalSocket -Protocol TCP -AddressFamily IPv4 -State Listen -LocalPort $port -ProcessId $PID }
                Check = { param($Result) $Result.LocalPort -eq $port }
            }
        }
        'host information' {
            @{
                Run = { Get-NetworkHostInfo }
                Check = { param($Result) $Result.Hostname -and $Result.Interfaces.Count }
            }
        }
        'SNMP MIB parsing' {
            $mib = Get-Item -LiteralPath (Join-Path $Folder 'startup.mib')
            @{
                Run = { & $module { param($File) Get-SnmpBrowserLabels -Files @($File) -SkipVendors } $mib }
                Check = { param($Result) $Result -and $Result['1.3.6.1.4.1.99999.200'] -eq 'testMetric200' }
            }
        }
        default { throw "Unknown startup sample: $Name" }
    }

    $elapsed = $null
    $firstResult = $null
    $module = Import-Module $Manifest -PassThru
    $timer = [Diagnostics.Stopwatch]::StartNew()
    & $sample.Run | ForEach-Object {
        if ($null -eq $elapsed) {
            $elapsed = $timer.Elapsed.TotalMilliseconds
            $firstResult = $_
        }
    }
    if ($null -eq $elapsed -or !(& $sample.Check $firstResult)) {
        throw "The $Name startup sample did not produce the expected first result."
    }
    [Console]::WriteLine($elapsed.ToString([Globalization.CultureInfo]::InvariantCulture))
} finally {
    if ($socket) { $socket.Stop() }
    if ($password) { $password.Dispose() }
}
