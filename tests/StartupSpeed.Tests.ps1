$env:NETWORK_TOOLS_TEST_NO_ELEVATION = '1'

Describe 'Startup after module import' -Tag 'StartupSpeed' {
    BeforeAll {
        $startupLimitMs = 5000
        $sampleTimeoutMs = 60000
        $sampleScript = Join-Path $PSScriptRoot 'Measure-StartupSample.ps1'
        $manifest = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../Network-Tools.psd1')).Path
        $pwsh = (Get-Process -Id $PID).Path

        $rsa = [Security.Cryptography.RSA]::Create(2048)
        try {
            $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
                'CN=localhost', $rsa, [Security.Cryptography.HashAlgorithmName]::SHA256,
                [Security.Cryptography.RSASignaturePadding]::Pkcs1)
            $certificate = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(7))
            try { [IO.File]::WriteAllBytes((Join-Path $TestDrive 'certificate.der'), $certificate.RawData) }
            finally { $certificate.Dispose() }
        } finally { $rsa.Dispose() }

        $mib = @(
            'TEST-MIB DEFINITIONS ::= BEGIN'
            'testRoot OBJECT IDENTIFIER ::= { enterprises 99999 }'
            foreach ($index in 1..200) { "testMetric$index OBJECT IDENTIFIER ::= { testRoot $index }" }
            'END'
        )
        [IO.File]::WriteAllLines((Join-Path $TestDrive 'startup.mib'), [string[]]$mib)

        function Start-StartupSample([string]$Name) {
            $startInfo = [Diagnostics.ProcessStartInfo]::new($pwsh)
            $startInfo.UseShellExecute = $false
            $startInfo.CreateNoWindow = $true
            $startInfo.RedirectStandardOutput = $true
            $startInfo.RedirectStandardError = $true
            $startInfo.Environment['NETWORK_TOOLS_NO_AUTO_UPDATE'] = '1'
            $startInfo.Environment['NETWORK_TOOLS_CACHE_DIR'] = Join-Path $TestDrive 'cache'
            foreach ($argument in '-NoLogo', '-NoProfile', '-NonInteractive', '-File', $sampleScript,
                '-Manifest', $manifest, '-Folder', $TestDrive, '-Name', $Name) {
                $startInfo.ArgumentList.Add($argument)
            }
            [Diagnostics.Process]::Start($startInfo)
        }

        function Stop-StartupSample([Diagnostics.Process]$Process) {
            try {
                if (!$Process.HasExited) {
                    try { $Process.Kill($true) }
                    catch [InvalidOperationException] { if (!$Process.HasExited) { throw } }
                    $Process.WaitForExit()
                }
            } finally { $Process.Dispose() }
        }

        function Assert-StartupTime([string]$Name, [double]$Milliseconds) {
            Write-Host ('    {0}: {1:N0} ms after import' -f $Name, $Milliseconds)
            $Milliseconds | Should -BeGreaterThan 0
            $Milliseconds | Should -BeLessOrEqual $startupLimitMs -Because "$Name should produce its first result within ${startupLimitMs} ms of import"
        }
    }

    It 'serves the first web UI page within the startup limit' {
        $handler = [Net.Http.HttpClientHandler]::new()
        $handler.UseProxy = $false
        $client = [Net.Http.HttpClient]::new($handler)
        $client.Timeout = [timespan]::FromMilliseconds($sampleTimeoutMs)
        $server = $null
        try {
            $server = Start-StartupSample 'web'
            $errors = $server.StandardError.ReadToEndAsync()
            $startLine = $server.StandardOutput.ReadLineAsync()
            if (!$startLine.Wait($sampleTimeoutMs)) { throw 'The web startup sample did not finish importing the module.' }
            [long]$importedAt = 0
            if (![long]::TryParse($startLine.Result, [ref]$importedAt)) {
                if (!$server.WaitForExit(1000)) { throw "Unexpected output after import: $($startLine.Result)" }
                throw "The web startup sample exited before recording its start time. $($errors.GetAwaiter().GetResult())"
            }
            $deadline = [Diagnostics.Stopwatch]::StartNew()
            $address = $null
            while (!$address) {
                $remaining = $sampleTimeoutMs - $deadline.ElapsedMilliseconds
                $banner = $server.StandardOutput.ReadLineAsync()
                if ($remaining -le 0 -or !$banner.Wait([int]$remaining)) {
                    throw 'The web startup sample did not announce its loopback address.'
                }
                if ($null -eq $banner.Result) {
                    throw "The web startup sample exited early. $($errors.GetAwaiter().GetResult())"
                }
                if ($banner.Result -match '^Network Tools is listening at (http://127\.0\.0\.1:\d+/)') {
                    $address = $Matches[1]
                }
            }
            $page = $client.GetStringAsync($address).GetAwaiter().GetResult()
            $servedAt = [Diagnostics.Stopwatch]::GetTimestamp()
            $page | Should -Match '<script id="startup-catalog"'
            # Both processes read the same system-wide monotonic clock.
            $elapsed = ($servedAt - $importedAt) * 1000.0 / [Diagnostics.Stopwatch]::Frequency
            Assert-StartupTime 'Web UI' $elapsed
        } finally {
            if ($server) { Stop-StartupSample $server }
            $client.Dispose()
        }
    }

    It 'returns the first <Name> result within the startup limit' -ForEach @(
        @{ Name = 'subnet' }
        @{ Name = 'MAC vendor lookup' }
        @{ Name = 'certificate inspection' }
        @{ Name = 'certificate conversion' }
        @{ Name = 'certificate request'; MinimumVersion = [version]'7.1' }
        @{ Name = 'local sockets' }
        @{ Name = 'host information' }
        @{ Name = 'SNMP MIB parsing' }
    ) {
        if ($MinimumVersion -and $PSVersionTable.PSVersion -lt $MinimumVersion) {
            Set-ItResult -Skipped -Because "$Name requires PowerShell $MinimumVersion or later"
            return
        }
        $sample = Start-StartupSample $Name
        try {
            $output = $sample.StandardOutput.ReadToEndAsync()
            $errors = $sample.StandardError.ReadToEndAsync()
            if (!$sample.WaitForExit($sampleTimeoutMs)) { throw "The $Name startup sample did not exit." }
            if ($sample.ExitCode -ne 0) { throw "The $Name startup sample failed. $($errors.GetAwaiter().GetResult())" }
            $elapsed = [double]::Parse($output.GetAwaiter().GetResult(), [Globalization.CultureInfo]::InvariantCulture)
            Assert-StartupTime $Name $elapsed
        } finally { Stop-StartupSample $sample }
    }
}
