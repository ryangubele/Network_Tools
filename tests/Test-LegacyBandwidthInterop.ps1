# Run on a Linux test host with the reference executable available.
[CmdletBinding()]
param (
    [string]$Iperf2 = 'iperf',
    [string]$BtestServer,
    [string]$BtestClient,
    [switch]$SkipIperf2,
    [switch]$BtestReferenceOneWayPaced,
    [switch]$FixtureOnly
)

. (Join-Path $PSScriptRoot 'BandwidthInteropCases.ps1')
. (Join-Path $PSScriptRoot 'TestPorts.ps1')
$ErrorActionPreference = 'Stop'

$modulePath = (Resolve-Path (Join-Path $PSScriptRoot '../Network-Tools.psd1')).Path
$referencePath = if (-not $SkipIperf2) { (Get-Command $Iperf2 -CommandType Application).Source }
if ($BtestServer -or $BtestClient) {
    if (-not ($BtestServer -and $BtestClient)) { throw 'Provide both btest reference executables.' }
    $BtestServer = (Get-Command $BtestServer -CommandType Application).Source
    $BtestClient = (Get-Command $BtestClient -CommandType Application).Source
}
Import-Module $modulePath -Force

function Get-LegacyTestPort {
    Get-TestDualProtocolPort
}

function Wait-LegacyListener {
    param ([int]$Port, [bool]$Udp, [scriptblock]$Exited)

    $clock = [Diagnostics.Stopwatch]::StartNew()
    do {
        $network = [Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
        $listeners = if ($Udp) { $network.GetActiveUdpListeners() } else { $network.GetActiveTcpListeners() }
        if (@($listeners | Where-Object { $_.Port -eq $Port }).Count) { return }
        if (& $Exited) { throw "The reference or module exited before listening on port $Port." }
        Start-Sleep -Milliseconds 30
    } while ($clock.Elapsed.TotalSeconds -lt 8)
    throw "No listener on port $Port."
}

function Start-LegacyReference {
    param ([string]$Executable, [string[]]$Arguments)

    $info = [Diagnostics.ProcessStartInfo]::new($Executable)
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    foreach ($argument in $Arguments) { $info.ArgumentList.Add($argument) }
    $process = [Diagnostics.Process]::Start($info)
    return @{
        Process = $process
        Out = $process.StandardOutput.ReadToEndAsync()
        Err = $process.StandardError.ReadToEndAsync()
    }
}

function Complete-LegacyReference {
    param ($Reference, [int[]]$AllowedExitCode = @(0))

    if (-not $Reference.Process.WaitForExit(12000)) { throw 'The reference endpoint timed out.' }
    if ($Reference.Process.ExitCode -notin $AllowedExitCode) {
        throw "Reference exited $($Reference.Process.ExitCode). $($Reference.Out.Result) $($Reference.Err.Result)"
    }
    return $Reference.Out.Result
}

function Start-LegacyModuleServer {
    param ([string]$Interop, [string[]]$Arguments, [pscredential]$Credential)

    Start-ThreadJob -ArgumentList @($modulePath, $Interop, $Arguments, $Credential) -ScriptBlock {
        param($Module, $Interop, $Arguments, $Credential)

        $ErrorActionPreference = 'Stop'
        Import-Module $Module -Force
        $options = @{ Interop = $Interop; InteropArgs = $Arguments; NoPlot = $true; NoDisplay = $true; LiveSnapshot = $true }
        if ($Credential) { $options.InteropCredential = $Credential }
        Invoke-BWTest @options
    }
}

function Assert-LegacyResult {
    param ($Records, [string]$Direction, [bool]$Udp, [string]$Name, [bool]$CheckReport)

    $results = @($Records | Where-Object { $_.PSObject.TypeNames -contains 'NetworkTools.BandwidthTestResult' })
    $snapshots = @($Records | Where-Object { $_.PSObject.TypeNames -contains 'NetworkTools.BandwidthTestSnapshot' })
    if ($results.Count -ne 1 -or $snapshots.Count -lt 1) { throw "Missing summary or live snapshot for $Name." }
    if ($snapshots.Where({ $_.Error }).Count) { throw $snapshots.Where({ $_.Error })[-1].Error }
    $result = $results[0]
    $details = ''
    if ($result.PSObject.Properties['TcpCompletion']) {
        $tcp = $result.TcpCompletion
        $details = (' Elapsed {0:0.000}s, received {1} bytes, sent {2} bytes, stop reason [{3}], first close [{4}], socket error [{5}].' -f
            $tcp.Seconds, $tcp.ReceivedBytes, $tcp.SentBytes, $tcp.StopReason,
            ($tcp.FirstClose ?? 'unknown'), ($tcp.SocketError ?? 'none'))
        if ($tcp.Error) { throw "$Name reported $($tcp.Error)$details" }
    }
    $layer = if ($Udp) { 'UDP payload' } else { 'TCP payload' }
    if ($Direction -in 'Send', 'Both' -and ($result.OutAvgBps -le 0 -or $result.OutLayer -ne $layer)) {
        throw "Missing outgoing $layer for $Name.$details"
    }
    if ($Direction -in 'Receive', 'Both' -and ($result.InAvgBps -le 0 -or $result.InLayer -ne $layer)) {
        throw "Missing inbound $layer for $Name.$details"
    }
    if ($Udp -and $Direction -in 'Receive', 'Both' -and ($result.InPackets -le 0 -or $null -eq $result.InLossPct)) {
        throw "Missing UDP packet accounting for $Name."
    }
    if ($CheckReport -and ($result.RemoteReceivedBytes -le 0 -or $result.OutPackets -le 0)) {
        throw "Missing iperf2 UDP finish report for $Name."
    }
    [pscustomobject]@{ Case = $Name; InBps = $result.InAvgBps; OutBps = $result.OutAvgBps; InPackets = $result.InPackets; PeerBytes = $result.RemoteReceivedBytes }
}

function Test-Iperf2Endpoint {
    param ([bool]$ModuleServer, [string]$Direction, [string[]]$Options, [switch]$Multicast)

    $udp = '-u' -in $Options
    $port = Get-LegacyTestPort
    $role = if ($ModuleServer) { 'server' } else { 'client' }
    $name = "iperf2 $role $Direction $($Options -join ' ')"
    $address = if ($Multicast) { '239.255.77.77' } else { '127.0.0.1' }
    $serverArgs = @('-s', '-B', $address, '-p', "$port")
    $clientArgs = @('-c', $address, '-p', "$port", '-b', '3M', '-t', '1') + $Options
    if ($udp) { $serverArgs += '-u'; $clientArgs += @('-l', '1200') }
    if ('-d' -cin $Options -or '-r' -cin $Options) {
        do { $returnPort = Get-LegacyTestPort } while ($returnPort -eq $port)
        $clientArgs += @('-L', "$returnPort")
    }
    $reference = $null
    $job = $null
    $reverseExitTimeout = $false
    try {
        if ($ModuleServer) {
            $job = Start-LegacyModuleServer iperf2 ($serverArgs + '-1')
            Wait-LegacyListener $port $udp { $job.State -in 'Completed', 'Stopped', 'Failed' }
            $reference = Start-LegacyReference $referencePath $clientArgs
            [void](Complete-LegacyReference $reference)
            if (-not (Wait-Job $job -Timeout 12)) {
                $errorRecord = Receive-Job $job -Keep | Where-Object Error | Select-Object -Last 1
                throw "Module timed out for $name. $($errorRecord.Error)"
            }
            $records = @(Receive-Job $job)
            if ($job.State -ne 'Completed') { throw "Module ended in state $($job.State) for $name." }
        } else {
            if ($Multicast) {
                # The 2.2.2 multicast listener can stay open after its configured duration.
                $reference = Start-LegacyReference 'timeout' (@('--signal=INT', '--kill-after=2s', '8s', $referencePath) + $serverArgs + @('-t', '5', '-i', '0.25'))
            } else {
                $reference = Start-LegacyReference $referencePath ($serverArgs + @('-t', '5'))
            }
            Wait-LegacyListener $port $udp { $reference.Process.HasExited }
            $records = @(Invoke-BWTest -Interop iperf2 -InteropArgs $clientArgs -NoDisplay -NoPlot -LiveSnapshot)
            if ($Multicast) {
                $report = Complete-LegacyReference $reference -AllowedExitCode 0, 124
                $rate = [regex]::Matches($report, '(?<rate>\d+(?:\.\d+)?)\s+[KMG]?bits/sec')
                if (-not ($rate | Where-Object { [double]$_.Groups['rate'].Value -gt 0 })) {
                    throw 'The reference receiver reported no multicast traffic.'
                }
            } else {
                [void](Complete-LegacyReference $reference)
            }
        }
        Assert-LegacyResult $records $Direction $udp $name ($udp -and $Direction -eq 'Send' -and -not $ModuleServer -and -not $Multicast)
    } catch {
        $reverseExitTimeout = !$ModuleServer -and $udp -and '-R' -cin $Options -and
            $_.Exception.Message -eq 'The reference endpoint timed out.'
        throw "${name}: $_"
    } finally {
        if ($job) { Remove-Job $job -Force }
        if ($reference) {
            if (-not $reference.Process.HasExited) { $reference.Process.Kill($true); $reference.Process.WaitForExit() }
            if ($reverseExitTimeout) {
                try {
                    [void][Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($reference.Out, $reference.Err), 1000)
                } catch [AggregateException] {
                    # The report below still includes any stream that completed successfully.
                }
                $result = $records | Where-Object { $_.PSObject.TypeNames -contains 'NetworkTools.BandwidthTestResult' } |
                    Select-Object -Last 1
                $details = foreach ($stream in 'Out', 'Err') {
                    $tail = if ($reference[$stream].IsCompletedSuccessfully) {
                        $reference[$stream].Result -replace '[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+', ' '
                    } else { '<unavailable>' }
                    if ($tail.Length -gt 400) { $tail = '...' + $tail.Substring($tail.Length - 400) }
                    "$stream=$tail"
                }
                Write-Warning ("iperf2 reverse UDP exit timeout on {0}:{1}. Module seconds={2}, expected packets={3}, lost packets={4}, in bps={5}. {6}" -f
                    $address, $port, $result.Seconds, $result.InPackets, $result.InLost, $result.InAvgBps, ($details -join ' | ')) -WarningAction Continue
            }
            $reference.Process.Dispose()
        }
    }
}

function Test-BtestEndpoint {
    param ([bool]$ModuleServer, [string]$Direction, [switch]$Udp, [ValidateSet('Ecsrp5','Md5','None')][string]$Auth = 'None', [int]$Connections = 1)

    $port = Get-LegacyTestPort
    $role = if ($ModuleServer) { 'server' } else { 'client' }
    $transport = if ($Udp) { 'UDP' } else { 'TCP' }
    $modulePair = $ModuleServer -and $Connections -gt 1
    if ($modulePair) { $role = 'module pair' }
    $name = "btest $role $Direction $transport $Auth ($Connections connections)"
    $referenceServerArgs = @('--listen', '127.0.0.1', '-P', "$port")
    $serverArgs = @('-s', '-1', '-B', '127.0.0.1', '-P', "$port")
    $clientArgs = @('-c', '127.0.0.1', '-P', "$port", '-b', '3M', '-d', '2')
    $clientDirection = if (($Direction -eq 'Send') -eq $ModuleServer) { '-r' } else { '-t' }
    if ($Direction -eq 'Both') { $clientArgs += @('-t', '-r') }
    else { $clientArgs += $clientDirection }
    if ($Udp) { $clientArgs += '-u' }
    if ($Connections -gt 1) { $clientArgs += @('--connections', "$Connections") }

    $credential = $null
    $referenceClientArgs = $clientArgs
    if ($Auth -ne 'None') {
        $testUser = 'nt-interop'
        $testPassword = 'boat-only-test-account'
        $credential = [pscredential]::new($testUser, (ConvertTo-SecureString $testPassword -AsPlainText -Force))
        $referenceServerArgs += @('-a', $testUser, '-p', $testPassword)
        $referenceClientArgs += @('-a', $testUser, '-p', $testPassword)
        if ($Auth -eq 'Ecsrp5') { $referenceServerArgs += '--ecsrp5' }
        else { $serverArgs += '--md5-auth' }
    }

    $reference = $null
    $job = $null
    try {
        if ($ModuleServer) {
            $job = Start-LegacyModuleServer btest $serverArgs $credential
            Wait-LegacyListener $port $false { $job.State -in 'Completed', 'Stopped', 'Failed' }
            if ($modulePair) {
                # The reference CLI only opens one connection. Its server supports multiple connections.
                $options = @{ Interop = 'btest'; InteropArgs = $clientArgs; NoPlot = $true; NoDisplay = $true; LiveSnapshot = $true }
                if ($credential) { $options.InteropCredential = $credential }
                $peerRecords = @(Invoke-BWTest @options)
                $peerDirection = switch ($Direction) { 'Receive' { 'Send' } 'Send' { 'Receive' } default { 'Both' } }
                [void](Assert-LegacyResult $peerRecords $peerDirection $Udp "$name client" $false)
            } else {
                $reference = Start-LegacyReference $BtestClient $referenceClientArgs
                [void](Complete-LegacyReference $reference)
            }
            if (-not (Wait-Job $job -Timeout 12)) {
                $errorRecord = Receive-Job $job -Keep | Where-Object Error | Select-Object -Last 1
                throw "Module timed out for $name. $($errorRecord.Error)"
            }
            $records = @(Receive-Job $job)
            if ($job.State -ne 'Completed') { throw "Module ended in state $($job.State) for $name." }
        } else {
            $reference = Start-LegacyReference $BtestServer $referenceServerArgs
            Wait-LegacyListener $port $false { $reference.Process.HasExited }
            $options = @{ Interop = 'btest'; InteropArgs = $clientArgs; NoDisplay = $true; NoPlot = $true; LiveSnapshot = $true }
            if ($credential) { $options.InteropCredential = $credential }
            $records = @(Invoke-BWTest @options)
        }
        if ($Connections -gt 1) {
            $flows = if (!$Udp -and $Direction -eq 'Both') { 2 * $Connections } else { $Connections }
            if (-not ($records.Rows | Where-Object Streams -eq $flows)) { throw "Missing live flow count for $name." }
        }
        Assert-LegacyResult $records $Direction $Udp $name $false
    } catch {
        throw "${name}: $_"
    } finally {
        if ($job) { Remove-Job $job -Force }
        if ($reference) {
            if (-not $reference.Process.HasExited) { $reference.Process.Kill($true); $reference.Process.WaitForExit() }
            $reference.Process.Dispose()
        }
    }
}


function Test-BtestWebCredential {
    $port = Get-LegacyTestPort
    do { $webPort = Get-LegacyTestPort } while ($port -eq $webPort)
    $directory = Join-Path ([IO.Path]::GetTempPath()) ('btest-web-' + [guid]::NewGuid().ToString('N'))
    $testUser = 'nt-web-ui'
    $testPassword = 'boat-only-test-account'
    $reference = Start-LegacyReference $BtestServer @('--listen', '127.0.0.1', '-P', "$port", '-a', $testUser, '-p', $testPassword, '--ecsrp5')
    $job = $client = $null
    $reader = $null
    try {
        $job = Start-ThreadJob -ArgumentList $modulePath, $webPort, $directory -ScriptBlock {
            param($Module, $Port, $Folder)

            $ErrorActionPreference = 'Stop'
            Import-Module $Module -Force
            Start-NetworkToolsWebUI -Port $Port -OutputPath $Folder -NoBrowser
        }
        $client = [Net.Http.HttpClient]::new()
        Wait-LegacyListener $port $false { $reference.Process.HasExited }
        Wait-LegacyListener $webPort $false { $job.State -in 'Completed', 'Stopped', 'Failed' }
        $url = "http://127.0.0.1:$webPort"
        $body = @{
            Interop = 'btest'
            InteropArgs = @('-c', '127.0.0.1', '-P', "$port", '-u', '-r', '-b', '3M', '-d', '1')
            InteropUsername = $testUser
            InteropPassword = $testPassword
        }
        $response = Invoke-WebRequest "$url/tools/bandwidth/start" -Method Post -ContentType 'application/json' -Headers @{
            'X-Network-Tools' = '1'
        } -Body ($body | ConvertTo-Json -Compress)
        if ($response.StatusCode -ne 202) { throw "Web UI start returned $($response.StatusCode)." }
        $reader = [IO.StreamReader]::new($client.GetStreamAsync("$url/events").GetAwaiter().GetResult())
        $clock = [Diagnostics.Stopwatch]::StartNew()
        do {
            $read = $reader.ReadLineAsync()
            if (-not $read.Wait(10000) -or $null -eq $read.Result) { throw 'Web UI event stream timed out.' }
            if (-not $read.Result.StartsWith('data: ')) { continue }
            if ($read.Result.Contains($testPassword)) { throw 'Credential leaked into web UI output.' }
            $event = ConvertFrom-Json -InputObject $read.Result.Substring(6)
            $run = $event.runs | Where-Object slot -eq bandwidth
            if ($run.status -in 'Failed', 'Stopped') { throw "Web UI btest failed: $($run.message)" }
            if ($run.status -eq 'Completed') {
                if ($run.live.Mode -ne 'btest UDP client' -or $run.rows.Count -ne 1 -or $run.rows[0].InPackets -le 0) {
                    throw 'Web UI is missing authenticated btest UDP results.'
                }
                return 'Web UI ran an authenticated btest and exposed the UDP measurements.'
            }
        } while ($clock.Elapsed.TotalSeconds -lt 15)
        throw 'The web UI btest did not complete.'
    } finally {
        if ($reader) { $reader.Dispose() }
        if ($client) { $client.Dispose() }
        try {
            if ($job) { Remove-Job $job -Force }
        } finally {
            if (-not $reference.Process.HasExited) { $reference.Process.Kill(); $reference.Process.WaitForExit() }
            $reference.Process.Dispose()
        }
        if ([IO.Directory]::Exists($directory)) {
            foreach ($folder in Get-ChildItem -LiteralPath $directory -Directory -Filter 'bwtest-*') {
                foreach ($file in 'plot.svg', 'samples.csv') {
                    $path = Join-Path $folder.FullName $file
                    if ([IO.File]::Exists($path)) { [IO.File]::Delete($path) }
                }
                if (-not (Get-ChildItem -LiteralPath $folder.FullName -Force)) { [IO.Directory]::Delete($folder.FullName) }
            }
            if (-not (Get-ChildItem -LiteralPath $directory -Force)) { [IO.Directory]::Delete($directory) }
        }
    }
}

function Invoke-Iperf2InteropCase {
    param ([hashtable]$Case)
    $parameters = $Case.Arguments
    Test-Iperf2Endpoint @parameters
}

function Invoke-BtestInteropCase {
    param ([hashtable]$Case)
    if ($Case.Web) { Test-BtestWebCredential }
    else {
        $parameters = $Case.Arguments
        Test-BtestEndpoint @parameters
    }
}

if ($FixtureOnly) { return }
if (-not $SkipIperf2) {
    & $referencePath --version
    foreach ($case in Get-Iperf2InteropCases) { Invoke-Iperf2InteropCase $case }
}
if ($BtestServer) {
    & $BtestServer --version
    foreach ($case in Get-BtestInteropCases -ReferenceOneWayPaced:$BtestReferenceOneWayPaced) { Invoke-BtestInteropCase $case }
}
