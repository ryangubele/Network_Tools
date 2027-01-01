# Run on a Linux test host with an upstream iperf3 executable available.
[CmdletBinding()]
param ([string]$Iperf3 = 'iperf3', [switch]$FixtureOnly, [string]$OutputDirectory)

. (Join-Path $PSScriptRoot 'BandwidthInteropCases.ps1')
. (Join-Path $PSScriptRoot 'TestPorts.ps1')
$ErrorActionPreference = 'Stop'

$modulePath = (Resolve-Path (Join-Path $PSScriptRoot '../Network-Tools.psd1')).Path
$referencePath = (Get-Command $Iperf3 -CommandType Application).Source
Import-Module $modulePath -Force
$loopback = [ipaddress]::Loopback
$outputs = if ($OutputDirectory) { $OutputDirectory } else {
    Join-Path ([IO.Path]::GetTempPath()) ('bwtest-iperf3-' + [guid]::NewGuid().ToString('N'))
}
[void][IO.Directory]::CreateDirectory($outputs)

function Get-TestPort {
    param ([ipaddress]$Address)
    Get-AvailableTestPort -Address $Address -Protocol Both
}

function Wait-TestListener {
    param ([ipaddress]$Address, [int]$Port, [scriptblock]$IsStopped)
    $clock = [Diagnostics.Stopwatch]::StartNew()
    do {
        $listeners = [Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners()
        if ($listeners.Where({ $_.Port -eq $Port -and $_.Address.Equals($Address) }).Count) { return }
        if (& $IsStopped) { throw "Server exited before listening on $Port." }
        Start-Sleep -Milliseconds 50
    } while ($clock.Elapsed.TotalSeconds -lt 8)
    throw "Server did not listen on $Port."
}

function Start-Reference {
    param ([string[]]$Arguments)
    $info = [Diagnostics.ProcessStartInfo]::new($referencePath)
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    foreach ($argument in $Arguments) { $info.ArgumentList.Add($argument) }
    $process = [Diagnostics.Process]::Start($info)
    return @{ Process = $process; Out = $process.StandardOutput.ReadToEndAsync(); Err = $process.StandardError.ReadToEndAsync() }
}

function Get-ReferenceResult {
    param ($Reference)
    if (-not $Reference.Process.WaitForExit(12000)) { throw 'Reference iperf3 timed out.' }
    if ($Reference.Process.ExitCode -ne 0) { throw ($Reference.Err.Result + $Reference.Out.Result) }
    $report = ConvertFrom-Json -InputObject $Reference.Out.Result
    if ($report.error) { throw $report.error }
    return $report
}

function Check-TestResult {
    param ($Records, [string]$Direction, $Report, [switch]$Udp)
    $sample = @($Records | Where-Object { $_.PSObject.TypeNames -contains 'NetworkTools.BandwidthTestSnapshot' })
    $result = @($Records | Where-Object { $_.PSObject.TypeNames -contains 'NetworkTools.BandwidthTestResult' })
    if ($sample.Count -eq 0 -or $result.Count -ne 1 -or $result[0].Seconds -le 0) {
        throw 'Expected live readings and one completed bandwidth summary.'
    }
    if ($null -ne $result[0].RttMsAvg) { throw 'iperf3 does not report probe RTT.' }
    if (!$Udp -and ($null -ne $result[0].InLossPct -or $null -ne $result[0].InPackets)) {
        throw 'TCP payload results should leave packet loss unset.'
    }
    $layer = if ($Udp) { 'UDP payload' } else { 'TCP payload' }
    if ($Udp -and $Direction -in 'Receive', 'Both' -and ($result[0].InPackets -le 0 -or $null -eq $result[0].InJitterMs)) {
        throw 'UDP receive measurements are missing datagrams or jitter.'
    }
    if ($Udp -and $Direction -in 'Send', 'Both' -and ($result[0].OutPackets -le 0 -or $null -eq $result[0].OutLossPct)) {
        throw 'The UDP sender is missing the peer receive statistics.'
    }
    if ($Direction -in 'Receive', 'Both' -and
        ($result[0].InAvgBps -le 0 -or $result[0].RemoteSentBytes -le 0 -or $result[0].InLayer -ne $layer)) {
        throw "Incoming $layer is missing."
    }
    if ($Direction -in 'Send', 'Both' -and
        ($result[0].OutAvgBps -le 0 -or $result[0].RemoteReceivedBytes -le 0 -or $result[0].OutLayer -ne $layer)) {
        throw "Outgoing $layer is missing."
    }
    if ($Direction -eq 'Receive' -and $null -ne $result[0].OutAvgBps) { throw 'Unexpected outbound traffic.' }
    if ($Direction -eq 'Send' -and $result[0].InAvgBps -ne 0) { throw 'Unexpected inbound traffic.' }
    if ($Direction -eq 'Receive' -and $Report.end.sum_sent.bytes -ne $result[0].RemoteSentBytes) {
        $sender = $Report.end.sum_sent
        $testStart = $Report.start.test_start
        $exchangedBytes = $result[0].RemoteSentBytes
        # iperf_handle_message_server marks the run done and renders its summary before
        # send_results reads the counter. In this single-stream paced fixture, iperf_send_mt
        # sends one datagram per worker iteration. The packet is counted before the write,
        # and its bytes can be counted after the summary.
        $pendingDatagram = $Udp -and $testStart.reverse -eq 1 -and $testStart.num_streams -eq 1 -and
            $testStart.target_bitrate -gt 0 -and $testStart.gso -ne 1 -and $testStart.blksize -gt 0 -and
            $sender.bytes -gt 0 -and ($exchangedBytes - $sender.bytes) -eq $testStart.blksize -and
            ($sender.packets * $testStart.blksize) -eq $exchangedBytes
        # The paced reverse TCP sender also has one write in flight when the
        # server renders the summary, with the same per-iteration block bound.
        $pendingTcpBlock = !$Udp -and $testStart.reverse -eq 1 -and $testStart.num_streams -eq 1 -and
            $testStart.target_bitrate -gt 0 -and $testStart.blksize -gt 0 -and
            $sender.bytes -gt 0 -and ($exchangedBytes - $sender.bytes) -eq $testStart.blksize
        if (!$pendingDatagram -and !$pendingTcpBlock) {
            $summary = $Report.end | ConvertTo-Json -Depth 10 -Compress
            throw (("The reference sender byte count differs from the exchanged result. Summary bytes={0}, exchanged bytes={1}, " +
                "reference packets={2}, module expected packets={3}, module lost packets={4}. iperf3 summary={5}") -f
                $sender.bytes, $exchangedBytes, $sender.packets, $result[0].InPackets, $result[0].InLost, $summary)
        }
    }
    if ($Direction -eq 'Send' -and $Report.end.sum_received.bytes -ne $result[0].RemoteReceivedBytes) {
        throw 'The reference receiver byte count differs from the exchanged result.'
    }
    if ($sample.Where({ $_.Error }).Count) {
        throw ($sample.Where({ $_.Error })[-1].Error)
    }
    return $result[0]
}

function Test-Endpoint {
    param (
        [bool]$ModuleServer,
        [string[]]$ClientArgs,
        [string]$Direction,
        [ipaddress]$Address = [ipaddress]::Loopback,
        [switch]$Record,
        [long]$ExpectedBytes,
        [int]$Tries = 3
    )
    $port = Get-TestPort $Address
    $udp = '-u' -in $ClientArgs
    $length = if ($udp) { '1200' } else { '4K' }
    $client = @('-c', "$Address", '-p', "$port", '-b', '4M', '-l', $length) + $ClientArgs
    $server = @('-s', '-1', '-B', "$Address", '-p', "$port")
    $reference = $null
    $job = $null
    try {
        if ($ModuleServer) {
            $job = Start-ThreadJob -ArgumentList $modulePath, $port, ([string]$Address) -ScriptBlock {
                param($Module, $Port, $Address)
                $ErrorActionPreference = 'Stop'
                Import-Module $Module -Force
                Invoke-BWTest -Interop iperf3 -NoDisplay -NoPlot -LiveSnapshot -InteropArgs @('-s', '-1', '-B', $Address, '-p', "$Port")
            }
            Wait-TestListener $Address $port { $job.State -in 'Completed', 'Failed', 'Stopped' }
            $reference = Start-Reference ($client + '-J')
            $report = Get-ReferenceResult $reference
            if (-not (Wait-Job $job -Timeout 12)) { throw 'Module server timed out.' }
            $records = @(Receive-Job $job)
            if ($job.State -ne 'Completed') { throw "Module server ended in state $($job.State)." }
        } else {
            $reference = Start-Reference ($server + '-J')
            Wait-TestListener $Address $port { $reference.Process.HasExited }
            $options = @{ Interop = 'iperf3'; NoDisplay = $true; LiveSnapshot = $true; NoPlot = -not $Record }
            if ($Record) {
                $options.OutputPath = $outputs
                $options.PlotFile = 'record.svg'
                $options.CsvFile = 'record.csv'
                $options.CsvInterval = 0.2
            }
            $records = @(Invoke-BWTest @options -InteropArgs $client)
            $report = Get-ReferenceResult $reference
        }
        $result = Check-TestResult $records $Direction $report -Udp:$udp
        if ($ExpectedBytes -and $result.RemoteReceivedBytes -ne $ExpectedBytes) {
            # The test end message travels on its own connection. When it arrives before the
            # server has read the last block, iperf3 closes the data connection and leaves that
            # block out of its count. A client that always stops a block early still fails.
            $missing = $ExpectedBytes - $result.RemoteReceivedBytes
            if ($Tries -gt 1 -and $missing -eq $report.start.test_start.blksize) {
                $PSBoundParameters.Tries = $Tries - 1
                return Test-Endpoint @PSBoundParameters
            }
            throw "Expected the reference receiver to report $ExpectedBytes bytes, got $($result.RemoteReceivedBytes)."
        }
        if ($Record) {
            $csv = @(Import-Csv (Join-Path $outputs 'record.csv'))
            if (-not ($csv.Where({ [double]$_.OutBpsAvg -gt 0 }).Count)) { throw 'CSV is missing outgoing readings.' }
            [xml]$svg = Get-Content -LiteralPath (Join-Path $outputs 'record.svg') -Raw
            if ($null -eq $svg.SelectSingleNode('//*[@id="bwtest-data"]')) { throw 'SVG is missing bandwidth samples.' }
        }
        $role = if ($ModuleServer) { 'server' } else { 'client' }
        [pscustomobject]@{ Module = $role; Traffic = $Direction; Options = $ClientArgs -join ' '; InBps = $result.InAvgBps; OutBps = $result.OutAvgBps }
    } finally {
        if ($job) { Remove-Job $job -Force }
        if ($reference) {
            if (-not $reference.Process.HasExited) { $reference.Process.Kill(); $reference.Process.WaitForExit() }
            $reference.Process.Dispose()
        }
    }
}


function Test-WebEndpoint {
    $port = Get-TestPort $loopback
    $webPort = Get-TestPort $loopback
    while ($webPort -eq $port) { $webPort = Get-TestPort $loopback }
    $reference = Start-Reference @('-s', '-1', '-B', "$loopback", '-p', "$port", '-J')
    $job = $client = $null
    $response = $null
    $reader = $null
    try {
        $job = Start-ThreadJob -ArgumentList $modulePath, $webPort, $outputs -ScriptBlock {
            param($Module, $Port, $Folder)

            $ErrorActionPreference = 'Stop'
            Import-Module $Module -Force
            Start-NetworkToolsWebUI -Port $Port -OutputPath $Folder -NoBrowser
        }
        $client = [Net.Http.HttpClient]::new()
        Wait-TestListener $loopback $port { $reference.Process.HasExited }
        Wait-TestListener $loopback $webPort { $job.State -in 'Completed', 'Failed', 'Stopped' }
        $url = "http://127.0.0.1:$webPort"
        $parameters = @{
            Interop = 'iperf3'
            InteropArgs = @('-c', "$loopback", '-p', "$port", '-b', '4M', '-l', '4K', '-R', '-t', '1')
        }
        $request = Invoke-WebRequest "$url/tools/bandwidth/start" -Method Post -ContentType 'application/json' -Headers @{
            'X-Network-Tools' = '1'
        } -Body ($parameters | ConvertTo-Json -Compress)
        if ($request.StatusCode -ne 202) { throw "Web UI start returned $($request.StatusCode)." }

        $response = $client.GetAsync("$url/events", [Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
        [void]$response.EnsureSuccessStatusCode()
        $reader = [IO.StreamReader]::new($response.Content.ReadAsStreamAsync().GetAwaiter().GetResult())
        $timer = [Diagnostics.Stopwatch]::StartNew()
        do {
            $read = $reader.ReadLineAsync()
            if (-not $read.Wait(11000) -or $null -eq $read.Result) { throw 'Web UI events timed out.' }
            if (-not $read.Result.StartsWith('data: ')) { continue }
            $event = ConvertFrom-Json -InputObject $read.Result.Substring(6)
            $run = $event.runs | Where-Object slot -eq bandwidth
            if ($run.status -in 'Failed', 'Stopped') { throw "Web UI run failed: $($run.message)" }
            if ($run.status -eq 'Completed') {
                if ($run.live.Mode -ne 'iperf3 TCP client' -or $run.rows.Count -ne 1 -or $run.rows[0].InAvgBps -le 0 -or
                    $run.rows[0].RemoteSentBytes -le 0) { throw 'Web UI is missing iperf3 results.' }
                [void](Get-ReferenceResult $reference)
                return 'Web UI exposed iperf3 live readings and the final reverse TCP result.'
            }
        } while ($timer.Elapsed.TotalSeconds -lt 15)
        throw 'Web UI test did not complete.'
    } finally {
        if ($reader) { $reader.Dispose() }
        if ($response) { $response.Dispose() }
        if ($client) { $client.Dispose() }
        try {
            if ($job) { Remove-Job $job -Force }
        } finally {
            if (-not $reference.Process.HasExited) { $reference.Process.Kill(); $reference.Process.WaitForExit() }
            $reference.Process.Dispose()
        }
    }
}

function Invoke-Iperf3InteropCase {
    param ([hashtable]$Case)
    if ($Case.Web) { Test-WebEndpoint }
    else {
        $parameters = $Case.Arguments
        Test-Endpoint @parameters
    }
}

if ($FixtureOnly) { return }
try {
    & $referencePath --version | Select-Object -First 1
    foreach ($case in Get-Iperf3InteropCases) { Invoke-Iperf3InteropCase $case }
} finally {
    foreach ($file in @('record.csv', 'record.svg')) {
        $path = Join-Path $outputs $file
        if ([IO.File]::Exists($path)) { [IO.File]::Delete($path) }
    }
    foreach ($directory in Get-ChildItem -LiteralPath $outputs -Directory -Filter 'bwtest-*') {
        foreach ($filename in 'plot.svg', 'samples.csv') {
            $path = Join-Path $directory.FullName $filename
            if ([IO.File]::Exists($path)) { [IO.File]::Delete($path) }
        }
        if (-not (Get-ChildItem -LiteralPath $directory.FullName -Force)) { [IO.Directory]::Delete($directory.FullName) }
    }
    if (-not (Get-ChildItem -LiteralPath $outputs -Force)) { [IO.Directory]::Delete($outputs) }
}
