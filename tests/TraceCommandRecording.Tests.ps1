$env:NETWORK_TOOLS_TEST_NO_ELEVATION = '1'

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../Network-Tools.psd1') -Force

    function New-TraceRecordingTestHub {
        & (Get-Module Network-Tools) { New-NetworkTraceHub -Temporary }
    }

    function Wait-TraceRecordingCondition([scriptblock]$Condition) {
        $deadline = [datetime]::UtcNow.AddSeconds(30)
        do {
            if (& $Condition) { return }
            Start-Sleep -Milliseconds 25
        } while ([datetime]::UtcNow -lt $deadline)
        throw "Timed out waiting for $Condition"
    }

    function Connect-TraceRecordingTestHub($Client, $Server) {
        $Server.Listen('127.0.0.1', 0)
        $port = [int]($Server.View('').listening.Split(':')[-1])
        $outboundId = $Client.Connect('127.0.0.1', $port)
        $clientKey = $Client.View('').key
        Wait-TraceRecordingCondition { $Server.View('').peers.Where({ $_.key -eq $clientKey }).Count }
        $inbound = $Server.View('').peers.Where({ $_.key -eq $clientKey })[0]
        $Server.Change($inbound.id, 'approve', '', $inbound.key)
        Wait-TraceRecordingCondition { $Client.View('').peers.Where({ $_.id -eq $outboundId -and $_.key }).Count }
        $outbound = $Client.View('').peers.Where({ $_.id -eq $outboundId })[0]
        $Client.Change($outboundId, 'approve', '', $outbound.key)
        Wait-TraceRecordingCondition {
            $Client.View('').peers.Where({ $_.id -eq $outboundId -and $_.ready }).Count -and
                $Server.View('').peers.Where({ $_.id -eq $inbound.id -and $_.ready }).Count
        }
        $outboundId, $inbound.id
    }

    function Publish-TraceRecordingTestSample($Hub, $Capture, [int]$Latency) {
        $Hub.Publish($Capture, @{
            Sequence = 1; Round = 1; Hop = 1; Address = '127.0.0.1'; Ms = $Latency
            Reached = $true; Status = 'Success'; Time = 1000
        })
    }

    function Complete-TraceRecordingTestLinks($Hub) {
        while ($capture = $Hub.Next()) {
            Publish-TraceRecordingTestSample $Hub $capture 99
            $Hub.Finish($capture, 'Completed')
        }
    }

    function Get-TraceRecordingTestExchange($Hub, $PeerId, $TraceId) {
        $peer = $Hub.View($TraceId, $PeerId).peers.Where({ $_.id -eq $PeerId })[0]
        if ($peer) { $peer.traces.Where({ $_.id -eq $TraceId })[0] }
    }
}

Describe 'Traceroute command CSV' -Tag 'Traceroute' {
    It 'exports the hop table and records each probe through the public command' {
        $path = Join-Path $TestDrive 'probe.csv'
        $table = Join-Path $TestDrive 'table.csv'
        foreach ($append in $false,$true) {
            $row = Invoke-NetworkTraceroute 127.0.0.1 -Probe UDP -Count 1 -AsObject -CsvPath $path -Append:$append
            $row | Export-Csv -LiteralPath $table
            $saved = Import-Csv -LiteralPath $table
            $saved.Responders | Should -Be '127.0.0.1 (1)'
            $saved.FirstProbeUTC | Should -Be $row.FirstProbeUTC
            $saved.LastProbeUTC | Should -Be $row.LastProbeUTC
            $saved.PSObject.Properties.Name | Should -Contain 'HostNames'
            $row.Responders[0].Address | Should -Be '127.0.0.1'
            $row.Probes[0].Address | Should -Be '127.0.0.1'
        }
        @(Import-Csv $path).Count | Should -Be 2
        { Invoke-NetworkTraceroute 127.0.0.1 -AsObject -CsvPath $path } | Should -Throw '*already exists*'
        { Invoke-NetworkTraceroute 127.0.0.1 -AsObject -Append } | Should -Throw '*CsvPath*'
        { Invoke-NetworkTraceroute 127.0.0.1 -AsObject -CsvPath $table -Append } | Should -Throw '*matching columns*'
    }

    It 'keeps CSV values usable after the producing runspace exits' {
        $manifest = (Resolve-Path (Join-Path $PSScriptRoot '../Network-Tools.psd1')).Path
        $rows = 1 | ForEach-Object -Parallel {
            Import-Module $using:manifest
            Invoke-NetworkTraceroute 127.0.0.1 -Probe UDP -Count 1 -AsObject
        }
        $csv = $rows | ConvertTo-Csv | ConvertFrom-Csv
        $csv.Responders | Should -Be '127.0.0.1 (1)'
        $csv.Probes | Should -Be '1'
    }

    It 'keeps probing and saves the graph when the CSV stream fails mid-trace' {
        InModuleScope Network-Tools -Parameters @{ Folder=$TestDrive } {
            param ($Folder)
            function New-NetworkTraceTask($Item,$Transport) {
                if (!$Item.Hop) { return [Threading.Tasks.Task]::CompletedTask }
                if ($Item.Round -eq 1) {
                    $flags = [Reflection.BindingFlags]'Instance,NonPublic'
                    $recording = $recordingHub.GetType().GetField('commandRecording',$flags).GetValue($recordingHub)
                    $recording.GetType().GetField('file',$flags).GetValue($recording).Dispose()
                    $recording.GetType().GetField('next',$flags).SetValue($recording,[datetime]::MinValue)
                }
                [Threading.Tasks.Task]::FromResult(@{ Status='Success'; Address=$Transport.Target; RoundtripTime=1 })
            }
            $graph = Join-Path $Folder 'retained.svg'
            $csv = Join-Path $Folder 'failure.csv'
            $result = Invoke-NetworkTraceroute 127.0.0.1 -Count 3 -Probe UDP -AsObject -GraphPath $graph -CsvPath $csv -WarningVariable warnings -WarningAction SilentlyContinue
            $result.Sent | Should -Be 3
            $warnings.Count | Should -Be 1
            $warnings[0].Message | Should -Match 'CSV recording stopped'
            [IO.File]::ReadAllText($graph) | Should -Match '<svg'
        }
    }

    It 'returns both link directions separately from destination probes and omits keys from CSV (write failure=<Fail>)' -ForEach @(
        @{ Fail=$false }
        @{ Fail=$true }
    ) {
        InModuleScope Network-Tools -Parameters @{ File=(Join-Path $TestDrive "links-$Fail.csv"); Fail=$Fail } {
            param ($File,$Fail)
            $graph = [IO.Path]::ChangeExtension($File,'.svg')
            $server = New-NetworkTraceHub -Temporary
            $client = New-NetworkTraceHub -Temporary
            $stop = [Threading.CancellationTokenSource]::new(30000)
            function New-NetworkTraceHub { $client }
            function Update-NetworkTraceJobs($Hub) {
                $p = $server.View('').peers[0]
                if ($p.key -and !$p.approved) { $server.Change($p.id,'approve','',$p.key) }
                $request = @($p.traces).Where({ $_.id -ne 'link' })[0]
                if ($request.state -eq 'Pending') { $server.Change($p.id,'allow',$request.id,$p.key) }
                foreach ($side in $client,$server) {
                    while ($capture = $side.Next()) {
                        $ms = if ($capture.Probe -eq 'ICMP') { 7 } else { 3 }
                        $side.Publish($capture,@{ Sequence=1; Round=1; Hop=1; Time=1000; Protocol=$capture.Probe
                            Address='127.0.0.1'; Ms=$ms; Reached=$true; Status='Success' })
                        if ($Fail -and $side -eq $client -and $capture.Probe -eq 'UDP') {
                            $flags = [Reflection.BindingFlags]'Instance,NonPublic'
                            $recording = $side.GetType().GetField('commandRecording',$flags).GetValue($side)
                            $recording.GetType().GetField('file',$flags).GetValue($recording).Dispose()
                        }
                        $side.Finish($capture,'Completed')
                    }
                }
            }
            try {
                $server.SetDisplayName('Branch')
                $server.Listen('127.0.0.1',0)
                $peer = $server.View('')
                $rows = @(Invoke-NetworkTraceroute 127.0.0.1 -Peer $peer.listening -PeerFingerprint $peer.key -AsObject `
                    -Probe UDP -Count 1 -DisplayName Office -IncludePeerLink -CsvPath $File -OmitSourceKey -StopToken $stop.Token `
                    -GraphPath $graph -WarningVariable warnings -WarningAction SilentlyContinue)
                $stop.IsCancellationRequested | Should -BeFalse
                $rows.TraceKind | Should -Be @('Destination','Destination','PeerLink','PeerLink')
                $rows.LastMs | Should -Be @(3,3,7,7)
                $rows[2].IsLocal | Should -BeTrue
                $rows[3].IsLocal | Should -BeFalse
                $rows[3].LinkPeer | Should -Be 'Branch'
                $rows[3].PSObject.Properties.Name | Should -Not -Contain 'SourceKey'
                ($rows | Out-String -Width 155) | Should -Match 'Link to'
                [IO.File]::ReadAllText($graph) | Should -Match '<svg'
                if ($Fail) {
                    $warnings.Count | Should -Be 1
                    $warnings[0].Message | Should -Match 'CSV recording stopped'
                } else {
                    $csv = @(Import-Csv $File)
                    $csv.Protocol | Should -Be @('UDP','UDP')
                    $csv[0].PSObject.Properties.Name | Should -Not -Contain 'SourceKey'
                }
            } finally { $stop.Dispose(); $server.Dispose(); $client.Dispose() }
        }
    }

    It 'records solo samples and appends without rewriting the header or replaying samples' {
        $csv = Join-Path $TestDrive 'solo.csv'
        foreach ($append in $false, $true) {
            $hub = New-TraceRecordingTestHub
            try {
                $hub.RecordCommand($csv, $append, $false)
                $null = $hub.StartLocal('127.0.0.1', 1, 1, 500, 'ICMP', 'PacketMonitor')
                $capture = $hub.Next()
                Publish-TraceRecordingTestSample $hub $capture $(if ($append) { 2 } else { 1 })
                $hub.FlushCommand($true)
                $hub.Finish($capture, 'Stopped')
                $hub.FlushCommand($true)
            } finally { $hub.Dispose() }
        }
        $rows = @(Import-Csv -LiteralPath $csv)
        $rows.Count | Should -Be 2
        $rows.Source | Should -Be @('Local', 'Local')
        $rows.RTTms | Should -Be @('1', '2')
        $rows[0].PSObject.Properties.Name | Should -Not -Contain 'SourceKey'
    }

    It 'records late and interrupted peers once and excludes their automatic link probes' {
        $local = New-TraceRecordingTestHub
        $early = New-TraceRecordingTestHub
        $late = New-TraceRecordingTestHub
        $csv = Join-Path $TestDrive 'comparison.csv'
        try {
            $local.CommandSession = $true
            $late.CommandSession = $true
            $early.SetDisplayName('Early')
            $late.SetDisplayName('Late')
            $local.RecordCommand($csv, $false, $false)
            $earlyId, $earlyInbound = Connect-TraceRecordingTestHub $local $early
            Complete-TraceRecordingTestLinks $local
            Complete-TraceRecordingTestLinks $early
            $earlyTrace = $local.CompareMany([string[]]@($earlyId), '127.0.0.1', 1, 30, 500, 'ICMP')
            $localKey = $local.View('').key
            $earlyKey = $early.View('').key
            Wait-TraceRecordingCondition { Get-TraceRecordingTestExchange $early $earlyInbound $earlyTrace }
            $early.Change($earlyInbound, 'allow', $earlyTrace, $localKey)
            Wait-TraceRecordingCondition { (Get-TraceRecordingTestExchange $local $earlyId $earlyTrace).state -eq 'Running' }
            $localRun = $local.Next()
            $earlyRun = $early.Next()
            Publish-TraceRecordingTestSample $local $localRun 3
            Publish-TraceRecordingTestSample $early $earlyRun 4
            $local.Finish($localRun, 'Completed')
            $early.Finish($earlyRun, 'Completed')
            Wait-TraceRecordingCondition { (Get-TraceRecordingTestExchange $local $earlyId $earlyTrace).state -eq 'Completed' }
            $local.FlushCommand($true)

            $lateId, $lateInbound = Connect-TraceRecordingTestHub $late $local
            $lateKey = $late.View('').key
            Complete-TraceRecordingTestLinks $late
            Complete-TraceRecordingTestLinks $local
            $lateTrace = $late.CompareMany([string[]]@($lateId), '127.0.0.1', 1, 30, 500, 'ICMP')
            Wait-TraceRecordingCondition { Get-TraceRecordingTestExchange $local $lateInbound $lateTrace }
            $local.Change($lateInbound, 'allow', $lateTrace, $lateKey)
            $local.Change($lateInbound, 'open', $lateTrace, $lateKey)
            # The late peer receives the completed local run immediately.
            Wait-TraceRecordingCondition { (Get-TraceRecordingTestExchange $late $lateId $lateTrace).state -eq 'Completed' }
            Publish-TraceRecordingTestSample $late ($late.Next()) 5
            Wait-TraceRecordingCondition { (Get-TraceRecordingTestExchange $local $lateInbound $lateTrace).remote.Count }
            $late.Dispose()
            Wait-TraceRecordingCondition { (Get-TraceRecordingTestExchange $local $lateInbound $lateTrace).state -eq 'Interrupted' }
            $local.CloseCommand()
            $local.FlushCommand($true)
        } finally {
            foreach ($hub in $local, $early, $late) { $hub.Dispose() }
        }
        $rows = @(Import-Csv -LiteralPath $csv)
        $rows.Count | Should -Be 3
        $rows.Source | Should -Be @('Local', 'Early', 'Late')
        $rows.RTTms | Should -Be @('3', '4', '5')
        $rows.SourceKey | Should -Be @($localKey, $earlyKey, $lateKey)

        $omitted = New-TraceRecordingTestHub
        try {
            $omitted.CommandSession = $true
            { $omitted.RecordCommand($csv, $true, $true) } | Should -Throw '*matching columns*'
        } finally { $omitted.Dispose() }
    }
}
