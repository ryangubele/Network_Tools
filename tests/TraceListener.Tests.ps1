$env:NETWORK_TOOLS_TEST_NO_ELEVATION = '1'

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../Network-Tools.psd1') -Force
}

Describe 'Terminal trace listener' {
    BeforeAll {
        function Wait-ListenerState($Check) {
            $deadline = [datetime]::UtcNow.AddSeconds(30)
            while (!(& $Check)) {
                if ([datetime]::UtcNow -gt $deadline) { throw "Timed out waiting for $Check" }
                Start-Sleep -Milliseconds 20
            }
        }
    }

    It 'shows the local public fingerprint and words without listening' {
        InModuleScope Network-Tools {
            $identity = New-NetworkTraceHub -Temporary
            $fingerprint = $identity.LocalFingerprint()
            function New-NetworkTraceHub { $identity }
            $local = Get-NetworkToolsPeer -Local
            $local.Fingerprint | Should -BeExactly $fingerprint
            $local.Words.Split(' ').Count | Should -Be 5
        }
    }

    It 'does not bind a wildcard or accept incompatible command options' {
        { Invoke-NetworkTraceroute -Listen -LocalAddress '::%1' -AsObject } | Should -Throw '*single local*'
        { Invoke-NetworkTraceroute -Listen -LocalAddress 0.0.0.0 -AsObject } | Should -Throw '*single local*'
        { Invoke-NetworkTraceroute -Listen -LocalAddress 127.0.0.1 -PeerFingerprint abc } | Should -Throw '*64 hexadecimal*'
        { Invoke-NetworkTraceroute -Destination localhost -AutoAccept } | Should -Throw
        { Invoke-NetworkTraceroute -Destination localhost -Port 1234 } | Should -Throw
    }

    It 'treats pairing, requests and loopback separately when unattended (pin=<Pin>, auto=<Auto>)' -ForEach @(
        @{ Pin=$false; Auto=$true }
        @{ Pin=$true; Auto=$false }
        @{ Pin=$true; Auto=$true }
    ) {
        InModuleScope Network-Tools -Parameters $_ {
            param ($Pin,$Auto)
            $server = New-NetworkTraceHub -Temporary
            $client = New-NetworkTraceHub -Temporary
            $stop = [Threading.CancellationTokenSource]::new(30000)
            $state = @{}
            function New-NetworkTraceHub { $server }
            function Read-NetworkTraceKey { throw 'Prompted unattended.' }
            function Update-NetworkTraceJobs($Hub) {
                if (!$state.Id) {
                    $state.Id = $client.Connect('127.0.0.1',[int]$server.View('').listening.Split(':')[-1])
                }
                $p = $client.View('').peers[0]
                if ($p.status -eq 'Disconnected') {
                    $state.Rejected = $true
                    $stop.Cancel()
                } elseif ($p.key -and !$p.approved) { $client.Change($p.id,'approve','',$p.key) }
                elseif ($p.ready -and $p.name -and !$state.Request) {
                    $p.name | Should -Be 'Office'
                    $state.Loop = $client.Compare($p.id,'127.0.0.1',1,2,500)
                    $state.Request = $client.Compare($p.id,'192.0.2.1',1,2,500)
                } elseif ($state.Request) {
                    $loop = $p.traces.Where({ $_.id -eq $state.Loop })[0]
                    $request = $p.traces.Where({ $_.id -eq $state.Request })[0]
                    if ($loop.state -eq 'Declined' -and $request.state -ne 'Pending') {
                        $state.Outcome = $request.state
                        $stop.Cancel()
                    }
                }
            }
            try {
                $pins = if ($Pin) { $client.LocalFingerprint() -replace '(.{8})','$1 ' }
                $null = Start-NetworkTraceListener '127.0.0.1' 0 $pins 'Office' $Auto $false $stop.Token $true
                if (!$Pin) { $state.Rejected | Should -BeTrue }
                elseif ($Auto) { $state.Outcome | Should -Be 'Running' }
                else { $state.Outcome | Should -Be 'Declined' }
            } finally { $stop.Dispose(); $client.Dispose(); $server.Dispose() }
        }
    }

    It 'pairs interactively, selects and approves a loopback request, then stops it' {
        InModuleScope Network-Tools {
            $server = New-NetworkTraceHub -Temporary
            $client = New-NetworkTraceHub -Temporary
            $stop = [Threading.CancellationTokenSource]::new(30000)
            $state = @{}
            function New-NetworkTraceHub { $server }
            function Open-NetworkTraceTerminal {}
            function Close-NetworkTraceTerminal {}
            function Update-NetworkTraceJobs($Hub) {
                while ($capture = $Hub.Next()) {
                    $Hub.Publish($capture,@{Sequence=1;Round=1;Hop=1;Address='127.0.0.1';Ms=2;Reached=$true})
                }
            }
            function Update-NetworkTraceTerminal($Terminal,$GetFrame) {
                $frame = & $GetFrame
                $state.Lines = $frame.Messages
                if ($frame.Title -like 'Enter to return*' -and $frame.Rows.Count) { $state.Detail = $frame.Rows[0] }
                $Terminal.Dirty = $false
            }
            function Read-NetworkTraceKey {
                if (!$state.Id) {
                    $state.Id = $client.Connect('127.0.0.1',[int]$server.View('').listening.Split(':')[-1])
                }
                $p = $client.View('').peers[0]
                if ($p.key -and !$p.approved) { $client.Change($p.id,'approve','',$p.key) }
                if ($p.ready -and !$state.Request) { $state.Request = $client.Compare($p.id,'127.0.0.1',0,2,500) }
                if ($state.Lines -like 'Compare both ways*' -or $state.Lines -like 'Y to allow*') {
                    if ($prompt.Quiet.ElapsedMilliseconds -ge 1200) { return 'Y' }
                } elseif ($state.Detail -and !$state.Returned) { $state.Returned = $true; return 'Enter' }
                elseif ($state.Lines -like 'S to stop*') { if (!$state.Detail) { return 'Enter' }; return 'S' }
                elseif ($state.Lines -like 'A to turn session auto-accept on*' -and !$state.Toggled -and $prompt.Quiet.ElapsedMilliseconds -gt 1200) { $state.Toggled = $true; return 'A' }
                elseif ($state.Lines -like 'A to turn session auto-accept off*' -and !$state.Disabled) { $state.Disabled = $true; return 'A' }
                # Finish toggling on the peer before selecting the request. The stopped trace stays selected.
                elseif ($state.Disabled -and $state.Lines -like '*Pending*127.0.0.1*500 ms*') { return 'Tab' }
                if ($state.Request -and $p.traces[-1].state -eq 'Stopped') { $state.Stopped = $true; return 'Quit' }
            }
            try {
                Start-NetworkTraceListener '127.0.0.1' 0 @() 'Office' $false $true $stop.Token $false
                $state.Stopped | Should -BeTrue
                $state.Returned | Should -BeTrue
                $state.Detail.Source | Should -Be 'Local'
                $state.Detail.AvgMs | Should -Be 2
                $state.Disabled | Should -BeTrue
            } finally { $client.Dispose(); $server.Dispose(); $stop.Dispose() }
        }
    }

    It 'keeps an opened three-round comparison readable after <Outcome>' -ForEach @(
        @{ Outcome='Completed' }
        @{ Outcome='Stopped' }
        @{ Outcome='Failed' }
        @{ Outcome='Interrupted' }
    ) {
        InModuleScope Network-Tools -Parameters $_ {
            param ($Outcome)
            $server = New-NetworkTraceHub -Temporary
            $client = New-NetworkTraceHub -Temporary
            $stop = [Threading.CancellationTokenSource]::new(30000)
            $state = @{}
            function New-NetworkTraceHub { $server }
            function Open-NetworkTraceTerminal {}
            function Close-NetworkTraceTerminal {}
            function Update-NetworkTraceJobs {
                foreach ($side in $server,$client) {
                    while ($capture = $side.Next()) {
                        if ($capture.Rounds -ne 3) { $side.Finish($capture,'Completed'); continue }
                        foreach ($round in 1..3) {
                            $side.Publish($capture,@{ Sequence=$round; Round=$round; Hop=1; Address='192.0.2.1'; Ms=2; Reached=$true })
                        }
                        if ($side -eq $client) { $state.Remote = $capture } else { $state.Local = $capture }
                    }
                }
            }
            function Update-NetworkTraceTerminal($Terminal,$GetFrame) {
                $state.Frame = & $GetFrame
                $Terminal.Dirty = $false
            }
            function Read-NetworkTraceKey {
                if (!$state.Id) {
                    $state.Id = $client.Connect('127.0.0.1',[int]$server.View('').listening.Split(':')[-1])
                }
                if (!$state.Request) {
                    $p = $client.View('').peers[0]
                    if ($p.key -and !$p.approved) { $client.Change($p.id,'approve','',$p.key) }
                    if ($p.ready) { $state.Request = $client.Compare($p.id,'192.0.2.1',3,2,500) }
                    return
                }
                $frame = $state.Frame
                if (!$state.Ended) {
                    if ($frame.Messages -like 'S to stop*') { return 'Enter' }
                    if ($frame.Messages -like '*Serving*192.0.2.1*') { return 'Tab' }
                    if ($frame.Rows.Count -ne 2 -or $frame.Rows[1].Sent -ne 3) { return }
                    $server.Finish($state.Local,'Completed')
                    if ($Outcome -eq 'Interrupted') { $client.Change($state.Id,'disconnect','',$server.LocalFingerprint()) }
                    else { $client.Finish($state.Remote,$Outcome) }
                    $state.Ended = $true
                    return
                }
                if ($frame.Title -like '*Running*') { return }
                if (!$state.Back) {
                    $frame.Title | Should -Match $Outcome
                    $frame.Title | Should -Not -Match 'S to stop'
                    $frame.Rows.Sent | Should -Be @(3,3)
                    if (!$state.PressedStop) { $state.PressedStop = $true; return 'S' }
                    if ($state.Reopened) { $state.Back = 'Tab'; return 'Tab' }
                    $state.Back = 'Enter'
                    return 'Enter'
                }
                $frame.Messages -like "*$Outcome*192.0.2.1*" | Should -Not -BeNullOrEmpty
                if ($state.Back -eq 'Tab') { $state.Done = $true; return 'Quit' }
                $frame.Messages -like '*S to stop*' | Should -BeNullOrEmpty
                $state.Back = $null
                $state.Reopened = $true
                return 'Enter'
            }
            try {
                Start-NetworkTraceListener '127.0.0.1' 0 $client.LocalFingerprint() 'Office' $true $true $stop.Token $false
                $state.Done | Should -BeTrue
            } finally { $client.Dispose(); $server.Dispose(); $stop.Dispose() }
        }
    }

    It 'keeps a stopped shared result, recovers from a failed paint and opens a finished request without replay' {
        InModuleScope Network-Tools {
            $server = New-NetworkTraceHub -Temporary
            $clients = @(New-NetworkTraceHub -Temporary; New-NetworkTraceHub -Temporary)
            $stop = [Threading.CancellationTokenSource]::new(30000)
            $state = @{ Ids=@{}; Started=0 }
            function New-NetworkTraceHub { $server }
            function Open-NetworkTraceTerminal {}
            function Close-NetworkTraceTerminal {}
            function Update-NetworkTraceJobs {
                while ($job = $server.Next()) {
                    if ($job.Hops -ne 2) { $server.Finish($job,'Completed'); continue }
                    $state.Started++
                    $server.Publish($job,@{Sequence=1;Round=1;Hop=1;Address=$job.Target;Ms=$job.Rounds;Reached=$true})
                    if ($job.Rounds -eq 1) { $server.Finish($job,'Completed') }
                    else { $state.Shared = $job }
                }
            }
            function Update-NetworkTraceTerminal($Terminal,$GetFrame) {
                $frame = & $GetFrame
                if ($frame.Title -like '*Completed*' -and !$state.PaintFailed) {
                    $state.PaintFailed = $true
                    throw 'Simulated paint failure'
                }
                $state.Frame = $frame
                $Terminal.Dirty = $false
            }
            function Read-NetworkTraceKey {
                foreach ($client in $clients) {
                    $key = $client.LocalFingerprint()
                    if (!$state.Ids[$key]) {
                        $state.Ids[$key] = $client.Connect('127.0.0.1',[int]$server.View('').listening.Split(':')[-1])
                    }
                    $p = $client.View('').peers[0]
                    if ($p.key -and !$p.approved) { $client.Change($p.id,'approve','',$p.key) }
                    if (!$p.ready) { return }
                }
                if (!$state.Requested) {
                    $null = $clients[0].Compare($state.Ids[$clients[0].LocalFingerprint()],'192.0.2.1',1,2,500)
                    foreach ($client in $clients) { $null = $client.Compare($state.Ids[$client.LocalFingerprint()],'192.0.2.2',3,2,500) }
                    $state.Requested = $true
                    return
                }
                $frame = $state.Frame
                if (!$state.Split) {
                    if ($frame.Title -like '*Running*') { return 'S' }
                    if ($frame.Title -like '*Stopped*') {
                        $frame.Rows[0].AvgMs | Should -Be 3
                        $state.Shared.Token.IsCancellationRequested | Should -BeFalse
                        $state.Split = $true
                        return 'Tab'
                    }
                    if (@($frame.Messages -like '*Serving*192.0.2.2*').Count -lt 2) { return }
                    if ($frame.Messages[0] -like '*Serving*') { return 'Enter' }
                    if ($frame.Messages[-1] -notmatch 'Completed.*192.0.2.1') { return }
                    return 'Tab'
                }
                if ($frame.Title -like '*Completed*') {
                    $frame.Rows[0].AvgMs | Should -Be 1
                    $trace = $server.View('').peers.traces.Where({ $_.target -eq '192.0.2.1' })[0]
                    $trace.open | Should -BeFalse
                    $trace.state | Should -Be 'Completed'
                    $state.Done = $true
                    return 'Quit'
                }
                if ($frame.Messages[0] -like '*Completed*192.0.2.1*') { return 'Enter' }
                return 'Tab'
            }
            try {
                Start-NetworkTraceListener '127.0.0.1' 0 $clients.LocalFingerprint() 'Office' $true $true $stop.Token $false
                $state.Done | Should -BeTrue
                $state.Started | Should -Be 2
                $state.PaintFailed | Should -BeTrue
                $server.ListenerSummary('expired','unknown') | Should -BeNullOrEmpty
            } finally { foreach ($client in $clients) { $client.Dispose() }; $server.Dispose(); $stop.Dispose() }
        }
    }

    It 'requires a fresh decision after each request is painted and clears the early-key hint' {
        InModuleScope Network-Tools {
            $terminal = @{}
            $prompt = @{}
            function Read-NetworkTraceKey { 'Y' }
            foreach ($id in 'first','second') {
                Update-NetworkTracePrompt $prompt $terminal $id 'Y' { 'Allow?' } | Should -BeNullOrEmpty
                $terminal.Dirty = $false
                Start-NetworkTracePrompt $prompt $terminal
                $prompt.Notice | Should -Match 'Too soon'
                Update-NetworkTracePrompt $prompt $terminal $id 'Y' { 'Allow?' } | Should -BeNullOrEmpty
                Update-NetworkTracePrompt $prompt $terminal $id 'N' { 'Allow?' } | Should -BeNullOrEmpty
                $prompt.Notice | Should -Match 'then try again'
                $prompt.Quiet = @{ ElapsedMilliseconds=1200 }
                Update-NetworkTracePrompt $prompt $terminal $id 'Y' { 'Allow?' } | Should -Be 'Y'
                $prompt.Notice | Should -BeNullOrEmpty
            }
        }
    }

    It 'requires a newly painted auto-accept prompt after reconnect and ignores held A' {
        InModuleScope Network-Tools {
            $terminal = @{}
            $prompt = @{ Prompt='peer/1/auto'; Quiet=@{ElapsedMilliseconds=2000} }
            function Read-NetworkTraceKey { 'A' }
            Update-NetworkTracePrompt $prompt $terminal 'peer/2/auto' 'A' { 'A to turn on' } | Should -BeNullOrEmpty
            $terminal.Dirty = $false
            Start-NetworkTracePrompt $prompt $terminal
            $prompt.Notice | Should -Match 'try again'
            Update-NetworkTracePrompt $prompt $terminal 'peer/2/auto' 'A' {} | Should -BeNullOrEmpty
            $prompt.Quiet = @{ElapsedMilliseconds=2000}
            Update-NetworkTracePrompt $prompt $terminal 'peer/2/auto' 'A' {} | Should -Be 'A'
        }
    }

    It 'recognizes noninteractive host arguments without confusing other options' {
        InModuleScope Network-Tools {
            $original = [cultureinfo]::CurrentCulture
            try {
                [cultureinfo]::CurrentCulture = 'tr-TR'
                Test-NetworkTraceNonInteractive @('pwsh','-NonInteractive') | Should -BeTrue
            } finally { [cultureinfo]::CurrentCulture = $original }
            foreach ($payload in '-File','-f','--Command','-c','-CommandWithArgs','Trace.ps1') {
                Test-NetworkTraceNonInteractive @('pwsh','-NoProfile',$payload,'Trace.ps1','-NonInteractive') | Should -BeFalse
            }
            Test-NetworkTraceNonInteractive @('pwsh','-ExecutionPolicy','Bypass','-NonI','-File','Trace.ps1') | Should -BeTrue
            Test-NetworkTraceNonInteractive @('pwsh','-exec','bypass','-noni','-f','a.ps1') | Should -BeTrue
            Test-NetworkTraceNonInteractive @('pwsh','-win','hidden','-noni','-c','x') | Should -BeTrue
            Test-NetworkTraceNonInteractive @('pwsh','-work','C:/x','-noni','-c','x') | Should -BeTrue
            Test-NetworkTraceNonInteractive @('pwsh','-enc','QQ==','-noni') | Should -BeTrue
            Test-NetworkTraceNonInteractive @('pwsh','-custompipename','p','-noni') | Should -BeTrue
            Test-NetworkTraceNonInteractive @('pwsh','-i','-noni') | Should -BeTrue
            Test-NetworkTraceNonInteractive @('pwsh','a.ps1','-NonInteractive') | Should -BeFalse
            Test-NetworkTraceNonInteractive @('pwsh','-File','a.ps1','-NonInteractive') | Should -BeFalse
            Test-NetworkTraceNonInteractive @('pwsh','-NoExit','-c','x','-noni') | Should -BeFalse
            foreach ($switch in '-ep','-ec','-ea','-if','-of','-wd','-inp','-out','-config','-configurationfile','-settings') {
                Test-NetworkTraceNonInteractive @('pwsh',$switch,'value','-noni') | Should -BeTrue
                Test-NetworkTraceNonInteractive @('pwsh',$switch,'-noni','-c','x') | Should -BeFalse
            }
            foreach ($flag in '-noni','--NoNIn','/noninteractive','–NonInteractive','—noni','―noni') {
                Test-NetworkTraceNonInteractive @('pwsh',$flag) | Should -BeTrue
            }
            Test-NetworkTraceNonInteractive @('pwsh','-non','-noninteractiveExtra','-NoProfile') | Should -BeFalse
        }
    }

    It 'requires the entire wrapped decision to be visible after resizing or scrolling' {
        InModuleScope Network-Tools {
            $terminal = @{ Scroll=0 }
            $prompt = @{ Prompt='peer'; Quiet=@{ ElapsedMilliseconds=1500 } }
            $messages = @('Selected peer',('X' * 70),'Y or N','Other peer')
            foreach ($scroll in 0,1) {
                $terminal.Scroll = $scroll
                $height = 5 + $scroll
                $lines = Format-NetworkTraceFrame $terminal 50 $height 'Title' @() $messages 3
                $lines[-1] | Should -Match 'Scroll up'
                foreach ($key in 'Y','V','N') {
                    Update-NetworkTracePrompt $prompt $terminal 'peer' $key {} | Should -BeNullOrEmpty
                }
            }
            $terminal.Scroll = 0
            $null = Format-NetworkTraceFrame $terminal 50 8 'Title' @() $messages 3
            $terminal.PromptHidden | Should -BeFalse
            Update-NetworkTracePrompt $prompt $terminal 'peer' 'Y' {} | Should -BeNullOrEmpty
        }
    }

    It 'authenticates every connection between the same two hubs with <Policy>' -ForEach @(
        @{ Policy='runtime defaults'; Legacy=$false }
        @{ Policy='the compatibility filter'; Legacy=$true }
    ) {
        $client = & (Get-Module Network-Tools) { New-NetworkTraceHub -Temporary }
        $server = & (Get-Module Network-Tools) { New-NetworkTraceHub -Temporary }
        $policySwitch = 'NetworkTools.Traces.UseLegacyCertificatePolicy'
        $originalPolicy = $false
        [void][AppContext]::TryGetSwitch($policySwitch,[ref]$originalPolicy)
        try {
            [AppContext]::SetSwitch($policySwitch,$Legacy)
            $server.Listen('127.0.0.1',0)
            $port = [int]$server.View('').listening.Split(':')[-1]
            $serverKey = $server.LocalFingerprint()
            $clientKey = $client.LocalFingerprint()
            # Reuse the same identities and endpoint so a cached TLS session can affect later handshakes.
            foreach ($attempt in 1..6) {
                $id = $client.Connect('127.0.0.1',$port)
                Wait-ListenerState {
                    $peer = $client.View('').peers[0]
                    if ($peer.status -eq 'Disconnected') { throw "Connection $attempt failed. $($peer.error)" }
                    $peer.key -and $server.View('').peers[0].key
                }
                $client.View('').peers[0].key | Should -BeExactly $serverKey
                $server.View('').peers[0].key | Should -BeExactly $clientKey
                $client.Change($id,'disconnect','',$serverKey)
                Wait-ListenerState { !$server.View('').peers.Count }
            }
        } finally {
            [AppContext]::SetSwitch($policySwitch,$originalPolicy)
            $client.Dispose()
            $server.Dispose()
        }
    }

    It 'tracks saved grants at startup, offline and while idle without a view refresh' {
        $client = & (Get-Module Network-Tools) { New-NetworkTraceHub -Temporary }
        $store = Join-Path $TestDrive 'external'
        $server = $client.GetType()::new($store,$true)
        $other = $client.GetType()::new($store,$true)
        try {
            $key = $client.LocalFingerprint()
            $null = [IO.Directory]::CreateDirectory((Join-Path $store 'v1'))
            $verified = Join-Path $store "v1/$key.verified"
            [IO.File]::WriteAllText($verified,$key)
            $other.SetAutoAccept($key,$true)
            $server.ListenerAutoAccept = $true
            $server.Listen('127.0.0.1',0)
            $port = [int]$server.View('').listening.Split(':')[-1]
            foreach ($step in 'offline','restored','forgotten','verified') {
                switch ($step) {
                    'offline' { $other.SetAutoAccept($key,$false) }
                    'restored' { $other.SetAutoAccept($key,$true) }
                    'forgotten' { $other.Change('','forget','',$key) }
                    'verified' { [IO.File]::WriteAllText($verified,$key) }
                }
                $id = $client.Connect('127.0.0.1',$port)
                Wait-ListenerState { $server.View('').peers[0].key -and $client.View('').peers[0].key }
                $p = $server.View('').peers[0]
                if ($step -in 'offline','forgotten') {
                    $p.withdrawn | Should -BeTrue
                    { $server.Change($p.id,'listenerApprove','',$key) } | Should -Throw '*withdrawn*'
                } else {
                    $p.withdrawn | Should -BeFalse
                    $server.Change($p.id,'listenerApprove','',$key)
                    $client.Change($id,'approve','',$server.LocalFingerprint())
                    Wait-ListenerState { $server.View('').peers[0].ready }
                    if ($step -eq 'verified') {
                        $server.SetListenerAuto($p.id,$key,$p.connection+1,$false)
                        $server.View('').peers[0].auto | Should -BeTrue
                        $other.SetAutoAccept($key,$true)
                        $null = $server.Next()
                        $revision = $server.Revision
                        $other.SetAutoAccept($key,$false)
                        $null = $server.Next()
                        $server.Revision | Should -BeGreaterThan $revision
                        $server.View('').peers[0].withdrawn | Should -BeTrue
                        $server.View('').peers[0].auto | Should -BeFalse
                    }
                }
                $client.Change($id,'disconnect','',$server.LocalFingerprint())
                Wait-ListenerState { !$server.View('').peers.Count }
            }
        } finally { $client.Dispose(); $server.Dispose(); $other.Dispose() }
    }

    It 'does not reinstate a withdrawn listener grant or inherit an orphan permission on verification' {
        $client = & (Get-Module Network-Tools) { New-NetworkTraceHub -Temporary }
        $server = $client.GetType()::new($TestDrive,$true)
        try {
            $server.ListenerAutoAccept = $true
            $server.Listen('127.0.0.1',0)
            $port = [int]$server.View('').listening.Split(':')[-1]
            $key = $client.LocalFingerprint()
            $permission = Join-Path $TestDrive "v1/$key.auto-accept"
            $null = [IO.Directory]::CreateDirectory((Split-Path $permission))
            [IO.File]::WriteAllText($permission,$key)
            foreach ($step in 'enable','forget','refuse','approve') {
                $id = $client.Connect('127.0.0.1',$port)
                Wait-ListenerState { $server.View('').peers[0].key -eq $key -and $client.View('').peers[0].key }
                $p = $server.View('').peers[0]
                if ($step -ne 'enable') {
                    $p.withdrawn | Should -BeTrue
                    { $server.Change($p.id,'listenerApprove','',$key) } | Should -Throw '*withdrawn*'
                }
                if ($step -eq 'refuse') { $server.Change($p.id,'refuse','',$key) }
                else {
                    if ($step -eq 'enable') {
                        $server.Change($p.id,'verify','',$key)
                        [IO.File]::Exists($permission) | Should -BeFalse
                        $server.SetAutoAccept($key,$true)
                    }
                    $server.Change($p.id,'approve','',$key)
                    $client.Change($id,'approve','',$server.LocalFingerprint())
                    Wait-ListenerState { $server.View('').peers[0].ready }
                    if ($step -eq 'enable') {
                        [IO.File]::Delete($permission)
                        $worker = $server.Next()
                        $server.View('').peers[0].withdrawn | Should -BeTrue
                        $server.View('').peers[0].auto | Should -BeFalse
                    } elseif ($step -eq 'forget') {
                        [IO.File]::Delete((Join-Path $TestDrive "v1/$key.verified"))
                        $null = $server.Next()
                    } else { $server.View('').peers[0].auto | Should -BeTrue }
                }
                $client.Change($id,'disconnect','',$server.LocalFingerprint())
                Wait-ListenerState { !$server.View('').peers.Count }
                $server.AgentRuns().Count | Should -Be 0
                $captures = $server.GetType().GetField('captures','NonPublic,Instance').GetValue($server)
                if ($step -eq 'enable') {
                    $worker.Token.IsCancellationRequested | Should -BeTrue
                    $captures.Count | Should -Be 1
                    $server.Finish($worker,'Stopped')
                    $null = $server.Next()
                }
                $captures.Count | Should -Be 0
            }
        } finally { $client.Dispose(); $server.Dispose() }
    }
}

Describe 'Trace listener failure isolation' {
    It 'keeps the first capture result and queues only one end' {
        $hub = & (Get-Module Network-Tools) { New-NetworkTraceHub -Temporary }
        $flags = [Reflection.BindingFlags]'NonPublic,Instance'
        $type = $hub.GetType()
        # Leave the wire's writer stopped so the test can inspect the outbound queue.
        $peerType = $type.Assembly.GetType("$($type.Namespace).Peer")
        $exchangeType = $type.Assembly.GetType("$($type.Namespace).Exchange")
        $wireType = $type.Assembly.GetType("$($type.Namespace).Wire")
        $peer = [Activator]::CreateInstance($peerType)
        $exchange = [Activator]::CreateInstance($exchangeType)
        $wire = [Activator]::CreateInstance($wireType, (,[Net.Sockets.TcpClient]::new()))
        try {
            $null = $hub.StartLocal('127.0.0.1',1,1,500,'ICMP','PacketMonitor')
            $capture = $hub.Next()
            $exchangeType.GetField('Local',$flags).SetValue($exchange,$capture)
            $exchangeType.GetField('ShareLocal',$flags).SetValue($exchange,$true)
            $peerType.GetField('Exchanges',$flags).GetValue($peer).Add($exchange)
            $peerType.GetField('Wire',$flags).SetValue($peer,$wire)
            $peerType.GetField('Approved',$flags).SetValue($peer,$true)
            $peerType.GetField('Accepted',$flags).SetValue($peer,$true)
            $type.GetField('peers',$flags).GetValue($hub).Add($peer)
            $hub.Finish($capture,'Completed')
            $revision = $hub.Revision
            $hub.Finish($capture,'Failed','late failure')
            $capture.GetType().GetField('State',$flags).GetValue($capture) | Should -Be 'Completed'
            $hub.Revision | Should -Be $revision
            $reader = $wireType.GetField('outgoing',$flags).GetValue($wire).Reader
            $packet = $reader.ReadAsync([Threading.CancellationToken]::None)
            $packet.IsCompletedSuccessfully | Should -BeTrue
            $packet.Result.Item1.Kind | Should -Be 'end'
            $reader.WaitToReadAsync([Threading.CancellationToken]::None).IsCompleted | Should -BeFalse
        } finally { $wire.Dispose(); $hub.Dispose() }
    }

    It 'reaps a broken job, starts the next capture and reports distinct failures once' {
        InModuleScope Network-Tools {
            $hub = [pscustomobject]@{ Calls=0 }
            $hub | Add-Member ScriptMethod Finish { throw 'finish failed' }
            $hub | Add-Member ScriptMethod Next {
                if (++$this.Calls -eq 1) { return @{ Target='localhost' } }
                throw 'refresh failed'
            }
            function Start-ThreadJob { @{ State='Running' } }
            function Remove-Job { throw 'remove failed' }
            $jobs = [Collections.Generic.List[object]]::new()
            $jobs.Add(@{ Job=@{ State='Failed'; JobStateInfo=@{ Reason=[Exception]::new('worker failed') } } })
            $reported = New-NetworkTraceWarnings
            $warnings = @(1..2 | ForEach-Object { Update-NetworkTraceJobs $hub $jobs test 8 -Reported $reported 3>&1 })
            $jobs.Count | Should -Be 1
            $jobs[0].Capture.Target | Should -Be 'localhost'
            $hub.Calls | Should -Be 3
            $warnings.Count | Should -Be 3
            foreach ($failure in 'finish failed','remove failed','refresh failed') {
                @($warnings -match $failure).Count | Should -Be 1
            }
        }
    }

    It 'reports a worker failure on the listener line without a duplicate warning (live=<Live>)' -ForEach @(
        @{ Live=$false }
        @{ Live=$true }
    ) {
        InModuleScope Network-Tools -Parameters $_ {
            param($Live)
            $server = [pscustomobject]@{ Revision=0; ListenerAutoAccept=$false; Error=$null }
            $server | Add-Member ScriptMethod Listen {}
            $server | Add-Member ScriptMethod Dispose {}
            $server | Add-Member ScriptMethod Finish { param($Capture,$Status,$Reason) $this.Error = $Reason }
            $server | Add-Member ScriptMethod Next {}
            $server | Add-Member ScriptMethod View {
                $trace = @{ incoming=$true; target='localhost'; state='Failed'; localState='Failed'; error=$this.Error }
                @{ listening='127.0.0.1:12345'; revision=0
                   peers=@(@{ id='1'; key='key'; approved=$true; status='Connected'; traces=@($trace) }) }
            }
            function Remove-Job {}
            function New-NetworkTraceHub { $server }
            function Open-NetworkTraceTerminal {}
            function Close-NetworkTraceTerminal {}
            function Read-NetworkTraceKey {}
            $state = @{}
            function Update-NetworkTraceTerminal($Terminal,$GetFrame) { $state.Messages = (& $GetFrame).Messages }
            $failed = [Collections.Generic.List[object]]::new()
            $failed.Add(@{ Job=@{ State='Failed'; JobStateInfo=@{ Reason=[Exception]::new('probe failed') } } })
            $warnings = @(Update-NetworkTraceJobs $server $failed test 8 3>&1)
            $warnings | Should -BeNullOrEmpty
            $stop = [Threading.CancellationTokenSource]::new(500)
            try {
                $result = Start-NetworkTraceListener '127.0.0.1' 0 $null '' $false $Live $stop.Token (!$Live) 6>$null
                $lines = if ($Live) { $state.Messages } else { $result.Activity }
                $lines -join ' ' | Should -Match 'Failed.*localhost.*probe failed'
            } finally { $stop.Dispose() }
        }
    }

    It 'displays maintenance errors live and prints each once after closing the terminal' {
        InModuleScope Network-Tools {
            $server = [pscustomobject]@{ Revision=0; ListenerAutoAccept=$false; Calls=0 }
            $server | Add-Member ScriptMethod Listen {}
            $server | Add-Member ScriptMethod Dispose {}
            $server | Add-Member ScriptMethod View { @{ listening='127.0.0.1:12345'; revision=0; peers=@() } }
            $server | Add-Member ScriptMethod Next { $this.Calls++; throw 'maintenance failed' }
            $state = @{ Closed=$false; Warnings=@(); Messages=@() }
            function New-NetworkTraceHub { $server }
            function Open-NetworkTraceTerminal {}
            function Close-NetworkTraceTerminal { $state.Closed = $true }
            function Read-NetworkTraceKey { if ($server.Calls -ge 2) { 'Quit' } }
            function Update-NetworkTraceTerminal($Terminal,$GetFrame) { $state.Messages += (& $GetFrame).Messages }
            function Write-Warning($Message) { $state.Warnings += "$($state.Closed) $Message" }
            Start-NetworkTraceListener '127.0.0.1' 0 $null '' $false $true ([Threading.CancellationToken]::None) $false
            $state.Warnings.Count | Should -Be 1
            $state.Warnings[0] | Should -Match '^True .*maintenance failed'
            $state.Messages -join ' ' | Should -Match 'maintenance failed'
        }
    }

    It 'keeps an approved session connected when its profile becomes unavailable' {
        $client = & (Get-Module Network-Tools) { New-NetworkTraceHub -Temporary }
        $store = Join-Path $TestDrive 'profile'
        $folder = [IO.Directory]::CreateDirectory((Join-Path $store 'v1')).FullName
        $server = $client.GetType()::new($store,$true)
        try {
            $server.Listen('127.0.0.1',0)
            $id = $client.Connect('127.0.0.1',[int]$server.View('').listening.Split(':')[-1])
            $deadline = [datetime]::UtcNow.AddSeconds(30)
            while ((!$server.View('').peers[0].key -or !$client.View('').peers[0].key) -and [datetime]::UtcNow -lt $deadline) {
                Start-Sleep -Milliseconds 20
            }
            $p = $server.View('').peers[0]
            $server.Change($p.id,'approve','',$p.key)
            $client.Change($id,'approve','',$server.LocalFingerprint())
            while (!$server.View('').peers[0].ready -and [datetime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 20 }
            $server.View('').peers[0].ready | Should -BeTrue
            if ($IsLinux) {
                try {
                    chmod 000 $folder
                    $server.View('').verifiedKeys | Should -BeNullOrEmpty
                    $server.View('').peers[0].ready | Should -BeTrue
                } finally { chmod 700 $folder }
            }
            [IO.Directory]::Move($folder,"$folder.offline")
            $server.View('').savedKeys | Should -BeNullOrEmpty
            $server.View('').peers[0].ready | Should -BeTrue
        } finally { $client.Dispose(); $server.Dispose() }
    }

    It 'lets <Failure> escape the listener refresh' -ForEach @(
        @{ Failure='listener failure' }
        @{ Failure='consumer failure' }
    ) {
        InModuleScope Network-Tools -Parameters $_ {
            param($Failure)
            $server = [pscustomobject]@{ Revision=0; ListenerAutoAccept=$false; Failure=$Failure }
            $server | Add-Member ScriptMethod Listen {}
            $server | Add-Member ScriptMethod Dispose {}
            $server | Add-Member ScriptMethod View {
                @{ listening='127.0.0.1:12345'; revision=0; peers=@()
                   listenerError=$(if ($this.Failure -eq 'listener failure') { $this.Failure }) }
            }
            function New-NetworkTraceHub { $server }
            function Update-NetworkTraceJobs {}
            $stop = [Threading.CancellationTokenSource]::new(2000)
            try {
                {
                    Start-NetworkTraceListener '127.0.0.1' 0 $null '' $false $false $stop.Token $true 6>$null |
                        ForEach-Object { throw 'consumer failure' }
                } | Should -Throw "*$Failure*"
            } finally { $stop.Dispose() }
        }
    }

    It 'discards input on a failed refresh and retries before acting on a peer' {
        InModuleScope Network-Tools {
            $server = [pscustomobject]@{ Revision=0; Changes=0; Views=0; ListenerAutoAccept=$false }
            $server | Add-Member ScriptMethod Listen {}
            $server | Add-Member ScriptMethod Dispose {}
            $server | Add-Member ScriptMethod Change { $this.Changes++ }
            $server | Add-Member ScriptMethod View {
                if (++$this.Views -eq 2) { throw 'temporary failure' }
                @{ listening='127.0.0.1:12345'; revision=$this.Revision
                   peers=@(@{id='1';key='key';approved=$true;status='Connected'}) }
            }
            $state = @{ Ticks=0; Messages=@() }
            function New-NetworkTraceHub { $server }
            function Update-NetworkTraceJobs {}
            function Open-NetworkTraceTerminal {}
            function Close-NetworkTraceTerminal {}
            function Update-NetworkTraceTerminal($Terminal,$GetFrame) { $state.Messages += (& $GetFrame).Messages }
            function Read-NetworkTraceKey {
                $state.Ticks++
                if ($state.Ticks -eq 2) { $server.Revision++; return 'D' }
                if ($state.Ticks -gt 3) { return 'Quit' }
            }
            Start-NetworkTraceListener '127.0.0.1' 0 $null '' $false $true ([Threading.CancellationToken]::None) $false
            $server.Views | Should -Be 3
            $server.Changes | Should -Be 0
            @($state.Messages -match 'temporary failure').Count | Should -Be 1
        }
    }
}
