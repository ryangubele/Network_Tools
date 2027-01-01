# Loaded by Network-Tools.Tests.ps1.
Describe 'Invoke-NetworkTraceroute peer permission withdrawal' {
    BeforeAll {
        Import-Module (Join-Path $PSScriptRoot '../Network-Tools.psd1')
        function Wait-TracePermission([scriptblock]$Condition) {
            $limit = [datetime]::UtcNow.AddSeconds(30)
            do {
                if (& $Condition) { return }
                Start-Sleep -Milliseconds 15
            } while ([datetime]::UtcNow -lt $limit)
            throw "Timed out waiting for $Condition"
        }
        function Get-Contact($hub,$key) {
            $hub.View('').peers.Where({ $_.key -eq $key })[0]
        }
        function Get-Subscription($hub,$request) {
            $hub.View($request).peers.traces.Where({ $_.id -eq $request })[0]
        }
        function Connect-TestContact($client,$hostHub,$port) {
            $id = $client.Connect('127.0.0.1',$port)
            $key = $client.View('').key
            Wait-TracePermission { (Get-Contact $hostHub $key) -and (Get-Contact $client $hostHub.View('').key) }
            $contact = Get-Contact $hostHub $key
            $hostHub.Change($contact.id,'verify','',$key)
            $hostHub.Change($contact.id,'approve','',$key)
            $client.Change($id,'approve','',$hostHub.View('').key)
            Wait-TracePermission { (Get-Contact $client $hostHub.View('').key).ready -and (Get-Contact $hostHub $key).ready }
            $id
        }
    }

    Context 'Saved peer commands' {
        BeforeAll {
            $firstKey = 'A' * 64
            $secondKey = 'B' * 64
        }

        BeforeEach {
            $peerProfile = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
            Mock Get-NetworkTraceProfilePath { $peerProfile } -ModuleName Network-Tools
        }

        It 'exports and documents the local peer commands' {
            $manifest = Import-PowerShellDataFile (Join-Path $PSScriptRoot '../Network-Tools.psd1')
            foreach ($name in 'Get-NetworkToolsPeer', 'Set-NetworkToolsPeer', 'Remove-NetworkToolsPeer') {
                $manifest.FunctionsToExport | Should -Contain $name
                (Get-Command $name -Module Network-Tools -ErrorAction Stop).Parameters.Keys | Should -Contain 'Fingerprint'
                (Get-Help $name -Full).parameters.parameter.Where({ $_.name -eq 'Fingerprint' }).description.Text |
                    Should -Match '64 hexadecimal digits'
            }
            (Get-Command Remove-NetworkToolsPeer).Parameters.Keys | Should -Contain 'WhatIf'
        }

        It 'lists verified records without creating a missing profile or an identity' {
            Get-NetworkToolsPeer | Should -BeNullOrEmpty
            Test-Path -LiteralPath $peerProfile | Should -BeFalse
            $store = [IO.Directory]::CreateDirectory((Join-Path $peerProfile 'v1')).FullName
            [IO.File]::WriteAllText((Join-Path $store "$firstKey.verified"), $firstKey)
            [IO.File]::WriteAllText((Join-Path $store "$firstKey.auto-accept"), $firstKey)
            [IO.File]::WriteAllText((Join-Path $store "$secondKey.verified"), $secondKey)
            $invalid = 'C' * 64
            [IO.File]::WriteAllText((Join-Path $store "$invalid.verified"), $firstKey)
            $orphan = 'D' * 64
            [IO.File]::WriteAllText((Join-Path $store "$orphan.auto-accept"), $orphan)

            $saved = @(Get-NetworkToolsPeer)
            $saved.Count | Should -Be 2
            $saved[0].Fingerprint | Should -BeExactly $firstKey
            $saved[0].AutoAccept | Should -BeTrue
            $saved[1].Fingerprint | Should -BeExactly $secondKey
            $saved[1].AutoAccept | Should -BeFalse
            (($firstKey.ToLowerInvariant(), $secondKey) | Get-NetworkToolsPeer).Fingerprint | Should -Be @($firstKey, $secondKey)
            ($saved[1] | Get-NetworkToolsPeer).Fingerprint | Should -BeExactly $secondKey
            Get-NetworkToolsPeer -Fingerprint $orphan | Should -BeNullOrEmpty
            Test-Path -LiteralPath (Join-Path $store 'identity') | Should -BeFalse
        }

        It 'accepts only a full fingerprint for lookup and removal' {
            foreach ($invalid in '127.0.0.1', 'peer.example', 'one two three four five', ($firstKey.Substring(0,63)), ($firstKey + "`n")) {
                { Get-NetworkToolsPeer -Fingerprint $invalid } | Should -Throw '*64 hexadecimal digits*'
                { Remove-NetworkToolsPeer -Fingerprint $invalid -Confirm:$false } | Should -Throw '*64 hexadecimal digits*'
            }
        }

        It 'reports an unknown key and continues removing saved keys' {
            $store = [IO.Directory]::CreateDirectory((Join-Path $peerProfile 'v1')).FullName
            [IO.File]::WriteAllText((Join-Path $store "$secondKey.verified"), $secondKey)
            Remove-NetworkToolsPeer $firstKey,$secondKey -Confirm:$false -ErrorAction SilentlyContinue -ErrorVariable failures
            $failures.Count | Should -Be 1
            $failures[0].Exception.Message | Should -Be "No saved peer has fingerprint $firstKey."
            Get-NetworkToolsPeer | Should -BeNullOrEmpty
        }

        It 'sets and withdraws auto-accept on verified keys only, including from a separate running copy' {
            $client = & (Get-Module Network-Tools) { New-NetworkTraceHub -Temporary }
            $server = $client.GetType()::new($peerProfile,$true)
            try {
                { Set-NetworkToolsPeer $firstKey -AutoAccept $true } | Should -Throw '*verified*'
                $server.Listen('127.0.0.1',0)
                $id = Connect-TestContact $client $server ([int]$server.View('').listening.Split(':')[-1])
                $key = $client.View('').key
                Set-NetworkToolsPeer $key -AutoAccept $true -WhatIf
                (Get-NetworkToolsPeer $key).AutoAccept | Should -BeFalse
                Get-NetworkToolsPeer $key | Set-NetworkToolsPeer -AutoAccept $true
                (Get-NetworkToolsPeer $key).AutoAccept | Should -BeTrue
                $request = $client.Compare($id,'192.0.2.10',0,2,500)
                Wait-TracePermission { (Get-Subscription $client $request).state -eq 'Running' }
                $task = while ($capture = $server.Next()) { if ($capture.Target -eq '192.0.2.10') { $capture } }
                Set-NetworkToolsPeer $key -AutoAccept $false
                [void]$server.Next()
                $task.Token.IsCancellationRequested | Should -BeTrue
                (Get-NetworkToolsPeer $key).AutoAccept | Should -BeFalse
            } finally { $server.Dispose(); $client.Dispose() }
        }

        It 'forgets a saved peer in both running copies through the PowerShell pipeline' {
            $client = & (Get-Module Network-Tools) { Initialize-NetworkToolsWebWakeup; New-NetworkTraceHub -Temporary }
            $server = $client.GetType()::new($peerProfile,$true)
            $other = $client.GetType()::new($peerProfile,$true)
            try {
                $server.Listen('127.0.0.1',0)
                $other.Listen('127.0.0.1',0)
                $firstId = Connect-TestContact $client $server ([int]$server.View('').listening.Split(':')[-1])
                $secondId = Connect-TestContact $client $other ([int]$other.View('').listening.Split(':')[-1])
                $key = $client.View('').key
                $manual = $client.Compare($secondId,'192.0.2.30',0,2,500)
                Wait-TracePermission { (Get-Subscription $other $manual).state -eq 'Pending' }
                $other.Change((Get-Contact $other $key).id,'allow',$manual,$key)
                Wait-TracePermission { (Get-Subscription $client $manual).state -eq 'Running' }
                $server.Change((Get-Contact $server $key).id,'always','',$key)
                $auto = $client.Compare($firstId,'192.0.2.20',0,2,500)
                Wait-TracePermission { (Get-Subscription $client $auto).state -eq 'Running' }
                $autoCapture = while ($capture = $server.Next()) { if ($capture.Target -eq '192.0.2.20') { $capture } }
                $manualCapture = while ($capture = $other.Next()) { if ($capture.Target -eq '192.0.2.30') { $capture } }

                Get-NetworkToolsPeer -Fingerprint $key | Remove-NetworkToolsPeer -WhatIf
                (Get-NetworkToolsPeer -Fingerprint $key).AutoAccept | Should -BeTrue
                $autoCapture.Token.IsCancellationRequested | Should -BeFalse
                $manualCapture.Token.IsCancellationRequested | Should -BeFalse

                $firstWake = [NetworkTools.WebWakeupV2]::new()
                $secondWake = [NetworkTools.WebWakeupV2]::new()
                $server.Watch($firstWake.Notify)
                $other.Watch($secondWake.Notify)
                $firstChange = $firstWake.Observe()
                $secondChange = $secondWake.Observe()
                Get-NetworkToolsPeer -Fingerprint $key | Remove-NetworkToolsPeer -Confirm:$false
                $firstChange.Wait(30000) | Should -BeTrue
                $secondChange.Wait(30000) | Should -BeTrue
                [void]$server.Next()
                [void]$other.Next()
                $autoCapture.Token.IsCancellationRequested | Should -BeTrue
                $manualCapture.Token.IsCancellationRequested | Should -BeTrue
                (Get-Contact $server $key) | Should -BeNullOrEmpty
                (Get-Contact $other $key) | Should -BeNullOrEmpty
                Get-NetworkToolsPeer -Fingerprint $key | Should -BeNullOrEmpty
                Get-ChildItem -LiteralPath (Join-Path $peerProfile 'v1') -Filter "*$key.*" | Should -BeNullOrEmpty
            } finally { $client.Dispose(); $server.Dispose(); $other.Dispose() }
        }
    }

    It 'derives the same five words for the web and terminal from all 32 fingerprint bytes' {
        $module = Get-Module Network-Tools
        $hub = & $module { New-NetworkTraceHub -Temporary }
        $known = $hub.GetType()::new($TestDrive,$true)
        $path = Join-Path $PSScriptRoot '../src/TraceWords.txt'
        $profileDir = [IO.Directory]::CreateDirectory((Join-Path $TestDrive 'v1')).FullName
        try {
            # Expected words calculated with Node's crypto.pbkdf2Sync and readBigUInt64BE.
            $key = '123456789ABCDEF0' * 4
            $other = $key.Substring(0,63) + '1'
            $known.VerificationWords($key,$path).Result | Should -BeNullOrEmpty
            foreach ($k in $key,$other) { [IO.File]::WriteAllText((Join-Path $profileDir "$k.verified"),$k) }
            $task = $known.VerificationWords($key,$path)
            [object]::ReferenceEquals($task,$known.VerificationWords($key,$path)) | Should -BeTrue
            $task.Result | Should -BeExactly 'deceit eatery flinch starving reverb'
            $known.VerificationWords($other,$path).Result | Should -BeExactly 'filing mantis washday scoop smith'
            $shown = & $module { param($key,$hub) Format-NetworkTraceKey $key $hub } $key $known
            ($shown -split "`n")[0] | Should -BeExactly $task.Result
            $shown.Replace(' ','') | Should -Match "$key$"
        } finally { $hub.Dispose(); $known.Dispose() }
    }

    It 'does no word work on connect and falls back to full fingerprints if derivation fails' {
        $module = Get-Module Network-Tools
        $server = & $module { New-NetworkTraceHub -Temporary }
        $client = $server.GetType()::new($null,$true)
        try {
            $server.Listen('127.0.0.1',0)
            $null = Connect-TestContact $client $server ([int]$server.View('').listening.Split(':')[-1])
            $cache = $server.GetType().GetField('wordTasks',[Reflection.BindingFlags]'Instance,NonPublic')
            $cache.GetValue($server).Count | Should -Be 0
            $cache.GetValue($client).Count | Should -Be 0
            $key = $client.View('').key
            $server.VerificationWords($key,(Join-Path $TestDrive 'missing.txt')).Result | Should -BeNullOrEmpty
            $shown = & $module { param($key,$hub) Format-NetworkTraceKey $key $hub } $key $server
            $shown.Replace(' ','') | Should -BeExactly $key
        } finally { $client.Dispose(); $server.Dispose() }
    }

    It 'admits a new peer with <Sources> full handshake source groups' -ForEach @(
        @{ Sources = 1 }
        @{ Sources = 4 }
    ) {
        $server = & (Get-Module Network-Tools) { New-NetworkTraceHub -Temporary }
        $client = $server.GetType()::new($null,$true)
        try {
            # Populate the admission queue in memory. Only the real pairing
            # connects to the listener, independent of the host's alias setup.
            $type = $server.GetType()
            $flags = [Reflection.BindingFlags]'Instance,NonPublic'
            $wireType = $type.Assembly.GetType($type.Namespace + '.Wire')
            $admit = $type.GetMethod('Admit',$flags)
            $queue = $type.GetField('accepting',$flags).GetValue($server)
            for ($i=0; $i -lt $Sources; $i++) {
                $group = if ($Sources -eq 1) { '127.0.0.1' } else { '127.0.0.' + ($i + 2) }
                foreach ($n in 1..16) {
                    $wire = [Activator]::CreateInstance($wireType,(,[Net.Sockets.TcpClient]::new()))
                    $admit.Invoke($server,@($wire,$group))
                }
            }
            $queue.Count | Should -Be (16*$Sources)
            $oldest = $queue[0].Item1
            $server.Listen('127.0.0.1',0)
            $null = $client.Connect('127.0.0.1',[int]$server.View('').listening.Split(':')[-1])
            Wait-TracePermission { $server.View('').peers.Count -eq 1 }
            $server.View('').peers[0].status | Should -Be 'Awaiting approval'
            $queue.Count | Should -Be (16*$Sources-1)
            $queue.Item1 | Should -Not -Contain $oldest
        } finally { $client.Dispose(); $server.Dispose() }
    }

    It 'replaces only the oldest eligible pairing when <Limit> is full' -ForEach @(
        @{ Limit = 'the global list'; Groups = @(3,3,3,2); First = 2 }
        @{ Limit = 'the list with singletons'; Groups = @(3,3,3,1,1); First = 2 }
        @{ Limit = 'the incoming source'; Groups = @(3); First = 1 }
        @{ Limit = 'a list of singletons'; Groups = @(1,1,1,1,1,1,1,1,1,1,1); First = 2 }
    ) {
        $server = & (Get-Module Network-Tools) { New-NetworkTraceHub -Temporary }
        $type = $server.GetType()
        $client = $type::new($null,$true)
        $flags = [Reflection.BindingFlags]'Instance,NonPublic'
        $wireType = $type.Assembly.GetType($type.Namespace + '.Wire')
        $peerType = $type.Assembly.GetType($type.Namespace + '.Peer')
        $peers = $type.GetField('peers',$flags).GetValue($server)
        $wires = @()
        try {
            # Populate only the queue in memory. One real connection must still
            # reach the approval prompt. The first two entries are protected.
            $sources = @($First) + @(for ($i=0; $i -lt $Groups.Count; $i++) {
                foreach ($n in 1..$Groups[$i]) { $First + $i }
            })
            for ($i=0; $i -lt $sources.Count; $i++) {
                $wire = [Activator]::CreateInstance($wireType,(,[Net.Sockets.TcpClient]::new()))
                $wires += $wire
                $peer = [Activator]::CreateInstance($peerType,$true)
                $fields = @{ Address="127.0.0.$($sources[$i])"; Key=('{0:X64}' -f $i)
                    Inbound=$true; Approved=($i -eq 0); Wire=$wire; Since=[datetime]::UtcNow.AddSeconds($i-60) }
                if ($i -eq 1) { $fields.Expected = $fields.Key }
                foreach ($entry in $fields.GetEnumerator()) {
                    $peerType.GetField($entry.Key,$flags).SetValue($peer,$entry.Value)
                }
                $peers.Add($peer)
            }
            $before = $server.View('').peers.key
            $server.Listen('127.0.0.1',0)
            $null = $client.Connect('127.0.0.1',[int]$server.View('').listening.Split(':')[-1])
            $key = $client.View('').key
            if ($Groups[0] -eq 1) {
                Wait-TracePermission { $client.View('').peers[0].status -eq 'Disconnected' }
                $server.View('').peers.key | Should -Be $before
                return
            }
            Wait-TracePermission { (Get-Contact $server $key).status -eq 'Awaiting approval' }
            $after = $server.View('').peers.key
            $after.Count | Should -Be $before.Count
            @($before.Where({ $_ -notin $after })) | Should -Be @($before[2])
        } finally {
            $client.Dispose(); $server.Dispose()
            foreach ($wire in $wires) { $wire.Dispose() }
        }
    }

    It 'charges control messages per connection, independently of probe samples' {
        $server = & (Get-Module Network-Tools) { New-NetworkTraceHub -Temporary }
        $a = $server.GetType()::new($null,$true)
        $b = $server.GetType()::new($null,$true)
        try {
            $server.Listen('127.0.0.1',0)
            $port = [int]$server.View('').listening.Split(':')[-1]
            $null = Connect-TestContact $a $server $port
            $null = Connect-TestContact $b $server $port
            $key = $a.View('').key
            Wait-TracePermission { (Get-Contact $server $key).name }
            $flags = [Reflection.BindingFlags]'Instance,NonPublic'
            $session = $server.GetType().GetField('peers',$flags).GetValue($server)[0]
            $wire = $session.GetType().GetField('Wire',$flags).GetValue($session)
            $field = $wire.GetType().GetField('Controls',$flags)
            $allowance = $field.GetValue($wire)
            $take = $allowance.GetType().GetMethod('Take',$flags)
            # Count a burst of six controls for each of 16 exchanges in memory.
            foreach ($n in 1..96) { $take.Invoke($allowance,$null) | Should -BeTrue }
            # Replace the budget with an exhausted one, without flooding a socket.
            $field.SetValue($wire,[Activator]::CreateInstance($allowance.GetType(),$flags,$null,@(0,0),$null))
            $a.Publish($a.Next(),@{Sequence=1;Round=1;Hop=1;Address='127.0.0.1';Ms=1;Reached=$true})
            Wait-TracePermission { $server.View('link').peers[0].traces[0].remote.Count -eq 1 }
            $a.SetDisplayName('New name')
            Wait-TracePermission { (Get-Contact $server $key).status -eq 'Disconnected' }
            (Get-Contact $server $key).error | Should -Match 'control message limit'
            $b.SetDisplayName('Other peer')
            Wait-TracePermission { (Get-Contact $server $b.View('').key).name -eq 'Other peer' }
        } finally { $a.Dispose(); $b.Dispose(); $server.Dispose() }
    }

    It 'preserves completed, failed and declined outcomes when stopping a mixed group' {
        $hub = & (Get-Module Network-Tools) { New-NetworkTraceHub -Temporary }
        $clients = @()
        try {
            $hub.Listen('127.0.0.1',0)
            $port = [int]$hub.View('').listening.Split(':')[-1]
            foreach ($n in 1..4) {
                $clients += $hub.GetType()::new($null,$true)
                $null = Connect-TestContact $clients[-1] $hub $port
            }
            $peers = $hub.View('').peers
            $selected = $hub.CompareMany($peers.id,'192.0.2.1',2,2,500)
            $states = 'Completed','Failed','Declined','Running'
            for ($i=0; $i -lt $clients.Count; $i++) {
                $client = $clients[$i]
                Wait-TracePermission { $client.View('').peers[0].traces.Count -eq 2 }
                $p = $client.View('').peers[0]
                $action = if ($i -eq 2) { 'decline' } else { 'allow' }
                $client.Change($p.id,$action,$p.traces[1].id,$p.key)
                if ($i -lt 2) {
                    $null = $client.Next() # Peer link
                    $client.Finish($client.Next(),$states[$i])
                }
                Wait-TracePermission { $hub.View('').peers[$i].traces[1].state -eq $states[$i] }
            }
            $hub.Change($peers[0].id,'stopGroup',$selected,$peers[0].key)
            $members = @($hub.View('').peers | ForEach-Object { $_.traces[1] })
            $members.state | Should -Be @('Completed','Failed','Declined','Stopped')
            $members.localState | Should -Be @('Stopped','Stopped','Stopped','Stopped')
            ($members.captureId | Select-Object -Unique) | Should -Be $members[0].captureId
            # A late watch must not re-enable sharing on a preserved result.
            $type = $hub.GetType()
            $flags = [Reflection.BindingFlags]'Instance,NonPublic'
            $session = $type.GetField('peers',$flags).GetValue($hub)[0]
            $exchange = $session.GetType().GetField('Exchanges',$flags).GetValue($session)[1]
            $message = [Activator]::CreateInstance($type.Assembly.GetType($type.Namespace + '.Message'))
            $message.Kind = 'watch'
            $message.Id = $selected
            $type.GetMethod('Receive',$flags).Invoke($hub,@($session,$message))
            $exchange.GetType().GetField('ShareLocal',$flags).GetValue($exchange) | Should -BeFalse
            $exchange.GetType().GetField('CanResume',$flags).GetValue($exchange) | Should -BeFalse
        } finally {
            foreach ($client in $clients) { $client.Dispose() }
            $hub.Dispose()
        }
    }

    It 'normalizes scoped loopback before consent checks and preserves link-local interfaces' {
        $server = & (Get-Module Network-Tools) { New-NetworkTraceHub -Temporary }
        $client = $server.GetType()::new($null,$true)
        try {
            $server.Listen('127.0.0.1',0)
            $id = Connect-TestContact $client $server ([int]$server.View('').listening.Split(':')[-1])
            $p = $server.View('').peers[0]
            $server.Change($p.id,'auto','',$p.key)
            $request = $client.Compare($id,'::1%1',1,2,500)
            Wait-TracePermission { (Get-Subscription $server $request).state -eq 'Pending' }
            (Get-Subscription $server $request).target | Should -Be '::1'
            { $client.Compare($id,'::%1',1,2,500) } | Should -Throw '*unicast*'
            { Invoke-NetworkTraceroute '::%1' -Count 1 -AsObject } | Should -Throw '*unicast*'
            $local = $server.StartLocal('fe80::1%7',1,2,500,'ICMP','PacketMonitor')
            $server.View($local).locals[0].target | Should -Be 'fe80::1%7'
            # Address normalization is independent of permission to open ICMP sockets.
            (Invoke-NetworkTraceroute '::1%1' -Probe Auto -Count 1 -MaxHops 1 -AsObject).Destination | Should -Be '::1'
        } finally { $client.Dispose(); $server.Dispose() }
    }

    It 'leaves active and retained capture space for the operator and other peers' {
        $server = & (Get-Module Network-Tools) { New-NetworkTraceHub -Temporary }
        $a = $server.GetType()::new($null,$true)
        $b = $server.GetType()::new($null,$true)
        try {
            $server.Listen('127.0.0.1',0)
            $port = [int]$server.View('').listening.Split(':')[-1]
            $aId = Connect-TestContact $a $server $port
            $bId = Connect-TestContact $b $server $port
            foreach ($contact in $server.View('').peers) { $server.Change($contact.id,'auto','',$contact.key) }
            foreach ($n in 1..4) {
                $request = $a.Compare($aId,"192.0.2.$n",0,2,500)
                Wait-TracePermission { (Get-Subscription $a $request).state -eq 'Running' }
            }
            $denied = $a.Compare($aId,'192.0.2.5',0,2,500)
            Wait-TracePermission { (Get-Subscription $a $denied).state -eq 'Declined' }
            $server.StartLocal('192.0.2.8',1,2,500,'ICMP','PacketMonitor') | Should -Not -BeNullOrEmpty
            $other = $b.Compare($bId,'192.0.2.6',0,2,500)
            Wait-TracePermission { (Get-Subscription $b $other).state -eq 'Running' }
            $denied = $b.Compare($bId,'192.0.2.7',0,2,500)
            Wait-TracePermission { (Get-Subscription $b $denied).state -eq 'Declined' }
            $server.StartLocal('192.0.2.9',1,2,500,'ICMP','PacketMonitor') | Should -Not -BeNullOrEmpty
            while ($capture = $server.Next()) { $server.Finish($capture,'Completed') }
            # Seed retained peer history without creating dozens of live sessions.
            $create = $server.GetType().GetMethod('GetCapture',[Reflection.BindingFlags]'Instance,NonPublic')
            foreach ($n in 10..43) {
                $capture = $create.Invoke($server,@("192.0.2.$n",1,2,500,'ICMP','PacketMonitor',$true,$false))
                $server.Finish($capture,'Completed')
            }
            $denied = $b.Compare($bId,'192.0.2.44',1,2,500)
            Wait-TracePermission { (Get-Subscription $b $denied).state -eq 'Declined' }
            $server.StartLocal('192.0.2.45',1,2,500,'ICMP','PacketMonitor') | Should -Not -BeNullOrEmpty
        } finally { $a.Dispose(); $b.Dispose(); $server.Dispose() }
    }

    It 'keeps individual, grouped and agent stops across reconnect while resuming the fourth comparison' {
        $server = & (Get-Module Network-Tools) { New-NetworkTraceHub -Temporary }
        $client = $server.GetType()::new($null,$true)
        try {
            $server.Listen('127.0.0.1',0)
            $id = Connect-TestContact $client $server ([int]$server.View('').listening.Split(':')[-1])
            $key = $server.View('').key
            $client.Change($id,'verify','',$key)
            $peer = $server.View('').peers[0]
            $server.Change($peer.id,'auto','',$peer.key)
            $requests = @(foreach ($n in 1..4) { $client.Compare($id,"192.0.2.$n",3,2,500) })
            Wait-TracePermission { (Get-Subscription $client $requests[3]).state -eq 'Running' }
            $captures = @{}
            while ($capture = $server.Next()) { $captures[$capture.Target] = $capture }
            $flags = [Reflection.BindingFlags]'Instance,NonPublic'
            $session = $client.GetType().GetField('peers',$flags).GetValue($client)[0]
            $session.GetType().GetField('Wire',$flags).GetValue($session).Dispose()
            Wait-TracePermission { (Get-Subscription $client $requests[3]).state -eq 'Interrupted' -and
                (Get-Subscription $server $requests[3]).state -eq 'Interrupted' }
            $client.Change($id,'cancel',$requests[0],$key)
            $client.Change($id,'stopGroup',$requests[1],$key)
            $agentRun = (Get-Subscription $client $requests[2]).captureId
            $client.StopAgentRun($agentRun) | Should -BeTrue
            $client.StopAgentRun($agentRun) | Should -BeFalse
            $client.Change($id,'close',$requests[1],$key)
            foreach ($n in 1..4) {
                $server.Publish($captures["192.0.2.$n"],@{Sequence=1;Round=1;Hop=1;Address='192.0.2.9';Ms=1})
            }
            Wait-TracePermission { (Get-Subscription $client $requests[3]).remote.Count -eq 1 }
            foreach ($n in 0..2) {
                (Get-Subscription $server $requests[$n]).state | Should -Be 'Stopped'
                if ($n -ne 1) {
                    $stopped = Get-Subscription $client $requests[$n]
                    $stopped.state | Should -Be 'Stopped'
                    $stopped.remote.Count | Should -Be 0
                }
            }
        } finally { $client.Dispose(); $server.Dispose() }
    }

    It 'honors trust removal in another hub and recognizes a verified key at a shared address' {
        $a = & (Get-Module Network-Tools) { New-NetworkTraceHub -Temporary }
        $b = $a.GetType()::new($null,$true)
        $directory = Join-Path $TestDrive 'shared-profile'
        $server = $a.GetType()::new($directory,$true)
        $other = $a.GetType()::new($directory,$true)
        try {
            $server.Listen('127.0.0.1',0)
            $port = [int]$server.View('').listening.Split(':')[-1]
            $id = Connect-TestContact $a $server $port
            $key = $a.View('').key
            $p = Get-Contact $server $key
            $server.Change($p.id,'always','',$key)
            $request = $a.Compare($id,'192.0.2.1',0,2,500)
            Wait-TracePermission { (Get-Subscription $a $request).state -eq 'Running' }

            # The second key is remembered from a different endpoint. Only
            # the first has been recorded against this listener address.
            $b.Listen('127.0.0.1',0)
            $second = $b.View('').key
            foreach ($suffix in 'verified','auto-accept') {
                [IO.File]::WriteAllText((Join-Path $directory "v1/$second.$suffix"),$second)
            }
            $bId = $b.Connect('127.0.0.1',$port)
            Wait-TracePermission { (Get-Contact $server $second) -and (Get-Contact $b $server.View('').key) }
            $bPeer = Get-Contact $server $second
            $bPeer.verified | Should -BeTrue
            $bPeer.always | Should -BeTrue
            $bPeer.approved | Should -BeFalse
            $server.Change($bPeer.id,'approve','',$second)
            $b.Change($bId,'approve','',$server.View('').key)
            Wait-TracePermission { (Get-Contact $server $second).ready }

            $other.Change('','revoke','',$key)
            [void]$server.Next()
            Wait-TracePermission { (Get-Subscription $a $request).state -eq 'Stopped' }
            (Get-Contact $server $key).ready | Should -BeTrue
            $other.Change('','forget','',$key)
            [void]$server.Next()
            (Get-Contact $server $key) | Should -BeNullOrEmpty
            (Get-Contact $server $second).ready | Should -BeTrue
            (Get-Contact $server $second).always | Should -BeTrue
        } finally { $a.Dispose(); $b.Dispose(); $server.Dispose(); $other.Dispose() }
    }

    It 'bounds finite comparison time and ignores duplicate approval messages' {
        $module = Get-Module Network-Tools
        (& $module { Get-NetworkTraceComparisonBudget 3 4 500 }).TotalSeconds | Should -Be 39
        (& $module { Get-NetworkTraceComparisonBudget 0 4 500 }) | Should -BeNullOrEmpty
        $server = & $module { New-NetworkTraceHub -Temporary }
        $client = $server.GetType()::new($null,$true)
        try {
            $server.Listen('127.0.0.1',0)
            $id = Connect-TestContact $client $server ([int]$server.View('').listening.Split(':')[-1])
            $p = $server.View('').peers[0]
            $server.Change($p.id,'auto','',$p.key)
            $request = $client.Compare($id,'192.0.2.1',3,2,500)
            Wait-TracePermission { (Get-Subscription $client $request).state -eq 'Running' }
            $type = $client.GetType()
            $flags = [Reflection.BindingFlags]'Instance,NonPublic'
            $session = $type.GetField('peers',$flags).GetValue($client)[0]
            $exchange = $session.GetType().GetField('Exchanges',$flags).GetValue($session)[1]
            $updated = $exchange.GetType().GetField('Updated',$flags)
            $before = $updated.GetValue($exchange)
            $message = [Activator]::CreateInstance($type.Assembly.GetType($type.Namespace + '.Message'))
            $message.Kind = 'allowed'
            $message.Id = $request
            $type.GetMethod('Receive',$flags).Invoke($client,@($session,$message))
            $updated.GetValue($exchange) | Should -Be $before
        } finally { $client.Dispose(); $server.Dispose() }
    }

    It 'caps peer responders per protocol and hop without losing counts or local detail' {
        & (Get-Module Network-Tools) {
            $remote = @{}
            $local = @{}
            foreach ($n in 1..24) {
                $null = Add-NetworkTraceReading $remote 1 'UDP' $null "192.0.2.$n" 2 $false $null $false 'TtlExpired' -PeerReading
                $null = Add-NetworkTraceReading $local 1 'UDP' $null "192.0.2.$n" 2 $false $null $false 'TtlExpired'
            }
            $remote['UDP/1'].Responders.Count | Should -Be 17
            $other = $remote['UDP/1'].Responders['Other responders']
            $other.Received | Should -Be 8
            $other.MeanMs | Should -Be 2
            $remote['UDP/1'].Received | Should -Be 24
            $local['UDP/1'].Responders.Count | Should -Be 24
        }
    }

    It 'discards queued replay before delivery when withdrawing <Grant>' -ForEach @(
        @{ Grant = 'auto-accept' }
        @{ Grant = 'the entire key' }
    ) {
        # Delay starting the writer until the queue already contains results.
        # This makes the race deterministic without sleep or a slow network.
        $hub = & (Get-Module Network-Tools) { New-NetworkTraceHub -Temporary }
        $type = $hub.GetType()
        $wireType = $type.Assembly.GetType($type.Namespace + '.Wire')
        $sampleType = $type.Assembly.GetType($type.Namespace + '.Sample')
        $listener = [Net.Sockets.TcpListener]::new([ipaddress]::Loopback,0)
        $flags = [Reflection.BindingFlags]'Instance,NonPublic'
        $grantToken = [Threading.CancellationTokenSource]::new()
        $sender = $receiver = $null
        try {
            $hub.Listen('127.0.0.1',0)
            $identity = $type.GetField('identity',$flags).GetValue($hub)
            $listener.Start()
            $socket = [Net.Sockets.TcpClient]::new('127.0.0.1',$listener.LocalEndpoint.Port)
            $sender = [Activator]::CreateInstance($wireType,(,$socket))
            $receiver = [Activator]::CreateInstance($wireType,(,$listener.AcceptTcpClient()))
            $accept = $receiver.Negotiate($identity,$true)
            $sender.Negotiate($identity,$false).GetAwaiter().GetResult()
            $accept.GetAwaiter().GetResult()
            $batch = [array]::CreateInstance($sampleType,1)
            $batch[0] = $sampleType::new()
            $replay = $wireType.GetMethod('Replay',$flags)
            $replay.Invoke($sender,@('automatic',$batch,$grantToken.Token))
            $replay.Invoke($sender,@('manual',$batch,[Threading.CancellationToken]::None))
            if ($Grant -eq 'auto-accept') { $grantToken.Cancel() }
            $sender.Disconnect($Grant -eq 'the entire key')
            $read = $wireType.GetMethod('ReadExact',$flags)
            $prefix = [byte[]]::new(4)
            $reading = $read.Invoke($receiver,(,$prefix))
            $write = $sender.WriteLoop()
            $reading.GetAwaiter().GetResult()
            $length = [Net.IPAddress]::NetworkToHostOrder([BitConverter]::ToInt32($prefix,0))
            $payload = [byte[]]::new($length)
            $read.Invoke($receiver,(,$payload)).GetAwaiter().GetResult()
            $message = [Text.Encoding]::UTF8.GetString($payload) | ConvertFrom-Json
            if ($Grant -eq 'auto-accept') { $message.Id | Should -Be 'manual' }
            else { $message.Kind | Should -Be 'disconnect' }
            $write.GetAwaiter().GetResult()
        } finally {
            if ($sender) { $sender.Dispose() }
            if ($receiver) { $receiver.Dispose() }
            $listener.Stop()
            $hub.Dispose()
            $grantToken.Dispose()
        }
    }

    It '<Action> stops only the withdrawn grants, including on persistence failure <FailWrite>' -ForEach @(
        @{ Action = 'manual'; FailWrite = $false }
        @{ Action = 'revoke'; FailWrite = $false }
        @{ Action = 'forget'; FailWrite = $false }
        @{ Action = 'revoke'; FailWrite = $true }
        @{ Action = 'forget'; FailWrite = $true }
    ) {
        $a = & (Get-Module Network-Tools) { New-NetworkTraceHub -Temporary }
        $b = & (Get-Module Network-Tools) { New-NetworkTraceHub -Temporary }
        $directory = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $server = $a.GetType()::new($directory,$true)
        try {
            $server.Listen('127.0.0.1',0)
            $port = [int]$server.View('').listening.Split(':')[-1]
            $aId = Connect-TestContact $a $server $port
            $bId = Connect-TestContact $b $server $port
            $key = $a.View('').key
            $contact = Get-Contact $server $key
            $other = Get-Contact $server $b.View('').key
            $contact.endpoint | Should -Be $other.endpoint
            $contact.key | Should -Not -Be $other.key
            $manual = $a.Compare($aId,'192.0.2.10',0,2,500)
            Wait-TracePermission { (Get-Subscription $server $manual).state -eq 'Pending' }
            $server.Change($contact.id,'allow',$manual,$key)
            $mode = if ($Action -eq 'manual') { 'auto' } else { 'always' }
            $server.Change($contact.id,$mode,'',$key)
            $server.Change($other.id,'auto','',$other.key)

            # No probe workers. Inject readings for an operator-owned capture
            # shared by both peers, plus one capture serving only A.
            $null = $server.StartLocal('192.0.2.20',0,2,500,'Auto','PacketMonitor')
            $shared = $a.Compare($aId,'192.0.2.20',0,2,500)
            $independent = $b.Compare($bId,'192.0.2.20',0,2,500)
            $exclusive = $a.Compare($aId,'192.0.2.30',0,2,500)
            Wait-TracePermission { (Get-Subscription $a $exclusive).state -eq 'Running' -and
                (Get-Subscription $b $independent).state -eq 'Running' }
            $jobs = @{}
            while ($job = $server.Next()) { $jobs[$job.Target] = $job }
            $local = $jobs['192.0.2.20']
            $local.LocalTab | Should -BeTrue
            $server.Publish($local,@{Sequence=1;Round=1;Hop=1;Address='192.0.2.1';Ms=2})
            Wait-TracePermission { (Get-Subscription $a $shared).remote.Count -eq 1 -and
                (Get-Subscription $b $independent).remote.Count -eq 1 }
            $withdraw = { $server.Change($contact.id,$Action,'',$key) }
            if ($FailWrite) {
                # A directory in place of the permission file fails deletion
                # even for an elevated test runner on Windows or Linux.
                $path = Join-Path $directory "v1/$key.auto-accept"
                [IO.File]::Delete($path)
                [void][IO.Directory]::CreateDirectory($path)
                $withdraw | Should -Throw '*retry before restarting*'
            } else { & $withdraw }

            $jobs['192.0.2.30'].Token.IsCancellationRequested | Should -BeTrue
            $local.Token.IsCancellationRequested | Should -BeFalse
            $server.Publish($local,@{Sequence=2;Round=2;Hop=1;Address='192.0.2.1';Ms=3})
            Wait-TracePermission { (Get-Subscription $b $independent).remote.Count -eq 2 }
            (Get-Contact $server $other.key).auto | Should -BeTrue
            if ($Action -eq 'forget') {
                (Get-Contact $server $key) | Should -BeNullOrEmpty
                $jobs['192.0.2.10'].Token.IsCancellationRequested | Should -BeTrue
                Wait-TracePermission { $a.View('').peers[0].status -eq 'Disconnected' }
                $null = $a.Connect('127.0.0.1',$port)
                Wait-TracePermission { Get-Contact $server $key }
                $fresh = Get-Contact $server $key
                $fresh.approved | Should -BeFalse
                $fresh.verified | Should -BeFalse
                $fresh.always | Should -BeFalse
            } else {
                Wait-TracePermission { (Get-Subscription $a $shared).state -eq 'Stopped' -and
                    (Get-Subscription $a $exclusive).state -eq 'Stopped' }
                (Get-Subscription $a $shared).remote.Count | Should -Be 1
                (Get-Contact $server $key).ready | Should -BeTrue
                $server.Publish($jobs['192.0.2.10'],@{Sequence=1;Round=1;Hop=1;Address='192.0.2.1';Ms=4})
                Wait-TracePermission { (Get-Subscription $a $manual).remote.Count -eq 1 }
                $next = $a.Compare($aId,'192.0.2.40',1,2,500)
                Wait-TracePermission { (Get-Subscription $server $next).state -eq 'Pending' }
            }
        } finally {
            $a.Dispose()
            $b.Dispose()
            $server.Dispose()
        }
    }
}
