$env:NETWORK_TOOLS_TEST_NO_ELEVATION = '1'

Describe 'Web controls during slow writes' -Tag WebUI {
    BeforeAll {
        . (Join-Path $PSScriptRoot '../TestPorts.ps1')
        # Instrument only a disposable module copy. Hold actual writes at named
        # barriers without relying on disk speed, file locking semantics or sleeps.
        $root = Join-Path $TestDrive 'module'
        $null = New-Item $root -ItemType Directory
        foreach ($item in 'Network-Tools.ps*','Network-Tools.Format.ps1xml','features','src','web','data','docs') {
            Copy-Item (Join-Path $PSScriptRoot "../../$item") $root -Recurse
        }
        $owner = [guid]::NewGuid().ToString('N')
        $gates = @{}
        function Add-WriteBarrier($File, $Name, $Before) {
            $path = Join-Path $root $File
            $text = [IO.File]::ReadAllText($path)
            $text.Contains($Before) | Should -BeTrue
            $events = [Threading.ManualResetEventSlim[]]@([Threading.ManualResetEventSlim]::new(), [Threading.ManualResetEventSlim]::new())
            $gates[$Name] = $events
            [AppDomain]::CurrentDomain.SetData("$owner-$Name", $events)
            $pause = @"
var pause = (System.Threading.ManualResetEventSlim[])AppDomain.CurrentDomain.GetData("$owner-$Name");
pause[0].Set();
if (!pause[1].Wait(30000)) throw new TimeoutException("$Name");
"@
            if ($Name -eq 'trace') {
                # Fail just the second batch, after writing rows but before committing them.
                $pause += 'if (start > 0 && batch.Final && !append && path.EndsWith("retry.csv")) { throw new IOException("Test flush failure"); }'
            }
            if ($Name -eq 'compiler') {
                $pause = @"
`$pause = [AppDomain]::CurrentDomain.GetData('$owner-$Name')
`$pause[0].Set()
if (!`$pause[1].Wait(30000)) { throw 'Compiler timeout' }
"@
            }
            [IO.File]::WriteAllText($path, $text.Replace($Before, "$pause`n$Before").Replace('WebWakeup', "WebWakeup$owner"))
        }
        Add-WriteBarrier 'src/Syslog.cs' syslog 'file.Flush(true);'
        Add-WriteBarrier 'src/TraceRecording.cs' trace 'file.Flush(true);'
        Add-WriteBarrier 'features/WebUI.ps1' bandwidth 'var buffer = new char[32768];'
        Add-WriteBarrier 'features/Certificates.ps1' compiler 'if ($script:CertificateToolsType) { return $script:CertificateToolsType }'
        Add-WriteBarrier 'src/CertificateTools.cs' certificate 'output = operation switch'
        $port = Get-TestDualProtocolPort
        $base = "http://127.0.0.1:$port"
        $shared = [hashtable]::Synchronized(@{})
        $server = Start-ThreadJob -ArgumentList $root,$port,$TestDrive,$shared {
            param($root,$port,$folder,$shared)
            $ErrorActionPreference = 'Stop'
            Import-Module (Join-Path $root 'Network-Tools.psd1') -Force
            & (Get-Module Network-Tools) {
                param($port,$folder,$shared)
                $shared.Hub = New-NetworkTraceHub -Temporary
                function New-NetworkTraceHub { $shared.Hub }
                # The fixture claims each capture with Next() and publishes its own probes.
                # Don't let the web worker claim it first and launch a real trace.
                function Update-NetworkTraceJobs {}
                Start-NetworkToolsWebUI -NoBrowser -Port $port -OutputPath $folder
            } $port $folder $shared
        }
        $http = [Net.Http.HttpClient]::new()
        $http.Timeout = [timespan]::FromSeconds(20)
        $http.DefaultRequestHeaders.Add('Origin',$base)
        $http.DefaultRequestHeaders.Add('X-Network-Tools','1')
        $http.DefaultRequestHeaders.Add('X-Network-Tools-Owner',$owner)
        function Send-Control($Path, $Body = @{}, $Expected = 202) {
            $content = [Net.Http.StringContent]::new(($Body | ConvertTo-Json), [Text.Encoding]::UTF8, 'application/json')
            $response = $http.PostAsync("$base/$Path",$content).GetAwaiter().GetResult()
            try { [int]$response.StatusCode | Should -Be $Expected -Because $response.Content.ReadAsStringAsync().Result }
            finally { $response.Dispose(); $content.Dispose() }
        }
        function Wait-Update($Tool, [scriptblock]$Condition) {
            $until = [datetime]::UtcNow.AddSeconds(20)
            while ([datetime]::UtcNow -lt $until) {
                $line = $reader.ReadLineAsync()
                if (!$line.Wait(10000) -or $null -eq $line.Result) { break }
                if (!$line.Result.StartsWith('data: ')) { continue }
                $frame = $line.Result.Substring(6) | ConvertFrom-Json
                $items = if ($Tool -eq 'trace') { $frame.trace.view.locals } else { $frame.runs.Where({ $_.tool -eq $Tool }) }
                foreach ($item in $items) { if (& $Condition $item) { return $item } }
            }
            throw "No pushed update for $Tool matching $Condition"
        }
        function Assert-Responsive($Name, $Stop, $Body = @{}, $Expected = 202) {
            $gates[$Name][0].Wait(15000) | Should -BeTrue
            $http.GetStringAsync("$base/tools.json?startup=1").Result | Should -Match 'syslog'
            Send-Control $Stop $Body $Expected
            $gates[$Name][1].IsSet | Should -BeFalse
        }
        $until = [datetime]::UtcNow.AddSeconds(30)
        do {
            try { $reader = [IO.StreamReader]::new($http.GetStreamAsync("$base/events?owner=$owner").GetAwaiter().GetResult()); break }
            catch {
                if ($server.Finished.WaitOne(100)) { Receive-Job $server -ErrorAction Stop; throw }
                if ([datetime]::UtcNow -gt $until) { throw }
            }
        } while ($true)
        $settings = @{ ListenAddress='127.0.0.1'; Port=0; MessagesPerSecond=10 }
    }
    AfterAll {
        foreach ($events in $gates.Values) { $events[1].Set() }
        if ($reader) { $reader.Dispose() }
        if ($http) { $http.Dispose() }
        if ($server) { Remove-Job $server -Force }
        if ($shared.Hub) { $shared.Hub.Dispose() }
        foreach ($name in $gates.Keys) {
            [AppDomain]::CurrentDomain.SetData("$owner-$name", $null)
            foreach ($item in $gates[$name]) { $item.Dispose() }
        }
    }

    It 'pushes syslog completion after Stop and keeps Clear and restart separate from the pending batch' {
        Send-Control tools/syslog/start $settings
        $run = Wait-Update syslog { param($r) $r.listening }
        $sender = [Net.Sockets.UdpClient]::new()
        try {
            [void]$sender.Send([byte[]]@(65,66),2,'127.0.0.1',$run.listening.Port)
            $null = Wait-Update syslog { param($r) $r.unsaved -eq 1 }
            $snapshot = $http.GetStringAsync("$base/syslog.log").Result
            Send-Control tools/syslog/save @{ id=$run.id; file='slow.log'; directory=$TestDrive; append=$false } 204
            Assert-Responsive syslog tools/syslog/stop
            $null = Wait-Update syslog { param($r) $r.status -eq 'Stopped' -and $r.recording.active }
            Send-Control tools/syslog/start $settings 409
            Send-Control tools/syslog/reset @{} 204
        } finally { $sender.Dispose(); $gates.syslog[1].Set() }
        $done = Wait-Update syslog { param($r) $r.status -eq 'Stopped' -and !$r.recording.active }
        $done.recording.saved | Should -Be 0
        $done.unsaved | Should -Be 0
        [IO.File]::ReadAllText((Join-Path $TestDrive 'slow.log')) | Should -BeExactly $snapshot
        Send-Control tools/syslog/start $settings
        $null = Wait-Update syslog { param($r) $r.id -ne $run.id -and $r.listening }
        Send-Control tools/syslog/stop
        $null = Wait-Update syslog { param($r) $r.status -eq 'Stopped' }
    }

    It 'saves arrivals during a blocked trace flush just once in <File>' -ForEach @(
        @{ File='slow.csv'; Retry=$false }
        @{ File='retry.csv'; Retry=$true }
    ) {
        foreach ($event in $gates.trace) { $event.Reset() }
        $hub = $shared.Hub
        $id = $hub.StartLocal('127.0.0.1',0,1,500,'ICMP','PacketMonitor')
        $capture = $hub.Next()
        $capture.Id | Should -BeExactly $id
        $hub.Publish($capture,@{Sequence=1;Round=1;Hop=1})
        try {
            Send-Control trace/peers @{action='save';trace=$id;file=$File;directory=$TestDrive} 200
            Assert-Responsive trace trace/peers @{action='stopLocal';trace=$id} 200
            $capture.Token.IsCancellationRequested | Should -BeTrue
            $hub.View('').storage.used | Should -BeGreaterThan 0
            foreach ($n in 2..257) { $hub.Publish($capture,@{Sequence=$n;Round=$n;Hop=1}) }
            $hub.Finish($capture,'Stopped')
        } finally { $gates.trace[1].Set() }
        $done = Wait-Update trace { param($r) $r.id -eq $id -and $r.canClose }
        if ($Retry) {
            $done.recording.error | Should -Match 'Test flush failure'
            $hub.View('').storage.used | Should -Be (256 * 256)
            (Import-Csv (Join-Path $TestDrive $File)).Sequence | Should -Be '1'
            Send-Control trace/peers @{action='save';trace=$id;file=$File;directory=$TestDrive;append=$true} 200
            $null = Wait-Update trace { param($r) $r.id -eq $id -and $r.canClose -and !$r.recording.error }
        } else { $done.recording.error | Should -BeNullOrEmpty }
        $hub.View('').storage.used | Should -Be 0
        (Import-Csv (Join-Path $TestDrive $File)).Sequence | Should -Be ([string[]](1..257))
    }

    It 'stops another tool while certificate conversion is blocked' -Skip:($PSVersionTable.PSVersion -lt [version]'7.1') {
        Send-Control tools/syslog/start $settings
        $null = Wait-Update syslog { param($r) $r.listening }
        $content = [Net.Http.ByteArrayContent]::new([byte[]](@(1) + @(0) * 19 + @(42)))
        $content.Headers.ContentType = [Net.Http.Headers.MediaTypeHeaderValue]::new('application/octet-stream')
        $content.Headers.Add('X-Certificate-Operation','convert')
        $content.Headers.Add('X-Certificate-Output','der')
        $result = $http.PostAsync("$base/certificate-tools/convert",$content)
        try {
            Assert-Responsive compiler tools/syslog/stop
            $gates.compiler[0].Reset()
            $form = [Text.Encoding]::UTF8.GetBytes("[req]`ndistinguished_name=dn`nprompt=no`n[dn]`nCN=test.example`n")
            $body = [byte[]]([BitConverter]::GetBytes($form.Length) + [byte[]]::new(16) + $form)
            $edit = [Net.Http.ByteArrayContent]::new($body)
            $edit.Headers.ContentType = [Net.Http.Headers.MediaTypeHeaderValue]::new('application/octet-stream')
            $edit.Headers.Add('X-Certificate-Operation','csr-import')
            $edit.Headers.Add('X-Csr-Template','openssl')
            $edit.Headers.Add('X-Certificate-Output','json')
            $stale = $http.PostAsync("$base/certificate-tools/convert",$edit)
            $gates.compiler[0].Wait(5000) | Should -BeTrue
            $latest = $http.PostAsync("$base/certificate-tools/convert",$edit)
            [int]$stale.Result.StatusCode | Should -Be 409
            $stale.Result.Dispose()
        } finally { $gates.compiler[1].Set() }
        $null = Wait-Update syslog { param($r) $r.status -eq 'Stopped' }
        Send-Control tools/syslog/start $settings
        $null = Wait-Update syslog { param($r) $r.status -eq 'Running' -and $r.listening }
        try { Assert-Responsive certificate tools/syslog/stop }
        finally { $gates.certificate[1].Set() }
        $null = Wait-Update syslog { param($r) $r.status -eq 'Stopped' }
        [int]$latest.Result.StatusCode | Should -Be 200 -Because $latest.Result.Content.ReadAsStringAsync().Result
        $latest.Result.Dispose()
        $edit.Dispose()
        [int]$result.Result.StatusCode | Should -Be 400
        $result.Result.Dispose()
        $content.Dispose()
    }

    It 'stops a bandwidth run before its CSV download resumes' {
        Send-Control tools/bandwidth/start @{LocalAddress='127.0.0.1';Peer=@('127.0.0.1:1');Port=(Get-TestDualProtocolPort);PacketRate=1}
        $run = Wait-Update bandwidth { param($r) $r.status -eq 'Running' }
        $url = "$base/recordings/$($run.id)/samples.csv"
        $download = $http.GetStringAsync($url)
        try { Assert-Responsive bandwidth tools/bandwidth/stop }
        finally { $gates.bandwidth[1].Set() }
        $text = $download.GetAwaiter().GetResult()
        $text.Length | Should -BeGreaterThan 0
        $null = Wait-Update bandwidth { param($r) $r.status -in 'Stopped','Completed' }
        $http.GetStringAsync($url).Result.StartsWith($text) | Should -BeTrue
    }

    It 'waits for a stopped log save at shutdown without delaying the shutdown response' {
        foreach ($event in $gates.syslog) { $event.Reset() }
        Send-Control tools/syslog/start $settings
        $run = Wait-Update syslog { param($r) $r.status -eq 'Running' -and $r.listening }
        $sender = [Net.Sockets.UdpClient]::new()
        try {
            [void]$sender.Send([byte[]]@(67),1,'127.0.0.1',$run.listening.Port)
            $null = Wait-Update syslog { param($r) $r.unsaved -eq 1 }
            Send-Control tools/syslog/stop
            $null = Wait-Update syslog { param($r) $r.status -eq 'Stopped' }
            $snapshot = $http.GetStringAsync("$base/syslog.log").Result
            Send-Control tools/syslog/save @{ id=$run.id; file='shutdown.log'; directory=$TestDrive; append=$false } 204
            Assert-Responsive syslog shutdown
            $server.Finished.WaitOne(0) | Should -BeFalse
        } finally { $sender.Dispose(); $gates.syslog[1].Set() }
        $server.Finished.WaitOne(10000) | Should -BeTrue
        $server.State | Should -Be 'Completed'
        [IO.File]::ReadAllText((Join-Path $TestDrive 'shutdown.log')) | Should -BeExactly $snapshot
    }
}
