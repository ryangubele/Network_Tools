# RenderFromStdin supplies the C# half of tests/web/trace-graph-parity.cjs.
param([switch]$RenderFromStdin)

$env:NETWORK_TOOLS_TEST_NO_ELEVATION = '1'

if ($RenderFromStdin) {
    $ErrorActionPreference = 'Stop'
    Add-Type -Path (Join-Path $PSScriptRoot '../src/TraceGraph.cs')
    [Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
    [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
    $cases = ConvertFrom-Json -InputObject ([Console]::In.ReadToEnd())
    $graphs = foreach ($case in $cases) {
        $json = ConvertTo-Json -InputObject @($case.rows) -Depth 8 -Compress
        [NetworkTools.Traces.TraceGraph]::Render($json, $case.rawCounts)
    }
    [Console]::Write((ConvertTo-Json -InputObject @($graphs) -Compress))
    return
}

Describe 'PowerShell graph export' {
    BeforeAll { Import-Module (Join-Path $PSScriptRoot '../Network-Tools.psd1') -Force }

    It 'saves a standalone graph and returns the same loopback result' {
        $file = Join-Path $TestDrive 'loop back.svg'
        $rows = Invoke-NetworkTraceroute 127.0.0.1 -Probe UDP -Count 1 -GraphPath $file -RawCounts -AsObject
        $rows.DestinationReached | Should -BeTrue
        $svg = [xml][IO.File]::ReadAllText($file)
        $svg.DocumentElement.InnerText | Should -Match '1/1 replies'
        { Invoke-NetworkTraceroute localhost -GraphPath $file -AsObject } | Should -Throw '*already exists*'
    }

    It 'skips graph export when the <StopKind> token is cancelled after a probe' -ForEach @(
        @{ StopKind = 'caller' }
        @{ StopKind = 'pipeline' }
    ) {
        $parameters = @{ File = (Join-Path $TestDrive "$StopKind-stopped.svg"); StopKind = $StopKind }
        InModuleScope Network-Tools -Parameters $parameters {
            param ($File, $StopKind)
            $stop = [Threading.CancellationTokenSource]::new()
            try {
                $callerToken = $pipelineToken = [Threading.CancellationToken]::None
                if ($StopKind -eq 'caller') { $callerToken = $stop.Token }
                else { $pipelineToken = $stop.Token }
                function Initialize-NetworkTraceProbe {}
                function Get-NetworkToolsPipelineStopToken { $pipelineToken }
                function New-NetworkTraceTask($Item, $Transport) {
                    [Threading.Tasks.Task]::FromResult(@{ Status = 'Success'; Address = $Transport.Target; RoundtripTime = 1 })
                }
                $row = Invoke-NetworkTraceroute 127.0.0.1 -Probe ICMP -Count 1 -GraphPath $File -Stream -StopToken $callerToken |
                    ForEach-Object { $stop.Cancel(); $_ }
                $row.DestinationReached | Should -BeTrue
                $stop.IsCancellationRequested | Should -BeTrue
                [IO.File]::Exists($File) | Should -BeFalse
            } finally { $stop.Dispose() }
        }
    }

    It 'returns hop objects without overwriting a file created while tracing' {
        InModuleScope Network-Tools -Parameters @{ File=(Join-Path $TestDrive 'raced.svg') } {
            param ($File)
            function New-NetworkTraceTask($Item,$Transport) {
                [IO.File]::WriteAllText($File,'existing')
                [Threading.Tasks.Task]::FromResult(@{ Status='Success'; Address=$Transport.Target; RoundtripTime=1 })
            }
            $rows = Invoke-NetworkTraceroute 127.0.0.1 -Probe UDP -Count 1 -GraphPath $File -AsObject -WarningVariable warnings -WarningAction SilentlyContinue
            $rows.DestinationReached | Should -BeTrue
            $warnings[0].Message | Should -Match 'Could not save graph'
            [IO.File]::ReadAllText($File) | Should -BeExactly 'existing'
        }
    }

    It 'removes only a partial graph it created and can retry the same name' {
        $file = Join-Path $TestDrive 'partial.svg'
        $type = & (Get-Module Network-Tools) { "$(Initialize-NetworkTraceHub).TraceGraph" -as [type] }
        { $type::Save($file,$null) } | Should -Throw
        [IO.File]::Exists($file) | Should -BeFalse
        $type::Save($file,[byte[]]@(42))
        [IO.File]::ReadAllBytes($file)[0] | Should -Be 42
    }

    It 'saves a unique SVG when a PNG renderer cannot start' {
        InModuleScope Network-Tools -Parameters @{ Folder=$TestDrive } {
            param ($Folder)
            $file = Join-Path $Folder 'fallback.svg'
            [IO.File]::WriteAllText($file,'existing')
            $graph = New-NetworkTraceGraph (Join-Path $Folder 'fallback-original.svg') $false
            $graph.File = Join-Path $Folder 'fallback.png'
            $graph.Browser = Join-Path $Folder 'missing-browser'
            $rows = @(Invoke-NetworkTraceroute 127.0.0.1 -Probe UDP -Count 1 -AsObject)
            $warning = Write-NetworkTraceGraph $graph $rows 3>&1
            $warning.Message | Should -Match 'Saved SVG'
            [IO.File]::ReadAllText($file) | Should -BeExactly 'existing'
            $other = Get-ChildItem -LiteralPath $Folder -Filter 'fallback.*.svg'
            [IO.File]::ReadAllText($other.FullName) | Should -Match '<svg'
        }
    }

    It 'skips user browser locations when elevated' -Skip:(!$IsWindows) {
        InModuleScope Network-Tools {
            function Test-DhcpPacketPrivileges { $true }
            function Get-Command { throw 'Searched PATH' }
            $browser = Find-NetworkTraceBrowser
            if ($browser) {
                $roots = @([Environment]::GetFolderPath('ProgramFiles'),[Environment]::GetFolderPath('ProgramFilesX86'))
                $roots.Where({ $_ -and $browser.StartsWith($_) }).Count | Should -BeGreaterThan 0
            }
        }
    }

    It 'renders in a private temporary directory and cleans up on failure' -Skip:(!$IsLinux) {
        $type = & (Get-Module Network-Tools) { "$(Initialize-NetworkTraceHub).TraceGraph" -as [type] }
        $browser = Join-Path $TestDrive 'renderer'
        $script = @'
#!/bin/sh
for arg in "$@"; do
    case "$arg" in
        --screenshot=*) dir=$(dirname "${arg#--screenshot=}")
            stat -c '%a %n' "$dir" > "$0.mode";;
    esac
done
exit 1
'@
        [IO.File]::WriteAllText($browser,$script.Replace("`r",''))
        chmod 700 $browser
        $svg = [Text.Encoding]::UTF8.GetBytes('<svg width="1" height="1"/>')
        { $type::Png($browser,$svg) } | Should -Throw
        $mode,$path = [IO.File]::ReadAllText("$browser.mode").Trim() -split ' ',2
        $mode | Should -Be '700'
        [IO.Directory]::Exists($path) | Should -BeFalse
    }

    It 'recognizes the Ubuntu snap wrapper and refuses root PNG export' -Skip:(!$IsLinux) {
        InModuleScope Network-Tools -Parameters @{ Folder=$TestDrive } {
            param ($Folder)
            $wrapper = Join-Path $Folder 'chromium'
            [IO.File]::WriteAllLines($wrapper,[string[]]@('#!/bin/sh','exec /snap/bin/chromium "$@"'))
            Test-NetworkTraceSnap $wrapper | Should -BeTrue
            Test-NetworkTraceSnap '/snap/bin/chromium' | Should -BeTrue
            if ([IO.File]::ReadAllText('/proc/self/status') -match '(?m)^Uid:\s+\d+\s+0\b') {
                { New-NetworkTraceGraph (Join-Path $Folder 'root.png') $false } | Should -Throw '*root*.svg*'
            }
        }
    }

    It 'rejects invalid export settings before starting probes' {
        Mock Find-NetworkTraceBrowser { $null } -ModuleName Network-Tools
        { Invoke-NetworkTraceroute localhost -GraphPath "$TestDrive/no.png" -AsObject } | Should -Throw '*.svg*'
        { Invoke-NetworkTraceroute localhost -GraphPath "$TestDrive/no.pdf" -AsObject } | Should -Throw '*.svg*'
        { Invoke-NetworkTraceroute localhost -GraphPath "$TestDrive/missing/graph.svg" -AsObject } | Should -Throw '*folder*'
        { Invoke-NetworkTraceroute localhost -RawCounts -AsObject } | Should -Throw '*GraphPath*'
    }
}

Describe 'Interactive traceroute graph export' -Tag 'StopBeforeSave' {
    BeforeAll {
        Import-Module (Join-Path $PSScriptRoot '../Network-Tools.psd1') -Force
        Add-Type -Path (Join-Path $PSScriptRoot '../src/TraceGraph.cs')
    }

    It '<Mode> graph export after <KeyName>' -ForEach @(
        foreach ($mode in 'solo', 'comparison', 'queued comparison prompt') {
            @{ Mode = $mode; KeyName = 'Ctrl+C'; ConsoleKey = [ConsoleKey]::C; Character = 3; Control = $true; Saves = $false }
            @{ Mode = $mode; KeyName = 'Q'; ConsoleKey = [ConsoleKey]::Q; Character = 113; Control = $false; Saves = $true }
            @{ Mode = $mode; KeyName = 'Esc'; ConsoleKey = [ConsoleKey]::Escape; Character = 27; Control = $false; Saves = $true }
        }
    ) {
        $keyInfo = [ConsoleKeyInfo]::new([char]$Character, $ConsoleKey, $false, $false, $Control)
        $parameters = @{
            File = Join-Path $TestDrive "$Mode-$KeyName.svg"
            Mode = $Mode; KeyInfo = $keyInfo; Saves = $Saves
        }
        InModuleScope Network-Tools -Parameters $parameters {
            param ($File, $Mode, $KeyInfo, $Saves)
            $keys = [Collections.Generic.Queue[ConsoleKeyInfo]]::new()
            $fixture = @{ Paints = 0; Sleeps = 0 }
            # Replace only console reads in the real key reader so this also exercises older production.
            $source = (Get-Command Read-NetworkTraceKey).ScriptBlock.ToString()
            if (!$source.Contains('[Console]::KeyAvailable') -or !$source.Contains('[Console]::ReadKey($true)')) {
                throw 'Could not substitute the traceroute input fixture.'
            }
            $simulatedRead = [scriptblock]::Create($source.Replace('[Console]::KeyAvailable', '$keys.Count').Replace('[Console]::ReadKey($true)', '$keys.Dequeue()'))
            function Read-NetworkTraceKey { & $simulatedRead @args }
            function Test-NetworkTraceLiveTerminal { $true }
            function Open-NetworkTraceTerminal {}
            function Close-NetworkTraceTerminal {}
            function Initialize-NetworkTraceHub { 'NetworkTools.Traces' }
            function Initialize-NetworkTraceProbe {}
            function Initialize-NetworkTraceLinuxIcmp {}
            function Get-NetworkToolsTerminalGrant {}
            function Start-Sleep {
                $fixture.Sleeps++
                if ($fixture.Sleeps -gt 1) { throw 'The comparison did not handle the simulated quit key.' }
            }
            function Update-NetworkTraceTerminal {
                $fixture.Paints++
                if ($fixture.Paints -gt 2) { throw 'The trace did not handle the simulated quit key.' }
                if ($Mode -ne 'solo') { $keys.Enqueue($KeyInfo) }
            }
            function New-NetworkTraceTask($Item, $Transport) {
                if (!$Item.Hop) {
                    # Deliver the key after the first sample has been recorded.
                    $keys.Enqueue($KeyInfo)
                    return [Threading.Tasks.Task]::CompletedTask
                }
                [Threading.Tasks.Task]::FromResult(@{ Status = 'Success'; Address = $Transport.Target; RoundtripTime = 1 })
            }
            function New-NetworkTraceHub {
                $hub = [pscustomobject]@{ CommandSession = $false; InteractiveCommand = $false }
                $hub | Add-Member ScriptMethod Pair { 'fixture-peer' }
                $hub | Add-Member ScriptMethod View { @{ peers = @() } }
                $hub | Add-Member ScriptMethod CloseCommand {}
                $hub | Add-Member ScriptMethod Dispose {}
                $hub
            }
            function Update-NetworkTraceJobs {}
            function Update-NetworkTracePairing($Hub, $View, $Contacts, $Pairing) {
                # Supply a graphable row so the prompt exit also tests the exporter with data.
                $side = $Contacts[0].Side
                $side.Name = 'Fixture peer'
                Add-NetworkTraceComparisonSamples $side @{
                    Sequence = 1; Hop = 1; Protocol = 'ICMP'; Address = '127.0.0.1'; Ms = 1; Reached = $true; Status = 'Success'
                }
                if ($Mode -eq 'queued comparison prompt') { $Pairing.Prompt = 'fixture-prompt' }
                $false
            }

            $trace = @{ Destination = '127.0.0.1'; Probe = 'ICMP'; GraphPath = $File }
            if ($Mode -ne 'solo') { $trace.Peer = '127.0.0.2' }
            $rows = @(Invoke-NetworkTraceroute @trace)
            $rows.Count | Should -Be 1
            $rows[0].DestinationReached | Should -BeTrue
            $keys.Count | Should -Be 0
            $fixture.Sleeps | Should -Be ([int]($Mode -eq 'comparison'))
            [IO.File]::Exists($File) | Should -Be $Saves
            if ($Saves) { ([xml][IO.File]::ReadAllText($File)).DocumentElement.LocalName | Should -Be 'svg' }
        }
    }
}

Describe 'Trace graph SVG' {
    BeforeAll {
        Add-Type -Path (Join-Path $PSScriptRoot '../src/TraceGraph.cs')
        function ConvertTo-TraceGraph($Rows, [bool]$RawCounts = $false) {
            $json = ConvertTo-Json -InputObject @($Rows) -Depth 8 -Compress
            [xml][NetworkTools.Traces.TraceGraph]::Render($json, $RawCounts)
        }
        function Get-GraphText($Graph) {
            @($Graph.SelectNodes("//*[local-name()='text']") | ForEach-Object InnerText)
        }
    }

    It 'renders rare shares, sparse hops, and the final destination in hop order' {
        $rows = @(
            @{ Protocol = 'ICMP'; Hop = 3; Sent = 3000; Received = 2999; Destination = '192.0.2.3'
                DestinationReached = $true; DestinationReplies = 2999
                Responders = @(@{ Address = '192.0.2.3'; Received = 2999 }) }
            @{ Protocol = 'ICMP'; Hop = 1; Sent = 3000; Received = 1; Destination = '192.0.2.3'
                Responders = @(@{ Address = '192.0.2.1'; Received = 1 }) }
        )
        $graph = ConvertTo-TraceGraph $rows
        $labels = Get-GraphText $graph
        $labels | Should -Contain '<0.1% replies'
        $labels | Should -Contain '>99.9% replies'
        [array]::IndexOf($labels, 'Hop 1') | Should -BeLessThan ([array]::IndexOf($labels, 'Destination · 3'))
        $graph.SelectSingleNode("//*[local-name()='line' and @class='trace-edge trace-gap']") | Should -Not -BeNullOrEmpty
        Get-GraphText (ConvertTo-TraceGraph $rows $true) | Should -Contain '1/3000 replies'
    }

    It 'groups repeated display names by source ID and keeps the local and peer observations distinct' {
        $rows = @(
            @{ Protocol = 'ICMP'; SourceId = 1; Source = 'Mirror'; IsLocal = $true; Hop = 1
                Destination = '192.0.2.9'; Sent = 3; Received = 3
                Responders = @(@{ Address = '192.0.2.1'; Received = 3 }) }
            @{ Protocol = 'ICMP'; SourceId = 2; Source = 'Mirror'; SourceDirect = $false; Hop = 1
                Destination = '192.0.2.9'; Sent = 3; Received = 3
                Responders = @(@{ Address = '192.0.2.1'; Received = 3 }) }
            @{ Protocol = 'ICMP'; SourceId = 1; Source = 'Mirror'; IsLocal = $true; Hop = 2
                Destination = '192.0.2.9'; Sent = 3; Received = 3
                Responders = @(@{ Address = '192.0.2.2'; Received = 3 }) }
            @{ Protocol = 'ICMP'; SourceId = 2; Source = 'Mirror'; SourceDirect = $false; Hop = 2
                Destination = '192.0.2.9'; Sent = 3; Received = 3
                Responders = @(@{ Address = '192.0.2.3'; Received = 3 }) }
        )
        $labels = Get-GraphText (ConvertTo-TraceGraph $rows)
        $labels | Should -Contain '● Mirror'
        $labels | Should -Contain '■ Mirror · first different reply at hop 2'
        $labels | Should -Not -Contain 'Same first-hop IP'
    }

    It 'uses per-address latency for peer branches and leaves mixed destination latency unassigned' {
        $rows = ,@{ Protocol = 'ICMP'; Hop = 2; Source = 'Peer'; SourceId = 1
            Destination = '192.0.2.9'; Sent = 5; Received = 4; DestinationReached = $true; DestinationReplies = 1
            MinMs = 1; AvgMs = 6; MaxMs = 12
            Responders = @(
                @{ Address = '192.0.2.2'; Received = 2; MinMs = 1; AvgMs = 2; MaxMs = 3 }
                @{ Address = '192.0.2.9'; Received = 2; MinMs = 7; AvgMs = 9; MaxMs = 12 }
            ) }
        $graph = ConvertTo-TraceGraph $rows
        $latency = $graph.SelectNodes("//*[local-name()='title' and contains(., 'minimum / average / maximum')]")
        $latency.Count | Should -Be 1
        $latency[0].InnerText | Should -Be '1 / 2 / 3 ms (minimum / average / maximum)'
        $labels = Get-GraphText $graph
        $labels | Should -Contain 'Destination'
        $labels | Should -Contain '20% unanswered'
    }

    It 'escapes markup and neutralizes controls in names, addresses, and headings' {
        $untrusted = '<script>alert(1)</script>&"' + [char]0 + [char]27 + [char]0x202E
        $rows = ,@{ Protocol = 'ICMP'; Hop = 1; Sent = 1; Received = 1
            Destination = $untrusted; Source = $untrusted; SourceId = 'peer'; SourceAddress = $untrusted
            Responders = @(@{ Address = '192.0.2.1'; Received = 1; HostName = $untrusted }) }
        $graph = ConvertTo-TraceGraph $rows
        $graph.DocumentElement.InnerText | Should -Match ([regex]::Escape('<script>alert(1)</script>&"���'))
        $graph.SelectNodes("//*[local-name()='script' or @href or @*[starts-with(local-name(),'on')]]").Count | Should -Be 0
        $graph.OuterXml | Should -Not -Match '[\u0000\u001B\u202E]'
    }
}
