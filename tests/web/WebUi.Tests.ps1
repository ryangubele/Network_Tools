$env:NETWORK_TOOLS_TEST_NO_ELEVATION = '1'

Describe 'Web UI shared controls' -Tag 'WebUi' {
    It 'requires a header description for every web tool' {
        $catalogPath = Join-Path $PSScriptRoot '../../web/tools.json'
        $catalog = Get-Content -LiteralPath $catalogPath -Raw -Encoding utf8 | ConvertFrom-Json
        $missingDescriptions = foreach ($tool in $catalog.tools) {
            if ($tool.description -isnot [string] -or [string]::IsNullOrWhiteSpace($tool.description)) {
                $tool.id
            }
        }
        if ($missingDescriptions) {
            throw "Add a non-blank header description in web/tools.json for: $($missingDescriptions -join ', ')."
        }
    }

    It 'offers Linux approval for DHCP tabs and raw Discovery protocols while keeping UDP available' {
        $output = & node (Join-Path $PSScriptRoot 'ui-fixture.cjs') linux-elevation 2>&1
        if ($LASTEXITCODE -ne 0) { throw ($output -join [Environment]::NewLine) }
    }

    It '<Behavior>' -ForEach @(
        @{ Fixture = 'linux-ntp-fault-approval'; Behavior = 'offers Linux approval for a protected NTP fault reply source port' }
        @{ Fixture = 'linux-nts-port-approval'; Behavior = 'refreshes Linux approval when the NTS settings change' }
        @{ Fixture = 'linux-discovery-port-approval'; Behavior = 'offers Linux approval for protected Discovery UDP without Ethernet selected' }
        @{ Fixture = 'linux-discovery-family-approval'; Behavior = 'uses the selected Discovery adapter families for Linux port approval' }
        @{ Fixture = 'linux-sender-port-approval'; Behavior = 'offers Linux approval for protected Discovery Sender UDP ports' }
        @{ Fixture = 'linux-sender-release-status'; Behavior = 'refreshes Discovery Sender scheduling and Send early when a transport stops' }
        @{ Fixture = 'linux-approval-errors'; Behavior = 'keeps Linux approval errors visible after the controls refresh' }
        @{ Fixture = 'windows-sender-approval'; Behavior = 'offers approval for administrator-only Discovery Sender Npcap without XDP' }
        @{ Fixture = 'windows-sender-adapter-approval'; Behavior = 'offers approval for Discovery Sender Npcap when XDP cannot open the adapter' }
        @{ Fixture = 'windows-sender-wifi-approval'; Behavior = 'requires explicit Discovery Sender Npcap on Wi-Fi even with an active grant' }
    ) {
        $output = & node (Join-Path $PSScriptRoot 'ui-fixture.cjs') $Fixture 2>&1
        if ($LASTEXITCODE -ne 0) { throw ($output -join [Environment]::NewLine) }
    }

    It 'validates NTP fault source ports with the server parser' {
        Import-Module (Join-Path $PSScriptRoot '../../Network-Tools.psd1')
        InModuleScope Network-Tools {
            $explicit = Test-NetworkToolsWebInput 'ntp-server-fault' "drop 1%`nSOURCEPORT`t812 # reply port"
            $explicit.ok | Should -BeTrue
            $explicit.sourcePort | Should -Be 812
            $ephemeral = Test-NetworkToolsWebInput 'ntp-server-fault' 'sourceport other'
            $ephemeral.ok | Should -BeTrue
            $ephemeral.sourcePort | Should -Be 0
            $comment = Test-NetworkToolsWebInput 'ntp-server-fault' "drop 1%`n# sourceport 812"
            $comment.ok | Should -BeTrue
            $comment.sourcePort | Should -BeNullOrEmpty
            $invalid = Test-NetworkToolsWebInput 'ntp-server-fault' "sourceport 812`nsourceport 1024"
            $invalid.ok | Should -BeFalse
            $invalid.message | Should -Match 'appears more than once'
        }
    }

    It 'pushes the same initial access state as the status endpoint with Linux packet access only' -Skip:(!$IsLinux) {
        . (Join-Path $PSScriptRoot '../TestPorts.ps1')
        $manifest = Join-Path $PSScriptRoot '../../Network-Tools.psd1'
        $port = Get-AvailableTestPort
        $base = "http://127.0.0.1:$port"
        $ready = [Threading.ManualResetEventSlim]::new()
        $server = Start-ThreadJob -ArgumentList $manifest,$port,$TestDrive,$ready {
            param ($manifest,$port,$folder,$ready)
            $ErrorActionPreference = 'Stop'
            Import-Module $manifest
            & (Get-Module Network-Tools) {
                param ($port,$folder,$ready)
                function Test-DhcpPacketPrivileges { $true }
                function Get-UdpServerBindAccess { @{ available = $false; firstUnprivilegedPort = 1024 } }
                function Get-LinuxElevationLauncher {}
                function Write-Host($message) {
                    if ($message -like 'Network Tools is listening at *') { $ready.Set() }
                }
                Start-NetworkToolsWebUI -NoBrowser -Port $port -OutputPath $folder
            } $port $folder $ready
        }
        $http = [Net.Http.HttpClient]::new()
        $http.Timeout = [timespan]::FromSeconds(10)
        $reader = $null
        $headers = @{ 'X-Network-Tools' = '1'; Origin = $base }
        try {
            if (!$ready.Wait(20000)) {
                Receive-Job $server -ErrorAction Stop
                throw 'The web fixture did not start.'
            }
            $reader = [IO.StreamReader]::new($http.GetStreamAsync("$base/events").GetAwaiter().GetResult())
            $line = $reader.ReadLineAsync()
            $line.Wait(10000) | Should -BeTrue
            $line.Result | Should -Match '^data: '
            $initial = $line.Result.Substring(6) | ConvertFrom-Json
            $status = Invoke-RestMethod "$base/network/access/status" -Method Post -ContentType application/json `
                -Headers $headers -Body '{}' -TimeoutSec 10
            $status.State | Should -BeExactly 'Inactive'
            $initial.networkAccess | Should -BeExactly $status.State
            $catalog = Invoke-RestMethod "$base/tools.json?startup=1" -TimeoutSec 10
            $catalog.discoveryAccess.raw | Should -BeTrue
            $catalog.udpBind.available | Should -BeFalse
            $catalog.discoveryAccess.udpPorts.NBNS | Should -Be 137
            $catalog.discoveryAccess.udpPorts.SLP | Should -Be 427
            $catalog.discoveryAccess.udpPorts.PTP | Should -Be 320
        } finally {
            if ($reader) { $reader.Dispose() }
            $http.Dispose()
            if ($ready.IsSet) {
                try { $null = Invoke-WebRequest "$base/shutdown" -Method Post -Headers $headers -TimeoutSec 5 }
                catch {}
            }
            Remove-Job $server -Force
            $ready.Dispose()
        }
    }

    It 'uses shared tool descriptions and help bubbles while keeping live tool warnings visible' {
        $output = & node (Join-Path $PSScriptRoot 'ui-fixture.cjs') 2>&1
        if ($LASTEXITCODE -ne 0) { throw ($output -join [Environment]::NewLine) }
    }

    It 'renders the startup form and keeps typed input while loading capabilities' {
        $output = & node (Join-Path $PSScriptRoot 'ui-fixture.cjs') startup-capabilities 2>&1
        if ($LASTEXITCODE -ne 0) { throw ($output -join [Environment]::NewLine) }
    }

    It 'updates Windows DHCP Start immediately when the Npcap selection changes' {
        $output = & node (Join-Path $PSScriptRoot 'ui-fixture.cjs') windows-dhcp-npcap-start 2>&1
        if ($LASTEXITCODE -ne 0) { throw ($output -join [Environment]::NewLine) }
    }

    It 'preserves the Windows <Tool> Npcap selection through a capability refresh with an active grant' -ForEach @(
        @{ Tool = 'DHCP'; Fixture = 'windows-dhcp-npcap-refresh' }
        @{ Tool = 'bandwidth'; Fixture = 'windows-bandwidth-npcap-refresh' }
    ) {
        $output = & node (Join-Path $PSScriptRoot 'ui-fixture.cjs') $Fixture 2>&1
        if ($LASTEXITCODE -ne 0) { throw ($output -join [Environment]::NewLine) }
    }

    It 'preserves the Windows bandwidth Npcap opt-in through a capability refresh before approval' {
        $output = & node (Join-Path $PSScriptRoot 'ui-fixture.cjs') windows-bandwidth-npcap-opt-in-refresh 2>&1
        if ($LASTEXITCODE -ne 0) { throw ($output -join [Environment]::NewLine) }
    }

    It 'retains the native Windows bandwidth Npcap selection through a capability refresh in <Mode> mode' -ForEach @(
        @{ Mode = 'iperf3' }
        @{ Mode = 'btest' }
    ) {
        $output = & node (Join-Path $PSScriptRoot 'ui-fixture.cjs') windows-bandwidth-npcap-interop-refresh $Mode 2>&1
        if ($LASTEXITCODE -ne 0) { throw ($output -join [Environment]::NewLine) }
    }

    It 'shows ports and other numeric identifiers as plain digits while localizing quantities' {
        $output = & node (Join-Path $PSScriptRoot 'ui-fixture.cjs') result-numbers 2>&1
        if ($LASTEXITCODE -ne 0) { throw ($output -join [Environment]::NewLine) }
    }

    It 'shows the NTP servers from DHCP and checks them again when the network changes' {
        $output = & node (Join-Path $PSScriptRoot 'ui-fixture.cjs') ntp-dhcp 2>&1
        if ($LASTEXITCODE -ne 0) { throw ($output -join [Environment]::NewLine) }
    }

    It 'shows More options only while it holds a visible option on <Platform>' -TestCases @(
        @{ Platform = 'windows' }
        @{ Platform = 'linux' }
    ) {
        param ($Platform)
        $output = & node (Join-Path $PSScriptRoot 'ui-fixture.cjs') more-options $Platform 2>&1
        if ($LASTEXITCODE -ne 0) { throw ($output -join [Environment]::NewLine) }
    }

    It 'opens finished results in full and offers all rows of live and long ones' {
        $output = & node (Join-Path $PSScriptRoot 'ui-fixture.cjs') all-rows 2>&1
        if ($LASTEXITCODE -ne 0) { throw ($output -join [Environment]::NewLine) }
    }

    It 'only sends and copies login fields for the selected SNMP version in <Tool>' -ForEach @(
        @{ Tool = 'monitor' }
        @{ Tool = 'interfaces' }
        @{ Tool = 'snmp' }
    ) {
        $output = & node (Join-Path $PSScriptRoot 'ui-fixture.cjs') snmp-version $Tool 2>&1
        if ($LASTEXITCODE -ne 0) { throw ($output -join [Environment]::NewLine) }
    }

    It 'adds the UTC time to the name of each download' {
        $output = & node (Join-Path $PSScriptRoot 'ui-fixture.cjs') downloads 2>&1
        if ($LASTEXITCODE -ne 0) { throw ($output -join [Environment]::NewLine) }
    }

    It 'validates registrations and copies the WHOIS result, raw content, and command' -Tag 'Whois' {
        $output = & node (Join-Path $PSScriptRoot 'ui-fixture.cjs') whois 2>&1
        if ($LASTEXITCODE -ne 0) { throw ($output -join [Environment]::NewLine) }
    }

    It 'applies agent prefills, holds the start button, and offers the connection prompt' {
        $output = & node (Join-Path $PSScriptRoot 'agent-fixture.cjs') 2>&1
        if ($LASTEXITCODE -ne 0) { throw ($output -join [Environment]::NewLine) }
    }
}

Describe 'Web UI TLS inspection' -Tag 'WebUi', 'WebTls' {
    It 'renders <Report>' -TestCases @(
        @{ Case = 'external'; Report = 'the external certificate chain' }
        @{ Case = 'leaf'; Report = 'the peer leaf when the sent list is unavailable' }
        @{ Case = 'bundles'; Report = 'separate peer and trust path downloads' }
        @{ Case = 'csr'; Report = 'a pasted CSR with requested extensions and a verified self-signature' }
        @{ Case = 'post-quantum-server'; Report = 'post-quantum readiness for a server with a help bubble and certificate algorithms' }
        @{ Case = 'post-quantum-blocked'; Report = 'post-quantum advice when a browser-sized ClientHello is blocked' }
        @{ Case = 'post-quantum-file'; Report = 'an unacceptable certificate file in the post-quantum section' }
    ) {
        param ($Case, $Report)
        $output = & node (Join-Path $PSScriptRoot 'ui-fixture.cjs') $Case 2>&1
        if ($LASTEXITCODE -ne 0) { throw ($output -join [Environment]::NewLine) }
    }
}

Describe 'Web UI live results' -Tag 'WebUi' {
    It 'matches the PowerShell traceroute renderer on shared graph fixtures' {
        $output = & node (Join-Path $PSScriptRoot 'trace-graph-parity.cjs') 2>&1
        if ($LASTEXITCODE -ne 0) { throw ($output -join [Environment]::NewLine) }
    }

    It '<Behavior>' -ForEach @(
        @{ Renderer = 'dns'; Behavior = 'keeps a DNS question open and replaces its answer on refresh' }
        @{ Renderer = 'monitor'; Behavior = 'updates SNMP rows by interface index and keeps the active filter' }
        @{ Renderer = 'bandwidth'; Behavior = 'shows Total only for multiple peers and counts live peers' }
        @{ Renderer = 'dhcp'; Behavior = 'displays DHCP lease durations and keeps a collapsed offer closed' }
        @{ Renderer = 'syslog'; Behavior = 'sorts and filters live syslog text while preserving the meters and download controls' }
        @{ Renderer = 'traceroute'; Behavior = 'renders traceroute gaps, responder counts and latency statistics' }
    ) {
        $output = & node (Join-Path $PSScriptRoot 'ui-fixture.cjs') --renderer $Renderer 2>&1
        if ($LASTEXITCODE -ne 0) { throw ($output -join [Environment]::NewLine) }
    }
}

Describe 'Web UI CSV cell protection' -Tag 'WebUi' {
    BeforeAll {
        # The browser and packet writer get the same typed inputs. Read both outputs with Import-Csv.
        $cases = @(
            @{ Value = 'east; west, "main"'; Expected = 'east; west, "main"' }
            @{ Value = '=marker'; Expected = "'=marker" }
            @{ Value = '  "@marker'; Expected = "'" + '  "@marker' }
            @{ Value = ';+marker'; Expected = ";'+marker" }
            @{ Value = 'east; -marker'; Expected = "east;' -marker" }
            @{ Value = "east`t@marker"; Expected = "east`t'@marker" }
            @{ Value = "east`r`n+marker"; Expected = "east`r'`n'+marker" }
            @{ Value = "`t-marker"; Expected = "'`t'-marker" }
            @{ Value = "`rmarker"; Expected = "'`rmarker" }
            @{ Value = "`nmarker"; Expected = "'`nmarker" }
            @{ Value = "`u{FEFF}@marker"; Expected = "'`u{FEFF}@marker" }
            @{ Value = "east;`u{0085}@marker"; Expected = "east;'`u{0085}@marker" }
            @{ Value = -42.5; Expected = '-42.5' }
            @{ Value = '-42.5'; Expected = "'-42.5" }
            @{ Value = ''; Expected = '' }
        )
        $rows = foreach ($case in $cases) {
            [pscustomobject]@{ Name = $case.Value; Details = @{ Label = 'east;@marker'; Reading = -42.5 } }
        }
        $fixturePath = Join-Path $TestDrive 'csv-cells.json'
        ConvertTo-Json -InputObject @($rows) -Depth 4 | Set-Content -LiteralPath $fixturePath -Encoding utf8NoBOM
    }

    It 'round-trips guarded text and numbers from the <Writer> writer' -ForEach @(
        @{ Writer = 'browser' }
        @{ Writer = 'packet' }
    ) {
        $csvPath = Join-Path $TestDrive "$Writer.csv"
        if ($Writer -eq 'browser') {
            $output = & node (Join-Path $PSScriptRoot 'ui-fixture.cjs') csv-cells $fixturePath $csvPath 2>&1
            if ($LASTEXITCODE -ne 0) { throw ($output -join [Environment]::NewLine) }
        } else {
            # Run the existing download job body in isolation without a listener or captured packets.
            $sourcePath = Join-Path $PSScriptRoot '../../features/WebUI.ps1'
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($sourcePath, [ref]$null, [ref]$null)
            $writerBody = $ast.Find({ param ($node)
                $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
                    $node.Left.Extent.Text -eq '$packetWriter'
            }, $true).Right.Expression.ScriptBlock.GetScriptBlock()
            $stream = [IO.File]::Create($csvPath)
            try {
                $response = [pscustomobject]@{ OutputStream = $stream }
                $response | Add-Member -MemberType ScriptMethod -Name Close -Value { $this.OutputStream.Close() }
                & $writerBody $response $rows
            } finally { $stream.Dispose() }
        }

        $imported = @(Import-Csv -LiteralPath $csvPath)
        $imported.Count | Should -Be $cases.Count
        for ($index = 0; $index -lt $cases.Count; $index++) {
            $imported[$index].Name | Should -BeExactly $cases[$index].Expected -Because "fixture $index must round-trip"
            $details = ConvertFrom-Json -InputObject $imported[$index].Details
            $details.Label | Should -BeExactly "east;'@marker"
            $details.Reading | Should -BeOfType [double]
            $details.Reading | Should -Be -42.5
        }
    }
}
