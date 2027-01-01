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

    It 'uses shared tool descriptions and help bubbles while keeping live tool warnings visible' {
        $output = & node (Join-Path $PSScriptRoot 'ui-fixture.cjs') 2>&1
        if ($LASTEXITCODE -ne 0) { throw ($output -join [Environment]::NewLine) }
    }

    It 'renders the startup form and keeps typed input while loading capabilities' {
        $output = & node (Join-Path $PSScriptRoot 'ui-fixture.cjs') startup-capabilities 2>&1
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
