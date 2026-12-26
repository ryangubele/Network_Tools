Describe 'Web toolkit help' -Tag 'WebUi', 'WebHelp' {
    BeforeAll {
        $modulePath = Join-Path $PSScriptRoot '../../Network-Tools.psd1'
        $probe = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
        $probe.Start()
        $port = $probe.LocalEndpoint.Port
        $probe.Stop()
        $base = "http://127.0.0.1:$port"
        $server = Start-ThreadJob -ArgumentList $modulePath, $port, $TestDrive -ScriptBlock {
            param ($manifest, $port, $folder)
            $module = Import-Module $manifest -Force -PassThru
            & $module {
                Set-Item Function:script:Get-NetworkToolsWebHelp { throw 'The server must never build the Help catalog.' }
            }
            Start-NetworkToolsWebUI -Port $port -NoBrowser -OutputPath $folder
        }
        $deadline = (Get-Date).AddSeconds(25)
        do {
            try {
                $page = Invoke-WebRequest "$base/" -TimeoutSec 2 -ErrorAction Stop
            } catch {
                if ($server.State -in 'Failed', 'Stopped', 'Completed' -or (Get-Date) -ge $deadline) {
                    throw "Help test server did not start: $(Receive-Job $server 2>&1 | Out-String)"
                }
                Start-Sleep -Milliseconds 100
            }
        } until ($page.StatusCode -eq 200)
        $http = [Net.Http.HttpClient]::new()
        $http.Timeout = [TimeSpan]::FromSeconds(5)
        try {
            $catalogRequest = $http.GetAsync("$base/help/catalog", [Net.Http.HttpCompletionOption]::ResponseHeadersRead)
            $otherRequest = $http.GetAsync("$base/app.css")
            $otherResponse = $otherRequest.GetAwaiter().GetResult()
            $response = $catalogRequest.GetAwaiter().GetResult()
            $catalogJson = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
            $help = $catalogJson | ConvertFrom-Json
        } finally {
            $http.Dispose()
        }
    }

    AfterAll {
        if ($server) {
            try {
                $null = Invoke-WebRequest "$base/shutdown" -Method Post -Headers @{'X-Network-Tools'='1'} -TimeoutSec 2
            } catch {
                Stop-Job $server
            } finally {
                Remove-Job $server -Force
            }
        }
    }

    It 'serves the first catalog request alongside other requests without building help in the server' {
        [int]$response.StatusCode | Should -Be 200
        [int]$otherResponse.StatusCode | Should -Be 200
        $help.commands | Should -Not -BeNullOrEmpty
    }

    It 'has a current generated catalog' {
        { & (Join-Path $PSScriptRoot '../../scripts/Update-WebHelpCatalog.ps1') -Check } | Should -Not -Throw
    }

    It 'reflects the exported functions, aliases, help text, and parameter metadata' {
        $manifest = Import-PowerShellDataFile $modulePath
        ($help.commands.name | Sort-Object) -join ',' | Should -Be (($manifest.FunctionsToExport | Sort-Object) -join ',')
        ($help.commands.aliases | Sort-Object) -join ',' | Should -Be (($manifest.AliasesToExport | Sort-Object) -join ',')
        foreach ($command in $help.commands) {
            $command.synopsis | Should -Match '\S' -Because "$($command.name) must have a synopsis"
        }
        $tcp = $help.commands | Where-Object name -EQ 'Test-TcpPort'
        $tcp.synopsis | Should -Match 'TCP connectivity'
        $tcp.description | Should -Match 'Windows and Linux'
        ($tcp.examples -join ' ') | Should -Match 'Test-TcpPort'
        $portParam = $tcp.parameters | Where-Object name -EQ 'Port'
        $portParam.type | Should -Be 'Int32[]'
        $portParam.array | Should -BeTrue
        ($portParam.validation -join ' ') | Should -Match 'ValidateRange'
        ($tcp.parameters | Where-Object name -EQ 'TimeoutMs').default | Should -Match '^\d+$'
        $tls = $help.commands | Where-Object name -EQ 'Get-TlsCertificate'
        ($tls.parameters | Where-Object name -EQ 'LiteralPath').required | Should -Contain 'File'
        ($tls.parameters | Where-Object name -EQ 'ServerName').aliases | Should -Contain 'Sni'
    }

    It 'serves the referenced local documents and restricts the help routes' {
        $toolCatalog = Invoke-RestMethod "$base/tools.json"
        ($help.tools.id | Sort-Object) -join ',' | Should -Be (($toolCatalog.tools.id | Sort-Object) -join ',')
        foreach ($tool in $help.tools) {
            $help.documents | Should -Contain $tool.document
            $help.commands.name | Should -Contain $tool.command
        }
        $page = Invoke-WebRequest "$base/help.html?doc=tools%2Fdiscovery"
        $page.Headers['Content-Type'] -join ';' | Should -Match 'text/html'
        $page.Headers['Content-Security-Policy'] -join ';' | Should -Match "script-src 'self'"
        $page.Content | Should -Match '<script src="/help-markdown.js" defer>'
        $doc = Invoke-RestMethod "$base/help/document?doc=tools%2Fdiscovery"
        $doc.markdown | Should -Match 'Npcap'
        $doc.documents | Should -Contain 'web-ui'
        foreach ($route in 'help.html', 'HELP.HTML', 'help/document') {
            foreach ($name in 'skill', '..%2FNetwork-Tools.psd1', 'tools%2F..%2Fweb-ui', 'tools%5Cdiscovery', '%252e%252e%252fweb-ui') {
                (Invoke-WebRequest "$base/${route}?doc=$name" -SkipHttpErrorCheck).StatusCode | Should -Be 404
            }
        }
        (Invoke-WebRequest "$base/help/docs/tools/discovery.md" -SkipHttpErrorCheck).StatusCode | Should -Be 404
        (Invoke-WebRequest "$base/help/catalog" -Method Post -SkipHttpErrorCheck).StatusCode | Should -Be 405
        (Invoke-WebRequest "$base/help.js").StatusCode | Should -Be 200
    }

    It 'opens and searches Help, builds commands and copies form values' {
        $output = $catalogJson | & node (Join-Path $PSScriptRoot 'help-fixture.cjs') 2>&1
        if ($LASTEXITCODE -ne 0) { throw ($output -join [Environment]::NewLine) }
        $ui = $output | ConvertFrom-Json
        $literal = & {
            function Get-TlsCertificate ($LiteralPath) { $LiteralPath }
            & ([scriptblock]::Create($ui.quoted))
        }
        $literal | Should -BeExactly $ui.pathValue
        $bound = & {
            function Test-TcpPort ([int[]]$Port, [switch]$Quiet) { @{ Port = $Port; Quiet = $Quiet.IsPresent } }
            & ([scriptblock]::Create($ui.arrayCommand))
        }
        $bound.Port -join ',' | Should -BeExactly '80,443'
        $bound.Quiet | Should -BeFalse
    }
}

Describe 'Web workspace scrolling' -Tag 'WebUi', 'WebLayout' {
    It 'passes a browser check when the browser folder cannot be removed' {
        $script = @'
const {EventEmitter} = require('node:events');
const fs = require('node:fs');
let folder;
const remove = fs.rmSync;
fs.rmSync = path => { folder = path; throw Error('EPERM'); };
require('node:child_process').spawn = (file,args) => {
    const browser = new EventEmitter();
    browser.stderr = Object.assign(new EventEmitter(),{setEncoding() { return this; },destroy() {}});
    browser.unref = () => {};
    fetch(args.at(-1) + '/result',{method:'POST',body:'{"passed":true}'}).catch(error => browser.emit('error',error));
    return browser;
};
process.env.NETWORK_TOOLS_TEST_BROWSER = 'browser';
require(process.argv[2]).runBrowserChecks('').then(() => remove(folder,{recursive:true}),error => {
    console.error(error);
    process.exitCode = 1;
});
'@
        $path = Join-Path $TestDrive 'locked-folder.cjs'
        Set-Content -LiteralPath $path -Value $script
        $output = @(& node $path (Join-Path $PSScriptRoot 'browser-checks.cjs') 2>&1)
        $LASTEXITCODE | Should -Be 0 -Because ($output -join [Environment]::NewLine)
        $output.Where({ $_ -is [Management.Automation.ErrorRecord] }) | Should -BeNullOrEmpty
        $output | Should -Match '^Could not remove .*EPERM'
    }

    It 'keeps sidebar actions in reach with a tall tool on desktop and phone' -Skip:(-not $env:NETWORK_TOOLS_TEST_BROWSER) {
        $output = & node (Join-Path $PSScriptRoot 'scroll-fixture.cjs') 2>&1
        if ($LASTEXITCODE -ne 0) { throw ($output -join [Environment]::NewLine) }
    }

    It 'lays out standalone and in-panel documentation on desktop and phone' -Skip:(-not $env:NETWORK_TOOLS_TEST_BROWSER) {
        $output = & node (Join-Path $PSScriptRoot 'help-layout-fixture.cjs') 2>&1
        if ($LASTEXITCODE -ne 0) { throw ($output -join [Environment]::NewLine) }
    }
}
