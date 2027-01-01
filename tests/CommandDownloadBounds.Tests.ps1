$env:NETWORK_TOOLS_TEST_NO_ELEVATION = '1'

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../Network-Tools.psd1') -Force
    if (-not ('CommandDownloadFixtureHandler' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

public sealed class CommandDownloadFixtureHandler : HttpMessageHandler {
    public readonly Queue<HttpResponseMessage> Responses = new Queue<HttpResponseMessage>();
    public CancellationTokenSource CancelSource;
    public int CancelAtRequest;
    public int Requests;
    public bool AllCancelable = true;

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) {
        Requests++;
        AllCancelable &= token.CanBeCanceled;
        if (CancelSource != null && Requests == CancelAtRequest) {
            CancelSource.Cancel();
            if (token.IsCancellationRequested) return Task.FromCanceled<HttpResponseMessage>(token);
        }
        return Task.FromResult(Responses.Dequeue());
    }
}

public sealed class CommandDownloadEofStream : MemoryStream {
    private readonly CancellationTokenSource stop;
    public bool ReachedEnd { get; private set; }

    public CommandDownloadEofStream(byte[] body, CancellationTokenSource stop) : base(body) {
        this.stop = stop;
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken token) {
        token.ThrowIfCancellationRequested();
        int bytesRead = base.Read(buffer, offset, count);
        if (bytesRead == 0) {
            ReachedEnd = true;
            stop.Cancel();
        }
        // Complete the read even when cancellation arrives at EOF.
        return Task.FromResult(bytesRead);
    }
}

public sealed class CommandDownloadMibCatalog {
    public static CancellationTokenSource StopSource;
    public static string ParsedText;
    public static bool ArchiveBuilt;

    public string Add(string text) {
        ParsedText = text;
        StopSource.Cancel();
        return "TEST-MIB";
    }

    public static int BuildArchive(string input, string output, object seeds, CancellationToken token) {
        token.ThrowIfCancellationRequested();
        File.Copy(input, output);
        ArchiveBuilt = true;
        StopSource.Cancel();
        return 1;
    }
}

public static class CommandDownloadArchiveFiles {
    public static void CreateFolder(string path) { Directory.CreateDirectory(path); }
    public static string TemporaryPath(string path) { return path + "." + Guid.NewGuid().ToString("N") + ".tmp"; }
    public static void Publish(string temporary, string path) { File.Move(temporary, path, true); }
}
'@
    }
}

Describe 'DNS TXT provider download bounds' -Tag 'Dns' {
    It 'control: body-complete HTTP reads materialize an oversized decoded stream' {
        $handler = [CommandDownloadFixtureHandler]::new()
        $reply = [Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]::OK)
        $reply.Content = [Net.Http.StringContent]::new(('A' * 512KB))
        $handler.Responses.Enqueue($reply)
        $client = [Net.Http.HttpClient]::new($handler)
        try {
            $received = $client.GetAsync('https://example.invalid/catalog.json',
                [Net.Http.HttpCompletionOption]::ResponseContentRead).GetAwaiter().GetResult()
            try { $received.Content.ReadAsStringAsync().GetAwaiter().GetResult().Length | Should -Be 512KB }
            finally { $received.Dispose() }
        } finally { $client.Dispose() }
    }

    It 'rejects a decompressed catalog above 256 KiB before decoding it' {
        $compressed = [IO.MemoryStream]::new()
        $zip = [IO.Compression.GZipStream]::new($compressed, [IO.Compression.CompressionMode]::Compress, $true)
        $source = [Text.Encoding]::ASCII.GetBytes('A' * 512KB)
        $zip.Write($source, 0, $source.Length)
        $zip.Dispose()
        $compressed.Position = 0
        $expanded = [IO.Compression.GZipStream]::new($compressed, [IO.Compression.CompressionMode]::Decompress)
        $handler = [CommandDownloadFixtureHandler]::new()
        $reply = [Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]::OK)
        $reply.Content = [Net.Http.StreamContent]::new($expanded)
        $handler.Responses.Enqueue($reply)
        $client = [Net.Http.HttpClient]::new($handler)
        try {
            InModuleScope Network-Tools -Parameters @{ Client = $client } {
                param ($Client)
                { Invoke-DnsTxtProviderFetch -Uri 'https://example.invalid/catalog.json' -HttpClient $Client } |
                    Should -Throw '*exceeds 256 KiB*'
            }
            $handler.Requests | Should -Be 1
        } finally { $client.Dispose() }
    }

    It 'rejects redirects rather than following a catalog URL to HTTP' {
        $handler = [CommandDownloadFixtureHandler]::new()
        $reply = [Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]::Redirect)
        $reply.Headers.Location = [uri]'http://example.invalid/catalog.json'
        $handler.Responses.Enqueue($reply)
        $client = [Net.Http.HttpClient]::new($handler)
        try {
            InModuleScope Network-Tools -Parameters @{ Client = $client } {
                param ($Client)
                { Invoke-DnsTxtProviderFetch -Uri 'https://example.invalid/catalog.json' -HttpClient $Client } |
                    Should -Throw
            }
            $handler.Requests | Should -Be 1
        } finally { $client.Dispose() }
    }

    It 'returns a small catalog and passes a cancelable request token' {
        $handler = [CommandDownloadFixtureHandler]::new()
        $reply = [Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]::OK)
        $reply.Content = [Net.Http.StringContent]::new('{"schemaVersion":1}', [Text.Encoding]::UTF8)
        $handler.Responses.Enqueue($reply)
        $client = [Net.Http.HttpClient]::new($handler)
        $stop = [Threading.CancellationTokenSource]::new()
        try {
            $result = InModuleScope Network-Tools -Parameters @{ Client = $client; Token = $stop.Token } {
                param ($Client, $Token)
                Invoke-DnsTxtProviderFetch -Uri 'https://example.invalid/catalog.json' -HttpClient $Client -StopToken $Token
            }
            $result | Should -Be '{"schemaVersion":1}'
            $handler.AllCancelable | Should -BeTrue
        } finally { $stop.Dispose(); $client.Dispose() }
    }

    It 'uses the bounded client when no caller stop token is supplied' {
        $handler = [CommandDownloadFixtureHandler]::new()
        $reply = [Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]::OK)
        $reply.Content = [Net.Http.StringContent]::new('{}')
        $handler.Responses.Enqueue($reply)
        $client = [Net.Http.HttpClient]::new($handler)
        try {
            InModuleScope Network-Tools -Parameters @{ Client = $client } {
                param ($Client)
                Invoke-DnsTxtProviderFetch -Uri 'https://example.invalid/catalog.json' -HttpClient $Client
            } | Should -Be '{}'
            $handler.AllCancelable | Should -BeTrue
        } finally { $client.Dispose() }
    }
}

Describe 'SNMP MIB update download bounds' -Tag 'Snmp' {
    It 'passes the stop token to the IANA index request' {
        $handler = [CommandDownloadFixtureHandler]::new()
        $reply = [Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]::OK)
        $reply.Content = [Net.Http.StringContent]::new('<file type="mib">a</file>')
        $handler.Responses.Enqueue($reply)
        $client = [Net.Http.HttpClient]::new($handler)
        $stop = [Threading.CancellationTokenSource]::new()
        $handler.CancelSource = $stop
        $handler.CancelAtRequest = 1
        try {
            InModuleScope Network-Tools -Parameters @{ Client = $client; Directory = $TestDrive; Token = $stop.Token } {
                param ($Client, $Directory, $Token)
                Mock Get-SnmpMibDirectory { $Directory }
                Mock Assert-NetworkToolsUserFolder {}
                $failure = try { Update-SnmpMib -HttpClient $Client -StopToken $Token -InformationAction Ignore; $null }
                    catch { $_.Exception }
                $failure.GetBaseException() | Should -BeOfType ([OperationCanceledException])
            }
            $handler.Requests | Should -Be 1
            $handler.AllCancelable | Should -BeTrue
        } finally { $stop.Dispose(); $client.Dispose() }
    }

    It 'rejects an IANA index with more than 500 files after one request' {
        $handler = [CommandDownloadFixtureHandler]::new()
        $reply = [Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]::OK)
        $reply.Content = [Net.Http.StringContent]::new(('<file type="mib">a</file>' * 501))
        $handler.Responses.Enqueue($reply)
        $client = [Net.Http.HttpClient]::new($handler)
        try {
            InModuleScope Network-Tools -Parameters @{ Client = $client; Directory = $TestDrive } {
                param ($Client, $Directory)
                Mock Get-SnmpMibDirectory { $Directory }
                Mock Assert-NetworkToolsUserFolder {}
                Mock Save-SnmpMib {}
                { Update-SnmpMib -HttpClient $Client -InformationAction Ignore } | Should -Throw '*too many MIB modules*'
                Should -Invoke Save-SnmpMib -Times 0
            }
            $handler.Requests | Should -Be 1
        } finally { $client.Dispose() }
    }

    It 'stops an update at the cumulative download budget without saving later modules' {
        $handler = [CommandDownloadFixtureHandler]::new()
        $index = [Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]::OK)
        $index.Content = [Net.Http.StringContent]::new(('<file type="mib">a</file>' * 33))
        $handler.Responses.Enqueue($index)
        $body = [byte[]]::new(2MB)
        for ($i = 0; $i -lt 33; $i++) {
            $reply = [Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]::OK)
            $reply.Content = [Net.Http.ByteArrayContent]::new($body)
            $handler.Responses.Enqueue($reply)
        }
        $client = [Net.Http.HttpClient]::new($handler)
        try {
            InModuleScope Network-Tools -Parameters @{ Client = $client; Directory = $TestDrive } {
                param ($Client, $Directory)
                Mock Get-SnmpMibDirectory { $Directory }
                Mock Assert-NetworkToolsUserFolder {}
                Mock Save-SnmpMib {}
                { Update-SnmpMib -HttpClient $Client -InformationAction Ignore } |
                    Should -Throw '*download budget was exceeded*'
                Should -Invoke Save-SnmpMib -Times 31
            }
            $handler.Requests | Should -Be 33
        } finally { $client.Dispose() }
    }

    It 'stops after one oversized module response instead of repeating downloads' {
        $handler = [CommandDownloadFixtureHandler]::new()
        foreach ($body in @('<file type="mib">a</file>', $null)) {
            $reply = [Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]::OK)
            $reply.Content = if ($null -eq $body) {
                [Net.Http.ByteArrayContent]::new([byte[]]::new(2MB + 1))
            } else { [Net.Http.StringContent]::new($body) }
            $handler.Responses.Enqueue($reply)
        }
        $client = [Net.Http.HttpClient]::new($handler)
        try {
            InModuleScope Network-Tools -Parameters @{ Client = $client; Directory = $TestDrive } {
                param ($Client, $Directory)
                Mock Get-SnmpMibDirectory { $Directory }
                Mock Assert-NetworkToolsUserFolder {}
                Mock Save-SnmpMib {}
                { Update-SnmpMib -HttpClient $Client -InformationAction Ignore } | Should -Throw '*exceeded 2 MiB*'
                Should -Invoke Save-SnmpMib -Times 0
            }
            $handler.Requests | Should -Be 2
        } finally { $client.Dispose() }
    }

    It 'passes the stop token to a MIB request and does not save after cancellation' {
        $handler = [CommandDownloadFixtureHandler]::new()
        foreach ($body in '<file type="mib">a</file>', 'MIB body') {
            $reply = [Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]::OK)
            $reply.Content = [Net.Http.StringContent]::new($body)
            $handler.Responses.Enqueue($reply)
        }
        $client = [Net.Http.HttpClient]::new($handler)
        $stop = [Threading.CancellationTokenSource]::new()
        $handler.CancelSource = $stop
        $handler.CancelAtRequest = 2
        try {
            InModuleScope Network-Tools -Parameters @{ Client = $client; Directory = $TestDrive; Token = $stop.Token } {
                param ($Client, $Directory, $Token)
                Mock Get-SnmpMibDirectory { $Directory }
                Mock Assert-NetworkToolsUserFolder {}
                Mock Save-SnmpMib {}
                $failure = try { Update-SnmpMib -HttpClient $Client -StopToken $Token -InformationAction Ignore; $null }
                    catch { $_.Exception }
                $failure.GetBaseException() | Should -BeOfType ([OperationCanceledException])
                Should -Invoke Save-SnmpMib -Times 0
            }
            $handler.Requests | Should -Be 2
            $handler.AllCancelable | Should -BeTrue
        } finally { $stop.Dispose(); $client.Dispose() }
    }

    It 'honors pipeline cancellation before the first HTTP request' {
        $handler = [CommandDownloadFixtureHandler]::new()
        $client = [Net.Http.HttpClient]::new($handler)
        $stop = [Threading.CancellationTokenSource]::new()
        $stop.Cancel()
        try {
            InModuleScope Network-Tools -Parameters @{ Client = $client; Directory = $TestDrive; Token = $stop.Token } {
                param ($Client, $Directory, $Token)
                Mock Get-SnmpMibDirectory { $Directory }
                Mock Assert-NetworkToolsUserFolder {}
                Mock Get-NetworkToolsPipelineStopToken { $Token }
                $failure = try { Update-SnmpMib -HttpClient $Client -InformationAction Ignore; $null }
                    catch { $_.Exception }
                $failure.GetBaseException() | Should -BeOfType ([OperationCanceledException])
            }
            $handler.Requests | Should -Be 0
        } finally { $stop.Dispose(); $client.Dispose() }
    }
}

Describe 'SNMP MIB cancellation before saving' -Tag 'Snmp', 'StopBeforeSave' {
    It 'does not save a complete MIB response when cancellation arrives at EOF' {
        $handler = [CommandDownloadFixtureHandler]::new()
        $index = [Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]::OK)
        $index.Content = [Net.Http.StringContent]::new('<file type="mib">test-mib</file>')
        $handler.Responses.Enqueue($index)
        $client = [Net.Http.HttpClient]::new($handler)
        $stop = [Threading.CancellationTokenSource]::new()
        try {
            $mib = 'TEST-MIB DEFINITIONS ::= BEGIN testRoot OBJECT IDENTIFIER ::= { enterprises 99999 } END'
            $stream = [CommandDownloadEofStream]::new([Text.Encoding]::UTF8.GetBytes($mib), $stop)
            $reply = [Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]::OK)
            $reply.Content = [Net.Http.StreamContent]::new($stream)
            $handler.Responses.Enqueue($reply)
            InModuleScope Network-Tools -Parameters @{ Client = $client; Directory = $TestDrive; Token = $stop.Token; Stream = $stream } {
                param ($Client, $Directory, $Token, $Stream)
                Mock Get-SnmpMibDirectory { $Directory }
                Mock Assert-NetworkToolsUserFolder {}
                Mock Save-SnmpMib {}
                $failure = try { Update-SnmpMib -HttpClient $Client -StopToken $Token -InformationAction Ignore; $null }
                    catch { $_.Exception.GetBaseException() }
                $Stream.ReachedEnd | Should -BeTrue
                Should -Invoke Save-SnmpMib -Times 0 -Exactly
                $failure | Should -BeOfType ([OperationCanceledException])
            }
            $handler.Requests | Should -Be 2
        } finally { $stop.Dispose(); $client.Dispose() }
    }

    It 'does not write a registry file when cancellation arrives in the MIB parse path' {
        $stop = [Threading.CancellationTokenSource]::new()
        [CommandDownloadMibCatalog]::StopSource = $stop
        [CommandDownloadMibCatalog]::ParsedText = $null
        try {
            InModuleScope Network-Tools -Parameters @{ Directory = $TestDrive; Stop = $stop } {
                param ($Directory, $Stop)
                Mock Get-SnmpMibCatalogType { [CommandDownloadMibCatalog] }
                Mock Get-SnmpMibDirectory { $Directory }
                Mock Save-NetworkToolsUserFile {}
                $mib = 'TEST-MIB DEFINITIONS ::= BEGIN testRoot OBJECT IDENTIFIER ::= { enterprises 99999 } END'
                $arguments = @{ Registry = $true; Text = $mib }
                # Older production must reach the same parse and save path without the new parameter.
                if ((Get-Command Save-SnmpMib).Parameters.ContainsKey('StopToken')) { $arguments.StopToken = $Stop.Token }
                $failure = try { $null = Save-SnmpMib @arguments; $null }
                    catch { $_.Exception.GetBaseException() }
                [CommandDownloadMibCatalog]::ParsedText | Should -BeExactly $mib
                $Stop.IsCancellationRequested | Should -BeTrue
                Should -Invoke Save-NetworkToolsUserFile -Times 0 -Exactly
                $failure | Should -BeOfType ([OperationCanceledException])
            }
        } finally {
            [CommandDownloadMibCatalog]::StopSource = $null
            $stop.Dispose()
        }
    }

    It 'does not save or report success when a web MIB import is cancelled during parse' {
        $stop = [Threading.CancellationTokenSource]::new()
        [CommandDownloadMibCatalog]::StopSource = $stop
        [CommandDownloadMibCatalog]::ParsedText = $null
        try {
            InModuleScope Network-Tools -Parameters @{ Directory = $TestDrive; Stop = $stop } {
                param ($Directory, $Stop)
                Mock New-SnmpSession { @{} }
                Mock Close-SnmpSession {}
                Mock Get-SnmpMibCatalogType { [CommandDownloadMibCatalog] }
                Mock Get-SnmpMibDirectory { $Directory }
                Mock Get-SnmpBrowserLabels { @{} }
                Mock Save-NetworkToolsUserFile {}
                $fixture = @{}
                $makeState = (Get-Command New-SnmpBrowserState).ScriptBlock
                function New-SnmpBrowserState {
                    $fixture.State = & $makeState @args
                    $fixture.State
                }
                $actions = [Collections.Concurrent.ConcurrentQueue[object]]::new()
                $mib = 'TEST-MIB DEFINITIONS ::= BEGIN testRoot OBJECT IDENTIFIER ::= { enterprises 99999 } END'
                $actions.Enqueue(@{ kind = 'import'; text = $mib })

                $frames = @(Invoke-SnmpBrowser 127.0.0.1 -BrowserActions $actions -StopToken $Stop.Token)

                $actions.Count | Should -Be 0
                [CommandDownloadMibCatalog]::ParsedText | Should -BeExactly $mib
                $Stop.IsCancellationRequested | Should -BeTrue
                Should -Invoke Save-NetworkToolsUserFile -Times 0 -Exactly
                Should -Invoke Get-SnmpBrowserLabels -Times 1 -Exactly
                $fixture.State.Message | Should -BeExactly ''
                $frames.Count | Should -Be 0
            }
        } finally {
            [CommandDownloadMibCatalog]::StopSource = $null
            $stop.Dispose()
        }
    }

    It 'imports a MIB when browser state has no stop token' {
        $stop = [Threading.CancellationTokenSource]::new()
        [CommandDownloadMibCatalog]::StopSource = $stop
        try {
            InModuleScope Network-Tools -Parameters @{ Directory = $TestDrive } {
                param ($Directory)
                Mock Get-SnmpMibCatalogType { [CommandDownloadMibCatalog] }
                Mock Get-SnmpMibDirectory { $Directory }
                Mock Get-SnmpBrowserLabels { @{} }
                Mock Save-NetworkToolsUserFile {}
                $state = New-SnmpBrowserState $null @{}
                $mib = 'TEST-MIB DEFINITIONS ::= BEGIN testRoot OBJECT IDENTIFIER ::= { enterprises 99999 } END'
                Invoke-SnmpBrowserAction $state @{ kind = 'import'; text = $mib }
                Should -Invoke Save-NetworkToolsUserFile -Times 1 -Exactly
                $state.Message | Should -BeExactly 'Loaded TEST-MIB.'
            }
        } finally {
            [CommandDownloadMibCatalog]::StopSource = $null
            $stop.Dispose()
        }
    }

    It 'preserves the original vendor archive when cancellation arrives after the build' {
        $directory = Join-Path $TestDrive 'vendor-archive'
        $archive = Join-Path $directory 'librenms.zip'
        $userMib = Join-Path $directory 'user.mib'
        [void][IO.Directory]::CreateDirectory($directory)
        [IO.File]::WriteAllText($archive, 'original vendor archive')
        [IO.File]::WriteAllText($userMib, 'user module')

        $handler = [CommandDownloadFixtureHandler]::new()
        $reply = [Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]::OK)
        $reply.Content = [Net.Http.StringContent]::new('new vendor archive')
        $handler.Responses.Enqueue($reply)
        $client = [Net.Http.HttpClient]::new($handler)
        $stop = [Threading.CancellationTokenSource]::new()
        [CommandDownloadMibCatalog]::StopSource = $stop
        [CommandDownloadMibCatalog]::ArchiveBuilt = $false
        try {
            $failure = InModuleScope Network-Tools -Parameters @{ OfflineClient = $client; Directory = $directory; Token = $stop.Token } {
                param ($OfflineClient, $Directory, $Token)
                function Get-SnmpMibDirectory { $Directory }
                function Assert-NetworkToolsUserFolder([string]$Path) {}
                function Get-NetworkToolsUserFiles { [CommandDownloadArchiveFiles] }
                function Get-SnmpMibCatalogType { [CommandDownloadMibCatalog] }
                function Get-SnmpBrowserLabels([IO.FileInfo[]]$Files, [switch]$SkipVendors) { @{} }

                # Substitute the client construction in both revisions so the old save path is offline too.
                $source = (Get-Command Save-SnmpVendorMibs).ScriptBlock.ToString()
                $constructor = '$client = [Net.Http.HttpClient]::new()'
                if ([regex]::Matches($source, [regex]::Escape($constructor)).Count -ne 1) {
                    throw 'Could not substitute the vendor download fixture client.'
                }
                $save = [scriptblock]::Create($source.Replace($constructor, '$client = $OfflineClient'))
                try { $null = & $save -StopToken $Token }
                catch { $_.Exception.GetBaseException() }
            }
            $handler.Requests | Should -Be 1
            [CommandDownloadMibCatalog]::ArchiveBuilt | Should -BeTrue
            $stop.IsCancellationRequested | Should -BeTrue
            [IO.File]::ReadAllText($archive) | Should -BeExactly 'original vendor archive'
            [IO.File]::ReadAllText($userMib) | Should -BeExactly 'user module'
            @(Get-ChildItem -LiteralPath $directory -Force).Count | Should -Be 2
            $failure | Should -BeOfType ([OperationCanceledException])
        } finally {
            [CommandDownloadMibCatalog]::StopSource = $null
            $stop.Dispose()
            $client.Dispose()
        }
    }
}
