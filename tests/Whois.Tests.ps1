$env:NETWORK_TOOLS_TEST_NO_ELEVATION = '1'

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../Network-Tools.psd1') -Force
    if (!('WhoisLoopback' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

public sealed class WhoisLoopback : IDisposable
{
    private readonly TcpListener listener;
    private readonly CancellationTokenSource stop = new CancellationTokenSource();
    private readonly Task worker;
    private TcpClient client;
    public int Port { get; }
    public string Request { get; private set; }

    public WhoisLoopback(string reply, bool http, int status, string header, bool stall)
    {
        listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        Port = ((IPEndPoint)listener.LocalEndpoint).Port;
        worker = Run(reply, http, status, header, stall);
    }

    private async Task Run(string reply, bool http, int status, string header, bool stall)
    {
        using (client = await listener.AcceptTcpClientAsync().ConfigureAwait(false))
        using (var stream = client.GetStream())
        {
            var request = new MemoryStream();
            var next = new byte[1];
            while (request.Length < 8192 &&
                await stream.ReadAsync(next, 0, 1, stop.Token).ConfigureAwait(false) != 0)
            {
                request.WriteByte(next[0]);
                if (next[0] != 10) continue;
                Request = Encoding.ASCII.GetString(request.ToArray());
                if (!http || Request.EndsWith("\r\n\r\n", StringComparison.Ordinal)) break;
            }
            if (stall)
            {
                await Task.Delay(Timeout.Infinite, stop.Token).ConfigureAwait(false);
                return;
            }
            byte[] body = Encoding.UTF8.GetBytes(reply);
            if (http)
            {
                var head = Encoding.ASCII.GetBytes("HTTP/1.1 " + status + " Fixture\r\nContent-Type: application/rdap+json\r\n" +
                    "Connection: close\r\nContent-Length: " + body.Length + "\r\n" + header + "\r\n");
                await stream.WriteAsync(head, 0, head.Length).ConfigureAwait(false);
            }
            await stream.WriteAsync(body, 0, body.Length).ConfigureAwait(false);
        }
    }

    public void Dispose()
    {
        stop.Cancel();
        listener.Stop();
        if (client != null) client.Dispose();
        try { worker.GetAwaiter().GetResult(); }
        catch (OperationCanceledException) { }
        catch (IOException) { }
        catch (SocketException) { }
        catch (ObjectDisposedException) { }
        stop.Dispose();
    }
}
'@
    }
}

Describe 'WHOIS and RDAP registration lookups' -Tag Whois {
    It 'returns a domain summary from an RDAP response and normalizes an IDN' {
        $json = @'
{"rdapConformance":["rdap_level_0"],"objectClassName":"domain","handle":"D1","ldhName":"xn--bcher-kva.example","unicodeName":"bücher.example","status":["active"],"nameservers":[{"ldhName":"ns1.example.net"}],"secureDNS":{"delegationSigned":false},"events":[{"eventAction":"registration","eventDate":"2001-01-01T00:00:00Z"},{"eventAction":"last changed","eventDate":"2020-01-02T00:00:00Z"},{"eventAction":"expiration","eventDate":"2030-01-01T00:00:00Z"}],"entities":[{"objectClassName":"entity","roles":["registrar"],"vcardArray":["vcard",[["fn",{},"text","Example Registrar"]]],"entities":[{"roles":["abuse"],"vcardArray":["vcard",[["email",{},"text","abuse@example.net"]]]}]}]}
'@
        $server = [WhoisLoopback]::new($json, $true, 200, '', $false)
        try {
            $result = Invoke-WhoisQuery 'bücher.example.' -Server "http://localhost:$($server.Port)/rdap"
            $server.Request | Should -Match '^GET /rdap/domain/xn--bcher-kva\.example HTTP/'
            $server.Request | Should -Match "(?im)^Host: localhost:$($server.Port)"
            $result.PSTypeNames[0] | Should -Be 'NetworkTools.WhoisResult'
            $result.Registrar | Should -Be 'Example Registrar'
            $result.Name | Should -Be 'bücher.example'
            $result.NameServers | Should -Contain 'ns1.example.net'
            $result.Created | Should -Match '^2001-01-01'
            $result.Updated | Should -Match '^2020-01-02'
            $result.Expires | Should -Match '^2030-01-01'
            $result.Dnssec | Should -Be 'Unsigned'
            $result.AbuseContact | Should -Contain 'abuse@example.net'
            $result.Raw | Should -BeExactly $json
        } finally { $server.Dispose() }
    }

    It 'uses RFC 9082 paths and parses <Kind> registration data' -ForEach @(
        @{ Target = '192.0.2.19/24'; Path = 'ip/192.0.2.0/24'; Kind = 'Prefix'; Class = 'ip network'; Detail = '"startAddress":"192.0.2.0","endAddress":"192.0.2.255","country":"US","cidr0_cidrs":[{"v4prefix":"192.0.2.0","length":24}]'; Range = '192.0.2.0 - 192.0.2.255' }
        @{ Target = '2001:db8::1'; Path = 'ip/2001:db8::1'; Kind = 'IP'; Class = 'ip network'; Detail = '"startAddress":"2001:db8::","endAddress":"2001:db8::ffff"'; Range = '2001:db8:: - 2001:db8::ffff' }
        @{ Target = '13335'; Path = 'autnum/13335'; Kind = 'ASN'; Class = 'autnum'; Detail = '"startAutnum":13335,"endAutnum":13335'; Range = 'AS13335 - AS13335' }
    ) {
        $json = '{"objectClassName":"' + $Class + '","handle":"HANDLE","name":"Example","entities":[{"roles":["registrant"],"vcardArray":["vcard",[["org",{},"text","Example Org"]]]}],' + $Detail + '}'
        $server = [WhoisLoopback]::new($json, $true, 200, '', $false)
        try {
            $result = Invoke-WhoisQuery $Target -Protocol Rdap -Server 'http://127.0.0.1' -Port $server.Port
            $server.Request | Should -Match ("^GET /" + [regex]::Escape($Path) + " HTTP/")
            $result.TargetType | Should -Be $Kind
            $result.Handle | Should -Be 'HANDLE'
            $result.Range | Should -Be $Range
            $result.Organization | Should -Be 'Example Org'
        } finally { $server.Dispose() }
    }

    It 'sends an RFC 3912 CRLF query and escapes controls in summary and raw output' {
        $reply = "Domain Name: EXAMPLE.COM`r`nRegistrar: Example`e[31m`r`nName Server: NS1.EXAMPLE.COM`r`nDomain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited`r`n"
        $server = [WhoisLoopback]::new($reply, $false, 0, '', $false)
        try {
            $result = Invoke-WhoisQuery EXAMPLE.COM -Server "127.0.0.1:$($server.Port)"
            $server.Request | Should -BeExactly "example.com`r`n"
            $result.Registrar | Should -BeExactly 'Example\u001b[31m'
            $result.NameServers | Should -Contain 'NS1.EXAMPLE.COM'
            $result.Status | Should -Contain 'clientTransferProhibited'
            $result.Raw | Should -Not -Match ([string][char]27)
        } finally { $server.Dispose() }
        $server = [WhoisLoopback]::new($reply, $false, 0, '', $false)
        try {
            Invoke-WhoisQuery example.com -Protocol Whois -Server 127.0.0.1 -Port $server.Port -Raw |
                Should -BeExactly ($reply.Replace([string][char]27, '\u001b'))
        } finally { $server.Dispose() }
    }

    It 'returns an RDAP HTTP <Status> reply as not found with <BodyKind>' -ForEach @(
        @{ Status = 404; BodyKind = 'a matching error code'; Body = '{"errorCode":404,"title":"Not Found"}' }
        @{ Status = 404; BodyKind = 'conformance alone'; Body = '{"rdapConformance":["rdap_level_0"],"title":"Not Found"}' }
        @{ Status = 410; BodyKind = 'conformance alone'; Body = '{"rdapConformance":["rdap_level_0"],"title":"Gone"}' }
    ) {
        $server = [WhoisLoopback]::new($Body, $true, $Status, '', $false)
        try {
            (Invoke-WhoisQuery missing.example -Server "http://127.0.0.1:$($server.Port)").LookupStatus | Should -Be 'NotFound'
        } finally { $server.Dispose() }
    }

    It 'rejects RDAP error JSON with <BodyKind>' -ForEach @(
        @{ BodyKind = 'a mismatched error code'; Body = '{"rdapConformance":["rdap_level_0"],"errorCode":410}' }
        @{ BodyKind = 'no RDAP fields'; Body = '{"title":"Not Found"}' }
        @{ BodyKind = 'an empty conformance list'; Body = '{"rdapConformance":[],"title":"Not Found"}' }
    ) {
        $server = [WhoisLoopback]::new($Body, $true, 404, '', $false)
        try {
            { Invoke-WhoisQuery missing.example -Server "http://127.0.0.1:$($server.Port)" } |
                Should -Throw '*non-RDAP error response*'
        } finally { $server.Dispose() }
    }

    It 'blocks an automatically followed RDAP redirect to a nonstandard port' {
        $server = [WhoisLoopback]::new('', $true, 302, "Location: http://127.0.0.1:12345/private`r`n", $false)
        try {
            { Invoke-WhoisQuery example.com -Server "http://127.0.0.1:$($server.Port)" } | Should -Throw '*standard HTTP or HTTPS port*'
        } finally { $server.Dispose() }
    }

    It 'stops an RDAP redirect loop before requesting the same URL again' {
        InModuleScope Network-Tools {
            Mock Invoke-WhoisNetworkHop {
                $location = if ($Uri.Host -eq 'a.example') { 'https://b.example/domain/example.com' }
                            else { 'https://a.example/domain/example.com' }
                @{ Status = 302; Location = [uri]$location }
            }
            { Invoke-RdapRegistrationLookup (ConvertTo-WhoisTarget example.com) 'https://a.example/' -TimeoutSeconds 1 -StopToken ([Threading.CancellationToken]::None) } |
                Should -Throw '*redirect or referral loop*'
            Should -Invoke Invoke-WhoisNetworkHop -Times 2 -Exactly -ParameterFilter { $PublicOnly }
        }
    }

    It 'keeps the registry result when a registrar referral redirects back to it' {
        InModuleScope Network-Tools {
            Mock Get-WhoisBootstrap { [uri]'https://registry.example/' }
            Mock Invoke-WhoisNetworkHop {
                if ($Uri.Host -eq 'registry.example') {
                    return @{ Status = 200; Body = '{"objectClassName":"domain","ldhName":"example.com","links":[{"rel":"related","type":"application/rdap+json","href":"https://registrar.example/domain/example.com"}]}' }
                }
                @{ Status = 302; Location = [uri]'https://registry.example/domain/example.com' }
            }
            Mock Invoke-ClassicRegistrationLookup { throw 'The RDAP registry result should prevent WHOIS fallback.' }

            $result = Invoke-WhoisQuery example.com
            $result.Protocol | Should -Be 'Rdap'
            $result.Name | Should -Be 'example.com'
            $result.ReferralChain | Should -Be @('https://registry.example/domain/example.com', 'https://registrar.example/domain/example.com')
            $result.Notices | Should -Match 'redirect or referral loop'
            Should -Invoke Invoke-ClassicRegistrationLookup -Exactly -Times 0
        }
    }

    It 'blocks a private WHOIS referral while keeping the original registration' {
        $server = [WhoisLoopback]::new("Domain Name: example.com`r`nRegistrar WHOIS Server: 127.0.0.1`r`n", $false, 0, '', $false)
        try {
            $result = Invoke-WhoisQuery example.com -Server 127.0.0.1 -Port $server.Port
            $result.Name | Should -Be 'example.com'
            $result.ReferralChain.Count | Should -Be 2
            ($result.Notices -join ' ') | Should -Match 'no allowed public address'
        } finally { $server.Dispose() }
    }

    It 'limits bodies over one MiB for <Protocol>' -ForEach @(
        @{ Protocol = 'Whois'; Http = $false }; @{ Protocol = 'Rdap'; Http = $true }
    ) {
        $server = [WhoisLoopback]::new(('x' * (1MB + 1)), $Http, 200, '', $false)
        try {
            $endpoint = if ($Http) { 'http://127.0.0.1' } else { '127.0.0.1' }
            { Invoke-WhoisQuery example.com -Protocol $Protocol -Server $endpoint -Port $server.Port } | Should -Throw '*exceeds 1 MiB*'
        } finally { $server.Dispose() }
    }

    It 'enforces a read timeout on a silent WHOIS server' {
        $server = [WhoisLoopback]::new('', $false, 0, '', $true)
        try {
            { Invoke-WhoisQuery example.com -Server 127.0.0.1 -Port $server.Port -TimeoutSeconds 1 } | Should -Throw '*within 1 second*'
        } finally { $server.Dispose() }
    }

    It 'honors cancellation while waiting for the reply' {
        $server = [WhoisLoopback]::new('', $true, 200, '', $true)
        $cancel = [Threading.CancellationTokenSource]::new()
        try {
            $cancel.CancelAfter(300)
            $watch = [Diagnostics.Stopwatch]::StartNew()
            Invoke-WhoisQuery example.com -Server "http://127.0.0.1:$($server.Port)" -TimeoutSeconds 15 -StopToken $cancel.Token |
                Should -BeNullOrEmpty
            $watch.Elapsed.TotalSeconds | Should -BeLessThan 5
        } finally { $cancel.Dispose(); $server.Dispose() }
    }

    It 'uses only HTTPS URLs when a matching bootstrap service also lists HTTP' {
        InModuleScope Network-Tools {
            $catalog = ConvertFrom-WhoisJson '{"services":[[["2001:db8::/34"],["https://rir1.example/"]],[["2001:db8:1000::/36"],["http://rir2.example/","https://rir2.example/"]]]}'
            $target = ConvertTo-WhoisTarget '2001:db8:1000::/48'
            $urls = @(Find-WhoisBootstrapService $target $catalog)
            $urls.Count | Should -Be 1
            $urls[0].AbsoluteUri | Should -Be 'https://rir2.example/'
            $httpOnly = ConvertFrom-WhoisJson '{"services":[[["example"],["http://registry.example/"]]]}'
            (Find-WhoisBootstrapService (ConvertTo-WhoisTarget 'test.example') $httpOnly).AbsoluteUri |
                Should -Be 'http://registry.example/'
        }
    }

    It 'uses the user-cache bootstrap with updates disabled, including ASN ranges' {
        InModuleScope Network-Tools -Parameters @{ Cache = $TestDrive } {
            param ($Cache)
            Mock Invoke-WhoisNetworkHop { throw 'Network calls are disabled by this test.' }
            $oldCache = $env:NETWORK_TOOLS_CACHE_DIR
            $oldFlag = $env:NETWORK_TOOLS_NO_AUTO_UPDATE
            try {
                $env:NETWORK_TOOLS_CACHE_DIR = $Cache
                $env:NETWORK_TOOLS_NO_AUTO_UPDATE = '1'
                [IO.File]::WriteAllText((Join-Path $Cache 'rdap-asn.json'), '{"services":[[["13300-13400"],["https://rir.example/"]]]}')
                $resolved = Get-WhoisBootstrap (ConvertTo-WhoisTarget 'AS13335') 1 ([Threading.CancellationToken]::None)
                $resolved.AbsoluteUri | Should -Be 'https://rir.example/'
                Should -Invoke Invoke-WhoisNetworkHop -Times 0 -Exactly
            } finally {
                $env:NETWORK_TOOLS_CACHE_DIR = $oldCache
                $env:NETWORK_TOOLS_NO_AUTO_UPDATE = $oldFlag
            }
        }
    }

    It 'handles an empty bootstrap cache in <Protocol> with <Case>' -ForEach @(
        @{ Protocol = 'Rdap'; Case = 'the HTTPS runtime requirement'; Refresh = $true; RuntimeFailure = $true }
        @{ Protocol = 'Auto'; Case = 'the HTTPS runtime requirement'; Refresh = $true; RuntimeFailure = $true }
        @{ Protocol = 'Rdap'; Case = 'an ordinary refresh failure'; Refresh = $true; RuntimeFailure = $false }
        @{ Protocol = 'Auto'; Case = 'an ordinary refresh failure'; Refresh = $true; RuntimeFailure = $false }
        @{ Protocol = 'Rdap'; Case = 'updates disabled'; Refresh = $false; RuntimeFailure = $true }
        @{ Protocol = 'Auto'; Case = 'updates disabled'; Refresh = $false; RuntimeFailure = $true }
    ) {
        InModuleScope Network-Tools -Parameters @{
            Cache = $TestDrive; Protocol = $Protocol; Refresh = $Refresh; RuntimeFailure = $RuntimeFailure
        } {
            param ($Cache, $Protocol, $Refresh, $RuntimeFailure)
            $oldCache = $env:NETWORK_TOOLS_CACHE_DIR
            $oldFlag = $env:NETWORK_TOOLS_NO_AUTO_UPDATE
            $runtimeRequirement = 'HTTPS RDAP requires a runtime that can disable certificate issuer downloads.'
            Mock Invoke-WhoisNetworkHop {
                if ($Uri -and $Uri.AbsoluteUri -eq 'https://data.iana.org/rdap/dns.json') {
                    if ($RuntimeFailure) { throw $runtimeRequirement }
                    throw 'Synthetic bootstrap timeout.'
                }
                if ($HostName -eq 'whois.iana.org') { return 'No match for EXAMPLE' }
                throw 'Unexpected lookup.'
            }
            try {
                $env:NETWORK_TOOLS_CACHE_DIR = $Cache
                $env:NETWORK_TOOLS_NO_AUTO_UPDATE = if ($Refresh) { '0' } else { '1' }
                $expected = if ($Refresh -and $RuntimeFailure) { $runtimeRequirement }
                            else { 'No IANA RDAP service was available for this target.' }
                if ($Protocol -eq 'Rdap') {
                    { Invoke-WhoisQuery test.example -Protocol Rdap } | Should -Throw -ExpectedMessage $expected
                    Should -Invoke Invoke-WhoisNetworkHop -Exactly -Times 0 -ParameterFilter { $HostName }
                } else {
                    $result = Invoke-WhoisQuery test.example -Protocol Auto
                    $result.Protocol | Should -Be 'Whois'
                    $result.LookupStatus | Should -Be 'NotFound'
                    $result.Notices | Should -BeExactly $expected
                    Should -Invoke Invoke-WhoisNetworkHop -Exactly -Times 1 -ParameterFilter { $HostName -eq 'whois.iana.org' }
                }
                Should -Invoke Invoke-WhoisNetworkHop -Exactly -Times ([int]$Refresh) -ParameterFilter {
                    $Uri.AbsoluteUri -eq 'https://data.iana.org/rdap/dns.json' -and $PublicOnly
                }
            } finally {
                $env:NETWORK_TOOLS_CACHE_DIR = $oldCache
                $env:NETWORK_TOOLS_NO_AUTO_UPDATE = $oldFlag
            }
        }
    }

    It 'uses the cached <Service> RDAP policy when an HTTPS refresh fails' -ForEach @(
        @{ Service = 'HTTPS and HTTP'; HasHttps = $true }
        @{ Service = 'HTTP only'; HasHttps = $false }
    ) {
        InModuleScope Network-Tools -Parameters @{ Cache = $TestDrive; HasHttps = $HasHttps } {
            param ($Cache, $HasHttps)
            $oldCache = $env:NETWORK_TOOLS_CACHE_DIR
            $oldFlag = $env:NETWORK_TOOLS_NO_AUTO_UPDATE
            $file = Join-Path $Cache 'rdap-dns.json'
            $cached = if ($HasHttps) { '{"services":[[["example"],["https://registry.example/","http://registry.example/"]]]}' }
                      else { '{"services":[[["example"],["http://registry.example/"]]]}' }
            [IO.File]::WriteAllText($file, $cached)
            [IO.File]::SetLastWriteTimeUtc($file, [datetime]::UtcNow.AddDays(-2))
            Mock Invoke-WhoisNetworkHop {
                if ($Uri.Scheme -eq 'https') { throw 'HTTPS RDAP requires a runtime that can disable certificate issuer downloads.' }
                if ($Uri.AbsoluteUri -eq 'http://registry.example/domain/test.example') {
                    return @{ Status = 200; Body = '{"objectClassName":"domain","ldhName":"test.example"}' }
                }
                throw 'Unexpected lookup.'
            }
            try {
                $env:NETWORK_TOOLS_CACHE_DIR = $Cache
                $env:NETWORK_TOOLS_NO_AUTO_UPDATE = '0'
                if ($HasHttps) {
                    { Invoke-WhoisQuery test.example -Protocol Rdap } |
                        Should -Throw '*HTTPS RDAP requires a runtime that can disable certificate issuer downloads*'
                    Should -Invoke Invoke-WhoisNetworkHop -Exactly -Times 0 -ParameterFilter { $Uri.Scheme -eq 'http' }
                } else {
                    $result = Invoke-WhoisQuery test.example -Protocol Rdap
                    $result.Protocol | Should -Be 'Rdap'
                    $result.Name | Should -Be 'test.example'
                    $result.Notices | Should -BeNullOrEmpty
                    Should -Invoke Invoke-WhoisNetworkHop -Exactly -Times 1 -ParameterFilter { $Uri.Scheme -eq 'http' }
                }
                [IO.File]::ReadAllText($file) | Should -BeExactly $cached
                Should -Invoke Invoke-WhoisNetworkHop -Exactly -Times 2
                Should -Invoke Invoke-WhoisNetworkHop -Exactly -Times 1 -ParameterFilter { $Uri.Host -eq 'data.iana.org' }
            } finally {
                $env:NETWORK_TOOLS_CACHE_DIR = $oldCache
                $env:NETWORK_TOOLS_NO_AUTO_UPDATE = $oldFlag
            }
        }
    }

    It 'keeps distinct RDAP failures in <Protocol> when <First> fails first' -ForEach @(
        @{ Protocol = 'Rdap'; First = 'HTTPS' }
        @{ Protocol = 'Auto'; First = 'HTTPS' }
        @{ Protocol = 'Rdap'; First = 'HTTP' }
        @{ Protocol = 'Auto'; First = 'HTTP' }
    ) {
        InModuleScope Network-Tools -Parameters @{ Protocol = $Protocol; First = $First } {
            param ($Protocol, $First)
            $runtimeRequirement = 'HTTPS RDAP requires a runtime that can disable certificate issuer downloads.'
            $bases = [uri[]]@('https://registry.example/', 'https://mirror.example/', 'http://registry.example/')
            if ($First -eq 'HTTP') { [Array]::Reverse($bases) }
            Mock Get-WhoisBootstrap { $bases }
            Mock Invoke-WhoisNetworkHop {
                if ($Uri.Scheme -eq 'https') { throw $runtimeRequirement }
                if ($Uri.Scheme -eq 'http') { return @{ Status = 503 } }
                if ($HostName -eq 'whois.iana.org') { return 'No match for EXAMPLE' }
                throw 'Unexpected lookup.'
            }
            $expected = "$runtimeRequirement The RDAP server returned HTTP 503."
            if ($Protocol -eq 'Rdap') {
                { Invoke-WhoisQuery test.example -Protocol Rdap } | Should -Throw -ExpectedMessage $expected
                Should -Invoke Invoke-WhoisNetworkHop -Exactly -Times 0 -ParameterFilter { $HostName }
            } else {
                $result = Invoke-WhoisQuery test.example -Protocol Auto
                $result.Protocol | Should -Be 'Whois'
                $result.Notices.Count | Should -Be 2
                ($result.Notices -join ' ') | Should -BeExactly $expected
                Should -Invoke Invoke-WhoisNetworkHop -Exactly -Times 1 -ParameterFilter { $HostName -eq 'whois.iana.org' }
            }
            Should -Invoke Invoke-WhoisNetworkHop -Exactly -Times 3 -ParameterFilter { $Uri -and $PublicOnly }
        }
    }

    It 'stops RDAP attempts and skips classic WHOIS on cancellation after an HTTPS runtime failure' {
        InModuleScope Network-Tools {
            $callerCancellation = [Threading.CancellationTokenSource]::new()
            Mock Get-WhoisBootstrap {
                [uri]'https://registry.example/'
                [uri]'http://registry.example/'
                [uri]'http://mirror.example/'
            }
            Mock Invoke-WhoisNetworkHop {
                if ($Uri.Scheme -eq 'https') { throw 'HTTPS RDAP requires a runtime that can disable certificate issuer downloads.' }
                if ($Uri.Host -eq 'registry.example') {
                    $callerCancellation.Cancel()
                    $StopToken.ThrowIfCancellationRequested()
                }
                throw 'Unexpected lookup.'
            }
            try {
                Invoke-WhoisQuery test.example -Protocol Auto -StopToken $callerCancellation.Token | Should -BeNullOrEmpty
                Should -Invoke Invoke-WhoisNetworkHop -Exactly -Times 2
            } finally { $callerCancellation.Dispose() }
        }
    }

    It 'selects a single ASN and ignores reversed ASN ranges' {
        InModuleScope Network-Tools {
            $catalog = ConvertFrom-WhoisJson '{"services":[[["13336-13334"],["https://invalid.example/"]],[["13335"],["https://singleton.example/"]],[["13340-13349"],["https://range.example/"]]]}'
            $single = Find-WhoisBootstrapService (ConvertTo-WhoisTarget 'AS13335') $catalog
            $single.AbsoluteUri | Should -Be 'https://singleton.example/'
            $range = Find-WhoisBootstrapService (ConvertTo-WhoisTarget 'AS13345') $catalog
            $range.AbsoluteUri | Should -Be 'https://range.example/'
            Find-WhoisBootstrapService (ConvertTo-WhoisTarget 'AS13334') $catalog | Should -BeNullOrEmpty
        }
    }

    It 'keeps a usable stale bootstrap cache after a refresh with <Case>' -ForEach @(
        @{ Case = 'no services'; Body = '{"services":[]}' }
        @{ Case = 'invalid entries'; Body = '{"services":[[["bad domain"],["https://rdap.example/"]]]}' }
        @{ Case = 'unusable URLs'; Body = '{"services":[[["com"],["https://127.0.0.1/","https://registry.example:8043/"]]]}' }
    ) {
        InModuleScope Network-Tools -Parameters @{ Cache = $TestDrive; Body = $Body } {
            param ($Cache, $Body)
            $oldCache = $env:NETWORK_TOOLS_CACHE_DIR
            $oldFlag = $env:NETWORK_TOOLS_NO_AUTO_UPDATE
            $env:NETWORK_TOOLS_CACHE_DIR = $Cache
            $env:NETWORK_TOOLS_NO_AUTO_UPDATE = '0'
            $file = Join-Path $Cache 'rdap-dns.json'
            $cached = '{"services":[[["com"],["https://cached.example/"]]]}'
            [IO.File]::WriteAllText($file, $cached)
            [IO.File]::SetLastWriteTimeUtc($file, [datetime]::UtcNow.AddDays(-2))
            Mock Invoke-WhoisNetworkHop { @{ Status = 200; Body = $Body } }
            try {
                $resolved = Get-WhoisBootstrap (ConvertTo-WhoisTarget 'example.com') 1 ([Threading.CancellationToken]::None)
                $resolved.AbsoluteUri | Should -Be 'https://cached.example/'
                [IO.File]::ReadAllText($file) | Should -BeExactly $cached
                Should -Invoke Invoke-WhoisNetworkHop -Exactly -Times 1
            } finally {
                $env:NETWORK_TOOLS_CACHE_DIR = $oldCache
                $env:NETWORK_TOOLS_NO_AUTO_UPDATE = $oldFlag
            }
        }
    }

    It 'reuses only the malformed scope in a mixed bootstrap refresh and persists valid changes' {
        InModuleScope Network-Tools -Parameters @{ Cache = $TestDrive } {
            param ($Cache)
            $oldCache = $env:NETWORK_TOOLS_CACHE_DIR
            $oldFlag = $env:NETWORK_TOOLS_NO_AUTO_UPDATE
            $env:NETWORK_TOOLS_CACHE_DIR = $Cache
            $env:NETWORK_TOOLS_NO_AUTO_UPDATE = '0'
            $file = Join-Path $Cache 'rdap-dns.json'
            [IO.File]::WriteAllText($file, '{"services":[[["com","net","edu"],["https://cached.example/"]]]}')
            [IO.File]::SetLastWriteTimeUtc($file, [datetime]::UtcNow.AddDays(-2))
            Mock Invoke-WhoisNetworkHop {
                @{ Status = 200; Body = '{"services":[[["COM","NET"],[]],[["net","org"],["https://fresh.example/"]]]}' }
            }
            try {
                $token = [Threading.CancellationToken]::None
                $result = Get-WhoisBootstrap (ConvertTo-WhoisTarget example.com) 1 $token
                $result.AbsoluteUri | Should -Be 'https://cached.example/'
                $env:NETWORK_TOOLS_NO_AUTO_UPDATE = '1'
                (Get-WhoisBootstrap (ConvertTo-WhoisTarget example.com) 1 $token).AbsoluteUri | Should -Be 'https://cached.example/'
                (Get-WhoisBootstrap (ConvertTo-WhoisTarget example.org) 1 $token).AbsoluteUri | Should -Be 'https://fresh.example/'
                @(Get-WhoisBootstrap (ConvertTo-WhoisTarget example.net) 1 $token).AbsoluteUri | Should -Be @('https://fresh.example/')
                Get-WhoisBootstrap (ConvertTo-WhoisTarget example.edu) 1 $token | Should -BeNullOrEmpty
                Should -Invoke Invoke-WhoisNetworkHop -Exactly -Times 1
            } finally {
                $env:NETWORK_TOOLS_CACHE_DIR = $oldCache
                $env:NETWORK_TOOLS_NO_AUTO_UPDATE = $oldFlag
            }
        }
    }

    It 'falls back through IANA and registry referrals in Auto when RDAP is unavailable' {
        InModuleScope Network-Tools {
            Mock Get-WhoisBootstrap { [uri]'https://registry.example/' }
            Mock Invoke-WhoisNetworkHop {
                if ($Uri) { return @{ Status = 503 } }
                switch ($HostName) {
                    'whois.iana.org' { "domain: EXAMPLE`r`nrefer: whois.registry.example`r`n" }
                    'whois.registry.example' { "Domain Name: TEST.EXAMPLE`r`nRegistrar WHOIS Server: whois.registrar.example`r`nCreation Date: 2001-01-01`r`n" }
                    'whois.registrar.example' { "Domain Name: TEST.EXAMPLE`r`nRegistrar: Example Registrar`r`n" }
                    default { throw 'Unexpected lookup' }
                }
            }
            $result = Invoke-WhoisQuery test.example
            $result.Protocol | Should -Be 'Whois'
            $result.Created | Should -Be '2001-01-01'
            $result.Registrar | Should -Be 'Example Registrar'
            $result.ReferralChain.Count | Should -Be 3
            Should -Invoke Invoke-WhoisNetworkHop -Times 1 -Exactly -ParameterFilter { $HostName -eq 'whois.iana.org' -and $Query -eq 'example' -and $PublicOnly }
        }
    }

    It 'keeps a registry response when a WHOIS referral loops back to the registry' {
        InModuleScope Network-Tools {
            Mock Invoke-WhoisNetworkHop {
                "Domain Name: EXAMPLE.COM`r`nRegistrar WHOIS Server: registry.example`r`n"
            }
            $result = Invoke-WhoisQuery example.com -Server registry.example
            $result.LookupStatus | Should -Be 'Found'
            $result.ReferralChain.Count | Should -Be 1
            ($result.Notices -join ' ') | Should -Match 'referral loop'
            Should -Invoke Invoke-WhoisNetworkHop -Times 1 -Exactly
        }
    }

    It 'uses the same target validation for CLI, browser, and agent prefill' {
        InModuleScope Network-Tools {
            $catalog = Get-Content (Join-Path $script:NetworkToolsRoot 'web/tools.json') -Raw | ConvertFrom-Json -AsHashtable
            $tool = $catalog.tools.Where({ $_.id -eq 'whois' })[0]
            (Test-NetworkToolsWebInput 'whois-target' '2001:db8::/32').ok | Should -BeTrue
            (Test-NetworkToolsWebInput 'whois-target' '192.0.2.1/50').ok | Should -BeFalse
            { Invoke-WhoisQuery '192.0.2.1/50' } | Should -Throw '*prefix length*'
            { ConvertTo-NetworkToolsAgentPrefill $catalog $tool @{ Target = '192.0.2.1/50' } } | Should -Throw '*prefix length*'
            (Get-NetworkToolsAgentToolDescription $catalog $tool).document | Should -Be 'tools/whois'
        }
    }

    It 'validates the server, protocol, and port together while editing the web form' {
        InModuleScope Network-Tools {
            (Test-NetworkToolsWebInput 'whois-endpoint' '{"server":"https://rdap.example/","protocol":"Whois","port":""}').message |
                Should -Match 'select RDAP'
            (Test-NetworkToolsWebInput 'whois-endpoint' '{"server":"whois.example:8043","protocol":"Whois","port":"43"}').message |
                Should -Match 'same port'
            (Test-NetworkToolsWebInput 'whois-endpoint' '{"server":"whois.example:8043","protocol":"Whois","port":"8043"}').ok |
                Should -BeTrue
            (Test-NetworkToolsWebInput 'whois-endpoint' '{"server":"","protocol":"Auto","port":"43"}').message |
                Should -Match 'Use -Server with -Port'
            $correction = Test-NetworkToolsWebInput 'whois-endpoint' '{"server":"https://127.00.0.1:8043/rdap/","protocol":"Rdap","port":"8043"}'
            $correction.suggestion | Should -BeExactly 'https://127.0.0.1:8043/rdap/'
            $correction.message | Should -Match ([regex]::Escape('Did you mean https://127.0.0.1:8043/rdap/?'))
        }
    }

    It 'rejects invalid options in the CLI and agent prefill for <Case>' -ForEach @(
        @{ Case = 'no server'; Values = @{ Port = 43 }; Message = '*Use -Server with -Port*' }
        @{ Case = 'fractional port'; Values = @{ Server = 'localhost'; Port = 43.5 }; Message = '*whole-number port*' }
        @{ Case = 'port above maximum'; Values = @{ Server = 'localhost'; Port = 65536 }; Message = '*65535*' }
        @{ Case = 'fractional timeout'; Values = @{ TimeoutSeconds = 3.5 }; Message = '*whole-number timeout*' }
        @{ Case = 'timeout below minimum'; Values = @{ TimeoutSeconds = 0 }; Message = '*30*'; CliMessage = '*TimeoutSeconds*' }
    ) {
        { Invoke-WhoisQuery example.com @Values } | Should -Throw ($CliMessage ?? $Message)
        InModuleScope Network-Tools -Parameters @{ Values = $Values; Message = $Message } {
            param ($Values, $Message)
            $catalog = Get-Content (Join-Path $script:NetworkToolsRoot 'web/tools.json') -Raw | ConvertFrom-Json -AsHashtable
            $tool = $catalog.tools.Where({ $_.id -eq 'whois' })[0]
            { ConvertTo-NetworkToolsAgentPrefill $catalog $tool $Values } | Should -Throw $Message
        }
    }

    It 'blocks special-use addresses, including mapped IPv4' {
        InModuleScope Network-Tools {
            $transport = Get-WhoisTransport
            foreach ($address in '0.0.0.0','10.0.0.1','100.64.0.1','127.0.0.1','169.254.169.254','192.0.2.1','198.18.0.1','::1','::ffff:127.0.0.1','fc00::1','fe80::1','2001:db8::1','2002::1','64:ff9b::a00:1') {
                $transport::IsPublic([ipaddress]$address) | Should -BeFalse -Because $address
            }
            $transport::IsPublic([ipaddress]'8.8.8.8') | Should -BeTrue
            $transport::IsPublic([ipaddress]'2001:4860::1') | Should -BeTrue
        }
    }

    It 'requires issuer-download controls before an HTTPS RDAP connection' {
        InModuleScope Network-Tools {
            $transport = Get-WhoisTransport
            $canControl = [Net.Security.SslClientAuthenticationOptions].GetProperty('CertificateChainPolicy') -and
                [Security.Cryptography.X509Certificates.X509ChainPolicy].GetProperty('DisableCertificateDownloads')
            $field = $transport.GetField('CanBlockIssuerDownloads', [Reflection.BindingFlags]'NonPublic, Static')
            if ($field) { $field.GetValue($null) | Should -Be ([bool]$canControl) }
            if (!$canControl) {
                # Resolve checks cancellation before it can perform DNS or open a socket.
                $alreadyStopped = [Threading.CancellationTokenSource]::new()
                try {
                    $alreadyStopped.Cancel()
                    { $transport::ReadHttp([uri]'https://127.0.0.1:1/', $false,
                        $alreadyStopped.Token).GetAwaiter().GetResult() } |
                        Should -Throw '*disable certificate issuer downloads*'
                    { Invoke-WhoisNetworkHop -Uri ([uri]'https://127.0.0.1:1/') -TimeoutSeconds 1 -StopToken ([Threading.CancellationToken]::None) } |
                        Should -Throw '*disable certificate issuer downloads*'
                    { Invoke-WhoisQuery example.com -Protocol Rdap -Server 'https://127.0.0.1:1/' -TimeoutSeconds 1 } |
                        Should -Throw '*disable certificate issuer downloads*'
                } finally { $alreadyStopped.Dispose() }
            }
        }
    }

    It 'classifies a long nonmatching WHOIS line within a bounded time' {
        InModuleScope Network-Tools {
            $target = ConvertTo-WhoisTarget 'example.com'
            $response = 'No match' + (' ' * 32768) + 'x'
            $watch = [Diagnostics.Stopwatch]::StartNew()
            $result = ConvertTo-ClassicWhoisResult $target 'whois.example' $response
            $watch.Stop()
            $result.Result.LookupStatus | Should -Be 'Unparsed'
            $watch.Elapsed.TotalSeconds | Should -BeLessThan 2
            (ConvertTo-ClassicWhoisResult $target 'whois.example' 'No match.   ').Result.LookupStatus |
                Should -Be 'NotFound'
        }
    }

    It 'recognizes a WHOIS absence marker on a complete line with <Ending> endings' -ForEach @(
        @{ Ending = 'CRLF'; Separator = "`r`n" }
        @{ Ending = 'LF'; Separator = "`n" }
        @{ Ending = 'CR'; Separator = "`r" }
    ) {
        InModuleScope Network-Tools -Parameters @{ Separator = $Separator } {
            param ($Separator)
            $target = ConvertTo-WhoisTarget 'example.com'
            foreach ($marker in 'No match', 'No match.  ', 'Status: free', 'Status: available') {
                $response = 'Header', $marker, 'Footer' -join $Separator
                (ConvertTo-ClassicWhoisResult $target 'whois.example' $response).Result.LookupStatus |
                    Should -Be 'NotFound'
            }
            $response = 'Status:', 'available' -join $Separator
            (ConvertTo-ClassicWhoisResult $target 'whois.example' $response).Result.LookupStatus |
                Should -Be 'Unparsed'
        }
    }

    It 'ignores array-valued RDAP event actions and keeps valid dates' {
        InModuleScope Network-Tools {
            $data = ConvertFrom-WhoisJson '{"events":[{"eventAction":["registration","expiration"],"eventDate":"2000-01-01"},{"eventAction":"registration","eventDate":"2001-01-01"}]}'
            $result = ConvertTo-RdapResult (ConvertTo-WhoisTarget example.com) $data ([uri]'https://rdap.example/') '{}'
            $result.Created | Should -Be '2001-01-01'
            $result.Expires | Should -BeNullOrEmpty
        }
    }

    It 'limits vCard properties and values while retaining early contact details' {
        InModuleScope Network-Tools {
            $properties = @(for ($i = 0; $i -lt 40; $i++) {
                ,@('email', @{}, 'text', @(for ($j = 0; $j -lt 20; $j++) { "contact-$i-$j" }))
            })
            $contact = @(Get-RdapContact @{ vcardArray = @('vcard', $properties) } 'email')
            $contact.Count | Should -Be 512
            $contact[0] | Should -Be 'contact-0-0'
            $contact[-1] | Should -Be 'contact-31-15'
        }
    }

    It 'rejects an array-valued RDAP error code even when it includes the HTTP status' {
        InModuleScope Network-Tools {
            Mock Invoke-WhoisNetworkHop { @{ Status = 404; Body = '{"errorCode":[404],"title":"Not Found"}' } }
            { Invoke-RdapRegistrationLookup (ConvertTo-WhoisTarget example.com) ([uri]'https://rdap.example/') -TimeoutSeconds 1 -StopToken ([Threading.CancellationToken]::None) } |
                Should -Throw '*non-RDAP error response*'
        }
    }

    It 'rejects an array-valued RDAP object class' {
        InModuleScope Network-Tools {
            Mock Invoke-WhoisNetworkHop { @{ Status = 200; Body = '{"objectClassName":["domain"],"ldhName":"example.com"}' } }
            { Invoke-RdapRegistrationLookup (ConvertTo-WhoisTarget example.com) ([uri]'https://rdap.example/') -TimeoutSeconds 1 -StopToken ([Threading.CancellationToken]::None) } |
                Should -Throw '*did not describe a domain registration*'
        }
    }

    It 'ignores an array-valued RDAP referral <Field>' -ForEach @(
        @{ Field = 'rel'; Body = '{"objectClassName":"domain","ldhName":"example.com","links":[{"rel":["related"],"type":"application/rdap+json","href":"https://registrar.example/domain/example.com"}]}' }
        @{ Field = 'type'; Body = '{"objectClassName":"domain","ldhName":"example.com","links":[{"rel":"related","type":["application/rdap+json"],"href":"https://registrar.example/domain/example.com"}]}' }
    ) {
        InModuleScope Network-Tools -Parameters @{ Body = $Body } {
            param ($Body)
            Mock Invoke-WhoisNetworkHop {
                if ($Uri.Host -eq 'rdap.example') { return @{ Status = 200; Body = $Body } }
                return @{ Status = 200; Body = '{"objectClassName":"domain","ldhName":"example.com","handle":"unexpected"}' }
            }
            $result = Invoke-RdapRegistrationLookup (ConvertTo-WhoisTarget example.com) ([uri]'https://rdap.example/') -TimeoutSeconds 1 -StopToken ([Threading.CancellationToken]::None)
            $result.ReferralChain.Count | Should -Be 1
            Should -Invoke Invoke-WhoisNetworkHop -Exactly -Times 1
        }
    }

    It 'does not fetch a certificate issuer during HTTPS RDAP on Windows' -Skip:(!$IsWindows -or
        !$([Net.Security.SslClientAuthenticationOptions].GetProperty('CertificateChainPolicy')) -or
        !$([Security.Cryptography.X509Certificates.X509ChainPolicy].GetProperty('DisableCertificateDownloads'))) {
        if (!('AiaIssuerPeer' -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot 'fixtures/AiaIssuerPeer.cs') }
        if (!('WhoisAiaTlsPeer' -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot 'fixtures/WhoisAiaTlsPeer.cs') }
        $transport = InModuleScope Network-Tools { Get-WhoisTransport }
        $rootKey = [Security.Cryptography.RSA]::Create(2048)
        $issuerKey = [Security.Cryptography.RSA]::Create(2048)
        $leafKey = [Security.Cryptography.RSA]::Create(2048)
        $root = $issuerPublic = $issuerIdentity = $leafPublic = $leafIdentity = $serverCertificate = $null
        $issuerPeer = $tlsPeer = $null
        try {
            $id = [guid]::NewGuid().ToString('N')
            $now = [DateTimeOffset]::UtcNow
            $hash = [Security.Cryptography.HashAlgorithmName]::SHA256
            $padding = [Security.Cryptography.RSASignaturePadding]::Pkcs1
            $rootRequest = [Security.Cryptography.X509Certificates.CertificateRequest]::new("CN=WHOIS root $id", $rootKey, $hash, $padding)
            $issuerRequest = [Security.Cryptography.X509Certificates.CertificateRequest]::new("CN=WHOIS issuer $id", $issuerKey, $hash, $padding)
            foreach ($request in @($rootRequest, $issuerRequest)) {
                $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
                $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new('KeyCertSign,CrlSign', $true))
            }
            $root = $rootRequest.CreateSelfSigned($now.AddDays(-1), $now.AddDays(2))
            $issuerPublic = $issuerRequest.Create($root, $now.AddHours(-12), $now.AddDays(1), [byte[]]@(1,2,3,4))
            $issuerIdentity = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey($issuerPublic, $issuerKey)
            $issuerPeer = [AiaIssuerPeer]::new($issuerPublic.RawData)

            $url = "http://127.0.0.1:$($issuerPeer.Port)/issuer.cer"
            $urlBytes = [Text.Encoding]::ASCII.GetBytes($url)
            $caIssuers = [byte[]]@(0x06,8,0x2b,6,1,5,5,7,0x30,2)
            $item = [byte[]]@(0x30,($caIssuers.Length + 2 + $urlBytes.Length)) + $caIssuers + [byte[]]@(0x86,$urlBytes.Length) + $urlBytes
            $aia = [byte[]]@(0x30,$item.Length) + $item
            $leafRequest = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=127.0.0.1', $leafKey, $hash, $padding)
            $leafRequest.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509Extension]::new('1.3.6.1.5.5.7.1.1', $aia, $false))
            $leafRequest.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false, $false, 0, $true))
            $san = [Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
            $san.AddIpAddress([Net.IPAddress]::Loopback)
            $leafRequest.CertificateExtensions.Add($san.Build())
            $eku = [Security.Cryptography.OidCollection]::new()
            [void]$eku.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.1'))
            $leafRequest.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($eku, $false))
            $leafPublic = $leafRequest.Create($issuerIdentity, $now.AddHours(-1), $now.AddHours(1), [byte[]]@(5,6,7,8))
            $leafIdentity = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey($leafPublic, $leafKey)
            # Import only the leaf into a temporary certificate object for Windows SChannel.
            $serverCertificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new($leafIdentity.Export('Pfx'))
            $tlsPeer = [WhoisAiaTlsPeer]::new($serverCertificate)
            $stop = [Threading.CancellationTokenSource]::new([timespan]::FromSeconds(5))
            try {
                $failure = $null
                try {
                    $transport::ReadHttp([uri]"https://127.0.0.1:$($tlsPeer.Port)/rdap", $false,
                        $stop.Token).GetAwaiter().GetResult() | Out-Null
                } catch [Net.Http.HttpRequestException] { $failure = $_.Exception }
                # A socket failure before certificate validation cannot prove that issuer downloads stayed off.
                while ($failure -and $failure -isnot [Security.Authentication.AuthenticationException]) {
                    $failure = $failure.InnerException
                }
                $failure | Should -Not -BeNullOrEmpty -Because 'TLS must reach certificate validation'
                $failure.Message | Should -Match '\b(PartialChain|RemoteCertificateChainErrors)\b'
                $tlsPeer.Connections | Should -Be 1
                $issuerPeer.Requests | Should -Be 0
            } finally { $stop.Dispose() }

        } finally {
            if ($tlsPeer) { $tlsPeer.Dispose() }
            if ($issuerPeer) { $issuerPeer.Dispose() }
            foreach ($certificate in @($serverCertificate, $leafIdentity, $leafPublic, $issuerIdentity, $issuerPublic, $root)) {
                if ($certificate) { $certificate.Dispose() }
            }
            $leafKey.Dispose(); $issuerKey.Dispose(); $rootKey.Dispose()
        }
    }
}
