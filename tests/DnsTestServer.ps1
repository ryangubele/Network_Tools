if (!('NetworkTools.Tests.DnsServer' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Tasks;

namespace NetworkTools.Tests
{
    // Lets a test choose the client address a DNS listener sees for a loopback connection.
    public sealed class ClientAddress
    {
        public volatile IPAddress Value = IPAddress.Loopback;
        public Func<TcpClient, IPAddress> Reader { get { return peer => Value; } }
    }

    public sealed class DnsRequest
    {
        public string Name { get; set; }
        public int Type { get; set; }
        public string Transport { get; set; }
        public bool Rd { get; set; }
        public bool Dnssec { get; set; }
    }

    public sealed class DnsServer : IDisposable
    {
        private readonly UdpClient udp;
        private readonly TcpListener tcp, https;
        private readonly X509Certificate2 cert;
        private readonly int variant, shortType, role;
        private readonly ConcurrentQueue<DnsRequest> requests = new ConcurrentQueue<DnsRequest>();
        public IPEndPoint Endpoint { get; }
        public Uri DohUri { get; }
        public string TlsError { get; private set; }
        public DnsRequest[] Requests { get { return requests.ToArray(); } }

        public DnsServer(string ip = "127.0.0.1", int port = 0, int variant = 0, int shortType = 0, int role = 0, bool tls = false)
        {
            this.variant = variant;
            this.shortType = shortType;
            this.role = role;
            var address = IPAddress.Parse(ip);
            (udp, tcp) = BindSockets(address, port);
            try
            {
                Endpoint = (IPEndPoint)tcp.LocalEndpoint;
                if (tls)
                {
                    using (var rsa = RSA.Create(2048))
                    {
                        var request = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                        var generated = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
                        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                        {
                            // Schannel needs a Windows key container to accept TLS connections.
                            using (generated)
#pragma warning disable SYSLIB0057
                                cert = new X509Certificate2(generated.Export(X509ContentType.Pfx), (string)null, X509KeyStorageFlags.UserKeySet);
#pragma warning restore SYSLIB0057
                        }
                        else cert = generated;
                    }
                    https = new TcpListener(address, 0);
                    https.Start();
                    DohUri = new Uri("https://localhost:" + ((IPEndPoint)https.LocalEndpoint).Port + "/dns-query");
                    _ = ServeTcp(https, true);
                }
                _ = ServeUdp();
                _ = ServeTcp(tcp, false);
            }
            catch { Dispose(); throw; }
        }

        private static (UdpClient, TcpListener) BindSockets(IPAddress address, int port)
        {
            // Windows can hand out consecutive UDP ports across a TCP exclusion range.
            const int maxAttempts = 512;
            for (int attempt = 1; ; attempt++)
            {
                var udp = new UdpClient(address.AddressFamily);
                TcpListener tcp = null;
                bool bound = false;
                try
                {
                    udp.Client.Bind(new IPEndPoint(address, port));
                    tcp = new TcpListener((IPEndPoint)udp.Client.LocalEndPoint);
                    tcp.Start();
                    bound = true;
                    return (udp, tcp);
                }
                catch (SocketException error) when (port == 0 && attempt < maxAttempts &&
                    (error.SocketErrorCode == SocketError.AddressAlreadyInUse || error.SocketErrorCode == SocketError.AccessDenied)) { }
                finally
                {
                    if (!bound)
                    {
                        tcp?.Stop();
                        udp.Dispose();
                    }
                }
            }
        }

        public HttpClient CreateDohClient()
        {
            string thumbprint = cert.Thumbprint;
            return new HttpClient(new HttpClientHandler { UseProxy = false,
                ServerCertificateCustomValidationCallback = (request, presented, chain, errors) =>
                    request.RequestUri == DohUri && presented?.Thumbprint == thumbprint });
        }

        private async Task ServeUdp()
        {
            try
            {
                while (true)
                {
                    var request = await udp.ReceiveAsync().ConfigureAwait(false);
                    if (variant == 5 || variant == 6) await Task.Delay(900).ConfigureAwait(false);
                    byte[] reply = Respond(request.Buffer, "UDP");
                    if (reply == null) continue;
                    if (request.Buffer.Length > 21 && Encoding.ASCII.GetString(request.Buffer, 13, 8) == "mismatch")
                    {
                        reply[0] ^= 1;
                        await udp.SendAsync(reply, reply.Length, request.RemoteEndPoint).ConfigureAwait(false);
                        reply[0] ^= 1;
                        reply[13] ^= 1;
                        await udp.SendAsync(reply, reply.Length, request.RemoteEndPoint).ConfigureAwait(false);
                        reply[13] ^= 1;
                    }
                    await udp.SendAsync(reply, reply.Length, request.RemoteEndPoint).ConfigureAwait(false);
                }
            }
            catch (Exception) when (udp.Client == null || udp.Client.SafeHandle.IsClosed) { }
        }

        private async Task ServeTcp(TcpListener listener, bool tls)
        {
            try
            {
                while (true) _ = HandleTcp(await listener.AcceptTcpClientAsync().ConfigureAwait(false), tls);
            }
            catch (ObjectDisposedException) { }
            catch (SocketException) { }
        }

        private async Task HandleTcp(TcpClient client, bool tls)
        {
            using (client)
            {
                try
                {
                    var stream = client.GetStream();
                    if (tls)
                    {
                        using (var secure = new SslStream(stream))
                        {
                            await secure.AuthenticateAsServerAsync(new SslServerAuthenticationOptions {
                                ServerCertificate = cert,
                                ApplicationProtocols = new List<SslApplicationProtocol> { SslApplicationProtocol.Http11 }
                            }).ConfigureAwait(false);
                            var bytes = new List<byte>();
                            do { bytes.Add((await Read(secure, 1).ConfigureAwait(false))[0]); }
                            while (bytes.Count < 8192 && (bytes.Count < 4 || !bytes.Skip(bytes.Count - 4).SequenceEqual(new byte[] {13,10,13,10})));
                            var headers = Encoding.ASCII.GetString(bytes.ToArray()).Split(new[] { "\r\n" }, StringSplitOptions.None);
                            var content = headers.First(h => h.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase));
                            bool valid = headers[0] == "POST /dns-query HTTP/1.1" &&
                                headers.Contains("Content-Type: application/dns-message", StringComparer.OrdinalIgnoreCase) &&
                                headers.Contains("Accept: application/dns-message", StringComparer.OrdinalIgnoreCase);
                            byte[] query = await Read(secure, int.Parse(content.Split(':')[1])).ConfigureAwait(false);
                            byte[] reply = valid && U16(query, 0) == 0 ? Respond(query, "DoH") : new byte[0];
                            var head = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nAge: 7\r\nConnection: close\r\nContent-Length: " + reply.Length + "\r\n\r\n");
                            await secure.WriteAsync(head, 0, head.Length).ConfigureAwait(false);
                            await secure.WriteAsync(reply, 0, reply.Length).ConfigureAwait(false);
                        }
                    }
                    else
                    {
                        byte[] length = await Read(stream, 2).ConfigureAwait(false);
                        byte[] query = await Read(stream, U16(length, 0)).ConfigureAwait(false);
                        byte[] reply = Respond(query, "TCP");
                        if (reply == null) return;
                        byte[] frame = Cat(Word(reply.Length), reply);
                        await stream.WriteAsync(frame, 0, frame.Length).ConfigureAwait(false);
                    }
                }
                catch (IOException error) { if (tls) TlsError = error.ToString(); }
                catch (Exception error) when (tls) { TlsError = error.ToString(); }
            }
        }

        private static async Task<byte[]> Read(Stream stream, int length)
        {
            byte[] bytes = new byte[length];
            for (int pos = 0; pos < length;)
            {
                int count = await stream.ReadAsync(bytes, pos, length - pos).ConfigureAwait(false);
                if (count == 0) throw new EndOfStreamException();
                pos += count;
            }
            return bytes;
        }

        private static int U16(byte[] b, int p) { return (b[p] << 8) | b[p + 1]; }
        private static byte[] Word(int n) { return new[] { (byte)(n >> 8), (byte)n }; }
        private static byte[] Int32(int n) { return Cat(Word(n >> 16), Word(n)); }
        private static byte[] Cat(params byte[][] parts) { return parts.SelectMany(x => x).ToArray(); }
        private static byte[] Text(params string[] chunks)
        {
            return chunks.SelectMany(chunk => new[] { (byte)chunk.Length }.Concat(Encoding.ASCII.GetBytes(chunk))).ToArray();
        }
        private static byte[] Name(string name) { return Cat(Text(name.TrimEnd('.').Split('.')), new byte[] { 0 }); }
        private static byte[] Ip(string address) { return IPAddress.Parse(address).GetAddressBytes(); }
        private static byte[] Rr(int type, int ttl, byte[] data, string owner = null)
        {
            return Cat(owner == null ? new byte[] { 0xc0, 12 } : Name(owner), Word(type), Word(1), Int32(ttl), Word(data.Length), data);
        }
        private static byte[] Soa() { return Cat(Name("ns.example.test."), Name("hostmaster.example.test."), Int32(23), Int32(3600), Int32(600), Int32(86400), Int32(19)); }
        private static byte[] Signature() { return Cat(Word(1), new byte[] { 13, 2 }, Int32(60), Int32(1800000000), Int32(1790000000), Word(321), Name("example.test."), new byte[] { 1, 2, 3 }); }

        private byte[] Respond(byte[] query, string transport)
        {
            var labels = new List<string>();
            int pos = 12;
            while (query[pos] != 0)
            {
                int n = query[pos++];
                labels.Add(Encoding.ASCII.GetString(query, pos, n));
                pos += n;
            }
            string name = string.Join(".", labels) + ".";
            int type = U16(query, ++pos), end = pos + 4, flags = 0x8000 | (query[2] & 1) << 8;
            bool dnssec = query.Length >= end + 11 && (query[end + 7] & 0x80) != 0;
            requests.Enqueue(new DnsRequest { Name = name, Type = type, Rd = (query[2] & 1) != 0, Dnssec = dnssec, Transport = transport });
            var answer = new List<byte[]>();
            var authority = new List<byte[]>();
            var additional = new List<byte[]>();
            int ttl = type == shortType ? 1 : variant == 1 ? 120 : 60;
            if (name == "zero.example.test.") ttl = 0;
            if (name == "silent.example.test.") return null;
            if (variant == 5 && transport == "TCP") return null;
            if (name == "tcp-only.example.test." && transport == "UDP") return null;
            if (name == "parallel.example.test." && variant == 4) return null;
            if (role == 1)
            {
                string zone = name.EndsWith(".net.", StringComparison.Ordinal) ? "net." : "test.";
                authority.Add(Rr(2, 250, Name("ns." + zone), zone));
                additional.Add(Rr(1, 250, Ip("127.0.0.2"), "ns." + zone));
            }
            else if (role == 2 && name != "ns.other.net.")
            {
                string ns = name.StartsWith("glueless.", StringComparison.Ordinal) ? "ns.other.net." :
                    name.StartsWith("sibling.", StringComparison.Ordinal) ? "ns.sibling.test." : "ns.example.test.";
                authority.Add(Rr(2, 180, Name(ns), "example.test."));
                additional.Add(Rr(1, 180, Ip(ns == "ns.other.net." ? "127.0.0.9" : "127.0.0.3"), ns));
            }
            else if (role == 2)
            {
                flags |= 0x400;
                answer.Add(Rr(1, ttl, Ip("127.0.0.3")));
            }
            else
            {
                bool invalid = name.Contains("invalid.example.test.");
                flags |= role == 3 ? 0x400 : 0x80 | (dnssec ? 0x20 : 0);
                if (variant == 3) flags |= 2;
                else if (variant == 6 && transport == "TCP") flags |= 2;
                else if (name == "missing.example.test." || variant == 2 && name == "ns.test.") flags |= 3;
                else if (name == "truncated.example.test." && transport == "UDP") flags |= 0x200;
                else if (name == "alias.example.test." && type != 5) answer.Add(Rr(5, 17, Name("example.test.")));
                else if (role == 3 && name == "local-edge.example.test.") answer.Add(Rr(5, 17, Name("local-service.test.")));
                else if (role == 3 && name == "forward-edge.example.test.") answer.Add(Rr(5, 17, Name("forward.lab.")));
                else if (variant == 7 && name == "host.grand.example.test.")
                {
                    flags &= ~0x400;
                    authority.Add(Rr(2, ttl, Name("service.test."), "grand.example.test."));
                }
                else if (name != "empty.example.test.")
                {
                    switch (type)
                    {
                        case 1:
                            if (variant == 1) answer.Add(Rr(1, ttl, Ip("192.0.2.8")));
                            answer.Add(Rr(1, ttl, Ip(variant == 2 ? "192.0.2.99" : "192.0.2.7")));
                            if (variant != 1) answer.Add(Rr(1, ttl, Ip("192.0.2.8")));
                            if (dnssec) answer.Add(Rr(46, ttl, Signature()));
                            break;
                        case 2: answer.Add(Rr(2, ttl, Name("ns.example.test."))); break;
                        case 5: answer.Add(Rr(5, ttl, Name("target.example.test."))); break;
                        case 6: answer.Add(Rr(6, ttl, Soa())); break;
                        case 12: answer.Add(Rr(12, ttl, Name("ptr.example.test."))); break;
                        case 15: answer.Add(Rr(15, ttl, Cat(Word(10), Name("mx.example.test.")))); break;
                        case 16:
                            if (name == "spf-root.example.test.")
                                answer.Add(Rr(16, ttl, Text("v=spf1 +include:spf-hop.example.test include:SPF-HOP.EXAMPLE.TEST. ",
                                    "include:missing.example.test include:%{i}._spf.example.test redirect=spf-redirect.example.test")));
                            else if (name == "spf-hop.example.test.")
                                answer.Add(Rr(16, ttl, Text("v=spf1 include:spf-leaf.example.test include:spf-root.example.test -all")));
                            else if (name == "spf-leaf.example.test.")
                                answer.Add(Rr(16, 4, Text(variant == 2 ? "v=spf1 ip4:192.0.2.99 -all" : "v=spf1 ip4:192.0.2.7 -all")));
                            else if (name == "spf-redirect.example.test.")
                                answer.Add(Rr(16, ttl, Text("v=spf1 ip6:2001:db8::7 -all")));
                            else if (name == "spf-ignored.example.test.")
                                answer.Add(Rr(16, ttl, Text("v=spf1 -all include:unqueried.example.test redirect=unqueried.example.test")));
                            else if (name == "spf-limit.example.test.")
                            {
                                var includes = Enumerable.Range(0, 12).Select(i => "include:spfnode" + i + ".example.test");
                                string policy = "v=spf1 " + string.Join(" ", includes) + " -all";
                                answer.Add(Rr(16, ttl, Text(policy.Substring(0, 220), policy.Substring(220))));
                            }
                            else if (name == "classified.example.test.")
                            {
                                foreach (string value in new[] { "google-site-verification=fixture", "MS=ms12345678",
                                    "apple-domain-verification=fixture", "adobe-idp-site-verification=fixture",
                                    "facebook-domain-verification=fixture", "docusign=fixture", "sophos-domain-verification=fixture",
                                    "arcules-domain-verification=fixture", "cisco-ci-domain-verification=fixture",
                                    "onetrust-domain-verification=fixture-one", "onetrust-domain-verification=fixture-two",
                                    "globalsign-domain-verification=fixture", "globalsign-smime-dv=Rml4dHVyZQ==",
                                    "hubspot-developer-verification=fixture",
                                    "zoom-domain-verification=00000000-0000-4000-8000-000000000000", "zoom-domain-verification=ZOOM_verify_fixture",
                                    "acme-example-domain-verification=fixture", "work-accounts-domain-verification=fixture",
                                    "v=spf10 -all", "notes=example", "" }) answer.Add(Rr(16, ttl, Text(value)));
                            }
                            else if (name == "vendors.example.test.")
                            {
                                foreach (string value in new[] {
                                    "1password-site-verification=FIXTURE0TOKEN",
                                    "airalo-domain-verification=fixture",
                                    "airtable-verification=00000000000000000000000000000000",
                                    "anthropic-domain-verification-abc123=fixture",
                                    "autodesk-domain-verification=fixture",
                                    "box-domain-verification=00000000",
                                    "calendly-site-verification=fixture",
                                    "canva-site-verification=fixture",
                                    "d365mktkey=fixture",
                                    "docker-verification=00000000-0000-4000-8000-000000000000",
                                    "dropbox-domain-verification=fixture",
                                    "figma-domain-verification=00000000-1700000000",
                                    "google-gws-recovery-domain-verification=00000000",
                                    "hcp-domain-verification=00000000",
                                    "hibp-verify=dweb_fixture",
                                    "hpe-greenlake-domain-verification=00000000",
                                    "jamf-site-verification=fixture",
                                    "linear-domain-verification=fixture",
                                    "liveramp-site-verification=fixture",
                                    "ms-domain-verification=00000000-0000-4000-8000-000000000000",
                                    "miro-verification=00000000",
                                    "mixpanel-domain-verify=00000000-0000-4000-8000-000000000000",
                                    "mongodb-site-verification=fixture",
                                    "notion-domain-verification=fixture",
                                    "parsec-domain-verification=td_fixture",
                                    "pax8-verification=00000000-0000-4000-8000-000000000000",
                                    "postman-domain-verification=00000000",
                                    "pylon-domain-verification-abc123=fixture",
                                    "sitecore-domain-verification=00000000",
                                    "smartsheet-site-validation=fixture",
                                    "synthreo-domain-verification=fixture",
                                    "TAILSCALE-Fixture0Token",
                                    "twilio-domain-verification=00000000",
                                    "uber-domain-verification=00000000-0000-4000-8000-000000000000",
                                    "workplace-domain-verification=fixture",
                                    "wrike-verification=fixture",
                                    "ZOOM_verify_Fixture0Token",
                                    "v=MCPv1; k=ed25519; p=Fixture0Key"
                                }) answer.Add(Rr(16, ttl, Text(value)));
                            }
                            else if (name.StartsWith("_mta-sts.", StringComparison.Ordinal))
                                answer.Add(Rr(16, ttl, Text("v=STSv1; id=20261203")));
                            else if (name.StartsWith("_smtp._tls.", StringComparison.Ordinal))
                                answer.Add(Rr(16, ttl, Text("v=TLSRPTv1; rua=mailto:tls@example.test")));
                            else if (name.Contains("._bimi."))
                                answer.Add(Rr(16, ttl, Text("v=BIMI1; l=https://example.test/logo.svg")));
                            else if (name.Contains("._report._dmarc."))
                                answer.Add(Rr(16, ttl, Text("v=DMARC1")));
                            else if (name.StartsWith("_acme-challenge.", StringComparison.Ordinal))
                                answer.Add(Rr(16, ttl, Text(new string('x', 43))));
                            else if (name.StartsWith("_github-pages-challenge-", StringComparison.Ordinal) || name.StartsWith("_amazonses.", StringComparison.Ordinal))
                                answer.Add(Rr(16, ttl, Text("opaque-token")));
                            else if (name.StartsWith("_dmarc.", StringComparison.Ordinal))
                                answer.Add(Rr(16, ttl, invalid ? Text("p=oops; v=DMARC1; aspf=x") : Text("v=DMARC1; p=reject; rua=mailto:reports@example.test")));
                            else if (name.StartsWith("rsa._domainkey.", StringComparison.Ordinal))
                            {
                                using (var key = RSA.Create(2048))
                                {
                                    string rsaKey = Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());
                                    answer.Add(Rr(16, ttl, Text("v=DKIM1; p=" + rsaKey.Substring(0, 180), rsaKey.Substring(180))));
                                }
                            }
                            else if (name.Contains("._domainkey."))
                                answer.Add(Rr(16, ttl, invalid ? Text("v=DKIM1; p=") : Text("k=ed25519; p=", Convert.ToBase64String(Enumerable.Repeat((byte)42, 32).ToArray()))));
                            else
                            {
                                answer.Add(Rr(16, ttl, invalid ? Text("v=spf1 ip4:192.0.2.7/99 +all") : Text("v=sp", "f1 mx -all")));
                                answer.Add(Rr(16, ttl, invalid ? Text("v=spf1 unknown -all") : Text("verification=token")));
                            }
                            break;
                        case 28: answer.Add(Rr(28, ttl, Ip("2001:db8::7"))); break;
                        case 33: answer.Add(Rr(33, ttl, Cat(Word(10), Word(20), Word(5060), Name("sip.example.test.")))); break;
                        case 35: answer.Add(Rr(35, ttl, Cat(Word(10), Word(20), Text("S", "SIP+D2U", ""), Name("_sip._udp.example.test.")))); break;
                        case 39: answer.Add(Rr(39, ttl, Name("target.example.test."))); break;
                        case 43: case 59: answer.Add(Rr(type, ttl, Cat(Word(321), new byte[] { 13, 2, 0xab, 0xcd }))); break;
                        case 44: answer.Add(Rr(44, ttl, new byte[] { 1, 2, 0xab, 0xcd })); break;
                        case 46: answer.Add(Rr(46, ttl, Signature())); break;
                        case 47: answer.Add(Rr(47, ttl, Cat(Name("next.example.test."), new byte[] { 0, 2, 0x60, 0x00 }))); break;
                        case 48: case 60: answer.Add(Rr(type, ttl, Cat(Word(257), new byte[] { 3, 13, 1, 2, 3 }))); break;
                        case 50: answer.Add(Rr(50, ttl, new byte[] { 1, 0, 0, 0, 0, 1, 0xaf, 0, 1, 0x40 })); break;
                        case 51: answer.Add(Rr(51, ttl, new byte[] { 1, 0, 0, 0, 0 })); break;
                        case 52: answer.Add(Rr(52, ttl, new byte[] { 3, 1, 1, 0xab, 0xcd })); break;
                        case 64: case 65: answer.Add(Rr(type, ttl, Cat(Word(1), new byte[] { 0 }, Word(1), Word(3), Text("h2"), Word(3), Word(2), Word(443)))); break;
                        case 255: answer.Add(Rr(1, ttl, Ip("192.0.2.7"))); break;
                        case 256: answer.Add(Rr(256, ttl, Cat(Word(10), Word(1), Encoding.ASCII.GetBytes("https://example.test/")))); break;
                        case 257: answer.Add(Rr(257, ttl, Cat(new byte[] { 0 }, Text("issue"), Encoding.ASCII.GetBytes("ca.example.test")))); break;
                        case 65280: answer.Add(Rr(65280, ttl, new byte[] { 1, 2, 3 })); break;
                    }
                }
                if (answer.Count == 0 && authority.Count == 0 && (flags & 0x200) == 0) authority.Add(Rr(6, 40, Soa(), "example.test."));
                if (role == 3 && dnssec && name == "missing.example.test.")
                {
                    authority.Add(Rr(47, ttl, Cat(Name("next.example.test."), new byte[] { 0, 2, 0x60, 0 }), "before.example.test."));
                    authority.Add(Rr(50, ttl, new byte[] { 1, 0, 0, 0, 0, 1, 0xaf, 0, 1, 0x40 }, "hash.example.test."));
                    authority.Add(Rr(46, ttl, Signature(), "before.example.test."));
                    authority.Add(Rr(46, ttl, Signature(), "hash.example.test."));
                }
            }
            return Cat(Word(U16(query, 0)), Word(flags), Word(1), Word(answer.Count), Word(authority.Count), Word(additional.Count),
                query.Skip(12).Take(end - 12).ToArray(), Cat(answer.ToArray()), Cat(authority.ToArray()), Cat(additional.ToArray()));
        }

        public void Dispose()
        {
            tcp.Stop(); https?.Stop(); udp?.Dispose(); cert?.Dispose();
        }
    }
}
'@ -ErrorAction Stop
}
