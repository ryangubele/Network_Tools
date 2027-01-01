using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;

namespace __NAMESPACE__
{
    public static class CertificateRevocation
    {
        private const int OcspLimit = 256 * 1024;
        private const int CrlLimit = 20 * 1024 * 1024;
        private const int RedirectLimit = 3;
        private const int UrlsPerSource = 3;

        public static async Task<RevocationResult[]> Check(byte[][] trustedPath, Handshake handshake, string serverName,
            int port, int timeoutMs, CancellationToken stop)
        {
            using (var handler = new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                UseProxy = false,
                UseCookies = false,
                MaxResponseHeadersLength = 16,
                ConnectTimeout = TimeSpan.FromMilliseconds(Math.Min(timeoutMs, 1500))
            })
            using (var http = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan })
            using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop))
            {
                deadline.CancelAfter(timeoutMs);
                var results = new List<RevocationResult>();
                var now = DateTimeOffset.UtcNow;
                var crls = new Dictionary<Uri, byte[]>();
                byte[] fallbackStaple = null;
                bool loopback = IPAddress.TryParse(handshake?.Address, out var peer) && IPAddress.IsLoopback(Normalize(peer));
                if (trustedPath.Length > 1 && handshake?.Protocol == "TLSv1.2" &&
                    (handshake.StapledOcsp == null || handshake.StapledOcsp.Length == 0 || handshake.StapledOcsp[0] == null))
                {
                    using (var probeDeadline = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token))
                    {
                        probeDeadline.CancelAfter(Math.Min(timeoutMs, 1500));
                        try { fallbackStaple = await ReadTls12Staple(handshake, serverName, port, probeDeadline.Token).ConfigureAwait(false); }
                        catch (Exception ex) when (IsReadFailure(ex) || ex is ObjectDisposedException)
                        { stop.ThrowIfCancellationRequested(); }
                    }
                }

                // The final element is the already trusted anchor, never a network-selected issuer.
                for (int i = 0; i + 1 < trustedPath.Length; i++)
                {
                    stop.ThrowIfCancellationRequested();
#pragma warning disable SYSLIB0057 // PowerShell 7.0 uses .NET Core 3.1.
                    using (var certificate = new X509Certificate2(trustedPath[i]))
                    using (var issuer = new X509Certificate2(trustedPath[i + 1]))
#pragma warning restore SYSLIB0057
                    {
                        var staple = i == 0 && fallbackStaple != null ? fallbackStaple : StapleFor(handshake, trustedPath[i]);
                        RevocationResult result;
                        if (certificate.NotAfter.ToUniversalTime() <= now.UtcDateTime)
                            result = new RevocationResult { Status = "NotApplicable", Detail = "The certificate has expired." };
                        else
                        {
                            result = await CheckOne(http, certificate, issuer, staple, crls, loopback, now, deadline.Token).ConfigureAwait(false);
                            if (i == 0 && result.Status == "Unknown" && staple == null && handshake?.Protocol == "TLSv1.3" &&
                                handshake.StapledOcsp == null)
                                result.Detail = "The platform did not expose a TLS 1.3 staple. " + result.Detail;
                        }
                        result.Fingerprint = certificate.GetCertHashString(HashAlgorithmName.SHA256);
                        result.Name = certificate.GetNameInfo(X509NameType.SimpleName, false);
                        results.Add(result);
                    }
                }
                stop.ThrowIfCancellationRequested();
                return results.ToArray();
            }
        }

        private static byte[] StapleFor(Handshake handshake, byte[] certificate)
        {
            if (handshake?.StapledOcsp == null || handshake.Presented == null) return null;
            for (int i = 0; i < handshake.StapledOcsp.Length && i < handshake.Presented.Length; i++)
                if (handshake.StapledOcsp[i] != null && handshake.Presented[i].AsSpan().SequenceEqual(certificate))
                    return handshake.StapledOcsp[i];
            return null;
        }

        private static async Task<byte[]> ReadTls12Staple(Handshake handshake, string name, int port, CancellationToken stop)
        {
            // Probe the IP already inspected, and use its response only for the exact same leaf.
            using (var client = await Handshake.Connect(handshake.Address, port, stop).ConfigureAwait(false))
            using (stop.Register(client.Dispose))
            {
                var stream = client.GetStream();
                var hello = KeyExchangeProbe.ClientHello(name, new[] { 29, 23, 24, 25 }, false, true);
                await stream.WriteAsync(hello, 0, hello.Length, stop).ConfigureAwait(false);
                using (var buffer = new MemoryStream())
                {
                    var header = new byte[5];
                    int messageOffset = 0;
                    bool foundLeaf = false;
                    bool offered = false;
                    while (buffer.Length < 2 * 1024 * 1024)
                    {
                        await ReadExactly(stream, header, stop).ConfigureAwait(false);
                        int length = header[3] * 256 + header[4];
                        if (header[0] != 22 || length == 0 || length > 16384) return null;
                        var record = new byte[length];
                        await ReadExactly(stream, record, stop).ConfigureAwait(false);
                        buffer.Write(record, 0, length);
                        var messages = new TlsVector(buffer.GetBuffer(), messageOffset, (int)buffer.Length - messageOffset);
                        while (messages.Remaining >= 4)
                        {
                            int type = messages.Number(1);
                            int size = messages.Number(3);
                            if (size > messages.Remaining) break;
                            var message = messages.Take(size);
                            messageOffset += size + 4;
                            if (type == 2)
                            {
                                var helloReply = new ServerHello(message);
                                offered = helloReply.Extensions.TryGetValue(5, out var status) && status.Length == 0;
                                if (!offered || helloReply.Version != 0x0303) return null;
                            }
                            else if (type == 11 && offered)
                            {
                                foundLeaf = TlsVector.Certificates(message, false)[0].AsSpan().SequenceEqual(handshake.Leaf);
                                if (!foundLeaf) return null;
                            }
                            else if (type == 22 && foundLeaf) return TlsVector.OcspStatus(message);
                            else return null;
                        }
                    }
                    return null;
                }
            }
        }

        private static async Task ReadExactly(Stream stream, byte[] bytes, CancellationToken stop)
        {
            for (int offset = 0; offset < bytes.Length;)
            {
                int read = await stream.ReadAsync(bytes, offset, bytes.Length - offset, stop).ConfigureAwait(false);
                if (read == 0) throw new EndOfStreamException();
                offset += read;
            }
        }

        private static async Task<RevocationResult> CheckOne(HttpClient http, X509Certificate2 certificate, X509Certificate2 issuer,
            byte[] staple, Dictionary<Uri, byte[]> crls, bool loopback, DateTimeOffset now, CancellationToken stop)
        {
            var issues = new List<string>();
            if (staple != null)
            {
                try
                {
                    var status = RevocationWire.ReadOcsp(staple, certificate, issuer, now, stop);
                    if (status.Status != "Unknown") { status.Method = "Stapled OCSP"; return status; }
                    issues.Add(status.Detail);
                }
                catch (Exception ex) when (IsReadFailure(ex)) { issues.Add("Stapled OCSP: " + ex.Message); }
            }
            try
            {
                int count = 0;
                foreach (var uri in RevocationWire.OcspUrls(certificate))
                {
                    if (++count > UrlsPerSource || stop.IsCancellationRequested) break;
                    try
                    {
                        var request = RevocationWire.OcspRequest(certificate, issuer);
                        var getUrl = new UriBuilder(uri) { Path = uri.AbsolutePath.TrimEnd('/') + "/" + Uri.EscapeDataString(Convert.ToBase64String(request)) }.Uri;
                        bool useGet = getUrl.AbsoluteUri.Length <= 255;
                        var payload = await Download(http, useGet ? getUrl : uri, useGet ? null : request,
                            OcspLimit, loopback, stop).ConfigureAwait(false);
                        var status = RevocationWire.ReadOcsp(payload, certificate, issuer, now, stop);
                        if (status.Status != "Unknown") { status.Method = "OCSP"; return status; }
                        issues.Add(status.Detail);
                    }
                    catch (Exception ex) when (IsReadFailure(ex)) { issues.Add("OCSP: " + ex.Message); }
                }
            }
            catch (InvalidDataException ex) { issues.Add("OCSP URLs: " + ex.Message); }

            try
            {
                int count = 0;
                foreach (var uri in RevocationWire.CrlUrls(certificate))
                {
                    if (++count > UrlsPerSource || stop.IsCancellationRequested) break;
                    try
                    {
                        if (!crls.TryGetValue(uri, out var payload))
                        {
                            payload = await Download(http, uri, null, CrlLimit, loopback, stop).ConfigureAwait(false);
                            if (crls.Count == 0) crls.Add(uri, payload);
                        }
                        var status = RevocationWire.ReadCrl(payload, certificate, issuer, uri, now, stop);
                        status.Method = "CRL";
                        return status;
                    }
                    catch (Exception ex) when (IsReadFailure(ex)) { issues.Add("CRL: " + ex.Message); }
                }
            }
            catch (InvalidDataException ex) { issues.Add("CRL URLs: " + ex.Message); }

            if (stop.IsCancellationRequested) issues.Add("The revocation check reached its timeout.");
            if (issues.Count == 0) issues.Add("The certificate did not provide an available OCSP responder or CRL.");
            return new RevocationResult { Status = "Unknown", Detail = string.Join(" ", issues) };
        }

        private static bool IsReadFailure(Exception ex) =>
            ex is IOException || ex is InvalidDataException || ex is CryptographicException || ex is HttpRequestException ||
            ex is SocketException || ex is OperationCanceledException || ex is NotSupportedException ||
            ex is FormatException || ex is ArgumentException;

        private static async Task<byte[]> Download(HttpClient http, Uri uri, byte[] body, int limit, bool loopback, CancellationToken stop)
        {
            bool fromPublicAddress = false;
            for (int redirects = 0; redirects <= RedirectLimit; redirects++)
            {
                stop.ThrowIfCancellationRequested();
                if (uri.Scheme != "http" || uri.UserInfo.Length != 0 || uri.Fragment.Length != 0)
                    throw new InvalidDataException("Only HTTP revocation endpoints without credentials or fragments are supported.");
                var literal = StrictNetworkInput.Parse(uri.IdnHost, "revocation endpoint", allowHostname: true, allowScope: false);
                var addresses = literal != null ? new[] { literal } : await Resolve(uri.IdnHost, stop).ConfigureAwait(false);
                var result = await SendToVettedAddress(http, uri, body, addresses, loopback, fromPublicAddress, stop).ConfigureAwait(false);
                using (var response = result.Response)
                {
                    fromPublicAddress |= result.IsPublic;
                    int status = (int)response.StatusCode;
                    if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308)
                    {
                        if (response.Headers.Location == null || !Uri.TryCreate(uri, response.Headers.Location, out var location))
                            throw new InvalidDataException("The revocation endpoint returned an invalid redirect.");
                        if (body != null && status != 307 && status != 308)
                            throw new InvalidDataException("The OCSP responder redirected a POST without preserving the request.");
                        uri = location;
                        continue;
                    }
                    if (status != 200) throw new InvalidDataException($"The revocation endpoint returned HTTP {status}.");
                    if (response.Content.Headers.ContentLength > limit)
                        throw new InvalidDataException("The revocation response exceeds its size limit.");
                    using (var stream = await response.Content.ReadAsStreamAsync().ConfigureAwait(false))
                    using (var data = new MemoryStream())
                    {
                        var buffer = new byte[8192];
                        int read;
                        while ((read = await stream.ReadAsync(buffer, 0, buffer.Length, stop).ConfigureAwait(false)) != 0)
                        {
                            if (read > limit - data.Length) throw new InvalidDataException("The revocation response exceeds its size limit.");
                            data.Write(buffer, 0, read);
                        }
                        return data.ToArray();
                    }
                }
            }
            throw new InvalidDataException("The revocation endpoint redirected too many times.");
        }

        private static async Task<(HttpResponseMessage Response, bool IsPublic)> SendToVettedAddress(HttpClient http, Uri uri,
            byte[] body, IPAddress[] addresses, bool loopback, bool fromPublicAddress, CancellationToken stop)
        {
            Exception failure = null;
            foreach (var candidate in addresses)
            {
                stop.ThrowIfCancellationRequested();
                var address = Normalize(candidate);
                int kind = AddressKind(address, loopback);
                if (kind == 0 || (fromPublicAddress && kind != 2)) continue;
                // Keep the virtual host but connect to the exact IP we checked, including after a redirect.
                var target = new UriBuilder(uri) { Host = address.ToString() }.Uri;
                using (var request = new HttpRequestMessage(body == null ? HttpMethod.Get : HttpMethod.Post, target))
                {
                    request.Headers.Host = uri.Authority;
                    request.Headers.AcceptEncoding.ParseAdd("identity");
                    if (body != null)
                    {
                        request.Content = new ByteArrayContent(body);
                        request.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/ocsp-request");
                    }
                    try
                    {
                        var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, stop).ConfigureAwait(false);
                        return (response, kind == 2);
                    }
                    catch (Exception ex) when (!stop.IsCancellationRequested && (ex is OperationCanceledException ||
                        (ex is HttpRequestException && (ex.GetBaseException() is SocketException || ex.GetBaseException() is TimeoutException))))
                    { failure = ex; }
                }
            }
            if (failure != null) throw new HttpRequestException("The revocation endpoint could not be reached at an allowed address.", failure);
            throw new InvalidDataException("The revocation endpoint did not resolve to an allowed address.");
        }

        private static async Task<IPAddress[]> Resolve(string name, CancellationToken stop)
        {
            var lookup = Dns.GetHostAddressesAsync(name);
            var cancelled = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            using (stop.Register(() => cancelled.TrySetResult(true)))
            {
                if (await Task.WhenAny(lookup, cancelled.Task).ConfigureAwait(false) == lookup)
                    return await lookup.ConfigureAwait(false);
                _ = lookup.ContinueWith(task => { _ = task.Exception; }, CancellationToken.None,
                    TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
                throw new OperationCanceledException(stop);
            }
        }

        private static IPAddress Normalize(IPAddress address) => address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;

        // 0 blocked, 1 private, 2 public.
        private static int AddressKind(IPAddress address, bool loopback)
        {
            if (IPAddress.IsLoopback(address)) return loopback ? 1 : 0;
            var bytes = address.GetAddressBytes();
            if (address.AddressFamily == AddressFamily.InterNetwork)
            {
                if (bytes[0] == 0 || bytes[0] >= 224 || (bytes[0] == 169 && bytes[1] == 254)) return 0;
                if (bytes[0] == 10 || (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] < 32) ||
                    (bytes[0] == 192 && bytes[1] == 168) || (bytes[0] == 100 && (bytes[1] & 0xc0) == 0x40)) return 1;
                return 2;
            }
            if (address.IsIPv6LinkLocal || address.IsIPv6Multicast || address.Equals(IPAddress.IPv6Any) || address.ScopeId != 0 ||
                (bytes[0] == 0xfd && bytes[1] == 0 && bytes[2] == 0x0e && bytes[3] == 0xc2)) return 0;
            if ((bytes[0] & 0xfe) == 0xfc) return 1;
            return (bytes[0] & 0xe0) == 0x20 ? 2 : 0;
        }
    }
}
