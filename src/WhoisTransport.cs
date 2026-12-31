using System;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace NetworkTools.Whois
{
    public sealed class HttpReply
    {
        public int Status { get; }
        public string Body { get; }
        public Uri Location { get; }

        internal HttpReply(int status, string body, Uri location)
        {
            Status = status;
            Body = body;
            Location = location;
        }
    }

    public static class LookupTransport
    {
        public const int MaxBodyBytes = 1024 * 1024;
        private static readonly Regex DisplayControls = new Regex(@"[\p{Cc}\p{Cf}\u2028\u2029]");
        private static readonly bool CanBlockIssuerDownloads =
            typeof(SslClientAuthenticationOptions).GetProperty("CertificateChainPolicy") != null &&
            typeof(X509ChainPolicy).GetProperty("DisableCertificateDownloads") != null;
        private static readonly HttpClient Http = CreateHttp();

        private static HttpClient CreateHttp()
        {
            var handler = new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                UseProxy = false,
                UseCookies = false,
                MaxResponseHeadersLength = 32,
                MaxResponseDrainSize = 0,
                PooledConnectionLifetime = TimeSpan.FromMinutes(2)
            };
            // On runtimes with an SSL chain policy, keep certificate-supplied URLs out of the network path.
            var chainPolicy = typeof(SslClientAuthenticationOptions).GetProperty("CertificateChainPolicy");
            var disableDownloads = typeof(X509ChainPolicy).GetProperty("DisableCertificateDownloads");
            if (CanBlockIssuerDownloads)
            {
                var policy = new X509ChainPolicy { RevocationMode = X509RevocationMode.NoCheck };
                policy.ApplicationPolicy.Add(new System.Security.Cryptography.Oid("1.3.6.1.5.5.7.3.1"));
                disableDownloads.SetValue(policy, true);
                chainPolicy.SetValue(handler.SslOptions, policy);
            }
            return new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
        }

        public static string Display(string text, bool multiline)
        {
            if (text == null) return null;
            return DisplayControls.Replace(text, match =>
            {
                char character = match.Value[0];
                if (multiline && (character == '\n' || character == '\t' ||
                    (character == '\r' && match.Index + 1 < text.Length && text[match.Index + 1] == '\n'))) return match.Value;
                return "\\u" + ((int)character).ToString("x4", CultureInfo.InvariantCulture);
            });
        }

        public static IPAddress NetworkAddress(IPAddress address, int bits)
        {
            byte[] bytes = address.GetAddressBytes();
            if (bits < 0 || bits > bytes.Length * 8) throw new ArgumentOutOfRangeException(nameof(bits));
            int fullBytes = bits / 8;
            if (fullBytes < bytes.Length)
            {
                int remaining = bits % 8;
                if (remaining != 0) bytes[fullBytes++] &= (byte)(0xff << (8 - remaining));
                Array.Clear(bytes, fullBytes, bytes.Length - fullBytes);
            }
            return new IPAddress(bytes);
        }

        public static bool IsPublic(IPAddress address)
        {
            if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
            byte[] b = address.GetAddressBytes();
            if (address.AddressFamily == AddressFamily.InterNetwork)
            {
                return b[0] != 0 && b[0] != 10 && b[0] != 127 && b[0] < 224 &&
                    !(b[0] == 100 && (b[1] & 0xc0) == 64) &&
                    !(b[0] == 169 && b[1] == 254) &&
                    !(b[0] == 172 && (b[1] & 0xf0) == 16) &&
                    !(b[0] == 192 && (b[1] == 168 || (b[1] == 0 && (b[2] == 0 || b[2] == 2)) ||
                        (b[1] == 88 && b[2] == 99))) &&
                    !(b[0] == 198 && (b[1] == 18 || b[1] == 19 || (b[1] == 51 && b[2] == 100))) &&
                    !(b[0] == 203 && b[1] == 0 && b[2] == 113);
            }
            // Require IPv6 global unicast and exclude special-use and transition prefixes in that space.
            return address.ScopeId == 0 && (b[0] & 0xe0) == 0x20 &&
                !(b[0] == 0x20 && b[1] == 0x02) &&
                !(b[0] == 0x20 && b[1] == 0x01 && (b[2] < 2 || (b[2] == 0x0d && b[3] == 0xb8))) &&
                !(b[0] == 0x3f && b[1] == 0xff && (b[2] & 0xf0) == 0);
        }

        private static async Task<T> UntilStopped<T>(Task<T> pending, CancellationToken stop)
        {
            var cancelled = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            using (stop.Register(() => cancelled.TrySetResult(true)))
            {
                if (await Task.WhenAny(pending, cancelled.Task).ConfigureAwait(false) == pending)
                    return await pending.ConfigureAwait(false);
                _ = pending.ContinueWith(task => { _ = task.Exception; }, CancellationToken.None,
                    TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
                throw new OperationCanceledException(stop);
            }
        }

        private static async Task<IPAddress[]> Resolve(string host, bool publicOnly, CancellationToken stop)
        {
            stop.ThrowIfCancellationRequested();
            IPAddress[] addresses;
            if (IPAddress.TryParse(host, out IPAddress literal))
                addresses = new[] { literal };
            else
            {
                // Fully qualify remotely supplied names to avoid local DNS search suffixes.
                if (publicOnly && !host.TrimEnd('.').Contains("."))
                    throw new InvalidDataException("An automatic referral needs a public server name or address.");
                string name = publicOnly ? host.TrimEnd('.') + "." : host;
                addresses = await UntilStopped(Dns.GetHostAddressesAsync(name), stop).ConfigureAwait(false);
            }
            var allowed = addresses.Select(ip => ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip)
                .Where(ip => !publicOnly || IsPublic(ip)).Distinct().Take(8).ToArray();
            if (allowed.Length == 0)
                throw new InvalidDataException(publicOnly ? "The server has no allowed public address." : "The server has no address.");
            return allowed;
        }

        private static async Task<string> ReadBody(Stream stream, CancellationToken stop)
        {
            using (var body = new MemoryStream())
            {
                var buffer = new byte[8192];
                int count;
                while ((count = await stream.ReadAsync(buffer, 0, buffer.Length, stop).ConfigureAwait(false)) != 0)
                {
                    if (body.Length + count > MaxBodyBytes)
                        throw new InvalidDataException("The registration response exceeds 1 MiB.");
                    body.Write(buffer, 0, count);
                }
                return Encoding.UTF8.GetString(body.ToArray());
            }
        }

        public static async Task<HttpReply> ReadHttp(Uri uri, bool publicOnly, CancellationToken stop)
        {
            if (uri.Scheme == Uri.UriSchemeHttps && !CanBlockIssuerDownloads)
                throw new PlatformNotSupportedException("HTTPS RDAP requires a runtime that can disable certificate issuer downloads.");
            var addresses = await Resolve(uri.IdnHost, publicOnly, stop).ConfigureAwait(false);
            Exception failure = null;
            foreach (var address in addresses)
            {
                stop.ThrowIfCancellationRequested();
                var pinned = new UriBuilder(uri) { Host = address.ToString() }.Uri;
                using (var request = new HttpRequestMessage(HttpMethod.Get, pinned))
                {
                    // SocketsHttpHandler takes its TLS target name from Host and connects to RequestUri.
                    request.Headers.Host = new UriBuilder(uri) { Host = uri.IdnHost.TrimEnd('.') }.Uri.Authority;
                    request.Headers.Accept.ParseAdd("application/rdap+json, application/json");
                    request.Headers.AcceptEncoding.ParseAdd("identity");
                    HttpResponseMessage response;
                    try
                    {
                        response = await Http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, stop).ConfigureAwait(false);
                    }
                    catch (HttpRequestException error)
                    {
                        failure = error;
                        continue;
                    }
                    using (response)
                    {
                        int status = (int)response.StatusCode;
                        if ((status >= 300 && status < 400) || (status != 404 && status != 410 && !response.IsSuccessStatusCode))
                            return new HttpReply(status, null, response.Headers.Location);
                        if (response.Content.Headers.ContentLength > MaxBodyBytes)
                            throw new InvalidDataException("The registration response exceeds 1 MiB.");
                        using (var stream = await UntilStopped(response.Content.ReadAsStreamAsync(), stop).ConfigureAwait(false))
                        using (stop.Register(() => stream.Dispose()))
                            return new HttpReply(status, await ReadBody(stream, stop).ConfigureAwait(false), null);
                    }
                }
            }
            throw new HttpRequestException("Could not connect to the RDAP server.", failure);
        }

        public static async Task<string> ReadWhois(string host, int port, string query, CancellationToken stop, bool publicOnly)
        {
            var addresses = await Resolve(host, publicOnly, stop).ConfigureAwait(false);
            Exception failure = null;
            foreach (var address in addresses)
            {
                stop.ThrowIfCancellationRequested();
                using (var client = new TcpClient(address.AddressFamily))
                using (stop.Register(() => client.Dispose()))
                {
                    try { await client.ConnectAsync(address, port).ConfigureAwait(false); }
                    catch (SocketException error) when (!stop.IsCancellationRequested)
                    {
                        failure = error;
                        continue;
                    }
                    using (var stream = client.GetStream())
                    {
                        byte[] line = Encoding.ASCII.GetBytes(query + "\r\n");
                        await stream.WriteAsync(line, 0, line.Length, stop).ConfigureAwait(false);
                        return await ReadBody(stream, stop).ConfigureAwait(false);
                    }
                }
            }
            throw new IOException("Could not connect to the WHOIS server.", failure);
        }
    }
}
