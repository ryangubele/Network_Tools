using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;

namespace __NAMESPACE__
{
    public sealed class Handshake
    {
        public static byte[] ReadLeaf(string host, string serverName, int port, int timeoutMs, CancellationToken stop) =>
            Inspect(host, serverName, port, timeoutMs, stop).Leaf;

        internal static string ConnectedAddress(TcpClient client)
        {
            var endpoint = client.Client.RemoteEndPoint as IPEndPoint;
            if (endpoint == null)
                throw new IOException("The peer closed the connection before its address was available.");
            return endpoint.Address.ToString();
        }

        public byte[][] Presented { get; internal set; }
        public byte[][] StapledOcsp { get; internal set; }
        public byte[] Leaf { get; internal set; }
        public byte[][] IssuerCandidates { get; internal set; }
        public string Address { get; internal set; }
        public string Protocol { get; internal set; }
        public string CipherSuite { get; internal set; }
        public bool Succeeded { get; internal set; }
        public string Error { get; internal set; }
        public string CaptureError { get; internal set; }
        public bool HandshakeMayFetchIssuers { get; internal set; }

        public static Handshake Inspect(string host, string serverName, int port, int timeoutMs, CancellationToken stop, bool requestStaple = false)
        {
            StrictNetworkInput.Parse(serverName, "-ServerName", allowHostname: true, allowScope: false);
            using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop))
            {
                deadline.CancelAfter(timeoutMs);
                try { return InspectAsync(host, serverName, port, deadline.Token, requestStaple).GetAwaiter().GetResult(); }
                catch (OperationCanceledException) when (!stop.IsCancellationRequested)
                { throw new TimeoutException($"TLS handshake timed out after {timeoutMs} ms."); }
            }
        }

        private static async Task<Handshake> InspectAsync(string host, string name, int port, CancellationToken stop, bool requestStaple)
        {
            string probeError = null;
#if WINDOWS_PROBE
            if (Tls13.Available)
            {
                try { return await Tls13.Probe(host, name, port, stop, requestStaple).ConfigureAwait(false); }
                catch (Exception ex) when (ex is IOException || ex is AuthenticationException || ex is CryptographicException || ex is SocketException || ex is NotSupportedException)
                { probeError = ex.Message; }
            }
#endif

            var result = new Handshake();
            using (var client = await Connect(host, port, stop).ConfigureAwait(false))
            using (stop.Register(client.Dispose))
            using (var capture = new RecordCapture(client.GetStream()))
            using (var ssl = new SslStream(capture))
            {
                result.Address = ConnectedAddress(client);
                byte[][] callbackCertificates = null;
                var options = new SslClientAuthenticationOptions
                {
                    TargetHost = name,
                    AllowRenegotiation = false,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                    RemoteCertificateValidationCallback = (_, cert, chain, __) =>
                    {
                        if (cert != null) result.Leaf = cert.GetRawCertData();
                        if (chain != null)
                        {
                            var extra = chain.ChainPolicy.ExtraStore;
                            callbackCertificates = new byte[extra.Count][];
                            for (int i = 0; i < extra.Count; i++)
                            {
                                callbackCertificates[i] = extra[i].RawData;
                                extra[i].Dispose();
                            }
                            foreach (X509ChainElement item in chain.ChainElements) item.Certificate.Dispose();
                        }
                        return cert != null; // Inspection evaluates trust independently and sends no application data.
                    }
                };
                var policy = new X509ChainPolicy();
                var disableDownloads = typeof(X509ChainPolicy).GetProperty("DisableCertificateDownloads");
                var chainPolicy = typeof(SslClientAuthenticationOptions).GetProperty("CertificateChainPolicy");
                if (disableDownloads != null && chainPolicy != null)
                {
                    disableDownloads.SetValue(policy, true);
                    policy.RevocationMode = X509RevocationMode.NoCheck;
                    chainPolicy.SetValue(options, policy);
                }
                else result.HandshakeMayFetchIssuers = true;
                typeof(SslClientAuthenticationOptions).GetProperty("AllowTlsResume")?.SetValue(options, false);

                try
                {
                    await ssl.AuthenticateAsClientAsync(options, stop).ConfigureAwait(false);
                    result.Succeeded = true;
                    if (result.Leaf == null && ssl.RemoteCertificate != null) result.Leaf = ssl.RemoteCertificate.GetRawCertData();
                }
                catch (Exception ex) when (ex is IOException || ex is AuthenticationException || ex is ObjectDisposedException)
                {
                    stop.ThrowIfCancellationRequested();
                    result.Error = ex.Message;
                }

                capture.ReadHandshake(result);
                if (result.Protocol == "TLSv1.3" && RuntimeInformation.IsOSPlatform(OSPlatform.Linux) &&
                    result.Leaf != null && callbackCertificates != null)
                {
                    if (Environment.Version.Major == 11)
                    {
                        // The .NET 11 Linux callback passes the first peer entry separately as the leaf.
                        result.Presented = new byte[callbackCertificates.Length + 1][];
                        result.Presented[0] = result.Leaf;
                        callbackCertificates.CopyTo(result.Presented, 1);
                    }
                    else if (Environment.Version.Major < 11 && callbackCertificates.Length > 0 &&
                        callbackCertificates[0].AsSpan().SequenceEqual(result.Leaf))
                    {
                        // Earlier Linux runtimes put the full peer list in ExtraStore.
                        result.Presented = callbackCertificates;
                    }
                }
                result.IssuerCandidates = result.Presented ?? callbackCertificates ?? Array.Empty<byte[]>();
                if (result.Presented != null) result.Leaf = result.Presented[0];
                if (result.Leaf == null) throw new AuthenticationException("TLS handshake returned no certificates. " + result.Error);
                if (result.Presented == null)
                    result.CaptureError = probeError ?? "This platform TLS provider did not expose the peer's certificate list.";
                return result;
            }
        }

        internal static async Task<TcpClient> Connect(string host, int port, CancellationToken stop)
        {
            var client = new TcpClient();
            try
            {
                var address = StrictNetworkInput.Parse(host, "-ComputerName", allowHostname: true);
                using (stop.Register(client.Dispose))
                {
                    if (address != null) await client.ConnectAsync(address, port).ConfigureAwait(false);
                    else await client.ConnectAsync(host.Trim(), port).ConfigureAwait(false);
                }
                stop.ThrowIfCancellationRequested();
                return client;
            }
            catch
            {
                client.Dispose();
                stop.ThrowIfCancellationRequested();
                throw;
            }
        }

        internal void SetNegotiated(int version, int cipher)
        {
            Protocol = version == 0x0300 ? "SSLv3" : version == 0x0301 ? "TLSv1" : $"TLSv1.{version - 0x0301}";
            var suite = (TlsCipherSuite)cipher;
            CipherSuite = Enum.IsDefined(typeof(TlsCipherSuite), suite) ? suite.ToString() : $"0x{cipher:X4}";
        }
    }

    internal sealed class RecordCapture : Stream
    {
        private const int MaxCapture = 18 * 1024 * 1024;
        private readonly Stream stream;
        private readonly MemoryStream records = new MemoryStream();
        private bool captureFull;
        internal RecordCapture(Stream stream) { this.stream = stream; }

        internal void ReadHandshake(Handshake result)
        {
            var data = new TlsVector(records.ToArray());
            using (var handshake = new MemoryStream())
            {
                int offset = 0;
                bool stapling = false;
                while (data.Remaining >= 5)
                {
                    int type = data.Number(1);
                    data.Number(2);
                    int length = data.Number(2);
                    if (length > data.Remaining || type == 23 || (type == 20 && result.Protocol != "TLSv1.3")) break;
                    var body = data.Take(length);
                    if (type != 22) continue;
                    handshake.Write(body, 0, body.Length);
                    var messages = new TlsVector(handshake.GetBuffer(), offset, (int)handshake.Length - offset);
                    while (messages.Remaining >= 4)
                    {
                        int messageType = messages.Number(1);
                        int size = messages.Number(3);
                        if (size > messages.Remaining) break;
                        var message = messages.Take(size);
                        offset += 4 + size;
                        if (messageType == 2)
                        {
                            var hello = new ServerHello(message);
                            result.SetNegotiated(hello.Version, hello.Cipher);
                            stapling = hello.Extensions.TryGetValue(5, out var extension) && extension.Length == 0;
                        }
                        else if (messageType == 11 && result.Protocol != "TLSv1.3")
                        {
                            result.Presented = TlsVector.Certificates(message, false);
                            if (!stapling) return;
                        }
                        else if (result.Presented != null)
                        {
                            if (messageType == 22) result.StapledOcsp = new[] { TlsVector.OcspStatus(message) };
                            return;
                        }
                    }
                }
            }
        }

        private void Save(ReadOnlySpan<byte> bytes)
        {
            if (captureFull) return;
            if (bytes.Length > MaxCapture - records.Length) { captureFull = true; return; }
            records.Write(bytes);
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            int read = stream.Read(buffer, offset, count);
            Save(buffer.AsSpan(offset, read));
            return read;
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancel) =>
            ReadAsync(buffer.AsMemory(offset, count), cancel).AsTask();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancel = default)
        {
            int read = await stream.ReadAsync(buffer, cancel).ConfigureAwait(false);
            Save(buffer.Span.Slice(0, read));
            return read;
        }

        public override void Write(byte[] buffer, int offset, int count) => stream.Write(buffer, offset, count);
        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancel) => stream.WriteAsync(buffer, offset, count, cancel);
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancel = default) => stream.WriteAsync(buffer, cancel);
        public override bool CanRead => true;
        public override bool CanWrite => true;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() => stream.Flush();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        protected override void Dispose(bool disposing) { if (disposing) records.Dispose(); base.Dispose(disposing); }
    }

    internal sealed class TlsVector
    {
        private readonly byte[] data;
        private readonly int end;
        private int offset;
        internal TlsVector(byte[] data) : this(data, 0, data.Length) { }
        internal TlsVector(byte[] data, int offset, int length) { this.data = data; this.offset = offset; end = offset + length; }
        internal int Remaining => end - offset;

        internal int Number(int length)
        {
            Require(length);
            int number = 0;
            while (length-- > 0) number = (number << 8) | data[offset++];
            return number;
        }

        internal byte[] Take(int length)
        {
            Require(length);
            var value = data.AsSpan(offset, length).ToArray();
            offset += length;
            return value;
        }

        internal byte[] Vector(int lengthBytes) => Take(Number(lengthBytes));
        internal void RequireEnd() { if (Remaining != 0) throw new InvalidDataException("Unexpected bytes in TLS handshake message."); }
        private void Require(int length) { if (length < 0 || length > Remaining) throw new InvalidDataException("Truncated TLS handshake message."); }

        internal static byte[][] Certificates(byte[] message, bool tls13) =>
            Certificates(message, tls13, out _);

        internal static byte[] OcspStatus(byte[] message)
        {
            var status = new TlsVector(message);
            if (status.Remaining < 4 || status.Number(1) != 1) return null;
            int length = status.Number(3);
            return length > 0 && length <= 256 * 1024 && length == status.Remaining ? status.Take(length) : null;
        }

        internal static byte[][] Certificates(byte[] message, bool tls13, out byte[][] staples)
        {
            var body = new TlsVector(message);
            if (tls13 && body.Number(1) != 0) throw new InvalidDataException("Unexpected TLS server certificate request context.");
            var list = new TlsVector(body.Vector(3));
            body.RequireEnd();
            var certificates = new List<byte[]>();
            var statuses = new List<byte[]>();
            while (list.Remaining > 0)
            {
                var certificate = list.Vector(3);
                if (certificate.Length == 0) throw new InvalidDataException("Empty TLS certificate entry.");
                certificates.Add(certificate);
                if (tls13)
                {
                    var extensions = new TlsVector(list.Vector(2));
                    byte[] staple = null;
                    bool seen = false;
                    while (extensions.Remaining >= 4)
                    {
                        int type = extensions.Number(2);
                        int length = extensions.Number(2);
                        if (length > extensions.Remaining) { staple = null; break; }
                        var extension = extensions.Take(length);
                        if (type != 5) continue;
                        if (seen) { staple = null; break; }
                        staple = OcspStatus(extension);
                        seen = true;
                    }
                    statuses.Add(staple);
                }
            }
            if (certificates.Count == 0) throw new InvalidDataException("The peer sent an empty TLS certificate list.");
            staples = tls13 ? statuses.ToArray() : null;
            return certificates.ToArray();
        }
    }

    internal sealed class ServerHello
    {
        internal readonly int Version;
        internal readonly byte[] Random;
        internal readonly byte[] SessionId;
        internal readonly int Cipher;
        internal readonly Dictionary<int, byte[]> Extensions = new Dictionary<int, byte[]>();

        internal ServerHello(byte[] message)
        {
            var hello = new TlsVector(message);
            Version = hello.Number(2);
            Random = hello.Take(32);
            SessionId = hello.Vector(1);
            Cipher = hello.Number(2);
            if (hello.Number(1) != 0) throw new InvalidDataException("Unexpected TLS compression method.");
            if (hello.Remaining == 0) return;
            var extensions = new TlsVector(hello.Vector(2));
            hello.RequireEnd();
            while (extensions.Remaining > 0)
            {
                int type = extensions.Number(2);
                if (Extensions.ContainsKey(type)) throw new InvalidDataException("Duplicate TLS ServerHello extension.");
                Extensions.Add(type, extensions.Vector(2));
            }
            if (Extensions.TryGetValue(43, out var supportedVersion))
            {
                var selected = new TlsVector(supportedVersion);
                Version = selected.Number(2);
                selected.RequireEnd();
            }
        }
    }
}
