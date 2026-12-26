using System;
using System.Threading.Channels;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace NetworkTools.Traces
{
    internal static class Identity
    {
        internal static string Fingerprint(X509Certificate certificate)
        {
            using (var sha = SHA256.Create())
                return BitConverter.ToString(sha.ComputeHash(certificate.GetRawCertData())).Replace("-", "");
        }

        internal static X509Certificate2 Load(bool temporary, string expected = null)
        {
            const string subject = "CN=Network Tools Traceroute";
            using (var store = new X509Store(StoreName.My, StoreLocation.CurrentUser))
            {
                if (!temporary)
                {
                    store.Open(OpenFlags.ReadWrite);
                    X509Certificate2 selected = null;
                    foreach (var item in store.Certificates.Find(X509FindType.FindBySubjectDistinguishedName, subject, false))
                    {
                        if (item.HasPrivateKey && item.NotBefore <= DateTime.Now && item.NotAfter > DateTime.Now &&
                            PeerCertificatePolicy.MatchesProfile(item) && (expected == null || expected == Fingerprint(item)) &&
                            (selected == null || item.NotAfter > selected.NotAfter))
                        {
                            selected?.Dispose();
                            selected = item;
                        }
                        else item.Dispose();
                    }
                    if (selected != null) return selected;
                    if (expected != null) throw new InvalidOperationException(
                        "The saved traceroute identity is missing or expired. Restore its certificate and private key in your personal certificate store.");
                    // .NET refuses a certificate folder that another user created, so root must not create it for someone else.
                    var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
                    if (UserFiles.OtherOwner(home) != null)
                        throw new InvalidOperationException("Root can't create the traceroute identity in " + home +
                            ", which belongs to another user. Run Get-NetworkToolsPeer -Local once without sudo, then try again.");
                }
                using (var key = RSA.Create(2048))
                {
                    var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                    using (var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(5)))
                    {
                        var bytes = cert.Export(X509ContentType.Pfx);
                        try
                        {
#pragma warning disable SYSLIB0057
                            var saved = new X509Certificate2(bytes, (string)null, temporary ?
                                X509KeyStorageFlags.DefaultKeySet : X509KeyStorageFlags.PersistKeySet);
#pragma warning restore SYSLIB0057
                            if (!temporary) store.Add(saved);
                            return saved;
                        }
                        finally { Array.Clear(bytes, 0, bytes.Length); }
                    }
                }
            }
        }
    }

    // A fixed vocabulary. A peer can request only a bounded trace to one literal address.
    internal sealed class Message
    {
        public Message() {}
        public string Kind { get; set; }
        public string Name { get; set; }
        public bool Command { get; set; }
        public string Id { get; set; }
        public string Target { get; set; }
        public int Rounds { get; set; }
        public long After { get; set; }
        public string Probe { get; set; }

        public int Hops { get; set; }
        public int Timeout { get; set; }
        public Sample Point { get; set; }
        public string State { get; set; }
        // Local delivery permission only. Never serialized or supplied by the peer.
        internal CancellationToken Delivery { get; set; }
    }

    internal sealed class Wire : IDisposable
    {
        readonly TcpClient socket;
        // Allow simultaneous control bursts across all 16 exchanges. Replayed
        // and live samples have their own per-exchange allowance in the hub.
        internal readonly TraceAllowance Controls = new TraceAllowance(256, 64);
        readonly Channel<(Message Message, Sample[] Batch)> outgoing =
            Channel.CreateBounded<(Message, Sample[])>(new BoundedChannelOptions(1024) { SingleReader = true });
        SslStream tls;
        int closed;
        volatile bool discardPending;
        // Nothing more is sent, but the connection stays open briefly for messages in transit.
        volatile bool ending;
        internal bool Ending => ending;
        internal static int CloseWait = 1000;
        volatile bool closeAtOnce;
        readonly TaskCompletionSource<bool> done = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        readonly TaskCompletionSource<bool> sent = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        public Task Sent => sent.Task;
        public string Key { get; private set; }
        public string Address => (socket.Client.RemoteEndPoint as IPEndPoint)?.Address.ToString() ??
            throw new IOException("The peer closed the connection before its address was available.");
        public string LocalAddress => ((IPEndPoint)socket.Client.LocalEndPoint).Address.ToString();

        public Wire(TcpClient socket) { this.socket = socket; }

        public async Task Negotiate(X509Certificate2 identity, bool inbound)
        {
            using (var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8)))
            using (deadline.Token.Register(Dispose))
            {
                await Authenticate(identity, inbound, deadline.Token).ConfigureAwait(false);
                await ExchangeVersion().ConfigureAwait(false);
                deadline.Token.ThrowIfCancellationRequested();
            }
        }

        async Task Authenticate(X509Certificate2 identity, bool inbound, CancellationToken token)
        {
            socket.NoDelay = true;
            bool localChain = PeerCertificatePolicy.HasLocalChainPolicy;
            var versions = localChain ? SslProtocols.Tls12 | SslProtocols.Tls13 : SslProtocols.Tls12;
            Stream stream = socket.GetStream();
            var filter = localChain ? null : new PeerCertificateStream(stream);
            // TLS verifies possession. The operators approve the certificate fingerprints after authentication.
            tls = new SslStream(filter ?? stream, false, PeerCertificatePolicy.Validate);
            // Require a fresh certificate exchange on reconnect, including with the legacy TLS filter.
            // Some runtimes lose mutual authentication on a resumed session.
            if (inbound)
            {
                var options = new SslServerAuthenticationOptions
                {
                    ServerCertificate = identity,
                    ClientCertificateRequired = true,
                    EnabledSslProtocols = versions,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                    AllowRenegotiation = false
                };
                typeof(SslServerAuthenticationOptions).GetProperty("AllowTlsResume")?.SetValue(options, false);
                if (localChain) PeerCertificatePolicy.Configure(options);
                await tls.AuthenticateAsServerAsync(options, token).ConfigureAwait(false);
            }
            else
            {
                var options = new SslClientAuthenticationOptions
                {
                    TargetHost = "network-tools-trace",
                    ClientCertificates = new X509CertificateCollection { identity },
                    LocalCertificateSelectionCallback = (sender, host, local, remote, issuers) => identity,
                    EnabledSslProtocols = versions,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                    AllowRenegotiation = false
                };
                typeof(SslClientAuthenticationOptions).GetProperty("AllowTlsResume")?.SetValue(options, false);
                if (localChain) PeerCertificatePolicy.Configure(options);
                await tls.AuthenticateAsClientAsync(options, token).ConfigureAwait(false);
            }
            filter?.CompleteHandshake();
            if (!tls.IsMutuallyAuthenticated || !tls.IsEncrypted || tls.RemoteCertificate == null)
                throw new AuthenticationException("Mutual peer authentication is required.");
            Key = Identity.Fingerprint(tls.RemoteCertificate);
        }

        // Agree on the control protocol before displaying a pairing prompt.
        internal const int ProtocolVersion = 1;
        async Task ExchangeVersion()
        {
            var hello = System.Text.Encoding.ASCII.GetBytes("NetworkTools/Traceroute/" + ProtocolVersion + "\n");
            var received = new byte[hello.Length];
            await tls.WriteAsync(hello, 0, hello.Length).ConfigureAwait(false);
            await ReadExact(received).ConfigureAwait(false);
            if (!received.AsSpan().SequenceEqual(hello))
                throw new InvalidDataException("Incompatible traceroute protocol. Update both peers.");
        }

        public void Send(Message message) => Queue(message, null);

        // A full queue means the peer has stopped reading.
        void Queue(Message message, Sample[] batch)
        {
            if (!outgoing.Writer.TryWrite((message, batch)) && !ending) Dispose();
        }

        // One bounded history snapshot occupies one queue slot. The single
        // writer preserves its order relative to approval, live samples and end.
        internal void Replay(string id, Sample[] batch, CancellationToken delivery) =>
            Queue(new Message { Kind = "sample", Id = id, Delivery = delivery }, batch);

        public void Disconnect(bool discard = false, bool wait = true)
        {
            if (discard) discardPending = true;
            if (!wait) closeAtOnce = true;
            Send(new Message { Kind = "disconnect" });
            ending = true;
            outgoing.Writer.TryComplete();
        }

        async Task ReadExact(byte[] bytes)
        {
            int offset = 0;
            while (offset < bytes.Length)
            {
                int read = await tls.ReadAsync(bytes, offset, bytes.Length - offset).ConfigureAwait(false);
                if (read == 0) throw new EndOfStreamException();
                offset += read;
            }
        }

        public async Task Receive(Action<Message> handle)
        {
            var prefix = new byte[4];
            while (true)
            {
                using (var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(45)))
                using (deadline.Token.Register(Dispose))
                {
                    await ReadExact(prefix).ConfigureAwait(false);
                    int length = IPAddress.NetworkToHostOrder(BitConverter.ToInt32(prefix, 0));
                    if (length < 2 || length > 2048) throw new InvalidDataException();
                    var payload = new byte[length];
                    await ReadExact(payload).ConfigureAwait(false);
                    var message = JsonSerializer.Deserialize<Message>(payload);
                    if (message == null) throw new InvalidDataException();
                    handle(message);
                }
            }
        }

        public async Task WriteLoop()
        {
            try
            {
                var heartbeat = new Message { Kind = "keepalive" };
                while (Volatile.Read(ref closed) == 0)
                {
                    if (!outgoing.Reader.TryRead(out var item))
                    {
                        using (var idle = new CancellationTokenSource(TimeSpan.FromSeconds(10)))
                        {
                            try
                            {
                                if (!await outgoing.Reader.WaitToReadAsync(idle.Token).ConfigureAwait(false)) break;
                                continue;
                            }
                            catch (OperationCanceledException) { item = (heartbeat, null); }
                        }
                    }
                    for (int i = 0; i < (item.Batch?.Length ?? 1); i++)
                    {
                        if (item.Batch != null)
                        {
                            if (i > 0 && i % 64 == 0) await Task.Delay(10).ConfigureAwait(false);
                            item.Message.Point = item.Batch[i];
                        }
                        var bytes = JsonSerializer.SerializeToUtf8Bytes(item.Message);
                        var prefix = BitConverter.GetBytes(IPAddress.HostToNetworkOrder(bytes.Length));
                        using (var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10)))
                        using (deadline.Token.Register(Dispose))
                        {
                            // Revocation can happen during a paced replay. Finish an
                            // in-flight frame, but discard the remaining samples.
                            if ((discardPending && item.Message.Kind != "disconnect") ||
                                item.Message.Delivery.IsCancellationRequested) break;
                            await tls.WriteAsync(prefix, 0, prefix.Length).ConfigureAwait(false);
                            await tls.WriteAsync(bytes, 0, bytes.Length).ConfigureAwait(false);
                        }
                    }
                }
            }
            catch (IOException) { }
            catch (SocketException) { }
            catch (ObjectDisposedException) { }
            finally
            {
                // Closing now could lose the last messages in either direction. After a failed write,
                // read what already arrived. After a disconnect, let the peer read it and close first.
                ending = true;
                outgoing.Writer.TryComplete();
                if (!closeAtOnce) await Task.WhenAny(done.Task, Task.Delay(CloseWait)).ConfigureAwait(false);
                Dispose();
                sent.TrySetResult(true);
            }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref closed, 1) != 0) return;
            outgoing.Writer.TryComplete();
            socket.Dispose();
            tls?.Dispose();
            done.TrySetResult(true);
        }
    }

    internal static class PeerCertificatePolicy
    {
        // The module is compiled on the installed PowerShell runtime, including versions before these properties.
        static readonly System.Reflection.PropertyInfo serverPolicy = typeof(SslServerAuthenticationOptions).GetProperty("CertificateChainPolicy");
        static readonly System.Reflection.PropertyInfo clientPolicy = typeof(SslClientAuthenticationOptions).GetProperty("CertificateChainPolicy");
        static readonly System.Reflection.PropertyInfo disableDownloads = typeof(X509ChainPolicy).GetProperty("DisableCertificateDownloads");

        internal static bool HasLocalChainPolicy => serverPolicy != null && clientPolicy != null && disableDownloads != null &&
            !(AppContext.TryGetSwitch("NetworkTools.Traces.UseLegacyCertificatePolicy", out var legacy) && legacy);

        internal static void Configure(SslServerAuthenticationOptions options) => serverPolicy.SetValue(options, LocalChain());
        internal static void Configure(SslClientAuthenticationOptions options) => clientPolicy.SetValue(options, LocalChain());

        static X509ChainPolicy LocalChain()
        {
            var policy = new X509ChainPolicy { RevocationMode = X509RevocationMode.NoCheck };
            disableDownloads.SetValue(policy, true);
            return policy;
        }

        internal static bool Validate(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors) =>
            certificate is X509Certificate2 peer && MatchesProfile(peer);

        // Identity.Load creates extension-free, self-issued certificates. Pairing does not use CA trust.
        internal static bool MatchesProfile(X509Certificate2 certificate) => certificate.Extensions.Count == 0 &&
            certificate.SubjectName.RawData.AsSpan().SequenceEqual(certificate.IssuerName.RawData);
    }

    // On older runtimes, SslStream builds a chain before invoking the validation callback.
    // Screen plaintext TLS 1.2 certificate messages before SslStream receives their final bytes.
    sealed class PeerCertificateStream : Stream
    {
        const byte ChangeCipherSpec = 20, Alert = 21, Handshake = 22, ApplicationData = 23;
        const byte Certificate = 11;
        const int RecordHeader = 5, HandshakeHeader = 4, MaxHandshakeBody = 16384, MaxHandshakeBytes = 65536;
        readonly Stream inner;
        readonly byte[] record = new byte[RecordHeader + 18432];
        byte[] handshake = new byte[HandshakeHeader + MaxHandshakeBody];
        int position, recordLength, handshakeLength, handshakeBytes;
        bool certificateSeen, encrypted, authenticated;

        internal PeerCertificateStream(Stream inner) { this.inner = inner; }

        internal void CompleteHandshake()
        {
            authenticated = true;
            handshake = null;
        }

        async ValueTask<bool> Fill(Memory<byte> buffer, CancellationToken token)
        {
            int offset = 0;
            while (offset < buffer.Length)
            {
                int read = await inner.ReadAsync(buffer.Slice(offset), token).ConfigureAwait(false);
                if (read == 0)
                {
                    if (offset == 0) return false;
                    throw new EndOfStreamException();
                }
                offset += read;
            }
            return true;
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default)
        {
            if (buffer.IsEmpty) return 0;
            if (position == recordLength)
            {
                if (!await Fill(record.AsMemory(0, RecordHeader), token).ConfigureAwait(false)) return 0;
                int length = (record[3] << 8) | record[4];
                if (record[1] != 3 || length > record.Length - RecordHeader)
                    throw new AuthenticationException("Invalid peer TLS record.");
                if (!await Fill(record.AsMemory(RecordHeader, length), token).ConfigureAwait(false))
                    throw new EndOfStreamException();
                Inspect(record[0], length);
                position = 0;
                recordLength = RecordHeader + length;
            }
            int count = Math.Min(buffer.Length, recordLength - position);
            record.AsMemory(position, count).CopyTo(buffer);
            position += count;
            return count;
        }

        void Inspect(byte type, int length)
        {
            if (authenticated)
            {
                if (type != Alert && type != ApplicationData)
                    throw new AuthenticationException("Peer TLS renegotiation is disabled.");
                return;
            }

            handshakeBytes += RecordHeader + length;
            if (handshakeBytes > MaxHandshakeBytes) throw new AuthenticationException("Peer TLS handshake is too large.");
            if (type == Alert) return;
            if (type == ChangeCipherSpec && !encrypted && handshakeLength == 0 && length == 1 && record[RecordHeader] == 1)
            {
                encrypted = true;
                return;
            }
            if (type != Handshake) throw new AuthenticationException("Unexpected peer TLS record during authentication.");

            // SslStream validates the encrypted Finished, including fragments, and confirms any session resumption.
            if (encrypted) return;
            ReadOnlySpan<byte> remaining = record.AsSpan(RecordHeader, length);
            while (!remaining.IsEmpty)
            {
                if (handshakeLength < HandshakeHeader)
                {
                    remaining = BufferHandshake(remaining, HandshakeHeader);
                    if (handshakeLength < HandshakeHeader) break;
                }
                int bodyLength = ReadLength(handshake.AsSpan(1));
                if (bodyLength > MaxHandshakeBody) throw new AuthenticationException("Peer TLS handshake message is too large.");
                remaining = BufferHandshake(remaining, HandshakeHeader + bodyLength);
                if (handshakeLength != HandshakeHeader + bodyLength) break;
                if (handshake[0] == Certificate) InspectCertificate(handshake.AsSpan(HandshakeHeader, bodyLength));
                handshakeLength = 0;
            }
        }

        ReadOnlySpan<byte> BufferHandshake(ReadOnlySpan<byte> remaining, int end)
        {
            int count = Math.Min(remaining.Length, end - handshakeLength);
            remaining.Slice(0, count).CopyTo(handshake.AsSpan(handshakeLength));
            handshakeLength += count;
            return remaining.Slice(count);
        }

        void InspectCertificate(ReadOnlySpan<byte> body)
        {
            if (certificateSeen || body.Length <= 6 || ReadLength(body) != body.Length - 3 || ReadLength(body.Slice(3)) != body.Length - 6)
                throw new AuthenticationException("Peer TLS requires a single certificate.");
            var raw = body.Slice(6).ToArray();
            if (X509Certificate2.GetCertContentType(raw) != X509ContentType.Cert)
                throw new AuthenticationException("Invalid peer TLS certificate.");
#pragma warning disable SYSLIB0057
            using (var peer = new X509Certificate2(raw))
#pragma warning restore SYSLIB0057
                if (!peer.RawData.AsSpan().SequenceEqual(raw) || !PeerCertificatePolicy.MatchesProfile(peer))
                    throw new AuthenticationException("Unsupported peer TLS certificate profile.");
            certificateSeen = true;
        }

        static int ReadLength(ReadOnlySpan<byte> bytes) => (bytes[0] << 16) | (bytes[1] << 8) | bytes[2];

        public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer, offset, count, CancellationToken.None).GetAwaiter().GetResult();
        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken token) => ReadAsync(buffer.AsMemory(offset, count), token).AsTask();
        public override void Write(byte[] buffer, int offset, int count) => inner.Write(buffer, offset, count);
        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken token) => inner.WriteAsync(buffer, offset, count, token);
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken token = default) => inner.WriteAsync(buffer, token);
        public override void Flush() => inner.Flush();
        public override Task FlushAsync(CancellationToken token) => inner.FlushAsync(token);
        protected override void Dispose(bool disposing)
        {
            if (disposing) inner.Dispose();
            base.Dispose(disposing);
        }

        public override bool CanRead => inner.CanRead;
        public override bool CanWrite => inner.CanWrite;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
