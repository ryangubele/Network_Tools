using System;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

// A TLS peer whose certificate has an absent issuer and names a loopback URL for downloading it.
// Counts the requests for that URL. Needs .NET 8 or later.
public sealed class TraceCertificatePeer : IDisposable
{
    private readonly TcpListener web = new TcpListener(IPAddress.Loopback, 0);
    private readonly TcpListener listener = new TcpListener(IPAddress.Loopback, 0);
    private readonly string path = "/" + Guid.NewGuid().ToString("N") + ".cer";
    private readonly SslStreamCertificateContext context;
    private int requests;
    private TcpClient socket;

    public X509Certificate2 Certificate { get; }
    public int Requests => Volatile.Read(ref requests);
    // Completes when the partner sends data, closes the connection or refuses the handshake.
    public Task Settled { get; private set; }

    public TraceCertificatePeer()
    {
        web.Start();
        _ = ServeIssuer();
        using (var issuerKey = RSA.Create(2048))
        using (var key = RSA.Create(2048))
        {
            var id = Guid.NewGuid().ToString("N");
            var root = Request("CN=Trace test issuer " + id, issuerKey);
            root.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            var leaf = Request("CN=Trace test peer " + id, key);
            leaf.CertificateExtensions.Add(new X509AuthorityInformationAccessExtension(null,
                new[] { "http://127.0.0.1:" + ((IPEndPoint)web.LocalEndpoint).Port + path }));
            var now = DateTimeOffset.UtcNow;
            using (var signer = root.CreateSelfSigned(now.AddDays(-1), now.AddDays(1)))
            using (var signed = leaf.Create(signer, now.AddHours(-1), now.AddHours(1), new byte[] { 1 }))
            using (var pair = signed.CopyWithPrivateKey(key))
                Certificate = Reload(pair);
        }
        // Offline, so the peer does not download its own issuer. Passing the issuer here instead would make
        // .NET save it in the user's Windows certificate store, where the hub could find it.
        context = SslStreamCertificateContext.Create(Certificate, null, true);
    }

    private static CertificateRequest Request(string subject, RSA key) =>
        new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

    // Windows TLS cannot use the in-memory key that CreateSelfSigned and CopyWithPrivateKey return.
    private static X509Certificate2 Reload(X509Certificate2 certificate)
    {
#pragma warning disable SYSLIB0057
        return new X509Certificate2(certificate.Export(X509ContentType.Pfx));
#pragma warning restore SYSLIB0057
    }

    private async Task ServeIssuer()
    {
        var buffer = new byte[4096];
        var missing = Encoding.ASCII.GetBytes("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        while (true)
        {
            try
            {
                using (var client = await web.AcceptTcpClientAsync())
                {
                    int read = await client.GetStream().ReadAsync(buffer, 0, buffer.Length);
                    if (Encoding.ASCII.GetString(buffer, 0, read).Contains(path)) Interlocked.Increment(ref requests);
                    await client.GetStream().WriteAsync(missing, 0, missing.Length);
                }
            }
            catch (IOException) { }
            catch (SocketException) { return; }
            catch (InvalidOperationException) { return; }
        }
    }

    public int Listen()
    {
        listener.Start();
        Settled = Settle(async () =>
        {
            socket = await listener.AcceptTcpClientAsync();
            var tls = new SslStream(socket.GetStream());
            await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions {
                ServerCertificateContext = context, ClientCertificateRequired = true,
                CertificateChainPolicy = Offline(), RemoteCertificateValidationCallback = (_, __, ___, ____) => true });
            return tls;
        });
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    public void Connect(int port)
    {
        Settled = Settle(async () =>
        {
            socket = new TcpClient();
            await socket.ConnectAsync(IPAddress.Loopback, port);
            var tls = new SslStream(socket.GetStream());
            await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = "trace-test",
                ClientCertificateContext = context, CertificateChainPolicy = Offline(),
                RemoteCertificateValidationCallback = (_, __, ___, ____) => true });
            return tls;
        });
    }

    private static async Task Settle(Func<Task<SslStream>> open)
    {
        try { using (var tls = await open()) await tls.ReadAsync(new byte[1], 0, 1); }
        catch (Exception) { /* A refused certificate is a valid outcome. */ }
    }

    private static X509ChainPolicy Offline() => new X509ChainPolicy {
        DisableCertificateDownloads = true, RevocationMode = X509RevocationMode.NoCheck };

    // Runs a handshake with a partner that never downloads. Returns the thumbprint this peer presented.
    public async Task<string> MeetOfflinePartner(bool partnerListens)
    {
        string seen = null;
        RemoteCertificateValidationCallback record = (_, certificate, __, ___) =>
        {
            seen = certificate?.GetCertHashString();
            return true;
        };
        using (var key = RSA.Create(2048))
        using (var pair = Request("CN=Trace test partner", key).CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddHours(1)))
        using (var identity = Reload(pair))
        using (var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30)))
        {
            if (partnerListens)
            {
                var door = new TcpListener(IPAddress.Loopback, 0);
                door.Start();
                try
                {
                    Connect(((IPEndPoint)door.LocalEndpoint).Port);
                    using (var client = await door.AcceptTcpClientAsync())
                    using (var tls = new SslStream(client.GetStream()))
                        await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions {
                            ServerCertificate = identity, ClientCertificateRequired = true, CertificateChainPolicy = Offline(),
                            RemoteCertificateValidationCallback = record }, deadline.Token);
                }
                finally { door.Stop(); }
            }
            else
            {
                using (var client = new TcpClient())
                {
                    await client.ConnectAsync(IPAddress.Loopback, Listen());
                    using (var tls = new SslStream(client.GetStream()))
                        await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = "trace-test",
                            ClientCertificates = new X509CertificateCollection { identity }, CertificateChainPolicy = Offline(),
                            RemoteCertificateValidationCallback = record }, deadline.Token);
                }
            }
            await Settled;
        }
        return seen;
    }

    public void Dispose()
    {
        web.Stop();
        listener.Stop();
        socket?.Dispose();
        Certificate.Dispose();
    }
}
