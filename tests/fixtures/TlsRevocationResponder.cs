using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

public sealed class TlsRevocationResponder : IDisposable
{
    private readonly TcpListener listener;
    private readonly Task server;
    private readonly byte[] ocsp;
    private readonly byte[] crl;
    private readonly string mode;
    private int requests;
    private int stopped;

    public X509Certificate2 Root { get; }
    public X509Certificate2 Leaf { get; }
    public byte[] Staple => ocsp;
    public int Requests => Volatile.Read(ref requests);

    public TlsRevocationResponder(string mode, bool revoked, bool stale, bool wrongSigner)
    {
        this.mode = mode;
        var address = IPAddress.Loopback;
        if (mode == "DualStack")
        {
            IPAddress first = null;
            foreach (var loopback in Dns.GetHostAddresses("localhost"))
            {
                if (!IPAddress.IsLoopback(loopback)) continue;
                if (first == null) first = loopback;
                else if (loopback.AddressFamily != first.AddressFamily) { address = loopback; break; }
            }
        }
        listener = new TcpListener(address, 0);
        listener.Start();
        try
        {
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            string baseUrl = $"http://{(mode == "DualStack" ? "localhost" : "127.0.0.1")}:{port}";
            string ocspUrl = mode == "InvalidEndpoint" ? $"http://revocation.0:{port}/ocsp" : baseUrl + "/ocsp";
            string crlUrl = baseUrl + "/crl";
            var now = DateTimeOffset.UtcNow;
            using (var issuerKey = RSA.Create(2048))
            using (var leafKey = RSA.Create(2048))
            using (var secondaryKey = RSA.Create(2048))
            {
                var issuer = new CertificateRequest("CN=Revocation fixture root", issuerKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                issuer.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
                issuer.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
                Root = issuer.CreateSelfSigned(now.AddDays(-10), now.AddDays(10));
                var leaf = new CertificateRequest("CN=Revocation fixture leaf", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                if (mode != "CRL" && mode != "SlowCrl")
                    leaf.CertificateExtensions.Add(new X509Extension("1.3.6.1.5.5.7.1.1",
                        Der(0x30, Der(0x30, new byte[] { 6, 8, 43, 6, 1, 5, 5, 7, 48, 1 }, Url(ocspUrl))), false));
                if (mode == "CRL" || mode == "SlowCrl" || mode == "Fallback" || mode == "InvalidEndpoint")
                    leaf.CertificateExtensions.Add(new X509Extension("2.5.29.31",
                        Der(0x30, Der(0x30, Der(0xa0, Der(0xa0, Url(crlUrl))))), false));

                var serial = new byte[] { 0x12, 0x34 };
                Leaf = leaf.Create(Root, now.AddDays(-2), now.AddDays(2), serial);
                var signer = wrongSigner ? secondaryKey : issuerKey;
                var algorithm = new byte[] { 0x30, 13, 6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 11, 5, 0 };
                var updated = now.AddHours(-2);
                var next = stale ? now.AddHours(-1) : now.AddHours(2);
                var idHash = new byte[] { 0x30, 9, 6, 5, 43, 14, 3, 2, 26, 5, 0 };
                using (var hash = SHA1.Create())
                {
                    var id = Der(0x30, idHash, Der(4, hash.ComputeHash(Leaf.IssuerName.RawData)),
                        Der(4, hash.ComputeHash(Root.PublicKey.EncodedKeyValue.RawData)), Der(2, serial));
                    var status = revoked ? Der(0xa1, Date(now.AddDays(-1)), Der(0xa0, Der(0x0a, new byte[] { 1 }))) : Der(0x80);
                    byte[] responderName = Root.SubjectName.RawData;
                    byte[] responderCertificates = Array.Empty<byte>();
                    var ocspSigner = signer;
                    if (mode == "Delegated" || mode == "DelegatedCritical")
                    {
                        using (var delegated = CreateResponderCertificate(Root, secondaryKey, now, mode == "DelegatedCritical"))
                        {
                            responderName = delegated.SubjectName.RawData;
                            responderCertificates = Der(0xa0, Der(0x30, delegated.RawData));
                            ocspSigner = secondaryKey;
                        }
                    }
                    var data = Der(0x30, Der(0xa1, responderName), Date(updated),
                        Der(0x30, Der(0x30, id, status, Date(updated), Der(0xa0, Date(next)))));
                    ocsp = Der(0x30, Der(0x0a, new byte[] { 0 }), Der(0xa0,
                        Der(0x30, new byte[] { 6, 9, 43, 6, 1, 5, 5, 7, 48, 1, 1 },
                            Der(4, Signed(data, algorithm, ocspSigner, responderCertificates)))));
                }
                var entry = revoked ? Der(0x30, Der(2, serial), Date(now.AddDays(-1))) : Array.Empty<byte>();
                var scope = Der(0x30, Der(0xa0, Der(0xa0, Url(crlUrl))), Der(0x81, new byte[] { 255 }));
                var extensions = Der(0xa0, Der(0x30, Der(0x30, new byte[] { 6, 3, 85, 29, 28 }, Der(1, new byte[] { 255 }), Der(4, scope))));
                crl = Signed(Der(0x30, Der(2, new byte[] { 1 }), algorithm, Root.SubjectName.RawData,
                    Date(updated), Date(next), Der(0x30, entry), extensions), algorithm, signer);
            }
            server = Serve();
        }
        catch
        {
            listener.Stop();
            Leaf?.Dispose();
            Root?.Dispose();
            throw;
        }
    }

    private static X509Certificate2 CreateResponderCertificate(X509Certificate2 issuer, RSA key, DateTimeOffset now, bool criticalUnknown)
    {
        var request = new CertificateRequest("CN=Delegated OCSP responder", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var purposes = new OidCollection { new Oid("1.3.6.1.5.5.7.3.9") };
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(purposes, true));
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509Extension("1.3.6.1.5.5.7.48.1.5", new byte[] { 5, 0 }, false));
        if (criticalUnknown) request.CertificateExtensions.Add(new X509Extension("1.2.3.4.5", new byte[] { 5, 0 }, true));
        return request.Create(issuer, now.AddDays(-3), now.AddDays(3), new byte[] { 0x72 });
    }

    private async Task Serve()
    {
        try
        {
            while (true)
            {
                using (var client = await listener.AcceptTcpClientAsync().ConfigureAwait(false))
                using (var stream = client.GetStream())
                using (var reader = new StreamReader(stream, Encoding.ASCII, false, 1024, true))
                {
                    var request = await reader.ReadLineAsync().ConfigureAwait(false);
                    string header;
                    do { header = await reader.ReadLineAsync().ConfigureAwait(false); }
                    while (!string.IsNullOrEmpty(header));
                    if (request == null) continue;
                    Interlocked.Increment(ref requests);
                    if (mode == "SlowCrl") await Task.Delay(500).ConfigureAwait(false);
                    bool redirect = mode == "Redirect" && request.StartsWith("GET /ocsp/", StringComparison.Ordinal);
                    var payload = request.StartsWith("GET /ocsp/", StringComparison.Ordinal) && mode != "Fallback" && !redirect ? ocsp :
                        request.StartsWith("GET /crl ", StringComparison.Ordinal) ? crl : null;
                    var status = redirect ? "302 Found\r\nLocation: /ocsp/again" : payload == null ? "404 Not Found" : "200 OK";
                    var response = Encoding.ASCII.GetBytes($"HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {payload?.Length ?? 0}\r\n\r\n");
                    await stream.WriteAsync(response, 0, response.Length).ConfigureAwait(false);
                    if (payload != null) await stream.WriteAsync(payload, 0, payload.Length).ConfigureAwait(false);
                }
            }
        }
        catch (ObjectDisposedException) { }
        catch (SocketException) when (Volatile.Read(ref stopped) != 0) { }
        catch (IOException) when (Volatile.Read(ref stopped) != 0) { }
    }

    private static byte[] Url(string url) => Der(0x86, Encoding.ASCII.GetBytes(url));
    private static byte[] Date(DateTimeOffset date) => Der(0x18, Encoding.ASCII.GetBytes(date.ToString("yyyyMMddHHmmss'Z'", CultureInfo.InvariantCulture)));
    private static byte[] Signed(byte[] content, byte[] algorithm, RSA key, byte[] extras = null) =>
        Der(0x30, content, algorithm, Der(3, new byte[] { 0 }, key.SignData(content, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)),
            extras ?? Array.Empty<byte>());

    private static byte[] Der(byte tag, params byte[][] values)
    {
        int length = 0;
        foreach (var value in values) length += value.Length;
        var output = new List<byte> { tag };
        if (length < 128) output.Add((byte)length);
        else if (length < 256) { output.Add(0x81); output.Add((byte)length); }
        else { output.Add(0x82); output.Add((byte)(length >> 8)); output.Add((byte)length); }
        foreach (var value in values) output.AddRange(value);
        return output.ToArray();
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref stopped, 1) != 0) return;
        listener.Stop();
        try { server.GetAwaiter().GetResult(); }
        finally { Leaf.Dispose(); Root.Dispose(); }
    }
}
