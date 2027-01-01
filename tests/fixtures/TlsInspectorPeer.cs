using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;

public sealed class TlsInspectorPeer : IDisposable
{
    private readonly TcpListener listener = new TcpListener(IPAddress.Loopback, 0);
    public int Port => ((IPEndPoint)listener.LocalEndpoint).Port;
    public string ServerName { get; private set; }
    public string CipherSuite { get; private set; }

    public TlsInspectorPeer(X509Certificate2 leaf, X509Certificate2Collection issuers, SslProtocols protocol)
    {
        var options = new SslServerAuthenticationOptions { EnabledSslProtocols = protocol };
        var context = typeof(SslServerAuthenticationOptions).GetProperty("ServerCertificateContext");
        if (issuers.Count > 0 && context != null)
        {
            var create = context.PropertyType.GetMethod("Create", new[] { typeof(X509Certificate2), typeof(X509Certificate2Collection), typeof(bool) });
            context.SetValue(options, create.Invoke(null, new object[] { leaf, issuers, true }));
        }
        else
        {
#if NETCOREAPP3_1
            options.ServerCertificateSelectionCallback = (_, name) => { ServerName = name; return leaf; };
#else
            options.ServerCertificate = leaf;
#endif
        }
        Listen(async stream =>
        {
            using (var ssl = new SslStream(stream))
            {
#if NETCOREAPP3_1
                await ssl.AuthenticateAsServerAsync(options, System.Threading.CancellationToken.None);
#else
                await ssl.AuthenticateAsServerAsync((_, hello, __, ___) =>
                {
                    ServerName = hello.ServerName;
                    return new ValueTask<SslServerAuthenticationOptions>(options);
                }, null);
#endif
                CipherSuite = ssl.NegotiatedCipherSuite.ToString();
            }
        });
    }

    public TlsInspectorPeer(X509Certificate2[] presented, byte[] ocspStaple = null)
    {
        // Send the exact fixture list in a fragmented TLS 1.2 Certificate message, then close.
        var hello = new byte[ocspStaple == null ? 45 : 49];
        hello[0] = 3;
        hello[1] = 3;
        hello[35] = 0xc0;
        hello[36] = 0x2f;
        hello[39] = 5;
        hello[40] = 0xff;
        hello[41] = 1;
        hello[43] = 1;
        if (ocspStaple != null)
        {
            hello[39] = 9;
            hello[46] = 5;
        }
        var entries = new List<byte>();
        foreach (var cert in presented) AddVector(entries, cert.RawData);
        var list = new List<byte>();
        AddVector(list, entries.ToArray());
        var messages = new List<byte> { 2 };
        AddVector(messages, hello);
        messages.Add(11);
        AddVector(messages, list.ToArray());
        if (ocspStaple != null)
        {
            var status = new List<byte> { 1 };
            AddVector(status, ocspStaple);
            messages.Add(22);
            AddVector(messages, status.ToArray());
        }
        var bytes = messages.ToArray();
        Listen(async stream =>
        {
            var clientHello = new byte[4096];
            if (await stream.ReadAsync(clientHello, 0, clientHello.Length) == 0) return;
            for (int offset = 0; offset < bytes.Length; offset += 257)
            {
                int length = Math.Min(257, bytes.Length - offset);
                var header = new byte[] { 22, 3, 3, (byte)(length >> 8), (byte)length };
                await stream.WriteAsync(header, 0, 5);
                await stream.WriteAsync(bytes, offset, length);
            }
        });
    }

    private static void AddVector(List<byte> list, byte[] bytes)
    {
        list.Add((byte)(bytes.Length >> 16));
        list.Add((byte)(bytes.Length >> 8));
        list.Add((byte)bytes.Length);
        list.AddRange(bytes);
    }

    private void Listen(Func<NetworkStream, Task> serve)
    {
        listener.Start();
        _ = Task.Run(async () =>
        {
            while (true)
            {
                TcpClient connection;
                try { connection = await listener.AcceptTcpClientAsync(); }
                catch (SocketException) { return; }
                catch (ObjectDisposedException) { return; }
                using (connection)
                {
                    try { await serve(connection.GetStream()); }
                    catch (IOException) { }
                    catch (AuthenticationException) { }
                }
            }
        });
    }

    public void Dispose() => listener.Stop();
}
