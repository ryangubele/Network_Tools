using System;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;

// A single bounded loopback handshake. The caller owns the throwaway certificate.
public sealed class WhoisAiaTlsPeer : IDisposable
{
    private readonly TcpListener listener = new TcpListener(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource stop = new CancellationTokenSource();
    private readonly Task worker;
    private TcpClient client;
    private int connections;

    public int Port => ((IPEndPoint)listener.LocalEndpoint).Port;
    public int Connections => Volatile.Read(ref connections);

    public WhoisAiaTlsPeer(X509Certificate2 certificate)
    {
        // Keep the fixture's own certificate selection offline so only the
        // WHOIS client can account for an issuer request.
        var context = SslStreamCertificateContext.Create(certificate, null, true);
        listener.Start();
        worker = Task.Run(async () =>
        {
            try
            {
                using (client = await listener.AcceptTcpClientAsync().ConfigureAwait(false))
                {
                    Interlocked.Increment(ref connections);
                    using (var ssl = new SslStream(client.GetStream(), false))
                    {
                        var options = new SslServerAuthenticationOptions
                        {
                            EnabledSslProtocols = SslProtocols.Tls12,
                            ServerCertificateContext = context
                        };
                        // The client rejects the untrusted chain after receiving the certificate.
                        try { await ssl.AuthenticateAsServerAsync(options, stop.Token).ConfigureAwait(false); }
                        catch (AuthenticationException) { }
                        catch (IOException) { }
                        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
                    }
                }
            }
            catch (SocketException) when (stop.IsCancellationRequested) { }
            catch (ObjectDisposedException) when (stop.IsCancellationRequested) { }
        });
    }

    public void Dispose()
    {
        stop.Cancel();
        listener.Stop();
        if (client != null) client.Dispose();
        try
        {
            if (!worker.Wait(5000)) throw new TimeoutException("WHOIS AIA TLS fixture did not stop.");
        }
        finally { stop.Dispose(); }
    }
}
