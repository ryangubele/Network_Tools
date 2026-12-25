using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

public sealed class AiaIssuerPeer : IDisposable
{
    private readonly TcpListener listener;
    private readonly byte[] certificate;
    private readonly CancellationTokenSource stop = new CancellationTokenSource();
    private readonly Task server;
    private int requests;

    public int Port => ((IPEndPoint)listener.LocalEndpoint).Port;
    public int Requests => Volatile.Read(ref requests);

    public AiaIssuerPeer(byte[] certificate)
    {
        this.certificate = certificate;
        listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        server = Task.Run(async () =>
        {
            while (!stop.IsCancellationRequested)
            {
                TcpClient client;
                try { client = await listener.AcceptTcpClientAsync().ConfigureAwait(false); }
                catch (SocketException) when (stop.IsCancellationRequested) { break; }
                catch (ObjectDisposedException) when (stop.IsCancellationRequested) { break; }
                using (client)
                {
                    Interlocked.Increment(ref requests);
                    var stream = client.GetStream();
                    var buffer = new byte[2048];
                    await stream.ReadAsync(buffer, 0, buffer.Length).ConfigureAwait(false);
                    var header = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: application/pkix-cert\r\nContent-Length: " + certificate.Length + "\r\nConnection: close\r\n\r\n");
                    await stream.WriteAsync(header, 0, header.Length).ConfigureAwait(false);
                    await stream.WriteAsync(certificate, 0, certificate.Length).ConfigureAwait(false);
                }
            }
        });
    }

    public void Dispose()
    {
        stop.Cancel();
        listener.Stop();
        try { server.Wait(3000); } catch (AggregateException) { }
        stop.Dispose();
    }
}
