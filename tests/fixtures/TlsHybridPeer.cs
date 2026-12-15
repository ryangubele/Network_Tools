using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

// Answers the first TLS 1.3 ClientHello on each connection the way a server picks a key exchange
// group: a HelloRetryRequest or ServerHello for its most preferred offered group, a handshake_failure
// alert when none match, a protocol_version alert, or an abrupt reset. It never completes a handshake.
public sealed class TlsHybridPeer : IDisposable
{
    private static readonly byte[] RetryRandom = {
        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
        0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C };
    private readonly TcpListener listener = new TcpListener(IPAddress.Loopback, 0);
    private readonly int[] groups;
    private int connections;

    public int Port => ((IPEndPoint)listener.LocalEndpoint).Port;
    public int Connections => connections;
    // Reset connections whose ClientHello record is larger than this many bytes.
    public int ResetAbove { get; set; } = int.MaxValue;
    public bool RejectTls13 { get; set; }
    public List<int> LargestHellos { get; } = new List<int>();

    public TlsHybridPeer(int[] groups)
    {
        this.groups = groups;
        listener.Start();
        _ = Task.Run(async () =>
        {
            while (true)
            {
                TcpClient client;
                try { client = await listener.AcceptTcpClientAsync(); }
                catch (SocketException) { return; }
                catch (ObjectDisposedException) { return; }
                Interlocked.Increment(ref connections);
                _ = Task.Run(() => Serve(client));
            }
        });
    }

    private async Task Serve(TcpClient client)
    {
        try
        {
            var stream = client.GetStream();
            var header = await Read(stream, 5);
            int length = (header[3] << 8) | header[4];
            lock (LargestHellos) LargestHellos.Add(length + 5);
            var hello = await Read(stream, length);
            if (length + 5 > ResetAbove)
            {
                client.Client.LingerState = new LingerOption(true, 0);
                client.Client.Close();
                return;
            }
            if (RejectTls13) { await stream.WriteAsync(new byte[] { 21, 3, 3, 0, 2, 2, 70 }, 0, 7); return; }

            ParseHello(hello, out var session, out var offered, out var shares);
            int chosen = -1;
            foreach (var group in groups) if (offered.Contains(group)) { chosen = group; break; }
            if (chosen < 0) { await stream.WriteAsync(new byte[] { 21, 3, 3, 0, 2, 2, 40 }, 0, 7); return; }

            bool retry = !shares.Contains(chosen);
            var random = retry ? RetryRandom : new byte[32];
            var keyShare = retry ? U16(chosen) : Join(U16(chosen), U16(32), new byte[32]);
            var extensions = Join(U16(43), U16(2), U16(0x0304), U16(51), U16(keyShare.Length), keyShare);
            var body = Join(U16(0x0303), random, new[] { (byte)session.Length }, session, U16(0x1301), new byte[] { 0 },
                U16(extensions.Length), extensions);
            var message = Join(new byte[] { 2, 0 }, U16(body.Length), body);
            await stream.WriteAsync(Join(new byte[] { 22, 3, 3 }, U16(message.Length), message));
            // Middlebox compatibility mode follows a HelloRetryRequest with a ChangeCipherSpec record.
            if (retry) await stream.WriteAsync(new byte[] { 20, 3, 3, 0, 1, 1 }, 0, 6);
            await Task.Delay(200);
        }
        catch (IOException) { }
        catch (SocketException) { }
        catch (ObjectDisposedException) { }
        finally { client.Dispose(); }
    }

    private static void ParseHello(byte[] record, out byte[] session, out HashSet<int> offered, out HashSet<int> shares)
    {
        offered = new HashSet<int>();
        shares = new HashSet<int>();
        int offset = 4 + 2 + 32;
        session = new byte[record[offset]];
        Array.Copy(record, offset + 1, session, 0, session.Length);
        offset += 1 + session.Length;
        offset += 2 + Number(record, offset, 2);
        offset += 1 + record[offset];
        int end = offset + 2 + Number(record, offset, 2);
        offset += 2;
        while (offset < end)
        {
            int type = Number(record, offset, 2);
            int size = Number(record, offset + 2, 2);
            int data = offset + 4;
            if (type == 10)
                for (int i = data + 2; i < data + size; i += 2) offered.Add(Number(record, i, 2));
            if (type == 51)
                for (int i = data + 2; i < data + size; i += 4 + Number(record, i + 2, 2)) shares.Add(Number(record, i, 2));
            offset = data + size;
        }
    }

    private static int Number(byte[] data, int offset, int length)
    {
        int value = 0;
        for (int i = 0; i < length; i++) value = (value << 8) | data[offset + i];
        return value;
    }

    private static async Task<byte[]> Read(Stream stream, int length)
    {
        var bytes = new byte[length];
        for (int offset = 0; offset < length;)
        {
            int read = await stream.ReadAsync(bytes, offset, length - offset);
            if (read == 0) throw new IOException("Closed.");
            offset += read;
        }
        return bytes;
    }

    private static byte[] U16(int value) => new[] { (byte)(value >> 8), (byte)value };

    private static byte[] Join(params byte[][] parts)
    {
        using (var stream = new MemoryStream())
        {
            foreach (var part in parts) stream.Write(part, 0, part.Length);
            return stream.ToArray();
        }
    }

    public void Dispose() => listener.Stop();
}
