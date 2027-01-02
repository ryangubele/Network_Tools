namespace NetworkTools
{
    using System;
    using System.Collections.Generic;
    using System.Net;
    using System.Net.NetworkInformation;
    using System.Net.Sockets;
    using System.Threading;

    sealed class WindowsBandwidthCapture : IDisposable
    {
        readonly Socket socket;
        readonly WindowsTraceNpcap pcap;
        readonly byte[] receive = new byte[65536];
        readonly HashSet<ushort> ports;
        readonly byte[] local;

        internal WindowsBandwidthCapture(NetworkInterface adapter, IPAddress address, HashSet<ushort> ports, bool npcap)
        {
            local = address.GetAddressBytes();
            this.ports = ports;
            if (npcap)
            {
                pcap = WindowsTraceNpcap.OpenBandwidth(adapter);
                return;
            }
            if (local.Length != 4) throw new NotSupportedException("IPv6 bandwidth packet observation requires Npcap.");
            socket = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.IP);
            try
            {
                socket.ReceiveTimeout = 50;
                socket.ReceiveBufferSize = 4 * 1024 * 1024;
                socket.Bind(new IPEndPoint(address, 0));
                socket.IOControl(IOControlCode.ReceiveAll, BitConverter.GetBytes(1), null);
            }
            catch { socket.Dispose(); throw; }
        }

        internal WaitHandle Ready => pcap?.Ready;
        internal (long, long) Drops() => pcap?.TraceDrops() ?? default;

        internal void AddPort(ushort port)
        {
            if (!ports.Contains(port) && ports.Count >= 256) throw new InvalidOperationException("Too many bandwidth observation ports.");
            ports.Add(port);
        }

        internal (byte[], long, byte) Read(bool nonblocking, CancellationToken stop = default)
        {
            var clock = System.Diagnostics.Stopwatch.StartNew();
            for (int tries = 0; tries < 128 && !stop.IsCancellationRequested; tries++)
            {
                if (nonblocking && clock.ElapsedMilliseconds >= 4) return default;
                if (pcap != null)
                {
                    var frame = pcap.ReadFrame(out int length);
                    if (frame == null) return default;
                    if (Matches(frame, true)) return (frame, length, 1);
                }
                else
                {
                    try
                    {
                        if (nonblocking && !socket.Poll(0, SelectMode.SelectRead)) return default;
                        int length = socket.Receive(receive);
                        var frame = receive.AsSpan(0, Math.Min(length, 256));
                        if (Matches(frame, false))
                        {
                            var header = new byte[14 + frame.Length];
                            frame.CopyTo(header.AsSpan(14));
                            return (header, length, 0);
                        }
                    }
                    catch (SocketException error) when (error.SocketErrorCode == SocketError.TimedOut ||
                        error.SocketErrorCode == SocketError.WouldBlock) { return default; }
                }
            }
            return default;
        }

        static ushort Word(ReadOnlySpan<byte> frame, int offset)
            => (ushort)((frame[offset] << 8) | frame[offset + 1]);

        bool Matches(ReadOnlySpan<byte> frame, bool ethernet)
        {
            int offset = 0;
            if (ethernet)
            {
                if (frame.Length < 14) return false;
                offset = 14;
                int type = Word(frame, 12);
                while ((type == 0x8100 || type == 0x88a8) && offset + 4 <= frame.Length)
                {
                    type = Word(frame, offset + 2);
                    offset += 4;
                }
                if (type != 0x0800 && type != 0x86dd) return false;
            }
            if (offset >= frame.Length) return false;
            var ip = frame.Slice(offset);
            int version = ip[0] >> 4, protocol, transport;
            if (version == 4 && ip.Length >= 20 && local.Length == 4)
            {
                if (!ip.Slice(12, 4).SequenceEqual(local) && !ip.Slice(16, 4).SequenceEqual(local)) return false;
                protocol = ip[9];
                if (protocol != 6 && protocol != 17) return false;
                if (protocol == 17 && (Word(ip, 6) & 0x1fff) != 0) return true;
                transport = (ip[0] & 15) * 4;
                if (transport < 20) return false;
            }
            else if (version == 6 && ip.Length >= 40 && local.Length == 16)
            {
                if (!ip.Slice(8, 16).SequenceEqual(local) && !ip.Slice(24, 16).SequenceEqual(local)) return false;
                protocol = ip[6];
                transport = 40;
                while (protocol != 6 && protocol != 17)
                {
                    if (transport + 8 > ip.Length) return false;
                    int next = ip[transport];
                    if (protocol == 44)
                    {
                        if ((Word(ip, transport + 2) & 0xfff8) != 0) return next == 17;
                        transport += 8;
                    }
                    else if (protocol == 0 || protocol == 43 || protocol == 60)
                        transport += (ip[transport + 1] + 1) * 8;
                    else if (protocol == 51)
                        transport += (ip[transport + 1] + 2) * 4;
                    else return false;
                    protocol = next;
                }
            }
            else return false;
            return transport + 4 <= ip.Length && (ports.Contains(Word(ip, transport)) || ports.Contains(Word(ip, transport + 2)));
        }

        public void Dispose()
        {
            try { pcap?.Dispose(); }
            finally { socket?.Dispose(); }
        }
    }
}
