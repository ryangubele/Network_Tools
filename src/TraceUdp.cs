namespace NetworkTools
{
    using System;
    using System.Diagnostics;
    using System.Linq;
    using System.Net;
    using System.Net.NetworkInformation;
    using System.Net.Sockets;
    using System.Runtime.InteropServices;
    using System.Threading;
    using System.Threading.Tasks;

    // Windows UDP sockets can signal port unreachable, but don't reliably identify
    // intermediate routers. Observe just the ICMP errors for the selected interface.
    public sealed class WindowsTraceUdp : IDisposable
    {
        const int Port = 33434;
        readonly Socket udp;
        readonly IPAddress target, source;
        readonly int sourcePort;
        readonly bool ipv6;
        readonly IDisposable monitor;
        readonly Func<(byte[] Frame, long Received)> receive;
        readonly WaitHandle packetReady;
        readonly NpcapApi api;
        readonly IntPtr capture;
        readonly byte[] packet = new byte[192];
        int sequence;
        bool disposed;

        // The event is owned by pcap_close. Dispose just the managed wrapper.
        sealed class PacketEvent : WaitHandle
        {
            internal PacketEvent(IntPtr handle)
            {
                SafeWaitHandle = new Microsoft.Win32.SafeHandles.SafeWaitHandle(handle, false);
            }
        }

        public string CaptureMethod { get; } = "Socket";

        public WindowsTraceUdp(IPAddress address, bool useNpcap,
            Func<NetworkInterface, Tuple<IDisposable, Func<(byte[], long)>, WaitHandle>> openMonitor)
            : this(address, useNpcap, openMonitor, null) { }

        public WindowsTraceUdp(IPAddress address, bool useNpcap,
            Func<NetworkInterface, Tuple<IDisposable, Func<(byte[], long)>, WaitHandle>> openMonitor,
            Func<NetworkInterface, IPAddress, Tuple<IDisposable, Func<(byte[], long)>, WaitHandle>> openHelper)
        {
            target = address;
            ipv6 = address.AddressFamily == AddressFamily.InterNetworkV6;
            udp = new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            try
            {
                udp.Connect(address, Port);
                var endpoint = (IPEndPoint)udp.LocalEndPoint;
                source = endpoint.Address;
                sourcePort = endpoint.Port;
                if (IPAddress.IsLoopback(address)) return;
                var interfaces = NetworkInterface.GetAllNetworkInterfaces();
                if (interfaces.Any(n => n.GetIPProperties().UnicastAddresses.Any(a => a.Address.Equals(target)))) return;
                var adapter = interfaces.FirstOrDefault(n =>
                    n.GetIPProperties().UnicastAddresses.Any(a => a.Address.Equals(source)));
                if (adapter == null) throw new InvalidOperationException("Cannot identify the outgoing adapter for UDP traceroute.");
                if (openHelper != null)
                {
                    var link = openHelper(adapter, source);
                    monitor = link.Item1;
                    receive = link.Item2;
                    packetReady = link.Item3;
                    CaptureMethod = useNpcap ? "Npcap" : "Packet Monitor";
                    return;
                }
                if (!useNpcap)
                {
                    if (openMonitor == null)
                        throw new InvalidOperationException("UDP capture needs network access. Run Start-NetworkToolsElevation or select ICMP.");
                    var link = openMonitor(adapter);
                    monitor = link.Item1;
                    receive = link.Item2;
                    packetReady = link.Item3;
                    CaptureMethod = "Packet Monitor";
                    return;
                }
                api = NpcapApi.TryLoad();
                if (api == null || !Guid.TryParse(adapter.Id, out var id))
                    throw new InvalidOperationException("Npcap is unavailable on the outgoing adapter. Check installation and access permissions.");
                CaptureMethod = "Npcap";
                var error = new byte[256];
                capture = api.Create(@"\Device\NPF_" + id.ToString("B"), error);
                if (capture == IntPtr.Zero || api.SetSnaplen(capture, packet.Length) != 0 ||
                    api.SetTimeout(capture, 1) != 0 || api.SetImmediateMode(capture) != 0 || api.Activate(capture) < 0 ||
                    api.Datalink(capture) != 1 || api.SetNonblock(capture, 1, error) != 0)
                    throw new InvalidOperationException("Npcap cannot open the outgoing adapter for UDP traceroute.");
                var filter = new NpcapApi.FilterProgram();
                string expression = (ipv6 ? "icmp6" : "icmp") + " and dst host " + source.ToString().Split('%')[0];
                if (api.Compile(capture, ref filter, expression, 1, uint.MaxValue) != 0)
                    throw new InvalidOperationException("Cannot compile the UDP traceroute reply filter.");
                try
                {
                    if (api.Filter(capture, ref filter) != 0)
                        throw new InvalidOperationException("Cannot install the UDP traceroute reply filter.");
                }
                finally { api.Free(ref filter); }
                var handle = api.GetEvent(capture);
                if (handle == IntPtr.Zero || handle == new IntPtr(-1))
                    throw new InvalidOperationException("Npcap could not provide a packet arrival event.");
                packetReady = new PacketEvent(handle);
            }
            catch { Dispose(); throw; }
        }

        public sealed class Reply
        {
            public string Status { get; set; }
            public IPAddress Address { get; set; }
            public double RoundtripTime { get; set; }
        }

        public Task<Reply> ProbeAsync(int hop, int timeout, CancellationToken stop) =>
            Task.Run(() => Probe(hop, timeout, stop));

        public static async Task<Reply> PingAsync(Ping ping, IPAddress address, int timeout, byte[] payload, PingOptions options)
        {
            var clock = Stopwatch.StartNew();
            var reply = await ping.SendPingAsync(address, timeout, payload, options).ConfigureAwait(false);
            return new Reply { Status = reply.Status.ToString(), Address = reply.Address,
                RoundtripTime = reply.Status == IPStatus.Success || reply.RoundtripTime > 0
                    ? reply.RoundtripTime : clock.Elapsed.TotalMilliseconds };
        }

        Reply Probe(int hop, int timeout, CancellationToken stop)
        {
            if (stop.IsCancellationRequested) return null;
            udp.Ttl = (short)hop;
            // Keep the five-tuple constant. The quoted UDP length distinguishes late replies.
            var payload = new byte[16 + (sequence++ & 255)];
            var signals = packetReady == null ? null : new[] { stop.WaitHandle, packetReady };
            long sent = Stopwatch.GetTimestamp();
            udp.Send(payload);
            do
            {
                if (stop.IsCancellationRequested) return null;
                if (monitor == null && capture == IntPtr.Zero)
                {
                    double remaining = timeout - ElapsedMs(sent, Stopwatch.GetTimestamp());
                    if (remaining <= 0 || !udp.Poll((int)Math.Min(20000, remaining * 1000), SelectMode.SelectRead)) continue;
                    double elapsed = ElapsedMs(sent, Stopwatch.GetTimestamp());
                    try { udp.Receive(packet); }
                    // A reply longer than the buffer is still a reply.
                    catch (SocketException e) when (e.SocketErrorCode == SocketError.ConnectionReset ||
                        e.SocketErrorCode == SocketError.MessageSize) { }
                    return new Reply { Status = nameof(IPStatus.Success), Address = target, RoundtripTime = elapsed };
                }
                var frame = ReadFrame(sent, out double receivedMs);
                if (frame.IsEmpty)
                {
                    // Drain buffered frames before waiting. A single notification can
                    // cover several packets, including unrelated ICMP errors.
                    double remaining = timeout - ElapsedMs(sent, Stopwatch.GetTimestamp());
                    if (remaining <= 0) break;
                    int signal = WaitHandle.WaitAny(signals, (int)Math.Ceiling(remaining));
                    if (signal == 0) return null;
                    if (signal == WaitHandle.WaitTimeout) break;
                    continue;
                }
                if (receivedMs < 0 || receivedMs > timeout) continue;
                var reply = Parse(frame, source, target, sourcePort, payload.Length);
                if (reply == null) continue;
                reply.RoundtripTime = receivedMs;
                return reply;
            } while (ElapsedMs(sent, Stopwatch.GetTimestamp()) < timeout);
            return new Reply { Status = nameof(IPStatus.TimedOut) };
        }

        static double ElapsedMs(long sent, long received) => (received - sent) * 1000.0 / Stopwatch.Frequency;

        ReadOnlyMemory<byte> ReadFrame(long sent, out double receivedMs)
        {
            receivedMs = 0;
            if (receive != null)
            {
                var (frame, received) = receive();
                if (frame == null) return default;
                receivedMs = ElapsedMs(sent, received);
                return frame;
            }
            int result = api.Next(capture, out var header, out var bytes);
            if (result < 0) throw new InvalidOperationException("UDP traceroute capture ended.");
            if (result == 0) return default;
            return ReadNpcapFrame(header, bytes, packet, sent, Stopwatch.GetTimestamp(), out receivedMs);
        }

        // Npcap's wall clock can drift relative to the OS clock over long runs.
        // Measure through delivery to this process on the same monotonic clock as send.
        internal static ReadOnlyMemory<byte> ReadNpcapFrame(IntPtr header, IntPtr bytes, byte[] packet,
            long sent, long delivered, out double receivedMs)
        {
            receivedMs = ElapsedMs(sent, delivered);
            int length = Marshal.ReadInt32(header, 8);
            if (length <= 0 || length > packet.Length) return default;
            Marshal.Copy(bytes, packet, 0, length);
            return packet.AsMemory(0, length);
        }

        static int Word(ReadOnlySpan<byte> bytes, int i) => (bytes[i] << 8) | bytes[i + 1];

        internal static Reply Parse(ReadOnlyMemory<byte> packet, IPAddress local, IPAddress target, int port, int size)
        {
            var frame = packet.Span;
            bool v6 = target.AddressFamily == AddressFamily.InterNetworkV6;
            if (frame.Length < 14 || Word(frame, 12) != (v6 ? 0x86dd : 0x0800)) return null;
            var ip = frame.Slice(14);
            int minimum = v6 ? 40 : 20, offset = v6 ? 8 : 12, width = v6 ? 16 : 4;
            if (ip.Length < minimum || ip[0] >> 4 != (v6 ? 6 : 4) || ip[v6 ? 6 : 9] != (v6 ? 58 : 1)) return null;
            int header = v6 ? 40 : (ip[0] & 15) * 4;
            if (header < minimum || ip.Length < header + 8 + minimum + 8 ||
                !ip.Slice(offset + width, width).SequenceEqual(local.GetAddressBytes()) ||
                (!v6 && (Word(ip, 6) & 0x3fff) != 0)) return null;
            int type = ip[header], code = ip[header + 1];
            bool expired = type == (v6 ? 3 : 11) && code == 0;
            if (!expired && type != (v6 ? 1 : 3)) return null;
            var inner = ip.Slice(header + 8);
            int udp = v6 ? 40 : (inner[0] & 15) * 4;
            if (inner[0] >> 4 != (v6 ? 6 : 4) || inner[v6 ? 6 : 9] != 17 || udp < minimum || inner.Length < udp + 8 ||
                (!v6 && (Word(inner, 6) & 0x1fff) != 0) ||
                !inner.Slice(offset, width).SequenceEqual(local.GetAddressBytes()) ||
                !inner.Slice(offset + width, width).SequenceEqual(target.GetAddressBytes()) ||
                Word(inner, udp) != port || Word(inner, udp + 2) != Port || Word(inner, udp + 4) != size + 8) return null;
            var router = new IPAddress(ip.Slice(offset, width));
            if (v6 && router.IsIPv6LinkLocal) router.ScopeId = local.ScopeId;
            bool reached = !expired && code == (v6 ? 4 : 3) && router.Equals(target);
            return new Reply { Address = router, Status = reached ? nameof(IPStatus.Success) :
                expired ? nameof(IPStatus.TtlExpired) : UnreachableStatus(v6, code) };
        }

        static string UnreachableStatus(bool v6, int code) => v6 ? code switch
        {
            0 => nameof(IPStatus.DestinationNetworkUnreachable),
            int n when n == 1 || n == 5 || n == 6 => nameof(IPStatus.DestinationProhibited),
            2 => nameof(IPStatus.DestinationScopeMismatch),
            3 => nameof(IPStatus.DestinationHostUnreachable),
            4 => nameof(IPStatus.DestinationPortUnreachable),
            _ => nameof(IPStatus.DestinationUnreachable)
        } : code switch
        {
            0 => nameof(IPStatus.DestinationNetworkUnreachable),
            1 => nameof(IPStatus.DestinationHostUnreachable),
            2 => nameof(IPStatus.DestinationProtocolUnreachable),
            3 => nameof(IPStatus.DestinationPortUnreachable),
            int n when n == 9 || n == 10 || n == 13 => nameof(IPStatus.DestinationProhibited),
            _ => nameof(IPStatus.DestinationUnreachable)
        };

        public void Dispose()
        {
            if (disposed) return;
            disposed = true;
            monitor?.Dispose();
            if (capture != IntPtr.Zero)
            {
                packetReady?.Dispose();
                api.Close(capture);
            }
            api?.Dispose();
            udp.Dispose();
        }
    }
}
