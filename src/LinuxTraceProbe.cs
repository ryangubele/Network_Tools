namespace NetworkTools
{
    using System;
    using System.ComponentModel;
    using System.Diagnostics;
    using System.Net;
    using System.Net.NetworkInformation;
    using System.Net.Sockets;
    using System.Runtime.InteropServices;
    using System.Threading;
    using System.Threading.Tasks;

    public static class LinuxTraceProbe
    {
        const int Ip = 0, Ipv6 = 41, IpRecvErr = 11, Ipv6RecvErr = 25;
        const int MsgErrQueue = 0x2000, MsgDontWait = 0x40, ControlSize = 256;

        [StructLayout(LayoutKind.Sequential)]
        struct Message
        {
            public IntPtr Name;
            public uint NameLength;
            public IntPtr Vectors, VectorCount, Control, ControlLength;
            public int Flags;
        }

        [DllImport("libc", SetLastError = true)]
        static extern int setsockopt(int fd, int level, int option, ref int value, uint length);

        [DllImport("libc", SetLastError = true)]
        static extern IntPtr recvmsg(int fd, ref Message message, int flags);

        public sealed class Reply
        {
            public string Status { get; set; }
            public IPAddress Address { get; set; }
            public double RoundtripTime { get; set; }
            public string CaptureMethod { get; set; }
        }

        static Socket Open(AddressFamily family, bool udp)
        {
            if (udp) return new Socket(family, SocketType.Dgram, ProtocolType.Udp);
            var protocol = family == AddressFamily.InterNetworkV6 ? ProtocolType.IcmpV6 : ProtocolType.Icmp;
            try { return new Socket(family, SocketType.Dgram, protocol); }
            catch (SocketException)
            {
                // Some hosts restrict ping_group_range. A raw socket needs CAP_NET_RAW.
                try { return new Socket(family, SocketType.Raw, protocol); }
                catch (SocketException ex) when (ex.SocketErrorCode == SocketError.AccessDenied)
                {
                    throw new UnauthorizedAccessException("Linux denied ICMP sockets. Check ping_group_range, grant CAP_NET_RAW or choose UDP.", ex);
                }
            }
        }

        static byte[] Request(bool udp, bool v6, bool raw)
        {
            var bytes = new byte[24];
            Guid.NewGuid().TryWriteBytes(bytes.AsSpan(8));
            if (udp) return bytes;
            bytes[0] = v6 ? (byte)128 : (byte)8;
            // Ping sockets assign the identifier and checksum. Raw ICMPv6 also gets a kernel checksum.
            Array.Copy(bytes, 8, bytes, 4, 4);
            if (raw && !v6)
            {
                int sum = 0;
                for (int i = 0; i < bytes.Length; i += 2) sum += (bytes[i] << 8) + bytes[i + 1];
                while (sum > 65535) sum = (sum & 65535) + (sum >> 16);
                bytes[2] = (byte)(~sum >> 8);
                bytes[3] = (byte)~sum;
            }
            return bytes;
        }

        public static Task<Reply> ProbeAsync(IPAddress target, bool udp, int hop, int timeout, CancellationToken stop) =>
            Task.Run(() => Probe(target, udp, hop, timeout, stop));

        internal static Action<Socket> BeforeConnect = socket => { };

        // Each probe owns a connected socket. The kernel maps ICMP errors to it even
        // when a router quotes only the UDP header and none of the probe payload.
        // The ephemeral UDP source port also samples different load-balanced paths.
        static Reply Probe(IPAddress target, bool udp, int hop, int timeout, CancellationToken stop)
        {
            if (stop.IsCancellationRequested) return null;
            bool v6 = target.AddressFamily == AddressFamily.InterNetworkV6;
            using var socket = Open(target.AddressFamily, udp);
            bool raw = socket.SocketType == SocketType.Raw;
            int fd = socket.Handle.ToInt32(), enable = 1;
            if (setsockopt(fd, v6 ? Ipv6 : Ip, v6 ? Ipv6RecvErr : IpRecvErr, ref enable, 4) != 0)
                throw new Win32Exception(Marshal.GetLastWin32Error());
            socket.Ttl = (short)hop;
            BeforeConnect(socket);
            socket.Connect(target, udp ? 33434 : 0);
            // A probe to this machine can get its destination port as its source port and answer itself.
            // This socket keeps that port while another one probes.
            if (udp && socket.LocalEndPoint.Equals(socket.RemoteEndPoint)) return Probe(target, udp, hop, timeout, stop);
            socket.Blocking = false;
            var request = Request(udp, v6, raw);
            var reply = new Reply { Status = nameof(IPStatus.TimedOut), CaptureMethod = raw ? "Raw socket" : "Datagram socket" };
            var packet = new byte[128];
            // Reserve one iovec after the ancillary buffer to check quoted raw echo identifiers.
            var buffer = Marshal.AllocHGlobal(ControlSize + 2 * IntPtr.Size + 8);
            try
            {
                var vector = IntPtr.Add(buffer, ControlSize);
                var quote = IntPtr.Add(vector, 2 * IntPtr.Size);
                Marshal.WriteIntPtr(vector, quote);
                Marshal.WriteIntPtr(vector, IntPtr.Size, new IntPtr(8));
                var clock = Stopwatch.StartNew();
                socket.Send(request);
                do
                {
                    if (stop.IsCancellationRequested) return null;
                    int wait = (int)Math.Min(20, Math.Max(0, timeout - clock.ElapsedMilliseconds));
                    bool readable = socket.Poll(wait * 1000, SelectMode.SelectRead);
                    var message = new Message { Control = buffer, ControlLength = new IntPtr(ControlSize),
                        Vectors = vector, VectorCount = new IntPtr(1) };
                    long count = recvmsg(fd, ref message, MsgErrQueue | MsgDontWait).ToInt64();
                    if (count >= 0)
                    {
                        if (raw && (count < 8 || Marshal.ReadInt32(quote, 4) != BitConverter.ToInt32(request, 4))) continue;
                        if (!ReadError(buffer, message.ControlLength.ToInt32(), target, udp, reply)) continue;
                    }
                    else
                    {
                        int error = Marshal.GetLastWin32Error();
                        if (error == 4) continue; // EINTR
                        if (error != 11) throw new Win32Exception(error); // EAGAIN
                        if (!readable) continue;
                        int length;
                        try { length = socket.Receive(packet); }
                        catch (SocketException e) when (e.SocketErrorCode == SocketError.WouldBlock || e.SocketErrorCode == SocketError.ConnectionRefused ||
                            e.SocketErrorCode == SocketError.HostUnreachable || e.SocketErrorCode == SocketError.NetworkUnreachable ||
                            e.SocketErrorCode == SocketError.AccessDenied || e.SocketErrorCode == SocketError.MessageSize ||
                            e.SocketErrorCode == SocketError.ProtocolNotSupported)
                        { continue; } // An error arrived between recvmsg and Receive.
                        int start = raw && !v6 ? (packet[0] & 15) * 4 : 0;
                        if (udp || length != start + request.Length || packet[start] != (v6 ? 129 : 0) ||
                            packet[start + 1] != 0 || !packet.AsSpan(start + 8, 16).SequenceEqual(request.AsSpan(8))) continue;
                        reply.Address = target;
                        reply.Status = nameof(IPStatus.Success);
                    }
                    reply.RoundtripTime = clock.Elapsed.TotalMilliseconds;
                    break;
                } while (clock.ElapsedMilliseconds < timeout);
                return reply;
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }

        static bool ReadError(IntPtr control, int length, IPAddress target, bool udp, Reply reply)
        {
            // cmsghdr has a native size_t followed by two ints. Only RECVERR is enabled.
            bool v6 = target.AddressFamily == AddressFamily.InterNetworkV6;
            int header = IntPtr.Size + 8, minimum = header + 16 + (v6 ? 28 : 16);
            if (length < minimum || length > ControlSize) return false;
            long size = Marshal.ReadIntPtr(control).ToInt64();
            if (size < minimum || size > length || Marshal.ReadInt32(control, IntPtr.Size) != (v6 ? Ipv6 : Ip) ||
                Marshal.ReadInt32(control, IntPtr.Size + 4) != (v6 ? Ipv6RecvErr : IpRecvErr)) return false;
            var error = IntPtr.Add(control, header);
            var offender = IntPtr.Add(error, 16); // SO_EE_OFFENDER follows sock_extended_err
            if (Marshal.ReadByte(error, 4) != (v6 ? 3 : 2) || Marshal.ReadInt16(offender) != (v6 ? 10 : 2)) return false;
            int type = Marshal.ReadByte(error, 5), code = Marshal.ReadByte(error, 6);
            bool expired = type == (v6 ? 3 : 11) && code == 0;
            if (!expired && type != (v6 ? 1 : 3)) return false;
            var bytes = new byte[v6 ? 16 : 4];
            Marshal.Copy(IntPtr.Add(offender, v6 ? 8 : 4), bytes, 0, bytes.Length);
            var router = new IPAddress(bytes);
            if (v6 && router.IsIPv6LinkLocal) router.ScopeId = (uint)Marshal.ReadInt32(offender, 24);
            reply.Address = router;
            reply.Status = expired ? nameof(IPStatus.TtlExpired) :
                udp && code == (v6 ? 4 : 3) && router.Equals(target) ? nameof(IPStatus.Success) : UnreachableStatus(v6, code);
            return true;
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
    }
}
