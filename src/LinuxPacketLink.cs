namespace __NAMESPACE__ {
    using System;
    using System.Collections.Generic;
    using System.ComponentModel;
    using System.Net;
    using System.Runtime.InteropServices;

    public enum EthernetCapture { Dhcp, Discovery, DiscoveryUdp, TransmitOnly }

    public sealed class LinuxPacketLink : DhcpLink {
        private const int PacketFamily = 17, RawSocket = 3, CloseOnExec = 0x80000, DontWait = 0x40;
        private const ushort AllProtocols = 3;
        private const int SocketLevel = 1, AttachFilter = 26, PacketLevel = 263, AddMembership = 1;
        private const ushort PromiscuousMembership = 1;
        private const int PermissionDenied = 1, Interrupted = 4, WouldBlock = 11, AccessDenied = 13;
        private const int NetworkDown = 100, NetworkReset = 102;
        private readonly byte[] buffer = new byte[8192];
        private readonly int index;
        private readonly bool dhcp;
        private bool checkingBinding;
        private int fd = -1;

        [StructLayout(LayoutKind.Sequential, Size = 20)]
        private struct PacketAddress {
            public ushort Family, Protocol;
            public int Interface;
        }

        [StructLayout(LayoutKind.Sequential, Size = 16)]
        private struct Membership {
            public int Interface;
            public ushort Type;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PacketInstruction {
            public ushort Code;
            public byte True, False;
            public uint Value;

            public PacketInstruction(ushort code, uint value, byte yes = 0, byte no = 0) {
                Code = code; True = yes; False = no; Value = value;
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PacketProgram {
            public ushort Length;
            public IntPtr Instructions;
        }

        [DllImport("libc", SetLastError = true)]
        private static extern uint if_nametoindex([MarshalAs(UnmanagedType.LPUTF8Str)] string name);
        [DllImport("libc", SetLastError = true)]
        private static extern int socket(int domain, int type, int protocol);
        [DllImport("libc", SetLastError = true)]
        private static extern int bind(int socket, ref PacketAddress address, uint length);
        [DllImport("libc", SetLastError = true)]
        private static extern int getsockname(int socket, out PacketAddress address, ref uint length);
        [DllImport("libc", SetLastError = true)]
        private static extern int setsockopt(int socket, int level, int option, ref Membership value, uint length);
        [DllImport("libc", SetLastError = true)]
        private static extern int setsockopt(int socket, int level, int option, ref PacketProgram value, uint length);
        [DllImport("libc", SetLastError = true)]
        private static extern IntPtr recv(int socket, [Out] byte[] bytes, UIntPtr length, int flags);
        [DllImport("libc", SetLastError = true)]
        private static extern IntPtr sendto(int socket, byte[] bytes, UIntPtr length, int flags, ref PacketAddress address, uint addressLength);
        [DllImport("libc", SetLastError = true)]
        private static extern int close(int socket);

        public LinuxPacketLink(string name) : this(name, false) { }

        public LinuxPacketLink(string name, bool server) : this(name, EthernetCapture.Dhcp, null, server) { }
        public LinuxPacketLink(string name, EthernetCapture capture) : this(name, capture, null) { }

        public LinuxPacketLink(string name, EthernetCapture capture, int[] ports, bool server = false) {
            dhcp = capture == EthernetCapture.Dhcp;
            index = (int)if_nametoindex(name);
            if (index == 0) throw Error("Linux could not find adapter '" + name + "'. Reconnect it or select an active adapter.");
            fd = socket(PacketFamily, RawSocket | CloseOnExec, 0);
            if (fd < 0) {
                int error = Marshal.GetLastWin32Error();
                string action = error == PermissionDenied || error == AccessDenied
                    ? "Run PowerShell with CAP_NET_RAW and check that the environment allows raw packet sockets."
                    : "Check that the Linux environment supports packet sockets, then retry.";
                throw new DhcpTransportException("Linux could not open the Ethernet packet socket. " + action, new Win32Exception(error));
            }
            if (capture == EthernetCapture.TransmitOnly) return;
            try {
                InstallFilter(capture == EthernetCapture.Dhcp ? DhcpFilter(server) :
                    capture == EthernetCapture.DiscoveryUdp ? DiscoveryUdpFilter(ports) : DiscoveryFilter());
                var address = LinkAddress(AllProtocols);
                if (bind(fd, ref address, (uint)Marshal.SizeOf<PacketAddress>()) != 0)
                    throw Error("Linux could not bind the packet socket to '" + name + "'. Check the adapter connection or select another adapter.");
                if (!server && capture != EthernetCapture.DiscoveryUdp) {
                    var membership = new Membership { Interface = index, Type = PromiscuousMembership };
                    if (setsockopt(fd, PacketLevel, AddMembership, ref membership, (uint)Marshal.SizeOf<Membership>()) != 0)
                        throw Error("Linux could not enable promiscuous capture on '" + name +
                            "'. Check that the adapter supports promiscuous mode or select another adapter.");
                }
            } catch {
                Dispose();
                throw;
            }
        }

        private PacketAddress LinkAddress(ushort protocol) {
            return new PacketAddress { Family = PacketFamily, Protocol = (ushort)IPAddress.HostToNetworkOrder((short)protocol), Interface = index };
        }

        private PacketInstruction[] DhcpFilter(bool server) {
            // The test client also needs ARP for its temporary IPv4 address.
            return new[] {
                new PacketInstruction(0x28, 12),
                new PacketInstruction(0x15, 0x806, server ? (byte)11 : (byte)10),
                new PacketInstruction(0x15, 0x800, 0, 10),
                new PacketInstruction(0x30, 23),
                new PacketInstruction(0x15, 17, 0, 8),
                new PacketInstruction(0x28, 20),
                new PacketInstruction(0x45, 0x3fff, 6),
                new PacketInstruction(0xb1, 14),
                new PacketInstruction(0x48, 14),
                new PacketInstruction(0x15, server ? 68u : 67u, 0, 3),
                new PacketInstruction(0x48, 16),
                new PacketInstruction(0x15, server ? 67u : 68u, 0, 1),
                new PacketInstruction(0x06, (uint)buffer.Length),
                new PacketInstruction(0x06, 0)
            };
        }

        private PacketInstruction[] DiscoveryFilter() {
            var filter = new List<PacketInstruction> { new PacketInstruction(0x28, 12) };
            var matches = new List<int>();
            void Accept(uint value) {
                matches.Add(filter.Count);
                filter.Add(new PacketInstruction(0x15, value));
            }
            foreach (int type in Wire.DiscoveryEtherTypes) Accept((uint)type);
            // Tagged frames reach the bounded VLAN and IP parsers before classification.
            foreach (uint type in new uint[] { 0x8100, 0x88a8, 0x9100 }) Accept(type);
            int ipv4 = filter.Count;
            filter.Add(new PacketInstruction(0x15, 0x0800));
            filter.Add(new PacketInstruction(0x30, 23));
            foreach (uint protocol in new uint[] { 88, 89, 103, 112 }) Accept(protocol);
            filter.Add(new PacketInstruction(0x15, 17, 0, 5));
            filter.Add(new PacketInstruction(0xb1, 14)); // Actual IPv4 header size.
            filter.Add(new PacketInstruction(0x48, 14));
            Accept(67);
            filter.Add(new PacketInstruction(0x48, 16));
            Accept(67);
            filter.Add(new PacketInstruction(0x06, 0));

            int ipv6 = filter.Count;
            filter.Add(new PacketInstruction(0x15, 0x86dd));
            filter.Add(new PacketInstruction(0x30, 20));
            foreach (uint protocol in new uint[] { 0, 43, 51, 58, 60, 88, 89, 103, 112 }) Accept(protocol);
            filter.Add(new PacketInstruction(0x15, 17, 0, 4));
            filter.Add(new PacketInstruction(0x28, 54));
            Accept(547);
            filter.Add(new PacketInstruction(0x28, 56));
            Accept(547);
            filter.Add(new PacketInstruction(0x06, 0));

            int llc = filter.Count;
            filter.Add(new PacketInstruction(0x25, 1500, 4));
            filter.Add(new PacketInstruction(0x30, 14));
            foreach (uint dsap in new uint[] { 0x42, 0xaa, 0xfe }) Accept(dsap);
            filter.Add(new PacketInstruction(0x06, 0));
            int accept = filter.Count;
            filter.Add(new PacketInstruction(0x06, (uint)buffer.Length));
            filter[ipv4] = new PacketInstruction(0x15, 0x0800, 0, (byte)(ipv6 - ipv4 - 1));
            filter[ipv6] = new PacketInstruction(0x15, 0x86dd, 0, (byte)(llc - ipv6 - 1));
            foreach (int match in matches)
                filter[match] = new PacketInstruction(0x15, filter[match].Value, (byte)(accept - match - 1));
            return filter.ToArray();
        }

        private PacketInstruction[] DiscoveryUdpFilter(int[] ports) {
            if (ports == null || ports.Length == 0 || ports.Length > 64)
                throw new ArgumentException("Supply up to 64 UDP ports for discovery capture.", nameof(ports));
            var ipv4 = DiscoveryUdpPortFilter(ports, false);
            var ipv6 = DiscoveryUdpPortFilter(ports, true);
            var filter = new List<PacketInstruction> {
                new PacketInstruction(0x28, 12),
                new PacketInstruction(0x15, 0x0800, 0, (byte)ipv4.Length)
            };
            filter.AddRange(ipv4);
            filter.Add(new PacketInstruction(0x15, 0x86dd, 0, (byte)ipv6.Length));
            filter.AddRange(ipv6);
            filter.Add(new PacketInstruction(0x06, 0));
            return filter.ToArray();
        }

        private PacketInstruction[] DiscoveryUdpPortFilter(int[] ports, bool ipv6) {
            // For IPv4, the BPF index register holds the actual IP header length.
            var filter = new List<PacketInstruction> {
                new PacketInstruction(0x30, ipv6 ? 20u : 23u),
                new PacketInstruction(0x15, 17)
            };
            if (!ipv6) {
                filter.Add(new PacketInstruction(0x28, 20));
                filter.Add(new PacketInstruction(0x45, 0x3fff));
                filter.Add(new PacketInstruction(0xb1, 14));
            }
            ushort loadPort = ipv6 ? (ushort)0x28 : (ushort)0x48;
            uint offset = ipv6 ? 54u : 14u;
            var matches = new List<int>();
            for (int i = 0; i < 2; i++) {
                filter.Add(new PacketInstruction(loadPort, offset + (uint)(2 * i)));
                foreach (int port in ports) {
                    matches.Add(filter.Count);
                    filter.Add(new PacketInstruction(0x15, (uint)port));
                }
            }
            int reject = filter.Count;
            filter[1] = new PacketInstruction(0x15, 17, 0, (byte)(reject - 2));
            if (!ipv6) filter[3] = new PacketInstruction(0x45, 0x3fff, (byte)(reject - 4));
            foreach (int match in matches)
                filter[match] = new PacketInstruction(0x15, filter[match].Value, (byte)(reject - match));
            filter.Add(new PacketInstruction(0x06, 0));
            filter.Add(new PacketInstruction(0x06, (uint)buffer.Length));
            return filter.ToArray();
        }

        private void InstallFilter(PacketInstruction[] instructions) {
            var pinned = GCHandle.Alloc(instructions, GCHandleType.Pinned);
            try {
                var program = new PacketProgram { Length = (ushort)instructions.Length, Instructions = pinned.AddrOfPinnedObject() };
                if (setsockopt(fd, SocketLevel, AttachFilter, ref program, (uint)Marshal.SizeOf<PacketProgram>()) != 0)
                    throw Error("Linux could not attach the packet filter. Check that the environment allows classic BPF socket filters, then retry.");
            } finally { pinned.Free(); }
        }

        private static DhcpTransportException Error(string message) {
            return new DhcpTransportException(message, new Win32Exception(Marshal.GetLastWin32Error()));
        }

        public override byte[] Receive() {
            long count = recv(fd, buffer, (UIntPtr)(uint)buffer.Length, DontWait).ToInt64();
            if (count >= 0) {
                checkingBinding = false;
                return Wire.Slice(buffer, 0, (int)count);
            }
            int error = Marshal.GetLastWin32Error();
            // Linux reattaches the packet socket to the same interface on NETDEV_UP.
            bool temporary = dhcp && IsTemporaryNetworkError(error);
            if (temporary) checkingBinding = true;
            if (temporary || error == WouldBlock || error == Interrupted) {
                if (checkingBinding) {
                    uint size = (uint)Marshal.SizeOf<PacketAddress>();
                    if (getsockname(fd, out var address, ref size) != 0 || address.Interface != index)
                        throw new DhcpTransportException("The Linux packet socket lost its DHCP adapter binding. Reconnect the adapter, then retry.");
                }
                return null;
            }
            throw new DhcpTransportException("Linux could not receive an Ethernet frame. Check the adapter connection, then retry.", new Win32Exception(error));
        }

        public static bool IsTemporaryNetworkError(int error) => error == NetworkDown || error == NetworkReset;

        public override void Send(byte[] frame) {
            ushort type = Wire.U16(frame, 12);
            var address = LinkAddress(type < 0x600 ? (ushort)4 : type);
            long count = sendto(fd, frame, (UIntPtr)(uint)frame.Length, DontWait, ref address, (uint)Marshal.SizeOf<PacketAddress>()).ToInt64();
            if (count < 0) throw Error("Linux could not send an Ethernet frame. Check the adapter connection, then retry.");
            if (count != frame.Length) throw new DhcpTransportException("Linux sent only part of the Ethernet frame. Check the adapter connection, then retry.");
        }

        public override void Dispose() {
            if (fd < 0) return;
            close(fd);
            fd = -1;
        }
    }

}
