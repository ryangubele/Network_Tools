namespace NetworkTools.BandwidthTest
{
    using System;
    using System.Collections.Generic;
    using System.Runtime.InteropServices;

    internal static class LinuxBandwidthFilter
    {
        [DllImport("libc", SetLastError = true)]
        static extern int setsockopt(int fd, int level, int option, ref PacketProgram value, uint length);

        [StructLayout(LayoutKind.Sequential)]
        private struct PacketFilter
        {
            public ushort Code;
            public byte True, False;
            public uint Value;
            public PacketFilter(ushort code, byte yes, byte no, uint value)
            {
                Code = code; True = yes; False = no; Value = value;
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PacketProgram
        {
            public ushort Length;
            public IntPtr Instructions;
        }

        internal static bool Install(int fd, IEnumerable<int> ports)
        {
            var filter = new List<PacketFilter>();
            var labels = new Dictionary<string, int>();
            var jumps = new List<KeyValuePair<int, string>>();

            void Emit(ushort instruction, uint value)
            {
                filter.Add(new PacketFilter(instruction, 0, 0, value));
            }

            void Jump(string destination)
            {
                jumps.Add(new KeyValuePair<int, string>(filter.Count, destination));
                Emit(0x05, 0);
            }

            void Equal(uint value, string destination)
            {
                filter.Add(new PacketFilter(0x15, 0, 1, value));
                Jump(destination);
            }

            void Mark(string label) { labels.Add(label, filter.Count); }

            Emit(0x20, unchecked((uint)(-4096 + 28)));
            Equal(1, "Ethernet");
            Equal(772, "Ethernet");
            Emit(0x01, 0);
            Jump("Version");
            Mark("Ethernet");
            Emit(0x28, 12);
            Equal(0x0800, "L3");
            Equal(0x86dd, "L3");
            Equal(0x8100, "Vlan");
            Equal(0x88a8, "Vlan");
            Jump("Reject");
            Mark("Vlan");
            Emit(0x28, 16);
            Equal(0x0800, "L3Vlan");
            Equal(0x86dd, "L3Vlan");
            Equal(0x8100, "DoubleVlan");
            Equal(0x88a8, "DoubleVlan");
            Jump("Reject");
            Mark("DoubleVlan");
            Emit(0x28, 20);
            Equal(0x0800, "L3DoubleVlan");
            Equal(0x86dd, "L3DoubleVlan");
            Jump("Reject");
            Mark("L3");
            Emit(0x01, 14);
            Jump("Version");
            Mark("L3Vlan");
            Emit(0x01, 18);
            Jump("Version");
            Mark("L3DoubleVlan");
            Emit(0x01, 22);

            Mark("Version");
            Emit(0x50, 0);
            Emit(0x54, 0xf0);
            Equal(0x40, "IPv4");
            Equal(0x60, "IPv6");
            Jump("Reject");
            Mark("IPv4");
            Emit(0x50, 9);
            Equal(6, "IPv4Ports");
            Equal(17, "IPv4Udp");
            Jump("Reject");
            Mark("IPv4Udp");
            Emit(0x48, 6);
            Emit(0x54, 0x3fff);
            Equal(0, "IPv4Ports");
            Jump("Accept");
            Mark("IPv4Ports");
            Emit(0x50, 0);
            Emit(0x54, 15);
            Emit(0x64, 2);
            Emit(0x0c, 0);
            Emit(0x07, 0);
            Jump("Ports");
            Mark("IPv6");
            Emit(0x50, 6);
            Equal(6, "IPv6Ports");
            Equal(17, "IPv6Ports");

            Equal(0, "Accept");
            Equal(43, "Accept");
            Equal(44, "Accept");
            Equal(51, "Accept");
            Equal(60, "Accept");
            Jump("Reject");
            Mark("IPv6Ports");
            Emit(0x00, 40);
            Emit(0x0c, 0);
            Emit(0x07, 0);
            Mark("Ports");
            Emit(0x48, 0);
            foreach (int port in ports) { Equal((uint)port, "Accept"); }
            Emit(0x48, 2);
            foreach (int port in ports) { Equal((uint)port, "Accept"); }
            Mark("Reject");
            Emit(0x06, 0);
            Mark("Accept");
            Emit(0x06, uint.MaxValue);
            foreach (var jump in jumps)
            {
                filter[jump.Key] = new PacketFilter(0x05, 0, 0, (uint)(labels[jump.Value] - jump.Key - 1));
            }
            var pin = GCHandle.Alloc(filter.ToArray(), GCHandleType.Pinned);
            try
            {
                var program = new PacketProgram { Length = (ushort)filter.Count, Instructions = pin.AddrOfPinnedObject() };
                return setsockopt(fd, 1, 26, ref program, (uint)Marshal.SizeOf<PacketProgram>()) == 0;
            }
            finally { pin.Free(); }
        }

    }
}
