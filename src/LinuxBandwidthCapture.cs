namespace NetworkTools.Elevation
{
    using System;
    using System.Buffers.Binary;
    using System.Collections.Generic;
    using System.ComponentModel;
    using System.IO;
    using System.Net;
    using System.Runtime.InteropServices;
    using System.Threading;
    using NetworkTools.BandwidthTest;

    internal sealed class LinuxBandwidthCapture : IDisposable
    {
        [StructLayout(LayoutKind.Sequential, Size = 20)]
        struct PacketAddress
        {
            internal ushort Family, Protocol;
            internal int Interface;
            internal ushort Hardware;
            internal byte Type, Length;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct PollDescriptor
        {
            internal int Fd;
            internal short Events, Reply;
        }

        [DllImport("libc", SetLastError = true)]
        static extern int socket(int family, int type, int protocol);
        [DllImport("libc", SetLastError = true)]
        static extern int setsockopt(int fd, int level, int option, ref int value, uint size);
        [DllImport("libc", SetLastError = true)]
        static extern int getsockopt(int fd, int level, int option, [Out] uint[] stats, ref uint size);
        [DllImport("libc", SetLastError = true)]
        static extern int poll(ref PollDescriptor descriptor, UIntPtr count, int timeout);
        [DllImport("libc", SetLastError = true)]
        static extern IntPtr recvfrom(int fd, [Out] byte[] bytes, UIntPtr size, int flags, out PacketAddress address, ref uint length);
        [DllImport("libc")]
        static extern int close(int fd);

        readonly HashSet<int> ports;
        readonly byte[] buffer = new byte[256];
        readonly uint[] stats = new uint[2];
        readonly int fd;
        long dropped;

        internal LinuxBandwidthCapture(HashSet<int> ports)
        {
            this.ports = ports;
            fd = socket(17, 3 | 0x80000, (ushort)IPAddress.HostToNetworkOrder((short)3));
            if (fd < 0) throw new IOException("Could not open Linux bandwidth packet observation.", new Win32Exception());
            try
            {
                int size = 8 * 1024 * 1024;
                if (setsockopt(fd, 1, 33, ref size, 4) != 0) setsockopt(fd, 1, 8, ref size, 4);
                if (!LinuxBandwidthFilter.Install(fd, ports)) throw new IOException("Could not install the bandwidth packet filter.");
            }
            catch { Dispose(); throw; }
        }

        internal void AddPort(ushort port)
        {
            if (ports.Contains(port)) return;
            if (ports.Count >= 256) throw new InvalidDataException("Too many ports for bandwidth packet observation.");
            ports.Add(port);
            if (!LinuxBandwidthFilter.Install(fd, ports)) throw new IOException("Could not update the bandwidth packet filter.");
        }

        internal (byte[], long, byte) Read(bool nonblocking, CancellationToken stop)
        {
            var wait = new PollDescriptor { Fd = fd, Events = 1 };
            int ready = poll(ref wait, (UIntPtr)1, nonblocking ? 0 : 20);
            if (ready == 0 || (ready < 0 && Marshal.GetLastWin32Error() == 4)) return default;
            if (ready < 0 || (wait.Reply & 1) == 0) throw new IOException("Linux bandwidth capture stopped.");
            for (int i = 0; i < 32 && !stop.IsCancellationRequested; i++)
            {
                uint size = (uint)Marshal.SizeOf<PacketAddress>();
                int length = recvfrom(fd, buffer, (UIntPtr)buffer.Length, 0x60, out var address, ref size).ToInt32();
                if (length < 0)
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == 11) return default;
                    if (error == 4) continue;
                    throw new IOException("Linux bandwidth capture could not read a packet.", new Win32Exception(error));
                }
                if (length < 14 || address.Type == 3 || (address.Hardware == 772 && address.Type == 4)) continue;
                int copied = Math.Min(buffer.Length, length);
                var data = new byte[copied + 8];
                BinaryPrimitives.WriteInt32LittleEndian(data, address.Interface);
                BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(4), address.Hardware);
                data[6] = address.Type == 4 ? (byte)1 : (byte)0;
                buffer.AsSpan(0, copied).CopyTo(data.AsSpan(8));
                return (data, length, 0);
            }
            return default;
        }

        internal (long, long) Drops()
        {
            uint size = 8;
            if (getsockopt(fd, 263, 6, stats, ref size) == 0) dropped += stats[1];
            return (dropped, 0L);
        }

        public void Dispose() => close(fd);
    }
}
