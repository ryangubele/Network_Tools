using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;

namespace NetworkTools
{
    public static class LinuxNeighborCache
    {
        private const ushort NetlinkFamily = 16;
        private const byte IPv4Family = 2;
        private const byte IPv6Family = 10;
        private const int HeaderSize = 16;
        private const int NeighborSize = 12;
        private const ushort GetNeighbor = 30;
        private const ushort NewNeighbor = 28;
        private const ushort Error = 2;
        private const ushort Done = 3;
        private const ushort DumpInterrupted = 0x10;
        private const ushort RequestDump = 0x301;
        private const int Sequence = 1;

        [StructLayout(LayoutKind.Sequential)]
        private struct NetlinkAddress
        {
            internal ushort Family;
            internal ushort Padding;
            internal uint Port;
            internal uint Groups;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PollDescriptor
        {
            internal int Socket;
            internal short Events;
            internal short ReturnedEvents;
        }

        [DllImport("libc", SetLastError = true)]
        private static extern int socket(int family, int type, int protocol);
        [DllImport("libc")]
        private static extern int close(int fd);
        [DllImport("libc")]
        private static extern uint if_nametoindex([MarshalAs(UnmanagedType.LPUTF8Str)] string name);
        [DllImport("libc", SetLastError = true)]
        private static extern IntPtr sendto(int fd, byte[] buffer, UIntPtr length, int flags, ref NetlinkAddress address, uint addressSize);
        [DllImport("libc", SetLastError = true)]
        private static extern IntPtr recvfrom(int fd, [Out] byte[] buffer, UIntPtr length, int flags, out NetlinkAddress address, ref uint addressSize);
        [DllImport("libc", SetLastError = true)]
        private static extern int poll(ref PollDescriptor descriptor, UIntPtr count, int timeout);

        public static Dictionary<string, string> Read(string interfaceName, bool includeIPv6)
        {
            var neighbors = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            uint interfaceIndex = string.IsNullOrEmpty(interfaceName) ? 0 : if_nametoindex(interfaceName);
            if (interfaceIndex == 0 && !string.IsNullOrEmpty(interfaceName)) return neighbors;

            const int routeProtocol = 0;
            const int rawCloseOnExec = 3 | 0x80000;
            int fd = socket(NetlinkFamily, rawCloseOnExec, routeProtocol);
            if (fd < 0) throw new Win32Exception(Marshal.GetLastWin32Error());
            try
            {
                var request = new byte[HeaderSize + NeighborSize];
                BitConverter.TryWriteBytes(request.AsSpan(), request.Length);
                BitConverter.TryWriteBytes(request.AsSpan(4), GetNeighbor);
                BitConverter.TryWriteBytes(request.AsSpan(6), RequestDump);
                BitConverter.TryWriteBytes(request.AsSpan(8), Sequence);
                request[HeaderSize] = includeIPv6 ? (byte)0 : IPv4Family;

                uint addressSize = (uint)Marshal.SizeOf<NetlinkAddress>();
                var kernel = new NetlinkAddress { Family = NetlinkFamily };
                if (sendto(fd, request, (UIntPtr)request.Length, 0, ref kernel, addressSize).ToInt64() != request.Length)
                    throw new Win32Exception(Marshal.GetLastWin32Error());

                var buffer = new byte[65536];
                var descriptor = new PollDescriptor { Socket = fd, Events = 1 }; // POLLIN
                var clock = Stopwatch.StartNew();
                while (clock.ElapsedMilliseconds < 1000)
                {
                    int ready = poll(ref descriptor, (UIntPtr)1, Math.Max(0, 1000 - (int)clock.ElapsedMilliseconds));
                    if (ready == 0) break;
                    if (ready < 0)
                    {
                        int error = Marshal.GetLastWin32Error();
                        if (error == 4) continue; // EINTR
                        throw new Win32Exception(error);
                    }

                    uint senderSize = addressSize;
                    const int reportTruncation = 0x20;
                    long size = recvfrom(fd, buffer, (UIntPtr)buffer.Length, reportTruncation, out var sender, ref senderSize).ToInt64();
                    if (size < 0)
                    {
                        int error = Marshal.GetLastWin32Error();
                        if (error == 4) continue;
                        throw new Win32Exception(error);
                    }
                    if (senderSize != addressSize || sender.Family != NetlinkFamily || sender.Port != 0) continue;
                    if (size == 0 || size > buffer.Length) throw new InvalidDataException("Invalid netlink datagram size.");
                    if (ReadDatagram(buffer.AsSpan(0, (int)size), interfaceIndex, includeIPv6, neighbors)) return neighbors;
                }
                throw new TimeoutException("Timed out reading the Linux neighbor cache.");
            }
            finally { close(fd); }
        }

        private static bool ReadDatagram(ReadOnlySpan<byte> datagram, uint interfaceIndex, bool includeIPv6,
            Dictionary<string, string> neighbors)
        {
            while (datagram.Length >= HeaderSize)
            {
                int length = BitConverter.ToInt32(datagram);
                if (length < HeaderSize || length > datagram.Length) throw new InvalidDataException("Invalid netlink message size.");
                ushort type = BitConverter.ToUInt16(datagram.Slice(4));
                ushort flags = BitConverter.ToUInt16(datagram.Slice(6));
                if (BitConverter.ToInt32(datagram.Slice(8)) == Sequence)
                {
                    if ((flags & DumpInterrupted) != 0) throw new IOException("The kernel interrupted the neighbor dump.");
                    var payload = datagram.Slice(HeaderSize, length - HeaderSize);
                    if (type == NewNeighbor) ReadNeighbor(payload, interfaceIndex, includeIPv6, neighbors);
                    if (type == Error || type == Done)
                    {
                        if (payload.Length >= 4)
                        {
                            int status = BitConverter.ToInt32(payload);
                            if (status < 0) throw new Win32Exception(-status);
                        }
                        if (type == Done) return true;
                    }
                }
                datagram = datagram.Slice(Math.Min(Align(length), datagram.Length));
            }
            return false;
        }

        private static void ReadNeighbor(ReadOnlySpan<byte> payload, uint interfaceIndex, bool includeIPv6,
            Dictionary<string, string> neighbors)
        {
            if (payload.Length < NeighborSize) return;
            int addressLength = payload[0] == IPv4Family ? 4 : payload[0] == IPv6Family && includeIPv6 ? 16 : 0;
            if (addressLength == 0 || (interfaceIndex != 0 && BitConverter.ToUInt32(payload.Slice(4)) != interfaceIndex)) return;
            const ushort incompleteOrFailed = 0x01 | 0x20;
            if ((BitConverter.ToUInt16(payload.Slice(8)) & incompleteOrFailed) != 0) return;

            ReadOnlySpan<byte> ip = default;
            ReadOnlySpan<byte> link = default;
            var attributes = payload.Slice(NeighborSize);
            while (attributes.Length >= 4)
            {
                int length = BitConverter.ToUInt16(attributes);
                if (length < 4 || length > attributes.Length) return;
                int type = BitConverter.ToUInt16(attributes.Slice(2)) & 0x3fff;
                if (type == 1 && length - 4 == addressLength) ip = attributes.Slice(4, addressLength); // NDA_DST
                if (type == 2) link = attributes.Slice(4, length - 4); // NDA_LLADDR
                attributes = attributes.Slice(Math.Min(Align(length), attributes.Length));
            }
            if (!ip.IsEmpty && !link.IsEmpty)
                neighbors[new IPAddress(ip).ToString()] = BitConverter.ToString(link.ToArray()).Replace('-', ':').ToLowerInvariant();
        }

        private static int Align(int length) => (length + 3) & ~3;
    }
}
