namespace __NAMESPACE__ {
    using System;
    using System.Collections.Concurrent;
    using System.Collections.Generic;
    using System.IO;
    using System.Linq;
    using System.Runtime.InteropServices;
    using System.Threading;
    public sealed class PktmonDiscoveryLink : IDisposable {
        private const string Library = "Pktmonapi.dll";
        private const uint ApiVersion = 0x00010000, NetworkInterface = 1;
        private const int SourceTextSize = 384, SourceFlagsOffset = 400, SourceDetailOffset = 408, SourceSize = 424;
        private const ushort CaptureSize = 4096, Ethernet = 1, Wifi = 2;
        private const int QueueCapacity = 512;
        internal static readonly int[] CaptureEtherTypes = Wire.DiscoveryEtherTypes;
        internal static string EthernetCaptureFilter(bool ospf) {
            string types = string.Join(" or ", CaptureEtherTypes.Concat(new[] { 0x8100, 0x88a8, 0x9100 })
                .Select(type => "ether[12:2] = 0x" + type.ToString("X4")));
            string ip = "ip proto 88 or ip proto 103 or ip proto 112 or (ip and udp port 67)";
            string ip6 = "ip6 proto 0 or ip6 proto 43 or ip6 proto 51 or ip6 proto 58 or ip6 proto 60 or " +
                "ip6 proto 88 or ip6 proto 103 or ip6 proto 112 or (ip6 and udp port 547)";
            string llc = "(ether[12:2] <= 1500 and (ether[14] = 0x42 or ether[14] = 0xaa or ether[14] = 0xfe))";
            return types + " or " + llc + " or " + ip + " or " + ip6 + (ospf ? " or ip proto 89 or ip6 proto 89" : "");
        }
        private readonly ConcurrentQueue<byte[]> frames = new ConcurrentQueue<byte[]>();
        private readonly ConcurrentQueue<byte[]> udpFrames = new ConcurrentQueue<byte[]>();
        private bool traceClosed;
        public AutoResetEvent TraceReady { get; }
        private readonly ConcurrentQueue<(byte[], long)> traceFrames = new ConcurrentQueue<(byte[], long)>();
        private readonly DataCallback callback;
        private readonly bool captureTopology, captureOspf, captureDhcp, captureTrace;
        private readonly HashSet<int> udpPorts;
        private IntPtr handle, session, stream;
        private int queued, udpQueued, traceQueued;
        private long dropped;

        [UnmanagedFunctionPointer(CallingConvention.Winapi)]
        private delegate void DataCallback(IntPtr context, ref StreamData data);

        [StructLayout(LayoutKind.Sequential)]
        private struct StreamData {
            public IntPtr Data;
            public uint DataSize, MetadataOffset, PacketOffset, PacketLength, MissedWrites, MissedReads;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct StreamConfiguration {
            public IntPtr Context, EventCallback, DataCallback;
            public ushort BufferMultiplier, TruncationSize;
        }

        [DllImport(Library, ExactSpelling = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern int PacketMonitorInitialize(uint version, IntPtr reserved, out IntPtr handle);
        [DllImport(Library, ExactSpelling = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern void PacketMonitorUninitialize(IntPtr handle);
        [DllImport(Library, ExactSpelling = true, CharSet = CharSet.Unicode), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern int PacketMonitorCreateLiveSession(IntPtr handle, string name, out IntPtr session);
        [DllImport(Library, ExactSpelling = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern void PacketMonitorCloseSessionHandle(IntPtr session);
        [DllImport(Library, ExactSpelling = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern int PacketMonitorEnumDataSources(IntPtr handle, uint kind, byte showHidden,
            UIntPtr capacity, out UIntPtr needed, IntPtr sources);
        [DllImport(Library, ExactSpelling = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern int PacketMonitorAddSingleDataSourceToSession(IntPtr session, IntPtr source);
        [DllImport(Library, ExactSpelling = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern int PacketMonitorCreateRealtimeStream(IntPtr handle, ref StreamConfiguration config, out IntPtr stream);
        [DllImport(Library, ExactSpelling = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern void PacketMonitorCloseRealtimeStream(IntPtr stream);
        [DllImport(Library, ExactSpelling = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern int PacketMonitorAttachOutputToSession(IntPtr session, IntPtr stream);
        [DllImport(Library, ExactSpelling = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern int PacketMonitorSetSessionActive(IntPtr session, byte active);

        public static bool IsAvailable {
            get {
                if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows) ||
                    !NativeLibrary.TryLoad(Library, typeof(PktmonDiscoveryLink).Assembly, DllImportSearchPath.System32, out var library))
                    return false;
                try { return NativeLibrary.TryGetExport(library, "PacketMonitorCreateRealtimeStream", out _); }
                finally { NativeLibrary.Free(library); }
            }
        }

        internal PktmonDiscoveryLink(bool captureTopology, bool captureOspf, int[] ports, bool captureDhcp)
            : this(captureTopology, captureOspf, ports, captureDhcp, false) { }

        internal PktmonDiscoveryLink(bool captureTopology, bool captureOspf, int[] ports, bool captureDhcp, bool captureTrace) {
            callback = Capture;
            this.captureTrace = captureTrace;
            if (captureTrace) TraceReady = new AutoResetEvent(false);
            this.captureTopology = captureTopology;
            this.captureOspf = captureOspf;
            this.captureDhcp = captureDhcp;
            udpPorts = new HashSet<int>(ports);
        }

        public PktmonDiscoveryLink(string adapterId, string description, byte[] mac, bool captureTopology,
                                   bool captureOspf, int[] ports) : this(adapterId, description, mac, captureTopology, captureOspf, ports, false) { }

        // The traceroute assembly is compiled independently. Only pass BCL types across that boundary.
        public static Tuple<IDisposable, Func<(byte[], long)>, WaitHandle> OpenTrace(System.Net.NetworkInformation.NetworkInterface adapter) {
            var link = new PktmonDiscoveryLink(adapter.Id, adapter.Description, adapter.GetPhysicalAddress().GetAddressBytes(),
                false, false, Array.Empty<int>(), false, true);
            return Tuple.Create<IDisposable, Func<(byte[], long)>, WaitHandle>(link, link.ReceiveTrace, link.TraceReady);
        }

        internal PktmonDiscoveryLink(string adapterId, string description, byte[] mac, bool captureTopology,
                                     bool captureOspf, int[] ports, bool captureDhcp, bool captureTrace = false)
            : this(captureTopology, captureOspf, ports, captureDhcp, captureTrace) {
            try {
                Check(PacketMonitorInitialize(ApiVersion, IntPtr.Zero, out handle), "open Packet Monitor");
                string tool = captureTrace ? "traceroute" : captureDhcp ? "DHCP" : "discovery";
                Check(PacketMonitorCreateLiveSession(handle, "Network Tools " + tool + " " + Guid.NewGuid(), out session), "create a capture session");
                SelectAdapter(adapterId, description, mac);
                var config = new StreamConfiguration {
                    DataCallback = Marshal.GetFunctionPointerForDelegate(callback),
                    BufferMultiplier = 2,
                    TruncationSize = captureTrace ? (ushort)256 : CaptureSize
                };
                Check(PacketMonitorCreateRealtimeStream(handle, ref config, out stream), "open the packet stream");
                Check(PacketMonitorAttachOutputToSession(session, stream), "attach the packet stream");
                Check(PacketMonitorSetSessionActive(session, 1), "start the capture session");
            } catch { Dispose(); throw; }
        }

        private static void Check(int result, string operation) {
            if (result < 0)
                throw new IOException("Windows Packet Monitor could not " + operation + " (0x" + result.ToString("X8") + ").");
        }

        private void SelectAdapter(string adapterId, string description, byte[] mac) {
            Check(PacketMonitorEnumDataSources(handle, NetworkInterface, 0, UIntPtr.Zero, out var required, IntPtr.Zero),
                "size the interface list");
            ulong capacity = required.ToUInt64();
            if (capacity < (uint)IntPtr.Size || capacity > 1048576) throw new IOException("Invalid Packet Monitor interface list size.");
            var buffer = Marshal.AllocHGlobal((int)capacity);
            try {
                Check(PacketMonitorEnumDataSources(handle, NetworkInterface, 0, required, out required, buffer),
                    "read the interface list");
                int size = (int)Math.Min(capacity, required.ToUInt64());
                if (size < IntPtr.Size) throw new IOException("Invalid Packet Monitor interface list.");
                int count = Marshal.ReadInt32(buffer);
                if (count < 0 || count > size / IntPtr.Size - 1) throw new IOException("Invalid Packet Monitor interface count.");
                var sources = new byte[count][];
                for (int i = 0; i < count; i++) {
                    IntPtr source = Marshal.ReadIntPtr(buffer, IntPtr.Size * (i + 1));
                    long offset = source.ToInt64() - buffer.ToInt64();
                    if (offset < 0 || offset > size - SourceSize || Marshal.ReadInt32(source) != NetworkInterface) continue;
                    sources[i] = new byte[SourceSize];
                    Marshal.Copy(source, sources[i], 0, SourceSize);
                }
                int index = FindAdapterSource(sources, adapterId, description, mac);
                IntPtr match = Marshal.ReadIntPtr(buffer, IntPtr.Size * (index + 1));
                Check(PacketMonitorAddSingleDataSourceToSession(session, match), "select the adapter");
            } finally { Marshal.FreeHGlobal(buffer); }
        }

        internal static int FindAdapterSource(byte[][] sources, string adapterId, string description, byte[] mac) {
            byte[] id = Guid.TryParse(adapterId, out var guid) ? guid.ToByteArray() : null;
            int best = 0, match = -1;
            for (int i = 0; i < sources.Length; i++) {
                byte[] source = sources[i];
                if (source == null) continue;
                int flags = BitConverter.ToInt32(source, SourceFlagsOffset);
                var detail = source.AsSpan(SourceDetailOffset, 16);
                bool macMatches = (flags & 8) != 0 && mac.Length == 6 && detail.Slice(0, 6).SequenceEqual(mac);
                // When both flags are set the MAC replaces the first six GUID bytes.
                bool idMatches = (flags & 1) != 0 && id != null && ((flags & 8) == 0
                    ? detail.SequenceEqual(id)
                    : macMatches && detail.Slice(6).SequenceEqual(id.AsSpan(6)));
                int rank = idMatches ? 3 : macMatches ? 2 : 0;
                if (rank == 0 && !string.IsNullOrWhiteSpace(description)) {
                    string names = System.Text.Encoding.Unicode.GetString(source, 4, SourceTextSize);
                    if (names.Split('\0').Contains(description, StringComparer.OrdinalIgnoreCase)) rank = 1;
                }
                if (rank > best) { best = rank; match = i; }
                else if (rank == best) match = -1;
            }
            if (match >= 0) return match;
            if (best > 0) throw new IOException("Packet Monitor found multiple matching interfaces. Select an adapter with a distinct hardware address or use another capture provider.");
            throw new IOException("Packet Monitor could not identify the selected adapter.");
        }

        private void Capture(IntPtr context, ref StreamData data) {
            long received = captureTrace ? System.Diagnostics.Stopwatch.GetTimestamp() : 0;
            // The private stream ABI does not document whether missed-read and
            // missed-write fields are totals. Count only drops in our own queue.
            if (data.Data == IntPtr.Zero || data.PacketOffset > data.DataSize || data.PacketLength < 14 ||
                data.PacketLength > CaptureSize || data.PacketLength > data.DataSize - data.PacketOffset ||
                data.MetadataOffset > data.DataSize || data.DataSize - data.MetadataOffset < 16) return;
            int packetType = Marshal.ReadInt16(data.Data, (int)data.MetadataOffset + 14);
            var packet = IntPtr.Add(data.Data, (int)data.PacketOffset);
            int size = (int)data.PacketLength;
            byte[] bytes;
            if (packetType == Wifi) {
                bytes = ReadWifiFrame(packet, size, out bool udp);
                if (bytes == null) return;
                if (captureTrace) EnqueueTrace(bytes, received);
                else if (udp) QueueFrame(udpFrames, ref udpQueued, bytes);
                else QueueFrame(frames, ref queued, bytes);
            } else if (packetType == Ethernet) {
                int offset = 14, type = ReadU16(packet, 12);
                if (captureDhcp || captureTrace) {
                    bytes = captureTrace ? ReadTraceFrame(packet, size, type, offset) : ReadDhcpFrame(packet, size, 0, 6, type, offset);
                    if (bytes != null) {
                        if (captureTrace) EnqueueTrace(bytes, received);
                        else QueueFrame(frames, ref queued, bytes);
                    }
                    return;
                }
                if (!ReadVlanType(packet, size, ref offset, ref type)) return;
                bool topology = IsDiscoveryPayload(packet, offset, size, type);
                if (!topology && (udpPorts.Count == 0 || !IsDiscoveryUdpPayload(packet, offset, size, type, udpPorts))) return;
                bytes = new byte[size];
                Marshal.Copy(packet, bytes, 0, size);
                if (topology) QueueFrame(frames, ref queued, bytes);
                else QueueFrame(udpFrames, ref udpQueued, bytes);
            }
        }

        private void EnqueueTrace(byte[] bytes, long received) {
            // A native callback can finish after the stream is closed.
            lock (traceFrames) {
                if (traceClosed) return;
                QueueFrame(traceFrames, ref traceQueued, (bytes, received));
                TraceReady.Set();
            }
        }

        private void QueueFrame<T>(ConcurrentQueue<T> frames, ref int queued, T frame) {
            if (!Enqueue(frames, ref queued, frame)) Interlocked.Increment(ref dropped);
        }

        private static bool Enqueue<T>(ConcurrentQueue<T> frames, ref int queued, T frame) {
            if (Interlocked.Increment(ref queued) > QueueCapacity) { Interlocked.Decrement(ref queued); return false; }
            frames.Enqueue(frame);
            return true;
        }

        private byte[] ReadWifiFrame(IntPtr packet, int size, out bool udp) {
            udp = false;
            if (size < 32) return null;
            int control = Marshal.ReadByte(packet) | (Marshal.ReadByte(packet, 1) << 8);
            if ((control & 0x400f) != 8) return null;
            bool toDs = (control & 0x0100) != 0, fromDs = (control & 0x0200) != 0;
            int header = toDs && fromDs ? 30 : 24;
            int dst = toDs ? 16 : 4;
            int src = fromDs ? toDs ? 24 : 16 : 10;
            if ((control & 0x0080) != 0) {
                if (header + 2 > size || (Marshal.ReadByte(packet, header) & 0x80) != 0) return null;
                header += (control & 0x8000) == 0 ? 2 : 6;
            }
            if (header + 8 > size || Marshal.ReadByte(packet, header) != 0xaa ||
                Marshal.ReadByte(packet, header + 1) != 0xaa || Marshal.ReadByte(packet, header + 2) != 3) return null;
            int vendor = (Marshal.ReadByte(packet, header + 3) << 16) |
                (Marshal.ReadByte(packet, header + 4) << 8) | Marshal.ReadByte(packet, header + 5);
            bool lengthEncoded = vendor == 0x00000c;
            int type = (Marshal.ReadByte(packet, header + 6) << 8) | Marshal.ReadByte(packet, header + 7);
            if (captureTrace) return vendor == 0 ? ReadTraceFrame(packet, size, type, header + 8) : null;
            if (captureDhcp) return vendor == 0 ? ReadDhcpFrame(packet, size, dst, src, type, header + 8) : null;
            if (vendor != 0 && !lengthEncoded) return null;
            if (lengthEncoded) {
                if (!captureTopology || (type != 0x2000 && type != 0x0111)) return null;
            } else {
                int network = header + 8, innerType = type;
                if (!ReadVlanType(packet, size, ref network, ref innerType)) return null;
                if (!IsDiscoveryPayload(packet, network, size, innerType)) {
                    udp = udpPorts.Count != 0 && IsDiscoveryUdpPayload(packet, network, size, innerType, udpPorts);
                    if (!udp) return null;
                }
            }
            int offset = lengthEncoded ? header : header + 8;
            int payload = size - offset;
            if (lengthEncoded && payload > 1500) return null;
            var bytes = new byte[14 + payload];
            Marshal.Copy(IntPtr.Add(packet, dst), bytes, 0, 6);
            Marshal.Copy(IntPtr.Add(packet, src), bytes, 6, 6);
            int field = lengthEncoded ? payload : type;
            bytes[12] = (byte)(field >> 8);
            bytes[13] = (byte)field;
            Marshal.Copy(IntPtr.Add(packet, offset), bytes, 14, payload);
            return bytes;
        }

        private static byte[] ReadTraceFrame(IntPtr packet, int size, int type, int offset) {
            if (!ReadVlanType(packet, size, ref offset, ref type)) return null;
            bool v6 = type == 0x86dd;
            if ((!v6 && type != 0x0800) || size - offset < (v6 ? 40 : 20) ||
                Marshal.ReadByte(packet, offset + (v6 ? 6 : 9)) != (v6 ? 58 : 1)) return null;
            int header = v6 ? 40 : (Marshal.ReadByte(packet, offset) & 15) * 4;
            if (header < 20 || size - offset < header + 8) return null;
            int icmp = Marshal.ReadByte(packet, offset + header);
            if (v6 ? icmp != 1 && icmp != 3 : icmp != 3 && icmp != 11) return null;
            // Normalize Wi-Fi and VLAN encapsulation for the common ICMP quote parser.
            var bytes = new byte[14 + Math.Min(size - offset, 178)];
            bytes[12] = (byte)(type >> 8);
            bytes[13] = (byte)type;
            Marshal.Copy(IntPtr.Add(packet, offset), bytes, 14, bytes.Length - 14);
            return bytes;
        }

        private static byte[] ReadDhcpFrame(IntPtr packet, int size, int dst, int src, int type, int offset) {
            if (!ReadVlanType(packet, size, ref offset, ref type)) return null;
            if (type == 0x0800) {
                if (size - offset < 20 || Marshal.ReadByte(packet, offset + 9) != 17 ||
                    (ReadU16(packet, offset + 6) & 0x3fff) != 0) return null;
                int header = (Marshal.ReadByte(packet, offset) & 15) * 4;
                int udp = offset + header;
                if (header < 20 || size - udp < 8 || ReadU16(packet, udp) != 67 || ReadU16(packet, udp + 2) != 68)
                    return null;
            } else if (type != 0x0806 || size - offset < 28) return null;

            // The DHCP parser expects a plain Ethernet header ahead of IP or ARP.
            var bytes = new byte[14 + size - offset];
            Marshal.Copy(IntPtr.Add(packet, dst), bytes, 0, 6);
            Marshal.Copy(IntPtr.Add(packet, src), bytes, 6, 6);
            bytes[12] = (byte)(type >> 8);
            bytes[13] = (byte)type;
            Marshal.Copy(IntPtr.Add(packet, offset), bytes, 14, size - offset);
            return bytes;
        }

        private static bool ReadVlanType(IntPtr packet, int size, ref int offset, ref int type) {
            for (int tags = 0; type == 0x8100 || type == 0x88a8 || type == 0x9100; tags++) {
                if (tags == 4 || offset + 4 > size) return false;
                type = ReadU16(packet, offset + 2);
                offset += 4;
            }
            return true;
        }

        private static int ReadU16(IntPtr packet, int offset) {
            return (Marshal.ReadByte(packet, offset) << 8) | Marshal.ReadByte(packet, offset + 1);
        }

        private static bool IsDiscoveryUdpPayload(IntPtr packet, int offset, int size, int type, HashSet<int> ports) {
            int udp;
            if (type == 0x0800 && offset + 20 <= size && Marshal.ReadByte(packet, offset + 9) == 17) {
                int header = (Marshal.ReadByte(packet, offset) & 15) * 4;
                if (header < 20) return false;
                udp = offset + header;
            } else if (type == 0x86dd && offset + 40 <= size && Marshal.ReadByte(packet, offset + 6) == 17) {
                udp = offset + 40;
            } else return false;
            return udp + 8 <= size && ports.Contains(ReadU16(packet, udp + 2));
        }

        private bool IsDiscoveryPayload(IntPtr packet, int offset, int size, int type) {
            if (!captureTopology && !captureOspf) return false;
            if (captureTopology) {
                if (Array.IndexOf(CaptureEtherTypes, type) >= 0) return true;
                if (type >= 3 && type <= 1500 && size - offset >= 3) {
                    int dsap = Marshal.ReadByte(packet, offset);
                    return dsap == 0x42 || dsap == 0xfe || dsap == 0xaa;
                }
            }
            bool v6 = type == 0x86dd;
            if ((!v6 && type != 0x0800) || size - offset < (v6 ? 40 : 20)) return false;
            int next = Marshal.ReadByte(packet, offset + (v6 ? 6 : 9));
            int header = v6 ? 40 : (Marshal.ReadByte(packet, offset) & 15) * 4;
            if (header < 20) return false;
            offset += header;
            while (v6 && (next == 0 || next == 43 || next == 60 || next == 51) && size - offset >= 2) {
                int units = Marshal.ReadByte(packet, offset + 1);
                int length = next == 51 ? (units + 2) * 4 : (units + 1) * 8;
                next = Marshal.ReadByte(packet, offset);
                offset += length;
            }
            if (size <= offset) return false;
            if (next == 89) return captureOspf;
            if (!captureTopology) return false;
            if (next == 58 && v6) {
                int icmp = Marshal.ReadByte(packet, offset);
                return icmp >= 133 && icmp <= 136;
            }
            if (next == 103 || next == 112 || next == 88) return true;
            if (next != 17 || size - offset < 8) return false;
            int port = v6 ? 547 : 67;
            return ReadU16(packet, offset) == port || ReadU16(packet, offset + 2) == port;
        }

        private static T Dequeue<T>(ConcurrentQueue<T> frames, ref int queued) {
            if (!frames.TryDequeue(out var frame)) return default;
            Interlocked.Decrement(ref queued);
            return frame;
        }

        public byte[] Receive() { return Dequeue(frames, ref queued); }
        public byte[] ReceiveUdp() { return Dequeue(udpFrames, ref udpQueued); }
        public (byte[], long) ReceiveTrace() { return Dequeue(traceFrames, ref traceQueued); }
        internal (long, long) TraceDrops() => (0L, Interlocked.Read(ref dropped));

        public void Dispose() {
            if (session != IntPtr.Zero) { PacketMonitorSetSessionActive(session, 0); }
            if (stream != IntPtr.Zero) { PacketMonitorCloseRealtimeStream(stream); stream = IntPtr.Zero; }
            if (session != IntPtr.Zero) { PacketMonitorCloseSessionHandle(session); session = IntPtr.Zero; }
            if (handle != IntPtr.Zero) { PacketMonitorUninitialize(handle); handle = IntPtr.Zero; }
            if (captureTrace) lock (traceFrames) {
                traceClosed = true;
                TraceReady.Dispose();
            }
            GC.KeepAlive(callback);
        }
    }
}
