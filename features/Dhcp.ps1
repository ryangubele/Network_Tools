#region DHCPv4

$script:DhcpClientSource = @'
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace __NAMESPACE__ {
    public sealed class DhcpTransportException : IOException {
        public DhcpTransportException(string message, Exception cause = null) : base(message, cause) { }
    }

    public abstract class DhcpLink : IDisposable {
        public virtual uint SourceAddress { get { return 0; } }
        public virtual bool HasEthernetHeader { get { return true; } }
        public virtual byte[] EthernetMac { get { return null; } }
        public virtual bool IsHostAddress(uint address) { return false; }
        public virtual void Register(byte[] mac) { }
        public abstract byte[] Receive();
        public abstract void Send(byte[] frame);
        public abstract void Dispose();
    }

    public sealed class PcapLink : DhcpLink {
        private const string Library = "network-tools-pcap";
        private const uint SearchDllDirectory = 0x100, SearchSystem32 = 0x800;
        private readonly string adapter;
        private const string Fallback = "Clear the Npcap checkbox or omit -UseNpcap to use Windows sockets.";
        private IntPtr handle;

        private static string CaptureLibraryPath {
            get {
                string system = Environment.SystemDirectory;
                return string.IsNullOrEmpty(system) ? null : Path.Combine(system, "Npcap", "wpcap.dll");
            }
        }

        public static bool IsAvailable { get { return File.Exists(CaptureLibraryPath); } }

        static PcapLink() {
            NativeLibrary.SetDllImportResolver(typeof(PcapLink).Assembly, Resolve);
        }

        private static IntPtr Resolve(string name, Assembly assembly, DllImportSearchPath? path) {
            if (name != Library) return IntPtr.Zero;
            string candidate = CaptureLibraryPath;
            if (candidate == null)
                throw new DhcpTransportException("Windows did not report the system folder for Npcap.");
            if (!File.Exists(candidate))
                throw new DhcpTransportException("The Npcap capture library is missing. Install or repair Npcap for Ethernet framing.");
            IntPtr library = LoadLibraryExW(candidate, IntPtr.Zero, SearchDllDirectory | SearchSystem32);
            if (library != IntPtr.Zero) return library;
            throw new DhcpTransportException("Windows could not load the Npcap capture library. Repair or reinstall Npcap.",
                new Win32Exception(Marshal.GetLastWin32Error()));
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern IntPtr LoadLibraryExW(string fileName, IntPtr file, uint flags);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern IntPtr pcap_open_live([MarshalAs(UnmanagedType.LPUTF8Str)] string device,
            int snaplen, int promisc, int timeout, StringBuilder error);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int pcap_setnonblock(IntPtr capture, int nonblock, StringBuilder error);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int pcap_datalink(IntPtr capture);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int pcap_compile(IntPtr capture, ref Filter filter, string expression, int optimize, uint mask);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int pcap_setfilter(IntPtr capture, ref Filter filter);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern void pcap_freecode(ref Filter filter);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int pcap_next_ex(IntPtr capture, out IntPtr header, out IntPtr data);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int pcap_sendpacket(IntPtr capture, byte[] data, int length);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern IntPtr pcap_geterr(IntPtr capture);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern void pcap_close(IntPtr capture);

        [StructLayout(LayoutKind.Sequential)]
        private struct Filter {
            public uint Length;
            public IntPtr Instructions;
        }

        public PcapLink(string device, string adapter, byte[] ethernetMac) :
            this(device, adapter, ethernetMac, "arp or (ip and udp src port 67 and dst port 68)") { }

        public static PcapLink OpenTransmitter(string device, string adapter) {
            return new PcapLink(device, adapter, null, null);
        }

        public PcapLink(string device, string adapter, byte[] ethernetMac, string captureFilter) {
            this.adapter = adapter;
            EthernetMac = ethernetMac;
            if (!IsAvailable)
                throw new DhcpTransportException("The Npcap capture library is missing. Install or repair Npcap for Ethernet framing. " + Fallback);
            var error = new StringBuilder(256);
            try { handle = pcap_open_live(device, 65535, captureFilter == null ? 0 : 1, 10, error); }
            catch (DhcpTransportException ex) { throw new DhcpTransportException(ex.Message + " " + Fallback, ex); }
            catch (EntryPointNotFoundException ex) {
                throw new DhcpTransportException("The Npcap capture library is incompatible. Update or reinstall Npcap. " + Fallback, ex);
            }
            if (handle == IntPtr.Zero) throw new DhcpTransportException("Npcap could not open adapter '" + adapter + "'. " +
                "Check that the adapter is connected and the Npcap driver is running. If Npcap is restricted to administrators, run PowerShell as administrator. " + Fallback,
                new IOException(error.ToString()));
            try {
                if (pcap_datalink(handle) != 1)
                    throw new DhcpTransportException("Npcap did not provide Ethernet frames on '" + adapter + "'. Select an Ethernet adapter. " + Fallback);
                if (captureFilter == null) return;
                if (pcap_setnonblock(handle, 1, error) != 0)
                    throw Error("set up capture", error.ToString());
                var filter = new Filter();
                if (pcap_compile(handle, ref filter, captureFilter, 1, uint.MaxValue) != 0)
                    throw Error("compile the capture filter");
                try {
                    if (pcap_setfilter(handle, ref filter) != 0) throw Error("apply the capture filter");
                } finally { pcap_freecode(ref filter); }
            } catch {
                Dispose();
                throw;
            }
        }

        public override byte[] EthernetMac { get; }
        public override bool IsHostAddress(uint address) { return Wire.IsHostAddress(address); }

        private DhcpTransportException Error(string action, string detail = null) {
            return new DhcpTransportException("Npcap could not " + action + ". Check the adapter connection and Npcap installation. " + Fallback,
                new IOException(detail ?? Marshal.PtrToStringAnsi(pcap_geterr(handle))));
        }

        public override byte[] Receive() {
            int result = pcap_next_ex(handle, out var header, out var data);
            if (result == 0) return null;
            if (result != 1) throw Error("receive Ethernet frames");
            int length = Marshal.ReadInt32(header, 8);
            if (length < 0 || length > 65535) throw Error("read the captured DHCP frame length", "The capture length was invalid.");
            var bytes = new byte[length];
            Marshal.Copy(data, bytes, 0, length);
            return bytes;
        }

        public override void Send(byte[] frame) {
            if (pcap_sendpacket(handle, frame, frame.Length) == 0) return;
            string detail = Marshal.PtrToStringAnsi(pcap_geterr(handle));
            string message = "Npcap could not send an Ethernet frame on '" + adapter +
                "'. Check that the adapter is connected or select another adapter. " + Fallback;
            if (!string.IsNullOrWhiteSpace(detail)) message += " Driver reported \"" + detail.Trim() + "\".";
            throw new DhcpTransportException(message, new IOException(detail));
        }

        public override void Dispose() {
            if (handle == IntPtr.Zero) return;
            pcap_close(handle);
            handle = IntPtr.Zero;
        }
    }

    public sealed class WindowsSocketLink : DhcpLink {
        private static readonly object RegistryGate = new object();
        private static readonly Dictionary<uint, AdapterSockets> Registry = new Dictionary<uint, AdapterSockets>();
        private readonly IPAddress local;
        private readonly Queue<byte[]> frames = new Queue<byte[]>();
        private AdapterSockets sockets;
        private ulong clientKey;

        public WindowsSocketLink(IPAddress local) {
            this.local = local;
            SourceAddress = Wire.U32(local.GetAddressBytes(), 0);
        }

        public override uint SourceAddress { get; }
        public override bool HasEthernetHeader { get { return false; } }

        public override bool IsHostAddress(uint address) {
            return address == SourceAddress || Wire.IsHostAddress(address);
        }

        private static ulong ClientKey(byte[] bytes, int offset) {
            return ((ulong)Wire.U32(bytes, offset) << 16) | Wire.U16(bytes, offset + 4);
        }

        public override void Register(byte[] mac) {
            clientKey = ClientKey(mac, 0);
            lock (RegistryGate) {
                if (!Registry.TryGetValue(SourceAddress, out var endpoint)) {
                    endpoint = new AdapterSockets(local);
                    Registry.Add(SourceAddress, endpoint);
                }
                lock (endpoint.Gate) endpoint.Clients.Add(clientKey, frames);
                sockets = endpoint;
            }
        }

        public override byte[] Receive() {
            lock (sockets.Gate) {
                if (sockets.Failure != null) throw new DhcpTransportException("Windows stopped receiving DHCP replies on " + local +
                    ". Check that the adapter is connected and still has this IPv4 address, then retry.", sockets.Failure);
                return frames.Count == 0 ? null : frames.Dequeue();
            }
        }

        public override void Send(byte[] frame) {
            var payload = Wire.Slice(frame, 42, frame.Length - 42);
            var destination = new IPEndPoint(new IPAddress(Wire.Slice(frame, 30, 4)), 67);
            lock (sockets.Gate) {
                try { sockets.Sender.SendTo(payload, destination); }
                catch (SocketException ex) {
                    throw new DhcpTransportException("Windows could not send a DHCP packet from " + local + " to " + destination.Address +
                        ". Check that the adapter is connected and can reach that network, then retry.", ex);
                }
            }
        }

        public override void Dispose() {
            lock (RegistryGate) {
                var endpoint = sockets;
                if (endpoint == null) return;
                sockets = null;
                lock (endpoint.Gate) endpoint.Clients.Remove(clientKey);
                if (endpoint.Clients.Count == 0) {
                    Registry.Remove(SourceAddress);
                    endpoint.Dispose();
                }
            }
        }

        private sealed class AdapterSockets : IDisposable {
            internal readonly object Gate = new object();
            internal readonly Dictionary<ulong, Queue<byte[]>> Clients = new Dictionary<ulong, Queue<byte[]>>();
            internal readonly Socket Sender;
            internal SocketException Failure;
            private readonly Socket receiver;
            private readonly Thread reader;
            private volatile bool stopping;

            internal AdapterSockets(IPAddress local) {
                try {
                    receiver = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.IP);
                    receiver.Bind(new IPEndPoint(local, 0));
                    receiver.IOControl(IOControlCode.ReceiveAll, BitConverter.GetBytes(3), null);
                    receiver.ReceiveBufferSize = 1024 * 1024;
                } catch (SocketException ex) {
                    receiver?.Dispose();
                    string action = ex.SocketErrorCode == SocketError.AccessDenied
                        ? "Confirm PowerShell is running as administrator. If access is still denied, check local security policy or use Npcap if installed."
                        : "Check that the adapter is connected and still has this IPv4 address, or select a different adapter.";
                    throw new DhcpTransportException("Windows could not open the DHCP reply socket on " + local + ". " + action, ex);
                } catch {
                    receiver?.Dispose();
                    throw;
                }
                try {
                    Sender = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                    Sender.ExclusiveAddressUse = true;
                    Sender.EnableBroadcast = true;
                    Sender.SendTimeout = 1000;
                    Sender.Bind(new IPEndPoint(local, 68));
                    reader = new Thread(ReadReplies) { IsBackground = true, Name = "DHCP IPv4 replies" };
                    reader.Start();
                } catch (SocketException ex) {
                    Dispose();
                    string action = ex.SocketErrorCode == SocketError.AddressAlreadyInUse || ex.SocketErrorCode == SocketError.AccessDenied
                        ? "The port may be in use or reserved. Close any other DHCP test using this adapter, select another adapter, or use Npcap if installed."
                        : "Check that the adapter is connected and still has this IPv4 address, or select a different adapter.";
                    throw new DhcpTransportException("Windows could not bind DHCP client port UDP 68 on " + local + ". " + action, ex);
                } catch {
                    Dispose();
                    throw;
                }
            }

            private void ReadReplies() {
                var packet = new byte[8192];
                while (!stopping) {
                    int length;
                    try { length = receiver.Receive(packet); }
                    catch (ObjectDisposedException) when (stopping) { return; }
                    catch (SocketException ex) {
                        if (stopping) return;
                        if (ex.SocketErrorCode == SocketError.MessageSize || ex.SocketErrorCode == SocketError.Interrupted) continue;
                        lock (Gate) Failure = ex;
                        return;
                    }
                    if (length < 269 || (packet[0] >> 4) != 4 || packet[9] != 17 ||
                        (Wire.U16(packet, 6) & 0x3fff) != 0) continue;
                    int udp = (packet[0] & 15) * 4;
                    int start = udp + 8;
                    if (udp < 20 || length < start + 241 || Wire.U16(packet, udp) != 67 || Wire.U16(packet, udp + 2) != 68 ||
                        packet[start] != 2 || packet[start + 1] != 1 || packet[start + 2] != 6) continue;
                    ulong key = ClientKey(packet, start + 28);
                    lock (Gate) {
                        if (!Clients.TryGetValue(key, out var queue)) continue;
                        // Winsock delivers IPv4. The shared decoder expects a link header before it.
                        var frame = new byte[length + 14];
                        Wire.Set16(frame, 12, 0x800);
                        Buffer.BlockCopy(packet, 0, frame, 14, length);
                        if (queue.Count == 128) queue.Dequeue();
                        queue.Enqueue(frame);
                    }
                }
            }

            public void Dispose() {
                stopping = true;
                receiver?.Dispose();
                Sender?.Dispose();
                if (reader != null && reader.IsAlive) reader.Join(250);
            }
        }
    }

    public enum EthernetCapture { Dhcp, Discovery, DiscoveryUdp, TransmitOnly }

    // AF_XDP v3 user-mode ABI from Microsoft's afxdp.h and xdp/details/afxdp.h.
    public sealed class WindowsXdpTransmitter : IDisposable {
        private const int ChunkSize = 4096, RingSize = 1;
        private const int Pending = 0x103, Timeout = 0x102;
        private const int NameNotFound = unchecked((int)0xc0000034), PathNotFound = unchecked((int)0xc000003a);
        private const uint Bind = 0x128000, Activate = 0x128004, GetOption = 0x128008,
            SetOption = 0x12800c, Notify = 0x128013;
        private const int UmemOption = 1, TxSizeOption = 4, CompletionSizeOption = 5, RingInfoOption = 6;
        private const int TxGeneric = 0x2 | 0x4, PokeTx = 0x2, WaitTx = 0x8, RingError = 0x1;

        [StructLayout(LayoutKind.Sequential)]
        private struct UnicodeString {
            public ushort Length, MaximumLength;
            public IntPtr Buffer;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ObjectAttributes {
            public int Length;
            public IntPtr Root, Name;
            public int Flags;
            public IntPtr Security, QualityOfService;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct IoStatus {
            public IntPtr Status, Information;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct RingInfo {
            public IntPtr Ring;
            public int Descriptors, Producer, Consumer, Flags, Size, Stride, Reserved;

            public int Read(int offset) {
                int value = Marshal.ReadInt32(Ring, offset);
                Thread.MemoryBarrier();
                return value;
            }

            public void Publish(int offset, int value) {
                Thread.MemoryBarrier();
                Marshal.WriteInt32(Ring, offset, value);
            }

            public IntPtr Element(int index) {
                return IntPtr.Add(Ring, Descriptors + (index & (Size - 1)) * Stride);
            }

            public bool IsValid(int descriptorSize) {
                return Ring != IntPtr.Zero && Size == RingSize && Stride >= descriptorSize;
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct RingInfoSet {
            public RingInfo Fill, Completion, Rx, Tx;
        }

        [DllImport("ntdll.dll")]
        private static extern int NtCreateFile(out Microsoft.Win32.SafeHandles.SafeFileHandle file, uint access,
            ref ObjectAttributes attributes, out IoStatus ioStatus, IntPtr allocation, uint flags,
            uint share, uint disposition, uint options, byte[] ea, int eaLength);

        [DllImport("ntdll.dll")]
        private static extern int NtDeviceIoControlFile(Microsoft.Win32.SafeHandles.SafeFileHandle file,
            Microsoft.Win32.SafeHandles.SafeWaitHandle completed, IntPtr apc, IntPtr context, IntPtr ioStatus,
            uint code, IntPtr input, int inputLength, IntPtr output, int outputLength);

        [DllImport("ntdll.dll")]
        private static extern int RtlNtStatusToDosError(int status);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetFileCompletionNotificationModes(Microsoft.Win32.SafeHandles.SafeFileHandle file, byte flags);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr VirtualAlloc(IntPtr address, UIntPtr size, uint allocation, uint protection);

        [DllImport("kernel32.dll")]
        private static extern bool VirtualFree(IntPtr address, UIntPtr size, uint allocation);

        private readonly object gate = new object();
        private Microsoft.Win32.SafeHandles.SafeFileHandle socket;
        private IntPtr umem;
        private RingInfo tx, completion;

        public static bool IsSupported {
            get {
                return RuntimeInformation.IsOSPlatform(OSPlatform.Windows) &&
                    Environment.OSVersion.Version.Build >= 17763 &&
                    RuntimeInformation.ProcessArchitecture == RuntimeInformation.OSArchitecture &&
                    (RuntimeInformation.OSArchitecture == Architecture.X64 || RuntimeInformation.OSArchitecture == Architecture.Arm64);
            }
        }

        private static Exception Error(string operation, int status) {
            var detail = new Win32Exception(RtlNtStatusToDosError(status));
            string message = operation + " failed (0x" + status.ToString("X8") + "). " + detail.Message;
            if (status == unchecked((int)0xC0000022)) return new UnauthorizedAccessException(message);
            return new InvalidOperationException(message);
        }

        private static byte[] OpenPacket() {
            byte[] name = Encoding.ASCII.GetBytes("XdpOpenPacket000\0");
            const int packetSize = 12;
            var ea = new byte[12 + name.Length + packetSize];
            ea[5] = (byte)(name.Length - 1);
            ea[6] = packetSize;
            name.CopyTo(ea, 8);
            int packet = 8 + name.Length;
            ea[packet] = 1;      // XDP_OPEN_PACKET major version
            ea[packet + 4] = 3;  // XDP_API_VERSION_3
            ea[packet + 8] = 1;  // XDP_OBJECT_TYPE_XSK
            return ea;
        }

        private static int OpenDevice(string name, out Microsoft.Win32.SafeHandles.SafeFileHandle file) {
            IntPtr chars = Marshal.StringToHGlobalUni(name);
            IntPtr nativeName = Marshal.AllocHGlobal(Marshal.SizeOf<UnicodeString>());
            try {
                var unicode = new UnicodeString {
                    Length = (ushort)(name.Length * 2), MaximumLength = (ushort)((name.Length + 1) * 2), Buffer = chars
                };
                Marshal.StructureToPtr(unicode, nativeName, false);
                var attributes = new ObjectAttributes { Length = Marshal.SizeOf<ObjectAttributes>(), Name = nativeName, Flags = 0x40 };
                byte[] ea = OpenPacket();
                return NtCreateFile(out file, 0xc0100000, ref attributes, out _, IntPtr.Zero, 0, 3, 2, 0, ea, ea.Length);
            } finally {
                Marshal.FreeHGlobal(nativeName);
                Marshal.FreeHGlobal(chars);
            }
        }

        private static Microsoft.Win32.SafeHandles.SafeFileHandle OpenSocket() {
            if (!IsSupported) throw new PlatformNotSupportedException("XDP requires native x64 or Arm64 PowerShell on Windows build 17763 or later.");
            int status = OpenDevice(@"\Device\xdpapi\xsk", out var file);
            if (status == NameNotFound || status == PathNotFound) {
                file?.Dispose();
                status = OpenDevice(@"\Device\xdp", out file);
            }
            if (status < 0) {
                file?.Dispose();
                throw Error("Opening the XDP socket", status);
            }
            if (!SetFileCompletionNotificationModes(file, 2)) {
                var error = new Win32Exception(Marshal.GetLastWin32Error());
                file.Dispose();
                throw error;
            }
            return file;
        }

        public static void Probe() {
            using (OpenSocket()) { }
        }

        private int Control(uint code, string operation, byte[] input, IntPtr output, int outputLength) {
            var pinned = GCHandle.Alloc(input, GCHandleType.Pinned);
            IntPtr statusBlock = Marshal.AllocHGlobal(Marshal.SizeOf<IoStatus>());
            try {
                using (var completed = new AutoResetEvent(false)) {
                    Marshal.StructureToPtr(new IoStatus(), statusBlock, false);
                    int status = NtDeviceIoControlFile(socket, completed.SafeWaitHandle, IntPtr.Zero, IntPtr.Zero,
                        statusBlock, code, pinned.AddrOfPinnedObject(), input.Length, output, outputLength);
                    if (status == Pending) {
                        completed.WaitOne();
                        status = Marshal.ReadInt32(statusBlock);
                    }
                    if ((status == Timeout || status == unchecked((int)0xc00000b5)) && code == Notify) return 0;
                    if (status < 0) throw Error(operation, status);
                    return Marshal.PtrToStructure<IoStatus>(statusBlock).Information.ToInt32();
                }
            } finally {
                Marshal.FreeHGlobal(statusBlock);
                pinned.Free();
            }
        }

        private void Set(int option, byte[] value) {
            var pinned = GCHandle.Alloc(value, GCHandleType.Pinned);
            try {
                byte[] request = new byte[16];
                BitConverter.GetBytes(option).CopyTo(request, 0);
                BitConverter.GetBytes(value.Length).CopyTo(request, 4);
                BitConverter.GetBytes(pinned.AddrOfPinnedObject().ToInt64()).CopyTo(request, 8);
                Control(SetOption, "Configuring XDP option " + option, request, IntPtr.Zero, 0);
            } finally { pinned.Free(); }
        }

        private RingInfoSet GetRings() {
            int length = Marshal.SizeOf<RingInfoSet>();
            IntPtr output = Marshal.AllocHGlobal(length);
            try {
                if (Control(GetOption, "Reading XDP rings", BitConverter.GetBytes(RingInfoOption), output, length) != length)
                    throw new InvalidOperationException("XDP returned an incomplete ring layout.");
                return Marshal.PtrToStructure<RingInfoSet>(output);
            } finally { Marshal.FreeHGlobal(output); }
        }

        public WindowsXdpTransmitter(int interfaceIndex) {
            if (interfaceIndex <= 0) throw new ArgumentOutOfRangeException(nameof(interfaceIndex));
            try {
                socket = OpenSocket();
                umem = VirtualAlloc(IntPtr.Zero, (UIntPtr)ChunkSize, 0x3000, 4);
                if (umem == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
                var registration = new byte[24];
                BitConverter.GetBytes((long)ChunkSize).CopyTo(registration, 0);
                BitConverter.GetBytes(ChunkSize).CopyTo(registration, 8);
                BitConverter.GetBytes(umem.ToInt64()).CopyTo(registration, 16);
                Set(UmemOption, registration);
                Set(TxSizeOption, BitConverter.GetBytes(RingSize));
                Set(CompletionSizeOption, BitConverter.GetBytes(RingSize));

                var binding = new byte[12];
                BitConverter.GetBytes(interfaceIndex).CopyTo(binding, 0);
                BitConverter.GetBytes(TxGeneric).CopyTo(binding, 8);
                Control(Bind, "Binding XDP TX to interface " + interfaceIndex, binding, IntPtr.Zero, 0);
                Control(Activate, "Activating XDP TX", new byte[4], IntPtr.Zero, 0);
                var rings = GetRings();
                tx = rings.Tx;
                completion = rings.Completion;
                if (!tx.IsValid(16) || !completion.IsValid(8))
                    throw new InvalidOperationException("XDP returned an invalid transmit ring layout.");
            } catch {
                Dispose();
                throw;
            }
        }

        public void Send(byte[] frame) {
            if (frame == null || frame.Length < 14 || frame.Length > ChunkSize)
                throw new ArgumentException("An XDP Ethernet frame must contain 14 to " + ChunkSize + " bytes.", nameof(frame));
            lock (gate) {
                if (socket == null) throw new ObjectDisposedException(nameof(WindowsXdpTransmitter));
                try {
                    CheckRings();
                    int producer = tx.Read(tx.Producer);
                    if (producer != tx.Read(tx.Consumer))
                        throw new InvalidOperationException("The previous XDP frame is still queued.");
                    Marshal.Copy(frame, 0, umem, frame.Length);
                    IntPtr descriptor = tx.Element(producer);
                    Marshal.WriteInt64(descriptor, 0); // UMEM chunk zero, offset zero
                    Marshal.WriteInt32(descriptor, 8, frame.Length);
                    Marshal.WriteInt32(descriptor, 12, 0);
                    tx.Publish(tx.Producer, unchecked(producer + 1));

                    var notification = new byte[8];
                    BitConverter.GetBytes(PokeTx | WaitTx).CopyTo(notification, 0);
                    BitConverter.GetBytes(500).CopyTo(notification, 4);
                    int consumer = completion.Read(completion.Consumer);
                    for (int attempt = 0; attempt < 4; attempt++) {
                        Control(Notify, "Waiting for XDP TX", notification, IntPtr.Zero, 0);
                        CheckRings();
                        if (completion.Read(completion.Producer) == consumer) continue;
                        if (Marshal.ReadInt64(completion.Element(consumer)) != 0)
                            throw new InvalidOperationException("XDP completed an unexpected UMEM address.");
                        completion.Publish(completion.Consumer, unchecked(consumer + 1));
                        return;
                    }
                    throw new TimeoutException("XDP did not complete the Ethernet transmission.");
                } catch {
                    // Windows can block closing an XDP socket after a send fails.
                    // Keep the UMEM alive until the driver releases the socket.
                    var failedSocket = socket;
                    var failedUmem = umem;
                    socket = null;
                    umem = IntPtr.Zero;
                    ThreadPool.QueueUserWorkItem(_ => Release(failedSocket, failedUmem));
                    throw;
                }
            }
        }

        private void CheckRings() {
            if (((tx.Read(tx.Flags) | completion.Read(completion.Flags)) & RingError) != 0)
                throw new InvalidOperationException("The XDP transmit rings reported an error. Check the adapter connection.");
        }

        public void Dispose() {
            lock (gate) {
                Release(socket, umem);
                socket = null;
                umem = IntPtr.Zero;
            }
            GC.SuppressFinalize(this);
        }

        private static void Release(Microsoft.Win32.SafeHandles.SafeFileHandle file, IntPtr memory) {
            file?.Dispose();
            if (memory != IntPtr.Zero) VirtualFree(memory, UIntPtr.Zero, 0x8000);
        }

        ~WindowsXdpTransmitter() { Dispose(); }
    }

    public sealed class PktmonDiscoveryLink : IDisposable {
        private const string Library = "Pktmonapi.dll";
        private const uint ApiVersion = 0x00010000, NetworkInterface = 1;
        private const int SourceTextSize = 384, SourceFlagsOffset = 400, SourceDetailOffset = 408, SourceSize = 424;
        private const ushort CaptureSize = 4096, Ethernet = 1, Wifi = 2;
        private const int QueueCapacity = 512;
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
                bool hasId = Guid.TryParse(adapterId, out var id);
                IntPtr match = IntPtr.Zero;
                int best = 0;
                for (int i = 0; i < count; i++) {
                    IntPtr source = Marshal.ReadIntPtr(buffer, IntPtr.Size * (i + 1));
                    long offset = source.ToInt64() - buffer.ToInt64();
                    if (offset < 0 || offset > size - SourceSize || Marshal.ReadInt32(source) != NetworkInterface) continue;
                    int flags = Marshal.ReadInt32(source, SourceFlagsOffset);
                    IntPtr detail = IntPtr.Add(source, SourceDetailOffset);
                    int rank = 0;
                    if ((flags & 1) != 0 && hasId && Marshal.PtrToStructure<Guid>(detail) == id) rank = 3;
                    if (rank == 0 && (flags & 8) != 0 && mac.Length == 6) {
                        var hardware = new byte[6];
                        Marshal.Copy(detail, hardware, 0, hardware.Length);
                        if (hardware.SequenceEqual(mac)) rank = 2;
                    }
                    if (rank == 0 && !string.IsNullOrWhiteSpace(description)) {
                        string names = Marshal.PtrToStringUni(IntPtr.Add(source, 4), SourceTextSize / 2);
                        if (names.Split('\0').Contains(description, StringComparer.OrdinalIgnoreCase)) rank = 1;
                    }
                    if (rank > best) { best = rank; match = source; }
                    else if (rank == best) match = IntPtr.Zero;
                }
                if (match == IntPtr.Zero) throw new IOException("Packet Monitor could not identify the selected adapter.");
                Check(PacketMonitorAddSingleDataSourceToSession(session, match), "select the adapter");
            } finally { Marshal.FreeHGlobal(buffer); }
        }

        private void Capture(IntPtr context, ref StreamData data) {
            long received = captureTrace ? System.Diagnostics.Stopwatch.GetTimestamp() : 0;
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
                else if (udp) Enqueue(udpFrames, ref udpQueued, bytes);
                else Enqueue(frames, ref queued, bytes);
            } else if (packetType == Ethernet) {
                int offset = 14, type = ReadU16(packet, 12);
                if (captureDhcp || captureTrace) {
                    bytes = captureTrace ? ReadTraceFrame(packet, size, type, offset) : ReadDhcpFrame(packet, size, 0, 6, type, offset);
                    if (bytes != null) {
                        if (captureTrace) EnqueueTrace(bytes, received);
                        else Enqueue(frames, ref queued, bytes);
                    }
                    return;
                }
                if (!ReadVlanType(packet, size, ref offset, ref type)) return;
                bool topology = IsDiscoveryPayload(packet, offset, size, type);
                if (!topology && (udpPorts.Count == 0 || !IsDiscoveryUdpPayload(packet, offset, size, type, udpPorts))) return;
                bytes = new byte[size];
                Marshal.Copy(packet, bytes, 0, size);
                if (topology) Enqueue(frames, ref queued, bytes);
                else Enqueue(udpFrames, ref udpQueued, bytes);
            }
        }

        private void EnqueueTrace(byte[] bytes, long received) {
            // A native callback can finish after the stream is closed.
            lock (traceFrames) {
                if (traceClosed) return;
                Enqueue(traceFrames, ref traceQueued, (bytes, received));
                TraceReady.Set();
            }
        }

        private static void Enqueue<T>(ConcurrentQueue<T> frames, ref int queued, T frame) {
            if (Interlocked.Increment(ref queued) > QueueCapacity) { Interlocked.Decrement(ref queued); return; }
            frames.Enqueue(frame);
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
            Wire.Set16(bytes, 12, type);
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
            Wire.Set16(bytes, 12, type);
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
                if (DiscoveryWire.IsDiscoveryEtherType(type)) return true;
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

    public sealed class WindowsXdpDhcpLink : DhcpLink {
        private readonly Action<byte[]> send;
        private readonly IDisposable transmitter;
        private readonly PktmonDiscoveryLink capture;
        private readonly byte[] adapterMac;
        private readonly Socket promiscuousSocket;
        private byte[] clientMac;
        private bool closed;

        internal WindowsXdpDhcpLink(Action<byte[]> send, IDisposable transmitter, PktmonDiscoveryLink capture,
                                   byte[] adapterMac, bool wireless, Socket promiscuousSocket = null) {
            this.send = send;
            this.transmitter = transmitter;
            this.capture = capture;
            this.adapterMac = adapterMac;
            this.promiscuousSocket = promiscuousSocket;
            EthernetMac = wireless ? adapterMac : null;
        }

        public static WindowsXdpDhcpLink Open(int index, string adapterId, string description, byte[] mac, bool wireless,
                                              IPAddress[] localAddresses) {
            PktmonDiscoveryLink capture = null;
            WindowsXdpTransmitter transmitter = null;
            Socket promiscuous = null;
            try {
                capture = new PktmonDiscoveryLink(adapterId, description, mac, false, false, Array.Empty<int>(), true);
                transmitter = new WindowsXdpTransmitter(index);
                string warning = null;
                if (!wireless) promiscuous = OpenPromiscuousSocket(localAddresses, out warning);
                return new WindowsXdpDhcpLink(transmitter.Send, transmitter, capture, mac, wireless, promiscuous) {
                    PromiscuousCaptureWarning = warning
                };
            } catch {
                try { promiscuous?.Dispose(); }
                finally {
                    try { capture?.Dispose(); }
                    finally { transmitter?.Dispose(); }
                }
                throw;
            }
        }

        private static Socket OpenPromiscuousSocket(IPAddress[] addresses, out string warning) {
            warning = "Wired promiscuous capture requires a local IPv4 or IPv6 address.";
            foreach (var address in addresses.OrderBy(a => a.AddressFamily == AddressFamily.InterNetwork ? 0 : a.IsIPv6LinkLocal ? 1 : 2)) {
                Socket socket = null;
                try {
                    var protocol = address.AddressFamily == AddressFamily.InterNetwork ? ProtocolType.IP : ProtocolType.IPv6;
                    socket = new Socket(address.AddressFamily, SocketType.Raw, protocol);
                    socket.ReceiveBufferSize = 4096;
                    socket.Bind(new IPEndPoint(address, 0));
                    // Keep RCVALL_ON active while Packet Monitor reads Ethernet frames.
                    socket.IOControl(IOControlCode.ReceiveAll, BitConverter.GetBytes(1), null);
                    warning = null;
                    return socket;
                } catch (SocketException ex) {
                    socket?.Dispose();
                    warning = "Windows could not enable promiscuous capture (" + ex.SocketErrorCode + ").";
                }
            }
            return null;
        }

        public string PromiscuousCaptureWarning { get; private set; }
        public override byte[] EthernetMac { get; }
        public override bool IsHostAddress(uint address) { return Wire.IsHostAddress(address); }
        public override void Register(byte[] mac) { clientMac = mac; }

        public override byte[] Receive() {
            for (int i = 0; i < 128; i++) {
                var frame = capture.Receive();
                if (frame == null) return null;
                if (Wire.U16(frame, 12) == 0x0806 || Wire.Matches(frame, 0, Wire.Broadcast) ||
                    Wire.Matches(frame, 0, adapterMac) || (clientMac != null && Wire.Matches(frame, 0, clientMac)))
                    return frame;
            }
            return null;
        }

        public override void Send(byte[] frame) {
            try { send(frame); }
            catch (Exception ex) when (ex is IOException || ex is Win32Exception || ex is InvalidOperationException || ex is TimeoutException) {
                throw new DhcpTransportException("XDP could not send a DHCP Ethernet frame. " + ex.Message +
                    " If the adapter supports Npcap, retry with -UseNpcap.", ex);
            }
        }

        public override void Dispose() {
            if (closed) return;
            closed = true;
            try { promiscuousSocket?.Dispose(); }
            finally {
                try { capture.Dispose(); }
                finally { transmitter.Dispose(); }
            }
        }
    }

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
            foreach (int type in DiscoveryWire.CaptureEtherTypes) Accept((uint)type);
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

    public sealed class DiscoveryMessage {
        public string Protocol { get; set; }
        public string Name { get; set; }
        public string PortId { get; set; }
        public string SourceMac { get; set; }
        public IPAddress SourceAddress { get; set; }
        public IPAddress DestinationAddress { get; set; }
        public int? SourcePort { get; set; }
        public string ClaimId { get; set; }
        public string IdentityMac { get; set; }
        public string IdentityAddresses { get; set; }
        public int? TtlSeconds { get; set; }
        public string Summary { get; set; }
        public Dictionary<string, string> Details { get; } = new Dictionary<string, string>();
    }

    public sealed class DiscoveryDatagram {
        public IPEndPoint Source { get; set; }
        public IPAddress Destination { get; set; }
        public byte[] Bytes { get; set; }
        public int DestinationPort { get; set; }
    }

    public sealed class DiscoveryDatagramSocket : IDisposable {
        private readonly Socket socket;
        private readonly int index;
        private readonly IPEndPoint endpoint;
        private readonly int localPort;
        private readonly bool ospf;
        private readonly bool ipv4Header;
        private readonly byte[] buffer = new byte[65535];

        public DiscoveryDatagramSocket(AddressFamily family, int port, IPAddress group, int index) :
            this(family, port, group, index, null) { }

        public DiscoveryDatagramSocket(AddressFamily family, int port, IPAddress group, int index, IPAddress local) :
            this(family, port, group == null ? null : new[] { group }, index, local, false) { }

        public static DiscoveryDatagramSocket ListenUdp(AddressFamily family, int port, IPAddress[] groups, int index) {
            return new DiscoveryDatagramSocket(family, port, groups, index, null, false);
        }

        public static DiscoveryDatagramSocket ListenOspf(AddressFamily family, int index) {
            return new DiscoveryDatagramSocket(family, 0, null, index, null, true);
        }

        private DiscoveryDatagramSocket(AddressFamily family, int port, IPAddress[] groups, int index, IPAddress local, bool ospf) {
            this.index = index;
            this.ospf = ospf;
            bool v6 = family == AddressFamily.InterNetworkV6;
            ipv4Header = ospf && !v6;
            endpoint = new IPEndPoint(v6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
            SocketOptionLevel level = v6 ? SocketOptionLevel.IPv6 : SocketOptionLevel.IP;
            socket = ospf ? new Socket(family, SocketType.Raw, (ProtocolType)89)
                          : new Socket(family, SocketType.Dgram, ProtocolType.Udp);
            try {
                if (v6) socket.DualMode = false;
                if (!ospf) {
                    if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) socket.ExclusiveAddressUse = false;
                    socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                }
                socket.SetSocketOption(level, SocketOptionName.PacketInformation, true);
                socket.Bind(new IPEndPoint(local ?? endpoint.Address, port));
                localPort = ospf ? 0 : ((IPEndPoint)socket.LocalEndPoint).Port;
                if (ospf) {
                    Join(IPAddress.Parse(v6 ? "ff02::5" : "224.0.0.5"), v6, level);
                    Join(IPAddress.Parse(v6 ? "ff02::6" : "224.0.0.6"), v6, level);
                } else if (groups != null) {
                    foreach (var group in groups) Join(group, v6, level);
                }
                if (local != null) {
                    if (v6) socket.SetSocketOption(level, SocketOptionName.MulticastInterface, index);
                    else {
                        socket.EnableBroadcast = true;
                        socket.SetSocketOption(level, SocketOptionName.MulticastInterface, local.GetAddressBytes());
                        socket.SetSocketOption(level, SocketOptionName.MulticastTimeToLive, 1);
                    }
                }
                socket.Blocking = false;
            } catch {
                socket.Dispose();
                throw;
            }
        }

        private void Join(IPAddress group, bool v6, SocketOptionLevel level) {
            if (v6) socket.SetSocketOption(level, SocketOptionName.AddMembership, new IPv6MulticastOption(group, index));
            else socket.SetSocketOption(level, SocketOptionName.AddMembership, new MulticastOption(group, index));
        }

        public void SendProbe(byte[] bytes, IPEndPoint destination) {
            if (ospf) throw new InvalidOperationException("OSPF sockets only receive discovery traffic.");
            socket.SendTo(bytes, destination);
        }

        public int LocalPort { get { return localPort; } }

        public DiscoveryDatagram Receive() {
            for (int i = 0; i < 16; i++) {
                EndPoint source = endpoint;
                var flags = SocketFlags.None;
                int count;
                IPPacketInformation info;
                try {
                    count = socket.ReceiveMessageFrom(buffer, 0, buffer.Length, ref flags, ref source, out info);
                } catch (SocketException ex) when (ex.SocketErrorCode == SocketError.WouldBlock ||
                    ex.SocketErrorCode == SocketError.MessageSize || ex.SocketErrorCode == SocketError.ConnectionReset) {
                    return null;
                }
                if (info.Interface != index || (flags & SocketFlags.Truncated) != 0) continue;
                int offset = 0;
                if (ipv4Header) {
                    if (count < 20 || (buffer[0] >> 4) != 4 || buffer[9] != 89) continue;
                    offset = (buffer[0] & 15) * 4;
                    int length = Wire.U16(buffer, 2);
                    if (offset < 20 || length < offset || length > count) continue;
                    count = length;
                }
                return new DiscoveryDatagram {
                    Source = (IPEndPoint)source, Destination = info.Address, Bytes = Wire.Slice(buffer, offset, count - offset),
                    DestinationPort = localPort
                };
            }
            return null;
        }

        public void Dispose() { socket.Dispose(); }
    }

    public sealed class DiscoveryFrameSource {
        public string Key { get; set; }
        public string Mac { get; set; }
        public string VlanTags { get; set; }
    }

    public static partial class DiscoveryWire {
        private static readonly byte[] LldpMulticast = { 1, 128, 194, 0, 0, 14 };
        private static readonly byte[] CdpMulticast = { 1, 0, 12, 204, 204, 204 };
        private static readonly byte[] CdpSnap = { 170, 170, 3, 0, 0, 12, 32, 0 };

        private static string Mac(byte[] bytes, int offset) {
            return BitConverter.ToString(bytes, offset, 6).Replace('-', ':');
        }

        public static string Clean(string text) {
            if (text == null) return null;
            var clean = new StringBuilder(text.Length);
            foreach (char c in text) {
                if (char.IsControl(c) || char.GetUnicodeCategory(c) == System.Globalization.UnicodeCategory.Format)
                    clean.Append(' ');
                else clean.Append(c);
            }
            return clean.ToString().Trim();
        }

        private static string Text(byte[] bytes, int offset, int length) {
            return Clean(Encoding.UTF8.GetString(bytes, offset, length));
        }

        public static DiscoveryMessage ReadOspfHello(byte[] bytes, bool ipv6) {
            int header = ipv6 ? 16 : 24;
            int version = ipv6 ? 3 : 2;
            if (bytes.Length < header + 20 || bytes[0] != version || bytes[1] != 1) return null;
            int length = Wire.U16(bytes, 2);
            if (length < header + 20 || length > bytes.Length || (length - header - 20) % 4 != 0) return null;
            string routerId = new IPAddress(Wire.Slice(bytes, 4, 4)).ToString();
            uint dead = ipv6 ? Wire.U16(bytes, header + 10) : Wire.U32(bytes, header + 8);
            var entry = new DiscoveryMessage { Protocol = "OSPF", Name = routerId, Summary = "Hello" };
            if (dead <= int.MaxValue) entry.TtlSeconds = (int)dead;
            entry.Details["Version"] = version.ToString();
            entry.Details["RouterId"] = routerId;
            entry.Details["AreaId"] = new IPAddress(Wire.Slice(bytes, 8, 4)).ToString();
            entry.Details["HelloIntervalSeconds"] = Wire.U16(bytes, header + (ipv6 ? 8 : 4)).ToString();
            entry.Details["DeadIntervalSeconds"] = dead.ToString();
            entry.Details["RouterPriority"] = bytes[header + (ipv6 ? 4 : 7)].ToString();
            entry.Details["DesignatedRouter"] = new IPAddress(Wire.Slice(bytes, header + 12, 4)).ToString();
            entry.Details["BackupDesignatedRouter"] = new IPAddress(Wire.Slice(bytes, header + 16, 4)).ToString();
            if (ipv6) {
                entry.Details["InstanceId"] = bytes[14].ToString();
                entry.Details["InterfaceId"] = Wire.U32(bytes, header).ToString();
            } else entry.Details["NetworkMask"] = new IPAddress(Wire.Slice(bytes, header, 4)).ToString();
            int neighbors = (length - header - 20) / 4;
            entry.Details["NeighborCount"] = neighbors.ToString();
            if (neighbors > 0 && neighbors <= 256) {
                var ids = new List<string>(neighbors);
                for (int offset = header + 20; offset < length; offset += 4)
                    ids.Add(new IPAddress(Wire.Slice(bytes, offset, 4)).ToString());
                entry.Details["NeighborRouterIds"] = string.Join(", ", ids);
            }
            return entry;
        }

        private static bool Match(byte[] bytes, int offset, byte[] prefix) {
            if (offset > bytes.Length - prefix.Length) return false;
            for (int i = 0; i < prefix.Length; i++) {
                if (bytes[offset + i] != prefix[i]) return false;
            }
            return true;
        }

        private static string DatagramKey(byte[] source, byte[] destination, int sourcePort, int destinationPort,
                                          byte[] bytes, int offset, int length) {
            using (var sha = SHA256.Create()) {
                return BitConverter.ToString(source) + "/" + BitConverter.ToString(destination) + "/" +
                    sourcePort + "/" + destinationPort + "/" +
                    Convert.ToBase64String(sha.ComputeHash(bytes, offset, length));
            }
        }

        public static string DatagramKey(DiscoveryDatagram datagram) {
            return DatagramKey(datagram.Source.Address.GetAddressBytes(), datagram.Destination.GetAddressBytes(),
                datagram.Source.Port, datagram.DestinationPort, datagram.Bytes, 0, datagram.Bytes.Length);
        }

        public static DiscoveryFrameSource ReadUdpFrameSource(byte[] frame) {
            if (frame.Length < 14) return null;
            int offset = 14, type = Wire.U16(frame, 12);
            var vlans = new List<int>();
            while (VlanType(type)) {
                if (vlans.Count == 4 || frame.Length - offset < 4) return null;
                vlans.Add(Wire.U16(frame, offset) & 0xfff);
                type = Wire.U16(frame, offset + 2);
                offset += 4;
            }
            int udp, end, source, addressLength;
            if (type == 0x0800 && frame.Length - offset >= 20 && frame[offset + 9] == 17 &&
                (frame[offset] >> 4) == 4 && (Wire.U16(frame, offset + 6) & 0x3fff) == 0) {
                int header = (frame[offset] & 15) * 4;
                if (header < 20) return null;
                udp = offset + header;
                end = offset + Wire.U16(frame, offset + 2);
                source = offset + 12;
                addressLength = 4;
            } else if (type == 0x86dd && frame.Length - offset >= 40 && frame[offset + 6] == 17 &&
                       (frame[offset] >> 4) == 6) {
                udp = offset + 40;
                end = udp + Wire.U16(frame, offset + 4);
                source = offset + 8;
                addressLength = 16;
            } else return null;
            if (end > frame.Length || end - udp < 8) return null;
            int length = Wire.U16(frame, udp + 4);
            if (length < 8 || length > end - udp) return null;
            return new DiscoveryFrameSource {
                Mac = Mac(frame, 6),
                VlanTags = vlans.Count > 0 ? string.Join(", ", vlans) : null,
                Key = DatagramKey(Wire.Slice(frame, source, addressLength), Wire.Slice(frame, source + addressLength, addressLength),
                    Wire.U16(frame, udp), Wire.U16(frame, udp + 2), frame, udp + 8, length - 8)
            };
        }

        public static DiscoveryMessage ReadEthernet(byte[] frame) {
            if (frame.Length < 14) return null;
            int offset = 14, type = Wire.U16(frame, 12);
            var vlans = new List<int>();
            while (VlanType(type)) {
                if (vlans.Count == 4 || frame.Length - offset < 4) return null;
                vlans.Add(Wire.U16(frame, offset) & 0xfff);
                type = Wire.U16(frame, offset + 2);
                offset += 4;
            }
            DiscoveryMessage entry;
            if (type == 0x88cc) {
                entry = ReadLldp(frame, offset);
            } else if (type >= 12 && type <= 1500 && type <= frame.Length - offset &&
                       Match(frame, 0, CdpMulticast) && Match(frame, offset, CdpSnap)) {
                entry = ReadCdp(frame, offset + 8, offset + type);
            } else if (type == 0x0800 || type == 0x86dd) {
                entry = ReadIpFrame(frame, offset, type == 0x86dd);
            } else if (type == 0x0806) {
                entry = ReadArp(frame, offset);
            } else {
                entry = ReadLinkTopology(frame, offset, type);
            }
            if (entry == null) return null;
            entry.SourceMac = Mac(frame, 6);
            entry.Details["DestinationMac"] = Mac(frame, 0);
            if (vlans.Count > 0) entry.Details["VlanTags"] = string.Join(", ", vlans);
            if (string.IsNullOrEmpty(entry.Name)) entry.Name = entry.Details.ContainsKey("ChassisId") ?
                entry.Details["ChassisId"] : entry.SourceMac;
            return entry;
        }

        private static string LldpId(byte[] bytes, int offset, int length, bool chassis) {
            int subtype = bytes[offset++];
            length--;
            if (subtype == (chassis ? 4 : 3) && length == 6) return Mac(bytes, offset);
            if (subtype == (chassis ? 5 : 4) && length > 1) {
                int family = bytes[offset++];
                if (family == 1 && length == 5 || family == 2 && length == 17)
                    return new IPAddress(Wire.Slice(bytes, offset, length - 1)).ToString();
                return BitConverter.ToString(bytes, offset, length - 1);
            }
            return Text(bytes, offset, length);
        }

        private static DiscoveryMessage ReadLldp(byte[] bytes, int offset) {
            var entry = new DiscoveryMessage { Protocol = "LLDP", Summary = "Advertisement" };
            int required = 1;
            while (bytes.Length - offset >= 2) {
                int header = Wire.U16(bytes, offset), type = header >> 9, length = header & 511;
                offset += 2;
                if (length > bytes.Length - offset) return null;
                if (required <= 3 && type != required) return null;
                switch (type) {
                    case 0:
                        if (length != 0) return null;
                        if (entry.TtlSeconds == 0) entry.Summary = "Shutdown";
                        return entry;
                    case 1:
                    case 2:
                        if (required != type || length < 2 || length > 256 ||
                            bytes[offset] < 1 || bytes[offset] > 7) return null;
                        string id = LldpId(bytes, offset, length, type == 1);
                        if (type == 1) {
                            entry.Details["ChassisId"] = id;
                            entry.Details["ChassisIdSubtype"] = bytes[offset].ToString();
                        } else entry.PortId = id;
                        required++;
                        break;
                    case 3:
                        if (required != 3 || length != 2) return null;
                        entry.TtlSeconds = Wire.U16(bytes, offset);
                        required++;
                        break;
                    case 4: entry.Details["PortDescription"] = Text(bytes, offset, length); break;
                    case 5: entry.Name = Text(bytes, offset, length); break;
                    case 6: entry.Details["SystemDescription"] = Text(bytes, offset, length); break;
                    case 7:
                        if (length == 4) entry.Details["EnabledCapabilities"] = "0x" + Wire.U16(bytes, offset + 2).ToString("X4");
                        break;
                    case 8:
                        if (length >= 7 && bytes[offset] <= length - 7) {
                            int family = bytes[offset + 1], size = bytes[offset] - 1;
                            if (family == 1 && size == 4 || family == 2 && size == 16) {
                                string address = new IPAddress(Wire.Slice(bytes, offset + 2, size)).ToString();
                                string previous;
                                entry.Details["ManagementAddresses"] =
                                    entry.Details.TryGetValue("ManagementAddresses", out previous) ? previous + ", " + address : address;
                            }
                        }
                        break;
                    case 127:
                        if (length == 6 && bytes[offset] == 0 && bytes[offset + 1] == 0x80 &&
                            bytes[offset + 2] == 0xC2 && bytes[offset + 3] == 1)
                            entry.Details["PortVlanId"] = Wire.U16(bytes, offset + 4).ToString();
                        else if (length > 4 && length <= 36 && bytes[offset] == 0 &&
                            bytes[offset + 1] == 0x12 && bytes[offset + 2] == 0xbb &&
                            bytes[offset + 3] >= 5 && bytes[offset + 3] <= 11) {
                            string[] inventory = { "HardwareRevision", "FirmwareRevision", "SoftwareRevision",
                                "SerialNumber", "Manufacturer", "Model", "AssetId" };
                            entry.Details[inventory[bytes[offset + 3] - 5]] = Text(bytes, offset + 4, length - 4);
                        }
                        break;
                }
                offset += length;
            }
            return null;
        }

        private static void ReadCdpAddresses(DiscoveryMessage entry, byte[] bytes, int offset, int length, string key) {
            if (length < 4) return;
            uint count = Wire.U32(bytes, offset);
            int end = offset + length;
            offset += 4;
            var addresses = new List<string>();
            for (uint i = 0; i < count; i++) {
                if (end - offset < 4) return;
                int protocol = bytes[offset++], size = bytes[offset++];
                if (size > end - offset - 2) return;
                bool v4 = protocol == 1 && size == 1 && bytes[offset] == 0xcc;
                bool v6 = protocol == 2 && size == 8 && bytes[offset + 6] == 0x86 && bytes[offset + 7] == 0xdd;
                offset += size;
                int addressSize = Wire.U16(bytes, offset);
                offset += 2;
                if (addressSize > end - offset) return;
                if (v4 && addressSize == 4 || v6 && addressSize == 16)
                    addresses.Add(new IPAddress(Wire.Slice(bytes, offset, addressSize)).ToString());
                offset += addressSize;
            }
            if (offset == end && addresses.Count != 0) entry.Details[key] = string.Join(", ", addresses);
        }

        private static DiscoveryMessage ReadCdp(byte[] bytes, int offset, int end) {
            int version = bytes[offset];
            if (version != 1 && version != 2) return null;
            var entry = new DiscoveryMessage { Protocol = "CDP", TtlSeconds = bytes[offset + 1], Summary = "Advertisement" };
            entry.Details["Version"] = version.ToString();
            offset += 4;
            while (offset < end) {
                if (end - offset < 4) return null;
                int type = Wire.U16(bytes, offset), length = Wire.U16(bytes, offset + 2) - 4;
                offset += 4;
                if (length < 0 || length > end - offset) return null;
                switch (type) {
                    case 1: entry.Name = Text(bytes, offset, length); break;
                    case 2: ReadCdpAddresses(entry, bytes, offset, length, "Addresses"); break;
                    case 3: entry.PortId = Text(bytes, offset, length); break;
                    case 4:
                        if (length == 4) entry.Details["Capabilities"] = "0x" + Wire.U32(bytes, offset).ToString("X8");
                        break;
                    case 5: entry.Details["SoftwareVersion"] = Text(bytes, offset, length); break;
                    case 6: entry.Details["Platform"] = Text(bytes, offset, length); break;
                    case 10:
                        if (length == 2) entry.Details["NativeVlan"] = Wire.U16(bytes, offset).ToString();
                        break;
                    case 22: ReadCdpAddresses(entry, bytes, offset, length, "ManagementAddresses"); break;
                }
                offset += length;
            }
            return string.IsNullOrEmpty(entry.Name) ? null : entry;
        }

        public static DiscoveryMessage ReadVendorUdp(string protocol, byte[] bytes) {
            if (bytes.Length < 4) return null;
            bool mndp = protocol == "MNDP";
            var entry = new DiscoveryMessage { Protocol = protocol, Summary = "Advertisement" };
            if (!mndp) {
                if ((bytes[0] != 1 && bytes[0] != 2) || Wire.U16(bytes, 2) != bytes.Length - 4) return null;
                entry.Details["Version"] = bytes[0].ToString();
                entry.Details["Command"] = bytes[1].ToString();
                if (bytes.Length == 4) {
                    if (bytes[0] == 1 && bytes[1] == 0 || bytes[0] == 2 && bytes[1] == 8) {
                        entry.Summary = "Query";
                        return entry;
                    }
                    return null;
                }
            }
            int offset = 4;
            while (offset < bytes.Length) {
                int header = mndp ? 4 : 3;
                if (bytes.Length - offset < header) return null;
                int type = mndp ? Wire.U16(bytes, offset) : bytes[offset];
                int length = Wire.U16(bytes, offset + header - 2);
                offset += header;
                if (length > bytes.Length - offset) return null;
                if (mndp) {
                    switch (type) {
                        case 1: if (length == 6) entry.SourceMac = Mac(bytes, offset); break;
                        case 5: entry.Name = Text(bytes, offset, length); break;
                        case 7: entry.Details["SoftwareVersion"] = Text(bytes, offset, length); break;
                        case 8: entry.Details["Platform"] = Text(bytes, offset, length); break;
                        case 12: entry.Details["Board"] = Text(bytes, offset, length); break;
                        case 15:
                        case 17:
                            if (length == (type == 15 ? 16 : 4))
                                entry.Details[type == 15 ? "IPv6Address" : "IPv4Address"] = new IPAddress(Wire.Slice(bytes, offset, length)).ToString();
                            break;
                        case 16: entry.PortId = Text(bytes, offset, length); break;
                    }
                } else {
                    switch (type) {
                        case 1: if (length == 6) entry.SourceMac = Mac(bytes, offset); break;
                        case 2:
                            if (length == 10) {
                                if (entry.SourceMac == null) entry.SourceMac = Mac(bytes, offset);
                                string address = new IPAddress(Wire.Slice(bytes, offset + 6, 4)).ToString();
                                string previous;
                                entry.Details["IPv4Addresses"] = entry.Details.TryGetValue("IPv4Addresses", out previous) ?
                                    previous + ", " + address : address;
                            }
                            break;
                        case 3: entry.Details["Firmware"] = Text(bytes, offset, length); break;
                        case 11: entry.Name = Text(bytes, offset, length); break;
                        case 12: entry.Details["Platform"] = Text(bytes, offset, length); break;
                        case 21: entry.Details["Model"] = Text(bytes, offset, length); break;
                    }
                }
                offset += length;
            }
            return string.IsNullOrEmpty(entry.Name) && entry.SourceMac == null ? null : entry;
        }

        public static DiscoveryMessage ReadSsdp(byte[] bytes) {
            if (bytes.Length == 0 || bytes.Length > 16384) return null;
            string[] lines = Encoding.UTF8.GetString(bytes).Split('\n');
            string first = Clean(lines[0]);
            var entry = new DiscoveryMessage { Protocol = "SSDP" };
            if (first.Equals("NOTIFY * HTTP/1.1", StringComparison.OrdinalIgnoreCase)) entry.Summary = "NOTIFY";
            else if (first.Equals("M-SEARCH * HTTP/1.1", StringComparison.OrdinalIgnoreCase)) entry.Summary = "M-SEARCH";
            else if (first.StartsWith("HTTP/1.1 200 ", StringComparison.OrdinalIgnoreCase)) entry.Summary = "Response";
            else return null;
            var fields = new HashSet<string>(new[] { "NT", "NTS", "ST", "USN", "LOCATION", "SERVER", "CACHE-CONTROL" });
            for (int i = 1; i < lines.Length; i++) {
                int colon = lines[i].IndexOf(':');
                if (string.IsNullOrWhiteSpace(lines[i])) break;
                if (colon < 1) continue;
                string key = lines[i].Substring(0, colon).Trim().ToUpperInvariant();
                if (fields.Contains(key)) entry.Details[key] = Clean(lines[i].Substring(colon + 1));
            }
            string value;
            if (entry.Details.TryGetValue("NT", out value) || entry.Details.TryGetValue("ST", out value))
                entry.Name = value;
            if (entry.Details.TryGetValue("NTS", out value)) entry.Summary += " " + value;
            return entry;
        }

        public static DiscoveryMessage ReadWsd(byte[] bytes) {
            if (bytes.Length == 0 || bytes.Length > 16384) return null;
            var settings = new System.Xml.XmlReaderSettings {
                DtdProcessing = System.Xml.DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = 16384
            };
            var entry = new DiscoveryMessage { Protocol = "WSD" };
            try {
                using (var stream = new MemoryStream(bytes, false))
                using (var reader = System.Xml.XmlReader.Create(stream, settings)) {
                    while (reader.Read()) {
                        if (reader.NodeType != System.Xml.XmlNodeType.Element) continue;
                        string name = reader.LocalName, ns = reader.NamespaceURI;
                        bool discovery = ns == "http://schemas.xmlsoap.org/ws/2005/04/discovery" ||
                            ns == "http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01";
                        if (discovery && (name == "Hello" || name == "Bye" || name == "Probe" ||
                            name == "ProbeMatches" || name == "Resolve" || name == "ResolveMatches"))
                            entry.Summary = name;
                        bool address = name == "Address" && (ns == "http://www.w3.org/2005/08/addressing" ||
                            ns == "http://schemas.xmlsoap.org/ws/2004/08/addressing");
                        if (address || discovery && (name == "Types" || name == "Scopes" || name == "XAddrs")) {
                            var resolver = reader as System.Xml.IXmlNamespaceResolver;
                            var namespaces = discovery && name == "Types" ?
                                resolver?.GetNamespacesInScope(System.Xml.XmlNamespaceScope.All) : null;
                            using (var field = reader.ReadSubtree()) {
                                field.Read();
                                string value = Clean(field.ReadElementContentAsString());
                                if (value.Length == 0) continue;
                                string previous;
                                entry.Details[name] = entry.Details.TryGetValue(name, out previous) ? previous + " " + value : value;
                                if (address && entry.Name == null) entry.Name = value;
                                if (namespaces != null) {
                                    foreach (string type in value.Split(' ', StringSplitOptions.RemoveEmptyEntries)) {
                                        int colon = type.IndexOf(':');
                                        string typeNamespace;
                                        if (colon > 0 && type.Substring(colon + 1) == "Computer" &&
                                            namespaces.TryGetValue(type.Substring(0, colon), out typeNamespace) &&
                                            typeNamespace == "http://schemas.microsoft.com/windows/pub/2005/07")
                                            entry.Details["NetworkRole"] = "Computer";
                                        if (colon > 0 && namespaces.TryGetValue(type.Substring(0, colon), out typeNamespace)) {
                                            if (type.Substring(colon + 1) == "PrintDeviceType" &&
                                                typeNamespace == "http://schemas.microsoft.com/windows/2006/08/wdp/print")
                                                entry.Details["PrintDevice"] = "true";
                                            if (type.Substring(colon + 1) == "ScanDeviceType" &&
                                                typeNamespace == "http://schemas.microsoft.com/windows/2006/08/wdp/scan")
                                                entry.Details["ScanDevice"] = "true";
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            } catch (System.Xml.XmlException) { return null; }
            return entry.Summary == null ? null : entry;
        }

        private static void Put16(List<byte> bytes, int value) {
            bytes.Add((byte)(value >> 8));
            bytes.Add((byte)value);
        }

        private static void PutTlv(List<byte> bytes, int type, byte[] value, string protocol) {
            if (protocol == "LLDP") Put16(bytes, (type << 9) | value.Length);
            else {
                if (protocol == "UBNT") bytes.Add((byte)type);
                else Put16(bytes, type);
                Put16(bytes, value.Length + (protocol == "CDP" ? 4 : 0));
            }
            bytes.AddRange(value);
        }

        private static byte[] EncodeName(string value, int maximum) {
            var bytes = new byte[maximum];
            Encoding.UTF8.GetEncoder().Convert(value.ToCharArray(), 0, value.Length, bytes, 0, maximum, true,
                out _, out int written, out _);
            return Wire.Slice(bytes, 0, written);
        }

        public static byte[] BuildUbdpReply(int version, byte[] mac, string hostName, IPAddress ipv4) {
            if (version != 1 && version != 2) throw new ArgumentOutOfRangeException(nameof(version));
            var bytes = new List<byte> { (byte)version, (byte)(version == 1 ? 0 : 9), 0, 0 };
            var addresses = new List<byte>(mac);
            addresses.AddRange(ipv4.GetAddressBytes());
            PutTlv(bytes, 1, mac, "UBNT");
            PutTlv(bytes, 2, addresses.ToArray(), "UBNT");
            PutTlv(bytes, 11, EncodeName(hostName, 255), "UBNT");
            PutTlv(bytes, 12, Encoding.ASCII.GetBytes("Network Tools"), "UBNT");
            var reply = bytes.ToArray();
            Wire.Set16(reply, 2, reply.Length - 4);
            return reply;
        }

        public static byte[] BuildAdvertisement(string protocol, byte[] mac, string hostName, string adapter,
            int ttl, int sequence, IPAddress ipv4) {
            if (protocol != "LLDP" && protocol != "CDP" && protocol != "MNDP")
                throw new ArgumentOutOfRangeException(nameof(protocol));
            byte[] name = EncodeName(hostName, 255), port = EncodeName("NetworkTools:" + adapter, 254);
            byte[] platform = Encoding.ASCII.GetBytes("Network Tools");
            var payload = new List<byte>();
            if (protocol == "MNDP") {
                Put16(payload, 0);
                Put16(payload, sequence);
                PutTlv(payload, 1, mac, protocol);
                PutTlv(payload, 5, name, protocol);
                PutTlv(payload, 8, platform, protocol);
                PutTlv(payload, 16, EncodeName(adapter, 255), protocol);
                if (ipv4 != null) PutTlv(payload, 17, ipv4.GetAddressBytes(), protocol);
                return payload.ToArray();
            }

            var frame = new List<byte>();
            frame.AddRange(protocol == "LLDP" ? LldpMulticast : CdpMulticast);
            frame.AddRange(mac);
            if (protocol == "LLDP") {
                Put16(frame, 0x88cc);
                var chassisId = new List<byte> { 4 };
                chassisId.AddRange(mac);
                var portId = new List<byte> { 7 };
                portId.AddRange(port);
                PutTlv(payload, 1, chassisId.ToArray(), protocol);
                PutTlv(payload, 2, portId.ToArray(), protocol);
                PutTlv(payload, 3, new byte[] { (byte)(ttl >> 8), (byte)ttl }, protocol);
                if (ttl != 0) {
                    PutTlv(payload, 5, name, protocol);
                    PutTlv(payload, 7, new byte[] { 0, 128, 0, 128 }, protocol);
                }
                Put16(payload, 0);
            } else {
                payload.AddRange(new byte[] { 2, (byte)ttl, 0, 0 });
                PutTlv(payload, 1, name, protocol);
                PutTlv(payload, 3, port, protocol);
                PutTlv(payload, 4, new byte[] { 0, 0, 0, 16 }, protocol);
                PutTlv(payload, 5, platform, protocol);
                PutTlv(payload, 6, platform, protocol);
                int sum = 0;
                for (int i = 0; i < payload.Count - 1; i += 2) sum += (payload[i] << 8) | payload[i + 1];
                // Cisco's odd-byte checksum treats the last byte as a signed low byte.
                if ((payload.Count & 1) == 1) sum += payload[payload.Count - 1] < 128 ?
                    payload[payload.Count - 1] : 0xfeff + payload[payload.Count - 1];
                while (sum > 0xffff) sum = (sum & 0xffff) + (sum >> 16);
                int checksum = (~sum) & 0xffff;
                payload[2] = (byte)(checksum >> 8);
                payload[3] = (byte)checksum;
                Put16(frame, CdpSnap.Length + payload.Count);
                frame.AddRange(CdpSnap);
            }
            frame.AddRange(payload);
            while (frame.Count < 60) frame.Add(0);
            return frame.ToArray();
        }
    }

    internal static class Wire {
        internal static readonly byte[] Broadcast = { 255, 255, 255, 255, 255, 255 };
        internal const uint Any = 0, All = uint.MaxValue;

        internal static ushort U16(byte[] bytes, int i) { return (ushort)((bytes[i] << 8) | bytes[i + 1]); }
        internal static uint U32(byte[] bytes, int i) { return ((uint)U16(bytes, i) << 16) | U16(bytes, i + 2); }
        internal static void Set16(byte[] bytes, int i, int value) {
            bytes[i] = (byte)(value >> 8);
            bytes[i + 1] = (byte)value;
        }
        internal static void Set32(byte[] bytes, int i, uint value) {
            Set16(bytes, i, (int)(value >> 16));
            Set16(bytes, i + 2, (int)value);
        }
        private static int SumWords(byte[] bytes, int offset, int length) {
            int end = offset + length;
            int sum = 0;
            for (; offset + 1 < end; offset += 2) sum += U16(bytes, offset);
            return offset == end ? sum : sum + (bytes[offset] << 8);
        }
        private static ushort Checksum(int sum) {
            while ((sum >> 16) != 0) sum = (sum & 65535) + (sum >> 16);
            return (ushort)~sum;
        }
        internal static bool ValidDatagramChecksums(byte[] frame, int headerLength, int udpOffset, int udpLength) {
            if (Checksum(SumWords(frame, 14, headerLength)) != 0) return false;
            if (U16(frame, udpOffset + 6) == 0) return true;
            int pseudoHeader = SumWords(frame, 26, 8) + 17 + udpLength;
            return Checksum(pseudoHeader + SumWords(frame, udpOffset, udpLength)) == 0;
        }
        internal static byte[] Slice(byte[] bytes, int i, int count) {
            var result = new byte[count];
            Buffer.BlockCopy(bytes, i, result, 0, count);
            return result;
        }
        internal static string Address(uint value) {
            return new IPAddress(new[] { (byte)(value >> 24), (byte)(value >> 16), (byte)(value >> 8), (byte)value }).ToString();
        }
        internal static string Hex(byte[] bytes) { return BitConverter.ToString(bytes).Replace('-', ':'); }
        internal static bool IsHostAddress(uint address) {
            return NetworkInterface.GetAllNetworkInterfaces().Any(adapter => adapter.GetIPProperties().UnicastAddresses.Any(item =>
                item.Address.AddressFamily == AddressFamily.InterNetwork && U32(item.Address.GetAddressBytes(), 0) == address));
        }
        internal static bool IsUnicast(uint address) {
            return (address >> 24) > 0 && (address >> 24) != 127 && (address >> 24) < 224;
        }
        internal static bool IsUnicastMac(byte[] mac) { return (mac[0] & 1) == 0 && mac.Any(value => value != 0); }
        internal static bool Matches(byte[] bytes, int offset, byte[] value) {
            for (int i = 0; i < value.Length; i++) if (bytes[offset + i] != value[i]) return false;
            return true;
        }

        private static byte[] Ethernet(byte[] mac, byte[] target, int protocol, int length) {
            var frame = new byte[length];
            target.CopyTo(frame, 0);
            mac.CopyTo(frame, 6);
            Set16(frame, 12, protocol);
            return frame;
        }

        internal static byte[] Datagram(byte[] mac, byte[] target, uint from, uint to, byte[] payload, bool reply = false) {
            int ipLength = 28 + payload.Length;
            var frame = Ethernet(mac, target, 0x800, 14 + ipLength);
            frame[14] = 0x45;
            Set16(frame, 16, ipLength);
            Set16(frame, 20, 0x4000);
            frame[22] = 64;
            frame[23] = 17;
            Set32(frame, 26, from);
            Set32(frame, 30, to);
            Set16(frame, 24, Checksum(SumWords(frame, 14, 20)));
            Set16(frame, 34, reply ? 67 : 68);
            Set16(frame, 36, reply ? 68 : 67);
            Set16(frame, 38, 8 + payload.Length);
            payload.CopyTo(frame, 42);
            return frame;
        }

        internal static byte[] Arp(byte[] mac, byte[] targetMac, uint from, uint target, bool reply = false) {
            var frame = Ethernet(mac, reply ? targetMac : Broadcast, 0x806, 60);
            Set16(frame, 14, 1);
            Set16(frame, 16, 0x800);
            frame[18] = 6;
            frame[19] = 4;
            Set16(frame, 20, reply ? 2 : 1);
            mac.CopyTo(frame, 22);
            Set32(frame, 28, from);
            if (reply) targetMac.CopyTo(frame, 32);
            Set32(frame, 38, target);
            return frame;
        }
    }

    public sealed class DhcpOption {
        public int Code { get; internal set; }
        public string Name { get; internal set; }
        public string Value { get; internal set; }
        public string Hex { get; internal set; }
    }

    public sealed class DhcpEvent {
        public DateTime Time { get; internal set; } = DateTime.UtcNow;
        public string Direction { get; internal set; }
        public string Message { get; internal set; }
        public string Phase { get; internal set; }
        public string Source { get; internal set; }
        public string Destination { get; internal set; }
        public string Server { get; internal set; }
        public string Address { get; internal set; }
        public string ClientMac { get; internal set; }
        public string EthernetSourceMac { get; internal set; }
        public string EthernetDestinationMac { get; internal set; }
        public string TransactionId { get; internal set; }
        public string Detail { get; internal set; }
        public DateTime? RenewAt { get; internal set; }
        public DateTime? RebindAt { get; internal set; }
        public DateTime? ExpiresAt { get; internal set; }
        public DhcpOption[] Options { get; internal set; } = Array.Empty<DhcpOption>();
    }

    internal sealed class Message {
        internal uint Id, Address, ClientAddress, Server, Source, Destination;
        internal int Type;
        internal bool Broadcast;
        internal byte[] ClientMac;
        internal byte[] SourceMac;
        internal readonly Dictionary<byte, byte[]> Options = new Dictionary<byte, byte[]>();

        internal static readonly string[] Types = { "", "DHCPDISCOVER", "DHCPOFFER", "DHCPREQUEST", "DHCPDECLINE",
            "DHCPACK", "DHCPNAK", "DHCPRELEASE", "DHCPINFORM", "DHCPFORCERENEW", "DHCPLEASEQUERY",
            "DHCPLEASEUNASSIGNED", "DHCPLEASEUNKNOWN", "DHCPLEASEACTIVE", "DHCPBULKLEASEQUERY", "DHCPLEASEQUERYDONE",
            "DHCPACTIVELEASEQUERY", "DHCPLEASEQUERYSTATUS", "DHCPTLS" };

        internal static string TypeName(int type) { return type > 0 && type < Types.Length ? Types[type] : "DHCP type " + type; }

        private bool ReadOptions(byte[] bytes, int start, int end) {
            for (int i = start; i < end;) {
                byte code = bytes[i++];
                if (code == 255) return true;
                if (code == 0) continue;
                if (i == end) return false;
                int length = bytes[i++];
                if (i + length > end) return false;
                var value = Wire.Slice(bytes, i, length);
                if (Options.TryGetValue(code, out var first)) value = first.Concat(value).ToArray();
                Options[code] = value;
                i += length;
            }
            return false;
        }

        internal uint Integer(byte code) {
            return Options.TryGetValue(code, out var value) && value.Length == 4 ? Wire.U32(value, 0) : 0;
        }

        internal static Message Reply(byte[] frame, byte[] mac) {
            var message = Decode(frame, true);
            if (message == null || !Wire.Matches(message.ClientMac, 0, mac)) return null;
            if (message.Options.TryGetValue(61, out var client) && (client.Length != 7 || client[0] != 1 || !Wire.Matches(client, 1, mac)))
                return null;
            return message;
        }

        internal static Message Decode(byte[] frame, bool reply) {
            if (frame.Length < 283 || Wire.U16(frame, 12) != 0x800 || (frame[14] >> 4) != 4 || frame[23] != 17 ||
                (Wire.U16(frame, 20) & 0x3fff) != 0) return null;
            int header = (frame[14] & 15) * 4;
            int udp = 14 + header;
            int start = udp + 8;
            int ipEnd = 14 + Wire.U16(frame, 16);
            if (header < 20 || start + 241 > ipEnd || ipEnd > frame.Length ||
                Wire.U16(frame, udp) != (reply ? 67 : 68) || Wire.U16(frame, udp + 2) != (reply ? 68 : 67)) return null;
            int udpLength = Wire.U16(frame, udp + 4);
            int end = udp + udpLength;
            if (end > ipEnd || end < start + 241 || end - start > 4096 ||
                (!reply && !Wire.ValidDatagramChecksums(frame, header, udp, udpLength))) return null;
            var message = DecodePayload(frame, start, end, reply);
            if (message != null) {
                message.Source = Wire.U32(frame, 26);
                message.Destination = Wire.U32(frame, 30);
                message.SourceMac = Wire.Slice(frame, 6, 6);
            }
            return message;
        }

        internal static Message DecodePayload(byte[] bytes, int start, int end, bool reply, bool allowRelay = false) {
            if (end - start < 241 || end - start > 4096 || bytes[start] != (reply ? 2 : 1) ||
                bytes[start + 1] != 1 || bytes[start + 2] != 6 || Wire.U32(bytes, start + 236) != 0x63825363 ||
                (!reply && !allowRelay && Wire.U32(bytes, start + 24) != 0)) return null;
            var message = new Message {
                Id = Wire.U32(bytes, start + 4), ClientAddress = Wire.U32(bytes, start + 12), Address = Wire.U32(bytes, start + 16),
                ClientMac = Wire.Slice(bytes, start + 28, 6), Broadcast = (bytes[start + 10] & 0x80) != 0
            };
            if (!message.ReadOptions(bytes, start + 240, end)) return null;
            if (message.Options.TryGetValue(52, out var mask)) {
                if (mask.Length != 1 || mask[0] < 1 || mask[0] > 3) return null;
                if ((mask[0] & 1) != 0 && !message.ReadOptions(bytes, start + 108, start + 236)) return null;
                if ((mask[0] & 2) != 0 && !message.ReadOptions(bytes, start + 44, start + 108)) return null;
            }
            if (!message.Options.TryGetValue(53, out var type) || type.Length != 1 || type[0] == 0) return null;
            message.Type = type[0];
            message.Server = message.Integer(54);
            return message;
        }

        internal byte[] Encode(byte[] mac, bool broadcast, double elapsed, bool reply = false, uint nextServer = 0, byte[] bootFile = null) {
            var bytes = new byte[Math.Max(300, 241 + Options.Sum(option => option.Value.Length + 2))];
            bytes[0] = reply ? (byte)2 : (byte)1;
            bytes[1] = 1;
            bytes[2] = 6;
            Wire.Set32(bytes, 4, Id);
            Wire.Set16(bytes, 8, (int)Math.Min(65535, elapsed));
            bytes[10] = broadcast ? (byte)0x80 : (byte)0;
            Wire.Set32(bytes, 12, ClientAddress);
            if (reply) Wire.Set32(bytes, 16, Address);
            Wire.Set32(bytes, 20, nextServer);
            mac.CopyTo(bytes, 28);
            if (bootFile != null) bootFile.CopyTo(bytes, 108);
            Wire.Set32(bytes, 236, 0x63825363);
            int i = 240;
            foreach (var option in Options) {
                bytes[i++] = option.Key;
                bytes[i++] = (byte)option.Value.Length;
                option.Value.CopyTo(bytes, i);
                i += option.Value.Length;
            }
            bytes[i] = 255;
            return bytes;
        }

        internal void AddAddress(byte code, uint address) {
            var bytes = new byte[4];
            Wire.Set32(bytes, 0, address);
            Options.Add(code, bytes);
        }

        internal DhcpEvent Describe(byte[] mac, string direction, string phase, byte[] ethernetFrame) {
            return new DhcpEvent {
                Direction = direction, Phase = phase, Message = TypeName(Type), Source = Wire.Address(Source),
                Destination = Wire.Address(Destination), Address = Wire.Address(Address != 0 ? Address : ClientAddress),
                Server = Server == 0 ? null : Wire.Address(Server), ClientMac = Wire.Hex(mac), TransactionId = Id.ToString("X8"),
                EthernetSourceMac = ethernetFrame == null ? null : Wire.Hex(Wire.Slice(ethernetFrame, 6, 6)),
                EthernetDestinationMac = ethernetFrame == null ? null : Wire.Hex(Wire.Slice(ethernetFrame, 0, 6)),
                Options = Options.Select(option => OptionNames.Describe(option.Key, option.Value)).ToArray()
            };
        }
    }

    internal interface IDhcpServerLink : IDisposable {
        bool CanUnicastBeforeConfiguration { get; }
        bool Read(out Message request, out byte[] frame);
        byte[] Send(Message request, byte[] payload, uint source, uint destination);
    }

    internal sealed class EthernetDhcpServerLink : IDhcpServerLink {
        private readonly DhcpLink link;
        private readonly byte[] mac;

        internal EthernetDhcpServerLink(DhcpLink link, byte[] mac) {
            this.link = link;
            this.mac = mac;
        }

        public bool CanUnicastBeforeConfiguration { get { return true; } }

        public bool Read(out Message request, out byte[] frame) {
            request = null;
            frame = link.Receive();
            if (frame == null) return false;
            if (frame.Length >= 14 && (Wire.Matches(frame, 0, mac) || Wire.Matches(frame, 0, Wire.Broadcast))) {
                var decoded = Message.Decode(frame, false);
                if (decoded != null && Wire.IsUnicastMac(decoded.SourceMac)) request = decoded;
            }
            return true;
        }

        public byte[] Send(Message request, byte[] payload, uint source, uint destination) {
            byte[] target = destination == Wire.All ? Wire.Broadcast : request.ClientAddress != 0 ? request.SourceMac : request.ClientMac;
            var frame = Wire.Datagram(mac, target, source, destination, payload, true);
            link.Send(frame);
            return frame;
        }

        public void Dispose() { link.Dispose(); }
    }

    public sealed class WindowsDhcpServerLink : IDhcpServerLink {
        private const int GetExtensionFunction = unchecked((int)0xc8000006);
        private static readonly Guid SendMessageId = new Guid("a441e712-754f-43ca-84a7-0dee44cf606d");
        private static readonly object Gate = new object();
        private static readonly Dictionary<int, Listener> Listeners = new Dictionary<int, Listener>();
        private readonly IPAddress local;
        private readonly int index, serverPort, clientPort;
        private readonly Queue<Message> pending = new Queue<Message>();
        private Listener listener;

        public WindowsDhcpServerLink(IPAddress local, int index) : this(local, index, 67, 68) { }

        internal WindowsDhcpServerLink(IPAddress local, int index, int serverPort, int clientPort) {
            this.local = local;
            this.index = index;
            this.serverPort = serverPort;
            this.clientPort = clientPort;
            lock (Gate) {
                if (!Listeners.TryGetValue(serverPort, out listener)) {
                    listener = new Listener(serverPort);
                    Listeners.Add(serverPort, listener);
                }
                if (listener.Adapters.ContainsKey(index))
                    throw new DhcpTransportException("A Network Tools DHCP server is already running on this adapter.");
                listener.Adapters.Add(index, this);
            }
        }

        internal int LocalPort { get { return ((IPEndPoint)listener.Socket.LocalEndPoint).Port; } }

        bool IDhcpServerLink.CanUnicastBeforeConfiguration { get { return false; } }

        bool IDhcpServerLink.Read(out Message request, out byte[] frame) {
            frame = null;
            lock (Gate) {
                if (pending.Count != 0) {
                    request = pending.Dequeue();
                    return true;
                }
                bool received = listener.Read();
                request = pending.Count == 0 ? null : pending.Dequeue();
                return received;
            }
        }

        byte[] IDhcpServerLink.Send(Message request, byte[] payload, uint source, uint destination) {
            lock (Gate) {
                try { listener.Send(payload, local.GetAddressBytes(), index, destination, clientPort); }
                catch (SocketException ex) {
                    throw new DhcpTransportException("Windows could not send the DHCP reply from " + local + ". " + ex.Message, ex);
                }
            }
            return null;
        }

        public void Dispose() {
            lock (Gate) {
                if (listener == null) return;
                listener.Adapters.Remove(index);
                if (listener.Adapters.Count == 0) {
                    Listeners.Remove(serverPort);
                    listener.Socket.Dispose();
                }
                listener = null;
                pending.Clear();
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WsaBuffer {
            public uint Length;
            public IntPtr Data;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WsaMessage {
            public IntPtr Name;
            public int NameLength;
            public IntPtr Buffers;
            public uint BufferCount;
            public WsaBuffer Control;
            public uint Flags;
        }

        [UnmanagedFunctionPointer(CallingConvention.Winapi)]
        private delegate int SendMessage(IntPtr socket, ref WsaMessage message, uint flags, out uint sent,
            IntPtr overlapped, IntPtr completion);

        [DllImport("ws2_32.dll", ExactSpelling = true)]
        private static extern int WSAGetLastError();

        private sealed class Listener {
            internal readonly Dictionary<int, WindowsDhcpServerLink> Adapters = new Dictionary<int, WindowsDhcpServerLink>();
            internal readonly Socket Socket;
            private readonly byte[] buffer = new byte[4097];
            private readonly SendMessage sendMessage;

            internal Listener(int port) {
                Socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                try {
                    Socket.ExclusiveAddressUse = true;
                    Socket.EnableBroadcast = true;
                    Socket.Blocking = false;
                    Socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.PacketInformation, true);
                    // Limited broadcasts arrive on the wildcard socket. Dispatch only to the receiving adapter.
                    Socket.Bind(new IPEndPoint(IPAddress.Any, port));
                    var pointer = new byte[IntPtr.Size];
                    Socket.IOControl(GetExtensionFunction, SendMessageId.ToByteArray(), pointer);
                    var function = IntPtr.Size == 8 ? new IntPtr(BitConverter.ToInt64(pointer, 0)) : new IntPtr(BitConverter.ToInt32(pointer, 0));
                    sendMessage = Marshal.GetDelegateForFunctionPointer<SendMessage>(function);
                } catch (SocketException ex) {
                    Socket.Dispose();
                    string hint = ex.SocketErrorCode == SocketError.AddressAlreadyInUse || ex.SocketErrorCode == SocketError.AccessDenied
                        ? " Check whether another DHCP service or PowerShell process is using the port." : "";
                    throw new DhcpTransportException("Windows could not open DHCP server port UDP " + port +
                        ". " + ex.Message + hint, ex);
                } catch {
                    Socket.Dispose();
                    throw;
                }
            }

            internal bool Read() {
                EndPoint remote = new IPEndPoint(IPAddress.Any, 0);
                SocketFlags flags = SocketFlags.None;
                IPPacketInformation info;
                int length;
                try {
                    length = Socket.ReceiveMessageFrom(buffer, 0, buffer.Length, ref flags, ref remote, out info);
                } catch (SocketException ex) {
                    if (ex.SocketErrorCode == SocketError.WouldBlock) return false;
                    if (ex.SocketErrorCode == SocketError.MessageSize || ex.SocketErrorCode == SocketError.ConnectionReset ||
                        ex.SocketErrorCode == SocketError.Interrupted) return true;
                    throw new DhcpTransportException("Windows stopped receiving DHCP requests. " + ex.Message, ex);
                }
                var endpoint = (IPEndPoint)remote;
                if ((flags & (SocketFlags.Truncated | SocketFlags.ControlDataTruncated)) != 0 ||
                    !Adapters.TryGetValue(info.Interface, out var adapter) || endpoint.Port != adapter.clientPort) return true;
                var request = Message.DecodePayload(buffer, 0, length, false);
                if (request != null && info.Address != null) {
                    request.Source = Wire.U32(endpoint.Address.GetAddressBytes(), 0);
                    request.Destination = Wire.U32(info.Address.GetAddressBytes(), 0);
                    if (adapter.pending.Count == 128) adapter.pending.Dequeue();
                    adapter.pending.Enqueue(request);
                }
                return true;
            }

            internal void Send(byte[] payload, byte[] source, int index, uint destination, int port) {
                var target = new byte[16];
                target[0] = (byte)AddressFamily.InterNetwork;
                Wire.Set16(target, 2, port);
                Wire.Set32(target, 4, destination);
                // WSACMSGHDR followed by IN_PKTINFO selects the source address and interface per reply.
                int headerLength = IntPtr.Size + 8;
                var control = new byte[headerLength + 8];
                (IntPtr.Size == 8 ? BitConverter.GetBytes((long)control.Length) :
                    BitConverter.GetBytes(control.Length)).CopyTo(control, 0);
                BitConverter.GetBytes((int)SocketOptionLevel.IP).CopyTo(control, IntPtr.Size);
                BitConverter.GetBytes((int)SocketOptionName.PacketInformation).CopyTo(control, IntPtr.Size + 4);
                source.CopyTo(control, headerLength);
                BitConverter.GetBytes(index).CopyTo(control, headerLength + 4);

                GCHandle namePin = default, controlPin = default, payloadPin = default, bufferPin = default;
                try {
                    namePin = GCHandle.Alloc(target, GCHandleType.Pinned);
                    controlPin = GCHandle.Alloc(control, GCHandleType.Pinned);
                    payloadPin = GCHandle.Alloc(payload, GCHandleType.Pinned);
                    bufferPin = GCHandle.Alloc(new WsaBuffer {
                        Length = (uint)payload.Length, Data = payloadPin.AddrOfPinnedObject()
                    }, GCHandleType.Pinned);
                    var message = new WsaMessage {
                        Name = namePin.AddrOfPinnedObject(), NameLength = target.Length,
                        Buffers = bufferPin.AddrOfPinnedObject(), BufferCount = 1,
                        Control = new WsaBuffer { Length = (uint)control.Length, Data = controlPin.AddrOfPinnedObject() }
                    };
                    if (sendMessage(Socket.Handle, ref message, 0, out var sent, IntPtr.Zero, IntPtr.Zero) != 0)
                        throw new SocketException(WSAGetLastError());
                    if (sent != payload.Length) throw new DhcpTransportException("Windows sent only part of the DHCP reply.");
                } finally {
                    if (bufferPin.IsAllocated) bufferPin.Free();
                    if (payloadPin.IsAllocated) payloadPin.Free();
                    if (controlPin.IsAllocated) controlPin.Free();
                    if (namePin.IsAllocated) namePin.Free();
                }
            }
        }
    }

    public sealed class DhcpLease {
        public string Address { get; internal set; }
        public string ClientMac { get; internal set; }
        public DateTime ExpiresAt { get; internal set; }
    }

    public sealed class Server : IDisposable {
        private sealed class Lease {
            internal uint Address, OfferId;
            internal DateTime Expires, OfferUntil;
            internal bool Bound;
            internal byte[] Mac;
        }

        private readonly IDhcpServerLink link;
        private readonly byte[] bootFile;
        private readonly uint address, first, last, mask, broadcast, seconds, nextServer;
        private readonly int maxPayload;
        private readonly IDictionary<byte, byte[]> options;
        private readonly Func<DateTime> time;
        private readonly Dictionary<string, Lease> leases = new Dictionary<string, Lease>(StringComparer.Ordinal);
        private readonly Dictionary<uint, Lease> allocated = new Dictionary<uint, Lease>();
        private readonly Dictionary<uint, DateTime> declined = new Dictionary<uint, DateTime>();
        private readonly Queue<DhcpEvent> events = new Queue<DhcpEvent>();
        private uint next;
        private DateTime sweepAt, reportSendFailureAt;

        public Server(DhcpLink link, byte[] mac, IPAddress address, IPAddress first, IPAddress last, int prefix,
            uint seconds, IPAddress nextServer, int mtu, IDictionary<byte, byte[]> options)
            : this(link, mac, address, first, last, prefix, seconds, nextServer, mtu, options, Clock()) { }

        internal Server(DhcpLink link, byte[] mac, IPAddress address, IPAddress first, IPAddress last, int prefix,
            uint seconds, IPAddress nextServer, int mtu, IDictionary<byte, byte[]> options, Func<DateTime> time)
            : this(new EthernetDhcpServerLink(link, mac), address, first, last, prefix, seconds, nextServer, mtu, options, time) { }

        public Server(WindowsDhcpServerLink link, IPAddress address, IPAddress first, IPAddress last, int prefix,
            uint seconds, IPAddress nextServer, int mtu, IDictionary<byte, byte[]> options)
            : this(link, address, first, last, prefix, seconds, nextServer, mtu, options, Clock()) { }

        internal Server(IDhcpServerLink link, IPAddress address, IPAddress first, IPAddress last, int prefix,
            uint seconds, IPAddress nextServer, int mtu, IDictionary<byte, byte[]> options, Func<DateTime> time) {
            this.link = link;
            this.address = Wire.U32(address.GetAddressBytes(), 0);
            this.first = next = Wire.U32(first.GetAddressBytes(), 0);
            this.last = Wire.U32(last.GetAddressBytes(), 0);
            mask = uint.MaxValue << (32 - prefix);
            broadcast = this.address | ~mask;
            this.seconds = seconds;
            this.nextServer = nextServer == null ? 0 : Wire.U32(nextServer.GetAddressBytes(), 0);
            this.options = options;
            this.time = time;
            maxPayload = Math.Min(mtu, 1500) - 28;
            if (options.TryGetValue(67, out var file) && file.Length < 128) bootFile = file;
            events.Enqueue(new DhcpEvent { Direction = "Status", Message = "Listening", Source = address.ToString(),
                Detail = "Pool " + first + " – " + last + " /" + prefix + ", lease " + seconds + " s." });
        }

        private static Func<DateTime> Clock() {
            DateTime start = DateTime.UtcNow;
            var clock = Stopwatch.StartNew();
            return () => start + clock.Elapsed;
        }

        public long LeaseVersion { get; private set; }
        public DhcpLease[] GetLeases() {
            return leases.Values.Where(lease => lease.Bound).OrderBy(lease => lease.Address).Select(lease => new DhcpLease {
                Address = Wire.Address(lease.Address), ClientMac = Wire.Hex(lease.Mac), ExpiresAt = lease.Expires
            }).ToArray();
        }

        public DhcpEvent NextEvent() { return events.Count == 0 ? null : events.Dequeue(); }

        private bool OnSubnet(uint ip) {
            return Wire.IsUnicast(ip) && ip > (address & mask) && ip < broadcast;
        }

        private bool Available(uint ip) { return ip >= first && ip <= last && !allocated.ContainsKey(ip); }

        private uint FindAddress(uint requested) {
            if (Available(requested)) return requested;
            for (uint count = 0; count <= last - first; count++) {
                uint candidate = next;
                next = next == last ? first : next + 1;
                if (Available(candidate)) return candidate;
            }
            return 0;
        }

        private void RemoveLease(string key, Lease lease) {
            leases.Remove(key);
            allocated.Remove(lease.Address);
            if (lease.Bound) LeaseVersion++;
        }

        private void Expire(DateTime now) {
            foreach (var item in leases.Where(item => item.Value.Expires <= now).ToArray())
                ExpireLease(item.Key, item.Value, now);
            foreach (var item in declined.Where(item => item.Value <= now).ToArray()) {
                declined.Remove(item.Key);
                allocated.Remove(item.Key);
            }
        }

        private Lease ExpireLease(string key, Lease lease, DateTime now) {
            if (lease.Bound && lease.OfferUntil > now) {
                lease.Bound = false;
                lease.Expires = lease.OfferUntil;
                LeaseVersion++;
                return lease;
            }
            RemoveLease(key, lease);
            return null;
        }

        private bool Reply(Message request, int type, uint assigned = 0, DateTime? expires = null) {
            bool nak = type == 6;
            var response = new Message {
                Id = request.Id, Address = assigned, Type = type, Server = address, Source = address,
                ClientAddress = nak ? 0 : request.ClientAddress
            };
            bool sendBroadcast = nak || (request.ClientAddress == 0 && (request.Broadcast || !link.CanUnicastBeforeConfiguration));
            response.Destination = sendBroadcast ? Wire.All : request.ClientAddress != 0 ? request.ClientAddress : assigned;
            response.Options.Add(53, new[] { (byte)type });
            response.AddAddress(54, address);
            if (assigned != 0) {
                response.AddAddress(51, seconds);
                response.AddAddress(58, seconds / 2);
                response.AddAddress(59, seconds * 7 / 8);
            }
            if (request.Options.TryGetValue(61, out var identifier)) response.Options.Add(61, identifier);
            var omitted = new List<byte>();
            if (!nak) {
                response.AddAddress(1, mask);
                int advertised = request.Options.TryGetValue(57, out var size) ? Wire.U16(size, 0) : 576;
                int remaining = Math.Min(maxPayload, Math.Max(576, advertised) - 28) -
                    241 - response.Options.Sum(option => option.Value.Length + 2);
                // Give requested values precedence when a client's message budget is small.
                request.Options.TryGetValue(55, out var requested);
                var ordered = (requested ?? Array.Empty<byte>()).Concat(options.Keys).Distinct();
                foreach (byte code in ordered) {
                    if (!options.TryGetValue(code, out var data)) continue;
                    if (data.Length + 2 > remaining) {
                        omitted.Add(code);
                        continue;
                    }
                    response.Options.Add(code, data);
                    remaining -= data.Length + 2;
                }
            }
            var payload = response.Encode(request.ClientMac, request.Broadcast, 0, true,
                nak ? 0 : nextServer, nak ? null : bootFile);
            byte[] frame;
            try { frame = link.Send(request, payload, address, response.Destination); }
            catch (DhcpTransportException ex) {
                DateTime now = time();
                if (now >= reportSendFailureAt) {
                    events.Enqueue(new DhcpEvent { Direction = "Status", Message = "DHCP reply could not be sent", Detail = ex.Message });
                    reportSendFailureAt = now.AddSeconds(1);
                }
                return false;
            }
            var record = response.Describe(request.ClientMac, "Sent", "Serving", frame);
            if (omitted.Count != 0) record.Detail = "Omitted options to fit the client's message size: " + string.Join(", ", omitted);
            record.ExpiresAt = expires;
            record.RenewAt = expires?.AddSeconds((double)(seconds / 2) - seconds);
            record.RebindAt = expires?.AddSeconds((double)(seconds * 7 / 8) - seconds);
            events.Enqueue(record);
            return true;
        }

        private void Offer(Message request, string key, Lease lease, DateTime now) {
            if (lease == null) {
                uint offered = FindAddress(request.Integer(50));
                if (offered == 0) {
                    events.Enqueue(new DhcpEvent { Direction = "Status", Message = "Pool exhausted", ClientMac = Wire.Hex(request.ClientMac) });
                    return;
                }
                lease = new Lease { Address = offered };
                if (!Reply(request, 2, offered)) return;
                leases.Add(key, lease);
                allocated.Add(offered, lease);
            } else if (!Reply(request, 2, lease.Address)) {
                return;
            }
            lease.OfferId = request.Id;
            lease.OfferUntil = now.AddSeconds(45);
            if (!lease.Bound) lease.Expires = lease.OfferUntil;
        }

        private void Request(Message request, string key, Lease lease, DateTime now) {
            uint requested = request.Integer(50);
            if (request.Server != 0) {
                // SELECTING. Release a pending offer when the client chooses a different server.
                if (requested == 0 || request.ClientAddress != 0) return;
                if (request.Server != address) {
                    if (lease != null && !lease.Bound && lease.OfferId == request.Id) RemoveLease(key, lease);
                    return;
                }
                if (lease == null || lease.OfferId != request.Id || lease.OfferUntil <= now) return;
            } else if (request.ClientAddress != 0) {
                // RENEWING or REBINDING.
                if (requested != 0 || lease == null || !lease.Bound) return;
                requested = request.ClientAddress;
            } else {
                if (requested == 0) return;
                if (OnSubnet(requested) && (lease == null || !lease.Bound)) {
                    // The pool is dedicated to this server. Decline only a conflict with a current binding.
                    if (allocated.TryGetValue(requested, out var other) && other != null && other.Bound && other.Expires > now)
                        Reply(request, 6);
                    return;
                }
            }
            if (lease == null || lease.Address != requested || !OnSubnet(requested)) {
                Reply(request, 6);
                return;
            }
            DateTime expiry = now.AddSeconds(seconds);
            if (!Reply(request, 5, requested, expiry)) return;
            lease.Bound = true;
            lease.Expires = expiry;
            lease.Mac = request.ClientMac;
            LeaseVersion++;
        }

        private void Handle(Message request, byte[] frame, DateTime now) {
            if (request == null || (request.Destination != Wire.All && request.Destination != broadcast && request.Destination != address) ||
                !Wire.IsUnicastMac(request.ClientMac) ||
                (request.Options.TryGetValue(50, out var requested) && (requested.Length != 4 || request.Integer(50) == 0)) ||
                (request.Options.TryGetValue(54, out var id) && (id.Length != 4 || !Wire.IsUnicast(request.Server))) ||
                (request.Options.TryGetValue(57, out var size) && size.Length != 2) ||
                (request.Options.TryGetValue(61, out var identifier) && (identifier.Length < 2 || identifier.Length > 255))) return;
            if (request.Type != 1 && request.Type != 3 && request.Type != 4 && request.Type != 7 && request.Type != 8) return;
            string key = identifier == null ? "mac:" + Wire.Hex(request.ClientMac) : "id:" + Wire.Hex(identifier);
            leases.TryGetValue(key, out var lease);
            if (lease != null && lease.Expires <= now) lease = ExpireLease(key, lease, now);
            if (request.Server != 0 && request.Server != address && request.Type != 3) return;
            var record = request.Describe(request.ClientMac, "Received", "Serving", frame);
            if (requested != null && request.ClientAddress == 0) record.Address = Wire.Address(request.Integer(50));
            events.Enqueue(record);
            switch (request.Type) {
                case 1:
                    if (request.ClientAddress == 0 && request.Server == 0) Offer(request, key, lease, now);
                    break;
                case 3:
                    Request(request, key, lease, now);
                    break;
                case 4:
                    if (lease != null && request.Server == address && request.ClientAddress == 0 && request.Integer(50) == lease.Address) {
                        RemoveLease(key, lease);
                        declined[lease.Address] = now.AddMinutes(10);
                        allocated.Add(lease.Address, null);
                    }
                    break;
                case 7:
                    if (lease != null && lease.Bound && request.Server == address && request.ClientAddress == lease.Address)
                        RemoveLease(key, lease);
                    break;
                case 8:
                    if (OnSubnet(request.ClientAddress) && requested == null) Reply(request, 5);
                    break;
            }
        }

        public void Update() {
            DateTime now = time();
            if (now >= sweepAt) {
                Expire(now);
                sweepAt = now.AddSeconds(1);
            }
            for (int i = 0; i < 64; i++) {
                if (!link.Read(out var request, out var frame)) break;
                Handle(request, frame, now);
            }
        }

        public void Dispose() { link.Dispose(); }
    }

    internal static class OptionNames {
        private static readonly string[] Standard = (
            "Pad|Subnet Mask|Time Offset|Router|Time Server|IEN-116 Name Server|Domain Name Server|Log Server|Cookie Server|LPR Server|" +
            "Impress Server|Resource Location Server|Host Name|Boot File Size|Merit Dump File|Domain Name|Swap Server|Root Path|Extensions Path|IP Forwarding|" +
            "Non-Local Source Routing|Policy Filter|Maximum Datagram Reassembly Size|Default IP TTL|Path MTU Aging Timeout|Path MTU Plateau Table|Interface MTU|All Subnets Local|Broadcast Address|Perform Mask Discovery|" +
            "Mask Supplier|Perform Router Discovery|Router Solicitation Address|Static Route|Trailer Encapsulation|ARP Cache Timeout|Ethernet Encapsulation|TCP Default TTL|TCP Keepalive Interval|TCP Keepalive Garbage|" +
            "NIS Domain|NIS Servers|NTP Servers|Vendor-Specific Information|NetBIOS Name Servers|NetBIOS Datagram Distribution Servers|NetBIOS Node Type|NetBIOS Scope|X Window Font Servers|X Window Display Managers|" +
            "Requested IP Address|IP Address Lease Time|Option Overload|DHCP Message Type|DHCP Server Identifier|Parameter Request List|DHCP Message|Maximum DHCP Message Size|Renewal Time (T1)|Rebinding Time (T2)|" +
            "Vendor Class Identifier|Client Identifier|NetWare/IP Domain|NetWare/IP Information|NIS+ Domain|NIS+ Servers|TFTP Server Name|Boot File Name|Mobile IP Home Agents|SMTP Servers|" +
            "POP3 Servers|NNTP Servers|WWW Servers|Finger Servers|IRC Servers|StreetTalk Servers|StreetTalk Directory Assistance Servers|User Class|SLP Directory Agent|SLP Service Scope|" +
            "Rapid Commit|Client FQDN|Relay Agent Information|iSNS||NDS Servers|NDS Tree Name|NDS Context|BCMCS Controller Domain Names|BCMCS Controller IPv4 Addresses|" +
            "Authentication|Client Last Transaction Time|Associated IP Addresses|Client System Architecture|Client Network Device Interface|LDAP||Client Machine Identifier|User Authentication|Civic Location|" +
            "POSIX Time Zone|Time Zone Database Name").Split('|');
        private static readonly Dictionary<int, string> Extended = new Dictionary<int, string> {
            {108,"IPv6-Only Preferred"}, {109,"Softwire Source Address"}, {112,"NetInfo Parent Server Address"},
            {113,"NetInfo Parent Server Tag"}, {114,"Captive Portal"}, {116,"Auto-Configure"}, {117,"Name Service Search"},
            {118,"Subnet Selection"}, {119,"Domain Search"}, {120,"SIP Servers"}, {121,"Classless Static Route"},
            {122,"CableLabs Client Configuration"}, {123,"Geographic Location"}, {124,"Vendor-Identifying Vendor Class"},
            {125,"Vendor-Identifying Vendor-Specific Information"}, {136,"PANA Agent"}, {137,"LoST Server Domain Name"},
            {138,"CAPWAP Access Controller Addresses"}, {139,"MoS IPv4 Addresses"}, {140,"MoS Domain Names"},
            {141,"SIP UA Configuration Service Domains"}, {142,"ANDSF IPv4 Addresses"}, {143,"Secure Zero Touch Provisioning Redirect"},
            {144,"Geospatial Location with Uncertainty"}, {145,"Force Renew Nonce Capable"}, {146,"RDNSS Selection"},
            {147,"DOTS Agent Domain Name"}, {148,"DOTS Agent IPv4 Addresses"}, {150,"TFTP Server Addresses"},
            {151,"Leasequery Status Code"}, {152,"Leasequery Base Time"}, {153,"Start Time of State"},
            {154,"Query Start Time"}, {155,"Query End Time"}, {156,"DHCP State"}, {157,"Leasequery Data Source"},
            {158,"PCP Servers"}, {159,"Port Parameters"}, {161,"Manufacturer Usage Description URL"}, {162,"Encrypted DNS Servers"},
            {175,"Etherboot (vendor-specific)"}, {176,"IP Telephone (vendor-specific)"}, {177,"Etherboot / PacketCable (vendor-specific)"},
            {208,"PXELINUX Magic"}, {209,"Configuration File"}, {210,"Path Prefix"}, {211,"Reboot Time"},
            {212,"6rd"}, {213,"Access Network Domain Name"}, {220,"Subnet Allocation"}, {221,"Virtual Subnet Selection"},
            {249,"Microsoft Classless Static Route"}, {252,"Web Proxy Auto-Discovery"}, {255,"End"}
        };
        private static readonly HashSet<int> Addresses = new HashSet<int> {
            1,3,4,5,6,7,8,9,10,11,16,28,32,41,42,44,45,48,49,50,54,65,68,69,70,71,72,73,74,75,76,85,89,92,112,118,138,142,148,150
        };
        private static readonly HashSet<int> Text = new HashSet<int> {
            12,14,15,17,18,40,47,56,60,62,64,66,67,86,87,95,100,101,113,114,161,209,210,252
        };

        private static string Name(int code) {
            if (code < Standard.Length && Standard[code].Length != 0) return Standard[code];
            if (Extended.TryGetValue(code, out var name)) return name;
            if (code >= 224 && code <= 254) return "Private Use";
            if (code >= 128 && code <= 135) return "Vendor-Specific";
            return "Unknown Option";
        }

        internal static bool TryRoute(byte[] data, ref int i, out int prefix, out uint destination, out uint gateway) {
            prefix = data[i++];
            destination = gateway = 0;
            int octets = (prefix + 7) / 8;
            if (prefix > 32 || i + octets + 4 > data.Length) return false;
            for (int octet = 0; octet < octets; octet++) destination |= (uint)data[i++] << (24 - 8 * octet);
            if (prefix > 0) destination &= uint.MaxValue << (32 - prefix);
            gateway = Wire.U32(data, i);
            i += 4;
            return true;
        }

        private static string DomainSearch(byte[] data) {
            var names = new List<string>();
            for (int next = 0; next < data.Length;) {
                var labels = new List<string>();
                int position = next, limit = next, wireLength = 1;
                bool followed = false;
                while (true) {
                    if (position >= data.Length) return null;
                    int length = data[position++];
                    if (length == 0) {
                        if (!followed) next = position;
                        break;
                    }
                    if ((length & 192) == 192) {
                        if (position >= data.Length) return null;
                        int pointer = ((length & 63) << 8) | data[position++];
                        if (pointer >= limit) return null;
                        if (!followed) next = position;
                        limit = position = pointer;
                        followed = true;
                    } else {
                        wireLength += length + 1;
                        if (length > 63 || wireLength > 255 || position + length > data.Length) return null;
                        labels.Add(DecodeText(Wire.Slice(data, position, length)));
                        position += length;
                    }
                }
                names.Add(labels.Count == 0 ? "." : string.Join(".", labels));
            }
            return string.Join(", ", names);
        }

        private static string DecodeText(byte[] data) {
            return string.Concat(Encoding.UTF8.GetString(data).TrimEnd('\0').Select(c =>
                char.IsControl(c) || char.GetUnicodeCategory(c) == System.Globalization.UnicodeCategory.Format
                    ? "\\u" + ((int)c).ToString("X4") : c.ToString()));
        }

        private static string Value(int code, byte[] data) {
            if (Text.Contains(code)) return DecodeText(data);
            if (Addresses.Contains(code) && data.Length > 0 && data.Length % 4 == 0)
                return string.Join(", ", Enumerable.Range(0, data.Length / 4).Select(i => Wire.Address(Wire.U32(data, i * 4))));
            if (code == 53 && data.Length == 1) return Message.TypeName(data[0]);
            if (code == 55) return string.Join(", ", data.Select(value => Name(value) + " (" + value + ")"));
            if (code == 61 && data.Length == 7 && data[0] == 1) return "Ethernet " + Wire.Hex(Wire.Slice(data, 1, 6));
            if (code == 52 && data.Length == 1 && data[0] >= 1 && data[0] <= 3)
                return new[] { "", "Boot file", "Server name", "Boot file and server name" }[data[0]];
            if ((code == 13 || code == 26 || code == 57) && data.Length == 2) return Wire.U16(data, 0).ToString();
            if ((code == 2 || code == 24 || code == 35 || code == 38 || code == 51 || code == 58 || code == 59 || code == 108 || code == 211) && data.Length == 4) {
                uint seconds = Wire.U32(data, 0);
                if (seconds == uint.MaxValue && code == 51) return "Infinite";
                return (code == 2 ? ((int)seconds).ToString() : seconds.ToString()) + " s";
            }
            if (code == 119) return DomainSearch(data);
            if (code == 121 || code == 249) {
                var routes = new List<string>();
                for (int i = 0; i < data.Length;) {
                    if (!TryRoute(data, ref i, out var prefix, out var destination, out var gateway)) return null;
                    routes.Add(Wire.Address(destination) + "/" + prefix + " via " + Wire.Address(gateway));
                }
                return string.Join(", ", routes);
            }
            return data.Length == 0 ? "Present" : null;
        }

        internal static DhcpOption Describe(int code, byte[] data) {
            string hex = Wire.Hex(data);
            return new DhcpOption { Code = code, Name = Name(code), Value = Value(code, data) ?? hex, Hex = hex };
        }
    }

    public sealed class Client : IDisposable {
        private enum Phase { Discovering, Requesting, Bound, Renewing, Rebinding }
        private readonly DhcpLink link;
        private readonly Func<double> seconds;
        private readonly byte[] mac = new byte[6];
        private readonly byte[] ethernetMac;
        private readonly byte[] clientId = new byte[7];
        private readonly double quiet;
        private readonly Queue<DhcpEvent> events = new Queue<DhcpEvent>();
        private readonly Dictionary<uint, Phase> transactions = new Dictionary<uint, Phase>();
        private readonly Queue<uint> recentIds = new Queue<uint>();
        private Phase phase = Phase.Discovering;
        private uint xid, offerAddress, offerServer, address, server, relay, nextHop;
        private byte[] serverMac;
        private double nextSend, deadline, started, discoverSeconds, requestedAt, renewAt, rebindAt, expireAt, probeUntil;
        private int tries;
        private bool startedRequest, closed, received;

        public Client(DhcpLink link, double quiet) : this(link, quiet, Stopwatch.StartNew()) { }
        private Client(DhcpLink link, double quiet, Stopwatch clock) : this(link, quiet, () => clock.Elapsed.TotalSeconds) { }

        public Client(DhcpLink link, double quiet, Func<double> seconds) {
            this.link = link;
            this.seconds = seconds;
            this.quiet = quiet;
            RandomNumberGenerator.Fill(mac);
            mac[0] = (byte)((mac[0] & 0xfc) | 2);
            ethernetMac = link.EthernetMac ?? mac;
            mac.CopyTo(clientId, 1);
            clientId[0] = 1;
            link.Register(mac);
        }

        private uint NewTransactionId() {
            var id = new byte[4];
            uint candidate;
            do {
                RandomNumberGenerator.Fill(id);
                candidate = Wire.U32(id, 0);
            } while (candidate == 0 || transactions.ContainsKey(candidate));
            return candidate;
        }

        private void Begin(Phase state, double now) {
            xid = NewTransactionId();
            if (recentIds.Count == 16) transactions.Remove(recentIds.Dequeue());
            recentIds.Enqueue(xid);
            transactions.Add(xid, state);
            tries = 0;
            phase = state;
            started = nextSend = now;
        }

        private void Send(int type, double now) {
            bool choosing = type == 3 && phase == Phase.Requesting;
            bool broadcast = type == 1 || type == 4 || choosing || phase == Phase.Rebinding && type == 3;
            var packet = new Message {
                Id = xid, Type = type, Source = link.SourceAddress != 0 ? link.SourceAddress : type == 7 || type == 3 && !choosing ? address : 0,
                Destination = broadcast ? Wire.All : server, Address = choosing ? offerAddress : 0,
                ClientAddress = type == 7 || type == 3 && !choosing ? address : 0,
                Server = choosing ? offerServer : type == 4 || type == 7 ? server : 0
            };
            packet.Options.Add(53, new[] { (byte)type });
            packet.Options.Add(61, clientId);
            if (choosing || type == 4) packet.AddAddress(50, choosing ? offerAddress : address);
            if (packet.Server != 0) packet.AddAddress(54, packet.Server);
            if (type == 1 || type == 3) {
                packet.Options.Add(57, new byte[] { 2, 64 });
                packet.Options.Add(55, new byte[] { 1, 3, 6, 12, 15, 26, 28, 42, 51, 58, 59, 119, 121, 114, 252 });
            }
            double elapsed = type == 4 || type == 7 ? 0 : choosing ? discoverSeconds : Math.Max(0, now - started);
            if (type == 1) discoverSeconds = elapsed;
            var payload = packet.Encode(mac, broadcast && packet.ClientAddress == 0, elapsed);
            var frame = Wire.Datagram(ethernetMac, broadcast ? Wire.Broadcast : serverMac, packet.Source, packet.Destination, payload);
            link.Send(frame);
            events.Enqueue(packet.Describe(mac, "Sent", type == 7 ? "Release" : type == 4 ? "Address conflict" : phase.ToString(),
                link.HasEthernetHeader ? frame : null));
            if (type == 3) requestedAt = now;
            tries++;
        }

        private void Note(string message, string detail) {
            events.Enqueue(new DhcpEvent { Direction = "Status", Message = message, Detail = detail,
                ClientMac = Wire.Hex(mac), Phase = phase.ToString(), Address = address == 0 ? null : Wire.Address(address) });
        }

        private uint NextHop(Message packet) {
            if (packet.Source == server) return server;
            if (packet.Options.TryGetValue(121, out var routes)) {
                int best = -1;
                uint hop = 0;
                for (int i = 0; i < routes.Length && OptionNames.TryRoute(routes, ref i, out var prefix, out var network, out var router);) {
                    uint mask = prefix == 0 ? 0 : uint.MaxValue << (32 - prefix);
                    if (prefix <= best || (server & mask) != network) continue;
                    best = prefix;
                    hop = router == 0 ? server : router;
                }
                if (hop != 0) return hop;
            }
            uint subnet = packet.Integer(1);
            if (subnet != 0 && (server & subnet) == (address & subnet)) return server;
            if (packet.Options.TryGetValue(3, out var routers) && routers.Length >= 4) {
                uint router = Wire.U32(routers, 0);
                if (Wire.IsUnicast(router)) return router;
            }
            return relay;
        }

        private void Bind(Message packet, DhcpEvent record, double now) {
            bool newLease = address == 0;
            if (newLease) address = packet.Address;
            server = packet.Server;
            relay = packet.Source;
            serverMac = packet.SourceMac;
            nextHop = NextHop(packet);
            uint duration = packet.Integer(51);
            if (duration == uint.MaxValue) {
                renewAt = rebindAt = expireAt = double.PositiveInfinity;
            } else {
                double renewal = packet.Integer(58), rebinding = packet.Integer(59);
                if (rebinding <= 0 || rebinding >= duration) rebinding = duration * 0.875;
                if (renewal <= 0 || renewal >= rebinding) {
                    renewal = duration * 0.5;
                    if (renewal >= rebinding) renewal = rebinding * 0.5;
                }
                renewAt = requestedAt + renewal;
                rebindAt = requestedAt + rebinding;
                expireAt = requestedAt + duration;
                record.RenewAt = record.Time.AddSeconds(renewAt - now);
                record.RebindAt = record.Time.AddSeconds(rebindAt - now);
                record.ExpiresAt = record.Time.AddSeconds(expireAt - now);
            }
            phase = Phase.Bound;
            if (newLease && link.SourceAddress == 0) {
                probeUntil = now + 1;
                link.Send(Wire.Arp(ethernetMac, null, 0, address));
            }
            if (link.SourceAddress == 0 && nextHop != relay && Wire.IsUnicast(nextHop)) link.Send(Wire.Arp(ethernetMac, null, 0, nextHop));
        }

        private void Reply(Message packet, double now, byte[] ethernetFrame) {
            if (packet.Type == 9 && address != 0 && packet.Source == server && packet.Destination == address) {
                var force = packet.Describe(mac, "Received", phase.ToString(), ethernetFrame);
                force.Detail = "Server-initiated renewal requires authentication.";
                events.Enqueue(force);
                received = true;
                deadline = now + quiet;
                return;
            }
            if (!transactions.TryGetValue(packet.Id, out var sentPhase)) return;
            bool active = packet.Id == xid;
            var record = packet.Describe(mac, "Received", (active ? phase : sentPhase).ToString(), ethernetFrame);
            bool expectedServer = tries > 0 && Wire.IsUnicast(packet.Server) && (phase == Phase.Requesting ? packet.Server == offerServer :
                phase == Phase.Renewing ? packet.Server == server : phase == Phase.Rebinding);
            received = true;
            deadline = now + quiet;
            events.Enqueue(record);
            if (!active) return;
            if (packet.Type == 2 && phase == Phase.Discovering && Wire.IsUnicast(packet.Address) && Wire.IsUnicast(packet.Server)) {
                if (link.IsHostAddress(packet.Address)) {
                    record.Detail = "The offered address is already configured on this host.";
                    return;
                }
                offerAddress = packet.Address;
                offerServer = packet.Server;
                phase = Phase.Requesting;
                tries = 0;
                nextSend = now;
            } else if (packet.Type == 5 && expectedServer && (phase == Phase.Requesting ? packet.Address == offerAddress :
                packet.Address == 0 || packet.Address == address)) {
                if (packet.Integer(51) == 0) record.Detail = "The ACK did not supply a valid lease time.";
                else Bind(packet, record, now);
            } else if (packet.Type == 6 && expectedServer) {
                address = 0;
                Begin(Phase.Discovering, now + 1);
            }
        }

        private void Arp(byte[] frame, double now) {
            if (address == 0 || now >= expireAt || frame.Length < 42 || Wire.U16(frame, 14) != 1 || Wire.U16(frame, 16) != 0x800 ||
                frame[18] != 6 || frame[19] != 4 || !Wire.Matches(frame, 6, Wire.Slice(frame, 22, 6)) ||
                Wire.Matches(frame, 22, ethernetMac)) return;
            int operation = Wire.U16(frame, 20);
            if (operation != 1 && operation != 2) return;
            uint sender = Wire.U32(frame, 28), target = Wire.U32(frame, 38);
            if (sender == address || sender == 0 && target == address && now < probeUntil) {
                Note("Address conflict", "Another client is using or probing the leased address.");
                Send(4, now);
                address = 0;
                Begin(Phase.Discovering, now + 10);
                return;
            }
            var senderMac = Wire.Slice(frame, 22, 6);
            if (sender == nextHop && operation == 2 && Wire.Matches(frame, 32, ethernetMac)) serverMac = senderMac;
            if (now >= probeUntil && target == address && operation == 1 && (sender == server || sender == relay || sender == nextHop))
                link.Send(Wire.Arp(ethernetMac, senderMac, address, sender, true));
        }

        public bool Finished { get; private set; }
        public DhcpEvent NextEvent() { return events.Count == 0 ? null : events.Dequeue(); }

        public void Update() {
            double now = seconds();
            if (closed || Finished) return;
            if (!startedRequest) {
                startedRequest = true;
                Begin(Phase.Discovering, now);
                deadline = now + quiet;
            }
            for (int i = 0; i < 128; i++) {
                var frame = link.Receive();
                if (frame == null) break;
                if (frame.Length < 14) continue;
                if (Wire.U16(frame, 12) == 0x806) Arp(frame, now);
                else {
                    var packet = Message.Reply(frame, mac);
                    if (packet != null) Reply(packet, now, link.HasEthernetHeader ? frame : null);
                }
            }
            if (quiet > 0 && now >= deadline) {
                if (!received) Note("No DHCP response", "The response window expired. Check that the selected adapter is on the network served by DHCP, then retry.");
                else if (phase == Phase.Requesting) Note("No DHCPACK", "The selected server did not confirm the lease. Check the DHCP server logs or retry with a longer -QuietSeconds window.");
                Finished = true;
                return;
            }
            if (address != 0 && now >= expireAt) {
                Note("Lease expired", quiet == 0 ? "Starting discovery again." : null);
                address = 0;
                if (quiet == 0) Begin(Phase.Discovering, now);
            } else if (quiet == 0 && address != 0 && phase != Phase.Rebinding && now >= rebindAt) {
                if (phase == Phase.Bound) Begin(Phase.Rebinding, now);
                else { phase = Phase.Rebinding; nextSend = now; }
            } else if (quiet == 0 && phase == Phase.Bound && now >= renewAt) {
                Begin(Phase.Renewing, now);
            }
            if (phase == Phase.Bound || now < nextSend) return;
            if (phase == Phase.Requesting && tries == 4) Begin(Phase.Discovering, now);
            Send(phase == Phase.Discovering ? 1 : 3, now);
            if (phase == Phase.Renewing || phase == Phase.Rebinding) {
                double boundary = phase == Phase.Renewing ? rebindAt : expireAt;
                nextSend = now + Math.Max(1, (boundary - now) / 2);
            } else {
                nextSend = now + Math.Min(64, 4 * Math.Pow(2, Math.Min(tries - 1, 4))) + mac[5] / 255.0 - 0.5;
            }
        }

        public void Dispose() {
            if (closed) return;
            closed = true;
            try {
                double now = seconds();
                if (address != 0 && now < expireAt && !link.IsHostAddress(address)) {
                    xid = NewTransactionId();
                    Send(7, now);
                }
            } catch (DhcpTransportException ex) when (link is LinuxPacketLink && ex.InnerException is Win32Exception native &&
                LinuxPacketLink.IsTemporaryNetworkError(native.NativeErrorCode)) {
                // The client cannot deliver a best-effort release while the interface is down.
            } finally { link.Dispose(); }
        }
    }
}
'@

foreach ($file in 'DiscoveryAddresses.cs','DiscoveryTopology.cs','DiscoveryServices.cs') {
    $script:DhcpClientSource += "`n" + [IO.File]::ReadAllText((Join-Path $script:NetworkToolsRoot "src/$file"))
}

function Initialize-DhcpClient {
    $hash = [Security.Cryptography.SHA256]::Create()
    try { $digest = [BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($script:DhcpClientSource))).Replace('-', '') }
    finally { $hash.Dispose() }
    $namespace = 'NetworkTools.Dhcp.N' + $digest.Substring(0, 16)
    $typeName = "$namespace.Client"
    if (!($typeName -as [type])) {
        [Threading.Monitor]::Enter([string]::Intern($typeName))
        try {
            if (!($typeName -as [type])) { Import-NetworkToolsCompiledType -Engine dhcp -TypeName $typeName -TypeDefinition ($script:DhcpClientSource.Replace('__NAMESPACE__', $namespace)) }
        } finally { [Threading.Monitor]::Exit([string]::Intern($typeName)) }
    }
    $namespace
}

function Get-DhcpAdapters {
    param ([switch]$IncludeDown,
        [Net.NetworkInformation.NetworkInterface[]]$NetworkInterfaces = [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces())

    $NetworkInterfaces.Where({
        ($IncludeDown -or (Test-NetworkAdapterUp $_)) -and $_.NetworkInterfaceType -notin 'Loopback','Tunnel' -and
        $_.GetPhysicalAddress().GetAddressBytes().Length -eq 6
    })
}

function Select-DhcpAutomaticAdapter {
    param ([object[]]$Adapters)

    if ($Adapters.Count -eq 1) { return $Adapters[0] }
    $withGateway = @($Adapters.Where({
        $_.GetIPProperties().GatewayAddresses.Where({ $_.Address.AddressFamily -eq 'InterNetwork' -and $_.Address -ne [ipaddress]::Any }).Count -gt 0
    }))
    if ($withGateway.Count -eq 1) { return $withGateway[0] }
}

function Get-DhcpAdapter {
    param ([string]$InterfaceName, [switch]$ForDiscoverySender, [object[]]$AdapterList)

    $adapters = @(if ($PSBoundParameters.ContainsKey('AdapterList')) { $AdapterList }
        elseif ($ForDiscoverySender) { Get-DiscoverySenderAdapters } else { Get-DhcpAdapters })
    if ($InterfaceName) {
        $adapters = @($adapters.Where({ $_.Name -eq $InterfaceName -or $_.Id -eq $InterfaceName }))
        if ($adapters.Count -eq 1) { return $adapters[0] }
        throw "No active Ethernet adapter matched '$InterfaceName'. Connect or enable it, or choose an active adapter."
    }
    if (!$adapters.Count) { throw 'No active Ethernet adapter is available. Connect or enable an adapter, then retry.' }
    $automatic = Select-DhcpAutomaticAdapter $adapters
    if ($automatic) { return $automatic }
    if ($ForDiscoverySender) { throw 'Choose the adapter connected to the network you want to advertise on.' }
    throw "Automatic selection found multiple eligible adapters ($($adapters.Name -join ', ')). Choose an adapter in the web UI or pass its name with -InterfaceName."
}

function Test-DhcpPacketPrivileges {
    if ($IsWindows) {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try {
            return [Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        } finally { $identity.Dispose() }
    }
    if ($IsLinux) {
        try { $status = [IO.File]::ReadAllText('/proc/self/status') }
        catch [IO.IOException], [UnauthorizedAccessException] { return $false }
        if ($status -match '(?m)^CapEff:[ \t]+([0-9a-f]+)') {
            return ([Convert]::ToUInt64($Matches[1], 16) -band 0x2000) -ne 0
        }
    }
    return $false
}

function Get-DhcpXdpAccess {
    param ([string]$Namespace = (Initialize-DhcpClient), [bool]$Elevated, [switch]$PendingRestart)

    $access = @{ installed = $false; available = $false; canInstall = $false; reason = '' }
    if (!$IsWindows) {
        $access.reason = 'XDP for Windows is available on Windows.'
        return $access
    }
    if ($PendingRestart) {
        $access.reason = 'Restart Windows to complete XDP setup.'
        return $access
    }
    try { $driver = Get-NetworkToolsXdpStatus $Namespace }
    catch {
        $access.reason = 'Windows did not allow Network Tools to check the XDP installation.'
        return $access
    }
    $access.installed = $driver.installed
    $access.canInstall = !$driver.installed -and $driver.canInstall
    if (!$driver.usable) {
        $access.reason = $driver.reason
        return $access
    }
    if (!$Elevated) {
        $access.reason = 'Open PowerShell as administrator to capture DHCP replies with Packet Monitor.'
        return $access
    }
    $capture = "$Namespace.PktmonDiscoveryLink" -as [type]
    if (!$capture::IsAvailable) {
        $access.reason = 'Packet Monitor streaming is unavailable on this Windows build.'
        return $access
    }
    $access.available = $true
    $access
}

function Get-DhcpXdpInterfaceIndex {
    param ($Adapter)

    $properties = $Adapter.GetIPProperties()
    $index = $null
    try { $index = $properties.GetIPv4Properties().Index }
    catch { if ($_.Exception.GetBaseException() -isnot [Net.NetworkInformation.NetworkInformationException]) { throw } }
    if (!$index) {
        try { $index = $properties.GetIPv6Properties().Index }
        catch { if ($_.Exception.GetBaseException() -isnot [Net.NetworkInformation.NetworkInformationException]) { throw } }
    }
    if (!$index) { throw "Windows did not report an interface index for '$($Adapter.Name)'." }
    $index
}

function New-DhcpXdpLink {
    param ($Adapter, [string]$Namespace)

    $index = Get-DhcpXdpInterfaceIndex $Adapter
    $wireless = $Adapter.NetworkInterfaceType -eq 'Wireless80211'
    [Net.IPAddress[]]$addresses = @(
        if (!$wireless) {
            $Adapter.GetIPProperties().UnicastAddresses.Address | Where-Object { $_ -and
                ![Net.IPAddress]::IsLoopback($_) -and $_ -ne [Net.IPAddress]::Any -and $_ -ne [Net.IPAddress]::IPv6Any }
        }
    )
    $type = "$Namespace.WindowsXdpDhcpLink" -as [type]
    $link = $type::Open($index, $Adapter.Id, $Adapter.Description, $Adapter.GetPhysicalAddress().GetAddressBytes(), $wireless, $addresses)
    try {
        if ($link.PromiscuousCaptureWarning) {
            Write-Warning "$($link.PromiscuousCaptureWarning) Packet Monitor may miss replies addressed to the temporary MAC."
        }
        $link
    } catch {
        $link.Dispose()
        throw
    }
}

function New-DhcpNpcapLink {
    param ($Adapter, [string]$Namespace)

    $type = "$Namespace.PcapLink" -as [type]
    [byte[]]$ethernetMac = if ($Adapter.NetworkInterfaceType -eq 'Wireless80211') {
        $Adapter.GetPhysicalAddress().GetAddressBytes()
    }
    $type::new(('\Device\NPF_' + $Adapter.Id), $Adapter.Name, $ethernetMac)
}

function Format-DhcpEvent {
    param ($Event)

    $text = [Text.StringBuilder]::new()
    [void]$text.Append($Event.Time.ToLocalTime().ToString('HH:mm:ss.fff')).Append('  ').Append($Event.Direction).Append('  ').Append($Event.Message)
    if ($Event.TransactionId) {
        [void]$text.Append("  $($Event.Source) -> $($Event.Destination)  XID $($Event.TransactionId)  DHCP MAC $($Event.ClientMac)")
    }
    if ($Event.EthernetSourceMac) {
        [void]$text.AppendLine().Append("  Ethernet $($Event.EthernetSourceMac) -> $($Event.EthernetDestinationMac)")
    }
    if ($Event.Address -and $Event.Address -ne '0.0.0.0') { [void]$text.Append("  Address $($Event.Address)") }
    if ($Event.Detail) { [void]$text.AppendLine().Append('  ').Append($Event.Detail) }
    foreach ($option in $Event.Options) {
        [void]$text.AppendLine().Append(('  {0,3}  {1,-30} {2}' -f $option.Code, $option.Name, $option.Value))
    }
    $text.ToString()
}

function New-DhcpClientSocketLink {
    param ($Adapter, [string]$Namespace)

    if ($IsWindows) {
        $local = $Adapter.GetIPProperties().UnicastAddresses.Where({
            $_.Address.AddressFamily -eq 'InterNetwork' -and $_.Address -ne [ipaddress]::Any
        }) | Sort-Object { $_.PrefixOrigin -ne 'Dhcp' } | Select-Object -First 1
        if (!$local) {
            throw "Windows sockets require an IPv4 address on '$($Adapter.Name)'. Select an adapter with IPv4 configured, or use -UseXdp or -UseNpcap if available."
        }
        $linkType = "$Namespace.WindowsSocketLink" -as [type]
        return $linkType::new($local.Address)
    }
    $linkType = "$Namespace.LinuxPacketLink" -as [type]
    $linkType::new($Adapter.Name)
}

function Invoke-DhcpClientSession {
    param ([string]$InterfaceName, [double]$QuietSeconds, [switch]$UseEthernet, [switch]$UseXdp, [switch]$UseNpcap,
        [switch]$AsObject, [switch]$XdpPendingRestart, [Threading.CancellationToken]$StopToken)

    if ($StopToken.IsCancellationRequested) { return }
    if (@($UseEthernet, $UseXdp, $UseNpcap).Where({ $_ }).Count -gt 1) { throw 'Choose one DHCP Ethernet transport.' }
    if ($UseNpcap -and !$IsWindows) { throw 'Npcap is available on Windows. Clear the Npcap checkbox or omit -UseNpcap to use the Linux packet socket.' }
    $ethernet = $UseEthernet -or $UseXdp
    if ($ethernet -and !$IsWindows) { throw 'Omit -UseEthernet and -UseXdp to use the Linux packet socket.' }
    $elevated = !$UseNpcap -and (Test-DhcpPacketPrivileges)
    if (!$UseNpcap -and !$ethernet -and !$elevated) {
        if ($IsWindows) { throw 'The DHCP reply socket requires administrator access. Open PowerShell as administrator and run Invoke-DhcpClient again.' }
        throw 'The DHCP packet socket requires CAP_NET_RAW. Run PowerShell as root or with CAP_NET_RAW, then run Invoke-DhcpClient again.'
    }
    $adapter = Get-DhcpAdapter $InterfaceName
    $namespace = Initialize-DhcpClient
    $clientType = "$namespace.Client" -as [type]
    if ($StopToken.IsCancellationRequested) { return }
    $client = $null
    $link = $null
    $transportError = "$namespace.DhcpTransportException" -as [type]
    $sessionFailure = $null
    try {
        if ($ethernet) {
            $xdp = Get-DhcpXdpAccess $namespace $elevated -PendingRestart:$XdpPendingRestart
            $reason = $xdp.reason
            if ($xdp.available) {
                try { $link = New-DhcpXdpLink $adapter $namespace }
                catch { $reason = "Could not open XDP and Packet Monitor on '$($adapter.Name)'. $($_.Exception.GetBaseException().Message)" }
            }
            if (!$link -and $StopToken.IsCancellationRequested) { return }
            if (!$link) {
                if ($xdp.canInstall) { $reason += ' Run Install-NetworkToolsXdp to use the bundled Microsoft runtime.' }
                throw "$reason Use Windows sockets on an adapter with IPv4 configured, or explicitly select -UseNpcap if your use complies with the Npcap terms."
            }
        } elseif ($UseNpcap) {
            $link = New-DhcpNpcapLink $adapter $namespace
        } else {
            $link = New-DhcpClientSocketLink $adapter $namespace
        }
        $client = $clientType::new($link, $QuietSeconds)
        while (!$client.Finished -and !$StopToken.IsCancellationRequested) {
            try { $client.Update() }
            catch {
                $failure = $_.Exception.GetBaseException()
                if (!$IsLinux -or $failure -isnot [ComponentModel.Win32Exception] -or
                    !(($link.GetType())::IsTemporaryNetworkError($failure.NativeErrorCode))) { throw }
            }
            while ($event = $client.NextEvent()) {
                if ($AsObject) { $event } else { Format-DhcpEvent $event }
            }
            if (!$client.Finished) { Start-Sleep -Milliseconds 40 }
        }
        $client.Dispose()
        while ($event = $client.NextEvent()) {
            if ($AsObject) { $event } else { Format-DhcpEvent $event }
        }
    } catch {
        $sessionFailure = $_
    } finally {
        try {
            if ($client) { $client.Dispose() } elseif ($link) { $link.Dispose() }
        } catch {
            if (!$sessionFailure) { $sessionFailure = $_ }
            else { Write-Verbose "DHCP cleanup failed. $($_.Exception.GetBaseException().Message)" }
        }
    }
    if ($sessionFailure) {
        for ($cause = $sessionFailure.Exception; $cause; $cause = $cause.InnerException) {
            if ($transportError.IsInstanceOfType($cause)) { throw $cause }
        }
        throw $sessionFailure
    }
}

function Invoke-DhcpClient {
    <#
    .SYNOPSIS
    Watches a DHCPv4 exchange without applying the lease to the operating system.
    .DESCRIPTION
    Broadcasts DHCPDISCOVER, requests the first valid offer, and displays DHCP packets and their options.
    The test client uses a temporary MAC and releases its lease on exit, including Ctrl+C.
    The Windows socket mode requires administrator privileges and uses the adapter's configured source IP.
    Linux uses the kernel's Ethernet packet socket and requires CAP_NET_RAW.
    .PARAMETER InterfaceName
    Local adapter name or ID. Defaults to the sole active Ethernet adapter or the sole one with an IPv4 gateway.
    .PARAMETER QuietSeconds
    Seconds to wait after the last matching server response. With no responses, waits this long from the start. Defaults to 15.
    .PARAMETER UseEthernet
    Use XDP transmission with passive Packet Monitor capture on Windows. Equivalent to -UseXdp.
    .PARAMETER UseXdp
    On Windows, send Ethernet frames with Microsoft XDP and receive replies passively with Packet Monitor.
    Run from an administrator PowerShell session. The adapter can be used before it has an IPv4 address.
    .PARAMETER UseNpcap
    Explicitly use Npcap for DHCP Ethernet on Windows. On Wi-Fi, the Ethernet header uses the adapter's MAC.
    Npcap may require a license. Check the terms for your use at https://npcap.com/oem/.
    .PARAMETER AsObject
    Emits one object per DHCP packet or status event, with structured options and their original bytes in hex.
    .EXAMPLE
    Invoke-DhcpClient -InterfaceName 'Ethernet' -QuietSeconds 30
    #>
    [CmdletBinding()]
    param (
        [string]$InterfaceName,
        [ValidateRange(0.1, 3600.0)][double]$QuietSeconds = 15,
        [switch]$UseEthernet,
        [switch]$UseXdp,
        [switch]$UseNpcap,
        [switch]$AsObject
    )

    Invoke-DhcpClientSession -InterfaceName $InterfaceName -QuietSeconds $QuietSeconds -UseEthernet:$UseEthernet -UseXdp:$UseXdp -UseNpcap:$UseNpcap -AsObject:$AsObject
}

function ConvertTo-DhcpIPv4 {
    param ([string]$Value, [string]$Field, [switch]$NetworkValue)

    $parsed = ConvertTo-NetworkInput $Value "-$Field" -IPv4Only
    $first = $parsed.GetAddressBytes()[0]
    if (!$NetworkValue -and ($first -in 0,127 -or $first -ge 224)) {
        throw "-$Field '$Value' requires a unicast IPv4 address."
    }
    $parsed
}

function Get-DhcpIPv4Number {
    param ([ipaddress]$Address)

    $bytes = $Address.GetAddressBytes()
    if ([BitConverter]::IsLittleEndian) { [array]::Reverse($bytes) }
    [BitConverter]::ToUInt32($bytes, 0)
}

function ConvertTo-DhcpOptionData {
    param ([string]$Encoding, [string]$Value, [string]$Field)

    [byte[]]$data = switch ($Encoding) {
        'text' {
            if ($Value -cnotmatch '^[ -~]+$') { throw "$Field requires printable ASCII text." }
            [Text.Encoding]::ASCII.GetBytes($Value)
        }
        'hex' {
            $hex = $Value -replace '[\s:-]', ''
            if ($hex -cnotmatch '^(?:[0-9a-fA-F]{2}){0,255}$') { throw "$Field requires complete hex bytes." }
            for ($i = 0; $i -lt $hex.Length; $i += 2) { [Convert]::ToByte($hex.Substring($i, 2), 16) }
        }
        'ipv4' {
            foreach ($part in ($Value -split '[\s,]+')) {
                (ConvertTo-DhcpIPv4 $part $Field -NetworkValue).GetAddressBytes()
            }
        }
        default {
            $width = @{ uint8 = 1; uint16 = 2; uint32 = 4 }[$Encoding]
            $number = 0u
            if ($Value -cnotmatch '^[0-9]+$' -or ![uint32]::TryParse($Value, [ref]$number) -or
                [uint64]$number -ge (1ul -shl (8 * $width))) {
                throw "$Field requires an unsigned $($width * 8)-bit decimal integer."
            }
            for ($offset = $width - 1; $offset -ge 0; $offset--) { [byte](($number -shr (8 * $offset)) -band 255) }
        }
    }
    if ($data.Length -gt 255) { throw "$Field exceeds the 255-byte limit for one option." }
    return ,($data ?? [byte[]]::new(0))
}

function New-DhcpServerEngine {
    param ($Adapter, [string]$Namespace, $Local, $IPv4Properties, $First, $Last, $Prefix, $LeaseSeconds,
        $Next, $Mtu, $Options, [ref]$Port, [ref]$Link)

    $serverType = "$Namespace.Server" -as [type]
    if ($IsWindows) {
        $linkType = "$Namespace.WindowsDhcpServerLink" -as [type]
        $Link.Value = $linkType::new($Local, $IPv4Properties.Index)
        return $serverType::new($Link.Value, $Local, $First, $Last, $Prefix, $LeaseSeconds, $Next, $Mtu, $Options)
    }
    $socket = [Net.Sockets.Socket]::new([Net.Sockets.AddressFamily]::InterNetwork, [Net.Sockets.SocketType]::Dgram,
        [Net.Sockets.ProtocolType]::Udp)
    $Port.Value = $socket
    # The raw link processes requests. This socket reserves the port and absorbs unicast datagrams.
    $socket.ReceiveBufferSize = 4096
    try { $socket.Bind([Net.IPEndPoint]::new($Local, 67)) }
    catch [Net.Sockets.SocketException] {
        $detail = $_.Exception.GetBaseException()
        $hint = if ($detail.SocketErrorCode -eq 'AccessDenied') {
            ' Run as root or grant CAP_NET_BIND_SERVICE as well as CAP_NET_RAW.'
        }
        throw "Could not bind UDP port 67 on $Local. $($detail.Message)$hint"
    }
    $mac = $Adapter.GetPhysicalAddress().GetAddressBytes()
    $linkType = "$Namespace.LinuxPacketLink" -as [type]
    $Link.Value = $linkType::new($Adapter.Name, $true)
    $serverType::new($Link.Value, $mac, $Local, $First, $Last, $Prefix, $LeaseSeconds, $Next, $Mtu, $Options)
}

function Invoke-DhcpServer {
    <#
    .SYNOPSIS
    Serves DHCPv4 leases and boot options on one local adapter.
    .DESCRIPTION
    Assigns addresses from a dedicated pool and returns network and boot settings.
    Select a local adapter with a static IPv4 address and an available UDP port 67.
    Windows uses built-in UDP sockets. Allow inbound UDP 67 for PowerShell on the selected adapter.
    Linux requires CAP_NET_RAW and permission to bind UDP port 67.
    Run this command on the provisioning link and press Ctrl+C to stop. Leases are held in memory for the run.
    .PARAMETER InterfaceName
    Local adapter name or ID. Each running server needs a different adapter.
    .PARAMETER ServerAddress
    IPv4 address already configured on the selected adapter. If the adapter has several addresses, specify one.
    .PARAMETER PoolStart
    First IPv4 address to assign. Use addresses dedicated to DHCP in the adapter's subnet.
    .PARAMETER PoolEnd
    Last IPv4 address to assign, inclusive.
    .PARAMETER LeaseSeconds
    Lease duration in seconds. Defaults to 600.
    .PARAMETER Router
    One or more on-subnet IPv4 gateways.
    .PARAMETER DnsServer
    IPv4 DNS server addresses, in preference order.
    .PARAMETER DomainName
    DNS domain name for clients.
    .PARAMETER NtpServer
    IPv4 NTP server addresses, in preference order.
    .PARAMETER NextServer
    IPv4 address of the boot server to place in the BOOTP siaddr field.
    .PARAMETER TftpServerName
    Name or IPv4 address string for DHCP option 66.
    .PARAMETER BootFileName
    Boot filename or URL for option 67. Names shorter than 128 bytes also populate the BOOTP file field.
    .PARAMETER CustomOptions
    One option per line in CODE ENCODING VALUE format. Use text, hex, ipv4, uint8, uint16, or uint32.
    .PARAMETER AsObject
    Emits structured DHCP packet and status events.
    .EXAMPLE
    Invoke-DhcpServer -InterfaceName Ethernet -PoolStart 192.0.2.100 -PoolEnd 192.0.2.120 -NextServer 192.0.2.1 -BootFileName bootx64.efi
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)][string]$InterfaceName,
        [Parameter(Mandatory)][string]$PoolStart,
        [Parameter(Mandatory)][string]$PoolEnd,
        [string]$ServerAddress,
        [ValidateRange(60, 2592000)][int]$LeaseSeconds = 600,
        [string[]]$Router,
        [string[]]$DnsServer,
        [string]$DomainName,
        [string[]]$NtpServer,
        [string]$NextServer,
        [string]$TftpServerName,
        [string]$BootFileName,
        [ValidateLength(0, 16384)][string]$CustomOptions,
        [switch]$AsObject,
        [Parameter(DontShow)][Threading.CancellationToken]$StopToken,
        [Parameter(DontShow)][switch]$LeaseSnapshot
    )

    if ($StopToken.IsCancellationRequested) { return }
    $adapters = @(Get-DhcpAdapters -IncludeDown | Where-Object { $_.Id -ceq $InterfaceName -or $_.Name -ceq $InterfaceName -or
        ($IsWindows -and ($_.Id -eq $InterfaceName -or $_.Name -eq $InterfaceName)) })
    if ($adapters.Count -ne 1) { throw "Select one local Ethernet adapter. '$InterfaceName' matched $($adapters.Count)." }
    $adapter = $adapters[0]
    $ipProperties = $adapter.GetIPProperties()
    $ipv4 = @($ipProperties.UnicastAddresses.Where({ $_.Address.AddressFamily -eq 'InterNetwork' }))
    $usable = $ipv4.Where({ (Get-NetworkAddressPrefixLength $_) -in 1..30 })
    if ($ServerAddress) {
        $chosen = ConvertTo-DhcpIPv4 $ServerAddress 'ServerAddress'
        $usable = $usable.Where({ $_.Address.Equals($chosen) })
    }
    if ($usable.Count -ne 1) {
        throw "Configure an IPv4 address with a /1 to /30 subnet on '$($adapter.Name)'. Use ServerAddress to select one when several are configured."
    }
    $local = ConvertTo-DhcpIPv4 $usable[0].Address.ToString() 'ServerAddress'
    $prefix = Get-NetworkAddressPrefixLength $usable[0]
    $mask = [uint32]::MaxValue -shl (32 - $prefix)
    $localNumber = Get-DhcpIPv4Number $local
    $network = $localNumber -band $mask
    $broadcast = $network -bor (-bnot $mask)
    if ($localNumber -in $network,$broadcast) { throw "ServerAddress $local must be a usable host address on '$($adapter.Name)'." }
    $first = ConvertTo-DhcpIPv4 $PoolStart 'PoolStart'
    $last = ConvertTo-DhcpIPv4 $PoolEnd 'PoolEnd'
    $firstNumber = Get-DhcpIPv4Number $first
    $lastNumber = Get-DhcpIPv4Number $last
    if ($firstNumber -le $network -or $lastNumber -ge $broadcast -or $lastNumber -lt $firstNumber) {
        throw "The pool must be in ascending order and within the usable IPv4 subnet on '$($adapter.Name)'."
    }
    if ($lastNumber - $firstNumber -ge 4096) { throw 'The DHCP pool can contain up to 4096 addresses.' }

    foreach ($ip in $ipv4) {
        $number = Get-DhcpIPv4Number $ip.Address
        if ($number -ge $firstNumber -and $number -le $lastNumber) {
            throw "The DHCP pool contains $($ip.Address), which is configured on '$($adapter.Name)'."
        }
    }
    foreach ($value in $Router) {
        $gateway = ConvertTo-DhcpIPv4 $value 'Router'
        $number = Get-DhcpIPv4Number $gateway
        if ($number -le $network -or $number -ge $broadcast -or ($number -ge $firstNumber -and $number -le $lastNumber)) {
            throw "Router $gateway must be in the adapter's IPv4 subnet and outside the DHCP pool."
        }
    }
    $next = if ($NextServer) { ConvertTo-DhcpIPv4 $NextServer 'NextServer' }
    $infrastructure = [ordered]@{
        'adapter gateway' = @($ipProperties.GatewayAddresses | ForEach-Object Address |
            Where-Object { $_.AddressFamily -eq 'InterNetwork' -and $_ -ne [ipaddress]::Any })
        DnsServer = @(foreach ($value in $DnsServer) { ConvertTo-DhcpIPv4 $value 'DnsServer' })
        NtpServer = @(foreach ($value in $NtpServer) { ConvertTo-DhcpIPv4 $value 'NtpServer' })
        NextServer = $next
        TftpServerName = $TftpServerName
    }

    $options = [Collections.Generic.Dictionary[byte, byte[]]]::new()
    if ($Router) { $options[3] = ConvertTo-DhcpOptionData ipv4 ($Router -join ',') 'Router' }
    if ($DnsServer) { $options[6] = ConvertTo-DhcpOptionData ipv4 ($DnsServer -join ',') 'DnsServer' }
    if ($DomainName) { $options[15] = ConvertTo-DhcpOptionData text $DomainName 'DomainName' }
    $options[28] = ConvertTo-DhcpOptionData uint32 ([string]$broadcast) 'Broadcast address'
    if ($NtpServer) { $options[42] = ConvertTo-DhcpOptionData ipv4 ($NtpServer -join ',') 'NtpServer' }
    if ($TftpServerName) { $options[66] = ConvertTo-DhcpOptionData text $TftpServerName 'TftpServerName' }
    if ($BootFileName) { $options[67] = ConvertTo-DhcpOptionData text $BootFileName 'BootFileName' }
    foreach ($line in ($CustomOptions -split '\r?\n')) {
        if (!$line.Trim()) { continue }
        if ($line -notmatch '^\s*([0-9]{1,3})\s+(text|hex|ipv4|uint8|uint16|uint32)(?:\s+(.*?))?\s*$') {
            throw "Use CODE ENCODING VALUE for custom DHCP options. Invalid line '$line'."
        }
        $code = [int]$Matches[1]
        if ($code -lt 1 -or $code -gt 254 -or $code -in 1,50,51,52,53,54,55,56,57,58,59,61,80,82,90 -or
            $options.ContainsKey([byte]$code)) {
            throw "DHCP option $code is reserved or already configured."
        }
        $optionName = "DHCP option $code"
        $data = ConvertTo-DhcpOptionData $Matches[2].ToLowerInvariant() $Matches[3] $optionName
        $options[[byte]$code] = $data
        if ($code -in 3,6,42,150 -and $data.Length % 4 -eq 0) {
            $infrastructure[$optionName] = @(for ($offset = 0; $offset -lt $data.Length; $offset += 4) {
                [ipaddress]::new([byte[]]$data[$offset..($offset + 3)])
            })
        } elseif ($code -eq 66) {
            $infrastructure[$optionName] = [Text.Encoding]::ASCII.GetString($data).TrimEnd([char]0)
        }
    }
    foreach ($field in $infrastructure.Keys) {
        foreach ($value in $infrastructure[$field]) {
            $ip = $value
            if ($value -is [string]) {
                $ip = $null
                if (![ipaddress]::TryParse($value, [ref]$ip) -or $ip.AddressFamily -ne 'InterNetwork' -or
                    $ip.ToString() -cne $value) { continue }
            }
            $number = Get-DhcpIPv4Number $ip
            if ($number -ge $firstNumber -and $number -le $lastNumber) {
                throw "The DHCP pool contains $ip, which is configured as $field."
            }
        }
    }
    $ipv4Properties = $ipProperties.GetIPv4Properties()
    $mtu = $ipv4Properties.Mtu
    if ($mtu -lt 576) { throw "The IPv4 MTU on '$($adapter.Name)' must be at least 576 bytes." }
    if (!$IsWindows -and !(Test-DhcpPacketPrivileges)) {
        throw 'The DHCP server requires CAP_NET_RAW on Linux. Start PowerShell as root or with CAP_NET_RAW.'
    }

    $namespace = Initialize-DhcpClient

    $adapterId = if ($IsWindows) { $adapter.Id.ToUpperInvariant() } else { $adapter.Id }
    $encodedId = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($adapterId)).Replace('/', '_')
    $mutexName = "NetworkTools.DhcpServer.$encodedId"
    if ($IsWindows) { $mutexName = "Global\$mutexName" }
    try { $gate = [Threading.Mutex]::new($false, $mutexName) }
    catch [UnauthorizedAccessException] { throw "Cannot open the DHCP server lock for '$($adapter.Name)'. A server from another login may already hold it." }
    $locked = $false
    $port = $null
    $server = $null
    $link = $null
    try {
        try { $locked = $gate.WaitOne(0) }
        catch [Threading.AbandonedMutexException] { $locked = $true }
        if (!$locked) { throw "A Network Tools DHCP server is already running on '$($adapter.Name)'." }
        if ($StopToken.IsCancellationRequested) { return }
        $server = New-DhcpServerEngine $adapter $namespace $local $ipv4Properties $first $last $prefix $LeaseSeconds `
            $next $mtu $options ([ref]$port) ([ref]$link)
        $leaseVersion = -1L
        $snapshotAt = [datetime]::MinValue
        while (!$StopToken.IsCancellationRequested) {
            $server.Update()
            while ($null -ne ($event = $server.NextEvent())) {
                if ($AsObject) { $event } else { Format-DhcpEvent $event }
            }
            if ($LeaseSnapshot -and $server.LeaseVersion -ne $leaseVersion -and [datetime]::UtcNow -ge $snapshotAt) {
                $leaseVersion = $server.LeaseVersion
                $snapshotAt = [datetime]::UtcNow.AddSeconds(1)
                [pscustomobject]@{ PSTypeName = 'NetworkTools.DhcpServerSnapshot'; Leases = $server.GetLeases() }
            }
            Start-Sleep -Milliseconds 40
        }
    } finally {
        try {
            if ($server) { $server.Dispose() } elseif ($link) { $link.Dispose() }
        } finally {
            try { if ($port) { $port.Dispose() } }
            finally {
                if ($locked) { $gate.ReleaseMutex() }
                $gate.Dispose()
            }
        }
    }
}

#endregion DHCPv4
