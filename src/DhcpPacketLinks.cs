namespace __NAMESPACE__ {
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

    public sealed class DhcpTransportException : IOException {
        public DhcpTransportException(string message, Exception cause = null) : base(message, cause) { }
    }

    public abstract class DhcpLink : IDisposable {
        public virtual uint SourceAddress { get { return 0; } }
        public virtual bool HasEthernetHeader { get { return true; } }
        public virtual byte[] EthernetMac { get { return null; } }
        public virtual bool IsHostAddress(uint address) { return false; }
        public virtual void Register(byte[] mac) { }
        public virtual (long, long) CaptureDrops() => default;
        public abstract byte[] Receive();
        public abstract void Send(byte[] frame);
        public abstract void Dispose();
    }

    public sealed class RelayedDhcpEthernetLink : DhcpLink {
        private readonly Tuple<IDisposable, Func<byte[]>, Action<byte[]>, Action<byte[]>, string, Func<(long, long, long)>> channel;

        public RelayedDhcpEthernetLink(Tuple<IDisposable, Func<byte[]>, Action<byte[]>, Action<byte[]>, string, Func<(long, long, long)>> channel,
                                       byte[] ethernetMac) {
            this.channel = channel;
            EthernetMac = ethernetMac;
        }

        public string PromiscuousCaptureWarning => channel.Item5;
        public override byte[] EthernetMac { get; }
        public override bool IsHostAddress(uint address) => Wire.IsHostAddress(address);
        public override void Register(byte[] mac) => channel.Item4(mac);
        public override byte[] Receive() => channel.Item2();
        public override void Send(byte[] frame)
        {
            try { channel.Item3(frame); }
            catch (Win32Exception error) { throw new DhcpTransportException(error.Message, error); }
        }
        public override (long, long) CaptureDrops()
        {
            var (provider, helper, relay) = channel.Item6();
            return (provider, helper + relay);
        }
        public override void Dispose() => channel.Item1.Dispose();
    }

    public sealed class PcapLink : DhcpLink {
        private const string Library = "network-tools-pcap";
        private const uint SearchDllDirectory = 0x100, SearchSystem32 = 0x800;
        private readonly string adapter;
        private const string Fallback = "Clear the Npcap checkbox or omit -UseNpcap to use Windows sockets.";
        private IntPtr handle;
        private long dropped;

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
        private static extern int pcap_stats(IntPtr capture, ref Statistics statistics);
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

        [StructLayout(LayoutKind.Sequential)]
        private struct Statistics {
            public uint Received, Dropped, InterfaceDropped, Captured, Sent, NetworkDropped;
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

        public override (long, long) CaptureDrops() {
            var stats = new Statistics();
            if (handle != IntPtr.Zero && pcap_stats(handle, ref stats) == 0)
                dropped = Math.Max(dropped, (long)stats.Dropped + stats.InterfaceDropped);
            return (dropped, 0L);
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
        public override (long, long) CaptureDrops() => capture.TraceDrops();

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

    internal static class Wire {
        internal static readonly int[] DiscoveryEtherTypes = {
            0x0806, 0x0712, 0x0713, 0x8809, 0x8863, 0x8892, 0x88cc, 0x88d9, 0x88f7, 0x893a
        };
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
}
