namespace NetworkTools.Elevation
{
    using System;
    using System.Buffers.Binary;
    using System.ComponentModel;
    using System.Diagnostics;
    using System.IO;
    using System.Linq;
    using System.Net;
    using System.Net.NetworkInformation;
    using System.Net.Sockets;
    using System.Runtime.InteropServices;
    using System.Threading;
    using System.Threading.Tasks;
    using Microsoft.Win32.SafeHandles;

    [Flags]
    public enum LinuxBindOptions : byte
    {
        None = 0,
        ReuseAddress = 1,
        Broadcast = 2,
        DualMode = 4,
        PacketInformation = 8
    }

    public static class LinuxBoundSocket
    {
        static readonly System.Reflection.ConstructorInfo AdoptSocket = typeof(Socket).GetConstructor(new[] { typeof(SafeSocketHandle) });

        // .NET Core 3.1 does not close a received fd wrapped directly in SafeSocketHandle.
        internal sealed class ReceivedDescriptor : SafeHandleMinusOneIsInvalid
        {
            internal ReceivedDescriptor(int descriptor) : base(true) => SetHandle(new IntPtr(descriptor));

            protected override bool ReleaseHandle() => close(handle.ToInt32()) == 0;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct Message
        {
            internal IntPtr Name;
            internal uint NameLength;
            internal IntPtr Vectors, VectorCount, Control, ControlLength;
            internal int Flags;
        }

        [DllImport("libc", SetLastError = true)]
        static extern IntPtr sendmsg(SafeSocketHandle fd, ref Message message, int flags);
        [DllImport("libc", SetLastError = true)]
        static extern IntPtr recvmsg(SafeSocketHandle fd, ref Message message, int flags);
        [DllImport("libc")]
        static extern int close(int fd);
        [DllImport("libc", SetLastError = true)]
        static extern int dup3(ReceivedDescriptor source, int target, int flags);

        static readonly int HeaderBytes = IntPtr.Size + 8;
        static readonly int ControlBytes = HeaderBytes + IntPtr.Size;

        public static void Run(string directory, int owner)
            => LinuxElevationWorker.Run(directory, "bind", owner, Serve);

        internal static byte[] Request(IPEndPoint endpoint, bool tcp, LinuxBindOptions options, int backlog)
        {
            var address = endpoint.Address.GetAddressBytes();
            var bytes = new byte[12 + address.Length];
            bytes[0] = (byte)ElevationMessage.Open;
            bytes[1] = tcp ? (byte)33 : (byte)32;
            bytes[2] = (byte)options;
            bytes[3] = (byte)address.Length;
            BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(4), checked((ushort)endpoint.Port));
            BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(6), checked((ushort)backlog));
            BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(8), checked((uint)(address.Length == 16 ? endpoint.Address.ScopeId : 0)));
            address.CopyTo(bytes, 12);
            return bytes;
        }

        internal static void Serve(LinuxElevationSocket.Connection stream, CancellationToken lifetime)
        {
            using (stream)
            using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(lifetime))
            {
                deadline.CancelAfter(5000);
                try
                {
                    var request = new byte[28];
                    int length = ElevationPipe.ReadFrame(stream, new byte[4], request, deadline.Token).GetAwaiter().GetResult();
                    if (length == 0) return;
                    using var bound = Bind(request, length);
                    SendDescriptor(stream.Channel, bound.SafeHandle, deadline.Token);
                }
                catch (Exception error) when (!lifetime.IsCancellationRequested)
                {
                    SendBindError(stream, error).GetAwaiter().GetResult();
                }
            }
        }

        internal static async Task SendBindError(Stream stream, Exception error)
        {
            // A different lead byte lets the caller distinguish a bind error from a descriptor.
            var message = System.Text.Encoding.UTF8.GetBytes(error.Message);
            int length = Math.Min(message.Length, 512);
            var failure = new byte[4 + length];
            BinaryPrimitives.WriteInt32LittleEndian(failure, error is SocketException socketError ? (int)socketError.SocketErrorCode : -1);
            message.AsSpan(0, length).CopyTo(failure.AsSpan(4));
            using var errorDeadline = new CancellationTokenSource(500);
            try
            {
                await stream.WriteAsync(new byte[] { 0 }, 0, 1, errorDeadline.Token).ConfigureAwait(false);
                await ElevationPipe.WriteFrame(stream, failure, failure.Length, errorDeadline.Token,
                    writeDeadline: errorDeadline.Token).ConfigureAwait(false);
            }
            catch (Exception) { }
        }

        static Socket Bind(byte[] request, int length)
        {
            if (length < 16 || request[0] != (byte)ElevationMessage.Open ||
                (request[1] != 32 && request[1] != 33) || (request[3] != 4 && request[3] != 16) || length != 12 + request[3])
                throw new InvalidDataException("Invalid Linux socket bind request.");
            bool tcp = request[1] == 33, v6 = request[3] == 16;
            var options = (LinuxBindOptions)request[2];
            if ((request[2] & ~15) != 0 || (!v6 && options.HasFlag(LinuxBindOptions.DualMode)) ||
                (tcp && (options & (LinuxBindOptions.Broadcast | LinuxBindOptions.PacketInformation)) != 0))
                throw new InvalidDataException("Invalid options for a protected Linux socket.");
            int port = BinaryPrimitives.ReadUInt16LittleEndian(request.AsSpan(4));
            int backlog = BinaryPrimitives.ReadUInt16LittleEndian(request.AsSpan(6));
            uint scope = BinaryPrimitives.ReadUInt32LittleEndian(request.AsSpan(8));
            if (port == 0 || (!tcp && backlog != 0) || (tcp && (backlog < 1 || backlog > 1024)) || (!v6 && scope != 0))
                throw new InvalidDataException("Invalid port or backlog for a protected Linux socket.");
            var address = v6 ? new IPAddress(request.AsSpan(12, 16), scope) : new IPAddress(request.AsSpan(12, 4));
            if (!address.Equals(IPAddress.Any) && !address.Equals(IPAddress.IPv6Any) && !IPAddress.IsLoopback(address) &&
                !NetworkInterface.GetAllNetworkInterfaces().Any(adapter =>
                    adapter.GetIPProperties().UnicastAddresses.Any(candidate => candidate.Address.Equals(address))))
                throw new SocketException((int)SocketError.AddressNotAvailable);
            var socket = new Socket(address.AddressFamily, tcp ? SocketType.Stream : SocketType.Dgram,
                tcp ? ProtocolType.Tcp : ProtocolType.Udp);
            try
            {
                if (v6) socket.DualMode = options.HasFlag(LinuxBindOptions.DualMode);
                if (options.HasFlag(LinuxBindOptions.ReuseAddress))
                    socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                if (options.HasFlag(LinuxBindOptions.Broadcast)) socket.EnableBroadcast = true;
                if (options.HasFlag(LinuxBindOptions.PacketInformation))
                    socket.SetSocketOption(v6 ? SocketOptionLevel.IPv6 : SocketOptionLevel.IP, SocketOptionName.PacketInformation, true);
                socket.Bind(new IPEndPoint(address, port));
                if (tcp) socket.Listen(backlog);
                return socket;
            }
            catch { socket.Dispose(); throw; }
        }

        internal static ReceivedDescriptor Acquire(LinuxElevationSocket.Connection stream, byte[] request, CancellationToken stop)
        {
            ElevationPipe.WriteFrame(stream, request, request.Length, stop).GetAwaiter().GetResult();
            int fd = Transfer(stream.Channel, null, stop, out int lead);
            if (fd >= 0 && lead == 1) return new ReceivedDescriptor(fd);
            if (fd >= 0) close(fd);
            var error = new byte[516];
            if (lead == 0)
            {
                int size = ElevationPipe.ReadFrame(stream, new byte[4], error, stop).GetAwaiter().GetResult();
                if (size >= 4)
                {
                    int code = BinaryPrimitives.ReadInt32LittleEndian(error);
                    string message = System.Text.Encoding.UTF8.GetString(error, 4, size - 4);
                    if (code != -1) throw new HelperSocketException(code, message);
                    throw new IOException(message);
                }
            }
            throw new IOException("The Linux port helper did not return a bound socket.");
        }

        internal static Socket Adopt(ReceivedDescriptor descriptor, IPEndPoint endpoint, bool tcp, LinuxBindOptions options)
        {
            Socket socket = null;
            SafeSocketHandle socketHandle = null;
            try
            {
                if (AdoptSocket != null)
                {
                    socketHandle = new SafeSocketHandle(descriptor.DangerousGetHandle(), true);
                    descriptor.SetHandleAsInvalid();
                    socket = (Socket)AdoptSocket.Invoke(new object[] { socketHandle });
                }
                else
                {
                    // .NET Core 3.1 has no public Socket constructor for an inherited fd.
                    // Set the managed bind/listen state on a fresh, unused socket, then put
                    // the helper's socket at that fd before registering asynchronous I/O.
                    socket = new Socket(endpoint.AddressFamily, tcp ? SocketType.Stream : SocketType.Dgram,
                        tcp ? ProtocolType.Tcp : ProtocolType.Udp);
                    if (endpoint.AddressFamily == AddressFamily.InterNetworkV6)
                        socket.DualMode = options.HasFlag(LinuxBindOptions.DualMode);
                    socket.Bind(new IPEndPoint(endpoint.Address, 0));
                    if (tcp) socket.Listen(1);
                    if (dup3(descriptor, socket.SafeHandle.DangerousGetHandle().ToInt32(), 0x80000) < 0)
                        throw new IOException("Could not adopt the protected socket on .NET Core 3.1.", new Win32Exception());
                }
                if (!(socket.LocalEndPoint is IPEndPoint actual) || !actual.Equals(endpoint) ||
                    socket.SocketType != (tcp ? SocketType.Stream : SocketType.Dgram) || !socket.IsBound)
                    throw new InvalidDataException("The descriptor did not match the requested protected socket.");
                return socket;
            }
            catch
            {
                if (socket != null) socket.Dispose();
                else socketHandle?.Dispose();
                throw;
            }
            finally { descriptor.Dispose(); }
        }

        internal static void SendDescriptor(Socket channel, SafeSocketHandle descriptor, CancellationToken stop)
            => Transfer(channel, descriptor, stop, out _);

        static int Transfer(Socket channel, SafeSocketHandle descriptor, CancellationToken stop, out int lead)
        {
            const int wait = 0x40, closeOnExec = 0x40000000, noSignal = 0x4000;
            bool added = false;
            IntPtr allocation = Marshal.AllocHGlobal(ControlBytes + 2 * IntPtr.Size + 1);
            try
            {
                Marshal.Copy(new byte[ControlBytes + 2 * IntPtr.Size + 1], 0, allocation, ControlBytes + 2 * IntPtr.Size + 1);
                IntPtr vector = IntPtr.Add(allocation, ControlBytes);
                IntPtr payload = IntPtr.Add(vector, 2 * IntPtr.Size);
                Marshal.WriteIntPtr(vector, payload);
                Marshal.WriteIntPtr(vector, IntPtr.Size, new IntPtr(1));
                if (descriptor != null)
                {
                    descriptor.DangerousAddRef(ref added);
                    Marshal.WriteIntPtr(allocation, new IntPtr(HeaderBytes + 4));
                    Marshal.WriteInt32(allocation, IntPtr.Size, 1); // SOL_SOCKET
                    Marshal.WriteInt32(allocation, IntPtr.Size + 4, 1); // SCM_RIGHTS
                    Marshal.WriteInt32(allocation, HeaderBytes, descriptor.DangerousGetHandle().ToInt32());
                    Marshal.WriteByte(payload, 1);
                }
                while (true)
                {
                    stop.ThrowIfCancellationRequested();
                    if (!channel.Poll(20000, descriptor == null ? SelectMode.SelectRead : SelectMode.SelectWrite)) continue;
                    var message = new Message { Vectors = vector, VectorCount = new IntPtr(1),
                        Control = allocation, ControlLength = new IntPtr(ControlBytes) };
                    long count = descriptor == null ? recvmsg(channel.SafeHandle, ref message, wait | closeOnExec).ToInt64() :
                        sendmsg(channel.SafeHandle, ref message, wait | noSignal).ToInt64();
                    if (count < 0)
                    {
                        int error = Marshal.GetLastWin32Error();
                        if (error == 4 || error == 11) continue;
                        throw new IOException("Linux socket descriptor transfer failed.", new Win32Exception(error));
                    }
                    if (count != 1) throw new EndOfStreamException("The Linux port helper disconnected.");
                    lead = Marshal.ReadByte(payload);
                    if (descriptor != null || message.ControlLength == IntPtr.Zero) return -1;
                    int size = Marshal.ReadIntPtr(allocation).ToInt32();
                    if (size == HeaderBytes + 4 && (message.Flags & 8) == 0 &&
                        Marshal.ReadInt32(allocation, IntPtr.Size) == 1 && Marshal.ReadInt32(allocation, IntPtr.Size + 4) == 1)
                        return Marshal.ReadInt32(allocation, HeaderBytes);
                    if (size >= HeaderBytes && size <= ControlBytes &&
                        Marshal.ReadInt32(allocation, IntPtr.Size) == 1 && Marshal.ReadInt32(allocation, IntPtr.Size + 4) == 1)
                        for (int offset = HeaderBytes; offset + 4 <= size; offset += 4) close(Marshal.ReadInt32(allocation, offset));
                    throw new InvalidDataException("The Linux helper returned an invalid descriptor count.");
                }
            }
            finally
            {
                if (added) descriptor.DangerousRelease();
                Marshal.FreeHGlobal(allocation);
            }
        }
    }
}
