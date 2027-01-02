namespace NetworkTools.Elevation
{
    using System;
    using System.Buffers;
    using System.Buffers.Binary;
    using System.ComponentModel;
    using System.Diagnostics;
    using System.IO;
    using System.IO.Pipes;
    using System.Net.Sockets;
    using System.Runtime.InteropServices;
    using System.Text;
    using System.Threading;
    using System.Threading.Tasks;
    using Microsoft.Win32.SafeHandles;

    internal enum ElevationMessage : byte
    {
        Ready = 1,
        Data,
        Error,
        Dropped,
        Sent,
        Done,
        Stop,
        Open,
        Send,
        Register,
        Port,
        SendError
    }

    internal sealed class WindowsElevationTransport : IElevationTransport
    {
        readonly Process process;
        readonly string captureName;
        readonly Stream control;
        public string StoppedMessage => "The Windows elevation helper stopped.";

        internal WindowsElevationTransport(Process process, string pipeName, Stream control)
        {
            this.process = process;
            this.control = control;
            // The empty-name transport is used only by the clock-only grant test seam.
            if (pipeName.Length == 0) { captureName = ".capture"; return; }
            var id = new byte[16];
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            try
            {
                if (!ElevationPipe.ReadExact(control, id, id.Length, deadline.Token).GetAwaiter().GetResult())
                    throw new IOException("The Windows elevation helper did not provide a capture pipe name.");
            }
            catch (OperationCanceledException error)
            {
                throw new IOException("The Windows elevation helper did not provide a capture pipe name in time.", error);
            }
            captureName = new Guid(id).ToString("N") + ".capture";
        }

        public async Task WaitUntilClosed(CancellationToken stop)
            => await control.ReadAsync(new byte[1], 0, 1, stop).ConfigureAwait(false);

        public async Task<Stream> OpenOperation(byte operation, CancellationToken stop)
            => await ElevationPipe.Connect(captureName, process, stop).ConfigureAwait(false);

        public void Dispose()
        {
            try { control.Dispose(); }
            finally { process.Dispose(); }
        }
    }

    internal static class ElevationPipe
    {
        internal const byte Version = 3;
        internal const int MaxFrame = 65536;
        const uint ClientAccess = 0x00100083;

        internal static byte[] ErrorFrame(Exception error, ElevationMessage message = ElevationMessage.Error)
        {
            byte[] text = Encoding.UTF8.GetBytes(error.Message);
            var result = new byte[6 + Math.Min(506, text.Length)];
            result[0] = (byte)message;
            if (error.GetBaseException() is SocketException socket)
            {
                result[1] = 1;
                BinaryPrimitives.WriteInt32LittleEndian(result.AsSpan(2), (int)socket.SocketErrorCode);
            }
            else if (error.GetBaseException() is Win32Exception native)
            {
                result[1] = 2;
                BinaryPrimitives.WriteInt32LittleEndian(result.AsSpan(2), native.NativeErrorCode);
            }
            text.AsSpan(0, result.Length - 6).CopyTo(result.AsSpan(6));
            return result;
        }

        internal static Exception DecodeError(byte[] data, int length)
        {
            if (length < 6) return new InvalidDataException("Invalid network helper error.");
            int code = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(2));
            string message = Encoding.UTF8.GetString(data, 6, length - 6);
            switch (data[1])
            {
                case 0: return new IOException(message);
                case 1: return new HelperSocketException(code, message);
                case 2: return new Win32Exception(code, message);
                default: return new InvalidDataException("Invalid network helper error type.");
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        struct SecurityAttributes
        {
            internal int Size;
            internal IntPtr Descriptor;
            internal int Inherit;
        }

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(
            string text, uint revision, out IntPtr result, IntPtr length);

        [DllImport("kernel32.dll")]
        static extern IntPtr LocalFree(IntPtr memory);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern SafePipeHandle CreateNamedPipe(string name, uint access, uint mode,
            int instances, int outputSize, int inputSize, int timeout, ref SecurityAttributes attributes);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern SafePipeHandle CreateFile(string name, uint access, uint share,
            IntPtr security, uint disposition, uint flags, IntPtr template);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetNamedPipeClientProcessId(SafePipeHandle handle, out uint pid);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetNamedPipeServerProcessId(SafePipeHandle handle, out uint pid);

        static string Path(string name) => @"\\.\pipe\NetworkTools." + name;

        internal static NamedPipeServerStream Listen(string name, string callerSid, bool first, string testServerSid = null)
        {
            // Individual access rights exclude the right to create another pipe instance.
            // The unelevated protocol fixture needs server rights on its own throwaway pipe.
            // Production callers never supply this SID and retain the administrator-only server ACL.
            if (testServerSid != null && Environment.GetEnvironmentVariable("NETWORK_TOOLS_TEST_NO_ELEVATION") != "1")
                throw new InvalidOperationException("Test pipe access is disabled.");
            string testServerAccess = testServerSid == null ? "" : $"(A;;GA;;;{testServerSid})";
            string acl = $"D:P(A;;GA;;;BA){testServerAccess}(A;;0x{ClientAccess:X8};;;{callerSid})S:(ML;;NWNR;;;ME)";
            if (!ConvertStringSecurityDescriptorToSecurityDescriptor(acl, 1, out var descriptor, IntPtr.Zero))
                throw new Win32Exception();
            try
            {
                var attributes = new SecurityAttributes {
                    Size = Marshal.SizeOf<SecurityAttributes>(), Descriptor = descriptor
                };
                // Overlapped duplex pipe with PIPE_REJECT_REMOTE_CLIENTS.
                uint access = first ? 0x40080003u : 0x40000003u;
                // Allow the accepted connection and its replacement listener alongside all workers.
                var handle = CreateNamedPipe(Path(name), access, 8, ElevationLifetime.MaxOperations + 2,
                    65536, 4096, 0, ref attributes);
                if (handle.IsInvalid)
                {
                    int error = Marshal.GetLastWin32Error();
                    handle.Dispose();
                    throw new Win32Exception(error);
                }
                try { return new NamedPipeServerStream(PipeDirection.InOut, true, false, handle); }
                catch { handle.Dispose(); throw; }
            }
            finally { LocalFree(descriptor); }
        }

        internal static void CheckClient(NamedPipeServerStream pipe, int expectedPid)
        {
            if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out uint pid) || pid != expectedPid)
                throw new IOException("Unexpected client for the Network Tools elevation pipe.");
        }

        internal static async Task<NamedPipeClientStream> Connect(string name, Process expected, CancellationToken stop)
        {
            while (true)
            {
                stop.ThrowIfCancellationRequested();
                if (expected.HasExited)
                    throw new IOException($"The Network Tools elevation helper exited (code {expected.ExitCode}).");
                // Overlapped with identification-only security QoS.
                var handle = CreateFile(Path(name), ClientAccess, 0, IntPtr.Zero, 3, 0x40110000, IntPtr.Zero);
                if (!handle.IsInvalid)
                {
                    try
                    {
                        if (!GetNamedPipeServerProcessId(handle, out uint pid) || pid != expected.Id)
                            throw new IOException("Unexpected process for the Network Tools elevation helper.");
                        // The three-argument constructor is unavailable on .NET Core 3.1.
#pragma warning disable SYSLIB0063
                        return new NamedPipeClientStream(PipeDirection.InOut, true, true, handle);
#pragma warning restore SYSLIB0063
                    }
                    catch { handle.Dispose(); throw; }
                }
                int error = Marshal.GetLastWin32Error();
                handle.Dispose();
                if (error != 2 && error != 231) throw new Win32Exception(error);
                await Task.Delay(20, stop).ConfigureAwait(false);
            }
        }

        internal static async Task<bool> ReadExact(Stream stream, byte[] buffer, int size, CancellationToken stop)
        {
            int offset = 0;
            while (offset < size)
            {
                int read = await stream.ReadAsync(buffer, offset, size - offset, stop).ConfigureAwait(false);
                if (read == 0)
                {
                    if (offset != 0) throw new EndOfStreamException("Incomplete elevation message.");
                    return false;
                }
                offset += read;
            }
            return true;
        }

        internal static async Task<int> ReadFrame(Stream stream, byte[] length, byte[] buffer, CancellationToken stop)
        {
            if (!await ReadExact(stream, length, 4, stop).ConfigureAwait(false)) return 0;
            int size = BinaryPrimitives.ReadInt32LittleEndian(length);
            if (size < 1 || size > MaxFrame || size > buffer.Length)
                throw new InvalidDataException("Invalid elevation message size.");
            if (!await ReadExact(stream, buffer, size, stop).ConfigureAwait(false))
                throw new EndOfStreamException("Incomplete elevation message.");
            return size;
        }

        internal static async Task WriteFrame(Stream stream, byte[] buffer, int size, CancellationToken stop,
            int writeTimeoutMilliseconds = 5000, CancellationToken writeDeadline = default)
        {
            stop.ThrowIfCancellationRequested();
            // Stop applies between frames. An expired write deadline closes the connection.
            byte[] frame = ArrayPool<byte>.Shared.Rent(size + 4);
            try
            {
                BinaryPrimitives.WriteInt32LittleEndian(frame, size);
                Buffer.BlockCopy(buffer, 0, frame, 4, size);
                using var deadline = writeDeadline.CanBeCanceled
                    ? CancellationTokenSource.CreateLinkedTokenSource(writeDeadline)
                    : new CancellationTokenSource();
                deadline.CancelAfter(writeTimeoutMilliseconds);
                await stream.WriteAsync(frame, 0, size + 4, deadline.Token).ConfigureAwait(false);
            }
            catch
            {
                stream.Dispose();
                throw;
            }
            finally { ArrayPool<byte>.Shared.Return(frame); }
        }
    }

    internal sealed class HelperSocketException : SocketException
    {
        readonly string detail;
        public override string Message => string.IsNullOrEmpty(detail) ? base.Message : detail;

        internal HelperSocketException(int code, string message) : base(code) { detail = message; }
    }
}
