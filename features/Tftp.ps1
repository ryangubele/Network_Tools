#region TFTP

$script:TftpSource = @'
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace __TFTP_NAMESPACE__ {
    internal sealed class TftpError : IOException {
        internal readonly int Code;
        internal readonly bool FromPeer;
        internal TftpError(int code, string message, bool fromPeer = false) : base(message) { Code = code; FromPeer = fromPeer; }
    }

    internal static class LocalFile {
        private const int CurrentDirectory = -100, NoFollow = 0x100, EmptyPath = 0x1000;
        private const uint StatMode = 2, StatOwner = 0x18;
        private const string AccessAcl = "system.posix_acl_access";
        private static readonly bool Windows = RuntimeInformation.IsOSPlatform(OSPlatform.Windows);
        private static readonly bool Linux = RuntimeInformation.IsOSPlatform(OSPlatform.Linux);

        [StructLayout(LayoutKind.Explicit, Size = 256)]
        private struct LinuxStat {
            [FieldOffset(0)] public uint Mask;
            [FieldOffset(20)] public uint Uid;
            [FieldOffset(24)] public uint Gid;
            [FieldOffset(28)] public ushort Mode;
        }

        [DllImport("libc", SetLastError = true)]
        private static extern int open(string path, int flags, uint mode);
        [DllImport("libc", SetLastError = true)]
        private static extern int statx(SafeFileHandle fd, string path, int flags, uint mask, out LinuxStat stat);
        [DllImport("libc", SetLastError = true, EntryPoint = "statx")]
        private static extern int statPath(int fd, string path, int flags, uint mask, out LinuxStat stat);
        [DllImport("libc", SetLastError = true)]
        private static extern int renameat2(int oldDirectory, string oldPath, int newDirectory, string newPath, uint flags);
        [DllImport("libc", SetLastError = true)]
        private static extern int link(string existing, string newPath);
        [DllImport("libc", SetLastError = true)]
        private static extern int chmod(string path, uint mode);
        [DllImport("libc", SetLastError = true)]
        private static extern int chown(string path, uint uid, uint gid);
        [DllImport("libc", SetLastError = true)]
        private static extern IntPtr getxattr(string path, string name, [Out] byte[] data, UIntPtr size);
        [DllImport("libc", SetLastError = true)]
        private static extern int setxattr(string path, string name, byte[] data, UIntPtr size, int flags);
        [DllImport("libc", SetLastError = true)]
        private static extern int removexattr(string path, string name);
        [DllImport("libc", SetLastError = true)]
        private static extern IntPtr realpath(string path, IntPtr buffer);
        [DllImport("libc")]
        private static extern void free(IntPtr buffer);
        [DllImport("libc", SetLastError = true)]
        private static extern int setgroups(UIntPtr count, uint[] groups);
        [DllImport("libc", SetLastError = true)]
        private static extern int setgid(uint gid);
        [DllImport("libc", SetLastError = true)]
        private static extern int setuid(uint uid);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security,
            uint disposition, uint flags, IntPtr template);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandleW(SafeFileHandle file, StringBuilder path, uint capacity, uint flags);

        private static IOException FileError(string message, int error) {
            return new IOException(message, new Win32Exception(error));
        }

        internal static void DropBindPrivileges(uint[] identity) {
            if (!Linux || identity.Length < 2 || identity[0] == 0 ||
                !UInt32.TryParse(Environment.GetEnvironmentVariable("PKEXEC_UID"), out uint caller) || caller != identity[0])
                throw new UnauthorizedAccessException("The UDP bind requires authorization from the original Linux user.");
            var groups = new uint[identity.Length - 2];
            Array.Copy(identity, 2, groups, 0, groups.Length);
            if (setgroups((UIntPtr)groups.Length, groups) != 0 || setgid(identity[1]) != 0 || setuid(caller) != 0)
                throw FileError("Cannot return the UDP server to the original user's permissions.", Marshal.GetLastWin32Error());
        }

        internal static string PhysicalDirectory(string path) {
            if (!Windows) {
                IntPtr resolved = realpath(path, IntPtr.Zero);
                if (resolved == IntPtr.Zero) throw FileError("Cannot resolve the share directory.", Marshal.GetLastWin32Error());
                try { return Marshal.PtrToStringUTF8(resolved); }
                finally { free(resolved); }
            }
            using (var handle = CreateFileW(path, 0, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero)) {
                if (handle.IsInvalid) throw FileError("Cannot open the share directory.", Marshal.GetLastWin32Error());
                var full = new StringBuilder(260);
                uint length = GetFinalPathNameByHandleW(handle, full, (uint)full.Capacity, 0);
                if (length >= full.Capacity) {
                    full.EnsureCapacity(checked((int)length + 1));
                    length = GetFinalPathNameByHandleW(handle, full, (uint)full.Capacity, 0);
                }
                if (length == 0 || length >= full.Capacity)
                    throw FileError("Cannot resolve the share directory.", Marshal.GetLastWin32Error());
                string resolved = full.ToString();
                if (resolved.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)) return @"\\" + resolved.Substring(8);
                return resolved.StartsWith(@"\\?\", StringComparison.Ordinal) && resolved.Length > 5 && resolved[5] == ':'
                    ? resolved.Substring(4) : resolved;
            }
        }

        internal static FileStream OpenRead(string path, bool followLink = false) {
            if (!Linux) return File.OpenRead(path);
            var arch = RuntimeInformation.ProcessArchitecture;
            int noFollow = arch == Architecture.Arm || arch == Architecture.Arm64 ? 0x8000 : 0x20000;
            const int closeOnExec = 0x80000, nonBlock = 0x800;
            int fd = open(path, (followLink ? 0 : noFollow) | closeOnExec | nonBlock, 0);
            if (fd < 0) {
                int error = Marshal.GetLastWin32Error();
                if (error == 2) throw new FileNotFoundException("File not found.", path);
                throw FileError("Cannot open the TFTP file.", error);
            }
            var handle = new SafeFileHandle((IntPtr)fd, true);
            try {
                if (statx(handle, "", EmptyPath, StatMode, out var info) != 0)
                    throw FileError("Cannot inspect the TFTP file.", Marshal.GetLastWin32Error());
                if ((info.Mask & StatMode) == 0 || (info.Mode & 0xf000) != 0x8000)
                    throw new TftpError(2, "TFTP can only read regular files.");
                return new FileStream(handle, FileAccess.Read);
            } catch { handle.Dispose(); throw; }
        }

        internal static FileStream CreatePrivate(string path) {
            if (!Linux) return new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
            const int closeOnExec = 0x80000, exclusiveCreateReadWrite = 0xc2;
            int fd = open(path, closeOnExec | exclusiveCreateReadWrite, 0x180);
            if (fd < 0) throw FileError("Cannot create a TFTP staging file.", Marshal.GetLastWin32Error());
            var handle = new SafeFileHandle((IntPtr)fd, true);
            try { return new FileStream(handle, FileAccess.ReadWrite); }
            catch { handle.Dispose(); throw; }
        }

        private static void PreserveLinuxAccess(string temp, string destination, LinuxStat original) {
            if ((original.Mask & (StatMode | StatOwner)) != (StatMode | StatOwner) || (original.Mode & 0xf000) != 0x8000)
                throw new IOException("The download destination must be a regular file.");
            if (statPath(CurrentDirectory, temp, NoFollow, StatOwner, out var created) != 0)
                throw FileError("Cannot inspect the TFTP staging file.", Marshal.GetLastWin32Error());
            if (created.Uid != original.Uid || created.Gid != original.Gid) {
                if (chown(temp, original.Uid, original.Gid) != 0)
                    throw FileError("Cannot preserve the destination's owner and group.", Marshal.GetLastWin32Error());
            }
            long size = getxattr(destination, AccessAcl, null, UIntPtr.Zero).ToInt64();
            if (size < 0) {
                int error = Marshal.GetLastWin32Error();
                if (error != 61 && error != 95) throw FileError("Cannot read the destination's access ACL.", error);
                if (removexattr(temp, AccessAcl) != 0) {
                    error = Marshal.GetLastWin32Error();
                    if (error != 61 && error != 95) throw FileError("Cannot clear the staging file's inherited access ACL.", error);
                }
            } else {
                var acl = new byte[checked((int)size)];
                long read = getxattr(destination, AccessAcl, acl, (UIntPtr)acl.Length).ToInt64();
                if (read < 0) throw FileError("Cannot read the destination's access ACL.", Marshal.GetLastWin32Error());
                if (setxattr(temp, AccessAcl, acl, (UIntPtr)read, 0) != 0)
                    throw FileError("Cannot preserve the destination's access ACL.", Marshal.GetLastWin32Error());
            }
            if (chmod(temp, (uint)original.Mode & 0x1ff) != 0)
                throw FileError("Cannot preserve the destination's permissions.", Marshal.GetLastWin32Error());
        }

        internal static void Publish(string temp, string destination, bool overwrite) {
            if (overwrite && Linux) {
                if (statPath(CurrentDirectory, destination, NoFollow, StatMode | StatOwner, out var info) == 0) {
                    PreserveLinuxAccess(temp, destination, info);
                    File.Move(temp, destination, true);
                    return;
                }
                int statError = Marshal.GetLastWin32Error();
                if (statError != 2) throw FileError("Cannot inspect the download destination.", statError);
            } else if (overwrite && File.Exists(destination)) {
                File.Replace(temp, destination, null);
                return;
            }

            if (Windows) {
                try { File.Move(temp, destination); }
                catch (IOException) when (File.Exists(destination)) { throw new TftpError(6, "File already exists."); }
                return;
            }
            if (Linux) {
                try {
                    if (renameat2(CurrentDirectory, temp, CurrentDirectory, destination, 1) == 0) return;
                    int renameError = Marshal.GetLastWin32Error();
                    if (renameError == 17) throw new TftpError(6, "File already exists.");
                    if (renameError != 22 && renameError != 38 && renameError != 95)
                        throw FileError("Cannot publish the TFTP file.", renameError);
                } catch (EntryPointNotFoundException) { }
            }
            if (link(temp, destination) == 0) return;
            int error = Marshal.GetLastWin32Error();
            if (error == 17) throw new TftpError(6, "File already exists.");
            throw FileError("Cannot publish the TFTP file without replacing an existing file.", error);
        }

        internal static void ValidateFilePart(string part) {
            if (String.IsNullOrEmpty(part) || part == "." || part == ".." || part.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0 ||
                part.IndexOf('/') >= 0 || part.IndexOf('\\') >= 0 || part.IndexOf(':') >= 0 ||
                part.EndsWith(".", StringComparison.Ordinal) || part.EndsWith(" ", StringComparison.Ordinal) ||
                part.StartsWith(Client.TempPrefix, StringComparison.OrdinalIgnoreCase) || Array.Exists(part.ToCharArray(), Char.IsControl))
                throw new TftpError(2, "Invalid share-relative filename.");
            if (!Windows) return;
            string stem = part.Split('.')[0].TrimEnd(' ').ToUpperInvariant();
            if (Array.IndexOf(new[] { "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$" }, stem) >= 0 ||
                (stem.Length == 4 && (stem.StartsWith("COM", StringComparison.Ordinal) || stem.StartsWith("LPT", StringComparison.Ordinal)) &&
                 "0123456789¹²³".IndexOf(stem[3]) >= 0)) throw new TftpError(2, "Invalid share-relative filename.");
        }
    }

    internal sealed class Transfer : IDisposable {
        internal const int Read = 1, Write = 2, Data = 3, Ack = 4, Error = 5, BlockSize = 512;
        internal static readonly Encoding Utf8 = new UTF8Encoding(false, true);
        private static readonly byte[] LocalNewline = Encoding.ASCII.GetBytes(Environment.NewLine);
        private static readonly SemaphoreSlim FinalAckSlots = new SemaphoreSlim(128);
        private readonly Socket socket;
        private readonly CancellationToken stop;
        private readonly int timeout, retries;
        private readonly bool netascii;
        private readonly byte[] packet = new byte[65536];
        private IPEndPoint peer;
        private bool selectPort;
        private bool finalAckOwnsSocket;

        internal Transfer(IPEndPoint local, IPEndPoint peer, bool selectPort, bool netascii, int timeout, int retries, CancellationToken stop) {
            socket = OpenSocket(local);
            this.peer = peer;
            this.selectPort = selectPort;
            this.netascii = netascii;
            this.timeout = timeout;
            this.retries = retries;
            this.stop = stop;
        }

        internal static Socket OpenSocket(IPEndPoint local) {
            var socket = new Socket(local.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            try {
                if (Environment.OSVersion.Platform == PlatformID.Win32NT) socket.ExclusiveAddressUse = true;
                socket.SendTimeout = 1000;
                socket.Bind(local);
                return socket;
            } catch { socket.Dispose(); throw; }
        }

        internal static IPAddress AnyAddress(AddressFamily family) {
            return family == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any;
        }

        internal static string DisplayText(string value) {
            var text = new StringBuilder(value.Length);
            foreach (char c in value) {
                var kind = Char.GetUnicodeCategory(c);
                if (Char.IsControl(c) || kind == UnicodeCategory.Format || kind == UnicodeCategory.LineSeparator ||
                    kind == UnicodeCategory.ParagraphSeparator) text.Append(@"\u").Append(((int)c).ToString("x4"));
                else text.Append(c);
            }
            return text.ToString();
        }

        internal static int Word(byte[] buffer, int offset) { return (buffer[offset] << 8) | buffer[offset + 1]; }

        private static void Word(byte[] buffer, int offset, int value) {
            buffer[offset] = (byte)(value >> 8);
            buffer[offset + 1] = (byte)value;
        }

        private static byte[] Header(int opcode, int block, int length) {
            var bytes = new byte[length];
            Word(bytes, 0, opcode);
            Word(bytes, 2, block);
            return bytes;
        }

        internal static byte[] ErrorPacket(int code, string message) {
            byte[] text = Encoding.ASCII.GetBytes(message);
            var bytes = Header(Error, code, text.Length + 5);
            Buffer.BlockCopy(text, 0, bytes, 4, text.Length);
            return bytes;
        }

        internal static byte[] Request(int operation, string name, bool netascii) {
            if (String.IsNullOrEmpty(name) || name.IndexOf('\0') >= 0) throw new ArgumentException("Specify a remote filename.");
            byte[] request = Utf8.GetBytes("\0" + (char)operation + name + "\0" + (netascii ? "netascii" : "octet") + "\0");
            if (request.Length > 512) throw new ArgumentException("Remote filename is too long for TFTP.");
            return request;
        }

        internal static bool TryReadRequest(byte[] buffer, int length, out string name, out string mode) {
            name = mode = null;
            if (length < 6 || length > 512 || buffer[length - 1] != 0) return false;
            int offset = 2, fields = 0;
            try {
                while (offset < length) {
                    int end = Array.IndexOf(buffer, (byte)0, offset, length - offset);
                    if (end <= offset) return false;
                    if (fields == 0) name = Utf8.GetString(buffer, offset, end - offset);
                    if (fields == 1) mode = Utf8.GetString(buffer, offset, end - offset);
                    fields++;
                    offset = end + 1;
                }
            } catch (DecoderFallbackException) { return false; }
            return fields >= 2 && fields % 2 == 0;
        }

        internal static int ReceivePacket(Socket socket, byte[] buffer, ref EndPoint sender, Stopwatch timer, int timeout, CancellationToken stop) {
            while (timer.ElapsedMilliseconds < timeout) {
                stop.ThrowIfCancellationRequested();
                int waitMs = (int)Math.Min(100, Math.Max(1, timeout - timer.ElapsedMilliseconds));
                if (!socket.Poll(waitMs * 1000, SelectMode.SelectRead)) continue;
                try { return socket.ReceiveFrom(buffer, ref sender); }
                catch (SocketException e) when (e.SocketErrorCode == SocketError.ConnectionReset || e.SocketErrorCode == SocketError.ConnectionRefused) { }
            }
            return -1;
        }

        private void Send(byte[] bytes, int length) {
            stop.ThrowIfCancellationRequested();
            socket.SendTo(bytes, 0, length, SocketFlags.None, peer);
        }

        internal void Fail(int code, string message) {
            var bytes = ErrorPacket(code, message);
            try { Send(bytes, bytes.Length); } catch (SocketException) { }
        }

        private int Receive(Stopwatch timer, int deadline, int opcode, int block, bool duplicateData, out bool duplicate) {
            EndPoint sender = new IPEndPoint(AnyAddress(socket.AddressFamily), 0);
            duplicate = false;
            while (true) {
                int length = ReceivePacket(socket, packet, ref sender, timer, deadline, stop);
                if (length < 0) return -1;
                if (length < 4 || length > BlockSize + 4) continue;
                var source = (IPEndPoint)sender;
                if (!peer.Address.Equals(source.Address)) continue;
                int type = Word(packet, 0), number = Word(packet, 2);
                if (!selectPort && !peer.Equals(source)) {
                    if (type == Data || type == Ack) {
                        var error = ErrorPacket(5, "Unknown transfer ID.");
                        try { socket.SendTo(error, source); } catch (SocketException) { }
                    }
                    continue;
                }
                if (type == Error && length >= 5 && packet[length - 1] == 0) {
                    string message = DisplayText(Encoding.UTF8.GetString(packet, 4, length - 5));
                    throw new TftpError(number, "TFTP error " + number + ": " + message, true);
                }
                if (type != opcode || (type == Ack && length != 4)) continue;
                if (number == block) {
                    if (selectPort) { peer = source; selectPort = false; }
                    return length;
                }
                if (duplicateData && !selectPort && number == ((block - 1) & 65535)) {
                    duplicate = true;
                    return length;
                }
            }
        }

        private int Exchange(byte[] outbound, int length, int opcode, int block, bool acceptDuplicateData = false) {
            for (int attempt = 0; attempt <= retries; attempt++) {
                Send(outbound, length);
                var timer = Stopwatch.StartNew();
                while (true) {
                    bool duplicate;
                    int received = Receive(timer, timeout, opcode, block, acceptDuplicateData, out duplicate);
                    if (received < 0) break;
                    if (!duplicate) return received;
                    Send(outbound, length);
                }
            }
            throw new TimeoutException("Timed out waiting for " + peer + " (TFTP block " + block + ").");
        }

        private static int ReadOctetBlock(Stream input, byte[] data) {
            int size = 0;
            while (size < BlockSize) {
                int read = input.Read(data, 4 + size, BlockSize - size);
                if (read == 0) break;
                size += read;
            }
            return size;
        }

        private static int ReadNetasciiBlock(Stream input, byte[] data, ref int lookahead, ref int suffix) {
            int size = 0;
            while (size < BlockSize) {
                if (suffix >= 0) {
                    data[4 + size++] = (byte)suffix;
                    suffix = -1;
                    continue;
                }
                int value = lookahead >= 0 ? lookahead : input.ReadByte();
                if (value < 0) break;
                lookahead = -1;
                if (value == 13) {
                    lookahead = input.ReadByte();
                    suffix = lookahead == 10 ? 10 : 0;
                    if (lookahead == 10) lookahead = -1;
                } else if (value == 10) {
                    value = 13;
                    suffix = 10;
                }
                data[4 + size++] = (byte)value;
            }
            return size;
        }

        internal long Upload(Stream input, byte[] start) {
            if (start != null) Exchange(start, start.Length, Ack, 0);
            byte[] data = Header(Data, 0, BlockSize + 4);
            long bytes = 0;
            int block = 1, lookahead = -1, suffix = -1;
            while (true) {
                stop.ThrowIfCancellationRequested();
                int size = netascii ? ReadNetasciiBlock(input, data, ref lookahead, ref suffix) : ReadOctetBlock(input, data);
                Word(data, 2, block);
                Exchange(data, size + 4, Ack, block);
                bytes += size;
                if (size < BlockSize) return bytes;
                block = (block + 1) & 65535;
            }
        }

        internal long DownloadFile(string path, byte[] start, bool overwrite, Func<string> destination,
            CancellationToken finalAckStop, bool privateStaging = true) {
            string temp = Client.TemporaryPath(Path.GetDirectoryName(path));
            var output = privateStaging ? LocalFile.CreatePrivate(temp) :
                new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            try {
                using (output) {
                    return Download(output, start, () => {
                        output.Dispose();
                        LocalFile.Publish(temp, destination(), overwrite);
                    }, finalAckStop);
                }
            } finally { File.Delete(temp); }
        }

        private int DecodeNetasciiBlock(int size, byte[] decoded, ref bool pendingCr) {
            int count = 0;
            for (int i = 4; i < size + 4; i++) {
                byte value = packet[i];
                if (pendingCr) {
                    pendingCr = false;
                    if (value == 10) {
                        Array.Copy(LocalNewline, 0, decoded, count, LocalNewline.Length);
                        count += LocalNewline.Length;
                    } else if (value == 0) {
                        decoded[count++] = 13;
                    } else {
                        throw new TftpError(4, "Invalid netascii carriage return sequence.");
                    }
                } else if (value == 13) {
                    pendingCr = true;
                } else {
                    decoded[count++] = value;
                }
            }
            if (size < BlockSize && pendingCr) throw new TftpError(4, "Incomplete netascii carriage return sequence.");
            return count;
        }

        private long Download(Stream output, byte[] start, Action commit, CancellationToken finalAckStop) {
            long bytes = 0;
            int block = 1;
            byte[] ack = Header(Ack, 0, 4);
            byte[] outbound = start ?? ack;
            // A newline split across packets may produce one more local byte than the current payload.
            byte[] decoded = netascii ? new byte[BlockSize + LocalNewline.Length - 1] : null;
            bool pendingCr = false;
            while (true) {
                int length = Exchange(outbound, outbound.Length, Data, block, bytes != 0);
                int size = length - 4;
                if (netascii) output.Write(decoded, 0, DecodeNetasciiBlock(size, decoded, ref pendingCr));
                else output.Write(packet, 4, size);
                bytes += size;
                Word(ack, 2, block);
                if (size < BlockSize) break;
                outbound = ack;
                block = (block + 1) & 65535;
            }
            output.Flush();
            stop.ThrowIfCancellationRequested();
            commit();
            socket.SendTo(ack, SocketFlags.None, peer);
            // Cover a peer's 60-second block timeout while releasing the completed transfer's worker.
            if (FinalAckSlots.Wait(0)) {
                finalAckOwnsSocket = true;
                _ = RepeatFinalAck(ack, block, finalAckStop);
            } else {
                var timer = Stopwatch.StartNew();
                try {
                    bool duplicate;
                    while (Receive(timer, 6000, Data, block, false, out duplicate) >= 0)
                        socket.SendTo(ack, SocketFlags.None, peer);
                } catch (TftpError) { }
                catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
            }
            return bytes;
        }

        private async Task RepeatFinalAck(byte[] ack, int block, CancellationToken finalAckStop) {
            try {
                using (var grace = CancellationTokenSource.CreateLinkedTokenSource(finalAckStop)) {
                    grace.CancelAfter(TimeSpan.FromSeconds(61));
                    using (grace.Token.Register(socket.Dispose)) {
                        while (!grace.IsCancellationRequested) {
                            var sender = new IPEndPoint(AnyAddress(peer.AddressFamily), 0);
                            var retry = await socket.ReceiveFromAsync(new ArraySegment<byte>(packet), SocketFlags.None, sender).ConfigureAwait(false);
                            int length = retry.ReceivedBytes;
                            if (peer.Equals(retry.RemoteEndPoint) && length >= 4 && length < BlockSize + 4 &&
                                Word(packet, 0) == Data && Word(packet, 2) == block)
                                socket.SendTo(ack, SocketFlags.None, peer);
                        }
                    }
                }
            } catch (SocketException) { }
            catch (ObjectDisposedException) { }
            finally {
                socket.Dispose();
                FinalAckSlots.Release();
            }
        }

        public void Dispose() { if (!finalAckOwnsSocket) socket.Dispose(); }
    }

    public static class Client {
        private static async Task<T> WaitForIo<T>(Task<T> io, int milliseconds, CancellationToken stop, string message) {
            using (var timer = CancellationTokenSource.CreateLinkedTokenSource(stop)) {
                if (await Task.WhenAny(io, Task.Delay(milliseconds, timer.Token)).ConfigureAwait(false) == io) {
                    timer.Cancel();
                    return await io.ConfigureAwait(false);
                }
            }
            _ = io.ContinueWith(task => { _ = task.Exception; }, CancellationToken.None,
                TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            stop.ThrowIfCancellationRequested();
            throw new TimeoutException(message);
        }

        private static Transfer Open(string server, int port, bool netascii, int timeout, int retries, CancellationToken stop) {
            stop.ThrowIfCancellationRequested();
            IPAddress address = StrictNetworkInput.Parse(server, "-Server", allowHostname: true);
            if (address == null) {
                var addresses = WaitForIo(Dns.GetHostAddressesAsync(server.Trim()), 10000, stop,
                    "TFTP server name resolution timed out.").GetAwaiter().GetResult();
                address = Array.Find(addresses, a => a.AddressFamily == AddressFamily.InterNetwork) ??
                    Array.Find(addresses, a => a.AddressFamily == AddressFamily.InterNetworkV6);
                if (address == null) throw new ArgumentException("No IP address found for " + server + ".");
            }
            if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
            byte first = address.GetAddressBytes()[0];
            if (address.Equals(Transfer.AnyAddress(address.AddressFamily)) || address.Equals(IPAddress.Broadcast) ||
                address.IsIPv6Multicast || (address.AddressFamily == AddressFamily.InterNetwork && first >= 224))
                throw new ArgumentException("Specify a unicast TFTP server address.");
            return new Transfer(new IPEndPoint(Transfer.AnyAddress(address.AddressFamily), 0),
                new IPEndPoint(address, port), true, netascii, timeout, retries, stop);
        }

        private static long Get(string server, int port, string name, string path, bool netascii, bool overwrite, int timeout, int retries,
            CancellationToken stop, CancellationToken finalAckStop) {
            byte[] request = Transfer.Request(Transfer.Read, name, netascii);
            if (!overwrite && File.Exists(path)) throw new IOException("Destination already exists: " + path);
            using (var transfer = Open(server, port, netascii, timeout, retries, stop)) {
                try { return transfer.DownloadFile(path, request, overwrite, () => path, finalAckStop); }
                catch (TftpError error) when (!error.FromPeer) {
                    transfer.Fail(error.Code, error.Message);
                    throw;
                }
            }
        }

        private static long Put(string server, int port, string name, Stream input, bool netascii, int timeout, int retries, CancellationToken stop) {
            byte[] request = Transfer.Request(Transfer.Write, name, netascii);
            using (var transfer = Open(server, port, netascii, timeout, retries, stop))
                return transfer.Upload(input, request);
        }

        public static Task<long> StartFileTransfer(string server, int port, string name, string path, bool netascii, bool upload, bool overwrite,
            int timeout, int retries, CancellationToken stop) {
            return Task.Run(async () => {
                if (upload) {
                    stop.ThrowIfCancellationRequested();
                    using (var input = LocalFile.OpenRead(path, true)) return Put(server, port, name, input, netascii, timeout, retries, stop);
                }
                long bytes = Get(server, port, name, path, netascii, overwrite, timeout, retries, stop, stop);
                // Allow the first retry at the default timeout even when a one-shot shell exits immediately.
                try { await Task.Delay(2000, stop).ConfigureAwait(false); }
                catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
                return bytes;
            }, stop);
        }

        internal const string TempPrefix = ".network-tools-tftp-";
        internal static string TemporaryPath(string directory) { return Path.Combine(directory, TempPrefix + Guid.NewGuid().ToString("N")); }

        public static string WebDownloadPath(string destination, string name, bool endsInSeparator) {
            bool directory = Directory.Exists(destination);
            if (!directory && (endsInSeparator || !Directory.Exists(Path.GetDirectoryName(destination))))
                throw new DirectoryNotFoundException("Choose an existing folder for the download.");
            string basename = directory ? name.Substring(Math.Max(name.LastIndexOf('/'), name.LastIndexOf('\\')) + 1) :
                Path.GetFileName(destination);
            try { LocalFile.ValidateFilePart(basename); }
            catch (TftpError) { throw new ArgumentException("Specify a valid local filename."); }
            return directory ? Path.Combine(destination, basename) : destination;
        }

        public static Task<long> StartWebTransfer(string server, int port, string name, string path, Stream upload, long length,
            TaskCompletionSource<bool> staged, bool netascii, bool overwrite, CancellationToken stop, CancellationToken shutdown) {
            Transfer.Request(upload == null ? Transfer.Read : Transfer.Write, name, netascii);
            return Task.Run(async () => {
                if (upload == null) return Get(server, port, name, path, netascii, overwrite, 1000, 4, stop, shutdown);
                string temp = TemporaryPath(path);
                var stream = LocalFile.CreatePrivate(temp);
                try {
                    using (stream) {
                        var buffer = new byte[81920];
                        long remaining = length;
                        while (remaining > 0) {
                            stop.ThrowIfCancellationRequested();
                            var readTask = upload.ReadAsync(buffer, 0, (int)Math.Min(buffer.Length, remaining), stop);
                            int read = await WaitForIo(readTask, 30000, stop, "Browser upload stalled.").ConfigureAwait(false);
                            if (read == 0) throw new IOException("Incomplete browser upload.");
                            await stream.WriteAsync(buffer, 0, read, stop).ConfigureAwait(false);
                            remaining -= read;
                        }
                        stream.Position = 0;
                        staged.SetResult(true);
                        return Put(server, port, name, stream, netascii, 1000, 4, stop);
                    }
                } finally { File.Delete(temp); }
            }, stop);
        }
    }

    public sealed class Server : IDisposable {
        private readonly Socket listener;
        private readonly string root, singleFile;
        private readonly bool allowWrite;
        private readonly int timeout, retries;
        private readonly CancellationTokenSource shutdown;
        private readonly CancellationToken stop;
        private readonly Dictionary<IPEndPoint, Task> transfers = new Dictionary<IPEndPoint, Task>();
        private readonly ConcurrentQueue<Result> events = new ConcurrentQueue<Result>();
        private readonly Task worker;

        public sealed class Result {
            public DateTime Time { get; } = DateTime.UtcNow;
            public string Operation { get; internal set; }
            public string RemoteFile { get; internal set; }
            public string Peer { get; internal set; }
            public long Bytes { get; internal set; }
            public string Status { get; internal set; }
        }

        public IPEndPoint Endpoint { get; }

        public Server(string path, IPAddress address, int port, bool allowWrite, int timeout, int retries,
            CancellationToken token, uint[] bindIdentity) {
            if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
            if (address.Equals(Transfer.AnyAddress(address.AddressFamily)))
                throw new ArgumentException("Specify one local interface address for the TFTP server.");
            Socket elevatedListener = null;
            try {
                token.ThrowIfCancellationRequested();
                if (bindIdentity != null) {
                    elevatedListener = Transfer.OpenSocket(new IPEndPoint(address, port));
                    LocalFile.DropBindPrivileges(bindIdentity);
                }
                if (Directory.Exists(path)) root = LocalFile.PhysicalDirectory(path);
                else if (File.Exists(path)) {
                    singleFile = Path.GetFileName(path);
                    root = LocalFile.PhysicalDirectory(Path.GetDirectoryName(path));
                }
                else throw new FileNotFoundException("Share path does not exist: " + path);
                if (allowWrite && singleFile != null) throw new ArgumentException("Uploads require a folder share.");
                CheckShareRoot(root);
                if (singleFile != null) Resolve(singleFile, false);
                this.allowWrite = allowWrite;
                this.timeout = timeout;
                this.retries = retries;
                listener = elevatedListener ?? Transfer.OpenSocket(new IPEndPoint(address, port));
            } catch {
                elevatedListener?.Dispose();
                throw;
            }
            Endpoint = (IPEndPoint)listener.LocalEndPoint;
            shutdown = CancellationTokenSource.CreateLinkedTokenSource(token);
            stop = shutdown.Token;
            worker = Task.Factory.StartNew(Listen, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        }

        public static UdpClient BindUdpListener(IPAddress address, int port, uint[] identity) {
            var udp = new UdpClient(new IPEndPoint(address, port));
            try {
                LocalFile.DropBindPrivileges(identity);
                return udp;
            } catch {
                udp.Dispose();
                throw;
            }
        }

        public static CancellationTokenSource StopWhenInputCloses(AutoResetEvent sendEarly) {
            var cancellation = new CancellationTokenSource();
            _ = Task.Run(() => {
                try {
                    while (Console.In.ReadLine() == "send-early" && sendEarly != null) sendEarly.Set();
                } catch (ObjectDisposedException) { }
                finally {
                    try { cancellation.Cancel(); } catch (ObjectDisposedException) { }
                }
            });
            return cancellation;
        }

        private static void CheckShareRoot(string path) {
            for (var directory = new DirectoryInfo(path); directory != null; directory = directory.Parent) {
                if ((directory.Attributes & FileAttributes.ReparsePoint) != 0)
                    throw new TftpError(2, "The share path contains a symbolic link or reparse point.");
            }
        }

        private string Resolve(string name, bool write) {
            if (singleFile != null && !String.Equals(singleFile, name, StringComparison.Ordinal))
                throw new TftpError(1, "File not found.");
            string path = root;
            CheckShareRoot(path);
            string[] parts = name.Split('/');
            for (int i = 0; i < parts.Length; i++) {
                string part = parts[i];
                LocalFile.ValidateFilePart(part);
                path = Path.Combine(path, part);
                bool leaf = i == parts.Length - 1;
                FileAttributes attributes;
                try { attributes = File.GetAttributes(path); }
                catch (FileNotFoundException) when (write && leaf) { return path; }
                if ((attributes & (FileAttributes.ReparsePoint | FileAttributes.Device)) != 0)
                    throw new TftpError(2, "Symbolic links, reparse points, and devices are outside the share.");
                bool directory = (attributes & FileAttributes.Directory) != 0;
                if (leaf && write) throw new TftpError(6, "File already exists.");
                if (leaf == directory) throw new TftpError(1, "File not found.");
            }
            return path;
        }

        private void Listen() {
            var buffer = new byte[65536];
            var local = (IPEndPoint)listener.LocalEndPoint;
            var finished = new List<IPEndPoint>();
            EndPoint sender = new IPEndPoint(Transfer.AnyAddress(local.AddressFamily), 0);
            try {
                while (true) {
                    stop.ThrowIfCancellationRequested();
                    int length = Transfer.ReceivePacket(listener, buffer, ref sender, Stopwatch.StartNew(), 100, stop);
                    if (length < 2) continue;
                    int opcode = Transfer.Word(buffer, 0);
                    if (opcode != Transfer.Read && opcode != Transfer.Write) continue;
                    var peer = (IPEndPoint)sender;
                    finished.Clear();
                    foreach (var t in transfers) if (t.Value.IsCompleted) finished.Add(t.Key);
                    foreach (var key in finished) transfers.Remove(key);
                    if (transfers.ContainsKey(peer) || transfers.Count >= 16) continue;
                    string name, mode;
                    if (!Transfer.TryReadRequest(buffer, length, out name, out mode)) continue;
                    transfers.Add(peer, Task.Run(() => Serve(local.Address, peer, opcode, name, mode)));
                }
            } catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
            finally {
                shutdown.Cancel();
                foreach (var t in transfers.Values) t.GetAwaiter().GetResult();
            }
        }

        private void Serve(IPAddress local, IPEndPoint peer, int operation, string name, string mode) {
            bool write = operation == Transfer.Write;
            bool netascii = String.Equals(mode, "netascii", StringComparison.OrdinalIgnoreCase);
            var result = new Result { Operation = write ? "Upload" : "Download", RemoteFile = Transfer.DisplayText(name), Peer = peer.ToString() };
            try {
                using (var transfer = new Transfer(new IPEndPoint(local, 0), peer, false, netascii, timeout, retries, stop)) {
                    try {
                        if (!netascii && !String.Equals(mode, "octet", StringComparison.OrdinalIgnoreCase))
                            throw new TftpError(4, "Use octet (binary) or netascii (ASCII text) mode.");
                        if (write && !allowWrite) throw new TftpError(2, "The share is read-only.");
                        string path = Resolve(name, write);
                        if (write) {
                            result.Bytes = transfer.DownloadFile(path, null, false, () => Resolve(name, true), stop, false);
                        } else {
                            using (var input = LocalFile.OpenRead(path)) result.Bytes = transfer.Upload(input, null);
                        }
                        result.Status = "Completed";
                    } catch (TftpError error) {
                        // Incoming ERROR packets terminate the transfer without a reply.
                        if (!error.FromPeer) transfer.Fail(error.Code, error.Message);
                        result.Status = error.Message;
                    } catch (FileNotFoundException) { transfer.Fail(1, "File not found."); result.Status = "File not found."; }
                    catch (DirectoryNotFoundException) { transfer.Fail(1, "Folder not found."); result.Status = "Folder not found."; }
                    catch (UnauthorizedAccessException) { transfer.Fail(2, "Access denied."); result.Status = "Access denied."; }
                    catch (IOException) { transfer.Fail(0, "File I/O failed."); result.Status = "File I/O failed."; }
                }
            } catch (OperationCanceledException) when (stop.IsCancellationRequested) { result.Status = "Stopped."; }
            catch (TimeoutException) { result.Status = "Timed out."; }
            catch (SocketException) { result.Status = "Socket error."; }
            if (events.Count < 256) events.Enqueue(result);
        }

        public Result NextEvent() {
            if (worker.IsFaulted) worker.GetAwaiter().GetResult();
            Result result;
            return events.TryDequeue(out result) ? result : null;
        }

        public void Dispose() {
            shutdown.Cancel();
            try { worker.GetAwaiter().GetResult(); }
            finally { listener.Dispose(); shutdown.Dispose(); }
        }
    }
}
'@

function Initialize-Tftp {
    $source = $script:TftpSource + [Environment]::NewLine +
        $script:NetworkInputSource.Replace('namespace NetworkTools', 'namespace __TFTP_NAMESPACE__')
    $hash = [Security.Cryptography.SHA256]::Create()
    try { $digest = $hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($source)) }
    finally { $hash.Dispose() }
    $namespace = 'NetworkTools.Tftp.N' + ([BitConverter]::ToString($digest, 0, 8) -replace '-', '')
    $typeName = "$namespace.Client"
    if (!($typeName -as [type])) {
        $compileLock = [string]::Intern($typeName)
        [Threading.Monitor]::Enter($compileLock)
        try {
            if (!($typeName -as [type])) { Add-Type -TypeDefinition ($source.Replace('__TFTP_NAMESPACE__', $namespace)) -ErrorAction Stop }
        } finally { [Threading.Monitor]::Exit($compileLock) }
    }
    $namespace
}

function Start-TftpServer {
    <#
    .SYNOPSIS
    Serves a local file or folder over TFTP.
    .DESCRIPTION
    Runs until stopped and returns a listening record followed by transfer results.
    A folder serves files by relative path. A file share serves that file by its name.
    The client selects octet (binary) or netascii (ASCII text) for each transfer.
    The byte count reports how much file data was transferred.
    .PARAMETER LocalAddress
    One interface address to bind. Defaults to 127.0.0.1. Specify a LAN address to serve other devices.
    .PARAMETER Port
    UDP request port. Defaults to 69. Use 0 for an OS-assigned port.
    .PARAMETER AllowWrite
    Allow new files to be uploaded to an existing folder. Existing files are preserved.
    .EXAMPLE
    Start-TftpServer ./images -LocalAddress 192.0.2.10
    .EXAMPLE
    Start-TftpServer ./firmware.bin -Port 6969
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position=0)][ValidateNotNullOrEmpty()][string]$Path,
        [string]$LocalAddress = '127.0.0.1',
        [ValidateRange(0,65535)][int]$Port = 69,
        [switch]$AllowWrite,
        [ValidateRange(100,60000)][int]$TimeoutMs = 1000,
        [ValidateRange(0,20)][int]$Retries = 4,
        [Parameter(DontShow)][Threading.CancellationToken]$StopToken = [Threading.CancellationToken]::None,
        [Parameter(DontShow)][uint32[]]$BindIdentity
    )

    $localIp = ConvertTo-NetworkInput $LocalAddress '-LocalAddress'
    $pathOnDisk = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    $namespace = Initialize-Tftp
    $serverType = "$namespace.Server" -as [type]
    try {
        $server = $serverType::new($pathOnDisk, $localIp, $Port, $AllowWrite.IsPresent, $TimeoutMs, $Retries, $StopToken, $BindIdentity)
    } catch {
        $cause = $_.Exception.GetBaseException()
        if ($Port -gt 0 -and $cause -is [Net.Sockets.SocketException] -and
            $cause.SocketErrorCode -eq [Net.Sockets.SocketError]::AddressAlreadyInUse) {
            $message = "TFTP could not start because UDP port $Port on $LocalAddress is already in use. Stop the other listener or choose a different port. Port 0 picks a free port automatically."
            throw [InvalidOperationException]::new($message, $cause)
        }
        if ($IsLinux -and $Port -gt 0 -and $cause -is [Net.Sockets.SocketException] -and
            $cause.SocketErrorCode -eq [Net.Sockets.SocketError]::AccessDenied) {
            $access = Get-UdpServerBindAccess
            if (!$access.available -and $Port -lt $access.firstUnprivilegedPort) {
                throw [UnauthorizedAccessException]::new((Get-UdpServerBindMessage $Port $access.firstUnprivilegedPort), $cause)
            }
        }
        throw
    }
    try {
        [pscustomobject]@{
            Time = [datetime]::UtcNow
            Operation = 'Listen'
            RemoteFile = $pathOnDisk
            Peer = $server.Endpoint.ToString()
            Bytes = $null
            Status = if ($AllowWrite) { 'Listening (read/write)' } else { 'Listening (read-only)' }
            Port = $server.Endpoint.Port
        }
        while (!$StopToken.IsCancellationRequested) {
            $activity = $server.NextEvent()
            if ($activity) { $activity } else { Start-Sleep -Milliseconds 50 }
        }
    } finally {
        $server.Dispose()
    }
    while ($activity = $server.NextEvent()) { $activity }
}

function Get-TftpFileName {
    param([string]$Path)

    $name = ($Path -split '[/\\]')[-1]
    if (!$name -or $name -in '.', '..' -or $name.IndexOfAny([IO.Path]::GetInvalidFileNameChars()) -ge 0) {
        throw 'Specify a valid local filename.'
    }
    $name
}

function Invoke-TftpTransfer {
    param([string]$Server, [int]$Port, [string]$Action, [string]$Source, [string]$Destination,
        [string]$Mode, [bool]$Force, [int]$TimeoutMs, [int]$Retries)

    if (!$Server) { throw 'Specify a TFTP server first.' }
    if (!$Source) { throw "Specify a source filename for $Action." }
    $namespace = Initialize-Tftp
    $client = "$namespace.Client" -as [type]
    $upload = $Action -eq 'put'
    if (!$upload) {
        $remoteFile = $Source
        if (!$Destination) { $Destination = Get-TftpFileName $Source }
        $localFile = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Destination)
        if ([IO.Directory]::Exists($localFile)) { $localFile = Join-Path $localFile (Get-TftpFileName $Source) }
    } else {
        if ($Force) { throw '-Force applies to downloads.' }
        $localFile = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Source)
        $remoteFile = if ($Destination) { $Destination } else { [IO.Path]::GetFileName($localFile) }
    }
    $stop = [Threading.CancellationTokenSource]::new()
    $transfer = $null
    try {
        $transfer = $client::StartFileTransfer($Server, $Port, $remoteFile, $localFile, ($Mode -eq 'netascii'), $upload, $Force, $TimeoutMs, $Retries, $stop.Token)
        while (!$transfer.IsCompleted) { Start-Sleep -Milliseconds 50 }
        $size = $transfer.GetAwaiter().GetResult()
    } finally {
        if ($transfer -and !$transfer.IsCompleted) {
            $stop.Cancel()
            try { [void]$transfer.Wait(1500) } catch {}
        }
        $stop.Dispose()
    }
    [pscustomobject]@{
        Operation = $Action.ToLowerInvariant()
        Server = $Server
        Port = $Port
        RemoteFile = $remoteFile
        LocalFile = $localFile
        Bytes = $size
    }
}

function Split-TftpCommand {
    param([string]$Line)

    $words = [regex]::Matches($Line, '\G\s*(?:"((?:[^"]|"")*)"|''((?:[^'']|'''')*)''|([^\s"'']+))(?=\s|$)')
    $end = if ($words.Count) { $words[-1].Index + $words[-1].Length } else { 0 }
    if ($Line.Substring($end).Trim()) { throw 'Use matching quotes around filenames with spaces.' }
    foreach ($word in $words) {
        if ($word.Groups[1].Success) { $word.Groups[1].Value.Replace('""', '"') }
        elseif ($word.Groups[2].Success) { $word.Groups[2].Value.Replace("''", "'") }
        else { $word.Groups[3].Value }
    }
}

function Invoke-TftpClient {
    <#
    .SYNOPSIS
    Downloads and uploads files over TFTP.
    .DESCRIPTION
    Use get or put for one transfer. Omit the action for an interactive prompt.
    Downloads preserve existing files unless -Force is set. The byte count reports how much file data was transferred.
    .PARAMETER Source
    Remote filename for get, local filename for put.
    .PARAMETER Destination
    Local filename or directory for get, remote filename for put. Defaults to the source basename.
    .PARAMETER Mode
    Defaults to octet for byte-for-byte transfers. Use netascii for ASCII text so line endings match the receiving computer.
    At the interactive prompt, enter mode to show the current mode or mode netascii to switch to text mode.
    .EXAMPLE
    Invoke-TftpClient router.example get images/router.bin ./router.bin
    .EXAMPLE
    Invoke-TftpClient 192.0.2.10 put ./backup.cfg backups/router.cfg -Port 6969 -Mode netascii
    .EXAMPLE
    Invoke-TftpClient router.example
    #>
    [CmdletBinding()]
    param(
        [Parameter(Position=0)][ValidateNotNullOrEmpty()][string]$Server,
        [Parameter(Position=1)][ValidateSet('get','put')][string]$Action,
        [Parameter(Position=2)][ValidateNotNullOrEmpty()][string]$Source,
        [Parameter(Position=3)][ValidateNotNullOrEmpty()][string]$Destination,
        [ValidateRange(1,65535)][int]$Port = 69,
        [ValidateRange(100,60000)][int]$TimeoutMs = 1000,
        [ValidateRange(0,20)][int]$Retries = 4,
        [switch]$Force,
        [ValidateSet('octet','netascii')][string]$Mode = 'octet'
    )

    $ErrorActionPreference = 'Stop'
    if ($Server) { $null = ConvertTo-NetworkInput $Server '-Server' -AllowHostname }
    if ($Action) {
        Invoke-TftpTransfer $Server $Port $Action $Source $Destination $Mode $Force.IsPresent $TimeoutMs $Retries
        return
    }
    if ($Source -or $Destination) { throw 'Specify get or put with a source filename.' }

    $Mode = $Mode.ToLowerInvariant()
    $help = @(
        'connect HOST [PORT]'
        'get REMOTE [LOCAL]'
        'put LOCAL [REMOTE]'
        'mode [octet|netascii]'
        'status'
        'help'
        'quit'
    ) -join [Environment]::NewLine
    Write-Host $help
    while ($true) {
        $prompt = if ($Server) { "tftp [$($Server):$Port]" } else { 'tftp' }
        $line = Read-Host $prompt
        if ($null -eq $line) { return }
        try {
            $words = @(Split-TftpCommand $line)
            if (!$words.Count) { continue }
            switch ($words[0]) {
                { $_ -in 'quit','exit' } { return }
                { $_ -in 'help','?' } { Write-Host $help; break }
                'status' {
                    if ($Server) { Write-Host "Server $Server, UDP port $Port" }
                    else { Write-Host 'No server selected.' }
                    Write-Host "Mode $Mode"
                    break
                }
                'mode' {
                    if ($words.Count -gt 2 -or ($words.Count -eq 2 -and $words[1] -notin 'octet','netascii')) {
                        throw 'Usage: mode [octet|netascii]'
                    }
                    if ($words.Count -eq 2) { $Mode = $words[1].ToLowerInvariant() }
                    Write-Host "Mode $Mode"
                    break
                }
                'connect' {
                    if ($words.Count -notin 2,3 -or !$words[1]) { throw 'Usage: connect HOST [PORT]' }
                    $newPort = 69
                    if ($words.Count -eq 3 -and (![int]::TryParse($words[2], [ref]$newPort) -or $newPort -lt 1 -or $newPort -gt 65535)) {
                        throw 'Port must be between 1 and 65535.'
                    }
                    $null = ConvertTo-NetworkInput $words[1] 'connect HOST' -AllowHostname
                    $Server = $words[1]
                    $Port = $newPort
                    break
                }
                { $_ -in 'get','put' } {
                    if ($words.Count -notin 2,3) { throw "Usage: $($words[0]) SOURCE [DESTINATION]" }
                    $localOrRemote = if ($words.Count -eq 3) { $words[2] }
                    $overwrite = $words[0] -eq 'get' -and $Force.IsPresent
                    $result = Invoke-TftpTransfer $Server $Port $words[0] $words[1] $localOrRemote $Mode $overwrite $TimeoutMs $Retries
                    Write-Host "$($result.Bytes) bytes transferred ($($result.RemoteFile))."
                    break
                }
                default { throw 'Unknown command. Enter help for available commands.' }
            }
        } catch { Write-Warning $_.Exception.GetBaseException().Message }
    }
}

function Resolve-TftpWebPath {
    param([string]$Path)

    $provider = $null
    $drive = $null
    $fullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path, [ref]$provider, [ref]$drive)
    if ($provider.Name -ne 'FileSystem') { throw 'Choose a filesystem path.' }
    $fullPath
}

function Get-TftpWebDestination {
    param([string]$Path, [string]$RemoteFile)

    if ([string]::IsNullOrWhiteSpace($RemoteFile)) { throw 'Enter a remote file path.' }
    if ([string]::IsNullOrWhiteSpace($Path)) { throw 'Enter a local download path.' }
    $namespace = Initialize-Tftp
    $client = "$namespace.Client" -as [type]
    $client::WebDownloadPath((Resolve-TftpWebPath $Path), $RemoteFile, ($Path -match '[/\\]$'))
}

function Get-TftpPathListing {
    param([string]$Path, [bool]$IncludeFiles, [bool]$Locations, [int]$Offset)

    $currentFolder = $ExecutionContext.SessionState.Path.CurrentFileSystemLocation.ProviderPath
    if ($Locations) {
        $roots = if ($IsWindows) {
            foreach ($device in [IO.DriveInfo]::GetDrives()) {
                if ($device.DriveType -ne [IO.DriveType]::Network -and $device.IsReady) { $device.RootDirectory.FullName }
            }
        } else { '/' }
        $choices = @($currentFolder; [Environment]::GetFolderPath('UserProfile'); $roots)
        return @{
            path = $null; parent = $null; nextOffset = $null
            entries = @(foreach ($choice in ($choices | Where-Object { $_ } | Select-Object -Unique)) {
                if ($IsWindows -and ($choice.StartsWith('\\') -or
                    [IO.DriveInfo]::new([IO.Path]::GetPathRoot($choice)).DriveType -eq [IO.DriveType]::Network)) { continue }
                @{ name = $choice; path = $choice; directory = $true }
            })
        }
    }

    $fullPath = if ($Path) { Resolve-TftpWebPath $Path } else { $currentFolder }
    if ($IsWindows -and ($fullPath.StartsWith('\\') -or
        [IO.DriveInfo]::new([IO.Path]::GetPathRoot($fullPath)).DriveType -eq [IO.DriveType]::Network)) {
        throw 'Choose a folder on a local drive.'
    }
    if ([IO.File]::Exists($fullPath)) { $fullPath = [IO.Path]::GetDirectoryName($fullPath) }
    $directory = [IO.DirectoryInfo]::new($fullPath)
    if (!$directory.Exists) { throw 'This folder is unavailable. Choose a different location.' }
    $pageSize = 200
    $items = if ($IncludeFiles) { $directory.EnumerateFileSystemInfos() } else { $directory.EnumerateDirectories() }
    $page = @($items | Sort-Object @{ Expression = { $_ -isnot [IO.DirectoryInfo] } }, Name |
        Select-Object -Skip $Offset -First ($pageSize + 1))
    @{
        path = $directory.FullName
        parent = if ($directory.Parent) { $directory.Parent.FullName }
        nextOffset = if ($page.Count -gt $pageSize) { $Offset + $pageSize }
        entries = @(foreach ($item in ($page | Select-Object -First $pageSize)) {
            @{ name = $item.Name; path = $item.FullName; directory = $item -is [IO.DirectoryInfo] }
        })
    }
}

#endregion TFTP
