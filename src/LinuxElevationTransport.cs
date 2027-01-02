namespace NetworkTools.Elevation
{
    using System;
    using System.Collections.Generic;
    using System.ComponentModel;
    using System.Diagnostics;
    using System.IO;
    using System.Linq;
    using System.Net.Sockets;
    using System.Runtime.InteropServices;
    using System.Threading;
    using System.Threading.Tasks;
    using Microsoft.Win32.SafeHandles;

    internal static class LinuxElevationSocket
    {
        internal sealed class Connection : NetworkStream
        {
            internal Socket Channel { get; }
            internal Connection(Socket socket) : base(socket, true) { Channel = socket; }
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct Credentials { internal int Pid; internal uint User, Group; }

        [DllImport("libc", SetLastError = true)]
        static extern int getsockopt(SafeSocketHandle socket, int level, int option, out Credentials value, ref uint length);

        [DllImport("libc", SetLastError = true)]
        static extern int mkdir(string path, uint mode);
        [DllImport("libc", SetLastError = true)]
        static extern int open(string path, int flags);

        [DllImport("libc")]
        internal static extern uint geteuid();
        [DllImport("libc")]
        static extern int tcgetpgrp(int fd);
        [DllImport("libc")]
        static extern int getpgrp();

        internal static bool HasForegroundTerminal() => tcgetpgrp(0) == getpgrp();

        internal static string CreateDirectory()
        {
            string name = Path.Combine("/tmp", "network-tools-" + Guid.NewGuid().ToString("N"));
            if (mkdir(name, 448) != 0) throw new IOException("Could not create a private elevation socket directory.", new Win32Exception());
            return name;
        }

        internal static void RemoveDirectory(string name)
        {
            foreach (string role in new[] { "packet", "bind" }) RemoveWorkerFiles(name, role);
            Directory.Delete(name);
        }

        internal static void RemoveWorkerFiles(string directory, string role)
        {
            foreach (string extension in new[] { ".owner", ".worker", ".error" })
                File.Delete(Path.Combine(directory, role + extension));
        }

        internal static bool IsProcessRunning(int pid)
        {
            try
            {
                string status = File.ReadAllText("/proc/" + pid + "/stat");
                int name = status.LastIndexOf(')');
                return name >= 0 && status.Length > name + 2 && status[name + 2] != 'Z';
            }
            catch (FileNotFoundException) { return false; }
            catch (DirectoryNotFoundException) { return false; }
        }

        internal static string ReadWorkerError(string path)
        {
            const int maxBytes = 4096;
            FileAttributes attributes;
            try { attributes = File.GetAttributes(path); }
            catch (IOException) { return ""; }
            catch (UnauthorizedAccessException) { return ""; }
            if ((attributes & (FileAttributes.ReparsePoint | FileAttributes.Directory | FileAttributes.Device)) != 0)
                return "";
            // Linux O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC. The descriptor cannot follow a replaced symlink.
            int fd = open(path, 0x800 | 0x20000 | 0x80000);
            if (fd < 0) return "";
            using var handle = new SafeFileHandle((IntPtr)fd, true);
            using var stream = new FileStream(handle, FileAccess.Read);
            var bytes = new byte[maxBytes];
            int count = stream.Read(bytes, 0, bytes.Length);
            return System.Text.Encoding.UTF8.GetString(bytes, 0, count).Trim();
        }

        internal static void Expect(Socket socket, int pid, uint uid)
        {
            uint length = (uint)Marshal.SizeOf<Credentials>();
            if (getsockopt(socket.SafeHandle, 1, 17, out var peer, ref length) != 0 ||
                length != Marshal.SizeOf<Credentials>() || peer.Pid != pid || peer.User != uid)
                throw new IOException("Unexpected process for the Linux network access channel.");
        }

        internal static Socket Listen(string path, int backlog)
        {
            var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            try
            {
                socket.Bind(new UnixDomainSocketEndPoint(path));
                socket.Listen(backlog);
                return socket;
            }
            catch { socket.Dispose(); throw; }
        }

        internal static async Task<Connection> Connect(string path, int pid, uint uid, CancellationToken stop)
        {
            var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            try
            {
                using var closing = stop.Register(socket.Dispose);
                await socket.ConnectAsync(new UnixDomainSocketEndPoint(path)).ConfigureAwait(false);
                Expect(socket, pid, uid);
                return new Connection(socket);
            }
            catch
            {
                socket.Dispose();
                stop.ThrowIfCancellationRequested();
                throw;
            }
        }

        internal static async Task<Socket> Accept(Socket listener, CancellationToken stop)
        {
            using var closing = stop.Register(listener.Dispose);
            try { return await listener.AcceptAsync().ConfigureAwait(false); }
            catch { stop.ThrowIfCancellationRequested(); throw; }
        }

        internal static async Task Handshake(Stream stream, bool worker, CancellationToken stop)
        {
            byte[] version = { ElevationPipe.Version };
            if (worker) await stream.WriteAsync(version, 0, 1, stop).ConfigureAwait(false);
            version[0] = 0;
            if (!await ElevationPipe.ReadExact(stream, version, 1, stop).ConfigureAwait(false) ||
                version[0] != ElevationPipe.Version)
                throw new IOException("The Linux network access helper has an incompatible version.");
            if (!worker) await stream.WriteAsync(version, 0, 1, stop).ConfigureAwait(false);
        }
    }

    internal sealed class LinuxElevationTransport : IElevationTransport
    {
        // This fixed root bootstrap reads the existing caller identity. The module
        // and PowerShell paths are used only after setpriv removes uid 0.
        const string Bootstrap = @"
set -e
uid=$PKEXEC_UID
if [ -z ""$uid"" ]; then uid=$SUDO_UID; fi
case $uid in ''|0|*[!0-9]*) exit 125;; esac
owner=$1 dir=$2 pwsh=$3 entry=$4 packets=$5 ports=$6
actual= gid= groups=
while read -r name first effective saved filesystem; do
    case $name in
        Uid:) [ ""$first"" = ""$effective"" ] && [ ""$saved"" = ""$effective"" ] && [ ""$filesystem"" = ""$effective"" ] || exit 125; actual=$effective;;
        Gid:) [ ""$first"" = ""$effective"" ] && [ ""$saved"" = ""$effective"" ] && [ ""$filesystem"" = ""$effective"" ] || exit 125; gid=$effective;;
        Groups:)
            set -- $first $effective $saved $filesystem
            for group do
                case $group in ''|*[!0-9]*) exit 125;; esac
                if [ -n ""$groups"" ]; then groups=""$groups,$group""; else groups=$group; fi
            done;;
    esac
done < /proc/""$owner""/status
[ ""$actual"" = ""$uid"" ] && [ -n ""$gid"" ] || exit 125
group_option=--clear-groups
[ -z ""$groups"" ] || group_option=--groups=$groups
start_worker() {
    /usr/bin/setpriv --reuid=""$uid"" --regid=""$gid"" ""$group_option"" --reset-env --no-new-privs \
        --bounding-set=""-all,+$2"" --inh-caps=""-all,+$2"" --ambient-caps=""-all,+$2"" \
        /bin/sh -c 'log=$1; shift; exec ""$@"" 2>""$log""' network-tools ""$dir/$1.error"" \
        ""$pwsh"" -NoLogo -NoProfile -NonInteractive -File ""$entry"" -Directory ""$dir"" -OwnerPid ""$owner"" -Role ""$1"" \
        </dev/null >/dev/null &
    printf '%s %s\n' ""$1"" ""$!""
}
if [ ""$packets"" = 1 ]; then start_worker packet net_raw; fi
if [ ""$ports"" = 1 ]; then start_worker bind net_bind_service; fi
";

        sealed class Worker : IDisposable
        {
            internal readonly int Pid;
            internal readonly string Path;
            internal readonly NetworkStream Control;
            internal readonly CancellationTokenSource Lost = new CancellationTokenSource();
            internal Task Closed;

            internal Worker(int pid, string path, NetworkStream control) { Pid = pid; Path = path; Control = control; }

            internal async Task Watch(CancellationToken stop)
            {
                try { await Control.ReadAsync(new byte[1], 0, 1, stop).ConfigureAwait(false); }
                catch (Exception error) when (error is IOException || error is ObjectDisposedException || error is OperationCanceledException) { }
                finally { try { Lost.Cancel(); } catch (AggregateException) { } }
            }

            public void Dispose() => Control.Dispose();
        }

        readonly Dictionary<string, Worker> workers;
        readonly string directory;
        readonly uint uid;
        public string StoppedMessage => "The Linux network access helpers stopped.";
        internal string[] MissingWorkers => workers.Where(item => item.Value.Lost.IsCancellationRequested)
            .Select(item => item.Key).ToArray();

        LinuxElevationTransport(Dictionary<string, Worker> workers, string directory, uint uid)
        {
            this.workers = workers;
            this.directory = directory;
            this.uid = uid;
        }

        sealed class MissingPolkitAgentException : IOException
        {
            internal MissingPolkitAgentException(string message) : base(message) { }
        }

        internal static Task<IElevationTransport> Start(string launcher, string executable, string entry,
            bool packets, bool ports, bool terminalFallback, bool unattended, CancellationToken stop)
            // pkexec ties its lifetime to the Linux thread that starts it.
            => Task.Factory.StartNew(() =>
            {
                try { return StartCore(launcher, executable, entry, packets, ports, unattended, stop).GetAwaiter().GetResult(); }
                catch (MissingPolkitAgentException) when (terminalFallback && File.Exists("/usr/bin/sudo") &&
                    LinuxElevationSocket.HasForegroundTerminal())
                {
                    return StartCore("/usr/bin/sudo", executable, entry, packets, ports, unattended, stop).GetAwaiter().GetResult();
                }
            }, stop, TaskCreationOptions.LongRunning, TaskScheduler.Default);

        static async Task<IElevationTransport> StartCore(string launcher, string executable, string entry,
            bool packets, bool ports, bool unattended, CancellationToken stop)
        {
            if (!RuntimeInformation.IsOSPlatform(OSPlatform.Linux) || !Path.IsPathRooted(executable) ||
                !Path.IsPathRooted(entry) || (!packets && !ports)) throw new InvalidOperationException("Linux elevation is unavailable.");
            if (Environment.GetEnvironmentVariable("NETWORK_TOOLS_TEST_NO_ELEVATION") == "1")
                throw new InvalidOperationException("Real elevation is disabled for this test run.");
            bool desktop = launcher == "/usr/bin/pkexec";
            if (!desktop && launcher != "/usr/bin/sudo") throw new InvalidOperationException("Invalid Linux authorization launcher.");
            string directory = LinuxElevationSocket.CreateDirectory();
            var listeners = new Dictionary<string, Socket>();
            var workers = new Dictionary<string, Worker>();
            uint uid = LinuxElevationSocket.geteuid();
            try
            {
                if (packets) listeners.Add("packet", LinuxElevationSocket.Listen(Path.Combine(directory, "packet.owner"), 8));
                if (ports) listeners.Add("bind", LinuxElevationSocket.Listen(Path.Combine(directory, "bind.owner"), 8));
                var info = new ProcessStartInfo(launcher) { UseShellExecute = false, RedirectStandardOutput = true,
                    RedirectStandardError = desktop, WorkingDirectory = "/" };
                if (desktop) info.Environment["LC_ALL"] = "C";
                if (!desktop && unattended) info.ArgumentList.Add("-n");
                info.ArgumentList.Add(desktop ? "--disable-internal-agent" : "--");
                foreach (string argument in new[] { "/bin/sh", "-c", Bootstrap.Replace("\r\n", "\n"), "network-tools",
                    Process.GetCurrentProcess().Id.ToString(), directory, executable, entry, packets ? "1" : "0", ports ? "1" : "0" })
                    info.ArgumentList.Add(argument);
                using var process = Process.Start(info) ?? throw new IOException("Linux could not request network access approval.");
                using var startup = CancellationTokenSource.CreateLinkedTokenSource(stop);
                startup.CancelAfter(TimeSpan.FromSeconds(90));
                using var cancel = startup.Token.Register(() =>
                {
                    try { if (!process.HasExited) process.Kill(); }
                    catch (Exception error) when (error is Win32Exception || error is InvalidOperationException) { }
                });
                try
                {
                    Task<string> errorText = desktop ? process.StandardError.ReadToEndAsync() : Task.FromResult("");
                    var result = await process.StandardOutput.ReadToEndAsync().ConfigureAwait(false);
                    string detail = (await errorText.ConfigureAwait(false)).Trim();
                    if (!process.WaitForExit(2000)) throw new IOException("Linux elevation did not finish its approval step.");
                    startup.Token.ThrowIfCancellationRequested();
                    if (process.ExitCode != 0)
                    {
                        if (process.ExitCode == 126) throw new OperationCanceledException("Linux elevation was declined.");
                        if (desktop && (detail.IndexOf("no authentication agent found", StringComparison.OrdinalIgnoreCase) >= 0 ||
                            detail.IndexOf("No session for pid", StringComparison.OrdinalIgnoreCase) >= 0))
                            throw new MissingPolkitAgentException("Linux could not find a desktop polkit agent. " + detail);
                        throw new IOException(!desktop ? "Linux elevation was unavailable or denied. Check the terminal sudo policy." :
                            "Linux elevation was unavailable or denied. " + detail);
                    }
                    var pids = new Dictionary<string, int>();
                    foreach (string line in result.Split('\n', StringSplitOptions.RemoveEmptyEntries))
                    {
                        string[] pair = line.Trim().Split(' ');
                        if (pair.Length != 2 || !listeners.ContainsKey(pair[0]) ||
                            !int.TryParse(pair[1], out int pid) || pid <= 1 || !pids.TryAdd(pair[0], pid))
                            throw new IOException("Linux elevation returned an invalid worker identity.");
                    }
                    if (pids.Count != listeners.Count) throw new IOException("Linux elevation did not start every requested worker.");
                    startup.CancelAfter(TimeSpan.FromSeconds(20));
                    foreach (var listener in listeners)
                    {
                        var accepted = await AcceptWorker(listener.Value, pids[listener.Key], uid, directory, listener.Key, startup.Token)
                            .ConfigureAwait(false);
                        var control = new NetworkStream(accepted, true);
                        var worker = new Worker(pids[listener.Key], Path.Combine(directory, listener.Key + ".worker"), control);
                        workers.Add(listener.Key, worker);
                        await LinuxElevationSocket.Handshake(control, false, startup.Token).ConfigureAwait(false);
                    }
                    return new LinuxElevationTransport(workers, directory, uid);
                }
                catch (OperationCanceledException) when (!stop.IsCancellationRequested && startup.IsCancellationRequested)
                {
                    throw new IOException("Linux network access approval or helper startup timed out.");
                }
            }
            catch
            {
                foreach (var worker in workers.Values) worker.Dispose();
                try { LinuxElevationSocket.RemoveDirectory(directory); } catch (IOException) { }
                throw;
            }
            finally { foreach (var listener in listeners.Values) listener.Dispose(); }
        }

        internal static async Task<Socket> AcceptWorker(Socket listener, int pid, uint uid, string directory, string role,
            CancellationToken stop)
        {
            while (true)
            {
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
                var accept = LinuxElevationSocket.Accept(listener, deadline.Token);
                bool completed = false;
                try
                {
                    while (await Task.WhenAny(accept, Task.Delay(75, stop)).ConfigureAwait(false) != accept)
                    {
                        stop.ThrowIfCancellationRequested();
                        if (LinuxElevationSocket.IsProcessRunning(pid)) continue;
                        string error = LinuxElevationSocket.ReadWorkerError(Path.Combine(directory, role + ".error"));
                        throw new IOException("The Linux " + role + " helper could not start." +
                            (error.Length == 0 ? "" : " " + error));
                    }
                    var candidate = await accept.ConfigureAwait(false);
                    completed = true;
                    try { LinuxElevationSocket.Expect(candidate, pid, uid); }
                    catch (IOException) { candidate.Dispose(); continue; }
                    return candidate;
                }
                finally
                {
                    deadline.Cancel();
                    if (!completed)
                    {
                        try { (await accept.ConfigureAwait(false)).Dispose(); }
                        catch (Exception error) when (error is IOException || error is SocketException ||
                            error is ObjectDisposedException || error is OperationCanceledException) { }
                    }
                }
            }
        }

        public Task WaitUntilClosed(CancellationToken stop)
        {
            foreach (var worker in workers.Values) worker.Closed = worker.Watch(stop);
            return Task.WhenAll(workers.Values.Select(worker => worker.Closed));
        }

        public async Task<Stream> OpenOperation(byte operation, CancellationToken stop)
        {
            string role = Role(operation);
            if (!workers.TryGetValue(role, out var worker) || worker.Closed.IsCompleted)
                throw new IOException("The Linux " + role + " helper is unavailable.");
            return await LinuxElevationSocket.Connect(worker.Path, worker.Pid, uid, stop).ConfigureAwait(false);
        }

        internal CancellationToken RoleToken(byte operation)
            => workers.TryGetValue(Role(operation), out var worker) ? worker.Lost.Token : new CancellationToken(true);

        internal static string Role(byte operation) => operation >= 32 ? "bind" : "packet";

        public void Dispose()
        {
            foreach (var worker in workers.Values) worker.Dispose();
            try { LinuxElevationSocket.RemoveDirectory(directory); } catch (IOException) { }
        }
    }
}
