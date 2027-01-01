namespace NetworkTools.Elevation
{
    using System;
    using System.Buffers.Binary;
    using System.Collections.Generic;
    using System.Diagnostics;
    using System.IO;
    using System.IO.Pipes;
    using System.Linq;
    using System.Net;
    using System.Net.NetworkInformation;
    using System.Security.Principal;
    using System.Text;
    using System.Threading;
    using System.Threading.Tasks;
    using NetworkTools;
    using static ElevationPacketWorker;

    public static partial class WindowsElevationHelper
    {
        sealed class CaptureListener : IDisposable
        {
            readonly string name, sid, testServerSid;
            NamedPipeServerStream next;

            internal CaptureListener(string name, string sid, string testServerSid = null)
            {
                this.name = name;
                this.sid = sid;
                this.testServerSid = testServerSid;
                next = ElevationPipe.Listen(name, sid, true, testServerSid);
            }

            internal async Task<NamedPipeServerStream> Accept(CancellationToken stop)
            {
                while (true)
                {
                    stop.ThrowIfCancellationRequested();
                    try { await next.WaitForConnectionAsync(stop).ConfigureAwait(false); }
                    catch (IOException)
                    {
                        var failed = next;
                        next = ElevationPipe.Listen(name, sid, false, testServerSid);
                        failed.Dispose();
                        continue;
                    }
                    var accepted = next;
                    next = ElevationPipe.Listen(name, sid, false, testServerSid);
                    return accepted;
                }
            }

            public void Dispose() => next.Dispose();
        }

        sealed class Maintenance
        {
            readonly string executable, entry, sid;
            int active;

            internal Maintenance(string executable, string entry, string sid)
            {
                this.executable = executable;
                this.entry = entry;
                this.sid = sid;
            }

            internal (int, string) Run(byte action)
            {
                string name = action switch { 1 => "Install", 2 => "EnableForCaller", 3 => "Restart",
                    _ => throw new InvalidDataException("Invalid XDP setup action.") };
                if (Interlocked.Exchange(ref active, 1) != 0) throw new IOException("An XDP setup operation is already in progress.");
                try
                {
                    var info = new ProcessStartInfo(executable)
                    {
                        UseShellExecute = false, CreateNoWindow = true, RedirectStandardError = true,
                        WorkingDirectory = Environment.SystemDirectory
                    };
                    foreach (string argument in new[] { "-NoProfile", "-NonInteractive", "-File", entry,
                        "-Action", name, "-CallerSid", sid }) info.ArgumentList.Add(argument);
                    using var process = Process.Start(info) ?? throw new IOException("Windows could not start XDP setup.");
                    var details = process.StandardError.ReadToEndAsync();
                    process.WaitForExit();
                    return (process.ExitCode, details.GetAwaiter().GetResult().Trim());
                }
                finally { Volatile.Write(ref active, 0); }
            }
        }

        public static void Run(string name, int ownerPid, string callerSid, string executable, string xdpEntry)
        {
            if (!Guid.TryParseExact(name, "N", out _) || ownerPid < 1)
                throw new ArgumentException("Invalid elevation launch parameters.");
            var caller = new SecurityIdentifier(callerSid);
            using var identity = WindowsIdentity.GetCurrent();
            if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                throw new UnauthorizedAccessException("Windows did not grant administrator access.");
            Serve(name, ownerPid, caller.Value, new Maintenance(executable, xdpEntry, caller.Value)).GetAwaiter().GetResult();
        }

        static async Task Serve(string name, int ownerPid, string sid, Maintenance maintenance)
        {
            // Claim an independent name before the control pipe becomes visible.
            var captureId = Guid.NewGuid();
            using var captureListener = new CaptureListener(captureId.ToString("N") + ".capture", sid);
            using var control = ElevationPipe.Listen(name, sid, true);
            using var lifetime = new CancellationTokenSource();
            using (var startup = new CancellationTokenSource(TimeSpan.FromSeconds(25)))
            {
                await WaitForOwner(control, ownerPid, startup.Token).ConfigureAwait(false);
                var version = new[] { ElevationPipe.Version };
                await control.WriteAsync(version, 0, 1, startup.Token).ConfigureAwait(false);
                if (!await ElevationPipe.ReadExact(control, version, 1, startup.Token).ConfigureAwait(false) ||
                    version[0] != ElevationPipe.Version) return;
                var captureName = captureId.ToByteArray();
                await control.WriteAsync(captureName, 0, captureName.Length, startup.Token).ConfigureAwait(false);
            }
            Task owner = WatchOwner(control);
            Task captures = AcceptCaptures(captureListener.Accept, ownerPid, lifetime.Token, maintenance);
            await Task.WhenAny(owner, captures).ConfigureAwait(false);
            lifetime.Cancel();
            control.Dispose();
            var closed = Task.WhenAll(owner, captures);
            if (await Task.WhenAny(closed, Task.Delay(3000)).ConfigureAwait(false) == closed)
                await closed.ConfigureAwait(false);
        }

        static async Task WatchOwner(Stream pipe)
        {
            try { await pipe.ReadAsync(new byte[1], 0, 1).ConfigureAwait(false); }
            catch (Exception error) when (error is IOException || error is ObjectDisposedException) { }
        }

        static Task WaitForOwner(NamedPipeServerStream control, int ownerPid, CancellationToken stop)
            => WaitForOwner(control, pipe => ElevationPipe.CheckClient(pipe, ownerPid), stop);

        static async Task WaitForOwner(NamedPipeServerStream control,
            Action<NamedPipeServerStream> validate, CancellationToken stop)
        {
            while (true)
            {
                await control.WaitForConnectionAsync(stop).ConfigureAwait(false);
                try
                {
                    validate(control);
                    return;
                }
                catch (IOException) { control.Disconnect(); }
            }
        }

        static Task AcceptCaptures(Func<CancellationToken, Task<NamedPipeServerStream>> accept,
            int ownerPid, CancellationToken lifetime, Maintenance maintenance)
        {
            return AcceptCaptures(accept,
                pipe =>
                {
                    try { ElevationPipe.CheckClient(pipe, ownerPid); return true; }
                    catch (IOException) { return false; }
                },
                pipe => Task.Factory.StartNew(
                    () => ElevationPacketWorker.Run(pipe, () => ElevationPipe.CheckClient(pipe, ownerPid), lifetime, OpenCapture, maintenance.Run),
                    CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default),
                pipe => SendError(pipe, $"All {ElevationLifetime.MaxOperations} elevated operation slots are in use."),
                lifetime);
        }

        static async Task AcceptCaptures<T>(Func<CancellationToken, Task<T>> accept,
            Func<T, bool> validate, Func<T, Task> startWorker, Func<T, Task> reject,
            CancellationToken lifetime) where T : Stream
        {
            var workers = new List<Task>(ElevationLifetime.MaxOperations);
            try
            {
                while (!lifetime.IsCancellationRequested)
                {
                    var pipe = await accept(lifetime).ConfigureAwait(false);
                    if (!validate(pipe)) { pipe.Dispose(); continue; }
                    // Workers can finish while the next connection is pending.
                    workers.RemoveAll(worker => worker.IsCompleted);
                    if (workers.Count >= ElevationLifetime.MaxOperations)
                    {
                        using (pipe)
                        {
                            try { await reject(pipe).ConfigureAwait(false); }
                            catch (Exception) { }
                        }
                    }
                    else workers.Add(startWorker(pipe));
                }
            }
            catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { }
            finally { await Task.WhenAll(workers).ConfigureAwait(false); }
        }

        static CaptureDevice OpenCapture(byte[] request, int size)
        {
            if (size < 18 || size > 547 || request[0] != (byte)ElevationMessage.Open ||
                request[1] < 1 || request[1] > 11)
                throw new InvalidDataException("Invalid Windows capture request.");
            var id = new Guid(request.AsSpan(2, 16));
            var address = request.AsSpan(18, size - 18).ToArray();
            var interfaces = NetworkInterface.GetAllNetworkInterfaces();
            if (request[1] == 3)
            {
                if (size != 22 || id != Guid.Empty) throw new InvalidDataException("Invalid DHCP reply capture request.");
                var local = new IPAddress(address);
                if (IPAddress.IsLoopback(local) ||
                    !interfaces.Any(item => item.GetIPProperties().UnicastAddresses.Any(value => value.Address.Equals(local))))
                    throw new InvalidDataException("Windows DHCP reply capture needs an address on a local adapter.");
                var dhcp = new WindowsDhcpReplyCapture(local);
                return new CaptureDevice(dhcp)
                {
                    Read = () => (dhcp.Receive(), System.Diagnostics.Stopwatch.GetTimestamp(), 0),
                    ReadWaits = true
                };
            }
            if (request[1] >= 10) return OpenBandwidth(interfaces, id, request[1] == 11, address);
            if (request[1] >= 6 && size <= 148) return OpenDiscovery(interfaces, id, request[1], request.AsSpan(18, size - 18));
            if (request[1] >= 4)
            {
                if (size != 18) throw new InvalidDataException("Invalid DHCP Ethernet capture request.");
                var selected = interfaces.FirstOrDefault(item => Guid.TryParse(item.Id, out var candidate) && id == candidate)
                    ?? throw new IOException("The selected DHCP adapter is unavailable.");
                var mac = selected.GetPhysicalAddress().GetAddressBytes();
                if (mac.Length != 6) throw new IOException("The selected adapter does not have an Ethernet address.");
                bool wireless = selected.NetworkInterfaceType == NetworkInterfaceType.Wireless80211;
                DhcpLink dhcp;
                string warning = null;
                if (request[1] == 5)
                    dhcp = new PcapLink(@"\Device\NPF_" + selected.Id, selected.Name, wireless ? mac : null);
                else
                {
                    var props = selected.GetIPProperties();
                    int index = AdapterIndex(props);
                    var xdp = WindowsXdpDhcpLink.Open(index, selected.Id, selected.Description, mac, wireless,
                        props.UnicastAddresses.Select(item => item.Address).Where(item => !IPAddress.IsLoopback(item)).ToArray());
                    dhcp = xdp;
                    warning = xdp.PromiscuousCaptureWarning;
                }
                return new CaptureDevice(dhcp) { Dhcp = dhcp, AdapterMac = mac, Warning = warning,
                    Read = () => (dhcp.Receive(), System.Diagnostics.Stopwatch.GetTimestamp(), 0), Drops = dhcp.CaptureDrops };
            }
            if (size != 22 && size != 34) throw new InvalidDataException("Invalid traceroute capture address.");
            var adapter = interfaces.FirstOrDefault(item =>
                Guid.TryParse(item.Id, out var candidate) && id == candidate &&
                item.GetIPProperties().UnicastAddresses.Any(local => local.Address.GetAddressBytes().SequenceEqual(address)));
            if (adapter == null) throw new IOException("The selected adapter no longer has the traceroute source address.");
            var trace = request[1] == 2
                ? WindowsTraceNpcap.Open(adapter, new IPAddress(address))
                : PktmonDiscoveryLink.OpenTrace(adapter);
            Func<(long, long)> drops = trace.Item1 is PktmonDiscoveryLink monitor ? (Func<(long, long)>)monitor.TraceDrops :
                trace.Item1 is WindowsTraceNpcap npcap ? (Func<(long, long)>)npcap.TraceDrops : null;
            return new CaptureDevice(trace.Item1) { Read = () =>
            {
                var (packet, timestamp) = trace.Item2();
                return (packet, timestamp, 0);
            }, Ready = trace.Item3, Drops = drops };
        }

        static int AdapterIndex(IPInterfaceProperties props)
        {
            int index = 0;
            try { index = props.GetIPv4Properties()?.Index ?? 0; } catch (NetworkInformationException) { }
            if (index == 0) index = props.GetIPv6Properties()?.Index ?? 0;
            if (index == 0) throw new IOException("Windows did not report an index for the selected adapter.");
            return index;
        }

        static CaptureDevice OpenBandwidth(NetworkInterface[] interfaces, Guid id, bool npcap, byte[] settings)
        {
            if (settings.Length < 7 || (settings[0] != 4 && settings[0] != 16))
                throw new InvalidDataException("Invalid bandwidth observation address.");
            int addressLength = settings[0], offset = 1 + addressLength;
            if (settings.Length < offset + 2 || (settings.Length - offset) % 2 != 0 || settings.Length - offset > 512)
                throw new InvalidDataException("Invalid bandwidth observation ports.");
            var addressBytes = settings.AsSpan(1, addressLength).ToArray();
            var address = new IPAddress(addressBytes);
            var adapter = interfaces.FirstOrDefault(item => Guid.TryParse(item.Id, out var actual) && actual == id &&
                item.GetIPProperties().UnicastAddresses.Any(candidate => candidate.Address.GetAddressBytes().SequenceEqual(addressBytes)));
            if (adapter == null || IPAddress.IsLoopback(address))
                throw new IOException("Bandwidth observation needs an address on the selected network adapter.");
            var ports = new HashSet<ushort>();
            for (; offset < settings.Length; offset += 2)
            {
                ushort port = BinaryPrimitives.ReadUInt16LittleEndian(settings.AsSpan(offset));
                if (port == 0 || !ports.Add(port)) throw new InvalidDataException("Invalid bandwidth observation port.");
            }
            var capture = new WindowsBandwidthCapture(adapter, address, ports, npcap);
            return new CaptureDevice(capture) { ReadTimed = capture.Read,
                ReadWaits = !npcap, Ready = capture.Ready, Drops = capture.Drops, AddPort = capture.AddPort };
        }

        static CaptureDevice OpenDiscovery(NetworkInterface[] interfaces, Guid id, int operation, ReadOnlySpan<byte> settings)
        {
            var adapter = interfaces.FirstOrDefault(item => Guid.TryParse(item.Id, out var actual) && actual == id)
                ?? throw new IOException("The selected Discovery adapter is unavailable.");
            byte[] mac = adapter.GetPhysicalAddress().GetAddressBytes();
            if (mac.Length != 6) throw new IOException("The selected adapter does not have an Ethernet address.");
            string device = @"\Device\NPF_" + adapter.Id;
            if (operation >= 8)
            {
                if (!settings.IsEmpty) throw new InvalidDataException("Invalid Discovery sender request.");
                if (operation == 9)
                {
                    var pcap = PcapLink.OpenTransmitter(device, adapter.Name);
                    return new CaptureDevice(pcap) { Read = () => default, DiscoverySend = pcap.Send, AdapterMac = mac };
                }
                var xdp = new WindowsXdpTransmitter(AdapterIndex(adapter.GetIPProperties()));
                return new CaptureDevice(xdp) { Read = () => default, DiscoverySend = xdp.Send, AdapterMac = mac };
            }

            if (settings.Length < 2 || settings.Length > 130 || (settings.Length & 1) != 0 ||
                settings[0] > 1 || settings[1] > 1) throw new InvalidDataException("Invalid Discovery capture request.");
            bool ethernet = settings[0] == 1, ospf = settings[1] == 1;
            var ports = new int[(settings.Length - 2) / 2];
            for (int i = 0; i < ports.Length; i++)
            {
                ports[i] = BinaryPrimitives.ReadUInt16LittleEndian(settings.Slice(2 + 2 * i));
                if (ports[i] == 0) throw new InvalidDataException("Discovery capture requires a nonzero UDP port.");
            }
            if (!ethernet && !ospf && ports.Length == 0) throw new InvalidDataException("Empty Discovery capture request.");
            if (operation == 7)
            {
                if (ports.Length != 0 && (ethernet || ospf))
                    throw new InvalidDataException("Use distinct Npcap captures for Ethernet and UDP source data.");
                string filter = ports.Length > 0 ? string.Join(" or ", ports.Select(port => "udp port " + port)) :
                    PktmonDiscoveryLink.EthernetCaptureFilter(ospf);
                var pcap = new PcapLink(device, adapter.Name, null, filter);
                return new CaptureDevice(pcap) { Drops = pcap.CaptureDrops,
                    Read = () => (pcap.Receive(), 0, ports.Length != 0 ? (byte)1 : (byte)0) };
            }
            var monitor = new PktmonDiscoveryLink(adapter.Id, adapter.Description, mac, ethernet, ospf, ports);
            return new CaptureDevice(monitor) { Drops = monitor.TraceDrops, Read = () =>
            {
                var frame = monitor.Receive();
                return frame == null ? (monitor.ReceiveUdp(), 0, (byte)1) : (frame, 0, (byte)0);
            }};
        }

    }
}
