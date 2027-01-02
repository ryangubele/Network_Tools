namespace NetworkTools.Elevation
{
    using System;
    using System.Buffers.Binary;
    using System.Collections.Concurrent;
    using System.ComponentModel;
    using System.Diagnostics;
    using System.IO;
    using System.IO.Pipes;
    using System.Net;
    using System.Net.NetworkInformation;
    using System.Net.Sockets;
    using System.Text;
    using System.Threading;
    using System.Threading.Tasks;

    public sealed class ElevationGrant : IDisposable
    {
        public static ElevationGrant Terminal { get; } = new ElevationGrant();

        readonly object gate = new object();
        readonly Func<long> clock;
        readonly Action changed;
        readonly Timer expiry;
        Task starting;
        CancellationTokenSource approval;
        Session session;

        internal sealed class Session
        {
            internal readonly IElevationTransport Transport;
            internal readonly CancellationTokenSource Closed = new CancellationTokenSource();
            internal readonly ElevationLifetime Lifetime;
            internal long NativeDrops, HelperDrops, RelayDrops;
            internal int Operations;
            internal readonly SemaphoreSlim LinuxProbeSlots = new SemaphoreSlim(24);
            internal string Reason = "Network access was released.";

            internal Session(IElevationTransport transport, Func<long> clock)
            {
                Transport = transport;
                Lifetime = new ElevationLifetime(clock);
            }
        }

        public sealed class Status
        {
            public string State { get; }
            public int ActiveRuns { get; }
            public long ProviderDropped { get; }
            public long HelperDropped { get; }
            public long RelayDropped { get; }
            public string[] MissingWorkers { get; } = Array.Empty<string>();
            internal Status(string state, Session session = null)
            {
                State = state;
                if (session == null) return;
                if (session.Transport is LinuxElevationTransport linux) MissingWorkers = linux.MissingWorkers;
                ActiveRuns = session.Lifetime.Runs;
                ProviderDropped = Interlocked.Read(ref session.NativeDrops);
                HelperDropped = Interlocked.Read(ref session.HelperDrops);
                RelayDropped = Interlocked.Read(ref session.RelayDrops);
            }
        }

        public ElevationGrant() : this(Stopwatch.GetTimestamp, null) { }
        public ElevationGrant(Action changed) : this(Stopwatch.GetTimestamp, changed) { }
        public ElevationGrant(Func<long> clock) : this(clock, null) { }

        ElevationGrant(Func<long> clock, Action changed)
        {
            this.clock = clock ?? throw new ArgumentNullException(nameof(clock));
            this.changed = changed;
            expiry = new Timer(_ => ExpireIfIdle());
        }

        // Counts runs and idle time like a real grant, but has no helper behind it, so opening anything through it fails.
        public static ElevationGrant WithoutHelper(Func<long> clock)
        {
            var grant = new ElevationGrant(clock);
            grant.session = new Session(new WindowsElevationTransport(new Process(), "", Stream.Null), clock);
            return grant;
        }

        public Status GetStatus()
        {
            lock (gate)
            {
                ExpireIfIdle();
                return session == null
                    ? new Status(approval == null ? "Inactive" : "Pending")
                    : new Status(session.Lifetime.CanStart ? "Active" : "Releasing", session);
            }
        }

        public bool Renew()
        {
            lock (gate)
            {
                ExpireIfIdle();
                if (session == null || !session.Lifetime.CanStart || NeedsReplacement(session)) return false;
                session.Lifetime.RenewForOperator();
                expiry.Change(session.Lifetime.NextCheck(), Timeout.Infinite);
                return true;
            }
        }

        // Passing a launcher is only needed by tests. Production starts the fixed helper entry point.
        public Task Start(ProcessStartInfo start, string name, Func<ProcessStartInfo, Process> launcher = null)
            => StartWith(stop => OpenWindows(start, name, launcher ?? Process.Start, stop));

        public Task StartLinux(string launcher, string executable, string entry, bool packets, bool ports,
            bool terminalFallback = false, bool unattended = false)
            => StartWith(stop => LinuxElevationTransport.Start(launcher, executable, entry, packets, ports, terminalFallback, unattended, stop));

        static bool NeedsReplacement(Session active) =>
            active.Transport is LinuxElevationTransport linux && linux.MissingWorkers.Length != 0;

        const string RestoreWhileInUse =
            "Wait for the current runs using elevated network access to finish, then try restoring access again.";

        public static bool HasLinuxAuthorizationTerminal() => LinuxElevationSocket.HasForegroundTerminal();

        Task StartWith(Func<CancellationToken, Task<IElevationTransport>> open)
        {
            lock (gate)
            {
                ExpireIfIdle();
                if (session != null)
                {
                    if (!session.Lifetime.CanStart)
                        return Task.FromException(new IOException("Wait for the current network access grant to close."));
                    if (!NeedsReplacement(session))
                    {
                        session.Lifetime.RenewForOperator();
                        expiry.Change(session.Lifetime.NextCheck(), Timeout.Infinite);
                        return Task.CompletedTask;
                    }
                }
                if (approval != null) return starting;
                if (session?.Lifetime.Runs > 0) return Task.FromException(new IOException(RestoreWhileInUse));
                approval = new CancellationTokenSource();
                var request = approval;
                return starting = Task.Run(() => Connect(open, request));
            }
        }

        async Task Connect(Func<CancellationToken, Task<IElevationTransport>> open, CancellationTokenSource request)
        {
            IElevationTransport transport = null;
            try
            {
                request.Token.ThrowIfCancellationRequested();
                transport = await open(request.Token).ConfigureAwait(false);
                lock (gate)
                {
                    if (approval != request) throw new OperationCanceledException("Network access approval was canceled.");
                    request.Token.ThrowIfCancellationRequested();
                    // A run may have started on the surviving worker while approval was pending.
                    if (session?.Lifetime.Runs > 0) throw new IOException(RestoreWhileInUse);
                    if (session != null) Close("The partial network access grant was replaced.");
                    var active = new Session(transport, clock);
                    session = active;
                    transport = null;
                    expiry.Change(ElevationLifetime.IdleMilliseconds, Timeout.Infinite);
                    _ = Watch(active);
                    Notify();
                }
            }
            finally
            {
                lock (gate)
                {
                    if (approval == request)
                    {
                        approval = null;
                        starting = null;
                        request.Dispose();
                    }
                }
                transport?.Dispose();
            }
        }

        static async Task<IElevationTransport> OpenWindows(ProcessStartInfo start, string name,
            Func<ProcessStartInfo, Process> launch, CancellationToken stop)
        {
            Process process = null;
            NamedPipeClientStream control = null;
            try
            {
                stop.ThrowIfCancellationRequested();
                try { process = launch(start); }
                catch (Win32Exception error) when (error.NativeErrorCode == 1223)
                {
                    throw new OperationCanceledException("Windows elevation was declined.", error);
                }
                catch (Win32Exception error)
                {
                    throw new IOException("Could not start the Windows elevation helper.", error);
                }
                if (process == null) throw new IOException("Windows did not return the elevation helper process.");
                using var connect = CancellationTokenSource.CreateLinkedTokenSource(stop);
                connect.CancelAfter(TimeSpan.FromSeconds(20));
                try
                {
                    control = await ElevationPipe.Connect(name, process, connect.Token).ConfigureAwait(false);
                    var version = new byte[1];
                    if (!await ElevationPipe.ReadExact(control, version, 1, connect.Token).ConfigureAwait(false) ||
                        version[0] != ElevationPipe.Version)
                        throw new IOException("The Network Tools elevation helper has an incompatible version.");
                    await control.WriteAsync(version, 0, 1, connect.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!stop.IsCancellationRequested)
                {
                    throw new IOException("Windows elevation did not connect to its helper in time.");
                }
                var transport = new WindowsElevationTransport(process, name, control);
                process = null;
                control = null;
                return transport;
            }
            finally
            {
                control?.Dispose();
                process?.Dispose();
            }
        }

        async Task Watch(Session active)
        {
            try
            {
                await active.Transport.WaitUntilClosed(active.Closed.Token).ConfigureAwait(false);
            }
            catch (Exception error) when (error is IOException || error is OperationCanceledException ||
                error is ObjectDisposedException) { }
            finally
            {
                lock (gate)
                {
                    if (session == active) Close(active.Transport.StoppedMessage);
                }
            }
        }

        public void Stop()
        {
            lock (gate)
            {
                CancelPendingApproval();
                if (session != null) BeginRelease(session, "Network access was released.");
            }
        }

        public void CancelApproval(Task task)
        {
            lock (gate)
            {
                if (starting == task) CancelPendingApproval();
            }
        }

        void CancelPendingApproval()
        {
            var request = approval;
            if (request == null) return;
            var pending = starting;
            approval = null;
            starting = null;
            OutsideLock(() =>
            {
                try { request.Cancel(); }
                finally
                {
                    // Connect still uses this source until the staged transport has been cleaned up.
                    _ = pending.ContinueWith(_ => request.Dispose(), TaskScheduler.Default);
                }
            });
        }

        public void ExpireIfIdle()
        {
            lock (gate)
            {
                if (session == null) return;
                if (session.Lifetime.IdleDeadlineReached)
                {
                    BeginRelease(session, "Network access expired.");
                    return;
                }
                int due = session.Lifetime.NextCheck();
                if (due == 0) Close(session.Reason);
                else expiry.Change(due, Timeout.Infinite);
            }
        }

        void BeginRelease(Session active, string reason)
        {
            if (active.Lifetime.IsReleasing) return;
            active.Reason = reason;
            active.Lifetime.MarkReleasing();
            int next = active.Lifetime.NextCheck();
            if (next == 0) Close(reason);
            else expiry.Change(next, Timeout.Infinite);
            OutsideLock(active.Lifetime.SignalRelease);
            Notify();
        }

        static void OutsideLock(Action work)
        {
            ThreadPool.QueueUserWorkItem(_ =>
            {
                try { work(); } catch (Exception) { }
            });
        }

        void Notify() { if (changed != null) OutsideLock(changed); }

        void Close(string reason)
        {
            var active = session;
            if (active == null) return;
            session = null;
            active.Reason = reason;
            expiry.Change(Timeout.Infinite, Timeout.Infinite);
            OutsideLock(active.Transport.Dispose);
            OutsideLock(() => active.Closed.Cancel());
            OutsideLock(active.Lifetime.SignalRelease);
            Notify();
        }

        void Release(Session active, bool peer, bool maintenance)
        {
            lock (gate)
            {
                active.Lifetime.RemoveRun(peer, maintenance);
                if (session == active) ExpireIfIdle();
            }
        }

        public Func<NetworkInterface, IPAddress, Tuple<IDisposable, Func<(byte[], long)>, WaitHandle>> TraceFactory(bool npcap)
            => TraceFactory(npcap, false);

        public Func<NetworkInterface, IPAddress, Tuple<IDisposable, Func<(byte[], long)>, WaitHandle>> TraceFactory(bool npcap, bool peer)
            => (adapter, local) =>
            {
                var run = BeginRun(peer);
                try { return run.OpenTrace(adapter, local, npcap, true); }
                catch { run.Dispose(); throw; }
            };

        public RunLease BeginRun(bool peer) => BeginRun(peer, false);

        public RunLease BeginMaintenance() => BeginRun(false, true);

        RunLease BeginRun(bool peer, bool maintenance)
        {
            lock (gate)
            {
                ExpireIfIdle();
                var active = session;
                if (active == null || !active.Lifetime.CanStart)
                    throw new IOException("Elevated network access is unavailable.");
                if (active.Lifetime.Runs >= ElevationLifetime.MaxRuns)
                    throw new IOException($"All {ElevationLifetime.MaxRuns} elevation run slots are in use.");
                if (peer && active.Lifetime.PeerRuns >= ElevationLifetime.MaxPeerRuns)
                    throw new IOException("The elevation slots for peer traces are in use.");
                active.Lifetime.AddRun(peer, maintenance);
                return new RunLease(this, active, peer, maintenance);
            }
        }

        public Func<IPAddress, Tuple<IDisposable, Func<byte[]>>> DhcpReplyFactory()
            => local =>
            {
                var run = BeginRun(false);
                try
                {
                    var capture = run.OpenPacketRelay(Guid.Empty, local.GetAddressBytes(), 3, true);
                    return Tuple.Create<IDisposable, Func<byte[]>>(capture, () => capture.Read().Item1);
                }
                catch { run.Dispose(); throw; }
            };

        public Tuple<IDisposable, Func<byte[]>, Action<byte[]>, Action<byte[]>, string, Func<(long, long, long)>> OpenDhcpEthernet(NetworkInterface adapter, bool npcap)
        {
            var run = BeginRun(false);
            try
            {
                var capture = run.OpenPacketRelay(Guid.Parse(adapter.Id), null, npcap ? (byte)5 : (byte)4, true);
                return Tuple.Create<IDisposable, Func<byte[]>, Action<byte[]>, Action<byte[]>, string, Func<(long, long, long)>>(
                    capture, () => capture.Read().Item1, capture.Send, capture.Register, capture.Warning, capture.Drops);
            }
            catch { run.Dispose(); throw; }
        }

        public Tuple<IDisposable, Func<byte[]>, Action<byte[]>, Action<byte[]>, string, Func<(long, long, long)>> OpenLinuxDhcpClient(string adapter)
        {
            var run = BeginRun(false);
            try { return run.OpenLinuxDhcp(adapter, null, true); }
            catch { run.Dispose(); throw; }
        }

        public sealed class LinuxProbeReply
        {
            public string Status { get; internal set; }
            public IPAddress Address { get; internal set; }
            public double RoundtripTime { get; internal set; }
            public string CaptureMethod { get; internal set; }
        }

        public sealed class RunLease : IDisposable
        {
            readonly ElevationGrant grant;
            readonly Session session;
            bool peer;
            readonly bool maintenance;
            readonly object operationsGate = new object();
            readonly System.Collections.Generic.HashSet<PacketRelay> operations =
                new System.Collections.Generic.HashSet<PacketRelay>();
            readonly CancellationTokenSource closing = new CancellationTokenSource();
            readonly CancellationTokenSource ended;
            readonly CancellationToken endedToken;
            readonly System.Collections.Generic.Dictionary<string, CancellationTokenRegistration> roles =
                new System.Collections.Generic.Dictionary<string, CancellationTokenRegistration>();
            string roleLoss;
            readonly System.Collections.Generic.List<Socket> adopted = new System.Collections.Generic.List<Socket>();
            readonly CancellationTokenRegistration closeSockets;
            int disposed;

            internal RunLease(ElevationGrant grant, Session session, bool peer, bool maintenance)
            {
                this.grant = grant;
                this.session = session;
                this.peer = peer;
                this.maintenance = maintenance;
                ended = CancellationTokenSource.CreateLinkedTokenSource(session.Closed.Token, session.Lifetime.StopRequested);
                endedToken = ended.Token;
                closeSockets = endedToken.Register(CloseAdoptedSockets);
            }

            void CloseAdoptedSockets()
            {
                lock (adopted)
                {
                    foreach (var socket in adopted) socket.Dispose();
                    adopted.Clear();
                }
            }

            public CancellationToken StopRequested => endedToken;
            public string StopReason => session.Lifetime.IsReleasing ? session.Reason : Volatile.Read(ref roleLoss) ?? session.Reason;
            public string GetStopReason() => StopReason;
            public string MaintenanceDetails { get; private set; }

            void WatchRole(byte operation)
            {
                if (!(session.Transport is LinuxElevationTransport linux)) return;
                var role = LinuxElevationTransport.Role(operation);
                lock (operationsGate)
                {
                    if (Volatile.Read(ref disposed) != 0) throw new ObjectDisposedException(nameof(RunLease));
                    if (roles.ContainsKey(role)) return;
                    roles.Add(role, linux.RoleToken(operation).Register(() =>
                    {
                        Interlocked.CompareExchange(ref roleLoss, "The Linux " + role + " helper stopped.", null);
                        try { ended.Cancel(); } catch (AggregateException) { }
                    }));
                }
            }

            public int RunXdpMaintenance(byte action)
            {
                if (!maintenance || action < 1 || action > 3) throw new InvalidOperationException("An XDP setup lease is required.");
                using var open = CancellationTokenSource.CreateLinkedTokenSource(session.Closed.Token, StopRequested, closing.Token);
                open.CancelAfter(TimeSpan.FromSeconds(10));
                using var pipe = session.Transport.OpenOperation(12, open.Token).GetAwaiter().GetResult();
                byte[] request = { (byte)ElevationMessage.Open, 12, action };
                ElevationPipe.WriteFrame(pipe, request, request.Length, open.Token).GetAwaiter().GetResult();
                var response = new byte[512];
                int size = ElevationPipe.ReadFrame(pipe, new byte[4], response, session.Closed.Token).GetAwaiter().GetResult();
                if (size >= 5 && response[0] == (byte)ElevationMessage.Done)
                {
                    MaintenanceDetails = Encoding.UTF8.GetString(response, 5, size - 5);
                    return BinaryPrimitives.ReadInt32LittleEndian(response.AsSpan(1));
                }
                if (size > 1 && response[0] == (byte)ElevationMessage.Error)
                    throw ElevationPipe.DecodeError(response, size);
                throw new IOException("Windows XDP setup lost its connection to the helper.");
            }

            public void SetOperatorUse(bool operatorOwned)
            {
                lock (grant.gate)
                {
                    if (Volatile.Read(ref disposed) != 0 || grant.session != session ||
                        session.Lifetime.IsReleasing || peer == !operatorOwned) return;
                    // Joining a peer trace cannot extend a grant whose idle timer is already due.
                    if (operatorOwned && session.Lifetime.IdleDeadlineReached)
                    {
                        grant.ExpireIfIdle();
                        return;
                    }
                    peer = !operatorOwned;
                    session.Lifetime.ChangeRole(operatorOwned);
                    grant.ExpireIfIdle();
                }
            }

            public Func<NetworkInterface, IPAddress, Tuple<IDisposable, Func<(byte[], long)>, WaitHandle>> TraceFactory(bool npcap)
                => (adapter, address) => OpenTrace(adapter, address, npcap);

            public Tuple<IDisposable, Func<(byte[], long)>, WaitHandle> OpenTrace(NetworkInterface adapter, IPAddress local, bool npcap)
                => OpenTrace(adapter, local, npcap, false);

            internal Tuple<IDisposable, Func<(byte[], long)>, WaitHandle> OpenTrace(NetworkInterface adapter, IPAddress local, bool npcap,
                bool ownLease)
            {
                var capture = OpenPacketRelay(Guid.Parse(adapter.Id), local?.GetAddressBytes(), npcap ? (byte)2 : (byte)1, ownLease);
                return Tuple.Create<IDisposable, Func<(byte[], long)>, WaitHandle>(capture, capture.Read, capture.Ready);
            }

            public DiscoveryCapture OpenDiscovery(NetworkInterface adapter, bool npcap, bool ethernet, bool ospf, int[] ports)
            {
                if (ports.Length > 64) throw new ArgumentException("Too many Discovery UDP filters.", nameof(ports));
                var settings = new byte[2 + ports.Length * 2];
                settings[0] = ethernet ? (byte)1 : (byte)0;
                settings[1] = ospf ? (byte)1 : (byte)0;
                for (int i = 0; i < ports.Length; i++)
                    BinaryPrimitives.WriteUInt16LittleEndian(settings.AsSpan(2 + i * 2), checked((ushort)ports[i]));
                return new DiscoveryCapture(OpenPacketRelay(Guid.Parse(adapter.Id), settings, npcap ? (byte)7 : (byte)6, false),
                    npcap && ports.Length > 0);
            }

            public DiscoveryCapture OpenDiscoverySender(NetworkInterface adapter, bool npcap)
                => new DiscoveryCapture(OpenPacketRelay(Guid.Parse(adapter.Id), null, npcap ? (byte)9 : (byte)8, false));

            static byte[] LinuxAdapter(string name, byte[] options)
            {
                byte[] encoded = Encoding.UTF8.GetBytes(name);
                if (encoded.Length < 1 || encoded.Length > 15) throw new ArgumentException("Invalid Linux adapter name.");
                var settings = new byte[1 + encoded.Length + (options?.Length ?? 0)];
                settings[0] = (byte)encoded.Length;
                encoded.CopyTo(settings, 1);
                options?.CopyTo(settings, 1 + encoded.Length);
                return settings;
            }

            public Tuple<IDisposable, Func<byte[]>, Action<byte[]>, Action<byte[]>, string, Func<(long, long, long)>> OpenLinuxDhcp(
                string adapter, IPAddress server, bool ownLease = false)
            {
                var capture = OpenPacketRelay(Guid.Empty, LinuxAdapter(adapter, server?.GetAddressBytes()),
                    server == null ? (byte)20 : (byte)21, ownLease);
                return Tuple.Create<IDisposable, Func<byte[]>, Action<byte[]>, Action<byte[]>, string, Func<(long, long, long)>>(
                    capture, () => capture.Read().Item1, capture.Send, capture.Register, capture.Warning, capture.Drops);
            }

            public DiscoveryCapture OpenLinuxDiscovery(string adapter, int[] ports)
            {
                if (ports.Length > 64) throw new ArgumentException("Too many Discovery UDP filters.", nameof(ports));
                var settings = new byte[ports.Length * 2];
                for (int i = 0; i < ports.Length; i++)
                    BinaryPrimitives.WriteUInt16LittleEndian(settings.AsSpan(2 * i), checked((ushort)ports[i]));
                return new DiscoveryCapture(OpenPacketRelay(Guid.Empty, LinuxAdapter(adapter, settings),
                    ports.Length == 0 ? (byte)22 : (byte)23, false));
            }

            public DiscoveryCapture OpenLinuxDiscoverySender(string adapter)
                => new DiscoveryCapture(OpenPacketRelay(Guid.Empty, LinuxAdapter(adapter, null), 24, false));

            LinuxBoundSocket.ReceivedDescriptor OpenLinuxPort(IPEndPoint endpoint, bool tcp, LinuxBindOptions options, int backlog)
            {
                var request = LinuxBoundSocket.Request(endpoint, tcp, options, backlog);
                WatchRole(request[1]);
                if (StopRequested.IsCancellationRequested) throw new IOException(StopReason);
                using var stop = CancellationTokenSource.CreateLinkedTokenSource(closing.Token, session.Closed.Token, StopRequested);
                stop.CancelAfter(5000);
                using var stream = (LinuxElevationSocket.Connection)session.Transport.OpenOperation(request[1], stop.Token).GetAwaiter().GetResult();
                return LinuxBoundSocket.Acquire(stream, request, stop.Token);
            }

            public Socket OpenLinuxSocket(IPEndPoint endpoint, bool tcp, LinuxBindOptions options, int backlog)
            {
                var socket = LinuxBoundSocket.Adopt(OpenLinuxPort(endpoint, tcp, options, backlog), endpoint, tcp, options);
                lock (adopted)
                {
                    if (Volatile.Read(ref disposed) != 0 || StopRequested.IsCancellationRequested)
                    {
                        socket.Dispose();
                        throw new IOException(StopReason);
                    }
                    adopted.RemoveAll(existing => existing.SafeHandle.IsClosed);
                    adopted.Add(socket);
                }
                return socket;
            }

            public Func<IPEndPoint, bool, int, int, Socket> LinuxSocketFactory(int firstUnprivilegedPort)
                => (endpoint, tcp, options, backlog) => endpoint.Port > 0 && endpoint.Port < firstUnprivilegedPort ?
                    OpenLinuxSocket(endpoint, tcp, (LinuxBindOptions)options, backlog) : null;

            public Func<IPEndPoint, bool, int, int, Socket> LinuxDnsSocketFactory(IPEndPoint listener)
                => (endpoint, tcp, options, backlog) =>
                {
                    bool wildcard = listener.Address.Equals(IPAddress.Any) || listener.Address.Equals(IPAddress.IPv6Any);
                    if (endpoint.Port != listener.Port || endpoint.AddressFamily != listener.AddressFamily ||
                        (tcp || !wildcard) && !endpoint.Equals(listener))
                        throw new InvalidDataException("The protected DNS socket must match the approved listener.");
                    return OpenLinuxSocket(endpoint, tcp, (LinuxBindOptions)options, backlog);
                };

            public Task<LinuxProbeReply> ProbeLinuxAsync(IPAddress address, int hops, int timeout, CancellationToken stop)
                => Task.Run(async () =>
                {
                    using var wait = CancellationTokenSource.CreateLinkedTokenSource(stop, closing.Token, session.Closed.Token, StopRequested);
                    await session.LinuxProbeSlots.WaitAsync(wait.Token).ConfigureAwait(false);
                    try { return ProbeLinux(address, hops, timeout, stop); }
                    finally { session.LinuxProbeSlots.Release(); }
                });

            LinuxProbeReply ProbeLinux(IPAddress address, int hops, int timeout, CancellationToken stop)
            {
                WatchRole(25);
                if (StopRequested.IsCancellationRequested) throw new IOException(StopReason);
                using var probeStop = CancellationTokenSource.CreateLinkedTokenSource(stop, closing.Token, session.Closed.Token, StopRequested);
                probeStop.CancelAfter((int)Math.Min(Int32.MaxValue, (long)timeout + 2000));
                var bytes = address.GetAddressBytes();
                var request = new byte[12 + bytes.Length];
                request[0] = (byte)ElevationMessage.Open;
                request[1] = 25;
                request[2] = (byte)bytes.Length;
                request[3] = checked((byte)hops);
                BinaryPrimitives.WriteInt32LittleEndian(request.AsSpan(4), timeout);
                if (bytes.Length == 16) BinaryPrimitives.WriteUInt32LittleEndian(request.AsSpan(8), checked((uint)address.ScopeId));
                bytes.CopyTo(request, 12);
                using var stream = session.Transport.OpenOperation(25, probeStop.Token).GetAwaiter().GetResult();
                ElevationPipe.WriteFrame(stream, request, request.Length, probeStop.Token).GetAwaiter().GetResult();
                var response = new byte[512];
                int size = ElevationPipe.ReadFrame(stream, new byte[4], response, probeStop.Token).GetAwaiter().GetResult();
                if (size > 1 && response[0] == (byte)ElevationMessage.Error)
                    throw ElevationPipe.DecodeError(response, size);
                int length = response[1];
                if (response[0] != (byte)ElevationMessage.Done || (length != 0 && length != 4 && length != 16) || size != 19 + length)
                    throw new IOException("The Linux packet helper did not return an ICMP probe result.");
                return new LinuxProbeReply
                {
                    Status = ((IPStatus)BinaryPrimitives.ReadInt32LittleEndian(response.AsSpan(3))).ToString(),
                    Address = length == 0 ? null : length == 4 ? new IPAddress(response.AsSpan(19, 4)) :
                        new IPAddress(response.AsSpan(19, 16), BinaryPrimitives.ReadUInt32LittleEndian(response.AsSpan(15))),
                    RoundtripTime = BitConverter.Int64BitsToDouble(BinaryPrimitives.ReadInt64LittleEndian(response.AsSpan(7))),
                    CaptureMethod = response[2] == 1 ? "Raw socket" : "Datagram socket"
                };
            }

            public Func<IPAddress, int[], bool, Tuple<IDisposable, Func<(byte[], long, byte)>, WaitHandle, Func<long>, Action<int>>> BandwidthFactory()
                => (address, ports, npcap) =>
                {
                    var addresses = address.GetAddressBytes();
                    if (ports.Length < 1 || ports.Length > 256) throw new ArgumentException("Invalid bandwidth observation ports.");
                    var adapter = Array.Find(NetworkInterface.GetAllNetworkInterfaces(), item =>
                        Array.Exists(System.Linq.Enumerable.ToArray(item.GetIPProperties().UnicastAddresses),
                            candidate => candidate.Address.Equals(address)))
                        ?? throw new IOException("Bandwidth observation needs an address on a local adapter.");
                    var settings = new byte[1 + addresses.Length + ports.Length * 2];
                    settings[0] = (byte)addresses.Length;
                    addresses.CopyTo(settings, 1);
                    for (int i = 0; i < ports.Length; i++)
                        BinaryPrimitives.WriteUInt16LittleEndian(settings.AsSpan(1 + addresses.Length + i * 2), checked((ushort)ports[i]));
                    return BandwidthRelay(OpenPacketRelay(Guid.Parse(adapter.Id), settings, npcap ? (byte)11 : (byte)10, false));
                };

            public Func<IPAddress, int[], bool, Tuple<IDisposable, Func<(byte[], long, byte)>, WaitHandle, Func<long>, Action<int>>> LinuxBandwidthFactory()
                => (_, ports, __) =>
                {
                    if (ports.Length < 1 || ports.Length > 256) throw new ArgumentException("Invalid bandwidth observation ports.");
                    var settings = new byte[ports.Length * 2];
                    for (int i = 0; i < ports.Length; i++)
                        BinaryPrimitives.WriteUInt16LittleEndian(settings.AsSpan(i * 2), checked((ushort)ports[i]));
                    return BandwidthRelay(OpenPacketRelay(Guid.Empty, settings, 27, false));
                };

            static Tuple<IDisposable, Func<(byte[], long, byte)>, WaitHandle, Func<long>, Action<int>> BandwidthRelay(PacketRelay capture)
                => Tuple.Create<IDisposable, Func<(byte[], long, byte)>, WaitHandle, Func<long>, Action<int>>(
                    capture, capture.ReadWithChannel, capture.Ready, () =>
                    {
                        var (provider, helper, relay) = capture.Drops();
                        return provider + helper + relay;
                    }, capture.AddPort);

            internal PacketRelay OpenPacketRelay(Guid adapter, byte[] settings, byte operation, bool ownLease)
            {
                lock (operationsGate)
                {
                    if (Volatile.Read(ref disposed) != 0) throw new ObjectDisposedException(nameof(RunLease));
                    WatchRole(operation);
                    if (StopRequested.IsCancellationRequested) throw new IOException(StopReason);
                    lock (grant.gate)
                    {
                        if (grant.session != session || session.Lifetime.IsReleasing)
                            throw new IOException(session.Reason);
                        if (session.Operations >= ElevationLifetime.MaxOperations)
                            throw new IOException($"All {ElevationLifetime.MaxOperations} elevated operation slots are in use.");
                        session.Operations++;
                    }
                    PacketRelay relay = null;
                    try
                    {
                        relay = new PacketRelay(session, () =>
                        {
                            lock (operationsGate) operations.Remove(relay);
                            lock (grant.gate) session.Operations--;
                            if (ownLease) Dispose();
                        }, adapter, settings, operation, closing.Token);
                        operations.Add(relay);
                        return relay;
                    }
                    catch
                    {
                        lock (grant.gate) session.Operations--;
                        throw;
                    }
                }
            }

            public void Dispose()
            {
                if (Interlocked.Exchange(ref disposed, 1) != 0) return;
                try { closing.Cancel(); } catch (AggregateException) { }
                PacketRelay[] pending;
                CancellationTokenRegistration[] roleWatches;
                lock (operationsGate)
                {
                    pending = new PacketRelay[operations.Count];
                    operations.CopyTo(pending);
                    operations.Clear();
                    roleWatches = new CancellationTokenRegistration[roles.Count];
                    roles.Values.CopyTo(roleWatches, 0);
                    roles.Clear();
                }
                try
                {
                    closeSockets.Dispose();
                    CloseAdoptedSockets();
                    foreach (var registration in roleWatches) registration.Dispose();
                    foreach (var relay in pending)
                    {
                        try { relay.Dispose(); } catch (Exception) { }
                    }
                }
                finally
                {
                    closing.Dispose();
                    ended.Dispose();
                    lock (grant.gate) grant.Release(session, peer, maintenance);
                }
            }
        }

        public sealed class DiscoveryCapture : IDisposable
        {
            readonly PacketRelay channel;
            readonly bool udpOnly;
            internal DiscoveryCapture(PacketRelay channel, bool udpOnly = false) { this.channel = channel; this.udpOnly = udpOnly; }
            public byte[] Receive() => udpOnly ? channel.ReadUdp() : channel.Read().Item1;
            public byte[] ReceiveUdp() => channel.ReadUdp();
            public void Send(byte[] frame) => channel.Send(frame);
            public long Dropped
            {
                get { var (provider, helper, relay) = channel.Drops(); return provider + helper + relay; }
            }
            public void Dispose() => channel.Dispose();
        }

        public void Dispose()
        {
            lock (gate)
            {
                Stop();
                Close("Network Tools stopped.");
                expiry.Dispose();
            }
        }

        internal sealed class PacketRelay : IDisposable
        {
            readonly Session owner;
            readonly Action release;
            readonly CancellationTokenSource stop;
            readonly Stream pipe;
            readonly ConcurrentQueue<(byte[], long)> packets = new ConcurrentQueue<(byte[], long)>();
            readonly ConcurrentQueue<(byte[], long)> udpPackets = new ConcurrentQueue<(byte[], long)>();
            readonly Task reader;
            readonly CancellationTokenRegistration releasing;
            readonly AutoResetEvent acknowledged = new AutoResetEvent(false);
            readonly TaskCompletionSource<bool> finished = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            readonly object commandGate = new object();
            readonly PacketOperationLimits limits;
            int packetCount, udpCount, disposed;
            long lastNativeDrops, lastHelperDrops, relayDrops;
            Exception failure, sendFailure;
            internal readonly AutoResetEvent Ready = new AutoResetEvent(false);
            internal string Warning { get; }

            internal PacketRelay(Session owner, Action release, Guid adapter, byte[] settings, byte operation, CancellationToken runClosing)
            {
                this.owner = owner;
                this.release = release;
                limits = PacketOperationLimits.For(operation);
                stop = CancellationTokenSource.CreateLinkedTokenSource(owner.Closed.Token);
                try
                {
                    using var opening = CancellationTokenSource.CreateLinkedTokenSource(stop.Token, owner.Lifetime.StopRequested, runClosing);
                    opening.CancelAfter(TimeSpan.FromSeconds(10));
                    pipe = owner.Transport.OpenOperation(operation, opening.Token).GetAwaiter().GetResult();
                    settings = settings ?? Array.Empty<byte>();
                    var request = new byte[2 + 16 + settings.Length];
                    request[0] = (byte)ElevationMessage.Open;
                    request[1] = operation;
                    adapter.TryWriteBytes(request.AsSpan(2, 16));
                    Array.Copy(settings, 0, request, 18, settings.Length);
                    var length = new byte[4];
                    ElevationPipe.WriteFrame(pipe, request, request.Length, opening.Token).GetAwaiter().GetResult();
                    var ack = new byte[512];
                    int size = ElevationPipe.ReadFrame(pipe, length, ack, opening.Token).GetAwaiter().GetResult();
                    if (size > 0 && ack[0] == (byte)ElevationMessage.Error)
                        throw ElevationPipe.DecodeError(ack, size);
                    if (size == 0 || ack[0] != (byte)ElevationMessage.Ready)
                        throw new IOException("The network access helper could not open the capture.");
                    if (size > 1) Warning = System.Text.Encoding.UTF8.GetString(ack, 1, size - 1);
                    releasing = owner.Lifetime.StopRequested.Register(() => Ready.Set());
                    reader = Receive();
                }
                catch (Exception error)
                {
                    pipe?.Dispose();
                    stop.Dispose();
                    Ready.Dispose();
                    acknowledged.Dispose();
                    if (error is OperationCanceledException)
                    {
                        string message = owner.Closed.IsCancellationRequested ? owner.Reason :
                            owner.Lifetime.StopRequested.IsCancellationRequested ? "Network access was released." :
                            "The network access helper did not open the capture in time.";
                        throw new IOException(message, error);
                    }
                    throw;
                }
            }

            async Task Receive()
            {
                var length = new byte[4];
                var buffer = new byte[ElevationPipe.MaxFrame];
                try
                {
                    int size;
                    while ((size = await ElevationPipe.ReadFrame(pipe, length, buffer, stop.Token).ConfigureAwait(false)) != 0)
                    {
                        switch ((ElevationMessage)buffer[0])
                        {
                            case ElevationMessage.Data:
                                ReadPackets(buffer, size);
                                Ready.Set();
                                break;
                            case ElevationMessage.Dropped when size == 17:
                                ReportDrops(buffer);
                                break;
                            case ElevationMessage.Error:
                                throw ElevationPipe.DecodeError(buffer, size);
                            case ElevationMessage.SendError:
                                Volatile.Write(ref sendFailure, ElevationPipe.DecodeError(buffer, size));
                                acknowledged.Set();
                                break;
                            case ElevationMessage.Sent when size == 1:
                                acknowledged.Set();
                                break;
                            case ElevationMessage.Done when size == 17:
                                ReportDrops(buffer);
                                finished.TrySetResult(true);
                                return;
                            default: throw new InvalidDataException("Invalid elevated capture message.");
                        }
                    }
                    failure = new IOException("The network access helper stopped the capture.");
                }
                catch (Exception error) { Interlocked.CompareExchange(ref failure, error, null); }
                finally { finished.TrySetResult(false); Ready.Set(); acknowledged.Set(); }
            }

            void ReportDrops(byte[] buffer)
            {
                long native = BinaryPrimitives.ReadInt64LittleEndian(buffer.AsSpan(1));
                long helper = BinaryPrimitives.ReadInt64LittleEndian(buffer.AsSpan(9));
                if (native < lastNativeDrops || helper < lastHelperDrops)
                    throw new InvalidDataException("Invalid elevated capture counters.");
                Interlocked.Add(ref owner.NativeDrops, native - lastNativeDrops);
                Interlocked.Add(ref owner.HelperDrops, helper - lastHelperDrops);
                lastNativeDrops = native;
                lastHelperDrops = helper;
            }

            void ReadPackets(byte[] buffer, int size)
            {
                for (int offset = 1; offset < size;)
                {
                    if (size - offset < 11) throw new InvalidDataException("Incomplete elevated capture frame.");
                    int length = BinaryPrimitives.ReadUInt16LittleEndian(buffer.AsSpan(offset));
                    int channel = buffer[offset + 10];
                    if (size > limits.BatchBytes || length < 14 || length > limits.FrameBytes ||
                        size - offset - 11 < length || channel > 1)
                        throw new InvalidDataException("Invalid elevated capture frame size.");
                    ref int queueCount = ref (channel == 0 ? ref packetCount : ref udpCount);
                    if (Interlocked.Increment(ref queueCount) > limits.QueuePackets)
                    {
                        Interlocked.Decrement(ref queueCount);
                        Interlocked.Increment(ref owner.RelayDrops);
                        Interlocked.Increment(ref relayDrops);
                    }
                    else (channel == 0 ? packets : udpPackets).Enqueue((buffer.AsSpan(offset + 11, length).ToArray(),
                        BinaryPrimitives.ReadInt64LittleEndian(buffer.AsSpan(offset + 2))));
                    offset += length + 11;
                }
            }

            internal (byte[], long) Read() => ReadFrom(packets, ref packetCount);
            internal byte[] ReadUdp() => ReadFrom(udpPackets, ref udpCount).Item1;
            internal (byte[], long, byte) ReadWithChannel()
            {
                var (bytes, value) = ReadFrom(packets, ref packetCount);
                if (bytes != null) return (bytes, value, 0);
                (bytes, value) = ReadFrom(udpPackets, ref udpCount);
                return (bytes, value, 1);
            }
            internal (long, long, long) Drops() =>
                (Interlocked.Read(ref lastNativeDrops), Interlocked.Read(ref lastHelperDrops), Interlocked.Read(ref relayDrops));

            (byte[], long) ReadFrom(ConcurrentQueue<(byte[], long)> queue, ref int queueCount)
            {
                if (owner.Closed.IsCancellationRequested) throw new IOException(owner.Reason);
                if (owner.Lifetime.StopRequested.IsCancellationRequested) throw new IOException(owner.Reason);
                if (queue.TryDequeue(out var packet))
                {
                    Interlocked.Decrement(ref queueCount);
                    return packet;
                }
                if (failure != null) throw new IOException(failure.Message, failure);
                return default;
            }

            internal void Send(byte[] packet) => Command(ElevationMessage.Send, packet);
            internal void Register(byte[] mac) => Command(ElevationMessage.Register, mac);
            internal void AddPort(int port)
            {
                var bytes = new byte[2];
                BinaryPrimitives.WriteUInt16LittleEndian(bytes, checked((ushort)port));
                Command(ElevationMessage.Port, bytes);
            }

            void Command(ElevationMessage type, byte[] payload)
            {
                lock (commandGate)
                {
                    if (owner.Closed.IsCancellationRequested) throw new IOException(owner.Reason);
                    if (failure != null) throw failure;
                    if (payload.Length > limits.SendBytes && !(type == ElevationMessage.Port && payload.Length == 2))
                        throw new IOException("The packet is too large for the helper.");
                    var message = new byte[payload.Length + 1];
                    message[0] = (byte)type;
                    payload.CopyTo(message, 1);
                    using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
                    deadline.CancelAfter(TimeSpan.FromSeconds(5));
                    try
                    {
                        ElevationPipe.WriteFrame(pipe, message, message.Length, deadline.Token).GetAwaiter().GetResult();
                        if (WaitHandle.WaitAny(new[] { acknowledged, deadline.Token.WaitHandle }) != 0)
                            throw new IOException(owner.Closed.IsCancellationRequested ? owner.Reason :
                                "The elevated sender did not acknowledge the packet.");
                    }
                    catch (Exception error)
                    {
                        var reason = owner.Closed.IsCancellationRequested ? owner.Reason : error.Message;
                        failure = new IOException(reason, error);
                        stop.Cancel();
                        pipe.Dispose();
                        throw failure;
                    }
                    if (failure != null) throw failure;
                    var failedSend = Interlocked.Exchange(ref sendFailure, null);
                    if (failedSend != null) throw failedSend;
                }
            }

            public void Dispose()
            {
                if (Interlocked.Exchange(ref disposed, 1) != 0) return;
                try
                {
                    lock (commandGate)
                    {
                        using var deadline = new CancellationTokenSource(200);
                        try
                        {
                            ElevationPipe.WriteFrame(pipe, new[] { (byte)ElevationMessage.Stop }, 1, deadline.Token,
                                writeDeadline: deadline.Token)
                                .GetAwaiter().GetResult();
                            finished.Task.Wait(deadline.Token);
                        }
                        catch (Exception error) when (error is IOException || error is OperationCanceledException ||
                            error is ObjectDisposedException) { }
                    }
                    stop.Cancel();
                    pipe.Dispose();
                    reader.GetAwaiter().GetResult();
                }
                finally
                {
                    releasing.Dispose();
                    Ready.Dispose();
                    acknowledged.Dispose();
                    stop.Dispose();
                    release?.Invoke();
                }
            }
        }
    }
}
