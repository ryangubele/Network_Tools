using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;

namespace NetworkTools.Traces
{
    public sealed class Sample
    {
        public long Sequence { get; set; }
        public int Hop { get; set; }
        public int Round { get; set; }
        public string Protocol { get; set; } = "ICMP";
        public long? Time { get; set; }
        internal DateTime? Timestamp => Time >= -62135596800000L && Time <= 253402300799999L
            ? DateTimeOffset.FromUnixTimeMilliseconds(Time.Value).UtcDateTime : (DateTime?)null;
        public string Status { get; set; }
        public string Address { get; set; }
        public double? Ms { get; set; }
        public bool Reached { get; set; }
        internal bool Rejected => Address != null && !Reached &&
            (Status == "DestinationUnreachable" || Status == "DestinationNetworkUnreachable" ||
             Status == "DestinationHostUnreachable" || Status == "DestinationProtocolUnreachable" ||
             Status == "DestinationPortUnreachable" || Status == "DestinationProhibited" ||
             Status == "DestinationScopeMismatch");
    }

    // Shared raw sample budget. The hub owns weak references so that expiring
    // a capture releases its pages even when no further probes arrive.
    internal sealed class HistoryBudget
    {
        internal const int PageSize = 256, BytesPerSample = 256; // includes strings and object overhead
        internal readonly long Capacity = Math.Max(64L << 20, GC.GetGCMemoryInfo().TotalAvailableMemoryBytes / 100);
        readonly LinkedList<WeakReference<Page>> pages = new LinkedList<WeakReference<Page>>();

        internal sealed class Page : List<Sample>
        {
            internal LinkedListNode<Page> Owner;
            internal LinkedListNode<WeakReference<Page>> Reservation;
            internal Page() : base(PageSize) {}
            internal void Release()
            {
                Owner.List.Remove(Owner);
                Reservation.List.Remove(Reservation);
            }
        }

        internal void Add(LinkedList<Page> archive, Sample sample)
        {
            if (archive.Last == null || archive.Last.Value.Count == PageSize)
            {
                if (pages.Count >= Capacity / (BytesPerSample * PageSize))
                {
                    if (pages.First.Value.TryGetTarget(out var oldest)) oldest.Release();
                    else pages.RemoveFirst();
                }
                var page = new Page();
                page.Owner = archive.AddLast(page);
                page.Reservation = pages.AddLast(new WeakReference<Page>(page));
            }
            archive.Last.Value.Add(sample);
        }
    }

    // Keep browser and wire replay small. Totals cover every observed probe.
    internal sealed class ProbeHistory : IEnumerable<Sample>
    {
        const int Limit = 512;
        readonly Queue<Sample> recent = new Queue<Sample>();
        readonly Dictionary<(string Protocol, int Hop), List<Total>> groups =
            new Dictionary<(string, int), List<Total>>();
        internal bool Rolled { get; private set; }
        LinkedList<HistoryBudget.Page> archive = new LinkedList<HistoryBudget.Page>();
        long last;
        internal long Last => last;
        internal TraceDns Resolver { get; private set; }
        bool remote;
        internal void ResolveWith(TraceDns resolver, bool fromPeer)
        {
            if (Resolver == resolver) return;
            Resolver = resolver;
            remote = fromPeer;
            if (resolver != null)
                foreach (var t in groups.Values.SelectMany(group => group)) resolver.Track(t.Address,remote);
        }
        internal object Names()
        {
            if (Resolver == null) return null;
            var names = new Dictionary<string,string>();
            foreach (var t in groups.Values.SelectMany(group => group))
            {
                var name = Resolver.Name(t.Address,remote);
                if (name != null) names[t.Address] = name;
            }
            return names;
        }
        // A successful flush can leave a partially consumed first page as well as a growing tail.
        internal int Retained => archive.Count < 2 ? archive.First?.Value.Count ?? 0 :
            archive.First.Value.Count + (archive.Count - 2) * HistoryBudget.PageSize + archive.Last.Value.Count;
        internal object Archive => archive;
        // Copy the growing tail and the page a previous write may partly release.
        // Other full pages stay immutable even when eviction unlinks them.
        internal IEnumerable<Sample> Pending(long after, out int count)
        {
            var pages = new List<IEnumerable<Sample>>();
            count = 0;
            foreach (var page in archive)
            {
                if (page[0].Sequence > last) break;
                if (page.Last().Sequence <= after) continue;
                if (page.Count == HistoryBudget.PageSize && page[0].Sequence > after && page.Last().Sequence <= last)
                {
                    pages.Add(page);
                    count += page.Count;
                }
                else
                {
                    var copy = page.Where(s => s.Sequence > after && s.Sequence <= last).ToArray();
                    pages.Add(copy);
                    count += copy.Length;
                }
            }
            return pages.SelectMany(page => page);
        }
        internal void Saved(long through)
        {
            while (archive.First != null && archive.First.Value.Last().Sequence <= through) archive.First.Value.Release();
            if (archive.First != null) archive.First.Value.RemoveAll(s => s.Sequence <= through);
        }
        public IEnumerator<Sample> GetEnumerator() => recent.GetEnumerator();
        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();

        internal sealed class Total
        {
            public string Protocol { get; set; }
            public int Hop { get; set; }
            public string Address { get; set; }
            public bool Reached { get; set; }
            public long Count { get; set; }
            public double Min { get; set; }
            public double Sum { get; set; }
            public double Max { get; set; }
            public double M2 { get; set; }
            public double? LastMs { get; set; }
            public string RejectionStatus { get; set; }
            public string RejectionAddress { get; set; }
            internal double Mean;
            internal long LastSequence, RejectionSequence;
            internal Total Copy() => (Total)MemberwiseClone();
        }

        internal void Append(Sample s, HistoryBudget budget)
        {
            Resolver?.Track(s.Address,remote);
            budget.Add(archive,s);
            last = s.Sequence;
            if (recent.Count == Limit) { recent.Dequeue(); Rolled = true; }
            recent.Enqueue(s);
            var key = (s.Protocol, s.Hop);
            if (!groups.TryGetValue(key, out var list)) groups[key] = list = new List<Total>();
            var total = list.FirstOrDefault(t => t.Address == s.Address && t.Reached == s.Reached);
            if (total == null)
            {
                // Bound the number of distinct addresses an untrusted peer can introduce.
                var address = s.Address;
                if (address != null && list.Count(t => t.Address != null && t.Reached == s.Reached) >= 16)
                {
                    address = "Other responders";
                    total = list.FirstOrDefault(t => t.Address == address && t.Reached == s.Reached);
                }
                if (total == null)
                {
                    total = new Total { Protocol = s.Protocol, Hop = s.Hop, Address = address, Reached = s.Reached };
                    list.Add(total);
                }
            }
            double ms = s.Ms ?? 0;
            total.Min = total.Count == 0 ? ms : Math.Min(total.Min, ms);
            total.Max = Math.Max(total.Max, ms);
            total.Sum += ms;
            total.Count++;
            double delta = ms - total.Mean;
            total.Mean += delta / total.Count;
            total.M2 += delta * (ms - total.Mean);
            total.LastMs = s.Ms;
            total.LastSequence = s.Sequence;
            if (s.Rejected)
            {
                total.RejectionStatus = s.Status;
                total.RejectionAddress = s.Address;
                total.RejectionSequence = s.Sequence;
            }
        }

        internal Total[] Totals() => Rolled ? groups.Values.SelectMany(list => list).Select(t => t.Copy()).ToArray() : null;

        internal object[] Summary()
        {
            return groups.OrderBy(g => g.Key.Protocol).ThenBy(g => g.Key.Hop).Select(g => {
                var responses = g.Value.Where(t => t.Address != null).ToArray();
                long sent = g.Value.Sum(t => t.Count), replies = responses.Sum(t => t.Count);
                double? mean = replies == 0 ? (double?)null : responses.Sum(t => t.Sum) / replies;
                var rejection = g.Value.Where(t => t.RejectionSequence > 0)
                    .OrderByDescending(t => t.RejectionSequence).FirstOrDefault();
                return (object)new {
                    g.Key.Protocol, g.Key.Hop, Sent = sent, Received = replies,
                    LossPercent = Math.Round(100.0 * (sent - replies) / sent, 2),
                    g.Value.OrderByDescending(t => t.LastSequence).First().LastMs,
                    MinMs = responses.Min(t => (double?)t.Min),
                    AvgMs = mean.HasValue ? Math.Round(mean.Value, 3) : (double?)null,
                    MaxMs = responses.Max(t => (double?)t.Max),
                    StdDevMs = mean.HasValue ? Math.Round(Math.Sqrt(Math.Max(0, responses.Sum(t =>
                        t.M2 + t.Count * Math.Pow(t.Mean - mean.Value, 2)) / replies)), 3) : (double?)null,
                    DestinationReached = responses.Any(t => t.Reached),
                    RejectionStatus = rejection?.RejectionStatus, RejectionAddress = rejection?.RejectionAddress,
                    Responders = responses.Select(t => new { t.Address, HostName = Resolver?.Name(t.Address,remote),
                        Received = t.Count, t.Reached, t.Min, t.Sum, t.Max }).ToArray()
                };
            }).ToArray();
        }

        internal Sample[] PageAfter(long after, int limit)
        {
            // Raw pages can expire or be flushed to CSV while an agent is paging.
            // Sequence numbers stay stable. Include the recent replay tail once.
            var page = new List<Sample>();
            foreach (var block in archive)
            {
                if (block.Last().Sequence <= after) continue;
                foreach (var sample in block)
                {
                    if (sample.Sequence <= after || sample.Sequence > last) continue;
                    page.Add(sample);
                    after = sample.Sequence;
                    if (page.Count == limit) return page.ToArray();
                }
            }
            page.AddRange(recent.Where(s => s.Sequence > after).Take(limit - page.Count));
            return page.ToArray();
        }

        internal ProbeHistory Snapshot()
        {
            var copy = new ProbeHistory { Rolled = Rolled, archive = archive, last = last, Resolver = Resolver, remote = remote };
            foreach (var s in recent) copy.recent.Enqueue(s);
            foreach (var group in groups) copy.groups[group.Key] = group.Value.Select(t => t.Copy()).ToList();
            return copy;
        }
    }

    public sealed class Capture
    {
        public string Id { get; internal set; } = Guid.NewGuid().ToString("N");
        internal DateTime StartedAt = DateTime.UtcNow;
        public string Target { get; internal set; }
        public int Rounds { get; internal set; }
        public string Probe { get; internal set; } = "Auto";
        public int Hops { get; internal set; }
        public int Timeout { get; internal set; }
        public string UdpCapture { get; internal set; } = "PacketMonitor";
        public bool LocalTab { get; internal set; }
        internal readonly Dictionary<(string, int), object> Rows = new Dictionary<(string, int), object>();
        internal string Error;
        public CancellationToken Token => Stop.Token;
        internal readonly CancellationTokenSource Stop = new CancellationTokenSource();
        internal string State = "Running";
        internal DateTime Ended;
        internal bool PeerStarted;
        public bool RequestedByPeer => PeerStarted;
        volatile bool operatorUsesAccess;
        Action<bool> elevationOwner;
        readonly object operatorAccessGate = new object();
        public bool OperatorUsesAccess => operatorUsesAccess;

        public void WatchElevationOwner(Action<bool> observer)
        {
            lock (operatorAccessGate)
            {
                elevationOwner = observer;
                observer?.Invoke(operatorUsesAccess);
            }
        }

        internal void SetOperatorAccess(bool owned)
        {
            lock (operatorAccessGate)
            {
                if (operatorUsesAccess == owned) return;
                operatorUsesAccess = owned;
                elevationOwner?.Invoke(owned);
            }
        }

        internal TraceRecording Recording;
        internal bool Started;
        internal ProbeHistory Samples = new ProbeHistory();
    }

    internal sealed class Peer
    {
        internal string Id = Guid.NewGuid().ToString("N");
        internal Wire Wire, Dialing;
        internal TcpListener PairListener;
        internal bool Paired, WireInbound, Command;
        internal string Address, LocalAddress, Key, Expected, Endpoint, Name;
        internal bool Inbound, Approved, Accepted, Held, Retry, Retried, Auto, Closed;
        internal long Connection;
        internal int Port, AcceptedPort;
        internal string Host, Error;
        internal DateTime Since = DateTime.UtcNow;
        internal bool Verified => Key != null && Key == Expected;
        internal bool Ready => !Closed && Approved && Accepted && !Held && Wire != null;
        internal string Status = "Connecting";
        internal readonly List<Exchange> Exchanges = new List<Exchange>();
        // Survive closing a stopped tab while the verified connection is down.
        internal readonly HashSet<string> PendingStops = new HashSet<string>();
    }

    // Mutated under the hub lock. Use monotonic time, including across clock changes.
    internal sealed class TraceAllowance
    {
        readonly int capacity, rate;
        double remaining;
        long last = Environment.TickCount64;

        internal TraceAllowance(int capacity, int rate)
        {
            this.capacity = capacity;
            this.rate = rate;
            remaining = capacity;
        }

        internal bool Take()
        {
            long now = Environment.TickCount64;
            remaining = Math.Min(capacity, remaining + (now - last) * rate / 1000d);
            last = now;
            if (remaining < 1) return false;
            remaining--;
            return true;
        }
    }

    internal sealed class Exchange
    {
        internal readonly TraceAllowance Samples = new TraceAllowance(1024, 256);
        internal readonly string RunId = Guid.NewGuid().ToString("N");
        internal string Id, Target, State;
        internal string Probe = "Auto";
        internal int Rounds, Hops, Timeout;
        internal bool Incoming, Open, ShareLocal, CanResume, Frozen;
        internal CancellationTokenSource Automatic;
        internal CancellationToken Delivery => Automatic?.Token ?? CancellationToken.None;
        internal Capture Local;
        internal readonly ProbeHistory Remote = new ProbeHistory();
        internal long Last;
        internal DateTime Updated = DateTime.UtcNow;
        internal bool Gap;
        internal TraceRecording Recording;
    }

    public sealed partial class TraceHub : IDisposable
    {
        // One bounded cursor per browser, never a shared selection on the hub.
        public sealed class Feed
        {
            internal string Selected, PeerId;
            internal Dictionary<string,long> Positions = new Dictionary<string,long>();
        }

        public Feed Subscribe(string selected, string peerId) => new Feed { Selected = selected, PeerId = peerId };
        Action Wake;
        long revision;
        public long Revision => Interlocked.Read(ref revision);

        // Producers only complete WebWakeup's signal. The server renders snapshots.
        void Changed()
        {
            Interlocked.Increment(ref revision);
            Wake?.Invoke();
        }

        public object Activity()
        {
            lock (gate) return new {
                running = captures.Any(c => c.State == "Running" && !c.Stop.IsCancellationRequested) ||
                    peers.Any(p => p.Exchanges.Any(x => x.State == "Running" || x.State == "Serving")),
                waiting = peers.Sum(p => (p.Status == "Awaiting approval" && !p.Approved ? 1 : 0) +
                    p.Exchanges.Count(x => x.Incoming && x.State == "Pending"))
            };
        }

        const int MaxHandshakes = 64, HandshakesPerSource = 16;
        const int MaxPairings = 12, PairingsPerSource = 4;
        readonly object gate = new object();
        readonly HistoryBudget history = new HistoryBudget();
        readonly List<TraceRecording> recordings = new List<TraceRecording>();
        readonly List<Peer> peers = new List<Peer>();
        readonly List<Capture> captures = new List<Capture>();
        readonly HashSet<Wire> handshakes = new HashSet<Wire>();
        // Connections of removed peers, until the other side has read the last message.
        readonly HashSet<Wire> leaving = new HashSet<Wire>();
        readonly string directory;
        X509Certificate2 identity;
        TcpListener listener;
        bool disposed;
        Capture commandCapture;
        bool commandAllowed;
        public bool ListenerAutoAccept { get; set; }
        public bool CommandSession { get; set; }
        public bool InteractiveCommand { get; set; }
        public string CommandUdpCapture { get; set; } = "PacketMonitor";

        // Only endpoints explicitly selected on this terminal can wait for the
        // operator. An unsolicited connection cannot opt in through its messages.
        bool WaitForOperator(Peer p) => CommandSession && InteractiveCommand && !p.Inbound && p.Port > 0;

        string displayName = DefaultName();

        static bool ValidName(string name) => name != null && name.Length <= 32 && name == name.Trim() &&
            !IPAddress.TryParse(name, out _) && !name.Contains("  ") &&
            !System.Text.RegularExpressions.Regex.IsMatch(name, @"\A[\d.]+\z") &&
            !String.Equals(name, "Local", StringComparison.OrdinalIgnoreCase) &&
            System.Text.RegularExpressions.Regex.IsMatch(name, @"\A[A-Za-z0-9][A-Za-z0-9 _.-]*\z");

        static string DefaultName()
        {
            string name = Environment.MachineName.Split('.')[0];
            if (name.Length > 32) name = name.Substring(0,32);
            return ValidName(name) ? name : "Peer";
        }

        public void SetDisplayName(string value)
        {
            var name = String.IsNullOrWhiteSpace(value) ? DefaultName() :
                System.Text.RegularExpressions.Regex.Replace(value.Trim(' '), @" +", " ");
            if (!ValidName(name)) throw new ArgumentException("Use up to 32 letters, numbers, spaces, dots, underscores or hyphens. Start with a letter or number. Local and IP addresses are reserved.");
            lock (gate)
            {
                displayName = name;
                Changed();
                foreach (var peer in peers.Where(p => p.Ready))
                    peer.Wire.Send(new Message { Kind = "name", Name = name });
            }
        }

        // Tests can exercise a disposable permission directory without touching the OS certificate store.
        readonly bool temporaryIdentity;
        readonly Func<IPAddress,Task<string>> lookup;
        public TraceHub(string directory, bool temporaryIdentity = false, Func<IPAddress,Task<string>> lookup = null)
        {
            this.lookup = lookup;
            this.directory = String.IsNullOrEmpty(directory) ? null : Path.Combine(directory, "v1");
            this.temporaryIdentity = temporaryIdentity || this.directory == null;
        }

        static string Literal(string text)
        {
            var ip = IPAddress.Parse(text);
            if (!String.Equals(text, ip.ToString(), StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("Enter a single unicast IP address.");
            if (ip.AddressFamily == AddressFamily.InterNetworkV6 && !ip.IsIPv6LinkLocal) ip.ScopeId = 0;
            if (ip.IsIPv6Multicast || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) ||
                (ip.AddressFamily == AddressFamily.InterNetwork && ip.GetAddressBytes()[0] >= 224))
                throw new ArgumentException("Enter a single unicast IP address.");
            if (ip.IsIPv4MappedToIPv6) return Literal(ip.MapToIPv4().ToString());
            return ip.ToString();
        }

        void Initialize()
        {
            if (disposed) throw new ObjectDisposedException("TraceHub");
            if (identity == null)
            {
                identity = LoadIdentity();
                RefreshTrust();
            }
        }



        public void Listen(string address, int port)
        {
            lock (gate)
            {
                Initialize();
                if (listener != null) throw new InvalidOperationException("Already listening on " + listener.LocalEndpoint + ". Stop listening before changing the local address or port.");
                var endpoint = new IPEndPoint(IPAddress.Parse(address), port);
                listener = peers.Select(p => p.PairListener).FirstOrDefault(l => l != null && l.LocalEndpoint.Equals(endpoint))
                    ?? StartListener(endpoint);
                listenerError = null;
                Changed();
            }
        }

        TcpListener StartListener(IPEndPoint endpoint)
        {
            var server = new TcpListener(endpoint);
            try { server.Start(8); }
            catch (SocketException e)
            {
                server.Stop();
                if (e.SocketErrorCode == SocketError.AddressAlreadyInUse)
                    throw new InvalidOperationException(endpoint + " is already in use. Choose another local address or port.");
                if (e.SocketErrorCode == SocketError.AddressNotAvailable)
                    throw new InvalidOperationException(endpoint.Address + " is not assigned to this machine. Enter a local IP or use Add peer for a remote address.");
                if (e.SocketErrorCode == SocketError.AccessDenied)
                    throw new InvalidOperationException("The system blocked listening on " + endpoint + ". Choose a different port or check your permissions.");
                throw new InvalidOperationException("Could not listen on " + endpoint + ". " + e.Message);
            }
            _ = Task.Run(() => Accept(server));
            return server;
        }

        void ReleaseListener(Peer peer)
        {
            var server = peer.PairListener;
            peer.PairListener = null;
            if (server != null && server != listener && !peers.Any(p => p.PairListener == server)) server.Stop();
        }

        public void StopListening()
        {
            lock (gate)
            {
                if (listener != null && !peers.Any(p => p.PairListener == listener)) listener.Stop();
                listener = null;
                Changed();
            }
        }

        static string Hostname(string value)
        {
            if (String.IsNullOrWhiteSpace(value) || IPAddress.TryParse(value.Trim(), out _)) return null;
            return value.Trim().TrimEnd('.');
        }

        static string SourceGroup(string address)
        {
            var ip = IPAddress.Parse(address);
            if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
            return ip.AddressFamily == AddressFamily.InterNetworkV6
                ? BitConverter.ToString(ip.GetAddressBytes(), 0, 8) : ip.ToString();
        }

        // Admission order matters only for unfinished handshakes. Established
        // connections and pairing prompts have independent limits.
        readonly List<(Wire Wire, string Group)> accepting = new List<(Wire, string)>();

        void Admit(Wire wire, string group)
        {
            string replace = null;
            if (accepting.Count(a => a.Group == group) >= HandshakesPerSource) replace = group;
            else if (accepting.Count >= MaxHandshakes)
                replace = accepting.GroupBy(a => a.Group).OrderByDescending(g => g.Count()).First().Key;
            if (replace != null)
            {
                var oldest = accepting.First(a => a.Group == replace);
                accepting.Remove(oldest);
                handshakes.Remove(oldest.Wire);
                oldest.Wire.Dispose();
            }
            handshakes.Add(wire);
            accepting.Add((wire,group));
        }
        internal Func<TcpListener, Task<TcpClient>> AcceptClient = server => server.AcceptTcpClientAsync();
        string listenerError;
        bool Listening(TcpListener server) => !disposed &&
            (server == listener || peers.Any(p => p.PairListener == server));

        async Task Accept(TcpListener server)
        {
            int delay = 10;
            try
            {
                while (true)
                {
                    TcpClient socket;
                    try { socket = await AcceptClient(server).ConfigureAwait(false); }
                    catch (Exception error) when (error is SocketException || error is InvalidOperationException)
                    {
                        lock (gate)
                        {
                            // On Linux, a firewall can deny an individual accept (EPERM).
                            if (!Listening(server) || server.Server?.IsBound != true ||
                                error is SocketException se && se.SocketErrorCode == SocketError.NotSocket) return;
                        }
                        await Task.Delay(delay).ConfigureAwait(false);
                        delay = Math.Min(1000,delay * 2);
                        continue;
                    }

                    delay = 10;
                    Wire wire = null;
                    try
                    {
                        var remote = ((IPEndPoint)socket.Client.RemoteEndPoint).Address.ToString();
                        var group = SourceGroup(remote);
                        lock (gate)
                        {
                            if (!Listening(server)) return;
                            if (server != listener && !peers.Any(p => p.PairListener == server && !p.Closed && p.Address == remote)) continue;
                            wire = new Wire(socket);
                            Admit(wire, group);
                            _ = Task.Run(() => Run(wire, null, server));
                            socket = null; // Run now owns the connection.
                        }
                    }
                    catch (Exception)
                    {
                        // A failed admission belongs to this connection alone.
                        if (wire != null) lock (gate)
                        {
                            handshakes.Remove(wire);
                            accepting.RemoveAll(a => a.Wire == wire);
                        }
                    }
                    finally { socket?.Dispose(); }
                }
            }
            finally
            {
                lock (gate)
                {
                    if (listener == server)
                    {
                        listener = null;
                        listenerError = "Peer listener stopped. Check the local address and listen again.";
                    }
                    foreach (var p in peers.Where(p => p.PairListener == server))
                    {
                        p.PairListener = null;
                        p.Error = "Peer listener stopped. Try adding the peer again.";
                    }
                    server.Stop();
                    Changed();
                }
            }
        }

        public string Connect(string address, int port, string host = null) => AddPeer(address, port, null, host);

        public string Pair(string address, int port, string localAddress = null, string host = null)
        {
            var target = IPAddress.Parse(Literal(address));
            if (port < 1 || port > 65535) throw new ArgumentException("Enter a valid port.");
            IPAddress local;
            if (String.IsNullOrEmpty(localAddress))
            {
                // Ask the routing table which interface reaches this peer. No datagram is sent.
                using (var route = new Socket(target.AddressFamily, SocketType.Dgram, ProtocolType.Udp))
                {
                    route.Connect(target, port);
                    local = ((IPEndPoint)route.LocalEndPoint).Address;
                }
            }
            else local = IPAddress.Parse(Literal(localAddress));
            // A local port forward already owns its endpoint. Never connect to our own listener.
            return AddPeer(address, port, local.Equals(target) ? null : new IPEndPoint(local, port), host);
        }

        string AddPeer(string address, int port, IPEndPoint local, string host)
        {
            lock (gate)
            {
                Initialize();
                if (port < 1 || port > 65535) throw new ArgumentException("Enter a valid port.");
                var ip = Literal(address);
                string endpoint = "[" + ip + "]:" + port;
                if (peers.Count(p => !p.Inbound || p.Approved) >= 16 || peers.Any(p => p.Endpoint == endpoint && !p.Closed))
                    throw new InvalidOperationException("Already connected or peer limit reached.");
                var peer = new Peer { Address = ip, Endpoint = endpoint, Port = port, Host = Hostname(host) };
                if (local != null)
                {
                    peer.Paired = true;
                    peer.LocalAddress = local.Address.ToString();
                    peer.PairListener = listener != null && listener.LocalEndpoint.Equals(local) ? listener :
                        peers.Select(p => p.PairListener).FirstOrDefault(l => l != null && l.LocalEndpoint.Equals(local))
                        ?? StartListener(local);
                }
                peers.Add(peer);
                Changed();
                _ = Task.Run(() => Dial(peer));
                return peer.Id;
            }
        }

        async Task Dial(Peer peer)
        {
            while (true)
            {
                var address = IPAddress.Parse(peer.Address);
                var socket = new TcpClient(address.AddressFamily);
                try
                {
                    if (peer.Paired) socket.Client.Bind(new IPEndPoint(IPAddress.Parse(peer.LocalAddress), 0));
                    using (var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8)))
                    using (deadline.Token.Register(socket.Dispose))
                        await socket.ConnectAsync(address, peer.Port).ConfigureAwait(false);
                    var wire = new Wire(socket);
                    lock (gate)
                    {
                        // Drop this connection if the peer reached us first.
                        if (peer.Closed || disposed || peer.Wire != null) { wire.Dispose(); return; }
                        handshakes.Add(wire);
                        peer.Dialing = wire;
                    }
                    await Run(wire, peer).ConfigureAwait(false);
                }
                catch (Exception)
                {
                    socket.Dispose();
                    lock (gate)
                        if (!peer.Closed && peer.Wire == null) peer.Error = "Could not reach the peer. Check the address, port and listener.";
                }
                lock (gate)
                {
                    if (disposed || peer.Closed || peer.Wire != null) return;
                    Changed();
                    bool retry = peer.Retry;
                    peer.Retry = false;
                    if (peer.Paired && peer.PairListener != null && (peer.Key == null || retry))
                    {
                        peer.Status = "Waiting for peer";
                    }
                    else if (!peer.Verified || !peer.Approved)
                    {
                        peer.Status = "Disconnected";
                        if (!peer.Verified)
                        {
                            peer.Approved = false;
                            ReleaseListener(peer);
                        }
                        return;
                    }
                    else peer.Status = "Reconnecting";
                }
                await Task.Delay(3000).ConfigureAwait(false);
                lock (gate)
                    if (disposed || peer.Closed || peer.Wire != null || (peer.Status == "Disconnected" && !peer.Verified)) return;
            }
        }

        void FinishDial(Peer peer, Wire wire)
        {
            if (peer == null || peer.Dialing != wire) return;
            peer.Dialing = null;
            if (!peer.Held || peer.Wire?.Ending == true) return;
            peer.Held = false;
            if (disposed || peer.Closed || !peer.Approved || peer.Wire == null) return;
            Accept(peer);
            Changed();
        }

        bool MakePairingRoom(string address, string key)
        {
            // Keep a slot for a remembered identity both globally and per source.
            int reserve = Saved(key, ".verified") ? 0 : 1;
            var source = SourceGroup(address);
            var pending = peers.Where(p => p.Inbound && !p.Approved && p.Wire != null).ToArray();
            bool sourceFull = pending.Count(p => SourceGroup(p.Address) == source) >= PairingsPerSource - reserve;
            if (!sourceFull && pending.Length < MaxPairings - reserve) return true;

            // A full source can only replace its own requests. Otherwise take the
            // oldest eligible request from the busiest group, preserving singletons.
            var replace = pending.GroupBy(p => SourceGroup(p.Address))
                .Where(g => g.Count() > 1 && (!sourceFull || g.Key == source))
                .OrderByDescending(g => g.Count())
                .SelectMany(g => g.OrderBy(p => p.Since))
                .FirstOrDefault(p => !p.Verified && !Saved(p.Key, ".verified"));
            if (replace == null) return false;
            // Making room isn't a refusal. The other operator may already have approved this session.
            replace.Wire.Dispose();
            RemovePeer(replace);
            return true;
        }

        Peer AttachConnection(Wire wire, Peer dial, TcpListener server)
        {
            bool inbound = server != null;
            if (disposed || dial?.Closed == true || (inbound && !Listening(server))) return null;
            string own = Identity.Fingerprint(identity);
            if (own == wire.Key)
            {
                if (dial != null) dial.Error = "This is your own peer identity.";
                return null;
            }
            if (dial?.Key != null && dial.Key != wire.Key)
            {
                dial.Error = "A different identity answered. Waiting for the verified peer.";
                return null;
            }

            // Resolve a session only after mutual TLS and version agreement.
            // A pairing listener filters addresses, but an address owns no history.
            var session = peers.FirstOrDefault(p => !p.Closed && p.Key == wire.Key &&
                (p.Wire != null || (p.Verified && p.Approved)));
            if (inbound && server != listener &&
                !peers.Any(p => p.PairListener == server && p.Address == wire.Address && !p.Closed)) return null;
            if (session != null && dial != null && session != dial)
            {
                dial.Error = "This identity already has a peer session.";
                return null;
            }
            if (session == null)
            {
                session = dial ?? peers.FirstOrDefault(p => (p.Key == null || p.Key == wire.Key) && !p.Closed &&
                    p.PairListener == server && p.Address == wire.Address);
            }
            if (session == null)
            {
                if (!MakePairingRoom(wire.Address, wire.Key)) return null;
                session = new Peer { Address = wire.Address, Endpoint = "[" + wire.Address + "]:incoming", Inbound = true };
            }
            if (session.Key == null)
            {
                session.Key = wire.Key;
                LoadTrust(session);
            }
            if (session.Wire != null)
            {
                bool preferInbound = String.CompareOrdinal(own, wire.Key) > 0;
                if (!session.Paired || session.Ready || session.WireInbound == inbound || inbound != preferInbound)
                    return null;
                session.Wire.Dispose();
            }
            if (!peers.Contains(session)) peers.Add(session);
            if (session.Inbound)
            {
                session.Address = wire.Address;
                session.AcceptedPort = ((IPEndPoint)server.LocalEndpoint).Port;
                session.Endpoint = "[" + wire.Address + "]:incoming";
            }
            session.Connection++;
            session.Wire = wire;
            session.WireInbound = inbound;
            session.LocalAddress = wire.LocalAddress;
            session.Since = DateTime.UtcNow;
            session.Status = "Awaiting approval";
            session.Error = null;
            session.Auto = false;
            session.Accepted = false;
            session.Retry = false;
            if (session.Approved) Approve(session);
            return session;
        }

        async Task Run(Wire wire, Peer dial, TcpListener server = null)
        {
            Peer peer = null;
            try
            {
                await wire.Negotiate(identity, server != null).ConfigureAwait(false);
                lock (gate)
                {
                    if (!handshakes.Remove(wire)) return;
                    accepting.RemoveAll(a => a.Wire == wire);
                    RefreshTrust();
                    peer = AttachConnection(wire, dial, server);
                    FinishDial(dial, wire);
                    if (peer == null) return;
                    Changed();
                }
                _ = wire.WriteLoop();
                var pending = new TraceAllowance(12, 1);
                await wire.Receive(m => {
                    lock (gate)
                    {
                        if (peer.Wire != wire) return;
                        bool leaves = m.Kind == "disconnect";
                        // The limits still apply while a closed peer's connection ends.
                        bool connected = peer.Approved && peer.Accepted && !peer.Held;
                        if (!leaves && !connected && (!pending.Take() ||
                            (!WaitForOperator(peer) && DateTime.UtcNow - peer.Since >= TimeSpan.FromMinutes(2))))
                            throw new InvalidDataException();
                        if (connected && m.Kind != "sample" && !leaves && !wire.Controls.Take())
                        {
                            peer.Error = "Disconnected because the peer exceeded the control message limit.";
                            throw new InvalidDataException(peer.Error);
                        }
                        // Without a way to answer, finish what is open but start nothing new.
                        if (!leaves && (peer.Closed || (wire.Ending && (!connected ||
                            m.Kind == "request" || m.Kind == "watch" || m.Kind == "resume")))) return;
                        Receive(peer, m);
                    }
                }).ConfigureAwait(false);
            }
            catch (Exception error)
            {
                lock (gate)
                {
                    if (dial != null && dial.Wire == null && !dial.Closed)
                        dial.Error = error is InvalidDataException ? "Incompatible peer protocol. Update both peers." : "Peer handshake failed.";
                }
            }
            finally
            {
                lock (gate)
                {
                    handshakes.Remove(wire);
                    leaving.Remove(wire);
                    accepting.RemoveAll(a => a.Wire == wire);
                    FinishDial(dial, wire);
                    // When both sides dial, one connection can close just before the other is ready.
                    // The running dial tries once more for each pairing, then settles the state.
                    if (peer != null && peer.Wire == wire && peer.Paired && !peer.Closed && !peer.Ready && !peer.Retried && !disposed &&
                        (dial != null || peer.Dialing != null) && DateTime.UtcNow - peer.Since < TimeSpan.FromSeconds(10))
                    {
                        Changed();
                        peer.Retry = peer.Retried = true;
                        peer.Wire = null;
                        peer.Status = "Connecting";
                        peer.Accepted = false;
                    }
                    else if (peer != null && peer.Wire == wire)
                    {
                        Changed();
                        peer.Wire = null;
                        peer.Status = "Disconnected";
                        peer.Auto = false;
                        peer.Accepted = false;
                        if (peer.Closed || !peer.Verified)
                        {
                            // A dial that is still in progress ends with the pairing.
                            handshakes.Remove(peer.Dialing);
                            peer.Dialing?.Dispose();
                            peer.Approved = peer.Held = false;
                            ReleaseListener(peer);
                        }
                        peer.Since = DateTime.UtcNow;
                        foreach (var x in peer.Exchanges.Where(x => x.State == "Pending" || x.State == "Running" || x.State == "Serving"))
                        {
                            if (x.Rounds == 0)
                            {
                                StopExchange(x);
                                if (CommandSession && x.Id != "link") x.State = "Interrupted";
                            }
                            else
                            {
                                x.State = x.State == "Pending" ? "Cancelled" : "Interrupted";
                                // Wait for the other side's resume cursor or deferred stop.
                                x.ShareLocal = x.CanResume = false;
                            }
                        }
                        if (peer.Inbound && !peer.Approved &&
                            !peer.Exchanges.Any(x => (x.Open && x.Id != "link") || x.Recording?.Active == true))
                            peers.Remove(peer);
                        StopUnused();
                    }
                }
                wire.Dispose();
            }
        }

        void Approve(Peer peer)
        {
            if (peer.Expected != null && !peer.Verified) throw new InvalidOperationException("Verify the changed key first.");
            if (peer.Inbound && !peer.Approved && peers.Count(p => !p.Inbound || p.Approved) >= 16)
                throw new InvalidOperationException("Peer limit reached. Disconnect a peer before approving another.");
            peer.Approved = true;
            // Never grant session permission before pairing or reapply it on a maintenance tick.
            if (ListenerAutoAccept && !withdrawn.Contains(peer.Key) && !AlwaysAccept(peer)) peer.Auto = true;
            // Our own dial can still replace this connection. Accept only the one that is kept,
            // or each side could settle on a different connection and close the other.
            peer.Held = peer.Dialing != null && peer.Dialing != peer.Wire;
            if (!peer.Held) Accept(peer);
        }

        void Accept(Peer peer)
        {
            peer.Wire.Send(new Message { Kind = "accept", Command = CommandSession });
            if (peer.Accepted) StartLink(peer);
        }

        void StartLink(Peer peer)
        {
            peer.Status = "Connected";
            peer.Retried = false;
            peer.Wire.Send(new Message { Kind = "name", Name = displayName });
            if (peer.Exchanges.RemoveAll(x => x.Id == "link") > 0) StopUnused();
            CancelUnusedLookups();
            var link = new Exchange { Id = "link", Target = peer.Address, Rounds = 1, Hops = 30, Timeout = 500,
                State = "Running", ShareLocal = true, Open = true, Probe = "ICMP" };
            peer.Exchanges.Add(link);
            StartLinkCapture(peer, link);
            foreach (string id in peer.PendingStops) peer.Wire.Send(new Message { Kind = "stop", Id = id });
            peer.PendingStops.Clear();
            foreach (var x in peer.Exchanges.Where(x => x.State == "Interrupted" && x.Local != null))
            {
                x.State = x.Open ? "Running" : x.Local.State == "Running" ? "Serving" : x.Local.State;
                x.CanResume = true;
                if (x.Open) peer.Wire.Send(new Message { Kind = "resume", Id = x.Id, After = x.Last });
            }
        }

        void StartLinkCapture(Peer peer, Exchange link, bool retry = false)
        {
            try { Attach(peer, link, true, operatorRetry: retry); peer.Error = null; }
            catch (InvalidOperationException) { link.State = "Failed"; peer.Error = "Trace capacity reached. Peer link unavailable."; }
        }

        Capture MatchingCapture(string target, int rounds, int hops, int timeout, string probe, string provider, bool command = false)
        {
            bool Matches(Capture c) => c.Target == target && c.Hops == hops && c.Timeout == timeout &&
                c.Rounds == rounds && c.Probe == probe && c.UdpCapture == provider;

            // One command owns one comparison, including completed history for late requests.
            // Automatic link probes must never start or satisfy that comparison.
            if (command)
            {
                if (commandCapture != null && !Matches(commandCapture))
                    throw new InvalidOperationException("The requested trace settings differ from this command.");
                return commandCapture;
            }
            return captures.LastOrDefault(c => c != commandCapture && c.State == "Running" && Matches(c) &&
                !c.Stop.IsCancellationRequested);
        }

        const int MaxActive = 8, MaxRetained = 48, PerKey = 4;

        Capture GetCapture(string target, int rounds, int hops, int timeout, string probe, string provider, bool peerStarted = false, bool command = false)
        {
            var c = MatchingCapture(target,rounds,hops,timeout,probe,provider,command);
            if (c == null)
            {
                // Count the reservation by origin so starting local work first
                // doesn't consume peer slots as well as the operator's own slots.
                if (captures.Count >= MaxRetained)
                    throw new InvalidOperationException("Trace history is full. Close a finished trace tab to make room.");
                if (captures.Count(t => t.State == "Running") >= MaxActive ||
                    (peerStarted && (captures.Count(t => t.PeerStarted) >= MaxRetained - 8 ||
                        captures.Count(t => t.PeerStarted && t.State == "Running") >= MaxActive - 2)))
                    throw new InvalidOperationException("Trace capacity reached.");
                c = new Capture { Target = target, Rounds = rounds, Hops = hops, Timeout = timeout, Probe = probe,
                    UdpCapture = provider, PeerStarted = peerStarted };
                c.SetOperatorAccess(!peerStarted);
                if (command)
                {
                    commandCapture = c;
                    BindCommandRecording(c);
                }
                captures.Add(c);
            }
            return c;
        }

        void Attach(Peer peer, Exchange x, bool share, string provider = "PacketMonitor", bool operatorRetry = false)
        {
            bool peerStarted = (x.Incoming && !CommandSession) || (x.Id == "link" && !operatorRetry);
            var exchanges = peers.Where(p => p.Key == peer.Key).SelectMany(p => p.Exchanges);
            if (peerStarted && exchanges.Where(e => e.Local?.PeerStarted == true)
                .Select(e => e.Local).Distinct().Count() >= 16)
                throw new InvalidOperationException("This peer has reached its retained trace limit.");
            if (x.Incoming)
            {
                var held = exchanges
                    .Where(e => e.Incoming && e.Local?.State == "Running").Select(e => e.Local).Distinct().ToArray();
                if (held.Length >= PerKey && !held.Contains(MatchingCapture(x.Target,x.Rounds,x.Hops,x.Timeout,x.Probe,provider)))
                    throw new InvalidOperationException("This peer already has four active traces.");
            }
            x.Local = GetCapture(x.Target,x.Rounds,x.Hops,x.Timeout,x.Probe,provider,
                peerStarted,
                command: CommandSession && x.Id != "link");
            x.ShareLocal = share;
            if (share) Replay(peer, x);
        }

        static void Replay(Peer p, Exchange x, long after = 0)
        {
            if (!x.ShareLocal || x.Local == null) return;
            var batch = x.Local.Samples.Where(s => s.Sequence > after).ToArray();
            if (batch.Length != 0) p.Wire.Replay(x.Id, batch, x.Delivery);
            if (x.Local.State != "Running") p.Wire.Send(new Message { Kind = "end", Id = x.Id, State = x.Local.State });
        }

        void Allow(Peer p, Exchange x, bool automatic = false)
        {
            Attach(p, x, false, CommandSession ? Provider(CommandUdpCapture) : "PacketMonitor");
            if (automatic) x.Automatic = new CancellationTokenSource();
            if (CommandSession) commandAllowed = true;
            x.State = "Serving";
            p.Wire.Send(new Message { Kind = "allowed", Id = x.Id });
            x.ShareLocal = true;
            Replay(p, x);
        }

        static bool ValidSample(Exchange x, Sample s)
        {
            if (!x.Open || s == null || s.Hop < 1 || s.Hop > x.Hops || s.Round < 1 ||
                (x.Rounds > 0 && s.Round > x.Rounds) || (s.Protocol != "ICMP" && s.Protocol != "UDP") ||
                s.Sequence < 1 ||
                s.Ms < 0 || s.Ms > 60000 ||
                (s.Address == null) != (s.Ms == null) || (s.Reached && s.Address == null)) return false;
            // Sequence is shared, but the other protocol can be many rounds ahead,
            // including before the oldest sample retained for replay.
            long rounds = s.Round;
            if (x.Probe == "Both") rounds += x.Rounds == 0 ? int.MaxValue : x.Rounds;
            if (s.Sequence > rounds * x.Hops) return false;
            if (s.Address != null)
            {
                if (!IPAddress.TryParse(s.Address, out var ip)) return false;
                if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
                if (ip.IsIPv6Multicast || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) ||
                    ip.Equals(IPAddress.Broadcast) ||
                    (ip.AddressFamily == AddressFamily.InterNetwork && ip.GetAddressBytes()[0] >> 4 == 14)) return false;
                s.Address = ip.ToString();
            }
            if ((s.Time.HasValue && !s.Timestamp.HasValue) ||
                (x.Probe != "Both" && x.Probe != "Auto" && x.Probe != s.Protocol) ||
                (s.Status != null && (!Enum.IsDefined(typeof(System.Net.NetworkInformation.IPStatus), s.Status) ||
                    s.Reached != (s.Status == "Success") || (s.Status == "TimedOut" && s.Address != null))))
                return false;
            if (s.Reached && x.Id != "link" && s.Address != x.Target) return false;
            return true;
        }

        void Receive(Peer p, Message msg)
        {
            if (msg.Kind == "keepalive") return;
            if (msg.Kind == "disconnect")
            {
                // Leaving on purpose ends the session, even before both sides approve it.
                p.Closed = true;
                p.Wire.Dispose();
                return;
            }
            if (msg.Kind == "accept" && !p.Accepted)
            {

                p.Command = msg.Command;
                p.Accepted = true;
                if (p.Approved && !p.Held) StartLink(p);
                Changed();
                return;
            }
            if (p.Ready && msg.Kind == "name")
            {
                if (!ValidName(msg.Name)) throw new InvalidDataException();
                if (p.Name == msg.Name) return;
                p.Name = msg.Name;
                Changed();
                return;
            }
            if (!p.Ready || msg.Id == null) throw new InvalidDataException();
            var x = p.Exchanges.Find(e => e.Id == msg.Id);
            if (msg.Kind == "request")
            {
                if (x != null || !Guid.TryParseExact(msg.Id, "N", out _) ||
                    msg.Rounds < 0 || msg.Rounds > 30 || msg.Hops < 1 || msg.Hops > 64 ||
                    msg.Timeout < 100 || msg.Timeout > 3000) throw new InvalidDataException();
                if (p.Exchanges.Count >= 16 ||
                    (CommandSession && (!p.Command || !p.WireInbound || p.Exchanges.Any(t => t.Id != "link"))))
                { p.Wire.Send(new Message { Kind = "decline", Id = msg.Id }); return; }
                x = new Exchange { Id = msg.Id, Target = Literal(msg.Target), Rounds = msg.Rounds, Hops = msg.Hops,
                    Timeout = msg.Timeout, Incoming = true, State = "Pending", Probe = ProbeMode(msg.Probe) };
                p.Exchanges.Add(x);
                Changed();
                if (!IPAddress.IsLoopback(IPAddress.Parse(x.Target)) && (p.Auto || AlwaysAccept(p)))
                {
                    try { Allow(p, x, automatic: true); }
                    catch (InvalidOperationException)
                    {
                        x.State = "Declined";
                        p.Wire.Send(new Message { Kind = "decline", Id = x.Id });
                    }
                }
                return;
            }
            if (x == null || x.Frozen) return; // Late messages cannot restart a stopped subscription.
            if (x.State == "Pending" && msg.Kind != "allowed" && msg.Kind != "decline" && msg.Kind != "stop") return;
            if (x.State == "Stopped" || x.State == "Declined" || x.State == "Cancelled") return;
            switch (msg.Kind)
            {
                case "stop":
                    if (x.Id != "link") StopExchange(x);
                    return;
                case "allowed":
                    if (x.Incoming || x.State != "Pending") return;
                    if (CommandSession) commandAllowed = true;
                    x.State = "Running";
                    break;
                case "decline":
                    if (x.Incoming || x.State != "Pending") return;
                    if (x.Rounds == 0) StopExchange(x);
                    x.State = "Declined";
                    break;
                case "watch":
                    if (x.Incoming || x.Id == "link" || x.ShareLocal || x.State == "Declined" || x.State == "Cancelled") return;
                    x.ShareLocal = true;
                    Replay(p, x);
                    break;
                case "resume":
                    if (!x.CanResume || msg.After < 0 || x.Local == null || msg.After > x.Local.Samples.Last) return;
                    x.CanResume = false;
                    x.ShareLocal = true;
                    Replay(p, x, msg.After);
                    break;
                case "sample":
                    if (x.State == "Completed" || x.State == "Failed" && x.Local != null) return;
                    var s = msg.Point;
                    bool withinBudget = x.Samples.Take();
                    if (!withinBudget || !ValidSample(x, s))
                    {
                        if (x.Id != "link") p.Wire.Send(new Message { Kind = "stop", Id = x.Id });
                        StopExchange(x);
                        p.Error = withinBudget ? "Stopped a trace with an invalid probe result." : "A trace exceeded the sample rate limit.";
                        return;
                    }
                    if (s.Sequence <= x.Last) return;
                    if (s.Sequence != x.Last + 1) x.Gap = true;
                    x.Last = s.Sequence;
                    x.Remote.Append(s, history);
                    break;
                case "end":
                    if (!x.Open || x.State != "Running") return;
                    if (x.Rounds == 0) StopExchange(x);
                    x.State = msg.State == "Completed" ? "Completed" : msg.State == "Failed" ? "Failed" :
                        msg.State == "Stopped" ? "Stopped" : "Interrupted";
                    break;
                default: throw new InvalidDataException();
            }
            x.Updated = DateTime.UtcNow;
            Changed();
        }

        public string Compare(string id, string target, int rounds, int hops, int timeout)
            => CompareMany(new[] { id }, target, rounds, hops, timeout);

        static string ProbeMode(string mode)
        {
            if (mode == "Auto" || mode == "ICMP" || mode == "UDP" || mode == "Both") return mode;
            throw new ArgumentException("Select Auto, ICMP, UDP or Both.");
        }

        static string Provider(string value) => value == "PacketMonitor" || value == "Npcap" ? value :
            throw new ArgumentException("Select Packet Monitor or Npcap.");

        public string StartLocal(string target, int rounds, int hops, int timeout, string probe, string provider)
        {
            lock (gate)
            {
                if (rounds < 0 || rounds > 1000 || hops < 1 || hops > 64 || timeout < 100 || timeout > 10000)
                    throw new ArgumentException("Use continuous or 1–1000 rounds, 1–64 hops and a timeout of 100–10000 ms.");
                var c = GetCapture(Literal(target),rounds,hops,timeout,ProbeMode(probe),Provider(provider));
                c.LocalTab = true;
                c.SetOperatorAccess(true);
                if (!CommandSession) BindCommandRecording(c);
                Changed();
                return c.Id;
            }
        }

        // A stopped comparison can still share its cache with another open tab.
        readonly HashSet<TraceDns> resolvers = new HashSet<TraceDns>();
        void CancelUnusedLookups()
        {
            if (resolvers.Count == 0) return;
            var visible = new HashSet<TraceDns>(captures.Where(c => c.LocalTab).Select(c => c.Samples.Resolver));
            foreach (var p in peers)
                foreach (var x in p.Exchanges)
                    if (x.Open) visible.Add(x.Local?.Samples.Resolver);
            resolvers.RemoveWhere(cache => {
                if (visible.Contains(cache)) return false;
                cache.Cancel();
                return true;
            });
        }

        // Only the local operator enables DNS. A peer's request never starts lookups.
        public void ResolveNames(string selected, string peerId, bool enabled)
        {
            lock (gate)
            {
                var capture = String.IsNullOrEmpty(peerId) ? captures.Find(c => c.Id == selected && c.LocalTab) :
                    peers.Find(p => p.Id == peerId)?.Exchanges.Find(x => x.Id == selected && x.Open)?.Local;
                if (capture == null) return;
                var resolver = enabled ? capture.Samples.Resolver : null;
                if (enabled && (resolver == null || !resolvers.Contains(resolver)))
                {
                    resolver = new TraceDns(Changed, lookup);
                    resolvers.Add(resolver);
                }
                capture.Samples.ResolveWith(resolver,false);
                foreach (var peer in peers)
                    foreach (var x in peer.Exchanges.Where(x => x.Local == capture && x.Open))
                        x.Remote.ResolveWith(resolver,true);
                if (!enabled) CancelUnusedLookups();
                Changed();
            }
        }

        public void UpdateRow(Capture capture, string protocol, int hop, object row)
        {
            lock (gate) { capture.Rows[(protocol,hop)] = row; Changed(); }
        }

        public string CompareMany(string[] ids, string target, int rounds, int hops, int timeout, string probe = "Auto", string provider = "PacketMonitor")
        {
            lock (gate)
            {
                // Validate the entire selection before starting a capture or sending any requests.
                if (ids == null || ids.Length == 0 || ids.Length > 16 || ids.Distinct().Count() != ids.Length)
                    throw new ArgumentException("Select one or more distinct peers.");
                var recipients = ids.Select(id => peers.Find(p => p.Id == id && p.Ready && !p.Wire.Ending)).ToArray();
                if (recipients.Any(p => p == null)) throw new InvalidOperationException("A selected peer is unavailable.");
                probe = ProbeMode(probe);
                if (rounds < 0 || rounds > 30 || hops < 1 || hops > 64 || timeout < 100 || timeout > 3000)
                    throw new ArgumentException("Use continuous or 1–30 rounds, 1–64 hops and a timeout of 100–3000 ms.");

                target = Literal(target);
                var capture = MatchingCapture(target,rounds,hops,timeout,probe,Provider(provider),CommandSession);
                var existing = recipients.ToDictionary(p => p, p => capture == null ? null :
                    p.Exchanges.LastOrDefault(t => t.Id != "link" && t.Local == capture &&
                        (t.State == "Running" || t.State == "Serving" || t.State == "Pending")));
                if (recipients.Any(p => existing[p] == null && p.Exchanges.Count >= 16))
                    throw new InvalidOperationException("Peer trace history is full. Close a finished comparison first.");
                string selected = null;
                Changed();
                foreach (var p in recipients)
                {
                    var reuse = existing[p];
                    if (reuse != null)
                    {
                        if (!reuse.Open) OpenComparison(p,reuse);
                        selected ??= reuse.Id;
                        continue;
                    }
                    var x = new Exchange { Id = Guid.NewGuid().ToString("N"), Target = target, Rounds = rounds,
                        Hops = hops, Timeout = timeout, State = "Pending", Open = true, Probe = probe };
                    // The lock keeps the matching capture active across the whole selection.
                    Attach(p, x, false, provider);
                    p.Exchanges.Add(x);
                    x.Local.SetOperatorAccess(true);
                    x.Local.Recording?.Include(p,x);
                    p.Wire.Send(new Message { Kind = "request", Id = x.Id, Target = x.Target,
                        Rounds = x.Rounds, Hops = x.Hops, Timeout = x.Timeout, Probe = x.Probe });
                    selected ??= x.Id;
                }
                return selected;
            }
        }

        static void OpenComparison(Peer p, Exchange x)
        {
            x.Open = true;
            x.Local?.SetOperatorAccess(true);
            x.State = "Running";
            x.Local.Recording?.Include(p,x);
            p.Wire.Send(new Message { Kind = "watch", Id = x.Id });
        }

        static bool CanClose(Exchange x) => x.Id != "link" && x.Recording?.Active != true &&
            x.Local?.State != "Running" && (x.State == "Stopped" || x.State == "Completed" ||
            x.State == "Declined" || x.State == "Cancelled" || x.State == "Failed" || x.State == "Interrupted");

        void RemovePeer(Peer p)
        {
            p.Closed = true;
            ReleaseListener(p);
            peers.Remove(p);
            CancelUnusedLookups();
            if (p.Wire == null) return;
            // Repeated connections must not pile up while they close.
            p.Wire.Disconnect(discard: true, wait: leaving.Count < MaxPairings);
            leaving.Add(p.Wire);
        }

        void DisableAutoAccept(Peer p)
        {
            p.Auto = false;
            foreach (var x in p.Exchanges.Where(x => x.Automatic != null && !x.Delivery.IsCancellationRequested))
            {
                x.Automatic.Cancel();
                x.ShareLocal = x.CanResume = false;
                if (x.State == "Stopped" || (x.Local?.State != "Running" &&
                    x.State != "Serving" && x.State != "Running" && x.State != "Interrupted")) continue;
                Terminate(p, x);
            }
        }

        public void SetListenerAuto(string id, string key, long connection, bool enable)
        {
            lock (gate)
            {
                var p = peers.Find(t => t.Id == id && t.Key == key);
                if (p == null || !p.Ready || p.Connection != connection || p.Auto == enable || AlwaysAccept(p)) return;
                Change(id, enable ? "auto" : "manual", "", key);
            }
        }

        public void Change(string id, string action, string trace, string key)
        {
            lock (gate)
            {
                // A failed trust-store write can still change the current session.
                Changed();
                if (action == "revoke" || action == "forget")
                {
                    Revoke(key, action == "forget");
                    return;
                }
                if (action == "stopLocal" || action == "closeLocal")
                {
                    var c = captures.Single(t => t.LocalTab && t.Id == trace);
                    if (peers.Any(peer => peer.Exchanges.Any(e => e.Open && e.Id != "link" && e.Local == c)))
                        throw new InvalidOperationException("Manage this trace from its comparison tab.");
                    if (action == "closeLocal")
                    {
                        if (c.State == "Running" || c.Recording?.Active == true)
                            throw new InvalidOperationException("Stop the trace before closing it.");
                        c.LocalTab = false;
                        CancelUnusedLookups();
                    }
                    else c.Stop.Cancel();
                    return;
                }
                var p = peers.Single(t => t.Id == id);
                if ((action == "close" || action == "stopGroup") && p.Key == key)
                {
                    var chosen = p.Exchanges.Single(e => e.Id == trace);
                    bool Member(Exchange e) => e == chosen || (chosen.Open && chosen.Local != null &&
                        e.Open && e.Id != "link" && e.Local == chosen.Local);
                    if (action == "stopGroup")
                    {
                        if (chosen.Id == "link" || !chosen.Open || chosen.Local == null)
                            throw new InvalidOperationException("Select an open comparison.");
                        var capture = chosen.Local;
                        var members = peers.SelectMany(peer => peer.Exchanges.Where(Member)
                            .Select(item => (peer, item))).ToArray();
                        capture.LocalTab = false;
                        // Freeze the tab once. An unrelated incoming request may still use the live capture.
                        var frozen = Freeze(capture);
                        if (!peers.Any(peer => peer.Exchanges.Any(e => e.Local == capture && !Member(e))))
                            frozen.Id = capture.Id;
                        foreach (var (peer,item) in members) Terminate(peer, item, frozen);
                        StopUnused();
                        FlushRecordings(true);
                        return;
                    }
                    if (peers.SelectMany(peer => peer.Exchanges).Any(e => Member(e) && !CanClose(e)))
                        throw new InvalidOperationException("Stop the comparison before closing it.");
                    foreach (var peer in peers) peer.Exchanges.RemoveAll(e => Member(e));
                    if (chosen.Open && chosen.Local != null) chosen.Local.LocalTab = false;
                    CancelUnusedLookups();
                    return;
                }
                if (action == "cancel" && p.Key == key)
                {
                    var item = p.Exchanges.Single(e => e.Id == trace && e.Id != "link");
                    Terminate(p, item);
                    StopUnused();
                    FlushRecordings(true);
                    return;
                }
                if (action == "disconnect" || action == "refuse")
                {
                    if ((p.Key ?? "") != (key ?? "")) throw new InvalidOperationException("Peer connection changed.");
                    if (action == "refuse") withdrawn.Add(key);
                    RemovePeer(p);
                    StopUnused();
                    FlushRecordings(true);
                    return;
                }
                if (p.Wire == null || key != p.Key || (p.Wire.Ending &&
                    (action == "approve" || action == "listenerApprove" || action == "allow" || action == "retryLink")))
                    throw new InvalidOperationException("Peer connection changed.");
                switch (action)
                {
                    case "verify":
                        Remember(p);
                        return;
                    case "approve":
                        withdrawn.Remove(key);
                        if (!p.Approved) Approve(p);
                        return;
                    case "listenerApprove":
                        if (withdrawn.Contains(key)) throw new InvalidOperationException("Approval was withdrawn.");
                        if (!p.Approved) Approve(p);
                        return;
                }
                if (!p.Ready) throw new InvalidOperationException("Both peers must approve the connection.");
                if (action == "retryLink")
                {
                    var link = p.Exchanges.Single(e => e.Id == "link" && e.Local == null);
                    link.State = "Running";
                    StartLinkCapture(p, link, retry: true);
                    return;
                }
                if (action == "always")
                {
                    if (!p.Verified) throw new InvalidOperationException("Verify this key before saving auto-accept.");
                    SetAutoAccept(key, true);
                    return;
                }
                if (action == "auto") { withdrawn.Remove(key); p.Auto = true; return; }
                if (action == "manual")
                {
                    withdrawn.Add(key);
                    DisableAutoAccept(p);
                    StopUnused();
                    FlushRecordings(true);
                    return;
                }
                var x = p.Exchanges.Single(e => e.Id == trace && e.Incoming);
                if (action == "listenerOpen")
                {
                    // The request can finish between the keypress and acquiring the lock.
                    if (x.State == "Serving" && !x.Open) OpenComparison(p,x);
                    return;
                }
                if (action == "open" && x.Local != null && !x.Open && x.State != "Stopped")
                {
                    OpenComparison(p,x);
                    return;
                }
                if (x.State != "Pending") throw new InvalidOperationException("Request already handled.");
                if (action == "allow")
                {
                    try { Allow(p, x); }
                    catch (InvalidOperationException)
                    {
                        x.State = "Declined";
                        p.Wire.Send(new Message { Kind = "decline", Id = trace });
                        throw;
                    }
                }
                else if (action == "decline")
                {
                    x.State = "Declined";
                    p.Wire.Send(new Message { Kind = "decline", Id = trace });
                }
                else throw new ArgumentException("Unknown peer action.");
            }
        }

        public DateTime NextDeadline()
        {
            lock (gate)
            {
                var next = DateTime.MaxValue;
                void Due(DateTime time) { if (time < next) next = time; }
                foreach (var recording in recordings) Due(recording.NextWrite);
                foreach (var p in peers)
                {
                    if (p.Status == "Disconnected") Due(p.Since.AddMinutes(5));
                    if (WaitForOperator(p) && p.Status != "Disconnected") continue;
                    if ((p.Wire != null && !p.Ready) || (p.Paired && p.Wire == null && p.PairListener != null &&
                        (!p.Verified || !p.Approved))) Due(p.Since.AddMinutes(2));
                    foreach (var x in p.Exchanges)
                        if (x.Id != "link" && x.Local?.State != "Running") Due(x.Updated.AddMinutes(5));
                }
                return next;
            }
        }

        public Capture Next()
        {
            lock (gate)
            {
                var cutoff = DateTime.UtcNow.AddMinutes(-5);
                RefreshTrust();
                FlushRecordings();
                bool removed = false;
                foreach (var p in peers)
                {
                    // Keep the single pending command request while other selected
                    // peers are being verified, including when the requester dials first.
                    if (WaitForOperator(p) && p.Status != "Disconnected") continue;
                    if (p.Paired && p.Wire == null && p.PairListener != null &&
                        (!p.Verified || !p.Approved) && p.Since < DateTime.UtcNow.AddMinutes(-2))
                    {
                        p.Closed = true;
                        p.Status = "Disconnected";
                        ReleaseListener(p);
                        Changed();
                    }
                    if (p.Wire != null && !p.Ready && p.Since < DateTime.UtcNow.AddMinutes(-2)) p.Wire.Dispose();
                    if (p.Status == "Disconnected" && p.Since < cutoff) ReleaseListener(p);
                    foreach (var x in p.Exchanges.Where(x => x.Incoming && x.State == "Pending" && x.Updated < cutoff))
                    {
                        x.State = "Declined";
                        x.Updated = DateTime.UtcNow;
                        Changed();
                        p.Wire?.Send(new Message { Kind = "decline", Id = x.Id });
                    }
                    if (p.Exchanges.RemoveAll(x => x.Id != "link" && x.Updated < cutoff && x.Local?.State != "Running") > 0) removed = true;
                }
                if (peers.RemoveAll(p => p.Status == "Disconnected" && p.Since < cutoff) > 0) removed = true;
                if (removed) { CancelUnusedLookups(); Changed(); }
                if (captures.RemoveAll(c => c != commandCapture && !c.LocalTab && c.State != "Running" && (c.Ended < cutoff ||
                    !peers.Any(p => p.Exchanges.Any(x => x.Local == c)))) > 0) Changed();
                var next = captures.FirstOrDefault(c => !c.Started && (c != commandCapture || commandAllowed));
                if (next != null) next.Started = true;
                return next;
            }
        }

        static Capture Freeze(Capture capture) => capture.State == "Running" ?
            new Capture { State = "Stopped", Ended = DateTime.UtcNow, UdpCapture = capture.UdpCapture,
                StartedAt = capture.StartedAt, Probe = capture.Probe, Hops = capture.Hops, Rounds = capture.Rounds,
                Timeout = capture.Timeout, Target = capture.Target, Samples = capture.Samples.Snapshot() } : capture;

        void StopExchange(Exchange x)
        {
            FreezeExchange(x);
            StopUnused();
            FlushRecordings(true);
        }

        void Terminate(Peer peer, Exchange x, Capture frozen = null)
        {
            if (peer.Ready && !peer.Wire.Ending) peer.Wire.Send(new Message { Kind = "stop", Id = x.Id });
            else if (peer.Verified && peer.Approved && !peer.Closed) peer.PendingStops.Add(x.Id);
            FreezeExchange(x, frozen);
        }

        void FreezeExchange(Exchange x, Capture frozen = null)
        {
            // Group members share the local capture but have independent remote outcomes.
            if (frozen == null || x.State == "Running" || x.State == "Serving" ||
                x.State == "Pending" || x.State == "Interrupted") x.State = "Stopped";
            x.Frozen = true;
            Changed();
            x.Updated = DateTime.UtcNow;
            x.ShareLocal = x.CanResume = false;
            x.Automatic?.Cancel();
            if (frozen != null) { x.Local = frozen; return; }
            // Freeze this subscription without stopping another peer's or a solo operator's capture.
            if (x.Local != null)
            {
                var capture = x.Local;
                x.Local = Freeze(capture);
                if (!capture.LocalTab && !peers.Any(peer => peer.Exchanges.Any(e => e.Local == capture)))
                    x.Local.Id = capture.Id;
            }
        }

        void StopUnused()
        {
            foreach (var c in captures.Where(c => c.State == "Running"))
                c.SetOperatorAccess(c.LocalTab || c == commandCapture ||
                    peers.Any(p => p.Exchanges.Any(x => x.Local == c && x.Open && x.Id != "link")));
            foreach (var c in captures.Where(c => c != commandCapture && !c.LocalTab && c.State == "Running"))
                if (!peers.Any(p => (p.Ready || (p.Verified && p.Approved && !p.Closed)) && p.Exchanges.Any(x => x.Local == c))) c.Stop.Cancel();
            // Cancellation is asynchronous. A started worker owns its slot until Finish.
            captures.RemoveAll(c => c.PeerStarted && (!c.Started || c.State != "Running") &&
                !c.LocalTab && c.Recording?.Active != true &&
                !peers.Any(p => p.Exchanges.Any(x => x.Local == c)));
        }

        public void Publish(Capture capture, Sample sample)
        {
            lock (gate)
            {
                if (capture == commandCapture && capture.Stop.IsCancellationRequested) return;
                // PowerShell converts a null hashtable value to "" for a string property.
                if (sample.Ms == null && sample.Address == String.Empty) sample.Address = null;
                capture.Samples.Append(sample, history);
                Changed();
                foreach (var p in peers.Where(p => p.Ready))
                    foreach (var x in p.Exchanges.Where(x => x.Local == capture))
                    {
                        x.Updated = DateTime.UtcNow;
                        if (x.ShareLocal) p.Wire.Send(new Message { Kind = "sample", Id = x.Id, Point = sample, Delivery = x.Delivery });
                    }
            }
        }

        public void Finish(Capture capture, string status, string error = null)
        {
            lock (gate)
            {
                if (capture.State != "Running") return;
                capture.State = capture.Stop.IsCancellationRequested ? "Stopped" : status;
                capture.Error = error;
                capture.Ended = DateTime.UtcNow;
                Changed();
                foreach (var p in peers.Where(p => p.Ready))
                    foreach (var x in p.Exchanges.Where(x => x.Local == capture))
                    {
                        x.Updated = capture.Ended;
                        if (x.State == "Serving") x.State = capture.State;
                        if (x.ShareLocal) p.Wire.Send(new Message { Kind = "end", Id = x.Id, State = capture.State });
                    }
                FlushRecordings(true);
            }
        }

        static Exchange Comparison(Peer p, Exchange chosen)
        {
            if (chosen == null) return null;
            if (p.Exchanges.Contains(chosen)) return chosen;
            if (chosen.Id == "link") return null;
            return p.Exchanges.LastOrDefault(x => x.Open && x.Id != "link" && x.Local == chosen.Local);
        }

        public static void CheckRecordingSpace(long available, long probes)
        {
            // Budget for the header, block rounding and full CSV rows with IPv6 addresses.
            if (available < (1L << 30) + 8192 + probes * 512)
                throw new IOException("Recording needs 1 GiB of free disk space after writing. Unsaved probes remain in memory.");
        }

        public Task SaveCsv(string peer, string trace, string path, bool append, bool omitSourceKey = false)
        {
            lock (gate)
            {
                if (disposed) throw new ObjectDisposedException(nameof(TraceHub));
                var chosen = peers.FirstOrDefault(p => p.Id == peer)?.Exchanges.FirstOrDefault(t => t.Id == trace && t.Open);
                var capture = String.IsNullOrEmpty(peer) ?
                    captures.FirstOrDefault(c => c.LocalTab && c.Id == trace) : chosen?.Local;
                if (capture == null) throw new InvalidOperationException("This trace is no longer available.");
                var sources = peers.Select(p => (Peer:p, Trace:Comparison(p, chosen))).Where(pair => pair.Trace != null).ToArray();
                if (recordings.Any(r => r.Shares(capture)) || sources.Any(pair => pair.Trace.Recording?.Active == true))
                    throw new InvalidOperationException("This trace is already recording. Shared captures write to one CSV at a time.");
                bool includeSourceKeys = !omitSourceKey && chosen != null;
                string localSourceKey = includeSourceKeys && identity != null ? Identity.Fingerprint(identity) : null;
                var recording = new TraceRecording(path, append, capture, sources, includeSourceKeys, localSourceKey);
                capture.Recording = recording;
                foreach (var pair in sources) pair.Trace.Recording = recording;
                recordings.Add(recording);
                Changed();
                QueueRecording(recording, true, false);
                return recording.Writer;
            }
        }

        void QueueRecording(TraceRecording recording, bool force, bool shutdown)
        {
            recording.Queue(force, shutdown, peers, gate, () => {
                if (!recording.Active) recordings.Remove(recording);
                Changed();
            });
        }

        void FlushRecordings(bool force = false, bool shutdown = false)
        {
            foreach (var recording in recordings) QueueRecording(recording, force, shutdown);
        }

        // A stopped exchange may have split off from a shared capture since the
        // last paint. Resolve its current samples by the stable local stream ID.
        public object[] ListenerSummary(string peerId, string streamId)
        {
            lock (gate)
            {
                var peer = peers.Find(p => p.Id == peerId);
                var x = peer?.Exchanges.Find(e => e.RunId == streamId && e.Incoming);
                if (x?.Local == null) return Array.Empty<object>();
                var local = new { id = "local", name = "Local", rows = x.Local.Samples.Summary() };
                if (!x.Open) return new object[] { local };
                return new object[] { local, new { id = peer.Id, name = peer.Name ?? peer.Address, rows = x.Remote.Summary() } };
            }
        }

        public object View(string selected) => View(selected, null);

        public object View(string selected, string selectedPeer) => Snapshot(selected, selectedPeer, null);
        public object ReadFeed(Feed feed) => Snapshot(feed.Selected, feed.PeerId, feed);

        object Snapshot(string selected, string selectedPeer, Feed feed)
        {
            lock (gate)
            {
                var previous = feed?.Positions;
                if (feed != null) feed.Positions = new Dictionary<string,long>();
                Sample[] Read(string id, ProbeHistory history)
                {
                    if (history == null) return null;
                    if (feed == null) return history.ToArray();
                    feed.Positions[id] = history.Last;
                    if (!previous.TryGetValue(id, out var after)) return history.ToArray();
                    return history.Last == after ? Array.Empty<Sample>() : history.Where(s => s.Sequence > after).ToArray();
                }
                var chosen = peers.Where(p => String.IsNullOrEmpty(selectedPeer) || p.Id == selectedPeer)
                    .SelectMany(p => p.Exchanges).FirstOrDefault(x => x.Id == selected && x.Open);
                bool commandFeed = CommandSession && feed != null && selected != "link";
                bool Links(Exchange x) => feed != null && selected == "link" && x.Id == "link";
                // Only combine observations tied to this local capture. Another run to the same
                // address may have different timing, probe settings or participants.
                var histories = peers.SelectMany(p => p.Exchanges).SelectMany(x => new[] { x.Remote, x.Local?.Samples })
                    .Concat(captures.Select(c => c.Samples)).Where(h => h != null)
                    .GroupBy(h => h.Archive).Select(group => group.First());
                return new {
                    revision = Revision,
                    commandLocal = !commandFeed || commandCapture == null ? null : new {
                        state = commandAllowed ? commandCapture.State : "Pending", error = commandCapture.Error,
                        samples = Read("command", commandCapture.Samples)
                    },
                    savedKeys = SavedKeys(".auto-accept"), verifiedKeys = SavedKeys(".verified"),
                    locals = captures.Where(c => c.LocalTab).Select(c => new {
                        id = c.Id, target = c.Target, state = c.State, error = c.Error,
                        rounds = c.Rounds, hops = c.Hops, timeout = c.Timeout, probe = c.Probe, provider = c.UdpCapture,
                        canClose = c.State != "Running" && c.Recording?.Active != true, recording = c.Recording?.Status,
                        resolveDns = c.Samples.Resolver != null,
                        names = c.Id == selected && String.IsNullOrEmpty(selectedPeer) ? c.Samples.Names() : null,
                        rows = c.Id == selected && String.IsNullOrEmpty(selectedPeer) ? c.Rows.Values.ToArray() : null
                    }).ToArray(),
                    storage = new { used = histories.Sum(h => (long)h.Retained) * HistoryBudget.BytesPerSample,
                        capacity = history.Capacity },
                    displayName,
                    key = identity == null ? null : Identity.Fingerprint(identity),
                    listening = listener?.LocalEndpoint.ToString(), listenerError = listener == null ? listenerError : null,
                    peers = peers.Select(p => new {
                        id = p.Id, address = p.Address, endpoint = p.Endpoint, local = p.LocalAddress, name = p.Name,
                        dialEndpoint = p.Port == 0 ? null : new IPEndPoint(IPAddress.Parse(p.Address), p.Port).ToString(),
                        // A passive listener only knows its own port. Pair uses the same port on both ends.
                        pairEndpoint = new IPEndPoint(IPAddress.Parse(p.Address), p.Port == 0 ? p.AcceptedPort : p.Port).ToString(),
                        command = p.Command, inbound = p.WireInbound, connection = p.Connection, error = p.Error,
                        retryLink = p.Ready && p.Exchanges.Any(x => x.Id == "link" && x.Local == null),
                        waitingOn = p.PairListener?.LocalEndpoint.ToString(),
                        key = p.Key, expected = p.Expected, verified = p.Verified, ready = p.Ready,
                        approved = p.Approved, status = p.Status, auto = p.Auto, always = AlwaysAccept(p), withdrawn = withdrawn.Contains(p.Key),
                        loopback = IPAddress.IsLoopback(IPAddress.Parse(p.Address)),
                        direct = !IPAddress.IsLoopback(IPAddress.Parse(p.Address)) &&
                            p.Exchanges.Any(x => x.Id == "link" && x.Local != null &&
                            x.Local.Samples.Any(s => s.Hop == 1 && s.Reached) && x.Remote.Any(s => s.Hop == 1 && s.Reached)),
                        traces = p.Exchanges.Select(x => new {
                            id = x.Id, target = x.Target, state = x.State, incoming = x.Incoming,
                            captureId = x.Open && x.Id != "link" ? x.Local?.Id : null, canClose = CanClose(x),
                            open = x.Open, rounds = x.Rounds, hops = x.Hops, timeout = x.Timeout, probe = x.Probe,
                            provider = x.Local?.UdpCapture, error = x.Local?.Error,
                            gap = x.Gap || x.Remote.Rolled || x.Local?.Samples.Rolled == true,
                            missing = x.Gap,
                            recording = x.Recording?.Status,
                            localState = x.Local?.State,
                            streamId = x.RunId,
                            resolveDns = x.Local?.Samples.Resolver != null,
                            localNames = x == chosen || Links(x) ? x.Local?.Samples.Names() : null,
                            remoteNames = Links(x) || x == Comparison(p, chosen) ? x.Remote.Names() : null,
                            localTotals = x == chosen || Links(x) ? x.Local?.Samples.Totals() : null,
                            remoteTotals = Links(x) || x == Comparison(p, chosen) ? x.Remote.Totals() : null,
                            local = x == chosen || Links(x) ? Read("l" + x.RunId, x.Local?.Samples) : null,
                            remote = Links(x) || x == Comparison(p, chosen) || (commandFeed && x.Open && x.Id != "link") ? Read("r" + x.RunId, x.Remote) : null
                        }).ToArray()
                    }).ToArray()
                };
            }
        }

        // A command can exit as soon as the final reply arrives. Flush the matching
        // local samples and end/stop messages before closing its TLS channel.
        public void CloseCommand()
        {
            Task[] writes;
            lock (gate)
            {
                if (!CommandSession) return;
                commandCapture?.Stop.Cancel();
                writes = peers.Where(p => p.Wire != null).Select(p => {
                    p.Closed = true;
                    p.Wire.Disconnect();
                    return p.Wire.Sent;
                }).ToArray();
            }
            Task.WaitAll(writes, 2000);
        }

        public void Dispose()
        {
            Task[] writers;
            lock (gate)
            {
                disposed = true;
                Wake = null;
                trustChanges?.Dispose();
                foreach (var resolver in resolvers) resolver.Cancel();
                FlushRecordings(true,true);
                writers = recordings.Select(r => r.Writer).ToArray();
                StopListening();
                foreach (var p in peers) { ReleaseListener(p); p.Wire?.Dispose(); }
                foreach (var wire in handshakes.Concat(leaving)) wire.Dispose();
                foreach (var c in captures) c.Stop.Cancel();
                identity?.Dispose();
            }
            Task.WaitAll(writers);
        }
    }
}
