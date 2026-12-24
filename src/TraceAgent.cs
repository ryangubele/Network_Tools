using System;
using System.Collections.Generic;
using System.Linq;

namespace NetworkTools.Traces
{
    public sealed partial class TraceHub
    {
        // The agent sees the same comparison groups as the operator. Link and
        // serving-only subscriptions have independent lifetimes even when they
        // reuse a capture. Never use a remote request ID as a local run ID.
        sealed class AgentRun
        {
            internal string Id, Kind;
            internal Capture Local;
            internal readonly List<(Peer Peer, Exchange Trace)> Members = new List<(Peer, Exchange)>();
            const string PeerFailure = "The peer reported a trace failure.";
            string LocalFailure => Local.State == "Failed" ? Local.Error ?? "The local trace failed." : null;
            internal string Status {
                get {
                    if (Local.State == "Running" && !Local.Token.IsCancellationRequested) return "Running";
                    if (Members.Any(m => m.Trace.State == "Pending" || m.Trace.State == "Running" ||
                        m.Trace.State == "Serving" || m.Trace.State == "Interrupted")) return "Running";
                    if (Local.State == "Running") return "Stopping";
                    if (Members.Any(m => m.Trace.State == "Failed")) return "Failed";
                    return Local.State;
                }
            }
            internal string Message => Status == "Failed" ? LocalFailure ?? PeerFailure : null;

            internal IEnumerable<(string Id, string Name, string Address, string Target, string Status, string Message, bool Gap, ProbeHistory Samples)> Sources()
            {
                yield return ("local", "Local", Members.FirstOrDefault().Peer?.LocalAddress, Local.Target, Local.State,
                    LocalFailure, false, Local.Samples);
                foreach (var (peer,x) in Members.Where(m => m.Trace.Open).GroupBy(m => m.Peer).Select(group => group.Last()))
                    yield return (peer.Id, peer.Name ?? peer.Address, peer.Address, Kind == "link" ? peer.LocalAddress : x.Target,
                        x.State, x.State == "Failed" ? PeerFailure : null, x.Gap, x.Remote);
            }
        }

        Dictionary<string,AgentRun> TraceRuns()
        {
            var runs = new Dictionary<string,AgentRun>();
            foreach (var c in captures.Where(c => c.LocalTab))
                runs[c.Id] = new AgentRun { Id = c.Id, Kind = "local", Local = c };
            foreach (var peer in peers)
            foreach (var x in peer.Exchanges.Where(x => x.Local != null))
            {
                string kind = x.Id == "link" ? "link" : x.Open ? "comparison" : "serving";
                string id = kind == "comparison" ? x.Local.Id : x.RunId;
                if (!runs.TryGetValue(id, out var run))
                    runs[id] = run = new AgentRun { Id = id, Local = x.Local };
                run.Kind = kind;
                run.Members.Add((peer,x));
            }
            return runs;
        }

        public object[] AgentPeers()
        {
            lock (gate) return peers.Where(p => p.Ready).Select(p => new { id = p.Id, name = p.Name ?? p.Address, address = p.Address }).ToArray();
        }

        public object[] AgentRuns()
        {
            lock (gate) return TraceRuns().Values.Select(r => new {
                id = r.Id, kind = r.Kind, status = r.Status, started = r.Local.StartedAt.ToString("o"),
                target = r.Local.Target, rounds = r.Local.Rounds, hops = r.Local.Hops, timeout = r.Local.Timeout,
                probe = r.Local.Probe, provider = r.Local.UdpCapture,
                resolveDns = r.Local.Samples.Resolver != null,
                message = r.Message,
                // A serving run keeps its own ID until it joins the operator's comparison.
                // Its earlier ID still identifies the same work to agents already watching it.
                aliases = r.Kind == "comparison"
                    ? r.Members.Where(m => m.Trace.Incoming).Select(m => m.Trace.RunId).ToArray()
                    : Array.Empty<string>()
            }).ToArray();
        }

        public object[] AgentSummary(string id)
        {
            lock (gate) return TraceRuns()[id].Sources().Select(s => new {
                id = s.Id, name = s.Name, address = s.Address, destination = s.Target, status = s.Status,
                message = s.Message, gap = s.Gap, lastSequence = s.Samples.Last, rows = s.Samples.Summary()
            }).ToArray();
        }

        public object AgentProbes(string id, string source, long after, int limit)
        {
            lock (gate)
            {
                var s = TraceRuns()[id].Sources().FirstOrDefault(item => item.Id == source);
                if (s.Samples == null) throw new ArgumentException("Choose a source ID from get_trace_summary.");
                if (after < 0 || limit < 1 || limit > 500) throw new ArgumentException("Use after >= 0 and limit between 1 and 500.");
                var page = s.Samples.PageAfter(after,limit + 1);
                long cursor = after;
                bool gap = false;
                var rows = page.Take(limit).Select(p => {
                    if (p.Sequence != cursor + 1) gap = true;
                    cursor = p.Sequence;
                    return new {
                        Source = s.Name, SourceAddress = s.Address, Destination = s.Target, p.Protocol, p.Round, p.Hop, p.Sequence,
                        Responder = p.Address, RTTms = p.Ms, p.Reached, p.Status,
                        TimeUTC = p.Timestamp?.ToString("o")
                    };
                }).ToArray();
                return new { run = id, source, rows, gap, nextAfter = cursor, hasMore = page.Length > limit };
            }
        }

        public bool StopAgentRun(string id)
        {
            lock (gate)
            {
                if (!TraceRuns().TryGetValue(id, out var run) || run.Status != "Running") return false;
                var (peer,x) = run.Members.FirstOrDefault();
                switch (run.Kind)
                {
                    case "local": run.Local.Stop.Cancel(); Changed(); break;
                    case "link": StopExchange(x); break;
                    case "serving": Change(peer.Id,"cancel",x.Id,peer.Key); break;
                    default: Change(peer.Id,"stopGroup",x.Id,peer.Key); break;
                }
                return true;
            }
        }
    }
}
