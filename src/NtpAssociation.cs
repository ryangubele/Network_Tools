using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace NetworkTools.Ntp
{
    // All times in the filter and mitigation algorithms are seconds. Epochs
    // are measured on the client's monotonic clock.
    public sealed class NtpClockSample
    {
        public NtpClockSample(double offset, double delay, double dispersion, double epoch)
        {
            Offset = offset;
            Delay = delay;
            Dispersion = dispersion;
            Epoch = epoch;
        }

        public double Offset { get; }
        public double Delay { get; }
        public double Dispersion { get; }
        public double Epoch { get; }

        internal NtpQueryResult Reply { get; set; }
    }

    public sealed class NtpFilteredClock
    {
        internal NtpFilteredClock(NtpClockSample sample, double dispersion, double jitter)
        {
            Sample = sample;
            Dispersion = dispersion;
            Jitter = jitter;
        }

        public NtpClockSample Sample { get; }
        public double Dispersion { get; }
        public double Jitter { get; }
    }

    public sealed class NtpClockCandidate
    {
        public NtpClockCandidate(int association, int stratum, double offset, double rootDistance, double jitter)
        {
            Association = association;
            Stratum = stratum;
            Offset = offset;
            RootDistance = rootDistance;
            Jitter = jitter;
        }

        public int Association { get; }
        public int Stratum { get; }
        public double Offset { get; }
        public double RootDistance { get; }
        public double Jitter { get; }
    }

    public sealed class NtpClockSelection
    {
        internal NtpClockSelection(double low, double high, NtpClockCandidate[] truechimers)
        {
            Low = low;
            High = high;
            Truechimers = truechimers;
        }

        public double Low { get; }
        public double High { get; }
        public NtpClockCandidate[] Truechimers { get; }
    }

    public sealed class NtpClockCluster
    {
        internal NtpClockCluster(NtpClockCandidate[] survivors, double selectionJitter)
        {
            Survivors = survivors;
            SelectionJitter = selectionJitter;
        }

        public NtpClockCandidate[] Survivors { get; }
        public double SelectionJitter { get; }
    }

    public sealed class NtpCombinedClock
    {
        internal NtpCombinedClock(NtpClockCandidate peer, double offset, double peerJitter, double selectionJitter)
        {
            Peer = peer;
            Offset = offset;
            PeerJitter = peerJitter;
            Jitter = Math.Sqrt(peerJitter * peerJitter + selectionJitter * selectionJitter);
        }

        public NtpClockCandidate Peer { get; }
        public double Offset { get; }
        public double PeerJitter { get; }
        public double Jitter { get; }
    }

    public static class NtpClockAlgorithms
    {
        public const int FilterStages = 8;
        public const double FrequencyTolerance = 15e-6;
        public const double MaxDispersion = 16;
        public const double MaxDistance = 1;
        public const double MinDispersion = 0.005;
        private const int MinimumSurvivors = 3;

        // RFC 5905 section 10. Supply the shift register newest first, with
        // null for missed polls. Unfilled stages also contribute dispersion.
        public static NtpFilteredClock Filter(NtpClockSample[] register, double now, double precision)
        {
            var samples = register.Take(FilterStages).Where(sample => sample != null)
                .OrderBy(sample => sample.Delay).ToArray();
            if (samples.Length == 0)
                return null;

            NtpClockSample best = samples[0];
            double dispersion = 0;
            double jitterSquared = 0;
            double weight = 0.5;
            for (int i = 0; i < FilterStages; i++)
            {
                double stageDispersion = MaxDispersion;
                if (i < samples.Length)
                {
                    NtpClockSample sample = samples[i];
                    stageDispersion = Math.Min(MaxDispersion, sample.Dispersion +
                        FrequencyTolerance * Math.Max(0, now - sample.Epoch));
                    double difference = sample.Offset - best.Offset;
                    jitterSquared += difference * difference;
                }
                dispersion += weight * stageDispersion;
                weight *= 0.5;
            }

            double jitter = Math.Sqrt(jitterSquared / Math.Max(1, samples.Length - 1));
            return new NtpFilteredClock(best, dispersion, Math.Max(precision, jitter));
        }

        private struct IntervalPoint
        {
            internal IntervalPoint(double value, int kind)
            {
                Value = value;
                Kind = kind;
            }

            internal readonly double Value;
            internal readonly int Kind;
        }

        // RFC 5905 section 11.2.1. Reject an intersection with no width
        // or one that excludes more midpoints than the allowed falsetickers.
        public static NtpClockSelection Select(NtpClockCandidate[] candidates)
        {
            var points = new List<IntervalPoint>(3 * candidates.Length);
            foreach (NtpClockCandidate candidate in candidates)
            {
                points.Add(new IntervalPoint(candidate.Offset - candidate.RootDistance, -1));
                points.Add(new IntervalPoint(candidate.Offset, 0));
                points.Add(new IntervalPoint(candidate.Offset + candidate.RootDistance, 1));
            }
            points.Sort((a, b) =>
            {
                int byValue = a.Value.CompareTo(b.Value);
                return byValue == 0 ? a.Kind.CompareTo(b.Kind) : byValue;
            });

            for (int quorum = candidates.Length; quorum > candidates.Length / 2; quorum--)
            {
                int count = 0;
                double low = double.PositiveInfinity;
                foreach (IntervalPoint point in points)
                {
                    count -= point.Kind;
                    if (count >= quorum)
                    {
                        low = point.Value;
                        break;
                    }
                }
                if (double.IsPositiveInfinity(low))
                    continue;

                count = 0;
                for (int i = points.Count - 1; i >= 0; i--)
                {
                    IntervalPoint point = points[i];
                    count += point.Kind;
                    if (count < quorum)
                        continue;

                    double high = point.Value;
                    if (low < high)
                    {
                        var truechimers = candidates.Where(candidate =>
                            candidate.Offset >= low && candidate.Offset <= high).ToArray();
                        if (truechimers.Length >= quorum)
                            return new NtpClockSelection(low, high, truechimers);
                    }
                    break;
                }
            }
            return null;
        }

        // RFC 5905 section 11.2.2. Preserve merit order across each round.
        public static NtpClockCluster Cluster(NtpClockCandidate[] truechimers)
        {
            var survivors = truechimers.OrderBy(peer => MaxDistance * peer.Stratum + peer.RootDistance).ToList();
            if (survivors.Count <= 1)
                return new NtpClockCluster(survivors.ToArray(), 0);

            while (true)
            {
                int worst = 0;
                double maxSquared = 0;
                double minPeerJitter = double.PositiveInfinity;
                for (int i = 0; i < survivors.Count; i++)
                {
                    NtpClockCandidate peer = survivors[i];
                    double sumSquared = 0;
                    foreach (NtpClockCandidate other in survivors)
                    {
                        double difference = peer.Offset - other.Offset;
                        sumSquared += difference * difference;
                    }
                    // Keep the higher-ranked peer when selection jitters tie.
                    if (sumSquared >= maxSquared)
                    {
                        worst = i;
                        maxSquared = sumSquared;
                    }
                    minPeerJitter = Math.Min(minPeerJitter, peer.Jitter);
                }

                double selectionJitter = Math.Sqrt(maxSquared / (survivors.Count - 1));
                if (selectionJitter < minPeerJitter || survivors.Count <= MinimumSurvivors)
                    return new NtpClockCluster(survivors.ToArray(), selectionJitter);

                survivors.RemoveAt(worst);
            }
        }

        // RFC 5905 section 11.2.3. Keep a surviving system peer of the
        // preferred stratum to avoid clock hopping.
        public static NtpCombinedClock Combine(NtpClockCluster cluster, int previousAssociation)
        {
            if (cluster.Survivors.Length == 0)
                return null;

            NtpClockCandidate preferred = cluster.Survivors[0];
            NtpClockCandidate peer = Array.Find(cluster.Survivors,
                candidate => candidate.Association == previousAssociation &&
                    candidate.Stratum == preferred.Stratum) ?? preferred;
            double weightedOffset = 0, weights = 0;
            foreach (NtpClockCandidate survivor in cluster.Survivors)
            {
                double weight = 1 / survivor.RootDistance;
                double relativeOffset = survivor.Offset - peer.Offset;
                weights += weight;
                weightedOffset += weight * relativeOffset;
            }

            return new NtpCombinedClock(peer, peer.Offset + weightedOffset / weights, peer.Jitter, cluster.SelectionJitter);
        }

        // RFC 5905 Appendix A.5.5.2 and Figure 25.
        public static double PeerDistance(NtpFilteredClock peer, double rootDelay, double rootDispersion, double now)
        {
            return Math.Max(MinDispersion, rootDelay + peer.Sample.Delay) / 2 + rootDispersion +
                peer.Dispersion + peer.Jitter + FrequencyTolerance * Math.Max(0, now - peer.Sample.Epoch);
        }

        public static double SystemDispersion(NtpFilteredClock peer, double rootDispersion, double offset, double age)
        {
            return rootDispersion + Math.Max(MinDispersion,
                peer.Dispersion + peer.Jitter + FrequencyTolerance * Math.Max(0, age) + Math.Abs(offset));
        }
    }

    // Stateful peer processing. The caller supplies monotonic seconds so
    // startup, reach, backoff and aging can be exercised without a socket.
    public sealed class NtpAssociation
    {
        public const double Precision = 1.0 / (1 << 20);
        public const int StartupPolls = 8;
        public const int MinimumPollExponent = 6;
        public const int MaximumPollExponent = 10;
        private const double BurstSpacing = 2;
        private const double MaximumBackoff = 1 << 17;
        private const int MaximumServerPollHint = 13;
        private readonly NtpClockSample[] register = new NtpClockSample[NtpClockAlgorithms.FilterStages];
        private readonly double fixedInterval;
        private double rateInterval;
        private int startupAttempts;
        private int consecutiveMisses;
        private double acceptedJitter;
        private double lastPolled;

        public NtpAssociation(int id, double fixedInterval)
        {
            Id = id;
            this.fixedInterval = fixedInterval;
            PollSeconds = fixedInterval > 0 ? fixedInterval : 1 << MinimumPollExponent;
        }

        public int Id { get; }
        public int Attempts { get; private set; }
        public int Reach { get; private set; }
        public bool Disabled { get; private set; }
        public double NextPoll { get; private set; }
        public double PollSeconds { get; private set; }
        public NtpFilteredClock Filtered { get; private set; }
        public NtpQueryResult Latest { get; private set; }
        internal NtpQueryResult CurrentReply { get; private set; }
        public bool HasResponded { get; private set; }
        public bool InStartup { get { return startupAttempts < StartupPolls && rateInterval == 0 && !Disabled; } }
        public int PollExponent { get { return (int)Math.Ceiling(Math.Log(PollSeconds, 2)); } }

        public void BeginPoll(double now)
        {
            if (Disabled || now < NextPoll)
                throw new InvalidOperationException("This NTP association is not due for a poll.");

            lastPolled = now;
            Attempts++;
            Reach = (Reach << 1) & 0xff;
            if (InStartup)
                startupAttempts++;
            NextPoll = now + (InStartup ? BurstSpacing : PollSeconds);
        }

        public void FinishStartup()
        {
            if (!InStartup)
                return;
            startupAttempts = StartupPolls;
            NextPoll = Math.Max(NextPoll, lastPolled + PollSeconds);
        }

        public void UpdatePoll(int exponent)
        {
            double interval = fixedInterval > 0 ? fixedInterval :
                1 << Math.Max(MinimumPollExponent, Math.Min(MaximumPollExponent, exponent));
            double nextInterval = Math.Max(rateInterval, interval);
            if (nextInterval == PollSeconds)
                return;

            PollSeconds = nextInterval;
            if (!InStartup && !Disabled)
                NextPoll = lastPolled + PollSeconds;
        }

        public void Record(NtpQueryResult reply, double now)
        {
            Latest = reply;
            HasResponded |= reply.Responded;
            if (reply.Genuine && reply.Usable)
                consecutiveMisses = 0;
            else if (++consecutiveMisses >= 3)
            {
                Push(null);
                UpdateFilter(now);
            }
            if (reply.Genuine && reply.Authenticated && reply.KissCode != null && reply.ReplyPacket.Stratum == 0)
            {
                if (reply.KissCode == "DENY" || reply.KissCode == "RSTR")
                {
                    Disabled = true;
                    Reach = 0;
                    return;
                }
                if (reply.KissCode == "RATE")
                {
                    if (PollSeconds >= MaximumBackoff)
                    {
                        Disabled = true;
                        return;
                    }
                    rateInterval = Math.Min(MaximumBackoff,
                        Math.Max(2 * Math.Max(PollSeconds, BurstSpacing),
                            Math.Pow(2, Math.Min(MaximumServerPollHint, reply.ReplyPacket.Poll))));
                    PollSeconds = Math.Max(PollSeconds, rateInterval);
                    NextPoll = lastPolled + PollSeconds;
                    return;
                }
            }
            if (!reply.Genuine || !reply.Usable)
                return;

            Reach |= 1;
            CurrentReply = reply;
            double delay = Math.Max(Precision, reply.DelaySeconds);
            double dispersion = Precision + Math.Pow(2, reply.ReplyPacket.Precision) +
                NtpClockAlgorithms.FrequencyTolerance * delay;
            var sample = new NtpClockSample(reply.OffsetSeconds, delay, dispersion, now) { Reply = reply };
            Push(sample);
            UpdateFilter(now);
        }

        private void UpdateFilter(double now)
        {
            NtpFilteredClock next = NtpClockAlgorithms.Filter(register, now, Precision);
            if (next != null && Filtered != null && !InStartup)
            {
                // Do not process a previously selected timestamp a second
                // time. During initial acquisition the best sample can stay
                // in place while the other filter stages fill.
                bool old = next.Sample.Epoch <= Filtered.Sample.Epoch;
                bool spike = next.Sample.Epoch - Filtered.Sample.Epoch < 2 * PollSeconds &&
                    Math.Abs(next.Sample.Offset - Filtered.Sample.Offset) > 3 * acceptedJitter;
                if (!old && spike)
                {
                    int index = Array.IndexOf(register, next.Sample);
                    Array.Copy(register, index + 1, register, index, register.Length - index - 1);
                    register[register.Length - 1] = null;
                    next = NtpClockAlgorithms.Filter(register, now, Precision);
                }
                if (next != null && (old || spike))
                {
                    Filtered = new NtpFilteredClock(Filtered.Sample, next.Dispersion, next.Jitter);
                    return;
                }
            }
            Filtered = next;
            acceptedJitter = next?.Jitter ?? Precision;
        }

        public NtpClockCandidate Candidate(double now, out string reason)
        {
            reason = null;
            if (Disabled)
                reason = Latest.KissCode == "RATE" ? "Server still rate-limiting at the longest poll interval" :
                    "Server asked this client to stop polling";
            else if (rateInterval > 0 && Latest.KissCode == "RATE")
                reason = "Server asked this client to slow down";
            else if (Reach == 0 || Filtered == null)
                reason = Latest != null && Latest.Responded ? "No usable reply" : "No reply";
            else if (consecutiveMisses >= 3)
                reason = "Three consecutive polls without a usable reply";
            if (reason != null)
                return null;

            NtpQueryResult reply = CurrentReply;
            NtpPacket packet = reply.ReplyPacket;
            if (packet.Stratum > 1 && reply.LocalAddress != null &&
                packet.ReferenceId.SequenceEqual(NtpClient.AddressReferenceId(reply.LocalAddress)))
            {
                reason = "Server identifies this client as its time source";
                return null;
            }
            double distance = NtpClockAlgorithms.PeerDistance(Filtered, RootDelay, RootDispersion, now);
            if (distance > NtpClockAlgorithms.MaxDistance + NtpClockAlgorithms.FrequencyTolerance * PollSeconds)
            {
                reason = register.Count(sample => sample != null) < 4 ?
                    "Waiting for more usable samples" : "Root distance exceeds the selection limit";
                return null;
            }
            return new NtpClockCandidate(Id, packet.Stratum, Filtered.Sample.Offset, distance, Filtered.Jitter);
        }

        internal double RootDelay
        {
            get { return unchecked((int)CurrentReply.ReplyPacket.RootDelay) / 65536.0; }
        }

        internal double RootDispersion
        {
            get { return NtpTime.ShortToSeconds(CurrentReply.ReplyPacket.RootDispersion); }
        }

        internal void ResetFilter(double now)
        {
            Array.Clear(register, 0, register.Length);
            Filtered = null;
            CurrentReply = null;
            acceptedJitter = Precision;
            Reach = 0;
            consecutiveMisses = 0;
            startupAttempts = 0;
            if (InStartup)
                NextPoll = Math.Max(now, lastPolled + BurstSpacing);
        }

        private void Push(NtpClockSample sample)
        {
            Array.Copy(register, 0, register, 1, register.Length - 1);
            register[0] = sample;
        }
    }

    // RFC 5905 sections 11.3 and 12. The phase and frequency adjustment
    // affects only this in-memory clock. Measured offsets stay relative
    // to the host's clock.
    public sealed class NtpSimulatedClock
    {
        private const double StepThreshold = 0.125;
        private const double PanicThreshold = 1000;
        internal const string PanicAction = "Panic threshold exceeded";
        private const double Stepout = 900;
        private const double Allan = 1500;
        private const double PllGain = 65536;
        private const double MaxFrequency = 500e-6;
        private const int PollHysteresis = 30;

        private double epoch;
        private double frequencyEpoch = double.NaN;
        private double frequencyReference;
        private double spikeEpoch = double.NaN;
        private double lastMeasurement;
        private double residual;
        private double jitter = NtpAssociation.Precision;
        private int hysteresis;
        private bool tracking;

        public double Correction { get; private set; }
        public double Frequency { get; private set; }
        public bool Panic { get; private set; }
        public int PollExponent { get; private set; } = NtpAssociation.MinimumPollExponent;

        public void Advance(double now)
        {
            double elapsed = now - epoch;
            if (elapsed <= 0)
                return;
            double remaining = residual * Math.Exp(-elapsed / (PllGain * Math.Min(1 << PollExponent, Allan)));
            Correction += Frequency * elapsed + residual - remaining;
            residual = remaining;
            epoch = now;
        }

        public string Observe(double now, double measuredOffset)
        {
            double elapsed = now - lastMeasurement;
            Advance(now);
            double offset = measuredOffset - Correction;
            Panic = ExceedsPanicThreshold(offset);
            if (Panic)
                return PanicAction;

            bool step = Math.Abs(offset) > StepThreshold;
            if (double.IsNaN(frequencyEpoch))
            {
                frequencyEpoch = now;
                frequencyReference = measuredOffset;
                lastMeasurement = now;
                if (step)
                {
                    Correction += offset;
                    return "Step";
                }
                return "Measuring frequency";
            }
            if (!tracking)
            {
                if (now - frequencyEpoch < Stepout)
                    return "Measuring frequency";
                Frequency = ClampFrequency((measuredOffset - frequencyReference) / (now - frequencyEpoch));
                tracking = true;
                elapsed = 0;
            }
            else if (step)
            {
                if (double.IsNaN(spikeEpoch))
                    spikeEpoch = now;
                if (now - spikeEpoch < Stepout)
                    return "Spike ignored";
            }
            spikeEpoch = double.NaN;
            lastMeasurement = now;
            if (step)
            {
                Correction += offset;
                residual = 0;
                hysteresis = 0;
                PollExponent = NtpAssociation.MinimumPollExponent;
                return "Step";
            }

            double change = Math.Max(Math.Abs(offset - residual), NtpAssociation.Precision);
            jitter = Math.Sqrt(0.75 * jitter * jitter + 0.25 * change * change);
            double poll = 1 << PollExponent;
            double mu = Math.Min(elapsed, poll);
            double gain = 4 * PllGain * poll;
            double pll = offset * mu / (gain * gain);
            double fll = poll > Allan / 2 ? (offset - residual) / (4 * Math.Max(elapsed, Allan)) : 0;
            Frequency = ClampFrequency(Frequency + pll + fll);
            residual = offset;

            hysteresis += Math.Abs(offset) < 4 * jitter ? PollExponent : -2 * PollExponent;
            if (hysteresis > PollHysteresis)
            {
                PollExponent = Math.Min(PollExponent + 1, NtpAssociation.MaximumPollExponent);
                hysteresis = 0;
            }
            else if (hysteresis < -PollHysteresis)
            {
                PollExponent = Math.Max(PollExponent - 1, NtpAssociation.MinimumPollExponent);
                hysteresis = 0;
            }
            return "Slew";
        }

        internal void LatchPanic(double measuredOffset)
        {
            Panic |= ExceedsPanicThreshold(measuredOffset - Correction);
        }

        private static bool ExceedsPanicThreshold(double offset)
        {
            return Math.Abs(offset) > PanicThreshold;
        }

        private static double ClampFrequency(double frequency)
        {
            return Math.Max(-MaxFrequency, Math.Min(MaxFrequency, frequency));
        }
    }

    public sealed class NtpClientSample
    {
        internal NtpClientSample(NtpQueryResult reply)
        {
            OffsetMs = reply.OffsetMs;
            DelayMs = reply.DelayMs;
            Time = reply.Received ?? reply.Time;
            Status = reply.Status;
        }

        public double? OffsetMs { get; }
        public double? DelayMs { get; }
        public DateTime Time { get; }
        public string Status { get; }
    }

    public sealed class NtpSystemResult
    {
        internal DateTime SampleTime;
        internal double ServingDispersion;
        public string Peer { get; internal set; }
        public double OffsetMs { get; internal set; }
        public double JitterMs { get; internal set; }
        public double RootDelayMs { get; internal set; }
        public double RootDispersionMs { get; internal set; }
        public double RootDistanceMs { get; internal set; }
        public int Stratum { get; internal set; }
        public int Leap { get; internal set; }
        public string ReferenceId { get; internal set; }
        public DateTime? ReferenceTime { get; internal set; }
        public double IntersectionLowMs { get; internal set; }
        public double IntersectionHighMs { get; internal set; }
        public int Survivors { get; internal set; }
        public int Associations { get; internal set; }
        public bool CrossChecked { get; internal set; }
        public double SimulatedCorrectionMs { get; internal set; }
        public double SimulatedFrequencyPpm { get; internal set; }
        public string ClockAction { get; internal set; }
        public bool Panic { get; internal set; }
    }

    public sealed class NtpClientEvent
    {
        public NtpQueryResult Sample { get; internal set; }
        public NtpQueryResult[] Results { get; internal set; }
    }

    public sealed class NtpFullClient
    {
        private sealed class Target
        {
            internal string Name;
            internal IPEndPoint Endpoint;
            internal string Error;
            internal string FailureStatus;
            internal NtpAssociation Association;
            internal Task<NtpQueryResult> Pending;
            internal readonly Queue<NtpClientSample> Samples = new Queue<NtpClientSample>();
        }

        private readonly ConcurrentQueue<NtpClientEvent> events = new ConcurrentQueue<NtpClientEvent>();
        private readonly Target[] targets;
        private readonly NtpQueryOptions options;
        private readonly NtpSimulatedClock simulatedClock = new NtpSimulatedClock();
        private readonly long start = Stopwatch.GetTimestamp();
        private int previousPeer = -1;
        private double systemEpoch = double.NegativeInfinity;

        public NtpFullClient(string[] names, IPEndPoint[] endpoints, string[] errors,
            NtpQueryOptions options, double fixedInterval)
        {
            this.options = options;
            targets = new Target[names.Length];
            var endpointNames = new Dictionary<IPEndPoint, string>();
            for (int i = 0; i < names.Length; i++)
            {
                var target = new Target { Name = names[i], Endpoint = endpoints[i], Error = errors[i] };
                targets[i] = target;
                if (target.Endpoint == null)
                {
                    target.FailureStatus = "Not resolved";
                    continue;
                }
                IPAddress address = target.Endpoint.Address;
                var identity = EndpointIdentity(address, target.Endpoint.Port);
                if (endpointNames.TryGetValue(identity, out string duplicate))
                {
                    target.FailureStatus = "Duplicate endpoint";
                    target.Error = "Same endpoint as " + duplicate;
                    continue;
                }
                endpointNames.Add(identity, target.Name);
                target.Association = new NtpAssociation(i, fixedInterval);
            }
        }

        private double Elapsed(long stamp) { return (stamp - start) / (double)Stopwatch.Frequency; }

        private static IPEndPoint EndpointIdentity(IPAddress address, int port)
        {
            return new IPEndPoint(address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address, port);
        }

        public bool TryTake(out NtpClientEvent reading) { return events.TryDequeue(out reading); }

        public Task Run(int count, CancellationToken token)
        {
            return Run(count, token, events.Enqueue);
        }

        internal async Task Run(int count, CancellationToken token, Action<NtpClientEvent> publish)
        {
            Target[] active = targets.Where(target => target.Association != null).ToArray();
            int snapshots = 0;
            bool changed = false;
            bool acquiring = true;
            using (var outstanding = CancellationTokenSource.CreateLinkedTokenSource(token))
            {
                try
                {
                    while (!token.IsCancellationRequested)
                    {
                        double now = Elapsed(Stopwatch.GetTimestamp());
                        foreach (Target target in active)
                        {
                            if (target.Pending == null || !target.Pending.IsCompleted)
                                continue;
                            NtpQueryResult reply = await target.Pending.ConfigureAwait(false);
                            target.Pending = null;
                            double epoch = reply.ReceivedStamp == 0 ? now : Elapsed(reply.ReceivedStamp);
                            target.Association.Record(reply, epoch);
                            target.Samples.Enqueue(new NtpClientSample(reply));
                            if (target.Samples.Count > NtpClockAlgorithms.FilterStages)
                                target.Samples.Dequeue();
                            publish(new NtpClientEvent { Sample = reply.Copy() });
                            changed = true;
                        }

                        bool allStopped = active.All(target => target.Association.Disabled);
                        bool settled = active.All(target => target.Pending == null &&
                            (!acquiring || StartupReady(target.Association, now)));
                        if ((changed || allStopped) && (!acquiring || settled))
                        {
                            NtpQueryResult[] results = Snapshot(now, ++snapshots);
                            bool stepped = results.FirstOrDefault()?.System?.ClockAction == "Step";
                            foreach (Target target in active)
                            {
                                if (acquiring) target.Association.FinishStartup();
                                target.Association.UpdatePoll(simulatedClock.PollExponent);
                                results[target.Association.Id].PollIntervalSeconds = target.Association.PollSeconds;
                                if (stepped)
                                    target.Association.ResetFilter(now);
                            }
                            publish(new NtpClientEvent { Results = results });
                            if (allStopped || (count > 0 && snapshots >= count))
                                return;
                            acquiring = stepped;
                            changed = false;
                        }

                        var pending = new List<Task>();
                        double due = double.PositiveInfinity;
                        foreach (Target target in active)
                        {
                            NtpAssociation peer = target.Association;
                            if (target.Pending == null && !peer.Disabled &&
                                (!acquiring || !StartupReady(peer, now)))
                            {
                                if (peer.NextPoll <= now)
                                {
                                    peer.BeginPoll(now);
                                    target.Pending = Query(target, outstanding.Token);
                                }
                                else due = Math.Min(due, peer.NextPoll);
                            }
                            if (target.Pending != null)
                                pending.Add(target.Pending);
                        }
                        if (pending.Count == 0)
                        {
                            if (double.IsPositiveInfinity(due)) return;
                            await Task.Delay(TimeSpan.FromMilliseconds(Math.Max(1, (due - now) * 1000)), token).ConfigureAwait(false);
                        }
                        else if (double.IsPositiveInfinity(due))
                            await Task.WhenAny(pending).ConfigureAwait(false);
                        else
                        {
                            using (var delay = CancellationTokenSource.CreateLinkedTokenSource(token))
                            {
                                pending.Add(Task.Delay(TimeSpan.FromMilliseconds(Math.Max(1, (due - now) * 1000)), delay.Token));
                                await Task.WhenAny(pending).ConfigureAwait(false);
                                delay.Cancel();
                            }
                        }
                    }
                }
                finally
                {
                    outstanding.Cancel();
                    foreach (Target target in active)
                    {
                        if (target.Pending == null)
                            continue;
                        try { await target.Pending.ConfigureAwait(false); }
                        catch (OperationCanceledException) { }
                        catch (ObjectDisposedException) when (outstanding.IsCancellationRequested) { }
                    }
                }
            }
        }

        private static bool StartupReady(NtpAssociation peer, double now)
        {
            return !peer.InStartup || (!peer.HasResponded && peer.Attempts >= 4) ||
                peer.Candidate(now, out _) != null;
        }

        private Task<NtpQueryResult> Query(Target target, CancellationToken token)
        {
            var query = options.ForAssociationPoll(target.Association.PollExponent, target.Association.Attempts);
            return Task.Run(() =>
            {
                try { return NtpClient.Query(target.Name, target.Endpoint, query, token); }
                catch (SocketException error) when (!token.IsCancellationRequested)
                {
                    return new NtpQueryResult { Server = target.Name, Address = target.Endpoint.Address.ToString(),
                        Port = target.Endpoint.Port, Time = DateTime.UtcNow, Status = "Query failed", Error = error.Message,
                        Round = query.Round, Warnings = Array.Empty<string>(), Faults = Array.Empty<string>() };
                }
            }, token);
        }

        private NtpQueryResult[] Snapshot(double now, int round)
        {
            var rows = new NtpQueryResult[targets.Length];
            var candidates = new List<NtpClockCandidate>();
            var endpoints = new Dictionary<IPEndPoint, string>();
            for (int index = 0; index < targets.Length; index++)
            {
                Target target = targets[index];
                NtpAssociation peer = target.Association;
                var row = peer?.Latest?.Copy() ?? new NtpQueryResult { Server = target.Name,
                    Address = target.Endpoint?.Address.ToString(), Port = target.Endpoint?.Port ?? 0,
                    Status = target.FailureStatus ?? "No reply", Error = target.Error,
                    Warnings = Array.Empty<string>(), Faults = Array.Empty<string>(), Authentication = "None" };
                row.Time = DateTime.UtcNow;
                row.Round = round;
                row.ResultKind = "Association";
                row.Samples = target.Samples.ToArray();
                rows[index] = row;
                if (peer == null)
                {
                    Mark(row, 0, target.Error);
                    continue;
                }
                row.Reach = Convert.ToString(peer.Reach, 8).PadLeft(3, '0');
                row.PeerHeader = peer.CurrentReply;
                if (row.PeerHeader != null)
                {
                    row.Stratum = row.PeerHeader.Stratum;
                    row.Leap = row.PeerHeader.Leap;
                    row.ReferenceId = row.PeerHeader.ReferenceId;
                }
                if (peer.Filtered != null)
                {
                    row.OffsetMs = 1000 * peer.Filtered.Sample.Offset;
                    row.DelayMs = 1000 * peer.Filtered.Sample.Delay;
                    row.JitterMs = 1000 * peer.Filtered.Jitter;
                    row.RootDistanceMs = 1000 * NtpClockAlgorithms.PeerDistance(peer.Filtered,
                        peer.RootDelay, peer.RootDispersion, now);
                }
                NtpClockCandidate candidate = peer.Candidate(now, out string reason);
                if (candidate == null)
                {
                    Mark(row, 0, reason);
                    continue;
                }
                NtpQueryResult selectedReply = peer.CurrentReply;
                var identity = EndpointIdentity(IPAddress.Parse(selectedReply.Address), selectedReply.Port);
                if (endpoints.TryGetValue(identity, out string duplicate))
                {
                    Mark(row, 0, "Same endpoint as " + duplicate);
                    continue;
                }
                endpoints.Add(identity, target.Name);
                candidates.Add(candidate);
            }
            NtpSystemResult system = null;
            string status;
            NtpClockSelection selection = NtpClockAlgorithms.Select(candidates.ToArray());
            if (selection == null)
            {
                status = candidates.Count == 0 ? "No usable association" : "No majority";
                foreach (NtpClockCandidate candidate in candidates)
                    Mark(rows[candidate.Association], 0, status);
            }
            else
            {
                NtpClockCluster cluster = NtpClockAlgorithms.Cluster(selection.Truechimers);
                NtpCombinedClock combined = NtpClockAlgorithms.Combine(cluster, previousPeer);
                previousPeer = combined.Peer.Association;
                system = SystemReading(selection, cluster, combined, now);
                status = system.CrossChecked ? "Combined" : "Not cross-checked";
                foreach (NtpClockCandidate candidate in candidates)
                {
                    var row = rows[candidate.Association];
                    if (candidate.Association == previousPeer)
                        Mark(row, 6, "Preferred surviving association");
                    else if (Array.IndexOf(cluster.Survivors, candidate) >= 0)
                        Mark(row, 4, "Combined with the system peer");
                    else if (Array.IndexOf(selection.Truechimers, candidate) >= 0)
                        Mark(row, 3, "Clustering found excess selection jitter");
                    else
                        Mark(row, 1, "Outside the majority correctness interval");
                }
            }
            foreach (NtpQueryResult row in rows)
            {
                row.System = system;
                row.SystemStatus = status;
            }
            return rows;
        }

        private NtpSystemResult SystemReading(NtpClockSelection selection, NtpClockCluster cluster,
            NtpCombinedClock combined, double now)
        {
            Target target = targets[combined.Peer.Association];
            NtpAssociation peer = target.Association;
            NtpClockSample sample = peer.Filtered.Sample;
            NtpQueryResult reply = peer.CurrentReply;
            string clockAction = "No new system-peer sample";
            if (sample.Epoch > systemEpoch)
            {
                systemEpoch = sample.Epoch;
                clockAction = simulatedClock.Observe(sample.Epoch, combined.Offset);
            }
            simulatedClock.Advance(now);
            // An older selected sample cannot discipline the clock, but its offset can still make the report unsafe to serve.
            simulatedClock.LatchPanic(combined.Offset);
            if (simulatedClock.Panic)
                clockAction = NtpSimulatedClock.PanicAction;
            double rootDelay = peer.RootDelay + sample.Delay;
            double rootDispersion = NtpClockAlgorithms.SystemDispersion(peer.Filtered,
                peer.RootDispersion, combined.Offset, now - sample.Epoch);
            return new NtpSystemResult {
                SampleTime = sample.Reply.Received ?? sample.Reply.Time,
                ServingDispersion = NtpClockAlgorithms.SystemDispersion(peer.Filtered, peer.RootDispersion, 0, now - sample.Epoch),
                Peer = target.Name, OffsetMs = 1000 * combined.Offset, JitterMs = 1000 * combined.Jitter,
                RootDelayMs = 1000 * rootDelay, RootDispersionMs = 1000 * rootDispersion,
                RootDistanceMs = 1000 * (rootDispersion + Math.Max(NtpClockAlgorithms.MinDispersion, rootDelay) / 2),
                Stratum = combined.Peer.Stratum + 1, Leap = reply.Leap.GetValueOrDefault(),
                ReferenceId = reply.ReferenceId, ReferenceTime = reply.Reply?.ReferenceTime,
                IntersectionLowMs = 1000 * selection.Low, IntersectionHighMs = 1000 * selection.High,
                Survivors = cluster.Survivors.Length, Associations = targets.Length,
                CrossChecked = cluster.Survivors.Length > 1,
                SimulatedCorrectionMs = 1000 * simulatedClock.Correction, SimulatedFrequencyPpm = 1e6 * simulatedClock.Frequency,
                ClockAction = clockAction, Panic = simulatedClock.Panic
            };
        }

        private static void Mark(NtpQueryResult row, int selection, string reason)
        {
            row.SelectionCode = selection;
            row.Selection = NtpControl.SelectionName(selection);
            row.Tally = NtpControl.Tally(selection);
            row.SelectionReason = reason;
        }
    }
}
