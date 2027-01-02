namespace NetworkTools.Elevation
{
    using System;
    using System.Diagnostics;
    using System.IO;
    using System.Threading;
    using System.Threading.Tasks;

    public interface IElevationTransport : IDisposable
    {
        string StoppedMessage { get; }
        Task WaitUntilClosed(CancellationToken stop);
        Task<Stream> OpenOperation(byte operation, CancellationToken stop);
    }

    internal readonly struct PacketOperationLimits
    {
        internal int FrameBytes { get; }
        internal int QueuePackets { get; }
        internal int BatchBytes { get; }
        internal int SendBytes { get; }

        PacketOperationLimits(int frameBytes, int queuePackets, int batchBytes, int sendBytes = 0)
        {
            FrameBytes = frameBytes;
            QueuePackets = queuePackets;
            BatchBytes = batchBytes;
            SendBytes = sendBytes;
        }

        internal static PacketOperationLimits For(byte operation)
        {
            switch (operation)
            {
                case 1: case 2: return new PacketOperationLimits(8206, 512, 32768); // Traceroute
                case 3: return new PacketOperationLimits(8206, 128, 32768); // DHCP socket replies
                case 4: case 5: return new PacketOperationLimits(8206, 256, 32768, 4096); // DHCP Ethernet
                case 6: case 7: return new PacketOperationLimits(8206, 512, 65536); // Discovery capture
                case 8: case 9: return new PacketOperationLimits(0, 0, 1, 4096); // Discovery sender
                case 10: case 11: return new PacketOperationLimits(270, 4096, 65536); // Bandwidth headers
                case 20: case 21: return new PacketOperationLimits(8206, 256, 32768, 4096); // Linux DHCP
                case 22: case 23: return new PacketOperationLimits(8206, 512, 65536); // Linux Discovery
                case 24: return new PacketOperationLimits(0, 0, 1, 4096); // Linux Discovery sender
                case 27: return new PacketOperationLimits(264, 4096, 65536); // Linux bandwidth headers
                default: throw new ArgumentOutOfRangeException(nameof(operation));
            }
        }
    }

    // The grant owner synchronizes state changes with its launcher and transport.
    internal sealed class ElevationLifetime : IDisposable
    {
        internal const int IdleMilliseconds = 7200000;
        internal const int ReleaseMilliseconds = 2000;
        internal const int MaxRuns = 24;
        internal const int MaxPeerRuns = 8;
        internal const int MaxOperations = MaxRuns * 3;
        static readonly long IdleTicks = 7200 * Stopwatch.Frequency;
        static readonly long ReleaseTicks = 2 * Stopwatch.Frequency;
        readonly Func<long> clock;
        readonly CancellationTokenSource release = new CancellationTokenSource();
        long idleSince, releaseSince;
        int localRuns;
        int maintenanceRuns;

        internal ElevationLifetime(Func<long> clock)
        {
            this.clock = clock;
            idleSince = clock();
        }

        internal int Runs { get; private set; }
        internal int PeerRuns => Runs - localRuns;
        internal CancellationToken StopRequested => release.Token;
        internal bool IsReleasing { get; private set; }
        internal bool CanStart => !IsReleasing && (localRuns > 0 || clock() - idleSince < IdleTicks);
        internal bool IdleDeadlineReached => !IsReleasing && localRuns == 0 && clock() - idleSince >= IdleTicks;

        internal void AddRun(bool peer, bool maintenance)
        {
            Runs++;
            if (!peer) localRuns++;
            if (maintenance) maintenanceRuns++;
        }

        internal void RemoveRun(bool peer, bool maintenance)
        {
            Runs--;
            if (!peer && --localRuns == 0) idleSince = clock();
            if (maintenance) maintenanceRuns--;
        }

        internal void ChangeRole(bool operatorOwned)
        {
            if (operatorOwned) localRuns++;
            else if (--localRuns == 0) idleSince = clock();
        }

        internal void RenewForOperator()
        {
            if (!IsReleasing && localRuns == 0) idleSince = clock();
        }

        internal void MarkReleasing()
        {
            if (IsReleasing) return;
            IsReleasing = true;
            releaseSince = clock();
        }

        internal void SignalRelease()
        {
            try { release.Cancel(); }
            catch (AggregateException) { }
        }

        // Peer starts leave the operator's idle deadline alone.
        internal int NextCheck()
        {
            long remaining;
            if (IsReleasing)
            {
                if (maintenanceRuns != 0) return Timeout.Infinite;
                remaining = Runs == 0 ? 0 : ReleaseTicks - (clock() - releaseSince);
            }
            else
            {
                if (localRuns != 0) return Timeout.Infinite;
                remaining = IdleTicks - (clock() - idleSince);
            }
            return remaining <= 0 ? 0 : (int)Math.Ceiling(remaining * 1000.0 / Stopwatch.Frequency);
        }

        public void Dispose() => release.Dispose();
    }
}
