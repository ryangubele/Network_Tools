namespace NetworkTools
{
    using System;
    using System.Diagnostics;
    using System.Net;
    using System.Net.NetworkInformation;
    using System.Net.Sockets;
    using System.Runtime.InteropServices;
    using System.Threading;

    sealed class WindowsTraceNpcap : IDisposable
    {
        readonly NpcapApi api;
        readonly IntPtr capture;
        readonly PacketEvent ready;
        long dropped;

        sealed class PacketEvent : WaitHandle
        {
            internal PacketEvent(IntPtr handle)
            {
                // pcap_close, rather than this wrapper, owns the event.
                SafeWaitHandle = new Microsoft.Win32.SafeHandles.SafeWaitHandle(handle, false);
            }
        }

        WindowsTraceNpcap(NetworkInterface adapter, int snapLength, string expression, bool immediate)
        {
            if (!Guid.TryParse(adapter.Id, out var id))
                throw new InvalidOperationException("Npcap is unavailable on the outgoing adapter.");
            api = NpcapApi.TryLoad() ??
                throw new InvalidOperationException("Npcap is unavailable on the outgoing adapter. Check installation and access permissions.");
            try
            {
                var error = new byte[256];
                capture = api.Create(@"\Device\NPF_" + id.ToString("B"), error);
                if (capture == IntPtr.Zero || api.SetSnaplen(capture, snapLength) != 0 ||
                    api.SetTimeout(capture, immediate ? 1 : 10) != 0 ||
                    (immediate && api.SetImmediateMode(capture) != 0) || api.Activate(capture) < 0 ||
                    api.Datalink(capture) != 1 || api.SetNonblock(capture, 1, error) != 0)
                    throw new InvalidOperationException("Npcap cannot open the selected adapter for capture.");
                var filter = new NpcapApi.FilterProgram();
                if (api.Compile(capture, ref filter, expression, 1, uint.MaxValue) != 0)
                    throw new InvalidOperationException("Cannot compile the Npcap capture filter.");
                try
                {
                    if (api.Filter(capture, ref filter) != 0)
                        throw new InvalidOperationException("Cannot install the Npcap capture filter.");
                }
                finally { api.Free(ref filter); }
                var handle = api.GetEvent(capture);
                if (handle == IntPtr.Zero || handle == new IntPtr(-1))
                    throw new InvalidOperationException("Npcap could not provide a packet arrival event.");
                ready = new PacketEvent(handle);
            }
            catch { Dispose(); throw; }
        }

        internal static Tuple<IDisposable, Func<(byte[], long)>, WaitHandle> Open(NetworkInterface adapter, IPAddress local)
        {
            string protocol = local.AddressFamily == AddressFamily.InterNetworkV6 ? "icmp6" : "icmp";
            var link = new WindowsTraceNpcap(adapter, 192, protocol + " and dst host " + local.ToString().Split('%')[0], true);
            return Tuple.Create<IDisposable, Func<(byte[], long)>, WaitHandle>(link, link.Read, link.ready);
        }

        internal static WindowsTraceNpcap OpenBandwidth(NetworkInterface adapter)
            => new WindowsTraceNpcap(adapter, 256, "ip proto 6 or ip proto 17 or ip6 or ether proto 0x8100 or ether proto 0x88a8", false);

        internal WaitHandle Ready => ready;

        (byte[], long) Read()
        {
            var frame = ReadFrame(out _);
            return frame == null ? default : (frame, Stopwatch.GetTimestamp());
        }

        internal byte[] ReadFrame(out int originalLength)
        {
            originalLength = 0;
            int result = api.Next(capture, out var header, out var bytes);
            if (result < 0) throw new InvalidOperationException("Npcap capture ended.");
            if (result == 0) return null;
            int length = Marshal.ReadInt32(header, 8);
            originalLength = Marshal.ReadInt32(header, 12);
            if (length <= 0 || length > 256 || originalLength < length) return null;
            var frame = new byte[length];
            Marshal.Copy(bytes, frame, 0, length);
            return frame;
        }

        internal (long, long) TraceDrops()
        {
            var stats = new NpcapApi.Statistics();
            if (api.Stats(capture, ref stats) == 0)
                dropped = Math.Max(dropped, (long)stats.Dropped + stats.InterfaceDropped);
            return (dropped, 0L);
        }

        public void Dispose()
        {
            ready?.Dispose();
            if (capture != IntPtr.Zero) api.Close(capture);
            api.Dispose();
        }
    }
}
