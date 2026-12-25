using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;

namespace NetworkTools.Ntp
{
    public sealed class NtpDhcpAnswer
    {
        public string AdapterId { get; set; }
        public string[] Servers { get; set; }
        public bool TimedOut { get; set; }
        // A Windows error code, or 0.
        public int Error { get; set; }
    }

    // Asks the Windows DHCP client for option 42. Windows doesn't request that option with its leases, so the client sends
    // the DHCP server a DHCPINFORM, which leaves the lease alone. This needs no administrator rights.
    public static class NtpDhcp
    {
        private const int NtpServersOption = 42;
        private const uint Synchronous = 2;
        private static readonly Dictionary<string, Task<NtpDhcpAnswer>> pending = new Dictionary<string, Task<NtpDhcpAnswer>>(StringComparer.OrdinalIgnoreCase);
        private static readonly Lazy<uint> initialized = new Lazy<uint>(() => { uint version; return DhcpCApiInitialize(out version); });

        [StructLayout(LayoutKind.Sequential)]
        private struct Parameter
        {
            public uint Flags;
            public uint OptionId;
            public int IsVendor;
            public IntPtr Data;
            public uint Size;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ParameterArray
        {
            public uint Count;
            public IntPtr Items;
        }

        [DllImport("dhcpcsvc.dll")]
        private static extern uint DhcpCApiInitialize(out uint version);

        [DllImport("dhcpcsvc.dll", CharSet = CharSet.Unicode)]
        private static extern uint DhcpRequestParams(uint flags, IntPtr reserved, string adapterName, IntPtr classId, ParameterArray send,
            ParameterArray receive, IntPtr buffer, ref uint size, string requestId);

        public static Task<NtpDhcpAnswer[]> Ask(string[] adapterIds, int timeoutMs)
        {
            return Task.WhenAll(adapterIds.Select(id => Ask(id, timeoutMs, Request)));
        }

        // Windows can take two minutes to give up on a silent DHCP server. The request keeps its own thread until then,
        // and later calls for the same adapter wait for it instead of starting another.
        internal static async Task<NtpDhcpAnswer> Ask(string adapterId, int timeoutMs, Func<string, NtpDhcpAnswer> request)
        {
            Task<NtpDhcpAnswer> task;
            lock (pending)
            {
                if (!pending.TryGetValue(adapterId, out task))
                {
                    task = Task.Factory.StartNew(() =>
                    {
                        try { return request(adapterId); }
                        finally { lock (pending) pending.Remove(adapterId); }
                    }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
                    pending[adapterId] = task;
                }
            }
            if (await Task.WhenAny(task, Task.Delay(timeoutMs)).ConfigureAwait(false) == task) return await task.ConfigureAwait(false);
            return new NtpDhcpAnswer { AdapterId = adapterId, Servers = new string[0], TimedOut = true };
        }

        private static NtpDhcpAnswer Request(string adapterId)
        {
            var answer = new NtpDhcpAnswer { AdapterId = adapterId, Servers = new string[0], Error = (int)initialized.Value };
            if (answer.Error != 0) return answer;
            uint size = 4096;
            IntPtr buffer = Marshal.AllocHGlobal((int)size), item = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Parameter)));
            try
            {
                Marshal.StructureToPtr(new Parameter { OptionId = NtpServersOption }, item, false);
                answer.Error = (int)DhcpRequestParams(Synchronous, IntPtr.Zero, adapterId, IntPtr.Zero, new ParameterArray(),
                    new ParameterArray { Count = 1, Items = item }, buffer, ref size, null);
                if (answer.Error != 0) return answer;
                var result = (Parameter)Marshal.PtrToStructure(item, typeof(Parameter));
                if (result.Data == IntPtr.Zero || result.Size == 0 || result.Size > 4096) return answer;
                var data = new byte[result.Size];
                Marshal.Copy(result.Data, data, 0, data.Length);
                answer.Servers = ParseServers(data);
                return answer;
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
                Marshal.FreeHGlobal(item);
            }
        }

        // Option 42 is a list of IPv4 addresses. A trailing partial address is ignored.
        public static string[] ParseServers(byte[] data)
        {
            var servers = new string[data.Length / 4];
            for (int i = 0; i < servers.Length; i++)
                servers[i] = data[i * 4] + "." + data[i * 4 + 1] + "." + data[i * 4 + 2] + "." + data[i * 4 + 3];
            return servers;
        }
    }

    // Counts address changes on this computer and calls notify after each one.
    public sealed class NtpNetworkWatch : IDisposable
    {
        private readonly Action notify;
        private int revision;

        public int Revision { get { return Volatile.Read(ref revision); } }

        public NtpNetworkWatch(Action notify)
        {
            this.notify = notify;
            NetworkChange.NetworkAddressChanged += Changed;
        }

        private void Changed(object sender, EventArgs args)
        {
            Interlocked.Increment(ref revision);
            notify();
        }

        public void Dispose() { NetworkChange.NetworkAddressChanged -= Changed; }
    }
}
