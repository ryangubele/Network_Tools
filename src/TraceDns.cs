using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace NetworkTools.Traces
{
    // One cache per trace, including misses. A peer can supply many distinct
    // addresses, so bound both the lifetime work and concurrent resolver calls.
    public sealed class TraceDns
    {
        const int Limit = 128;
        static readonly SemaphoreSlim slots = new SemaphoreSlim(4);
        readonly Dictionary<string,Task<string>> lookups = new Dictionary<string,Task<string>>();
        readonly Action changed;
        readonly Func<IPAddress,Task<string>> lookup;
        readonly CancellationTokenSource stop = new CancellationTokenSource();
        public TraceDns(Action changed, Func<IPAddress,Task<string>> lookup = null)
        {
            this.changed = changed;
            this.lookup = lookup ?? Lookup;
        }
        static async Task<string> Lookup(IPAddress ip) =>
            (await Dns.GetHostEntryAsync(ip).ConfigureAwait(false)).HostName;

        // Already running system resolver calls finish on their own.
        public void Cancel() => stop.Cancel();
        public int Count { get { lock (lookups) return lookups.Count; } }

        static bool Eligible(IPAddress ip, bool remote)
        {
            if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
            if (!remote) return true;
            var b = ip.GetAddressBytes();
            if (ip.AddressFamily == AddressFamily.InterNetworkV6)
                return (b[0] & 0xe0) == 0x20 && ip.ScopeId == 0 &&
                    !(b[0] == 0x20 && b[1] == 1 && b[2] == 0x0d && b[3] == 0xb8);
            return b[0] != 0 && b[0] != 10 && b[0] != 127 && b[0] < 224 &&
                !(b[0] == 100 && b[1] >= 64 && b[1] <= 127) &&
                !(b[0] == 169 && b[1] == 254) &&
                !(b[0] == 172 && b[1] >= 16 && b[1] <= 31) &&
                !(b[0] == 192 && (b[1] == 168 || b[1] == 0 && (b[2] == 0 || b[2] == 2))) &&
                !(b[0] == 198 && (b[1] == 18 || b[1] == 19 || b[1] == 51 && b[2] == 100)) &&
                !(b[0] == 203 && b[1] == 0 && b[2] == 113);
        }

        // Do not pass control sequences, spreadsheet formulas or markup through
        // to any output surface. International names use DNS ASCII labels.
        public static string DisplayName(string name)
        {
            if (String.IsNullOrEmpty(name)) return null;
            if (name.EndsWith(".",StringComparison.Ordinal)) name = name.Substring(0,name.Length-1);
            if (name.Length > 253 || IPAddress.TryParse(name,out _)) return null;
            foreach (string label in name.Split('.'))
            {
                if (label.Length == 0 || label.Length > 63 || label[0] == '-' || label[label.Length-1] == '-') return null;
                foreach (char c in label)
                    if (!(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-')) return null;
            }
            return name;
        }

        public void Track(string address, bool remote)
        {
            if (String.IsNullOrEmpty(address)) return;
            lock (lookups)
            {
                if (stop.IsCancellationRequested || lookups.Count >= Limit || lookups.ContainsKey(address) ||
                    !IPAddress.TryParse(address,out var ip) || !Eligible(ip,remote)) return;
                // Some system resolvers do work before returning the Task.
                var task = Task.Run(async () => {
                    try { await slots.WaitAsync(stop.Token).ConfigureAwait(false); }
                    catch (OperationCanceledException) { return null; }
                    try { return stop.IsCancellationRequested ? null : DisplayName(await lookup(ip).ConfigureAwait(false)); }
                    catch (Exception) { return null; } // DNS is optional, including on offline hosts.
                    finally { slots.Release(); }
                });
                lookups.Add(address,task);
                if (changed != null) _ = task.ContinueWith(t => { if (!stop.IsCancellationRequested && t.Result != null) changed(); },TaskScheduler.Default);
            }
        }

        public string Name(string address, bool remote)
        {
            if (String.IsNullOrEmpty(address)) return null;
            lock (lookups) return lookups.TryGetValue(address,out var result) && result.IsCompletedSuccessfully &&
                (!remote || Eligible(IPAddress.Parse(address),true)) ? result.Result : null;
        }

        // Only finite command output may wait briefly, after probing has ended.
        public void Complete()
        {
            Task[] tasks;
            lock (lookups) tasks = lookups.Values.ToArray();
            Task.WaitAll(tasks,500);
        }
    }
}
