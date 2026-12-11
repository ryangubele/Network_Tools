using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace NetworkTools
{
    public static class WindowsRouteTable
    {
        [StructLayout(LayoutKind.Explicit, Size = 28)]
        private struct SockaddrInet
        {
            [FieldOffset(0)] public ushort Family;
            [FieldOffset(4)] public uint IPv4;
            [FieldOffset(8)] public uint IPv6Word0;
            [FieldOffset(12)] public uint IPv6Word1;
            [FieldOffset(16)] public uint IPv6Word2;
            [FieldOffset(20)] public uint IPv6Word3;
            [FieldOffset(24)] public uint ScopeId;

            public IPAddress ReadAddress(bool includeScope = true)
            {
                if (Family == (ushort)AddressFamily.InterNetwork) return new IPAddress(IPv4);
                if (Family != (ushort)AddressFamily.InterNetworkV6) return null;

                var bytes = new byte[16];
                BitConverter.TryWriteBytes(bytes.AsSpan(), IPv6Word0);
                BitConverter.TryWriteBytes(bytes.AsSpan(4), IPv6Word1);
                BitConverter.TryWriteBytes(bytes.AsSpan(8), IPv6Word2);
                BitConverter.TryWriteBytes(bytes.AsSpan(12), IPv6Word3);
                return new IPAddress(bytes, includeScope ? ScopeId : 0);
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct AddressPrefix
        {
            public SockaddrInet Address;
            public byte Length;
        }

        // MIB_IPFORWARD_ROW2 and the start of MIB_IPFORWARD_TABLE2.
        [StructLayout(LayoutKind.Sequential)]
        private struct ForwardRow
        {
            public ulong InterfaceLuid;
            public uint InterfaceIndex;
            public AddressPrefix Destination;
            public SockaddrInet NextHop;
            public byte SitePrefixLength;
            public uint ValidLifetime, PreferredLifetime, Metric, Protocol;
            public byte Loopback, AutoconfigureAddress, Publish, Immortal;
            public uint Age, Origin;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ForwardTable
        {
            public uint Count;
            public ForwardRow FirstRow;
        }

        // MIB_IPINTERFACE_ROW uses one byte per BOOLEAN and per offload bit field structure.
        [StructLayout(LayoutKind.Sequential)]
        private struct InterfaceRow
        {
            public ushort Family;
            public ulong InterfaceLuid;
            public uint InterfaceIndex, MaxReassemblySize;
            public ulong InterfaceIdentifier;
            public uint MinRouterAdvertisementInterval, MaxRouterAdvertisementInterval;
            public byte AdvertisingEnabled, ForwardingEnabled, WeakHostSend, WeakHostReceive, UseAutomaticMetric;
            public byte UseNeighborUnreachabilityDetection, ManagedAddressConfigurationSupported;
            public byte OtherStatefulConfigurationSupported, AdvertiseDefaultRoute;
            public uint RouterDiscoveryBehavior, DadTransmits, BaseReachableTime, RetransmitTime;
            public uint PathMtuDiscoveryTimeout, LinkLocalAddressBehavior, LinkLocalAddressTimeout;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)] public uint[] ZoneIndices;
            public uint SitePrefixLength, Metric, NlMtu;
            public byte Connected, SupportsWakeUpPatterns, SupportsNeighborDiscovery, SupportsRouterDiscovery;
            public uint ReachableTime;
            public byte TransmitOffload, ReceiveOffload, DisableDefaultRoutes;
        }

        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern uint GetIpForwardTable2(ushort family, out IntPtr table);

        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern void FreeMibTable(IntPtr table);

        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern uint GetIpInterfaceEntry(ref InterfaceRow row);

        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern uint GetBestRoute2(IntPtr interfaceLuid, uint interfaceIndex, IntPtr sourceAddress,
            in SockaddrInet destination, uint sortOptions, out ForwardRow route, out SockaddrInet bestSource);

        public sealed class Route
        {
            public uint InterfaceIndex { get; internal set; }
            public string Destination { get; internal set; }
            public string NextHop { get; internal set; }
            public long? EffectiveMetric { get; internal set; }
            public string PreferredSource { get; internal set; }
        }

        public static List<Route> Read(bool ipv4)
        {
            ushort family = (ushort)(ipv4 ? AddressFamily.InterNetwork : AddressFamily.InterNetworkV6);
            uint result = GetIpForwardTable2(family, out var table);
            var routes = new List<Route>();
            if (result == 50 || result == 1168) return routes; // Address family unavailable or no routes.
            if (result != 0) throw new Win32Exception((int)result);

            try
            {
                var interfaces = new Dictionary<ulong, (uint? Metric, bool Connected)>();
                int count = Marshal.ReadInt32(table);
                int stride = Marshal.SizeOf<ForwardRow>();
                var rowPtr = IntPtr.Add(table, Marshal.OffsetOf<ForwardTable>(nameof(ForwardTable.FirstRow)).ToInt32());
                for (int i = 0; i < count; i++, rowPtr = IntPtr.Add(rowPtr, stride))
                {
                    var row = Marshal.PtrToStructure<ForwardRow>(rowPtr);
                    var destination = row.Destination.Address.ReadAddress(includeScope: false);
                    if (destination == null) continue;

                    if (!interfaces.TryGetValue(row.InterfaceLuid, out var ipInterface))
                    {
                        var entry = new InterfaceRow { Family = family, InterfaceLuid = row.InterfaceLuid,
                            InterfaceIndex = row.InterfaceIndex, ZoneIndices = new uint[16] };
                        ipInterface = GetIpInterfaceEntry(ref entry) == 0 ? ((uint?)entry.Metric, entry.Connected != 0) : (null, true);
                        interfaces.Add(row.InterfaceLuid, ipInterface);
                    }
                    if (!ipInterface.Connected) continue;

                    var nextHop = row.NextHop.ReadAddress();
                    if (IPAddress.Any.Equals(nextHop) || IPAddress.IPv6Any.Equals(nextHop)) nextHop = null;
                    long routeMetric = row.Metric == uint.MaxValue ? 0L : row.Metric;
                    routes.Add(new Route
                    {
                        InterfaceIndex = row.InterfaceIndex,
                        Destination = destination + "/" + row.Destination.Length.ToString(CultureInfo.InvariantCulture),
                        NextHop = nextHop?.ToString(),
                        EffectiveMetric = routeMetric + ipInterface.Metric,
                        PreferredSource = ipv4 ? ReadPreferredSource(row, nextHop != null) : null
                    });
                }
                return routes;
            }
            finally { FreeMibTable(table); }
        }

        private static string ReadPreferredSource(ForwardRow row, bool hasNextHop)
        {
            var target = hasNextHop ? row.NextHop : row.Destination.Address;
            if (GetBestRoute2(IntPtr.Zero, row.InterfaceIndex, IntPtr.Zero, in target, 0, out _, out var source) != 0)
                return null;
            return source.IPv4 != 0 ? source.ReadAddress()?.ToString() : null;
        }
    }
}
