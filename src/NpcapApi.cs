namespace NetworkTools
{
    using System;
    using System.Runtime.InteropServices;
    using System.Threading;

    internal sealed class NpcapApi : IDisposable
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern IntPtr LoadLibraryExW(string path, IntPtr reserved, uint flags);
        [DllImport("kernel32.dll", CharSet = CharSet.Ansi, ExactSpelling = true)]
        private static extern IntPtr GetProcAddress(IntPtr module, string name);
        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern bool FreeLibrary(IntPtr module);

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        internal delegate IntPtr CreateCapture(string device, [Out] byte[] error);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        internal delegate int ConfigureCapture(IntPtr capture, int value);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        internal delegate int CaptureOperation(IntPtr capture);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate IntPtr CaptureEvent(IntPtr capture);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        internal delegate int ConfigureNonblock(IntPtr capture, int enabled, [Out] byte[] error);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        internal delegate int CompileFilter(IntPtr capture, ref FilterProgram program, string expression, int optimize, uint mask);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        internal delegate int SetFilter(IntPtr capture, ref FilterProgram program);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        internal delegate void FreeFilter(ref FilterProgram program);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        internal delegate int NextPacket(IntPtr capture, out IntPtr header, out IntPtr bytes);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        internal delegate int ReadStatistics(IntPtr capture, ref Statistics stats);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        internal delegate void CloseCapture(IntPtr capture);

        [StructLayout(LayoutKind.Sequential)]
        internal struct FilterProgram
        {
            public uint Length;
            public IntPtr Instructions;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct Statistics
        {
            public uint Received, Dropped, InterfaceDropped, Captured, Sent, NetworkDropped;
        }

        private IntPtr _library;
        internal readonly CreateCapture Create;
        internal readonly ConfigureCapture SetSnaplen, SetBufferSize, SetTimeout;
        internal readonly CaptureOperation Activate, Datalink;
        internal readonly ConfigureNonblock SetNonblock;
        internal readonly CompileFilter Compile;
        internal readonly SetFilter Filter;
        internal readonly FreeFilter Free;
        internal readonly NextPacket Next;
        internal readonly ReadStatistics Stats;
        internal readonly CloseCapture Close;

        private NpcapApi(IntPtr library)
        {
            _library = library;
            Create = Resolve<CreateCapture>("pcap_create");
            SetSnaplen = Resolve<ConfigureCapture>("pcap_set_snaplen");
            SetBufferSize = Resolve<ConfigureCapture>("pcap_set_buffer_size");
            SetTimeout = Resolve<ConfigureCapture>("pcap_set_timeout");
            Activate = Resolve<CaptureOperation>("pcap_activate");
            Datalink = Resolve<CaptureOperation>("pcap_datalink");
            SetNonblock = Resolve<ConfigureNonblock>("pcap_setnonblock");
            Compile = Resolve<CompileFilter>("pcap_compile");
            Filter = Resolve<SetFilter>("pcap_setfilter");
            Free = Resolve<FreeFilter>("pcap_freecode");
            Next = Resolve<NextPacket>("pcap_next_ex");
            Stats = Resolve<ReadStatistics>("pcap_stats");
            Close = Resolve<CloseCapture>("pcap_close");
        }

        // Resolve the traceroute-specific functions only for callers that need them.
        internal int SetImmediateMode(IntPtr capture) => Resolve<ConfigureCapture>("pcap_set_immediate_mode")(capture, 1);
        internal IntPtr GetEvent(IntPtr capture) => Resolve<CaptureEvent>("pcap_getevent")(capture);

        internal static NpcapApi TryLoad()
        {
            string path = System.IO.Path.Combine(Environment.SystemDirectory, "Npcap", "wpcap.dll");
            if (!System.IO.File.Exists(path) || !CanOpenNpcap()) { return null; }

            const uint LoadDirectoryAndSystem32 = 0x00000100 | 0x00000800;
            IntPtr library = LoadLibraryExW(path, IntPtr.Zero, LoadDirectoryAndSystem32);
            if (library == IntPtr.Zero) { return null; }
            try { return new NpcapApi(library); }
            catch (EntryPointNotFoundException) { FreeLibrary(library); return null; }
        }

        private static bool CanOpenNpcap()
        {
            try
            {

                const string key = @"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\npcap";
                object setting = Microsoft.Win32.Registry.GetValue(key + @"\Parameters", "AdminOnly", null)
                    ?? Microsoft.Win32.Registry.GetValue(key, "AdminOnly", 0);
                if (!(setting is int value) || value == 0) { return true; }
                using (var identity = System.Security.Principal.WindowsIdentity.GetCurrent())
                {
                    return new System.Security.Principal.WindowsPrincipal(identity)
                        .IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
                }
            }
            catch (UnauthorizedAccessException) { return false; }
            catch (System.Security.SecurityException) { return false; }
        }

        private T Resolve<T>(string name) where T : Delegate
        {
            IntPtr address = GetProcAddress(_library, name);
            if (address == IntPtr.Zero) { throw new EntryPointNotFoundException(name); }
            return Marshal.GetDelegateForFunctionPointer<T>(address);
        }

        public void Dispose()
        {
            IntPtr library = Interlocked.Exchange(ref _library, IntPtr.Zero);
            if (library != IntPtr.Zero) { FreeLibrary(library); }
        }
    }
}
