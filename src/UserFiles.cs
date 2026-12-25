namespace NetworkTools
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Runtime.InteropServices;

    // Writes files in the user's folders. Root never leaves files behind that the folder's owner can't delete.
    public static class UserFiles
    {
        static readonly bool Windows = RuntimeInformation.IsOSPlatform(OSPlatform.Windows);

        [StructLayout(LayoutKind.Explicit, Size = 256)]
        struct LinuxStat
        {
            [FieldOffset(20)] public uint Uid;
            [FieldOffset(24)] public uint Gid;
        }

        [DllImport("libc", SetLastError = true)]
        static extern int statx(int directory, string path, int flags, uint mask, out LinuxStat stat);
        [DllImport("libc", SetLastError = true)]
        static extern IntPtr syscall(IntPtr number, IntPtr directory, string path, IntPtr flags, IntPtr mask, out LinuxStat stat);
        [DllImport("libc")]
        static extern uint geteuid();
        [DllImport("libc", SetLastError = true)]
        static extern int lchown(string path, uint uid, uint gid);

        static bool Stat(string path, out LinuxStat stat)
        {
            const int currentDirectory = -100;
            const uint basicFields = 0x7ff;
            stat = default;
            try { return statx(currentDirectory, path, 0, basicFields, out stat) == 0; }
            catch (EntryPointNotFoundException)
            {
                // glibc before 2.28 has no wrapper for this call.
                var arch = RuntimeInformation.ProcessArchitecture;
                int number = arch == Architecture.X64 ? 332 : arch == Architecture.Arm64 ? 291 : arch == Architecture.Arm ? 397 : 383;
                return syscall((IntPtr)number, (IntPtr)currentDirectory, path, IntPtr.Zero, (IntPtr)(int)basicFields, out stat) == IntPtr.Zero;
            }
        }

        // When this process is root, the user and group IDs of the first owner of this folder or its parents who
        // isn't. An earlier run as root can have left root's folders in someone's home. Null means new files there
        // cause no trouble.
        public static uint[] OtherOwner(string folder)
        {
            if (Windows || geteuid() != 0) return null;
            for (string path = Path.GetFullPath(folder); path != null; path = Path.GetDirectoryName(path))
            {
                if (Stat(path, out var stat)) { if (stat.Uid != 0) return new[] { stat.Uid, stat.Gid }; }
                else if (Directory.Exists(path)) throw new IOException("Can't tell who owns " + path + ". Run this again without sudo.");
            }
            return null;
        }

        // Gives something this process created to the owner of the folder it's in.
        public static void GiveToOwner(string path)
        {
            var owner = OtherOwner(Path.GetDirectoryName(Path.GetFullPath(path)));
            if (owner != null && lchown(path, owner[0], owner[1]) != 0)
                throw new IOException("Could not give " + path + " to the owner of its folder.",
                    new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error()));
        }

        public static void CreateFolder(string path)
        {
            var missing = new Stack<string>();
            string full = Path.GetFullPath(path);
            for (string folder = full; folder != null && !Directory.Exists(folder); folder = Path.GetDirectoryName(folder))
                missing.Push(folder);
            foreach (string folder in missing)
            {
                Directory.CreateDirectory(folder);
                GiveToOwner(folder);
            }
        }

        // A new name beside the file, so moving it into place is a rename and Windows permissions are inherited.
        public static string TemporaryPath(string path) { return path + "." + Guid.NewGuid().ToString("N") + ".tmp"; }

        public static void Publish(string temporary, string path)
        {
            GiveToOwner(temporary);
            File.Move(temporary, path, true);
        }

        public static void Save(string path, string text)
        {
            CreateFolder(Path.GetDirectoryName(Path.GetFullPath(path)));
            string temporary = TemporaryPath(path);
            try
            {
                File.WriteAllText(temporary, text);
                Publish(temporary, path);
            }
            finally { File.Delete(temporary); }
        }
    }
}
