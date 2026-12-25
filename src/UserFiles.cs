namespace NetworkTools
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Runtime.InteropServices;
    using System.Text;
    using Microsoft.Win32.SafeHandles;

    // Two rules for writing files. People's files stay out of the folders that hold Network Tools' own
    // files, and root never leaves files behind that the folder's owner can't delete.
    public static class UserFiles
    {
        static readonly bool Windows = RuntimeInformation.IsOSPlatform(OSPlatform.Windows);

        [StructLayout(LayoutKind.Explicit, Size = 256)]
        struct LinuxStat
        {
            [FieldOffset(20)] public uint Uid;
            [FieldOffset(24)] public uint Gid;
            [FieldOffset(32)] public ulong Inode;
            [FieldOffset(136)] public uint DeviceMajor;
            [FieldOffset(140)] public uint DeviceMinor;
        }

        [DllImport("libc", SetLastError = true)]
        static extern int statx(int directory, string path, int flags, uint mask, out LinuxStat stat);
        [DllImport("libc", SetLastError = true)]
        static extern IntPtr syscall(IntPtr number, IntPtr directory, string path, IntPtr flags, IntPtr mask, out LinuxStat stat);
        [DllImport("libc", SetLastError = true)]
        static extern IntPtr realpath(string path, IntPtr buffer);
        [DllImport("libc")]
        static extern void free(IntPtr buffer);
        [DllImport("libc")]
        static extern uint geteuid();
        [DllImport("libc")]
        static extern IntPtr getpwuid(uint uid);
        [DllImport("libc", SetLastError = true)]
        static extern int lchown(string path, uint uid, uint gid);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security,
            uint disposition, uint flags, IntPtr template);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        static extern uint GetFinalPathNameByHandleW(SafeFileHandle file, StringBuilder path, uint capacity, uint flags);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetFileInformationByHandle(SafeFileHandle file, [Out] uint[] information);

        static SafeFileHandle OpenWindowsPath(string path)
        {
            const uint shareAll = 7, openExisting = 3, backupSemantics = 0x02000000;
            return CreateFileW(path, 0, shareAll, IntPtr.Zero, openExisting, backupSemantics, IntPtr.Zero);
        }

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

        // The path with its links followed, or null if nothing is there.
        public static string PhysicalPath(string path)
        {
            if (!Windows)
            {
                IntPtr resolved = realpath(path, IntPtr.Zero);
                if (resolved == IntPtr.Zero) return null;
                try { return Marshal.PtrToStringUTF8(resolved); }
                finally { free(resolved); }
            }
            using (var handle = OpenWindowsPath(path))
            {
                if (handle.IsInvalid) return null;
                var full = new StringBuilder(260);
                uint length = GetFinalPathNameByHandleW(handle, full, (uint)full.Capacity, 0);
                if (length >= full.Capacity)
                {
                    full.EnsureCapacity(checked((int)length + 1));
                    length = GetFinalPathNameByHandleW(handle, full, (uint)full.Capacity, 0);
                }
                if (length == 0 || length >= full.Capacity) return null;
                string resolved = full.ToString();
                if (resolved.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)) return @"\\" + resolved.Substring(8);
                return resolved.StartsWith(@"\\?\", StringComparison.Ordinal) && resolved.Length > 5 && resolved[5] == ':'
                    ? resolved.Substring(4) : resolved;
            }
        }

        // Where a write to this path would land. The end of the path may not exist yet.
        static string Destination(string path)
        {
            string full = Path.GetFullPath(path), existing = full, rest = "";
            while (true)
            {
                string physical = PhysicalPath(existing);
                if (physical != null) return Path.Combine(physical, rest);
                bool link = false;
                try { link = (File.GetAttributes(existing) & FileAttributes.ReparsePoint) != 0; }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
                // Some writes would follow a broken link and create its target.
                if (link) throw new IOException(existing + " is a link to something that isn't there. Choose another path.");
                string parent = Path.GetDirectoryName(existing);
                if (parent == null) return full;
                rest = Path.Combine(Path.GetFileName(existing), rest);
                existing = parent;
            }
        }

        // Identifies the file or folder at this path, whatever name was used to reach it. Null if nothing is there.
        static string Identity(string path)
        {
            if (!Windows)
                return Stat(path, out var stat) ? stat.DeviceMajor + ":" + stat.DeviceMinor + ":" + stat.Inode : null;
            using (var handle = OpenWindowsPath(path))
            {
                // BY_HANDLE_FILE_INFORMATION: volume serial number at 7, file index at 11 and 12.
                var information = new uint[13];
                return !handle.IsInvalid && GetFileInformationByHandle(handle, information)
                    ? information[7] + ":" + information[11] + ":" + information[12] : null;
            }
        }

        // Linux can mount a folder at more than one path. Location is the device and the folder in its file system.
        class Mount
        {
            public string Id, Parent, Point, Location;
        }

        static List<Mount> ReadMounts()
        {
            var mounts = new List<Mount>();
            if (Windows) return mounts;
            try
            {
                foreach (string line in File.ReadLines("/proc/self/mountinfo"))
                {
                    // Mount ID, parent ID, device, folder in the file system, mount point.
                    var fields = line.Split(' ');
                    mounts.Add(new Mount { Id = fields[0], Parent = fields[1], Point = MountField(fields[4]).TrimEnd('/'),
                        Location = fields[2] + ":" + MountField(fields[3]).TrimEnd('/') });
                }
            }
            catch (Exception e) when (e is IOException || e is UnauthorizedAccessException) { mounts.Clear(); }
            return mounts;
        }

        // Where this path is in its file system, or null if that's unknown.
        static string MountedPath(string path, List<Mount> mounts)
        {
            Mount current = mounts.Find(root => root.Point == "" && !mounts.Exists(parent => parent != root && parent.Id == root.Parent));
            if (current == null) return null;
            while (true)
            {
                // The nearest mount point is the one the path reaches first. It hides anything mounted below it earlier.
                Mount next = null;
                foreach (var mount in mounts)
                    if (mount != current && mount.Parent == current.Id && Contains(mount.Point, path, StringComparison.Ordinal) &&
                        (next == null || mount.Point.Length < next.Point.Length)) next = mount;
                if (next == null) return current.Location + path.Substring(current.Point.Length);
                current = next;
            }
        }

        static string MountField(string value)
        {
            return value.Replace("\\040", " ").Replace("\\011", "\t").Replace("\\012", "\n").Replace("\\134", "\\");
        }

        static bool Contains(string folder, string path, StringComparison comparison)
        {
            return path.Equals(folder, comparison) ||
                path.StartsWith(folder.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar, comparison);
        }

        // Returns the folder in this list that contains path, or null when it's outside all of them.
        public static string FindFolder(string path, string[] folders)
        {
            var mounts = ReadMounts();
            string target = Destination(path), found = FindTarget(target, folders, mounts);
            if (found != null || Directory.Exists(path)) return found;
            // A writer can replace a link to a file instead of following it, so check the folder the link is in too.
            string full = Path.GetFullPath(path), parent = Path.GetDirectoryName(full);
            string beside = parent == null ? target : Path.Combine(Destination(parent), Path.GetFileName(full));
            return beside == target ? null : FindTarget(beside, folders, mounts);
        }

        static string FindTarget(string target, string[] folders, List<Mount> mounts)
        {
            var comparison = Windows ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            string targetMounted = MountedPath(target, mounts);
            foreach (string folder in folders)
            {
                string own;
                try { own = Destination(folder); }
                catch (IOException) { continue; } // A broken link holds no files.
                if (Contains(own, target, comparison)) return folder;
                if (targetMounted != null)
                {
                    if (Contains(MountedPath(own, mounts), targetMounted, comparison)) return folder;
                    // Part of the folder can be a mount of its own.
                    foreach (var mount in mounts)
                        if (Contains(own, mount.Point, comparison) && Contains(mount.Location, targetMounted, comparison)) return folder;
                }
                // Linux can ignore letter case, and Windows can reach a local folder through a network share.
                // Compare the folders themselves there.
                if (Windows && !target.StartsWith(@"\\", comparison) && !own.StartsWith(@"\\", comparison)) continue;
                string ownIdentity = Identity(own);
                for (string parent = target; ownIdentity != null && parent != null; parent = Path.GetDirectoryName(parent))
                    if (Identity(parent) == ownIdentity) return folder;
            }
            return null;
        }

        // The home folder of the person who used sudo or pkexec to run this as root, or null.
        public static string InvokingHome()
        {
            if (Windows || geteuid() != 0) return null;
            foreach (string name in new[] { "SUDO_UID", "PKEXEC_UID" })
            {
                if (!UInt32.TryParse(Environment.GetEnvironmentVariable(name), out uint uid) || uid == 0) continue;
                IntPtr entry = getpwuid(uid);
                // struct passwd: name, password, uid, gid, description, home.
                if (entry != IntPtr.Zero) return Marshal.PtrToStringUTF8(Marshal.ReadIntPtr(entry, 3 * IntPtr.Size + 8));
            }
            return null;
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

        public static void Publish(string temporary, string path, bool overwrite = true)
        {
            GiveToOwner(temporary);
            File.Move(temporary, path, overwrite);
        }

        public static void Save(string path, string text, bool overwrite = true)
        {
            CreateFolder(Path.GetDirectoryName(Path.GetFullPath(path)));
            string temporary = TemporaryPath(path);
            try
            {
                File.WriteAllText(temporary, text);
                Publish(temporary, path, overwrite);
            }
            finally { File.Delete(temporary); }
        }
    }
}
