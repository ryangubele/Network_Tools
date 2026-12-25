#region Local socket snapshot

$script:LocalSocketSource = @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;

namespace NetworkTools.LocalSockets
{
    public sealed class SocketRow
    {
        public IPEndPoint Local { get; set; }
        public IPEndPoint Remote { get; set; }
        public TcpState State { get; set; }
        public int ProcessId { get; set; }
        public ulong Inode { get; set; }
    }

    public static class Reader
    {
        private const int TcpOwnerPidAll = 5;
        private const int UdpOwnerPid = 1;
        private const int NotSupported = 50;
        private const int InsufficientBuffer = 122;

        [DllImport("iphlpapi.dll")]
        private static extern int GetExtendedTcpTable(IntPtr table, ref int size, bool sort, int family, int tableClass, int reserved);

        [DllImport("iphlpapi.dll")]
        private static extern int GetExtendedUdpTable(IntPtr table, ref int size, bool sort, int family, int tableClass, int reserved);

        [DllImport("libc", EntryPoint = "readlink")]
        private static extern IntPtr ReadLink(string path, byte[] buffer, UIntPtr size);

        public static IEnumerable<SocketRow> ReadWindows(bool tcp, bool ipv6)
        {
            int family = (int)(ipv6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork);
            int size = 0;
            IntPtr table = IntPtr.Zero;
            try
            {
                // The table can grow between the size query and the read.
                for (int attempt = 0; attempt < 8; attempt++)
                {
                    int error = tcp
                        ? GetExtendedTcpTable(table, ref size, false, family, TcpOwnerPidAll, 0)
                        : GetExtendedUdpTable(table, ref size, false, family, UdpOwnerPid, 0);
                    if (error == NotSupported && ipv6) yield break;
                    if (error == 0)
                    {
                        foreach (var row in DecodeWindowsTable(table, size, tcp, ipv6)) yield return row;
                        yield break;
                    }
                    if (error != InsufficientBuffer) throw new Win32Exception(error);
                    table = table == IntPtr.Zero
                        ? Marshal.AllocHGlobal(size)
                        : Marshal.ReAllocHGlobal(table, new IntPtr(size));
                }
                throw new Win32Exception(InsufficientBuffer);
            }
            finally
            {
                Marshal.FreeHGlobal(table);
            }
        }

        private static IEnumerable<SocketRow> DecodeWindowsTable(IntPtr table, int size, bool tcp, bool ipv6)
        {
            if (size < sizeof(int)) yield break;
            int count = Marshal.ReadInt32(table);
            // An endpoint is an address, an IPv6 scope ID when present, and a port DWORD.
            int endpointSize = ipv6 ? 24 : 8;
            int rowSize = tcp ? 2 * endpointSize + 8 : endpointSize + 4;
            if (count < 0 || count > (size - sizeof(int)) / rowSize)
                throw new InvalidDataException("Invalid Windows socket table size.");
            for (int index = 0; index < count; index++)
            {
                IntPtr row = IntPtr.Add(table, sizeof(int) + index * rowSize);
                // MIB_TCPROW_OWNER_PID starts with state. The IPv6 row puts state after both endpoints.
                int localOffset = tcp && !ipv6 ? sizeof(int) : 0;
                var state = tcp ? (TcpState)Marshal.ReadInt32(row, ipv6 ? 2 * endpointSize : 0) : TcpState.Unknown;
                var remote = tcp && state != TcpState.Listen ? ReadWindowsEndpoint(row, localOffset + endpointSize, ipv6) : null;
                yield return new SocketRow
                {
                    Local = ReadWindowsEndpoint(row, localOffset, ipv6),
                    Remote = remote != null && remote.Port != 0 ? remote : null,
                    State = Enum.IsDefined(typeof(TcpState), state) ? state : TcpState.Unknown,
                    ProcessId = Marshal.ReadInt32(row, rowSize - sizeof(int))
                };
            }
        }

        private static IPEndPoint ReadWindowsEndpoint(IntPtr row, int offset, bool ipv6)
        {
            var bytes = new byte[ipv6 ? 16 : 4];
            Marshal.Copy(IntPtr.Add(row, offset), bytes, 0, bytes.Length);
            int portOffset = offset + (ipv6 ? 20 : 4);
            int port = (Marshal.ReadByte(row, portOffset) << 8) | Marshal.ReadByte(row, portOffset + 1);
            var address = ipv6 ? new IPAddress(bytes, (uint)Marshal.ReadInt32(row, offset + 16)) : new IPAddress(bytes);
            return new IPEndPoint(address, port);
        }

        public static IEnumerable<SocketRow> ReadLinux(bool tcp, bool ipv6)
        {
            string path = "/proc/self/net/" + (tcp ? "tcp" : "udp") + (ipv6 ? "6" : "");
            string[] lines;
            try { lines = File.ReadAllLines(path); }
            catch (FileNotFoundException) when (ipv6) { yield break; }
            foreach (var row in ParseLinuxTable(lines, tcp, ipv6)) yield return row;
        }

        private static readonly TcpState[] LinuxTcpStates = {
            TcpState.Unknown, TcpState.Established, TcpState.SynSent, TcpState.SynReceived,
            TcpState.FinWait1, TcpState.FinWait2, TcpState.TimeWait, TcpState.Closed,
            TcpState.CloseWait, TcpState.LastAck, TcpState.Listen, TcpState.Closing, TcpState.SynReceived
        };

        public static IEnumerable<SocketRow> ParseLinuxTable(IEnumerable<string> lines, bool tcp, bool ipv6)
        {
            foreach (string line in lines)
            {
                string[] fields = line.Split((char[])null, StringSplitOptions.RemoveEmptyEntries);
                if (fields.Length < 4 || !int.TryParse(fields[3], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out int code))
                    continue;
                IPEndPoint local = ReadLinuxEndpoint(fields[1], ipv6);
                if (local == null) continue;
                TcpState state = tcp && code >= 0 && code < LinuxTcpStates.Length ? LinuxTcpStates[code] : TcpState.Unknown;
                IPEndPoint remote = state == TcpState.Listen ? null : ReadLinuxEndpoint(fields[2], ipv6);
                ulong inode = 0;
                if (fields.Length > 9) ulong.TryParse(fields[9], NumberStyles.None, CultureInfo.InvariantCulture, out inode);
                yield return new SocketRow {
                    Local = local, Remote = remote != null && remote.Port != 0 ? remote : null, State = state, Inode = inode
                };
            }
        }

        private static IPEndPoint ReadLinuxEndpoint(string token, bool ipv6)
        {
            int length = ipv6 ? 32 : 8;
            if (token.Length != length + 5 || token[length] != ':' ||
                !ushort.TryParse(token.Substring(length + 1), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out ushort port))
                return null;
            var address = new byte[length / 2];
            // Procfs prints each address word in the machine's byte order.
            for (int offset = 0; offset < length; offset += 8)
            {
                if (!uint.TryParse(token.Substring(offset, 8), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out uint word))
                    return null;
                BitConverter.GetBytes(word).CopyTo(address, offset / 2);
            }
            return new IPEndPoint(new IPAddress(address), port);
        }

        public static Dictionary<ulong, SortedSet<int>> FindLinuxOwners(ulong[] inodes, int processId)
        {
            var owners = new Dictionary<ulong, SortedSet<int>>();
            var wanted = new HashSet<ulong>(inodes);
            wanted.Remove(0);
            if (wanted.Count == 0) return owners;

            string[] processes = processId > 0 ? new[] { "/proc/" + processId.ToString(CultureInfo.InvariantCulture) } : Directory.GetDirectories("/proc");
            var buffer = new byte[64];
            foreach (string process in processes)
            {
                if (!int.TryParse(Path.GetFileName(process), NumberStyles.None, CultureInfo.InvariantCulture, out int pid)) continue;
                string[] descriptors;
                try { descriptors = Directory.GetFileSystemEntries(Path.Combine(process, "fd")); }
                catch (UnauthorizedAccessException) { continue; }
                catch (IOException) { continue; }
                foreach (string descriptor in descriptors)
                {
                    int length = (int)ReadLink(descriptor, buffer, (UIntPtr)buffer.Length);
                    if (length <= 9 || length >= buffer.Length) continue;
                    string target = Encoding.ASCII.GetString(buffer, 0, length);
                    if (!target.StartsWith("socket:[", StringComparison.Ordinal) || target[length - 1] != ']' ||
                        !ulong.TryParse(target.Substring(8, length - 9), NumberStyles.None, CultureInfo.InvariantCulture, out ulong inode) ||
                        !wanted.Contains(inode)) continue;
                    if (!owners.TryGetValue(inode, out var ids))
                    {
                        ids = new SortedSet<int>();
                        owners.Add(inode, ids);
                    }
                    ids.Add(pid);
                }
            }
            return owners;
        }
    }
}
'@

function Initialize-LocalSocketReader {
    if ($script:LocalSocketReader) { return $script:LocalSocketReader }
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $hash = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($script:LocalSocketSource)) }
    finally { $sha.Dispose() }
    $namespace = 'NetworkTools.LocalSockets.S' + ([BitConverter]::ToString($hash, 0, 6) -replace '-', '')
    $compileLock = [string]::Intern($namespace)
    [Threading.Monitor]::Enter($compileLock)
    try {
        if (!("$namespace.Reader" -as [type])) {
            Import-NetworkToolsCompiledType -Engine local-sockets -TypeName "$namespace.Reader" -TypeDefinition $script:LocalSocketSource.Replace('namespace NetworkTools.LocalSockets', "namespace $namespace")
        }
    } finally { [Threading.Monitor]::Exit($compileLock) }
    $script:LocalSocketReader = "$namespace.Reader" -as [type]
    $script:LocalSocketReader
}

function Get-LocalSocket {
    <#
    .SYNOPSIS
    Lists local TCP connections, TCP listeners, and bound UDP sockets.
    .DESCRIPTION
    Reads the current socket tables on Windows or Linux. Addresses are numeric.
    Process IDs and names are included when the operating system makes them available.
    Remote fields are empty for listeners and sockets without a reported peer.
    .PARAMETER Protocol
    Return TCP or UDP sockets. By default, return both.
    .PARAMETER AddressFamily
    Return IPv4 or IPv6 sockets. By default, return both.
    .PARAMETER State
    Return TCP rows in the specified state.
    .PARAMETER LocalPort
    Match this local port.
    .PARAMETER ProcessId
    Match this owning process ID.
    .PARAMETER ProcessName
    Match this owning process name. Accepts PowerShell wildcard patterns.
    .EXAMPLE
    Get-LocalSocket -State Listen -AddressFamily IPv6
    .EXAMPLE
    Get-LocalSocket -Protocol UDP | Export-Csv ./udp-sockets.csv -NoTypeInformation
    .OUTPUTS
    NetworkTools.LocalSocket
    #>
    [CmdletBinding()]
    param(
        [ValidateSet('TCP', 'UDP')][string]$Protocol,
        [ValidateSet('IPv4', 'IPv6')][string]$AddressFamily,
        [Net.NetworkInformation.TcpState]$State,
        [ValidateRange(1, 65535)][int]$LocalPort,
        [ValidateRange(1, [int]::MaxValue)][int]$ProcessId,
        [ValidateNotNullOrEmpty()][string]$ProcessName
    )

    if (!$IsWindows -and !$IsLinux) { throw 'Get-LocalSocket requires Windows or Linux.' }
    $reader = Initialize-LocalSocketReader
    $hasState = $PSBoundParameters.ContainsKey('State')
    $names = @{}
    $matchesByTable = @(foreach ($transport in 'TCP', 'UDP') {
        if (($Protocol -and $Protocol -ne $transport) -or ($hasState -and $transport -eq 'UDP')) { continue }
        $tcp = $transport -eq 'TCP'
        foreach ($family in 'IPv4', 'IPv6') {
            if ($AddressFamily -and $AddressFamily -ne $family) { continue }
            $ipv6 = $family -eq 'IPv6'
            $table = if ($IsWindows) { $reader::ReadWindows($tcp, $ipv6) } else { $reader::ReadLinux($tcp, $ipv6) }
            foreach ($row in $table) {
                if (($LocalPort -and $row.Local.Port -ne $LocalPort) -or ($hasState -and $row.State -ne $State)) { continue }
                @{ Protocol = $transport; Family = $family; Socket = $row }
            }
        }
    })
    if ($IsLinux -and $matchesByTable.Count) {
        $owners = $reader::FindLinuxOwners([ulong[]]$matchesByTable.Socket.Inode, $ProcessId)
    }
    foreach ($match in $matchesByTable) {
        $row = $match.Socket
        $ids = if ($IsWindows) { $row.ProcessId } else { $owners[$row.Inode] }
        if (!$ids) { $ids = 0 }
        foreach ($ownerId in $ids) {
            if ($ProcessId -and $ownerId -ne $ProcessId) { continue }
            if ($ownerId -gt 0 -and !$names.ContainsKey($ownerId)) {
                $names[$ownerId] = try { (Get-Process -Id $ownerId -ErrorAction Stop).ProcessName } catch { $null }
            }
            $name = $names[$ownerId]
            if ($ProcessName -and (!$name -or $name -notlike $ProcessName)) { continue }
            [pscustomobject]@{
                PSTypeName    = 'NetworkTools.LocalSocket'
                Protocol      = $match.Protocol
                AddressFamily = $match.Family
                LocalAddress  = $row.Local.Address.ToString()
                LocalPort     = $row.Local.Port
                RemoteAddress = if ($row.Remote) { $row.Remote.Address.ToString() }
                RemotePort    = if ($row.Remote) { $row.Remote.Port }
                State         = if ($match.Protocol -eq 'TCP') { $row.State.ToString() }
                ProcessId     = if ($ownerId -gt 0) { $ownerId }
                ProcessName   = $name
            }
        }
    }
}

#endregion Local socket snapshot
