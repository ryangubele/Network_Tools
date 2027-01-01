using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace NetworkTools.Ntp
{
    // NTP control messages (mode 6), documented in RFC 9327.
    public sealed class NtpControlMessage
    {
        public const int HeaderLength = 12;
        public int Leap;
        public int Version = 2;
        public bool Response, Error, More;
        public int Opcode, Sequence, Status, AssociationId, Offset;
        public byte[] Data = new byte[0];
        public byte[] Mac;

        public byte[] Encode(int padTo = 4)
        {
            int padded = (Data.Length + padTo - 1) / padTo * padTo;
            var packet = new byte[HeaderLength + padded];
            packet[0] = (byte)(((Leap & 3) << 6) | ((Version & 7) << 3) | 6);
            packet[1] = (byte)((Response ? 0x80 : 0) | (Error ? 0x40 : 0) | (More ? 0x20 : 0) | (Opcode & 0x1F));
            WriteU16(packet, 2, Sequence);
            WriteU16(packet, 4, Status);
            WriteU16(packet, 6, AssociationId);
            WriteU16(packet, 8, Offset);
            WriteU16(packet, 10, Data.Length);
            Buffer.BlockCopy(Data, 0, packet, HeaderLength, Data.Length);
            return packet;
        }

        public static NtpControlMessage Parse(byte[] data, int length, out string problem)
        {
            problem = null;
            if (length < HeaderLength) { problem = "The control message is " + length + " bytes, shorter than its 12-byte header."; return null; }
            var message = new NtpControlMessage
            {
                Leap = data[0] >> 6,
                Version = (data[0] >> 3) & 7,
                Response = (data[1] & 0x80) != 0,
                Error = (data[1] & 0x40) != 0,
                More = (data[1] & 0x20) != 0,
                Opcode = data[1] & 0x1F,
                Sequence = ReadU16(data, 2),
                Status = ReadU16(data, 4),
                AssociationId = ReadU16(data, 6),
                Offset = ReadU16(data, 8)
            };
            int count = ReadU16(data, 10);
            if (HeaderLength + count > length) { problem = "The control message says it carries " + count + " bytes but has " + (length - HeaderLength) + "."; return null; }
            message.Data = Bytes.Slice(data, HeaderLength, count);
            // An authenticated message pads its data to a 64-bit boundary, then appends a 20- or 24-byte MAC.
            foreach (int pad in new[] { 8, 4 })
            {
                int macLength = length - (HeaderLength + (count + pad - 1) / pad * pad);
                if (macLength == 20 || macLength == 24) { message.Mac = Bytes.Slice(data, length - macLength, macLength); break; }
            }
            return message;
        }

        internal static int ReadU16(byte[] data, int offset) { return (data[offset] << 8) | data[offset + 1]; }
        internal static void WriteU16(byte[] data, int offset, int value) { data[offset] = (byte)(value >> 8); data[offset + 1] = (byte)value; }
    }

    public static class NtpControl
    {
        public const int ReadStatus = 1, ReadVariables = 2;

        public static string Opcode(int code)
        {
            switch (code)
            {
                case 1: return "READSTAT";
                case 2: return "READVAR";
                case 3: return "WRITEVAR";
                case 4: return "READCLOCK";
                case 5: return "WRITECLOCK";
                case 6: return "SETTRAP";
                case 7: return "ASYNCMSG";
                case 8: return "CONFIGURE";
                case 9: return "SAVECONFIG";
                case 10: return "READ_MRU";
                case 11: return "READ_ORDLIST_A";
                case 12: return "REQ_NONCE";
                case 31: return "UNSETTRAP";
                default: return "opcode " + code;
            }
        }

        public static string ErrorText(int code)
        {
            switch (code)
            {
                case 0: return "Unspecified error";
                case 1: return "Authentication failure";
                case 2: return "Invalid message length or format";
                case 3: return "Invalid opcode";
                case 4: return "Unknown association ID";
                case 5: return "Unknown variable name";
                case 6: return "Invalid variable value";
                case 7: return "Administratively prohibited";
                default: return "Error " + code;
            }
        }

        private static readonly string[] ClockSources = { "unspecified", "PPS", "LF radio", "HF radio", "UHF radio", "local", "NTP", "other", "wristwatch", "telephone modem" };
        // Peer selection codes, as ntpd's ntp_control.h and ntpq's tally characters define them.
        private static readonly string[] Selections = { "reject", "falsetick", "excess", "outlier", "candidate", "backup", "system peer", "PPS peer" };
        private const string TallyCharacters = " x.-+#*o";

        internal static string SelectionName(int code) { return Selections[code]; }

        internal static string Tally(int code) { return TallyCharacters[code].ToString(); }

        public static string SystemStatus(int word)
        {
            int leap = word >> 14, source = (word >> 8) & 0x3F, count = (word >> 4) & 0xF, code = word & 0xF;
            return "leap " + NtpDescribe.LeapText[leap].ToLowerInvariant() + ", source " + (source < ClockSources.Length ? ClockSources[source] : source.ToString(CultureInfo.InvariantCulture)) +
                ", " + count + " events, last event " + code;
        }

        public static string PeerStatus(int word, out string selection)
        {
            int bits = word >> 11, select = (word >> 8) & 7, count = (word >> 4) & 0xF, code = word & 0xF;
            selection = SelectionName(select);
            var flags = new List<string>();
            if ((bits & 0x10) != 0) flags.Add("configured");
            if ((bits & 0x08) != 0) flags.Add("authenticated");
            if ((bits & 0x04) != 0) flags.Add("authentication OK");
            if ((bits & 0x02) != 0) flags.Add("reachable");
            if ((bits & 0x01) != 0) flags.Add("broadcast");
            return selection + (flags.Count > 0 ? " (" + string.Join(", ", flags) + ")" : "") + ", " + count + " events, last event " + code;
        }

        public static int PeerWord(bool configured, bool reachable, int select, int events, int code)
        {
            return ((configured ? 0x10 : 0) | (reachable ? 0x02 : 0)) << 11 | (select & 7) << 8 | (events & 0xF) << 4 | (code & 0xF);
        }

        // Parses name=value pairs separated by commas, keeping commas inside quoted values.
        public static OrderedDictionary ParseVariables(string text)
        {
            var result = new OrderedDictionary(StringComparer.Ordinal);
            int i = 0;
            while (i < text.Length)
            {
                while (i < text.Length && (text[i] == ',' || char.IsWhiteSpace(text[i]))) i++;
                int nameStart = i;
                while (i < text.Length && text[i] != '=' && text[i] != ',') i++;
                string name = text.Substring(nameStart, i - nameStart).Trim();
                string value = "";
                if (i < text.Length && text[i] == '=')
                {
                    i++;
                    var builder = new StringBuilder();
                    bool quoted = false;
                    while (i < text.Length && (quoted || text[i] != ','))
                    {
                        if (text[i] == '"') quoted = !quoted;
                        else builder.Append(text[i]);
                        i++;
                    }
                    value = builder.ToString().Trim();
                }
                if (name.Length > 0 && !result.Contains(name)) result.Add(name, value);
            }
            return result;
        }

        public static string FormatVariables(IEnumerable<KeyValuePair<string, string>> variables)
        {
            var text = new StringBuilder();
            int lineLength = 0;
            foreach (var pair in variables)
            {
                string item = pair.Key + "=" + pair.Value;
                if (text.Length > 0)
                {
                    text.Append(',');
                    lineLength++;
                    if (lineLength + item.Length > 70) { text.Append("\r\n"); lineLength = 0; }
                    else { text.Append(' '); lineLength++; }
                }
                text.Append(item);
                lineLength += item.Length;
            }
            return text.ToString();
        }

        public static string Quote(string value) { return "\"" + value.Replace("\"", "") + "\""; }

        // ntpd's format, which ntpq recognizes as a timestamp: 0x followed by hex seconds and fraction.
        public static string Timestamp(ulong value)
        {
            return "0x" + ((uint)(value >> 32)).ToString("x8", CultureInfo.InvariantCulture) + "." + ((uint)value).ToString("x8", CultureInfo.InvariantCulture);
        }

        public static string Milliseconds(double seconds)
        {
            return (seconds * 1000).ToString("0.000", CultureInfo.InvariantCulture);
        }
    }

    public sealed class NtpControlPeer
    {
        public int AssociationId { get; set; }
        public string Status { get; set; }
        public string Selection { get; set; }
        public OrderedDictionary Variables { get; set; }
        public string Error { get; set; }
    }

    public sealed class NtpControlResult
    {
        public string Server { get; set; }
        public string Address { get; set; }
        public int Port { get; set; }
        public string Status { get; set; }
        public string SystemStatus { get; set; }
        public OrderedDictionary System { get; set; }
        public NtpControlPeer[] Peers { get; set; }
        public string Authentication { get; set; }
        public string Error { get; set; }
        public string[] Warnings { get; set; }
        public string[] Exchanges { get; set; }
    }

    public static class NtpControlClient
    {
        private const int MaxReplyBytes = 65536;
        private const int MaxFragments = 128;
        private const int MaxWarnings = 64;
        private static int sequence = new Random().Next(1, 65535);

        private static void Warn(List<string> warnings, string message)
        {
            if (warnings.Count < MaxWarnings) warnings.Add(message);
        }

        internal static bool TryAddFragment(SortedDictionary<int, byte[]> fragments, ref int bytes, int offset, byte[] data)
        {
            if (offset + data.Length > MaxReplyBytes || fragments.Count >= MaxFragments || bytes + data.Length > MaxReplyBytes) return false;
            fragments[offset] = data;
            bytes += data.Length;
            return true;
        }

        public static NtpControlResult Query(string name, IPEndPoint endpoint, int timeoutMs, NtpKey key, int[] associations, string[] variables, int version, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            try
            {
                var result = QueryCore(name, endpoint, timeoutMs, key, associations, variables, version, token);
                token.ThrowIfCancellationRequested();
                return result;
            }
            catch (ObjectDisposedException) when (token.IsCancellationRequested) { throw new OperationCanceledException(token); }
            catch (SocketException) when (token.IsCancellationRequested) { throw new OperationCanceledException(token); }
        }

        private static NtpControlResult QueryCore(string name, IPEndPoint endpoint, int timeoutMs, NtpKey key, int[] associations, string[] variables, int version, CancellationToken token)
        {
            var result = new NtpControlResult { Server = name, Address = endpoint.Address.ToString(), Port = endpoint.Port, Authentication = key == null ? "None" : "Key " + key.Id + " (" + key.Type + ")" };
            var warnings = new List<string>();
            var exchanges = new List<string>();
            var names = variables != null && variables.Length > 0 ? Encoding.ASCII.GetBytes(string.Join(",", variables)) : new byte[0];
            using (var socket = new Socket(endpoint.AddressFamily, SocketType.Dgram, ProtocolType.Udp))
            using (token.Register(() => socket.Dispose()))
            {
                token.ThrowIfCancellationRequested();
                if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                {
                    try { socket.IOControl(-1744830452, new byte[] { 0, 0, 0, 0 }, null); } catch (SocketException) { }
                }
                socket.Bind(new IPEndPoint(endpoint.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0));
                if (associations == null || associations.Length == 0)
                {
                    int status;
                    string problem;
                    var peerList = Exchange(socket, endpoint, NtpControl.ReadStatus, 0, new byte[0], key, version, timeoutMs, token, exchanges, warnings, out status, out problem);
                    if (problem != null)
                    {
                        result.Status = problem.StartsWith("No reply", StringComparison.Ordinal) ? "No reply" : "Error";
                        result.Error = problem;
                        result.Warnings = warnings.ToArray();
                        result.Exchanges = exchanges.ToArray();
                        return result;
                    }
                    result.SystemStatus = NtpControl.SystemStatus(status);
                    var ids = new List<int>();
                    var words = new Dictionary<int, int>();
                    for (int i = 0; i + 3 < peerList.Length; i += 4)
                    {
                        int id = NtpControlMessage.ReadU16(peerList, i);
                        ids.Add(id);
                        words[id] = NtpControlMessage.ReadU16(peerList, i + 2);
                    }
                    if (ids.Count > 32) { Warn(warnings, "The server lists " + ids.Count + " associations. The first 32 are read."); ids = ids.Take(32).ToList(); }
                    var system = Exchange(socket, endpoint, NtpControl.ReadVariables, 0, names, key, version, timeoutMs, token, exchanges, warnings, out status, out problem);
                    if (problem != null) Warn(warnings, "System variables: " + problem);
                    else result.System = NtpControl.ParseVariables(Encoding.ASCII.GetString(system));
                    associations = ids.ToArray();
                    result.Peers = associations.Select(id => ReadPeer(socket, endpoint, id, words.ContainsKey(id) ? words[id] : (int?)null, names, key, version, timeoutMs, token, exchanges, warnings)).ToArray();
                }
                else
                {
                    result.Peers = associations.Select(id => ReadPeer(socket, endpoint, id, null, names, key, version, timeoutMs, token, exchanges, warnings)).ToArray();
                }
            }
            result.Warnings = warnings.ToArray();
            result.Exchanges = exchanges.ToArray();
            result.Status = result.Peers != null && result.Peers.Any(peer => peer.Error != null) ? "OK with errors" : warnings.Count > 0 ? "OK with warnings" : "OK";
            return result;
        }

        private static NtpControlPeer ReadPeer(Socket socket, IPEndPoint endpoint, int id, int? word, byte[] names, NtpKey key, int version, int timeoutMs, CancellationToken token, List<string> exchanges, List<string> warnings)
        {
            int status;
            string problem;
            var data = Exchange(socket, endpoint, NtpControl.ReadVariables, id, names, key, version, timeoutMs, token, exchanges, warnings, out status, out problem);
            var peer = new NtpControlPeer { AssociationId = id };
            string selection;
            peer.Status = NtpControl.PeerStatus(word ?? status, out selection);
            peer.Selection = selection;
            if (problem != null) peer.Error = problem;
            else peer.Variables = NtpControl.ParseVariables(Encoding.ASCII.GetString(data));
            return peer;
        }

        private static byte[] Exchange(Socket socket, IPEndPoint endpoint, int opcode, int association, byte[] data, NtpKey key, int version, int timeoutMs, CancellationToken token,
            List<string> exchanges, List<string> warnings, out int status, out string problem)
        {
            token.ThrowIfCancellationRequested();
            status = 0;
            problem = null;
            int seq = Interlocked.Increment(ref sequence) & 0xFFFF;
            var request = new NtpControlMessage { Version = version, Opcode = opcode, Sequence = seq, AssociationId = association, Data = data };
            byte[] wire = key == null ? request.Encode() : request.Encode(8);
            if (key != null) wire = Bytes.Join(wire, key.Mac(wire, key.Id));
            socket.SendTo(wire, endpoint);
            string label = NtpControl.Opcode(opcode) + (association != 0 ? " association " + association : "");
            var fragments = new SortedDictionary<int, byte[]>();
            int fragmentBytes = 0;
            int? total = null;
            var buffer = new byte[2048];
            var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
            int packets = 0;
            while (DateTime.UtcNow < deadline)
            {
                token.ThrowIfCancellationRequested();
                var remaining = deadline - DateTime.UtcNow;
                if (!socket.Poll((int)Math.Max(1000, Math.Min(remaining.TotalMilliseconds * 1000, 100000)), SelectMode.SelectRead)) continue;
                token.ThrowIfCancellationRequested();
                EndPoint from = new IPEndPoint(endpoint.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
                int length;
                try { length = socket.ReceiveFrom(buffer, ref from); }
                catch (SocketException error) when (error.SocketErrorCode == SocketError.ConnectionReset)
                {
                    problem = "Nothing is listening on UDP port " + endpoint.Port + " at " + endpoint.Address + ".";
                    exchanges.Add(label + ": " + problem);
                    return null;
                }
                var source = (IPEndPoint)from;
                if (!source.Address.Equals(endpoint.Address) || source.Port != endpoint.Port) continue;
                string parseProblem;
                var reply = NtpControlMessage.Parse(buffer, length, out parseProblem);
                if (reply == null) { Warn(warnings, parseProblem); continue; }
                // A system read (association 0) may be answered with the system peer's association ID.
                if (!reply.Response || reply.Sequence != seq || reply.Opcode != opcode || (association != 0 && reply.AssociationId != association)) continue;
                // Servers often send reads unsigned, but a signed fragment that doesn't verify is discarded.
                // The key's digest length locates the MAC, since the data before it may be padded to 4 or 8 bytes.
                int dataEnd = NtpControlMessage.HeaderLength + (reply.Data.Length + 3) / 4 * 4;
                if (key != null && length > dataEnd)
                {
                    int macStart = length - 4 - key.DigestLength;
                    if (macStart != dataEnd && macStart != dataEnd + 4 || NtpPacket.ReadUInt32(buffer, macStart) != key.Id ||
                        !CryptographicOperations.FixedTimeEquals(key.Digest(buffer, macStart), Bytes.Slice(buffer, macStart + 4, key.DigestLength)))
                    {
                        Warn(warnings, label + ": discarded a reply whose MAC doesn't verify with key " + key.Id + ".");
                        continue;
                    }
                }
                packets++;
                if (reply.Version != version) Warn(warnings, label + ": the reply uses version " + reply.Version + " instead of " + version + ".");
                if (reply.Error)
                {
                    int code = reply.Status >> 8;
                    problem = NtpControl.ErrorText(code) + " (" + code + ")" + (code == 7 ? ". The server doesn't allow control queries from this address." : ".");
                    exchanges.Add(label + ": error " + problem);
                    return null;
                }
                status = reply.Status;
                if (fragments.ContainsKey(reply.Offset)) continue;
                if (!TryAddFragment(fragments, ref fragmentBytes, reply.Offset, reply.Data))
                {
                    problem = "The reply to " + label + " exceeds the control reply limit (" + MaxReplyBytes + " bytes or " + MaxFragments + " fragments).";
                    exchanges.Add(label + ": " + problem);
                    return null;
                }
                if (!reply.More) total = reply.Offset + reply.Data.Length;
                if (total.HasValue)
                {
                    int expectedOffset = 0;
                    bool complete = true;
                    foreach (var fragment in fragments)
                    {
                        if (fragment.Key != expectedOffset) { complete = false; break; }
                        expectedOffset += fragment.Value.Length;
                    }
                    if (complete && expectedOffset == total.Value)
                    {
                        exchanges.Add(label + ": " + total.Value + " bytes in " + packets + " packet" + (packets == 1 ? "" : "s"));
                        return Bytes.Join(fragments.Values.ToArray());
                    }
                }
            }
            token.ThrowIfCancellationRequested();
            problem = fragments.Count > 0 ? "The reply to " + label + " was incomplete: " + fragments.Count + " fragments arrived." : "No reply to " + label + " within " + timeoutMs + " ms. Many servers refuse control queries.";
            exchanges.Add(label + ": " + problem);
            return null;
        }
    }

    public sealed class NtpListenerEvent
    {
        public DateTime Time { get; set; }
        public string Source { get; set; }
        public string Destination { get; set; }
        public string Summary { get; set; }
        public double? OffsetMs { get; set; }
        public string Authentication { get; set; }
        public string[] Warnings { get; set; }
        public NtpPacketView Packet { get; set; }
    }

    // Receives broadcast and multicast NTP (mode 5) without changing this computer's clock.
    public sealed class NtpListener : IDisposable
    {
        private readonly Socket socket;
        private readonly Dictionary<uint, NtpKey> keys;
        private readonly ConcurrentQueue<NtpListenerEvent> events = new ConcurrentQueue<NtpListenerEvent>();
        private readonly Thread thread;
        private int disposed;
        private int queued;
        public IPEndPoint Endpoint { get; private set; }
        public string Error { get; private set; }

        public NtpListener(IPAddress address, int port, IPAddress[] groups, IPAddress interfaceAddress, Dictionary<uint, NtpKey> keys)
            : this(address, port, groups, interfaceAddress, keys, null) { }

        // A pre-bound socket comes from an elevated helper that bound a privileged port and dropped its privileges.
        public NtpListener(IPAddress address, int port, IPAddress[] groups, IPAddress interfaceAddress, Dictionary<uint, NtpKey> keys, Socket preBound)
        {
            this.keys = keys ?? new Dictionary<uint, NtpKey>();
            socket = preBound ?? new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            try
            {
                if (preBound == null)
                {
                    if (address.AddressFamily == AddressFamily.InterNetworkV6) socket.DualMode = false;
                    socket.ExclusiveAddressUse = false;
                    socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                }
                socket.EnableBroadcast = true;
                if (preBound == null) socket.Bind(new IPEndPoint(address, port));
                Endpoint = (IPEndPoint)socket.LocalEndPoint;
                foreach (var group in groups ?? new IPAddress[0])
                {
                    if (group.AddressFamily == AddressFamily.InterNetwork)
                        socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.AddMembership,
                            interfaceAddress != null ? new MulticastOption(group, interfaceAddress) : new MulticastOption(group));
                    else
                        socket.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.AddMembership, new IPv6MulticastOption(group, group.ScopeId));
                }
            }
            catch { socket.Dispose(); throw; }
            thread = new Thread(Receive) { IsBackground = true, Name = "NTP listener" };
            thread.Start();
        }

        public NtpListenerEvent NextEvent()
        {
            NtpListenerEvent item;
            if (!events.TryDequeue(out item)) return null;
            Interlocked.Decrement(ref queued);
            return item;
        }

        private void Receive()
        {
            var buffer = new byte[2048];
            while (Volatile.Read(ref disposed) == 0)
            {
                EndPoint from = new IPEndPoint(socket.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
                int length;
                DateTime received;
                try
                {
                    if (!NtpSocket.WaitReadable(socket)) continue;
                    length = socket.ReceiveFrom(buffer, ref from);
                    received = DateTime.UtcNow;
                }
                catch (SocketException error) when (error.SocketErrorCode == SocketError.ConnectionReset || error.SocketErrorCode == SocketError.MessageSize) { continue; }
                catch (Exception error) when (error is SocketException || error is ObjectDisposedException)
                {
                    if (Volatile.Read(ref disposed) == 0) Error = "The NTP listener stopped. " + error.Message;
                    return;
                }
                var data = Bytes.Slice(buffer, 0, length);
                var item = Evaluate(data, received);
                item.Source = from.ToString();
                if (Interlocked.Increment(ref queued) > 5000) { Interlocked.Decrement(ref queued); continue; }
                events.Enqueue(item);
            }
        }

        private NtpListenerEvent Evaluate(byte[] data, DateTime received)
        {
            var item = new NtpListenerEvent { Time = received, Authentication = "None", Warnings = new string[0] };
            var packet = NtpPacket.Parse(data, data.Length);
            if (packet == null)
            {
                item.Packet = NtpDescribe.ShortView(data);
                item.Summary = "A " + data.Length + "-byte datagram, shorter than the 48-byte NTP header.";
                return item;
            }
            item.Packet = NtpDescribe.View(packet, data, received);
            item.Summary = NtpDescribe.Summarize(packet);
            var warnings = new List<string>();
            if (packet.Mode != 5) warnings.Add("Mode " + packet.Mode + " (" + NtpDescribe.Modes[packet.Mode].ToLowerInvariant() + "): broadcast clients expect mode 5 and ignore other modes.");
            // Broadcast packets have no request to echo and a zero receive timestamp, so those reply checks don't apply.
            warnings.AddRange(NtpChecks.Reply(packet, data.Length, packet.OriginTime, 0, received).Where(text =>
                !text.StartsWith("Mode ", StringComparison.Ordinal) &&
                !text.StartsWith("The receive timestamp is zero", StringComparison.Ordinal) &&
                !(text.StartsWith("The transmit timestamp is ", StringComparison.Ordinal) && text.Contains("before the receive"))));
            if (packet.OriginTime != 0 || packet.ReceiveTime != 0) warnings.Add("Broadcast packets normally carry zero origin and receive timestamps.");
            var trailer = NtpTrailer.Parse(data, data.Length);
            if (trailer.Mac != null)
            {
                uint id = NtpPacket.ReadUInt32(trailer.Mac, 0);
                NtpKey key;
                if (trailer.Mac.Length == 4) item.Authentication = "Crypto-NAK";
                else if (!keys.TryGetValue(id, out key)) item.Authentication = "Key " + id + " (not configured here)";
                else if (CryptographicOperations.FixedTimeEquals(key.Digest(data, trailer.MacOffset), Bytes.Slice(trailer.Mac, 4, trailer.Mac.Length - 4)))
                    item.Authentication = "Key " + id + " (" + key.Type + ") verified";
                else
                {
                    item.Authentication = "Key " + id + ": MAC failed";
                    warnings.Insert(0, "The MAC doesn't verify with key " + id + ". Authenticated broadcast clients discard this packet.");
                }
            }
            else if (keys.Count > 0) warnings.Insert(0, "The packet isn't signed. Broadcast clients that require a key discard it.");
            if (packet.TransmitTime != 0)
            {
                double offset = NtpTime.Difference(packet.TransmitTime, NtpTime.Encode(received));
                item.OffsetMs = offset * 1000;
            }
            item.Warnings = warnings.ToArray();
            return item;
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref disposed, 1) != 0) return;
            socket.Dispose();
        }
    }
}
