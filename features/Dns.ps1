#region DNS client

$script:DnsClientSource = @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace NetworkTools.DnsClient
{
    public enum RecordType : ushort
    {
        A = 1, NS = 2, CNAME = 5, SOA = 6, PTR = 12, MX = 15, TXT = 16, AAAA = 28,
        SRV = 33, NAPTR = 35, DNAME = 39, OPT = 41, DS = 43, SSHFP = 44, RRSIG = 46,
        NSEC = 47, DNSKEY = 48, NSEC3 = 50, NSEC3PARAM = 51, TLSA = 52, CDS = 59,
        CDNSKEY = 60, SVCB = 64, HTTPS = 65, ANY = 255, URI = 256, CAA = 257
    }

    public sealed class Record
    {
        public string Name { get; set; }
        public string Type { get; set; }
        public string Class { get; set; }
        public long Ttl { get; set; }
        public DateTime ExpiresAt { get; set; }
        public string Data { get; set; }
        public ushort? Preference { get; set; }
        public string Exchange { get; set; }
        public string Text { get; set; }
        public string TxtKind { get; set; }
        public string TxtLabel { get; set; }
        public bool Different { get; set; }
        public SoaData Soa { get; set; }
        internal ushort Code;
        internal uint? Minimum;
        internal string Target;
        internal byte[] WireData;
        internal string Key { get { return Name + "\t" + Class + "\t" + Type + "\t" + Data; } }
    }

    // The fields of an SOA record, read from the record itself for display.
    public sealed class SoaData
    {
        public string PrimaryNameServer { get; set; }
        public string Mailbox { get; set; }
        public string Contact { get; set; }
        public uint Serial { get; set; }
        public uint Refresh { get; set; }
        public uint Retry { get; set; }
        public uint Expire { get; set; }
        public uint Minimum { get; set; }
    }

    public sealed class Response
    {
        public string Resolver { get; set; }
        public string Server { get; set; }
        public string Transport { get; set; }
        public string Status { get; set; }
        public string Flags { get; set; }
        public bool AuthenticatedData { get; set; }
        public double? LatencyMs { get; set; }
        public DateTime ReceivedAt { get; set; }
        public DateTime? ExpiresAt { get; set; }
        public long? Ttl { get; set; }
        public string Error { get; set; }
        public Record[] Answer { get; set; } = new Record[0];
        public Record[] Authority { get; set; } = new Record[0];
        public Record[] Additional { get; set; } = new Record[0];
        public TraceStep[] Trace { get; set; } = new TraceStep[0];
        public SpfReference[] SpfReferences { get; set; } = new SpfReference[0];
        public bool SpfReferencesTruncated { get; set; }
        public string[] Checks { get; set; } = new string[0];
        public string WireBase64 { get; set; }
        internal int Rcode;
        internal bool Authoritative;
        internal DateTime? CacheExpiresAt;
        internal Response Copy() => (Response)MemberwiseClone();
    }

    internal sealed class RecursiveDnsCache
    {
        private const int Capacity = 256;
        private readonly Dictionary<(string Name, ushort Type, bool Dnssec, string Cut), Response> entries =
            new Dictionary<(string, ushort, bool, string), Response>();

        internal Response Read(string name, ushort type, bool dnssec, string cut = null)
        {
            var key = (name, type, dnssec, cut);
            lock (entries)
            {
                if (!entries.TryGetValue(key, out var entry)) return null;
                if (entry.CacheExpiresAt > DateTime.UtcNow) return entry.Copy();
                entries.Remove(key);
                return null;
            }
        }

        internal void Write(string name, ushort type, bool dnssec, Response reply, string cut = null)
        {
            if (reply == null || !reply.Authoritative || reply.Rcode != 0 && reply.Rcode != 3 || !reply.ExpiresAt.HasValue) return;
            DateTime now = DateTime.UtcNow;
            DateTime expires = reply.Answer.Concat(reply.Authority).Select(record => record.ExpiresAt)
                .Append(reply.ExpiresAt.Value).Append(reply.CacheExpiresAt ?? DateTime.MaxValue).Min();
            bool deferredAlias = cut != null && reply.Rcode == 0 && reply.Answer.Any(record => record.Code == 5) &&
                !reply.Authority.Any(record => record.Code == 6);
            if (!deferredAlias && (reply.Rcode == 3 || !reply.Answer.Any(record => type == 255 || record.Code == type)))
            {
                string target = reply.Answer.LastOrDefault(record => record.Code == 5)?.Target ?? name;
                var soa = reply.Authority.Where(record => record.Code == 6 && record.Minimum.HasValue && Client.Walker.Within(target, record.Name))
                    .OrderByDescending(record => record.Name.Length).FirstOrDefault();
                if (soa == null) return;
                DateTime negativeExpiry = reply.ReceivedAt.AddSeconds(Math.Min(soa.Ttl, soa.Minimum.Value));
                if (negativeExpiry < expires) expires = negativeExpiry;
            }
            if (expires <= now) return;
            var key = (name, type, dnssec, cut);
            var snapshot = reply.Copy();
            snapshot.CacheExpiresAt = expires;
            snapshot.Additional = Array.Empty<Record>();
            lock (entries)
            {
                if (entries.Count >= Capacity && !entries.ContainsKey(key))
                {
                    foreach (var expired in entries.Where(item => item.Value.CacheExpiresAt <= now).Select(item => item.Key).ToArray())
                        entries.Remove(expired);
                    if (entries.Count >= Capacity) entries.Remove(entries.Keys.First());
                }
                entries[key] = snapshot;
            }
        }
    }

    public sealed class SpfReference
    {
        public string Parent { get; set; }
        public string Term { get; set; }
        public string Target { get; set; }
        public int Depth { get; set; }
        public string Status { get; set; }
        public long? Ttl { get; set; }
        public DateTime? ExpiresAt { get; set; }
        public string Error { get; set; }
        public string[] Policies { get; set; } = new string[0];
        internal string Key { get { return Parent + "\t" + Term + "\t" + Status + "\t" +
            string.Join("\n", Policies.OrderBy(p => p, StringComparer.Ordinal)); } }
    }

    public sealed class TraceStep
    {
        public string Name { get; set; }
        public string Type { get; set; }
        public string Server { get; set; }
        public string Transport { get; set; }
        public string Status { get; set; }
        public string Detail { get; set; }
    }

    public static class Client
    {
        private const string MediaType = "application/dns-message";
        private static readonly HttpClient Http = new HttpClient(new HttpClientHandler {
            AllowAutoRedirect = false, UseCookies = false
        }) { Timeout = Timeout.InfiniteTimeSpan };

        public static string TypeName(ushort code)
        {
            return Enum.GetName(typeof(RecordType), code) ?? "TYPE" + code;
        }

        public static ushort TypeCode(string value)
        {
            ushort code;
            string number = value.StartsWith("TYPE", StringComparison.OrdinalIgnoreCase) ? value.Substring(4) : value;
            if (ushort.TryParse(number, NumberStyles.None, CultureInfo.InvariantCulture, out code) ||
                value.All(c => c >= '0' && c <= '9' || c >= 'A' && c <= 'Z') &&
                Enum.TryParse<RecordType>(value, false, out var named) && (code = (ushort)named) != 0)
            {
                if (code != 0 && code != 41 && (code < 249 || code >= 255)) return code;
            }
            throw new ArgumentException("Unsupported DNS record type: " + value);
        }

        public static string Normalize(string name, bool literalQuery = false)
        {
            if (name == ".") return name;
            if (literalQuery) return StrictNetworkInput.Hostname(name, "-Name").ToLowerInvariant() + ".";
            if (name.EndsWith(".", StringComparison.Ordinal)) name = name.Substring(0, name.Length - 1);
            var idn = new IdnMapping();
            var labels = name.Split('.');
            for (int i = 0; i < labels.Length; i++)
            {
                string label = labels[i];
                if (label.Any(c => c > 127)) label = idn.GetAscii(label);
                if (label.Length == 0 || label.Length > 63 ||
                    (label != "*" && label.Any(c => !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' ||
                        c >= '0' && c <= '9' || c == '-' || c == '_'))))
                    throw new ArgumentException("Invalid DNS label: " + labels[i]);
                labels[i] = label.ToLowerInvariant();
            }
            name = string.Join(".", labels) + ".";
            if (name.Length > 254) throw new ArgumentException("DNS names are limited to 255 wire bytes.");
            return name;
        }

        public static string ReverseName(string value)
        {
            var ip = StrictNetworkInput.Parse(value, "-Name", allowScope: false);
            byte[] bytes = ip.GetAddressBytes();
            if (ip.AddressFamily == AddressFamily.InterNetwork)
                return string.Join(".", bytes.Reverse()) + ".in-addr.arpa.";
            string hex = BitConverter.ToString(bytes).Replace("-", "").ToLowerInvariant();
            return string.Join(".", hex.Reverse()) + ".ip6.arpa.";
        }

        public static string DkimKeyIssue(string value, string algorithm)
        {
            byte[] bytes;
            try { bytes = Convert.FromBase64String(value); }
            catch (FormatException) { return "The DKIM p= value is not valid base64."; }
            if (algorithm.Equals("ed25519", StringComparison.OrdinalIgnoreCase))
                return bytes.Length == 32 ? null : "An Ed25519 public key must contain 32 bytes.";
            if (!algorithm.Equals("rsa", StringComparison.OrdinalIgnoreCase))
                return "Unrecognized DKIM key algorithm '" + algorithm + "'.";
            using (var rsa = RSA.Create())
            {
                try
                {
                    int read;
                    try { rsa.ImportSubjectPublicKeyInfo(bytes, out read); }
                    catch (CryptographicException) { rsa.ImportRSAPublicKey(bytes, out read); }
                    if (read != bytes.Length) return "The DKIM RSA public key contains trailing data.";
                    if (rsa.KeySize < 1024) return "The DKIM RSA public key is smaller than 1024 bits.";
                    return null;
                }
                catch (CryptographicException) { return "The DKIM p= value does not encode an RSA public key."; }
            }
        }

        internal static void Write16(Stream stream, int value)
        {
            stream.WriteByte((byte)(value >> 8));
            stream.WriteByte((byte)value);
        }

        internal static void Write32(Stream stream, uint value)
        {
            Write16(stream, (int)(value >> 16));
            Write16(stream, (int)(value & 65535));
        }

        // The end of the label that begins at start: the next dot that is not escaped with a backslash.
        internal static int LabelEnd(string name, int start)
        {
            for (int i = start; i < name.Length; i++)
            {
                if (name[i] == '\\') i++;
                else if (name[i] == '.') return i;
            }
            return name.Length;
        }

        // The address an SOA mailbox name stands for: the first label is the local part and the rest is the domain,
        // so first\.last.example.com. is first.last@example.com. A root name means no mailbox.
        internal static string MailboxAddress(string name)
        {
            if (name == ".") return null;
            int end = LabelEnd(name, 0);
            string local = Encoding.UTF8.GetString(DnsZone.ReadText(name.Substring(0, end)));
            string domain = end + 1 < name.Length ? name.Substring(end + 1).TrimEnd('.') : "";
            return domain.Length == 0 ? local : local + "@" + domain;
        }

        internal static void WriteName(Stream stream, string name, Dictionary<string, int> offsets = null)
        {
            for (int start = 0; start < name.Length - 1;)
            {
                if (offsets != null)
                {
                    string suffix = name.Substring(start);
                    if (offsets.TryGetValue(suffix, out int offset))
                    {
                        Write16(stream, 0xc000 | offset);
                        return;
                    }
                    if (stream.Position <= 0x3fff) offsets.Add(suffix, (int)stream.Position);
                }
                int end = LabelEnd(name, start);
                byte[] bytes = DnsZone.ReadText(name.Substring(start, end - start));
                stream.WriteByte((byte)bytes.Length);
                stream.Write(bytes, 0, bytes.Length);
                start = end + 1;
            }
            stream.WriteByte(0);
        }

        private static byte[] Question(string name, ushort type, ushort id, bool rd, bool dnssec, bool edns)
        {
            using (var stream = new MemoryStream())
            {
                Write16(stream, id);
                Write16(stream, rd ? 0x100 : 0);
                Write16(stream, 1);
                Write16(stream, 0);
                Write16(stream, 0);
                Write16(stream, edns ? 1 : 0);
                WriteName(stream, name);
                Write16(stream, type);
                Write16(stream, 1);
                if (edns)
                {
                    stream.WriteByte(0);
                    Write16(stream, 41);
                    Write16(stream, 1232);
                    Write16(stream, 0);
                    Write16(stream, dnssec ? 0x8000 : 0);
                    Write16(stream, 0);
                }
                return stream.ToArray();
            }
        }

        internal sealed class Reader
        {
            internal readonly byte[] Bytes;
            internal int Position;
            internal int End;

            internal Reader(byte[] bytes) { Bytes = bytes; End = bytes.Length; }

            internal void Require(int count)
            {
                if (count < 0 || count > End - Position) throw new InvalidDataException("Short DNS message field.");
            }

            internal byte Byte() { Require(1); return Bytes[Position++]; }
            internal ushort U16() { return (ushort)((Byte() << 8) | Byte()); }
            internal uint U32() { return ((uint)U16() << 16) | U16(); }
            internal byte[] Take(int count)
            {
                Require(count);
                var result = new byte[count];
                Buffer.BlockCopy(Bytes, Position, result, 0, count);
                Position += count;
                return result;
            }

            internal string Hex(int count) { return BitConverter.ToString(Take(count)).Replace("-", ""); }
            internal string Rest64() { return Convert.ToBase64String(Take(End - Position)); }
            internal string CharString() { return Escape(Take(Byte()), false); }

            internal string Name()
            {
                int cursor = Position, limit = End, length = 1, hops = 0;
                bool jumped = false;
                var name = new StringBuilder();
                while (cursor < limit)
                {
                    int size = Bytes[cursor++];
                    if (size == 0)
                    {
                        if (!jumped) Position = cursor;
                        return name.Length == 0 ? "." : name.ToString();
                    }
                    if ((size & 0xc0) == 0xc0 && cursor < limit)
                    {
                        int target = ((size & 0x3f) << 8) | Bytes[cursor];
                        if (target < 12 || target >= cursor - 1 || ++hops > 128) break;
                        if (!jumped) Position = cursor + 1;
                        jumped = true;
                        limit = cursor - 1;
                        cursor = target;
                        continue;
                    }
                    length += size + 1;
                    if (size > 63 || size > limit - cursor || length > 255) break;
                    name.Append(Escape(new ArraySegment<byte>(Bytes, cursor, size), true)).Append('.');
                    cursor += size;
                }
                throw new InvalidDataException("Invalid compressed DNS name.");
            }
        }

        private static string Escape(IEnumerable<byte> bytes, bool label)
        {
            var result = new StringBuilder();
            foreach (byte code in bytes)
            {
                char ch = (char)code;
                if (label && ch >= 'A' && ch <= 'Z') ch = char.ToLowerInvariant(ch);
                if (ch < 32 || ch >= 127 || label && ch == ' ')
                    result.Append('\\').Append(code.ToString("D3", CultureInfo.InvariantCulture));
                else
                {
                    // A dot inside a label stays \. so it cannot be read as a label separator, as in an SOA mailbox
                    // such as first\.last.example.com.
                    if (ch == '\\' || ch == '"' || label && ".;()@".Contains(ch)) result.Append('\\');
                    result.Append(ch);
                }
            }
            return result.ToString();
        }

        private static string Quote(string value) { return "\"" + value + "\""; }

        private static string ReadData(Reader reader, Record record, int length)
        {
            string prefix;
            switch (record.Code)
            {
                case 1:
                case 28:
                    return new IPAddress(reader.Take(record.Code == 1 ? 4 : 16)).ToString();
                case 2: case 5: case 12: case 39:
                    return record.Target = reader.Name();
                case 6:
                    string primary = reader.Name(), mailbox = reader.Name();
                    uint serial = reader.U32(), refresh = reader.U32(), retry = reader.U32(), expire = reader.U32();
                    uint minimum = reader.U32();
                    record.Minimum = minimum;
                    record.Soa = new SoaData { PrimaryNameServer = primary, Mailbox = mailbox, Contact = MailboxAddress(mailbox),
                        Serial = serial, Refresh = refresh, Retry = retry, Expire = expire, Minimum = minimum };
                    return $"{primary} {mailbox} {serial} {refresh} {retry} {expire} {minimum}";
                case 15:
                    record.Preference = reader.U16();
                    record.Exchange = reader.Name();
                    return $"{record.Preference} {record.Exchange}";
                case 16: case 99:
                    var chunks = new List<string>();
                    while (reader.Position < reader.End) chunks.Add(reader.CharString());
                    record.Text = string.Concat(chunks);
                    return string.Join(" ", chunks.Select(Quote));
                case 33:
                    return $"{reader.U16()} {reader.U16()} {reader.U16()} {reader.Name()}";
                case 35:
                    return $"{reader.U16()} {reader.U16()} {Quote(reader.CharString())} {Quote(reader.CharString())} {Quote(reader.CharString())} {reader.Name()}";
                case 43: case 59:
                    prefix = $"{reader.U16()} {reader.Byte()} {reader.Byte()}";
                    return prefix + " " + reader.Hex(reader.End - reader.Position);
                case 44:
                    prefix = $"{reader.Byte()} {reader.Byte()}";
                    return prefix + " " + reader.Hex(reader.End - reader.Position);
                case 46:
                    prefix = $"{TypeName(reader.U16())} {reader.Byte()} {reader.Byte()} {reader.U32()}";
                    const string format = "yyyyMMddHHmmss";
                    var expires = DateTimeOffset.FromUnixTimeSeconds(reader.U32()).ToString(format, CultureInfo.InvariantCulture);
                    var inception = DateTimeOffset.FromUnixTimeSeconds(reader.U32()).ToString(format, CultureInfo.InvariantCulture);
                    return $"{prefix} {expires} {inception} {reader.U16()} {reader.Name()} {reader.Rest64()}";
                case 47:
                    return reader.Name() + " " + ReadTypeBitmap(reader);
                case 48: case 60:
                    return $"{reader.U16()} {reader.Byte()} {reader.Byte()} {reader.Rest64()}";
                case 52:
                    prefix = $"{reader.Byte()} {reader.Byte()} {reader.Byte()}";
                    return prefix + " " + reader.Hex(reader.End - reader.Position);
                case 64: case 65:
                    var parameters = new List<string> { reader.U16().ToString(), reader.Name() };
                    int last = -1;
                    while (reader.Position < reader.End)
                    {
                        int key = reader.U16(), size = reader.U16();
                        if (key <= last) throw new InvalidDataException("Invalid SVCB parameter order.");
                        last = key;
                        parameters.Add(ReadSvcParameter(reader, key, size));
                    }
                    return string.Join(" ", parameters);
                case 256:
                    return $"{reader.U16()} {reader.U16()} {Quote(Escape(reader.Take(reader.End - reader.Position), false))}";
                case 257:
                    return $"{reader.Byte()} {reader.CharString()} {Quote(Escape(reader.Take(reader.End - reader.Position), false))}";
                default:
                    return length == 0 ? "\\# 0" : $"\\# {length} {reader.Hex(length)}";
            }
        }

        private static string ReadTypeBitmap(Reader reader)
        {
            var types = new List<string>();
            int last = -1;
            while (reader.Position < reader.End)
            {
                int window = reader.Byte(), length = reader.Byte();
                if (window <= last || length < 1 || length > 32) throw new InvalidDataException("Invalid DNS type bitmap.");
                last = window;
                byte[] bitmap = reader.Take(length);
                for (int bit = 0; bit < bitmap.Length * 8; bit++)
                    if ((bitmap[bit / 8] & (0x80 >> (bit % 8))) != 0) types.Add(TypeName((ushort)(window * 256 + bit)));
            }
            return string.Join(" ", types);
        }

        private static string ReadSvcParameter(Reader reader, int key, int size)
        {
            byte[] bytes = reader.Take(size);
            var value = new Reader(bytes);
            switch (key)
            {
                case 0:
                    var keys = new List<string>();
                    while (value.Position < size) keys.Add(SvcName(value.U16()));
                    return "mandatory=" + string.Join(",", keys);
                case 1:
                    var protocols = new List<string>();
                    while (value.Position < size) protocols.Add(value.CharString().Replace(",", "\\044"));
                    return "alpn=" + Quote(string.Join(",", protocols));
                case 2: if (size == 0) return "no-default-alpn"; break;
                case 3: if (size == 2) return "port=" + value.U16(); break;
                case 4: case 6:
                    var ips = new List<string>();
                    while (value.Position < size) ips.Add(new IPAddress(value.Take(key == 4 ? 4 : 16)).ToString());
                    return SvcName(key) + "=" + string.Join(",", ips);
                case 5: return "ech=" + value.Rest64();
                case 7: return "dohpath=" + Quote(Escape(bytes, false));
            }
            return SvcName(key) + "=" + Quote(string.Concat(bytes.Select(b => "\\" + b.ToString("D3", CultureInfo.InvariantCulture))));
        }

        private static string SvcName(int key)
        {
            string[] names = { "mandatory", "alpn", "no-default-alpn", "port", "ipv4hint", "ech", "ipv6hint", "dohpath" };
            return key < names.Length ? names[key] : "key" + key;
        }

        private static byte[] ReadWireData(Reader reader, ushort type)
        {
            int prefix, names;
            switch (type)
            {
                case 2: case 3: case 4: case 5: case 7: case 8: case 9: case 12: case 23: case 39:
                    prefix = 0; names = 1; break;
                case 6: case 14: case 17:
                    prefix = 0; names = 2; break;
                case 15: case 18: case 21: case 36:
                    prefix = 2; names = 1; break;
                case 26:
                    prefix = 2; names = 2; break;
                case 24:
                    prefix = 18; names = 1; break;
                case 30:
                    prefix = 0; names = 1; break;
                case 33:
                    prefix = 6; names = 1; break;
                case 35:
                    int start = reader.Position;
                    reader.Require(4);
                    reader.Position += 4;
                    for (int i = 0; i < 3; i++)
                    {
                        int size = reader.Byte();
                        reader.Require(size);
                        reader.Position += size;
                    }
                    prefix = reader.Position - start;
                    reader.Position = start;
                    names = 1;
                    break;
                default:
                    return reader.Take(reader.End - reader.Position);
            }
            using (var output = new MemoryStream())
            {
                output.Write(reader.Take(prefix), 0, prefix);
                for (int i = 0; i < names; i++) WriteName(output, reader.Name());
                byte[] tail = reader.Take(reader.End - reader.Position);
                output.Write(tail, 0, tail.Length);
                return output.ToArray();
            }
        }

        private static Record[] ReadRecords(Reader reader, int count, DateTime receivedAt, long age, bool additional,
            ref int extended, bool wire, bool multicast = false)
        {
            var records = new List<Record>();
            for (int i = 0; i < count; i++)
            {
                string name = reader.Name();
                ushort type = reader.U16(), @class = reader.U16();
                uint ttl = reader.U32();
                int length = reader.U16();
                reader.Require(length);
                if (type == 41)
                {
                    if (!additional || name != "." || extended >= 0) throw new InvalidDataException("Invalid EDNS record.");
                    extended = (int)(ttl >> 24);
                    reader.Position += length;
                    continue;
                }
                int end = reader.End;
                reader.End = reader.Position + length;
                if (multicast) @class &= 0x7fff;
                var record = new Record { Name = name, Code = type, Type = TypeName(type),
                    Class = @class == 1 ? "IN" : "CLASS" + @class, Ttl = Math.Max(0, (ttl & 0x80000000u) == 0 ? ttl - age : 0) };
                record.ExpiresAt = receivedAt.AddSeconds(record.Ttl);
                int start = reader.Position;
                record.Data = @class == 1 ? ReadData(reader, record, length) : $"\\# {length} {reader.Hex(length)}";
                if (reader.Position != reader.End) throw new InvalidDataException("Invalid DNS record data length.");
                if (wire && @class == 1)
                {
                    reader.Position = start;
                    record.WireData = ReadWireData(reader, type);
                }
                reader.End = end;
                records.Add(record);
            }
            return records.ToArray();
        }

        public static string[] DecodeDiscoveryDns(byte[] bytes)
        {
            var reader = new Reader(bytes);
            reader.U16();
            ushort flags = reader.U16();
            if ((flags & 0x7800) != 0) throw new InvalidDataException("Invalid discovery DNS opcode.");
            int questions = reader.U16(), answers = reader.U16(), authority = reader.U16(), additional = reader.U16();
            if (questions > 256 || answers + authority + additional > 256 ||
                questions * 5 + (answers + authority + additional) * 11 > bytes.Length - reader.Position)
                throw new InvalidDataException("Invalid discovery DNS record counts.");
            var lines = new List<string>();
            for (int i = 0; i < questions; i++)
            {
                string name = reader.Name(), type = TypeName(reader.U16());
                reader.U16();
                lines.Add("Question " + type + " " + name);
            }
            int extended = -1;
            DateTime now = DateTime.UtcNow;
            var records = ReadRecords(reader, answers, now, 0, false, ref extended, wire: false, multicast: true)
                .Concat(ReadRecords(reader, authority, now, 0, false, ref extended, wire: false, multicast: true))
                .Concat(ReadRecords(reader, additional, now, 0, true, ref extended, wire: false, multicast: true));
            if (reader.Position != bytes.Length) throw new InvalidDataException("Trailing bytes in discovery DNS packet.");
            lines.AddRange(records.Select(r => r.Name + " " + r.Type + " " + r.Data + " (TTL " + r.Ttl + "s)"));
            return lines.ToArray();
        }

        public static byte[] BuildDiscoveryDnsQuery(string name)
        {
            // An ephemeral source port requests a unicast reply under RFC 6762.
            ushort id = (ushort)RandomNumberGenerator.GetInt32(1, 65536);
            return Question(Normalize(name), 12, id, false, false, false);
        }

        private static string DecodeNetBiosName(string name)
        {
            if (name.Length < 33 || name[32] != '.') return name;
            var decoded = new byte[16];
            for (int i = 0; i < decoded.Length; i++)
            {
                int high = name[i * 2] - 'a', low = name[i * 2 + 1] - 'a';
                if (high < 0 || high > 15 || low < 0 || low > 15) return name;
                decoded[i] = (byte)((high << 4) | low);
            }
            return Escape(new ArraySegment<byte>(decoded, 0, 15), false).TrimEnd() +
                "<" + decoded[15].ToString("X2") + ">" + name.Substring(32).TrimEnd('.');
        }

        public static string[] DecodeDiscoveryNbns(byte[] bytes)
        {
            var reader = new Reader(bytes);
            reader.U16();
            reader.U16();
            int questions = reader.U16(), records = reader.U16() + reader.U16() + reader.U16();
            if (questions > 64 || records > 64 || questions * 5 + records * 11 > bytes.Length - reader.Position)
                throw new InvalidDataException("Invalid NetBIOS record counts.");
            var lines = new List<string>();
            for (int i = 0; i < questions; i++)
            {
                string name = DecodeNetBiosName(reader.Name());
                ushort type = reader.U16(), recordClass = reader.U16();
                if (recordClass == 1 && (type == 32 || type == 33)) lines.Add("Question " + name);
            }
            for (int i = 0; i < records; i++)
            {
                string name = DecodeNetBiosName(reader.Name());
                ushort type = reader.U16(), recordClass = reader.U16();
                uint ttl = reader.U32();
                int length = reader.U16();
                byte[] data = reader.Take(length);
                if (recordClass == 1 && type == 32 && length >= 6 && length % 6 == 0)
                {
                    for (int offset = 0; offset < length; offset += 6)
                        lines.Add(name + " " + new IPAddress(new ArraySegment<byte>(data, offset + 2, 4).ToArray()) + " (TTL " + ttl + "s)");
                }
            }
            if (reader.Position != bytes.Length) throw new InvalidDataException("Trailing bytes in NetBIOS packet.");
            return lines.ToArray();
        }

        internal static Reader CheckQuestion(byte[] bytes, string name, ushort type, ushort id, out ushort flags)
        {
            var reader = new Reader(bytes);
            if (reader.U16() != id) throw new InvalidDataException("DNS transaction ID did not match.");
            flags = reader.U16();
            if ((flags & 0xf800) != 0x8000 || reader.U16() != 1)
                throw new InvalidDataException("Invalid DNS response header.");
            reader.Position = 12;
            if (reader.Name() != name || reader.U16() != type || reader.U16() != 1)
                throw new InvalidDataException("DNS response question did not match.");
            return reader;
        }

        public static Response Decode(byte[] bytes, string name, ushort type, ushort id, long age)
        {
            return Decode(bytes, name, type, id, age, false);
        }

        private static Response Decode(byte[] bytes, string name, ushort type, ushort id, long age, bool wire)
        {
            Reader reader = CheckQuestion(bytes, name, type, id, out var flags);
            if ((flags & 0x200) != 0) throw new InvalidDataException("DNS reply was truncated.");
            ushort answers = (ushort)((bytes[6] << 8) | bytes[7]);
            ushort authority = (ushort)((bytes[8] << 8) | bytes[9]);
            ushort additional = (ushort)((bytes[10] << 8) | bytes[11]);
            if (answers + authority + additional > (bytes.Length - reader.Position) / 11)
                throw new InvalidDataException("Invalid DNS record counts.");
            int extended = -1;
            var result = new Response { ReceivedAt = DateTime.UtcNow, Authoritative = (flags & 0x400) != 0,
                AuthenticatedData = (flags & 0x20) != 0, Flags = string.Join(" ", new[] {
                    "qr", (flags & 0x400) != 0 ? "aa" : null, (flags & 0x100) != 0 ? "rd" : null,
                    (flags & 0x80) != 0 ? "ra" : null, (flags & 0x20) != 0 ? "ad" : null,
                    (flags & 0x10) != 0 ? "cd" : null }.Where(f => f != null)) };
            result.Answer = ReadRecords(reader, answers, result.ReceivedAt, age, false, ref extended, wire);
            result.Authority = ReadRecords(reader, authority, result.ReceivedAt, age, false, ref extended, wire);
            result.Additional = ReadRecords(reader, additional, result.ReceivedAt, age, true, ref extended, wire);
            if (reader.Position != bytes.Length) throw new InvalidDataException("Trailing bytes in DNS response.");
            result.Rcode = (flags & 15) | (Math.Max(0, extended) << 4);
            if (!wire) result.WireBase64 = Convert.ToBase64String(bytes);
            SetLifetime(result, type, age);
            return result;
        }

        private static void SetLifetime(Response result, ushort type, long age)
        {
            bool requested = result.Answer.Any(r => r.Class == "IN" && (r.Code == type || type == 255 && r.Code != 46));
            bool referral = result.Rcode == 0 && !requested && !result.Authoritative &&
                result.Authority.Any(r => r.Code == 2) && !result.Authority.Any(r => r.Code == 6);
            string[] codes = { "NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED", "YXDOMAIN", "YXRRSET", "NXRRSET", "NOTAUTH", "NOTZONE" };
            result.Status = result.Rcode == 0 && !requested ? (referral ? "REFERRAL" : "NODATA") :
                result.Rcode < codes.Length ? codes[result.Rcode] : result.Rcode == 16 ? "BADVERS" : "RCODE" + result.Rcode;
            if (result.Rcode != 0 && result.Rcode != 3) return;
            var ttls = result.Answer.Select(r => r.Ttl).ToList();
            if (result.Rcode == 3 || !requested)
                ttls.AddRange(result.Authority.Where(r => r.Minimum.HasValue)
                    .Select(r => Math.Min(r.Ttl, Math.Max(0, r.Minimum.Value - age))));
            if (referral) ttls.AddRange(result.Authority.Where(r => r.Code == 2).Select(r => r.Ttl));
            if (ttls.Count > 0)
            {
                result.Ttl = ttls.Min();
                result.ExpiresAt = result.ReceivedAt.AddSeconds(result.Ttl.Value);
            }
        }

        public static string Compare(Response[] results)
        {
            var replies = results.Where(r => r.Error == null).ToArray();
            if (replies.Length < 2) return replies.Length == 0 ? "Unavailable" : "Single response";
            var sets = replies.Select(r => new HashSet<string>(r.Answer.Select(a => a.Key), StringComparer.Ordinal)).ToArray();
            var common = new HashSet<string>(sets[0], StringComparer.Ordinal);
            foreach (var set in sets.Skip(1)) common.IntersectWith(set);
            foreach (var reply in replies)
                foreach (var record in reply.Answer) record.Different = !common.Contains(record.Key);
            var referenceSet = new HashSet<string>(replies[0].SpfReferences.Select(r => r.Key), StringComparer.Ordinal);
            return sets.Any(s => !sets[0].SetEquals(s)) || replies.Any(r => r.Status != replies[0].Status ||
                r.SpfReferencesTruncated != replies[0].SpfReferencesTruncated ||
                !referenceSet.SetEquals(r.SpfReferences.Select(s => s.Key))) ? "Different" : "Match";
        }

        internal static async Task ReadExactly(Stream stream, byte[] bytes, CancellationToken token)
        {
            int read = 0;
            while (read < bytes.Length)
            {
                int count = await stream.ReadAsync(bytes, read, bytes.Length - read, token).ConfigureAwait(false);
                if (count == 0) throw new EndOfStreamException("Incomplete DNS response.");
                read += count;
            }
        }

        internal static async Task<byte[]> Tcp(IPEndPoint endpoint, byte[] question, CancellationToken token)
        {
            using (var client = new TcpClient(endpoint.AddressFamily))
            using (token.Register(client.Dispose))
            {
                await client.ConnectAsync(endpoint.Address, endpoint.Port).ConfigureAwait(false);
                using (var stream = client.GetStream())
                {
                    var frame = new byte[question.Length + 2];
                    frame[0] = (byte)(question.Length >> 8);
                    frame[1] = (byte)question.Length;
                    Buffer.BlockCopy(question, 0, frame, 2, question.Length);
                    await stream.WriteAsync(frame, 0, frame.Length, token).ConfigureAwait(false);
                    var prefix = new byte[2];
                    await ReadExactly(stream, prefix, token).ConfigureAwait(false);
                    var message = new byte[(prefix[0] << 8) | prefix[1]];
                    await ReadExactly(stream, message, token).ConfigureAwait(false);
                    return message;
                }
            }
        }

        internal static async Task<byte[]> Udp(IPEndPoint endpoint, byte[] question, string name, ushort type, ushort id, CancellationToken token)
        {
            using (var client = new UdpClient(endpoint.AddressFamily))
            using (token.Register(client.Dispose))
            {
                client.Connect(endpoint);
                await client.SendAsync(question, question.Length).ConfigureAwait(false);
                while (true)
                {
                    token.ThrowIfCancellationRequested();
                    var reply = await client.ReceiveAsync().ConfigureAwait(false);
                    try { CheckQuestion(reply.Buffer, name, type, id, out _); }
                    catch (InvalidDataException) { continue; }
                    return reply.Buffer;
                }
            }
        }

        internal static async Task<(byte[] Bytes, bool Tcp)> Exchange(IPEndPoint endpoint, byte[] question, string name, ushort type,
            ushort id, CancellationToken token)
        {
            using (var race = CancellationTokenSource.CreateLinkedTokenSource(token))
            {
                var tryToken = race.Token;
                async Task<byte[]> ReadAttempt(bool tcp)
                {
                    try
                    {
                        tryToken.ThrowIfCancellationRequested();
                        byte[] bytes = tcp ? await Tcp(endpoint, question, tryToken).ConfigureAwait(false) :
                            await Udp(endpoint, question, name, type, id, tryToken).ConfigureAwait(false);
                        if (tcp) CheckQuestion(bytes, name, type, id, out _);
                        return (bytes[2] & 2) == 0 ? bytes : null;
                    }
                    catch (Exception error) when (IsQueryError(error)) { return null; }
                }
                try
                {
                    var udp = ReadAttempt(false);
                    if (await Task.WhenAny(udp, Task.Delay(750, tryToken)).ConfigureAwait(false) == udp)
                    {
                        byte[] early = await udp.ConfigureAwait(false);
                        if (early != null) return (early, false);
                    }
                    var tcp = ReadAttempt(true);
                    var first = await Task.WhenAny(udp, tcp).ConfigureAwait(false);
                    byte[] reply = await first.ConfigureAwait(false);
                    if (UsefulReply(reply)) return (reply, first == tcp);
                    var other = first == udp ? tcp : udp;
                    byte[] alternate = await other.ConfigureAwait(false);
                    if (UsefulReply(alternate)) return (alternate, other == tcp);
                    if (reply != null) return (reply, first == tcp);
                    if (alternate != null) return (alternate, other == tcp);
                    token.ThrowIfCancellationRequested();
                    throw new IOException("No usable DNS response over UDP or TCP.");
                }
                finally { race.Cancel(); }
            }
        }

        private static bool UsefulReply(byte[] reply)
        {
            if (reply == null) return false;
            int code = reply[3] & 15;
            return code == 0 || code == 3;
        }

        internal static async Task<Response> Plain(IPEndPoint endpoint, string name, ushort type, bool tcp, bool rd, bool dnssec, CancellationToken token, bool wire = false)
        {
            var timer = Stopwatch.StartNew();
            bool edns = true;
            while (true)
            {
                ushort id = (ushort)RandomNumberGenerator.GetInt32(65536);
                byte[] question = Question(name, type, id, rd, dnssec, edns);
                byte[] bytes;
                bool usedTcp = tcp;
                if (wire && !tcp)
                    (bytes, usedTcp) = await Exchange(endpoint, question, name, type, id, token).ConfigureAwait(false);
                else
                    bytes = tcp ? await Tcp(endpoint, question, token).ConfigureAwait(false) :
                        await Udp(endpoint, question, name, type, id, token).ConfigureAwait(false);
                if (!usedTcp && (bytes[2] & 2) != 0)
                {
                    bytes = await Tcp(endpoint, question, token).ConfigureAwait(false);
                    usedTcp = true;
                }
                var reply = Decode(bytes, name, type, id, 0, wire);
                if (edns && !dnssec && (reply.Rcode == 1 || reply.Rcode == 4 || reply.Rcode == 16))
                {
                    edns = false;
                    continue;
                }
                reply.Server = endpoint.ToString();
                reply.Transport = usedTcp ? "TCP" : "UDP";
                reply.LatencyMs = Math.Round(timer.Elapsed.TotalMilliseconds, 1);
                return reply;
            }
        }

        private static async Task<Response> Doh(HttpClient http, Uri uri, string name, ushort type, bool dnssec, CancellationToken token)
        {
            var timer = Stopwatch.StartNew();
            using (var request = new HttpRequestMessage(HttpMethod.Post, uri))
            {
                request.Version = HttpVersion.Version20;
                request.Content = new ByteArrayContent(Question(name, type, 0, true, dnssec, true));
                request.Content.Headers.ContentType = new MediaTypeHeaderValue(MediaType);
                request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(MediaType));
                using (var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false))
                {
                    response.EnsureSuccessStatusCode();
                    if (!string.Equals(response.Content.Headers.ContentType?.MediaType, MediaType, StringComparison.OrdinalIgnoreCase))
                        throw new InvalidDataException("Expected an application/dns-message response.");
                    const int max = 65535;
                    if (response.Content.Headers.ContentLength > max) throw new InvalidDataException("DNS response exceeds 65535 bytes.");
                    using (var input = await response.Content.ReadAsStreamAsync().ConfigureAwait(false))
                    using (var buffer = new MemoryStream())
                    {
                        byte[] chunk = new byte[4096];
                        int length;
                        while ((length = await input.ReadAsync(chunk, 0, chunk.Length, token).ConfigureAwait(false)) != 0)
                        {
                            if (buffer.Length + length > max) throw new InvalidDataException("DNS response exceeds 65535 bytes.");
                            buffer.Write(chunk, 0, length);
                        }
                        var result = Decode(buffer.ToArray(), name, type, 0, (long)(response.Headers.Age?.TotalSeconds ?? 0));
                        result.Server = uri.AbsoluteUri;
                        result.Transport = "DoH";
                        result.LatencyMs = Math.Round(timer.Elapsed.TotalMilliseconds, 1);
                        return result;
                    }
                }
            }
        }

        private static Response Failure(string resolver, string server, string transport, string message, bool timedOut)
        {
            return new Response { Resolver = resolver, Server = server, Transport = transport, ReceivedAt = DateTime.UtcNow,
                Status = timedOut ? "TIMEOUT" : "ERROR", Error = message };
        }

        public static async Task<Response> Inspect(string resolver, IPEndPoint endpoint, Uri uri, string name, ushort type,
            bool tcp, bool dnssec, bool trace, bool inspectSpf, int timeoutMs, CancellationToken cancel)
        {
            Task<Response> Lookup(string owner, ushort code, CancellationToken token)
            {
                return trace ? Trace(owner, code, tcp, dnssec, timeoutMs, null, token) :
                    Query(resolver, endpoint, uri, owner, code, tcp, dnssec, timeoutMs, token);
            }

            var result = await Lookup(name, type, cancel).ConfigureAwait(false);
            if (!inspectSpf || result.Error != null || result.Rcode != 0) return result;
            using (var deadline = QueryDeadline(cancel, timeoutMs))
            {
                var walk = new SpfWalk(target => Lookup(target, 16, deadline.Token), deadline.Token);
                await walk.Visit(name, SpfPolicies(result), 0).ConfigureAwait(false);
                result.SpfReferences = walk.References.ToArray();
                result.SpfReferencesTruncated = walk.Truncated;
            }
            return result;
        }

        private static string[] SpfPolicies(Response result)
        {
            return result.Answer.Where(r => r.Code == 16 && r.Class == "IN" &&
                (string.Equals(r.Text, "v=spf1", StringComparison.OrdinalIgnoreCase) ||
                 r.Text?.StartsWith("v=spf1 ", StringComparison.OrdinalIgnoreCase) == true)).Select(r => r.Text).ToArray();
        }

        private sealed class SpfWalk
        {
            private const int LookupLimit = 10;
            private const int ReferenceLimit = 64;
            private readonly Func<string, Task<Response>> lookup;
            private readonly CancellationToken deadline;
            private readonly Dictionary<string, Response> replies = new Dictionary<string, Response>(StringComparer.Ordinal);
            private readonly HashSet<string> path = new HashSet<string>(StringComparer.Ordinal);
            internal readonly List<SpfReference> References = new List<SpfReference>();
            internal bool Truncated { get; private set; }

            internal SpfWalk(Func<string, Task<Response>> lookup, CancellationToken deadline)
            {
                this.lookup = lookup;
                this.deadline = deadline;
            }

            private static string Unqualified(string term)
            {
                return "+-~?".IndexOf(term[0]) >= 0 ? term.Substring(1) : term;
            }

            internal async Task Visit(string owner, string[] policies, int depth)
            {
                if (policies.Length != 1) return;
                string[] terms = policies[0].Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
                bool hasAll = terms.Skip(1).Any(t => Unqualified(t).Equals("all", StringComparison.OrdinalIgnoreCase));
                bool afterAll = false;
                path.Add(owner);
                try
                {
                    foreach (string term in terms.Skip(1))
                    {
                        string mechanism = Unqualified(term);
                        if (mechanism.Equals("all", StringComparison.OrdinalIgnoreCase)) afterAll = true;
                        bool include = mechanism.StartsWith("include:", StringComparison.OrdinalIgnoreCase);
                        bool redirect = term.StartsWith("redirect=", StringComparison.OrdinalIgnoreCase);
                        if (!include && !redirect) continue;
                        if (References.Count >= ReferenceLimit) { Truncated = true; return; }
                        var reference = new SpfReference { Parent = owner, Term = term, Depth = depth };
                        References.Add(reference);
                        if (include && afterAll || redirect && hasAll)
                        {
                            reference.Status = "Ignored";
                            reference.Error = redirect ? "An all mechanism overrides redirect." : "The preceding all mechanism always matches.";
                            continue;
                        }
                        string target = include ? mechanism.Substring("include:".Length) : term.Substring("redirect=".Length);
                        if (target.Contains('%')) { reference.Status = "Macro"; reference.Error = "The target uses SPF macros."; continue; }
                        try
                        {
                            target = Normalize(target);
                            if (target == "." || target.Contains('*')) throw new ArgumentException();
                        }
                        catch (ArgumentException) { reference.Status = "Invalid target"; continue; }
                        reference.Target = target;
                        if (path.Contains(target)) { reference.Status = "Cycle"; continue; }
                        bool fresh = !replies.TryGetValue(target, out var result);
                        if (fresh)
                        {
                            if (replies.Count >= LookupLimit) { reference.Status = "Lookup limit"; continue; }
                            if (deadline.IsCancellationRequested) { reference.Status = "Time limit"; continue; }
                            result = await lookup(target).ConfigureAwait(false);
                            replies.Add(target, result);
                        }
                        reference.Policies = SpfPolicies(result);
                        reference.Status = result.Status == "NOERROR" ?
                            reference.Policies.Length == 0 ? "No SPF" : reference.Policies.Length > 1 ? "Multiple SPF records" : "SPF found" : result.Status;
                        reference.Ttl = result.Ttl;
                        reference.ExpiresAt = result.ExpiresAt;
                        reference.Error = result.Error;
                        if (fresh && result.Rcode == 0 && result.Error == null)
                            await Visit(target, reference.Policies, depth + 1).ConfigureAwait(false);
                    }
                }
                finally { path.Remove(owner); }
            }
        }

        public static Task<Response> Query(string resolver, IPEndPoint endpoint, Uri uri, string name, ushort type,
            bool tcp, bool dnssec, int timeoutMs, CancellationToken cancel)
        {
            return uri == null ? QueryPlain(resolver, endpoint, name, type, tcp, dnssec, timeoutMs, cancel) :
                QueryDoh(Http, resolver, uri, name, type, dnssec, timeoutMs, cancel);
        }

        internal static CancellationTokenSource QueryDeadline(CancellationToken cancel, int timeoutMs)
        {
            var stop = CancellationTokenSource.CreateLinkedTokenSource(cancel);
            stop.CancelAfter(timeoutMs);
            return stop;
        }

        public static async Task<Response> QueryDoh(HttpClient http, string resolver, Uri uri, string name, ushort type,
            bool dnssec, int timeoutMs, CancellationToken cancel)
        {
            using (var stop = QueryDeadline(cancel, timeoutMs))
            {
                try
                {
                    var result = await Doh(http, uri, name, type, dnssec, stop.Token).ConfigureAwait(false);
                    result.Resolver = resolver;
                    return result;
                }
                catch (Exception error) when (IsQueryError(error))
                { return Failure(resolver, uri.AbsoluteUri, "DoH", ErrorMessage(error, stop), stop.IsCancellationRequested); }
            }
        }

        private static async Task<Response> QueryPlain(string resolver, IPEndPoint endpoint, string name, ushort type,
            bool tcp, bool dnssec, int timeoutMs, CancellationToken cancel)
        {
            if (endpoint == null) return Failure(resolver, null, null, "No configured DNS server found.", false);
            using (var stop = QueryDeadline(cancel, timeoutMs))
            {
                try
                {
                    var result = await Plain(endpoint, name, type, tcp, true, dnssec, stop.Token).ConfigureAwait(false);
                    result.Resolver = resolver;
                    return result;
                }
                catch (Exception error) when (IsQueryError(error))
                { return Failure(resolver, endpoint.ToString(), tcp ? "TCP" : "UDP", ErrorMessage(error, stop), stop.IsCancellationRequested); }
            }
        }

        internal static bool IsQueryError(Exception error)
        {
            return error is IOException || error is InvalidDataException || error is SocketException ||
                error is ObjectDisposedException || error is HttpRequestException || error is OperationCanceledException;
        }

        private static string ErrorMessage(Exception error, CancellationTokenSource stop)
        {
            if (stop.IsCancellationRequested) return "DNS query timed out.";
            return error.InnerException == null ? error.Message : error.Message + " " + error.GetBaseException().Message;
        }

        private static readonly string[] RootAddresses = {
            "198.41.0.4", "170.247.170.2", "192.33.4.12", "199.7.91.13", "192.203.230.10", "192.5.5.241", "192.112.36.4",
            "198.97.190.53", "192.36.148.17", "192.58.128.30", "193.0.14.129", "199.7.83.42", "202.12.27.33",
            "2001:503:ba3e::2:30", "2801:1b8:10::b", "2001:500:2::c", "2001:500:2d::d", "2001:500:a8::e", "2001:500:2f::f",
            "2001:500:12::d0d", "2001:500:1::53", "2001:7fe::53", "2001:503:c27::2:30", "2001:7fd::1", "2001:500:9f::42", "2001:dc3::35"
        };

        public static async Task<Response> Trace(string name, ushort type, bool tcp, bool dnssec, int timeoutMs,
            IPEndPoint[] roots, CancellationToken cancel, bool wire = false)
        {
            return await Trace(name, type, tcp, dnssec, timeoutMs, roots, cancel, wire, null).ConfigureAwait(false);
        }

        internal static async Task<Response> Trace(string name, ushort type, bool tcp, bool dnssec, int timeoutMs,
            IPEndPoint[] roots, CancellationToken cancel, bool wire, RecursiveDnsCache cache, Action beforeLookup = null)
        {
            using (var stop = QueryDeadline(cancel, timeoutMs))
            {
                bool fixture = roots != null;
                if (roots == null) roots = PublicRoots();
                var walk = new Walker(roots, fixture, tcp, dnssec, stop.Token, wire, cache: cache, beforeLookup: beforeLookup);
                var timer = Stopwatch.StartNew();
                var result = await walk.Resolve(name, type, 0).ConfigureAwait(false) ??
                    Failure("Root trace", null, null, stop.IsCancellationRequested ? "Trace timed out." :
                        "No authoritative answer before the trace exhausted its servers or query limit.", stop.IsCancellationRequested);
                result.Resolver = "Root trace";
                result.LatencyMs = Math.Round(timer.Elapsed.TotalMilliseconds, 1);
                result.Trace = walk.Steps.ToArray();
                return result;
            }
        }

        internal static IPEndPoint[] PublicRoots()
        {
            return RootAddresses.Select(ip => new IPEndPoint(IPAddress.Parse(ip), 53)).ToArray();
        }

        internal sealed class Walker
        {
            private readonly IPEndPoint[] roots;
            private readonly bool fixture, tcp, dnssec, wire, deferAliases;
            private readonly CancellationToken stop;
            private readonly Func<string, ushort, Task<(Response Reply, bool Local)>> lookupAddress;
            private readonly RecursiveDnsCache cache;
            private readonly Action beforeLookup;
            private readonly HashSet<string> resolving = new HashSet<string>(StringComparer.Ordinal);
            internal readonly List<TraceStep> Steps = new List<TraceStep>();

            internal Walker(IPEndPoint[] roots, bool fixture, bool tcp, bool dnssec, CancellationToken stop, bool wire,
                bool deferAliases = false, Func<string, ushort, Task<(Response Reply, bool Local)>> lookupAddress = null,
                RecursiveDnsCache cache = null, Action beforeLookup = null)
            {
                this.roots = roots;
                this.fixture = fixture;
                this.tcp = tcp;
                this.dnssec = dnssec;
                this.stop = stop;
                this.wire = wire;
                this.deferAliases = deferAliases;
                this.lookupAddress = lookupAddress;
                this.cache = cache;
                this.beforeLookup = beforeLookup;
            }

            internal static bool Within(string name, string zone)
            {
                return zone == "." || name == zone || name.EndsWith("." + zone, StringComparison.Ordinal);
            }

            private IPEndPoint Address(Record record, bool local = false)
            {
                if (local) return new IPEndPoint(new IPAddress(record.WireData), roots[0].Port);
                if (!IPAddress.TryParse(record.Data, out var ip)) return null;
                if (!fixture)
                {
                    byte[] bytes = ip.GetAddressBytes();
                    if (bytes.Length == 4 && (bytes[0] == 0 || bytes[0] == 10 || bytes[0] == 127 || bytes[0] >= 224 ||
                        bytes[0] == 169 && bytes[1] == 254 || bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31 ||
                        bytes[0] == 192 && bytes[1] == 168 || bytes[0] == 100 && bytes[1] >= 64 && bytes[1] <= 127)) return null;
                    if (bytes.Length == 16 && ((bytes[0] & 0xe0) != 0x20 || ip.IsIPv4MappedToIPv6)) return null;
                }
                return new IPEndPoint(ip, roots[0].Port);
            }

            internal async Task<Response> Resolve(string name, ushort type, int depth)
            {
                if (depth >= 12 || stop.IsCancellationRequested) return null;
                string key = name + " " + type;
                if (!resolving.Add(key)) return null;
                try
                {
                    var cached = cache?.Read(name, type, dnssec);
                    if (cached != null) return cached;
                    var reply = await Follow(name, type, ".", roots, new HashSet<string>(), depth, 0).ConfigureAwait(false);
                    cache?.Write(name, type, dnssec, reply);
                    return reply;
                }
                finally { resolving.Remove(key); }
            }

            internal async Task<Response> Follow(string name, ushort type, string zone, IEnumerable<IPEndPoint> endpoints,
                HashSet<string> visited, int depth, int delegations)
            {
                if (delegations >= 24) return null;
                foreach (var endpoint in endpoints)
                {
                    if (Steps.Count >= 64 || stop.IsCancellationRequested) break;
                    if (!visited.Add(zone + " " + endpoint)) continue;
                    beforeLookup?.Invoke();
                    var step = new TraceStep { Name = name, Type = TypeName(type), Server = endpoint.ToString(), Transport = tcp ? "TCP" : "UDP" };
                    Steps.Add(step);
                    Response reply;
                    using (var attempt = QueryDeadline(stop, 1400))
                    {
                        try { reply = await Plain(endpoint, name, type, tcp, false, dnssec, attempt.Token, wire).ConfigureAwait(false); }
                        catch (Exception error) when (IsQueryError(error))
                        {
                            step.Status = attempt.IsCancellationRequested ? "TIMEOUT" : "ERROR";
                            step.Detail = ErrorMessage(error, attempt);
                            continue;
                        }
                    }
                    step.Status = reply.Status;
                    step.Transport = reply.Transport;
                    if (reply.Authoritative && (reply.Rcode == 0 || reply.Rcode == 3))
                    {
                        if (wire)
                        {
                            string owner = name;
                            var chain = new List<Record>();
                            var aliases = new HashSet<string>();
                            while (Within(owner, zone) && aliases.Add(owner))
                            {
                                chain.AddRange(reply.Answer.Where(r => r.Name == owner && r.Class == "IN" &&
                                    (r.Code == type || type == 255 || r.Code == 46 || r.Code == 5)));
                                var link = chain.LastOrDefault(r => r.Code == 5 && r.Name == owner);
                                if (link == null || type == 5 || type == 255) break;
                                owner = link.Target;
                            }
                            reply.Answer = chain.ToArray();
                            var authority = reply.Authority.Where(r => r.Class == "IN" && Within(r.Name, zone)).ToArray();
                            var proofOwners = new HashSet<string>(authority.Where(r => dnssec && (r.Code == 47 || r.Code == 50))
                                .Select(r => r.Name), StringComparer.Ordinal);
                            reply.Authority = authority.Where(r => r.Code == 6 && Within(owner, r.Name) ||
                                (r.Code == 47 || r.Code == 50) && proofOwners.Contains(r.Name) ||
                                r.Code == 46 && (Within(owner, r.Name) || proofOwners.Contains(r.Name))).ToArray();
                        }
                        if (type == 5 || type == 255 || reply.Answer.Any(r => r.Code == type) || reply.Rcode == 3 && !wire) return reply;
                        var alias = wire ? reply.Answer.LastOrDefault(r => r.Code == 5 && r.Target != null) :
                            reply.Answer.FirstOrDefault(r => r.Code == 5 && r.Name == name && r.Target != null);
                        if (alias == null) return reply;
                        step.Detail = "CNAME → " + alias.Target;
                        string target;
                        try { target = wire ? alias.Target : Normalize(alias.Target); }
                        catch (ArgumentException) { continue; }
                        if (deferAliases || wire && reply.Authority.Any(r => r.Code == 6)) return reply;
                        var final = await Resolve(target, type, depth + 1).ConfigureAwait(false);
                        if (final == null) continue;
                        final.Answer = reply.Answer.Concat(final.Answer).ToArray();
                        if (reply.ExpiresAt.HasValue && (!final.ExpiresAt.HasValue || reply.ExpiresAt < final.ExpiresAt))
                        {
                            final.ExpiresAt = reply.ExpiresAt;
                            final.Ttl = Math.Max(0, (long)Math.Ceiling((reply.ExpiresAt.Value - final.ReceivedAt).TotalSeconds));
                        }
                        return final;
                    }
                    if (reply.Rcode != 0) continue;
                    var referral = reply.Authority.Where(r => r.Code == 2 && r.Class == "IN" && r.Target != null && r.Name != zone &&
                        Within(r.Name, zone) && Within(name, r.Name)).GroupBy(r => r.Name)
                        .OrderByDescending(g => g.Key.Length).FirstOrDefault();
                    if (referral == null) continue;
                    string child = referral.Key;
                    var servers = new HashSet<string>(referral.Select(r => r.Target), StringComparer.Ordinal);
                    step.Detail = child + " → " + string.Join(", ", servers);
                    var glue = reply.Additional.Where(r => (r.Code == 1 || r.Code == 28) && r.Class == "IN" &&
                        Within(r.Name, zone) && servers.Contains(r.Name))
                        .OrderByDescending(r => Within(r.Name, child)).ThenBy(r => r.Code).Select(r => Address(r)).Where(ip => ip != null);
                    var answer = await Follow(name, type, child, glue, visited, depth, delegations + 1).ConfigureAwait(false);
                    if (answer != null) return answer;
                    foreach (string server in servers.Where(s => !Within(s, child)))
                    {
                        string host;
                        try { host = wire ? server : Normalize(server); }
                        catch (ArgumentException) { continue; }
                        foreach (ushort addressType in new ushort[] { 1, 28 })
                        {
                            var (resolved, local) = lookupAddress == null ?
                                (await Resolve(host, addressType, depth + 1).ConfigureAwait(false), false) :
                                await lookupAddress(host, addressType).ConfigureAwait(false);
                            if (resolved == null || resolved.Rcode != 0) continue;
                            var ips = resolved.Answer.Where(r => r.Code == addressType).Select(r => Address(r, local)).Where(ip => ip != null);
                            answer = await Follow(name, type, child, ips, visited, depth, delegations + 1).ConfigureAwait(false);
                            if (answer != null) return answer;
                        }
                    }
                }
                return null;
            }
        }
    }
    internal sealed class DnsZone
    {
        private static readonly HashSet<ushort> SupportedTypes = new HashSet<ushort> { 1, 2, 5, 6, 12, 15, 16, 28, 33, 257 };
        private readonly Dictionary<string, Record[]> records;
        private readonly HashSet<string> names;
        private readonly Dictionary<string, Record> apices;

        private DnsZone(List<Record> entries)
        {
            records = new Dictionary<string, Record[]>(StringComparer.Ordinal);
            names = new HashSet<string>(StringComparer.Ordinal);
            apices = new Dictionary<string, Record>(StringComparer.Ordinal);
            foreach (var owner in entries.GroupBy(r => r.Name, StringComparer.Ordinal))
            {
                var sets = owner.GroupBy(r => r.Code).ToArray();
                if (sets.Length > 1 && sets.Any(s => s.Key == 5))
                    throw new FormatException("A CNAME cannot share an owner with other records: " + owner.Key);
                var unique = new List<Record>();
                foreach (var set in sets)
                {
                    var distinct = set.GroupBy(r => Convert.ToBase64String(r.WireData), StringComparer.Ordinal)
                        .Select(g => g.First()).ToArray();
                    if ((set.Key == 5 || set.Key == 6) && distinct.Length != 1)
                        throw new FormatException("Expected one " + Client.TypeName(set.Key) + " at " + owner.Key);
                    long ttl = set.Min(r => r.Ttl);
                    foreach (var record in distinct) record.Ttl = ttl;
                    unique.AddRange(distinct);
                }
                records.Add(owner.Key, unique.ToArray());
                foreach (string parent in Parents(owner.Key)) names.Add(parent);
                var soa = unique.FirstOrDefault(r => r.Code == 6);
                if (soa != null) apices.Add(owner.Key, soa);
            }
        }

        internal static DnsZone Parse(string[] sources)
        {
            var entries = new List<Record>();
            int bytes = 0;
            for (int i = 0; i < sources.Length; i++)
            {
                bytes += Encoding.UTF8.GetByteCount(sources[i]);
                if (bytes > 262144) throw new FormatException("Zone text is limited to 256 KiB.");
                ParseFile(sources[i], i + 1, entries);
            }
            return new DnsZone(entries);
        }

        private static void ParseFile(string text, int file, List<Record> entries)
        {
            var fields = new List<string>();
            var word = new StringBuilder();
            string origin = ".", owner = null;
            uint defaultTtl = 300;
            int line = 1, start = 1;
            bool quoted = false, grouped = false, omitted = false, comment = false;
            void FinishWord()
            {
                if (word.Length == 0) return;
                fields.Add(word.ToString());
                word.Clear();
            }
            try
            {
                text = text.TrimStart('\ufeff').Replace("\r\n", "\n").Replace('\r', '\n') + "\n";
                for (int i = 0; i < text.Length; i++)
                {
                    char ch = text[i];
                    if (ch == '\n')
                    {
                        if (quoted) throw new FormatException("Unclosed quoted field.");
                        FinishWord();
                        comment = false;
                        if (!grouped)
                        {
                            if (fields.Count > 0)
                            {
                                if (fields[0].Equals("$ORIGIN", StringComparison.OrdinalIgnoreCase) && fields.Count == 2)
                                    origin = Domain(fields[1], origin);
                                else if (fields[0].Equals("$TTL", StringComparison.OrdinalIgnoreCase) && fields.Count == 2)
                                    defaultTtl = Duration(fields[1]);
                                else
                                {
                                    if (fields[0].StartsWith("$", StringComparison.Ordinal))
                                        throw new FormatException("Expected $ORIGIN or $TTL with one value.");
                                    if (entries.Count >= 4096) throw new FormatException("Zone files may contain up to 4096 records.");
                                    entries.Add(ParseRecord(fields, omitted, origin, ref owner, defaultTtl));
                                }
                                fields.Clear();
                            }
                            start = line + 1;
                            omitted = false;
                        }
                        line++;
                        continue;
                    }
                    if (comment) continue;
                    if (ch == '\\')
                    {
                        if (i + 1 >= text.Length || text[i + 1] == '\n') throw new FormatException("Incomplete escape.");
                        word.Append(ch).Append(text[++i]);
                    }
                    else if (ch == '"') { quoted = !quoted; word.Append(ch); }
                    else if (quoted) word.Append(ch);
                    else if (ch == ';') { FinishWord(); comment = true; }
                    else if (ch == '(' || ch == ')')
                    {
                        FinishWord();
                        if (grouped == (ch == '(')) throw new FormatException("Unexpected parenthesis.");
                        grouped = ch == '(';
                    }
                    else if (char.IsWhiteSpace(ch))
                    {
                        if (fields.Count == 0 && word.Length == 0 && !grouped) omitted = true;
                        FinishWord();
                    }
                    else word.Append(ch);
                }
                if (grouped) throw new FormatException("Unclosed parenthesized record.");
            }
            catch (Exception error) when (error is ArgumentException || error is FormatException || error is OverflowException)
            {
                throw new FormatException($"Zone file {file}, line {start}: {error.Message}", error);
            }
        }

        private static string Domain(string value, string origin)
        {
            if (value == "@") return origin;
            if (value.EndsWith(".", StringComparison.Ordinal)) return Client.Normalize(value);
            return Client.Normalize(value + "." + (origin == "." ? "" : origin));
        }

        // An SOA mailbox name. Its first label is the local part of the address and may hold escaped characters,
        // such as a literal dot written as first\.last, which the hostname rules in Domain would reject.
        private static string Mailbox(string value, string origin)
        {
            if (!value.Contains('\\')) return Domain(value, origin);
            int slashes = 0;
            for (int i = value.Length - 2; i >= 0 && value[i] == '\\'; i--) slashes++;
            bool rooted = value.EndsWith(".", StringComparison.Ordinal) && slashes % 2 == 0;
            string full = rooted ? value : value + "." + (origin == "." ? "" : origin);
            int end = Client.LabelEnd(full, 0);
            string first = full.Substring(0, end), rest = end < full.Length ? full.Substring(end + 1) : "";
            int length = DnsZone.ReadText(first).Length;
            if (length < 1 || length > 63) throw new FormatException("Invalid DNS label: " + first);
            if (rest.Length > 0) rest = Client.Normalize(rest);
            if (length + 1 + (rest.Length > 0 ? rest.Length : 0) + 1 > 255) throw new FormatException("DNS names are limited to 255 wire bytes.");
            return first + "." + rest;
        }

        private static uint Number(string value, uint max)
        {
            if (uint.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out uint number) && number <= max) return number;
            throw new FormatException("Invalid number: " + value);
        }

        private static uint Duration(string value)
        {
            long sum = 0;
            for (int start = 0, end = 0; start < value.Length; start = end)
            {
                while (end < value.Length && value[end] >= '0' && value[end] <= '9') end++;
                uint unit = Number(value.Substring(start, end - start), int.MaxValue);
                int multiplier = 1;
                if (end < value.Length)
                {
                    switch (char.ToLowerInvariant(value[end++]))
                    {
                        case 'w': multiplier = 604800; break;
                        case 'd': multiplier = 86400; break;
                        case 'h': multiplier = 3600; break;
                        case 'm': multiplier = 60; break;
                        case 's': break;
                        default: throw new FormatException("Invalid DNS duration: " + value);
                    }
                }
                sum += (long)unit * multiplier;
                if (sum > int.MaxValue) throw new FormatException("DNS duration exceeds 2147483647 seconds.");
            }
            return (uint)sum;
        }

        internal static byte[] ReadText(string value)
        {
            if (!value.Contains('\\') && !value.Contains('"')) return Encoding.UTF8.GetBytes(value);
            using (var output = new MemoryStream())
            {
                var plain = new StringBuilder();
                for (int i = 0; i < value.Length; i++)
                {
                    char ch = value[i];
                    if (ch == '"') continue;
                    if (ch != '\\') { plain.Append(ch); continue; }
                    byte[] bytes = Encoding.UTF8.GetBytes(plain.ToString());
                    output.Write(bytes, 0, bytes.Length);
                    plain.Clear();
                    if (++i == value.Length) throw new FormatException("Incomplete escape.");
                    ch = value[i];
                    if (ch >= '0' && ch <= '9')
                    {
                        if (i + 2 >= value.Length) throw new FormatException("Use three digits for a byte escape.");
                        output.WriteByte((byte)Number(value.Substring(i, 3), 255));
                        i += 2;
                    }
                    else plain.Append(ch);
                }
                byte[] rest = Encoding.UTF8.GetBytes(plain.ToString());
                output.Write(rest, 0, rest.Length);
                return output.ToArray();
            }
        }

        private static Record ParseRecord(List<string> fields, bool omitted, string origin, ref string owner, uint defaultTtl)
        {
            int i = 0;
            if (!omitted) owner = Domain(fields[i++], origin);
            if (owner == null) throw new FormatException("Set the owner before using an indented record.");
            uint ttl = defaultTtl;
            bool hasTtl = false, hasClass = false;
            while (i < fields.Count)
            {
                string field = fields[i];
                if (!hasClass && field.Equals("IN", StringComparison.OrdinalIgnoreCase)) hasClass = true;
                else if (!hasTtl && field[0] >= '0' && field[0] <= '9') { ttl = Duration(field); hasTtl = true; }
                else break;
                i++;
            }
            if (i >= fields.Count) throw new FormatException("Missing record type.");
            string type = fields[i++].ToUpperInvariant();
            ushort code = Client.TypeCode(type);
            if (!SupportedTypes.Contains(code)) throw new FormatException("Unsupported zone record type: " + type);
            string[] data = fields.Skip(i).ToArray();
            int required = code == 6 ? 7 : code == 33 ? 4 : code == 257 ? 3 : code == 15 ? 2 : 1;
            if (code == 16 ? data.Length == 0 : data.Length != required)
                throw new FormatException("Wrong number of data fields for " + type + ".");
            var record = new Record { Name = owner, Code = code, Class = "IN", Ttl = ttl };
            using (var output = new MemoryStream())
            {
                switch (code)
                {
                    case 1: case 28:
                        IPAddress address;
                        try { address = StrictNetworkInput.Parse(data[0], type + " record", ipv4Only: code == 1, allowScope: false); }
                        catch (FormatException error) { throw new FormatException("Invalid address for " + type + ". " + error.Message); }
                        if (code == 28 && (address.AddressFamily != AddressFamily.InterNetworkV6 || data[0].Contains('[')))
                            throw new FormatException("Invalid address for " + type + ".");
                        byte[] ip = address.GetAddressBytes();
                        output.Write(ip, 0, ip.Length);
                        break;
                    case 2: case 5: case 12:
                        record.Target = Domain(data[0], origin);
                        Client.WriteName(output, record.Target);
                        break;
                    case 6:
                        Client.WriteName(output, Domain(data[0], origin));
                        Client.WriteName(output, Mailbox(data[1], origin));
                        Client.Write32(output, Number(data[2], uint.MaxValue));
                        for (int part = 3; part < 7; part++) Client.Write32(output, Duration(data[part]));
                        record.Minimum = Duration(data[6]);
                        break;
                    case 15: case 33:
                        for (int part = 0; part < data.Length - 1; part++) Client.Write16(output, (int)Number(data[part], ushort.MaxValue));
                        Client.WriteName(output, Domain(data[data.Length - 1], origin));
                        break;
                    case 16:
                        foreach (string chunk in data) WriteText(output, ReadText(chunk));
                        break;
                    case 257:
                        output.WriteByte((byte)Number(data[0], byte.MaxValue));
                        byte[] tag = ReadText(data[1]), value = ReadText(data[2]);
                        if (tag.Length < 1 || tag.Length > 15 || tag.Any(b => !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9')))
                            throw new FormatException("Invalid CAA tag.");
                        WriteText(output, tag);
                        output.Write(value, 0, value.Length);
                        break;
                }
                if (output.Length > 65535) throw new FormatException("DNS record data exceeds 65535 bytes.");
                record.WireData = output.ToArray();
            }
            return record;
        }

        private static void WriteText(Stream output, byte[] bytes)
        {
            if (bytes.Length > 255) throw new FormatException("Each DNS text field is limited to 255 bytes.");
            output.WriteByte((byte)bytes.Length);
            output.Write(bytes, 0, bytes.Length);
        }

        private static IEnumerable<string> Parents(string name)
        {
            while (name != ".")
            {
                yield return name;
                name = name.Substring(name.IndexOf('.') + 1);
                if (name.Length == 0) break;
            }
            yield return ".";
        }

        internal Response Lookup(string name, ushort type)
        {
            var parents = Parents(name).ToArray();
            string apex = parents.FirstOrDefault(apices.ContainsKey);
            if (apex != null)
            {
                foreach (string cut in parents.TakeWhile(p => p != apex).Reverse())
                {
                    if (!records.TryGetValue(cut, out var node)) continue;
                    var ns = node.Where(r => r.Code == 2).ToArray();
                    if (ns.Length == 0) continue;
                    if (cut == name && type == 43) return Negative(apices[apex], 0);
                    var glue = ns.Select(r => r.Target).Distinct().Where(target => Parents(target).Contains(cut) && records.ContainsKey(target))
                        .SelectMany(target => records[target].Where(r => r.Code == 1 || r.Code == 28)).ToArray();
                    return new Response { Authority = ns, Additional = glue };
                }
            }
            if (records.TryGetValue(name, out var exact))
                return Select(exact, type, null, apex);
            if (!names.Contains(name))
            {
                string closest = parents.Skip(1).FirstOrDefault(names.Contains) ?? ".";
                string wildcard = closest == "." ? "*." : "*." + closest;
                if (records.TryGetValue(wildcard, out var source)) return Select(source, type, name, apex);
                return apex == null ? null : Negative(apices[apex], 3);
            }
            return apex == null ? null : Negative(apices[apex], 0);
        }

        private Response Select(Record[] set, ushort type, string synthesized, string apex)
        {
            var answers = set.Where(r => r.Code == type || r.Code == 5 || type == 255);
            if (synthesized != null) answers = answers.Select(r => new Record { Name = synthesized, Code = r.Code,
                Ttl = r.Ttl, Target = r.Target, WireData = r.WireData });
            var result = answers.ToArray();
            if (result.Length == 0) return apex == null ? null : Negative(apices[apex], 0);
            return new Response { Authoritative = true, Answer = result };
        }

        private static Response Negative(Record soa, int code)
        {
            var record = new Record { Name = soa.Name, Code = soa.Code, WireData = soa.WireData,
                Ttl = Math.Min(soa.Ttl, soa.Minimum.Value) };
            return new Response { Authoritative = true, Rcode = code, Authority = new[] { record } };
        }
    }

    public sealed class DnsServerSettings
    {
        internal readonly string Mode;
        internal readonly DnsZone Zone;
        internal readonly IPEndPoint[] Forwarders, Roots;
        internal readonly RecursiveDnsCache Cache;
        internal readonly int ClientQueriesPerSecond;

        public DnsServerSettings(string mode, string[] zoneFiles, IPEndPoint[] forwarders, IPEndPoint[] roots,
            int clientQueriesPerSecond = 100)
        {
            if (mode != "Forward" && mode != "Recursive" && mode != "Authoritative")
                throw new ArgumentException("Choose Forward, Recursive, or Authoritative mode.");
            if (mode == "Forward" && forwarders.Length == 0)
                throw new ArgumentException("No system DNS resolvers found. Enter at least one forwarder IP address.");
            if (forwarders.Any(ep => ep.Address.Equals(IPAddress.Any) || ep.Address.Equals(IPAddress.IPv6Any) ||
                ep.Address.Equals(IPAddress.Broadcast) || ep.Address.IsIPv6Multicast ||
                ep.AddressFamily == AddressFamily.InterNetwork && ep.Address.GetAddressBytes()[0] >= 224))
                throw new ArgumentException("Forwarders must use unicast IP addresses.");
            if (clientQueriesPerSecond < 0 || clientQueriesPerSecond > 100000)
                throw new ArgumentException("Enter 1 to 100000 queries per second per client, or 0 for no limit.");
            Mode = mode;
            ClientQueriesPerSecond = clientQueriesPerSecond;
            if (mode == "Recursive") Cache = new RecursiveDnsCache();
            Zone = DnsZone.Parse(zoneFiles);
            Forwarders = (IPEndPoint[])forwarders.Clone();
            Roots = roots == null ? null : (IPEndPoint[])roots.Clone();
        }
    }

    // Counts queries per client address in one-second windows.
    internal sealed class ClientQueryLimit
    {
        private const int MaxClients = 4096;
        private readonly Dictionary<IPAddress, int> clients = new Dictionary<IPAddress, int>();
        private readonly Func<long> clock = () => Environment.TickCount64;
        private long window = -1;

        internal bool Allow(IPAddress address, int limit)
        {
            lock (clients)
            {
                // Read the clock under the lock so a delayed thread can't move the window back and reset the counts.
                long current = clock() / 1000;
                if (window != current)
                {
                    clients.Clear();
                    window = current;
                }
                if (clients.TryGetValue(address, out int count))
                {
                    if (count >= limit) return false;
                }
                else if (clients.Count >= MaxClients) return false;
                clients[address] = count + 1;
                return true;
            }
        }
    }

    public sealed class DnsServer : IDisposable
    {
        private const int QueryTimeoutMs = 4000;
        private const int MaxUdpPayload = 1232;
        private readonly TcpListener tcp;
        private readonly Socket protectedTcp;
        private readonly Func<IPEndPoint, bool, int, int, Socket> bindProtected;
        private readonly IDisposable access;
        private readonly CancellationTokenRegistration released;
        private readonly Dictionary<IPAddress, (UdpClient Socket, Task Loop)> udp =
            new Dictionary<IPAddress, (UdpClient Socket, Task Loop)>();
        private readonly CancellationTokenSource quit = new CancellationTokenSource();
        private readonly CancellationToken stop;
        private const int MaxTcpPerClient = 16;
        private readonly SemaphoreSlim udpSlots = new SemaphoreSlim(256), tcpSlots = new SemaphoreSlim(128);
        // Remote clients with open TCP connections. Each entry holds a TCP slot, so there are never more than 128.
        private readonly Dictionary<IPAddress, int> tcpClients = new Dictionary<IPAddress, int>();
        private readonly Func<TcpClient, IPAddress> tcpAddress = peer => ((IPEndPoint)peer.Client.RemoteEndPoint).Address;
        // Covers waiting for a query, reading it, answering it, and sending the reply.
        private readonly int tcpQueryMs = 10000;
        // Remote clients share these. The remaining UDP slots stay free for local answers.
        private readonly SemaphoreSlim lookupSlots = new SemaphoreSlim(128);
        private readonly ClientQueryLimit clientLimit = new ClientQueryLimit();
        private readonly Task tcpLoop;
        private readonly TaskCompletionSource<string> failure = new TaskCompletionSource<string>();
        private DnsServerSettings settings;
        private bool observingInterfaces;
        private int disposed;
        public IPEndPoint Endpoint { get; }
        public Task Failure => failure.Task;
        public string Error => failure.Task.IsCompleted ? failure.Task.Result : null;

        private async Task WatchLoop(Task loop, IPAddress address = null, UdpClient socket = null)
        {
            try { await loop.ConfigureAwait(false); }
            catch (Exception error) when (loop.IsFaulted)
            {
                if (address == null)
                {
                    failure.TrySetResult(error.GetBaseException().Message);
                    return;
                }
                lock (udp)
                {
                    // Rebinding can retire a socket while ReceiveAsync is still pending.
                    if (disposed == 0 && udp.TryGetValue(address, out var binding) && ReferenceEquals(binding.Socket, socket))
                        failure.TrySetResult(error.GetBaseException().Message);
                }
            }
        }

        public DnsServer(IPAddress address, int port, DnsServerSettings configuration)
            : this(address, port, configuration, null, null, CancellationToken.None, null) { }

        public DnsServer(IPAddress address, int port, DnsServerSettings configuration,
            Func<IPEndPoint, bool, int, int, Socket> bindProtected, IDisposable access, CancellationToken release, Func<string> stopReason)
        {
            stop = quit.Token;
            this.access = access;
            this.bindProtected = bindProtected;
            try
            {
                protectedTcp = bindProtected?.Invoke(new IPEndPoint(address, port), true, 0, 64);
                if (protectedTcp == null)
                {
                    tcp = new TcpListener(address, port);
                    if (address.AddressFamily == AddressFamily.InterNetworkV6) tcp.Server.DualMode = false;
                    tcp.ExclusiveAddressUse = true;
                    tcp.Start(64);
                }
                Endpoint = (IPEndPoint)(protectedTcp?.LocalEndPoint ?? tcp.LocalEndpoint);
                Apply(configuration);
                if (IsWildcard(address))
                {
                    observingInterfaces = true;
                    System.Net.NetworkInformation.NetworkChange.NetworkAddressChanged += OnAddressChanged;
                    RefreshUdp(InterfaceAddresses(address.AddressFamily), true);
                }
                else RefreshUdp(new[] { address }, true);
                tcpLoop = WatchLoop(AcceptTcp());
                released = release.Register(() => failure.TrySetResult(stopReason?.Invoke() ?? "Network access was released."));
            }
            catch { Dispose(); throw; }
        }

        public void Apply(DnsServerSettings configuration)
        {
            CheckForwarding(Endpoint, configuration, Array.Empty<DnsServer>());
            Volatile.Write(ref settings, configuration);
        }

        private static bool IsWildcard(IPAddress address)
        {
            return address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any);
        }

        private static IEnumerable<IPAddress> InterfaceAddresses(AddressFamily family)
        {
            return System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()
                .SelectMany(adapter => adapter.GetIPProperties().UnicastAddresses).Select(ip => ip.Address)
                .Where(address => address.AddressFamily == family).Distinct();
        }

        private void OnAddressChanged(object sender, EventArgs args)
        {
            IPAddress[] addresses;
            try { addresses = InterfaceAddresses(Endpoint.AddressFamily).ToArray(); }
            catch (System.Net.NetworkInformation.NetworkInformationException) { return; }
            try { RefreshUdp(addresses, false); }
            catch (Exception error)
            {
                if (Volatile.Read(ref disposed) == 0)
                    failure.TrySetResult("Could not refresh DNS listener addresses. " + error.GetBaseException().Message);
            }
        }

        private void RefreshUdp(IEnumerable<IPAddress> addresses, bool starting)
        {
            lock (udp)
            {
                if (disposed != 0) return;
                var wanted = new HashSet<IPAddress>(addresses);
                foreach (var address in udp.Keys.Where(address => !wanted.Contains(address)).ToArray())
                {
                    var socket = udp[address].Socket;
                    udp.Remove(address);
                    socket.Dispose();
                }
                foreach (var address in wanted.Where(address => !udp.ContainsKey(address)))
                {
                    UdpClient socket = null;
                    try
                    {
                        socket = new UdpClient(address.AddressFamily);
                        var endpoint = new IPEndPoint(address, Endpoint.Port);
                        var bound = bindProtected?.Invoke(endpoint, false, 0, 0);
                        if (bound != null)
                        {
                            socket.Client.Dispose();
                            socket.Client = bound;
                        }
                        else
                        {
                            if (address.AddressFamily == AddressFamily.InterNetworkV6) socket.Client.DualMode = false;
                            socket.ExclusiveAddressUse = true;
                            socket.Client.Bind(endpoint);
                        }
                        udp.Add(address, (socket, null));
                        udp[address] = (socket, WatchLoop(ReceiveUdp(socket), address, socket));
                    }
                    catch (SocketException error) when ((!starting && bindProtected == null) ||
                        (observingInterfaces && error.SocketErrorCode == SocketError.AddressNotAvailable))
                    {
                        socket?.Dispose();
                    }
                    catch { socket?.Dispose(); throw; }
                }
                if (starting && udp.Count == 0) throw new SocketException((int)SocketError.AddressNotAvailable);
            }
        }

        private static bool MatchesEndpoint(IPEndPoint listener, IPEndPoint forwarder)
        {
            if (listener.Port != forwarder.Port) return false;
            var bind = listener.Address;
            var address = forwarder.Address.IsIPv4MappedToIPv6 ? forwarder.Address.MapToIPv4() : forwarder.Address;
            if (bind.Equals(address)) return true;
            return bind.AddressFamily == address.AddressFamily && IsWildcard(bind) &&
                (IPAddress.IsLoopback(address) || InterfaceAddresses(bind.AddressFamily).Contains(address));
        }

        public static void CheckForwarding(IPEndPoint endpoint, DnsServerSettings configuration, DnsServer[] listeners)
        {
            if (configuration.Forwarders.Any(forwarder => MatchesEndpoint(endpoint, forwarder)))
                throw new ArgumentException("A DNS listener cannot forward to itself.");
            var pending = new Queue<IPEndPoint>(configuration.Forwarders);
            var visited = new HashSet<DnsServer>();
            while (pending.Count != 0)
            {
                var forwarder = pending.Dequeue();
                if (MatchesEndpoint(endpoint, forwarder))
                    throw new ArgumentException("The DNS listeners would form a forwarding cycle.");
                foreach (var listener in listeners)
                    if (MatchesEndpoint(listener.Endpoint, forwarder) && visited.Add(listener))
                        foreach (var next in Volatile.Read(ref listener.settings).Forwarders)
                            pending.Enqueue(next);
            }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref disposed, 1) != 0) return;
            if (observingInterfaces) System.Net.NetworkInformation.NetworkChange.NetworkAddressChanged -= OnAddressChanged;
            quit.Cancel();
            tcp?.Stop();
            protectedTcp?.Dispose();
            released.Dispose();
            access?.Dispose();
            lock (udp)
            {
                foreach (var binding in udp.Values) binding.Socket.Dispose();
                udp.Clear();
            }
            quit.Dispose();
        }

        private async Task ReceiveUdp(UdpClient socket)
        {
            while (!stop.IsCancellationRequested)
            {
                UdpReceiveResult packet;
                try { packet = await socket.ReceiveAsync().ConfigureAwait(false); }
                catch (Exception error) when (stop.IsCancellationRequested && Client.IsQueryError(error)) { return; }
                catch (SocketException error) when (error.SocketErrorCode == SocketError.ConnectionReset) { continue; }
                if (udpSlots.Wait(0)) _ = ServeUdp(socket, packet);
            }
        }

        private async Task ServeUdp(UdpClient socket, UdpReceiveResult packet)
        {
            try
            {
                byte[] reply = await Answer(packet.Buffer, packet.RemoteEndPoint.Address, false, stop).ConfigureAwait(false);
                if (reply != null) await socket.SendAsync(reply, reply.Length, packet.RemoteEndPoint).ConfigureAwait(false);
            }
            catch (Exception error) when (Client.IsQueryError(error)) { }
            finally { udpSlots.Release(); }
        }

        private async Task AcceptTcp()
        {
            while (!stop.IsCancellationRequested)
            {
                TcpClient peer;
                try
                {
                    if (protectedTcp == null) peer = await tcp.AcceptTcpClientAsync().ConfigureAwait(false);
                    else
                    {
                        var accepted = await protectedTcp.AcceptAsync().ConfigureAwait(false);
                        peer = new TcpClient(accepted.AddressFamily);
                        peer.Client.Dispose();
                        peer.Client = accepted;
                    }
                }
                catch (Exception error) when (stop.IsCancellationRequested && (Client.IsQueryError(error) || error is InvalidOperationException)) { return; }
                catch (SocketException error) when (ShouldRetryTcpAccept(error.SocketErrorCode))
                {
                    if (error.SocketErrorCode != SocketError.ConnectionReset && error.SocketErrorCode != SocketError.ConnectionAborted)
                        await Task.Delay(100, stop).ConfigureAwait(false);
                    continue;
                }
                if (tcpSlots.Wait(0)) _ = ServeTcp(peer);
                else peer.Dispose();
            }
        }

        private static bool ShouldRetryTcpAccept(SocketError error)
        {
            switch (error)
            {
                case SocketError.ConnectionReset: case SocketError.ConnectionAborted: case SocketError.Interrupted:
                case SocketError.WouldBlock: case SocketError.TryAgain: case SocketError.TooManyOpenSockets:
                case SocketError.NoBufferSpaceAvailable: case SocketError.NetworkDown: case SocketError.NetworkReset:
                case SocketError.NetworkUnreachable: case SocketError.HostDown: case SocketError.HostUnreachable:
                    return true;
                default:
                    return false;
            }
        }

        private static bool IsRemote(ref IPAddress address)
        {
            if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
            return !IPAddress.IsLoopback(address);
        }

        private bool AddTcpClient(IPAddress address)
        {
            lock (tcpClients)
            {
                tcpClients.TryGetValue(address, out int count);
                if (count >= MaxTcpPerClient) return false;
                tcpClients[address] = count + 1;
                return true;
            }
        }

        private void RemoveTcpClient(IPAddress address)
        {
            lock (tcpClients)
            {
                if (--tcpClients[address] == 0) tcpClients.Remove(address);
            }
        }

        private async Task ServeTcp(TcpClient peer)
        {
            IPAddress counted = null;
            try
            {
                using (peer)
                using (stop.Register(peer.Dispose))
                using (var stream = peer.GetStream())
                {
                    IPAddress address = tcpAddress(peer);
                    if (IsRemote(ref address))
                    {
                        if (!AddTcpClient(address)) return;
                        counted = address;
                    }
                    var prefix = new byte[2];
                    while (!stop.IsCancellationRequested)
                    {
                        using (var idle = Client.QueryDeadline(stop, tcpQueryMs))
                        {
                            await Client.ReadExactly(stream, prefix, idle.Token).ConfigureAwait(false);
                            var query = new byte[(prefix[0] << 8) | prefix[1]];
                            if (query.Length < 12) return;
                            await Client.ReadExactly(stream, query, idle.Token).ConfigureAwait(false);
                            byte[] reply = await Answer(query, address, true, idle.Token).ConfigureAwait(false);
                            if (reply == null) return;
                            prefix[0] = (byte)(reply.Length >> 8);
                            prefix[1] = (byte)reply.Length;
                            await stream.WriteAsync(prefix, 0, 2, idle.Token).ConfigureAwait(false);
                            await stream.WriteAsync(reply, 0, reply.Length, idle.Token).ConfigureAwait(false);
                        }
                    }
                }
            }
            catch (Exception error) when (Client.IsQueryError(error) || stop.IsCancellationRequested && error is InvalidOperationException) { }
            finally
            {
                if (counted != null) RemoveTcpClient(counted);
                tcpSlots.Release();
            }
        }

        private sealed class Request
        {
            internal readonly byte[] Bytes;
            internal readonly ushort Id, Flags;
            internal ushort Type, Class;
            internal string Name;
            internal int QuestionEnd, UdpSize = 512, UdpSizeOffset, Version;
            internal bool Edns, Dnssec;
            internal bool Recursive { get { return (Flags & 0x100) != 0; } }

            internal Request(byte[] bytes)
            {
                Bytes = bytes;
                Id = (ushort)((bytes[0] << 8) | bytes[1]);
                Flags = (ushort)((bytes[2] << 8) | bytes[3]);
            }

            internal void Read()
            {
                var reader = new Client.Reader(Bytes) { Position = 4 };
                int questions = reader.U16(), answers = reader.U16(), authority = reader.U16(), additional = reader.U16();
                if (questions != 1 || answers != 0 || authority != 0 || additional > 1)
                    throw new InvalidDataException("Invalid DNS query counts.");
                Name = reader.Name();
                Type = reader.U16();
                Class = reader.U16();
                QuestionEnd = reader.Position;
                if (additional == 1)
                {
                    if (reader.Name() != "." || reader.U16() != 41) throw new InvalidDataException("Expected an EDNS OPT record.");
                    UdpSizeOffset = reader.Position;
                    int size = Math.Max(512, Math.Min((int)reader.U16(), MaxUdpPayload));
                    uint ttl = reader.U32();
                    int length = reader.U16();
                    if (length != reader.End - reader.Position) throw new InvalidDataException("Invalid OPT record length.");
                    while (reader.Position < reader.End)
                    {
                        reader.U16();
                        int option = reader.U16();
                        reader.Require(option);
                        reader.Position += option;
                    }
                    Edns = true;
                    UdpSize = size;
                    Version = (int)((ttl >> 16) & 255);
                    Dnssec = (ttl & 0x8000) != 0;
                }
                if (reader.Position != reader.End) throw new InvalidDataException("Trailing bytes in DNS query.");
            }
        }

        private sealed class LookupsBusyException : Exception { }

        // Takes one shared slot at the first upstream lookup and keeps it until the query is answered.
        private sealed class LookupBudget : IDisposable
        {
            private readonly SemaphoreSlim slots;
            private bool held;
            internal LookupBudget(SemaphoreSlim slots) { this.slots = slots; }
            internal void Begin()
            {
                if (held) return;
                if (!slots.Wait(0)) throw new LookupsBusyException();
                held = true;
            }
            public void Dispose() { if (held) slots.Release(); }
        }

        private async Task<byte[]> Answer(byte[] bytes, IPAddress address, bool viaTcp, CancellationToken cancel)
        {
            if (bytes.Length < 12 || (bytes[2] & 128) != 0) return null;
            var config = Volatile.Read(ref settings);
            bool available = config.Mode != "Authoritative";
            var query = new Request(bytes);
            bool remote = IsRemote(ref address);
            if (remote && config.ClientQueriesPerSecond > 0 && !clientLimit.Allow(address, config.ClientQueriesPerSecond))
            {
                // Echo the question when it can be read.
                try { query.Read(); }
                catch (InvalidDataException) { }
                return Encode(query, new Response { Rcode = 5 }, available, viaTcp);
            }
            if ((query.Flags & 0x7800) != 0) return Encode(query, new Response { Rcode = 4 }, available, viaTcp);
            try { query.Read(); }
            catch (InvalidDataException) { return Encode(query, new Response { Rcode = 1 }, available, viaTcp); }
            if (query.Version != 0) return Encode(query, new Response { Rcode = 16 }, available, viaTcp);
            if (query.Class != 1 || query.Type == 0 || query.Type == 41 || query.Type >= 249 && query.Type <= 254)
                return Encode(query, new Response { Rcode = 4 }, available, viaTcp);
            using (var budget = remote ? new LookupBudget(lookupSlots) : null)
            {
                try { return await AnswerQuery(query, config, available, viaTcp, cancel, budget).ConfigureAwait(false); }
                catch (LookupsBusyException) { return Encode(query, new Response { Rcode = 5 }, available, viaTcp); }
            }
        }

        private static async Task<byte[]> AnswerQuery(Request query, DnsServerSettings config, bool available,
            bool viaTcp, CancellationToken cancel, LookupBudget budget)
        {
            var local = config.Zone.Lookup(query.Name, query.Type);
            using (var deadline = Client.QueryDeadline(cancel, QueryTimeoutMs))
            {
                if (local != null)
                {
                    if (available && query.Recursive && IsReferral(local))
                        local = await ResolveDelegation(query.Name, query, config, local, deadline.Token, budget).ConfigureAwait(false) ??
                            new Response { Rcode = 2 };
                    await FollowLocalAlias(query, config, local, deadline.Token, budget).ConfigureAwait(false);
                    return Encode(query, local, available, viaTcp);
                }
                if (!available || !query.Recursive) return Encode(query, new Response { Rcode = 5 }, available, viaTcp);
                if (config.Mode == "Forward")
                {
                    budget?.Begin();
                    byte[] upstream = await Forward(query, config.Forwarders, deadline.Token).ConfigureAwait(false);
                    if (upstream != null)
                    {
                        if (!viaTcp && upstream.Length > query.UdpSize)
                            return Encode(query, new Response { Rcode = upstream[3] & 15 }, true, false, true);
                        return upstream;
                    }
                }
                else
                {
                    var resolved = await Resolve(query.Name, query.Type, query.Dnssec, config, deadline.Token, budget).ConfigureAwait(false);
                    if (resolved != null)
                    {
                        resolved.Authoritative = false;
                        resolved.Additional = Array.Empty<Record>();
                        return Encode(query, resolved, true, viaTcp);
                    }
                }
            }
            return Encode(query, new Response { Rcode = 2 }, available, viaTcp);
        }

        private static async Task FollowLocalAlias(Request query, DnsServerSettings config, Response result,
            CancellationToken stop, LookupBudget budget)
        {
            var alias = UnresolvedAlias(result, query.Type);
            if (alias == null) return;
            var chain = result.Answer.ToList();
            var seen = new HashSet<string>(StringComparer.Ordinal) { query.Name };
            string target = alias.Target;
            while (seen.Count < 16 && seen.Add(target))
            {
                var next = config.Zone.Lookup(target, query.Type);
                if (next != null && IsReferral(next))
                {
                    if (!query.Recursive || config.Mode == "Authoritative")
                    {
                        result.Answer = chain.ToArray();
                        result.Authority = next.Authority;
                        result.Additional = next.Additional;
                        return;
                    }
                    next = await ResolveDelegation(target, query, config, next, stop, budget).ConfigureAwait(false);
                    if (next == null) break;
                }
                if (next == null)
                {
                    if (!query.Recursive || config.Mode == "Authoritative")
                    {
                        result.Answer = chain.ToArray();
                        return;
                    }
                    next = await Resolve(target, query.Type, query.Dnssec, config, stop, budget).ConfigureAwait(false);
                    if (next == null) break;
                }
                chain.AddRange(next.Answer);
                if (next.CacheExpiresAt.HasValue && (!result.CacheExpiresAt.HasValue || next.CacheExpiresAt < result.CacheExpiresAt))
                    result.CacheExpiresAt = next.CacheExpiresAt;
                alias = UnresolvedAlias(next, query.Type);
                if (alias != null)
                {
                    target = alias.Target;
                    continue;
                }
                result.Answer = chain.ToArray();
                result.Rcode = next.Rcode;
                result.Authority = next.Authority;
                return;
            }
            result.Answer = Array.Empty<Record>();
            result.Authoritative = false;
            result.Rcode = 2;
        }

        private static Record UnresolvedAlias(Response reply, ushort type)
        {
            if (type == 5 || type == 255 || reply.Rcode != 0 || reply.Answer.Any(r => r.Code == type) ||
                reply.Authority.Any(r => r.Code == 6)) return null;
            return reply.Answer.LastOrDefault(r => r.Code == 5);
        }

        private static bool IsReferral(Response reply)
        {
            return !reply.Authoritative && reply.Answer.Length == 0 && reply.Authority.Any(r => r.Code == 2);
        }

        private static IEnumerable<IPEndPoint> DelegationAddresses(IEnumerable<Record> records, int port)
        {
            return records.Where(r => (r.Code == 1 || r.Code == 28) && r.WireData != null)
                .Select(r => new IPEndPoint(new IPAddress(r.WireData), port)).Distinct();
        }

        private static async Task<Response> ResolveDelegation(string name, Request query, DnsServerSettings config, Response referral,
            CancellationToken stop, LookupBudget budget)
        {
            string cut = referral.Authority.First(r => r.Code == 2).Name;
            var cached = config.Cache?.Read(name, query.Type, query.Dnssec, cut);
            if (cached != null)
            {
                cached.Authoritative = false;
                return cached;
            }
            var visited = new HashSet<string>();
            var roots = config.Roots ?? Client.PublicRoots();
            int port = roots[0].Port;
            async Task<(Response Reply, bool Local)> LookupAddress(string host, ushort type)
            {
                var local = config.Zone.Lookup(host, type);
                if (local != null && !IsReferral(local)) return (local, true);
                return (await Resolve(host, type, query.Dnssec, config, stop, budget).ConfigureAwait(false), false);
            }
            var walk = new Client.Walker(roots, config.Roots != null, false, query.Dnssec, stop, true,
                deferAliases: true, lookupAddress: LookupAddress, beforeLookup: budget == null ? null : new Action(budget.Begin));
            var response = await walk.Follow(name, query.Type, cut, DelegationAddresses(referral.Additional, port), visited, 0, 0).ConfigureAwait(false);
            if (response == null)
            {
                var hosts = referral.Authority.Where(r => r.Code == 2 && !Client.Walker.Within(r.Target, cut))
                    .Select(r => r.Target).Distinct(StringComparer.Ordinal);
                foreach (string host in hosts)
                {
                    foreach (ushort type in new ushort[] { 1, 28 })
                    {
                        var (addresses, _) = await LookupAddress(host, type).ConfigureAwait(false);
                        if (addresses == null || addresses.Rcode != 0) continue;
                        response = await walk.Follow(name, query.Type, cut, DelegationAddresses(addresses.Answer, port), visited, 0, 0).ConfigureAwait(false);
                        if (response != null) break;
                    }
                    if (response != null || stop.IsCancellationRequested) break;
                }
            }
            if (response != null)
            {
                config.Cache?.Write(name, query.Type, query.Dnssec, response, cut);
                response.Authoritative = false;
                response.Additional = Array.Empty<Record>();
            }
            return response;
        }

        private static async Task<Response> Resolve(string name, ushort type, bool dnssec, DnsServerSettings config,
            CancellationToken stop, LookupBudget budget)
        {
            if (config.Mode == "Recursive")
            {
                var resolved = await Client.Trace(name, type, false, dnssec, QueryTimeoutMs, config.Roots, stop, true,
                    config.Cache, budget == null ? null : new Action(budget.Begin)).ConfigureAwait(false);
                return resolved.Error == null ? resolved : null;
            }
            budget?.Begin();
            var result = await FirstReply(config.Forwarders,
                (upstream, token) => Client.Plain(upstream, name, type, false, true, dnssec, token, true),
                reply => reply.Rcode == 0 || reply.Rcode == 3, stop).ConfigureAwait(false);
            if (result == null || result.Rcode != 0 && result.Rcode != 3) return null;
            result.Authoritative = false;
            result.Answer = result.Answer.Where(r => r.WireData != null).ToArray();
            result.Authority = result.Authority.Where(r => r.WireData != null).ToArray();
            return result;
        }

        private static async Task<T> TryUpstream<T>(IPEndPoint upstream, Func<IPEndPoint, CancellationToken, Task<T>> send,
            CancellationToken token) where T : class
        {
            try
            {
                token.ThrowIfCancellationRequested();
                return await send(upstream, token).ConfigureAwait(false);
            }
            catch (Exception error) when (Client.IsQueryError(error)) { return null; }
        }

        private static async Task<T> FirstReply<T>(IPEndPoint[] endpoints, Func<IPEndPoint, CancellationToken, Task<T>> send,
            Func<T, bool> usable, CancellationToken token) where T : class
        {
            using (var race = CancellationTokenSource.CreateLinkedTokenSource(token))
            {
                var pending = endpoints.Select(upstream => TryUpstream(upstream, send, race.Token)).ToList();
                T fallback = null;
                try
                {
                    while (pending.Count != 0)
                    {
                        var finished = await Task.WhenAny(pending).ConfigureAwait(false);
                        pending.Remove(finished);
                        var reply = await finished.ConfigureAwait(false);
                        if (reply == null) continue;
                        if (usable(reply)) return reply;
                        if (fallback == null) fallback = reply;
                    }
                    return fallback;
                }
                finally { race.Cancel(); }
            }
        }

        private static Task<byte[]> Forward(Request query, IPEndPoint[] endpoints, CancellationToken stop)
        {
            return FirstReply(endpoints, async (upstream, token) =>
                {
                    ushort id = (ushort)RandomNumberGenerator.GetInt32(65536);
                    byte[] request = (byte[])query.Bytes.Clone();
                    request[0] = (byte)(id >> 8);
                    request[1] = (byte)id;
                    if (query.Edns)
                    {
                        request[query.UdpSizeOffset] = (byte)(query.UdpSize >> 8);
                        request[query.UdpSizeOffset + 1] = (byte)query.UdpSize;
                    }
                    var exchange = await Client.Exchange(upstream, request, query.Name, query.Type, id, token).ConfigureAwait(false);
                    byte[] reply = exchange.Bytes;
                    Client.CheckQuestion(reply, query.Name, query.Type, id, out ushort flags);
                    if ((flags & 0x200) != 0) return null;
                    reply[0] = (byte)(query.Id >> 8);
                    reply[1] = (byte)query.Id;
                    reply[2] = (byte)((reply[2] & 0xfa) | ((query.Flags >> 8) & 1));
                    reply[3] = (byte)((reply[3] & 0x0f) | 0x80 | (query.Flags & 0x10));
                    return reply;
                },
                reply =>
                {
                    int code = reply[3] & 15;
                    return code == 0 || code == 3;
                }, stop);
        }

        private static byte[] Encode(Request query, Response reply, bool available, bool viaTcp, bool truncated = false)
        {
            int limit = viaTcp ? 65535 : query.UdpSize;
            using (var stream = new MemoryStream())
            {
                int flags = 0x8000 | (query.Flags & 0x7910) | (available ? 0x80 : 0) |
                    (reply.Authoritative ? 0x400 : 0) | (truncated ? 0x200 : 0) | (reply.Rcode & 15);
                Client.Write16(stream, query.Id);
                Client.Write16(stream, flags);
                Client.Write16(stream, query.QuestionEnd == 0 ? 0 : 1);
                Client.Write16(stream, truncated ? 0 : reply.Answer.Length);
                Client.Write16(stream, truncated ? 0 : reply.Authority.Length);
                Client.Write16(stream, (truncated ? 0 : reply.Additional.Length) + (query.Edns ? 1 : 0));
                if (query.QuestionEnd > 0) stream.Write(query.Bytes, 12, query.QuestionEnd - 12);
                if (!truncated)
                {
                    var offsets = new Dictionary<string, int>(StringComparer.Ordinal);
                    int suffix = 0;
                    for (int offset = 12; offset < query.QuestionEnd - 4; offset += query.Bytes[offset] + 1)
                    {
                        if (query.Bytes[offset] == 0 || query.Bytes[offset] > 63) break;
                        offsets.Add(query.Name.Substring(suffix), offset);
                        suffix = query.Name.IndexOf('.', suffix) + 1;
                    }
                    DateTime now = DateTime.UtcNow;
                    foreach (var record in reply.Answer.Concat(reply.Authority).Concat(reply.Additional))
                    {
                        Client.WriteName(stream, record.Name, offsets);
                        Client.Write16(stream, record.Code);
                        Client.Write16(stream, 1);
                        uint ttl = (uint)record.Ttl;
                        if (reply.CacheExpiresAt.HasValue && record.ExpiresAt != default(DateTime))
                        {
                            DateTime expires = record.ExpiresAt < reply.CacheExpiresAt.Value ? record.ExpiresAt : reply.CacheExpiresAt.Value;
                            ttl = (uint)Math.Min(ttl, Math.Max(0, Math.Floor((expires - now).TotalSeconds)));
                        }
                        Client.Write32(stream, ttl);
                        Client.Write16(stream, record.WireData.Length);
                        stream.Write(record.WireData, 0, record.WireData.Length);
                        if (stream.Length + (query.Edns ? 11 : 0) > limit)
                            return Encode(query, reply, available, viaTcp, true);
                    }
                }
                if (query.Edns)
                {
                    stream.WriteByte(0);
                    Client.Write16(stream, 41);
                    Client.Write16(stream, MaxUdpPayload);
                    Client.Write32(stream, (uint)((reply.Rcode >> 4) << 24) | (query.Dnssec ? 0x8000u : 0));
                    Client.Write16(stream, 0);
                }
                return stream.ToArray();
            }
        }
    }
}
'@

function Initialize-DnsClient {
    if ($script:DnsClient) { return $script:DnsClient }
    $source = $script:DnsClientSource + [Environment]::NewLine +
        $script:NetworkInputSource.Replace('namespace NetworkTools', 'namespace NetworkTools.DnsClient')
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $hash = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($source)) }
    finally { $sha.Dispose() }
    $namespace = 'NetworkTools.DnsClient.D' + ([BitConverter]::ToString($hash, 0, 6) -replace '-', '')
    $compileLock = [string]::Intern($namespace)
    [Threading.Monitor]::Enter($compileLock)
    try {
        if (!("$namespace.Client" -as [type])) {
            Import-NetworkToolsCompiledType -Engine dns -TypeName "$namespace.Client" -TypeDefinition $source.Replace('namespace NetworkTools.DnsClient', "namespace $namespace")
        }
    } finally { [Threading.Monitor]::Exit($compileLock) }
    $script:DnsClient = "$namespace.Client" -as [type]
    $script:DnsClient
}

function Get-DnsLocalEndpoints {
    $addresses = if ($IsLinux) {
        foreach ($line in Get-Content -LiteralPath /etc/resolv.conf -ErrorAction SilentlyContinue) {
            if ($line -match '^\s*nameserver\s+([^\s#;]+)') { $Matches[1] }
        }
    } elseif ($IsWindows) {
        foreach ($adapter in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
            if ($adapter.OperationalStatus -eq 'Up') {
                foreach ($address in $adapter.GetIPProperties().DnsAddresses) {
                    $value = $address.ToString()
                    # Windows can report legacy IPv6 discovery addresses as DNS servers.
                    if ($value -notmatch '^fec0:0:0:ffff::[1-3](?:%\d+)?$') { $value }
                }
            }
        }
    }
    $seen = [Collections.Generic.HashSet[Net.IPAddress]]::new()
    foreach ($value in $addresses) {
        $address = $null
        if ([Net.IPAddress]::TryParse($value, [ref]$address) -and $seen.Add($address)) {
            [Net.IPEndPoint]::new($address, 53)
        }
    }
}

function Get-DnsSources {
    param ([string[]]$Server, [switch]$LocalOnly, [string]$Field = '-Server', [switch]$SyntaxOnly)

    if ($Server) { $Server = @($Server.ForEach({ $_.Trim() })) }
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    if (!$SyntaxOnly -and (!$Server -or $Server -contains 'local')) {
        $local = @(Get-DnsLocalEndpoints)
        if (!$local.Count) { [pscustomobject]@{ Name = 'Local'; Endpoint = $null; Uri = $null } }
        foreach ($endpoint in $local) {
            if (!$seen.Add($endpoint.ToString())) { continue }
            $label = if ($local.Count -eq 1) { 'Local' } else { "Local ($endpoint)" }
            [pscustomobject]@{ Name = $label; Endpoint = $endpoint; Uri = $null }
        }
    }
    if ($LocalOnly) { return }
    if (!$Server) {
        if ($SyntaxOnly) { return }
        [pscustomobject]@{ Name = 'Cloudflare'; Endpoint = $null; Uri = [uri]'https://cloudflare-dns.com/dns-query' }
        [pscustomobject]@{ Name = 'Google'; Endpoint = $null; Uri = [uri]'https://dns.google/dns-query' }
        [pscustomobject]@{ Name = 'Quad9'; Endpoint = $null; Uri = [uri]'https://dns.quad9.net/dns-query' }
        return
    }
    foreach ($source in $Server) {
        $value = $source
        if ($value -eq 'local') { continue }
        $uri = $null
        $endpoint = $null
        if ($value -match '^[a-z][a-z0-9+.-]*://') {
            $uri = ConvertTo-NetworkInput $value $Field -Uri
            if ($uri.Scheme -ne 'https' -or !$uri.Host -or $uri.UserInfo -or $uri.Fragment) {
                throw "$Field '$source' must be an HTTPS DNS URL without credentials or a fragment."
            }
            $value = $uri.AbsoluteUri
        } else {
            $hostText = $value
            $port = 53
            $parts = Split-NetworkEndpoint $value
            if ($parts.PortText) {
                $hostText = if ($parts.Bracketed) { "[$($parts.Host)]" } else { $parts.Host }
                if (![int]::TryParse($parts.PortText, [ref]$port) -or $port -lt 1 -or $port -gt 65535) {
                    throw "$Field '$source' has an invalid port. Use a port from 1 to 65535."
                }
            }
            $address = ConvertTo-NetworkInput $hostText $Field -AllowHostname
            if (!$address) { throw "$Field '$source' needs an IP address, optionally with a port, an HTTPS URL, or 'local'." }
            $endpoint = [Net.IPEndPoint]::new($address, $port)
            if ($hostText -ne $value) { $value = $endpoint.ToString() }
        }
        $identity = if ($endpoint) { $endpoint.ToString() } else { $value }
        if (!$seen.Add($identity)) { continue }
        [pscustomobject]@{ Name = $value; Endpoint = $endpoint; Uri = $uri }
    }
}

function Get-DnsQuestions {
    param ($Client, [string]$Name, [string]$Type, [string]$Selector, [string]$Service, [string]$Protocol, [switch]$Reverse)

    if ($Selector -and !$Type) { $Type = 'DKIM' }
    if ($Service -and !$Type) { $Type = 'SRV' }
    if ($Selector -and $Type -ne 'DKIM') { throw 'A selector requires a DKIM query.' }
    if (($Service -or $Protocol) -and $Type -ne 'SRV') { throw 'A service or protocol requires an SRV query.' }
    if ($Protocol -and !$Service) { throw 'Specify a service with the SRV protocol.' }
    if ($Reverse -and $Type -and $Type -ne 'PTR') { throw 'A reverse lookup queries PTR records.' }
    $ip = if ($Name -ne '.' -or $Reverse) {
        ConvertTo-NetworkInput $Name '-Name' -AllowHostname:(!$Reverse) -NoScope
    }
    if ($Reverse -or ($Type -eq 'PTR' -and $ip)) {
        $Name = $Client::ReverseName($Name)
        $Type = 'PTR'
    }
    $owner = $Client::Normalize($Name, !$ip)
    $suffix = if ($owner -ne '.') { $owner }
    $requests = if (!$Type) { 'A', 'AAAA', 'MX', 'NS', 'TXT', 'DMARC' } else { @($Type.ToUpperInvariant()) }
    foreach ($request in $requests) {
        $target = $owner
        $wire = $request
        $policy = switch ($request) {
            'SPF' { $wire = 'TXT'; 'SPF' }
            'DMARC' { $wire = 'TXT'; $target = $Client::Normalize("_dmarc.$suffix"); 'DMARC' }
            'DKIM' {
                if (!$Selector -or $Selector.TrimEnd('.') -notmatch '^[a-z0-9_-]+(?:\.[a-z0-9_-]+)*$') {
                    throw 'Enter a DKIM selector such as selector1.'
                }
                $wire = 'TXT'
                $target = $Client::Normalize("$($Selector.TrimEnd('.'))._domainkey.$suffix")
                'DKIM'
            }
            'TXT' {
                if ($owner -like '_dmarc.*') { 'DMARC' }
                elseif ($owner -like '*._domainkey.*') { 'DKIM' }
                else { 'SPF' }
            }
            'SRV' {
                if ($Service) {
                    if ($Service -notmatch '^_?[a-z0-9-]+$' -or ($Protocol -and $Protocol -notmatch '^_?[a-z0-9-]+$')) {
                        throw 'Enter a single SRV service and protocol label.'
                    }
                    $transport = if ($Protocol) { $Protocol.TrimStart('_') } else { 'tcp' }
                    $target = $Client::Normalize("_$($Service.TrimStart('_'))._$transport.$suffix")
                }
            }
        }
        $code = $Client::TypeCode($wire)
        [pscustomobject]@{ Name = $target; Type = $Client::TypeName($code); Request = $request; Code = $code; Policy = $policy }
    }
}

# Domain-verification TXT providers live in data/txt-verification-providers.v<N>.json. The copy shipped with the
# module is only an initial cache: lookups refresh a per-user cache from the repository when it is older than the TTL.
$script:DnsTxtProviderSchemaVersion = 1
$script:DnsTxtProviderBundledPath = Join-Path -Path $script:NetworkToolsRoot -ChildPath "data/txt-verification-providers.v$($script:DnsTxtProviderSchemaVersion).json"
$script:DnsTxtProviderUri = "https://raw.githubusercontent.com/stevenservo-hub/Network_Tools/main/data/txt-verification-providers.v$($script:DnsTxtProviderSchemaVersion).json"
$script:DnsTxtProviderMemo = $null
$script:DnsTxtProviderAttemptedAt = [datetime]::MinValue
$script:DnsTxtProviderUpgradeWarned = $false

function Get-DnsTxtProviderCachePath {
    Get-NetworkToolsCachePath "txt-verification-providers.v$($script:DnsTxtProviderSchemaVersion).json"
}

function Test-DnsTxtProviderAutoUpdateDisabled {
    $flag = $env:NETWORK_TOOLS_NO_AUTO_UPDATE
    [bool]($flag -and $flag -notmatch '^(?:0|false|no|off)$')
}

function Get-DnsTxtProviderTtl {
    $days = 0.0
    if ([double]::TryParse($env:NETWORK_TOOLS_UPDATE_TTL_DAYS, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$days) -and $days -ge 0 -and $days -le 3650) {
        return [timespan]::FromDays($days)
    }
    [timespan]::FromDays(7)
}

# Parses and validates provider data. Returns $null for anything this module version cannot safely use.
function ConvertFrom-DnsTxtProviderJson {
    param ([string]$Json)

    if ([string]::IsNullOrWhiteSpace($Json) -or $Json.Length -gt 262144) { return $null }
    try { $data = $Json | ConvertFrom-Json -ErrorAction Stop } catch { return $null }
    if ($data -isnot [pscustomobject]) { return $null }
    if ($data.schemaVersion -isnot [int] -and $data.schemaVersion -isnot [long]) { return $null }
    if ($data.schemaVersion -ne $script:DnsTxtProviderSchemaVersion) { return $null }
    # Older PowerShell 7 releases turn ISO date strings into DateTime values while parsing.
    $dateText = if ($data.updated -is [datetime]) { $data.updated.ToString('yyyy-MM-dd') } else { $data.updated }
    $updated = [datetime]::MinValue
    if ($dateText -isnot [string] -or ![datetime]::TryParseExact($dateText, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal, [ref]$updated)) { return $null }
    $latest = [int]$script:DnsTxtProviderSchemaVersion
    if ($null -ne $data.latestSchemaVersion) {
        if (($data.latestSchemaVersion -isnot [int] -and $data.latestSchemaVersion -isnot [long]) -or $data.latestSchemaVersion -lt $script:DnsTxtProviderSchemaVersion -or $data.latestSchemaVersion -gt 1000) { return $null }
        $latest = [int]$data.latestSchemaVersion
    }
    $entries = @($data.providers)
    if (!$entries.Count -or $entries.Count -gt 5000) { return $null }
    foreach ($entry in $entries) {
        if ($entry -isnot [pscustomobject]) { return $null }
        if ($entry.name -isnot [string] -or $entry.name -notmatch '^[\x20-\x7E]{1,80}$' -or $entry.name -ne $entry.name.Trim()) { return $null }
        if ($entry.match -isnot [string]) { return $null }
        if ($entry.value -isnot [string]) { return $null }
        switch -CaseSensitive ($entry.match) {
            { $_ -in 'exact', 'suffix', 'prefix' } { if ($entry.value -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$') { return $null } }
            'value-prefix' { if ($entry.value -notmatch '^[\x21-\x7E]{2,100}$') { return $null } }
            'regex' {
                if ($entry.value -notmatch '^[\x20-\x7E]{1,500}$' -or !(New-DnsTxtProviderRegex $entry.value)) { return $null }
            }
            # A new match type needs a new schema version, so an unknown type means the file isn't valid for this schema.
            default { return $null }
        }
    }
    [pscustomobject]@{ SchemaVersion = [int]$data.schemaVersion; LatestSchemaVersion = $latest; Updated = $updated; Providers = $entries }
}

function Read-DnsTxtProviderFile {
    param ([string]$Path)

    if (!$Path -or !(Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    try { ConvertFrom-DnsTxtProviderJson ([IO.File]::ReadAllText($Path)) } catch { $null }
}

# Regex entries run with a match timeout, and with the non-backtracking engine where .NET provides it (7.3+).
$script:DnsTxtProviderRegexTimeout = [timespan]::FromMilliseconds(100)
$script:DnsTxtProviderRegexOptions = [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant'
if ([Enum]::GetNames([Text.RegularExpressions.RegexOptions]) -contains 'NonBacktracking') {
    $script:DnsTxtProviderRegexOptions = $script:DnsTxtProviderRegexOptions -bor [Text.RegularExpressions.RegexOptions]'NonBacktracking'
}

function New-DnsTxtProviderRegex {
    param ([string]$Pattern)

    $options = $script:DnsTxtProviderRegexOptions
    try { return [regex]::new($Pattern, $options, $script:DnsTxtProviderRegexTimeout) }
    catch [NotSupportedException] {
        # The non-backtracking engine rejects a few constructs, such as lookarounds. Fall back to the timeout alone.
        $options = $options -band -bnot [Text.RegularExpressions.RegexOptions]'NonBacktracking'
        try { return [regex]::new($Pattern, $options, $script:DnsTxtProviderRegexTimeout) } catch { return $null }
    }
    catch { return $null }
}

function New-DnsTxtProviderIndex {
    param ($List)

    $index = @{
        Exact = @{}; Suffix = @{}; Prefix = [Collections.Generic.List[object]]::new()
        ValuePrefix = [Collections.Generic.List[object]]::new(); Regex = [Collections.Generic.List[object]]::new()
    }
    foreach ($entry in @($List.Providers)) {
        switch -CaseSensitive ($entry.match) {
            'regex' {
                $compiled = New-DnsTxtProviderRegex $entry.value
                if ($compiled) { $index.Regex.Add([pscustomobject]@{ name = $entry.name; Regex = $compiled }) }
            }
            'exact' { if (!$index.Exact.ContainsKey($entry.value)) { $index.Exact[$entry.value] = $entry.name } }
            'suffix' { if (!$index.Suffix.ContainsKey($entry.value)) { $index.Suffix[$entry.value] = $entry.name } }
            'prefix' { $index.Prefix.Add($entry) }
            'value-prefix' { $index.ValuePrefix.Add($entry) }
        }
    }
    $index
}

# Loads the bundled and cached lists (memoized on file timestamps) and picks the newer valid one.
function Get-DnsTxtProviderState {
    $bundledPath = $script:DnsTxtProviderBundledPath
    $cachePath = Get-DnsTxtProviderCachePath
    $stamps = foreach ($path in $bundledPath, $cachePath) {
        $item = Get-Item -LiteralPath $path -ErrorAction Ignore
        if ($item) { "$($item.LastWriteTimeUtc.Ticks):$($item.Length)" } else { '-' }
    }
    $key = "$bundledPath|$cachePath|$($stamps -join '|')"
    if ($script:DnsTxtProviderMemo -and $script:DnsTxtProviderMemo.Key -eq $key) { return $script:DnsTxtProviderMemo }

    $bundled = Read-DnsTxtProviderFile $bundledPath
    $cache = Read-DnsTxtProviderFile $cachePath
    $active = if ($cache -and (!$bundled -or $cache.Updated -ge $bundled.Updated)) { $cache } else { $bundled }
    $cacheItem = if ($cache) { Get-Item -LiteralPath $cachePath } else { $null }
    $newest = [datetime]::MinValue
    foreach ($candidate in $cacheItem.LastWriteTimeUtc, $bundled.Updated) {
        if ($candidate -and $candidate -gt $newest) { $newest = $candidate }
    }
    $latest = $script:DnsTxtProviderSchemaVersion
    foreach ($list in $bundled, $cache) { if ($list -and $list.LatestSchemaVersion -gt $latest) { $latest = $list.LatestSchemaVersion } }
    $script:DnsTxtProviderMemo = [pscustomobject]@{
        Key = $key; Active = $active; Index = New-DnsTxtProviderIndex $active
        FreshAsOf = $newest; LatestSchemaVersion = $latest
    }
    $script:DnsTxtProviderMemo
}

function Invoke-DnsTxtProviderFetch {
    param ([string]$Uri, [int]$TimeoutSec = 3,
        [Threading.CancellationToken]$StopToken = [Threading.CancellationToken]::None,
        [Parameter(DontShow)][Net.Http.HttpClient]$HttpClient)

    $http = $HttpClient
    if (!$http) {
        $handler = [Net.Http.HttpClientHandler]::new()
        $handler.AllowAutoRedirect = $false
        $handler.AutomaticDecompression = [Net.DecompressionMethods]'GZip, Deflate'
        $http = [Net.Http.HttpClient]::new($handler)
    }
    $limit = [Threading.CancellationTokenSource]::CreateLinkedTokenSource($StopToken)
    $limit.CancelAfter([timespan]::FromSeconds($TimeoutSec))
    $response = $null
    try {
        $token = $limit.Token
        $pending = $http.GetAsync($Uri, [Net.Http.HttpCompletionOption]::ResponseHeadersRead, $token)
        # Let hosts without PipelineStopToken interrupt an in-flight download too.
        while (!$pending.IsCompleted -and !$token.IsCancellationRequested) { Start-Sleep -Milliseconds 20 }
        if (!$pending.IsCompleted) { $token.ThrowIfCancellationRequested() }
        $response = $pending.GetAwaiter().GetResult()
        [void]$response.EnsureSuccessStatusCode()
        $stream = $response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
        $output = [IO.MemoryStream]::new()
        try {
            $buffer = [byte[]]::new(16KB)
            while ($true) {
                $pending = $stream.ReadAsync($buffer, 0, $buffer.Length, $token)
                while (!$pending.IsCompleted -and !$token.IsCancellationRequested) { Start-Sleep -Milliseconds 20 }
                if (!$pending.IsCompleted) { $token.ThrowIfCancellationRequested() }
                $count = $pending.GetAwaiter().GetResult()
                if (!$count) { break }
                if ($output.Length + $count -gt 262144) { throw 'The downloaded provider list exceeds 256 KiB.' }
                $output.Write($buffer, 0, $count)
            }
            $token.ThrowIfCancellationRequested()
            [Text.Encoding]::UTF8.GetString($output.ToArray())
        } finally {
            $output.Dispose()
            $stream.Dispose()
        }
    } finally {
        if ($response) { $response.Dispose() }
        if (!$HttpClient) { $http.Dispose() }
        $limit.Dispose()
    }
}

# Downloads the provider list for the supported schema, validates it, and replaces the cache. Throws on any failure.
function Invoke-DnsTxtProviderUpdate {
    param ([int]$TimeoutSec = 3, [Threading.CancellationToken]$StopToken = [Threading.CancellationToken]::None)

    $StopToken.ThrowIfCancellationRequested()
    $cachePath = Get-DnsTxtProviderCachePath
    $script:DnsTxtProviderAttemptedAt = [datetime]::UtcNow
    # The attempt marker keeps an unreachable network from costing a timeout in every new session.
    Save-NetworkToolsUserFile "$cachePath.attempt" ([datetime]::UtcNow.ToString('o'))

    $json = Invoke-DnsTxtProviderFetch -Uri $script:DnsTxtProviderUri -TimeoutSec $TimeoutSec -StopToken $StopToken
    $StopToken.ThrowIfCancellationRequested()
    $list = ConvertFrom-DnsTxtProviderJson $json
    if (!$list) { throw "The downloaded provider list is not valid for schema version $($script:DnsTxtProviderSchemaVersion)." }
    $StopToken.ThrowIfCancellationRequested()
    Save-NetworkToolsUserFile $cachePath $json
    [pscustomobject]@{
        Path = $cachePath; SchemaVersion = $list.SchemaVersion; LatestSchemaVersion = $list.LatestSchemaVersion
        Updated = $list.Updated.ToString('yyyy-MM-dd'); Providers = @($list.Providers).Count
    }
}

function Get-DnsTxtProviderIndex {
    param ([switch]$NoUpdate, [Threading.CancellationToken]$StopToken = [Threading.CancellationToken]::None)

    if ($StopToken.IsCancellationRequested) { return }
    $state = Get-DnsTxtProviderState
    if (!$NoUpdate -and !(Test-DnsTxtProviderAutoUpdateDisabled)) {
        $now = [datetime]::UtcNow
        $stale = $now - $state.FreshAsOf -gt (Get-DnsTxtProviderTtl)
        if ($stale -and $now - $script:DnsTxtProviderAttemptedAt -gt [timespan]::FromHours(1)) {
            $attempt = Get-Item -LiteralPath "$(Get-DnsTxtProviderCachePath).attempt" -ErrorAction Ignore
            if (!$attempt -or $now - $attempt.LastWriteTimeUtc -gt [timespan]::FromHours(1)) {
                try { $null = Invoke-DnsTxtProviderUpdate -StopToken $StopToken }
                catch {
                    if (!$StopToken.IsCancellationRequested) { Write-Verbose "TXT provider list update skipped: $($_.Exception.Message)" }
                }
                if ($StopToken.IsCancellationRequested) { return }
                $state = Get-DnsTxtProviderState
            }
        }
    }
    if ($state.LatestSchemaVersion -gt $script:DnsTxtProviderSchemaVersion -and !$script:DnsTxtProviderUpgradeWarned) {
        $script:DnsTxtProviderUpgradeWarned = $true
        Write-Warning 'A newer version of Network-Tools is available with updated domain-verification vendor data. This session keeps using the compatible vendor list. Update the module to get the newer list.'
    }
    $state.Index
}

function Update-DnsTxtProviderList {
    <#
    .SYNOPSIS
    Refresh the domain-verification TXT provider list from the Network_Tools repository.
    .DESCRIPTION
    Downloads the provider list for the schema version this module supports from the repository's main branch,
    validates it, and replaces the per-user cache. The cache is also refreshed automatically by Invoke-DnsQuery
    when it is older than 7 days (NETWORK_TOOLS_UPDATE_TTL_DAYS changes the interval). Set
    NETWORK_TOOLS_NO_AUTO_UPDATE=1 to turn the automatic refresh off. This command always refreshes.
    .PARAMETER TimeoutSec
    Seconds to wait for the download.
    .EXAMPLE
    Update-DnsTxtProviderList
    #>
    [CmdletBinding()]
    param ([ValidateRange(1, 120)][int]$TimeoutSec = 10)

    try { Invoke-DnsTxtProviderUpdate -TimeoutSec $TimeoutSec }
    catch { throw "Could not update the TXT provider list: $($_.Exception.Message)" }
}

function Find-DnsTxtProvider {
    param ($Index, [string]$Text, [string]$Key, [bool]$HasValue)

    if ($HasValue) {
        if ($Index.Exact.ContainsKey($Key)) { return $Index.Exact[$Key] }
        if ($Key -match '^(?<base>[a-z0-9-]+)-[a-z0-9]+$' -and $Index.Suffix.ContainsKey($Matches.base)) { return $Index.Suffix[$Matches.base] }
        foreach ($entry in $Index.Prefix) {
            if ($Key.StartsWith($entry.value, [StringComparison]::OrdinalIgnoreCase)) { return $entry.name }
        }
    }
    foreach ($entry in $Index.ValuePrefix) {
        if ($Text.StartsWith($entry.value, [StringComparison]::OrdinalIgnoreCase)) { return $entry.name }
    }
    foreach ($entry in $Index.Regex) {
        try { if ($entry.Regex.IsMatch($Text)) { return $entry.name } }
        catch [Text.RegularExpressions.RegexMatchTimeoutException] { }
    }
}

function Set-DnsTxtClassification {
    param ($Record, [string]$QuestionName, $ProviderIndex)

    $text = $Record.Text.Trim()
    $owners = @($Record.Name, $QuestionName)
    $kind = switch -Regex ($text) {
        '^v=spf1(?: |$)' { 'SPF'; break }
        '(?:^|;)\s*v\s*=\s*DMARC1(?:\s*;|\s*$)' {
            if ($owners -match '(?:^|\.)_report\._dmarc\.') { 'DMARC reporting authorization' }
            else { 'DMARC' }
            break
        }
        '^v\s*=\s*DKIM1(?:\s*;|\s*$)' { 'DKIM'; break }
        '^v\s*=\s*STSv1(?:\s*;|\s*$)' { 'MTA-STS'; break }
        '^v\s*=\s*TLSRPTv1(?:\s*;|\s*$)' { 'SMTP TLS reporting'; break }
        '^v\s*=\s*BIMI1(?:\s*;|\s*$)' { 'BIMI'; break }
    }
    if (!$kind -and ($owners -match '(?:^|\.)_domainkey\.') -and $text -match '(?:^|;)\s*p\s*=') { $kind = 'DKIM' }
    if ($kind) { $Record.TxtKind = $kind; return }

    $key, $value = $text -split '=', 2
    $key = $key.Trim()
    if (!$ProviderIndex) { $ProviderIndex = Get-DnsTxtProviderIndex }
    $provider = Find-DnsTxtProvider $ProviderIndex $text $key ($value -match '\S')
    if (!$provider) {
        if (($owners -match '^_acme-challenge\.') -and $text -cmatch '^[A-Za-z0-9_-]{43}$') { $provider = 'ACME DNS-01' }
        elseif ($owners -match '^_github-pages-challenge-[^.]+\.') { $provider = 'GitHub Pages' }
        elseif ($owners -match '^_github-challenge-[^.]+\.') { $provider = 'GitHub' }
        elseif ($owners -match '^_amazonses\.') { $provider = 'Amazon SES' }
    }
    if ($provider) {
        $Record.TxtKind = 'Domain verification'
        $Record.TxtLabel = $provider
    } elseif ($value -match '\S' -and $key -match '^(?:(?:[a-z0-9][a-z0-9_-]*[-_])?(?:domain|site)[-_])?verification$') {
        $Record.TxtKind = 'Possible verification'
    } else {
        $Record.TxtKind = 'Other TXT'
    }
}

function Get-DnsPolicyChecks {
    param ($Client, [string]$Policy, [string[]]$Texts, [switch]$Required)

    if ($Policy -eq 'SPF') { $Texts = @($Texts.Where({ $_ -match '^v=spf1(?: |$)' })) }
    if ($Policy -eq 'DMARC') { $Texts = @($Texts.Where({ $_ -cmatch '(?:^|;)\s*v\s*=\s*DMARC1(?:\s*;|\s*$)' })) }
    if (!$Texts.Count) {
        if ($Required) { "No $Policy record found at this name." }
        return
    }
    $issues = [Collections.Generic.List[string]]::new()
    if ($Texts.Count -gt 1) { $issues.Add("Found $($Texts.Count) $Policy records. Publish one at this name.") }
    foreach ($record in $Texts) {
        if ($Policy -eq 'SPF') {
            $terms = @($record -split ' +' | Select-Object -Skip 1)
            $modifiers = @($terms.Where({ $_ -match '^[a-z][a-z0-9_.-]*=' }))
            $mechanisms = @($terms.Where({ $_ -and $_ -notmatch '^[a-z][a-z0-9_.-]*=' }))
            foreach ($duplicate in $modifiers | ForEach-Object { ($_ -split '=',2)[0] } | Group-Object | Where-Object Count -gt 1) {
                $issues.Add("SPF modifier '$($duplicate.Name)' appears more than once.")
            }
            foreach ($term in $mechanisms) {
                if ($term -notmatch '^[+?~-]?(?:all$|(?:include|exists|ip4|ip6):[^ ]+$|(?:a|mx)(?:[:/][^ ]+)?$|ptr(?::[^ ]+)?$)') {
                    $issues.Add("Invalid or unknown SPF mechanism '$term'.")
                }
                if ($term -match '^[+?~-]?ip([46]):([^/]+)(?:/([0-9]+))?$') {
                    $family = $Matches[1]; $address = $Matches[2]; $prefix = $Matches[3]
                    $parsed = $null
                    $validIp = [Net.IPAddress]::TryParse($address, [ref]$parsed)
                    $bits = if ($family -eq '4') { 32 } else { 128 }
                    if (!$validIp -or $parsed.GetAddressBytes().Length * 8 -ne $bits -or ($prefix -and [double]$prefix -gt $bits)) {
                        $issues.Add("Invalid SPF address or prefix '$term'.")
                    }
                }
            }
            if ($mechanisms -contains '+all' -or $mechanisms -contains 'all') { $issues.Add('An unqualified all or +all authorizes every sender that reaches it.') }
            if ($mechanisms -match '^[+?~-]?ptr(?:$|:)') { $issues.Add('The SPF ptr mechanism is discouraged.') }
            if (@($mechanisms -match '^[+?~-]?(?:include|a|mx|ptr|exists)(?:[:/]|$)').Count + @($modifiers -match '^redirect=').Count -gt 10) {
                $issues.Add('More than 10 terms can trigger DNS lookups before following includes and redirects.')
            }
            continue
        }

        $tags = [Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
        foreach ($part in $record -split ';') {
            if (!$part.Trim()) { continue }
            if ($part -cnotmatch '^\s*([a-zA-Z][a-zA-Z0-9_]*)\s*=\s*(.*?)\s*$') { $issues.Add("Malformed $Policy tag '$part'."); continue }
            $key = $Matches[1]; $value = $Matches[2]
            if ($tags.Contains($key)) { $issues.Add("Duplicate $Policy tag '$key'."); continue }
            $tags.Add($key, $value)
        }
        if ($Policy -eq 'DMARC') {
            if (@($tags.Keys)[0] -cne 'v' -or $tags['v'] -cne 'DMARC1') { $issues.Add('The DMARC record must begin with v=DMARC1.') }
            if (!$tags.Contains('p')) { $issues.Add('No p= policy is declared. Receivers can treat it as p=none under RFC 9989.') }
            foreach ($key in 'p','sp','np') {
                if ($tags.Contains($key) -and $tags[$key] -cnotin 'none','quarantine','reject') { $issues.Add("DMARC $key must be none, quarantine, or reject.") }
            }
            foreach ($key in 'adkim','aspf') {
                if ($tags.Contains($key) -and $tags[$key] -cnotin 'r','s') { $issues.Add("DMARC $key must be r (relaxed) or s (strict).") }
            }
            if ($tags.Contains('t') -and $tags['t'] -cnotin 'y','n') { $issues.Add('DMARC t must be y or n.') }
            if ($tags.Contains('pct')) { $issues.Add('The pct tag was retired in RFC 9989. Older receivers may still use it.') }
        } else {
            if ($tags.Contains('v') -and (@($tags.Keys)[0] -cne 'v' -or $tags['v'] -cne 'DKIM1')) { $issues.Add('If present, v=DKIM1 must be the first tag.') }
            if (!$tags.Contains('p')) { $issues.Add('The DKIM key record is missing p=.'); continue }
            if (!$tags['p']) { $issues.Add('An empty p= revokes this DKIM key.'); continue }
            $algorithm = if ($tags.Contains('k')) { $tags['k'] } else { 'rsa' }
            $issue = $Client::DkimKeyIssue($tags['p'], $algorithm)
            if ($issue) { $issues.Add($issue) }
        }
    }
    if ($issues.Count) { $issues | Select-Object -Unique }
    else { "No issues found in the $Policy record checks." }
}

function Format-DnsQueryReport {
    param ($Result)

    $lines = [Collections.Generic.List[string]]::new()
    if ($Result.Dnssec) { $lines.Add(';; DNSSEC requested. The resolver reports validation with AD.') }
    foreach ($question in $Result.Queries) {
        if ($lines.Count) { $lines.Add('') }
        $label = if ($question.Request -ne $question.Type) { " ($($question.Request))" }
        $missing = if ($question.Missing) { "  |  $($question.Missing) source(s) unavailable" }
        $lines.Add(";; $($question.Name) IN $($question.Type)$label  |  $($question.Comparison)$missing")
        if ($question.Explanation) { $lines.Add(";; $($question.Explanation)") }
        foreach ($reply in $question.Responses) {
            $latency = if ($null -ne $reply.LatencyMs) { " · $($reply.LatencyMs) ms" }
            $ttl = if ($null -ne $reply.Ttl) { " · TTL $($reply.Ttl)s" }
            $transport = if ($reply.Transport) { " · $($reply.Transport) $($reply.Server)" }
            $flags = if ($reply.Flags) { " · $($reply.Flags)" }
            $lines.Add(";; $($reply.Resolver) · $($reply.Status)$transport$latency$ttl$flags")
            if ($reply.Error) { $lines.Add("   $($reply.Error)") }
            foreach ($step in $reply.Trace) {
                $lines.Add("   $($step.Server) $($step.Transport)  $($step.Name) $($step.Type)  $($step.Status) $($step.Detail)".TrimEnd())
            }
            foreach ($section in 'Answer','Authority','Additional') {
                if (!$reply.$section.Count) { continue }
                $lines.Add("   $section")
                foreach ($record in $reply.$section) {
                    $marker = if ($record.Different) { '*' } else { ' ' }
                    $lines.Add(" $marker $($record.Name)`t$($record.Ttl)`t$($record.Class)`t$($record.Type)`t$($record.Data)")
                }
            }
            foreach ($check in $reply.Checks) { $lines.Add("   $check") }
            if ($reply.SpfReferences.Count) { $lines.Add('   SPF references') }
            foreach ($ref in $reply.SpfReferences) {
                $indent = '     ' + ('  ' * $ref.Depth)
                $ttl = if ($null -ne $ref.Ttl) { " · TTL $($ref.Ttl)s" }
                $errorDetail = if ($ref.Error) { " · $($ref.Error)" }
                $lines.Add("$indent$($ref.Parent) $($ref.Term) · $($ref.Status)$ttl$errorDetail")
                foreach ($policy in $ref.Policies) { $lines.Add("$indent  $policy") }
            }
            if ($reply.SpfReferencesTruncated) { $lines.Add('   SPF reference display limit reached.') }
        }
        if ($question.Comparison -eq 'Different') { $lines.Add(';; * Answer record is absent from at least one reply.') }
    }
    $lines -join [Environment]::NewLine
}

function Invoke-DnsQuery {
    <#
    .SYNOPSIS
    Query DNS records and compare resolver answers.
    .DESCRIPTION
    Compare each configured local DNS server with Cloudflare, Google, and Quad9 over HTTPS. With no Type,
    query A, AAAA, MX, NS and TXT at Name, plus DMARC. Default comparisons send Name to public resolvers.
    Use LocalOnly for internal names. SPF queries follow literal include and redirect targets through the same source.
    Trace follows delegations from the public root servers.
    Press Ctrl+C to cancel pending queries without waiting for the resolver timeout.
    .PARAMETER Type
    An RR type, a numeric type such as TYPE257, or the SPF, DKIM, DMARC and SRV shortcuts.
    .PARAMETER Server
    Query only these sources. Use an IP address, IP and port, HTTPS URL, or local.
    .PARAMETER Selector
    DKIM selector. Queries TXT at selector._domainkey.Name.
    .PARAMETER Service
    SRV service. Queries _service._protocol.Name. Protocol defaults to tcp.
    .PARAMETER Dnssec
    Set the DNSSEC OK flag and display the responding resolver's AD bit.
    .PARAMETER NoUpdate
    Do not refresh the domain-verification vendor list from the repository during this query. The bundled or cached
    list is used instead. Set NETWORK_TOOLS_NO_AUTO_UPDATE=1 to turn the refresh off for every query.
    .PARAMETER AsObject
    Return the questions, per-resolver replies and the next refresh time as an object.
    .EXAMPLE
    Invoke-DnsQuery example.org MX
    .EXAMPLE
    Invoke-DnsQuery example.org DKIM -Selector selector1 -LocalOnly
    .EXAMPLE
    Invoke-DnsQuery example.org A -Trace -Dnssec
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory, Position = 0)][ValidateNotNullOrEmpty()][string]$Name,
        [Parameter(Position = 1)][string]$Type,
        [ValidateCount(1, 8)][ValidateNotNullOrEmpty()][string[]]$Server,
        [string]$Selector,
        [string]$Service,
        [string]$Protocol,
        [switch]$Reverse,
        [switch]$LocalOnly,
        [switch]$Tcp,
        [switch]$Dnssec,
        [Alias('Iterative')][switch]$Trace,
        [ValidateRange(100, 60000)][int]$TimeoutMs = 4000,
        [switch]$NoUpdate,
        [switch]$AsObject,
        [Parameter(DontShow)][Threading.CancellationToken]$StopToken = [Threading.CancellationToken]::None
    )

    if (($Server -and $LocalOnly) -or ($Trace -and ($Server -or $LocalOnly))) {
        throw 'Choose one of Server, LocalOnly, or Trace.'
    }
    if ($Trace -and !$PSBoundParameters.ContainsKey('TimeoutMs')) { $TimeoutMs = 12000 }
    $client = Initialize-DnsClient
    $questions = @(Get-DnsQuestions $client $Name.Trim() $Type.Trim() $Selector $Service $Protocol -Reverse:$Reverse)
    $sources = if ($Trace) { @{ Name = 'Root trace'; Endpoint = $null; Uri = $null } }
    else { @(Get-DnsSources -Server $Server -LocalOnly:$LocalOnly) }
    $pipelineStopToken = Get-NetworkToolsPipelineStopToken $PSCmdlet
    $cancel = [Threading.CancellationTokenSource]::CreateLinkedTokenSource($StopToken, $pipelineStopToken)
    try {
        $pending = @(foreach ($question in $questions) {
            $tasks = foreach ($source in $sources) {
                if ($cancel.IsCancellationRequested) { return }
                $client::Inspect($source.Name, $source.Endpoint, $source.Uri, $question.Name, $question.Code,
                    $Tcp, $Dnssec, $Trace, ($question.Policy -eq 'SPF'), $TimeoutMs, $cancel.Token)
            }
            @{ Question = $question; Tasks = @($tasks) }
        })
        $batch = [Threading.Tasks.Task]::WhenAll([Threading.Tasks.Task[]]@($pending.Tasks))
        while (!$batch.IsCompleted -and !$cancel.IsCancellationRequested) { Start-Sleep -Milliseconds 20 }
        if ($cancel.IsCancellationRequested) { return }

        $refreshAt = $null
        $providerIndex = $null
        $results = @(foreach ($entry in $pending) {
            $question = $entry.Question
            $explanation = $null
            $responses = @(foreach ($task in $entry.Tasks) {
                if ($cancel.IsCancellationRequested) { return }
                $reply = $task.GetAwaiter().GetResult()
                foreach ($reading in @($reply) + $reply.SpfReferences) {
                    if ($null -eq $reading.ExpiresAt) { continue }
                    $expiry = if ($reading.Ttl -eq 0) { $reading.ExpiresAt.AddSeconds(1) } else { $reading.ExpiresAt }
                    if ($null -eq $refreshAt -or $expiry -lt $refreshAt) { $refreshAt = $expiry }
                }
                foreach ($record in $reply.Answer) {
                    if ($cancel.IsCancellationRequested) { return }
                    if ($record.Type -eq 'TXT' -and $record.Class -eq 'IN') {
                        if (!$providerIndex) {
                            $providerIndex = Get-DnsTxtProviderIndex -NoUpdate:$NoUpdate -StopToken $cancel.Token
                            if ($cancel.IsCancellationRequested) { return }
                        }
                        Set-DnsTxtClassification $record $question.Name $providerIndex
                    }
                }
                if ($question.Policy -and !$reply.Error -and $reply.Status -in 'NOERROR','NXDOMAIN','NODATA') {
                    $texts = @($reply.Answer.Where({ $_.Type -eq 'TXT' }) | ForEach-Object Text)
                    $reply.Checks = @(Get-DnsPolicyChecks $client $question.Policy $texts -Required:($question.Request -ne 'TXT' -or $question.Policy -ne 'SPF'))
                    if ($question.Request -eq 'SPF') {
                        $reply.Answer = @($reply.Answer.Where({ $_.Type -ne 'TXT' -or $_.Text -match '^v=spf1(?: |$)' }))
                        if ($reply.Status -eq 'NOERROR' -and !$reply.Answer.Where({ $_.Type -eq 'TXT' }).Count) { $reply.Status = 'NO SPF' }
                    }
                }
                $reply
            })
            if ($question.Request -eq 'SPF' -or ($question.Policy -eq 'SPF' -and $responses.Where({ $_.Checks.Count }).Count)) {
                $explanation = 'SPF lists permitted senders for the envelope domain. A final -all requests fail and ~all requests softfail. Reference lookups show the published policies. Evaluating a message also requires the sender IP.'
            } elseif ($question.Policy -eq 'DKIM') {
                $explanation = 'DKIM publishes a public key under a selector. A mail receiver uses the key to verify a signature on a message.'
            } elseif ($question.Policy -eq 'DMARC') {
                $explanation = 'DMARC checks alignment with the From domain through SPF or DKIM. The p= tag tells receivers to monitor, quarantine, or reject failures. This query checks the exact name. Receivers may discover policy at a parent domain.'
            } elseif ($question.Type -eq 'SRV') {
                $explanation = 'SRV lists service priority, weight, port, and target. Lower priorities are tried first. Weight applies within a priority. A dot target means the service is unavailable.'
            }
            [pscustomobject]@{
                Name = $question.Name; Type = $question.Type; Request = $question.Request; Explanation = $explanation
                Comparison = $client::Compare($responses); Missing = @($responses.Where({ $_.Error })).Count; Responses = $responses
            }
        })
        $finished = [datetime]::UtcNow
        $result = [pscustomobject]@{ Name = $Name; Time = $finished; RefreshAt = ($refreshAt ?? $finished.AddSeconds(30)); Dnssec = [bool]$Dnssec; Queries = $results }
        if ($cancel.IsCancellationRequested) { return }
        if ($AsObject) { $result } else { Format-DnsQueryReport $result }
    } finally {
        $cancel.Cancel()
        $cancel.Dispose()
    }
}

#endregion DNS client

#region DNS server

function New-DnsServerSettings {
    param ([string]$Mode, [string[]]$ZoneText = @(), [string[]]$Forwarder, [object]$ClientQueriesPerSecond = 100)

    # PowerShell turns empty, null and Boolean values into numbers. Only a real 0 may turn the limit off.
    $limit = if ($ClientQueriesPerSecond -isnot [bool] -and "$ClientQueriesPerSecond".Trim()) { $ClientQueriesPerSecond -as [double] }
    if ($null -eq $limit -or $limit -lt 0 -or $limit -gt 100000 -or $limit -ne [Math]::Truncate($limit)) {
        throw 'Enter 1 to 100000 queries per second per client, or 0 for no limit.'
    }
    if ($Mode -ne 'Forward' -and $Forwarder) { throw 'Forwarders require Forward mode.' }
    $endpoints = [Collections.Generic.List[Net.IPEndPoint]]::new()
    if ($Mode -eq 'Forward') {
        if (!$Forwarder) { $Forwarder = @('local') }
        foreach ($source in @(Get-DnsSources -Server $Forwarder -Field '-Forwarder')) {
            if ($source.Uri) { throw 'DNS server forwarders use IP addresses and optional ports.' }
            if ($source.Endpoint) { $endpoints.Add($source.Endpoint) }
        }
    }
    $client = Initialize-DnsClient
    $settingsType = "$($client.Namespace).DnsServerSettings" -as [type]
    try { $settingsType::new($Mode, $ZoneText, $endpoints.ToArray(), $null, [int]$limit) }
    catch [Management.Automation.MethodInvocationException] {
        $detail = $_.Exception.InnerException
        if ($detail -is [ArgumentException] -or $detail -is [FormatException]) { throw $detail.Message }
        throw
    }
}

function Start-DnsServerListener {
    param ([Net.IPAddress]$ListenAddress, [int]$Port, $Settings, $ElevationGrant, [switch]$NoElevationPrompt)

    $serverType = "$($Settings.GetType().Namespace).DnsServer" -as [type]
    $lease = $null
    try {
        $lease = New-NetworkToolsProtectedPortLease $Port $ElevationGrant -NoElevationPrompt:$NoElevationPrompt
        if ($lease) {
            $factory = $lease.LinuxDnsSocketFactory([Net.IPEndPoint]::new($ListenAddress, $Port))
            $serverType::new($ListenAddress, $Port, $Settings, $factory, $lease, $lease.StopRequested, [Func[string]]$lease.GetStopReason)
        } else { $serverType::new($ListenAddress, $Port, $Settings) }
    }
    catch {
        if ($lease) { $lease.Dispose() }
        if ($_.Exception.InnerException -is [ArgumentException]) { throw $_.Exception.InnerException.Message }
        $errorDetails = $_.Exception.GetBaseException()
        if ($errorDetails -isnot [Net.Sockets.SocketException]) { throw }
        $endpoint = [Net.IPEndPoint]::new($ListenAddress, $Port)
        throw "Could not bind DNS over UDP and TCP at $endpoint. $($errorDetails.Message)"
    }
}

function Invoke-DnsServer {
    <#
    .SYNOPSIS
    Listen for DNS queries over UDP and TCP until stopped.
    .DESCRIPTION
    Serve DNS zones or individual overrides, and optionally forward unmatched queries or resolve them from the roots.
    Press Ctrl+C to stop the listener.
    .PARAMETER ListenAddress
    IPv4 or IPv6 address of the local interface. Defaults to 127.0.0.1.
    .PARAMETER Port
    UDP and TCP port. Defaults to 53.
    .PARAMETER Mode
    Forward uses DNS forwarders, Recursive starts at the public root servers, and Authoritative serves local records only.
    .PARAMETER Forwarder
    DNS IP addresses with optional ports, or local to use the system DNS servers. Defaults to local in Forward mode.
    .PARAMETER ZoneFile
    One or more UTF-8 DNS master files. An SOA establishes an authoritative zone. Records outside those zones act as overrides.
    .PARAMETER ClientQueriesPerSecond
    Queries per second to answer from each client address. Extra queries get REFUSED. Defaults to 100.
    Raise it for a DNS load test or for many devices behind one router address. Use 0 for no limit.
    Queries from loopback addresses are never limited.
    This doesn't change the TCP limit of 128 connections, with up to 16 from each client address.
    .EXAMPLE
    Invoke-DnsServer -Mode Recursive -Port 5353
    .EXAMPLE
    Invoke-DnsServer -ListenAddress 192.0.2.10 -Mode Forward -Forwarder 192.0.2.53 -ZoneFile ./lab.zone
    #>
    [CmdletBinding()]
    param (
        [string]$ListenAddress = '127.0.0.1',
        [ValidateRange(1, 65535)][int]$Port = 53,
        [ValidateSet('Forward','Recursive','Authoritative')][string]$Mode = 'Forward',
        [string[]]$Forwarder,
        [string[]]$ZoneFile,
        [ValidateRange(0, 100000)][object]$ClientQueriesPerSecond = 100
    )

    $pipelineStopToken = Get-NetworkToolsPipelineStopToken $PSCmdlet
    $ErrorActionPreference = 'Stop'
    $listenIp = ConvertTo-NetworkInput $ListenAddress '-ListenAddress'
    $zoneText = @(foreach ($path in $ZoneFile) {
        $file = Get-Item -LiteralPath $path -ErrorAction Stop
        if ($file -isnot [IO.FileInfo] -or $file.Length -gt 262144) { throw "Expected a zone file of up to 256 KiB: $path" }
        [IO.File]::ReadAllText($file.FullName, [Text.UTF8Encoding]::new($false, $true))
    })
    $Mode = [cultureinfo]::InvariantCulture.TextInfo.ToTitleCase($Mode.ToLowerInvariant())
    $settings = New-DnsServerSettings -Mode $Mode -ZoneText $zoneText -Forwarder $Forwarder `
        -ClientQueriesPerSecond $ClientQueriesPerSecond
    $server = Start-DnsServerListener -ListenAddress $listenIp -Port $Port -Settings $settings
    try {
        $limit = [double]$ClientQueriesPerSecond
        $limitText = if ($limit) { "$limit queries/s per client" } else { 'no limit per client' }
        Write-Host "DNS is listening on $($server.Endpoint) over UDP and TCP ($Mode, $limitText). Press Ctrl+C to stop."
        while (!$server.Error -and !$pipelineStopToken.IsCancellationRequested) { Start-Sleep -Milliseconds 250 }
        if ($server.Error) { throw $server.Error }
    } finally {
        $server.Dispose()
    }
}

#endregion DNS server
