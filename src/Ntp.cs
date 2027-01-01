using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace NetworkTools.Ntp
{
    // NTP timestamps are 32.32 fixed point seconds since 1900-01-01 UTC. The 32-bit seconds field
    // wraps every 2^32 seconds (an era), first on 2036-02-07 06:28:16 UTC.
    public static class NtpTime
    {
        public static readonly DateTime Prime = new DateTime(1900, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        public const double FractionScale = 4294967296.0;
        private const long EraSeconds = 1L << 32;

        private static long FloorDiv(long value, long divisor)
        {
            long quotient = value / divisor;
            if (value % divisor != 0 && (value < 0) != (divisor < 0)) quotient--;
            return quotient;
        }

        public static long Seconds(DateTime utc)
        {
            return FloorDiv(utc.Ticks - Prime.Ticks, TimeSpan.TicksPerSecond);
        }

        public static int Era(DateTime utc)
        {
            return (int)FloorDiv(Seconds(utc), EraSeconds);
        }

        public static ulong Encode(DateTime utc)
        {
            long ticks = utc.Ticks - Prime.Ticks;
            long seconds = FloorDiv(ticks, TimeSpan.TicksPerSecond);
            long remainder = ticks - seconds * TimeSpan.TicksPerSecond;
            ulong fraction = (ulong)((remainder << 32) / TimeSpan.TicksPerSecond);
            return ((ulong)(uint)seconds << 32) | fraction;
        }

        // Places a timestamp in the era that brings it closest to the pivot, as RFC 5905 clients do.
        public static DateTime? Decode(ulong timestamp, DateTime pivot, out int era)
        {
            long pivotSeconds = Seconds(pivot);
            era = (int)FloorDiv(pivotSeconds, EraSeconds);
            long full = era * EraSeconds + (long)(timestamp >> 32);
            if (full - pivotSeconds > EraSeconds / 2) { full -= EraSeconds; era--; }
            else if (pivotSeconds - full > EraSeconds / 2) { full += EraSeconds; era++; }
            long fractionTicks = (long)((((timestamp & 0xFFFFFFFFUL) * (ulong)TimeSpan.TicksPerSecond) + 0x80000000UL) >> 32);
            long ticks = Prime.Ticks + full * TimeSpan.TicksPerSecond + fractionTicks;
            if (ticks < DateTime.MinValue.Ticks || ticks > DateTime.MaxValue.Ticks) return null;
            return new DateTime(ticks, DateTimeKind.Utc);
        }

        // Signed difference a - b in seconds. Correct across an era boundary while the two are within 68 years.
        public static double Difference(ulong a, ulong b)
        {
            return unchecked((long)(a - b)) / FractionScale;
        }

        public static ulong Add(ulong timestamp, double seconds)
        {
            return unchecked(timestamp + (ulong)(long)Math.Round(seconds * FractionScale));
        }

        public static double ShortToSeconds(uint value)
        {
            return value / 65536.0;
        }

        public static uint SecondsToShort(double seconds)
        {
            double scaled = Math.Round(seconds * 65536.0);
            if (scaled >= 0) return scaled >= uint.MaxValue ? uint.MaxValue : (uint)scaled;
            return scaled <= int.MinValue ? 0x80000000U : unchecked((uint)(int)scaled);
        }

        public static string Format(DateTime value)
        {
            return value.ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", CultureInfo.InvariantCulture);
        }

        public static string Hex(byte[] data, int offset = 0, int count = -1)
        {
            if (data == null) return "";
            if (count < 0) count = data.Length - offset;
            var text = new StringBuilder(count * 3);
            for (int i = 0; i < count; i++)
            {
                if (i > 0) text.Append(' ');
                text.Append(data[offset + i].ToString("X2", CultureInfo.InvariantCulture));
            }
            return text.ToString();
        }

        public static string Duration(double seconds)
        {
            double magnitude = Math.Abs(seconds);
            string sign = seconds < 0 ? "-" : "";
            if (magnitude < 0.001) return sign + (magnitude * 1e6).ToString("0.###", CultureInfo.InvariantCulture) + " µs";
            if (magnitude < 1) return sign + (magnitude * 1e3).ToString("0.###", CultureInfo.InvariantCulture) + " ms";
            if (magnitude < 120) return sign + magnitude.ToString("0.###", CultureInfo.InvariantCulture) + " s";
            if (magnitude < 7200) return sign + (magnitude / 60).ToString("0.#", CultureInfo.InvariantCulture) + " min";
            if (magnitude < 172800) return sign + (magnitude / 3600).ToString("0.#", CultureInfo.InvariantCulture) + " h";
            if (magnitude < 63072000) return sign + (magnitude / 86400).ToString("0.#", CultureInfo.InvariantCulture) + " days";
            return sign + (magnitude / 31556952).ToString("0.#", CultureInfo.InvariantCulture) + " years";
        }
    }

    public sealed class NtpPacket
    {
        public const int HeaderLength = 48;
        public int Leap;
        public int Version = 4;
        public int Mode = 3;
        public int Stratum;
        public int Poll;
        public int Precision;
        public uint RootDelay;
        public uint RootDispersion;
        public byte[] ReferenceId = new byte[4];
        public ulong ReferenceTime;
        public ulong OriginTime;
        public ulong ReceiveTime;
        public ulong TransmitTime;
        public byte[] Extra = Array.Empty<byte>();

        public static NtpPacket Parse(byte[] data, int length)
        {
            if (data == null || length < HeaderLength) return null;
            var packet = new NtpPacket
            {
                Leap = data[0] >> 6,
                Version = (data[0] >> 3) & 7,
                Mode = data[0] & 7,
                Stratum = data[1],
                Poll = (sbyte)data[2],
                Precision = (sbyte)data[3],
                RootDelay = ReadUInt32(data, 4),
                RootDispersion = ReadUInt32(data, 8),
                ReferenceId = new[] { data[12], data[13], data[14], data[15] },
                ReferenceTime = ReadUInt64(data, 16),
                OriginTime = ReadUInt64(data, 24),
                ReceiveTime = ReadUInt64(data, 32),
                TransmitTime = ReadUInt64(data, 40)
            };
            packet.Extra = new byte[length - HeaderLength];
            Array.Copy(data, HeaderLength, packet.Extra, 0, packet.Extra.Length);
            return packet;
        }

        public byte[] Encode()
        {
            var data = new byte[HeaderLength + Extra.Length];
            data[0] = (byte)(((Leap & 3) << 6) | ((Version & 7) << 3) | (Mode & 7));
            data[1] = (byte)Stratum;
            data[2] = unchecked((byte)(sbyte)Poll);
            data[3] = unchecked((byte)(sbyte)Precision);
            WriteUInt32(data, 4, RootDelay);
            WriteUInt32(data, 8, RootDispersion);
            Array.Copy(ReferenceId, 0, data, 12, 4);
            WriteUInt64(data, 16, ReferenceTime);
            WriteUInt64(data, 24, OriginTime);
            WriteUInt64(data, 32, ReceiveTime);
            WriteUInt64(data, 40, TransmitTime);
            Array.Copy(Extra, 0, data, HeaderLength, Extra.Length);
            return data;
        }

        public NtpPacket Clone()
        {
            var copy = (NtpPacket)MemberwiseClone();
            copy.ReferenceId = (byte[])ReferenceId.Clone();
            copy.Extra = (byte[])Extra.Clone();
            return copy;
        }

        internal static uint ReadUInt32(byte[] data, int offset)
        {
            return ((uint)data[offset] << 24) | ((uint)data[offset + 1] << 16) | ((uint)data[offset + 2] << 8) | data[offset + 3];
        }

        internal static ulong ReadUInt64(byte[] data, int offset)
        {
            return ((ulong)ReadUInt32(data, offset) << 32) | ReadUInt32(data, offset + 4);
        }

        internal static void WriteUInt32(byte[] data, int offset, uint value)
        {
            data[offset] = (byte)(value >> 24);
            data[offset + 1] = (byte)(value >> 16);
            data[offset + 2] = (byte)(value >> 8);
            data[offset + 3] = (byte)value;
        }

        internal static void WriteUInt64(byte[] data, int offset, ulong value)
        {
            WriteUInt32(data, offset, (uint)(value >> 32));
            WriteUInt32(data, offset + 4, (uint)value);
        }
    }

    public sealed class NtpField
    {
        public string Name { get; set; }
        public string Value { get; set; }
        public string Raw { get; set; }
        public string Note { get; set; }
    }

    // A decoded packet for display. Timestamps are placed in the era nearest the local clock.
    public sealed class NtpPacketView
    {
        public int Length { get; set; }
        public int Leap { get; set; }
        public int Version { get; set; }
        public int Mode { get; set; }
        public int Stratum { get; set; }
        public int Poll { get; set; }
        public int Precision { get; set; }
        public double RootDelay { get; set; }
        public double RootDispersion { get; set; }
        public string ReferenceId { get; set; }
        public string KissCode { get; set; }
        public DateTime? ReferenceTime { get; set; }
        public DateTime? OriginTime { get; set; }
        public DateTime? ReceiveTime { get; set; }
        public DateTime? TransmitTime { get; set; }
        public string Summary { get; set; }
        public NtpField[] Fields { get; set; }
        public string Hex { get; set; }
    }

    public static class NtpDescribe
    {
        public static readonly Dictionary<string, string> KissCodes = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            { "ACST", "The association belongs to an anycast server." },
            { "AUTH", "Server authentication failed." },
            { "AUTO", "Autokey sequence failed." },
            { "BCST", "The association belongs to a broadcast server." },
            { "CRYP", "Cryptographic authentication or identification failed." },
            { "DENY", "Access denied by the remote server. Clients stop using this server." },
            { "DROP", "Lost peer in symmetric mode." },
            { "RSTR", "Access denied due to local policy. Clients stop using this server." },
            { "INIT", "The association has not yet synchronized for the first time." },
            { "MCST", "The association belongs to a dynamically discovered server." },
            { "NKEY", "No key found. Either the key was never installed or is not trusted." },
            { "NTSN", "NTS negative acknowledgment (NAK). Clients restart NTS key exchange." },
            { "RATE", "Rate exceeded. Clients reduce their polling rate." },
            { "RMOT", "Alteration of the association from a remote host running ntpdc." },
            { "STEP", "A step change in system time has occurred, but the association has not yet resynchronized." }
        };

        public static readonly string[] Modes = { "Reserved", "Symmetric active", "Symmetric passive", "Client", "Server", "Broadcast", "Control (mode 6)", "Private (mode 7)" };
        public static readonly string[] LeapText = { "No leap second", "Last minute of the day has 61 seconds", "Last minute of the day has 59 seconds", "Unsynchronized (alarm)" };

        public static string Stratum(int stratum)
        {
            if (stratum == 0) return "Unspecified or kiss-o'-death";
            if (stratum == 1) return "Primary reference";
            if (stratum <= 15) return "Secondary reference";
            if (stratum == 16) return "Unsynchronized";
            return "Reserved";
        }

        public static string Exponent(int exponent)
        {
            double seconds = Math.Pow(2, exponent);
            return "2^" + exponent.ToString(CultureInfo.InvariantCulture) + " s (" + NtpTime.Duration(seconds) + ")";
        }

        public static bool IsPrintable(byte[] id)
        {
            int end = 4;
            while (end > 0 && id[end - 1] == 0) end--;
            if (end == 0) return false;
            for (int i = 0; i < end; i++) if (id[i] < 0x20 || id[i] > 0x7E) return false;
            return true;
        }

        public static string Ascii(byte[] id)
        {
            int end = 4;
            while (end > 0 && id[end - 1] == 0) end--;
            return Encoding.ASCII.GetString(id, 0, end);
        }

        public static string ReferenceId(byte[] id, int stratum)
        {
            if (id.All(b => b == 0)) return "(none)";
            if (stratum <= 1 && IsPrintable(id)) return Ascii(id);
            if (stratum >= 2 && stratum <= 15) return new IPAddress(id).ToString();
            return IsPrintable(id) ? Ascii(id) : NtpTime.Hex(id);
        }

        public static NtpPacketView View(NtpPacket packet, byte[] wire, DateTime pivot)
        {
            var fields = new List<NtpField>();
            var view = new NtpPacketView
            {
                Length = wire.Length,
                Leap = packet.Leap,
                Version = packet.Version,
                Mode = packet.Mode,
                Stratum = packet.Stratum,
                Poll = packet.Poll,
                Precision = packet.Precision,
                RootDelay = NtpTime.ShortToSeconds(packet.RootDelay),
                RootDispersion = NtpTime.ShortToSeconds(packet.RootDispersion),
                ReferenceId = ReferenceId(packet.ReferenceId, packet.Stratum),
                Hex = NtpTime.Hex(wire),
                Fields = null
            };
            if (packet.Stratum == 0 && IsPrintable(packet.ReferenceId)) view.KissCode = Ascii(packet.ReferenceId);
            fields.Add(new NtpField { Name = "Leap indicator", Value = packet.Leap + " · " + LeapText[packet.Leap], Raw = packet.Leap.ToString(CultureInfo.InvariantCulture) });
            fields.Add(new NtpField { Name = "Version", Value = packet.Version.ToString(CultureInfo.InvariantCulture), Raw = packet.Version.ToString(CultureInfo.InvariantCulture) });
            fields.Add(new NtpField { Name = "Mode", Value = packet.Mode + " · " + Modes[packet.Mode], Raw = packet.Mode.ToString(CultureInfo.InvariantCulture) });
            fields.Add(new NtpField { Name = "Stratum", Value = packet.Stratum + " · " + Stratum(packet.Stratum), Raw = NtpTime.Hex(new[] { (byte)packet.Stratum }) });
            fields.Add(new NtpField { Name = "Poll", Value = Exponent(packet.Poll), Raw = NtpTime.Hex(new[] { unchecked((byte)(sbyte)packet.Poll) }) });
            fields.Add(new NtpField { Name = "Precision", Value = Exponent(packet.Precision), Raw = NtpTime.Hex(new[] { unchecked((byte)(sbyte)packet.Precision) }) });
            fields.Add(new NtpField { Name = "Root delay", Value = NtpTime.Duration(view.RootDelay), Raw = packet.RootDelay.ToString("X8", CultureInfo.InvariantCulture) });
            fields.Add(new NtpField { Name = "Root dispersion", Value = NtpTime.Duration(view.RootDispersion), Raw = packet.RootDispersion.ToString("X8", CultureInfo.InvariantCulture) });
            var refNote = view.KissCode != null && KissCodes.ContainsKey(view.KissCode) ? "Kiss code: " + KissCodes[view.KissCode] : null;
            fields.Add(new NtpField { Name = "Reference ID", Value = view.ReferenceId, Raw = NtpTime.Hex(packet.ReferenceId), Note = refNote });
            view.ReferenceTime = AddTimestamp(fields, "Reference time", packet.ReferenceTime, pivot);
            view.OriginTime = AddTimestamp(fields, "Origin time", packet.OriginTime, pivot);
            view.ReceiveTime = AddTimestamp(fields, "Receive time", packet.ReceiveTime, pivot);
            view.TransmitTime = AddTimestamp(fields, "Transmit time", packet.TransmitTime, pivot);
            if (packet.Extra.Length > 0)
            {
                var trailer = NtpTrailer.Parse(wire, wire.Length);
                foreach (var field in trailer.Fields)
                    fields.Add(new NtpField { Name = field.Name, Value = field.Length + " bytes", Raw = NtpTime.Hex(wire, field.Offset, Math.Min(field.Length, 64)) + (field.Length > 64 ? " …" : "") });
                if (trailer.Mac != null)
                {
                    uint id = NtpPacket.ReadUInt32(trailer.Mac, 0);
                    fields.Add(new NtpField
                    {
                        Name = "MAC",
                        Value = trailer.Mac.Length == 4 ? "Crypto-NAK (key ID " + id + ", no digest)" : "Key ID " + id + ", " + (trailer.Mac.Length - 4) + "-byte digest",
                        Raw = NtpTime.Hex(trailer.Mac)
                    });
                }
                if (trailer.Error != null)
                {
                    int start = trailer.Fields.Count > 0 ? trailer.Fields.Last().Offset + trailer.Fields.Last().Length : NtpPacket.HeaderLength;
                    fields.Add(new NtpField { Name = "Trailing data", Value = (wire.Length - start) + " bytes", Raw = NtpTime.Hex(wire, start, wire.Length - start), Note = trailer.Error });
                }
            }
            view.Fields = fields.ToArray();
            view.Summary = Summarize(packet);
            return view;
        }

        public static NtpPacketView ShortView(byte[] wire)
        {
            return new NtpPacketView
            {
                Length = wire.Length,
                Hex = NtpTime.Hex(wire),
                Summary = wire.Length + "-byte datagram (shorter than the 48-byte NTP header)",
                Fields = new[] { new NtpField { Name = "Datagram", Value = wire.Length + " bytes", Raw = NtpTime.Hex(wire) } }
            };
        }

        public static string TrailerNote(byte[] extra)
        {
            if (extra.Length == 20 || extra.Length == 24 || extra.Length == 36)
                return "Looks like a MAC (key ID and digest).";
            if (extra.Length % 4 != 0) return "Not a multiple of 4 bytes, so it can't be extension fields or a MAC.";
            if (extra.Length >= 16) return "Extension fields, a MAC, or both.";
            return "Too short for an extension field or a MAC.";
        }

        private static DateTime? AddTimestamp(List<NtpField> fields, string name, ulong timestamp, DateTime pivot)
        {
            if (timestamp == 0)
            {
                fields.Add(new NtpField { Name = name, Value = "Zero", Raw = "0000000000000000" });
                return null;
            }
            int era;
            var decoded = NtpTime.Decode(timestamp, pivot, out era);
            string note = era != NtpTime.Era(pivot) ? "NTP era " + era.ToString(CultureInfo.InvariantCulture) : null;
            fields.Add(new NtpField
            {
                Name = name,
                Value = decoded.HasValue ? NtpTime.Format(decoded.Value) : "Outside the supported date range",
                Raw = timestamp.ToString("X16", CultureInfo.InvariantCulture),
                Note = note
            });
            return decoded;
        }

        public static string Summarize(NtpPacket packet)
        {
            var text = new StringBuilder();
            text.Append('v').Append(packet.Version).Append(' ').Append(packet.Mode < Modes.Length ? Modes[packet.Mode].ToLowerInvariant() : "mode");
            if (packet.Mode == 4 || packet.Mode == 2 || packet.Mode == 5)
            {
                if (packet.Stratum == 0)
                {
                    text.Append(IsPrintable(packet.ReferenceId) ? ", kiss " + Ascii(packet.ReferenceId) : ", stratum 0");
                }
                else text.Append(", stratum ").Append(packet.Stratum).Append(' ').Append(ReferenceId(packet.ReferenceId, packet.Stratum));
                if (packet.Leap == 3 && packet.Stratum != 0) text.Append(", unsynchronized");
                else if (packet.Leap == 1 || packet.Leap == 2) text.Append(", leap ").Append(packet.Leap == 1 ? "+1" : "-1");
            }
            return text.ToString();
        }
    }

    // RFC 5905 and RFC 4330 sanity checks from a client's point of view.
    public static class NtpChecks
    {
        public const double MaxDistance = 1.5;

        public static List<string> Reply(NtpPacket reply, int length, ulong expectedOrigin, int requestVersion, DateTime localNow)
        {
            var warnings = new List<string>();
            if (reply.Mode != 4)
                warnings.Add("Mode " + reply.Mode + " (" + NtpDescribe.Modes[reply.Mode].ToLowerInvariant() + "): a client expects mode 4 (server) and discards other modes.");
            if (reply.Version < 1 || reply.Version > 4)
                warnings.Add("Version " + reply.Version + " is undefined. Most clients drop the reply.");
            else if (requestVersion > 0 && reply.Version != requestVersion)
                warnings.Add("Version " + reply.Version + " differs from the request's version " + requestVersion + ". Servers copy the request version.");
            if (reply.Stratum == 0)
            {
                string code = NtpDescribe.IsPrintable(reply.ReferenceId) ? NtpDescribe.Ascii(reply.ReferenceId) : null;
                string meaning;
                if (code != null && NtpDescribe.KissCodes.TryGetValue(code, out meaning))
                    warnings.Add("Kiss-o'-death " + code + ": " + meaning + " Clients don't use the time in this reply.");
                else
                    warnings.Add("Stratum 0 is a kiss-o'-death" + (code != null ? " with unassigned code " + code : "") + ". Clients don't use the time in this reply.");
            }
            else if (reply.Stratum == 16) warnings.Add("Stratum 16: the server is unsynchronized.");
            else if (reply.Stratum > 16) warnings.Add("Stratum " + reply.Stratum + " is reserved. Clients discard the reply.");
            if (reply.Leap == 3 && reply.Stratum != 0)
                warnings.Add("Leap indicator 3: the server is unsynchronized and clients must not use its time.");
            else if (reply.Leap == 1 || reply.Leap == 2)
                warnings.Add("Leap indicator " + reply.Leap + ": the server announces a leap second at the end of the current UTC day.");
            if (reply.OriginTime == 0 && expectedOrigin != 0)
                warnings.Add("The origin timestamp is zero. RFC 5905 clients discard a reply that doesn't echo their transmit timestamp.");
            else if (reply.OriginTime != expectedOrigin)
                warnings.Add("The origin timestamp doesn't match the request's transmit timestamp. Clients discard this as a bogus or replayed reply.");
            if (reply.TransmitTime == 0)
                warnings.Add("The transmit timestamp is zero. Clients discard the reply.");
            if (reply.ReceiveTime == 0)
                warnings.Add("The receive timestamp is zero.");
            else if (reply.TransmitTime != 0 && NtpTime.Difference(reply.TransmitTime, reply.ReceiveTime) < 0)
                warnings.Add("The transmit timestamp is " + NtpTime.Duration(-NtpTime.Difference(reply.TransmitTime, reply.ReceiveTime)) + " before the receive timestamp.");
            if (reply.Stratum >= 1 && reply.Stratum <= 15)
            {
                if (reply.ReferenceTime == 0)
                    warnings.Add("The reference timestamp is zero: the server reports that it has never synchronized.");
                else if (reply.TransmitTime != 0 && NtpTime.Difference(reply.ReferenceTime, reply.TransmitTime) > 0)
                    warnings.Add("The reference timestamp is later than the transmit timestamp.");
                if (reply.Stratum == 1 && !NtpDescribe.IsPrintable(reply.ReferenceId))
                    warnings.Add("A stratum 1 reference ID is normally a short ASCII source name such as GPS or PPS.");
            }
            double delay = NtpTime.ShortToSeconds(reply.RootDelay), dispersion = NtpTime.ShortToSeconds(reply.RootDispersion);
            if ((reply.RootDelay & 0x80000000U) != 0)
                warnings.Add("The root delay has its top bit set. Some clients read it as negative.");
            double distance = delay / 2 + dispersion;
            if (distance > MaxDistance)
                warnings.Add("Root distance " + NtpTime.Duration(distance) + " exceeds the 1.5 s limit for single-reply checks.");
            if (reply.Poll != 0 && (reply.Poll < 4 || reply.Poll > 17))
                warnings.Add("Poll " + reply.Poll + " is outside the usual 4 to 17 (16 s to 36 h).");
            if (reply.Precision > 0 || reply.Precision < -32)
                warnings.Add("Precision 2^" + reply.Precision + " s is implausible.");
            if (reply.TransmitTime != 0)
            {
                int era;
                var transmit = NtpTime.Decode(reply.TransmitTime, localNow, out era);
                if (era != 0)
                    warnings.Add("Timestamps fall in NTP era " + era + ". Clients without era handling read " +
                        (transmit.HasValue ? NtpTime.Format(transmit.Value.AddSeconds(-(double)era * 4294967296.0)) : "a 1900s date") + ".");
                double skew = NtpTime.Difference(reply.TransmitTime, NtpTime.Encode(localNow));
                if (Math.Abs(skew) > 86400)
                    warnings.Add("The server's time is " + NtpTime.Duration(Math.Abs(skew)) + (skew > 0 ? " ahead of" : " behind") + " this computer's clock.");
            }
            if (length > NtpPacket.HeaderLength)
            {
                var trailer = NtpTrailer.Parse(reply.Encode(), length);
                if (trailer.Error != null) warnings.Add(trailer.Error + " " + NtpDescribe.TrailerNote(reply.Extra));
            }
            return warnings;
        }

        public static List<string> Request(NtpPacket request, int length)
        {
            var notes = new List<string>();
            if (request.TransmitTime == 0)
                notes.Add("The client's transmit timestamp is zero, so the reply's origin timestamp is zero too.");
            if (request.Leap != 0 && request.Leap != 3)
                notes.Add("Leap indicator " + request.Leap + " in a client request is unusual.");
            return notes;
        }
    }

    public enum TimestampKind { Echo, Zero, Random, Now, Absolute, Raw }

    public sealed class TimestampRule
    {
        public TimestampKind Kind;
        public double OffsetSeconds;
        public DateTime Absolute;
        public ulong Raw;

        public ulong Resolve(ulong natural, DateTime served)
        {
            switch (Kind)
            {
                case TimestampKind.Zero: return 0;
                case TimestampKind.Random:
                    var bytes = new byte[8];
                    using (var random = RandomNumberGenerator.Create()) random.GetBytes(bytes);
                    return BitConverter.ToUInt64(bytes, 0);
                case TimestampKind.Now: return NtpTime.Encode(served.AddTicks((long)Math.Round(OffsetSeconds * TimeSpan.TicksPerSecond)));
                case TimestampKind.Absolute: return NtpTime.Encode(Absolute);
                case TimestampKind.Raw: return Raw;
                default: return natural;
            }
        }
    }

    public sealed class FaultRule
    {
        public string Keyword { get; set; }
        public string Text { get; set; }
        public string Warning { get; set; }
        public int Line { get; set; }
    }

    // Test settings that make packets or replies deliberately nonconforming.
    public sealed class FaultPlan
    {
        private static readonly string[] FieldKeywords = { "leap", "version", "mode", "stratum", "poll", "precision", "rootdelay", "rootdispersion", "refid", "kiss" };
        private static readonly string[] TimestampKeywords = { "reference", "origin", "receive", "transmit" };
        private static readonly string[] ShapeKeywords = { "length", "append", "raw" };
        private static readonly string[] BehaviourKeywords = { "drop", "delay", "hold", "duplicate", "sourceport" };
        private static readonly string[] AuthenticationKeywords = { "mac", "keyid" };
        private static readonly string[] ServerSecurityKeywords = { "nts nak", "nts uid", "nts auth", "nts cookies", "ke error", "ke aead", "ke protocol", "ke cookies", "ke port", "ke server", "ke end", "ke alpn" };
        private static readonly string[] ClientSecurityKeywords = { "nts cookie", "nts uid", "nts auth", "nts placeholders", "ke aead", "ke protocol", "ke end", "ke alpn" };

        public FaultRule[] Rules { get; private set; }
        public string[] Warnings { get; private set; }
        public bool Server { get; private set; }

        public int? Leap, Version, Mode, Stratum, Poll, Precision;
        public uint? RootDelay, RootDispersion;
        public byte[] ReferenceId;
        public TimestampRule Reference, Origin, Receive, Transmit;
        public int? Length;
        public byte[] Append, Raw;
        public double DropPercent, DelayMs, JitterMs, HoldMs;
        public int Duplicates;
        public int? SourcePort;
        public string MacMode;
        public uint? KeyId;
        public bool NtsNak, NtsCookieBad, KeEndOmit, KeAlpnNone;
        public string NtsUid, NtsAuth, KeServer;
        public int? NtsCookies, NtsPlaceholders, KeError, KeAead, KeProtocol, KeCookies, KePort;

        public bool ChangesPacket
        {
            get
            {
                return Leap.HasValue || Version.HasValue || Mode.HasValue || Stratum.HasValue || Poll.HasValue || Precision.HasValue ||
                    RootDelay.HasValue || RootDispersion.HasValue || ReferenceId != null || Reference != null || Origin != null ||
                    Receive != null || Transmit != null || Length.HasValue || Append != null || Raw != null;
            }
        }

        public static string[] Keywords(bool server)
        {
            var all = FieldKeywords.Concat(TimestampKeywords).Concat(ShapeKeywords).Concat(AuthenticationKeywords);
            return (server ? all.Concat(BehaviourKeywords).Concat(ServerSecurityKeywords) : all.Concat(ClientSecurityKeywords)).ToArray();
        }

        public static FaultPlan Parse(string text, bool server)
        {
            var plan = new FaultPlan { Server = server };
            var rules = new List<FaultRule>();
            var seen = new HashSet<string>(StringComparer.Ordinal);
            var lines = (text ?? "").Replace("\r\n", "\n").Replace('\r', '\n').Split('\n');
            for (int index = 0; index < lines.Length; index++)
            {
                string line = lines[index];
                int comment = line.IndexOf('#');
                if (comment >= 0) line = line.Substring(0, comment);
                line = line.Trim();
                if (line.Length == 0) continue;
                int space = line.IndexOfAny(new[] { ' ', '\t' });
                string keyword = (space < 0 ? line : line.Substring(0, space)).ToLowerInvariant();
                string value = space < 0 ? "" : line.Substring(space + 1).Trim();
                string where = "Line " + (index + 1) + " (" + line + "): ";
                if (keyword == "nts" || keyword == "ke")
                {
                    // NTS and NTS-KE settings take a second word, such as nts auth bad or ke cookies 0.
                    int next = value.IndexOfAny(new[] { ' ', '\t' });
                    keyword += " " + (next < 0 ? value : value.Substring(0, next)).ToLowerInvariant();
                    value = next < 0 ? "" : value.Substring(next + 1).Trim();
                }
                if (!Keywords(server).Contains(keyword))
                {
                    if (!server && (ServerSecurityKeywords.Contains(keyword) || keyword == "mac nak"))
                        throw new FormatException(where + "'" + keyword + "' changes a server reply. Use it with Invoke-NtpServer -Fault.");
                    if (server && ClientSecurityKeywords.Contains(keyword))
                        throw new FormatException(where + "'" + keyword + "' changes a client request. Use it with Invoke-NtpQuery -Fault.");
                    if (!server && BehaviourKeywords.Contains(keyword))
                        throw new FormatException(where + "'" + keyword + "' changes how a server replies. Use it with Invoke-NtpServer -Fault.");
                    string suggestion = Suggest(keyword, Keywords(server));
                    throw new FormatException(where + "unknown setting '" + keyword + "'." + (suggestion != null ? " Did you mean '" + suggestion + "'?" : "") +
                        " Use one of: " + string.Join(", ", Keywords(server)) + ".");
                }
                if (!seen.Add(keyword)) throw new FormatException(where + "'" + keyword + "' appears more than once. Each setting can be used once.");
                if (value.Length == 0 && keyword != "nts nak") throw new FormatException(where + "'" + keyword + "' needs a value.");
                string warning;
                try { warning = plan.Apply(keyword, value); }
                catch (FormatException error) { throw new FormatException(where + error.Message); }
                rules.Add(new FaultRule { Keyword = keyword, Text = line, Warning = warning, Line = index + 1 });
            }
            plan.Rules = rules.ToArray();
            var warnings = rules.Where(rule => rule.Warning != null).Select(rule => rule.Text + ": " + rule.Warning).ToList();
            if (plan.Raw != null && rules.Any(rule => rule.Keyword != "raw" && !BehaviourKeywords.Contains(rule.Keyword)))
                warnings.Add("raw replaces the whole packet, so the other packet settings are ignored.");
            plan.Warnings = warnings.ToArray();
            return plan;
        }

        private static string Suggest(string keyword, string[] options)
        {
            string best = null;
            int bestScore = int.MaxValue;
            foreach (var option in options)
            {
                int score = Distance(keyword, option);
                if (option.StartsWith(keyword, StringComparison.Ordinal) || keyword.StartsWith(option, StringComparison.Ordinal)) score = Math.Min(score, 1);
                if (score < bestScore) { bestScore = score; best = option; }
            }
            return bestScore <= Math.Max(2, keyword.Length / 3) ? best : null;
        }

        private static int Distance(string a, string b)
        {
            var row = Enumerable.Range(0, b.Length + 1).ToArray();
            for (int i = 1; i <= a.Length; i++)
            {
                int previous = row[0];
                row[0] = i;
                for (int j = 1; j <= b.Length; j++)
                {
                    int current = row[j];
                    row[j] = Math.Min(Math.Min(row[j] + 1, row[j - 1] + 1), previous + (a[i - 1] == b[j - 1] ? 0 : 1));
                    previous = current;
                }
            }
            return row[b.Length];
        }

        private string Apply(string keyword, string value)
        {
            switch (keyword)
            {
                case "leap":
                    Leap = ParseInteger(value, 0, 3);
                    if (Leap == 3) return "Marks the " + Role + " as unsynchronized" + (Server ? ". Clients must not use the time." : ".");
                    if (Leap != 0) return Server ? "Announces a leap second at the end of the current UTC day. Clients may insert or delete a second." : "Clients normally send leap indicator 0.";
                    return null;
                case "version":
                    Version = ParseInteger(value, 0, 7);
                    if (Version < 1 || Version > 4) return "Version " + Version + " is undefined. Most " + Peer + "s drop the packet.";
                    return Server ? "Replies use version " + Version + " instead of copying the request's version." : null;
                case "mode":
                    Mode = ParseInteger(value, 0, 7);
                    if (Server && Mode != 4) return "Clients expect mode 4 and discard other modes.";
                    if (!Server && Mode != 3) return "Servers answer mode 3 requests. Many ignore other modes.";
                    return null;
                case "stratum":
                    Stratum = ParseInteger(value, 0, 255);
                    if (!Server) return "Servers ignore the stratum in a client request.";
                    if (Stratum == 0) return "Stratum 0 is a kiss-o'-death. Clients discard the time and read the reference ID as a kiss code.";
                    if (Stratum == 16) return "Stratum 16 means unsynchronized. Clients don't use the time.";
                    if (Stratum > 16) return "Stratum " + Stratum + " is reserved. Clients discard the reply.";
                    return null;
                case "poll":
                    Poll = ParseInteger(value, -128, 127);
                    if (Poll < 4 || Poll > 17) return "Poll " + Poll + " is outside the usual 4 to 17 (16 s to 36 h).";
                    return Server ? "Servers normally copy the request's poll." : null;
                case "precision":
                    Precision = ParseInteger(value, -128, 127);
                    if (Precision > 0 || Precision < -32) return "Precision 2^" + Precision + " s is implausible.";
                    return null;
                case "rootdelay":
                case "rootdispersion":
                    uint raw;
                    string note = null;
                    if (TryHexPrefix(value, out byte[] bytes))
                    {
                        if (bytes.Length != 4) throw new FormatException("Enter 8 hex digits for a 32-bit NTP short value.");
                        raw = NtpPacket.ReadUInt32(bytes, 0);
                    }
                    else
                    {
                        double seconds = ParseSeconds(value, true);
                        if (seconds < -32768 || seconds >= 65536) throw new FormatException("Enter a value from -32768 to 65535 seconds, or hex XXXXXXXX.");
                        if (seconds < 0) note = "A negative value is invalid in this unsigned field. Clients see a very large value.";
                        raw = NtpTime.SecondsToShort(seconds);
                    }
                    if (keyword == "rootdelay") RootDelay = raw; else RootDispersion = raw;
                    double effective = NtpTime.ShortToSeconds(raw);
                    if (!Server) return note ?? "Servers ignore this field in a client request.";
                    if (note == null && (keyword == "rootdelay" ? effective / 2 : effective) > NtpChecks.MaxDistance)
                        note = "Pushes the root distance past 1.5 s. RFC 5905 clients reject the server.";
                    return note;
                case "refid":
                    ReferenceId = ParseReferenceId(value);
                    return Server ? null : "Servers ignore the reference ID in a client request.";
                case "kiss":
                    if (value.Length < 1 || value.Length > 4 || value.Any(c => c < 0x21 || c > 0x7E))
                        throw new FormatException("Enter a kiss code of 1 to 4 ASCII characters, such as RATE, DENY, or RSTR.");
                    if (!Server) throw new FormatException("A kiss-o'-death is a server reply. Use it with Invoke-NtpServer -Fault.");
                    ReferenceId = new byte[4];
                    Encoding.ASCII.GetBytes(value.ToUpperInvariant(), 0, value.Length, ReferenceId, 0);
                    Stratum = 0;
                    Leap = Leap ?? 3;
                    string code = value.ToUpperInvariant();
                    string meaning;
                    return "Sends kiss-o'-death " + code + ". " + (NtpDescribe.KissCodes.TryGetValue(code, out meaning) ? meaning : "This code is unassigned. Clients discard the reply.");
                case "reference":
                case "origin":
                case "receive":
                case "transmit":
                    var rule = ParseTimestamp(keyword, value);
                    if (keyword == "reference") Reference = rule;
                    else if (keyword == "origin") Origin = rule;
                    else if (keyword == "receive") Receive = rule;
                    else Transmit = rule;
                    return TimestampWarning(keyword, rule);
                case "length":
                    Length = ParseInteger(value, 0, 1024);
                    if (Length < NtpPacket.HeaderLength) return "Truncates the header to " + Length + " bytes. Receivers drop packets shorter than 48 bytes.";
                    if (Length > NtpPacket.HeaderLength) return "Pads with zero bytes. Receivers try to parse the trailer as extension fields or a MAC.";
                    return null;
                case "append":
                    Append = ParseHex(value);
                    return "Appends " + Append.Length + " bytes after the header. " + NtpDescribe.TrailerNote(Append);
                case "raw":
                    Raw = ParseHex(value);
                    return "Sends exactly these " + Raw.Length + " bytes" + (Server ? ". The reply never echoes the client's timestamp, so clients treat it as bogus." : ".");
                case "drop":
                    DropPercent = ParsePercent(value);
                    return "Drops " + DropPercent.ToString("0.##", CultureInfo.InvariantCulture) + "% of replies.";
                case "delay":
                    string[] parts = value.Split((char[])null, StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length != 1 && !(parts.Length == 3 && parts[1].Equals("jitter", StringComparison.OrdinalIgnoreCase)))
                        throw new FormatException("Use delay DURATION or delay DURATION jitter DURATION, such as delay 200ms jitter 50ms.");
                    DelayMs = ParseMilliseconds(parts[0]);
                    if (parts.Length == 3) JitterMs = ParseMilliseconds(parts[2]);
                    if (DelayMs + JitterMs > 60000) throw new FormatException("Keep delay plus jitter at or below 60 seconds.");
                    return "Delays replies in transit, so clients see a longer round trip. The timestamps stay accurate.";
                case "hold":
                    HoldMs = ParseMilliseconds(value);
                    if (HoldMs > 60000) throw new FormatException("Keep the hold at or below 60 seconds.");
                    return "Holds each request before replying, like a slow server. The receive and transmit timestamps show the gap.";
                case "duplicate":
                    Duplicates = ParseInteger(value, 1, 10);
                    return "Sends " + Duplicates + " extra " + (Duplicates == 1 ? "copy" : "copies") + " of each reply. Clients should ignore duplicates.";
                case "mac":
                    string mode = value.ToLowerInvariant();
                    if (mode != "bad" && mode != "none" && !(Server && mode == "nak"))
                        throw new FormatException("Use mac bad, mac none" + (Server ? ", or mac nak." : "."));
                    MacMode = mode;
                    if (mode == "bad") return "Corrupts the MAC digest. A " + Peer + " that checks authentication discards the packet.";
                    if (mode == "none") return "Leaves the MAC off. A " + Peer + " that requires authentication discards the packet.";
                    return "Replies with a crypto-NAK (key ID 0 and no digest), which tells the client its MAC failed.";
                case "keyid":
                    uint id;
                    if (!uint.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out id)) throw new FormatException("Enter a key ID from 0 to 4294967295.");
                    KeyId = id;
                    return "Labels the MAC with key ID " + id + " while signing with the configured key. The " + Peer + " looks up the wrong key.";
                case "nts nak":
                    if (value.Length > 0) throw new FormatException("nts nak takes no value.");
                    NtsNak = true;
                    return "Replies with kiss-o'-death NTSN. Clients discard their cookies and restart NTS key exchange.";
                case "nts uid":
                    string uid = value.ToLowerInvariant();
                    if (uid != "none" && !(Server && uid == "other")) throw new FormatException(Server ? "Use nts uid other or nts uid none." : "Use nts uid none.");
                    NtsUid = uid;
                    return Server ? "The reply's Unique Identifier doesn't match the request. Clients discard it." : "Omits the Unique Identifier. Servers must not answer the request.";
                case "nts auth":
                    string auth = value.ToLowerInvariant();
                    if (auth != "bad" && auth != "none") throw new FormatException("Use nts auth bad or nts auth none.");
                    NtsAuth = auth;
                    return auth == "bad" ? "Corrupts the NTS authenticator. The " + Peer + " must discard the packet." : "Leaves out the NTS authenticator. The " + Peer + " must discard the packet.";
                case "nts cookies":
                    NtsCookies = ParseInteger(value, 0, 8);
                    return "Returns " + NtsCookies + " new cookie" + (NtsCookies == 1 ? "" : "s") + " instead of one per cookie requested." + (NtsCookies == 0 ? " Clients run out of cookies and repeat key exchange." : "");
                case "nts cookie":
                    if (!value.Equals("bad", StringComparison.OrdinalIgnoreCase)) throw new FormatException("Use nts cookie bad.");
                    NtsCookieBad = true;
                    return "Corrupts the cookie. The server should reply with kiss-o'-death NTSN.";
                case "nts placeholders":
                    NtsPlaceholders = ParseInteger(value, 0, 7);
                    return "Asks for " + (NtsPlaceholders + 1) + " cookies in the reply.";
                case "ke error":
                    KeError = ParseInteger(value, 0, 65535);
                    return "Answers NTS key exchange with error " + KeError + " (" + NtsNames.KeError(KeError.Value) + ").";
                case "ke aead":
                    KeAead = ParseInteger(value, 0, 65535);
                    return KeAead == AesSiv.Algorithm ? null : (Server ? "Selects " : "Offers ") + NtsNames.Aead(KeAead.Value) + (Server ? ", which the client didn't offer." : ", which this tool can't use for NTP. Key exchange alone is tested.");
                case "ke protocol":
                    KeProtocol = ParseInteger(value, 0, 65535);
                    return KeProtocol == 0 ? null : (Server ? "Selects" : "Offers") + " next protocol " + KeProtocol + " instead of NTPv4 (0).";
                case "ke cookies":
                    KeCookies = ParseInteger(value, 0, 8);
                    return "Sends " + KeCookies + " cookies instead of 8." + (KeCookies == 0 ? " Clients can't send an NTS request." : "");
                case "ke port":
                    KePort = ParseInteger(value, 1, 65535);
                    return "Tells clients to send NTP to UDP port " + KePort + ".";
                case "ke server":
                    if (value.Length > 255 || value.Any(c => c < 0x21 || c > 0x7E)) throw new FormatException("Enter a host name or IP address for ke server.");
                    KeServer = value;
                    return "Tells clients to send NTP to " + value + ".";
                case "ke end":
                    if (!value.Equals("omit", StringComparison.OrdinalIgnoreCase)) throw new FormatException("Use ke end omit.");
                    KeEndOmit = true;
                    return "Leaves out the End of Message record. The " + Peer + " should treat the message as incomplete.";
                case "ke alpn":
                    if (!value.Equals("none", StringComparison.OrdinalIgnoreCase)) throw new FormatException("Use ke alpn none.");
                    KeAlpnNone = true;
                    return Server ? "Completes TLS without selecting the ntske/1 protocol. RFC 8915 clients abort." : "Leaves ntske/1 out of the TLS handshake. Servers should refuse.";
                case "sourceport":
                    if (value.Equals("other", StringComparison.OrdinalIgnoreCase)) SourcePort = 0;
                    else SourcePort = ParseInteger(value, 1, 65535);
                    return "Replies come from a different UDP port. Clients that connect their socket never see them.";
            }
            throw new FormatException("Unknown setting.");
        }

        private string Role { get { return Server ? "server" : "request"; } }
        private string Peer { get { return Server ? "client" : "server"; } }

        private string TimestampWarning(string keyword, TimestampRule rule)
        {
            if (!Server)
            {
                if (keyword == "transmit")
                {
                    if (rule.Kind == TimestampKind.Zero) return "Some servers drop a request with a zero transmit timestamp. The reply's origin echoes whatever is sent.";
                    return "The server echoes this value as the reply's origin timestamp. Offset and delay still use this computer's send time.";
                }
                return "Servers ignore this timestamp in a client request.";
            }
            string era = "";
            if (rule.Kind == TimestampKind.Absolute && NtpTime.Era(rule.Absolute) != 0)
                era = " It falls in NTP era " + NtpTime.Era(rule.Absolute) + ", which clients without era handling read as a 1900s date.";
            switch (keyword)
            {
                case "origin":
                    if (rule.Kind == TimestampKind.Echo) return null;
                    return "Clients discard a reply whose origin doesn't echo their transmit timestamp." + era;
                case "transmit":
                    if (rule.Kind == TimestampKind.Zero) return "Clients discard a reply with a zero transmit timestamp.";
                    return "The transmit timestamp no longer matches the served clock, so the client's offset and delay are skewed." + era;
                case "receive":
                    if (rule.Kind == TimestampKind.Zero) return "A zero receive timestamp makes the client's offset and delay meaningless.";
                    return "The receive timestamp no longer matches the served clock, so the client's offset and delay are skewed." + era;
                default:
                    if (rule.Kind == TimestampKind.Zero) return "A zero reference timestamp reports the server as never synchronized.";
                    return string.IsNullOrEmpty(era) ? null : era.Trim();
            }
        }

        private TimestampRule ParseTimestamp(string keyword, string value)
        {
            string text = value.Trim();
            string lower = text.ToLowerInvariant();
            if (lower == "echo")
            {
                if (keyword != "origin" || !Server) throw new FormatException("echo applies only to the origin timestamp of a server reply.");
                return new TimestampRule { Kind = TimestampKind.Echo };
            }
            if (lower == "zero") return new TimestampRule { Kind = TimestampKind.Zero };
            if (lower == "random" || (lower == "mismatch" && keyword == "origin")) return new TimestampRule { Kind = TimestampKind.Random };
            if (lower == "now") return new TimestampRule { Kind = TimestampKind.Now };
            if (lower.StartsWith("now+", StringComparison.Ordinal) || lower.StartsWith("now-", StringComparison.Ordinal))
            {
                double offset = ParseSeconds(text.Substring(4), false);
                return new TimestampRule { Kind = TimestampKind.Now, OffsetSeconds = lower[3] == '-' ? -offset : offset };
            }
            if (TryHexPrefix(text, out byte[] bytes))
            {
                if (bytes.Length != 8) throw new FormatException("Enter 16 hex digits for a raw 64-bit timestamp.");
                return new TimestampRule { Kind = TimestampKind.Raw, Raw = NtpPacket.ReadUInt64(bytes, 0) };
            }
            DateTimeOffset when;
            if (DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AllowWhiteSpaces, out when))
                return new TimestampRule { Kind = TimestampKind.Absolute, Absolute = when.UtcDateTime };
            throw new FormatException("Enter zero, random, now, now+SECONDS, now-SECONDS, a UTC time such as 2036-02-07T06:28:16Z, or hex followed by 16 hex digits" +
                (keyword == "origin" && Server ? ", or echo" : "") + ".");
        }

        private static int ParseInteger(string value, int min, int max)
        {
            int result;
            string text = value.Trim();
            bool ok = text.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
                ? int.TryParse(text.Substring(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out result)
                : int.TryParse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out result);
            if (!ok || result < min || result > max)
                throw new FormatException("Enter a whole number from " + min + " to " + max + ".");
            return result;
        }

        private static double ParsePercent(string value)
        {
            string text = value.Trim().TrimEnd('%').Trim();
            double result;
            if (!double.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out result) || result <= 0 || result > 100)
                throw new FormatException("Enter a percentage greater than 0 and at most 100, such as 30%.");
            return result;
        }

        // Accepts seconds with an optional unit: 1.5, 1.5s, 250ms, 10m, 2h, 365d.
        public static double ParseSeconds(string value, bool allowNegative)
        {
            string text = value.Trim().ToLowerInvariant();
            double scale = 1;
            if (text.EndsWith("ms", StringComparison.Ordinal)) { scale = 0.001; text = text.Substring(0, text.Length - 2); }
            else if (text.EndsWith("us", StringComparison.Ordinal) || text.EndsWith("µs", StringComparison.Ordinal)) { scale = 1e-6; text = text.Substring(0, text.Length - 2); }
            else if (text.EndsWith("s", StringComparison.Ordinal)) { text = text.Substring(0, text.Length - 1); }
            else if (text.EndsWith("m", StringComparison.Ordinal)) { scale = 60; text = text.Substring(0, text.Length - 1); }
            else if (text.EndsWith("h", StringComparison.Ordinal)) { scale = 3600; text = text.Substring(0, text.Length - 1); }
            else if (text.EndsWith("d", StringComparison.Ordinal)) { scale = 86400; text = text.Substring(0, text.Length - 1); }
            double result;
            if (!double.TryParse(text.Trim(), NumberStyles.Float, CultureInfo.InvariantCulture, out result) || double.IsNaN(result) || double.IsInfinity(result) ||
                (!allowNegative && result < 0))
                throw new FormatException("Enter a duration such as 1.5, 250ms, 10m, 2h, or 365d.");
            return result * scale;
        }

        private static double ParseMilliseconds(string value)
        {
            string text = value.Trim().ToLowerInvariant();
            double seconds = text.EndsWith("s", StringComparison.Ordinal) || text.EndsWith("m", StringComparison.Ordinal) ||
                text.EndsWith("h", StringComparison.Ordinal) || text.EndsWith("d", StringComparison.Ordinal)
                ? ParseSeconds(text, false) : ParseSeconds(text + "ms", false);
            return seconds * 1000;
        }

        private static bool TryHexPrefix(string value, out byte[] bytes)
        {
            bytes = null;
            string text = value.Trim();
            if (!text.StartsWith("hex", StringComparison.OrdinalIgnoreCase) || (text.Length > 3 && !char.IsWhiteSpace(text[3]) && text[3] != ':')) return false;
            bytes = ParseHex(text.Substring(3).TrimStart(':', ' ', '\t'));
            return true;
        }

        public static byte[] ParseHex(string value)
        {
            string text = value.Trim();
            if (text.StartsWith("hex", StringComparison.OrdinalIgnoreCase)) text = text.Substring(3);
            var digits = new StringBuilder();
            foreach (char c in text)
            {
                if (char.IsWhiteSpace(c) || c == ':' || c == '-') continue;
                if (!Uri.IsHexDigit(c)) throw new FormatException("'" + c + "' isn't a hex digit. Enter pairs of hex digits, optionally separated by spaces or colons.");
                digits.Append(c);
            }
            if (digits.Length % 2 != 0) throw new FormatException("Enter complete pairs of hex digits.");
            if (digits.Length > 2048) throw new FormatException("Keep hex data to 1024 bytes or fewer.");
            var result = new byte[digits.Length / 2];
            for (int i = 0; i < result.Length; i++)
                result[i] = byte.Parse(digits.ToString(i * 2, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            return result;
        }

        public static byte[] ParseReferenceId(string value)
        {
            string text = value.Trim();
            byte[] bytes;
            if (TryHexPrefix(text, out bytes))
            {
                if (bytes.Length != 4) throw new FormatException("Enter 8 hex digits for a reference ID.");
                return bytes;
            }
            IPAddress address;
            if (text.IndexOf('.') > 0 && IPAddress.TryParse(text, out address) && address.AddressFamily == AddressFamily.InterNetwork)
                return address.GetAddressBytes();
            if (text.Length >= 1 && text.Length <= 4 && text.All(c => c >= 0x20 && c <= 0x7E))
            {
                var id = new byte[4];
                Encoding.ASCII.GetBytes(text, 0, text.Length, id, 0);
                return id;
            }
            throw new FormatException("Enter a reference ID of up to 4 ASCII characters such as GPS, an IPv4 address, or hex followed by 8 hex digits.");
        }

        // Applies packet settings to a packet the caller built. Returns the bytes to send.
        public byte[] Shape(NtpPacket packet, ulong naturalOrigin, DateTime served)
        {
            if (Raw != null) return (byte[])Raw.Clone();
            return Finish(Header(packet, naturalOrigin, served).Encode());
        }

        // Applies the length, append, and raw settings to an encoded packet.
        public byte[] Finish(byte[] data)
        {
            if (Raw != null) return (byte[])Raw.Clone();
            if (Length.HasValue && Length.Value != data.Length) Array.Resize(ref data, Length.Value);
            if (Append != null)
            {
                int start = data.Length;
                Array.Resize(ref data, start + Append.Length);
                Array.Copy(Append, 0, data, start, Append.Length);
            }
            return data;
        }

        public NtpPacket Header(NtpPacket packet, ulong naturalOrigin, DateTime served)
        {
            var p = packet.Clone();
            if (Leap.HasValue) p.Leap = Leap.Value;
            if (Version.HasValue) p.Version = Version.Value;
            if (Mode.HasValue) p.Mode = Mode.Value;
            if (Stratum.HasValue) p.Stratum = Stratum.Value;
            if (Poll.HasValue) p.Poll = Poll.Value;
            if (Precision.HasValue) p.Precision = Precision.Value;
            if (RootDelay.HasValue) p.RootDelay = RootDelay.Value;
            if (RootDispersion.HasValue) p.RootDispersion = RootDispersion.Value;
            if (ReferenceId != null) p.ReferenceId = (byte[])ReferenceId.Clone();
            if (Reference != null) p.ReferenceTime = Reference.Resolve(p.ReferenceTime, served);
            if (Origin != null) p.OriginTime = Origin.Resolve(naturalOrigin, served);
            if (Receive != null) p.ReceiveTime = Receive.Resolve(p.ReceiveTime, served);
            if (Transmit != null) p.TransmitTime = Transmit.Resolve(p.TransmitTime, served);
            return p;
        }
    }

    public sealed class NetworkPrefix
    {
        public IPAddress Network { get; private set; }
        public int PrefixLength { get; private set; }

        public static NetworkPrefix Parse(string text)
        {
            string value = (text ?? "").Trim();
            int slash = value.IndexOf('/');
            IPAddress address;
            string addressText = slash < 0 ? value : value.Substring(0, slash);
            if (!IPAddress.TryParse(addressText, out address) || (address.AddressFamily == AddressFamily.InterNetwork && addressText.Count(c => c == '.') != 3))
                throw new FormatException("'" + value + "' isn't an IP address or prefix. Use an address such as 192.0.2.50 or a prefix such as 192.0.2.0/24.");
            if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
            int max = address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
            int length = max;
            if (slash >= 0 && (!int.TryParse(value.Substring(slash + 1), NumberStyles.None, CultureInfo.InvariantCulture, out length) || length < 0 || length > max))
                throw new FormatException("'" + value + "' has an invalid prefix length. Use 0 to " + max + ".");
            var bytes = address.GetAddressBytes();
            for (int bit = length; bit < max; bit++) bytes[bit / 8] &= (byte)~(0x80 >> (bit % 8));
            // Keep a zone such as fe80::1%5, so a link-local client on another interface doesn't match.
            var network = max == 128 ? new IPAddress(bytes, address.ScopeId) : new IPAddress(bytes);
            return new NetworkPrefix { Network = network, PrefixLength = length };
        }

        public bool Contains(IPAddress address)
        {
            if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
            if (address.AddressFamily != Network.AddressFamily) return false;
            if (address.AddressFamily == AddressFamily.InterNetworkV6 && Network.ScopeId != 0 && address.ScopeId != Network.ScopeId) return false;
            var candidate = address.GetAddressBytes();
            var network = Network.GetAddressBytes();
            for (int bit = 0; bit < PrefixLength; bit++)
            {
                int mask = 0x80 >> (bit % 8);
                if ((candidate[bit / 8] & mask) != (network[bit / 8] & mask)) return false;
            }
            return true;
        }

        public override string ToString()
        {
            int max = Network.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
            return PrefixLength == max ? Network.ToString() : Network + "/" + PrefixLength.ToString(CultureInfo.InvariantCulture);
        }
    }

    public sealed class NtpQueryResult
    {
        public string Server { get; set; }
        // Where a server nobody typed came from, such as "DHCP on Ethernet".
        public string Source { get; set; }
        public string Address { get; set; }
        public int Port { get; set; }
        public string Status { get; set; }
        public bool Responded { get; set; }
        public bool Usable { get; set; }
        public double? OffsetMs { get; set; }
        public double? DelayMs { get; set; }
        public double? RootDistanceMs { get; set; }
        public int? Stratum { get; set; }
        public string ReferenceId { get; set; }
        public string KissCode { get; set; }
        public int? Leap { get; set; }
        public DateTime? ServerTime { get; set; }
        public DateTime Sent { get; set; }
        public DateTime? Received { get; set; }
        public string ReplyFrom { get; set; }
        public int Duplicates { get; set; }
        public string Authentication { get; set; }
        public string Error { get; set; }
        public string[] Warnings { get; set; }
        public string[] Faults { get; set; }
        public NtpPacketView Request { get; set; }
        public NtpPacketView Reply { get; set; }
        public NtsKeResult Nts { get; set; }
        public int Round { get; set; }
        public DateTime Time { get; set; }
        public string ResultKind { get; set; }
        public string Selection { get; set; }
        public string Tally { get; set; }
        public string SelectionReason { get; set; }
        public string Reach { get; set; }
        public double? PollIntervalSeconds { get; set; }
        public double? JitterMs { get; set; }
        public NtpClientSample[] Samples { get; set; }
        public NtpSystemResult System { get; set; }
        public string SystemStatus { get; set; }

        internal NtpPacket ReplyPacket;
        // The reply came from the queried port and echoes the request, so it isn't a spoofed kiss-o'-death.
        internal bool Genuine;
        internal bool Authenticated;
        internal long ReceivedStamp;
        internal int SelectionCode;
        internal NtpQueryResult PeerHeader;
        internal IPAddress LocalAddress;
        internal double OffsetSeconds;
        internal double DelaySeconds;

        internal NtpQueryResult Copy() { return (NtpQueryResult)MemberwiseClone(); }
    }

    public sealed class NtpQueryOptions
    {
        public int Version = 4;
        public int TimeoutMs = 2000;
        public FaultPlan Fault;
        public IPAddress LocalAddress;
        public NtpKey Key;
        public bool Nts;
        public int NtsPort = 4460;
        public string CertificateFingerprint;
        public bool SkipCertificateCheck;
        public bool FetchIssuers;
        public int Round;
        internal int? AssociationPoll;
        // NTS sessions by server, so later rounds spend cookies instead of repeating key exchange.
        public ConcurrentDictionary<string, NtsKeResult> NtsSessions = new ConcurrentDictionary<string, NtsKeResult>(StringComparer.OrdinalIgnoreCase);

        internal NtpQueryOptions ForAssociationPoll(int exponent, int round)
        {
            var options = (NtpQueryOptions)MemberwiseClone();
            options.Round = round;
            options.AssociationPoll = exponent;
            return options;
        }
    }

    public static class NtpClient
    {
        // DNS APIs can outlive a caller's deadline on some platforms. Bound outstanding lookups.
        private static readonly SemaphoreSlim negotiatedDnsSlots = new SemaphoreSlim(32);

        public static Task<NtpQueryResult[]> QueryAll(string[] names, IPEndPoint[] endpoints, NtpQueryOptions options, CancellationToken token)
        {
            return Task.WhenAll(endpoints.Select((endpoint, index) => Task.Run(() => Query(names[index], endpoint, options, token))));
        }

        public static NtpQueryResult Query(string name, IPEndPoint endpoint, int version, int timeoutMs, FaultPlan fault, CancellationToken token)
        {
            return Query(name, endpoint, new NtpQueryOptions { Version = version, TimeoutMs = timeoutMs, Fault = fault }, token);
        }

        public static NtpQueryResult Query(string name, IPEndPoint endpoint, NtpQueryOptions options, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            try
            {
                var result = QueryCore(name, endpoint, options, token);
                token.ThrowIfCancellationRequested();
                return result;
            }
            catch (ObjectDisposedException) when (token.IsCancellationRequested) { throw new OperationCanceledException(token); }
            catch (SocketException) when (token.IsCancellationRequested) { throw new OperationCanceledException(token); }
        }

        private static NtpQueryResult QueryCore(string name, IPEndPoint endpoint, NtpQueryOptions options, CancellationToken token)
        {
            var fault = options.Fault;
            var result = new NtpQueryResult { Server = name, Address = endpoint.Address.ToString(), Port = endpoint.Port, Faults = new string[0], Warnings = new string[0], Authentication = "None",
                Round = options.Round, Time = DateTime.UtcNow };
            if (fault != null) result.Faults = fault.Rules.Select(rule => rule.Text).ToArray();
            var preface = new List<string>();
            NtsKeResult ke = null;
            if (options.Nts)
            {
                string host = name;
                int colon = host.LastIndexOf(':');
                if (host.StartsWith("[", StringComparison.Ordinal)) host = host.Substring(1, host.IndexOf(']') - 1);
                else if (colon > 0 && host.IndexOf(':') == colon) host = host.Substring(0, colon);
                NtsKeResult session;
                if (options.NtsSessions.TryGetValue(name, out session) && session.Cookies.Count > 0) ke = session;
                else
                {
                    ke = NtsKe.Exchange(host, new IPEndPoint(endpoint.Address, options.NtsPort), Math.Max(options.TimeoutMs, 5000),
                        options.CertificateFingerprint, options.SkipCertificateCheck, options.FetchIssuers, fault,
                        options.LocalAddress != null && options.LocalAddress.AddressFamily == endpoint.AddressFamily ? options.LocalAddress : null, token);
                    if (ke.Succeeded) options.NtsSessions[name] = ke;
                    preface.AddRange(ke.Warnings);
                }
                result.Nts = ke;
                result.Authentication = "NTS";
                if (!ke.Succeeded)
                {
                    result.Status = "NTS-KE failed";
                    result.Error = ke.Error;
                    result.Warnings = preface.ToArray();
                    return result;
                }
                if (ke.NtpServer != null)
                {
                    token.ThrowIfCancellationRequested();
                    IPAddress negotiated;
                    if (IPAddress.TryParse(ke.NtpServer, out negotiated)) endpoint = new IPEndPoint(negotiated, endpoint.Port);
                    else
                    {
                        if (ke.NtpServer.Length > 253 || Uri.CheckHostName(ke.NtpServer) != UriHostNameType.Dns)
                        {
                            result.Status = "NTS-KE failed";
                            result.Error = "The negotiated NTP server name is invalid.";
                            return result;
                        }
                        try
                        {
                            if (!negotiatedDnsSlots.Wait(0))
                            {
                                result.Status = "NTS-KE failed";
                                result.Error = "Too many negotiated NTP server lookups are in progress.";
                                return result;
                            }
                            Task<IPAddress[]> lookup;
                            try { lookup = Dns.GetHostAddressesAsync(ke.NtpServer); }
                            catch { negotiatedDnsSlots.Release(); throw; }
                            lookup.ContinueWith(completed =>
                            {
                                var ignored = completed.Exception;
                                negotiatedDnsSlots.Release();
                            }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
                            using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(token))
                            {
                                var wait = Task.Delay(Math.Max(1, options.TimeoutMs), deadline.Token);
                                var completed = Task.WhenAny(lookup, wait).GetAwaiter().GetResult();
                                deadline.Cancel();
                                token.ThrowIfCancellationRequested();
                                if (completed != lookup)
                                {
                                    result.Status = "NTS-KE failed";
                                    result.Error = "Resolving the negotiated NTP server didn't finish within " + options.TimeoutMs + " ms.";
                                    return result;
                                }
                            }
                            endpoint = new IPEndPoint(lookup.GetAwaiter().GetResult().First(a => a.AddressFamily == endpoint.AddressFamily), endpoint.Port);
                        }
                        catch (Exception error) when (error is SocketException || error is InvalidOperationException || error is ArgumentException)
                        {
                            result.Status = "NTS-KE failed";
                            result.Error = "Could not resolve the negotiated NTP server " + ke.NtpServer + ".";
                            return result;
                        }
                    }
                    result.Address = endpoint.Address.ToString();
                }
                if (ke.NtpPort.HasValue) endpoint = new IPEndPoint(endpoint.Address, ke.NtpPort.Value);
                else if (endpoint.Port != 123 && ke.NtpServer == null) endpoint = new IPEndPoint(endpoint.Address, 123);
                result.Port = endpoint.Port;
            }
            else if (options.Key != null) result.Authentication = "Key " + options.Key.Id + " (" + options.Key.Type + ")";
            token.ThrowIfCancellationRequested();
            using (var socket = new Socket(endpoint.AddressFamily, SocketType.Dgram, ProtocolType.Udp))
            using (token.Register(() => socket.Dispose()))
            {
                token.ThrowIfCancellationRequested();
                if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                {
                    try { socket.IOControl(-1744830452, new byte[] { 0, 0, 0, 0 }, null); } catch (SocketException) { }
                }
                if (options.LocalAddress != null && options.LocalAddress.AddressFamily != endpoint.AddressFamily)
                {
                    result.Status = "Address family mismatch";
                    result.Error = "The local address " + options.LocalAddress + " can't reach " + endpoint.Address + ". Choose a local address of the same family.";
                    return result;
                }
                socket.Bind(new IPEndPoint(options.LocalAddress ?? (endpoint.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any), 0));
                var request = new NtpPacket { Version = options.Version, Mode = 3 };
                bool association = options.AssociationPoll.HasValue;
                if (association)
                {
                    request.Poll = options.AssociationPoll.Value;
                    request.Precision = -20;
                    socket.Connect(endpoint);
                    result.LocalAddress = ((IPEndPoint)socket.LocalEndPoint).Address;
                }
                long sentStamp = Stopwatch.GetTimestamp();
                DateTime sent = DateTime.UtcNow;
                ulong t1 = NtpTime.Encode(sent);
                request.TransmitTime = t1;
                var header = fault != null ? fault.Header(request, 0, sent) : request;
                byte[] wire = header.Encode();
                byte[] uniqueId = null;
                if (ke != null) wire = NtsRequest(wire, ke, fault, out uniqueId);
                else if (options.Key != null) wire = AddMac(wire, options.Key, fault);
                if (fault != null) wire = fault.Finish(wire);
                var sentPacket = NtpPacket.Parse(wire, wire.Length);
                result.Request = sentPacket != null ? NtpDescribe.View(sentPacket, wire, sent) : NtpDescribe.ShortView(wire);
                ulong expectedOrigin = sentPacket != null ? sentPacket.TransmitTime : 0;
                result.Sent = sent;
                try
                {
                    if (association) socket.Send(wire);
                    else socket.SendTo(wire, endpoint);
                }
                catch (SocketException error)
                {
                    result.Status = "Send failed";
                    result.Error = "Could not send to " + endpoint + ". " + error.Message;
                    return result;
                }
                var buffer = new byte[4096];
                var wait = Stopwatch.StartNew();
                double deadline = options.TimeoutMs;
                double? lingerUntil = null;
                var expected = Normalize(endpoint.Address);
                while (true)
                {
                    var limit = lingerUntil ?? deadline;
                    double remaining = limit - wait.Elapsed.TotalMilliseconds;
                    if (remaining <= 0) break;
                    try
                    {
                        if (!socket.Poll((int)Math.Min(remaining * 1000, 100000), SelectMode.SelectRead)) continue;
                        EndPoint from = new IPEndPoint(endpoint.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
                        int length = association ? socket.Receive(buffer) : socket.ReceiveFrom(buffer, ref from);
                        long receivedStamp = Stopwatch.GetTimestamp();
                        DateTime received = DateTime.UtcNow;
                        var source = association ? endpoint : (IPEndPoint)from;
                        if (!Normalize(source.Address).Equals(expected)) continue;
                        if (result.Responded) { result.Duplicates++; continue; }
                        var data = new byte[length];
                        Array.Copy(buffer, data, length);
                        result.Responded = true;
                        result.Received = received;
                        result.ReceivedStamp = receivedStamp;
                        result.ReplyFrom = source.ToString();
                        lingerUntil = Math.Min(deadline, wait.Elapsed.TotalMilliseconds + 150);
                        ulong t4 = association ?
                            NtpTime.Add(t1, (receivedStamp - sentStamp) / (double)Stopwatch.Frequency) : NtpTime.Encode(received);
                        Evaluate(result, data, t1, t4, expectedOrigin, options, received, endpoint, source, ke, uniqueId);
                    }
                    catch (SocketException error) when (error.SocketErrorCode == SocketError.ConnectionReset ||
                        error.SocketErrorCode == SocketError.ConnectionRefused || error.SocketErrorCode == SocketError.MessageSize)
                    {
                        if (error.SocketErrorCode != SocketError.MessageSize && !result.Responded)
                        {
                            result.Status = "Port unreachable";
                            result.Error = endpoint + " reported that nothing is listening on UDP port " + endpoint.Port + ".";
                            return result;
                        }
                    }
                    catch (ObjectDisposedException)
                    {
                        token.ThrowIfCancellationRequested();
                        throw;
                    }
                }
                if (!result.Responded)
                {
                    result.Status = "No reply";
                    result.Error = "No reply from " + endpoint + " within " + options.TimeoutMs + " ms." +
                        (options.Key != null ? " Servers often ignore requests signed with a key they don't have." : "");
                }
                else if (result.Duplicates > 0)
                {
                    result.Warnings = result.Warnings.Concat(new[] { "Received " + result.Duplicates + " duplicate " + (result.Duplicates == 1 ? "reply" : "replies") + ". Clients use the first and ignore the rest." }).ToArray();
                }
                if (preface.Count > 0) result.Warnings = preface.Concat(result.Warnings).ToArray();
            }
            return result;
        }

        public static byte[] AddMac(byte[] wire, NtpKey key, FaultPlan fault)
        {
            if (fault != null && fault.MacMode == "none") return wire;
            if (fault != null && fault.MacMode == "nak") return Bytes.Join(wire, new byte[4]);
            var mac = key.Mac(wire, fault != null && fault.KeyId.HasValue ? fault.KeyId.Value : key.Id);
            if (fault != null && fault.MacMode == "bad") mac[mac.Length - 1] ^= 0x01;
            return Bytes.Join(wire, mac);
        }

        private static byte[] NtsRequest(byte[] header, NtsKeResult ke, FaultPlan fault, out byte[] uniqueId)
        {
            uniqueId = Bytes.Random(32);
            var cookie = (byte[])ke.Cookies[0].Clone();
            ke.Cookies.RemoveAt(0);
            if (fault != null && fault.NtsCookieBad) cookie[cookie.Length - 1] ^= 0x01;
            var fields = new List<byte[]> { header };
            if (fault == null || fault.NtsUid != "none") fields.Add(NtpTrailer.Field(NtsNames.UniqueIdentifier, uniqueId));
            fields.Add(NtpTrailer.Field(NtsNames.Cookie, cookie));
            int placeholders = fault != null && fault.NtsPlaceholders.HasValue ? fault.NtsPlaceholders.Value : 0;
            for (int i = 0; i < placeholders; i++) fields.Add(NtpTrailer.Field(NtsNames.CookiePlaceholder, new byte[cookie.Length]));
            var associated = Bytes.Join(fields.ToArray());
            if (fault != null && fault.NtsAuth == "none") return associated;
            return Bytes.Join(associated, NtsPacket.Authenticator(ke.ClientKey, associated, new byte[0], fault != null ? fault.NtsAuth : null));
        }

        private static IPAddress Normalize(IPAddress address)
        {
            return address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
        }

        internal static byte[] AddressReferenceId(IPAddress address)
        {
            byte[] bytes = Normalize(address).GetAddressBytes();
            if (bytes.Length == 4) return bytes;
            using (var md5 = MD5.Create()) return md5.ComputeHash(bytes).Take(4).ToArray();
        }

        private static void Evaluate(NtpQueryResult result, byte[] data, ulong t1, ulong t4, ulong expectedOrigin, NtpQueryOptions options, DateTime received,
            IPEndPoint endpoint, IPEndPoint source, NtsKeResult ke, byte[] uniqueId)
        {
            var reply = NtpPacket.Parse(data, data.Length);
            if (reply == null)
            {
                result.Reply = NtpDescribe.ShortView(data);
                result.Status = "Short reply";
                result.Error = "The reply is " + data.Length + " bytes, shorter than the 48-byte NTP header.";
                return;
            }
            result.ReplyPacket = reply;
            result.Genuine = expectedOrigin != 0 && reply.OriginTime == expectedOrigin && source.Port == endpoint.Port;
            result.Reply = NtpDescribe.View(reply, data, received);
            var warnings = NtpChecks.Reply(reply, data.Length, expectedOrigin, options.Version, received);
            if (source.Port != endpoint.Port)
                warnings.Insert(0, "The reply came from UDP port " + source.Port + " instead of " + endpoint.Port + ". Clients that connect their socket never see it.");
            bool authenticated = true;
            if (ke != null) authenticated = CheckNts(result, data, reply, ke, uniqueId, warnings);
            else if (options.Key != null) authenticated = CheckMac(result, data, options.Key, warnings);
            result.Authenticated = authenticated;
            result.Stratum = reply.Stratum;
            result.Leap = reply.Leap;
            result.ReferenceId = result.Reply.ReferenceId;
            result.KissCode = result.Reply.KissCode;
            result.ServerTime = result.Reply.TransmitTime;
            double rootDelay = options.AssociationPoll.HasValue ?
                unchecked((int)reply.RootDelay) / 65536.0 : NtpTime.ShortToSeconds(reply.RootDelay);
            double rootDistance = rootDelay / 2 + NtpTime.ShortToSeconds(reply.RootDispersion);
            result.RootDistanceMs = rootDistance * 1000;
            if (reply.ReceiveTime != 0 && reply.TransmitTime != 0)
            {
                double t21 = NtpTime.Difference(reply.ReceiveTime, t1);
                double t34 = NtpTime.Difference(reply.TransmitTime, t4);
                result.OffsetSeconds = (t21 + t34) / 2;
                result.DelaySeconds = NtpTime.Difference(t4, t1) - NtpTime.Difference(reply.TransmitTime, reply.ReceiveTime);
                result.OffsetMs = result.OffsetSeconds * 1000;
                result.DelayMs = result.DelaySeconds * 1000;
                if (result.DelaySeconds < 0) warnings.Add("The round-trip delay is negative (" + NtpTime.Duration(result.DelaySeconds) + "). The server's timestamps are inconsistent.");
            }
            result.Warnings = warnings.ToArray();
            bool kiss = reply.Stratum == 0;
            bool validReference = reply.ReferenceTime == 0 || NtpTime.Difference(reply.ReferenceTime, reply.TransmitTime) <= 0;
            result.Usable = authenticated && !kiss && reply.Mode == 4 && reply.Version >= 1 && reply.Version <= 4 && reply.Leap != 3 && reply.Stratum <= 15 &&
                reply.OriginTime == expectedOrigin && reply.TransmitTime != 0 && reply.ReceiveTime != 0 &&
                (options.AssociationPoll.HasValue ? result.Genuine && validReference : rootDistance <= NtpChecks.MaxDistance && result.DelaySeconds >= 0);
            if (kiss) result.Status = "Kiss " + (result.KissCode ?? "(stratum 0)");
            else if (!authenticated) result.Status = "Not authenticated";
            else if (reply.Leap == 3 || reply.Stratum == 16) result.Status = "Unsynchronized";
            else if (!result.Usable) result.Status = "Rejected";
            else result.Status = warnings.Count > 0 ? "OK with warnings" : "OK";
        }

        private static bool CheckMac(NtpQueryResult result, byte[] data, NtpKey key, List<string> warnings)
        {
            var trailer = NtpTrailer.Parse(data, data.Length);
            if (trailer.Mac == null)
            {
                warnings.Insert(0, "The reply has no MAC. A client that requires key " + key.Id + " discards it.");
                result.Authentication = "Key " + key.Id + ": reply not signed";
                return false;
            }
            uint id = NtpPacket.ReadUInt32(trailer.Mac, 0);
            if (trailer.Mac.Length == 4)
            {
                warnings.Insert(0, "The server sent a crypto-NAK: it couldn't authenticate the request. Check that it has key " + key.Id + " with the same type and secret.");
                result.Authentication = "Key " + key.Id + ": crypto-NAK";
                return false;
            }
            if (id != key.Id)
            {
                warnings.Insert(0, "The reply is signed with key ID " + id + " instead of " + key.Id + ".");
                result.Authentication = "Key " + key.Id + ": reply uses key " + id;
                return false;
            }
            var expected = key.Digest(data, trailer.MacOffset);
            var actual = Bytes.Slice(trailer.Mac, 4, trailer.Mac.Length - 4);
            if (actual.Length != expected.Length || !CryptographicOperations.FixedTimeEquals(actual, expected))
            {
                warnings.Insert(0, "The reply's MAC doesn't verify with key " + key.Id + " (" + key.Type + "). Clients discard it.");
                result.Authentication = "Key " + key.Id + ": MAC failed";
                return false;
            }
            result.Authentication = "Key " + key.Id + " (" + key.Type + ") verified";
            return true;
        }

        private static bool CheckNts(NtpQueryResult result, byte[] data, NtpPacket reply, NtsKeResult ke, byte[] uniqueId, List<string> warnings)
        {
            var trailer = NtpTrailer.Parse(data, data.Length);
            if (trailer.Error != null) warnings.Add(trailer.Error);
            var uid = trailer.Fields.FirstOrDefault(field => field.Type == NtsNames.UniqueIdentifier);
            if (uid == null || !uid.Value.SequenceEqual(uniqueId))
            {
                warnings.Insert(0, uid == null ? "The reply has no Unique Identifier. NTS clients discard it." : "The reply's Unique Identifier doesn't match the request. NTS clients discard it.");
                result.Authentication = "NTS: Unique Identifier mismatch";
                return false;
            }
            if (reply.Stratum == 0 && NtpDescribe.IsPrintable(reply.ReferenceId) && NtpDescribe.Ascii(reply.ReferenceId) == "NTSN")
            {
                // The server can't use these cookies, so the next round repeats key exchange.
                ke.Cookies.Clear();
                result.Authentication = "NTS: NAK";
                return false;
            }
            var authenticator = trailer.Fields.FirstOrDefault(field => field.Type == NtsNames.Authenticator);
            if (authenticator == null)
            {
                warnings.Insert(0, "The reply has no NTS authenticator. NTS clients discard it.");
                result.Authentication = "NTS: reply not authenticated";
                return false;
            }
            var plaintext = uid.Offset < authenticator.Offset ? NtsPacket.OpenAuthenticator(ke.ServerKey, data, authenticator) : null;
            if (plaintext == null)
            {
                warnings.Insert(0, "The reply's NTS authenticator doesn't verify. NTS clients discard it.");
                result.Authentication = "NTS: authentication failed";
                return false;
            }
            var fresh = NtsPacket.InnerFields(plaintext).Where(field => field.Type == NtsNames.Cookie).Select(field => field.Value).ToList();
            ke.Cookies.AddRange(fresh.Take(Math.Max(0, 8 - ke.Cookies.Count)));
            int cookies = fresh.Count;
            if (cookies == 0) warnings.Add("The reply carries no new cookies. A client runs out after 8 requests and repeats key exchange.");
            result.Authentication = "NTS verified, " + cookies + " new cookie" + (cookies == 1 ? "" : "s");
            return true;
        }
    }

    public sealed class NtpServerSettings
    {
        public string TimeSource = "System";
        public int Stratum = 1;
        public byte[] ReferenceId;
        public int Precision = -20;
        public double ClockOffsetSeconds;
        public DateTime? StartTime;
        public bool Frozen;
        public double ClockRatePpm;
        public IPEndPoint[] Upstreams = new IPEndPoint[0];
        public string[] UpstreamNames = new string[0];
        public int UpstreamPollSeconds;
        public int UpstreamTimeoutMs = 2000;
        public FaultPlan Fault;
        public NetworkPrefix[] FaultClients = new NetworkPrefix[0];
        public Dictionary<uint, NtpKey> Keys = new Dictionary<uint, NtpKey>();
        public bool RequireAuthentication;
        public bool Nts;
        public int NtsPort = 4460;
        public X509Certificate2[] CertificateChain;
        public AsymmetricAlgorithm CertificateKey;
        public bool ControlQueries;
        public IPEndPoint[] Broadcasts = new IPEndPoint[0];
        public int BroadcastIntervalSeconds = 64;
        public int BroadcastTtl = 1;
        public uint? BroadcastKeyId;
        public FaultPlan BroadcastFault;
    }

    // What the server knows about one upstream server, for control queries.
    internal sealed class UpstreamPeer
    {
        public int AssociationId;
        public string Name;
        public IPEndPoint Endpoint;
        public int Reach { get { return Last?.Reach == null ? 0 : Convert.ToInt32(Last.Reach, 8); } }
        public int Events;
        public bool Selected { get { return Last != null && Last.SelectionCode == 6; } }
        public NtpQueryResult Last;
    }

    public sealed class NtpServerEvent
    {
        public DateTime Time { get; set; }
        public string Event { get; set; }
        public string Client { get; set; }
        public string Summary { get; set; }
        public bool Faulted { get; set; }
        public string[] Faults { get; set; }
        public string[] Warnings { get; set; }
        public string[] Notes { get; set; }
        public double? ClientClockOffsetMs { get; set; }
        public string ClientClock { get; set; }
        public NtpPacketView Request { get; set; }
        public NtpPacketView Reply { get; set; }
        public string Endpoint { get; set; }
        public string NtsEndpoint { get; set; }
        public string Authentication { get; set; }
        public string[] KeRequest { get; set; }
        public string[] KeResponse { get; set; }
        public NtpQueryResult[] Upstream { get; set; }
    }

    internal static class NtpSocket
    {
        // On Linux with .NET Core 3.1, disposing a UDP socket waits for a blocked ReceiveFrom until another packet arrives.
        // Receive loops wait here instead, so they notice that the owner is stopping.
        internal static bool WaitReadable(Socket socket)
        {
            return socket.Poll(100000, SelectMode.SelectRead);
        }
    }

    public sealed class NtpServer : IDisposable
    {
        private const int MaxEvents = 5000;
        private readonly NtpServerSettings settings;
        private readonly List<Socket> sockets = new List<Socket>();
        private readonly ConcurrentQueue<NtpServerEvent> events = new ConcurrentQueue<NtpServerEvent>();
        private readonly CancellationTokenSource stop = new CancellationTokenSource();
        private readonly System.Diagnostics.Stopwatch elapsed = System.Diagnostics.Stopwatch.StartNew();
        private readonly DateTime startedReal;
        private readonly DateTime startServed;
        private readonly object clockLock = new object();
        private readonly Random random = new Random();
        private volatile string error;
        private int eventCount;
        private int disposed;
        private int pendingReplies;
        private const int MaxPendingReplies = 256;
        private Task upstreamLoop;
        private NtsKeServer keServer;
        private readonly NtsCookieJar cookies = new NtsCookieJar();
        private readonly List<UpstreamPeer> peers = new List<UpstreamPeer>();
        private Task broadcastLoop;
        private int broadcastCount;

        // Upstream state.
        private bool synchronized;
        private double upstreamOffset;
        private int upstreamStratum;
        private byte[] upstreamReferenceId = new byte[4];
        private double upstreamRootDelay;
        private double upstreamRootDispersion;
        private double upstreamUpdatedAt;
        private double upstreamJitter;
        private int upstreamLeap;
        private DateTime lastSyncReal;

        public IPEndPoint Endpoint { get; private set; }
        public IPEndPoint NtsEndpoint { get { return keServer != null ? keServer.Endpoint : null; } }
        public string Error { get { return error; } }
        public long Dropped;
        private readonly Func<IPEndPoint, bool, int, int, Socket> bindProtected;

        public NtpServer(IPAddress address, int port, NtpServerSettings configuration) : this(address, port, configuration, null) { }

        // A pre-bound socket comes from an elevated helper that bound a privileged port and dropped its privileges.
        public NtpServer(IPAddress address, int port, NtpServerSettings configuration, Socket preBound)
            : this(address, port, configuration, preBound, null) { }

        public NtpServer(IPAddress address, int port, NtpServerSettings configuration, Socket preBound,
            Func<IPEndPoint, bool, int, int, Socket> bindProtected)
        {
            settings = configuration;
            this.bindProtected = bindProtected;
            startedReal = DateTime.UtcNow;
            startServed = configuration.StartTime ?? startedReal.AddTicks((long)Math.Round(configuration.ClockOffsetSeconds * TimeSpan.TicksPerSecond));
            try
            {
                var addresses = preBound != null ? new List<IPAddress>() : IsWildcard(address) ? InterfaceAddresses(address.AddressFamily).ToList() : new List<IPAddress> { address };
                if (preBound != null) sockets.Add(preBound);
                if (addresses.Count == 0 && preBound == null) throw new SocketException((int)SocketError.AddressNotAvailable);
                int boundPort = preBound != null ? ((IPEndPoint)preBound.LocalEndPoint).Port : port;
                SocketException firstFailure = null;
                foreach (var local in addresses)
                {
                    Socket socket = null;
                    try
                    {
                        var endpoint = new IPEndPoint(local, boundPort);
                        socket = bindProtected?.Invoke(endpoint, false, 0, 0);
                        if (socket == null)
                        {
                            socket = new Socket(local.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
                            if (local.AddressFamily == AddressFamily.InterNetworkV6) socket.DualMode = false;
                            socket.ExclusiveAddressUse = true;
                            if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                            {
                                try { socket.IOControl(-1744830452, new byte[] { 0, 0, 0, 0 }, null); } catch (SocketException) { }
                            }
                            socket.Bind(endpoint);
                        }
                        boundPort = ((IPEndPoint)socket.LocalEndPoint).Port;
                    }
                    catch (SocketException failure) when (IsWildcard(address))
                    {
                        // A wildcard listener answers on every address that binds. Others may be tentative or in use.
                        socket?.Dispose();
                        if (firstFailure == null) firstFailure = failure;
                        continue;
                    }
                    catch { socket?.Dispose(); throw; }
                    sockets.Add(socket);
                }
                if (sockets.Count == 0) throw firstFailure ?? new SocketException((int)SocketError.AddressNotAvailable);
                Endpoint = new IPEndPoint(address, boundPort);
                foreach (var socket in sockets)
                {
                    var bound = socket;
                    var thread = new Thread(() => Receive(bound)) { IsBackground = true, Name = "NTP server " + bound.LocalEndPoint };
                    thread.Start();
                }
                if (settings.Nts)
                {
                    keServer = new NtsKeServer(address, settings.NtsPort, settings.CertificateChain, settings.CertificateKey, cookies, boundPort,
                        client => FaultApplies(client) ? settings.Fault : null, Emit,
                        bindProtected?.Invoke(new IPEndPoint(address, settings.NtsPort), true, 0, 32));
                }
                for (int i = 0; i < settings.Upstreams.Length; i++)
                    peers.Add(new UpstreamPeer { AssociationId = 1001 + i, Name = settings.UpstreamNames[i], Endpoint = settings.Upstreams[i] });
                if (settings.TimeSource == "Upstream") upstreamLoop = Task.Run(() => PollUpstream());
                if (settings.Broadcasts.Length > 0)
                {
                    foreach (var socket in sockets)
                    {
                        socket.EnableBroadcast = true;
                        if (socket.AddressFamily == AddressFamily.InterNetwork) socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastTimeToLive, settings.BroadcastTtl);
                        else socket.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.MulticastTimeToLive, settings.BroadcastTtl);
                    }
                    broadcastLoop = Task.Run(() => Broadcast());
                }
            }
            catch { Dispose(); throw; }
        }

        private static bool IsWildcard(IPAddress address)
        {
            return address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any);
        }

        private static bool OnSubnet(IPAddress local, IPAddress destination)
        {
            if (local.AddressFamily != AddressFamily.InterNetwork || destination.AddressFamily != AddressFamily.InterNetwork) return false;
            var unicast = System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()
                .SelectMany(adapter => adapter.GetIPProperties().UnicastAddresses)
                .FirstOrDefault(ip => ip.Address.Equals(local) && ip.IPv4Mask != null);
            if (unicast == null) return false;
            byte[] mask = unicast.IPv4Mask.GetAddressBytes(), a = local.GetAddressBytes(), b = destination.GetAddressBytes();
            return Enumerable.Range(0, 4).All(i => (a[i] & mask[i]) == (b[i] & mask[i]));
        }

        private static IEnumerable<IPAddress> InterfaceAddresses(AddressFamily family)
        {
            return System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()
                .Where(adapter => adapter.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Down)
                .SelectMany(adapter => adapter.GetIPProperties().UnicastAddresses).Select(ip => ip.Address)
                .Where(address => address.AddressFamily == family).Distinct();
        }

        public NtpServerEvent NextEvent()
        {
            NtpServerEvent next;
            if (!events.TryDequeue(out next)) return null;
            Interlocked.Decrement(ref eventCount);
            return next;
        }

        private void Emit(NtpServerEvent item)
        {
            if (Interlocked.Increment(ref eventCount) > MaxEvents)
            {
                Interlocked.Decrement(ref eventCount);
                Interlocked.Increment(ref Dropped);
                return;
            }
            events.Enqueue(item);
        }

        // The time this server serves, given this computer's clock.
        public DateTime Served(DateTime real)
        {
            switch (settings.TimeSource)
            {
                case "Custom":
                    if (settings.Frozen) return startServed;
                    double seconds = (real - startedReal).TotalSeconds * (1 + settings.ClockRatePpm / 1e6);
                    return startServed.AddTicks((long)Math.Round(seconds * TimeSpan.TicksPerSecond));
                case "Upstream":
                    lock (clockLock) return real.AddTicks((long)Math.Round(upstreamOffset * TimeSpan.TicksPerSecond));
                default:
                    return real;
            }
        }

        public string Describe()
        {
            switch (settings.TimeSource)
            {
                case "Custom":
                    var now = Served(DateTime.UtcNow);
                    string text = "Custom clock at " + NtpTime.Format(now);
                    if (settings.Frozen) text += ", frozen";
                    else if (settings.ClockRatePpm != 0) text += ", running " + settings.ClockRatePpm.ToString("+0.###;-0.###", CultureInfo.InvariantCulture) + " ppm";
                    return text;
                case "Upstream":
                    return "Upstream " + string.Join(", ", settings.UpstreamNames);
                default:
                    return "This computer's clock";
            }
        }

        private NtpPacket BuildReply(NtpPacket request, DateTime receivedReal, DateTime receivedServed)
        {
            var reply = new NtpPacket
            {
                Version = request.Version,
                Mode = 4,
                Poll = request.Poll,
                Precision = settings.Precision,
                OriginTime = request.TransmitTime,
                ReceiveTime = NtpTime.Encode(receivedServed)
            };
            if (settings.TimeSource == "Upstream")
            {
                lock (clockLock)
                {
                    if (!UpstreamInSync())
                    {
                        reply.Leap = 3;
                        reply.Stratum = 0;
                        reply.ReferenceId = Encoding.ASCII.GetBytes("INIT");
                        reply.RootDispersion = NtpTime.SecondsToShort(16);
                        return reply;
                    }
                    reply.Stratum = upstreamStratum;
                    reply.Leap = upstreamLeap;
                    reply.ReferenceId = (byte[])upstreamReferenceId.Clone();
                    reply.RootDelay = NtpTime.SecondsToShort(upstreamRootDelay);
                    double age = Math.Max(0, elapsed.Elapsed.TotalSeconds - upstreamUpdatedAt);
                    reply.RootDispersion = NtpTime.SecondsToShort(upstreamRootDispersion + 15e-6 * age);
                    reply.ReferenceTime = NtpTime.Encode(lastSyncReal.AddTicks((long)Math.Round(upstreamOffset * TimeSpan.TicksPerSecond)));
                    return reply;
                }
            }
            reply.Stratum = settings.Stratum;
            reply.ReferenceId = settings.ReferenceId ?? Encoding.ASCII.GetBytes("LOCL");
            reply.RootDispersion = NtpTime.SecondsToShort(0.01);
            // A local reference refreshes every 64 seconds, like a local clock driver.
            double sinceStart = (receivedReal - startedReal).TotalSeconds;
            DateTime referenceReal = settings.Frozen ? startedReal : startedReal.AddSeconds(Math.Floor(Math.Max(0, sinceStart) / 64) * 64);
            reply.ReferenceTime = NtpTime.Encode(Served(referenceReal));
            return reply;
        }

        private bool FaultApplies(IPAddress client)
        {
            return settings.Fault != null && settings.FaultClients.Any(prefix => prefix.Contains(client));
        }

        private void Receive(Socket socket)
        {
            var buffer = new byte[2048];
            while (Volatile.Read(ref disposed) == 0)
            {
                EndPoint remote = new IPEndPoint(socket.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
                int length;
                DateTime receivedReal;
                try
                {
                    if (!NtpSocket.WaitReadable(socket)) continue;
                    length = socket.ReceiveFrom(buffer, ref remote);
                    receivedReal = DateTime.UtcNow;
                }
                catch (SocketException failure) when (failure.SocketErrorCode == SocketError.ConnectionReset || failure.SocketErrorCode == SocketError.MessageSize)
                {
                    continue;
                }
                catch (Exception failure) when (failure is ObjectDisposedException || failure is SocketException)
                {
                    if (Volatile.Read(ref disposed) == 0) error = "The NTP listener stopped. " + failure.Message;
                    return;
                }
                var data = new byte[length];
                Array.Copy(buffer, data, length);
                try { Handle(socket, data, (IPEndPoint)remote, receivedReal); }
                catch (Exception failure)
                {
                    Emit(new NtpServerEvent { Time = receivedReal, Event = "Error", Client = remote.ToString(), Summary = failure.Message });
                }
            }
        }

        private void Handle(Socket socket, byte[] data, IPEndPoint client, DateTime receivedReal)
        {
            DateTime receivedServed = Served(receivedReal);
            var item = new NtpServerEvent { Time = receivedReal, Client = client.ToString(), Faults = new string[0], Warnings = new string[0], Notes = new string[0] };
            if (data.Length >= 2 && (data[0] & 7) == 6 && (data[1] & 0x80) == 0)
            {
                HandleControl(socket, data, client, item);
                return;
            }
            var request = NtpPacket.Parse(data, data.Length);
            if (request == null)
            {
                item.Event = "Ignored";
                item.Request = NtpDescribe.ShortView(data);
                item.Summary = "Ignored a " + data.Length + "-byte datagram, shorter than the 48-byte NTP header.";
                Emit(item);
                return;
            }
            item.Request = NtpDescribe.View(request, data, receivedServed);
            var notes = NtpChecks.Request(request, data.Length);
            var trailer = NtpTrailer.Parse(data, data.Length);
            if (trailer.Error != null) notes.Add(trailer.Error);
            if (request.TransmitTime != 0)
            {
                double clientOffset = NtpTime.Difference(request.TransmitTime, NtpTime.Encode(receivedServed));
                item.ClientClockOffsetMs = clientOffset * 1000;
                item.ClientClock = Math.Abs(clientOffset) < 0.0005 ? "matches this server" :
                    NtpTime.Duration(Math.Abs(clientOffset)) + (clientOffset > 0 ? " ahead" : " behind") + " (approximate)";
            }
            if (request.Mode != 3 || request.Version < 1 || request.Version > 4)
            {
                item.Event = "Ignored";
                item.Summary = request.Mode != 3
                    ? "Ignored a mode " + request.Mode + " (" + NtpDescribe.Modes[request.Mode].ToLowerInvariant() + ") packet. This server answers mode 3 client requests."
                    : "Ignored a version " + request.Version + " request. Servers answer versions 1 to 4.";
                item.Notes = notes.ToArray();
                Emit(item);
                return;
            }
            var reply = BuildReply(request, receivedReal, receivedServed);
            bool faulted = FaultApplies(client.Address);
            var fault = faulted ? settings.Fault : null;
            item.Faulted = faulted;
            if (faulted) item.Faults = fault.Rules.Where(rule => !rule.Keyword.StartsWith("ke ", StringComparison.Ordinal)).Select(rule => rule.Text).ToArray();
            item.Faulted = item.Faults.Length > 0;
            Func<byte[], byte[]> secure;
            if (!Authenticate(data, trailer, fault, notes, item, reply, out secure))
            {
                item.Notes = notes.ToArray();
                Emit(item);
                return;
            }
            item.Notes = notes.ToArray();
            if (fault != null && fault.DropPercent > 0)
            {
                double roll;
                lock (random) roll = random.NextDouble() * 100;
                if (roll < fault.DropPercent)
                {
                    item.Event = "Dropped";
                    item.Summary = "Dropped the reply (drop " + fault.DropPercent.ToString("0.##", CultureInfo.InvariantCulture) + "%).";
                    Emit(item);
                    return;
                }
            }
            // Immediate replies go out on the receive path. Delayed replies wait elsewhere, up to a limit,
            // so a faulted client's backlog can't hold up replies to other clients.
            bool waits = fault != null && (fault.HoldMs > 0 || fault.DelayMs > 0 || fault.JitterMs > 0);
            if (waits && Interlocked.Increment(ref pendingReplies) > MaxPendingReplies)
            {
                Interlocked.Decrement(ref pendingReplies);
                item.Event = "Dropped";
                item.Summary = "Dropped the reply because " + MaxPendingReplies + " delayed replies are already waiting.";
                Emit(item);
                return;
            }
            Func<Task> send = async () =>
            {
                try
                {
                    if (fault != null && fault.HoldMs > 0) await PreciseDelay(fault.HoldMs, stop.Token).ConfigureAwait(false);
                    DateTime sendReal = DateTime.UtcNow;
                    DateTime sendServed = Served(sendReal);
                    reply.TransmitTime = NtpTime.Encode(sendServed);
                    var header = fault != null ? fault.Header(reply, request.TransmitTime, sendServed) : reply;
                    byte[] wire = secure(header.Encode());
                    if (fault != null) wire = fault.Finish(wire);
                    var sentPacket = NtpPacket.Parse(wire, wire.Length);
                    item.Reply = sentPacket != null ? NtpDescribe.View(sentPacket, wire, sendServed) : NtpDescribe.ShortView(wire);
                    item.Warnings = sentPacket != null
                        ? NtpChecks.Reply(sentPacket, wire.Length, request.TransmitTime, request.Version, sendReal).ToArray()
                        : new[] { "The reply is shorter than the 48-byte NTP header. Clients drop it." };
                    if (fault != null && fault.SourcePort.HasValue)
                        item.Warnings = new[] { "Sent from a different UDP port. Clients that connect their socket never see it." }.Concat(item.Warnings).ToArray();
                    double delayMs = fault != null ? fault.DelayMs : 0;
                    if (fault != null && fault.JitterMs > 0)
                        lock (random) delayMs += (random.NextDouble() * 2 - 1) * fault.JitterMs;
                    if (delayMs > 0) await PreciseDelay(delayMs, stop.Token).ConfigureAwait(false);
                    int copies = 1 + (fault != null ? fault.Duplicates : 0);
                    Socket sender = socket;
                    Socket temporary = null;
                    try
                    {
                        if (fault != null && fault.SourcePort.HasValue)
                        {
                            var endpoint = new IPEndPoint(((IPEndPoint)socket.LocalEndPoint).Address, fault.SourcePort.Value);
                            temporary = bindProtected?.Invoke(endpoint, false, 0, 0);
                            if (temporary == null)
                            {
                                temporary = new Socket(socket.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
                                if (socket.AddressFamily == AddressFamily.InterNetworkV6) temporary.DualMode = false;
                                temporary.Bind(endpoint);
                            }
                            sender = temporary;
                        }
                        for (int copy = 0; copy < copies; copy++) sender.SendTo(wire, client);
                    }
                    finally { if (temporary != null) temporary.Dispose(); }
                    item.Event = faulted && item.Faults.Length > 0 ? "Faulted reply" : "Replied";
                    item.Summary = (sentPacket != null ? NtpDescribe.Summarize(sentPacket) : wire.Length + "-byte reply") +
                        (copies > 1 ? " ×" + copies : "") + (delayMs > 0 ? ", delayed " + NtpTime.Duration(delayMs / 1000) : "");
                    Emit(item);
                }
                catch (OperationCanceledException) { }
                catch (Exception failure) when (failure is SocketException || failure is ObjectDisposedException || failure is IOException)
                {
                    if (Volatile.Read(ref disposed) != 0) return;
                    item.Event = "Error";
                    item.Summary = "Could not reply to " + client + ". " + failure.Message;
                    Emit(item);
                }
            };
            if (!waits) { send(); return; }
            Task.Run(async () =>
            {
                try { await send().ConfigureAwait(false); }
                finally { Interlocked.Decrement(ref pendingReplies); }
            });
        }

        // Checks a request's MAC or NTS fields. Returns false when the request gets no normal reply,
        // and sets secure to add the matching authentication to the reply.
        private bool Authenticate(byte[] data, NtpTrailer trailer, FaultPlan fault, List<string> notes, NtpServerEvent item, NtpPacket reply, out Func<byte[], byte[]> secure)
        {
            secure = wire => wire;
            item.Authentication = "None";
            var authenticator = trailer.Fields.FirstOrDefault(field => field.Type == NtsNames.Authenticator);
            // Fields after the authenticator aren't authenticated, so they're ignored (RFC 8915 section 5.6).
            var covered = trailer.Fields.Where(field => authenticator == null || field.Offset < authenticator.Offset).ToList();
            var uid = covered.FirstOrDefault(field => field.Type == NtsNames.UniqueIdentifier);
            var cookie = covered.FirstOrDefault(field => field.Type == NtsNames.Cookie);
            if (uid != null || cookie != null || authenticator != null)
            {
                item.Authentication = "NTS";
                if (!settings.Nts) notes.Add("The request carries NTS fields, but NTS isn't enabled. The reply is unauthenticated.");
                else
                {
                    byte[] clientKey, serverKey;
                    string problem = null;
                    if (uid == null) { item.Event = "Ignored"; item.Summary = "Ignored an NTS request without a Unique Identifier (RFC 8915 section 5.7)."; item.Authentication = "NTS: no Unique Identifier"; return false; }
                    if (cookie == null || !cookies.Open(cookie.Value, out clientKey, out serverKey)) { problem = "the cookie isn't valid for this server"; clientKey = serverKey = null; }
                    else if (authenticator == null) problem = "the request has no authenticator";
                    byte[] inner = null;
                    if (problem == null && (inner = NtsPacket.OpenAuthenticator(clientKey, data, authenticator)) == null) problem = "the authenticator doesn't verify";
                    var uidField = NtpTrailer.Field(NtsNames.UniqueIdentifier, fault != null && fault.NtsUid == "other" ? Bytes.Random(uid.Value.Length) : uid.Value);
                    if (fault != null && fault.NtsUid == "none") uidField = new byte[0];
                    if (problem != null || (fault != null && fault.NtsNak))
                    {
                        item.Authentication = problem != null ? "NTS: " + problem : "NTS verified";
                        if (problem != null) notes.Add("Sent kiss-o'-death NTSN because " + problem + ". The client should repeat NTS key exchange.");
                        reply.Leap = 3;
                        reply.Stratum = 0;
                        reply.ReferenceId = Encoding.ASCII.GetBytes("NTSN");
                        secure = wire => Bytes.Join(wire, uidField);
                        return true;
                    }
                    // Each placeholder must be as large as a cookie, so a reply is never larger than its request (RFC 8915 section 5.7).
                    int placeholders = covered.Concat(NtsPacket.InnerFields(inner))
                        .Count(field => field.Type == NtsNames.CookiePlaceholder && field.Value.Length == cookie.Value.Length);
                    int count = fault != null && fault.NtsCookies.HasValue ? fault.NtsCookies.Value : 1 + placeholders;
                    item.Authentication = "NTS verified, " + count + " new cookie" + (count == 1 ? "" : "s");
                    var c2s = clientKey;
                    var s2c = serverKey;
                    secure = wire =>
                    {
                        var associated = Bytes.Join(wire, uidField);
                        if (fault != null && fault.NtsAuth == "none") return associated;
                        var plaintext = Bytes.Join(Enumerable.Range(0, count).Select(_ => NtpTrailer.Field(NtsNames.Cookie, cookies.Make(c2s, s2c))).ToArray());
                        return Bytes.Join(associated, NtsPacket.Authenticator(s2c, associated, plaintext, fault != null ? fault.NtsAuth : null));
                    };
                    return true;
                }
            }
            if (trailer.Mac != null)
            {
                uint id = NtpPacket.ReadUInt32(trailer.Mac, 0);
                NtpKey key;
                bool known = settings.Keys.TryGetValue(id, out key);
                bool valid = known && trailer.Mac.Length - 4 == key.DigestLength &&
                    CryptographicOperations.FixedTimeEquals(key.Digest(data, trailer.MacOffset), Bytes.Slice(trailer.Mac, 4, trailer.Mac.Length - 4));
                if (!valid)
                {
                    item.Authentication = known ? "Key " + id + ": MAC failed" : "Key " + id + ": unknown key";
                    notes.Add((known ? "The MAC doesn't verify with key " + id + " (" + key.Type + ")." : "Key ID " + id + " isn't configured on this server.") + " Replied with a crypto-NAK.");
                    secure = wire => Bytes.Join(wire, new byte[4]);
                    return true;
                }
                item.Authentication = "Key " + id + " (" + key.Type + ") verified";
                secure = wire => fault != null && (fault.MacMode != null || fault.KeyId.HasValue) ? NtpClient.AddMac(wire, key, fault) : Bytes.Join(wire, key.Mac(wire, key.Id));
                return true;
            }
            if (settings.RequireAuthentication)
            {
                item.Event = "Ignored";
                item.Summary = "Ignored an unauthenticated request. This server requires a key" + (settings.Nts ? " or NTS." : ".");
                return false;
            }
            if (fault != null && fault.MacMode == "nak") secure = wire => Bytes.Join(wire, new byte[4]);
            return true;
        }

        private void HandleControl(Socket socket, byte[] data, IPEndPoint client, NtpServerEvent item)
        {
            string problem;
            var request = NtpControlMessage.Parse(data, data.Length, out problem);
            item.Event = "Control query";
            item.Request = new NtpPacketView { Length = data.Length, Hex = NtpTime.Hex(data), Mode = 6, Summary = request != null ? NtpControl.Opcode(request.Opcode) : "control message" };
            if (!settings.ControlQueries)
            {
                item.Event = "Ignored";
                item.Summary = "Ignored a mode 6 control query. Start the server with control queries enabled to answer them.";
                Emit(item);
                return;
            }
            if (request == null)
            {
                item.Summary = "Ignored a malformed control query. " + problem;
                Emit(item);
                return;
            }
            item.Request.Version = request.Version;
            int error = -1;
            byte[] payload = new byte[0];
            int status = 0;
            NtpKey key = null;
            if (request.Mac != null)
            {
                uint id = NtpPacket.ReadUInt32(request.Mac, 0);
                int macStart = data.Length - request.Mac.Length;
                if (!settings.Keys.TryGetValue(id, out key) || request.Mac.Length - 4 != key.DigestLength ||
                    !CryptographicOperations.FixedTimeEquals(key.Digest(data, macStart), Bytes.Slice(request.Mac, 4, request.Mac.Length - 4)))
                {
                    error = 1;
                    key = null;
                    item.Authentication = "Key " + id + ": MAC failed";
                }
                else item.Authentication = "Key " + id + " (" + key.Type + ") verified";
            }
            else if (settings.RequireAuthentication) error = 1;
            string label = NtpControl.Opcode(request.Opcode) + (request.AssociationId != 0 ? " association " + request.AssociationId : "");
            if (error < 0)
            {
                lock (peers)
                {
                    if (request.Opcode == NtpControl.ReadStatus)
                    {
                        status = SystemWord();
                        payload = request.AssociationId == 0
                            ? Bytes.Join(peers.Select(peer => Bytes.Join(Bytes.U16(peer.AssociationId, PeerWord(peer)))).ToArray())
                            : null;
                        if (payload == null) { var peer = peers.FirstOrDefault(p => p.AssociationId == request.AssociationId); if (peer == null) error = 4; else { status = PeerWord(peer); payload = new byte[0]; } }
                    }
                    else if (request.Opcode == NtpControl.ReadVariables)
                    {
                        List<KeyValuePair<string, string>> variables;
                        if (request.AssociationId == 0) { variables = SystemVariables(); status = SystemWord(); }
                        else
                        {
                            var peer = peers.FirstOrDefault(p => p.AssociationId == request.AssociationId);
                            if (peer == null) { error = 4; variables = null; }
                            else { variables = PeerVariables(peer); status = PeerWord(peer); }
                        }
                        if (variables != null)
                        {
                            var wanted = Encoding.ASCII.GetString(request.Data).Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries).Select(name => name.Trim().Split('=')[0]).Where(name => name.Length > 0).ToList();
                            if (wanted.Count > 0)
                            {
                                var unknown = wanted.FirstOrDefault(name => !variables.Any(pair => pair.Key == name));
                                if (unknown != null) error = 5;
                                else variables = variables.Where(pair => wanted.Contains(pair.Key)).ToList();
                            }
                            if (error < 0) payload = Encoding.ASCII.GetBytes(NtpControl.FormatVariables(variables));
                        }
                    }
                    else error = request.Opcode == 3 || request.Opcode == 5 || request.Opcode == 8 || request.Opcode == 9 ? 7 : 3;
                }
            }
            var replies = new List<byte[]>();
            if (error >= 0)
            {
                var reply = new NtpControlMessage { Version = request.Version, Response = true, Error = true, Opcode = request.Opcode, Sequence = request.Sequence,
                    AssociationId = request.AssociationId, Status = error << 8 };
                replies.Add(Sign(reply, key));
                item.Summary = label + ": answered with error " + error + " (" + NtpControl.ErrorText(error) + ").";
            }
            else
            {
                const int fragment = 468;
                for (int offset = 0; offset < payload.Length || offset == 0; offset += fragment)
                {
                    int count = Math.Min(fragment, payload.Length - offset);
                    var reply = new NtpControlMessage { Version = request.Version, Response = true, More = offset + count < payload.Length, Opcode = request.Opcode,
                        Sequence = request.Sequence, AssociationId = request.AssociationId, Status = status, Offset = offset, Data = Bytes.Slice(payload, offset, count) };
                    replies.Add(Sign(reply, key));
                    if (payload.Length == 0) break;
                }
                item.Summary = label + ": sent " + payload.Length + " bytes in " + replies.Count + " packet" + (replies.Count == 1 ? "" : "s") + ".";
                if (request.Opcode == NtpControl.ReadVariables && payload.Length > 0) item.Notes = new[] { Encoding.ASCII.GetString(payload) };
            }
            try { foreach (var reply in replies) socket.SendTo(reply, client); }
            catch (SocketException failure) { item.Summary = "Could not answer the control query. " + failure.Message; }
            Emit(item);
        }

        private static byte[] Sign(NtpControlMessage message, NtpKey key)
        {
            if (key == null) return message.Encode();
            var wire = message.Encode(8);
            return Bytes.Join(wire, key.Mac(wire, key.Id));
        }

        private int SystemWord()
        {
            int leap = 0;
            if (settings.TimeSource == "Upstream")
                lock (clockLock) leap = UpstreamInSync() ? upstreamLeap : 3;
            int source = settings.TimeSource == "Upstream" ? 6 : 5;
            return (leap << 14) | (source << 8);
        }

        private int PeerWord(UpstreamPeer peer)
        {
            int select = peer.Last?.SelectionCode ?? 0;
            if (select == 6)
                lock (clockLock)
                    if (!UpstreamInSync()) select = 0;
            return NtpControl.PeerWord(true, peer.Reach != 0, select, peer.Events, 0);
        }

        private int DefaultUpstreamPoll
        {
            get { return settings.UpstreamPollSeconds > 0 ? settings.UpstreamPollSeconds : 1 << NtpAssociation.MinimumPollExponent; }
        }

        private List<KeyValuePair<string, string>> SystemVariables()
        {
            var now = DateTime.UtcNow;
            var reply = BuildReply(new NtpPacket { Version = 4, Mode = 3 }, now, Served(now));
            var list = new List<KeyValuePair<string, string>>();
            Action<string, string> add = (name, value) => list.Add(new KeyValuePair<string, string>(name, value));
            add("version", NtpControl.Quote("Network Tools NTP server"));
            add("processor", NtpControl.Quote(RuntimeInformation.OSArchitecture.ToString().ToLowerInvariant()));
            add("system", NtpControl.Quote(RuntimeInformation.OSDescription.Trim()));
            add("leap", reply.Leap.ToString(CultureInfo.InvariantCulture));
            add("stratum", reply.Stratum.ToString(CultureInfo.InvariantCulture));
            add("precision", settings.Precision.ToString(CultureInfo.InvariantCulture));
            add("rootdelay", NtpControl.Milliseconds(NtpTime.ShortToSeconds(reply.RootDelay)));
            add("rootdisp", NtpControl.Milliseconds(NtpTime.ShortToSeconds(reply.RootDispersion)));
            add("refid", NtpDescribe.ReferenceId(reply.ReferenceId, reply.Stratum));
            add("reftime", NtpControl.Timestamp(reply.ReferenceTime));
            add("clock", NtpControl.Timestamp(NtpTime.Encode(Served(now))));
            UpstreamPeer selected;
            lock (peers) selected = peers.FirstOrDefault(peer => peer.Selected);
            add("peer", selected != null && reply.Leap != 3 ? selected.AssociationId.ToString(CultureInfo.InvariantCulture) : "0");
            double interval = selected?.Last?.PollIntervalSeconds ?? DefaultUpstreamPoll;
            add("tc", Math.Ceiling(Math.Log(interval, 2)).ToString(CultureInfo.InvariantCulture));
            double offset, jitter;
            lock (clockLock)
            {
                offset = settings.TimeSource == "Upstream" ? upstreamOffset : (Served(now) - now).TotalSeconds;
                jitter = reply.Leap == 3 ? 0 : upstreamJitter;
            }
            add("offset", NtpControl.Milliseconds(offset));
            add("frequency", (settings.TimeSource == "Custom" ? settings.ClockRatePpm : 0).ToString("0.000", CultureInfo.InvariantCulture));
            add("sys_jitter", NtpControl.Milliseconds(jitter));
            add("clk_jitter", "0.000");
            add("clk_wander", "0.000");
            add("timesource", NtpControl.Quote(settings.TimeSource));
            return list;
        }

        private List<KeyValuePair<string, string>> PeerVariables(UpstreamPeer peer)
        {
            var list = new List<KeyValuePair<string, string>>();
            Action<string, string> add = (name, value) => list.Add(new KeyValuePair<string, string>(name, value));
            var last = peer.Last;
            var header = last?.PeerHeader;
            add("srcadr", peer.Endpoint.Address.ToString());
            add("srcport", peer.Endpoint.Port.ToString(CultureInfo.InvariantCulture));
            add("srchost", NtpControl.Quote(peer.Name));
            add("leap", (last != null && last.Leap.HasValue ? last.Leap.Value : 3).ToString(CultureInfo.InvariantCulture));
            add("stratum", (last != null && last.Stratum.HasValue ? last.Stratum.Value : 16).ToString(CultureInfo.InvariantCulture));
            add("refid", last != null && last.ReferenceId != null ? last.ReferenceId : "INIT");
            add("reach", Convert.ToString(peer.Reach, 8));
            int poll = (int)Math.Ceiling(Math.Log(last?.PollIntervalSeconds ?? DefaultUpstreamPoll, 2));
            add("hpoll", poll.ToString(CultureInfo.InvariantCulture));
            add("ppoll", (header?.ReplyPacket.Poll ?? poll).ToString(CultureInfo.InvariantCulture));
            if (header != null)
            {
                add("rootdelay", NtpControl.Milliseconds(unchecked((int)header.ReplyPacket.RootDelay) / 65536.0));
                add("rootdisp", NtpControl.Milliseconds(NtpTime.ShortToSeconds(header.ReplyPacket.RootDispersion)));
                add("reftime", NtpControl.Timestamp(header.ReplyPacket.ReferenceTime));
                add("rec", NtpControl.Timestamp(NtpTime.Encode(header.Received ?? header.Time)));
                add("xmt", NtpControl.Timestamp(header.ReplyPacket.TransmitTime));
            }
            add("offset", (last?.OffsetMs ?? 0).ToString("0.000", CultureInfo.InvariantCulture));
            add("delay", (last?.DelayMs ?? 0).ToString("0.000", CultureInfo.InvariantCulture));
            add("jitter", (last?.JitterMs ?? 0).ToString("0.000", CultureInfo.InvariantCulture));
            return list;
        }

        private async Task Broadcast()
        {
            while (!stop.IsCancellationRequested)
            {
                foreach (var destination in settings.Broadcasts) SendBroadcast(destination);
                try { await Task.Delay(TimeSpan.FromSeconds(settings.BroadcastIntervalSeconds), stop.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) { return; }
            }
        }

        private void SendBroadcast(IPEndPoint destination)
        {
            var fault = settings.BroadcastFault;
            var item = new NtpServerEvent { Time = DateTime.UtcNow, Event = "Broadcast", Client = destination.ToString(), Faults = new string[0], Warnings = new string[0], Notes = new string[0], Faulted = fault != null };
            if (fault != null) item.Faults = fault.Rules.Select(rule => rule.Text).ToArray();
            int sent = Interlocked.Increment(ref broadcastCount);
            if (fault != null && fault.DropPercent > 0)
            {
                double roll;
                lock (random) roll = random.NextDouble() * 100;
                if (roll < fault.DropPercent)
                {
                    item.Event = "Dropped";
                    item.Summary = "Dropped broadcast " + sent + " (drop " + fault.DropPercent.ToString("0.##", CultureInfo.InvariantCulture) + "%).";
                    Emit(item);
                    return;
                }
            }
            DateTime real = DateTime.UtcNow;
            DateTime served = Served(real);
            var packet = BuildReply(new NtpPacket { Version = 4, Mode = 3 }, real, served);
            packet.Mode = 5;
            packet.Poll = Math.Max(0, (int)Math.Round(Math.Log(settings.BroadcastIntervalSeconds, 2)));
            packet.ReceiveTime = 0;
            packet.OriginTime = 0;
            packet.TransmitTime = NtpTime.Encode(served);
            var header = fault != null ? fault.Header(packet, 0, served) : packet;
            byte[] wire = header.Encode();
            NtpKey key = null;
            if (settings.BroadcastKeyId.HasValue && settings.Keys.TryGetValue(settings.BroadcastKeyId.Value, out key))
            {
                wire = fault != null && (fault.MacMode != null || fault.KeyId.HasValue) ? NtpClient.AddMac(wire, key, fault) : Bytes.Join(wire, key.Mac(wire, key.Id));
                item.Authentication = "Key " + key.Id + " (" + key.Type + ")";
            }
            else item.Authentication = "None";
            if (fault != null) wire = fault.Finish(wire);
            var sentPacket = NtpPacket.Parse(wire, wire.Length);
            item.Reply = sentPacket != null ? NtpDescribe.View(sentPacket, wire, served) : NtpDescribe.ShortView(wire);
            int copies = 1 + (fault != null ? fault.Duplicates : 0);
            var senders = sockets.Where(socket => socket.AddressFamily == destination.AddressFamily).ToList();
            bool everyInterface = destination.Address.Equals(IPAddress.Broadcast) || IsMulticast(destination.Address);
            var nonLoopback = senders.Where(socket => !IPAddress.IsLoopback(((IPEndPoint)socket.LocalEndPoint).Address)).ToList();
            if (everyInterface && nonLoopback.Count > 0) senders = nonLoopback;
            // A directed broadcast goes from the address on the destination's subnet.
            else if (!everyInterface) senders = senders.OrderByDescending(socket => OnSubnet(((IPEndPoint)socket.LocalEndPoint).Address, destination.Address))
                .ThenBy(socket => IPAddress.IsLoopback(((IPEndPoint)socket.LocalEndPoint).Address)).Take(1).ToList();
            var failures = new List<string>();
            foreach (var socket in senders)
            {
                try
                {
                    if (IsMulticast(destination.Address))
                    {
                        var local = ((IPEndPoint)socket.LocalEndPoint).Address;
                        if (destination.AddressFamily == AddressFamily.InterNetwork)
                            socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastInterface, local.GetAddressBytes());
                        else if (local.ScopeId != 0)
                            socket.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.MulticastInterface, (int)local.ScopeId);
                    }
                    for (int copy = 0; copy < copies; copy++) socket.SendTo(wire, destination);
                }
                catch (SocketException failure) { failures.Add(socket.LocalEndPoint + ": " + failure.Message); }
            }
            if (failures.Count == senders.Count)
            {
                item.Event = "Error";
                item.Summary = "Could not send broadcast to " + destination + ". " + string.Join(" ", failures) +
                    (destination.AddressFamily == AddressFamily.InterNetwork && !everyInterface ? "" : " Broadcast and multicast need a listen address on the target network.");
            }
            else
            {
                item.Summary = (sentPacket != null ? NtpDescribe.Summarize(sentPacket) : wire.Length + "-byte packet") + " to " + destination +
                    (senders.Count > 1 ? " from " + senders.Count + " addresses" : "") + (copies > 1 ? " ×" + copies : "") + ".";
                if (failures.Count > 0) item.Warnings = failures.ToArray();
            }
            // Report the first broadcasts and then every tenth, so a fast interval doesn't flood the log.
            if (sent <= 3 || sent % 10 == 0 || item.Event != "Broadcast") Emit(item);
        }

        // Timers and Thread.Sleep(1) can run up to 16 ms late (the Windows timer interval), so wait coarsely,
        // then spin without sleeping for the last stretch.
        private static async Task PreciseDelay(double milliseconds, CancellationToken token)
        {
            var clock = System.Diagnostics.Stopwatch.StartNew();
            if (milliseconds > 32) await Task.Delay(TimeSpan.FromMilliseconds(milliseconds - 32), token).ConfigureAwait(false);
            var spin = new SpinWait();
            while (clock.Elapsed.TotalMilliseconds < milliseconds)
            {
                token.ThrowIfCancellationRequested();
                spin.SpinOnce(-1);
            }
        }

        private static bool IsMulticast(IPAddress address)
        {
            if (address.AddressFamily == AddressFamily.InterNetworkV6) return address.IsIPv6Multicast;
            return (address.GetAddressBytes()[0] & 0xF0) == 0xE0;
        }

        private bool UpstreamInSync()
        {
            const double tolerance = NtpClockAlgorithms.FrequencyTolerance;
            double age = Math.Max(0, elapsed.Elapsed.TotalSeconds - upstreamUpdatedAt);
            return synchronized && upstreamRootDelay / 2 + upstreamRootDispersion + tolerance * age <= NtpClockAlgorithms.MaxDistance;
        }

        private async Task PollUpstream()
        {
            var options = new NtpQueryOptions { TimeoutMs = settings.UpstreamTimeoutMs };
            var client = new NtpFullClient(settings.UpstreamNames, settings.Upstreams, new string[peers.Count],
                options, settings.UpstreamPollSeconds);
            try { await client.Run(0, stop.Token, ReportUpstream).ConfigureAwait(false); }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
            catch (ObjectDisposedException) when (stop.IsCancellationRequested) { }
            catch (Exception failure)
            {
                lock (clockLock) synchronized = false;
                Emit(new NtpServerEvent { Time = DateTime.UtcNow, Event = "Upstream failed", Summary = failure.Message });
            }
        }

        private void ReportUpstream(NtpClientEvent reading)
        {
            if (reading.Sample != null)
            {
                if (reading.Sample.Responded)
                {
                    lock (peers)
                    {
                        UpstreamPeer peer = peers.First(p => p.Name == reading.Sample.Server);
                        peer.Events = Math.Min(15, peer.Events + 1);
                    }
                }
                return;
            }

            NtpQueryResult[] results = reading.Results;
            DateTime now = DateTime.UtcNow;
            NtpSystemResult system = results[0].System;
            var item = new NtpServerEvent { Time = now, Upstream = results, Faults = Array.Empty<string>(), Notes = Array.Empty<string>() };
            item.Warnings = results.Where(result => result.SelectionCode == 0).Select(result => result.Server + ": " +
                (result.Error ?? result.SelectionReason ?? result.Status)).ToArray();
            string problem = null;
            if (system == null) problem = results[0].SystemStatus;
            else if (system.Panic)
                problem = "Combined offset exceeds the 1000 s panic threshold";
            else if (system.Stratum >= 16) problem = "Upstream would produce stratum 16";
            else if (Math.Max(0, system.RootDelayMs) / 2000 + system.ServingDispersion > NtpClockAlgorithms.MaxDistance)
                problem = "Combined time exceeds the root distance limit";

            // Mode 6 reads both sets of variables under the peer lock.
            lock (peers)
            {
                if (problem != null)
                {
                    lock (clockLock) synchronized = false;
                    item.Event = "Upstream failed";
                    item.Summary = problem + ". Replies are unsynchronized.";
                }
                else
                {
                    NtpQueryResult best = results.First(result => result.SelectionCode == 6);
                    lock (clockLock)
                    {
                        bool first = !UpstreamInSync();
                        synchronized = true;
                        upstreamOffset = system.OffsetMs / 1000;
                        upstreamStratum = system.Stratum;
                        upstreamLeap = system.Leap;
                        upstreamReferenceId = NtpClient.AddressReferenceId(IPAddress.Parse(best.PeerHeader.Address));
                        upstreamRootDelay = Math.Max(0, system.RootDelayMs / 1000);
                        upstreamRootDispersion = system.ServingDispersion;
                        upstreamUpdatedAt = elapsed.Elapsed.TotalSeconds;
                        upstreamJitter = system.JitterMs / 1000;
                        lastSyncReal = system.SampleTime;
                        item.Event = first ? "Synchronized" : "Upstream";
                    }
                    item.Summary = "System peer " + best.Server + ", " +
                        (system.CrossChecked ? system.Survivors + " servers combined" : "not cross-checked") +
                        ", offset " + NtpTime.Duration(system.OffsetMs / 1000) + ". Serving stratum " + system.Stratum + ".";
                }
                for (int i = 0; i < peers.Count; i++) peers[i].Last = results[i];
            }
            Emit(item);
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref disposed, 1) != 0) return;
            stop.Cancel();
            foreach (var socket in sockets) socket.Dispose();
            if (keServer != null) keServer.Dispose();
            try { upstreamLoop?.Wait(1000); } catch (AggregateException) { }
            try { broadcastLoop?.Wait(1000); } catch (AggregateException) { }
            stop.Dispose();
        }
    }
}
