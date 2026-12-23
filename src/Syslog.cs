using System;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

namespace NetworkTools.Syslog
{
    public sealed class SlidingWindow
    {
        private readonly System.Collections.Generic.Queue<long> accepted = new System.Collections.Generic.Queue<long>();
        private readonly int limit;
        public SlidingWindow(int limit) { this.limit = limit; }

        public int Count(long elapsedMs)
        {
            while (accepted.Count > 0 && accepted.Peek() <= elapsedMs - 60000) accepted.Dequeue();
            return accepted.Count;
        }

        public bool Accept(long elapsedMs)
        {
            if (Count(elapsedMs) >= limit) return false;
            accepted.Enqueue(elapsedMs);
            return true;
        }
    }

    // Only the tail of the last block is mutable. A download pins the blocks and
    // their used length, so it can finish independently of subsequent appends or clears.
    public sealed class SyslogLog
    {
        private readonly object gate = new object();
        private const int BlockSize = 65536;
        private readonly System.Collections.Generic.List<byte[]> blocks = new System.Collections.Generic.List<byte[]>();
        public int Generation { get; private set; }
        public long Length { get; private set; }

        public void Clear()
        {
            lock (gate)
            {
                blocks.Clear();
                Length = 0;
                Generation++;
            }
        }

        public static byte[] Record(string timestamp, byte[] packet)
        {
            byte[] prefix = Encoding.ASCII.GetBytes(timestamp + " ");
            bool newline = packet.Length == 0 || packet[packet.Length - 1] != 10;
            var record = new byte[prefix.Length + packet.Length + (newline ? 1 : 0)];
            prefix.CopyTo(record, 0);
            packet.CopyTo(record, prefix.Length);
            if (newline) record[record.Length - 1] = 10;
            return record;
        }

        public int Append(byte[] record)
        {
            lock (gate)
            {
                for (int start = 0; start < record.Length;)
                {
                    int offset = (int)(Length % BlockSize);
                    if (offset == 0) blocks.Add(new byte[BlockSize]);
                    int n = Math.Min(record.Length - start, BlockSize - offset);
                    Buffer.BlockCopy(record, start, blocks[blocks.Count - 1], offset, n);
                    Length += n;
                    start += n;
                }
                return Generation;
            }
        }

        public Task Download(Stream output)
        {
            byte[][] snapshot;
            long remaining;
            lock (gate) { snapshot = blocks.ToArray(); remaining = Length; }
            return CopySnapshot(snapshot, remaining, output);
        }

        private static async Task CopySnapshot(byte[][] snapshot, long remaining, Stream output)
        {
            foreach (byte[] block in snapshot)
            {
                int n = (int)Math.Min(block.Length, remaining);
                await output.WriteAsync(block, 0, n).ConfigureAwait(false);
                remaining -= n;
            }
        }
    }

    public sealed class SyslogMessage
    {
        public string ReceivedUtc { get; private set; }
        public string Source { get; private set; }
        public string Format { get; private set; } = "Raw";
        public int? Priority { get; private set; }
        public string Facility { get; private set; }
        public string Severity { get; private set; }
        public string Timestamp { get; private set; }
        public string Hostname { get; private set; }
        public string AppName { get; private set; }
        public string ProcId { get; private set; }
        public string MsgId { get; private set; }
        public string StructuredData { get; private set; }
        public string Message { get; private set; }
        public string Raw { get; private set; }
        public int Generation { get; private set; }

        private static readonly string[] Facilities = {
            "kern","user","mail","daemon","auth","syslog","lpr","news","uucp","cron","authpriv","ftp",
            "ntp","audit","alert","clock","local0","local1","local2","local3","local4","local5","local6","local7"
        };
        private static readonly string[] Severities = {
            "Emergency","Alert","Critical","Error","Warning","Notice","Informational","Debug"
        };

        private const string Date = @"(?:[A-Z][a-z]{2} +\d{1,2}(?: \d{4})? |\d{4}-\d\d-\d\d[T ])\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?";
        private static readonly Regex Pri = new Regex(@"^<([0-9]{1,3})>");
        private static readonly Regex Modern = new Regex(
            @"^1 (?<time>-|\d{4}-\d\d-\d\dT[!-~]+) (?<host>[!-~]{1,255}) (?<app>[!-~]{1,48}) (?<pid>[!-~]{1,128}) (?<id>[!-~]{1,32}) " +
            @"(?<data>-|(?:\[(?>[^\]\\]+|\\.)*\])+)(?: \uFEFF?(?<msg>.*))?\z", RegexOptions.Singleline);
        private static readonly Regex Legacy = new Regex(@"^(?<time>" + Date + @") +(?:(?<host>[^ \[\]]{1,255})(?<!:) +)?(?<msg>.*)\z", RegexOptions.Singleline);
        private static readonly Regex Tag = new Regex(@"^(?<app>[\w./-]{1,128})(?:\[(?<pid>[^\]]{1,128})\])?: ?");
        private static readonly Regex Cisco = new Regex(
            @"^(?:\d+: *)?(?:[*.]?(?<time>" + Date + @"(?: [A-Z]{2,5})?): *)?(?<id>%[\w-]{1,64}-[0-7]-[\w-]{1,128}): *");

        private static string Field(Match m, string key)
        {
            var value = m.Groups[key].Value;
            return value == "-" || value.Length == 0 ? null : value;
        }

        public SyslogMessage(string receivedUtc, string source, byte[] packet, int generation)
        {
            ReceivedUtc = receivedUtc;
            Source = source;
            Generation = generation;
            Raw = Message = Encoding.UTF8.GetString(packet);
            var body = Raw.TrimEnd('\0', '\r', '\n');
            var pri = Pri.Match(body);
            if (pri.Success)
            {
                int number = int.Parse(pri.Groups[1].Value, CultureInfo.InvariantCulture);
                if (number > 191) return;
                Priority = number;
                Facility = Facilities[number / 8];
                Severity = Severities[number % 8];
                body = body.Substring(pri.Length);
            }
            var modern = Modern.Match(body);
            if (modern.Success)
            {
                Format = "RFC 5424";
                Timestamp = Field(modern, "time");
                Hostname = Field(modern, "host");
                AppName = Field(modern, "app");
                ProcId = Field(modern, "pid");
                MsgId = Field(modern, "id");
                StructuredData = Field(modern, "data");
                Message = modern.Groups["msg"].Value;
                return;
            }
            var cisco = Cisco.Match(body);
            if (cisco.Success)
            {
                Format = "Cisco";
                Timestamp = Field(cisco, "time");
                MsgId = Field(cisco, "id");
                Message = body.Substring(cisco.Length);
                return;
            }
            var legacy = Legacy.Match(body);
            if (legacy.Success)
            {
                Timestamp = Field(legacy, "time");
                Format = char.IsDigit(Timestamp[0]) ? "ISO 8601" : "RFC 3164";
                Hostname = Field(legacy, "host");
                body = Message = legacy.Groups["msg"].Value;
            }
            var tag = Tag.Match(body);
            if (tag.Success && (legacy.Success || pri.Success))
            {
                if (!legacy.Success) Format = "Tagged";
                AppName = Field(tag, "app");
                ProcId = Field(tag, "pid");
                Message = body.Substring(tag.Length);
            }
        }

        public override string ToString()
        {
            string level = Priority.HasValue ? " " + Facility + "." + Severity : "";
            string text = Regex.Replace(Raw.TrimEnd('\r', '\n'), @"[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]",
                m => "\\u" + ((int)m.Value[0]).ToString("X4", CultureInfo.InvariantCulture));
            return ReceivedUtc + " " + Source + level + " " + text;
        }
    }
}
