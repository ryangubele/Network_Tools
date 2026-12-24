using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace NetworkTools.Syslog
{
    public sealed class SlidingWindow
    {
        private readonly Queue<long> accepted = new Queue<long>();
        private readonly int limit;
        private long lastDrop = -1;
        public SlidingWindow(int limit) { this.limit = limit; }

        public int Count(long elapsedMs)
        {
            while (accepted.Count > 0 && accepted.Peek() <= elapsedMs - 60000) accepted.Dequeue();
            return accepted.Count;
        }

        public bool Accept(long elapsedMs)
        {
            if (Count(elapsedMs) >= limit) { lastDrop = elapsedMs; return false; }
            accepted.Enqueue(elapsedMs);
            return true;
        }

        public string State(long elapsedMs)
        {
            int used = Count(elapsedMs);
            if (lastDrop >= 0 && (used >= limit || elapsedMs - lastDrop < 2000)) return "dropping";
            lastDrop = -1;
            return used >= limit * 0.85 ? "approaching" : "";
        }
    }

    // Never overwrite a block. Downloads keep their original range even after eviction or Clear.
    public sealed class SyslogLog
    {
        private readonly object gate = new object();
        private const int BlockSize = 65536;
        public long Capacity { get; }
        private readonly Queue<byte[]> blocks = new Queue<byte[]>();
        private readonly Queue<int> lengths = new Queue<int>();
        private readonly Queue<SyslogMessage> preview = new Queue<SyslogMessage>();
        private byte[] tail;
        private int headOffset, previewChars;
        private long evicted, saved, generation;
        private string recordingPath, recordingError;
        private SemaphoreSlim flush;
        private bool finishing;
        private Task writer;
        private TaskCompletionSource<bool> changes = new TaskCompletionSource<bool>();
        public Task Changed { get { lock (gate) return changes.Task; } }
        public long Length { get; private set; }

        public SyslogLog(long capacity) { Capacity = capacity; }

        public void Clear()
        {
            lock (gate)
            {
                blocks.Clear();
                lengths.Clear();
                preview.Clear();
                headOffset = previewChars = 0;
                tail = null;
                Length = evicted = saved = 0;
                generation++;
                if (flush == null) recordingPath = recordingError = null;
                changes.TrySetResult(true);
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

        private void RemoveFirst()
        {
            int removed = lengths.Dequeue();
            Length -= removed;
            headOffset += removed;
            while (headOffset >= BlockSize)
            {
                blocks.Dequeue();
                headOffset -= BlockSize;
            }
        }

        public void Append(byte[] record, SyslogMessage message)
        {
            if (record.Length == 0 || record.Length > Capacity) throw new ArgumentOutOfRangeException(nameof(record));
            lock (gate)
            {
                while (Length + record.Length > Capacity)
                {
                    RemoveFirst();
                    evicted++;
                }
                lengths.Enqueue(record.Length);
                for (int start = 0; start < record.Length;)
                {
                    int offset = (int)((headOffset + Length) % BlockSize);
                    if (offset == 0) blocks.Enqueue(tail = new byte[BlockSize]);
                    int n = Math.Min(record.Length - start, BlockSize - offset);
                    Buffer.BlockCopy(record, start, tail, offset, n);
                    Length += n;
                    start += n;
                }
                // Keep the worker-to-UI backlog bounded even if the browser falls behind.
                preview.Enqueue(message);
                previewChars += message.DisplayChars;
                while (preview.Count > Math.Min(200L, saved + lengths.Count) || previewChars > 128 * 1024)
                    previewChars -= preview.Dequeue().DisplayChars;
                if (Length >= Capacity / 2 && flush != null && flush.CurrentCount == 0) flush.Release();
                changes.TrySetResult(true);
            }
        }

        public sealed class View
        {
            public SyslogMessage[] Rows { get; set; }
            public long Bytes { get; set; }
            public long Evicted { get; set; }
            public int Retained { get; set; }
            public long Saved { get; set; }
            public bool Recording { get; set; }
            public string Path { get; set; }
            public string Error { get; set; }
        }

        public View TakeChanges(bool force = false)
        {
            lock (gate)
            {
                if (!force && !changes.Task.IsCompleted) return null;
                changes = new TaskCompletionSource<bool>();
                return new View { Rows = preview.ToArray(), Bytes = Length, Evicted = evicted, Retained = lengths.Count,
                    Saved = saved, Recording = flush != null, Path = recordingPath, Error = recordingError };
            }
        }

        public Task Download(Stream output)
        {
            byte[][] snapshot;
            long remaining;
            int offset;
            lock (gate) { snapshot = blocks.ToArray(); remaining = Length; offset = headOffset; }
            return CopySnapshot(snapshot, offset, remaining, output);
        }

        private static async Task CopySnapshot(byte[][] snapshot, int offset, long remaining, Stream output)
        {
            foreach (byte[] block in snapshot)
            {
                int n = (int)Math.Min(block.Length - offset, remaining);
                await output.WriteAsync(block, offset, n).ConfigureAwait(false);
                remaining -= n;
                offset = 0;
            }
        }

        // Check the destination directory, including volume mount points and user quotas.
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool GetDiskFreeSpaceEx(string directory, out ulong available, out ulong total, out ulong free);

        public static void CheckSpace(string path, long bytes)
        {
            string directory = Path.GetDirectoryName(path);
            long available;
            if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            {
                if (!GetDiskFreeSpaceEx(directory, out var free, out _, out _))
                    throw new IOException("Could not check free space for this folder.");
                available = checked((long)free);
            }
            else available = new DriveInfo(directory).AvailableFreeSpace;
            if (available - bytes < (1L << 30))
                throw new IOException("Choose a folder with at least 1 GiB free after saving the log.");
        }

        private static void CheckAppend(FileStream file)
        {
            if (file.Length == 0) return;
            // Raw payloads need not be UTF-8. Inspect only our UTC prefix and the final delimiter.
            byte[] prefix = new byte[29];
            if (file.Read(prefix, 0, prefix.Length) != prefix.Length || prefix[28] != ' ' ||
                !DateTime.TryParseExact(Encoding.ASCII.GetString(prefix, 0, 28), "o",
                    CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var stamp) ||
                stamp.Kind != DateTimeKind.Utc)
                throw new IOException("Choose a Network Tools syslog file or a new filename.");
            file.Seek(-1, SeekOrigin.End);
            if (file.ReadByte() != '\n') throw new IOException("The log ends with an incomplete record.");
        }

        public void StartRecording(string path, bool append)
        {
            if (!Path.IsPathFullyQualified(path) || !String.Equals(Path.GetExtension(path), ".log", StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("Choose a local .log file.");
            lock (gate)
            {
                if (flush != null) throw new InvalidOperationException("Already recording this log.");
            }
            if (append && (File.GetAttributes(path) & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0)
                throw new IOException("Choose a regular log file.");
            CheckSpace(path, Length);
            // We already write in blocks. Disable stream buffering so SetLength can
            // roll back a failed batch without trying to flush the failed write again.
            var file = new FileStream(path, append ? FileMode.Open : FileMode.CreateNew,
                FileAccess.ReadWrite, FileShare.Read, 1, FileOptions.Asynchronous);
            try
            {
                if (append) CheckAppend(file);
                lock (gate)
                {
                    recordingPath = path;
                    recordingError = null;
                    finishing = false;
                    flush = new SemaphoreSlim(0, 1);
                    writer = Task.Run(() => Record(file));
                    changes.TrySetResult(true);
                }
            }
            catch { file.Dispose(); throw; }
        }

        public void FinishRecording()
        {
            Task pending;
            lock (gate)
            {
                if (flush == null) return;
                finishing = true;
                if (flush.CurrentCount == 0) flush.Release();
                pending = writer;
            }
            pending.GetAwaiter().GetResult();
        }

        private async Task Record(FileStream file)
        {
            string error = null;
            try
            {
                while (true)
                {
                    bool last;
                    byte[][] snapshot;
                    long bytes, epoch, previousEvictions;
                    int count, offset;
                    lock (gate)
                    {
                        last = finishing;
                        snapshot = blocks.ToArray();
                        bytes = Length;
                        epoch = generation;
                        count = lengths.Count;
                        previousEvictions = evicted;
                        offset = headOffset;
                    }
                    if (bytes > 0)
                    {
                        CheckSpace(file.Name, bytes);
                        long start = file.Position;
                        try
                        {
                            await CopySnapshot(snapshot, offset, bytes, file).ConfigureAwait(false);
                            file.Flush(true);
                        }
                        catch (Exception ex)
                        {
                            try { file.SetLength(start); }
                            catch { throw new IOException(ex.Message + " Check the file's last records before retrying."); }
                            throw;
                        }
                        lock (gate)
                        {
                            // Only retire records in this snapshot. A concurrent Clear starts
                            // a new buffer, and arrivals may already have displaced part of it.
                            if (generation == epoch)
                            {
                                int displaced = (int)Math.Min(count, evicted - previousEvictions);
                                evicted -= displaced;
                                for (int i = displaced; i < count; i++) RemoveFirst();
                                saved += count;
                                changes.TrySetResult(true);
                            }
                        }
                    }
                    snapshot = null;
                    if (last) break;
                    await flush.WaitAsync(5000).ConfigureAwait(false);
                }
            }
            catch (Exception ex) { error = ex.Message; }
            finally
            {
                try { file.Dispose(); } catch (Exception ex) { error = error ?? ex.Message; }
                lock (gate)
                {
                    flush.Dispose();
                    flush = null;
                    recordingError = error;
                    changes.TrySetResult(true);
                }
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
        public byte[] Bytes { get; private set; }
        internal int DisplayChars { get; private set; }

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

        public SyslogMessage(string receivedUtc, string source, byte[] packet, bool web)
        {
            ReceivedUtc = receivedUtc;
            Source = source;
            var text = Encoding.UTF8.GetString(packet).TrimEnd('\0', '\r', '\n');
            Parse(text);
            if (!web)
            {
                Raw = Display(text, false);
                Bytes = packet;
            }
            Timestamp = Display(Timestamp, web);
            Hostname = Display(Hostname, web);
            AppName = Display(AppName, web);
            ProcId = Display(ProcId, web);
            MsgId = Display(MsgId, web);
            StructuredData = Display(StructuredData, web);
            Message = Display(Message, web);
        }

        // Sanitize properties themselves so Select-Object cannot bypass terminal escaping.
        private string Display(string value, bool web)
        {
            if (string.IsNullOrEmpty(value)) return value;
            var output = new StringBuilder();
            for (int i = 0; i < value.Length; i++)
            {
                if (web && output.Length >= 4096)
                {
                    output.Append("… [truncated]");
                    break;
                }
                int size = char.IsSurrogatePair(value, i) ? 2 : 1;
                switch (CharUnicodeInfo.GetUnicodeCategory(value, i))
                {
                    case UnicodeCategory.Control:
                    case UnicodeCategory.Format:
                    case UnicodeCategory.LineSeparator:
                    case UnicodeCategory.ParagraphSeparator:
                        output.Append(size == 2 ? "\\U" : "\\u");
                        output.Append(char.ConvertToUtf32(value, i).ToString(size == 2 ? "X8" : "X4", CultureInfo.InvariantCulture));
                        break;
                    default:
                        output.Append(value, i, size);
                        break;
                }
                i += size - 1;
            }
            DisplayChars += output.Length;
            return output.ToString();
        }

        private void Parse(string body)
        {
            Message = body;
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
            return ReceivedUtc + " " + Source + level + " " + (Raw ?? Message);
        }
    }
}
