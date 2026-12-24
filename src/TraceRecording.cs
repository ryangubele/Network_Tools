using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;

namespace NetworkTools.Traces
{
    internal sealed class TraceRecording
    {
        readonly string header;
        readonly bool includeSourceKeys;
        readonly bool command;
        string localSourceKey;
        Capture capture;
        (Peer Peer, Exchange Trace)[] sources;
        readonly string path;
        readonly FileStream file;
        DateTime next;
        internal bool Active { get; private set; }
        internal string Error { get; private set; }
        internal object Status => new { active = Active, path, error = Error };

        internal void BindCommandCapture(Capture trace, string sourceKey)
        {
            if (!Active || capture != null) return;
            capture = trace;
            if (includeSourceKeys) localSourceKey = sourceKey;
            trace.Recording = this;
        }

        internal void Include(Peer peer, Exchange trace)
        {
            if (!Active || sources.Any(pair => pair.Trace == trace)) return;
            sources = sources.Append((peer,trace)).ToArray();
            trace.Recording = this;
        }

        // Query the directory itself so volume mount points and user quotas are respected.
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool GetDiskFreeSpaceEx(string directory, out ulong available, out ulong total, out ulong free);

        static long AvailableBytes(string path)
        {
            string directory = Path.GetDirectoryName(path);
            if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) return new DriveInfo(directory).AvailableFreeSpace;
            if (!GetDiskFreeSpaceEx(directory, out var available, out _, out _))
                throw new IOException("Could not check free disk space for this folder.");
            return checked((long)available);
        }

        void CheckSpace()
        {
            long count = (capture?.Samples.Retained ?? 0) + sources.Sum(pair => (long)pair.Trace.Remote.Retained);
            TraceHub.CheckRecordingSpace(AvailableBytes(path),count);
        }

        internal TraceRecording(string path, bool append, Capture capture, (Peer Peer, Exchange Trace)[] sources,
            bool includeSourceKeys, string localSourceKey, bool command = false)
        {
            this.capture = capture;
            this.sources = sources;
            this.path = path;
            this.includeSourceKeys = includeSourceKeys;
            this.localSourceKey = localSourceKey;
            this.command = command;
            header = "\"Source\",\"SourceAddress\"," + (includeSourceKeys ? "\"SourceKey\"," : "") +
                "\"Destination\",\"Protocol\",\"Round\",\"Hop\",\"Sequence\",\"Responder\",\"RTTms\",\"TimeUTC\",\"Reached\",\"Status\"";
            if (!Path.IsPathFullyQualified(path) || !String.Equals(Path.GetExtension(path), ".csv", StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("Choose a local .csv file.");
            if (append && (File.GetAttributes(path) & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0)
                throw new ArgumentException("Choose a regular CSV file.");
            CheckSpace();
            file = new FileStream(path, append ? FileMode.Open : FileMode.CreateNew, FileAccess.ReadWrite, FileShare.Read);
            try
            {
                if (append)
                {
                    using (var reader = new StreamReader(file, new UTF8Encoding(false,true), false, 4096, true))
                    {
                        var line = new char[header.Length + 3];
                        var prefix = new string(line,0,reader.ReadBlock(line,0,line.Length)).TrimStart('\uFEFF');
                        if (!prefix.StartsWith(header + "\r\n", StringComparison.Ordinal) &&
                            !prefix.StartsWith(header + "\n", StringComparison.Ordinal))
                            throw new IOException("The CSV does not have matching columns. Choose a CSV with the same columns or start a new file.");
                    }
                    file.Seek(-1,SeekOrigin.End);
                    if (file.ReadByte() != '\n') throw new IOException("The CSV ends with an incomplete row.");
                }
                Active = true;
            }
            catch { file.Dispose(); throw; }
        }

        static string Quote(string value)
        {
            if (value == null) return "";
            if (value.Length > 0 && "=+@-".Contains(value[0])) value = "'" + value;
            return "\"" + value.Replace("\"","\"\"") + "\"";
        }

        void Write(StreamWriter writer, ProbeHistory points, string source, string address, string sourceKey, string target)
        {
            var prefix = Quote(source) + "," + Quote(address) + ",";
            if (includeSourceKeys) prefix += Quote(sourceKey) + ",";
            prefix += Quote(target) + ",";
            foreach (var s in points.Pending())
            {
                var utc = s.Timestamp?.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'",CultureInfo.InvariantCulture);
                writer.WriteLine(prefix + String.Join(",", Quote(s.Protocol), Quote(s.Round.ToString(CultureInfo.InvariantCulture)),
                    Quote(s.Hop.ToString(CultureInfo.InvariantCulture)), Quote(s.Sequence.ToString(CultureInfo.InvariantCulture)),
                    Quote(s.Address), Quote(s.Ms?.ToString("R",CultureInfo.InvariantCulture)), Quote(utc),
                    s.Reached ? "\"true\"" : "\"false\"", Quote(s.Status)));
            }
        }

        internal DateTime NextWrite => next;
        internal bool Flush(bool force, bool shutdown, List<Peer> peers)
        {
            bool solo = sources.Length == 0;
            bool complete = shutdown;
            // The command owns its recording until shutdown, including the time
            // between a finite local capture ending and a late peer joining it.
            if (!command && !shutdown)
            {
                bool localRunning = capture.State == "Running" && (solo || capture.LocalTab);
                bool peerRunning = sources.Any(pair => peers.Contains(pair.Peer) && pair.Peer.Exchanges.Contains(pair.Trace) &&
                    pair.Trace.Local == capture && (pair.Trace.State == "Running" || pair.Trace.State == "Pending" ||
                    pair.Trace.State == "Serving" || capture.State == "Running" && !capture.Token.IsCancellationRequested));
                complete = !localRunning && !peerRunning;
            }
            if (!force && !complete && DateTime.UtcNow < next) return false;
            next = DateTime.UtcNow.AddSeconds(5);
            long start = -1;
            try
            {
                start = file.Position;
                CheckSpace();
                var first = sources.FirstOrDefault();
                bool link = !solo && first.Trace.Id == "link";
                using (var writer = new StreamWriter(file, new UTF8Encoding(true), 65536, true) { NewLine = "\r\n" })
                {
                    if (start == 0) writer.WriteLine(header);
                    if (capture != null)
                        Write(writer,capture.Samples,"Local",first.Peer?.LocalAddress,localSourceKey,
                            solo ? capture.Target : link ? first.Peer.Address : first.Trace.Target);
                    foreach (var pair in sources)
                        Write(writer,pair.Trace.Remote,pair.Peer.Name ?? pair.Peer.Address,pair.Peer.Address,pair.Peer.Key,
                            link ? pair.Peer.LocalAddress : pair.Trace.Target);
                }
                file.Flush(true);
                if (complete) { file.Dispose(); Active = false; }
                capture?.Samples.Saved();
                foreach (var pair in sources) pair.Trace.Remote.Saved();
            }
            catch (Exception e)
            {
                // Roll back this batch only. A retry can write the retained probes again.
                Error = "CSV recording stopped. " + e.Message;
                Active = false;
                try { if (start >= 0) file.SetLength(start); } catch { Error += " Check the last rows before retrying."; }
                try { file.Dispose(); } catch (IOException) { Error += " Could not close the CSV cleanly."; }
            }
            return true;
        }
    }

    public sealed partial class TraceHub
    {
        TraceRecording commandRecording;

        public void RecordCommand(string path, bool append, bool omitSourceKey)
        {
            lock (gate)
            {
                if (disposed) throw new ObjectDisposedException(nameof(TraceHub));
                if (commandRecording != null || commandCapture != null || captures.Any(c => c.LocalTab))
                    throw new InvalidOperationException("Start CSV recording before starting the trace command.");
                commandRecording = new TraceRecording(path, append, null, Array.Empty<(Peer, Exchange)>(),
                    CommandSession && !omitSourceKey, null, command: true);
                recordings.Add(commandRecording);
            }
        }

        void BindCommandRecording(Capture capture)
        {
            if (commandRecording?.Active != true) return;
            commandRecording.BindCommandCapture(capture, identity == null ? null : Identity.Fingerprint(identity));
        }

        // Dispose performs the final flush. Keep its result available to the caller.
        public string CommandRecordingError { get { lock (gate) return commandRecording?.Error; } }

        public void FlushCommand(bool force)
        {
            lock (gate)
            {
                if (commandRecording == null) return;
                FlushRecordings(force);
                if (commandRecording.Error != null) throw new IOException(commandRecording.Error);
            }
        }
    }
}
