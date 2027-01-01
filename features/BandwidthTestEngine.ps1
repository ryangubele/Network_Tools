$script:BandwidthTestEngineSource = @'
using System;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Xml;
using Microsoft.Win32.SafeHandles;

namespace NetworkTools.BandwidthTest
{

    public static class Wire
    {
        public const uint Magic = 0x42575432;
        public const int HeaderSize = 52;
        public const int MaxControlLineBytes = 2048;
        public const long MaxRttMicroseconds = 3000000;
        public const int MaxJitterMilliseconds = 60000;
        private static readonly Stopwatch Clock = Stopwatch.StartNew();

        public static long NowMicroseconds()
        {
            return 1 + (long)(Clock.ElapsedTicks * (1000000.0 / Stopwatch.Frequency));
        }

        public static ulong NewId()
        {
            var bytes = new byte[8];
            RandomNumberGenerator.Fill(bytes);
            return BitConverter.ToUInt64(bytes, 0);
        }

        public static Socket NewTcpSocket(AddressFamily family, IPAddress localAddress)
        {
            var socket = new Socket(family, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                if (localAddress != null) { socket.Bind(new IPEndPoint(localAddress, 0)); }
                return socket;
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }

        public static async Task ConnectAndSendAsync(Socket socket, IPEndPoint target, byte[] header)
        {
            await socket.ConnectAsync(target).ConfigureAwait(false);
            for (int sent = 0; sent < header.Length;)
            {
                int size = await socket.SendAsync(header.AsMemory(sent), SocketFlags.None).ConfigureAwait(false);
                if (size <= 0) { throw new SocketException(); }
                sent += size;
            }
        }

        public static bool TokensEqual(ulong expected, ulong actual)
        {
            Span<byte> expectedBytes = stackalloc byte[sizeof(ulong)];
            Span<byte> actualBytes = stackalloc byte[sizeof(ulong)];
            BinaryPrimitives.WriteUInt64BigEndian(expectedBytes, expected);
            BinaryPrimitives.WriteUInt64BigEndian(actualBytes, actual);
            return CryptographicOperations.FixedTimeEquals(expectedBytes, actualBytes);
        }

        public static void DisableUdpConnectionReset(Socket socket)
        {
            if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) { return; }
            const int SIO_UDP_CONNRESET = -1744830452;
            try { socket.IOControl(SIO_UDP_CONNRESET, new byte[] { 0, 0, 0, 0 }, null); }
            catch (SocketException) { }
        }
    }

    public sealed class LineReader
    {
        private readonly byte[] _bytes;
        private int _used;

        public LineReader(int maxBytes) { _bytes = new byte[maxBytes + 1]; }

        public string Line { get; private set; }
        public bool Failed { get; private set; }

        public bool Poll(Socket socket)
        {
            if (Line != null) { return true; }
            if (Failed) { return false; }
            try
            {
                if (!socket.Poll(0, SelectMode.SelectRead)) { return false; }
                int peeked = socket.Receive(_bytes, _used, _bytes.Length - _used, SocketFlags.Peek);
                if (peeked == 0) { Failed = true; return false; }
                int newline = Array.IndexOf(_bytes, (byte)'\n', _used, peeked);
                int consume = newline < 0 ? peeked : newline - _used + 1;
                int read = socket.Receive(_bytes, _used, consume, SocketFlags.None);
                if (read == 0) { Failed = true; return false; }
                _used += read;
                if (newline >= 0 && _used > newline)
                {
                    Line = Encoding.UTF8.GetString(_bytes, 0, newline);
                    return true;
                }
                Failed = _used == _bytes.Length;
            }
            catch (SocketException) { Failed = true; }
            catch (ObjectDisposedException) { Failed = true; }
            return false;
        }
    }

    public sealed class BandwidthInteropSettings
    {
        public string Protocol { get; set; } = "iperf3";
        public string Host { get; set; }
        public IPAddress BindAddress { get; set; }
        public int Family { get; set; }
        public int Port { get; set; } = 5201;
        public bool OneOff { get; set; }
        public bool Reverse { get; set; }
        public bool Bidirectional { get; set; }
        public bool NoDelay { get; set; }
        public int Duration { get; set; } = 10;
        public int Omit { get; set; }
        public int Parallel { get; set; } = 1;
        public int Length { get; set; } = 131072;
        public int Window { get; set; }
        public bool Udp { get; set; }
        public bool WideCounter { get; set; }
        public string User { get; set; }
        public SecureString Password { get; set; }
        public bool LegacyAuth { get; set; }
        public bool Nat { get; set; }
        public bool RandomData { get; set; } = true;
        public bool NoUdpFin { get; set; }
        internal bool Iperf2UdpPair { get; set; }
        internal long Iperf2DurationUs { get; set; }
        public int Classic { get; set; }
        public int ReturnPort { get; set; }
        public Func<IPEndPoint, bool, int, int, Socket> BindProtected { get; set; }
        public int MulticastTtl { get; set; } = 1;
        public long RemoteBandwidth { get; set; }
        public long Bandwidth { get; set; }
        public long Bytes { get; set; }
        public long Blocks { get; set; }

        internal int StreamCount => Parallel * (Bidirectional ? 2 : 1);

        public void Validate()
        {
            if (Duration < 0 || Duration > 86400 || Omit < 0 || Omit > 60 ||
                Parallel < 1 || Parallel > 128 || Length < 1 || Length > 1048576 ||
                Window < 0 || Window > 16777216 || Bandwidth < 0 || Bytes < 0 || Blocks < 0 ||
                RemoteBandwidth < 0 ||
                (Protocol == "btest" && (Length > ushort.MaxValue || Bandwidth > uint.MaxValue || RemoteBandwidth > uint.MaxValue)) ||
                (Udp && (Length < (Protocol == "btest" ? 4 : (WideCounter ? 16 : 12)) || Length > 65507 || NoDelay)) ||
                (!Udp && WideCounter) || (Protocol == "iperf2" && Udp && Length < 76) ||
                Port < 1 || Port > 65535 || ReturnPort < 0 || ReturnPort > 65535 || (Reverse && Bidirectional) ||
                (Classic > 0 && (Udp || Reverse || Bidirectional)) || MulticastTtl < 0 || MulticastTtl > 255 ||
                ((Duration > 0 ? 1 : 0) + (Bytes > 0 ? 1 : 0) + (Blocks > 0 ? 1 : 0)) != 1)
                throw new ArgumentException("Invalid or unsupported " + Protocol + " test parameters.");
        }

        internal bool IsSender(bool server, int streamIndex)
        {
            // The client opens its outbound streams first in a bidirectional test.
            return server == (Bidirectional ? streamIndex >= Parallel : Reverse);
        }
    }

    public sealed class BandwidthInteropTcpCompletion
    {
        public double Seconds { get; }
        public long ReceivedBytes { get; }
        public long SentBytes { get; }
        public string StopReason { get; }
        public string FirstClose { get; }
        public string SocketError { get; }
        public string Error { get; }

        internal BandwidthInteropTcpCompletion(double seconds, long receivedBytes, long sentBytes,
            string stopReason, string firstClose, string socketError, string error)
        {
            Seconds = seconds;
            ReceivedBytes = receivedBytes;
            SentBytes = sentBytes;
            StopReason = stopReason;
            FirstClose = firstClose;
            SocketError = socketError;
            Error = error;
        }
    }

    public sealed class BandwidthInteropRun
    {
        private const int TransferDrainMs = 250;

        internal sealed class Flow
        {
            internal Socket Socket;
            internal bool Send;
            internal long Bytes;
            internal long Blocks;
            internal int Id;
            internal Task Worker;
            internal IPEndPoint DatagramPeer;
            internal long Sequence;
            internal long SequenceFloor;
            internal long Missing;
            internal bool FinReceived;
            internal long? PreviousTransit;
            internal double Jitter;
        }

        private readonly Flow[] _flows;
        private Task _datagramReader;
        private readonly BandwidthInteropSettings _settings;
        private readonly CancellationTokenSource _stopSending = new CancellationTokenSource();
        private long _stopping;
        private long _stopped;
        private long _reserved;
        private long _pacing;
        private long _lastDatagramUs;
        private int _iperf2ProofReplies;
        private bool _iperf2ReverseReportRequested;
        private string _failure;
        private readonly int _senderCount;
        private readonly long _tcpDurationUs;
        private string _tcpFirstClose, _tcpSocketError;
        public BandwidthInteropTcpCompletion TcpCompletion { get; private set; }

        public string Peer { get; }
        public string Protocol => _settings.Protocol;
        public long StartUs { get; }
        internal long LastDatagramUs => Math.Max(StartUs, Interlocked.Read(ref _lastDatagramUs));
        internal bool Iperf2ReverseReportRequested => Volatile.Read(ref _iperf2ReverseReportRequested);
        public long EndUs => Interlocked.Read(ref _stopped);
        public bool Finishing => Interlocked.Read(ref _stopping) != 0;
        public bool Receives { get; }
        public bool Sends { get; }
        public int Streams => _flows.Length;
        public long Received => Sum(false, false);
        public long Sent => Sum(true, false);
        public long? RemoteSent { get; private set; }
        public long? RemoteReceived { get; private set; }
        public long? RemoteLost { get; private set; }
        public long? RemoteExpected { get; private set; }
        public double? RemoteJitterMs { get; private set; }
        public bool IsUdp => _settings.Udp;
        public long Expected => GetDatagramCount(false);
        public long Missing => GetDatagramCount(true);
        public double? JitterMs
        {
            get
            {
                double sum = 0;
                int count = 0;
                foreach (Flow flow in _flows)
                {
                    if (flow.Send || _settings.Protocol == "btest" || Interlocked.Read(ref flow.Blocks) < 2) continue;
                    sum += Volatile.Read(ref flow.Jitter);
                    count++;
                }
                return count > 0 ? (double?)(sum * 1000 / count) : null;
            }
        }

        private long GetDatagramCount(bool missing)
        {
            long count = 0;
            foreach (Flow flow in _flows)
            {
                if (flow.Send) continue;
                count += missing ? Interlocked.Read(ref flow.Missing) :
                    Math.Max(0, Interlocked.Read(ref flow.Sequence) - Interlocked.Read(ref flow.SequenceFloor));
            }
            return count;
        }
        internal string Failure => Volatile.Read(ref _failure);

        internal BandwidthInteropRun(BandwidthInteropSettings settings, string peer, List<Socket> sockets, bool server,
            List<IPEndPoint> datagramPeers = null, bool[] directions = null)
        {
            _settings = settings;
            if (settings.Protocol == "iperf2" && !settings.Udp && settings.Bidirectional)
                _tcpDurationUs = server ? settings.Iperf2DurationUs : settings.Duration * 1000000L;
            _pacing = settings.Bandwidth;
            Peer = peer;
            _flows = new Flow[sockets.Count];
            for (int i = 0; i < sockets.Count; i++)
            {
                bool send = directions == null ? settings.IsSender(server, i) : directions[i];
                Sends |= send;
                Receives |= !send;
                if (send) _senderCount++;
                // iperf3 wire IDs are 1, 3, 4, ... for historical compatibility.
                _flows[i] = new Flow {
                    Socket = sockets[i], Send = send, Id = i == 0 ? 1 : i + 2,
                    DatagramPeer = datagramPeers == null ? null : datagramPeers[i]
                };
            }
            SetPacing(settings.Bandwidth);
            StartUs = Wire.NowMicroseconds() + settings.Omit * 1000000L;
        }

        internal void Start()
        {
            var receivers = new Dictionary<IPEndPoint, Flow>();
            foreach (Flow flow in _flows)
            {
                if (!flow.Send && flow.DatagramPeer != null)
                    receivers.Add(flow.DatagramPeer, flow);
                else
                    flow.Worker = Task.Factory.StartNew(() => Transfer(flow), CancellationToken.None,
                        TaskCreationOptions.LongRunning, TaskScheduler.Default);
            }
            if (receivers.Count > 0)
                _datagramReader = Task.Factory.StartNew(() => ReadSharedDatagrams(receivers), CancellationToken.None,
                    TaskCreationOptions.LongRunning, TaskScheduler.Default);
        }

        private long Sum(bool send, bool blocks)
        {
            long sum = 0;
            foreach (Flow flow in _flows)
                if (flow.Send == send)
                    sum += blocks ? Interlocked.Read(ref flow.Blocks) : Interlocked.Read(ref flow.Bytes);
            return sum;
        }

        private bool ReserveBlock()
        {
            long limit = _settings.Blocks;
            if (_settings.Bytes != 0)
                limit = (_settings.Bytes - 1) / _settings.Length + 1;
            return limit == 0 || Interlocked.Increment(ref _reserved) <= limit;
        }

        private void Transfer(Flow flow)
        {
            byte[] buffer = new byte[_settings.Length];
            try
            {
                if (flow.Send)
                {
                    if (_settings.RandomData) RandomNumberGenerator.Fill(buffer);
                    if (_settings.Protocol == "btest" && !_settings.Udp) buffer[0] = 7;
                    if (_settings.Protocol == "iperf2" && _settings.Udp)
                        Iperf2Wire.WriteHeader(buffer.AsSpan(Iperf2Wire.UdpHeaderSize), _settings);
                    // Schedule whole blocks so receivers can complete their negotiated reads.
                    double next = Wire.NowMicroseconds();
                    while (!_stopSending.IsCancellationRequested)
                    {
                        long pacing = Interlocked.Read(ref _pacing);
                        double spacing = pacing > 0 ? buffer.Length * 8000000.0 / pacing : 0;
                        long now = Wire.NowMicroseconds();
                        if (next > now)
                        {
                            _stopSending.Token.WaitHandle.WaitOne((int)Math.Min(100, Math.Ceiling((next - now) / 1000)));
                            continue;
                        }
                        if (now >= StartUs && !ReserveBlock()) break;
                        if (_settings.Udp)
                        {
                            SendDatagram(flow, buffer, now);
                            next = Math.Max(next + spacing, now);
                            continue;
                        }
                        for (int offset = 0; offset < buffer.Length;)
                        {
                            int sent = flow.Socket.Send(buffer, offset, buffer.Length - offset, SocketFlags.None);
                            if (sent == 0) throw new IOException("Data stream closed during a send.");
                            offset += sent;
                            if (now >= StartUs) Interlocked.Add(ref flow.Bytes, sent);
                        }
                        if (now >= StartUs) Interlocked.Increment(ref flow.Blocks);
                        next = Math.Max(next + spacing, now);
                    }
                    if (!_settings.Udp && _stopSending.IsCancellationRequested)
                    {
                        if (_tcpDurationUs > 0) Interlocked.CompareExchange(ref _tcpFirstClose, "local send shutdown", null);
                        flow.Socket.Shutdown(SocketShutdown.Send);
                    }
                }
                else if (_settings.Udp)
                {
                    buffer = new byte[65536];
                    while (!_stopSending.IsCancellationRequested && !flow.FinReceived)
                    {
                        if (!flow.Socket.Poll(20000, SelectMode.SelectRead)) continue;
                        try
                        {
                            int read = flow.Socket.Receive(buffer);
                            ReadDatagram(flow, buffer, read);
                        }
                        catch (SocketException e) when (IsBtestUdpStartupError(e))
                        {
                            // The server can start transmitting before the client binds the UDP port.
                        }
                    }
                }
                else
                {
                    int pending = 0;
                    while (true)
                    {
                        int read = flow.Socket.Receive(buffer, pending, buffer.Length - pending, SocketFlags.None);
                        if (read == 0)
                        {
                            if (_tcpDurationUs > 0) Interlocked.CompareExchange(ref _tcpFirstClose, "peer EOF", null);
                            if (Wire.NowMicroseconds() >= StartUs) Interlocked.Add(ref flow.Bytes, pending);
                            break;
                        }
                        pending += read;
                        if (pending != buffer.Length) continue;
                        if (Wire.NowMicroseconds() >= StartUs)
                        {
                            Interlocked.Add(ref flow.Bytes, pending);
                            Interlocked.Increment(ref flow.Blocks);
                        }
                        pending = 0;
                    }
                }
            }
            catch (Exception e) when (e is SocketException || e is ObjectDisposedException || e is IOException)
            {
                bool stopping = _stopSending.IsCancellationRequested;
                var socketError = e as SocketException;
                bool reset = socketError?.SocketErrorCode == SocketError.ConnectionReset;
                if (_tcpDurationUs > 0 && (!stopping || reset))
                {
                    Interlocked.CompareExchange(ref _tcpFirstClose, reset ? "peer reset" : "socket I/O failed", null);
                    if (socketError != null)
                        Interlocked.CompareExchange(ref _tcpSocketError, socketError.SocketErrorCode + ": " + socketError.Message, null);
                }
                if (!stopping) Interlocked.CompareExchange(ref _failure, e.Message, null);
            }
        }

        private bool IsBtestUdpStartupError(SocketException error)
        {
            return _settings.Protocol == "btest" && Wire.NowMicroseconds() - StartUs < 500000 &&
                (error.SocketErrorCode == SocketError.ConnectionRefused || error.SocketErrorCode == SocketError.ConnectionReset ||
                    error.SocketErrorCode == SocketError.AccessDenied);
        }

        private void SendDatagram(Flow flow, byte[] buffer, long now)
        {
            long sequence = Interlocked.Increment(ref flow.Sequence);
            if (_settings.Protocol == "iperf2") Iperf2Wire.WriteSequence(buffer, sequence);
            else if (_settings.Protocol == "btest") BinaryPrimitives.WriteUInt32BigEndian(buffer, unchecked((uint)sequence));
            else
            {
                long wall = Wire.NowMicroseconds();
                BinaryPrimitives.WriteUInt32BigEndian(buffer, unchecked((uint)(wall / 1000000)));
                BinaryPrimitives.WriteUInt32BigEndian(buffer.AsSpan(4), (uint)(wall % 1000000));
                if (_settings.WideCounter) BinaryPrimitives.WriteInt64BigEndian(buffer.AsSpan(8), sequence);
                else BinaryPrimitives.WriteUInt32BigEndian(buffer.AsSpan(8), unchecked((uint)sequence));
            }
            int sent;
            try
            {
                sent = flow.DatagramPeer == null ? flow.Socket.Send(buffer) : flow.Socket.SendTo(buffer, flow.DatagramPeer);
            }
            catch (SocketException e) when (_settings.Protocol == "btest" &&
                (e.SocketErrorCode == SocketError.ConnectionRefused || e.SocketErrorCode == SocketError.ConnectionReset ||
                    e.SocketErrorCode == SocketError.NoBufferSpaceAvailable || IsBtestUdpStartupError(e)))
            {
                Interlocked.Decrement(ref flow.Sequence);
                _stopSending.Token.WaitHandle.WaitOne(1);
                return;
            }
            if (sent != buffer.Length) throw new IOException("Incomplete " + _settings.Protocol + " UDP send.");
            if (now >= StartUs)
            {
                Interlocked.Add(ref flow.Bytes, sent);
                Interlocked.Increment(ref flow.Blocks);
            }
            else Interlocked.Exchange(ref flow.SequenceFloor, sequence);
        }

        private void ReadSharedDatagrams(Dictionary<IPEndPoint, Flow> receivers)
        {
            var socket = _flows[0].Socket;
            byte[] buffer = new byte[65536];
            EndPoint peer = BandwidthInteropSession.AnyEndpoint(socket.AddressFamily);
            try
            {
                while (!_stopSending.IsCancellationRequested)
                {
                    if (!socket.Poll(20000, SelectMode.SelectRead)) continue;
                    int read = socket.ReceiveFrom(buffer, ref peer);
                    if (receivers.TryGetValue((IPEndPoint)peer, out Flow flow)) ReadDatagram(flow, buffer, read);
                }
            }
            catch (Exception e) when (e is IOException || e is SocketException || e is ObjectDisposedException)
            {
                if (!_stopSending.IsCancellationRequested)
                    Interlocked.CompareExchange(ref _failure, e.Message, null);
            }
        }

        private void ReadDatagram(Flow flow, byte[] buffer, int length)
        {
            bool iperf2 = _settings.Protocol == "iperf2";
            if (iperf2 && Iperf2Wire.IsReturnProof(buffer, length, false))
            {
                if (_settings.Host != null && _iperf2ProofReplies < 3 && (_settings.Reverse || _settings.Bidirectional))
                {
                    _iperf2ProofReplies++;
                    buffer[0] = Iperf2Wire.ReturnProofReply;
                    flow.Socket.Send(buffer, 0, length, SocketFlags.None);
                }
                return;
            }
            if (iperf2 && Iperf2Wire.IsReturnProof(buffer, length, true)) return;
            bool btest = _settings.Protocol == "btest";
            if (length < (btest ? 4 : (_settings.WideCounter ? 16 : 12)) || flow.FinReceived) return;
            long sequence;
            bool fin = false;
            if (iperf2)
            {
                sequence = Iperf2Wire.ReadSequence(buffer, _settings.WideCounter);
                if (sequence == long.MinValue) return;
                fin = sequence < 0;
                sequence = Math.Abs(sequence);
            }
            else if (btest)
            {
                sequence = BinaryPrimitives.ReadUInt32BigEndian(buffer) + 1L;
                if (flow.Sequence == 0)
                {
                    Interlocked.Exchange(ref flow.SequenceFloor, sequence - 1);
                    Interlocked.Exchange(ref flow.Sequence, sequence - 1);
                }
            }
            else
                sequence = _settings.WideCounter ? BinaryPrimitives.ReadInt64BigEndian(buffer.AsSpan(8)) :
                    BinaryPrimitives.ReadUInt32BigEndian(buffer.AsSpan(8));
            if (sequence <= 0 || sequence > long.MaxValue / 256) return;
            long now = Wire.NowMicroseconds();
            if (iperf2) Interlocked.Exchange(ref _lastDatagramUs, now);
            if (now < StartUs)
            {
                if (sequence > flow.Sequence)
                {
                    Interlocked.Exchange(ref flow.SequenceFloor, sequence);
                    Interlocked.Exchange(ref flow.Sequence, sequence);
                }
                return;
            }
            if (sequence <= flow.SequenceFloor) return;

            long previous = Interlocked.Read(ref flow.Sequence);
            if (sequence > previous)
            {
                Interlocked.Add(ref flow.Missing, sequence - previous - 1);
                Interlocked.Exchange(ref flow.Sequence, sequence);
            }
            else if (flow.Missing > 0) Interlocked.Decrement(ref flow.Missing);

            if (!btest)
            {
                int offset = iperf2 ? 4 : 0;
                long seconds = BinaryPrimitives.ReadUInt32BigEndian(buffer.AsSpan(offset));
                long microseconds = BinaryPrimitives.ReadUInt32BigEndian(buffer.AsSpan(offset + 4));
                long transit = now - (seconds * 1000000 + microseconds);
                if (flow.PreviousTransit.HasValue)
                {
                    double difference = Math.Abs(transit - flow.PreviousTransit.Value) / 1000000.0;
                    Volatile.Write(ref flow.Jitter, flow.Jitter + (difference - flow.Jitter) / 16.0);
                }
                flow.PreviousTransit = transit;
            }
            Interlocked.Add(ref flow.Bytes, length);
            Interlocked.Increment(ref flow.Blocks);
            if (fin)
            {
                if (_settings.Reverse && iperf2)
                    Volatile.Write(ref _iperf2ReverseReportRequested,
                        Iperf2Wire.RequestsReverseUdpReport(buffer.AsSpan(0, length)));
                Volatile.Write(ref flow.FinReceived, true);
            }
        }

        internal bool AllReceiversStopped
        {
            get
            {
                foreach (Flow flow in _flows)
                    if (!flow.Send && (flow.Worker == null || !flow.Worker.IsCompleted)) return false;
                return Receives;
            }
        }

        internal long FirstSequence => Interlocked.Read(ref _flows[0].Sequence);

        internal bool DatagramFinished
        {
            get
            {
                foreach (Flow flow in _flows)
                    if (!flow.Send && Volatile.Read(ref flow.FinReceived)) return true;
                return false;
            }
        }

        internal void SeedDatagramSender(long sequence)
        {
            foreach (Flow flow in _flows)
                if (flow.Send) Interlocked.Exchange(ref flow.Sequence, sequence);
        }

        internal void AddReceivedHeader(long bytes)
        {
            if (bytes == 0) return;
            foreach (Flow flow in _flows)
            {
                if (flow.Send) continue;
                Interlocked.Add(ref flow.Bytes, bytes);
                return;
            }
        }

        internal void RecordFirstDatagram(byte[] data, int length)
        {
            foreach (Flow flow in _flows)
            {
                if (flow.Send) continue;
                ReadDatagram(flow, data, length);
                return;
            }
        }

        internal void SetRemoteUdpStats(long? bytes, long? expected, long? lost, double? jitterMs)
        {
            RemoteReceived = bytes;
            RemoteExpected = expected;
            RemoteLost = lost;
            RemoteJitterMs = jitterMs;
        }

        internal void SetPacing(long bitsPerSecond)
        {
            if (_settings.Protocol == "btest" && bitsPerSecond > 0 && _senderCount > 1)
                bitsPerSecond = Math.Max(1, bitsPerSecond / _senderCount);
            Interlocked.Exchange(ref _pacing, bitsPerSecond);
        }

        internal bool LimitReached(long now)
        {
            if (_settings.Duration > 0) return now >= StartUs + _settings.Duration * 1000000L;
            if (_settings.Bytes > 0)
                return (!Sends || Sent >= _settings.Bytes) && (!Receives || Received >= _settings.Bytes);
            return (!Sends || Sum(true, true) >= _settings.Blocks) &&
                (!Receives || Sum(false, true) >= _settings.Blocks);
        }

        internal void CompleteLegacyTcp(string stopReason)
        {
            if (_tcpDurationUs <= 0) return;
            long elapsed = Math.Max(0, EndUs - StartUs);
            string error = null;
            // The two full-duplex endpoints can start at different times. Allow the same
            // interval we use to drain a normally closing TCP transfer.
            if (stopReason != "canceled" && stopReason != "test limit reached" && elapsed + TransferDrainMs * 1000L < _tcpDurationUs)
            {
                string failure = _tcpSocketError ?? Failure;
                error = failure == null
                    ? FormattableString.Invariant($"iperf2 TCP test ended after {elapsed / 1000000.0:0.###} s of the requested {_tcpDurationUs / 1000000.0:0.###} s.")
                    : "iperf2 TCP data stream: " + failure;
            }
            TcpCompletion = new BandwidthInteropTcpCompletion(elapsed / 1000000.0, Received, Sent,
                stopReason, _tcpFirstClose, _tcpSocketError, error);
        }

        internal void Stop()
        {
            long stop = Wire.NowMicroseconds();
            if (Interlocked.CompareExchange(ref _stopping, stop, 0) != 0) return;
            _stopSending.Cancel();
            var workers = new List<Task>();
            if (_datagramReader != null) workers.Add(_datagramReader);
            foreach (Flow flow in _flows)
                if (flow.Worker != null) workers.Add(flow.Worker);
            try
            {
                if (!Task.WaitAll(workers.ToArray(), TransferDrainMs))
                {
                    foreach (Flow flow in _flows)
                    {
                        try
                        {
                            if (_settings.Udp) flow.Socket.Dispose();
                            else flow.Socket.Shutdown(SocketShutdown.Both);
                        }
                        catch (SocketException) { }
                        catch (ObjectDisposedException) { }
                    }
                    Task.WaitAll(workers.ToArray());
                }
            }
            finally
            {
                _stopSending.Dispose();
                Interlocked.Exchange(ref _stopped, stop);
            }
        }

        internal Dictionary<string, object> GetResults()
        {
            double seconds = Math.Max(0, EndUs - StartUs) / 1000000.0;
            var streams = new List<Dictionary<string, object>>();
            foreach (Flow flow in _flows)
            {
                streams.Add(new Dictionary<string, object> {
                    ["id"] = flow.Id, ["bytes"] = Interlocked.Read(ref flow.Bytes), ["retransmits"] = -1,
                    ["jitter"] = flow.Jitter, ["errors"] = flow.Missing, ["packets"] = flow.Sequence,
                    ["omitted_errors"] = 0, ["omitted_packets"] = flow.SequenceFloor,
                    ["start_time"] = 0, ["end_time"] = seconds
                });
            }
            return new Dictionary<string, object> {
                ["cpu_util_total"] = 0, ["cpu_util_user"] = 0, ["cpu_util_system"] = 0,
                ["sender_has_retransmits"] = Sends ? 0 : -1, ["streams"] = streams
            };
        }

        internal void VerifyResults(JsonElement result)
        {
            if (!result.TryGetProperty("streams", out JsonElement streams) || streams.ValueKind != JsonValueKind.Array ||
                streams.GetArrayLength() != _flows.Length)
                throw new IOException("Invalid iperf3 result stream count.");
            var ids = new HashSet<int>();
            long received = 0, sent = 0, remoteExpected = 0, remoteLost = 0;
            double remoteJitter = 0;
            int remoteReports = 0;
            foreach (JsonElement stream in streams.EnumerateArray())
            {
                long id = BandwidthInteropSession.Number(stream, "id", -1);
                long bytes = BandwidthInteropSession.Number(stream, "bytes", -1);
                int index = id == 1 ? 0 : (id >= 3 && id <= _flows.Length + 1 ? (int)id - 2 : -1);
                if (index < 0 || !ids.Add(index) || bytes < 0 ||
                    bytes > long.MaxValue - (received + sent))
                    throw new IOException("Invalid iperf3 result stream.");
                if (_flows[index].Send)
                {
                    received += bytes;
                    if (_settings.Udp)
                    {
                        long packets = BandwidthInteropSession.Number(stream, "packets", 0);
                        long omit = BandwidthInteropSession.Number(stream, "omitted_packets", _flows[index].SequenceFloor);
                        long errors = BandwidthInteropSession.Number(stream, "errors", 0);
                        long omittedErrors = BandwidthInteropSession.Number(stream, "omitted_errors", 0);
                        if (packets < 0 || packets > long.MaxValue / 256 || omit < 0 || errors < 0 ||
                            omittedErrors < 0 || errors > packets)
                            throw new IOException("Invalid iperf3 UDP result counters.");
                        remoteExpected += Math.Max(0, packets - omit);
                        remoteLost += Math.Min(Math.Max(0, packets - omit), Math.Max(0, errors - omittedErrors));
                        if (stream.TryGetProperty("jitter", out JsonElement jitter) &&
                            jitter.ValueKind == JsonValueKind.Number && jitter.TryGetDouble(out double value) &&
                            double.IsFinite(value) && value >= 0 && value <= 60)
                        {
                            remoteJitter += value * 1000;
                            remoteReports++;
                        }
                    }
                }
                else sent += bytes;
            }
            RemoteSent = Receives ? (long?)sent : null;
            RemoteReceived = Sends ? (long?)received : null;
            if (_settings.Udp && Sends)
            {
                RemoteExpected = remoteExpected;
                RemoteLost = remoteLost;
                RemoteJitterMs = remoteReports > 0 ? (double?)(remoteJitter / remoteReports) : null;
            }
        }
    }

    public sealed partial class BandwidthInteropSession : IDisposable
    {
        private const int HandshakeMs = 5000;
        private const int MaxFrame = 65536;
        private const int CookieSize = 37;
        private const uint UdpConnect = 0x36373839, UdpReply = 0x39383736;
        private const uint LegacyUdpConnect = 123456789, LegacyUdpReply = 987654321;
        private const byte TestStart = 1, TestRunning = 2, TestEnd = 4, Parameters = 9,
            CreateStreams = 10, ServerTerminate = 11, ExchangeResults = 13, DisplayResults = 14, Done = 16,
            AccessDenied = 255;
        private readonly BandwidthInteropSettings _settings;
        private readonly CancellationTokenSource _cancel = new CancellationTokenSource();
        private readonly ConcurrentQueue<BandwidthInteropRun> _runs = new ConcurrentQueue<BandwidthInteropRun>();
        private readonly ConcurrentQueue<BandwidthInteropRun> _results = new ConcurrentQueue<BandwidthInteropRun>();
        private readonly Socket _listener;
        private readonly Task _worker;
        private string _error;

        public bool Completed => _worker.IsCompleted;
        public string Error => Volatile.Read(ref _error);

        public BandwidthInteropSession(BandwidthInteropSettings settings)
        {
            settings.Validate();
            _settings = settings;
            if (settings.Host == null)
            {
                IPAddress address = settings.BindAddress ??
                    (settings.Family == 4 || !Socket.OSSupportsIPv6 ? IPAddress.Any : IPAddress.IPv6Any);
                bool dual = address.Equals(IPAddress.IPv6Any) && settings.Family != 6 && settings.BindAddress == null;
                if (settings.Protocol == "iperf2" && settings.Udp)
                {
                    bool multicast = IsMulticastAddress(address);
                    IPAddress bind = !multicast ? address : address.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any;
                    int options = (dual ? 4 : 0) | (multicast ? 1 : 0);
                    var endpoint = new IPEndPoint(bind, settings.Port);
                    var preBound = settings.BindProtected?.Invoke(endpoint, false, options, 0);
                    _iperf2UdpListener = preBound ?? new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
                    try
                    {
                        Wire.DisableUdpConnectionReset(_iperf2UdpListener);
                        ConfigureDataSocket(_iperf2UdpListener, settings);
                        if (preBound == null)
                        {
                            if (dual) _iperf2UdpListener.DualMode = true;
                            if (multicast) _iperf2UdpListener.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                            _iperf2UdpListener.Bind(endpoint);
                        }
                        if (multicast)
                        {
                            if (address.AddressFamily == AddressFamily.InterNetworkV6)
                                _iperf2UdpListener.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.AddMembership, new IPv6MulticastOption(address, address.ScopeId));
                            else
                                _iperf2UdpListener.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.AddMembership, new MulticastOption(address));
                        }
                    }
                    catch { _iperf2UdpListener.Dispose(); _cancel.Dispose(); throw; }
                }
                else
                {
                    try { _listener = OpenTcpListener(address, settings.Port, dual, 128); }
                    catch { _cancel.Dispose(); throw; }
                }
            }
            _worker = Task.Factory.StartNew(Run, CancellationToken.None,
                TaskCreationOptions.LongRunning, TaskScheduler.Default);
        }

        private Socket OpenTcpListener(IPAddress address, int port, bool dual, int backlog)
        {
            var preBound = _settings.BindProtected?.Invoke(new IPEndPoint(address, port), true, dual ? 4 : 0, backlog);
            if (preBound != null) return preBound;
            var listener = new TcpListener(address, port);
            if (dual) listener.Server.DualMode = true;
            try { listener.Start(backlog); return listener.Server; }
            catch { listener.Stop(); throw; }
        }

        public BandwidthInteropRun TakeRun()
        {
            return _runs.TryDequeue(out BandwidthInteropRun run) ? run : null;
        }

        public BandwidthInteropRun TakeResult()
        {
            return _results.TryDequeue(out BandwidthInteropRun run) ? run : null;
        }

        internal static long Number(JsonElement root, string key, long fallback)
        {
            if (root.ValueKind != JsonValueKind.Object) throw new IOException("Invalid iperf3 JSON object.");
            if (!root.TryGetProperty(key, out JsonElement value)) return fallback;
            if (value.ValueKind == JsonValueKind.Number)
            {
                if (value.TryGetInt64(out long result)) return result;
                // cJSON may render an integer as scientific notation.
                if (value.TryGetDecimal(out decimal precise) &&
                    precise >= long.MinValue && precise <= long.MaxValue && precise == decimal.Truncate(precise))
                    return (long)precise;
            }
            throw new IOException("Invalid iperf3 number: " + key);
        }

        private static bool Flag(JsonElement root, string key)
        {
            if (!root.TryGetProperty(key, out JsonElement value)) return false;
            return value.ValueKind == JsonValueKind.True;
        }

        private static long NumberIfPresent(JsonElement root, string key)
        {
            return root.TryGetProperty(key, out JsonElement value) && value.ValueKind == JsonValueKind.Number ?
                Number(root, key, 0) : 0;
        }

        private static BandwidthInteropSettings ReadParameters(JsonElement data)
        {
            if (data.ValueKind != JsonValueKind.Object || Flag(data, "tcp") == Flag(data, "udp") || Flag(data, "sctp"))
                throw new IOException("Expected an iperf3 TCP or UDP test.");
            foreach (string excluded in new[] { "authtoken", "fqrate", "TOS", "flowlabel", "mptcp", "congestion",
                "MSS", "zerocopy", "skip_rx_copy", "get_server_output", "repeating_payload", "server_affinity" })
                if (data.TryGetProperty(excluded, out _))
                    throw new IOException("Unsupported iperf3 parameter: " + excluded);
            if (Number(data, "burst", 0) != 0)
                throw new IOException("iperf3 burst pacing is unsupported.");

            var settings = new BandwidthInteropSettings {
                Duration = checked((int)Number(data, "time", 0)),
                Omit = checked((int)Number(data, "omit", 0)),
                Parallel = checked((int)Number(data, "parallel", 1)),
                Length = checked((int)Number(data, "len", 131072)),
                Window = checked((int)Number(data, "window", 0)),
                Udp = Flag(data, "udp"),
                WideCounter = Flag(data, "udp_counters_64bit") || NumberIfPresent(data, "udp_counters_64bit") != 0,
                Bandwidth = Number(data, "bandwidth", 0),
                Bytes = Number(data, "num", 0),
                Blocks = Number(data, "blockcount", 0),
                Reverse = Flag(data, "reverse"),
                Bidirectional = Flag(data, "bidirectional"),
                NoDelay = Flag(data, "nodelay")
            };
            settings.Validate();
            return settings;
        }

        private static Dictionary<string, object> WriteParameters(BandwidthInteropSettings settings)
        {
            var data = new Dictionary<string, object> {
                [settings.Udp ? "udp" : "tcp"] = true, ["time"] = settings.Duration, ["parallel"] = settings.Parallel,
                ["len"] = settings.Length, ["bandwidth"] = settings.Bandwidth, ["omit"] = settings.Omit
            };
            if (settings.Bytes > 0) data["num"] = settings.Bytes;
            if (settings.Blocks > 0) data["blockcount"] = settings.Blocks;
            if (settings.Window > 0) data["window"] = settings.Window;
            if (settings.Reverse) data["reverse"] = true;
            if (settings.Bidirectional) data["bidirectional"] = true;
            if (settings.NoDelay) data["nodelay"] = true;
            if (settings.WideCounter) data["udp_counters_64bit"] = 1;
            return data;
        }

        private void Run()
        {
            try
            {
                if (_settings.Host != null)
                {
                    if (_settings.Protocol == "iperf2") RunIperf2Client();
                    else if (_settings.Protocol == "btest") RunBtestClient();
                    else RunClient();
                }
                else if (_iperf2UdpListener != null) ServeIperf2Udp();
                else
                {
                    while (!_cancel.IsCancellationRequested)
                    {
                        if (_runs.Count >= 16 || _results.Count >= 16 || !_listener.Poll(0, SelectMode.SelectRead))
                        {
                            _cancel.Token.WaitHandle.WaitOne(20);
                            continue;
                        }
                        try
                        {
                            using (Socket socket = _listener.Accept())
                            using (_cancel.Token.Register(socket.Dispose))
                            {
                                if (_settings.Protocol == "iperf2") RunIperf2TcpServer(socket);
                                else if (_settings.Protocol == "btest") RunBtestServer(socket);
                                else RunServer(socket);
                            }
                            Volatile.Write(ref _error, null);
                            if (_settings.OneOff) break;
                        }
                        catch (Exception e) when (e is IOException || e is SocketException ||
                            e is TimeoutException || e is JsonException || e is ArgumentException || e is OverflowException)
                        {
                            if (!_cancel.IsCancellationRequested) Volatile.Write(ref _error, e.Message);
                        }
                    }
                }
            }
            catch (Exception e)
            {
                if (!_cancel.IsCancellationRequested) Volatile.Write(ref _error, e.Message);
            }
        }

        private Socket Connect(IPAddress address, int? port = null)
        {
            var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                if (address.IsIPv4MappedToIPv6) socket.DualMode = true;
                if (_settings.BindAddress != null) socket.Bind(new IPEndPoint(_settings.BindAddress, 0));
                Task task = socket.ConnectAsync(new IPEndPoint(address, port ?? _settings.Port));
                if (!task.Wait(HandshakeMs, _cancel.Token)) throw new TimeoutException("iperf3 connect timed out.");
                return socket;
            }
            catch { socket.Dispose(); throw; }
        }

        private Socket ConnectControl()
        {
            IPAddress parsed = StrictNetworkInput.Parse(_settings.Host, "-InteropArgs -c", allowHostname: true);
            IPAddress[] addresses = parsed != null ? new[] { parsed } : Dns.GetHostAddresses(_settings.Host.Trim());
            Exception last = null;
            foreach (IPAddress address in addresses)
            {
                if (!MatchesFamily(address)) continue;
                try { return Connect(address); }
                catch (Exception e) when (e is SocketException || e is AggregateException || e is TimeoutException) { last = e; }
            }
            throw new IOException("Unable to connect to the iperf3 server." +
                (last == null ? "" : " " + last.GetBaseException().Message), last);
        }

        private bool MatchesFamily(IPAddress address)
        {
            return (_settings.Family != 4 || address.AddressFamily == AddressFamily.InterNetwork) &&
                (_settings.Family != 6 || address.AddressFamily == AddressFamily.InterNetworkV6) &&
                (_settings.BindAddress == null || _settings.BindAddress.AddressFamily == address.AddressFamily);
        }

        private static int RemainingMs(long deadline)
        {
            long left = (deadline - Wire.NowMicroseconds() + 999) / 1000;
            if (left <= 0) throw new TimeoutException("Bandwidth test protocol timed out.");
            return (int)Math.Min(left, HandshakeMs);
        }

        private static byte[] ReadExactly(Socket socket, int length, long deadline)
        {
            var bytes = new byte[length];
            for (int offset = 0; offset < length;)
            {
                socket.ReceiveTimeout = RemainingMs(deadline);
                int read = socket.Receive(bytes, offset, length - offset, SocketFlags.None);
                if (read == 0) throw new IOException("Peer closed the control or setup connection.");
                offset += read;
            }
            return bytes;
        }

        private static void Write(Socket socket, byte[] bytes)
        {
            socket.SendTimeout = HandshakeMs;
            for (int offset = 0; offset < bytes.Length;)
            {
                int sent = socket.Send(bytes, offset, bytes.Length - offset, SocketFlags.None);
                if (sent == 0) throw new IOException("Peer closed the control or setup connection.");
                offset += sent;
            }
        }

        private static long HandshakeDeadline() => Wire.NowMicroseconds() + HandshakeMs * 1000L;
        private static void SendState(Socket socket, byte value) => Write(socket, new[] { value });

        private static void Expect(Socket socket, byte expected)
        {
            byte received = ReadExactly(socket, 1, HandshakeDeadline())[0];
            if (received != expected)
                throw new IOException("Unexpected iperf3 control state " + unchecked((sbyte)received) + " (expected " + expected + ").");
        }

        private static JsonDocument ReceiveJson(Socket socket)
        {
            long deadline = HandshakeDeadline();
            int length = BinaryPrimitives.ReadInt32BigEndian(ReadExactly(socket, 4, deadline));
            if (length < 2 || length > MaxFrame) throw new IOException("Invalid iperf3 JSON frame length.");
            return JsonDocument.Parse(ReadExactly(socket, length, deadline));
        }

        private static void SendJson(Socket socket, Dictionary<string, object> data)
        {
            byte[] payload = JsonSerializer.SerializeToUtf8Bytes(data);
            var length = new byte[4];
            BinaryPrimitives.WriteInt32BigEndian(length, payload.Length);
            Write(socket, length);
            Write(socket, payload);
        }

        private static void ConfigureDataSocket(Socket socket, BandwidthInteropSettings settings)
        {
            if (!settings.Udp) socket.NoDelay = settings.NoDelay;
            socket.ReceiveTimeout = 0;
            socket.SendTimeout = 1000;
            if (settings.Window > 0)
            {
                socket.SendBufferSize = settings.Window;
                socket.ReceiveBufferSize = settings.Window;
            }
        }

        internal static EndPoint AnyEndpoint(AddressFamily family)
        {
            return new IPEndPoint(family == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
        }

        private static bool IsMulticastAddress(IPAddress address)
        {
            return address.IsIPv6Multicast ||
                (address.AddressFamily == AddressFamily.InterNetwork && (address.GetAddressBytes()[0] & 0xf0) == 0xe0);
        }

        private static IPAddress NormalizeAddress(IPAddress address)
        {
            return address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
        }

        private Socket ConnectUdp(IPEndPoint endpoint)
        {
            var socket = new Socket(endpoint.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            try
            {
                using (_cancel.Token.Register(socket.Dispose))
                {
                    if (_settings.BindAddress != null) socket.Bind(new IPEndPoint(_settings.BindAddress, 0));
                    socket.Connect(endpoint);
                    ConfigureDataSocket(socket, _settings);
                    byte[] hello = new byte[4];
                    BinaryPrimitives.WriteUInt32LittleEndian(hello, UdpConnect);
                    socket.Send(hello);
                    byte[] response = new byte[Math.Max(_settings.Length, 4)];
                    long deadline = HandshakeDeadline();
                    while (true)
                    {
                        socket.ReceiveTimeout = RemainingMs(deadline);
                        if (socket.Receive(response) != 4) continue;
                        uint answer = BinaryPrimitives.ReadUInt32LittleEndian(response);
                        if (answer == UdpReply || answer == LegacyUdpReply) break;
                    }
                    socket.ReceiveTimeout = 0;
                    return socket;
                }
            }
            catch { socket.Dispose(); throw; }
        }

        private void RunUdpServer(Socket control, BandwidthInteropSettings settings, IPAddress address)
        {
            var local = (IPEndPoint)control.LocalEndPoint;
            IPAddress bind = NormalizeAddress(local.Address);
            var endpointToBind = new IPEndPoint(bind, local.Port);
            var preBound = _settings.BindProtected?.Invoke(endpointToBind, false, 0, 0);
            using (var socket = preBound ?? new Socket(bind.AddressFamily, SocketType.Dgram, ProtocolType.Udp))
            using (_cancel.Token.Register(socket.Dispose))
            {
                ConfigureDataSocket(socket, settings);
                if (preBound == null) socket.Bind(endpointToBind);
                SendState(control, CreateStreams);
                var peers = new List<IPEndPoint>();
                var accepted = new HashSet<IPEndPoint>();
                var sockets = new List<Socket>();
                long deadline = HandshakeDeadline();
                byte[] buffer = new byte[65536];
                EndPoint endpoint = AnyEndpoint(socket.AddressFamily);
                while (peers.Count < settings.StreamCount)
                {
                    socket.ReceiveTimeout = RemainingMs(deadline);
                    int read = socket.ReceiveFrom(buffer, ref endpoint);
                    var peer = (IPEndPoint)endpoint;
                    if (read != 4 || !NormalizeAddress(peer.Address).Equals(NormalizeAddress(address))) continue;
                    uint hello = BinaryPrimitives.ReadUInt32LittleEndian(buffer);
                    if (hello != UdpConnect && hello != LegacyUdpConnect) continue;
                    BinaryPrimitives.WriteUInt32LittleEndian(buffer, hello == LegacyUdpConnect ? LegacyUdpReply : UdpReply);
                    socket.SendTo(buffer, 0, 4, SocketFlags.None, peer);
                    if (!accepted.Add(peer)) continue;
                    peers.Add(peer);
                    sockets.Add(socket);
                }
                socket.ReceiveTimeout = 0;
                SendState(control, TestStart);
                SendState(control, TestRunning);
                RunTransfer(control, settings, sockets, NormalizeAddress(address).ToString(), true, peers);
            }
        }

        private static IPEndPoint ConnectedPeer(Socket socket)
        {
            return socket.RemoteEndPoint as IPEndPoint ??
                throw new IOException("The peer closed the connection before its address was available.");
        }

        private void RunClient()
        {
            using (Socket control = ConnectControl())
            using (_cancel.Token.Register(control.Dispose))
            {
                control.NoDelay = true;
                var endpoint = ConnectedPeer(control);
                byte[] cookie = Encoding.ASCII.GetBytes(Guid.NewGuid().ToString("D") + "\0");
                Write(control, cookie);
                Expect(control, Parameters);
                SendJson(control, WriteParameters(_settings));
                Expect(control, CreateStreams);
                var sockets = new List<Socket>();
                try
                {
                    for (int i = 0; i < _settings.StreamCount; i++)
                    {
                        Socket socket = _settings.Udp ? ConnectUdp(endpoint) : Connect(endpoint.Address);
                        sockets.Add(socket);
                        if (!_settings.Udp)
                        {
                            ConfigureDataSocket(socket, _settings);
                            Write(socket, cookie);
                        }
                    }
                    Expect(control, TestStart);
                    Expect(control, TestRunning);
                    RunTransfer(control, _settings, sockets, endpoint.Address.ToString(), false);
                }
                finally { foreach (Socket socket in sockets) socket.Dispose(); }
            }
        }

        private void RunServer(Socket control)
        {
            control.NoDelay = true;
            IPAddress address = ((IPEndPoint)control.RemoteEndPoint).Address;
            byte[] cookie = ReadExactly(control, CookieSize, HandshakeDeadline());
            SendState(control, Parameters);
            BandwidthInteropSettings request;
            try
            {
                using (JsonDocument data = ReceiveJson(control))
                    request = ReadParameters(data.RootElement);
            }
            catch (Exception e) when (e is IOException || e is JsonException || e is ArgumentException || e is OverflowException)
            {
                try { SendState(control, ServerTerminate); } catch (SocketException) { }
                throw;
            }
            if (request.Udp)
            {
                RunUdpServer(control, request, address);
                return;
            }
            SendState(control, CreateStreams);
            var sockets = new List<Socket>();
            long deadline = HandshakeDeadline();
            try
            {
                while (sockets.Count < request.StreamCount)
                {
                    _cancel.Token.ThrowIfCancellationRequested();
                    if (!_listener.Poll(RemainingMs(deadline) * 1000, SelectMode.SelectRead))
                        throw new TimeoutException("Timed out waiting for iperf3 data streams.");
                    Socket socket = _listener.Accept();
                    try
                    {
                        using (_cancel.Token.Register(socket.Dispose))
                        {
                            IPAddress peer = ((IPEndPoint)socket.RemoteEndPoint).Address;
                            if (!peer.Equals(address) ||
                                !CryptographicOperations.FixedTimeEquals(ReadExactly(socket, CookieSize, deadline), cookie))
                            {
                                SendState(socket, AccessDenied);
                                continue;
                            }
                            ConfigureDataSocket(socket, request);
                            sockets.Add(socket);
                            socket = null;
                        }
                    }
                    finally { socket?.Dispose(); }
                }
                SendState(control, TestStart);
                SendState(control, TestRunning);
                RunTransfer(control, request, sockets, address.IsIPv4MappedToIPv6 ? address.MapToIPv4().ToString() : address.ToString(), true);
            }
            finally { foreach (Socket socket in sockets) socket.Dispose(); }
        }

        private void RunTransfer(Socket control, BandwidthInteropSettings request, List<Socket> sockets, string peer, bool server,
            List<IPEndPoint> datagramPeers = null)
        {
            var run = new BandwidthInteropRun(request, peer, sockets, server, datagramPeers);
            _runs.Enqueue(run);
            try
            {
                run.Start();
                long deadline = run.StartUs + (request.Duration > 0 ? request.Duration + 15L : 86400L) * 1000000;
                while (true)
                {
                    _cancel.Token.ThrowIfCancellationRequested();
                    long now = Wire.NowMicroseconds();
                    // A timed client owns the test-end transition in both directions.
                    if (!server && run.LimitReached(now))
                    {
                        SendState(control, TestEnd);
                        break;
                    }
                    if (now >= deadline) throw new TimeoutException("iperf3 test did not finish in time.");
                    if (control.Poll(5000, SelectMode.SelectRead))
                    {
                        if (server)
                        {
                            Expect(control, TestEnd);
                            break;
                        }
                        byte state = ReadExactly(control, 1, HandshakeDeadline())[0];
                        throw new IOException("iperf3 server ended the test early (state " + unchecked((sbyte)state) + ").");
                    }
                    if (run.Failure != null) throw new IOException("iperf3 data stream: " + run.Failure);
                }
            }
            finally { run.Stop(); }

            if (server)
            {
                SendState(control, ExchangeResults);
                using (JsonDocument result = ReceiveJson(control)) run.VerifyResults(result.RootElement);
                SendJson(control, run.GetResults());
                SendState(control, DisplayResults);
                Expect(control, Done);
            }
            else
            {
                Expect(control, ExchangeResults);
                SendJson(control, run.GetResults());
                using (JsonDocument result = ReceiveJson(control)) run.VerifyResults(result.RootElement);
                Expect(control, DisplayResults);
                SendState(control, Done);
            }
            _results.Enqueue(run);
        }

        private int _disposed;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            _cancel.Cancel();
            _listener?.Dispose();
            _iperf2UdpListener?.Dispose();
            _worker.GetAwaiter().GetResult();
            _cancel.Dispose();
        }
    }

    internal static class Iperf2Wire
    {
        internal const int HeaderSize = 60, UdpHeaderSize = 16, ReportSize = 128;
        internal const byte ReturnProofReply = 2;
        internal const int ReturnProofSize = 24;
        private static readonly byte[] ReturnProofMarker = Encoding.ASCII.GetBytes("NT-UDP!");
        private const uint Version1 = 0x80000000, Extend = 0x40000000, UdpTests = 0x20000000,
            PermitKey = 0x10000000, Wide = 0x08000000, Version2 = 0x04000000, PeerDetect = 0x02000000,
            Bounceback = 0x00800000, HasLength = 0x00010000, LengthMask = 0x1fe;
        private const ushort Reverse = 0x0400, FullDuplex = 0x0800, NoUdpFin = 0x0008;

        internal static byte[] MakeReturnProof()
        {
            byte[] proof = new byte[ReturnProofSize];
            proof[0] = 1;
            ReturnProofMarker.CopyTo(proof, 1);
            RandomNumberGenerator.Fill(proof.AsSpan(8));
            return proof;
        }

        internal static bool IsReturnProof(byte[] packet, int length, bool reply)
        {
            return length == ReturnProofSize && packet[0] == (reply ? ReturnProofReply : 1) &&
                packet.AsSpan(1, ReturnProofMarker.Length).SequenceEqual(ReturnProofMarker);
        }

        internal static int GetHeaderSize(uint flags)
        {
            if ((flags & (PermitKey | Bounceback)) != 0)
                throw new IOException("Unsupported iperf2 test header features.");
            if ((flags & HasLength) != 0)
            {
                int size = (int)((flags & LengthMask) >> 1);
                if (size >= 24 && size <= 256) return size;
                throw new IOException("Invalid iperf2 test header length.");
            }
            if ((flags & (Extend | Version2)) != 0) return HeaderSize;
            return (flags & Version1) != 0 ? 24 : 4;
        }

        internal static bool RequestsReverseUdpReport(ReadOnlySpan<byte> packet)
        {
            if (packet.Length < UdpHeaderSize + HeaderSize) return false;
            var header = packet.Slice(UdpHeaderSize);
            const uint flags = Version2 | Extend | UdpTests | HasLength | ((UdpHeaderSize + HeaderSize) << 1);
            return (BinaryPrimitives.ReadUInt32BigEndian(header) & ~Wide) == flags &&
                BinaryPrimitives.ReadUInt16BigEndian(header.Slice(32)) == Reverse;
        }

        internal static bool RequestsTcpAck(uint flags)
        {
            return (flags & PeerDetect) != 0 || (flags & (Version2 | Extend)) == Extend;
        }

        internal static byte[] MakeTcpAck()
        {
            byte[] ack = new byte[28];
            BinaryPrimitives.WriteInt32BigEndian(ack, 2);
            BinaryPrimitives.WriteInt32BigEndian(ack.AsSpan(4), ack.Length);
            BinaryPrimitives.WriteUInt32BigEndian(ack.AsSpan(12), 0x00020001);
            BinaryPrimitives.WriteUInt32BigEndian(ack.AsSpan(16), 0x00090000);
            return ack;
        }

        internal static void WriteHeader(Span<byte> header, BandwidthInteropSettings settings)
        {
            header.Slice(0, HeaderSize).Clear();
            bool turns = settings.Reverse || settings.Bidirectional;
            int length = HeaderSize + (settings.Udp ? UdpHeaderSize : 0);
            uint flags = Extend | HasLength | (uint)(length << 1);
            if (settings.Classic > 0) flags |= Version1 | (settings.Classic == 1 ? 1U : 0);
            if (settings.Udp && settings.WideCounter) flags |= Wide;
            if (turns) flags |= Version2 | (settings.Udp ? UdpTests : 0);
            if (settings.Udp && settings.NoUdpFin) flags |= UdpTests;
            BinaryPrimitives.WriteUInt32BigEndian(header, flags);
            BinaryPrimitives.WriteInt32BigEndian(header.Slice(4), settings.Parallel);
            BinaryPrimitives.WriteInt32BigEndian(header.Slice(8), settings.ReturnPort > 0 ? settings.ReturnPort : settings.Port);
            BinaryPrimitives.WriteInt32BigEndian(header.Slice(12), settings.Length);
            BinaryPrimitives.WriteInt32BigEndian(header.Slice(20),
                settings.Bytes > 0 ? checked((int)settings.Bytes) : -settings.Duration * 100);
            ushort options = settings.Reverse ? Reverse : (settings.Bidirectional ? FullDuplex : (ushort)0);
            if (settings.Udp && settings.NoUdpFin) options |= NoUdpFin;
            BinaryPrimitives.WriteUInt16BigEndian(header.Slice(32), options);
            BinaryPrimitives.WriteUInt32BigEndian(header.Slice(36), 0x00020001);
            BinaryPrimitives.WriteUInt32BigEndian(header.Slice(40), 0x00090000);
            BinaryPrimitives.WriteUInt32BigEndian(header.Slice(48), (uint)settings.Bandwidth);
            BinaryPrimitives.WriteUInt32BigEndian(header.Slice(52), (uint)((settings.Bandwidth >> 32) << 8));
        }

        internal static BandwidthInteropSettings ReadHeader(ReadOnlySpan<byte> header, bool udp)
        {
            if (header.Length < 4) throw new IOException("Missing iperf2 test header.");
            uint flags = BinaryPrimitives.ReadUInt32BigEndian(header);
            int length = GetHeaderSize(flags) - (udp && (flags & HasLength) != 0 ? UdpHeaderSize : 0);
            if (length < 4 || length > header.Length) throw new IOException("Truncated iperf2 test header.");
            var request = new BandwidthInteropSettings { Protocol = "iperf2", Udp = udp, Duration = 86400, Length = udp ? 1470 : 131072 };
            if (header.Length >= 24 && length >= 24)
            {
                request.Parallel = BinaryPrimitives.ReadInt32BigEndian(header.Slice(4));
                if ((flags & Version1) != 0 && (flags & Version2) == 0)
                {
                    request.Classic = (flags & 1) != 0 ? 1 : 2;
                    request.ReturnPort = BinaryPrimitives.ReadInt32BigEndian(header.Slice(8));
                    if (request.ReturnPort < 1 || request.ReturnPort > 65535)
                        throw new IOException("Invalid iperf2 return port.");
                }
                if (request.Parallel < 1 || request.Parallel > 128) throw new IOException("Invalid iperf2 stream count.");
                int size = BinaryPrimitives.ReadInt32BigEndian(header.Slice(12));
                if (size > 0) request.Length = size;
                int amount = BinaryPrimitives.ReadInt32BigEndian(header.Slice(20));
                if (amount < 0)
                {
                    request.Iperf2DurationUs = -(long)amount * 10000L;
                    request.Duration = (int)Math.Min(86400, (-((long)amount) + 99) / 100);
                }
                else if (amount > 0) { request.Bytes = amount; request.Duration = 0; }
            }
            if ((flags & Extend) != 0)
            {
                if (length < HeaderSize) throw new IOException("Incomplete iperf2 extended header.");
                ushort options = BinaryPrimitives.ReadUInt16BigEndian(header.Slice(32));
                if ((options & ~(Reverse | FullDuplex | NoUdpFin | 0x0100)) != 0)
                    throw new IOException("Unsupported iperf2 test options in peer header.");
                request.Reverse = (options & Reverse) != 0;
                request.Bidirectional = (options & FullDuplex) != 0;
                request.NoUdpFin = (options & NoUdpFin) != 0;
                request.Bandwidth = BinaryPrimitives.ReadUInt32BigEndian(header.Slice(48)) |
                    ((long)(BinaryPrimitives.ReadUInt32BigEndian(header.Slice(52)) >> 8) << 32);
            }
            if (udp && request.Parallel != 1)
                throw new IOException("This iperf2 UDP endpoint supports one stream per direction.");
            request.WideCounter = udp && (flags & Wide) != 0;
            request.Iperf2UdpPair = udp && request.Reverse && request.NoUdpFin &&
                (flags & (Version1 | Version2)) == (Version1 | Version2);
            request.Validate();
            return request;
        }

        internal static void WriteSequence(Span<byte> buffer, long sequence)
        {
            long micros = (DateTime.UtcNow.Ticks - 621355968000000000L) / 10;
            BinaryPrimitives.WriteUInt32BigEndian(buffer, unchecked((uint)sequence));
            BinaryPrimitives.WriteUInt32BigEndian(buffer.Slice(4), (uint)(micros / 1000000));
            BinaryPrimitives.WriteUInt32BigEndian(buffer.Slice(8), (uint)(micros % 1000000));
            if (buffer.Length >= UdpHeaderSize)
                BinaryPrimitives.WriteInt32BigEndian(buffer.Slice(12), (int)(sequence >> 32));
        }

        internal static long ReadSequence(ReadOnlySpan<byte> buffer, bool wide)
        {
            return wide ? BinaryPrimitives.ReadUInt32BigEndian(buffer) |
                ((long)BinaryPrimitives.ReadInt32BigEndian(buffer.Slice(12)) << 32) :
                BinaryPrimitives.ReadInt32BigEndian(buffer);
        }

        internal static byte[] MakeReport(BandwidthInteropRun run, bool wide)
        {
            var bytes = new byte[ReportSize];
            Span<byte> header = bytes.AsSpan(UdpHeaderSize);
            double elapsed = Math.Max(0, run.EndUs - run.StartUs) / 1000000.0;
            double jitter = (run.JitterMs ?? 0) / 1000.0;
            BinaryPrimitives.WriteUInt32BigEndian(header, Version1 | (wide ? Wide : 0));
            BinaryPrimitives.WriteInt64BigEndian(header.Slice(4), run.Received);
            BinaryPrimitives.WriteInt32BigEndian(header.Slice(12), (int)elapsed);
            BinaryPrimitives.WriteInt32BigEndian(header.Slice(16), (int)((elapsed % 1) * 1000000));
            BinaryPrimitives.WriteUInt32BigEndian(header.Slice(20), unchecked((uint)run.Missing));
            BinaryPrimitives.WriteUInt32BigEndian(header.Slice(28), unchecked((uint)run.Expected));
            BinaryPrimitives.WriteInt32BigEndian(header.Slice(32), (int)jitter);
            BinaryPrimitives.WriteInt32BigEndian(header.Slice(36), (int)((jitter % 1) * 1000000));
            BinaryPrimitives.WriteUInt32BigEndian(header.Slice(100), (uint)(run.Missing >> 32));
            BinaryPrimitives.WriteUInt32BigEndian(header.Slice(108), (uint)(run.Expected >> 32));
            return bytes;
        }

        internal static bool ReadReport(BandwidthInteropRun run, ReadOnlySpan<byte> report)
        {
            if (report.Length < UdpHeaderSize + 40) return false;
            ReadOnlySpan<byte> header = report.Slice(UdpHeaderSize);
            uint flags = BinaryPrimitives.ReadUInt32BigEndian(header);
            if ((flags & Version1) == 0) return false;
            long bytes = BinaryPrimitives.ReadInt64BigEndian(header.Slice(4));
            long lost = BinaryPrimitives.ReadUInt32BigEndian(header.Slice(20));
            long expected = BinaryPrimitives.ReadUInt32BigEndian(header.Slice(28));
            if ((flags & Wide) != 0 && report.Length >= ReportSize)
            {
                lost |= (long)BinaryPrimitives.ReadUInt32BigEndian(header.Slice(100)) << 32;
                expected |= (long)BinaryPrimitives.ReadUInt32BigEndian(header.Slice(108)) << 32;
            }
            if (bytes < 0 || lost < 0 || expected < 0 || expected > long.MaxValue / 256 || lost > expected)
                throw new IOException("Invalid iperf2 UDP receiver report.");
            uint seconds = BinaryPrimitives.ReadUInt32BigEndian(header.Slice(32));
            uint micros = BinaryPrimitives.ReadUInt32BigEndian(header.Slice(36));
            double? jitter = seconds < 60 && micros < 1000000 ? (double?)(seconds * 1000.0 + micros / 1000.0) : null;
            run.SetRemoteUdpStats(bytes, expected, lost, jitter);
            return true;
        }
    }

    public sealed partial class BandwidthInteropSession
    {
        private readonly Socket _iperf2UdpListener;

        private static (List<Socket>, bool[]) GetLegacyFlows(List<Socket> connections, BandwidthInteropSettings request, bool server)
        {
            var sockets = new List<Socket>();
            var directions = new List<bool>();
            foreach (Socket socket in connections)
            {
                if (request.Bidirectional || request.IsSender(server, 0))
                {
                    sockets.Add(socket);
                    directions.Add(true);
                }
                if (request.Bidirectional || !request.IsSender(server, 0))
                {
                    sockets.Add(socket);
                    directions.Add(false);
                }
            }
            return (sockets, directions.ToArray());
        }

        private BandwidthInteropRun RunLegacyTcp(List<Socket> connections, BandwidthInteropSettings request,
            string peer, bool server, long receivedHeaderBytes = 0, List<Socket> returnConnections = null)
        {
            (List<Socket> sockets, bool[] directions) = GetLegacyFlows(connections, request, server);
            if (returnConnections != null)
            {
                (List<Socket> returns, bool[] reverseDirections) = GetLegacyFlows(returnConnections, request, !server);
                sockets.AddRange(returns);
                var bothDirections = new List<bool>(directions);
                bothDirections.AddRange(reverseDirections);
                directions = bothDirections.ToArray();
            }
            var run = new BandwidthInteropRun(request, peer, sockets, server, directions: directions);
            run.AddReceivedHeader(receivedHeaderBytes);
            _runs.Enqueue(run);
            string stopReason = "canceled";
            try
            {
                run.Start();
                long deadline = run.StartUs + ((server && request.Duration == 0 ? 86400 : request.Duration) + 10L) * 1000000;
                while (!_cancel.IsCancellationRequested)
                {
                    long now = Wire.NowMicroseconds();
                    if ((run.Sends || !server) && run.LimitReached(now))
                    {
                        stopReason = "test limit reached";
                        break;
                    }
                    if (run.AllReceiversStopped)
                    {
                        stopReason = run.Failure == null ? "receivers completed" : "data stream error";
                        break;
                    }
                    if (now >= deadline)
                    {
                        stopReason = "deadline reached";
                        break;
                    }
                    if (!run.Receives && connections.TrueForAll(socket => socket.Poll(0, SelectMode.SelectRead) && socket.Available == 0))
                    {
                        stopReason = "peer closed";
                        break;
                    }
                    if (run.Failure != null)
                    {
                        stopReason = "data stream error";
                        if (run.Sent > 0 || run.Received > 0) break;
                        throw new IOException(request.Protocol + " data stream: " + run.Failure);
                    }
                    _cancel.Token.WaitHandle.WaitOne(5);
                }
            }
            finally { run.Stop(); }
            run.CompleteLegacyTcp(_cancel.IsCancellationRequested ? "canceled" : stopReason);
            _results.Enqueue(run);
            return run;
        }

        private void RunIperf2Client()
        {
            if (_settings.Udp)
            {
                RunIperf2UdpClient();
                return;
            }
            var connections = new List<Socket>();
            var returnSockets = new List<Socket>();
            Socket callback = null;
            try
            {
                Socket first = ConnectControl();
                connections.Add(first);
                var endpoint = ConnectedPeer(first);
                if (_settings.Classic > 0)
                {
                    var local = (IPEndPoint)first.LocalEndPoint;
                    int port = _settings.ReturnPort > 0 ? _settings.ReturnPort : _settings.Port;
                    callback = OpenTcpListener(local.Address, port, false, _settings.Parallel);
                }
                byte[] header = new byte[Iperf2Wire.HeaderSize];
                Iperf2Wire.WriteHeader(header, _settings);
                for (int i = 0; i < _settings.Parallel; i++)
                {
                    Socket socket = i == 0 ? first : Connect(endpoint.Address);
                    if (i != 0) connections.Add(socket);
                    ConfigureDataSocket(socket, _settings);
                    Write(socket, header);
                }
                if (_settings.Classic != 1) RunLegacyTcp(connections, _settings, endpoint.Address.ToString(), false);
                if (callback != null)
                {
                    long deadline = HandshakeDeadline();
                    while (returnSockets.Count < _settings.Parallel)
                    {
                        _cancel.Token.ThrowIfCancellationRequested();
                        if (!callback.Poll(RemainingMs(deadline) * 1000, SelectMode.SelectRead))
                            throw new TimeoutException("Timed out waiting for the iperf2 return connection.");
                        Socket returned = callback.Accept();
                        try
                        {
                            using (_cancel.Token.Register(returned.Dispose))
                            {
                                if (!((IPEndPoint)returned.RemoteEndPoint).Address.Equals(endpoint.Address)) continue;
                                // Classic return connections start directly with test data.
                                ConfigureDataSocket(returned, _settings);
                                returnSockets.Add(returned);
                                returned = null;
                            }
                        }
                        finally { returned?.Dispose(); }
                    }
                    if (_settings.Classic == 1)
                        RunLegacyTcp(connections, _settings, endpoint.Address.ToString(), false, returnConnections: returnSockets);
                    else
                        RunLegacyTcp(returnSockets, _settings, endpoint.Address.ToString(), true);
                }
            }
            finally
            {
                callback?.Dispose();
                foreach (Socket socket in connections) socket.Dispose();
                foreach (Socket socket in returnSockets) socket.Dispose();
            }
        }

        private static BandwidthInteropSettings ReadIperf2TcpHeader(Socket socket, out int measured)
        {
            long deadline = HandshakeDeadline();
            byte[] head = ReadExactly(socket, 4, deadline);
            uint flags = BinaryPrimitives.ReadUInt32BigEndian(head);
            int length = Iperf2Wire.GetHeaderSize(flags);
            measured = 0;
            if (length == 4) return Iperf2Wire.ReadHeader(head, false);
            var header = new byte[length];
            head.CopyTo(header, 0);
            ReadExactly(socket, length - 4, deadline).CopyTo(header, 4);
            var settings = Iperf2Wire.ReadHeader(header, false);
            if (Iperf2Wire.RequestsTcpAck(flags)) Write(socket, Iperf2Wire.MakeTcpAck());
            if (!settings.Reverse) measured = length;
            return settings;
        }

        private void RunIperf2TcpServer(Socket first)
        {
            IPAddress address = ((IPEndPoint)first.RemoteEndPoint).Address;
            BandwidthInteropSettings request = ReadIperf2TcpHeader(first, out int measured);
            var connections = new List<Socket> { first };
            long received = measured;
            long deadline = HandshakeDeadline();
            try
            {
                ConfigureDataSocket(first, request);
                while (connections.Count < request.Parallel)
                {
                    _cancel.Token.ThrowIfCancellationRequested();
                    if (!_listener.Poll(RemainingMs(deadline) * 1000, SelectMode.SelectRead))
                        throw new TimeoutException("Timed out waiting for iperf2 parallel streams.");
                    Socket socket = _listener.Accept();
                    try
                    {
                        using (_cancel.Token.Register(socket.Dispose))
                        {
                            if (!((IPEndPoint)socket.RemoteEndPoint).Address.Equals(address)) continue;
                            var candidate = ReadIperf2TcpHeader(socket, out measured);
                            if (candidate.Parallel != request.Parallel || candidate.Reverse != request.Reverse ||
                                candidate.Bidirectional != request.Bidirectional || candidate.Duration != request.Duration ||
                                candidate.Classic != request.Classic || candidate.ReturnPort != request.ReturnPort) continue;
                            ConfigureDataSocket(socket, request);
                            received += measured;
                            connections.Add(socket);
                            socket = null;
                        }
                    }
                    finally { socket?.Dispose(); }
                }
                string peer = NormalizeAddress(address).ToString();
                if (request.Classic != 1) RunLegacyTcp(connections, request, peer, true, received);
                if (request.Classic > 0)
                {
                    var callback = new BandwidthInteropSettings {
                        Protocol = "iperf2", Port = request.ReturnPort, Parallel = request.Parallel,
                        Duration = request.Duration, Bytes = request.Bytes, Length = request.Length, Bandwidth = request.Bandwidth
                    };
                    var sends = new List<Socket>();
                    try
                    {
                        for (int i = 0; i < callback.Parallel; i++)
                        {
                            Socket socket = Connect(address, callback.Port);
                            sends.Add(socket);
                            ConfigureDataSocket(socket, callback);
                        }
                        if (request.Classic == 1) RunLegacyTcp(connections, request, peer, true, received, sends);
                        else RunLegacyTcp(sends, callback, peer, false);
                    }
                    finally { foreach (Socket socket in sends) socket.Dispose(); }
                }
            }
            finally
            {
                for (int i = 1; i < connections.Count; i++) connections[i].Dispose();
            }
        }

        private void RunIperf2UdpClient()
        {
            using (Socket resolver = ConnectDatagramPeer(_settings.Port))
            using (_cancel.Token.Register(resolver.Dispose))
            {
                var peer = (IPEndPoint)resolver.RemoteEndPoint;
                byte[] first = null;
                if (IsMulticastAddress(peer.Address))
                {
                    if (_settings.Reverse || _settings.Bidirectional)
                        throw new IOException("iperf2 multicast supports forward UDP traffic.");
                    _settings.NoUdpFin = true;
                }
                if (_settings.Reverse || _settings.Bidirectional)
                {
                    first = new byte[_settings.Length];
                    Iperf2Wire.WriteHeader(first.AsSpan(Iperf2Wire.UdpHeaderSize), _settings);
                    Iperf2Wire.WriteSequence(first, 1);
                    resolver.Send(first);
                }
                RunIperf2Datagrams(resolver, null, peer, _settings, false, null, 0, first != null);
            }
        }

        private Socket ConnectDatagramPeer(int port)
        {
            IPAddress ip = StrictNetworkInput.Parse(_settings.Host, "-InteropArgs -c", allowHostname: true);
            IPAddress[] addresses = ip != null ? new[] { ip } : Dns.GetHostAddresses(_settings.Host.Trim());
            foreach (IPAddress address in addresses)
            {
                if (!MatchesFamily(address)) continue;
                var socket = new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
                try
                {
                    if (_settings.BindAddress != null) socket.Bind(new IPEndPoint(_settings.BindAddress, 0));
                    if (IsMulticastAddress(address))
                    {
                        SocketOptionLevel level = address.AddressFamily == AddressFamily.InterNetwork ? SocketOptionLevel.IP : SocketOptionLevel.IPv6;
                        socket.SetSocketOption(level, SocketOptionName.MulticastTimeToLive, _settings.MulticastTtl);
                    }
                    socket.Connect(new IPEndPoint(address, port));
                    ConfigureDataSocket(socket, _settings);
                    return socket;
                }
                catch { socket.Dispose(); throw; }
            }
            throw new IOException("No address of the requested family was found.");
        }

        private sealed class PendingIperf2Peer
        {
            internal byte[] Proof, First;
            internal long Expires, NextSend;
            internal int Sends;
        }

        private void SendIperf2Proof(IPEndPoint endpoint, PendingIperf2Peer pending, long now)
        {
            if (pending.Sends >= 3 || now >= pending.Expires || now < pending.NextSend) return;
            pending.Sends++;
            pending.NextSend = now + 750000;
            // Three small challenges together are smaller than a valid reverse setup datagram.
            try { _iperf2UdpListener.SendTo(pending.Proof, endpoint); }
            catch (SocketException) { }
        }

        private void ServeIperf2Udp()
        {
            const int maxPending = 32;
            const long proofLifetimeUs = 3000000;
            const long maxSendRate = 1000000000;
            byte[] buffer = new byte[65536];
            EndPoint peer = AnyEndpoint(_iperf2UdpListener.AddressFamily);
            var pending = new Dictionary<IPEndPoint, PendingIperf2Peer>(maxPending);
            while (!_cancel.IsCancellationRequested)
            {
                long now = Wire.NowMicroseconds();
                foreach (var item in pending) SendIperf2Proof(item.Key, item.Value, now);
                if (_runs.Count >= 16 || _results.Count >= 16 || !_iperf2UdpListener.Poll(100000, SelectMode.SelectRead)) continue;
                try
                {
                    int read = _iperf2UdpListener.ReceiveFrom(buffer, ref peer);
                    var endpoint = (IPEndPoint)peer;
                    now = Wire.NowMicroseconds();
                    byte[] first = buffer;
                    bool verified = Iperf2Wire.IsReturnProof(buffer, read, true);
                    if (verified)
                    {
                        if (!pending.TryGetValue(endpoint, out var confirmation) || now >= confirmation.Expires ||
                            !CryptographicOperations.FixedTimeEquals(buffer.AsSpan(8, 16), confirmation.Proof.AsSpan(8))) continue;
                        pending.Remove(endpoint);
                        first = confirmation.First;
                        read = first.Length;
                    }
                    if (read < Iperf2Wire.UdpHeaderSize + 4) continue;
                    var request = Iperf2Wire.ReadHeader(first.AsSpan(Iperf2Wire.UdpHeaderSize, read - Iperf2Wire.UdpHeaderSize), true);
                    if (Iperf2Wire.ReadSequence(first, request.WideCounter) <= 0) continue;
                    request.Length = read;
                    if (_settings.BindAddress != null && IsMulticastAddress(_settings.BindAddress))
                    {
                        if (request.Reverse || request.Bidirectional)
                            throw new IOException("iperf2 multicast supports forward UDP traffic.");
                        request.NoUdpFin = true;
                    }
                    // Stock iperf2 has no return proof. Accept its sending requests only
                    // on a listener explicitly bound to loopback, where the local account is trusted.
                    bool local = _settings.BindAddress != null && IPAddress.IsLoopback(NormalizeAddress(_settings.BindAddress)) &&
                        IPAddress.IsLoopback(NormalizeAddress(endpoint.Address));
                    if (request.Reverse || request.Bidirectional)
                    {
                        if (!local && !verified)
                        {
                            if (pending.TryGetValue(endpoint, out var existing) && now < existing.Expires) continue;
                            if (pending.Count >= maxPending)
                            {
                                var expired = new List<IPEndPoint>();
                                foreach (var item in pending)
                                    if (item.Value.Expires <= now) expired.Add(item.Key);
                                foreach (var address in expired) pending.Remove(address);
                            }
                            if (pending.Count >= maxPending) continue;
                            var candidate = new PendingIperf2Peer { Proof = Iperf2Wire.MakeReturnProof(),
                                First = first.AsSpan(0, read).ToArray(), Expires = now + proofLifetimeUs };
                            pending[endpoint] = candidate;
                            SendIperf2Proof(endpoint, candidate, now);
                            continue;
                        }
                        if (!local && (request.Bandwidth == 0 || request.Bandwidth > maxSendRate)) request.Bandwidth = maxSendRate;
                    }
                    IPEndPoint forward = null;
                    if (request.Iperf2UdpPair)
                    {
                        forward = FindIperf2UdpForward(endpoint, request, buffer, out read);
                        first = buffer;
                        if (forward != null)
                        {
                            request.Reverse = false;
                            request.Bidirectional = true;
                        }
                    }
                    RunIperf2Datagrams(_iperf2UdpListener, endpoint, endpoint, request, true, first, read, forwardPeer: forward);
                    Volatile.Write(ref _error, null);
                    if (_settings.OneOff) break;
                }
                catch (Exception e) when (e is IOException || e is ArgumentException || e is TimeoutException || e is SocketException)
                {
                    if (!_cancel.IsCancellationRequested) Volatile.Write(ref _error, e.Message);
                }
            }
        }

        private IPEndPoint FindIperf2UdpForward(IPEndPoint reverse, BandwidthInteropSettings request, byte[] buffer, out int length)
        {
            // iperf2 2.2.2 opens the reverse flow first and then sends from a separate socket.
            long deadline = Wire.NowMicroseconds() + 250000;
            EndPoint from = AnyEndpoint(_iperf2UdpListener.AddressFamily);
            while (!_cancel.IsCancellationRequested && Wire.NowMicroseconds() < deadline)
            {
                if (!_iperf2UdpListener.Poll(10000, SelectMode.SelectRead)) continue;
                int read = _iperf2UdpListener.ReceiveFrom(buffer, ref from);
                var endpoint = (IPEndPoint)from;
                if (read < Iperf2Wire.UdpHeaderSize + 4 || endpoint.Port == reverse.Port ||
                    !endpoint.Address.Equals(reverse.Address)) continue;
                try
                {
                    var forward = Iperf2Wire.ReadHeader(buffer.AsSpan(Iperf2Wire.UdpHeaderSize, read - Iperf2Wire.UdpHeaderSize), true);
                    if (!forward.NoUdpFin || forward.Reverse || forward.Bidirectional || forward.Classic > 0 ||
                        forward.Duration != request.Duration || forward.Bytes != request.Bytes ||
                        forward.WideCounter != request.WideCounter || Iperf2Wire.ReadSequence(buffer, forward.WideCounter) <= 0) continue;
                    length = read;
                    return endpoint;
                }
                catch (IOException) { }
                catch (ArgumentException) { }
            }
            length = 0;
            return null;
        }

        private void RunIperf2Datagrams(Socket socket, IPEndPoint unconnectedPeer, IPEndPoint peer,
            BandwidthInteropSettings request, bool server, byte[] first, int firstLength, bool sentSetup = false,
            IPEndPoint forwardPeer = null)
        {
            (List<Socket> sockets, bool[] directions) = GetLegacyFlows(new List<Socket> { socket }, request, server);
            List<IPEndPoint> peers = null;
            if (unconnectedPeer != null)
            {
                peers = new List<IPEndPoint>();
                foreach (bool send in directions) peers.Add(send ? unconnectedPeer : forwardPeer ?? unconnectedPeer);
            }
            var run = new BandwidthInteropRun(request, NormalizeAddress(peer.Address).ToString(), sockets, server, peers, directions);
            if (firstLength > 0 && run.Receives) run.RecordFirstDatagram(first, firstLength);
            if (sentSetup) run.SeedDatagramSender(1);
            _runs.Enqueue(run);
            try
            {
                run.Start();
                long duration = request.Duration > 0 ? request.Duration + 5L : 86400L;
                long deadline = run.StartUs + (server ? Math.Min(300L, duration) : duration) * 1000000;
                while (!_cancel.IsCancellationRequested)
                {
                    long now = Wire.NowMicroseconds();
                    if ((run.Sends && run.LimitReached(now)) || (!run.Sends && run.DatagramFinished) || now >= deadline) break;
                    if (server && run.Receives && !run.DatagramFinished && now - run.LastDatagramUs >= 5000000) break;
                    if (run.Failure != null) throw new IOException("iperf2 UDP data stream: " + run.Failure);
                    _cancel.Token.WaitHandle.WaitOne(5);
                }
            }
            finally { run.Stop(); }

            if (!_cancel.IsCancellationRequested)
            {
                try
                {
                    // Stock iperf2 reverse senders do not wait for a report. Network Tools
                    // puts the reverse test header in its FIN when it expects a report.
                    if (!request.NoUdpFin && run.Receives && run.DatagramFinished &&
                        (!request.Reverse || run.Iperf2ReverseReportRequested))
                        SendIperf2Report(socket, unconnectedPeer, request, run);
                    if (run.Sends) FinishIperf2Sender(socket, unconnectedPeer, request, run);
                }
                catch (SocketException e) when ((run.Sent > 0 || run.Received > 0) &&
                    (e.SocketErrorCode == SocketError.ConnectionRefused || e.SocketErrorCode == SocketError.ConnectionReset))
                {
                    // The peer can close its UDP socket after exchanging the last report.
                }
            }
            _results.Enqueue(run);
        }

        private static void SendIperf2Report(Socket socket, IPEndPoint peer, BandwidthInteropSettings request, BandwidthInteropRun run)
        {
            byte[] report = Iperf2Wire.MakeReport(run, request.WideCounter);
            if (peer == null) socket.Send(report);
            else socket.SendTo(report, peer);
        }

        private void FinishIperf2Sender(Socket socket, IPEndPoint unconnectedPeer, BandwidthInteropSettings request, BandwidthInteropRun run)
        {
            var fin = new byte[request.Length];
            Iperf2Wire.WriteHeader(fin.AsSpan(Iperf2Wire.UdpHeaderSize), request);
            var report = new byte[65536];
            bool receivedReport = false;
            for (int attempt = 1; attempt <= 4 && !_cancel.IsCancellationRequested; attempt++)
            {
                Iperf2Wire.WriteSequence(fin, -(run.FirstSequence + attempt));
                if (unconnectedPeer == null) socket.Send(fin);
                else socket.SendTo(fin, unconnectedPeer);
                if (request.NoUdpFin) break;
                long deadline = Wire.NowMicroseconds() + 200000;
                while (!_cancel.IsCancellationRequested && Wire.NowMicroseconds() < deadline)
                {
                    if (!socket.Poll(10000, SelectMode.SelectRead)) continue;
                    EndPoint from = AnyEndpoint(socket.AddressFamily);
                    int length = unconnectedPeer == null ? socket.Receive(report) : socket.ReceiveFrom(report, ref from);
                    if (unconnectedPeer != null && !unconnectedPeer.Equals(from)) continue;
                    if (Iperf2Wire.ReadReport(run, report.AsSpan(0, length)))
                    {
                        if (!run.Receives) return;
                        // The peer may still be waiting for its report and retransmit the FIN.
                        if (!receivedReport) deadline = Wire.NowMicroseconds() + 250000;
                        receivedReport = true;
                    }
                    else if (run.Receives && length >= Iperf2Wire.UdpHeaderSize &&
                        Iperf2Wire.ReadSequence(report, request.WideCounter) < 0)
                    {
                        SendIperf2Report(socket, unconnectedPeer, request, run);
                    }
                }
                if (receivedReport) return;
            }
        }
    }

    public sealed partial class BandwidthInteropSession
    {
        private const int BtestPortOffset = 256;
        private const byte BtestHello = 1, BtestMd5 = 2, BtestEcSrp5 = 3, BtestStatus = 7;

        private static byte ReadBtestMarker(Socket socket, out ushort token)
        {
            byte[] marker = ReadExactly(socket, 4, HandshakeDeadline());
            token = BinaryPrimitives.ReadUInt16BigEndian(marker.AsSpan(1));
            if (marker[3] != 0 || (marker[0] != BtestHello && token != 0))
                throw new IOException("Unsupported MikroTik btest handshake marker.");
            return marker[0];
        }

        private static void WriteBtestMarker(Socket socket, byte marker, ushort token = 0)
        {
            Write(socket, new byte[] { marker, (byte)(token >> 8), (byte)token, 0 });
        }

        private static byte[] MakeBtestCommand(BandwidthInteropSettings settings)
        {
            var command = new byte[16];
            command[0] = settings.Udp ? (byte)0 : (byte)1;
            command[1] = settings.Bidirectional ? (byte)3 : (settings.Reverse ? (byte)2 : (byte)1);
            command[2] = settings.RandomData ? (byte)0 : (byte)1;
            command[3] = settings.Parallel > 1 ? (byte)settings.Parallel : (byte)0;
            BinaryPrimitives.WriteUInt16LittleEndian(command.AsSpan(4), (ushort)settings.Length);
            BinaryPrimitives.WriteUInt32LittleEndian(command.AsSpan(8), (uint)settings.RemoteBandwidth);
            BinaryPrimitives.WriteUInt32LittleEndian(command.AsSpan(12), (uint)settings.Bandwidth);
            return command;
        }

        private static BandwidthInteropSettings ReadBtestCommand(Socket control)
        {
            byte[] message = ReadExactly(control, 16, HandshakeDeadline());
            if (message[0] > 1 || message[1] < 1 || message[1] > 3 || message[2] > 1 || message[3] > 128)
                throw new IOException("Unsupported MikroTik btest mode or connection count.");
            var request = new BandwidthInteropSettings {
                Protocol = "btest", Udp = message[0] == 0, Reverse = message[1] == 2,
                Bidirectional = message[1] == 3, RandomData = message[2] == 0, Duration = 86400,
                Parallel = Math.Max(1, (int)message[3]),
                Length = BinaryPrimitives.ReadUInt16LittleEndian(message.AsSpan(4)),
                Bandwidth = BinaryPrimitives.ReadUInt32LittleEndian(message.AsSpan(8)),
                RemoteBandwidth = BinaryPrimitives.ReadUInt32LittleEndian(message.AsSpan(12))
            };
            if (request.Length == 0) request.Length = request.Udp ? 1500 : 32768;
            request.Validate();
            return request;
        }

        private void RunBtestClient()
        {
            using (Socket control = ConnectControl())
            using (_cancel.Token.Register(control.Dispose))
            {
                control.NoDelay = true;
                if (ReadBtestMarker(control, out ushort greetingToken) != BtestHello || greetingToken != 0)
                    throw new IOException("Expected MikroTik btest greeting.");
                Write(control, MakeBtestCommand(_settings));
                byte auth = ReadBtestMarker(control, out ushort token);
                if (auth != BtestHello)
                {
                    try
                    {
                        BtestAuthenticateClient(control, auth);
                        if (ReadBtestMarker(control, out token) != BtestHello)
                            throw new IOException("The server did not accept the credentials.");
                    }
                    catch (Exception e) when (e is IOException || e is SocketException || e is TimeoutException)
                    {
                        throw new IOException("MikroTik btest authentication failed: " + e.Message, e);
                    }
                }

                var peer = ConnectedPeer(control);
                if (!_settings.Udp)
                {
                    RunBtestTcpClient(control, peer, token);
                    return;
                }

                int serverPort = BinaryPrimitives.ReadUInt16BigEndian(ReadExactly(control, 2, HandshakeDeadline()));
                int count = _settings.Reverse ? 1 : _settings.Parallel;
                if (serverPort == 0 || serverPort > 65536 - BtestPortOffset - count)
                    throw new IOException("Invalid MikroTik btest UDP port.");

                var local = (IPEndPoint)control.LocalEndPoint;
                var sockets = new List<Socket>();
                var directions = new List<bool>();
                try
                {
                    for (int i = 0; i < count; i++)
                    {
                        Socket udp = OpenBtestUdp(local.Address, serverPort + BtestPortOffset + i);
                        if (!_settings.Reverse) { sockets.Add(udp); directions.Add(true); }
                        if (i == 0 && (_settings.Reverse || _settings.Bidirectional)) { sockets.Add(udp); directions.Add(false); }
                        udp.Connect(new IPEndPoint(peer.Address, serverPort));
                        if (_settings.Nat) udp.Send(Array.Empty<byte>());
                    }
                    RunBtestUdp(control, _settings, peer.Address.ToString(), false, sockets, directions.ToArray());
                }
                finally { foreach (Socket socket in sockets) socket.Dispose(); }
            }
        }

        private void RunBtestServer(Socket control)
        {
            control.NoDelay = true;
            WriteBtestMarker(control, BtestHello);
            BandwidthInteropSettings request = ReadBtestCommand(control);
            if (_settings.User != null) BtestAuthenticateServer(control);
            ushort token = 0;
            if (!request.Udp && request.Parallel > 1)
            {
                var tokenBytes = new byte[2];
                RandomNumberGenerator.Fill(tokenBytes);
                token = (ushort)(BinaryPrimitives.ReadUInt16BigEndian(tokenBytes) | 0x0101);
            }
            WriteBtestMarker(control, BtestHello, token);

            var peer = (IPEndPoint)control.RemoteEndPoint;
            if (!request.Udp)
            {
                RunBtestTcpServer(control, peer, request, token);
                return;
            }

            var local = (IPEndPoint)control.LocalEndPoint;
            IPAddress bind = NormalizeAddress(local.Address);
            IPAddress remote = NormalizeAddress(peer.Address);
            using (Socket udp = OpenBtestServerUdp(bind, request.Parallel, _settings.BindProtected))
            using (_cancel.Token.Register(udp.Dispose))
            {
                int port = ((IPEndPoint)udp.LocalEndPoint).Port;
                var sockets = new List<Socket>();
                var directions = new List<bool>();
                var peers = new List<IPEndPoint>();
                int clientPort = port + BtestPortOffset;
                if (request.Reverse || request.Bidirectional)
                {
                    sockets.Add(udp); directions.Add(true); peers.Add(new IPEndPoint(remote, clientPort));
                }
                if (!request.Reverse)
                {
                    for (int i = 0; i < request.Parallel; i++)
                    {
                        sockets.Add(udp); directions.Add(false); peers.Add(new IPEndPoint(remote, clientPort + i));
                    }
                }
                if (request.Parallel == 1)
                {
                    udp.Connect(peers[0]);
                    peers = null;
                }
                var reply = new byte[2];
                BinaryPrimitives.WriteUInt16BigEndian(reply, (ushort)port);
                Write(control, reply);
                RunBtestUdp(control, request, remote.ToString(), true, sockets, directions.ToArray(), peers);
            }
        }

        private void RunBtestTcpClient(Socket control, IPEndPoint peer, ushort token)
        {
            if (_settings.Parallel > 1 && token == 0) throw new IOException("The MikroTik btest server did not negotiate multiple TCP streams.");
            var connections = new List<Socket> { control };
            try
            {
                for (int i = 1; i < _settings.Parallel; i++)
                {
                    Socket socket = Connect(peer.Address);
                    connections.Add(socket);
                    using (_cancel.Token.Register(socket.Dispose))
                    {
                        if (ReadBtestMarker(socket, out ushort hello) != BtestHello || hello != 0)
                            throw new IOException("Expected a secondary MikroTik btest greeting.");
                        var join = new byte[16];
                        BinaryPrimitives.WriteUInt16BigEndian(join, token);
                        join[2] = 2;
                        Write(socket, join);
                        if (ReadBtestMarker(socket, out ushort echoed) != BtestHello || echoed != token)
                            throw new IOException("MikroTik btest rejected a secondary TCP stream.");
                    }
                }
                RunLegacyTcp(connections, _settings, peer.Address.ToString(), false);
            }
            finally { for (int i = 1; i < connections.Count; i++) connections[i].Dispose(); }
        }

        private void RunBtestTcpServer(Socket control, IPEndPoint peer, BandwidthInteropSettings request, ushort token)
        {
            var connections = new List<Socket> { control };
            long deadline = HandshakeDeadline();
            try
            {
                while (connections.Count < request.Parallel)
                {
                    _cancel.Token.ThrowIfCancellationRequested();
                    if (!_listener.Poll(RemainingMs(deadline) * 1000, SelectMode.SelectRead))
                        throw new TimeoutException("Timed out waiting for MikroTik btest TCP streams.");
                    Socket socket = _listener.Accept();
                    try
                    {
                        using (_cancel.Token.Register(socket.Dispose))
                        {
                            if (!((IPEndPoint)socket.RemoteEndPoint).Address.Equals(peer.Address)) continue;
                            WriteBtestMarker(socket, BtestHello);
                            byte[] join = ReadExactly(socket, 16, deadline);
                            if (join[2] != 2 || BinaryPrimitives.ReadUInt16BigEndian(join) != token) continue;
                            WriteBtestMarker(socket, BtestHello, token);
                            connections.Add(socket);
                            socket = null;
                        }
                    }
                    finally { socket?.Dispose(); }
                }
                RunLegacyTcp(connections, request, NormalizeAddress(peer.Address).ToString(), true);
            }
            finally { for (int i = 1; i < connections.Count; i++) connections[i].Dispose(); }
        }

        private static Socket OpenBtestServerUdp(IPAddress address, int connections, Func<IPEndPoint, bool, int, int, Socket> bindProtected)
        {
            // The client derives its own ports from the server port.
            int lastPort = 65536 - BtestPortOffset - connections;
            return OpenBtestServerUdp(address, lastPort, BtestServerPorts(lastPort), bindProtected);
        }

        private static IEnumerable<int> BtestServerPorts(int lastPort)
        {
            yield return 0;
            // Windows assigns ports in order, so asking again near the top of the range gives another port that's too high.
            for (int i = 0; i < 64; i++) yield return RandomNumberGenerator.GetInt32(49152, lastPort + 1);
        }

        private static Socket OpenBtestServerUdp(IPAddress address, int lastPort, IEnumerable<int> ports,
            Func<IPEndPoint, bool, int, int, Socket> bindProtected = null)
        {
            foreach (int port in ports)
            {
                Socket socket;
                try { socket = OpenBtestUdp(address, port, bindProtected); }
                catch (SocketException e) when (e.SocketErrorCode == SocketError.AddressAlreadyInUse ||
                    e.SocketErrorCode == SocketError.AccessDenied) { continue; }
                if (((IPEndPoint)socket.LocalEndPoint).Port <= lastPort) return socket;
                socket.Dispose();
            }
            throw new IOException("Cannot allocate a valid MikroTik btest UDP port.");
        }

        private static Socket OpenBtestUdp(IPAddress address, int port, Func<IPEndPoint, bool, int, int, Socket> bindProtected = null)
        {
            var endpoint = new IPEndPoint(address, port);
            var preBound = bindProtected?.Invoke(endpoint, false, 0, 0);
            var socket = preBound ?? new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            try
            {
                if (preBound == null) socket.Bind(endpoint);
                Wire.DisableUdpConnectionReset(socket);
                socket.SendTimeout = 500;
                socket.ReceiveBufferSize = 1024 * 1024;
                return socket;
            }
            catch { socket.Dispose(); throw; }
        }

        private void RunBtestUdp(Socket control, BandwidthInteropSettings request, string peer, bool server,
            List<Socket> sockets, bool[] directions, List<IPEndPoint> datagramPeers = null)
        {
            var run = new BandwidthInteropRun(request, peer, sockets, server, datagramPeers, directions);
            _runs.Enqueue(run);
            try
            {
                run.Start();
                long nextStatus = Wire.NowMicroseconds() + 1000000;
                long lastBytes = 0;
                uint sequence = 0;
                while (!_cancel.IsCancellationRequested)
                {
                    long now = Wire.NowMicroseconds();
                    if (run.LimitReached(now)) break;
                    if (control.Poll(10000, SelectMode.SelectRead))
                    {
                        if (control.Available == 0) break;
                        if (control.Available < 12)
                        {
                            _cancel.Token.WaitHandle.WaitOne(5);
                            continue;
                        }
                        byte[] feedback = ReadExactly(control, 12, HandshakeDeadline());
                        if (feedback[0] != BtestStatus) throw new IOException("Invalid MikroTik btest status message.");
                        if (request.Bandwidth == 0 && run.Sends)
                        {
                            uint amount = BinaryPrimitives.ReadUInt32LittleEndian(feedback.AsSpan(8));
                            if (amount > 0) run.SetPacing(Math.Min(uint.MaxValue, amount * 12L));
                        }
                    }
                    if (run.Failure != null) throw new IOException("MikroTik btest UDP data stream: " + run.Failure);
                    if (now < nextStatus) continue;
                    byte[] status = new byte[12];
                    long received = run.Received;
                    status[0] = BtestStatus;
                    status[1] = 0x80;
                    BinaryPrimitives.WriteUInt32LittleEndian(status.AsSpan(4), ++sequence);
                    BinaryPrimitives.WriteUInt32LittleEndian(status.AsSpan(8), (uint)Math.Min(uint.MaxValue, received - lastBytes));
                    Write(control, status);
                    lastBytes = received;
                    nextStatus = now + 1000000;
                }
            }
            catch (SocketException e) when ((run.Sent > 0 || run.Received > 0) &&
                (e.SocketErrorCode == SocketError.ConnectionReset || e.SocketErrorCode == SocketError.ConnectionAborted ||
                    e.SocketErrorCode == SocketError.Shutdown))
            {
                // A timed client can close while the server sends the final status update.
            }
            finally { run.Stop(); }
            _results.Enqueue(run);
        }

        private void BtestAuthenticateClient(Socket control, byte mode)
        {
            if (_settings.User == null || _settings.Password == null)
                throw new IOException("MikroTik btest requires -InteropCredential.");
            byte[] secret = GetBtestPassword();
            try
            {
                if (mode == BtestMd5)
                {
                    byte[] challenge = ReadExactly(control, 16, HandshakeDeadline());
                    byte[] reply = BtestMd5Reply(_settings.User, secret, challenge);
                    try { Write(control, reply); }
                    finally { CryptographicOperations.ZeroMemory(reply); }
                }
                else if (mode == BtestEcSrp5)
                    BtestExchangeSrp(control, secret, false);
                else throw new IOException("Unsupported MikroTik btest authentication mode.");
            }
            finally { CryptographicOperations.ZeroMemory(secret); }
        }

        private void BtestAuthenticateServer(Socket control)
        {
            byte[] secret = GetBtestPassword();
            try
            {
                if (_settings.LegacyAuth)
                {
                    var challenge = new byte[16];
                    RandomNumberGenerator.Fill(challenge);
                    WriteBtestMarker(control, BtestMd5);
                    Write(control, challenge);
                    byte[] received = ReadExactly(control, 48, HandshakeDeadline());
                    byte[] expected = BtestMd5Reply(_settings.User, secret, challenge);
                    bool match;
                    try { match = CryptographicOperations.FixedTimeEquals(received, expected); }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(received);
                        CryptographicOperations.ZeroMemory(expected);
                    }
                    if (!match) throw new IOException("MikroTik btest credentials do not match.");
                }
                else
                {
                    WriteBtestMarker(control, BtestEcSrp5);
                    BtestExchangeSrp(control, secret, true);
                }
            }
            finally { CryptographicOperations.ZeroMemory(secret); }
        }

        private byte[] GetBtestPassword()
        {
            var chars = new char[_settings.Password.Length];
            IntPtr pointer = Marshal.SecureStringToGlobalAllocUnicode(_settings.Password);
            try
            {
                for (int i = 0; i < chars.Length; i++) chars[i] = (char)Marshal.ReadInt16(pointer, i * 2);
                return Encoding.UTF8.GetBytes(chars);
            }
            finally
            {
                Array.Clear(chars, 0, chars.Length);
                Marshal.ZeroFreeGlobalAllocUnicode(pointer);
            }
        }

        private static byte[] BtestMd5Reply(string user, byte[] secret, byte[] challenge)
        {
            var bytes = new byte[secret.Length + 16];
            var reply = new byte[48];
            byte[] hashed = null;
            try
            {
                secret.CopyTo(bytes, 0);
                challenge.CopyTo(bytes, secret.Length);
                using (MD5 md5 = MD5.Create())
                {
                    hashed = md5.ComputeHash(bytes);
                    hashed.CopyTo(bytes, secret.Length);
                    byte[] result = md5.ComputeHash(bytes);
                    try { result.CopyTo(reply, 0); }
                    finally { CryptographicOperations.ZeroMemory(result); }
                }
                byte[] name = Encoding.UTF8.GetBytes(user);
                if (name.Length > 32) throw new IOException("MikroTik legacy btest usernames must fit in 32 bytes.");
                name.CopyTo(reply, 16);
                return reply;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
                if (hashed != null) CryptographicOperations.ZeroMemory(hashed);
            }
        }
    }

    internal static class BtestSrp
    {
        private static readonly BigInteger Prime = (BigInteger.One << 255) - 19;
        private static readonly BigInteger Order = (BigInteger.One << 252) +
            BigInteger.Parse("27742317777372353535851937790883648493", CultureInfo.InvariantCulture);
        private static readonly BigInteger Shift = Mod(486662 * Invert(3));
        private static readonly BigInteger CurveA = Mod(1 - 486662 * Shift);
        private static readonly BigInteger RootOfMinusOne = BigInteger.ModPow(2, (Prime - 1) / 4, Prime);
        private static readonly Point Generator = Lift(9, false);

        internal readonly struct Point
        {
            internal BigInteger X { get; }
            internal BigInteger Y { get; }
            internal bool IsFinite { get; }

            internal Point(BigInteger x, BigInteger y)
            {
                X = x;
                Y = y;
                IsFinite = true;
            }
        }

        private static BigInteger Mod(BigInteger value)
        {
            BigInteger reduced = value % Prime;
            return reduced.Sign < 0 ? reduced + Prime : reduced;
        }

        private static BigInteger Invert(BigInteger value)
        {
            return BigInteger.ModPow(Mod(value), Prime - 2, Prime);
        }

        private static Point Lift(BigInteger u, bool odd)
        {
            u = Mod(u);
            BigInteger square = Mod(u * (u * (u + 486662) + 1));
            BigInteger y = BigInteger.ModPow(square, (Prime + 3) / 8, Prime);
            if (Mod(y * y) != square) y = Mod(y * RootOfMinusOne);
            if (Mod(y * y) != square || (y.IsZero && odd)) return default;
            if (y.IsEven == odd) y = Prime - y;
            return new Point(Mod(u + Shift), y);
        }

        internal static Point Add(Point p, Point q)
        {
            if (!p.IsFinite) return q;
            if (!q.IsFinite) return p;
            if (p.X == q.X && (p.Y != q.Y || p.Y.IsZero)) return default;
            BigInteger slope = p.X == q.X ? Mod((3 * p.X * p.X + CurveA) * Invert(2 * p.Y)) :
                Mod((q.Y - p.Y) * Invert(q.X - p.X));
            BigInteger x = Mod(slope * slope - p.X - q.X);
            return new Point(x, Mod(slope * (p.X - x) - p.Y));
        }

        internal static Point Multiply(Point point, BigInteger scalar)
        {
            Point result = default;
            for (; scalar > 0; scalar >>= 1)
            {
                if (!scalar.IsEven) result = Add(result, point);
                point = Add(point, point);
            }
            return result;
        }

        internal static Point PublicKey(BigInteger scalar) => Multiply(Generator, scalar);

        internal static BigInteger Integer(ReadOnlySpan<byte> bytes) => new BigInteger(bytes, isUnsigned: true, isBigEndian: true);

        private static byte[] FixedWidth(BigInteger integer)
        {
            byte[] raw = integer.ToByteArray(isUnsigned: true, isBigEndian: true);
            var result = new byte[32];
            raw.AsSpan(Math.Max(0, raw.Length - result.Length)).CopyTo(result.AsSpan(Math.Max(0, result.Length - raw.Length)));
            CryptographicOperations.ZeroMemory(raw);
            return result;
        }

        internal static byte[] Encode(Point point)
        {
            if (!point.IsFinite) throw new IOException("Invalid MikroTik EC-SRP5 point.");
            return FixedWidth(Mod(point.X - Shift));
        }

        internal static Point Decode(ReadOnlySpan<byte> bytes, byte parity)
        {
            BigInteger x = Integer(bytes);
            Point point = parity <= 1 && x < Prime ? Lift(x, parity == 1) : default;
            if (!point.IsFinite || !Multiply(point, 8).IsFinite)
                throw new IOException("Invalid MikroTik EC-SRP5 public key.");
            return point;
        }

        internal static void RequirePrimeSubgroup(Point point)
        {
            if (!point.IsFinite || Multiply(point, Order).IsFinite)
                throw new IOException("Invalid MikroTik EC-SRP5 public key subgroup.");
        }

        internal static BigInteger Nonce()
        {
            var random = new byte[32];
            try
            {
                BigInteger scalar;
                do
                {
                    RandomNumberGenerator.Fill(random);
                    random[0] &= 0x1F;
                    scalar = Integer(random);
                } while (scalar.IsZero || scalar >= Order);
                return scalar;
            }
            finally { CryptographicOperations.ZeroMemory(random); }
        }

        internal static byte[] Digest(byte[] first, byte[] second = null, byte[] third = null)
        {
            using (var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
            {
                hash.AppendData(first);
                if (second != null) hash.AppendData(second);
                if (third != null) hash.AppendData(third);
                return hash.GetHashAndReset();
            }
        }

        internal static BigInteger PasswordScalar(string user, byte[] secret, byte[] salt)
        {
            byte[] prefix = Encoding.UTF8.GetBytes(user + ":");
            byte[] inner = Digest(prefix, secret);
            byte[] digest = null;
            try
            {
                digest = Digest(salt, inner);
                return Integer(digest) % Order;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(inner);
                if (digest != null) CryptographicOperations.ZeroMemory(digest);
            }
        }

        internal static Point PasswordMask(Point validator, bool odd)
        {
            byte[] seed = Digest(Encode(validator));
            for (int attempt = 0; attempt < 256; attempt++)
            {
                Point point = Lift(Integer(Digest(seed)), odd);
                if (point.IsFinite) return point;
                seed = FixedWidth(Integer(seed) + 1);
            }
            throw new IOException("Could not derive the MikroTik EC-SRP5 password mask.");
        }

        internal static BigInteger ClientScalar(BigInteger secret, BigInteger validator, byte[] transcript)
        {
            return (secret + validator * Integer(transcript)) % Order;
        }
    }

    public sealed partial class BandwidthInteropSession
    {
        private static byte[] BtestReadSrp(Socket control, int minimum, int maximum)
        {
            long deadline = HandshakeDeadline();
            int size = ReadExactly(control, 1, deadline)[0];
            if (size < minimum || size > maximum) throw new IOException("Invalid MikroTik EC-SRP5 frame length.");
            return ReadExactly(control, size, deadline);
        }

        private static void BtestWriteSrp(Socket control, byte[] frame)
        {
            Write(control, new[] { checked((byte)frame.Length) });
            Write(control, frame);
        }

        private void BtestExchangeSrp(Socket control, byte[] password, bool server)
        {
            byte[] user = Encoding.UTF8.GetBytes(_settings.User);
            if (user.Length == 0 || user.Length > 221 || Array.IndexOf(user, (byte)0) >= 0)
                throw new IOException("Invalid MikroTik EC-SRP5 username.");

            BigInteger ephemeral = BtestSrp.Nonce();
            BtestSrp.Point local = BtestSrp.PublicKey(ephemeral);
            byte[] transcript;
            BtestSrp.Point sharedPoint;

            if (server)
            {
                byte[] hello = BtestReadSrp(control, 35, 255);
                int nameLength = hello.Length - 34;
                if (hello[nameLength] != 0 || !CryptographicOperations.FixedTimeEquals(hello.AsSpan(0, nameLength), user))
                    throw new IOException("MikroTik btest credentials do not match.");
                byte[] clientX = hello.AsSpan(nameLength + 1, 32).ToArray();
                BtestSrp.Point client = BtestSrp.Decode(clientX, hello[hello.Length - 1]);
                BtestSrp.RequirePrimeSubgroup(client);
                var salt = new byte[16];
                RandomNumberGenerator.Fill(salt);
                BtestSrp.Point validator = BtestSrp.PublicKey(BtestSrp.PasswordScalar(_settings.User, password, salt));
                BtestSrp.Point blinded = BtestSrp.Add(local, BtestSrp.PasswordMask(validator, false));
                byte[] serverX = BtestSrp.Encode(blinded);
                var challenge = new byte[49];
                serverX.CopyTo(challenge, 0);
                challenge[32] = blinded.Y.IsEven ? (byte)0 : (byte)1;
                salt.CopyTo(challenge, 33);
                BtestWriteSrp(control, challenge);
                transcript = BtestSrp.Digest(clientX, serverX);
                BtestSrp.Point verifiedClient = BtestSrp.Add(client, BtestSrp.Multiply(validator, BtestSrp.Integer(transcript)));
                sharedPoint = BtestSrp.Multiply(verifiedClient, ephemeral);
            }
            else
            {
                byte[] clientX = BtestSrp.Encode(local);
                var hello = new byte[user.Length + 34];
                user.CopyTo(hello, 0);
                clientX.CopyTo(hello, user.Length + 1);
                hello[hello.Length - 1] = local.Y.IsEven ? (byte)0 : (byte)1;
                BtestWriteSrp(control, hello);
                byte[] challenge = BtestReadSrp(control, 49, 49);
                var serverX = challenge.AsSpan(0, 32).ToArray();
                byte[] salt = challenge.AsSpan(33, 16).ToArray();
                BigInteger scalar = BtestSrp.PasswordScalar(_settings.User, password, salt);
                BtestSrp.Point validator = BtestSrp.PublicKey(scalar);
                BtestSrp.Point unblinded = BtestSrp.Add(BtestSrp.Decode(serverX, challenge[32]),
                    BtestSrp.PasswordMask(validator, true));
                BtestSrp.RequirePrimeSubgroup(unblinded);
                transcript = BtestSrp.Digest(clientX, serverX);
                sharedPoint = BtestSrp.Multiply(unblinded, BtestSrp.ClientScalar(ephemeral, scalar, transcript));
            }

            byte[] shared = BtestSrp.Encode(sharedPoint);
            byte[] clientProof = BtestSrp.Digest(transcript, shared);
            byte[] serverProof = BtestSrp.Digest(transcript, clientProof, shared);
            byte[] received = null;
            try
            {
                if (server)
                {
                    received = BtestReadSrp(control, 32, 32);
                    if (!CryptographicOperations.FixedTimeEquals(received, clientProof))
                        throw new IOException("MikroTik btest credentials do not match.");
                    BtestWriteSrp(control, serverProof);
                }
                else
                {
                    BtestWriteSrp(control, clientProof);
                    received = BtestReadSrp(control, 32, 32);
                    if (!CryptographicOperations.FixedTimeEquals(received, serverProof))
                        throw new IOException("MikroTik btest server proof does not match.");
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(shared);
                CryptographicOperations.ZeroMemory(clientProof);
                CryptographicOperations.ZeroMemory(serverProof);
                if (received != null) CryptographicOperations.ZeroMemory(received);
            }
        }
    }

    public sealed class Counter
    {
        private long _value;
        public long Value { get { return Interlocked.Read(ref _value); } }
        public void Add(long amount) { Interlocked.Add(ref _value, amount); }
    }

    public sealed partial class PacketObservation : IDisposable
    {
        public sealed class Totals
        {
            public string Layer { get; internal set; }
            public long InBytes { get; internal set; }
            public long TcpSinkIngressBytes { get; internal set; }
            public long OutBytes { get; internal set; }
            public long InPackets { get; internal set; }
            public long OutPackets { get; internal set; }
            public long Drops { get; internal set; }
            public bool Valid { get; internal set; }
        }

        private sealed class Owner
        {
            public readonly Totals Counts = new Totals();
            public bool Failed;
            public bool ExpectIn, ExpectOut;
        }

        private readonly struct Address : IEquatable<Address>
        {
            public readonly ulong High, Low;

            public Address(byte[] bytes, int offset, bool ipv6)
            {
                High = ipv6 ? BinaryPrimitives.ReadUInt64BigEndian(new ReadOnlySpan<byte>(bytes, offset, 8)) : 0;
                Low = ipv6 ? BinaryPrimitives.ReadUInt64BigEndian(new ReadOnlySpan<byte>(bytes, offset + 8, 8)) :
                    0xffff00000000UL | BinaryPrimitives.ReadUInt32BigEndian(new ReadOnlySpan<byte>(bytes, offset, 4));
            }

            public bool Equals(Address other) { return High == other.High && Low == other.Low; }
            public override bool Equals(object other) { return other is Address && Equals((Address)other); }
            public override int GetHashCode() { return HashCode.Combine(High, Low); }
        }

        private readonly struct Flow : IEquatable<Flow>
        {
            public readonly Address Source, Destination;
            public readonly int SourcePort, DestinationPort, Protocol, Interface;

            public Flow(Address from, int fromPort, Address to, int toPort, int protocol, int index)
            {
                Source = from; Destination = to; SourcePort = fromPort; DestinationPort = toPort;
                Protocol = protocol; Interface = index;
            }

            public bool Equals(Flow other)
            {
                return Source.Equals(other.Source) && Destination.Equals(other.Destination) &&
                    SourcePort == other.SourcePort && DestinationPort == other.DestinationPort &&
                    Protocol == other.Protocol && Interface == other.Interface;
            }
            public override bool Equals(object other) { return other is Flow && Equals((Flow)other); }
            public override int GetHashCode() { return HashCode.Combine(Source, Destination, SourcePort, DestinationPort, Protocol, Interface); }
        }

        private sealed class Binding
        {
            public Owner Owner;
            public bool Outgoing, Multicast, TcpSinkIngress, Removed;
            public ulong Token, Key;
        }

        private sealed class Fragments
        {
            public long Created, PendingBytes, PendingPackets;
            public List<Binding> Matches;
            private int contiguous, end = -1;
            private System.Collections.BitArray later;

            public bool Complete(int offset, int size, bool more)
            {
                int limit = (offset + size + 7) / 8;
                int start = offset / 8;
                if (!more) end = limit;
                if (start <= contiguous)
                {
                    contiguous = Math.Max(contiguous, limit);
                    while (later != null && contiguous < later.Length && later[contiguous]) contiguous++;
                }
                else
                {
                    if (later == null) later = new System.Collections.BitArray(8192);
                    for (int i = start; i < limit; ++i) later[i] = true;
                }
                return end >= 0 && contiguous >= end;
            }
        }

        private sealed class Registration : IDisposable
        {
            public PacketObservation Observer;
            public Flow Forward, Reverse;
            public Binding Outgoing, Incoming;
            public string RemoveOwner;

            public void Dispose()
            {
                var observer = Interlocked.Exchange(ref Observer, null);
                if (observer == null) { return; }
                lock (observer._gate)
                {
                    if (Outgoing != null) { observer.Remove(Forward, Outgoing); }
                    if (Incoming != null) { observer.Remove(Reverse, Incoming); }
                    if (RemoveOwner != null) { observer._owners.Remove(RemoveOwner); }
                }
            }
        }

        [StructLayout(LayoutKind.Sequential, Size = 20)]
        private struct PacketAddress
        {
            public ushort Family, Protocol;
            public int Interface;
            public ushort Hardware;
            public byte Type, Length;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PollDescriptor
        {
            public int Fd;
            public short Events, Reply;
        }

        private static class Linux
        {
            [DllImport("libc", SetLastError = true)]
            public static extern int socket(int domain, int type, int protocol);
            [DllImport("libc", SetLastError = true)]
            public static extern int setsockopt(int fd, int level, int option, ref int value, uint length);
            [DllImport("libc", SetLastError = true)]
            public static extern int getsockopt(int fd, int level, int option, [Out] uint[] stats, ref uint length);
            [DllImport("libc", SetLastError = true)]
            public static extern int poll(ref PollDescriptor descriptor, UIntPtr count, int timeout);
            [DllImport("libc", SetLastError = true)]
            public static extern IntPtr recvfrom(int fd, [Out] byte[] bytes, UIntPtr size, int flags, out PacketAddress address, ref uint length);
            [DllImport("libc", SetLastError = true)]
            public static extern int close(int fd);
        }

        private sealed class WindowsCapture
        {
            public Socket Socket;
            public IDisposable Relay;
            public Func<long> RelayDrops;
            public Action<int> AddPort;
            public Thread Thread;
        }

        private readonly object _gate = new object();
        private readonly object _windowsGate = new object();
        private readonly Dictionary<string, Owner> _owners = new Dictionary<string, Owner>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<Flow, List<Binding>> _flows = new Dictionary<Flow, List<Binding>>();
        private readonly Dictionary<(Address, Address, int), int> _udpPaths = new Dictionary<(Address, Address, int), int>();
        private readonly Dictionary<(Flow, uint), (Fragments Data, LinkedListNode<(Flow, uint)> Order)> _fragments =
            new Dictionary<(Flow, uint), (Fragments, LinkedListNode<(Flow, uint)>)>();
        private readonly LinkedList<(Flow, uint)> _fragmentOrder = new LinkedList<(Flow, uint)>();
        private readonly Dictionary<IPAddress, WindowsCapture> _windows = new Dictionary<IPAddress, WindowsCapture>();
        private readonly Dictionary<IPAddress, int> _interfaces = new Dictionary<IPAddress, int>();
        private readonly HashSet<int> _ports = new HashSet<int>();
        private readonly uint[] _linuxStats = new uint[2];
        private readonly bool _useNpcap;
        private volatile bool _stopped, _failed;
        private int _disposeStarted;
        private int _fd = -1;
        private Thread _linuxThread;
        private IDisposable _linuxRelay;
        private Func<long> InitialRelayDrops;
        private Action<int> _linuxRelayAddPort;
        private string _relayError;
        public string RelayError => Volatile.Read(ref _relayError);
        private long _drops;

        public static PacketObservation TryOpen(int testPort)
        {
            return TryOpen(testPort, null);
        }

        public static PacketObservation TryOpen(int testPort, int[] remoteTestPorts)
        {
            return TryOpen(testPort, remoteTestPorts, false);
        }

        private PacketObservation(bool useNpcap)
        {
            _useNpcap = useNpcap;
        }

        public static PacketObservation TryOpen(int testPort, int[] remoteTestPorts, bool useNpcap)
            => TryOpen(testPort, remoteTestPorts, useNpcap, false, null);

        private Func<IPAddress, int[], bool, Tuple<IDisposable, Func<(byte[], long, byte)>, WaitHandle, Func<long>, Action<int>>> _relay;
        private bool _restrictedNpcap;

        public static PacketObservation TryOpen(int testPort, int[] remoteTestPorts, bool useNpcap, bool restrictedNpcap,
            Func<IPAddress, int[], bool, Tuple<IDisposable, Func<(byte[], long, byte)>, WaitHandle, Func<long>, Action<int>>> relay)
        {
            if (testPort < 1 || testPort > 65535) { return null; }
            var observer = new PacketObservation(useNpcap);
            observer._relay = relay;
            observer._restrictedNpcap = restrictedNpcap;
            observer._ports.Add(testPort);
            if (remoteTestPorts != null)
            {
                foreach (int port in remoteTestPorts)
                {
                    if (port >= 1 && port <= 65535) { observer._ports.Add(port); }
                    if (observer._ports.Count > 256) { return null; }
                }
            }
            try
            {
                if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
                {

                    observer._fd = Linux.socket(17, 3 | 0x80000, (ushort)IPAddress.HostToNetworkOrder((short)3));
                    if (observer._fd < 0)
                    {
                        if (relay == null) return null;
                        try
                        {
                            var source = relay(null, new List<int>(observer._ports).ToArray(), false);
                            observer._linuxRelay = source.Item1;
                            observer.InitialRelayDrops = source.Item4;
                            observer._linuxRelayAddPort = source.Item5;
                            observer._linuxThread = new Thread(() => observer.RunLinuxRelay(source.Item2, source.Item3))
                                { IsBackground = true, Name = "bwtest-elevated-observation" };
                            observer._linuxThread.Start();
                            return observer;
                        }
                        catch (Exception error) when (error is IOException || error is Win32Exception || error is InvalidOperationException)
                        {
                            observer.Dispose();
                            return null;
                        }
                    }
                    int receiveBuffer = 8 * 1024 * 1024;

                    if (Linux.setsockopt(observer._fd, 1, 33, ref receiveBuffer, 4) != 0)
                        Linux.setsockopt(observer._fd, 1, 8, ref receiveBuffer, 4);
                    if (!observer.InstallLinuxFilter()) { observer.Dispose(); return null; }
                    observer._linuxThread = new Thread(observer.RunLinux) { IsBackground = true, Name = "bwtest-packet-observation" };
                    observer._linuxThread.Start();
                }
                else if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) { return null; }
                return observer;
            }
            catch (Exception ex) when (ex is Win32Exception || ex is DllNotFoundException || ex is EntryPointNotFoundException)
            {
                observer.Dispose();
                return null;
            }
        }

        private bool InstallLinuxFilter() => LinuxBandwidthFilter.Install(_fd, _ports);

        private Owner GetOwner(string owner)
        {
            if (!_owners.TryGetValue(owner, out var result))
            {
                result = new Owner();
                _owners.Add(owner, result);
            }
            return result;
        }

        private static IPAddress Normalize(IPAddress address)
        {
            return address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
        }

        private int GetInterface(IPAddress address)
        {
            if (_interfaces.TryGetValue(address, out int index)) { return index; }
            index = 0;
            try
            {
                foreach (var item in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
                {
                    var properties = item.GetIPProperties();
                    foreach (var local in properties.UnicastAddresses)
                    {
                        var candidate = Normalize(local.Address);
                        if (!candidate.Equals(address)) { continue; }
                        var ipv4 = address.AddressFamily == AddressFamily.InterNetwork;
                        int found = ipv4 ? properties.GetIPv4Properties().Index : properties.GetIPv6Properties().Index;
                        if (index != 0 && found != index) { return 0; }
                        index = found;
                    }
                }
            }
            catch (System.Net.NetworkInformation.NetworkInformationException) { return 0; }
            _interfaces[address] = index;
            return index;
        }

        private bool OpenWindows(IPAddress address, int index, int[] ports, int newPort)
        {
            lock (_windowsGate)
            {
                if (_stopped) return false;
                if (newPort > 0)
                {
                    foreach (var capture in _windows.Values)
                    {
                        try { capture.AddPort?.Invoke(newPort); }
                        catch (Exception error) when (error is IOException || error is Win32Exception)
                        {
                            _failed = true;
                            _relayError = error.Message;
                        }
                        catch (ObjectDisposedException) { _failed = true; }
                    }
                }
                return OpenWindowsCapture(address, index, ports);
            }
        }

        private bool OpenWindowsCapture(IPAddress address, int index, int[] ports)
        {
            if (_windows.ContainsKey(address)) { return true; }
            if (_windows.Count >= 32 || IPAddress.IsLoopback(address)) { return false; }
            if (_useNpcap && (_restrictedNpcap ? OpenWindowsRelay(address, index, ports, true) : OpenNpcap(address, index))) { return true; }
            if (address.AddressFamily != AddressFamily.InterNetwork) { return false; }
            Socket socket = null;
            try
            {
                socket = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.IP);
                socket.ReceiveTimeout = 200;
                socket.ReceiveBufferSize = 4 * 1024 * 1024;
                socket.Bind(new IPEndPoint(address, 0));
                socket.IOControl(IOControlCode.ReceiveAll, BitConverter.GetBytes(1), null);
                var capture = new WindowsCapture { Socket = socket };
                capture.Thread = new Thread(() => RunWindows(socket, address, index)) { IsBackground = true, Name = "bwtest-packet-observation" };
                capture.Thread.Start();
                _windows.Add(address, capture);
                return true;
            }
            catch (SocketException)
            {
                socket?.Dispose();
                return OpenWindowsRelay(address, index, ports, false);
            }
        }

        private bool OpenWindowsRelay(IPAddress address, int index, int[] ports, bool npcap)
        {
            if (_relay == null) return false;
            try
            {
                var relay = _relay(address, ports, npcap);
                var capture = new WindowsCapture { Relay = relay.Item1, RelayDrops = relay.Item4, AddPort = relay.Item5 };
                capture.Thread = new Thread(() => RunWindowsRelay(relay.Item2, relay.Item3, index))
                    { IsBackground = true, Name = "bwtest-elevated-observation" };
                _windows.Add(address, capture);
                try { capture.Thread.Start(); }
                catch { _windows.Remove(address); capture.Relay.Dispose(); throw; }
                return true;
            }
            catch (Exception error) when (error is IOException || error is Win32Exception || error is InvalidOperationException)
            {
                _relayError = error.Message;
                return false;
            }
        }

        private void RunWindowsRelay(Func<(byte[], long, byte)> read, WaitHandle ready, int index)
        {
            var ipv4 = new byte[256];
            try
            {
                while (!_stopped)
                {
                    var (header, length, layer) = read();
                    if (header == null) { ready.WaitOne(25); continue; }
                    if (length < 0 || length > Int32.MaxValue) throw new InvalidDataException("Invalid observed packet length.");
                    if (layer == 1) Observe(header, header.Length, (int)length, index, 1, null, false);
                    else
                    {
                        int size = header.Length - 14;
                        Buffer.BlockCopy(header, 14, ipv4, 0, size);
                        Observe(ipv4, size, (int)length, index, 0, null, false);
                    }
                }
            }
            catch (Exception error) when (error is IOException || error is Win32Exception)
            {
                if (!_stopped) { _failed = true; _relayError = error.Message; }
            }
            catch (ObjectDisposedException) { if (!_stopped) _failed = true; }
        }

        public IDisposable RegisterTcp(string owner, Socket socket, bool tcpSink = false)
        {
            try
            {
                var remote = socket.RemoteEndPoint as IPEndPoint;
                if (remote == null) return null;
                return Register(owner, (IPEndPoint)socket.LocalEndPoint, remote, 6, 0, 0, 0, 0, tcpSink);
            }
            catch (SocketException) { return null; }
            catch (ObjectDisposedException) { return null; }
        }

        public IDisposable RegisterUdp(string owner, IPEndPoint local, IPEndPoint remote, ulong localToken, ulong remoteToken, ulong localKey, ulong remoteKey)
        {
            if (local != null && remote != null && (local.Address.Equals(IPAddress.Any) || local.Address.Equals(IPAddress.IPv6Any)))
            {
                var address = FindLocalAddress(remote);
                local = address == null ? null : new IPEndPoint(address, local.Port);
            }
            return Register(owner, local, remote, 17, localToken, remoteToken, localKey, remoteKey);
        }

        private static IPAddress FindLocalAddress(IPEndPoint remote)
        {
            try
            {

                using (var route = new Socket(remote.AddressFamily, SocketType.Dgram, ProtocolType.Udp))
                {
                    route.Connect(remote);
                    return ((IPEndPoint)route.LocalEndPoint).Address;
                }
            }
            catch (SocketException) { return null; }
        }

        public IDisposable RegisterMulticast(string ownerName, IPAddress sourceAddress, IPAddress group, int port,
            IPAddress localAddress, int interfaceIndex, ulong token, ulong key, bool outgoing)
        {
            if (String.IsNullOrEmpty(ownerName) || group == null || port < 1 || port > 65535) { return null; }
            if (localAddress == null && (outgoing || interfaceIndex == 0))
            {
                localAddress = FindLocalAddress(new IPEndPoint(group, port));
            }
            if (outgoing) { sourceAddress = localAddress; }
            if (sourceAddress == null || sourceAddress.AddressFamily != group.AddressFamily) { return null; }
            lock (_gate)
            {

                if (_stopped || (_fd < 0 && _linuxRelay == null) || !_ports.Contains(port) || _owners.ContainsKey(ownerName)) { return null; }
                int index = interfaceIndex == 0 && localAddress != null ? GetInterface(localAddress) : interfaceIndex;
                if (index == 0) { return null; }
                bool ipv6 = group.AddressFamily == AddressFamily.InterNetworkV6;
                var source = new Address(sourceAddress.GetAddressBytes(), 0, ipv6);
                var destination = new Address(group.GetAddressBytes(), 0, ipv6);
                var flow = new Flow(source, port, destination, port, 17, index);
                var owner = GetOwner(ownerName);
                owner.ExpectIn = !outgoing;
                owner.ExpectOut = outgoing;
                var binding = new Binding { Owner = owner, Outgoing = outgoing, Token = token, Key = key, Multicast = true };
                Add(flow, binding);
                return new Registration
                {
                    Observer = this, Forward = flow, Reverse = flow, RemoveOwner = ownerName,
                    Outgoing = outgoing ? binding : null, Incoming = outgoing ? null : binding
                };
            }
        }

        private IDisposable Register(string ownerName, IPEndPoint local, IPEndPoint remote, int protocol,
            ulong localToken, ulong remoteToken, ulong localKey, ulong remoteKey, bool tcpSink = false)
        {
            if (String.IsNullOrEmpty(ownerName)) { return null; }
            bool windows = RuntimeInformation.IsOSPlatform(OSPlatform.Windows);
            var localAddress = local == null ? null : Normalize(local.Address);
            var remoteAddress = remote == null ? null : Normalize(remote.Address);
            int index = 0, newPort = 0;
            int[] ports = null;
            if (localAddress != null && remoteAddress != null && localAddress.AddressFamily == remoteAddress.AddressFamily)
            {
                lock (_gate)
                {
                    index = GetInterface(localAddress);
                    if (windows && _relay != null && index != 0)
                    {
                        if (!_ports.Contains(local.Port) && !_ports.Contains(remote.Port) &&
                            _ports.Count < 256 && _ports.Add(remote.Port)) newPort = remote.Port;
                        ports = new List<int>(_ports).ToArray();
                    }
                    else if (_linuxRelay != null && index != 0 && !_ports.Contains(local.Port) && !_ports.Contains(remote.Port) &&
                        _ports.Count < 256 && _ports.Add(remote.Port)) newPort = remote.Port;
                }
            }
            if (_linuxRelay != null && newPort > 0)
            {
                try { _linuxRelayAddPort(newPort); }
                catch (Exception error) when (error is IOException || error is Win32Exception)
                {
                    _failed = true;
                    _relayError = error.Message;
                }
                catch (ObjectDisposedException) { _failed = true; }
            }
            bool ready = index != 0 && (!windows || OpenWindows(localAddress, index, ports, newPort));
            lock (_gate)
            {
                if (_stopped) { return null; }
                var owner = GetOwner(ownerName);
                if (!ready) { owner.Failed = true; return null; }
                bool ipv6 = localAddress.AddressFamily == AddressFamily.InterNetworkV6;

                if (_fd >= 0 && !_ports.Contains(local.Port) && !_ports.Contains(remote.Port))
                {
                    if (_ports.Count >= 256) { owner.Failed = true; return null; }
                    _ports.Add(remote.Port);
                    if (!InstallLinuxFilter()) { _ports.Remove(remote.Port); owner.Failed = true; return null; }
                }

                var localKeyAddress = new Address(localAddress.GetAddressBytes(), 0, ipv6);
                var remoteKeyAddress = new Address(remoteAddress.GetAddressBytes(), 0, ipv6);
                var registration = new Registration
                {
                    Observer = this,
                    Forward = new Flow(localKeyAddress, local.Port, remoteKeyAddress, remote.Port, protocol, index),
                    Reverse = new Flow(remoteKeyAddress, remote.Port, localKeyAddress, local.Port, protocol, index),
                    Outgoing = new Binding { Owner = owner, Outgoing = true, Token = remoteToken, Key = localKey },
                    Incoming = new Binding { Owner = owner, Token = localToken, Key = remoteKey, TcpSinkIngress = tcpSink }
                };
                Add(registration.Forward, registration.Outgoing);
                Add(registration.Reverse, registration.Incoming);
                owner.ExpectIn = true;
                owner.ExpectOut = true;
                return registration;
            }
        }

        private void Add(Flow flow, Binding binding)
        {
            if (!_flows.TryGetValue(flow, out var list))
            {
                list = new List<Binding>(2);
                _flows.Add(flow, list);
            }
            list.Add(binding);
            if (flow.Protocol == 17)
            {
                var path = (flow.Source, flow.Destination, flow.Interface);
                _udpPaths.TryGetValue(path, out int count);
                _udpPaths[path] = count + 1;
            }
        }

        private void Remove(Flow flow, Binding binding)
        {
            var list = _flows[flow];
            list.Remove(binding);
            binding.Removed = true;
            if (flow.Protocol == 17)
            {
                var path = (flow.Source, flow.Destination, flow.Interface);
                if (--_udpPaths[path] == 0) _udpPaths.Remove(path);
            }
            if (list.Count == 0) { _flows.Remove(flow); }
        }

        public Totals Snapshot(string ownerName)
        {
            lock (_gate)
            {
                if (_fd >= 0)
                {
                    uint length = 8;
                    if (Linux.getsockopt(_fd, 263, 6, _linuxStats, ref length) == 0) { _drops += _linuxStats[1]; }
                    else { _failed = true; }
                }
                if (!_owners.TryGetValue(ownerName, out var owner)) { return new Totals { Drops = _fd >= 0 ? _drops : -1 }; }
                var counts = owner.Counts;
                long relayDrops = 0;
                bool relayed = false;
                long drops;
                lock (_windowsGate)
                {
                    foreach (var capture in _windows.Values)
                    {
                        if (capture.RelayDrops == null) continue;
                        relayed = true;
                        relayDrops += capture.RelayDrops();
                    }
                    drops = _fd >= 0 ? _drops : InitialRelayDrops != null ? InitialRelayDrops() :
                        counts.Layer == "Link" ? NpcapDrops() + relayDrops : relayed && relayDrops > 0 ? relayDrops : -1;
                }
                return new Totals
                {
                    Layer = counts.Layer, InBytes = counts.InBytes, OutBytes = counts.OutBytes,
                    TcpSinkIngressBytes = counts.TcpSinkIngressBytes,
                    InPackets = counts.InPackets, OutPackets = counts.OutPackets, Drops = drops,
                    Valid = !_failed && !owner.Failed &&
                        (!owner.ExpectIn || counts.InPackets > 0) && (!owner.ExpectOut || counts.OutPackets > 0)
                };
            }
        }

        private void RunLinuxRelay(Func<(byte[], long, byte)> read, WaitHandle ready)
        {
            var buffer = new byte[256];
            try
            {
                while (!_stopped)
                {
                    var (frame, length, _) = read();
                    if (frame == null) { ready.WaitOne(25); continue; }
                    int copied = frame.Length - 8;
                    if (copied < 14 || copied > buffer.Length || length < copied || length > Int32.MaxValue ||
                        frame[6] > 1 || frame[7] != 0) throw new InvalidDataException("Invalid Linux bandwidth capture frame.");
                    int index = BinaryPrimitives.ReadInt32LittleEndian(frame);
                    ushort hardware = BinaryPrimitives.ReadUInt16LittleEndian(frame.AsSpan(4));
                    Buffer.BlockCopy(frame, 8, buffer, 0, copied);
                    Observe(buffer, copied, (int)length, index, hardware, null, frame[6] == 1);
                }
            }
            catch (Exception error) when (error is IOException || error is Win32Exception)
            {
                if (!_stopped) { _failed = true; _relayError = error.Message; }
            }
            catch (ObjectDisposedException) { if (!_stopped) _failed = true; }
        }

        private void RunLinux()
        {
            var buffer = new byte[256];
            var poll = new PollDescriptor { Fd = _fd, Events = 1 };
            while (!_stopped)
            {
                int ready = Linux.poll(ref poll, (UIntPtr)1, 100);
                if (ready == 0 || (ready < 0 && Marshal.GetLastWin32Error() == 4)) { continue; }
                if (ready < 0 || (poll.Reply & 1) == 0) { _failed = true; return; }
                while (!_stopped)
                {
                    uint addressSize = (uint)Marshal.SizeOf<PacketAddress>();
                    int size = Linux.recvfrom(_fd, buffer, (UIntPtr)buffer.Length, 0x60, out var address, ref addressSize).ToInt32();
                    if (size < 0)
                    {
                        int error = Marshal.GetLastWin32Error();
                        if (error == 4) { continue; }
                        if (error == 11) { break; }
                        _failed = true;
                        return;
                    }

                    if (address.Type == 3 || (address.Hardware == 772 && address.Type == 4)) { continue; }
                    Observe(buffer, Math.Min(size, buffer.Length), size, address.Interface, address.Hardware, null, address.Type == 4);
                }
            }
        }

        private void RunWindows(Socket socket, IPAddress local, int index)
        {
            var buffer = new byte[65536];
            var bytes = local.GetAddressBytes();
            var bound = new Address(bytes, 0, false);
            while (!_stopped)
            {
                try
                {
                    int size = socket.Receive(buffer);
                    Observe(buffer, size, size, index, 0, bound, false);
                }
                catch (SocketException ex) when (ex.SocketErrorCode == SocketError.TimedOut || ex.SocketErrorCode == SocketError.WouldBlock) { }
                catch (SocketException) { if (!_stopped) { _failed = true; } return; }
                catch (ObjectDisposedException) { return; }
            }
        }

        private static int ReadPort(byte[] buffer, int offset)
        {
            return BinaryPrimitives.ReadUInt16BigEndian(new ReadOnlySpan<byte>(buffer, offset, 2));
        }

        private void Observe(byte[] buffer, int copied, int captured, int index, ushort hardware, Address? bound,
            bool outgoing, int ipv6Index = 0)
        {
            int ip = 0;
            string layer = "IP";
            if (hardware == 1 || hardware == 772)
            {
                if (copied < 14) { return; }
                ip = 14;
                int type = ReadPort(buffer, 12);
                while ((type == 0x8100 || type == 0x88a8) && ip + 4 <= copied)
                {
                    type = ReadPort(buffer, ip + 2);
                    ip += 4;
                }
                if (type != 0x0800 && type != 0x86dd) { return; }
                if (hardware == 1) { layer = "Link"; }
            }

            if (ip >= copied) { return; }
            int version = buffer[ip] >> 4;
            bool ipv6 = version == 6;
            if (ipv6 && ipv6Index != 0) { index = ipv6Index; }
            bool more = false;
            uint fragmentId = 0;
            int offset = 0, fragmentStart = 0, fragmentProtocol = 0;
            int src, dst, transport, protocol, length;
            if (version == 4)
            {
                if (copied < ip + 20) { return; }
                int fragment = ReadPort(buffer, ip + 6);
                offset = (fragment & 0x1fff) * 8;
                more = (fragment & 0x2000) != 0;
                fragmentId = (uint)ReadPort(buffer, ip + 4);
                src = ip + 12; dst = ip + 16;
                transport = ip + ((buffer[ip] & 0x0f) * 4);
                if (transport < ip + 20) { return; }
                protocol = buffer[ip + 9];
                fragmentProtocol = protocol;
                fragmentStart = transport;
                length = ReadPort(buffer, ip + 2);
            }
            else if (ipv6)
            {
                if (copied < ip + 40) { return; }
                src = ip + 8; dst = ip + 24;
                transport = ip + 40;
                protocol = buffer[ip + 6];
                length = 40 + ReadPort(buffer, ip + 4);
                while (protocol == 0 || protocol == 43 || protocol == 60 || protocol == 51 || protocol == 44)
                {
                    if (transport + 2 > copied) { return; }
                    int size = (buffer[transport + 1] + 1) * 8;
                    if (protocol == 51) { size = (buffer[transport + 1] + 2) * 4; }
                    if (protocol == 44)
                    {
                        if (transport + 8 > copied) { return; }
                        int fragment = ReadPort(buffer, transport + 2);
                        offset = fragment & 0xfff8;
                        more = (fragment & 1) != 0;
                        fragmentId = BinaryPrimitives.ReadUInt32BigEndian(new ReadOnlySpan<byte>(buffer, transport + 4, 4));
                        fragmentProtocol = buffer[transport];
                        fragmentStart = transport + 8;
                        size = 8;
                    }
                    protocol = buffer[transport];
                    transport += size;
                    if (offset != 0) break;
                }
            }
            else { return; }

            if (ip + length > captured || transport > ip + length) return;
            var source = new Address(buffer, src, ipv6);
            var destination = new Address(buffer, dst, ipv6);
            if (bound.HasValue && !source.Equals(bound.Value) && !destination.Equals(bound.Value)) { return; }
            int bytes = layer == "Link" ? captured : length;
            if (offset != 0 || (more && protocol == 17))
            {
                if (fragmentProtocol == 6) return;
                int size = ip + length - fragmentStart;
                if (size <= 0 || offset + size > 65535 || (more && size % 8 != 0)) return;
                var identity = new Flow(source, outgoing ? 1 : 0, destination, ipv6 ? 6 : 4, fragmentProtocol, index);
                lock (_gate)
                {
                    if (!_udpPaths.ContainsKey((source, destination, index))) return;
                    List<Binding> matches = null;
                    if (offset == 0 && transport + 28 <= copied && transport + 28 <= ip + length &&
                        ReadPort(buffer, transport + 4) >= Wire.HeaderSize + 8 &&
                        BinaryPrimitives.ReadUInt32BigEndian(new ReadOnlySpan<byte>(buffer, transport + 8, 4)) == Wire.Magic)
                    {
                        var first = new Flow(source, ReadPort(buffer, transport), destination, ReadPort(buffer, transport + 2), 17, index);
                        if (_flows.TryGetValue(first, out var candidates))
                        {
                            ulong firstToken = BinaryPrimitives.ReadUInt64BigEndian(new ReadOnlySpan<byte>(buffer, transport + 12, 8));
                            ulong firstKey = BinaryPrimitives.ReadUInt64BigEndian(new ReadOnlySpan<byte>(buffer, transport + 20, 8));
                            matches = candidates.FindAll(b => b.Token == firstToken && b.Key == firstKey && (!b.Multicast || b.Outgoing == outgoing));
                        }
                    }
                    ObserveFragment((identity, fragmentId), offset, size, more, bytes, layer, matches);
                }
                return;
            }
            int minimum = protocol == 6 ? 20 : 28;
            if ((protocol != 6 && protocol != 17) || transport + minimum > copied || transport + minimum > ip + length) return;
            var flow = new Flow(source, ReadPort(buffer, transport), destination, ReadPort(buffer, transport + 2), protocol, index);
            ulong token = 0, key = 0;
            if (protocol == 17)
            {
                int payload = transport + 8;
                int udpLength = ReadPort(buffer, transport + 4);
                if (udpLength < Wire.HeaderSize + 8 || transport + udpLength > ip + length) { return; }
                if (BinaryPrimitives.ReadUInt32BigEndian(new ReadOnlySpan<byte>(buffer, payload, 4)) != Wire.Magic) { return; }
                token = BinaryPrimitives.ReadUInt64BigEndian(new ReadOnlySpan<byte>(buffer, payload + 4, 8));
                key = BinaryPrimitives.ReadUInt64BigEndian(new ReadOnlySpan<byte>(buffer, payload + 12, 8));
            }

            lock (_gate)
            {
                if (!_flows.TryGetValue(flow, out var bindings)) { return; }
                foreach (var binding in bindings)
                {
                    if (protocol == 17 && (binding.Token != token || binding.Key != key)) { continue; }
                    if (binding.Multicast && binding.Outgoing != outgoing) { continue; }

                    CountPackets(binding, layer, 1, bytes);
                }
            }
        }

        private static void CountPackets(Binding binding, string layer, long packets, long bytes)
        {
            if (binding.Removed) return;
            var counts = binding.Owner.Counts;
            if (counts.Layer == null) counts.Layer = layer;
            else if (counts.Layer != layer) { binding.Owner.Failed = true; return; }
            if (binding.Outgoing) { counts.OutPackets += packets; counts.OutBytes += bytes; }
            else
            {
                counts.InPackets += packets;
                counts.InBytes += bytes;
                if (binding.TcpSinkIngress) counts.TcpSinkIngressBytes += bytes;
            }
        }

        private void ObserveFragment((Flow, uint) key, int offset, int size, bool more, int bytes, string layer, List<Binding> matches)
        {
            long now = Environment.TickCount64;
            while (_fragmentOrder.First != null && now - _fragments[_fragmentOrder.First.Value].Data.Created >= 30000)
                ForgetFragment(_fragmentOrder.First);
            bool found = _fragments.TryGetValue(key, out var entry);
            if (found && offset == 0 && entry.Data.Matches != null)
            {
                ForgetFragment(entry.Order);
                found = false;
            }
            if (!found)
            {
                if (_fragments.Count == 4096) ForgetFragment(_fragmentOrder.First);
                entry = (new Fragments { Created = now }, _fragmentOrder.AddLast(key));
                _fragments.Add(key, entry);
            }
            var data = entry.Data;
            if (offset == 0) data.Matches = matches ?? new List<Binding>(0);
            data.PendingBytes += bytes;
            data.PendingPackets++;
            if (data.Matches != null)
            {
                foreach (var binding in data.Matches) CountPackets(binding, layer, data.PendingPackets, data.PendingBytes);
                data.PendingPackets = data.PendingBytes = 0;
            }
            if (data.Complete(offset, size, more)) ForgetFragment(entry.Order);
        }

        private void ForgetFragment(LinkedListNode<(Flow, uint)> node)
        {
            _fragments.Remove(node.Value);
            _fragmentOrder.Remove(node);
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposeStarted, 1) != 0) { return; }
            _stopped = true;
            lock (_windowsGate)
            {
                foreach (var capture in _windows.Values) { capture.Socket?.Dispose(); }
            }
            _linuxThread?.Join();
            _linuxRelay?.Dispose();
            foreach (var capture in _windows.Values) { capture.Thread.Join(); }
            foreach (var capture in _windows.Values) { capture.Relay?.Dispose(); }
            CloseNpcap();
            if (_fd >= 0) { Linux.close(_fd); _fd = -1; }
        }
    }

    public sealed partial class PacketObservation
    {
        private readonly Dictionary<string, NpcapCapture> _npcapCaptures = new Dictionary<string, NpcapCapture>();
        private readonly HashSet<string> _npcapAttempts = new HashSet<string>();
        private readonly HashSet<(AddressFamily, int)> _npcapRoutes = new HashSet<(AddressFamily, int)>();
        private NpcapApi _npcap;

        private sealed class NpcapCapture
        {
            internal readonly IntPtr Handle;
            internal readonly int IPv4Index, IPv6Index;
            internal readonly object Gate = new object();
            internal Thread Thread;
            internal volatile bool Failed;
            internal NpcapCapture(IntPtr handle, int ipv4Index, int ipv6Index)
            {
                Handle = handle; IPv4Index = ipv4Index; IPv6Index = ipv6Index;
            }
        }

        private const int NpcapHeaderBytes = 256;
        private bool _npcapLoadAttempted;

        private bool OpenNpcap(IPAddress address, int index)
        {
            if (IPAddress.IsLoopback(address)) { return false; }
            if (_npcapRoutes.Contains((address.AddressFamily, index))) { return true; }
            if (!_npcapLoadAttempted)
            {
                _npcapLoadAttempted = true;
                _npcap = NpcapApi.TryLoad();
            }
            if (_npcap == null) { return false; }
            string adapter = FindNpcapAdapter(address, index, out int ipv4Index, out int ipv6Index);
            if (adapter == null) { return false; }
            if (_npcapCaptures.ContainsKey(adapter)) { return true; }
            if (_npcapAttempts.Count >= 32 || !_npcapAttempts.Add(adapter)) { return false; }
            var error = new byte[256];
            IntPtr handle = _npcap.Create(adapter, error);
            if (handle == IntPtr.Zero) { return false; }
            bool started = false;
            try
            {
                if (_npcap.SetSnaplen(handle, NpcapHeaderBytes) != 0 || _npcap.SetBufferSize(handle, 4 * 1024 * 1024) != 0 ||
                    _npcap.SetTimeout(handle, 10) != 0 || _npcap.Activate(handle) < 0 ||
                    _npcap.Datalink(handle) != 1 || _npcap.SetNonblock(handle, 1, error) != 0) { return false; }

                const string filter = "ip proto 6 or ip proto 17 or ip6 or ether proto 0x8100 or ether proto 0x88a8";
                var program = new NpcapApi.FilterProgram();
                if (_npcap.Compile(handle, ref program, filter, 1, uint.MaxValue) != 0) { return false; }
                try { if (_npcap.Filter(handle, ref program) != 0) { return false; } }
                finally { _npcap.Free(ref program); }
                var capture = new NpcapCapture(handle, ipv4Index, ipv6Index);
                capture.Thread = new Thread(() => RunNpcap(capture)) { IsBackground = true, Name = "bwtest-npcap-observation" };
                capture.Thread.Start();
                _npcapCaptures.Add(adapter, capture);
                if (ipv4Index > 0) { _npcapRoutes.Add((AddressFamily.InterNetwork, ipv4Index)); }
                if (ipv6Index > 0) { _npcapRoutes.Add((AddressFamily.InterNetworkV6, ipv6Index)); }
                started = true;
                return true;
            }
            finally { if (!started) { _npcap.Close(handle); } }
        }

        private static string FindNpcapAdapter(IPAddress address, int index, out int ipv4Index, out int ipv6Index)
        {
            ipv4Index = ipv6Index = -1;
            try
            {
                foreach (var adapter in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (!Guid.TryParse(adapter.Id, out var id) || adapter.OperationalStatus !=
                        System.Net.NetworkInformation.OperationalStatus.Up) { continue; }
                    var properties = adapter.GetIPProperties();
                    int candidate4 = adapter.Supports(System.Net.NetworkInformation.NetworkInterfaceComponent.IPv4) ?
                        properties.GetIPv4Properties()?.Index ?? -1 : -1;
                    int candidate6 = adapter.Supports(System.Net.NetworkInformation.NetworkInterfaceComponent.IPv6) ?
                        properties.GetIPv6Properties()?.Index ?? -1 : -1;
                    if ((address.AddressFamily == AddressFamily.InterNetwork ? candidate4 : candidate6) != index) { continue; }
                    ipv4Index = candidate4;
                    ipv6Index = candidate6;
                    return @"\Device\NPF_" + id.ToString("B");
                }
            }
            catch (System.Net.NetworkInformation.NetworkInformationException) { }
            return null;
        }

        private void RunNpcap(NpcapCapture capture)
        {
            var buffer = new byte[NpcapHeaderBytes];
            while (!_stopped)
            {
                int result, copied = 0, frameLength = 0;
                lock (capture.Gate)
                {
                    result = _npcap.Next(capture.Handle, out var header, out var bytes);
                    if (result == 1 && !TryCopyNpcapHeader(header, bytes, buffer, out copied, out frameLength))
                    {
                        result = -1;
                    }
                }
                if (result == 0) { Thread.Sleep(2); continue; }
                if (result != 1) { capture.Failed = !_stopped; return; }
                Observe(buffer, copied, frameLength, capture.IPv4Index, 1, null, false, capture.IPv6Index);
            }
        }

        private static bool TryCopyNpcapHeader(IntPtr header, IntPtr bytes, byte[] buffer, out int copied, out int frameLength)
        {
            copied = frameLength = 0;
            if (header == IntPtr.Zero || bytes == IntPtr.Zero) { return false; }

            int capturedLength = Marshal.ReadInt32(header, 8);
            frameLength = Marshal.ReadInt32(header, 12);
            if (capturedLength <= 0 || frameLength < capturedLength) { return false; }
            copied = Math.Min(capturedLength, buffer.Length);
            Marshal.Copy(bytes, buffer, 0, copied);
            return true;
        }

        private long NpcapDrops()
        {
            long dropped = 0;
            foreach (var capture in _npcapCaptures.Values)
            {
                var stats = new NpcapApi.Statistics();
                lock (capture.Gate)
                {
                    if (_npcap.Stats(capture.Handle, ref stats) != 0) { capture.Failed = true; }
                }
                if (capture.Failed) { _failed = true; }
                dropped += (long)stats.Dropped + stats.InterfaceDropped;
            }
            _drops = Math.Max(_drops, dropped);
            return _drops;
        }

        private void CloseNpcap()
        {
            foreach (var capture in _npcapCaptures.Values) { capture.Thread.Join(); }
            lock (_gate)
            {
                foreach (var capture in _npcapCaptures.Values) { _npcap.Close(capture.Handle); }
                _npcapCaptures.Clear();
                _npcap?.Dispose();
                _npcap = null;
            }
        }
    }

    public sealed class RateLimiter
    {
        private readonly object _gate = new object();
        private readonly Stopwatch _clock = Stopwatch.StartNew();
        private double _rate;
        private double _tokens;
        private double _last;

        public RateLimiter(double bytesPerSecond) { _rate = bytesPerSecond; }

        public double BytesPerSecond
        {
            get { lock (_gate) { return _rate; } }
            set { lock (_gate) { _rate = value; } }
        }

        public bool Take(int bytes, CancellationToken cancel)
        {
            while (!cancel.IsCancellationRequested)
            {
                double wait;
                lock (_gate)
                {
                    if (_rate <= 0) { return true; }
                    double now = _clock.Elapsed.TotalSeconds;

                    double cap = Math.Max(bytes, _rate * 0.05);
                    _tokens = Math.Min(cap, _tokens + (now - _last) * _rate);
                    _last = now;
                    if (_tokens >= bytes) { _tokens -= bytes; return true; }
                    wait = (bytes - _tokens) / _rate;
                }
                cancel.WaitHandle.WaitOne(TimeSpan.FromSeconds(Math.Max(0.001, Math.Min(wait, 0.05))));
            }
            return false;
        }
    }

    public sealed class TcpPathSample
    {
        public uint Mss { get; private set; }
        public double RttSeconds { get; private set; }
        public double MinimumRttSeconds { get; private set; }
        public long CongestionBytes { get; private set; }
        public long ReceiveWindowBytes { get; private set; }
        public long RetransmittedBytes { get; private set; }
        public bool InRecovery { get; private set; }
        public bool Backlogged { get; private set; }

        public long EffectiveWindowBytes
        {
            get
            {
                if (ReceiveWindowBytes == 0) { return CongestionBytes; }
                return Math.Min(CongestionBytes, ReceiveWindowBytes);
            }
        }

        private TcpPathSample(uint rtt, uint minimumRtt, long cwnd, uint receiveWindow, long retransmitted, bool recovery,
            uint mss, bool backlogged = false)
        {
            Mss = mss;
            RttSeconds = rtt / 1000000.0;
            MinimumRttSeconds = minimumRtt / 1000000.0;
            CongestionBytes = cwnd;
            ReceiveWindowBytes = receiveWindow;
            RetransmittedBytes = retransmitted;
            InRecovery = recovery;
            Backlogged = backlogged;
        }

        [DllImport("libc", EntryPoint = "getsockopt")]
        private static extern int GetSocketOption(int socket, int level, int option, byte[] value, ref uint length);

        private static uint Read(byte[] value, int offset) { return BitConverter.ToUInt32(value, offset); }

        internal static TcpPathSample Read(Socket socket)
        {
            if (socket == null) { return null; }
            try
            {
                var bytes = new byte[256];
                if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                {
                    const int SioTcpInfo = unchecked((int)0xD8000027);
                    int length = socket.IOControl(SioTcpInfo, new byte[4], bytes);
                    if (length < 72) { return null; }
                    return new TcpPathSample(Read(bytes, 20), Read(bytes, 24), Read(bytes, 32), Read(bytes, 36), Read(bytes, 68), false, Read(bytes, 4));
                }
                if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
                {
                    const int IpProtoTcp = 6, TcpInfo = 11;
                    var handle = socket.SafeHandle;
                    bool acquired = false;
                    uint length = (uint)bytes.Length;
                    try
                    {
                        handle.DangerousAddRef(ref acquired);
                        if (GetSocketOption(handle.DangerousGetHandle().ToInt32(), IpProtoTcp, TcpInfo, bytes, ref length) != 0 ||
                            length < 104) { return null; }
                    }
                    finally { if (acquired) { handle.DangerousRelease(); } }
                    uint mss = Read(bytes, 16);
                    long retrans = length >= 216 ? (long)BitConverter.ToUInt64(bytes, 208) : (long)mss * Read(bytes, 100);
                    return new TcpPathSample(Read(bytes, 68), length >= 152 ? Read(bytes, 148) : 0, (long)mss * Read(bytes, 80),
                        length >= 232 ? Read(bytes, 228) : 0, retrans, bytes[1] >= 3, mss,
                        length >= 148 && Read(bytes, 144) != 0);
                }
            }
            catch (SocketException) { }
            catch (ObjectDisposedException) { }
            catch (PlatformNotSupportedException) { }
            return null;
        }
    }

    public sealed class TransportSample
    {
        public long TxBytes { get; internal set; }
        public long RxBytes { get; internal set; }
        public string TxSource { get; internal set; }
        public string RxSource { get; internal set; }
    }

    public sealed class TransportMeter
    {
        private readonly object _gate = new object();
        private readonly HashSet<Flow> _active = new HashSet<Flow>();
        private long _closedTx, _closedRx, _fallbackTx, _fallbackRx;
        private bool _native, _fallback, _incomplete;
        private static readonly bool IsWindows = RuntimeInformation.IsOSPlatform(OSPlatform.Windows);
        private static readonly bool IsLinux = RuntimeInformation.IsOSPlatform(OSPlatform.Linux);
        private static readonly byte[] WindowsInfoVersion = new byte[4];

        [DllImport("libc", EntryPoint = "getsockopt")]
        private static extern int GetSocketOption(int socket, int level, int option, byte[] value, ref uint length);

        internal sealed class Flow : IDisposable
        {
            private readonly TransportMeter _meter;
            private readonly Socket _socket;
            private readonly byte[] _nativeInfo = new byte[216];
            internal readonly bool Native;
            internal long Tx, Rx;
            private bool _closed;

            internal Flow(TransportMeter meter, Socket socket)
            {
                _meter = meter;
                _socket = socket;
                Native = Refresh();
            }

            internal bool Refresh()
            {
                try
                {
                    int txOffset, rxOffset;
                    if (IsWindows)
                    {

                        const int SioTcpInfo = unchecked((int)0xD8000027);
                        txOffset = 48;
                        rxOffset = 56;
                        if (_socket.IOControl(SioTcpInfo, WindowsInfoVersion, _nativeInfo) < 64) { return false; }
                    }
                    else if (IsLinux)
                    {

                        const int IpProtoTcp = 6, TcpInfo = 11;
                        txOffset = 200;
                        rxOffset = 128;
                        uint length = (uint)_nativeInfo.Length;
                        var handle = _socket.SafeHandle;
                        bool acquired = false;
                        try
                        {
                            handle.DangerousAddRef(ref acquired);
                            if (GetSocketOption(handle.DangerousGetHandle().ToInt32(), IpProtoTcp,
                                TcpInfo, _nativeInfo, ref length) != 0 || length < 208) { return false; }
                        }
                        finally { if (acquired) { handle.DangerousRelease(); } }
                    }
                    else { return false; }
                    long rx = (long)BitConverter.ToUInt64(_nativeInfo, rxOffset);

                    if (IsLinux && rx > 0 && (_nativeInfo[0] == 6 || _nativeInfo[0] == 8 ||
                        _nativeInfo[0] == 9 || _nativeInfo[0] == 11)) { rx--; }
                    Tx = Math.Max(Tx, (long)BitConverter.ToUInt64(_nativeInfo, txOffset));
                    Rx = Math.Max(Rx, rx);
                    return true;
                }
                catch (SocketException) { return false; }
                catch (ObjectDisposedException) { return false; }
                catch (PlatformNotSupportedException) { return false; }
            }

            internal void AddTx(int bytes)
            {
                if (!Native) { Interlocked.Add(ref _meter._fallbackTx, bytes); }
            }

            internal void AddRx(int bytes)
            {
                if (!Native) { Interlocked.Add(ref _meter._fallbackRx, bytes); }
            }

            public void Dispose()
            {
                lock (_meter._gate)
                {
                    if (_closed) { return; }
                    _closed = true;
                    if (!Native) { return; }
                    if (!Refresh()) { _meter._incomplete = true; }
                    _meter._closedTx += Tx;
                    _meter._closedRx += Rx;
                    _meter._active.Remove(this);
                }
            }
        }

        internal Flow Attach(Socket socket)
        {
            var flow = new Flow(this, socket);
            lock (_gate)
            {
                if (flow.Native)
                {
                    _native = true;
                    _active.Add(flow);
                }
                else { _fallback = true; }
            }
            return flow;
        }

        public TransportSample Read()
        {
            lock (_gate)
            {
                long tx = _closedTx + Interlocked.Read(ref _fallbackTx);
                long rx = _closedRx + Interlocked.Read(ref _fallbackRx);
                bool incomplete = _incomplete;
                foreach (var flow in _active)
                {
                    if (!flow.Refresh()) { incomplete = true; }
                    tx += flow.Tx;
                    rx += flow.Rx;
                }
                return new TransportSample
                {
                    TxBytes = tx, RxBytes = rx,
                    TxSource = Source("TCP payload", incomplete),
                    RxSource = Source(IsLinux ? "TCP unique payload" : "TCP payload", incomplete)
                };
            }
        }

        private string Source(string nativeSource, bool incomplete)
        {
            if (!_native) { return _fallback ? "Socket bytes (fallback)" : "None"; }
            if (incomplete) { nativeSource += " (partial)"; }
            return _fallback ? nativeSource + " + socket fallback" : nativeSource;
        }
    }

    public sealed class TcpPump : IDisposable
    {
        private readonly IPEndPoint _target;
        private readonly IPAddress _localAddress;
        private readonly byte[] _hello;
        private readonly Counter _sent;
        private readonly RateLimiter _limiter;
        private readonly TransportMeter _meter;
        private readonly PacketObservation _observer;
        private readonly string _owner;
        private readonly object _socketGate = new object();
        private readonly CancellationTokenSource _cancel = new CancellationTokenSource();
        private volatile Socket _socket;
        private volatile string _state = "Connecting";
        private volatile string _error;
        private volatile bool _connectFailed;
        private Thread _thread;
        private readonly RateLimiter _calibration = new RateLimiter(0);
        public double CalibrationBytesPerSecond
        {
            get { return _calibration.BytesPerSecond; }
            set { _calibration.BytesPerSecond = value; }
        }
        private TransportMeter.Flow _transportFlow;
        private IDisposable _observation;

        public TcpPump(IPEndPoint target, byte[] hello, Counter sent, RateLimiter limiter, IPAddress localAddress, int id,
            TransportMeter meter = null, PacketObservation observer = null, string owner = null)
        {
            _target = target;
            _localAddress = localAddress;
            _hello = hello;
            _sent = sent;
            _limiter = limiter;
            _meter = meter;
            _observer = observer;
            _owner = owner;
            Id = id;
        }

        public TcpPump(Socket socket, byte[] hello, Counter sent, RateLimiter limiter, int id,
            TransportMeter meter = null, PacketObservation observer = null, string owner = null)
            : this(null, hello, sent, limiter, null, id, meter, observer, owner)
        {
            _socket = socket;
        }

        public int Id { get; private set; }
        public int LocalPort
        {
            get
            {
                var socket = _socket;
                try { return (socket?.LocalEndPoint as IPEndPoint)?.Port ?? 0; }
                catch (SocketException) { return 0; }
                catch (ObjectDisposedException) { return 0; }
            }
        }
        public string State { get { return _state; } }
        public string Error { get { return _error; } }
        public bool ConnectFailed { get { return _connectFailed; } }
        public TcpPathSample ReadPath() { return TcpPathSample.Read(_socket); }

        public void Start()
        {
            _thread = new Thread(Run) { IsBackground = true, Name = "bwtest-tcp-send" };
            _thread.Start();
        }

        private void Run()
        {
            try
            {
                var socket = _socket;
                if (socket == null)
                {
                    try
                    {
                        socket = Wire.NewTcpSocket(_target.AddressFamily, _localAddress);
                        lock (_socketGate)
                        {
                            if (_cancel.IsCancellationRequested) { socket.Dispose(); return; }
                            _socket = socket;
                        }
                        var connect = socket.ConnectAsync(_target);
                        if (!connect.Wait(5000, _cancel.Token)) { throw new TimeoutException("connect timed out"); }
                    }
                    catch
                    {
                        _connectFailed = !_cancel.IsCancellationRequested;
                        throw;
                    }
                }
                lock (_socketGate)
                {
                    if (_cancel.IsCancellationRequested) { return; }
                    _transportFlow = _meter?.Attach(socket);
                    _observation = _observer?.RegisterTcp(_owner, socket);
                }
                for (int sent = 0; sent < _hello.Length;)
                {
                    int size = socket.Send(_hello, sent, _hello.Length - sent, SocketFlags.None);
                    if (size <= 0) { throw new SocketException(); }
                    _transportFlow?.AddTx(size);
                    sent += size;
                }
                _state = "Up";
                var buffer = new byte[131072];
                while (!_cancel.IsCancellationRequested)
                {
                    double rate = _limiter.BytesPerSecond;

                    int chunk = buffer.Length;
                    if (rate > 0)
                    {

                        double pacedChunk = Math.Max(Math.Min(1024, rate), rate * 0.01);
                        chunk = (int)Math.Max(1, Math.Min(buffer.Length, pacedChunk));
                    }
                    double calibration = CalibrationBytesPerSecond;
                    if (calibration > 0)
                    {
                        chunk = Math.Min(chunk, (int)Math.Clamp(calibration * 0.05, 1, buffer.Length));
                        if (!_calibration.Take(chunk, _cancel.Token)) { break; }
                    }
                    if (!_limiter.Take(chunk, _cancel.Token)) { break; }
                    int sent = socket.Send(buffer, 0, chunk, SocketFlags.None);
                    _transportFlow?.AddTx(sent);
                    _sent.Add(sent);
                }
            }
            catch (Exception e)
            {
                if (!_cancel.IsCancellationRequested)
                {
                    var inner = e is AggregateException && e.InnerException != null ? e.InnerException : e;
                    _error = inner.Message;
                }
            }
            finally
            {
                CloseSocket();
                _state = _cancel.IsCancellationRequested ? "Stopped" : "Failed";
            }
        }

        private void CloseSocket()
        {
            lock (_socketGate)
            {
                _transportFlow?.Dispose();
                try { _socket?.Dispose(); } catch (Exception) { }
                _observation?.Dispose();
                _observation = null;
            }
        }

        public void Dispose()
        {
            _cancel.Cancel();
            CloseSocket();
            if (_thread != null && _thread.IsAlive) { _thread.Join(2000); }
        }
    }

    public sealed class TcpSink : IDisposable
    {
        private readonly Socket _socket;
        private readonly Counter _received;
        private readonly TransportMeter.Flow _transportFlow;
        private readonly IDisposable _observation;
        private long _flowBytes;
        private volatile bool _alive = true;
        private Thread _thread;

        public TcpSink(Socket socket, Counter received, int idleMilliseconds, int id = 0,
            TransportMeter meter = null, PacketObservation observer = null, string owner = null)
        {
            _socket = socket;
            _socket.ReceiveTimeout = idleMilliseconds;
            _received = received;
            _transportFlow = meter?.Attach(socket);
            _observation = observer?.RegisterTcp(owner, socket, true);
            Id = id;
        }

        public int Id { get; private set; }
        public long Bytes { get { return Interlocked.Read(ref _flowBytes); } }
        public bool Alive { get { return _alive; } }

        public void Start()
        {
            _thread = new Thread(Run) { IsBackground = true, Name = "bwtest-tcp-recv" };
            _thread.Start();
        }

        private void Run()
        {
            var buffer = new byte[131072];
            try
            {
                while (true)
                {
                    int n = _socket.Receive(buffer);
                    if (n <= 0) { break; }
                    _transportFlow?.AddRx(n);
                    _received.Add(n);
                    Interlocked.Add(ref _flowBytes, n);
                }
            }
            catch (Exception) { }
            finally
            {
                CloseSocket();
                _alive = false;
            }
        }

        private void CloseSocket()
        {
            _transportFlow?.Dispose();
            try { _socket.Shutdown(SocketShutdown.Both); } catch (Exception) { }
            try { _socket.Dispose(); } catch (Exception) { }
            _observation?.Dispose();
        }

        public void Dispose()
        {
            CloseSocket();
            if (_thread != null && _thread.IsAlive) { _thread.Join(2000); }
        }
    }

    public sealed class ControlChannel : IDisposable
    {
        public const int IdleTimeoutSeconds = 30;
        private const int MaxQueued = 16;
        private const string FinishLine = "{\"type\":\"finish\"}";
        private readonly Socket _socket;
        private readonly Queue<string> _lines = new Queue<string>(MaxQueued);
        private readonly Queue<byte[]> _outbound = new Queue<byte[]>(MaxQueued);
        private readonly object _receiveGate = new object();
        private readonly object _sendGate = new object();
        private readonly TransportMeter.Flow _transportFlow;
        private readonly IDisposable _observation;
        private volatile bool _closed;
        private bool _started, _writing, _finishQueued;
        private byte[] _latestRefusal;
        private byte[] _finalLine;
        private TaskCompletionSource<bool> _finalClose;
        private Thread _thread;

        public ControlChannel(Socket socket, TransportMeter meter = null, PacketObservation observer = null, string owner = null)
        {
            _socket = socket;
            _socket.NoDelay = true;
            if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            {
                // The first asynchronous call makes the handle non-blocking before .NET records the change.
                // A Receive in between fails with TimedOut. Switch before the threads start. .NET keeps the handle
                // non-blocking and still waits in Receive.
                _socket.Blocking = false;
                _socket.Blocking = true;
            }
            _transportFlow = meter?.Attach(socket);
            _observation = observer?.RegisterTcp(owner, socket);
        }

        public bool Closed { get { return _closed; } }

        public void Start()
        {
            bool startWriter;
            lock (_sendGate)
            {
                _started = true;
                startWriter = TryStartWriter();
            }
            _thread = new Thread(Run) { IsBackground = true, Name = "bwtest-control" };
            _thread.Start();
            if (startWriter) { _ = WriteAsync(); }
        }

        private void Run()
        {
            var buffer = new byte[8192];
            var line = new List<byte>(256);
            try
            {
                while (!_closed)
                {
                    int n = _socket.Receive(buffer);
                    if (n <= 0) { break; }
                    _transportFlow?.AddRx(n);
                    for (int i = 0; i < n; i++)
                    {
                        if (buffer[i] == (byte)'\n')
                        {
                            lock (_receiveGate)
                            {
                                string message = Encoding.UTF8.GetString(line.ToArray());
                                // Reserve one slot for the finish notice without changing the order of the hello.
                                if (message == FinishLine)
                                {
                                    if (!_finishQueued) { _lines.Enqueue(message); _finishQueued = true; }
                                }
                                else if (_lines.Count < MaxQueued + (_finishQueued ? 1 : 0))
                                {
                                    _lines.Enqueue(message);
                                }
                            }
                            line.Clear();
                        }
                        else if (line.Count < Wire.MaxControlLineBytes)
                        {
                            line.Add(buffer[i]);
                        }
                        else
                        {
                            return;
                        }
                    }
                }
            }
            catch (Exception) { }
            finally { Close(); }
        }

        public string[] ReadLines()
        {
            lock (_receiveGate)
            {
                if (_lines.Count == 0) { return Array.Empty<string>(); }
                var lines = _lines.ToArray();
                _lines.Clear();
                _finishQueued = false;
                return lines;
            }
        }

        public bool Send(string line)
        {
            bool startWriter;
            lock (_sendGate)
            {
                if (_closed || _finalClose != null || _outbound.Count >= MaxQueued) { return false; }
                _outbound.Enqueue(Encoding.UTF8.GetBytes(line + "\n"));
                startWriter = TryStartWriter();
            }
            if (startWriter) { _ = WriteAsync(); }
            return true;
        }

        public bool SendRefusal(string line)
        {
            bool startWriter;
            lock (_sendGate)
            {
                if (_closed || _finalClose != null) { return false; }
                _latestRefusal = Encoding.UTF8.GetBytes(line + "\n");
                startWriter = TryStartWriter();
            }
            if (startWriter) { _ = WriteAsync(); }
            return true;
        }

        public Task SendFinish()
        {
            bool startWriter;
            lock (_sendGate)
            {
                if (_finalClose != null) { return _finalClose.Task; }
                if (_closed) { return Task.CompletedTask; }
                _finalClose = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                _finalLine = Encoding.UTF8.GetBytes(FinishLine + "\n");
                _latestRefusal = null;
                startWriter = TryStartWriter();
            }
            if (startWriter) { _ = WriteAsync(); }
            return _finalClose.Task;
        }

        private bool TryStartWriter()
        {
            if (!_started || _closed || _writing || (_outbound.Count == 0 && _latestRefusal == null && _finalLine == null)) { return false; }
            _writing = true;
            return true;
        }

        private async Task WriteAsync()
        {
            try
            {
                while (true)
                {
                    byte[] bytes;
                    bool final = false;
                    lock (_sendGate)
                    {
                        if (_closed || (_outbound.Count == 0 && _latestRefusal == null && _finalLine == null))
                        {
                            _writing = false;
                            return;
                        }
                        if (_outbound.Count > 0) { bytes = _outbound.Dequeue(); }
                        else if (_finalLine != null)
                        {
                            bytes = _finalLine;
                            _finalLine = null;
                            final = true;
                        }
                        else
                        {
                            bytes = _latestRefusal;
                            _latestRefusal = null;
                        }
                    }
                    Task deadline = null;
                    int offset = 0;
                    while (offset < bytes.Length)
                    {
                        var pending = _socket.SendAsync(new ArraySegment<byte>(bytes, offset, bytes.Length - offset), SocketFlags.None);
                        if (!pending.IsCompleted)
                        {
                            if (deadline == null) { deadline = Task.Delay(TimeSpan.FromSeconds(IdleTimeoutSeconds)); }
                            if (await Task.WhenAny(pending, deadline).ConfigureAwait(false) != pending)
                            {
                                Close();
                                await pending.ConfigureAwait(false);
                                return;
                            }
                        }
                        int sent = await pending.ConfigureAwait(false);
                        if (sent == 0) { Close(); return; }
                        _transportFlow?.AddTx(sent);
                        offset += sent;
                    }
                    if (final)
                    {
                        // Send EOF after the notice and keep receiving until the peer closes.
                        _socket.Shutdown(SocketShutdown.Send);
                        return;
                    }
                }
            }
            catch (Exception) { Close(); }
        }

        public void Close()
        {
            lock (_sendGate)
            {
                if (_closed) { return; }
                _closed = true;
                _outbound.Clear();
                _latestRefusal = null;
                _finalLine = null;
            }
            _transportFlow?.Dispose();
            try { _socket.Shutdown(SocketShutdown.Both); } catch (Exception) { }
            try { _socket.Dispose(); } catch (Exception) { }
            _observation?.Dispose();
            _finalClose?.TrySetResult(true);
        }

        public void Dispose()
        {
            Close();
            if (_thread != null && _thread.IsAlive && _thread != Thread.CurrentThread) { _thread.Join(1000); }
        }
    }

    public sealed class UdpSendProgress
    {
        public long Sent;
        public long InFlight;
    }

    public sealed class UdpSendWindow
    {
        private const long BucketUs = 10000;
        private const long WindowUs = 100000;
        private const int BucketCount = (int)(WindowUs / BucketUs) + 1;
        private readonly long[] _tags = new long[BucketCount];
        private readonly long[] _counts = new long[BucketCount];
        private readonly object _gate = new object();
        private long _nextSequence;

        public UdpSendWindow(long firstSequence) { _nextSequence = firstSequence; }

        public long NextSequence { get { return Interlocked.Read(ref _nextSequence); } }

        public void RecordSent(long sentAt)
        {
            long bucket = sentAt / BucketUs;
            int slot = (int)(bucket % BucketCount);
            lock (_gate)
            {
                if (_tags[slot] != bucket)
                {
                    _tags[slot] = bucket;
                    _counts[slot] = 0;
                }
                _counts[slot]++;
                Interlocked.Increment(ref _nextSequence);
            }
        }

        public UdpSendProgress Snapshot(long nowUs)
        {
            lock (_gate)
            {
                long oldest = Math.Max(0, nowUs - WindowUs) / BucketUs;
                long recent = 0;
                for (int i = 0; i < BucketCount; i++)
                {
                    if (_tags[i] >= oldest) { recent += _counts[i]; }
                }
                return new UdpSendProgress { Sent = _nextSequence, InFlight = recent };
            }
        }
    }

    public sealed class UdpSender : IDisposable
    {
        private readonly Socket _socket;
        private readonly EndPoint _target;
        private readonly ulong _token;
        private readonly ulong _key;
        private readonly int _size;
        private readonly Counter _bytes;
        private readonly RxStream _returnStream;
        private readonly CancellationTokenSource _cancel = new CancellationTokenSource();
        private readonly UdpSendWindow _sendWindow;
        private long _dropped;
        private double _rate;
        private Thread _thread;

        public UdpSender(Socket socket, EndPoint target, ulong token, ulong key, int size, double packetsPerSecond, long firstSequence, Counter bytes, RxStream returnStream)
        {
            _socket = socket;
            _target = target;
            _token = token;
            _key = key;
            _size = Math.Max(Wire.HeaderSize, size);
            _rate = packetsPerSecond;
            _sendWindow = new UdpSendWindow(firstSequence);
            _bytes = bytes;
            _returnStream = returnStream;
        }

        public double PacketsPerSecond
        {
            get { return Volatile.Read(ref _rate); }
            set { Volatile.Write(ref _rate, value); }
        }

        public long NextSequence { get { return _sendWindow.NextSequence; } }
        public UdpSendProgress GetSendProgress() { return _sendWindow.Snapshot(Wire.NowMicroseconds()); }
        public long Dropped { get { return Interlocked.Read(ref _dropped); } }

        public void Start(double echoTrackingRate = 0)
        {
            if (_returnStream != null) { _returnStream.EnableEchoTracking(Math.Max(echoTrackingRate, PacketsPerSecond)); }
            _thread = new Thread(Run) { IsBackground = true, Name = "bwtest-udp-send" };
            _thread.Start();
        }

        private void Run()
        {
            var packet = new byte[_size];
            BinaryPrimitives.WriteUInt32BigEndian(new Span<byte>(packet, 0, 4), Wire.Magic);
            BinaryPrimitives.WriteUInt64BigEndian(new Span<byte>(packet, 4, 8), _token);
            BinaryPrimitives.WriteUInt64BigEndian(new Span<byte>(packet, 12, 8), _key);
            var clock = Stopwatch.StartNew();
            double last = 0;
            double due = 1;
            while (!_cancel.IsCancellationRequested)
            {
                double rate = PacketsPerSecond;
                double now = clock.Elapsed.TotalSeconds;

                due = Math.Min(due + (now - last) * rate, Math.Max(1.0, rate * 0.05));
                last = now;
                while (due >= 1 && !_cancel.IsCancellationRequested)
                {
                    long sequence = _sendWindow.NextSequence;
                    BinaryPrimitives.WriteUInt64BigEndian(new Span<byte>(packet, 20, 8), (ulong)sequence);
                    long echoTime = 0, echoReceived = 0;
                    if (_returnStream != null) { _returnStream.GetEcho(out echoTime, out echoReceived); }
                    long sentAt = Wire.NowMicroseconds();
                    BinaryPrimitives.WriteInt64BigEndian(new Span<byte>(packet, 28, 8), sentAt);
                    BinaryPrimitives.WriteInt64BigEndian(new Span<byte>(packet, 36, 8), echoTime);
                    BinaryPrimitives.WriteInt64BigEndian(new Span<byte>(packet, 44, 8), echoTime == 0 ? 0 : sentAt - echoReceived);
                    try
                    {
                        _socket.SendTo(packet, _target);
                        if (_returnStream != null) { _returnStream.RecordSent(sentAt); }
                        _bytes.Add(packet.Length);
                        _sendWindow.RecordSent(Wire.NowMicroseconds());
                    }
                    catch (SocketException) { Interlocked.Increment(ref _dropped); }
                    catch (ObjectDisposedException) { return; }
                    due -= 1;
                }
                double gap = rate > 0 ? (1 - due) / rate : 0.05;

                if (gap > 0.002 || rate < 20000)
                {
                    _cancel.Token.WaitHandle.WaitOne(TimeSpan.FromSeconds(Math.Max(0.001, Math.Min(gap, 0.05))));
                }
                else
                {
                    Thread.Yield();
                }
            }
        }

        public void Dispose()
        {
            _cancel.Cancel();
            if (_thread != null) { _thread.Join(2000); }
            if (_returnStream != null) { _returnStream.DisableEchoTracking(); }
        }
    }

    public sealed class RxStream
    {
        private const int Window = 4096;
        private const long DriftBucketUs = 10000000;
        private const int DriftBuckets = 12;
        private readonly ulong[] _seen = new ulong[Window / 64];
        private readonly bool _fromZero;
        private bool _started;
        private ulong _first;
        private ulong _max;

        private long _lastTxTime, _lastReceive;
        private double _lastTransit, _jitterUs;
        private bool _haveJitter;
        private readonly long[] _minimumAt = new long[DriftBuckets];
        private readonly double[] _minimumTransit = new double[DriftBuckets];
        private long[] _sentTimes;
        private int _sentWrite, _sentCount;
        private long _lastEcho;
        private int _rttCount;
        private double _rttSumMs, _rttMinMs, _rttMaxMs;

        public RxStream(ulong key, string source) : this(key, source, false) { }

        public RxStream(ulong key, string source, bool fromZero)
        {
            Key = key;
            Source = source;
            _fromZero = fromZero;
        }

        public ulong Key { get; private set; }
        public string Source { get; private set; }
        public long Received { get; private set; }
        public long Bytes { get; private set; }
        public long PayloadBytes { get; private set; }
        public long Duplicates { get; private set; }
        public long Late { get; private set; }
        public long Expected { get { return _started ? (long)(_max - _first + 1) : 0; } }

        public void Accept(ulong sequence, int length)
        {
            AcceptPacket(sequence, length);
        }

        private bool AcceptPacket(ulong sequence, int length)
        {
            if (_fromZero && sequence >= (ulong)long.MaxValue) { return false; }
            Bytes += length;
            if (!_fromZero && _started && sequence > _max && sequence - _max > (1UL << 32))
            {

                _started = false;
            }
            if (!_started)
            {
                _started = true;
                _first = _fromZero ? 0 : sequence;
                _max = sequence;
                Array.Clear(_seen, 0, _seen.Length);
                Mark(sequence);
                Received++;
                PayloadBytes += Math.Max(0, length - Wire.HeaderSize);
                return true;
            }
            if (sequence > _max)
            {
                ulong advance = sequence - _max;
                if (advance >= Window)
                {
                    Array.Clear(_seen, 0, _seen.Length);
                }
                else
                {
                    for (ulong offset = 1; offset <= advance; offset++) { Unmark(_max + offset); }
                }
                _max = sequence;
                Mark(sequence);
                Received++;
                PayloadBytes += Math.Max(0, length - Wire.HeaderSize);
                return true;
            }
            if (sequence < _first || _max - sequence >= Window)
            {
                Late++;
                return false;
            }
            if (IsMarked(sequence))
            {
                Duplicates++;
                return false;
            }
            Mark(sequence);
            Received++;
            PayloadBytes += Math.Max(0, length - Wire.HeaderSize);
            return true;
        }

        public void EnableEchoTracking(double packetsPerSecond)
        {

            int capacity = (int)Math.Max(64, Math.Min(131072, Math.Ceiling(packetsPerSecond * 6)));
            lock (this)
            {
                _sentTimes = new long[capacity];
                _sentWrite = _sentCount = 0;
                _lastEcho = 0;
            }
        }

        public void DisableEchoTracking()
        {
            lock (this)
            {
                _sentTimes = null;
                _sentWrite = _sentCount = 0;
            }
        }

        public void GetEcho(out long txTime, out long receivedAt)
        {
            lock (this)
            {
                txTime = _lastTxTime;
                receivedAt = _lastReceive;
            }
        }

        public void RecordSent(long sentAt)
        {
            lock (this)
            {
                if (_sentTimes == null) { return; }
                int length = _sentTimes.Length;
                if (_sentCount > 0 && sentAt <= _sentTimes[(_sentWrite + length - 1) % length]) { return; }
                _sentTimes[_sentWrite] = sentAt;
                _sentWrite = (_sentWrite + 1) % length;
                if (_sentCount < length) { _sentCount++; }
            }
        }

        private bool WasSent(long echoTime)
        {
            if (_sentCount == 0) { return false; }
            int length = _sentTimes.Length;
            int first = (_sentWrite + length - _sentCount) % length;
            int low = 0, high = _sentCount - 1;
            while (low <= high)
            {
                int middle = low + (high - low) / 2;
                long sentAt = _sentTimes[(first + middle) % length];
                if (sentAt == echoTime) { return true; }
                if (sentAt < echoTime) { low = middle + 1; }
                else { high = middle - 1; }
            }
            return false;
        }

        public void AcceptTimed(ulong sequence, int length, long txTime, long echoTime, long echoHold, long receivedAt)
        {
            lock (this)
            {
                if (!AcceptPacket(sequence, length) || txTime <= 0) { return; }
                double transit = receivedAt - (double)txTime;
                if (_lastTxTime != 0)
                {

                    double variation = Math.Abs(transit - _lastTransit);
                    if (variation <= Wire.MaxJitterMilliseconds * 1000.0)
                    {
                        _jitterUs += (variation - _jitterUs) / 16;
                        _haveJitter = true;
                    }
                }
                _lastTransit = transit;
                _lastTxTime = txTime;
                _lastReceive = receivedAt;
                long bucket = receivedAt / DriftBucketUs;
                int slot = (int)(bucket % DriftBuckets);
                if (_minimumAt[slot] == 0 || _minimumAt[slot] / DriftBucketUs != bucket || transit < _minimumTransit[slot])
                {
                    _minimumAt[slot] = receivedAt;
                    _minimumTransit[slot] = transit;
                }

                if (echoTime <= _lastEcho || echoTime > receivedAt || echoHold < 0 || echoHold > Wire.MaxRttMicroseconds) { return; }
                long rtt = receivedAt - echoTime - echoHold;
                if (rtt < 0 || rtt > Wire.MaxRttMicroseconds || !WasSent(echoTime)) { return; }
                double ms = rtt / 1000.0;
                _lastEcho = echoTime;
                _rttSumMs += ms;
                _rttMinMs = _rttCount == 0 ? ms : Math.Min(_rttMinMs, ms);
                _rttMaxMs = _rttCount == 0 ? ms : Math.Max(_rttMaxMs, ms);
                _rttCount++;
            }
        }

        private double? GetDriftPpm()
        {
            int oldest = -1, newest = -1;
            long currentBucket = _lastReceive / DriftBucketUs;
            for (int i = 0; i < DriftBuckets; i++)
            {
                if (_minimumAt[i] == 0 || currentBucket - _minimumAt[i] / DriftBucketUs >= DriftBuckets) { continue; }
                if (oldest < 0 || _minimumAt[i] < _minimumAt[oldest]) { oldest = i; }
                if (newest < 0 || _minimumAt[i] > _minimumAt[newest]) { newest = i; }
            }
            if (oldest < 0 || _minimumAt[newest] - _minimumAt[oldest] < 60000000) { return null; }
            return (_minimumTransit[newest] - _minimumTransit[oldest]) * 1000000.0 / (_minimumAt[newest] - _minimumAt[oldest]);
        }

        public RxSnapshot TakeSnapshot()
        {
            lock (this)
            {
                var snapshot = new RxSnapshot
                {
                    Key = Key, Source = Source, Received = Received, Expected = Expected, Bytes = Bytes,
                    Datagrams = Received + Duplicates + Late,
                    PayloadBytes = PayloadBytes,
                    RttCount = _rttCount, RttSumMs = _rttSumMs,
                    RttMsMin = _rttCount > 0 ? (double?)_rttMinMs : null,
                    RttMsMax = _rttCount > 0 ? (double?)_rttMaxMs : null,
                    JitterMs = _haveJitter ? (double?)(_jitterUs / 1000.0) : null,
                    DriftPpm = GetDriftPpm(), LastReceive = _lastReceive
                };
                _rttCount = 0;
                _rttSumMs = 0;
                return snapshot;
            }
        }

        private void Mark(ulong sequence) { int bit = (int)(sequence % Window); _seen[bit >> 6] |= 1UL << (bit & 63); }
        private void Unmark(ulong sequence) { int bit = (int)(sequence % Window); _seen[bit >> 6] &= ~(1UL << (bit & 63)); }
        private bool IsMarked(ulong sequence) { int bit = (int)(sequence % Window); return (_seen[bit >> 6] & (1UL << (bit & 63))) != 0; }
    }

    public sealed class RxSnapshot
    {
        public ulong Key;
        public string Source;
        public long Received;
        public long Expected;
        public long Datagrams;
        public long Bytes;
        public long PayloadBytes;
        public int RttCount;
        public double RttSumMs;
        public double? RttMsMin;
        public double? RttMsMax;
        public double? JitterMs;
        public double? DriftPpm;
        public long LastReceive;
    }

    public sealed class UdpReceiver : IDisposable
    {
        private const int MaxStreams = 1024;
        private const long MulticastIdleUs = 300000000;
        private readonly Socket _socket;
        private readonly HashSet<ulong> _tokens;
        private readonly ulong _ignoreKey;
        private readonly bool _multicast;
        private IPAddress _multicastGroup;
        private int _multicastInterface;
        private readonly Dictionary<(ulong, IPAddress, int), RxStream> _peers = new Dictionary<(ulong, IPAddress, int), RxStream>();
        private readonly Dictionary<(ulong, IPAddress), (RxStream Stream, long Seen)> _sources = new Dictionary<(ulong, IPAddress), (RxStream, long)>();
        private readonly object _gate = new object();
        private volatile bool _stop;
        private long _rejected;
        private Thread _thread;

        public UdpReceiver(Socket socket, ulong[] tokens, ulong ignoreKey, bool multicast)
        {
            _socket = socket;
            _tokens = new HashSet<ulong>(tokens);
            _ignoreKey = ignoreKey;
            _multicast = multicast;
        }

        public long Rejected { get { return Interlocked.Read(ref _rejected); } }

        public void Start()
        {
            _thread = new Thread(Run) { IsBackground = true, Name = "bwtest-udp-recv" };
            _thread.Start();
        }

        public void SetMulticastDestination(IPAddress group, int interfaceIndex)
        {
            _multicastGroup = new IPAddress(group.GetAddressBytes());
            _multicastInterface = interfaceIndex;
            var level = group.AddressFamily == AddressFamily.InterNetworkV6 ? SocketOptionLevel.IPv6 : SocketOptionLevel.IP;
            _socket.SetSocketOption(level, SocketOptionName.PacketInformation, true);
        }

        public bool MatchesMulticastDestination(IPAddress address, int interfaceIndex)
        {
            return _multicastGroup != null && _multicastGroup.Equals(address)
                && (_multicastInterface == 0 || _multicastInterface == interfaceIndex);
        }

        private IPAddress SocketAddress(IPAddress address)
        {
            return _socket.AddressFamily == AddressFamily.InterNetworkV6 && address.AddressFamily == AddressFamily.InterNetwork
                ? address.MapToIPv6() : address;
        }

        private static string AddressText(IPAddress address)
        {
            return (address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address).ToString();
        }

        public RxStream RegisterPeer(ulong key, IPAddress address, int port, RxStream previous)
        {
            var endpoint = (key, SocketAddress(address), port);
            lock (_gate)
            {
                RxStream stream;
                if (_peers.TryGetValue(endpoint, out stream)) { return stream; }
                stream = previous ?? new RxStream(key, AddressText(address), true);
                _peers[endpoint] = stream;
                return stream;
            }
        }

        public void UnregisterPeer(ulong key, IPAddress address, int port, RxStream stream)
        {
            var endpoint = (key, SocketAddress(address), port);
            lock (_gate)
            {
                RxStream current;
                if (_peers.TryGetValue(endpoint, out current) && current == stream) { _peers.Remove(endpoint); }
            }
        }

        public RxStream FindPeerStream(ulong key, IPAddress address, int port)
        {
            var endpoint = (key, SocketAddress(address), port);
            lock (_gate)
            {
                RxStream stream;
                return _peers.TryGetValue(endpoint, out stream) ? stream : null;
            }
        }

        public RxStream GetMulticastStream(ulong key, IPAddress address, long nowUs)
        {
            var source = (key, address);
            lock (_gate)
            {
                (RxStream Stream, long Seen) entry;
                if (!_sources.TryGetValue(source, out entry))
                {
                    if (_sources.Count >= MaxStreams) { return null; }
                    entry.Stream = new RxStream(key, AddressText(address));
                }
                _sources[source] = (entry.Stream, nowUs);
                return entry.Stream;
            }
        }

        private void Run()
        {
            var buffer = new byte[65536];
            var any = new IPEndPoint(_socket.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
            while (!_stop)
            {
                EndPoint remote = any;
                int length;
                long receivedAt;
                try
                {
                    if (_multicast)
                    {
                        SocketFlags flags = SocketFlags.None;
                        IPPacketInformation packet;
                        length = _socket.ReceiveMessageFrom(buffer, 0, buffer.Length, ref flags, ref remote, out packet);
                        if (!MatchesMulticastDestination(packet.Address, packet.Interface)) { continue; }
                    }
                    else { length = _socket.ReceiveFrom(buffer, ref remote); }
                    receivedAt = Wire.NowMicroseconds();
                }
                catch (SocketException e)
                {
                    if (e.SocketErrorCode != SocketError.TimedOut && e.SocketErrorCode != SocketError.ConnectionReset) { Thread.Sleep(1); }
                    continue;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
                if (length < Wire.HeaderSize || BinaryPrimitives.ReadUInt32BigEndian(new ReadOnlySpan<byte>(buffer, 0, 4)) != Wire.Magic)
                {
                    Interlocked.Increment(ref _rejected);
                    continue;
                }
                ulong token = BinaryPrimitives.ReadUInt64BigEndian(new ReadOnlySpan<byte>(buffer, 4, 8));
                ulong key = BinaryPrimitives.ReadUInt64BigEndian(new ReadOnlySpan<byte>(buffer, 12, 8));
                ulong sequence = BinaryPrimitives.ReadUInt64BigEndian(new ReadOnlySpan<byte>(buffer, 20, 8));
                if (!_tokens.Contains(token) || key == _ignoreKey)
                {
                    Interlocked.Increment(ref _rejected);
                    continue;
                }
                var endpoint = (IPEndPoint)remote;
                var stream = _multicast ? GetMulticastStream(key, endpoint.Address, receivedAt)
                    : FindPeerStream(key, endpoint.Address, endpoint.Port);
                if (stream == null) { Interlocked.Increment(ref _rejected); continue; }
                long txTime = BinaryPrimitives.ReadInt64BigEndian(new ReadOnlySpan<byte>(buffer, 28, 8));
                long echoTime = _multicast ? 0 : BinaryPrimitives.ReadInt64BigEndian(new ReadOnlySpan<byte>(buffer, 36, 8));
                long echoHold = _multicast ? 0 : BinaryPrimitives.ReadInt64BigEndian(new ReadOnlySpan<byte>(buffer, 44, 8));
                stream.AcceptTimed(sequence, length, txTime, echoTime, echoHold, receivedAt);
            }
        }

        public RxSnapshot[] Snapshot(long nowUs)
        {
            var streams = new List<RxStream>();
            lock (_gate)
            {
                var expired = new List<(ulong, IPAddress)>();
                foreach (var source in _sources)
                {
                    if (nowUs - source.Value.Seen >= MulticastIdleUs) { expired.Add(source.Key); }
                    else { streams.Add(source.Value.Stream); }
                }
                foreach (var source in expired) { _sources.Remove(source); }
            }
            var result = new RxSnapshot[streams.Count];
            for (int i = 0; i < streams.Count; i++)
            {
                result[i] = streams[i].TakeSnapshot();
            }
            return result;
        }

        public void Dispose()
        {
            _stop = true;
            if (_thread != null) { _thread.Join(2000); }
        }
    }

    public sealed class PlotSegment
    {
        public double[] T;
        public double[] Lo;
        public double[] Mid;
        public double[] Hi;
    }

    public struct StreamCountSpan
    {
        public double Start { get; set; }
        public double End { get; set; }
        public int Count { get; set; }
        public string State { get; set; }
    }

    public static class OutputFile
    {
        [StructLayout(LayoutKind.Explicit, Size = 256)]
        private struct LinuxStat
        {
            [FieldOffset(0)] public uint Mask;
            [FieldOffset(16)] public uint Links;
            [FieldOffset(28)] public ushort Mode;
            [FieldOffset(32)] public ulong Inode;
            [FieldOffset(136)] public uint DeviceMajor;
            [FieldOffset(140)] public uint DeviceMinor;
        }

        [StructLayout(LayoutKind.Explicit, Size = 52)]
        private struct WindowsFileInfo
        {
            [FieldOffset(0)] public uint Attributes;
            [FieldOffset(40)] public uint Links;
        }

        [DllImport("libc", SetLastError = true)]
        private static extern int open(string path, int flags, uint mode);
        [DllImport("libc", SetLastError = true)]
        private static extern int statx(SafeFileHandle fd, string path, int flags, uint mask, out LinuxStat stat);
        [DllImport("libc", SetLastError = true, EntryPoint = "statx")]
        private static extern int statPath(int fd, string path, int flags, uint mask, out LinuxStat stat);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security,
            uint disposition, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle file, out WindowsFileInfo info);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetFileInformationByHandle(SafeFileHandle file, int kind, ref byte info, uint size);

        private sealed class LinuxRecordingLock : FileStream
        {
            private string path;
            private LinuxStat identity;

            public LinuxRecordingLock(string descriptor, string path)
                : base(descriptor, FileMode.Open, FileAccess.ReadWrite, FileShare.None, 1)
            {
                if (statx(SafeFileHandle, "", 0x1000, 0x104, out identity) != 0 ||
                    (identity.Mask & 0x104) != 0x104 || identity.Links != 1)
                {
                    Dispose();
                    throw new IOException("Recording lock was replaced: " + path);
                }
                this.path = path;
            }

            protected override void Dispose(bool disposing)
            {
                try
                {
                    string owned = Interlocked.Exchange(ref path, null);
                    if (disposing && owned != null && statPath(-100, owned, 0x100, 0x100, out var current) == 0 &&
                        current.Inode == identity.Inode && current.DeviceMajor == identity.DeviceMajor &&
                        current.DeviceMinor == identity.DeviceMinor)
                        File.Delete(owned);
                }
                finally { base.Dispose(disposing); }
            }
        }

        private static IOException OpenError(string path)
        {
            return new IOException("Cannot open " + path, new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error()));
        }

        public static FileStream Open(string path, bool write, bool exclusive, bool createNew = false)
        {
            bool windows = RuntimeInformation.IsOSPlatform(OSPlatform.Windows);
            SafeFileHandle handle;
            if (windows)
            {
                const uint openReparsePoint = 0x00200000;
                handle = CreateFileW(Path.GetFullPath(path), exclusive ? 0xc0010000u : write ? 0xc0000000u : 0x80000000u,
                    exclusive ? 0u : 1u, IntPtr.Zero, createNew ? 1u : write ? 4u : 3u, openReparsePoint, IntPtr.Zero);
            }
            else
            {
                var arch = RuntimeInformation.ProcessArchitecture;
                int noFollow = arch == Architecture.Arm || arch == Architecture.Arm64 ? 0x8000 : 0x20000;
                const int closeOnExec = 0x80000, nonBlock = 0x800, createReadWrite = 0x42;
                int fd = open(path, noFollow | closeOnExec | nonBlock | (write ? createReadWrite : 0) | (createNew ? 0x80 : 0), 438);
                handle = new SafeFileHandle((IntPtr)fd, true);
            }
            try
            {
                if (handle.IsInvalid)
                {
                    int error = Marshal.GetLastWin32Error();
                    if (createNew && (windows ? error == 80 || error == 183 ||
                        ((error == 5 || error == 32) && File.Exists(path)) : error == 17)) return null;
                    if (!write && (error == 2 || (windows && error == 3))) { handle.Dispose(); return null; }
                    throw OpenError(path);
                }
                bool regular;
                if (windows)
                {
                    if (!GetFileInformationByHandle(handle, out var info)) throw OpenError(path);
                    regular = (info.Attributes & (0x400 | 0x10 | 0x40)) == 0 && info.Links == 1;
                }
                else
                {
                    const uint typeAndLinks = 5;
                    if (statx(handle, "", 0x1000, typeAndLinks, out var info) != 0) throw OpenError(path);
                    regular = (info.Mask & typeAndLinks) == typeAndLinks && (info.Mode & 0xf000) == 0x8000 && info.Links == 1;
                }
                if (!regular) throw new IOException("Expected a regular file with a single link at " + path);
                var access = write ? FileAccess.ReadWrite : FileAccess.Read;
                if (windows)
                {
                    byte deleteOnClose = 1;
                    if (exclusive && !SetFileInformationByHandle(handle, 4, ref deleteOnClose, 1)) throw OpenError(path);
                    return new FileStream(handle, access);
                }
                string descriptor = "/proc/self/fd/" + handle.DangerousGetHandle();
                var file = exclusive ? new LinuxRecordingLock(descriptor, path) :
                    new FileStream(descriptor, FileMode.Open, access, FileShare.Read, 1);
                handle.Dispose();
                return file;
            }
            catch { handle.Dispose(); throw; }
        }
    }

    public sealed class CsvFile : IDisposable
    {
        private readonly FileStream file;
        private readonly FileStream writerLock;
        private long committed;
        private bool interrupted;

        public string FilePath { get; }
        public long CommittedLength { get { return committed; } }

        public CsvFile(string path, string header) : this(path, header, null) { }

        public CsvFile(string path, string header, FileStream reservation)
        {
            FilePath = path;
            writerLock = reservation ?? OutputFile.Open(path + ".lock", true, true);
            try
            {
                file = OutputFile.Open(path, true, false);
                committed = file.Length;
                if (committed == 0) { WriteLine(header); }
                else
                {
                    using (var reader = new StreamReader(file, Encoding.UTF8, true, 4096, true))
                    {
                        var chars = new char[header.Length];
                        int read = reader.ReadBlock(chars, 0, chars.Length);
                        int terminator = reader.Read();
                        if (read != chars.Length || (terminator != -1 && terminator != '\r' && terminator != '\n') ||
                            !string.Equals(new string(chars), header, StringComparison.OrdinalIgnoreCase))
                            throw new InvalidDataException(path + " already exists with different columns. The current columns include the inbound and outbound measurement layers. Move the file or choose another -OutputPath or -OutputPrefix.");
                    }
                    file.Position = committed - 1;
                    if (file.ReadByte() != 10) { WriteLine(""); }
                }
            }
            catch { Dispose(); throw; }
        }

        private void Rollback()
        {
            if (!interrupted) return;
            file.SetLength(committed);
            file.Position = committed;
            interrupted = false;
        }

        public void WriteLine(string line)
        {
            Rollback();
            byte[] bytes = Encoding.UTF8.GetBytes(line + "\n");
            interrupted = true;
            file.Write(bytes, 0, bytes.Length);
            file.Flush();
            committed += bytes.Length;
            interrupted = false;
        }

        public void Dispose()
        {
            try { Rollback(); }
            finally
            {
                try { file?.Dispose(); }
                finally { writerLock?.Dispose(); }
            }
        }
    }

    public sealed class PlotSeries
    {
        public const int ColumnCount = 23;
        private readonly List<double> _t = new List<double>();
        private readonly List<double>[] _columns = new List<double>[ColumnCount];
        private readonly bool[] _hasData = new bool[ColumnCount];
        private readonly List<StreamCountSpan> _streams = new List<StreamCountSpan>();
        private readonly object _gate = new object();

        public PlotSeries(string name)
        {
            XmlConvert.VerifyXmlChars(name);
            if (string.IsNullOrEmpty(name) || name.IndexOfAny(new[] { ',', '\r', '\n' }) >= 0 || name.Contains("]]>"))
                throw new FormatException("Invalid plot series name");
            Name = name;
            for (int i = 0; i < ColumnCount; i++) { _columns[i] = new List<double>(); }
        }

        public string Name { get; private set; }
        public int Count { get { return _t.Count; } }
        public double FirstTime { get { return _t.Count > 0 ? _t[0] : double.NaN; } }
        public double LastTime { get { return _t.Count > 0 ? _t[_t.Count - 1] : double.NaN; } }

        public StreamCountSpan[] StreamCounts { get { lock (_gate) { return _streams.ToArray(); } } }
        public bool HasStreamCounts { get { lock (_gate) { return _streams.Count > 0; } } }

        public void RecordStreams(double start, double end, int count, string state)
        {
            TryRecordStreams(start, end, count, state, true);
        }

        public int TryRecordStreams(double start, double end, int count, string state, bool allowNew)
        {
            if (!double.IsFinite(start) || !double.IsFinite(end) || end <= start || count < 0 ||
                (state != "adapting" && state != "steady"))
                throw new ArgumentException("Invalid TCP stream interval");
            lock (_gate)
            {
                if (_streams.Count > 0)
                {
                    int last = _streams.Count - 1;
                    var previous = _streams[last];
                    if (start < previous.End) throw new ArgumentException("Overlapping TCP stream intervals");
                    if (start == previous.End && previous.Count == count && previous.State == state)
                    {
                        previous.End = end;
                        _streams[last] = previous;
                        return 0;
                    }
                }
                if (!allowNew) return -1;
                _streams.Add(new StreamCountSpan { Start = start, End = end, Count = count, State = state });
                return 1;
            }
        }

        public bool Add(double time, double[] values)
        {
            if (values == null || values.Length != ColumnCount) { throw new ArgumentException("expected " + ColumnCount + " values"); }
            lock (_gate)
            {
                if (_t.Count > 0 && time <= _t[_t.Count - 1]) { return false; }
                _t.Add(time);
                for (int i = 0; i < ColumnCount; i++)
                {
                    _columns[i].Add(values[i]);
                    if (!double.IsNaN(values[i])) { _hasData[i] = true; }
                }
                return true;
            }
        }

        public PlotSeries Copy()
        {
            var copy = new PlotSeries(Name);
            lock (_gate)
            {
                copy._t.AddRange(_t);
                copy._streams.AddRange(_streams);
                for (int i = 0; i < ColumnCount; i++) { copy._columns[i].AddRange(_columns[i]); }
                Array.Copy(_hasData, copy._hasData, ColumnCount);
            }
            return copy;
        }

        public double Value(int row, int column) { return _columns[column][row]; }
        public double Time(int row) { return _t[row]; }

        public int FindExceptionalPeak(int column)
        {
            int count = 0, peak = -1;
            double mean = 0, squaredDeviations = 0;
            var values = _columns[column];
            for (int i = 0; i < values.Count; i++)
            {
                double value = values[i];
                if (!double.IsFinite(value)) continue;
                if (peak < 0 || value > values[peak]) peak = i;
                double delta = value - mean;
                mean += delta / ++count;
                squaredDeviations += delta * (value - mean);
            }
            return count > 1 && values[peak] - mean > 2 * Math.Sqrt(squaredDeviations / count) ? peak : -1;
        }
        public bool HasData(int column) { return _hasData[column]; }

        public void WriteRows(StringBuilder builder)
        {
            for (int r = 0; r < _t.Count; r++)
            {
                if (r > 0 && r % 256 == 0) builder.Append("]]><![CDATA[");
                builder.Append(Name).Append(',').Append(_t[r].ToString("R", CultureInfo.InvariantCulture));
                for (int i = 0; i < ColumnCount; i++)
                {
                    builder.Append(',');
                    double v = _columns[i][r];
                    if (!double.IsNaN(v))
                    {
                        string format = i < 6 || i >= 17 ? "0" : i < 12 ? "R" : "0.####";
                        builder.Append(v.ToString(format, CultureInfo.InvariantCulture));
                    }
                }
                builder.Append('\n');
            }
        }

        public sealed class History
        {
            public double Interval { get; internal set; }
            public Dictionary<string, PlotSeries> Series { get; } = new Dictionary<string, PlotSeries>(StringComparer.Ordinal);
            public string Layers { get; internal set; }
            public string Streams { get; internal set; }
        }

        public static History ReadHistory(Stream input, string columns, double interval)
        {
            var result = new History();
            long budget = Math.Max(1L << 20, GC.GetGCMemoryInfo().TotalAvailableMemoryBytes / 8);
            var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null,
                MaxCharactersInDocument = budget };
            using var xml = XmlReader.Create(input, settings);
            if (xml.MoveToContent() != XmlNodeType.Element || xml.LocalName != "svg")
                throw new InvalidDataException("This isn't a bandwidth test plot");
            var seen = new HashSet<string>();
            var chunk = new char[4096];
            var value = new StringBuilder();
            int lines = 0;
            long remaining = budget;
            void ReadRow(string line)
            {
                if (++lines == 1)
                {
                    if (line.StartsWith("bwtest-plot v1 ")) throw new InvalidDataException("v1 plot has no timing columns");
                    if (line.StartsWith("bwtest-plot v2 ") || line.StartsWith("bwtest-plot v3 "))
                        throw new InvalidDataException("v2/v3 plots store application rates");
                    const string prefix = "bwtest-plot v4 interval=";
                    if (!line.StartsWith(prefix, StringComparison.Ordinal) || !double.TryParse(line.Substring(prefix.Length),
                        NumberStyles.Float, CultureInfo.InvariantCulture, out double saved))
                        throw new InvalidDataException("Unknown bandwidth test plot format");
                    if (!double.IsFinite(saved) || saved < 0.1 || saved > 86400) throw new InvalidDataException("Invalid saved plot interval");
                    if (!double.IsNaN(interval) && saved != interval) throw new InvalidDataException("Saved interval is " + saved + "s, not " + interval + "s");
                    result.Interval = saved;
                    return;
                }
                if (lines == 2)
                {
                    if (line != columns) throw new InvalidDataException("Incompatible bandwidth test plot columns");
                    return;
                }
                if (line.Length == 0) return;
                remaining -= 512;
                if (remaining < 0) throw new InvalidDataException("Plot history exceeds the resume memory budget");
                var fields = line.Split(',');
                if (fields.Length != ColumnCount + 2) throw new FormatException("Wrong number of fields in plot row " + lines);
                double time = double.Parse(fields[1], NumberStyles.Float, CultureInfo.InvariantCulture);
                var values = new double[ColumnCount];
                for (int i = 0; i < ColumnCount; i++)
                {
                    var field = fields[i + 2];
                    values[i] = field.Length == 0 ? double.NaN : double.Parse(field, NumberStyles.Float, CultureInfo.InvariantCulture);
                }
                PlotSeries series;
                if (!result.Series.TryGetValue(fields[0], out series))
                {
                    remaining -= 2048 + 2L * fields[0].Length;
                    series = new PlotSeries(fields[0]);
                    result.Series.Add(fields[0], series);
                }
                if (!double.IsFinite(time) || !series.Add(time, values))
                {
                    throw new FormatException("invalid or out-of-order timestamp at data row " + lines);
                }
            }
            while (xml.Read())
            {
                if (xml.NodeType != XmlNodeType.Element || xml.Depth != 1 || xml.LocalName != "metadata") continue;
                string id = xml.GetAttribute("id");
                if (id != "bwtest-data" && id != "bwtest-streams" && id != "bwtest-layers") continue;
                if (!seen.Add(id) || xml.IsEmptyElement) throw new InvalidDataException("Invalid " + id + " metadata");
                value.Clear();
                bool rows = id == "bwtest-data";
                while (xml.Read() && xml.NodeType != XmlNodeType.EndElement)
                {
                    if (xml.NodeType != XmlNodeType.CDATA && xml.NodeType != XmlNodeType.Text)
                        throw new InvalidDataException("Unexpected markup in " + id);
                    int count;
                    while ((count = xml.ReadValueChunk(chunk, 0, chunk.Length)) > 0)
                    {
                        if (!rows)
                        {
                            remaining -= count * 16L;
                            if (remaining < 0) throw new InvalidDataException("Plot metadata exceeds the resume memory budget");
                            value.Append(chunk, 0, count);
                            continue;
                        }
                        int start = 0;
                        while (start < count)
                        {
                            int end = Array.IndexOf(chunk, '\n', start, count - start);
                            value.Append(chunk, start, (end < 0 ? count : end) - start);
                            if (value.Length > 16384) throw new InvalidDataException("Plot row too long");
                            if (end < 0) break;
                            ReadRow(value.ToString().TrimEnd('\r'));
                            value.Clear();
                            start = end + 1;
                        }
                    }
                }
                if (rows && value.Length > 0) ReadRow(value.ToString().TrimEnd('\r'));
                else if (id == "bwtest-streams") result.Streams = value.ToString();
                else if (id == "bwtest-layers") result.Layers = value.ToString();
            }
            if (!seen.Contains("bwtest-data")) throw new InvalidDataException("This isn't a bandwidth test plot");
            if (lines < 2 || result.Streams == null || result.Layers == null)
                throw new InvalidDataException("Missing bandwidth test plot metadata");
            return result;
        }

        public PlotSegment[] Reduce(int lo, int mid, int hi, double gapSeconds, double t0, double t1, int columns)
        {
            var segments = new List<PlotSegment>();
            var st = new List<double>();
            var sl = new List<double>();
            var sm = new List<double>();
            var sh = new List<double>();
            double span = Math.Max(t1 - t0, 1e-9);
            int column = int.MinValue;
            double sumT = 0, sumMid = 0, minLo = 0, maxHi = 0;
            int count = 0;
            double previous = double.NaN;

            void FlushColumn()
            {
                if (count == 0) { return; }
                st.Add(sumT / count);
                sm.Add(sumMid / count);
                sl.Add(minLo);
                sh.Add(maxHi);
                count = 0;
                sumT = 0;
                sumMid = 0;
            }

            void FlushSegment()
            {
                FlushColumn();
                if (st.Count > 0)
                {
                    segments.Add(new PlotSegment { T = st.ToArray(), Lo = sl.ToArray(), Mid = sm.ToArray(), Hi = sh.ToArray() });
                }
                st.Clear();
                sl.Clear();
                sm.Clear();
                sh.Clear();
                column = int.MinValue;
            }

            var cl = _columns[lo];
            var cm = _columns[mid];
            var ch = _columns[hi];
            for (int r = 0; r < _t.Count; r++)
            {
                double t = _t[r];
                double m = cm[r];
                if (double.IsNaN(m))
                {
                    FlushSegment();
                    previous = double.NaN;
                    continue;
                }
                if (!double.IsNaN(previous) && t - previous > gapSeconds) { FlushSegment(); }
                previous = t;
                int c = (int)Math.Floor((t - t0) / span * columns);
                if (c != column)
                {
                    FlushColumn();
                    column = c;
                }
                double l = double.IsNaN(cl[r]) ? m : cl[r];
                double h = double.IsNaN(ch[r]) ? m : ch[r];
                if (count == 0)
                {
                    minLo = l;
                    maxHi = h;
                }
                else
                {
                    minLo = Math.Min(minLo, l);
                    maxHi = Math.Max(maxHi, h);
                }
                sumT += t;
                sumMid += m;
                count++;
            }
            FlushSegment();
            return segments.ToArray();
        }
    }
}
'@
