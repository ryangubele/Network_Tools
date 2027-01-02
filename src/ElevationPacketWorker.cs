namespace NetworkTools.Elevation
{
    using System;
    using System.Buffers.Binary;
    using System.IO;
    using System.Text;
    using System.Threading;
    using System.Threading.Tasks;
    using NetworkTools;

    internal static class ElevationPacketWorker
    {
        internal sealed class CaptureDevice : IDisposable
        {
            int disposed;
            public IDisposable Handle { get; }
            internal Func<(byte[], long, byte)> Read { get; set; }
            internal Func<(long, long)> Drops { get; set; }
            internal WaitHandle Ready { get; set; }
            internal DhcpLink Dhcp { get; set; }
            internal Action<byte[]> DiscoverySend { get; set; }
            internal Action<byte[]> ServerSend { get; set; }
            internal Func<bool, CancellationToken, (byte[], long, byte)> ReadTimed { get; set; }
            internal bool ReadWaits { get; set; }
            internal Action<ushort> AddPort { get; set; }
            internal byte[] AdapterMac { get; set; }
            internal string Warning { get; set; }
            internal CaptureDevice(IDisposable handle) { Handle = handle; }
            public void Dispose()
            {
                if (Interlocked.Exchange(ref disposed, 1) == 0) Handle.Dispose();
            }
        }

        internal static void Run(Stream pipe, Action authenticate, CancellationToken lifetime,
            Func<byte[], int, CaptureDevice> open, Func<byte, (int, string)> maintenance = null,
            Func<byte[], int, CancellationToken, byte[]> probe = null)
        {
            using (pipe)
            using (var stop = CancellationTokenSource.CreateLinkedTokenSource(lifetime))
            {
                var length = new byte[4];
                var buffer = new byte[ElevationPipe.MaxFrame];
                try
                {
                    authenticate();
                    using var request = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
                    request.CancelAfter(TimeSpan.FromSeconds(5));
                    int size = ElevationPipe.ReadFrame(pipe, length, buffer, request.Token).GetAwaiter().GetResult();
                    if (size == 0) return;
                    if (size < 2 || buffer[0] != (byte)ElevationMessage.Open) throw new InvalidDataException("Invalid capture request.");
                    if (buffer[1] == 25 && probe != null)
                    {
                        var watcher = WatchProbeOwner(pipe, stop);
                        try
                        {
                            var reply = probe(buffer, size, stop.Token);
                            ElevationPipe.WriteFrame(pipe, reply, reply.Length, stop.Token).GetAwaiter().GetResult();
                        }
                        finally
                        {
                            stop.Cancel();
                            watcher.GetAwaiter().GetResult();
                        }
                        return;
                    }
                    if (buffer[1] == 12)
                    {
                        if (maintenance == null || size != 3) throw new InvalidDataException("Invalid XDP setup request.");
                        request.Token.ThrowIfCancellationRequested();
                        var (code, details) = maintenance(buffer[2]);
                        buffer[0] = (byte)ElevationMessage.Done;
                        BinaryPrimitives.WriteInt32LittleEndian(buffer.AsSpan(1), code);
                        var diagnostic = Encoding.UTF8.GetBytes(details);
                        int diagnosticLength = Math.Min(507, diagnostic.Length);
                        diagnostic.AsSpan(0, diagnosticLength).CopyTo(buffer.AsSpan(5));
                        ElevationPipe.WriteFrame(pipe, buffer, 5 + diagnosticLength, stop.Token).GetAwaiter().GetResult();
                        return;
                    }
                    var limits = PacketOperationLimits.For(buffer[1]);
                    using (var link = open(buffer, size))
                    using (var writer = new SemaphoreSlim(1))
                    {
                        buffer[0] = (byte)ElevationMessage.Ready;
                        string warning = link.Warning ?? "";
                        int ackLength = 1 + Encoding.UTF8.GetBytes(warning, 0, warning.Length, buffer, 1);
                        ElevationPipe.WriteFrame(pipe, buffer, ackLength, request.Token).GetAwaiter().GetResult();
                        var closed = ReadCommands(pipe, link, limits, writer, stop);
                        var ready = link.Ready == null ? null : new[] { stop.Token.WaitHandle, link.Ready };
                        var drops = (Native: 0L, Helper: 0L);
                        (byte[] packet, long timestamp, byte output) pending = default;
                        try
                        {
                            while (!stop.IsCancellationRequested)
                            {
                                int offset = 1;
                                var batch = System.Diagnostics.Stopwatch.StartNew();
                                buffer[0] = (byte)ElevationMessage.Data;
                                while (offset + 11 < limits.BatchBytes && !stop.IsCancellationRequested)
                                {
                                    var frame = pending;
                                    pending = default;
                                    if (frame.packet == null)
                                    {
                                        if (offset != 1 && batch.ElapsedMilliseconds >= 20) break;
                                        lock (link) frame = link.ReadTimed != null ?
                                            link.ReadTimed(offset != 1, stop.Token) : link.Read();
                                    }
                                    if (frame.packet == null) break;
                                    if (frame.packet.Length < 14 || frame.packet.Length > limits.FrameBytes) continue;
                                    if (offset + 11 + frame.packet.Length > limits.BatchBytes)
                                    {
                                        pending = frame;
                                        break;
                                    }
                                    BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(offset), (ushort)frame.packet.Length);
                                    BinaryPrimitives.WriteInt64LittleEndian(buffer.AsSpan(offset + 2), frame.timestamp);
                                    buffer[offset + 10] = frame.output;
                                    frame.packet.CopyTo(buffer, offset + 11);
                                    offset += 11 + frame.packet.Length;
                                }
                                if (offset > 1)
                                    WriteCaptureFrame(pipe, writer, buffer, offset, stop.Token).GetAwaiter().GetResult();
                                (long, long) measured;
                                lock (link) measured = link.Drops?.Invoke() ?? default;
                                if (measured != drops)
                                {
                                    buffer[0] = (byte)ElevationMessage.Dropped;
                                    BinaryPrimitives.WriteInt64LittleEndian(buffer.AsSpan(1), measured.Item1);
                                    BinaryPrimitives.WriteInt64LittleEndian(buffer.AsSpan(9), measured.Item2);
                                    WriteCaptureFrame(pipe, writer, buffer, 17, stop.Token).GetAwaiter().GetResult();
                                    drops = measured;
                                }
                                if (offset == 1 && pending.packet == null && ready != null && WaitHandle.WaitAny(ready) == 0) break;
                                if (offset == 1 && ready == null && !link.ReadWaits &&
                                    stop.Token.WaitHandle.WaitOne(limits.FrameBytes == 0 ? Timeout.Infinite : 4)) break;
                            }
                        }
                        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
                        finally
                        {
                            if (!closed.IsCompleted) stop.Cancel();
                            closed.GetAwaiter().GetResult();
                        }
                        if (closed.Result && !lifetime.IsCancellationRequested)
                        {
                            var final = link.Drops?.Invoke() ?? drops;
                            link.Dispose();
                            buffer[0] = (byte)ElevationMessage.Done;
                            BinaryPrimitives.WriteInt64LittleEndian(buffer.AsSpan(1), final.Item1);
                            BinaryPrimitives.WriteInt64LittleEndian(buffer.AsSpan(9), final.Item2);
                            ElevationPipe.WriteFrame(pipe, buffer, 17, lifetime, writeTimeoutMilliseconds: 200).GetAwaiter().GetResult();
                        }
                    }
                }
                catch (Exception error)
                {
                    if (!lifetime.IsCancellationRequested)
                    {
                        SendFailure(pipe, error is OperationCanceledException
                            ? new IOException("The network helper request timed out.") : error).GetAwaiter().GetResult();
                    }
                }
            }
        }

        static async Task WatchProbeOwner(Stream pipe, CancellationTokenSource stop)
        {
            try { await pipe.ReadAsync(new byte[1], 0, 1, stop.Token).ConfigureAwait(false); }
            catch (Exception error) when (error is IOException || error is OperationCanceledException || error is ObjectDisposedException) { }
            finally { stop.Cancel(); }
        }

        internal static Task SendError(Stream pipe, string message) => SendFailure(pipe, new IOException(message));

        static async Task SendFailure(Stream pipe, Exception error)
        {
            var reply = ElevationPipe.ErrorFrame(error);
            try { await ElevationPipe.WriteFrame(pipe, reply, reply.Length, CancellationToken.None,
                writeTimeoutMilliseconds: 500).ConfigureAwait(false); }
            catch (Exception) { }
        }

        static async Task WriteCaptureFrame(Stream pipe, SemaphoreSlim writer, byte[] data, int size,
            CancellationToken stop, CancellationToken writeDeadline = default)
        {
            await writer.WaitAsync(stop).ConfigureAwait(false);
            try { await ElevationPipe.WriteFrame(pipe, data, size, stop, writeDeadline: writeDeadline).ConfigureAwait(false); }
            finally { writer.Release(); }
        }

        static async Task<bool> ReadCommands(Stream pipe, CaptureDevice link, PacketOperationLimits limits,
            SemaphoreSlim writer, CancellationTokenSource stop)
        {
            var length = new byte[4];
            try
            {
                var message = new byte[Math.Max(limits.SendBytes + 1, link.AddPort == null ? 1 : 3)];
                var ack = new[] { (byte)ElevationMessage.Sent };
                byte[] client = null;
                uint requested = 0;
                var pacing = System.Diagnostics.Stopwatch.StartNew();
                long last = -25;
                long dhcpBudget = -200;
                int size;
                while ((size = await ElevationPipe.ReadFrame(pipe, length, message, stop.Token).ConfigureAwait(false)) > 0)
                {
                    byte[] response = ack;
                    var type = (ElevationMessage)message[0];
                    if (type == ElevationMessage.Stop && size == 1) return true;
                    var bytes = message.AsSpan(1, size - 1).ToArray();
                    if (type == ElevationMessage.Port && link.AddPort != null && size == 3)
                    {
                        ushort port = BinaryPrimitives.ReadUInt16LittleEndian(bytes);
                        if (port == 0) throw new InvalidDataException("Invalid bandwidth observation port.");
                        lock (link) link.AddPort(port);
                    }
                    else if (link.DiscoverySend != null)
                    {
                        if (type != ElevationMessage.Send || !IsDiscoveryAnnouncement(bytes, link.AdapterMac))
                            throw new InvalidDataException("The elevated sender only accepts LLDP or CDP announcements.");
                        if (pacing.ElapsedMilliseconds - last < 25)
                            await Task.Delay(25, stop.Token).ConfigureAwait(false);
                        last = pacing.ElapsedMilliseconds;
                        link.DiscoverySend(bytes);
                    }
                    else if (link.ServerSend != null && type == ElevationMessage.Send)
                    {
                        if (pacing.ElapsedMilliseconds - last < 5) await Task.Delay(5, stop.Token).ConfigureAwait(false);
                        last = pacing.ElapsedMilliseconds;
                        lock (link) response = SendDhcpFrame(link.ServerSend, bytes, ack);
                    }
                    else if (link.Dhcp == null) throw new InvalidDataException("This capture only accepts a stop command.");
                    else if (type == ElevationMessage.Register && client == null && bytes.Length == 6 && Wire.IsUnicastMac(bytes))
                    {
                        client = bytes;
                        lock (link) link.Dhcp.Register(bytes);
                    }
                    else if (type == ElevationMessage.Send && client != null &&
                        IsDhcpClientFrame(bytes, client, link.AdapterMac, ref requested))
                    {
                        long now = pacing.ElapsedMilliseconds;
                        dhcpBudget = Math.Max(dhcpBudget + 50, now - 150);
                        if (dhcpBudget > now) await Task.Delay((int)(dhcpBudget - now), stop.Token).ConfigureAwait(false);
                        lock (link) response = SendDhcpFrame(link.Dhcp.Send, bytes, ack);
                    }
                    else throw new InvalidDataException("The elevated DHCP sender received an invalid client packet.");
                    await WriteCaptureFrame(pipe, writer, response, response.Length, stop.Token).ConfigureAwait(false);
                }
                return false;
            }
            catch (Exception error)
            {
                if (!(error is OperationCanceledException) && !stop.IsCancellationRequested)
                {
                    var response = ElevationPipe.ErrorFrame(error);
                    using var deadline = new CancellationTokenSource(1000);
                    try { await WriteCaptureFrame(pipe, writer, response, response.Length, deadline.Token,
                        writeDeadline: deadline.Token).ConfigureAwait(false); }
                    catch (Exception failure) when (failure is IOException || failure is OperationCanceledException ||
                        failure is InvalidOperationException) { }
                }
                return false;
            }
            finally
            {
                try { stop.Cancel(); }
                catch (ObjectDisposedException) { }
            }
        }

        static byte[] SendDhcpFrame(Action<byte[]> send, byte[] packet, byte[] ack)
        {
            try { send(packet); return ack; }
            catch (DhcpTransportException error)
            {
                return ElevationPipe.ErrorFrame(error, ElevationMessage.SendError);
            }
        }

        internal static bool IsDhcpClientFrame(byte[] frame, byte[] client, byte[] adapter, ref uint requested)
        {
            if (frame.Length < 42 || frame.Length > 4096 ||
                !Wire.Matches(frame, 6, client) && !Wire.Matches(frame, 6, adapter)) return false;
            int type = Wire.U16(frame, 12);
            if (type == 0x0806)
            {
                if (frame.Length != 60 || Wire.U16(frame, 14) != 1 || Wire.U16(frame, 16) != 0x0800 ||
                    frame[18] != 6 || frame[19] != 4 || !IsZero(frame.AsSpan(42)) ||
                    !frame.AsSpan(22, 6).SequenceEqual(frame.AsSpan(6, 6)) || !Wire.IsUnicast(Wire.U32(frame, 38))) return false;
                int op = Wire.U16(frame, 20);
                uint from = Wire.U32(frame, 28);
                return requested != 0 && (op == 1 ?
                    from == 0 && Wire.Matches(frame, 0, Wire.Broadcast) && IsZero(frame.AsSpan(32, 6)) :
                    op == 2 && from == requested && Wire.IsUnicastMac(Wire.Slice(frame, 0, 6)) &&
                    frame.AsSpan(0, 6).SequenceEqual(frame.AsSpan(32, 6)));
            }
            const int bootp = 42;
            if (!(type == 0x0800 && frame.Length >= bootp + 241 && frame[14] == 0x45 && frame[23] == 17 &&
                (Wire.U16(frame, 20) & 0x3fff) == 0 && Wire.U16(frame, 16) == frame.Length - 14 &&
                Wire.U16(frame, 34) == 68 && Wire.U16(frame, 36) == 67 && Wire.U16(frame, 38) == frame.Length - 34 &&
                frame[bootp] == 1 && frame[bootp + 1] == 1 && frame[bootp + 2] == 6 &&
                Wire.Matches(frame, bootp + 28, client) && Wire.U32(frame, bootp + 236) == 0x63825363)) return false;
            uint source = Wire.U32(frame, 26), clientAddress = Wire.U32(frame, bootp + 12), offer = 0;
            if (source != 0 && source != clientAddress ||
                clientAddress != 0 && (clientAddress != requested || !Wire.IsUnicast(clientAddress))) return false;
            byte message = 0;
            for (int offset = bootp + 240; offset < frame.Length;)
            {
                byte option = frame[offset++];
                if (option == 0) continue;
                if (option == 255)
                {
                    if (message == 0 || !IsZero(frame.AsSpan(offset))) return false;
                    if (message == 3 && offer != 0) requested = offer;
                    else if (message == 1 || message == 4 || message == 7) requested = 0;
                    return true;
                }
                if (offset >= frame.Length) return false;
                int length = frame[offset++];
                if (length == 0 || length > frame.Length - offset) return false;
                if (option == 53)
                {
                    if (length != 1 || message != 0) return false;
                    message = frame[offset];
                    if (message != 1 && message != 3 && message != 4 && message != 7) return false;
                }
                if (option == 50)
                {
                    if (length != 4 || offer != 0) return false;
                    offer = Wire.U32(frame, offset);
                    if (!Wire.IsUnicast(offer)) return false;
                }
                offset += length;
            }
            return false;
        }

        static bool IsZero(ReadOnlySpan<byte> bytes)
        {
            foreach (byte value in bytes) if (value != 0) return false;
            return true;
        }

        static bool IsDiscoveryAnnouncement(byte[] bytes, byte[] mac)
        {
            if (bytes.Length < 22 || bytes.Length > 1514 || !Wire.Matches(bytes, 6, mac)) return false;
            int type = Wire.U16(bytes, 12);
            if (type == 0x88cc) return bytes[0] == 0x01 && bytes[1] == 0x80 && bytes[2] == 0xc2 &&
                bytes[3] == 0 && bytes[4] == 0 && bytes[5] == 0x0e;
            return type == bytes.Length - 14 && bytes[0] == 0x01 && bytes[1] == 0x00 && bytes[2] == 0x0c &&
                bytes[3] == 0xcc && bytes[4] == 0xcc && bytes[5] == 0xcc &&
                bytes[14] == 0xaa && bytes[15] == 0xaa && bytes[16] == 3 && bytes[17] == 0 &&
                bytes[18] == 0 && bytes[19] == 0x0c && bytes[20] == 0x20 && bytes[21] == 0;
        }
    }
}
