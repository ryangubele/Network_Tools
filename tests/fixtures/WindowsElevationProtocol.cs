namespace NetworkTools.Elevation
{
    using System;
    using System.Buffers.Binary;
    using System.ComponentModel;
    using System.Diagnostics;
    using System.IO;
    using System.IO.Pipes;
    using System.Net;
    using System.Net.Sockets;
    using System.Threading;
    using System.Threading.Tasks;
    using NetworkTools;
    using static ElevationPacketWorker;

    public static partial class WindowsElevationHelper
    {
        sealed class TestDevice : DhcpLink
        {
            internal bool Disposed;
            internal int Sent;
            internal bool FailFirstSend;
            public override byte[] Receive() => null;
            public override void Send(byte[] frame)
            {
                if (FailFirstSend)
                {
                    FailFirstSend = false;
                    throw new DhcpTransportException("The link is down.", new Win32Exception(100));
                }
                Interlocked.Increment(ref Sent);
            }
            public override void Dispose() { Disposed = true; }
        }

        public static async Task TestOperationSlots()
        {
            using var lifetime = new CancellationTokenSource(10000);
            using var listening = new SemaphoreSlim(0);
            TaskCompletionSource<Stream> pending = null;
            var firstWorker = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var remainingWorkers = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            int started = 0, rejected = 0, validated = 0;
            var accepting = AcceptCaptures(Accept,
                _ => ++validated != 1,
                _ => ++started == 1 ? firstWorker.Task : remainingWorkers.Task,
                _ =>
                {
                    rejected++;
                    return Task.CompletedTask;
                },
                lifetime.Token);
            try
            {
                await listening.WaitAsync(lifetime.Token);
                await Connect();
                if (started != 0 || rejected != 0)
                    throw new InvalidOperationException("A client rejected before PID validation used an operation slot or received an error.");
                for (int slot = 0; slot < ElevationLifetime.MaxOperations; slot++) await Connect();
                await Connect();
                if (started != ElevationLifetime.MaxOperations || rejected != 1)
                    throw new InvalidOperationException("The helper did not enforce its operation limit.");

                // Finish one worker after the listener is ready, before connecting the next client.
                firstWorker.SetResult(true);
                await Connect();
                if (started != ElevationLifetime.MaxOperations + 1 || rejected != 1)
                    throw new InvalidOperationException("The first client after an operation finished was refused.");
            }
            finally
            {
                lifetime.Cancel();
                firstWorker.TrySetResult(true);
                remainingWorkers.TrySetResult(true);
                await accepting;
            }

            async Task<Stream> Accept(CancellationToken stop)
            {
                var connection = new TaskCompletionSource<Stream>(TaskCreationOptions.RunContinuationsAsynchronously);
                using var registration = stop.Register(() => connection.TrySetCanceled(stop));
                pending = connection;
                listening.Release();
                return await connection.Task;
            }

            Task Connect()
            {
                pending.SetResult(Stream.Null);
                return listening.WaitAsync(lifetime.Token);
            }
        }

        public static async Task TestControlClientRetry()
        {
            using var deadline = new CancellationTokenSource(5000);
            using var process = Process.GetCurrentProcess();
            string name = Guid.NewGuid().ToString("N");
            using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
            string sid = identity.User.Value;
            using var control = ElevationPipe.Listen(name, sid, true);
            int checkedClients = 0;
            var waiting = WaitForOwner(control, pipe =>
                ElevationPipe.CheckClient(pipe, ++checkedClients == 1 ? -1 : process.Id), deadline.Token);
            using (var wrong = await ElevationPipe.Connect(name, process, deadline.Token))
            {
                while (Volatile.Read(ref checkedClients) == 0)
                    await Task.Delay(10, deadline.Token);
            }
            using (var owner = await ElevationPipe.Connect(name, process, deadline.Token))
            {
                await waiting;
                if (checkedClients != 2)
                    throw new InvalidDataException("The control pipe did not retry after rejecting the wrong PID.");
            }
        }

        public static void TestProductionPipeServerAccess()
        {
            using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
            bool administrator = new System.Security.Principal.WindowsPrincipal(identity).IsInRole(
                System.Security.Principal.WindowsBuiltInRole.Administrator);
            string listenerName = Guid.NewGuid().ToString("N");
            try
            {
                using var listener = ElevationPipe.Listen(listenerName, identity.User.Value, true);
                using var sibling = ElevationPipe.Listen(listenerName, identity.User.Value, false);
                if (!administrator)
                    throw new InvalidDataException("An ordinary user created another production elevation server pipe instance.");
            }
            catch (Win32Exception error) when (!administrator && error.NativeErrorCode == 5) { }
        }

        public static async Task TestCaptureNameOwnership()
        {
            using var deadline = new CancellationTokenSource(5000);
            using var process = Process.GetCurrentProcess();
            string prefix = Guid.NewGuid().ToString("N");
            using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
            string sid = identity.User.Value;
            string captureName = Guid.NewGuid().ToString("N") + ".capture";
            using var captures = new CaptureListener(captureName, sid, sid);
            using var control = ElevationPipe.Listen(prefix, sid, true, sid);
            AssertClaimed();
            for (int attempt = 0; attempt < 2; attempt++)
            {
                var accepting = captures.Accept(deadline.Token);
                using var client = await ElevationPipe.Connect(captureName, process, deadline.Token);
                using var accepted = await accepting;
                accepted.Dispose();
                client.Dispose();
                AssertClaimed();
            }

            void AssertClaimed()
            {
                try
                {
                    using var stolen = ElevationPipe.Listen(captureName, sid, true, sid);
                }
                catch (Win32Exception error) when (error.NativeErrorCode == 5) { return; }
                throw new InvalidDataException("The capture pipe name was available to another first instance.");
            }
        }

        public static async Task TestCaptureNameExchange()
        {
            using var deadline = new CancellationTokenSource(5000);
            using var process = Process.GetCurrentProcess();
            using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
            var captureId = Guid.NewGuid();
            using var control = new MemoryStream(captureId.ToByteArray());
            using var transport = new WindowsElevationTransport(process, Guid.NewGuid().ToString("N"), control);
            using var listener = new CaptureListener(captureId.ToString("N") + ".capture", identity.User.Value, identity.User.Value);
            var accepting = listener.Accept(deadline.Token);
            using var client = await transport.OpenOperation(1, deadline.Token);
            using var server = await accepting;
            ElevationPipe.CheckClient(server, process.Id);
        }

        sealed class BlockedWrite : MemoryStream
        {
            readonly int blockAt;
            readonly MemoryStream input;
            internal readonly TaskCompletionSource<bool> Resume = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            internal int Writes { get; private set; }
            internal byte BlockedPayload { get; private set; }

            internal BlockedWrite(int blockAt = 1, byte[] input = null)
            {
                this.blockAt = blockAt;
                if (input != null) this.input = new MemoryStream(input, false);
            }

            public override async Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken stop)
            {
                if (input == null) return await base.ReadAsync(buffer, offset, count, stop);
                if (input.Position < input.Length) return await input.ReadAsync(buffer, offset, count, stop);
                await Task.Delay(Timeout.Infinite, stop);
                return 0;
            }

            public override async Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken stop)
            {
                if (++Writes == blockAt)
                {
                    BlockedPayload = buffer[offset + 4];
                    using var registration = stop.Register(() => Resume.TrySetCanceled(stop));
                    await Resume.Task;
                }
                await base.WriteAsync(buffer, offset, count, stop);
            }

            protected override void Dispose(bool disposing)
            {
                if (disposing) input?.Dispose();
                base.Dispose(disposing);
            }
        }

        public static async Task TestFrameCancellation()
        {
            using var stop = new CancellationTokenSource();
            using var stream = new BlockedWrite();
            var payload = new byte[] { (byte)ElevationMessage.Data, 42 };
            var writing = ElevationPipe.WriteFrame(stream, payload, payload.Length, stop.Token);
            stop.Cancel();
            stream.Resume.TrySetResult(true);
            await writing;

            var frame = stream.ToArray();
            if (frame.Length != 6 || BinaryPrimitives.ReadInt32LittleEndian(frame) != payload.Length ||
                !frame.AsSpan(4).SequenceEqual(payload))
                throw new InvalidDataException("Cancellation interrupted an in-progress frame.");

            try { await ElevationPipe.WriteFrame(stream, payload, payload.Length, stop.Token); }
            catch (OperationCanceledException) when (stream.CanWrite && stream.Length == frame.Length) { return; }
            throw new InvalidDataException("Cancellation did not stop the next frame.");
        }

        public static async Task TestErrorWriteDeadline()
        {
            using var stream = new BlockedWrite();
            await ExpectWriteTimeout(stream, ElevationPacketWorker.SendError(stream, "No operation slots are available."),
                "The error reply exceeded its 500 ms write deadline.");
            if (stream.ToArray().Length != 0)
                throw new InvalidDataException("The stalled error reply was written.");
        }

        sealed class TestTransport : IElevationTransport
        {
            readonly Stream pipe;
            internal TestTransport(Stream pipe) { this.pipe = pipe; }
            public string StoppedMessage => "The test transport stopped.";
            public Task WaitUntilClosed(CancellationToken stop) => Task.Delay(Timeout.Infinite, stop);
            public Task<Stream> OpenOperation(byte operation, CancellationToken stop) => Task.FromResult(pipe);
            public void Dispose() { pipe.Dispose(); }
        }

        public static async Task TestRelayStopWriteDeadline()
        {
            using var stream = new BlockedWrite(2, new byte[] { 1, 0, 0, 0, (byte)ElevationMessage.Ready });
            using var transport = new TestTransport(stream);
            var owner = new ElevationGrant.Session(transport, Stopwatch.GetTimestamp);
            using var lifetime = owner.Lifetime;
            using var closed = owner.Closed;
            using var slots = owner.LinuxProbeSlots;
            using var relay = new ElevationGrant.PacketRelay(owner, null, Guid.Empty, null, 10, CancellationToken.None);
            await ExpectWriteTimeout(stream, Task.Run(relay.Dispose), "The relay Stop frame exceeded its 200 ms shutdown deadline.");
            if (stream.Writes != 2 || stream.BlockedPayload != (byte)ElevationMessage.Stop)
                throw new InvalidDataException("The relay did not attempt to write Stop.");
        }

        public static async Task TestCommandErrorWriteDeadline()
        {
            var commands = new byte[] { 2, 0, 0, 0, (byte)ElevationMessage.Open, 10,
                3, 0, 0, 0, (byte)ElevationMessage.Port, 53, 0 };
            using var stream = new BlockedWrite(2, commands);
            var operation = Task.Run(() => ElevationPacketWorker.Run(stream, () => { }, CancellationToken.None,
                (request, size) => new CaptureDevice(new TestDevice())
                {
                    Read = () => default,
                    AddPort = port => throw new IOException("Could not add the observation port.")
                }));
            await ExpectWriteTimeout(stream, operation, "The capture command error exceeded its 1000 ms write deadline.");
            if (stream.Writes != 2 || stream.BlockedPayload != (byte)ElevationMessage.Error)
                throw new InvalidDataException("The worker did not attempt to write the command error.");
        }

        public static async Task TestBindErrorWriteDeadline()
        {
            using var stream = new BlockedWrite(2);
            await ExpectWriteTimeout(stream, LinuxBoundSocket.SendBindError(stream, new IOException("Could not bind the socket.")),
                "The bind error frame exceeded its 500 ms write deadline.");
            if (stream.Writes != 2 || !stream.ToArray().AsSpan().SequenceEqual(new byte[] { 0 }))
                throw new InvalidDataException("The bind error did not write its discriminator before the stalled frame.");
        }

        static async Task ExpectWriteTimeout(BlockedWrite stream, Task writing, string message)
        {
            if (await Task.WhenAny(writing, Task.Delay(3000)) != writing)
            {
                stream.Resume.TrySetResult(true);
                await writing;
                throw new TimeoutException(message);
            }
            await writing;
            if (stream.CanWrite)
                throw new InvalidDataException("A failed frame write left the connection open.");
        }

        public static async Task TestCaptureProtocol()
        {
            using var deadline = new CancellationTokenSource(5000);
            string name = Guid.NewGuid().ToString("N");
            using var server = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous);
            using var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
            var connecting = server.WaitForConnectionAsync(deadline.Token);
            await client.ConnectAsync(deadline.Token);
            await connecting;
            var device = new TestDevice { FailFirstSend = true };
            using var available = new AutoResetEvent(true);
            var mac = new byte[] { 2, 1, 2, 3, 4, 5 };
            var announcement = new byte[] {
                1, 128, 194, 0, 0, 14, 2, 1, 2, 3, 4, 5, 136, 204, 2, 0, 4, 0, 6, 0, 0, 0
            };
            byte[] next = announcement;
            var capture = Task.Run(() => ElevationPacketWorker.Run(server,
                () => ElevationPipe.CheckClient(server, Process.GetCurrentProcess().Id), deadline.Token,
                (_, size) => size == 18 ? new CaptureDevice(device)
                {
                    AdapterMac = mac,
                    Dhcp = device,
                    Read = () => (Interlocked.Exchange(ref next, null), 123L, 0),
                    Ready = available,
                    Drops = () => (3L, 2L)
                } : throw new InvalidDataException()));
            var request = new byte[18];
            request[0] = (byte)ElevationMessage.Open;
            request[1] = 4;
            var length = new byte[4];
            var frame = new byte[ElevationPipe.MaxFrame];
            await ElevationPipe.WriteFrame(client, request, request.Length, deadline.Token);
            if (await ElevationPipe.ReadFrame(client, length, frame, deadline.Token) != 1 ||
                frame[0] != (byte)ElevationMessage.Ready) throw new InvalidDataException("Missing ready.");
            var register = new byte[] { (byte)ElevationMessage.Register, 2, 1, 2, 3, 4, 5 };
            await ElevationPipe.WriteFrame(client, register, register.Length, deadline.Token);
            var discover = ClientPacket(mac, 1);
            var send = new byte[1 + discover.Length];
            send[0] = (byte)ElevationMessage.Send;
            discover.CopyTo(send, 1);
            bool data = false, drops = false, failed = false;
            int acks = 0;
            while (!(data && drops && acks == 2))
            {
                int size;
                try { size = await ElevationPipe.ReadFrame(client, length, frame, deadline.Token); }
                catch (OperationCanceledException error)
                {
                    throw new IOException($"Missing capture messages. Data={data}, Drops={drops}, Acks={acks}.", error);
                }
                if (size == 0) throw new EndOfStreamException();
                switch ((ElevationMessage)frame[0])
                {
                    case ElevationMessage.Data:
                        data = size == 1 + 11 + announcement.Length &&
                            BinaryPrimitives.ReadInt64LittleEndian(frame.AsSpan(3)) == 123 &&
                            frame.AsSpan(12, announcement.Length).SequenceEqual(announcement);
                        break;
                    case ElevationMessage.Dropped:
                        drops = size == 17 && BinaryPrimitives.ReadInt64LittleEndian(frame.AsSpan(1)) == 3 &&
                            BinaryPrimitives.ReadInt64LittleEndian(frame.AsSpan(9)) == 2;
                        break;
                    case ElevationMessage.Sent:
                        if (size != 1) throw new InvalidDataException("Invalid send acknowledgement.");
                        acks++;
                        if (acks == 1) await ElevationPipe.WriteFrame(client, send, send.Length, deadline.Token);
                        break;
                    case ElevationMessage.SendError:
                        var error = ElevationPipe.DecodeError(frame, size) as Win32Exception;
                        if (failed || error?.NativeErrorCode != 100) throw new InvalidDataException("Missing typed send failure.");
                        failed = true;
                        await ElevationPipe.WriteFrame(client, send, send.Length, deadline.Token);
                        break;
                    default: throw new InvalidDataException("Unexpected response message.");
                }
            }
            await ElevationPipe.WriteFrame(client, new[] { (byte)ElevationMessage.Stop }, 1, deadline.Token);
            if (await ElevationPipe.ReadFrame(client, length, frame, deadline.Token) != 17 ||
                frame[0] != (byte)ElevationMessage.Done || !failed || !device.Disposed || device.Sent != 1)
                throw new InvalidDataException("The operation did not close before Done.");
            await capture;
        }

        public static async Task TestBandwidthBatches()
        {
            using var deadline = new CancellationTokenSource(5000);
            string name = Guid.NewGuid().ToString("N");
            using var server = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous);
            using var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
            var connecting = server.WaitForConnectionAsync(deadline.Token);
            await client.ConnectAsync(deadline.Token);
            await connecting;
            using var available = new AutoResetEvent(false);
            var header = new byte[270];
            int first = 1, busy = 0;
            var capture = Task.Run(() => ElevationPacketWorker.Run(server,
                () => ElevationPipe.CheckClient(server, Process.GetCurrentProcess().Id), deadline.Token,
                (_, size) => size == 2 ? new CaptureDevice(new TestDevice())
                {
                    Ready = available,
                    ReadTimed = (nonblocking, stop) =>
                    {
                        if (Volatile.Read(ref busy) != 0)
                        {
                            if (stop.WaitHandle.WaitOne(2)) return default;
                            return (header, 1500L, 0);
                        }
                        if (Interlocked.Exchange(ref first, 0) != 0) return (header, 100L, 0);
                        return default;
                    }
                } : throw new InvalidDataException()));
            var open = new[] { (byte)ElevationMessage.Open, (byte)10 };
            var length = new byte[4];
            var frame = new byte[ElevationPipe.MaxFrame];
            await ElevationPipe.WriteFrame(client, open, open.Length, deadline.Token);
            if (await ElevationPipe.ReadFrame(client, length, frame, deadline.Token) != 1 ||
                frame[0] != (byte)ElevationMessage.Ready) throw new InvalidDataException("Missing ready.");
            if (await ElevationPipe.ReadFrame(client, length, frame, deadline.Token) != 1 + 11 + header.Length ||
                frame[0] != (byte)ElevationMessage.Data)
                throw new InvalidDataException("The isolated header was not delivered.");
            Volatile.Write(ref busy, 1);
            available.Set();
            int batch = await ElevationPipe.ReadFrame(client, length, frame, deadline.Token);
            if (frame[0] != (byte)ElevationMessage.Data || batch <= 1 ||
                batch + 11 + header.Length >= PacketOperationLimits.For(10).BatchBytes)
                throw new InvalidDataException("Continuous traffic held back observations until a full batch.");
            await ElevationPipe.WriteFrame(client, new[] { (byte)ElevationMessage.Stop }, 1, deadline.Token);
            int remaining;
            do { remaining = await ElevationPipe.ReadFrame(client, length, frame, deadline.Token); }
            while (remaining > 0 && frame[0] == (byte)ElevationMessage.Data);
            if (remaining != 17 || frame[0] != (byte)ElevationMessage.Done)
                throw new InvalidDataException("Missing capture completion.");
            await capture;
        }

        public static void TestDhcpSendValidation()
        {
            var client = new byte[] { 2, 1, 2, 3, 4, 5 };
            uint requested = 0;
            var discover = ClientPacket(client, 1);
            if (!IsDhcpClientFrame(discover, client, client, ref requested)) throw new InvalidDataException("DHCP Discover was rejected.");
            discover[37] = 68;
            if (IsDhcpClientFrame(discover, client, client, ref requested)) throw new InvalidDataException("A non-DHCP request was allowed.");
            var arp = Wire.Arp(client, null, 0, 0xc0000201);
            if (IsDhcpClientFrame(arp, client, client, ref requested)) throw new InvalidDataException("An unsolicited ARP probe was allowed.");
            if (!IsDhcpClientFrame(ClientPacket(client, 3, 0xc0000201), client, client, ref requested) ||
                !IsDhcpClientFrame(arp, client, client, ref requested)) throw new InvalidDataException("DHCP request or ARP probe was rejected.");
            arp[22] ^= 1;
            if (IsDhcpClientFrame(arp, client, client, ref requested)) throw new InvalidDataException("A mismatched ARP source was allowed.");
            var other = new byte[] { 2, 1, 2, 3, 4, 6 };
            if (IsDhcpClientFrame(Wire.Arp(client, other, 0xc0000202, 0xc0000203, true), client, client, ref requested))
                throw new InvalidDataException("An ARP reply for another address was allowed.");
        }

        public static void TestSocketDiagnostic()
        {
            const string diagnostic = "The adapter no longer owns that address.";
            var data = ElevationPipe.ErrorFrame(new HelperSocketException((int)SocketError.AddressNotAvailable, diagnostic));
            if (!(ElevationPipe.DecodeError(data, data.Length) is SocketException error) ||
                error.SocketErrorCode != SocketError.AddressNotAvailable || error.Message != diagnostic)
                throw new InvalidDataException("The helper's socket code or diagnostic was lost.");
        }

        static byte[] ClientPacket(byte[] client, byte type, uint requested = 0)
        {
            var payload = new byte[300];
            payload[0] = 1; payload[1] = 1; payload[2] = 6;
            client.CopyTo(payload, 28);
            Wire.Set32(payload, 236, 0x63825363);
            payload[240] = 53; payload[241] = 1; payload[242] = type;
            int end = 243;
            if (requested != 0)
            {
                payload[end++] = 50; payload[end++] = 4;
                Wire.Set32(payload, end, requested);
                end += 4;
            }
            payload[end] = 255;
            return Wire.Datagram(client, Wire.Broadcast, 0, uint.MaxValue, payload);
        }
    }
}
