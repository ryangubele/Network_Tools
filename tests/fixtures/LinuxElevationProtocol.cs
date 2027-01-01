namespace NetworkTools.Elevation
{
    using System;
    using System.Diagnostics;
    using System.IO;
    using System.Net;
    using System.Net.Sockets;
    using System.Reflection;
    using System.Threading;
    using System.Threading.Tasks;

    public static class TestLinuxElevationProtocol
    {
        public static async Task CheckOwnerSelection(string pwsh)
        {
            string directory = LinuxElevationSocket.CreateDirectory();
            try
            {
                using var listener = LinuxElevationSocket.Listen(Path.Combine(directory, "packet.owner"), 8);
                using var stop = new CancellationTokenSource(5000);
                int ownerPid = Process.GetCurrentProcess().Id;
                var accepting = AcceptOwner(listener, ownerPid, directory, "packet", stop.Token);
                var info = new ProcessStartInfo(pwsh) { UseShellExecute = false, RedirectStandardOutput = true };
                info.ArgumentList.Add("-NoProfile");
                info.ArgumentList.Add("-NonInteractive");
                info.ArgumentList.Add("-Command");
                info.ArgumentList.Add("$s=[Net.Sockets.Socket]::new([Net.Sockets.AddressFamily]::Unix,[Net.Sockets.SocketType]::Stream,[Net.Sockets.ProtocolType]::Unspecified); $s.Connect([Net.Sockets.UnixDomainSocketEndPoint]::new('" +
                    Path.Combine(directory, "packet.owner") + "')); 'connected'; Start-Sleep -Milliseconds 300; $s.Dispose()");
                using var other = Process.Start(info);
                try
                {
                    var ready = other.StandardOutput.ReadLineAsync();
                    if (await Task.WhenAny(ready, Task.Delay(4000)) != ready || await ready != "connected")
                        throw new IOException("The other process did not connect.");
                    using var expected = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                    await expected.ConnectAsync(new UnixDomainSocketEndPoint(Path.Combine(directory, "packet.owner")));
                    using var accepted = await accepting;
                    LinuxElevationSocket.Expect(accepted, ownerPid, LinuxElevationSocket.geteuid());
                }
                finally
                {
                    if (!other.HasExited) other.Kill();
                    other.WaitForExit(2000);
                }
            }
            finally { LinuxElevationSocket.RemoveDirectory(directory); }
        }

        public static async Task<int> CheckStartupErrorBound()
        {
            string directory = LinuxElevationSocket.CreateDirectory();
            try
            {
                using var listener = LinuxElevationSocket.Listen(Path.Combine(directory, "packet.owner"), 8);
                File.WriteAllText(Path.Combine(directory, "packet.error"), new string('x', 8192));
                using var stop = new CancellationTokenSource(5000);
                try { using var unexpected = await AcceptOwner(listener, int.MaxValue, directory, "packet", stop.Token); }
                catch (IOException error) { return error.Message.Length; }
                throw new IOException("A stopped worker was accepted.");
            }
            finally { LinuxElevationSocket.RemoveDirectory(directory); }
        }

        public static string ReadStartupError(string path)
        {
            var method = typeof(LinuxElevationSocket).GetMethod("ReadWorkerError", BindingFlags.Static | BindingFlags.NonPublic);
            if (method == null) throw new IOException("The startup diagnostic reader is missing.");
            return (string)method.Invoke(null, new object[] { path });
        }

        static Task<Socket> AcceptOwner(Socket listener, int pid, string directory, string role, CancellationToken stop)
        {
            var method = typeof(LinuxElevationTransport).GetMethod("AcceptWorker", BindingFlags.Static | BindingFlags.NonPublic);
            object[] arguments = method.GetParameters().Length == 6
                ? new object[] { listener, pid, LinuxElevationSocket.geteuid(), directory, role, stop }
                : new object[] { listener, pid, directory, role, stop };
            return (Task<Socket>)method.Invoke(null, arguments);
        }

        public static async Task CheckDescriptorPassing()
        {
            string directory = LinuxElevationSocket.CreateDirectory();
            try
            {
                using var listener = LinuxElevationSocket.Listen(Path.Combine(directory, "bind.owner"), 2);
                using var stop = new CancellationTokenSource(5000);
                uint uid = LinuxElevationSocket.geteuid();
                int pid = Process.GetCurrentProcess().Id;
                using (var hold = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                {
                    hold.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                    var endpoint = (IPEndPoint)hold.LocalEndPoint;
                    await CheckBindError(listener, directory, pid, uid, endpoint, SocketError.AddressAlreadyInUse, stop.Token);
                    await CheckBindError(listener, directory, pid, uid, new IPEndPoint(IPAddress.Parse("192.0.2.240"), endpoint.Port),
                        SocketError.AddressNotAvailable, stop.Token);
                }
                using (var datagram = await Bind(listener, directory, pid, uid, false, stop.Token))
                using (var client = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                {
                    var payload = new byte[] { 42, 27, 18 };
                    client.SendTo(payload, datagram.LocalEndPoint);
                    var received = new byte[32];
                    EndPoint from = new IPEndPoint(IPAddress.Any, 0);
                    if (!datagram.Poll(1000000, SelectMode.SelectRead) ||
                        datagram.ReceiveFrom(received, ref from) != payload.Length ||
                        !received.AsSpan(0, payload.Length).SequenceEqual(payload))
                        throw new IOException("The adopted UDP socket did not receive the datagram.");
                    datagram.SendTo(payload, from);
                    if (!client.Poll(1000000, SelectMode.SelectRead) || client.ReceiveFrom(received, ref from) != payload.Length ||
                        !from.Equals(datagram.LocalEndPoint))
                        throw new IOException("The adopted UDP socket did not preserve its reply endpoint.");
                }
                using var tcp = await Bind(listener, directory, pid, uid, true, stop.Token);
                using var caller = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                var accepting = tcp.AcceptAsync();
                await caller.ConnectAsync(tcp.LocalEndPoint).ConfigureAwait(false);
                using var accepted = await accepting.ConfigureAwait(false);
                accepted.Send(new byte[] { 51 });
                var receivedByte = new byte[1];
                if (!caller.Poll(1000000, SelectMode.SelectRead) || caller.Receive(receivedByte) != 1 || receivedByte[0] != 51)
                    throw new IOException("The adopted TCP socket did not accept or send on its listening endpoint.");
            }
            finally { LinuxElevationSocket.RemoveDirectory(directory); }
        }

        public static async Task CheckDescriptorRelease(bool tcp)
        {
            string directory = LinuxElevationSocket.CreateDirectory();
            try
            {
                using var listener = LinuxElevationSocket.Listen(Path.Combine(directory, "bind.owner"), 2);
                using var stop = new CancellationTokenSource(5000);
                IPEndPoint endpoint;
                using (var socket = await Bind(listener, directory, Process.GetCurrentProcess().Id,
                    LinuxElevationSocket.geteuid(), tcp, stop.Token).ConfigureAwait(false))
                    endpoint = (IPEndPoint)socket.LocalEndPoint;

                using var rebound = new Socket(AddressFamily.InterNetwork, tcp ? SocketType.Stream : SocketType.Dgram,
                    tcp ? ProtocolType.Tcp : ProtocolType.Udp);
                rebound.Bind(endpoint);
                if (tcp) rebound.Listen(16);
            }
            finally { LinuxElevationSocket.RemoveDirectory(directory); }
        }

        static async Task<Socket> Bind(Socket listener, string directory, int pid, uint uid, bool tcp, CancellationToken stop)
        {
            using var bound = new Socket(AddressFamily.InterNetwork, tcp ? SocketType.Stream : SocketType.Dgram,
                tcp ? ProtocolType.Tcp : ProtocolType.Udp);
            bound.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            if (tcp) bound.Listen(16);
            var endpoint = (IPEndPoint)bound.LocalEndPoint;
            var accept = LinuxElevationSocket.Accept(listener, stop);
            using var caller = await LinuxElevationSocket.Connect(Path.Combine(directory, "bind.owner"), pid, uid, stop);
            var descriptor = await accept.ConfigureAwait(false);
            LinuxElevationSocket.Expect(descriptor, pid, uid);
            var worker = Task.Run(async () =>
            {
                using var connection = new LinuxElevationSocket.Connection(descriptor);
                int size = await ElevationPipe.ReadFrame(connection, new byte[4], new byte[28], stop);
                if (size == 0) throw new EndOfStreamException("The socket request was missing.");
                LinuxBoundSocket.SendDescriptor(connection.Channel, bound.SafeHandle, stop);
            });
            var request = LinuxBoundSocket.Request(endpoint, tcp, LinuxBindOptions.None, tcp ? 16 : 0);
            var handle = LinuxBoundSocket.Acquire(caller, request, stop);
            await worker.ConfigureAwait(false);
            return LinuxBoundSocket.Adopt(handle, endpoint, tcp, LinuxBindOptions.None);
        }

        static async Task CheckBindError(Socket listener, string directory, int pid, uint uid, IPEndPoint endpoint,
            SocketError expected, CancellationToken stop)
        {
            var accept = LinuxElevationSocket.Accept(listener, stop);
            using var caller = await LinuxElevationSocket.Connect(Path.Combine(directory, "bind.owner"), pid, uid, stop);
            var descriptor = await accept;
            LinuxElevationSocket.Expect(descriptor, pid, uid);
            var worker = Task.Run(() => LinuxBoundSocket.Serve(new LinuxElevationSocket.Connection(descriptor), stop));
            try
            {
                using var unexpected = LinuxBoundSocket.Acquire(caller,
                    LinuxBoundSocket.Request(endpoint, false, LinuxBindOptions.None, 0), stop);
            }
            catch (SocketException error) when (error.SocketErrorCode == expected) { return; }
            finally { await worker; }
            throw new IOException("The bind error was not reported as " + expected + ".");
        }
    }
}
