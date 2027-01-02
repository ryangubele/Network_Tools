namespace NetworkTools.Elevation
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Threading;
    using System.Threading.Tasks;

    internal static class LinuxElevationWorker
    {
        internal static void Run(string directory, string role, int owner, Action<LinuxElevationSocket.Connection, CancellationToken> serve)
        {
            string prefix = "/tmp/network-tools-";
            if (owner <= 1 || !directory.StartsWith(prefix, StringComparison.Ordinal) ||
                !Guid.TryParseExact(directory.Substring(prefix.Length), "N", out _) || (role != "packet" && role != "bind"))
                throw new ArgumentException("Invalid Linux helper startup parameters.");
            RunAsync(directory, role, owner, serve).GetAwaiter().GetResult();
        }

        static async Task RunAsync(string directory, string role, int owner,
            Action<LinuxElevationSocket.Connection, CancellationToken> serve)
        {
            uint uid = LinuxElevationSocket.geteuid();
            if (uid == 0) throw new UnauthorizedAccessException("Linux network workers must run as the requesting user.");
            string path = Path.Combine(directory, role + ".worker");
            using var listener = LinuxElevationSocket.Listen(path, ElevationLifetime.MaxOperations);
            using var startup = new CancellationTokenSource(20000);
            using var control = await LinuxElevationSocket.Connect(Path.Combine(directory, role + ".owner"), owner, uid, startup.Token)
                .ConfigureAwait(false);
            await LinuxElevationSocket.Handshake(control, true, startup.Token).ConfigureAwait(false);
            using var operationStop = new CancellationTokenSource();
            var work = new List<Task>();
            _ = WatchOwner();
            try
            {
                while (!operationStop.IsCancellationRequested)
                {
                    var socket = await LinuxElevationSocket.Accept(listener, operationStop.Token).ConfigureAwait(false);
                    try { LinuxElevationSocket.Expect(socket, owner, uid); }
                    catch (IOException) { socket.Dispose(); continue; }
                    var connection = new LinuxElevationSocket.Connection(socket);
                    work.RemoveAll(task => task.IsCompleted);
                    if (work.Count >= ElevationLifetime.MaxOperations) { connection.Dispose(); continue; }
                    work.Add(Task.Factory.StartNew(() => serve(connection, operationStop.Token),
                        CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default));
                }
            }
            catch (OperationCanceledException) when (operationStop.IsCancellationRequested) { }
            finally
            {
                operationStop.Cancel();
                await Task.WhenAny(Task.WhenAll(work), Task.Delay(2000)).ConfigureAwait(false);
                try
                {
                    if (!LinuxElevationSocket.IsProcessRunning(owner)) LinuxElevationSocket.RemoveDirectory(directory);
                    else
                    {
                        LinuxElevationSocket.RemoveWorkerFiles(directory, role);
                        Directory.Delete(directory);
                    }
                }
                catch (IOException) { } // The other worker may still be using the directory.
            }

            async Task WatchOwner()
            {
                try { await control.ReadAsync(new byte[1], 0, 1, operationStop.Token).ConfigureAwait(false); }
                catch (Exception error) when (error is IOException || error is ObjectDisposedException || error is OperationCanceledException) { }
                finally { try { operationStop.Cancel(); } catch (ObjectDisposedException) { } }
            }
        }
    }
}
