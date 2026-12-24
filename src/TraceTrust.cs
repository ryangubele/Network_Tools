using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace NetworkTools.Traces
{
    public sealed partial class TraceHub
    {
        readonly HashSet<string> disabledPermissions = new HashSet<string>();
        readonly HashSet<string> forgottenKeys = new HashSet<string>();

        // Display only. Trust decisions always use the entire certificate fingerprint.
        static readonly SemaphoreSlim wordWorker = new SemaphoreSlim(1, 1);
        readonly Dictionary<string, Task<string>> wordTasks = new Dictionary<string, Task<string>>();
        string[] wordList;

        public Task<string> VerificationWords(string key, string listPath)
        {
            if (!Fingerprint(key)) return Task.FromResult<string>(null);
            lock (gate)
            {
                if (disposed || !((identity != null && Identity.Fingerprint(identity) == key) ||
                    peers.Any(p => p.Key == key || p.Expected == key) || Saved(key, ".verified")))
                    return Task.FromResult<string>(null);
                if (wordTasks.TryGetValue(key, out var found)) return found;
                if (wordTasks.Count >= 32)
                {
                    var completed = wordTasks.FirstOrDefault(entry => entry.Value.IsCompleted).Key;
                    if (completed == null) return Task.FromResult<string>(null);
                    wordTasks.Remove(completed);
                }
                // Never run the derivation inline on the HTTP thread or under the hub lock.
                return wordTasks[key] = Task.Run(async () => {
                    await wordWorker.WaitAsync().ConfigureAwait(false);
                    try
                    {
                        lock (gate) { if (disposed) return null; }
                        if (wordList == null)
                            wordList = File.ReadLines(listPath).Where(line => !line.StartsWith("//", StringComparison.Ordinal))
                                .SelectMany(line => line.Split((char[])null, StringSplitOptions.RemoveEmptyEntries)).ToArray();
                        if (wordList.Length != 7776) return null;
                        return DeriveWords(key, wordList);
                    }
                    catch (Exception) { return null; } // The UI still has the full fingerprint.
                    finally { wordWorker.Release(); }
                });
            }
        }

        static string DeriveWords(string key, string[] words)
        {
            var fingerprint = new byte[32];
            for (int i = 0; i < fingerprint.Length; i++)
                fingerprint[i] = Convert.ToByte(key.Substring(i * 2, 2), 16);
            // This label, byte order and word order are shared by all v1 installations.
            var label = Encoding.ASCII.GetBytes("NetworkTools trace words v1");
            ulong value = 0;
#pragma warning disable SYSLIB0060 // PowerShell 7.0 predates the static Pbkdf2 method.
            using (var kdf = new Rfc2898DeriveBytes(fingerprint, label, 1000000, HashAlgorithmName.SHA256))
                foreach (byte b in kdf.GetBytes(8)) value = (value << 8) | b;
#pragma warning restore SYSLIB0060
            var phrase = new string[5];
            for (int i = phrase.Length - 1; i >= 0; i--)
            {
                phrase[i] = words[value % 7776];
                value /= 7776;
            }
            return String.Join(" ", phrase);
        }

        FileSystemWatcher trustChanges;
        public void Watch(Action wake)
        {
            Wake = wake;
            WatchTrust();
        }

        void WatchTrust()
        {
            if (Wake == null || trustChanges != null || !Directory.Exists(directory)) return;
            try
            {
                trustChanges = new FileSystemWatcher(directory) { NotifyFilter = NotifyFilters.FileName };
                trustChanges.Created += (s,e) => Changed();
                trustChanges.Deleted += (s,e) => Changed();
                trustChanges.Renamed += (s,e) => Changed();
                trustChanges.Error += (s,e) => Changed();
                trustChanges.EnableRaisingEvents = true;
            }
            catch (Exception e) when (e is IOException || e is UnauthorizedAccessException || e is PlatformNotSupportedException)
            {
                // Next still reconciles trust during normal server maintenance.
                trustChanges?.Dispose();
                trustChanges = null;
            }
        }

        X509Certificate2 LoadIdentity()
        {
            if (temporaryIdentity) return Identity.Load(true);
            Directory.CreateDirectory(directory);
            WatchTrust();
            var path = Path.Combine(directory, "identity");
            // Serialize first use across CLI and web processes in this profile.
            var start = Environment.TickCount64;
            FileStream handle;
            while (true)
            {
                try { handle = File.Open(path + ".lock", FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None); break; }
                catch (IOException) when (Environment.TickCount64 - start < 5000) { System.Threading.Thread.Sleep(50); }
            }
            using (handle)
            {
                string expected = File.Exists(path) ? File.ReadAllText(path) : null;
                var certificate = Identity.Load(false, expected);
                if (expected == null)
                {
                    try { WriteRecord(path, Identity.Fingerprint(certificate)); }
                    catch { certificate.Dispose(); throw; }
                }
                return certificate;
            }
        }

        // Only the complete key identifies a peer. Endpoint history provides
        // change warnings and can contain several keys for a shared address.
        static bool Fingerprint(string key) => key != null &&
            System.Text.RegularExpressions.Regex.IsMatch(key, @"\A[0-9A-F]{64}\z");

        string KeyPath(string key, string suffix)
        {
            if (!Fingerprint(key)) throw new ArgumentException("Invalid fingerprint.");
            return Path.Combine(directory, key + suffix);
        }

        static string EndpointToken(string endpoint)
        {
            using (var hash = SHA256.Create())
                return BitConverter.ToString(hash.ComputeHash(Encoding.UTF8.GetBytes(endpoint))).Replace("-", "");
        }

        static IEnumerable<string> Endpoints(Peer peer)
        {
            if (!String.IsNullOrEmpty(peer.Host))
                yield return EndpointToken("host/" + peer.Host.ToLowerInvariant() + "/" + peer.Port);
            yield return EndpointToken("ip/" + peer.Endpoint);
        }

        static void WriteRecord(string path, string value)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path));
            var tmp = path + "." + Guid.NewGuid().ToString("N");
            try
            {
                File.WriteAllText(tmp, value);
                File.Move(tmp, path, true);
            }
            finally { File.Delete(tmp); }
        }

        bool Saved(string key, string suffix)
        {
            if (directory == null || !Fingerprint(key)) return false;
            var path = KeyPath(key, suffix);
            try { return File.Exists(path) && File.ReadAllText(path) == key; }
            catch (IOException) { return false; }
            catch (UnauthorizedAccessException) { return false; }
        }

        string[] SavedKeys(string suffix)
        {
            if (CommandSession || !Directory.Exists(directory)) return Array.Empty<string>();
            try
            {
                return Directory.EnumerateFiles(directory, "*" + suffix).Select(Path.GetFileNameWithoutExtension)
                    .Where(k => Saved(k, suffix)).OrderBy(k => k).ToArray();
            }
            catch (IOException) { return Array.Empty<string>(); }
            catch (UnauthorizedAccessException) { return Array.Empty<string>(); }
        }

        public object[] SavedPeers()
        {
            lock (gate) return SavedKeys(".verified")
                .Select(key => new { Fingerprint = key, AutoAccept = Saved(key, ".auto-accept") }).ToArray();
        }

        bool AlwaysAccept(Peer p)
        {
            if (CommandSession || !p.Verified || disabledPermissions.Contains(p.Key) ||
                !Saved(p.Key, ".verified") || !Saved(p.Key, ".auto-accept")) return false;
            p.SavedAuto = true;
            return true;
        }

        static bool MissingRecord(string path)
        {
            // File.Exists also returns false for read errors. Only confirmed
            // removal by another instance should tear down a live session.
            try { File.GetAttributes(path); }
            catch (FileNotFoundException) { return true; }
            catch (DirectoryNotFoundException) { return true; }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            return false;
        }

        void RefreshTrust()
        {
            if (directory == null) return;
            bool changed = false;
            foreach (var p in peers.Where(p => p.Verified).ToArray())
            {
                if (MissingRecord(KeyPath(p.Key, ".verified"))) RemovePeer(p);
                else if (p.SavedAuto && MissingRecord(KeyPath(p.Key, ".auto-accept"))) DisableAutoAccept(p);
                else continue;
                changed = true;
            }
            if (!changed) return;
            Changed();
            StopUnused();
            FlushRecordings(true);
        }

        void LoadTrust(Peer peer)
        {
            if (directory == null || !Directory.Exists(directory)) return;
            if (!forgottenKeys.Contains(peer.Key) && Saved(peer.Key, ".verified"))
            {
                peer.Expected = peer.Key;
                return;
            }
            foreach (var token in Endpoints(peer))
            {
                var keys = Directory.EnumerateFiles(directory, token + ".*.endpoint")
                    .Select(f => Path.GetExtension(Path.GetFileNameWithoutExtension(f)).TrimStart('.'))
                    .Where(k => Saved(k, ".verified")).ToArray();
                if (keys.Length != 0 && !keys.Contains(peer.Key))
                {
                    peer.Expected = keys[0];
                    return;
                }
            }
        }

        void Remember(Peer peer)
        {
            if (directory != null)
            {
                foreach (var token in Endpoints(peer))
                    WriteRecord(Path.Combine(directory, token + "." + peer.Key + ".endpoint"), peer.Key);
                WriteRecord(KeyPath(peer.Key, ".verified"), peer.Key);
            }
            forgottenKeys.Remove(peer.Key);
            peer.Expected = peer.Key;
        }

        void Revoke(string key, bool forget)
        {
            if (directory == null || CommandSession || !Fingerprint(key))
                throw new InvalidOperationException("Choose a saved peer key.");
            disabledPermissions.Add(key);
            if (forget) forgottenKeys.Add(key);
            // Withdraw every active grant before any potentially failing file I/O.
            foreach (var p in peers.Where(p => p.Key == key).ToArray())
            {
                if (forget) RemovePeer(p);
                else DisableAutoAccept(p);
            }
            StopUnused();
            FlushRecordings(true);
            if (!Directory.Exists(directory)) return;
            try
            {
                File.Delete(KeyPath(key, ".auto-accept"));
                if (!forget) return;
                File.Delete(KeyPath(key, ".verified"));
                foreach (var file in Directory.EnumerateFiles(directory, "*." + key + ".endpoint"))
                    File.Delete(file);
            }
            catch (Exception error) when (error is IOException || error is UnauthorizedAccessException)
            {
                throw new InvalidOperationException("Auto-accept is off for this session. Could not update saved permissions. Check the profile folder and retry before restarting.", error);
            }
        }
    }
}
