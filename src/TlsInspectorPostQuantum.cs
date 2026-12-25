using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Sockets;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace __NAMESPACE__
{
    // One ClientHello sent to the server and the first thing it answered with.
    public sealed class GroupProbe
    {
        public string Name { get; internal set; }
        public int[] OfferedGroups { get; internal set; }
        public int HelloBytes { get; internal set; }
        // HelloRetryRequest, ServerHello, OlderVersion, Alert, Closed, Reset, Timeout, NotTls, Invalid, or Unreachable.
        public string Outcome { get; internal set; }
        public int SelectedGroup { get; internal set; }
        public int Alert { get; internal set; } = -1;
        public string Detail { get; internal set; }
    }

    // Detects hybrid post-quantum key exchange from the server's first reply. A server that
    // supports a group offered without a key share answers with a HelloRetryRequest naming it,
    // so no ML-KEM implementation is needed. The client never completes a handshake.
    public static class KeyExchangeProbe
    {
        public static readonly int[] HybridGroups = { 0x11EC, 0x11EB, 0x11ED, 0x6399 };
        public static readonly int[] ClassicalGroups = { 29, 23, 24 };
        private static readonly int[] Ciphers = { 0x1301, 0x1302, 0x1303 };
        private static readonly int[] SignatureSchemes = {
            0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0809, 0x080A, 0x080B, 0x0807, 0x0808,
            0x0904, 0x0905, 0x0906, 0x0401, 0x0501, 0x0601 };
        private static readonly byte[] RetryRandom = {
            0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
            0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C };

        public static string GroupName(int group)
        {
            switch (group)
            {
                case 0x11EC: return "X25519MLKEM768";
                case 0x11EB: return "SecP256r1MLKEM768";
                case 0x11ED: return "SecP384r1MLKEM1024";
                case 0x6399: return "X25519Kyber768Draft00";
                case 0x639A: return "SecP256r1Kyber768Draft00";
                case 0x0200: return "MLKEM512";
                case 0x0201: return "MLKEM768";
                case 0x0202: return "MLKEM1024";
                case 29: return "X25519";
                case 30: return "X448";
                case 23: return "secp256r1";
                case 24: return "secp384r1";
                case 25: return "secp521r1";
                default: return $"0x{group:X4}";
            }
        }

        public static bool IsPostQuantum(int group) => group == 0x11EC || group == 0x11EB || group == 0x11ED || group == 0x6399 ||
            group == 0x639A || group == 0x0200 || group == 0x0201 || group == 0x0202;

        // Runs one probe per hybrid group, a classical baseline, and a browser-sized preference probe, concurrently.
        public static GroupProbe[] Run(string host, string serverName, int port, int timeoutMs, CancellationToken stop)
        {
            StrictNetworkInput.Parse(serverName, "-ServerName", allowHostname: true, allowScope: false);
            // Some servers stay silent rather than alert on an unsupported group, so the small probes
            // give up sooner. The browser-sized probe keeps the full timeout because silence is its finding.
            int groupTimeout = Math.Min(timeoutMs, 5000);
            var probes = new List<Task<GroupProbe>>();
            foreach (var group in HybridGroups)
                probes.Add(Probe(host, serverName, port, GroupName(group), new[] { group }, false, groupTimeout, stop));
            probes.Add(Probe(host, serverName, port, "Classical", ClassicalGroups, false, groupTimeout, stop));
            probes.Add(Probe(host, serverName, port, "Preference", new[] { 0x11EC, 0x11EB, 0x11ED, 29, 23, 24 }, true, timeoutMs, stop));
            return Task.WhenAll(probes).GetAwaiter().GetResult();
        }

        public static async Task<GroupProbe> Probe(string host, string name, int port, string label, int[] groups, bool shares,
            int timeoutMs, CancellationToken stop)
        {
            var hello = ClientHello(name, groups, shares);
            var result = new GroupProbe { Name = label, OfferedGroups = groups, HelloBytes = hello.Length };
            using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop))
            {
                deadline.CancelAfter(timeoutMs);
                TcpClient client;
                try { client = await Handshake.Connect(host, port, deadline.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) when (!stop.IsCancellationRequested)
                {
                    result.Outcome = "Unreachable";
                    result.Detail = $"The connection timed out after {timeoutMs} ms.";
                    return result;
                }
                catch (SocketException ex)
                {
                    result.Outcome = "Unreachable";
                    result.Detail = ex.Message;
                    return result;
                }
                using (client)
                using (deadline.Token.Register(client.Dispose))
                {
                    try
                    {
                        var stream = client.GetStream();
                        await stream.WriteAsync(hello, 0, hello.Length, deadline.Token).ConfigureAwait(false);
                        await ReadReply(stream, result, deadline.Token).ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is IOException || ex is SocketException || ex is ObjectDisposedException ||
                        ex is OperationCanceledException)
                    {
                        stop.ThrowIfCancellationRequested();
                        if (deadline.IsCancellationRequested)
                        {
                            result.Outcome = "Timeout";
                            result.Detail = $"No reply within {timeoutMs} ms.";
                        }
                        else if (ex is EndOfStreamException)
                        {
                            result.Outcome = "Closed";
                            result.Detail = ex.Message;
                        }
                        else
                        {
                            result.Outcome = "Reset";
                            result.Detail = (ex.InnerException ?? ex).Message;
                        }
                    }
                    catch (InvalidDataException ex)
                    {
                        result.Outcome = "Invalid";
                        result.Detail = ex.Message;
                    }
                }
            }
            return result;
        }

        private static async Task ReadReply(Stream stream, GroupProbe result, CancellationToken stop)
        {
            using (var messages = new MemoryStream())
            {
                bool first = true;
                while (true)
                {
                    var header = await ReadBytes(stream, 5, first, stop).ConfigureAwait(false);
                    first = false;
                    int type = header[0];
                    int size = (header[3] << 8) | header[4];
                    if (type < 20 || type > 23 || header[1] != 3 || size == 0 || size > 16384 + 256)
                    {
                        result.Outcome = "NotTls";
                        result.Detail = "The server did not answer with a TLS record.";
                        return;
                    }
                    var body = await ReadBytes(stream, size, false, stop).ConfigureAwait(false);
                    if (type == 20) continue; // Middlebox compatibility ChangeCipherSpec
                    if (type == 21)
                    {
                        if (body.Length != 2) throw new InvalidDataException("The server sent a malformed TLS alert.");
                        result.Outcome = "Alert";
                        result.Alert = body[1];
                        result.Detail = AlertName(body[1]);
                        return;
                    }
                    if (type != 22) throw new InvalidDataException("The server sent application data before a ServerHello.");
                    messages.Write(body, 0, body.Length);
                    if (messages.Length > 65536) throw new InvalidDataException("The ServerHello exceeded 64 KiB.");
                    if (messages.Length < 4) continue;
                    var available = new TlsVector(messages.GetBuffer(), 0, (int)messages.Length);
                    int messageType = available.Number(1);
                    int length = available.Number(3);
                    if (messageType != 2) throw new InvalidDataException($"The server sent handshake message {messageType} instead of a ServerHello.");
                    if (length > available.Remaining) continue;
                    Classify(new ServerHello(available.Take(length)), result);
                    return;
                }
            }
        }

        private static void Classify(ServerHello hello, GroupProbe result)
        {
            bool retry = hello.Random.AsSpan().SequenceEqual(RetryRandom);
            if (hello.Version != 0x0304)
            {
                result.Outcome = "OlderVersion";
                result.Detail = hello.Version == 0x0303 ? "TLS 1.2" : $"Version 0x{hello.Version:X4}";
                return;
            }
            result.Outcome = retry ? "HelloRetryRequest" : "ServerHello";
            if (hello.Extensions.TryGetValue(51, out var share))
            {
                var vector = new TlsVector(share);
                result.SelectedGroup = vector.Number(2);
                if (retry) vector.RequireEnd();
            }
            else if (!retry) result.Detail = "The ServerHello has no key share.";
            if (result.SelectedGroup != 0 && Array.IndexOf(result.OfferedGroups, result.SelectedGroup) < 0)
            {
                result.Outcome = "Invalid";
                result.Detail = $"The server selected {GroupName(result.SelectedGroup)}, which the probe did not offer.";
            }
        }

        private static async Task<byte[]> ReadBytes(Stream stream, int length, bool first, CancellationToken stop)
        {
            var bytes = new byte[length];
            int offset = 0;
            while (offset < length)
            {
                int read = await stream.ReadAsync(bytes, offset, length - offset, stop).ConfigureAwait(false);
                if (read == 0)
                    throw new EndOfStreamException(first && offset == 0 ? "The server closed the connection without replying."
                        : "The server closed the connection mid-record.");
                offset += read;
            }
            return bytes;
        }

        public static string AlertName(int alert)
        {
            switch (alert)
            {
                case 10: return "unexpected_message";
                case 40: return "handshake_failure";
                case 47: return "illegal_parameter";
                case 50: return "decode_error";
                case 70: return "protocol_version";
                case 71: return "insufficient_security";
                case 80: return "internal_error";
                case 109: return "missing_extension";
                case 110: return "unsupported_extension";
                case 112: return "unrecognized_name";
                case 120: return "no_application_protocol";
                default: return $"alert {alert}";
            }
        }

        public static byte[] ClientHello(string name, int[] groups, bool shares, bool tls12Status = false)
        {
            var extensions = new List<byte[]>();
            if (StrictNetworkInput.Parse(name, "-ServerName", allowHostname: true, allowScope: false) == null)
                extensions.Add(Extension(0, Vector(2, Join(new byte[] { 0 }, Vector(2, Encoding.ASCII.GetBytes(name))))));
            extensions.Add(Extension(10, Vector(2, U16(groups))));
            extensions.Add(Extension(13, Vector(2, U16(SignatureSchemes))));
            int[] ciphers = Ciphers;
            if (tls12Status)
            {
                extensions.Add(Extension(5, new byte[] { 1, 0, 0, 0, 0 }));
                extensions.Add(Extension(11, new byte[] { 1, 0 }));
                ciphers = new[] { 0xc02b, 0xc02c, 0xc02f, 0xc030, 0x009c, 0x009d, 0xc013, 0xc014 };
            }
            else
            {
                extensions.Add(Extension(43, new byte[] { 2, 3, 4 }));
                extensions.Add(Extension(45, new byte[] { 1, 1 }));
                extensions.Add(Extension(51, Vector(2, shares ? KeyShares() : Array.Empty<byte>())));
            }
            var random = new byte[32];
            var session = new byte[32];
            RandomNumberGenerator.Fill(random);
            RandomNumberGenerator.Fill(session);
            byte[] Body() => Join(U16(0x0303), random, Vector(1, session), Vector(2, U16(ciphers)), new byte[] { 1, 0 },
                Vector(2, Join(extensions.ToArray())));
            var body = Body();
            // Some servers mishandle a ClientHello of 256 to 511 bytes, so pad it to 512 (RFC 7685).
            int length = body.Length + 4;
            if (length > 255 && length < 512)
            {
                int padding = 512 - length >= 5 ? 512 - length - 4 : 1;
                extensions.Add(Extension(21, new byte[padding]));
                body = Body();
            }
            var hello = Join(new byte[] { 1 }, Vector(3, body));
            return Join(new byte[] { 22, 3, 1 }, Vector(2, hello));
        }

        // A browser-like offer: shares for X25519MLKEM768 and X25519. The keys are well formed so the
        // server accepts them, but the probe never derives a shared secret.
        private static byte[] KeyShares()
        {
            var hybrid = Join(MlKem768EncapsulationKey(), X25519PublicKey(RandomScalar()));
            return Join(U16(0x11EC), Vector(2, hybrid), U16(29), Vector(2, X25519PublicKey(RandomScalar())));
        }

        private static byte[] RandomScalar()
        {
            var scalar = new byte[32];
            RandomNumberGenerator.Fill(scalar);
            return scalar;
        }

        // RFC 7748 X25519(scalar, 9). Servers that validate the public key reject random bytes, because
        // most points are outside the prime-order subgroup. Not constant time: the scalar is discarded.
        internal static byte[] X25519PublicKey(byte[] scalar)
        {
            var clamped = (byte[])scalar.Clone();
            clamped[0] &= 248;
            clamped[31] &= 127;
            clamped[31] |= 64;
            var k = new BigInteger(Join(clamped, new byte[] { 0 }));
            var p = BigInteger.Pow(2, 255) - 19;
            BigInteger x2 = 1, z2 = 0, x3 = 9, z3 = 1;
            for (int t = 254; t >= 0; t--)
            {
                bool bit = !(k >> t).IsEven;
                if (bit) { (x2, x3) = (x3, x2); (z2, z3) = (z3, z2); }
                var a = (x2 + z2) % p;
                var b = (x2 - z2 + p) % p;
                var aa = a * a % p;
                var bb = b * b % p;
                var e = (aa - bb + p) % p;
                var da = (x3 - z3 + p) % p * a % p;
                var cb = (x3 + z3) % p * b % p;
                x3 = BigInteger.Pow(da + cb, 2) % p;
                z3 = 9 * BigInteger.Pow((da - cb + p) % p, 2) % p;
                x2 = aa * bb % p;
                z2 = e * ((aa + 121665 * e) % p) % p;
                if (bit) { (x2, x3) = (x3, x2); (z2, z3) = (z3, z2); }
            }
            var u = x2 * BigInteger.ModPow(z2, p - 2, p) % p;
            var bytes = u.ToByteArray();
            var key = new byte[32];
            Array.Copy(bytes, key, Math.Min(32, bytes.Length));
            return key;
        }

        private static byte[] MlKem768EncapsulationKey()
        {
            // FIPS 203 ByteEncode12 of 768 coefficients below q = 3329, followed by the 32-byte seed rho.
            var key = new byte[1184];
            var random = new byte[2 * 768 * 2];
            var coefficients = new int[768];
            int count = 0;
            while (count < coefficients.Length)
            {
                RandomNumberGenerator.Fill(random);
                for (int i = 0; i + 1 < random.Length && count < coefficients.Length; i += 2)
                {
                    int value = (random[i] | (random[i + 1] << 8)) & 0xFFF;
                    if (value < 3329) coefficients[count++] = value;
                }
            }
            for (int i = 0, j = 0; i < coefficients.Length; i += 2, j += 3)
            {
                int a = coefficients[i], b = coefficients[i + 1];
                key[j] = (byte)a;
                key[j + 1] = (byte)((a >> 8) | ((b & 0xF) << 4));
                key[j + 2] = (byte)(b >> 4);
            }
            RandomNumberGenerator.Fill(key.AsSpan(1152));
            return key;
        }

        private static byte[] Extension(int type, byte[] body) => Join(U16(type), Vector(2, body));
        private static byte[] Join(params byte[][] parts)
        {
            using (var stream = new MemoryStream())
            {
                foreach (var part in parts) stream.Write(part, 0, part.Length);
                return stream.ToArray();
            }
        }
        private static byte[] U16(params int[] values)
        {
            var result = new byte[values.Length * 2];
            for (int i = 0; i < values.Length; i++) { result[2 * i] = (byte)(values[i] >> 8); result[2 * i + 1] = (byte)values[i]; }
            return result;
        }
        private static byte[] Vector(int lengthBytes, byte[] body)
        {
            var length = new byte[lengthBytes];
            for (int i = 0; i < lengthBytes; i++) length[lengthBytes - i - 1] = (byte)(body.Length >> (8 * i));
            return Join(length, body);
        }
    }
}
