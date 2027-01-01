using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace __NAMESPACE__
{
#if WINDOWS_PROBE
    // RFC 8446 probe for platforms that do not expose the peer list through SslStream.
    internal sealed class Tls13 : IDisposable
    {
#if CHACHA20
        private static readonly int[] Ciphers = ChaCha20Poly1305.IsSupported
            ? new[] { 0x1301, 0x1302, 0x1303 } : new[] { 0x1301, 0x1302 };
#else
        private static readonly int[] Ciphers = { 0x1301, 0x1302 };
#endif
        private static readonly int[] SignatureSchemes = { 0x0804, 0x0805, 0x0806, 0x0403, 0x0503, 0x0603, 0x0809, 0x080A, 0x080B };
        private static readonly byte[] RetryRandom = {
            0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
            0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C };
        internal static bool Available => Environment.OSVersion.Version.Major >= 10;

        private readonly Stream stream;
        private readonly CancellationToken stop;
        private readonly bool requestStaple;
        private readonly byte[] random = RandomBytes(32);
        private readonly byte[] session = RandomBytes(32);
        private readonly Dictionary<int, ECDiffieHellmanCng> keys = new Dictionary<int, ECDiffieHellmanCng>();
        private readonly int[] groups;
        private readonly MemoryStream transcript = new MemoryStream();
        private readonly MemoryStream messages = new MemoryStream();
        private int readOffset;
        private int cipher;
        private int hashSize;
        private int offeredGroup;
        private TrafficKey serverKey;

        internal static async Task<Handshake> Probe(string host, string name, int port, CancellationToken stop, bool requestStaple)
        {
            using (var client = await Handshake.Connect(host, port, stop).ConfigureAwait(false))
            using (var probe = new Tls13(client.GetStream(), stop, requestStaple))
            {
                var result = new Handshake { Address = Handshake.ConnectedAddress(client) };
                try { await probe.Exchange(name, result).ConfigureAwait(false); }
                catch (Exception ex) when (result.Presented != null && (ex is IOException || ex is AuthenticationException || ex is CryptographicException))
                { result.Error = ex.Message; }
                return result;
            }
        }

        private Tls13(Stream stream, CancellationToken stop, bool requestStaple)
        {
            this.stream = stream;
            this.stop = stop;
            this.requestStaple = requestStaple;
            try
            {
                var key = new ECDiffieHellmanCng(ECCurve.CreateFromFriendlyName("curve25519"));
                try { key.ExportParameters(false); }
                catch { key.Dispose(); throw; }
                keys.Add(29, key);
                groups = new[] { 29, 23, 24, 25 };
            }
            catch (CryptographicException) { groups = new[] { 23, 24, 25 }; }
        }

        private async Task Exchange(string name, Handshake result)
        {
            await SendHello(name, groups[0], null).ConfigureAwait(false);
            var helloMessage = await ReadMessage(2).ConfigureAwait(false);
            var hello = ParseHello(helloMessage);
            cipher = hello.Cipher;
            hashSize = cipher == 0x1302 ? 48 : 32;
            if (hello.Random.AsSpan().SequenceEqual(RetryRandom))
            {
                var firstHash = TranscriptHash();
                transcript.SetLength(0);
                Append(Message(254, firstHash));
                Append(helloMessage);
                hello.Extensions.TryGetValue(44, out var cookie);
                int group = groups[0];
                if (hello.Extensions.TryGetValue(51, out var retryShare))
                {
                    var retry = new TlsVector(retryShare);
                    group = retry.Number(2);
                    retry.RequireEnd();
                    if (group == groups[0] || Array.IndexOf(groups, group) < 0)
                        throw new AuthenticationException("Invalid TLS 1.3 retry key share.");
                }
                else if (cookie == null) throw new AuthenticationException("Invalid TLS 1.3 HelloRetryRequest.");
                await SendHello(name, group, cookie).ConfigureAwait(false);
                helloMessage = await ReadMessage(2).ConfigureAwait(false);
                hello = ParseHello(helloMessage);
                if (hello.Cipher != cipher || hello.Random.AsSpan().SequenceEqual(RetryRandom))
                    throw new AuthenticationException("Invalid TLS 1.3 ServerHello after retry.");
            }
            Append(helloMessage);
            result.SetNegotiated(hello.Version, cipher);

            if (!hello.Extensions.TryGetValue(51, out var keyShare) || hello.Extensions.ContainsKey(41))
                throw new AuthenticationException("The TLS peer did not select certificate-based key exchange.");
            var sharedSecret = Agree(keyShare);
            byte[] handshakeSecret;
            try
            {
                var zeros = new byte[hashSize];
                var derived = Expand(Mac(zeros, zeros), "derived", Hash(Array.Empty<byte>()), hashSize);
                handshakeSecret = Mac(derived, sharedSecret);
            }
            finally { CryptographicOperations.ZeroMemory(sharedSecret); }
            var helloHash = TranscriptHash();
            var serverSecret = Expand(handshakeSecret, "s hs traffic", helloHash, hashSize);
            var clientSecret = Expand(handshakeSecret, "c hs traffic", helloHash, hashSize);
            CryptographicOperations.ZeroMemory(handshakeSecret);
            try
            {
                serverKey = MakeKey(serverSecret);
                Append(await ReadMessage(8).ConfigureAwait(false)); // EncryptedExtensions
                var next = await ReadMessage().ConfigureAwait(false);
                bool certificateRequested = next[0] == 13;
                if (certificateRequested)
                {
                    if (Body(next).Number(1) != 0) throw new AuthenticationException("Unexpected TLS client certificate request context.");
                    Append(next);
                    next = await ReadMessage(11).ConfigureAwait(false);
                }
                if (next[0] != 11) throw new AuthenticationException("The TLS peer did not send an X.509 certificate list.");
                result.Presented = TlsVector.Certificates(Body(next).Take(next.Length - 4), true, out var staples);
                if (requestStaple) result.StapledOcsp = staples;
                result.Leaf = result.Presented[0];
                result.IssuerCandidates = result.Presented;
                Append(next);

                var verify = await ReadMessage(15).ConfigureAwait(false);
                VerifyCertificate(result.Leaf, Body(verify));
                Append(verify);
                var finished = await ReadMessage(20).ConfigureAwait(false);
                if (!CryptographicOperations.FixedTimeEquals(Body(finished).Take(finished.Length - 4), FinishedVerifyData(serverSecret)))
                    throw new AuthenticationException("The TLS peer's Finished message failed verification.");
                Append(finished);

                using (var clientKey = MakeKey(clientSecret))
                {
                    if (certificateRequested)
                    {
                        var emptyCertificate = Message(11, new byte[4]);
                        Append(emptyCertificate);
                        await WriteRecord(clientKey.Protect(emptyCertificate, 22)).ConfigureAwait(false);
                    }
                    await WriteRecord(clientKey.Protect(Message(20, FinishedVerifyData(clientSecret)), 22)).ConfigureAwait(false);
                }
                result.Succeeded = true;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(serverSecret);
                CryptographicOperations.ZeroMemory(clientSecret);
            }
        }

        private ServerHello ParseHello(byte[] message)
        {
            var hello = new ServerHello(Body(message).Take(message.Length - 4));
            if (hello.Version != 0x0304) throw new AuthenticationException("The peer did not negotiate TLS 1.3.");
            if (!hello.SessionId.AsSpan().SequenceEqual(session) || Array.IndexOf(Ciphers, hello.Cipher) < 0)
                throw new AuthenticationException("The TLS peer selected invalid handshake parameters.");
            return hello;
        }

        private async Task SendHello(string name, int group, byte[] cookie)
        {
            offeredGroup = group;
            var share = Join(U16(group), Vector(2, PublicKey(group)));
            var extensions = new List<byte[]>
            {
                Extension(43, new byte[] { 2, 3, 4 }),
                Extension(10, Vector(2, U16(groups))),
                Extension(13, Vector(2, U16(SignatureSchemes))),
                Extension(50, Vector(2, U16(0x0401, 0x0501, 0x0601, 0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0809, 0x080A, 0x080B, 0x0201, 0x0203))),
                Extension(51, Vector(2, share))
            };
            if (StrictNetworkInput.Parse(name, "-ServerName", allowHostname: true, allowScope: false) == null)
                extensions.Add(Extension(0, Vector(2, Join(new byte[] { 0 }, Vector(2, Encoding.ASCII.GetBytes(name))))));
            if (requestStaple) extensions.Add(Extension(5, new byte[] { 1, 0, 0, 0, 0 }));
            if (cookie != null) extensions.Add(Extension(44, cookie));
            var hello = Message(1, Join(U16(0x0303), random, Vector(1, session), Vector(2, U16(Ciphers)),
                new byte[] { 1, 0 }, Vector(2, Join(extensions.ToArray()))));
            Append(hello);
            await WriteRecord(Join(new byte[] { 22, 3, 3 }, Vector(2, hello))).ConfigureAwait(false);
        }

        private byte[] PublicKey(int group)
        {
            if (!keys.TryGetValue(group, out var key))
            {
                key = new ECDiffieHellmanCng(group == 23 ? ECCurve.NamedCurves.nistP256 :
                    group == 24 ? ECCurve.NamedCurves.nistP384 : ECCurve.NamedCurves.nistP521);
                keys.Add(group, key);
            }
            var point = key.ExportParameters(false).Q;
            return group == 29 ? point.X : Join(new byte[] { 4 }, point.X, point.Y);
        }

        private byte[] Agree(byte[] share)
        {
            var vector = new TlsVector(share);
            int group = vector.Number(2);
            var publicKey = vector.Vector(2);
            vector.RequireEnd();
            if (group != offeredGroup) throw new AuthenticationException("The peer selected an unoffered TLS key share.");
            var key = keys[group];
            var parameters = key.ExportParameters(false);
            if (group == 29)
            {
                if (publicKey.Length != 32) throw new AuthenticationException("Invalid TLS X25519 key share length.");
                publicKey[31] &= 0x7f;
                parameters.Q = new ECPoint { X = publicKey, Y = new byte[32] };
            }
            else
            {
                var point = new TlsVector(publicKey);
                if (point.Number(1) != 4) throw new AuthenticationException("The peer sent a compressed TLS key share.");
                int size = parameters.Q.X.Length;
                parameters.Q = new ECPoint { X = point.Take(size), Y = point.Take(size) };
                point.RequireEnd();
            }
            using (var peer = new ECDiffieHellmanCng())
            {
                peer.ImportParameters(parameters);
                using (var peerKey = peer.PublicKey)
                {
#if MODERN_CRYPTO
                    var secret = key.DeriveRawSecretAgreement(peerKey);
#else
                    var secret = DeriveRawSecret(key, peerKey);
#endif
                    if (group == 29 && CryptographicOperations.FixedTimeEquals(secret, new byte[32]))
                        throw new AuthenticationException("The TLS X25519 key share produced an all-zero secret.");
                    return secret;
                }
            }
        }

#if !MODERN_CRYPTO
        private static byte[] DeriveRawSecret(ECDiffieHellmanCng key, ECDiffieHellmanPublicKey peerKey)
        {
            using (var agreement = key.DeriveSecretAgreementHandle(peerKey))
            {
                var secret = new byte[(key.KeySize + 7) / 8];
                int error = NCryptDeriveKey(agreement, "TRUNCATE", IntPtr.Zero, secret, secret.Length, out int length, 0);
                if (error != 0 || length != secret.Length)
                {
                    CryptographicOperations.ZeroMemory(secret);
                    throw new CryptographicException($"Windows raw key agreement failed (0x{error:X8}).");
                }
                Array.Reverse(secret); // NCrypt returns the raw secret in little-endian order.
                return secret;
            }
        }

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
        private static extern int NCryptDeriveKey(SafeNCryptSecretHandle agreement, string kdf, IntPtr parameters,
            [Out] byte[] output, int outputLength, out int resultLength, int flags);
#endif

        private void VerifyCertificate(byte[] leaf, TlsVector verify)
        {
            int scheme = verify.Number(2);
            var signature = verify.Vector(2);
            verify.RequireEnd();
            var input = Join(Encoding.ASCII.GetBytes(new string(' ', 64) + "TLS 1.3, server CertificateVerify\0"), TranscriptHash());
            if (Array.IndexOf(SignatureSchemes, scheme) < 0) throw new AuthenticationException("The TLS peer selected an unoffered signature algorithm.");
#pragma warning disable SYSLIB0057
            using (var cert = new X509Certificate2(leaf))
#pragma warning restore SYSLIB0057
            {
                bool valid;
                if ((scheme & 0xff) == 3)
                {
                    int bits = scheme == 0x0403 ? 256 : scheme == 0x0503 ? 384 : 521;
                    var hash = bits == 256 ? HashAlgorithmName.SHA256 : bits == 384 ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA512;
                    using (var ecdsa = cert.GetECDsaPublicKey())
                        valid = ecdsa != null && ecdsa.KeySize == bits &&
                            ecdsa.VerifyData(input, CertificateDetail.ToP1363(signature, (bits + 7) / 8), hash);
                }
                else
                {
                    var hash = scheme == 0x0804 || scheme == 0x0809 ? HashAlgorithmName.SHA256 :
                        scheme == 0x0805 || scheme == 0x080A ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA512;
                    var expectedOid = scheme <= 0x0806 ? "1.2.840.113549.1.1.1" : "1.2.840.113549.1.1.10";
                    using (var rsa = cert.GetRSAPublicKey())
                        valid = cert.PublicKey.Oid.Value == expectedOid && rsa != null && rsa.VerifyData(input, signature, hash, RSASignaturePadding.Pss);
                }
                if (!valid) throw new AuthenticationException("The TLS peer's CertificateVerify signature failed verification.");
            }
        }

        private async Task<byte[]> ReadMessage(int expected = -1)
        {
            while (true)
            {
                stop.ThrowIfCancellationRequested();
                if (messages.Length - readOffset >= 4)
                {
                    var available = new TlsVector(messages.GetBuffer(), readOffset, (int)messages.Length - readOffset);
                    int type = available.Number(1);
                    int length = available.Number(3);
                    if (length <= available.Remaining)
                    {
                        if (expected >= 0 && type != expected) throw new AuthenticationException($"Unexpected TLS handshake message {type}.");
                        var message = messages.GetBuffer().AsSpan(readOffset, 4 + length).ToArray();
                        readOffset += message.Length;
                        if (messages.Length == readOffset) { messages.SetLength(0); readOffset = 0; }
                        return message;
                    }
                }

                var header = await ReadBytes(5).ConfigureAwait(false);
                int size = (header[3] << 8) | header[4];
                if (header[1] != 3 || size > 16384 + (serverKey == null ? 0 : 256))
                    throw new AuthenticationException("Invalid TLS record header.");
                var body = await ReadBytes(size).ConfigureAwait(false);
                if (header[0] == 20 && size == 1 && body[0] == 1) continue; // Compatibility ChangeCipherSpec
                int contentType = header[0];
                if (serverKey != null)
                {
                    if (contentType != 23) throw new AuthenticationException("Unexpected cleartext record during TLS 1.3 handshake.");
                    body = serverKey.Unprotect(header, body, out contentType);
                }
                if (contentType == 21) throw new AuthenticationException($"The peer sent a TLS alert ({(body.Length == 2 ? body[1] : -1)}).");
                if (contentType != 22) throw new AuthenticationException("Unexpected record during TLS handshake.");
                if (messages.Length + body.Length > 17 * 1024 * 1024) throw new AuthenticationException("TLS handshake messages exceeded the capture limit.");
                messages.Write(body, 0, body.Length);
            }
        }

        private async Task<byte[]> ReadBytes(int length)
        {
            var bytes = new byte[length];
            int offset = 0;
            while (offset < length)
            {
                int read = await stream.ReadAsync(bytes, offset, length - offset, stop).ConfigureAwait(false);
                if (read == 0) throw new EndOfStreamException("The peer closed the TLS connection during the handshake.");
                offset += read;
            }
            return bytes;
        }

        private Task WriteRecord(byte[] data) => stream.WriteAsync(data, 0, data.Length, stop);
        private byte[] FinishedVerifyData(byte[] secret) => Mac(Expand(secret, "finished", Array.Empty<byte>(), hashSize), TranscriptHash());
        private TrafficKey MakeKey(byte[] secret) => new TrafficKey(Expand(secret, "key", Array.Empty<byte>(), cipher == 0x1301 ? 16 : 32),
            Expand(secret, "iv", Array.Empty<byte>(), 12), cipher == 0x1303);
        private byte[] Expand(byte[] secret, string label, byte[] context, int length) =>
            Mac(secret, Join(U16(length), Vector(1, Encoding.ASCII.GetBytes("tls13 " + label)), Vector(1, context), new byte[] { 1 }))
                .AsSpan(0, length).ToArray(); // All labels used here fit in one HKDF block.
        private byte[] Mac(byte[] key, byte[] data)
        {
            using (HMAC hash = hashSize == 48 ? (HMAC)new HMACSHA384(key) : new HMACSHA256(key)) return hash.ComputeHash(data);
        }
        private byte[] Hash(byte[] data)
        {
            using (HashAlgorithm hash = hashSize == 48 ? (HashAlgorithm)SHA384.Create() : SHA256.Create()) return hash.ComputeHash(data);
        }
        private byte[] TranscriptHash() => Hash(transcript.ToArray());
        private void Append(byte[] message) => transcript.Write(message, 0, message.Length);
        private static TlsVector Body(byte[] message) => new TlsVector(message, 4, message.Length - 4);
        private static byte[] Message(byte type, byte[] body) => Join(new byte[] { type }, Vector(3, body));
        private static byte[] Extension(int type, byte[] body) => Join(U16(type), Vector(2, body));

        private static byte[] RandomBytes(int length)
        {
            var result = new byte[length];
            RandomNumberGenerator.Fill(result);
            return result;
        }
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

        public void Dispose()
        {
            foreach (var key in keys.Values) key.Dispose();
            serverKey?.Dispose();
            transcript.Dispose();
            messages.Dispose();
        }

        private sealed class TrafficKey : IDisposable
        {
            private readonly AesGcm aes;
#if CHACHA20
            private readonly ChaCha20Poly1305 chaCha;
#endif
            private readonly byte[] iv;
            private ulong sequence;
            internal TrafficKey(byte[] key, byte[] iv, bool useChaCha)
            {
                try
                {
#if CHACHA20
                    if (useChaCha) chaCha = new ChaCha20Poly1305(key);
                    else
#endif
#if MODERN_CRYPTO
                        aes = new AesGcm(key, 16);
#else
#pragma warning disable SYSLIB0053
                        aes = new AesGcm(key);
#pragma warning restore SYSLIB0053
#endif
                }
                finally { CryptographicOperations.ZeroMemory(key); }
                this.iv = iv;
            }
            private byte[] Nonce()
            {
                var nonce = (byte[])iv.Clone();
                ulong counter = sequence++;
                for (int i = nonce.Length - 1; counter != 0; i--, counter >>= 8) nonce[i] ^= (byte)counter;
                return nonce;
            }
            internal byte[] Unprotect(byte[] header, byte[] body, out int type)
            {
                if (body.Length <= 16) throw new AuthenticationException("Truncated encrypted TLS record.");
                var plain = new byte[body.Length - 16];
                var nonce = Nonce();
#if CHACHA20
                if (chaCha != null) chaCha.Decrypt(nonce, body.AsSpan(0, plain.Length), body.AsSpan(plain.Length), plain, header);
                else
#endif
                    aes.Decrypt(nonce, body.AsSpan(0, plain.Length), body.AsSpan(plain.Length), plain, header);
                int i = plain.Length - 1;
                while (i >= 0 && plain[i] == 0) i--;
                if (i < 0) throw new AuthenticationException("The encrypted TLS record has no content type.");
                type = plain[i];
                return plain.AsSpan(0, i).ToArray();
            }
            internal byte[] Protect(byte[] body, byte type)
            {
                var plain = Join(body, new byte[] { type });
                var header = Join(new byte[] { 23, 3, 3 }, U16(plain.Length + 16));
                var encrypted = new byte[plain.Length + 16];
                var nonce = Nonce();
#if CHACHA20
                if (chaCha != null) chaCha.Encrypt(nonce, plain, encrypted.AsSpan(0, plain.Length), encrypted.AsSpan(plain.Length), header);
                else
#endif
                    aes.Encrypt(nonce, plain, encrypted.AsSpan(0, plain.Length), encrypted.AsSpan(plain.Length), header);
                return Join(header, encrypted);
            }
            public void Dispose()
            {
                aes?.Dispose();
#if CHACHA20
                chaCha?.Dispose();
#endif
            }
        }
    }
#endif
}
