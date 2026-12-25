using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace NetworkTools.Ntp
{
    // X509CertificateLoader (.NET 9) and AesGcm with a tag size (.NET 8) are newer than PowerShell 7.0's .NET Core 3.1.
#pragma warning disable SYSLIB0057, SYSLIB0053
    internal static class Bytes
    {
        public static byte[] Join(params byte[][] parts)
        {
            int total = 0;
            foreach (var part in parts) total += part.Length;
            var result = new byte[total];
            int offset = 0;
            foreach (var part in parts) { Buffer.BlockCopy(part, 0, result, offset, part.Length); offset += part.Length; }
            return result;
        }

        public static byte[] U16(params int[] values)
        {
            var result = new byte[values.Length * 2];
            for (int i = 0; i < values.Length; i++) { result[2 * i] = (byte)(values[i] >> 8); result[2 * i + 1] = (byte)values[i]; }
            return result;
        }

        public static byte[] Vector(int lengthBytes, byte[] body)
        {
            var length = new byte[lengthBytes];
            for (int i = 0; i < lengthBytes; i++) length[lengthBytes - i - 1] = (byte)(body.Length >> (8 * i));
            return Join(length, body);
        }

        public static byte[] Random(int length)
        {
            var result = new byte[length];
            RandomNumberGenerator.Fill(result);
            return result;
        }

        public static byte[] Slice(byte[] data, int offset, int length)
        {
            var result = new byte[length];
            Buffer.BlockCopy(data, offset, result, 0, length);
            return result;
        }

        public static string Hex(byte[] data)
        {
            return data == null ? "" : BitConverter.ToString(data).Replace("-", "");
        }
    }

    internal sealed class Reader
    {
        private readonly byte[] data;
        private int position;
        private readonly int end;

        public Reader(byte[] data) : this(data, 0, data.Length) { }
        public Reader(byte[] data, int offset, int length) { this.data = data; position = offset; end = offset + length; }

        public int Remaining { get { return end - position; } }
        public int Position { get { return position; } }

        public int Number(int size)
        {
            if (Remaining < size) throw new TlsException(50, "A TLS message ended early.");
            int value = 0;
            for (int i = 0; i < size; i++) value = (value << 8) | data[position++];
            return value;
        }

        public byte[] Take(int length)
        {
            if (length < 0 || Remaining < length) throw new TlsException(50, "A TLS message ended early.");
            var result = Bytes.Slice(data, position, length);
            position += length;
            return result;
        }

        public byte[] Vector(int lengthBytes) { return Take(Number(lengthBytes)); }

        public void RequireEnd()
        {
            if (Remaining != 0) throw new TlsException(50, "A TLS message has trailing data.");
        }
    }

    public sealed class TlsException : IOException
    {
        public int Alert { get; private set; }
        public TlsException(int alert, string message) : base(message) { Alert = alert; }
    }

    // AES-CMAC (RFC 4493) and AES-SIV (RFC 5297) built on the AES block cipher.
    public sealed class AesCmac : IDisposable
    {
        private readonly Aes aes;
        private readonly ICryptoTransform block;
        private readonly byte[] k1, k2;

        public AesCmac(byte[] key)
        {
            aes = Aes.Create();
            aes.Mode = CipherMode.ECB;
            aes.Padding = PaddingMode.None;
            aes.Key = key;
            block = aes.CreateEncryptor();
            var l = Encrypt(new byte[16]);
            k1 = Double(l);
            k2 = Double(k1);
        }

        public byte[] Encrypt(byte[] input)
        {
            var output = new byte[16];
            block.TransformBlock(input, 0, 16, output, 0);
            return output;
        }

        public static byte[] Double(byte[] value)
        {
            var result = new byte[16];
            int carry = 0;
            for (int i = 15; i >= 0; i--)
            {
                int shifted = (value[i] << 1) | carry;
                carry = value[i] >> 7;
                result[i] = (byte)shifted;
            }
            if (carry != 0) result[15] ^= 0x87;
            return result;
        }

        public byte[] Compute(byte[] message)
        {
            int blocks = Math.Max(1, (message.Length + 15) / 16);
            bool complete = message.Length > 0 && message.Length % 16 == 0;
            var x = new byte[16];
            var y = new byte[16];
            for (int b = 0; b < blocks - 1; b++)
            {
                for (int i = 0; i < 16; i++) y[i] = (byte)(x[i] ^ message[b * 16 + i]);
                x = Encrypt(y);
            }
            var last = new byte[16];
            int start = (blocks - 1) * 16;
            if (complete)
            {
                for (int i = 0; i < 16; i++) last[i] = (byte)(message[start + i] ^ k1[i]);
            }
            else
            {
                int remaining = message.Length - start;
                for (int i = 0; i < 16; i++)
                {
                    byte value = i < remaining ? message[start + i] : (byte)(i == remaining ? 0x80 : 0);
                    last[i] = (byte)(value ^ k2[i]);
                }
            }
            for (int i = 0; i < 16; i++) y[i] = (byte)(x[i] ^ last[i]);
            return Encrypt(y);
        }

        public void Dispose()
        {
            block.Dispose();
            aes.Dispose();
        }
    }

    public static class AesSiv
    {
        // AEAD_AES_SIV_CMAC_256 (RFC 5297 section 6), with associated data A and nonce N as S2V components.
        public const int Algorithm = 15;
        public const int KeyLength = 32;

        public static byte[] Seal(byte[] key, byte[] nonce, byte[] plaintext, params byte[][] associated)
        {
            var parts = associated.Concat(nonce == null ? new byte[0][] : new[] { nonce }).Concat(new[] { plaintext }).ToArray();
            byte[] v;
            using (var mac = new AesCmac(Bytes.Slice(key, 0, key.Length / 2))) v = S2V(mac, parts);
            var c = Ctr(Bytes.Slice(key, key.Length / 2, key.Length / 2), v, plaintext);
            return Bytes.Join(v, c);
        }

        public static byte[] Open(byte[] key, byte[] nonce, byte[] sealedData, params byte[][] associated)
        {
            if (sealedData.Length < 16) return null;
            var v = Bytes.Slice(sealedData, 0, 16);
            var plaintext = Ctr(Bytes.Slice(key, key.Length / 2, key.Length / 2), v, Bytes.Slice(sealedData, 16, sealedData.Length - 16));
            var parts = associated.Concat(nonce == null ? new byte[0][] : new[] { nonce }).Concat(new[] { plaintext }).ToArray();
            byte[] expected;
            using (var mac = new AesCmac(Bytes.Slice(key, 0, key.Length / 2))) expected = S2V(mac, parts);
            return CryptographicOperations.FixedTimeEquals(expected, v) ? plaintext : null;
        }

        public static byte[] S2V(AesCmac mac, byte[][] strings)
        {
            var d = mac.Compute(new byte[16]);
            for (int i = 0; i < strings.Length - 1; i++)
            {
                var value = mac.Compute(strings[i]);
                d = AesCmac.Double(d);
                for (int j = 0; j < 16; j++) d[j] ^= value[j];
            }
            var last = strings[strings.Length - 1];
            byte[] t;
            if (last.Length >= 16)
            {
                t = (byte[])last.Clone();
                for (int j = 0; j < 16; j++) t[last.Length - 16 + j] ^= d[j];
            }
            else
            {
                t = AesCmac.Double(d);
                for (int j = 0; j < last.Length; j++) t[j] ^= last[j];
                t[last.Length] ^= 0x80;
            }
            return mac.Compute(t);
        }

        private static byte[] Ctr(byte[] key, byte[] v, byte[] input)
        {
            var counter = (byte[])v.Clone();
            counter[8] &= 0x7F;
            counter[12] &= 0x7F;
            var output = new byte[input.Length];
            using (var cipher = new AesCmac(key))
            {
                for (int offset = 0; offset < input.Length; offset += 16)
                {
                    var stream = cipher.Encrypt(counter);
                    for (int i = 0; i < 16 && offset + i < input.Length; i++) output[offset + i] = (byte)(input[offset + i] ^ stream[i]);
                    for (int i = 15; i >= 0; i--) if (++counter[i] != 0) break;
                }
            }
            return output;
        }
    }

    // A symmetric key for the RFC 5905 MAC trailer: legacy digests and AES-CMAC (RFC 8573).
    public sealed class NtpKey
    {
        public uint Id { get; set; }
        public string Type { get; set; }
        public int DigestLength { get; set; }
        internal byte[] Secret;

        public byte[] Digest(byte[] data, int length)
        {
            var input = Bytes.Slice(data, 0, length);
            byte[] digest;
            switch (Type)
            {
                case "MD5": using (var hash = MD5.Create()) digest = hash.ComputeHash(Bytes.Join(Secret, input)); break;
                case "SHA1": using (var hash = SHA1.Create()) digest = hash.ComputeHash(Bytes.Join(Secret, input)); break;
                case "SHA256": using (var hash = SHA256.Create()) digest = hash.ComputeHash(Bytes.Join(Secret, input)); break;
                default: using (var mac = new AesCmac(Secret)) digest = mac.Compute(input); break;
            }
            return Bytes.Slice(digest, 0, DigestLength);
        }

        public byte[] Mac(byte[] data, uint keyId)
        {
            var id = new byte[4];
            NtpPacket.WriteUInt32(id, 0, keyId);
            return Bytes.Join(id, Digest(data, data.Length));
        }

        // Reads ntpd (ntp.keys) and chrony (chrony.keys) formats: ID TYPE KEY, where KEY is ASCII, HEX:..., or ASCII:...
        public static Dictionary<uint, NtpKey> ParseKeys(string text)
        {
            var keys = new Dictionary<uint, NtpKey>();
            var lines = (text ?? "").Replace("\r\n", "\n").Replace('\r', '\n').Split('\n', ';');
            for (int index = 0; index < lines.Length; index++)
            {
                string line = lines[index];
                int comment = line.IndexOf('#');
                if (comment >= 0) line = line.Substring(0, comment);
                line = line.Trim();
                if (line.Length == 0) continue;
                var parts = line.Split((char[])null, StringSplitOptions.RemoveEmptyEntries);
                string where = "Key entry " + (keys.Count + 1) + ": ";
                if (parts.Length == 2) parts = new[] { parts[0], "MD5", parts[1] };
                if (parts.Length != 3) throw new FormatException(where + "use ID TYPE KEY, such as 1 SHA1 HEX:0123456789ABCDEF0123456789ABCDEF01234567.");
                uint id;
                if (!uint.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out id) || id == 0)
                    throw new FormatException(where + "the key ID must be a whole number from 1 to 4294967295.");
                if (keys.ContainsKey(id)) throw new FormatException(where + "key ID " + id + " is listed twice.");
                var key = new NtpKey { Id = id };
                switch (parts[1].ToUpperInvariant())
                {
                    case "M": case "MD5": key.Type = "MD5"; key.DigestLength = 16; break;
                    case "SHA1": case "SHA-1": key.Type = "SHA1"; key.DigestLength = 20; break;
                    case "SHA256": case "SHA-256": key.Type = "SHA256"; key.DigestLength = 20; break;
                    case "AES128": case "AES128CMAC": case "AES-128-CMAC": key.Type = "AES128CMAC"; key.DigestLength = 16; break;
                    case "AES256": case "AES256CMAC": case "AES-256-CMAC": key.Type = "AES256CMAC"; key.DigestLength = 16; break;
                    default: throw new FormatException(where + "'" + parts[1] + "' isn't a supported key type. Use MD5, SHA1, SHA256, AES128CMAC, or AES256CMAC.");
                }
                key.Secret = ParseSecret(parts[2], key.Type, where);
                keys.Add(id, key);
            }
            return keys;
        }

        private static byte[] ParseSecret(string value, string type, string where)
        {
            byte[] secret;
            if (value.StartsWith("HEX:", StringComparison.OrdinalIgnoreCase)) secret = FaultPlan.ParseHex(value.Substring(4));
            else if (value.StartsWith("ASCII:", StringComparison.OrdinalIgnoreCase)) secret = Encoding.ASCII.GetBytes(value.Substring(6));
            // ntpd reads a key longer than 20 characters as hex.
            else if (value.Length > 20 && value.All(Uri.IsHexDigit)) secret = FaultPlan.ParseHex(value);
            else secret = Encoding.ASCII.GetBytes(value);
            if (secret.Length == 0) throw new FormatException(where + "the key is empty.");
            int required = type == "AES128CMAC" ? 16 : type == "AES256CMAC" ? 32 : 0;
            if (required > 0 && secret.Length != required)
                throw new FormatException(where + type + " needs a " + required + "-byte key, such as HEX: followed by " + (required * 2) + " hex digits.");
            return secret;
        }
    }

    public sealed class NtpExtensionField
    {
        public int Type { get; set; }
        public int Offset { get; set; }
        public int Length { get; set; }
        internal byte[] Value;
        public string Name { get { return NtsNames.Field(Type); } }
    }

    public sealed class NtpTrailer
    {
        public List<NtpExtensionField> Fields = new List<NtpExtensionField>();
        public int MacOffset = -1;
        public byte[] Mac;
        public string Error;

        // RFC 7822: extension fields are at least 16 bytes and a multiple of 4. A final 4, 20, or 24 bytes is a MAC.
        public static NtpTrailer Parse(byte[] data, int length)
        {
            var trailer = new NtpTrailer();
            int offset = NtpPacket.HeaderLength;
            while (length - offset > 24)
            {
                int type = (data[offset] << 8) | data[offset + 1];
                int size = (data[offset + 2] << 8) | data[offset + 3];
                if (size < 16 || size % 4 != 0 || offset + size > length)
                {
                    trailer.Error = "The extension field at byte " + offset + " has an invalid length of " + size + ".";
                    return trailer;
                }
                trailer.Fields.Add(new NtpExtensionField { Type = type, Offset = offset, Length = size, Value = Bytes.Slice(data, offset + 4, size - 4) });
                offset += size;
            }
            int remaining = length - offset;
            if (remaining == 4 || remaining == 20 || remaining == 24)
            {
                trailer.MacOffset = offset;
                trailer.Mac = Bytes.Slice(data, offset, remaining);
            }
            else if (remaining != 0)
            {
                // Short extension fields such as an NTS field at the end are still worth decoding.
                if (remaining >= 16 && remaining % 4 == 0)
                {
                    int type = (data[offset] << 8) | data[offset + 1];
                    int size = (data[offset + 2] << 8) | data[offset + 3];
                    if (size == remaining)
                    {
                        trailer.Fields.Add(new NtpExtensionField { Type = type, Offset = offset, Length = size, Value = Bytes.Slice(data, offset + 4, size - 4) });
                        return trailer;
                    }
                }
                trailer.Error = remaining + " trailing bytes aren't a valid extension field or MAC.";
            }
            return trailer;
        }

        public static byte[] Field(int type, byte[] value, int minimumLength = 16)
        {
            int length = Math.Max(minimumLength, 4 + ((value.Length + 3) / 4) * 4);
            var field = new byte[length];
            field[0] = (byte)(type >> 8);
            field[1] = (byte)type;
            field[2] = (byte)(length >> 8);
            field[3] = (byte)length;
            Buffer.BlockCopy(value, 0, field, 4, value.Length);
            return field;
        }
    }

    public static class NtsNames
    {
        public const int UniqueIdentifier = 0x0104, Cookie = 0x0204, CookiePlaceholder = 0x0304, Authenticator = 0x0404;

        public static string Field(int type)
        {
            switch (type)
            {
                case UniqueIdentifier: return "Unique Identifier";
                case Cookie: return "NTS Cookie";
                case CookiePlaceholder: return "NTS Cookie Placeholder";
                case Authenticator: return "NTS Authenticator and Encrypted Extension Fields";
                default: return "Extension field 0x" + type.ToString("X4", CultureInfo.InvariantCulture);
            }
        }

        public static string Record(int type)
        {
            switch (type)
            {
                case 0: return "End of Message";
                case 1: return "NTS Next Protocol Negotiation";
                case 2: return "Error";
                case 3: return "Warning";
                case 4: return "AEAD Algorithm Negotiation";
                case 5: return "New Cookie for NTPv4";
                case 6: return "NTPv4 Server Negotiation";
                case 7: return "NTPv4 Port Negotiation";
                default: return "Record type " + type;
            }
        }

        public static string KeError(int code)
        {
            switch (code)
            {
                case 0: return "Unrecognized Critical Record";
                case 1: return "Bad Request";
                case 2: return "Internal Server Error";
                default: return "Error code " + code;
            }
        }

        public static string Aead(int id)
        {
            switch (id)
            {
                case 15: return "AEAD_AES_SIV_CMAC_256";
                case 16: return "AEAD_AES_SIV_CMAC_384";
                case 17: return "AEAD_AES_SIV_CMAC_512";
                case 30: return "AEAD_AES_128_GCM_SIV";
                default: return "AEAD " + id;
            }
        }
    }

    // A TLS 1.3 connection (RFC 8446) with the keying material exporter that NTS needs.
    // It supports TLS_AES_128_GCM_SHA256 and TLS_AES_256_GCM_SHA384 with P-256 or P-384 key exchange.
    public sealed class Tls13 : IDisposable
    {
        private static readonly byte[] RetryRandom = {
            0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
            0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C };
        private static readonly int[] ClientCiphers = { 0x1301, 0x1302 };
        private static readonly int[] ClientGroups = { 23, 24 };
        private static readonly int[] ClientSchemes = { 0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0809, 0x080A, 0x080B };
        // Tests set this to 29 (X25519) so the client opens with a share the server can't use, which exercises HelloRetryRequest.
        internal static int FirstShareGroup = 23;

        private readonly Stream stream;
        private readonly CancellationToken stop;
        private readonly MemoryStream transcript = new MemoryStream();
        private readonly MemoryStream handshake = new MemoryStream();
        private int handshakeOffset;
        private RecordKey readKey, writeKey;
        private byte[] readSecret, writeSecret;
        private byte[] exporterMaster;
        private HashAlgorithmName hashName;
        private int hashLength;
        private bool closed;

        public int CipherSuite { get; private set; }
        public int Group { get; private set; }
        public string Alpn { get; private set; }
        public string ServerName { get; private set; }
        public X509Certificate2[] PeerCertificates { get; private set; }
        public bool HelloRetry { get; private set; }
        public string CipherName { get { return CipherSuite == 0x1302 ? "TLS_AES_256_GCM_SHA384" : "TLS_AES_128_GCM_SHA256"; } }
        public string GroupName { get { return Group == 24 ? "P-384" : "P-256"; } }

        private Tls13(Stream stream, CancellationToken stop)
        {
            this.stream = stream;
            this.stop = stop;
        }

        private void SetCipher(int cipher)
        {
            CipherSuite = cipher;
            hashLength = cipher == 0x1302 ? 48 : 32;
            hashName = cipher == 0x1302 ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA256;
        }

        // Client side. The validator returns an error message, or null to accept the certificates.
        public static async Task<Tls13> ConnectAsync(Stream stream, string serverName, string[] alpn, Func<X509Certificate2[], string> validate, CancellationToken stop)
        {
            var tls = new Tls13(stream, stop);
            try { await tls.ClientHandshake(serverName, alpn, validate).ConfigureAwait(false); }
            catch (TlsException error) { await tls.TrySendAlert(error.Alert).ConfigureAwait(false); tls.Dispose(); throw; }
            catch { tls.Dispose(); throw; }
            return tls;
        }

        public static async Task<Tls13> AcceptAsync(Stream stream, X509Certificate2[] chain, AsymmetricAlgorithm key, string[] alpn, bool omitAlpn, CancellationToken stop)
        {
            var tls = new Tls13(stream, stop);
            try { await tls.ServerHandshake(chain, key, alpn, omitAlpn).ConfigureAwait(false); }
            catch (TlsException error) { await tls.TrySendAlert(error.Alert).ConfigureAwait(false); tls.Dispose(); throw; }
            catch { tls.Dispose(); throw; }
            return tls;
        }

        private static ECCurve Curve(int group)
        {
            if (group == 23) return ECCurve.NamedCurves.nistP256;
            if (group == 24) return ECCurve.NamedCurves.nistP384;
            throw new TlsException(47, "Unsupported key exchange group " + group + ".");
        }

        private static byte[] PublicShare(ECDiffieHellman key)
        {
            var q = key.ExportParameters(false).Q;
            return Bytes.Join(new byte[] { 4 }, q.X, q.Y);
        }

        private byte[] HandshakeSecret(ECDiffieHellman key, int group, byte[] peerShare)
        {
            int size = group == 23 ? 32 : 48;
            if (peerShare.Length != 1 + 2 * size || peerShare[0] != 4) throw new TlsException(47, "The peer sent an invalid key share.");
            var zeros = new byte[hashLength];
            var early = Hmac(zeros, zeros);
            var derived = DeriveSecret(early, "derived", Hash(new byte[0]));
            ECDiffieHellman peer;
            try
            {
                peer = ECDiffieHellman.Create(new ECParameters
                {
                    Curve = Curve(group),
                    Q = new ECPoint { X = Bytes.Slice(peerShare, 1, size), Y = Bytes.Slice(peerShare, 1 + size, size) }
                });
            }
            catch (CryptographicException) { throw new TlsException(47, "The peer's key share isn't a point on the curve."); }
            using (peer)
            using (var peerKey = peer.PublicKey)
            {
                // HKDF-Extract(derived, shared secret) is HMAC keyed with derived over the shared secret.
                return key.DeriveKeyFromHmac(peerKey, hashName, derived);
            }
        }

        private async Task ClientHandshake(string serverName, string[] alpn, Func<X509Certificate2[], string> validate)
        {
            var random = Bytes.Random(32);
            var session = Bytes.Random(32);
            int group = FirstShareGroup;
            var key = group == 23 || group == 24 ? ECDiffieHellman.Create(Curve(group)) : null;
            try
            {
                byte[] cookie = null;
                var hello = ClientHello(random, session, serverName, alpn, group, key, cookie);
                Append(hello);
                await WriteRecord(22, hello).ConfigureAwait(false);
                var serverHello = await ReadHandshake(2).ConfigureAwait(false);
                var parsed = ParseServerHello(serverHello, session);
                SetCipher(parsed.Cipher);
                if (parsed.Retry)
                {
                    HelloRetry = true;
                    var firstHash = Hash(transcript.ToArray());
                    transcript.SetLength(0);
                    Append(Message(254, firstHash));
                    Append(serverHello);
                    parsed.Extensions.TryGetValue(44, out cookie);
                    byte[] selected;
                    if (!parsed.Extensions.TryGetValue(51, out selected)) throw new TlsException(47, "The HelloRetryRequest didn't select a key share group.");
                    var retryGroup = new Reader(selected).Number(2);
                    if (retryGroup == group || Array.IndexOf(ClientGroups, retryGroup) < 0) throw new TlsException(47, "The HelloRetryRequest selected an unoffered group.");
                    group = retryGroup;
                    if (key != null) key.Dispose();
                    key = ECDiffieHellman.Create(Curve(group));
                    hello = ClientHello(random, session, serverName, alpn, group, key, cookie);
                    Append(hello);
                    await WriteRecord(22, hello).ConfigureAwait(false);
                    serverHello = await ReadHandshake(2).ConfigureAwait(false);
                    parsed = ParseServerHello(serverHello, session);
                    if (parsed.Retry || parsed.Cipher != CipherSuite) throw new TlsException(47, "The server sent an invalid ServerHello after a retry.");
                }
                Append(serverHello);
                byte[] share;
                if (!parsed.Extensions.TryGetValue(51, out share)) throw new TlsException(109, "The server didn't send a key share.");
                var shareReader = new Reader(share);
                int selectedGroup = shareReader.Number(2);
                var peerShare = shareReader.Vector(2);
                shareReader.RequireEnd();
                if (selectedGroup != group) throw new TlsException(47, "The server selected an unoffered key share.");
                Group = group;
                var handshakeSecret = HandshakeSecret(key, group, peerShare);
                var helloHash = Hash(transcript.ToArray());
                var clientSecret = DeriveSecret(handshakeSecret, "c hs traffic", helloHash);
                var serverSecret = DeriveSecret(handshakeSecret, "s hs traffic", helloHash);
                SetReadKey(serverSecret);

                var extensions = await ReadHandshake(8).ConfigureAwait(false);
                Append(extensions);
                var extensionReader = new Reader(Body(extensions));
                var extensionMap = Extensions(extensionReader.Vector(2));
                byte[] selectedAlpn;
                if (extensionMap.TryGetValue(16, out selectedAlpn))
                {
                    var names = new Reader(new Reader(selectedAlpn).Vector(2));
                    Alpn = Encoding.ASCII.GetString(names.Vector(1));
                    if (alpn == null || !alpn.Contains(Alpn)) throw new TlsException(110, "The server selected an unoffered application protocol.");
                }
                var next = await ReadHandshake().ConfigureAwait(false);
                bool certificateRequested = next[0] == 13;
                if (certificateRequested)
                {
                    Append(next);
                    next = await ReadHandshake(11).ConfigureAwait(false);
                }
                if (next[0] != 11) throw new TlsException(10, "The server didn't send a certificate.");
                Append(next);
                PeerCertificates = ParseCertificates(Body(next));
                var verify = await ReadHandshake(15).ConfigureAwait(false);
                VerifySignature(PeerCertificates[0], Body(verify), "TLS 1.3, server CertificateVerify", Hash(transcript.ToArray()));
                Append(verify);
                var finished = await ReadHandshake(20).ConfigureAwait(false);
                if (!CryptographicOperations.FixedTimeEquals(Body(finished), FinishedData(serverSecret)))
                    throw new TlsException(51, "The server's Finished message failed verification.");
                Append(finished);
                var serverFinishedHash = Hash(transcript.ToArray());
                string problem = validate != null ? validate(PeerCertificates) : null;
                if (problem != null) throw new TlsException(42, problem);

                SetWriteKey(clientSecret);
                if (certificateRequested)
                {
                    var empty = Message(11, new byte[] { 0, 0, 0, 0 });
                    Append(empty);
                    await WriteRecord(22, empty).ConfigureAwait(false);
                }
                var clientFinished = Message(20, FinishedData(clientSecret));
                await WriteRecord(22, clientFinished).ConfigureAwait(false);
                Append(clientFinished);
                DeriveApplication(handshakeSecret, serverFinishedHash, false);
            }
            finally { if (key != null) key.Dispose(); }
        }

        private byte[] ClientHello(byte[] random, byte[] session, string serverName, string[] alpn, int group, ECDiffieHellman key, byte[] cookie)
        {
            var groups = ClientGroups.Contains(group) ? ClientGroups : new[] { group }.Concat(ClientGroups).ToArray();
            var share = key != null ? PublicShare(key) : Bytes.Random(32);
            var extensions = new List<byte[]>
            {
                Extension(43, Bytes.Vector(1, Bytes.U16(0x0304))),
                Extension(10, Bytes.Vector(2, Bytes.U16(groups))),
                Extension(13, Bytes.Vector(2, Bytes.U16(ClientSchemes))),
                Extension(51, Bytes.Vector(2, Bytes.Join(Bytes.U16(group), Bytes.Vector(2, share))))
            };
            IPAddress literal;
            if (!string.IsNullOrEmpty(serverName) && !IPAddress.TryParse(serverName, out literal))
                extensions.Add(Extension(0, Bytes.Vector(2, Bytes.Join(new byte[] { 0 }, Bytes.Vector(2, Encoding.ASCII.GetBytes(serverName))))));
            if (alpn != null && alpn.Length > 0)
                extensions.Add(Extension(16, Bytes.Vector(2, Bytes.Join(alpn.Select(name => Bytes.Vector(1, Encoding.ASCII.GetBytes(name))).ToArray()))));
            if (cookie != null) extensions.Add(Extension(44, cookie));
            return Message(1, Bytes.Join(Bytes.U16(0x0303), random, Bytes.Vector(1, session), Bytes.Vector(2, Bytes.U16(ClientCiphers)),
                new byte[] { 1, 0 }, Bytes.Vector(2, Bytes.Join(extensions.ToArray()))));
        }

        private sealed class HelloInfo
        {
            public int Cipher;
            public bool Retry;
            public Dictionary<int, byte[]> Extensions;
        }

        private HelloInfo ParseServerHello(byte[] message, byte[] session)
        {
            var reader = new Reader(Body(message));
            if (reader.Number(2) != 0x0303) throw new TlsException(70, "The server didn't negotiate TLS 1.3.");
            var random = reader.Take(32);
            var echoed = reader.Vector(1);
            int cipher = reader.Number(2);
            if (reader.Number(1) != 0) throw new TlsException(47, "The server selected compression.");
            var extensions = Extensions(reader.Vector(2));
            reader.RequireEnd();
            byte[] version;
            if (!extensions.TryGetValue(43, out version) || new Reader(version).Number(2) != 0x0304)
                throw new TlsException(70, "The server didn't negotiate TLS 1.3. NTS requires TLS 1.3.");
            if (!echoed.SequenceEqual(session) || Array.IndexOf(ClientCiphers, cipher) < 0)
                throw new TlsException(47, "The server selected invalid handshake parameters.");
            return new HelloInfo { Cipher = cipher, Retry = random.SequenceEqual(RetryRandom), Extensions = extensions };
        }

        private async Task ServerHandshake(X509Certificate2[] chain, AsymmetricAlgorithm signingKey, string[] alpn, bool omitAlpn)
        {
            var clientHello = await ReadHandshake(1).ConfigureAwait(false);
            var hello = ParseClientHello(clientHello);
            int cipher = hello.Ciphers.Contains(0x1301) ? 0x1301 : hello.Ciphers.Contains(0x1302) ? 0x1302 : 0;
            if (cipher == 0) throw new TlsException(40, "The client offered no supported TLS 1.3 cipher suite.");
            SetCipher(cipher);
            Append(clientHello);
            int group = hello.Shares.Keys.FirstOrDefault(g => g == 23 || g == 24);
            if (group == 0)
            {
                group = hello.Groups.FirstOrDefault(g => g == 23 || g == 24);
                if (group == 0) throw new TlsException(40, "The client offered no supported key exchange group. This server supports P-256 and P-384.");
                HelloRetry = true;
                var firstHash = Hash(transcript.ToArray());
                transcript.SetLength(0);
                Append(Message(254, firstHash));
                var retry = Message(2, Bytes.Join(Bytes.U16(0x0303), RetryRandom, Bytes.Vector(1, hello.Session), Bytes.U16(cipher), new byte[] { 0 },
                    Bytes.Vector(2, Bytes.Join(Extension(43, Bytes.U16(0x0304)), Extension(51, Bytes.U16(group))))));
                Append(retry);
                await WriteRecord(22, retry).ConfigureAwait(false);
                if (hello.Session.Length > 0) await WriteRaw(20, new byte[] { 1 }).ConfigureAwait(false);
                clientHello = await ReadHandshake(1).ConfigureAwait(false);
                var second = ParseClientHello(clientHello);
                if (!second.Shares.ContainsKey(group)) throw new TlsException(47, "The client didn't send the requested key share after the retry.");
                hello = second;
                Append(clientHello);
            }
            Group = group;
            ServerName = hello.ServerName;
            string selectedAlpn = null;
            if (alpn != null && !omitAlpn)
            {
                selectedAlpn = hello.Alpn == null ? null : hello.Alpn.FirstOrDefault(name => alpn.Contains(name));
                if (selectedAlpn == null) throw new TlsException(120, "The client didn't offer the " + string.Join(", ", alpn) + " application protocol.");
            }
            Alpn = selectedAlpn;
            using (var key = ECDiffieHellman.Create(Curve(group)))
            {
                var serverHello = Message(2, Bytes.Join(Bytes.U16(0x0303), Bytes.Random(32), Bytes.Vector(1, hello.Session), Bytes.U16(cipher), new byte[] { 0 },
                    Bytes.Vector(2, Bytes.Join(Extension(43, Bytes.U16(0x0304)),
                        Extension(51, Bytes.Join(Bytes.U16(group), Bytes.Vector(2, PublicShare(key))))))));
                Append(serverHello);
                await WriteRecord(22, serverHello).ConfigureAwait(false);
                if (hello.Session.Length > 0 && !HelloRetry) await WriteRaw(20, new byte[] { 1 }).ConfigureAwait(false);
                var handshakeSecret = HandshakeSecret(key, group, hello.Shares[group]);
                var helloHash = Hash(transcript.ToArray());
                var clientSecret = DeriveSecret(handshakeSecret, "c hs traffic", helloHash);
                var serverSecret = DeriveSecret(handshakeSecret, "s hs traffic", helloHash);
                SetWriteKey(serverSecret);
                var extensions = selectedAlpn == null ? new byte[0]
                    : Extension(16, Bytes.Vector(2, Bytes.Vector(1, Encoding.ASCII.GetBytes(selectedAlpn))));
                var encryptedExtensions = Message(8, Bytes.Vector(2, extensions));
                Append(encryptedExtensions);
                var certificate = Message(11, Bytes.Join(new byte[] { 0 },
                    Bytes.Vector(3, Bytes.Join(chain.Select(cert => Bytes.Join(Bytes.Vector(3, cert.RawData), new byte[] { 0, 0 })).ToArray()))));
                Append(certificate);
                int scheme = ChooseScheme(signingKey, hello.Schemes);
                var signature = Sign(signingKey, scheme, Bytes.Join(Encoding.ASCII.GetBytes(new string(' ', 64) + "TLS 1.3, server CertificateVerify\0"), Hash(transcript.ToArray())));
                var verify = Message(15, Bytes.Join(Bytes.U16(scheme), Bytes.Vector(2, signature)));
                Append(verify);
                var finished = Message(20, FinishedData(serverSecret));
                Append(finished);
                var serverFinishedHash = Hash(transcript.ToArray());
                await WriteRecord(22, Bytes.Join(encryptedExtensions, certificate, verify, finished)).ConfigureAwait(false);
                SetReadKey(clientSecret);
                var clientFinished = await ReadHandshake(20).ConfigureAwait(false);
                if (!CryptographicOperations.FixedTimeEquals(Body(clientFinished), FinishedData(clientSecret)))
                    throw new TlsException(51, "The client's Finished message failed verification.");
                Append(clientFinished);
                DeriveApplication(handshakeSecret, serverFinishedHash, true);
            }
        }

        private sealed class ClientHelloInfo
        {
            public byte[] Session;
            public List<int> Ciphers = new List<int>();
            public List<int> Groups = new List<int>();
            public List<int> Schemes = new List<int>();
            public Dictionary<int, byte[]> Shares = new Dictionary<int, byte[]>();
            public string[] Alpn;
            public string ServerName;
        }

        private ClientHelloInfo ParseClientHello(byte[] message)
        {
            var info = new ClientHelloInfo();
            var reader = new Reader(Body(message));
            reader.Number(2);
            reader.Take(32);
            info.Session = reader.Vector(1);
            var ciphers = new Reader(reader.Vector(2));
            while (ciphers.Remaining > 0) info.Ciphers.Add(ciphers.Number(2));
            reader.Vector(1);
            var extensions = Extensions(reader.Vector(2));
            byte[] value;
            if (!extensions.TryGetValue(43, out value)) throw new TlsException(70, "The client doesn't support TLS 1.3. NTS requires TLS 1.3.");
            var versions = new Reader(new Reader(value).Vector(1));
            bool tls13 = false;
            while (versions.Remaining > 0) if (versions.Number(2) == 0x0304) tls13 = true;
            if (!tls13) throw new TlsException(70, "The client doesn't support TLS 1.3. NTS requires TLS 1.3.");
            if (extensions.TryGetValue(10, out value))
            {
                var groups = new Reader(new Reader(value).Vector(2));
                while (groups.Remaining > 0) info.Groups.Add(groups.Number(2));
            }
            if (extensions.TryGetValue(13, out value))
            {
                var schemes = new Reader(new Reader(value).Vector(2));
                while (schemes.Remaining > 0) info.Schemes.Add(schemes.Number(2));
            }
            if (extensions.TryGetValue(51, out value))
            {
                var shares = new Reader(new Reader(value).Vector(2));
                while (shares.Remaining > 0)
                {
                    int group = shares.Number(2);
                    var share = shares.Vector(2);
                    if (!info.Shares.ContainsKey(group)) info.Shares.Add(group, share);
                }
            }
            if (extensions.TryGetValue(16, out value))
            {
                var names = new Reader(new Reader(value).Vector(2));
                var list = new List<string>();
                while (names.Remaining > 0) list.Add(Encoding.ASCII.GetString(names.Vector(1)));
                info.Alpn = list.ToArray();
            }
            if (extensions.TryGetValue(0, out value))
            {
                try
                {
                    var names = new Reader(new Reader(value).Vector(2));
                    if (names.Number(1) == 0) info.ServerName = Encoding.ASCII.GetString(names.Vector(2));
                }
                catch (TlsException) { }
            }
            return info;
        }

        private static int ChooseScheme(AsymmetricAlgorithm key, List<int> offered)
        {
            var ecdsa = key as ECDsa;
            if (ecdsa != null)
            {
                int scheme = ecdsa.KeySize == 256 ? 0x0403 : ecdsa.KeySize == 384 ? 0x0503 : 0x0603;
                if (offered.Contains(scheme)) return scheme;
                throw new TlsException(40, "The client doesn't accept this certificate's ECDSA signature algorithm.");
            }
            foreach (var scheme in new[] { 0x0804, 0x0805, 0x0806 }) if (offered.Contains(scheme)) return scheme;
            throw new TlsException(40, "The client doesn't accept RSA-PSS signatures.");
        }

        private static byte[] Sign(AsymmetricAlgorithm key, int scheme, byte[] input)
        {
            var hash = SchemeHash(scheme);
            var ecdsa = key as ECDsa;
            if (ecdsa != null) return Der.FromP1363(ecdsa.SignData(input, hash));
            return ((RSA)key).SignData(input, hash, RSASignaturePadding.Pss);
        }

        private static HashAlgorithmName SchemeHash(int scheme)
        {
            switch (scheme)
            {
                case 0x0403: case 0x0804: case 0x0809: return HashAlgorithmName.SHA256;
                case 0x0503: case 0x0805: case 0x080A: return HashAlgorithmName.SHA384;
                default: return HashAlgorithmName.SHA512;
            }
        }

        private static void VerifySignature(X509Certificate2 leaf, byte[] body, string context, byte[] transcriptHash)
        {
            var reader = new Reader(body);
            int scheme = reader.Number(2);
            var signature = reader.Vector(2);
            reader.RequireEnd();
            if (Array.IndexOf(ClientSchemes, scheme) < 0) throw new TlsException(47, "The server used an unoffered signature algorithm.");
            var input = Bytes.Join(Encoding.ASCII.GetBytes(new string(' ', 64) + context + "\0"), transcriptHash);
            bool valid;
            if ((scheme & 0xFF) == 3)
            {
                using (var ecdsa = leaf.GetECDsaPublicKey())
                {
                    if (ecdsa == null) throw new TlsException(42, "The certificate key doesn't match the ECDSA signature.");
                    valid = ecdsa.VerifyData(input, Der.ToP1363(signature, (ecdsa.KeySize + 7) / 8), SchemeHash(scheme));
                }
            }
            else
            {
                using (var rsa = leaf.GetRSAPublicKey())
                {
                    if (rsa == null) throw new TlsException(42, "The certificate key doesn't match the RSA signature.");
                    valid = rsa.VerifyData(input, signature, SchemeHash(scheme), RSASignaturePadding.Pss);
                }
            }
            if (!valid) throw new TlsException(51, "The server's CertificateVerify signature failed verification.");
        }

        private static X509Certificate2[] ParseCertificates(byte[] body)
        {
            var reader = new Reader(body);
            reader.Vector(1);
            var list = new Reader(reader.Vector(3));
            reader.RequireEnd();
            var certificates = new List<X509Certificate2>();
            while (list.Remaining > 0)
            {
                var data = list.Vector(3);
                list.Vector(2);
                try { certificates.Add(new X509Certificate2(data)); }
                catch (CryptographicException) { throw new TlsException(42, "The server sent a certificate that can't be decoded."); }
            }
            if (certificates.Count == 0) throw new TlsException(42, "The server sent an empty certificate list.");
            return certificates.ToArray();
        }

        private void DeriveApplication(byte[] handshakeSecret, byte[] finishedHash, bool server)
        {
            var derived = DeriveSecret(handshakeSecret, "derived", Hash(new byte[0]));
            var master = Hmac(derived, new byte[hashLength]);
            var clientSecret = DeriveSecret(master, "c ap traffic", finishedHash);
            var serverSecret = DeriveSecret(master, "s ap traffic", finishedHash);
            exporterMaster = DeriveSecret(master, "exp master", finishedHash);
            if (server) { SetReadKey(clientSecret); SetWriteKey(serverSecret); }
            else { SetReadKey(serverSecret); SetWriteKey(clientSecret); }
        }

        // RFC 8446 section 7.5.
        public byte[] Export(string label, byte[] context, int length)
        {
            if (exporterMaster == null) throw new InvalidOperationException("The TLS handshake isn't complete.");
            var secret = DeriveSecret(exporterMaster, label, Hash(new byte[0]));
            return ExpandLabel(secret, "exporter", Hash(context ?? new byte[0]), length);
        }

        private void SetReadKey(byte[] secret)
        {
            readSecret = secret;
            if (readKey != null) readKey.Dispose();
            readKey = new RecordKey(ExpandLabel(secret, "key", new byte[0], CipherSuite == 0x1302 ? 32 : 16), ExpandLabel(secret, "iv", new byte[0], 12));
        }

        private void SetWriteKey(byte[] secret)
        {
            writeSecret = secret;
            if (writeKey != null) writeKey.Dispose();
            writeKey = new RecordKey(ExpandLabel(secret, "key", new byte[0], CipherSuite == 0x1302 ? 32 : 16), ExpandLabel(secret, "iv", new byte[0], 12));
        }

        private byte[] FinishedData(byte[] secret)
        {
            return Hmac(ExpandLabel(secret, "finished", new byte[0], hashLength), Hash(transcript.ToArray()));
        }

        private byte[] DeriveSecret(byte[] secret, string label, byte[] messagesHash)
        {
            return ExpandLabel(secret, label, messagesHash, hashLength);
        }

        private byte[] ExpandLabel(byte[] secret, string label, byte[] context, int length)
        {
            var info = Bytes.Join(Bytes.U16(length), Bytes.Vector(1, Encoding.ASCII.GetBytes("tls13 " + label)), Bytes.Vector(1, context));
            var output = new byte[length];
            var previous = new byte[0];
            int offset = 0;
            for (byte counter = 1; offset < length; counter++)
            {
                previous = Hmac(secret, Bytes.Join(previous, info, new[] { counter }));
                int count = Math.Min(previous.Length, length - offset);
                Buffer.BlockCopy(previous, 0, output, offset, count);
                offset += count;
            }
            return output;
        }

        private byte[] Hmac(byte[] key, byte[] data)
        {
            using (HMAC mac = hashLength == 48 ? (HMAC)new HMACSHA384(key) : new HMACSHA256(key)) return mac.ComputeHash(data);
        }

        private byte[] Hash(byte[] data)
        {
            using (HashAlgorithm hash = hashLength == 48 ? (HashAlgorithm)SHA384.Create() : SHA256.Create()) return hash.ComputeHash(data);
        }

        private void Append(byte[] message) { transcript.Write(message, 0, message.Length); }
        private static byte[] Body(byte[] message) { return Bytes.Slice(message, 4, message.Length - 4); }
        private static byte[] Message(int type, byte[] body) { return Bytes.Join(new[] { (byte)type }, Bytes.Vector(3, body)); }
        private static byte[] Extension(int type, byte[] body) { return Bytes.Join(Bytes.U16(type), Bytes.Vector(2, body)); }

        private static Dictionary<int, byte[]> Extensions(byte[] data)
        {
            var map = new Dictionary<int, byte[]>();
            var reader = new Reader(data);
            while (reader.Remaining > 0)
            {
                int type = reader.Number(2);
                var value = reader.Vector(2);
                if (map.ContainsKey(type)) throw new TlsException(47, "A TLS extension appears twice.");
                map.Add(type, value);
            }
            return map;
        }

        private async Task<byte[]> ReadHandshake(int expected = -1)
        {
            while (true)
            {
                int available = (int)handshake.Length - handshakeOffset;
                if (available >= 4)
                {
                    var buffer = handshake.GetBuffer();
                    int length = (buffer[handshakeOffset + 1] << 16) | (buffer[handshakeOffset + 2] << 8) | buffer[handshakeOffset + 3];
                    if (length > 65536) throw new TlsException(50, "A TLS handshake message is too large.");
                    if (available >= 4 + length)
                    {
                        var message = Bytes.Slice(buffer, handshakeOffset, 4 + length);
                        handshakeOffset += message.Length;
                        if (handshakeOffset == handshake.Length) { handshake.SetLength(0); handshakeOffset = 0; }
                        if (expected >= 0 && message[0] != expected) throw new TlsException(10, "Unexpected TLS handshake message " + message[0] + ".");
                        return message;
                    }
                }
                var record = await ReadRecord().ConfigureAwait(false);
                if (record == null) throw new EndOfStreamException("The peer closed the connection during the TLS handshake.");
                if (record.Item1 != 22) throw new TlsException(10, "Unexpected TLS record type " + record.Item1 + " during the handshake.");
                handshake.Write(record.Item2, 0, record.Item2.Length);
            }
        }

        // Returns (content type, body), or null at end of stream.
        private async Task<Tuple<int, byte[]>> ReadRecord()
        {
            while (true)
            {
                var header = await ReadBytes(5, true).ConfigureAwait(false);
                if (header == null) return null;
                int type = header[0];
                int length = (header[3] << 8) | header[4];
                if (length > 16384 + 256) throw new TlsException(22, "A TLS record is too long.");
                var body = await ReadBytes(length, false).ConfigureAwait(false);
                if (type == 20 && length == 1 && body[0] == 1) continue;
                if (readKey != null && type == 23)
                {
                    body = readKey.Open(header, body, out type);
                }
                else if (readKey != null && type != 21)
                {
                    throw new TlsException(10, "Unexpected unencrypted TLS record.");
                }
                if (type == 21)
                {
                    if (body.Length == 2 && body[1] == 0) { closed = true; return null; }
                    throw new IOException("The peer sent TLS alert " + (body.Length == 2 ? Alerts.Describe(body[1]) : "with an invalid length") + ".");
                }
                return Tuple.Create(type, body);
            }
        }

        private async Task<byte[]> ReadBytes(int length, bool allowEnd)
        {
            var bytes = new byte[length];
            int offset = 0;
            while (offset < length)
            {
                int read = await stream.ReadAsync(bytes, offset, length - offset, stop).ConfigureAwait(false);
                if (read == 0)
                {
                    if (allowEnd && offset == 0) return null;
                    throw new EndOfStreamException("The peer closed the TLS connection in the middle of a record.");
                }
                offset += read;
            }
            return bytes;
        }

        private Task WriteRaw(int type, byte[] body)
        {
            var record = Bytes.Join(new[] { (byte)type, (byte)3, (byte)3 }, Bytes.Vector(2, body));
            return stream.WriteAsync(record, 0, record.Length, stop);
        }

        private async Task WriteRecord(int type, byte[] body)
        {
            for (int offset = 0; offset < body.Length || offset == 0; offset += 16384)
            {
                var chunk = Bytes.Slice(body, offset, Math.Min(16384, body.Length - offset));
                if (writeKey == null) await WriteRaw(type, chunk).ConfigureAwait(false);
                else
                {
                    var record = writeKey.Seal(chunk, type);
                    await stream.WriteAsync(record, 0, record.Length, stop).ConfigureAwait(false);
                }
                if (body.Length == 0) break;
            }
            await stream.FlushAsync(stop).ConfigureAwait(false);
        }

        public Task WriteAsync(byte[] data) { return WriteRecord(23, data); }

        // Reads application data until the peer closes the connection or the limit is reached.
        public async Task<byte[]> ReadAsync()
        {
            while (true)
            {
                if (closed) return null;
                var record = await ReadRecord().ConfigureAwait(false);
                if (record == null) return null;
                if (record.Item1 == 23) return record.Item2;
                if (record.Item1 == 22)
                {
                    handshake.Write(record.Item2, 0, record.Item2.Length);
                    while (handshake.Length - handshakeOffset >= 4)
                    {
                        var buffer = handshake.GetBuffer();
                        int length = (buffer[handshakeOffset + 1] << 16) | (buffer[handshakeOffset + 2] << 8) | buffer[handshakeOffset + 3];
                        if (handshake.Length - handshakeOffset < 4 + length) break;
                        var message = await ReadHandshake().ConfigureAwait(false);
                        if (message[0] == 24) await KeyUpdate(message).ConfigureAwait(false);
                        // NewSessionTicket (4) is ignored: this connection doesn't resume.
                    }
                    continue;
                }
                throw new TlsException(10, "Unexpected TLS record type " + record.Item1 + ".");
            }
        }

        private async Task KeyUpdate(byte[] message)
        {
            bool requested = message.Length == 5 && message[4] == 1;
            SetReadKey(ExpandLabel(readSecret, "traffic upd", new byte[0], hashLength));
            if (requested)
            {
                await WriteRecord(22, Message(24, new byte[] { 0 })).ConfigureAwait(false);
                SetWriteKey(ExpandLabel(writeSecret, "traffic upd", new byte[0], hashLength));
            }
        }

        public async Task CloseAsync()
        {
            try { await WriteRecord(21, new byte[] { 1, 0 }).ConfigureAwait(false); }
            catch (IOException) { }
            catch (ObjectDisposedException) { }
        }

        private async Task TrySendAlert(int alert)
        {
            try { await WriteRecord(21, new byte[] { 2, (byte)alert }).ConfigureAwait(false); }
            catch (Exception) { }
        }

        public void Dispose()
        {
            if (readKey != null) readKey.Dispose();
            if (writeKey != null) writeKey.Dispose();
            transcript.Dispose();
            handshake.Dispose();
        }

        private sealed class RecordKey : IDisposable
        {
            private readonly AesGcm aes;
            private readonly byte[] iv;
            private ulong sequence;

            public RecordKey(byte[] key, byte[] iv)
            {
                aes = new AesGcm(key);
                this.iv = iv;
            }

            private byte[] Nonce()
            {
                var nonce = (byte[])iv.Clone();
                ulong counter = sequence++;
                for (int i = nonce.Length - 1; counter != 0; i--, counter >>= 8) nonce[i] ^= (byte)counter;
                return nonce;
            }

            public byte[] Seal(byte[] body, int type)
            {
                var plain = Bytes.Join(body, new[] { (byte)type });
                var header = Bytes.Join(new byte[] { 23, 3, 3 }, Bytes.U16(plain.Length + 16));
                var cipher = new byte[plain.Length];
                var tag = new byte[16];
                aes.Encrypt(Nonce(), plain, cipher, tag, header);
                return Bytes.Join(header, cipher, tag);
            }

            public byte[] Open(byte[] header, byte[] body, out int type)
            {
                if (body.Length < 17) throw new TlsException(50, "A TLS record is too short.");
                var plain = new byte[body.Length - 16];
                try { aes.Decrypt(Nonce(), Bytes.Slice(body, 0, plain.Length), Bytes.Slice(body, plain.Length, 16), plain, header); }
                catch (CryptographicException) { throw new TlsException(20, "A TLS record failed authentication."); }
                int end = plain.Length - 1;
                while (end >= 0 && plain[end] == 0) end--;
                if (end < 0) throw new TlsException(10, "A TLS record has no content type.");
                type = plain[end];
                return Bytes.Slice(plain, 0, end);
            }

            public void Dispose() { aes.Dispose(); }
        }
    }

    internal static class Alerts
    {
        public static string Describe(int code)
        {
            switch (code)
            {
                case 10: return "unexpected_message";
                case 20: return "bad_record_mac";
                case 40: return "handshake_failure";
                case 42: return "bad_certificate";
                case 47: return "illegal_parameter";
                case 48: return "unknown_ca";
                case 50: return "decode_error";
                case 51: return "decrypt_error";
                case 70: return "protocol_version";
                case 80: return "internal_error";
                case 109: return "missing_extension";
                case 110: return "unsupported_extension";
                case 112: return "unrecognized_name";
                case 116: return "certificate_required";
                case 120: return "no_application_protocol";
                default: return code.ToString(CultureInfo.InvariantCulture);
            }
        }
    }

    internal static class Der
    {
        public static byte[] FromP1363(byte[] signature)
        {
            int half = signature.Length / 2;
            var r = Integer(Bytes.Slice(signature, 0, half));
            var s = Integer(Bytes.Slice(signature, half, half));
            return Bytes.Join(new byte[] { 0x30 }, Length(r.Length + s.Length), r, s);
        }

        private static byte[] Integer(byte[] value)
        {
            int start = 0;
            while (start < value.Length - 1 && value[start] == 0) start++;
            var trimmed = Bytes.Slice(value, start, value.Length - start);
            if ((trimmed[0] & 0x80) != 0) trimmed = Bytes.Join(new byte[] { 0 }, trimmed);
            return Bytes.Join(new byte[] { 0x02 }, Length(trimmed.Length), trimmed);
        }

        private static byte[] Length(int length)
        {
            if (length < 128) return new[] { (byte)length };
            if (length < 256) return new byte[] { 0x81, (byte)length };
            return new byte[] { 0x82, (byte)(length >> 8), (byte)length };
        }

        public static byte[] ToP1363(byte[] der, int size)
        {
            int position = 0;
            if (der.Length < 8 || der[position++] != 0x30) throw new TlsException(51, "Invalid ECDSA signature encoding.");
            ReadLength(der, ref position);
            var result = new byte[size * 2];
            for (int part = 0; part < 2; part++)
            {
                if (position >= der.Length || der[position++] != 0x02) throw new TlsException(51, "Invalid ECDSA signature encoding.");
                int length = ReadLength(der, ref position);
                if (position + length > der.Length) throw new TlsException(51, "Invalid ECDSA signature encoding.");
                int skip = 0;
                while (skip < length - 1 && der[position + skip] == 0) skip++;
                int count = length - skip;
                if (count > size) throw new TlsException(51, "Invalid ECDSA signature encoding.");
                Buffer.BlockCopy(der, position + skip, result, part * size + size - count, count);
                position += length;
            }
            return result;
        }

        private static int ReadLength(byte[] der, ref int position)
        {
            int first = der[position++];
            if (first < 0x80) return first;
            int count = first & 0x7F;
            int length = 0;
            for (int i = 0; i < count; i++) length = (length << 8) | der[position++];
            return length;
        }

        // Subject alternative names: dNSName ([2]) and iPAddress ([7]) entries.
        public static List<string> SubjectAlternativeNames(X509Certificate2 certificate)
        {
            var names = new List<string>();
            foreach (var extension in certificate.Extensions)
            {
                if (extension.Oid.Value != "2.5.29.17") continue;
                var data = extension.RawData;
                int position = 0;
                if (data.Length < 2 || data[position++] != 0x30) continue;
                int end = ReadLength(data, ref position) + position;
                while (position < end && position < data.Length)
                {
                    int tag = data[position++];
                    int length = ReadLength(data, ref position);
                    if (position + length > data.Length) break;
                    if (tag == 0x82) names.Add(Encoding.ASCII.GetString(data, position, length));
                    else if (tag == 0x87 && (length == 4 || length == 16)) names.Add(new IPAddress(Bytes.Slice(data, position, length)).ToString());
                    position += length;
                }
            }
            return names;
        }

        // Only the caIssuers URI is relevant here; OCSP locations are not issuer certificates.
        public static List<string> CaIssuerUris(X509Certificate2 certificate)
        {
            var uris = new List<string>();
            foreach (var extension in certificate.Extensions)
            {
                if (extension.Oid.Value != "1.3.6.1.5.5.7.1.1") continue;
                try
                {
                    var data = extension.RawData;
                    int position = 0;
                    if (data[position++] != 0x30) continue;
                    int outerLength = ReadLength(data, ref position);
                    int end = position + outerLength;
                    if (end > data.Length) continue;
                    while (position < end)
                    {
                        if (data[position++] != 0x30) break;
                        int itemLength = ReadLength(data, ref position);
                        int itemEnd = position + itemLength;
                        if (itemEnd > end || data[position++] != 0x06) break;
                        int oidLength = ReadLength(data, ref position);
                        bool caIssuers = oidLength == 8 && position + oidLength <= itemEnd &&
                            Bytes.Slice(data, position, oidLength).SequenceEqual(new byte[] { 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x02 });
                        position += oidLength;
                        if (caIssuers && position < itemEnd && data[position++] == 0x86)
                        {
                            int length = ReadLength(data, ref position);
                            if (length > 0 && length <= 2048 && position + length <= itemEnd &&
                                Bytes.Slice(data, position, length).All(value => value >= 0x20 && value <= 0x7e))
                                uris.Add(Encoding.ASCII.GetString(data, position, length));
                        }
                        position = itemEnd;
                    }
                }
                catch (Exception ex) when (ex is IndexOutOfRangeException || ex is ArgumentException || ex is OverflowException) { }
            }
            return uris;
        }
    }

    public static class NtsCertificates
    {
        public static string Fingerprint(X509Certificate2 certificate)
        {
            using (var sha = SHA256.Create()) return Bytes.Hex(sha.ComputeHash(certificate.RawData));
        }

        public static bool NameMatches(X509Certificate2 certificate, string host)
        {
            var names = Der.SubjectAlternativeNames(certificate);
            IPAddress literal;
            if (IPAddress.TryParse(host, out literal))
                return names.Any(name => { IPAddress other; return IPAddress.TryParse(name, out other) && other.Equals(literal); });
            host = host.TrimEnd('.').ToLowerInvariant();
            foreach (var raw in names)
            {
                var name = raw.TrimEnd('.').ToLowerInvariant();
                if (name == host) return true;
                if (name.StartsWith("*.", StringComparison.Ordinal))
                {
                    int dot = host.IndexOf('.');
                    if (dot > 0 && host.Substring(dot + 1) == name.Substring(2)) return true;
                }
            }
            return false;
        }

        // Validates a server certificate for an NTS-KE client. Returns an error message, or null when trusted.
        public static string Validate(X509Certificate2[] chain, string host, string pinnedFingerprint, bool skip, bool fetchIssuers,
            int timeoutMs, NtsKeResult report, List<string> notes)
        {
            var leaf = chain[0];
            string fingerprint = Fingerprint(leaf);
            report.PresentedCertificates = chain.Select(cert => cert.Subject + " (SHA-256 " + Fingerprint(cert) + ")").ToArray();
            report.CaIssuerUris = chain.SelectMany(Der.CaIssuerUris).Distinct().ToArray();
            if (!string.IsNullOrEmpty(pinnedFingerprint))
            {
                string pin = pinnedFingerprint.Replace(":", "").Replace(" ", "").ToUpperInvariant();
                if (pin == fingerprint) { notes.Add("The certificate matches the pinned SHA-256 fingerprint."); return null; }
                return "The certificate's SHA-256 fingerprint " + fingerprint + " doesn't match the pinned fingerprint.";
            }
            if (skip)
            {
                notes.Add("Certificate checks were skipped; chain trust was not evaluated.");
                return null;
            }
            var problems = new List<string>();
            if (!NameMatches(leaf, host)) problems.Add("The certificate isn't issued for " + host + ".");
            var usage = leaf.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault();
            if (usage != null && (usage.KeyUsages & X509KeyUsageFlags.DigitalSignature) == 0) problems.Add("The certificate's key usage doesn't allow signing a TLS handshake.");
            var downloadSwitch = typeof(X509ChainPolicy).GetProperty("DisableCertificateDownloads");
            if (downloadSwitch == null && !fetchIssuers)
            {
                report.OfflineChainStatus = "Unverified: this PowerShell runtime cannot prevent issuer downloads during chain validation.";
                if (!chain.Skip(1).Any(cert => cert.SubjectName.RawData.SequenceEqual(leaf.IssuerName.RawData)) &&
                    !leaf.SubjectName.RawData.SequenceEqual(leaf.IssuerName.RawData))
                    report.MissingIssuer = leaf.Issuer;
                problems.Add(report.OfflineChainStatus + " Use -FetchIssuers to allow platform validation, or -CertificateFingerprint to pin this server.");
            }
            else
            {
                using (var builder = new X509Chain())
                {
                    builder.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                    builder.ChainPolicy.UrlRetrievalTimeout = TimeSpan.FromMilliseconds(timeoutMs);
                    // A TLS server certificate must allow server authentication (RFC 5280 section 4.2.1.12), as SslStream requires.
                    builder.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
                    for (int i = 1; i < chain.Length; i++) builder.ChainPolicy.ExtraStore.Add(chain[i]);
                    if (downloadSwitch != null) downloadSwitch.SetValue(builder.ChainPolicy, true);
                    bool offline = downloadSwitch != null && builder.Build(leaf);
                    report.OfflineChainStatus = downloadSwitch == null ? "Unverified on this PowerShell runtime" :
                        offline ? "Trusted without issuer downloads" : "Not trusted without issuer downloads: " + ChainErrors(builder);
                    bool partialChain = downloadSwitch != null && builder.ChainStatus.Any(status => (status.Status & X509ChainStatusFlags.PartialChain) != 0);
                    if (partialChain)
                        report.MissingIssuer = builder.ChainElements.Count > 0 ? builder.ChainElements[builder.ChainElements.Count - 1].Certificate.Issuer : leaf.Issuer;
                    bool trusted = offline;
                    if (fetchIssuers && (partialChain || downloadSwitch == null))
                    {
                        if (downloadSwitch != null) downloadSwitch.SetValue(builder.ChainPolicy, false);
                        trusted = builder.Build(leaf);
                        report.FetchedChainStatus = trusted ? "Trusted with issuer downloads enabled" : "Not trusted with issuer downloads enabled: " + ChainErrors(builder);
                    }
                    if (!trusted) problems.Add("The certificate isn't trusted: " + (report.FetchedChainStatus ?? report.OfflineChainStatus));
                }
            }
            if (problems.Count == 0) return null;
            if (report.MissingIssuer != null) problems.Add("Missing issuer: " + report.MissingIssuer + ".");
            if (report.CaIssuerUris.Length > 0) problems.Add("CA Issuers: " + string.Join(", ", report.CaIssuerUris) + ".");
            return string.Join(" ", problems) + " Pin it with -CertificateFingerprint " + fingerprint + ", or use -SkipCertificateCheck for a lab server.";
        }

        private static string ChainErrors(X509Chain chain) => string.Join(" ", chain.ChainStatus
            .Select(status => status.Status + ": " + status.StatusInformation.Trim()).Distinct());

        public static X509Certificate2 CreateEphemeral(string[] names, out ECDsa key)
        {
            key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var request = new CertificateRequest("CN=Network Tools NTS lab server", key, HashAlgorithmName.SHA256);
            var san = new SubjectAlternativeNameBuilder();
            foreach (var name in names)
            {
                IPAddress address;
                if (IPAddress.TryParse(name, out address)) san.AddIpAddress(address);
                else san.AddDnsName(name);
            }
            request.CertificateExtensions.Add(san.Build());
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
            var now = DateTimeOffset.UtcNow;
            using (var signed = request.CreateSelfSigned(now.AddMinutes(-5), now.AddDays(30)))
                return new X509Certificate2(signed.RawData);
        }

        // Loads a PFX without persisting its key: EphemeralKeySet keeps the key in memory only.
        public static X509Certificate2[] LoadPfx(string path, string password, out AsymmetricAlgorithm key)
        {
            var collection = new X509Certificate2Collection();
            collection.Import(path, password, X509KeyStorageFlags.EphemeralKeySet);
            var all = collection.Cast<X509Certificate2>().ToList();
            var leaf = all.FirstOrDefault(certificate => certificate.HasPrivateKey);
            if (leaf == null) throw new FormatException(path + " has no certificate with a private key.");
            key = (AsymmetricAlgorithm)leaf.GetECDsaPrivateKey() ?? leaf.GetRSAPrivateKey();
            if (key == null) throw new FormatException("The certificate in " + path + " has neither an ECDSA nor an RSA key.");
            return new[] { leaf }.Concat(all.Where(certificate => certificate.Thumbprint != leaf.Thumbprint)).ToArray();
        }

        public static bool KeyMatches(X509Certificate2 certificate, AsymmetricAlgorithm key)
        {
            var ecdsa = key as ECDsa;
            if (ecdsa != null)
                using (var publicKey = certificate.GetECDsaPublicKey())
                    return publicKey != null && publicKey.ExportParameters(false).Q.X.SequenceEqual(ecdsa.ExportParameters(false).Q.X);
            var rsa = key as RSA;
            if (rsa != null)
                using (var publicKey = certificate.GetRSAPublicKey())
                    return publicKey != null && publicKey.ExportParameters(false).Modulus.SequenceEqual(rsa.ExportParameters(false).Modulus);
            return false;
        }

        public static string Pem(X509Certificate2 certificate)
        {
            var text = Convert.ToBase64String(certificate.RawData);
            var lines = new StringBuilder("-----BEGIN CERTIFICATE-----\n");
            for (int i = 0; i < text.Length; i += 64) lines.Append(text.Substring(i, Math.Min(64, text.Length - i))).Append('\n');
            return lines.Append("-----END CERTIFICATE-----\n").ToString();
        }

        // Reads PEM certificates and a PKCS#8, SEC1, or PKCS#1 private key from text.
        public static X509Certificate2[] ReadPem(string text, out AsymmetricAlgorithm key)
        {
            key = null;
            var certificates = new List<X509Certificate2>();
            int position = 0;
            while (true)
            {
                int begin = text.IndexOf("-----BEGIN ", position, StringComparison.Ordinal);
                if (begin < 0) break;
                int labelEnd = text.IndexOf("-----", begin + 11, StringComparison.Ordinal);
                if (labelEnd < 0) break;
                string label = text.Substring(begin + 11, labelEnd - begin - 11);
                string endMarker = "-----END " + label + "-----";
                int end = text.IndexOf(endMarker, labelEnd, StringComparison.Ordinal);
                if (end < 0) throw new FormatException("The PEM block " + label + " has no END line.");
                var der = Convert.FromBase64String(text.Substring(labelEnd + 5, end - labelEnd - 5).Replace("\r", "").Replace("\n", "").Trim());
                position = end + endMarker.Length;
                int read;
                switch (label)
                {
                    case "CERTIFICATE": certificates.Add(new X509Certificate2(der)); break;
                    case "PRIVATE KEY":
                        try { var ec = ECDsa.Create(); ec.ImportPkcs8PrivateKey(der, out read); key = ec; }
                        catch (CryptographicException) { var rsa = RSA.Create(); rsa.ImportPkcs8PrivateKey(der, out read); key = rsa; }
                        break;
                    case "EC PRIVATE KEY": { var ec = ECDsa.Create(); ec.ImportECPrivateKey(der, out read); key = ec; break; }
                    case "RSA PRIVATE KEY": { var rsa = RSA.Create(); rsa.ImportRSAPrivateKey(der, out read); key = rsa; break; }
                    case "ENCRYPTED PRIVATE KEY": throw new FormatException("The private key is encrypted. Use an unencrypted PEM key, or a PFX file with -CertificatePassword.");
                }
            }
            return certificates.ToArray();
        }
    }
}
