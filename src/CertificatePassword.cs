using System;
using System.Collections.Generic;
using System.Linq;
using System.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;

namespace NetworkTools
{
    public static partial class CertificateTools
    {
        private const string CmsData = "1.2.840.113549.1.7.1";
        private const string CmsEncryptedData = "1.2.840.113549.1.7.6";
        private const string Pkcs12Bag = "1.2.840.113549.1.12.10.1.";
        private const int MaxPasswordRounds = 10000000;
        private const int MaxKeySize = 32 * 1024;

        public sealed class PasswordPart
        {
            public string Part { get; }
            public string State { get; }
            public string Details { get; }

            internal PasswordPart(string part, string state, string details = null)
            {
                Part = part;
                State = state;
                Details = details;
            }
        }

        public sealed class PasswordResult
        {
            public string Result { get; }
            public string Format { get; }
            public string Contents { get; }
            public string Message { get; }
            public PasswordPart[] Parts { get; }

            internal PasswordResult(string result, string format, string message, params PasswordPart[] parts)
            {
                Result = result;
                Format = format;
                Message = message;
                Parts = parts;
                Contents = string.Join("; ", parts.Where(part => part.Details != null &&
                    (part.State == "Opened" || part.State == "NoPassword" || part.State == "Unprotected"))
                    .Select(part => part.Details).Distinct());
            }
        }

        public static PasswordResult CheckPasswordFile(string path, SecureString secret)
        {
            byte[] data = ReadConversionFile(path);
            char[] password = null;
            try
            {
                password = CopyPassphrase(secret);
                return CheckPassword(data, password, CancellationToken.None);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(data);
                if (password != null) password.AsSpan().Clear();
            }
        }

        private static PasswordResult CheckPassword(byte[] data, char[] password, CancellationToken cancellation)
        {
            string format = null;
            try
            {
                var work = new PasswordWork(cancellation);
                if (data[0] == 0x30)
                {
                    var reader = new PasswordDer(data);
                    var sequence = reader.ReadSequence();
                    reader.Finish();
                    if (sequence.Tag == 0x02)
                    {
                        int version = sequence.ReadInteger();
                        if (version == 3 && sequence.Tag == 0x30)
                        {
                            format = "PFX";
                            return CheckPfx(data, sequence, password, work);
                        }
                        format = sequence.Tag == 0x02 ? "RSA PKCS#1" :
                            sequence.Tag == 0x04 ? "EC SEC 1" : "PKCS#8";
                    }
                    else if (sequence.Tag == 0x30 && sequence.ReadSequence().Tag == 0x06 && sequence.Tag == 0x04)
                        format = "Encrypted PKCS#8";
                    else
                        throw new UnsupportedPasswordFile("Choose a PFX or a supported private key file.");
                    return SummarizePassword(format, CheckKey(data, format, password, false, work));
                }

                char[] text = Utf8.GetChars(data);
                try { return CheckPasswordPem(text, password, work); }
                finally { text.AsSpan().Clear(); }
            }
            catch (UnsupportedPasswordFile error) { return new PasswordResult("Unsupported", format, error.Message); }
            catch (DecoderFallbackException)
            {
                return new PasswordResult("Unsupported", null, "Choose a PFX or a supported private key file.");
            }
            catch (Exception error) when (error is FormatException || error is CryptographicException)
            {
                return new PasswordResult("Damaged", format, "The file has an invalid or incomplete structure.");
            }
        }

        private static PasswordResult SummarizePassword(string format, params PasswordPart[] parts)
        {
            bool opened = parts.Any(part => part.State == "Opened");
            bool unopened = parts.Any(part => part.State == "NotOpened");
            if (opened && unopened)
                return new PasswordResult("MixedPasswords", format,
                    "The passphrase opened only part of the PFX. Other parts may use a different passphrase or be damaged.", parts);
            if (parts.Any(part => part.State == "Damaged"))
                return new PasswordResult("Damaged", format, "Part of the file has an invalid or incomplete structure.", parts);
            if (parts.Any(part => part.State == "Unsupported"))
                return new PasswordResult("Unsupported", format, "Some of the file could not be checked. See the part details.", parts);
            if (unopened)
                return new PasswordResult("Incorrect", format,
                    "The passphrase did not open the file. A damaged file can give the same result.", parts);
            if (opened)
                return new PasswordResult("Correct", format, "The passphrase is correct.", parts);
            return new PasswordResult("NoPassword", format, "The file opens without a passphrase.", parts);
        }

        private static PasswordResult CheckPasswordPem(ReadOnlySpan<char> text, ReadOnlySpan<char> password, PasswordWork work)
        {
            const string begin = "-----BEGIN ";
            const string labelFence = "-----";
            string format = null;
            PasswordPart part = null;
            while (true)
            {
                int offset = text.IndexOf(begin.AsSpan());
                if (offset < 0) break;
                text = text.Slice(offset + begin.Length);
                int fence = 0;
                while (fence < text.Length && text[fence] != '\r' && text[fence] != '\n')
                {
                    if (text[fence] == '-' && text.Slice(fence).StartsWith(labelFence.AsSpan(), StringComparison.Ordinal)) break;
                    fence++;
                }
                if (fence == text.Length || text[fence] != '-')
                {
                    text = text.Slice(fence);
                    continue;
                }
                var labelText = text.Slice(0, fence);
                string label = labelText.Length <= "ENCRYPTED PRIVATE KEY".Length ? labelText.ToString() : null;
                text = text.Slice(fence + labelFence.Length);
                string keyFormat;
                switch (label)
                {
                    case "PRIVATE KEY": keyFormat = "PKCS#8"; break;
                    case "ENCRYPTED PRIVATE KEY": keyFormat = "Encrypted PKCS#8"; break;
                    case "RSA PRIVATE KEY": keyFormat = "RSA PKCS#1"; break;
                    case "EC PRIVATE KEY": keyFormat = "EC SEC 1"; break;
                    default:
                        if (labelText.EndsWith(" PRIVATE KEY".AsSpan(), StringComparison.Ordinal))
                            throw new UnsupportedPasswordFile("The PEM file contains an unsupported private-key type.");
                        continue;
                }
                if (part != null) throw new UnsupportedPasswordFile("Choose a PEM file containing one private key.");
                int end = text.IndexOf(("-----END " + label + "-----").AsSpan());
                if (end < 0) throw new FormatException();
                var payload = text.Slice(0, end).Trim();
                string cipher = null;
                byte[] iv = null;
                if (keyFormat == "RSA PKCS#1" || keyFormat == "EC SEC 1")
                    ReadTraditionalPemHeaders(ref payload, out cipher, out iv);
                var decoded = new byte[payload.Length / 4 * 3];
                byte[] key = null;
                try
                {
                    if (!Convert.TryFromBase64Chars(payload, decoded, out int written) || written == 0)
                        throw new FormatException();
                    key = decoded.AsSpan(0, written).ToArray();
                    part = cipher == null ? CheckKey(key, keyFormat, password, false, work) :
                        CheckTraditionalPem(key, keyFormat, cipher, iv, password, work);
                    format = cipher == null ? keyFormat : "Encrypted " + keyFormat + " PEM";
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(decoded);
                    if (key != null) CryptographicOperations.ZeroMemory(key);
                }
                text = text.Slice(end + 14 + label.Length);
            }
            if (part == null) throw new UnsupportedPasswordFile("Choose a PFX or a supported private key file.");
            return SummarizePassword(format, part);
        }

        private static PasswordPart CheckKey(ReadOnlyMemory<byte> data, string format, ReadOnlySpan<char> password,
            bool pfx, PasswordWork work)
        {
            const string part = "Private key";
            try
            {
                work.Check();
                if (data.Length > MaxKeySize) throw new UnsupportedPasswordFile("The private key exceeds 32 KiB.");
                if (format != "Encrypted PKCS#8")
                    return new PasswordPart(part, "Unprotected", DescribeKey(data, format));

                var reader = new PasswordDer(data);
                var key = reader.ReadSequence();
                reader.Finish();
                var pbe = ReadPasswordEncryption(key.ReadSequence());
                var ciphertext = key.Read(0x04);
                key.Finish();
                pbe.CheckCiphertext(ciphertext.Length);
                return TryPassword(part, password, pbe.Pkcs12 && pfx, pbe.Work, work,
                    candidate =>
                    {
                        byte[] plaintext = pbe.Decrypt(ciphertext, candidate, work);
                        try { return DescribeKey(plaintext, "PKCS#8"); }
                        finally { CryptographicOperations.ZeroMemory(plaintext); }
                    });
            }
            catch (UnsupportedPasswordFile error) { return new PasswordPart(part, "Unsupported", error.Message); }
            catch (PlatformNotSupportedException) { return UnsupportedPlatformPart(part); }
            catch (FormatException) { return new PasswordPart(part, "Damaged"); }
            catch (CryptographicException) { return new PasswordPart(part, "Damaged"); }
        }

        private static string DescribeKey(ReadOnlyMemory<byte> data, string format)
        {
            if (format == "PKCS#8")
            {
                var info = Pkcs8PrivateKeyInfo.Decode(data, out int read, skipCopy: true);
                if (read != data.Length) throw new FormatException();
                return DescribePkcs8(info);
            }
            if (format == "RSA PKCS#1")
            {
                using var rsa = RSA.Create();
                rsa.ImportRSAPrivateKey(data.Span, out int read);
                if (read != data.Length) throw new FormatException();
                return "RSA " + rsa.KeySize;
            }
            using var ec = ECDsa.Create();
            ec.ImportECPrivateKey(data.Span, out int consumed);
            if (consumed != data.Length) throw new FormatException();
            return "EC " + ec.KeySize;
        }

        private static string DescribePkcs8(Pkcs8PrivateKeyInfo info)
        {
            string name;
            AsymmetricAlgorithm key;
            switch (info.AlgorithmId.Value)
            {
                case "1.2.840.113549.1.1.1": name = "RSA"; key = RSA.Create(); break;
                case "1.2.840.10045.2.1": name = "EC"; key = ECDsa.Create(); break;
                case "1.2.840.10040.4.1": name = "DSA"; key = DSA.Create(); break;
                default: throw new UnsupportedPasswordFile("This private-key algorithm is not supported.");
            }
            using (key)
            {
                // Recreate only the fields needed for import. PKCS#8 attributes are not used.
                var import = new Pkcs8PrivateKeyInfo(info.AlgorithmId, info.AlgorithmParameters,
                    info.PrivateKeyBytes, skipCopies: true).Encode();
                try
                {
                    key.ImportPkcs8PrivateKey(import, out int read);
                    if (read != import.Length) throw new FormatException();
                    return name + " " + key.KeySize;
                }
                finally { CryptographicOperations.ZeroMemory(import); }
            }
        }

        private delegate string PasswordReader(ReadOnlySpan<char> candidate);

        private static PasswordPart TryPassword(string part, ReadOnlySpan<char> password, bool tryNull,
            int rounds, PasswordWork work, PasswordReader read)
        {
            try
            {
                work.Spend(rounds);
                return new PasswordPart(part, "Opened", read(password));
            }
            catch (CryptographicException) { }
            catch (FormatException) { }

            if (tryNull)
            {
                try
                {
                    work.Spend(rounds);
                    return new PasswordPart(part, "NoPassword", read(default));
                }
                catch (CryptographicException) { }
                catch (FormatException) { }
            }
            return new PasswordPart(part, "NotOpened");
        }

        private static PasswordPart UnsupportedPlatformPart(string part) =>
            new PasswordPart(part, "Unsupported", "The algorithm is unavailable on this platform.");

        private static PasswordResult CheckPfx(byte[] data, PasswordDer pfx, ReadOnlySpan<char> password, PasswordWork work)
        {
            var authSafe = pfx.ReadSequence();
            if (authSafe.ReadOid() != CmsData)
                throw new UnsupportedPasswordFile("This PFX uses public-key integrity protection.");
            var content = authSafe.ReadContainer(0xa0);
            var safeOctets = new PasswordDer(content.Read(0x04));
            var safes = safeOctets.ReadSequence();
            content.Finish();
            safeOctets.Finish();
            authSafe.Finish();

            // Pkcs12Info decodes clear safe contents eagerly, including nested bags.
            // Bound those before passing the file to the runtime for MAC verification.
            var inspection = safes;
            while (!inspection.Empty)
            {
                work.CountPart();
                var safe = inspection.ReadSequence();
                if (safe.ReadOid() == CmsData)
                    InspectSafe(safe.ReadContainer(0xa0).Read(0x04), work, 0);
            }

            var parts = new List<PasswordPart>();
            if (!pfx.Empty)
                parts.Add(CheckPfxMac(data, pfx.ReadSequence(), password, work));
            else
                parts.Add(new PasswordPart("Integrity check", "Unprotected"));
            pfx.Finish();

            while (!safes.Empty)
            {
                work.Check();
                var safe = safes.ReadSequence();
                string mode = safe.ReadOid();
                var wrapped = safe.ReadContainer(0xa0);
                if (mode == CmsData)
                    ReadSafe(wrapped.Read(0x04), password, work, parts);
                else if (mode == CmsEncryptedData)
                    CheckEncryptedSafe(wrapped.ReadSequence(), password, work, parts);
                else
                {
                    parts.Add(new PasswordPart("Safe contents", "Unsupported", "This PFX safe does not use passphrase protection."));
                    continue;
                }
                wrapped.Finish();
                safe.Finish();
            }
            if (parts.Count == 1)
                throw new UnsupportedPasswordFile("The PFX contains no certificates or private keys.");
            return SummarizePassword("PFX", parts.ToArray());
        }

        private static PasswordPart CheckPfxMac(byte[] data, PasswordDer mac, ReadOnlySpan<char> password, PasswordWork work)
        {
            const string part = "Integrity check";
            try
            {
                var digest = mac.ReadSequence();
                var algorithm = digest.ReadSequence();
                int size;
                switch (algorithm.ReadOid())
                {
                    case "1.3.14.3.2.26": size = 20; break;
                    case "2.16.840.1.101.3.4.2.1": size = 32; break;
                    case "2.16.840.1.101.3.4.2.2": size = 48; break;
                    case "2.16.840.1.101.3.4.2.3": size = 64; break;
                    default: throw new UnsupportedPasswordFile("This PFX integrity algorithm is not supported.");
                }
                if (!algorithm.Empty && algorithm.Read(0x05).Length != 0) throw new FormatException();
                algorithm.Finish();
                if (digest.Read(0x04).Length != size) throw new FormatException();
                digest.Finish();
                CheckSalt(mac.Read(0x04));
                int rounds = mac.Empty ? 1 : ReadPasswordRounds(mac.ReadInteger());
                mac.Finish();
#if NETWORK_TOOLS_PS70
                if (rounds > 600000)
                    throw new UnsupportedPasswordFile("PowerShell 7.0 supports up to 600,000 rounds for the PFX integrity check.");
#endif
                var info = Pkcs12Info.Decode(data, out int read, skipCopy: true);
                if (read != data.Length) throw new FormatException();
                return TryPassword(part, password, true, rounds, work, candidate =>
                {
                    bool valid;
                    try { valid = info.VerifyMac(candidate); }
                    catch (CryptographicException)
                    {
                        throw new UnsupportedPasswordFile("The PFX integrity check is unavailable on this platform.");
                    }
                    if (!valid) throw new CryptographicException();
                    return null;
                });
            }
            catch (UnsupportedPasswordFile error) { return new PasswordPart(part, "Unsupported", error.Message); }
            catch (PlatformNotSupportedException) { return UnsupportedPlatformPart(part); }
            catch (FormatException) { return new PasswordPart(part, "Damaged"); }
            catch (CryptographicException) { return new PasswordPart(part, "Damaged"); }
        }

        private static void CheckEncryptedSafe(PasswordDer safe, ReadOnlySpan<char> password, PasswordWork work, List<PasswordPart> parts)
        {
            const string part = "Encrypted safe contents";
            try
            {
                int version = safe.ReadInteger();
                if (version != 0 && version != 2) throw new FormatException();
                var encrypted = safe.ReadSequence();
                if (encrypted.ReadOid() != CmsData) throw new FormatException();
                var pbe = ReadPasswordEncryption(encrypted.ReadSequence());
                var ciphertext = encrypted.Read(0x80);
                encrypted.Finish();
                if (!safe.Empty) safe.Read(0xa1);
                safe.Finish();
                pbe.CheckCiphertext(ciphertext.Length);
                byte[] plaintext = null;
                try
                {
                    var result = TryPassword(part, password, pbe.Pkcs12, pbe.Work, work, candidate =>
                    {
                        var opened = pbe.Decrypt(ciphertext, candidate, work);
                        try
                        {
                            InspectSafe(opened, work, 0);
                            plaintext = opened;
                            return null;
                        }
                        finally { if (plaintext == null) CryptographicOperations.ZeroMemory(opened); }
                    });
                    int containerIndex = parts.Count;
                    parts.Add(result);
                    if (plaintext != null)
                    {
                        ReadSafe(plaintext, password, work, parts, result.State);
                        bool certificates = parts.Skip(containerIndex + 1).Any(item => item.Part == "Certificate");
                        bool keys = parts.Skip(containerIndex + 1).Any(item => item.Part == "Private key");
                        string name = certificates && keys ? "Certificate and key safe" :
                            certificates ? "Certificate safe" : keys ? "Private-key safe" : part;
                        parts[containerIndex] = new PasswordPart(name, result.State);
                    }
                }
                finally { if (plaintext != null) CryptographicOperations.ZeroMemory(plaintext); }
            }
            catch (UnsupportedPasswordFile error) { parts.Add(new PasswordPart(part, "Unsupported", error.Message)); }
            catch (PlatformNotSupportedException) { parts.Add(UnsupportedPlatformPart(part)); }
            catch (FormatException) { parts.Add(new PasswordPart(part, "Damaged")); }
        }

        private static void InspectSafe(ReadOnlyMemory<byte> data, PasswordWork work, int depth)
        {
            if (depth > 8) throw new UnsupportedPasswordFile("The PFX safe bags are nested more than eight levels.");
            var reader = new PasswordDer(data);
            var safe = reader.ReadSequence();
            reader.Finish();
            while (!safe.Empty)
            {
                work.CountPart();
                var bag = safe.ReadSequence();
                string type = bag.ReadOid();
                var value = bag.Read(0xa0);
                if (!bag.Empty) bag.Read(0x31);
                bag.Finish();
                if (type == Pkcs12Bag + "6") InspectSafe(value, work, depth + 1);
            }
        }

        private static void ReadSafe(ReadOnlyMemory<byte> data, ReadOnlySpan<char> password, PasswordWork work,
            List<PasswordPart> parts, string safeState = "Unprotected")
        {
            var safe = new PasswordDer(data).ReadSequence();
            while (!safe.Empty)
            {
                work.Check();
                var bag = safe.ReadSequence();
                string type = bag.ReadOid();
                var value = bag.Read(0xa0);
                switch (type)
                {
                    case Pkcs12Bag + "1":
                        var clearKey = CheckKey(value, "PKCS#8", password, true, work);
                        parts.Add(clearKey.State == "Unprotected" ? new PasswordPart(clearKey.Part, safeState, clearKey.Details) : clearKey);
                        break;
                    case Pkcs12Bag + "2":
                        parts.Add(CheckKey(value, "Encrypted PKCS#8", password, true, work));
                        break;
                    case Pkcs12Bag + "3":
                        parts.Add(DescribeCertificateBag(value, safeState));
                        break;
                    case Pkcs12Bag + "6":
                        ReadSafe(value, password, work, parts, safeState);
                        break;
                    default:
                        parts.Add(new PasswordPart("Safe bag", "Unsupported", "This PFX bag type is not supported."));
                        break;
                }
            }
        }

        private static PasswordPart DescribeCertificateBag(ReadOnlyMemory<byte> data, string state)
        {
            const string part = "Certificate";
            try
            {
                var reader = new PasswordDer(data);
                var bag = reader.ReadSequence();
                reader.Finish();
                if (bag.ReadOid() != "1.2.840.113549.1.9.22.1")
                    return new PasswordPart(part, "Unsupported", "This PFX certificate type is not supported.");
                var value = bag.ReadContainer(0xa0);
                byte[] raw = value.Read(0x04).ToArray();
                value.Finish();
                bag.Finish();
                if (X509Certificate2.GetCertContentType(raw) != X509ContentType.Cert)
                    return new PasswordPart(part, "Damaged");
#pragma warning disable SYSLIB0057
                using var certificate = new X509Certificate2(raw);
#pragma warning restore SYSLIB0057
                string subject = certificate.Subject;
                return new PasswordPart(part, state, subject.Length == 0 ? "X.509 certificate" :
                    new string(subject.Take(180).Select(character => char.IsControl(character) ||
                        char.GetUnicodeCategory(character) == System.Globalization.UnicodeCategory.Format ? ' ' : character).ToArray()));
            }
            catch (FormatException) { return new PasswordPart(part, "Damaged"); }
            catch (CryptographicException) { return new PasswordPart(part, "Damaged"); }
        }

        private static void ReadTraditionalPemHeaders(ref ReadOnlySpan<char> payload, out string cipher, out byte[] iv)
        {
            cipher = null;
            iv = null;
            if (!payload.StartsWith("Proc-Type:".AsSpan(), StringComparison.Ordinal)) return;
            int lineEnd = payload.IndexOf('\n');
            if (lineEnd < 0 || !payload.Slice(0, lineEnd).TrimEnd().SequenceEqual("Proc-Type: 4,ENCRYPTED".AsSpan()))
                throw new FormatException();
            payload = payload.Slice(lineEnd + 1);
            lineEnd = payload.IndexOf('\n');
            if (lineEnd < 0 || !payload.StartsWith("DEK-Info: ".AsSpan(), StringComparison.Ordinal))
                throw new FormatException();
            var dek = payload.Slice(10, lineEnd - 10).TrimEnd();
            int comma = dek.IndexOf(',');
            if (comma < 0 || comma > 20) throw new FormatException();
            cipher = dek.Slice(0, comma).ToString();
            int size;
            switch (cipher)
            {
                case "AES-128-CBC":
                case "AES-192-CBC":
                case "AES-256-CBC": size = 16; break;
                case "DES-EDE3-CBC": size = 8; break;
                default: throw new UnsupportedPasswordFile("This traditional PEM encryption algorithm is not supported.");
            }
            var hex = dek.Slice(comma + 1);
            if (hex.Length != size * 2) throw new FormatException();
            iv = new byte[size];
            for (int i = 0; i < size; i++)
            {
                if (!byte.TryParse(hex.Slice(i * 2, 2), System.Globalization.NumberStyles.AllowHexSpecifier,
                    System.Globalization.CultureInfo.InvariantCulture, out iv[i])) throw new FormatException();
            }
            payload = payload.Slice(lineEnd + 1).TrimStart();
        }

        private static PasswordPart CheckTraditionalPem(byte[] data, string format, string cipher, byte[] iv,
            ReadOnlySpan<char> password, PasswordWork work)
        {
            const string part = "Private key";
            if (data.Length > MaxKeySize)
                return new PasswordPart(part, "Unsupported", "The private key exceeds 32 KiB.");
            if (data.Length == 0 || data.Length % iv.Length != 0) return new PasswordPart(part, "Damaged");
            try
            {
                return TryPassword(part, password, false, 1, work, candidate =>
                {
                    bool tripleDes = cipher == "DES-EDE3-CBC";
                    int bytes = cipher == "AES-128-CBC" ? 16 : cipher == "AES-256-CBC" ? 32 : 24;
                    var encodedPassword = new byte[Utf8.GetByteCount(candidate)];
                    var secret = new byte[bytes];
                    Span<byte> digest = stackalloc byte[16];
                    byte[] plaintext = null;
                    try
                    {
                        Utf8.GetBytes(candidate, encodedPassword);
                        // Traditional OpenSSL PEM uses EVP_BytesToKey with MD5, one round and the first eight IV bytes.
                        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
                        for (int offset = 0; offset < secret.Length; offset += digest.Length)
                        {
                            if (offset != 0) hash.AppendData(digest);
                            hash.AppendData(encodedPassword);
                            hash.AppendData(iv.AsSpan(0, 8));
                            hash.TryGetHashAndReset(digest, out _);
                            digest.Slice(0, Math.Min(digest.Length, secret.Length - offset)).CopyTo(secret.AsSpan(offset));
                        }
                        using var algorithm = CreatePasswordCipher(tripleDes ? "3DES" : "AES");
                        plaintext = DecryptCbc(algorithm, data, secret, iv);
                        return DescribeKey(plaintext, format);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(encodedPassword);
                        CryptographicOperations.ZeroMemory(secret);
                        CryptographicOperations.ZeroMemory(digest);
                        if (plaintext != null) CryptographicOperations.ZeroMemory(plaintext);
                    }
                });
            }
            catch (PlatformNotSupportedException) { return UnsupportedPlatformPart(part); }
            catch (UnsupportedPasswordFile error) { return new PasswordPart(part, "Unsupported", error.Message); }
        }

        private static PasswordEncryption ReadPasswordEncryption(PasswordDer algorithm)
        {
            string oid = algorithm.ReadOid();
            var parameters = algorithm.ReadSequence();
            algorithm.Finish();
            if (oid != "1.2.840.113549.1.5.13") // PBES2
            {
                int keyBytes;
                string cipher;
                switch (oid)
                {
                    case "1.2.840.113549.1.12.1.3": keyBytes = 24; cipher = "3DES"; break;
                    case "1.2.840.113549.1.12.1.4": keyBytes = 16; cipher = "3DES"; break;
                    case "1.2.840.113549.1.12.1.5": keyBytes = 16; cipher = "RC2"; break;
                    case "1.2.840.113549.1.12.1.6": keyBytes = 5; cipher = "RC2"; break;
                    default: throw new UnsupportedPasswordFile("This password-based encryption algorithm is not supported.");
                }
                var salt = CheckSalt(parameters.Read(0x04));
                int rounds = ReadPasswordRounds(parameters.ReadInteger());
                parameters.Finish();
                return new PasswordEncryption(cipher, keyBytes, salt, rounds, HashAlgorithmName.SHA1, null);
            }

            var derivation = parameters.ReadSequence();
            if (derivation.ReadOid() != "1.2.840.113549.1.5.12") // PBKDF2
                throw new UnsupportedPasswordFile("This password-based key derivation algorithm is not supported.");
            var pbkdf2 = derivation.ReadSequence();
            derivation.Finish();
            var pbkdf2Salt = CheckSalt(pbkdf2.Read(0x04));
#if NETWORK_TOOLS_LEGACY_PBKDF2
            if (pbkdf2Salt.Length < 8)
                throw new UnsupportedPasswordFile("This PowerShell runtime requires a PBKDF2 salt of at least eight bytes.");
#endif
            int iterations = ReadPasswordRounds(pbkdf2.ReadInteger());
            int? declaredLength = pbkdf2.Tag == 0x02 ? (int?)pbkdf2.ReadInteger() : null;
            var hash = HashAlgorithmName.SHA1;
            if (!pbkdf2.Empty)
            {
                var prf = pbkdf2.ReadSequence();
                switch (prf.ReadOid())
                {
                    case "1.2.840.113549.2.7": break;
                    case "1.2.840.113549.2.9": hash = HashAlgorithmName.SHA256; break;
                    case "1.2.840.113549.2.10": hash = HashAlgorithmName.SHA384; break;
                    case "1.2.840.113549.2.11": hash = HashAlgorithmName.SHA512; break;
                    default: throw new UnsupportedPasswordFile("This PBKDF2 hash algorithm is not supported.");
                }
                if (!prf.Empty && prf.Read(0x05).Length != 0) throw new FormatException();
                prf.Finish();
            }
            pbkdf2.Finish();
            var encryption = parameters.ReadSequence();
            parameters.Finish();
            string encryptionOid = encryption.ReadOid();
            int bytes;
            switch (encryptionOid)
            {
                case "2.16.840.1.101.3.4.1.2": bytes = 16; break;
                case "2.16.840.1.101.3.4.1.22": bytes = 24; break;
                case "2.16.840.1.101.3.4.1.42": bytes = 32; break;
                case "1.2.840.113549.3.7": bytes = 24; break;
                default: throw new UnsupportedPasswordFile("This PBES2 cipher is not supported.");
            }
            bool tripleDes = encryptionOid == "1.2.840.113549.3.7";
            byte[] iv = encryption.Read(0x04).ToArray();
            if (iv.Length != (tripleDes ? 8 : 16) || (declaredLength.HasValue && declaredLength.Value != bytes))
                throw new FormatException();
            encryption.Finish();
            return new PasswordEncryption(tripleDes ? "3DES" : "AES", bytes, pbkdf2Salt, iterations, hash, iv);
        }

        private static byte[] CheckSalt(ReadOnlyMemory<byte> salt)
        {
            if (salt.Length > 1024) throw new UnsupportedPasswordFile("The password-based encryption salt is too large.");
            return salt.ToArray();
        }

        private static int ReadPasswordRounds(int rounds)
        {
            if (rounds < 1) throw new FormatException();
            if (rounds > MaxPasswordRounds)
                throw new UnsupportedPasswordFile("The file exceeds the 10 million key-derivation round limit.");
            return rounds;
        }

        private sealed class PasswordEncryption
        {
            private readonly string cipher;
            private readonly int keyBytes;
            private readonly byte[] salt;
            private readonly HashAlgorithmName hash;
            private readonly byte[] iv;

            private int Rounds { get; }
            internal bool Pkcs12 => iv == null;
            // Count repeated hash chains for keys longer than one SHA-1 digest and the legacy IV.
            internal int Work => Rounds * ((hash == HashAlgorithmName.SHA1 && keyBytes > 20 ? 2 : 1) + (Pkcs12 ? 1 : 0));

            internal PasswordEncryption(string cipher, int keyBytes, byte[] salt, int rounds, HashAlgorithmName hash, byte[] iv)
            {
                this.cipher = cipher;
                this.keyBytes = keyBytes;
                this.salt = salt;
                this.hash = hash;
                this.iv = iv;
                Rounds = rounds;
            }

            internal void CheckCiphertext(int length)
            {
                int blockSize = cipher == "AES" ? 16 : 8;
                if (length == 0 || length % blockSize != 0) throw new FormatException();
            }

            internal byte[] Decrypt(ReadOnlyMemory<byte> data, ReadOnlySpan<char> password, PasswordWork work)
            {
                byte[] key = null;
                byte[] derivedIv = null;
                byte[] encodedPassword = null;
                try
                {
                    if (Pkcs12)
                    {
                        key = new byte[keyBytes];
                        derivedIv = new byte[8];
                        DerivePkcs12Sha1(password, salt, Rounds, 1, key, work);
                        DerivePkcs12Sha1(password, salt, Rounds, 2, derivedIv, work);
                    }
                    else
                    {
                        encodedPassword = new byte[Utf8.GetByteCount(password)];
                        Utf8.GetBytes(password, encodedPassword);
#if NETWORK_TOOLS_LEGACY_PBKDF2
                        using var derive = new Rfc2898DeriveBytes(encodedPassword, salt, Rounds, hash);
                        key = derive.GetBytes(keyBytes);
#else
                        key = Rfc2898DeriveBytes.Pbkdf2(encodedPassword, salt, Rounds, hash, keyBytes);
#endif
                    }
                    using var algorithm = CreatePasswordCipher(cipher);
                    var ciphertext = data.ToArray();
                    return DecryptCbc(algorithm, ciphertext, key, iv ?? derivedIv);
                }
                finally
                {
                    if (key != null) CryptographicOperations.ZeroMemory(key);
                    if (derivedIv != null) CryptographicOperations.ZeroMemory(derivedIv);
                    if (encodedPassword != null) CryptographicOperations.ZeroMemory(encodedPassword);
                }
            }
        }

        private static SymmetricAlgorithm CreatePasswordCipher(string cipher)
        {
            try
            {
                switch (cipher)
                {
                    case "AES": return Aes.Create();
                    case "3DES": return TripleDES.Create();
                    default: return RC2.Create();
                }
            }
            catch (CryptographicException)
            {
                throw new UnsupportedPasswordFile("The cipher is unavailable on this platform.");
            }
        }

        private static byte[] DecryptCbc(SymmetricAlgorithm algorithm, byte[] ciphertext, byte[] key, byte[] iv)
        {
            ICryptoTransform decryptor;
            try { decryptor = algorithm.CreateDecryptor(key, iv); }
            catch (CryptographicException)
            {
                throw new UnsupportedPasswordFile("The cipher is unavailable on this platform or rejected the derived key.");
            }
            using (decryptor) { return decryptor.TransformFinalBlock(ciphertext, 0, ciphertext.Length); }
        }

        // RFC 7292 Appendix B. Only the SHA-1 variant used by legacy encrypted safes is needed here.
        // Decrypt the safe before walking its bags so untrusted nesting can be bounded.
        private static void DerivePkcs12Sha1(ReadOnlySpan<char> password, ReadOnlySpan<byte> salt,
            int rounds, byte purpose, Span<byte> output, PasswordWork work)
        {
            const int block = 64;
            int passwordSize = password == default(ReadOnlySpan<char>) ? 0 : checked((password.Length + 1) * 2);
            int saltBlocks = ((salt.Length + block - 1) / block) * block;
            int passwordBlocks = ((passwordSize + block - 1) / block) * block;
            var input = new byte[block + saltBlocks + passwordBlocks];
            Span<byte> digest = stackalloc byte[20];
            try
            {
                input.AsSpan(0, block).Fill(purpose);
                for (int i = 0; i < saltBlocks; i++) input[block + i] = salt[i % salt.Length];
                int passwordOffset = block + saltBlocks;
                for (int i = 0; i < passwordBlocks; i++)
                {
                    int index = (i % passwordSize) / 2;
                    if (index < password.Length)
                        input[passwordOffset + i] = (byte)(password[index] >> (i % 2 == 0 ? 8 : 0));
                }

                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA1);
                while (!output.IsEmpty)
                {
                    hash.AppendData(input);
                    hash.TryGetHashAndReset(digest, out _);
                    for (int i = 1; i < rounds; i++)
                    {
                        if (i % 4096 == 0) work.Check();
                        hash.AppendData(digest);
                        hash.TryGetHashAndReset(digest, out _);
                    }
                    int count = Math.Min(digest.Length, output.Length);
                    digest.Slice(0, count).CopyTo(output);
                    output = output.Slice(count);
                    if (output.IsEmpty) break;
                    for (int offset = block; offset < input.Length; offset += block)
                    {
                        int carry = 1;
                        for (int i = block - 1; i >= 0; i--)
                        {
                            int sum = input[offset + i] + digest[i % digest.Length] + carry;
                            input[offset + i] = (byte)sum;
                            carry = sum >> 8;
                        }
                    }
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(input);
                CryptographicOperations.ZeroMemory(digest);
            }
        }

        // The checker only needs definite-length ASN.1 and uses the same reader on PowerShell 7.0.
        private ref struct PasswordDer
        {
            private ReadOnlyMemory<byte> remaining;

            internal PasswordDer(ReadOnlyMemory<byte> source) => remaining = source;
            internal bool Empty => remaining.IsEmpty;
            internal int Tag => Empty ? -1 : remaining.Span[0];

            internal PasswordDer ReadSequence() => ReadContainer(0x30);
            internal PasswordDer ReadContainer(byte tag) => new PasswordDer(Read(tag));

            internal ReadOnlyMemory<byte> Read(byte tag)
            {
                if (remaining.Length < 2) throw new FormatException();
                var bytes = remaining.Span;
                if (bytes[0] != tag)
                {
                    if ((tag == 0x04 || tag == 0x80) && bytes[0] == (tag | 0x20))
                        throw new UnsupportedPasswordFile("Constructed ASN.1 strings are not supported.");
                    throw new FormatException();
                }
                int offset = 2;
                int length = bytes[1];
                if (length >= 128)
                {
                    int count = length & 127;
                    if (count == 0) throw new UnsupportedPasswordFile("Indefinite-length ASN.1 is not supported.");
                    if (count > 4 || count > bytes.Length - offset) throw new FormatException();
                    uint decoded = 0;
                    for (int i = 0; i < count; i++) decoded = (decoded << 8) | bytes[offset++];
                    if (decoded > int.MaxValue) throw new FormatException();
                    length = (int)decoded;
                }
                if (length > bytes.Length - offset) throw new FormatException();
                var value = remaining.Slice(offset, length);
                remaining = remaining.Slice(offset + length);
                return value;
            }

            internal int ReadInteger()
            {
                var bytes = Read(0x02).Span;
                if (bytes.IsEmpty || (bytes[0] & 128) != 0) throw new FormatException();
                if (bytes.Length > 4)
                    throw new UnsupportedPasswordFile("A numeric ASN.1 parameter exceeds the supported range.");
                int value = 0;
                foreach (byte octet in bytes) value = (value << 8) | octet;
                return value;
            }

            internal string ReadOid()
            {
                var bytes = Read(0x06).Span;
                if (bytes.IsEmpty || bytes.Length > 32) throw new FormatException();
                var oid = new StringBuilder();
                ulong component = 0;
                foreach (byte octet in bytes)
                {
                    if (component > (ulong.MaxValue >> 7)) throw new FormatException();
                    component = (component << 7) | (uint)(octet & 127);
                    if ((octet & 128) != 0) continue;
                    if (oid.Length == 0)
                    {
                        uint first = component < 40 ? 0U : component < 80 ? 1U : 2U;
                        oid.Append(first).Append('.').Append(component - 40 * first);
                    }
                    else oid.Append('.').Append(component);
                    component = 0;
                }
                if ((bytes[bytes.Length - 1] & 128) != 0) throw new FormatException();
                return oid.ToString();
            }

            internal void Finish()
            {
                if (!Empty) throw new FormatException();
            }
        }

        private sealed class UnsupportedPasswordFile : Exception
        {
            internal UnsupportedPasswordFile(string message) : base(message) { }
        }

        private sealed class PasswordWork
        {
            private readonly CancellationToken cancellation;
            private int remaining = MaxPasswordRounds;
            private int parts;

            internal PasswordWork(CancellationToken cancellation) => this.cancellation = cancellation;

            internal void Check() => cancellation.ThrowIfCancellationRequested();

            internal void Spend(int rounds)
            {
                Check();
                if (rounds < 1) throw new FormatException();
                if (rounds > remaining)
                    throw new UnsupportedPasswordFile("The file exceeds the 10 million key-derivation round limit.");
                remaining -= rounds;
            }

            internal void CountPart()
            {
                Check();
                if (++parts > 256)
                    throw new UnsupportedPasswordFile("The PFX exceeds 256 safes and bags.");
            }
        }
    }
}
