using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

namespace NetworkTools
{
    public static partial class CertificateTools
    {
        private static void CheckPfxKeyCount(byte[] input, char[] password)
        {
            // The Linux .NET Core 3.1 collection importer associates at most one private key.
            const string error = "This output requires a PFX with a single certificate and private key. " +
                "On Linux, PowerShell 7.0 cannot check key associations in a PFX with multiple key bags.";
            var pfx = Pkcs12Info.Decode(input, out _, skipCopy: true);
            var pending = new Stack<Pkcs12SafeContents>(pfx.AuthenticatedSafe);
            int keys = 0;
            while (pending.Count != 0)
            {
                var safe = pending.Pop();
                if (safe.ConfidentialityMode == Pkcs12ConfidentialityMode.Password)
                {
                    // PKCS#12 password derivation distinguishes an empty string from a null password.
                    try { safe.Decrypt(password.AsSpan()); }
                    catch (CryptographicException) when (password.Length == 0) { safe.Decrypt(default(ReadOnlySpan<char>)); }
                }
                foreach (var bag in safe.GetBags())
                {
                    if (bag is Pkcs12SafeContentsBag nested) pending.Push(nested.SafeContents);
                    else if ((bag is Pkcs12KeyBag || bag is Pkcs12ShroudedKeyBag) && ++keys > 1)
                        throw new InputError(error);
                }
            }
        }

        private static byte[] ExportPlainKeyLegacy(AsymmetricAlgorithm key, bool fromPfx)
        {
            // .NET Core 3.1 can export ephemeral PFX keys as encrypted PKCS#8 and reimport them for plaintext export.
            try { return key.ExportPkcs8PrivateKey(); }
            catch (CryptographicException) when (fromPfx && RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) { }

            Span<byte> random = stackalloc byte[32];
            Span<char> password = stackalloc char[44];
            byte[] encrypted = null;
            try
            {
                RandomNumberGenerator.Fill(random);
                Convert.TryToBase64Chars(random, password, out _);
                var encryption = new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, Iterations);
                encrypted = key.ExportEncryptedPkcs8PrivateKey(password, encryption);
                using var imported = ReadPrivateKey(encrypted, "ENCRYPTED PRIVATE KEY", password);
                return imported.ExportPkcs8PrivateKey();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(random);
                password.Clear();
                if (encrypted != null) CryptographicOperations.ZeroMemory(encrypted);
            }
        }

        private static void ImportPublicDerLegacy(X509Certificate2Collection certificates, byte[] der)
        {
            var type = X509Certificate2.GetCertContentType(der);
            if (type != X509ContentType.Cert && type != X509ContentType.Pkcs7)
                throw new InputError("Use a public X.509 certificate or a PKCS#7 certificate bundle.");
            int count = certificates.Count;
            certificates.Import(der);
            if (certificates.Count == count) throw new InputError("The file contains no certificates.");
        }

        private static bool IsEncryptedKeyDer(byte[] der)
        {
            // EncryptedPrivateKeyInfo starts with an algorithm SEQUENCE. PrivateKeyInfo starts with a version INTEGER.
            // The key importer validates the full encoding after this tag check.
            if (der.Length < 3) throw new InputError("The file contains invalid DER.");
            int lengthByte = der[1];
            int lengthBytes = lengthByte & 0x7f;
            int offset = 2;
            if (lengthByte > 0x80)
            {
                if (lengthBytes > 4 || lengthBytes > der.Length - offset)
                    throw new InputError("The file contains invalid DER.");
                offset += lengthBytes;
            }
            if (offset == der.Length || lengthByte == 0)
                throw new InputError("The file contains invalid DER.");
            return der[offset] == 0x30;
        }

        private readonly struct PemFields
        {
            internal readonly Range Location;
            internal readonly Range Label;
            internal readonly Range Base64Data;
            internal readonly int DecodedDataLength;

            internal PemFields(Range location, Range label, Range base64Data, int decodedDataLength)
            {
                Location = location;
                Label = label;
                Base64Data = base64Data;
                DecodedDataLength = decodedDataLength;
            }
        }

        private static class PemEncoding
        {
            private const string Begin = "-----BEGIN ";
            private const string End = "-----END ";
            private const string Fence = "-----";

            internal static bool TryFind(ReadOnlySpan<char> text, out PemFields block)
            {
                int next = 0;
                while (next < text.Length)
                {
                    int begin = text.Slice(next).IndexOf(Begin.AsSpan());
                    if (begin < 0) break;
                    begin += next;
                    int labelStart = begin + Begin.Length;
                    next = labelStart;
                    if (begin != 0 && !IsWhitespace(text[begin - 1])) continue;

                    int labelLength = text.Slice(labelStart).IndexOf(Fence.AsSpan());
                    if (labelLength < 0) break;
                    int labelEnd = labelStart + labelLength;
                    var label = text[labelStart..labelEnd];
                    if (!IsLabel(label)) continue;

                    int dataStart = labelEnd + Fence.Length;
                    int dataLength = text.Slice(dataStart).IndexOf('-');
                    if (dataLength < 0) break;
                    int end = dataStart + dataLength;
                    next = label.IsEmpty ? labelEnd : end;
                    var footer = text.Slice(end);
                    int footerLength = End.Length + labelLength + Fence.Length;
                    if (footer.Length < footerLength || !footer.StartsWith(End.AsSpan()) ||
                        !footer.Slice(End.Length, labelLength).SequenceEqual(label) ||
                        !footer.Slice(End.Length + labelLength).StartsWith(Fence.AsSpan())) continue;
                    int blockEnd = end + footerLength;
                    if (blockEnd < text.Length - 1 && !IsWhitespace(text[blockEnd])) continue;
                    if (!TryGetDecodedLength(text[dataStart..end], out int decodedLength)) continue;

                    block = new PemFields(begin..blockEnd, labelStart..labelEnd, dataStart..end, decodedLength);
                    return true;
                }
                block = default;
                return false;
            }

            private static bool IsLabel(ReadOnlySpan<char> label)
            {
                if (label.IsEmpty) return true;
                bool needsCharacter = true;
                foreach (char character in label)
                {
                    if (character >= '!' && character <= '~' && character != '-') needsCharacter = false;
                    else if (!needsCharacter && (character == ' ' || character == '-')) needsCharacter = true;
                    else return false;
                }
                return !needsCharacter;
            }

            private static bool TryGetDecodedLength(ReadOnlySpan<char> data, out int decodedLength)
            {
                int symbols = 0;
                int padding = 0;
                decodedLength = 0;
                foreach (char character in data)
                {
                    if (IsWhitespace(character)) continue;
                    if (character == '=') padding++;
                    else if (padding != 0 || !IsBase64Character(character)) return false;
                    symbols++;
                }
                if (padding > 2 || symbols % 4 != 0) return false;
                decodedLength = symbols / 4 * 3 - padding;
                return true;
            }

            private static bool IsBase64Character(char character) =>
                (character >= 'A' && character <= 'Z') || (character >= 'a' && character <= 'z') ||
                (character >= '0' && character <= '9') || character == '+' || character == '/';

            private static bool IsWhitespace(char character) =>
                character == ' ' || character == '\t' || character == '\r' || character == '\n';

            internal static char[] Write(string label, ReadOnlySpan<byte> data)
            {
                const int bytesPerLine = 48;
                int lines = (data.Length + bytesPerLine - 1) / bytesPerLine;
                int base64Length = (data.Length + 2) / 3 * 4;
                string header = Begin + label + Fence + "\n";
                string footer = End + label + Fence;
                var pem = new char[header.Length + base64Length + lines + footer.Length];
                header.AsSpan().CopyTo(pem);
                int offset = header.Length;
                while (!data.IsEmpty)
                {
                    int count = Math.Min(data.Length, bytesPerLine);
                    Convert.TryToBase64Chars(data.Slice(0, count), pem.AsSpan(offset), out int written);
                    offset += written;
                    pem[offset++] = '\n';
                    data = data.Slice(count);
                }
                footer.AsSpan().CopyTo(pem.AsSpan(offset));
                return pem;
            }
        }
    }
}
