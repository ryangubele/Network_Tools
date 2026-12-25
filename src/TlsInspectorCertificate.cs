using System;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace __NAMESPACE__
{
    public static class CertificateDetail
    {
        public static bool MatchesName(X509Certificate2 cert, string name)
        {
            var extension = cert.Extensions["2.5.29.17"];
            var ipBytes = StrictNetworkInput.Parse(name, "-ServerName", allowHostname: true, allowScope: false)?.GetAddressBytes();
            bool hasDnsName = false;
            try
            {
                var names = extension == null ? null : new DerValue(extension.RawData).Read(0x30);
                while (names != null && names.Remaining != 0)
                {
                    var entry = names.ReadValue(out int tag);
                    if (ipBytes != null && tag == 0x87 && entry.Rest().AsSpan().SequenceEqual(ipBytes)) return true;
                    if (ipBytes == null && tag == 0x82)
                    {
                        hasDnsName = true;
                        if (MatchesDnsName(name, Encoding.ASCII.GetString(entry.Rest()))) return true;
                    }
                }
            }
            catch (InvalidDataException) { return false; }
            return ipBytes == null && !hasDnsName && MatchesDnsName(name, cert.GetNameInfo(X509NameType.DnsName, false));
        }

        private static bool MatchesDnsName(string name, string dns)
        {
            dns = dns?.TrimEnd('.') ?? string.Empty;
            if (dns.Equals(name, StringComparison.OrdinalIgnoreCase)) return true;
            int dot = name.IndexOf('.');
            return dot > 0 && dns.StartsWith("*.", StringComparison.Ordinal) &&
                dns.Substring(1).Equals(name.Substring(dot), StringComparison.OrdinalIgnoreCase);
        }

        public static int KeySize(X509Certificate2 cert)
        {
            try
            {
                switch (cert.PublicKey.Oid.Value)
                {
                    case "1.2.840.113549.1.1.1":
                        using (var key = cert.GetRSAPublicKey()) return key?.KeySize ?? 0;
                    case "1.2.840.113549.1.1.10":
                        using (var key = RSA.Create())
                        {
                            key.ImportRSAPublicKey(cert.PublicKey.EncodedKeyValue.RawData, out _);
                            return key.KeySize;
                        }
                    case "1.2.840.10045.2.1":
                        using (var key = cert.GetECDsaPublicKey()) return key?.KeySize ?? 0;
                    case "1.2.840.10040.4.1":
                        using (var key = cert.GetDSAPublicKey()) return key?.KeySize ?? 0;
                    case "1.3.101.112": return 256;
                    case "1.3.101.113": return 456;
                    default: return 0;
                }
            }
            catch (CryptographicException) { return 0; }
            catch (NotSupportedException) { return 0; }
        }

        public static Oid SignatureAlgorithm(X509Certificate2 cert)
        {
            try { return cert.SignatureAlgorithm; }
            catch (CryptographicException) { } // .NET Core 3.1 rejects an OID it has no name for, such as ML-DSA.
            var certificate = new DerValue(cert.RawData).Read(0x30);
            certificate.Read(0x30); // TBSCertificate
            var arcs = new StringBuilder();
            var value = System.Numerics.BigInteger.Zero;
            foreach (byte part in certificate.Read(0x30).Read(0x06).Rest())
            {
                value = value * 128 + (part & 0x7f);
                if (part >= 0x80) continue;
                if (arcs.Length == 0)
                {
                    int root = value < 40 ? 0 : value < 80 ? 1 : 2;
                    arcs.Append(root);
                    value -= 40 * root;
                }
                arcs.Append('.').Append(value);
                value = System.Numerics.BigInteger.Zero;
            }
            return new Oid(arcs.ToString());
        }

        public static string Describe(X509Certificate2 cert, int bits)
        {
            var text = new StringBuilder();
            text.AppendLine("Certificate:");
            text.AppendLine($"  Version: {cert.Version}");
            text.AppendLine($"  Serial number: {cert.SerialNumber}");
            text.AppendLine($"  Signature algorithm: {DescribeOid(SignatureAlgorithm(cert))}");
            text.AppendLine($"  Issuer: {cert.Issuer}");
            text.AppendLine($"  Valid from: {cert.NotBefore.ToUniversalTime():O}");
            text.AppendLine($"  Valid until: {cert.NotAfter.ToUniversalTime():O}");
            text.AppendLine($"  Subject: {cert.Subject}");
            text.Append($"  Public key algorithm: {DescribeOid(cert.PublicKey.Oid)}");
            if (bits > 0) text.Append($" ({bits} bits)");
            text.AppendLine();
            AppendHex(text, "Public key", cert.PublicKey.EncodedKeyValue.RawData);
            // Post-quantum keys such as ML-DSA omit the parameters field.
            AppendHex(text, "Public key parameters", cert.PublicKey.EncodedParameters?.RawData ?? Array.Empty<byte>());
            foreach (X509Extension extension in cert.Extensions)
            {
                text.AppendLine($"  {DescribeOid(extension.Oid)}{(extension.Critical ? " (critical)" : "")}");
                try
                {
                    string value = extension.Format(true);
                    if (!string.IsNullOrWhiteSpace(value))
                        text.AppendLine("    " + value.Trim().Replace("\r\n", "\n").Replace("\n", "\n    "));
                }
                catch (CryptographicException) { }
                AppendHex(text, "Extension DER", extension.RawData);
            }
            try
            {
                var certificate = new DerValue(cert.RawData).Read(0x30);
                certificate.Read(0x30); // TBSCertificate
                var algorithm = certificate.Read(0x30);
                algorithm.Read(0x06);
                AppendHex(text, "Signature algorithm parameters", algorithm.Rest());
                var signature = certificate.Read(0x03);
                signature.ReadByte(); // Unused bits in the final signature octet.
                AppendHex(text, "Signature value", signature.Rest());
            }
            catch (InvalidDataException) { text.AppendLine("  The signature encoding could not be displayed."); }
            text.Append($"  SHA-256 fingerprint: {cert.GetCertHashString(HashAlgorithmName.SHA256)}");
            return text.ToString();
        }

        private static string DescribeOid(Oid oid) => oid.FriendlyName == null ? oid.Value : $"{oid.FriendlyName} ({oid.Value})";

        internal static byte[] ToP1363(byte[] signature, int fieldSize)
        {
            var envelope = new DerValue(signature);
            var sequence = envelope.Read(0x30);
            if (envelope.Remaining != 0) throw new InvalidDataException("Unexpected data after ECDSA signature.");
            var result = new byte[2 * fieldSize];
            for (int i = 0; i < 2; i++)
            {
                var integer = sequence.Read(0x02).Rest();
                if (integer.Length == 0 || integer[0] >= 128) throw new InvalidDataException("Invalid ECDSA signature integer.");
                int pad = integer.Length > 1 && integer[0] == 0 ? 1 : 0;
                int length = integer.Length - pad;
                if (length > fieldSize || (pad == 1 && integer[1] < 128)) throw new InvalidDataException("Invalid ECDSA signature integer.");
                integer.AsSpan(pad).CopyTo(result.AsSpan((i + 1) * fieldSize - length));
            }
            if (sequence.Remaining != 0) throw new InvalidDataException("Unexpected data in ECDSA signature.");
            return result;
        }

        private static void AppendHex(StringBuilder text, string label, byte[] bytes)
        {
            if (bytes.Length == 0) return;
            text.AppendLine($"  {label}:");
            for (int i = 0; i < bytes.Length; i += 24)
                text.AppendLine("    " + BitConverter.ToString(bytes, i, Math.Min(24, bytes.Length - i)).Replace('-', ':'));
        }

        internal sealed class DerValue
        {
            private readonly byte[] data;
            private readonly int end;
            private int offset;
            internal int Remaining => end - offset;
            internal int Tag => Remaining == 0 ? -1 : data[offset];
            internal DerValue(byte[] data) : this(data, 0, data.Length) { }
            private DerValue(byte[] data, int offset, int length) { this.data = data; this.offset = offset; end = offset + length; }

            internal int ReadByte()
            {
                if (offset >= end) throw new InvalidDataException("Truncated DER.");
                return data[offset++];
            }

            internal DerValue Read(int tag)
            {
                var value = ReadValue(out int actual);
                if (actual != tag) throw new InvalidDataException("Unexpected DER tag.");
                return value;
            }

            internal DerValue ReadValue(out int tag)
            {
                tag = ReadByte();
                int length = ReadByte();
                if (length >= 128)
                {
                    int count = length & 127;
                    if (count == 0 || count > 4) throw new InvalidDataException("Invalid DER length.");
                    length = 0;
                    while (count-- > 0) length = (length << 8) | ReadByte();
                }
                if (length < 0 || length > end - offset) throw new InvalidDataException("Invalid DER length.");
                var child = new DerValue(data, offset, length);
                offset += length;
                return child;
            }

            internal byte[] ReadEncoded(int tag)
            {
                int start = offset;
                Read(tag);
                return data.AsSpan(start, offset - start).ToArray();
            }

            internal void RequireEnd()
            {
                if (Remaining != 0) throw new InvalidDataException("Unexpected data in DER value.");
            }

            internal byte[] Rest() => data.AsSpan(offset, end - offset).ToArray();
        }
    }
}
