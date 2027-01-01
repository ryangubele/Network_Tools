using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;

namespace __NAMESPACE__
{
    public sealed class RevocationResult
    {
        public string Fingerprint { get; internal set; }
        public string Name { get; internal set; }
        public string Status { get; internal set; }
        public string Method { get; internal set; }
        public string Detail { get; internal set; }
        public DateTimeOffset? ThisUpdate { get; internal set; }
        public DateTimeOffset? NextUpdate { get; internal set; }
        public DateTimeOffset? RevokedAt { get; internal set; }
        public string Reason { get; internal set; }
    }

    internal static class RevocationWire
    {
        private const string OcspSigning = "1.3.6.1.5.5.7.3.9";
        private const string OcspNoCheck = "1.3.6.1.5.5.7.48.1.5";
        private static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(5);

        internal static byte[] OcspRequest(X509Certificate2 certificate, X509Certificate2 issuer)
        {
            // SHA-1 is the CertID identifier hash, not the signature algorithm.
            using (var sha1 = SHA1.Create())
            {
                var algorithm = new byte[] { 0x30, 9, 6, 5, 0x2b, 0x0e, 3, 2, 0x1a, 5, 0 };
                var name = Der(4, sha1.ComputeHash(certificate.IssuerName.RawData));
                var key = Der(4, sha1.ComputeHash(issuer.PublicKey.EncodedKeyValue.RawData));
                var serial = new List<byte>(Serial(certificate));
                if ((serial[0] & 0x80) != 0) serial.Insert(0, 0);
                var identifier = Der(0x30, algorithm, name, key, Der(2, serial.ToArray()));
                return Der(0x30, Der(0x30, Der(0x30, Der(0x30, identifier))));
            }
        }

        internal static RevocationResult ReadOcsp(byte[] bytes, X509Certificate2 certificate,
            X509Certificate2 issuer, DateTimeOffset now, CancellationToken stop)
        {
            stop.ThrowIfCancellationRequested();
            var response = Sequence(bytes);
            int status = SmallNumber(response.Read(0x0a));
            if (status != 0) throw new InvalidDataException($"The OCSP responder returned status {status}.");
            var payload = response.Read(0xa0);
            var wrapper = payload.Read(0x30);
            payload.RequireEnd();
            response.RequireEnd();
            if (Oid(wrapper) != "1.3.6.1.5.5.7.48.1.1") throw new InvalidDataException("Unsupported OCSP response type.");
            var basic = Sequence(wrapper.Read(4).Rest());
            wrapper.RequireEnd();
            var signed = basic.ReadEncoded(0x30);
            var algorithm = basic.Read(0x30);
            var signature = Signature(basic);
            var data = Sequence(signed);
            if (data.Tag == 0xa0)
            {
                var version = data.Read(0xa0);
                if (SmallNumber(version.Read(2)) != 0) throw new InvalidDataException("Unsupported OCSP version.");
                version.RequireEnd();
            }
            var identifier = data.ReadValue(out int identifierTag);
            byte[] responder;
            if (identifierTag == 0xa1) responder = identifier.ReadEncoded(0x30);
            else if (identifierTag == 0xa2) responder = identifier.Read(4).Rest();
            else throw new InvalidDataException("Unsupported OCSP responder identifier.");
            identifier.RequireEnd();
            var produced = Time(data);
            if (produced > now + ClockSkew) throw new InvalidDataException("The OCSP response was produced in the future.");
            VerifyOcspSigner(basic, issuer, identifierTag, responder, signed, algorithm, signature, produced, now);
            basic.RequireEnd();

            RevocationResult result = null;
            var responses = data.Read(0x30);
            while (responses.Remaining != 0)
            {
                stop.ThrowIfCancellationRequested();
                var item = responses.Read(0x30);
                var certId = item.Read(0x30);
                if (!SameCertificate(certId, certificate, issuer)) continue;
                if (result != null) throw new InvalidDataException("The OCSP response contains conflicting certificate entries.");
                var certificateStatus = item.ReadValue(out int tag);
                result = new RevocationResult();
                switch (tag)
                {
                    case 0x80: result.Status = "Good"; break;
                    case 0x82:
                        result.Status = "Unknown";
                        result.Detail = "The OCSP responder did not know this certificate.";
                        break;
                    case 0xa1:
                        result.Status = "Revoked";
                        result.RevokedAt = Time(certificateStatus);
                        if (result.RevokedAt > now + ClockSkew) throw new InvalidDataException("The OCSP revocation date is in the future.");
                        if (certificateStatus.Tag == 0xa0)
                        {
                            var reason = certificateStatus.Read(0xa0);
                            result.Reason = Reason(SmallNumber(reason.Read(0x0a)));
                            reason.RequireEnd();
                        }
                        break;
                    default: throw new InvalidDataException("Unknown OCSP certificate status.");
                }
                certificateStatus.RequireEnd();
                result.ThisUpdate = Time(item);
                if (item.Tag == 0xa0)
                {
                    var next = item.Read(0xa0);
                    result.NextUpdate = Time(next);
                    next.RequireEnd();
                }
                RequireFresh(result.ThisUpdate.Value, result.NextUpdate, now, TimeSpan.FromDays(1));
                if (item.Tag == 0xa1) RejectCriticalExtensions(item.Read(0xa1));
                item.RequireEnd();
            }
            if (data.Tag == 0xa1) RejectCriticalExtensions(data.Read(0xa1));
            data.RequireEnd();
            stop.ThrowIfCancellationRequested();
            return result ?? throw new InvalidDataException("The OCSP response was for a different certificate or issuer.");
        }

        internal static RevocationResult ReadCrl(byte[] bytes, X509Certificate2 certificate,
            X509Certificate2 issuer, Uri distributionPoint, DateTimeOffset now, CancellationToken stop)
        {
            stop.ThrowIfCancellationRequested();
            var outer = Sequence(bytes);
            var signed = outer.ReadEncoded(0x30);
            var algorithm = outer.ReadEncoded(0x30);
            var signature = Signature(outer);
            outer.RequireEnd();
            var info = Sequence(signed);
            if (info.Tag == 2 && SmallNumber(info.Read(2)) != 1) throw new InvalidDataException("Unsupported CRL version.");
            if (!info.ReadEncoded(0x30).AsSpan().SequenceEqual(algorithm) ||
                !info.ReadEncoded(0x30).AsSpan().SequenceEqual(issuer.SubjectName.RawData))
                throw new InvalidDataException("The CRL signature algorithm or issuer does not match.");
            if (!HasKeyUsage(issuer, X509KeyUsageFlags.CrlSign) || !Verify(issuer, signed, Sequence(algorithm), signature))
                throw new InvalidDataException("The CRL signature could not be verified with the issuer's key.");

            var result = new RevocationResult { Status = "Good", ThisUpdate = Time(info) };
            if (info.Tag == 0x17 || info.Tag == 0x18) result.NextUpdate = Time(info);
            if (!result.NextUpdate.HasValue) throw new InvalidDataException("The CRL has no next update.");
            RequireFresh(result.ThisUpdate.Value, result.NextUpdate, now, TimeSpan.Zero);

            if (info.Tag == 0x30)
            {
                var serial = Serial(certificate);
                var entries = info.Read(0x30);
                while (entries.Remaining != 0)
                {
                    stop.ThrowIfCancellationRequested();
                    var entry = entries.Read(0x30);
                    bool match = ReadSerial(entry).SequenceEqual(serial);
                    var revokedAt = Time(entry);
                    string reason = null;
                    if (entry.Tag == 0x30)
                    {
                        foreach (var extension in Extensions(entry))
                        {
                            if (extension.Oid == "2.5.29.21")
                            {
                                var value = new CertificateDetail.DerValue(extension.Value);
                                int code = SmallNumber(value.Read(0x0a));
                                value.RequireEnd();
                                if (code == 8) throw new InvalidDataException("Delta CRLs are unavailable.");
                                reason = Reason(code);
                            }
                            else if (extension.Critical || extension.Oid == "2.5.29.29")
                                throw new InvalidDataException("The CRL uses an unsupported certificate entry extension.");
                        }
                    }
                    entry.RequireEnd();
                    if (match)
                    {
                        if (revokedAt > now + ClockSkew) throw new InvalidDataException("The CRL revocation date is in the future.");
                        result.Status = "Revoked";
                        result.RevokedAt = revokedAt;
                        result.Reason = reason;
                    }
                }
            }
            if (info.Tag == 0xa0)
            {
                var wrapper = info.Read(0xa0);
                foreach (var extension in Extensions(wrapper))
                {
                    switch (extension.Oid)
                    {
                        case "2.5.29.27": throw new InvalidDataException("Delta CRLs are unavailable.");
                        case "2.5.29.28": VerifyCrlScope(extension.Value, certificate, distributionPoint); break;
                        case "2.5.29.20":
                        case "2.5.29.35": break; // CRL number and authority key identifier.
                        default:
                            if (extension.Critical) throw new InvalidDataException("The CRL uses an unsupported critical extension.");
                            break;
                    }
                }
                wrapper.RequireEnd();
            }
            info.RequireEnd();
            stop.ThrowIfCancellationRequested();
            return result;
        }

        internal static IEnumerable<Uri> OcspUrls(X509Certificate2 certificate)
        {
            var extension = certificate.Extensions["1.3.6.1.5.5.7.1.1"];
            if (extension == null) yield break;
            var descriptions = Sequence(extension.RawData);
            while (descriptions.Remaining != 0)
            {
                var description = descriptions.Read(0x30);
                var method = Oid(description);
                var address = description.ReadValue(out int tag);
                description.RequireEnd();
                if (method == "1.3.6.1.5.5.7.48.1" && tag == 0x86 && ReadUri(address) is Uri uri) yield return uri;
            }
        }

        internal static IEnumerable<Uri> CrlUrls(X509Certificate2 certificate)
        {
            var extension = certificate.Extensions["2.5.29.31"];
            if (extension == null) yield break;
            var points = Sequence(extension.RawData);
            while (points.Remaining != 0)
            {
                var point = points.Read(0x30);
                if (point.Tag != 0xa0) continue;
                var name = point.Read(0xa0);
                // A reasons mask or a separate CRL issuer needs additional processing before "Good" is conclusive.
                if (point.Remaining != 0 || name.Tag != 0xa0) continue;
                var names = name.Read(0xa0);
                name.RequireEnd();
                foreach (var uri in Uris(names)) yield return uri;
            }
        }

        private static void VerifyCrlScope(byte[] bytes, X509Certificate2 certificate, Uri distributionPoint)
        {
            var scope = Sequence(bytes);
            var constraints = certificate.Extensions["2.5.29.19"];
            var isCa = constraints != null && new X509BasicConstraintsExtension(constraints, constraints.Critical).CertificateAuthority;
            while (scope.Remaining != 0)
            {
                var field = scope.ReadValue(out int tag);
                if (tag == 0xa0)
                {
                    if (field.Tag != 0xa0) throw new InvalidDataException("The CRL uses an unsupported distribution point name.");
                    bool found = false;
                    foreach (var uri in Uris(field.Read(0xa0)))
                        if (uri.Equals(distributionPoint)) found = true;
                    field.RequireEnd();
                    if (!found) throw new InvalidDataException("The CRL is for a different distribution point.");
                }
                else if (tag == 0x81 || tag == 0x82)
                {
                    int value = field.ReadByte();
                    field.RequireEnd();
                    if (value != 0xff || (tag == 0x81 && isCa) || (tag == 0x82 && !isCa))
                        throw new InvalidDataException("The CRL is for a different certificate type.");
                }
                else throw new InvalidDataException("Partial or indirect CRLs are unavailable.");
            }
        }

        private static void VerifyOcspSigner(CertificateDetail.DerValue basic, X509Certificate2 issuer, int tag,
            byte[] responder, byte[] signed, CertificateDetail.DerValue algorithm, byte[] signature,
            DateTimeOffset produced, DateTimeOffset now)
        {
            // Keep the encoded algorithm so that each candidate is verified with the same parameters.
            var parameters = algorithm.Rest();
            bool verified = MatchesResponder(issuer, tag, responder) &&
                Verify(issuer, signed, new CertificateDetail.DerValue(parameters), signature);
            if (basic.Tag == 0xa0)
            {
                var wrapper = basic.Read(0xa0);
                var certificates = wrapper.Read(0x30);
                wrapper.RequireEnd();
                int count = 0;
                while (certificates.Remaining != 0)
                {
                    var encoded = certificates.ReadEncoded(0x30);
                    if (++count > 16) throw new InvalidDataException("The OCSP response contains too many responder certificates.");
                    if (verified) continue;
#pragma warning disable SYSLIB0057 // PowerShell 7.0 uses .NET Core 3.1.
                    using (var candidate = new X509Certificate2(encoded))
#pragma warning restore SYSLIB0057
                    {
                        if (!MatchesResponder(candidate, tag, responder) || !AuthorizedResponder(candidate, issuer, produced, now))
                            continue;
                        verified = Verify(candidate, signed, new CertificateDetail.DerValue(parameters), signature);
                    }
                }
            }
            if (!verified) throw new InvalidDataException("The OCSP response was not signed by the issuer or a verified authorized responder.");
        }

        private static bool AuthorizedResponder(X509Certificate2 cert, X509Certificate2 issuer, DateTimeOffset produced, DateTimeOffset now)
        {
            if (!cert.IssuerName.RawData.AsSpan().SequenceEqual(issuer.SubjectName.RawData) ||
                cert.NotBefore.ToUniversalTime() > produced.UtcDateTime || cert.NotAfter.ToUniversalTime() < produced.UtcDateTime ||
                cert.NotAfter.ToUniversalTime() < now.UtcDateTime ||
                !HasKeyUsage(cert, X509KeyUsageFlags.DigitalSignature)) return false;
            var eku = cert.Extensions["2.5.29.37"];
            var noCheck = cert.Extensions[OcspNoCheck];
            foreach (X509Extension extension in cert.Extensions)
            {
                if (!extension.Critical) continue;
                switch (extension.Oid.Value)
                {
                    case "2.5.29.19":
                        if (new X509BasicConstraintsExtension(extension, true).CertificateAuthority) return false;
                        break;
                    case "2.5.29.15": // Key Usage
                    case "2.5.29.37": // Extended Key Usage
                    case OcspNoCheck:
                        break;
                    default: return false;
                }
            }
            // Without ocsp-nocheck, another source is needed to validate the responder's own status.
            if (eku == null || noCheck == null || !noCheck.RawData.AsSpan().SequenceEqual(new byte[] { 5, 0 })) return false;
            bool allowed = false;
            foreach (Oid usage in new X509EnhancedKeyUsageExtension(eku, eku.Critical).EnhancedKeyUsages)
                if (usage.Value == OcspSigning) allowed = true;
            if (!allowed) return false;
            var envelope = Sequence(cert.RawData);
            var tbs = envelope.ReadEncoded(0x30);
            var algorithm = envelope.Read(0x30);
            var signature = Signature(envelope);
            envelope.RequireEnd();
            return Verify(issuer, tbs, algorithm, signature);
        }

        private static bool MatchesResponder(X509Certificate2 certificate, int tag, byte[] id)
        {
            if (tag == 0xa1) return certificate.SubjectName.RawData.AsSpan().SequenceEqual(id);
            using (var sha1 = SHA1.Create())
                return sha1.ComputeHash(certificate.PublicKey.EncodedKeyValue.RawData).AsSpan().SequenceEqual(id);
        }

        private static bool HasKeyUsage(X509Certificate2 certificate, X509KeyUsageFlags usage)
        {
            var extension = certificate.Extensions["2.5.29.15"];
            return extension == null || (new X509KeyUsageExtension(extension, extension.Critical).KeyUsages & usage) != 0;
        }

        private static bool SameCertificate(CertificateDetail.DerValue id, X509Certificate2 certificate, X509Certificate2 issuer)
        {
            var algorithm = id.Read(0x30);
            using (var hash = IdentifierHash(Oid(algorithm)))
            {
                if (algorithm.Tag == 5) algorithm.Read(5).RequireEnd();
                algorithm.RequireEnd();
                var name = id.Read(4).Rest();
                var key = id.Read(4).Rest();
                bool serial = ReadSerial(id).SequenceEqual(Serial(certificate));
                id.RequireEnd();
                return hash != null && serial &&
                    hash.ComputeHash(certificate.IssuerName.RawData).AsSpan().SequenceEqual(name) &&
                    hash.ComputeHash(issuer.PublicKey.EncodedKeyValue.RawData).AsSpan().SequenceEqual(key);
            }
        }

        private static HashAlgorithm IdentifierHash(string oid)
        {
            switch (oid)
            {
                case "1.3.14.3.2.26": return SHA1.Create();
                case "2.16.840.1.101.3.4.2.1": return SHA256.Create();
                case "2.16.840.1.101.3.4.2.2": return SHA384.Create();
                case "2.16.840.1.101.3.4.2.3": return SHA512.Create();
                default: return null;
            }
        }

        private static bool Verify(X509Certificate2 signer, byte[] signed, CertificateDetail.DerValue algorithm, byte[] signature)
        {
            string oid = Oid(algorithm);
            bool rsa;
            HashAlgorithmName hash;
            switch (oid)
            {
                case "1.2.840.113549.1.1.11": rsa = true; hash = HashAlgorithmName.SHA256; break;
                case "1.2.840.113549.1.1.12": rsa = true; hash = HashAlgorithmName.SHA384; break;
                case "1.2.840.113549.1.1.13": rsa = true; hash = HashAlgorithmName.SHA512; break;
                case "1.2.840.10045.4.3.2": rsa = false; hash = HashAlgorithmName.SHA256; break;
                case "1.2.840.10045.4.3.3": rsa = false; hash = HashAlgorithmName.SHA384; break;
                case "1.2.840.10045.4.3.4": rsa = false; hash = HashAlgorithmName.SHA512; break;
                default: throw new InvalidDataException($"Unsupported revocation signature algorithm {oid}.");
            }
            if (rsa)
            {
                if (algorithm.Tag == 5) algorithm.Read(5).RequireEnd();
                algorithm.RequireEnd();
                using (var key = signer.GetRSAPublicKey())
                    return key != null && key.VerifyData(signed, signature, hash, RSASignaturePadding.Pkcs1);
            }
            algorithm.RequireEnd();
            using (var key = signer.GetECDsaPublicKey())
                return key != null && key.VerifyData(signed, CertificateDetail.ToP1363(signature, (key.KeySize + 7) / 8), hash);
        }

        private static void RequireFresh(DateTimeOffset updated, DateTimeOffset? next, DateTimeOffset now, TimeSpan maxAge)
        {
            if (updated > now + ClockSkew || (next.HasValue && (next.Value < updated || next.Value < now - ClockSkew)) ||
                (!next.HasValue && updated < now - maxAge))
                throw new InvalidDataException("The revocation response is stale or has inconsistent update times.");
        }

        private static DateTimeOffset Time(CertificateDetail.DerValue parent)
        {
            var value = parent.ReadValue(out int tag);
            if (value.Remaining > 24) throw new InvalidDataException("Invalid revocation timestamp.");
            var text = Encoding.ASCII.GetString(value.Rest());
            if (tag == 0x17 && text.Length == 13) text = (string.CompareOrdinal(text.Substring(0, 2), "50") < 0 ? "20" : "19") + text;
            else if (tag != 0x18) throw new InvalidDataException("Invalid revocation timestamp.");
            if (!DateTimeOffset.TryParseExact(text, new[] { "yyyyMMddHHmmss'Z'", "yyyyMMddHHmmss.FFFFFFF'Z'" },
                CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var date))
                throw new InvalidDataException("Invalid revocation timestamp.");
            return date;
        }

        private static string Reason(int code)
        {
            switch (code)
            {
                case 0: return "Unspecified";
                case 1: return "Key compromise";
                case 2: return "CA compromise";
                case 3: return "Affiliation changed";
                case 4: return "Superseded";
                case 5: return "Cessation of operation";
                case 6: return "Certificate hold";
                case 8: return "Removed from CRL";
                case 9: return "Privilege withdrawn";
                case 10: return "Attribute authority compromise";
                default: return $"Reason {code}";
            }
        }

        private static void RejectCriticalExtensions(CertificateDetail.DerValue wrapper)
        {
            foreach (var extension in Extensions(wrapper))
                if (extension.Critical) throw new InvalidDataException("The OCSP response uses an unsupported critical extension.");
            wrapper.RequireEnd();
        }

        private static IEnumerable<(string Oid, bool Critical, byte[] Value)> Extensions(CertificateDetail.DerValue parent)
        {
            var list = parent.Read(0x30);
            var seen = new HashSet<string>(StringComparer.Ordinal);
            while (list.Remaining != 0)
            {
                var item = list.Read(0x30);
                string oid = Oid(item);
                if (!seen.Add(oid)) throw new InvalidDataException("Duplicate revocation extension.");
                bool critical = false;
                if (item.Tag == 1)
                {
                    var value = item.Read(1);
                    if (value.ReadByte() != 0xff) throw new InvalidDataException("Invalid revocation extension flag.");
                    value.RequireEnd();
                    critical = true;
                }
                var contents = item.Read(4).Rest();
                item.RequireEnd();
                yield return (oid, critical, contents);
            }
        }

        private static IEnumerable<Uri> Uris(CertificateDetail.DerValue names)
        {
            while (names.Remaining != 0)
            {
                var value = names.ReadValue(out int tag);
                if (tag == 0x86 && ReadUri(value) is Uri uri) yield return uri;
            }
        }

        private static Uri ReadUri(CertificateDetail.DerValue value)
        {
            if (value.Remaining > 2048) return null;
            var text = value.Rest();
            foreach (byte ch in text)
                if (ch < 0x21 || ch > 0x7e || ch == '\\') return null;
            return Uri.TryCreate(Encoding.ASCII.GetString(text), UriKind.Absolute, out var uri) ? uri : null;
        }

        private static CertificateDetail.DerValue Sequence(byte[] bytes)
        {
            var outer = new CertificateDetail.DerValue(bytes);
            var sequence = outer.Read(0x30);
            outer.RequireEnd();
            return sequence;
        }

        private static string Oid(CertificateDetail.DerValue reader)
        {
            var valueBytes = reader.Read(6);
            if (valueBytes.Remaining > 64) throw new InvalidDataException("Invalid object identifier.");
            var bytes = valueBytes.Rest();
            var text = new StringBuilder();
            long value = 0;
            bool continuation = false;
            foreach (byte next in bytes)
            {
                if (value > (long.MaxValue >> 7) || (!continuation && next == 0x80)) throw new InvalidDataException("Invalid object identifier.");
                value = (value << 7) | (uint)(next & 0x7f);
                continuation = (next & 0x80) != 0;
                if (continuation) continue;
                if (text.Length == 0)
                {
                    int root = value < 40 ? 0 : value < 80 ? 1 : 2;
                    text.Append(root).Append('.');
                    value -= 40 * root;
                }
                else text.Append('.');
                text.Append(value);
                value = 0;
            }
            if (continuation || text.Length == 0) throw new InvalidDataException("Invalid object identifier.");
            return text.ToString();
        }

        private static byte[] Signature(CertificateDetail.DerValue parent)
        {
            var signature = parent.Read(3);
            if (signature.ReadByte() != 0 || signature.Remaining == 0) throw new InvalidDataException("Invalid revocation signature.");
            return signature.Rest();
        }

        private static int SmallNumber(CertificateDetail.DerValue reader)
        {
            int number = reader.ReadByte();
            if (number >= 128) throw new InvalidDataException("Invalid revocation enumeration.");
            reader.RequireEnd();
            return number;
        }

        private static ReadOnlySpan<byte> ReadSerial(CertificateDetail.DerValue parent)
        {
            var value = parent.Read(2);
            if (value.Remaining == 0 || value.Remaining > 64) throw new InvalidDataException("Invalid certificate serial number.");
            byte[] bytes = value.Rest();
            if ((bytes[0] & 0x80) != 0) throw new InvalidDataException("Invalid certificate serial number.");
            return StripZeros(bytes);
        }

        private static byte[] Serial(X509Certificate2 certificate)
        {
            var bytes = certificate.GetSerialNumber();
            Array.Reverse(bytes);
            return StripZeros(bytes).ToArray();
        }

        private static ReadOnlySpan<byte> StripZeros(byte[] bytes)
        {
            int offset = 0;
            while (offset < bytes.Length - 1 && bytes[offset] == 0) offset++;
            return bytes.AsSpan(offset);
        }

        private static byte[] Der(byte tag, params byte[][] fields)
        {
            int length = 0;
            foreach (var field in fields) length += field.Length;
            // Only used for one small CertID without request extensions.
            if (length > 255) throw new InvalidDataException("The OCSP request is too large.");
            var bytes = new byte[(length < 128 ? 2 : 3) + length];
            int offset = 0;
            bytes[offset++] = tag;
            if (length >= 128) bytes[offset++] = 0x81;
            bytes[offset++] = (byte)length;
            foreach (var field in fields)
            {
                field.CopyTo(bytes, offset);
                offset += field.Length;
            }
            return bytes;
        }
    }
}
