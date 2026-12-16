using System;
using System.Collections.Generic;
using System.Formats.Asn1;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace NetworkTools
{
    public static partial class CertificateTools
    {
        private const string ExtensionRequestOid = "1.2.840.113549.1.9.14";
        private const string RsaOid = "1.2.840.113549.1.1.1";
        private const string PssOid = "1.2.840.113549.1.1.10";
        private const string EcOid = "1.2.840.10045.2.1";
        private const string DsaOid = "1.2.840.10040.4.1";
        private static readonly Asn1Tag AttributesTag = new Asn1Tag(TagClass.ContextSpecific, 0, true);
        private static readonly HashSet<string> IssuedExtensionOids = new HashSet<string>
        {
            "2.5.29.14", "2.5.29.18", "2.5.29.20", "2.5.29.21", "2.5.29.24", "2.5.29.27", "2.5.29.28",
            "2.5.29.31", "2.5.29.32", "2.5.29.33", "2.5.29.35", "2.5.29.36", "2.5.29.46", "2.5.29.54",
            "1.3.6.1.5.5.7.1.1", "1.3.6.1.5.5.7.1.11", "1.3.6.1.4.1.11129.2.4.2",
            "1.3.6.1.4.1.11129.2.4.3", "1.3.6.1.4.1.11129.2.4.5"
        };
        private static readonly HashSet<string> CarryFromCertificateOids = new HashSet<string>
        {
            "2.5.29.9", "2.5.29.30", "1.3.6.1.5.5.7.1.24"
        };

        private sealed class CsrDetails
        {
            public X500DistinguishedName Subject { get; set; }
            public string KeyOid { get; set; }
            public int? KeySize { get; set; }
            public string Curve { get; set; }
            public string SignatureOid { get; set; }
            public string SignatureAlgorithm { get; set; }
            public bool WeakDigest { get; set; }
            public bool? SignatureValid { get; set; }
            public List<X509Extension> Extensions { get; } = new List<X509Extension>();
        }

        public static string InspectCsr(byte[] data, bool pem)
        {
            var der = pem ? DecodeCsrPem(data) : data;
            var request = ReadCsr(der, pem);
            if (request == null) return null;
            return JsonSerializer.Serialize(new
            {
                Subject = request.Subject.Name,
                KeyAlgorithm = KeyName(request.KeyOid), request.KeySize, request.Curve, request.KeyOid,
                request.SignatureAlgorithm, request.SignatureOid, request.SignatureValid,
                Extensions = request.Extensions.Select(DescribeRequestExtension),
                Pem = new string(PemEncoding.Write("CERTIFICATE REQUEST", der))
            });
        }

        private static byte[] DecodeCsrPem(byte[] data)
        {
            string pem = Utf8.GetString(data).TrimStart('\uFEFF').Trim();
            if (PemEncoding.TryFind(pem, out var fields) && fields.Location.GetOffsetAndLength(pem.Length) == (0, pem.Length))
            {
                string label = pem[fields.Label];
                if (label == "CERTIFICATE REQUEST" || label == "NEW CERTIFICATE REQUEST")
                    return Convert.FromBase64String(pem[fields.Base64Data]);
            }
            throw new InputError("Could not read the CSR PEM. Copy the complete block from BEGIN to END CERTIFICATE REQUEST.");
        }

        private static CsrDetails ReadCsr(byte[] data, bool required)
        {
            bool isCsr = required;
            try
            {
                var encoded = new AsnReader(data, AsnEncodingRules.DER);
                var request = encoded.ReadSequence();
                var infoBytes = request.ReadEncodedValue();
                var info = new AsnReader(infoBytes, AsnEncodingRules.DER).ReadSequence();
                // The version of a PKCS#10 request is an INTEGER. Certificate serial numbers
                // also use INTEGER, but the certificate field that follows is a signature OID.
                if (!info.HasData || !info.PeekTag().HasSameClassAndValue(Asn1Tag.Integer))
                {
                    if (required) throw new AsnContentException();
                    return null;
                }
                var version = info.ReadInteger();
                var subjectBytes = info.ReadEncodedValue();
                var subject = new AsnReader(subjectBytes, AsnEncodingRules.DER).ReadSequence();
                if (!required && (!info.HasData || (subject.HasData &&
                    !subject.PeekTag().HasSameClassAndValue(Asn1Tag.SetOf)))) return null;
                isCsr = true;
                if (version != 0) throw new AsnContentException();

                var result = new CsrDetails { Subject = new X500DistinguishedName(subjectBytes.ToArray()) };
                var spkiBytes = info.ReadEncodedValue();
                var spki = new AsnReader(spkiBytes, AsnEncodingRules.DER).ReadSequence();
                var keyAlgorithm = spki.ReadSequence();
                result.KeyOid = keyAlgorithm.ReadObjectIdentifier();
                result.Curve = ReadCurve(result.KeyOid, keyAlgorithm);
                if (keyAlgorithm.HasData) keyAlgorithm.ReadEncodedValue();
                keyAlgorithm.ThrowIfNotEmpty();
                var keyBits = spki.ReadBitString(out int keyUnused);
                if (keyUnused != 0) throw new AsnContentException();
                spki.ThrowIfNotEmpty();

                var attributes = info.ReadSetOf(AttributesTag);
                bool foundExtensions = false;
                while (attributes.HasData)
                {
                    var attribute = attributes.ReadSequence();
                    var oid = attribute.ReadObjectIdentifier();
                    var values = attribute.ReadSetOf();
                    attribute.ThrowIfNotEmpty();
                    if (oid == ExtensionRequestOid)
                    {
                        if (foundExtensions) throw new AsnContentException();
                        foundExtensions = true;
                        var extensions = values.ReadSequence();
                        var oids = new HashSet<string>();
                        while (extensions.HasData)
                        {
                            var extension = extensions.ReadSequence();
                            string extensionOid = extension.ReadObjectIdentifier();
                            bool critical = extension.HasData && extension.PeekTag().HasSameClassAndValue(Asn1Tag.Boolean) && extension.ReadBoolean();
                            if (!oids.Add(extensionOid)) throw new AsnContentException();
                            result.Extensions.Add(new X509Extension(extensionOid, extension.ReadOctetString(), critical));
                            extension.ThrowIfNotEmpty();
                        }
                        values.ThrowIfNotEmpty();
                    }
                    else while (values.HasData) values.ReadEncodedValue();
                }
                info.ThrowIfNotEmpty();

                var algorithm = request.ReadSequence();
                result.SignatureOid = algorithm.ReadObjectIdentifier();
                var parameters = algorithm.HasData ? algorithm.ReadEncodedValue() : default;
                algorithm.ThrowIfNotEmpty();
                byte[] signature = request.ReadBitString(out int unused);
                if (unused != 0) throw new AsnContentException();
                request.ThrowIfNotEmpty();
                encoded.ThrowIfNotEmpty();

                var (digest, signatureKey) = SignatureDigest(result.SignatureOid, parameters, out bool supportedParameters);
                result.WeakDigest = WeakDigest(digest);
                result.SignatureAlgorithm = digest.Name == null ? new Oid(result.SignatureOid).FriendlyName ?? result.SignatureOid :
                    KeyName(signatureKey) + " with " + digest.Name;
                using var key = ImportCsrPublicKey(result.KeyOid, spkiBytes, keyBits);
                result.KeySize = key?.KeySize ?? (result.KeyOid switch { "1.3.101.112" => 256, "1.3.101.113" => 448, _ => (int?)null });
                bool compatible = signatureKey == result.KeyOid || (signatureKey == PssOid && result.KeyOid == RsaOid);
                if (result.KeyOid == PssOid) supportedParameters = false; // Honor restricted keys by reporting unavailable.
                if (supportedParameters && digest.Name != null && key != null)
                    result.SignatureValid = compatible ? VerifyCsr(key, infoBytes.Span, signature, digest, signatureKey) : false;
                return result;
            }
            catch (AsnContentException) when (!isCsr) { return null; }
            catch (Exception error) when (error is AsnContentException || error is CryptographicException || error is ArgumentException)
            {
                throw new InputError("Could not read this PKCS#10 CSR. Re-export it as PEM or DER and try again.");
            }
        }

        private static string KeyName(string oid) => oid switch
        {
            RsaOid => "RSA", PssOid => "RSA-PSS", EcOid => "ECDSA", DsaOid => "DSA",
            "1.3.101.112" => "Ed25519", "1.3.101.113" => "Ed448", _ => new Oid(oid).FriendlyName ?? oid
        };

        private static string ReadCurve(string oid, AsnReader parameters)
        {
            if (oid != EcOid || !parameters.HasData || !parameters.PeekTag().HasSameClassAndValue(Asn1Tag.ObjectIdentifier)) return null;
            string curve = parameters.ReadObjectIdentifier();
            return curve switch
            {
                "1.2.840.10045.3.1.7" => "P-256", "1.3.132.0.34" => "P-384", "1.3.132.0.35" => "P-521",
                _ => new Oid(curve).FriendlyName ?? curve
            };
        }

        private static AsymmetricAlgorithm ImportCsrPublicKey(string oid, ReadOnlyMemory<byte> spki, byte[] bits)
        {
            AsymmetricAlgorithm key = oid switch { RsaOid or PssOid => RSA.Create(), EcOid => ECDsa.Create(), DsaOid => DSA.Create(), _ => null };
            if (key == null) return null;
            try
            {
                int read;
                if (oid == PssOid)
                {
                    ((RSA)key).ImportRSAPublicKey(bits, out read);
                    if (read != bits.Length) throw new AsnContentException();
                }
                else
                {
                    key.ImportSubjectPublicKeyInfo(spki.Span, out read);
                    if (read != spki.Length) throw new AsnContentException();
                }
                return key;
            }
            catch (Exception error) when (error is CryptographicException || error is NotSupportedException)
            {
                key.Dispose();
                return null;
            }
            catch { key.Dispose(); throw; }
        }

        private static bool? VerifyCsr(AsymmetricAlgorithm key, ReadOnlySpan<byte> data, byte[] signature, HashAlgorithmName digest, string keyOid)
        {
            try
            {
                return key switch
                {
                    RSA rsa => rsa.VerifyData(data, signature, digest, keyOid == PssOid ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1),
                    ECDsa ec => ec.VerifyData(data, signature, digest, DSASignatureFormat.Rfc3279DerSequence),
                    DSA dsa => dsa.VerifyData(data, signature, digest, DSASignatureFormat.Rfc3279DerSequence),
                    _ => null
                };
            }
            catch (Exception error) when (error is CryptographicException || error is NotSupportedException) { return null; }
        }

        private static (HashAlgorithmName Digest, string KeyOid) SignatureDigest(string oid, ReadOnlyMemory<byte> parameters, out bool supported)
        {
            supported = true;
            if (oid == PssOid)
            {
                var digest = ReadPssDigest(parameters, out supported);
                return (digest, PssOid);
            }
            var result = oid switch
            {
                "1.2.840.113549.1.1.2" => (new HashAlgorithmName("MD2"), RsaOid),
                "1.2.840.113549.1.1.3" => (new HashAlgorithmName("MD4"), RsaOid),
                "1.2.840.113549.1.1.4" => (HashAlgorithmName.MD5, RsaOid),
                "1.2.840.113549.1.1.5" or "1.3.14.3.2.29" => (HashAlgorithmName.SHA1, RsaOid),
                "1.2.840.113549.1.1.11" => (HashAlgorithmName.SHA256, RsaOid),
                "1.2.840.113549.1.1.12" => (HashAlgorithmName.SHA384, RsaOid),
                "1.2.840.113549.1.1.13" => (HashAlgorithmName.SHA512, RsaOid),
                "1.2.840.10045.4.1" => (HashAlgorithmName.SHA1, EcOid),
                "1.2.840.10045.4.3.2" => (HashAlgorithmName.SHA256, EcOid),
                "1.2.840.10045.4.3.3" => (HashAlgorithmName.SHA384, EcOid),
                "1.2.840.10045.4.3.4" => (HashAlgorithmName.SHA512, EcOid),
                "1.2.840.10040.4.3" or "1.3.14.3.2.27" => (HashAlgorithmName.SHA1, DsaOid),
                "2.16.840.1.101.3.4.3.2" => (HashAlgorithmName.SHA256, DsaOid),
                _ => (default, null)
            };
            supported = parameters.IsEmpty || (result.Item2 == RsaOid && parameters.Span.SequenceEqual(new byte[] { 5, 0 }));
            return result;
        }

        private static HashAlgorithmName ReadPssDigest(ReadOnlyMemory<byte> parameters, out bool supported)
        {
            var hash = HashAlgorithmName.SHA1;
            var mgfHash = HashAlgorithmName.SHA1;
            int saltLength = 20, trailer = 1;
            supported = !parameters.IsEmpty;
            if (parameters.IsEmpty) return hash;
            var reader = new AsnReader(parameters, AsnEncodingRules.DER);
            var sequence = reader.ReadSequence();
            for (int i = 0; i < 4 && sequence.HasData; i++)
            {
                var tag = new Asn1Tag(TagClass.ContextSpecific, i, true);
                if (!sequence.PeekTag().HasSameClassAndValue(tag)) continue;
                var explicitValue = sequence.ReadSequence(tag);
                switch (i)
                {
                    case 0: hash = ReadHash(explicitValue); break;
                    case 1:
                        var mgf = explicitValue.ReadSequence();
                        if (mgf.ReadObjectIdentifier() == "1.2.840.113549.1.1.8") mgfHash = ReadHash(mgf);
                        else { supported = false; if (mgf.HasData) mgf.ReadEncodedValue(); }
                        mgf.ThrowIfNotEmpty();
                        break;
                    case 2: if (!explicitValue.TryReadInt32(out saltLength)) throw new AsnContentException(); break;
                    case 3: if (!explicitValue.TryReadInt32(out trailer)) throw new AsnContentException(); break;
                }
                explicitValue.ThrowIfNotEmpty();
            }
            sequence.ThrowIfNotEmpty();
            reader.ThrowIfNotEmpty();
            int digestLength = hash.Name switch { "SHA1" => 20, "SHA256" => 32, "SHA384" => 48, "SHA512" => 64, _ => 0 };
            supported &= hash == mgfHash && digestLength > 0 && saltLength == digestLength && trailer == 1;
            return hash;
        }

        private static HashAlgorithmName ReadHash(AsnReader reader)
        {
            var algorithm = reader.ReadSequence();
            string oid = algorithm.ReadObjectIdentifier();
            if (algorithm.HasData) algorithm.ReadNull();
            algorithm.ThrowIfNotEmpty();
            return oid switch
            {
                "1.3.14.3.2.26" => HashAlgorithmName.SHA1,
                "2.16.840.1.101.3.4.2.1" => HashAlgorithmName.SHA256,
                "2.16.840.1.101.3.4.2.2" => HashAlgorithmName.SHA384,
                "2.16.840.1.101.3.4.2.3" => HashAlgorithmName.SHA512, _ => default
            };
        }

        private static object DescribeRequestExtension(X509Extension extension)
        {
            string oid = extension.Oid.Value;
            var settings = new RequestSettings();
            string value;
            try
            {
                value = ReadRequestExtension(extension, settings) ? oid switch
                {
                    "2.5.29.17" => string.Join("\n", settings.San.Select(item => item.Name + ": " + item.Value)),
                    "2.5.29.15" => string.Join(", ", settings.KeyUsage),
                    "2.5.29.37" => string.Join(", ", settings.ExtendedKeyUsage),
                    _ => $"CA: {settings.Ca}" + (settings.PathLength.HasValue ? $", path length: {settings.PathLength}" : "")
                } : Convert.ToBase64String(extension.RawData);
            }
            catch (Exception error) when (error is AsnContentException || error is CryptographicException || error is ArgumentException)
            {
                value = "Could not decode extension. DER (base64): " + Convert.ToBase64String(extension.RawData);
            }
            return new { Oid = oid, Name = extension.Oid.FriendlyName ?? oid, extension.Critical, Value = value };
        }

        private static bool ReadRequestExtension(X509Extension extension, RequestSettings settings)
        {
            switch (extension.Oid.Value)
            {
                case "2.5.29.17":
                    var san = new AsnReader(extension.RawData, AsnEncodingRules.DER);
                    var names = san.ReadSequence();
                    while (names.HasData)
                    {
                        var tag = names.PeekTag();
                        if (tag.TagClass != TagClass.ContextSpecific) throw new AsnContentException();
                        string name = tag.TagValue switch { 1 => "email", 2 => "dns", 6 => "uri", 7 => "ip", _ => "other" };
                        string value = name switch
                        {
                            "email" or "dns" or "uri" => names.ReadCharacterString(UniversalTagNumber.IA5String, tag),
                            "ip" => new IPAddress(names.ReadOctetString(tag)).ToString(),
                            _ => Convert.ToBase64String(names.ReadEncodedValue().ToArray())
                        };
                        settings.San.Add(new RequestValue(name, value));
                    }
                    san.ThrowIfNotEmpty();
                    settings.SanCritical = extension.Critical;
                    return true;
                case "2.5.29.15":
                    var flags = new X509KeyUsageExtension(extension, extension.Critical).KeyUsages;
                    settings.KeyUsage = UsageFlags.Where(pair => (flags & pair.Value) != 0).Select(pair => pair.Key).ToList();
                    settings.KeyUsageCritical = extension.Critical;
                    return true;
                case "2.5.29.37":
                    var purposes = new X509EnhancedKeyUsageExtension(extension, extension.Critical).EnhancedKeyUsages;
                    settings.ExtendedKeyUsage = purposes.Cast<Oid>().Select(oid => KeyPurposes.FirstOrDefault(pair => pair.Value == oid.Value).Key ?? oid.Value).ToList();
                    settings.ExtendedKeyUsageCritical = extension.Critical;
                    return true;
                case "2.5.29.19":
                    var constraints = new X509BasicConstraintsExtension(extension, extension.Critical);
                    settings.Ca = constraints.CertificateAuthority;
                    settings.PathLength = constraints.HasPathLengthConstraint ? constraints.PathLengthConstraint : (int?)null;
                    settings.BasicConstraintsCritical = extension.Critical;
                    return true;
                default: return false;
            }
        }
    }
}
