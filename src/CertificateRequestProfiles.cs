using System;
using System.Collections.Generic;
using System.Formats.Asn1;
using System.IO;
using System.Linq;
using System.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace NetworkTools
{
    public static partial class CertificateTools
    {
        private static readonly CsrProfile[] CsrProfiles =
        {
            new CsrProfile("tls-server", "TLS web server", true, true, "serverAuth"),
            new CsrProfile("tls-client", "TLS client authentication", false, false, "clientAuth"),
            new CsrProfile("tls-server-client", "TLS web server and client", true, true, "serverAuth", "clientAuth"),
            new CsrProfile("code-signing", "Code signing", false, false, "codeSigning"),
            new CsrProfile("smime", "S/MIME email", false, true, "emailProtection")
        };

        private sealed class CsrProfile
        {
            public CsrProfile(string id, string label, bool needsServerSan, bool rsaEncipherment, params string[] purposes)
            {
                Id = id; Label = label; NeedsServerSan = needsServerSan; RsaEncipherment = rsaEncipherment; Purposes = purposes;
            }
            public string Id { get; }
            public string Label { get; }
            public bool NeedsServerSan { get; }
            public bool RsaEncipherment { get; }
            public string[] Purposes { get; }
        }

        private sealed class RequestExtension
        {
            public RequestExtension() { }
            public string Oid { get; set; }
            public bool Critical { get; set; }
            public string Der { get; set; }
        }

        private static byte[] ListCsrProfiles() => JsonSerializer.SerializeToUtf8Bytes(CsrProfiles, CsrJson);

        public static string GetCsrProfiles() => Utf8.GetString(ListCsrProfiles());

        public static string CsrSubject(X500DistinguishedName subject) => JsonSerializer.Serialize(ReadRequestSubject(subject), CsrJson);

        public static string StartCsr(string profile, string keyMode)
        {
            var settings = new RequestSettings();
            if (!string.IsNullOrEmpty(profile)) ApplyProfile(settings, profile, keyMode);
            return JsonSerializer.Serialize(new { settings, keyMode, messages = Array.Empty<string>() }, CsrJson);
        }

        private static CsrProfile FindProfile(string id) => CsrProfiles.FirstOrDefault(profile => profile.Id == id) ??
            throw new InputError("Choose a listed CSR template.");

        private static void ApplyProfile(RequestSettings settings, string id, string keyMode)
        {
            var profile = FindProfile(id);
            settings.Profile = profile.Id;
            settings.KeyUsage = new List<string> { "digitalSignature" };
            if (profile.RsaEncipherment && keyMode == "rsa") settings.KeyUsage.Add("keyEncipherment");
            settings.KeyUsageCritical = true;
            settings.ExtendedKeyUsage = profile.Purposes.ToList();
            settings.ExtendedKeyUsageCritical = false;
            settings.Ca = false;
            settings.PathLength = null;
            settings.BasicConstraintsCritical = true;
        }

        private static bool ApplyProfileNames(RequestSettings settings)
        {
            if (string.IsNullOrEmpty(settings.Profile) || !FindProfile(settings.Profile).NeedsServerSan) return false;
            foreach (var commonName in settings.Subject.Where(entry => entry.Name == "CN" && !entry.Encoded))
            {
                string value = commonName.Value.Trim();
                string type;
                try
                {
                    var ip = value.StartsWith("*.", StringComparison.Ordinal) ? null :
                        StrictNetworkInput.Parse(value, "Common name", allowHostname: true, allowScope: false);
                    type = ip == null ? "dns" : "ip";
                    value = ip?.ToString() ?? CsrDnsName(value);
                }
                catch (FormatException) { continue; }
                if (!settings.San.Any(entry => entry?.Name != null && entry.Name.Equals(type, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(entry.Value?.Trim(), value, StringComparison.OrdinalIgnoreCase)))
                    settings.San.Add(new RequestValue(type, value));
            }
            return true;
        }

        public static string CsrFromSource(byte[] data)
        {
            if (data == null || data.Length == 0 || data.Length > 2 * 1024 * 1024)
                throw new InputError("Choose a PEM or DER certificate or CSR up to 2 MiB.");
            try
            {
                if (data[0] == 0x30)
                {
                    var request = ReadCsr(data, false);
                    if (request != null) return StartFromRequest(request);
                    return StartFromCertificateDer(data);
                }
                string pem = Utf8.GetString(data).TrimStart('\uFEFF').Trim();
                if (pem.StartsWith("-----BEGIN CERTIFICATE REQUEST-----", StringComparison.Ordinal) ||
                    pem.StartsWith("-----BEGIN NEW CERTIFICATE REQUEST-----", StringComparison.Ordinal))
                    return StartFromRequest(ReadCsr(DecodeCsrPem(data), true));
                if (pem.StartsWith("-----BEGIN CERTIFICATE-----", StringComparison.Ordinal) && PemEncoding.TryFind(pem, out var fields) &&
                    pem[fields.Label] == "CERTIFICATE")
                    return StartFromCertificateDer(Convert.FromBase64String(pem[fields.Base64Data]));
            }
            catch (Exception error) when (error is CryptographicException || error is FormatException || error is ArgumentException || error is AsnContentException)
            {
                throw new InputError("Could not read the source. Re-export a certificate or PKCS#10 CSR as PEM or DER and try again.");
            }
            throw new InputError("Choose a PEM or DER certificate or PKCS#10 CSR.");
        }

        private static string StartFromCertificateDer(byte[] data)
        {
            if (X509Certificate2.GetCertContentType(data) != X509ContentType.Cert)
                throw new InputError("Export the leaf certificate as PEM or DER and use it as the request source.");
#if MODERN_CERTIFICATE_LOADER
            using var certificate = X509CertificateLoader.LoadCertificate(data);
#else
            using var certificate = new X509Certificate2(data);
#endif
            string keyOid = certificate.PublicKey.Oid.Value;
            var keyParameters = new AsnReader(certificate.PublicKey.EncodedParameters.RawData, AsnEncodingRules.DER);
            string curve = ReadCurve(keyOid, keyParameters);
            int? bits = null;
            try
            {
                using AsymmetricAlgorithm key = keyOid switch
                {
                    RsaOid => certificate.GetRSAPublicKey(), EcOid => certificate.GetECDsaPublicKey(),
                    DsaOid => certificate.GetDSAPublicKey(), _ => null
                };
                bits = key?.KeySize;
            }
            catch (Exception error) when (error is CryptographicException || error is NotSupportedException) { }
            if (keyOid == PssOid)
            {
                using var rsa = RSA.Create();
                rsa.ImportRSAPublicKey(certificate.PublicKey.EncodedKeyValue.RawData, out _);
                bits = rsa.KeySize;
            }
            var outer = new AsnReader(data, AsnEncodingRules.DER).ReadSequence();
            outer.ReadEncodedValue();
            var algorithm = outer.ReadSequence();
            string signatureOid = algorithm.ReadObjectIdentifier();
            var (digest, _) = SignatureDigest(signatureOid, algorithm.HasData ? algorithm.ReadEncodedValue() : default, out _);
            return SerializeSource(certificate.SubjectName, certificate.Extensions.Cast<X509Extension>(), keyOid, bits,
                curve, WeakDigest(digest), digest.Name, false, null);
        }

        private static string StartFromRequest(CsrDetails request) => SerializeSource(request.Subject, request.Extensions,
            request.KeyOid, request.KeySize, request.Curve, request.WeakDigest, request.SignatureAlgorithm, true, request.SignatureValid);

        private static bool WeakDigest(HashAlgorithmName digest) => digest.Name is "MD2" or "MD4" or "MD5" or "SHA1";

        private static string SerializeSource(X500DistinguishedName subject, IEnumerable<X509Extension> extensions,
            string keyOid, int? bits, string curve, bool weakDigest, string signature, bool fromCsr, bool? signatureValid)
        {
            var settings = new RequestSettings { Subject = ReadRequestSubject(subject), NewKeyRequired = true };
            var messages = new List<string>();
            string keyMode = "rsa";
            if (keyOid == EcOid && (curve == "P-256" || curve == "P-384"))
            {
                keyMode = curve == "P-256" ? "ec256" : "ec384";
                if (keyMode == "ec384") settings.Digest = "sha384";
            }
            else if (keyOid == EcOid)
            {
                keyMode = bits >= 384 ? "ec384" : "ec256";
                string modernCurve = keyMode == "ec384" ? "P-384" : "P-256";
                if (keyMode == "ec384") settings.Digest = "sha384";
                messages.Add($"The source uses {curve ?? "an unsupported EC curve"}. The new key defaults to {modernCurve}.");
            }
            else if (keyOid == RsaOid || keyOid == PssOid)
            {
                if (bits > 3072) settings.RsaBits = 4096;
                else if (bits > 2048) settings.RsaBits = 3072;
                if (bits.HasValue && bits != settings.RsaBits)
                    messages.Add($"The source uses {bits}-bit RSA. The new key defaults to {settings.RsaBits}-bit RSA.");
                if (keyOid == PssOid) messages.Add("The source uses an RSA-PSS key. The new request uses an unrestricted RSA key.");
            }
            else messages.Add($"The source uses {KeyName(keyOid)}. The new key defaults to 2048-bit RSA.");

            if (weakDigest) messages.Add($"The source signature uses {signature}. The new request uses {settings.Digest.ToUpperInvariant()}.");
            if (fromCsr && signatureValid != true)
                messages.Add(signatureValid == false ? "The source CSR signature did not verify. Check the source before using these values." :
                    "The source CSR signature could not be checked on this runtime.");

            foreach (var extension in extensions)
            {
                string oid = extension.Oid.Value;
                try
                {
                    if (ReadRequestExtension(extension, settings) || IssuedExtensionOids.Contains(oid)) continue;
                    if (fromCsr || CarryFromCertificateOids.Contains(oid))
                        settings.OtherExtensions.Add(new RequestExtension { Oid = oid, Critical = extension.Critical,
                            Der = Convert.ToBase64String(extension.RawData) });
                    else messages.Add($"Extension {extension.Oid.FriendlyName ?? oid} ({oid}) needs CA review and was omitted.");
                }
                catch (Exception error) when (error is AsnContentException || error is CryptographicException || error is ArgumentException)
                {
                    if (oid == "2.5.29.17") settings.San.Clear();
                    messages.Add($"Extension {oid} could not be read. Enter its values if the new request needs them.");
                }
            }
            return JsonSerializer.Serialize(new { settings, keyMode, messages }, CsrJson);
        }

        private static List<RequestValue> ReadRequestSubject(X500DistinguishedName subject)
        {
            var source = new AsnReader(subject.RawData, AsnEncodingRules.DER);
            var dn = source.ReadSequence();
            var result = new List<RequestValue>();
            int group = 0;
            while (dn.HasData)
            {
                var entries = dn.ReadSetOf();
                while (entries.HasData)
                {
                    var attribute = entries.ReadSequence();
                    string oid = attribute.ReadObjectIdentifier();
                    var tag = attribute.PeekTag();
                    string name = SubjectOids.FirstOrDefault(pair => pair.Value == oid).Key ?? oid;
                    var type = (UniversalTagNumber)tag.TagValue;
                    if (tag.TagClass == TagClass.Universal && (type is UniversalTagNumber.UTF8String or UniversalTagNumber.PrintableString or
                        UniversalTagNumber.IA5String or UniversalTagNumber.BMPString or UniversalTagNumber.UniversalString or
                        UniversalTagNumber.T61String or UniversalTagNumber.NumericString))
                        result.Add(new RequestValue(name, attribute.ReadCharacterString(type)) { Rdn = group });
                    else
                        result.Add(new RequestValue(name, Convert.ToBase64String(attribute.ReadEncodedValue().ToArray())) { Rdn = group, Encoded = true });
                    attribute.ThrowIfNotEmpty();
                }
                group++;
            }
            source.ThrowIfNotEmpty();
            return result;
        }

        public static void GenerateCsrFile(string output, string format, string keyMode, string settingsJson,
            SecureString password, bool overwrite)
        {
            byte[] settings = Utf8.GetBytes(settingsJson);
            if (settings.Length > CsrTemplateLimit) throw new InputError("Keep the request settings within 64 KiB.");
            char[] passphrase = CopyPassphrase(password);
            byte[] bundle = null;
            try
            {
                var protection = passphrase.Length == 0 ? null : new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, Iterations);
                bundle = CreateCsr(format, keyMode, settings, null, Array.Empty<char>(), passphrase, protection);
                WriteConversionFile(output, bundle, true, overwrite);
            }
            finally
            {
                Array.Clear(passphrase, 0, passphrase.Length);
                if (bundle != null) CryptographicOperations.ZeroMemory(bundle);
            }
        }
    }
}
