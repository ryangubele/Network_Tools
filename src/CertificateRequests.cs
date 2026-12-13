using System;
using System.Collections.Generic;
using System.Formats.Asn1;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace NetworkTools
{
    public static partial class CertificateTools
    {
        private const int CsrTemplateLimit = 64 * 1024;
        private static readonly JsonSerializerOptions CsrJson = new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase
        };
        private static readonly Dictionary<string, string> SubjectOids = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["CN"] = "2.5.4.3", ["commonName"] = "2.5.4.3", ["C"] = "2.5.4.6", ["countryName"] = "2.5.4.6",
            ["L"] = "2.5.4.7", ["localityName"] = "2.5.4.7", ["ST"] = "2.5.4.8", ["stateOrProvinceName"] = "2.5.4.8",
            ["O"] = "2.5.4.10", ["organizationName"] = "2.5.4.10", ["OU"] = "2.5.4.11", ["organizationalUnitName"] = "2.5.4.11",
            ["street"] = "2.5.4.9", ["streetAddress"] = "2.5.4.9", ["serialNumber"] = "2.5.4.5",
            ["postalCode"] = "2.5.4.17", ["givenName"] = "2.5.4.42", ["surname"] = "2.5.4.4",
            ["emailAddress"] = "1.2.840.113549.1.9.1", ["DC"] = "0.9.2342.19200300.100.1.25",
            ["UID"] = "0.9.2342.19200300.100.1.1", ["organizationIdentifier"] = "2.5.4.97"
        };
        private static readonly Dictionary<string, X509KeyUsageFlags> UsageFlags = new Dictionary<string, X509KeyUsageFlags>(StringComparer.OrdinalIgnoreCase)
        {
            ["digitalSignature"] = X509KeyUsageFlags.DigitalSignature, ["nonRepudiation"] = X509KeyUsageFlags.NonRepudiation,
            ["keyEncipherment"] = X509KeyUsageFlags.KeyEncipherment, ["dataEncipherment"] = X509KeyUsageFlags.DataEncipherment,
            ["keyAgreement"] = X509KeyUsageFlags.KeyAgreement, ["keyCertSign"] = X509KeyUsageFlags.KeyCertSign,
            ["cRLSign"] = X509KeyUsageFlags.CrlSign, ["encipherOnly"] = X509KeyUsageFlags.EncipherOnly,
            ["decipherOnly"] = X509KeyUsageFlags.DecipherOnly
        };
        private static readonly Dictionary<string, string> KeyPurposes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["serverAuth"] = "1.3.6.1.5.5.7.3.1", ["clientAuth"] = "1.3.6.1.5.5.7.3.2",
            ["codeSigning"] = "1.3.6.1.5.5.7.3.3", ["emailProtection"] = "1.3.6.1.5.5.7.3.4",
            ["timeStamping"] = "1.3.6.1.5.5.7.3.8", ["OCSPSigning"] = "1.3.6.1.5.5.7.3.9",
            ["anyExtendedKeyUsage"] = "2.5.29.37.0"
        };

        private static string CsrDownloadName(string format, string protection, string syntax, string keyMode)
        {
            if (syntax != "form" || (format != "pem" && format != "der"))
                throw new InputError("Generate the CSR from the form in PEM or DER format.");
            if (keyMode == "existing" && protection == null) return format == "der" ? "request.der" : "request.csr";
            if ((keyMode == "rsa" || keyMode == "ec256" || keyMode == "ec384") &&
                (protection == "aes256" || protection == "aes128" || protection == "plain"))
                return "csr-and-key.zip";
            throw new InputError("Choose a signing key and output encryption.");
        }

        private static byte[] CreateCsr(string format, string keyMode, byte[] form, byte[] keyFile,
            char[] inputPassword, char[] outputPassword, PbeParameters protection)
        {
            var settings = ReadCsrSettings(form, "form");
            var subject = ValidateCsr(settings, out var extensions, out var hash);
            using var key = keyMode switch
            {
                "existing" => ImportPrivateKey(keyFile, inputPassword),
                "rsa" => RSA.Create(settings.RsaBits),
                "ec256" => ECDsa.Create(ECCurve.NamedCurves.nistP256),
                _ => ECDsa.Create(ECCurve.NamedCurves.nistP384)
            };
            var request = key switch
            {
                RSA rsa => new CertificateRequest(subject, rsa, hash, RSASignaturePadding.Pkcs1),
                ECDsa ec => new CertificateRequest(subject, ec, hash),
                _ => throw new InputError("Use an RSA or ECDSA private key to sign a certificate request.")
            };
            foreach (var extension in extensions) request.CertificateExtensions.Add(extension);
            if (settings.Ski.HasValue)
                request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, settings.Ski.Value));
            var der = request.CreateSigningRequest();
            byte[] csr = format == "der" ? der : Utf8.GetBytes(PemEncoding.Write("CERTIFICATE REQUEST", der));
            if (keyMode == "existing") return csr;

            byte[] keyPem = ExportKey(key, "key-pem", outputPassword, protection);
            using var output = new MemoryStream();
            try
            {
                using (var zip = new ZipArchive(output, ZipArchiveMode.Create, true))
                {
                    WriteZipEntry(zip, format == "der" ? "request.der" : "request.csr", csr);
                    WriteZipEntry(zip, "private-key.pem", keyPem);
                }
                return output.ToArray();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(keyPem);
                CryptographicOperations.ZeroMemory(output.GetBuffer());
            }
        }

        private static void WriteZipEntry(ZipArchive zip, string name, byte[] data)
        {
            using var entry = zip.CreateEntry(name, CompressionLevel.NoCompression).Open();
            entry.Write(data, 0, data.Length);
        }

        private sealed class RequestSettings
        {
            public RequestSettings() { }
            public List<RequestValue> Subject { get; set; } = new List<RequestValue>();
            public List<RequestValue> San { get; set; } = new List<RequestValue>();
            public bool SanCritical { get; set; }
            public List<string> KeyUsage { get; set; } = new List<string>();
            public bool KeyUsageCritical { get; set; }
            public List<string> ExtendedKeyUsage { get; set; } = new List<string>();
            public bool ExtendedKeyUsageCritical { get; set; }
            public bool? Ca { get; set; }
            public int? PathLength { get; set; }
            public bool BasicConstraintsCritical { get; set; }
            public bool? Ski { get; set; }
            public string Digest { get; set; } = "sha256";
            public int RsaBits { get; set; } = 2048;
        }

        private sealed class RequestValue
        {
            public RequestValue() { }
            public RequestValue(string name, string value) { Name = name; Value = value; }
            public string Name { get; set; }
            public string Value { get; set; }
        }

        private static RequestSettings ReadCsrSettings(byte[] data, string syntax)
        {
            if (syntax == "form")
                return JsonSerializer.Deserialize<RequestSettings>(data, CsrJson) ??
                    throw new InputError("Enter the CSR form values.");
            if (syntax == "openssl") return ReadOpenSslTemplate(ReadTemplate(Utf8.GetString(data), true));
            if (syntax == "certtool") return ReadCerttoolTemplate(ReadTemplate(Utf8.GetString(data), false)[""]);
            throw new InputError("Choose OpenSSL or GnuTLS certtool template syntax.");
        }

        private static byte[] PrepareCsr(byte[] data, string syntax)
        {
            var settings = ReadCsrSettings(data, syntax);
            ValidateCsr(settings, out _, out _);
            return JsonSerializer.SerializeToUtf8Bytes(new
            {
                settings,
                openssl = PrepareTemplate(settings, WriteOpenSslTemplate),
                certtool = PrepareTemplate(settings, WriteCerttoolTemplate)
            }, CsrJson);
        }

        private static object PrepareTemplate(RequestSettings settings, Func<RequestSettings, string> write)
        {
            try
            {
                string text = write(settings);
                if (Utf8.GetByteCount(text) > CsrTemplateLimit)
                    throw new InputError("This template exceeds 64 KiB. Shorten the request fields to export it.");
                return new { text, error = (string)null };
            }
            catch (InputError error) { return new { text = (string)null, error = error.Message }; }
        }

        private static X500DistinguishedName ValidateCsr(RequestSettings settings, out List<X509Extension> extensions,
            out HashAlgorithmName hash)
        {
            if (settings.Subject == null || settings.San == null || settings.KeyUsage == null || settings.ExtendedKeyUsage == null)
                throw new InputError("The CSR form fields are incomplete.");
            if (settings.RsaBits != 2048 && settings.RsaBits != 3072 && settings.RsaBits != 4096)
                throw new InputError("Choose a 2048, 3072, or 4096 bit RSA key.");
            hash = settings.Digest switch
            {
                "sha256" => HashAlgorithmName.SHA256, "sha384" => HashAlgorithmName.SHA384, "sha512" => HashAlgorithmName.SHA512,
                _ => throw new InputError("Choose SHA-256, SHA-384, or SHA-512 for the signing digest.")
            };
            foreach (var entry in settings.Subject)
            {
                ValidateRequestValue(entry, "subject");
                string oid = ResolveOid(SubjectOids, entry.Name.Trim());
                entry.Name = SubjectOids.FirstOrDefault(pair => pair.Value == oid).Key ?? oid;
            }
            var subject = EncodeSubject(settings.Subject);
            extensions = new List<X509Extension>();
            if (settings.San.Count > 0)
            {
                var names = new SubjectAlternativeNameBuilder();
                foreach (var entry in settings.San)
                {
                    ValidateRequestValue(entry, "subject alternative name");
                    entry.Name = entry.Name.ToLowerInvariant();
                    entry.Value = entry.Value.Trim();
                    AddSan(names, entry.Name, entry.Value);
                }
                extensions.Add(names.Build(settings.SanCritical));
            }
            if (settings.KeyUsage.Count > 0)
            {
                X509KeyUsageFlags flags = 0;
                foreach (string name in settings.KeyUsage)
                {
                    if (name == null || !UsageFlags.TryGetValue(name, out var flag))
                        throw new InputError("Choose a supported key usage.");
                    flags |= flag;
                }
                settings.KeyUsage = UsageFlags.Where(pair => (flags & pair.Value) != 0).Select(pair => pair.Key).ToList();
                extensions.Add(new X509KeyUsageExtension(flags, settings.KeyUsageCritical));
            }
            if (settings.ExtendedKeyUsage.Count > 0)
            {
                var purposes = new OidCollection();
                for (int i = 0; i < settings.ExtendedKeyUsage.Count; i++)
                {
                    string oid = ResolveOid(KeyPurposes, settings.ExtendedKeyUsage[i]?.Trim());
                    settings.ExtendedKeyUsage[i] = KeyPurposes.FirstOrDefault(pair => pair.Value == oid).Key ?? oid;
                    purposes.Add(new Oid(oid));
                }
                extensions.Add(new X509EnhancedKeyUsageExtension(purposes, settings.ExtendedKeyUsageCritical));
            }
            if (settings.PathLength.HasValue && (settings.Ca != true || settings.PathLength.Value < 0))
                throw new InputError("A path length requires a CA request and a nonnegative integer.");
            if (settings.Ca.HasValue)
                extensions.Add(new X509BasicConstraintsExtension(settings.Ca.Value, settings.PathLength.HasValue,
                    settings.PathLength.GetValueOrDefault(), settings.BasicConstraintsCritical));
            if (settings.San.Count == 0) settings.SanCritical = false;
            if (settings.KeyUsage.Count == 0) settings.KeyUsageCritical = false;
            if (settings.ExtendedKeyUsage.Count == 0) settings.ExtendedKeyUsageCritical = false;
            if (!settings.Ca.HasValue) settings.BasicConstraintsCritical = false;
            return subject;
        }

        private static void ValidateRequestValue(RequestValue entry, string field)
        {
            if (string.IsNullOrWhiteSpace(entry?.Name) || string.IsNullOrWhiteSpace(entry.Value) || entry.Value.Any(char.IsControl))
                throw new InputError($"Enter a type and a single-line value for every {field}.");
        }

        private static X500DistinguishedName EncodeSubject(List<RequestValue> entries)
        {
            if (entries.Count == 0)
                throw new InputError("Enter at least one subject value.");
            var writer = new AsnWriter(AsnEncodingRules.DER);
            using (writer.PushSequence())
            foreach (var entry in entries)
            {
                string oid = ResolveOid(SubjectOids, entry.Name);
                string value = entry.Value;
                var type = oid switch
                {
                    "2.5.4.6" or "2.5.4.5" => UniversalTagNumber.PrintableString,
                    "1.2.840.113549.1.9.1" or "0.9.2342.19200300.100.1.25" => UniversalTagNumber.IA5String,
                    _ => UniversalTagNumber.UTF8String
                };
                if (value.Length == 0 || (oid == "2.5.4.6" && value.Length != 2))
                    throw new InputError("Subject values must be present. Use a two-letter country code.");
                using (writer.PushSetOf())
                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(oid);
                    writer.WriteCharacterString(type, value);
                }
            }
            return new X500DistinguishedName(writer.Encode());
        }

        private static string ResolveOid(Dictionary<string, string> names, string value)
        {
            if (string.IsNullOrEmpty(value)) throw new InputError("Enter a subject field or key purpose.");
            if (names.TryGetValue(value, out string oid)) return oid;
            if (value.Length > 2 && char.IsDigit(value[0]) && value[1] == '.')
            {
                new AsnWriter(AsnEncodingRules.DER).WriteObjectIdentifier(value);
                return value;
            }
            throw new InputError("The template contains an unsupported subject field or key purpose.");
        }

        private static int ParsePathLength(string path, string field = "path length")
        {
            if (!int.TryParse(path, NumberStyles.None, CultureInfo.InvariantCulture, out int length))
                throw new InputError($"Enter a nonnegative integer for {field}.");
            return length;
        }

        private static void AddSan(SubjectAlternativeNameBuilder builder, string type, string value)
        {
            value = value.Trim();
            if (value.Length == 0) throw new InputError("Every subject alternative name needs a value.");
            try
            {
                switch (type.ToLowerInvariant())
                {
                    case "dns": builder.AddDnsName(StrictNetworkInput.Hostname(value, "DNS SAN")); break;
                    case "email": builder.AddEmailAddress(value); break;
                    case "ip": builder.AddIpAddress(StrictNetworkInput.Parse(value, "IP SAN", allowScope: false)); break;
                    case "uri": builder.AddUri(StrictNetworkInput.ParseUri(value, "URI SAN")); break;
                    default: throw new InputError("Use a valid DNS name, IP address, email address, or absolute URI for subject alternative names.");
                }
            }
            catch (FormatException error) { throw new InputError(error.Message); }
        }
    }
}
