using System;
using System.Collections.Generic;
using System.Formats.Asn1;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace NetworkTools
{
    public static partial class CertificateTools
    {
        private const int CsrTemplateLimit = 64 * 1024;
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
            if ((syntax != "openssl" && syntax != "certtool") || (format != "pem" && format != "der"))
                throw new InputError("Choose a supported template syntax and CSR format.");
            if (keyMode == "existing" && protection == null) return format == "der" ? "request.der" : "request.csr";
            if ((keyMode == "rsa" || keyMode == "ec256" || keyMode == "ec384") &&
                (protection == "aes256" || protection == "aes128" || protection == "plain"))
                return "csr-and-key.zip";
            throw new InputError("Choose a signing key and output encryption.");
        }

        private static byte[] CreateCsr(string format, string syntax, string keyMode, byte[] config, byte[] keyFile,
            char[] inputPassword, char[] outputPassword, PbeParameters protection)
        {
            var sections = ReadTemplate(Utf8.GetString(config), syntax == "openssl");
            var settings = syntax == "openssl" ? ReadOpenSslTemplate(sections) : ReadCerttoolTemplate(sections[""]);
            var subject = EncodeSubject(settings.Subject);
            using var key = keyMode switch
            {
                "existing" => ImportPrivateKey(keyFile, inputPassword),
                "rsa" => RSA.Create(settings.RsaBits),
                "ec256" => ECDsa.Create(ECCurve.NamedCurves.nistP256),
                _ => ECDsa.Create(ECCurve.NamedCurves.nistP384)
            };
            var request = key switch
            {
                RSA rsa => new CertificateRequest(subject, rsa, settings.Hash, RSASignaturePadding.Pkcs1),
                ECDsa ec => new CertificateRequest(subject, ec, settings.Hash),
                _ => throw new InputError("Use an RSA or ECDSA private key to sign a certificate request.")
            };
            foreach (var extension in settings.Extensions) request.CertificateExtensions.Add(extension);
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
            internal readonly List<(string Name, string Value)> Subject = new List<(string, string)>();
            internal readonly List<X509Extension> Extensions = new List<X509Extension>();
            internal HashAlgorithmName Hash = HashAlgorithmName.SHA256;
            internal int RsaBits = 2048;
            internal bool? Ski;
        }

        private static Dictionary<string, List<(string Name, string Value)>> ReadTemplate(string text, bool sectioned)
        {
            var sections = new Dictionary<string, List<(string Name, string Value)>>(StringComparer.OrdinalIgnoreCase);
            var current = new List<(string Name, string Value)>();
            sections.Add("", current);
            using var reader = new StringReader(text.TrimStart('\uFEFF'));
            for (int number = 1; ; number++)
            {
                var raw = reader.ReadLine();
                if (raw == null) break;
                string line = TemplateLine(raw, number);
                if (line.Length == 0) continue;
                if (line[0] == '.' || line.EndsWith("\\", StringComparison.Ordinal) || line.Contains('$'))
                    throw new InputError($"Template line {number} uses a directive, continuation, or variable. Use literal values in a single file.");
                if (sectioned && line[0] == '[' && line[^1] == ']')
                {
                    string title = line[1..^1].Trim();
                    if (title.Length == 0 || sections.ContainsKey(title))
                        throw new InputError($"Template line {number} must name a unique section.");
                    current = new List<(string Name, string Value)>();
                    sections.Add(title, current);
                    continue;
                }
                int equals = line.IndexOf('=');
                if (equals < 0 && sectioned)
                    throw new InputError($"Template line {number} must be a name and value.");
                string name = (equals < 0 ? line : line[..equals]).Trim();
                if (name.Length == 0 || name.IndexOfAny(new[] {' ', '\t', '[', ']'}) >= 0)
                    throw new InputError($"Template line {number} has an invalid field name.");
                string value = equals < 0 ? "" : line[(equals + 1)..].Trim();
                if (value.Length >= 2 && (value[0] == '"' || value[0] == '\'') && value[^1] == value[0])
                    value = value[1..^1];
                current.Add((name, value));
            }
            return sections;
        }

        private static string TemplateLine(string raw, int number)
        {
            char quote = '\0';
            string line = raw.Trim();
            if (line.StartsWith(";", StringComparison.Ordinal)) return "";
            for (int i = 0; i < line.Length; i++)
            {
                char character = line[i];
                if (quote != '\0')
                {
                    if (character == quote) quote = '\0';
                }
                else if (character == '"' || character == '\'') quote = character;
                else if (character == '#') return line[..i].TrimEnd();
            }
            if (quote != '\0') throw new InputError($"Template line {number} has an unclosed quote.");
            return line;
        }

        private static RequestSettings ReadOpenSslTemplate(Dictionary<string, List<(string Name, string Value)>> sections)
        {
            var settings = new RequestSettings();
            var req = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var (name, value) in RequireSection(sections, "req"))
                if (!req.TryAdd(name, value)) throw new InputError("The [req] section has a duplicate field.");
            if (req.ContainsKey("attributes") || req.ContainsKey("input_password") || req.ContainsKey("output_password"))
                throw new InputError("Use the form for key passphrases. CSR attributes such as challenge passwords are unsupported.");
            if (req.TryGetValue("default_bits", out string bits) &&
                (!int.TryParse(bits, NumberStyles.None, CultureInfo.InvariantCulture, out settings.RsaBits) ||
                (settings.RsaBits != 2048 && settings.RsaBits != 3072 && settings.RsaBits != 4096)))
                throw new InputError("Use 2048, 3072, or 4096 for default_bits.");
            if (req.TryGetValue("default_md", out string digest))
                settings.Hash = digest.ToLowerInvariant() switch
                {
                    "sha256" => HashAlgorithmName.SHA256, "sha384" => HashAlgorithmName.SHA384, "sha512" => HashAlgorithmName.SHA512,
                    _ => throw new InputError("Use sha256, sha384, or sha512 for default_md.")
                };
            if (!req.TryGetValue("distinguished_name", out string dnSection))
                throw new InputError("Set distinguished_name in [req] to the subject section.");
            bool direct = req.TryGetValue("prompt", out string prompt) && prompt.Equals("no", StringComparison.OrdinalIgnoreCase);
            foreach (var (name, value) in RequireSection(sections, dnSection))
                if (value.Length > 0 && (direct || name.EndsWith("_default", StringComparison.OrdinalIgnoreCase)))
                    settings.Subject.Add((direct ? name : name[..^8], value));

            if (!req.TryGetValue("req_extensions", out string extensionSection)) return settings;
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var (name, value) in RequireSection(sections, extensionSection))
            {
                if (!names.Add(name)) throw new InputError("The request extension section contains a duplicate extension.");
                string[] parts = value.Split(',', StringSplitOptions.TrimEntries);
                bool critical = parts[0].Equals("critical", StringComparison.OrdinalIgnoreCase);
                if (critical) parts = parts[1..];
                if (parts.Length == 0) throw new InputError("A request extension has no value.");
                switch (name.ToLowerInvariant())
                {
                    case "subjectaltname":
                        var alt = new SubjectAlternativeNameBuilder();
                        if (parts.Length == 1 && parts[0].StartsWith("@", StringComparison.Ordinal))
                        {
                            foreach (var (type, data) in RequireSection(sections, parts[0][1..]))
                                AddSan(alt, type.Split('.')[0], data);
                        }
                        else
                        {
                            foreach (string part in parts)
                            {
                                int colon = part.IndexOf(':');
                                if (colon < 1) throw new InputError("Use DNS, IP, email, or URI values for subjectAltName.");
                                AddSan(alt, part[..colon], part[(colon + 1)..]);
                            }
                        }
                        settings.Extensions.Add(alt.Build(critical));
                        break;
                    case "keyusage":
                        X509KeyUsageFlags flags = 0;
                        foreach (var usage in parts)
                            flags |= UsageFlags.TryGetValue(usage, out var flag) ? flag :
                                throw new InputError("The template contains an unsupported keyUsage value.");
                        settings.Extensions.Add(new X509KeyUsageExtension(flags, critical));
                        break;
                    case "extendedkeyusage":
                        var purposes = new OidCollection();
                        foreach (var part in parts) purposes.Add(new Oid(ResolveOid(KeyPurposes, part)));
                        settings.Extensions.Add(new X509EnhancedKeyUsageExtension(purposes, critical));
                        break;
                    case "basicconstraints":
                        bool isCa = parts[0].Equals("CA:true", StringComparison.OrdinalIgnoreCase);
                        if (!isCa && !parts[0].Equals("CA:false", StringComparison.OrdinalIgnoreCase))
                            throw new InputError("Use CA:true or CA:false for basicConstraints.");
                        if (parts.Length > 2 || (parts.Length == 2 && (!isCa ||
                            !parts[1].StartsWith("pathlen:", StringComparison.OrdinalIgnoreCase))))
                            throw new InputError("Only CA:true can specify a basicConstraints path length.");
                        settings.Extensions.Add(BasicConstraints(isCa, parts.Length == 2 ? parts[1][8..].Trim() : null, critical));
                        break;
                    case "subjectkeyidentifier" when parts.Length == 1 && parts[0].Equals("hash", StringComparison.OrdinalIgnoreCase):
                        settings.Ski = critical;
                        break;
                    default:
                        throw new InputError("The request section contains an unsupported extension. See the supported CSR template fields.");
                }
            }
            return settings;
        }

        private static RequestSettings ReadCerttoolTemplate(List<(string Name, string Value)> template)
        {
            var settings = new RequestSettings();
            var alt = new SubjectAlternativeNameBuilder();
            bool hasAlt = false;
            bool ca = false;
            string pathLen = null;
            X509KeyUsageFlags usage = 0;
            var purposes = new OidCollection();
            foreach (var (name, value) in template)
            {
                string field = name.ToLowerInvariant();
                var dn = field switch
                {
                    "cn" => "CN", "organization" => "O", "unit" => "OU", "locality" => "L",
                    "state" => "ST", "country" => "C", "uid" => "UID", "dc" => "DC",
                    _ => null
                };
                if (dn != null) { settings.Subject.Add((dn, value)); continue; }
                if (value.Length != 0 && (field is "ca" or "signing_key" or "encryption_key" or "cert_signing_key" or
                    "crl_signing_key" or "key_agreement" or "data_encipherment" or "non_repudiation" or "tls_www_server" or
                    "tls_www_client" or "code_signing_key" or "email_protection_key" or "time_stamping_key" or "ocsp_signing_key"))
                    throw new InputError("Write certtool flags on their own line without a value.");
                switch (field)
                {
                    case "dn_oid":
                        int split = value.IndexOf(' ');
                        if (split < 1) throw new InputError("Write dn_oid as a numeric OID followed by its subject value.");
                        settings.Subject.Add((value[..split], value[(split + 1)..].TrimStart()));
                        break;
                    case "dns_name": AddSan(alt, "dns", value); hasAlt = true; break;
                    case "ip_address": AddSan(alt, "ip", value); hasAlt = true; break;
                    case "email": case "uri": AddSan(alt, field, value); hasAlt = true; break;
                    case "ca": ca = true; break;
                    case "path_len": pathLen = value == "-1" ? null : value; break;
                    case "signing_key": usage |= X509KeyUsageFlags.DigitalSignature; break;
                    case "encryption_key": usage |= X509KeyUsageFlags.KeyEncipherment; break;
                    case "cert_signing_key": usage |= X509KeyUsageFlags.KeyCertSign; break;
                    case "crl_signing_key": usage |= X509KeyUsageFlags.CrlSign; break;
                    case "key_agreement": usage |= X509KeyUsageFlags.KeyAgreement; break;
                    case "data_encipherment": usage |= X509KeyUsageFlags.DataEncipherment; break;
                    case "non_repudiation": usage |= X509KeyUsageFlags.NonRepudiation; break;
                    case "tls_www_server": purposes.Add(new Oid(KeyPurposes["serverAuth"])); break;
                    case "tls_www_client": purposes.Add(new Oid(KeyPurposes["clientAuth"])); break;
                    case "code_signing_key": purposes.Add(new Oid(KeyPurposes["codeSigning"])); break;
                    case "email_protection_key": purposes.Add(new Oid(KeyPurposes["emailProtection"])); break;
                    case "time_stamping_key": purposes.Add(new Oid(KeyPurposes["timeStamping"])); break;
                    case "ocsp_signing_key": purposes.Add(new Oid(KeyPurposes["OCSPSigning"])); break;
                    case "key_purpose_oid": purposes.Add(new Oid(ResolveOid(KeyPurposes, value))); break;
                    case "serial": case "expiration_days": case "activation_date": case "expiration_date": break;
                    default: throw new InputError("The certtool template contains an unsupported field. See the supported CSR template fields.");
                }
            }
            if (hasAlt) settings.Extensions.Add(alt.Build());
            if (usage != 0) settings.Extensions.Add(new X509KeyUsageExtension(usage, true));
            if (purposes.Count != 0) settings.Extensions.Add(new X509EnhancedKeyUsageExtension(purposes, false));
            if (ca || pathLen != null) settings.Extensions.Add(BasicConstraints(ca, pathLen, true));
            return settings;
        }

        private static List<(string Name, string Value)> RequireSection(
            Dictionary<string, List<(string Name, string Value)>> sections, string title)
        {
            if (title.Length == 0 || !sections.TryGetValue(title, out var section) || section.Count == 0)
                throw new InputError("The OpenSSL template is missing a required or referenced section.");
            return section;
        }

        private static X500DistinguishedName EncodeSubject(List<(string Name, string Value)> entries)
        {
            if (entries.Count == 0)
                throw new InputError("Enter a subject. For an OpenSSL template use prompt = no, or use subject fields ending in _default.");
            var writer = new AsnWriter(AsnEncodingRules.DER);
            using (writer.PushSequence())
            foreach (var (name, value) in entries)
            {
                int dot = name.IndexOf('.');
                string field = dot >= 0 && dot < name.Length - 1 &&
                    int.TryParse(name[..dot], out _) && !char.IsDigit(name[dot + 1]) ? name[(dot + 1)..] : name;
                string oid = ResolveOid(SubjectOids, field);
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
            if (names.TryGetValue(value, out string oid)) return oid;
            if (value.Length > 2 && char.IsDigit(value[0]) && value[1] == '.')
            {
                new AsnWriter(AsnEncodingRules.DER).WriteObjectIdentifier(value);
                return value;
            }
            throw new InputError("The template contains an unsupported subject field or key purpose.");
        }

        private static X509BasicConstraintsExtension BasicConstraints(bool ca, string path, bool critical)
        {
            int length = 0;
            if (path != null && (!ca || !int.TryParse(path, NumberStyles.None, CultureInfo.InvariantCulture, out length)))
                throw new InputError("A path length requires a CA request and a nonnegative integer.");
            return new X509BasicConstraintsExtension(ca, path != null, length, critical);
        }

        private static void AddSan(SubjectAlternativeNameBuilder builder, string type, string value)
        {
            value = value.Trim();
            if (value.Length == 0) throw new InputError("Every subject alternative name needs a value.");
            switch (type.ToLowerInvariant())
            {
                case "dns": builder.AddDnsName(value); break;
                case "email": builder.AddEmailAddress(value); break;
                case "ip" when IPAddress.TryParse(value, out var ip): builder.AddIpAddress(ip); break;
                case "uri" when Uri.TryCreate(value, UriKind.Absolute, out var uri): builder.AddUri(uri); break;
                default: throw new InputError("Use a valid DNS name, IP address, email address, or absolute URI for subject alternative names.");
            }
        }
    }
}
