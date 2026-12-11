using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;

namespace NetworkTools
{
    public static partial class CertificateTools
    {
        private static readonly Dictionary<string, string> CerttoolSubject = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["cn"] = "CN", ["organization"] = "O", ["unit"] = "OU", ["country"] = "C",
            ["state"] = "ST", ["locality"] = "L", ["uid"] = "UID", ["dc"] = "DC"
        };
        private static readonly Dictionary<string, string> CerttoolSans = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["dns_name"] = "dns", ["ip_address"] = "ip", ["email"] = "email", ["uri"] = "uri"
        };
        private static readonly Dictionary<string, string> CerttoolUsages = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["signing_key"] = "digitalSignature", ["encryption_key"] = "keyEncipherment", ["cert_signing_key"] = "keyCertSign",
            ["crl_signing_key"] = "cRLSign", ["key_agreement"] = "keyAgreement", ["data_encipherment"] = "dataEncipherment",
            ["non_repudiation"] = "nonRepudiation"
        };
        private static readonly Dictionary<string, string> CerttoolPurposes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["tls_www_server"] = "serverAuth", ["tls_www_client"] = "clientAuth", ["code_signing_key"] = "codeSigning",
            ["email_protection_key"] = "emailProtection", ["time_stamping_key"] = "timeStamping", ["ocsp_signing_key"] = "OCSPSigning"
        };
        // certtool passes dn_oid values to GnuTLS as strings, which requires a known DN OID.
        private static readonly HashSet<string> CerttoolDnOids = new HashSet<string>(StringComparer.Ordinal)
        {
            "2.5.4.3", "2.5.4.4", "2.5.4.5", "2.5.4.6", "2.5.4.7", "2.5.4.8", "2.5.4.9", "2.5.4.10", "2.5.4.11",
            "2.5.4.12", "2.5.4.13", "2.5.4.15", "2.5.4.17", "2.5.4.20", "2.5.4.41", "2.5.4.42", "2.5.4.43",
            "2.5.4.44", "2.5.4.46", "2.5.4.65", "0.9.2342.19200300.100.1.1", "0.9.2342.19200300.100.1.25",
            "1.2.840.113549.1.9.1", "1.2.840.113556.1.4.656",
            "1.3.6.1.4.1.311.60.2.1.1", "1.3.6.1.4.1.311.60.2.1.2", "1.3.6.1.4.1.311.60.2.1.3",
            "1.3.6.1.5.5.7.8.5", "1.3.6.1.5.5.7.9.2", "1.3.6.1.5.5.7.9.3", "1.3.6.1.5.5.7.9.4", "1.3.6.1.5.5.7.9.5"
        };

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
                string line = TemplateLine(raw, number, sectioned);
                if (line.Length == 0) continue;
                if (line[0] == '.')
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
                if (sectioned && value.Contains('\\'))
                {
                    var literal = new StringBuilder();
                    for (int i = 0; i < value.Length; i++)
                    {
                        if (value[i] == '\\') i++;
                        literal.Append(value[i]);
                    }
                    value = literal.ToString();
                }
                current.Add((name, value));
            }
            return sections;
        }

        private static string TemplateLine(string raw, int number, bool openssl)
        {
            char quote = '\0';
            string line = raw.Trim();
            if (line.StartsWith(";", StringComparison.Ordinal)) return "";
            for (int i = 0; i < line.Length; i++)
            {
                char character = line[i];
                if (openssl && character == '\\')
                {
                    if (i + 1 == line.Length)
                        throw new InputError($"Template line {number} uses a continuation. Put the value on one line.");
                    if ("\\\"'#$".IndexOf(line[++i]) < 0)
                        throw new InputError($"Template line {number} uses an unsupported escape. Use literal values on one line.");
                    continue;
                }
                if (character == '$')
                    throw new InputError($"Template line {number} uses a variable. Use literal values in a single file.");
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
            if (req.TryGetValue("default_bits", out string bits))
                settings.RsaBits = ParsePathLength(bits, "default_bits");
            if (req.TryGetValue("default_md", out string digest))
                settings.Digest = digest.ToLowerInvariant();
            if (!req.TryGetValue("distinguished_name", out string dnSection))
                throw new InputError("Set distinguished_name in [req] to the subject section.");
            var aliases = new Dictionary<string, string>(SubjectOids, StringComparer.OrdinalIgnoreCase);
            var aliasSection = sections[""].LastOrDefault(pair => pair.Name.Equals("oid_section", StringComparison.OrdinalIgnoreCase)).Value;
            if (aliasSection != null)
            {
                foreach (var (name, value) in RequireSection(sections, aliasSection))
                {
                    if (!aliases.TryAdd(name, ResolveOid(new Dictionary<string, string>(), value)))
                        throw new InputError("The OID section contains a duplicate or reserved name.");
                }
            }
            bool direct = req.TryGetValue("prompt", out string prompt) && prompt.Equals("no", StringComparison.OrdinalIgnoreCase);
            foreach (var (name, value) in RequireSection(sections, dnSection))
                if (value.Length > 0 && (direct || name.EndsWith("_default", StringComparison.OrdinalIgnoreCase)))
                {
                    string field = direct ? name : name[..^8];
                    int dot = field.IndexOf('.');
                    if (dot > 0 && aliases.ContainsKey(field[(dot + 1)..])) field = field[(dot + 1)..];
                    settings.Subject.Add(new RequestValue(ResolveOid(aliases, field), value));
                }
            if (settings.Subject.Count == 0)
                throw new InputError("Enter a subject. Use prompt = no for literal fields, or supply subject fields ending in _default.");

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
                        settings.SanCritical = critical;
                        if (parts.Length == 1 && parts[0].StartsWith("@", StringComparison.Ordinal))
                        {
                            foreach (var (type, data) in RequireSection(sections, parts[0][1..]))
                                settings.San.Add(new RequestValue(type.Split('.')[0], data));
                        }
                        else
                        {
                            foreach (string part in parts)
                            {
                                int colon = part.IndexOf(':');
                                if (colon < 1) throw new InputError("Use DNS, IP, email, or URI values for subjectAltName.");
                                settings.San.Add(new RequestValue(part[..colon].Trim(), part[(colon + 1)..]));
                            }
                        }
                        break;
                    case "keyusage":
                        settings.KeyUsage.AddRange(parts);
                        settings.KeyUsageCritical = critical;
                        break;
                    case "extendedkeyusage":
                        settings.ExtendedKeyUsage.AddRange(parts);
                        settings.ExtendedKeyUsageCritical = critical;
                        break;
                    case "basicconstraints":
                        bool isCa = parts[0].Equals("CA:true", StringComparison.OrdinalIgnoreCase);
                        if (!isCa && !parts[0].Equals("CA:false", StringComparison.OrdinalIgnoreCase))
                            throw new InputError("Use CA:true or CA:false for basicConstraints.");
                        if (parts.Length > 2 || (parts.Length == 2 && (!isCa ||
                            !parts[1].StartsWith("pathlen:", StringComparison.OrdinalIgnoreCase))))
                            throw new InputError("Only CA:true can specify a basicConstraints path length.");
                        settings.Ca = isCa;
                        settings.PathLength = parts.Length == 2 ? ParsePathLength(parts[1][8..].Trim()) : (int?)null;
                        settings.BasicConstraintsCritical = critical;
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
            foreach (var (name, value) in template)
            {
                string field = name.ToLowerInvariant();
                if (CerttoolSubject.TryGetValue(field, out string dn))
                {
                    settings.Subject.Add(new RequestValue(dn, value));
                    continue;
                }
                if (CerttoolSans.TryGetValue(field, out string san))
                {
                    settings.San.Add(new RequestValue(san, value));
                    continue;
                }
                if (CerttoolUsages.TryGetValue(field, out string usage))
                {
                    RequireBareFlag(value);
                    settings.KeyUsage.Add(usage);
                    settings.KeyUsageCritical = true;
                    continue;
                }
                if (CerttoolPurposes.TryGetValue(field, out string purpose))
                {
                    RequireBareFlag(value);
                    settings.ExtendedKeyUsage.Add(purpose);
                    continue;
                }
                switch (field)
                {
                    case "dn_oid":
                        int split = value.IndexOf(' ');
                        if (split < 1) throw new InputError("Write dn_oid as a numeric OID followed by its subject value.");
                        settings.Subject.Add(new RequestValue(value[..split], value[(split + 1)..].TrimStart()));
                        break;
                    case "ca": RequireBareFlag(value); settings.Ca = true; settings.BasicConstraintsCritical = true; break;
                    case "path_len": settings.PathLength = value == "-1" ? (int?)null : ParsePathLength(value); break;
                    case "key_purpose_oid": settings.ExtendedKeyUsage.Add(value); break;
                    case "serial": case "expiration_days": case "activation_date": case "expiration_date": break;
                    default: throw new InputError("The certtool template contains an unsupported field. See the supported CSR template fields.");
                }
            }
            return settings;
        }

        private static void RequireBareFlag(string value)
        {
            if (value.Length != 0) throw new InputError("Write certtool flags on their own line without a value.");
        }

        private static string WriteOpenSslTemplate(RequestSettings settings)
        {
            var aliases = new Dictionary<string, string>();
            var subject = new StringBuilder();
            for (int i = 0; i < settings.Subject.Count; i++)
            {
                var entry = settings.Subject[i];
                string name = entry.Name;
                if (!SubjectOids.ContainsKey(name))
                {
                    if (!aliases.TryGetValue(name, out string alias))
                    {
                        alias = "requestOid" + (aliases.Count + 1);
                        aliases.Add(name, alias);
                    }
                    name = alias;
                }
                subject.AppendLine($"{i + 1}.{name} = {QuoteOpenSsl(entry.Value)}");
            }

            var extensions = new StringBuilder();
            if (settings.San.Count > 0)
                extensions.AppendLine("subjectAltName = " + Critical(settings.SanCritical) + "@names");
            if (settings.KeyUsage.Count > 0)
                extensions.AppendLine("keyUsage = " + Critical(settings.KeyUsageCritical) + string.Join(", ", settings.KeyUsage));
            if (settings.ExtendedKeyUsage.Count > 0)
                extensions.AppendLine("extendedKeyUsage = " + Critical(settings.ExtendedKeyUsageCritical) +
                    string.Join(", ", settings.ExtendedKeyUsage));
            if (settings.Ca.HasValue)
            {
                extensions.Append("basicConstraints = ").Append(Critical(settings.BasicConstraintsCritical))
                    .Append(settings.Ca.Value ? "CA:TRUE" : "CA:FALSE");
                if (settings.PathLength.HasValue) extensions.Append(", pathlen:").Append(settings.PathLength.Value);
                extensions.AppendLine();
            }
            if (settings.Ski.HasValue)
                extensions.AppendLine("subjectKeyIdentifier = " + Critical(settings.Ski.Value) + "hash");

            var output = new StringBuilder();
            if (aliases.Count > 0) output.AppendLine("oid_section = request_oids").AppendLine();
            output.AppendLine("[req]").AppendLine("prompt = no").AppendLine("utf8 = yes")
                .AppendLine("string_mask = utf8only").AppendLine("distinguished_name = subject")
                .AppendLine("default_md = " + settings.Digest).AppendLine("default_bits = " + settings.RsaBits);
            if (extensions.Length > 0) output.AppendLine("req_extensions = extensions");
            output.AppendLine().AppendLine("[subject]").Append(subject);
            if (aliases.Count > 0)
            {
                output.AppendLine().AppendLine("[request_oids]");
                foreach (var pair in aliases) output.AppendLine($"{pair.Value} = {pair.Key}");
            }
            if (extensions.Length > 0) output.AppendLine().AppendLine("[extensions]").Append(extensions);
            if (settings.San.Count > 0)
            {
                output.AppendLine().AppendLine("[names]");
                for (int i = 0; i < settings.San.Count; i++)
                {
                    var entry = settings.San[i];
                    string type = entry.Name == "email" ? "email" : entry.Name.ToUpperInvariant();
                    output.AppendLine($"{type}.{i + 1} = {QuoteOpenSsl(entry.Value)}");
                }
            }
            return output.ToString();
        }

        private static string WriteCerttoolTemplate(RequestSettings settings)
        {
            var unsupported = new List<string>();
            if (settings.Digest != "sha256") unsupported.Add("a custom signing digest");
            if (settings.RsaBits != 2048) unsupported.Add("a custom RSA key size");
            if (settings.SanCritical) unsupported.Add("critical subject alternative names");
            if (settings.ExtendedKeyUsageCritical) unsupported.Add("critical extended key usage");
            if (settings.KeyUsage.Count > 0 && !settings.KeyUsageCritical) unsupported.Add("noncritical key usage");
            foreach (string usage in settings.KeyUsage)
                if (!CerttoolUsages.ContainsValue(usage)) unsupported.Add("key usage " + usage);
            if (settings.Ca == false) unsupported.Add("explicit CA:FALSE basic constraints");
            if (settings.Ca == true && !settings.BasicConstraintsCritical) unsupported.Add("noncritical CA basic constraints");
            if (settings.Ski.HasValue) unsupported.Add("the subject key identifier");
            // certtool stores 128 tokens per repeated field, two per dn_oid entry.
            if (settings.Subject.Count > 64) unsupported.Add("more than 64 subject fields");
            if (settings.San.GroupBy(entry => entry.Name).Any(group => group.Count() > 128))
                unsupported.Add("more than 128 alternative names of one type");
            if (settings.ExtendedKeyUsage.Count > 128) unsupported.Add("more than 128 extended key purposes");
            foreach (string oid in settings.Subject.Select(entry => ResolveOid(SubjectOids, entry.Name)).Distinct())
                if (!CerttoolDnOids.Contains(oid)) unsupported.Add("subject OID " + oid);
            if (settings.Subject.Any(entry => char.IsWhiteSpace(entry.Value[0]) || !CanQuoteCerttool(entry.Value)))
                unsupported.Add("one or more subject values with unsupported quoting");
            if (settings.San.Any(entry => !CanQuoteCerttool(entry.Value)))
                unsupported.Add("one or more alternative names with unsupported quoting");
            if (unsupported.Count > 0)
                throw new InputError("The certtool template cannot represent " + string.Join(", ", unsupported) + ".");

            var output = new StringBuilder();
            foreach (var entry in settings.Subject)
                output.AppendLine($"dn_oid = \"{ResolveOid(SubjectOids, entry.Name)} {entry.Value}\"");
            foreach (var entry in settings.San)
                output.AppendLine($"{CerttoolSans.First(pair => pair.Value == entry.Name).Key} = \"{entry.Value}\"");
            foreach (string usage in settings.KeyUsage)
                output.AppendLine(CerttoolUsages.First(pair => pair.Value == usage).Key);
            foreach (string purpose in settings.ExtendedKeyUsage)
                output.AppendLine("key_purpose_oid = " + ResolveOid(KeyPurposes, purpose));
            if (settings.Ca == true) output.AppendLine("ca");
            if (settings.PathLength.HasValue) output.Append("path_len = ").Append(settings.PathLength.Value).AppendLine();
            return output.ToString();
        }

        private static string Critical(bool critical) => critical ? "critical, " : "";

        private static string QuoteOpenSsl(string value) => "\"" +
            value.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("$", "\\$") + "\"";

        private static bool CanQuoteCerttool(string value) => value.IndexOfAny(new[] { '"', '\\', '$' }) < 0;

        private static List<(string Name, string Value)> RequireSection(
            Dictionary<string, List<(string Name, string Value)>> sections, string title)
        {
            if (title.Length == 0 || !sections.TryGetValue(title, out var section) || section.Count == 0)
                throw new InputError("The OpenSSL template is missing a required or referenced section.");
            return section;
        }

    }
}
