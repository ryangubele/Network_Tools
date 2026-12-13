namespace NetworkTools
{
    using System;
    using System.Globalization;
    using System.Linq;
    using System.Net;
    using System.Net.NetworkInformation;
    using System.Net.Sockets;
    using System.Runtime.InteropServices;
    using System.Text.RegularExpressions;

    public static class StrictNetworkInput
    {
        private static readonly Regex Decimal = new Regex(@"\A[0-9]+\z");
        private static readonly Regex NumericEnding = new Regex(@"\A(?:[0-9]+|0[xX][0-9a-fA-F]+)\z");
        private static readonly Regex UriAuthority = new Regex(@"\A[a-zA-Z][a-zA-Z0-9+.-]*://([^/?#\\]*)");

        // A null result is a validated hostname. An invalid value always throws.
        public static IPAddress Parse(string value, string field, bool allowHostname = false,
            bool ipv4Only = false, bool allowScope = true)
        {
            value = (value ?? "").Trim();
            if (!ipv4Only && value.IndexOf(':') >= 0)
                return ParseIPv6(value, field, allowScope, allowHostname);

            var bytes = ParseOctets(value, out bool leadingZeros);
            if (bytes != null)
            {
                var address = new IPAddress(bytes);
                if (leadingZeros) throw LeadingZerosError(field, value, address.ToString());
                return address;
            }
            if (!allowHostname)
            {
                string lastLabel = value.TrimEnd('.').Split('.').Last();
                string family = ipv4Only || NumericEnding.IsMatch(lastLabel) ? "IPv4" : "IPv4 or IPv6";
                throw AddressError(field, value, family, false);
            }
            Hostname(value, field);
            return null;
        }

        private static byte[] ParseOctets(string dotted, out bool leadingZeros)
        {
            leadingZeros = false;
            string[] parts = dotted.Split('.');
            if (parts.Length != 4) return null;

            var octets = new byte[4];
            for (int i = 0; i < parts.Length; i++)
            {
                string part = parts[i];
                if (!Decimal.IsMatch(part)) return null;
                string significant = part.TrimStart('0');
                if (significant.Length > 3 ||
                    (significant.Length > 0 && !byte.TryParse(significant, NumberStyles.None, CultureInfo.InvariantCulture, out octets[i])))
                    return null;
                leadingZeros |= part.Length > 1 && part[0] == '0';
            }
            return octets;
        }

        private static IPAddress ParseIPv6(string value, string field, bool allowScope, bool allowHostname)
        {
            bool bracketed = value.StartsWith("[", StringComparison.Ordinal) && value.EndsWith("]", StringComparison.Ordinal);
            string literal = bracketed ? value.Substring(1, value.Length - 2) : value;
            int zoneStart = literal.IndexOf('%');
            string address = zoneStart < 0 ? literal : literal.Substring(0, zoneStart);
            string scope = zoneStart < 0 ? null : literal.Substring(zoneStart + 1);
            bool leadingZeros = false;
            if (address.IndexOf('.') >= 0)
            {
                int lastColon = address.LastIndexOf(':') + 1;
                var octets = ParseOctets(address.Substring(lastColon), out leadingZeros);
                if (octets == null)
                    throw AddressError(field, value, "IPv6", allowHostname);
                address = address.Substring(0, lastColon) + new IPAddress(octets);
            }
            if (!Regex.IsMatch(address, @"\A[0-9a-fA-F:.]+\z") ||
                !IPAddress.TryParse(address, out var ip) || ip.AddressFamily != AddressFamily.InterNetworkV6)
                throw AddressError(field, value, "IPv6", allowHostname);

            if (scope != null && !allowScope)
                throw new FormatException($"{field} '{value}' has an IPv6 scope ID, which is not supported here. Use an unscoped IPv6 address.");
            if (scope != null && ip.IsIPv4MappedToIPv6)
                throw new FormatException($"{field} '{value}' has a scope ID on an IPv4-mapped address. Use the unscoped address.");
            if (leadingZeros)
            {
                string corrected = address + (scope == null ? "" : "%" + scope);
                if (bracketed) corrected = "[" + corrected + "]";
                throw LeadingZerosError(field, value, corrected);
            }
            if (scope == null) return ip;
            if (uint.TryParse(scope, NumberStyles.None, CultureInfo.InvariantCulture, out uint index))
            {
                ip.ScopeId = index;
                return ip;
            }
            if (scope.Length != 0 && scope.IndexOfAny(new[] { '%', '[', ']', '/' }) < 0)
            {
                var comparison = RuntimeInformation.IsOSPlatform(OSPlatform.Windows) ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
                foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if ((!adapter.Name.Equals(scope, comparison) && !adapter.Id.Equals(scope, comparison)) ||
                        !adapter.Supports(NetworkInterfaceComponent.IPv6)) continue;
                    var properties = adapter.GetIPProperties().GetIPv6Properties();
                    if (properties == null) continue;
                    ip.ScopeId = properties.Index;
                    return ip;
                }
            }
            throw new FormatException($"{field} '{value}' has an unknown or invalid IPv6 scope ID. Use a local interface name or numeric interface index after '%'.");
        }

        public static string Hostname(string value, string field)
        {
            value = (value ?? "").Trim();
            string name = value.Replace('\u3002', '.').Replace('\uff0e', '.').Replace('\uff61', '.');
            if (name.EndsWith(".", StringComparison.Ordinal)) name = name.Substring(0, name.Length - 1);
            string[] labels = name.Split('.');
            if (NumericEnding.IsMatch(labels[labels.Length - 1]))
                throw AddressError(field, value, "IPv4", true);
            for (int i = 0; i < labels.Length; i++)
            {
                string label = labels[i];
                if (label.Length == 0)
                    throw new FormatException($"{field} '{value}' has an empty label. Use one dot between labels, as in example.com.");
                if (label.Length > 63)
                    throw new FormatException($"{field} '{value}' has a label longer than 63 characters. Shorten the label.");
                if (label.Any(c => char.IsWhiteSpace(c) || char.IsControl(c) || "/\\%[]:@?#".IndexOf(c) >= 0))
                    throw new FormatException($"{field} '{value}' is not a valid hostname. Enter a name such as example.com.");
                if (label.Any(c => c > 127))
                {
                    try { labels[i] = new IdnMapping().GetAscii(label); }
                    catch (ArgumentException)
                    {
                        throw new FormatException($"{field} '{value}' has an invalid internationalized label. Use valid IDN or punycode labels of up to 63 characters.");
                    }
                }
            }
            if (NumericEnding.IsMatch(labels[labels.Length - 1]))
                throw AddressError(field, value, "IPv4", true);
            name = string.Join(".", labels);
            if (name.Length > 253)
                throw new FormatException($"{field} '{value}' is longer than 253 characters. Shorten the hostname.");
            return name;
        }

        // Validate the original authority because Uri can normalize shorthand before exposing Host.
        public static Uri ParseUri(string value, string field)
        {
            var match = UriAuthority.Match(value);
            string host = null;
            if (match.Success)
            {
                string authority = match.Groups[1].Value;
                authority = authority.Substring(authority.LastIndexOf('@') + 1);
                int end = authority.StartsWith("[", StringComparison.Ordinal) ? authority.IndexOf(']') + 1 : authority.IndexOf(':');
                host = end > 0 ? authority.Substring(0, end) : authority;
                if (host.Length != 0) Parse(host, field, allowHostname: true, allowScope: false);
            }
            if (!Uri.TryCreate(value, UriKind.Absolute, out var uri))
                throw new FormatException($"{field} '{value}' is not a valid absolute URI. Use a scheme such as https://.");
            if (string.IsNullOrEmpty(host) && (uri.Scheme == "https" || uri.Scheme == "http" ||
                match.Success && uri.Host.Length != 0))
                throw new FormatException($"{field} '{value}' has an invalid host or authority. Use a URI such as https://example.com/.");
            return uri;
        }

        private static FormatException AddressError(string field, string value, string family, bool allowHostname)
        {
            string address = family == "IPv6" ? "IPv6 notation such as 2001:db8::1" : "four decimal octets such as 192.0.2.10";
            if (family == "IPv4 or IPv6") address += " or IPv6 notation such as 2001:db8::1";
            string alternative = allowHostname ? " or hostname" : "";
            string example = allowHostname ? ", or a DNS name such as example.com" : "";
            return new FormatException($"{field} '{value}' is not a valid {family} address{alternative}. Use {address}{example}.");
        }

        private static FormatException LeadingZerosError(string field, string value, string corrected)
        {
            var error = new FormatException($"{field} '{value}' has leading zeros, which are ambiguous. Did you mean {corrected}?");
            error.Data["InputValue"] = value;
            error.Data["Suggestion"] = corrected;
            return error;
        }
    }
}
