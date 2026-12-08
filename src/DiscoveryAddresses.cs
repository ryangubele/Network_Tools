namespace __NAMESPACE__ {
    public static partial class DiscoveryWire {
        private static DiscoveryMessage Discovery(string protocol, string summary, string name = null) {
            return new DiscoveryMessage { Protocol = protocol, Summary = summary, Name = name };
        }

        private static string Ip(byte[] bytes, int offset, int width) {
            return new IPAddress(Wire.Slice(bytes, offset, width)).ToString();
        }

        private static string Hex(byte[] bytes, int offset, int length) {
            return BitConverter.ToString(bytes, offset, length).Replace("-", "");
        }

        private static int Seconds(uint value, int units = 1) {
            return (int)Math.Min(int.MaxValue, Math.Ceiling(value / (double)units));
        }

        private static void Claim(DiscoveryMessage entry, string id, string mac = null, string addresses = null) {
            entry.ClaimId = id;
            entry.IdentityMac = mac;
            entry.IdentityAddresses = addresses;
        }

        private static DiscoveryMessage ReadArp(byte[] bytes, int start) {
            if (bytes.Length - start < 28 || Wire.U16(bytes, start) != 1 || Wire.U16(bytes, start + 2) != 0x0800 ||
                bytes[start + 4] != 6 || bytes[start + 5] != 4) return null;
            int op = Wire.U16(bytes, start + 6);
            byte[] senderMac = Wire.Slice(bytes, start + 8, 6);
            uint sender = Wire.U32(bytes, start + 14), target = Wire.U32(bytes, start + 24);
            if ((op != 1 && op != 2) || !Wire.IsUnicastMac(senderMac) || !Wire.IsUnicast(target) ||
                (sender != 0 && !Wire.IsUnicast(sender)) || (sender == 0 && op != 1)) return null;
            string mac = Mac(bytes, start + 8), targetIp = Wire.Address(target);
            bool sameMac = Match(bytes, 6, senderMac);
            var entry = Discovery("ARP", sender == 0 ? "Address probe" : sender == target ? "Announcement" :
                op == 1 ? "Request" : "Reply");
            entry.Details["SenderHardwareAddress"] = mac;
            entry.Details["SenderProtocolAddress"] = Wire.Address(sender);
            entry.Details["TargetProtocolAddress"] = targetIp;
            if (op == 2) entry.Details["TargetHardwareAddress"] = Mac(bytes, start + 18);
            entry.SourceAddress = new IPAddress(Wire.Slice(bytes, start + 14, 4));
            // ARP answers can be proxies. Only a sender's own request supplies an IP anchor.
            if (sender != 0 && op == 1 && sameMac && !IsVirtualMac(mac)) entry.IdentityMac = mac;
            else Claim(entry, mac + "/" + (sender == 0 ? targetIp : Wire.Address(sender)), mac,
                sender == 0 ? null : Wire.Address(sender));
            return entry;
        }

        private static bool IsVirtualMac(string mac) {
            return mac.StartsWith("00:00:5E:00:01:", StringComparison.Ordinal) ||
                mac.StartsWith("00:00:5E:00:02:", StringComparison.Ordinal) ||
                mac.StartsWith("00:00:0C:07:AC:", StringComparison.Ordinal) ||
                mac.StartsWith("00:00:0C:9F:F", StringComparison.Ordinal) ||
                mac.StartsWith("00:05:73:A0:0", StringComparison.Ordinal) ||
                mac.StartsWith("00:07:B4:00:", StringComparison.Ordinal);
        }

        private static DiscoveryMessage ReadNeighborDiscovery(byte[] bytes, int start, int end,
            IPAddress source, byte hopLimit) {
            if (hopLimit != 255 || end - start < 8 || bytes[start + 1] != 0) return null;
            int type = bytes[start], header;
            string summary;
            switch (type) {
                case 133: header = 8; summary = "Router solicitation"; break;
                case 134: header = 16; summary = "Router advertisement"; break;
                case 135: header = 24; summary = "Neighbor solicitation"; break;
                case 136: header = 24; summary = "Neighbor advertisement"; break;
                default: return null;
            }
            if (end - start < header || source.IsIPv6Multicast || (type == 134 && !source.IsIPv6LinkLocal)) return null;
            var entry = Discovery("NDP", summary);
            string target = null, advertisedMac = null;
            bool unspecified = source.Equals(IPAddress.IPv6Any);
            if (type >= 135) {
                var targetIp = new IPAddress(Wire.Slice(bytes, start + 8, 16));
                if (targetIp.IsIPv6Multicast || targetIp.Equals(IPAddress.IPv6Any) || (unspecified && type == 136)) return null;
                target = targetIp.ToString();
                entry.Details["TargetAddress"] = target;
            }
            if (type == 134) {
                entry.TtlSeconds = Wire.U16(bytes, start + 6);
                entry.Details["RouterLifetimeSeconds"] = entry.TtlSeconds.ToString();
                entry.Details["ManagedAddressConfiguration"] = ((bytes[start + 5] & 0x80) != 0).ToString();
                entry.Details["OtherConfiguration"] = ((bytes[start + 5] & 0x40) != 0).ToString();
            }
            if (type == 136) entry.Details["AdvertisementFlags"] = "0x" + bytes[start + 4].ToString("X2");
            var prefixes = new List<string>();
            for (int option = start + header; option < end;) {
                if (end - option < 2) return null;
                int code = bytes[option], length = bytes[option + 1] * 8;
                if (length == 0 || length > end - option) return null;
                if (code == (type == 136 ? 2 : 1) && length == 8) {
                    if (unspecified || advertisedMac != null) return null;
                    advertisedMac = Mac(bytes, option + 2);
                    entry.Details["AdvertisedLinkLayerAddress"] = advertisedMac;
                } else if (type == 134 && code == 3 && length == 32 && bytes[option + 2] <= 128 && prefixes.Count < 32) {
                    prefixes.Add(Ip(bytes, option + 16, 16) + "/" + bytes[option + 2] +
                        " (valid " + Wire.U32(bytes, option + 4) + "s, preferred " + Wire.U32(bytes, option + 8) +
                        "s, flags 0x" + bytes[option + 3].ToString("X2") + ")");
                }
                option += length;
            }
            if (prefixes.Count > 0) entry.Details["Prefixes"] = string.Join(", ", prefixes);
            string frameMac = Mac(bytes, 6);
            if (unspecified || (type == 136 && (target != source.ToString() || advertisedMac != frameMac)) ||
                IsVirtualMac(advertisedMac ?? frameMac)) {
                if (type == 135 && unspecified) entry.Summary = "Duplicate address detection";
                Claim(entry, (advertisedMac ?? frameMac) + "/" + (target ?? source.ToString()), advertisedMac ?? frameMac,
                    type == 136 ? target : null);
            } else if (advertisedMac == frameMac) entry.IdentityMac = frameMac;
            return entry;
        }

        private static DiscoveryMessage ReadDhcp4(byte[] bytes, int start, int end, int from, int to) {
            if (end - start < 241) return null;
            bool reply = bytes[start] == 2;
            if (reply ? from != 67 || (to != 68 && to != 67) : to != 67 || (from != 68 && from != 67)) return null;
            var message = Message.DecodePayload(bytes, start, end, reply, true);
            if (message == null || !Wire.IsUnicastMac(message.ClientMac) || message.Type > 8 ||
                reply != (message.Type == 2 || message.Type == 5 || message.Type == 6)) return null;
            uint relay = Wire.U32(bytes, start + 24);
            string mac = Mac(message.ClientMac, 0);
            var entry = Discovery("DHCPV4", Message.TypeName(message.Type));
            entry.Details["ClientHardwareAddress"] = mac;
            entry.Details["TransactionId"] = message.Id.ToString("X8");
            if (relay != 0) entry.Details["RelayAddress"] = Wire.Address(relay);
            if (message.ClientAddress != 0) entry.Details["ClientAddress"] = Wire.Address(message.ClientAddress);
            if (message.Address != 0) entry.Details["OfferedAddress"] = Wire.Address(message.Address);
            if (message.Server != 0) entry.Details["ServerIdentifier"] = Wire.Address(message.Server);
            if (message.Integer(50) != 0) entry.Details["RequestedAddress"] = Wire.Address(message.Integer(50));
            if (message.Options.TryGetValue(51, out var lease) && lease.Length == 4) {
                uint duration = Wire.U32(lease, 0);
                entry.Details["LeaseSeconds"] = duration.ToString();
                if (message.Type == 5 && duration != uint.MaxValue) entry.TtlSeconds = Seconds(duration);
            }
            if (message.Options.TryGetValue(12, out var host)) entry.Name = Text(host, 0, Math.Min(host.Length, 255));
            if (message.Options.TryGetValue(60, out var vendor))
                entry.Details["VendorClass"] = Text(vendor, 0, Math.Min(vendor.Length, 255));
            if (message.Options.TryGetValue(61, out var clientId) && clientId.Length <= 255)
                entry.Details["ClientIdentifier"] = Hex(clientId, 0, clientId.Length);
            if (message.Options.TryGetValue(55, out var parameters) && parameters.Length <= 255)
                entry.Details["ParameterRequestList"] = string.Join(", ", parameters);
            if (!reply && relay == 0 && from == 68 && Match(bytes, 6, message.ClientMac) && !IsVirtualMac(mac)) {
                entry.IdentityMac = mac;
            } else {
                Claim(entry, (relay != 0 ? Wire.Address(relay) + "/" : "") + mac, mac,
                    message.Address == 0 ? null : Wire.Address(message.Address));
            }
            return entry;
        }

        private static string UncompressedDnsName(byte[] bytes, int start, int end) {
            if (end - start > 255) return null;
            var labels = new List<string>();
            for (int i = start; i < end;) {
                int length = bytes[i++];
                if (length == 0) return i == end ? string.Join(".", labels) : null;
                if (length > 63 || length > end - i) return null;
                labels.Add(Text(bytes, i, length));
                i += length;
            }
            return null;
        }

        private static DiscoveryMessage ReadDhcp6(byte[] bytes, int start, int end, int from, int to) {
            string relayLink = null, relayPeer = null;
            for (int depth = 0; end - start >= 34 && (bytes[start] == 12 || bytes[start] == 13); depth++) {
                if (from != 547 || to != 547 || depth == 8 || bytes[start + 1] > 32) return null;
                relayLink = Ip(bytes, start + 2, 16);
                relayPeer = Ip(bytes, start + 18, 16);
                if (!ReadDhcp6Options(bytes, start + 34, end, out var relay) ||
                    !relay.TryGetValue(9, out var message) || message.Count != 1) return null;
                start = message[0].offset;
                end = start + message[0].length;
            }
            string[] types = { "", "Solicit", "Advertise", "Request", "Confirm", "Renew", "Rebind", "Reply",
                "Release", "Decline", "Reconfigure", "Information-request" };
            if (end - start < 4 || bytes[start] == 0 || bytes[start] >= types.Length ||
                !ReadDhcp6Options(bytes, start + 4, end, out var options)) return null;
            int type = bytes[start];
            bool server = type == 2 || type == 7 || type == 10;
            if (relayLink == null && (server ? from != 547 || to != 546 : from != 546 || to != 547)) return null;
            var entry = Discovery("DHCPV6", types[type]);
            entry.Details["TransactionId"] = Hex(bytes, start + 1, 3);
            string client = null;
            foreach (int code in new[] { 1, 2 }) {
                if (!options.TryGetValue(code, out var ids)) continue;
                if (ids.Count != 1 || ids[0].length < 3 || ids[0].length > 130) return null;
                string id = Hex(bytes, ids[0].offset, ids[0].length);
                entry.Details[code == 1 ? "ClientDuid" : "ServerDuid"] = id;
                if (code == 1) client = id;
            }
            if (server && !entry.Details.ContainsKey("ServerDuid")) return null;
            if (options.TryGetValue(39, out var fqdns) && fqdns.Count == 1 && fqdns[0].length > 1) {
                var fqdn = fqdns[0];
                entry.Name = UncompressedDnsName(bytes, fqdn.offset + 1, fqdn.offset + fqdn.length);
            }
            var addresses = new List<string>();
            var assigned = new List<string>();
            uint maxLifetime = 0;
            foreach (int iaCode in new[] { 3, 4, 25 }) {
                if (!options.TryGetValue(iaCode, out var associations)) continue;
                foreach (var ia in associations.Take(16)) {
                    int header = iaCode == 4 ? 4 : 12;
                    int iaEnd = ia.offset + ia.length;
                    if (ia.length < header || !ReadDhcp6Options(bytes, ia.offset + header, iaEnd, out var nested)) return null;
                    if (nested.TryGetValue(5, out var iaAddresses)) {
                        foreach (var address in iaAddresses.Take(16)) {
                            if (address.length < 24) return null;
                            string ip = Ip(bytes, address.offset, 16);
                            uint lifetime = Wire.U32(bytes, address.offset + 20);
                            addresses.Add(ip + " (valid " + lifetime + "s)");
                            if (type == 7 && assigned.Count < 32) {
                                assigned.Add(ip);
                                maxLifetime = Math.Max(maxLifetime, lifetime);
                            }
                        }
                    }
                    if (nested.TryGetValue(26, out var iaPrefixes)) {
                        var prefixes = new List<string>();
                        foreach (var prefix in iaPrefixes.Take(16)) {
                            if (prefix.length < 25 || bytes[prefix.offset + 8] > 128) return null;
                            prefixes.Add(Ip(bytes, prefix.offset + 9, 16) + "/" + bytes[prefix.offset + 8]);
                        }
                        entry.Details["DelegatedPrefixes"] = string.Join(", ", prefixes);
                    }
                }
            }
            if (addresses.Count > 0) entry.Details[server ? "AssignedAddresses" : "RequestedAddresses"] = string.Join(", ", addresses.Take(32));
            if (relayLink != null) {
                entry.Details["RelayLinkAddress"] = relayLink;
                entry.Details["RelayPeerAddress"] = relayPeer;
            }
            if (relayLink != null || (server && client != null)) {
                Claim(entry, (relayLink == null ? "" : relayLink + "/" + relayPeer + "/") +
                    (client ?? entry.Details.GetValueOrDefault("ServerDuid") ?? "anonymous"), null, string.Join(", ", assigned));
                if (assigned.Count > 0 && maxLifetime != uint.MaxValue) entry.TtlSeconds = Seconds(maxLifetime);
            }
            return entry;
        }

        private static bool ReadDhcp6Options(byte[] bytes, int start, int end,
            out Dictionary<int, List<(int offset, int length)>> options) {
            options = new Dictionary<int, List<(int, int)>>();
            for (int i = start, count = 0; i < end; count++) {
                if (end - i < 4 || count == 256) return false;
                int code = Wire.U16(bytes, i), length = Wire.U16(bytes, i + 2);
                i += 4;
                if (length > end - i) return false;
                if (!options.TryGetValue(code, out var values)) options[code] = values = new List<(int, int)>();
                values.Add((i, length));
                i += length;
            }
            return true;
        }
    }
}
