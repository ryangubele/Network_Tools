namespace __NAMESPACE__ {
    public static partial class DiscoveryWire {
        private static bool VlanType(int type) { return type == 0x8100 || type == 0x88a8 || type == 0x9100; }

        internal static readonly int[] CaptureEtherTypes = {
            0x0806, 0x0712, 0x0713, 0x8809, 0x8863, 0x8892, 0x88cc, 0x88d9, 0x88f7, 0x893a
        };

        internal static bool IsDiscoveryEtherType(int type) { return Array.IndexOf(CaptureEtherTypes, type) >= 0; }

        public static string EthernetCaptureFilter(bool ospf) {
            string types = string.Join(" or ", CaptureEtherTypes.Concat(new[] { 0x8100, 0x88a8, 0x9100 })
                .Select(type => "ether[12:2] = 0x" + type.ToString("X4")));
            string ip = "ip proto 88 or ip proto 103 or ip proto 112 or (ip and udp port 67)";
            string ip6 = "ip6 proto 0 or ip6 proto 43 or ip6 proto 51 or ip6 proto 58 or ip6 proto 60 or " +
                "ip6 proto 88 or ip6 proto 103 or ip6 proto 112 or (ip6 and udp port 547)";
            string llc = "(ether[12:2] <= 1500 and (ether[14] = 0x42 or ether[14] = 0xaa or ether[14] = 0xfe))";
            return types + " or " + llc + " or " + ip + " or " + ip6 + (ospf ? " or ip proto 89 or ip6 proto 89" : "");
        }

        private static DiscoveryMessage ReadIpFrame(byte[] bytes, int start, bool v6) {
            int header = v6 ? 40 : 20;
            if (bytes.Length - start < header || (bytes[start] >> 4) != (v6 ? 6 : 4)) return null;
            int end = start + (v6 ? header + Wire.U16(bytes, start + 4) : Wire.U16(bytes, start + 2));
            int next = bytes[start + (v6 ? 6 : 9)], hop = bytes[start + (v6 ? 7 : 8)];
            if (!v6) {
                if ((Wire.U16(bytes, start + 6) & 0x3fff) != 0) return null;
                header = (bytes[start] & 15) * 4;
                if (header < 20) return null;
            }
            int offset = start + header;
            if (end <= offset || end > bytes.Length) return null;
            for (int extensions = 0; v6 && (next == 0 || next == 43 || next == 60 || next == 51); extensions++) {
                if (extensions == 8 || end - offset < 2) return null;
                int size = next == 51 ? (bytes[offset + 1] + 2) * 4 : (bytes[offset + 1] + 1) * 8;
                next = bytes[offset];
                offset += size;
                if (offset >= end) return null;
            }
            int addressOffset = start + (v6 ? 8 : 12), width = v6 ? 16 : 4;
            var source = new IPAddress(Wire.Slice(bytes, addressOffset, width));
            var destination = new IPAddress(Wire.Slice(bytes, addressOffset + width, width));
            DiscoveryMessage entry;
            switch (next) {
                case 17:
                    if (end - offset < 8) return null;
                    int from = Wire.U16(bytes, offset), to = Wire.U16(bytes, offset + 2),
                        length = Wire.U16(bytes, offset + 4);
                    if (length < 8 || length > end - offset) return null;
                    if (!v6 && (from == 67 || to == 67))
                        entry = ReadDhcp4(bytes, offset + 8, offset + length, from, to);
                    else if (v6 && (from == 547 || to == 547))
                        entry = ReadDhcp6(bytes, offset + 8, offset + length, from, to);
                    else return null;
                    if (entry != null) {
                        entry.SourcePort = from;
                        entry.Details["DestinationPort"] = to.ToString();
                    }
                    break;
                case 58: entry = v6 ? ReadNeighborDiscovery(bytes, offset, end, source, (byte)hop) : null; break;
                case 89: entry = ReadOspfHello(Wire.Slice(bytes, offset, end - offset), v6); break;
                case 112: entry = hop == 255 ? ReadRedundancy(bytes, offset, end, v6) : null; break;
                case 103: entry = ReadPim(bytes, offset, end); break;
                case 88: entry = ReadEigrp(bytes, offset, end); break;
                default: return null;
            }
            if (entry == null) return null;
            entry.SourceAddress = source;
            entry.DestinationAddress = destination;
            if (entry.Protocol == "DHCPV4" && entry.ClaimId == null &&
                (!entry.Details.TryGetValue("ClientAddress", out var address) || address != source.ToString()))
                entry.IdentityAddresses = "";
            return entry;
        }

        private static DiscoveryMessage VirtualRouter(string protocol, int family, int group, string mac = null, string addresses = null) {
            var entry = Discovery(protocol, "Advertisement", protocol + " group " + group);
            entry.Details["Group"] = group.ToString();
            if (mac != null) entry.Details["VirtualMac"] = mac;
            if (addresses != null) entry.Details["VirtualAddresses"] = addresses;
            Claim(entry, family + "/" + group, mac, addresses);
            return entry;
        }

        private static DiscoveryMessage ReadRedundancy(byte[] bytes, int start, int end, bool v6) {
            int length = end - start;
            if (length < 8 || (bytes[start] & 15) != 1 || bytes[start + 1] == 0) return null;
            int version = bytes[start] >> 4, group = bytes[start + 1], family = v6 ? 6 : 4;
            if ((version == 1 || version == 2) && bytes[start + 3] == 7 && length == 36) {
                var carp = VirtualRouter("CARP", family, group, "00:00:5E:00:01:" + group.ToString("X2"));
                carp.Details["Version"] = version.ToString();
                carp.Details["AdvertisementBaseSeconds"] = bytes[start + 5].ToString();
                carp.Details["AdvertisementSkew"] = bytes[start + 2].ToString();
                return carp;
            }
            if (version != 3 && (version != 2 || v6 || bytes[start + 4] > 2)) return null;
            int count = bytes[start + 3], width = v6 ? 16 : 4;
            if ((version == 3 && count == 0) || length != 8 + count * width + (version == 2 ? 8 : 0)) return null;
            var addresses = new List<string>();
            for (int i = 0; i < count; i++) addresses.Add(Ip(bytes, start + 8 + i * width, width));
            var entry = VirtualRouter("VRRP", family, group, (v6 ? "00:00:5E:00:02:" : "00:00:5E:00:01:") +
                group.ToString("X2"), string.Join(", ", addresses));
            int interval = version == 3 ? Wire.U16(bytes, start + 4) & 0xfff : bytes[start + 5] * 100;
            int priority = bytes[start + 2];
            entry.TtlSeconds = priority == 0 ? 0 : Seconds((uint)(interval * 4), 100);
            entry.Details["Version"] = version.ToString();
            entry.Details["Priority"] = priority.ToString();
            entry.Details["AdvertisementIntervalCentiseconds"] = interval.ToString();
            return entry;
        }

        private static DiscoveryMessage ReadHsrp(byte[] bytes) {
            if (bytes.Length >= 20 && bytes[0] == 0 && bytes[1] <= 2) {
                int group = bytes[6];
                var entry = VirtualRouter("HSRP", 4, group, "00:00:0C:07:AC:" + group.ToString("X2"), Ip(bytes, 16, 4));
                string[] states = { "Initial", "Learn", "Listen", "", "Speak", "", "", "", "Standby" };
                entry.Details["State"] = bytes[2] == 16 ? "Active" : bytes[2] < states.Length ? states[bytes[2]] : bytes[2].ToString();
                entry.Details["Version"] = "1";
                entry.Details["Priority"] = bytes[5].ToString();
                entry.Details["HelloIntervalSeconds"] = bytes[3].ToString();
                entry.TtlSeconds = bytes[1] == 2 ? 0 : bytes[4];
                entry.Summary = new[] { "Hello", "Coup", "Resign" }[bytes[1]];
                return entry;
            }
            for (int offset = 0; offset + 2 <= bytes.Length;) {
                int type = bytes[offset++], size = bytes[offset++];
                if (size > bytes.Length - offset) return null;
                if (type == 1) {
                    if (size != 28 && size != 40 || bytes[offset] != 2 || bytes[offset + 1] > 2) return null;
                    int family = bytes[offset + 3], group = Wire.U16(bytes, offset + 4);
                    if (group > 4095 || (size == 28 ? family != 4 : family != 6)) return null;
                    string prefix = family == 4 ? "00:00:0C:9F:F" : "00:05:73:A0:0";
                    string digits = group.ToString("X3");
                    var entry = VirtualRouter("HSRP", family, group, prefix + digits[0] + ":" + digits.Substring(1),
                        Ip(bytes, offset + 24, size - 24));
                    entry.Summary = new[] { "Hello", "Coup", "Resign" }[bytes[offset + 1]];
                    entry.Details["Version"] = "2";
                    string[] states = { "Initial", "Learn", "Listen", "Speak", "Standby", "Active" };
                    int state = bytes[offset + 2];
                    entry.Details["State"] = state < states.Length ? states[state] : state.ToString();
                    entry.Details["RouterIdentifier"] = Mac(bytes, offset + 6);
                    entry.Details["Priority"] = Wire.U32(bytes, offset + 12).ToString();
                    entry.Details["HelloIntervalMilliseconds"] = Wire.U32(bytes, offset + 16).ToString();
                    entry.TtlSeconds = bytes[offset + 1] == 2 ? 0 : Seconds(Wire.U32(bytes, offset + 20), 1000);
                    return entry;
                }
                offset += size;
            }
            return null;
        }

        private static DiscoveryMessage ReadGlbp(byte[] bytes) {
            if (bytes.Length < 14 || bytes[0] != 1) return null;
            var macs = new List<string>();
            DiscoveryMessage entry = null;
            for (int offset = 12; offset < bytes.Length;) {
                if (bytes.Length - offset < 2) return null;
                int type = bytes[offset], length = bytes[offset + 1], value = offset + 2;
                if (length < 2 || length > bytes.Length - offset) return null;
                if (type == 1 && length >= 24) {
                    int family = bytes[value + 20], width = bytes[value + 21];
                    if ((family == 1 ? width != 4 : family != 2 || width != 16) || length != 24 + width) return null;
                    entry = VirtualRouter("GLBP", family == 1 ? 4 : 6, Wire.U16(bytes, 2), null, Ip(bytes, value + 22, width));
                    entry.Details["OwnerId"] = Mac(bytes, 6);
                    entry.Details["State"] = bytes[value + 1].ToString();
                    entry.Details["Priority"] = bytes[value + 3].ToString();
                    entry.Details["HelloIntervalMilliseconds"] = Wire.U32(bytes, value + 6).ToString();
                    entry.TtlSeconds = Seconds(Wire.U32(bytes, value + 10), 1000);
                } else if (type == 2 && length >= 20 && macs.Count < 16) {
                    macs.Add(Mac(bytes, value + 12));
                }
                offset += length;
            }
            if (entry != null && macs.Count > 0) entry.Details["VirtualForwarderMacs"] = string.Join(", ", macs);
            return entry;
        }

        private static DiscoveryMessage ReadPim(byte[] bytes, int start, int end) {
            if (end - start < 8 || bytes[start] != 0x20) return null;
            var entry = Discovery("PIM", "Hello");
            for (int i = start + 4; i < end;) {
                if (end - i < 4) return null;
                int type = Wire.U16(bytes, i), length = Wire.U16(bytes, i + 2);
                i += 4;
                if (length > end - i) return null;
                if (type == 1 && length == 2) entry.TtlSeconds = Wire.U16(bytes, i);
                if (type == 19 && length == 4) entry.Details["DesignatedRouterPriority"] = Wire.U32(bytes, i).ToString();
                if (type == 20 && length == 4) entry.Details["GenerationId"] = Wire.U32(bytes, i).ToString("X8");
                i += length;
            }
            if (!entry.TtlSeconds.HasValue) return null;
            if (entry.TtlSeconds.Value == 65535) entry.TtlSeconds = null;
            return entry;
        }

        private static DiscoveryMessage ReadEigrp(byte[] bytes, int start, int end) {
            if (end - start < 20 || bytes[start] != 2 || bytes[start + 1] != 5 || Wire.U32(bytes, start + 12) != 0) return null;
            var entry = Discovery("EIGRP", "Hello");
            entry.Details["AutonomousSystem"] = Wire.U16(bytes, start + 18).ToString();
            entry.Details["VirtualRouterId"] = Wire.U16(bytes, start + 16).ToString();
            for (int i = start + 20; i < end;) {
                if (end - i < 4) return null;
                int type = Wire.U16(bytes, i), length = Wire.U16(bytes, i + 2);
                if (length < 4 || length > end - i) return null;
                if (type == 1 && length == 12) entry.TtlSeconds = Wire.U16(bytes, i + 10);
                if (type == 4 && length == 8)
                    entry.Details["SoftwareVersion"] = bytes[i + 4] + "." + bytes[i + 5];
                i += length;
            }
            return entry.TtlSeconds.HasValue ? entry : null;
        }

        private static DiscoveryMessage ReadLinkTopology(byte[] bytes, int start, int type) {
            switch (type) {
                case 0x8809: return ReadLacp(bytes, start);
                case 0x893a: return ReadIeee1905(bytes, start);
                case 0x88d9: return ReadLltd(bytes, start);
                case 0x8892: return ReadDcp(bytes, start);
                case 0x8863: return ReadPppoe(bytes, start);
                case 0x88f7: return ReadPtp(bytes, start, bytes.Length);
                case 0x0712:
                case 0x0713: return ReadMeraki(bytes, start);
            }
            if (type < 3 || type > 1500 || type > bytes.Length - start) return null;
            int end = start + type;
            if (bytes[start + 2] != 3) return null;
            if (bytes[start] == 0x42 && bytes[start + 1] == 0x42) return ReadStp(bytes, start + 3, end);
            if (bytes[start] == 0xfe && bytes[start + 1] == 0xfe) return ReadIsis(bytes, start + 3, end);
            if (type < 8 || bytes[start] != 0xaa || bytes[start + 1] != 0xaa) return null;
            uint organization = Wire.U32(bytes, start + 2) & 0xffffff;
            int pid = Wire.U16(bytes, start + 6);
            start += 8;
            if (organization == 0x00000c && pid == 0x0111) return ReadUdld(bytes, start, end);
            if (organization == 0x00e02b && pid == 0x00bb) return ReadEdp(bytes, start, end);
            if (organization == 0x00e052 && pid == 0x2000) return ReadFdp(bytes, start, end);
            if (organization == 0x000081 && (pid == 0x01a1 || pid == 0x01a2) && end - start >= 11) {
                var entry = Discovery("SONMP", pid == 0x01a1 ? "FlatNet Hello" : "Segment Hello");
                entry.Details["AdvertisedAddress"] = Ip(bytes, start, 4);
                entry.PortId = Hex(bytes, start + 4, 3);
                entry.Details["ChassisType"] = bytes[start + 7].ToString();
                return entry;
            }
            return null;
        }

        private static DiscoveryMessage ReadStp(byte[] bytes, int start, int end) {
            if (end - start < 4 || Wire.U16(bytes, start) != 0) return null;
            int version = bytes[start + 2], type = bytes[start + 3];
            var entry = Discovery("STP", type == 0x80 ? "Topology change notification" : "BPDU");
            if (version == 0 && type == 0x80) return entry;
            if (end - start < 35 || (version == 0 ? type != 0 : type != 2)) return null;
            entry.Details["Version"] = version.ToString();
            entry.Details["RootId"] = Wire.U16(bytes, start + 5).ToString("X4") + "/" + Mac(bytes, start + 7);
            entry.Details["RootPathCost"] = Wire.U32(bytes, start + 13).ToString();
            entry.Details["BridgeId"] = Wire.U16(bytes, start + 17).ToString("X4") + "/" + Mac(bytes, start + 19);
            entry.PortId = "0x" + Wire.U16(bytes, start + 25).ToString("X4");
            entry.Details["Flags"] = "0x" + bytes[start + 4].ToString("X2");
            entry.TtlSeconds = Seconds((uint)Math.Max(0, Wire.U16(bytes, start + 29) - Wire.U16(bytes, start + 27)), 256);
            return entry;
        }

        private static DiscoveryMessage ReadLacp(byte[] bytes, int start) {
            if (bytes.Length - start < 44 || bytes[start] != 1 || (bytes[start + 1] != 1 && bytes[start + 1] != 2) ||
                Wire.U16(bytes, start + 2) != 0x0114 || Wire.U16(bytes, start + 22) != 0x0214 ||
                bytes[start + 42] != 3 || bytes[start + 43] != 16 || bytes.Length - start < 60) return null;
            var entry = Discovery("LACP", "LACPDU");
            foreach (var actor in new[] { (name: "Actor", offset: start + 4), (name: "Partner", offset: start + 24) }) {
                int i = actor.offset;
                entry.Details[actor.name + "System"] = Mac(bytes, i + 2);
                entry.Details[actor.name + "SystemPriority"] = Wire.U16(bytes, i).ToString();
                entry.Details[actor.name + "Key"] = Wire.U16(bytes, i + 8).ToString();
                entry.Details[actor.name + "Port"] = Wire.U16(bytes, i + 12).ToString();
                entry.Details[actor.name + "State"] = "0x" + bytes[i + 14].ToString("X2");
            }
            entry.PortId = entry.Details["ActorPort"];
            return entry;
        }

        private static DiscoveryMessage ReadIsis(byte[] bytes, int start, int end) {
            if (end - start < 20 || bytes[start] != 0x83 || bytes[start + 2] != 1 ||
                (bytes[start + 3] != 0 && bytes[start + 3] != 6) || bytes[start + 5] != 1) return null;
            int type = bytes[start + 4] & 31, header = type == 17 ? 20 : 27;
            if ((type != 15 && type != 16 && type != 17) || bytes[start + 1] != header ||
                end - start < header || Wire.U16(bytes, start + 17) < header || Wire.U16(bytes, start + 17) > end - start) return null;
            var entry = Discovery("ISIS", type == 17 ? "Point-to-point Hello" : "Level " + (type - 14) + " LAN Hello");
            entry.Details["SystemId"] = Hex(bytes, start + 9, 6);
            entry.Details["CircuitType"] = (bytes[start + 8] & 3).ToString();
            entry.TtlSeconds = Wire.U16(bytes, start + 15);
            if (type != 17) {
                entry.Details["DesignatedSystemId"] = Hex(bytes, start + 20, 7);
                entry.Details["Priority"] = (bytes[start + 19] & 127).ToString();
            }
            return entry;
        }

        private static DiscoveryMessage ReadUdld(byte[] bytes, int start, int end) {
            if (end - start < 4 || bytes[start] >> 5 != 1 || (bytes[start] & 31) < 1 || (bytes[start] & 31) > 3) return null;
            var entry = Discovery("UDLD", new[] { "", "Probe", "Echo", "Flush" }[bytes[start] & 31]);
            for (int i = start + 4; i < end;) {
                if (end - i < 4) return null;
                int type = Wire.U16(bytes, i), length = Wire.U16(bytes, i + 2);
                if (length < 4 || length > end - i) return null;
                if (type == 1) entry.Details["DeviceId"] = Text(bytes, i + 4, length - 4);
                if (type == 2) entry.PortId = Text(bytes, i + 4, length - 4);
                if (type == 6) entry.Name = Text(bytes, i + 4, length - 4);
                if (type == 4 && length == 5) entry.Details["MessageIntervalSeconds"] = bytes[i + 4].ToString();
                if (type == 5 && length == 5) entry.TtlSeconds = bytes[i + 4];
                i += length;
            }
            return entry.Details.ContainsKey("DeviceId") ? entry : null;
        }

        private static DiscoveryMessage ReadEdp(byte[] bytes, int start, int end) {
            if (end - start < 20 || bytes[start] != 1) return null;
            int length = Wire.U16(bytes, start + 2);
            if (length < 20 || length > end - start) return null;
            var entry = Discovery("EDP", "Advertisement");
            entry.Details["ChassisId"] = Wire.U16(bytes, start + 8) == 0
                ? Mac(bytes, start + 10) : Hex(bytes, start + 8, 8);
            for (int i = start + 16; start + length - i >= 4;) {
                if (bytes[i] != 0x99) return null;
                int type = bytes[i + 1], size = Wire.U16(bytes, i + 2);
                if (size < 4 || size > start + length - i) return null;
                if (type == 0) return size == 4 ? entry : null;
                if (type == 1) entry.Name = Text(bytes, i + 4, size - 4);
                if (type == 2 && size >= 20) {
                    entry.PortId = Wire.U16(bytes, i + 4) + "/" + Wire.U16(bytes, i + 6);
                    entry.Details["SoftwareVersion"] = string.Join(".", Wire.Slice(bytes, i + 16, 4));
                }
                i += size;
            }
            return null;
        }

        private static DiscoveryMessage ReadFdp(byte[] bytes, int start, int end) {
            if (end - start < 8 || bytes[start] != 1) return null;
            var entry = Discovery("FDP", "Advertisement");
            entry.TtlSeconds = bytes[start + 1];
            for (int i = start + 4; i < end;) {
                if (end - i < 4) return null;
                int type = Wire.U16(bytes, i), length = Wire.U16(bytes, i + 2);
                if (length < 4 || length > end - i) return null;
                if (type == 1) entry.Name = Text(bytes, i + 4, length - 4);
                if (type == 3) entry.PortId = Text(bytes, i + 4, length - 4);
                if (type == 5) entry.Details["SoftwareVersion"] = Text(bytes, i + 4, length - 4);
                if (type == 6) entry.Details["Platform"] = Text(bytes, i + 4, length - 4);
                i += length;
            }
            return string.IsNullOrEmpty(entry.Name) ? null : entry;
        }

        private static DiscoveryMessage ReadMeraki(byte[] bytes, int start) {
            if (bytes.Length - start < 30) return null;
            var entry = Discovery("MERAKI", "Advertisement");
            for (int i = start + 28; i < bytes.Length;) {
                if (bytes.Length - i < 2) return null;
                int type = bytes[i++], size = bytes[i++];
                if (size > bytes.Length - i) return null;
                if (type == 255) break;
                if (type == 2) entry.Details["DeviceInfo"] = Text(bytes, i, size);
                if (type == 3) entry.Details["NetworkInfo"] = Text(bytes, i, size);
                i += size;
            }
            return entry.Details.Count == 0 ? null : entry;
        }

        private static DiscoveryMessage ReadIeee1905(byte[] bytes, int start) {
            if (bytes.Length - start < 11 || bytes[start] != 0 || bytes[start + 1] != 0 ||
                bytes[start + 6] != 0 || (bytes[start + 7] & 0x80) == 0) return null;
            int type = Wire.U16(bytes, start + 2);
            if (type != 0 && type != 1 && type != 2 && type != 3) return null;
            var entry = Discovery("IEEE1905", new[] { "Topology discovery", "Topology notification", "Query topology", "Topology response" }[type]);
            entry.Details["MessageId"] = Wire.U16(bytes, start + 4).ToString();
            for (int i = start + 8; bytes.Length - i >= 3;) {
                int code = bytes[i], length = Wire.U16(bytes, i + 1);
                i += 3;
                if (length > bytes.Length - i) return null;
                if (code == 0) {
                    if (length != 0 || (type == 0 && (!entry.Details.ContainsKey("AlMac") ||
                        !entry.Details.ContainsKey("InterfaceMac")))) return null;
                    if (entry.Details.TryGetValue("AlMac", out var alMac)) {
                        // One relay can announce multiple abstraction-layer devices.
                        Claim(entry, alMac, alMac);
                    }
                    return entry;
                }
                if ((code == 1 && length == 6) || (type == 3 && code == 3 && length >= 7))
                    entry.Details["AlMac"] = Mac(bytes, i);
                if (code == 2 && length == 6) entry.Details["InterfaceMac"] = Mac(bytes, i);
                i += length;
            }
            return null;
        }

        private static DiscoveryMessage ReadLltd(byte[] bytes, int start) {
            if (bytes.Length - start < 22 || bytes[start] != 1 || bytes[start + 1] > 1 || bytes[start + 2] != 0) return null;
            int op = bytes[start + 3];
            if (op == 0 && Wire.U16(bytes, start + 20) * 6 <= bytes.Length - start - 22)
                return Discovery("LLTD", "Query Discover");
            if (op != 1 || bytes.Length - start < 33) return null;
            var entry = Discovery("LLTD", "Hello");
            string mac = Mac(bytes, start + 10);
            entry.Details["RealSourceMac"] = mac;
            for (int i = start + 32; i < bytes.Length;) {
                int type = bytes[i++];
                if (type == 0) {
                    if (!mac.Equals(Mac(bytes, 6), StringComparison.Ordinal)) Claim(entry, mac, mac);
                    return entry;
                }
                if (i == bytes.Length) return null;
                int length = bytes[i++];
                if (length > bytes.Length - i) return null;
                if (type == 1 && length == 6) entry.Details["HostId"] = Mac(bytes, i);
                if (type == 7 && length == 4) entry.Details["AdvertisedIPv4"] = Ip(bytes, i, 4);
                if (type == 8 && length == 16) entry.Details["AdvertisedIPv6"] = Ip(bytes, i, 16);
                if (type == 15 && length % 2 == 0) entry.Name = Clean(Encoding.Unicode.GetString(bytes, i, length));
                i += length;
            }
            return null;
        }

        private static DiscoveryMessage ReadDcp(byte[] bytes, int start) {
            if (bytes.Length - start < 12) return null;
            int frameId = Wire.U16(bytes, start), service = bytes[start + 2], type = bytes[start + 3];
            bool hello = frameId == 0xfefc && service == 6 && type == 0;
            bool identify = frameId == 0xfeff && service == 5 && type == 1;
            bool query = frameId == 0xfefe && service == 5 && type == 0;
            int length = Wire.U16(bytes, start + 10), end = start + 12 + length;
            if (end > bytes.Length || (!hello && !identify && !query)) return null;
            var entry = Discovery("DCP", hello ? "Hello" : query ? "Query Identify" : "Identify response");
            entry.Details["TransactionId"] = Hex(bytes, start + 4, 4);
            if (query) return entry;
            for (int i = start + 12; i < end;) {
                if (end - i < 4) return null;
                int option = Wire.U16(bytes, i), size = Wire.U16(bytes, i + 2);
                i += 4;
                if (size < 2 || size + (size & 1) > end - i) return null;
                if (option == 0x0202) entry.Name = Text(bytes, i + 2, size - 2);
                if (option == 0x0201) entry.Details["DeviceType"] = Text(bytes, i + 2, size - 2);
                if (option == 0x0203 && size == 6) {
                    entry.Details["VendorId"] = Wire.U16(bytes, i + 2).ToString("X4");
                    entry.Details["DeviceId"] = Wire.U16(bytes, i + 4).ToString("X4");
                }
                if ((option == 0x0102 || option == 0x0103) && size >= 14)
                    entry.Details["AdvertisedIPv4"] = Ip(bytes, i + 2, 4);
                i += size + (size & 1);
            }
            return entry;
        }

        private static DiscoveryMessage ReadPppoe(byte[] bytes, int start) {
            if (bytes.Length - start < 6 || bytes[start] != 0x11) return null;
            int length = Wire.U16(bytes, start + 4), end = start + 6 + length;
            if (end > bytes.Length) return null;
            int code = bytes[start + 1];
            string summary;
            switch (code) {
                case 0x09: summary = "Query PADI"; break;
                case 0x07: summary = "PADO offer"; break;
                case 0x19: summary = "PADR request"; break;
                case 0x65: summary = "PADS confirmation"; break;
                default: return null;
            }
            var entry = Discovery("PPPOE", summary);
            for (int i = start + 6; i < end;) {
                if (end - i < 4) return null;
                int tag = Wire.U16(bytes, i), size = Wire.U16(bytes, i + 2);
                i += 4;
                if (size > end - i) return null;
                if (tag == 0x0102 && code == 0x07) entry.Name = Text(bytes, i, size);
                if (tag == 0x0101) entry.Details["ServiceName"] = Text(bytes, i, size);
                i += size;
            }
            return code == 0x07 && string.IsNullOrEmpty(entry.Name) ? null : entry;
        }

        private static DiscoveryMessage ReadPtp(byte[] bytes, int start, int end) {
            if (end - start < 64 || (bytes[start] & 15) != 11 || (bytes[start + 1] & 15) != 2) return null;
            int length = Wire.U16(bytes, start + 2);
            if (length < 64 || length > end - start) return null;
            var entry = Discovery("PTP", "Announce");
            entry.Details["Domain"] = bytes[start + 4].ToString();
            entry.Details["SourceClockId"] = Hex(bytes, start + 20, 8);
            entry.PortId = Wire.U16(bytes, start + 28).ToString();
            entry.Details["GrandmasterClockId"] = Hex(bytes, start + 53, 8);
            entry.Details["GrandmasterClockClass"] = bytes[start + 48].ToString();
            entry.Details["StepsRemoved"] = Wire.U16(bytes, start + 61).ToString();
            return entry;
        }
    }
}
