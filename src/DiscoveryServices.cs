namespace __NAMESPACE__ {
    public static partial class DiscoveryWire {
        private static int Le16(byte[] bytes, int offset) { return bytes[offset] | (bytes[offset + 1] << 8); }
        private static uint Le32(byte[] bytes, int offset) { return (uint)Le16(bytes, offset) | ((uint)Le16(bytes, offset + 2) << 16); }
        private static int U24(byte[] bytes, int offset) { return (bytes[offset] << 16) | Wire.U16(bytes, offset + 1); }

        private static string FixedText(byte[] bytes, int start, int length) {
            int zero = Array.IndexOf(bytes, (byte)0, start, length);
            return Text(bytes, start, zero < 0 ? length : zero - start);
        }

        public static DiscoveryMessage ReadService(string protocol, byte[] bytes, int port) {
            if (bytes == null || bytes.Length > 8192) return null;
            switch (protocol) {
                case "HSRP": return ReadHsrp(bytes);
                case "GLBP": return ReadGlbp(bytes);
                case "BACNET": return ReadBacnet(bytes);
                case "ENIP": return ReadEnip(bytes);
                case "GVCP": return ReadGvcp(bytes);
                case "ADP": return ReadAdp(bytes);
                case "ARTNET": return ReadArtNet(bytes);
                case "SACN": return ReadSacn(bytes);
                case "SAP": return ReadSap(bytes);
                case "PTP": return ReadPtp(bytes, 0, bytes.Length);
                case "BLUOS": return ReadBluOs(bytes);
                case "ROON": return ReadRoon(bytes);
                case "STEAM": return ReadSteam(bytes);
                case "COAP": return ReadCoap(bytes, port == 5683);
                case "KASA": return ReadKasa(bytes, port);
                case "RTPS": return ReadRtps(bytes);
                case "SOMEIP": return ReadSomeIp(bytes);
                case "DOIP": return ReadDoip(bytes);
                case "SLP": return ReadSlp(bytes);
                case "ALLJOYN": return ReadAllJoyn(bytes);
                default: return null;
            }
        }

        private static bool BacnetValue(byte[] bytes, ref int offset, int tag, out uint value) {
            value = 0;
            if (offset >= bytes.Length) return false;
            int header = bytes[offset++], length = header & 7;
            if ((header >> 3) != (tag << 1) || length < 1 || length > 4 || length > bytes.Length - offset ||
                (tag == 12 && length != 4)) return false;
            for (int i = 0; i < length; i++) value = (value << 8) | bytes[offset++];
            return true;
        }

        private static DiscoveryMessage ReadBacnet(byte[] bytes) {
            if (bytes.Length < 8 || bytes[0] != 0x81 || Wire.U16(bytes, 2) != bytes.Length) return null;
            int func = bytes[1], i = func == 4 ? 10 : 4;
            if ((func != 4 && func != 10 && func != 11) || bytes.Length - i < 4 || bytes[i++] != 1) return null;
            int control = bytes[i++];
            if ((control & 0x80) != 0) return null;
            string remote = null;
            if ((control & 0x20) != 0) {
                if (bytes.Length - i < 3) return null;
                i += 3 + bytes[i + 2];
            }
            if ((control & 8) != 0) {
                if (bytes.Length - i < 3) return null;
                int length = bytes[i + 2];
                if (length == 0 || bytes.Length - i < 3 + length) return null;
                remote = Wire.U16(bytes, i) + "/" + Hex(bytes, i + 3, length);
                i += 3 + length;
            }
            if ((control & 0x20) != 0) i++;
            if (bytes.Length - i < 2 || bytes[i++] != 0x10) return null;
            int service = bytes[i++];
            if (service == 8) return Discovery("BACNET", "Query Who-Is");
            if (service != 0 || !BacnetValue(bytes, ref i, 12, out uint objectId) || objectId >> 22 != 8 ||
                !BacnetValue(bytes, ref i, 2, out uint apdu) || !BacnetValue(bytes, ref i, 9, out uint segmentation) ||
                !BacnetValue(bytes, ref i, 2, out uint vendor) || i != bytes.Length || segmentation > 3 || vendor > 65535) return null;
            uint device = objectId & 0x3fffff;
            var entry = Discovery("BACNET", "I-Am", "BACnet device " + device);
            entry.Details["DeviceInstance"] = device.ToString();
            entry.Details["VendorId"] = vendor.ToString();
            entry.Details["MaxApdu"] = apdu.ToString();
            entry.Details["Segmentation"] = segmentation.ToString();
            string forwarded = func == 4 ? Ip(bytes, 4, 4) : null;
            if (forwarded != null) {
                entry.Details["ForwardedOriginAddress"] = forwarded;
                entry.Details["ForwardedOriginPort"] = Wire.U16(bytes, 8).ToString();
            }
            if (remote != null) entry.Details["BacnetSource"] = remote;
            if (forwarded != null || remote != null) Claim(entry, device + "/" + remote, null, remote == null ? forwarded : null);
            return entry;
        }

        private static DiscoveryMessage ReadEnip(byte[] bytes) {
            if (bytes.Length < 24 || Le16(bytes, 0) != 0x63 || Le16(bytes, 2) != bytes.Length - 24 ||
                Le32(bytes, 4) != 0 || Le32(bytes, 8) != 0 || Le32(bytes, 20) != 0) return null;
            if (bytes.Length == 24) return Discovery("ENIP", "Query ListIdentity");
            if (bytes.Length < 26) return null;
            var entry = Discovery("ENIP", "ListIdentity reply");
            bool found = false;
            int count = Le16(bytes, 24), i = 26;
            for (int item = 0; item < count; item++) {
                if (bytes.Length - i < 4) return null;
                int type = Le16(bytes, i), size = Le16(bytes, i + 2);
                i += 4;
                if (size > bytes.Length - i) return null;
                if (type == 12 && !found) {
                    if (size < 34 || Le16(bytes, i) != 1 || Wire.U16(bytes, i + 2) != 2 ||
                        bytes[i + 32] > size - 34) return null;
                    found = true;
                    entry.Name = Text(bytes, i + 33, bytes[i + 32]);
                    entry.Details["AdvertisedIPv4"] = Ip(bytes, i + 6, 4);
                    entry.Details["AdvertisedPort"] = Wire.U16(bytes, i + 4).ToString();
                    entry.Details["VendorId"] = Le16(bytes, i + 18).ToString();
                    entry.Details["DeviceType"] = Le16(bytes, i + 20).ToString();
                    entry.Details["ProductCode"] = Le16(bytes, i + 22).ToString();
                    entry.Details["Revision"] = bytes[i + 24] + "." + bytes[i + 25];
                    entry.Details["SerialNumber"] = Le32(bytes, i + 28).ToString("X8");
                }
                i += size;
            }
            return found && i == bytes.Length ? entry : null;
        }

        private static DiscoveryMessage ReadGvcp(byte[] bytes) {
            if (bytes.Length < 8 || Wire.U16(bytes, 4) != bytes.Length - 8) return null;
            int command = Wire.U16(bytes, 2);
            if (command == 2 && bytes[0] == 0x42 && bytes.Length == 8) return Discovery("GVCP", "Query Discovery");
            if (command != 3 || Wire.U16(bytes, 0) != 0 || bytes.Length < 256) return null;
            var entry = Discovery("GVCP", "Discovery reply", FixedText(bytes, 240, 16));
            entry.Details["AdvertisedMac"] = Mac(bytes, 18);
            entry.Details["AdvertisedIPv4"] = Ip(bytes, 44, 4);
            if (Wire.IsUnicastMac(Wire.Slice(bytes, 18, 6))) entry.IdentityMac = entry.Details["AdvertisedMac"];
            entry.IdentityAddresses = Wire.IsUnicast(Wire.U32(bytes, 44)) ? entry.Details["AdvertisedIPv4"] : "";
            entry.Details["Manufacturer"] = FixedText(bytes, 80, 32);
            entry.Details["Model"] = FixedText(bytes, 112, 32);
            entry.Details["DeviceVersion"] = FixedText(bytes, 144, 32);
            entry.Details["SerialNumber"] = FixedText(bytes, 224, 16);
            if (string.IsNullOrEmpty(entry.Name)) entry.Name = entry.Details["Model"];
            return entry;
        }

        private static DiscoveryMessage ReadAdp(byte[] bytes) {
            if (bytes.Length < 10 || Wire.U16(bytes, 0) != 1) return null;
            int type = Wire.U16(bytes, 2);
            DiscoveryMessage entry;
            if (type == 1 && bytes.Length >= 12 && Wire.IsUnicastMac(Wire.Slice(bytes, 6, 6))) {
                entry = Discovery("ADP", "Query controller discovery");
                entry.Details["AccessPointMac"] = Mac(bytes, 6);
            } else if (type == 2 && Wire.IsUnicast(Wire.U32(bytes, 6))) {
                entry = Discovery("ADP", "Controller discovery reply");
                entry.Details["AdvertisedControllerAddress"] = Ip(bytes, 6, 4);
            } else return null;
            entry.Details["TransactionId"] = Wire.U16(bytes, 4).ToString();
            return entry;
        }

        private static DiscoveryMessage ReadArtNet(byte[] bytes) {
            if (bytes.Length < 10 || !Match(bytes, 0, Encoding.ASCII.GetBytes("Art-Net\0"))) return null;
            int opcode = Le16(bytes, 8);
            if (opcode == 0x2000 && bytes.Length >= 14 && Wire.U16(bytes, 10) >= 14) return Discovery("ARTNET", "Query ArtPoll");
            if (opcode != 0x2100 || bytes.Length < 207) return null;
            string shortName = FixedText(bytes, 26, 18), longName = FixedText(bytes, 44, 64);
            var entry = Discovery("ARTNET", "ArtPollReply", string.IsNullOrEmpty(longName) ? shortName : longName);
            entry.Details["ShortName"] = shortName;
            entry.Details["AdvertisedIPv4"] = Ip(bytes, 10, 4);
            entry.Details["FirmwareVersion"] = Wire.U16(bytes, 16).ToString();
            entry.Details["OemCode"] = Wire.U16(bytes, 20).ToString("X4");
            entry.Details["PortCount"] = Wire.U16(bytes, 172).ToString();
            int network = ((bytes[18] & 127) << 8) | ((bytes[19] & 15) << 4);
            var ports = new List<string>();
            for (int i = 0; i < Math.Min(4, (int)Wire.U16(bytes, 172)); i++) {
                int flags = bytes[174 + i];
                if ((flags & 0x40) != 0) ports.Add("in " + (i + 1) + "=" + (network | (bytes[186 + i] & 15)));
                if ((flags & 0x80) != 0) ports.Add("out " + (i + 1) + "=" + (network | (bytes[190 + i] & 15)));
            }
            if (ports.Count > 0) entry.Details["PortAddresses"] = string.Join(", ", ports);
            if (bytes.Length >= 207) entry.Details["AdvertisedMac"] = Mac(bytes, 201);
            return entry;
        }

        private static bool AcnLength(byte[] bytes, int start) {
            int flags = Wire.U16(bytes, start);
            return (flags >> 12) == 7 && (flags & 0xfff) == bytes.Length - start;
        }

        private static DiscoveryMessage ReadSacn(byte[] bytes) {
            if (bytes.Length < 120 || Wire.U32(bytes, 0) != 0x00100000 ||
                !Match(bytes, 4, Encoding.ASCII.GetBytes("ASC-E1.17\0\0\0")) ||
                !AcnLength(bytes, 16) || Wire.U32(bytes, 18) != 8 ||
                !AcnLength(bytes, 38) || Wire.U32(bytes, 40) != 2 ||
                !AcnLength(bytes, 112) || Wire.U32(bytes, 114) != 1 ||
                bytes[118] > bytes[119] || (bytes.Length - 120) % 2 != 0 || bytes.Length > 1144) return null;
            var entry = Discovery("SACN", "Universe discovery", FixedText(bytes, 44, 64));
            string cid = Hex(bytes, 22, 16);
            entry.Details["Cid"] = cid;
            entry.Details["Page"] = bytes[118].ToString();
            entry.Details["LastPage"] = bytes[119].ToString();
            var universes = new List<ushort>();
            for (int i = 120; i < bytes.Length; i += 2) {
                ushort universe = Wire.U16(bytes, i);
                if (universe == 0 || universe > 63999 || (universes.Count > 0 && universes[universes.Count - 1] >= universe)) return null;
                universes.Add(universe);
            }
            entry.Details["Universes"] = string.Join(", ", universes);
            Claim(entry, cid);
            entry.TtlSeconds = 20;
            return entry;
        }

        private static DiscoveryMessage ReadSap(byte[] bytes) {
            if (bytes.Length < 9 || bytes[0] >> 5 != 1 || (bytes[0] & 3) != 0) return null;
            int width = (bytes[0] & 16) != 0 ? 16 : 4;
            int i = 4 + width + bytes[1] * 4;
            if (bytes.Length - i < 3) return null;
            if (bytes[i] != (byte)'v' || bytes[i + 1] != (byte)'=') {
                byte[] content = Encoding.ASCII.GetBytes("application/sdp\0");
                if (!Match(bytes, i, content)) return null;
                i += content.Length;
            }
            if (bytes.Length - i < 3 || bytes[i] != 'v' || bytes[i + 1] != '=' || bytes[i + 2] != '0') return null;
            bool deletion = (bytes[0] & 4) != 0;
            var entry = Discovery("SAP", deletion ? "Session deletion" : "Session announcement");
            foreach (string line in Encoding.UTF8.GetString(bytes, i, bytes.Length - i).Split('\n')) {
                if (line.StartsWith("s=", StringComparison.Ordinal)) entry.Name = Clean(line.Substring(2, Math.Min(256, line.Length - 2)));
                if (line.StartsWith("c=", StringComparison.Ordinal)) entry.Details["Connection"] = Clean(line.Substring(2, Math.Min(256, line.Length - 2)));
            }
            if (string.IsNullOrEmpty(entry.Name)) return null;
            string origin = Ip(bytes, 4, width), id = Wire.U16(bytes, 2).ToString("X4");
            entry.Details["SessionOrigin"] = origin;
            entry.Details["MessageIdHash"] = id;
            if (deletion) entry.TtlSeconds = 0;
            Claim(entry, origin + "/" + id);
            return entry;
        }

        private static DiscoveryMessage ReadBluOs(byte[] bytes) {
            if (bytes.Length < 9 || bytes[0] != 6 || bytes[5] != 1 || !Match(bytes, 1, Encoding.ASCII.GetBytes("LSDP"))) return null;
            var entry = Discovery("BLUOS", "LSDP announcement");
            bool announcement = false;
            for (int i = 6; i < bytes.Length;) {
                int length = bytes[i], end = i + length;
                if (length < 3 || end > bytes.Length) return null;
                int type = bytes[i + 1], cursor = i + 2;
                i = end;
                if (type != 'A' && type != 'D') continue;
                int idLength = bytes[cursor++];
                if (idLength == 0 || idLength > end - cursor) return null;
                string id = Hex(bytes, cursor, idLength);
                cursor += idLength;
                entry.Details["NodeId"] = id;
                Claim(entry, id);
                if (type == 'D') {
                    entry.Summary = "LSDP deletion";
                    entry.TtlSeconds = 0;
                    return entry;
                }
                if (cursor >= end) return null;
                int addressLength = bytes[cursor++];
                if ((addressLength != 4 && addressLength != 16) || addressLength >= end - cursor) return null;
                entry.Details["AdvertisedAddress"] = Ip(bytes, cursor, addressLength);
                cursor += addressLength;
                int records = bytes[cursor++];
                var classes = new List<int>();
                for (int record = 0; record < records; record++) {
                    if (end - cursor < 3) return null;
                    classes.Add(Wire.U16(bytes, cursor));
                    int count = bytes[cursor + 2];
                    cursor += 3;
                    for (int field = 0; field < count; field++) {
                        if (!ReadString8(bytes, ref cursor, end, out string key) ||
                            !ReadString8(bytes, ref cursor, end, out string value)) return null;
                        if (key == "name") entry.Name = value;
                        if (key == "model") entry.Details["Model"] = value;
                        if (key == "port") entry.Details["AdvertisedPort"] = value;
                    }
                }
                if (cursor != end) return null;
                entry.Details["Classes"] = string.Join(", ", classes);
                announcement = true;
                break;
            }
            if (announcement) return entry;
            return bytes.Length == 11 && bytes[6] == 5 && (bytes[7] == 'Q' || bytes[7] == 'R') && bytes[8] == 1
                ? Discovery("BLUOS", "Query LSDP") : null;
        }

        private static bool ReadString8(byte[] bytes, ref int offset, int end, out string value) {
            value = null;
            if (offset >= end) return false;
            int length = bytes[offset++];
            if (length > end - offset) return false;
            value = Text(bytes, offset, length);
            offset += length;
            return true;
        }

        private static DiscoveryMessage ReadRoon(byte[] bytes) {
            if (bytes.Length < 6 || !Match(bytes, 0, Encoding.ASCII.GetBytes("SOOD")) || bytes[4] != 2 ||
                (bytes[5] != 'Q' && bytes[5] != 'R')) return null;
            var entry = Discovery("ROON", bytes[5] == 'Q' ? "Query SOOD" : "SOOD reply");
            var fields = new Dictionary<string, string>(StringComparer.Ordinal);
            for (int i = 6; i < bytes.Length;) {
                if (!ReadString8(bytes, ref i, bytes.Length, out string key) || key.Length == 0 || bytes.Length - i < 2) return null;
                int length = Wire.U16(bytes, i);
                i += 2;
                if (length == 65535) continue;
                if (length > bytes.Length - i) return null;
                if (length <= 256) fields[key] = Text(bytes, i, length);
                i += length;
            }
            if (!fields.TryGetValue("query_service_id", out string query) && !fields.ContainsKey("service_id")) return null;
            if (query != null) entry.Details["QueryServiceId"] = query;
            foreach (var field in new[] { ("service_id", "ServiceId"), ("unique_id", "ApplicationId"), ("version", "Version"),
                ("http_port", "HttpPort"), ("name", "Name"), ("display_name", "DisplayName"), ("_replyaddr", "AdvertisedAddress"),
                ("_replyport", "AdvertisedPort") }) {
                if (fields.TryGetValue(field.Item1, out string value)) entry.Details[field.Item2] = value;
            }
            entry.Name = fields.GetValueOrDefault("display_name") ?? fields.GetValueOrDefault("name");
            if (fields.TryGetValue("_replyaddr", out var address) && bytes[5] == 'R')
                Claim(entry, fields.GetValueOrDefault("unique_id") ?? address, null, address);
            return entry;
        }

        private static bool Varint(byte[] bytes, ref int offset, int end, out ulong value) {
            value = 0;
            for (int shift = 0; shift <= 63 && offset < end; shift += 7) {
                byte next = bytes[offset++];
                if (shift == 63 && next > 1) return false;
                value |= (ulong)(next & 127) << shift;
                if (next <= 127) return true;
            }
            return false;
        }

        private static bool Protobuf(byte[] bytes, int start, int end, Action<int, int, ulong, int, int> read) {
            for (int i = start; i < end;) {
                if (!Varint(bytes, ref i, end, out ulong tag) || tag < 8 || tag > uint.MaxValue) return false;
                int type = (int)(tag & 7), length = 0;
                ulong value = 0;
                switch (type) {
                    case 0: if (!Varint(bytes, ref i, end, out value)) return false; break;
                    case 1: length = 8; break;
                    case 2:
                        if (!Varint(bytes, ref i, end, out ulong size) || size > (ulong)(end - i)) return false;
                        length = (int)size;
                        break;
                    case 5: length = 4; break;
                    default: return false;
                }
                if (length > end - i) return false;
                read((int)(tag >> 3), type, value, i, length);
                i += length;
            }
            return true;
        }

        private static DiscoveryMessage ReadSteam(byte[] bytes) {
            if (bytes.Length < 16 || Wire.U32(bytes, 0) != uint.MaxValue || Wire.U32(bytes, 4) != 0x214c5fa0) return null;
            uint header = Le32(bytes, 8);
            if (header > bytes.Length - 16) return null;
            int body = 16 + (int)header;
            if (Le32(bytes, body - 4) != bytes.Length - body) return null;
            ulong kind = 0;
            if (!Protobuf(bytes, 12, body - 4, (field, type, value, i, size) => {
                if (field == 2 && type == 0) kind = value;
            }) || kind > 1) return null;
            if (kind == 0) return Discovery("STEAM", "Query Remote Play");
            var entry = Discovery("STEAM", "Remote Play status");
            if (!Protobuf(bytes, body, bytes.Length, (field, type, value, i, size) => {
                if (field == 4 && type == 2 && size <= 255) entry.Name = Text(bytes, i, size);
                if (type != 0) return;
                if (field == 3 && value <= 65535) entry.Details["ConnectPort"] = value.ToString();
                if (field == 6) entry.Details["EnabledServices"] = "0x" + value.ToString("X");
                if (field == 23) entry.Details["SupportedServices"] = "0x" + value.ToString("X");
                if (field == 25) entry.Details["SteamVersion"] = value.ToString();
            })) return null;
            return string.IsNullOrEmpty(entry.Name) && entry.Details.Count == 0 ? null : entry;
        }

        private static DiscoveryMessage ReadDoip(byte[] bytes) {
            if (bytes.Length < 8 || (bytes[0] ^ bytes[1]) != 255 || Wire.U32(bytes, 4) != bytes.Length - 8) return null;
            int type = Wire.U16(bytes, 2);
            if (type == 1 && bytes.Length == 8 && (bytes[0] == 255 || bytes[0] >= 2 && bytes[0] <= 4))
                return Discovery("DOIP", "Query vehicle identification");
            if (type != 4 || bytes[0] < 2 || bytes[0] > 4 || (bytes.Length != 40 && bytes.Length != 41)) return null;
            int address = Wire.U16(bytes, 25);
            var entry = Discovery("DOIP", "Vehicle identification", "DoIP entity " + address.ToString("X4"));
            entry.Details["LogicalAddress"] = address.ToString("X4");
            entry.Details["EntityId"] = Hex(bytes, 27, 6);
            entry.Details["GroupId"] = Hex(bytes, 33, 6);
            entry.Details["FurtherAction"] = bytes[39].ToString("X2");
            return entry;
        }

        private static int CoapOption(byte[] bytes, int nibble, ref int i) {
            if (nibble < 13) return nibble;
            if (nibble == 13 && i < bytes.Length) return 13 + bytes[i++];
            if (nibble != 14 || bytes.Length - i < 2) return -1;
            i += 2;
            return 269 + Wire.U16(bytes, i - 2);
        }

        private static DiscoveryMessage ReadCoap(byte[] bytes, bool standardPort) {
            if (bytes.Length < 4 || bytes[0] >> 6 != 1 || (bytes[0] & 15) > 8) return null;
            int i = 4 + (bytes[0] & 15), number = 0, format = -1;
            if (i > bytes.Length) return null;
            var path = new List<string>();
            string shelly = null;
            while (i < bytes.Length && bytes[i] != 255) {
                int option = bytes[i++];
                int delta = CoapOption(bytes, option >> 4, ref i), length = CoapOption(bytes, option & 15, ref i);
                if (delta < 0 || length < 0 || length > bytes.Length - i || (number += delta) > 65535) return null;
                if (number == 11 && length <= 64 && path.Count < 8) path.Add(Text(bytes, i, length));
                if (number == 12 && length <= 2) format = length == 2 ? Wire.U16(bytes, i) : length == 1 ? bytes[i] : 0;
                if (number == 3332 && length <= 50) shelly = Text(bytes, i, length);
                i += length;
            }
            if (i < bytes.Length) i++;
            string resource = "/" + string.Join("/", path);
            if (shelly != null && resource == "/cit/s" && bytes[1] == 30 && i < bytes.Length) {
                string[] id = shelly.Split('#');
                if (id.Length != 3 || id.Any(string.IsNullOrEmpty) || !byte.TryParse(id[2], out _)) return null;
                var entry = Discovery("COAP", "Shelly CoIoT announcement", id[0]);
                entry.Details["ShellyModel"] = id[0];
                entry.Details["DeviceId"] = id[1];
                entry.Details["CoIoTVersion"] = id[2];
                return entry;
            }
            if (!standardPort) return null;
            if (bytes[1] == 1 && resource == "/.well-known/core") return Discovery("COAP", "Query CoRE resources");
            if (bytes[1] != 69 || format != 40 || i >= bytes.Length || bytes[i] != '<') return null;
            var response = Discovery("COAP", "CoRE resource links");
            response.Details["ResourceLinks"] = Text(bytes, i, Math.Min(2048, bytes.Length - i));
            return response;
        }

        private static DiscoveryMessage ReadKasa(byte[] bytes, int port) {
            int offset;
            byte[] json = bytes;
            if (bytes.Length == 16 && port == 20002 && Wire.U32(bytes, 0) == 0x02000001 &&
                Wire.U32(bytes, 4) == 0 && Wire.U32(bytes, 8) == 0) return Discovery("KASA", "Query device discovery");
            if (port == 9999) {
                if (bytes.Length < 8) return null;
                json = new byte[bytes.Length];
                int key = 171;
                for (int i = 0; i < bytes.Length; i++) {
                    json[i] = (byte)(key ^ bytes[i]);
                    key = bytes[i];
                }
                offset = 0;
            } else if (port == 20002 && bytes.Length > 16 && bytes[0] == 2 && bytes[1] == 0 &&
                Wire.U16(bytes, 2) == 1 && Wire.U16(bytes, 4) == bytes.Length - 16) offset = 16;
            else return null;
            if (json[offset] != '{') return null;
            try {
                using var doc = System.Text.Json.JsonDocument.Parse(new ReadOnlyMemory<byte>(json, offset, json.Length - offset),
                    new System.Text.Json.JsonDocumentOptions { MaxDepth = 16 });
                var value = doc.RootElement;
                if (value.ValueKind != System.Text.Json.JsonValueKind.Object) return null;
                if (port == 9999) {
                    if (!value.TryGetProperty("system", out value) || value.ValueKind != System.Text.Json.JsonValueKind.Object ||
                        !value.TryGetProperty("get_sysinfo", out value) || value.ValueKind != System.Text.Json.JsonValueKind.Object) return null;
                    if (!value.EnumerateObject().Any()) return Discovery("KASA", "Query device discovery");
                } else if (!value.TryGetProperty("result", out value) || value.ValueKind != System.Text.Json.JsonValueKind.Object)
                    return null;
                var entry = Discovery("KASA", "Device discovery reply");
                foreach (var field in new[] { ("device_type", "DeviceType"), ("mic_type", "DeviceType"), ("type", "DeviceType"),
                    ("device_model", "Model"), ("model", "Model"), ("alias", "Alias"), ("mac", "AdvertisedMac"),
                    ("ip", "AdvertisedIPv4"), ("hw_ver", "HardwareVersion") }) {
                    if (value.TryGetProperty(field.Item1, out var property) && property.ValueKind == System.Text.Json.JsonValueKind.String) {
                        string data = property.GetString();
                        if (data.Length <= 255) entry.Details[field.Item2] = Clean(data);
                    }
                }
                entry.Name = entry.Details.GetValueOrDefault("Alias") ?? entry.Details.GetValueOrDefault("Model");
                return entry.Details.ContainsKey("Model") || entry.Details.ContainsKey("DeviceType") ? entry : null;
            } catch (System.Text.Json.JsonException) { return null; }
        }

        private static DiscoveryMessage ReadRtps(byte[] bytes) {
            if (bytes.Length < 44 || Wire.U32(bytes, 0) != 0x52545053 || bytes[4] != 2) return null;
            for (int i = 20; bytes.Length - i >= 4;) {
                int kind = bytes[i], flags = bytes[i + 1], start = i + 4;
                bool little = (flags & 1) != 0;
                int size = little ? Le16(bytes, i + 2) : Wire.U16(bytes, i + 2);
                int end = size == 0 ? bytes.Length : start + size;
                if (end > bytes.Length) return null;
                if (kind == 0x15 && end - start >= 24 && (flags & 4) != 0 &&
                    Wire.U32(bytes, start + 8) == 0x000100c2) {
                    int inline = start + 4 + (little ? Le16(bytes, start + 2) : Wire.U16(bytes, start + 2));
                    if (inline < start + 20 || end - inline < 4) return null;
                    if ((flags & 2) != 0) {
                        if (!ReadRtpsParameters(bytes, ref inline, end, little, null)) return null;
                    }
                    if (end - inline < 4) return null;
                    int encoding = Wire.U16(bytes, inline);
                    if (encoding != 2 && encoding != 3) return null;
                    string guid = Hex(bytes, 8, 12) + "000001C1";
                    var entry = Discovery("RTPS", "SPDP participant");
                    entry.Details["ParticipantGuid"] = guid;
                    entry.Details["VendorId"] = Hex(bytes, 6, 2);
                    inline += 4;
                    if (!ReadRtpsParameters(bytes, ref inline, end, encoding == 3, entry)) return null;
                    Claim(entry, entry.Details["ParticipantGuid"]);
                    return entry;
                }
                i = end;
            }
            return null;
        }

        private static bool ReadRtpsParameters(byte[] bytes, ref int offset, int end, bool little, DiscoveryMessage entry) {
            var locators = new List<string>();
            while (end - offset >= 4) {
                int id = little ? Le16(bytes, offset) : Wire.U16(bytes, offset);
                int size = little ? Le16(bytes, offset + 2) : Wire.U16(bytes, offset + 2);
                int i = offset + 4;
                if (size % 4 != 0 || size > end - i) return false;
                offset = i + size;
                if (id == 1) {
                    if (entry != null && locators.Count > 0) entry.Details["AdvertisedLocators"] = string.Join(", ", locators);
                    return size == 0;
                }
                if (entry == null) continue;
                if (id == 0x50 && size == 16) entry.Details["ParticipantGuid"] = Hex(bytes, i, 16);
                if (id == 2 && size == 8) {
                    uint seconds = little ? Le32(bytes, i) : Wire.U32(bytes, i);
                    if (seconds < int.MaxValue) entry.TtlSeconds = (int)seconds;
                }
                if ((id == 0x31 || id == 0x32 || id == 0x33 || id == 0x48) && size == 24 && locators.Count < 32) {
                    uint kind = little ? Le32(bytes, i) : Wire.U32(bytes, i);
                    uint port = little ? Le32(bytes, i + 4) : Wire.U32(bytes, i + 4);
                    if (kind == 1 || kind == 2) locators.Add((kind == 1 ? Ip(bytes, i + 20, 4) :
                        "[" + Ip(bytes, i + 8, 16) + "]") + ":" + port);
                }
            }
            return false;
        }

        private static DiscoveryMessage ReadSomeIp(byte[] bytes) {
            if (bytes.Length < 28 || Wire.U32(bytes, 0) != 0xffff8100 || Wire.U32(bytes, 4) != bytes.Length - 8 ||
                Wire.U32(bytes, 12) != 0x01010200) return null;
            uint entryLength = Wire.U32(bytes, 20);
            if (entryLength == 0 || entryLength % 16 != 0 || entryLength > bytes.Length - 28) return null;
            int optionStart = 24 + (int)entryLength;
            if (Wire.U32(bytes, optionStart) != bytes.Length - optionStart - 4) return null;
            var options = new List<string>();
            for (int i = optionStart + 4; i < bytes.Length;) {
                if (bytes.Length - i < 4) return null;
                int size = Wire.U16(bytes, i), type = bytes[i + 2];
                if (size < 1 || size + 3 > bytes.Length - i) return null;
                int width = type == 4 && size == 9 ? 4 : type == 6 && size == 21 ? 16 : 0;
                string endpoint = null;
                if (width > 0) {
                    int transport = bytes[i + 5 + width];
                    if (transport == 6 || transport == 17)
                        endpoint = (transport == 6 ? "TCP " : "UDP ") + (width == 4 ? Ip(bytes, i + 4, 4) :
                            "[" + Ip(bytes, i + 4, 16) + "]") + ":" + Wire.U16(bytes, i + 6 + width);
                }
                options.Add(endpoint);
                i += size + 3;
            }
            var offers = new List<string>();
            var queries = new List<string>();
            int lifetime = 0;
            for (int i = 24; i < optionStart; i += 16) {
                if (bytes[i] > 1) continue;
                string id = Hex(bytes, i + 4, 2) + "/" + Hex(bytes, i + 6, 2);
                if (bytes[i] == 0) {
                    if (queries.Count < 64) queries.Add(id);
                    continue;
                }
                var endpoints = new List<string>();
                for (int run = 0; run < 2; run++) {
                    int first = bytes[i + 1 + run], count = (bytes[i + 3] >> (run == 0 ? 4 : 0)) & 15;
                    if (count == 0) continue;
                    if (first + count > options.Count) return null;
                    for (int index = first; index < first + count; index++) {
                        if (options[index] != null) endpoints.Add(options[index]);
                    }
                }
                int ttl = U24(bytes, i + 9);
                lifetime = Math.Max(lifetime, ttl);
                if (offers.Count < 64) offers.Add(id + " v" + bytes[i + 8] + "." + Wire.U32(bytes, i + 12) +
                    " (TTL " + ttl + "s)" + (endpoints.Count == 0 ? "" : " " + string.Join(", ", endpoints)));
            }
            if (offers.Count == 0 && queries.Count == 0) return null;
            var entry = Discovery("SOMEIP", offers.Count == 0 ? "Query FindService" : "Service offers");
            if (offers.Count > 0) {
                entry.Details["Offers"] = string.Join("; ", offers);
                if (lifetime != 0xffffff) entry.TtlSeconds = lifetime;
            }
            if (queries.Count > 0) entry.Details["FindServices"] = string.Join(", ", queries);
            return entry;
        }

        private static bool SlpString(byte[] bytes, ref int i, int end, out string value) {
            value = null;
            if (end - i < 2) return false;
            int size = Wire.U16(bytes, i);
            i += 2;
            if (size > end - i) return false;
            value = Text(bytes, i, Math.Min(2048, size));
            i += size;
            return true;
        }

        private static bool SlpAuth(byte[] bytes, ref int i, int end) {
            if (i >= end) return false;
            int blocks = bytes[i++];
            for (int block = 0; block < blocks; block++) {
                if (end - i < 10) return false;
                int length = Wire.U16(bytes, i + 2);
                if (length < 10 || length > end - i) return false;
                i += length;
            }
            return true;
        }

        private static DiscoveryMessage ReadSlp(byte[] bytes) {
            if (bytes.Length < 14 || bytes[0] != 2 || U24(bytes, 2) != bytes.Length) return null;
            int extension = U24(bytes, 7), end = extension == 0 ? bytes.Length : extension;
            int i = 14 + Wire.U16(bytes, 12);
            if (i > end || end > bytes.Length || (extension != 0 && bytes.Length - extension < 5)) return null;
            var entry = Discovery("SLP", "Service reply");
            entry.Details["TransactionId"] = Wire.U16(bytes, 10).ToString();
            switch (bytes[1]) {
                case 1:
                    if (!SlpString(bytes, ref i, end, out _) || !SlpString(bytes, ref i, end, out string service) ||
                        !service.StartsWith("service:", StringComparison.OrdinalIgnoreCase) ||
                        !SlpString(bytes, ref i, end, out string scope) ||
                        !SlpString(bytes, ref i, end, out _) || !SlpString(bytes, ref i, end, out _) || i != end) return null;
                    entry.Summary = "Query service";
                    entry.Details["ServiceType"] = service;
                    if (!string.IsNullOrEmpty(scope)) entry.Details["Scopes"] = scope;
                    break;
                case 2:
                    if (end - i < 4 || Wire.U16(bytes, i) != 0) return null;
                    int count = Wire.U16(bytes, i + 2), maxTtl = 0;
                    i += 4;
                    var urls = new List<string>();
                    for (int url = 0; url < count; url++) {
                        if (end - i < 3 || bytes[i] != 0) return null;
                        maxTtl = Math.Max(maxTtl, Wire.U16(bytes, i + 1));
                        i += 3;
                        if (!SlpString(bytes, ref i, end, out string location) || !SlpAuth(bytes, ref i, end)) return null;
                        if (urls.Count < 32) urls.Add(location);
                    }
                    if (urls.Count == 0 || i != end) return null;
                    entry.Details["ServiceUrls"] = string.Join(", ", urls);
                    entry.TtlSeconds = maxTtl;
                    break;
                case 7:
                    if (end - i < 2 || Wire.U16(bytes, i) != 0) return null;
                    i += 2;
                    if (!SlpString(bytes, ref i, end, out string attributes) || !SlpAuth(bytes, ref i, end) || i != end) return null;
                    entry.Summary = "Attribute reply";
                    entry.Details["Attributes"] = attributes;
                    break;
                case 8:
                case 11:
                    bool directory = bytes[1] == 8;
                    if (directory) {
                        if (end - i < 6 || Wire.U16(bytes, i) != 0) return null;
                        uint boot = Wire.U32(bytes, i + 2);
                        entry.Details["BootTimestamp"] = boot.ToString();
                        if (boot == 0) entry.TtlSeconds = 0;
                        i += 6;
                    }
                    if (!SlpString(bytes, ref i, end, out string agent) || !SlpString(bytes, ref i, end, out string scopes) ||
                        !SlpString(bytes, ref i, end, out string attrs) || (directory && !SlpString(bytes, ref i, end, out _)) ||
                        !SlpAuth(bytes, ref i, end) || i != end) return null;
                    entry.Summary = directory ? "Directory agent advertisement" : "Service agent advertisement";
                    entry.Details["ServiceUrls"] = agent;
                    entry.Details["Scopes"] = scopes;
                    if (!string.IsNullOrEmpty(attrs)) entry.Details["Attributes"] = attrs;
                    break;
                default: return null;
            }
            return entry;
        }

        private static DiscoveryMessage ReadAllJoyn(byte[] bytes) {
            if (bytes.Length < 6 || bytes[0] >> 4 > 1 || (bytes[0] & 15) > 1 || (bytes[1] == 0 && bytes[2] == 0)) return null;
            int version = bytes[0] & 15, i = 4;
            var names = new List<string>();
            var endpoints = new List<string>();
            for (int n = 0; n < bytes[1]; n++) {
                if (bytes.Length - i < 2 || bytes[i] >> 6 != 2) return null;
                int count = bytes[i + 1];
                i += 2;
                for (int name = 0; name < count; name++) {
                    if (!ReadString8(bytes, ref i, bytes.Length, out var value)) return null;
                    if (bytes[2] == 0 && names.Count < 32) names.Add(value);
                }
            }
            for (int n = 0; n < bytes[2]; n++) {
                if (bytes.Length - i < 4 || bytes[i] >> 6 != 1) return null;
                int flags = bytes[i], count = bytes[i + 1], port = Wire.U16(bytes, i + 2);
                i += 4;
                if (version == 0) {
                    for (int bit = 3; bit >= 2; bit--) {
                        if ((flags & (1 << bit)) == 0) continue;
                        int width = bit == 3 ? 4 : 16;
                        if (bytes.Length - i < width) return null;
                        if (endpoints.Count < 32) endpoints.Add((width == 4 ? Ip(bytes, i, width) : "[" + Ip(bytes, i, width) + "]") + ":" + port);
                        i += width;
                    }
                } else {
                    for (int bit = 3; bit >= 0; bit--) {
                        if ((flags & (1 << bit)) == 0) continue;
                        int width = bit >= 2 ? 4 : 16;
                        if (bytes.Length - i < width + 2) return null;
                        if (endpoints.Count < 32) endpoints.Add((bit % 2 == 1 ? "TCP " : "UDP ") +
                            (width == 4 ? Ip(bytes, i, width) : "[" + Ip(bytes, i, width) + "]") +
                            ":" + Wire.U16(bytes, i + width));
                        i += width + 2;
                    }
                }
                if ((flags & 0x20) != 0 && !ReadString8(bytes, ref i, bytes.Length, out _)) return null;
                for (int name = 0; name < count; name++) {
                    if (!ReadString8(bytes, ref i, bytes.Length, out var value)) return null;
                    if (names.Count < 32) names.Add(value);
                }
            }
            if (i != bytes.Length) return null;
            var entry = Discovery("ALLJOYN", bytes[2] == 0 ? "Query Who-Has" : "Is-At advertisement");
            if (bytes[2] > 0 && bytes[3] != 255) entry.TtlSeconds = bytes[3];
            entry.Details["BusNames"] = string.Join(", ", names);
            if (endpoints.Count > 0) entry.Details["AdvertisedEndpoints"] = string.Join(", ", endpoints);
            return entry;
        }
    }
}
