#region DHCPv4

$script:DhcpClientSource = @'
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace __NAMESPACE__ {



    public sealed class WindowsSocketLink : DhcpLink {
        private static readonly object RegistryGate = new object();
        private static readonly Dictionary<(uint, object), AdapterSockets> Registry = new Dictionary<(uint, object), AdapterSockets>();
        private readonly IPAddress local;
        private readonly Func<IPAddress, Tuple<IDisposable, Func<byte[]>>> openRelay;
        private readonly (uint, object) registryKey;
        private readonly Queue<byte[]> frames = new Queue<byte[]>();
        private AdapterSockets sockets;
        private ulong clientKey;

        public WindowsSocketLink(IPAddress local) : this(local, null, null) { }

        public WindowsSocketLink(IPAddress local, Func<IPAddress, Tuple<IDisposable, Func<byte[]>>> openRelay, object grant) {
            this.local = local;
            this.openRelay = openRelay;
            SourceAddress = Wire.U32(local.GetAddressBytes(), 0);
            registryKey = (SourceAddress, grant);
        }

        public override uint SourceAddress { get; }
        public override bool HasEthernetHeader { get { return false; } }

        public override bool IsHostAddress(uint address) {
            return address == SourceAddress || Wire.IsHostAddress(address);
        }

        private static ulong ClientKey(byte[] bytes, int offset) {
            return ((ulong)Wire.U32(bytes, offset) << 16) | Wire.U16(bytes, offset + 4);
        }

        public override void Register(byte[] mac) {
            clientKey = ClientKey(mac, 0);
            lock (RegistryGate) {
                if (!Registry.TryGetValue(registryKey, out var endpoint)) {
                    endpoint = new AdapterSockets(local, openRelay);
                    Registry.Add(registryKey, endpoint);
                }
                lock (endpoint.Gate) endpoint.Clients.Add(clientKey, frames);
                sockets = endpoint;
            }
        }

        public override byte[] Receive() {
            lock (sockets.Gate) {
                sockets.DrainRelay();
                if (sockets.Failure != null) {
                    string message = openRelay != null ? sockets.Failure.Message : "Windows stopped receiving DHCP replies on " + local +
                        ". Check that the adapter is connected and still has this IPv4 address, then retry.";
                    throw new DhcpTransportException(message, sockets.Failure);
                }
                return frames.Count == 0 ? null : frames.Dequeue();
            }
        }

        public override void Send(byte[] frame) {
            var payload = Wire.Slice(frame, 42, frame.Length - 42);
            var destination = new IPEndPoint(new IPAddress(Wire.Slice(frame, 30, 4)), 67);
            lock (sockets.Gate) {
                try { sockets.Sender.SendTo(payload, destination); }
                catch (SocketException ex) {
                    throw new DhcpTransportException("Windows could not send a DHCP packet from " + local + " to " + destination.Address +
                        ". Check that the adapter is connected and can reach that network, then retry.", ex);
                }
            }
        }

        public override void Dispose() {
            lock (RegistryGate) {
                var endpoint = sockets;
                if (endpoint == null) return;
                sockets = null;
                lock (endpoint.Gate) endpoint.Clients.Remove(clientKey);
                if (endpoint.Clients.Count == 0) {
                    Registry.Remove(registryKey);
                    endpoint.Dispose();
                }
            }
        }

        private sealed class AdapterSockets : IDisposable {
            internal readonly object Gate = new object();
            internal readonly Dictionary<ulong, Queue<byte[]>> Clients = new Dictionary<ulong, Queue<byte[]>>();
            internal readonly Socket Sender;
            internal Exception Failure;
            private readonly WindowsDhcpReplyCapture receiver;
            private readonly Tuple<IDisposable, Func<byte[]>> relay;
            private readonly Thread reader;
            private volatile bool stopping;

            internal AdapterSockets(IPAddress local, Func<IPAddress, Tuple<IDisposable, Func<byte[]>>> openRelay) {
                try {
                    if (openRelay == null) receiver = new WindowsDhcpReplyCapture(local);
                    else relay = openRelay(local);
                } catch (SocketException ex) {
                    receiver?.Dispose();
                    string action = ex.SocketErrorCode == SocketError.AccessDenied
                        ? "Confirm PowerShell is running as administrator. If access is still denied, check local security policy or use Npcap if installed."
                        : "Check that the adapter is connected and still has this IPv4 address, or select a different adapter.";
                    throw new DhcpTransportException("Windows could not open the DHCP reply socket on " + local + ". " + action, ex);
                } catch {
                    receiver?.Dispose();
                    throw;
                }
                try {
                    Sender = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                    Sender.ExclusiveAddressUse = true;
                    Sender.EnableBroadcast = true;
                    Sender.SendTimeout = 1000;
                    Sender.Bind(new IPEndPoint(local, 68));
                    if (receiver != null) {
                        reader = new Thread(ReadReplies) { IsBackground = true, Name = "DHCP IPv4 replies" };
                        reader.Start();
                    }
                } catch (SocketException ex) {
                    Dispose();
                    string action = ex.SocketErrorCode == SocketError.AddressAlreadyInUse || ex.SocketErrorCode == SocketError.AccessDenied
                        ? "The port may be in use or reserved. Close any other DHCP test using this adapter, select another adapter, or use Npcap if installed."
                        : "Check that the adapter is connected and still has this IPv4 address, or select a different adapter.";
                    throw new DhcpTransportException("Windows could not bind DHCP client port UDP 68 on " + local + ". " + action, ex);
                } catch {
                    Dispose();
                    throw;
                }
            }

            private void ReadReplies() {
                while (!stopping) {
                    byte[] frame;
                    try { frame = receiver.Receive(); }
                    catch (ObjectDisposedException) when (stopping) { return; }
                    catch (SocketException ex) {
                        if (stopping) return;
                        lock (Gate) Failure = ex;
                        return;
                    }
                    if (frame != null) lock (Gate) Publish(frame);
                }
            }

            internal void DrainRelay() {
                if (relay == null) return;
                try {
                    for (int i = 0; i < 128; i++) {
                        var frame = relay.Item2();
                        if (frame == null) break;
                        Publish(frame);
                    }
                } catch (Exception ex) when (ex is IOException || ex is Win32Exception) { Failure = ex; }
            }

            private void Publish(byte[] frame) {
                if (frame.Length < 283) return;
                int client = 14 + (frame[14] & 15) * 4 + 8 + 28;
                if (client + 6 > frame.Length || !Clients.TryGetValue(ClientKey(frame, client), out var queue)) return;
                if (queue.Count == 128) queue.Dequeue();
                queue.Enqueue(frame);
            }

            public void Dispose() {
                stopping = true;
                receiver?.Dispose();
                relay?.Item1.Dispose();
                Sender?.Dispose();
                if (reader != null && reader.IsAlive) reader.Join(250);
            }
        }
    }

    public sealed class DiscoveryMessage {
        public string Protocol { get; set; }
        public string Name { get; set; }
        public string PortId { get; set; }
        public string SourceMac { get; set; }
        public IPAddress SourceAddress { get; set; }
        public IPAddress DestinationAddress { get; set; }
        public int? SourcePort { get; set; }
        public string ClaimId { get; set; }
        public string IdentityMac { get; set; }
        public string IdentityAddresses { get; set; }
        public int? TtlSeconds { get; set; }
        public string Summary { get; set; }
        public Dictionary<string, string> Details { get; } = new Dictionary<string, string>();
    }

    public sealed class DiscoveryDatagram {
        public IPEndPoint Source { get; set; }
        public IPAddress Destination { get; set; }
        public byte[] Bytes { get; set; }
        public int DestinationPort { get; set; }
    }

    public sealed class DiscoveryDatagramSocket : IDisposable {
        private readonly Socket socket;
        private readonly int index;
        private readonly IPEndPoint endpoint;
        private readonly int localPort;
        private readonly bool ospf;
        private readonly bool ipv4Header;
        private readonly byte[] buffer = new byte[65535];

        public DiscoveryDatagramSocket(AddressFamily family, int port, IPAddress group, int index) :
            this(family, port, group, index, null) { }

        public DiscoveryDatagramSocket(AddressFamily family, int port, IPAddress group, int index, IPAddress local) :
            this(family, port, group == null ? null : new[] { group }, index, local, false) { }

        public DiscoveryDatagramSocket(AddressFamily family, int port, IPAddress group, int index, IPAddress local, Socket preBound) :
            this(family, port, group == null ? null : new[] { group }, index, local, false, preBound) { }

        public static DiscoveryDatagramSocket ListenUdp(AddressFamily family, int port, IPAddress[] groups, int index) {
            return new DiscoveryDatagramSocket(family, port, groups, index, null, false);
        }

        public static DiscoveryDatagramSocket ListenUdp(AddressFamily family, int port, IPAddress[] groups, int index, Socket preBound) {
            return new DiscoveryDatagramSocket(family, port, groups, index, null, false, preBound);
        }

        public static DiscoveryDatagramSocket ListenOspf(AddressFamily family, int index) {
            return new DiscoveryDatagramSocket(family, 0, null, index, null, true);
        }

        private DiscoveryDatagramSocket(AddressFamily family, int port, IPAddress[] groups, int index, IPAddress local, bool ospf,
                                       Socket preBound = null) {
            this.index = index;
            this.ospf = ospf;
            bool v6 = family == AddressFamily.InterNetworkV6;
            ipv4Header = ospf && !v6;
            endpoint = new IPEndPoint(v6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
            SocketOptionLevel level = v6 ? SocketOptionLevel.IPv6 : SocketOptionLevel.IP;
            socket = preBound ?? (ospf ? new Socket(family, SocketType.Raw, (ProtocolType)89)
                          : new Socket(family, SocketType.Dgram, ProtocolType.Udp));
            try {
                if (preBound == null) {
                    if (v6) socket.DualMode = false;
                    if (!ospf) {
                        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) socket.ExclusiveAddressUse = false;
                        socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                    }
                    socket.SetSocketOption(level, SocketOptionName.PacketInformation, true);
                    socket.Bind(new IPEndPoint(local ?? endpoint.Address, port));
                }
                localPort = ospf ? 0 : ((IPEndPoint)socket.LocalEndPoint).Port;
                if (ospf) {
                    Join(IPAddress.Parse(v6 ? "ff02::5" : "224.0.0.5"), v6, level);
                    Join(IPAddress.Parse(v6 ? "ff02::6" : "224.0.0.6"), v6, level);
                } else if (groups != null) {
                    foreach (var group in groups) Join(group, v6, level);
                }
                if (local != null) {
                    if (v6) socket.SetSocketOption(level, SocketOptionName.MulticastInterface, index);
                    else {
                        socket.EnableBroadcast = true;
                        socket.SetSocketOption(level, SocketOptionName.MulticastInterface, local.GetAddressBytes());
                        socket.SetSocketOption(level, SocketOptionName.MulticastTimeToLive, 1);
                    }
                }
                socket.Blocking = false;
            } catch {
                socket.Dispose();
                throw;
            }
        }

        private void Join(IPAddress group, bool v6, SocketOptionLevel level) {
            if (v6) socket.SetSocketOption(level, SocketOptionName.AddMembership, new IPv6MulticastOption(group, index));
            else socket.SetSocketOption(level, SocketOptionName.AddMembership, new MulticastOption(group, index));
        }

        public void SendProbe(byte[] bytes, IPEndPoint destination) {
            if (ospf) throw new InvalidOperationException("OSPF sockets only receive discovery traffic.");
            socket.SendTo(bytes, destination);
        }

        public int LocalPort { get { return localPort; } }

        public DiscoveryDatagram Receive() {
            for (int i = 0; i < 16; i++) {
                EndPoint source = endpoint;
                var flags = SocketFlags.None;
                int count;
                IPPacketInformation info;
                try {
                    count = socket.ReceiveMessageFrom(buffer, 0, buffer.Length, ref flags, ref source, out info);
                } catch (SocketException ex) when (ex.SocketErrorCode == SocketError.WouldBlock ||
                    ex.SocketErrorCode == SocketError.MessageSize || ex.SocketErrorCode == SocketError.ConnectionReset) {
                    return null;
                }
                if (info.Interface != index || (flags & SocketFlags.Truncated) != 0) continue;
                int offset = 0;
                if (ipv4Header) {
                    if (count < 20 || (buffer[0] >> 4) != 4 || buffer[9] != 89) continue;
                    offset = (buffer[0] & 15) * 4;
                    int length = Wire.U16(buffer, 2);
                    if (offset < 20 || length < offset || length > count) continue;
                    count = length;
                }
                return new DiscoveryDatagram {
                    Source = (IPEndPoint)source, Destination = info.Address, Bytes = Wire.Slice(buffer, offset, count - offset),
                    DestinationPort = localPort
                };
            }
            return null;
        }

        public void Dispose() { socket.Dispose(); }
    }

    public sealed class DiscoveryFrameSource {
        public string Key { get; set; }
        public string Mac { get; set; }
        public string VlanTags { get; set; }
    }

    public static partial class DiscoveryWire {
        private static readonly byte[] LldpMulticast = { 1, 128, 194, 0, 0, 14 };
        private static readonly byte[] CdpMulticast = { 1, 0, 12, 204, 204, 204 };
        private static readonly byte[] CdpSnap = { 170, 170, 3, 0, 0, 12, 32, 0 };

        private static string Mac(byte[] bytes, int offset) {
            return BitConverter.ToString(bytes, offset, 6).Replace('-', ':');
        }

        public static string Clean(string text) {
            if (text == null) return null;
            var clean = new StringBuilder(text.Length);
            foreach (char c in text) {
                if (char.IsControl(c) || char.GetUnicodeCategory(c) == System.Globalization.UnicodeCategory.Format)
                    clean.Append(' ');
                else clean.Append(c);
            }
            return clean.ToString().Trim();
        }

        private static string Text(byte[] bytes, int offset, int length) {
            return Clean(Encoding.UTF8.GetString(bytes, offset, length));
        }

        public static DiscoveryMessage ReadOspfHello(byte[] bytes, bool ipv6) {
            int header = ipv6 ? 16 : 24;
            int version = ipv6 ? 3 : 2;
            if (bytes.Length < header + 20 || bytes[0] != version || bytes[1] != 1) return null;
            int length = Wire.U16(bytes, 2);
            if (length < header + 20 || length > bytes.Length || (length - header - 20) % 4 != 0) return null;
            string routerId = new IPAddress(Wire.Slice(bytes, 4, 4)).ToString();
            uint dead = ipv6 ? Wire.U16(bytes, header + 10) : Wire.U32(bytes, header + 8);
            var entry = new DiscoveryMessage { Protocol = "OSPF", Name = routerId, Summary = "Hello" };
            if (dead <= int.MaxValue) entry.TtlSeconds = (int)dead;
            entry.Details["Version"] = version.ToString();
            entry.Details["RouterId"] = routerId;
            entry.Details["AreaId"] = new IPAddress(Wire.Slice(bytes, 8, 4)).ToString();
            entry.Details["HelloIntervalSeconds"] = Wire.U16(bytes, header + (ipv6 ? 8 : 4)).ToString();
            entry.Details["DeadIntervalSeconds"] = dead.ToString();
            entry.Details["RouterPriority"] = bytes[header + (ipv6 ? 4 : 7)].ToString();
            entry.Details["DesignatedRouter"] = new IPAddress(Wire.Slice(bytes, header + 12, 4)).ToString();
            entry.Details["BackupDesignatedRouter"] = new IPAddress(Wire.Slice(bytes, header + 16, 4)).ToString();
            if (ipv6) {
                entry.Details["InstanceId"] = bytes[14].ToString();
                entry.Details["InterfaceId"] = Wire.U32(bytes, header).ToString();
            } else entry.Details["NetworkMask"] = new IPAddress(Wire.Slice(bytes, header, 4)).ToString();
            int neighbors = (length - header - 20) / 4;
            entry.Details["NeighborCount"] = neighbors.ToString();
            if (neighbors > 0 && neighbors <= 256) {
                var ids = new List<string>(neighbors);
                for (int offset = header + 20; offset < length; offset += 4)
                    ids.Add(new IPAddress(Wire.Slice(bytes, offset, 4)).ToString());
                entry.Details["NeighborRouterIds"] = string.Join(", ", ids);
            }
            return entry;
        }

        private static bool Match(byte[] bytes, int offset, byte[] prefix) {
            if (offset > bytes.Length - prefix.Length) return false;
            for (int i = 0; i < prefix.Length; i++) {
                if (bytes[offset + i] != prefix[i]) return false;
            }
            return true;
        }

        private static string DatagramKey(byte[] source, byte[] destination, int sourcePort, int destinationPort,
                                          byte[] bytes, int offset, int length) {
            using (var sha = SHA256.Create()) {
                return BitConverter.ToString(source) + "/" + BitConverter.ToString(destination) + "/" +
                    sourcePort + "/" + destinationPort + "/" +
                    Convert.ToBase64String(sha.ComputeHash(bytes, offset, length));
            }
        }

        public static string DatagramKey(DiscoveryDatagram datagram) {
            return DatagramKey(datagram.Source.Address.GetAddressBytes(), datagram.Destination.GetAddressBytes(),
                datagram.Source.Port, datagram.DestinationPort, datagram.Bytes, 0, datagram.Bytes.Length);
        }

        public static DiscoveryFrameSource ReadUdpFrameSource(byte[] frame) {
            if (frame.Length < 14) return null;
            int offset = 14, type = Wire.U16(frame, 12);
            var vlans = new List<int>();
            while (VlanType(type)) {
                if (vlans.Count == 4 || frame.Length - offset < 4) return null;
                vlans.Add(Wire.U16(frame, offset) & 0xfff);
                type = Wire.U16(frame, offset + 2);
                offset += 4;
            }
            int udp, end, source, addressLength;
            if (type == 0x0800 && frame.Length - offset >= 20 && frame[offset + 9] == 17 &&
                (frame[offset] >> 4) == 4 && (Wire.U16(frame, offset + 6) & 0x3fff) == 0) {
                int header = (frame[offset] & 15) * 4;
                if (header < 20) return null;
                udp = offset + header;
                end = offset + Wire.U16(frame, offset + 2);
                source = offset + 12;
                addressLength = 4;
            } else if (type == 0x86dd && frame.Length - offset >= 40 && frame[offset + 6] == 17 &&
                       (frame[offset] >> 4) == 6) {
                udp = offset + 40;
                end = udp + Wire.U16(frame, offset + 4);
                source = offset + 8;
                addressLength = 16;
            } else return null;
            if (end > frame.Length || end - udp < 8) return null;
            int length = Wire.U16(frame, udp + 4);
            if (length < 8 || length > end - udp) return null;
            return new DiscoveryFrameSource {
                Mac = Mac(frame, 6),
                VlanTags = vlans.Count > 0 ? string.Join(", ", vlans) : null,
                Key = DatagramKey(Wire.Slice(frame, source, addressLength), Wire.Slice(frame, source + addressLength, addressLength),
                    Wire.U16(frame, udp), Wire.U16(frame, udp + 2), frame, udp + 8, length - 8)
            };
        }

        public static DiscoveryMessage ReadEthernet(byte[] frame) {
            if (frame.Length < 14) return null;
            int offset = 14, type = Wire.U16(frame, 12);
            var vlans = new List<int>();
            while (VlanType(type)) {
                if (vlans.Count == 4 || frame.Length - offset < 4) return null;
                vlans.Add(Wire.U16(frame, offset) & 0xfff);
                type = Wire.U16(frame, offset + 2);
                offset += 4;
            }
            DiscoveryMessage entry;
            if (type == 0x88cc) {
                entry = ReadLldp(frame, offset);
            } else if (type >= 12 && type <= 1500 && type <= frame.Length - offset &&
                       Match(frame, 0, CdpMulticast) && Match(frame, offset, CdpSnap)) {
                entry = ReadCdp(frame, offset + 8, offset + type);
            } else if (type == 0x0800 || type == 0x86dd) {
                entry = ReadIpFrame(frame, offset, type == 0x86dd);
            } else if (type == 0x0806) {
                entry = ReadArp(frame, offset);
            } else {
                entry = ReadLinkTopology(frame, offset, type);
            }
            if (entry == null) return null;
            entry.SourceMac = Mac(frame, 6);
            entry.Details["DestinationMac"] = Mac(frame, 0);
            if (vlans.Count > 0) entry.Details["VlanTags"] = string.Join(", ", vlans);
            if (string.IsNullOrEmpty(entry.Name)) entry.Name = entry.Details.ContainsKey("ChassisId") ?
                entry.Details["ChassisId"] : entry.SourceMac;
            return entry;
        }

        private static string LldpId(byte[] bytes, int offset, int length, bool chassis) {
            int subtype = bytes[offset++];
            length--;
            if (subtype == (chassis ? 4 : 3) && length == 6) return Mac(bytes, offset);
            if (subtype == (chassis ? 5 : 4) && length > 1) {
                int family = bytes[offset++];
                if (family == 1 && length == 5 || family == 2 && length == 17)
                    return new IPAddress(Wire.Slice(bytes, offset, length - 1)).ToString();
                return BitConverter.ToString(bytes, offset, length - 1);
            }
            return Text(bytes, offset, length);
        }

        private static DiscoveryMessage ReadLldp(byte[] bytes, int offset) {
            var entry = new DiscoveryMessage { Protocol = "LLDP", Summary = "Advertisement" };
            int required = 1;
            while (bytes.Length - offset >= 2) {
                int header = Wire.U16(bytes, offset), type = header >> 9, length = header & 511;
                offset += 2;
                if (length > bytes.Length - offset) return null;
                if (required <= 3 && type != required) return null;
                switch (type) {
                    case 0:
                        if (length != 0) return null;
                        if (entry.TtlSeconds == 0) entry.Summary = "Shutdown";
                        return entry;
                    case 1:
                    case 2:
                        if (required != type || length < 2 || length > 256 ||
                            bytes[offset] < 1 || bytes[offset] > 7) return null;
                        string id = LldpId(bytes, offset, length, type == 1);
                        if (type == 1) {
                            entry.Details["ChassisId"] = id;
                            entry.Details["ChassisIdSubtype"] = bytes[offset].ToString();
                        } else entry.PortId = id;
                        required++;
                        break;
                    case 3:
                        if (required != 3 || length != 2) return null;
                        entry.TtlSeconds = Wire.U16(bytes, offset);
                        required++;
                        break;
                    case 4: entry.Details["PortDescription"] = Text(bytes, offset, length); break;
                    case 5: entry.Name = Text(bytes, offset, length); break;
                    case 6: entry.Details["SystemDescription"] = Text(bytes, offset, length); break;
                    case 7:
                        if (length == 4) entry.Details["EnabledCapabilities"] = "0x" + Wire.U16(bytes, offset + 2).ToString("X4");
                        break;
                    case 8:
                        if (length >= 7 && bytes[offset] <= length - 7) {
                            int family = bytes[offset + 1], size = bytes[offset] - 1;
                            if (family == 1 && size == 4 || family == 2 && size == 16) {
                                string address = new IPAddress(Wire.Slice(bytes, offset + 2, size)).ToString();
                                string previous;
                                entry.Details["ManagementAddresses"] =
                                    entry.Details.TryGetValue("ManagementAddresses", out previous) ? previous + ", " + address : address;
                            }
                        }
                        break;
                    case 127:
                        if (length == 6 && bytes[offset] == 0 && bytes[offset + 1] == 0x80 &&
                            bytes[offset + 2] == 0xC2 && bytes[offset + 3] == 1)
                            entry.Details["PortVlanId"] = Wire.U16(bytes, offset + 4).ToString();
                        else if (length > 4 && length <= 36 && bytes[offset] == 0 &&
                            bytes[offset + 1] == 0x12 && bytes[offset + 2] == 0xbb &&
                            bytes[offset + 3] >= 5 && bytes[offset + 3] <= 11) {
                            string[] inventory = { "HardwareRevision", "FirmwareRevision", "SoftwareRevision",
                                "SerialNumber", "Manufacturer", "Model", "AssetId" };
                            entry.Details[inventory[bytes[offset + 3] - 5]] = Text(bytes, offset + 4, length - 4);
                        }
                        break;
                }
                offset += length;
            }
            return null;
        }

        private static void ReadCdpAddresses(DiscoveryMessage entry, byte[] bytes, int offset, int length, string key) {
            if (length < 4) return;
            uint count = Wire.U32(bytes, offset);
            int end = offset + length;
            offset += 4;
            var addresses = new List<string>();
            for (uint i = 0; i < count; i++) {
                if (end - offset < 4) return;
                int protocol = bytes[offset++], size = bytes[offset++];
                if (size > end - offset - 2) return;
                bool v4 = protocol == 1 && size == 1 && bytes[offset] == 0xcc;
                bool v6 = protocol == 2 && size == 8 && bytes[offset + 6] == 0x86 && bytes[offset + 7] == 0xdd;
                offset += size;
                int addressSize = Wire.U16(bytes, offset);
                offset += 2;
                if (addressSize > end - offset) return;
                if (v4 && addressSize == 4 || v6 && addressSize == 16)
                    addresses.Add(new IPAddress(Wire.Slice(bytes, offset, addressSize)).ToString());
                offset += addressSize;
            }
            if (offset == end && addresses.Count != 0) entry.Details[key] = string.Join(", ", addresses);
        }

        private static DiscoveryMessage ReadCdp(byte[] bytes, int offset, int end) {
            int version = bytes[offset];
            if (version != 1 && version != 2) return null;
            var entry = new DiscoveryMessage { Protocol = "CDP", TtlSeconds = bytes[offset + 1], Summary = "Advertisement" };
            entry.Details["Version"] = version.ToString();
            offset += 4;
            while (offset < end) {
                if (end - offset < 4) return null;
                int type = Wire.U16(bytes, offset), length = Wire.U16(bytes, offset + 2) - 4;
                offset += 4;
                if (length < 0 || length > end - offset) return null;
                switch (type) {
                    case 1: entry.Name = Text(bytes, offset, length); break;
                    case 2: ReadCdpAddresses(entry, bytes, offset, length, "Addresses"); break;
                    case 3: entry.PortId = Text(bytes, offset, length); break;
                    case 4:
                        if (length == 4) entry.Details["Capabilities"] = "0x" + Wire.U32(bytes, offset).ToString("X8");
                        break;
                    case 5: entry.Details["SoftwareVersion"] = Text(bytes, offset, length); break;
                    case 6: entry.Details["Platform"] = Text(bytes, offset, length); break;
                    case 10:
                        if (length == 2) entry.Details["NativeVlan"] = Wire.U16(bytes, offset).ToString();
                        break;
                    case 22: ReadCdpAddresses(entry, bytes, offset, length, "ManagementAddresses"); break;
                }
                offset += length;
            }
            return string.IsNullOrEmpty(entry.Name) ? null : entry;
        }

        public static DiscoveryMessage ReadVendorUdp(string protocol, byte[] bytes) {
            if (bytes.Length < 4) return null;
            bool mndp = protocol == "MNDP";
            var entry = new DiscoveryMessage { Protocol = protocol, Summary = "Advertisement" };
            if (!mndp) {
                if ((bytes[0] != 1 && bytes[0] != 2) || Wire.U16(bytes, 2) != bytes.Length - 4) return null;
                entry.Details["Version"] = bytes[0].ToString();
                entry.Details["Command"] = bytes[1].ToString();
                if (bytes.Length == 4) {
                    if (bytes[0] == 1 && bytes[1] == 0 || bytes[0] == 2 && bytes[1] == 8) {
                        entry.Summary = "Query";
                        return entry;
                    }
                    return null;
                }
            }
            int offset = 4;
            while (offset < bytes.Length) {
                int header = mndp ? 4 : 3;
                if (bytes.Length - offset < header) return null;
                int type = mndp ? Wire.U16(bytes, offset) : bytes[offset];
                int length = Wire.U16(bytes, offset + header - 2);
                offset += header;
                if (length > bytes.Length - offset) return null;
                if (mndp) {
                    switch (type) {
                        case 1: if (length == 6) entry.SourceMac = Mac(bytes, offset); break;
                        case 5: entry.Name = Text(bytes, offset, length); break;
                        case 7: entry.Details["SoftwareVersion"] = Text(bytes, offset, length); break;
                        case 8: entry.Details["Platform"] = Text(bytes, offset, length); break;
                        case 12: entry.Details["Board"] = Text(bytes, offset, length); break;
                        case 15:
                        case 17:
                            if (length == (type == 15 ? 16 : 4))
                                entry.Details[type == 15 ? "IPv6Address" : "IPv4Address"] = new IPAddress(Wire.Slice(bytes, offset, length)).ToString();
                            break;
                        case 16: entry.PortId = Text(bytes, offset, length); break;
                    }
                } else {
                    switch (type) {
                        case 1: if (length == 6) entry.SourceMac = Mac(bytes, offset); break;
                        case 2:
                            if (length == 10) {
                                if (entry.SourceMac == null) entry.SourceMac = Mac(bytes, offset);
                                string address = new IPAddress(Wire.Slice(bytes, offset + 6, 4)).ToString();
                                string previous;
                                entry.Details["IPv4Addresses"] = entry.Details.TryGetValue("IPv4Addresses", out previous) ?
                                    previous + ", " + address : address;
                            }
                            break;
                        case 3: entry.Details["Firmware"] = Text(bytes, offset, length); break;
                        case 11: entry.Name = Text(bytes, offset, length); break;
                        case 12: entry.Details["Platform"] = Text(bytes, offset, length); break;
                        case 21: entry.Details["Model"] = Text(bytes, offset, length); break;
                    }
                }
                offset += length;
            }
            return string.IsNullOrEmpty(entry.Name) && entry.SourceMac == null ? null : entry;
        }

        public static DiscoveryMessage ReadSsdp(byte[] bytes) {
            if (bytes.Length == 0 || bytes.Length > 16384) return null;
            string[] lines = Encoding.UTF8.GetString(bytes).Split('\n');
            string first = Clean(lines[0]);
            var entry = new DiscoveryMessage { Protocol = "SSDP" };
            if (first.Equals("NOTIFY * HTTP/1.1", StringComparison.OrdinalIgnoreCase)) entry.Summary = "NOTIFY";
            else if (first.Equals("M-SEARCH * HTTP/1.1", StringComparison.OrdinalIgnoreCase)) entry.Summary = "M-SEARCH";
            else if (first.StartsWith("HTTP/1.1 200 ", StringComparison.OrdinalIgnoreCase)) entry.Summary = "Response";
            else return null;
            var fields = new HashSet<string>(new[] { "NT", "NTS", "ST", "USN", "LOCATION", "SERVER", "CACHE-CONTROL" });
            for (int i = 1; i < lines.Length; i++) {
                int colon = lines[i].IndexOf(':');
                if (string.IsNullOrWhiteSpace(lines[i])) break;
                if (colon < 1) continue;
                string key = lines[i].Substring(0, colon).Trim().ToUpperInvariant();
                if (fields.Contains(key)) entry.Details[key] = Clean(lines[i].Substring(colon + 1));
            }
            string value;
            if (entry.Details.TryGetValue("NT", out value) || entry.Details.TryGetValue("ST", out value))
                entry.Name = value;
            if (entry.Details.TryGetValue("NTS", out value)) entry.Summary += " " + value;
            return entry;
        }

        public static DiscoveryMessage ReadWsd(byte[] bytes) {
            if (bytes.Length == 0 || bytes.Length > 16384) return null;
            var settings = new System.Xml.XmlReaderSettings {
                DtdProcessing = System.Xml.DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = 16384
            };
            var entry = new DiscoveryMessage { Protocol = "WSD" };
            try {
                using (var stream = new MemoryStream(bytes, false))
                using (var reader = System.Xml.XmlReader.Create(stream, settings)) {
                    while (reader.Read()) {
                        if (reader.NodeType != System.Xml.XmlNodeType.Element) continue;
                        string name = reader.LocalName, ns = reader.NamespaceURI;
                        bool discovery = ns == "http://schemas.xmlsoap.org/ws/2005/04/discovery" ||
                            ns == "http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01";
                        if (discovery && (name == "Hello" || name == "Bye" || name == "Probe" ||
                            name == "ProbeMatches" || name == "Resolve" || name == "ResolveMatches"))
                            entry.Summary = name;
                        bool address = name == "Address" && (ns == "http://www.w3.org/2005/08/addressing" ||
                            ns == "http://schemas.xmlsoap.org/ws/2004/08/addressing");
                        if (address || discovery && (name == "Types" || name == "Scopes" || name == "XAddrs")) {
                            var resolver = reader as System.Xml.IXmlNamespaceResolver;
                            var namespaces = discovery && name == "Types" ?
                                resolver?.GetNamespacesInScope(System.Xml.XmlNamespaceScope.All) : null;
                            using (var field = reader.ReadSubtree()) {
                                field.Read();
                                string value = Clean(field.ReadElementContentAsString());
                                if (value.Length == 0) continue;
                                string previous;
                                entry.Details[name] = entry.Details.TryGetValue(name, out previous) ? previous + " " + value : value;
                                if (address && entry.Name == null) entry.Name = value;
                                if (namespaces != null) {
                                    foreach (string type in value.Split(' ', StringSplitOptions.RemoveEmptyEntries)) {
                                        int colon = type.IndexOf(':');
                                        string typeNamespace;
                                        if (colon > 0 && type.Substring(colon + 1) == "Computer" &&
                                            namespaces.TryGetValue(type.Substring(0, colon), out typeNamespace) &&
                                            typeNamespace == "http://schemas.microsoft.com/windows/pub/2005/07")
                                            entry.Details["NetworkRole"] = "Computer";
                                        if (colon > 0 && namespaces.TryGetValue(type.Substring(0, colon), out typeNamespace)) {
                                            if (type.Substring(colon + 1) == "PrintDeviceType" &&
                                                typeNamespace == "http://schemas.microsoft.com/windows/2006/08/wdp/print")
                                                entry.Details["PrintDevice"] = "true";
                                            if (type.Substring(colon + 1) == "ScanDeviceType" &&
                                                typeNamespace == "http://schemas.microsoft.com/windows/2006/08/wdp/scan")
                                                entry.Details["ScanDevice"] = "true";
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            } catch (System.Xml.XmlException) { return null; }
            return entry.Summary == null ? null : entry;
        }

        private static void Put16(List<byte> bytes, int value) {
            bytes.Add((byte)(value >> 8));
            bytes.Add((byte)value);
        }

        private static void PutTlv(List<byte> bytes, int type, byte[] value, string protocol) {
            if (protocol == "LLDP") Put16(bytes, (type << 9) | value.Length);
            else {
                if (protocol == "UBNT") bytes.Add((byte)type);
                else Put16(bytes, type);
                Put16(bytes, value.Length + (protocol == "CDP" ? 4 : 0));
            }
            bytes.AddRange(value);
        }

        private static byte[] EncodeName(string value, int maximum) {
            var bytes = new byte[maximum];
            Encoding.UTF8.GetEncoder().Convert(value.ToCharArray(), 0, value.Length, bytes, 0, maximum, true,
                out _, out int written, out _);
            return Wire.Slice(bytes, 0, written);
        }

        public static byte[] BuildUbdpReply(int version, byte[] mac, string hostName, IPAddress ipv4) {
            if (version != 1 && version != 2) throw new ArgumentOutOfRangeException(nameof(version));
            var bytes = new List<byte> { (byte)version, (byte)(version == 1 ? 0 : 9), 0, 0 };
            var addresses = new List<byte>(mac);
            addresses.AddRange(ipv4.GetAddressBytes());
            PutTlv(bytes, 1, mac, "UBNT");
            PutTlv(bytes, 2, addresses.ToArray(), "UBNT");
            PutTlv(bytes, 11, EncodeName(hostName, 255), "UBNT");
            PutTlv(bytes, 12, Encoding.ASCII.GetBytes("Network Tools"), "UBNT");
            var reply = bytes.ToArray();
            Wire.Set16(reply, 2, reply.Length - 4);
            return reply;
        }

        public static byte[] BuildAdvertisement(string protocol, byte[] mac, string hostName, string adapter,
            int ttl, int sequence, IPAddress ipv4) {
            if (protocol != "LLDP" && protocol != "CDP" && protocol != "MNDP")
                throw new ArgumentOutOfRangeException(nameof(protocol));
            byte[] name = EncodeName(hostName, 255), port = EncodeName("NetworkTools:" + adapter, 254);
            byte[] platform = Encoding.ASCII.GetBytes("Network Tools");
            var payload = new List<byte>();
            if (protocol == "MNDP") {
                Put16(payload, 0);
                Put16(payload, sequence);
                PutTlv(payload, 1, mac, protocol);
                PutTlv(payload, 5, name, protocol);
                PutTlv(payload, 8, platform, protocol);
                PutTlv(payload, 16, EncodeName(adapter, 255), protocol);
                if (ipv4 != null) PutTlv(payload, 17, ipv4.GetAddressBytes(), protocol);
                return payload.ToArray();
            }

            var frame = new List<byte>();
            frame.AddRange(protocol == "LLDP" ? LldpMulticast : CdpMulticast);
            frame.AddRange(mac);
            if (protocol == "LLDP") {
                Put16(frame, 0x88cc);
                var chassisId = new List<byte> { 4 };
                chassisId.AddRange(mac);
                var portId = new List<byte> { 7 };
                portId.AddRange(port);
                PutTlv(payload, 1, chassisId.ToArray(), protocol);
                PutTlv(payload, 2, portId.ToArray(), protocol);
                PutTlv(payload, 3, new byte[] { (byte)(ttl >> 8), (byte)ttl }, protocol);
                if (ttl != 0) {
                    PutTlv(payload, 5, name, protocol);
                    PutTlv(payload, 7, new byte[] { 0, 128, 0, 128 }, protocol);
                }
                Put16(payload, 0);
            } else {
                payload.AddRange(new byte[] { 2, (byte)ttl, 0, 0 });
                PutTlv(payload, 1, name, protocol);
                PutTlv(payload, 3, port, protocol);
                PutTlv(payload, 4, new byte[] { 0, 0, 0, 16 }, protocol);
                PutTlv(payload, 5, platform, protocol);
                PutTlv(payload, 6, platform, protocol);
                int sum = 0;
                for (int i = 0; i < payload.Count - 1; i += 2) sum += (payload[i] << 8) | payload[i + 1];
                // Cisco's odd-byte checksum treats the last byte as a signed low byte.
                if ((payload.Count & 1) == 1) sum += payload[payload.Count - 1] < 128 ?
                    payload[payload.Count - 1] : 0xfeff + payload[payload.Count - 1];
                while (sum > 0xffff) sum = (sum & 0xffff) + (sum >> 16);
                int checksum = (~sum) & 0xffff;
                payload[2] = (byte)(checksum >> 8);
                payload[3] = (byte)checksum;
                Put16(frame, CdpSnap.Length + payload.Count);
                frame.AddRange(CdpSnap);
            }
            frame.AddRange(payload);
            while (frame.Count < 60) frame.Add(0);
            return frame.ToArray();
        }
    }


    public sealed class DhcpOption {
        public int Code { get; internal set; }
        public string Name { get; internal set; }
        public string Value { get; internal set; }
        public string Hex { get; internal set; }
    }

    public sealed class DhcpEvent {
        public DateTime Time { get; internal set; } = DateTime.UtcNow;
        public string Direction { get; internal set; }
        public string Message { get; internal set; }
        public string Phase { get; internal set; }
        public string Source { get; internal set; }
        public string Destination { get; internal set; }
        public string Server { get; internal set; }
        public string Address { get; internal set; }
        public string ClientMac { get; internal set; }
        public string EthernetSourceMac { get; internal set; }
        public string EthernetDestinationMac { get; internal set; }
        public string TransactionId { get; internal set; }
        public string Detail { get; internal set; }
        public DateTime? RenewAt { get; internal set; }
        public DateTime? RebindAt { get; internal set; }
        public DateTime? ExpiresAt { get; internal set; }
        public DhcpOption[] Options { get; internal set; } = Array.Empty<DhcpOption>();
    }

    internal sealed class Message {
        internal uint Id, Address, ClientAddress, Server, Source, Destination;
        internal int Type;
        internal bool Broadcast;
        internal byte[] ClientMac;
        internal byte[] SourceMac;
        internal readonly Dictionary<byte, byte[]> Options = new Dictionary<byte, byte[]>();

        internal static readonly string[] Types = { "", "DHCPDISCOVER", "DHCPOFFER", "DHCPREQUEST", "DHCPDECLINE",
            "DHCPACK", "DHCPNAK", "DHCPRELEASE", "DHCPINFORM", "DHCPFORCERENEW", "DHCPLEASEQUERY",
            "DHCPLEASEUNASSIGNED", "DHCPLEASEUNKNOWN", "DHCPLEASEACTIVE", "DHCPBULKLEASEQUERY", "DHCPLEASEQUERYDONE",
            "DHCPACTIVELEASEQUERY", "DHCPLEASEQUERYSTATUS", "DHCPTLS" };

        internal static string TypeName(int type) { return type > 0 && type < Types.Length ? Types[type] : "DHCP type " + type; }

        private bool ReadOptions(byte[] bytes, int start, int end) {
            for (int i = start; i < end;) {
                byte code = bytes[i++];
                if (code == 255) return true;
                if (code == 0) continue;
                if (i == end) return false;
                int length = bytes[i++];
                if (i + length > end) return false;
                var value = Wire.Slice(bytes, i, length);
                if (Options.TryGetValue(code, out var first)) value = first.Concat(value).ToArray();
                Options[code] = value;
                i += length;
            }
            return false;
        }

        internal uint Integer(byte code) {
            return Options.TryGetValue(code, out var value) && value.Length == 4 ? Wire.U32(value, 0) : 0;
        }

        internal static Message Reply(byte[] frame, byte[] mac) {
            var message = Decode(frame, true);
            if (message == null || !Wire.Matches(message.ClientMac, 0, mac)) return null;
            if (message.Options.TryGetValue(61, out var client) && (client.Length != 7 || client[0] != 1 || !Wire.Matches(client, 1, mac)))
                return null;
            return message;
        }

        internal static Message Decode(byte[] frame, bool reply) {
            if (frame.Length < 283 || Wire.U16(frame, 12) != 0x800 || (frame[14] >> 4) != 4 || frame[23] != 17 ||
                (Wire.U16(frame, 20) & 0x3fff) != 0) return null;
            int header = (frame[14] & 15) * 4;
            int udp = 14 + header;
            int start = udp + 8;
            int ipEnd = 14 + Wire.U16(frame, 16);
            if (header < 20 || start + 241 > ipEnd || ipEnd > frame.Length ||
                Wire.U16(frame, udp) != (reply ? 67 : 68) || Wire.U16(frame, udp + 2) != (reply ? 68 : 67)) return null;
            int udpLength = Wire.U16(frame, udp + 4);
            int end = udp + udpLength;
            if (end > ipEnd || end < start + 241 || end - start > 4096 ||
                (!reply && !Wire.ValidDatagramChecksums(frame, header, udp, udpLength))) return null;
            var message = DecodePayload(frame, start, end, reply);
            if (message != null) {
                message.Source = Wire.U32(frame, 26);
                message.Destination = Wire.U32(frame, 30);
                message.SourceMac = Wire.Slice(frame, 6, 6);
            }
            return message;
        }

        internal static Message DecodePayload(byte[] bytes, int start, int end, bool reply, bool allowRelay = false) {
            if (end - start < 241 || end - start > 4096 || bytes[start] != (reply ? 2 : 1) ||
                bytes[start + 1] != 1 || bytes[start + 2] != 6 || Wire.U32(bytes, start + 236) != 0x63825363 ||
                (!reply && !allowRelay && Wire.U32(bytes, start + 24) != 0)) return null;
            var message = new Message {
                Id = Wire.U32(bytes, start + 4), ClientAddress = Wire.U32(bytes, start + 12), Address = Wire.U32(bytes, start + 16),
                ClientMac = Wire.Slice(bytes, start + 28, 6), Broadcast = (bytes[start + 10] & 0x80) != 0
            };
            if (!message.ReadOptions(bytes, start + 240, end)) return null;
            if (message.Options.TryGetValue(52, out var mask)) {
                if (mask.Length != 1 || mask[0] < 1 || mask[0] > 3) return null;
                if ((mask[0] & 1) != 0 && !message.ReadOptions(bytes, start + 108, start + 236)) return null;
                if ((mask[0] & 2) != 0 && !message.ReadOptions(bytes, start + 44, start + 108)) return null;
            }
            if (!message.Options.TryGetValue(53, out var type) || type.Length != 1 || type[0] == 0) return null;
            message.Type = type[0];
            message.Server = message.Integer(54);
            return message;
        }

        internal byte[] Encode(byte[] mac, bool broadcast, double elapsed, bool reply = false, uint nextServer = 0, byte[] bootFile = null) {
            var bytes = new byte[Math.Max(300, 241 + Options.Sum(option => option.Value.Length + 2))];
            bytes[0] = reply ? (byte)2 : (byte)1;
            bytes[1] = 1;
            bytes[2] = 6;
            Wire.Set32(bytes, 4, Id);
            Wire.Set16(bytes, 8, (int)Math.Min(65535, elapsed));
            bytes[10] = broadcast ? (byte)0x80 : (byte)0;
            Wire.Set32(bytes, 12, ClientAddress);
            if (reply) Wire.Set32(bytes, 16, Address);
            Wire.Set32(bytes, 20, nextServer);
            mac.CopyTo(bytes, 28);
            if (bootFile != null) bootFile.CopyTo(bytes, 108);
            Wire.Set32(bytes, 236, 0x63825363);
            int i = 240;
            foreach (var option in Options) {
                bytes[i++] = option.Key;
                bytes[i++] = (byte)option.Value.Length;
                option.Value.CopyTo(bytes, i);
                i += option.Value.Length;
            }
            bytes[i] = 255;
            return bytes;
        }

        internal void AddAddress(byte code, uint address) {
            var bytes = new byte[4];
            Wire.Set32(bytes, 0, address);
            Options.Add(code, bytes);
        }

        internal DhcpEvent Describe(byte[] mac, string direction, string phase, byte[] ethernetFrame) {
            return new DhcpEvent {
                Direction = direction, Phase = phase, Message = TypeName(Type), Source = Wire.Address(Source),
                Destination = Wire.Address(Destination), Address = Wire.Address(Address != 0 ? Address : ClientAddress),
                Server = Server == 0 ? null : Wire.Address(Server), ClientMac = Wire.Hex(mac), TransactionId = Id.ToString("X8"),
                EthernetSourceMac = ethernetFrame == null ? null : Wire.Hex(Wire.Slice(ethernetFrame, 6, 6)),
                EthernetDestinationMac = ethernetFrame == null ? null : Wire.Hex(Wire.Slice(ethernetFrame, 0, 6)),
                Options = Options.Select(option => OptionNames.Describe(option.Key, option.Value)).ToArray()
            };
        }
    }

    internal interface IDhcpServerLink : IDisposable {
        bool CanUnicastBeforeConfiguration { get; }
        bool Read(out Message request, out byte[] frame);
        byte[] Send(Message request, byte[] payload, uint source, uint destination);
    }

    internal sealed class EthernetDhcpServerLink : IDhcpServerLink {
        private readonly DhcpLink link;
        private readonly byte[] mac;

        internal EthernetDhcpServerLink(DhcpLink link, byte[] mac) {
            this.link = link;
            this.mac = mac;
        }

        public bool CanUnicastBeforeConfiguration { get { return true; } }

        public bool Read(out Message request, out byte[] frame) {
            request = null;
            frame = link.Receive();
            if (frame == null) return false;
            if (frame.Length >= 14 && (Wire.Matches(frame, 0, mac) || Wire.Matches(frame, 0, Wire.Broadcast))) {
                var decoded = Message.Decode(frame, false);
                if (decoded != null && Wire.IsUnicastMac(decoded.SourceMac)) request = decoded;
            }
            return true;
        }

        public byte[] Send(Message request, byte[] payload, uint source, uint destination) {
            byte[] target = destination == Wire.All ? Wire.Broadcast : request.ClientAddress != 0 ? request.SourceMac : request.ClientMac;
            var frame = Wire.Datagram(mac, target, source, destination, payload, true);
            link.Send(frame);
            return frame;
        }

        public void Dispose() { link.Dispose(); }
    }

    public sealed class WindowsDhcpServerLink : IDhcpServerLink {
        private const int GetExtensionFunction = unchecked((int)0xc8000006);
        private static readonly Guid SendMessageId = new Guid("a441e712-754f-43ca-84a7-0dee44cf606d");
        private static readonly object Gate = new object();
        private static readonly Dictionary<int, Listener> Listeners = new Dictionary<int, Listener>();
        private readonly IPAddress local;
        private readonly int index, serverPort, clientPort;
        private readonly Queue<Message> pending = new Queue<Message>();
        private Listener listener;

        public WindowsDhcpServerLink(IPAddress local, int index) : this(local, index, 67, 68) { }

        internal WindowsDhcpServerLink(IPAddress local, int index, int serverPort, int clientPort) {
            this.local = local;
            this.index = index;
            this.serverPort = serverPort;
            this.clientPort = clientPort;
            lock (Gate) {
                if (!Listeners.TryGetValue(serverPort, out listener)) {
                    listener = new Listener(serverPort);
                    Listeners.Add(serverPort, listener);
                }
                if (listener.Adapters.ContainsKey(index))
                    throw new DhcpTransportException("A Network Tools DHCP server is already running on this adapter.");
                listener.Adapters.Add(index, this);
            }
        }

        internal int LocalPort { get { return ((IPEndPoint)listener.Socket.LocalEndPoint).Port; } }

        bool IDhcpServerLink.CanUnicastBeforeConfiguration { get { return false; } }

        bool IDhcpServerLink.Read(out Message request, out byte[] frame) {
            frame = null;
            lock (Gate) {
                if (pending.Count != 0) {
                    request = pending.Dequeue();
                    return true;
                }
                bool received = listener.Read();
                request = pending.Count == 0 ? null : pending.Dequeue();
                return received;
            }
        }

        byte[] IDhcpServerLink.Send(Message request, byte[] payload, uint source, uint destination) {
            lock (Gate) {
                try { listener.Send(payload, local.GetAddressBytes(), index, destination, clientPort); }
                catch (SocketException ex) {
                    throw new DhcpTransportException("Windows could not send the DHCP reply from " + local + ". " + ex.Message, ex);
                }
            }
            return null;
        }

        public void Dispose() {
            lock (Gate) {
                if (listener == null) return;
                listener.Adapters.Remove(index);
                if (listener.Adapters.Count == 0) {
                    Listeners.Remove(serverPort);
                    listener.Socket.Dispose();
                }
                listener = null;
                pending.Clear();
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WsaBuffer {
            public uint Length;
            public IntPtr Data;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WsaMessage {
            public IntPtr Name;
            public int NameLength;
            public IntPtr Buffers;
            public uint BufferCount;
            public WsaBuffer Control;
            public uint Flags;
        }

        [UnmanagedFunctionPointer(CallingConvention.Winapi)]
        private delegate int SendMessage(IntPtr socket, ref WsaMessage message, uint flags, out uint sent,
            IntPtr overlapped, IntPtr completion);

        [DllImport("ws2_32.dll", ExactSpelling = true)]
        private static extern int WSAGetLastError();

        private sealed class Listener {
            internal readonly Dictionary<int, WindowsDhcpServerLink> Adapters = new Dictionary<int, WindowsDhcpServerLink>();
            internal readonly Socket Socket;
            private readonly byte[] buffer = new byte[4097];
            private readonly SendMessage sendMessage;

            internal Listener(int port) {
                Socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                try {
                    Socket.ExclusiveAddressUse = true;
                    Socket.EnableBroadcast = true;
                    Socket.Blocking = false;
                    Socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.PacketInformation, true);
                    // Limited broadcasts arrive on the wildcard socket. Dispatch only to the receiving adapter.
                    Socket.Bind(new IPEndPoint(IPAddress.Any, port));
                    var pointer = new byte[IntPtr.Size];
                    Socket.IOControl(GetExtensionFunction, SendMessageId.ToByteArray(), pointer);
                    var function = IntPtr.Size == 8 ? new IntPtr(BitConverter.ToInt64(pointer, 0)) : new IntPtr(BitConverter.ToInt32(pointer, 0));
                    sendMessage = Marshal.GetDelegateForFunctionPointer<SendMessage>(function);
                } catch (SocketException ex) {
                    Socket.Dispose();
                    string hint = ex.SocketErrorCode == SocketError.AddressAlreadyInUse || ex.SocketErrorCode == SocketError.AccessDenied
                        ? " Check whether another DHCP service or PowerShell process is using the port." : "";
                    throw new DhcpTransportException("Windows could not open DHCP server port UDP " + port +
                        ". " + ex.Message + hint, ex);
                } catch {
                    Socket.Dispose();
                    throw;
                }
            }

            internal bool Read() {
                EndPoint remote = new IPEndPoint(IPAddress.Any, 0);
                SocketFlags flags = SocketFlags.None;
                IPPacketInformation info;
                int length;
                try {
                    length = Socket.ReceiveMessageFrom(buffer, 0, buffer.Length, ref flags, ref remote, out info);
                } catch (SocketException ex) {
                    if (ex.SocketErrorCode == SocketError.WouldBlock) return false;
                    if (ex.SocketErrorCode == SocketError.MessageSize || ex.SocketErrorCode == SocketError.ConnectionReset ||
                        ex.SocketErrorCode == SocketError.Interrupted) return true;
                    throw new DhcpTransportException("Windows stopped receiving DHCP requests. " + ex.Message, ex);
                }
                var endpoint = (IPEndPoint)remote;
                if ((flags & (SocketFlags.Truncated | SocketFlags.ControlDataTruncated)) != 0 ||
                    !Adapters.TryGetValue(info.Interface, out var adapter) || endpoint.Port != adapter.clientPort) return true;
                var request = Message.DecodePayload(buffer, 0, length, false);
                if (request != null && info.Address != null) {
                    request.Source = Wire.U32(endpoint.Address.GetAddressBytes(), 0);
                    request.Destination = Wire.U32(info.Address.GetAddressBytes(), 0);
                    if (adapter.pending.Count == 128) adapter.pending.Dequeue();
                    adapter.pending.Enqueue(request);
                }
                return true;
            }

            internal void Send(byte[] payload, byte[] source, int index, uint destination, int port) {
                var target = new byte[16];
                target[0] = (byte)AddressFamily.InterNetwork;
                Wire.Set16(target, 2, port);
                Wire.Set32(target, 4, destination);
                // WSACMSGHDR followed by IN_PKTINFO selects the source address and interface per reply.
                int headerLength = IntPtr.Size + 8;
                var control = new byte[headerLength + 8];
                (IntPtr.Size == 8 ? BitConverter.GetBytes((long)control.Length) :
                    BitConverter.GetBytes(control.Length)).CopyTo(control, 0);
                BitConverter.GetBytes((int)SocketOptionLevel.IP).CopyTo(control, IntPtr.Size);
                BitConverter.GetBytes((int)SocketOptionName.PacketInformation).CopyTo(control, IntPtr.Size + 4);
                source.CopyTo(control, headerLength);
                BitConverter.GetBytes(index).CopyTo(control, headerLength + 4);

                GCHandle namePin = default, controlPin = default, payloadPin = default, bufferPin = default;
                try {
                    namePin = GCHandle.Alloc(target, GCHandleType.Pinned);
                    controlPin = GCHandle.Alloc(control, GCHandleType.Pinned);
                    payloadPin = GCHandle.Alloc(payload, GCHandleType.Pinned);
                    bufferPin = GCHandle.Alloc(new WsaBuffer {
                        Length = (uint)payload.Length, Data = payloadPin.AddrOfPinnedObject()
                    }, GCHandleType.Pinned);
                    var message = new WsaMessage {
                        Name = namePin.AddrOfPinnedObject(), NameLength = target.Length,
                        Buffers = bufferPin.AddrOfPinnedObject(), BufferCount = 1,
                        Control = new WsaBuffer { Length = (uint)control.Length, Data = controlPin.AddrOfPinnedObject() }
                    };
                    if (sendMessage(Socket.Handle, ref message, 0, out var sent, IntPtr.Zero, IntPtr.Zero) != 0)
                        throw new SocketException(WSAGetLastError());
                    if (sent != payload.Length) throw new DhcpTransportException("Windows sent only part of the DHCP reply.");
                } finally {
                    if (bufferPin.IsAllocated) bufferPin.Free();
                    if (payloadPin.IsAllocated) payloadPin.Free();
                    if (controlPin.IsAllocated) controlPin.Free();
                    if (namePin.IsAllocated) namePin.Free();
                }
            }
        }
    }

    public sealed class DhcpLease {
        public string Address { get; internal set; }
        public string ClientMac { get; internal set; }
        public DateTime ExpiresAt { get; internal set; }
    }

    public sealed class Server : IDisposable {
        private sealed class Lease {
            internal uint Address, OfferId;
            internal DateTime Expires, OfferUntil;
            internal bool Bound;
            internal byte[] Mac;
        }

        private readonly IDhcpServerLink link;
        private readonly byte[] bootFile;
        private readonly uint address, first, last, mask, broadcast, seconds, nextServer;
        private readonly int maxPayload;
        private readonly IDictionary<byte, byte[]> options;
        private readonly Func<DateTime> time;
        private readonly Dictionary<string, Lease> leases = new Dictionary<string, Lease>(StringComparer.Ordinal);
        private readonly Dictionary<uint, Lease> allocated = new Dictionary<uint, Lease>();
        private readonly Dictionary<uint, DateTime> declined = new Dictionary<uint, DateTime>();
        private readonly Queue<DhcpEvent> events = new Queue<DhcpEvent>();
        private uint next;
        private DateTime sweepAt, reportSendFailureAt;

        public Server(DhcpLink link, byte[] mac, IPAddress address, IPAddress first, IPAddress last, int prefix,
            uint seconds, IPAddress nextServer, int mtu, IDictionary<byte, byte[]> options)
            : this(link, mac, address, first, last, prefix, seconds, nextServer, mtu, options, Clock()) { }

        internal Server(DhcpLink link, byte[] mac, IPAddress address, IPAddress first, IPAddress last, int prefix,
            uint seconds, IPAddress nextServer, int mtu, IDictionary<byte, byte[]> options, Func<DateTime> time)
            : this(new EthernetDhcpServerLink(link, mac), address, first, last, prefix, seconds, nextServer, mtu, options, time) { }

        public Server(WindowsDhcpServerLink link, IPAddress address, IPAddress first, IPAddress last, int prefix,
            uint seconds, IPAddress nextServer, int mtu, IDictionary<byte, byte[]> options)
            : this(link, address, first, last, prefix, seconds, nextServer, mtu, options, Clock()) { }

        internal Server(IDhcpServerLink link, IPAddress address, IPAddress first, IPAddress last, int prefix,
            uint seconds, IPAddress nextServer, int mtu, IDictionary<byte, byte[]> options, Func<DateTime> time) {
            this.link = link;
            this.address = Wire.U32(address.GetAddressBytes(), 0);
            this.first = next = Wire.U32(first.GetAddressBytes(), 0);
            this.last = Wire.U32(last.GetAddressBytes(), 0);
            mask = uint.MaxValue << (32 - prefix);
            broadcast = this.address | ~mask;
            this.seconds = seconds;
            this.nextServer = nextServer == null ? 0 : Wire.U32(nextServer.GetAddressBytes(), 0);
            this.options = options;
            this.time = time;
            maxPayload = Math.Min(mtu, 1500) - 28;
            if (options.TryGetValue(67, out var file) && file.Length < 128) bootFile = file;
            events.Enqueue(new DhcpEvent { Direction = "Status", Message = "Listening", Source = address.ToString(),
                Detail = "Pool " + first + " – " + last + " /" + prefix + ", lease " + seconds + " s." });
        }

        private static Func<DateTime> Clock() {
            DateTime start = DateTime.UtcNow;
            var clock = Stopwatch.StartNew();
            return () => start + clock.Elapsed;
        }

        public long LeaseVersion { get; private set; }
        public DhcpLease[] GetLeases() {
            return leases.Values.Where(lease => lease.Bound).OrderBy(lease => lease.Address).Select(lease => new DhcpLease {
                Address = Wire.Address(lease.Address), ClientMac = Wire.Hex(lease.Mac), ExpiresAt = lease.Expires
            }).ToArray();
        }

        public DhcpEvent NextEvent() { return events.Count == 0 ? null : events.Dequeue(); }

        private bool OnSubnet(uint ip) {
            return Wire.IsUnicast(ip) && ip > (address & mask) && ip < broadcast;
        }

        private bool Available(uint ip) { return ip >= first && ip <= last && !allocated.ContainsKey(ip); }

        private uint FindAddress(uint requested) {
            if (Available(requested)) return requested;
            for (uint count = 0; count <= last - first; count++) {
                uint candidate = next;
                next = next == last ? first : next + 1;
                if (Available(candidate)) return candidate;
            }
            return 0;
        }

        private void RemoveLease(string key, Lease lease) {
            leases.Remove(key);
            allocated.Remove(lease.Address);
            if (lease.Bound) LeaseVersion++;
        }

        private void Expire(DateTime now) {
            foreach (var item in leases.Where(item => item.Value.Expires <= now).ToArray())
                ExpireLease(item.Key, item.Value, now);
            foreach (var item in declined.Where(item => item.Value <= now).ToArray()) {
                declined.Remove(item.Key);
                allocated.Remove(item.Key);
            }
        }

        private Lease ExpireLease(string key, Lease lease, DateTime now) {
            if (lease.Bound && lease.OfferUntil > now) {
                lease.Bound = false;
                lease.Expires = lease.OfferUntil;
                LeaseVersion++;
                return lease;
            }
            RemoveLease(key, lease);
            return null;
        }

        private bool Reply(Message request, int type, uint assigned = 0, DateTime? expires = null) {
            bool nak = type == 6;
            var response = new Message {
                Id = request.Id, Address = assigned, Type = type, Server = address, Source = address,
                ClientAddress = nak ? 0 : request.ClientAddress
            };
            bool sendBroadcast = nak || (request.ClientAddress == 0 && (request.Broadcast || !link.CanUnicastBeforeConfiguration));
            response.Destination = sendBroadcast ? Wire.All : request.ClientAddress != 0 ? request.ClientAddress : assigned;
            response.Options.Add(53, new[] { (byte)type });
            response.AddAddress(54, address);
            if (assigned != 0) {
                response.AddAddress(51, seconds);
                response.AddAddress(58, seconds / 2);
                response.AddAddress(59, seconds * 7 / 8);
            }
            if (request.Options.TryGetValue(61, out var identifier)) response.Options.Add(61, identifier);
            var omitted = new List<byte>();
            if (!nak) {
                response.AddAddress(1, mask);
                int advertised = request.Options.TryGetValue(57, out var size) ? Wire.U16(size, 0) : 576;
                int remaining = Math.Min(maxPayload, Math.Max(576, advertised) - 28) -
                    241 - response.Options.Sum(option => option.Value.Length + 2);
                // Give requested values precedence when a client's message budget is small.
                request.Options.TryGetValue(55, out var requested);
                var ordered = (requested ?? Array.Empty<byte>()).Concat(options.Keys).Distinct();
                foreach (byte code in ordered) {
                    if (!options.TryGetValue(code, out var data)) continue;
                    if (data.Length + 2 > remaining) {
                        omitted.Add(code);
                        continue;
                    }
                    response.Options.Add(code, data);
                    remaining -= data.Length + 2;
                }
            }
            var payload = response.Encode(request.ClientMac, request.Broadcast, 0, true,
                nak ? 0 : nextServer, nak ? null : bootFile);
            byte[] frame;
            try { frame = link.Send(request, payload, address, response.Destination); }
            catch (DhcpTransportException ex) {
                DateTime now = time();
                if (now >= reportSendFailureAt) {
                    events.Enqueue(new DhcpEvent { Direction = "Status", Message = "DHCP reply could not be sent", Detail = ex.Message });
                    reportSendFailureAt = now.AddSeconds(1);
                }
                return false;
            }
            var record = response.Describe(request.ClientMac, "Sent", "Serving", frame);
            if (omitted.Count != 0) record.Detail = "Omitted options to fit the client's message size: " + string.Join(", ", omitted);
            record.ExpiresAt = expires;
            record.RenewAt = expires?.AddSeconds((double)(seconds / 2) - seconds);
            record.RebindAt = expires?.AddSeconds((double)(seconds * 7 / 8) - seconds);
            events.Enqueue(record);
            return true;
        }

        private void Offer(Message request, string key, Lease lease, DateTime now) {
            if (lease == null) {
                uint offered = FindAddress(request.Integer(50));
                if (offered == 0) {
                    events.Enqueue(new DhcpEvent { Direction = "Status", Message = "Pool exhausted", ClientMac = Wire.Hex(request.ClientMac) });
                    return;
                }
                lease = new Lease { Address = offered };
                if (!Reply(request, 2, offered)) return;
                leases.Add(key, lease);
                allocated.Add(offered, lease);
            } else if (!Reply(request, 2, lease.Address)) {
                return;
            }
            lease.OfferId = request.Id;
            lease.OfferUntil = now.AddSeconds(45);
            if (!lease.Bound) lease.Expires = lease.OfferUntil;
        }

        private void Request(Message request, string key, Lease lease, DateTime now) {
            uint requested = request.Integer(50);
            if (request.Server != 0) {
                // SELECTING. Release a pending offer when the client chooses a different server.
                if (requested == 0 || request.ClientAddress != 0) return;
                if (request.Server != address) {
                    if (lease != null && !lease.Bound && lease.OfferId == request.Id) RemoveLease(key, lease);
                    return;
                }
                if (lease == null || lease.OfferId != request.Id || lease.OfferUntil <= now) return;
            } else if (request.ClientAddress != 0) {
                // RENEWING or REBINDING.
                if (requested != 0 || lease == null || !lease.Bound) return;
                requested = request.ClientAddress;
            } else {
                if (requested == 0) return;
                if (OnSubnet(requested) && (lease == null || !lease.Bound)) {
                    // The pool is dedicated to this server. Decline only a conflict with a current binding.
                    if (allocated.TryGetValue(requested, out var other) && other != null && other.Bound && other.Expires > now)
                        Reply(request, 6);
                    return;
                }
            }
            if (lease == null || lease.Address != requested || !OnSubnet(requested)) {
                Reply(request, 6);
                return;
            }
            DateTime expiry = now.AddSeconds(seconds);
            if (!Reply(request, 5, requested, expiry)) return;
            lease.Bound = true;
            lease.Expires = expiry;
            lease.Mac = request.ClientMac;
            LeaseVersion++;
        }

        private void Handle(Message request, byte[] frame, DateTime now) {
            if (request == null || (request.Destination != Wire.All && request.Destination != broadcast && request.Destination != address) ||
                !Wire.IsUnicastMac(request.ClientMac) ||
                (request.Options.TryGetValue(50, out var requested) && (requested.Length != 4 || request.Integer(50) == 0)) ||
                (request.Options.TryGetValue(54, out var id) && (id.Length != 4 || !Wire.IsUnicast(request.Server))) ||
                (request.Options.TryGetValue(57, out var size) && size.Length != 2) ||
                (request.Options.TryGetValue(61, out var identifier) && (identifier.Length < 2 || identifier.Length > 255))) return;
            if (request.Type != 1 && request.Type != 3 && request.Type != 4 && request.Type != 7 && request.Type != 8) return;
            string key = identifier == null ? "mac:" + Wire.Hex(request.ClientMac) : "id:" + Wire.Hex(identifier);
            leases.TryGetValue(key, out var lease);
            if (lease != null && lease.Expires <= now) lease = ExpireLease(key, lease, now);
            if (request.Server != 0 && request.Server != address && request.Type != 3) return;
            var record = request.Describe(request.ClientMac, "Received", "Serving", frame);
            if (requested != null && request.ClientAddress == 0) record.Address = Wire.Address(request.Integer(50));
            events.Enqueue(record);
            switch (request.Type) {
                case 1:
                    if (request.ClientAddress == 0 && request.Server == 0) Offer(request, key, lease, now);
                    break;
                case 3:
                    Request(request, key, lease, now);
                    break;
                case 4:
                    if (lease != null && request.Server == address && request.ClientAddress == 0 && request.Integer(50) == lease.Address) {
                        RemoveLease(key, lease);
                        declined[lease.Address] = now.AddMinutes(10);
                        allocated.Add(lease.Address, null);
                    }
                    break;
                case 7:
                    if (lease != null && lease.Bound && request.Server == address && request.ClientAddress == lease.Address)
                        RemoveLease(key, lease);
                    break;
                case 8:
                    if (OnSubnet(request.ClientAddress) && requested == null) Reply(request, 5);
                    break;
            }
        }

        public void Update() {
            DateTime now = time();
            if (now >= sweepAt) {
                Expire(now);
                sweepAt = now.AddSeconds(1);
            }
            for (int i = 0; i < 64; i++) {
                if (!link.Read(out var request, out var frame)) break;
                Handle(request, frame, now);
            }
        }

        public void Dispose() { link.Dispose(); }
    }

    internal static class OptionNames {
        private static readonly string[] Standard = (
            "Pad|Subnet Mask|Time Offset|Router|Time Server|IEN-116 Name Server|Domain Name Server|Log Server|Cookie Server|LPR Server|" +
            "Impress Server|Resource Location Server|Host Name|Boot File Size|Merit Dump File|Domain Name|Swap Server|Root Path|Extensions Path|IP Forwarding|" +
            "Non-Local Source Routing|Policy Filter|Maximum Datagram Reassembly Size|Default IP TTL|Path MTU Aging Timeout|Path MTU Plateau Table|Interface MTU|All Subnets Local|Broadcast Address|Perform Mask Discovery|" +
            "Mask Supplier|Perform Router Discovery|Router Solicitation Address|Static Route|Trailer Encapsulation|ARP Cache Timeout|Ethernet Encapsulation|TCP Default TTL|TCP Keepalive Interval|TCP Keepalive Garbage|" +
            "NIS Domain|NIS Servers|NTP Servers|Vendor-Specific Information|NetBIOS Name Servers|NetBIOS Datagram Distribution Servers|NetBIOS Node Type|NetBIOS Scope|X Window Font Servers|X Window Display Managers|" +
            "Requested IP Address|IP Address Lease Time|Option Overload|DHCP Message Type|DHCP Server Identifier|Parameter Request List|DHCP Message|Maximum DHCP Message Size|Renewal Time (T1)|Rebinding Time (T2)|" +
            "Vendor Class Identifier|Client Identifier|NetWare/IP Domain|NetWare/IP Information|NIS+ Domain|NIS+ Servers|TFTP Server Name|Boot File Name|Mobile IP Home Agents|SMTP Servers|" +
            "POP3 Servers|NNTP Servers|WWW Servers|Finger Servers|IRC Servers|StreetTalk Servers|StreetTalk Directory Assistance Servers|User Class|SLP Directory Agent|SLP Service Scope|" +
            "Rapid Commit|Client FQDN|Relay Agent Information|iSNS||NDS Servers|NDS Tree Name|NDS Context|BCMCS Controller Domain Names|BCMCS Controller IPv4 Addresses|" +
            "Authentication|Client Last Transaction Time|Associated IP Addresses|Client System Architecture|Client Network Device Interface|LDAP||Client Machine Identifier|User Authentication|Civic Location|" +
            "POSIX Time Zone|Time Zone Database Name").Split('|');
        private static readonly Dictionary<int, string> Extended = new Dictionary<int, string> {
            {108,"IPv6-Only Preferred"}, {109,"Softwire Source Address"}, {112,"NetInfo Parent Server Address"},
            {113,"NetInfo Parent Server Tag"}, {114,"Captive Portal"}, {116,"Auto-Configure"}, {117,"Name Service Search"},
            {118,"Subnet Selection"}, {119,"Domain Search"}, {120,"SIP Servers"}, {121,"Classless Static Route"},
            {122,"CableLabs Client Configuration"}, {123,"Geographic Location"}, {124,"Vendor-Identifying Vendor Class"},
            {125,"Vendor-Identifying Vendor-Specific Information"}, {136,"PANA Agent"}, {137,"LoST Server Domain Name"},
            {138,"CAPWAP Access Controller Addresses"}, {139,"MoS IPv4 Addresses"}, {140,"MoS Domain Names"},
            {141,"SIP UA Configuration Service Domains"}, {142,"ANDSF IPv4 Addresses"}, {143,"Secure Zero Touch Provisioning Redirect"},
            {144,"Geospatial Location with Uncertainty"}, {145,"Force Renew Nonce Capable"}, {146,"RDNSS Selection"},
            {147,"DOTS Agent Domain Name"}, {148,"DOTS Agent IPv4 Addresses"}, {150,"TFTP Server Addresses"},
            {151,"Leasequery Status Code"}, {152,"Leasequery Base Time"}, {153,"Start Time of State"},
            {154,"Query Start Time"}, {155,"Query End Time"}, {156,"DHCP State"}, {157,"Leasequery Data Source"},
            {158,"PCP Servers"}, {159,"Port Parameters"}, {161,"Manufacturer Usage Description URL"}, {162,"Encrypted DNS Servers"},
            {175,"Etherboot (vendor-specific)"}, {176,"IP Telephone (vendor-specific)"}, {177,"Etherboot / PacketCable (vendor-specific)"},
            {208,"PXELINUX Magic"}, {209,"Configuration File"}, {210,"Path Prefix"}, {211,"Reboot Time"},
            {212,"6rd"}, {213,"Access Network Domain Name"}, {220,"Subnet Allocation"}, {221,"Virtual Subnet Selection"},
            {249,"Microsoft Classless Static Route"}, {252,"Web Proxy Auto-Discovery"}, {255,"End"}
        };
        private static readonly HashSet<int> Addresses = new HashSet<int> {
            1,3,4,5,6,7,8,9,10,11,16,28,32,41,42,44,45,48,49,50,54,65,68,69,70,71,72,73,74,75,76,85,89,92,112,118,138,142,148,150
        };
        private static readonly HashSet<int> Text = new HashSet<int> {
            12,14,15,17,18,40,47,56,60,62,64,66,67,86,87,95,100,101,113,114,161,209,210,252
        };

        private static string Name(int code) {
            if (code < Standard.Length && Standard[code].Length != 0) return Standard[code];
            if (Extended.TryGetValue(code, out var name)) return name;
            if (code >= 224 && code <= 254) return "Private Use";
            if (code >= 128 && code <= 135) return "Vendor-Specific";
            return "Unknown Option";
        }

        internal static bool TryRoute(byte[] data, ref int i, out int prefix, out uint destination, out uint gateway) {
            prefix = data[i++];
            destination = gateway = 0;
            int octets = (prefix + 7) / 8;
            if (prefix > 32 || i + octets + 4 > data.Length) return false;
            for (int octet = 0; octet < octets; octet++) destination |= (uint)data[i++] << (24 - 8 * octet);
            if (prefix > 0) destination &= uint.MaxValue << (32 - prefix);
            gateway = Wire.U32(data, i);
            i += 4;
            return true;
        }

        private static string DomainSearch(byte[] data) {
            var names = new List<string>();
            for (int next = 0; next < data.Length;) {
                var labels = new List<string>();
                int position = next, limit = next, wireLength = 1;
                bool followed = false;
                while (true) {
                    if (position >= data.Length) return null;
                    int length = data[position++];
                    if (length == 0) {
                        if (!followed) next = position;
                        break;
                    }
                    if ((length & 192) == 192) {
                        if (position >= data.Length) return null;
                        int pointer = ((length & 63) << 8) | data[position++];
                        if (pointer >= limit) return null;
                        if (!followed) next = position;
                        limit = position = pointer;
                        followed = true;
                    } else {
                        wireLength += length + 1;
                        if (length > 63 || wireLength > 255 || position + length > data.Length) return null;
                        labels.Add(DecodeText(Wire.Slice(data, position, length)));
                        position += length;
                    }
                }
                names.Add(labels.Count == 0 ? "." : string.Join(".", labels));
            }
            return string.Join(", ", names);
        }

        private static string DecodeText(byte[] data) {
            return string.Concat(Encoding.UTF8.GetString(data).TrimEnd('\0').Select(c =>
                char.IsControl(c) || char.GetUnicodeCategory(c) == System.Globalization.UnicodeCategory.Format
                    ? "\\u" + ((int)c).ToString("X4") : c.ToString()));
        }

        private static string Value(int code, byte[] data) {
            if (Text.Contains(code)) return DecodeText(data);
            if (Addresses.Contains(code) && data.Length > 0 && data.Length % 4 == 0)
                return string.Join(", ", Enumerable.Range(0, data.Length / 4).Select(i => Wire.Address(Wire.U32(data, i * 4))));
            if (code == 53 && data.Length == 1) return Message.TypeName(data[0]);
            if (code == 55) return string.Join(", ", data.Select(value => Name(value) + " (" + value + ")"));
            if (code == 61 && data.Length == 7 && data[0] == 1) return "Ethernet " + Wire.Hex(Wire.Slice(data, 1, 6));
            if (code == 52 && data.Length == 1 && data[0] >= 1 && data[0] <= 3)
                return new[] { "", "Boot file", "Server name", "Boot file and server name" }[data[0]];
            if ((code == 13 || code == 26 || code == 57) && data.Length == 2) return Wire.U16(data, 0).ToString();
            if ((code == 2 || code == 24 || code == 35 || code == 38 || code == 51 || code == 58 || code == 59 || code == 108 || code == 211) && data.Length == 4) {
                uint seconds = Wire.U32(data, 0);
                if (seconds == uint.MaxValue && code == 51) return "Infinite";
                return (code == 2 ? ((int)seconds).ToString() : seconds.ToString()) + " s";
            }
            if (code == 119) return DomainSearch(data);
            if (code == 121 || code == 249) {
                var routes = new List<string>();
                for (int i = 0; i < data.Length;) {
                    if (!TryRoute(data, ref i, out var prefix, out var destination, out var gateway)) return null;
                    routes.Add(Wire.Address(destination) + "/" + prefix + " via " + Wire.Address(gateway));
                }
                return string.Join(", ", routes);
            }
            return data.Length == 0 ? "Present" : null;
        }

        internal static DhcpOption Describe(int code, byte[] data) {
            string hex = Wire.Hex(data);
            return new DhcpOption { Code = code, Name = Name(code), Value = Value(code, data) ?? hex, Hex = hex };
        }
    }

    public sealed class Client : IDisposable {
        private enum Phase { Discovering, Requesting, Bound, Renewing, Rebinding }
        private readonly DhcpLink link;
        private readonly Func<double> seconds;
        private readonly byte[] mac = new byte[6];
        private readonly byte[] ethernetMac;
        private readonly byte[] clientId = new byte[7];
        private readonly double quiet;
        private readonly Queue<DhcpEvent> events = new Queue<DhcpEvent>();
        private readonly Dictionary<uint, Phase> transactions = new Dictionary<uint, Phase>();
        private readonly Queue<uint> recentIds = new Queue<uint>();
        private Phase phase = Phase.Discovering;
        private uint xid, offerAddress, offerServer, address, server, relay, nextHop;
        private byte[] serverMac;
        private double nextSend, deadline, started, discoverSeconds, requestedAt, renewAt, rebindAt, expireAt, probeUntil;
        private int tries;
        private bool startedRequest, closed, received;

        public Client(DhcpLink link, double quiet) : this(link, quiet, Stopwatch.StartNew()) { }
        private Client(DhcpLink link, double quiet, Stopwatch clock) : this(link, quiet, () => clock.Elapsed.TotalSeconds) { }

        public Client(DhcpLink link, double quiet, Func<double> seconds) {
            this.link = link;
            this.seconds = seconds;
            this.quiet = quiet;
            RandomNumberGenerator.Fill(mac);
            mac[0] = (byte)((mac[0] & 0xfc) | 2);
            ethernetMac = link.EthernetMac ?? mac;
            mac.CopyTo(clientId, 1);
            clientId[0] = 1;
            link.Register(mac);
        }

        private uint NewTransactionId() {
            var id = new byte[4];
            uint candidate;
            do {
                RandomNumberGenerator.Fill(id);
                candidate = Wire.U32(id, 0);
            } while (candidate == 0 || transactions.ContainsKey(candidate));
            return candidate;
        }

        private void Begin(Phase state, double now) {
            xid = NewTransactionId();
            if (recentIds.Count == 16) transactions.Remove(recentIds.Dequeue());
            recentIds.Enqueue(xid);
            transactions.Add(xid, state);
            tries = 0;
            phase = state;
            started = nextSend = now;
        }

        private void Send(int type, double now) {
            bool choosing = type == 3 && phase == Phase.Requesting;
            bool broadcast = type == 1 || type == 4 || choosing || phase == Phase.Rebinding && type == 3;
            var packet = new Message {
                Id = xid, Type = type, Source = link.SourceAddress != 0 ? link.SourceAddress : type == 7 || type == 3 && !choosing ? address : 0,
                Destination = broadcast ? Wire.All : server, Address = choosing ? offerAddress : 0,
                ClientAddress = type == 7 || type == 3 && !choosing ? address : 0,
                Server = choosing ? offerServer : type == 4 || type == 7 ? server : 0
            };
            packet.Options.Add(53, new[] { (byte)type });
            packet.Options.Add(61, clientId);
            if (choosing || type == 4) packet.AddAddress(50, choosing ? offerAddress : address);
            if (packet.Server != 0) packet.AddAddress(54, packet.Server);
            if (type == 1 || type == 3) {
                packet.Options.Add(57, new byte[] { 2, 64 });
                packet.Options.Add(55, new byte[] { 1, 3, 6, 12, 15, 26, 28, 42, 51, 58, 59, 119, 121, 114, 252 });
            }
            double elapsed = type == 4 || type == 7 ? 0 : choosing ? discoverSeconds : Math.Max(0, now - started);
            if (type == 1) discoverSeconds = elapsed;
            var payload = packet.Encode(mac, broadcast && packet.ClientAddress == 0, elapsed);
            var frame = Wire.Datagram(ethernetMac, broadcast ? Wire.Broadcast : serverMac, packet.Source, packet.Destination, payload);
            link.Send(frame);
            events.Enqueue(packet.Describe(mac, "Sent", type == 7 ? "Release" : type == 4 ? "Address conflict" : phase.ToString(),
                link.HasEthernetHeader ? frame : null));
            if (type == 3) requestedAt = now;
            tries++;
        }

        private void Note(string message, string detail) {
            events.Enqueue(new DhcpEvent { Direction = "Status", Message = message, Detail = detail,
                ClientMac = Wire.Hex(mac), Phase = phase.ToString(), Address = address == 0 ? null : Wire.Address(address) });
        }

        private uint NextHop(Message packet) {
            if (packet.Source == server) return server;
            if (packet.Options.TryGetValue(121, out var routes)) {
                int best = -1;
                uint hop = 0;
                for (int i = 0; i < routes.Length && OptionNames.TryRoute(routes, ref i, out var prefix, out var network, out var router);) {
                    uint mask = prefix == 0 ? 0 : uint.MaxValue << (32 - prefix);
                    if (prefix <= best || (server & mask) != network) continue;
                    best = prefix;
                    hop = router == 0 ? server : router;
                }
                if (hop != 0) return hop;
            }
            uint subnet = packet.Integer(1);
            if (subnet != 0 && (server & subnet) == (address & subnet)) return server;
            if (packet.Options.TryGetValue(3, out var routers) && routers.Length >= 4) {
                uint router = Wire.U32(routers, 0);
                if (Wire.IsUnicast(router)) return router;
            }
            return relay;
        }

        private void Bind(Message packet, DhcpEvent record, double now) {
            bool newLease = address == 0;
            if (newLease) address = packet.Address;
            server = packet.Server;
            relay = packet.Source;
            serverMac = packet.SourceMac;
            nextHop = NextHop(packet);
            uint duration = packet.Integer(51);
            if (duration == uint.MaxValue) {
                renewAt = rebindAt = expireAt = double.PositiveInfinity;
            } else {
                double renewal = packet.Integer(58), rebinding = packet.Integer(59);
                if (rebinding <= 0 || rebinding >= duration) rebinding = duration * 0.875;
                if (renewal <= 0 || renewal >= rebinding) {
                    renewal = duration * 0.5;
                    if (renewal >= rebinding) renewal = rebinding * 0.5;
                }
                renewAt = requestedAt + renewal;
                rebindAt = requestedAt + rebinding;
                expireAt = requestedAt + duration;
                record.RenewAt = record.Time.AddSeconds(renewAt - now);
                record.RebindAt = record.Time.AddSeconds(rebindAt - now);
                record.ExpiresAt = record.Time.AddSeconds(expireAt - now);
            }
            phase = Phase.Bound;
            if (newLease && link.SourceAddress == 0) {
                probeUntil = now + 1;
                link.Send(Wire.Arp(ethernetMac, null, 0, address));
            }
            if (link.SourceAddress == 0 && nextHop != relay && Wire.IsUnicast(nextHop)) link.Send(Wire.Arp(ethernetMac, null, 0, nextHop));
        }

        private void Reply(Message packet, double now, byte[] ethernetFrame) {
            if (packet.Type == 9 && address != 0 && packet.Source == server && packet.Destination == address) {
                var force = packet.Describe(mac, "Received", phase.ToString(), ethernetFrame);
                force.Detail = "Server-initiated renewal requires authentication.";
                events.Enqueue(force);
                received = true;
                deadline = now + quiet;
                return;
            }
            if (!transactions.TryGetValue(packet.Id, out var sentPhase)) return;
            bool active = packet.Id == xid;
            var record = packet.Describe(mac, "Received", (active ? phase : sentPhase).ToString(), ethernetFrame);
            bool expectedServer = tries > 0 && Wire.IsUnicast(packet.Server) && (phase == Phase.Requesting ? packet.Server == offerServer :
                phase == Phase.Renewing ? packet.Server == server : phase == Phase.Rebinding);
            received = true;
            deadline = now + quiet;
            events.Enqueue(record);
            if (!active) return;
            if (packet.Type == 2 && phase == Phase.Discovering && Wire.IsUnicast(packet.Address) && Wire.IsUnicast(packet.Server)) {
                if (link.IsHostAddress(packet.Address)) {
                    record.Detail = "The offered address is already configured on this host.";
                    return;
                }
                offerAddress = packet.Address;
                offerServer = packet.Server;
                phase = Phase.Requesting;
                tries = 0;
                nextSend = now;
            } else if (packet.Type == 5 && expectedServer && (phase == Phase.Requesting ? packet.Address == offerAddress :
                packet.Address == 0 || packet.Address == address)) {
                if (packet.Integer(51) == 0) record.Detail = "The ACK did not supply a valid lease time.";
                else Bind(packet, record, now);
            } else if (packet.Type == 6 && expectedServer) {
                address = 0;
                Begin(Phase.Discovering, now + 1);
            }
        }

        private void Arp(byte[] frame, double now) {
            if (address == 0 || now >= expireAt || frame.Length < 42 || Wire.U16(frame, 14) != 1 || Wire.U16(frame, 16) != 0x800 ||
                frame[18] != 6 || frame[19] != 4 || !Wire.Matches(frame, 6, Wire.Slice(frame, 22, 6)) ||
                Wire.Matches(frame, 22, ethernetMac)) return;
            int operation = Wire.U16(frame, 20);
            if (operation != 1 && operation != 2) return;
            uint sender = Wire.U32(frame, 28), target = Wire.U32(frame, 38);
            if (sender == address || sender == 0 && target == address && now < probeUntil) {
                Note("Address conflict", "Another client is using or probing the leased address.");
                Send(4, now);
                address = 0;
                Begin(Phase.Discovering, now + 10);
                return;
            }
            var senderMac = Wire.Slice(frame, 22, 6);
            if (sender == nextHop && operation == 2 && Wire.Matches(frame, 32, ethernetMac)) serverMac = senderMac;
            if (now >= probeUntil && target == address && operation == 1 && (sender == server || sender == relay || sender == nextHop))
                link.Send(Wire.Arp(ethernetMac, senderMac, address, sender, true));
        }

        public bool Finished { get; private set; }
        public DhcpEvent NextEvent() { return events.Count == 0 ? null : events.Dequeue(); }

        public void Update() {
            double now = seconds();
            if (closed || Finished) return;
            if (!startedRequest) {
                startedRequest = true;
                Begin(Phase.Discovering, now);
                deadline = now + quiet;
            }
            for (int i = 0; i < 128; i++) {
                var frame = link.Receive();
                if (frame == null) break;
                if (frame.Length < 14) continue;
                if (Wire.U16(frame, 12) == 0x806) Arp(frame, now);
                else {
                    var packet = Message.Reply(frame, mac);
                    if (packet != null) Reply(packet, now, link.HasEthernetHeader ? frame : null);
                }
            }
            if (quiet > 0 && now >= deadline) {
                if (!received) Note("No DHCP response", "The response window expired. Check that the selected adapter is on the network served by DHCP, then retry.");
                else if (phase == Phase.Requesting) Note("No DHCPACK", "The selected server did not confirm the lease. Check the DHCP server logs or retry with a longer -QuietSeconds window.");
                Finished = true;
                return;
            }
            if (address != 0 && now >= expireAt) {
                Note("Lease expired", quiet == 0 ? "Starting discovery again." : null);
                address = 0;
                if (quiet == 0) Begin(Phase.Discovering, now);
            } else if (quiet == 0 && address != 0 && phase != Phase.Rebinding && now >= rebindAt) {
                if (phase == Phase.Bound) Begin(Phase.Rebinding, now);
                else { phase = Phase.Rebinding; nextSend = now; }
            } else if (quiet == 0 && phase == Phase.Bound && now >= renewAt) {
                Begin(Phase.Renewing, now);
            }
            if (phase == Phase.Bound || now < nextSend) return;
            if (phase == Phase.Requesting && tries == 4) Begin(Phase.Discovering, now);
            Send(phase == Phase.Discovering ? 1 : 3, now);
            if (phase == Phase.Renewing || phase == Phase.Rebinding) {
                double boundary = phase == Phase.Renewing ? rebindAt : expireAt;
                nextSend = now + Math.Max(1, (boundary - now) / 2);
            } else {
                nextSend = now + Math.Min(64, 4 * Math.Pow(2, Math.Min(tries - 1, 4))) + mac[5] / 255.0 - 0.5;
            }
        }

        public void Dispose() {
            if (closed) return;
            closed = true;
            try {
                double now = seconds();
                if (address != 0 && now < expireAt && !link.IsHostAddress(address)) {
                    xid = NewTransactionId();
                    Send(7, now);
                }
            } catch (DhcpTransportException ex) when ((link is LinuxPacketLink || link is RelayedDhcpEthernetLink &&
                RuntimeInformation.IsOSPlatform(OSPlatform.Linux)) && ex.InnerException is Win32Exception native &&
                LinuxPacketLink.IsTemporaryNetworkError(native.NativeErrorCode)) {
                // The client cannot deliver a best-effort release while the interface is down.
            } finally { link.Dispose(); }
        }
    }
}
'@

foreach ($file in 'DiscoveryAddresses.cs','DiscoveryTopology.cs','DiscoveryServices.cs','PktmonDiscoveryLink.cs','WindowsDhcpReplyCapture.cs','DhcpPacketLinks.cs','LinuxPacketLink.cs') {
    $script:DhcpClientSource += "`n" + [IO.File]::ReadAllText((Join-Path $script:NetworkToolsRoot "src/$file"))
}

function Initialize-DhcpClient {
    $hash = [Security.Cryptography.SHA256]::Create()
    try { $digest = [BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($script:DhcpClientSource))).Replace('-', '') }
    finally { $hash.Dispose() }
    $namespace = 'NetworkTools.Dhcp.N' + $digest.Substring(0, 16)
    $typeName = "$namespace.Client"
    if (!($typeName -as [type])) {
        [Threading.Monitor]::Enter([string]::Intern($typeName))
        try {
            if (!($typeName -as [type])) { Import-NetworkToolsCompiledType -Engine dhcp -TypeName $typeName -TypeDefinition ($script:DhcpClientSource.Replace('__NAMESPACE__', $namespace)) }
        } finally { [Threading.Monitor]::Exit([string]::Intern($typeName)) }
    }
    $namespace
}

function Get-DhcpAdapters {
    param ([switch]$IncludeDown,
        [Net.NetworkInformation.NetworkInterface[]]$NetworkInterfaces = [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces())

    $NetworkInterfaces.Where({
        ($IncludeDown -or (Test-NetworkAdapterUp $_)) -and $_.NetworkInterfaceType -notin 'Loopback','Tunnel' -and
        $_.GetPhysicalAddress().GetAddressBytes().Length -eq 6
    })
}

function Select-DhcpAutomaticAdapter {
    param ([object[]]$Adapters)

    if ($Adapters.Count -eq 1) { return $Adapters[0] }
    $withGateway = @($Adapters.Where({
        $_.GetIPProperties().GatewayAddresses.Where({ $_.Address.AddressFamily -eq 'InterNetwork' -and $_.Address -ne [ipaddress]::Any }).Count -gt 0
    }))
    if ($withGateway.Count -eq 1) { return $withGateway[0] }
}

function Get-DhcpAdapter {
    param ([string]$InterfaceName, [switch]$ForDiscoverySender, [object[]]$AdapterList)

    $adapters = @(if ($PSBoundParameters.ContainsKey('AdapterList')) { $AdapterList }
        elseif ($ForDiscoverySender) { Get-DiscoverySenderAdapters } else { Get-DhcpAdapters })
    if ($InterfaceName) {
        $adapters = @($adapters.Where({ $_.Name -eq $InterfaceName -or $_.Id -eq $InterfaceName }))
        if ($adapters.Count -eq 1) { return $adapters[0] }
        throw "No active Ethernet adapter matched '$InterfaceName'. Connect or enable it, or choose an active adapter."
    }
    if (!$adapters.Count) { throw 'No active Ethernet adapter is available. Connect or enable an adapter, then retry.' }
    $automatic = Select-DhcpAutomaticAdapter $adapters
    if ($automatic) { return $automatic }
    if ($ForDiscoverySender) { throw 'Choose the adapter connected to the network you want to advertise on.' }
    throw "Automatic selection found multiple eligible adapters ($($adapters.Name -join ', ')). Choose an adapter in the web UI or pass its name with -InterfaceName."
}

function Test-DhcpPacketPrivileges {
    if ($IsWindows) {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try {
            return [Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        } finally { $identity.Dispose() }
    }
    if ($IsLinux) {
        try { $status = [IO.File]::ReadAllText('/proc/self/status') }
        catch [IO.IOException], [UnauthorizedAccessException] { return $false }
        if ($status -match '(?m)^CapEff:[ \t]+([0-9a-f]+)') {
            return ([Convert]::ToUInt64($Matches[1], 16) -band 0x2000) -ne 0
        }
    }
    return $false
}

function Get-DhcpXdpAccess {
    param ([string]$Namespace = (Initialize-DhcpClient), [bool]$Elevated, [switch]$PendingRestart, [switch]$ViaHelper)

    $access = @{ installed = $false; available = $false; canInstall = $false; reason = '' }
    if (!$IsWindows) {
        $access.reason = 'XDP for Windows is available on Windows.'
        return $access
    }
    if ($PendingRestart) {
        $access.reason = 'Restart Windows to complete XDP setup.'
        return $access
    }
    try { $driver = Get-NetworkToolsXdpStatus $Namespace }
    catch {
        $access.reason = 'Windows did not allow Network Tools to check the XDP installation.'
        return $access
    }
    $access.installed = $driver.installed
    $access.canInstall = !$driver.installed -and $driver.canInstall
    if (!$driver.usable -and !($ViaHelper -and $driver.canElevate)) {
        $capture = "$Namespace.PktmonDiscoveryLink" -as [type]
        $access.needsNetworkAccess = $driver.canElevate -and $capture::IsAvailable
        $access.reason = $driver.reason
        return $access
    }
    $capture = "$Namespace.PktmonDiscoveryLink" -as [type]
    if (!$capture::IsAvailable) {
        $access.reason = 'Packet Monitor streaming is unavailable on this Windows build.'
        return $access
    }
    if (!$Elevated -and !$ViaHelper) {
        $access.needsNetworkAccess = $true
        $access.reason = 'DHCP Ethernet uses network access to capture replies with Packet Monitor.'
        return $access
    }
    $access.available = $true
    $access
}

function Get-DhcpXdpInterfaceIndex {
    param ($Adapter)

    $properties = $Adapter.GetIPProperties()
    $index = $null
    try { $index = $properties.GetIPv4Properties().Index }
    catch { if ($_.Exception.GetBaseException() -isnot [Net.NetworkInformation.NetworkInformationException]) { throw } }
    if (!$index) {
        try { $index = $properties.GetIPv6Properties().Index }
        catch { if ($_.Exception.GetBaseException() -isnot [Net.NetworkInformation.NetworkInformationException]) { throw } }
    }
    if (!$index) { throw "Windows did not report an interface index for '$($Adapter.Name)'." }
    $index
}

function New-DhcpXdpLink {
    param ($Adapter, [string]$Namespace)

    $index = Get-DhcpXdpInterfaceIndex $Adapter
    $wireless = $Adapter.NetworkInterfaceType -eq 'Wireless80211'
    [Net.IPAddress[]]$addresses = @(
        if (!$wireless) {
            $Adapter.GetIPProperties().UnicastAddresses.Address | Where-Object { $_ -and
                ![Net.IPAddress]::IsLoopback($_) -and $_ -ne [Net.IPAddress]::Any -and $_ -ne [Net.IPAddress]::IPv6Any }
        }
    )
    $type = "$Namespace.WindowsXdpDhcpLink" -as [type]
    $link = $type::Open($index, $Adapter.Id, $Adapter.Description, $Adapter.GetPhysicalAddress().GetAddressBytes(), $wireless, $addresses)
    try {
        if ($link.PromiscuousCaptureWarning) {
            Write-Warning "$($link.PromiscuousCaptureWarning) Packet Monitor may miss replies addressed to the temporary MAC."
        }
        $link
    } catch {
        $link.Dispose()
        throw
    }
}

function New-DhcpNpcapLink {
    param ($Adapter, [string]$Namespace)

    $type = "$Namespace.PcapLink" -as [type]
    [byte[]]$ethernetMac = if ($Adapter.NetworkInterfaceType -eq 'Wireless80211') {
        $Adapter.GetPhysicalAddress().GetAddressBytes()
    }
    $type::new(('\Device\NPF_' + $Adapter.Id), $Adapter.Name, $ethernetMac)
}

function New-RelayedDhcpEthernetLink {
    param ($Adapter, [string]$Namespace, $ElevationGrant, [bool]$Npcap)
    [byte[]]$mac = if ($Adapter.NetworkInterfaceType -eq 'Wireless80211') { $Adapter.GetPhysicalAddress().GetAddressBytes() }
    $type = "$Namespace.RelayedDhcpEthernetLink" -as [type]
    $link = $type::new($ElevationGrant.OpenDhcpEthernet($Adapter, $Npcap), $mac)
    try {
        if ($link.PromiscuousCaptureWarning) {
            Write-Warning "$($link.PromiscuousCaptureWarning) Packet Monitor may miss replies addressed to the temporary MAC."
        }
        $link
    } catch {
        $link.Dispose()
        throw
    }
}

function Format-DhcpEvent {
    param ($Event)

    $text = [Text.StringBuilder]::new()
    [void]$text.Append($Event.Time.ToLocalTime().ToString('HH:mm:ss.fff')).Append('  ').Append($Event.Direction).Append('  ').Append($Event.Message)
    if ($Event.TransactionId) {
        [void]$text.Append("  $($Event.Source) -> $($Event.Destination)  XID $($Event.TransactionId)  DHCP MAC $($Event.ClientMac)")
    }
    if ($Event.EthernetSourceMac) {
        [void]$text.AppendLine().Append("  Ethernet $($Event.EthernetSourceMac) -> $($Event.EthernetDestinationMac)")
    }
    if ($Event.Address -and $Event.Address -ne '0.0.0.0') { [void]$text.Append("  Address $($Event.Address)") }
    if ($Event.Detail) { [void]$text.AppendLine().Append('  ').Append($Event.Detail) }
    foreach ($option in $Event.Options) {
        [void]$text.AppendLine().Append(('  {0,3}  {1,-30} {2}' -f $option.Code, $option.Name, $option.Value))
    }
    $text.ToString()
}

function New-DhcpClientSocketLink {
    param ($Adapter, [string]$Namespace, $ElevationGrant)

    if ($IsWindows) {
        $local = $Adapter.GetIPProperties().UnicastAddresses.Where({
            $_.Address.AddressFamily -eq 'InterNetwork' -and $_.Address -ne [ipaddress]::Any
        }) | Sort-Object { $_.PrefixOrigin -ne 'Dhcp' } | Select-Object -First 1
        if (!$local) {
            throw "Windows sockets require an IPv4 address on '$($Adapter.Name)'. Select an adapter with IPv4 configured, or use -UseXdp or -UseNpcap if available."
        }
        $linkType = "$Namespace.WindowsSocketLink" -as [type]
        if ($ElevationGrant) { return $linkType::new($local.Address, $ElevationGrant.DhcpReplyFactory(), $ElevationGrant) }
        return $linkType::new($local.Address)
    }
    $linkType = "$Namespace.LinuxPacketLink" -as [type]
    $linkType::new($Adapter.Name)
}

function Invoke-DhcpClientSession {
    param ([string]$InterfaceName, [double]$QuietSeconds, [switch]$UseEthernet, [switch]$UseXdp, [switch]$UseNpcap,
        [switch]$AsObject, [switch]$XdpPendingRestart, [Threading.CancellationToken]$StopToken, $ElevationGrant, [switch]$AllowTerminalElevation)

    if ($StopToken.IsCancellationRequested) { return }
    if (@($UseEthernet, $UseXdp, $UseNpcap).Where({ $_ }).Count -gt 1) { throw 'Choose one DHCP Ethernet transport.' }
    if ($UseNpcap -and !$IsWindows) { throw 'Npcap is available on Windows. Clear the Npcap checkbox or omit -UseNpcap to use the Linux packet socket.' }
    $ethernet = $UseEthernet -or $UseXdp
    if ($ethernet -and !$IsWindows) { throw 'Omit -UseEthernet and -UseXdp to use the Linux packet socket.' }
    $elevated = Test-DhcpPacketPrivileges
    if ($IsLinux -and !$elevated -and $AllowTerminalElevation -and !$ElevationGrant) {
        $ElevationGrant = Get-NetworkToolsTerminalGrant -Required
    } elseif ($IsWindows -and !$elevated -and $AllowTerminalElevation) {
        $needsAccess = if ($UseNpcap) { (Get-NpcapAccess $false).requiresElevation }
            elseif ($ethernet) {
                (Get-DhcpXdpAccess (Initialize-DhcpClient) $false -ViaHelper -PendingRestart:$XdpPendingRestart).available
            } else { $true }
        if ($needsAccess) { $ElevationGrant = Get-NetworkToolsTerminalGrant -Required }
    }
    if (!$UseNpcap -and !$ethernet -and !$elevated -and !$ElevationGrant) {
        if ($IsWindows) { throw 'The DHCP reply socket needs network access. Run Start-NetworkToolsElevation or use an unrestricted Npcap installation.' }
        throw 'The DHCP packet socket requires network access. Run Start-NetworkToolsElevation to approve it.'
    }
    if ($StopToken.IsCancellationRequested) { return }
    $adapter = Get-DhcpAdapter $InterfaceName
    $namespace = Initialize-DhcpClient
    $clientType = "$namespace.Client" -as [type]
    $client = $null
    $link = $null
    $transportError = "$namespace.DhcpTransportException" -as [type]
    $sessionFailure = $null
    try {
        if ($ethernet) {
            $xdp = Get-DhcpXdpAccess $namespace $elevated -PendingRestart:$XdpPendingRestart -ViaHelper:(!$elevated -and $null -ne $ElevationGrant)
            $reason = $xdp.reason
            if ($xdp.available) {
                try {
                    $link = if (!$elevated -and $ElevationGrant) { New-RelayedDhcpEthernetLink $adapter $namespace $ElevationGrant $false }
                        else { New-DhcpXdpLink $adapter $namespace }
                }
                catch { $reason = "Could not open XDP and Packet Monitor on '$($adapter.Name)'. $($_.Exception.GetBaseException().Message)" }
            }
            if (!$link -and $StopToken.IsCancellationRequested) { return }
            if (!$link) {
                if ($xdp.canInstall) { $reason += ' Run Install-NetworkToolsXdp to use the bundled Microsoft runtime.' }
                throw "$reason Use Windows sockets on an adapter with IPv4 configured, or explicitly select -UseNpcap if your use complies with the Npcap terms."
            }
        } elseif ($UseNpcap) {
            $npcap = Get-NpcapAccess $elevated
            $link = if ($npcap.requiresElevation) {
                if (!$ElevationGrant) { throw 'Npcap needs network access. Run Start-NetworkToolsElevation first.' }
                New-RelayedDhcpEthernetLink $adapter $namespace $ElevationGrant $true
            } elseif ($npcap.available) { New-DhcpNpcapLink $adapter $namespace }
            else { throw "$($npcap.reason) Clear the Npcap checkbox or omit -UseNpcap to use Windows sockets." }
        } elseif ($IsLinux -and !$elevated -and $ElevationGrant) {
            $relayType = "$namespace.RelayedDhcpEthernetLink" -as [type]
            $link = $relayType::new($ElevationGrant.OpenLinuxDhcpClient($adapter.Name), $null)
        } else {
            $grant = if (!$elevated) { $ElevationGrant }
            $link = New-DhcpClientSocketLink $adapter $namespace $grant
        }
        $client = $clientType::new($link, $QuietSeconds)
        while (!$client.Finished -and !$StopToken.IsCancellationRequested) {
            try { $client.Update() }
            catch {
                $failure = $_.Exception.GetBaseException()
                if (!$IsLinux -or $failure -isnot [ComponentModel.Win32Exception] -or
                    !(("$namespace.LinuxPacketLink" -as [type])::IsTemporaryNetworkError($failure.NativeErrorCode))) { throw }
            }
            while ($event = $client.NextEvent()) {
                if ($AsObject) { $event } else { Format-DhcpEvent $event }
            }
            if (!$client.Finished) { Start-Sleep -Milliseconds 40 }
        }
        $client.Dispose()
        while ($event = $client.NextEvent()) {
            if ($AsObject) { $event } else { Format-DhcpEvent $event }
        }
    } catch {
        $sessionFailure = $_
    } finally {
        try {
            if ($client) { $client.Dispose() } elseif ($link) { $link.Dispose() }
        } catch {
            if (!$sessionFailure) { $sessionFailure = $_ }
            else { Write-Verbose "DHCP cleanup failed. $($_.Exception.GetBaseException().Message)" }
        }
    }
    if ($sessionFailure) {
        for ($cause = $sessionFailure.Exception; $cause; $cause = $cause.InnerException) {
            if ($transportError.IsInstanceOfType($cause)) { throw $cause }
        }
        throw $sessionFailure
    }
}

function Invoke-DhcpClient {
    <#
    .SYNOPSIS
    Watches a DHCPv4 exchange without applying the lease to the operating system.
    .DESCRIPTION
    Broadcasts DHCPDISCOVER, requests the first valid offer, and displays DHCP packets and their options.
    The test client uses a temporary MAC and releases its lease on exit, including Ctrl+C.
    The Windows socket mode needs network access and uses the adapter's configured source IP.
    Approve access with Start-NetworkToolsElevation. An administrator session can run directly.
    Linux uses the kernel's Ethernet packet socket. Approve it with Start-NetworkToolsElevation when needed.
    .PARAMETER InterfaceName
    Local adapter name or ID. Defaults to the sole active Ethernet adapter or the sole one with an IPv4 gateway.
    .PARAMETER QuietSeconds
    Seconds to wait after the last matching server response. With no responses, waits this long from the start. Defaults to 15.
    .PARAMETER UseEthernet
    Use XDP transmission with passive Packet Monitor capture on Windows. Equivalent to -UseXdp.
    .PARAMETER UseXdp
    On Windows, send Ethernet frames with Microsoft XDP and receive replies passively with Packet Monitor.
    Approve network access before starting. The adapter can be used before it has an IPv4 address.
    .PARAMETER UseNpcap
    Explicitly use Npcap for DHCP Ethernet on Windows. On Wi-Fi, the Ethernet header uses the adapter's MAC.
    Npcap may require a license. Check the terms for your use at https://npcap.com/oem/.
    .PARAMETER AsObject
    Emits one object per DHCP packet or status event, with structured options and their original bytes in hex.
    .EXAMPLE
    Invoke-DhcpClient -InterfaceName 'Ethernet' -QuietSeconds 30
    #>
    [CmdletBinding()]
    param (
        [string]$InterfaceName,
        [ValidateRange(0.1, 3600.0)][double]$QuietSeconds = 15,
        [switch]$UseEthernet,
        [switch]$UseXdp,
        [switch]$UseNpcap,
        [switch]$AsObject
    )

    $pipelineStopToken = Get-NetworkToolsPipelineStopToken $PSCmdlet
    Invoke-DhcpClientSession -StopToken $pipelineStopToken -InterfaceName $InterfaceName -QuietSeconds $QuietSeconds -UseEthernet:$UseEthernet -UseXdp:$UseXdp -UseNpcap:$UseNpcap -AsObject:$AsObject -AllowTerminalElevation
}

function ConvertTo-DhcpIPv4 {
    param ([string]$Value, [string]$Field, [switch]$NetworkValue)

    $parsed = ConvertTo-NetworkInput $Value "-$Field" -IPv4Only
    $first = $parsed.GetAddressBytes()[0]
    if (!$NetworkValue -and ($first -in 0,127 -or $first -ge 224)) {
        throw "-$Field '$Value' requires a unicast IPv4 address."
    }
    $parsed
}

function Get-DhcpIPv4Number {
    param ([ipaddress]$Address)

    $bytes = $Address.GetAddressBytes()
    if ([BitConverter]::IsLittleEndian) { [array]::Reverse($bytes) }
    [BitConverter]::ToUInt32($bytes, 0)
}

function ConvertTo-DhcpOptionData {
    param ([string]$Encoding, [string]$Value, [string]$Field)

    [byte[]]$data = switch ($Encoding) {
        'text' {
            if ($Value -cnotmatch '^[ -~]+$') { throw "$Field requires printable ASCII text." }
            [Text.Encoding]::ASCII.GetBytes($Value)
        }
        'hex' {
            $hex = $Value -replace '[\s:-]', ''
            if ($hex -cnotmatch '^(?:[0-9a-fA-F]{2}){0,255}$') { throw "$Field requires complete hex bytes." }
            for ($i = 0; $i -lt $hex.Length; $i += 2) { [Convert]::ToByte($hex.Substring($i, 2), 16) }
        }
        'ipv4' {
            foreach ($part in ($Value -split '[\s,]+')) {
                (ConvertTo-DhcpIPv4 $part $Field -NetworkValue).GetAddressBytes()
            }
        }
        default {
            $width = @{ uint8 = 1; uint16 = 2; uint32 = 4 }[$Encoding]
            $number = 0u
            if ($Value -cnotmatch '^[0-9]+$' -or ![uint32]::TryParse($Value, [ref]$number) -or
                [uint64]$number -ge (1ul -shl (8 * $width))) {
                throw "$Field requires an unsigned $($width * 8)-bit decimal integer."
            }
            for ($offset = $width - 1; $offset -ge 0; $offset--) { [byte](($number -shr (8 * $offset)) -band 255) }
        }
    }
    if ($data.Length -gt 255) { throw "$Field exceeds the 255-byte limit for one option." }
    return ,($data ?? [byte[]]::new(0))
}

function New-DhcpServerEngine {
    param ($Adapter, [string]$Namespace, $Local, $IPv4Properties, $First, $Last, $Prefix, $LeaseSeconds,
        $Next, $Mtu, $Options, [ref]$Port, [ref]$Link, $Lease, [switch]$RawViaHelper, [switch]$BindViaHelper)

    $serverType = "$Namespace.Server" -as [type]
    if ($IsWindows) {
        $linkType = "$Namespace.WindowsDhcpServerLink" -as [type]
        $Link.Value = $linkType::new($Local, $IPv4Properties.Index)
        return $serverType::new($Link.Value, $Local, $First, $Last, $Prefix, $LeaseSeconds, $Next, $Mtu, $Options)
    }
    $endpoint = [Net.IPEndPoint]::new($Local, 67)
    try {
        if ($BindViaHelper) {
            $Port.Value = $Lease.OpenLinuxSocket($endpoint, $false, 'None', 0)
        } else {
            $socket = [Net.Sockets.Socket]::new([Net.Sockets.AddressFamily]::InterNetwork, [Net.Sockets.SocketType]::Dgram,
                [Net.Sockets.ProtocolType]::Udp)
            $Port.Value = $socket
            # The raw link processes requests. This socket reserves the port and absorbs unicast datagrams.
            $socket.ReceiveBufferSize = 4096
            $socket.Bind($endpoint)
        }
        if ($BindViaHelper) { $Port.Value.ReceiveBufferSize = 4096 }
    } catch {
        $detail = $_.Exception.GetBaseException()
        throw "Could not bind UDP port 67 on $Local. $($detail.Message)"
    }
    $mac = $Adapter.GetPhysicalAddress().GetAddressBytes()
    if ($RawViaHelper) {
        $relayType = "$Namespace.RelayedDhcpEthernetLink" -as [type]
        $Link.Value = $relayType::new($Lease.OpenLinuxDhcp($Adapter.Name, $Local), $mac)
    } else {
        $linkType = "$Namespace.LinuxPacketLink" -as [type]
        $Link.Value = $linkType::new($Adapter.Name, $true)
    }
    $serverType::new($Link.Value, $mac, $Local, $First, $Last, $Prefix, $LeaseSeconds, $Next, $Mtu, $Options)
}

function Invoke-DhcpServer {
    <#
    .SYNOPSIS
    Serves DHCPv4 leases and boot options on one local adapter.
    .DESCRIPTION
    Assigns addresses from a dedicated pool and returns network and boot settings.
    Select a local adapter with a static IPv4 address and an available UDP port 67.
    Windows uses built-in UDP sockets. Allow inbound UDP 67 for PowerShell on the selected adapter.
    Linux requires CAP_NET_RAW and permission to bind UDP port 67.
    Run this command on the provisioning link and press Ctrl+C to stop. Leases are held in memory for the run.
    .PARAMETER InterfaceName
    Local adapter name or ID. Each running server needs a different adapter.
    .PARAMETER ServerAddress
    IPv4 address already configured on the selected adapter. If the adapter has several addresses, specify one.
    .PARAMETER PoolStart
    First IPv4 address to assign. Use addresses dedicated to DHCP in the adapter's subnet.
    .PARAMETER PoolEnd
    Last IPv4 address to assign, inclusive.
    .PARAMETER LeaseSeconds
    Lease duration in seconds. Defaults to 600.
    .PARAMETER Router
    One or more on-subnet IPv4 gateways.
    .PARAMETER DnsServer
    IPv4 DNS server addresses, in preference order.
    .PARAMETER DomainName
    DNS domain name for clients.
    .PARAMETER NtpServer
    IPv4 NTP server addresses, in preference order.
    .PARAMETER NextServer
    IPv4 address of the boot server to place in the BOOTP siaddr field.
    .PARAMETER TftpServerName
    Name or IPv4 address string for DHCP option 66.
    .PARAMETER BootFileName
    Boot filename or URL for option 67. Names shorter than 128 bytes also populate the BOOTP file field.
    .PARAMETER CustomOptions
    One option per line in CODE ENCODING VALUE format. Use text, hex, ipv4, uint8, uint16, or uint32.
    .PARAMETER AsObject
    Emits structured DHCP packet and status events.
    .EXAMPLE
    Invoke-DhcpServer -InterfaceName Ethernet -PoolStart 192.0.2.100 -PoolEnd 192.0.2.120 -NextServer 192.0.2.1 -BootFileName bootx64.efi
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)][string]$InterfaceName,
        [Parameter(Mandatory)][string]$PoolStart,
        [Parameter(Mandatory)][string]$PoolEnd,
        [string]$ServerAddress,
        [ValidateRange(60, 2592000)][int]$LeaseSeconds = 600,
        [string[]]$Router,
        [string[]]$DnsServer,
        [string]$DomainName,
        [string[]]$NtpServer,
        [string]$NextServer,
        [string]$TftpServerName,
        [string]$BootFileName,
        [ValidateLength(0, 16384)][string]$CustomOptions,
        [switch]$AsObject,
        [Parameter(DontShow)][Threading.CancellationToken]$StopToken,
        [Parameter(DontShow)][switch]$LeaseSnapshot,
        [Parameter(DontShow)]$ElevationGrant,
        [Parameter(DontShow)][switch]$NoElevationPrompt
    )

    $pipelineStopToken = Get-NetworkToolsPipelineStopToken $PSCmdlet
    if ($StopToken.IsCancellationRequested) { return }
    $adapters = @(Get-DhcpAdapters -IncludeDown | Where-Object { $_.Id -ceq $InterfaceName -or $_.Name -ceq $InterfaceName -or
        ($IsWindows -and ($_.Id -eq $InterfaceName -or $_.Name -eq $InterfaceName)) })
    if ($adapters.Count -ne 1) { throw "Select one local Ethernet adapter. '$InterfaceName' matched $($adapters.Count)." }
    $adapter = $adapters[0]
    $ipProperties = $adapter.GetIPProperties()
    $ipv4 = @($ipProperties.UnicastAddresses.Where({ $_.Address.AddressFamily -eq 'InterNetwork' }))
    $usable = $ipv4.Where({ (Get-NetworkAddressPrefixLength $_) -in 1..30 })
    if ($ServerAddress) {
        $chosen = ConvertTo-DhcpIPv4 $ServerAddress 'ServerAddress'
        $usable = $usable.Where({ $_.Address.Equals($chosen) })
    }
    if ($usable.Count -ne 1) {
        throw "Configure an IPv4 address with a /1 to /30 subnet on '$($adapter.Name)'. Use ServerAddress to select one when several are configured."
    }
    $local = ConvertTo-DhcpIPv4 $usable[0].Address.ToString() 'ServerAddress'
    $prefix = Get-NetworkAddressPrefixLength $usable[0]
    $mask = [uint32]::MaxValue -shl (32 - $prefix)
    $localNumber = Get-DhcpIPv4Number $local
    $network = $localNumber -band $mask
    $broadcast = $network -bor (-bnot $mask)
    if ($localNumber -in $network,$broadcast) { throw "ServerAddress $local must be a usable host address on '$($adapter.Name)'." }
    $first = ConvertTo-DhcpIPv4 $PoolStart 'PoolStart'
    $last = ConvertTo-DhcpIPv4 $PoolEnd 'PoolEnd'
    $firstNumber = Get-DhcpIPv4Number $first
    $lastNumber = Get-DhcpIPv4Number $last
    if ($firstNumber -le $network -or $lastNumber -ge $broadcast -or $lastNumber -lt $firstNumber) {
        throw "The pool must be in ascending order and within the usable IPv4 subnet on '$($adapter.Name)'."
    }
    if ($lastNumber - $firstNumber -ge 4096) { throw 'The DHCP pool can contain up to 4096 addresses.' }

    foreach ($ip in $ipv4) {
        $number = Get-DhcpIPv4Number $ip.Address
        if ($number -ge $firstNumber -and $number -le $lastNumber) {
            throw "The DHCP pool contains $($ip.Address), which is configured on '$($adapter.Name)'."
        }
    }
    foreach ($value in $Router) {
        $gateway = ConvertTo-DhcpIPv4 $value 'Router'
        $number = Get-DhcpIPv4Number $gateway
        if ($number -le $network -or $number -ge $broadcast -or ($number -ge $firstNumber -and $number -le $lastNumber)) {
            throw "Router $gateway must be in the adapter's IPv4 subnet and outside the DHCP pool."
        }
    }
    $next = if ($NextServer) { ConvertTo-DhcpIPv4 $NextServer 'NextServer' }
    $infrastructure = [ordered]@{
        'adapter gateway' = @($ipProperties.GatewayAddresses | ForEach-Object Address |
            Where-Object { $_.AddressFamily -eq 'InterNetwork' -and $_ -ne [ipaddress]::Any })
        DnsServer = @(foreach ($value in $DnsServer) { ConvertTo-DhcpIPv4 $value 'DnsServer' })
        NtpServer = @(foreach ($value in $NtpServer) { ConvertTo-DhcpIPv4 $value 'NtpServer' })
        NextServer = $next
        TftpServerName = $TftpServerName
    }

    $options = [Collections.Generic.Dictionary[byte, byte[]]]::new()
    if ($Router) { $options[3] = ConvertTo-DhcpOptionData ipv4 ($Router -join ',') 'Router' }
    if ($DnsServer) { $options[6] = ConvertTo-DhcpOptionData ipv4 ($DnsServer -join ',') 'DnsServer' }
    if ($DomainName) { $options[15] = ConvertTo-DhcpOptionData text $DomainName 'DomainName' }
    $options[28] = ConvertTo-DhcpOptionData uint32 ([string]$broadcast) 'Broadcast address'
    if ($NtpServer) { $options[42] = ConvertTo-DhcpOptionData ipv4 ($NtpServer -join ',') 'NtpServer' }
    if ($TftpServerName) { $options[66] = ConvertTo-DhcpOptionData text $TftpServerName 'TftpServerName' }
    if ($BootFileName) { $options[67] = ConvertTo-DhcpOptionData text $BootFileName 'BootFileName' }
    foreach ($line in ($CustomOptions -split '\r?\n')) {
        if (!$line.Trim()) { continue }
        if ($line -notmatch '^\s*([0-9]{1,3})\s+(text|hex|ipv4|uint8|uint16|uint32)(?:\s+(.*?))?\s*$') {
            throw "Use CODE ENCODING VALUE for custom DHCP options. Invalid line '$line'."
        }
        $code = [int]$Matches[1]
        if ($code -lt 1 -or $code -gt 254 -or $code -in 1,50,51,52,53,54,55,56,57,58,59,61,80,82,90 -or
            $options.ContainsKey([byte]$code)) {
            throw "DHCP option $code is reserved or already configured."
        }
        $optionName = "DHCP option $code"
        $data = ConvertTo-DhcpOptionData $Matches[2].ToLowerInvariant() $Matches[3] $optionName
        $options[[byte]$code] = $data
        if ($code -in 3,6,42,150 -and $data.Length % 4 -eq 0) {
            $infrastructure[$optionName] = @(for ($offset = 0; $offset -lt $data.Length; $offset += 4) {
                [ipaddress]::new([byte[]]$data[$offset..($offset + 3)])
            })
        } elseif ($code -eq 66) {
            $infrastructure[$optionName] = [Text.Encoding]::ASCII.GetString($data).TrimEnd([char]0)
        }
    }
    foreach ($field in $infrastructure.Keys) {
        foreach ($value in $infrastructure[$field]) {
            $ip = $value
            if ($value -is [string]) {
                $ip = $null
                if (![ipaddress]::TryParse($value, [ref]$ip) -or $ip.AddressFamily -ne 'InterNetwork' -or
                    $ip.ToString() -cne $value) { continue }
            }
            $number = Get-DhcpIPv4Number $ip
            if ($number -ge $firstNumber -and $number -le $lastNumber) {
                throw "The DHCP pool contains $ip, which is configured as $field."
            }
        }
    }
    $ipv4Properties = $ipProperties.GetIPv4Properties()
    $mtu = $ipv4Properties.Mtu
    if ($mtu -lt 576) { throw "The IPv4 MTU on '$($adapter.Name)' must be at least 576 bytes." }
    $rawViaHelper = $IsLinux -and !(Test-DhcpPacketPrivileges)
    $bindViaHelper = Test-NetworkToolsProtectedPort 67
    if (($rawViaHelper -or $bindViaHelper) -and !$ElevationGrant) {
        if ($NoElevationPrompt) { throw 'Start with network access to use the DHCP server.' }
        $ElevationGrant = Get-NetworkToolsTerminalGrant -Required
    }

    $namespace = Initialize-DhcpClient

    $adapterId = if ($IsWindows) { $adapter.Id.ToUpperInvariant() } else { $adapter.Id }
    $encodedId = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($adapterId)).Replace('/', '_')
    $mutexName = "NetworkTools.DhcpServer.$encodedId"
    if ($IsWindows) { $mutexName = "Global\$mutexName" }
    try { $gate = [Threading.Mutex]::new($false, $mutexName) }
    catch [UnauthorizedAccessException] { throw "Cannot open the DHCP server lock for '$($adapter.Name)'. A server from another login may already hold it." }
    $locked = $false
    $port = $null
    $server = $null
    $link = $null
    $accessLease = $accessStop = $null
    try {
        try { $locked = $gate.WaitOne(0) }
        catch [Threading.AbandonedMutexException] { $locked = $true }
        if (!$locked) { throw "A Network Tools DHCP server is already running on '$($adapter.Name)'." }
        if ($StopToken.IsCancellationRequested) { return }
        if ($rawViaHelper -or $bindViaHelper) {
            $accessLease = $ElevationGrant.BeginRun($false)
            $accessStop = [Threading.CancellationTokenSource]::CreateLinkedTokenSource($StopToken, $accessLease.StopRequested)
            $StopToken = $accessStop.Token
        }
        $accessOptions = @{ Lease = $accessLease; RawViaHelper = $rawViaHelper; BindViaHelper = $bindViaHelper }
        $server = New-DhcpServerEngine $adapter $namespace $local $ipv4Properties $first $last $prefix $LeaseSeconds `
            $next $mtu $options ([ref]$port) ([ref]$link) @accessOptions
        $leaseVersion = -1L
        $snapshotAt = [datetime]::MinValue
        while (!$StopToken.IsCancellationRequested -and !$pipelineStopToken.IsCancellationRequested) {
            $server.Update()
            while ($null -ne ($event = $server.NextEvent())) {
                if ($AsObject) { $event } else { Format-DhcpEvent $event }
            }
            if ($LeaseSnapshot -and $server.LeaseVersion -ne $leaseVersion -and [datetime]::UtcNow -ge $snapshotAt) {
                $leaseVersion = $server.LeaseVersion
                $snapshotAt = [datetime]::UtcNow.AddSeconds(1)
                [pscustomobject]@{ PSTypeName = 'NetworkTools.DhcpServerSnapshot'; Leases = $server.GetLeases() }
            }
            Start-Sleep -Milliseconds 40
        }
        Assert-NetworkToolsLeaseAvailable $accessLease
    } catch {
        Assert-NetworkToolsLeaseAvailable $accessLease
        throw
    } finally {
        try {
            if ($server) { $server.Dispose() } elseif ($link) { $link.Dispose() }
        } finally {
            try { if ($port) { $port.Dispose() } }
            finally {
                if ($accessStop) { $accessStop.Dispose() }
                if ($accessLease) { $accessLease.Dispose() }
                if ($locked) { $gate.ReleaseMutex() }
                $gate.Dispose()
            }
        }
    }
}

#endregion DHCPv4
