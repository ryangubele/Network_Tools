namespace NetworkTools.Elevation
{
    using System;
    using System.Buffers.Binary;
    using System.Diagnostics;
    using System.IO;
    using System.Linq;
    using System.Net;
    using System.Net.NetworkInformation;
    using System.Text;
    using System.Threading;
    using NetworkTools;
    using static ElevationPacketWorker;

    public static class LinuxPacketElevation
    {
        public static void Run(string directory, int owner)
            => LinuxElevationWorker.Run(directory, "packet", owner, (connection, stop) =>
                ElevationPacketWorker.Run(connection, () => { }, stop, Open, probe: Probe));

        static CaptureDevice Open(byte[] request, int size)
        {
            if (request[1] == 27) return OpenBandwidth(request, size);
            if (size < 19 || size > 162 || request[1] < 20 || request[1] > 24)
                throw new InvalidDataException("Invalid Linux packet request.");
            int nameLength = request[18], offset = 19 + nameLength;
            if (nameLength < 1 || nameLength > 15 || offset > size) throw new InvalidDataException("Invalid Linux adapter name.");
            string name = Encoding.UTF8.GetString(request, 19, nameLength);
            var adapter = NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(candidate => candidate.Name == name)
                ?? throw new IOException("The selected Linux adapter is unavailable.");
            var mac = adapter.GetPhysicalAddress().GetAddressBytes();
            if (mac.Length != 6 || adapter.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                throw new IOException("The selected adapter needs an Ethernet address.");
            var mode = EthernetCapture.Dhcp;
            uint source = 0;
            int[] ports = null;
            switch (request[1])
            {
                case 20:
                    if (offset != size) throw new InvalidDataException("Invalid DHCP client request.");
                    break;
                case 21:
                    if (size - offset != 4) throw new InvalidDataException("Invalid DHCP server address.");
                    var address = new IPAddress(request.AsSpan(offset, 4));
                    if (!adapter.GetIPProperties().UnicastAddresses.Any(entry => entry.Address.Equals(address)))
                        throw new InvalidDataException("The DHCP server address is not on the selected adapter.");
                    source = Wire.U32(request, offset);
                    break;
                case 22:
                    if (offset != size) throw new InvalidDataException("Invalid Discovery capture request.");
                    mode = EthernetCapture.Discovery;
                    break;
                case 23:
                    if (size - offset < 2 || size - offset > 128 || (size - offset) % 2 != 0)
                        throw new InvalidDataException("Invalid Discovery UDP port list.");
                    mode = EthernetCapture.DiscoveryUdp;
                    ports = new int[(size - offset) / 2];
                    for (int i = 0; i < ports.Length; i++)
                    {
                        ports[i] = BinaryPrimitives.ReadUInt16LittleEndian(request.AsSpan(offset + 2 * i));
                        if (ports[i] == 0) throw new InvalidDataException("Invalid Discovery UDP port.");
                    }
                    break;
                case 24:
                    if (offset != size) throw new InvalidDataException("Invalid Discovery sender request.");
                    mode = EthernetCapture.TransmitOnly;
                    break;
            }
            var link = new LinuxPacketLink(adapter.Name, mode, ports, request[1] == 21);
            var device = new CaptureDevice(link) { AdapterMac = mac };
            device.Read = () => (link.Receive(), Stopwatch.GetTimestamp(), 0);
            if (request[1] == 20) device.Dhcp = link;
            else if (request[1] == 21) device.ServerSend = bytes =>
            {
                if (!IsServerReply(bytes, mac, source)) throw new InvalidDataException("Invalid Ethernet DHCP server reply.");
                link.Send(bytes);
            };
            else if (request[1] == 24) device.DiscoverySend = link.Send;
            return device;
        }

        static CaptureDevice OpenBandwidth(byte[] request, int size)
        {
            if (size < 20 || size > 530 || (size - 18) % 2 != 0)
                throw new InvalidDataException("Invalid Linux bandwidth observation port list.");
            var ports = new System.Collections.Generic.HashSet<int>();
            for (int offset = 18; offset < size; offset += 2)
            {
                ushort port = BinaryPrimitives.ReadUInt16LittleEndian(request.AsSpan(offset));
                if (port == 0 || !ports.Add(port)) throw new InvalidDataException("Invalid bandwidth observation port.");
            }
            var capture = new LinuxBandwidthCapture(ports);
            return new CaptureDevice(capture) { ReadTimed = capture.Read, ReadWaits = true, Drops = capture.Drops, AddPort = capture.AddPort };
        }

        static bool IsServerReply(byte[] frame, byte[] mac, uint address)
            => frame.Length >= 283 && frame.Length <= 4096 && Wire.Matches(frame, 6, mac) &&
                Wire.U16(frame, 12) == 0x800 && frame[14] == 0x45 && frame[23] == 17 &&
                Wire.U16(frame, 16) == frame.Length - 14 && (Wire.U16(frame, 20) & 0x3fff) == 0 &&
                Wire.U32(frame, 26) == address && Wire.U16(frame, 34) == 67 && Wire.U16(frame, 36) == 68 &&
                Wire.U16(frame, 38) == frame.Length - 34 && frame[42] == 2 && frame[43] == 1 && frame[44] == 6 &&
                Wire.U32(frame, 278) == 0x63825363;

        static byte[] Probe(byte[] request, int size, CancellationToken stop)
        {
            if (size < 16) throw new InvalidDataException("Invalid Linux ICMP probe request.");
            int length = request[2];
            if ((length != 4 && length != 16) || size != 12 + length || request[3] == 0)
                throw new InvalidDataException("Invalid Linux ICMP probe request.");
            int timeout = BinaryPrimitives.ReadInt32LittleEndian(request.AsSpan(4));
            if (timeout < 0) throw new InvalidDataException("Invalid Linux ICMP probe timeout.");
            uint scope = BinaryPrimitives.ReadUInt32LittleEndian(request.AsSpan(8));
            if (length == 4 && scope != 0) throw new InvalidDataException("Invalid Linux ICMP scope.");
            var address = length == 4 ? new IPAddress(request.AsSpan(12, 4)) : new IPAddress(request.AsSpan(12, 16), scope);
            var reply = LinuxTraceProbe.ProbeAsync(address, false, request[3], timeout, stop).GetAwaiter().GetResult();
            byte[] result = reply?.Address?.GetAddressBytes() ?? Array.Empty<byte>();
            var message = new byte[19 + result.Length];
            message[0] = (byte)ElevationMessage.Done;
            message[1] = (byte)result.Length;
            message[2] = reply?.CaptureMethod == "Raw socket" ? (byte)1 : (byte)0;
            int status = reply == null ? (int)IPStatus.TimedOut : (int)Enum.Parse<IPStatus>(reply.Status);
            BinaryPrimitives.WriteInt32LittleEndian(message.AsSpan(3), status);
            BinaryPrimitives.WriteInt64LittleEndian(message.AsSpan(7), BitConverter.DoubleToInt64Bits(reply?.RoundtripTime ?? 0));
            if (result.Length == 16) BinaryPrimitives.WriteUInt32LittleEndian(message.AsSpan(15), checked((uint)reply.Address.ScopeId));
            result.CopyTo(message, 19);
            return message;
        }
    }
}
