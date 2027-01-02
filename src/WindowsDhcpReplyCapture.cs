namespace __NAMESPACE__
{
    using System;
    using System.Net;
    using System.Net.Sockets;

    sealed class WindowsDhcpReplyCapture : IDisposable
    {
        readonly Socket socket;
        readonly byte[] packet = new byte[8192];

        internal WindowsDhcpReplyCapture(IPAddress local)
        {
            if (local.AddressFamily != AddressFamily.InterNetwork)
                throw new ArgumentException("Windows DHCP reply capture needs a local IPv4 address.", nameof(local));
            socket = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.IP);
            try
            {
                socket.Bind(new IPEndPoint(local, 0));
                socket.IOControl(IOControlCode.ReceiveAll, BitConverter.GetBytes(3), null);
                socket.ReceiveBufferSize = 1024 * 1024;
                socket.ReceiveTimeout = 100;
            }
            catch { socket.Dispose(); throw; }
        }

        static int Word(byte[] bytes, int offset) => (bytes[offset] << 8) | bytes[offset + 1];

        internal byte[] Receive()
        {
            int length;
            try { length = socket.Receive(packet); }
            catch (SocketException error) when (error.SocketErrorCode == SocketError.MessageSize ||
                error.SocketErrorCode == SocketError.Interrupted || error.SocketErrorCode == SocketError.TimedOut)
            {
                return null;
            }
            if (length < 269 || (packet[0] >> 4) != 4 || packet[9] != 17 || (Word(packet, 6) & 0x3fff) != 0)
                return null;
            int udp = (packet[0] & 15) * 4;
            int bootp = udp + 8;
            if (udp < 20 || length < bootp + 241 || Word(packet, udp) != 67 || Word(packet, udp + 2) != 68 ||
                packet[bootp] != 2 || packet[bootp + 1] != 1 || packet[bootp + 2] != 6)
                return null;
            // Ordinary DHCP code expects an Ethernet header before the IPv4 datagram.
            var frame = new byte[14 + length];
            frame[12] = 8;
            Buffer.BlockCopy(packet, 0, frame, 14, length);
            return frame;
        }

        public void Dispose() { socket.Dispose(); }
    }
}
