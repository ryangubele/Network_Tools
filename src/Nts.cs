using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace NetworkTools.Ntp
{
    public sealed class NtsRecord
    {
        public bool Critical { get; set; }
        public int Type { get; set; }
        public string Name { get; set; }
        public string Value { get; set; }
        internal byte[] Body;

        public static byte[] Encode(bool critical, int type, byte[] body)
        {
            return Bytes.Join(Bytes.U16((critical ? 0x8000 : 0) | type), Bytes.Vector(2, body));
        }

        public static List<NtsRecord> Parse(byte[] data, out bool complete)
        {
            var records = new List<NtsRecord>();
            complete = false;
            int offset = 0;
            while (data.Length - offset >= 4)
            {
                int header = (data[offset] << 8) | data[offset + 1];
                int length = (data[offset + 2] << 8) | data[offset + 3];
                if (data.Length - offset - 4 < length) break;
                var record = new NtsRecord { Critical = (header & 0x8000) != 0, Type = header & 0x7FFF, Body = Bytes.Slice(data, offset + 4, length) };
                record.Name = NtsNames.Record(record.Type);
                record.Value = Describe(record);
                records.Add(record);
                offset += 4 + length;
                if (record.Type == 0) { complete = true; break; }
            }
            return records;
        }

        public static string Describe(NtsRecord record)
        {
            var body = record.Body;
            switch (record.Type)
            {
                case 0: return "";
                case 1: return string.Join(", ", U16List(body).Select(id => id == 0 ? "NTPv4 (0)" : id.ToString(CultureInfo.InvariantCulture)));
                case 2: case 3: return body.Length == 2 ? NtsNames.KeError((body[0] << 8) | body[1]) : Bytes.Hex(body);
                case 4: return string.Join(", ", U16List(body).Select(NtsNames.Aead));
                case 5: return body.Length + " bytes";
                case 6: return Encoding.ASCII.GetString(body);
                case 7: return body.Length == 2 ? ((body[0] << 8) | body[1]).ToString(CultureInfo.InvariantCulture) : Bytes.Hex(body);
                default: return Bytes.Hex(body);
            }
        }

        public static List<int> U16List(byte[] body)
        {
            var list = new List<int>();
            for (int i = 0; i + 1 < body.Length; i += 2) list.Add((body[i] << 8) | body[i + 1]);
            return list;
        }

        public override string ToString()
        {
            return (Critical ? "[critical] " : "") + Name + (string.IsNullOrEmpty(Value) ? "" : ": " + Value);
        }
    }

    public sealed class NtsKeResult
    {
        public string Host { get; set; }
        public string Address { get; set; }
        public int Port { get; set; }
        public bool Succeeded { get; set; }
        public string Error { get; set; }
        public string[] Warnings { get; set; }
        public string[] Notes { get; set; }
        public string Tls { get; set; }
        public string Alpn { get; set; }
        public string CertificateSubject { get; set; }
        public string CertificateFingerprint { get; set; }
        public DateTime? CertificateExpires { get; set; }
        public string[] PresentedCertificates { get; set; }
        public string[] CaIssuerUris { get; set; }
        public string MissingIssuer { get; set; }
        public string OfflineChainStatus { get; set; }
        public string FetchedChainStatus { get; set; }
        public string[] Request { get; set; }
        public string[] Response { get; set; }
        public int CookieCount { get; set; }
        public string NtpServer { get; set; }
        public int? NtpPort { get; set; }
        internal byte[] ClientKey, ServerKey;
        internal List<byte[]> Cookies = new List<byte[]>();
    }

    public static class NtsKe
    {
        public const string Alpn = "ntske/1";
        public const string ExporterLabel = "EXPORTER-network-time-security";

        public static byte[] ExportKey(Tls13 tls, int protocol, int aead, bool serverToClient)
        {
            return tls.Export(ExporterLabel, Bytes.Join(Bytes.U16(protocol, aead), new[] { (byte)(serverToClient ? 1 : 0) }), AesSiv.KeyLength);
        }

        public static NtsKeResult Exchange(string host, IPEndPoint endpoint, int timeoutMs, string pinnedFingerprint, bool skipCertificateCheck, bool fetchIssuers, FaultPlan fault, CancellationToken token)
        {
            return Exchange(host, endpoint, timeoutMs, pinnedFingerprint, skipCertificateCheck, fetchIssuers, fault, null, token);
        }

        public static NtsKeResult Exchange(string host, IPEndPoint endpoint, int timeoutMs, string pinnedFingerprint, bool skipCertificateCheck, bool fetchIssuers, FaultPlan fault, IPAddress localAddress, CancellationToken token)
        {
            var result = new NtsKeResult { Host = host, Address = endpoint.Address.ToString(), Port = endpoint.Port };
            var warnings = new List<string>();
            var notes = new List<string>();
            using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(token))
            {
                timeout.CancelAfter(timeoutMs);
                try { ExchangeAsync(result, host, endpoint, pinnedFingerprint, skipCertificateCheck, fetchIssuers, timeoutMs, fault, localAddress, warnings, notes, timeout.Token).GetAwaiter().GetResult(); }
                catch (OperationCanceledException) when (!token.IsCancellationRequested)
                {
                    result.Error = "NTS key exchange with " + endpoint + " didn't finish within " + timeoutMs + " ms.";
                }
                catch (SocketException error)
                {
                    result.Error = "Could not connect to NTS-KE at " + endpoint + ". " + error.Message +
                        (error.SocketErrorCode == SocketError.ConnectionRefused ? " The server may not offer NTS, or uses a port other than " + endpoint.Port + "." : "");
                }
                catch (IOException error)
                {
                    if (result.Error == null) result.Error = "NTS key exchange with " + endpoint + " failed. " + error.Message;
                }
            }
            result.Warnings = warnings.ToArray();
            result.Notes = notes.ToArray();
            return result;
        }

        private static async Task ExchangeAsync(NtsKeResult result, string host, IPEndPoint endpoint, string pin, bool skip, bool fetchIssuers, int timeoutMs, FaultPlan fault, IPAddress localAddress,
            List<string> warnings, List<string> notes, CancellationToken token)
        {
            using (var client = new TcpClient(endpoint.AddressFamily))
            {
                if (localAddress != null) client.Client.Bind(new IPEndPoint(localAddress, 0));
                using (token.Register(() => client.Dispose()))
                {
                    try { await client.ConnectAsync(endpoint.Address, endpoint.Port).ConfigureAwait(false); }
                    catch (ObjectDisposedException) { token.ThrowIfCancellationRequested(); throw; }
                }
                var stream = client.GetStream();
                bool offerAlpn = fault == null || !fault.KeAlpnNone;
                X509Certificate2[] presented = null;
                Func<X509Certificate2[], string> validate = chain =>
                {
                    presented = chain;
                    return NtsCertificates.Validate(chain, host, pin, skip, fetchIssuers, timeoutMs, result, notes);
                };
                Tls13 tls;
                try { tls = await Tls13.ConnectAsync(stream, host, offerAlpn ? new[] { Alpn } : null, validate, token).ConfigureAwait(false); }
                catch (TlsException error)
                {
                    FillCertificate(result, presented);
                    result.Error = "TLS 1.3 handshake failed: " + error.Message;
                    return;
                }
                using (tls)
                {
                    FillCertificate(result, tls.PeerCertificates);
                    result.Tls = "TLS 1.3, " + tls.CipherName + ", " + tls.GroupName + (tls.HelloRetry ? " after a HelloRetryRequest" : "");
                    result.Alpn = tls.Alpn;
                    if (tls.Alpn != Alpn && offerAlpn)
                    {
                        result.Error = "The server completed TLS without selecting the ntske/1 application protocol. RFC 8915 clients abort the exchange.";
                        await tls.CloseAsync().ConfigureAwait(false);
                        return;
                    }
                    int protocol = fault != null && fault.KeProtocol.HasValue ? fault.KeProtocol.Value : 0;
                    int aead = fault != null && fault.KeAead.HasValue ? fault.KeAead.Value : AesSiv.Algorithm;
                    var request = new List<byte[]> { NtsRecord.Encode(true, 1, Bytes.U16(protocol)), NtsRecord.Encode(false, 4, Bytes.U16(aead)) };
                    if (fault == null || !fault.KeEndOmit) request.Add(NtsRecord.Encode(true, 0, new byte[0]));
                    var requestBytes = Bytes.Join(request.ToArray());
                    bool ignored;
                    result.Request = NtsRecord.Parse(requestBytes, out ignored).Select(record => record.ToString()).ToArray();
                    await tls.WriteAsync(requestBytes).ConfigureAwait(false);
                    var received = new MemoryStream();
                    bool complete = false;
                    List<NtsRecord> records = new List<NtsRecord>();
                    while (!complete)
                    {
                        var chunk = await tls.ReadAsync().ConfigureAwait(false);
                        if (chunk == null) break;
                        received.Write(chunk, 0, chunk.Length);
                        if (received.Length > 65536) throw new IOException("The NTS-KE response is larger than 64 KiB.");
                        records = NtsRecord.Parse(received.ToArray(), out complete);
                    }
                    await tls.CloseAsync().ConfigureAwait(false);
                    result.Response = records.Select(record => record.ToString()).ToArray();
                    Evaluate(result, records, complete, protocol, aead, warnings);
                    if (result.Succeeded)
                    {
                        result.ClientKey = ExportKey(tls, 0, AesSiv.Algorithm, false);
                        result.ServerKey = ExportKey(tls, 0, AesSiv.Algorithm, true);
                    }
                }
            }
        }

        private static void FillCertificate(NtsKeResult result, X509Certificate2[] chain)
        {
            if (chain == null || chain.Length == 0) return;
            result.CertificateSubject = chain[0].Subject;
            result.CertificateFingerprint = NtsCertificates.Fingerprint(chain[0]);
            result.CertificateExpires = chain[0].NotAfter.ToUniversalTime();
        }

        private static void Evaluate(NtsKeResult result, List<NtsRecord> records, bool complete, int protocol, int aead, List<string> warnings)
        {
            var errors = records.Where(record => record.Type == 2).ToList();
            foreach (var record in records.Where(record => record.Type == 3)) warnings.Add("The server sent a warning: " + record.Value + ".");
            if (errors.Count > 0)
            {
                result.Error = "The server sent an NTS-KE error: " + string.Join(", ", errors.Select(record => record.Value)) + ".";
                return;
            }
            // RFC 8915 section 4.1: clients abort on these, so the cookies aren't used.
            if (!complete) { result.Error = "The response has no End of Message record. RFC 8915 clients abort the exchange."; return; }
            var end = records[records.Count - 1];
            if (!end.Critical || end.Body.Length != 0) { result.Error = "The End of Message record isn't critical and empty. RFC 8915 clients abort the exchange."; return; }
            var unknown = records.FirstOrDefault(record => record.Critical && record.Type > 7);
            if (unknown != null) { result.Error = "The server sent an unrecognized critical record type " + unknown.Type + ". RFC 8915 clients abort the exchange."; return; }
            var protocols = records.Where(record => record.Type == 1).ToList();
            if (protocols.Count != 1) { result.Error = protocols.Count == 0 ? "The response has no Next Protocol Negotiation record." : "The response repeats the Next Protocol Negotiation record."; return; }
            var protocolList = NtsRecord.U16List(protocols[0].Body);
            if (protocolList.Count == 0) { result.Error = "The server supports none of the offered protocols."; return; }
            if (!protocolList.SequenceEqual(new[] { protocol })) { result.Error = "The server selected protocol " + string.Join(", ", protocolList) + ", which wasn't offered."; return; }
            var aeads = records.Where(record => record.Type == 4).ToList();
            var aeadList = aeads.Count == 1 ? NtsRecord.U16List(aeads[0].Body) : new List<int>();
            if (aeadList.Count == 0) { result.Error = "The server supports none of the offered AEAD algorithms."; return; }
            if (aeadList.Count != 1 || aeadList[0] != aead) { result.Error = "The server selected " + string.Join(", ", aeadList.Select(NtsNames.Aead)) + ", which wasn't offered."; return; }
            if (aeadList[0] != AesSiv.Algorithm) { result.Error = "The server selected " + NtsNames.Aead(aeadList[0]) + ". This client supports AEAD_AES_SIV_CMAC_256."; return; }
            result.Cookies = records.Where(record => record.Type == 5).Select(record => record.Body).ToList();
            result.CookieCount = result.Cookies.Count;
            if (result.CookieCount == 0) { result.Error = "The server sent no cookies."; return; }
            if (result.CookieCount < 8) warnings.Add("The server sent " + result.CookieCount + " cookies. Servers normally send 8.");
            var server = records.FirstOrDefault(record => record.Type == 6);
            if (server != null) result.NtpServer = Encoding.ASCII.GetString(server.Body);
            var port = records.FirstOrDefault(record => record.Type == 7);
            if (port != null && port.Body.Length == 2) result.NtpPort = (port.Body[0] << 8) | port.Body[1];
            result.Succeeded = protocolList[0] == 0;
            if (!result.Succeeded) result.Error = "The server selected protocol " + protocolList[0] + " instead of NTPv4.";
        }
    }

    // Cookies hold the session keys, sealed with a key that lives only in this server's memory.
    // A cookie is keyId(4) nonce(16) tag(16) and the sealed AEAD ID(2), reserved(2), and two keys: 104 bytes,
    // a multiple of 4 so extension field padding doesn't change it.
    public sealed class NtsCookieJar
    {
        public const int Length = 4 + 16 + 16 + 4 + 2 * AesSiv.KeyLength;
        private readonly byte[] master = Bytes.Random(AesSiv.KeyLength);
        private readonly byte[] keyId = Bytes.Random(4);

        public byte[] Make(byte[] clientKey, byte[] serverKey)
        {
            var nonce = Bytes.Random(16);
            var plaintext = Bytes.Join(Bytes.U16(AesSiv.Algorithm, 0), clientKey, serverKey);
            return Bytes.Join(keyId, nonce, AesSiv.Seal(master, nonce, plaintext, keyId));
        }

        public bool Open(byte[] cookie, out byte[] clientKey, out byte[] serverKey)
        {
            clientKey = serverKey = null;
            if (cookie.Length != Length || !cookie.Take(4).SequenceEqual(keyId)) return false;
            var plaintext = AesSiv.Open(master, Bytes.Slice(cookie, 4, 16), Bytes.Slice(cookie, 20, cookie.Length - 20), keyId);
            if (plaintext == null || ((plaintext[0] << 8) | plaintext[1]) != AesSiv.Algorithm) return false;
            clientKey = Bytes.Slice(plaintext, 4, AesSiv.KeyLength);
            serverKey = Bytes.Slice(plaintext, 4 + AesSiv.KeyLength, AesSiv.KeyLength);
            return true;
        }
    }

    public static class NtsPacket
    {
        public static byte[] Authenticator(byte[] key, byte[] associated, byte[] plaintext, string fault)
        {
            var nonce = Bytes.Random(16);
            var sealedData = AesSiv.Seal(key, nonce, plaintext, associated);
            if (fault == "bad") sealedData[0] ^= 0x01;
            var body = Bytes.Join(Bytes.U16(nonce.Length, sealedData.Length), nonce, sealedData);
            return NtpTrailer.Field(NtsNames.Authenticator, body);
        }

        // Returns the decrypted plaintext, or null when the authenticator fails.
        public static byte[] OpenAuthenticator(byte[] key, byte[] data, NtpExtensionField field)
        {
            var value = field.Value;
            if (value.Length < 4) return null;
            int nonceLength = (value[0] << 8) | value[1];
            int cipherLength = (value[2] << 8) | value[3];
            int noncePadded = (nonceLength + 3) / 4 * 4;
            if (nonceLength < 1 || 4 + noncePadded + cipherLength > value.Length) return null;
            var nonce = Bytes.Slice(value, 4, nonceLength);
            var cipher = Bytes.Slice(value, 4 + noncePadded, cipherLength);
            return AesSiv.Open(key, nonce, cipher, Bytes.Slice(data, 0, field.Offset));
        }

        public static List<NtpExtensionField> InnerFields(byte[] plaintext)
        {
            var fields = new List<NtpExtensionField>();
            int offset = 0;
            while (plaintext.Length - offset >= 4)
            {
                int type = (plaintext[offset] << 8) | plaintext[offset + 1];
                int length = (plaintext[offset + 2] << 8) | plaintext[offset + 3];
                if (length < 4 || offset + length > plaintext.Length) break;
                fields.Add(new NtpExtensionField { Type = type, Offset = offset, Length = length, Value = Bytes.Slice(plaintext, offset + 4, length - 4) });
                offset += length;
            }
            return fields;
        }
    }

    public sealed class NtsKeServer : IDisposable
    {
        private readonly TcpListener listener;
        private readonly Socket protectedListener;
        private readonly CancellationTokenSource stop = new CancellationTokenSource();
        private readonly X509Certificate2[] chain;
        private readonly AsymmetricAlgorithm key;
        private readonly NtsCookieJar jar;
        private readonly int ntpPort;
        private readonly Func<IPAddress, FaultPlan> faultFor;
        private readonly Action<NtpServerEvent> emit;
        private readonly SemaphoreSlim slots = new SemaphoreSlim(32);
        private readonly Task loop;

        public IPEndPoint Endpoint { get; private set; }

        public NtsKeServer(IPAddress address, int port, X509Certificate2[] chain, AsymmetricAlgorithm key, NtsCookieJar jar, int ntpPort,
            Func<IPAddress, FaultPlan> faultFor, Action<NtpServerEvent> emit, Socket preBound = null)
        {
            this.chain = chain;
            this.key = key;
            this.jar = jar;
            this.ntpPort = ntpPort;
            this.faultFor = faultFor;
            this.emit = emit;
            protectedListener = preBound;
            if (protectedListener == null)
            {
                listener = new TcpListener(address, port);
                if (address.AddressFamily == AddressFamily.InterNetworkV6) listener.Server.DualMode = false;
                listener.ExclusiveAddressUse = true;
                listener.Start(32);
            }
            Endpoint = (IPEndPoint)(protectedListener?.LocalEndPoint ?? listener.LocalEndpoint);
            loop = Accept();
        }

        private async Task Accept()
        {
            while (!stop.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    if (protectedListener == null) client = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
                    else
                    {
                        var accepted = await protectedListener.AcceptAsync().ConfigureAwait(false);
                        client = new TcpClient(accepted.AddressFamily);
                        client.Client.Dispose();
                        client.Client = accepted;
                    }
                }
                catch (Exception) when (stop.IsCancellationRequested) { return; }
                catch (SocketException) { continue; }
                if (!slots.Wait(0)) { client.Dispose(); continue; }
                var ignored = Task.Run(async () =>
                {
                    try { await Serve(client).ConfigureAwait(false); }
                    finally { slots.Release(); client.Dispose(); }
                });
            }
        }

        private async Task Serve(TcpClient client)
        {
            var remote = (IPEndPoint)client.Client.RemoteEndPoint;
            var address = remote.Address.IsIPv4MappedToIPv6 ? remote.Address.MapToIPv4() : remote.Address;
            var fault = faultFor(address);
            var item = new NtpServerEvent { Time = DateTime.UtcNow, Event = "NTS-KE", Client = remote.ToString(), Faulted = fault != null,
                Faults = fault != null ? fault.Rules.Where(rule => rule.Keyword.StartsWith("ke ", StringComparison.Ordinal)).Select(rule => rule.Text).ToArray() : new string[0],
                Warnings = new string[0], Notes = new string[0] };
            if (item.Faults.Length == 0) item.Faulted = false;
            using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop.Token))
            {
                timeout.CancelAfter(10000);
                Tls13 tls = null;
                try
                {
                    tls = await Tls13.AcceptAsync(client.GetStream(), chain, key, new[] { NtsKe.Alpn }, fault != null && fault.KeAlpnNone, timeout.Token).ConfigureAwait(false);
                    var received = new MemoryStream();
                    bool complete = false;
                    var records = new List<NtsRecord>();
                    while (!complete)
                    {
                        var chunk = await tls.ReadAsync().ConfigureAwait(false);
                        if (chunk == null) break;
                        received.Write(chunk, 0, chunk.Length);
                        if (received.Length > 16384) throw new IOException("The NTS-KE request is larger than 16 KiB.");
                        records = NtsRecord.Parse(received.ToArray(), out complete);
                    }
                    item.KeRequest = records.Select(record => record.ToString()).ToArray();
                    var notes = new List<string> { "TLS 1.3, " + tls.CipherName + ", " + tls.GroupName + (tls.HelloRetry ? " after a HelloRetryRequest" : "") +
                        (tls.ServerName != null ? ", server name " + tls.ServerName : "") + (tls.Alpn != null ? ", " + tls.Alpn : ", no ALPN") };
                    var response = Respond(tls, records, complete, fault, notes);
                    bool ignored;
                    item.KeResponse = NtsRecord.Parse(response, out ignored).Select(record => record.ToString()).ToArray();
                    await tls.WriteAsync(response).ConfigureAwait(false);
                    await tls.CloseAsync().ConfigureAwait(false);
                    item.Notes = notes.ToArray();
                    int cookies = item.KeResponse.Count(text => text.StartsWith(NtsNames.Record(5), StringComparison.Ordinal));
                    item.Summary = item.KeResponse.Any(text => text.Contains(NtsNames.Record(2)))
                        ? "Sent an NTS-KE error: " + item.KeResponse.First(text => text.Contains(NtsNames.Record(2)))
                        : "Sent " + cookies + " cookie" + (cookies == 1 ? "" : "s") + " over " + tls.CipherName + ".";
                }
                catch (Exception error) when (error is IOException || error is OperationCanceledException || error is SocketException || error is CryptographicException)
                {
                    item.Event = "NTS-KE failed";
                    item.Summary = error is OperationCanceledException ? "The client didn't finish NTS-KE within 10 seconds." : error.Message;
                }
                finally { if (tls != null) tls.Dispose(); }
            }
            emit(item);
        }

        private byte[] Respond(Tls13 tls, List<NtsRecord> records, bool complete, FaultPlan fault, List<string> notes)
        {
            var output = new List<byte[]>();
            Func<int, byte[]> error = code => Bytes.Join(NtsRecord.Encode(true, 2, Bytes.U16(code)), NtsRecord.Encode(true, 0, new byte[0]));
            if (fault != null && fault.KeError.HasValue) return error(fault.KeError.Value);
            if (!complete) { notes.Add("The request has no End of Message record."); return error(1); }
            var unknown = records.FirstOrDefault(record => record.Critical && record.Type > 7);
            if (unknown != null) { notes.Add("The request has an unrecognized critical record type " + unknown.Type + "."); return error(0); }
            var protocols = records.Where(record => record.Type == 1).ToList();
            var aeads = records.Where(record => record.Type == 4).ToList();
            if (protocols.Count != 1 || aeads.Count > 1) { notes.Add("The request needs exactly one Next Protocol Negotiation record and at most one AEAD record."); return error(1); }
            bool ntp = NtsRecord.U16List(protocols[0].Body).Contains(0);
            bool siv = aeads.Count == 1 && NtsRecord.U16List(aeads[0].Body).Contains(AesSiv.Algorithm);
            int protocol = fault != null && fault.KeProtocol.HasValue ? fault.KeProtocol.Value : 0;
            output.Add(NtsRecord.Encode(true, 1, ntp || (fault != null && fault.KeProtocol.HasValue) ? Bytes.U16(protocol) : new byte[0]));
            if (ntp)
            {
                int aead = fault != null && fault.KeAead.HasValue ? fault.KeAead.Value : AesSiv.Algorithm;
                output.Add(NtsRecord.Encode(true, 4, siv || (fault != null && fault.KeAead.HasValue) ? Bytes.U16(aead) : new byte[0]));
                if (siv)
                {
                    var clientKey = NtsKe.ExportKey(tls, 0, AesSiv.Algorithm, false);
                    var serverKey = NtsKe.ExportKey(tls, 0, AesSiv.Algorithm, true);
                    int count = fault != null && fault.KeCookies.HasValue ? fault.KeCookies.Value : 8;
                    for (int i = 0; i < count; i++) output.Add(NtsRecord.Encode(false, 5, jar.Make(clientKey, serverKey)));
                    if (fault != null && fault.KeServer != null) output.Add(NtsRecord.Encode(true, 6, Encoding.ASCII.GetBytes(fault.KeServer)));
                    int port = fault != null && fault.KePort.HasValue ? fault.KePort.Value : ntpPort;
                    if (port != 123) output.Add(NtsRecord.Encode(true, 7, Bytes.U16(port)));
                }
                else notes.Add("The client offered no supported AEAD algorithm.");
            }
            else notes.Add("The client didn't offer NTPv4.");
            if (fault == null || !fault.KeEndOmit) output.Add(NtsRecord.Encode(true, 0, new byte[0]));
            return Bytes.Join(output.ToArray());
        }

        public void Dispose()
        {
            stop.Cancel();
            listener?.Stop();
            protectedListener?.Dispose();
            try { loop.Wait(1000); } catch (AggregateException) { }
        }
    }
}
