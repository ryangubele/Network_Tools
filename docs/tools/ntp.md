# NTP

`Invoke-NtpQuery` checks NTP servers. `Invoke-NtpServer` serves time to devices on a lab network. `Invoke-NtpControlQuery` reads a device's NTP state, and `Invoke-NtpListener` receives broadcast NTP. None of them changes this computer's clock.

## Query servers

```powershell
Invoke-NtpQuery
Invoke-NtpQuery 192.0.2.123, 198.51.100.123 -Count 1
Invoke-NtpQuery 192.0.2.123, '[2001:db8::123]:1123' -TimeoutMs 500
```

With no server, the command queries the servers that DHCP supplied. See [Servers from DHCP](#servers-from-dhcp).

The client starts with a burst of up to eight requests per server about two seconds apart. Four usable replies typically provide enough samples to make a first report in six to eight seconds. It stops the startup burst for a silent server after four attempts. A longer reply timeout or NTS key exchange can extend startup.

Each association keeps an eight-stage clock filter and an octal reach register. Three consecutive polls without a usable reply remove a server from selection until it answers again. The [RFC 5905](https://www.rfc-editor.org/rfc/rfc5905.html) selection process requires a majority among eligible associations, rejects falsetickers, removes cluster outliers and combines the remaining offsets. A single eligible server produces a result marked **Not cross-checked**. When two eligible servers disagree and no majority is possible, both appear in the report with no combined result. The maximum peer distance is one second plus the dispersion allowance for one poll interval.

The terminal shows samples as they arrive, followed by the combined result and one association row per server. Scripts get these same association rows in the pipeline. Each row keeps the query result fields and adds `Selection`, `SelectionReason`, `Reach`, `JitterMs`, `Samples` and the shared `System` result. The system offset is measured against this computer's clock. The reported clock action and frequency correction apply to an in-memory clock. An offset beyond the panic threshold is reported with the reason the simulated clock declines the adjustment.

Use `-Sntp` for the quick single-request behavior. Each reply reports offset, round-trip delay, stratum, reference ID and checks for invalid timestamps, authentication, kiss-o'-death and synchronization state. Use `-AsObject` to suppress terminal progress and warnings. Use `Format-List *` to inspect decoded request and reply fields.

Timestamps are placed in the NTP era closest to this computer's clock. A reply from after 2036-02-07 06:28:16 UTC (era 1) gets a warning that shows the date a client without era handling would read.

`-LocalAddress` sends from a specific local address, such as a lab interface.

### Servers from DHCP

With no server, `Invoke-NtpQuery` queries every NTP server that DHCP supplied (option 42). If several adapters have a lease, the servers from the adapter with the default route come first. The `Source` property shows which adapter each server came from. If DHCP didn't supply a server, the command stops with an error and never falls back to a public server.

- On Windows, the command asks the DHCP server, because Windows doesn't keep the NTP servers with the lease. The Windows DHCP client sends a DHCPINFORM message on each adapter that has a lease. This doesn't take or change a lease, and it doesn't need administrator rights. A DHCP server that doesn't answer within 5 seconds is skipped.
- On Linux, the command reads the lease from NetworkManager, systemd-networkd, or dhclient and sends nothing to the DHCP server. DHCPv6 servers are read from NetworkManager only. On some distributions, only root can read dhclient's leases.
- On other systems, enter a server.

In the web UI, the NTP client looks up the servers when you open it, when this computer's network addresses change, and when you run a query with no server entered. It lists the servers under the empty **NTP servers** field.

To turn this off, use `-UseDhcp:$false` or clear **Use the NTP servers from DHCP**. The command then needs a server.

### Servers from the time service

```powershell
Invoke-NtpQuery local
Invoke-NtpQuery local, 192.0.2.123
```

`local` stands for the servers this computer's time service uses, including W32Time on Windows and chrony, systemd-timesyncd or ntpd on Linux. Names in the public NTP pool are left out, and the `Source` property says how many were skipped. If that leaves no servers, the command stops with an error. You can enter a pool server explicitly.

### Monitor over time

```powershell
Invoke-NtpQuery 192.0.2.123, 198.51.100.123
Invoke-NtpQuery 192.0.2.123 -Count 1 -AsObject
Invoke-NtpQuery 192.0.2.123 -Sntp -Count 3 -IntervalSeconds 16
```

Full NTP keeps running in an interactive terminal. Press Ctrl+C to stop, or use `-Count` to limit the number of reports. With `-AsObject`, a downstream pipeline command, redirected console input or output, or a noninteractive host, the default is one report after the startup burst. In an interactive terminal, use `-AsObject` or `-Count 1` when capturing a single report by assignment, in a parenthesized expression, or with PowerShell's `>` operator. An explicit `-Count 0` streams reports until stopped. The web query keeps running by default.

After startup, the poll interval starts at 64 seconds and adapts as the simulated clock settles. Set `-IntervalSeconds` to use a fixed interval after the burst. A server that returns `RATE` is polled less often. `DENY` and `RSTR` stop the association. With `-Sntp`, the default is one single-request round and `-IntervalSeconds` defaults to 16.

Fault and authentication settings apply to each request in either mode. Full NTP excludes authentication failures from the clock filter. With `-Nts`, each association reuses the cookies from earlier replies and renews its session when needed.

## Read a device's NTP state

`Invoke-NtpControlQuery` sends the mode 6 control messages that ntpq uses ([RFC 9327](https://www.rfc-editor.org/rfc/rfc9327.html)). It reads the system variables and every association: the server it synchronizes to, and each peer's reachability, offset, delay, and jitter.

```powershell
Invoke-NtpControlQuery 192.0.2.1
Invoke-NtpControlQuery 192.0.2.1 -Variable offset, stratum, refid
Invoke-NtpControlQuery 192.0.2.1 -AssociationId 1001 -Key '1 SHA1 HEX:5A1C9EDB4F2B3C9D8E7F6A5B4C3D2E1F0A9B8C7D'
```

Many servers answer control queries only from their own host or a configured address, and some don't answer them at all. A missing reply says so. The selection names match ntpq's tally codes: `system peer` is `*`, `candidate` is `+`, and `outlier` is `-`. Replies split across several packets are reassembled. `-Version` defaults to 2, as ntpq uses.

## Broadcast and multicast

Some devices learn time from broadcast (mode 5) packets instead of asking for it. The server can send them to a subnet broadcast, the limited broadcast address, or a multicast group such as 224.0.1.1 or ff02::101:

```powershell
Invoke-NtpServer -ListenAddress 192.0.2.1 -Broadcast 192.0.2.255 -BroadcastIntervalSeconds 16
Invoke-NtpServer -ListenAddress 192.0.2.1 -Broadcast 224.0.1.1 -KeyFile ./ntp.keys -BroadcastKeyId 1
Invoke-NtpListener
Invoke-NtpListener -MulticastGroup 224.0.1.1 -InterfaceAddress 192.0.2.10 -KeyFile ./ntp.keys
```

Listen on the address of the network that should receive the broadcasts. With `0.0.0.0`, broadcasts and multicast leave from every interface. `-BroadcastTtl` sets the multicast hop limit, which defaults to 1. `-BroadcastKeyId` signs each packet with a configured key. The log shows the first three broadcasts and every tenth after that.

`-BroadcastFault` takes the same settings as `-Fault`, apart from the NTS, key exchange, `delay`, `hold`, and `sourceport` settings. A broadcast reaches every listener on the segment, so the server warns that every listener receives these faults, not only the devices you test.

`Invoke-NtpListener` joins the multicast groups you list and checks each packet the way a broadcast client does. Its offset is the sender's time minus this computer's receive time, without a correction for network delay. The listener binds UDP port 123 by default, where a time service may already be listening.

## Answer control queries

`-ControlQueries` makes the server answer READSTAT and READVAR, so you can test ntpq or a monitoring system against it. It reports its own state as system variables. In Upstream mode, each upstream server is an association with its reachability, offset, delay, and jitter. Other requests, and writes, get an error reply. Answers can be larger than the requests, so the option is off by default, as on most hardened servers. With `-RequireAuthentication`, control queries must be signed with a configured key.

## Serve time

```powershell
Invoke-NtpServer -ListenAddress 192.0.2.1
Invoke-NtpServer -ListenAddress 192.0.2.1 -Upstream 192.0.2.123, 198.51.100.123
Invoke-NtpServer -ListenAddress 192.0.2.1 -StartTime 2036-02-07T06:27:00Z
```

The server binds `127.0.0.1` by default. Specify a local interface address for other devices, or `0.0.0.0` or `::` for every interface of that family. It answers mode 3 client requests for NTP versions 1 to 4 on UDP port 123, and logs packets it ignores. Press Ctrl+C to stop.

Each request is logged with its decoded fields and raw bytes. The log also shows how far the client's clock is from the served time, which tells you whether a device has synchronized. The client's transmit timestamp gives that figure. Clients that randomize their transmit timestamp, such as chrony, show a meaningless value.

### Time sources

| Source | Behavior |
| --- | --- |
| `System` | Serves this computer's clock at stratum 1 with reference ID `LOCL`. Change them with `-Stratum` and `-ReferenceId`. |
| `Upstream` | Uses the full NTP client to filter, select and combine samples from the `-Upstream` servers. Serves this computer's clock corrected by the combined offset. The stratum is one more than the system peer's, and the reference ID is that peer's IPv4 address or a hash of its IPv6 address. |
| `Custom` | `-StartTime` serves that time when the server starts and lets it advance. `-ClockOffsetSeconds` shifts this computer's clock instead. `-Frozen` serves the same time in every reply. `-ClockRatePpm` makes the clock run fast or slow. |

`-TimeSource` can be omitted. `-Upstream` selects Upstream, and any custom clock parameter selects Custom. A start time without a time zone is UTC. The server warns when the time it serves differs from this computer's clock, or falls in NTP era 1, because every client receives it.

Upstream polling starts with the same short burst as the NTP client and adapts its interval after startup. Use `-UpstreamPollSeconds` to set a fixed interval. `RATE` backs off the association, and `DENY` or `RSTR` stops it. The server advertises unsynchronized time while acquiring samples, if no eligible consensus remains, if the upstream time grows too uncertain, or if the combined offset exceeds 1,000 seconds.

### Ports and permissions

UDP port 123 is the default because devices usually can't change their NTP port. Use `-Port 0` to have the OS choose a port for local tests.

If another program holds the port, the error names the process. On Windows, this is usually the Windows Time service. Run `Stop-Service w32time` from an administrator PowerShell to free the port, and `Start-Service w32time` when you finish. On Linux, ports below 1024 need root or `CAP_NET_BIND_SERVICE`. Start PowerShell with `sudo`, or use a higher port for local tests. In the web UI on a Linux desktop with polkit, **Start as administrator** binds the port with your approval and then runs the server with your own permissions.

## Authenticate

### Symmetric keys

Many switches and routers sign NTP with a shared key, using the MAC in [RFC 5905](https://www.rfc-editor.org/rfc/rfc5905.html#section-7.3) or AES-CMAC in [RFC 8573](https://www.rfc-editor.org/rfc/rfc8573.html). Give the server the same key ID, type, and secret as the device:

```powershell
Invoke-NtpServer -ListenAddress 192.0.2.1 -Key '1 SHA1 HEX:5A1C9EDB4F2B3C9D8E7F6A5B4C3D2E1F0A9B8C7D'
Invoke-NtpServer -ListenAddress 192.0.2.1 -KeyFile ./ntp.keys -RequireAuthentication
Invoke-NtpQuery 192.0.2.1 -Key '1 SHA1 HEX:5A1C9EDB4F2B3C9D8E7F6A5B4C3D2E1F0A9B8C7D'
```

Enter each key as `ID TYPE SECRET`, separated by `;` or new lines. `-KeyFile` reads an ntpd `ntp.keys` or chrony `chrony.keys` file. The types are `MD5`, `SHA1`, `SHA256`, `AES128CMAC`, and `AES256CMAC`. A secret is `HEX:` followed by hex digits, `ASCII:` followed by text, or plain text. As in ntpd, plain text of more than 20 characters that are all hex digits is read as hex. SHA256 digests are truncated to 20 bytes, as chrony does. AES-CMAC keys must be 16 or 32 bytes.

A request signed with a configured key gets a reply signed with the same key. A request with an unknown key ID or a bad MAC gets a crypto-NAK (key ID 0 and no digest), and the log explains which check failed. Unsigned requests get unsigned replies unless `-RequireAuthentication` is set. The client reports whether the reply's MAC verified, and uses `-KeyId` to choose a key when the list has several.

### Network Time Security

NTS ([RFC 8915](https://www.rfc-editor.org/rfc/rfc8915.html)) negotiates keys over TLS 1.3, then authenticates each NTP packet with AES-SIV. Network Tools implements TLS 1.3 and AES-SIV itself, so NTS needs no other software.

```powershell
Invoke-NtpQuery time.cloudflare.com, nts.netnod.se -Nts
Invoke-NtpServer -ListenAddress 192.0.2.1 -Nts
Invoke-NtpServer -ListenAddress 192.0.2.1 -Nts -Certificate ./ntp.pfx -CertificatePassword (Read-Host -AsSecureString)
```

The client runs key exchange on TCP port 4460 (`-NtsPort`), checks the server certificate against this computer's trusted roots and the server name, and then sends an authenticated request to the NTP server and port that key exchange negotiated. The results show the TLS version, cipher, and key exchange group, the peer-presented certificates, issuer locations and chain status, and every key exchange record. Issuer certificates are not downloaded by default. If the server omits an intermediate, the default check reports the incomplete chain. Add `-FetchIssuers` to allow the operating system to retrieve missing issuers when the offline chain is partial and report validation with issuer downloads enabled separately; the original incomplete-chain finding remains visible. The chain result alone cannot prove that a download occurred. On PowerShell 7.0, offline chain trust cannot be checked without allowing a download, so the result says unverified until you use `-FetchIssuers`. `-CertificateFingerprint` trusts one certificate by its SHA-256 fingerprint. `-SkipCertificateCheck` accepts any certificate for a lab server without attempting chain validation.

The server answers key exchange on `-NtsPort` at the same address. `-Certificate` takes a PFX file, or a PEM file that holds the certificate and its key. Use `-CertificateKey` for a separate PEM key. Without a certificate, the server makes a temporary self-signed certificate in memory for the listening address, this computer's name, and loopback. The listening record shows its fingerprint and PEM text so clients can trust it. Nothing is written to disk or to a certificate store. Cookies are sealed with a key that exists only while the server runs, so clients repeat key exchange after a restart. When the NTP port isn't 123, key exchange tells clients which port to use.

TLS supports TLS_AES_128_GCM_SHA256 and TLS_AES_256_GCM_SHA384 with P-256 or P-384 key exchange, and ECDSA or RSA-PSS certificates. Clients that offer only X25519 can't connect.

Some networks drop NTP packets larger than 48 bytes on UDP port 123, which stops NTS but not plain NTP. If key exchange succeeds but NTP gets no reply, try another network, or a server that negotiates a different port.

## Test an implementation

`-Fault` makes replies deliberately nonconforming. Faults apply only to the clients in `-FaultClient`. Every other client keeps getting correct time, so one server can feed the rest of the lab while you test a device.

```powershell
Invoke-NtpServer -ListenAddress 192.0.2.1 -FaultClient 192.0.2.50 -Fault 'kiss RATE'
Invoke-NtpServer -ListenAddress 192.0.2.1 -FaultClient 192.0.2.64/28 -Fault @'
origin random
drop 30%
delay 200ms jitter 50ms
'@
```

Enter one setting per line as `SETTING VALUE`. `#` starts a comment. Each setting can be used once. At startup the server explains each nonconforming value. Each faulted reply in the log lists what a client would notice about it.

| Setting | Values | Effect |
| --- | --- | --- |
| `leap` | 0 to 3 | Leap indicator. 1 and 2 announce a leap second, and 3 marks the server as unsynchronized. |
| `version`, `mode` | 0 to 7 | Header fields. Servers normally copy the request's version and send mode 4. |
| `stratum` | 0 to 255 | 0 is a kiss-o'-death, 16 is unsynchronized, and 17 and above are reserved. |
| `poll`, `precision` | -128 to 127 | Exponents of two seconds. |
| `rootdelay`, `rootdispersion` | Seconds such as `2`, `250ms`, `-1`, or `hex 0001A000` | A negative number or a root distance over 1.5 s is flagged. |
| `refid` | ASCII such as `GPS`, an IPv4 address, or `hex DEADBEEF` | Reference ID. |
| `kiss` | A code such as `RATE`, `DENY`, `RSTR`, or `NTSN` | Sends a kiss-o'-death: stratum 0, leap indicator 3, and the code as the reference ID. |
| `reference`, `origin`, `receive`, `transmit` | `zero`, `random`, `now`, `now+90`, `now-1.5d`, a UTC time such as `2036-02-07T06:28:16Z`, or `hex` and 16 digits | Timestamps. `origin` also accepts `echo`, the normal behavior. |
| `length` | 0 to 1024 | Truncates or zero-pads the packet. |
| `append` | Hex bytes | Adds bytes after the header, as extension fields or a MAC would appear. |
| `raw` | Hex bytes | Sends exactly these bytes instead of a reply. |
| `drop` | A percentage such as `30%` | Drops that share of replies. |
| `delay` | A duration, optionally followed by `jitter` and a duration | Delays replies in transit. The timestamps stay accurate, so the client sees a longer round trip. |
| `hold` | A duration | Waits before replying, like a slow server. The receive and transmit timestamps show the gap. |
| `duplicate` | 1 to 10 | Sends extra copies of each reply. |
| `sourceport` | `other` or a port number | Sends replies from a different UDP port. Clients that connect their socket never see them. |
| `mac` | `bad`, `none`, or `nak` | Corrupts the MAC digest, leaves the MAC off, or sends a crypto-NAK. Needs `-Key`, except `nak`. |
| `keyid` | 0 to 4294967295 | Labels the MAC with a different key ID while signing with the request's key. |
| `nts nak` | | Replies with kiss-o'-death `NTSN`, which tells the client to repeat key exchange. |
| `nts uid` | `other` or `none` | Sends a different Unique Identifier, or none. |
| `nts auth` | `bad` or `none` | Corrupts the NTS authenticator, or leaves it out. |
| `nts cookies` | 0 to 8 | Returns that many new cookies instead of one per cookie requested. |
| `ke error` | 0 to 65535 | Answers key exchange with an Error record, such as 1 for Bad Request. |
| `ke aead`, `ke protocol` | 0 to 65535 | Selects an AEAD algorithm or next protocol the client didn't offer. |
| `ke cookies` | 0 to 8 | Sends that many cookies instead of 8. |
| `ke port`, `ke server` | A port, or a host name or address | Sends Port or Server Negotiation records that point clients elsewhere. |
| `ke end` | `omit` | Leaves out the End of Message record. |
| `ke alpn` | `none` | Completes TLS without selecting the `ntske/1` protocol. |

Durations take `us`, `ms`, `s`, `m`, `h`, or `d`. A bare number means milliseconds for `delay` and `hold`, and seconds everywhere else.

The `nts` and `ke` settings need `-Nts`. The `ke` settings apply to key exchange connections from the listed clients.

`Invoke-NtpQuery -Fault` uses the same packet settings to send nonconforming requests to a server. The behavior settings, `mac nak`, and the `nts nak`, `nts cookies`, `ke error`, `ke cookies`, `ke port`, and `ke server` settings apply only to the server. The client adds `nts cookie bad` to corrupt its cookie, `nts uid none`, `nts auth bad` or `none`, `nts placeholders` to request up to 8 cookies, and `ke aead`, `ke protocol`, `ke end omit`, and `ke alpn none` to send a nonconforming key exchange request. For example, `Invoke-NtpQuery 192.0.2.10 -Fault 'version 7'` checks whether a server answers an undefined version, and `-Fault 'transmit zero'` checks how it handles a request without a transmit timestamp. Offset and delay always use this computer's send and receive times.

To try a fault on this computer, run the server on a test port and query it from a second loopback address:

```powershell
Invoke-NtpServer -Port 1123 -FaultClient 127.0.0.2 -Fault 'origin random'
Invoke-NtpQuery 127.0.0.1:1123 -LocalAddress 127.0.0.2
```

## Web UI

Open **Discover → NTP client** to monitor servers, or **Servers → NTP server** to serve time. The NTP client runs until you press **Stop** or reach the number entered in **Reports**. Results include a combined offset chart and the latest sample from each server. Select **SNTP** for one exchange per server by default. **NTP control query** shows a device's associations and variables, and **NTP broadcast listener** lists broadcast senders and their packets. Turn on **Use NTS** or **Offer NTS** for Network Time Security, or enter symmetric keys under **More options**. The server form shows the fields for the selected time source. **More options** also holds the custom clock, the NTS certificate, the faults, and the clients that get them. Key and password fields aren't shown to other browser tabs. Use **+** to run servers on several addresses or ports. The results list each client with its request count and clock offset, followed by every packet. Expand a packet to see its decoded fields, its raw bytes, and what a client would notice about it.

See [RFC 5905](https://www.rfc-editor.org/rfc/rfc5905.html) for NTPv4 and [RFC 4330](https://www.rfc-editor.org/rfc/rfc4330.html) for SNTP.
