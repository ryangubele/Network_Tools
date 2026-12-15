# NTP

`Invoke-NtpQuery` checks NTP servers. `Invoke-NtpServer` serves time to devices on a lab network. Neither command changes this computer's clock.

## Query servers

```powershell
Invoke-NtpQuery
Invoke-NtpQuery time.cloudflare.com, pool.ntp.org
Invoke-NtpQuery 192.0.2.123, '[2001:db8::123]:1123' -TimeoutMs 500
```

With no server, the command queries the servers this computer's time service uses: W32Time on Windows, or chrony, systemd-timesyncd, or ntpd on Linux. If none are configured, it queries `pool.ntp.org`. Each server receives one client request. The results show the offset of this computer's clock from the server, the round-trip delay, the stratum, and the reference ID.

Each reply is checked the way an [RFC 5905](https://www.rfc-editor.org/rfc/rfc5905.html) client checks it. The results flag a reply that a client would discard: an origin timestamp that doesn't echo the request, a zero transmit timestamp, a kiss-o'-death, the unsynchronized leap indicator, or a root distance over 1.5 seconds. The command still reports the offset and delay so you can see what the server sent. The status column shows values such as `OK`, `OK with warnings`, `Rejected`, `Unsynchronized`, `Kiss RATE`, or `No reply`. Warnings go to the warning stream. Use `-AsObject` to keep them in the result only, and `Format-List *` to see the decoded request and reply.

Timestamps are placed in the NTP era closest to this computer's clock. A reply from after 2036-02-07 06:28:16 UTC (era 1) gets a warning that shows the date a client without era handling would read.

`-LocalAddress` sends from a specific local address, such as a lab interface.

## Serve time

```powershell
Invoke-NtpServer -ListenAddress 192.0.2.1
Invoke-NtpServer -ListenAddress 192.0.2.1 -Upstream time.cloudflare.com, pool.ntp.org
Invoke-NtpServer -ListenAddress 192.0.2.1 -StartTime 2036-02-07T06:27:00Z
```

The server binds `127.0.0.1` by default. Specify a local interface address for other devices, or `0.0.0.0` or `::` for every interface of that family. It answers mode 3 client requests for NTP versions 1 to 4 on UDP port 123, and logs packets it ignores. Press Ctrl+C to stop.

Each request is logged with its decoded fields and raw bytes. The log also shows how far the client's clock is from the served time, which tells you whether a device has synchronized. The client's transmit timestamp gives that figure. Clients that randomize their transmit timestamp, such as chrony, show a meaningless value.

### Time sources

| Source | Behavior |
| --- | --- |
| `System` | Serves this computer's clock at stratum 1 with reference ID `LOCL`. Change them with `-Stratum` and `-ReferenceId`. |
| `Upstream` | Polls the `-Upstream` servers every `-UpstreamPollSeconds` (default 64) and serves this computer's clock corrected by the offset of the best reply. The stratum is one more than the upstream server's, and the reference ID is its IPv4 address, or a hash of its IPv6 address. Until a server answers, the server retries after 2, 4, 8, and more seconds, and replies carry leap indicator 3, stratum 0, and reference ID `INIT`, so clients don't synchronize. |
| `Custom` | `-StartTime` serves that time when the server starts and lets it advance. `-ClockOffsetSeconds` shifts this computer's clock instead. `-Frozen` serves the same time in every reply. `-ClockRatePpm` makes the clock run fast or slow. |

`-TimeSource` can be omitted. `-Upstream` selects Upstream, and any custom clock parameter selects Custom. A start time without a time zone is UTC. The server warns when the time it serves differs from this computer's clock, or falls in NTP era 1, because every client receives it.

An upstream server that sends kiss-o'-death `RATE` is polled half as often. One that sends `DENY` or `RSTR` is no longer polled.

### Ports and permissions

UDP port 123 is the default because devices usually can't change their NTP port. Use `-Port 0` to have the OS choose a port for local tests.

If another program holds the port, the error names the process. On Windows, this is usually the Windows Time service. Run `Stop-Service w32time` from an administrator PowerShell to free the port, and `Start-Service w32time` when you finish. On Linux, ports below 1024 need root or `CAP_NET_BIND_SERVICE`. Start PowerShell with `sudo`, or use a higher port for local tests. In the web UI on a Linux desktop with polkit, **Start as administrator** binds the port with your approval and then runs the server with your own permissions.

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

Durations take `us`, `ms`, `s`, `m`, `h`, or `d`. A bare number means milliseconds for `delay` and `hold`, and seconds everywhere else.

`Invoke-NtpQuery -Fault` uses the same packet settings to send nonconforming requests to a server. The behavior settings in the last five rows apply only to the server. For example, `Invoke-NtpQuery 192.0.2.10 -Fault 'version 7'` checks whether a server answers an undefined version, and `-Fault 'transmit zero'` checks how it handles a request without a transmit timestamp. Offset and delay always use this computer's send and receive times.

To try a fault on this computer, run the server on a test port and query it from a second loopback address:

```powershell
Invoke-NtpServer -Port 1123 -FaultClient 127.0.0.2 -Fault 'origin random'
Invoke-NtpQuery 127.0.0.1:1123 -LocalAddress 127.0.0.2
```

## Web UI

Open **Discover → NTP client** to query servers, or **Servers → NTP server** to serve time. The server form shows the fields for the selected time source. **More options** holds the custom clock, the faults, and the clients that get them. Use **+** to run servers on several addresses or ports. The results list each client with its request count and clock offset, followed by every packet. Expand a packet to see its decoded fields, its raw bytes, and what a client would notice about it.

See [RFC 5905](https://www.rfc-editor.org/rfc/rfc5905.html) for NTPv4 and [RFC 4330](https://www.rfc-editor.org/rfc/rfc4330.html) for SNTP.
