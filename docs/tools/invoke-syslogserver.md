# Syslog server

`Invoke-SyslogServer` receives UDP datagrams on one IPv4 or IPv6 address. It runs in the current PowerShell process. Press Ctrl+C to stop.

```powershell
# Local testing on 127.0.0.1, UDP 5514
Invoke-SyslogServer

# Substitute the address of your local network interface
Invoke-SyslogServer -ListenAddress 192.0.2.10 -Port 514 -Path ./devices.log

# Inspect a short capture as PowerShell objects
Invoke-SyslogServer -MessagesPerSecond 250 -Count 20 -AsObject |
    Select-Object ReceivedUtc, Source, Hostname, Facility, Severity, AppName, Message
```

Use `-Verbose` to show the bound endpoint, especially with `-Port 0` for an automatically assigned port. If port 514 requires privileges, choose a higher port on both ends. Allow UDP only from trusted senders. UDP offers no delivery guarantee, authentication or encryption. Sender names and times come from the message itself.

## Output

The terminal shows UTC receipt time, source IP and port, decoded facility and severity when available, and the received text. Control characters are escaped. With `-AsObject`, `Raw` holds the UTF-8 decoded packet. The parser recognizes RFC 5424 headers and structured data, BSD-style RFC 3164 timestamps, ISO timestamps, program tags with process IDs and Cisco event identifiers. `Timestamp` retains the sender's time as written. Unrecognized messages appear as raw text.

`-Path` creates or appends to a file while terminal output continues. Each record begins with an ISO 8601 UTC receipt time and one space, then the original datagram bytes. A line feed is added if missing. Embedded newlines and non-UTF-8 bytes are preserved. Treat saved logs as untrusted data. The [web UI](../web-ui.md#syslog-server) offers the same format as a download.

## Bursts and rate limiting

All sources share one rolling window per listener. The default of 100 messages per second admits 6,000 messages in any 60 seconds, including a burst of 6,000 at startup. Each accepted message frees one slot 60 seconds later. Excess messages are discarded before parsing or storage. They do not extend the window. Clearing the web log leaves the limiter running. Restarting the listener starts a fresh window.

The web log grows in memory until cleared or the web server exits. Download and clear it periodically during long captures. The rate limit counts messages, so large datagrams can consume memory quickly.
