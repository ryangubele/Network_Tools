# Syslog server

`Invoke-SyslogServer` receives UDP datagrams on one IPv4 or IPv6 address. It runs in the current PowerShell process. Press Ctrl+C to stop.

```powershell
# Local testing on 127.0.0.1, UDP 514
Invoke-SyslogServer

# Substitute the address of your local network interface
Invoke-SyslogServer -ListenAddress 192.0.2.10 -Port 514 -Path ./devices.log

# Inspect a short capture as PowerShell objects
Invoke-SyslogServer -MessagesPerSecond 250 -Count 20 -AsObject |
    Select-Object ReceivedUtc, Source, Hostname, Facility, Severity, AppName, Message
```

Use `-Verbose` to show the bound endpoint, especially with `-Port 0` for an automatically assigned port. If Linux restricts port 514, use an unrestricted port such as `-Port 5514` on both ends, run the CLI with permission to bind the port, or approve the bind in the [web UI](../web-ui.md#syslog-server). Allow UDP only from trusted senders. UDP offers no delivery guarantee, authentication or encryption. Sender names and times come from the message itself.

## Output

The terminal shows UTC receipt time, source IP and port, decoded facility and severity when available, and the received text. With `-AsObject`, `Raw` holds UTF-8 decoded text and `Bytes` holds the original datagram. Display text omits trailing NUL, CR and LF terminators and escapes other control and formatting characters. The parser recognizes RFC 5424 headers and structured data, BSD-style RFC 3164 timestamps, ISO timestamps, program tags with process IDs and Cisco event identifiers. `Timestamp` retains the sender's time as written. Unrecognized messages appear as raw text.

`-Path` creates or appends to a file while terminal output continues. Each record begins with an ISO 8601 UTC receipt time and one space, then the original datagram bytes. A line feed is added if missing. Embedded newlines and non-UTF-8 bytes are preserved. Treat saved logs as untrusted data. Embedded newlines can look like separate records.

The CLI has no default file size limit. Use `-MaxFileBytes 256MB` to cap the total file size, including existing content. The CLI and [web UI](../web-ui.md#syslog-server) both stop writing if the next write would leave less than 1 GiB free. If the CLI reaches its limit or a write fails, it warns once and continues displaying messages.

## Bursts and rate limiting

All sources share one rolling window per listener. The default of 100 messages per second admits 6,000 messages in any 60 seconds, including a burst of 6,000 at startup. Each accepted message frees one slot 60 seconds later. Excess messages are discarded before parsing or storage. They do not extend the window. Clearing the web log leaves the limiter running. Restarting the listener starts a fresh window.

The web log keeps unsaved messages across listener restarts. Its capacity is the larger of 64 MiB and 1% of total system memory reported to .NET. The buffer grows on demand up to that limit. It evicts whole messages and reports the number evicted since the last clear. Choose **Save log** during a long capture to write the buffer to disk and keep appending until Stop. The table marks shortened fields. Files and downloads preserve their full contents.
