# DNS server

`Invoke-DnsServer` runs a temporary DNS listener over UDP and TCP. By default it binds to `127.0.0.1:53` and forwards to the system's configured DNS resolvers. Press Ctrl+C to stop it. Specify a local interface address for lab clients on another machine.

## Resolve from the public roots

```powershell
Invoke-DnsServer -Mode Recursive -Port 5300
```

From a second shell, query the listener.

```powershell
Invoke-DnsQuery example.org A -Server 127.0.0.1:5300
```

Recursive mode follows delegations from the public roots and needs outbound access to DNS on port 53. It caches answers and resolved name-server addresses up to their DNS TTLs. It does not validate DNSSEC. On networks that block direct DNS, use Forward mode with your normal resolver.

## Override an adoption hostname

Save this record in `adoption.zone`. Use the exact name the device queries and the address of your adoption service.

```zone
adopt.lab.test. 60 IN A 192.0.2.10
```

```powershell
Invoke-DnsServer -ListenAddress 192.0.2.11 -Mode Forward -Forwarder 192.0.2.53 -ZoneFile ./adoption.zone
```

This listener answers `A` queries for `adopt.lab.test.` locally. An `AAAA` query for the same name and queries for other names go to `192.0.2.53`. Omit `-Forwarder` to use system DNS. Multiple forwarders run in parallel and the first successful or name-error reply wins. Use forwarders that serve the same DNS view. The listener allows four seconds for upstream resolution and retries over TCP when UDP is silent or truncated. For a nonstandard forwarder port, use `192.0.2.53:5300` or `[2001:db8::53]:5300`.

Port 53 must be free on both UDP and TCP for the chosen address. The operating system may require elevated privileges for this port. Forward and Recursive modes accept recursion requests from clients that can reach the listener. Bind to a lab interface for downstream devices. With a wildcard address, UDP replies use the address the client queried. The listener refreshes its UDP sockets when interface addresses change.

## Limit queries from each client

In every mode, the server answers up to 100 queries per second from each client address, counted across UDP and TCP. Extra queries get `REFUSED` until the next second starts. While this limit is on, the server tracks up to 4,096 addresses per second and refuses queries from any more. Queries from loopback addresses are never limited.

Raise the limit for a DNS load test, or when many devices reach the server through one router address and appear as one client. Use `0` for no limit.

```powershell
Invoke-DnsServer -ListenAddress 192.0.2.11 -Mode Authoritative -ZoneFile ./lab.zone -ClientQueriesPerSecond 5000
```

When you test a client whose lookups fail now and then, check for `REFUSED` replies. They can mean that the client went over this limit.

These limits apply even when you turn that one off:

- Remote clients share 128 upstream lookups at a time in Forward and Recursive modes. A query that needs another one gets `REFUSED`. Local records don't need an upstream lookup.
- The server works on up to 256 UDP queries at a time, and drops more until one finishes.
- It keeps up to 128 TCP connections open, with up to 16 from each client address. It closes new ones until one ends. Loopback addresses count only toward the 128.
- A TCP client has 10 seconds to send each query and read the reply. The server closes the connection if either takes longer, or if the client sends nothing for that long.
- A UDP reply is at most 1,232 bytes.

Someone can send queries with a forged source address, and the replies then go to that address. The limit per client caps how many full replies one address gets, and a refusal over that limit is no longer than the query. Without a limit per client, every forged query can get a full reply of up to 1,232 bytes.

## Serve an authoritative zone

An SOA record marks its owner as a zone apex. Within that zone, an absent name returns `NXDOMAIN` and an existing name without the requested record type returns `NOERROR` with an empty answer. Both negative replies include the zone's SOA. A child NS set delegates queries to its name servers. Forward and Recursive modes follow local delegations for clients requesting recursion. Authoritative and nonrecursive queries get the referral and any in-domain address records from the file. Records outside SOA zones act as overrides. Use `-Mode Authoritative` to serve local records and refuse other queries. [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035.html), [RFC 2308](https://www.rfc-editor.org/info/rfc2308/), [RFC 9471](https://www.rfc-editor.org/rfc/rfc9471.html)

```zone
$ORIGIN lab.test.
$TTL 5m
@ IN SOA ns hostmaster ( 1 1h 15m 1d 60 )
  IN NS ns
ns IN A 192.0.2.11
adopt IN A 192.0.2.10
alias IN CNAME adopt
```

The server reads UTF-8 master files with `A`, `AAAA`, `CNAME`, `NS`, `SOA`, `MX`, `PTR`, `TXT`, `SRV`, and `CAA` records in class `IN`. It supports `$ORIGIN`, `$TTL`, relative names, `@`, wildcard owners, indented owner continuation, parenthesized records, and quoted text. A file begins with origin `.` and a default TTL of 300 seconds. Limits are 256 KiB and 4,096 records across loaded files. `$INCLUDE`, `$GENERATE`, transfers, and dynamic updates are outside the supported set.

Use four decimal octets without leading zeros for IPv4 listen addresses, forwarders, and `A` records. IPv6 listen addresses and forwarders can include a local scope ID. An `AAAA` record uses an unscoped IPv6 address.

## Edit a running server in the web UI

1. Open **Servers → DNS server** and choose the listen address, port, and resolution mode. Use **+** for another interface or port.
2. Enter records or click **Import zone** to replace the editor text with a file. Click **Start server**.
3. Edit the zone, mode, query limit, or forwarders and click **Apply changes**. A parse error leaves the active settings in place. If another browser applied a change first, download your draft and reload the page before reconciling the settings.
4. Click **Download zone** to save the editor text. Import it in another tab or pass it to the CLI with `-ZoneFile`.

Stop a server before changing its listen address or port. Closing a server tab stops that listener. To combine several files in the CLI, pass them as an array to `-ZoneFile`. In the web editor, place each section under its own `$ORIGIN` and `$TTL` as needed.
