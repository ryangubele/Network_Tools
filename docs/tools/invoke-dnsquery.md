# Invoke-DnsQuery

`Invoke-DnsQuery` compares DNS answers from each of the machine's configured DNS servers, Cloudflare, Google, and Quad9. The three public resolvers use DNS over HTTPS (DoH). The client reads DNS server addresses from active Windows adapters or Linux `/etc/resolv.conf`, which may list a local DNS stub. Windows' legacy IPv6 DNS discovery addresses are skipped. Each distinct configured address gets its own query and result, using the name you enter as an absolute DNS name.

```powershell
Invoke-DnsQuery example.org
Invoke-DnsQuery example.org MX
Invoke-DnsQuery printer.corp.example A -LocalOnly
Invoke-DnsQuery example.org A -Server local, 'https://dns.google/dns-query'
```

Without a record type, the command queries A, AAAA, MX, NS, and TXT at the requested name and TXT at `_dmarc.<name>`. Default lookups send all six questions to the public resolvers. Use `-LocalOnly` for internal names. `-Server` accepts up to eight entries, each a resolver IP, an `IP:port` endpoint, an HTTPS URL, or `local`. The `local` entry expands to all configured local DNS servers. Put an IPv6 address in brackets when adding a port. Plain DNS uses UDP and retries truncated replies over TCP. Use `-Tcp` to start with TCP.

Pass a record type such as `HTTPS` or a numeric type such as `TYPE257` to query just one type. The output shows the status, response time, transport, DNS flags, and records for each resolver. Comparison uses the DNS status and answer records. TTL and answer order can differ between matching replies. A transport failure is shown as an unavailable source. An asterisk marks a record missing from another reply.

## Parameters

| Parameter | Use |
| --- | --- |
| `-Name` | DNS name to query. A PTR or reverse lookup also accepts an IPv4 or IPv6 address. |
| `-Type` | Record type or shortcut. Omit it for the common bundle. |
| `-Server` | Use only the specified resolver IPs, HTTPS endpoints, or `local`. |
| `-LocalOnly` | Query all configured local DNS servers. |
| `-Selector` | DKIM selector. |
| `-Service`, `-Protocol` | SRV service and protocol. Protocol defaults to `tcp` when a service is supplied. |
| `-Reverse` | Query the reverse PTR owner for an address. |
| `-Tcp` | Start plain DNS queries over TCP. |
| `-Dnssec` | Request DNSSEC records and report the response's AD bit. |
| `-Trace` | Follow delegations from the public DNS roots. Alias `-Iterative`. |
| `-TimeoutMs` | Timeout per source in comparison mode, or per question in trace mode. |
| `-AsObject` | Return structured questions and replies for scripts. |

Choose one of `-Server`, `-LocalOnly`, or `-Trace` to override the default resolver set.

## Use results in PowerShell

The object contains a `Queries` array, with per-resolver `Responses` under each question. For MX replies, `Preference` holds the priority and `Exchange` holds the mail server name.

```powershell
$lookup = Invoke-DnsQuery example.org MX -LocalOnly -AsObject
$lookup.Queries[0].Responses | ForEach-Object {
    $_.Answer | Select-Object Name, Ttl, Preference, Exchange
}
```

## Mail and service shortcuts

| Query | DNS name and type |
| --- | --- |
| `Invoke-DnsQuery example.org SPF` | TXT at `example.org.`, filtered to SPF policies and related records |
| `Invoke-DnsQuery example.org DMARC` | TXT at `_dmarc.example.org.` |
| `Invoke-DnsQuery example.org DKIM -Selector s1` | TXT at `s1._domainkey.example.org.` |
| `Invoke-DnsQuery example.org SRV -Service sip -Protocol udp` | SRV at `_sip._udp.example.org.` |
| `Invoke-DnsQuery _sip._tcp.example.org SRV` | SRV at the full owner name |
| `Invoke-DnsQuery 192.0.2.10 PTR` | PTR at the reverse owner for an IPv4 or IPv6 address. `-Reverse` also requests PTR. |

`-Selector` implies DKIM and `-Service` implies SRV when you omit the type. An SRV service defaults to protocol `tcp`.

The client checks the TXT published at the queried owner. SPF checks include duplicate policies, common mechanism syntax, address ranges, and lookup terms. DKIM checks tag syntax and public key encoding. DMARC checks the version and policy tags. SPF evaluation, DKIM message verification, and DMARC policy discovery can require data beyond these records.

SPF lookups also follow literal `include:` and `redirect=` targets when a TXT lookup finds one SPF policy. Each resolver follows its own chain, up to ten additional names using the configured timeout as the budget for follow-up queries. Repeated targets share a lookup. The output shows cycles, missing policies, and targets that use macros. These lookups show the published references. To evaluate an actual SPF result, a receiver also needs sender and connection details. [RFC 7208](https://www.rfc-editor.org/rfc/rfc7208.html)

## Root trace and DNSSEC

```powershell
Invoke-DnsQuery example.org A -Trace
Invoke-DnsQuery example.org A -Dnssec
Invoke-DnsQuery example.org DS -Trace -Dnssec
```

`-Trace` sends non-recursive queries to the public root servers, follows referrals, and shows the authority that answers. It also follows CNAMEs and resolves nameserver addresses from the roots when it needs to. Trace uses direct DNS on port 53. The timeout defaults to 12 seconds per question in trace mode and four seconds per source in comparison mode. Use `-TimeoutMs` to change the budget.

`-Dnssec` requests DNSSEC records using the DNSSEC OK bit. The AD bit reports the responding resolver's validation result. The client and trace leave cryptographic DNSSEC validation to validating resolvers. You can also query `DS`, `DNSKEY`, and `RRSIG` directly.

## Watch queries in the web UI

Open **DNS client** in `Start-NetworkToolsWebUI`. Enter a name, choose a type or the common bundle, and select **Watch query**. Use **+** for another independent query and **×** to close it. **Stop refresh** keeps the last result available in the tab.

The common bundle starts with the result panels collapsed. The TXT panel combines the domain's TXT answers and the separate DMARC lookup, with labels for detected record formats in its summary. It groups records by formats such as SPF, DKIM, DMARC, BIMI, MTA-STS, and SMTP TLS reporting. Recognizable domain verification tokens show the provider when it can be identified. Other verification-like tokens are marked as possible matches. Expand **Resolver replies** to see each owner's status, DNS flags, and policy checks. DKIM lookup by selector remains available in the record-type menu.

Expand **SPF references** for a resolver to see the target policies and their TTLs. Those TTLs also count toward the next refresh.

Record data sorts alphabetically, ignoring case. MX records show priority and mail server separately and sort by priority first, then by mail server. Hover over a DNS flag for its meaning.

Every tab refreshes its whole set of questions and sources when the first usable TTL expires, with at least 30 seconds between rounds. If no reply provides a usable TTL, the tab retries after 30 seconds. For negative answers the client uses the SOA negative TTL when available. The web UI shows the TTL at receipt followed by the remaining TTL in parentheses. The countdown turns red and goes below zero after expiry. The server keeps watches running when you switch tools or reload the page.
