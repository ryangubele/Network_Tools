# Invoke-DnsQuery

Press Ctrl+C to cancel outstanding queries. In the web UI, **Stop** cancels the current queries and ends the watch.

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
| `-Name` | DNS name to query, including service names such as `_ldap._tcp.example.com`. The final label must contain more than a decimal or hexadecimal number. A PTR or reverse lookup accepts an unscoped IPv6 address or an IPv4 address with four decimal octets and no leading zeros. A PTR name such as `10.in-addr.arpa` is queried as written. |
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
| `-NoUpdate` | Do not refresh the domain verification vendor list during this query. See [Domain verification vendor list](#domain-verification-vendor-list). |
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

## Domain verification vendor list

TXT records that prove domain ownership to a vendor are labeled from a data file rather than from code, so adding a vendor does not need a new module release. The list is `data/txt-verification-providers.v1.json`, and the `v1` in the name is the schema version.

```json
{
  "schemaVersion": 1,
  "latestSchemaVersion": 1,
  "updated": "2026-12-04",
  "providers": [
    { "name": "Example Vendor", "match": "exact", "value": "example-domain-verification" }
  ]
}
```

| `match` | Matches a TXT record when |
| --- | --- |
| `exact` | The text before the first `=` is `value` and something follows the `=`. |
| `suffix` | The text before the first `=` is `value`, a hyphen, and an account-specific suffix, as in `value-abc123=token`. |
| `prefix` | The text before the first `=` starts with `value`. |
| `value-prefix` | The whole record starts with `value`. Use it for tokens that have no `name=` part. |
| `regex` | The whole record matches the .NET regular expression in `value`. Anchor it with `^` and `$`. |

Matching ignores case. Prefer the plain types: they are easier to review and can't be slow. Use `regex` only when a token needs a shape check that a plain type can't express, such as digits only after a fixed prefix. Use `(?-i:...)` around a part that must match case. Each regex is compiled once when the list loads, with a 100 ms match timeout, and with .NET's non-backtracking engine on PowerShell 7.3 and later. A match that times out counts as no match. A regex that doesn't compile makes the whole file invalid, as does a `match` type the module doesn't know. Adding a new match type requires a new schema version. `name` is the label shown in the output.

### Add a vendor

Add one line to `providers` in `data/txt-verification-providers.v1.json` and open a pull request. Keep the list sorted by `name` and set `updated` to the date of the change. You do not need to touch the module code or its version. Do not change the file's `schemaVersion`. A change to the file's structure needs a new schema version and file name, such as `v2`. Set `latestSchemaVersion` to the newest schema number so older installs can warn that an update is available.

### How updates work

The file shipped with the module is only an initial cache, and it may already be out of date when you install the module. When `Invoke-DnsQuery` labels a TXT record:

1. It reads the per-user cache at `~/.cache/Network-Tools/txt-verification-providers.v1.json` on Linux and macOS (`$env:XDG_CACHE_HOME` if set), or `%LOCALAPPDATA%\Network-Tools\` on Windows. `NETWORK_TOOLS_CACHE_DIR` chooses another folder. It uses the cache when it is valid and not older than the shipped file's `updated` date, and the shipped file otherwise.
2. If the newest of the cache's modification time and the shipped file's `updated` date is more than 7 days old, it downloads the file for its schema version from `main` at `raw.githubusercontent.com`, with a 3 second timeout. `NETWORK_TOOLS_UPDATE_TTL_DAYS` changes the interval.
3. The download replaces the cache only if it parses, has the module's schema version, and every entry has a valid name, a known match type and a valid value, including a regex that compiles. A file that fails validation is not adopted. Any failure is silent, and the query continues with the cache or the shipped file. A cache that fails validation when it loads, for example because it is corrupt, is ignored in favor of the shipped file. After a failed attempt the module waits an hour before trying again.

The module only adopts a list for a schema version it understands. If the file for its schema version is no longer published, the download fails silently and the module keeps using its cached or shipped list. If the pulled file's `latestSchemaVersion` is newer than the module's, the module keeps using the compatible list and shows one warning per session that a newer Network-Tools version has updated vendor data.

To turn the automatic download off, set the environment variable `NETWORK_TOOLS_NO_AUTO_UPDATE=1`, or pass `-NoUpdate` to a query. The module then uses only the cache and shipped file. To refresh on demand, run `Update-DnsTxtProviderList`. It always downloads, even when the automatic update is off, and reports an error if the download is unreachable or invalid.

## Root trace and DNSSEC

```powershell
Invoke-DnsQuery example.org A -Trace
Invoke-DnsQuery example.org A -Dnssec
Invoke-DnsQuery example.org DS -Trace -Dnssec
```

`-Trace` sends non-recursive queries to the public root servers, follows referrals, and shows the authority that answers. It also follows CNAMEs and resolves nameserver addresses from the roots when it needs to. Trace uses direct DNS on port 53. The timeout defaults to 12 seconds per question in trace mode and four seconds per source in comparison mode. Use `-TimeoutMs` to change the budget.

`-Dnssec` requests DNSSEC records using the DNSSEC OK bit. The AD bit reports the responding resolver's validation result. The client and trace leave cryptographic DNSSEC validation to validating resolvers. You can also query `DS`, `DNSKEY`, and `RRSIG` directly.

## Watch queries in the web UI

Open **DNS client** under **Discover**. Enter a name, choose a type or the common bundle, and select **Watch query**. Use **+** for another independent query and **×** to close it. **Stop refresh** keeps the last result available in the tab.

The common bundle starts with the result panels collapsed. The TXT panel combines the domain's TXT answers and the separate DMARC lookup, with labels for detected record formats in its summary. It groups records by formats such as SPF, DKIM, DMARC, BIMI, MTA-STS, and SMTP TLS reporting. Recognizable domain verification tokens show the provider when it can be identified, using the [vendor list](#domain-verification-vendor-list). That covers Microsoft (Microsoft 365, ms-domain-verification, Dynamics 365 Marketing), Google, Apple, Meta, Atlassian, Adobe, Anthropic, OpenAI, Zoom, Stripe, Docusign, HubSpot, Cisco Webex, Dropbox, Box, Docker, Figma, Notion, Postman, Twilio, Tailscale, MCP Registry and many more. Tokens whose name does not identify one provider stay unlabeled. Other verification-like tokens are marked as possible matches. Expand **Resolver replies** to see each owner's status, DNS flags, and policy checks. DKIM lookup by selector remains available in the record-type menu.

Expand **SPF references** for a resolver to see the target policies and their TTLs. Those TTLs also count toward the next refresh.

An SOA record shows its fields by name: the primary name server (MNAME), the contact (RNAME) with the address it stands for, the serial, and the refresh, retry, expire, and minimum (negative TTL) timers in seconds and as a duration. The first label of the contact is the part before the @, so a dot inside it appears as \. in the raw text, which stays in the folded **Raw SOA record** section under the fields for copying. This applies to SOA records in the answer and authority sections.

Each reply has a **Raw reply** section, closed until you open it. It lists the reply header (status and flags) and every record in the answer, authority, and additional sections in presentation format, as dig prints them. Open **Wire bytes (hex)** inside it to see the reply as received, for checking the parsed fields byte by byte. Replies that the client builds itself, such as a timeout, have no wire bytes.

Record data sorts alphabetically, ignoring case. MX records show priority and mail server separately and sort by priority first, then by mail server. Hover over a DNS flag for its meaning.

Every tab refreshes its whole set of questions and sources when the first usable TTL expires, with at least 30 seconds between rounds. If no reply provides a usable TTL, the tab retries after 30 seconds. For negative answers the client uses the SOA negative TTL when available. The web UI shows the TTL at receipt followed by the remaining TTL in parentheses. The countdown turns red and goes below zero after expiry. The server keeps watches running when you switch tools or reload the page.
