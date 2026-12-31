# WHOIS and RDAP

Use `Invoke-WhoisQuery` or open **WHOIS and RDAP** in the web UI to find the registration for a domain, IP address, network prefix, or autonomous system. Registration data can identify the organization responsible for an address range, the registrar of a domain, or an abuse contact. Servers decide which fields they publish.

```powershell
Invoke-WhoisQuery example.com
Invoke-WhoisQuery 'bücher.de' -Protocol Rdap
Invoke-WhoisQuery 8.8.8.8
Invoke-WhoisQuery 2001:4860::/32
Invoke-WhoisQuery AS13335
```

## Choose a protocol or server

**Auto** looks up the authoritative RDAP service through IANA. It tries WHOIS when RDAP is unavailable. A valid RDAP “not found” response completes the lookup. Classic WHOIS starts with IANA and follows advertised registry and registrar servers. Public lookups limit redirects and referrals to public addresses and standard ports.

Set `-Protocol Rdap` or `-Protocol Whois` to use only that protocol. For a specific endpoint, pass its WHOIS hostname or an RDAP base URL with `-Server`. With an explicit server, **Auto** uses WHOIS for a hostname or address and RDAP for an HTTP or HTTPS URL. Enter a non-default port in the endpoint or with `-Port`. An IPv6 address with an inline port needs brackets.

```powershell
Invoke-WhoisQuery AS13335 -Protocol Whois -Server whois.arin.net -Raw
Invoke-WhoisQuery lab.example -Server 'http://127.0.0.1:8043/rdap/'
Invoke-WhoisQuery lab.example -Server 127.0.0.1 -Port 8043
```

Each request has a five-second timeout that includes resolution, connection, and reading. Use `-TimeoutSeconds` to change it. A server can send up to 1 MiB per response. WHOIS normally uses TCP port 43 and sends the lookup in clear text. RDAP uses HTTPS where the service supports it.

HTTPS RDAP, including IANA bootstrap refreshes, requires a .NET runtime that can disable certificate issuer downloads. If this requirement prevents RDAP, **Rdap** reports it as an error. Without an explicit server, **Auto** falls back to WHOIS and includes the requirement in the result notices. Use a newer PowerShell release for HTTPS RDAP.

The IANA RDAP bootstrap list is refreshed after a day of use and saved in the module's user cache. A cached list is used when refresh fails. Set `NETWORK_TOOLS_NO_AUTO_UPDATE=1` to keep using the cache without contacting IANA for updates. With an empty cache and updates disabled, Auto uses WHOIS and Rdap requires an explicit server.

## Read and copy the result

The summary shows the responding server, the registration details that could be read, and the referral chain. For scripts, select properties such as `AbuseContact`, `NameServers`, and `ReferralChain` from the returned object. The `Raw` property holds the primary RDAP reply or the final usable WHOIS reply. The CLI's `-Raw` switch returns that text directly. Control characters that could affect display are escaped.

In the web UI, use the copy controls next to individual values, **Copy result** for the summary, and **Raw response** to open and copy the reply. **Copy as command** provides a PowerShell command with the current lookup settings. An agent can prepare the form for your approval and read the structured fields and raw reply from the completed run.
