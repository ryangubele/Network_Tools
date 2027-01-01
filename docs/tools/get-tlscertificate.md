# TLS certificate inspector

Open **Discover → TLS certificates** in the web UI. Enter an address such as `example.org`, `https://example.org:8443`, or `[2001:db8::1]:8443`, then select **Inspect**. A scheme can set the default port, as in `ldaps://example.org` for port 636. A bare address defaults to 443. Use a port that speaks TLS immediately after connecting. Enter an explicit **TLS server name (SNI)** under **More options** to inspect a certificate for a DNS name at a particular IP address.

Server inspection runs in PowerShell on Windows and Linux. The report shows the negotiated TLS version and cipher, hostname coverage, system trust path, validity dates, revocation, weak key or signature warnings, and [post-quantum readiness](#post-quantum-readiness). The local and external handshake summaries both show expiry warnings.

A certificate is marked **Expires soon** when a third of its lifetime remains, or half for a lifetime under 10 days, and never more than 30 days before expiry. A 90-day certificate gets the warning 30 days ahead, a 47-day certificate about 15.7 days ahead, and a 6-day certificate 3 days ahead. **Expiry warning** in the report shows when the warning starts and why. To choose the number of days, use **Expiry warning (days)** under **More options**, or `-ExpiryWarningDays`. Enter 0 to turn the warning off.

Use four decimal octets without leading zeros for IPv4. An IPv6 endpoint can include a scope ID for the local connection. Use an unscoped address or DNS name for an explicit TLS server name.

**Peer certificates** shows the list in the order the server sent it, including duplicates and certificates outside the trust path. **Trust path** shows the path built using this machine's certificate stores. An intermediate marked **Missing from handshake** was recovered during path building. Roots are normally supplied by the trust store. If the local store cannot complete the path, enable **Download missing issuer certificates** to let the operating system follow issuer URLs supplied by the certificates. On PowerShell 7.0, that option also enables local trust path validation. PowerShell 7.0–7.2 can also perform issuer retrieval during the runtime's TLS handshake.

Open a certificate to see its parsed fields. Expand **X.509 certificate details** for public key data, certificate extensions, and the signature. Expand **PEM certificate** to copy its PEM encoding.

Use **Copy report** to paste the findings into a ticket or chat, or **Download report** to save the same content with a timestamped filename. The default is a short plain-text report. Choose Markdown, HTML, or JSON from **Report format**. Select **Full details** for each certificate's fields and the post-quantum probe results. **Include PEM** and **Include raw details** add the original certificate or request text on demand.

An expired extra certificate sent by the server is a warning when this machine built a valid trust path without it.

TLS 1.2 capture reads the certificate message received during the platform handshake. On Windows, TLS 1.3 capture uses a probe with AES-GCM, ChaCha20-Poly1305 where supported, RSA or ECDSA authentication, and the X25519, P-256, P-384, or P-521 key agreement groups. Peers restricted to other algorithms, such as X448, depend on the platform handshake. If the platform completes TLS 1.3 without exposing the peer list, the report gives the leaf and available trust path and marks the sent list unavailable.

## Revocation

The inspector checks the certificates on the local server trust path, up to the trust anchor. It tries a stapled OCSP response, a direct OCSP response, and then a certificate revocation list (CRL). A check can contact the issuer URLs listed in the certificates. The TLS 1.2 inspector can reconnect once to request a staple. If the platform does not expose a TLS 1.3 staple, the inspector tries the issuer URLs.

**Good** means the inspector verified revocation information for the applicable certificates. **Revoked** means a verified response identified a revoked certificate. **Could not check** gives the reason when a trusted path, usable endpoint, or verifiable response was unavailable. An expired certificate or a local trust anchor may be marked **Not applicable**.

Use **Skip revocation check** or `-SkipRevocationCheck` to turn off server checks. For a local file or pasted cert, use **Check revocation** or `-CheckRevocation` to opt in. PowerShell 7.0 needs local trust validation enabled through issuer downloads for server revocation checks and does not perform offline trust validation for files.

OCSP and CRL retrieval uses HTTP and a shared timeout. It follows up to three redirects, blocks link-local addresses and public-to-private redirects, and limits responses to 256 KiB for OCSP and 20 MiB for CRLs. Readable reports include the check result. Use **Full details** or `-Detailed` for the response source and update times. The external Domainee handshake has its own validation result.

## Post-quantum readiness

The **Post-quantum readiness** section of the report shows two verdicts, for example:

```text
Hybrid PQ key exchange: supported, preferred
Certificate chain: classical only (deprecated after 2030, disallowed after 2035)
```

### Hybrid key exchange

Hybrid key exchange combines ML-KEM with a classical group, so traffic recorded today stays protected if a quantum computer can later break the classical part. After a successful inspection, the inspector opens six more TLS 1.3 connections to the same address at once. Each connection sends one ClientHello and reads the server's first reply. None completes a handshake.

- **One probe per hybrid group.** Four probes each offer only X25519MLKEM768 (`0x11EC`), SecP256r1MLKEM768 (`0x11EB`), SecP384r1MLKEM1024 (`0x11ED`), or the obsolete X25519Kyber768Draft00 (`0x6399`), with an empty key share. A server that supports the group answers with a HelloRetryRequest that selects it. A server that doesn't usually answers with a `handshake_failure` alert. No ML-KEM implementation is needed to detect support.
- **A classical baseline.** One probe offers X25519, P-256, and P-384. It separates "no hybrid support" from "no TLS 1.3".
- **A preference probe.** One browser-sized ClientHello (about 1.4 KB) lists the hybrid groups ahead of the classical ones and carries key shares for X25519MLKEM768 and X25519. The group the server selects shows what it prefers when a client offers both. The keys are well formed, because some servers reject an invalid X25519 public key, but unused. The probe never derives a shared secret.

| Verdict | Meaning | What to do |
|---|---|---|
| supported, preferred | The server picks a hybrid group when a client offers one alongside classical groups. | Nothing. |
| supported, not preferred | The server supports a hybrid group but picks a classical group when both are offered. | List X25519MLKEM768 ahead of classical groups in the server's group preference. |
| supported (preference unknown) | A single-group probe found support, but the preference probe ended without a choice. | Check the advice line for the server's reply. |
| not supported | Every hybrid probe was refused. | Enable X25519MLKEM768 on the server or its TLS terminator. OpenSSL 3.5 and later, BoringSSL, and Go 1.24 and later support it. |
| …, but a browser-sized ClientHello got no reply | Small ClientHellos got answers but the large one was reset, closed, or timed out. The first part says whether the single-group probes found hybrid support, and reads undetermined when they got no reply either. | A firewall, load balancer, or intrusion prevention system on the path may be dropping ClientHellos that span more than one TCP segment, which also breaks current browsers. Update that device, or test from another network to locate it. |
| unavailable (the server did not accept TLS 1.3) | The classical TLS 1.3 baseline was refused with a handshake_failure or protocol_version alert, or answered with an older TLS version. | Enable TLS 1.3. Hybrid key exchange requires it. |
| inconclusive | The probes were reset, got no reply, or got a different alert. | Test from another network to tell the server and the path apart. |

**Key exchange groups** lists each hybrid group with its result. A server that still accepts X25519Kyber768Draft00 gets a note to remove it once X25519MLKEM768 is enabled, because RFC 10024 replaces it and current clients no longer offer it. Probes that offer a single group give up after 5 seconds or the timeout, whichever is shorter, because some servers stay silent instead of sending an alert. The preference probe waits for the full timeout. Turn on **Skip the post-quantum key exchange probe** under **More options**, or use `-SkipKeyExchangeProbe`, to skip these connections. The probes run only for the default report.

### Certificate chain

For each certificate on the trust path, **Certificate algorithms** shows the key algorithm with its size or curve, the signature algorithm, and its status under [NIST IR 8547](https://doi.org/10.6028/NIST.IR.8547) (October 2026):

| Status | Applies to |
|---|---|
| Acceptable now; deprecated after 2030; disallowed after 2035 | Classical RSA (2048 bits and larger), ECDSA (224-bit curves and larger), and EdDSA keys and signatures. |
| Unacceptable now | SHA-1 or MD5 signatures, RSA keys under 2048 bits, elliptic curves under 224 bits, and DSA, which FIPS 186-5 no longer approves for signing. |
| Quantum-resistant | ML-DSA and SLH-DSA (FIPS 204 and 205, including the pre-hash variants), composite ML-DSA (RFC 10073), ML-KEM, and composite ML-KEM keys. |

A certificate is only as strong as its weakest part, so a post-quantum key signed with RSA is rated as classical. The chain summary reads partly post-quantum when any certificate has a post-quantum key or signature and the rest are classical. A self-signed root's own signature isn't checked, because the trust store vouches for the root.

Public certificate authorities don't issue post-quantum certificates yet, so a classical-only chain is expected today. It isn't something the server operator can change. Key exchange is the part an operator can move to post-quantum now. The 2030 deprecation date is the general NIST schedule. Federal high value assets and high impact systems have earlier deadlines under Executive Order 14412 and OMB Memorandum M-26-15: quantum-resistant key establishment by December 31, 2030, and post-quantum signatures by December 31, 2031.

## Inspect and download files

Choose **Local file** to inspect a PEM certificate or chain, binary DER, base64 DER, PKCS#7, or PKCS#12. Enter the password for a protected PKCS#12 file. File inspection reads the certificates locally and displays their contents and validity dates.

The inspector also reads PKCS#10 signing requests. Choose **Local file** for PEM or DER, or **Pasted text** for a PEM block or base64 DER. The report shows the subject DN, public key algorithm and available size and curve, signature algorithm, and requested extensions with their critical flags. It checks the self-signature against the embedded public key. A verified signature establishes that the signer held the private key at signing time. An unavailable check indicates that the runtime cannot verify the key, algorithm, or parameters. Open **PEM request** to copy the PEM or select **Download PEM** to save it. CSR inspection requires PowerShell 7.1 or later.

Download an individual certificate as PEM, DER, base64 DER, PKCS#7, or PKCS#12. Use **Download all** to save multiple certificates as a PEM, PKCS#7, or PKCS#12 bundle. PKCS#12 downloads contain public certificates and use an empty password. Downloads are available for file and local handshake results.

## Compare with a public handshake

Enable **Compare with an external handshake** to send the effective DNS name and port to Domainee's free API. Domainee resolves the name and performs its own TLS handshake from outside your network. When you supply an SNI name, Domainee connects to that name using public DNS. The comparison uses SHA-256 leaf fingerprints. A difference can come from TLS interception, different server backends, or certificate rotation. The external chain reflects Domainee's reported path and trust store. [Domainee API reference](https://domainee.dev/free-apis/ssl-certificate-checker)

## PowerShell

```powershell
Get-TlsCertificate example.org
Get-TlsCertificate 192.0.2.5 8443 -Sni app.example.org
'example.org', 'example.net' | Get-TlsCertificate
Get-TlsCertificate -LiteralPath ./bundle.pfx -Password (Read-Host -AsSecureString)
Get-ChildItem ./certs -File -Filter '*.pem' | Get-TlsCertificate
Get-TlsCertificate -LiteralPath ./renewal.csr
Get-TlsCertificate -InputText (Get-Content ./renewal.csr -Raw) -As Text
```

The default output is a report. Use `-As Leaf` for the server's leaf certificate object or `-As Certificates` for individual certificate objects. For a server, `Certificates` includes the available handshake certificates and any additional certificates used to build the local trust path. For a file, it returns every certificate.

Use `-ReportFormat Text` for the same short report as in the web UI. The other formats are `Markdown`, `Html`, and `Json`. Add `-Detailed`, `-IncludePem`, or `-IncludeRaw` to include more detail. `-OutFile` saves one report to a new file and defaults to plain text. `-As Text` continues to return the certificate's X.509 text.

```powershell
Get-TlsCertificate example.org -ReportFormat Text
Get-TlsCertificate example.org -ReportFormat Markdown -Detailed -OutFile ./certificate-report.md
```

```powershell
Get-TlsCertificate example.org -As Pem | Set-Content ./leaf.pem
Get-TlsCertificate -LiteralPath ./bundle.pem -As Text
Get-TlsCertificate example.org -As Certificates |
    Where-Object Source -eq Presented |
    Format-Table PresentedPosition, Name, Role
Get-TlsCertificate example.org -FetchIssuers -As Certificates |
    Where-Object PathPosition |
    Sort-Object PathPosition |
    Format-Table PathPosition, Name, Source
```

The report's `PostQuantum` property holds the readiness verdicts. `PostQuantum.KeyExchange` has the `Status`, the `PreferredGroup`, the `SupportedGroups`, `Advice` lines, a `Groups` row for each hybrid group, and the raw `Probes`. Each certificate object has a `PostQuantum` property with its `Key`, `Signature`, `Status`, `Timeline`, and any `Reasons` it is unacceptable.

```powershell
(Get-TlsCertificate example.org).PostQuantum.Summary
(Get-TlsCertificate example.org).PostQuantum.KeyExchange.Groups
Get-TlsCertificate example.org -As Certificates |
    Where-Object PathPosition |
    Select-Object Name, @{ n = 'Key'; e = { $_.PostQuantum.Key } }, @{ n = 'Status'; e = { $_.PostQuantum.Timeline } }
```

`-As Pem` and `-As Text` emit the server leaf or each certificate in a file as strings. Use `-External` with the default report to compare the local and public handshakes.

For CSR input, `-As Report` puts the structured fields under `.File.Request`. `SignatureValid` is `$true` for verified signatures, `$false` for invalid signatures, and `$null` when the check is unavailable. `-As Pem` returns the PEM request and `-As Text` returns readable request details.

Use `-TimeoutMs` to set the connection and handshake deadline, issuer retrieval timeout, and external request timeout. Each certificate object has `ExpiryWarningDays`, the number of days before expiry when its warning starts, and `ExpiryWarning`, the same with the reason. Reports keep failures in `LocalError` and `ExternalError`. The direct output modes write a PowerShell error when the local connection fails. A blank `Local.PresentedCount` means the peer list was unavailable. `OpenSslText` is an alias for `CertificateText` on certificate objects.
