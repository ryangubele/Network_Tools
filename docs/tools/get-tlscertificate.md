# TLS certificate inspector

Open **Discover → TLS certificates** in the web UI. Enter an address such as `example.org`, `https://example.org:8443`, or `[2001:db8::1]:8443`, then select **Inspect**. A scheme can set the default port, as in `ldaps://example.org` for port 636. A bare address defaults to 443. Use a port that speaks TLS immediately after connecting. Enter an explicit **TLS server name (SNI)** under **More options** to inspect a certificate for a DNS name at a particular IP address.

Server inspection runs in PowerShell on Windows and Linux. The report shows the negotiated TLS version and cipher, hostname coverage, system trust path, validity dates, and weak key or signature warnings. The local and external handshake summaries both show expiry warnings. Revocation checks are off.

Use four decimal octets without leading zeros for IPv4. An IPv6 endpoint can include a scope ID for the local connection. Use an unscoped address or DNS name for an explicit TLS server name.

**Peer certificates** shows the list in the order the server sent it, including duplicates and certificates outside the trust path. **Trust path** shows the path built using this machine's certificate stores. An intermediate marked **Missing from handshake** was recovered during path building. Roots are normally supplied by the trust store. If the local store cannot complete the path, enable **Download missing issuer certificates** to let the operating system follow issuer URLs supplied by the certificates. On PowerShell 7.0, that option also enables local trust path validation. PowerShell 7.0–7.2 can also perform issuer retrieval during the runtime's TLS handshake.

Open a certificate to see its parsed fields. Expand **X.509 certificate details** for public key data, certificate extensions, and the signature. Expand **PEM certificate** to copy its PEM encoding.

TLS 1.2 capture reads the certificate message received during the platform handshake. On Windows, TLS 1.3 capture uses a probe with AES-GCM, ChaCha20-Poly1305 where supported, RSA or ECDSA authentication, and the X25519, P-256, P-384, or P-521 key agreement groups. Peers restricted to other algorithms, such as X448, depend on the platform handshake. If the platform completes TLS 1.3 without exposing the peer list, the report gives the leaf and available trust path and marks the sent list unavailable.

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

`-As Pem` and `-As Text` emit the server leaf or each certificate in a file as strings. Use `-External` with the default report to compare the local and public handshakes.

For CSR input, `-As Report` puts the structured fields under `.File.Request`. `SignatureValid` is `$true` for verified signatures, `$false` for invalid signatures, and `$null` when the check is unavailable. `-As Pem` returns the PEM request and `-As Text` returns readable request details.

Use `-TimeoutMs` to set the connection and handshake deadline, issuer retrieval timeout, and external request timeout. `-ExpiryWarningDays` defaults to 30. Reports keep failures in `LocalError` and `ExternalError`. The direct output modes write a PowerShell error when the local connection fails. A blank `Local.PresentedCount` means the peer list was unavailable. `OpenSslText` is an alias for `CertificateText` on certificate objects.
