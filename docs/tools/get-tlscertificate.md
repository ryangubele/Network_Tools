# TLS certificate inspector

Open **Discover → TLS certificates** in the web UI. Enter an address such as `example.org`, `https://example.org:8443`, or `[2001:db8::1]:8443`, then select **Inspect certificates**. A scheme can set the default port, as in `ldaps://example.org` for port 636. A bare address defaults to 443. Use a port that speaks TLS immediately after connecting. Enter an explicit **TLS server name (SNI)** under **More options** to inspect a certificate for a DNS name at a particular IP address.

Server inspection uses OpenSSL 1.1.1 or later from your PATH or the OpenSSL bundled with Git for Windows. The report shows the negotiated TLS version and cipher, hostname coverage, system trust path, validity dates, and weak key or signature warnings. **Valid from** is the start of the validity period recorded in the certificate. The local and external handshake summaries both show expiry warnings. Server inspection checks one handshake and leaves revocation checks off.

**Sent position** is the position in the server's certificate list. **Trust path position** is the position in the path built from that list and this machine's certificate stores. An intermediate marked **Missing from handshake** was recovered during path building. Roots are normally supplied by the trust store. If the local store cannot complete the path, enable **Download missing issuer certificates** to let the operating system follow issuer URLs supplied by the certificates. On PowerShell 7.0, that option also enables local trust path validation.

Open a certificate to see its parsed fields. Expand **OpenSSL x509 text** for the full `openssl x509 -text -noout` output, or **PEM certificate** to copy it.

## Inspect and download files

Choose **Local file** to inspect a PEM certificate or chain, binary DER, base64 DER, PKCS#7, or PKCS#12. Enter the password for a protected PKCS#12 file. File inspection reads the certificates locally and displays their contents and validity dates.

Download an individual certificate as PEM, DER, base64 DER, PKCS#7, or PKCS#12. Use **Download all** to save multiple certificates as a PEM, PKCS#7, or PKCS#12 bundle. PKCS#12 downloads contain public certificates and use an empty password. Downloads are available for file and local handshake results.

## Compare with a public handshake

Enable **Compare with an external handshake** to send the effective DNS name and port to Domainee's free API. Domainee resolves the name and performs its own TLS handshake from outside your network. When you supply an SNI name, Domainee connects to that name using public DNS. The comparison uses SHA-256 leaf fingerprints. A difference can come from TLS interception, different server backends, or certificate rotation. The external chain reflects Domainee's reported path and trust store. [Domainee API reference](https://domainee.dev/free-apis/ssl-certificate-checker)

## PowerShell

```powershell
Get-TlsCertificate example.org -External
$report = Get-TlsCertificate 192.0.2.5:8443 -ServerName app.example.org -FetchIssuers
$report.Local.Certificates | Format-Table Role, Name, Source, ValidFrom, ValidTo
$report.Local.Leaf.OpenSslText
(Get-TlsCertificate -LiteralPath ./bundle.pfx -Password (Read-Host -AsSecureString)).File.Certificates
```

Use `-TimeoutMs` to set the OpenSSL operation timeout, issuer retrieval timeout, and external request timeout. `-ExpiryWarningDays` defaults to 30. Inspect `LocalError` and `ExternalError` for connection or provider failures.
