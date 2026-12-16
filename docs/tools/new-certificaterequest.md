# Generate a certificate signing request

Use `New-CertificateRequest` to generate a PKCS#10 request and a fresh private key with PowerShell 7.1 or later on Windows or Linux. The ZIP contains `request.csr` in PEM format and a PKCS#8 `private-key.pem`. Use `-Format Der` for a binary `request.der`. Pass a `SecureString` with `-Password` to encrypt the key with AES-256, or explicitly select `-UnencryptedPrivateKey`. Use `-Force` to replace an existing ZIP.

## Replace the key for an existing certificate

```powershell
New-CertificateRequest -FromPath ./current.pem -OutFile ./renewal.zip -Password (Read-Host -AsSecureString)
New-CertificateRequest -FromEndpoint example.org:443 -OutFile ./endpoint.zip -Password (Read-Host -AsSecureString)
```

`-FromPath` accepts a PEM or DER certificate or CSR. For a PEM certificate chain, put the leaf first. `-FromEndpoint` uses the same direct TLS connection as the inspector and takes the server's leaf certificate. Use `-Sni` when connecting to an IP address for a named virtual host. Use `-FromCertificate` to supply an `X509Certificate2` object.

The source supplies the subject DN, SANs, key usage, extended key usage, basic constraints, and their critical flags. Additional request fields include TLS Feature, name constraints, and subject directory attributes. Importing a CSR also keeps custom requested extensions. The generator drops issuer and certificate metadata such as validity, certificate serial number, issuer DN, AKI, SKI, issuer access and revocation URLs, certificate policies, and certificate transparency data. It leaves other certificate extensions for review and reports their omission.

RSA keys below 2048 bits become 2048-bit RSA. Supported EC curves keep their key type. Legacy or unsupported EC curves switch to a supported curve. Unsupported public-key types default to RSA. The new CSR uses SHA-256 by default, or SHA-384 when starting with a P-384 certificate. SHA-1 and MD-family source signatures are reported when read. Use `-KeyAlgorithm RSA`, `-KeyAlgorithm P-256`, or `-KeyAlgorithm P-384` to choose a key type and `-RsaBits` for 2048, 3072, or 4096 bits.

Use `-AsSettings` to review the prefill before generating. The settings object includes the proposed `keyMode` and notes in `messages`. Pass the entire object to `-Settings` to keep the proposed key type.

```powershell
$draft = New-CertificateRequest -FromPath ./current.pem -AsSettings
$draft.messages
$draft.settings.san += @{ name = 'dns'; value = 'new.example.org' }
New-CertificateRequest -Settings $draft -OutFile ./edited.zip -Password (Read-Host -AsSecureString)
```

In the web UI, open **Utilities → Certificate tools → Generate CSR → Start from existing certificate**. Select a file or TLS endpoint, fill the form, then review the fields and generate the ZIP.

## Request templates

| Template ID | Extended key usage | Key usage |
| --- | --- | --- |
| `tls-server` | `serverAuth` | `digitalSignature` plus `keyEncipherment` for RSA |
| `tls-client` | `clientAuth` | `digitalSignature` |
| `tls-server-client` | `serverAuth`, `clientAuth` | `digitalSignature` plus `keyEncipherment` for RSA |
| `code-signing` | `codeSigning` | `digitalSignature` |
| `smime` | `emailProtection` | `digitalSignature` plus `keyEncipherment` for RSA |

Each template sets critical end-entity basic constraints and critical key usage. The TLS server templates copy DNS and IP common names into the SAN extension and require at least one DNS or IP SAN. Use `-DnsName` to set explicit DNS SANs. Use `-Settings` or the web form to edit the template's fields.

```powershell
New-CertificateRequest -ListTemplates
New-CertificateRequest -Template tls-server -Subject 'CN=www.example.org,O=Example' `
    -KeyAlgorithm P-256 -OutFile ./web.zip -Password (Read-Host -AsSecureString)
```

Use the TLS certificate inspector to review the generated CSR and its self-signature. [Inspect certificate signing requests](get-tlscertificate.md#inspect-and-download-files)
