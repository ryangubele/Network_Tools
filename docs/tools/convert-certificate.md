# Convert certificate files

`Convert-Certificate` converts local certificate and private-key files in PowerShell 7.0 or later. Give it the input and output paths. The command uses the output extension to choose the format and returns the resulting file.

```powershell
Convert-Certificate ./server.cer ./server.pem
Convert-Certificate ./chain.pem ./chain.p7b
```

| Output extension | Format | `-Format` value |
|---|---|---|
| `.pem`, `.crt` | PEM certificates | `Pem` |
| `.der`, `.cer` | Binary DER certificate | `Der` |
| `.b64` | Base64-encoded DER certificate | `Base64` |
| `.p7b`, `.p7c`, `.pkcs7` | PKCS#7 certificate bundle | `Pkcs7` |
| `.pfx`, `.p12` | PKCS#12 bundle | `Pfx` or `Pkcs12` |
| `.key` | PKCS#8 PEM private key | `KeyPem` |
| Any extension with `-Format KeyDer` | PKCS#8 DER private key | `KeyDer` |

Use `-Format` to override the extension. For example, `-Format KeyPem` writes a private key to a `.pem` file. The command reads PEM certificates, DER, base64 DER, PKCS#7, and binary PFX. For private-key input, it accepts PKCS#8 PEM or DER, RSA PKCS#1 PEM, and EC SEC 1 PEM. Each input file can be up to 4 MiB.

## Work with PFX bundles

Supply a matching key and, optionally, a certificate chain to assemble a PFX. Supply `-InputPassword` if the key is encrypted. Omitting the key creates a certificate-only PFX.

```powershell
$pfxPassword = Read-Host 'New PFX passphrase' -AsSecureString
Convert-Certificate ./server.pem ./server.pfx -PrivateKeyPath ./server.key -ChainPath ./chain.pem -OutputPassword $pfxPassword
```

Convert a PFX to PEM or PKCS#7 to export its public certificates. DER and base64 DER require one certificate, or a PFX with one certificate paired with a private key. Convert a PFX to another PFX to change its passphrase. Repackaging supports one identity and may drop attributes such as friendly names.

PowerShell 7.0 uses the .NET Core 3.1 PFX collection importer, which takes the input passphrase as a managed string that cannot be cleared explicitly. Keep passing passphrases as `SecureString` values.

On Linux, PowerShell 7.0 requires an OpenSSL 1.1-compatible library. When a PFX contains multiple certificates and multiple private-key entries, use PEM or PKCS#7 to export its public certificates. PowerShell 7.0 on Linux cannot check which keys belong to which certificates for single-identity output.

```powershell
Convert-Certificate ./server.pfx ./certificates.pem -InputPassword $pfxPassword
$newPassword = Read-Host 'Replacement PFX passphrase' -AsSecureString
Convert-Certificate ./server.pfx ./repacked.p12 -InputPassword $pfxPassword -OutputPassword $newPassword
```

## Export a private key

Use `.key`, `-Format KeyPem`, or `-Format KeyDer` to extract the private key from a PFX or convert an existing key file. PFX and encrypted key outputs require `-OutputPassword` and default to AES-256. Use `-Encryption Aes128` when needed. Use `-Unencrypted` to explicitly write a private key without a passphrase.

```powershell
$keyPassword = Read-Host 'Private-key passphrase' -AsSecureString
Convert-Certificate ./server.pfx ./server.key -InputPassword $pfxPassword -OutputPassword $keyPassword
```

Use `-WhatIf` to preview the destination and `-Force` to replace an existing file.
