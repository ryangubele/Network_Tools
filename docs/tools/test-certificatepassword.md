# Test a certificate or private-key password

`Test-CertificatePassword` checks one passphrase for one local file. It opens the file in memory without writing an output file or importing a private key into the Windows certificate store.

```powershell
Test-CertificatePassword -LiteralPath ./server.pfx
Test-CertificatePassword -LiteralPath ./server.key -Password $passphrase -Quiet
Test-CertificatePassword -LiteralPath ./empty-password.pfx -Password ([securestring]::new())
```

Omit `-Password` to enter it at a hidden prompt. For scripts, pass a `SecureString` obtained from your preferred secret store or from `Read-Host -AsSecureString`. The command returns an object with `Result`, `Format`, `Contents`, `Message`, `Parts`, and `Path`. Use `-Quiet` for a Boolean that is true only for `Correct`.

| Result | Meaning |
| --- | --- |
| `Correct` | The supplied passphrase opens the protected parts. |
| `MixedPasswords` | The supplied passphrase opens some protected parts of the PFX. Other parts may have a different passphrase or be damaged. |
| `Incorrect` | The supplied passphrase does not open the protected parts. Damage to encrypted data may produce the same result. |
| `NoPassword` | The file has no passphrase protection or uses the PKCS#12 null passphrase. An explicitly empty passphrase can still protect a file. |
| `Damaged` | The checker found an invalid or incomplete structure. |
| `Unsupported` | The file, a protection algorithm, or a private-key algorithm cannot be checked. |

For PFX files, `Parts` shows the integrity check, encrypted safe contents, certificates, and individual private keys. If a protected safe cannot open, its contents are unknown. An integrity mismatch can mean a different integrity passphrase or modified data. Checks do not validate certificate trust or expiry.

The checker supports common PFX files with AES, 3DES, or legacy RC2 encryption and SHA-1 or SHA-2 integrity. It accepts RSA, EC, and DSA PKCS#8 keys in PEM or DER, RSA PKCS#1 and EC SEC 1 keys, and traditional RSA or EC PEM encrypted with AES-CBC or 3DES-CBC. A PEM file can include a certificate alongside one key. PFX files with public-key protection, PBMAC1 integrity, indefinite-length ASN.1 or constructed ASN.1 strings are unsupported. Operating-system crypto providers may restrict legacy ciphers. PowerShell 7.0 has a lower limit of 600,000 rounds for PFX integrity checks.

Choose files up to 4 MiB. The checker budgets up to 10 million key-derivation rounds across the check, including attempts to recognize the PKCS#12 null passphrase.

In the web UI, open **Certificate tools** and select **Check password**. The dashboard requires PowerShell 7.1 or later.
