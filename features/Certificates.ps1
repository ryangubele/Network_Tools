#region TLS certificate inspector

function Resolve-TlsInspectorHost {
    param ([string]$Name, [string]$Field = '-ComputerName', [switch]$NoScope)

    $hostValue = ConvertTo-NetworkInput $Name $Field -AllowHostname -NormalizeHostname -NoScope:$NoScope
    $hostValue.ToString().ToLowerInvariant()
}

function Resolve-TlsInspectorEndpoint {
    param ([string]$Address, [int]$Port)

    $Address = $Address.Trim()
    $defaultPort = 443
    if ($Address -match '^(?<scheme>[a-z][a-z0-9+.-]*)://(?<authority>[^/?#]+)(?:[/?#].*)?$') {
        $ports = @{ https = 443; wss = 443; tls = 443; ssl = 443; ldaps = 636; imaps = 993
            pop3s = 995; smtps = 465; ftps = 990; mqtts = 8883; nntps = 563 }
        if (!$ports.ContainsKey($Matches.scheme)) { throw 'Use a direct TLS scheme such as https, ldaps, or tls. STARTTLS is unavailable.' }
        $defaultPort = $ports[$Matches.scheme]
        $Address = $Matches.authority -replace '^(\[[^%\]]+)%25(?=[^\]])', '$1%'
    }

    $explicitPort = $null
    if ($Address.StartsWith('[') -or $Address.IndexOf(':') -eq $Address.LastIndexOf(':')) {
        $parts = Split-NetworkEndpoint $Address
        if (!$parts.Bracketed -and (!$parts.Host -or $parts.Host -match '[:\[\]]')) {
            throw "-ComputerName '$Address' is not a hostname, address, or host:port. Use brackets around IPv6 with a port."
        }
        $Address = if ($parts.Bracketed) { "[$($parts.Host)]" } else { $parts.Host }
        if ($parts.PortText) {
            $number = 0
            if (![int]::TryParse($parts.PortText, [ref]$number) -or $number -lt 1 -or $number -gt 65535) {
                throw "-ComputerName '$Address' must use a port from 1 to 65535."
            }
            $explicitPort = $number
        }
    }
    if ($Port -and $explicitPort -and $Port -ne $explicitPort) { throw 'The address and -Port specify different ports.' }
    if (!$Port) { $Port = $defaultPort }
    @{
        ComputerName = Resolve-TlsInspectorHost $Address
        Port = $explicitPort ?? $Port
    }
}

function Initialize-TlsInspector {
    if ($script:TlsInspectorNamespace) { return $script:TlsInspectorNamespace }
    $source = @(
        foreach ($file in 'TlsInspector.cs','TlsInspectorTls13.cs','TlsInspectorCertificate.cs','TlsInspectorPostQuantum.cs',
            'TlsInspectorRevocation.cs','TlsInspectorRevocationWire.cs') {
            [IO.File]::ReadAllText((Join-Path $script:NetworkToolsRoot "src/$file"))
        }
        $script:NetworkInputSource.Replace('namespace NetworkTools', 'namespace __NAMESPACE__')
    )
    $hash = [Security.Cryptography.SHA256]::Create()
    try { $digest = [BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($source -join '\0'))).Replace('-', '') }
    finally { $hash.Dispose() }
    $namespace = 'NetworkTools.Tls.N' + $digest.Substring(0, 16)
    $typeName = "$namespace.Handshake"
    if (!($typeName -as [type])) {
        [Threading.Monitor]::Enter([string]::Intern($typeName))
        try {
            if (!($typeName -as [type])) {
                $imports = @($source -split '\r?\n' | Where-Object { $_ -match '^using ' } | Sort-Object -Unique)
                $body = @($source -split '\r?\n' | Where-Object { $_ -notmatch '^using ' })
                $defines = @(
                    if ($IsWindows) { '#define WINDOWS_PROBE' }
                    if ([Environment]::Version.Major -ge 8) { '#define MODERN_CRYPTO' }
                    if ([Environment]::Version.Major -ge 6) { '#define CHACHA20' }
                )
                $compiler = @{}
                $referenceDir = Join-Path $PSHOME 'ref'
                if ($IsWindows -and ![IO.File]::Exists((Join-Path $referenceDir 'System.Security.Cryptography.Cng.dll'))) {
                    $compiler.ReferencedAssemblies = [IO.Directory]::GetFiles($referenceDir, '*.dll') +
                        (Join-Path $PSHOME 'System.Security.Cryptography.Cng.dll')
                }
                Import-NetworkToolsCompiledType -Engine tls -TypeName $typeName -TypeDefinition (($defines + $imports + $body -join [Environment]::NewLine).Replace('__NAMESPACE__', $namespace)) @compiler
            }
        } finally { [Threading.Monitor]::Exit([string]::Intern($typeName)) }
    }
    $script:TlsInspectorNamespace = $namespace
    $namespace
}

function ConvertTo-TlsInspectorText {
    param ([string]$Text)

    $Text -replace '[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F]', [string][char]0xFFFD
}

function Get-TlsInspectorValidity {
    # DaysRemaining stands in for a missing ValidTo. Without ExpiryWarningDays, the certificate's lifetime sets the warning.
    param ([datetime]$Now, $ValidFrom, $ValidTo, [Nullable[int]]$ExpiryWarningDays, [Nullable[double]]$DaysRemaining)

    if ($ValidFrom -is [datetime]) { $ValidFrom = $ValidFrom.ToString('o') }
    if ($ValidTo -is [datetime]) { $ValidTo = $ValidTo.ToString('o') }
    $from = [datetimeoffset]::MinValue
    $until = [datetimeoffset]::MinValue
    $hasFrom = [datetimeoffset]::TryParse([string]$ValidFrom, [Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$from)
    $hasUntil = [datetimeoffset]::TryParse([string]$ValidTo, [Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$until)
    $remaining = if ($hasUntil) { ($until.UtcDateTime - $Now).TotalDays } else { $DaysRemaining }
    $lifetime = if ($hasFrom -and $hasUntil) { ($until.UtcDateTime - $from.UtcDateTime).TotalDays } else { 0.0 }

    if ($null -ne $ExpiryWarningDays) {
        $warning = [double]$ExpiryWarningDays
        $reason = 'as requested'
    } elseif ($lifetime -le 0) {
        $warning = 30.0
        $reason = 'the default for an unknown lifetime'
    } elseif ($lifetime -lt 10) {
        $warning = $lifetime / 2
        $reason = 'half of its lifetime'
    } elseif ($lifetime -lt 90) {
        $warning = $lifetime / 3
        $reason = 'a third of its lifetime'
    } else {
        $warning = 30.0
        $reason = 'the maximum'
    }
    $status = if ($hasUntil -and $remaining -le 0) { 'Expired' }
        elseif (!$hasUntil -and $null -ne $remaining -and $remaining -lt 0) { 'Expired' }
        elseif ($hasFrom -and $from.UtcDateTime -gt $Now) { 'NotYetValid' }
        elseif ($null -ne $remaining -and $remaining -lt $warning) { 'ExpiresSoon' }
    $description = if ($warning -gt 0) {
        $amount, $unit = if ($warning -ge 1) { $warning, 'day' }
            elseif ($warning * 24 -ge 1) { ($warning * 24), 'hour' }
            elseif ($warning * 1440 -ge 1) { ($warning * 1440), 'minute' }
            else { ($warning * 86400), 'second' }
        $number = $amount.ToString('0.#', [Globalization.CultureInfo]::InvariantCulture)
        "$number $unit$(if ($number -ne '1') { 's' }) before expiry ($reason)"
    } else { 'Off' }
    @{
        Status = $status
        DaysUntilExpiry = if ($null -ne $remaining) { [int][math]::Floor($remaining) }
        ExpiryWarningDays = $warning
        ExpiryWarning = $description
        HasExpiryDate = $hasUntil
    }
}

function Get-TlsInspectorCertificate {
    param ($Certificate, [type]$DetailType,
        [datetime]$Now, [Nullable[int]]$ExpiryWarningDays, [string[]]$ChainStatus)

    $subject = $Certificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
    $issuer = $Certificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $true)
    $from = $Certificate.NotBefore.ToUniversalTime()
    $until = $Certificate.NotAfter.ToUniversalTime()
    $validity = Get-TlsInspectorValidity $Now $from $until $ExpiryWarningDays
    $days = $validity.DaysUntilExpiry
    $pem = "-----BEGIN CERTIFICATE-----`n$([Convert]::ToBase64String($Certificate.RawData, 'InsertLineBreaks'))`n-----END CERTIFICATE-----`n"
    $key = $Certificate.PublicKey.Oid.FriendlyName ?? $Certificate.PublicKey.Oid.Value
    $bits = $DetailType::KeySize($Certificate)

    $signatureOid = $DetailType::SignatureAlgorithm($Certificate)
    $signature = $signatureOid.FriendlyName ?? $signatureOid.Value
    $issues = @(
        switch ($validity.Status) {
            'Expired' { @{ Validity = $true; Severity = 'Error'; Message = 'Certificate has expired.' } }
            'NotYetValid' { @{ Validity = $true; Severity = 'Error'; Message = 'Certificate is not yet valid.' } }
            'ExpiresSoon' {
                $remaining = if ($days -eq 0) { 'less than a day' } elseif ($days -eq 1) { '1 day' } else { "$days days" }
                @{ Validity = $true; Severity = 'Warning'; Message = "Certificate expires in $remaining." }
            }
        }
        if ($signature -match 'md[245]|sha-?1(?!\d)' -or $signatureOid.Value -in '1.2.840.113549.1.1.4','1.2.840.113549.1.1.5','1.2.840.10045.4.1','1.2.840.10040.4.3') {
            @{ Severity = 'Warning'; Message = "Weak signature algorithm ($signature)." }
        }
        if ($bits -and (($Certificate.PublicKey.Oid.Value -in '1.2.840.113549.1.1.1','1.2.840.113549.1.1.10','1.2.840.10040.4.1' -and $bits -lt 2048) -or
            ($Certificate.PublicKey.Oid.Value -eq '1.2.840.10045.2.1' -and $bits -lt 224))) {
            @{ Severity = 'Warning'; Message = "Weak public key ($key, $bits bits)." }
        }
    )
    $extensions = [ordered]@{}
    foreach ($extension in $Certificate.Extensions) {
        if ($extension.Oid.Value -in '2.5.29.17','2.5.29.15','2.5.29.37','2.5.29.19','1.3.6.1.5.5.7.1.1') {
            $extensions[$extension.Oid.Value] = ConvertTo-TlsInspectorText ($extension.Format($true).Trim())
        }
    }
    $row = [pscustomobject]@{
        PSTypeName = 'NetworkTools.TlsCertificate'
        Name = ConvertTo-TlsInspectorText ($subject ?? $Certificate.Subject)
        IssuerName = ConvertTo-TlsInspectorText ($issuer ?? $Certificate.Issuer)
        Subject = ConvertTo-TlsInspectorText $Certificate.Subject
        Issuer = ConvertTo-TlsInspectorText $Certificate.Issuer
        ValidFrom = $from; ValidTo = $until; DaysUntilExpiry = $days; ValidityStatus = $validity.Status
        ExpiryWarningDays = $validity.ExpiryWarningDays; ExpiryWarning = $validity.ExpiryWarning
        SerialNumber = $Certificate.SerialNumber
        Fingerprint = $Certificate.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256)
        KeyAlgorithm = $key; KeySize = $bits; SignatureAlgorithm = $signature
        SubjectAltNames = $extensions['2.5.29.17']; KeyUsage = $extensions['2.5.29.15']
        ExtendedKeyUsage = $extensions['2.5.29.37']; BasicConstraints = $extensions['2.5.29.19']
        AuthorityInformationAccess = $extensions['1.3.6.1.5.5.7.1.1']
        ChainStatus = @($ChainStatus | Where-Object { $_ }); Issues = $issues
        PostQuantum = Get-TlsInspectorQuantumAudit $Certificate $bits $signatureOid
        Pem = $pem; CertificateText = ConvertTo-TlsInspectorText ($DetailType::Describe($Certificate, $bits))
        PresentedPosition = $null; PathPosition = $null; Source = ''; Role = ''
    }
    Add-Member -InputObject $row -MemberType AliasProperty -Name OpenSslText -Value CertificateText
    $row
}

function Read-TlsInspectorCsr {
    param ([byte[]]$Data, [string]$Name, [string]$Format, [switch]$Pem)

    if ($PSVersionTable.PSVersion -lt [version]'7.1') {
        if ($Pem) { throw 'CSR inspection requires PowerShell 7.1 or later. Upgrade PowerShell and try again.' }
        return
    }
    $engine = Initialize-CertificateTools
    try { $json = $engine::InspectCsr($Data, $Pem.IsPresent) }
    catch { throw $_.Exception.GetBaseException().Message }
    if (!$json) { return }
    $request = ConvertFrom-Json $json
    $signature = switch ($request.SignatureValid) { $true { 'Verified' } $false { 'Invalid' } default { 'Unavailable' } }
    $request | Add-Member -NotePropertyName RequestText -NotePropertyValue (@(
        "Subject: $($request.Subject)"
        "Public key: $($request.KeyAlgorithm) $($request.KeySize) $($request.Curve)".TrimEnd()
        "Signature algorithm: $($request.SignatureAlgorithm) ($($request.SignatureOid))"
        "Self-signature: $signature"
        foreach ($extension in $request.Extensions) {
            $critical = if ($extension.Critical) { ' (critical)' }
            "$($extension.Name) [$($extension.Oid)]${critical}: $($extension.Value)"
        }
    ) -join [Environment]::NewLine)
    [pscustomobject]@{
        PSTypeName = 'NetworkTools.TlsCertificateReport'
        InspectedAt = [datetime]::UtcNow
        File = [pscustomobject]@{ Name = $Name; Format = $Format; Certificates = @(); Request = $request }
    }
}

function Get-TlsInspectorFileReport {
    param ([byte[]]$CertificateData, [string]$FileName, [Security.SecureString]$Password,
        [Nullable[int]]$ExpiryWarningDays,
        [Threading.CancellationToken]$StopToken, [bool]$CheckRevocation, [int]$TimeoutMs = 10000)

    $certificates = [Security.Cryptography.X509Certificates.X509Certificate2Collection]::new()
    $decoded = $null
    try {
        if (!$CertificateData.Length -or $CertificateData.Length -gt 2MB) { throw 'Choose or paste a certificate or CSR up to 2 MiB.' }
        $StopToken.ThrowIfCancellationRequested()
        $encoding = ''
        $expectedType = $null
        if ($CertificateData[0] -ne 0x30) {
            $source = [Text.Encoding]::UTF8.GetString($CertificateData).TrimStart([char]0xFEFF).Trim()
            if ($source -cmatch '^-----BEGIN (?:NEW )?CERTIFICATE REQUEST-----') {
                return (Read-TlsInspectorCsr $CertificateData $FileName 'PEM (PKCS#10)' -Pem)
            }
            $beginMarker = '-----BEGIN CERTIFICATE-----'
            $begins = [regex]::Matches($source, "(?=$beginMarker)")
            $blocks = [regex]::Matches($source, "$beginMarker\s*([A-Za-z0-9+/=\s]+?)-----END CERTIFICATE-----")
            if ($begins.Count -ne $blocks.Count) {
                $index = 0
                while ($index -lt $blocks.Count -and $begins[$index].Index -eq $blocks[$index].Index) { $index++ }
                $end = $source.IndexOf('-----END CERTIFICATE-----', $begins[$index].Index + $beginMarker.Length, [StringComparison]::Ordinal)
                $nextBegin = if ($index + 1 -lt $begins.Count) { $begins[$index + 1].Index } else { $source.Length }
                $problem = if ($end -lt 0 -or $end -ge $nextBegin) { 'starts but has no matching END CERTIFICATE line.' }
                    else { 'contains invalid PEM encoding.' }
                throw "Certificate $($index + 1) of the bundle $problem The file may have been cut off or copied only partly. Re-export or recopy the full certificate chain."
            }
            if ($blocks.Count) {
                if ($blocks.Count -gt 64) { throw 'The inspector can read up to 64 certificates per file.' }
                foreach ($block in $blocks) {
                    $bytes = [Convert]::FromBase64String($block.Groups[1].Value)
                    if ([Security.Cryptography.X509Certificates.X509Certificate2]::GetCertContentType($bytes) -ne 'Cert') {
                        throw 'A PEM certificate block does not contain an X.509 certificate.'
                    }
                    $certificates.Add([Security.Cryptography.X509Certificates.X509Certificate2]::new($bytes)) | Out-Null
                }
                $format = 'PEM'
            } else {
                if ($source -cmatch '^-----BEGIN (PKCS7|CMS|PKCS12|PFX)-----\s*([A-Za-z0-9+/=\s]+?)-----END \1-----$') {
                    $expectedType = if ($Matches[1] -in 'PKCS7','CMS') { 'Pkcs7' } else { 'Pfx' }
                    $source = $Matches[2]
                    $encoding = 'PEM '
                } else { $encoding = 'Base64 ' }
                try { $decoded = [Convert]::FromBase64String($source) }
                catch { throw 'Use a PEM or DER CSR, or a PEM, DER, base64 DER, PKCS#7, or PKCS#12 certificate file.' }
            }
        }
        if (!$certificates.Count) {
            $bytes = $decoded ?? $CertificateData
            try { $contentType = [Security.Cryptography.X509Certificates.X509Certificate2]::GetCertContentType($bytes) }
            catch { $contentType = 'Unknown' }
            if (!$expectedType -and $contentType -eq 'Unknown') {
                $requestReport = Read-TlsInspectorCsr $bytes $FileName "${encoding}DER (PKCS#10)"
                if ($requestReport) { return $requestReport }
            }
            if ($expectedType -and $contentType -ne $expectedType) { throw 'The PEM container does not match its format label.' }
            switch ($contentType) {
                'Cert' { $format = "${encoding}DER"; $certificates.Import($bytes) }
                'Pkcs7' { $format = "${encoding}PKCS#7"; $certificates.Import($bytes) }
                'Pfx' {
                    $format = "${encoding}PKCS#12"
                    $plainText = if ($Password) { [pscredential]::new('PKCS12', $Password).GetNetworkCredential().Password } else { '' }
                    try {
                        $flags = [Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet
                        $loader = 'System.Security.Cryptography.X509Certificates.X509CertificateLoader' -as [type]
                        if ($loader) {
                            $limits = [Security.Cryptography.X509Certificates.Pkcs12LoaderLimits]::new()
                            $limits.IgnorePrivateKeys = $true
                            $certificates = $loader::LoadPkcs12Collection($bytes, $plainText, $flags, $limits)
                        }
                        else { $certificates.Import($bytes, $plainText, $flags) }
                    } catch { throw 'Could not open PKCS#12. Check the password and file format.' }
                    finally { $plainText = $null }
                }
                default { throw 'Use a PEM or DER CSR, or a PEM, DER, base64 DER, PKCS#7, or PKCS#12 certificate file.' }
            }
        }
        if (!$certificates.Count) { throw 'The file contains no certificates.' }
        if ($certificates.Count -gt 64) { throw 'The inspector can read up to 64 certificates per file.' }

        $now = [datetime]::UtcNow
        $detailType = "$(Initialize-TlsInspector).CertificateDetail" -as [type]
        $rows = @(foreach ($cert in $certificates) {
            $StopToken.ThrowIfCancellationRequested()
            $row = Get-TlsInspectorCertificate $cert $detailType $now $ExpiryWarningDays @()
            $row.Source = 'File'
            $row
        })
        $revocation = if ($CheckRevocation) {
            Get-TlsInspectorFileRevocation $certificates $rows $TimeoutMs $StopToken
        } else { New-TlsInspectorRevocationResult 'Skipped' 'Revocation was not checked.' }
        [pscustomobject]@{
            PSTypeName = 'NetworkTools.TlsCertificateReport'
            InspectedAt = $now
            File = [pscustomobject]@{ Name = $FileName; Format = $format; Certificates = $rows }
            Revocation = $revocation
            PostQuantum = New-TlsInspectorReadiness $null (Get-TlsInspectorChainReadiness $rows)
            Options = [ordered]@{ ExpiryWarningDays = $ExpiryWarningDays; CheckRevocation = $CheckRevocation }
        }
    } finally {
        foreach ($cert in $certificates) { $cert.Dispose() }
        if ($decoded) { [Array]::Clear($decoded, 0, $decoded.Length) }
        if ($CertificateData) { [Array]::Clear($CertificateData, 0, $CertificateData.Length) }
    }
}

function Export-TlsInspectorCertificates {
    param ($Certificates, [string]$Format)

    if ($Format -eq 'pem') { return ,([Text.Encoding]::ASCII.GetBytes($Certificates.Pem -join '')) }
    if ($Format -in 'der','base64' -and $Certificates.Count -ne 1) { throw 'Choose one certificate for DER export.' }
    $bundle = [Security.Cryptography.X509Certificates.X509Certificate2Collection]::new()
    try {
        foreach ($row in $Certificates) {
            $base64 = $row.Pem -replace '-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----|\s',''
            $der = [Convert]::FromBase64String($base64)
            if ($Format -eq 'der') { return ,$der }
            if ($Format -eq 'base64') { return ,([Text.Encoding]::ASCII.GetBytes("$base64`n")) }
            $bundle.Add([Security.Cryptography.X509Certificates.X509Certificate2]::new($der)) | Out-Null
        }
        if ($Format -eq 'pkcs7') { return ,($bundle.Export('Pkcs7')) }
        if ($Format -eq 'pkcs12') { return ,($bundle.Export('Pfx', '')) }
    } finally { foreach ($cert in $bundle) { $cert.Dispose() } }
}

function Set-TlsInspectorExtraCertificateFinding {
    param ($Certificate, [bool]$ExcludedFromValidPath)

    if ($ExcludedFromValidPath -and $Certificate.Role -eq 'Extra certificate' -and $Certificate.ValidityStatus -eq 'Expired') {
        $expiryIssue = $Certificate.Issues | Where-Object { $_.Validity }
        $expiryIssue.Severity = 'Warning'
        $expiryIssue.Message = 'An extra certificate sent by the server has expired. The trust path is valid without it.'
    }
}

function New-TlsInspectorRevocationResult {
    param ([string]$Status, [string]$Detail, [object[]]$Checks = @())

    if ($Checks.Count) {
        $Status, $Detail = if ('Revoked' -in $Checks.Status) { 'Revoked'; 'A certificate has been revoked.' }
            elseif ('Unknown' -in $Checks.Status) {
                $unverified = $Checks | Where-Object Status -eq 'Unknown' | Select-Object -First 1
                'Unknown'; "Revocation could not be checked for every certificate. $($unverified.Detail)".Trim()
            }
            elseif ('Good' -in $Checks.Status) { 'Good'; 'No checked certificate has been revoked.' }
            else { 'NotApplicable'; 'No certificates required a revocation check.' }
    }
    [pscustomobject]@{ Status = $Status; Detail = $Detail; Certificates = $Checks }
}

function Set-TlsInspectorRevocationResults {
    param ($Certificates, $Checks)

    $byFingerprint = @{}
    foreach ($check in $Checks) {
        $byFingerprint[$check.Fingerprint] = [pscustomobject]@{
            Fingerprint = $check.Fingerprint; Name = ConvertTo-TlsReportLine $check.Name
            Status = $check.Status; Method = $check.Method; Detail = ConvertTo-TlsReportLine $check.Detail
            ThisUpdate = $check.ThisUpdate; NextUpdate = $check.NextUpdate; RevokedAt = $check.RevokedAt; Reason = $check.Reason
        }
    }
    foreach ($cert in $Certificates) {
        if ($byFingerprint.ContainsKey($cert.Fingerprint)) {
            $cert | Add-Member -NotePropertyName Revocation -NotePropertyValue $byFingerprint[$cert.Fingerprint]
        }
    }
    foreach ($check in $Checks) { $byFingerprint[$check.Fingerprint] }
}

function Add-TlsInspectorRevocationResults {
    param ([Collections.IDictionary]$Results, $Checks)

    $priority = @{ Unknown = 0; NotApplicable = 1; Good = 2; Revoked = 3 }
    foreach ($check in $Checks) {
        $previous = $Results[$check.Fingerprint]
        if (!$previous -or $priority[$check.Status] -gt $priority[$previous.Status]) {
            $Results[$check.Fingerprint] = $check
        }
    }
}

function Get-TlsInspectorFileRevocation {
    param ($Certificates, $Rows, [int]$TimeoutMs, [Threading.CancellationToken]$StopToken)

    $engine = "$(Initialize-TlsInspector).CertificateRevocation" -as [type]
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $results = [ordered]@{}
    foreach ($cert in $Certificates) {
        $StopToken.ThrowIfCancellationRequested()
        $fingerprint = $cert.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256)
        if ($results.Contains($fingerprint)) { continue }
        $chain = [Security.Cryptography.X509Certificates.X509Chain]::new()
        try {
            $policy = $chain.ChainPolicy
            if (!$policy.PSObject.Properties['DisableCertificateDownloads']) {
                return New-TlsInspectorRevocationResult 'Unknown' 'Offline trust validation requires PowerShell 7.1 or later.'
            }
            $policy.DisableCertificateDownloads = $true
            $policy.RevocationMode = 'NoCheck'
            foreach ($issuer in $Certificates) {
                if ($issuer.Thumbprint -ne $cert.Thumbprint) { [void]$policy.ExtraStore.Add($issuer) }
            }
            $remaining = $TimeoutMs - [int]$clock.ElapsedMilliseconds
            $status, $detail = if ($remaining -le 0) { 'Unknown'; 'The revocation check reached its timeout.' }
                elseif (!$chain.Build($cert)) { 'Unknown'; 'No trusted path was available for this certificate.' }
                elseif ($chain.ChainElements.Count -eq 1) { 'NotApplicable'; 'The certificate is a local trust anchor.' }
            if ($status) {
                $results[$fingerprint] = [pscustomobject]@{
                    Fingerprint = $fingerprint; Name = $cert.GetNameInfo('SimpleName', $false); Status = $status; Detail = $detail
                }
            } else {
                $path = [byte[][]]@(foreach ($element in $chain.ChainElements) { ,$element.Certificate.RawData })
                Add-TlsInspectorRevocationResults $results ($engine::Check($path, $null, '', 0, $remaining, $StopToken).GetAwaiter().GetResult())
            }
        } finally {
            foreach ($element in $chain.ChainElements) { $element.Certificate.Dispose() }
            $chain.Dispose()
        }
    }
    $checks = @(Set-TlsInspectorRevocationResults $Rows @($results.Values))
    New-TlsInspectorRevocationResult -Checks $checks
}

function Get-TlsInspectorLocalView {
    param ([string]$ComputerName, [string]$ServerName, [int]$Port, [int]$TimeoutMs, [Nullable[int]]$ExpiryWarningDays,
        [bool]$FetchIssuers, [Threading.CancellationToken]$StopToken, [bool]$CheckRevocation, [ref]$RevocationWork)

    $namespace = Initialize-TlsInspector
    $handshakeType = "$namespace.Handshake" -as [type]
    $detailType = "$namespace.CertificateDetail" -as [type]
    $handshake = $handshakeType::Inspect($ComputerName, $ServerName, $Port, $TimeoutMs, $StopToken, $CheckRevocation)
    $endpoint = if ($ComputerName.Contains(':')) { "[$ComputerName]:$Port" } else { "$($ComputerName):$Port" }
    $certificates = [Collections.Generic.List[Security.Cryptography.X509Certificates.X509Certificate2]]::new()
    $rows = [Collections.Generic.List[object]]::new()
    $findings = [Collections.Generic.List[object]]::new()
    $now = [datetime]::UtcNow
    $chain = [Security.Cryptography.X509Certificates.X509Chain]::new()
    $leaf = [Security.Cryptography.X509Certificates.X509Certificate2]::new($handshake.Leaf)
    try {
        foreach ($der in $handshake.IssuerCandidates) {
            $certificates.Add([Security.Cryptography.X509Certificates.X509Certificate2]::new($der))
        }
        $presented = $null -ne $handshake.Presented
        $policy = $chain.ChainPolicy
        $policy.RevocationMode = 'NoCheck'
        $policy.UrlRetrievalTimeout = [timespan]::FromMilliseconds($TimeoutMs)
        $policy.VerificationTime = $now
        $policy.ApplicationPolicy.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.1')) | Out-Null
        foreach ($cert in $certificates) {
            if ($cert.Thumbprint -ne $leaf.Thumbprint) { [void]$policy.ExtraStore.Add($cert) }
        }

        $trusted = $null
        if ($handshake.HandshakeMayFetchIssuers) {
            $findings.Add(@{ Severity = 'Warning'; Message = 'This PowerShell runtime cannot suppress issuer downloads during the TLS handshake. The presented certificate list is shown, but offline trust validation is unavailable.' })
            if ($FetchIssuers) { $trusted = $chain.Build($leaf) }
        } elseif ($policy.PSObject.Properties['DisableCertificateDownloads']) {
            $policy.DisableCertificateDownloads = $true
            $trusted = $chain.Build($leaf)
            if ($FetchIssuers -and @($chain.ChainStatus | Where-Object { $_.Status -band [Security.Cryptography.X509Certificates.X509ChainStatusFlags]::PartialChain }).Count) {
                $StopToken.ThrowIfCancellationRequested()
                foreach ($element in $chain.ChainElements) { $element.Certificate.Dispose() }
                $policy.DisableCertificateDownloads = $false
                $trusted = $chain.Build($leaf)
            }
        } elseif ($FetchIssuers) { $trusted = $chain.Build($leaf) }
        else { $findings.Add(@{ Severity = 'Warning'; Message = 'Offline trust validation requires PowerShell 7.1 or later. Enable issuer downloads to use platform validation on this runtime.' }) }

        $chainStatus = @($chain.ChainStatus | ForEach-Object { [string]$_.Status })
        $onPath = @{}
        $pathRows = @(for ($i = 0; $i -lt $chain.ChainElements.Count; $i++) {
            $element = $chain.ChainElements[$i]
            $cert = $element.Certificate
            $row = Get-TlsInspectorCertificate $cert $detailType $now $ExpiryWarningDays @($element.ChainElementStatus | ForEach-Object { [string]$_.Status })
            $row.PathPosition = $i + 1
            $selfIssued = [Convert]::ToBase64String($cert.SubjectName.RawData) -ceq [Convert]::ToBase64String($cert.IssuerName.RawData)
            $anchor = $i -eq $chain.ChainElements.Count - 1 -and ($trusted -or ($selfIssued -and 'PartialChain' -notin $chainStatus))
            $row.Role = if ($i -eq 0) { 'Leaf' } elseif ($anchor) { 'Root' } else { 'Intermediate' }
            $row.Source = if (!$presented) { 'Trust path' } elseif ($anchor) { 'Local root' } else { 'Missing from handshake' }
            $onPath[$cert.Thumbprint] = $row
            $row
        })
        $leafRow = $onPath[$leaf.Thumbprint]
        if ($presented) {
            for ($i = 0; $i -lt $certificates.Count; $i++) {
                $cert = $certificates[$i]
                $row = $onPath[$cert.Thumbprint]
                if (!$row -or $row.PresentedPosition) {
                    $row = Get-TlsInspectorCertificate $cert $detailType $now $ExpiryWarningDays @()
                    $row.Role = if ($i -eq 0) { 'Leaf' } else { 'Extra certificate' }
                    Set-TlsInspectorExtraCertificateFinding $row ($trusted -and !$onPath.ContainsKey($cert.Thumbprint))
                }
                $row.Source = 'Presented'
                $row.PresentedPosition = @($i + 1)
                $rows.Add($row)
            }
            $leafRow = $rows[0]
        } elseif (!$leafRow) {
            $leafRow = Get-TlsInspectorCertificate $leaf $detailType $now $ExpiryWarningDays @()
            $leafRow.Role = 'Leaf'
            $leafRow.Source = 'Peer leaf'
            $rows.Add($leafRow)
        }
        foreach ($row in $pathRows) {
            if ($row.Source -eq 'Presented') { continue }
            if ($row.Source -eq 'Missing from handshake') {
                $findings.Add(@{ Severity = 'Warning'; Message = "The server omitted $($row.Name). The local chain builder supplied this intermediate." })
            }
            $rows.Add($row)
        }

        $nameMatches = if ($leaf.PSObject.Methods['MatchesHostname']) { $leaf.MatchesHostname($ServerName, $true, $false) }
            else { $detailType::MatchesName($leaf, $ServerName) }
        if ($nameMatches -eq $false) { $findings.Add(@{ Severity = 'Error'; Message = "The leaf certificate does not cover $ServerName." }) }
        if ('PartialChain' -in $chainStatus) {
            $findings.Add(@{ Severity = 'Error'; Message = "Could not find the issuer $($pathRows[-1].Issuer) needed to complete the path." })
        }
        if ('UntrustedRoot' -in $chainStatus) { $findings.Add(@{ Severity = 'Error'; Message = 'The path ends at a root this machine does not trust.' }) }
        if ($handshake.Protocol -in 'SSLv3','TLSv1','TLSv1.1' -or $handshake.CipherSuite -match 'RC4|3DES|(^|[_-])NULL([_-]|$)|EXPORT') {
            $findings.Add(@{ Severity = 'Warning'; Message = 'The connection negotiated an obsolete TLS version or cipher.' })
        }
        if ($handshake.CaptureError) {
            $findings.Add(@{ Severity = 'Warning'; Message = "The peer certificate list is unavailable. $($handshake.CaptureError)" })
        }
        if (!$handshake.Succeeded) {
            $findings.Add(@{ Severity = 'Warning'; Message = "The TLS exchange ended before authentication completed. $($handshake.Error)" })
        }
        if ($CheckRevocation -and $trusted -and $chain.ChainElements.Count -gt 1 -and $RevocationWork) {
            $engine = "$namespace.CertificateRevocation" -as [type]
            $path = [byte[][]]@(foreach ($element in $chain.ChainElements) { ,$element.Certificate.RawData })
            $RevocationWork.Value = $engine::Check($path, $handshake, $ServerName, $Port, $TimeoutMs, $StopToken)
        }
        [pscustomobject]@{
            Endpoint = $endpoint; Address = $handshake.Address; ServerName = $ServerName
            Protocol = $handshake.Protocol; CipherSuite = $handshake.CipherSuite; HandshakeSucceeded = $handshake.Succeeded
            NameMatches = $nameMatches; Trusted = $trusted; ChainStatus = $chainStatus
            HandshakeMayFetchIssuers = $handshake.HandshakeMayFetchIssuers
            PresentedCount = if ($presented) { $handshake.Presented.Length }
            Certificates = $rows.ToArray(); Leaf = $leafRow; Findings = $findings.ToArray()
        }
    } finally {
        foreach ($element in $chain.ChainElements) { $element.Certificate.Dispose() }
        $chain.Dispose()
        $leaf.Dispose()
        foreach ($cert in $certificates) { $cert.Dispose() }
    }
}

function Test-TlsInspectorPublicName {
    param ([string]$Name)

    # The service takes a public DNS hostname and performs its own DNS lookup.
    $Name.Contains('.') -and !(ConvertTo-NetworkInput $Name '-ServerName' -AllowHostname -NoScope) -and
        $Name -notmatch '\.(arpa|corp|example|home|internal|invalid|lan|local|localhost|onion|test)$'
}

function Get-TlsInspectorExternalView {
    param ([string]$ServerName, [int]$Port, [int]$TimeoutMs, [Nullable[int]]$ExpiryWarningDays)

    if (!(Test-TlsInspectorPublicName $ServerName)) { throw 'The external check requires a public DNS hostname.' }
    $target = [uri]::EscapeDataString("${ServerName}:$Port")
    $response = Invoke-RestMethod -Uri "https://api.domainee.dev/v1/tools/ssl-check?host=$target" -MaximumRedirection 0 `
        -TimeoutSec ([int][math]::Ceiling($TimeoutMs / 1000.0)) -ErrorAction Stop
    $data = $response.data
    $fingerprint = ([string]$data.fingerprint256 -replace ':','').ToUpperInvariant()
    if ($response.ok -ne $true -or $data.host -ine $ServerName -or $data.port -ne $Port -or $fingerprint -cnotmatch '^[0-9A-F]{64}$') {
        throw 'Domainee did not return a certificate for the requested host and port.'
    }
    # Converting null would give 0, which means the certificate is about to expire.
    $daysRemaining = if ($null -ne $data.daysUntilExpiry) { $data.daysUntilExpiry -as [int] }
    $validity = Get-TlsInspectorValidity ([datetime]::UtcNow) $data.validFrom $data.validTo $ExpiryWarningDays $daysRemaining
    if ($data.expired -eq $true -and !$validity.HasExpiryDate) { $validity.Status = 'Expired' }
    $certificates = @(foreach ($cert in $data.chain) {
        [pscustomobject]@{
            Name = ConvertTo-TlsInspectorText $cert.subject.CN; IssuerName = ConvertTo-TlsInspectorText $cert.issuer.CN
            ValidFrom = $cert.validFrom; ValidTo = $cert.validTo; SerialNumber = $cert.serialNumber
            Fingerprint = ([string]$cert.fingerprint256 -replace ':','').ToUpperInvariant()
        }
    })
    [pscustomobject]@{
        Provider = 'Domainee'; Endpoint = "${ServerName}:$Port"; Protocol = $data.protocol; CipherSuite = $data.cipher.name
        Authorized = $data.authorized; AuthorizationError = ConvertTo-TlsInspectorText $data.authorizationError
        Name = ConvertTo-TlsInspectorText $data.subject.CN; IssuerName = ConvertTo-TlsInspectorText $data.issuer.CN
        DaysUntilExpiry = $validity.DaysUntilExpiry; ValidityStatus = $validity.Status
        ExpiryWarningDays = $validity.ExpiryWarningDays; ExpiryWarning = $validity.ExpiryWarning
        ValidFrom = $data.validFrom; ValidTo = $data.validTo
        Fingerprint = $fingerprint; SubjectAltNames = @($data.altNames | ForEach-Object { ConvertTo-TlsInspectorText $_ })
        Certificates = $certificates
    }
}

$script:TlsInspectorQuantumOids = & {
    $names = @{}
    $nist = '2.16.840.1.101.3.4'
    $index = 17
    foreach ($size in 44, 65, 87) { $names["$nist.3.$index"] = "ML-DSA-$size"; $index++ }
    $index = 20
    foreach ($hash in 'SHA2', 'SHAKE') {
        foreach ($set in '128s', '128f', '192s', '192f', '256s', '256f') { $names["$nist.3.$index"] = "SLH-DSA-$hash-$set"; $index++ }
    }
    foreach ($size in 44, 65, 87) { $names["$nist.3.$index"] = "HashML-DSA-$size"; $index++ }
    foreach ($hash in 'SHA2', 'SHAKE') {
        foreach ($set in '128s', '128f', '192s', '192f', '256s', '256f') { $names["$nist.3.$index"] = "HashSLH-DSA-$hash-$set"; $index++ }
    }
    $index = 1
    foreach ($size in 512, 768, 1024) { $names["$nist.4.$index"] = "ML-KEM-$size"; $index++ }
    # RFC 10073 composite ML-DSA, then the composite ML-KEM draft, both under id-alg 1.3.6.1.5.5.7.6.
    $index = 37
    foreach ($name in 'MLDSA44-RSA2048-PSS-SHA256', 'MLDSA44-RSA2048-PKCS15-SHA256', 'MLDSA44-Ed25519-SHA512',
        'MLDSA44-ECDSA-P256-SHA256', 'MLDSA65-RSA3072-PSS-SHA512', 'MLDSA65-RSA3072-PKCS15-SHA512', 'MLDSA65-RSA4096-PSS-SHA512',
        'MLDSA65-RSA4096-PKCS15-SHA512', 'MLDSA65-ECDSA-P256-SHA512', 'MLDSA65-ECDSA-P384-SHA512', 'MLDSA65-ECDSA-brainpoolP256r1-SHA512',
        'MLDSA65-Ed25519-SHA512', 'MLDSA87-ECDSA-P384-SHA512', 'MLDSA87-ECDSA-brainpoolP384r1-SHA512', 'MLDSA87-Ed448-SHAKE256',
        'MLDSA87-RSA3072-PSS-SHA512', 'MLDSA87-RSA4096-PSS-SHA512', 'MLDSA87-ECDSA-P521-SHA512',
        'MLKEM768-RSA2048-SHA3-256', 'MLKEM768-RSA3072-SHA3-256', 'MLKEM768-RSA4096-SHA3-256', 'MLKEM768-X25519-SHA3-256',
        'MLKEM768-ECDH-P256-SHA3-256', 'MLKEM768-ECDH-P384-SHA3-256', 'MLKEM768-ECDH-brainpoolP256r1-SHA3-256',
        'MLKEM1024-RSA3072-SHA3-256', 'MLKEM1024-ECDH-P384-SHA3-256', 'MLKEM1024-ECDH-brainpoolP384r1-SHA3-256',
        'MLKEM1024-X448-SHA3-256', 'MLKEM1024-ECDH-P521-SHA3-256') {
        $names["1.3.6.1.5.5.7.6.$index"] = "Composite $name"
        $index++
    }
    $names
}

$script:TlsInspectorCurves = @{
    '1.2.840.10045.3.1.1' = 'P-192', 192; '1.3.132.0.33' = 'P-224', 224; '1.2.840.10045.3.1.7' = 'P-256', 256
    '1.3.132.0.34' = 'P-384', 384; '1.3.132.0.35' = 'P-521', 521; '1.3.132.0.10' = 'secp256k1', 256
    '1.3.36.3.3.2.8.1.1.7' = 'brainpoolP256r1', 256; '1.3.36.3.3.2.8.1.1.11' = 'brainpoolP384r1', 384
    '1.3.36.3.3.2.8.1.1.13' = 'brainpoolP512r1', 512
}

function ConvertFrom-TlsInspectorOid {
    param ([byte[]]$Der)

    if ($Der.Length -lt 3 -or $Der[0] -ne 6 -or $Der[1] -ne $Der.Length - 2 -or $Der[1] -gt 127) { return $null }
    $arcs = [Collections.Generic.List[string]]::new()
    $value = [long]0
    for ($i = 2; $i -lt $Der.Length; $i++) {
        $value = ($value -shl 7) -bor ($Der[$i] -band 0x7f)
        if ($Der[$i] -band 0x80) { continue }
        if (!$arcs.Count) { $arcs.Add([string][math]::Min(2, [math]::Floor($value / 40))); $value -= 40 * [long]$arcs[0] }
        $arcs.Add([string]$value)
        $value = 0
    }
    $arcs -join '.'
}

function Get-TlsInspectorQuantumAudit {
    # Rates one certificate against NIST IR 8547 (October 2026) and SP 800-131A.
    param ($Certificate, [int]$Bits, [Security.Cryptography.Oid]$SignatureAlgorithm)

    $keyOid = $Certificate.PublicKey.Oid.Value
    $signatureOid = $SignatureAlgorithm.Value
    $signatureName = $SignatureAlgorithm.FriendlyName ?? $signatureOid
    $reasons = [Collections.Generic.List[string]]::new()
    $rank = @{ Unacceptable = 0; Unknown = 1; Classical = 2; PostQuantum = 3 }

    $keyStatus = 'Classical'
    $key = switch ($keyOid) {
        { $script:TlsInspectorQuantumOids.ContainsKey($_) } { $keyStatus = 'PostQuantum'; $script:TlsInspectorQuantumOids[$_]; break }
        { $_ -in '1.2.840.113549.1.1.1', '1.2.840.113549.1.1.10' } {
            if ($Bits -and $Bits -lt 2048) { $keyStatus = 'Unacceptable'; $reasons.Add("RSA key under 2048 bits ($Bits)") }
            "RSA $(if ($Bits) { "$Bits bits" } else { '(size unknown)' })"
            break
        }
        '1.2.840.10045.2.1' {
            # Explicit curve parameters have no OID, so fall back to the key size.
            $curveOid = ConvertFrom-TlsInspectorOid $Certificate.PublicKey.EncodedParameters.RawData
            $curve = if ($curveOid) { $script:TlsInspectorCurves[$curveOid] }
            $size = if ($curve) { $curve[1] } else { $Bits }
            $label = if ($curve) { $curve[0] } elseif ($Bits) { "$Bits bits" }
            if ($size -and $size -lt 224) { $keyStatus = 'Unacceptable'; $reasons.Add("Elliptic curve under 224 bits ($label)") }
            "ECDSA $label".TrimEnd()
            break
        }
        '1.3.101.112' { 'Ed25519'; break }
        '1.3.101.113' { 'Ed448'; break }
        '1.2.840.10040.4.1' {
            $keyStatus = 'Unacceptable'
            $reasons.Add('DSA is no longer approved for signing (FIPS 186-5)')
            "DSA $(if ($Bits) { "$Bits bits" })".TrimEnd()
            break
        }
        default { $keyStatus = 'Unknown'; $Certificate.PublicKey.Oid.FriendlyName ?? $keyOid }
    }

    $selfSigned = [Convert]::ToBase64String($Certificate.SubjectName.RawData) -ceq [Convert]::ToBase64String($Certificate.IssuerName.RawData)
    $authority = $Certificate.Extensions['2.5.29.35']
    if ($selfSigned -and $authority) {
        # A CA rollover certificate names itself as issuer but is signed by the previous key (RFC 5280, 4.2.1.1).
        $data = $authority.RawData
        $subjectKey = $Certificate.Extensions['2.5.29.14']
        $start = if ($data.Length -ge 2 -and $data[1] -band 0x80) { 2 + ($data[1] -band 0x7f) } else { 2 }
        if ($data.Length -ge $start + 2 -and $data[$start] -eq 0x80 -and $data[$start + 1] -lt 0x80 -and $data.Length -ge $start + 2 + $data[$start + 1]) {
            $authorityKey = [BitConverter]::ToString($data, $start + 2, $data[$start + 1]) -replace '-'
            $selfSigned = $subjectKey -and $authorityKey -eq $subjectKey.SubjectKeyIdentifier
        }
    }
    $signatureStatus = 'Classical'
    $signature = $signatureName
    if ($script:TlsInspectorQuantumOids.ContainsKey($signatureOid)) {
        $signatureStatus = 'PostQuantum'
        $signature = $script:TlsInspectorQuantumOids[$signatureOid]
    } elseif ($signatureName -match 'md[245]|sha-?1(?!\d)' -or $signatureOid -in '1.2.840.113549.1.1.2', '1.2.840.113549.1.1.3',
        '1.2.840.113549.1.1.4', '1.2.840.113549.1.1.5', '1.2.840.10045.4.1', '1.2.840.10040.4.3', '1.3.14.3.2.29') {
        $signatureStatus = 'Unacceptable'
        $signatureLabel = if ($signatureName -match 'md[245]') { 'MD5 or older hash' } else { 'SHA-1' }
        if (!$selfSigned) { $reasons.Add("$signatureLabel signature") }
    } elseif ($signatureOid -like '1.2.840.10040.4.*' -or $signatureOid -like '2.16.840.1.101.3.4.3.[1-8]') {
        $signatureStatus = 'Unacceptable'
        if (!$selfSigned) { $reasons.Add('DSA signature') }
    } elseif ($signatureOid -notlike '1.2.840.113549.1.1.*' -and $signatureOid -notlike '1.2.840.10045.4.*' -and
        $signatureOid -notin '1.3.101.112', '1.3.101.113' -and $signatureOid -notmatch '^2\.16\.840\.1\.101\.3\.4\.3\.(9|1[0-6])$') {
        $signatureStatus = 'Unknown'
    }

    # A self-signed root is trusted as stored, so only its key matters to the chain.
    $parts = if ($selfSigned) { @($keyStatus) } else { @($keyStatus, $signatureStatus) }
    $status = $parts | Sort-Object { $rank[$_] } | Select-Object -First 1
    $timeline = switch ($status) {
        'Unacceptable' { 'Unacceptable now' }
        'Classical' { 'Acceptable now; deprecated after 2030; disallowed after 2035' }
        'PostQuantum' { 'Quantum-resistant' }
        default { 'Algorithm not recognized' }
    }
    [pscustomobject]@{
        Key = $key; KeyStatus = $keyStatus; Signature = $signature
        SignatureStatus = if ($selfSigned) { 'Not relied on (self-signed)' } else { $signatureStatus }
        Status = $status; Timeline = $timeline; Reasons = $reasons.ToArray()
    }
}

function Get-TlsInspectorChainReadiness {
    param ([object[]]$Certificates)

    $audits = @($Certificates | Where-Object { $_.PostQuantum })
    if (!$audits.Count) { return $null }
    $statuses = @($audits.PostQuantum.Status)
    if ('Unacceptable' -in $statuses) {
        $problems = @(foreach ($row in $audits | Where-Object { $_.PostQuantum.Status -eq 'Unacceptable' }) {
            "$($row.PostQuantum.Reasons -join ', ') on $($row.Name)"
        })
        $status = 'Unacceptable'
        $summary = "Certificate chain: already unacceptable ($($problems -join '; '))"
    } elseif (@($statuses | Where-Object { $_ -ne 'PostQuantum' }).Count -eq 0) {
        $status = 'PostQuantum'
        $summary = 'Certificate chain: post-quantum'
    } elseif ('Unknown' -in $statuses) {
        $status = 'Unknown'
        $summary = 'Certificate chain: includes algorithms the inspector does not recognize'
    } elseif (@($audits.PostQuantum | Where-Object { 'PostQuantum' -in $_.KeyStatus, $_.SignatureStatus }).Count) {
        $status = 'Mixed'
        $summary = 'Certificate chain: partly post-quantum (classical parts deprecated after 2030, disallowed after 2035)'
    } else {
        $status = 'Classical'
        $summary = 'Certificate chain: classical only (deprecated after 2030, disallowed after 2035)'
    }
    [pscustomobject]@{ Status = $status; Summary = $summary }
}

function Get-TlsInspectorKeyExchange {
    param ([string]$ComputerName, [string]$ServerName, [int]$Port, [int]$TimeoutMs, [Threading.CancellationToken]$StopToken)

    $probeType = "$(Initialize-TlsInspector).KeyExchangeProbe" -as [type]
    try { $probes = $probeType::Run($ComputerName, $ServerName, $Port, $TimeoutMs, $StopToken) }
    catch {
        $StopToken.ThrowIfCancellationRequested()
        $failure = $_.Exception
        while ($failure.InnerException -and $failure -is [Management.Automation.MethodInvocationException]) { $failure = $failure.InnerException }
        return [pscustomobject]@{
            Status = 'NotChecked'; Summary = 'Hybrid PQ key exchange: not checked'; PreferredGroup = $null; SupportedGroups = @()
            Advice = @("The key exchange probe could not run. $($failure.Message)"); Groups = @(); Probes = @()
        }
    }
    ConvertTo-TlsInspectorKeyExchange $probes $probeType
}

function ConvertTo-TlsInspectorKeyExchange {
    param ([object[]]$Probes, [type]$ProbeType)

    $answered = 'HelloRetryRequest', 'ServerHello'
    $silent = 'Reset', 'Timeout', 'Closed'
    $baseline = $Probes | Where-Object Name -eq 'Classical'
    $preference = $Probes | Where-Object Name -eq 'Preference'
    $baselineAnswered = $baseline.Outcome -in $answered
    $describe = {
        param ($probe)
        switch ($probe.Outcome) {
            'Alert' { "$($probe.Detail) alert" }
            'Closed' { 'Closed without an alert' }
            'Reset' { 'Connection reset' }
            'Timeout' { 'No reply' }
            'OlderVersion' { "Chose $($probe.Detail)" }
            default { $probe.Detail }
        }
    }
    $groups = @(foreach ($probe in $Probes | Where-Object Name -notin 'Classical', 'Preference') {
        $code = $probe.OfferedGroups[0]
        $result = if ($probe.Outcome -in $answered -and $probe.SelectedGroup -eq $code) { 'Supported' }
            elseif ($probe.Outcome -in 'Alert', 'OlderVersion' -or ($probe.Outcome -eq 'Closed' -and $baselineAnswered)) { 'Not supported' }
            elseif ($probe.Outcome -eq 'Unreachable') { 'Unreachable' }
            elseif ($probe.Outcome -in $silent) { 'No reply' }
            else { 'Unexpected reply' }
        [pscustomobject]@{
            Group = $probe.Name; Code = '0x{0:X4}' -f $code; Result = $result; Obsolete = $code -eq 0x6399
            Detail = if ($result -ne 'Supported') { & $describe $probe }
        }
    })
    $supported = @($groups | Where-Object Result -eq 'Supported')
    $undetermined = @($groups | Where-Object { !$_.Obsolete -and $_.Result -in 'No reply', 'Unexpected reply', 'Unreachable' }).Count
    $standard = @($supported | Where-Object { !$_.Obsolete })
    $selected = if ($preference.Outcome -in $answered -and $preference.SelectedGroup) { $preference.SelectedGroup }
    $selectedName = if ($selected) { $ProbeType::GroupName($selected) }
    $advice = [Collections.Generic.List[string]]::new()
    $preferred = $null

    if (@($Probes | Where-Object Outcome -ne 'Unreachable').Count -eq 0) {
        $status = 'Unreachable'
        $summary = 'Hybrid PQ key exchange: not checked (could not reconnect)'
        $advice.Add("The probe connections failed. $($baseline.Detail)")
    } elseif (!$baselineAnswered -and !$supported.Count -and !$selected) {
        # TLS 1.2-only servers refuse a TLS 1.3-only ClientHello with handshake_failure or protocol_version.
        if ($baseline.Outcome -eq 'OlderVersion' -or $baseline.Alert -in 40, 70) {
            $status = 'NoTls13'
            $summary = 'Hybrid PQ key exchange: unavailable (the server did not accept TLS 1.3)'
            $advice.Add("A TLS 1.3 ClientHello with classical groups was refused ($(& $describe $baseline)). Hybrid key exchange requires TLS 1.3, so enable TLS 1.3 on the server or its TLS terminator first.")
        } elseif ($baseline.Outcome -eq 'Alert') {
            $status = 'Inconclusive'
            $summary = "Hybrid PQ key exchange: inconclusive (TLS 1.3 probes got a $($baseline.Detail) alert)"
            $advice.Add("A TLS 1.3 ClientHello with classical groups ended with a $($baseline.Detail) alert, which does not show whether the server supports TLS 1.3. Check the server's TLS configuration and logs, or test from another network to see whether a device on the path sent the alert.")
        } else {
            $status = 'Inconclusive'
            $summary = 'Hybrid PQ key exchange: inconclusive (no reply to TLS 1.3 probes)'
            $advice.Add("Every TLS 1.3 probe ended without a reply ($(& $describe $baseline)). A firewall or intrusion prevention system may be blocking the probes. Run the check from another network to see whether the server or the path is responsible.")
        }
    } elseif ($selected -and $ProbeType::IsPostQuantum($selected)) {
        $status = 'Preferred'
        $preferred = $selectedName
        $summary = 'Hybrid PQ key exchange: supported, preferred'
    } elseif ($preference.Outcome -in $silent -and $baselineAnswered) {
        $status = 'LargeHelloBlocked'
        $summary = if ($standard.Count) { 'Hybrid PQ key exchange: supported, but a browser-sized ClientHello got no reply' }
            elseif ($undetermined) {
                'Hybrid PQ key exchange: undetermined, and a browser-sized ClientHello got no reply'
            } else { 'Hybrid PQ key exchange: not supported, and a browser-sized ClientHello got no reply' }
        $advice.Add("A $($preference.HelloBytes)-byte ClientHello carrying an X25519MLKEM768 key share ended with: $(& $describe $preference). Smaller ClientHellos got replies. A firewall, load balancer, or intrusion prevention system on the path may be dropping ClientHellos that span more than one TCP segment, which also breaks current browsers. Update or reconfigure that device, or test from another network to locate it.")
    } elseif (!$standard.Count -and $undetermined) {
        $status = 'Inconclusive'
        $summary = 'Hybrid PQ key exchange: inconclusive (hybrid-only probes got no reply)'
        $advice.Add('Probes offering only hybrid groups were reset, got no reply, or could not connect, while a classical probe succeeded. A device on the path may be blocking the newer group code points. Test from another network to see whether the server or the path is responsible.')
    } elseif ($selected) {
        $preferred = $selectedName
        if ($standard.Count) {
            $status = 'NotPreferred'
            $summary = "Hybrid PQ key exchange: supported, not preferred (server chose $selectedName)"
            $advice.Add("When a client offers both, the server chooses $selectedName. List $($standard[0].Group) ahead of classical groups in the server's group preference so clients that offer it use it.")
        } else {
            $status = 'NotSupported'
            $summary = 'Hybrid PQ key exchange: not supported'
            $advice.Add('Enable X25519MLKEM768 on the server or its TLS terminator. OpenSSL 3.5 and later, BoringSSL, Go 1.24 and later, and current releases of the major CDNs and load balancers support it.')
        }
    } elseif ($standard.Count) {
        $status = 'Supported'
        $summary = 'Hybrid PQ key exchange: supported (preference unknown)'
        $advice.Add("The probe offering hybrid and classical groups together ended with: $(& $describe $preference).")
    } else {
        $status = 'NotSupported'
        $summary = 'Hybrid PQ key exchange: not supported'
        $advice.Add('Enable X25519MLKEM768 on the server or its TLS terminator. OpenSSL 3.5 and later, BoringSSL, Go 1.24 and later, and current releases of the major CDNs and load balancers support it.')
    }
    if ($groups | Where-Object { $_.Obsolete -and $_.Result -eq 'Supported' }) {
        $advice.Add('The server still accepts X25519Kyber768Draft00, an obsolete pre-standard group that RFC 10024 replaces. Current clients no longer offer it, so remove it once X25519MLKEM768 is enabled.')
    }
    [pscustomobject]@{
        Status = $status; Summary = $summary; PreferredGroup = $preferred
        SupportedGroups = @($supported | ForEach-Object { if ($_.Obsolete) { "$($_.Group) (obsolete)" } else { $_.Group } })
        Advice = $advice.ToArray(); Groups = $groups
        Probes = @($Probes | ForEach-Object {
            [pscustomobject]@{
                Name = $_.Name; HelloBytes = $_.HelloBytes; Outcome = $_.Outcome
                SelectedGroup = if ($_.SelectedGroup) { $ProbeType::GroupName($_.SelectedGroup) }
                Alert = if ($_.Alert -ge 0) { $_.Alert }; Detail = $_.Detail
            }
        })
    }
}

function New-TlsInspectorReadiness {
    param ($KeyExchange, $Chain)

    if (!$KeyExchange -and !$Chain) { return $null }
    [pscustomobject]@{
        Summary = @($KeyExchange.Summary, $Chain.Summary | Where-Object { $_ })
        KeyExchange = $KeyExchange; Chain = $Chain
    }
}

function Get-TlsInspectorServerReport {
    param ([string]$ComputerName, [int]$Port, [string]$ServerName, [int]$TimeoutMs,
        [Nullable[int]]$ExpiryWarningDays, [bool]$FetchIssuers, [bool]$External, [Threading.CancellationToken]$StopToken,
        [bool]$ProbeKeyExchange = $true, [bool]$CheckRevocation = $true)

    $ErrorActionPreference = 'Stop'
    $endpoint = Resolve-TlsInspectorEndpoint $ComputerName $Port
    $ComputerName = $endpoint.ComputerName
    $Port = $endpoint.Port
    $ServerName = if ($ServerName) { Resolve-TlsInspectorHost $ServerName '-ServerName' -NoScope }
    else { $ComputerName -replace '%[0-9]+$' }
    $report = [pscustomobject]@{
        PSTypeName = 'NetworkTools.TlsCertificateReport'; ComputerName = $ComputerName; Port = $Port; ServerName = $ServerName
        Local = $null; LocalError = $null; External = $null; ExternalError = $null; Comparison = $null; PostQuantum = $null
        InspectedAt = [datetime]::UtcNow
        Revocation = $null
        Options = [ordered]@{ TimeoutMs = $TimeoutMs; ExpiryWarningDays = $ExpiryWarningDays
            FetchIssuers = $FetchIssuers; External = $External; ProbeKeyExchange = $ProbeKeyExchange; CheckRevocation = $CheckRevocation }
    }
    $revocationWork = $null
    try { $report.Local = Get-TlsInspectorLocalView $ComputerName $ServerName $Port $TimeoutMs $ExpiryWarningDays $FetchIssuers $StopToken $CheckRevocation ([ref]$revocationWork) }
    catch {
        $StopToken.ThrowIfCancellationRequested()
        $failure = $_.Exception
        if ($failure -is [System.Management.Automation.MethodInvocationException]) { $failure = $failure.InnerException ?? $failure }
        $report.LocalError = $failure.Message
    }
    # A failed inspection already explains the connection problem, so the extra probes would only repeat it.
    $keyExchange = if ($ProbeKeyExchange -and $report.Local) { Get-TlsInspectorKeyExchange $ComputerName $ServerName $Port $TimeoutMs $StopToken }
    $chainRows = @($report.Local.Certificates | Where-Object { $null -ne $_.PathPosition })
    if (!$chainRows.Count) { $chainRows = @($report.Local.Certificates | Where-Object Role -ne 'Extra certificate') }
    $report.PostQuantum = New-TlsInspectorReadiness $keyExchange $(if ($chainRows.Count) { Get-TlsInspectorChainReadiness $chainRows })
    $report.Revocation = if (!$CheckRevocation) {
        New-TlsInspectorRevocationResult 'Skipped' 'Revocation was not checked.'
    } elseif ($revocationWork) {
        try {
            $checks = @(Set-TlsInspectorRevocationResults $report.Local.Certificates ($revocationWork.GetAwaiter().GetResult()))
            New-TlsInspectorRevocationResult -Checks $checks
        } catch {
            $StopToken.ThrowIfCancellationRequested()
            New-TlsInspectorRevocationResult 'Unknown' (ConvertTo-TlsReportLine "Revocation could not be checked. $($_.Exception.GetBaseException().Message)")
        }
    } elseif ($report.Local.Trusted) {
        New-TlsInspectorRevocationResult 'NotApplicable' 'The certificate is a local trust anchor.'
    } else {
        New-TlsInspectorRevocationResult 'Unknown' 'Revocation could not be checked because no trusted path was available.'
    }
    if ($External) {
        $StopToken.ThrowIfCancellationRequested()
        try { $report.External = Get-TlsInspectorExternalView $ServerName $Port $TimeoutMs $ExpiryWarningDays }
        catch { $report.ExternalError = ConvertTo-TlsInspectorText $_.Exception.Message }
        if ($report.Local -and $report.External) {
            $report.Comparison = if ($report.Local.Leaf.Fingerprint -ceq $report.External.Fingerprint) { 'Match' } else { 'Different' }
        }
    }
    $StopToken.ThrowIfCancellationRequested()
    $report
}

function Get-TlsCertificate {
    <#
    .SYNOPSIS
    Inspects TLS certificates and PKCS#10 certificate signing requests.
    .DESCRIPTION
    For a server, checks the name, records the peer's certificate list, and builds a path against
    this machine's trust store. The inspector checks revocation for certificates on a trusted
    server path using stapled OCSP, OCSP responders, or CRLs. The report also checks post-quantum
    readiness: whether the server negotiates hybrid ML-KEM key exchange, and how each certificate's
    algorithms fare under the NIST transition timeline. For a file, lists the certificates
    and their validity. Use -As to return certificate objects, PEM, or readable X.509 text.
    .PARAMETER ComputerName
    DNS hostname, IP address, host:port, or direct TLS URL. Use brackets around IPv6 with a port.
    Accepts strings from the pipeline.
    .PARAMETER Port
    TCP port for TLS from the first byte. Defaults to the URL scheme's port, or 443.
    .PARAMETER LiteralPath
    Inspect certificate files or a PKCS#10 CSR in PEM, DER, or base64 DER.
    Accepts file objects from Get-Item and Get-ChildItem through the pipeline.
    .PARAMETER InputText
    Paste a PEM certificate, PEM CSR, or base64 DER into the command.
    .PARAMETER Password
    Password for a local PKCS#12 file. Supply a SecureString.
    .PARAMETER ServerName
    DNS name to send as SNI and use for certificate validation. Defaults to ComputerName.
    .PARAMETER As
    Report returns the full inspection report and is the default. Leaf returns the server's leaf
    certificate object. Certificates returns each local handshake or file certificate object.
    Pem and Text return strings for the server leaf or for each certificate in a file.
    Use Report to see the external check.
    .PARAMETER ReportFormat
    Format the inspection as Text, Markdown, Html, or Json. Use with -As Report.
    .PARAMETER OutFile
    Save one report to a new file. Defaults to plain text unless -ReportFormat is specified.
    .PARAMETER Detailed
    Include full certificate and handshake details in the formatted report.
    .PARAMETER IncludePem
    Include certificate or signing request PEM in the formatted report.
    .PARAMETER IncludeRaw
    Include the raw X.509 certificate or signing request details in the formatted report.
    .PARAMETER ExpiryWarningDays
    Warn when fewer than this many whole days remain. By default, the warning starts when a third of the
    certificate's lifetime remains, or half for a lifetime under 10 days, and never more than
    30 days before expiry. Use 0 to turn the warning off.
    .PARAMETER FetchIssuers
    Allow the operating system to download missing issuer certificates from URLs in the chain.
    .PARAMETER External
    Send the effective DNS name and port to Domainee for a separate public handshake.
    Requires the default Report output.
    .PARAMETER SkipKeyExchangeProbe
    Skip the extra TLS 1.3 connections that check for hybrid post-quantum key exchange.
    The report still audits the certificate chain against the NIST transition timeline.
    .PARAMETER SkipRevocationCheck
    Skip revocation checking for a server. A check can contact OCSP and CRL URLs listed by the certificate issuer.
    .PARAMETER CheckRevocation
    Check revocation for a file or pasted certificates. A check can contact OCSP and CRL URLs listed by the certificate issuer.
    .EXAMPLE
    Get-TlsCertificate example.org
    .EXAMPLE
    Get-TlsCertificate 192.0.2.5 8443 -Sni app.example.org -As Pem
    .EXAMPLE
    Get-ChildItem ./certs -File -Filter '*.pem' | Get-TlsCertificate -As Certificates
    .EXAMPLE
    'example.org', 'example.net' | Get-TlsCertificate
    .EXAMPLE
    Get-TlsCertificate example.org -ReportFormat Markdown -Detailed -OutFile ./certificate-report.md
    #>
    [CmdletBinding(DefaultParameterSetName = 'Server')]
    param (
        [Parameter(Mandatory, Position = 0, ValueFromPipeline, ValueFromPipelineByPropertyName, ParameterSetName = 'Server')]
        [Alias('Target', 'HostName')][ValidateNotNullOrEmpty()][string]$ComputerName,
        [Parameter(Position = 1, ParameterSetName = 'Server')][ValidateRange(1, 65535)][int]$Port,
        [Parameter(ParameterSetName = 'Server')][Alias('Sni')][string]$ServerName,
        [Parameter(Mandatory, ValueFromPipelineByPropertyName, ParameterSetName = 'File')]
        [Alias('PSPath')][ValidateNotNullOrEmpty()][string]$LiteralPath,
        [Parameter(ParameterSetName = 'File')][Security.SecureString]$Password,
        [Parameter(Mandatory, ParameterSetName = 'Text')][ValidateNotNullOrEmpty()][string]$InputText,
        [ValidateSet('Report', 'Leaf', 'Certificates', 'Pem', 'Text')][string]$As = 'Report',
        [ValidateSet('Text', 'Markdown', 'Html', 'Json')][string]$ReportFormat,
        [ValidateNotNullOrEmpty()][string]$OutFile,
        [switch]$Detailed,
        [switch]$IncludePem,
        [switch]$IncludeRaw,
        [ValidateRange(100, 60000)][int]$TimeoutMs = 10000,
        [ValidateRange(0.0, 365.0)][double]$ExpiryWarningDays,
        [Parameter(ParameterSetName = 'Server')][switch]$FetchIssuers,
        [Parameter(ParameterSetName = 'Server')][switch]$External,
        [Parameter(ParameterSetName = 'Server')][switch]$SkipKeyExchangeProbe,
        [Parameter(ParameterSetName = 'Server')][switch]$SkipRevocationCheck,
        [Parameter(ParameterSetName = 'File')][Parameter(ParameterSetName = 'Text')][switch]$CheckRevocation,
        [Parameter(DontShow)][Threading.CancellationToken]$StopToken = [Threading.CancellationToken]::None
    )

    begin {
        if ($External -and $As -ne 'Report') { throw '-External requires -As Report.' }
        $formatReport = $ReportFormat -or $OutFile -or $Detailed -or $IncludePem -or $IncludeRaw
        if ($formatReport -and $As -ne 'Report') { throw 'Report formatting and saving options require -As Report.' }
        if (!$ReportFormat) { $ReportFormat = 'Text' }
        $reportToSave = $null
        if ($OutFile) {
            $provider = $null
            $drive = $null
            $reportPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutFile, [ref]$provider, [ref]$drive)
            if ($provider.Name -ne 'FileSystem') { throw 'Choose a filesystem path for the report.' }
            Assert-NetworkToolsOutputPath $reportPath -Command $MyInvocation.MyCommand.Name -Bound $PSBoundParameters -Parameter OutFile
            if (Test-Path -LiteralPath $reportPath) { throw 'Choose a new report filename.' }
        }
        if ($ExpiryWarningDays -ne [math]::Truncate($ExpiryWarningDays)) {
            throw 'Enter an expiry warning in whole days, from 0 to 365.'
        }
    }

    process {
        if ($OutFile -and $reportToSave) { throw '-OutFile saves one inspection. Supply one server, file, or pasted input.' }
        $fromFile = $PSCmdlet.ParameterSetName -ne 'Server'
        $warningDays = if ($PSBoundParameters.ContainsKey('ExpiryWarningDays')) { $ExpiryWarningDays }
        $report = if ($fromFile) {
            if ($As -eq 'Leaf') { throw '-As Leaf requires a TLS server. Use -As Certificates to inspect a file.' }
            if ($PSCmdlet.ParameterSetName -eq 'Text') {
                if ([Text.Encoding]::UTF8.GetByteCount($InputText) -gt 2MB) { throw 'Paste up to 2 MiB of certificate or CSR text.' }
                Get-TlsInspectorFileReport ([Text.Encoding]::UTF8.GetBytes($InputText)) 'Pasted text' $null $warningDays $StopToken $CheckRevocation $TimeoutMs
            } else {
                $item = Get-Item -LiteralPath $LiteralPath -ErrorAction Stop
                if ($item -isnot [IO.FileInfo] -or $item.Length -gt 2MB) { throw 'Choose a certificate or CSR file up to 2 MiB.' }
                Get-TlsInspectorFileReport ([IO.File]::ReadAllBytes($item.FullName)) $item.Name $Password $warningDays $StopToken $CheckRevocation $TimeoutMs
            }
        } else {
            Get-TlsInspectorServerReport $ComputerName $Port $ServerName $TimeoutMs $warningDays $FetchIssuers $External $StopToken `
                ($As -eq 'Report' -and !$SkipKeyExchangeProbe) (!$SkipRevocationCheck)
        }

        if ($formatReport) {
            $content = ConvertTo-TlsInspectionReport $report $ReportFormat -Detailed:$Detailed -IncludePem:$IncludePem -IncludeRaw:$IncludeRaw
            if ($OutFile) { $reportToSave = $content } else { $content }
        } elseif ($As -eq 'Report') {
            $report
        } elseif ($report.LocalError) {
            Write-Error -Message $report.LocalError -ErrorId 'TlsCertificateUnavailable' -Category ConnectionError -TargetObject $ComputerName
        } elseif ($report.File.Request) {
            switch ($As) {
                'Pem' { $report.File.Request.Pem }
                'Text' { $report.File.Request.RequestText }
                default { throw 'This input is a CSR. Use -As Report, Pem, or Text.' }
            }
        } else {
            $certificates = if ($fromFile) { $report.File.Certificates } else { $report.Local.Leaf }
            switch ($As) {
                'Leaf' { $certificates }
                'Certificates' { if ($fromFile) { $certificates } else { $report.Local.Certificates } }
                'Pem' { $certificates.Pem }
                'Text' { $certificates.CertificateText }
            }
        }
    }

    end {
        if ($reportToSave) {
            try {
                Assert-NetworkToolsOutputPath $reportPath -Command $MyInvocation.MyCommand.Name -Bound $PSBoundParameters -Parameter OutFile
                (Get-NetworkToolsUserFiles)::Save($reportPath, $reportToSave, $false)
                Get-Item -LiteralPath $reportPath -ErrorAction Stop
            } catch {
                Write-Warning "Could not save the report. $($_.Exception.GetBaseException().Message)"
                $reportToSave
            }
        }
    }
}

#endregion TLS certificate inspector

function Initialize-CertificateTools {
    if ($script:CertificateToolsType) { return $script:CertificateToolsType }
    $legacy = $PSVersionTable.PSVersion -lt [version]'7.1'
    $names = if ($legacy) { 'CertificateTools', 'CertificateTools.Legacy', 'CertificatePassword' }
        else { 'CertificateTools', 'CertificatePassword', 'CertificateRequests', 'CertificateRequestTemplates', 'CertificateRequestInspection', 'CertificateRequestProfiles', 'StrictNetworkInput' }
    $sources = foreach ($name in $names) {
        [IO.File]::ReadAllText((Join-Path $script:NetworkToolsRoot "src/$name.cs"))
    }
    $hash = [Security.Cryptography.SHA256]::Create()
    try { $digest = [BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($sources -join "`n"))).Replace('-', '') }
    finally { $hash.Dispose() }
    $namespace = 'NetworkTools.Certificates.N' + $digest.Substring(0, 16)
    $typeName = "$namespace.CertificateTools"
    [Threading.Monitor]::Enter([string]::Intern($typeName))
    try {
        if (!($typeName -as [type])) {
            $references = Join-Path $PSHOME 'ref'
            $compiler = @{}
            # The PKCS assemblies in PowerShell 7.0 and 7.1 reference earlier System.Runtime facades.
            if ($legacy) { $compiler.CompilerOptions = '/nowarn:1702' }
            # PowerShell 7.1 defaults to C# 8 even though its compiler supports C# 9 patterns.
            elseif ($PSVersionTable.PSVersion -lt [version]'7.2') { $compiler.CompilerOptions = '/langversion:9.0', '/nowarn:1701,1702' }
            if (![IO.File]::Exists((Join-Path $references 'System.Security.Cryptography.Pkcs.dll'))) {
                $compiler.ReferencedAssemblies = [IO.Directory]::GetFiles($references, '*.dll') +
                    [Security.Cryptography.Pkcs.Pkcs12Builder].Assembly.Location
            }
            $lines = $sources -split '\r?\n'
            $imports = @($lines | Where-Object { $_ -clike 'using *' } | Sort-Object -Unique)
            $body = $lines | Where-Object { $_ -cnotlike 'using *' }
            $body = $body -creplace '^namespace NetworkTools$', "namespace $namespace"
            $sourceLines = $imports + $body
            if ($legacy) { $sourceLines = @('#define NETWORK_TOOLS_PS70') + $sourceLines }
            if ([Environment]::Version.Major -lt 6) { $sourceLines = @('#define NETWORK_TOOLS_LEGACY_PBKDF2') + $sourceLines }
            if ([Environment]::Version.Major -ge 9) { $sourceLines = @('#define MODERN_CERTIFICATE_LOADER') + $sourceLines }
            Import-NetworkToolsCompiledType -Engine certificates -TypeName $typeName -TypeDefinition ($sourceLines -join "`n") @compiler
        }
        $script:CertificateToolsType = $typeName -as [type]
        $script:CertificateToolsType
    } finally { [Threading.Monitor]::Exit([string]::Intern($typeName)) }
}

function Resolve-CertificateConversionPath {
    param ([string]$Path)
    $provider = $null
    $drive = $null
    $fullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path, [ref]$provider, [ref]$drive)
    if ($provider.Name -ne 'FileSystem') { throw 'Choose a filesystem path.' }
    $fullPath
}

function Test-CertificatePassword {
    <#
    .SYNOPSIS
    Checks a passphrase for a PFX file or private key.
    .DESCRIPTION
    Checks one passphrase in memory and reports whether it opens the selected file.
    For PFX files, reports integrity, encrypted contents, and private keys separately.
    .PARAMETER LiteralPath
    Filesystem path to a PFX or private key, up to 4 MiB. Wildcards are treated literally.
    .PARAMETER Password
    Passphrase as a SecureString. Omit this parameter to enter it at a hidden prompt.
    Supply an empty SecureString to test an empty passphrase.
    .PARAMETER Quiet
    Returns a Boolean that is true only when the result is Correct.
    .EXAMPLE
    Test-CertificatePassword -LiteralPath ./server.pfx
    .EXAMPLE
    Test-CertificatePassword -LiteralPath ./server.key -Password $passphrase -Quiet
    .LINK
    Convert-Certificate
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)]
        [ValidateNotNullOrEmpty()]
        [string]$LiteralPath,

        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [securestring]$Password,

        [switch]$Quiet
    )

    $path = Resolve-CertificateConversionPath $LiteralPath
    $engine = Initialize-CertificateTools
    try { $result = $engine::CheckPasswordFile($path, $Password) }
    catch { throw $_.Exception.GetBaseException().Message }
    if ($Quiet) { return $result.Result -eq 'Correct' }
    [pscustomobject]@{
        PSTypeName = 'NetworkTools.CertificatePasswordResult'
        Result = $result.Result
        Format = $result.Format
        Contents = $result.Contents
        Message = $result.Message
        Parts = $result.Parts
        Path = $path
    }
}

function New-CertificateRequest {
    <#
    .SYNOPSIS
    Generates a certificate signing request and a new private key.
    .DESCRIPTION
    Starts with a certificate, CSR, live TLS leaf certificate, or a template. Use -AsSettings
    to inspect the editable settings, then pass the settings back with -Settings. The output
    ZIP contains the PKCS#10 request and an encrypted PKCS#8 key by default.
    .EXAMPLE
    New-CertificateRequest -FromPath ./old.pem -OutFile ./renewal.zip -Password (Read-Host -AsSecureString)
    .EXAMPLE
    New-CertificateRequest -FromEndpoint example.org:443 -AsSettings
    .EXAMPLE
    New-CertificateRequest -Template tls-server -Subject 'CN=www.example.org' -OutFile ./server.zip -Password (Read-Host -AsSecureString)
    #>
    [CmdletBinding(DefaultParameterSetName = 'New', SupportsShouldProcess)]
    param (
        [Parameter(Mandatory, ParameterSetName = 'File')][string]$FromPath,
        [Parameter(Mandatory, ParameterSetName = 'Endpoint')][string]$FromEndpoint,
        [Parameter(ParameterSetName = 'Endpoint')][Alias('Sni')][string]$ServerName,
        [Parameter(ParameterSetName = 'Endpoint')][ValidateRange(100, 60000)][int]$TimeoutMs = 10000,
        [Parameter(Mandatory, ParameterSetName = 'Certificate')]
        [Security.Cryptography.X509Certificates.X509Certificate2]$FromCertificate,
        [Parameter(Mandatory, ParameterSetName = 'Templates')][switch]$ListTemplates,
        [string]$Template,
        [string]$Subject,
        [string[]]$DnsName,
        [ValidateSet('RSA', 'P-256', 'P-384')][string]$KeyAlgorithm,
        [ValidateSet(2048, 3072, 4096)][int]$RsaBits,
        [object]$Settings,
        [switch]$AsSettings,
        [string]$OutFile,
        [ValidateSet('Pem', 'Der')][string]$Format = 'Pem',
        [Security.SecureString]$Password,
        [switch]$UnencryptedPrivateKey,
        [switch]$Force
    )

    if ($PSVersionTable.PSVersion -lt [version]'7.1') { throw 'CSR generation requires PowerShell 7.1 or later.' }
    if (!$ListTemplates -and !$AsSettings) {
        if (!$OutFile) { throw 'Choose an output ZIP with -OutFile, or use -AsSettings to preview the request settings.' }
        if ([bool]($Password -and $Password.Length) -eq [bool]$UnencryptedPrivateKey) {
            throw 'Supply a nonempty -Password for the private key or explicitly choose -UnencryptedPrivateKey.'
        }
        $destination = Resolve-CertificateConversionPath $OutFile
        Assert-NetworkToolsOutputPath $destination -Command $MyInvocation.MyCommand.Name -Bound $PSBoundParameters -Parameter OutFile
        if (!$PSCmdlet.ShouldProcess($destination, 'Generate certificate request and private key')) { return }
    }
    $engine = Initialize-CertificateTools
    try {
        if ($ListTemplates) { return (ConvertFrom-Json ($engine::GetCsrProfiles())) }
        $source = switch ($PSCmdlet.ParameterSetName) {
            'File' {
                $item = Get-Item -LiteralPath $FromPath -ErrorAction Stop
                if ($item -isnot [IO.FileInfo] -or !$item.Length -or $item.Length -gt 2MB) {
                    throw 'Choose a nonempty PEM or DER certificate or CSR up to 2 MiB.'
                }
                ,([IO.File]::ReadAllBytes($item.FullName))
            }
            'Endpoint' {
                $endpoint = Resolve-TlsInspectorEndpoint $FromEndpoint
                $name = if ($ServerName) { Resolve-TlsInspectorHost $ServerName '-ServerName' -NoScope }
                    else { $endpoint.ComputerName -replace '%[0-9]+$' }
                $handshake = "$(Initialize-TlsInspector).Handshake" -as [type]
                try { ,($handshake::ReadLeaf($endpoint.ComputerName, $name, $endpoint.Port, $TimeoutMs, [Threading.CancellationToken]::None)) }
                catch { throw "Could not fetch the TLS certificate. Check the host and TLS port, or use -FromPath. $($_.Exception.GetBaseException().Message)" }
            }
            'Certificate' { ,$FromCertificate.RawData }
        }
        $draft = if ($source) {
            ConvertFrom-Json -InputObject ($engine::CsrFromSource([byte[]]$source)) -AsHashtable -Depth 12
        } else { ConvertFrom-Json -InputObject ($engine::StartCsr('', 'rsa')) -AsHashtable -Depth 12 }
        if ($Settings) {
            $overrides = ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $Settings -Depth 12 -Compress) -AsHashtable -Depth 12
            if ($overrides -isnot [Collections.IDictionary]) { throw 'Use a settings object or a hashtable with CSR form fields.' }
            if ($overrides.Contains('settings')) {
                if ($overrides.keyMode -in 'rsa', 'ec256', 'ec384') { $draft.keyMode = $overrides.keyMode }
                $overrides = $overrides.settings
                if ($overrides -isnot [Collections.IDictionary]) { throw 'The settings field must contain a CSR form object.' }
            }
        }
        if ($KeyAlgorithm) {
            $draft.keyMode = switch ($KeyAlgorithm) { 'RSA' { 'rsa' } 'P-256' { 'ec256' } 'P-384' { 'ec384' } }
        }
        if ($Template) {
            $profile = ConvertFrom-Json -InputObject ($engine::StartCsr($Template.ToLowerInvariant(), $draft.keyMode)) -AsHashtable
            foreach ($field in 'profile','keyUsage','keyUsageCritical','extendedKeyUsage','extendedKeyUsageCritical','ca','pathLength','basicConstraintsCritical') {
                $draft.settings[$field] = $profile.settings[$field]
            }
        }
        if ($overrides) { foreach ($field in $overrides.Keys) { $draft.settings[$field] = $overrides[$field] } }
        if ($Subject) { $draft.settings.subject = ConvertFrom-Json -InputObject ($engine::CsrSubject([Security.Cryptography.X509Certificates.X500DistinguishedName]::new($Subject))) -AsHashtable -NoEnumerate }
        if ($DnsName) { $draft.settings.san = @(foreach ($name in $DnsName) { @{ name = 'dns'; value = $name } }) }
        if ($RsaBits) { $draft.settings.rsaBits = $RsaBits }
        if ($AsSettings) { return $draft }
        foreach ($message in $draft.messages) { Write-Warning $message }
        $json = ConvertTo-Json -InputObject $draft.settings -Depth 12 -Compress
        $engine::GenerateCsrFile($destination, $Format.ToLowerInvariant(), $draft.keyMode, $json, $Password, $Force.IsPresent)
        Get-Item -LiteralPath $destination
    } catch { throw $_.Exception.GetBaseException().Message }
}

function Convert-Certificate {
    <#
    .SYNOPSIS
    Converts a certificate, certificate bundle, or private key to a local file.
    .DESCRIPTION
    Infers the output format from the destination extension. Use -Format to override it.
    Reads the input and writes the output locally. Returns the output file as a FileInfo.
    Requires PowerShell 7.0 or later.
    .PARAMETER LiteralPath
    Input certificate, binary PFX, or private key. The path is literal.
    .PARAMETER OutputPath
    Destination file. Use .pem or .crt for certificate PEM and .der or .cer for certificate DER.
    Use .b64 for base64 DER, .p7b or .p7c for PKCS#7, .pfx or .p12 for PKCS#12, or .key for a PEM private key.
    .PARAMETER Format
    Explicit output format. Use KeyPem or KeyDer to write a private key to a .pem or .der file.
    .PARAMETER PrivateKeyPath
    Matching private-key file to include when assembling a PFX from certificates.
    .PARAMETER ChainPath
    Additional certificates to include when assembling a PFX.
    .PARAMETER InputPassword
    SecureString passphrase for the input PFX or encrypted private key.
    .PARAMETER OutputPassword
    SecureString passphrase for an output PFX or encrypted private key.
    .PARAMETER Encryption
    AES256 by default. Specify AES128 for encrypted output when needed.
    .PARAMETER Unencrypted
    Write a private key without a passphrase.
    .PARAMETER Force
    Replace an existing output file.
    .EXAMPLE
    Convert-Certificate ./server.cer ./server.pem
    .EXAMPLE
    Convert-Certificate ./server.pem ./server.pfx -PrivateKeyPath ./server.key -ChainPath ./chain.pem -OutputPassword (Read-Host 'PFX passphrase' -AsSecureString)
    .EXAMPLE
    Convert-Certificate ./server.pfx ./server-key.pem -Format KeyPem -InputPassword $pfxPassword -OutputPassword $keyPassword
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([IO.FileInfo])]
    param (
        [Parameter(Mandatory, Position = 0)][Alias('Path')][ValidateNotNullOrEmpty()][string]$LiteralPath,
        [Parameter(Mandatory, Position = 1)][Alias('OutFile')][ValidateNotNullOrEmpty()][string]$OutputPath,
        [ValidateSet('Pem','Der','Base64','Pkcs7','Pfx','Pkcs12','KeyPem','KeyDer')][string]$Format,
        [ValidateNotNullOrEmpty()][string]$PrivateKeyPath,
        [ValidateNotNullOrEmpty()][string]$ChainPath,
        [ValidateNotNull()][Security.SecureString]$InputPassword,
        [ValidateNotNull()][Security.SecureString]$OutputPassword,
        [ValidateSet('Aes128','Aes256')][string]$Encryption = 'Aes256',
        [switch]$Unencrypted,
        [switch]$Force
    )

    $ErrorActionPreference = 'Stop'
    if (!$Format) {
        $Format = switch -Regex ([IO.Path]::GetExtension($OutputPath)) {
            '^\.(pem|crt)$' { 'Pem' }
            '^\.(der|cer)$' { 'Der' }
            '^\.b64$' { 'Base64' }
            '^\.(p7b|p7c|pkcs7)$' { 'Pkcs7' }
            '^\.(pfx|p12)$' { 'Pfx' }
            '^\.key$' { 'KeyPem' }
            default { throw 'Specify -Format when the output filename has no recognized extension.' }
        }
    }
    $outputFormat = switch ($Format) {
        'Pkcs12' { 'pfx' }
        'KeyPem' { 'key-pem' }
        'KeyDer' { 'key-der' }
        default { $Format.ToLowerInvariant() }
    }
    $keyOutput = $outputFormat -in 'key-pem','key-der'
    $protection = $null
    if ($Unencrypted) {
        if (!$keyOutput -or $OutputPassword -or $PSBoundParameters.ContainsKey('Encryption')) {
            throw 'Use -Unencrypted for KeyPem or KeyDer without -OutputPassword or -Encryption.'
        }
        $protection = 'plain'
    } elseif ($outputFormat -eq 'pfx' -or $keyOutput) {
        if (!$OutputPassword -or !$OutputPassword.Length) {
            throw 'Supply -OutputPassword for PFX or encrypted private-key output. Use -Unencrypted for a private key without a passphrase.'
        }
        $protection = $Encryption.ToLowerInvariant()
    } elseif ($OutputPassword -or $PSBoundParameters.ContainsKey('Encryption')) {
        throw 'Use -OutputPassword or -Encryption with a PFX or private-key output.'
    }

    $source = Resolve-CertificateConversionPath $LiteralPath
    $destination = Resolve-CertificateConversionPath $OutputPath
    Assert-NetworkToolsOutputPath $destination -Command $MyInvocation.MyCommand.Name -Bound $PSBoundParameters -Parameter OutputPath
    $key = if ($PrivateKeyPath) { Resolve-CertificateConversionPath $PrivateKeyPath }
    $chain = if ($ChainPath) { Resolve-CertificateConversionPath $ChainPath }
    if ($PSCmdlet.ShouldProcess($destination, "Write $outputFormat conversion")) {
        $engine = Initialize-CertificateTools
        try {
            $engine::ConvertFile($source, $destination, $outputFormat, $key, $chain, $InputPassword, $OutputPassword, $protection, $Force.IsPresent)
        } catch { throw $_.Exception.GetBaseException().Message }
        Get-Item -LiteralPath $destination -Force
    }
}
