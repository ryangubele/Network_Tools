function ConvertTo-TlsReportLine {
    param ([string]$Value)

    # Keep every untrusted value on one line and make hidden controls visible.
    $Value -replace '\r\n|[\r\n\t\p{Zl}\p{Zp}]', ' ' -replace '[\p{Cc}\p{Cf}]', [string][char]0xFFFD
}

function Format-TlsReportDate {
    param ($Value)

    if ($null -eq $Value) { return }
    $date = [datetimeoffset]::MinValue
    if ($Value -is [datetime] -or $Value -is [datetimeoffset]) { $date = [datetimeoffset]$Value }
    elseif (![datetimeoffset]::TryParse([string]$Value, [cultureinfo]::InvariantCulture,
        [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$date)) { return }
    $date.ToUniversalTime().ToString("yyyy-MM-dd HH:mm 'UTC'", [cultureinfo]::InvariantCulture)
}

function Get-TlsReportRemaining {
    param ($Certificate)

    $days = $Certificate.DaysUntilExpiry
    if ($Certificate.ValidityStatus -eq 'Expired') { return 'expired' }
    if ($Certificate.ValidityStatus -eq 'NotYetValid') { return 'not yet valid' }
    if ($null -eq $days) { return }
    if ($days -eq 0) { return 'less than a day left' }
    if ($days -eq 1) { return '1 day left' }
    "$days days left"
}

function Get-TlsReportFields {
    param ([Collections.IDictionary]$Fields)

    foreach ($label in $Fields.Keys) {
        $value = (ConvertTo-TlsReportLine $Fields[$label]).Trim()
        if ($value) { "${label}: $value" }
    }
}

function Get-TlsReportCertificateFields {
    param ($Certificate, [switch]$Detailed)

    $until = Format-TlsReportDate $Certificate.ValidTo
    $remaining = Get-TlsReportRemaining $Certificate
    $expiryWarning = if ($Detailed -or $Certificate.ValidityStatus -eq 'ExpiresSoon' -or
        $Certificate.ExpiryWarning -eq 'Off' -or $Certificate.ExpiryWarning -like '*(as requested)') { $Certificate.ExpiryWarning }
    Get-TlsReportFields ([ordered]@{
        Name = $Certificate.Name; Issuer = $Certificate.IssuerName
        'Valid from' = Format-TlsReportDate $Certificate.ValidFrom
        'Valid until' = if ($until -and $remaining) { "$until ($remaining)" } else { $until }
        'Expiry warning' = $expiryWarning
        'Names covered' = (@($Certificate.SubjectAltNames) -join "`n") -replace '(?im)(?:^|(?<=, )|(?<=\n))\s*(?:DNS(?: Name)?|IP(?: Address)?)\s*[:=]\s*', '' -replace '\r?\n', ', '
        'SHA-256 fingerprint' = [string]$Certificate.Fingerprint -replace ':', ''
    })
    if ($Detailed) {
        Get-TlsReportFields ([ordered]@{
            Subject = $Certificate.Subject; 'Issuer DN' = $Certificate.Issuer
            'Sent position' = $Certificate.PresentedPosition -join ', '; 'Trust path position' = $Certificate.PathPosition
            Source = $Certificate.Source; 'Validity status' = $Certificate.ValidityStatus
            'Public key' = @($Certificate.KeyAlgorithm; if ($Certificate.KeySize) { "$($Certificate.KeySize) bits" }) -join ', '
            Signature = $Certificate.SignatureAlgorithm; 'Basic constraints' = $Certificate.BasicConstraints
            'Key usage' = $Certificate.KeyUsage; 'Extended key usage' = $Certificate.ExtendedKeyUsage
            'Issuer and OCSP URLs' = $Certificate.AuthorityInformationAccess; 'Serial number' = $Certificate.SerialNumber
            'Path checks' = $Certificate.ChainStatus -join ', '; 'Quantum status' = $Certificate.PostQuantum.Timeline
            'Quantum findings' = $Certificate.PostQuantum.Reasons -join ', '
            Revocation = $Certificate.Revocation.Status; 'Revocation source' = $Certificate.Revocation.Method
            'Revocation details' = $Certificate.Revocation.Detail
        })
    }
}

function Get-TlsReportRawLines {
    param ([string]$Label, [string]$Value)

    if (!$Value) { return }
    "${Label}:"
    ''
    foreach ($line in $Value.TrimEnd() -split '\r\n|[\r\n]') { '    ' + (ConvertTo-TlsReportLine $line) }
}

function ConvertTo-TlsInspectionReport {
    param ($Report, [string]$Format = 'Text', [switch]$Detailed, [switch]$IncludePem, [switch]$IncludeRaw)

    $local = $Report.Local
    $external = $Report.External
    $file = $Report.File
    $request = $file.Request
    $certificates = if ($file) { $file.Certificates } else { $local.Certificates }
    $target = if ($file) { $file.Name } elseif ($Report.ComputerName -like '*:*') { "[$($Report.ComputerName)]:$($Report.Port)" }
        else { "$($Report.ComputerName):$($Report.Port)" }
    $title = "TLS certificate report: $(ConvertTo-TlsReportLine $target)"
    $inspectedAt = Format-TlsReportDate $Report.InspectedAt
    $version = $ExecutionContext.SessionState.Module.Version.ToString()
    $path = @($local.Certificates | Where-Object { $null -ne $_.PathPosition } | Sort-Object PathPosition)
    $sent = @($local.Certificates | Where-Object PresentedPosition | Sort-Object { $_.PresentedPosition[0] })
    $formatFinding = {
        param ($Severity, [string]$Message)
        [ordered]@{ Severity = $Severity; Message = ConvertTo-TlsReportLine $Message }
    }
    $findings = @(
        if ($Report.LocalError) { & $formatFinding Error $Report.LocalError }
        foreach ($issue in $local.Findings) { & $formatFinding $issue.Severity $issue.Message }
        if ($local.Trusted -eq $false) {
            $pathErrors = $local.ChainStatus | Where-Object { $_ -notin 'UntrustedRoot', 'PartialChain' }
            if ($pathErrors) { & $formatFinding Error "Trust path checks failed: $($pathErrors -join ', ')." }
        }
        foreach ($cert in $certificates) {
            foreach ($issue in $cert.Issues) {
                & $formatFinding $issue.Severity "$($cert.Name): $($issue.Message)"
            }
        }
        foreach ($check in $Report.Revocation.Certificates) {
            if ($check.Status -eq 'Revoked') {
                & $formatFinding Error "$($check.Name): Certificate has been revoked. $($check.Reason)"
            }
        }
        if ($Report.Revocation.Status -eq 'Unknown' -and ($Report.Local.Trusted -or $file)) {
            & $formatFinding Warning $Report.Revocation.Detail
        }
        if ($request -and $request.SignatureValid -eq $false) { & $formatFinding Error 'The signing request self-signature is invalid.' }
        if ($Report.ExternalError) { & $formatFinding Warning "External check: $($Report.ExternalError)" }
        if ($external.Authorized -eq $false) {
            & $formatFinding Error "Domainee could not validate the certificate. $($external.AuthorizationError)"
        }
        switch ($external.ValidityStatus) {
            'Expired' { & $formatFinding Error 'The certificate seen by Domainee has expired.' }
            'NotYetValid' { & $formatFinding Error 'The certificate seen by Domainee is not yet valid.' }
            'ExpiresSoon' { & $formatFinding Warning 'The certificate seen by Domainee expires soon.' }
        }
        if ($Report.Comparison -eq 'Different') {
            & $formatFinding Warning 'The local and external checks got different leaf certificates. TLS interception, different backends, or certificate rotation can explain the difference.'
        }
    )
    $counts = @(foreach ($severity in 'Error', 'Warning') {
        $count = @($findings | Where-Object { $_.Severity -eq $severity }).Count
        if ($count) { "$count $($severity.ToLowerInvariant())$(if ($count -ne 1) { 's' })" }
    })
    $result = if ($counts) { $counts -join ', ' } else { 'No problems found' }
    $summary = @(
        if ($local) {
            $serverName = ConvertTo-TlsReportLine $Report.ServerName
            if ($local.NameMatches -eq $true) { "The certificate covers $serverName." }
            elseif ($local.NameMatches -eq $false) { "The certificate does not cover $serverName." }
            if ($local.Trusted -eq $true) {
                if ($path.Source -contains 'Missing from handshake') { 'The trust path is valid on this machine after adding a certificate the server left out.' }
                else { 'The trust path is valid on this machine.' }
            } elseif ($null -eq $local.Trusted) { 'Trust path validation was unavailable.' }
            else { 'Trust path validation failed on this machine.' }
            $until = Format-TlsReportDate $local.Leaf.ValidTo
            if ($local.Leaf.ValidityStatus -eq 'Expired' -and $until) { "The certificate expired on $until." }
            elseif ($local.Leaf.ValidityStatus -eq 'NotYetValid') {
                $from = Format-TlsReportDate $local.Leaf.ValidFrom
                if ($from) { "The certificate is valid from $from." }
            } elseif ($until) {
                $remaining = Get-TlsReportRemaining $local.Leaf
                if ($remaining) { "$($remaining.Substring(0,1).ToUpperInvariant() + $remaining.Substring(1)): expires $until." }
            }
        }
        if (!$request) {
            if ($Report.Revocation.Detail) { ConvertTo-TlsReportLine $Report.Revocation.Detail }
            else { 'Revocation was not checked.' }
        }
    )
    $sections = [Collections.Generic.List[object]]::new()
    $addSection = {
        param ([string]$Heading, [string[]]$Lines)
        if ($Lines.Count) { $sections.Add([ordered]@{ Heading = $Heading; Lines = $Lines }) }
    }
    if ($file) {
        & $addSection 'INPUT' @(Get-TlsReportFields ([ordered]@{
            File = $file.Name; Format = $file.Format; Certificates = if (!$request) { $file.Certificates.Count }
        }))
    } else {
        $address = if ($local.Address) { "$($local.Address), port $($Report.Port)" }
        & $addSection 'CONNECTION' @(Get-TlsReportFields ([ordered]@{
            'Connected to' = $address; 'Server name (SNI)' = $Report.ServerName
            'TLS version' = $local.Protocol; 'Cipher suite' = $local.CipherSuite
            'Path checks' = if ($Detailed) { $local.ChainStatus -join ', ' }
        }))
    }
    if ($request) {
        & $addSection 'SIGNING REQUEST' @(
            Get-TlsReportFields ([ordered]@{
                Subject = $request.Subject
                'Public key' = (@($request.KeyAlgorithm; if ($request.KeySize) { "$($request.KeySize) bits" }; $request.Curve) | Where-Object { $_ }) -join ', '
                Signature = $request.SignatureAlgorithm
                'Self-signature' = switch ($request.SignatureValid) { $true { 'Verified' } $false { 'Invalid' } default { 'Unavailable' } }
            })
            if ($Detailed) {
                foreach ($extension in $request.Extensions) {
                    "Extension: $(ConvertTo-TlsReportLine "$($extension.Name) ($($extension.Oid)): $($extension.Value)")$(if ($extension.Critical) { ' (critical)' })"
                }
            }
            if ($IncludePem) { Get-TlsReportRawLines 'PEM request' $request.Pem }
            if ($IncludeRaw) { Get-TlsReportRawLines 'Raw request details' $request.RequestText }
        )
    }
    if ($local.Leaf) { & $addSection 'SERVER CERTIFICATE' @(Get-TlsReportCertificateFields $local.Leaf) }
    if ($Detailed) {
        & $addSection 'REVOCATION' @(
            foreach ($check in $Report.Revocation.Certificates) {
                "Certificate: $(ConvertTo-TlsReportLine $check.Name)"
                Get-TlsReportFields ([ordered]@{
                    Status = $check.Status; Source = $check.Method; Detail = $check.Detail
                    'This update' = Format-TlsReportDate $check.ThisUpdate; 'Next update' = Format-TlsReportDate $check.NextUpdate
                    'Revoked at' = Format-TlsReportDate $check.RevokedAt; Reason = $check.Reason
                })
            }
        )
    }
    if ($external) {
        & $addSection 'EXTERNAL CHECK BY DOMAINEE' @(
            Get-TlsReportFields ([ordered]@{
                Endpoint = $external.Endpoint; 'TLS version' = $external.Protocol; 'Cipher suite' = $external.CipherSuite
                Trust = if ($null -ne $external.Authorized) { if ($external.Authorized) { 'Trusted by Domainee' } else { 'Provider validation failed' } }
                Comparison = $Report.Comparison
            })
            Get-TlsReportCertificateFields $external -Detailed:$Detailed
        )
    }
    if ($Detailed -or @($sent | Where-Object Role -eq 'Extra certificate').Count) {
        & $addSection 'CERTIFICATES SENT BY THE SERVER' @(
            foreach ($cert in $sent) {
                "$($cert.PresentedPosition[0]). $(ConvertTo-TlsReportLine $cert.Name) ($($cert.Role.ToLowerInvariant()))"
            }
        )
    }
    & $addSection 'TRUST PATH ON THIS MACHINE' @(
        foreach ($cert in $path) {
            $source = switch ($cert.Source) { 'Local root' { ', from this machine' } 'Missing from handshake' { ', missing from handshake' } }
            "$($cert.PathPosition). $(ConvertTo-TlsReportLine $cert.Name) ($($cert.Role.ToLowerInvariant())$source)"
        }
    )
    if ($file -and !$request -and !$Detailed) {
        & $addSection 'CERTIFICATES IN THE FILE' @(
            for ($i = 0; $i -lt $certificates.Count; $i++) {
                $cert = $certificates[$i]
                "$($i + 1). $(ConvertTo-TlsReportLine $cert.Name) (expires $(Format-TlsReportDate $cert.ValidTo))"
            }
        )
    }
    $keyExchange = $Report.PostQuantum.KeyExchange
    if ($Detailed) {
        & $addSection 'POST-QUANTUM READINESS' @(
            $Report.PostQuantum.Summary | ForEach-Object { ConvertTo-TlsReportLine $_ }
            foreach ($group in $keyExchange.Groups) {
                "Group: $(ConvertTo-TlsReportLine "$($group.Group) ($($group.Code)): $($group.Result) $($group.Detail)")"
            }
            Get-TlsReportFields @{ 'Preferred group' = $keyExchange.PreferredGroup }
            foreach ($advice in $keyExchange.Advice) { "Advice: $(ConvertTo-TlsReportLine $advice)" }
        )
    } elseif ($keyExchange.Summary) {
        & $addSection '' @((ConvertTo-TlsReportLine ($keyExchange.Summary -replace '^Hybrid PQ key exchange:', 'Post-quantum key exchange:')))
    } elseif (!$file) {
        & $addSection '' @('Post-quantum key exchange: not checked')
    } elseif ($Report.PostQuantum.Chain.Summary) {
        & $addSection '' @((ConvertTo-TlsReportLine $Report.PostQuantum.Chain.Summary))
    }
    if ($Detailed -or $IncludePem -or $IncludeRaw) {
        & $addSection 'CERTIFICATE DETAILS' @(
            for ($i = 0; $i -lt $certificates.Count; $i++) {
                $cert = $certificates[$i]
                if ($i) { '' }
                "Certificate $($i + 1): $(ConvertTo-TlsReportLine $cert.Name)"
                if ($Detailed) { Get-TlsReportCertificateFields $cert -Detailed }
                if ($IncludePem) { Get-TlsReportRawLines 'PEM certificate' $cert.Pem }
                if ($IncludeRaw) { Get-TlsReportRawLines 'Raw X.509 details' $cert.CertificateText }
            }
        )
        if ($Detailed) {
            & $addSection 'EXTERNAL CERTIFICATE CHAIN' @(
                foreach ($cert in $external.Certificates) {
                    Get-TlsReportCertificateFields $cert -Detailed
                    ''
                }
            )
        }
    }
    if ($Detailed -and $Report.Options) {
        & $addSection 'INSPECTION OPTIONS' @(Get-TlsReportFields ([ordered]@{
            'Timeout (ms)' = $Report.Options.TimeoutMs; 'Expiry warning (days)' = $Report.Options.ExpiryWarningDays
            'Fetch issuers' = $Report.Options.FetchIssuers; 'External handshake' = $Report.Options.External
            'Probe key exchange' = $Report.Options.ProbeKeyExchange; 'Check revocation' = $Report.Options.CheckRevocation
        }))
    }
    if ($Format -eq 'Json') {
        return ((ConvertTo-Json -InputObject ([ordered]@{
            Title = $title; Result = $result; Summary = $summary; Findings = $findings
            Revocation = if ($Report.Revocation) {
                [ordered]@{ Status = $Report.Revocation.Status; Detail = ConvertTo-TlsReportLine $Report.Revocation.Detail }
            }
            Sections = $sections.ToArray(); InspectedAt = $Report.InspectedAt; Version = $version
        }) -Depth 8 -EscapeHandling EscapeHtml) + "`n")
    }

    $markdown = $Format -eq 'Markdown'
    $escape = {
        param ([string]$Line)
        if (!$markdown -or $Line.StartsWith('    ')) { $Line }
        elseif ($Line -match '^(\d+\. )(.*)$') {
            $Matches[1] + ($Matches[2] -replace '[!-/:-@\[-`{-~]', '\$0')
        } else { $Line -replace '[!-/:-@\[-`{-~]', '\$0' }
    }
    $lines = @(
        if ($markdown) { '# ' + (& $escape $title) } else { $title }
        ''
        "Result: $result"
        foreach ($line in $summary) { '- ' + (& $escape $line) }
        if ($findings.Count) {
            ''
            if ($markdown) { '## Problems' } else { 'PROBLEMS' }
            for ($i = 0; $i -lt $findings.Count; $i++) {
                "$($i + 1). " + (& $escape "$($findings[$i].Severity): $($findings[$i].Message)")
            }
        }
        foreach ($section in $sections) {
            ''
            if ($section.Heading) {
                if ($markdown) { '## ' + $section.Heading; '' } else { $section.Heading }
            }
            foreach ($line in $section.Lines) {
                $escaped = & $escape $line
                if ($markdown -and $escaped -and !$escaped.StartsWith('    ')) { $escaped + '  ' } else { $escaped }
            }
        }
        ''
        "Inspected: $inspectedAt, Network Tools $version"
        ''
    )
    $text = $lines -join "`n"
    if ($Format -ne 'Html') { return $text }

    $encodedTitle = [Net.WebUtility]::HtmlEncode($title)
    $encodedText = [Net.WebUtility]::HtmlEncode($text)
    @"
<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'">
<title>$encodedTitle</title>
<style>body{margin:2rem;max-width:80ch}pre{font:1rem/1.5 system-ui,sans-serif;white-space:pre-wrap;overflow-wrap:anywhere}</style>
</head><body><pre>$encodedText</pre></body></html>
"@
}
