# A small, dependency-free SNMP manager: BER encoding, community (v1/v2c) and
# USM (v3) message security, and a pipelined UDP request engine. Only what the
# interface-counter tooling needs (Get, GetNext, GetBulk) is implemented.

$script:SnmpTypeTags = @{
    Integer          = 0x02
    OctetString      = 0x04
    Null             = 0x05
    ObjectIdentifier = 0x06
    Sequence         = 0x30
    IpAddress        = 0x40
    Counter32        = 0x41
    Gauge32          = 0x42
    TimeTicks        = 0x43
    Opaque           = 0x44
    Counter64        = 0x46
    NoSuchObject     = 0x80
    NoSuchInstance   = 0x81
    EndOfMibView     = 0x82
}
$script:SnmpTagNames = @{}
foreach ($snmpTypeEntry in $script:SnmpTypeTags.GetEnumerator()) {
    $script:SnmpTagNames[[int]$snmpTypeEntry.Value] = $snmpTypeEntry.Key
}

$script:SnmpPduTypes = @{
    Get      = 0xA0
    GetNext  = 0xA1
    Response = 0xA2
    Set      = 0xA3
    GetBulk  = 0xA5
    Report   = 0xA8
}

$script:SnmpErrorNames = @(
    'noError', 'tooBig', 'noSuchName', 'badValue', 'readOnly', 'genErr', 'noAccess', 'wrongType',
    'wrongLength', 'wrongEncoding', 'wrongValue', 'noCreation', 'inconsistentValue',
    'resourceUnavailable', 'commitFailed', 'undoFailed', 'authorizationError', 'notWritable',
    'inconsistentName'
)

$script:SnmpUsmReports = @{
    '1.3.6.1.6.3.15.1.1.1.0' = 'unsupportedSecLevels'
    '1.3.6.1.6.3.15.1.1.2.0' = 'notInTimeWindows'
    '1.3.6.1.6.3.15.1.1.3.0' = 'unknownUserNames'
    '1.3.6.1.6.3.15.1.1.4.0' = 'unknownEngineIDs'
    '1.3.6.1.6.3.15.1.1.5.0' = 'wrongDigests'
    '1.3.6.1.6.3.15.1.1.6.0' = 'decryptionErrors'
}

# RFC 3414 (MD5/SHA-1) and RFC 7860 (SHA-2) HMAC authentication protocols.
$script:SnmpAuthProtocols = @{
    MD5    = @{ Hash = 'MD5';    MacLength = 12 }
    SHA    = @{ Hash = 'SHA1';   MacLength = 12 }
    SHA256 = @{ Hash = 'SHA256'; MacLength = 24 }
    SHA384 = @{ Hash = 'SHA384'; MacLength = 32 }
    SHA512 = @{ Hash = 'SHA512'; MacLength = 48 }
}

# RFC 3414 DES-CBC, RFC 3826 AES-CFB128. AES192/AES256 use the Blumenthal key
# extension (net-snmp "AES192"/"AES256"); the C variants use the Reeder
# extension used by Cisco (net-snmp "AES192C"/"AES256C").
$script:SnmpPrivProtocols = @{
    DES     = @{ Cipher = 'DES'; KeyLength = 16; Extend = 'None' }
    AES     = @{ Cipher = 'AES'; KeyLength = 16; Extend = 'None' }
    AES192  = @{ Cipher = 'AES'; KeyLength = 24; Extend = 'Blumenthal' }
    AES256  = @{ Cipher = 'AES'; KeyLength = 32; Extend = 'Blumenthal' }
    AES192C = @{ Cipher = 'AES'; KeyLength = 24; Extend = 'Reeder' }
    AES256C = @{ Cipher = 'AES'; KeyLength = 32; Extend = 'Reeder' }
}

function Join-SnmpBytes {
    $list = [System.Collections.Generic.List[byte]]::new()
    foreach ($part in $args) {
        if ($null -ne $part) {
            $list.AddRange([byte[]]$part)
        }
    }
    return , $list.ToArray()
}

function Get-SnmpByteSlice {
    param ([byte[]]$Data, [int]$Start, [int]$Length)

    $slice = [byte[]]::new([Math]::Max(0, $Length))
    if ($Length -gt 0) {
        [Array]::Copy($Data, $Start, $slice, 0, $Length)
    }
    return , $slice
}

function ConvertTo-SnmpBerTlv {
    param ([int]$Tag, [byte[]]$Content)

    if ($null -eq $Content) {
        $Content = [byte[]]::new(0)
    }

    $length = $Content.Length
    $list = [System.Collections.Generic.List[byte]]::new($length + 6)
    $list.Add([byte]$Tag)
    if ($length -lt 0x80) {
        $list.Add([byte]$length)
    } else {
        $lengthBytes = [System.Collections.Generic.List[byte]]::new()
        $remaining = $length
        while ($remaining -gt 0) {
            $lengthBytes.Insert(0, [byte]($remaining -band 0xFF))
            $remaining = $remaining -shr 8
        }
        $list.Add([byte](0x80 -bor $lengthBytes.Count))
        $list.AddRange($lengthBytes)
    }
    $list.AddRange($Content)
    return , $list.ToArray()
}

function ConvertTo-SnmpBerIntegerTlv {
    param ([int]$Tag = 0x02, [System.Numerics.BigInteger]$Value)

    # BigInteger produces minimal two's complement (little-endian), which is
    # exactly BER for signed values and adds the leading 0x00 unsigned types need.
    $content = $Value.ToByteArray()
    [Array]::Reverse($content)
    return , (ConvertTo-SnmpBerTlv -Tag $Tag -Content $content)
}

function ConvertTo-SnmpBerOctetStringTlv {
    param ($Value)

    $bytes = if ($null -eq $Value) {
        [byte[]]::new(0)
    } elseif ($Value -is [byte[]]) {
        $Value
    } else {
        [System.Text.Encoding]::UTF8.GetBytes([string]$Value)
    }
    return , (ConvertTo-SnmpBerTlv -Tag 0x04 -Content $bytes)
}

function ConvertTo-SnmpBerOidTlv {
    param ([Parameter(Mandatory = $true)][string]$Oid)

    $parts = $Oid.Trim().TrimStart('.').Split('.')
    if ($parts.Count -lt 2) {
        throw "Invalid OID '$Oid'"
    }

    try {
        [uint64[]]$arcs = $parts
    }
    catch {
        throw "Invalid OID '$Oid'"
    }

    $values = [System.Collections.Generic.List[uint64]]::new()
    $values.Add([uint64]($arcs[0] * 40 + $arcs[1]))
    for ($i = 2; $i -lt $arcs.Count; $i++) {
        $values.Add($arcs[$i])
    }

    $content = [System.Collections.Generic.List[byte]]::new()
    foreach ($value in $values) {
        $chunk = [System.Collections.Generic.List[byte]]::new()
        $remaining = $value
        $chunk.Add([byte]($remaining -band 0x7F))
        $remaining = $remaining -shr 7
        while ($remaining -gt 0) {
            $chunk.Insert(0, [byte](($remaining -band 0x7F) -bor 0x80))
            $remaining = $remaining -shr 7
        }
        $content.AddRange($chunk)
    }
    return , (ConvertTo-SnmpBerTlv -Tag 0x06 -Content $content.ToArray())
}

function Read-SnmpBerHeader {
    # Returns @(tag, contentStart, contentLength) for the TLV at $Offset, which must lie entirely
    # within $Limit. With -Tag the element must carry that tag; $What names it in errors.
    param ([byte[]]$Data, [int]$Offset, [int]$Limit, [int]$Tag = -1, [string]$What = 'element')

    if ($Offset -lt 0 -or $Limit -gt $Data.Length -or $Offset + 2 -gt $Limit) {
        throw "Malformed SNMP packet: truncated $What."
    }

    $actualTag = [int]$Data[$Offset]
    if (($actualTag -band 0x1F) -eq 0x1F) {
        throw "Malformed SNMP packet: unsupported multi-octet tag in $What."
    }
    if ($Tag -ge 0 -and $actualTag -ne $Tag) {
        throw ('Malformed SNMP packet: expected tag 0x{0:X2} for {1}, found 0x{2:X2}.' -f $Tag, $What, $actualTag)
    }

    [long]$length = $Data[$Offset + 1]
    $position = $Offset + 2
    if ($length -band 0x80) {
        # 0x80 on its own is the indefinite form, which SNMP does not use.
        $count = [int]($length -band 0x7F)
        if ($count -lt 1 -or $count -gt 4 -or $position + $count -gt $Limit) {
            throw "Malformed SNMP packet: invalid length for $What."
        }
        $length = 0
        for ($i = 0; $i -lt $count; $i++) {
            $length = ($length -shl 8) -bor $Data[$position + $i]
        }
        $position += $count
    }

    if ($position + $length -gt $Limit) {
        throw "Malformed SNMP packet: $What extends past its container."
    }
    return [int[]]@($actualTag, $position, [int]$length)
}

function ConvertFrom-SnmpBerSigned {
    # INTEGER values in SNMP are Integer32, so one to four content octets.
    param ([byte[]]$Data, [int]$Start, [int]$Length)

    if ($Length -lt 1 -or $Length -gt 4) {
        throw "Malformed SNMP packet: INTEGER with $Length content octets."
    }
    [long]$value = 0
    if ($Data[$Start] -band 0x80) {
        $value = -1
    }
    for ($i = $Start; $i -lt $Start + $Length; $i++) {
        $value = ($value -shl 8) -bor [long]$Data[$i]
    }
    return $value
}

function ConvertFrom-SnmpBerUnsigned {
    # Counter32/Gauge32/TimeTicks ($Bits = 32) or Counter64 ($Bits = 64). A value with its top bit
    # set needs a leading zero octet, so Bits/8 + 1 octets are legal when the first one is zero.
    # Agents that omit that octet are still read as unsigned, since these types cannot be negative.
    param ([byte[]]$Data, [int]$Start, [int]$Length, [int]$Bits = 64)

    $octets = [int]($Bits / 8)
    if ($Length -lt 1 -or $Length -gt $octets + 1 -or ($Length -eq $octets + 1 -and $Data[$Start] -ne 0)) {
        throw "Malformed SNMP packet: $Bits-bit unsigned value with $Length content octets."
    }
    [uint64]$value = 0
    for ($i = $Start; $i -lt $Start + $Length; $i++) {
        $value = ($value -shl 8) -bor [uint64]$Data[$i]
    }
    return $value
}

function ConvertFrom-SnmpBerOid {
    # Decodes an OBJECT IDENTIFIER, rejecting encodings that could alias another OID: an
    # unterminated last sub-identifier, a non-minimal sub-identifier (leading 0x80 octet), a
    # sub-identifier wider than 32 bits, or more than 128 sub-identifiers (RFC 2578 §3.5).
    param ([byte[]]$Data, [int]$Start, [int]$Length)

    if ($Length -lt 1) {
        throw 'Malformed SNMP packet: empty OBJECT IDENTIFIER.'
    }
    $end = $Start + $Length
    if ($Data[$end - 1] -band 0x80) {
        throw 'Malformed SNMP packet: unterminated OBJECT IDENTIFIER.'
    }

    $builder = [System.Text.StringBuilder]::new()
    [uint64]$current = 0
    $arcs = 0
    $startOfArc = $true
    for ($i = $Start; $i -lt $end; $i++) {
        $byte = $Data[$i]
        if ($startOfArc -and $byte -eq 0x80) {
            throw 'Malformed SNMP packet: non-minimal OBJECT IDENTIFIER sub-identifier.'
        }
        $startOfArc = $false
        $current = ($current -shl 7) -bor [uint64]($byte -band 0x7F)
        # The first sub-identifier packs two arcs (X * 40 + Y), so it may exceed 2^32 - 1 by 80.
        $maximum = if ($arcs -eq 0) { [uint64]4294967375 } else { [uint64][uint32]::MaxValue }
        if ($current -gt $maximum) {
            throw 'Malformed SNMP packet: OBJECT IDENTIFIER sub-identifier out of range.'
        }
        if (-not ($byte -band 0x80)) {
            if ($arcs -eq 0) {
                if ($current -lt 40) {
                    [void]$builder.Append('0.').Append($current)
                } elseif ($current -lt 80) {
                    [void]$builder.Append('1.').Append($current - 40)
                } else {
                    [void]$builder.Append('2.').Append($current - 80)
                }
                $arcs = 2
            } else {
                [void]$builder.Append('.').Append($current)
                $arcs++
            }
            $current = 0
            $startOfArc = $true
        }
    }
    if ($arcs -gt 128) {
        throw 'Malformed SNMP packet: OBJECT IDENTIFIER has more than 128 sub-identifiers.'
    }
    return $builder.ToString()
}

function ConvertFrom-SnmpBerValue {
    param ([byte[]]$Data, [int]$Tag, [int]$Start, [int]$Length)

    switch ($Tag) {
        0x02 { return ConvertFrom-SnmpBerSigned -Data $Data -Start $Start -Length $Length }
        0x04 { return , (Get-SnmpByteSlice -Data $Data -Start $Start -Length $Length) }
        0x05 {
            if ($Length -ne 0) { throw 'Malformed SNMP packet: NULL with content.' }
            return $null
        }
        0x06 { return ConvertFrom-SnmpBerOid -Data $Data -Start $Start -Length $Length }
        0x40 {
            if ($Length -ne 4) { throw 'Malformed SNMP packet: IpAddress must be four octets.' }
            return ('{0}.{1}.{2}.{3}' -f $Data[$Start], $Data[$Start + 1], $Data[$Start + 2], $Data[$Start + 3])
        }
        { $_ -in 0x41, 0x42, 0x43 } { return ConvertFrom-SnmpBerUnsigned -Data $Data -Start $Start -Length $Length -Bits 32 }
        0x46 { return ConvertFrom-SnmpBerUnsigned -Data $Data -Start $Start -Length $Length -Bits 64 }
        0x44 { return , (Get-SnmpByteSlice -Data $Data -Start $Start -Length $Length) }
        { $_ -in 0x80, 0x81, 0x82 } {
            if ($Length -ne 0) { throw 'Malformed SNMP packet: exception value with content.' }
            return $null
        }
    }
    # Unknown application types are kept untyped; typed readers ignore them.
    return $null
}

function ConvertTo-SnmpDisplayString {
    # Check complete surrogate pairs before replacing unpaired code units.
    param ($Value)

    if ($null -eq $Value) {
        return $null
    }
    $text = if ($Value -is [byte[]]) { [System.Text.Encoding]::UTF8.GetString($Value) } else { [string]$Value }
    $replaceControl = [System.Text.RegularExpressions.MatchEvaluator]{
        param ($Match)
        if ($Match.Groups['invisible'].Success) {
            return ''
        }
        if ($Match.Length -eq 2) {
            if ([System.Globalization.CharUnicodeInfo]::GetUnicodeCategory($Match.Value, 0) -eq [System.Globalization.UnicodeCategory]::Format) {
                return ''
            }
            return $Match.Value
        }
        return ' '
    }
    $pattern = '(?<invisible>[\p{Cf}\u034F\u115F\u1160\u3164\uFE00-\uFE0F\uFFA0]|\uDB40[\uDC00-\uDC7F\uDD00-\uDDEF])|' +
        '[\uD800-\uDBFF][\uDC00-\uDFFF]|[\p{Cc}\p{Cs}\p{Zl}\p{Zp}\p{Zs}]'
    $text = [regex]::Replace($text, $pattern, $replaceControl)
    return ($text -replace ' {2,}', ' ').Trim()
}

function ConvertTo-SnmpValueTlv {
    param ([string]$Type = 'Null', $Value)

    switch ($Type) {
        'Null' { return , [byte[]]@(0x05, 0x00) }
        'Integer' { return , (ConvertTo-SnmpBerIntegerTlv -Tag 0x02 -Value $Value) }
        'OctetString' { return , (ConvertTo-SnmpBerOctetStringTlv -Value $Value) }
        'Opaque' { return , (ConvertTo-SnmpBerTlv -Tag 0x44 -Content $Value) }
        'ObjectIdentifier' { return , (ConvertTo-SnmpBerOidTlv -Oid $Value) }
        'IpAddress' { return , (ConvertTo-SnmpBerTlv -Tag 0x40 -Content ((ConvertTo-NetworkInput $Value 'SNMP IpAddress value' -IPv4Only).GetAddressBytes())) }
        { $_ -in 'Counter32', 'Gauge32', 'TimeTicks', 'Counter64' } {
            return , (ConvertTo-SnmpBerIntegerTlv -Tag $script:SnmpTypeTags[$Type] -Value $Value)
        }
        { $_ -in 'NoSuchObject', 'NoSuchInstance', 'EndOfMibView' } {
            return , [byte[]]@([byte]$script:SnmpTypeTags[$Type], 0x00)
        }
    }
    throw "Unsupported SNMP value type '$Type'"
}

function ConvertTo-SnmpPduBytes {
    # Varbinds are OID strings (encoded with a NULL value) or objects with Oid/Type/Value.
    # For GetBulk, ErrorStatus/ErrorIndex carry non-repeaters/max-repetitions.
    param (
        [int]$PduType,
        [int]$RequestId,
        [int]$ErrorStatus = 0,
        [int]$ErrorIndex = 0,
        [object[]]$Varbinds = @(),
        # Pre-encoded varbind SEQUENCE (from ConvertTo-SnmpVarbindListTlv); skips re-encoding repeated polls.
        [byte[]]$VarbindList
    )

    if ($null -eq $VarbindList) {
        $VarbindList = ConvertTo-SnmpVarbindListTlv -Varbinds $Varbinds
    }
    $body = Join-SnmpBytes `
        (ConvertTo-SnmpBerIntegerTlv -Value $RequestId) `
        (ConvertTo-SnmpBerIntegerTlv -Value $ErrorStatus) `
        (ConvertTo-SnmpBerIntegerTlv -Value $ErrorIndex) `
        $VarbindList
    return , (ConvertTo-SnmpBerTlv -Tag $PduType -Content $body)
}

function ConvertTo-SnmpVarbindListTlv {
    param ([object[]]$Varbinds = @())

    $varbindBytes = [System.Collections.Generic.List[byte]]::new()
    foreach ($varbind in $Varbinds) {
        if ($varbind -is [string]) {
            $oid = $varbind
            $type = 'Null'
            $value = $null
        } else {
            $oid = $varbind.Oid
            $type = $varbind.Type ?? 'Null'
            $value = $varbind.Value
        }
        $pair = Join-SnmpBytes (ConvertTo-SnmpBerOidTlv -Oid $oid) (ConvertTo-SnmpValueTlv -Type $type -Value $value)
        $varbindBytes.AddRange((ConvertTo-SnmpBerTlv -Tag 0x30 -Content $pair))
    }
    return , (ConvertTo-SnmpBerTlv -Tag 0x30 -Content $varbindBytes.ToArray())
}

function Read-SnmpPduHeader {
    # Reads a PDU's type and integer fields and locates its varbind list without decoding the
    # bindings (see Complete-SnmpPdu). The PDU must end exactly at $Limit.
    param ([byte[]]$Data, [int]$Offset, [int]$Limit)

    $header = Read-SnmpBerHeader -Data $Data -Offset $Offset -Limit $Limit -What 'PDU'
    $pduType = $header[0]
    if ($pduType -lt 0xA0 -or $pduType -gt 0xA8 -or $pduType -eq 0xA4) {
        throw ('Malformed SNMP packet: unsupported PDU type 0x{0:X2}.' -f $pduType)
    }
    $end = $header[1] + $header[2]
    if ($end -ne $Limit) {
        throw 'Malformed SNMP packet: trailing data after the PDU.'
    }

    $position = $header[1]
    $numbers = [long[]]::new(3)
    $names = 'request-id', 'error-status', 'error-index'
    for ($i = 0; $i -lt 3; $i++) {
        $field = Read-SnmpBerHeader -Data $Data -Offset $position -Limit $end -Tag 0x02 -What $names[$i]
        $numbers[$i] = ConvertFrom-SnmpBerSigned -Data $Data -Start $field[1] -Length $field[2]
        $position = $field[1] + $field[2]
    }
    $list = Read-SnmpBerHeader -Data $Data -Offset $position -Limit $end -Tag 0x30 -What 'varbind list'
    if ($list[1] + $list[2] -ne $end) {
        throw 'Malformed SNMP packet: trailing data after the varbind list.'
    }

    [PSCustomObject]@{
        PduType        = $pduType
        RequestId      = [int]$numbers[0]
        ErrorStatus    = [int]$numbers[1]
        ErrorIndex     = [int]$numbers[2]
        Varbinds       = $null
        Source         = $Data
        VarbindsOffset = $list[1]
        VarbindsEnd    = $list[1] + $list[2]
    }
}

function ConvertFrom-SnmpVarbindList {
    param ([byte[]]$Data, [int]$Offset, [int]$End)

    $varbinds = [System.Collections.Generic.List[object]]::new()
    $cursor = $Offset
    while ($cursor -lt $End) {
        $pair = Read-SnmpBerHeader -Data $Data -Offset $cursor -Limit $End -Tag 0x30 -What 'varbind'
        $pairEnd = $pair[1] + $pair[2]
        $oidHeader = Read-SnmpBerHeader -Data $Data -Offset $pair[1] -Limit $pairEnd -Tag 0x06 -What 'varbind name'
        $oid = ConvertFrom-SnmpBerOid -Data $Data -Start $oidHeader[1] -Length $oidHeader[2]
        $valueHeader = Read-SnmpBerHeader -Data $Data -Offset ($oidHeader[1] + $oidHeader[2]) -Limit $pairEnd -What 'varbind value'
        if ($valueHeader[1] + $valueHeader[2] -ne $pairEnd) {
            throw 'Malformed SNMP packet: trailing data inside a varbind.'
        }
        $value = ConvertFrom-SnmpBerValue -Data $Data -Tag $valueHeader[0] -Start $valueHeader[1] -Length $valueHeader[2]
        $varbinds.Add([PSCustomObject]@{
            Oid   = $oid
            Type  = $script:SnmpTagNames[[int]$valueHeader[0]] ?? ('0x{0:X2}' -f $valueHeader[0])
            Value = $value
        })
        $cursor = $pairEnd
    }
    return , $varbinds.ToArray()
}

function Complete-SnmpPdu {
    # Decodes the varbinds of a PDU header from Read-SnmpPduHeader (no-op if already decoded).
    param ($Header)

    if ($null -ne $Header.Varbinds) {
        return $Header
    }
    [PSCustomObject]@{
        PduType     = $Header.PduType
        RequestId   = $Header.RequestId
        ErrorStatus = $Header.ErrorStatus
        ErrorIndex  = $Header.ErrorIndex
        Varbinds    = ConvertFrom-SnmpVarbindList -Data $Header.Source -Offset $Header.VarbindsOffset -End $Header.VarbindsEnd
    }
}

function ConvertFrom-SnmpPdu {
    param ([byte[]]$Data, [int]$Offset, [int]$Limit)

    return Complete-SnmpPdu (Read-SnmpPduHeader -Data $Data -Offset $Offset -Limit $Limit)
}

function ConvertFrom-SnmpScopedPdu {
    # $Padding allows that many trailing octets after the scoped PDU (DES pads the plaintext to a
    # multiple of eight). -HeaderOnly leaves the varbinds undecoded.
    param ([byte[]]$Data, [int]$Offset, [int]$Limit, [int]$Padding = 0, [switch]$HeaderOnly)

    $header = Read-SnmpBerHeader -Data $Data -Offset $Offset -Limit $Limit -Tag 0x30 -What 'scoped PDU'
    $end = $header[1] + $header[2]
    if ($Limit - $end -gt $Padding) {
        throw 'Malformed SNMPv3 message: trailing data after the scoped PDU.'
    }
    $engineHeader = Read-SnmpBerHeader -Data $Data -Offset $header[1] -Limit $end -Tag 0x04 -What 'contextEngineID'
    $nameHeader = Read-SnmpBerHeader -Data $Data -Offset ($engineHeader[1] + $engineHeader[2]) -Limit $end -Tag 0x04 -What 'contextName'
    $pdu = Read-SnmpPduHeader -Data $Data -Offset ($nameHeader[1] + $nameHeader[2]) -Limit $end
    if (-not $HeaderOnly) {
        $pdu = Complete-SnmpPdu $pdu
    }

    [PSCustomObject]@{
        ContextEngineId  = Get-SnmpByteSlice -Data $Data -Start $engineHeader[1] -Length $engineHeader[2]
        ContextName      = [System.Text.Encoding]::UTF8.GetString($Data, $nameHeader[1], $nameHeader[2])
        ContextNameBytes = Get-SnmpByteSlice -Data $Data -Start $nameHeader[1] -Length $nameHeader[2]
        Pdu              = $pdu
    }
}

function Read-SnmpNonNegativeInteger {
    param ([byte[]]$Data, [int]$Offset, [int]$Limit, [string]$What)

    $header = Read-SnmpBerHeader -Data $Data -Offset $Offset -Limit $Limit -Tag 0x02 -What $What
    $value = ConvertFrom-SnmpBerSigned -Data $Data -Start $header[1] -Length $header[2]
    if ($value -lt 0) {
        throw "Malformed SNMP packet: negative $What."
    }
    return [PSCustomObject]@{ Value = $value; End = $header[1] + $header[2] }
}

function ConvertFrom-SnmpMessage {
    # Decodes an SNMP message. -Envelope stops at what is needed to correlate and authenticate it:
    # the PDU header is read, but its varbinds are left for Complete-SnmpPdu.
    param ([byte[]]$Data, [switch]$Envelope)

    $outer = Read-SnmpBerHeader -Data $Data -Offset 0 -Limit $Data.Length -Tag 0x30 -What 'message'
    $end = $outer[1] + $outer[2]
    if ($end -ne $Data.Length) {
        throw 'Malformed SNMP packet: trailing data after the message.'
    }
    $versionHeader = Read-SnmpBerHeader -Data $Data -Offset $outer[1] -Limit $end -Tag 0x02 -What 'version'
    $version = [int](ConvertFrom-SnmpBerSigned -Data $Data -Start $versionHeader[1] -Length $versionHeader[2])
    $position = $versionHeader[1] + $versionHeader[2]

    if ($version -in 0, 1) {
        $communityHeader = Read-SnmpBerHeader -Data $Data -Offset $position -Limit $end -Tag 0x04 -What 'community'
        $pdu = Read-SnmpPduHeader -Data $Data -Offset ($communityHeader[1] + $communityHeader[2]) -Limit $end
        if (-not $Envelope) {
            $pdu = Complete-SnmpPdu $pdu
        }
        return [PSCustomObject]@{
            Version        = $version
            Community      = [System.Text.Encoding]::UTF8.GetString($Data, $communityHeader[1], $communityHeader[2])
            CommunityBytes = Get-SnmpByteSlice -Data $Data -Start $communityHeader[1] -Length $communityHeader[2]
            MsgId          = $pdu.RequestId
            Pdu            = $pdu
        }
    }
    if ($version -ne 3) {
        throw "Unsupported SNMP version $version."
    }

    # msgGlobalData
    $global = Read-SnmpBerHeader -Data $Data -Offset $position -Limit $end -Tag 0x30 -What 'msgGlobalData'
    $globalEnd = $global[1] + $global[2]
    $msgId = Read-SnmpNonNegativeInteger -Data $Data -Offset $global[1] -Limit $globalEnd -What 'msgID'
    $maxSize = Read-SnmpNonNegativeInteger -Data $Data -Offset $msgId.End -Limit $globalEnd -What 'msgMaxSize'
    if ($maxSize.Value -lt 484) {
        throw 'Malformed SNMPv3 message: msgMaxSize below 484.'
    }
    $flagsHeader = Read-SnmpBerHeader -Data $Data -Offset $maxSize.End -Limit $globalEnd -Tag 0x04 -What 'msgFlags'
    if ($flagsHeader[2] -ne 1) {
        throw 'Malformed SNMPv3 message: msgFlags must be one octet.'
    }
    $model = Read-SnmpNonNegativeInteger -Data $Data -Offset ($flagsHeader[1] + 1) -Limit $globalEnd -What 'msgSecurityModel'
    if ($model.End -ne $globalEnd) {
        throw 'Malformed SNMPv3 message: trailing data in msgGlobalData.'
    }
    if ($model.Value -ne 3) {
        throw "Unsupported SNMPv3 security model $($model.Value)."
    }

    # msgSecurityParameters: an OCTET STRING holding exactly one UsmSecurityParameters sequence.
    $security = Read-SnmpBerHeader -Data $Data -Offset $globalEnd -Limit $end -Tag 0x04 -What 'msgSecurityParameters'
    $securityEnd = $security[1] + $security[2]
    $usm = Read-SnmpBerHeader -Data $Data -Offset $security[1] -Limit $securityEnd -Tag 0x30 -What 'USM security parameters'
    $usmEnd = $usm[1] + $usm[2]
    if ($usmEnd -ne $securityEnd) {
        throw 'Malformed SNMPv3 message: trailing data in msgSecurityParameters.'
    }
    $engineHeader = Read-SnmpBerHeader -Data $Data -Offset $usm[1] -Limit $usmEnd -Tag 0x04 -What 'msgAuthoritativeEngineID'
    if ($engineHeader[2] -gt 32) {
        throw 'Malformed SNMPv3 message: engine ID longer than 32 octets.'
    }
    $boots = Read-SnmpNonNegativeInteger -Data $Data -Offset ($engineHeader[1] + $engineHeader[2]) -Limit $usmEnd -What 'msgAuthoritativeEngineBoots'
    $time = Read-SnmpNonNegativeInteger -Data $Data -Offset $boots.End -Limit $usmEnd -What 'msgAuthoritativeEngineTime'
    $userHeader = Read-SnmpBerHeader -Data $Data -Offset $time.End -Limit $usmEnd -Tag 0x04 -What 'msgUserName'
    if ($userHeader[2] -gt 32) {
        throw 'Malformed SNMPv3 message: user name longer than 32 octets.'
    }
    $authHeader = Read-SnmpBerHeader -Data $Data -Offset ($userHeader[1] + $userHeader[2]) -Limit $usmEnd -Tag 0x04 -What 'msgAuthenticationParameters'
    $privHeader = Read-SnmpBerHeader -Data $Data -Offset ($authHeader[1] + $authHeader[2]) -Limit $usmEnd -Tag 0x04 -What 'msgPrivacyParameters'
    if ($privHeader[1] + $privHeader[2] -ne $usmEnd) {
        throw 'Malformed SNMPv3 message: trailing data in USM security parameters.'
    }

    $dataHeader = Read-SnmpBerHeader -Data $Data -Offset $securityEnd -Limit $end -What 'msgData'
    if ($dataHeader[1] + $dataHeader[2] -ne $end) {
        throw 'Malformed SNMPv3 message: trailing data after msgData.'
    }
    $scopedPdu = $null
    $encryptedPdu = $null
    if ($dataHeader[0] -eq 0x30) {
        $scopedPdu = ConvertFrom-SnmpScopedPdu -Data $Data -Offset $securityEnd -Limit $end -HeaderOnly:$Envelope
    } elseif ($dataHeader[0] -eq 0x04) {
        $encryptedPdu = Get-SnmpByteSlice -Data $Data -Start $dataHeader[1] -Length $dataHeader[2]
    } else {
        throw 'Malformed SNMPv3 message data.'
    }

    [PSCustomObject]@{
        Version       = 3
        MsgId         = [int]$msgId.Value
        MsgMaxSize    = $maxSize.Value
        Flags         = [int]$Data[$flagsHeader[1]]
        SecurityModel = [int]$model.Value
        EngineId      = Get-SnmpByteSlice -Data $Data -Start $engineHeader[1] -Length $engineHeader[2]
        EngineBoots   = $boots.Value
        EngineTime    = $time.Value
        UserName      = [System.Text.Encoding]::UTF8.GetString($Data, $userHeader[1], $userHeader[2])
        UserNameBytes = Get-SnmpByteSlice -Data $Data -Start $userHeader[1] -Length $userHeader[2]
        AuthParams    = Get-SnmpByteSlice -Data $Data -Start $authHeader[1] -Length $authHeader[2]
        AuthOffset    = $authHeader[1]
        PrivParams    = Get-SnmpByteSlice -Data $Data -Start $privHeader[1] -Length $privHeader[2]
        ScopedPdu     = $scopedPdu
        EncryptedPdu  = $encryptedPdu
        Pdu           = if ($null -ne $scopedPdu) { $scopedPdu.Pdu } else { $null }
    }
}

function ConvertTo-SnmpCommunityMessage {
    param ([int]$Version, [string]$Community, [byte[]]$Pdu)

    $content = Join-SnmpBytes (ConvertTo-SnmpBerIntegerTlv -Value $Version) (ConvertTo-SnmpBerOctetStringTlv -Value $Community) $Pdu
    return , (ConvertTo-SnmpBerTlv -Tag 0x30 -Content $content)
}

function New-SnmpHashAlgorithm {
    param ([string]$Name)

    switch ($Name) {
        'MD5' { return [System.Security.Cryptography.MD5]::Create() }
        'SHA1' { return [System.Security.Cryptography.SHA1]::Create() }
        'SHA256' { return [System.Security.Cryptography.SHA256]::Create() }
        'SHA384' { return [System.Security.Cryptography.SHA384]::Create() }
        'SHA512' { return [System.Security.Cryptography.SHA512]::Create() }
    }
    throw "Unsupported hash algorithm '$Name'"
}

function Get-SnmpHash {
    param ([string]$HashName, [byte[]]$Data)

    $hash = New-SnmpHashAlgorithm -Name $HashName
    try {
        return , $hash.ComputeHash($Data)
    }
    finally {
        $hash.Dispose()
    }
}

function Get-SnmpHmac {
    param ([string]$HashName, [byte[]]$Key, [byte[]]$Data, [int]$Length)

    $hmac = switch ($HashName) {
        'MD5' { [System.Security.Cryptography.HMACMD5]::new($Key) }
        'SHA1' { [System.Security.Cryptography.HMACSHA1]::new($Key) }
        'SHA256' { [System.Security.Cryptography.HMACSHA256]::new($Key) }
        'SHA384' { [System.Security.Cryptography.HMACSHA384]::new($Key) }
        'SHA512' { [System.Security.Cryptography.HMACSHA512]::new($Key) }
        default { throw "Unsupported HMAC algorithm '$HashName'" }
    }
    try {
        $mac = $hmac.ComputeHash($Data)
        return , (Get-SnmpByteSlice -Data $mac -Start 0 -Length $Length)
    }
    finally {
        $hmac.Dispose()
    }
}

function Clear-SnmpBytes {
    # Zeroes a module-owned buffer that held key or password material.
    param ($Buffer)

    if ($Buffer -is [byte[]]) {
        [Array]::Clear($Buffer, 0, $Buffer.Length)
    } elseif ($Buffer -is [char[]]) {
        [Array]::Clear($Buffer, 0, $Buffer.Length)
    }
}

function Test-SnmpBytesEqual {
    # Compares two byte arrays without returning early at the first difference, so the time taken
    # does not depend on where they differ (used for MACs and identifiers).
    param ([byte[]]$Left, [byte[]]$Right)

    if ($null -eq $Left -or $null -eq $Right) {
        return ($null -eq $Left -and $null -eq $Right)
    }
    if ($Left.Length -ne $Right.Length) {
        return $false
    }
    $difference = 0
    for ($i = 0; $i -lt $Left.Length; $i++) {
        $difference = $difference -bor ($Left[$i] -bxor $Right[$i])
    }
    return $difference -eq 0
}

function ConvertTo-SnmpUsmKey {
    # RFC 3414 A.2 password-to-key: hash the password repeated to 1 MiB. The repetition is fed to
    # the hash from one small buffer holding a whole number of password copies, so every chunk
    # starts on a password boundary; the buffer is cleared afterwards. Callers enforce password
    # policy: the Reeder key extension also passes binary key material through here.
    param ([string]$HashName, [byte[]]$Password)

    if ($null -eq $Password -or $Password.Length -eq 0) {
        throw 'SNMPv3 passwords cannot be empty.'
    }

    $total = 1048576
    $copies = [Math]::Max(1, [int][Math]::Ceiling(4096 / $Password.Length))
    $chunk = [byte[]]::new($Password.Length * $copies)
    $hash = New-SnmpHashAlgorithm -Name $HashName
    try {
        for ($i = 0; $i -lt $copies; $i++) {
            [Array]::Copy($Password, 0, $chunk, $i * $Password.Length, $Password.Length)
        }
        $remaining = $total
        while ($remaining -gt $chunk.Length) {
            [void]$hash.TransformBlock($chunk, 0, $chunk.Length, $null, 0)
            $remaining -= $chunk.Length
        }
        [void]$hash.TransformFinalBlock($chunk, 0, $remaining)
        return , $hash.Hash
    }
    finally {
        Clear-SnmpBytes $chunk
        $hash.Dispose()
    }
}

function Get-SnmpLocalizedKey {
    # RFC 3414 A.2 key localization: H(Ku || engineID || Ku).
    param ([string]$HashName, [byte[]]$Key, [byte[]]$EngineId)

    $buffer = Join-SnmpBytes $Key $EngineId $Key
    try {
        return , (Get-SnmpHash -HashName $HashName -Data $buffer)
    }
    finally {
        Clear-SnmpBytes $buffer
    }
}

function Get-SnmpPrivacyKey {
    param ([string]$HashName, [byte[]]$MasterKey, [byte[]]$EngineId, [string]$PrivProtocol)

    $spec = $script:SnmpPrivProtocols[$PrivProtocol]
    $key = Get-SnmpLocalizedKey -HashName $HashName -Key $MasterKey -EngineId $EngineId
    try {
        while ($key.Length -lt $spec.KeyLength) {
            switch ($spec.Extend) {
                'Blumenthal' {
                    $digest = Get-SnmpHash -HashName $HashName -Data $key
                    $extended = Join-SnmpBytes $key $digest
                    Clear-SnmpBytes $digest
                }
                'Reeder' {
                    $master = ConvertTo-SnmpUsmKey -HashName $HashName -Password $key
                    try {
                        $digest = Get-SnmpLocalizedKey -HashName $HashName -Key $master -EngineId $EngineId
                    }
                    finally {
                        Clear-SnmpBytes $master
                    }
                    $extended = Join-SnmpBytes $key $digest
                    Clear-SnmpBytes $digest
                }
                default {
                    throw "The auth protocol hash is too short to derive a $PrivProtocol privacy key."
                }
            }
            Clear-SnmpBytes $key
            $key = $extended
        }
        return , (Get-SnmpByteSlice -Data $key -Start 0 -Length $spec.KeyLength)
    }
    finally {
        Clear-SnmpBytes $key
    }
}

function ConvertTo-SnmpUInt32Bytes {
    param ([uint64]$Value)

    # Note: the literal 0xFFFFFFFF is [int] -1 in PowerShell, so mask with an explicit uint64.
    $bytes = [BitConverter]::GetBytes([uint32]($Value -band [uint64][uint32]::MaxValue))
    if ([BitConverter]::IsLittleEndian) {
        [Array]::Reverse($bytes)
    }
    return , $bytes
}

function Invoke-SnmpAesCfb {
    # AES-CFB128 built from an ECB block encryptor so it works on every .NET runtime PowerShell 7 ships on.
    param ([byte[]]$Key, [byte[]]$Iv, [byte[]]$Data, [switch]$Decrypt)

    $aes = [System.Security.Cryptography.Aes]::Create()
    try {
        $aes.Mode = [System.Security.Cryptography.CipherMode]::ECB
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::None
        $aes.Key = $Key
        $encryptor = $aes.CreateEncryptor()
        try {
            $output = [byte[]]::new($Data.Length)
            $feedback = [byte[]]$Iv.Clone()
            $keystream = [byte[]]::new(16)
            # The next feedback block is the ciphertext: the input when decrypting, the output when
            # encrypting. Plain assignments keep this a reference (an if-expression would enumerate
            # the whole array into a new one).
            $cipherText = $output
            if ($Decrypt) {
                $cipherText = $Data
            }
            for ($offset = 0; $offset -lt $Data.Length; $offset += 16) {
                [void]$encryptor.TransformBlock($feedback, 0, 16, $keystream, 0)
                $count = [Math]::Min(16, $Data.Length - $offset)
                for ($i = 0; $i -lt $count; $i++) {
                    $output[$offset + $i] = $Data[$offset + $i] -bxor $keystream[$i]
                }
                if ($count -eq 16) {
                    [Array]::Copy($cipherText, $offset, $feedback, 0, 16)
                }
            }
            return , $output
        }
        finally {
            Clear-SnmpBytes $keystream
            $encryptor.Dispose()
        }
    }
    finally {
        $aes.Dispose()
    }
}

function Invoke-SnmpDesCbc {
    param ([byte[]]$Key, [byte[]]$Iv, [byte[]]$Data, [switch]$Decrypt)

    $des = [System.Security.Cryptography.DES]::Create()
    try {
        $des.Mode = [System.Security.Cryptography.CipherMode]::CBC
        $des.Padding = [System.Security.Cryptography.PaddingMode]::None
        $transform = if ($Decrypt) { $des.CreateDecryptor($Key, $Iv) } else { $des.CreateEncryptor($Key, $Iv) }
        try {
            return , $transform.TransformFinalBlock($Data, 0, $Data.Length)
        }
        finally {
            $transform.Dispose()
        }
    }
    catch [System.Security.Cryptography.CryptographicException] {
        throw "SNMPv3 DES privacy failed: $($_.Exception.Message). DES may be unavailable on this platform; use AES if the agent supports it."
    }
    finally {
        $des.Dispose()
    }
}

function Get-SnmpSaltAllocator {
    # The 64-bit privacy salt counter is shared by every session in the process, including other
    # runspaces that load this module, and starts from the platform CSPRNG. One counter means
    # concurrent and successive sessions never hand out the same salt under the same key, and a
    # random start makes reuse across process restarts negligibly likely.
    $name = 'NetworkTools.Snmp.SaltAllocator'
    $domain = [System.AppDomain]::CurrentDomain
    $allocator = $domain.GetData($name)
    if ($null -eq $allocator) {
        [System.Threading.Monitor]::Enter($domain)
        try {
            $allocator = $domain.GetData($name)
            if ($null -eq $allocator) {
                $seed = [byte[]]::new(8)
                $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
                try {
                    $rng.GetBytes($seed)
                }
                finally {
                    $rng.Dispose()
                }
                $allocator = [uint64[]]@([BitConverter]::ToUInt64($seed, 0))
                $domain.SetData($name, $allocator)
            }
        }
        finally {
            [System.Threading.Monitor]::Exit($domain)
        }
    }
    return , $allocator
}

function New-SnmpPrivacySalt {
    # Returns the next 8-octet salt (big-endian counter value) and advances the counter, wrapping
    # at 2^64. -Allocator takes a one-element [uint64[]] so tests can supply deterministic state.
    param ($Allocator)

    if ($null -eq $Allocator) {
        $Allocator = Get-SnmpSaltAllocator
    }
    [System.Threading.Monitor]::Enter($Allocator)
    try {
        [uint64]$value = $Allocator[0]
        $Allocator[0] = if ($value -eq [uint64]::MaxValue) { [uint64]0 } else { [uint64]($value + 1) }
    }
    finally {
        [System.Threading.Monitor]::Exit($Allocator)
    }
    return , (Join-SnmpBytes (ConvertTo-SnmpUInt32Bytes ($value -shr 32)) (ConvertTo-SnmpUInt32Bytes $value))
}

function Protect-SnmpScopedPdu {
    # DES (RFC 3414 §8.1.1.1) and AES (RFC 3826 §3.1.2.1). Both take their salt from the sender-side
    # allocator. For DES the RFC suggests the sender's boots plus a counter; this manager has no
    # persistent boots, so the whole 64-bit allocator value is the salt, which gives the same
    # uniqueness guarantee. The AES IV keeps the mandated authoritative boots/time layout.
    param ([hashtable]$Session, [byte[]]$Plain, [long]$Boots, [long]$Time, $Allocator)

    $spec = $script:SnmpPrivProtocols[$Session.PrivProtocol]
    $salt = New-SnmpPrivacySalt -Allocator $Allocator

    if ($spec.Cipher -eq 'DES') {
        $iv = [byte[]]::new(8)
        for ($i = 0; $i -lt 8; $i++) {
            $iv[$i] = $Session.PrivKey[8 + $i] -bxor $salt[$i]
        }
        $padded = $Plain
        if ($Plain.Length % 8 -ne 0) {
            $padded = [byte[]]::new($Plain.Length + (8 - $Plain.Length % 8))
            [Array]::Copy($Plain, $padded, $Plain.Length)
        }
        $desKey = Get-SnmpByteSlice $Session.PrivKey 0 8
        try {
            $cipher = Invoke-SnmpDesCbc -Key $desKey -Iv $iv -Data $padded
        }
        finally {
            Clear-SnmpBytes $desKey
            Clear-SnmpBytes $iv
        }
    } else {
        $iv = Join-SnmpBytes (ConvertTo-SnmpUInt32Bytes $Boots) (ConvertTo-SnmpUInt32Bytes $Time) $salt
        $cipher = Invoke-SnmpAesCfb -Key $Session.PrivKey -Iv $iv -Data $Plain
    }

    [PSCustomObject]@{
        Cipher = $cipher
        Salt   = $salt
    }
}

function Unprotect-SnmpScopedPdu {
    param ([hashtable]$Session, [byte[]]$Cipher, [byte[]]$Salt, [long]$Boots, [long]$Time)

    $spec = $script:SnmpPrivProtocols[$Session.PrivProtocol]
    if ($Salt.Length -ne 8) {
        throw 'SNMPv3 decryption failed: invalid privacy parameters.'
    }

    if ($spec.Cipher -eq 'DES') {
        if ($Cipher.Length % 8 -ne 0) {
            throw 'SNMPv3 decryption failed: DES ciphertext is not block aligned.'
        }
        $iv = [byte[]]::new(8)
        for ($i = 0; $i -lt 8; $i++) {
            $iv[$i] = $Session.PrivKey[8 + $i] -bxor $Salt[$i]
        }
        $desKey = Get-SnmpByteSlice $Session.PrivKey 0 8
        try {
            return , (Invoke-SnmpDesCbc -Key $desKey -Iv $iv -Data $Cipher -Decrypt)
        }
        finally {
            Clear-SnmpBytes $desKey
            Clear-SnmpBytes $iv
        }
    }

    $iv = Join-SnmpBytes (ConvertTo-SnmpUInt32Bytes $Boots) (ConvertTo-SnmpUInt32Bytes $Time) $Salt
    return , (Invoke-SnmpAesCfb -Key $Session.PrivKey -Iv $iv -Data $Cipher -Decrypt)
}

function Get-SnmpEngineTime {
    param ([hashtable]$Session)

    return [long]($Session.EngineTime + [Math]::Floor($Session.Clock.Elapsed.TotalSeconds - $Session.EngineTimeSyncedAt))
}

function ConvertTo-SnmpV3Message {
    param (
        [hashtable]$Session,
        [int]$MsgId,
        [byte[]]$Pdu,
        [string]$SecurityLevel,
        [bool]$Reportable = $true,
        [switch]$Discovery,
        [string]$UserName,
        [int]$MaxSize = 65507
    )

    if (-not $SecurityLevel) {
        $SecurityLevel = $Session.SecurityLevel
    }
    if (-not $PSBoundParameters.ContainsKey('UserName')) {
        $UserName = $Session.UserName
    }

    if ($Discovery) {
        # Discovery is unauthenticated plaintext: it carries no user and no context name.
        $engineId = [byte[]]::new(0)
        $boots = 0
        $time = 0
        $UserName = ''
        $context = ''
        $SecurityLevel = 'NoAuthNoPriv'
    } else {
        $engineId = $Session.EngineId
        $boots = $Session.EngineBoots
        $time = Get-SnmpEngineTime -Session $Session
        $context = $Session.Context ?? ''
    }

    $useAuth = $SecurityLevel -ne 'NoAuthNoPriv'
    $usePriv = $SecurityLevel -eq 'AuthPriv'
    $flags = 0
    if ($useAuth) { $flags = $flags -bor 0x01 }
    if ($usePriv) { $flags = $flags -bor 0x02 }
    if ($Reportable) { $flags = $flags -bor 0x04 }

    $scoped = ConvertTo-SnmpBerTlv -Tag 0x30 -Content (Join-SnmpBytes `
        (ConvertTo-SnmpBerOctetStringTlv -Value $engineId) `
        (ConvertTo-SnmpBerOctetStringTlv -Value $context) `
        $Pdu)

    $privParams = [byte[]]::new(0)
    if ($usePriv) {
        $protected = Protect-SnmpScopedPdu -Session $Session -Plain $scoped -Boots $boots -Time $time
        $msgData = ConvertTo-SnmpBerOctetStringTlv -Value $protected.Cipher
        $privParams = $protected.Salt
    } else {
        $msgData = $scoped
    }

    $authSpec = $script:SnmpAuthProtocols[$Session.AuthProtocol ?? 'SHA']
    $macLength = if ($useAuth) { $authSpec.MacLength } else { 0 }
    $authField = ConvertTo-SnmpBerOctetStringTlv -Value ([byte[]]::new($macLength))
    $beforeAuth = Join-SnmpBytes `
        (ConvertTo-SnmpBerOctetStringTlv -Value $engineId) `
        (ConvertTo-SnmpBerIntegerTlv -Value $boots) `
        (ConvertTo-SnmpBerIntegerTlv -Value $time) `
        (ConvertTo-SnmpBerOctetStringTlv -Value $UserName)
    $usmContent = Join-SnmpBytes $beforeAuth $authField (ConvertTo-SnmpBerOctetStringTlv -Value $privParams)
    $usm = ConvertTo-SnmpBerTlv -Tag 0x30 -Content $usmContent
    $securityParams = ConvertTo-SnmpBerOctetStringTlv -Value $usm

    $globalData = ConvertTo-SnmpBerTlv -Tag 0x30 -Content (Join-SnmpBytes `
        (ConvertTo-SnmpBerIntegerTlv -Value $MsgId) `
        (ConvertTo-SnmpBerIntegerTlv -Value $MaxSize) `
        (ConvertTo-SnmpBerOctetStringTlv -Value ([byte[]]@([byte]$flags))) `
        (ConvertTo-SnmpBerIntegerTlv -Value 3))

    $message = ConvertTo-SnmpBerTlv -Tag 0x30 -Content (Join-SnmpBytes `
        (ConvertTo-SnmpBerIntegerTlv -Value 3) $globalData $securityParams $msgData)

    if ($useAuth) {
        # Locate the zeroed msgAuthenticationParameters by walking back from the end of the message.
        $offset = $message.Length - $msgData.Length - $securityParams.Length +
            ($securityParams.Length - $usm.Length) +
            ($usm.Length - $usmContent.Length) +
            $beforeAuth.Length +
            ($authField.Length - $macLength)
        $mac = Get-SnmpHmac -HashName $authSpec.Hash -Key $Session.AuthKey -Data $message -Length $macLength
        [Array]::Copy($mac, 0, $message, $offset, $macLength)
    }

    return , $message
}

function Test-SnmpV3Mac {
    # True when the message's msgAuthenticationParameters is the expected HMAC under the session's
    # localized authentication key.
    param ([hashtable]$Session, [byte[]]$Data, $Message)

    if ($null -eq $Session.AuthKey -or $null -eq $Session.AuthProtocol) {
        return $false
    }
    $authSpec = $script:SnmpAuthProtocols[$Session.AuthProtocol]
    if ($Message.AuthParams.Length -ne $authSpec.MacLength) {
        return $false
    }
    $copy = [byte[]]$Data.Clone()
    [Array]::Clear($copy, $Message.AuthOffset, $Message.AuthParams.Length)
    $expected = Get-SnmpHmac -HashName $authSpec.Hash -Key $Session.AuthKey -Data $copy -Length $authSpec.MacLength
    return Test-SnmpBytesEqual $expected $Message.AuthParams
}

function Get-SnmpV3DecryptedScopedPdu {
    param ([hashtable]$Session, $Message, [switch]$HeaderOnly)

    if ($null -eq $Session.PrivKey) {
        throw 'Received an encrypted SNMPv3 message but no privacy key is configured.'
    }
    if ($null -eq $Message.EncryptedPdu) {
        throw 'SNMPv3 message is flagged as encrypted but carries a plaintext PDU.'
    }
    $plain = Unprotect-SnmpScopedPdu -Session $Session -Cipher $Message.EncryptedPdu -Salt $Message.PrivParams -Boots $Message.EngineBoots -Time $Message.EngineTime
    $padding = if ($script:SnmpPrivProtocols[$Session.PrivProtocol].Cipher -eq 'DES') { 7 } else { 0 }
    return ConvertFrom-SnmpScopedPdu -Data $plain -Offset 0 -Limit $plain.Length -Padding $padding -HeaderOnly:$HeaderOnly
}

function Resolve-SnmpV3Message {
    # Verifies the MAC (when flagged) before decrypting (when flagged) and returns the scoped PDU.
    # The loopback test agent uses this for incoming requests; the client applies its stricter
    # response rules in Read-SnmpExchangeReply.
    param ([hashtable]$Session, [byte[]]$Data, $Message, [switch]$HeaderOnly)

    $auth = ($Message.Flags -band 0x01) -ne 0
    $priv = ($Message.Flags -band 0x02) -ne 0
    if ($priv -and -not $auth) {
        throw 'SNMPv3 message requests privacy without authentication.'
    }
    if ($auth -and -not (Test-SnmpV3Mac -Session $Session -Data $Data -Message $Message)) {
        throw 'SNMPv3 authentication failed: message digest mismatch.'
    }
    if ($priv) {
        return Get-SnmpV3DecryptedScopedPdu -Session $Session -Message $Message -HeaderOnly:$HeaderOnly
    }
    if ($null -eq $Message.ScopedPdu) {
        throw 'SNMPv3 message is encrypted but privacy is not configured.'
    }
    if ($HeaderOnly) {
        return $Message.ScopedPdu
    }
    $scoped = $Message.ScopedPdu
    [PSCustomObject]@{
        ContextEngineId  = $scoped.ContextEngineId
        ContextName      = $scoped.ContextName
        ContextNameBytes = $scoped.ContextNameBytes
        Pdu              = Complete-SnmpPdu $scoped.Pdu
    }
}

function Test-SnmpV3ClockAdvance {
    param ([hashtable]$Session, [long]$Boots, [long]$Time)

    return (-not $Session.TimeTrusted -or $Boots -gt $Session.EngineBoots -or
        ($Boots -eq $Session.EngineBoots -and $Time -gt $Session.LatestReceivedEngineTime))
}

function Test-SnmpV3Timeliness {
    # RFC 3414 §3.2 step 7(b) applies the window after advancing to a newer authenticated
    # engine time. Evaluate that advance here and commit it only after validating the PDU.
    param ([hashtable]$Session, [long]$Boots, [long]$Time)

    if ($Boots -ge 2147483647 -or ($Session.TimeTrusted -and $Boots -lt $Session.EngineBoots)) {
        return $false
    }
    if (Test-SnmpV3ClockAdvance -Session $Session -Boots $Boots -Time $Time) {
        return $true
    }
    return ($Time -ge (Get-SnmpEngineTime -Session $Session) - 150)
}

function Update-SnmpV3Clock {
    # A newer received time can correct a running estimate that has moved too far ahead.
    param ([hashtable]$Session, [long]$Boots, [long]$Time, [switch]$Resynchronize)

    $advance = Test-SnmpV3ClockAdvance -Session $Session -Boots $Boots -Time $Time
    # Ordinary time updates within one authenticated boot do not supersede pending attempts.
    if ($Resynchronize -or ($advance -and (-not $Session.TimeTrusted -or $Boots -ne $Session.EngineBoots))) {
        $Session.ClockVersion++
    }
    if ($advance) {
        $Session.EngineBoots = $Boots
        $Session.EngineTime = $Time
        $Session.LatestReceivedEngineTime = $Time
        $Session.EngineTimeSyncedAt = $Session.Clock.Elapsed.TotalSeconds
        $Session.TimeTrusted = $true
    }
}

function Set-SnmpV3Engine {
    # Adopts an engine ID with a provisional boots/time estimate (trusted only once an
    # authenticated message confirms it; see Update-SnmpV3Clock). When the engine ID changes the
    # old localized keys are wiped and new ones derived from the master keys.
    param ([hashtable]$Session, [byte[]]$EngineId, [long]$Boots, [long]$Time)

    $changed = $null -eq $Session.EngineId -or -not (Test-SnmpBytesEqual $Session.EngineId $EngineId)

    $Session.EngineId = $EngineId
    $Session.EngineBoots = $Boots
    $Session.EngineTime = $Time
    $Session.LatestReceivedEngineTime = $null
    $Session.EngineTimeSyncedAt = $Session.Clock.Elapsed.TotalSeconds
    $Session.TimeTrusted = $false
    $Session.ClockVersion++

    if ($changed) {
        Clear-SnmpBytes $Session.AuthKey
        Clear-SnmpBytes $Session.PrivKey
        $Session.AuthKey = $null
        $Session.PrivKey = $null
        if ($EngineId.Length -gt 0 -and $Session.AuthMasterKey) {
            $hashName = $script:SnmpAuthProtocols[$Session.AuthProtocol].Hash
            $Session.AuthKey = Get-SnmpLocalizedKey -HashName $hashName -Key $Session.AuthMasterKey -EngineId $EngineId
            if ($Session.PrivMasterKey) {
                $Session.PrivKey = Get-SnmpPrivacyKey -HashName $hashName -MasterKey $Session.PrivMasterKey -EngineId $EngineId -PrivProtocol $Session.PrivProtocol
            }
        }
    }
}

function ConvertTo-SnmpPasswordBytes {
    # Returns @{ Bytes (UTF-8, module-owned: clear after use); Characters } or $null for $null.
    # SecureString input is copied through a zeroed unmanaged buffer into a char array that is
    # cleared here, so no immutable plaintext string is created. Plain strings are the caller's.
    param ($Value)

    if ($null -eq $Value) {
        return $null
    }
    if ($Value -is [System.Management.Automation.PSCredential]) {
        $Value = $Value.Password
    }

    $chars = $null
    try {
        if ($Value -is [System.Security.SecureString]) {
            $chars = [char[]]::new($Value.Length)
            if ($Value.Length -gt 0) {
                $pointer = [System.Runtime.InteropServices.Marshal]::SecureStringToGlobalAllocUnicode($Value)
                try {
                    [System.Runtime.InteropServices.Marshal]::Copy($pointer, $chars, 0, $chars.Length)
                }
                finally {
                    [System.Runtime.InteropServices.Marshal]::ZeroFreeGlobalAllocUnicode($pointer)
                }
            }
        } else {
            $chars = ([string]$Value).ToCharArray()
        }

        # Count characters (Unicode scalar values), not UTF-16 units or UTF-8 bytes.
        $characters = 0
        foreach ($char in $chars) {
            if (-not [char]::IsLowSurrogate($char)) {
                $characters++
            }
        }
        [PSCustomObject]@{
            Bytes      = [System.Text.Encoding]::UTF8.GetBytes($chars)
            Characters = $characters
        }
    }
    finally {
        Clear-SnmpBytes $chars
    }
}

function Clear-SnmpSessionSecrets {
    param ([hashtable]$Session)

    foreach ($name in 'AuthMasterKey', 'PrivMasterKey', 'AuthKey', 'PrivKey', 'CommunityBytes') {
        Clear-SnmpBytes $Session[$name]
        $Session[$name] = $null
    }
    # The string is immutable. Release our reference after wiping the owned octets.
    $Session.Community = $null
}

function New-SnmpSession {
    # Builds a session after validating every security option against the requested version.
    # Validation runs before name resolution or socket creation, so an inconsistent or empty
    # credential can never fall back to a weaker protocol or reach the network.
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$ComputerName,
        [string]$Community = 'public',
        [string]$Version,
        [switch]$V1,
        [switch]$V2c,
        [switch]$V3,
        [string]$UserName,
        [string]$AuthProtocol,
        $AuthPassword,
        [string]$PrivProtocol,
        $PrivPassword,
        [string]$Context = '',
        [int]$Port = 161,
        [int]$TimeoutMs = 2000,
        [int]$Retries = 2,
        [switch]$NoSocket,
        [Threading.CancellationToken]$StopToken = [Threading.CancellationToken]::None
    )

    $bound = $PSBoundParameters

    $switches = @()
    if ($V1) { $switches += '1' }
    if ($V2c) { $switches += '2c' }
    if ($V3) { $switches += '3' }
    if ($switches.Count -gt 1) {
        throw 'Specify only one of -V1, -V2c, or -V3.'
    }
    if ($Version -eq '2') {
        $Version = '2c'
    }
    if ($switches.Count -eq 1) {
        if ($Version -and $Version -ne $switches[0]) {
            throw "-Version $Version conflicts with -V$($switches[0])."
        }
        $Version = $switches[0]
    }

    # SNMPv3-only options: an explicit empty context is harmless and ignored.
    $usmOptions = @('UserName', 'AuthProtocol', 'AuthPassword', 'PrivProtocol', 'PrivPassword', 'Context') |
        Where-Object { $bound.ContainsKey($_) -and -not ($_ -eq 'Context' -and [string]::IsNullOrEmpty($Context)) }
    $usmList = (@($usmOptions) | ForEach-Object { "-$_" }) -join ', '

    if ($Version -in '1', '2c' -and @($usmOptions).Count -gt 0) {
        throw "$usmList are SNMPv3 options and cannot be used with SNMP v$Version. Remove them, or use -V3."
    }
    if (@($usmOptions | Where-Object { $_ -ne 'UserName' }).Count -gt 0 -and -not $bound.ContainsKey('UserName')) {
        throw "-UserName is required with $usmList."
    }
    if ($bound.ContainsKey('UserName') -and [string]::IsNullOrEmpty($UserName)) {
        throw '-UserName cannot be empty.'
    }
    if (-not $Version) {
        $Version = if ($bound.ContainsKey('UserName')) { '3' } else { '2c' }
    }
    if ($Version -eq '3') {
        if (-not $bound.ContainsKey('UserName')) {
            throw 'SNMPv3 requires -UserName.'
        }
        if ($bound.ContainsKey('Community')) {
            throw '-Community applies to SNMP v1/v2c; SNMPv3 authenticates with -UserName and its passwords.'
        }
        if ([System.Text.Encoding]::UTF8.GetByteCount($UserName) -gt 32) {
            throw '-UserName must be at most 32 octets (UTF-8).'
        }
    }

    $versionNumber = switch ($Version) {
        '1' { 0 }
        '2c' { 1 }
        '3' { 3 }
        default { throw "Unsupported SNMP version '$Version'." }
    }

    $session = @{
        ComputerName   = $ComputerName
        Version        = $versionNumber
        VersionLabel   = @{ 0 = 'v1'; 1 = 'v2c'; 3 = 'v3' }[$versionNumber]
        Community      = $Community
        CommunityBytes = [System.Text.Encoding]::UTF8.GetBytes($Community)
        Context        = $Context
        ContextBytes   = [System.Text.Encoding]::UTF8.GetBytes($Context)
        TimeoutMs      = $TimeoutMs
        Retries        = $Retries
        StopToken      = $StopToken
        Window         = 8
        MaxVarbinds    = 24
        MaxRepetitions = 25
        # Individual column and cumulative inventory limits.
        WalkLimits      = @{ Seconds = 60; Rows = 50000; Bytes = 16MB }
        InventoryLimits = @{ Seconds = 60; Rows = 100000; Bytes = 32MB }
        NextId         = [System.Random]::new().Next(1, 0x3FFFFFFF)
        Clock          = [System.Diagnostics.Stopwatch]::StartNew()
        Socket         = $null
    }

    $authSecret = $null
    $privSecret = $null
    try {
        if ($versionNumber -eq 3) {
            $session.CommunityBytes = $null
            $session.Community = $null
            foreach ($name in 'AuthPassword', 'PrivPassword') {
                if (-not $bound.ContainsKey($name)) { continue }
                $secret = ConvertTo-SnmpPasswordBytes $bound[$name]
                if ($null -eq $secret -or $secret.Characters -eq 0) {
                    if ($null -ne $secret) { Clear-SnmpBytes $secret.Bytes }
                    throw "-$name was supplied but is empty. Omit it to use a lower security level deliberately."
                }
                if ($secret.Characters -lt 8) {
                    Clear-SnmpBytes $secret.Bytes
                    throw "-$name must be at least 8 characters (RFC 3414)."
                }
                if ($name -eq 'AuthPassword') { $authSecret = $secret } else { $privSecret = $secret }
            }
            if ($privSecret -and -not $authSecret) {
                throw 'SNMPv3 privacy (-PrivPassword) requires authentication (-AuthPassword).'
            }
            if ($bound.ContainsKey('AuthProtocol') -and -not $authSecret) {
                throw '-AuthProtocol was given without -AuthPassword.'
            }
            if ($bound.ContainsKey('PrivProtocol') -and -not $privSecret) {
                throw '-PrivProtocol was given without -PrivPassword.'
            }

            $session.UserName = $UserName
            $session.UserNameBytes = [System.Text.Encoding]::UTF8.GetBytes($UserName)
            $session.SecurityLevel = 'NoAuthNoPriv'
            $session.EngineId = $null
            $session.EngineBoots = 0
            $session.EngineTime = 0
            $session.LatestReceivedEngineTime = $null
            $session.EngineTimeSyncedAt = 0.0
            $session.TimeTrusted = $false
            $session.ClockVersion = 0
            $session.RediscoveryAttempted = $false

            if ($authSecret) {
                # [string] parameters default to '' rather than $null, so ?? would never apply here.
                $authName = $(if ($AuthProtocol) { $AuthProtocol } else { 'SHA' }).ToUpperInvariant() -replace '^SHA1$', 'SHA'
                if (-not $script:SnmpAuthProtocols.ContainsKey($authName)) {
                    throw "Unsupported SNMPv3 auth protocol '$AuthProtocol'."
                }
                $session.AuthProtocol = $authName
                $session.AuthMasterKey = ConvertTo-SnmpUsmKey -HashName $script:SnmpAuthProtocols[$authName].Hash -Password $authSecret.Bytes
                $session.SecurityLevel = 'AuthNoPriv'
            }
            if ($privSecret) {
                $privName = $(if ($PrivProtocol) { $PrivProtocol } else { 'AES' }).ToUpperInvariant() -replace '^AES128$', 'AES'
                if (-not $script:SnmpPrivProtocols.ContainsKey($privName)) {
                    throw "Unsupported SNMPv3 privacy protocol '$PrivProtocol'."
                }
                $session.PrivProtocol = $privName
                $session.PrivMasterKey = ConvertTo-SnmpUsmKey -HashName $script:SnmpAuthProtocols[$session.AuthProtocol].Hash -Password $privSecret.Bytes
                $session.SecurityLevel = 'AuthPriv'
            }
            $session.VersionLabel = "v3 $($session.SecurityLevel)"
        }

        if ($NoSocket) { return $session }
        $StopToken.ThrowIfCancellationRequested()
        $ComputerName = $ComputerName.Trim()
        $address = ConvertTo-NetworkInput $ComputerName '-ComputerName' -AllowHostname
        if (!$address) {
            $lookup = [Net.Dns]::GetHostAddressesAsync($ComputerName)
            # Older runtimes cannot cancel the OS lookup. Stop waiting for it instead.
            while (!$lookup.IsCompleted) {
                $StopToken.ThrowIfCancellationRequested()
                [void]([IAsyncResult]$lookup).AsyncWaitHandle.WaitOne(100)
            }
            $candidates = @($lookup.GetAwaiter().GetResult())
            $address = $candidates | Where-Object AddressFamily -eq ([System.Net.Sockets.AddressFamily]::InterNetwork) | Select-Object -First 1
            if ($null -eq $address) { $address = $candidates[0] }
            if ($null -eq $address) {
                throw "Could not resolve '$ComputerName'."
            }
        }
        $session.Endpoint = [System.Net.IPEndPoint]::new($address, $Port)

        # A connected socket only receives datagrams from the agent's address and port; the
        # receive path checks the sender again in case the platform does not filter.
        $socket = [System.Net.Sockets.UdpClient]::new($address.AddressFamily)
        $session.Socket = $socket
        if ($IsWindows) {
            # Stop ICMP port-unreachable from surfacing as ConnectionReset on later receives (SIO_UDP_CONNRESET).
            try {
                [void]$socket.Client.IOControl(-1744830452, [byte[]]@(0, 0, 0, 0), $null)
            }
            catch {
            }
        }
        $socket.Connect($session.Endpoint)
        return $session
    }
    catch {
        Clear-SnmpSessionSecrets $session
        if ($null -ne $session.Socket) {
            $session.Socket.Dispose()
            $session.Socket = $null
        }
        throw
    }
    finally {
        foreach ($secret in $authSecret, $privSecret) {
            if ($null -ne $secret) { Clear-SnmpBytes $secret.Bytes }
        }
    }
}

function Close-SnmpSession {
    # Disposes the socket and wipes the session's key and community buffers.
    param ([hashtable]$Session)

    if ($null -eq $Session) {
        return
    }
    if ($null -ne $Session.Socket) {
        $Session.Socket.Dispose()
        $Session.Socket = $null
    }
    Clear-SnmpSessionSecrets $Session
}

function New-SnmpRequestId {
    param ([hashtable]$Session)

    $Session.NextId = if ($Session.NextId -ge 0x7FFFFFF0) { 1 } else { $Session.NextId + 1 }
    return [int]$Session.NextId
}

function Send-SnmpDatagram {
    param ([hashtable]$Session, [byte[]]$Bytes)

    # The socket is connected to the agent, so the endpoint-less overload is used. On Linux an ICMP
    # port-unreachable for an earlier datagram is reported by the next send as ConnectionRefused
    # (Windows has this switched off with SIO_UDP_CONNRESET). That reports the earlier datagram, so
    # send again; if the port keeps refusing, drop the datagram and let the request time out with
    # the usual message rather than surfacing a raw socket error.
    for ($attempt = 0; $attempt -lt 2; $attempt++) {
        $Session.StopToken.ThrowIfCancellationRequested()
        try {
            [void]$Session.Socket.Send($Bytes, $Bytes.Length)
            return
        }
        catch [System.Net.Sockets.SocketException] {
            $code = $_.Exception.SocketErrorCode
            if ($code -ne [System.Net.Sockets.SocketError]::ConnectionRefused -and $code -ne [System.Net.Sockets.SocketError]::ConnectionReset) {
                throw
            }
            Write-Verbose "The agent at $($Session.Endpoint) refused an earlier datagram (ICMP port unreachable)."
        }
    }
}

function Receive-SnmpDatagram {
    # Returns the next datagram from the session's agent (address and port), or $null at the
    # deadline. Datagrams from anywhere else are discarded unread.
    param ([hashtable]$Session, [long]$TimeoutMs)

    $deadline = $Session.Clock.ElapsedMilliseconds + [Math]::Max(0, $TimeoutMs)
    $anyAddress = if ($Session.Endpoint.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
        [System.Net.IPAddress]::IPv6Any
    } else {
        [System.Net.IPAddress]::Any
    }

    while ($true) {
        $Session.StopToken.ThrowIfCancellationRequested()
        $remaining = [Math]::Max(0, $deadline - $Session.Clock.ElapsedMilliseconds)
        # Poll has no cancellation overload. Keep the original attempt deadline across
        # short waits so cancellation never counts as a timeout or triggers a retry.
        $wait = [Math]::Min(100L, $remaining)
        $ready = $Session.Socket.Client.Poll([int]($wait * 1000), [System.Net.Sockets.SelectMode]::SelectRead)
        $Session.StopToken.ThrowIfCancellationRequested()
        if (!$ready -and $wait -lt $remaining) { continue }
        if (!$ready) { return $null }
        try {
            $remote = [System.Net.IPEndPoint]::new($anyAddress, 0)
            $bytes = $Session.Socket.Receive([ref]$remote)
        }
        catch [System.Net.Sockets.SocketException] {
            # ICMP errors (port unreachable) surface here on some platforms; keep waiting.
            if ($remaining -le 0) {
                return $null
            }
            continue
        }
        if ($remote.Port -eq $Session.Endpoint.Port -and $remote.Address.Equals($Session.Endpoint.Address)) {
            return , $bytes
        }
        Write-Verbose "Ignoring a datagram from $remote (expected $($Session.Endpoint))."
        if ($remaining -le 0) {
            return $null
        }
    }
}

function ConvertTo-SnmpRequestMessage {
    # Encodes one attempt of a request. For v3 the outer msgID ($MsgId) is fresh per attempt while
    # the PDU request-id ($RequestId) stays the same for the logical request.
    param ([hashtable]$Session, $Request, [int]$RequestId, [int]$MsgId)

    $errorStatus = 0
    $errorIndex = 0
    if ($Request.PduType -eq $script:SnmpPduTypes.GetBulk) {
        $errorStatus = $Request.NonRepeaters ?? 0
        $errorIndex = $Request.MaxRepetitions ?? $Session.MaxRepetitions
    }
    # Polls repeat the same OID batches, so cache their encoded varbind lists; only the
    # request ID (and, for v3, the security wrapper) changes between polls.
    if ($null -eq $Session.VarbindCache) {
        $Session.VarbindCache = @{}
    }
    $cacheKey = @($Request.Oids) -join ' '
    $varbindList = $Session.VarbindCache[$cacheKey]
    if ($null -eq $varbindList) {
        if ($Session.VarbindCache.Count -ge 512) {
            $Session.VarbindCache.Clear()
        }
        $varbindList = ConvertTo-SnmpVarbindListTlv -Varbinds @($Request.Oids)
        $Session.VarbindCache[$cacheKey] = $varbindList
    }
    $pdu = ConvertTo-SnmpPduBytes -PduType $Request.PduType -RequestId $RequestId -ErrorStatus $errorStatus -ErrorIndex $errorIndex -VarbindList $varbindList

    if ($Session.Version -eq 3) {
        return , (ConvertTo-SnmpV3Message -Session $Session -MsgId $MsgId -Pdu $pdu)
    }
    return , (ConvertTo-SnmpCommunityMessage -Version $Session.Version -Community $Session.Community -Pdu $pdu)
}

function Get-SnmpReportMessage {
    param ([hashtable]$Session, [string]$Report)

    $target = $Session.ComputerName
    switch ($Report) {
        'unknownUserNames' { return "SNMPv3 user '$($Session.UserName)' is not known to $target." }
        'wrongDigests' { return "SNMPv3 authentication failed on $target (wrong auth password or auth protocol)." }
        'decryptionErrors' { return "SNMPv3 decryption failed on $target (wrong privacy password or privacy protocol)." }
        'unsupportedSecLevels' { return "$target does not allow security level $($Session.SecurityLevel) for user '$($Session.UserName)'." }
        'unknownEngineIDs' { return "$target reported an unknown SNMPv3 engine ID (the agent's engine may have changed)." }
        'notInTimeWindows' { return "$target reported the request as outside its SNMPv3 time window." }
    }
    return "SNMP agent $target returned report $Report."
}

$script:SnmpNewSessionAdvice = ' Start a new session to verify the agent engine.'

function Get-SnmpTimeoutMessage {
    param ([hashtable]$Session, [hashtable]$Entry)

    $target = "$($Session.ComputerName):$($Session.Endpoint.Port)"
    $advice = ''
    if ($Session.Version -eq 3 -and $Session.SecurityLevel -ne 'NoAuthNoPriv' -and $null -ne $Session.EngineId -and
        (-not $Session.TimeTrusted -or $Entry.Hint -eq 'unknownEngineIDs')) {
        $advice = $script:SnmpNewSessionAdvice
    }
    if ($Entry.Hint) {
        $detail = Get-SnmpReportMessage -Session $Session -Report $Entry.Hint
        return "$detail No authenticated reply from $target after $($Entry.Attempts) attempts; the agent's report was not authenticated.$advice"
    }
    return "No SNMP response from $target after $($Entry.Attempts) attempts (check reachability, version, and credentials).$advice"
}

function Test-SnmpResponseShape {
    # Does a Response-PDU carry the bindings its request allows (RFC 3416 §4.2)? A successful GET
    # must return exactly the requested OIDs in order; GetNext one binding per name; GetBulk no
    # more than non-repeaters + max-repetitions * repeaters. Error responses only need an
    # error-index that points into the request.
    param ($Request, $Pdu)

    $requested = @($Request.Oids)
    if ($Pdu.ErrorStatus -lt 0 -or $Pdu.ErrorStatus -ge $script:SnmpErrorNames.Count) {
        return $false
    }
    if ($Pdu.ErrorStatus -ne 0) {
        return ($Pdu.ErrorIndex -ge 0 -and $Pdu.ErrorIndex -le $requested.Count)
    }

    $bindings = @($Pdu.Varbinds)
    switch ($Request.PduType) {
        0xA0 {
            if ($bindings.Count -ne $requested.Count) {
                return $false
            }
            for ($i = 0; $i -lt $requested.Count; $i++) {
                if ($bindings[$i].Oid -cne ([string]$requested[$i]).TrimStart('.')) {
                    return $false
                }
            }
            return $true
        }
        0xA1 {
            return $bindings.Count -eq $requested.Count
        }
        0xA5 {
            $nonRepeaters = [Math]::Min([Math]::Max(0, [int]($Request.NonRepeaters ?? 0)), $requested.Count)
            $repetitions = [Math]::Max(0, [int]($Request.MaxRepetitions ?? 0))
            return $bindings.Count -le ($nonRepeaters + $repetitions * ($requested.Count - $nonRepeaters))
        }
    }
    return $true
}

function Read-SnmpReportName {
    # Only the first OID is needed to classify a diagnostic. Bound the work before decoding it.
    param ($Header, [switch]$Discovery)

    if ($Header.VarbindsOffset -eq $Header.VarbindsEnd) {
        return 'an empty report'
    }
    $pair = Read-SnmpBerHeader -Data $Header.Source -Offset $Header.VarbindsOffset -Limit $Header.VarbindsEnd -Tag 0x30 -What 'report varbind'
    $pairEnd = $pair[1] + $pair[2]
    $oid = Read-SnmpBerHeader -Data $Header.Source -Offset $pair[1] -Limit $pairEnd -Tag 0x06 -What 'report OID'
    if ($oid[2] -gt 32) {
        return 'an unrecognized report'
    }
    $name = ConvertFrom-SnmpBerOid -Data $Header.Source -Start $oid[1] -Length $oid[2]
    if ($Discovery) {
        # A discovery Report carries one USM statistics counter. Validate its field without
        # constructing any varbind values from the unauthenticated PDU.
        $counter = Read-SnmpBerHeader -Data $Header.Source -Offset ($oid[1] + $oid[2]) -Limit $pairEnd -Tag 0x41 -What 'discovery counter'
        if ($pairEnd -ne $Header.VarbindsEnd -or $counter[1] + $counter[2] -ne $pairEnd -or
            $counter[2] -lt 1 -or $counter[2] -gt 5 -or
            ($counter[2] -eq 5 -and $Header.Source[$counter[1]] -ne 0)) {
            throw 'Malformed SNMPv3 discovery report counter.'
        }
    }
    return ($script:SnmpUsmReports[$name] ?? $name)
}

function Read-SnmpExchangeReply {
    <#
    Decides what one datagram from the agent means for the pending requests. Returns $null to
    ignore it (the request stays pending), or an object with Entry and Action:
      Complete  - Pdu answers the request
      Resend    - resend the request with a fresh msgID (authenticated time resync, or engine
                  rediscovery on a noAuthNoPriv session)
      Hint      - an unauthenticated Report; kept only to explain a later timeout
      Fail      - Message is an authoritative error

    Order of checks: correlate (community or msgID) -> authenticate (engine, user, MAC,
    freshness) -> decrypt -> PDU type, security level, identity, context, request-id -> decode
    varbinds -> binding shape. The first Report OID may be read for a timeout diagnostic.
    #>
    param ([hashtable]$Session, [byte[]]$Data, [hashtable]$Pending)

    $message = ConvertFrom-SnmpMessage -Data $Data -Envelope
    if ($message.Version -ne $Session.Version) {
        return $null
    }

    if ($Session.Version -ne 3) {
        if (-not (Test-SnmpBytesEqual $message.CommunityBytes $Session.CommunityBytes)) {
            return $null
        }
        $header = $message.Pdu
        $entry = $Pending[[int]$header.RequestId]
        # Reports are an SNMPv3 mechanism; only a Response answers a community request.
        if ($null -eq $entry -or $header.PduType -ne $script:SnmpPduTypes.Response) {
            return $null
        }
        $pdu = Complete-SnmpPdu $header
        if (-not (Test-SnmpResponseShape -Request $entry.Request -Pdu $pdu)) {
            return $null
        }
        return [PSCustomObject]@{ Entry = $entry; Action = 'Complete'; Pdu = $pdu }
    }

    $msgId = [int]$message.MsgId
    $entry = $Pending[$msgId]
    if ($null -eq $entry) {
        return $null
    }
    $auth = ($message.Flags -band 0x01) -ne 0
    $priv = ($message.Flags -band 0x02) -ne 0
    $currentAttempt = $msgId -eq [int]$entry.Key
    if ($priv -and -not $auth) {
        return $null
    }
    $sameEngine = $null -ne $Session.EngineId -and (Test-SnmpBytesEqual $message.EngineId $Session.EngineId)
    $sameUser = Test-SnmpBytesEqual $message.UserNameBytes $Session.UserNameBytes

    if ($auth) {
        if (-not ($sameEngine -and $sameUser)) {
            return $null
        }
        if (-not (Test-SnmpV3Mac -Session $Session -Data $Data -Message $message)) {
            return $null
        }
        $attemptClock = $Session.ClockVersion
        if ($null -ne $entry.AttemptClocks) {
            $attemptClock = $entry.AttemptClocks[$msgId]
        }
        $sameClock = $attemptClock -eq $Session.ClockVersion
        if (-not (Test-SnmpV3Timeliness -Session $Session -Boots $message.EngineBoots -Time $message.EngineTime)) {
            $header = $message.ScopedPdu.Pdu
            if ($sameClock -and -not $priv -and $header.PduType -eq $script:SnmpPduTypes.Report -and
                (Read-SnmpReportName $header) -eq 'notInTimeWindows') {
                $target = "$($Session.ComputerName):$($Session.Endpoint.Port)"
                return [PSCustomObject]@{
                    Entry = $entry
                    Action = 'Fail'
                    Message = "$target sent an authenticated SNMPv3 time-window Report outside the trusted window. Check the agent clock and engineBoots."
                }
            }
            Write-Verbose 'Ignoring an authenticated SNMPv3 message outside the time window.'
            return $null
        }
        $scoped = if ($priv) { Get-SnmpV3DecryptedScopedPdu -Session $Session -Message $message -HeaderOnly } else { $message.ScopedPdu }
    } else {
        $scoped = $message.ScopedPdu
    }
    if ($null -eq $scoped) {
        return $null
    }
    $header = $scoped.Pdu

    if ($header.PduType -eq $script:SnmpPduTypes.Report) {
        if (-not $auth -and -not $currentAttempt) {
            return $null
        }
        if (-not $auth -and $Session.SecurityLevel -ne 'NoAuthNoPriv') {
            return [PSCustomObject]@{ Entry = $entry; Action = 'Hint'; Hint = (Read-SnmpReportName $header) }
        }
        $bindings = @((Complete-SnmpPdu $header).Varbinds)
        $report = if ($bindings.Count -gt 0) { $script:SnmpUsmReports[$bindings[0].Oid] ?? $bindings[0].Oid } else { 'an empty report' }

        if ($auth) {
            # Authenticated for this engine and user (an authNoPriv Report may answer an authPriv
            # request), so it can be acted on.
            if ($report -eq 'notInTimeWindows') {
                # A late Report can also cover a pending request that has not used the correction.
                if ($null -ne $entry.AttemptClocks -and $entry.AttemptClocks[$entry.Key] -gt $attemptClock) {
                    return $null
                }
                if ($sameClock) {
                    Update-SnmpV3Clock -Session $Session -Boots $message.EngineBoots -Time $message.EngineTime -Resynchronize
                }
                return [PSCustomObject]@{ Entry = $entry; Action = 'Resend' }
            }
            return [PSCustomObject]@{ Entry = $entry; Action = 'Fail'; Message = (Get-SnmpReportMessage -Session $Session -Report $report) }
        }

        # noAuthNoPriv sessions have no authenticated engine to preserve.
        if ($report -eq 'unknownEngineIDs' -and $message.EngineId.Length -ge 5) {
            Set-SnmpV3Engine -Session $Session -EngineId $message.EngineId -Boots $message.EngineBoots -Time $message.EngineTime
            return [PSCustomObject]@{ Entry = $entry; Action = 'Resend' }
        }
        return [PSCustomObject]@{ Entry = $entry; Action = 'Fail'; Message = (Get-SnmpReportMessage -Session $Session -Report $report) }
    }

    if ($header.PduType -ne $script:SnmpPduTypes.Response) {
        return $null
    }
    $level = if ($priv) { 'AuthPriv' } elseif ($auth) { 'AuthNoPriv' } else { 'NoAuthNoPriv' }
    if ($level -ne $Session.SecurityLevel -or -not $sameEngine -or -not $sameUser) {
        return $null
    }
    if (-not (Test-SnmpBytesEqual $scoped.ContextEngineId $Session.EngineId) -or
        -not (Test-SnmpBytesEqual $scoped.ContextNameBytes $Session.ContextBytes)) {
        return $null
    }
    if ([int]$header.RequestId -ne [int]$entry.RequestId) {
        return $null
    }
    $pdu = Complete-SnmpPdu $header
    if (-not (Test-SnmpResponseShape -Request $entry.Request -Pdu $pdu)) {
        return $null
    }
    if ($auth) {
        Update-SnmpV3Clock -Session $Session -Boots $message.EngineBoots -Time $message.EngineTime
    }
    return [PSCustomObject]@{ Entry = $entry; Action = 'Complete'; Pdu = $pdu }
}

function Find-SnmpV3Engine {
    # RFC 3414 §4 discovery: an empty noAuthNoPriv request should draw a usmStatsUnknownEngineIDs
    # Report naming the agent's engine. Match any attempt ID sent in this discovery exchange.
    # The boots and time stay provisional until an authenticated reply.
    param ([hashtable]$Session, [hashtable]$Deadline)

    $sent = [System.Collections.Generic.HashSet[int]]::new()
    for ($attempt = 0; $attempt -le $Session.Retries; $attempt++) {
        $Session.StopToken.ThrowIfCancellationRequested()
        if ($null -ne $Deadline -and $Session.Clock.ElapsedMilliseconds -ge $Deadline.AtMs) {
            throw $Deadline.Message
        }
        $id = New-SnmpRequestId -Session $Session
        [void]$sent.Add($id)
        $pdu = ConvertTo-SnmpPduBytes -PduType $script:SnmpPduTypes.Get -RequestId $id -Varbinds @()
        Send-SnmpDatagram -Session $Session -Bytes (ConvertTo-SnmpV3Message -Session $Session -MsgId $id -Pdu $pdu -Discovery)

        $attemptEndsAt = $Session.Clock.ElapsedMilliseconds + $Session.TimeoutMs
        if ($null -ne $Deadline) {
            $attemptEndsAt = [Math]::Min($attemptEndsAt, $Deadline.AtMs)
        }
        while ($Session.Clock.ElapsedMilliseconds -lt $attemptEndsAt) {
            $data = Receive-SnmpDatagram -Session $Session -TimeoutMs ($attemptEndsAt - $Session.Clock.ElapsedMilliseconds)
            if ($null -ne $Deadline -and $Session.Clock.ElapsedMilliseconds -ge $Deadline.AtMs) {
                throw $Deadline.Message
            }
            if ($null -eq $data) {
                break
            }
            try {
                $message = ConvertFrom-SnmpMessage -Data $data -Envelope
                if ($message.Version -ne 3 -or -not $sent.Contains([int]$message.MsgId) -or ($message.Flags -band 0x03) -ne 0 -or
                    $null -eq $message.ScopedPdu -or $message.ScopedPdu.Pdu.PduType -ne $script:SnmpPduTypes.Report -or
                    $message.EngineId.Length -lt 5) {
                    continue
                }
                if ((Read-SnmpReportName -Header $message.ScopedPdu.Pdu -Discovery) -eq 'unknownEngineIDs') {
                    return [PSCustomObject]@{ EngineId = $message.EngineId; Boots = $message.EngineBoots; Time = $message.EngineTime }
                }
            }
            catch {
                Write-Verbose "Ignoring SNMP datagram during engine discovery: $($_.Exception.Message)"
            }
        }
    }
    if ($null -ne $Deadline -and $Session.Clock.ElapsedMilliseconds -ge $Deadline.AtMs) {
        throw $Deadline.Message
    }
    throw [System.TimeoutException]::new("No SNMPv3 response from $($Session.ComputerName):$($Session.Endpoint.Port) (engine discovery timed out).")
}

function Initialize-SnmpV3Engine {
    param ([hashtable]$Session, [hashtable]$Deadline)

    $engine = Find-SnmpV3Engine -Session $Session -Deadline $Deadline
    Set-SnmpV3Engine -Session $Session -EngineId $engine.EngineId -Boots $engine.Boots -Time $engine.Time
}

function Invoke-SnmpExchange {
    param ([hashtable]$Session, [object[]]$Requests, [hashtable]$Deadline)

    if ($Session.Version -eq 3 -and $null -eq $Session.EngineId) {
        Initialize-SnmpV3Engine -Session $Session -Deadline $Deadline
    }

    try {
        return , (Invoke-SnmpExchangeCore -Session $Session -Requests $Requests -Deadline $Deadline)
    }
    catch [System.TimeoutException] {
        if ($Session.Version -ne 3 -or $Session.SecurityLevel -eq 'NoAuthNoPriv' -or $Session.TimeTrusted -or $Session.RediscoveryAttempted) {
            throw
        }
        $initialTimeout = $_
        $Session.RediscoveryAttempted = $true
        try {
            $engine = Find-SnmpV3Engine -Session $Session -Deadline $Deadline
        }
        catch [System.TimeoutException] {
            throw $initialTimeout
        }
        if (Test-SnmpBytesEqual $engine.EngineId $Session.EngineId) {
            throw $initialTimeout
        }

        # The candidate shares the socket and master keys. It owns only its localized keys.
        $candidate = $Session.Clone()
        $candidate.AuthKey = $null
        $candidate.PrivKey = $null
        try {
            Set-SnmpV3Engine -Session $candidate -EngineId $engine.EngineId -Boots $engine.Boots -Time $engine.Time
            try {
                $responses = Invoke-SnmpExchangeCore -Session $candidate -Requests $Requests -Deadline $Deadline
            }
            catch [System.TimeoutException] {
                $detail = $_.Exception.Message
                if (-not $detail.EndsWith($script:SnmpNewSessionAdvice, [StringComparison]::Ordinal)) {
                    throw [System.TimeoutException]::new($detail + $script:SnmpNewSessionAdvice, $_.Exception)
                }
                throw
            }
            if (-not $candidate.TimeTrusted) {
                throw $initialTimeout
            }
            Clear-SnmpBytes $Session.AuthKey
            Clear-SnmpBytes $Session.PrivKey
            foreach ($name in 'EngineId', 'EngineBoots', 'EngineTime', 'LatestReceivedEngineTime', 'EngineTimeSyncedAt',
                'TimeTrusted', 'ClockVersion', 'AuthKey', 'PrivKey') {
                $Session[$name] = $candidate[$name]
            }
            $candidate.AuthKey = $null
            $candidate.PrivKey = $null
            return , $responses
        }
        finally {
            # Retire the candidate's request IDs even when verification fails.
            $Session.NextId = $candidate.NextId
            Clear-SnmpBytes $candidate.AuthKey
            Clear-SnmpBytes $candidate.PrivKey
        }
    }
}

function Invoke-SnmpExchangeCore {
    # Pipeline up to $Session.Window requests with a fresh msgID per attempt. Each logical
    # request keeps its PDU request-id and accepts replies for all of its active attempt IDs.
    param ([hashtable]$Session, [object[]]$Requests, [hashtable]$Deadline)

    $count = $Requests.Count
    $results = [object[]]::new($count)
    $pending = @{}
    $active = [System.Collections.Generic.List[hashtable]]::new()
    $next = 0
    $completed = 0

    $send = {
        param ([hashtable]$Entry)
        $Session.StopToken.ThrowIfCancellationRequested()
        if ($null -ne $Deadline -and $Session.Clock.ElapsedMilliseconds -ge $Deadline.AtMs) {
            throw $Deadline.Message
        }
        $msgId = if ($Session.Version -eq 3) { New-SnmpRequestId -Session $Session } else { $Entry.RequestId }
        $bytes = ConvertTo-SnmpRequestMessage -Session $Session -Request $Entry.Request -RequestId $Entry.RequestId -MsgId $msgId
        if (-not $pending.ContainsKey($msgId)) {
            $Entry.AttemptClocks[$msgId] = $Session.ClockVersion
            $pending[$msgId] = $Entry
        }
        $Entry.Key = $msgId
        $Entry.DeadlineMs = $Session.Clock.ElapsedMilliseconds + $Session.TimeoutMs
        Send-SnmpDatagram -Session $Session -Bytes $bytes
    }

    while ($completed -lt $count) {
        while ($active.Count -lt $Session.Window -and $next -lt $count) {
            $entry = @{
                Index      = $next
                Request    = $Requests[$next]
                RequestId  = New-SnmpRequestId -Session $Session
                Key        = $null
                AttemptClocks = @{}
                Attempts   = 1
                Reports    = 0
                Hint       = $null
                DeadlineMs = 0
            }
            $active.Add($entry)
            & $send $entry
            $next++
        }

        $nearest = [long](($active | ForEach-Object { $_.DeadlineMs } | Measure-Object -Minimum).Minimum)
        if ($null -ne $Deadline) {
            $nearest = [Math]::Min($nearest, $Deadline.AtMs)
        }
        $data = Receive-SnmpDatagram -Session $Session -TimeoutMs ($nearest - $Session.Clock.ElapsedMilliseconds)
        if ($null -ne $Deadline -and $Session.Clock.ElapsedMilliseconds -ge $Deadline.AtMs) {
            throw $Deadline.Message
        }
        if ($null -ne $data) {
            $reply = $null
            try {
                $reply = Read-SnmpExchangeReply -Session $Session -Data $data -Pending $pending
            }
            catch {
                Write-Verbose "Ignoring SNMP datagram: $($_.Exception.Message)"
            }

            if ($null -ne $reply) {
                $entry = $reply.Entry
                switch ($reply.Action) {
                    'Complete' {
                        $results[$entry.Index] = $reply.Pdu
                        foreach ($key in $entry.AttemptClocks.Keys) {
                            $pending.Remove($key)
                        }
                        [void]$active.Remove($entry)
                        $completed++
                    }
                    'Resend' {
                        $entry.Reports++
                        if ($entry.Reports -gt 3) {
                            throw "SNMPv3 agent $($Session.ComputerName) keeps rejecting requests (time window / engine ID never converged)."
                        }
                        & $send $entry
                    }
                    'Hint' {
                        $entry.Hint = $reply.Hint
                    }
                    'Fail' {
                        throw $reply.Message
                    }
                }
            }
        }

        $Session.StopToken.ThrowIfCancellationRequested()
        $now = $Session.Clock.ElapsedMilliseconds
        foreach ($entry in @($active)) {
            if ($now -lt $entry.DeadlineMs) {
                continue
            }
            if ($entry.Attempts -gt $Session.Retries) {
                throw [System.TimeoutException]::new((Get-SnmpTimeoutMessage -Session $Session -Entry $entry))
            }
            $entry.Attempts++
            & $send $entry
        }
    }

    return , $results
}

function Get-SnmpErrorName {
    param ([int]$Status)

    if ($Status -ge 0 -and $Status -lt $script:SnmpErrorNames.Count) {
        return $script:SnmpErrorNames[$Status]
    }
    return "error $Status"
}

function Invoke-SnmpGet {
    # Fetches many OIDs, batching varbinds per request. Returns a hashtable of OID -> varbind.
    # Each successful batch has already been checked to contain exactly its requested OIDs.
    param ([hashtable]$Session, [string[]]$Oid, [hashtable]$Deadline)

    $results = @{}
    $queue = [System.Collections.Generic.List[object]]::new()
    $size = [Math]::Max(1, $Session.MaxVarbinds)
    for ($i = 0; $i -lt $Oid.Count; $i += $size) {
        $last = [Math]::Min($i + $size, $Oid.Count) - 1
        $queue.Add([string[]]@($Oid[$i..$last]))
    }

    while ($queue.Count -gt 0) {
        $batches = $queue.ToArray()
        $queue.Clear()
        $requests = foreach ($batch in $batches) {
            @{ PduType = $script:SnmpPduTypes.Get; Oids = $batch }
        }
        $responses = Invoke-SnmpExchange -Session $Session -Requests @($requests) -Deadline $Deadline

        for ($i = 0; $i -lt $batches.Count; $i++) {
            $batch = $batches[$i]
            $pdu = $responses[$i]
            switch ($pdu.ErrorStatus) {
                0 {
                    foreach ($varbind in $pdu.Varbinds) {
                        $results[$varbind.Oid] = $varbind
                    }
                }
                1 {
                    if ($batch.Count -le 1) {
                        throw "SNMP agent $($Session.ComputerName) reported tooBig for a single varbind."
                    }
                    $half = [int][Math]::Floor($batch.Count / 2)
                    $Session.MaxVarbinds = [Math]::Max(1, $half)
                    $queue.Add([string[]]@($batch[0..($half - 1)]))
                    $queue.Add([string[]]@($batch[$half..($batch.Count - 1)]))
                }
                2 {
                    # SNMPv1 fails the whole request for one missing OID; drop it and retry the rest.
                    $bad = $pdu.ErrorIndex - 1
                    if ($bad -lt 0 -or $bad -ge $batch.Count) {
                        throw "SNMP agent $($Session.ComputerName) returned noSuchName without a valid error index."
                    }
                    $results[$batch[$bad]] = [PSCustomObject]@{ Oid = $batch[$bad]; Type = 'NoSuchName'; Value = $null }
                    $rest = @(for ($j = 0; $j -lt $batch.Count; $j++) { if ($j -ne $bad) { $batch[$j] } })
                    if ($rest.Count -gt 0) {
                        $queue.Add([string[]]$rest)
                    }
                }
                default {
                    throw "SNMP agent $($Session.ComputerName) returned error '$(Get-SnmpErrorName $pdu.ErrorStatus)'."
                }
            }
        }
    }

    return $results
}

function ConvertTo-SnmpOidArcs {
    param ([string]$Oid)

    return , [uint64[]]($Oid.TrimStart('.').Split('.'))
}

function Compare-SnmpOid {
    # Numeric (not string) OID order: -1, 0 or 1.
    param ([uint64[]]$Left, [uint64[]]$Right)

    $shared = [Math]::Min($Left.Count, $Right.Count)
    for ($i = 0; $i -lt $shared; $i++) {
        if ($Left[$i] -lt $Right[$i]) { return -1 }
        if ($Left[$i] -gt $Right[$i]) { return 1 }
    }
    return $Left.Count.CompareTo($Right.Count)
}

function Invoke-SnmpWalk {
    # Check each column's limits and the shared inventory budget before retaining a page.
    param ([hashtable]$Session, [string]$RootOid, [string]$Name, [hashtable]$Budget)

    $root = $RootOid.TrimStart('.')
    $label = if ($Name) { "$Name ($root)" } else { $root }
    $rootArcs = ConvertTo-SnmpOidArcs $root
    $limits = $Session.WalkLimits ?? @{ Seconds = 60; Rows = 50000; Bytes = 16MB }
    $deadline = @{
        AtMs    = $Session.Clock.ElapsedMilliseconds + [long][Math]::Ceiling($limits.Seconds * 1000)
        Message = "SNMP walk of $label on $($Session.ComputerName) exceeded its $($limits.Seconds)-second limit; the table is incomplete."
    }
    if ($null -ne $Budget -and $Budget.Deadline.AtMs -le $deadline.AtMs) {
        $deadline = $Budget.Deadline
    }
    $results = [System.Collections.Generic.List[object]]::new()
    $retainedBytes = 0L
    $current = $root
    $lastArcs = $rootArcs

    while ($true) {
        $request = if ($Session.Version -eq 0) {
            @{ PduType = $script:SnmpPduTypes.GetNext; Oids = @($current) }
        } else {
            @{ PduType = $script:SnmpPduTypes.GetBulk; Oids = @($current); NonRepeaters = 0; MaxRepetitions = $Session.MaxRepetitions }
        }
        $pdu = (Invoke-SnmpExchange -Session $Session -Requests @($request) -Deadline $deadline)[0]

        if ($Session.Version -eq 0 -and $pdu.ErrorStatus -eq 2) {
            break
        }
        if ($pdu.ErrorStatus -eq 1 -and $Session.Version -ne 0 -and $Session.MaxRepetitions -gt 1) {
            $Session.MaxRepetitions = [Math]::Max(1, [int][Math]::Floor($Session.MaxRepetitions / 2))
            continue
        }
        if ($pdu.ErrorStatus -ne 0) {
            throw "SNMP agent $($Session.ComputerName) returned error '$(Get-SnmpErrorName $pdu.ErrorStatus)' walking $label."
        }
        if ($pdu.Varbinds.Count -eq 0) {
            throw "SNMP agent $($Session.ComputerName) returned an empty page walking $label; the table is incomplete."
        }

        $batch = [System.Collections.Generic.List[object]]::new()
        $batchBytes = 0L
        $finished = $false
        foreach ($varbind in $pdu.Varbinds) {
            if ($varbind.Type -in 'EndOfMibView', 'NoSuchObject', 'NoSuchInstance') {
                $finished = $true
                break
            }
            $arcs = ConvertTo-SnmpOidArcs $varbind.Oid
            $prefix = [uint64[]]($arcs[0..($rootArcs.Count - 1)])
            $inSubtree = $arcs.Count -gt $rootArcs.Count -and (Compare-SnmpOid $prefix $rootArcs) -eq 0
            if (-not $inSubtree) {
                $finished = $true
                break
            }
            if ((Compare-SnmpOid $arcs $lastArcs) -le 0) {
                throw "SNMP agent $($Session.ComputerName) returned $($varbind.Oid) out of order while walking $label; the table is incomplete."
            }
            $lastArcs = $arcs
            $valueBytes = if ($varbind.Value -is [byte[]]) { $varbind.Value.Length } else { 16 }
            $batchBytes += 2 * $varbind.Oid.Length + $valueBytes + 64
            $batch.Add($varbind)
        }

        # Report aggregate exhaustion even if this optional column also exceeded its own limit.
        if ($null -ne $Budget) {
            $rows = $Budget.Rows + $batch.Count
            $bytes = $Budget.Bytes + $batchBytes
            if ($rows -gt $Budget.Limits.Rows -or $bytes -gt $Budget.Limits.Bytes) {
                $Budget.Exhausted = $true
                $limit = if ($rows -gt $Budget.Limits.Rows) { "$($Budget.Limits.Rows)-row" } else { "$($Budget.Limits.Bytes)-byte" }
                throw "SNMP inventory on $($Session.ComputerName) exceeded its $limit limit walking $label; the inventory is incomplete."
            }
        }
        if ($results.Count + $batch.Count -gt $limits.Rows) {
            throw "SNMP walk of $label on $($Session.ComputerName) exceeded its $($limits.Rows)-row limit; the table is incomplete."
        }
        if ($retainedBytes + $batchBytes -gt $limits.Bytes) {
            throw "SNMP walk of $label on $($Session.ComputerName) exceeded its $($limits.Bytes)-byte limit; the table is incomplete."
        }
        if ($Session.Clock.ElapsedMilliseconds -ge $deadline.AtMs) {
            throw $deadline.Message
        }
        if ($null -ne $Budget) {
            $Budget.Rows = $rows
            $Budget.Bytes = $bytes
        }
        $results.AddRange($batch)
        $retainedBytes += $batchBytes
        if ($finished) {
            break
        }
        $current = $batch[$batch.Count - 1].Oid
    }

    return , $results.ToArray()
}
