#region SNMP server
function ConvertFrom-SnmpServerRecord {
    param ([Text.Json.JsonElement]$Record)

    if ($Record.ValueKind -ne 'Object') { throw 'Each OID record must be an object.' }
    $row = @{}
    foreach ($field in $Record.EnumerateObject()) {
        if ($field.Name -notin 'Oid','Type','Value','Hex' -or $row.ContainsKey($field.Name)) {
            throw 'Use Oid, Type and either Value or Hex. Include each field only once.'
        }
        if ($field.Value.ValueKind -eq 'String') { $row[$field.Name] = $field.Value.GetString() }
        elseif ($field.Name -eq 'Value' -and $field.Value.ValueKind -eq 'Number') { $row.Value = $field.Value.GetRawText() }
        else { throw 'Use strings for Oid, Type and Hex, and a string or number for Value.' }
    }
    $row
}

function Read-SnmpServerObjects {
    param ([string]$Json, [switch]$Validate, [switch]$Single,
        [Threading.CancellationToken]$StopToken = [Threading.CancellationToken]::None)

    $seen = if ($Validate -and !$Single) { ,([Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)) }

    # Preserve integer precision and literal strings (including ISO timestamps).
    try { $document = [Text.Json.JsonDocument]::Parse($Json, [Text.Json.JsonDocumentOptions]@{ MaxDepth = 3 }) }
    catch { throw 'Enter valid JSON for the OID records.' }
    try {
        if ($Single) {
            $items = ,$document.RootElement
        } else {
            if ($document.RootElement.ValueKind -ne 'Array') { throw 'Enter a JSON array of OID records.' }
            $items = $document.RootElement.EnumerateArray()
        }
        $index = 0
        foreach ($item in $items) {
            $index++
            if (!$Validate) {
                ConvertFrom-SnmpServerRecord $item
                continue
            }
            $StopToken.ThrowIfCancellationRequested()
            try { $row = ConvertFrom-SnmpServerRecord $item }
            catch {
                @{ record = $index; field = 'Record'; message = $_.Exception.Message }
                continue
            }
            foreach ($issue in @(Test-SnmpServerRecord $row $seen)) {
                $issue.record = $index
                $issue
            }
        }
    } finally { $document.Dispose() }
}

function Resolve-SnmpServerOid {
    param ([string]$Oid)

    $message = 'Invalid OID. Enter 2 to 128 dotted numbers. Start with 0, 1 or 2. After 0 or 1, use 0 to 39.'
    if ($Oid -notmatch '\A\.?[0-2](?:\.[0-9]{1,10}){1,127}\z') { throw $message }
    try { [uint32[]]$arcs = $Oid.TrimStart('.').Split('.') }
    catch { throw 'Invalid OID. Keep each number at or below 4294967295.' }
    if ($arcs[0] -lt 2 -and $arcs[1] -gt 39) { throw $message }
    $arcs -join '.'
}

function Get-SnmpServerTypeTag {
    param ([string]$Type)

    if (!$script:SnmpTypeTags.ContainsKey($Type) -or $Type -eq 'Sequence') {
        throw 'Choose a supported SNMP type such as OctetString or Integer.'
    }
    $script:SnmpTypeTags[$Type]
}

$script:SnmpServerFaultsMessage = 'Faults mode is on. Invalid values are served as entered so you can test how clients handle them.'

function ConvertTo-SnmpServerValue {
    param ([hashtable]$Row, [ref]$Fault)

    $type = [string]$Row.Type
    $tag = Get-SnmpServerTypeTag $type
    if (([string]$Row.Value).Length -gt 7500) { throw 'Shorten the value to 7500 characters.' }
    if (([string]$Row.Hex).Length -gt 22500) { throw 'Shorten Hex to 22500 characters.' }
    if ($Row.ContainsKey('Hex')) {
        $hex = [string]$Row.Hex -replace '\s',''
        if ($Row.ContainsKey('Value') -or $hex -notmatch '\A(?:[0-9a-f]{2})*\z') {
            throw 'Enter pairs of hex digits in Hex, and remove Value.'
        }
        $bytes = [byte[]]::new($hex.Length / 2)
        for ($i = 0; $i -lt $bytes.Length; $i++) { $bytes[$i] = [Convert]::ToByte($hex.Substring(2 * $i, 2), 16) }
        if ($type -notin 'OctetString','Opaque') {
            $message = "Enter valid $type content bytes in Hex."
            try {
                $null = ConvertFrom-SnmpBerValue $bytes $tag 0 $bytes.Length
            } catch {
                $Fault.Value = $message
            }
            # The reader tolerates missing sign octets on unsigned values. The server
            # requires nonnegative, minimally encoded BER integers in regular mode.
            if ($bytes.Length -and $type -in 'Integer','Counter32','Gauge32','TimeTicks','Counter64') {
                $negative = $bytes[0] -band 0x80
                $redundantSign = $bytes.Length -gt 1 -and (
                    ($bytes[0] -eq 0 -and !($bytes[1] -band 0x80)) -or
                    ($bytes[0] -eq 255 -and ($bytes[1] -band 0x80)))
                if ($redundantSign -or ($type -ne 'Integer' -and $negative)) { $Fault.Value = $message }
            }
        }
        return ,(ConvertTo-SnmpBerTlv -Tag $tag -Content $bytes)
    }

    $empty = $type -in 'Null','NoSuchObject','NoSuchInstance','EndOfMibView'
    if (!$empty -and !$Row.ContainsKey('Value')) { throw 'Add a Value or Hex field.' }
    $value = [string]$Row.Value
    if ($type -in 'Integer','Counter32','Gauge32','TimeTicks','Counter64') {
        $low = if ($type -eq 'Integer') { [int]::MinValue } else { 0 }
        $high = switch ($type) {
            Integer { [int]::MaxValue }
            Counter64 { [uint64]::MaxValue }
            default { [uint32]::MaxValue }
        }
        $message = "$type needs a whole number from $low to $high."
        if ($value -match '\A[+-]?[0-9]+\z') {
            $number = [bigint]::Parse($value, [cultureinfo]::InvariantCulture)
            if ($number -lt $low -or $number -gt $high) {
                $Fault.Value = $message
            }
            return ,(ConvertTo-SnmpBerIntegerTlv -Tag $tag -Value $number)
        }
    } elseif ($type -eq 'ObjectIdentifier') {
        $resolved = try { Resolve-SnmpServerOid $value } catch {
            $message = $_.Exception.Message
            $null
        }
        if ($resolved) { return ,(ConvertTo-SnmpBerOidTlv $resolved) }
    } elseif ($type -eq 'IpAddress') {
        $ip = $null
        if ([ipaddress]::TryParse($value, [ref]$ip) -and $ip.AddressFamily -eq 'InterNetwork' -and $ip.ToString() -ceq $value) {
            return ,(ConvertTo-SnmpValueTlv $type $value)
        }
        $message = 'IpAddress needs a dotted IPv4 address such as 192.0.2.1.'
    } elseif ($type -in 'OctetString','Opaque' -or ($empty -and !$value.Length)) {
        return ,(ConvertTo-SnmpBerTlv -Tag $tag -Content ([Text.Encoding]::UTF8.GetBytes($value)))
    } else {
        $message = "$type needs an empty value."
    }
    $Fault.Value = $message
    return ,(ConvertTo-SnmpBerTlv -Tag $tag -Content ([Text.Encoding]::UTF8.GetBytes($value)))
}

function Test-SnmpServerRecord {
    param ([hashtable]$Row, [Collections.Generic.HashSet[string]]$Seen)

    $oid = ''
    try { $oid = Resolve-SnmpServerOid $Row.Oid } catch {
        @{ field = 'Oid'; message = $_.Exception.Message }
    }
    if ($oid -and $null -ne $Seen -and !$Seen.Add($oid)) {
        @{ field = 'Oid'; message = "Duplicate OID $oid." }
    }
    try { $null = Get-SnmpServerTypeTag $Row.Type }
    catch {
        @{ field = 'Type'; message = $_.Exception.Message }
        return
    }
    $field = if ($Row.ContainsKey('Hex')) { 'Hex' } else { 'Value' }
    $fault = $null
    try {
        $value = ConvertTo-SnmpServerValue $Row -Fault ([ref]$fault)
        if ($oid) { $null = Join-SnmpServerRecordBytes $oid $value }
        if ($fault) { @{ field = $field; message = $fault; advisory = $true } }
    } catch {
        @{ field = $field; message = $_.Exception.Message }
    }
}

function Join-SnmpServerRecordBytes {
    param ([string]$Oid, [byte[]]$Value)

    $pair = Join-SnmpBytes (ConvertTo-SnmpBerOidTlv $Oid) $Value
    if ($pair.Length -gt 7800) { throw "$Oid is too large for a response. Shorten the value." }
    return ,$pair
}

function Get-SnmpServerHostObjects {
    # Use the same local sources as Get-NetworkHostInfo without collecting routes, DNS or leases.
    param ([long]$ElapsedMs)

    $add = { param ($Oid, $Type, $Value) @{ Oid = $Oid; Type = $Type; Value = $Value } }
    & $add $script:IfMib.SysName OctetString ([Net.Dns]::GetHostName())
    & $add $script:IfMib.SysDescr OctetString ([Runtime.InteropServices.RuntimeInformation]::OSDescription)
    & $add $script:IfMib.SysUpTime TimeTicks ([long][Math]::Floor($ElapsedMs / 10) % 4294967296)
    $seen = [Collections.Generic.HashSet[int]]::new()
    foreach ($nic in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        $index = try { $nic.GetIPProperties().GetIPv4Properties().Index } catch { $null }
        if (!$index) { $index = try { $nic.GetIPProperties().GetIPv6Properties().Index } catch { $null } }
        if (!$index -or !$seen.Add($index)) { continue }
        & $add "1.3.6.1.2.1.2.2.1.1.$index" Integer $index
        & $add "$($script:IfMib.IfName).$index" OctetString $nic.Name
        & $add "$($script:IfMib.IfDescr).$index" OctetString $nic.Description
        & $add "$($script:IfMib.IfType).$index" Integer ([int]$nic.NetworkInterfaceType)
        & $add "$($script:IfMib.IfOper).$index" Integer ([int]$nic.OperationalStatus)
        $speed = try { $nic.Speed } catch { 0 }
        if ($speed -gt 0) {
            & $add "$($script:IfMib.IfSpeed).$index" Gauge32 ([Math]::Min([long][uint32]::MaxValue, $speed))
            & $add "$($script:IfMib.IfHighSpeed).$index" Gauge32 ([long]($speed / 1e6))
        }
        $stats = try { $nic.GetIPStatistics() } catch { continue }
        $fields = @{
            InOctets = 'BytesReceived'; OutOctets = 'BytesSent'
            InErrors = 'IncomingPacketsWithErrors'; OutErrors = 'OutgoingPacketsWithErrors'
            InDiscards = 'IncomingPacketsDiscarded'; OutDiscards = 'OutgoingPacketsDiscarded'
        }
        foreach ($field in $fields.Keys) {
            $value = try { $stats.($fields[$field]) } catch { $null }
            if ($null -eq $value -or $value -lt 0) { continue }
            & $add "$($script:IfMib[$field]).$index" Counter32 ($value % 4294967296)
            if ($field.EndsWith('Octets')) { & $add "$($script:IfMib["HC$field"]).$index" Counter64 $value }
        }
    }
    & $add '1.3.6.1.2.1.2.1.0' Integer $seen.Count
}

function New-SnmpServerV3Report {
    param ($Session, $Request, [int]$Code)

    if (!($Request.Flags -band 4)) { return }
    $Session.Reports[$Code] = ($Session.Reports[$Code] + 1L) % 4294967296
    $binding = @{ Oid = "1.3.6.1.6.3.15.1.1.$Code.0"; Type = 'Counter32'; Value = $Session.Reports[$Code] }
    $report = ConvertTo-SnmpPduBytes -PduType $script:SnmpPduTypes.Report -RequestId $Request.Pdu.RequestId -Varbinds $binding
    $level = if ($Code -eq 2) { 'AuthNoPriv' } else { 'NoAuthNoPriv' }
    return ,(ConvertTo-SnmpV3Message -Session $Session -MsgId $Request.MsgId -Pdu $report -SecurityLevel $level -UserName $Request.UserName -Reportable $false -MaxSize 8192)
}

function Read-SnmpServerV3Request {
    # A report is sent only for reportable messages. Successful requests return
    # a scoped header, leaving the varbinds untouched until after authentication.
    param ($Session, $Request, [byte[]]$Data)

    if ($Request.Flags -band 0xF8) { return }
    if (!(Test-SnmpBytesEqual $Request.EngineId $Session.EngineId)) {
        return New-SnmpServerV3Report $Session $Request 4
    }
    if (!(Test-SnmpBytesEqual $Request.UserNameBytes $Session.UserNameBytes)) {
        return New-SnmpServerV3Report $Session $Request 3
    }
    $required = switch ($Session.SecurityLevel) { AuthPriv { 3 } AuthNoPriv { 1 } default { 0 } }
    if (($Request.Flags -band 3) -ne $required) { return New-SnmpServerV3Report $Session $Request 1 }
    if ($required) {
        if (!(Test-SnmpV3Mac $Session $Data $Request)) { return }
        if ($Request.EngineBoots -ne $Session.EngineBoots -or
            [Math]::Abs($Request.EngineTime - (Get-SnmpEngineTime $Session)) -gt 150) {
            return New-SnmpServerV3Report $Session $Request 2
        }
    } elseif ($Request.AuthParams.Length) { return }

    if ($required -eq 3) {
        if ($Request.PrivParams.Length -ne 8 -or $null -eq $Request.EncryptedPdu) { return }
        $scoped = Get-SnmpV3DecryptedScopedPdu $Session $Request -HeaderOnly
    } else {
        if ($Request.PrivParams.Length -or !$Request.ScopedPdu) { return }
        $scoped = $Request.ScopedPdu
    }
    if (!(Test-SnmpBytesEqual $scoped.ContextEngineId $Session.EngineId) -or
        !(Test-SnmpBytesEqual $scoped.ContextNameBytes $Session.ContextBytes)) { return }
    $scoped.Pdu
}

function ConvertTo-SnmpServerPacket {
    param ($Request, $Session, [byte[]]$Pdu)

    if ($Request.Version -eq 3) {
        return ,(ConvertTo-SnmpV3Message -Session $Session -MsgId $Request.MsgId -Pdu $Pdu -Reportable $false -MaxSize 8192)
    }
    return ,(ConvertTo-SnmpCommunityMessage $Request.Version $Request.Community $Pdu)
}

function Format-SnmpServerValue {
    param ($Value, [switch]$Hex)

    # Bound the activity stream and never emit control bytes to a terminal.
    $text = if ($Value -is [byte[]]) { [Text.Encoding]::UTF8.GetString($Value) } else { [string]$Value }
    # Preserve significant whitespace and binary data in both old and new values.
    if ($Hex) { $text = '0x' + ($text -replace '\s','').ToUpperInvariant() }
    elseif ($text -match '[\p{C}\uFFFD]' -or !$text.Equals((ConvertTo-SnmpDisplayString $text))) {
        if ($Value -isnot [byte[]]) { $Value = [Text.Encoding]::UTF8.GetBytes($text) }
        $text = '0x' + [BitConverter]::ToString($Value).Replace('-', '')
    } elseif ($text -match '^(0x|")') {
        # Keep literal text distinct from hex, empty strings and other quoted values.
        $text = ConvertTo-Json -InputObject $text -Compress
    }
    if ($text.Length -gt 256) { return $text.Substring(0, 256) + '...' }
    if (!$text.Length) { return '""' }
    $text
}

function Invoke-SnmpServerSet {
    param ($Request, $Header, $Table, [bool]$AllowWrite, $Session)

    $pdu = $Request.Pdu
    $v1 = $Request.Version -eq 0
    $status = $index = 0
    $pending = @{}
    $changes = [Collections.Generic.List[object]]::new()
    $growth = $Table.Growth
    $created = $Table.Created
    foreach ($binding in $pdu.Varbinds) {
        $oid = $binding.Oid
        $old = $Table.Entries[$oid]
        $changes.Add([ordered]@{
            Oid = $oid; Type = $binding.Type
            OldValue = if ($old) { $old.Display }
            NewValue = Format-SnmpServerValue $binding.Value
        })
        if ($status) { continue }
        $index = $changes.Count
        if (!$AllowWrite) { $status = if ($v1) { 4 } else { 17 }; continue }
        if ($pending.ContainsKey($oid)) { $status = if ($v1) { 3 } else { 18 }; continue }
        if ($binding.Type -notin 'Integer','OctetString','ObjectIdentifier','IpAddress','Counter32','Gauge32','TimeTicks','Opaque','Counter64' -or
            ($v1 -and $binding.Type -eq 'Counter64') -or ($old -and $old.Type -ne $binding.Type)) {
            $status = if ($v1) { 3 } else { 7 }
            continue
        }
        $value = ConvertTo-SnmpValueTlv $binding.Type $binding.Value
        $pair = Join-SnmpBytes (ConvertTo-SnmpBerOidTlv $oid) $value
        if ($pair.Length -gt 7800) { $status = if ($v1) { 3 } else { 8 }; continue }
        $bytes = ConvertTo-SnmpBerTlv -Tag 0x30 -Content $pair
        if (!$old) { $created++ }
        $growth += $bytes.Length - $old.Bytes.Length
        if ($created -gt 10000 -or $growth -gt 8MB) { $status = if ($v1) { 5 } else { 13 }; continue }
        $pending[$oid] = @{
            Oid = $oid; Type = $binding.Type; Arcs = ConvertTo-SnmpOidArcs $oid
            Bytes = $bytes; Display = $changes[-1].NewValue
        }
    }

    # Echo the original list, including binary values. A tooBig response also
    # cancels the transaction. No table changes occur until the packet fits.
    if (!$status) { $index = 0 }
    $list = Get-SnmpByteSlice $Header.Source $Header.VarbindsOffset ($Header.VarbindsEnd - $Header.VarbindsOffset)
    $encoded = ConvertTo-SnmpBerTlv -Tag 0x30 -Content $list
    $response = ConvertTo-SnmpPduBytes -PduType 0xA2 -RequestId $pdu.RequestId -ErrorStatus $status -ErrorIndex $index -VarbindList $encoded
    $packet = ConvertTo-SnmpServerPacket $Request $Session $response
    if ($packet.Length -gt 8192 -or ($Request.Version -eq 3 -and $packet.Length -gt $Request.MsgMaxSize)) {
        $status = 1
        $response = ConvertTo-SnmpPduBytes -PduType 0xA2 -RequestId $pdu.RequestId -ErrorStatus 1
        $packet = ConvertTo-SnmpServerPacket $Request $Session $response
    }
    if (!$status) {
        foreach ($entry in $pending.Values) {
            $old = $Table.Entries[$entry.Oid]
            if ($old) {
                # Both sorted views share the same entry.
                $old.Bytes = $entry.Bytes
                $old.Display = $entry.Display
            } else {
                $Table.Entries[$entry.Oid] = $entry
                $Table.Dirty = $true
            }
        }
        $Table.Growth = $growth
        $Table.Created = $created
    }
    foreach ($change in $changes) {
        $change.Result = if ($status) { Get-SnmpErrorName $status } elseif ($null -eq $change.OldValue) { 'Created' } else { 'Updated' }
    }
    @{ Packet = $packet; Changes = $changes }
}

function New-SnmpServerTable {
    param ([object[]]$Rows, [Threading.CancellationToken]$StopToken, [switch]$AllowEmpty, [switch]$AllowFaults)

    $StopToken.ThrowIfCancellationRequested()
    if (!$Rows.Count -and !$AllowEmpty) { throw 'Custom mode requires at least one OID record.' }
    $entries = @{}
    foreach ($row in $Rows) {
        $StopToken.ThrowIfCancellationRequested()
        if ($row -isnot [hashtable] -or $row.Keys.Where({ $_ -notin 'Oid','Type','Value','Hex' }).Count) {
            throw 'Use a hashtable with Oid, Type and either Value or Hex.'
        }
        $oid = Resolve-SnmpServerOid $row.Oid
        if ($entries.ContainsKey($oid)) { throw "Duplicate OID $oid." }
        $fault = $null
        try { $value = ConvertTo-SnmpServerValue $row -Fault ([ref]$fault) }
        catch { throw "$oid. $($_.Exception.Message)" }
        $pair = Join-SnmpServerRecordBytes $oid $value
        if ($fault) {
            if (!$AllowFaults) { throw "$oid. $fault Fix the record or use -AllowFaults to serve invalid values on purpose." }
            Write-Warning "$oid. $fault Serving this value as entered."
        }
        $entries[$oid] = @{
            Oid = $oid; Arcs = ConvertTo-SnmpOidArcs $oid; Type = $row.Type
            Display = if ($row.ContainsKey('Hex')) { Format-SnmpServerValue $row.Hex -Hex }
                      else { Format-SnmpServerValue $row.Value }
            Bytes = ConvertTo-SnmpBerTlv -Tag 0x30 -Content $pair
        }
    }
    $table = @{ Entries = $entries; Growth = 0L; Created = 0 }
    Update-SnmpServerIndex $table
    $table
}

function Update-SnmpServerIndex {
    param ($Table)

    # Rebuild the walk index only after a SET created new names.
    $Table.Ordered = @($Table.Entries.Values | Sort-Object { ($_.Oid.Split('.').ForEach({ $_.PadLeft(10,'0') })) -join '.' })
    $Table.V1 = @($Table.Ordered.Where({ $_.Type -ne 'Counter64' }))
    $Table.Dirty = $false
}

function Find-SnmpServerSuccessor {
    param ([object[]]$Rows, [string]$Oid)

    $arcs = ConvertTo-SnmpOidArcs $Oid
    $left = 0
    $right = $Rows.Count
    while ($left -lt $right) {
        $middle = ($left + $right) -shr 1
        if ((Compare-SnmpOid $Rows[$middle].Arcs $arcs) -le 0) { $left = $middle + 1 }
        else { $right = $middle }
    }
    $left
}

function New-SnmpServerReply {
    param ($Request, $Table, $Session)

    $pdu = $Request.Pdu
    if ($Table.Dirty -and $pdu.PduType -ne $script:SnmpPduTypes.Get) { Update-SnmpServerIndex $Table }
    $v3 = $Request.Version -eq 3
    $budget = if ($v3) { [Math]::Min(8192, [int]$Request.MsgMaxSize) } else { 7900 }
    $v1 = $Request.Version -eq 0
    $rows = $Table.Ordered
    if ($v1) { $rows = $Table.V1 }
    $get = $pdu.PduType -eq $script:SnmpPduTypes.Get
    $bulk = $pdu.PduType -eq $script:SnmpPduTypes.GetBulk
    if ($v3 -and $bulk) { $offsets = [Collections.Generic.Stack[int]]::new() }
    $count = $pdu.Varbinds.Count
    # GetBulk answers the non-repeaters once, then cycles through the remaining
    # columns in request order. Cap repetitions before multiplying.
    $first = if ($bulk) { [Math]::Min($pdu.ErrorStatus, $count) } else { $count }
    $repeat = if ($bulk) { [Math]::Min($pdu.ErrorIndex, 64) } else { 0 }
    $limit = [Math]::Min(64, $first + ($count - $first) * $repeat)
    $positions = [int[]]::new($count)
    $last = [string[]]::new($count)
    $result = [Collections.Generic.List[byte]]::new()
    $status = $index = 0
    $allEnded = $true
    for ($i = 0; $i -lt $limit; $i++) {
        $column = if ($i -lt $count) { $i } else { $first + ($i - $first) % ($count - $first) }
        $oid = $pdu.Varbinds[$column].Oid
        $entry = $null
        if ($get) {
            $entry = $Table.Entries[$oid]
            if ($v1 -and $entry.Type -eq 'Counter64') { $entry = $null }
        } else {
            if ($i -lt $count) { $positions[$column] = Find-SnmpServerSuccessor $rows $oid }
            $position = $positions[$column]
            if ($position -lt $rows.Count) {
                $entry = $rows[$position]
                $positions[$column]++
                $last[$column] = $entry.Oid
            } elseif ($last[$column]) {
                # An exhausted repeater retains its last returned name.
                $oid = $last[$column]
            }
        }
        if ($entry) {
            $bytes = $entry.Bytes
            if ($i -ge $first) { $allEnded = $false }
        } elseif ($v1) {
            $status = 2
            $index = $i + 1
            break
        } else {
            $exception = if ($get) { 'NoSuchInstance' } else { 'EndOfMibView' }
            $pair = Join-SnmpBytes (ConvertTo-SnmpBerOidTlv $oid) (ConvertTo-SnmpValueTlv $exception)
            $bytes = ConvertTo-SnmpBerTlv -Tag 0x30 -Content $pair
        }
        if ($result.Count + $bytes.Length -gt $budget) {
            if (!$bulk -or !$result.Count) { $status = 1 }
            break
        }
        if ($v3 -and $bulk) { $offsets.Push($result.Count) }
        $result.AddRange($bytes)
        if ($i -ge $first -and $column -eq $count - 1) {
            if ($allEnded) { break }
            $allEnded = $true
        }
    }
    while ($true) {
        if ($status -and $v1) { $list = ConvertTo-SnmpVarbindListTlv $pdu.Varbinds }
        else {
            if ($status) { $result.Clear() }
            $list = ConvertTo-SnmpBerTlv -Tag 0x30 -Content $result.ToArray()
        }
        $response = ConvertTo-SnmpPduBytes -PduType $script:SnmpPduTypes.Response -RequestId $pdu.RequestId -ErrorStatus $status -ErrorIndex $index -VarbindList $list
        $packet = ConvertTo-SnmpServerPacket $Request $Session $response
        if (!$v3 -or $packet.Length -le $budget -or $status) { return ,$packet }
        # The USM envelope varies with the user, context and privacy protocol.
        # Trim only complete trailing bulk bindings, keeping the longest prefix that fits.
        if (!$bulk -or $offsets.Count -le 1) { $status = 1; continue }
        $start = $offsets.Pop()
        $result.RemoveRange($start, $result.Count - $start)
    }
}

function Invoke-SnmpServer {
    <#
    .SYNOPSIS
    Run an SNMP v1/v2c or v3 test agent until Ctrl+C (Beta).
    .DESCRIPTION
    Host mode reports the host name, OS, agent uptime and local interface statistics.
    Custom mode serves only your records and rejects invalid values unless you use -AllowFaults.
    Use a trusted test network. Communities travel in clear text.
    .PARAMETER Mode
    Host by default. Supplying Object, Path or OidJson selects Custom automatically.
    .PARAMETER Object
    Hashtables with Oid, Type and Value. Hex replaces Value for exact content bytes.
    .PARAMETER Path
    UTF-8 JSON array of records. See docs/tools/invoke-snmpserver.md for types and examples.
    .PARAMETER OidJson
    The same JSON array as an inline string.
    .PARAMETER ListenAddress
    Local IP address. Defaults to 127.0.0.1.
    Enter all four decimal octets for IPv4, without leading zeros.
    .PARAMETER Port
    UDP port. Defaults to 161. Use 0 to allocate a free port.
    .PARAMETER Community
    Case-sensitive community for v1/v2c. Defaults to public.
    .PARAMETER AllowWrite
    Permit SET to create or update custom OIDs in memory. Host mode stays read-only.
    .PARAMETER AllowFaults
    In Custom mode, serve invalid values as entered when the OID and value can be encoded.
    .PARAMETER Version
    Select 3 for a v3-only listener or 1/2c for both community versions.
    .PARAMETER V3
    Select SNMPv3. Specifying UserName also selects v3.
    .PARAMETER UserName
    The single USM user allowed to query this listener.
    .PARAMETER AuthPassword
    Enable authentication. Accepts a SecureString or string of at least eight characters.
    .PARAMETER AuthProtocol
    Authentication algorithm. Defaults to SHA when AuthPassword is set.
    .PARAMETER PrivPassword
    Enable encryption. Requires AuthPassword.
    .PARAMETER PrivProtocol
    Privacy algorithm. Defaults to AES when PrivPassword is set.
    .PARAMETER Context
    Required v3 context name. Defaults to the empty context.
    .EXAMPLE
    Invoke-SnmpServer
    .EXAMPLE
    Invoke-SnmpServer -AllowFaults -Object @{Oid='1.3.6.1.2.1.1.3.0'; Type='TimeTicks'; Value=-1}
    .EXAMPLE
    Invoke-SnmpServer -Path ./lab.json -ListenAddress 192.0.2.10 -Port 161
    .EXAMPLE
    Invoke-SnmpServer -Mode Custom -AllowWrite -UserName lab -AuthProtocol SHA256 -AuthPassword $auth -PrivPassword $priv
    #>
    [CmdletBinding(DefaultParameterSetName='Host')]
    param (
        [ValidateSet('Host','Custom')][string]$Mode,
        [switch]$AllowWrite,
        [switch]$AllowFaults,
        [ValidateSet('1/2c','3')][string]$Version,
        [switch]$V3,
        [string]$UserName,
        [string]$AuthProtocol,
        [object]$AuthPassword,
        [string]$PrivProtocol,
        [object]$PrivPassword,
        [string]$Context,
        [string]$ListenAddress = '127.0.0.1',
        [ValidateRange(0,65535)][int]$Port = 161,
        [ValidateNotNullOrEmpty()][string]$Community = 'public',
        [Parameter(Mandatory,ParameterSetName='Objects')][hashtable[]]$Object,
        [Parameter(Mandatory,ParameterSetName='File')][string]$Path,
        [Parameter(Mandatory,ParameterSetName='Json')][string]$OidJson,
        [Parameter(DontShow)]$ElevationGrant,
        [Parameter(DontShow)][switch]$NoElevationPrompt,
        [Parameter(DontShow)][Threading.CancellationToken]$StopToken = [Threading.CancellationToken]::None
    )

    $pipelineStopToken = Get-NetworkToolsPipelineStopToken $PSCmdlet
    $ErrorActionPreference = 'Stop'
    $listenIP = ConvertTo-NetworkInput $ListenAddress '-ListenAddress'
    $custom = $PSCmdlet.ParameterSetName -ne 'Host' -or ($Mode -eq 'Custom' -and $AllowWrite)
    if ($AllowWrite -and !$custom) { throw 'AllowWrite requires Custom mode. Host data is read-only.' }
    if ($AllowFaults -and !$custom) { throw 'Use -AllowFaults with Custom mode and supply the OID records to serve.' }
    if (!$Mode) { $Mode = if ($custom) { 'Custom' } else { 'Host' } }
    if ($custom -ne ($Mode -eq 'Custom')) { throw 'Supply records only in Custom mode. Use Object, Path or OidJson.' }
    if ([Text.Encoding]::UTF8.GetByteCount($Community) -gt 128) { throw 'Community exceeds 128 UTF-8 bytes.' }
    $options = Get-SnmpSessionParameter $PSBoundParameters
    $options.Remove('Port')
    if ($Version -eq '1/2c') { $options.Version = '2c' }
    if ([Text.Encoding]::UTF8.GetByteCount($Context) -gt 32) { throw 'Context exceeds 32 UTF-8 bytes.' }
    $udp = $session = $null
    $portLease = $portStop = $null
    $commandStop = [Threading.CancellationTokenSource]::CreateLinkedTokenSource($StopToken, $pipelineStopToken)
    $StopToken = $commandStop.Token
    try {
        if ($Path) { $OidJson = Get-Content -LiteralPath $Path -Raw -Encoding utf8 }
        if ($PSCmdlet.ParameterSetName -in 'Json','File') { $Object = @(Read-SnmpServerObjects $OidJson) }
        $session = New-SnmpSession -ComputerName '127.0.0.1' -NoSocket @options
        $v3Only = $session.Version -eq 3
        if ($AllowWrite -and ![ipaddress]::IsLoopback($listenIP) -and (!$v3Only -or $session.SecurityLevel -eq 'NoAuthNoPriv')) {
            Write-Warning 'SET is enabled without authenticated SNMPv3. Use an isolated test network.'
        }
        if ($v3Only) {
            # Fresh engine per temporary listener. Never reuse the same keys and boot counter after a restart.
            $engineId = [byte[]]::new(21)
            $random = [Security.Cryptography.RandomNumberGenerator]::Create()
            try { $random.GetBytes($engineId) } finally { $random.Dispose() }
            ([byte[]]@(0x80,0,0x7E,0xD9,5)).CopyTo($engineId,0)
            Set-SnmpV3Engine $session $engineId 1 0
            $session.Reports = [long[]]::new(7)
            foreach ($key in 'AuthMasterKey','PrivMasterKey') {
                Clear-SnmpBytes $session[$key]
                $session[$key] = $null
            }
        }
        $clock = [Diagnostics.Stopwatch]::StartNew()
        if ($custom) { $table = New-SnmpServerTable $Object $StopToken -AllowEmpty:$AllowWrite -AllowFaults:$AllowFaults }
        else { $table = New-SnmpServerTable @(Get-SnmpServerHostObjects 0) $StopToken }
        $refresh = $clock.ElapsedMilliseconds + 1000
        if (!$udp) {
            try {
                $endpoint = [Net.IPEndPoint]::new($listenIP, $Port)
                if (Test-NetworkToolsProtectedPort $Port) {
                    $portLease = New-NetworkToolsProtectedPortLease $Port $ElevationGrant -NoElevationPrompt:$NoElevationPrompt
                    $portStop = [Threading.CancellationTokenSource]::CreateLinkedTokenSource($StopToken, $portLease.StopRequested)
                    $StopToken = $portStop.Token
                    $udp = New-NetworkToolsBoundUdpClient $endpoint $portLease
                } else { $udp = [Net.Sockets.UdpClient]::new($endpoint) }
            }
            catch {
                $cause = $_.Exception.GetBaseException()
                if ($cause -is [Net.Sockets.SocketException] -and $cause.SocketErrorCode -eq 'AddressAlreadyInUse') {
                    throw "SNMP could not start because UDP port $Port on $listenIP is already in use. Choose another port or use 0 for a free port."
                }
                if ($IsLinux -and $cause -is [Net.Sockets.SocketException] -and $cause.SocketErrorCode -eq 'AccessDenied') {
                    $access = Get-UdpServerBindAccess
                    if (!$access.available -and $Port -lt $access.firstUnprivilegedPort) {
                        throw [UnauthorizedAccessException]::new((Get-UdpServerBindMessage $Port $access.firstUnprivilegedPort), $cause)
                    }
                }
                throw
            }
        }
        $local = $udp.Client.LocalEndPoint
        $access = if ($AllowWrite) { 'SET enabled' } else { 'Read only' }
        if ($AllowFaults) {
            Write-Warning $script:SnmpServerFaultsMessage
            $access += " · $script:SnmpServerFaultsMessage"
        }
        [pscustomobject]@{
            Time = [datetime]::UtcNow.ToString('o'); Operation = 'Listen'; Endpoint = $local.ToString()
            Version = if ($v3Only) { $session.VersionLabel } else { '1, 2c' }
            Oid = ''; Count = $table.Ordered.Count; Mode = $Mode; Result = $access
        }
        $peer = $null
        $operations = @{ 0xA0 = 'Get'; 0xA1 = 'GetNext'; 0xA3 = 'Set'; 0xA5 = 'GetBulk' }
        while (!$StopToken.IsCancellationRequested) {
            if (!$udp.Client.Poll(100000, [Net.Sockets.SelectMode]::SelectRead)) { continue }
            try { $data = $udp.Receive([ref]$peer) }
            catch [Net.Sockets.SocketException] {
                if ($_.Exception.SocketErrorCode -in 'ConnectionReset','ConnectionRefused') { continue }
                throw
            }
            if ($data.Length -gt 8192) { continue }
            try {
                $request = ConvertFrom-SnmpMessage $data -Envelope
                if ($v3Only) {
                    if ($request.Version -ne 3) { continue }
                    $header = Read-SnmpServerV3Request $session $request $data
                    if ($header -is [byte[]]) {
                        [void]$udp.Send($header, $header.Length, $peer)
                        continue
                    }
                    if (!$header) { continue }
                } else {
                    if ($request.Version -notin 0,1 -or !(Test-SnmpBytesEqual $session.CommunityBytes $request.CommunityBytes)) { continue }
                    $header = $request.Pdu
                }
                if (!$operations.ContainsKey([int]$header.PduType) -or ($request.Version -eq 0 -and $header.PduType -eq $script:SnmpPduTypes.GetBulk) -or
                    $header.ErrorStatus -lt 0 -or $header.ErrorIndex -lt 0) { continue }
                $request.Pdu = Complete-SnmpPdu $header
                $bindings = $request.Pdu.Varbinds
                $setRequest = $header.PduType -eq $script:SnmpPduTypes.Set
                if (!$bindings.Count -or $bindings.Count -gt 64 -or
                    ($setRequest -and ($header.ErrorStatus -or $header.ErrorIndex)) -or
                    (!$setRequest -and $bindings.Where({ $_.Type -ne 'Null' }, 'First').Count)) { continue }
            } catch { continue }
            if (!$custom -and $clock.ElapsedMilliseconds -ge $refresh) {
                $table = New-SnmpServerTable @(Get-SnmpServerHostObjects $clock.ElapsedMilliseconds) $StopToken
                $refresh = $clock.ElapsedMilliseconds + 1000
            }
            $activity = [ordered]@{
                Time = [datetime]::UtcNow.ToString('o'); Endpoint = $peer.ToString()
                Operation = $operations[[int]$header.PduType]
                Version = if ($v3Only) { $session.VersionLabel } elseif ($request.Version) { '2c' } else { '1' }
                Count = $bindings.Count; Mode = $Mode
            }
            if ($setRequest) {
                $transaction = Invoke-SnmpServerSet $request $header $table $AllowWrite $session
                $reply = $transaction.Packet
            } else {
                $reply = New-SnmpServerReply $request $table $session
                $activity.Oid = $bindings[0].Oid
            }
            try { [void]$udp.Send($reply, $reply.Length, $peer) }
            catch [Net.Sockets.SocketException] { Write-Verbose "Could not reply to $peer. $_" }
            if ($setRequest) {
                foreach ($change in $transaction.Changes) { [pscustomobject]($activity + $change) }
            } else { [pscustomobject]$activity }
        }
        Assert-NetworkToolsLeaseAvailable $portLease
    } catch {
        Assert-NetworkToolsLeaseAvailable $portLease
        if (!$StopToken.IsCancellationRequested -or $_.Exception.GetBaseException() -isnot [OperationCanceledException]) { throw }
    } finally {
        if ($udp) { $udp.Dispose() }
        if ($portStop) { $portStop.Dispose() }
        if ($portLease) { $portLease.Dispose() }
        $commandStop.Dispose()
        Close-SnmpSession $session
    }
}
#endregion SNMP server
