# Builds DNS reply packets from tests/fixtures/dns-wire-cases.json for the parser and display tests.
# Names are compressed the way real servers do it, so owner names and the names inside NS, CNAME, PTR, MX and SOA
# data point at earlier names, including names inside earlier record data.

function Get-DnsWireCase {
    (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'fixtures/dns-wire-cases.json') -Raw -Encoding utf8 | ConvertFrom-Json).cases
}

function Split-DnsPresentationName([string]$Name) {
    # Splits at dots that are not escaped. \. is a dot in a label, \DDD is a byte and \X is the character X.
    $labels = [Collections.Generic.List[byte[]]]::new()
    $current = [Collections.Generic.List[byte]]::new()
    $i = 0
    while ($i -lt $Name.Length) {
        $ch = $Name[$i]
        if ($ch -eq '\') {
            $i++
            if ($Name[$i] -match '\d') { $current.Add([byte][int]$Name.Substring($i, 3)); $i += 3; continue }
            $current.AddRange([Text.Encoding]::UTF8.GetBytes([string]$Name[$i])); $i++; continue
        }
        if ($ch -eq '.') { $labels.Add($current.ToArray()); $current = [Collections.Generic.List[byte]]::new(); $i++; continue }
        $current.AddRange([Text.Encoding]::UTF8.GetBytes([string]$ch)); $i++
    }
    if ($current.Count) { $labels.Add($current.ToArray()) }
    , $labels.ToArray()
}

function ConvertTo-DnsWirePacket {
    param ($Case, [uint16]$Id = 0x1234)

    $bytes = [Collections.Generic.List[byte]]::new()
    $offsets = @{}
    $u16 = { param([int]$Value) $bytes.Add([byte](($Value -shr 8) -band 255)); $bytes.Add([byte]($Value -band 255)) }
    $u32 = { param([uint32]$Value) foreach ($shift in 24, 16, 8, 0) { $bytes.Add([byte](($Value -shr $shift) -band 255)) } }
    $name = {
        param([string]$Text, [bool]$Compress = $true)
        $labels = Split-DnsPresentationName $Text
        for ($i = 0; $i -lt $labels.Count; $i++) {
            $key = (($labels[$i..($labels.Count - 1)] | ForEach-Object { [Convert]::ToHexString($_).ToLowerInvariant() }) -join '.')
            if ($Compress -and $offsets.ContainsKey($key)) { & $u16 (0xc000 -bor $offsets[$key]); return }
            if ($bytes.Count -lt 0x3fff) { $offsets[$key] = $bytes.Count }
            $bytes.Add([byte]$labels[$i].Length); $bytes.AddRange([byte[]]$labels[$i])
        }
        $bytes.Add(0)
    }
    $types = @{ A = 1; NS = 2; CNAME = 5; SOA = 6; PTR = 12; MX = 15; TXT = 16; AAAA = 28; SRV = 33; CAA = 257; ANY = 255 }
    $flags = 0x8000
    foreach ($flag in $Case.flags) { $flags = $flags -bor @{ aa = 0x400; rd = 0x100; ra = 0x80 }[$flag] }
    $flags = $flags -bor [int]$Case.rcode
    $sections = 'answer', 'authority', 'additional'
    & $u16 $Id; & $u16 $flags; & $u16 1
    foreach ($section in $sections) { & $u16 @($Case.$section | Where-Object { $_ }).Count }
    & $name $Case.question.name $false
    & $u16 $types[$Case.question.type]; & $u16 1
    foreach ($section in $sections) {
        foreach ($record in @($Case.$section | Where-Object { $_ })) {
            & $name $record.name
            & $u16 $types[$record.type]; & $u16 1; & $u32 $record.ttl
            $lengthAt = $bytes.Count
            & $u16 0
            $data = $record.rdata
            switch ($record.type) {
                { $_ -in 'NS', 'CNAME', 'PTR' } { & $name $data }
                'A' { $bytes.AddRange([Net.IPAddress]::Parse($data).GetAddressBytes()) }
                'AAAA' { $bytes.AddRange([Net.IPAddress]::Parse($data).GetAddressBytes()) }
                'MX' { & $u16 $data[0]; & $name $data[1] }
                'SRV' { & $u16 $data[0]; & $u16 $data[1]; & $u16 $data[2]; & $name $data[3] $false }
                'TXT' { foreach ($chunk in $data) { $raw = [byte[]][char[]]$chunk; $bytes.Add([byte]$raw.Length); $bytes.AddRange($raw) } }
                'CAA' {
                    $bytes.Add([byte]$data[0]); $bytes.Add([byte]$data[1].Length); $bytes.AddRange([Text.Encoding]::ASCII.GetBytes($data[1]))
                    $bytes.AddRange([Text.Encoding]::UTF8.GetBytes($data[2]))
                }
                'SOA' {
                    & $name $data[0]; & $name $data[1]
                    foreach ($number in $data[2..6]) { & $u32 ([uint32]$number) }
                }
                default { throw "Unsupported record type $($record.type) in the DNS test cases." }
            }
            $length = $bytes.Count - $lengthAt - 2
            $bytes[$lengthAt] = [byte]($length -shr 8); $bytes[$lengthAt + 1] = [byte]($length -band 255)
        }
    }
    , $bytes.ToArray()
}

function Start-DnsWireResponder {
    # Answers each question of the cases over UDP with the crafted packet, so the real client code reads it.
    param ($Cases)

    $socket = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 0))
    $table = @{}
    foreach ($case in $Cases) { $table[($case.question.name.TrimEnd('.') + '|' + $case.question.type).ToLowerInvariant()] = ConvertTo-DnsWirePacket $case }
    $job = Start-ThreadJob -ArgumentList $socket, $table {
        param ($socket, $table)
        $remote = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
        while ($true) {
            try { $query = $socket.Receive([ref]$remote) } catch { return }
            $labels = [Collections.Generic.List[string]]::new()
            $at = 12
            while ($query[$at]) { $labels.Add([Text.Encoding]::ASCII.GetString($query, $at + 1, $query[$at])); $at += $query[$at] + 1 }
            $type = ([int]$query[$at + 1] -shl 8) -bor $query[$at + 2]
            $typeName = @{ 1 = 'A'; 2 = 'NS'; 5 = 'CNAME'; 6 = 'SOA'; 12 = 'PTR'; 15 = 'MX'; 16 = 'TXT'; 28 = 'AAAA'; 33 = 'SRV'; 255 = 'ANY'; 257 = 'CAA' }[$type]
            $reply = $table[(($labels -join '.') + '|' + $typeName).ToLowerInvariant()]
            if (!$reply) { continue }
            $packet = [byte[]]$reply.Clone()
            $packet[0] = $query[0]; $packet[1] = $query[1]
            [void]$socket.Send($packet, $packet.Length, $remote)
        }
    }
    [pscustomobject]@{ Port = $socket.Client.LocalEndPoint.Port; Stop = { $socket.Close(); $job | Wait-Job -Timeout 5 | Out-Null; $job | Remove-Job -Force }.GetNewClosure() }
}
