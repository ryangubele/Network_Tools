param ($Module, [ipaddress]$Local, [ipaddress]$Peer, $Folder)
$ErrorActionPreference = 'Stop'
$server = $Local.ToString() -eq '192.0.2.1'
$shared = Split-Path $Folder
$engine = & $Module { Initialize-BandwidthTestEngine }

function Sync-Peer ($Phase) {
    [IO.File]::WriteAllText((Join-Path $shared "$Local-$Phase"), '')
    $wait = [Diagnostics.Stopwatch]::StartNew()
    while (!(Test-Path -LiteralPath (Join-Path $shared "$Peer-$Phase"))) {
        if ($wait.Elapsed.TotalSeconds -gt 20) { throw "Peer did not reach $Phase" }
        Start-Sleep -Milliseconds 20
    }
}

function Read-KernelCounters {
    $rules = & iptables-save -c -t mangle
    if ($LASTEXITCODE) { throw 'Could not read IPv4 packet counters' }
    $counts = @{}
    foreach ($line in $rules) {
        if ($line -match '^\[(\d+):(\d+)\] -A (INPUT|OUTPUT) .* -p (tcp|udp) ') {
            $packets = [long]$Matches[1]
            $counts["$($Matches[3])-$($Matches[4])"] = @{
                Packets = $packets; Bytes = [long]$Matches[2] + 14 * $packets
            }
        }
    }
    if ($counts.Count -ne 4) { throw 'Missing test traffic counters' }
    return $counts
}

$endpoint = [Net.IPEndPoint]::new($Local, 5501)
$remote = [Net.IPEndPoint]::new($Peer, 5501)
$udp = [Net.Sockets.UdpClient]::new($endpoint)
$other = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new($Local, 5502))
$listener = $client = $capture = $tcpRegistration = $udpRegistration = $null
try {
    if ($server) {
        $listener = [Net.Sockets.TcpListener]::new($endpoint)
        $listener.Start()
    }
    Sync-Peer 'listening'
    if ($server) { $client = $listener.AcceptTcpClient() }
    else {
        $client = [Net.Sockets.TcpClient]::new([Net.IPEndPoint]::new($Local, 0))
        $client.Connect($remote)
    }
    Sync-Peer 'connected'
    $client.NoDelay = $true
    $client.ReceiveTimeout = $udp.Client.ReceiveTimeout = 5000
    $capture = $engine.PacketObservation::TryOpen(5501)
    if (!$capture) { throw 'Could not open Linux packet observation' }
    $tcpRegistration = $capture.RegisterTcp('peer', $client.Client, $true)
    $udpRegistration = $capture.RegisterUdp('peer', $endpoint, $remote, 1, 1, 2, 2)

    foreach ($chain in 'INPUT','OUTPUT') {
        $src, $dst = if ($chain -eq 'INPUT') { $Peer, $Local } else { $Local, $Peer }
        foreach ($protocol in 'tcp','udp') {
            $ports = if ($protocol -eq 'tcp') { '-m','multiport','--ports','5501' }
                     else { '--sport','5501','--dport','5501' }
            & iptables -w -t mangle -A $chain -s $src -d $dst -p $protocol @ports
            if ($LASTEXITCODE) { throw "Could not install $chain $protocol counter" }
        }
    }
    Sync-Peer 'counting'
    $stream = $client.GetStream()
    $size = if ($server) { 700 } else { 1100 }
    $data = [byte[]]::new($size)
    $stream.Write($data, 0, $size)
    $remaining = 1800 - $size
    while ($remaining -gt 0) {
        $n = $stream.Read($data, 0, [math]::Min($remaining, $size))
        if (!$n) { throw 'TCP peer closed before delivery' }
        $remaining -= $n
    }
    [Array]::Copy([byte[]](0x42,0x57,0x54,0x32), $data, 4)
    $data[11] = 1
    $data[19] = 2
    $null = $udp.Send($data, $size, $remote)
    $null = $other.Send($data, $size, $remote)
    $from = [Net.IPEndPoint]::new([ipaddress]::Any, 0)
    $null = $udp.Receive([ref]$from)
    $null = $udp.Receive([ref]$from)
    Sync-Peer 'delivered'

    $wait = [Diagnostics.Stopwatch]::StartNew()
    do {
        $counts = Read-KernelCounters
        $observed = $capture.Snapshot('peer')
        $matched = $observed.Valid -and $observed.Layer -eq 'Link' -and $observed.Drops -eq 0
        foreach ($direction in 'In','Out') {
            $chain = if ($direction -eq 'In') { 'INPUT' } else { 'OUTPUT' }
            $tcp = $counts["$chain-tcp"]
            $probe = $counts["$chain-udp"]
            $matched = $matched -and $tcp.Packets -gt 0 -and $probe.Packets -eq 1 -and
                $observed."${direction}Packets" -eq ($tcp.Packets + $probe.Packets) -and
                $observed."${direction}Bytes" -eq ($tcp.Bytes + $probe.Bytes)
        }
        if ($matched -and $observed.TcpSinkIngressBytes -eq $counts['INPUT-tcp'].Bytes) { break }
        if ($wait.Elapsed.TotalSeconds -gt 5) {
            throw "Capture disagrees with kernel counters. Observed $($observed | ConvertTo-Json -Compress), kernel $($counts | ConvertTo-Json -Compress)"
        }
        Start-Sleep -Milliseconds 20
    } while ($true)
    Sync-Peer 'verified'
    $tcpRegistration.Dispose()
    $observed = $capture.Snapshot('peer')
    Sync-Peer 'udp-only'
    $fragmented = [byte[]]::new(3200)
    [array]::Copy($data, $fragmented, $size)
    $udp.Client.DontFragment = $false
    $other.Client.DontFragment = $false
    $null = $other.Send($fragmented, $fragmented.Length, $remote)
    $null = $udp.Send($fragmented, $fragmented.Length, $remote)
    foreach ($i in 1..2) {
        if ($udp.Receive([ref]$from).Length -ne $fragmented.Length) { throw 'Fragmented datagram was not delivered' }
    }
    $null = $udp.Send($data, $size, $remote)
    if ($udp.Receive([ref]$from).Length -ne (1800 - $size)) { throw 'Follow-up datagram was not delivered' }
    $wait.Restart()
    do {
        $after = $capture.Snapshot('peer')
        if (!$after.Valid) { throw 'First fragment disabled capture' }
        $payloadBytes = $fragmented.Length + 16 + 4 * (20 + 14)
        if ($after.InPackets -eq $observed.InPackets + 4 -and $after.OutPackets -eq $observed.OutPackets + 4 -and
            $after.InBytes -eq $observed.InBytes + $payloadBytes + (1800 - $size) -and
            $after.OutBytes -eq $observed.OutBytes + $payloadBytes + $size) { break }
        if ($wait.Elapsed.TotalSeconds -gt 5) {
            throw "Incorrect fragmented UDP accounting: $($after.InPackets - $observed.InPackets) inbound packets, $($after.InBytes - $observed.InBytes) bytes"
        }
        Start-Sleep -Milliseconds 20
    } while ($true)
    Sync-Peer 'fragments'
} finally {
    foreach ($item in $udpRegistration,$tcpRegistration,$capture,$other,$udp,$client) {
        if ($item) { $item.Dispose() }
    }
    if ($listener) { $listener.Stop() }
}
