[CmdletBinding(DefaultParameterSetName = 'Scenario')]
param (
    [Parameter(ParameterSetName = 'Scenario', Position = 0)]
    [ValidateSet('all', 'accounting', 'per-flow', 'payload', 'asymmetric', 'reverse-demand', 'aggregate', 'one-way', 'delay', 'jitter', 'loss', 'reorder')]
    [string]$Scenario = 'all',

    [Parameter(ParameterSetName = 'Scenario')]
    [string]$FailureDirectory,

    [Parameter(Mandatory, ParameterSetName = 'Matrix')]
    [ValidateRange(1, 10000000000)]
    [long]$RateBps,

    [Parameter(Mandatory, ParameterSetName = 'Matrix')]
    [ValidateRange(0, 100)]
    [double]$LossPercent,

    [Parameter(Mandatory, ParameterSetName = 'Matrix')]
    [ValidateRange(0, 500)]
    [int]$AddedRttMs,

    [Parameter(ParameterSetName = 'Matrix')]
    [ValidateRange(1, 86400)]
    [int]$DurationSeconds = 600,

    [Parameter(Mandatory, ParameterSetName = 'Matrix')]
    [string]$ResultDirectory,

    [Parameter(ParameterSetName = 'Matrix')]
    [ValidateRange(1, 64)][int]$FixedStreams,

    [Parameter(ParameterSetName = 'Matrix')]
    [switch]$MeasureGoodput
)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
if (!$IsLinux) { throw 'The link scenarios require Linux network namespaces and traffic control.' }
foreach ($program in 'ip', 'tc', 'ethtool', 'pwsh', 'id') {
    $null = Get-Command $program -CommandType Application -ErrorAction Stop
}
if ((& id -u) -ne '0') { throw 'Run as root with network namespace and traffic control privileges.' }

$caseName = if ($PSCmdlet.ParameterSetName -eq 'Matrix') { 'matrix' } else { $Scenario }
if ($caseName -eq 'all') {
    Import-Module Pester -RequiredVersion 5.9.1
    $config = New-PesterConfiguration
    $config.Run.Path = Join-Path $root 'tests/Network-Tools.Tests.ps1'
    $config.Filter.FullName = 'Bandwidth link acceptance checker.*'
    $config.Run.PassThru = $true
    $result = Invoke-Pester -Configuration $config
    if (!$result.PassedCount -or $result.Result -ne 'Passed' -or $result.SkippedCount) { throw 'Bandwidth link checker tests failed' }
    $failures = foreach ($case in 'accounting', 'per-flow', 'payload', 'asymmetric', 'reverse-demand', 'aggregate', 'one-way', 'delay', 'jitter', 'loss', 'reorder') {
        try { & $PSCommandPath -Scenario $case -FailureDirectory $FailureDirectory } catch { "$case - $($_.Exception.Message)" }
    }
    if ($failures) { throw ($failures -join [Environment]::NewLine) }
    return
}

function Invoke-LinkIp {
    $message = & ip @args 2>&1
    if ($LASTEXITCODE -ne 0) { throw "ip $args failed ($LASTEXITCODE). $message" }
}

function Set-LinkInterface ($Ns, $Device, $Address, $MaxSegments) {
    Invoke-LinkIp -n $Ns link set lo up
    Invoke-LinkIp -n $Ns addr add "$Address/30" dev $Device
    Invoke-LinkIp -n $Ns link set $Device up
    Invoke-LinkIp netns exec $Ns ethtool -K $Device tso off gso off gro off
    if ($MaxSegments) { Invoke-LinkIp -n $Ns link set dev $Device gso_max_segs $MaxSegments }
}

function Set-LinkQueue ($Ns, $Device) {
    Invoke-LinkIp netns exec $Ns tc qdisc replace dev $Device @args
}

function Set-LinkClassRate ($Ns, $Device, $Rate) {
    Invoke-LinkIp netns exec $Ns tc class replace dev $Device parent 1: classid 1:10 htb rate $Rate ceil $Rate quantum 1514
}

function Set-LinkRate ($Ns, $Device, $Rate) {
    Set-LinkQueue $Ns $Device root handle 1: htb default 10
    Set-LinkClassRate $Ns $Device $Rate
    Set-LinkQueue $Ns $Device parent 1:10 handle 10: @args
}

function Set-LinkPerFlowRate ($Ns, $Device, $Rate) {
    Set-LinkQueue $Ns $Device root handle 2: htb
    $commands = foreach ($port in 40000..40127) {
        $class = '2:{0:x}' -f ($port - 39999)
        "class add dev $Device parent 2: classid $class htb rate $Rate ceil $Rate quantum 1514"
        "filter add dev $Device parent 2: protocol ip pref 1 flower ip_proto tcp src_port $port dst_port 5501 classid $class"
    }
    $message = $commands | & ip netns exec $Ns tc -batch - 2>&1
    if ($LASTEXITCODE) { throw "Could not configure the per-flow HTB classes on $Device. $message" }
}

function Start-LinkPeer ($Ns, $Local, $Remote, $Direction, $Side) {
    $folder = [IO.Directory]::CreateDirectory((Join-Path $work $Side)).FullName
    $info = [Diagnostics.ProcessStartInfo]::new('ip')
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $fixture = Join-Path $root 'tests/Invoke-BandwidthLinkPeer.ps1'
    foreach ($argument in 'netns','exec',$Ns,'pwsh','-NoProfile','-File',$fixture,$root,$Local,$Remote,
        $folder,$Direction,$duration,$maximum,$packets,$capture,$caseName,$FixedStreams,([int]$MeasureGoodput.IsPresent)) {
        $info.ArgumentList.Add([string]$argument)
    }
    $process = [Diagnostics.Process]::Start($info)
    @{ Process = $process; Stdout = $process.StandardOutput.ReadToEndAsync(); Stderr = $process.StandardError.ReadToEndAsync() }
}

$workRoot = if ($FailureDirectory) { [IO.Path]::GetFullPath($FailureDirectory) } else { [IO.Path]::GetTempPath() }
$work = Join-Path $workRoot ('bwtest-links-' + [guid]::NewGuid().ToString('N'))
if ($caseName -eq 'matrix') {
    $work = [IO.Path]::GetFullPath($ResultDirectory)
    if (Test-Path -LiteralPath $work) { throw "Result directory already exists: $work" }
}
$left = "bwt-a-$PID"
$right = "bwt-b-$PID"
$link = "bwt-link-$PID"
$namespaces = [Collections.Generic.List[string]]::new()
$peers = [Collections.Generic.List[hashtable]]::new()
$passed = $false
try {
    $null = [IO.Directory]::CreateDirectory($work)
    foreach ($ns in $left, $right, $link) {
        Invoke-LinkIp netns add $ns
        $namespaces.Add($ns)
    }
    Invoke-LinkIp -n $link link add br0 type bridge
    Invoke-LinkIp -n $link link set br0 up
    foreach ($side in @(@($left, 'veth-a', 'to-a'), @($right, 'veth-b', 'to-b'))) {
        Invoke-LinkIp -n $side[0] link add $side[1] type veth peer name $side[2] netns $link
        Invoke-LinkIp -n $link link set $side[2] master br0
        Invoke-LinkIp -n $link link set $side[2] up
        Invoke-LinkIp netns exec $link ethtool -K $side[2] tso off gso off gro off
    }
    $maxSegments = 1
    if ($caseName -eq 'matrix') {
        $batchBytes = $RateBps * 0.01 / 8
        $maxSegments = if ($batchBytes -lt 65536) { [int][Math]::Max(1.0, [Math]::Floor($batchBytes / 1514)) }
    }
    Set-LinkInterface $left veth-a 192.0.2.1 $maxSegments
    Set-LinkInterface $right veth-b 192.0.2.2 $maxSegments
    if ($caseName -in 'per-flow', 'payload', 'one-way', 'reverse-demand', 'asymmetric') {
        foreach ($ns in $left, $right) {
            Invoke-LinkIp netns exec $ns sysctl -qw 'net.ipv4.ip_local_port_range=40000 40127'
        }
    }

    $maximum = 8
    $duration = 105
    $directionA = $directionB = 'Both'
    $packets = 0
    $capture = 'on'
    switch ($caseName) {
        'accounting' { $duration = 30 }
        'matrix' {
            $duration = $DurationSeconds
            $maximum = 128
            $delay = ($AddedRttMs / 2.0).ToString([CultureInfo]::InvariantCulture)
            $loss = $LossPercent.ToString([CultureInfo]::InvariantCulture)
            $queue = [int][Math]::Max(32, [Math]::Ceiling($RateBps * 0.1 / (8 * 1500)))
            $impaired = $AddedRttMs -gt 0 -or $LossPercent -gt 0
            foreach ($side in @(@($left, 'veth-a', 'a', 'to-b'), @($right, 'veth-b', 'b', 'to-a'))) {
                Set-LinkRate $side[0] $side[1] "${RateBps}bit" pfifo limit "$queue"
                if ($impaired) {
                    $inFlight = [Math]::Ceiling($RateBps * ($AddedRttMs / 2000.0) / (8 * 60))
                    Set-LinkQueue $link $side[3] root netem limit ([int]($queue + $inFlight)) delay "${delay}ms" loss "${loss}%"
                }
                & ip netns exec $link tc -s -d qdisc show dev $side[3] | Set-Content (Join-Path $work "$($side[2])-path-start")
                if ($LASTEXITCODE) { throw 'Could not record the transit queue configuration' }
                & ip netns exec $side[0] tc -s -d qdisc show dev $side[1] | Set-Content (Join-Path $work "$($side[2])-qdisc-start")
                if ($LASTEXITCODE) { throw 'Could not record the initial queue configuration' }
                & ip netns exec $side[0] tc -s -d class show dev $side[1] | Set-Content (Join-Path $work "$($side[2])-class-start")
                if ($LASTEXITCODE) { throw 'Could not record the initial HTB rate' }
            }
        }
        { $_ -in 'per-flow', 'payload', 'one-way' } {
            Set-LinkPerFlowRate $link to-b 12mbit
            Set-LinkPerFlowRate $link to-a 12mbit
            if ($caseName -eq 'payload') { $capture = 'off' }
            if ($caseName -eq 'one-way') {
                $maximum = 4
                $directionA = 'Send'
                $directionB = 'Receive'
            }
        }
        'reverse-demand' {
            $maximum = 5
            $duration = 330
            Set-LinkRate $left veth-a 32mbit fq limit 128
            Set-LinkPerFlowRate $link to-b 12mbit
            Set-LinkRate $right veth-b 8mbit fq limit 128
        }
        'asymmetric' {
            $maximum = 16
            $duration = 125
            Set-LinkRate $left veth-a 40mbit fq limit 128
            Set-LinkPerFlowRate $link to-b 12mbit
            Set-LinkRate $right veth-b 8mbit fq limit 128
        }
        'aggregate' {
            $maximum = 16
            $duration = 90
            Set-LinkRate $left veth-a 50mbit fq limit 128
            Set-LinkRate $right veth-b 50mbit fq limit 128
        }
        default {
            $netem = switch ($caseName) {
                'delay' { $duration = 25; $packets = 50; 'delay', '25ms' }
                'jitter' { $duration = 95; $packets = 50; 'delay', '25ms', '5ms' }
                'loss' { $duration = 24; $packets = 1000; 'loss', '1%' }
                'reorder' { $duration = 20; $packets = 1000; 'delay', '25ms', 'reorder', '100%', 'gap', '4', 'duplicate', '1%' }
            }
            Set-LinkQueue $link to-b root netem @netem
            Set-LinkQueue $link to-a root netem @netem
        }
    }

    $peers.Add((Start-LinkPeer $left 192.0.2.1 192.0.2.2 $directionA a))
    $peers.Add((Start-LinkPeer $right 192.0.2.2 192.0.2.1 $directionB b))
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $changed = $false
    while ($true) {
        foreach ($peer in $peers) {
            if ($peer.Process.HasExited -and $peer.Process.ExitCode -ne 0) {
                throw "Link peer exited with $($peer.Process.ExitCode). $($peer.Stdout.Result) $($peer.Stderr.Result)"
            }
        }
        if ($peers[0].Process.HasExited -and $peers[1].Process.HasExited) { break }
        $elapsed = $clock.Elapsed.TotalSeconds
        if ($elapsed -gt $duration + 35) { throw "$caseName exceeded its $($duration + 35) second timeout" }
        if (!$changed -and $caseName -eq 'reverse-demand' -and $elapsed -ge 135) {
            Set-Content -LiteralPath (Join-Path $work switched) -Value ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())
            Set-LinkClassRate $left veth-a 8mbit
            Set-LinkClassRate $right veth-b 32mbit
            Invoke-LinkIp netns exec $link tc qdisc del dev to-b root
            Set-LinkPerFlowRate $link to-a 12mbit
            $changed = $true
        } elseif (!$changed -and $caseName -eq 'reorder' -and $elapsed -ge $duration - 3) {
            Invoke-LinkIp netns exec $link tc qdisc change dev to-b root netem delay 0ms
            Invoke-LinkIp netns exec $link tc qdisc change dev to-a root netem delay 0ms
            $changed = $true
        }
        Start-Sleep -Milliseconds 250
    }
    if ($caseName -eq 'matrix') {
        foreach ($side in @(@($left, 'veth-a', 'a', 'to-b'), @($right, 'veth-b', 'b', 'to-a'))) {
            & ip netns exec $side[0] tc -s -d qdisc show dev $side[1] | Set-Content (Join-Path $work "$($side[2])-qdisc-end")
            if ($LASTEXITCODE) { throw 'Could not record the final queue statistics' }
            & ip netns exec $link tc -s -d qdisc show dev $side[3] | Set-Content (Join-Path $work "$($side[2])-path-end")
            if ($LASTEXITCODE) { throw 'Could not record the final transit queue statistics' }
        }
    } elseif ($caseName -ne 'accounting') {
        & (Join-Path $PSScriptRoot 'Check-BandwidthLink.ps1') -Scenario $caseName -Directory $work
    }
    $passed = $true
} finally {
    foreach ($peer in $peers) {
        if (!$peer.Process.HasExited) { $peer.Process.Kill($true); $peer.Process.WaitForExit() }
        $peer.Process.Dispose()
    }
    foreach ($ns in $namespaces) { & ip netns del $ns }
    if ($caseName -ne 'matrix' -and [IO.Directory]::Exists($work)) {
        if ($passed -or !$FailureDirectory) {
            [IO.Directory]::Delete($work, $true)
        } else {
            Write-Host "Failed $caseName measurements saved in $work"
        }
    }
}
