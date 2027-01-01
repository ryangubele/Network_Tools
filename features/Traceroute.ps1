function New-NetworkTraceWarnings {
    param ([bool]$Live = $false)
    @{ Seen = [Collections.Generic.HashSet[string]]::new(); Live = $Live }
}

function Write-NetworkTraceWarning {
    param ($Reported, [Exception]$Exception)
    $message = Get-NetworkTraceError $Exception
    if (!$Reported.Seen.Add($message)) { return }
    # Keep the alternate screen intact. Live commands print the set after restoring the console.
    if ($Reported.Live) { $Reported.Notice = $message }
    else { Write-Warning "Traceroute: $message" }
}

function Update-NetworkTraceJobs {
    param ($Hub, $Jobs, $Manifest, $Capacity, $UdpCapture, $Wakeup, $Reported = (New-NetworkTraceWarnings), $ElevationGrant)
    foreach ($entry in $Jobs.ToArray()) {
        if ($entry.Job.State -notin 'Completed','Stopped','Failed') { continue }
        try {
            if ($entry.Job.State -ne 'Completed') {
                $reason = $entry.Job.JobStateInfo.Reason
                $Hub.Finish($entry.Capture, 'Failed', (Get-NetworkTraceError $reason))
            }
        } catch { Write-NetworkTraceWarning $Reported $_.Exception }
        finally {
            [void]$Jobs.Remove($entry)
            try { Remove-Job $entry.Job -Force -ErrorAction Stop }
            catch { Write-NetworkTraceWarning $Reported $_.Exception }
        }
    }
    while ($true) {
        try { $capture = $Hub.Next() }
        catch { Write-NetworkTraceWarning $Reported $_.Exception; break }
        if (!$capture) { break }
        try {
            $grant = $ElevationGrant
            $job = Start-ThreadJob -ErrorAction Stop -ThrottleLimit $Capacity -ArgumentList $Manifest, $Hub, $capture, $UdpCapture, $grant -ScriptBlock {
                param ($Manifest, $Hub, $Capture, $UdpCapture, $ElevationGrant)
                $ErrorActionPreference = 'Stop'
                Import-Module $Manifest -Force
                $limits = @{}
                if ($IsWindows) { $limits.UdpCapture = $UdpCapture ?? $Capture.UdpCapture }
                if ($Capture.Rounds) { $limits['Count'] = $Capture.Rounds }
                Invoke-NetworkTraceroute $Capture.Target -MaxHops $Capture.Hops @limits -Probe $Capture.Probe `
                    -TimeoutMs $Capture.Timeout -StopToken $Capture.Token -TraceHub $Hub -Capture $Capture -ElevationGrant $ElevationGrant -Stream
            }
            $Jobs.Add(@{ Job = $job; Capture = $capture })
        } catch {
            Write-NetworkTraceWarning $Reported $_.Exception
            try { $Hub.Finish($capture, 'Failed', (Get-NetworkTraceError $_.Exception)) }
            catch { Write-NetworkTraceWarning $Reported $_.Exception }
            continue
        }
        if ($Wakeup) {
            try { $Wakeup.WatchJob($job, $false) }
            catch { Write-NetworkTraceWarning $Reported $_.Exception }
        }
    }
}

function Update-NetworkTraceWebRow {
    param ($Run, $Record)
    $key = "$($Record.Protocol)/$($Record.Hop)"
    $row = $Run.TraceRows[$key]
    if ($row) {
        foreach ($property in $Record.PSObject.Properties) { $row.($property.Name) = $property.Value }
    } else {
        $Run.TraceRows[$key] = $Record
        $Run.View.rows.Enqueue($Record)
    }
}

function Test-NetworkTraceRejection {
    param ([string]$Status)
    $Status -in 'DestinationUnreachable','DestinationNetworkUnreachable','DestinationHostUnreachable',
        'DestinationProtocolUnreachable','DestinationPortUnreachable','DestinationProhibited','DestinationScopeMismatch'
}

# Keep structured collections for the pipeline. Export-Csv calls ToString on each field.
function Initialize-NetworkTraceLists {
    # ConvertTo-Csv can call ToString long after the producing runspace exits.
    $lock = [string]::Intern('NetworkTools.Traces.ResponderList')
    [Threading.Monitor]::Enter($lock)
    try {
        if (!('NetworkTools.Traces.ResponderList' -as [type])) {
            Import-NetworkToolsCompiledType -Engine trace-lists -TypeName NetworkTools.Traces.ResponderList -TypeDefinition @"
using System.Collections.Generic;
using System.Linq;
using System.Management.Automation;
namespace NetworkTools.Traces
{
    public sealed class ResponderList : List<PSObject>
    {
        public override string ToString() => string.Join(", ", this.Select(r =>
            r.Properties["Address"].Value + " (" + r.Properties["Received"].Value + ")"));
    }
    public sealed class ProbeList : List<object>
    {
        public override string ToString() => Count.ToString();
    }
}
"@ -ErrorAction Stop
        }
    } finally { [Threading.Monitor]::Exit($lock) }
    $script:TraceListsReady = $true
}

function Add-NetworkTraceReading {
    param ($Hops, $Number, $Protocol, $Started, $Address, $Elapsed, $Reached, $CaptureMethod, $IncludeProbes, $Status, [switch]$PeerReading)
    $key = "$Protocol/$Number"
    if (!$Hops.ContainsKey($key)) {
        if (!$script:TraceListsReady) { Initialize-NetworkTraceLists }
        $Hops[$key] = @{
            FirstProbeUTC = if ($null -ne $Started) { $Started.UtcDateTime.ToString('o') }
            Number = $Number; Protocol = $Protocol; Sent = 0L; Received = 0L; DestinationReplies = 0L
            CaptureMethod = $CaptureMethod
            Responders = @{}; LastMs = $null; MinMs = $null; MaxMs = $null
            MeanMs = 0.0; M2 = 0.0
            Probes = if ($IncludeProbes) { ,([NetworkTools.Traces.ProbeList]::new()) }
        }
    }
    $hop = $Hops[$key]
    $hop.Sent++
    $hop.LastProbeUTC = if ($null -ne $Started) { $Started.UtcDateTime.ToString('o') }
    $hop.LastMs = $Elapsed
    if ($CaptureMethod) { $hop.CaptureMethod = $CaptureMethod }
    if ($Address -and !$Reached -and (Test-NetworkTraceRejection $Status)) {
        $hop.RejectionStatus = $Status
        $hop.RejectionAddress = $Address
    }
    if ($null -ne $Elapsed) {
        if ($PeerReading -and !$hop.Responders.ContainsKey($Address) -and $hop.Responders.Count -ge 16) {
            $Address = 'Other responders'
        }
        $responder = $hop.Responders[$Address]
        if (!$responder) {
            $responder = $hop.Responders[$Address] = @{ Received=0L; MinMs=$Elapsed; MaxMs=$Elapsed; MeanMs=0.0 }
        }
        $responder.Received++
        $responder.MinMs = [Math]::Min([double]$responder.MinMs,$Elapsed)
        $responder.MaxMs = [Math]::Max([double]$responder.MaxMs,$Elapsed)
        $responder.MeanMs += ($Elapsed - $responder.MeanMs) / $responder.Received
        $hop.Received++
        if ($null -eq $hop.MinMs -or $Elapsed -lt $hop.MinMs) { $hop.MinMs = $Elapsed }
        if ($null -eq $hop.MaxMs -or $Elapsed -gt $hop.MaxMs) { $hop.MaxMs = $Elapsed }
        $delta = $Elapsed - $hop.MeanMs
        $hop.MeanMs += $delta / $hop.Received
        $hop.M2 += $delta * ($Elapsed - $hop.MeanMs)
        if ($Reached) { $hop.DestinationReplies++ }
    }
    $hop
}

function Get-NetworkTraceHopResult {
    param ($Hop, [string]$Destination, [int]$MaxHops, [switch]$IncludeProbes)

    $received = $Hop.Received
    if (!$script:TraceListsReady) { Initialize-NetworkTraceLists }
    $responders = [NetworkTools.Traces.ResponderList]::new()
    foreach ($item in ($Hop.Responders.GetEnumerator() | Sort-Object -Property Key)) {
        $responders.Add([pscustomobject]@{
            Address = $item.Key; Received = $item.Value.Received
            MinMs = $item.Value.MinMs; AvgMs = [Math]::Round($item.Value.MeanMs,3); MaxMs = $item.Value.MaxMs
            HostName = if ($Hop.Resolver) { $Hop.Resolver.Name($item.Key,[bool]$Hop.FromPeer) }
        })
    }
    $result = [pscustomobject][ordered]@{
        PSTypeName = 'NetworkTools.TraceHopResult'
        Hop = $Hop.Number
        Protocol = $Hop.Protocol
        CaptureMethod = $Hop.CaptureMethod
        FirstProbeUTC = $Hop.FirstProbeUTC
        LastProbeUTC = $Hop.LastProbeUTC
        Destination = $Destination
        MaxHops = $MaxHops
        DestinationReached = $Hop.DestinationReplies -gt 0
        DestinationReplies = $Hop.DestinationReplies
        RejectionStatus = $Hop.RejectionStatus
        RejectionAddress = $Hop.RejectionAddress
        Responders = $responders
        Sent = $Hop.Sent
        Received = $received
        LossPercent = [Math]::Round(100.0 * ($Hop.Sent - $received) / $Hop.Sent, 1)
        LastMs = $Hop.LastMs
        MinMs = $Hop.MinMs
        AvgMs = if ($received) { [Math]::Round($Hop.MeanMs, 3) }
        MaxMs = $Hop.MaxMs
        StdDevMs = if ($received) { [Math]::Round([Math]::Sqrt([Math]::Max(0.0, $Hop.M2 / $received)), 3) }
    }
    $names = foreach ($responder in $result.Responders) {
        if ($responder.HostName) { "$($responder.Address) $($responder.HostName)" }
    }
    $result | Add-Member -NotePropertyName HostNames -NotePropertyValue ($names -join ', ')
    if ($IncludeProbes) {
        $result | Add-Member -NotePropertyName Probes -NotePropertyValue $Hop.Probes
    }
    $result
}

function Get-NetworkTraceTitle {
    param ($Hops, [string]$Destination, [int]$MaxHops)
    $reached = @($Hops.Values.Where({ $_.DestinationReplies }) | Sort-Object Protocol,Number)
    $status = if ($reached) { ($reached | ForEach-Object { "$($_.Protocol) reached at hop $($_.Number)" }) -join ', ' }
        else { "Tracing up to $MaxHops hops" }
    $rejections = @($Hops.Values.Where({ $_.RejectionStatus }) | Sort-Object Protocol,Number | ForEach-Object {
        "$($_.Protocol) rejected at hop $($_.Number) by $($_.RejectionAddress) ($($_.RejectionStatus))"
    })
    if ($rejections) {
        $status = if ($reached) { (@($status) + $rejections) -join ', ' } else { $rejections -join ', ' }
    }
    "Traceroute to $Destination  ·  $status"
}

function Initialize-NetworkTraceProbe {
    param ([ValidateSet('WindowsTraceUdp','LinuxTraceProbe')][string]$Class)
    $source = if ($Class -eq 'LinuxTraceProbe') {
        [IO.File]::ReadAllText((Join-Path $script:NetworkToolsRoot 'src/LinuxTraceProbe.cs'))
    } else {
        [IO.File]::ReadAllText((Join-Path $script:NetworkToolsRoot 'src/NpcapApi.cs')) + [Environment]::NewLine +
            [IO.File]::ReadAllText((Join-Path $script:NetworkToolsRoot 'src/TraceUdp.cs'))
    }
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $digest = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($source)), 0, 8).Replace('-', '') }
    finally { $sha.Dispose() }
    $namespace = "NetworkTools.Trace.N$digest"
    $lock = [string]::Intern($namespace)
    [Threading.Monitor]::Enter($lock)
    try {
        if (!("$namespace.$Class" -as [type])) {
            $ref = Join-Path $PSHOME 'ref'
            $missing = @(foreach ($assembly in 'Microsoft.Win32.Registry.dll', 'System.Security.Principal.Windows.dll') {
                if ($Class -eq 'WindowsTraceUdp' -and ![IO.File]::Exists((Join-Path $ref $assembly))) { Join-Path $PSHOME $assembly }
            })
            $compiler = @{}
            if ($missing.Count) { $compiler.ReferencedAssemblies = [IO.Directory]::GetFiles($ref, '*.dll') + $missing }
            Import-NetworkToolsCompiledType -Engine "trace-probe-$($Class.ToLowerInvariant())" -TypeName "$namespace.$Class" -TypeDefinition $source.Replace('namespace NetworkTools', "namespace $namespace") @compiler
        }
    } finally { [Threading.Monitor]::Exit($lock) }
    "$namespace.$Class" -as [type]
}

function New-WindowsTraceUdp {
    param ([Net.IPAddress]$Address, [string]$Method = 'PacketMonitor', $ElevationGrant, $Capture, $Transport)
    $type = Initialize-NetworkTraceProbe WindowsTraceUdp
    $openMonitor = $null
    $openHelper = $null
    $admin = Test-DhcpPacketPrivileges
    if ($Method -ne 'Npcap' -and ![Net.IPAddress]::IsLoopback($Address) -and $admin) {
        $link = "$(Initialize-DhcpClient).PktmonDiscoveryLink" -as [type]
        if ($link::IsAvailable) {
            $openMonitor = [Func[Net.NetworkInformation.NetworkInterface,Tuple[IDisposable,Func[ValueTuple[[byte[]],long]],Threading.WaitHandle]]]$link::OpenTrace
        }
    }
    if (!$admin -and $ElevationGrant -and $ElevationGrant.GetStatus().State -eq 'Active' -and
        (Test-WindowsTraceNeedsElevation $Address $Method)) {
        $openHelper = if ($Capture) {
            # Route changes replace the UDP socket. The shared capture owns the lease until it finishes.
            if (!$Transport.TraceLease) {
                $Transport.TraceLease = $ElevationGrant.BeginRun(!$Capture.OperatorUsesAccess)
                $Capture.WatchElevationOwner([Action[bool]]$Transport.TraceLease.SetOperatorUse)
            }
            $Transport.TraceLease.TraceFactory($Method -eq 'Npcap')
        } else { $ElevationGrant.TraceFactory($Method -eq 'Npcap') }
    }
    $type::new($Address, ($Method -eq 'Npcap'), $openMonitor, $openHelper)
}

function Test-WindowsTraceNeedsElevation {
    param ([Net.IPAddress]$Address, [string]$Method)
    if ([Net.IPAddress]::IsLoopback($Address) -or (Test-DhcpPacketPrivileges)) { return $false }
    if ([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces().Where({
        $_.GetIPProperties().UnicastAddresses.Where({ $_.Address.Equals($Address) }, 'First').Count
    }, 'First').Count) { return $false }
    if ($Method -eq 'Npcap') { return [bool](Get-NpcapAccess $false).requiresElevation }
    $type = "$(Initialize-DhcpClient).PktmonDiscoveryLink" -as [type]
    $type::IsAvailable
}

function Initialize-NetworkTraceLinuxIcmp {
    param ($Transport, [switch]$AllowPrompt)
    if ($Transport.LinuxIcmpChecked) { return }
    if (!(Test-NetworkToolsLinuxIcmp $Transport.Target.AddressFamily)) {
        try {
            if (!$Transport.ElevationGrant -and !$Transport.Stream) {
                $Transport.ElevationGrant = Get-NetworkToolsTerminalGrant -Required:($AllowPrompt -and $Transport.Probe -ne 'Auto')
            }
            if (!$Transport.ElevationGrant -or $Transport.ElevationGrant.GetStatus().State -ne 'Active') {
                throw 'Linux denied ICMP sockets. Run Start-NetworkToolsElevation or choose UDP.'
            }
        } catch {
            $cause = Get-NetworkTraceCause $_.Exception
            throw [UnauthorizedAccessException]::new($cause.Message, $cause)
        }
        $Transport.LinuxIcmpViaHelper = $true
    }
    $Transport.LinuxIcmpChecked = $true
}

function Close-NetworkTraceLease {
    param ($Transport)

    $lease = $Transport.TraceLease
    if (!$lease) { return }
    try {
        if ($Transport.Capture) { $Transport.Capture.WatchElevationOwner($null) }
    } finally {
        $Transport.TraceLease = $null
        $lease.Dispose()
    }
}

function New-NetworkTraceTask {
    param ($Item, $Transport)
    if (!$Item.Hop) { return [Threading.Tasks.Task]::Delay(1000, $Transport.Token) }
    if ($IsLinux) {
        if ($Item.Protocol -eq 'ICMP') {
            Initialize-NetworkTraceLinuxIcmp $Transport -AllowPrompt:(!$Transport.Live)
        }
        if ($Item.Protocol -eq 'ICMP' -and $Transport.LinuxIcmpViaHelper) {
            if (!$Transport.TraceLease) {
                $peerOnly = $Transport.Capture -and !$Transport.Capture.OperatorUsesAccess
                $Transport.TraceLease = $Transport.ElevationGrant.BeginRun([bool]$peerOnly)
                if ($Transport.Capture) { $Transport.Capture.WatchElevationOwner([Action[bool]]$Transport.TraceLease.SetOperatorUse) }
            }
            return $Transport.TraceLease.ProbeLinuxAsync($Transport.Target, $Item.Hop, $Transport.TimeoutMs, $Transport.Token)
        }
        return $Transport.LinuxProbe::ProbeAsync($Transport.Target, ($Item.Protocol -eq 'UDP'), $Item.Hop, $Transport.TimeoutMs, $Transport.Token)
    }
    if ($Item.Protocol -eq 'UDP') {
        if (!$Transport.Udp) {
            $Item.OpeningUdp = $true
            $Transport.Udp = New-WindowsTraceUdp $Transport.Target $Transport.UdpCapture $Transport.ElevationGrant $Transport.Capture $Transport
            $Item.OpeningUdp = $false
            Write-Verbose "UDP replies via $($Transport.Udp.CaptureMethod)."
        }
        return $Transport.Udp.ProbeAsync($Item.Hop, $Transport.TimeoutMs, $Transport.Token)
    }
    $Transport.Options.Ttl = $Item.Hop
    if ($IsWindows) {
        return $Transport.WindowsProbe::PingAsync($Transport.Ping, $Transport.Target, $Transport.TimeoutMs, $Transport.Payload, $Transport.Options)
    }
    return $Transport.Ping.SendPingAsync($Transport.Target, $Transport.TimeoutMs, $Transport.Payload, $Transport.Options)
}

function Get-NetworkTraceCause {
    param ([Exception]$Exception)
    # Strip invocation wrappers while preserving the capture provider's guidance.
    while ($Exception.InnerException -and ($Exception -is [Management.Automation.MethodInvocationException] -or
        $Exception -is [Reflection.TargetInvocationException] -or $Exception -is [AggregateException])) {
        $Exception = $Exception.InnerException
    }
    $Exception
}

function Get-NetworkTraceError {
    param ([Exception]$Exception)
    $cause = Get-NetworkTraceCause $Exception
    if ($cause.Message) { return $cause.Message }
    'The traceroute worker stopped unexpectedly.'
}

function Resolve-NetworkTraceTarget {
    param ([string]$Name)
    try { $address = [Net.Dns]::GetHostAddresses($Name) | Select-Object -First 1 }
    catch [Net.Sockets.SocketException] { $address = $null }
    if (!$address) { throw "Could not resolve '$Name'. Check the hostname or enter an IP address." }
    $address
}

function Get-NetworkTraceSocketFailure {
    param ([Exception]$Exception)
    $cause = $Exception.GetBaseException()
    if ($cause -is [Net.Sockets.SocketException]) { $code = $cause.SocketErrorCode }
    elseif ($IsWindows -and $cause -is [ComponentModel.Win32Exception]) {
        # Windows Ping can surface IP Helper and Win32 errors without a reply.
        $code = switch ($cause.NativeErrorCode) {
            { $_ -in 1231,11002,11012 } { 'NetworkUnreachable' }
            { $_ -in 1232,11003 } { 'HostUnreachable' }
            11010 { 'TimedOut' }
            default { [Net.Sockets.SocketError]$cause.NativeErrorCode }
        }
    }
    elseif ($IsLinux -and $cause -is [ComponentModel.Win32Exception]) {
        $code = switch ($cause.NativeErrorCode) {
            4 { 'Interrupted' }
            11 { 'WouldBlock' }
            99 { 'AddressNotAvailable' }
            100 { 'NetworkDown' }
            101 { 'NetworkUnreachable' }
            102 { 'NetworkReset' }
            103 { 'ConnectionAborted' }
            104 { 'ConnectionReset' }
            105 { 'NoBufferSpaceAvailable' }
            110 { 'TimedOut' }
            111 { 'ConnectionRefused' }
            112 { 'HostDown' }
            113 { 'HostUnreachable' }
        }
    }
    else { return }
    if ($code -in 'NetworkDown','NetworkUnreachable','NetworkReset','HostDown','HostUnreachable','AddressNotAvailable',
        'ConnectionAborted','ConnectionReset','ConnectionRefused','TryAgain','Interrupted','WouldBlock','NoBufferSpaceAvailable','TimedOut') {
        $code.ToString()
    }
}

function Format-NetworkTraceKey {
    param ([string]$Key, $Hub)
    $grouped = $Key -replace '(.{8})(?=.)','$1 '
    $phrase = $Hub.VerificationWords($Key, (Join-Path $script:NetworkToolsRoot 'src/TraceWords.txt')).GetAwaiter().GetResult()
    if (!$phrase) { return $grouped }
    $phrase + "`n  " + $grouped
}

function Open-NetworkTraceTerminal {
    param ([hashtable]$State)

    $State.Encoding = [Console]::OutputEncoding
    $State.TreatControlC = [Console]::TreatControlCAsInput
    $State.Active = $true
    [Console]::OutputEncoding = [Text.Encoding]::UTF8
    [Console]::TreatControlCAsInput = $true
    [Console]::Write("`e[?1049h`e[?25l")
}

function Close-NetworkTraceTerminal {
    param ([hashtable]$State)

    if ($State.Active) {
        try { [Console]::Write("`e[0m`e[?25h`e[?1049l") }
        finally {
            [Console]::TreatControlCAsInput = $State.TreatControlC
            [Console]::OutputEncoding = $State.Encoding
            $State.Active = $false
        }
    }
}

function Read-NetworkTraceKey {
    param ([hashtable]$State)

    $key = $null
    if ($State.Width -and ($State.Width -ne [Console]::WindowWidth -or $State.Height -ne [Console]::WindowHeight)) {
        $State.Dirty = $State.PromptHidden = $true
    }
    while ([Console]::KeyAvailable) {
        $inputKey = [Console]::ReadKey($true)
        $scroll = Invoke-NetworkToolsScrollKey $State $inputKey
        if ($scroll -eq $false) {
            # The console delivers Ctrl+C as a key, so the pipeline token stays active.
            if ($inputKey.Key -eq [ConsoleKey]::C -and ($inputKey.Modifiers -band [ConsoleModifiers]::Control)) {
                $State.Interrupted = $true
            }
            return 'Quit'
        }
        if ($scroll) { $State.Dirty = $State.PromptHidden = $true }
        elseif ($inputKey.Key -in 'V','Y','Tab','D','N','S','A','Enter') { $key = if ($key) { 'Repeat' } else { $inputKey.Key } }
    }
    $key
}

function Format-NetworkTraceFrame {
    param ([hashtable]$State, [int]$Width, [int]$Height, [string]$Title, [object[]]$Rows, [string[]]$Messages, [int]$PromptCount, [string]$PeerLabel)

    $usable = $Width - 1
    $lines = [Collections.Generic.List[string]]::new()
    if ($Height -gt 1) { $lines.Add((Get-SnmpFitText $Title $usable)) }
    $promptLines = 0
    if (!$Rows.Count) {
        # Count wrapped lines, including the selected peer or request but not other list entries.
        if ($PeerLabel -and $Title.Length -gt $usable) {
            $Messages = @($PeerLabel) + $Messages
            $PromptCount++
        }
        $Rows = @(for ($i=0; $i -lt $Messages.Count; $i++) {
            $wrapped = @($Messages[$i] -split '\r?\n' | ForEach-Object { [regex]::Matches($_, ".{1,$usable}").Value })
            if ($i -lt $PromptCount) { $promptLines += $wrapped.Count }
            $wrapped
        })
    }
    if ($Rows.Count -and $Rows[0] -isnot [string]) {
        # Page the rendered lines so a wrapped IPv6 address or hostname can
        # never push the headings or another responder out of the viewport.
        $table = if ($usable -lt 79) {
            $columns = @(@{n='Hop';e={$_.Hop};width=3}, @{n='Protocol';e={$_.Protocol};width=8}, @{ n='Responders'; e={
                if ($_.Responders.Count) { ($_.Responders | ForEach-Object { if ($_.HostName) { "$($_.Address) $($_.HostName)" } else { $_.Address } }) -join ', ' } else { '*' }
            } }, @{ n='Loss%'; e={$_.LossPercent}; width=6 }, @{n='AvgMs';e={$_.AvgMs};width=9})
            if ($Rows[0].IsLocal -or $Rows[0].Source) {
                $columns = @(@{n='Source';e={if ($_.TraceKind -eq 'PeerLink') { "Link $($_.Source)" } else { $_.Source }};width=10}) + $columns
            }
            $Rows | Format-Table -Property $columns -Wrap
        } else { $Rows | Format-Table }
        $rendered = @($table | Out-String -Stream -Width $usable | Where-Object { $_.Trim() })
        $heading = 0
        while ($heading -lt $rendered.Count -and $rendered[$heading] -notmatch '^\s*(?:\x1b\[[0-9;]*m)*-') { $heading++ }
        $heading = [Math]::Min($heading + 1, $rendered.Count)
        if ($heading -lt $Height - $lines.Count - 1) {
            for ($i = 0; $i -lt $heading; $i++) { $lines.Add($rendered[$i]) }
        }
        $Rows = @($rendered | Select-Object -Skip $heading)
    }
    $State.PageSize = [Math]::Max(0, $Height - $lines.Count - 1)
    $State.Scroll = [Math]::Clamp([int64]$State.Scroll, 0L, [Math]::Max(0, $Rows.Count - $State.PageSize))
    $end = [Math]::Min($Rows.Count, $State.Scroll + $State.PageSize)
    for ($i = $State.Scroll; $i -lt $end; $i++) { $lines.Add($Rows[$i]) }
    while ($lines.Count -lt $Height - 1) { $lines.Add('') }
    $keys = ' Esc/Q/Ctrl+C quit  ↑/↓ PgUp/PgDn Home/End scroll'
    if ($Rows.Count -gt $State.PageSize -and $State.PageSize) {
        $more = "rows $($State.Scroll + 1)-$end of $($Rows.Count)"
        $gap = $usable - $keys.Length - $more.Length
        $keys = if ($gap -gt 0) { $keys + (' ' * $gap) + $more } else { "$more  $keys" }
    }
    $State.PromptHidden = $promptLines -gt 0 -and ($State.Scroll -gt 0 -or $promptLines -gt $State.PageSize)
    if ($State.PromptHidden) { $keys = ' Scroll up or enlarge the window to decide. Q quits.' }
    $lines.Add("`e[7m$(Get-SnmpFitText $keys $usable)`e[0m")
    return ,$lines.ToArray()
}

function Update-NetworkTraceTerminal {
    param ([hashtable]$State, [scriptblock]$GetFrame)

    $width = [Console]::WindowWidth
    $height = [Console]::WindowHeight
    if ($width -lt 2 -or $height -lt 1) { $State.Dirty = $State.PromptHidden = $true; return }
    if ($width -ne $State.Width -or $height -ne $State.Height) {
        [Console]::Write("`e[2J")
        $State.Width = $width
        $State.Height = $height
        $State.Dirty = $true
    }
    if ($State.Dirty) {
        $frame = & $GetFrame
        if ($State.CsvError) { $frame.Title = "CSV recording stopped · $($frame.Title)" }
        $lines = Format-NetworkTraceFrame $State $width $height @frame
        Write-NetworkToolsTerminalFrame $lines $height
        $State.Dirty = $false
    }
}

function Resolve-NetworkTraceOutput {
    param ([string]$Path,[string[]]$Extensions,[switch]$Append)
    $provider = $drive = $null
    $file = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path,[ref]$provider,[ref]$drive)
    if ($provider.Name -ne 'FileSystem' -or [IO.Path]::GetExtension($file) -notin $Extensions) {
        throw "Choose a local file ending in $($Extensions -join ' or ')."
    }
    if ($IsWindows -and ($file.StartsWith('\\') -or [IO.DriveInfo]::new([IO.Path]::GetPathRoot($file)).DriveType -eq 'Network')) {
        throw 'Choose a folder on a local drive.'
    }
    if (![IO.Directory]::Exists([IO.Path]::GetDirectoryName($file))) { throw "Output folder does not exist for $file." }
    if (!$Append -and (Test-Path -LiteralPath $file)) { throw "File already exists. Choose a new name for $file." }
    $file
}

function Find-NetworkTraceBrowser {
    if ($IsWindows) {
        $elevated = Test-DhcpPacketPrivileges
        $folders = @(
            [Environment]::GetFolderPath('ProgramFilesX86')
            [Environment]::GetFolderPath('ProgramFiles')
            if (!$elevated) { $env:LOCALAPPDATA }
        )
        foreach ($folder in $folders) {
            if (!$folder) { continue }
            foreach ($suffix in 'Microsoft/Edge/Application/msedge.exe','Google/Chrome/Application/chrome.exe','Chromium/Application/chrome.exe') {
                $file = Join-Path $folder $suffix
                if ([IO.File]::Exists($file)) { return $file }
            }
        }
        if ($elevated) { return }
    }
    foreach ($name in 'msedge','microsoft-edge','google-chrome','google-chrome-stable','chromium','chromium-browser') {
        $browser = Get-Command $name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if (!$browser) { continue }
        if ($IsLinux -and (Test-NetworkTraceSnap $browser.Source)) { continue }
        return $browser.Source
    }
}

function Test-NetworkTraceSnap {
    param ([string]$Path)
    # Ubuntu also installs a shell wrapper for the snap in /usr/bin.
    if ($Path -match '/snap/' -or (Get-Item -LiteralPath $Path).Target -match '/snap/|/bin/snap$') { return $true }
    $stream = [IO.File]::OpenRead($Path)
    try {
        $buffer = [byte[]]::new(8192)
        $count = $stream.Read($buffer,0,$buffer.Length)
        $header = [Text.Encoding]::ASCII.GetString($buffer,0,$count)
        return $header.StartsWith('#!') -and $header -match '/snap/bin/|snap run chromium'
    } finally { $stream.Dispose() }
}

function New-NetworkTraceGraph {
    param ($Path,$RawCounts,[Management.Automation.PSCmdlet]$Cmdlet)
    $file = Resolve-NetworkTraceOutput $Path @('.svg','.png')
    $browser = $null
    if ([IO.Path]::GetExtension($file) -eq '.png') {
        if ($IsLinux -and [IO.File]::ReadAllText('/proc/self/status') -match '(?m)^Uid:\s+\d+\s+0\b') {
            throw 'PNG export cannot run a sandboxed browser as root. Choose a .svg file instead.'
        }
        $browser = Find-NetworkTraceBrowser
        if (!$browser) { throw 'PNG export requires Edge, Chrome or Chromium installed outside Snap. Choose a .svg file instead.' }
    }
    # Test write access now. The eventual write also refuses to replace any intervening file.
    [IO.FileStream]::new($file,'CreateNew','Write','None',4096,[IO.FileOptions]::DeleteOnClose).Dispose()
    @{ File=$file; Browser=$browser; RawCounts=[bool]$RawCounts; Renderer=("$(Initialize-NetworkTraceHub).TraceGraph" -as [type]); Cmdlet=$Cmdlet }
}

function Write-NetworkTraceGraph {
    param ($Graph,$Rows,
        [Threading.CancellationToken]$StopToken = [Threading.CancellationToken]::None,
        [Threading.CancellationToken]$PipelineStopToken = [Threading.CancellationToken]::None)
    if (!$Rows.Count -or $Graph.Cmdlet.Stopping -or $StopToken.IsCancellationRequested -or $PipelineStopToken.IsCancellationRequested) { return }
    $file = $Graph.File
    $reason = $null
    try {
        $json = ConvertTo-Json -InputObject @($Rows) -Depth 8 -Compress
        $svg = $Graph.Renderer::Render($json,$Graph.RawCounts)
        $bytes = [Text.Encoding]::UTF8.GetBytes($svg)
        if ($Graph.Browser) {
            try { $bytes = $Graph.Renderer::Png($Graph.Browser,$bytes) }
            catch {
                $reason = Get-NetworkTraceError $_.Exception
                $file = [IO.Path]::ChangeExtension($Graph.File,'.svg')
                if ([IO.File]::Exists($file) -or [IO.Directory]::Exists($file)) {
                    $file = [IO.Path]::ChangeExtension($Graph.File,"$([guid]::NewGuid().ToString('N')).svg")
                }
            }
        }
        if ($Graph.Cmdlet.Stopping -or $StopToken.IsCancellationRequested -or $PipelineStopToken.IsCancellationRequested) { return }
        $Graph.Renderer::Save($file,$bytes)
        if ($reason) { Write-Warning "PNG rendering failed. $reason Saved SVG to $file" }
    } catch {
        Write-Warning "Could not save graph to $file. $reason $(Get-NetworkTraceError $_.Exception)"
    }
}

function Sync-NetworkTraceRecording {
    param ($Hub,$Terminal,[switch]$Final)
    if ($Final) { $Terminal.CsvError = $Hub.CommandRecordingError }
    elseif (!$Terminal.CsvError) {
        try { $Hub.FlushCommand($false) }
        catch {
            $Terminal.CsvError = Get-NetworkTraceError $_.Exception
            $Terminal.Dirty = $true
        }
    }
    if ($Terminal.CsvError -and !$Terminal.Warned -and ($Final -or !$Terminal.Active)) {
        Write-Warning $Terminal.CsvError
        $Terminal.Warned = $true
    }
}

function Get-NetworkTraceComparisonRows {
    param ($Sides, $Target, $MaxHops, $IncludeProbes, [switch]$OmitSourceKey, [switch]$ForGraph)
    $index = 0
    foreach ($side in $Sides) {
        $index++
        foreach ($hop in $side.Hops.Values) {
            $row = Get-NetworkTraceHopResult $hop $Target $MaxHops -IncludeProbes:$IncludeProbes
            $row.PSTypeNames.Insert(0, 'NetworkTools.TraceComparisonHopResult')
            $row | Add-Member -NotePropertyMembers @{
                Source = $side.Name; SourceAddress = $side.Address; IsLocal = $side.IsLocal
                HistoryGap = $side.Gap
                TraceKind = if ($side.LinkPeer) { 'PeerLink' } else { 'Destination' }
                LinkPeer = $side.LinkPeer
            }
            if ($ForGraph) {
                $row | Add-Member -NotePropertyMembers @{ SourceId=$index; SourceDirect=$side.Direct; SourceState=$side.State }
            }
            if (!$OmitSourceKey) { $row | Add-Member -NotePropertyName SourceKey -NotePropertyValue $side.SourceKey }
            $row
        }
    }
}

function Get-NetworkTraceComparisonBudget {
    param ([int]$Rounds, [int]$Hops, [int]$TimeoutMs)
    # Both protocols run independently. Include the one-second round interval
    # and a fixed startup and delivery allowance after approval.
    if ($Rounds -gt 0) { [timespan]::FromMilliseconds(30000L + $Rounds * (1000L + $Hops * $TimeoutMs)) }
}

function Add-NetworkTraceComparisonSamples {
    param ($Side, $Samples, $AsObject, $Resolver)
    foreach ($point in $samples) {
        if ($point.Sequence -le $side.Last) { continue }
        if ($point.Sequence -ne $side.Last + 1) { $side.Gap = $true }
        $side.Last = $point.Sequence
        $started = if ($null -ne $point.Time) { [DateTimeOffset]::FromUnixTimeMilliseconds($point.Time) }
        $hop = Add-NetworkTraceReading $side.Hops $point.Hop $point.Protocol $started $point.Address $point.Ms $point.Reached $null $AsObject $point.Status -PeerReading:(!$side.IsLocal)
        if ($Resolver) {
            $hop.Resolver = $Resolver
            $hop.FromPeer = !$side.IsLocal
            $Resolver.Track($point.Address,$hop.FromPeer)
        }
        if ($AsObject) {
            $hop.Probes.Add([pscustomobject]@{
                Sequence = $point.Sequence; Round = $point.Round; Time = $started; Protocol = $point.Protocol
                Address = $point.Address; LatencyMs = $point.Ms; Reached = $point.Reached
                Status = $point.Status
            })
        }
    }
}

function Update-NetworkTracePrompt {
    param ($Prompt,$Terminal,$Id,$Key,$Messages)
    if ($Prompt.Prompt -ne $Id) {
        $Prompt.Prompt = $Id
        $Prompt.Quiet = $Prompt.Notice = $null
        $Prompt.Messages = @(& $Messages)
        $Terminal.Scroll = 0
        $Terminal.Dirty = $true
        return
    }
    if ($Prompt.Notice -and $Prompt.Quiet.ElapsedMilliseconds -ge 1100) {
        $Prompt.Notice = $null
        $Terminal.Dirty = $true
    }
    if ($Terminal.PromptHidden) {
        $Prompt.Quiet = $null
        return
    }
    if ($Key -notin 'V','Y','N','A','Repeat') { return $Key }
    if (!$Prompt.Quiet -or $Key -eq 'Repeat' -or $Prompt.Quiet.ElapsedMilliseconds -lt 1100) {
        if ($Prompt.Quiet) { $Prompt.Quiet.Restart() }
        $Prompt.Notice = 'Too soon. Release the key, wait a second, then try again.'
        $Terminal.Dirty = $true
        return
    }
    $Key
}

function Start-NetworkTracePrompt {
    param ($Prompt,$Terminal)
    if ($Terminal.PromptHidden) { $Prompt.Quiet = $null; return }
    if ($Prompt.Prompt -and !$Prompt.Quiet -and !$Terminal.Dirty) {
        # No approval queued before or during the first paint can apply to this prompt.
        $queued = Read-NetworkTraceKey $Terminal
        if ($queued -eq 'Quit') { return 'Quit' }
        $Prompt.Quiet = [Diagnostics.Stopwatch]::StartNew()
        if ($queued -in 'V','Y','N','A','Repeat') {
            $Prompt.Notice = 'Too soon. Release the key, wait a second, then try again.'
            $Terminal.Dirty = $true
        }
    }
}

function Confirm-NetworkTracePeer {
    param ($Hub,$View,$Remote,$Prompt,$Terminal,$Key,[switch]$Listening)
    $changed = $Remote.expected -and !$Remote.verified
    $decision = Update-NetworkTracePrompt $Prompt $Terminal "$($Remote.id)/$($Remote.key)" $Key {
        "Yours: $(Format-NetworkTraceKey $View.key $Hub)"
        "Presented: $(Format-NetworkTraceKey $Remote.key $Hub)"
        if ($changed) { "Key changed. Previous fingerprint: $($Remote.expected)" }
        elseif ($Remote.verified) { 'Saved verified key. Y to pair.' }
        else { 'Y to pair once without saving.' }
        'Compare both ways over a trusted channel. V to verify and remember.'
        if ($Listening) { 'N to refuse this connection.' }
    }
    if ($decision -eq 'V' -or ($decision -eq 'Y' -and !$changed)) {
        if ($decision -eq 'V') { $Hub.Change($Remote.id,'verify','',$Remote.key) }
        $Hub.Change($Remote.id,'approve','',$Remote.key)
    } elseif ($Listening -and $decision -eq 'N') {
        $Hub.Change($Remote.id,'refuse','',$Remote.key)
    } else { return }
    $Prompt.Prompt = $Prompt.Notice = $null
    $Prompt.Messages = @('Waiting for the other operator to approve pairing…')
    $Terminal.Dirty = $true
}

function Test-NetworkTraceNonInteractive {
    param ([string[]]$Arguments = [Environment]::GetCommandLineArgs())
    # Minimum prefix lengths for pwsh options that consume the following argument.
    # In particular, -i is interactive, while -inp takes an input format.
    $valuedOptions = @{
        executionpolicy=2; encodedcommand=1; encodedarguments=8; inputformat=3; outputformat=1
        workingdirectory=2; windowstyle=1; configurationname=6; configurationfile=17
        custompipename=3; settingsfile=8
    }
    # Only host switches count. The first argument is the executable.
    for ($i = 1; $i -lt $Arguments.Count; $i++) {
        $arg = $Arguments[$i].Trim().ToLowerInvariant()
        if ($arg -cnotmatch '^(?:/|[-\u2013\u2014\u2015]{1,2})([a-z]+)$') { break }
        $option = $Matches[1]
        if ($option.Length -ge 4 -and 'noninteractive'.StartsWith($option,[StringComparison]::Ordinal)) { return $true }
        if ('file'.StartsWith($option,[StringComparison]::Ordinal) -or
            'command'.StartsWith($option,[StringComparison]::Ordinal) -or $option -in 'cwa','commandwithargs') { break }
        if ($option -in 'ep','ec','ea','if','of','wd') { $i++; continue }
        foreach ($name in $valuedOptions.Keys) {
            if ($option.Length -ge $valuedOptions[$name] -and $name.StartsWith($option,[StringComparison]::Ordinal)) {
                $i++
                break
            }
        }
    }
    $false
}

function Test-NetworkTraceLiveTerminal {
    $Host.Name -eq 'ConsoleHost' -and $Host.UI.SupportsVirtualTerminal -and
        ![Console]::IsInputRedirected -and ![Console]::IsOutputRedirected -and !(Test-NetworkTraceNonInteractive)
}

function ConvertTo-NetworkTraceFingerprint {
    param ([string]$Value)
    $value = $Value -replace '[:\s-]',''
    if ($value -notmatch '^[0-9a-f]{64}$') { throw 'PeerFingerprint requires the full SHA-256 fingerprint (64 hexadecimal digits).' }
    $value.ToUpperInvariant()
}

function Resolve-NetworkTraceListenAddress {
    param ($LocalAddress)
    if ($LocalAddress) {
        $ip = ConvertTo-NetworkInput $LocalAddress -Field 'Local address'
        if ($ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }
        if ($ip.Equals([ipaddress]::Any) -or [ipaddress]::new($ip.GetAddressBytes()).Equals([ipaddress]::IPv6Any)) {
            throw 'Choose a single local interface address for -LocalAddress.'
        }
        return $ip.ToString()
    }
    $addresses = @(foreach ($adapter in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if (Test-NetworkAdapterUp $adapter) {
            foreach ($entry in $adapter.GetIPProperties().UnicastAddresses) { $entry.Address.ToString() }
        }
    }) | Sort-Object -Unique
    $choices = @($addresses -notmatch '^(127\.|169\.254\.|::1$|fe[89ab][0-9a-f]:)')
    if ($choices.Count -eq 1) { return $choices[0] }
    throw "Select -LocalAddress from the available addresses: $($addresses -join ', ')."
}

function Start-NetworkTraceListener {
    param ($LocalAddress,$Port,$PeerFingerprint,$DisplayName,$AutoAccept,$Live,$StopToken,$AsObject,$PipelineStopToken)
    $address = Resolve-NetworkTraceListenAddress $LocalAddress
    $pins = @(foreach ($pin in $PeerFingerprint) {
        ConvertTo-NetworkTraceFingerprint $pin
    })
    $manifest = Join-Path $script:NetworkToolsRoot 'Network-Tools.psd1'
    $jobs = [Collections.Generic.List[object]]::new()
    $traceWarnings = New-NetworkTraceWarnings $Live
    $terminal = @{ Scroll = 0; PageSize = 1; Dirty = $true }
    $prompt = @{}
    $hub = New-NetworkTraceHub
    try {
        if ($DisplayName) { $hub.SetDisplayName($DisplayName) }
        $hub.ListenerAutoAccept = $AutoAccept
        $hub.Listen($address,$Port)
        $endpoint = $items = $null
        $detail = $false
        if ($Live) { Open-NetworkTraceTerminal $terminal }
        $selected = $lastStatus = $notice = $null
        $refresh = $false
        while (!$StopToken.IsCancellationRequested -and !$PipelineStopToken.IsCancellationRequested) {
            $key = if ($Live -and !$refresh) { Read-NetworkTraceKey $terminal }
            $refresh = $false
            if ($key -eq 'Quit') { break }
            Update-NetworkTraceJobs $hub $jobs $manifest 8 -Reported $traceWarnings -ElevationGrant (Get-NetworkToolsTerminalGrant)
            if ($null -eq $items -or $view.revision -ne $hub.Revision) {
                $terminal.Dirty = $true
                try {
                    $view = $hub.View('')
                    if (!$view.listenerError) {
                        $items = [Collections.Generic.List[object]]::new()
                        $history = [Collections.Generic.List[object]]::new()
                        foreach ($p in $view.peers) {
                            if (!$p.key) { continue }
                            $connected = $p.status -ne 'Disconnected'
                            try {
                                if ($connected -and !$p.approved) {
                                    $pinned = $p.key -in $pins -and (!$p.expected -or $p.verified)
                                    if (!$p.withdrawn -and ($pinned -or (!$Live -and $p.verified))) {
                                        $hub.Change($p.id,'listenerApprove','',$p.key)
                                        continue
                                    }
                                    if (!$Live) { $hub.Change($p.id,'disconnect','',$p.key); continue }
                                }
                                $who = "$($p.name) [$($p.address)]".Trim()
                                if ($connected) { $items.Add(@{ Peer=$p; Id=$p.id; Text="$who  $($p.status)" }) }
                                foreach ($x in $p.traces) {
                                    if (!$x.incoming) { continue }
                                    $active = $x.state -in 'Pending','Serving','Running' -or $x.localState -eq 'Running'
                                    if (!$active -and !$x.error -and (!$Live -or !$x.localState)) { continue }
                                    if (!$Live -and $x.state -eq 'Pending') {
                                        # The hub already applied saved and session permissions, except to loopback.
                                        $hub.Change($p.id,'decline',$x.id,$p.key)
                                        continue
                                    }
                                    $rounds = if ($x.rounds) { "$($x.rounds) rounds" } else { 'continuous' }
                                    $text = "$who  $($x.state)  $($x.target)  $($x.probe)  $rounds  $($x.hops) hops  $($x.timeout) ms"
                                    if ($x.error) { $text += "  $($x.error)" }
                                    $entry = @{ Peer=$p; Trace=$x; Id="$($p.id)/$($x.streamId)"; Text=$text }
                                    if ($active) { $items.Add($entry) } else { $history.Add($entry) }
                                }
                            } catch [Management.Automation.MethodInvocationException] { $notice = Get-NetworkTraceError $_.Exception }
                        }
                        $items.AddRange($history)
                        $status = $items.Text -join "`n"
                    }
                } catch {
                    # Never apply input to a stale selection or a partially rebuilt list.
                    $items = $terminal.AutoOff = $null
                    $prompt = @{}
                    $detail = $false
                    if ($Live) {
                        $refreshError = Get-NetworkTraceError $_.Exception
                        try {
                            Update-NetworkTraceTerminal $terminal {
                                @{ Title='Retrying listener refresh'; Messages=@($refreshError) }
                            }
                        } catch { Write-NetworkTraceWarning $traceWarnings $_.Exception }
                        $terminal.PromptHidden = $true
                    } else { Write-NetworkTraceWarning $traceWarnings $_.Exception }
                    Start-Sleep -Milliseconds 100
                    continue
                }
                if ($view.listenerError) { throw $view.listenerError }
                if (!$endpoint) {
                    $endpoint = $view.listening
                    if (!$Live) { Write-Information "Listening on $endpoint. Press Ctrl+C to stop." -InformationAction Continue }
                }
                if ($status -ne $lastStatus) {
                    $lastStatus = $status
                    $terminal.Dirty = $true
                    if ($AsObject) {
                        [pscustomobject]@{ Listening=$endpoint; Activity=@($items.Text); Time=[datetime]::UtcNow }
                    }
                }
            }
            if ($Live) {
                $index = [array]::IndexOf(@($items.Id),$selected)
                if (($index -lt 0 -and ($selected -or $items.Count)) -or ($key -eq 'Tab' -and $items.Count)) {
                    $detail = $false
                    $terminal.Scroll = 0
                    $index = if ($items.Count) { ($index + 1) % $items.Count } else { -1 }
                    $key = $null
                    $notice = $null
                    $terminal.Dirty = $true
                }
                if ($traceWarnings.Notice) {
                    $notice = $traceWarnings.Notice
                    $traceWarnings.Notice = $null
                    $terminal.Dirty = $true
                }
                $item = if ($index -ge 0) { $items[$index] }
                $selected = $item.Id
                $p = $item.Peer
                $x = $item.Trace
                try {
                    if (!$item) { $prompt = @{ Messages=@('Waiting for peers…') } }
                    elseif (!$x -and !$p.approved) { Confirm-NetworkTracePeer $hub $view $p $prompt $terminal $key -Listening }
                    elseif ($x.state -eq 'Pending') {
                        $decision = Update-NetworkTracePrompt $prompt $terminal $selected $key {
                            'Y to allow this trace. N to decline.'
                        }
                        if ($decision -in 'Y','N') {
                            $action = if ($decision -eq 'Y') { 'allow' } else { 'decline' }
                            $hub.Change($p.id,$action,$x.id,$p.key)
                        }
                    } else {
                        if ($x) {
                            $canStop = $x.state -in 'Serving','Running' -or $x.localState -eq 'Running'
                            $prompt = @{ Messages=@(
                                if ($canStop) { 'S to stop this trace. Enter to view hops.' }
                                else { 'Enter to view hops.' }
                            ) }
                            if ($canStop -and $key -eq 'S') {
                                $hub.Change($p.id,'cancel',$x.id,$p.key)
                                $refresh = $true
                            } elseif ($key -eq 'Enter') {
                                if (!$x.open -and $x.state -eq 'Serving') {
                                    $hub.Change($p.id,'listenerOpen',$x.id,$p.key)
                                    $refresh = $true
                                }
                                $detail = !$detail
                                $terminal.Scroll = 0
                                $terminal.Dirty = $true
                            }
                        } else {
                            $session = "$($p.id)/$($p.connection)"
                            if ($p.ready -and !$p.always -and !$p.auto) {
                                $decision = Update-NetworkTracePrompt $prompt $terminal "$session/auto" $key {
                                    'D to disconnect this peer.'
                                    'A to turn session auto-accept on.'
                                }
                                if ($decision -eq 'A') {
                                    $hub.SetListenerAuto($p.id,$p.key,$p.connection,$true)
                                    $refresh = $true
                                }
                            } else {
                                $prompt = @{ Messages=@(
                                    'D to disconnect this peer.'
                                    if ($p.always) { 'Saved auto-accept is on.' }
                                    elseif ($p.ready) { 'A to turn session auto-accept off.' }
                                ) }
                                if ($key -eq 'A' -and $terminal.AutoOff -eq $session -and !$terminal.PromptHidden) {
                                    $hub.SetListenerAuto($p.id,$p.key,$p.connection,$false)
                                    $refresh = $true
                                }
                            }
                            if ($key -eq 'D') { $hub.Change($p.id,'refuse','',$p.key); $refresh = $true }
                        }
                    }
                } catch [Management.Automation.MethodInvocationException] {
                    $notice = Get-NetworkTraceError $_.Exception
                    $terminal.Dirty = $true
                }
                if ($refresh) { continue }
                try {
                    Update-NetworkTraceTerminal $terminal {
                        if ($detail -and $x) {
                            $rows = @(if ($x.localState) {
                                foreach ($source in $hub.ListenerSummary($p.id,$x.streamId)) {
                                    foreach ($row in $source.rows) {
                                        $row.PSTypeNames.Insert(0,'NetworkTools.TraceComparisonHopResult')
                                        $row | Add-Member -NotePropertyMembers @{ Source=$source.name; IsLocal=$source.id -eq 'local'; TraceKind='Destination' }
                                        $row
                                    }
                                }
                            })
                            $keys = if ($canStop) { 'Enter to return · S to stop' } else { 'Enter to return' }
                            $empty = if ($canStop) { 'Waiting for samples…' } else { 'No samples received.' }
                            return @{ Title="$keys · $($item.Text)"; Rows=$rows; Messages=@($empty) }
                        }
                        @{ Title="Listening on $endpoint  ·  Tab to select"
                           PromptCount=$(if ($item) { 1 + $prompt.Messages.Count } else { 0 })
                           Messages=@(
                               if ($item) { "> $($item.Text)" }
                               $prompt.Messages
                               if ($prompt.Notice) { $prompt.Notice }
                               if ($notice) { $notice }
                               foreach ($other in $items) { if ($other.Id -ne $selected) { "  $($other.Text)" } }
                           ) }
                    }
                    $terminal.AutoOff = if (!$x -and $p.ready -and $p.auto -and !$p.always) { $session }
                } catch {
                    # A failed paint cannot authorize a decision or end the listener.
                    $detail = $false
                    $prompt = @{}
                    $terminal.AutoOff = $null
                    $terminal.Dirty = $terminal.PromptHidden = $true
                    $notice = Get-NetworkTraceError $_.Exception
                }
                if ((Start-NetworkTracePrompt $prompt $terminal) -eq 'Quit') { break }
            }
            Start-Sleep -Milliseconds 100
        }
    } finally {
        try {
            $hub.Dispose()
            foreach ($entry in $jobs) { Remove-Job $entry.Job -Force -ErrorAction SilentlyContinue }
        } finally {
            if ($Live) {
                Close-NetworkTraceTerminal $terminal
                foreach ($message in $traceWarnings.Seen) { Write-Warning "Traceroute: $message" }
            }
        }
    }
}

function Update-NetworkTracePairing {
    param ($Hub, $View, $Contacts, $Pairing, $Terminal, $Live, $Key)
    $waiting = $ask = $null
    # The connection can drop between the view and the decision. The next view shows what happened.
    $dropped = { param ($Failure) (Get-NetworkTraceError $Failure.Exception) -eq 'Peer connection changed.' }
    foreach ($contact in $contacts) {
        $remote = $contact.Remote = $view.peers.Where({ $_.id -eq $contact.Id })[0]
        $name = $contact.Endpoint.Spec
        if (!$remote -or $remote.status -eq 'Disconnected') {
            throw "Could not connect to $name. $($remote.error) Check the address, port and peer listener."
        }
        if ($remote.ready) { continue }
        if (!$waiting) { $waiting = $contact }
        # The key can outlast a connection that is being retried.
        if ($remote.status -ne 'Awaiting approval' -or $remote.approved) { continue }
        if ($contact.Pin -and $contact.Pin -ne $remote.key) { throw "The SHA-256 fingerprint presented by $name does not match -PeerFingerprint." }
        $changed = $remote.expected -and !$remote.verified
        if ($remote.verified -or ($contact.Pin -and !$changed)) {
            try { $hub.Change($contact.Id,'approve','',$remote.key) }
            catch { if (!(& $dropped $_)) { throw } }
        } elseif (!$Live) {
            if ($changed) { throw "The saved fingerprint for $name changed. Verify the new key interactively before retrying." }
            throw "Unverified peer $name. Verify it interactively or supply its independently confirmed -PeerFingerprint."
        } elseif (!$ask) { $ask = $contact }
    }
    if (!$waiting) { return $true }
    if ($ask) {
        $remote = $ask.Remote
        $Pairing.Name = $ask.Endpoint.Spec
        try { Confirm-NetworkTracePeer $hub $view $remote $Pairing $terminal $key }
        catch { if (!(& $dropped $_)) { throw } }
    } elseif ($Pairing.Prompt -or $Pairing.Name -ne $waiting.Endpoint.Spec) {
        $Pairing.Prompt = $Pairing.Notice = $null
        $Pairing.Name = $waiting.Endpoint.Spec
        $Pairing.Messages = @('Waiting for the other operator to approve pairing…')
        $terminal.Dirty = $true
    }
    return $false
}

function Update-NetworkTraceLinks {
    param ($Links,$View,$AsObject,$Resolver)
    $waiting = $false
    foreach ($peer in $View.peers) {
        $link = $peer.traces.Where({ $_.id -eq 'link' })[0]
        if (!$link) { continue }
        $name = if ($peer.name) { $peer.name } else { $peer.address }
        if (!$Links.Contains($peer.id)) {
            $Links[$peer.id] = @(
                @{ IsLocal=$true; Name='Local'; Address=$peer.local; SourceKey=$View.key; Target=$peer.address; Hops=@{}; Last=0L; Gap=$false }
                @{ IsLocal=$false; Address=$peer.address; SourceKey=$peer.key; Target=$peer.local; Hops=@{}; Last=0L; Gap=$false }
            )
        }
        $outbound,$inbound = $Links[$peer.id]
        $outbound.LinkPeer = $inbound.LinkPeer = $name
        $inbound.Name = $name
        Add-NetworkTraceComparisonSamples $outbound $link.local $AsObject $Resolver
        Add-NetworkTraceComparisonSamples $inbound $link.remote $AsObject $Resolver
        if ($link.localState -eq 'Running' -or ($peer.ready -and $link.state -eq 'Running')) { $waiting = $true }
    }
    $waiting
}

function Get-NetworkTraceLinkRows {
    param ($Links,$AsObject,$OmitSourceKey)
    foreach ($pair in $Links.Values) {
        foreach ($direction in $pair) {
            Get-NetworkTraceComparisonRows @($direction) $direction.Target 30 $AsObject -OmitSourceKey:$OmitSourceKey |
                Sort-Object Hop
        }
    }
}

function Set-NetworkTracePeerFailure {
    param ($Contact, $Contacts, $Reason)
    $Contact.Failure = "Peer $($Contact.Endpoint.Spec): $Reason"
    $Contact.Done = $true
    if ($Contacts.Count -eq 1) { throw $Contact.Failure }
    if (!$Contact.Live) { Write-Warning $Contact.Failure }
}

function Invoke-NetworkTraceComparison {
    param ([string[]]$Peer, [string[]]$PeerFingerprint, $LocalAddress, $Target, $Probe, $Count, $MaxHops, $TimeoutMs, $UdpCapture, $AsObject, $Live, $StopToken, [switch]$OmitSourceKey, $Resolver, [string]$DisplayName, $Graph, $CsvPath, [switch]$Append, [switch]$IncludePeerLink, $ElevationGrant, [Threading.CancellationToken]$PipelineStopToken = [Threading.CancellationToken]::None)
    if ($Count -gt 30 -or $TimeoutMs -gt 3000) { throw 'Peer comparisons support up to 30 rounds and a timeout up to 3000 ms.' }
    if ($PeerFingerprint -and $PeerFingerprint.Count -ne $Peer.Count) {
        throw 'Supply one -PeerFingerprint per peer in the same order as -Peer, or omit -PeerFingerprint.'
    }
    if ($LocalAddress) { $LocalAddress = (ConvertTo-NetworkInput $LocalAddress -Field 'Local address').ToString() }
    # Resolve the whole list before dialing. Keep each pin bound to its original endpoint.
    $seen = @{}
    $contacts = @(for ($i = 0; $i -lt $Peer.Count; $i++) {
        $endpoint = ConvertTo-BandwidthTestEndpoint $Peer[$i] 13581 '-Peer'
        $ip = ConvertTo-NetworkInput $endpoint.Host -Field 'Peer' -AllowHostname -NormalizeHostname
        if ($ip -is [string]) { $ip = Resolve-NetworkTraceTarget $ip }
        $address = Get-BandwidthTestAddressText $ip
        $key = "[$address]:$($endpoint.Port)"
        if ($seen[$key]) { throw "Duplicate peer endpoint $key. Specify each peer only once." }
        $seen[$key] = $true
        $pin = if ($PeerFingerprint) {
            ConvertTo-NetworkTraceFingerprint $PeerFingerprint[$i]
        }
        @{ Endpoint = $endpoint; Address = $address; Pin = $pin; Live = $Live
           Side = @{ IsLocal = $false; Hops = @{}; Last = 0L; Gap = $false } }
    })
    if (!$ElevationGrant) { $ElevationGrant = Get-NetworkToolsTerminalGrant }
    $manifest = Join-Path $script:NetworkToolsRoot 'Network-Tools.psd1'
    $hub = New-NetworkTraceHub
    $jobs = [Collections.Generic.List[object]]::new()
    $traceWarnings = New-NetworkTraceWarnings $Live
    $local = @{ IsLocal = $true; Name = 'Local'; Hops = @{}; Last = 0L; Gap = $false }
    $sides = @($local) + $contacts.Side
    $links = [ordered]@{}
    $linkFeed = $null
    $budget = Get-NetworkTraceComparisonBudget $Count $MaxHops $TimeoutMs
    $feed = $null
    $lastFrame = ''
    $terminal = @{ Scroll = 0; PageSize = 1 }
    $pairing = @{}
    $getFrame = {
        if ($feed) {
            $states = @(
                foreach ($contact in $contacts) { if ($contact.Failure) { $contact.Failure } }
                foreach ($contact in $contacts) {
                    if ($contact.Failure) { continue }
                    if ($contact.WaitForRequest) { "$($contact.Endpoint.Spec) pending" }
                    else { "$($contact.Side.Name) $($contact.Trace.state)" }
                }
            )
            @{
                Title = "$Target · Local $($local.State) · $($states -join ' · ')"
                Rows = @(
                    Get-NetworkTraceComparisonRows $sides $Target $MaxHops $false -OmitSourceKey |
                        Sort-Object Hop,Protocol,@{e='IsLocal';Descending=$true} -Stable
                    if ($IncludePeerLink) { Get-NetworkTraceLinkRows $links $false $true }
                )
            }
        } else {
            @{ Title = "Pairing with $($pairing.Name) for $Target"; PeerLabel=$pairing.Name
               PromptCount=$pairing.Messages.Count; Messages = @($pairing.Messages; if ($pairing.Notice) { $pairing.Notice }) }
        }
    }
    $deadline = [datetime]::UtcNow.AddMinutes(2)
    try {
        if ($DisplayName) { $hub.SetDisplayName($DisplayName) }
        $hub.CommandSession = $true
        if ($CsvPath) { $hub.RecordCommand($CsvPath,$Append,$OmitSourceKey) }
        $hub.InteractiveCommand = [bool]$Live
        if ($UdpCapture -eq 'Npcap') { $hub.CommandUdpCapture = 'Npcap' }
        foreach ($contact in $contacts) {
            $contact.Id = $hub.Pair($contact.Address, $contact.Endpoint.Port, $LocalAddress, $contact.Endpoint.Host)
        }
        if ($Live) { Open-NetworkTraceTerminal $terminal }
        while (!$StopToken.IsCancellationRequested -and !$PipelineStopToken.IsCancellationRequested) {
            $key = if ($Live) { Read-NetworkTraceKey $terminal }
            if ($key -eq 'Quit') { break }
            if (!$feed) {
                if (!$Live -and [datetime]::UtcNow -gt $deadline) {
                    throw "Timed out waiting for $($pairing.Name) to pair."
                }
                $view = $hub.View('')
                if (Update-NetworkTracePairing $hub $view $contacts $pairing $terminal $Live $key) {
                    # Between two commands only the TLS initiator requests the trace.
                    foreach ($contact in $contacts) {
                        $contact.WaitForRequest = $contact.Remote.command -and $contact.Remote.inbound
                        $contact.Deadline = [datetime]::UtcNow.AddMinutes(2)
                    }
                    $outgoing = $contacts.Where({ !$_.WaitForRequest })
                    if ($outgoing.Count) {
                        $null = $hub.CompareMany([string[]]$outgoing.Id,$Target,$Count,$MaxHops,$TimeoutMs,$Probe,$hub.CommandUdpCapture)
                    }
                    $feed = $hub.Subscribe('','')
                    if ($IncludePeerLink) {
                        $linkFeed = $hub.Subscribe('link','')
                        $linkTimer = [Diagnostics.Stopwatch]::StartNew()
                    }
                    $local.SourceKey = $view.key
                    $local.State = 'Pending'
                    $addresses = @($contacts.Remote.local | Select-Object -Unique)
                    if ($addresses.Count -eq 1) { $local.Address = $addresses[0] }
                }
            }
            Update-NetworkTraceJobs $hub $jobs $manifest 8 $UdpCapture -Reported $traceWarnings -ElevationGrant $ElevationGrant
            if ($CsvPath) { Sync-NetworkTraceRecording $hub $terminal }
            if ($feed) {
                $view = $hub.ReadFeed($feed)
                if ($linkFeed) {
                    $waitingOnLink = Update-NetworkTraceLinks $links ($hub.ReadFeed($linkFeed)) $AsObject $Resolver
                }
                if ($view.commandLocal) {
                    $local.State = $view.commandLocal.state
                    if ($local.State -eq 'Failed') {
                        if ($view.commandLocal.error) { throw $view.commandLocal.error }
                        throw "Local trace to $Target failed."
                    }
                    Add-NetworkTraceComparisonSamples $local $view.commandLocal.samples $AsObject $Resolver
                }
                $done = $true
                foreach ($contact in $contacts) {
                    if ($contact.Done) { continue }
                    $remote = $view.peers.Where({ $_.id -eq $contact.Id })[0]
                    $trace = if ($remote) { $remote.traces.Where({ $_.id -ne 'link' })[0] }
                    if ($contact.WaitForRequest) {
                        if (!$remote.ready) {
                            Set-NetworkTracePeerFailure $contact $contacts 'Disconnected while waiting for a matching trace.'
                        } elseif (!$trace) {
                            if (!$Live -and [datetime]::UtcNow -gt $contact.Deadline) {
                                Set-NetworkTracePeerFailure $contact $contacts 'Timed out waiting for a matching trace.'
                            } else { $done = $false }
                        } elseif (!$trace.incoming -or $trace.state -ne 'Pending') {
                            Set-NetworkTracePeerFailure $contact $contacts $trace.state
                        } else {
                            try {
                                if ($trace.target -ne $Target -or $trace.probe -ne $Probe -or $trace.rounds -ne $Count -or
                                    $trace.hops -ne $MaxHops -or $trace.timeout -ne $TimeoutMs) {
                                    $hub.Change($contact.Id,'decline',$trace.id,$remote.key)
                                    Set-NetworkTracePeerFailure $contact $contacts 'Requested different settings. Use the same destination IP, probe, rounds, hop limit and timeout on both machines.'
                                    continue
                                }
                                $hub.Change($contact.Id,'allow',$trace.id,$remote.key)
                                $hub.Change($contact.Id,'open',$trace.id,$remote.key)
                                $contact.WaitForRequest = $false
                                $done = $false
                            } catch [Management.Automation.MethodInvocationException] {
                                Set-NetworkTracePeerFailure $contact $contacts (Get-NetworkTraceError $_.Exception)
                            }
                        }
                        continue
                    }
                    if (!$trace) {
                        Set-NetworkTracePeerFailure $contact $contacts 'Comparison no longer available.'
                        continue
                    }
                    $contact.Trace = $trace
                    $side = $contact.Side
                    $side.Address = $remote.address
                    $side.Direct = $remote.direct
                    $side.State = $trace.state
                    $side.SourceKey = $remote.key
                    $side.Name = if ($remote.name) { $remote.name } else { $remote.address }
                    Add-NetworkTraceComparisonSamples $side $trace.remote $AsObject $Resolver
                    if ($trace.state -eq 'Stopped' -or ($trace.state -eq 'Completed' -and $trace.localState -eq 'Completed')) {
                        $contact.Done = $true
                        continue
                    }
                    $failure = if ($trace.state -in 'Declined','Cancelled','Failed','Interrupted') {
                        $trace.state
                    } elseif (!$remote.ready) {
                        'Disconnected during the comparison.'
                    } elseif ($trace.state -eq 'Pending') {
                        if (!$Live -and [datetime]::UtcNow -gt $contact.Deadline) {
                            'Timed out waiting for trace approval.'
                        }
                    } elseif ($budget) {
                        if (!$contact.Timer) { $contact.Timer = [Diagnostics.Stopwatch]::StartNew() }
                        if ($contact.Timer.Elapsed -gt $budget) { "Timed out waiting for the finite comparison to $Target to finish." }
                    }
                    if ($failure) {
                        if ($trace.state -in 'Pending','Running','Interrupted','Failed') {
                            $hub.Change($contact.Id,'cancel',$trace.id,$remote.key)
                        }
                        Set-NetworkTracePeerFailure $contact $contacts $failure
                    } else { $done = $false }
                }
                if ($Live) {
                    $frame = "$($local.Last)/$($local.State)/$($contacts.Side.Last)/$($contacts.Trace.state)/$($contacts.Side.Name)/$($contacts.Failure)"
                    if ($linkFeed) { $frame += "/$($view.revision)" }
                    if ($frame -ne $lastFrame) {
                        if (!$lastFrame) { $terminal.Scroll = 0 }
                        $terminal.Dirty = $true
                        $lastFrame = $frame
                    }
                }
                if ($done) {
                    if (!$contacts.Where({ !$_.Failure }).Count) { throw "No peer comparison succeeded. $($contacts.Failure -join ' ')" }
                    if (!$linkFeed -or !$waitingOnLink -or $linkTimer.Elapsed -gt (Get-NetworkTraceComparisonBudget 1 30 500)) { break }
                }
            }
            if ($Live) {
                Update-NetworkTraceTerminal $terminal $getFrame
                if (!$feed -and (Start-NetworkTracePrompt $pairing $terminal) -eq 'Quit') { break }
            }
            Start-Sleep -Milliseconds 100
        }
    } finally {
        try {
            foreach ($remote in $hub.View('').peers) {
                if (!$remote.ready) { continue }
                foreach ($trace in $remote.traces) {
                    if ($trace.id -ne 'link' -and $trace.state -in 'Running','Pending','Serving') {
                        $hub.Change($remote.id,'cancel',$trace.id,$remote.key)
                    }
                }
            }
        } finally {
            try {
                try {
                    $hub.CloseCommand()
                    if ($linkFeed) { $null = Update-NetworkTraceLinks $links ($hub.ReadFeed($linkFeed)) $AsObject $Resolver }
                    if ($feed) {
                        $last = $hub.ReadFeed($feed)
                        Add-NetworkTraceComparisonSamples $local $last.commandLocal.samples $AsObject $Resolver
                    }
                } finally {
                    $hub.Dispose()
                    foreach ($entry in $jobs) { Remove-Job $entry.Job -Force -ErrorAction SilentlyContinue }
                }
            } finally {
                Close-NetworkTraceTerminal $terminal
                if ($Live) {
                    foreach ($message in $traceWarnings.Seen) { Write-Warning "Traceroute: $message" }
                }
                if ($CsvPath) { Sync-NetworkTraceRecording $hub $terminal -Final }
                if ($Resolver -and !$Live) { $Resolver.Complete() }
                if ($Graph -and !$terminal.Interrupted) {
                    $rows = @(Get-NetworkTraceComparisonRows $sides $Target $MaxHops $false -OmitSourceKey -ForGraph)
                    Write-NetworkTraceGraph $Graph $rows $StopToken $PipelineStopToken
                }
                if ($Live -and $contacts.Count -gt 1) {
                    foreach ($contact in $contacts) { if ($contact.Failure) { Write-Warning $contact.Failure } }
                }
            }
        }
    }
    Get-NetworkTraceComparisonRows $sides $Target $MaxHops $AsObject -OmitSourceKey:$OmitSourceKey |
        Sort-Object Hop,Protocol,@{e='IsLocal';Descending=$true} -Stable
    if ($IncludePeerLink) { Get-NetworkTraceLinkRows $links $AsObject $OmitSourceKey }
}

function Invoke-NetworkTraceroute {
    <#
    .SYNOPSIS
    Trace an IP route and measure how each hop responds.
    .DESCRIPTION
    Show a live hop table in an interactive terminal. Press Esc, Q or Ctrl+C to stop.
    Scroll with Up and Down, Page Up and Page Down, or Home and End.
    The command returns one result object per hop and protocol after the trace stops.
    Peer comparisons return a set of hop results for each source. Use AsObject to
    skip the live display and include the individual probes.
    Loss is the percentage of probes that did not get a usable reply at that hop.
    .PARAMETER Destination
    Hostname or IP address to trace. A hostname is resolved once per run.
    .PARAMETER Peer
    Compare one local trace with up to 16 peers. For each peer, enter a hostname, IP,
    host:port or [IPv6]:port. The default port is 13581. Peer traces support 1–30 rounds
    or continuous interactive operation, and a timeout up to 3000 ms.
    .PARAMETER PeerFingerprint
    One independently confirmed full SHA-256 certificate fingerprint per peer, in the
    same order as Peer. With Listen, supply keys that may pair without prompting.
    Omit this list to use previously verified peers or pair interactively.
    .PARAMETER LocalAddress
    Local interface IP for connections. Listen chooses the only active non-loopback,
    non-link-local address or lists the choices. Outgoing peers default to their own routes.
    .PARAMETER Listen
    Listen for peer connections without starting a destination trace. Tab selects an item.
    V verifies a key, Y pairs once or allows a request, N refuses, D disconnects,
    A toggles session auto-accept, Enter switches between the list and live hops,
    S stops a selected trace and Q quits. Without an interactive terminal, only saved
    verified peers and explicit PeerFingerprint values can pair. Loopback requests require a person.
    .PARAMETER Port
    TCP port for Listen. The default is 13581.
    .PARAMETER AutoAccept
    Accept non-loopback trace requests from approved peers for this listener session.
    Pairing still requires approval.
    .PARAMETER DisplayName
    Name shared with approved peers instead of the short hostname. Maximum 32 characters.
    .PARAMETER Count
    Number of trace rounds. Live terminal traces and the web UI run until stopped by default.
    AsObject and noninteractive traces default to three rounds.
    .PARAMETER Probe
    Auto starts with ICMP and tries the other protocol if discovery exhausts the hop limit.
    One timeout at a known destination ends the round. A second consecutive miss resumes discovery.
    Both runs ICMP and UDP independently with Count rounds per protocol. UDP uses destination port 33434.
    .PARAMETER UdpCapture
    Windows UDP reply capture defaults to PacketMonitor and needs administrator access. Select Npcap
    only if your license permits this use. Loopback needs neither.
    .PARAMETER MaxHops
    Highest TTL or IPv6 hop limit to probe.
    .PARAMETER TimeoutMs
    Time to wait for each probe reply in milliseconds.
    .PARAMETER AsObject
    Skip the live terminal display, default to three rounds and include each hop's individual
    samples in Probes. With Listen, emit activity changes. This mode never prompts for pairing.
    .PARAMETER CsvPath
    Record individual destination probes to a new local CSV, flushing every five
    seconds and at shutdown. Comparisons include source keys unless OmitSourceKey is set.
    A recording failure warns and leaves the trace running.
    .PARAMETER Append
    Append to an existing CsvPath with matching columns.
    .PARAMETER IncludePeerLink
    Include separately marked ICMP link results in both directions for each peer.
    .PARAMETER GraphPath
    Write a new SVG or PNG graph when the trace finishes or you press Q or Esc.
    Cancellation with Ctrl+C skips the graph export. PNG requires Edge, Chrome or Chromium.
    If PNG rendering fails, the command tries to save an SVG beside it and warns.
    .PARAMETER RawCounts
    Show counts in the graph instead of percentages. Requires GraphPath.
    .PARAMETER OmitSourceKey
    Exclude SourceKey from peer comparison objects and CSV recordings.
    .PARAMETER ResolveDns
    Look up responder hostnames in the background. Responders retain their IP address.
    Private addresses reported by peers are skipped. Missing names do not affect probe results.
    .OUTPUTS
    NetworkTools.TraceHopResult. Peer comparisons emit NetworkTools.TraceComparisonHopResult objects
    with Source, SourceAddress, SourceKey, IsLocal and HistoryGap. SourceKey is the full public
    SHA-256 fingerprint of the source certificate. TraceKind identifies Destination
    and PeerLink rows. With Listen and AsObject, results contain Listening, Activity and Time.
    .EXAMPLE
    Invoke-NetworkTraceroute example.org -Count 5 -AsObject | Export-Csv ./hops.csv
    .EXAMPLE
    Invoke-NetworkTraceroute example.org -Peer branch -IncludePeerLink -CsvPath ./probes.csv -GraphPath ./route.svg
    .EXAMPLE
    Invoke-NetworkTraceroute router.example.net
    .EXAMPLE
    Invoke-NetworkTraceroute -Listen -LocalAddress 192.0.2.5 -DisplayName Office
    .EXAMPLE
    Invoke-NetworkTraceroute 127.0.0.1 -Count 3 -AsObject
    .EXAMPLE
    Invoke-NetworkTraceroute 4.2.2.2 -Peer router.example.org
    .EXAMPLE
    Invoke-NetworkTraceroute 4.2.2.2 -Peer 'router.example.org','[2001:db8::2]:13581' -Count 5 -AsObject | Where-Object DestinationReached
    #>
    [CmdletBinding(DefaultParameterSetName='Solo')]
    [OutputType('NetworkTools.TraceHopResult', 'NetworkTools.TraceComparisonHopResult')]
    param (
        [Parameter(Mandatory,ParameterSetName='Listen')][switch]$Listen,
        [Parameter(ParameterSetName='Listen')][ValidateRange(1,65535)][int]$Port = 13581,
        [Parameter(ParameterSetName='Listen')][switch]$AutoAccept,
        [Parameter(ParameterSetName='Listen')][Parameter(ParameterSetName='Peer')][ValidateNotNullOrEmpty()][string]$DisplayName,
        [Parameter(Mandatory,Position=0,ParameterSetName='Solo')]
        [Parameter(Mandatory,Position=0,ParameterSetName='Peer')][ValidateNotNullOrEmpty()][string]$Destination,
        [Parameter(Mandatory, ParameterSetName='Peer')][ValidateNotNullOrEmpty()][ValidateCount(1,16)][string[]]$Peer,
        [Parameter(ParameterSetName='Listen')][Parameter(ParameterSetName='Peer')][ValidateNotNullOrEmpty()][ValidateCount(1,16)][string[]]$PeerFingerprint,
        [Parameter(ParameterSetName='Listen')][Parameter(ParameterSetName='Peer')][ValidateNotNullOrEmpty()][string]$LocalAddress,
        [Parameter(ParameterSetName='Peer')][switch]$OmitSourceKey,
        [Parameter(ParameterSetName='Peer')][switch]$IncludePeerLink,
        [Parameter(ParameterSetName='Solo')][Parameter(ParameterSetName='Peer')][ValidateNotNullOrEmpty()][string]$CsvPath,
        [Parameter(ParameterSetName='Solo')][Parameter(ParameterSetName='Peer')][switch]$Append,
        [Parameter(ParameterSetName='Solo')][Parameter(ParameterSetName='Peer')][ValidateNotNullOrEmpty()][string]$GraphPath,
        [Parameter(ParameterSetName='Solo')][Parameter(ParameterSetName='Peer')][switch]$RawCounts,
        [Parameter(ParameterSetName='Solo')][Parameter(ParameterSetName='Peer')][switch]$ResolveDns,
        [Parameter(ParameterSetName='Solo')][Parameter(ParameterSetName='Peer')][ValidateRange(1, 1000)][int]$Count,
        [Parameter(ParameterSetName='Solo')][Parameter(ParameterSetName='Peer')][ValidateRange(1, 64)][int]$MaxHops = 30,
        [Parameter(ParameterSetName='Solo')][Parameter(ParameterSetName='Peer')][ValidateRange(100, 10000)][int]$TimeoutMs = 1000,
        [Parameter(ParameterSetName='Solo')][Parameter(ParameterSetName='Peer')][ValidateSet('Auto','ICMP','UDP','Both')][string]$Probe = 'Auto',
        [Parameter(ParameterSetName='Solo')][Parameter(ParameterSetName='Peer')][ValidateSet('PacketMonitor','Npcap')][string]$UdpCapture = 'PacketMonitor',
        [switch]$AsObject,
        [Parameter(DontShow, ParameterSetName='Solo')]$TraceHub,
        [Parameter(DontShow, ParameterSetName='Solo')]$Capture,
        [Parameter(DontShow, ParameterSetName='Solo')]$ElevationGrant,
        [Parameter(DontShow, ParameterSetName='Solo')][switch]$Stream,
        [Parameter(DontShow)][Threading.CancellationToken]$StopToken = [Threading.CancellationToken]::None
    )

    $pipelineStopToken = Get-NetworkToolsPipelineStopToken $PSCmdlet
    $ErrorActionPreference = 'Stop'
    $live = !$AsObject -and !$Stream -and (Test-NetworkTraceLiveTerminal)
    if ($PSCmdlet.ParameterSetName -eq 'Listen') {
        if (!$Listen) { throw 'Specify -Listen to start a listener.' }
        try { Start-NetworkTraceListener $LocalAddress $Port $PeerFingerprint $DisplayName $AutoAccept $live $StopToken $AsObject $pipelineStopToken }
        catch [Management.Automation.MethodInvocationException] { throw (Get-NetworkTraceCause $_.Exception) }
        return
    }
    if ($Append -and !$CsvPath) { throw 'Append requires -CsvPath.' }
    $files = @{}
    foreach ($name in 'CsvPath','GraphPath') {
        if ($PSBoundParameters.ContainsKey($name)) {
            $files[$name] = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($PSBoundParameters[$name])
        }
    }
    foreach ($name in $files.Keys) {
        Assert-NetworkToolsOutputPath $files[$name] -Command $MyInvocation.MyCommand.Name -Bound $PSBoundParameters -Parameter $name -OtherFile $files
    }
    if ($CsvPath) { $CsvPath = Resolve-NetworkTraceOutput $CsvPath @('.csv') -Append:$Append }
    if ($RawCounts -and !$GraphPath) { throw 'RawCounts requires -GraphPath.' }
    $graph = if ($GraphPath) { New-NetworkTraceGraph $GraphPath $RawCounts $PSCmdlet }
    $Destination = $Destination.Trim()
    $target = ConvertTo-NetworkInput $Destination -Field 'Destination' -AllowHostname -NormalizeHostname
    if ($target -is [string]) {
        $target = Resolve-NetworkTraceTarget $target
    }
    if ($target.IsIPv4MappedToIPv6) { $target = $target.MapToIPv4() }
    if ($target.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetworkV6 -and !$target.IsIPv6LinkLocal -and $target.ScopeId) {
        $target = [ipaddress]::new($target.GetAddressBytes())
    }
    if ($target.Equals([ipaddress]::Any) -or $target.Equals([ipaddress]::IPv6Any)) {
        throw 'Enter a single unicast IP address.'
    }
    $targetText = $target.ToString()
    if (!$Count -and !$live -and !$Stream) { $Count = 3 }
    $Probe = @('Auto','ICMP','UDP','Both').Where({ $_ -eq $Probe }, 'First')[0]
    if (!$IsWindows -and $PSBoundParameters.ContainsKey('UdpCapture')) { throw 'UdpCapture selects a Windows capture provider. On Linux, use -Probe UDP.' }
    if ($PSCmdlet.ParameterSetName -eq 'Peer') {
        $resolver = if ($ResolveDns) { New-NetworkTraceDns }
        try { Invoke-NetworkTraceComparison $Peer $PeerFingerprint $LocalAddress $targetText $Probe $Count $MaxHops $TimeoutMs $UdpCapture $AsObject $live $StopToken -OmitSourceKey:$OmitSourceKey -Resolver $resolver -DisplayName $DisplayName -Graph $graph -CsvPath $CsvPath -Append:$Append -IncludePeerLink:$IncludePeerLink -ElevationGrant $ElevationGrant -PipelineStopToken $pipelineStopToken }
        catch [Management.Automation.MethodInvocationException] { throw (Get-NetworkTraceCause $_.Exception) }
        finally { if ($resolver) { $resolver.Cancel() } }
        return
    }
    if ($IsWindows -and !$Stream -and $Probe -ne 'ICMP') {
        if ($Probe -in 'UDP','Both' -and (Test-WindowsTraceNeedsElevation $target $UdpCapture)) {
            if ((Get-NetworkToolsElevation).State -ne 'Active') {
                if (!(Test-NetworkToolsDirectElevationCommand)) {
                    throw 'UDP traceroute needs network access. Run Start-NetworkToolsElevation in this terminal first.'
                }
                try { Start-NetworkToolsElevation } catch { $PSCmdlet.ThrowTerminatingError($_) }
                Write-Information 'Network Tools elevation is running. Run Stop-NetworkToolsElevation to release it.' -InformationAction Continue
            }
        }
        if ('NetworkTools.Elevation.ElevationGrant' -as [type]) {
            $ElevationGrant = [NetworkTools.Elevation.ElevationGrant]::Terminal
        }
    }
    $resolver = if ($ResolveDns) { New-NetworkTraceDns }
    $protocols = if ($Probe -eq 'Both') { 'UDP','ICMP' } elseif ($Probe -eq 'UDP') { 'UDP' } else { 'ICMP' }
    $udpAvailable = $IsWindows -or $IsLinux
    if ($Probe -in 'UDP','Both' -and !$udpAvailable) { throw 'UDP requires Windows or Linux.' }
    $icmpAvailable = $true
    $linuxProbe = if ($IsLinux) { Initialize-NetworkTraceProbe LinuxTraceProbe }
    $windowsProbe = if ($IsWindows) { Initialize-NetworkTraceProbe WindowsTraceUdp }
    $includeProbes = $AsObject -and !$Stream
    $hops = @{}
    $destinationHop = @{}
    $counter = 0L
    $quit = $false
    $cancel = [Threading.CancellationTokenSource]::CreateLinkedTokenSource($StopToken, $pipelineStopToken)
    $transport = @{
        Target = $target; TimeoutMs = $TimeoutMs; Token = $cancel.Token
        LinuxProbe = $linuxProbe; WindowsProbe = $windowsProbe; Udp = $null; UdpCapture = $UdpCapture; ElevationGrant = $ElevationGrant
        Probe = $Probe; Stream = [bool]$Stream; Live = $live
        LinuxIcmpChecked = $false; LinuxIcmpViaHelper = $false
        Capture = $Capture; TraceLease = $null
        Ping = [Net.NetworkInformation.Ping]::new()
        Options = [Net.NetworkInformation.PingOptions]::new(); Payload = [byte[]]::new(32)
    }
    $pending = [Collections.Generic.List[object]]::new()
    $terminal = @{ Scroll = 0; PageSize = 1 }
    $getFrame = {
        @{
            Title = Get-NetworkTraceTitle $hops $targetText $MaxHops
            Rows = @($hops.Values | Sort-Object Number,Protocol | ForEach-Object {
                Get-NetworkTraceHopResult $_ $targetText $MaxHops
            })
        }
    }
    # At most one in-flight probe per protocol. Publish in completion order on this runspace.
    $launch = {
        param([string]$Kind, [int]$Hop, [long]$Round)
        if ($cancel.IsCancellationRequested) { return }
        $item = @{ Protocol = $Kind; Hop = $Hop; Round = $Round; Started = [DateTimeOffset]::UtcNow }
        try { $item.Task = New-NetworkTraceTask $item $transport }
        catch { $item.Task = [Threading.Tasks.Task]::FromException($_.Exception) }
        $pending.Add($item)
    }
    $background = $null -ne $Capture
    $recordingHub = $null
    $traceState = 'Failed'
    $traceError = $null
    try {
        if ($CsvPath) {
            $recordingHub = $TraceHub = New-NetworkTraceHub -Temporary
            $recordingHub.RecordCommand($CsvPath,$Append,$true)
            $null = $recordingHub.StartLocal($targetText,$Count,$MaxHops,$TimeoutMs,$Probe,$UdpCapture)
            $Capture = $recordingHub.Next()
        }
        if ($live) {
            if ($IsLinux -and $Probe -in 'ICMP','Both') {
                # In a foreground terminal, sudo must be able to read input and receive Ctrl+C.
                try { Initialize-NetworkTraceLinuxIcmp $transport -AllowPrompt }
                catch [UnauthorizedAccessException] {
                    if ($Probe -eq 'ICMP') { throw }
                    Write-Verbose "Continuing with UDP. $(Get-NetworkTraceError $_.Exception)"
                    $protocols = 'UDP'
                    $icmpAvailable = $false
                }
            }
            Open-NetworkTraceTerminal $terminal
        }
        # Hop zero starts a round. A delay belongs only to its own protocol, so a
        # silent route never holds up the next round of the other protocol.
        foreach ($kind in $protocols) {
            $pending.Add(@{ Protocol = $kind; Hop = 0; Round = 1L; Task = [Threading.Tasks.Task]::CompletedTask })
        }
        while ($pending.Count) {
            if ($recordingHub) { Sync-NetworkTraceRecording $recordingHub $terminal }
            if ($cancel.IsCancellationRequested) { $quit = $true; break }
            if ($live) {
                if ((Read-NetworkTraceKey $terminal) -eq 'Quit') { $quit = $true; break }
                Update-NetworkTraceTerminal $terminal $getFrame
            }
            $index = [Threading.Tasks.Task]::WaitAny([Threading.Tasks.Task[]]$pending.Task, 30)
            if ($cancel.IsCancellationRequested) { $quit = $true; break }
            if ($index -lt 0) { continue }
            $item = $pending[$index]
            $pending.RemoveAt($index)
            $protocol = $item.Protocol
            $ttl = $item.Hop
            $round = $item.Round
            if (!$ttl) {
                & $launch $protocol 1 $round
                continue
            }
            $started = $item.Started
            $transientFailure = $null
            try { $reply = $item.Task.GetAwaiter().GetResult() }
            catch {
                $transientFailure = Get-NetworkTraceSocketFailure $_.Exception
                if ($transientFailure) {
                    Write-Verbose "$protocol probe at hop $ttl failed with $transientFailure."
                    $routeLost = $transientFailure -in 'NetworkDown','NetworkReset','NetworkUnreachable','HostDown','HostUnreachable','AddressNotAvailable'
                    if ($protocol -eq 'UDP' -and $transport.Udp -and $routeLost) {
                        $transport.Udp.Dispose()
                        $transport.Udp = $null
                    }
                    $failureStatus = if ($routeLost) { 'BadRoute' } elseif ($transientFailure -eq 'TimedOut') { 'TimedOut' } else { 'Unknown' }
                    $reply = @{ Status = $failureStatus; Address = $null; RoundtripTime = 0 }
                } elseif ($Probe -in 'Auto','Both' -and $IsLinux -and $protocol -eq 'ICMP' -and
                    ($transport.LinuxIcmpViaHelper -or (Get-NetworkTraceCause $_.Exception) -is [UnauthorizedAccessException])) {
                    Write-Verbose "Continuing with UDP. $(Get-NetworkTraceError $_.Exception)"
                    $icmpAvailable = $false
                    Close-NetworkTraceLease $transport
                    if ($Probe -eq 'Auto') { & $launch UDP 1 $round }
                    continue
                } elseif ($Probe -eq 'Auto' -and $item.OpeningUdp) {
                    Write-Verbose "Continuing with ICMP. $(Get-NetworkTraceError $_.Exception)"
                    $udpAvailable = $false
                    Close-NetworkTraceLease $transport
                    & $launch ICMP 1 $round
                    continue
                } else { throw }
            }
            if (!$reply -or $cancel.IsCancellationRequested) { $quit = $true; break }
            $counter++
            $address = $reply.Address
            $status = $reply.Status.ToString()
            if ($IsWindows -and $protocol -eq 'ICMP' -and $target.IsIPv6LinkLocal -and $target.ScopeId -and
                $address.IsIPv6LinkLocal -and !$address.ScopeId -and $address.Equals([Net.IPAddress]::new($target.GetAddressBytes()))) {
                $address = [Net.IPAddress]::new($address.GetAddressBytes(), $target.ScopeId)
            }
            $received = $status -ne 'TimedOut' -and
                $null -ne $address -and !$address.Equals([Net.IPAddress]::Any) -and !$address.Equals([Net.IPAddress]::IPv6Any)
            $reached = $received -and $status -eq 'Success' -and $address.Equals($target)
            $rejected = $received -and (Test-NetworkTraceRejection $status)
            $addressText = $elapsed = $null
            if ($received) {
                $addressText = $address.ToString()
                $elapsed = [double]$reply.RoundtripTime
            }
            $method = if ($IsLinux) { $reply.CaptureMethod } elseif ($protocol -eq 'UDP') { $transport.Udp.CaptureMethod }
            $hop = Add-NetworkTraceReading $hops $ttl $protocol $started $addressText $elapsed $reached $method $includeProbes $status
            if ($resolver) {
                $hop.Resolver = $resolver
                $resolver.Track($addressText,$false)
            }
            if ($includeProbes) {
                $hop.Probes.Add([pscustomobject]@{
                    Sequence = $counter; Round = $round; Time = $started; Protocol = $protocol
                    Address = if ($received) { $addressText }
                    Status = $status; LatencyMs = $hop.LastMs; Reached = $reached
                })
            }
            if ($Capture) {
                $TraceHub.Publish($Capture, @{
                    Sequence = $counter; Round = $round; Hop = $ttl; Time = $started.ToUnixTimeMilliseconds(); Protocol = $protocol
                    Address = if ($received) { $addressText } else { $null }
                    Ms = $hop.LastMs; Reached = $reached; Status = $status
                })
            }
            if ($Stream -and (!$background -or $Capture.LocalTab)) {
                $row = Get-NetworkTraceHopResult $hop $targetText $MaxHops
                if ($Capture) { $row | Add-Member -NotePropertyName CaptureId -NotePropertyValue $Capture.Id }
                if ($background) { $TraceHub.UpdateRow($Capture, $protocol, $ttl, $row) }
                else { $row }
            }
            $terminal.Dirty = $true
            if ($cancel.IsCancellationRequested) { $quit = $true; break }
            # A single lost destination reply is not evidence of another hop.
            # Consume the learned limit on a miss so the next round can discover
            # a longer path even when the new intermediate router stays silent.
            $destinationMiss = $false
            if ($reached) {
                $destinationHop[$protocol] = $ttl
            } elseif ($ttl -eq $destinationHop[$protocol]) {
                $destinationMiss = $status -eq 'TimedOut' -or $transientFailure
                $destinationHop.Remove($protocol)
            }
            if (!$reached -and !$rejected -and !$destinationMiss -and $ttl -lt $MaxHops) {
                & $launch $protocol ($ttl + 1) $round
            } elseif (!$Count -or $round -lt $Count) {
                if ($Probe -eq 'Auto' -and !$reached -and !$destinationMiss -and $udpAvailable -and $icmpAvailable) {
                    $protocol = if ($protocol -eq 'ICMP') { 'UDP' } else { 'ICMP' }
                }
                & $launch $protocol 0 ($round + 1)
            }
        }
        $traceState = if ($quit) { 'Stopped' } else { 'Completed' }
    } catch {
        # Preserve typed failures so callers can handle restricted ICMP sockets.
        $cause = Get-NetworkTraceCause $_.Exception
        $traceError = $cause.Message
        throw $cause
    } finally {
        try {
            $cancel.Cancel()
            foreach ($item in $pending) {
                if (!$item.Hop) { continue }
                if (!$IsLinux -and $item.Protocol -eq 'ICMP') { $transport.Ping.SendAsyncCancel() }
                try { [void]$item.Task.GetAwaiter().GetResult() } catch { Write-Verbose $_.Exception.Message }
            }
            $cancel.Dispose()
            if ($Capture) { $TraceHub.Finish($Capture, $traceState, $traceError) }
            try { if ($transport.Udp) { $transport.Udp.Dispose() } }
            finally { Close-NetworkTraceLease $transport }
            $transport.Ping.Dispose()
        } finally {
            Close-NetworkTraceTerminal $terminal
            if ($recordingHub) {
                $recordingHub.Dispose()
                Sync-NetworkTraceRecording $recordingHub $terminal -Final
            }
            if ($resolver) {
                if (!$live -and !$quit -and $traceState -eq 'Completed') { $resolver.Complete() }
                $resolver.Cancel()
            }
            if ($graph -and !$terminal.Interrupted) {
                $rows = @(foreach ($hop in $hops.Values) { Get-NetworkTraceHopResult $hop $targetText $MaxHops })
                Write-NetworkTraceGraph $graph $rows $StopToken $pipelineStopToken
            }
        }
    }
    if ($Stream) {
        if ($resolver) {
            foreach ($hop in $hops.Values) {
                $row = Get-NetworkTraceHopResult $hop $targetText $MaxHops
                if ($Capture) { $row | Add-Member -NotePropertyName CaptureId -NotePropertyValue $Capture.Id }
                $row
            }
        }
        return
    }
    $hops.Values | Sort-Object Number,Protocol | ForEach-Object {
        Get-NetworkTraceHopResult $_ $targetText $MaxHops -IncludeProbes:$includeProbes
    }
}
