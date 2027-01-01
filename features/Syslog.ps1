#region Syslog server
function Initialize-Syslog {
    if ($script:SyslogNamespace) { return $script:SyslogNamespace }
    $source = [IO.File]::ReadAllText((Join-Path $script:NetworkToolsRoot 'src/Syslog.cs'))
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $hash = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($source)) }
    finally { $sha.Dispose() }
    $namespace = 'NetworkTools.Syslog.N' + [BitConverter]::ToString($hash, 0, 8).Replace('-', '')
    $gate = [string]::Intern($namespace)
    [Threading.Monitor]::Enter($gate)
    try {
        if (!("$namespace.SyslogLog" -as [type])) {
            Import-NetworkToolsCompiledType -Engine syslog -TypeName "$namespace.SyslogLog" -TypeDefinition $source.Replace('namespace NetworkTools.Syslog', "namespace $namespace")
        }
    } finally { [Threading.Monitor]::Exit($gate) }
    $script:SyslogNamespace = $namespace
    $namespace
}

function Invoke-SyslogServer {
    <#
    .SYNOPSIS
    Receives UDP syslog messages and prints each with its UTC arrival time.
    .DESCRIPTION
    Listens until Ctrl+C or the requested count. Recognizes RFC 3164, RFC 5424,
    ISO timestamps and Cisco messages. Unrecognized payloads are shown as text.
    .PARAMETER ListenAddress
    Local IPv4 or IPv6 address. Defaults to loopback. Use a local interface address for remote devices.
    .PARAMETER Port
    UDP port. Defaults to 514. Use 0 for a free port or a higher port such as 5514 for unprivileged testing.
    .PARAMETER MessagesPerSecond
    Average rate across all senders. Each rolling minute accepts up to 60 times this many messages.
    .PARAMETER Path
    Append UTC timestamps and original payload bytes to this file. Creates the file if needed.
    File output stops if the next record would leave less than 1 GiB of free disk space.
    .PARAMETER MaxFileBytes
    Stop appending before the file would exceed this many bytes, including existing content.
    Optional. There is no file size limit by default. Terminal output continues.
    .PARAMETER Count
    Stop after this many accepted messages. Zero listens until stopped.
    .PARAMETER AsObject
    Return parsed messages with escaped text in Raw and the original datagram in Bytes.
    .EXAMPLE
    Invoke-SyslogServer
    .EXAMPLE
    Invoke-SyslogServer -ListenAddress 192.0.2.10 -Port 514 -Path ./router.log
    .EXAMPLE
    Invoke-SyslogServer -MessagesPerSecond 250 -Count 20 -AsObject | Select-Object Source, Severity, Message
    #>
    [CmdletBinding()]
    param (
        [string]$ListenAddress = '127.0.0.1',
        [ValidateRange(0,65535)][int]$Port = 514,
        [ValidateRange(1,100000)][int]$MessagesPerSecond = 100,
        [ValidateNotNullOrEmpty()][string]$Path,
        [ValidateRange(1,[long]::MaxValue)][long]$MaxFileBytes,
        [ValidateRange(0,[int]::MaxValue)][int]$Count = 0,
        [switch]$AsObject,
        [Parameter(DontShow)][Threading.CancellationToken]$StopToken = [Threading.CancellationToken]::None,
        [Parameter(DontShow)]$WebLog,
        [Parameter(DontShow)]$ElevationGrant,
        [Parameter(DontShow)][switch]$NoElevationPrompt
    )

    $pipelineStopToken = Get-NetworkToolsPipelineStopToken $PSCmdlet
    $ErrorActionPreference = 'Stop'
    $ip = ConvertTo-NetworkInput $ListenAddress '-ListenAddress'
    $namespace = Initialize-Syslog
    $messageType = "$namespace.SyslogMessage" -as [type]
    $logType = "$namespace.SyslogLog" -as [type]
    $limit = 60 * $MessagesPerSecond
    $window = ("$namespace.SlidingWindow" -as [type])::new($limit)
    $endpoint = [Net.IPEndPoint]::new($ip, $Port)
    $web = $null -ne $WebLog
    $udp = $file = $null
    $portLease = $portStop = $null
    if ($Path) {
        $target = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
        Assert-NetworkToolsOutputPath $target -Command $MyInvocation.MyCommand.Name -Bound $PSBoundParameters -Parameter Path
    }
    try {
        try {
            if (Test-NetworkToolsProtectedPort $Port) {
                $portLease = New-NetworkToolsProtectedPortLease $Port $ElevationGrant -NoElevationPrompt:$NoElevationPrompt
                $portStop = [Threading.CancellationTokenSource]::CreateLinkedTokenSource($StopToken, $portLease.StopRequested)
                $StopToken = $portStop.Token
                $udp = New-NetworkToolsBoundUdpClient $endpoint $portLease
            } else {
                $udp = [Net.Sockets.UdpClient]::new($ip.AddressFamily)
                $udp.ExclusiveAddressUse = $true
                $udp.Client.Bind($endpoint)
            }
        } catch {
            $cause = $_.Exception.GetBaseException()
            if ($IsLinux -and $cause -is [Net.Sockets.SocketException] -and $cause.SocketErrorCode -eq 'AccessDenied') {
                $access = Get-UdpServerBindAccess
                if (!$access.available -and $Port -gt 0 -and $Port -lt $access.firstUnprivilegedPort) {
                    throw (Get-UdpServerBindMessage $Port $access.firstUnprivilegedPort)
                }
            }
            throw "Cannot listen on UDP $endpoint. $($cause.Message) Try another local address or a higher -Port."
        }
        $udp.Client.ReceiveBufferSize = 4MB
        if ($Path) {
            $file = [IO.File]::Open($target, 'OpenOrCreate', 'ReadWrite', 'Read')
            $separator = ''
            if ($file.Length) {
                [void]$file.Seek(-1, 'End')
                if ($file.ReadByte() -ne 10) { $separator = "`n" }
            }
        }
        $bound = $udp.Client.LocalEndPoint
        if ($web) {
            [pscustomobject]@{ Event = 'Listening'; Endpoint = $bound.ToString(); Port = $bound.Port; Limit = $limit }
        } else { Write-Verbose "Listening on UDP $bound" }
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $received = $dropped = $reported = $nextUpdate = 0L
        $used = 0
        $nextWarning = $warned = 0L
        $peer = $null
        while (!$StopToken.IsCancellationRequested -and !$pipelineStopToken.IsCancellationRequested -and (!$Count -or $received -lt $Count)) {
            $now = $clock.ElapsedMilliseconds
            if ($now -ge $nextUpdate) {
                $current = $window.Count($now)
                if ($web -and ($used -ne $current -or $reported -ne $dropped)) {
                    [pscustomobject]@{ Event = 'Rate'; Used = $current; Dropped = $dropped }
                } elseif (!$web -and $warned -ne $dropped -and $now -ge $nextWarning) {
                    Write-Warning "Syslog rate limit ($limit per rolling minute) dropped $dropped messages so far."
                    $nextWarning = $now + 10000
                    $warned = $dropped
                }
                $reported = $dropped
                $used = $current
                $nextUpdate = $now + 500
            }
            if (!$udp.Client.Poll(100000, [Net.Sockets.SelectMode]::SelectRead)) { continue }
            $packet = $udp.Receive([ref]$peer)
            $arrived = [datetime]::UtcNow
            if (!$window.Accept($clock.ElapsedMilliseconds)) { $dropped++; continue }
            if ($WebLog) {
                $WebLog.AppendPacket($arrived.Ticks, $peer.ToString(), $packet)
            } else {
                $stamp = $arrived.ToString('o', [Globalization.CultureInfo]::InvariantCulture)
                $message = $messageType::new($stamp, $peer.ToString(), $packet, $false)
                if ($file) {
                    $record = $logType::Record($separator + $stamp, $packet)
                    $separator = ''
                    try {
                        if ($MaxFileBytes -and $file.Position -gt $MaxFileBytes - $record.Length) {
                            throw "The next record would exceed -MaxFileBytes ($MaxFileBytes)."
                        }
                        $logType::CheckSpace($target, $record.Length)
                        $file.Write($record, 0, $record.Length)
                        $file.Flush()
                    } catch {
                        $reason = $_.Exception.GetBaseException().Message
                        try { $file.Dispose() } catch {}
                        $file = $null
                        Write-Warning "Stopped writing syslog to '$Path'. $reason Listening continues."
                    }
                }
                if ($AsObject) { $message } else { $message.ToString() }
            }
            $received++
        }
        if ($web) { [pscustomobject]@{ Event = 'Rate'; Used = $window.Count($clock.ElapsedMilliseconds); Dropped = $dropped } }
        if (!$web -and $warned -ne $dropped) { Write-Warning "Syslog rate limit dropped $dropped messages in total." }
        Assert-NetworkToolsLeaseAvailable $portLease
    } catch {
        Assert-NetworkToolsLeaseAvailable $portLease
        throw
    } finally {
        if ($udp) { $udp.Dispose() }
        if ($file) { $file.Dispose() }
        if ($portStop) { $portStop.Dispose() }
        if ($portLease) { $portLease.Dispose() }
    }
}
function Update-SyslogWebView {
    param ($Log, $View, [switch]$Force)
    $snapshot = $Log.TakeChanges($Force.IsPresent)
    if (!$snapshot) { return $false }
    $View.rows = $snapshot.Rows
    $View.omitted = $snapshot.Saved + $snapshot.Retained - $snapshot.Rows.Length
    $View.logBytes = $snapshot.Bytes
    $View.logCapacity = $Log.Capacity
    $View.evicted = $snapshot.Evicted
    $View.unsaved = $snapshot.Retained
    $View.recording = @{
        active = $snapshot.Recording; path = $snapshot.Path; error = $snapshot.Error; saved = $snapshot.Saved
    }
    return $true
}
#endregion Syslog server
