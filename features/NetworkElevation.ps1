function Initialize-NetworkToolsElevation {
    if ('NetworkTools.Elevation.ElevationGrant' -as [type]) { return }
    $lock = [string]::Intern('NetworkTools.Elevation.ElevationGrant')
    [Threading.Monitor]::Enter($lock)
    try {
        if (!('NetworkTools.Elevation.ElevationGrant' -as [type])) {
            $source = @(foreach ($name in 'ElevationLifetime.cs','WindowsElevationPipe.cs','LinuxElevationTransport.cs','LinuxElevationWorker.cs',
                'LinuxBoundSocket.cs','WindowsElevationGrant.cs') {
                [IO.File]::ReadAllText((Join-Path $script:NetworkToolsRoot "src/$name"))
            }) -join [Environment]::NewLine
            Add-Type -TypeDefinition $source -ErrorAction Stop
        }
    } finally { [Threading.Monitor]::Exit($lock) }
}

function Test-NetworkToolsElevationConsole {
    if ($Host.Name -ne 'ConsoleHost' -or [Console]::IsInputRedirected -or
        (Test-NetworkTraceNonInteractive)) { return $false }
    if (!$IsWindows) { return $IsLinux }
    [Environment]::UserInteractive -and [Diagnostics.Process]::GetCurrentProcess().SessionId -ne 0 -and
        !$env:SSH_CONNECTION -and !$env:SSH_TTY
}

function Test-NetworkToolsWebAccessRequest {
    param ($Request, [string]$Origin)

    $Request.HttpMethod -ceq 'POST' -and $Request.Headers['Origin'] -ceq $Origin -and
        $Request.Headers['X-Network-Tools'] -ceq '1' -and !$Request.Headers['X-Network-Tools-Ticket'] -and
        $Request.ContentType -match '^application/json(;|$)' -and $Request.ContentLength64 -in 0,2
}

function Test-NetworkToolsDirectElevationCommand {
    # Only an interactive console's own top-level invocation may request approval on its own.
    if (!(Test-NetworkToolsElevationConsole)) { return $false }
    $frames = @(Get-PSCallStack)
    if ($frames.Count -lt 3 -or $frames[-1].ScriptName -or $frames[-1].FunctionName -ne '<ScriptBlock>') { return $false }
    # A startup -Command/-File has no console history entry. A command typed
    # after a -NoExit startup command can still be an interactive invocation.
    if ($frames[-1].InvocationInfo.HistoryId -le 0) { return $false }
    $featureRoot = Join-Path $script:NetworkToolsRoot 'features'
    $moduleFile = Join-Path $script:NetworkToolsRoot 'Network-Tools.psm1'
    $wrappers = $frames[0..($frames.Count - 2)].Where({
        !$_.ScriptName -or ($_.ScriptName -ne $moduleFile -and
            ([IO.Path]::GetDirectoryName($_.ScriptName) -ne $featureRoot -or [IO.Path]::GetExtension($_.ScriptName) -ne '.ps1'))
    })
    !$wrappers.Count
}

function Start-WindowsNetworkToolsGrant {
    param ($Grant)

    if ($env:NETWORK_TOOLS_TEST_NO_ELEVATION -eq '1') { throw 'Real elevation is disabled for this test run.' }
    $name = [guid]::NewGuid().ToString('N')
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try { $sid = $identity.User.Value } finally { $identity.Dispose() }
    $info = [Diagnostics.ProcessStartInfo]::new((Join-Path $PSHOME 'pwsh.exe'))
    $info.Verb = 'runas'
    $info.UseShellExecute = $true
    $info.WindowStyle = 'Hidden'
    $info.WorkingDirectory = [Environment]::SystemDirectory
    $entryPoint = Join-Path $script:NetworkToolsRoot 'features/Start-WindowsElevationHelper.ps1'
    foreach ($argument in '-NoProfile','-NonInteractive','-ExecutionPolicy',[string](Get-ExecutionPolicy),
        '-File',$entryPoint,'-PipeName',$name,'-OwnerPid',[string]$PID,'-CallerSid',$sid) {
        $info.ArgumentList.Add($argument)
    }
    $Grant.Start($info, $name)
}

function Start-LinuxNetworkToolsGrant {
    param ($Grant, [switch]$Terminal)

    if ($env:NETWORK_TOOLS_TEST_NO_ELEVATION -eq '1') { throw 'Real elevation is disabled for this test run.' }
    if (![IO.File]::Exists('/usr/bin/setpriv')) { throw 'Linux network access requires setpriv from util-linux.' }
    $packets = !(Test-DhcpPacketPrivileges)
    $ports = !(Get-UdpServerBindAccess).available
    $launcher = if (Get-LinuxElevationLauncher) { '/usr/bin/pkexec' }
        elseif ($Terminal -and [IO.File]::Exists('/usr/bin/sudo') -and
            [NetworkTools.Elevation.ElevationGrant]::HasLinuxAuthorizationTerminal()) { '/usr/bin/sudo' }
    if (!$launcher) { throw 'Linux cannot request network access here. Use a desktop polkit agent or start access in a terminal with sudo.' }
    $Grant.StartLinux($launcher, (Join-Path $PSHOME 'pwsh'),
        (Join-Path $script:NetworkToolsRoot 'features/Start-LinuxElevationHelper.ps1'), $packets, $ports, [bool]$Terminal)
}

function Test-NetworkToolsDirectAccess {
    if ($IsWindows) { return Test-DhcpPacketPrivileges }
    if (!$IsLinux) { return $false }
    try {
        if ([IO.File]::ReadAllText('/proc/self/status') -match '(?m)^Uid:[ \t]+0[ \t]+0[ \t]+0[ \t]+0[ \t]*\r?$') { return $true }
    } catch [IO.IOException], [UnauthorizedAccessException] {}
    (Test-DhcpPacketPrivileges) -and (Get-UdpServerBindAccess).available
}

function Test-NetworkToolsProtectedPort {
    param ([int]$Port)
    if (!$IsLinux -or $Port -le 0) { return $false }
    $access = Get-UdpServerBindAccess
    !$access.available -and $Port -lt $access.firstUnprivilegedPort
}

function Test-NetworkToolsLinuxIcmp {
    param ([Net.Sockets.AddressFamily]$Family)
    if (Test-DhcpPacketPrivileges) { return $true }
    $protocol = if ($Family -eq 'InterNetworkV6') { 'IcmpV6' } else { 'Icmp' }
    try {
        [Net.Sockets.Socket]::new($Family, 'Dgram', $protocol).Dispose()
        $true
    } catch [Net.Sockets.SocketException] { $false }
}

function New-NetworkToolsProtectedPortLease {
    param ([int]$Port, $ElevationGrant, [switch]$NoElevationPrompt)
    if (!(Test-NetworkToolsProtectedPort $Port)) { return }
    if (!$ElevationGrant) {
        if ($NoElevationPrompt) { throw "Start with network access to use protected port $Port." }
        $ElevationGrant = Get-NetworkToolsTerminalGrant -Required
    }
    $ElevationGrant.BeginRun($false)
}

function New-NetworkToolsBoundUdpClient {
    param ([Net.IPEndPoint]$Endpoint, $Lease, [switch]$ReuseAddress, [switch]$Broadcast)

    $udp = [Net.Sockets.UdpClient]::new($Endpoint.AddressFamily)
    try {
        if ($Lease) {
            $options = 0
            if ($ReuseAddress) { $options = $options -bor 1 }
            if ($Broadcast) { $options = $options -bor 2 }
            $socket = $Lease.OpenLinuxSocket($Endpoint, $false, $options, 0)
            $udp.Client.Dispose()
            $udp.Client = $socket
        } else {
            if ($ReuseAddress) { $udp.Client.SetSocketOption('Socket','ReuseAddress',$true) }
            else { $udp.ExclusiveAddressUse = $true }
            if ($Broadcast) { $udp.EnableBroadcast = $true }
            $udp.Client.Bind($Endpoint)
        }
        $udp
    } catch { $udp.Dispose(); throw }
}

function Assert-NetworkToolsLeaseAvailable {
    param ($Lease)
    if ($Lease -and $Lease.StopRequested.IsCancellationRequested) { throw $Lease.StopReason }
}

function Get-NetworkToolsTerminalGrant {
    param ([switch]$Required)

    if ('NetworkTools.Elevation.ElevationGrant' -as [type]) {
        $grant = [NetworkTools.Elevation.ElevationGrant]::Terminal
        if ($grant.GetStatus().State -eq 'Active') { return $grant }
    }
    if (!$Required) { return }
    if (Test-NetworkToolsDirectAccess) { throw 'This process lacks the required network permission under its current host policy.' }
    if (!(Test-NetworkToolsDirectElevationCommand)) {
        throw 'This operation needs network access. Run Start-NetworkToolsElevation in this terminal first.'
    }
    try { Start-NetworkToolsElevation } catch { throw }
    Write-Information 'Network Tools elevation is running. Run Stop-NetworkToolsElevation to release it.' -InformationAction Continue
    [NetworkTools.Elevation.ElevationGrant]::Terminal
}

function Start-NetworkToolsElevation {
    <#
    .SYNOPSIS
    Gives this terminal access to Network Tools operations that need elevation.
    .DESCRIPTION
    Approves access for Network Tools operations that require local privileges. The grant ends when you
    release it, close the terminal, or go two hours without using it.
    An administrator or root PowerShell session already has access.
    .EXAMPLE
    Start-NetworkToolsElevation
    #>
    [CmdletBinding()]
    param()

    if (!$IsWindows -and !$IsLinux) { throw 'Network access helpers are available on Windows and Linux.' }
    if (Test-NetworkToolsDirectAccess) { return }
    Initialize-NetworkToolsElevation
    $grant = [NetworkTools.Elevation.ElevationGrant]::Terminal
    if ($grant.Renew()) { return }
    if (!(Test-NetworkToolsElevationConsole)) {
        if ($IsWindows) { throw 'Windows cannot ask for administrator access in this session. Run Start-NetworkToolsElevation in an interactive Windows terminal.' }
        throw 'Run Start-NetworkToolsElevation in an interactive Linux terminal with desktop approval or sudo.'
    }
    $task = $null
    try {
        $task = if ($IsWindows) { Start-WindowsNetworkToolsGrant $grant } else { Start-LinuxNetworkToolsGrant $grant -Terminal }
        while (!$task.IsCompleted) { Start-Sleep -Milliseconds 50 }
        [void]$task.GetAwaiter().GetResult()
    }
    catch {
        $cause = $_.Exception
        while ($cause.InnerException -and $cause -is [Management.Automation.MethodInvocationException]) {
            $cause = $cause.InnerException
        }
        $message = if ($cause.Message) { $cause.Message } else { 'Could not start network access elevation.' }
        if ($cause -is [OperationCanceledException]) {
            $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
                [OperationCanceledException]::new($message),
                'NetworkToolsElevationDeclined',
                [Management.Automation.ErrorCategory]::OperationStopped,
                $null))
        }
        $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
            [InvalidOperationException]::new($message),
            'NetworkToolsElevationFailed',
            [Management.Automation.ErrorCategory]::InvalidOperation,
            $null))
    }
    finally { if ($task -and !$task.IsCompleted) { $grant.CancelApproval($task) } }
}

function Stop-NetworkToolsElevation {
    <#
    .SYNOPSIS
    Releases elevated access for this terminal and stops runs using it.
    .EXAMPLE
    Stop-NetworkToolsElevation
    #>
    [CmdletBinding()]
    param()

    if ('NetworkTools.Elevation.ElevationGrant' -as [type]) { [NetworkTools.Elevation.ElevationGrant]::Terminal.Stop() }
}

function Get-NetworkToolsElevation {
    <#
    .SYNOPSIS
    Reports whether this terminal has a Network Tools elevation helper.
    .EXAMPLE
    Get-NetworkToolsElevation
    #>
    [CmdletBinding()]
    param()

    if (!$IsWindows -and !$IsLinux) { return [pscustomobject]@{ State = 'Unavailable'; ActiveRuns = 0 } }
    if (Test-NetworkToolsDirectAccess) { return [pscustomobject]@{ State = 'Direct'; ActiveRuns = 0 } }
    if ('NetworkTools.Elevation.ElevationGrant' -as [type]) { return [NetworkTools.Elevation.ElevationGrant]::Terminal.GetStatus() }
    [pscustomobject]@{ State = 'Inactive'; ActiveRuns = 0 }
}
