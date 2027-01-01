param(
    [Parameter(Mandatory)][string]$Root,
    [ValidateSet('Grant','RestoreDuringApproval','CancelRestoration','IdleStart','IdleRenew','Dhcp','Hold')][string]$Mode = 'Grant'
)

$ErrorActionPreference = 'Stop'
$env:NETWORK_TOOLS_TEST_NO_ELEVATION = $null
$module = Import-Module (Join-Path $Root 'Network-Tools.psd1') -PassThru
& $module { Initialize-NetworkToolsElevation }
$grant = if ($Mode -in 'IdleStart','IdleRenew') {
    Add-Type -TypeDefinition @'
public sealed class ElevationFixtureClock
{
    public long Timestamp;
    public long Now() => System.Threading.Interlocked.Read(ref Timestamp);
}
'@
    $clock = [ElevationFixtureClock]::new()
    [NetworkTools.Elevation.ElevationGrant]::new([Func[long]]$clock.Now)
} else { [NetworkTools.Elevation.ElevationGrant]::new() }
$entry = Join-Path $Root 'features/Start-LinuxElevationHelper.ps1'
$executable = Join-Path $PSHOME 'pwsh'
$private = [Reflection.BindingFlags]'Instance,NonPublic'
$ip = [ipaddress]::Loopback

function Start-FixtureGrant {
    [void]$grant.StartLinux('/usr/bin/sudo',$executable,$entry,$true,$true,$false,$true).GetAwaiter().GetResult()
}

function Stop-FixtureWorker {
    param ([string]$Role)
    $worker = $transport.GetType().GetField('workers',$private).GetValue($transport)[$Role]
    Stop-Process -Id ($worker.GetType().GetField('Pid',$private).GetValue($worker))
    Wait-FixtureCondition { $Role -in $grant.GetStatus().MissingWorkers } "The missing $Role worker was not reported."
}

function New-FixtureProtectedSocket {
    param ($Lease)
    foreach ($number in 740..760) {
        try { return $Lease.OpenLinuxSocket([Net.IPEndPoint]::new($ip,$number),$false,'None',0) }
        catch {
            if ($_.Exception.GetBaseException().SocketErrorCode -ne 'AddressAlreadyInUse') { throw }
        }
    }
    throw 'The test port range is already occupied.'
}

function Assert-FixtureSocketTraffic {
    param ([Net.Sockets.Socket]$Socket)
    $sender = [Net.Sockets.UdpClient]::new()
    try {
        $datagram = [byte[]]@(42)
        [void]$sender.Send($datagram, $datagram.Length, $Socket.LocalEndPoint)
        $received = [byte[]]::new(1)
        $Socket.ReceiveTimeout = 2000
        if ($Socket.Receive($received) -ne 1 -or $received[0] -ne $datagram[0]) {
            throw 'The protected socket did not receive the loopback datagram.'
        }
    } finally { $sender.Dispose() }
}

function Assert-FixtureRestoreDeferred {
    param ([Threading.Tasks.Task]$Request)
    try {
        [void]$Request.GetAwaiter().GetResult()
        throw 'Network access was restored while a run was active.'
    } catch {
        $cause = $_.Exception.GetBaseException()
        if ($cause -isnot [IO.IOException] -or $cause.Message -notlike '*finish, then try restoring access again.*') { throw }
    }
}

function Wait-FixtureCondition {
    param ([scriptblock]$Condition, [string]$Failure)
    $wait = [Diagnostics.Stopwatch]::StartNew()
    do {
        if (& $Condition) { return }
        Start-Sleep -Milliseconds 20
    } while ($wait.Elapsed.TotalSeconds -lt 8)
    throw $Failure
}

try {
    Start-FixtureGrant
    $session = $grant.GetType().GetField('session',$private).GetValue($grant)
    $transport = $session.GetType().GetField('Transport',$private).GetValue($session)
    $directory = $transport.GetType().GetField('directory',$private).GetValue($transport)
    if ($Mode -eq 'Hold') {
        [Console]::WriteLine($directory)
        [void][Console]::ReadLine()
        return
    }
    if ($Mode -in 'IdleStart','IdleRenew') {
        $clock.Timestamp = 7200L * [Diagnostics.Stopwatch]::Frequency
        if ($Mode -eq 'IdleRenew') {
            if ($grant.Renew()) { throw 'The idle grant was renewed past its deadline.' }
            Wait-FixtureCondition { !(Test-Path -LiteralPath $directory) } 'Renew left the expired grant open.'
        }
        Start-FixtureGrant
        if ($grant.GetStatus().State -ne 'Active' -or $grant.GetStatus().MissingWorkers.Count) { throw 'A fresh grant did not start.' }
        Wait-FixtureCondition { !(Test-Path -LiteralPath $directory) } 'The expired grant kept its channels.'
        'A fresh grant started at the idle deadline.'
        return
    }
    if ($Mode -in 'RestoreDuringApproval','CancelRestoration') {
        Stop-FixtureWorker 'packet'
        $gate = Join-Path ([IO.Path]::GetTempPath()) ('nt-restore-fixture-' + [guid]::NewGuid().ToString('N'))
        [void][IO.Directory]::CreateDirectory($gate)
        try {
            $delayedEntry = Join-Path $gate 'Start-DelayedWorker.ps1'
            [IO.File]::WriteAllText((Join-Path $gate 'entry'), $entry)
            @'
param ([string]$Directory, [int]$OwnerPid, [string]$Role)
$ErrorActionPreference = 'Stop'
if ($Role -eq 'packet') {
    $marker = Join-Path $PSScriptRoot 'entering'
    [IO.File]::WriteAllText($marker, $Directory)
    [IO.File]::Move($marker, (Join-Path $PSScriptRoot 'entered'))
    $wait = [Diagnostics.Stopwatch]::StartNew()
    while (![IO.File]::Exists((Join-Path $PSScriptRoot 'continue'))) {
        if ($wait.Elapsed.TotalSeconds -gt 15) { throw 'Timed out waiting to start the fixture worker.' }
        Start-Sleep -Milliseconds 20
    }
}
& ([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'entry'))) -Directory $Directory -OwnerPid $OwnerPid -Role $Role
'@ | Set-Content -LiteralPath $delayedEntry
            $pending = $grant.StartLinux('/usr/bin/sudo',$executable,$delayedEntry,$true,$true,$false,$true)
            $entered = Join-Path $gate 'entered'
            Wait-FixtureCondition { (Test-Path -LiteralPath $entered) -or $pending.IsCompleted } 'The replacement did not start.'
            if ($pending.IsCompleted) { $pending.GetAwaiter().GetResult(); throw 'The replacement did not wait for the fixture.' }
            $stagedDirectory = Get-Content -LiteralPath $entered -Raw
            $lease = $grant.BeginRun($false)
            try {
                $socket = New-FixtureProtectedSocket $lease
                $handle = $socket.SafeHandle
                $endpoint = $socket.LocalEndPoint
                Assert-FixtureSocketTraffic $socket

                if ($Mode -eq 'CancelRestoration') { $grant.CancelApproval($pending) }
                [IO.File]::WriteAllText((Join-Path $gate 'continue'), '')
                if ($Mode -eq 'CancelRestoration') {
                    try {
                        [void]$pending.GetAwaiter().GetResult()
                        throw 'Canceled approval replaced the grant.'
                    } catch {
                        if ($_.Exception.GetBaseException() -isnot [OperationCanceledException]) { throw }
                    }
                } else { Assert-FixtureRestoreDeferred $pending }
                Wait-FixtureCondition { !(Test-Path -LiteralPath $stagedDirectory) } 'The unused replacement kept its channels.'

                $blocked = $grant.StartLinux('/usr/bin/sudo',$executable,$entry,$true,$true,$false,$true)
                if (!$blocked.IsCompleted) { throw 'Restoration started approval while a run was active.' }
                Assert-FixtureRestoreDeferred $blocked
                if ($lease.StopRequested.IsCancellationRequested -or $grant.GetStatus().MissingWorkers -notcontains 'packet') {
                    throw 'The grant did not retain the surviving worker and its active run.'
                }
                Assert-FixtureSocketTraffic $socket
            } finally { $lease.Dispose() }
            if (!$handle.IsClosed -or $grant.GetStatus().ActiveRuns -ne 0) { throw 'The original run did not release its socket.' }

            Start-FixtureGrant
            if ($grant.GetStatus().MissingWorkers.Count) { throw 'The packet worker was not restored after the run ended.' }
            Wait-FixtureCondition { !(Test-Path -LiteralPath $directory) } 'The former grant kept its channels after restoration.'
            $session = $grant.GetType().GetField('session',$private).GetValue($grant)
            $transport = $session.GetType().GetField('Transport',$private).GetValue($session)
            $restoredDirectory = $transport.GetType().GetField('directory',$private).GetValue($transport)
            $lease = $grant.BeginRun($false)
            try {
                $socket = $lease.OpenLinuxSocket($endpoint,$false,'None',0)
                $handle = $socket.SafeHandle
                Assert-FixtureSocketTraffic $socket
                $grant.Stop()
                Wait-FixtureCondition { $lease.StopRequested.IsCancellationRequested -and $handle.IsClosed } 'Releasing the restored grant did not stop its run and close its socket.'
            } finally { $lease.Dispose() }
            Wait-FixtureCondition { !(Test-Path -LiteralPath $restoredDirectory) } 'The restored grant kept its channels after release.'
            if ($Mode -eq 'CancelRestoration') { 'Canceling approval kept the live protected socket.' }
            else { 'Restoration waited for the live protected socket, then restored and released access.' }
        } finally { [IO.Directory]::Delete($gate, $true) }
        return
    }
    if ($Mode -eq 'Dhcp') {
        $adapters = [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()
        if ($adapters.Count -ne 3 -or 'ntServer' -notin $adapters.Name -or 'ntClient' -notin $adapters.Name) {
            throw 'DHCP fixture must run on a private Ethernet pair.'
        }
        $cancel = [Threading.CancellationTokenSource]::new(20000)
        $job = Start-ThreadJob -ArgumentList $Root,$grant,$cancel -ScriptBlock {
            param($Root,$grant,$cancel)
            $ErrorActionPreference = 'Stop'
            $module = Import-Module (Join-Path $Root 'Network-Tools.psd1') -PassThru
            & $module {
                param($grant,$cancel)
                $options = @{ InterfaceName = 'ntServer'; PoolStart = '192.0.2.41'; PoolEnd = '192.0.2.44'
                    AsObject = $true; StopToken = $cancel.Token; ElevationGrant = $grant; NoElevationPrompt = $true }
                Invoke-DhcpServer @options
            } $grant $cancel
        }
        try {
            Wait-FixtureCondition { $job.HasMoreData -or $job.State -eq 'Failed' } 'The DHCP server did not start.'
            if ('Listening' -notin (Receive-Job $job).Message) { throw 'The DHCP server did not listen.' }
            $lease = $grant.BeginRun($false)
            try {
                $link = $lease.OpenLinuxDhcp('ntServer', [ipaddress]'192.0.2.1')
                try {
                    $mac = $adapters.Where({ $_.Name -eq 'ntServer' })[0].GetPhysicalAddress().GetAddressBytes()
                    $namespace = & $module { Initialize-DhcpClient }
                    $wire = [AppDomain]::CurrentDomain.GetAssemblies().ForEach({ $_.GetType("$namespace.Wire",$false) }).Where({ $_ })[0]
                    $datagram = $wire.GetMethod('Datagram',[Reflection.BindingFlags]'Static,NonPublic')
                    $packet = [byte[]]::new(300)
                    $packet[0] = 2; $packet[1] = 1; $packet[2] = 6
                    $packet[236] = 99; $packet[237] = 130; $packet[238] = 83; $packet[239] = 99
                    $address = [Convert]::ToUInt32('c0000201',16)
                    $frame = $datagram.Invoke($null,@($mac,[byte[]]@(255,255,255,255,255,255),$address,
                        [uint32]::MaxValue,$packet,$true))
                    & /usr/bin/sudo -n /usr/sbin/ip link set ntServer down
                    if ($LASTEXITCODE) { throw 'Could not lower the test link.' }
                    try {
                        $link.Item3.Invoke($frame)
                        throw 'A DHCP reply was sent on the down test link.'
                    } catch {
                        $cause = $_.Exception.GetBaseException()
                        if ($cause -isnot [ComponentModel.Win32Exception] -or $cause.NativeErrorCode -ne 100) { throw }
                    } finally {
                        & /usr/bin/sudo -n /usr/sbin/ip link set ntServer up
                        if ($LASTEXITCODE) { throw 'Could not raise the test link.' }
                    }
                    $link.Item3.Invoke($frame)
                } finally { $link.Item1.Dispose() }
            } finally { $lease.Dispose() }
            $events = & $module {
                param($grant,$cancel)
                Invoke-DhcpClientSession -InterfaceName ntClient -QuietSeconds 1 -AsObject -StopToken $cancel.Token -ElevationGrant $grant
            } $grant $cancel
            if (!$events.Where({ $_.Message -eq 'DHCPACK' -and $_.Address -eq '192.0.2.41' })) {
                throw 'No DHCP lease was issued after restoring the link.'
            }
        } finally {
            $cancel.Cancel()
            $job | Wait-Job -Timeout 5 | Out-Null
            $job | Remove-Job -Force
            $cancel.Dispose()
        }
        'DHCP recovered after the link came back.'
        return
    }
    $lease = $grant.BeginRun($false)
    try {
        $occupied = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new($ip,0))
        try {
            try {
                $unexpected = $lease.OpenLinuxSocket($occupied.Client.LocalEndPoint,$false,'None',0)
                $unexpected.Dispose()
                throw 'The worker bound an occupied UDP port.'
            } catch {
                $cause = $_.Exception.GetBaseException()
                if ($cause -isnot [Net.Sockets.SocketException] -or $cause.SocketErrorCode -ne 'AddressAlreadyInUse') { throw }
            }
        } finally { $occupied.Dispose() }
        $socket = New-FixtureProtectedSocket $lease
        $socketHandle = $socket.SafeHandle
        Stop-FixtureWorker 'bind'
        Wait-FixtureCondition { $lease.StopRequested.IsCancellationRequested -and $socketHandle.IsClosed } 'The bind socket did not close.'
    } finally { $lease.Dispose() }
    Add-Type -TypeDefinition @'
using System.ComponentModel;
using System.Diagnostics;
public static class RejectElevationFixture
{
    public static Process Launch(ProcessStartInfo info) => throw new Win32Exception(1223);
}
'@
    try {
        $grant.Start([Diagnostics.ProcessStartInfo]::new(),[guid]::NewGuid().ToString('N'),[RejectElevationFixture]::Launch).GetAwaiter().GetResult()
        throw 'The simulated approval succeeded.'
    } catch {
        if ($_.Exception.ToString() -notmatch 'Windows elevation was declined') { throw }
    }
    if ($grant.GetStatus().MissingWorkers -notcontains 'bind') { throw 'Declining replacement discarded the partial grant.' }
    $probe = $grant.BeginRun($false)
    try {
        $result = $probe.ProbeLinuxAsync($ip,128,400,[Threading.CancellationToken]::None).GetAwaiter().GetResult()
        if ($result.Status -ne 'Success') { throw 'The packet worker did not survive.' }
    } finally { $probe.Dispose() }
    Start-FixtureGrant
    if ($grant.GetStatus().MissingWorkers.Count) { throw 'Starting access again did not restore the bind worker.' }
    $grant.Stop()
    Wait-FixtureCondition { !(Test-Path -LiteralPath $directory) } 'The old grant directory was left behind.'
    'Both capability workers recovered and the grant released its sockets.'
} finally {
    $grant.Dispose()
}
