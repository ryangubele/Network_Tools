$env:NETWORK_TOOLS_TEST_NO_ELEVATION = '1'

Describe 'Elevated helper module resolution' -Tag 'Traceroute' {
    It 'sets the built-in module directory before invoking cmdlets in <Name>' -ForEach @(
        @{ Name = 'Windows network helper'; File = 'Start-WindowsElevationHelper.ps1' }
        @{ Name = 'Windows driver helper'; File = 'Start-WindowsXdpMaintenance.ps1' }
        @{ Name = 'Linux network helper'; File = 'Start-LinuxElevationHelper.ps1' }
    ) {
        $path = Join-Path $PSScriptRoot "../features/$File"
        $tokens = $null
        $errors = $null
        $ast = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
        $errors | Should -BeNullOrEmpty
        $first = $ast.EndBlock.Statements[0].Extent.Text
        $first | Should -BeExactly '$env:PSModulePath = [IO.Path]::Combine($PSHOME, ''Modules'')'

        $previous = $env:PSModulePath
        try {
            $env:PSModulePath = [IO.Path]::Combine($TestDrive, 'untrusted-modules')
            & ([scriptblock]::Create($first))
            $env:PSModulePath | Should -BeExactly ([IO.Path]::Combine($PSHOME, 'Modules'))
        } finally { $env:PSModulePath = $previous }
    }
}

Describe 'Windows elevation helper protocol' -Tag 'Traceroute' {
    BeforeAll {
        if (!('NetworkToolsProtocolTests.Elevation.WindowsElevationHelper' -as [type])) {
            $root = Split-Path -Parent $PSScriptRoot
            $sources = @('ElevationLifetime.cs','PktmonDiscoveryLink.cs','NpcapApi.cs','WindowsTraceNpcap.cs',
                'WindowsDhcpReplyCapture.cs','DhcpPacketLinks.cs','WindowsBandwidthCapture.cs','WindowsElevationPipe.cs',
                'ElevationPacketWorker.cs','WindowsElevationHelper.cs','WindowsElevationGrant.cs',
                'LinuxElevationTransport.cs','LinuxElevationWorker.cs','LinuxBoundSocket.cs')
            $sources = @(foreach ($name in $sources) { [IO.File]::ReadAllText((Join-Path $root "src/$name")) })
            $sources += [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'fixtures/WindowsElevationProtocol.cs'))
            $source = ($sources -join [Environment]::NewLine).Replace('namespace NetworkTools', 'namespace NetworkToolsProtocolTests').
                Replace('__NAMESPACE__','NetworkToolsProtocolTests').Replace('using NetworkTools;', 'using NetworkToolsProtocolTests;')
            $referenceRoot = Join-Path $PSHOME 'ref'
            $supplement = @(foreach ($name in 'Microsoft.Win32.Registry.dll','System.Security.Principal.Windows.dll') {
                if (![IO.File]::Exists((Join-Path $referenceRoot $name))) { Join-Path $PSHOME $name }
            })
            $compiler = @{}
            if ($supplement.Count) { $compiler.ReferencedAssemblies = [IO.Directory]::GetFiles($referenceRoot, '*.dll') + $supplement }
            Add-Type -TypeDefinition $source @compiler -ErrorAction Stop
        }
    }

    It 'accepts the first operation after a worker finishes while the helper waits for a connection' {
        [NetworkToolsProtocolTests.Elevation.WindowsElevationHelper]::TestOperationSlots().GetAwaiter().GetResult()
    }

    It 'retries the control handshake after a client with the wrong PID' -Skip:(!$IsWindows) {
        [NetworkToolsProtocolTests.Elevation.WindowsElevationHelper]::TestControlClientRetry().GetAwaiter().GetResult()
    }

    It 'limits production server pipe replacement to an administrator' -Skip:(!$IsWindows) {
        [NetworkToolsProtocolTests.Elevation.WindowsElevationHelper]::TestProductionPipeServerAccess()
    }

    It 'keeps the capture name claimed before control and between capture connections' -Skip:(!$IsWindows) {
        [NetworkToolsProtocolTests.Elevation.WindowsElevationHelper]::TestCaptureNameOwnership().GetAwaiter().GetResult()
    }

    It 'opens operations using the capture name received on the control pipe' -Skip:(!$IsWindows) {
        [NetworkToolsProtocolTests.Elevation.WindowsElevationHelper]::TestCaptureNameExchange().GetAwaiter().GetResult()
    }

    It 'finishes a frame already being written when ordinary cancellation is requested' {
        [NetworkToolsProtocolTests.Elevation.WindowsElevationHelper]::TestFrameCancellation().GetAwaiter().GetResult()
    }

    It 'closes a stalled error reply within its write deadline' {
        [NetworkToolsProtocolTests.Elevation.WindowsElevationHelper]::TestErrorWriteDeadline().GetAwaiter().GetResult()
    }

    It 'closes a stalled capture relay Stop write within the shutdown deadline' {
        [NetworkToolsProtocolTests.Elevation.WindowsElevationHelper]::TestRelayStopWriteDeadline().GetAwaiter().GetResult()
    }

    It 'closes a stalled capture command error within the command error deadline' {
        [NetworkToolsProtocolTests.Elevation.WindowsElevationHelper]::TestCommandErrorWriteDeadline().GetAwaiter().GetResult()
    }

    It 'closes a stalled Linux bind error frame after its discriminator byte' {
        [NetworkToolsProtocolTests.Elevation.WindowsElevationHelper]::TestBindErrorWriteDeadline().GetAwaiter().GetResult()
    }

    It 'exchanges capture batches, sends and completes a real helper operation over a pipe' -Skip:(!$IsWindows) {
        { [NetworkToolsProtocolTests.Elevation.WindowsElevationHelper]::TestCaptureProtocol().GetAwaiter().GetResult() } |
            Should -Not -Throw
    }

    It 'keeps the socket error code and the helper diagnostic' {
        { [NetworkToolsProtocolTests.Elevation.WindowsElevationHelper]::TestSocketDiagnostic() } | Should -Not -Throw
    }

    It 'delivers bandwidth observations without waiting for another packet or a full batch' -Skip:(!$IsWindows) {
        { [NetworkToolsProtocolTests.Elevation.WindowsElevationHelper]::TestBandwidthBatches().GetAwaiter().GetResult() } |
            Should -Not -Throw
    }

    It 'rejects Ethernet frames outside the DHCP client operation' {
        { [NetworkToolsProtocolTests.Elevation.WindowsElevationHelper]::TestDhcpSendValidation() } | Should -Not -Throw
    }
}

Describe 'Windows elevation grant' -Tag 'Traceroute' -Skip:(!$IsWindows) {
    $ciAdministrator = $false
    if ($IsWindows -and $env:GITHUB_ACTIONS -ceq 'true') {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try {
            $ciAdministrator = [Security.Principal.WindowsPrincipal]::new($identity).
                IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        }
        finally { $identity.Dispose() }
    }
    BeforeAll {
        $module = Import-Module (Join-Path $PSScriptRoot '../Network-Tools.psd1') -PassThru
        & $module { Initialize-NetworkToolsElevation }
        if (!('TestElevationOwner' -as [type])) {
            Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Threading;
using System.Threading.Tasks;

public sealed class TestElevationOwner : IDisposable
{
    public static readonly Func<ProcessStartInfo, Process> Launch = _ => Process.GetCurrentProcess();
    public static readonly Func<ProcessStartInfo, Process> Decline = _ => throw new Win32Exception(1223);
    public static readonly Func<ProcessStartInfo, Process> Denied = _ => throw new Win32Exception(5);
    public static readonly Func<ProcessStartInfo, Process> LaunchDirect = start =>
    {
        var process = Process.Start(start);
        LastHelperPid = process.Id;
        return process;
    };
    public static int LastHelperPid;
    public readonly ManualResetEventSlim AllowLaunch = new ManualResetEventSlim(false);
    public readonly ManualResetEventSlim LaunchEntered = new ManualResetEventSlim(false);
    public readonly NamedPipeServerStream Pipe;
    public readonly Task Connected;
    public readonly string Name = Guid.NewGuid().ToString("N");
    public long Timestamp;
    public long Clock() => Interlocked.Read(ref Timestamp);

    public TestElevationOwner(byte version)
    {
        Pipe = new NamedPipeServerStream("NetworkTools." + Name, PipeDirection.InOut, 1,
            PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        Connected = Handshake(version);
    }

    public Process LateLaunch(ProcessStartInfo unused)
    {
        LaunchEntered.Set();
        if (!AllowLaunch.Wait(5000)) throw new TimeoutException();
        return Process.GetCurrentProcess();
    }

    async Task Handshake(byte version)
    {
        try
        {
            await Pipe.WaitForConnectionAsync();
            await Pipe.WriteAsync(new[] {version}, 0, 1);
            var hello = new byte[1];
            await Pipe.ReadAsync(hello, 0, 1);
            if (version == 3 && hello[0] == 3)
            {
                var captureName = Guid.NewGuid().ToByteArray();
                await Pipe.WriteAsync(captureName, 0, captureName.Length);
            }
        }
        catch (Exception error) when (error is ObjectDisposedException || error is System.IO.IOException) { }
    }

    public void Dispose()
    {
        Pipe.Dispose();
        AllowLaunch.Dispose();
        LaunchEntered.Dispose();
    }
}
'@
        }
    }

    BeforeEach {
        $owner = [TestElevationOwner]::new(3)
        $grant = [NetworkTools.Elevation.ElevationGrant]::new([Func[long]]$owner.Clock)
    }

    AfterEach {
        $grant.Dispose()
        $owner.Dispose()
    }

    It 'establishes and expires a grant without launching an administrator process' {
        $grant.Start($null,$owner.Name,[TestElevationOwner]::Launch).GetAwaiter().GetResult()
        $grant.GetStatus().State | Should -Be Active
        $owner.Timestamp = 7199L * [Diagnostics.Stopwatch]::Frequency
        $grant.ExpireIfIdle()
        $grant.GetStatus().State | Should -Be Active
        $owner.Timestamp = 7200L * [Diagnostics.Stopwatch]::Frequency
        $grant.ExpireIfIdle()
        $grant.GetStatus().State | Should -Be Inactive
    }

    It 'reports declined consent and clears the pending request' {
        { $grant.Start($null,$owner.Name,[TestElevationOwner]::Decline).GetAwaiter().GetResult() } |
            Should -Throw '*declined*'
        $grant.GetStatus().State | Should -Be Inactive
    }

    It 'rejects a different protocol version' {
        $wrong = [TestElevationOwner]::new(1)
        try {
            { $grant.Start($null,$wrong.Name,[TestElevationOwner]::Launch).GetAwaiter().GetResult() } |
                Should -Throw '*incompatible version*'
            $grant.GetStatus().State | Should -Be Inactive
        } finally { $wrong.Dispose() }
    }

    It 'releases the grant when the helper pipe closes' {
        $grant.Start($null,$owner.Name,[TestElevationOwner]::Launch).GetAwaiter().GetResult()
        $owner.Pipe.Dispose()
        $timer = [Diagnostics.Stopwatch]::StartNew()
        while ($grant.GetStatus().State -eq 'Active' -and $timer.ElapsedMilliseconds -lt 1000) { Start-Sleep -Milliseconds 10 }
        $grant.GetStatus().State | Should -Be Inactive
    }

    It 'starts the idle timer only when the last run finishes' {
        $grant.Start($null,$owner.Name,[TestElevationOwner]::Launch).GetAwaiter().GetResult()
        $first = $grant.BeginRun($false)
        $second = $grant.BeginRun($false)
        try {
            $owner.Timestamp = 8000L * [Diagnostics.Stopwatch]::Frequency
            $first.Dispose()
            $grant.ExpireIfIdle()
            $grant.GetStatus().ActiveRuns | Should -Be 1
            $second.Dispose()
            $grant.GetStatus().State | Should -Be Active
            $owner.Timestamp += 7200L * [Diagnostics.Stopwatch]::Frequency
            $grant.ExpireIfIdle()
            $grant.GetStatus().State | Should -Be Inactive
        } finally { $first.Dispose(); $second.Dispose() }
    }

    It 'signals an active run before closing its connection' {
        $grant.Start($null,$owner.Name,[TestElevationOwner]::Launch).GetAwaiter().GetResult()
        $run = $grant.BeginRun($false)
        try {
            $grant.Stop()
            $run.StopRequested.WaitHandle.WaitOne(1000) | Should -BeTrue
            $grant.GetStatus().State | Should -Be Releasing
            { $grant.BeginRun($false) } | Should -Throw '*unavailable*'
        } finally { $run.Dispose() }
        $grant.GetStatus().State | Should -Be Inactive
    }

    It 'waits for running maintenance when access is released' {
        $grant.Start($null,$owner.Name,[TestElevationOwner]::Launch).GetAwaiter().GetResult()
        $lease = $grant.BeginMaintenance()
        try {
            $grant.Stop()
            $owner.Timestamp += 60L * [Diagnostics.Stopwatch]::Frequency
            $grant.GetStatus().State | Should -Be Releasing
            $owner.Pipe.IsConnected | Should -BeTrue
        } finally { $lease.Dispose() }
        $grant.GetStatus().State | Should -Be Inactive
    }

    It 'reserves grant capacity for operator runs after the peer limit' {
        $grant.Start($null,$owner.Name,[TestElevationOwner]::Launch).GetAwaiter().GetResult()
        $peers = @(1..8 | ForEach-Object { $grant.BeginRun($true) })
        try {
            { $grant.BeginRun($true) } | Should -Throw '*peer traces*'
            $local = $grant.BeginRun($false)
            $local.Dispose()
        } finally { $peers | ForEach-Object Dispose }
    }

    It 'ends idle access even when a peer still has a trace' {
        $grant.Start($null,$owner.Name,[TestElevationOwner]::Launch).GetAwaiter().GetResult()
        $peer = $grant.BeginRun($true)
        try {
            $owner.Timestamp = 7200L * [Diagnostics.Stopwatch]::Frequency
            $grant.ExpireIfIdle()
            $grant.GetStatus().State | Should -Be Releasing
            $peer.StopRequested.WaitHandle.WaitOne(1000) | Should -BeTrue
        } finally { $peer.Dispose() }
        $grant.GetStatus().State | Should -Be Inactive
    }

    It 'moves a shared trace between the peer and operator idle policies' {
        $grant.Start($null,$owner.Name,[TestElevationOwner]::Launch).GetAwaiter().GetResult()
        $run = $grant.BeginRun($true)
        try {
            $owner.Timestamp = 7199L * [Diagnostics.Stopwatch]::Frequency
            $run.SetOperatorUse($true)
            $owner.Timestamp = 8000L * [Diagnostics.Stopwatch]::Frequency
            $grant.GetStatus().State | Should -Be Active
            $run.SetOperatorUse($false)
            $owner.Timestamp += 7200L * [Diagnostics.Stopwatch]::Frequency
            $grant.GetStatus().State | Should -Be Releasing
        } finally { $run.Dispose() }
    }

    It 'discards late approval after a stop and merges concurrent requests' {
        $launch = [Func[Diagnostics.ProcessStartInfo,Diagnostics.Process]]$owner.LateLaunch
        $first = $grant.Start($null,$owner.Name,$launch)
        $owner.LaunchEntered.Wait(1000) | Should -BeTrue
        [object]::ReferenceEquals($first, $grant.Start($null,$owner.Name,$launch)) | Should -BeTrue
        $grant.Stop()
        $owner.AllowLaunch.Set()
        { $first.GetAwaiter().GetResult() } | Should -Throw
        $grant.GetStatus().State | Should -Be Inactive
        $owner.Pipe.IsConnected | Should -BeFalse
    }

    It 'refuses to prompt from a noninteractive terminal' {
        InModuleScope Network-Tools {
            Mock Test-DhcpPacketPrivileges { $false }
            Mock Test-NetworkToolsElevationConsole { $false }
            Mock Start-WindowsNetworkToolsGrant { throw 'The real launcher must not be reached.' }
            { Start-NetworkToolsElevation } | Should -Throw '*interactive Windows terminal*'
            Should -Invoke Start-WindowsNetworkToolsGrant -Times 0 -Exactly
        }
    }

    It 'reports a clean terminating error when elevation is declined and stops implicit callers' {
        InModuleScope Network-Tools {
            Mock Test-DhcpPacketPrivileges { $false }
            Mock Test-NetworkToolsElevationConsole { $true }
            Mock Test-NetworkToolsDirectElevationCommand { $true }
            Mock Start-WindowsNetworkToolsGrant {
                [Threading.Tasks.Task]::FromException([OperationCanceledException]::new(
                    'Windows elevation was declined.', [ComponentModel.Win32Exception]::new(1223)))
            }
            $caught = $null
            try { Start-NetworkToolsElevation } catch { $caught = $_ }
            $caught | Should -Not -BeNullOrEmpty
            $caught.FullyQualifiedErrorId | Should -Be 'NetworkToolsElevationDeclined,Start-NetworkToolsElevation'
            $caught.Exception | Should -BeOfType [OperationCanceledException]
            $caught.Exception.Message | Should -Be 'Windows elevation was declined.'
            $caught.Exception.GetBaseException().Message | Should -Be 'Windows elevation was declined.'

            $previous = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            $returned = $null
            $implicit = $null
            Mock Write-Information {}
            try {
                try { $returned = Get-NetworkToolsTerminalGrant -Required }
                catch { $implicit = $_ }
            } finally { $ErrorActionPreference = $previous }
            $returned | Should -BeNullOrEmpty
            Should -Invoke Write-Information -Times 0 -Exactly
            $implicit.Exception.Message | Should -Be 'Windows elevation was declined.'
        }
    }

    It 'returns a stable message for non-cancellation Win32 launch failures' {
        $caught = $null
        try { $grant.Start($null,$owner.Name,[TestElevationOwner]::Denied).GetAwaiter().GetResult() }
        catch { $caught = $_.Exception }
        while ($caught.InnerException -and $caught -is [Management.Automation.MethodInvocationException]) { $caught = $caught.InnerException }
        $caught | Should -BeOfType [IO.IOException]
        $caught.Message | Should -BeExactly 'Could not start the Windows elevation helper.'
        $caught.InnerException | Should -BeOfType [ComponentModel.Win32Exception]
        $grant.GetStatus().State | Should -Be Inactive
    }

    It 'authorizes only same-origin application requests for the web access endpoints' {
        InModuleScope Network-Tools {
            $origin = 'http://127.0.0.1:8090'
            $request = @{ HttpMethod = 'POST'; ContentType = 'application/json'; ContentLength64 = 2
                Headers = @{ Origin = $origin; 'X-Network-Tools' = '1' } }
            Test-NetworkToolsWebAccessRequest $request $origin | Should -BeTrue
            $request.Headers.Origin = 'https://example.test'
            Test-NetworkToolsWebAccessRequest $request $origin | Should -BeFalse
            $request.Headers.Origin = $origin
            $request.Headers['X-Network-Tools-Ticket'] = 't123'
            Test-NetworkToolsWebAccessRequest $request $origin | Should -BeFalse
            $request.Headers.Remove('X-Network-Tools-Ticket')
            $request.HttpMethod = 'GET'
            Test-NetworkToolsWebAccessRequest $request $origin | Should -BeFalse
        }
    }

    It 'closes a real Windows helper and its active lease on <ending>' -Skip:(!$ciAdministrator) -TestCases @(
        @{ ending = 'operator release'; expectedReason = 'Network access was released.' }
        @{ ending = 'unexpected helper exit'; expectedReason = 'The Windows elevation helper stopped.' }
    ) {
        param($ending, $expectedReason)
        $name = [guid]::NewGuid().ToString('N')
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try { $sid = $identity.User.Value } finally { $identity.Dispose() }
        $entry = Join-Path (Split-Path -Parent $PSScriptRoot) 'features/Start-WindowsElevationHelper.ps1'
        $info = [Diagnostics.ProcessStartInfo]::new((Join-Path $PSHOME 'pwsh.exe'))
        $info.CreateNoWindow = $true
        $info.UseShellExecute = $false
        foreach ($arg in '-NoProfile','-NonInteractive','-File',$entry,'-PipeName',$name,'-OwnerPid',[string]$PID,'-CallerSid',$sid) {
            $info.ArgumentList.Add($arg)
        }
        $grant.Start($info,$name,[TestElevationOwner]::LaunchDirect).GetAwaiter().GetResult()
        $helper = [Diagnostics.Process]::GetProcessById([TestElevationOwner]::LastHelperPid)
        $grant.GetStatus().State | Should -Be Active
        $lease = $grant.BeginRun($false)
        try {
            $adapter = [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
                Where-Object { $_.OperationalStatus -eq 'Up' -and $_.NetworkInterfaceType -notin 'Loopback','Tunnel' } |
                Where-Object { $_.GetIPProperties().UnicastAddresses.Address.AddressFamily -contains 'InterNetwork' } | Select-Object -First 1
            if ($adapter) {
                $local = $adapter.GetIPProperties().UnicastAddresses.Address |
                    Where-Object AddressFamily -eq 'InterNetwork' | Select-Object -First 1
                $reply = $grant.DhcpReplyFactory().Invoke($local)
                try { $reply.Item1 | Should -Not -BeNullOrEmpty } finally { $reply.Item1.Dispose() }
                $pktmonAvailable = & $module { $type = "$(Initialize-DhcpClient).PktmonDiscoveryLink" -as [type]; $type::IsAvailable }
                if ($pktmonAvailable) {
                    $capture = $lease.OpenTrace($adapter,$local,$false)
                    try { $capture.Item3 | Should -Not -BeNullOrEmpty } finally { $capture.Item1.Dispose() }
                }
            }
            if ($ending -eq 'operator release') { $grant.Stop() } else { $helper.Kill() }
            $lease.StopRequested.WaitHandle.WaitOne(1000) | Should -BeTrue
            $lease.GetStopReason() | Should -Be $expectedReason
        } finally {
            $lease.Dispose()
            $grant.Stop()
            try { $helper.WaitForExit(5000) | Should -BeTrue }
            finally {
                if (!$helper.HasExited) { $helper.Kill() }
                $helper.Dispose()
            }
        }
        $grant.GetStatus().State | Should -Be Inactive
    }

    It 'closes the real Windows helper after its owning process is killed' -Skip:(!$ciAdministrator) {
        $entry = Join-Path $TestDrive 'elevation-owner.ps1'
        @'
param($Root)
$ErrorActionPreference = 'Stop'
$module = Import-Module (Join-Path $Root 'Network-Tools.psd1') -PassThru
& $module { Initialize-NetworkToolsElevation }
Add-Type @"
using System;
using System.Diagnostics;
public static class DirectElevationLauncher
{
    public static Process Start(ProcessStartInfo info)
    {
        var process = Process.Start(info);
        Console.WriteLine(process.Id);
        return process;
    }
}
"@
$name = [guid]::NewGuid().ToString('N')
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try { $sid = $identity.User.Value } finally { $identity.Dispose() }
$start = [Diagnostics.ProcessStartInfo]::new((Join-Path $PSHOME 'pwsh.exe'))
$start.UseShellExecute = $false
$start.CreateNoWindow = $true
$helperEntry = Join-Path $Root 'features/Start-WindowsElevationHelper.ps1'
foreach ($argument in '-NoProfile','-NonInteractive','-File',$helperEntry,'-PipeName',$name,'-OwnerPid',[string]$PID,'-CallerSid',$sid) {
    $start.ArgumentList.Add($argument)
}
$grant = [NetworkTools.Elevation.ElevationGrant]::new()
try {
    [void]$grant.Start($start,$name,[DirectElevationLauncher]::Start).GetAwaiter().GetResult()
    [Console]::WriteLine($grant.GetStatus().State)
    [void][Console]::ReadLine()
} finally { $grant.Dispose() }
'@ | Set-Content -LiteralPath $entry -Encoding UTF8
        $start = [Diagnostics.ProcessStartInfo]::new((Join-Path $PSHOME 'pwsh.exe'))
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardInput = $true
        $start.RedirectStandardOutput = $true
        $root = Split-Path -Parent $PSScriptRoot
        foreach ($argument in '-NoProfile','-NonInteractive','-File',$entry,$root) {
            $start.ArgumentList.Add($argument)
        }
        $process = [Diagnostics.Process]::Start($start)
        $helper = $null
        try {
            $launch = $process.StandardOutput.ReadLineAsync()
            $launch.Wait(20000) | Should -BeTrue
            $launch.Result | Should -Match '^\d+$'
            $helper = [Diagnostics.Process]::GetProcessById([int]$launch.Result)
            # Open the process while it runs, so its exit code stays readable.
            [void]$helper.SafeHandle
            $ready = $process.StandardOutput.ReadLineAsync()
            $ready.Wait(20000) | Should -BeTrue
            $ready.Result | Should -Be Active
            $process.Kill()
            $process.WaitForExit(2000) | Should -BeTrue
            $helper.WaitForExit(5000) | Should -BeTrue
            $helper.ExitCode | Should -Be 0
        } finally {
            if (!$process.HasExited) { $process.Kill() }
            $process.Dispose()
            if ($helper) {
                if (!$helper.HasExited) { $helper.Kill() }
                $helper.Dispose()
            }
        }
    }
}
