function New-NetworkToolsEthernetTransmitter {
    param ($Adapter, [string]$Namespace = (Initialize-DhcpClient))

    if ($IsWindows) {
        $properties = $Adapter.GetIPProperties()
        $index = $null
        try { $index = $properties.GetIPv4Properties().Index }
        catch [Net.NetworkInformation.NetworkInformationException] {}
        if (!$index) { $index = $properties.GetIPv6Properties().Index }
        if (!$index) { throw "Windows did not report an interface index for '$($Adapter.Name)'." }
        $type = "$Namespace.WindowsXdpTransmitter" -as [type]
        return $type::new($index)
    }
    if ($IsLinux) {
        $type = "$Namespace.LinuxPacketLink" -as [type]
        return $type::new($Adapter.Name, 'TransmitOnly')
    }
    throw 'Ethernet transmission is available on Windows and Linux.'
}

$script:NetworkToolsXdpRuntimePath = Join-Path $script:NetworkToolsRoot 'data/xdp/microsoft-xdp-runtime-x64-1.4.0.zip'

function Test-NetworkToolsXdpUserAccessSupport {
    $path = Join-Path ([Environment]::SystemDirectory) 'drivers/xdp.sys'
    try { $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($path) }
    catch [IO.FileNotFoundException], [ComponentModel.Win32Exception] { return $false }
    $version.FileMajorPart -gt 1 -or ($version.FileMajorPart -eq 1 -and $version.FileMinorPart -ge 4)
}

function Get-NetworkToolsXdpStatus {
    param ([string]$Namespace = (Initialize-DhcpClient))

    $type = "$Namespace.WindowsXdpTransmitter" -as [type]
    $status = @{ supported = $type::IsSupported; installed = $false; usable = $false; canInstall = $false
        canElevate = $false; canEnableForCurrentUser = $false; canRestartDriver = $false; reason = '' }
    if ($IsWindows) { $status.installed = Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\xdp' }
    if (!$status.supported) {
        $status.reason = 'XDP requires native x64 or Arm64 PowerShell on Windows build 17763 or later.'
        return $status
    }
    try {
        $type::Probe()
        $status.installed = $status.usable = $true
    } catch {
        $errorDetail = $_.Exception.GetBaseException()
        if ($status.installed) {
            $status.canElevate = $errorDetail -is [UnauthorizedAccessException] -and
                [Environment]::UserInteractive -and !(Test-DhcpPacketPrivileges)
            $status.reason = if ($status.canElevate) { 'Windows denied this session access to XDP.' }
                else { "XDP is installed. Check that the driver is running and try PowerShell as administrator if access is denied. $($errorDetail.Message)" }
        } else {
            $status.reason = 'Microsoft XDP for Windows is missing.'
        }
    }
    if ($status.installed) {
        if (Test-NetworkToolsXdpUserAccessSupport) {
            $status.canEnableForCurrentUser = $status.canElevate -or $status.usable
            if ([Environment]::UserInteractive -or (Test-DhcpPacketPrivileges)) {
                try { $status.canRestartDriver = Test-NetworkToolsXdpCurrentUserEntry }
                catch { Write-Verbose "Could not read the XDP socket permissions. $($_.Exception.GetBaseException().Message)" }
            }
        }
    } else {
        $x64 = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq 'X64'
        $status.canInstall = $x64 -and ([Environment]::UserInteractive -or (Test-DhcpPacketPrivileges))
        if (!$x64) { $status.reason = 'Install a Microsoft-signed Arm64 XDP runtime to enable LLDP and CDP.' }
        elseif (!$status.canInstall) { $status.reason = 'Run Install-NetworkToolsXdp in an interactive or elevated PowerShell session.' }
        elseif (![IO.File]::Exists($script:NetworkToolsXdpRuntimePath)) {
            $status.canInstall = $false
            $status.reason = 'The bundled Microsoft XDP package is missing. Reinstall Network Tools.'
        }
        $status.canEnableForCurrentUser = $status.canInstall
    }
    $status
}

$script:XdpSocketAccessSource = @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;

public static class NetworkToolsXdpSocketAccess {
    // Microsoft XDP 1.4 assigns this device setup class to AF_XDP sockets.
    private static readonly Guid SocketClass = new Guid("0903d898-39c3-4a0f-8528-13658fb280f3");
    private const int Security = 0x17, SecuritySddl = 0x18;
    private const int OpenSocketAccess = unchecked((int)0xC0100000), GenericAll = 0x10000000;
    private const int InsufficientBuffer = 122;

    [DllImport("setupapi.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool SetupDiGetClassRegistryPropertyW(ref Guid deviceClass, int property, out int dataType,
        [Out] byte[] buffer, int size, out int required, IntPtr machine, IntPtr reserved);

    [DllImport("setupapi.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool SetupDiSetClassRegistryPropertyW(ref Guid deviceClass, int property,
        byte[] buffer, int size, IntPtr machine, IntPtr reserved);

    private static RawSecurityDescriptor ReadSocketDescriptor() {
        Guid deviceClass = SocketClass;
        SetupDiGetClassRegistryPropertyW(ref deviceClass, Security, out _, null, 0, out var length, IntPtr.Zero, IntPtr.Zero);
        int error = Marshal.GetLastWin32Error();
        if (error == 13 || error == 2 || error == unchecked((int)0xE0000206))
            return new RawSecurityDescriptor("D:P(A;;GA;;;SY)(A;;GA;;;BA)");
        if (error != InsufficientBuffer) throw new Win32Exception(error);
        var buffer = new byte[length];
        if (!SetupDiGetClassRegistryPropertyW(ref deviceClass, Security, out _, buffer, buffer.Length,
            out _, IntPtr.Zero, IntPtr.Zero)) throw new Win32Exception(Marshal.GetLastWin32Error());
        return new RawSecurityDescriptor(buffer, 0);
    }

    public static bool HasSocketAccess(RawAcl acl, SecurityIdentifier user) {
        if (acl == null) return false;
        foreach (GenericAce entry in acl) {
            var ace = entry as CommonAce;
            if (ace == null || ace.IsCallback || (ace.AceFlags & AceFlags.InheritOnly) != 0 ||
                ace.AceQualifier != AceQualifier.AccessAllowed || !ace.SecurityIdentifier.Equals(user)) continue;
            if ((ace.AccessMask & GenericAll) != 0 || (ace.AccessMask & OpenSocketAccess) == OpenSocketAccess) return true;
        }
        return false;
    }

    public static bool HasConfiguredSocketAccess(SecurityIdentifier user) {
        return HasSocketAccess(ReadSocketDescriptor().DiscretionaryAcl, user);
    }

    public static bool AddSocketAccess(RawSecurityDescriptor descriptor, SecurityIdentifier user) {
        RawAcl acl = descriptor.DiscretionaryAcl;
        if (acl == null || HasSocketAccess(acl, user)) return false;
        int insert = 0;
        while (insert < acl.Count && !acl[insert].IsInherited) insert++;
        acl.InsertAce(insert, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, OpenSocketAccess, user, false, null));
        return true;
    }

    public static bool Grant(string sid) {
        Guid deviceClass = SocketClass;
        var descriptor = ReadSocketDescriptor();
        if (!AddSocketAccess(descriptor, new SecurityIdentifier(sid))) return false;
        byte[] value = Encoding.Unicode.GetBytes(descriptor.GetSddlForm(AccessControlSections.All) + "\0");
        if (!SetupDiSetClassRegistryPropertyW(ref deviceClass, SecuritySddl, value, value.Length, IntPtr.Zero, IntPtr.Zero))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        return true;
    }
}
'@

# PowerShell 7.0 leaves these assemblies out of its compiler references. The elevated setup command runs this too.
$script:XdpSocketAccessCompiler = {
    $references = Join-Path $PSHOME 'ref'
    $missing = @(foreach ($assembly in 'System.Security.AccessControl.dll', 'System.Security.Principal.Windows.dll') {
        if (![IO.File]::Exists((Join-Path $references $assembly))) { Join-Path $PSHOME $assembly }
    })
    # They were built against slightly different versions of each other, which the compiler reports as warning 1702.
    if ($missing.Count) { @{ ReferencedAssemblies = [IO.Directory]::GetFiles($references, '*.dll') + $missing; CompilerOptions = '/nowarn:1702' } }
    else { @{} }
}

function Initialize-NetworkToolsXdpSocketAccess {
    param ([switch]$InMemory)

    if ('NetworkToolsXdpSocketAccess' -as [type]) { return }
    $compiler = & $script:XdpSocketAccessCompiler
    if ($InMemory) {
        Add-Type -TypeDefinition $script:XdpSocketAccessSource @compiler -ErrorAction Stop
    } else {
        Import-NetworkToolsCompiledType -Engine xdp-access -TypeName NetworkToolsXdpSocketAccess -TypeDefinition $script:XdpSocketAccessSource @compiler
    }
}

function Test-NetworkToolsXdpCurrentUserEntry {
    Initialize-NetworkToolsXdpSocketAccess
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try { [NetworkToolsXdpSocketAccess]::HasConfiguredSocketAccess($identity.User) }
    finally { $identity.Dispose() }
}

function New-NetworkToolsXdpProcessStartInfo {
    param ([ValidateSet('Install','EnableForCaller','Restart')][string]$Action, [Security.Principal.SecurityIdentifier]$UserSid)

    if (!$UserSid) {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try { $UserSid = $identity.User } finally { $identity.Dispose() }
    }
    $start = [Diagnostics.ProcessStartInfo]::new((Join-Path $PSHOME 'pwsh.exe'))
    $start.WorkingDirectory = [Environment]::SystemDirectory
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $entry = Join-Path $script:NetworkToolsRoot 'features/Start-WindowsXdpMaintenance.ps1'
    foreach ($argument in '-NoProfile','-NonInteractive','-File',$entry,'-Action',$Action,'-CallerSid',$UserSid.Value) {
        $start.ArgumentList.Add($argument)
    }
    $start
}

function Start-NetworkToolsXdpInstall {
    param ([Security.Principal.SecurityIdentifier]$UserSid)

    if ($env:NETWORK_TOOLS_TEST_NO_ELEVATION -eq '1') { throw 'Real XDP setup is disabled for this test run.' }
    if (!(Test-DhcpPacketPrivileges)) { throw 'XDP setup requires the Windows network access helper.' }
    $action = if ($UserSid) { 'EnableForCaller' } else { 'Install' }
    [Diagnostics.Process]::Start((New-NetworkToolsXdpProcessStartInfo $action $UserSid))
}

function Start-NetworkToolsXdpRestart {
    if ($env:NETWORK_TOOLS_TEST_NO_ELEVATION -eq '1') { throw 'Real XDP setup is disabled for this test run.' }
    if (!(Test-DhcpPacketPrivileges)) { throw 'XDP setup requires the Windows network access helper.' }
    [Diagnostics.Process]::Start((New-NetworkToolsXdpProcessStartInfo Restart))
}

function Invoke-NetworkToolsXdpMaintenance {
    param ([byte]$Action, $ElevationGrant, [switch]$FromWeb)

    if ($FromWeb) {
        if (!$ElevationGrant) { throw 'Windows network access is unavailable in this web UI.' }
        [void](Start-WindowsNetworkToolsGrant $ElevationGrant).GetAwaiter().GetResult()
    } else {
        $ElevationGrant = Get-NetworkToolsTerminalGrant -Required
    }
    $lease = $ElevationGrant.BeginMaintenance()
    try {
        $code = $lease.RunXdpMaintenance($Action)
        if ($lease.MaintenanceDetails) { Write-Warning $lease.MaintenanceDetails }
        $code
    }
    finally { $lease.Dispose() }
}

function Restart-NetworkToolsXdpDriver {
    param ($ElevationGrant, [switch]$FromWeb)

    $mutex = [Threading.Mutex]::new($false, 'NetworkTools.XdpInstall')
    $locked = $false
    try {
        try { $locked = $mutex.WaitOne(0) }
        catch [Threading.AbandonedMutexException] { $locked = $true }
        if (!$locked) { throw 'An XDP setup operation is already in progress.' }
        $code = if (!(Test-DhcpPacketPrivileges)) {
            Invoke-NetworkToolsXdpMaintenance 3 $ElevationGrant -FromWeb:$FromWeb
        } else {
            $process = Start-NetworkToolsXdpRestart
            try {
                $process.WaitForExit()
                $process.ExitCode
            } finally { $process.Dispose() }
        }
        switch ($code) {
            0 {
                $access = Get-NetworkToolsXdpStatus
                if ($access.usable) { return @{ state = 'Ready'; message = 'The XDP driver restarted. XDP is available in this session.' } }
                return @{ state = 'Unavailable'; message = "The XDP driver restarted. This session still cannot open XDP. $($access.reason)" }
            }
            10 { throw 'Windows could not stop the XDP driver. Close tools using XDP, then try again.' }
            11 { throw 'The XDP driver stopped but did not start. Try restarting it again or restart Windows.' }
            default { throw "Windows could not restart the XDP driver (exit code $code)." }
        }
    } catch {
        $failure = $_.Exception.GetBaseException()
        if (($failure -is [ComponentModel.Win32Exception] -and $failure.NativeErrorCode -eq 1223) -or
            ($failure -is [OperationCanceledException] -and $failure.Message -eq 'Windows elevation was declined.')) {
            return @{ state = 'Canceled'; message = 'Windows elevation was declined.' }
        }
        @{ state = 'Failed'; message = $failure.Message }
    } finally {
        if ($locked) { $mutex.ReleaseMutex() }
        $mutex.Dispose()
    }
}

function Get-NetworkToolsXdpInstallResult {
    param ([int]$Code)

    switch ($Code) {
        0 { @{ state = 'Installed'; message = 'Microsoft XDP installation completed.' } }
        0x0004a020 { @{ state = 'PendingRestart'; message = 'Windows requires a restart to complete the XDP installation.' } }
        0x8004a025 { @{ state = 'PendingRestart'; message = 'Windows requires a restart before XDP can be installed. Restart Windows, then retry.' } }
        1223 { @{ state = 'Canceled'; message = 'Windows elevation was declined.' } }
        0x20000001 { @{ state = 'PendingDriverRestart'; message = 'Current-user XDP access was saved. Restart the XDP driver or Windows to use it.' } }
        0x20000002 { @{ state = 'PendingRestart'; message = 'Current-user XDP access was saved. Windows requires a restart to finish XDP setup.' } }
        0x20000003 { @{ state = 'Failed'; message = 'Windows could not save current-user XDP access. Check the driver state and retry from administrator PowerShell.' } }
        0x20000004 { @{ state = 'PendingRestart'; message = 'Windows could not save current-user XDP access. Restart Windows to finish installation, then retry the access change.' } }
        0x20000005 { @{ state = 'AccessUnchanged'; message = 'The current user already has an XDP socket permission entry. Restart the driver if the change is still pending.' } }
        0x20000006 { @{ state = 'Failed'; message = 'The XDP helper could not verify or stage the bundled driver. Check the bundled package and Windows setup logs.' } }
        default {
            @{ state = 'Failed'; message = "Microsoft XDP installation failed (netcfg exit 0x$($Code.ToString('X8'))). Check Windows setup logs or run Install-NetworkToolsXdp from elevated PowerShell." }
        }
    }
}

function Open-NetworkToolsXdpPackage {
    $expectedHash = 'F78F091C3EDA1D17D2BF4F7E0DDC593FBEA1DAAC6A53CA69DE2F1854E8070D23'
    $package = $script:NetworkToolsXdpRuntimePath
    if (![IO.File]::Exists($package)) { throw 'The bundled Microsoft XDP package is missing. Reinstall Network Tools.' }
    $stream = [IO.File]::Open($package, 'Open', 'Read', 'Read')
    try {
        if ((Get-FileHash -InputStream $stream).Hash -cne $expectedHash) { throw 'The Microsoft XDP package checksum did not match.' }
        $stream.Position = 0
        $stream
    } catch {
        $stream.Dispose()
        throw
    }
}

function Save-NetworkToolsXdpDriver {
    param ([string]$Directory, [Collections.Generic.List[IO.Stream]]$Locks)

    $stream = Open-NetworkToolsXdpPackage
    try {
        $archive = [IO.Compression.ZipArchive]::new($stream, 'Read', $true)
        try {
            foreach ($name in 'xdp.inf', 'xdp.cat', 'xdp.sys', 'xdpapi.dll') {
                $entry = $archive.GetEntry("runtime/native/$name")
                if (!$entry) { throw "The Microsoft XDP package is missing $name." }
                $path = Join-Path $Directory $name
                [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $path)
                $Locks.Add([IO.File]::Open($path, 'Open', 'Read', 'Read'))
            }
        } finally { $archive.Dispose() }
    } finally { $stream.Dispose() }
    $signature = Get-AuthenticodeSignature -LiteralPath (Join-Path $Directory 'xdp.cat')
    if ($signature.Status -ne 'Valid' -or
        $signature.SignerCertificate.GetNameInfo('SimpleName', $false) -cne 'Microsoft Windows Hardware Compatibility Publisher') {
        throw 'Windows could not verify the Microsoft XDP driver catalog signature.'
    }
}

function Install-NetworkToolsXdp {
    <#
    .SYNOPSIS
    Installs Microsoft's signed XDP driver package for Ethernet transmission on x64 Windows.
    .DESCRIPTION
    Verifies the checksum and catalog of the bundled Microsoft runtime package,
    then uses Windows network configuration to install the driver. Windows requests
    administrator approval when needed. A required restart is reported in the result.
    .PARAMETER EnableForCurrentUser
    Grants this account access to AF_XDP sockets in XDP 1.4 or later. The driver
    reads the permission when it next starts. Also works with an installed driver.
    .EXAMPLE
    Install-NetworkToolsXdp
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param ([switch]$EnableForCurrentUser, [Parameter(DontShow)]$ElevationGrant, [Parameter(DontShow)][switch]$FromWeb)

    $status = Get-NetworkToolsXdpStatus
    $needsInstall = !$status.installed
    if (!$needsInstall -and !$EnableForCurrentUser) {
        return [pscustomobject]@{ state = if ($status.usable) { 'Ready' } else { 'Unavailable' }
            message = if ($status.usable) { 'Microsoft XDP is ready. Enable XDP to send LLDP and CDP.' } else { $status.reason } }
    }
    if ($needsInstall -and !$status.canInstall) { throw $status.reason }
    if ($EnableForCurrentUser -and !$status.canEnableForCurrentUser) {
        throw 'Current-user socket access requires XDP 1.4 or later and an interactive or elevated PowerShell session.'
    }
    $action = if (!$EnableForCurrentUser) { 'Install Microsoft XDP' }
        elseif ($needsInstall) { 'Install Microsoft XDP and grant AF_XDP socket access to the current user' }
        else { 'Grant AF_XDP socket access to the current user' }
    if (!$PSCmdlet.ShouldProcess('Windows network stack', $action)) { return }

    $mutex = [Threading.Mutex]::new($false, 'NetworkTools.XdpInstall')
    $locked = $false
    try {
        try { $locked = $mutex.WaitOne(0) }
        catch [Threading.AbandonedMutexException] { $locked = $true }
        if (!$locked) { throw 'An XDP installation is already in progress.' }
        if ($needsInstall) { (Open-NetworkToolsXdpPackage).Dispose() }
        try {
            if (!(Test-DhcpPacketPrivileges)) {
                $code = Invoke-NetworkToolsXdpMaintenance $(if ($EnableForCurrentUser) { 2 } else { 1 }) $ElevationGrant -FromWeb:$FromWeb
            } else {
                $sid = if ($EnableForCurrentUser) {
                    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
                    try { $identity.User } finally { $identity.Dispose() }
                }
                $process = Start-NetworkToolsXdpInstall $sid
                try {
                    $process.WaitForExit()
                    $code = $process.ExitCode
                } finally { $process.Dispose() }
            }
        } catch {
            $failure = $_.Exception.GetBaseException()
            if (!(($failure -is [ComponentModel.Win32Exception] -and $failure.NativeErrorCode -eq 1223) -or
                ($failure -is [OperationCanceledException] -and $failure.Message -eq 'Windows elevation was declined.'))) { throw }
            $code = 1223
        }
        $result = Get-NetworkToolsXdpInstallResult $code
        if ($result.state -eq 'Installed') {
            for ($attempt = 0; $attempt -lt 10; $attempt++) {
                $status = Get-NetworkToolsXdpStatus
                if ($status.usable) { break }
                Start-Sleep -Milliseconds 400
            }
            $result = if ($status.usable) { @{ state = 'Ready'; message = 'Microsoft XDP is ready. Enable XDP to send LLDP and CDP.' } }
                else { @{ state = 'Unavailable'; message = "Setup completed. Windows has not opened the XDP socket. $($status.reason)" } }
        }
        [pscustomobject]$result
    } catch {
        [pscustomobject]@{ state = 'Failed'; message = $_.Exception.GetBaseException().Message }
    } finally {
        if ($locked) { $mutex.ReleaseMutex() }
        $mutex.Dispose()
    }
}
