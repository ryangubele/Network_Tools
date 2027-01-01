#Requires -Version 7.0
param (
    [Parameter(Mandatory)][ValidateSet('Install','EnableForCaller','Restart')][string]$Action,
    [Parameter(Mandatory)][Security.Principal.SecurityIdentifier]$CallerSid
)

$env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
$ErrorActionPreference = 'Stop'
function Test-DhcpPacketPrivileges {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try { [Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
    finally { $identity.Dispose() }
}
if (!$IsWindows -or !(Test-DhcpPacketPrivileges) -or $env:NETWORK_TOOLS_TEST_NO_ELEVATION -eq '1') { exit 5 }

$script:NetworkToolsRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'Xdp.ps1')
if ($Action -eq 'Restart') {
    $service = [ServiceProcess.ServiceController]::new('xdp')
    $wait = [timespan]::FromSeconds(15)
    $sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
    try {
        if ($service.Status -notin 'Stopped','StopPending') {
            & $sc stop xdp | Out-Null
            if ($LASTEXITCODE -notin 0,1062) { exit 10 }
        }
        try { $service.WaitForStatus('Stopped', $wait) } catch { exit 10 }
        & $sc start xdp | Out-Null
        if ($LASTEXITCODE -notin 0,1056) { exit 11 }
        try { $service.WaitForStatus('Running', $wait) } catch { exit 11 }
        exit 0
    } finally { $service.Dispose() }
}
$folder = $null
$files = [Collections.Generic.List[IO.Stream]]::new()
try {
    $result = 0
    $installed = Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\xdp'
    if (!$installed) {
            $parent = [Environment]::GetFolderPath('CommonApplicationData')
            if (!$parent -or ![IO.Directory]::Exists($parent)) { throw 'Windows did not provide a driver staging directory.' }
            $folder = Join-Path $parent ('networktools-xdp-' + [guid]::NewGuid().ToString('N'))
            $acl = [Security.AccessControl.DirectorySecurity]::new()
            $acl.SetAccessRuleProtection($true, $false)
            $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
            foreach ($id in 'S-1-5-18','S-1-5-32-544') {
                $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                    [Security.Principal.SecurityIdentifier]::new($id), 'FullControl', $inherit, 'None', 'Allow'))
            }
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                $CallerSid, [Security.AccessControl.FileSystemRights]'ReadAndExecute,Delete', $inherit, 'None', 'Allow'))
            [IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($folder), $acl)
            Save-NetworkToolsXdpDriver $folder $files
        $netcfg = Join-Path ([Environment]::SystemDirectory) 'netcfg.exe'
        & $netcfg /v /l (Join-Path $folder 'xdp.inf') /c s /i ms_xdp | Out-Null
        $result = $LASTEXITCODE
        if ($result -notin 0,0x0004a020) { exit $result }
    }
    if ($Action -eq 'EnableForCaller') {
        try {
            Initialize-NetworkToolsXdpSocketAccess -InMemory
            $changed = [NetworkToolsXdpSocketAccess]::Grant($CallerSid.Value)
            $result = if ($result -eq 0x0004a020) { 0x20000002 }
                elseif ($changed) { 0x20000001 } else { 0x20000005 }
        } catch {
            [Console]::Error.WriteLine($_.Exception.GetBaseException().Message)
            $result = if ($result -eq 0x0004a020) { 0x20000004 } else { 0x20000003 }
        }
    }
} catch {
    [Console]::Error.WriteLine($_.Exception.GetBaseException().Message)
    $result = 0x20000006
} finally {
    foreach ($file in $files) { $file.Dispose() }
    if ($folder -and [IO.Directory]::Exists($folder)) {
        try {
            foreach ($name in 'xdp.inf', 'xdp.cat', 'xdp.sys', 'xdpapi.dll') {
                [IO.File]::Delete((Join-Path $folder $name))
            }
            [IO.Directory]::Delete($folder)
        } catch { [Console]::Error.WriteLine("Could not remove the XDP staging directory. $($_.Exception.GetBaseException().Message)") }
    }
}
exit $result
