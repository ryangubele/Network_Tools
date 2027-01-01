#Requires -Version 7.0
param (
    [Parameter(Mandatory)][string]$Directory,
    [Parameter(Mandatory)][ValidateRange(2,2147483647)][int]$OwnerPid,
    [Parameter(Mandatory)][ValidateSet('packet','bind')][string]$Role
)

$env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
$ErrorActionPreference = 'Stop'
if (!$IsLinux -or $Directory -cnotmatch '^/tmp/network-tools-[a-f0-9]{32}$') { exit 125 }
. (Join-Path $PSScriptRoot 'Elevation.ps1')
$owner = Get-LinuxToolIdentity ([IO.File]::ReadAllText("/proc/$OwnerPid/status"))
$status = [IO.File]::ReadAllText('/proc/self/status')
$mask = if ($Role -eq 'packet') { 0x2000 } else { 0x400 }
try { Assert-LinuxToolAccess $status $owner $mask }
catch {
    throw "The $Role worker could not keep its required capability. Use a PowerShell executable without Linux file capabilities. $($_.Exception.Message)"
}
if ($status -notmatch '(?m)^NoNewPrivs:[ \t]+1\r?$') { throw 'Linux did not restrict the worker to its existing privileges.' }

$src = Join-Path (Split-Path -Parent $PSScriptRoot) 'src'
$files = @('ElevationLifetime.cs','WindowsElevationPipe.cs','LinuxElevationTransport.cs','LinuxElevationWorker.cs')
if ($Role -eq 'packet') {
    $files += 'PktmonDiscoveryLink.cs','DhcpPacketLinks.cs','LinuxPacketLink.cs','LinuxTraceProbe.cs','ElevationPacketWorker.cs',
        'LinuxBandwidthFilter.cs','LinuxBandwidthCapture.cs','LinuxPacketElevation.cs'
} else { $files += 'LinuxBoundSocket.cs' }
$source = @(foreach ($name in $files) {
    [IO.File]::ReadAllText((Join-Path $src $name)).Replace('__NAMESPACE__','NetworkTools')
}) -join [Environment]::NewLine
# Compile in memory after setpriv has selected the caller and the capability for this worker.
Add-Type -TypeDefinition $source -ErrorAction Stop
if ($Role -eq 'packet') { [NetworkTools.Elevation.LinuxPacketElevation]::Run($Directory, $OwnerPid) }
else { [NetworkTools.Elevation.LinuxBoundSocket]::Run($Directory, $OwnerPid) }
