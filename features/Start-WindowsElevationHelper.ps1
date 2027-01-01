#Requires -Version 7.0
param (
    [Parameter(Mandatory)][string]$PipeName,
    [Parameter(Mandatory)][int]$OwnerPid,
    [Parameter(Mandatory)][string]$CallerSid
)

$env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
$ErrorActionPreference = 'Stop'
$src = Join-Path (Split-Path -Parent $PSScriptRoot) 'src'
$source = @(foreach ($name in 'ElevationLifetime.cs','PktmonDiscoveryLink.cs','NpcapApi.cs','WindowsTraceNpcap.cs','WindowsDhcpReplyCapture.cs','DhcpPacketLinks.cs',
    'WindowsBandwidthCapture.cs','WindowsElevationPipe.cs','ElevationPacketWorker.cs','WindowsElevationHelper.cs') {
    [IO.File]::ReadAllText((Join-Path $src $name)).Replace('__NAMESPACE__','NetworkTools')
}) -join [Environment]::NewLine
$references = Join-Path $PSHOME 'ref'
$supplement = @(foreach ($name in 'Microsoft.Win32.Registry.dll','System.Security.Principal.Windows.dll') {
    if (![IO.File]::Exists((Join-Path $references $name))) { Join-Path $PSHOME $name }
})
$compiler = @{}
if ($supplement.Count) { $compiler.ReferencedAssemblies = [IO.Directory]::GetFiles($references, '*.dll') + $supplement }
# Compile this fixed source in memory. The administrator process never opens the per-user assembly cache.
Add-Type -TypeDefinition $source @compiler
[NetworkTools.Elevation.WindowsElevationHelper]::Run(
    $PipeName, $OwnerPid, $CallerSid, (Join-Path $PSHOME 'pwsh.exe'), (Join-Path $PSScriptRoot 'Start-WindowsXdpMaintenance.ps1'))
