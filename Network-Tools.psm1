# The module's folder. Code that needs a bundled file starts from here, because $PSScriptRoot is
# the folder of the file that uses it.
$script:NetworkToolsRoot = $PSScriptRoot

# Load each feature in the module's scope, where they share private functions and $script: variables.
# Stop if one can't load, so a blocked or damaged file never leaves half a module.
try {
    . "$PSScriptRoot/features/Common.ps1"
    . "$PSScriptRoot/features/UserFiles.ps1"
    . "$PSScriptRoot/features/Terminal.ps1"
    . "$PSScriptRoot/features/Elevation.ps1"
    . "$PSScriptRoot/features/NetworkElevation.ps1"
    . "$PSScriptRoot/features/NeighborCache.ps1"
    . "$PSScriptRoot/features/Connectivity.ps1"
    . "$PSScriptRoot/features/Subnet.ps1"
    . "$PSScriptRoot/features/NetworkScan.ps1"
    . "$PSScriptRoot/features/HostInfo.ps1"
    . "$PSScriptRoot/features/LocalSocket.ps1"
    . "$PSScriptRoot/features/SnmpClient.ps1"
    . "$PSScriptRoot/features/SnmpInterface.ps1"
    . "$PSScriptRoot/features/SnmpBrowser.ps1"
    . "$PSScriptRoot/features/SnmpServer.ps1"
    . "$PSScriptRoot/features/BandwidthMonitor.ps1"
    . "$PSScriptRoot/features/BandwidthTestEngine.ps1"
    . "$PSScriptRoot/features/BandwidthTest.ps1"
    . "$PSScriptRoot/features/Dns.ps1"
    . "$PSScriptRoot/features/Whois.ps1"
    . "$PSScriptRoot/features/Dhcp.ps1"
    . "$PSScriptRoot/features/Ntp.ps1"
    . "$PSScriptRoot/features/Syslog.ps1"
    . "$PSScriptRoot/features/Tftp.ps1"
    . "$PSScriptRoot/features/Discovery.ps1"
    . "$PSScriptRoot/features/Xdp.ps1"
    . "$PSScriptRoot/features/Certificates.ps1"
    . "$PSScriptRoot/features/TlsReport.ps1"
    . "$PSScriptRoot/features/Peers.ps1"
    . "$PSScriptRoot/features/Traceroute.ps1"
    . "$PSScriptRoot/features/AgentAccess.ps1"
    . "$PSScriptRoot/features/WebUI.ps1"
} catch { throw }

Set-Alias -Name Send-InterfaceStimulus -Value Send-Stimulus
Set-Alias -Name Invoke-BwMon -Value Invoke-BandwidthMonitor
Set-Alias -Name Invoke-BWTest -Value Invoke-BandwidthTest

Export-ModuleMember -Function @(
    'Get-TlsCertificate',
    'New-CertificateRequest',
    'Convert-Certificate',
    'Test-CertificatePassword',
    'Get-NetworkHostInfo',
    'Send-Stimulus',
    'Test-TcpPort',
    'Resolve-MacVendor',
    'Invoke-NetworkScan',
    'Invoke-NetworkTraceroute',
    'Start-NetworkToolsElevation',
    'Stop-NetworkToolsElevation',
    'Get-NetworkToolsElevation',
    'Get-NetworkToolsPeer',
    'Set-NetworkToolsPeer',
    'Remove-NetworkToolsPeer',
    'Get-SnmpInterface',
    'Invoke-BandwidthMonitor',
    'Invoke-BandwidthTest',
    'Start-NetworkToolsWebUI',
    'Invoke-DnsQuery',
    'Invoke-WhoisQuery',
    'Invoke-SnmpServer',
    'Invoke-SyslogServer',
    'Invoke-SnmpBrowser',
    'Update-SnmpMib',
    'Invoke-DnsServer',
    'Update-DnsTxtProviderList',
    'Invoke-DhcpClient',
    'Start-TftpServer',
    'Invoke-TftpClient',
    'Get-LocalSocket',
    'Invoke-DhcpServer',
    'Invoke-DiscoveryListener',
    'Send-DiscoveryAdvertisement',
    'Install-NetworkToolsXdp',
    'Invoke-SubnetCalculator',
    'Invoke-NtpQuery',
    'Invoke-NtpServer',
    'Invoke-NtpControlQuery',
    'Invoke-NtpListener',
    'Start-NetworkToolsMcpBridge',
    'Wait-NetworkToolsRun',
    'Watch-NetworkToolsEvent',
    'Invoke-NetworkToolsMcpClient'
) -Alias @(
    'Send-InterfaceStimulus',
    'Invoke-BwMon',
    'Invoke-BWTest'
)
