function Get-LinuxElevationLauncher {
    if ($IsLinux -and ($env:DISPLAY -or $env:WAYLAND_DISPLAY) -and [IO.File]::Exists('/usr/bin/pkexec')) {
        '/usr/bin/pkexec'
    }
}

function Get-UdpServerBindAccess {
    $access = @{ available = $true; firstUnprivilegedPort = 0; launcher = $null }
    if (!$IsLinux) { return $access }
    $access.firstUnprivilegedPort = 1024
    try {
        $threshold = [IO.File]::ReadAllText('/proc/sys/net/ipv4/ip_unprivileged_port_start').Trim()
        if ($threshold -match '^\d{1,5}$') { $access.firstUnprivilegedPort = [int]$threshold }
    } catch [IO.IOException], [UnauthorizedAccessException] {}
    if (!$access.firstUnprivilegedPort) { return $access }
    $access.available = $false
    try {
        $status = [IO.File]::ReadAllText('/proc/self/status')
        if ($status -match '(?m)^CapEff:[ \t]+([0-9a-f]+)') {
            $access.available = ([Convert]::ToUInt64($Matches[1], 16) -band 0x400) -ne 0
        }
    } catch [IO.IOException], [UnauthorizedAccessException] {}
    if (!$access.available) { $access.launcher = Get-LinuxElevationLauncher }
    $access
}

function Get-UdpServerBindMessage {
    param([int]$Port, [int]$FirstUnprivilegedPort)
    "UDP port $Port requires network access on Linux. Use Start with network access or choose port 0 or a port at or above $FirstUnprivilegedPort."
}

function Get-LinuxToolIdentity {
    param([string]$Status)

    $uid = [regex]::Match($Status, '(?m)^Uid:[ \t]+\d+[ \t]+(\d+)').Groups[1].Value
    $gid = [regex]::Match($Status, '(?m)^Gid:[ \t]+\d+[ \t]+(\d+)').Groups[1].Value
    $groups = [regex]::Match($Status, '(?m)^Groups:[ \t]*([0-9 \t]*)').Groups[1].Value.Trim()
    if (!$uid -or !$gid -or $uid -eq '0') { throw 'Could not identify the Linux user requesting elevation. Start the web UI as a regular user.' }
    ,([uint32[]]@($uid, $gid; if ($groups) { $groups -split '\s+' }))
}

function Assert-LinuxToolAccess {
    param([string]$Status, [uint32[]]$Identity, [int]$Mask)

    $actual = Get-LinuxToolIdentity $Status
    if (($actual -join ',') -cne ($Identity -join ',') -or
        $Status -notmatch '(?m)^Uid:[ \t]+(\d+)(?:[ \t]+\1){3}\r?$' -or
        $Status -notmatch '(?m)^Gid:[ \t]+(\d+)(?:[ \t]+\1){3}\r?$') {
        throw 'Linux elevation did not restore the requesting account. Check the polkit configuration.'
    }
    foreach ($field in 'CapEff','CapAmb','CapPrm','CapInh','CapBnd') {
        if ($Status -notmatch "(?m)^$($field):[ \t]+([0-9a-f]+)\r?$" -or [Convert]::ToUInt64($Matches[1],16) -ne $Mask) {
            throw "Linux elevation did not grant the expected capabilities ($field). Check setpriv and the host capability policy."
        }
    }
}

function Invoke-NetworkToolsWebCommand {
    param([string]$Command, [Collections.IDictionary]$Settings)

    switch ($Command) {
        'Invoke-DhcpClient' { Invoke-DhcpClientSession @Settings -AsObject }
        'Invoke-DhcpServer' { Invoke-DhcpServer @Settings -AsObject -LeaseSnapshot }
        default { & $Command @Settings }
    }
}
