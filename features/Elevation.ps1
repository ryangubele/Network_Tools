function Start-NetworkToolsWebElevation {
    param ([string]$Manifest, [string]$OutputPath, [ValidateSet('dhcp','discovery','discovery-sender','traceroute')][string]$Tool)

    $executable = Join-Path $PSHOME 'pwsh.exe'
    $escapedManifest = $Manifest.Replace("'", "''")
    $escapedOutput = $OutputPath.Replace("'", "''")
    $webUiCommand = "Import-Module -Name '$escapedManifest' -ErrorAction Stop; Start-NetworkToolsWebUI -OutputPath '$escapedOutput' -InitialTool '$Tool'"
    if ($env:NETWORK_TOOLS_NO_COMPILE_CACHE -eq '1') { $webUiCommand = '$env:NETWORK_TOOLS_NO_COMPILE_CACHE = ''1''; ' + $webUiCommand }
    $webUiArgs = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($webUiCommand))
    $request = @"
try {
    Start-Process -FilePath '$($executable.Replace("'", "''"))' -Verb RunAs -ArgumentList '-NoProfile','-EncodedCommand','$webUiArgs' -ErrorAction Stop
} catch {
    `$errorCode = `$_.Exception.GetBaseException().NativeErrorCode
    if (`$errorCode -eq 1223) { exit 2 }
    exit 1
}
"@
    $launch = [Diagnostics.ProcessStartInfo]@{ FileName = $executable; UseShellExecute = $false; CreateNoWindow = $true }
    $launch.ArgumentList.Add('-NoProfile')
    $launch.ArgumentList.Add('-EncodedCommand')
    $launch.ArgumentList.Add([Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($request)))
    [Diagnostics.Process]::Start($launch)
}

function Get-LinuxElevationLauncher {
    if ($IsLinux -and ($env:DISPLAY -or $env:WAYLAND_DISPLAY)) {
        (Get-Command pkexec -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Source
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
    "UDP port $Port requires CAP_NET_BIND_SERVICE on Linux. Start PowerShell with sudo or use -Port 0 or a port at or above $FirstUnprivilegedPort."
}

function ConvertTo-UdpElevationSettings {
    # A SecureString doesn't survive JSON, so it travels as text through the helper's stdin, never its command line.
    param([Collections.IDictionary]$Arguments)
    $settings = @{}
    foreach ($name in $Arguments.Keys) {
        if ($name -in 'StopToken','SendEarly','WebLog') { continue }
        $value = $Arguments[$name]
        if ($value -is [securestring]) { $value = @{ SecureString = [Net.NetworkCredential]::new('', $value).Password } }
        $settings[$name] = $value
    }
    $settings
}

function ConvertFrom-UdpElevationSettings {
    param([Collections.IDictionary]$Settings)
    foreach ($name in @($Settings.Keys)) {
        $value = $Settings[$name]
        if ($value -is [Collections.IDictionary] -and $value.Count -eq 1 -and $value.Contains('SecureString')) {
            $Settings[$name] = ConvertTo-SecureString -String $value['SecureString'] -AsPlainText -Force
        }
    }
    $Settings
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

function Invoke-LinuxToolWorker {
    param([string]$Command, [uint32[]]$Identity, [int]$Mask)

    if ($Mask) {
        Assert-LinuxToolAccess ([IO.File]::ReadAllText('/proc/self/status')) $Identity $Mask
        [Console]::WriteLine('{"Approved":true}')
    }
    $settings = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::ReadLine())) | ConvertFrom-Json -AsHashtable
    $settings = ConvertFrom-UdpElevationSettings $settings
    $namespace = Initialize-Tftp
    $serverType = "$namespace.Server" -as [type]
    $sendEarly = if ($Command -eq 'Send-DiscoveryAdvertisement') { [Threading.AutoResetEvent]::new($false) }
    $stop = $serverType::StopWhenInputCloses($sendEarly)
    try {
        $settings.StopToken = $stop.Token
        if ($sendEarly) { $settings.SendEarly = $sendEarly }
        Invoke-NetworkToolsWebCommand $Command $settings 3>&1 | ForEach-Object {
            $row = if ($_ -is [Management.Automation.WarningRecord]) { @{ BindWarning = $_.Message } } else { $_ }
            [Console]::WriteLine((ConvertTo-Json -InputObject $row -Depth 12 -Compress))
        }
    } finally {
        $stop.Dispose()
        if ($sendEarly) { $sendEarly.Dispose() }
    }
}

function Start-LinuxToolElevation {
    param([string]$Launcher, [string]$Manifest, [Collections.IDictionary]$Arguments,
        [ValidateSet('Start-TftpServer','Invoke-SnmpServer','Invoke-NtpServer','Invoke-NtpListener','Invoke-SyslogServer','Invoke-DhcpClient','Invoke-DhcpServer',
            'Invoke-DiscoveryListener','Send-DiscoveryAdvertisement','Invoke-NetworkTraceroute')][string]$Command)

    $stopToken = $Arguments.StopToken
    $settings = ConvertTo-UdpElevationSettings $Arguments
    $identity = Get-LinuxToolIdentity ([IO.File]::ReadAllText('/proc/self/status'))
    $mask = 0
    if ($Command -in 'Start-TftpServer','Invoke-SnmpServer','Invoke-NtpServer','Invoke-NtpListener','Invoke-SyslogServer') {
        $settings.BindIdentity = $identity
        # The elevated process has a new environment, so it can't find this user's folders itself.
        if ($Command -eq 'Start-TftpServer') { $settings.OwnFolder = @(Get-NetworkToolsOwnFolder) }
    } else {
        $mask = 0x2000
        $caps = '-all,+net_raw'
        if ($Command -eq 'Invoke-DhcpServer' -and (Get-UdpServerBindAccess).firstUnprivilegedPort -gt 67) {
            $mask = $mask -bor 0x400
            $caps += ',+net_bind_service'
        }
    }
    $encodedSettings = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $settings -Depth 12 -Compress)))
    $request = @"
`$ErrorActionPreference = 'Stop'
try {
    `$module = Import-Module -Name '$($Manifest.Replace("'", "''"))' -PassThru
    & `$module { Invoke-LinuxToolWorker '$Command' @($($identity -join ',')) $mask }
} catch {
    [Console]::Error.WriteLine(`$_.Exception.Message)
    exit 1
}
"@
    if ($env:NETWORK_TOOLS_NO_COMPILE_CACHE -eq '1') { $request = '$env:NETWORK_TOOLS_NO_COMPILE_CACHE = ''1''; ' + $request }
    $launch = [Diagnostics.ProcessStartInfo]@{
        FileName = $Launcher; UseShellExecute = $false
        RedirectStandardInput = $true; RedirectStandardOutput = $true; RedirectStandardError = $true
    }
    $launch.ArgumentList.Add('--disable-internal-agent')
    $launch.ArgumentList.Add('--keep-cwd')
    if ($mask) {
        # Linux capabilities are per thread. Drop privileges before exec so every
        # PowerShell thread starts with the same restricted capability sets.
        # Check the polkit caller before changing identity. setpriv resets HOME
        # (needed by .NET named mutexes) and clears the rest of the environment.
        $check = 'if [ "$PKEXEC_UID" != "$1" ] || [ "$1" = 0 ]; then ' +
            'echo "Invalid polkit user. Restart the web UI as a regular user." >&2; exit 1; fi; ' +
            'shift; exec /usr/bin/setpriv --reset-env --no-new-privs "$@"'
        $groups = if ($identity.Length -gt 2) { '--groups=' + ($identity[2..($identity.Length - 1)] -join ',') } else { '--clear-groups' }
        foreach ($arg in '/bin/sh','-c',$check,'network-tools',$identity[0],"--reuid=$($identity[0])","--regid=$($identity[1])",
            $groups,"--bounding-set=$caps","--inh-caps=$caps","--ambient-caps=$caps") {
            $launch.ArgumentList.Add($arg)
        }
    }
    foreach ($arg in (Join-Path $PSHOME 'pwsh'),'-NoLogo','-NoProfile','-NonInteractive',
        '-EncodedCommand',([Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($request)))) {
        $launch.ArgumentList.Add($arg)
    }
    $stopToken.ThrowIfCancellationRequested()
    $process = [Diagnostics.Process]::Start($launch)
    try {
        $errors = $process.StandardError.ReadToEndAsync()
        # Keep credentials and large OID lists out of argv. Don't block on a
        # full pipe while the desktop authorization dialog is still open.
        $write = $process.StandardInput.WriteLineAsync($encodedSettings)
        $stopping = $null
        $record = $process.StandardOutput.ReadLineAsync()
        while ($true) {
            if ($stopToken.IsCancellationRequested -and !$stopping) {
                if (!$write.IsCompleted) { break }
                $process.StandardInput.Close()
                $stopping = [Diagnostics.Stopwatch]::StartNew()
            }
            if ($stopping -and $stopping.ElapsedMilliseconds -ge 3000) { break }
            if (!$stopping -and $Arguments.SendEarly -and $write.IsCompletedSuccessfully -and $Arguments.SendEarly.WaitOne(0)) {
                $process.StandardInput.WriteLine('send-early')
            }
            if (!$record.IsCompleted -and !$record.Wait(50)) { continue }
            $line = $record.GetAwaiter().GetResult()
            if ($null -eq $line) { break }
            $event = $line | ConvertFrom-Json -AsHashtable
            if ($event.BindWarning) { Write-Warning $event.BindWarning }
            elseif ($event.Approved) { [pscustomobject]@{ PSTypeName = 'NetworkTools.ElevationApproved' } }
            elseif ($Command -eq 'Invoke-SyslogServer' -and $event.Event -eq 'Syslog') {
                $Arguments.WebLog.AppendPacket($event.Ticks, $event.Source, [Convert]::FromBase64String($event.Data))
            }
            else {
                $row = [pscustomobject]$event
                if ($Command -eq 'Invoke-DhcpServer' -and $event.Contains('Leases')) {
                    $row.PSObject.TypeNames.Insert(0, 'NetworkTools.DhcpServerSnapshot')
                }
                $row
            }
            $record = $process.StandardOutput.ReadLineAsync()
        }
        if (!$stopToken.IsCancellationRequested) {
            if (!$process.WaitForExit(1000)) { throw 'The Linux elevation process did not exit. Stop the tool and retry.' }
            switch ($process.ExitCode) {
                0 { [void]$write.GetAwaiter().GetResult() }
                126 { throw 'Linux elevation was canceled.' }
                127 { throw 'Linux elevation was unavailable. Check the desktop polkit agent or start PowerShell with sudo.' }
                default {
                    $message = $errors.GetAwaiter().GetResult().Trim()
                    if (!$message) { $message = "The elevated tool exited with code $($process.ExitCode). Check the Linux permissions and retry." }
                    throw $message
                }
            }
        }
    } finally {
        try { if (!$process.HasExited) { $process.Kill() } } catch {}
        try { $process.StandardInput.Close() } catch {}
        $process.Dispose()
    }
}
