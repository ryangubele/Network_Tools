$env:NETWORK_TOOLS_TEST_NO_ELEVATION = '1'

Describe 'Linux network access protocol' -Tag 'WebUI' -Skip:(!$IsLinux) {
    $canUseSudo = $false
    $canIsolateLink = $false
    if ($IsLinux -and [IO.File]::Exists('/usr/bin/sudo') -and (& /usr/bin/id -u) -ne '0') {
        $PSNativeCommandUseErrorActionPreference = $false
        & /usr/bin/sudo -n /usr/bin/true 2>$null
        $canUseSudo = $LASTEXITCODE -eq 0
        if ($canUseSudo -and [IO.File]::Exists('/usr/sbin/ip')) {
            & /usr/bin/sudo -n /usr/bin/unshare --mount --net /usr/bin/true 2>$null
            $canIsolateLink = $LASTEXITCODE -eq 0
        }
    }
    BeforeAll {
        if (!('NetworkTools.LinuxProtocolTests.TestLinuxElevationProtocol' -as [type])) {
            $root = Split-Path -Parent $PSScriptRoot
            $files = 'ElevationLifetime.cs','WindowsElevationPipe.cs','LinuxElevationTransport.cs','LinuxElevationWorker.cs','LinuxBoundSocket.cs'
            $source = @(foreach ($name in $files) { [IO.File]::ReadAllText((Join-Path $root "src/$name")) })
            $source += [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'fixtures/LinuxElevationProtocol.cs'))
            Add-Type -ErrorAction Stop -TypeDefinition (($source -join [Environment]::NewLine).
                Replace('namespace NetworkTools.Elevation','namespace NetworkTools.LinuxProtocolTests'))
        }
    }

    It 'passes UDP and listening TCP descriptors and preserves their endpoints' {
        { [NetworkTools.LinuxProtocolTests.TestLinuxElevationProtocol]::CheckDescriptorPassing().GetAwaiter().GetResult() } |
            Should -Not -Throw
    }

    It 'waits for the expected worker after another local process connects' {
        { [NetworkTools.LinuxProtocolTests.TestLinuxElevationProtocol]::CheckOwnerSelection((Join-Path $PSHOME 'pwsh')).GetAwaiter().GetResult() } |
            Should -Not -Throw
    }

    It 'keeps worker startup diagnostics bounded and ignores links' {
        [NetworkTools.LinuxProtocolTests.TestLinuxElevationProtocol]::CheckStartupErrorBound().GetAwaiter().GetResult() |
            Should -BeLessThan 4200
        $path = Join-Path $TestDrive 'packet.error'
        [IO.File]::WriteAllText($path, ('x' * 8192))
        [NetworkTools.LinuxProtocolTests.TestLinuxElevationProtocol]::ReadStartupError($path).Length |
            Should -BeLessOrEqual 4096
        [IO.File]::Delete($path)
        $null = New-Item -ItemType SymbolicLink -Path $path -Target '/dev/zero'
        [NetworkTools.LinuxProtocolTests.TestLinuxElevationProtocol]::ReadStartupError($path) |
            Should -BeExactly ''
        [IO.File]::Delete($path)
        & /usr/bin/mkfifo $path
        $watch = [Diagnostics.Stopwatch]::StartNew()
        [NetworkTools.LinuxProtocolTests.TestLinuxElevationProtocol]::ReadStartupError($path) |
            Should -BeExactly ''
        $watch.Elapsed.TotalSeconds | Should -BeLessThan 2
    }

    It 'can bind <Transport> again after disposing the adopted socket' -ForEach @(
        @{ Transport = 'UDP'; Tcp = $false }
        @{ Transport = 'TCP'; Tcp = $true }
    ) {
        { [NetworkTools.LinuxProtocolTests.TestLinuxElevationProtocol]::CheckDescriptorRelease($Tcp).GetAwaiter().GetResult() } |
            Should -Not -Throw
    }

    It 'starts both capability workers, reports a busy port, and restores a lost worker' -Skip:(!$canUseSudo) {
        $root = Split-Path -Parent $PSScriptRoot
        $fixture = Join-Path $PSScriptRoot 'fixtures/Invoke-LinuxElevationProbe.ps1'
        $result = & (Join-Path $PSHOME 'pwsh') -NoProfile -NonInteractive -File $fixture -Root $root
        $result | Should -Contain 'Both capability workers recovered and the grant released its sockets.'
        $LASTEXITCODE | Should -Be 0
    }

    It '<Scenario>' -Skip:(!$canUseSudo) -ForEach @(
        @{ Scenario = 'defers restoration while the surviving bind worker has a live protected socket'
            Mode = 'RestoreDuringApproval'; Expected = 'Restoration waited for the live protected socket, then restored and released access.' }
        @{ Scenario = 'keeps the surviving protected socket when approval is canceled'
            Mode = 'CancelRestoration'; Expected = 'Canceling approval kept the live protected socket.' }
        @{ Scenario = 'starts a fresh grant when the idle deadline has just passed'
            Mode = 'IdleStart'; Expected = 'A fresh grant started at the idle deadline.' }
        @{ Scenario = 'expires an idle grant on terminal renewal at the deadline'
            Mode = 'IdleRenew'; Expected = 'A fresh grant started at the idle deadline.' }
    ) {
        $root = Split-Path -Parent $PSScriptRoot
        $fixture = Join-Path $PSScriptRoot 'fixtures/Invoke-LinuxElevationProbe.ps1'
        $result = & (Join-Path $PSHOME 'pwsh') -NoProfile -NonInteractive -File $fixture -Root $root -Mode $Mode
        $result | Should -Contain $Expected
        $LASTEXITCODE | Should -Be 0
    }

    It 'removes the private channels after the owner dies' -Skip:(!$canUseSudo) {
        $fixture = Join-Path $PSScriptRoot 'fixtures/Invoke-LinuxElevationProbe.ps1'
        $info = [Diagnostics.ProcessStartInfo]::new((Join-Path $PSHOME 'pwsh'))
        $info.UseShellExecute = $false
        $info.RedirectStandardInput = $true
        $info.RedirectStandardOutput = $true
        $root = Split-Path -Parent $PSScriptRoot
        foreach ($argument in '-NoProfile','-NonInteractive','-File',$fixture,'-Root',$root,'-Mode','Hold') {
            $info.ArgumentList.Add($argument)
        }
        $owner = [Diagnostics.Process]::Start($info)
        try {
            $line = $owner.StandardOutput.ReadLineAsync()
            $line.Wait(25000) | Should -BeTrue
            $path = $line.Result
            $path | Should -Match '^/tmp/network-tools-[a-f0-9]{32}$'
            $owner.Kill()
            $owner.WaitForExit(2000) | Should -BeTrue
            $clock = [Diagnostics.Stopwatch]::StartNew()
            while ((Test-Path -LiteralPath $path) -and $clock.Elapsed.TotalSeconds -lt 8) { Start-Sleep -Milliseconds 20 }
            $path | Should -Not -Exist
        } finally {
            if (!$owner.HasExited) { $owner.Kill() }
            $owner.Dispose()
        }
    }

    It 'continues relaying DHCP after a link goes down and comes back' -Skip:(!$canIsolateLink) {
        $setup = Join-Path $TestDrive 'private-dhcp-link.sh'
        @'
set -eu
mount --make-rprivate /
mount -t sysfs -o ro,nosuid,nodev,noexec sysfs /sys
ip link set lo up
ip link add ntServer type veth peer name ntClient
ip address add 192.0.2.1/24 dev ntServer
ip link set ntServer up
ip link set ntClient up
exec /usr/bin/sudo -n -u "#$1" "$2" -NoProfile -NonInteractive -File "$3" -Root "$4" -Mode Dhcp
'@ -replace "\r\n", [string][char]10 | Set-Content -LiteralPath $setup
        $runner = Join-Path $PSHOME 'pwsh'
        $fixture = Join-Path $PSScriptRoot 'fixtures/Invoke-LinuxElevationProbe.ps1'
        $root = Split-Path -Parent $PSScriptRoot
        $result = & /usr/bin/sudo -n /usr/bin/unshare --mount --net /bin/sh $setup (& /usr/bin/id -u) $runner $fixture $root
        $result | Should -Contain 'DHCP recovered after the link came back.'
        $LASTEXITCODE | Should -Be 0
    }
}
