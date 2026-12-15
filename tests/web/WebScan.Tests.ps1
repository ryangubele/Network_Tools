Describe 'Web network scan' -Tag 'WebScan' {
    BeforeAll {
        $module = Import-Module (Join-Path $PSScriptRoot '../../Network-Tools.psd1') -PassThru
        $target = '192.0.2.1, 255.0.255.0'
        $reply = & $module { param($value) Test-NetworkToolsWebInput 'scan-target' $value } $target
        $validation = @{ target = $target; reply = $reply } | ConvertTo-Json -Compress
        $output = $validation | & node (Join-Path $PSScriptRoot 'scan-fixture.cjs')
        if ($LASTEXITCODE -ne 0) { throw "Scan browser fixture exited with code $LASTEXITCODE." }
        $scan = $output | ConvertFrom-Json
    }

    It 'checks both lookup boxes by default and submits both switches' {
        $scan.defaults.dns | Should -BeTrue
        $scan.defaults.vendor | Should -BeTrue
        $scan.requests.Count | Should -Be 6
        $request = $scan.requests[0]
        $request.method | Should -Be 'POST'
        $request.args.Target | Should -Be '192.0.2.0/24'
        $request.args.ResolveDns | Should -BeTrue
        $request.args.ResolveMacVendor | Should -BeTrue
    }

    It 'omits unchecked lookup switches when <Choice>' -ForEach @(
        @{ Choice = 'only hostname resolution is off'; Index = 1; Keys = 'ResolveMacVendor Target TimeoutMs'; Dns = $null; Vendor = $true }
        @{ Choice = 'only vendor identification is off'; Index = 2; Keys = 'ResolveDns Target TimeoutMs'; Dns = $true; Vendor = $null }
        @{ Choice = 'both lookups are off'; Index = 3; Keys = 'Target TimeoutMs'; Dns = $null; Vendor = $null }
    ) {
        $argsSent = $scan.requests[$Index].args
        ($argsSent.PSObject.Properties.Name | Sort-Object) -join ' ' | Should -BeExactly $Keys
        $argsSent.ResolveDns | Should -Be $Dns
        $argsSent.ResolveMacVendor | Should -Be $Vendor
    }

    It 'prefills and submits the web timeout and accepts an edited or cleared value' {
        $scan.defaults.timeout | Should -BeExactly '5000'
        $scan.requests[0].args.TimeoutMs | Should -Be 5000
        $scan.requests[4].args.TimeoutMs | Should -Be 750
        $scan.requests[5].args.TimeoutMs | Should -BeNullOrEmpty
    }

    It 'displays arrival order until a header is clicked and sorts IPv4 addresses numerically' {
        $scan.arrival.sort | Should -BeNullOrEmpty
        $scan.arrival.addresses -join ' ' |
            Should -Be '192.0.2.10 192.0.2.11 192.0.2.2 192.0.10.1 192.0.2.1 192.0.2.3'
        $scan.ip.ascending.sort -join ' ' | Should -Be 'ascending'
        $scan.ip.ascending.addresses -join ' ' |
            Should -Be '192.0.2.1 192.0.2.2 192.0.2.3 192.0.2.10 192.0.2.11 192.0.10.1'
        $scan.ip.descending.sort -join ' ' | Should -Be 'descending'
        $scan.ip.descending.addresses -join ' ' |
            Should -Be '192.0.10.1 192.0.2.11 192.0.2.10 192.0.2.3 192.0.2.2 192.0.2.1'
    }

    It 'sorts latency numerically in both directions' {
        $scan.latency.ascending.sort -join ' ' | Should -Be 'ascending'
        $scan.latency.ascending.addresses -join ' ' |
            Should -Be '192.0.2.11 192.0.10.1 192.0.2.10 192.0.2.3 192.0.2.1 192.0.2.2'
        $scan.latency.descending.addresses -join ' ' |
            Should -Be '192.0.2.2 192.0.2.1 192.0.2.3 192.0.2.10 192.0.10.1 192.0.2.11'
    }

    It 'places missing hostnames after named hosts in both directions' {
        $scan.hostname.ascending.addresses[2..3] -join ' ' | Should -Be '192.0.2.3 192.0.10.1'
        $scan.hostname.descending.addresses[0..1] -join ' ' | Should -Be '192.0.10.1 192.0.2.3'
        foreach ($order in $scan.hostname.ascending, $scan.hostname.descending) {
            ($order.addresses[4..5] | Sort-Object) -join ' ' | Should -Be '192.0.2.1 192.0.2.11'
        }
    }

    It 'places missing vendors last in both directions and sorts the other vendors by name' {
        $scan.vendor.ascending.addresses[0..3] -join ' ' | Should -Be '192.0.2.2 192.0.10.1 192.0.2.3 192.0.2.10'
        $scan.vendor.descending.addresses[0..3] -join ' ' | Should -Be '192.0.2.10 192.0.2.3 192.0.10.1 192.0.2.2'
        foreach ($order in $scan.vendor.ascending, $scan.vendor.descending) {
            ($order.addresses[4..5] | Sort-Object) -join ' ' | Should -Be '192.0.2.1 192.0.2.11'
        }
    }

    It 'keeps copies tied to sorted rows after the scan completes' {
        $scan.copy.runningButtons | Should -Be 0
        $scan.copy.completedButtons | Should -Be 15
        $scan.copy.clipboard -join ' ' | Should -Be '192.0.2.10'
        $scan.copy.notice | Should -Be 'Copied!'
        $scan.copy.keptButton | Should -BeTrue
        $scan.copy.sortedAddress | Should -BeExactly 'Copy IP address 192.0.2.10'
        $scan.copy.restartedButtons | Should -Be 0
    }

    It 'enables copy buttons for available values after an early stop' {
        $scan.stopped.requests -join ' ' | Should -BeExactly 'POST'
        $scan.stopped.stoppingButtons | Should -Be 0
        $scan.stopped.buttons | Should -Be 5
        $scan.stopped.copied | Should -BeExactly '192.0.2.11'
    }

    It 'clears prior results and allows another scan after stopping before any reply' {
        $scan.emptyStop.requests -join ' ' | Should -BeExactly 'POST'
        $scan.emptyStop.rows.Count | Should -Be 0
        $scan.emptyStop.buttons | Should -Be 0
        $scan.emptyStop.empty | Should -BeExactly 'Run stopped.'
        $scan.emptyStop.problem | Should -BeNullOrEmpty
        $scan.emptyStop.canRunAgain | Should -BeTrue
    }

    It 'shows only applied automatic limits under the blank subnet field' {
        $scan.limits.headerRemoved | Should -BeTrue
        $scan.limits.underTarget | Should -BeTrue
        $scan.limits.explicit | Should -BeNullOrEmpty
        $scan.limits.both | Should -BeExactly "Auto selection capped at /22`nAuto scan list capped at 4096"
        $scan.limits.prefixOnly | Should -BeExactly 'Auto selection capped at /22'
        $scan.limits.totalOnly | Should -BeExactly 'Auto scan list capped at 4096'
        $scan.limits.none | Should -BeNullOrEmpty
    }

    It 'disables Run and shows the server mask error beside the target' {
        $scan.invalidMask.runDisabled | Should -BeTrue
        $scan.invalidMask.errorVisible | Should -BeTrue
        $scan.invalidMask.message | Should -Match '255\.0\.255\.0.*one bits must be contiguous'
    }

    It 'allows Run and clears the field error when the target is emptied' {
        $scan.blankTarget.runDisabled | Should -BeFalse
        $scan.blankTarget.errorVisible | Should -BeFalse
    }

    It 'breaks case-insensitive hostname ties by numeric IP in the selected direction' {
        $scan.hostname.ascending.addresses[0..1] -join ' ' | Should -Be '192.0.2.2 192.0.2.10'
        $scan.hostname.descending.addresses[2..3] -join ' ' | Should -Be '192.0.2.10 192.0.2.2'
    }
}

Describe 'Web discovery' -Tag 'WebDiscovery' {
    It 'passes the discovery browser fixtures' {
        $output = & node --test (Join-Path $PSScriptRoot 'discovery.test.cjs')
        $LASTEXITCODE | Should -Be 0 -Because ($output -join "`n")
    }
}
