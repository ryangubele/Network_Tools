#Requires -Version 7.0
[CmdletBinding(DefaultParameterSetName = 'Host')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Job')]
    [string]$Job,

    [Parameter(Mandatory, ParameterSetName = 'Partial')]
    [switch]$Partial,
    [Parameter(Mandatory, ParameterSetName = 'Partial')]
    [string]$Tag,

    [Parameter(Mandatory, ParameterSetName = 'Verify')]
    [string]$VerifyResults,

    [Parameter(Mandatory, ParameterSetName = 'List')]
    [ValidateSet('All', 'Pester', 'Link', 'Interop')]
    [string]$ListJobs,

    [Parameter(ParameterSetName = 'Host')]
    [Parameter(ParameterSetName = 'Job')]
    [string]$ResultDirectory,
    [Parameter(ParameterSetName = 'Job')]
    [string]$MatrixOutput,
    [Parameter(ParameterSetName = 'Job')]
    [string]$LinkOutput
)

$ErrorActionPreference = 'Stop'
$env:NETWORK_TOOLS_TEST_NO_ELEVATION = '1'
$root = Split-Path -Parent $PSScriptRoot
$entryPoint = $PSCommandPath
$platform = if ($IsWindows) { 'Windows' } elseif ($IsLinux) { 'Linux' } else { 'Other' }
$pwshName = if ($IsWindows) { 'pwsh.exe' } else { 'pwsh' }
$runningPwsh = Join-Path $PSHOME $pwshName
$pesterVersion = '5.9.1'
$compatibilityVersion = '7.0.0'
$receiptSchema = 2

# This plan also supplies the workflow matrices and the publication check.
$testJobs = foreach ($os in 'Linux', 'Windows') {
    foreach ($role in 'Current', $compatibilityVersion) {
        $image = if ($os -eq 'Linux') { 'ubuntu-latest' } else { 'windows-latest' }
        [pscustomobject]@{ Id = "Pester-$os-$role"; Platform = $os; Image = $image; Role = $role; Kind = 'Pester'; Minutes = 35 }
    }
}
$smokeJobs = @(
    [pscustomobject]@{ Id = 'controller'; Platform = 'Linux'; Kind = 'Controller'; Minutes = 8 }
    foreach ($scenario in 'accounting', 'per-flow', 'reverse-demand') {
        [pscustomobject]@{ Id = "link-$scenario"; Platform = 'Linux'; Kind = 'Link'; Input = $scenario; Minutes = 8 }
    }
    foreach ($reference in 'iperf2-ubuntu', 'iperf2-2.2.2', 'iperf3-ubuntu', 'iperf3-3.22.1', 'btest') {
        [pscustomobject]@{ Id = "interop-$reference"; Platform = 'Linux'; Kind = 'Interop'; Input = $reference; Minutes = 12 }
    }
    [pscustomobject]@{ Id = 'bandwidth'; Platform = 'Linux'; Kind = 'Matrix'; Minutes = 8 }
)
$plan = $testJobs + $smokeJobs

if ($ListJobs) {
    $matrix = switch ($ListJobs) {
        All { $plan }
        Pester {
            foreach ($item in $testJobs) {
                $version = if ($item.Role -eq 'Current') { '' } else { $item.Role }
                [ordered]@{ os = $item.Image; powershell = $version; job = $item.Id }
            }
        }
        Link { ($smokeJobs | Where-Object Kind -eq Link).Input }
        Interop { ($smokeJobs | Where-Object Kind -eq Interop).Input }
    }
    ConvertTo-Json -InputObject @($matrix) -Compress
    return
}

. (Join-Path $PSScriptRoot 'CIInventory.ps1')

function Invoke-Git {
    param([string[]]$Arguments)
    $answer = & git -C $root @Arguments
    if ($LASTEXITCODE -ne 0) { throw "git $($Arguments[0]) failed. Run from a Git checkout." }
    $answer
}

function Get-Checkout {
    $revision = @(Invoke-Git @('rev-parse', 'HEAD', 'HEAD^{tree}'))
    $status = @(Invoke-Git @('status', '--porcelain=v1', '--untracked-files=all'))
    [pscustomobject]@{ Commit = $revision[0]; Tree = $revision[1]; Dirty = $status.Count -gt 0 }
}

function Get-Distribution {
    if ($IsLinux) {
        $release = ConvertFrom-StringData (Get-Content -LiteralPath /etc/os-release -Raw)
        return "$($release.ID)-$($release.VERSION_ID.Trim('"'))"
    }
    "Windows-$([Environment]::OSVersion.Version)"
}

function Test-JobRuntime {
    param($Definition, [string]$Version)
    if ($Definition.Role -eq $compatibilityVersion) { return $Version -ceq $compatibilityVersion }
    $parsed = $null
    [version]::TryParse(($Version -split '-', 2)[0], [ref]$parsed) -and $parsed -ge [version]'7.1.0'
}

function Get-PesterPaths {
    # Inventory tracked and new suites independently from these ownership rules.
    # TraceRevocation.ps1 is a dot-sourced include owned by Network-Tools.Tests.ps1.
    $listing = Invoke-Git @('ls-files', '-z', '--cached', '--others', '--exclude-standard', '--', 'tests')
    $inventory = @(($listing -join "").Split([char]0, [StringSplitOptions]::RemoveEmptyEntries) |
        Where-Object { $_ -like '*.Tests.ps1' } | Sort-Object -Unique -CaseSensitive)
    $interop = 'tests/interop/BandwidthInterop.Tests.ps1'
    $ordinary = @(
        'tests/Network-Tools.Tests.ps1'
        $inventory -cmatch '^tests/Trace[^/]*\.Tests\.ps1$'
        $inventory -cmatch '^tests/web/.+\.Tests\.ps1$'
        'tests/Whois.Tests.ps1'
        'tests/StartupSpeed.Tests.ps1'
        'tests/DnsQuery.Tests.ps1'
        'tests/CommandDownloadBounds.Tests.ps1'
        'tests/CommandStopEdges.Tests.ps1'
        'tests/LinuxElevation.Tests.ps1'
        'tests/WindowsElevation.Tests.ps1'
    )
    $unowned = @($inventory | Where-Object { $_ -notin $ordinary -and $_ -ne $interop })
    if ($unowned) { throw "Test files with no CI owner: $($unowned -join ', ')" }
    foreach ($required in $ordinary + $interop) {
        if ($required -cnotin $inventory) { throw "Required test file missing: $required" }
    }
    foreach ($file in $inventory) {
        $path = Join-Path $root $file
        if (!(Test-Path -LiteralPath $path -PathType Leaf)) { throw "Test file missing: $file" }
        $scriptAst = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$null)
        $first = $scriptAst.EndBlock.Statements | Select-Object -First 1
        if ($first.Extent.Text -cnotmatch '^\$env:NETWORK_TOOLS_TEST_NO_ELEVATION\s*=\s*''1''$') {
            throw "Set the no-prompt guard as the first statement in $file."
        }
    }
    $ordinary | ForEach-Object { Join-Path $root $_ }
}

function Initialize-PesterHost {
    $browser = $env:NETWORK_TOOLS_TEST_BROWSER
    if (!$browser -and $IsWindows) {
        $browser = Join-Path $env:ProgramFiles 'Google/Chrome/Application/chrome.exe'
    } elseif (!$browser) {
        $browser = (Get-Command google-chrome -CommandType Application -ErrorAction SilentlyContinue |
            Select-Object -First 1).Source
    }
    if (!$browser -or !(Test-Path -LiteralPath $browser -PathType Leaf)) {
        throw 'Install Chrome or set NETWORK_TOOLS_TEST_BROWSER to a headless Chrome executable.'
    }
    $env:NETWORK_TOOLS_TEST_BROWSER = $browser
    $node = & node --version
    if ($LASTEXITCODE -ne 0 -or $node -notmatch '^v24\.') { throw 'Install Node.js 24 for the web tests.' }
    if (!(Test-Path -LiteralPath (Join-Path $PSScriptRoot 'web/node_modules/jsdom/package.json') -PathType Leaf)) {
        throw 'Run npm ci --prefix tests/web --ignore-scripts.'
    }
    if ($IsLinux) {
        Get-Command ip -CommandType Application | Out-Null
        & sudo -n true
        if ($LASTEXITCODE -ne 0) { throw 'The Linux Ethernet tests require passwordless sudo.' }
        $env:NETWORK_TOOLS_TEST_LINUX_ETHERNET = '1'
    }
}

function Get-PesterTotals {
    param($Result, $Expected, [switch]$Interop)
    if ($Result.FailedCount -or $Result.FailedBlocksCount -or $Result.FailedContainersCount -or $Result.InconclusiveCount) {
        throw "Pester failed ($($Result.FailedCount) tests, $($Result.FailedBlocksCount) blocks, $($Result.FailedContainersCount) containers, $($Result.InconclusiveCount) inconclusive)."
    }
    $cases = Get-CaseInventory $Result.Tests -Interop:$Interop
    Assert-CaseInventory $Expected $cases 'Pester execution inventory'
    $discovered = $Expected.Count
    $selected = $Result.PassedCount + $Result.SkippedCount
    if (!$Result.PassedCount -or $selected + $Result.NotRunCount -ne $Discovered -or (!$Partial -and $Result.NotRunCount)) {
        throw "Incomplete Pester results ($selected selected of $Discovered discovered)."
    }
    [pscustomobject]@{
        Discovered = $Discovered; Selected = $selected; Passed = $Result.PassedCount
        Failed = $Result.FailedCount; Skipped = $Result.SkippedCount; NotRun = $Result.NotRunCount
        Cases = @($cases.Keys | Sort-Object | ForEach-Object {
            [pscustomobject]@{ Id = $_; Result = [string]$cases[$_].Result }
        })
        SkipDetails = @($Result.Skipped | ForEach-Object {
            [pscustomobject]@{ Name = $_.ExpandedPath; Reason = ($_.ErrorRecord.Exception.Message -join '; ') }
        })
    }
}

function Get-OrdinaryInventory {
    param([string[]]$Paths)
    Import-Module Pester -RequiredVersion $pesterVersion
    # Pester can write to the pipeline while discovering script containers.
    # Only the configuration result is used for the inventory.
    $discovery = New-PesterConfiguration
    $discovery.Run.Path = $Paths
    $discovery.Run.SkipRun = $true
    $discovery.Run.PassThru = $true
    $discovery.Output.Verbosity = 'None'
    $expected = Invoke-Pester -Configuration $discovery | Select-Object -Last 1
    if (!$expected.Tests.Count -or $expected.FailedContainersCount -or $expected.FailedBlocksCount) {
        throw 'Pester discovery failed or found zero tests.'
    }
    $containers = @($expected.Containers | ForEach-Object { $_.Item.FullName })
    $sources = $Paths + (Join-Path $PSScriptRoot 'TraceRevocation.ps1')
    $filesWithCases = @($expected.Tests.ScriptBlock.File | Sort-Object -Unique -CaseSensitive)
    if (Compare-Object $Paths $containers -CaseSensitive) {
        throw 'Pester discovery loaded different containers than expected.'
    }
    $sourceChanges = @(Compare-Object $sources $filesWithCases -CaseSensitive)
    if ($sourceChanges) {
        throw "Pester discovery source mismatch: $($sourceChanges.InputObject -join ', ')."
    }
    return ,(Get-CaseInventory $expected.Tests)
}

function Get-InteropInventory {
    param([string]$Profile)
    $discovery = ./tests/interop/Invoke-BandwidthInterop.ps1 -Profile $Profile -DiscoveryOnly | Select-Object -Last 1
    if (!$discovery.Tests.Count -or $discovery.FailedContainersCount -or $discovery.FailedBlocksCount) {
        throw "Pester discovery failed or found zero tests for $Profile."
    }
    return ,(Get-CaseInventory $discovery.Tests -Interop)
}

function Invoke-OrdinaryPester {
    param([string[]]$Paths, [string]$NUnitOutput)
    $expected = Get-OrdinaryInventory $Paths
    $config = New-PesterConfiguration
    $config.Run.Path = $Paths
    $config.Run.PassThru = $true
    $config.Output.Verbosity = 'Detailed'
    if ($NUnitOutput) {
        $config.TestResult.Enabled = $true
        $config.TestResult.OutputPath = $NUnitOutput
    }
    if ($Partial) { $config.Filter.Tag = $Tag }
    $result = Invoke-Pester -Configuration $config | Select-Object -Last 1
    Get-PesterTotals $result $expected
}

function Invoke-Native {
    param([string]$Executable, [string[]]$Arguments)
    & $Executable @Arguments | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "$Executable exited with code $LASTEXITCODE." }
}

function New-ResultDirectory {
    param([string]$Path)
    if (!$Path) { $Path = Join-Path ([IO.Path]::GetTempPath()) "network-tools-ci-$([guid]::NewGuid())" }
    $full = [IO.Path]::GetFullPath($Path)
    $relative = [IO.Path]::GetRelativePath($root, $full)
    $outside = $relative -eq '..' -or $relative.StartsWith("..$([IO.Path]::DirectorySeparatorChar)") -or
        [IO.Path]::IsPathRooted($relative)
    if (!$outside) { throw 'Put CI results outside the checkout.' }
    [void][IO.Directory]::CreateDirectory($full)
    $full
}

function Invoke-Job {
    param($Definition, [string]$Directory, $Before)
    if ($Definition.Platform -ne $platform -or !(Test-JobRuntime $Definition $PSVersionTable.PSVersion.ToString())) {
        throw "$($Definition.Id) cannot use $platform PowerShell $($PSVersionTable.PSVersion)."
    }
    $distribution = Get-Distribution
    if ($Definition.Kind -eq 'Interop' -and $distribution -ne 'ubuntu-24.04') {
        throw 'The reference interoperability jobs require Ubuntu 24.04.'
    }
    $receiptPath = Join-Path $Directory "$($Definition.Id).json"
    if (Test-Path -LiteralPath $receiptPath) { throw "Result already exists for $($Definition.Id). Use a fresh directory." }
    $started = [DateTime]::UtcNow
    $paths = @(Get-PesterPaths)
    $totals = switch ($Definition.Kind) {
        Pester {
            Initialize-PesterHost
            Invoke-OrdinaryPester $paths (Join-Path $Directory "$($Definition.Id).nunit.xml")
        }
        Controller {
            foreach ($script in 'tests/development/Test-StreamControllerEstimate.ps1', 'tests/bandwidth/Compare-StreamController.ps1') {
                Invoke-Native $runningPwsh @('-NoProfile', '-NonInteractive', '-File', (Join-Path $root $script))
            }
        }
        Link {
            $output = if ($LinkOutput) { [IO.Path]::GetFullPath($LinkOutput) } else { Join-Path $Directory 'bwtest-links' }
            Invoke-Native sudo @('-n', 'env', "PATH=$env:PATH", $runningPwsh, '-NoProfile', '-File',
                'tests/Test-BandwidthLinks.ps1', '-Scenario', $Definition.Input, '-FailureDirectory', $output)
        }
        Interop {
            $expected = Get-InteropInventory $Definition.Input
            $reference = Join-Path $Directory $Definition.Id
            Invoke-Native bash @('tests/interop/Install-BandwidthReference.sh', $Definition.Input, $reference)
            $result = ./tests/interop/Invoke-BandwidthInterop.ps1 -Profile $Definition.Input -ReferenceDirectory $reference -PassThru | Select-Object -Last 1
            if ($result.SkippedCount) { throw 'Reference interoperability must execute every discovered case.' }
            Get-PesterTotals $result $expected -Interop
        }
        Matrix {
            $output = if ($MatrixOutput) { [IO.Path]::GetFullPath($MatrixOutput) } else { Join-Path $Directory 'bwtest-ci' }
            Invoke-Native sudo @('-n', 'env', "PATH=$env:PATH", $runningPwsh, '-NoProfile', '-File',
                'tests/bandwidth/Invoke-BandwidthMatrix.ps1', '-OutputDirectory', $output)
        }
    }

    $after = Get-Checkout
    if ($after.Commit -cne $Before.Commit -or $after.Tree -cne $Before.Tree -or (!$Before.Dirty -and $after.Dirty)) {
        throw 'The checkout changed during the job. Run again from a clean checkout.'
    }
    $receiptDisplay = 'none'
    if (!$Before.Dirty -and !$after.Dirty) {
        $receipt = [ordered]@{
            Schema = $receiptSchema; Job = $Definition.Id; Commit = $Before.Commit; Tree = $Before.Tree
            Platform = $platform; Distribution = $distribution; PowerShell = $PSVersionTable.PSVersion.ToString()
            Architecture = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
            Passed = $true; Dirty = $false; Started = $started.ToString('o'); Finished = [DateTime]::UtcNow.ToString('o')
            Pester = if ($totals) { $pesterVersion }; Tests = $totals
        }
        $temporary = "$receiptPath.$([guid]::NewGuid()).tmp"
        [IO.File]::WriteAllText($temporary, (ConvertTo-Json $receipt -Depth 6))
        [IO.File]::Move($temporary, $receiptPath)
        $receiptDisplay = $receiptPath
    }
    $counts = if ($totals) { " passed=$($totals.Passed) failed=0 skipped=$($totals.Skipped) discovered=$($totals.Discovered)" }
    $pesterCell = [int]($Definition.Kind -eq 'Pester')
    "JOB PASS job=$($Definition.Id) commit=$($Before.Commit) tree=$($Before.Tree) os=$distribution pwsh=$($PSVersionTable.PSVersion) dirty=$($Before.Dirty) Pester=$pesterCell/$($testJobs.Count) smoke=$(1 - $pesterCell)/$($smokeJobs.Count)$counts receipt=$receiptDisplay"
}

function Confirm-TestCoverage {
    param($Tests, $Expected, [string]$JobId)
    $actual = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    $passed = $skipped = 0
    foreach ($case in $Tests.Cases) {
        if ($case.Id -isnot [string] -or !$actual.TryAdd($case.Id, $case)) {
            throw "Invalid or duplicate case in the receipt for $JobId."
        }
        if ($case.Result -isnot [string]) { throw "Invalid case outcome in the receipt for $JobId." }
        if ($case.Result -ceq 'Passed') { $passed++ }
        elseif ($case.Result -ceq 'Skipped') { $skipped++ }
        else { throw "Unaccounted case result in the receipt for $JobId." }
    }
    Assert-CaseInventory $Expected $actual "Receipt for $JobId"
    if ($Tests.Discovered -ne $Expected.Count -or $Tests.Passed -ne $passed -or $Tests.Skipped -ne $skipped) {
        throw "Receipt case totals do not match for $JobId."
    }
}

function Confirm-Results {
    param([string]$Directory, $Checkout)
    if ($Checkout.Dirty) { throw 'Use a clean checkout of the exact commit to publish.' }
    $receipts = @{}
    $inventories = @{}
    foreach ($file in Get-ChildItem -LiteralPath $Directory -Filter '*.json' -File) {
        $item = Get-Content -LiteralPath $file.FullName -Raw | ConvertFrom-Json
        $definition = $plan | Where-Object Id -CEQ $item.Job
        if (!$definition -or $receipts.ContainsKey($item.Job)) { throw "Unknown or duplicate job in $($file.Name)." }
        if ($item.Schema -cne $receiptSchema -or $item.Commit -cne $Checkout.Commit -or $item.Tree -cne $Checkout.Tree -or
            $item.Passed -isnot [bool] -or !$item.Passed -or $item.Dirty -isnot [bool] -or $item.Dirty -or
            $item.Platform -cne $definition.Platform -or !(Test-JobRuntime $definition $item.PowerShell) -or
            ($definition.Kind -eq 'Interop' -and $item.Distribution -ne 'ubuntu-24.04')) {
            throw "Invalid receipt for $($item.Job) in $($file.Name)."
        }
        if ($definition.Kind -in 'Pester', 'Interop') {
            $tests = $item.Tests
            if (!$tests -or $item.Pester -cne $pesterVersion -or $tests.Passed -le 0 -or $tests.Failed -ne 0 -or
                $tests.Skipped -lt 0 -or $tests.NotRun -ne 0 -or $tests.Discovered -ne $tests.Selected -or
                $tests.Discovered -ne ($tests.Passed + $tests.Skipped) -or
                ($definition.Kind -eq 'Interop' -and $tests.Skipped -ne 0)) {
                throw "Incomplete test counts for $($item.Job)."
            }
            # The ordinary suite discovers the same cases on each OS and runtime.
            # Platform-specific coverage is represented by skips during execution.
            $inventoryKey = if ($definition.Kind -eq 'Pester') { 'Pester' } else { ($definition.Input -split '-')[0] }
            if (!$inventories.ContainsKey($inventoryKey)) {
                $inventory = if ($definition.Kind -eq 'Pester') { Get-OrdinaryInventory @(Get-PesterPaths) }
                    else { Get-InteropInventory $definition.Input }
                $inventories.Add($inventoryKey, $inventory)
            }
            Confirm-TestCoverage $tests $inventories[$inventoryKey] $item.Job
        }
        $receipts.Add($item.Job, $item)
    }
    $missing = @($plan.Id | Where-Object { !$receipts.ContainsKey($_) })
    if ($missing) { throw "Missing CI jobs: $($missing -join ', ')" }
    $totals = @($testJobs | ForEach-Object { $receipts[$_.Id].Tests })
    $referenceTotals = @($smokeJobs | Where-Object Kind -eq Interop | ForEach-Object { $receipts[$_.Id].Tests })
    $runtimeSummary = foreach ($os in 'Linux', 'Windows') {
        "$os[$($receipts["Pester-$os-$compatibilityVersion"].PowerShell),$($receipts["Pester-$os-Current"].PowerShell)]"
    }
    $platforms = @($testJobs | ForEach-Object { $receipts[$_.Id].Distribution } | Sort-Object -Unique)
    "FULL CI PASS commit=$($Checkout.Commit) tree=$($Checkout.Tree) Pester=$($testJobs.Count)/$($testJobs.Count) smoke=$($smokeJobs.Count)/$($smokeJobs.Count) platforms=$($platforms -join ',') pwsh=$($runtimeSummary -join ',') passed=$(($totals.Passed | Measure-Object -Sum).Sum) failed=0 skipped=$(($totals.Skipped | Measure-Object -Sum).Sum) discovered=$(($totals.Discovered | Measure-Object -Sum).Sum) referencePassed=$(($referenceTotals.Passed | Measure-Object -Sum).Sum)"
}

function Invoke-HostPlan {
    param([string]$Directory, $Checkout)
    if (Get-ChildItem -LiteralPath $Directory -Filter '*.json' -File) { throw 'Use a fresh host result directory.' }
    $jobs = @($plan | Where-Object Platform -eq $platform)
    if (!$jobs.Count) { throw 'Use a supported Windows or Linux host.' }
    Write-Host "Running $($jobs.Count) CI jobs serially on $platform. Results: $Directory"
    $passed = @()
    $failed = @()
    foreach ($item in $jobs) {
        $executable = $runningPwsh
        if ($item.Role -eq $compatibilityVersion -and $PSVersionTable.PSVersion.ToString() -cne $compatibilityVersion) {
            $executable = $env:NETWORK_TOOLS_CI_PWSH_70
        } elseif ($item.Role -ne $compatibilityVersion -and $PSVersionTable.PSVersion.ToString() -ceq $compatibilityVersion) {
            $executable = $env:NETWORK_TOOLS_CI_PWSH_CURRENT
        }
        try {
            if (!$executable) { throw 'Set NETWORK_TOOLS_CI_PWSH_70 and NETWORK_TOOLS_CI_PWSH_CURRENT to the required executables.' }
            $info = [Diagnostics.ProcessStartInfo]::new($executable)
            $info.UseShellExecute = $false
            $info.CreateNoWindow = $true
            foreach ($argument in '-NoProfile', '-NonInteractive', '-File', $entryPoint, '-Job', $item.Id, '-ResultDirectory', $Directory) {
                $info.ArgumentList.Add($argument)
            }
            $process = [Diagnostics.Process]::Start($info)
            try {
                if (!$process.WaitForExit($item.Minutes * 60000)) {
                    $process.Kill($true)
                    $process.WaitForExit()
                    throw "Timed out after $($item.Minutes) minutes."
                }
                if ($process.ExitCode) { throw "Exited with code $($process.ExitCode)." }
            } finally { $process.Dispose() }
            $passed += $item
        } catch {
            Write-Warning "$($item.Id): $($_.Exception.Message)"
            $failed += $item.Id
        }
    }
    $after = Get-Checkout
    if ($after.Commit -cne $Checkout.Commit -or $after.Tree -cne $Checkout.Tree -or (!$Checkout.Dirty -and $after.Dirty)) {
        throw 'The checkout changed during the host run.'
    }
    $completePester = @($passed | Where-Object Kind -eq Pester).Count
    $completeSmoke = $passed.Count - $completePester
    $missing = @($plan.Id | Where-Object { $_ -notin $passed.Id })
    $versions = $PSVersionTable.PSVersion.ToString()
    $counts = ''
    if (!$Checkout.Dirty -and $passed.Count) {
        $results = @($passed | ForEach-Object {
            Get-Content -LiteralPath (Join-Path $Directory "$($_.Id).json") -Raw | ConvertFrom-Json
        })
        $versions = ($results.PowerShell | Sort-Object -Unique) -join ','
        $ordinaryResults = @($results | Where-Object Job -like 'Pester-*')
        if ($ordinaryResults) {
            $totals = $ordinaryResults.Tests
            $counts = " passed=$(($totals.Passed | Measure-Object -Sum).Sum) skipped=$(($totals.Skipped | Measure-Object -Sum).Sum) discovered=$(($totals.Discovered | Measure-Object -Sum).Sum)"
        }
    }
    $status = if ($failed) { 'FAIL' } else { 'PASS' }
    "HOST $status commit=$($Checkout.Commit) tree=$($Checkout.Tree) os=$(Get-Distribution) pwsh=$versions dirty=$($Checkout.Dirty) Pester=$completePester/$($testJobs.Count) smoke=$completeSmoke/$($smokeJobs.Count) missing=$($missing -join ',')$counts"
    if ($failed) { exit 1 }
}

$location = Get-Location
$hostLock = $null
$consoleEncoding = $null
try {
    if ($IsWindows) {
        # Node web fixtures write UTF-8 even when the calling console uses another code page.
        $consoleEncoding = [Console]::OutputEncoding
        [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
        $OutputEncoding = [Console]::OutputEncoding
    }
    Set-Location -LiteralPath $root
    $checkout = Get-Checkout
    switch ($PSCmdlet.ParameterSetName) {
        Verify { Confirm-Results $VerifyResults $checkout }
        Host { Invoke-HostPlan (New-ResultDirectory $ResultDirectory) $checkout }
        default {
            $lockPath = Join-Path ([IO.Path]::GetTempPath()) 'network-tools-ci.lock'
            try { $hostLock = [IO.File]::Open($lockPath, 'OpenOrCreate', 'ReadWrite', 'None') }
            catch { throw 'A Network Tools CI job is already running or the host lock could not be opened.' }
            if ($Partial) {
                $paths = @(Get-PesterPaths)
                $totals = Invoke-OrdinaryPester $paths
                "PARTIAL PASS commit=$($checkout.Commit) tree=$($checkout.Tree) os=$(Get-Distribution) pwsh=$($PSVersionTable.PSVersion) selected=$($totals.Selected) of $($totals.Discovered) Pester tests passed=$($totals.Passed) failed=0 skipped=$($totals.Skipped) smoke=0/$($smokeJobs.Count)"
            } else {
                $definition = $plan | Where-Object Id -CEQ $Job
                if (!$definition) { throw "Unknown CI job $Job." }
                Invoke-Job $definition (New-ResultDirectory $ResultDirectory) $checkout
            }
        }
    }
} catch {
    $prefix = switch ($PSCmdlet.ParameterSetName) {
        Verify { 'FULL CI INCOMPLETE' }
        Partial { 'PARTIAL FAIL' }
        Job { 'JOB FAIL' }
        default { 'HOST FAIL' }
    }
    Write-Host "$prefix $($_.Exception.Message)"
    exit 1
} finally {
    if ($hostLock) { $hostLock.Dispose() }
    if ($consoleEncoding) { [Console]::OutputEncoding = $consoleEncoding }
    Set-Location -LiteralPath $location.Path
}
