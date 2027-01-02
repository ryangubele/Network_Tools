# CI and testing

## Running CI locally

From the root of a Git checkout, run the same entry point as GitHub Actions.

```powershell
pwsh -NoProfile -File ./tests/Invoke-CI.ps1
```

The default runs every job assigned to the host, serially. Windows runs the two Windows Pester jobs. Ubuntu runs the two Ubuntu Pester jobs and the ten bandwidth smoke jobs. `HOST PASS` identifies the jobs still outstanding. `-Job <id>` runs one named CI job when a supervisor assigns work across several machines. `-ListJobs All` lists the job plan as JSON.

Use a current PowerShell as `pwsh`. Set `NETWORK_TOOLS_CI_PWSH_70` to the extracted PowerShell 7.0.0 executable on each host. When starting the default runner under 7.0.0, set `NETWORK_TOOLS_CI_PWSH_CURRENT` to the current executable instead. On Ubuntu, provision OpenSSL 1.1 and ICU 66 for 7.0.0 using the verified packages in the workflow.

Install Pester 5.9.1, Node.js 24 and headless Chrome. Set `NETWORK_TOOLS_TEST_BROWSER` if Chrome lives outside its usual installation location.

```powershell
Install-Module Pester -RequiredVersion 5.9.1 -Scope CurrentUser -SkipPublisherCheck
npm ci --prefix tests/web --ignore-scripts
```

Use Ubuntu 24.04 for reference interoperability. Provision Git, Bash, `ethtool`, `iproute2`, `iptables`, passwordless `sudo` for the network fixtures, and build tools and Cargo for the reference installer. If a Boat firewall filters local multicast, temporarily allow local UDP to `239.255.77.77/32` during the ordinary Pester and iperf2 reference jobs.

## Verifying results before push

The runner prints the receipt path for each successful job on a clean checkout. Use `-ResultDirectory <path>` to select a fresh directory outside the checkout. Collect the JSON receipts for the four Pester jobs and ten smoke jobs into one directory. From a clean checkout of the exact commit to publish with Pester 5.9.1 installed, run:

```powershell
pwsh -NoProfile -File ./tests/Invoke-CI.ps1 -VerifyResults <directory>
```

Require a successful exit and `FULL CI PASS` with the commit and tree you intend to push. The verifier rediscovers the ordinary and reference cases from that checkout and checks each receipt's case identities and outcomes. Ordinary case discovery is shared across platforms and runtimes. Use Pester skips for cases that cannot run on a particular platform or runtime. A dirty checkout can run tests for development. Only successful jobs on a clean committed checkout issue receipts. Use a fresh directory for retries. Any change to the commit requires new receipts.

For a focused edit-time check, use `pwsh -NoProfile -File ./tests/Invoke-CI.ps1 -Partial -Tag Dns`. The result shows the selected count against full discovery and issues no receipt.

## Pester suites

`tests/Network-Tools.Tests.ps1` imports `Network-Tools.psd1` and covers command behavior, including subnet calculation, stimulus frames, network scans (with stubbed probes), TCP ports, MAC vendor lookup, SNMP BER encoding and SNMPv3 USM keys, SNMP security handling, the bandwidth monitor's rendering and state, and the bandwidth test's settings, buckets, and stream control.

`tests/StartupSpeed.Tests.ps1` checks that the web UI serves its first page and local tools return their first result within 5 seconds after module import. Each check uses a fresh PowerShell process.

The runner also includes the traceroute, elevation, and web suites. It checks that each `*.Tests.ps1` file belongs to one job family and starts with `$env:NETWORK_TOOLS_TEST_NO_ELEVATION = '1'` after any parameter block. This guard also applies when you run one suite directly. On Linux the runner enables Discovery and DHCP tests over virtual Ethernet links in temporary network namespaces. To focus on those cases during development, set `NETWORK_TOOLS_TEST_LINUX_ETHERNET=1` and use `-Partial -Tag LinuxEthernet`.

## Loopback SNMP test agent

`tests/SnmpTestAgent.ps1` is a loopback SNMP agent used by the Pester tests. It answers Get, GetNext, and GetBulk for v1, v2c, and v3 from an in-memory MIB, using the module's own BER and USM helpers. It is also handy for trying the monitor without a device:

```powershell
. .\tests\SnmpTestAgent.ps1
$agent = Start-SnmpTestAgent -ModulePath .\Network-Tools.psm1 -Mib (New-SnmpTestMib -InterfaceCount 8)
Invoke-BwMon 127.0.0.1 -Port $agent.Port
Stop-SnmpTestAgent $agent
```

## Bandwidth test scripts

| Script | Purpose |
|---|---|
| `tests/development/Test-StreamControllerEstimate.ps1` | Deterministic scenarios for the automatic TCP stream controller. `-ScoreOnly` emits a score per scenario. |
| `tests/bandwidth/Compare-StreamController.ps1` | Compares those scores with `tests/bandwidth/controller-baseline.csv` and fails on regressions. |
| `tests/Test-BandwidthLinks.ps1` | Runs two bandwidth test peers over a controlled emulated link for a named scenario (`accounting`, `per-flow`, `payload`, `asymmetric`, `reverse-demand`, `aggregate`, `one-way`, `delay`, `jitter`, `loss`, `reorder`, or `all`), or for a rate and loss matrix cell. |
| `tests/bandwidth/Invoke-BandwidthMatrix.ps1` | Runs the bandwidth smoke matrix from `Get-BandwidthMatrix.ps1` (`-Profile CI` or `Development`; `-Include10Gigabit` with the Development profile) and checks each case. |

The link and matrix scripts shape traffic with `tc` on Linux. Use the runner to reproduce individual smoke jobs.

```powershell
pwsh -NoProfile -File ./tests/Invoke-CI.ps1 -Job link-per-flow
pwsh -NoProfile -File ./tests/Invoke-CI.ps1 -Job bandwidth
```

## GitHub Actions workflows

Both workflows run on pull requests targeting `main` and can also be started manually.

### CI (`.github/workflows/ci.yml`)

Job `test` runs on `ubuntu-latest` and `windows-latest`, each with the runner's own PowerShell and with PowerShell 7.0.0. All four jobs call `tests/Invoke-CI.ps1` using the Pester matrix generated by the runner.

PowerShell 7.0.0 is the oldest version the module loads on, and it runs on .NET Core 3.1. Tests for features that need a newer version are skipped there. On Ubuntu, those jobs also install OpenSSL 1.1 and ICU 66, which PowerShell 7.0.0 needs and current Ubuntu releases don't include.

To run the suite on PowerShell 7.0.0 locally, extract a [7.0.0 release archive](https://github.com/PowerShell/PowerShell/releases/tag/v7.0.0) and start its `pwsh`.

### Bandwidth smoke tests (`.github/workflows/bandwidth-smoke.yml`)

The link and reference matrices come from the same runner. Reference jobs use `ubuntu-24.04`. The other smoke jobs use `ubuntu-latest`.

| Job | What it runs |
|---|---|
| `controller` | `Test-StreamControllerEstimate.ps1`, then `Compare-StreamController.ps1` against the baseline. |
| `link-behavior` | `Test-BandwidthLinks.ps1` for the `accounting`, `per-flow`, and `reverse-demand` scenarios (matrix, `fail-fast: false`, 8-minute timeout). On failure, the measurements are uploaded as `bandwidth-link-<scenario>` for 3 days. |
| `interoperability` | Runs reference interoperability tests for iperf2, iperf3, and btest (matrix, `fail-fast: false`, 12-minute timeout). See [Bandwidth test interoperability](bandwidth-test-interoperability.md#interoperability-tests). |
| `bandwidth` | `Invoke-BandwidthMatrix.ps1` with output in the runner's temp directory (8-minute timeout). On failure, the measurements are uploaded as the `bandwidth-smoke` artifact for 3 days. |
