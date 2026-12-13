# CI and testing

## Running the Pester suite locally

The tests require Pester 5.9.1 on Windows and Linux. Install it, then load it explicitly so the Pester 3.4 that ships with Windows isn't used instead:

```powershell
Install-Module Pester -RequiredVersion 5.9.1 -Scope CurrentUser -SkipPublisherCheck
```

```powershell
Import-Module Pester -RequiredVersion 5.9.1
Invoke-Pester -Path ./tests/Network-Tools.Tests.ps1
```

`tests/Network-Tools.Tests.ps1` imports `Network-Tools.psd1` and covers command behavior, including subnet calculation, stimulus frames, network scans (with stubbed probes), TCP ports, MAC vendor lookup, SNMP BER encoding and SNMPv3 USM keys, SNMP security handling, the bandwidth monitor's rendering and state, and the bandwidth test's settings, buckets, and stream control.

Point `Invoke-Pester` at this file, as CI does, rather than at the whole `tests/` folder. The other scripts in `tests/` are helpers and link tests, not Pester test files.

On Linux, set `NETWORK_TOOLS_TEST_LINUX_ETHERNET=1` to run the Discovery and DHCP cases over virtual Ethernet links in temporary network namespaces. The cases require `ip` and passwordless `sudo`. CI enables them in its existing Ubuntu Pester job. To run just these cases locally:

```powershell
$env:NETWORK_TOOLS_TEST_LINUX_ETHERNET = '1'
Invoke-Pester -Path ./tests/Network-Tools.Tests.ps1 -Tag LinuxEthernet
```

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

The link and matrix scripts shape traffic with `tc` and need Linux, root, and the `ethtool`, `iproute2`, and (for link scenarios) `iptables` packages. Run them the way CI does:

```bash
sudo env "PATH=$PATH" pwsh -NoProfile -File tests/Test-BandwidthLinks.ps1 -Scenario per-flow
sudo env "PATH=$PATH" pwsh -NoProfile -File tests/bandwidth/Invoke-BandwidthMatrix.ps1 -OutputDirectory /tmp/bwtest-ci
```

## GitHub Actions workflows

Both workflows run on pull requests targeting `main` and can also be started manually.

### CI (`.github/workflows/ci.yml`)

Job `test` runs on a matrix of `ubuntu-latest` and `windows-latest` (`fail-fast: false`). It installs Pester 5.9.1 and runs:

```powershell
Import-Module Pester -RequiredVersion 5.9.1
Invoke-Pester -Path ./tests/Network-Tools.Tests.ps1, ./tests/web -CI
```

### Bandwidth smoke tests (`.github/workflows/bandwidth-smoke.yml`)

All jobs run on `ubuntu-latest`.

| Job | What it runs |
|---|---|
| `controller` | `Test-StreamControllerEstimate.ps1`, then `Compare-StreamController.ps1` against the baseline. |
| `link-behavior` | `Test-BandwidthLinks.ps1` for the `accounting`, `per-flow`, and `reverse-demand` scenarios (matrix, `fail-fast: false`, 8-minute timeout). |
| `interoperability` | Runs reference interoperability tests for iperf2, iperf3, and btest (matrix, `fail-fast: false`, 12-minute timeout). See [Bandwidth test interoperability](bandwidth-test-interoperability.md#interoperability-tests). |
| `bandwidth` | `Invoke-BandwidthMatrix.ps1` with output in the runner's temp directory (8-minute timeout). On failure, the measurements are uploaded as the `bandwidth-smoke` artifact for 3 days. |
