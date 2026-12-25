# Setup

## Requirements

- PowerShell 7 or later (the manifest sets `PowerShellVersion = '7.0'`; `Invoke-NetworkScan` relies on `ForEach-Object -Parallel`).
- Windows or Linux.

Some tasks have additional requirements:

- `Invoke-BandwidthMonitor` draws a full-screen dashboard and needs an interactive terminal. Use `-AsObject` for scripted output.
- `Invoke-BandwidthTest` throughput accounting can use packet capture, and capture access can depend on privileges. Without it, socket counters are used. See [Bandwidth test](tools/invoke-bandwidthtest.md#reading-and-saving-results).
- `Resolve-MacVendor -UseOnlineApi` needs outbound HTTPS access to the lookup API.
- `Invoke-DhcpClient` needs an administrator session on Windows, or `CAP_NET_RAW` or root on Linux. See [DHCP client](tools/invoke-dhcpclient.md#requirements).
- `Invoke-DhcpServer` uses built-in UDP sockets on Windows and needs inbound UDP 67 allowed on the provisioning adapter. On Linux, use root or grant `CAP_NET_RAW` and permission to bind UDP port 67. See [DHCP server](tools/invoke-dhcpserver.md).

## Get the module

Clone the repository:

```powershell
git clone https://github.com/stevenservo-hub/Network_Tools.git
cd Network_Tools
```

A `Network-Tools` package is also published to the PowerShell Gallery, but published versions can lag behind `main`. This manual describes the code on `main`.

## Import the module

Import the manifest from the repository folder:

```powershell
Import-Module ./Network-Tools.psd1 -Force
```

Importing `Network-Tools.psm1` directly also works:

```powershell
Import-Module .\Network-Tools.psm1 -Force
```

Importing the manifest also loads the format file and exports only the public commands and aliases listed in [Overview](overview.md#commands).

Check what was loaded:

```powershell
Get-Command -Module Network-Tools
Get-Help Invoke-BandwidthTest -Full
```

Every command has comment-based help, so `Get-Help <command> -Full` lists all parameters and examples.

## Launch the web UI

```powershell
Import-Module ./Network-Tools.psd1
Start-NetworkToolsWebUI
```

See [Web UI](web-ui.md) for options.

## Where files are saved

If you use `sudo` on Linux with your own home folder, the module reads the lists it keeps there but doesn't update them, so root leaves no files that you can't delete.

## Run the tests

See [CI and testing](ci-and-testing.md#running-the-pester-suite-locally).
