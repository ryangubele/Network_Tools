# Setup

## Requirements

- PowerShell 7.2 or later.
- Windows or Linux.

Some tasks have additional requirements:

- `Invoke-BandwidthMonitor` draws a full-screen dashboard and needs an interactive terminal. Use `-AsObject` for scripted output.
- `Invoke-BandwidthTest` throughput accounting can use packet capture, and capture access can depend on privileges. Without it, socket counters are used. See [Bandwidth test](tools/invoke-bandwidthtest.md#reading-and-saving-results).
- `Resolve-MacVendor -UseOnlineApi` needs outbound HTTPS access to the lookup API.
- `Invoke-DhcpClient` needs an administrator session on Windows, or `CAP_NET_RAW` or root on Linux. See [DHCP client](tools/invoke-dhcpclient.md#requirements).
- `Invoke-DhcpServer` uses built-in UDP sockets on Windows and needs inbound UDP 67 allowed on the provisioning adapter. On Linux, use root or grant `CAP_NET_RAW` and permission to bind UDP port 67. See [DHCP server](tools/invoke-dhcpserver.md).

## Get the module

Install it from the PowerShell Gallery:

```powershell
Install-Module Network-Tools
```

Run `Update-Module Network-Tools` to get a newer version.

To work on the module itself, see [Contributing](contributing.md#local-development).

## Import the module

```powershell
Import-Module Network-Tools
```

This loads the commands and aliases listed in [Overview](overview.md#commands). Check what was loaded:

```powershell
Get-Command -Module Network-Tools
Get-Help Invoke-BandwidthTest -Full
```

Every command has comment-based help, so `Get-Help <command> -Full` lists all parameters and examples.

## Launch the web UI

```powershell
Start-NetworkToolsWebUI
```

See [Web UI](web-ui.md) for options.

## Where files are saved

Commands save recordings, logs, certificates and downloads where you choose. For recordings, that's the current folder unless you pass another path.

The folders that hold the module and its cache are only for Network Tools' own files. A command that would save your files there stops before it starts and suggests a path that works. The web UI still opens from the module folder, with saving to disk turned off. Start it with `-OutputPath` to choose another folder.

On first use, some tools compile their C# code. Network Tools saves the assemblies in the `compiled` subfolder of its per-user cache. Later PowerShell processes can load them from there. A missing or unusable cache falls back to compilation. Set `NETWORK_TOOLS_NO_COMPILE_CACHE=1` in the environment to disable reading and writing compiled assemblies.

Elevated runs compile directly from the module source and leave the per-user assembly cache alone. If you use `sudo` on Linux with your own home folder, the module can still read the cached lists there without updating them.

## Run the tests

See [CI and testing](ci-and-testing.md#running-the-pester-suite-locally).
