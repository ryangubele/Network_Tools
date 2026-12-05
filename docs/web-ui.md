# Web UI

`Start-NetworkToolsWebUI` provides a browser alternative to the terminal for the ten network tools.

```powershell
Import-Module ./Network-Tools.psd1
Start-NetworkToolsWebUI
```

## Parameters

| Parameter | Default | Description |
|---|---|---|
| `-Port` | `8080` | Use this exact TCP port. Without `-Port`, the web UI tries 8080 and looks for another port if it is busy. The command prints the URL it uses. |
| `-OutputPath` | `.` | Directory for bandwidth recordings. Each test with disk saving enabled gets a new folder. |
| `-NoBrowser` | | Print the URL without opening the default browser. |

Press Ctrl+C in the PowerShell session to stop the server and all of its tools.

## Using the tools

The tool menu groups the tools as **Measure** (bandwidth test, bandwidth monitor, SNMP interfaces), **Discover** (network scan, DNS client, TCP ports), and **Utilities** (MAC lookup, CIDR calculator, UDP stimulus). Each tool's form fields and result columns are defined in `web/tools.json`.

Each tool has its own form, results, and Stop button. A scan can discover hosts while the bandwidth test is running and the SNMP monitor is polling. Switching tools or refreshing the browser keeps those runs alive. Closing the PowerShell server stops them all.

### Bandwidth monitor

Use **+** to open another monitor and **×** to close it. Each tab polls its own device. **Download table CSV** exports the displayed columns and rows in their current order, including any interface filter.

### Bandwidth test

The bandwidth test shows each peer's inbound and outbound rates on a shared meter. The center mark indicates an even split. Loss, RTT, jitter, and stream counts update once per second. The live SVG refreshes every three seconds.

Download the SVG and CSV from the results after the test finishes or you click **Stop**. These downloads are available until you start another bandwidth test or close the dashboard server.

To also keep copies on disk, check **Save SVG and CSV to disk** under **More options** before starting the test. The dashboard saves both files in a new folder under the current directory. Use `-OutputPath` to choose another directory.

See [Bandwidth test](tools/invoke-bandwidthtest.md) for how the test works and how to read its results.

For iperf3, iperf2, and MikroTik btest peers, select a protocol and enter its arguments as described in the [interoperability guide](bandwidth-test-interoperability.md).

### Network scan

Use **Network scan** under **Discover** to find hosts that respond to a ping on an IPv4 subnet. Enter a subnet such as `192.168.1.0/24` and select **Scan network**.

Results appear as hosts reply, with their IP addresses and round-trip times. The scan shows MAC addresses from the local neighbor cache when available and looks up hostnames and MAC vendors by default.

Use **Download table CSV** to save the displayed host list. See the [Network scan reference](tools/invoke-networkscan.md) for scan targets and lookup options.

### DNS client

See [DNS client](tools/invoke-dnsquery.md#watch-queries-in-the-web-ui) for using and refreshing query watches.

## Security

The server binds to IPv4 loopback and executes tools with the permissions of the PowerShell process. Local processes and browser tabs on the web UI's origin can control the same runs.
