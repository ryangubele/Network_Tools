# Invoke-BandwidthTest

Alias: `Invoke-BWTest`

Measures sustainable throughput between peers in both directions, along with packet loss, round-trip time, and jitter. The [web UI](../web-ui.md#bandwidth-test) has a browser version.

For tests against iperf3, iperf2, or MikroTik btest peers, see the [bandwidth test interoperability guide](../bandwidth-test-interoperability.md).

## Running a test

Run `Invoke-BWTest` on both hosts, giving each one the other host's address. Both listen on TCP and UDP port 5301 by default.

You can list up to 32 distinct host and port pairs per instance. If two entries connect to the same running instance at the same address and port, the test reports a non-terminating error for the duplicate and continues with the established peer by default. To test every address behind a DNS name concurrently, list the addresses separately.

Like other speed tests, this one assumes you control both endpoints or are working with a trusted peer. It trusts the peer's IP address, so another process on the same host can impersonate the peer. In multicast mode, anyone who can send to the group can appear as multiple senders and crowd out legitimate traffic.

```powershell
# On 192.0.2.10
Invoke-BWTest -Peer 192.0.2.20

# On 192.0.2.20
Invoke-BWTest -Peer 192.0.2.10
```

The default test drives traffic in both directions until you press Ctrl+C. Each sender adjusts its own TCP stream count, so an asymmetric link can settle at different rates and counts in each direction. The throughput graph draws the local sender's stream count alongside the rates. **Adapting** means the sender is evaluating the count. **Steady** means it has settled on a count and is watching for changes. Packet loss, round-trip time, and jitter come from UDP probes. When the packet counts needed to measure loss are unavailable, the dashboard shows `N/A`, CSV fields are blank, and the SVG has a gap. Incoming probe sequence numbers can still reveal inbound loss while peer reports are missing.

If both peers support reverse TCP, a sender that cannot open a data connection can ask the other peer to open it over the existing control channel. One host must be able to open new TCP connections to the other host's configured test port. The dashboard shows any expected TCP direction that is still waiting, and the test warns at exit if that direction never came up. Allow time for the initial connection attempt and any reverse retries when setting a short duration. UDP probes still require their own network path.

With peers that report a normal finish, the test warns at exit if all TCP streams in a direction had been down for at least two seconds and never recovered before measurement ended. Changes in the planned stream count can pause a direction without triggering this warning. If a connection goes silent, such as when a cable is unplugged, it counts as dropped only after it times out, so a test that ends sooner may show no warning.

**Finished** means the peer stopped normally. Its last rates stay visible while the other peers run. When all peers finish, the total keeps its last measured rates too. A new test at that endpoint can start a fresh session. **Lost** means the connection to a peer that reports normal finishes went away without a finish notice. **Disconnected** means the connection to an older peer went away and the reason is unknown. Tests with older peers still warn when an expected TCP direction never comes up.

Automatic stream selection is experimental. On lossy paths it can report **steady** even when more streams would deliver higher throughput. After conditions improve, it can also keep more streams than the link needs. PRs that improve either behavior are welcome. A comparison of automatic mode and a fixed `-Streams` count on the same path is especially useful.

The minimum supported link speed is 64 kbit/s. We hope to support slower links in a future release.

When a timed test ends, or you stop a test from the terminal display or web UI, it warns about each peer that never connected and shows results for the peers it measured.

For an unpaced TCP sender using automatic stream counts, durations of 30 seconds or less allow up to 30 extra seconds for adaptation when both stream limits permit at least two streams. With `-Duration 10`, the sender measures 10 seconds after settling. If adaptation reaches its deadline, the sender warns and summarizes up to the last 10 seconds of connected measurements. Paced, fixed-stream, UDP, and receive-only runs use the ordinary timer. For a one-way test, set `-Duration` on the sender and leave the receiver running until the sender finishes.

Use `-Streams` for a fixed count. `-MaxStreams` limits all inbound and outbound data streams combined across the instance. `-MaxPerPeer` limits the share any one peer can use, counting both directions. Both limits default to 128.

## Parameters

| Parameter | Type | Default | Description |
|---|---|---|---|
| `-Peer` | string[] | required (peer mode), position 0 | Up to 32 peer names or addresses, optionally with ports. Use four decimal octets without leading zeros for IPv4 and `[address]:port` for IPv6 with a port. |
| `-Multicast` | string | required (multicast mode) | UDP multicast group address and optional port. Each participant sends to the group and records traffic from other senders. |
| `-Interop` | `iperf3`, `iperf2`, `btest` | required (interoperability mode) | Protocol for an interoperable client or server. |
| `-InteropArgs` | string[] | | Client or server arguments for the selected protocol. The same address syntax applies to `-c` and `-B`. |
| `-InteropCredential` | PSCredential | | Credential for MikroTik btest authentication. |
| `-Port` | int | `5301` | Local listening port and default destination port. |
| `-LocalAddress` | string | | Local IP address to bind. In multicast mode it selects the interface. IPv6 accepts an interface name or numeric scope ID. |
| `-Bandwidth` | rate, e.g. `10M` | | Outbound rate in bits per second per peer. Selects paced TCP by default. With UDP, limits the rate at the configured packet size. |
| `-PacketRate` | int | | Send UDP test datagrams at this many packets per second. |
| `-PacketSize` | int (52–65000) | `1200` | UDP test datagram payload size in bytes, including the test header. |
| `-ProbeRate` | int | automatic | UDP timing probes per second during a TCP test. Peer mode only. |
| `-Streams` | int | automatic | Fixed number of outbound TCP streams per peer, subject to both stream limits. Peer mode only. |
| `-MaxStreams` | int | `128` | Maximum combined inbound and outbound TCP data streams across all peers. Peer mode only. |
| `-MaxPerPeer` | int | `128` | Maximum combined inbound and outbound TCP data streams for one peer. Peer mode only. |
| `-Direction` | `Both`, `Send`, `Receive` | `Both` | Direction of unicast test traffic from this host. Peer mode only. |
| `-MulticastTtl` | int (0–255) | `16` | Multicast hop limit. Multicast mode only. |
| `-Duration` | double (seconds) | open-ended | Measurement duration. Omit to run until Ctrl+C. |
| `-PlotInterval` | double[] | `1` | SVG bucket duration in seconds. Supply several for separate plots. |
| `-PlotFile` | string | | Filename for a single SVG interval. Resumes the history if the plot exists. |
| `-NoPlot` | switch | | Disable SVG recording. |
| `-Goodput` | switch | | Add a graph of delivered test payload in each direction. |
| `-Csv` | switch | | Write CSV measurements in one-second buckets. |
| `-CsvInterval` | double[] | | Enable CSV recording at these bucket durations in seconds. |
| `-CsvFile` | string | | Filename for a single CSV interval. Appends to an existing compatible recording. |
| `-OutputPath` | string | `.` | Directory for recordings, [outside the module and cache folders](../setup.md#where-files-are-saved). |
| `-OutputPrefix` | string | `bwtest` | Prefix for timestamped recording filenames. |
| `-CheckpointSeconds` | double | `60` | Seconds between SVG saves during a run. |
| `-BarStyle` | `Block`, `Ascii` | `Block` | Directional meter glyphs. |
| `-NoColor` | switch | | Terminal dashboard without color. |
| `-LiveSnapshot` | switch | | Emit structured live readings once per second as well as the final summary. |
| `-NoDisplay` | switch | | Run without the terminal dashboard. Use with `-Duration` for scripted measurements. |

## Reading and saving results

The live meter shows the share of traffic in each direction. Inbound fills from the left with solid blocks, outbound fills from the right with shading, and the rates appear beside the meter. Equal rates meet in the middle.

In the SVG, solid blue and orange lines show inbound and outbound traffic. The stream count uses red dots while adapting and green dashes while steady. On the timing graph, RTT uses the left axis and jitter uses the right when both are present. A dot marks a trace’s highest bucket value if it exceeds the mean of its bucket highs by more than two standard deviations. The legend gives the peak value.

**Throughput** counts traffic belonging to this test at the lowest layer the host can observe. With packet capture, that includes visible headers, retransmissions, control traffic, and UDP probes. Capture access can depend on privileges. With socket counters, the rate counts TCP data and UDP datagrams. The CSV records the source separately for each direction in `InLayer` and `OutLayer`.

On Windows, select **Use Npcap** under **More options**, or pass `-UseNpcap`, to use an installed Npcap driver. The test otherwise uses built-in Windows capture when accessible and falls back to socket counters. For peer tests that need administrator packet access, select **Start with network access** or run `Start-NetworkToolsElevation` in the terminal before the test. Npcap may require a license. You are responsible for complying with the terms for your use. [Npcap licensing requirements](https://npcap.com/oem/)

**Goodput** counts test payload delivered to the destination. A retransmitted TCP segment contributes payload only once. Use `-Goodput` to add a second graph showing delivered payload in both directions alongside the throughput graph.

Each run starts a new SVG in the current directory. Its filename includes the UTC start time and sample interval, for example `bwtest-20261130T184512.037Z-1s.svg`. Use `-PlotFile name.svg` to continue a recording at its saved interval. A new named plot defaults to one-second samples. Relative plot filenames are resolved under `-OutputPath`.

Add `-Csv` to start a fresh CSV with one-second samples. CSVs and SVGs from the same run share the timestamp. Use `-CsvFile name.csv` to append to a specific file under `-OutputPath`. Use `-CsvInterval 5` to record five-second samples, including when appending to an existing five-second CSV. Each row's `IntervalSeconds` gives the elapsed time used to calculate its throughput.

For long runs, a larger `-PlotInterval` reduces the number of samples kept in memory. Use `-NoPlot -Csv` to record samples without retaining plot history.

```powershell
Invoke-BWTest -Peer 192.0.2.20 -Goodput -Csv -OutputPath ./results -OutputPrefix vpn
```

Back to [Overview](../overview.md#commands).
