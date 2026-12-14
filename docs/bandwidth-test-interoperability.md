# Bandwidth test interoperability

Use Invoke-BWTest as a client or server for iperf3, iperf2, or MikroTik Bandwidth Test. Network Tools implements the protocols in PowerShell and .NET. Install a reference tool only on an endpoint that needs it.

| Protocol | Default port | Modes |
| --- | --- | --- |
| iperf3 | TCP and UDP 5201 | Forward, reverse, and bidirectional. Parallel TCP and UDP streams. |
| iperf2 | TCP or UDP 5001 | Forward, reverse, full-duplex, classic TCP callbacks, and forward UDP multicast. Parallel TCP streams. |
| MikroTik btest | TCP 2000 for setup and TCP tests | Send, receive, or both. UDP uses a port negotiated over TCP. Multiple connections and optional authentication. |

## Starting a test

Choose a protocol with the Network Tools parameter `-Interop` and pass its arguments as an array to `-InteropArgs`. To enter the arguments directly, put `--` after any Network Tools options.

```powershell
Invoke-BWTest -Interop iperf3 -Csv -- -c 192.0.2.20 -u -R -t 10 -b 25M
Invoke-BWTest -Interop iperf3 -InteropArgs @('-s', '-1')
```

The two peers must use the same protocol. For iperf2 and iperf3, use `-p` on both peers to change the port. For btest, use `-P` with a capital P. Set `-1` on a Network Tools listener to exit after one completed test. Otherwise, stop the listener with Ctrl+C or press `q` in the terminal display.

In the Web UI, go to **Bandwidth test**, select a **Protocol**, then enter the same client or server flags in **Protocol arguments**. Use `-InteropCredential` in PowerShell or the username and password fields in the Web UI for btest credentials.

### Reading and recording results

Interoperability tests use the same live display, Web UI, SVG plots, and CSV recording as native peer tests. Pass Network Tools options such as `-Goodput`, `-Csv`, `-CsvFile`, `-PlotFile`, `-NoPlot`, and `-OutputPath` outside the protocol arguments.

Rates count TCP payload or UDP datagrams. The `InLayer` and `OutLayer` fields show the measurement used. UDP receive measurements can include loss and jitter, depending on the protocol. The sender can also show remote byte and UDP packet counts when the peer sends a result report. TCP runs leave packet loss, probe RTT, and jitter blank. The `Streams` field reports the negotiated test flows. Set the count on the client to test a fixed number of streams.

## iperf3

The server uses one listener for TCP and UDP tests. Select UDP on the client with `-u`. Forward tests send from the client. Add `-R` to receive from the server or `--bidir` to run both directions together.

```powershell
# Serve one iperf3 test on a specific local address.
Invoke-BWTest -Interop iperf3 -- -s -1 -B 192.0.2.10

# Receive UDP from an iperf3 server at 25 Mbit/s per stream.
Invoke-BWTest -Interop iperf3 -Csv -- -c 192.0.2.20 -u -R -b 25M -P 2 -t 15
```

| Flags | Behavior |
| --- | --- |
| `-s`, `-c HOST`, `-p PORT`, `-B ADDRESS`, `-4`, `-6` | Select the role, address, port, bind address, and address family. |
| `-u`, `-R`, `--bidir`, `-P COUNT` | Select UDP, reverse direction, both directions, and parallel streams. |
| `-b RATE`, `-l SIZE`, `-w SIZE`, `-N` | Set per-stream target rate, block or datagram size, socket buffer size, and TCP no-delay. |
| `-t SECONDS`, `-n BYTES`, `-k BLOCKS` | Set one limit. A timed test defaults to 10 seconds. |
| `-O SECONDS`, `-i SECONDS` | Omit a warm-up interval and choose the sampling interval. |
| `--udp-counters-64bit` | Use 64-bit counters in UDP packet headers. |

The mode covers TCP and UDP throughput tests. SCTP, iperf3 authentication, and iperf3 JSON output are outside the supported option set. Use the Network Tools summary objects or CSV files for structured output.

## iperf2

Start the listener in the transport used by the client. Specify `-u` on both endpoints for UDP. The client can use `-R` for reverse traffic or `--full-duplex` for simultaneous traffic on supported peers.

```powershell
# Serve iperf2 UDP.
Invoke-BWTest -Interop iperf2 -- -s -u

# Run a paced UDP test against an iperf2 server.
Invoke-BWTest -Interop iperf2 -Csv -- -c 192.0.2.20 -u -b 10M -t 15

# Run the classic TCP tradeoff test. The peer connects back to this client on port 5501.
Invoke-BWTest -Interop iperf2 -- -c 192.0.2.20 -r -L 5501 -b 10M -t 15
```

TCP `-d` starts simultaneous tests on separate connections. TCP `-r` runs the forward leg before opening the return connection. Set `-L PORT` to select the client's callback port. The server must be able to open a TCP connection to that port. By default the callback uses the primary test port.

Use `-P COUNT` for parallel TCP, `-b RATE` to pace traffic, `-l SIZE` to set the block or datagram size, and `-t SECONDS` or `-n BYTES` to limit the test. Use `-B ADDRESS` to bind, `-4` or `-6` to select the address family, and `-i SECONDS` to choose the sampling interval. UDP supports one stream per direction. The UDP listener handles both the shared-socket full-duplex mode used by iperf2 2.1.9 and the separate reverse and forward flows opened by iperf2 2.2.2.

A Network Tools UDP listener requires a return-path check before sending reverse or full-duplex traffic. For those modes with a stock iperf2 client on the same machine, bind the listener to loopback with `-B 127.0.0.1` or `-B ::1`. Across hosts, use a Network Tools client for UDP reverse and full duplex, or use TCP with stock iperf2. Stock forward UDP and Network Tools clients connecting to stock servers continue to use the iperf2 wire protocol. The Network Tools UDP listener limits runs to five minutes, stops receiving after five idle seconds, and caps sends to verified network peers at 1 Gbit/s.

For forward UDP multicast, bind the listener to the group with `-B` and send to the group with `-c`. The client can choose the multicast TTL with `-T`. A TTL of zero confines datagrams to the sending host. Multicast reports receive statistics at the listener. UDP callback tests, isochronous traffic, and bounceback are outside the supported option set.

## MikroTik btest

Set up a client or server with `-c HOST` or `-s`. Use `-u` on the client to select UDP. Direction flags are from the client's point of view.

| Flags | Behavior |
| --- | --- |
| `-t`, `-r`, `--both` | Transmit, receive, or run both directions. `-t -r` also selects both. The client transmits by default. |
| `-d SECONDS`, `-b RATE` | Set test duration and the target rate in each active direction. A timed test defaults to 10 seconds. |
| `--tx-rate RATE`, `--rx-rate RATE` | Override the client's transmit or receive target rate. |
| `-P PORT`, `-B ADDRESS` | Set the control port and bind address. The default control port is 2000. |
| `-l SIZE`, `--connections COUNT`, `--random-data` | Set payload size, connection count, and request randomized payload. |
| `-n`, `--md5-auth` | Send a UDP NAT probe as a client or select legacy MD5 authentication as a server. |

```powershell
# Receive UDP from an authenticated btest server on a router.
$credential = Get-Credential
Invoke-BWTest -Interop btest -InteropCredential $credential -Csv -- -c 192.0.2.20 -u -r -d 15 -b 10M

# Start a btest server with EC-SRP5 authentication.
Invoke-BWTest -Interop btest -InteropCredential $credential -- -s -B 192.0.2.10
```

A Network Tools listener uses EC-SRP5 when given a credential. Add `--md5-auth` to the listener for a peer that uses legacy MD5. The client responds to the authentication mode requested by the server. A listener started without a credential accepts unauthenticated tests. The credential is for admission to the test. Bandwidth traffic itself is unencrypted.

## Interoperability tests

The regular Pester suite exercises interoperability over paced loopback on Windows and Linux. Linux CI also runs named cases against the reference programs. It covers sender and receiver roles, TCP and UDP, reverse and bidirectional modes, applicable legacy options, and Web UI results.

To run a reference profile on Linux after installing Pester 5.9.1:

```powershell
$reference = Join-Path ([IO.Path]::GetTempPath()) 'network-tools-iperf3'
bash tests/interop/Install-BandwidthReference.sh iperf3-3.22.1 $reference
./tests/interop/Invoke-BandwidthInterop.ps1 -Profile iperf3-3.22.1 -ReferenceDirectory $reference
```

The other profiles are `iperf3-ubuntu`, `iperf2-2.2.2`, `iperf2-ubuntu`, and `btest`. The btest profile builds the reference client and server from source and corrects the reference CLI's one-way pacing for loopback tests.
