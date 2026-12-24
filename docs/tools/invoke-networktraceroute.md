# Traceroute

`Invoke-NetworkTraceroute` sends probes with increasing hop limits. The interactive terminal runs until you press **Esc**, **Q**, or **Ctrl+C**. Use **Up**, **Down**, **Page Up**, **Page Down**, **Home**, and **End** to scroll. For a finite trace, supply `-Count`.

```powershell
Invoke-NetworkTraceroute example.org
Invoke-NetworkTraceroute example.org -Probe Both
Invoke-NetworkTraceroute 127.0.0.1 -AsObject -Count 3
```

PowerShell receives one result object per hop and protocol after the trace stops. Each object includes responder addresses and reply counts, probes sent, loss percentage, and latency statistics in milliseconds. PowerShell displays the results in a table by default. `-AsObject` skips the live display and adds the individual samples in `Probes`. Both `-AsObject` and noninteractive traces default to three rounds. `-MaxHops` defaults to 30 and `-TimeoutMs` to 1000.

Use `-ResolveDns` to add reverse DNS names beside the responder addresses. Lookups send hop addresses to your DNS resolver. Names come from this computer's resolver, so private addresses reported by peers stay numeric. A peer cannot enable lookups by requesting a trace.

Each trace caches up to 128 distinct addresses, including failed lookups. Up to four lookups run concurrently in the background. Probes and latency measurements continue independently. After probing, a finite command waits up to half a second for outstanding names. Missing or invalid names leave the IP visible. Read the names from `Responders[].HostName` in the results.

Use `-Probe` to choose how to measure the path.

- **Auto** starts with ICMP when available. If discovery reaches the hop limit without finding the destination, the next round tries the other protocol when available.
- **ICMP** uses echo requests throughout.
- **UDP** sends datagrams to port 33434. An ICMP port-unreachable reply from the destination indicates arrival. A filtered port may stay silent.
- **Both** runs ICMP and UDP independently. Each protocol starts its next round one second after reaching the destination or hop limit, even if the other is still probing. `-Count` applies to each protocol separately.

An explicit network, host, protocol, port, scope or administrative rejection ends the current round. The next round probes again. A UDP port-unreachable response from the destination still counts as arrival. A timeout alone does not establish a rejection. Linux UDP probes can use different source ports, so paths selected by load balancing can appear in the same trace.

Pipe `-AsObject` results to `Export-Csv` for a table with one row per hop and protocol. The `Responders` column lists addresses with reply counts, `HostNames` lists resolved names, and `Probes` exports as a count. In the pipeline, `Responders` and `Probes` still contain individual objects.

```powershell
Invoke-NetworkTraceroute example.org -Count 10 -ResolveDns -AsObject | Export-Csv ./hops.csv
Invoke-NetworkTraceroute example.org -CsvPath ./probes.csv
Invoke-NetworkTraceroute example.org -CsvPath ./probes.csv -Append
```

Use `-CsvPath` for a timestamped row per probe on both solo and peer traces. Supply a new filename or use `-Append` with an existing file whose columns match. The recorder flushes every five seconds and stops if a write would leave less than 1 GiB free. It flushes again on stop. Peer recordings include source keys by default. Use `-OmitSourceKey` to omit them.

The table groups probes by protocol and the hop limit (TTL) sent. If the path changes, earlier replies stay at their original hop. Each responder's count includes all rounds. `DestinationReplies` counts just the probes that reached the destination at that hop.

Each protocol remembers the hop where the destination last replied. If hop 6 reached the destination and the next probe at hop 6 times out, the trace records the loss and ends that round. **Auto** keeps the same protocol. If hop 6 times out again on the next round, discovery continues to hop 7. A router reply at hop 6 lets discovery continue immediately. A destination reply at an earlier hop shortens the trace immediately.

During initial discovery, timeouts still advance to the next hop.

### Windows

ICMP uses .NET. UDP loopback uses a socket. For other UDP destinations, `-UdpCapture` defaults to `PacketMonitor`, which requires administrator access.

Traceroute uses Npcap only when you specify `-UdpCapture Npcap`. Check the [Npcap license](https://npcap.com/guide/#npcap-license) before using it. Some installations restrict Npcap to administrators. Automatic probing continues with ICMP if the selected capture provider is unavailable. `CaptureMethod` in object output identifies the provider used.

### Linux

Both protocols use sockets directly. The kernel's socket error queue identifies intermediate routers. Neither the `traceroute` nor the `ping` executable is required. UDP normally runs unprivileged. ICMP uses a datagram socket when the user's group is allowed by `net.ipv4.ping_group_range`, then tries a raw socket if permitted. If Linux denies both, Auto switches to UDP.

## Comparing paths with peers

Use `-Peer` to compare one local trace with up to 16 terminals. Each terminal lists the peers it wants to connect to. Connections last for the command. Use a hostname, an IP address, `host:port` or `[IPv6]:port`. The default TCP port is 13581. By default PowerShell picks the local address for each route. Use `-LocalAddress` to bind all connections to one local IP.

```powershell
# On workstation A
Invoke-NetworkTraceroute 4.2.2.2 -Peer workstation-b -Probe Both

# On workstation B
Invoke-NetworkTraceroute 4.2.2.2 -Peer workstation-a -Probe Both
```

Compare **Yours** with **Presented** on the other machine in both directions using a trusted channel. Release the keys and wait just over a second after each prompt appears. Press **V** to verify and remember the certificate or **Y** to pair once without verification. If a remembered key changed, confirm the new full fingerprint before pressing **V**. Press **Esc**, **Q**, or **Ctrl+C** to cancel pairing or stop a live comparison. The same scroll keys work while pairing and comparing.

The terminal derives five words from the entire SHA-256 fingerprint using one million iterations of PBKDF2-HMAC-SHA256 and the [EFF Large Wordlist](https://www.eff.org/dice). The first lookup can take a moment. If words are unavailable or you want higher assurance, compare the full SHA-256 fingerprints in both directions.

To compare three sites, run this on workstation A and point both B and C at A with the same destination and settings. B and C do not need to connect to each other.

```powershell
Invoke-NetworkTraceroute 4.2.2.2 -Peer 'workstation-b','workstation-c' -Probe Both
```

Each pair of commands shares one request. They must agree on the resolved destination IP, probe mode, round count, hop limit and timeout. If DNS answers differ, specify the same IP on both sides. A terminal session only authorizes the specified comparison and the automatic peer link. Peer comparisons support up to 30 rounds and a maximum timeout of 3000 ms.

After pairing, the first approval starts one local trace. Peers that approve later receive the retained samples from that trace, even if it has finished. An interactive terminal waits for each approval until you press **Q**. Unattended pairing and each comparison request have separate two-minute limits.

If a peer declines or fails during a comparison, PowerShell warns you, keeps the samples already received and continues with the other peers. The command reports an error if the local trace fails or no peer comparison succeeds.

After approval, finite terminal comparisons allow the full timeout at every hop, one second between rounds and 30 seconds of startup and delivery time. The two protocols run in parallel. The terminal lists up to 16 distinct peer responders per hop and protocol and groups additional replies under **Other responders**.

For unattended comparisons, use `-AsObject` on both terminals. By default, `-AsObject` runs three rounds and never prompts locally. First verify the peer interactively or provide an independently confirmed full SHA-256 fingerprint with `-PeerFingerprint`. For multiple peers, omit `-PeerFingerprint` if all are verified, or supply one fingerprint per peer in the same order as `-Peer`. A changed saved key requires interactive verification. Local verification does not bypass the other operator's approval.

```powershell
Invoke-NetworkTraceroute 4.2.2.2 -Peer workstation-b -Count 5 -AsObject |
    Where-Object DestinationReached |
    Select-Object Source, SourceAddress, Protocol, Hop, Received, LossPercent, AvgMs
```

The pipeline receives one object per source, protocol and hop. Use `IsLocal` to filter by side, `Source` for the display name, and `SourceAddress` for the connection address. The local row leaves `SourceAddress` empty when the connections use different local addresses. With `-AsObject`, `Probes` includes each sample's round, time, responder address, latency and destination status. `HistoryGap` flags a missing sequence in the retained samples. A forwarded connection can show a loopback source address. Use `SourceKey` to identify the certificate across sessions, or add `-OmitSourceKey` to leave it out.

Add `-IncludePeerLink` to see the automatic one-round ICMP probes between each pair of machines. `TraceKind` distinguishes `PeerLink` rows from `Destination` rows, even when their targets match. `LinkPeer` identifies the peer. `IsLocal` indicates the direction. A link can be incomplete if a peer disconnects or cannot send ICMP. The destination graph and raw probe CSV omit link probes.

```powershell
Invoke-NetworkTraceroute example.org -Peer branch -IncludePeerLink -AsObject |
    Where-Object TraceKind -eq PeerLink |
    Select-Object LinkPeer, IsLocal, Destination, Hop, Responders
```

### Save a graph

```powershell
Invoke-NetworkTraceroute example.org -Count 10 -GraphPath ./route.svg
Invoke-NetworkTraceroute 192.0.2.10 -Peer branch -Probe Both -GraphPath ./comparison.png -RawCounts
```

Choose a new filename in an existing folder. The graph is written when the trace ends or you press **Q**. SVG works without a browser. PNG uses an installed Edge, Chrome or Chromium with a temporary profile. Large graphs are scaled to fit the image. Labels show percentages by default. Add `-RawCounts` to show counts. The command still returns hop objects.

On Windows an elevated session only uses browsers installed in Program Files. On Linux choose SVG when running as root or using a Snap browser. If PNG rendering fails, the command tries to save the SVG in the same folder under an unused name. Once probing starts, a graph or CSV write failure produces a warning. The trace continues if CSV recording stops, and you still get the hop results.

### Listen in a terminal

```powershell
# On the listening machine
Get-NetworkToolsPeer -Local
Invoke-NetworkTraceroute -Listen -LocalAddress 192.0.2.5 -DisplayName Office

# On the other machine
Invoke-NetworkTraceroute example.org -Peer 192.0.2.5 -DisplayName Branch
```

Use `-Port` to change the listener's TCP port from 13581. If you omit `-LocalAddress`, the listener picks the only active address left after excluding loopback and link-local addresses. Otherwise it lists the choices. Both `-Listen` and `-Peer` share your short hostname or `-DisplayName` with approved peers.

Press **Tab** to select a peer or trace. Compare keys as described above. **V** verifies and saves a key. **Y** pairs once or allows the selected trace. **N** refuses a pairing or request. **S** stops a trace, **D** disconnects a peer and **Q** ends the listener. Press **Enter** on an accepted trace to open the live comparison. The table stays open when the trace ends. Press **Enter** to return to the list or **Tab** to select the next item. Finished traces appear below active requests while the listener retains them. You can inspect their saved results even if they finished before you pressed **Enter**. Opening them sends no new probes. Each approval requires the selection and the entire prompt to be visible. Scroll to the top or enlarge the window, then wait a second and press the key again.

On a connected peer, **A** toggles session auto-accept unless saved auto-accept is active. Wait a second after the prompt appears before turning it on. Turning it off stops the traces it accepted. After you refuse a connection, disconnect a peer, or withdraw trust, the listener ignores its startup pin and auto-accept defaults for that key until you explicitly approve it again or restore the saved permission.

`-AutoAccept` allows non-loopback requests from already approved peers for this listener session. A listener with redirected input or output, `-AsObject` or a noninteractive host never prompts. It pairs only with previously verified keys or full fingerprints supplied with `-PeerFingerprint`. It declines requests that require a person, including every loopback destination. Use `-AsObject` for activity updates and Ctrl+C to stop.

### Managing saved peers

`Get-NetworkToolsPeer` lists the current user's saved verified peers, including offline peers. Each result contains a full SHA-256 `Fingerprint` and an `AutoAccept` flag for saved permission. Use the 64 hexadecimal digits to select a peer.

```powershell
Get-NetworkToolsPeer -Local
Get-NetworkToolsPeer
Set-NetworkToolsPeer -Fingerprint $fingerprint -AutoAccept $true
Set-NetworkToolsPeer -Fingerprint $fingerprint -AutoAccept $false
Get-NetworkToolsPeer -Fingerprint $fingerprint | Remove-NetworkToolsPeer -WhatIf
Remove-NetworkToolsPeer -Fingerprint $fingerprint
```

`Get-NetworkToolsPeer -Local` creates the local identity on first use and returns its public `Fingerprint` and five verification `Words` without connecting. `Set-NetworkToolsPeer` requires a saved verified key. Turning off saved auto-accept stops traces it authorized in running sessions using the same profile.

`Remove-NetworkToolsPeer` prompts for confirmation by default. It removes the key and saved auto-accept from the current user's profile. Running copies using that profile disconnect verified sessions with that key and end sharing when they see the change. Pair again to reconnect.

The identity and remembered peers belong to the current OS user. On Windows the certificate is in Current User → Personal and pins are in `%LOCALAPPDATA%\NetworkTools\TracePeers\v1`. On Linux the .NET certificate store is normally in `~/.dotnet/corefx/cryptography/x509stores/my/` and pins are in `$XDG_DATA_HOME/NetworkTools/TracePeers/v1` (normally `~/.local/share/NetworkTools/TracePeers/v1`). Changing users changes the identity and remembered peers. The identity file selects the local certificate by its full fingerprint. If the certificate is missing or expired, pairing stops with an error.

## Word list attribution

The [EFF Large Wordlist](https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt) by the Electronic Frontier Foundation (2016) is distributed under [Creative Commons Attribution 4.0 International](https://creativecommons.org/licenses/by/4.0/). Network Tools omits the dice numbers and groups the words on lines. The words and their order are unchanged.
