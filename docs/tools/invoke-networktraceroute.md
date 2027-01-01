# Traceroute

`Invoke-NetworkTraceroute` sends probes with increasing hop limits. The interactive terminal and web UI run until you stop them. Press **Esc**, **Q**, or **Ctrl+C** in the terminal or choose **Stop trace** on the web. Use **Up**, **Down**, **Page Up**, **Page Down**, **Home**, and **End** to scroll in the terminal. For a finite trace, supply `-Count` or fill in **Rounds**.

```powershell
Invoke-NetworkTraceroute example.org
Invoke-NetworkTraceroute example.org -Probe Both
Invoke-NetworkTraceroute 127.0.0.1 -AsObject -Count 3
```

PowerShell receives one result object per hop and protocol after the trace stops. Each object includes responder addresses and reply counts, probes sent, loss percentage, and latency statistics in milliseconds. PowerShell displays the results in a table by default. `-AsObject` skips the live display and adds the individual samples in `Probes`. Both `-AsObject` and noninteractive traces default to three rounds. `-MaxHops` defaults to 30 and `-TimeoutMs` to 1000.

Use `-ResolveDns` to add reverse DNS names beside the responder addresses. In the web form **Resolve hostnames** is on by default. Turn it off to avoid sending hop addresses to your DNS resolver. Names come from this computer's resolver, so private addresses reported by peers stay numeric. A peer cannot enable lookups by requesting a trace.

Each trace caches up to 128 distinct addresses, including failed lookups. Up to four lookups run concurrently in the background. Probes and latency measurements continue independently. After probing, a finite command waits up to half a second for outstanding names. Missing or invalid names leave the IP visible. Read `Responders[].HostName` in the PowerShell results or `HostNames` in the local table CSV. The raw probe CSV lists responder addresses without names.

Use `-Probe` or **Probes** to choose how to measure the path.

- **Auto** starts with ICMP when available. If discovery reaches the hop limit without finding the destination, the next round tries the other protocol when available.
- **ICMP** uses echo requests throughout.
- **UDP** sends datagrams to port 33434. An ICMP port-unreachable reply from the destination indicates arrival. A filtered port may stay silent.
- **Both** runs ICMP and UDP independently. Each protocol starts its next round one second after reaching the destination or hop limit, even if the other is still probing. **Rounds** applies to each protocol separately.

An explicit network, host, protocol, port, scope or administrative rejection ends the current round. The next round probes again. A UDP port-unreachable response from the destination still counts as arrival. A timeout alone does not establish a rejection. Linux UDP probes can use different source ports, so paths selected by load balancing can appear in the same trace.

In the web UI, open **Discover → Traceroute**, enter a hostname or address, and select **Start trace**. Below each hop, the three values show minimum, average and maximum latency in milliseconds, in that order. The table also shows individual responder addresses, loss, last latency, and standard deviation.

Graphs show the percentage of probes sent at that hop that got a reply. If two routers reply to 60 and 30 of 100 probes, a single trace shows **2 responders** with 90% replies, and the table lists both addresses. A peer comparison draws a branch for each result: 60%, 30% and 10% unanswered. Select **Show raw counts** to see counts such as 90/100 instead. The setting applies to all trace tabs.

For local traces, **Download table CSV** saves the current hop statistics, including first and latest probe start times for each hop and protocol in `FirstProbeUTC` and `LastProbeUTC`.

In PowerShell, pipe `-AsObject` results to `Export-Csv` for a table with one row per hop and protocol. The `Responders` column lists addresses with reply counts, `HostNames` lists resolved names, and `Probes` exports as a count. In the pipeline, `Responders` and `Probes` still contain individual objects.

```powershell
Invoke-NetworkTraceroute example.org -Count 10 -ResolveDns -AsObject | Export-Csv ./hops.csv
Invoke-NetworkTraceroute example.org -CsvPath ./probes.csv
Invoke-NetworkTraceroute example.org -CsvPath ./probes.csv -Append
```

Use `-CsvPath` for a timestamped row per probe on both solo and peer traces. Supply a new filename or use `-Append` with an existing file whose columns match. The recorder uses the web UI's five-second flush interval and 1 GiB free-space reserve. It flushes again on stop. Peer recordings include source keys by default. Use `-OmitSourceKey` to omit them.

To record individual probes in any standard trace tab, choose **Save CSV** and a local folder on the computer running Network Tools. Use the suggested UTC filename or select an existing traceroute CSV and choose **Append CSV**. The columns must match. Saving includes all unsaved probes still in memory for this trace, regardless of the timeline position. Each row includes the probe time in UTC. During a live trace, Network Tools appends new probes every five seconds and flushes the last batch when the trace stops or the server shuts down normally. Successful writes release the saved probes from the export buffer. Live statistics and recent replay stay available.

Views sharing a capture also share its unsaved samples. Saving a stopped view can remove those samples from a later export of a running view. Keep the first file if you need the full record.

Comparison CSVs include the full public certificate fingerprint of each source in `SourceKey`. This distinguishes peers behind the same forward and lets recipients match the same source across files. Clear **Include source keys** before saving to omit the column. A file with different columns requires a new recording. `Status` records the probe result. An unavailable timestamp leaves the time field blank.

The **Sample buffer** meter above the configuration form estimates how much memory unsaved probes use across all traces. Select **Show raw counts** to see used and total MiB instead of the percentage used. When the buffer fills, new probes replace the oldest ones. Live statistics still include those older probes, but their individual timestamps and latencies are no longer available for export.

Recording checks the destination's free disk space before each batch and stops if the estimated write would leave less than 1 GiB free. Unsaved probes remain in the memory buffer until saved or expired. Choose another folder or free disk space and save again. A shared capture can record to only one file at a time.

Choose **SVG** (default) or **PNG** for **Download graph** and **Copy graph**. Both include all displayed protocols, off-screen hops and the current percentage or count labels. Use PNG to paste an image into chat. Browsers without SVG clipboard support copy the SVG source as text. Downloads include the UTC date and time with milliseconds in the filename.

The table groups probes by protocol and the hop limit (TTL) sent. If the path changes, earlier replies stay at their original hop. Each responder's count includes all rounds. `DestinationReplies` counts just the probes that reached the destination at that hop.

Each protocol remembers the hop where the destination last replied. If hop 6 reached the destination and the next probe at hop 6 times out, the trace records the loss and ends that round. **Auto** keeps the same protocol. If hop 6 times out again on the next round, discovery continues to hop 7. A router reply at hop 6 lets discovery continue immediately. A destination reply at an earlier hop shortens the trace immediately.

During initial discovery, timeouts still advance to the next hop.

In a peer comparison, a hop with both replies and timeouts has a separate **No reply** branch that ends at that hop. A timeout alone cannot identify a second router or prove packet loss. If an entire hop stays silent and a later hop replies, dashed lines show the gap.

If UDP replies stop, the web UI summarizes the unanswered tail in one line. Probing continues to the hop limit. A later reply makes any intervening gaps visible. The CSV includes the unanswered hops. An ICMP reply from the destination does not establish that UDP took the same route or reached it.

The web UI and terminal each have their own network access approval. Access expires after two hours without local use. A shared trace counts as local use while you use the elevated capture. When only peers still need it, the idle timer runs even if they keep probing. Joining after the deadline requires fresh approval for elevated access.

If a trace stops using a protocol because its helper failed, it releases that protocol's access while the other probes continue. A temporary route failure can still be retried with the same access.

### Windows

ICMP uses .NET. UDP to a local address uses a socket. For other UDP destinations, **UDP capture** defaults to **Packet Monitor** (`-UdpCapture PacketMonitor`), which requires administrator access. Choose **Start with network access** if the selected provider needs it. Windows may name PowerShell in its prompt. The trace starts in the same web UI.

A direct interactive UDP trace can request access when it needs it. Scripts can call `Start-NetworkToolsElevation` from an interactive terminal first. `Get-NetworkToolsElevation` reports access for that terminal, and `Stop-NetworkToolsElevation` releases it and stops dependent runs. In the web UI, choose **Release access**.

Traceroute uses Npcap only when you select **Npcap** on this computer or specify `-UdpCapture Npcap`. Check the [Npcap license](https://npcap.com/guide/#npcap-license) before using it. Some installations restrict Npcap to administrators. Automatic probing continues with ICMP if the selected capture provider is unavailable. The UDP graph and `CaptureMethod` in object output identify the provider used.

### Linux

Both protocols use sockets directly. The kernel's socket error queue identifies intermediate routers. Neither the `traceroute` nor the `ping` executable is required. UDP normally runs unprivileged. ICMP uses a datagram socket when the user's group is allowed by `net.ipv4.ping_group_range`, then tries a raw socket if permitted. When ICMP needs network access and access is unavailable, Auto switches to UDP and Both continues its UDP probes.

Try **Start trace** first. UDP and ICMP datagram sockets often work with ordinary access. On desktops with polkit and `setpriv`, **Start with network access** can approve raw ICMP for the current web UI. Peers can use access the operator already granted. A peer request cannot ask for approval.

## Comparing paths with peers

### PowerShell

Use `-Peer` to compare one local trace with up to 16 terminals or listening web peers. Each terminal lists the peers it wants to connect to. Connections last for the command. Use a hostname, an IP address, `host:port` or `[IPv6]:port`. The default TCP port is 13581. By default PowerShell picks the local address for each route. Use `-LocalAddress` to bind all connections to one local IP.

```powershell
# On workstation A
Invoke-NetworkTraceroute 4.2.2.2 -Peer workstation-b -Probe Both

# On workstation B
Invoke-NetworkTraceroute 4.2.2.2 -Peer workstation-a -Probe Both
```

Compare **Yours** with **Presented** on the other machine in both directions using a trusted channel. Release the keys and wait just over a second after each prompt appears. Press **V** to verify and remember the certificate or **Y** to pair once without verification. If a remembered key changed, confirm the new full fingerprint before pressing **V**. Press **Esc**, **Q**, or **Ctrl+C** to cancel pairing or stop a live comparison. The same scroll keys work while pairing and comparing.

To compare three sites, run this on workstation A and point both B and C at A with the same destination and settings. B and C do not need to connect to each other.

```powershell
Invoke-NetworkTraceroute 4.2.2.2 -Peer 'workstation-b','workstation-c' -Probe Both
```

Each pair of commands shares one request. They must agree on the resolved destination IP, probe mode, round count, hop limit and timeout. If DNS answers differ, specify the same IP on both sides. A web peer approves the request in the web UI or uses auto-accept. A terminal session only authorizes the specified comparison and the automatic peer link. Peer comparisons support up to 30 rounds and a maximum timeout of 3000 ms.

After pairing, the first approval starts one local trace. Peers that approve later receive the retained samples from that trace, even if it has finished. An interactive terminal waits for each approval until you press **Q**. Unattended pairing and each comparison request have separate two-minute limits.

If a peer declines or fails during a comparison, PowerShell warns you, keeps the samples already received and continues with the other peers. The command reports an error if the local trace fails or no peer comparison succeeds.

After approval, finite terminal comparisons allow the full timeout at every hop, one second between rounds and 30 seconds of startup and delivery time. The two protocols run in parallel. The terminal lists up to 16 distinct peer responders per hop and protocol and groups additional replies under **Other responders**.

For unattended comparisons, use `-AsObject` on both terminals or pair with a web peer. By default, `-AsObject` runs three rounds and never prompts locally. First verify the peer interactively or provide an independently confirmed full SHA-256 fingerprint with `-PeerFingerprint`. For multiple peers, omit `-PeerFingerprint` if all are verified, or supply one fingerprint per peer in the same order as `-Peer`. A changed saved key requires interactive verification. Local verification does not bypass the other operator's approval.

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

#### Save a graph

```powershell
Invoke-NetworkTraceroute example.org -Count 10 -GraphPath ./route.svg
Invoke-NetworkTraceroute 192.0.2.10 -Peer branch -Probe Both -GraphPath ./comparison.png -RawCounts
```

Choose a new filename in an existing folder. The graph is written when the trace finishes or you press **Q** or **Esc**. **Ctrl+C** skips graph export. SVG works without a browser. PNG uses an installed Edge, Chrome or Chromium with a temporary profile. Large graphs are scaled to fit the image. Labels show percentages by default. Add `-RawCounts` to show counts. The command still returns hop objects.

On Windows an elevated session only uses browsers installed in Program Files. On Linux choose SVG when running as root or using a Snap browser. If PNG rendering fails, the command tries to save the SVG in the same folder under an unused name. Once probing starts, a graph or CSV write failure produces a warning. The trace continues if CSV recording stops, and you still get the hop results.

#### Listen in a terminal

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

#### Managing saved peers

`Get-NetworkToolsPeer` lists the current user's saved verified peers, including offline peers. Each result contains a full SHA-256 `Fingerprint` and an `AutoAccept` flag for saved permission. Use the 64 hexadecimal digits copied from **Full SHA-256 fingerprints** to select a peer.

```powershell
Get-NetworkToolsPeer -Local
Get-NetworkToolsPeer
Set-NetworkToolsPeer -Fingerprint $fingerprint -AutoAccept $true
Set-NetworkToolsPeer -Fingerprint $fingerprint -AutoAccept $false
Get-NetworkToolsPeer -Fingerprint $fingerprint | Remove-NetworkToolsPeer -WhatIf
Remove-NetworkToolsPeer -Fingerprint $fingerprint
```

`Get-NetworkToolsPeer -Local` creates the local identity on first use and returns its public `Fingerprint` and five verification `Words` without connecting. `Set-NetworkToolsPeer` requires a saved verified key. Turning off saved auto-accept stops traces it authorized in running sessions using the same profile.

`Remove-NetworkToolsPeer` prompts for confirmation by default. It has the same effect as **Forget verified key** in the web UI. It removes the key and saved auto-accept from the current user's profile. Running copies using that profile disconnect verified sessions with that key and end sharing when they see the change. Pair again to reconnect.

### Web UI

Find **Direct connections** below the configuration form on both machines. Each operator enters the other machine's hostname or IP, uses the same TCP port (default 13581), and selects **Add peer**. Each machine tries to connect and listens on the local interface used to reach that address. Only the configured peer address can connect back on that listener. If both connections succeed, the machines keep one TLS connection. Allow up to two minutes for pairing. You can add peers while connected.

**Your name** defaults to the short computer name. To use a different label, edit the field and select **Save**. The server shares that label with approved peers for this session. A peer chooses its own label. Use the fingerprint to verify identity.

Under **Direct connections**, choose **Rename** to give a peer a nickname in this browser. Clear the nickname and save to use the name the peer sends. Nicknames follow the full fingerprint and appear in the web UI and exported graphs. Peers and raw CSV files continue to use the advertised name.

For a one-sided setup, expand **Listen for other peers**. Pick a local IP from the adapter list or type one, then choose a free TCP port and select **Listen**. The form fills in the address if exactly one remains after excluding loopback and link-local addresses. This listener allows incoming pairing requests from other addresses.

If the pairing list fills, a new request can replace an older unverified request from a source with several waiting. Approved peers and verified keys keep their places. If your request disappears, try **Add peer** on both machines.

With a local port forward, enter its loopback address and port under **Add peer**. The forward already listens on that endpoint. Choose a different local IP or port for an additional listener.

Both sides must agree on traceroute control protocol v1 over TLS. On the web, each operator must approve a fresh pairing, including through a port forward. Verified sessions can reconnect automatically after a connection drops. The peer name and automatic link trace are sent only after both sides approve.

Pairing starts one trace each way between the two socket endpoints. The **Peer links** tab shows how many listed links are connected. Each peer has its own graph, history and export controls. Choose **Peer link** on a contact to jump to that connection. A reply at hop one in both directions suggests a shared LAN. NAT, tunnels and interface addressing can obscure the topology.

Expand the key status. Over an independent trusted channel, read **Yours** aloud while the other operator checks **Presented**. Swap roles and check all five words again. Select **Verify peer** if both sets match.

The terminal and web UI derive five words from the entire SHA-256 fingerprint using one million iterations of PBKDF2-HMAC-SHA256 and the [EFF Large Wordlist](https://www.eff.org/dice). The first lookup can take a moment. If words are unavailable or you want higher assurance, compare **Full SHA-256 fingerprints** in both directions.

If the key changes, confirm the new full fingerprint independently before verifying it. Several keys can share an address. Adding a key leaves the previous one in place.

Use the copy buttons beside each label to copy the five words or the full fingerprint. The full fingerprint copies as 64 hexadecimal digits for use with `-PeerFingerprint`.

Each side presents a persistent self-signed certificate from the current user's personal certificate store. Verification saves the entire SHA-256 fingerprint locally. An unverified TLS connection can be intercepted by an active intermediary. Only previously verified connections can automatically reconnect during the session. Each operator still decides whether to accept requests. **Auto-accept this session** allows that peer to start additional traces on your machine until disconnect. A verified peer also offers **Always accept requests from this key**. This saves permission for the entire fingerprint across restarts. Pairing still requires approval. A new key has no permission. Auto-accept includes private network targets. Loopback targets always require manual approval.

**Disable session auto-accept** stops traces accepted automatically in that session. **Disable saved auto-accept** and **Revoke auto-accept** under **Verified peers** do the same for every connection with that key. New requests wait for approval. Manually approved traces, local traces and other peers keep running, even when they share the same probes.

**Forget verified key** disconnects every session with that key, ends all sharing with it and removes saved auto-accept. A fresh pairing requires approval. These actions stop sharing immediately, even if saving the change fails. If you see a profile write error, retry before restarting.

Other running copies using the same profile pick up removed permissions on their next update or before reconnecting. A verified key stays verified when its address changes, even if another verified peer uses the same address. An unfamiliar key at a remembered address still requires review.

The identity and remembered peers belong to the current OS user. On Windows the certificate is in Current User → Personal and pins are in `%LOCALAPPDATA%\NetworkTools\TracePeers\v1`. On Linux the .NET certificate store is normally in `~/.dotnet/corefx/cryptography/x509stores/my/` and pins are in `$XDG_DATA_HOME/NetworkTools/TracePeers/v1` (normally `~/.local/share/NetworkTools/TracePeers/v1`). Changing users changes the identity and remembered peers. The identity file selects the local certificate by its full fingerprint. If the certificate is missing or expired, pairing stops with an error.

Enter a destination hostname or IP and choose **Start trace**. Every trace runs locally. To compare paths, check connected peers under **Request from** before starting. The requesting machine resolves a hostname once, selects the first address and sends that IP to every peer. Each peer can allow or decline independently. Leave **Rounds** blank for a continuous request or choose 1–30 rounds. Each round allows up to 64 hops with a timeout from 100 to 3000 ms.

**Copy as command** includes the checked peers and trace settings for replay. It uses resolved addresses and omits fingerprints. For an incoming connection, the command assumes the other operator uses the same port you listened on. Check that port and any forwarding addresses before replaying. If two peers share a copied address and port, edit the command to give each peer its own endpoint. Disconnect the web session before starting another connection to the same peer with the same identity.

Choose **Stop trace** above the graph to end the trace for both operators. With multiple peers, stop a named peer individually or choose **Stop all** to end the entire tab. Other tabs continue. Continuous comparisons stop when the connection drops. The automatic peer-link measurement remains one ICMP round in each direction.

Use **×** to close a finished tab and discard its unsaved history. **Restart trace** reuses the same settings and joins a matching active comparison when available. Normal approval still applies. The stopped tab moves to **Previous runs** so you can reopen it and export its probes while they remain available.

The collector reuses an active capture with matching IP, probe mode, rounds, hop limit, timeout, and local UDP capture provider. To add a peer, select it and start the same trace again. Your graph combines only comparisons that share that local capture. Earlier runs to the same IP stay separate. Select a trace tab above the graph to open its retained observations. Your machine never forwards another peer's samples.

Each peer key can request four distinct active captures. The workspace reserves two of eight running slots and eight of 48 history slots for operator-started traces. At capacity, new peer requests are declined. If a peer link could not start, use **Retry peer link** once a slot is free. Stopping an interrupted comparison prevents it from resuming and notifies the other side when the connection returns.

**Stop all** ends active comparisons in the selected tab. Finished traces keep their original outcomes. A peer that exceeds the control message limit loses its connection. Live and replayed probe samples have a separate limit.

When the paths end at the same address, the graph aligns them in one **Destination** column. Each source shows its own hop number, reply rate or count, and latency. A shorter path crosses the remaining space without adding hops.

When paths begin with a common responder, **first different reply** marks the first hop with disjoint replies after that shared section. Otherwise, a matching intermediate responder is labelled with both hop numbers. The same address can appear on different paths. It does not establish a physical merge. Open **Results by hop** under a graph for the full addresses, reply shares and latency by source. Round numbers count from the start of each capture, so compare sample times in **Probe history** when approvals arrive at different times.

The live graph counts every observed probe. It keeps counts and latency totals by source, protocol, hop and responder, even after individual samples expire. Timeouts contribute to loss and are excluded from latency. **Probe history** and the round slider show recent detail from up to 512 probes per source. A peer joining late can replay up to 512 recent probes. Missing observations are flagged.

The storage bar estimates raw probe storage shared by all traces. The archive grows on demand up to the larger of 64 MiB or 1% of the memory available to .NET. When it fills, older probes expire first. Completed comparisons expire after five minutes of inactivity.

**Stop listening** closes general admission. Peers added with **Add peer** can still use the local endpoint shown on their cards. To release that port, disconnect each peer using it and stop the general listener if it is active.

## Word list attribution

The [EFF Large Wordlist](https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt) by the Electronic Frontier Foundation (2016) is distributed under [Creative Commons Attribution 4.0 International](https://creativecommons.org/licenses/by/4.0/). Network Tools omits the dice numbers and groups the words on lines. The words and their order are unchanged.
