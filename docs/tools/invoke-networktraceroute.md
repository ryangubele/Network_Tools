# Traceroute

`Invoke-NetworkTraceroute` sends probes with increasing hop limits. The interactive terminal runs until you press **Esc**, **Q**, or **Ctrl+C**. Use **Up**, **Down**, **Page Up**, **Page Down**, **Home**, and **End** to scroll. For a finite trace, supply `-Count`.

```powershell
Invoke-NetworkTraceroute example.org
Invoke-NetworkTraceroute example.org -Probe Both
Invoke-NetworkTraceroute 127.0.0.1 -AsObject -Count 3
```

PowerShell receives one result object per hop and protocol after the trace stops. Each object includes responder addresses and reply counts, probes sent, loss percentage, and latency statistics in milliseconds. PowerShell displays the results in a table by default. `-AsObject` skips the live display and adds the individual samples in `Probes`. Both `-AsObject` and noninteractive traces default to three rounds. `-MaxHops` defaults to 30 and `-TimeoutMs` to 1000.

Use `-ResolveDns` to add reverse DNS names beside the responder addresses. Lookups send hop addresses to your DNS resolver.

Each trace caches up to 128 distinct addresses, including failed lookups. Up to four lookups run concurrently in the background. Probes and latency measurements continue independently. After probing, a finite command waits up to half a second for outstanding names. Missing or invalid names leave the IP visible. Read the names from `Responders[].HostName` in the results.

Use `-Probe` to choose how to measure the path.

- **Auto** starts with ICMP when available. If discovery reaches the hop limit without finding the destination, the next round tries the other protocol when available.
- **ICMP** uses echo requests throughout.
- **UDP** sends datagrams to port 33434. An ICMP port-unreachable reply from the destination indicates arrival. A filtered port may stay silent.
- **Both** runs ICMP and UDP independently. Each protocol starts its next round one second after reaching the destination or hop limit, even if the other is still probing. `-Count` applies to each protocol separately.

An explicit network, host, protocol, port, scope or administrative rejection ends the current round. The next round probes again. A UDP port-unreachable response from the destination still counts as arrival. A timeout alone does not establish a rejection. Linux UDP probes can use different source ports, so paths selected by load balancing can appear in the same trace.

The table groups probes by protocol and the hop limit (TTL) sent. If the path changes, earlier replies stay at their original hop. Each responder's count includes all rounds. `DestinationReplies` counts just the probes that reached the destination at that hop.

Each protocol remembers the hop where the destination last replied. If hop 6 reached the destination and the next probe at hop 6 times out, the trace records the loss and ends that round. **Auto** keeps the same protocol. If hop 6 times out again on the next round, discovery continues to hop 7. A router reply at hop 6 lets discovery continue immediately. A destination reply at an earlier hop shortens the trace immediately.

During initial discovery, timeouts still advance to the next hop.

### Windows

ICMP uses .NET. UDP loopback uses a socket. For other UDP destinations, `-UdpCapture` defaults to `PacketMonitor`, which requires administrator access.

Traceroute uses Npcap only when you specify `-UdpCapture Npcap`. Check the [Npcap license](https://npcap.com/guide/#npcap-license) before using it. Some installations restrict Npcap to administrators. Automatic probing continues with ICMP if the selected capture provider is unavailable. `CaptureMethod` in object output identifies the provider used.

### Linux

Both protocols use sockets directly. The kernel's socket error queue identifies intermediate routers. Neither the `traceroute` nor the `ping` executable is required. UDP normally runs unprivileged. ICMP uses a datagram socket when the user's group is allowed by `net.ipv4.ping_group_range`, then tries a raw socket if permitted. If Linux denies both, Auto switches to UDP.
