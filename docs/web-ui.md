# Web UI

`Start-NetworkToolsWebUI` provides a browser alternative to the terminal for the network tools.

```powershell
Import-Module Network-Tools
Start-NetworkToolsWebUI
```

## Parameters

| Parameter | Default | Description |
|---|---|---|
| `-Port` | `13579` | Use this exact TCP port. Without `-Port`, the web UI uses 13579, then 17080 if that port is busy, then a port the operating system assigns. The command prints the URL it uses. |
| `-OutputPath` | `.` | Directory for bandwidth recordings. Each test with disk saving enabled gets a new folder. In the module or cache folder, [saving is turned off](setup.md#where-files-are-saved). |
| `-NoBrowser` | | Print the URL without opening the default browser. |

Press Ctrl+C in the PowerShell session, or select **Shut down** at the bottom of the tool menu, to stop the server and all of its tools.

## Using the tools

The tool menu groups the tools as **Measure**, **Discover**, **Utilities**, and **Servers**. The form fields and available result columns are defined in `web/tools.json`.

The tool menu stays in view while the page scrolls, and a long menu scrolls on its own. **Help**, **Connect an agent**, and **Shut down** stay visible below the menu. On a narrow screen, select **Tools** above the workspace to expand the menu. The menu collapses when you select a tool.

The header shows the selected tool's PowerShell command and run status. Use the copy icon beside a command name, filled-in field, or result value to copy it to the clipboard. **Copy as command** in Configuration builds a PowerShell command from the current form. It prompts in PowerShell for full paths to files selected through the browser. Copied commands include any passwords you entered. **Copy all** copies the setters and command together, and **Copy variables** and **Copy command** copy them separately using reusable `$NetworkTools<Command><Parameter>` names (`$NetworkToolsSnmpAuthPassword` and `$NetworkToolsSnmpPrivPassword` across SNMP). When both TFTP transfers are configured, **Copy download command** and **Copy upload command** build the corresponding commands.

Each tool has its own form, results, and Stop button. A scan can discover hosts while the bandwidth test is running and the SNMP monitor is polling. Switching tools keeps runs alive. Refreshing the browser ends the DHCP sessions on that page. Closing the PowerShell server stops all runs.

A finished result shows every row, so your browser's full-page screenshot includes all of it. A table that is still growing or has more than 100 rows scrolls in a shorter box. Select **Show all rows** below it to open it, including before a screenshot.

Your browser's print command prints the results without the controls, as dark text on white, and includes every row. Use landscape for wide tables. For the DNS server and certificate tools, it prints the form.

Each file you download has the UTC date and time in its name, such as `discovery-inventory-2026-12-24T18-30-05-123Z.csv`, so you can tell repeated downloads apart. When the web UI or your browser asks where to save a file, you choose the name.

### Toolkit Help

Select **Help** beside the agent and shutdown controls. **Web tools** shows what each tool does, which PowerShell function backs it, and the local documentation for options and platform requirements. **PowerShell commands** lists the module's public functions and aliases. Search by name, alias, description, or parameter name.

Choose a PowerShell command to see its help and build an invocation. The live preview stays visible above the parameters as you scroll. Use the copy icon beside **PowerShell command** to copy the invocation. If the command has multiple parameter sets, choose one to see its fields. Select the **?** beside a parameter for its description, type and default. Enter one value per line for arrays. An empty field leaves the parameter out and lets PowerShell apply its default.

Expand **Documentation** to read the guide in Help, or choose **Open in a new tab**. Press Escape or select **Close** to return to the tool.

### Local host information

The upper-right host summary shows the hostname, primary IP address, and interface of the computer running the web UI. Use the copy icons beside the hostname and IP address, or select the summary to inspect interfaces, routes, DNS, DHCP, and system information. See [Local host information](tools/get-networkhostinfo.md#web-ui).

### SNMP browser (Beta)

Open **Discover → SNMP browser (Beta)** and select **Browse** to start at `iso` (`1`). If the device exposes only the internet subtree, **Compact paths** shows `iso.org.dod.internet` as the first row. Use **+** to browse another device in a separate tab. Expand branches to load them. Hover over the two copy icons beside the object to preview the symbolic and numeric OIDs. Values have their own copy icon.

Use the refresh arrow for a single read. Check **Auto** to pin a metric or branch above the tree. Pinned readings stay visible when you filter or collapse branches. Uncheck a pin to stop watching it, or use **Clear all** to turn off auto refresh for this tab. Open **MIBs** below the tree to add a local module or update labels. See [SNMP browser controls and MIB sources](tools/invoke-snmpbrowser.md).

### Bandwidth monitor

Green inbound bars fill from the left. Red outbound bars fill from the right. The bars use the interface's link speed when available. Otherwise they use the fastest link speed the device reports, or the interface's observed peak with a 1 kbps floor if the device reports no link speeds. Enable **Log scale** to make lower rates easier to see.

The bandwidth monitor and SNMP interfaces forms start with **v2c** selected. Choose **v1** or **v3** if the device requires it.

Use **+** to open another monitor and **×** to close it. Each tab polls its own device and has its own sort, interface filter, and scale settings. **Download table CSV** exports the displayed rows in their current order, with numeric rates in bits per second.

### SNMP interfaces

Enter the device address and the SNMP version and credentials. The results show each matching interface's name, status, link speed and counters. Set a sample interval to include traffic rates in the snapshot. [SNMP interface reference](tools/get-snmpinterface.md)

### Bandwidth test

The bandwidth test shows each peer's inbound and outbound rates on a shared meter. The center mark indicates an even split. Loss, RTT, jitter, and stream counts update once per second. The live SVG refreshes every three seconds.

Download the SVG and CSV from the results after the test finishes or you click **Stop**. These downloads are available until you start another bandwidth test or close the dashboard server.

To also keep copies on disk, check **Save SVG and CSV to disk** under **More options** before starting the test. The dashboard saves both files in a new folder under the current directory.

See [Bandwidth test](tools/invoke-bandwidthtest.md) for how the test works and how to read its results.

For iperf3, iperf2, and MikroTik btest peers, select a protocol and enter its arguments as described in the [interoperability guide](bandwidth-test-interoperability.md).

### Traceroute

Open **Discover → Traceroute**. Enter a hostname or IP and select **Start trace**. Leave **Rounds** blank to trace until you stop. **Auto** starts with ICMP when available and tries the other protocol after a round misses the destination. **Both** runs ICMP and UDP in parallel. Each protocol starts its next round independently. Separate graphs show the share of probes answered and the minimum, average and maximum round-trip time for each hop.

Under **Direct connections**, enter the other machine's hostname or IP on each side and select **Add peer** using the same port. Expand the key status to compare fingerprints. Once both operators approve, each machine traces the other once. Use **Your name** to change the label shared with approved peers. Every trace runs locally. Check any additional peers under **Request from** before selecting **Start trace**. Start the same trace again to add another peer to its tab. Use **×** to close a finished tab. The requesting machine resolves the name once so everyone traces the same IP. Each peer approves independently. Switch between comparisons using the tabs above the graph. See [peer controls and history](tools/invoke-networktraceroute.md) for details.

**Copy as command** includes every checked peer under **Request from**. For incoming peers, check the assumed port before replaying. PowerShell and the web UI share an identity, so disconnect the existing session before reconnecting from PowerShell.

### Network scan

Use **Network scan** under **Discover** to find hosts that respond to a ping on an IPv4 subnet. Enter a subnet such as `192.168.1.0/24` and select **Scan network**.

Results appear as hosts reply, with their IP addresses and round-trip times. The scan shows MAC addresses from the local neighbor cache when available and looks up hostnames and MAC vendors by default.

Select a column header to sort by that field. Use **Download table CSV** to save the host list in the displayed order. See the [Network scan reference](tools/invoke-networkscan.md) for scan targets and lookup options.

### DNS client

See [DNS client](tools/invoke-dnsquery.md#watch-queries-in-the-web-ui) for using and refreshing query watches.

### WHOIS and RDAP

Enter a domain, IP address, CIDR prefix, or ASN. Open **More options** to choose a protocol or specify a server. The result shows the registration fields the server publishes and the referral chain. Open **Raw response** to read or copy the original fields. See [WHOIS and RDAP](tools/whois.md) for command examples.

### TCP ports

Enter a hostname or IP address and the ports to check. The results show whether each connection opened and how long it took. [TCP port reference](tools/test-tcpport.md)

### TLS certificates

Choose a server connection or a local certificate file. For a server connection, use **Server name** to set SNI when it differs from the connection address. The results show the certificate chain, expiry and trust information. [TLS certificate reference](tools/get-tlscertificate.md)

### MAC vendor

Enter one or more MAC addresses to look up the registered vendors. Enable the online lookup to query a service in addition to the bundled data. [MAC vendor reference](tools/resolve-macvendor.md)

### Subnet calculator

Enter an IPv4 address with a prefix length or mask to see the network and broadcast addresses, usable range and masks. The options below the address let you list networks or hosts. [Subnet calculator reference](tools/invoke-subnetcalculator.md)

### UDP stimulus

Select a local IPv4 address and source port, then set the count and delay. The tool reports how many broadcast packets it sent. [UDP stimulus reference](tools/send-stimulus.md)

### Certificate tools

Under **Utilities**, open **Certificate tools** and choose an input file and an output format.

| Input | Available outputs |
| --- | --- |
| Certificate or bundle | PEM, DER, base64 DER, PKCS#7, or PFX. Add a matching key to include an identity in the PFX. |
| PFX | Public certificates, a PKCS#8 private key, or a PFX with a new passphrase. Repackaging supports one identity and may drop bag attributes such as friendly names. |
| Private key | PKCS#8 PEM or DER, or PFX when you also supply the matching certificate. |

Use PEM or PKCS#7 to export multiple certificates. DER and base64 DER export a single certificate. For a PFX, this is the certificate paired with its private key when one identity is present.

Use [`Convert-Certificate`](tools/convert-certificate.md) to run these file conversions from PowerShell.

When assembling a PFX with a key, the tool requires exactly one matching input certificate. Validation of additional certificates is limited to file parsing.

Private keys can be written with AES-256, AES-128, or no passphrase. Encrypted inputs use PKCS#8. Unencrypted RSA PKCS#1 and EC SEC 1 PEM inputs are also accepted. **Download** creates a new file. Where the browser offers **Save as**, you can select an existing file and confirm replacement in the browser's file picker.

#### Check a PFX or private-key passphrase

Select **Check password**, choose a PFX or private-key file, enter its passphrase, then select **Check**. Leave the passphrase blank to check an empty passphrase. The form clears the passphrase after submission and keeps the selected file. For a PFX, the result shows which parts opened, including the integrity check, any encrypted safe contents, and individual private keys. **Copy as command** gives you the PowerShell command with prompts for the file and passphrase. [Supported formats and result meanings](tools/test-certificatepassword.md)

#### Generate a certificate signing request

In **Certificate tools**, select **Generate CSR**. Enter at least one subject value, then add as many subject fields and alternative names as the request needs. Open **Request extensions and signing options** for key usage, extended key usage, basic constraints, the subject key identifier, the signing digest, and the size of a new RSA key.

To replace a certificate's key, open **Start from existing certificate**. Choose a PEM or DER certificate or CSR file, or enter a TLS endpoint such as `example.org:443`, then select **Fill request form**. Review and edit the copied fields before downloading the CSR and its new key. The form shows any key or digest upgrades.

Choose a **Request template** for TLS web server, TLS client authentication, TLS web server and client, code signing, or S/MIME email. You can edit the key usage, extended key usage, and basic constraints after applying a template. The TLS server templates require a DNS or IP SAN and include each DNS or IP common name in the SANs of the generated request. [Template defaults and PowerShell examples](tools/new-certificaterequest.md)

Choose PEM or DER and either supply an existing RSA or ECDSA private key or generate a new key. The CSR always uses the form values. A generated key is downloaded in a ZIP with the CSR and the PKCS#8 PEM key.

Open **OpenSSL config** or **GnuTLS certtool config** to work with template text. Choose **Load config file**, paste a template, or edit the generated text. A valid template replaces the request details, including clearing fields it omits. The signing key, its passphrases, and the download format are set separately. While the tool checks an edit, signing and config downloads pause. If the edit is invalid, correct the text or select **Restore from form** to return to the last valid settings.

Form edits update both config views. **Save config** downloads the selected format with the current settings. If a format cannot represent a setting, its editor identifies the conflict and disables that download. The template contains public request settings only.

For OpenSSL templates, use `[req]` and a `distinguished_name` section. Set `prompt = no` for literal subject values or use the `_default` entries from a prompt template. Supported subject fields include `CN`, `O`, `OU`, `C`, `ST`, `L`, `emailAddress`, and numeric OIDs. Optional `req_extensions` supports `subjectAltName` (inline or an `@section`), `keyUsage`, `extendedKeyUsage`, `basicConstraints`, and `subjectKeyIdentifier = hash`. Use DNS, IP, email, or URI alternative names. `default_bits` accepts 2048, 3072, or 4096 for a newly generated RSA key, and `default_md` accepts SHA-256, SHA-384, or SHA-512 as `sha256`, `sha384`, or `sha512`. [OpenSSL req](https://docs.openssl.org/3.4/man1/openssl-req/)

For certtool templates, use subject fields `cn`, `organization`, `unit`, `country`, `state`, `locality`, `uid`, or `dc`. Use `dn_oid` for an additional subject field. Alternative names use repeatable `dns_name`, `ip_address`, `email`, and `uri` entries. Bare flags include `signing_key`, `encryption_key`, `tls_www_server`, and `tls_www_client`. CA requests can use `ca`, `path_len`, `cert_signing_key`, and `crl_signing_key`. Custom extended key purposes can use `key_purpose_oid`. [GnuTLS certtool templates](https://gnutls.org/manual/html_node/certtool-Invocation.html)

Certtool templates use the form's default SHA-256 digest and 2048-bit RSA size. Use OpenSSL config for custom signing defaults, unknown subject OIDs, critical alternative names, the subject key identifier, and explicit end-entity basic constraints.

Use literal values in one UTF-8 file of up to 64 KiB. Includes, variable expansion, and challenge passwords are unavailable. Certificate tools require PowerShell 7.1 or later and process files in memory on the loopback dashboard.

### TFTP

Open **TFTP server** under **Servers** and enter a file or folder on the computer running PowerShell or select it with **Browse**. Start the server to see its listening address and recent transfer activity. Use **Stop** to close the UDP listener and cancel active transfers. To serve more than one interface, start a separate server on each address from PowerShell.

On a Linux desktop with polkit, **Start with network access** approves protected UDP ports. TFTP uses your regular account to read and write files. You can also select an unprivileged port or choose port 0.

Open **TFTP client** under **Discover** and enter the server address, UDP port, and remote file path. For **Download**, enter an existing folder or choose one with **Browse** to keep the remote filename. To save under a different name, enter the full destination path including the new filename. If that file already exists, check **Overwrite** to replace it. For **Upload**, use **Browse** to pick the local file on the PowerShell host, then select **Upload**.

**Transfer mode** defaults to `octet` for byte-for-byte transfers. Select `netascii` to save text with the receiving computer's line endings.

Use **Stop** to cancel a running transfer. Transfers can continue after you close the tab. The web UI times out stalled DNS lookups and individual TFTP blocks. Transfers can keep running as long as data continues to move.

See [TFTP](tools/tftp.md) for CLI examples and share settings.

### Syslog server

Choose **Servers → Syslog server**. Leave the address at `127.0.0.1` for local testing or choose the interface that receives logs from your devices. Match the UDP port on both ends. The default is 514.

On Linux desktops with polkit, **Start with network access** appears when the selected port is protected. The web UI receives and saves messages under your regular account. You can use a port at or above the indicated threshold or choose port 0 for an automatically assigned port.

The table shows up to 200 recent messages, fewer for large messages. Select a column heading to sort, then select it again to reverse the order. Messages start newest first. **Filter messages** matches all the words you type across the displayed columns, ignoring case. For example, `router warning` can match a hostname and a severity. Sorting and filtering apply to the live preview only.

**Download** takes a snapshot of all unsaved messages in arrival order, including those from earlier runs, without emptying the buffer. Both downloads and recordings preserve UTC arrival times and original payloads.

Choose **Save log** at any time to write the unsaved buffer to a local `.log` file on the computer running Network Tools. Use the suggested UTC filename or choose an existing Network Tools syslog file and select **Append log**. The listener releases saved messages from the buffer and keeps the live table visible.

During a run, recording continues every five seconds or sooner if the buffer reaches half capacity. Stop and normal web server shutdown flush the final batch. Saving after Stop writes the buffer once. Restarting the listener keeps the unsaved buffer and starts without a recording file selected.

Recording stops if a write fails or would leave less than 1 GiB free. The listener stays active. Unsaved messages remain available within the buffer limit. Choose another file or free space and save again.

The buffer grows on demand up to 1% of total system memory reported to .NET, with a minimum limit of 64 MiB. The limit is fixed when the web UI starts. The UI warns at 87.5% full. When space runs out, the oldest complete messages are evicted.

**Clear log** clears the preview and unsaved messages for all viewers. It resets the saved and evicted counts. The rate limit and dropped count continue unchanged. Clearing the log leaves recording active and does not undo writes already underway. Closing the web server discards unsaved messages.

**Messages per second** sets a rolling 60-second allowance. The rate bar turns yellow at 85% and red at 96%. The dropped count covers this run. Open **?** beside either bar for live counts, including the number of unsaved messages. **Show raw counts** switches both bars from percentages to counts. See [Syslog server](tools/invoke-syslogserver.md) for burst handling and the file format.

### SNMP server (Beta)

Open **Servers → SNMP server (Beta)** to serve host counters or a custom list of OIDs. Choose a local interface address from the dropdown or type an address. The default is `127.0.0.1` on UDP port `161`. On Linux, choose **Start with network access** to use a protected port, or enter a higher port. Choose community access or a v3 user.

Select **Host** or **Custom** above the activity log. Stop the server to switch tabs. In **Custom**, edit individual rows or import JSON. Enable **Serve invalid values (test faults)** to start with encodable values that fail type validation. Enable SET in Custom mode to let clients update and create OIDs in memory. The activity table shows previous and requested values and whether each request succeeded. See [SNMP server (Beta)](tools/invoke-snmpserver.md) for the file format and how to return invalid values.

### DNS server

Open **Servers → DNS server**. Use **+** to create a listener tab with its own address, port, resolution mode, and zone. **Import zone** opens a file in the editor. **Apply changes** updates a running listener, and **Download zone** saves the editor text for reuse. Stop a listener before changing its address or port. Closing its tab stops that listener. [DNS server examples and zone syntax](tools/invoke-dnsserver.md)

### NTP

For NTS checks, **Download missing issuer certificates** lets the operating system retrieve issuers only when selected. The result keeps the certificates sent by the server and the initial chain status separate from validation with issuer downloads enabled. The checkbox clears after each submitted query.

Open **Discover → NTP client** to monitor servers until you press **Stop**. The result shows the combined offset and why each server was selected or rejected. Expand a server to see individual samples. Enter a number in **Reports** to finish after that many reports, or select **SNTP** for a single exchange per server. An empty server list uses the servers from DHCP. [NTP servers from DHCP](tools/ntp.md#servers-from-dhcp)

**NTP control query** reads a device's NTP state, and **NTP broadcast listener** receives broadcast NTP. Open **Servers → NTP server** to serve time. Use **+** to create a server tab with its own address, port, time source, and faults. Faults apply only to the clients listed in **Clients that get faults**. On Linux, choose **Start with network access** to use a protected port, or enter a higher port for local tests. [NTP examples and fault settings](tools/ntp.md)

### Local sockets

Under **Measure**, open **Local sockets** to see which ports are in use on the computer running the web UI and which processes own them. Select **Refresh sockets** to take a snapshot of TCP connections, TCP listeners, and bound UDP sockets. The table shows local and remote endpoints, TCP state, and process details where available.

Use **Filter sockets** to find an address, port, or process in the snapshot. Sort by column, copy individual values, or save the displayed rows with **Download table CSV**. See [Local sockets](tools/get-localsocket.md) for the PowerShell command and field details.

### DHCP client

Select the local adapter and start a session to inspect DHCP offers and lease options. Open a packet in the activity log for its fields and options. The session does not apply the offer to the host's network settings. [DHCP client requirements](tools/invoke-dhcpclient.md#requirements)

On Windows, **Start with network access** approves access for DHCP, traceroute, Discovery and bandwidth packet observation. The approval dialog may name PowerShell. Explicit XDP setup and restart actions also reuse that approval. Use **Release access** to stop runs that use the grant. Closing the web UI server or going two hours without local use ends it automatically.

### Network access on Windows and Linux

Choose **Start with network access** from the tool that needs it. One approval covers the tools in this web UI that need privileged packet access or protected ports. Windows may name PowerShell in its prompt. On Linux, polkit asks for approval and starts helpers for packet access and protected ports under your account. The browser stays on the same page. Declining leaves ordinary modes and other running tools available.

In Linux Discovery, **Start** uses the selected protocols that work with your current permissions. It stays available for mixed selections when at least one protocol can run with ordinary access. Choose **Start with network access** to include protocols that need packet access or protected UDP ports. If every selected protocol needs approval, use **Start with network access** to run the selection.

On Windows, if you select **Use Npcap** in Discovery sender and the installed driver requires administrator access, a selection that includes LLDP or CDP needs approval, even if it also includes MNDP or Ubiquiti Discovery. A selection of only UDP protocols can start with ordinary access.

**Release access** closes captures and protected listeners that use the grant. Bandwidth tests can continue with socket counters. Discovery can continue with ordinary UDP and packet capture that opened without the grant. The grant ends when the web server closes or after two hours without local use. Traces running only for peers do not extend this deadline.

If a Linux helper stops, wait for runs using the grant to finish or stop them before choosing **Restore packet access** or **Restore protected port access**. If another run starts using the grant during approval, try again when it finishes. A Linux web UI needs a desktop polkit agent to request approval. Terminal sudo approval is available to the terminal that requested it.

### DHCP server

Open **Servers → DHCP server**. Each tab has its own local interface, address pool, and network and boot options. Use **+** for another interface, and open a packet to inspect the options the server sent. See [DHCP server](tools/invoke-dhcpserver.md) for setup and custom option syntax.

DHCP client and server tabs share a limit of 16 sessions across the web UI. Closing a tab frees its session slot after the session stops.

### Discovery

Open **Discovery listener** under **Discover** to watch an adapter. Choose **Start with network access** when Ethernet capture or OSPF needs approval. A regular start uses the protocols it can open. The inventory retains sightings across runs until you select **Reset inventory**. See the [discovery guide](tools/discovery.md) for protocol support and capture requirements.

Open **Discovery sender** under **Servers** to advertise the host on one adapter. **Automatic** uses the available protocols, or you can choose them in the checkboxes. **Send early** sends scheduled announcements immediately. Ubiquiti Discovery waits for a probe. Use **Start with network access** when LLDP or CDP needs approval. On Windows, the sender can use XDP or an existing, usable Npcap installation. [Sender setup and CLI examples](tools/discovery.md#advertise-this-host)

## Agent access (Alpha)

An AI agent on the same computer can help you use the web UI through the Network Tools MCP server. Agents can read tools and results, fill in forms for you to review, and stop runs. Only you can start a run.

Agent access is an early alpha. Its tools, commands and connection prompt may change between releases.

### Connect an agent

Select **Connect an agent (Alpha)** at the bottom of the tool menu and paste the prompt into your agent. The prompt asks the agent to add a stdio MCP server named `network-tools` that runs `Start-NetworkToolsMcpBridge`, or to keep the entry it already has. Agents that only support HTTP MCP servers can use `http://127.0.0.1:<port>/mcp` instead.

Stopping the stdio bridge cancels any pending request to the web UI. The bridge skips further connection attempts and sends no reply for that request.

If the agent can't add an MCP server at all, the prompt points it to `Invoke-NetworkToolsMcpClient`, which calls the same tools from PowerShell. Run it without a tool name to list the tools and their arguments.

The bridge starts even when the web UI isn't running. It looks for the web UI on ports 13579 and 17080. When the web UI uses another port, the prompt asks the agent to call the bridge's `connect` tool with that port.

### Forms that an agent fills in

When an agent fills in a form, the web UI opens that tool and shows **Review agent changes before you start** under the form. The start button stays disabled for 3 seconds after each change, and the web server turns down a start for that form in that time, even from another browser window. Fields that the agent didn't set keep their values. Agents can't fill in passwords or pick a file to upload.

### Traceroute and agents

An agent can fill the traceroute form with connected peers for you to review. Pairing, approval and trust settings stay under your control. Agents can read cumulative hop statistics with `get_trace_summary`, page through retained timestamped samples with `get_trace_probes`, or request a PNG or SVG with `get_trace_graph`. Keep the web UI open for graph requests. The PowerShell MCP client returns PNG data as a byte array.

Comparison hop tables show the last latency, standard deviation and latest rejection for each responder. The live table includes probes that have rolled out of the replay window. When replaying an earlier round, the table uses the retained probes through that round.

When you open a serving trace as a comparison, agents can keep using the serving run ID and any pending waits follow the comparison. The run detail, trace summary, wait results and finished event include a failure message when a workspace trace fails.

Stopping a comparison ends its trace requests and leaves the peers connected. A peer can use existing packet access and cannot ask for new approval.

For Windows UDP traceroute, **Start with network access** requests packet capture access in the existing web UI. Choose **Release access** to stop traces using that access. The [network access timeout](#network-access-on-windows-and-linux) also applies to shared traces.

### Agent light and Block agents

The header shows **Agent connected** while an agent has contacted the web UI in the last 90 seconds. Hover over it to see the agent's recent actions.

Turn on **Block agents** to refuse every agent request except stopping runs. Agents can always stop a run, or stop everything at once, so an agent can still help when something needs to stop quickly. While agents are blocked, nothing you do in the web UI is added to the agent event stream.

### Waiting for results

Agents can wait in the background for a run to finish with `Wait-NetworkToolsRun`, which writes the run's final event as one line of JSON and exits. `Watch-NetworkToolsEvent` writes a line for every event until the web UI stops. The MCP server gives the agent the exact commands.

Press Ctrl+C in the waiting or watching terminal to disconnect. The web UI and its runs keep going.

```powershell
Wait-NetworkToolsRun -Port 13579 -Run <ticket or run ID>
Watch-NetworkToolsEvent -Port 13579
```

The instructions for agents are in [`web/agent-skill.md`](../web/agent-skill.md). The web UI also serves them at `/agents/skill.md`.

## Security

The HTTP dashboard binds to IPv4 loopback and executes tools with the permissions of the PowerShell process. Local processes and browser tabs on the web UI's origin can control the same runs. Each DNS server tab opens separate UDP and TCP sockets on the address and port in its form. Clients that can reach those sockets can query the DNS listener. Each NTP server tab opens a UDP socket on its address and port, and any client that can reach it gets time.

The agent endpoints (`/mcp` and the `/agent/` paths) use the same protections as the rest of the web UI. The server listens only on 127.0.0.1 and rejects requests whose Host or Origin header doesn't match the loopback address it is running on. Like the rest of the web UI, the agent endpoints have no authentication. A local process could already control the web UI, so a token wouldn't restrict anything further. Only the web UI page can change **Block agents** or confirm a prefill. **Block agents** controls what agents that use the MCP server can do, but it doesn't stop other local processes.
