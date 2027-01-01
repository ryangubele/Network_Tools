# TFTP

`Start-TftpServer` serves a local file or folder. `Invoke-TftpClient` uploads or downloads a file by remote path.

## Share a file or folder

```powershell
Start-TftpServer ./firmware.bin -Port 6969
Start-TftpServer ./images -LocalAddress 192.0.2.10
Start-TftpServer ./backups -LocalAddress 192.0.2.10 -AllowWrite
```

The first command serves `firmware.bin` by name. A folder share serves its files by relative path, such as `switches/firmware.bin`. `-AllowWrite` permits uploads to existing folders within the share and preserves existing files. The [folders that hold the module and its cache](../setup.md#where-files-are-saved) never accept uploads, even inside a share. Use a share directory managed by trusted local users. Press Ctrl+C to stop the server.

The client chooses the mode for each transfer. The server accepts `octet` for binary files and `netascii` for ASCII text.

The server binds `127.0.0.1` by default. Specify one local interface address for other devices to reach it. To serve multiple interfaces, start a server on each address. UDP port `69` is the default request port and can require elevated privileges on Linux. Use `-Port 0` to have the OS choose a port. The listening record shows the actual port. TFTP uses a separate UDP port for each transfer.

If the UDP port is already in use, stop the other listener or choose a different port. For a protected port on Linux, choose **Start with network access** in the web UI or use `Start-NetworkToolsElevation` in the terminal. For a regular start, use a port such as `-Port 6969` and configure the TFTP client to connect to that port.

## Transfer one file

```powershell
Invoke-TftpClient 192.0.2.10 get switches/firmware.bin ./router.bin
Invoke-TftpClient 192.0.2.10 put ./router.cfg backups/router.cfg -Mode netascii
Invoke-TftpClient 127.0.0.1 get firmware.bin -Port 6969
```

Omit the destination to use the source basename. `get` also accepts an existing local directory as its destination. Use `-Force` to replace an existing local download while keeping its access permissions. Press Ctrl+C to cancel an active transfer.

`octet` is the default and preserves every byte. Use `-Mode netascii` for ASCII text such as a router configuration file. The receiving computer saves line endings in its usual format and preserves standalone carriage returns. The file keeps its character encoding.

If the sender transmits an invalid carriage return sequence, the netascii transfer fails and the receiver discards the partial file. The byte count shows how much data was transferred and can differ from the saved file size. See [the TFTP specification](https://www.rfc-editor.org/rfc/rfc1350.html) and [the netascii line-ending rules](https://www.rfc-editor.org/rfc/rfc854.html#page-11).

Both commands default to a one-second block timeout and four retries. Set `-TimeoutMs` and `-Retries` to change them.

Use four decimal octets without leading zeros for IPv4 bind and server addresses. IPv6 accepts a local interface name or numeric scope ID.

## Use the interactive client

Start `Invoke-TftpClient` with an optional server, port, and initial `-Mode`. At the prompt, enter `connect HOST [PORT]`, `get REMOTE [LOCAL]`, `put LOCAL [REMOTE]`, `mode [octet|netascii]`, `status`, `help`, or `quit`. Enter `mode` by itself to show the current mode. Quote paths containing spaces.

```text
tftp: connect 127.0.0.1 6969
tftp [127.0.0.1:6969]: mode netascii
tftp [127.0.0.1:6969]: get "router config.txt" "lab config.txt"
tftp [127.0.0.1:6969]: quit
```

The web UI has separate **TFTP server** and **TFTP client** pages. See [Web UI](../web-ui.md#tftp).
