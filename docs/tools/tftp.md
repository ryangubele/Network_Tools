# TFTP

`Start-TftpServer` serves a local file or folder. `Invoke-TftpClient` uploads or downloads a file by remote path.

## Share a file or folder

```powershell
Start-TftpServer ./firmware.bin -Port 6969
Start-TftpServer ./images -LocalAddress 192.0.2.10
Start-TftpServer ./backups -LocalAddress 192.0.2.10 -AllowWrite
```

The first command serves `firmware.bin` by name. A folder share serves its files by relative path, such as `switches/firmware.bin`. `-AllowWrite` permits uploads to existing folders within the share and preserves existing files. Use a share directory managed by trusted local users. Press Ctrl+C to stop the server.

When connecting to `Start-TftpServer` with another client, select binary (`octet`) mode.

The server binds `127.0.0.1` by default. Specify one local interface address for other devices to reach it. To serve multiple interfaces, start a server on each address. UDP port `69` is the default request port and can require elevated privileges on Linux. Use `-Port 0` to have the OS choose a port. The listening record shows the actual port. TFTP uses a separate UDP port for each transfer.

If the UDP port is already in use, stop the other listener or choose a different port. If Linux denies a bind on a protected port, start PowerShell with `sudo` or choose an unprivileged port. For example, use `-Port 6969` and configure the TFTP client to connect to that port.

## Transfer one file

```powershell
Invoke-TftpClient 192.0.2.10 get switches/firmware.bin ./router.bin
Invoke-TftpClient 192.0.2.10 put ./router.cfg backups/router.cfg
Invoke-TftpClient 127.0.0.1 get firmware.bin -Port 6969
```

Omit the destination to use the source basename. `get` also accepts an existing local directory as its destination. Use `-Force` to replace an existing local download while keeping its access permissions. The command returns the transferred byte count and both filenames. Press Ctrl+C to cancel an active transfer.

Both commands default to a one-second block timeout and four retries. Set `-TimeoutMs` and `-Retries` to change them.

## Use the interactive client

Start `Invoke-TftpClient` with an optional server and port. At the prompt, enter `connect HOST [PORT]`, `get REMOTE [LOCAL]`, `put LOCAL [REMOTE]`, `status`, `help`, or `quit`. Quote paths containing spaces.

```text
tftp: connect 127.0.0.1 6969
tftp [127.0.0.1:6969]: get "router image.bin" "lab image.bin"
tftp [127.0.0.1:6969]: quit
```

The web UI has separate **TFTP server** and **TFTP client** pages. See [Web UI](../web-ui.md#tftp).
