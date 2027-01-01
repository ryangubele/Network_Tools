# SNMP browser (Beta)

Open **Discover → SNMP browser (Beta)** in `Start-NetworkToolsWebUI`, enter one device and select **Browse**. For the same tree in a terminal, run the following in PowerShell 7.

```powershell
Invoke-SnmpBrowser router.example.net -Version 2c
Invoke-SnmpBrowser router.example.net -V3 -UserName observer -AuthProtocol SHA256 -AuthPassword (Read-Host -AsSecureString)
```

The browser uses the [SNMP connection options](get-snmpinterface.md#parameters) from `Get-SnmpInterface`. It reads only the objects visible to that user or community. The tree starts at `iso` (`1`) so you can also discover LLDP (`1.0.8802.1.1.2`) and IEEE (`1.3.111`) objects. If the agent rejects the initial GETNEXT at `1.0` or returns no data, the browser retries under `internet` (`1.3.6.1`).

The browser skips unopened subtrees, follows single-child paths to the first fork and displays results as they arrive. When only the internet subtree is visible, **Compact paths** shows `iso.org.dod.internet` as the first row. Turn it off to select intermediate OIDs.

## Controls

| Web | Terminal | Effect |
|---|---|---|
| Select a branch | ↑ ↓ to move, Enter to toggle, → to open, ← to close or move to the parent | Expand or collapse a branch |
| Scroll | Page Up, Page Down, Home, End | Move through loaded rows |
| Compact paths | C | Toggle path compression |
| More | M on the branch | Read up to 64 more children |
| Refresh arrow | R | Read one metric or enumerate a branch again, including its previously loaded subtrees |
| Auto | A | Toggle repeated refresh for the selected branch or metric |
| Pinned readings above the tree | Tab | View pinned readings even when branches are collapsed |
| Auto refresh (s) before starting | + or - during browsing | Adjust the refresh interval |
| Filter field | / then type, Enter to finish | Match visible names, numeric OIDs, types and values, retaining ancestors |
| Type menu | T to cycle, Esc to clear | Filter by SNMP data type |
| Copy icons beside the object | O for numeric | Copy the full symbolic path with the first icon or the numeric OID with the second. Hover to preview each path. |
| Copy beside the value | V | Copy the displayed value |
| Stop | Q or Ctrl+C | Close the session. Stop and Ctrl+C also interrupt a pending read. |

The terminal uses the same full-screen layout as the bandwidth tools. Press **?** for key hints. Use `-NoColor` for plain text. Exiting restores the previous terminal screen.

Automatic refresh defaults to five seconds. Set **Auto refresh (s)** or `-IntervalSeconds` before starting. Watches remain active when collapsed. An ancestor watch covers watched descendants in the same cycle. Filtering makes no SNMP requests. Binary values appear in hexadecimal, and large counters retain all their digits. The terminal needs a clipboard provider for `Set-Clipboard`.

If a read fails, the status shows the affected OID until the next successful response. The last reading stays visible. Hover over the warning in **Read** or beside a pin for details. In the terminal, select a row marked **!**. The warning clears when that object refreshes successfully.

Each read of a branch has a 60-second deadline. Sessions cache up to 4,096 nodes and 4 MiB of value text. Restart to clear the cache.

Use **+** to open up to nine SNMP browser tabs. Each tab has its own connection, tree, watches and filters. **Stop** keeps the latest readings visible. **×** closes that tab and its session. Other windows connected to the same server share the running sessions and watches. Search and type filters stay local to each window.

## Watch an interface

1. Under `iso.org.dod.internet`, expand `mgmt.mib-2 → ifMIB → ifMIBObjects → ifXTable → ifXEntry`. Compact paths may group several of these labels together.
2. Open `ifName` and find the index for the interface. For example, if `ifName.2` reads `ether1`, use index `2` for both counters.
3. Open `ifHCInOctets` and `ifHCOutOctets`. Select **Auto** or press **A** on the matching values. Collapse the tree and follow the pinned readings above it or press **Tab** in the terminal.

These counters show cumulative bytes. For transfer rates, use the [bandwidth monitor](invoke-bandwidthmonitor.md). If the device does not expose 64-bit counters, look for `ifInOctets` and `ifOutOctets` under `mgmt.mib-2 → interfaces → ifTable → ifEntry`.

## MIBs and labels

Common labels work offline. Unresolved arcs stay numeric. The reader extracts named OID assignments from text MIBs and resolves references across files. It does not compile arbitrary ASN.1, interpret every textual convention or load compiled Windows MIB databases.

Open **MIBs** below the web tree to add a text module up to 2 MiB. The module name determines the filename. Adding the same module again replaces your copy. You can also put text files in the following per-user directory and reopen the browser.

- Windows uses `%LOCALAPPDATA%\Network-Tools\mibs`.
- Linux uses `$XDG_DATA_HOME/Network-Tools/mibs`, normally `~/.local/share/Network-Tools/mibs`.

The reader also checks `MIBDIRS`, `~/.snmp/mibs`, [Windows SNMP files](https://learn.microsoft.com/en-us/windows/win32/snmp/the-snmp-management-information-base-mib-) in System32 and System32\wbem\snmp, and common Linux locations under `/usr/share/snmp/mibs`, `/usr/local/share/snmp/mibs` and `/var/lib/snmp/mibs`.

## Update-SnmpMib

Use **Update MIBs** or run `Update-SnmpMib` to download [IANA-maintained modules](https://www.iana.org/assignments/mib-modules) and selected [Net-SNMP MIBs](https://github.com/net-snmp/net-snmp/tree/master/mibs) into the per-user `registry` subdirectory. The web tree reloads labels when the update finishes. Reopen a running terminal browser to pick up file changes.

To include vendor labels, select **Include LibreNMS vendor MIBs** for that update or explicitly run the following command.

```powershell
Update-SnmpMib -IncludeVendorMibs
```

This downloads the full [LibreNMS project ZIP](https://github.com/librenms/librenms/tree/master/mibs) from GitHub. Its vendor directories contain over 4,700 files, roughly 400 MiB uncompressed. The updater temporarily needs space for the download and the new cache. It keeps the original module contents and an enterprise OID index in a per-user `librenms.zip`.

Network Tools does not bundle the collection. You are responsible for reviewing and complying with the [license terms for each vendor's files](https://docs.librenms.org/General/Credits/). Standard updates leave the vendor cache and your own MIBs in place. Refreshing device readings never downloads MIBs.
