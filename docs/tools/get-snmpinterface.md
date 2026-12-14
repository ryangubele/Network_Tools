# Get-SnmpInterface

Reads interface inventory and traffic, error, and discard counters from a device over SNMP. Intended for scripts; for a live view, use [Invoke-BandwidthMonitor](invoke-bandwidthmonitor.md).

It walks IF-MIB (`ifTable`/`ifXTable`) and returns one object per interface whose octet counters are readable: name, alias, speed, admin/oper status, and the raw in/out octet, error, and discard counters. 64-bit `ifHC*` counters are used when the agent provides them.

With `-SampleSeconds`, the counters are read twice and the result also includes bit rates, utilization, and the errors and discards that occurred during the sample window.

## Parameters

| Parameter | Type | Default | Description |
|---|---|---|---|
| `-ComputerName` (aliases `Host`, `IPAddress`, `Target`) | string | required, position 0 | SNMP agent hostname or IP address. Enter IPv4 as four decimal octets without leading zeros. Accepts pipeline input. |
| `-Community` | string | `public`, position 1 | Community string for v1/v2c. |
| `-Version` | `1`, `2`, `2c`, `3` | `2c`, or `3` when `-UserName` is given | SNMP version. `-V1`, `-V2c`, and `-V3` are shorthands. |
| `-UserName` | string | | SNMPv3 USM user name. |
| `-AuthProtocol` | `MD5`, `SHA`, `SHA1`, `SHA256`, `SHA384`, `SHA512` | `SHA` when `-AuthPassword` is set | SNMPv3 authentication protocol. |
| `-AuthPassword` | string or SecureString | | SNMPv3 authentication password. |
| `-PrivProtocol` | `DES`, `AES`, `AES128`, `AES192`, `AES256`, `AES192C`, `AES256C` | `AES` when `-PrivPassword` is set | SNMPv3 privacy protocol. |
| `-PrivPassword` | string or SecureString | | SNMPv3 privacy password. |
| `-Context` | string | empty | SNMPv3 context name, for example a VLAN or VRF context on some platforms. |
| `-Interface` | string[] | | Only return interfaces whose index, name, description, or alias matches. Wildcards allowed. |
| `-SampleSeconds` | double (0–3600) | `0` | Read counters twice this many seconds apart and include rates and deltas. |
| `-Port` | int | `161` | Agent UDP port. |
| `-TimeoutMs` | int (100–60000) | `2000` | Timeout per request. |
| `-Retries` | int (0–10) | `2` | Retries per request. |

SNMPv3 options, supported algorithms, and reply validation are described in [SNMP version 3](invoke-bandwidthmonitor.md#snmp-version-3); they apply to both SNMP commands.

## Examples

Find ports that are taking errors:

```powershell
Get-SnmpInterface 10.0.0.1 -Community public | Where-Object { $_.InErrors -gt 0 -or $_.OutErrors -gt 0 }
```

Sample rates and error deltas over 10 seconds:

```powershell
Get-SnmpInterface 10.0.0.1 -Community public -SampleSeconds 10 | Sort-Object InBitsPerSec -Descending
```

SNMPv3 authPriv (SHA/AES), sampled over 5 seconds:

```powershell
Get-SnmpInterface core1 -V3 -UserName monitor -AuthPassword $auth -PrivPassword $priv -SampleSeconds 5
```

Back to [Overview](../overview.md#commands).
