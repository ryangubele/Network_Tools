# SNMP server

`Invoke-SnmpServer` runs a temporary, read-only SNMP agent. It answers **Get** and **GetNext** in v1 and v2c, plus **GetBulk** in v2c. It ignores SET requests, other communities and SNMPv3. Press Ctrl+C to close the listener.

## Query this computer

```powershell
Invoke-SnmpServer
```

The default is **Host** mode on UDP `127.0.0.1:1161` with community `public`. The first output row shows the listening endpoint and OID count. Subsequent rows show the client endpoint, operation, version, first OID and number of requested bindings. Use `-Port 0` to let the OS pick a free port.

Try one of these in a second PowerShell window.

```powershell
Get-SnmpInterface 127.0.0.1 -Port 1161
Invoke-BwMon 127.0.0.1 -Port 1161
```

Host mode refreshes on demand, at most once a second. It reports the OS (`sysDescr.0`), agent uptime in hundredths of a second (`sysUpTime.0`), host name (`sysName.0`) and interface count (`ifNumber.0`). Interface rows include index, description, name, type, link state and, when available, speed, byte counters, errors and discards. SNMPv1 skips Counter64 entries.

For a device on a lab network, specify a local interface address with `-ListenAddress`. Use `-Port 161` if the client requires the standard port and your account can bind it. Set the same case-sensitive `-Community` on both ends. **Use a trusted test network.** Anyone who can reach the listener and knows the community can read the selected data. Communities travel in clear text.

## Supply test values

Providing `-Object`, `-Path` or `-OidJson` selects **Custom** mode and replaces the entire host table. Include the instance suffix, such as `.0` for a scalar. The server sorts records by numeric OID for walks.

```powershell
Invoke-SnmpServer -Object @(
    @{ Oid = '1.3.6.1.2.1.1.5.0'; Type = 'OctetString'; Value = 'lab-switch' }
    @{ Oid = '1.3.6.1.2.1.1.3.0'; Type = 'TimeTicks'; Value = -1 }
)
```

The second record deliberately returns a negative unsigned value. The server warns at startup and keeps the signed integer bytes. A manager may display an unexpected value, reject the response or time out. Check the activity log to see whether the server answered.

## JSON file format

Save a UTF-8 JSON array as `lab.json`. Each object has an `Oid`, a `Type` and either `Value` or `Hex`. Use strings for large numbers to preserve precision in editors. Numbers are also accepted for `Value`.

```json
[
  {"Oid":"1.3.6.1.2.1.1.5.0", "Type":"OctetString", "Value":"lab-switch"},
  {"Oid":"1.3.6.1.2.1.2.1.0", "Type":"Integer", "Value":1},
  {"Oid":"1.3.6.1.2.1.31.1.1.1.6.1", "Type":"Counter64", "Value":"18446744073709551615"},
  {"Oid":"1.3.6.1.4.1.32473.1.0", "Type":"IpAddress", "Hex":"C0 00 02"}
]
```

```powershell
Invoke-SnmpServer -Path ./lab.json
# Or pass the same array as text
Invoke-SnmpServer -OidJson (Get-Content -LiteralPath ./lab.json -Raw -Encoding utf8)
```

| Type | Value |
|---|---|
| `Integer` | Signed 32-bit decimal integer |
| `Counter32`, `Gauge32`, `TimeTicks` | Unsigned 32-bit decimal integer |
| `Counter64` | Unsigned 64-bit decimal integer |
| `OctetString`, `Opaque` | UTF-8 text |
| `IpAddress` | Dotted-decimal IPv4 address |
| `ObjectIdentifier` | Numeric OID |
| `Null`, `NoSuchObject`, `NoSuchInstance`, `EndOfMibView` | Omit `Value` or supply an empty string |

Warnings check the supplied type and value. They do not check an OID against a MIB. Out-of-range decimal integers retain their full value. For text the server cannot parse as the requested type, it sends the UTF-8 bytes under that type's tag. A client may interpret those bytes as a valid but different value.

Use `Hex` to control the exact content bytes. The last example sends a three-byte IP address. The server always warns for `Hex` and supplies the tag and length itself. Use pairs of hex digits with optional whitespace. An empty string supplies zero bytes.

The server requires unique, encodable OID names and known types. It rejects malformed JSON, incomplete hex pairs and records too large for a response. Each record allows up to 7,500 characters of `Value` or 22,500 characters of `Hex`, with a 7,800-byte limit on the encoded name and value together. Requests are limited to 8,192 bytes and 64 bindings. Large bulk replies stop early. An oversized Get or GetNext returns `tooBig`.

## Web UI

Open **Servers ? SNMP**. Choose **Host**, or choose **Custom** and edit the sample row. Use **Add OID** for more rows, **Edit JSON** for exact bytes, or **Import JSON** for a file up to 1 MiB. **Download** saves the current records without the community or listener settings. The Web UI accepts requests up to 1,600,000 bytes including JSON escaping. Use the CLI for larger lists.

Select **Start server** and check the listening address and warnings. You can switch tools while it runs. Stop and restart the server to apply edits.
