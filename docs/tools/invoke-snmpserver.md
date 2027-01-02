# SNMP server (Beta)

`Invoke-SnmpServer` runs a temporary SNMP agent. It answers **Get** and **GetNext** in v1, v2c and v3, plus **GetBulk** in v2c and v3. Host data is read-only. Custom mode can also accept **Set** requests. Press Ctrl+C to close the listener.

## Query this computer

```powershell
Invoke-SnmpServer
```

The default is **Host** mode on UDP `127.0.0.1:161` with community `public`. The first output row shows the listening endpoint and OID count. Subsequent rows show the client endpoint, operation, version, first OID and number of requested bindings. Use `-Port 0` to let the OS pick a free port.

On Linux, binding UDP 161 may require network access approval. The web UI offers **Start with network access** when desktop authorization is available. The helper binds the socket and hands it back to the server in the regular session. In a terminal, use `Start-NetworkToolsElevation`. You can also choose a permitted port such as `-Port 1161` and use the same port on the client.

Try one of these in a second PowerShell window.

```powershell
Get-SnmpInterface 127.0.0.1 -Port 161
Invoke-BwMon 127.0.0.1 -Port 161
```

Host mode refreshes on demand, at most once a second. It reports the OS (`sysDescr.0`), agent uptime in hundredths of a second (`sysUpTime.0`), host name (`sysName.0`) and interface count (`ifNumber.0`). Interface rows include index, description, name, type, link state and, when available, speed, byte counters, errors and discards. SNMPv1 skips Counter64 entries.

For a device on a lab network, specify a local interface address with `-ListenAddress`. Use `-Port 161` if the client requires the standard port and your account can bind it. For v1/v2c, set the same case-sensitive `-Community` on both ends. **Use a trusted test network.** Anyone who can reach the listener and knows the community can read the selected data. Communities travel in clear text.

## Use SNMPv3

Supply `-UserName` to run a v3-only listener. It accepts a single user, security level and context using the [User-based Security Model (USM)](https://www.rfc-editor.org/rfc/rfc3414.html#section-3.2). With just a username the listener uses noAuthNoPriv. Adding `-AuthPassword` selects authNoPriv. Adding both passwords selects authPriv.

```powershell
$credentials = @{
    UserName = 'lab'
    AuthProtocol = 'SHA256'
    AuthPassword = Read-Host 'Authentication password' -AsSecureString
    PrivProtocol = 'AES'
    PrivPassword = Read-Host 'Privacy password' -AsSecureString
}
Invoke-SnmpServer @credentials -Context 'rack'
```

Use matching settings on your manager. The CLI defaults to SHA and AES when the corresponding passwords are supplied. The Web UI initially selects SHA256 and AES for v3. Both passwords must have at least eight characters. The default context is empty. The server uses the same USM algorithms as [Get-SnmpInterface](get-snmpinterface.md). Each start creates a new engine ID, so reopen the manager session after a restart.

## Accept SET requests

Writes are off by default. Use `-AllowWrite` in **Custom** mode to let a manager create and update OIDs. Start with an empty table or provide records as usual.

```powershell
Invoke-SnmpServer -Mode Custom -AllowWrite @credentials
# Or start with a file
Invoke-SnmpServer -Path ./lab.json -AllowWrite @credentials
```

Send a SET from a manager to a new OID such as `1.3.6.1.4.1.32473.1.0`, with type Integer and value 10. Send another with value 20. Both the CLI and Web UI log each OID, sender, type, previous value, requested value and result. A subsequent GET returns 20. Walks include newly created OIDs in numeric order.

The log shows a single space as `0x20`, the literal text `0x20` as `"0x20"`, and an empty string as `""`.

- Existing OIDs keep their types. Each request must name each OID at most once. If one binding fails, the entire [SET request](https://www.rfc-editor.org/rfc/rfc3416.html#section-4.2.5) is rejected. The log shows the requested values even for rejected writes.
- SET accepts ordinary typed values. Use initial custom records with `-AllowFaults` for deliberately invalid values. Null and exception types cannot be written. SNMPv1 cannot write Counter64.
- Changes exist only in memory. Stopping the listener discards them. The input file, Web UI editor and downloaded configuration stay unchanged. A run can add up to 10,000 names and grow the encoded table by up to 8 MiB.
- Use authenticated, encrypted v3 for remote testing. With community access, the same community grants read and write access when writes are enabled. The default is `public`. Keep secrets out of OID values because activity is visible to anyone using the local dashboard. Long values are abbreviated and binary data may appear in hex.

## Supply test values

Providing `-Object`, `-Path` or `-OidJson` selects **Custom** mode and replaces the entire host table. Include the instance suffix, such as `.0` for a scalar. The server sorts records by numeric OID for walks.

```powershell
Invoke-SnmpServer -AllowFaults -Object @(
    @{ Oid = '1.3.6.1.2.1.1.5.0'; Type = 'OctetString'; Value = 'lab-switch' }
    @{ Oid = '1.3.6.1.2.1.1.3.0'; Type = 'TimeTicks'; Value = -1 }
)
```

The second record deliberately returns a negative unsigned value. By default, an invalid typed value blocks startup. With `-AllowFaults`, the server warns at startup and keeps the signed integer bytes. A manager may display an unexpected value, reject the response or time out. Check the activity log to see whether the server answered.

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
Invoke-SnmpServer -Path ./lab.json -AllowFaults
# Or pass the same array as text
Invoke-SnmpServer -OidJson (Get-Content -LiteralPath ./lab.json -Raw -Encoding utf8) -AllowFaults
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

Validation checks each value against its supplied type. OID names are checked for valid syntax without looking them up in a MIB. With `-AllowFaults`, out-of-range decimal integers retain their full value. When text cannot be parsed as the requested type, the server sends its UTF-8 bytes under that type's tag. A client may interpret those bytes as a valid but different value.

Use `Hex` to control the exact content bytes. The server supplies the tag and length. Use pairs of hex digits with optional whitespace. An empty string supplies zero bytes. The three-byte IP address in the example above requires `-AllowFaults`. Valid content bytes work in either mode.

The server requires unique, encodable OID names and known types. It rejects malformed JSON, incomplete hex pairs and records too large for a response. Each record allows up to 7,500 characters of `Value` or 22,500 characters of `Hex`, with a 7,800-byte limit on the encoded name and value together. Requests are limited to 8,192 bytes and 64 bindings. Large bulk replies stop early. An oversized Get or GetNext returns `tooBig`.

## Web UI

Open **Servers → SNMP server (Beta)**. Select **1/2c** for community access or **3** for USM. Choose **Host**, or choose **Custom** and edit the sample row. Use **Add OID** for more rows, **Edit JSON** for exact bytes, or **Import JSON** for a file up to 1 MiB. **Download** saves the current records without the community or listener settings. The Web UI accepts requests up to 1,600,000 bytes including JSON escaping. Use the CLI for larger lists.

Enable **Serve invalid values (test faults)** to use encodable values that fail type validation. The activity log records when faults mode is on. Enable **Allow SET to update and create OIDs** for a writable test. To start empty, choose **Edit JSON** and enter `[]`. Select **Start server** and check the listening address and warnings. You can switch tools while it runs. Stop and restart the server to apply edits.
