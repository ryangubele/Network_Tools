# Convert-FromCidr

Converts IPv4 CIDR notation into a dotted-decimal subnet mask.

## Parameters

| Parameter | Type | Default | Description |
|---|---|---|---|
| `-Cidr` (alias `InputObject`) | string | required, position 0 | IPv4 address and prefix, such as `192.168.10.0/24`. Prefix 0–32. Accepts pipeline input. |

## Output

One object with `IPAddress`, `PrefixLength`, and `SubnetMask`.

## Examples

```powershell
Convert-FromCidr -Cidr 192.168.10.0/24
```

```powershell
'10.10.0.0/16', '172.16.0.0/12' | Convert-FromCidr
```

Back to [Overview](../overview.md#commands).
