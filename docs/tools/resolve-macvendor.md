# Resolve-MacVendor

Normalizes MAC addresses and maps their OUI prefix to a likely hardware vendor.

Lookups use the local map in `data/oui-map.csv`, which contains IEEE MA-L, MA-M, and MA-S assignments; the longest matching prefix wins. You can supply your own CSV with `Prefix` and `Vendor` columns, and optionally fall back to an online API when no local match is found.

## Parameters

| Parameter | Type | Default | Description |
|---|---|---|---|
| `-MacAddress` (aliases `MAC`, `Address`) | string[] | required, position 0 | One or more MAC addresses, with colons, hyphens, or dots. Accepts pipeline input. |
| `-OuiMapPath` | string | `data/oui-map.csv` | Path to a CSV with `Prefix` and `Vendor` columns. |
| `-UseOnlineApi` | switch | | Query the online API for OUIs with no local match. |
| `-ApiBaseUri` | string | `https://api.macvendors.com` | Base URI for online lookups. |

## Output

One object per address with `InputMac`, `NormalizedMac`, `OuiPrefix`, `Vendor`, and `Source`. `Source` is `FileMap` (bundled map), `CustomMap` (`-OuiMapPath`), `OnlineApi`, or `None` (vendor `Unknown`).

## Examples

```powershell
Resolve-MacVendor -MacAddress 00-50-56-11-22-33
```

With the online API fallback:

```powershell
Resolve-MacVendor -MacAddress AA-BB-CC-11-22-33 -UseOnlineApi
```

From the pipeline:

```powershell
'00-50-56-11-22-33','AA:BB:CC:00:11:22' | Resolve-MacVendor
```

To refresh the bundled map from the IEEE registries, see [Contributing](../contributing.md#maintenance-scripts).

Back to [Overview](../overview.md#commands).
