# Send-Stimulus

Alias: `Send-InterfaceStimulus`

Sends UDP broadcast frames from a specific local interface and optional source port. Use it to generate deterministic traffic for switch port tests, capture validation, and basic path stimulation in lab or field networks.

Each frame carries the ASCII payload `STIMULUS` and is sent to `255.255.255.255`, UDP port 9 (discard).

## Parameters

| Parameter | Type | Default | Description |
|---|---|---|---|
| `-InterfaceIP` | string | required | IPv4 address of the local interface to bind. Use four decimal octets without leading zeros. |
| `-LocalPort` | int (0–65535) | `0` | Local UDP source port. `0` lets the OS pick an ephemeral port. |
| `-Count` | int (1–1000000) | `100` | Number of frames to send. |
| `-DelayMs` | int (0–60000) | `50` | Delay in milliseconds between frames. |

## Output

One object with `InterfaceIP`, `LocalPort`, `Count`, `Target`, `Port`, and `PayloadSize`. Use `-Verbose` to see each frame as it is sent.

## Examples

```powershell
Send-Stimulus -InterfaceIP 192.168.1.10 -LocalPort 40000 -Count 25 -DelayMs 10
```

Back to [Overview](../overview.md#commands).
