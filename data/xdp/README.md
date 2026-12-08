# Microsoft XDP runtime

`microsoft-xdp-runtime-x64-1.4.0.zip` is the unmodified Microsoft.XDP-for-Windows.Runtime.x64 1.4.0 NuGet package. Its SHA-256 is `F78F091C3EDA1D17D2BF4F7E0DDC593FBEA1DAAC6A53CA69DE2F1854E8070D23`. The archive includes Microsoft's original NuGet metadata and signature. [NuGet package](https://www.nuget.org/packages/Microsoft.XDP-for-Windows.Runtime.x64/1.4.0)

Microsoft Corporation distributes the runtime under the MIT license. The accompanying `LICENSE.txt` comes from the upstream v1.4.0 tag. [Microsoft XDP license](https://github.com/microsoft/xdp-for-windows/blob/v1.4.0/LICENSE)

`Install-NetworkToolsXdp` verifies the archive checksum and stages the original `xdp.inf`, `xdp.cat`, `xdp.sys`, and `xdpapi.dll` from `runtime/native`. It checks the Microsoft driver catalog signature before invoking Windows network configuration.
