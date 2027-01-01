function ConvertTo-NetworkScanIPv4Number {
    param ([System.Net.IPAddress]$Address)

    if ($Address.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
        throw "Network scan supports IPv4 targets and subnet masks. '$Address' is an IPv6 address."
    }

    $bytes = $Address.GetAddressBytes()
    if ([BitConverter]::IsLittleEndian) {
        [Array]::Reverse($bytes)
    }
    [BitConverter]::ToUInt32($bytes, 0)
}

function ConvertTo-NetworkScanIPv4Mask {
    param ([int]$PrefixLength)

    $allBits = [long][uint32]::MaxValue
    [uint32](($allBits -shl (32 - $PrefixLength)) -band $allBits)
}

function Get-NetworkScanHostRange {
    param (
        [uint32]$Address,
        [uint32]$Mask,
        [switch]$IncludeEndpoints
    )

    $network = [long]($Address -band $Mask)
    $broadcast = $network -bor (-bnot $Mask)
    if ($IncludeEndpoints) {
        [pscustomobject]@{ First = $network; Last = $broadcast }
    }
    elseif ($broadcast -gt ($network + 1)) {
        [pscustomobject]@{ First = $network + 1; Last = $broadcast - 1 }
    }
}

function Get-NetworkScanTargetRange {
    param ([string]$Target)

    $isCidr = $Target.Contains('/')
    $ipStr, $suffix = if ($isCidr) {
        $Target -split '/', 2
    }
    else {
        $Target.Trim() -split '\s+|,', 2
    }
    $ipInt = ConvertTo-NetworkScanIPv4Number (ConvertTo-NetworkInput $ipStr '-Target address' -NoScope)
    if ($isCidr -or $null -eq $suffix) {
        $prefix = 32
        if ($isCidr -and (![int]::TryParse($suffix, [ref]$prefix) -or $prefix -lt 0 -or $prefix -gt 32)) {
            throw "Invalid IPv4 prefix length in '$Target'. Use a value from 0 to 32."
        }
        $mask = ConvertTo-NetworkScanIPv4Mask $prefix
    }
    else {
        $mask = ConvertTo-NetworkScanIPv4Number (ConvertTo-NetworkInput $suffix.Trim() '-Target subnet mask' -NoScope)
        $prefix = Get-SubnetMaskPrefixLength (ConvertFrom-SubnetIPv4Number $mask)
    }
    Get-NetworkScanHostRange -Address $ipInt -Mask $mask -IncludeEndpoints:($prefix -ge 31)
}

function Get-NetworkScanInterface {
    [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()
}

function Get-NetworkScanAttachedRange {
    param ([hashtable]$Limits)
    $limited = $false
    $attached = @(
        foreach ($adapter in Get-NetworkScanInterface) {
            if (!(Test-NetworkAdapterUp $adapter) -or $adapter.NetworkInterfaceType -eq 'Loopback') { continue }
            $broadcastLink = $adapter.NetworkInterfaceType -in @(
                'Ethernet', 'Ethernet3Megabit', 'FastEthernetT', 'FastEthernetFx', 'GigabitEthernet', 'Wireless80211'
            )
            foreach ($unicast in $adapter.GetIPProperties().UnicastAddresses) {
                $address = $unicast.Address
                $prefix = Get-NetworkAddressPrefixLength $unicast
                if ($address.AddressFamily -ne 'InterNetwork' -or $prefix -lt 1 -or $prefix -gt 32 -or ($prefix -eq 32 -and $broadcastLink) -or
                    [System.Net.IPAddress]::IsLoopback($address)) { continue }

                $number = ConvertTo-NetworkScanIPv4Number $address
                if ($number -lt 0x01000000 -or $number -ge (224L -shl 24)) { continue }
                $mask = ConvertTo-NetworkScanIPv4Mask $prefix
                $range = Get-NetworkScanHostRange -Address $number -Mask $mask -IncludeEndpoints:(!$broadcastLink -or $prefix -eq 31)
                if ($prefix -lt 22) {
                    $limited = $true
                    $window = Get-NetworkScanHostRange -Address $number -Mask (ConvertTo-NetworkScanIPv4Mask 22) -IncludeEndpoints
                    $range.First = [Math]::Max($range.First, $window.First)
                    $range.Last = [Math]::Min($range.Last, $window.Last)
                }
                $range
            }
        }
    )
    $remaining = 4096L
    $last = -1L
    $combinedLimited = $false
    foreach ($range in ($attached | Sort-Object First)) {
        $first = [Math]::Max([long]$range.First, $last + 1)
        if ($first -gt $range.Last) { continue }

        $count = [Math]::Min($remaining, $range.Last - $first + 1)
        if (!$count) {
            $combinedLimited = $true
            break
        }

        $last = $first + $count - 1
        [pscustomobject]@{ First = $first; Last = $last }
        $remaining -= $count
        if ($last -lt $range.Last) {
            $combinedLimited = $true
            break
        }
    }

    if ($null -ne $Limits) {
        $Limits.PrefixCapped = $limited
        $Limits.TotalCapped = $combinedLimited
        return
    }
    $warnings = @(
        if ($limited) { 'Automatic scan limited larger attached IPv4 subnets to /22.' }
        if ($combinedLimited) { 'Automatic scan limited the combined target list to 4,096 unique IPv4 addresses.' }
    )
    if ($warnings.Count) { Write-Warning (($warnings -join ' ') + ' Enter an explicit target to scan a larger subnet.') }
}

function Get-NetworkScanAddressBatch {
    param ([object[]]$Ranges, [Threading.CancellationToken]$StopToken = [Threading.CancellationToken]::None)

    # Feed several waves to the rolling probe pool while bounding the retry list.
    $batchSize = 10240
    $batch = [System.Collections.Generic.List[string]]::new($batchSize)
    foreach ($range in $Ranges) {
        for ($i = [long]$range.First; $i -le $range.Last; $i++) {
            if ($StopToken.IsCancellationRequested) { return }
            $bytes = [BitConverter]::GetBytes([uint32]$i)
            if ([BitConverter]::IsLittleEndian) {
                [Array]::Reverse($bytes)
            }
            $batch.Add([System.Net.IPAddress]::new($bytes).IPAddressToString)
            if ($batch.Count -eq $batchSize) {
                ,$batch.ToArray()
                $batch.Clear()
            }
        }
    }
    if ($batch.Count) { ,$batch.ToArray() }
}


function Stop-NetworkScanWorker {
    param ([hashtable]$Worker)

    $process = $Worker.Process
    if (!$process) { return }
    try {
        if (!$process.HasExited) { $process.StandardInput.Close() }
        if (!$process.WaitForExit(500)) {
            $process.Kill($true)
            if (!$process.WaitForExit(3000)) { throw 'The IPv4 probe worker did not exit after termination.' }
        }
    }
    finally {
        $process.Dispose()
        $Worker.Process = $null
    }
}

$script:NetworkScanWorkerCode = @'
using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;

namespace NetworkTools
{
    public sealed class IPv4ProbeWorker : IDisposable
    {
        private readonly Ping[] pool = new Ping[1024];
        private readonly bool useLinuxEchoSocket;

        public IPv4ProbeWorker()
        {
            if (!RuntimeInformation.IsOSPlatform(OSPlatform.Linux)) return;

            try
            {
                using var raw = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.Icmp);
            }
            catch (SocketException)
            {
                try
                {
                    using var echo = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Icmp);
                    useLinuxEchoSocket = true;
                }
                catch (SocketException error)
                {
                    throw new InvalidOperationException("Linux ICMP sockets are unavailable. Choose Start with network access or run Start-NetworkToolsElevation.", error);
                }
            }
        }

        private static async Task<long?> ProbeLinuxEchoSocket(IPAddress address, int timeoutMs)
        {
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Icmp);
            using var timeout = new CancellationTokenSource(timeoutMs);
            // Closing the socket also cancels pending receives on .NET Core 3.1.
            using var cancellation = timeout.Token.Register(socket.Dispose);
            var request = new byte[24];
            var reply = new byte[request.Length];
            request[0] = 8; // Echo request. Linux fills in the identifier and checksum.
            Guid.NewGuid().TryWriteBytes(request.AsSpan(8));
            var clock = Stopwatch.StartNew();

            try
            {
                socket.Connect(new IPEndPoint(address, 0));
                await socket.SendAsync(new ArraySegment<byte>(request), SocketFlags.None).ConfigureAwait(false);
                while (true)
                {
                    int length = await socket.ReceiveAsync(new ArraySegment<byte>(reply), SocketFlags.None).ConfigureAwait(false);
                    if (length == request.Length && reply[0] == 0 && reply[1] == 0 &&
                        reply.AsSpan(8).SequenceEqual(request.AsSpan(8))) return clock.ElapsedMilliseconds;
                }
            }
            catch (ObjectDisposedException) when (timeout.IsCancellationRequested) { return null; }
            catch (SocketException) { return null; }
        }

        public async Task<int[]> Probe(string[] addresses, int timeoutMs, int limit)
        {
            int slots = Math.Min(addresses.Length, useLinuxEchoSocket ? Math.Min(256, limit) : limit);
            var requests = new Task[slots];
            var stalled = new ConcurrentQueue<int>();
            int cursor = slots - 1;
            int deadlineMs = timeoutMs + 50;

            async Task Work(int slot)
            {
                await Task.Yield();
                Ping ping = useLinuxEchoSocket ? null : (pool[slot] ??= new Ping());
                for (int i = slot; i < addresses.Length; i = Interlocked.Increment(ref cursor))
                {
                    try
                    {
                        IPAddress address = IPAddress.Parse(addresses[i]);
                        if (useLinuxEchoSocket)
                        {
                            long? latency = await ProbeLinuxEchoSocket(address, timeoutMs).ConfigureAwait(false);
                            if (latency.HasValue) WriteReply(i, latency.Value);
                            continue;
                        }
                        Task<PingReply> reply = ping.SendPingAsync(address, timeoutMs);
                        if (!reply.IsCompleted)
                        {
                            using var cancelDelay = new CancellationTokenSource();
                            Task delay = Task.Delay(deadlineMs, cancelDelay.Token);
                            if (await Task.WhenAny(reply, delay).ConfigureAwait(false) != reply && !reply.IsCompleted)
                            {
                                stalled.Enqueue(i);
                                return;
                            }
                            cancelDelay.Cancel();
                        }

                        PingReply result = await reply.ConfigureAwait(false);
                        if (result.Status == IPStatus.Success)
                        {
                            WriteReply(i, result.RoundtripTime);
                        }
                    }
                    catch (PingException)
                    {
                        // As with an ICMP timeout, this address contributes no result.
                    }
                }
            }

            for (int i = 0; i < slots; i++) requests[i] = Work(i);
            await Task.WhenAll(requests).ConfigureAwait(false);
            int firstUnsubmitted = Math.Min(cursor + 1, addresses.Length);
            return stalled.Concat(Enumerable.Range(firstUnsubmitted, addresses.Length - firstUnsubmitted)).ToArray();
        }

        private static void WriteReply(int index, long milliseconds)
        {
            Console.WriteLine(index.ToString(CultureInfo.InvariantCulture) + " " +
                milliseconds.ToString(CultureInfo.InvariantCulture));
        }

        public void Dispose()
        {
            foreach (Ping ping in pool) ping?.Dispose();
        }
    }
}
'@

function Start-NetworkScanWorker {
    param ([hashtable]$Worker, [Threading.CancellationToken]$StopToken = [Threading.CancellationToken]::None)

    if ($IsLinux -and !$Worker.Assembly -and !(Test-NetworkToolsLinuxIcmp 'InterNetwork')) {
        $grant = $Worker.ElevationGrant
        if (!$grant) {
            if ($Worker.NoElevationPrompt) {
                throw 'Linux ICMP sockets are unavailable. Choose Start with network access to scan this network.'
            }
            $grant = Get-NetworkToolsTerminalGrant -Required
        }
        $Worker.AccessLease = $grant.BeginRun($false)
        return
    }
    if (!$Worker.Assembly) {
        $Worker.Directory = Join-Path ([IO.Path]::GetTempPath()) ('network-tools-scan-' + [guid]::NewGuid().ToString('N'))
        [void][IO.Directory]::CreateDirectory($Worker.Directory)
        $Worker.Assembly = Join-Path $Worker.Directory 'IPv4ProbeWorker.dll'
        Import-NetworkToolsCompiledType -Engine scan-worker -TypeDefinition $script:NetworkScanWorkerCode -OutputAssembly $Worker.Assembly
    }
    if ($StopToken.IsCancellationRequested) { return }

    $workerScript = {
        $ErrorActionPreference = 'Stop'
        try {
            $assembly = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes($env:NETWORK_TOOLS_PROBE_ASSEMBLY))
            $workerType = $assembly.GetType('NetworkTools.IPv4ProbeWorker', $true)
            $probe = [Activator]::CreateInstance($workerType)
        } catch {
            $failure = $_.Exception
            while ($failure.InnerException -and ($failure -is [System.Management.Automation.MethodInvocationException] -or
                $failure -is [Reflection.TargetInvocationException])) {
                $failure = $failure.InnerException
            }
            [Console]::WriteLine('error ' + ($failure.Message -replace '[\r\n]+', ' '))
            return
        }
        $stalled = @()
        try {
            [Console]::WriteLine('ready')
            while ($null -ne ($line = [Console]::ReadLine())) {
                $request = ConvertFrom-Json -InputObject $line
                $stalled = $probe.Probe([string[]]$request.addresses, $request.timeout, $request.limit).GetAwaiter().GetResult()
                $indices = ConvertTo-Json -InputObject @($stalled) -Compress
                [Console]::WriteLine("done $indices")
                if ($stalled.Count) { break }
            }
        } finally {
            # Pending pings can still own native buffers until process exit.
            if (!$stalled.Count) { $probe.Dispose() }
        }
    }
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($workerScript.ToString()))
    $name = if ($IsWindows) { 'pwsh.exe' } else { 'pwsh' }
    $start = [Diagnostics.ProcessStartInfo]@{
        FileName = Join-Path $PSHOME $name
        UseShellExecute = $false
        CreateNoWindow = $true
        RedirectStandardInput = $true
        RedirectStandardOutput = $true
        RedirectStandardError = $true
    }
    foreach ($argument in @('-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand', $encoded)) {
        $start.ArgumentList.Add($argument)
    }
    $start.Environment['NETWORK_TOOLS_PROBE_ASSEMBLY'] = $Worker.Assembly
    $Worker.Process = [Diagnostics.Process]::Start($start)
    $Worker.ErrorOutput = $Worker.Process.StandardError.ReadToEndAsync()
    $ready = $Worker.Process.StandardOutput.ReadLineAsync()
    try { $response = if ($ready.Wait(10000, $StopToken)) { $ready.GetAwaiter().GetResult() } }
    catch {
        if (!$StopToken.IsCancellationRequested -or $_.Exception.GetBaseException() -isnot [OperationCanceledException]) { throw }
        Stop-NetworkScanWorker $Worker
        return
    }
    if ($response -like 'error *') { throw $response.Substring(6) }
    if ($response -cne 'ready') {
        throw 'The IPv4 probe worker failed to start.'
    }
}

function Invoke-NetworkScanProbe {
    [CmdletBinding()]
    param (
        [string[]]$Addresses,
        [int]$TimeoutMs,
        [int]$ThrottleLimit,
        [hashtable]$Worker,
        [scriptblock]$OnIdle,
        [Threading.CancellationToken]$StopToken = [Threading.CancellationToken]::None
    )

    if (!$Addresses.Count -or $StopToken.IsCancellationRequested) { return }
    if (!$Worker.AccessLease -and !$Worker.Process) { Start-NetworkScanWorker $Worker $StopToken }
    if ($Worker.AccessLease) {
        $pending = [Collections.Generic.List[object]]::new()
        $next = 0
        $limit = [Math]::Min(24, $ThrottleLimit)
        while (($next -lt $Addresses.Count -or $pending.Count) -and !$StopToken.IsCancellationRequested) {
            while ($pending.Count -lt $limit -and $next -lt $Addresses.Count) {
                $address = $Addresses[$next++]
                $pending.Add(@{ Address = $address; Task = $Worker.AccessLease.ProbeLinuxAsync([ipaddress]$address, 128, $TimeoutMs, $StopToken) })
            }
            $index = [Threading.Tasks.Task]::WaitAny([Threading.Tasks.Task[]]$pending.Task, 25)
            if ($index -ge 0) {
                $entry = $pending[$index]
                $pending.RemoveAt($index)
                try { $reply = $entry.Task.GetAwaiter().GetResult() }
                catch {
                    if ($Worker.AccessLease.StopRequested.IsCancellationRequested) { throw $Worker.AccessLease.StopReason }
                    if ($StopToken.IsCancellationRequested) { return }
                    if (!(Get-NetworkTraceSocketFailure $_.Exception)) { throw }
                    $reply = $null
                }
                if ($reply.Status -eq 'Success') { [pscustomobject]@{ IPAddress = $entry.Address; LatencyMs = [long]$reply.RoundtripTime } }
            }
            if ($OnIdle) { & $OnIdle }
        }
        return
    }

    for ($attempt = 0; $attempt -lt 2 -and $Addresses.Count -and !$StopToken.IsCancellationRequested; $attempt++) {
        if (!$Worker.Process) { Start-NetworkScanWorker $Worker $StopToken }
        if ($StopToken.IsCancellationRequested) { return }
        $inputLine = ConvertTo-Json -InputObject @{ addresses = $Addresses; timeout = $TimeoutMs; limit = $ThrottleLimit } -Compress
        $Worker.Process.StandardInput.WriteLine($inputLine)
        $Worker.Process.StandardInput.Flush()

        $maxWaitMs = 5000 + $Addresses.Count * ([long]$TimeoutMs + 50)
        $clock = [Diagnostics.Stopwatch]::new()
        $pollMs = if ($OnIdle) { 25 } else { 100 }
        while (!$StopToken.IsCancellationRequested) {
            $clock.Restart()
            $read = $Worker.Process.StandardOutput.ReadLineAsync()
            while (!$read.Wait($pollMs)) {
                if ($StopToken.IsCancellationRequested -or $PSCmdlet.Stopping) { return }
                if ($clock.ElapsedMilliseconds -gt $maxWaitMs) { throw 'The IPv4 probe worker stopped responding.' }
                if ($OnIdle) { & $OnIdle }
            }
            $line = $read.GetAwaiter().GetResult()
            if ($null -eq $line) {
                $reason = if ($Worker.ErrorOutput.IsCompletedSuccessfully) { $Worker.ErrorOutput.Result.Trim() }
                throw "The IPv4 probe worker exited before finishing. $reason"
            }
            if ($line.StartsWith('done ', [StringComparison]::Ordinal)) {
                $indices = @(ConvertFrom-Json -InputObject $line.Substring(5))
                $Addresses = @($indices | ForEach-Object { $Addresses[[int]$_] })
                if ($Addresses.Count) { Stop-NetworkScanWorker $Worker }
                break
            }

            $index, $latency = $line.Split(' ', 2)
            [PSCustomObject]@{ IPAddress = $Addresses[[int]$index]; LatencyMs = [long]$latency }
        }
    }
    if ($Addresses.Count -and !$StopToken.IsCancellationRequested) { Write-Verbose "$($Addresses.Count) IPv4 probes did not complete after retry." }
}


function Start-NetworkScanDnsLookup {
    param ([string]$IPAddress)

    [Net.Dns]::GetHostEntryAsync([ipaddress]$IPAddress)
}

function New-NetworkScanResult {
    param ($Entry, [switch]$Update)

    [pscustomobject]@{
        PSTypeName = if ($Update) { 'NetworkTools.ScanUpdate' } else { 'NetworkTools.ScanResult' }
        Hostname   = $Entry.Hostname
        IPAddress  = $Entry.IPAddress
        MACAddress = $Entry.MACAddress
        MACVendor  = $Entry.MACVendor
        LatencyMs  = $Entry.LatencyMs
    }
}

function Get-NetworkScanLocalMacTable {
    param ([object[]]$Adapters = [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces())

    $table = @{}
    foreach ($adapter in $Adapters) {
        if (!(Test-NetworkAdapterUp $adapter) -or $adapter.NetworkInterfaceType -eq 'Loopback') { continue }
        try {
            $mac = $adapter.GetPhysicalAddress().ToString()
            if ($mac -notmatch '^[0-9A-F]{12}$' -or $mac -eq '000000000000') { continue }
            $addresses = $adapter.GetIPProperties().UnicastAddresses
        } catch {
            continue
        }
        $formatted = $mac -replace '(..)(?=.)', '$1:'
        foreach ($entry in $addresses) {
            if ($entry.Address.AddressFamily -eq 'InterNetwork') {
                $table[$entry.Address.IPAddressToString] = $formatted
            }
        }
    }
    $table
}

function New-NetworkScanLookupReader {
    param ([ValidateSet('Arp','Oui')][string]$Kind, [string]$OuiPath)

    $shell = [PowerShell]::Create()
    try {
        if ($Kind -eq 'Arp') {
            [void]$shell.AddScript({
                param ([string]$LocalSource, [string]$NeighborSource, [string]$LinuxSourcePath)
                if ($null -eq $script:LocalMacs) {
                    $script:LocalMacs = & ([scriptblock]::Create($LocalSource))
                }
                $table = & ([scriptblock]::Create($NeighborSource)) -LinuxSourcePath $LinuxSourcePath
                foreach ($entry in $script:LocalMacs.GetEnumerator()) {
                    $table[$entry.Key] = $entry.Value
                }
                $table
            }.ToString()).AddParameter('LocalSource', (Get-Item Function:Get-NetworkScanLocalMacTable).Definition).
                AddParameter('NeighborSource', (Get-Item Function:Get-ArpTable).Definition).
                AddParameter('LinuxSourcePath', (Join-Path $script:NetworkToolsRoot 'src/LinuxNeighborCache.cs'))
        } else {
            [void]$shell.AddScript('$script:OuiLookupCache = @{}').AddStatement()
            [void]$shell.AddScript((Get-Item Function:Get-OuiLookupData).Definition).
                AddParameter('MapPath', $OuiPath)
        }
        $shell
    } catch {
        $shell.Dispose()
        throw
    }
}

function Receive-NetworkScanLookup {
    param ($Reader, $Read)

    $output = $Reader.EndInvoke($Read)
    if ($output.Count) { $output[0] }
}

function Get-NetworkScanVendor {
    param ([string]$Mac, [hashtable]$State)

    if ($State.Vendors.ContainsKey($Mac)) { return $State.Vendors[$Mac] }
    $vendor = 'Unknown'
    $hex = ($Mac -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
    foreach ($length in $State.Oui.OrderedPrefixLengths) {
        if ($length -le $hex.Length) {
            $prefix = $hex.Substring(0, $length)
            if ($State.Oui.Map.ContainsKey($prefix)) {
                $vendor = $State.Oui.Map[$prefix]
                break
            }
        }
    }
    $State.Vendors[$Mac] = $vendor
    $vendor
}

function Update-NetworkScanLookups {
    param ([hashtable]$State)

    $now = $State.Clock.ElapsedMilliseconds
    $pending = @($State.Pending.Values)
    foreach ($task in $State.ExpiredDns.ToArray()) {
        if ($task.IsCompleted) {
            if ($task.IsFaulted) { $null = $task.Exception }
            [void]$State.ExpiredDns.Remove($task)
        }
    }
    $active = $State.ExpiredDns.Count
    foreach ($entry in $pending) {
        $task = $entry.DnsTask
        if (!$task) { continue }
        if (!$task.IsCompleted) {
            $active++
            if ($now -lt $entry.DnsDeadline) { continue }
            [void]$State.ExpiredDns.Add($task)
        } elseif ($task.IsCompletedSuccessfully) {
            if (![string]::IsNullOrWhiteSpace($task.Result.HostName)) {
                $entry.Hostname = $task.Result.HostName
                $entry.Changed = $true
            }
        } elseif ($task.IsFaulted) {
            $null = $task.Exception
        }
        $entry.DnsTask = $null
        $entry.DnsDone = $true
    }

    foreach ($entry in $pending) {
        if ($entry.DnsDone -or $entry.DnsTask) { continue }
        if ($State.ExpiredDns.Count -ge $State.DnsLimit) {
            # The resolver still owns every slot. Finish these names as unknown.
            $entry.DnsDone = $true
        } elseif ($active -lt $State.DnsLimit) {
            try {
                $entry.DnsTask = Start-NetworkScanDnsLookup $entry.IPAddress
                $entry.DnsDeadline = $State.Clock.ElapsedMilliseconds + $State.DnsTimeoutMs
                $active++
            } catch {
                $entry.DnsDone = $true
            }
        }
    }

    if ($State.ArpRead -and $State.ArpRead.IsCompleted) {
        try {
            $arp = Receive-NetworkScanLookup -Reader $State.ArpReader -Read $State.ArpRead
            $State.Arp = $arp ?? @{}
        } catch {
            Write-Verbose "Could not read the neighbor cache: $($_.Exception.Message)"
        }
        $State.ArpRead = $null
        $State.ArpGeneration++
        $State.NextArpRead = $State.Clock.ElapsedMilliseconds + 100
    }
    if ($State.OuiRead -and $State.OuiRead.IsCompleted) {
        try {
            $State.Oui = Receive-NetworkScanLookup -Reader $State.OuiReader -Read $State.OuiRead
            if ($State.Oui.LastWriteTicks) { $script:OuiLookupCache[$State.OuiPath] = $State.Oui }
        }
        catch { Write-Verbose 'OUI map load failed. MAC vendor lookup will fall back to Unknown.' }
        $State.OuiRead = $null
        $State.OuiReady = $true
    }

    $needArp = $false
    foreach ($entry in $pending) {
        if (!$entry.MacDone) {
            $mac = $State.Arp[$entry.IPAddress]
            if ($mac -or $State.ArpGeneration -ge ($entry.MacSnapshot + 3)) {
                $entry.MACAddress = if ($mac) { $mac } else { 'Unknown' }
                $entry.MacDone = $true
                $entry.Changed = $true
            } else {
                $needArp = $true
            }
        }
        if ($entry.MacDone -and !$entry.VendorDone) {
            if ($entry.MACAddress -eq 'Unknown') {
                $entry.VendorDone = $true
            } elseif ($State.OuiReady) {
                $entry.MACVendor = Get-NetworkScanVendor -Mac $entry.MACAddress -State $State
                $entry.VendorDone = $true
                $entry.Changed = $true
            }
        }
        if ($State.StreamLookups -and $entry.Changed) {
            New-NetworkScanResult -Entry $entry -Update
            $entry.Changed = $false
        }
        if ($entry.DnsDone -and $entry.MacDone -and $entry.VendorDone) {
            if (!$State.StreamLookups) { New-NetworkScanResult -Entry $entry }
            [void]$State.Pending.Remove($entry.IPAddress)
        }
    }
    if ($needArp -and !$State.ArpRead -and $State.Clock.ElapsedMilliseconds -ge $State.NextArpRead) {
        try {
            if (!$State.ArpReader) { $State.ArpReader = New-NetworkScanLookupReader -Kind Arp }
            $State.ArpRead = $State.ArpReader.BeginInvoke()
        } catch {
            Write-Verbose "Could not read the neighbor cache: $($_.Exception.Message)"
            $State.ArpGeneration++
            $State.NextArpRead = $State.Clock.ElapsedMilliseconds + 100
        }
    }
    $State.NextPoll = $State.Clock.ElapsedMilliseconds + 20
}

function Get-NetworkScanDefaultThrottleLimit {
    if ($IsWindows) { return 1024 }
    if ($IsLinux) {
        try {
            [Net.Sockets.Socket]::new('InterNetwork','Raw','Icmp').Dispose()
            return 1024
        } catch [Net.Sockets.SocketException] {
            return 256
        }
    }
    return 50
}

function Invoke-NetworkScan {
    <#
    .SYNOPSIS
    Performs a parallel ping sweep and attempts to retrieve MAC addresses from the local ARP cache.

    .DESCRIPTION
    Scans attached IPv4 subnets when Target is omitted or blank. For larger subnets,
    warns and scans the /22 containing each local interface address. The combined
    automatic scan is capped at 4,096 unique IPv4 addresses. If no eligible subnet
    is found, writes a warning and returns no results.
    Requires PowerShell 7+.
    Emits result objects as hosts are discovered instead of waiting for full scan completion.
    On Linux, the scan reads the kernel neighbor cache and uses raw ICMP sockets or ICMP echo
    sockets permitted by net.ipv4.ping_group_range.

    .PARAMETER Target
    A single IPv4 address (192.168.1.5), a CIDR network (192.168.1.0/24), or an
    IPv4 address and contiguous subnet mask separated by a space or comma.
    A bare IPv4 address is treated as /32. A /31 includes both addresses,
    and a /32 includes its single address, including when expressed as masks.
    Omit this parameter or leave it blank to scan subnets on active local IPv4 interfaces.

    .PARAMETER TimeoutMs
    Native ICMP timeout in milliseconds. A probe that does not complete within an additional 50 ms is retried once.

    .PARAMETER ThrottleLimit
    Maximum concurrent IPv4 pings, up to 1,024. Defaults to 1,024 on Windows and on Linux
    when raw ICMP sockets are available. Linux defaults to 256 with ICMP echo sockets.
    Other platforms default to 50.

    .PARAMETER ResolveMacVendor
    When set, resolves discovered MAC addresses to likely vendors using Resolve-MacVendor.

    .PARAMETER ResolveDns
    When set, performs a reverse DNS (PTR) lookup for each discovered host and includes its hostname.

    .PARAMETER DnsTimeout
    Timeout in seconds for each reverse DNS lookup. Increase if hostnames are being missed on slow DNS.

    .EXAMPLE
    Invoke-NetworkScan -Target 192.168.1.0/24 -TimeoutMs 300 -ThrottleLimit 50
    Scans the target subnet for reachable hosts and returns IP, MAC, and latency details.

    .EXAMPLE
    Invoke-NetworkScan -Target 192.168.1.0/24 -ResolveMacVendor
    Scans the target subnet and includes vendor lookups for discovered MAC addresses.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Position = 0)]
        [string]$Target,

        [ValidateRange(0, 2147483597)]
        [int]$TimeoutMs = 300,
        [ValidateRange(1, 2147483647)]
        [int]$ThrottleLimit = (Get-NetworkScanDefaultThrottleLimit),
        [int]$DnsTimeout = 5,
        [switch]$ResolveMacVendor,
        [switch]$ResolveDns,
        [Parameter(DontShow)][switch]$StreamLookups,
        [Parameter(DontShow)]$ElevationGrant,
        [Parameter(DontShow)][switch]$NoElevationPrompt,
        [Parameter(DontShow)][Threading.CancellationToken]$StopToken = [Threading.CancellationToken]::None
    )

    $pipelineStopToken = Get-NetworkToolsPipelineStopToken $PSCmdlet
    if ($StopToken.IsCancellationRequested -or $pipelineStopToken.IsCancellationRequested) { return }
    if ([string]::IsNullOrWhiteSpace($Target)) {
        $limits = if ($StreamLookups) { @{} }
        $ranges = @(Get-NetworkScanAttachedRange -Limits $limits)
        if ($limits.PrefixCapped -or $limits.TotalCapped) {
            [pscustomobject]@{
                PSTypeName = 'NetworkTools.ScanLimits'
                PrefixCapped = $limits.PrefixCapped
                TotalCapped = $limits.TotalCapped
            }
        }
        if (!$ranges.Count) {
            Write-Warning 'No eligible attached IPv4 subnet was found. Specify -Target to scan a network.'
            return
        }
    }
    else {
        $ranges = @(Get-NetworkScanTargetRange -Target $Target)
    }
    if (!$ranges.Count) { return }


    $worker = @{ ElevationGrant = $ElevationGrant; NoElevationPrompt = [bool]$NoElevationPrompt }
    $probeLimit = [Math]::Min(1024, $ThrottleLimit)
    $dnsLimit = if ($PSBoundParameters.ContainsKey('ThrottleLimit')) { $ThrottleLimit } else { 50 }
    $state = @{
        Clock = [Diagnostics.Stopwatch]::StartNew()
        Pending = [Collections.Generic.Dictionary[string,object]]::new()
        ExpiredDns = [Collections.Generic.List[object]]::new()
        NextPoll = 0L
        NextArpRead = 0L
        Arp = @{}
        ArpReader = $null
        ArpRead = $null
        ArpGeneration = 0
        DnsLimit = $dnsLimit
        DnsTimeoutMs = [Math]::Max(0L, [long]$DnsTimeout * 1000)
        StreamLookups = [bool]$StreamLookups
        Vendors = @{}
        OuiPath = Join-Path $script:NetworkToolsRoot 'data/oui-map.csv'
        OuiReader = $null
        OuiRead = $null
        OuiReady = $false
        Oui = $null
    }
    $advance = { Update-NetworkScanLookups $state }
    $linkedStop = $null
    try {
        if ($pipelineStopToken.CanBeCanceled) {
            $linkedStop = [Threading.CancellationTokenSource]::CreateLinkedTokenSource($StopToken, $pipelineStopToken)
            $StopToken = $linkedStop.Token
        }
        if ($ResolveMacVendor) {
            try {
                $cached = $script:OuiLookupCache[$state.OuiPath]
                if ($cached -and $cached.LastWriteTicks -eq (Get-Item -LiteralPath $state.OuiPath -ErrorAction Stop).LastWriteTimeUtc.Ticks) {
                    $state.Oui = $cached
                    $state.OuiReady = $true
                } else {
                    $state.OuiReader = New-NetworkScanLookupReader -Kind Oui -OuiPath $state.OuiPath
                    $state.OuiRead = $state.OuiReader.BeginInvoke()
                }
            } catch {
                $state.OuiReady = $true
                Write-Verbose 'OUI map load failed. MAC vendor lookup will fall back to Unknown.'
            }
        }
        Get-NetworkScanAddressBatch -Ranges $ranges -StopToken $StopToken | ForEach-Object {
            Write-Verbose "Pinging batch of $($_.Count) IPs..."
            Invoke-NetworkScanProbe -Addresses $_ -TimeoutMs $TimeoutMs -ThrottleLimit $probeLimit -Worker $worker -OnIdle $advance -StopToken $StopToken |
                ForEach-Object {
                    if ($StopToken.IsCancellationRequested) { return }
                    if ($_.PSObject.TypeNames[0] -in 'NetworkTools.ScanResult','NetworkTools.ScanUpdate') {
                        $_
                        return
                    }
                    $entry = [pscustomobject]@{
                        IPAddress = $_.IPAddress; LatencyMs = $_.LatencyMs; Hostname = $null
                        MACAddress = $null; MACVendor = $null; MacDone = $false
                        MacSnapshot = [Math]::Max(1, $state.ArpGeneration)
                        VendorDone = !$ResolveMacVendor
                        DnsDone = !$ResolveDns; DnsTask = $null; DnsDeadline = 0L; Changed = $false
                    }
                    $state.Pending.Add($entry.IPAddress, $entry)
                    if ($StreamLookups) { New-NetworkScanResult -Entry $entry }
                    if ($state.Clock.ElapsedMilliseconds -ge $state.NextPoll) {
                        Update-NetworkScanLookups $state
                    }
                }
            # Let web scans carry one batch of pending lookups into the next set of probes.
            $pendingLimit = if ($StreamLookups) { $_.Count } else { 0 }
            while ($state.Pending.Count -gt $pendingLimit -and !$StopToken.IsCancellationRequested) {
                Update-NetworkScanLookups $state
                if ($state.Pending.Count -gt $pendingLimit) { Start-Sleep -Milliseconds 20 }
            }
        }
        while ($state.Pending.Count -and !$StopToken.IsCancellationRequested) {
            Update-NetworkScanLookups $state
            if ($state.Pending.Count) { Start-Sleep -Milliseconds 20 }
        }
    } finally {
        try { Stop-NetworkScanWorker $worker }
        finally {
            if ($linkedStop) { $linkedStop.Dispose() }
            if ($worker.AccessLease) { $worker.AccessLease.Dispose() }
            foreach ($kind in 'Arp','Oui') {
                $reader = $state["${kind}Reader"]
                if (!$reader) { continue }
                try {
                    # Closing a runspace with queued work can tear down the host process.
                    if ($state["${kind}Read"]) { $null = $reader.EndInvoke($state["${kind}Read"]) }
                } catch {
                    Write-Verbose "Could not finish the $kind lookup: $($_.Exception.Message)"
                } finally {
                    $reader.Dispose()
                }
            }
            if ($worker.Directory) {
                [IO.File]::Delete($worker.Assembly)
                [IO.Directory]::Delete($worker.Directory)
            }
        }
    }
}
#
