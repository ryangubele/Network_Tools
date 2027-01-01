function Set-WebDownloadName {
    # Browsers prefer this name to the page's. timestampedName in web/app.js makes the same names.
    param ([Parameter(Mandatory)]$Response, [Parameter(Mandatory)][string]$Name)

    $stamp = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH-mm-ss-fffZ', [cultureinfo]::InvariantCulture)
    # Replace once, because the pattern also matches the empty end of the name.
    $file = [regex]::new('(?:\.der\.b64|\.[^.]+|)$', 'IgnoreCase').Replace($Name, "-$stamp`$0", 1)
    $Response.Headers['Content-Disposition'] = "attachment; filename=`"$file`""
}

function Test-NetworkToolsWebInput {
    param ([string]$Kind, [string]$Value,
        [Threading.CancellationToken]$StopToken = [Threading.CancellationToken]::None)

    $value = $Value.Trim()
    try {
        switch -CaseSensitive ($Kind) {
            { $_ -cin 'snmp-record','snmp-records' } {
                $issues = [Collections.Generic.List[object]]::new()
                $total = 0
                $blocking = $false
                Read-SnmpServerObjects $value -Validate -Single:($Kind -ceq 'snmp-record') -StopToken $StopToken |
                    ForEach-Object {
                        $total++
                        if ($issues.Count -lt 50) { $issues.Add($_) }
                        elseif (!$_.advisory -and !$blocking) { $issues[49] = $_ }
                        if (!$_.advisory) { $blocking = $true }
                    }
                return @{ ok = !$total; issues = $issues.ToArray(); total = $total; blocking = $blocking }
            }
            'ipv4' { $null = ConvertTo-NetworkInput $value -IPv4Only }
            'address' { $null = ConvertTo-NetworkInput $value }
            'host' { $null = ConvertTo-NetworkInput $value 'Host' -AllowHostname }
            'dns-name' {
                if ($value -ne '.') { $null = ConvertTo-NetworkInput $value 'DNS name' -AllowHostname -NoScope }
            }
            'dns-servers' { $null = Get-DnsSources (($value -split '[\s,]+') -ne '') -SyntaxOnly }
            'dns-forwarders' {
                foreach ($source in @(Get-DnsSources (($value -split '[\s,]+') -ne '') -Field '-Forwarder' -SyntaxOnly)) {
                    if ($source.Uri) { throw 'DNS server forwarders use IP addresses and optional ports.' }
                }
            }
            'tls-endpoint' { $null = Resolve-TlsInspectorEndpoint $value }
            'tls-name' { $null = Resolve-TlsInspectorHost $value 'TLS server name' -NoScope }
            'ntp-server' { $null = Get-NtpEndpointSpec $value 123 }
            'ntp-server-fault' {
                $fault = ConvertFrom-NtpFaultText $value -Server
                return @{ ok = $true; sourcePort = $fault.SourcePort }
            }
            { $_ -cin 'ntp-servers','ntp-broadcasts','ntp-multicast-groups' } {
                foreach ($entry in (($value -split '[\s,]+') -ne '')) {
                    $null = switch -CaseSensitive ($Kind) {
                        'ntp-servers' { Get-NtpEndpointSpec $entry 123 }
                        'ntp-broadcasts' { Resolve-NtpLiteralEndpoint $entry 123 'a broadcast destination' }
                        'ntp-multicast-groups' { Resolve-NtpMulticastGroup $entry 123 }
                    }
                }
            }
            'ntp-local-address' { $null = [Net.IPAddress]$value }
            'peer-host' { $null = ConvertTo-NetworkInput $value 'Peer address' -AllowHostname -NormalizeHostname }
            'peer-list' {
                $entries = ($value -split '[\s,]+') -ne ''
                if (!$entries) { throw 'Enter at least one peer hostname or address.' }
                foreach ($entry in $entries) {
                    $endpoint = ConvertTo-BandwidthTestEndpoint $entry 5301
                    $null = ConvertTo-NetworkInput $endpoint.Host 'Peer' -AllowHostname
                }
            }
            'multicast' {
                $endpoint = ConvertTo-BandwidthTestEndpoint $value 5301 'Multicast group'
                $address = ConvertTo-NetworkInput $endpoint.Host 'Multicast group'
                if (!$address.IsIPv6Multicast -and ($address.AddressFamily -ne 'InterNetwork' -or
                    ($address.GetAddressBytes()[0] -band 0xF0) -ne 0xE0)) {
                    throw "Multicast group '$value' must be in 224.0.0.0/4 or ff00::/8."
                }
            }
            'scan-target' {
                if ($value) { $null = Get-NetworkScanTargetRange -Target $value }
            }
            'subnet' { $null = Invoke-SubnetCalculator $value }
            'dhcp-address' { $null = ConvertTo-DhcpIPv4 $value 'Address' }
            'dhcp-address-list' {
                foreach ($address in (($value -split '[\s,]+') -ne '')) { $null = ConvertTo-DhcpIPv4 $address 'Address' }
            }
            'san-ip' { $null = ConvertTo-NetworkInput $value 'IP SAN' -NoScope }
            'san-dns' {
                # A DNS SAN uses hostname syntax even when the text resembles an IP address.
                $address = ConvertTo-NetworkInput ($value -replace '^\*\.', '') 'DNS SAN' -AllowHostname -NoScope
                if ($address) { throw "DNS SAN '$value' is an IP address. Select the IP address type." }
            }
            'san-uri' { $null = ConvertTo-NetworkInput $value 'URI SAN' -Uri }
            'san-other' { $null = (Initialize-CertificateTools)::ReadOtherSan($value) }
            'whois-target' { $null = ConvertTo-WhoisTarget $value }
            'whois-server' { $null = Get-WhoisEndpoint $value }
            'whois-endpoint' {
                $endpoint = ConvertFrom-Json -InputObject $value -AsHashtable -Depth 2 -ErrorAction Stop
                if ($endpoint -isnot [Collections.IDictionary] -or $endpoint.server -isnot [string] -or
                    $endpoint.protocol -isnot [string] -or $endpoint.port -isnot [string]) {
                    throw 'Enter a server, select a protocol, and use a whole-number port if needed.'
                }
                $value = $endpoint.server.Trim()
                $port = 0.0
                if ($endpoint.port -and ![double]::TryParse($endpoint.port, [Globalization.NumberStyles]::Float,
                        [Globalization.CultureInfo]::InvariantCulture, [ref]$port)) {
                    throw 'Enter a whole-number port from 1 to 65535.'
                }
                $null = Resolve-WhoisRequestEndpoint $value $endpoint.protocol $(if ($endpoint.port) { $port })
            }
            default { throw 'Unknown address validation kind.' }
        }
        @{ ok = $true }
    } catch {
        $errorDetails = $_.Exception.GetBaseException()
        $message = $errorDetails.Message
        if ($Kind -cin 'snmp-record','snmp-records') {
            return @{ ok = $false; message = $message; issues = @(@{ field = 'Record'; message = $message }); total = 1; blocking = $true }
        }
        $suggestion = $errorDetails.Data['Suggestion']
        if ($suggestion) {
            $fragment = $errorDetails.Data['InputValue']
            $index = $value.IndexOf($fragment, [StringComparison]::Ordinal)
            if ($index -ge 0) {
                $corrected = $value.Remove($index, $fragment.Length).Insert($index, $suggestion)
                $message = $message.Replace("Did you mean ${suggestion}?", "Did you mean ${corrected}?")
                $suggestion = $corrected
            }
        }
        @{ ok = $false; message = $message; suggestion = $suggestion }
    }
}

function Initialize-NetworkToolsWebNetworkWatch {
    if ('NetworkTools.WebNetworkWatch' -as [type]) { return }
    # An older module may already have loaded WebWakeup in this session.
    $compileLock = [string]::Intern('NetworkTools.WebNetworkWatch')
    [Threading.Monitor]::Enter($compileLock)
    try {
        if ('NetworkTools.WebNetworkWatch' -as [type]) { return }
        Import-NetworkToolsCompiledType -Engine web-network-watch -TypeName NetworkTools.WebNetworkWatch -TypeDefinition @'
using System;
using System.Net.NetworkInformation;
using System.Threading;

namespace NetworkTools
{
    public sealed class WebNetworkWatch : IDisposable
    {
        private readonly Action notify;
        private int revision;

        public WebNetworkWatch(Action notify)
        {
            this.notify = notify;
            NetworkChange.NetworkAddressChanged += Changed;
        }

        public int Revision { get { return Volatile.Read(ref revision); } }

        private void Changed(object sender, EventArgs args)
        {
            Interlocked.Increment(ref revision);
            notify();
        }

        public void Dispose() { NetworkChange.NetworkAddressChanged -= Changed; }
    }
}
'@
    } finally { [Threading.Monitor]::Exit($compileLock) }
}

function Initialize-NetworkToolsWebWakeup {
    # Job and file notifications run on threads without a PowerShell runspace.
    # A previous module import can leave WebWakeup without WaitCommand loaded for this process.
    if ('NetworkTools.WebWakeupV2' -as [type]) { return }
    Import-NetworkToolsCompiledType -Engine web-wakeup -TypeName NetworkTools.WebWakeupV2 -TypeDefinition @'
using System;
using System.Diagnostics;
using System.IO;
using System.Management.Automation;
using System.Threading.Tasks;

namespace NetworkTools
{
    public sealed class WebWakeupV2
    {
        private readonly object gate = new object();
        private TaskCompletionSource<bool> changed = new TaskCompletionSource<bool>();

        public Task Observe()
        {
            lock (gate)
            {
                if (changed.Task.IsCompleted) changed = new TaskCompletionSource<bool>();
                return changed.Task;
            }
        }

        private void Signal()
        {
            lock (gate) changed.TrySetResult(true);
        }

        public Action Notify => Signal;

        // Hosts without PipelineStopToken still call StopProcessing on a running
        // cmdlet. Wake the same task as a job notification, without an idle timer.
        [Cmdlet("Wait", "NetworkToolsWebWakeup")]
        public sealed class WaitCommand : Cmdlet
        {
            [Parameter] public WebWakeupV2 Wakeup { get; set; }
            [Parameter] public Task[] Tasks { get; set; }
            [Parameter] public int Timeout { get; set; }
            protected override void ProcessRecord() { Task.WaitAny(Tasks, Timeout); }
            protected override void StopProcessing() { Wakeup?.Signal(); }
        }

        // The recording is append-only. Pin the end of a complete row, then
        // release the writer between chunks and before waiting on the client.
        public Task DownloadCsv(StringWriter csv, Stream output)
        {
            return Task.Run(async () => {
                int end;
                lock (csv) end = csv.GetStringBuilder().Length;
                var buffer = new char[32768];
                using (var writer = new StreamWriter(output, new System.Text.UTF8Encoding(false), 32768, true))
                {
                    for (int offset = 0; offset < end; )
                    {
                        int count = Math.Min(buffer.Length, end - offset);
                        lock (csv) csv.GetStringBuilder().CopyTo(offset, buffer, 0, count);
                        await writer.WriteAsync(buffer, 0, count).ConfigureAwait(false);
                        offset += count;
                    }
                    await writer.FlushAsync().ConfigureAwait(false);
                }
            });
        }

        public void WatchJob(Job job, bool streamOutput)
        {
            job.StateChanged += (sender, args) => Signal();
            if (!streamOutput) return;
            job.Output.DataAdded += (sender, args) => Signal();
            job.Error.DataAdded += (sender, args) => Signal();
            job.Warning.DataAdded += (sender, args) => Signal();
        }

        public void WatchProcess(Process process)
        {
            process.Exited += (sender, args) => Signal();
            process.EnableRaisingEvents = true;
        }

        public FileSystemWatcher WatchPlot(string folder)
        {
            var watcher = new FileSystemWatcher(folder, "plot.svg")
            {
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size
            };
            watcher.Changed += (sender, args) => Signal();
            watcher.Created += (sender, args) => Signal();
            watcher.Renamed += (sender, args) => Signal();
            watcher.Error += (sender, args) => Signal();
            watcher.EnableRaisingEvents = true;
            return watcher;
        }
    }
}
'@
}

function Start-NetworkToolsWebUI {
    <#
    .SYNOPSIS
    Opens the Network Tools web UI on the IPv4 loopback interface.
    .DESCRIPTION
    Each tool runs independently as the current user. The browser receives results, status changes,
    and recording updates while the command is running. Press Ctrl+C, or select Shut down in the web UI, to stop
    the server and its tools.
    .PARAMETER Port
    Use this exact TCP port. By default, the web UI uses port 13579, then 17080, then a port the operating system assigns.
    .PARAMETER OutputPath
    Directory for bandwidth recordings. Each test with recording enabled gets a new folder. Defaults to the current directory.
    Use a folder outside the module's own. Otherwise the web UI starts with saving to disk turned off.
    .PARAMETER NoBrowser
    Print the local address without opening the default browser.
    #>
    [CmdletBinding()]
    param ([ValidateRange(1, 65535)][int]$Port = 13579, [string]$OutputPath = '.', [switch]$NoBrowser)

    $pipelineStopToken = Get-NetworkToolsPipelineStopToken $PSCmdlet
    $ErrorActionPreference = 'Stop'
    $explicitPort = $PSBoundParameters.ContainsKey('Port')
    # Port 0 asks the OS for a free port. A few tries cover another process taking it before HttpListener binds.
    $candidatePorts = if ($explicitPort) { @($Port) } else { $script:NetworkToolsWebPorts + @(0, 0, 0) }
    $maxAttempts = $candidatePorts.Count
    # HTTP.sys reports a duplicate registration or a sharing violation. On Linux,
    # HttpListener reports 400 for a duplicate prefix or EADDRINUSE for a busy socket.
    $portConflictCodes = if ($IsWindows) { 183, 32, 10048 } else { 400, 98 }
    $assets = Join-Path $script:NetworkToolsRoot 'web'
    Initialize-NetworkToolsWebWakeup
    $wakeup = [NetworkTools.WebWakeupV2]::new()
    $legacyWait = if (!$pipelineStopToken.CanBeCanceled) {
        [Management.Automation.CmdletInfo]::new('Wait-NetworkToolsWebWakeup', [NetworkTools.WebWakeupV2+WaitCommand])
    }
    $manifest = Join-Path $script:NetworkToolsRoot 'Network-Tools.psd1'
    $catalog = Get-Content (Join-Path $assets 'tools.json') -Raw | ConvertFrom-Json -AsHashtable
    $dhcpServerTool = $catalog.tools.Where({ $_.id -ceq 'dhcpserver' }, 'First')[0]
    $discoverySenderTool = $catalog.tools.Where({ $_.id -ceq 'discovery-sender' }, 'First')[0]
    $ntpListenerTool = $catalog.tools.Where({ $_.id -ceq 'ntplistener' }, 'First')[0]
    $senderAdapterField = $catalog.fields.InterfaceName.Clone()
    $senderAdapterField.options = @()
    $senderAdapterField.defaultLabel = 'Select an adapter'
    $discoverySenderTool.overrides.InterfaceName = $senderAdapterField
    $dhcpAvailable = Test-DhcpPacketPrivileges
    $packetLauncher = if ($IsLinux -and [IO.File]::Exists('/usr/bin/setpriv')) { Get-LinuxElevationLauncher }
    $canElevateDhcp = !$dhcpAvailable -and (($IsWindows -and [Environment]::UserInteractive) -or $packetLauncher)
    $catalog.dhcpAccess = @{ available = $dhcpAvailable; canElevate = $canElevateDhcp; windows = $IsWindows }
    $udpBind = Get-UdpServerBindAccess
    $directAccess = $dhcpAvailable -and $udpBind.available
    $catalog.udpBind = @{ available = $udpBind.available; firstUnprivilegedPort = $udpBind.firstUnprivilegedPort
        canElevate = [bool]$packetLauncher }
    if ($IsLinux) {
        $catalog.linuxIcmp = Test-NetworkToolsLinuxIcmp 'InterNetwork'
        $catalog.linuxIcmpV6 = Test-NetworkToolsLinuxIcmp 'InterNetworkV6'
    }
    $catalog.tftpBind = $catalog.udpBind
    $catalog.syslogLogCapacity = Get-NetworkToolsMemoryLimit
    $pktmonAvailable = $false
    if ($IsWindows) {
        $dhcpServerTool.warning += ' Allow inbound UDP 67 for PowerShell on the selected adapter.'
        $namespace = Initialize-DhcpClient
        $pktmonType = "$namespace.PktmonDiscoveryLink" -as [type]
        $pktmonAvailable = $pktmonType::IsAvailable
    }
    $bandwidthTool = $catalog.tools.Where({ $_.id -eq 'bandwidth' }, 'First')[0]
    $npcapFields = @($catalog.fields.UseNpcap, $bandwidthTool.overrides.UseNpcap)
    $npcapPending = @{ available = $false; reason = 'Checking Npcap availability…' }
    foreach ($field in $npcapFields) {
        $field.disabled = $true
        $field.disabledReason = $npcapPending.reason
    }
    $dhcpServerAvailable = $IsWindows -or ($dhcpAvailable -and ($udpBind.available -or $udpBind.firstUnprivilegedPort -le 67))
    $dhcpServerUnavailableReason = if (!$dhcpServerAvailable) {
        'The DHCP server requires CAP_NET_RAW and permission to bind UDP port 67. Start PowerShell with these permissions or as root.'
    }
    $catalog.dhcpServerAccess = @{ available = $dhcpServerAvailable; reason = $dhcpServerUnavailableReason
        canElevate = !$dhcpServerAvailable -and $packetLauncher }
    $dhcpTabLimit = 16
    $catalog.dhcpTabLimit = $dhcpTabLimit
    $catalog.discoveryAccess = @{ windows = $IsWindows; raw = $dhcpAvailable; pktmon = $pktmonAvailable
        captureProtocols = $script:DiscoveryCaptureProtocols; canElevate = $canElevateDhcp; npcap = $npcapPending }
    if ($IsLinux) {
        $udpPorts = @{}
        foreach ($protocol in $script:DiscoveryUdpProtocols.GetEnumerator()) {
            $definition = $protocol.Value
            $udpPorts[$protocol.Key] = @($definition.Port
                if ($definition.IPv6Port) { $definition.IPv6Port }
                if ($definition.AdditionalPort) { $definition.AdditionalPort })
        }
        $catalog.discoveryAccess.udpPorts = $udpPorts
    }
    $listener = $null
    $xdpInstall = $null
    $xdpPendingRestart = $false
    $hostJob = $null
    $certificateTools = $certificateReader = $null
    $certificateLoads = [Collections.Generic.List[object]]::new()
    $hostRequests = [Collections.Generic.List[Net.HttpListenerResponse]]::new()
    $ntpDhcp = @{ Job = $null; Watch = $null; Revision = 0; Requests = [Collections.Generic.List[Net.HttpListenerResponse]]::new() }
    $hostBytes = $null
    $hostCollectedAt = [datetime]::MinValue
    $helpDocuments = Get-NetworkToolsAgentDocuments
    $helpDocuments.Remove('skill')
    foreach ($docName in 'ci-and-testing', 'contributing') {
        $docPath = Join-Path $script:NetworkToolsRoot "docs/$docName.md"
        if ([IO.File]::Exists($docPath)) { $helpDocuments[$docName] = $docPath }
    }
    $clients = [Collections.Generic.List[object]]::new()
    $runs = @{}
    $syslogLog = $null
    $tabLists = @{ monitor = [Collections.Generic.List[string]]::new(); snmp = [Collections.Generic.List[string]]::new()
        dns = [Collections.Generic.List[string]]::new()
        dnsserver = [Collections.Generic.List[string]]::new(); ntpserver = [Collections.Generic.List[string]]::new() }
    foreach ($key in $tabLists.Keys) { $tabLists[$key].Add($key) }
    $version = 0L
    $folder = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
    $savingOff = $null
    try {
        Assert-NetworkToolsOutputPath $folder -Command $MyInvocation.MyCommand.Name -Bound $PSBoundParameters -Parameter OutputPath -Folder
    } catch {
        $savingOff = "Saving to disk is off. $($_.Exception.Message)"
        $catalog.fields.SaveRecordings.disabled = $true
        $catalog.fields.SaveRecordings.disabledReason = $savingOff
    }
    $downloads = [Collections.Generic.List[object]]::new()
    $static = @{ '/'='index.html'; '/app.js'='app.js'; '/app.css'='app.css'; '/discovery.js'='discovery.js'
        '/host-info.js'='host-info.js'; '/host-info.css'='host-info.css'; '/certificate-tools.js'='certificate-tools.js'
        '/snmp.js'='snmp.js'; '/certificate-requests.js'='certificate-requests.js'; '/ntp.js'='ntp.js'; '/traceroute.js'='traceroute.js'
        '/trace-peers.js'='trace-peers.js'
        '/help.js'='help.js'; '/help/catalog'='help-catalog.json'; '/help.html'='help.html'
        '/help-markdown.js'='help-markdown.js'; '/help-document.js'='help-document.js' }
    $staticCache = @{}
    $capabilityRequests = [Collections.Generic.List[object]]::new()
    $packetDownloads = [Collections.Generic.List[object]]::new()
    $snmpValidations = @{}
    $snmpValidationLimit = 4
    $cancelSnmpValidation = {
        param ($Batch)
        if ($Batch.Stop) { $Batch.Stop.Cancel() }
        foreach ($pendingResponse in $Batch.Response,$Batch.Next.Response) {
            if (!$pendingResponse) { continue }
            try {
                $pendingResponse.StatusCode = 409
                $pendingResponse.Close()
            } catch { $pendingResponse.Abort() }
        }
        $Batch.Response = $Batch.Next = $null
    }
    $snmpValidator = {
        param ($manifest, $value, $stopToken)
        $ErrorActionPreference = 'Stop'
        $module = Import-Module $manifest -PassThru
        & $module { param ($json, $token) Test-NetworkToolsWebInput 'snmp-records' $json -StopToken $token } $value $stopToken
    }
    $discoveryPacketLimit = 100000
    $capacity = $catalog.tools.Count - $tabLists.Count + (9 * $tabLists.Count) + $dhcpTabLimit + 1
    $tftpTransfers = @{}
    $tftpShutdown = [Threading.CancellationTokenSource]::new()
    $agent = New-NetworkToolsAgentState
    $agentStreams = [Collections.Generic.List[object]]::new()
    $agentWaits = [Collections.Generic.List[object]]::new()
    $agentContext = @{
        Agent = $agent; Runs = $runs; Catalog = $catalog; Tabs = $tabLists; Clients = $clients; Transfers = $tftpTransfers
        Waits = $agentWaits; Streams = $agentStreams
        TraceRuns = @{}; TraceAliases = @{}; TraceHub = $null
        Address = $null; Port = 0; Changed = $false; ChangedRuns = [Collections.Generic.List[object]]::new()
    }
    $writeWebBytes = {
        param ($Response, [byte[]]$Bytes)
        $Response.ContentLength64 = $Bytes.Length
        $write = $Response.OutputStream.WriteAsync($Bytes, 0, $Bytes.Length)
        if ($write.IsCompleted) {
            [void]$write.GetAwaiter().GetResult()
            return $false
        }
        $downloads.Add(@{ Response = $Response; Copy = $write })
        $true
    }
    $sendAgentJson = {
        param ($Response, $Value)
        $Response.StatusCode = 200
        $Response.ContentType = 'application/json; charset=utf-8'
        $payload = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $Value -Depth 20 -Compress))
        $Response.ContentLength64 = $payload.Length
        $Response.OutputStream.Write($payload, 0, $payload.Length)
    }
    $sendAgentText = {
        param ($Response, [int]$StatusCode, [string]$Text)
        $Response.StatusCode = $StatusCode
        $Response.ContentType = 'text/plain; charset=utf-8'
        $payload = [Text.Encoding]::UTF8.GetBytes($Text)
        $Response.OutputStream.Write($payload, 0, $payload.Length)
    }
    $packetWriter = {
        param ($response, $packets)
        $ErrorActionPreference = 'Stop'
        # Keep this whitespace set and rule in sync with protectCsvText in web/app.js.
        # Match each padding run once, then check the character after it.
        $padding = [regex]::new(';?["\u0009-\u000d\u0020\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff]+|;|^')
        function Protect-CsvText([string]$Text) {
            $padding.Replace($Text, {
                param ($match)
                $prefix = $match.Value
                $end = $match.Index + $match.Length
                $formula = $end -lt $Text.Length -and '=+@-'.IndexOf($Text[$end]) -ge 0
                $leading = $match.Index -eq 0 -and ($prefix -match '^[\t\r\n]' -or ($formula -and !$prefix.StartsWith(';')))
                $start = if ($leading) { "'" } else { '' }
                if ($formula) { $prefix = $prefix -replace '[;\t\r\n]', '$0''' }
                return $start + $prefix
            })
        }
        $columns = 'Time','InterfaceName','Protocol','Source','SourceMac','SourceMacOrigin','FrameSourceMac','IsLocal','MacVendor',
            'Destination','Name','PortId','TtlSeconds','Summary','Details'
        $writer = [IO.StreamWriter]::new($response.OutputStream, [Text.UTF8Encoding]::new($true), 65536, $true)
        try {
            $writer.WriteLine($columns -join ',')
            $writer.Flush()
            foreach ($packet in $packets) {
                $cells = foreach ($column in $columns) {
                    $value = $packet.$column
                    if ($column -eq 'Details' -and $packet.Protocol -eq 'DOIP') {
                        $value = @{}
                        foreach ($key in $packet.Details.Keys) {
                            if ($key -notin 'EntityId','GroupId') { $value[$key] = $packet.Details[$key] }
                        }
                    }
                    [string]$cell = if ($column -eq 'Details') {
                        $json = ConvertTo-Json -InputObject $value -Depth 8 -Compress
                        # For a JSON string, an added apostrophe belongs inside its quotes.
                        if ($json.StartsWith('"')) { '"' + (Protect-CsvText ($json.Substring(1, $json.Length - 2))) + '"' }
                        elseif ($json[0] -in '{','[') { Protect-CsvText $json }
                        else { $json }
                    }
                        elseif ($value -is [datetime]) { $value.ToString('o') }
                    elseif ($value -is [string]) { Protect-CsvText $value }
                        else { [string]$value }
                    '"' + $cell.Replace('"','""') + '"'
                }
                $writer.WriteLine($cells -join ',')
            }
        } finally {
            try { $writer.Dispose() } finally { $response.Close() }
        }
    }
    $worker = {
        param ($module, $command, $arguments)
        $ErrorActionPreference = 'Stop'
        $loaded = Import-Module $module -PassThru -ErrorAction Stop
        if ($command -in 'Invoke-DhcpClient','Invoke-DhcpServer') {
            & $loaded {
                param($settings, $toolCommand)
                Invoke-NetworkToolsWebCommand $toolCommand $settings
            } $arguments $command
            return
        }
        if ($command -eq 'Restart-NetworkToolsXdpDriver') {
            & $loaded { param($settings) Restart-NetworkToolsXdpDriver @settings } $arguments
            return
        }
        if ($command -eq 'Get-TlsCertificate' -and $arguments.Contains('CertificateData')) {
            try { & $loaded { param ($settings) Get-TlsInspectorFileReport @settings } $arguments }
            finally {
                [Array]::Clear($arguments.CertificateData, 0, $arguments.CertificateData.Length)
                if ($arguments.Password) { $arguments.Password.Dispose() }
                $arguments.Clear()
            }
            return
        }
        if ($command -ne 'Invoke-DnsQuery') {
            & ("Network-Tools\" + $command) @arguments
            return
        }
        $stopToken = $arguments.StopToken
        while (!$stopToken.IsCancellationRequested) {
            $result = Network-Tools\Invoke-DnsQuery @arguments -AsObject
            if ($stopToken.IsCancellationRequested) { return }
            $earliestRefresh = $result.Time.AddSeconds(30)
            if ($result.RefreshAt -lt $earliestRefresh) { $result.RefreshAt = $earliestRefresh }
            $result
            while (!$stopToken.IsCancellationRequested -and $result.RefreshAt -gt [datetime]::UtcNow) {
                $remaining = ($result.RefreshAt - [datetime]::UtcNow).TotalMilliseconds
                [void]$stopToken.WaitHandle.WaitOne([int][Math]::Clamp([Math]::Ceiling($remaining), 1, 60000))
            }
        }
    }
    $sendSenderJson = {
        param ($Response, $Value, [int]$StatusCode = 200, [int]$Depth = 5)
        $Response.StatusCode = $StatusCode
        $Response.ContentType = 'application/json; charset=utf-8'
        $Response.Headers['Cache-Control'] = 'no-store'
        $payload = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $Value -Depth $Depth -Compress))
        $Response.OutputStream.Write($payload, 0, $payload.Length)
    }
    $startCapabilityRequest = {
        param ($Response, [string]$Kind, [string]$AdapterName, [bool]$ProbeTransports)

        if ($capabilityRequests.Count -ge 8) {
            if ($Response) { $Response.StatusCode = 503 }
            return $false
        }
        if ($Response -and $Kind -ne 'sender') {
            $pendingDetails = $capabilityRequests.Where({ $_.Kind -ne 'sender' }, 'First')[0]
            if ($pendingDetails) {
                if ($pendingDetails.Replies.Count -ge 8) { $Response.StatusCode = 503; return $false }
                $pendingDetails.Replies.Add(@{ Response = $Response; Kind = $Kind })
                return $true
            }
        }
        $job = Start-ThreadJob -ThrottleLimit ($capacity + 8) -ArgumentList $manifest,$Kind,$AdapterName,$ProbeTransports,$xdpPendingRestart,$namespace,$dhcpAvailable -ScriptBlock {
            param ($ModulePath, $Kind, $AdapterName, $ProbeTransports, $PendingRestart, $Namespace, $DhcpAvailable)
            $ErrorActionPreference = 'Stop'
            $module = Import-Module $ModulePath -PassThru
            & $module {
                param ($Kind, $AdapterName, $ProbeTransports, $PendingRestart, $Namespace, $DhcpAvailable)
                # Adapter enumeration and driver probes can take seconds, even on a warm process.
                if ($Kind -eq 'sender') {
                    $adapters = @(Get-DiscoverySenderAdapters | Sort-Object Name)
                    $result = Get-DiscoverySenderAccess $AdapterName -AdapterList $adapters -ProbeTransports:$ProbeTransports -PendingRestart:$PendingRestart
                    $result.adapters = @($adapters | ForEach-Object Name)
                    $result.automaticAdapter = (Select-DhcpAutomaticAdapter $adapters).Name
                    return $result
                }

                $networkInterfaces = [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()
                $allAdapters = @(Get-DhcpAdapters -IncludeDown -NetworkInterfaces $networkInterfaces | Sort-Object Name)
                $adapters = @($allAdapters.Where({ Test-NetworkAdapterUp $_ }))
                $listenerUdpPortsByAdapter = @{}
                $result = @{
                    adapters = @($adapters | ForEach-Object Name)
                    serverAdapters = @($allAdapters | ForEach-Object Name)
                    automaticAdapter = (Select-DhcpAutomaticAdapter $adapters).Name
                    xdp = Get-DhcpXdpAccess $Namespace $DhcpAvailable -PendingRestart:$PendingRestart
                    npcap = Get-NpcapAccess $DhcpAvailable
                    listenAddresses = @(
                        foreach ($adapter in $networkInterfaces) {
                            if (!(Test-NetworkAdapterUp $adapter)) { continue }
                            $properties = $adapter.GetIPProperties()
                            if ($IsLinux -and $adapter -in $adapters) {
                                $listenerUdpPortsByAdapter[$adapter.Name] = Get-DiscoveryListenerUdpPorts $adapter $properties
                            }
                            foreach ($ip in $properties.UnicastAddresses) {
                                @{ value = $ip.Address.ToString(); label = $adapter.Name }
                            }
                        }
                    )
                }
                if ($IsLinux) { $result.listenerUdpPortsByAdapter = $listenerUdpPortsByAdapter }
                $senderAdapters = @(Get-DiscoverySenderAdapters $adapters)
                $result.senderAdapters = @($senderAdapters | ForEach-Object Name)
                $result.senderAutomaticAdapter = (Select-DhcpAutomaticAdapter $senderAdapters).Name
                $result
            } $Kind $AdapterName $ProbeTransports $PendingRestart $Namespace $DhcpAvailable
        }
        $wakeup.WatchJob($job, $false)
        $replies = [Collections.Generic.List[object]]::new()
        if ($Response) { $replies.Add(@{ Response = $Response; Kind = $Kind }) }
        $capabilityRequests.Add(@{ Job = $job; Replies = $replies; Kind = $Kind })
        $true
    }

    $startNtpDhcpLookup = {
        # The web server owns the subscription from before the first lookup
        # and can dispose it even if the worker is still waiting for DHCP.
        if (!$ntpDhcp.Watch) {
            Initialize-NetworkToolsWebNetworkWatch
            $ntpDhcp.Watch = [NetworkTools.WebNetworkWatch]::new($wakeup.Notify)
        }
        $ntpDhcp.Job = Start-ThreadJob -ThrottleLimit ($capacity + 8) -ArgumentList $manifest,$ntpDhcp.Watch.Revision -ScriptBlock {
            param ($ModulePath, $Revision)
            $ErrorActionPreference = 'Stop'
            $module = Import-Module $ModulePath -PassThru
            & $module {
                param ($Revision)
                $found = try { Get-NtpDhcpServers } catch {
                    @{ Servers = @(); Problem = "Could not check DHCP for NTP servers. $($_.Exception.GetBaseException().Message)" }
                }
                @{ Revision = $Revision; View = @{ servers = @($found.Servers); problem = $found.Problem } }
            } $Revision
        }
        $wakeup.WatchJob($ntpDhcp.Job, $false)
    }

    $makeStartupCatalog = {
        $json = ConvertTo-Json -InputObject $catalog -Depth 10 -Compress
        # Escape '<' so catalog text cannot close the inert JSON element in the HTML document.
        @{
            Bytes = [Text.Encoding]::UTF8.GetBytes($json)
            Element = '<script id="startup-catalog" type="application/json">' + $json.Replace('<', '\u003c') + '</script>'
        }
    }

    try {
        for ($attempt = 0; $attempt -lt $maxAttempts; $attempt++) {
            $listenPort = $candidatePorts[$attempt]
            if (!$listenPort) {
                # HttpListener requires a concrete port, so ask a temporary TCP socket
                # for an OS-assigned port and let the HTTP bind detect any race.
                $probe = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
                try {
                    $probe.Start()
                    $listenPort = $probe.LocalEndpoint.Port
                } finally {
                    $probe.Stop()
                }
            }
            $address = "http://127.0.0.1:$listenPort"
            $listener = [Net.HttpListener]::new()
            $listener.Prefixes.Add("$address/")
            try {
                $listener.Start()
                break
            } catch [Net.HttpListenerException] {
                $code = $_.Exception.GetBaseException().NativeErrorCode
                if ($explicitPort -or $code -notin $portConflictCodes) { throw }
                if ($attempt -eq $maxAttempts - 1) {
                    throw 'Could not find an available port for the web UI. Specify a port with -Port.'
                }
                $listener.Close()
            }
        }
        $authority = ([uri]$address).Authority
        $agentContext.Address = $address
        $agentContext.Port = $listenPort
        $catalog.agent = @{
            port = $listenPort; defaultPorts = $script:NetworkToolsWebPorts; mcpUrl = "$address/mcp"; skillUrl = "$address/agents/skill.md"
            bridgeCommand = Get-NetworkToolsAgentCommandLine 'Start-NetworkToolsMcpBridge'
            clientCommand = Get-NetworkToolsAgentCommandLine 'Invoke-NetworkToolsMcpClient'
        }
        $catalog.capabilitiesPending = $true
        $startupCatalog = & $makeStartupCatalog
        [void](& $startCapabilityRequest $null 'details')
        Write-Host "Network Tools is listening at $address/  (Ctrl+C to stop)"
        if ($savingOff) { Write-Host $savingOff }
        if (!$NoBrowser) {
            $browserUrl = "$address/"
            try { [void][Diagnostics.Process]::Start([Diagnostics.ProcessStartInfo]@{ FileName = $browserUrl; UseShellExecute = $true }) }
            catch { Write-Warning "Open $browserUrl in a browser." }
        }
        $pending = $listener.GetContextAsync()
        $traceHub = $null
        $networkElevation = $null
        $networkApproval = $null
        $networkElevationState = if ($directAccess) { 'Direct' } else { 'Inactive' }
        $missingElevationWorkers = @()
        $traceJobs = [Collections.Generic.List[object]]::new()
        $traceWarnings = New-NetworkTraceWarnings
        $traceLookups = [Collections.Generic.List[object]]::new()
        $runTraceOperation = {
            param ($operation, $response, $ip)
            $selectedTrace = [string]$operation.trace
            $selectedPeer = [string]$operation.selectedPeer
            switch ($operation.action) {
                'view' {}
                'save' {
                    $name = [string]$operation.file
                    if (!$name -or $name -match '[/\\:\x00-\x1f]' -or $name -notmatch '\.csv$') { throw 'Enter a CSV filename.' }
                    $directory = Resolve-TftpWebPath $operation.directory
                    if ($IsWindows -and ($directory.StartsWith('\\') -or
                        [IO.DriveInfo]::new([IO.Path]::GetPathRoot($directory)).DriveType -eq [IO.DriveType]::Network)) {
                        throw 'Choose a folder on a local drive.'
                    }
                    $csvFile = [IO.Path]::Combine($directory, $name)
                    Assert-NetworkToolsOutputPath $csvFile
                    $null = $traceHub.SaveCsv($selectedPeer, $selectedTrace, $csvFile,
                        ($operation.append -is [bool] -and $operation.append), ($operation.omitSourceKey -is [bool] -and $operation.omitSourceKey))
                }
                'listen' {
                    $local = ConvertTo-NetworkInput $operation.address -Field 'Listen address'
                    $traceHub.Listen($local.ToString(), [int]$operation.port)
                }
                'stop' { $traceHub.StopListening() }
                'pair' { [void]$traceHub.Pair($ip.ToString(), [int]$operation.port, $null, [string]$operation.address) }
                'name' { $traceHub.SetDisplayName([string]$operation.name) }
                'local' {
                    $selectedTrace = $traceHub.StartLocal($ip.ToString(), [int]$operation.rounds, $operation.hops, $operation.timeout, ($operation.probe ?? 'Auto'), ($operation.provider ?? 'PacketMonitor'))
                    $selectedPeer = ''
                }
                'compare' {
                    $recipients = [string[]]($operation.peers ?? $operation.peer)
                    $selectedTrace = $traceHub.CompareMany($recipients, $ip.ToString(), [int]$operation.rounds, $operation.hops, $operation.timeout, ($operation.probe ?? 'Auto'), ($operation.provider ?? 'PacketMonitor'))
                    $selectedPeer = $recipients[0]
                }
                default {
                    $traceHub.Change($operation.peer, $operation.action, $selectedTrace, $operation.key)
                    if ($operation.action -eq 'open') { $selectedPeer = $operation.peer }
                    elseif ($operation.ContainsKey('selectedTrace')) { $selectedTrace = $operation.selectedTrace }
                }
            }
            if ($operation.action -in 'local','compare','open') {
                $traceHub.ResolveNames($selectedTrace,$selectedPeer,($operation.resolveDns -is [bool] -and $operation.resolveDns))
            }
            # The HTTP snapshot seeds only this page's existing event connection.
            # DNS resolutions can finish out of order, so an older action must
            # never redirect a newer subscription.
            $feed = $traceHub.Subscribe($selectedTrace, $selectedPeer)
            $view = $traceHub.ReadFeed($feed)
            if ($operation.eventOwner) {
                # A previous connection can linger until its next write fails.
                # Only the newest stream for this document gets the new cursor.
                foreach ($page in $clients.Where({ $_.Owner -ceq $operation.eventOwner }, 'Last')) {
                    if ($page.TraceWatch -gt $operation.watch) { continue }
                    $page.TraceWatch = $operation.watch
                    $page.TraceFeed = $feed
                    $page.TraceRevision = -1
                }
            }
            if ($operation.action -in 'compare','local') {
                $captureId = if ($selectedPeer) {
                    $view.peers.Where({ $_.id -ceq $selectedPeer }).traces.Where({ $_.id -ceq $selectedTrace })[0].captureId
                } else { $selectedTrace }
                Sync-NetworkToolsAgentTraces $agentContext $captureId $operation.agentTicket
            }
            & $sendAgentJson $response @{ selected = $selectedTrace; view = $view }
        }
        $shutdownRequested = $false
        while ($listener.IsListening -and !$shutdownRequested -and !$pipelineStopToken.IsCancellationRequested) {
            # Observe before draining so a notification racing this pass cannot be lost.
            $changed = $wakeup.Observe()
            if ($networkApproval -and $networkApproval.Task.IsCompleted) {
                try {
                    $networkApproval.Task.GetAwaiter().GetResult()
                    try { & $sendAgentJson $networkApproval.Response ($networkElevation.GetStatus()) } catch {}
                } catch {
                    try { & $sendAgentText $networkApproval.Response 409 (Get-NetworkTraceError $_.Exception) } catch {}
                } finally {
                    try { $networkApproval.Response.Close() } catch {}
                    $networkApproval = $null
                }
            }
            if ($traceHub) { Update-NetworkTraceJobs $traceHub $traceJobs $manifest $capacity -Wakeup $wakeup -Reported $traceWarnings -ElevationGrant $networkElevation }
            if ($networkElevation) {
                $accessStatus = $networkElevation.GetStatus()
                if ($accessStatus.State -cne $networkElevationState -or
                    ($accessStatus.MissingWorkers -join ',') -cne ($missingElevationWorkers -join ',')) {
                    $networkElevationState = $accessStatus.State
                    $missingElevationWorkers = @($accessStatus.MissingWorkers)
                    $version++
                }
            }
            # Resolve once on the requesting host without blocking other tabs, incoming peers or trace jobs.
            foreach ($lookup in $traceLookups.ToArray()) {
                if (!$lookup.Task.IsCompleted -and $lookup.Deadline -gt [datetime]::UtcNow) { continue }
                [void]$traceLookups.Remove($lookup)
                try {
                    if ($lookup.Operation.action -eq 'words') {
                        $words = if ($lookup.Task.IsCompletedSuccessfully) { $lookup.Task.Result }
                        & $sendAgentJson $lookup.Response @{ key = $lookup.Operation.key; words = $words }
                    } elseif (!$lookup.Task.IsCompletedSuccessfully -or !$lookup.Task.Result.Length) {
                        & $sendAgentText $lookup.Response 400 "Could not resolve '$($lookup.Name)'. Check the hostname or enter an IP address."
                    } else {
                        & $runTraceOperation $lookup.Operation $lookup.Response $lookup.Task.Result[0]
                    }
                } catch {
                    try { & $sendAgentText $lookup.Response 400 $_.Exception.GetBaseException().Message } catch {}
                } finally { try { $lookup.Response.Close() } catch {} }
            }
            if ($hostJob -and $hostJob.State -in 'Completed','Failed','Stopped') {
                $hostBytes = Receive-Job $hostJob -ErrorAction SilentlyContinue -WarningAction SilentlyContinue
                Remove-Job $hostJob -Force
                $hostJob = $null
                $hostCollectedAt = [datetime]::UtcNow
                foreach ($hostResponse in $hostRequests) {
                    try {
                        if (!$hostBytes) { $hostResponse.StatusCode = 503; $hostResponse.Close(); continue }
                        $hostResponse.ContentType = 'application/json; charset=utf-8'
                        if (!(& $writeWebBytes $hostResponse $hostBytes)) { $hostResponse.Close() }
                    } catch { $hostResponse.Abort() }
                }
                $hostRequests.Clear()
            }
            if ($ntpDhcp.Job -and $ntpDhcp.Job.State -in 'Completed','Failed','Stopped') {
                $found = Receive-Job $ntpDhcp.Job -ErrorAction SilentlyContinue -WarningAction SilentlyContinue
                Remove-Job $ntpDhcp.Job -Force
                $ntpDhcp.Job = $null
                # The network changed during the lookup, so its answer may describe the old one.
                if ($found -and $found.Revision -ne $ntpDhcp.Watch.Revision) { & $startNtpDhcpLookup }
                else {
                    foreach ($ntpResponse in $ntpDhcp.Requests) {
                        try {
                            if ($found) { & $sendSenderJson $ntpResponse $found.View } else { $ntpResponse.StatusCode = 503 }
                            $ntpResponse.Close()
                        } catch { $ntpResponse.Abort() }
                    }
                    $ntpDhcp.Requests.Clear()
                }
            }
            if ($ntpDhcp.Watch -and $ntpDhcp.Watch.Revision -ne $ntpDhcp.Revision) {
                $ntpDhcp.Revision = $ntpDhcp.Watch.Revision
                $version++
            }
            foreach ($capabilityRequest in $capabilityRequests.ToArray()) {
                if ($capabilityRequest.Job.State -notin 'Completed','Failed','Stopped') { continue }
                $capabilityError = $null
                try {
                    $result = Receive-Job $capabilityRequest.Job -ErrorAction Stop
                    if ($null -eq $result) { throw 'The network capability check returned no result.' }
                    if ($capabilityRequest.Kind -eq 'sender' -and $IsLinux) {
                        $result.canElevate = $canElevateDhcp -and !$result.adapterReason
                    }
                    if ($capabilityRequest.Kind -in 'details','catalog') {
                        $catalog.fields.InterfaceName.options = $result.adapters
                        $dhcpServerTool.overrides.InterfaceName.options = $result.serverAdapters
                        $catalog.fields.ListenAddress.suggestions = $result.listenAddresses
                        $ntpListenerTool.overrides.ListenAddress.suggestions = $catalog.fields.ListenAddress.suggestions
                        $catalog.dhcpAccess.automaticAdapter = $catalog.discoveryAccess.automaticAdapter = $result.automaticAdapter
                        $catalog.dhcpAccess.xdp = $result.xdp
                        $catalog.discoveryAccess.npcap = $result.npcap
                        if ($IsLinux) { $catalog.discoveryAccess.listenerUdpPortsByAdapter = $result.listenerUdpPortsByAdapter }
                        foreach ($npcapField in $npcapFields) {
                            $npcapField.disabled = !$result.npcap.available
                            $npcapField.disabledReason = $result.npcap.reason
                        }
                        $field = $senderAdapterField.Clone()
                        $field.options = $result.senderAdapters
                        if ($result.senderAutomaticAdapter) { $field.defaultLabel = $catalog.fields.InterfaceName.defaultLabel }
                        $discoverySenderTool.overrides.InterfaceName = $field
                        [void]$catalog.Remove('capabilitiesPending')
                        $catalog.capabilitiesRefreshAfter = [datetimeoffset]::UtcNow.AddSeconds(30).ToUnixTimeMilliseconds()
                        $startupCatalog = & $makeStartupCatalog
                        $staticCache.Remove('index.html')
                    }
                } catch {
                    $capabilityError = $_.Exception.GetBaseException().Message
                    if ($catalog.capabilitiesPending -and $capabilityRequest.Kind -ne 'sender') {
                        $agentContext.CapabilityCheckError = "Local adapter checks failed: $capabilityError"
                    }
                } finally {
                    Remove-Job $capabilityRequest.Job -Force
                    [void]$capabilityRequests.Remove($capabilityRequest)
                }
                foreach ($reply in $capabilityRequest.Replies) {
                    try {
                        if ($capabilityError) { & $sendSenderJson $reply.Response @{ message = $capabilityError } 500 }
                        elseif ($reply.Kind -eq 'catalog') { & $sendSenderJson $reply.Response $catalog -Depth 10 }
                        else { & $sendSenderJson $reply.Response $result }
                        $reply.Response.Close()
                    } catch { $reply.Response.Abort() }
                }
            }
            foreach ($editor in @($snmpValidations.Keys)) {
                $batch = $snmpValidations[$editor]
                if ($batch.Job -and $batch.Job.State -in 'Completed','Failed','Stopped') {
                    try {
                        if ($batch.Response) {
                            $result = Receive-Job $batch.Job -ErrorAction Stop
                            if (!$result) { throw 'The SNMP validator returned no result.' }
                            & $sendSenderJson $batch.Response $result
                            $batch.Response.Close()
                        }
                    } catch {
                        $batch.Response.Abort()
                    } finally {
                        Remove-Job $batch.Job
                        $batch.Stop.Dispose()
                        $batch.Job = $batch.Stop = $batch.Response = $null
                    }
                }
                if ($batch.Job) { continue }
                if (!$batch.Next) { $snmpValidations.Remove($editor); continue }
                $next = $batch.Next
                $batch.Next = $null
                $batch.Stop = [Threading.CancellationTokenSource]::new()
                try {
                    $batch.Job = Start-ThreadJob -ScriptBlock $snmpValidator -ThrottleLimit ($capacity + $snmpValidationLimit + 2) `
                        -ArgumentList $manifest,$next.Value,$batch.Stop.Token
                    $wakeup.WatchJob($batch.Job, $false)
                    $batch.Response = $next.Response
                } catch {
                    $batch.Stop.Dispose()
                    $next.Response.StatusCode = 500
                    $next.Response.Close()
                    $snmpValidations.Remove($editor)
                }
            }
            if ($xdpInstall -and $xdpInstall.Job.State -in 'Completed','Failed','Stopped') {
                $setupWarnings = @()
                try {
                    $result = Receive-Job $xdpInstall.Job -ErrorAction Stop -WarningAction SilentlyContinue -WarningVariable setupWarnings
                    if (!$result) { throw 'The XDP installer returned no result.' }
                    if ($setupWarnings.Count) { $result.message += ' ' + ($setupWarnings -join ' ') }
                    $xdpPendingRestart = $result.state -eq 'PendingRestart'
                    & $sendSenderJson $xdpInstall.Response $result
                    $xdpInstall.Response.Close()
                } catch {
                    try {
                        $setupError = (@($_.Exception.GetBaseException().Message) + $setupWarnings) -join ' '
                        & $sendSenderJson $xdpInstall.Response @{ message = $setupError } 500
                        $xdpInstall.Response.Close()
                    } catch { $xdpInstall.Response.Abort() }
                } finally {
                    Remove-Job $xdpInstall.Job -Force
                    $xdpInstall = $null
                }
            }
            foreach ($load in $certificateLoads.ToArray()) {
                if ($load.Job.State -notin 'Completed','Failed','Stopped') { continue }
                try {
                    $types = Receive-Job $load.Job -ErrorAction Stop
                    $certificateTools = $types.Tools
                    if ($types.Reader) { $certificateReader = $types.Reader }
                    $leafReader = if ($load.Host) { $certificateReader }
                    $certificateTools::Begin($load.Context, $address, $leafReader, $load.Host, $load.Name, $load.Port)
                } catch {
                    try {
                        & $sendAgentText $load.Context.Response 500 "Could not load certificate tools. $($_.Exception.GetBaseException().Message)"
                        $load.Context.Response.Close()
                    }
                    catch { $load.Context.Response.Abort() }
                } finally {
                    Remove-Job $load.Job -Force
                    [void]$certificateLoads.Remove($load)
                }
            }
            foreach ($download in $downloads.ToArray()) {
                if ($download.Copy.IsCompleted) {
                    try { [void]$download.Copy.GetAwaiter().GetResult(); $download.Response.Close() } catch { $download.Response.Abort() }
                    if ($download.File) { $download.File.Dispose() }
                    [void]$downloads.Remove($download)
                }
            }
            foreach ($transfer in $tftpTransfers.Values) {
                if (!$transfer.Stop) { continue }
                if ($transfer.Response -and ($transfer.Staged.Task.IsCompletedSuccessfully -or $transfer.Task.IsCompleted)) {
                    try {
                        if ($transfer.Staged.Task.IsCompletedSuccessfully) {
                            $transfer.Response.StatusCode = 202
                            $transfer.Response.Close()
                        } else { $transfer.Response.Abort() }
                    } catch {} finally { $transfer.Response = $null }
                }
                if (!$transfer.Task.IsCompleted) { continue }
                try {
                    $transfer.View.bytes = $transfer.Task.GetAwaiter().GetResult()
                    $transfer.View.status = 'Completed'
                } catch {
                    $transfer.View.status = if ($transfer.Task.IsCanceled) { 'Stopped' } else { 'Failed' }
                    $transfer.View.message = if ($transfer.Task.IsCanceled) { 'Transfer stopped.' }
                        else { $_.Exception.GetBaseException().Message }
                } finally {
                    $transfer.Stop.Dispose()
                    $transfer.Stop = $null
                    $transfer.Task = $null
                    $transfer.Staged = $null
                    if ($transfer.AgentRun) { Register-NetworkToolsAgentRunEnd $agent $transfer.AgentRun }
                    $version++
                }
            }
            foreach ($download in $packetDownloads.ToArray()) {
                if ($download.Job.State -in 'Completed','Failed','Stopped') {
                    Remove-Job $download.Job -Force
                    [void]$packetDownloads.Remove($download)
                }
            }
            foreach ($run in @($runs.Values)) {
                $before = $version
                if ($run.DnsListener -and $run.DnsListener.Error) {
                    $run.View.status = 'Failed'
                    $run.View.message = $run.DnsListener.Error
                    $run.DnsListener.Dispose()
                    $run.DnsListener = $null
                    Register-NetworkToolsAgentRunEnd $agent $run
                    $run.Version = ++$version
                }
                if ($run.Owner) {
                    $now = [datetime]::UtcNow
                    if ($clients.Where({ $_.Owner -ceq $run.Owner }, 'First').Count) { $run.OwnerUntil = $now.AddSeconds(20) }
                    if (!$run.Closing -and $now -ge $run.OwnerUntil) {
                        if (!$run.Job) { $runs.Remove($run.Key); $version++; continue }
                        $run.Closing = $true
                        $run.StopSource.Cancel()
                        $version++
                    }
                }
                # The writer can finish long after the listener or start on a stopped log.
                if ($run.View.tool -eq 'syslog' -and $run.NextRefresh -le [datetime]::UtcNow -and
                    (Update-SyslogWebView $syslogLog $run.View)) {
                    $run.NextRefresh = [datetime]::UtcNow.AddMilliseconds(200)
                    $run.Version = ++$version
                }
                if (!$run.Job) { continue }
                $job = $run.Job
                $warnings = @()
                $errorsSeen = @()
                $complete = $job.State -in 'Failed','Stopped','Completed'
                $records = @(Receive-Job $job -ErrorAction SilentlyContinue -ErrorVariable errorsSeen -WarningAction SilentlyContinue -WarningVariable warnings)
                if ($run.View.tool -eq 'bandwidth' -and $warnings.Count) {
                    $messages = @($run.View.warnings) + @($warnings | ForEach-Object { [string]$_ })
                    $run.View.warnings = @($messages | Where-Object { $_ } | Select-Object -Last 64 -Unique)
                }
                foreach ($msg in @($errorsSeen) + @($warnings)) {
                    if ($msg) { $run.View.message = [string]$msg; $version++ }
                }
                foreach ($record in $records) {
                    if ($null -ne $run.DiscoveryEvidence -and $record.Time -lt $run.DiscoveryResetAfter) { continue }
                    if ($run.View.tool -eq 'snmp') {
                        $run.View.browser = $record
                    } elseif ($run.View.tool -eq 'monitor') {
                        $run.View.monitor = $record
                    } elseif ($run.View.tool -eq 'dns') {
                        $run.View.dns = $record
                    } elseif ($run.View.tool -eq 'tls') {
                        $run.View.tls = $record
                    } elseif ($run.View.tool -in 'ntpserver','syslog' -and $record.Event -eq 'Listening') {
                        $run.View.listening = $record
                    } elseif ($run.View.tool -eq 'syslog' -and $record.Event -eq 'Rate') {
                        $run.View.rate = $record
                    } elseif ($record.PSObject.TypeNames -contains 'NetworkTools.DhcpServerSnapshot') {
                        $run.View.leases = $record.Leases
                    } elseif ($run.View.tool -eq 'discovery-sender') {
                        $run.View.sender[$record.Protocol] = $record
                    } elseif ($record.PSObject.TypeNames -contains 'NetworkTools.BandwidthTestSnapshot') {
                        $run.View.live = $record
                    } elseif ($record.PSObject.TypeNames -contains 'NetworkTools.BandwidthTestRecording') {
                        foreach ($name in $record.Files.Keys) {
                            $run.Recording[$name] = $record.Files[$name]
                            if ($name -notin $run.View.files) { $run.View.files += $name }
                        }
                        if ($record.Files.ContainsKey('plot.svg')) {
                            $run.Stamp++
                            $run.View.plot = "/recordings/$($run.View.id)/plot.svg?v=$($run.Stamp)"
                        }
                    } elseif ($record.PSObject.TypeNames -contains 'NetworkTools.ScanLimits' -and $run.View.tool -eq 'scan') {
                        $run.View.scanLimits = @{ prefixCapped = $record.PrefixCapped; totalCapped = $record.TotalCapped }
                    } elseif ($record.PSObject.TypeNames -contains 'NetworkTools.ScanUpdate' -and $run.View.tool -eq 'scan') {
                        $row = $run.ScanRows[$record.IPAddress]
                        if (!$row) { continue }
                        $row.Hostname = $record.Hostname
                        $row.MACAddress = $record.MACAddress
                        $row.MACVendor = $record.MACVendor
                    } elseif ($run.View.tool -eq 'traceroute') {
                        Update-NetworkTraceWebRow $run $record
                    } elseif ($null -ne $run.DiscoveryEvidence) {
                        if ($run.DiscoveryPackets.Count -ge $discoveryPacketLimit) { [void]$run.DiscoveryPackets.Dequeue() }
                        $historyIdentity = if ($record.ClaimId) { $record.ClaimId }
                            else { @($record.Source, $record.SourceMac, (Get-DiscoveryEvidenceSubject $record)) -join [char]0 }
                        $record | Add-Member -NotePropertyMembers @{
                            PacketNumber = ++$run.View.packetNumber
                            HistorySource = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(
                                (@($record.InterfaceName, $record.Details.VlanTags, $historyIdentity) -join [char]0)))
                        }
                        $run.DiscoveryPackets.Enqueue($record)
                        $run.View.packetCount = $run.DiscoveryPackets.Count
                        Add-DiscoveryEvidence $run.DiscoveryEvidence $record
                    } else {
                        if ($run.View.rows.Count -eq $run.RowLimit) {
                            $removed = $run.View.rows.Dequeue()
                            if ($run.ScanRows) { $run.ScanRows.Remove($removed.IPAddress) }
                            $run.View.omitted++
                        }
                        if ($run.View.tool -eq 'scan') { $run.ScanRows[$record.IPAddress] = $record }
                        $run.View.rows.Enqueue($record)
                    }
                    $version++
                }
                if ($complete -and $run.View.tool -eq 'syslog') {
                    $syslogLog.RequestFinish()
                    $null = Update-SyslogWebView $syslogLog $run.View
                }
                if ($records.Count -and $null -ne $run.DiscoveryEvidence) {
                    $run.View.discovery = @($run.DiscoveryEvidence.Values)
                }
                if ($run.Plot) {
                    $file = [IO.FileInfo]::new($run.Plot)
                    if ($file.Exists -and $file.LastWriteTimeUtc.Ticks -ne $run.Stamp) {
                        $run.Stamp = $file.LastWriteTimeUtc.Ticks
                        $run.View.plot = "/recordings/$($run.View.id)/plot.svg?v=$($run.Stamp)"
                        $version++
                    }
                }
                if ($run.View.live -and 'samples.csv' -notin $run.View.files -and
                    ($run.MemoryCsv -or ($run.Folder -and [IO.File]::Exists((Join-Path $run.Folder 'samples.csv'))))) {
                    $run.View.files += 'samples.csv'
                    $version++
                }
                if ($complete) {
                    if ($job.State -eq 'Failed' -and $job.JobStateInfo.Reason) {
                        $run.View.message = if ($run.View.tool -eq 'traceroute') { Get-NetworkTraceError $job.JobStateInfo.Reason }
                            else { $job.JobStateInfo.Reason.Message }
                    }
                    $run.View.status = if ($run.StopSource -and $run.StopSource.IsCancellationRequested -and $job.State -eq 'Completed') {
                        'Stopped'
                    } else { $job.State.ToString() }
                    if ($run.StopSource) { $run.StopSource.Dispose(); $run.StopSource = $null }
                    if ($run.SendEarly) { $run.SendEarly.Dispose(); $run.SendEarly = $null }
                    if ($run.PlotWatcher) { $run.PlotWatcher.Dispose(); $run.PlotWatcher = $null }
                    $run.Job = $null
                    Register-NetworkToolsAgentRunEnd $agent $run
                    Remove-Job $job -Force
                    if ($run.Closing) { $runs.Remove($run.Key) }
                    $version++
                }
                if ($version -ne $before) { $run.Version = $version }
            }

            if ($traceHub) { Sync-NetworkToolsAgentTraces $agentContext }
            Update-NetworkToolsAgentPrefills $agent $runs['snmpserver']
            foreach ($wait in $agentWaits.ToArray()) {
                $reply = Complete-NetworkToolsAgentWait $wait $agentContext
                if ($null -eq $reply) { continue }
                [void]$agentWaits.Remove($wait)
                if ($wait.Graph) {
                    $agent.Graphs.Remove($wait.Graph.id)
                    $agent.Dirty = $true
                }
                try {
                    & $sendAgentJson $wait.Response $reply
                    $wait.Response.Close()
                } catch { try { $wait.Response.Abort() } catch {} }
            }
            foreach ($stream in $agentStreams.ToArray()) {
                try {
                    if ($stream.Write -and !$stream.Write.IsCompleted) {
                        if (([datetime]::UtcNow - $stream.Last).TotalSeconds -gt 15) { throw 'Agent event write timed out' }
                        continue
                    }
                    if ($stream.Write) { [void]$stream.Write.GetAwaiter().GetResult(); $stream.Write = $null }
                    if ($stream.Done) {
                        $stream.Response.Close()
                        [void]$agentStreams.Remove($stream)
                        continue
                    }
                    if ($stream.Deadline -and [datetime]::UtcNow -ge $stream.Deadline -and $agent.Seq -le $stream.Cursor) {
                        try { $state = Get-NetworkToolsAgentRunState $agentContext $stream.Ref } catch { $state = @{ status = 'Unknown' } }
                        $timedOut = [ordered]@{ type = 'wait-timeout'; run = $state.run; ticket = $state.ticket; status = $state.status
                            next = 'The run has not finished. Run the same wait again to keep waiting.' }
                        $bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $timedOut -Compress) + "`n")
                        $stream.Write = $stream.Response.OutputStream.WriteAsync($bytes, 0, $bytes.Length)
                        $stream.Last = [datetime]::UtcNow
                        $stream.Done = $true
                        continue
                    }
                    $lines = if ($agent.Seq -gt $stream.Cursor) {
                        foreach ($agentEvent in $agent.Events) {
                            if ($agentEvent.seq -le $stream.Cursor -or $stream.Done) { continue }
                            if ($stream.Ref) {
                                if (!(Test-NetworkToolsAgentWaitEvent $stream $agentEvent)) { continue }
                                $stream.Done = $true
                            }
                            ConvertTo-Json -InputObject $agentEvent -Depth 10 -Compress
                        }
                        $stream.Cursor = $agent.Seq
                    }
                    # An empty line keeps idle connections detectable after their clients disconnect.
                    if (!$lines -and ([datetime]::UtcNow - $stream.Last).TotalSeconds -lt 5) { continue }
                    $bytes = [Text.Encoding]::UTF8.GetBytes((@($lines) -join "`n") + "`n")
                    $stream.Write = $stream.Response.OutputStream.WriteAsync($bytes, 0, $bytes.Length)
                    $stream.Last = [datetime]::UtcNow
                } catch {
                    try { $stream.Response.Abort() } catch {}
                    [void]$agentStreams.Remove($stream)
                }
            }
            if ($agent.Dirty -or $agentContext.Changed -or $agentContext.ChangedRuns.Count) {
                $version++
                foreach ($changedRun in $agentContext.ChangedRuns) { $changedRun.Version = $version }
                $agentContext.ChangedRuns.Clear()
                $agentContext.Changed = $false
                $agent.Dirty = $false
            }

            $traceRevision = if ($traceHub) { $traceHub.Revision } else { -1 }
            $traceActivity = $null
            foreach ($client in $clients.ToArray()) {
                try {
                    if ($client.Write -and !$client.Write.IsCompleted) {
                        if (([datetime]::UtcNow - $client.Last).TotalSeconds -gt 15) { throw 'Client write timed out' }
                        continue
                    }
                    if ($client.Write) { [void]$client.Write.GetAwaiter().GetResult(); $client.Write = $null }
                    $traceUpdate = $null
                    if ($traceHub -and $client.TraceRevision -ne $traceRevision -and $client.TraceAfter -le [datetime]::UtcNow) {
                        if (!$traceActivity) { $traceActivity = $traceHub.Activity() }
                        $client.TraceRevision = $traceRevision
                        # Coalesce bursts without waking an idle stream. Hidden workspaces
                        # only need changes to the two navigation indicators.
                        $client.TraceAfter = [datetime]::UtcNow.AddMilliseconds(80)
                        $badge = "$($traceActivity.running)/$($traceActivity.waiting)"
                        if ($client.TraceFeed -or $client.TraceBadge -cne $badge) {
                            $client.TraceBadge = $badge
                            $traceUpdate = @{ activity = $traceActivity; watch = $client.TraceWatch }
                            if ($client.TraceFeed) { $traceUpdate.view = $traceHub.ReadFeed($client.TraceFeed) }
                        }
                    }
                    if ($client.Version -ne $version) {
                        $views = @(foreach ($r in $runs.Values) {
                            if (!$r.Closing -and (!$r.Owner -or $r.Owner -ceq $client.Owner) -and $r.Version -gt $client.Version) { $r.View }
                        })
                        $json = ConvertTo-Json -InputObject @{
                            reset = ($client.Version -lt 0); monitors = $tabLists.monitor.ToArray(); dnsTabs = $tabLists.dns.ToArray()
                            dnsServers = $tabLists.dnsserver.ToArray(); snmpTabs = $tabLists.snmp.ToArray(); ntpServers = $tabLists.ntpserver.ToArray(); runs = $views
                            tftp = @(foreach ($transfer in $tftpTransfers.Values) { $transfer.View })
                            dhcpSlotsAvailable = $dhcpTabLimit - $runs.Values.Where({ $_.Owner }).Count
                            networkRevision = $ntpDhcp.Revision
                            agent = Get-NetworkToolsAgentView $agent
                            trace = $traceUpdate
                            networkAccess = $networkElevationState
                            missingElevationWorkers = $missingElevationWorkers
                        } -Depth 16 -Compress
                        $packet = "data: $json`n`n"
                    } elseif ($traceUpdate) {
                        $json = ConvertTo-Json -InputObject @{ trace = $traceUpdate; traceOnly = $true; runs = @() } -Depth 16 -Compress
                        $packet = "data: $json`n`n"
                    # Check sooner for disconnected browsers while their validation jobs hold slots.
                    } elseif (([datetime]::UtcNow - $client.Last).TotalSeconds -ge 10 -or
                        ($client.Owner -and ([datetime]::UtcNow - $client.Last).TotalMilliseconds -ge 500 -and
                            $snmpValidations.Values.Where({ $_.Owner -ceq $client.Owner }, 'First').Count)) {
                        $packet = ": keepalive`n`n"
                    } else { continue }
                    $bytes = [Text.Encoding]::UTF8.GetBytes($packet)
                    $client.Write = $client.Response.OutputStream.WriteAsync($bytes, 0, $bytes.Length)
                    $client.Last = [datetime]::UtcNow
                    $client.Version = $version
                } catch {
                    $client.Response.Abort()
                    [void]$clients.Remove($client)
                    if ($client.Owner -and !$clients.Where({ $_.Owner -ceq $client.Owner }, 'First').Count) {
                        foreach ($batch in $snmpValidations.Values.Where({ $_.Owner -ceq $client.Owner })) {
                            & $cancelSnmpValidation $batch
                        }
                    }
                }
            }

            if (!$pending.IsCompleted) {
                # Wait on new log data while idle. Only a pending batch needs a timer.
                $logSignal = if ($syslogLog) { $syslogLog.Changed }
                $logPending = $logSignal -and $logSignal.IsCompleted
                $tasks = [Threading.Tasks.Task[]]@(
                    $pending
                    $changed
                    if ($networkApproval) { $networkApproval.Task }
                    if ($logSignal -and !$logPending) { $logSignal }
                    foreach ($download in $downloads) { $download.Copy }
                    foreach ($lookup in $traceLookups) { $lookup.Task }
                    foreach ($client in $clients) { if ($client.Write) { $client.Write } }
                    foreach ($stream in $agentStreams) { if ($stream.Write) { $stream.Write } }
                    foreach ($transfer in $tftpTransfers.Values) {
                        if ($transfer.Task) { $transfer.Task }
                        if ($transfer.Response -and !$transfer.Staged.Task.IsFaulted -and !$transfer.Staged.Task.IsCanceled) { $transfer.Staged.Task }
                    }
                    foreach ($run in $runs.Values) { if ($run.DnsListener) { $run.DnsListener.Failure } }
                )
                $deadline = [datetime]::UtcNow.AddSeconds(5) # Owner leases, prefill expiry, and keepalives.
                if ($logPending -and $runs.syslog.NextRefresh -lt $deadline) {
                    $deadline = $runs.syslog.NextRefresh ?? [datetime]::UtcNow
                }
                if ($traceHub) {
                    $due = $traceHub.NextDeadline()
                    if ($due -lt $deadline) { $deadline = $due }
                }
                foreach ($lookup in $traceLookups) {
                    if ($lookup.Deadline -lt $deadline) { $deadline = $lookup.Deadline }
                }
                foreach ($wait in $agentWaits) {
                    if ($wait.Deadline -lt $deadline) { $deadline = $wait.Deadline }
                }
                foreach ($stream in $agentStreams) {
                    if (!$stream.Write -and $stream.Deadline -and $stream.Deadline -lt $deadline) { $deadline = $stream.Deadline }
                    $nextFrame = $stream.Last.AddSeconds($(if ($stream.Write) { 15 } else { 5 }))
                    if ($nextFrame -lt $deadline) { $deadline = $nextFrame }
                }
                foreach ($client in $clients) {
                    if (!$client.Write -and $client.TraceRevision -ne $traceRevision -and $client.TraceAfter -lt $deadline) {
                        $deadline = $client.TraceAfter
                    }
                    $nextFrame = $client.Last.AddSeconds($(if ($client.Write) { 15 } else { 10 }))
                    # Check sooner for disconnected browsers while their validation jobs hold slots.
                    if (!$client.Write -and $client.Owner -and $snmpValidations.Values.Where({ $_.Owner -ceq $client.Owner }, 'First').Count) {
                        $soon = $client.Last.AddMilliseconds(500)
                        if ($soon -lt $nextFrame) { $nextFrame = $soon }
                    }
                    if ($nextFrame -lt $deadline) { $deadline = $nextFrame }
                }
                $timeout = [int][Math]::Max(0, [Math]::Ceiling(($deadline - [datetime]::UtcNow).TotalMilliseconds))
                if ($legacyWait) {
                    & $legacyWait -Wakeup $wakeup -Tasks $tasks -Timeout $timeout
                } else {
                    try { [void][Threading.Tasks.Task]::WaitAny($tasks, $timeout, $pipelineStopToken) }
                    catch [OperationCanceledException] {
                        if (!$pipelineStopToken.IsCancellationRequested) { throw }
                        break
                    }
                }
                # Send queued state and reap any completed writes before handling another request.
                continue
            }
            $context = $pending.GetAwaiter().GetResult()
            $pending = $listener.GetContextAsync()
            $request = $context.Request
            $response = $context.Response
            $isStream = $false
            try {
                $response.Headers['Cache-Control'] = 'no-store'
                $response.Headers['X-Content-Type-Options'] = 'nosniff'
                $response.Headers['Content-Security-Policy'] = "default-src 'self'; img-src 'self' blob:; script-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
                if ($request.Headers['Host'] -cnotin $authority,"127.0.0.1:$listenPort" -or
                    ($request.Headers['Origin'] -and $request.Headers['Origin'] -cnotin "http://$authority",$address) -or
                    $request.Headers['Sec-Fetch-Site'] -eq 'cross-site') {
                    $response.StatusCode = 403
                    continue
                }
                $path = $request.Url.AbsolutePath
                if ($path -in '/help/catalog', '/help/document', '/help.html') {
                    if ($request.HttpMethod -cne 'GET') {
                        $response.Headers['Allow'] = 'GET'
                        $response.StatusCode = 405
                        continue
                    }
                    if ($path -ne '/help/catalog') {
                        $name = $request.QueryString['doc']
                        if (!$name -or !$helpDocuments.Contains($name)) { $response.StatusCode = 404; continue }
                        if ($path -eq '/help/document') {
                            & $sendAgentJson $response @{
                                markdown = [IO.File]::ReadAllText($helpDocuments[$name])
                                documents = @($helpDocuments.Keys)
                            }
                            continue
                        }
                    }
                }
                if (($IsWindows -or $IsLinux) -and $path -cmatch '^/network/access/(start|stop|status)$') {
                    $accessAction = $Matches[1]
                    if (!(Test-NetworkToolsWebAccessRequest $request $address)) {
                        $response.StatusCode = 403
                        continue
                    }
                    if ($accessAction -eq 'start' -and !$directAccess) {
                        $grantTool = $request.Headers['X-Network-Tools-Grant-Tool']
                        if ($grantTool -cnotin 'traceroute','dhcp','dhcpserver','discovery','discovery-sender','bandwidth','scan',
                            'dnsserver','ntpserver','ntplistener','snmpserver','syslog','tftpserver') { $response.StatusCode = 403; continue }
                        $held = $null
                        foreach ($holdKey in @($agent.Holds.Keys)) {
                            if ($holdKey -cne $grantTool -and !$holdKey.StartsWith("$grantTool/", [StringComparison]::Ordinal)) { continue }
                            $held = Get-NetworkToolsAgentHoldMessage $agent $holdKey
                            if ($held) { break }
                        }
                        if ($held) { & $sendAgentText $response 409 $held; $held = $null; continue }
                        if (($IsWindows -and (!$canElevateDhcp -or (Test-NetworkTraceNonInteractive) -or $env:SSH_CONNECTION -or
                            $env:SSH_TTY -or [Diagnostics.Process]::GetCurrentProcess().SessionId -eq 0)) -or ($IsLinux -and !$packetLauncher)) {
                            & $sendAgentText $response 409 'Network access approval is unavailable in this session.'
                            continue
                        }
                        if ($networkApproval) { & $sendAgentText $response 409 'Network access approval is already pending.'; continue }
                        if (!$networkElevation) {
                            Initialize-NetworkToolsElevation
                            $networkElevation = [NetworkTools.Elevation.ElevationGrant]::new([Action]$wakeup.Notify)
                        }
                        $task = if ($IsWindows) { Start-WindowsNetworkToolsGrant $networkElevation }
                            else { Start-LinuxNetworkToolsGrant $networkElevation }
                        $networkApproval = @{ Response = $response; Task = $task }
                        $isStream = $true
                        continue
                    }
                    if ($accessAction -eq 'stop' -and $networkElevation) { $networkElevation.Stop() }
                    $accessStatus = if ($networkElevation) { $networkElevation.GetStatus() }
                        elseif ($directAccess) { @{ State = 'Direct'; ActiveRuns = 0 } }
                        else { @{ State = 'Inactive'; ActiveRuns = 0 } }
                    & $sendAgentJson $response $accessStatus
                    continue
                }
                if ($path -ceq '/trace/peers') {
                    if ($request.HttpMethod -cne 'POST' -or $request.Headers['X-Network-Tools'] -cne '1' -or
                        $request.Headers['Origin'] -cne $address -or $request.ContentType -notmatch '^application/json(;|$)') {
                        $response.StatusCode = 403
                        continue
                    }
                    if ($request.ContentLength64 -lt 2 -or $request.ContentLength64 -gt 4096) { $response.StatusCode = 400; continue }
                    $reader = [IO.StreamReader]::new($request.InputStream, [Text.Encoding]::UTF8)
                    try {
                        $read = $reader.ReadToEndAsync()
                        if (!$read.Wait(2000)) { $response.StatusCode = 408; continue }
                        $operation = ConvertFrom-Json -InputObject $read.Result -AsHashtable -Depth 3
                    } finally { $reader.Dispose() }
                    if (!$traceHub) { $traceHub = New-NetworkTraceHub; $traceHub.Watch($wakeup.Notify) }
                    $agentContext.TraceHub = $traceHub
                    $operation.eventOwner = $request.Headers['X-Network-Tools-Owner']
                    $operation.watch = [long]$operation.watch
                    if ($operation.action -eq 'leave') {
                        foreach ($page in $clients) {
                            if ($operation.eventOwner -and $page.Owner -ceq $operation.eventOwner -and $page.TraceWatch -le $operation.watch) {
                                $page.TraceWatch = $operation.watch
                                $page.TraceFeed = $null
                            }
                        }
                        & $sendAgentJson $response @{}
                        continue
                    }
                    if ($operation.action -eq 'words') {
                        if ($traceLookups.Count -ge 8) { $response.StatusCode = 429; continue }
                        $traceLookups.Add(@{ Operation = $operation; Response = $response
                            Task = $traceHub.VerificationWords([string]$operation.key, (Join-Path $script:NetworkToolsRoot 'src/TraceWords.txt'))
                            Deadline = [datetime]::UtcNow.AddSeconds(30) })
                        $isStream = $true
                        continue
                    }
                    if ($operation.action -in 'local','compare') {
                        $held = Get-NetworkToolsAgentHoldMessage $agent 'traceroute'
                        if ($held) { & $sendAgentText $response 409 $held; continue }
                        $ticket = $request.Headers['X-Network-Tools-Ticket']
                        $operation.agentTicket = if ($ticket -cmatch '^t[a-f0-9]{32}$') { $ticket }
                    }
                    $ip = $null
                    if ($operation.action -in 'pair','compare','local') {
                        $ip = if ($operation.action -in 'compare','local') {
                            ConvertTo-NetworkInput $operation.target.Trim() -Field 'Trace destination' -AllowHostname -NormalizeHostname
                        } else {
                            ConvertTo-NetworkInput $operation.address.Trim() -Field 'Peer address' -AllowHostname -NormalizeHostname
                        }
                        if ($ip -is [string]) {
                            if ($traceLookups.Count -ge 8) { $response.StatusCode = 429; continue }
                            $traceLookups.Add(@{ Operation = $operation; Response = $response; Name = $ip
                                Task = [Net.Dns]::GetHostAddressesAsync($ip); Deadline = [datetime]::UtcNow.AddSeconds(5) })
                            $isStream = $true
                            continue
                        }
                    }
                    try { & $runTraceOperation $operation $response $ip }
                    catch [Management.Automation.MethodInvocationException] { throw $_.Exception.GetBaseException() }
                    continue
                }
                if ($path -ceq '/tools/validate') {
                    if ($request.HttpMethod -cnotin 'POST','DELETE') {
                        $response.Headers['Allow'] = 'POST, DELETE'; $response.StatusCode = 405
                        continue
                    }
                    if ($request.Headers['X-Network-Tools'] -cne '1') { $response.StatusCode = 403; continue }
                    $editor = $request.Headers['X-Network-Tools-Validation']
                    $owner = $request.Headers['X-Network-Tools-Owner']
                    if (($editor -and $editor -cnotmatch '\A[0-9a-f]{32}\z') -or
                        ($owner -and $owner -cnotmatch '\A[0-9a-f]{32}\z')) {
                        $response.StatusCode = 400
                        continue
                    }
                    if ($request.HttpMethod -ceq 'DELETE') {
                        if (!$editor) { $response.StatusCode = 400; continue }
                        $batch = $snmpValidations[$editor]
                        if ($batch -and $batch.Owner -ceq $owner) { & $cancelSnmpValidation $batch }
                        $response.StatusCode = 204
                        continue
                    }
                    if ($request.ContentType -notmatch '^application/json(;|$)') {
                        $response.StatusCode = 403
                        continue
                    }
                    if ($request.ContentLength64 -lt 2 -or $request.ContentLength64 -gt 1600000) {
                        $response.StatusCode = 400
                        continue
                    }
                    $reader = [IO.StreamReader]::new($request.InputStream, [Text.Encoding]::UTF8)
                    try {
                        $read = $reader.ReadToEndAsync()
                        if (!$read.Wait(2000)) { $response.StatusCode = 408; continue }
                        $validation = ConvertFrom-Json -InputObject $read.Result -AsHashtable -Depth 3
                    } finally { $reader.Dispose(); $read = $null }
                    if ($validation -isnot [Collections.IDictionary] -or
                        $validation.kind -isnot [string] -or $validation.value -isnot [string] -or
                        ($request.ContentLength64 -gt 16384 -and $validation.kind -cnotin 'snmp-record','snmp-records')) {
                        $response.StatusCode = 400
                        continue
                    }
                    if ($validation.kind -ceq 'snmp-records') {
                        if (!$editor) { $editor = 'default' }
                        if (!$snmpValidations.ContainsKey($editor)) {
                            if ($snmpValidations.Count -ge $snmpValidationLimit) { $response.StatusCode = 429; continue }
                            $snmpValidations[$editor] = @{ Owner = $owner; Job = $null; Stop = $null; Response = $null; Next = $null }
                        }
                        $batch = $snmpValidations[$editor]
                        if ($batch.Owner -cne $owner) { $response.StatusCode = 409; continue }
                        # Keep only the latest request until the cancelled job exits.
                        & $cancelSnmpValidation $batch
                        $batch.Next = @{ Value = $validation.value; Response = $response }
                        $isStream = $true
                    } else {
                        & $sendSenderJson $response (Test-NetworkToolsWebInput $validation.kind $validation.value)
                    }
                    continue
                }
                if ($path -ceq '/mcp' -or $path -cmatch '^/agents?/') {
                    $browserRequest = $request.Headers['Origin'] -ceq $address -and $request.Headers['X-Network-Tools'] -ceq '1'
                    if ($request.HttpMethod -ceq 'POST' -and $path -cmatch '^/agent/trace-graph/([a-f0-9]{32})$') {
                        $job = $agent.Graphs[$Matches[1]]
                        if (!$browserRequest -or $agent.Blocked) { $response.StatusCode = 403; continue }
                        if (!$job -or $job.Data) { $response.StatusCode = 410; continue }
                        $mime = if ($job.Graph.format -ceq 'png') { 'image/png' } else { 'image/svg+xml' }
                        if ($request.ContentType -cne $mime) { $response.StatusCode = 415; continue }
                        if ($request.ContentLength64 -lt 8 -or $request.ContentLength64 -gt 8MB) { $response.StatusCode = 413; continue }
                        $bytes = [byte[]]::new($request.ContentLength64)
                        $buffer = [IO.MemoryStream]::new($bytes)
                        try {
                            if (!$request.InputStream.CopyToAsync($buffer).Wait(2000)) { $response.StatusCode = 408; continue }
                            if ($buffer.Position -ne $bytes.Length) { $response.StatusCode = 400; continue }
                        } finally { $buffer.Dispose() }
                        $job.Data = $bytes
                        $response.StatusCode = 204
                        continue
                    }
                    if ($path -ceq '/mcp') {
                        if ($request.HttpMethod -cne 'POST') { $response.Headers['Allow'] = 'POST'; $response.StatusCode = 405; continue }
                        if ($request.ContentLength64 -gt 1048576) { $response.StatusCode = 413; continue }
                        $reader = [IO.StreamReader]::new($request.InputStream, [Text.Encoding]::UTF8)
                        try {
                            $read = $reader.ReadToEndAsync()
                            if (!$read.Wait(2000)) { $response.StatusCode = 408; continue }
                            $body = $read.Result
                        } finally { $reader.Dispose(); $read = $null }
                        $agent.LastSeen = [datetime]::UtcNow
                        if (($agent.LastSeen - $agent.LastBroadcastSeen).TotalSeconds -ge 30) {
                            $agent.LastBroadcastSeen = $agent.LastSeen
                            $agent.Dirty = $true
                        }
                        $message = $null
                        try { $message = ConvertFrom-Json -InputObject $body -AsHashtable -Depth 64 -ErrorAction Stop } catch {}
                        $reply = if ($null -eq $message) {
                            New-NetworkToolsAgentReply $null -ErrorCode -32700 -ErrorMessage 'The request body is not valid JSON.'
                        } else { Invoke-NetworkToolsAgentRequest $message $agentContext }
                        if ($null -eq $reply) { $response.StatusCode = 202; continue }
                        if ($reply.PSObject.TypeNames -contains 'NetworkTools.AgentWait') {
                            $reply | Add-Member -NotePropertyName Response -NotePropertyValue $response
                            $agentWaits.Add($reply)
                            $isStream = $true
                            continue
                        }
                        & $sendAgentJson $response $reply
                        continue
                    }
                    if ($request.HttpMethod -ceq 'GET' -and $path -ceq '/agents/skill.md') {
                        $response.ContentType = 'text/markdown; charset=utf-8'
                        $bytes = [Text.Encoding]::UTF8.GetBytes((Read-NetworkToolsAgentDocument 'skill'))
                        $response.OutputStream.Write($bytes, 0, $bytes.Length)
                        continue
                    }
                    if ($request.HttpMethod -ceq 'GET' -and $path -ceq '/agent/info') {
                        & $sendAgentJson $response ([ordered]@{ name = 'network-tools'; title = 'Network Tools'; version = Get-NetworkToolsAgentVersion; url = "$address/" })
                        continue
                    }
                    if ($request.HttpMethod -ceq 'GET' -and $path -cin '/agent/events', '/agent/wait') {
                        if ($agent.Blocked) { & $sendAgentText $response 403 (Get-NetworkToolsAgentBlockedMessage); continue }
                        $waitRef = $null
                        $waitRun = $null
                        if ($path -ceq '/agent/wait') {
                            $waitRef = [string]$request.QueryString['run']
                            try { $state = Get-NetworkToolsAgentRunState $agentContext $waitRef }
                            catch { & $sendAgentText $response 404 $_.Exception.Message; continue }
                            if ($state.final) {
                                $response.ContentType = 'application/x-ndjson; charset=utf-8'
                                $bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $state.event -Depth 10 -Compress) + "`n")
                                $response.OutputStream.Write($bytes, 0, $bytes.Length)
                                continue
                            }
                            $waitRun = $state.run
                            $waitDeadline = $null
                            $timeoutText = $request.QueryString['timeout']
                            if ($timeoutText) {
                                $timeoutSeconds = 0
                                if (![int]::TryParse($timeoutText, [ref]$timeoutSeconds) -or $timeoutSeconds -lt 1 -or $timeoutSeconds -gt 86400) {
                                    & $sendAgentText $response 400 'timeout must be a whole number of seconds from 1 to 86400.'
                                    continue
                                }
                                $waitDeadline = [datetime]::UtcNow.AddSeconds($timeoutSeconds)
                            }
                        }
                        $cursor = $agent.Seq
                        $since = $request.QueryString['since']
                        if ($since -and (![long]::TryParse($since, [ref]$cursor) -or $cursor -lt 0)) { $response.StatusCode = 400; continue }
                        if ($agentStreams.Count -ge 16) {
                            & $sendAgentText $response 503 'All 16 agent event and wait connections are in use. Close one or try again shortly.'
                            continue
                        }
                        $response.ContentType = 'application/x-ndjson; charset=utf-8'
                        $response.SendChunked = $true
                        $agentStreams.Add(@{ Response = $response; Cursor = $cursor; Write = $null; Last = [datetime]::MinValue
                            Ref = $waitRef; RunId = $waitRun; Done = $false; Deadline = if ($waitRef) { $waitDeadline } })
                        $isStream = $true
                        continue
                    }
                    if ($request.HttpMethod -ceq 'POST' -and $path -cmatch '^/agent/(block|prefill/(t[a-f0-9]{32}))$') {
                        $prefillTicket = $Matches[2]
                        # Only the web UI page changes the block switch or confirms a prefill.
                        if (!$browserRequest -or $request.ContentType -notmatch '^application/json(;|$)') { $response.StatusCode = 403; continue }
                        if ($request.ContentLength64 -gt 4096) { $response.StatusCode = 413; continue }
                        $reader = [IO.StreamReader]::new($request.InputStream, [Text.Encoding]::UTF8)
                        try {
                            $read = $reader.ReadToEndAsync()
                            if (!$read.Wait(2000)) { $response.StatusCode = 408; continue }
                            $update = ConvertFrom-Json -InputObject $read.Result -AsHashtable
                        } finally { $reader.Dispose(); $read = $null }
                        if ($update -isnot [Collections.IDictionary]) { throw 'Expected a JSON object.' }
                        if (!$prefillTicket) {
                            if ($update['blocked'] -isnot [bool]) { throw 'Expected blocked to be true or false.' }
                            if ($update['blocked'] -ne $agent.Blocked) {
                                $agent.Blocked = $update['blocked']
                                Add-NetworkToolsAgentEvent $agent $(if ($agent.Blocked) { 'agent-blocked' } else { 'agent-unblocked' }) $null
                                $agent.Dirty = $true
                            }
                            $response.StatusCode = 204
                            continue
                        }
                        $ticket = $agent.Tickets[$prefillTicket]
                        if (!$ticket) { $response.StatusCode = 404; continue }
                        if ($ticket.Expired) { $response.StatusCode = 410; continue }
                        if (!$ticket.Applied) {
                            $ticket.Applied = $true
                            $appliedTab = $update['tab']
                            if ($ticket.Tool -cin 'dhcp', 'dhcpserver' -and $appliedTab -is [string] -and $appliedTab -cmatch '^[a-f0-9]{32}$') {
                                $ticket.Tab = $appliedTab
                                # The browser picks DHCP tabs, so older prefills for this tab retire only now.
                                foreach ($older in @($agent.Tickets.Values)) {
                                    if ($older.Id -ceq $ticket.Id -or $older.RunId -or $older.Superseded -or $older.Expired -or $older.Tool -cne $ticket.Tool -or
                                        $older.Tab -cne $appliedTab -or $older.Created -gt $ticket.Created) { continue }
                                    $older.Superseded = $ticket.Id
                                    Add-NetworkToolsAgentEvent $agent 'prefill-replaced' ([ordered]@{ ticket = $older.Id; tool = $older.Tool; by = $ticket.Id })
                                }
                            }
                            # Hold starts on this form for a moment, so the user sees the changes before a run can use them.
                            Set-NetworkToolsAgentHold $agent (Get-NetworkToolsAgentHoldKey $ticket)
                            # Only names the agent set can come back as hidden.
                            $ticket.Hidden = @(@($update['hidden']).Where({ $_ -is [string] -and $ticket.Values.Contains($_) }) | Select-Object -First 64)
                            Add-NetworkToolsAgentEvent $agent 'prefill-applied' ([ordered]@{
                                ticket = $ticket.Id; tool = $ticket.Tool; tab = if ($ticket.Tab -cne $ticket.Tool) { $ticket.Tab }
                                hiddenFields = if ($ticket.Hidden.Count) { $ticket.Hidden } })
                            $agent.Dirty = $true
                        }
                        $response.StatusCode = 204
                        continue
                    }
                    $response.StatusCode = 404
                    continue
                }
                if ($path -ceq '/certificate-tools/convert') {
                    if ($request.HttpMethod -cne 'POST') {
                        $response.Headers['Allow'] = 'POST'
                        $response.StatusCode = 405
                        continue
                    }
                    if ($PSVersionTable.PSVersion -lt [version]'7.1') {
                        $response.StatusCode = 501
                        $response.ContentType = 'text/plain; charset=utf-8'
                        $bytes = [Text.Encoding]::UTF8.GetBytes('Certificate tools require PowerShell 7.1 or later.')
                        $response.OutputStream.Write($bytes, 0, $bytes.Length)
                        continue
                    }
                    $leafReader = $null
                    $csrHost = $null; $csrName = $null; $csrPort = 0
                    $csrEndpoint = $request.Headers['X-Csr-Endpoint']
                    if ($request.Headers['X-Certificate-Operation'] -ceq 'csr-source' -and $csrEndpoint -and
                        [Net.IPAddress]::IsLoopback($request.RemoteEndPoint.Address) -and $request.Headers['Origin'] -ceq $address -and
                        $request.Headers['X-Network-Tools'] -ceq '1' -and !$request.Url.Query) {
                        try {
                            $endpoint = Resolve-TlsInspectorEndpoint ([uri]::UnescapeDataString($csrEndpoint))
                            $csrHost = $endpoint.ComputerName; $csrPort = $endpoint.Port
                            $csrName = $csrHost -replace '%[0-9]+$'
                            $leafReader = $certificateReader
                        } catch {
                            $response.StatusCode = 400
                            $response.ContentType = 'text/plain; charset=utf-8'
                            $bytes = [Text.Encoding]::UTF8.GetBytes($_.Exception.GetBaseException().Message)
                            $response.OutputStream.Write($bytes, 0, $bytes.Length)
                            continue
                        }
                    }
                    # Begin owns the upload, conversion and response. First-use compilation
                    # can also block, including on another runspace's compiler lock.
                    if (!$certificateTools -or ($csrHost -and !$leafReader)) {
                        # A new form edit cancels the previous validation in that
                        # document. Reuse its compiler job while it is still loading.
                        $editor = $request.Headers['X-Network-Tools-Owner']
                        if ($request.Headers['X-Certificate-Operation'] -cnotin 'csr-prepare','csr-import' -or
                            $request.Headers['Origin'] -cne $address -or $request.Headers['X-Network-Tools'] -cne '1' -or
                            $editor -cnotmatch '^[a-f0-9]{32}$') { $editor = $null }
                        if ($editor) {
                            $previous = $certificateLoads.Where({ $_.Editor -ceq $editor }, 'First')[0]
                            if ($previous) {
                                try { $previous.Context.Response.StatusCode = 409; $previous.Context.Response.Close() }
                                catch { $previous.Context.Response.Abort() }
                                $previous.Context = $context
                                $isStream = $true
                                continue
                            }
                        }
                        if ($certificateLoads.Count -ge 2) { $response.StatusCode = 503; continue }
                        $job = Start-ThreadJob -ThrottleLimit ($capacity + 2) -ArgumentList $manifest,([bool]$csrHost) -ScriptBlock {
                            param($Manifest, $ReadLeaf)
                            $ErrorActionPreference = 'Stop'
                            Import-Module $Manifest
                            & (Get-Module Network-Tools) {
                                param($ReadLeaf)
                                $types = @{ Tools = Initialize-CertificateTools }
                                if ($ReadLeaf) {
                                    $handshake = "$(Initialize-TlsInspector).Handshake" -as [type]
                                    $types.Reader = $handshake.GetMethod('ReadLeaf').CreateDelegate(
                                        [Func[string,string,int,int,Threading.CancellationToken,byte[]]])
                                }
                                $types
                            } $ReadLeaf
                        }
                        $wakeup.WatchJob($job, $false)
                        $certificateLoads.Add(@{ Job = $job; Editor = $editor; Context = $context; Host = $csrHost; Name = $csrName; Port = $csrPort })
                    } else {
                        $certificateTools::Begin($context, $address, $leafReader, $csrHost, $csrName, $csrPort)
                    }
                    $isStream = $true
                    continue
                }
                if ($request.HttpMethod -eq 'GET') {
                    if ($path -cmatch '^/tools/tls/report/([a-f0-9]{32})/(text|markdown|html|json)$') {
                        $run = $runs['tls']
                        if ($run.View.id -cne $Matches[1] -or !$run.View.tls) { $response.StatusCode = 404; continue }
                        $format = $Matches[2]
                        $content = ConvertTo-TlsInspectionReport $run.View.tls $format -Detailed:($request.QueryString['details'] -ceq '1') `
                            -IncludePem:($request.QueryString['pem'] -ceq '1') -IncludeRaw:($request.QueryString['raw'] -ceq '1')
                        $extension, $media = switch ($format) {
                            'text' { 'txt'; 'text/plain' }
                            'markdown' { 'md'; 'text/markdown' }
                            'html' { 'html'; 'text/html' }
                            'json' { 'json'; 'application/json' }
                        }
                        $response.ContentType = "$media; charset=utf-8"
                        Set-WebDownloadName $response "tls-certificate-report.$extension"
                        $payload = [Text.Encoding]::UTF8.GetBytes($content)
                        $response.ContentLength64 = $payload.Length
                        $response.OutputStream.Write($payload, 0, $payload.Length)
                        continue
                    }
                    if ($path -cmatch '^/tools/tls/export/([a-f0-9]{32})/(all|path|[0-9]{1,3})/(pem|der|base64|pkcs7|pkcs12)$') {
                        $run = $runs['tls']
                        if ($run.View.id -cne $Matches[1] -or !$run.View.tls) { $response.StatusCode = 404; continue }
                        $selection = $Matches[2]
                        $format = $Matches[3]
                        $fileReport = $run.View.tls.File
                        $source = $fileReport ?? $run.View.tls.Local
                        $certificates = @($source.Certificates)
                        if ($selection -eq 'all') {
                            $name = 'certificates'
                            if (!$fileReport) {
                                $name = 'peer-certificates'
                                $certificates = @($certificates | Where-Object { $_.PresentedPosition } |
                                    Sort-Object { $_.PresentedPosition[0] })
                            }
                        } elseif ($selection -eq 'path') {
                            if ($fileReport) { $response.StatusCode = 404; continue }
                            $name = 'trust-path'
                            $certificates = @($certificates | Where-Object { $null -ne $_.PathPosition } | Sort-Object PathPosition)
                        } else {
                            $index = [int]$selection
                            if ($index -ge $certificates.Count) { $response.StatusCode = 404; continue }
                            $certificates = @($certificates[$index])
                            $name = "certificate-$($index + 1)"
                        }
                        if (!$certificates.Count -or !$certificates[0]) { $response.StatusCode = 404; continue }
                        $payload = Export-TlsInspectorCertificates $certificates $format
                        $extension = @{ pem = 'pem'; der = 'der'; base64 = 'b64'; pkcs7 = 'p7b'; pkcs12 = 'p12' }[$format]
                        $response.ContentType = 'application/octet-stream'
                        Set-WebDownloadName $response "$name.$extension"
                        $response.ContentLength64 = $payload.Length
                        $response.OutputStream.Write($payload, 0, $payload.Length)
                        continue
                    }
                    if ($path -ceq '/tools/discovery-sender/capabilities') {
                        $adapterName = $request.QueryString['interface']
                        $checkEthernet = $request.Headers['X-Network-Tools'] -ceq '1'
                        $isStream = & $startCapabilityRequest $response 'sender' $adapterName $checkEthernet
                        continue
                    }
                    if ($path -ceq '/host-info') {
                        if ($request.Headers['X-Network-Tools'] -cne '1') { $response.StatusCode = 403; continue }
                        $maxAge = if (!$hostBytes -or $request.QueryString['refresh'] -ceq '1') { 5 } else { 30 }
                        if (!$hostJob -and [datetime]::UtcNow -ge $hostCollectedAt.AddSeconds($maxAge)) {
                            $hostBytes = $null
                            $hostJob = Start-ThreadJob -ThrottleLimit $capacity -ArgumentList $manifest -ScriptBlock {
                                param ($modulePath)
                                $ErrorActionPreference = 'Stop'
                                Import-Module $modulePath
                                $json = ConvertTo-Json -InputObject (Network-Tools\Get-NetworkHostInfo) -Depth 8 -Compress
                                ,([Text.Encoding]::UTF8.GetBytes($json))
                            }
                            $wakeup.WatchJob($hostJob, $false)
                        }
                        if ($hostJob) {
                            if ($request.QueryString['wait'] -cne '1') { $response.StatusCode = 202; continue }
                            if ($hostRequests.Count + $downloads.Count -ge 32) { $response.StatusCode = 503; continue }
                            $hostRequests.Add($response)
                            $isStream = $true
                            continue
                        }
                        if (!$hostBytes -or $downloads.Count -ge 32) { $response.StatusCode = 503; continue }
                        $response.ContentType = 'application/json; charset=utf-8'
                        $isStream = & $writeWebBytes $response $hostBytes
                        continue
                    }
                    if ($path -ceq '/ntp/dhcp-servers') {
                        if ($request.Headers['X-Network-Tools'] -cne '1') { $response.StatusCode = 403; continue }
                        if ($ntpDhcp.Requests.Count -ge 16) { $response.StatusCode = 503; continue }
                        if (!$ntpDhcp.Job) { & $startNtpDhcpLookup }
                        $ntpDhcp.Requests.Add($response)
                        $isStream = $true
                        continue
                    }
                    if ($path -cin '/tftp/paths', '/tftp/destination') {
                        if ($request.Headers['X-Network-Tools'] -cne '1') { $response.StatusCode = 403; continue }
                        if ($path -ceq '/tftp/destination') {
                            $destination = Get-TftpWebDestination $request.QueryString['path'] $request.QueryString['file'] -AllowOwnFolder
                            $listing = @{ path = $destination; exists = [IO.File]::Exists($destination)
                                blocked = Get-NetworkToolsOutputProblem $destination }
                        } else {
                            $offset = 0
                            $requestedOffset = $request.QueryString['offset']
                            if ($requestedOffset -and (![int]::TryParse($requestedOffset, [ref]$offset) -or $offset -lt 0)) {
                                throw 'Invalid directory page.'
                            }
                            $browse = @{ Path = $request.QueryString['path']; Offset = $offset
                                IncludeFiles = $request.QueryString['files'] -ceq '1'; Locations = $request.QueryString['locations'] -ceq '1' }
                            $listing = Get-TftpPathListing @browse
                        }
                        $response.ContentType = 'application/json; charset=utf-8'
                        $bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $listing -Depth 5 -Compress))
                        $response.OutputStream.Write($bytes, 0, $bytes.Length)
                        continue
                    }
                    if ($path -eq '/tools.json') {
                        if ($request.QueryString['startup'] -ceq '1') {
                            $response.ContentType = 'application/json; charset=utf-8'
                            $response.ContentLength64 = $startupCatalog.Bytes.Length
                            $response.OutputStream.Write($startupCatalog.Bytes, 0, $startupCatalog.Bytes.Length)
                        } else {
                            $kind = if ($request.QueryString['details'] -ceq '1') { 'details' } else { 'catalog' }
                            $isStream = & $startCapabilityRequest $response $kind
                        }
                        continue
                    }
                    if ($path -eq '/discovery-signatures.json') {
                        $response.ContentType = 'application/json; charset=utf-8'
                        $response.Headers['Cache-Control'] = 'no-cache'
                        $signatureData = Get-DiscoverySignatureCatalog
                        $bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $signatureData -Depth 8 -Compress))
                        $response.OutputStream.Write($bytes,0,$bytes.Length)
                        continue
                    }
                    if ($path -eq '/events') {
                        if ($clients.Count -ge 16) { $response.StatusCode = 503; continue }
                        $owner = $request.QueryString['owner']
                        if ($owner -and $owner -cnotmatch '^[a-f0-9]{32}$') { $response.StatusCode = 400; continue }
                        $response.ContentType = 'text/event-stream; charset=utf-8'
                        $response.SendChunked = $true
                        $clients.Add(@{ Response = $response; Owner = $owner; Version = -1; Write = $null; Last = [datetime]::UtcNow
                            TraceWatch = 0L; TraceRevision = -1L; TraceAfter = [datetime]::MinValue })
                        $isStream = $true
                        continue
                    }
                    if ($path -ceq '/tools/discovery/packets.csv') {
                        $archive = $runs.discovery.DiscoveryPackets
                        if (!$archive -or !$archive.Count) { $response.StatusCode = 404; continue }
                        if ($packetDownloads.Count -ge 2) { $response.StatusCode = 503; continue }
                        $response.ContentType = 'text/csv; charset=utf-8'
                        Set-WebDownloadName $response 'discovery-packets.csv'
                        $response.SendChunked = $true
                        $job = Start-ThreadJob -ScriptBlock $packetWriter -ThrottleLimit ($capacity + 2) -ArgumentList $response,($archive.ToArray())
                        $wakeup.WatchJob($job, $false)
                        $packetDownloads.Add(@{ Job = $job; Response = $response })
                        $isStream = $true
                        continue
                    }
                    if ($path -ceq '/tools/discovery/sightings') {
                        $board = $runs.discovery
                        if (!$board -or $request.QueryString['board'] -cne $board.View.boardId) { $response.StatusCode = 404; continue }
                        $sources = $request.QueryString.GetValues('source')
                        if (!$sources -or $sources.Count -gt 48 -or @($sources.Where({ $_.Length -gt 256 })).Count) {
                            $response.StatusCode = 400
                            continue
                        }
                        $before = [long]::MaxValue
                        $cursor = $request.QueryString['before']
                        if ($cursor -and (![long]::TryParse($cursor, [ref]$before) -or $before -lt 1)) {
                            $response.StatusCode = 400
                            continue
                        }
                        $page = Get-DiscoverySightingsPage $board.DiscoveryPackets $sources $before
                        $response.ContentType = 'application/json; charset=utf-8'
                        $response.Headers['Cache-Control'] = 'no-store'
                        $bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json $page -Depth 10 -Compress))
                        $response.OutputStream.Write($bytes, 0, $bytes.Length)
                        continue
                    }
                    if ($downloads.Count -ge 32) { $response.StatusCode = 503; continue }
                    $filePath = $null
                    $recording = $null
                    if ($path -ceq '/syslog.log' -and $syslogLog) {
                        # Each reader can pin one complete generation of the log.
                        if ($downloads.Where({ $_.Syslog }).Count -ge 2) { $response.StatusCode = 503; continue }
                        $response.ContentType = 'application/octet-stream'
                        Set-WebDownloadName $response 'syslog.log'
                        $response.SendChunked = $true
                        $downloads.Add(@{ Syslog = $true; Response = $response; Copy = $syslogLog.Download($response.OutputStream) })
                        $isStream = $true
                        continue
                    }
                    if ($static.ContainsKey($path)) {
                        $name = $static[$path]
                        $file = [IO.FileInfo]::new((Join-Path $assets $name))
                        if (!$file.Exists) { $response.StatusCode = 404; continue }
                        $asset = $staticCache[$name]
                        if (!$asset -or $asset.Stamp -ne $file.LastWriteTimeUtc -or $asset.Size -ne $file.Length) {
                            if ($name -eq 'index.html') {
                                $payload = [Text.Encoding]::UTF8.GetBytes([IO.File]::ReadAllText($file.FullName).Replace('<!-- startup-catalog -->', $startupCatalog.Element))
                            } else { $payload = [IO.File]::ReadAllBytes($file.FullName) }
                            $hash = [Security.Cryptography.SHA256]::Create()
                            try { $etag = '"' + [Convert]::ToBase64String($hash.ComputeHash($payload)) + '"' }
                            finally { $hash.Dispose() }
                            $asset = @{ Bytes = $payload; ETag = $etag; Stamp = $file.LastWriteTimeUtc; Size = $file.Length }
                            $staticCache[$name] = $asset
                        }
                        $response.ContentType = switch ($file.Extension) {
                            '.html' { 'text/html; charset=utf-8' }
                            '.js' { 'text/javascript; charset=utf-8' }
                            '.css' { 'text/css; charset=utf-8' }
                            '.json' { 'application/json' }
                        }
                        $response.Headers['Cache-Control'] = 'no-cache'
                        $response.Headers['ETag'] = $asset.ETag
                        $validators = @($request.Headers['If-None-Match'] -split '\s*,\s*' -creplace '^W/')
                        if ($asset.ETag -cin $validators -or '*' -cin $validators) { $response.StatusCode = 304; continue }
                        $isStream = & $writeWebBytes $response $asset.Bytes
                        continue
                    } elseif ($path -cmatch '^/recordings/([a-f0-9]{32})/(plot\.svg|samples\.csv)$' -and
                              $runs.bandwidth -and $runs.bandwidth.View.id -ceq $Matches[1]) {
                        $name = $Matches[2]
                        if ($runs.bandwidth.Folder) { $filePath = Join-Path $runs.bandwidth.Folder $name }
                        elseif ($name -eq 'samples.csv') {
                            if (!$runs.bandwidth.MemoryCsv) { $response.StatusCode = 404; continue }
                            if ($downloads.Where({ $_.Bandwidth }).Count -ge 2) { $response.StatusCode = 503; continue }
                            $response.ContentType = 'text/csv'
                            $response.SendChunked = $true
                            $downloads.Add(@{ Bandwidth = $true; Response = $response
                                Copy = $wakeup.DownloadCsv($runs.bandwidth.MemoryCsv, $response.OutputStream) })
                            $isStream = $true
                            continue
                        }
                        else { $recording = $runs.bandwidth.Recording[$name] }
                    } else { $response.StatusCode = 404; continue }
                    if ($null -eq $recording -and ![IO.File]::Exists($filePath)) { $response.StatusCode = 404; continue }
                    $response.ContentType = switch ([IO.Path]::GetExtension($name)) {
                        '.svg' {'image/svg+xml'} '.csv' {'text/csv'}
                    }
                    $file = if ($null -ne $recording) { [IO.MemoryStream]::new($recording, $false) }
                        else { [IO.FileStream]::new($filePath,'Open','Read',([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete)) }
                    try {
                        $response.SendChunked = $true
                        $downloads.Add(@{ File = $file; Response = $response; Copy = $file.CopyToAsync($response.OutputStream) })
                        $isStream = $true
                    } catch { $file.Dispose(); throw }
                } elseif ($request.HttpMethod -eq 'POST' -and $path -cmatch '^/tftp/client/(get|put|stop)$') {
                    $action = $Matches[1]
                    $upload = $action -eq 'put'
                    if ($request.Headers['X-Network-Tools'] -cne '1') { $response.StatusCode = 403; continue }
                    $transferId = $request.QueryString['id']
                    if ($transferId -cnotmatch '^[a-f0-9]{32}$') { $response.StatusCode = 400; continue }
                    if ($action -eq 'stop') {
                        if ($request.HasEntityBody) { $response.StatusCode = 400; continue }
                        $transfer = $tftpTransfers[$transferId]
                        if (!$transfer) { $response.StatusCode = 404; continue }
                        if ($transfer.Stop -and !$transfer.Stop.IsCancellationRequested -and !$transfer.Task.IsCompleted) {
                            $transfer.View.status = 'Stopping'
                            $transfer.Stop.Cancel()
                            $version++
                        }
                        $response.StatusCode = 202
                        continue
                    }
                    if ($tftpTransfers.ContainsKey($transferId)) { $response.StatusCode = 409; continue }
                    $held = Get-NetworkToolsAgentHoldMessage $agent 'tftpclient'
                    if ($held) {
                        $response.StatusCode = 409
                        $response.ContentType = 'text/plain; charset=utf-8'
                        $bytes = [Text.Encoding]::UTF8.GetBytes($held)
                        $response.OutputStream.Write($bytes, 0, $bytes.Length)
                        continue
                    }
                    if (@($tftpTransfers.Values.Where({ $_.Stop })).Count -ge 8) { $response.StatusCode = 503; continue }
                    $hostName = $request.QueryString['server']
                    $remoteFile = $request.QueryString['file']
                    $sourcePath = $request.QueryString['source']
                    $hostUpload = $upload -and $null -ne $sourcePath
                    $streamUpload = $upload -and !$hostUpload
                    if ($streamUpload) { $response.KeepAlive = $false }
                    $localPath = if ($hostUpload) { $sourcePath } else { $request.QueryString['folder'] }
                    $tftpPort = 69
                    if ($request.QueryString['port'] -and
                        (![int]::TryParse($request.QueryString['port'], [ref]$tftpPort) -or $tftpPort -lt 1 -or $tftpPort -gt 65535)) {
                        throw 'Port must be between 1 and 65535.'
                    }
                    $mode = $request.QueryString['mode']
                    if ($null -ne $mode -and $mode -notin 'octet','netascii') { throw 'Choose octet or netascii mode.' }
                    $netascii = $mode -eq 'netascii'
                    $null = ConvertTo-NetworkInput $hostName '-Server' -AllowHostname
                    if ([string]::IsNullOrWhiteSpace($remoteFile)) { throw 'Enter a remote file path.' }
                    $overwrite = $false
                    $localFile = $null
                    if ($upload) {
                        if ([string]::IsNullOrWhiteSpace($localPath)) {
                            if ($hostUpload) { throw 'Choose a file to upload.' }
                            throw 'Choose a local folder for the transfer.'
                        }
                        $localPath = Resolve-TftpWebPath $localPath
                    }
                    if ($hostUpload) {
                        if (![IO.File]::Exists($localPath)) { throw 'Choose an existing file to upload.' }
                        $localFile = $localPath
                    } elseif ($streamUpload) {
                        if (![IO.Directory]::Exists($localPath)) { throw 'Choose an existing local folder for the transfer.' }
                        # The browser's file is staged here until the transfer ends.
                        Assert-NetworkToolsOutputPath $localPath
                        if ($request.ContentType -cne 'application/octet-stream') { $response.StatusCode = 415; continue }
                        if ($request.ContentLength64 -lt 0) { $response.StatusCode = 411; continue }
                    } else {
                        $localFile = Get-TftpWebDestination $localPath $remoteFile
                        $confirmedPath = $request.QueryString['overwrite']
                        if ($null -ne $confirmedPath) {
                            if (![string]::Equals($confirmedPath, $localFile, [StringComparison]::Ordinal)) {
                                throw 'The download destination changed. Confirm the new path.'
                            }
                            $overwrite = $true
                        }
                    }
                    if (!$streamUpload -and $request.HasEntityBody) { $response.StatusCode = 400; continue }
                    $tftpNamespace = Initialize-Tftp
                    $tftpClient = "$tftpNamespace.Client" -as [type]
                    $staged = if ($streamUpload) { [Threading.Tasks.TaskCompletionSource[bool]]::new() }
                    $bodyStream = if ($streamUpload) { $request.InputStream }
                    $transferStop = [Threading.CancellationTokenSource]::CreateLinkedTokenSource($tftpShutdown.Token)
                    try {
                        if ($hostUpload) {
                            $task = $tftpClient::StartFileTransfer($hostName, $tftpPort, $remoteFile, $localFile, $netascii, $true, $false, 1000, 4, $transferStop.Token)
                        } else {
                            $transferPath = if ($streamUpload) { $localPath } else { $localFile }
                            $task = $tftpClient::StartWebTransfer($hostName, $tftpPort, $remoteFile, $transferPath,
                                $bodyStream, $request.ContentLength64, $staged, $netascii, $overwrite, $transferStop.Token, $tftpShutdown.Token)
                        }
                    } catch { $transferStop.Dispose(); throw }
                    if ($tftpTransfers.Count -ge 32) {
                        $oldId = $tftpTransfers.Values.Where({ !$_.Stop }) | Sort-Object { $_.View.started } |
                            Select-Object -First 1 -ExpandProperty View | Select-Object -ExpandProperty id
                        $tftpTransfers.Remove($oldId)
                    }
                    $transferEntry = @{
                        Task = $task; Response = if ($streamUpload) { $response }; Stop = $transferStop; Staged = $staged
                        View = @{ id = $transferId; tool = 'tftpclient'; slot = 'tftpclient'; operation = $action
                            status = if ($upload) { 'Uploading' } else { 'Downloading' }
                            started = [datetime]::UtcNow.ToString('o'); remoteFile = $remoteFile; localFile = $localFile; bytes = $null; message = '' }
                    }
                    $transferEntry.AgentRun = @{ View = $transferEntry.View; Transfer = $transferEntry }
                    $tftpTransfers[$transferId] = $transferEntry
                    $agentTicket = $request.Headers['X-Network-Tools-Ticket']
                    Register-NetworkToolsAgentRunStart $agent $transferEntry.AgentRun $(if ($agentTicket -cmatch '^t[a-f0-9]{32}$') { $agentTicket })
                    $version++
                    $response.StatusCode = 202
                    $isStream = $streamUpload
                } elseif ($request.HttpMethod -eq 'POST' -and $path -ceq '/shutdown') {
                    if ($request.Headers['Origin'] -cne $address -or $request.Headers['X-Network-Tools'] -cne '1') {
                        $response.StatusCode = 403
                        continue
                    }
                    $response.StatusCode = 202
                    $shutdownRequested = $true
                } elseif ($request.HttpMethod -eq 'POST' -and $path -cin '/tools/discovery-sender/install-xdp','/tools/discovery-sender/restart-xdp') {
                    if (!$IsWindows -or !(Test-NetworkToolsWebAccessRequest $request $address)) {
                        $response.StatusCode = 403
                        continue
                    }
                    if ($xdpInstall -or $xdpPendingRestart) {
                        $reason = if ($xdpInstall) { 'An XDP setup operation is already in progress.' } else { 'Restart Windows to finish XDP setup.' }
                        & $sendSenderJson $response @{ message = $reason } 409
                        continue
                    }
                    $restartDriver = $path -ceq '/tools/discovery-sender/restart-xdp'
                    $setup = @{ FromWeb = $true }
                    if (!$dhcpAvailable) {
                        $held = Get-NetworkToolsAgentHoldMessage $agent 'discovery-sender'
                        if ($held) { & $sendSenderJson $response @{ message = $held } 409; continue }
                        if (!$canElevateDhcp -or (Test-NetworkTraceNonInteractive) -or $env:SSH_CONNECTION -or $env:SSH_TTY -or
                            [Diagnostics.Process]::GetCurrentProcess().SessionId -eq 0) {
                            & $sendSenderJson $response @{ message = 'Windows network access is unavailable in this session.' } 409
                            continue
                        }
                        if (!$networkElevation) {
                            Initialize-NetworkToolsElevation
                            $networkElevation = [NetworkTools.Elevation.ElevationGrant]::new([Action]$wakeup.Notify)
                        }
                        $setup.ElevationGrant = $networkElevation
                    }
                    if ($restartDriver) {
                        if ($runs['discovery-sender'].Job) {
                            & $sendSenderJson $response @{ message = 'Stop the Discovery sender before restarting the driver.' } 409
                            continue
                        }
                        if (!(Get-NetworkToolsXdpStatus $namespace).canRestartDriver) {
                            & $sendSenderJson $response @{ message = 'The XDP driver restart is unavailable. Check availability and try again.' } 403
                            continue
                        }
                        $job = Start-ThreadJob -ScriptBlock $worker -ArgumentList $manifest,'Restart-NetworkToolsXdpDriver',$setup -ThrottleLimit $capacity
                    } else {
                        $setup.Confirm = $false
                        $setup.EnableForCurrentUser = ($request.QueryString['enableForCurrentUser'] -ceq '1')
                        $job = Start-ThreadJob -ScriptBlock $worker -ArgumentList $manifest,'Install-NetworkToolsXdp',$setup -ThrottleLimit $capacity
                    }
                    $wakeup.WatchJob($job, $false)
                    $xdpInstall = @{ Job = $job; Response = $response; RestartDriver = $restartDriver }
                    $isStream = $true
                } elseif ($request.HttpMethod -eq 'POST' -and $path -cmatch '^/tools/(discovery-sender|[a-z]+)(?:/([a-f0-9]{32}))?/(start|stop|add|close|leave|apply|reset|send-early|browse|save)$') {
                    $id = $Matches[1]
                    $slot = if ($Matches[2]) { $Matches[2] } else { $id }
                    # Tab ids are only unique within a tool, so runs are keyed by tool/tab.
                    $runKey = if ($slot -ceq $id) { $id } else { "$id/$slot" }
                    $action = $Matches[3]
                    if ($action -eq 'save' -and $id -ne 'syslog') { $response.StatusCode = 404; continue }
                    # Local and peer traces share the workspace.
                    if ($id -eq 'traceroute' -and $action -eq 'start') { $response.StatusCode = 404; continue }
                    $tool = $catalog.tools.Where({ $_.id -ceq $id }) | Select-Object -First 1
                    $agentTicket = $request.Headers['X-Network-Tools-Ticket']
                    if ($agentTicket -cnotmatch '^t[a-f0-9]{32}$') { $agentTicket = $null }
                    if (!$tool -or $id -in 'tftpclient','certificate-tools') { $response.StatusCode = 404; continue }
                    if ($action -eq 'apply' -and $id -ne 'dnsserver') { $response.StatusCode = 404; continue }
                    if ($request.Headers['X-Network-Tools'] -cne '1' -or $request.ContentType -notmatch '^application/json(;|$)') {
                        $response.StatusCode = 403; continue
                    }
                    $held = if ($action -in 'start', 'apply') { Get-NetworkToolsAgentHoldMessage $agent $runKey }
                    if ($held) {
                        $response.StatusCode = 409
                        $response.ContentType = 'text/plain; charset=utf-8'
                        $bytes = [Text.Encoding]::UTF8.GetBytes($held)
                        $response.OutputStream.Write($bytes, 0, $bytes.Length)
                        continue
                    }
                    $tabs = $tabLists[$id]
                    $owner = $null
                    if ($id -in 'dhcp','dhcpserver') {
                        $owner = $request.Headers['X-Network-Tools-Owner']
                        if ($owner -cnotmatch '^[a-f0-9]{32}$') { $response.StatusCode = 403; continue }
                        $available = if ($id -eq 'dhcpserver') { $dhcpServerAvailable } else { $dhcpAvailable }
                        $granted = $networkElevation -and $networkElevation.GetStatus().State -eq 'Active'
                        $regularNpcap = $IsWindows -and $id -eq 'dhcp' -and $catalog.discoveryAccess.npcap.available
                        if ($action -eq 'start' -and !$available -and !$granted -and !$regularNpcap) {
                            $response.StatusCode = 403
                            $response.ContentType = 'text/plain; charset=utf-8'
                            $reason = if ($packetLauncher) {
                                if ($id -eq 'dhcpserver') { 'The DHCP server requires packet access and UDP port 67. Choose Start with network access.' }
                                else { 'The DHCP packet socket requires network access. Choose Start with network access.' }
                            } elseif ($id -eq 'dhcpserver') { $dhcpServerUnavailableReason } elseif ($IsWindows) {
                                'The DHCP reply socket requires administrator access. Choose Start with network access.'
                            } else {
                                'The DHCP packet socket requires CAP_NET_RAW. Run PowerShell as root or with CAP_NET_RAW and restart the web UI.'
                            }
                            $bytes = [Text.Encoding]::UTF8.GetBytes($reason)
                            $response.OutputStream.Write($bytes, 0, $bytes.Length)
                            continue
                        }
                        if ($action -eq 'leave' -and $slot -eq $id) {
                            foreach ($owned in @($runs.Values.Where({ $_.Owner -ceq $owner }))) {
                                if ($owned.Job) { $owned.Closing = $true; $owned.StopSource.Cancel() }
                                else { $runs.Remove($owned.Key) }
                            }
                            $version++
                            $response.StatusCode = 204
                            continue
                        }
                        if ($slot -ceq $id -or $action -notin 'start','stop','close') { $response.StatusCode = 404; continue }
                        if ($runs[$runKey] -and $runs[$runKey].Owner -cne $owner) { $response.StatusCode = 404; continue }
                    } elseif ($action -eq 'leave' -or ($null -eq $tabs -and ($slot -ne $id -or $action -in 'add','close'))) {
                        $response.StatusCode = 404; continue
                    }
                    if ($null -ne $tabs -and $action -ne 'add' -and !$tabs.Contains($slot)) { $response.StatusCode = 404; continue }
                    if ($action -eq 'add') {
                        if ($slot -ne $id) { $response.StatusCode = 404; continue }
                        if ($tabs.Count -ge 9) { throw 'Nine tabs are already open for this tool.' }
                        $newSlot = [guid]::NewGuid().ToString('N')
                        $tabs.Add($newSlot)
                        $version++
                        $response.ContentType = 'application/json'
                        $bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json @{ slot=$newSlot } -Compress))
                        $response.OutputStream.Write($bytes,0,$bytes.Length)
                        continue
                    }
                    $run = $runs[$runKey]
                    if ($action -eq 'send-early') {
                        if ($id -ne 'discovery-sender') { $response.StatusCode = 404; continue }
                        if ($request.Headers['Origin'] -cne $address) { $response.StatusCode = 403; continue }
                        $scheduled = $run.View.sender.Values | Where-Object NextSend | Select-Object -First 1
                        if ($run.View.status -ne 'Running' -or !$run.SendEarly -or !$scheduled) {
                            $response.StatusCode = 409
                            $response.StatusDescription = 'There are no scheduled announcements to send'
                            continue
                        }
                        [void]$run.SendEarly.Set()
                        $response.StatusCode = 202
                        continue
                    }
                    if ($action -eq 'reset') {
                        if ($id -eq 'syslog' -and $run) {
                            $syslogLog.Clear()
                            $null = Update-SyslogWebView $syslogLog $run.View
                            $run.Version = ++$version
                            $response.StatusCode = 204
                            continue
                        }
                        if ($id -ne 'discovery' -or !$run) { $response.StatusCode = 404; continue }
                        $run.DiscoveryResetAfter = [datetime]::UtcNow
                        $run.DiscoveryEvidence.Clear()
                        $run.DiscoveryPackets.Clear()
                        $run.View.rows.Clear()
                        $run.View.omitted = 0
                        $run.View.packetCount = 0
                        $run.View.packetNumber = 0
                        $run.View.discovery = @()
                        $run.View.boardId = [guid]::NewGuid().ToString('N')
                        $version++
                        $run.Version = $version
                        $response.StatusCode = 204
                        continue
                    }
                    if ($action -eq 'close') {
                        if ($run.DnsListener) {
                            $run.DnsListener.Dispose()
                            $run.DnsListener = $null
                            $run.View.status = 'Stopped'
                            Register-NetworkToolsAgentRunEnd $agent $run
                        }
                        if ($run.Job) {
                            $run.Closing = $true
                            if ($run.StopSource) { $run.StopSource.Cancel() }
                            elseif ($run.Job.State -in 'Running','NotStarted') { $run.Job.StopJobAsync() }
                        } else { $runs.Remove($runKey) }
                        if ($null -ne $tabs) {
                            [void]$tabs.Remove($slot)
                            if (!$tabs.Count) { $tabs.Add([guid]::NewGuid().ToString('N')) }
                        }
                        $version++
                        $response.StatusCode = 204
                        continue
                    }
                    if ($action -eq 'stop') {
                        if ($run -and (Stop-NetworkToolsWebRun $run $agent)) { $run.Version = ++$version }
                    } else {
                        if ($action -eq 'save') {
                            if ($request.Headers['Origin'] -cne $address) { $response.StatusCode = 403; continue }
                            if (!$run -or $run.View.status -eq 'Stopping' -or $run.View.recording.active) {
                                $response.StatusCode = 409; continue
                            }
                        } elseif ($action -eq 'browse') {
                            if ($id -ne 'snmp') { $response.StatusCode = 404; continue }
                            if ($request.Headers['Origin'] -cne $address) { $response.StatusCode = 403; continue }
                            if (!$run.Job -or $run.View.status -ne 'Running' -or $run.BrowserActions.Count -ge 32) {
                                $response.StatusCode = 409; continue
                            }
                        } elseif ($id -eq 'syslog' -and $run.View.recording.active) {
                            & $sendAgentText $response 409 'Wait for the syslog recording to finish before restarting.'
                            continue
                        } elseif ($run.Job -or ($id -eq 'dnsserver' -and [bool]$run.DnsListener -ne ($action -eq 'apply'))) {
                            $response.StatusCode = 409
                            continue
                        }
                        $bodyLimit = switch ($id) {
                            'snmp' { if ($action -eq 'browse') { 3MB } else { 16384 } }
                            'dnsserver' { 1600000 }
                            'tls' { 2808000 }
                            'snmpserver' { 1600000 }
                            default { 16384 }
                        }
                        if ($request.ContentLength64 -lt 2 -or $request.ContentLength64 -gt $bodyLimit) { $response.StatusCode = 400; continue }
                        $reader = [IO.StreamReader]::new($request.InputStream,[Text.Encoding]::UTF8)
                        try {
                            $read = $reader.ReadToEndAsync()
                            if (!$read.Wait(2000)) { $response.StatusCode = 408; continue }
                            try { $argsMap = ConvertFrom-Json -InputObject $read.Result -AsHashtable -Depth 4 }
                            catch {
                                if ($id -eq 'tls') { throw 'Invalid certificate inspection request.' }
                                throw
                            }
                        } finally { $reader.Dispose(); $read = $null }
                        if ($argsMap -isnot [Collections.IDictionary]) { throw 'Expected a JSON object.' }
                        if ($action -eq 'save') {
                            if ($argsMap.id -isnot [string] -or $argsMap.id -cne $run.View.id) { $response.StatusCode = 409; continue }
                            if ($argsMap.file -isnot [string] -or $argsMap.file -match '[/\\:\x00-\x1f]' -or
                                $argsMap.file -notmatch '^.+\.log$' -or $argsMap.append -isnot [bool]) { throw 'Choose a .log filename.' }
                            $directory = $argsMap.directory
                            if ($directory -isnot [string] -or ![IO.Path]::IsPathFullyQualified($directory) -or
                                ($IsWindows -and ($directory.StartsWith('\') -or $directory.StartsWith('/') -or
                                    [IO.DriveInfo]::new([IO.Path]::GetPathRoot($directory)).DriveType -eq 'Network'))) {
                                throw 'Choose a folder on a local drive.'
                            }
                            $logFile = [IO.Path]::Combine($directory, $argsMap.file)
                            Assert-NetworkToolsOutputPath $logFile
                            try { $syslogLog.StartRecording($logFile, $argsMap.append) }
                            catch { throw $_.Exception.GetBaseException().Message }
                            if (!$run.Job) { $syslogLog.RequestFinish() }
                            $null = Update-SyslogWebView $syslogLog $run.View -Force
                            $run.Version = ++$version
                            $response.StatusCode = 204
                            continue
                        }
                        if ($action -eq 'browse') {
                            if ($argsMap.id -isnot [string] -or $argsMap.id -cne $run.View.id) { $response.StatusCode = 409; continue }
                            if ($argsMap.kind -isnot [string] -or $argsMap.kind -cnotin 'open','close','watch','unwatch','clear-watches','refresh','more','compact','import','update' -or
                                $argsMap.oid -isnot [string] -or $argsMap.oid -cnotmatch '^1(\.[0-9]{1,10}){0,127}$') {
                                throw 'Invalid SNMP browser action.'
                            }
                            $command = @{ kind = $argsMap.kind; oid = $argsMap.oid }
                            if ($argsMap.kind -eq 'update') {
                                if ($argsMap.Contains('vendors') -and $argsMap.vendors -isnot [bool]) { throw 'Invalid vendor opt-in.' }
                                $command.vendors = $argsMap.vendors -eq $true
                            }
                            if ($argsMap.kind -eq 'import') {
                                if ($argsMap.text -isnot [string] -or $argsMap.text.Length -gt 2MB) { throw 'Choose a text MIB up to 2 MiB.' }
                                $command.text = $argsMap.text
                            }
                            $run.BrowserActions.Enqueue($command)
                            $response.StatusCode = 202
                            continue
                        }
                        if ($action -eq 'apply') {
                            $baseRevision = $argsMap.BaseRevision
                            if ($baseRevision -isnot [string] -or $baseRevision -cnotmatch '^[a-f0-9]{32}:[0-9]+$') {
                                throw 'Apply requires the DNS configuration revision.'
                            }
                            if ($baseRevision -cne "$($run.View.id):$($run.View.revision)") {
                                $response.StatusCode = 409
                                $response.ContentType = 'text/plain; charset=utf-8'
                                $bytes = [Text.Encoding]::UTF8.GetBytes('The active configuration changed. Download your draft and reload the page before applying it.')
                                $response.OutputStream.Write($bytes, 0, $bytes.Length)
                                continue
                            }
                            [void]$argsMap.Remove('BaseRevision')
                        }
                        foreach ($key in $argsMap.Keys) {
                            if ($id -eq 'tls' -and $key -ceq 'FileName') {
                                if ($argsMap[$key] -isnot [string]) { throw 'Invalid certificate filename.' }
                                continue
                            }
                            if ($key -cnotin $tool.fields -and $key -cnotin $tool.legacyFields) { throw "Unknown field: $key" }
                            $field = if ($tool.overrides -and $tool.overrides[$key]) { $tool.overrides[$key] } else { $catalog.fields[$key] }
                            $v = $argsMap[$key]
                            switch ($field.type) {
                                'list' { if ($v -isnot [array] -or !$v.Count -or @($v.Where({ $_ -isnot [string] -or !$_ })).Count) { throw "Invalid list: $key" } }
                                'switch' { if ($v -isnot [bool]) { throw "Invalid switch: $key" } }
                                'number' { if ($v -isnot [long] -and $v -isnot [int] -and $v -isnot [double]) { throw "Invalid number: $key" } }
                                default { if ($v -isnot [string]) { throw "Invalid text: $key" } }
                            }
                        }
                        foreach ($key in $tool.required) { if (!$argsMap[$key]) { throw "Missing field: $key" } }
                        # What the user started the run with, for agents. Passwords and file contents stay out.
                        $requestSettings = [ordered]@{}
                        foreach ($key in $argsMap.Keys) {
                            $field = if ($tool.overrides -and $tool.overrides[$key]) { $tool.overrides[$key] } else { $catalog.fields[$key] }
                            if ($field.type -notin 'password', 'file' -and $key -cne 'BaseRevision') { $requestSettings[$key] = $argsMap[$key] }
                        }
                        $tlsFile = $false
                        if ($id -eq 'tls') {
                            $tlsFile = $argsMap.TlsSource -cin 'Local file', 'Pasted text'
                            $warningDays = $argsMap.ExpiryWarningDays
                            if ($null -ne $warningDays -and ($warningDays -lt 0 -or $warningDays -gt 365 -or
                                $warningDays -ne [math]::Truncate([double]$warningDays))) {
                                throw 'Enter an expiry warning in whole days, from 0 to 365.'
                            }
                            if ($tlsFile) {
                                if ($argsMap.Keys.Where({ $_ -notin 'TlsSource','CertificateData','FileName','Password','ExpiryWarningDays','CheckRevocation' }).Count -or
                                    !$argsMap.CertificateData -or $argsMap.CertificateData.Length -gt 2796204 -or
                                    !$argsMap.FileName -or $argsMap.FileName.Length -gt 255 -or $argsMap.Password.Length -gt 1024) {
                                    throw 'Choose a certificate file up to 2 MiB and enter its password if needed.'
                                }
                                try { $argsMap.CertificateData = [Convert]::FromBase64String($argsMap.CertificateData) }
                                catch { throw 'Invalid certificate file data.' }
                                $argsMap.FileName = ConvertTo-TlsInspectorText ([IO.Path]::GetFileName($argsMap.FileName.Replace('\','/')))
                                if ($argsMap.Password) { $argsMap.Password = ConvertTo-SecureString -String $argsMap.Password -AsPlainText -Force }
                                else { [void]$argsMap.Remove('Password') }
                            } elseif (($argsMap.TlsSource -and $argsMap.TlsSource -cne 'Server') -or !$argsMap.ComputerName -or
                                $argsMap.Contains('CertificateData') -or $argsMap.Contains('FileName') -or $argsMap.Contains('Password') -or
                                $argsMap.Contains('CheckRevocation')) {
                                throw 'Enter a server address or choose a local certificate file.'
                            }
                            [void]$argsMap.Remove('TlsSource')
                        }
                        if ($id -eq 'dhcp' -and $argsMap.UseEthernet -and $argsMap.UseNpcap) {
                            throw 'Choose one DHCP Ethernet transport.'
                        }
                        if ($id -eq 'dhcp' -and !$available -and !$granted -and !$argsMap.UseNpcap) {
                            throw 'Choose Npcap or start with network access to use the selected DHCP transport.'
                        }
                        if ($id -eq 'discovery-sender' -and $xdpInstall.RestartDriver) {
                            $response.StatusCode = 409
                            $response.ContentType = 'text/plain; charset=utf-8'
                            $bytes = [Text.Encoding]::UTF8.GetBytes('Wait for the XDP driver restart to finish.')
                            $response.OutputStream.Write($bytes, 0, $bytes.Length)
                            continue
                        }
                        if ($IsLinux -and !$dhcpAvailable -and $argsMap.Protocol.Count -and $id -in 'discovery','discovery-sender') {
                            $packetProtocols = if ($id -eq 'discovery-sender') { 'LLDP','CDP' }
                                else { @($script:DiscoveryCaptureProtocols) + @('OSPF') }
                            $access = if ($networkElevation) { $networkElevation.GetStatus() }
                            if (!($argsMap.Protocol | Where-Object { $_ -notin $packetProtocols }) -and
                                ($access.State -ne 'Active' -or $access.MissingWorkers -contains 'packet')) {
                                & $sendAgentText $response 403 'The selected protocols need packet access. Choose Start with network access.'
                                continue
                            }
                        }
                        if ($id -in 'tftpserver','snmpserver','ntpserver','ntplistener','syslog') {
                            $requestPort = switch ($id) { 'snmpserver' { 161 } 'ntpserver' { 123 } 'ntplistener' { 123 } 'syslog' { 514 } default { 69 } }
                            if ($argsMap.Contains('Port') -and (![int]::TryParse([string]$argsMap.Port, [ref]$requestPort) -or
                                $requestPort -lt 0 -or $requestPort -gt 65535)) { throw 'Enter a UDP port between 0 and 65535.' }
                            $requiresElevation = !$udpBind.available -and $requestPort -gt 0 -and $requestPort -lt $udpBind.firstUnprivilegedPort
                            if ($requiresElevation -and (!$networkElevation -or $networkElevation.GetStatus().State -ne 'Active')) {
                                $response.StatusCode = 403
                                $response.ContentType = 'text/plain; charset=utf-8'
                                $bytes = [Text.Encoding]::UTF8.GetBytes((Get-UdpServerBindMessage $requestPort $udpBind.firstUnprivilegedPort))
                                $response.OutputStream.Write($bytes, 0, $bytes.Length)
                                continue
                            }
                        }
                        if ($id -eq 'dnsserver') {
                            $mode = $argsMap.Mode ?? 'Forward'
                            $zone = [string]$argsMap.ZoneText
                            $clientQueries = $argsMap.ClientQueriesPerSecond ?? 100
                            $config = New-DnsServerSettings -Mode $mode -ZoneText @($zone) -Forwarder $argsMap.Forwarder `
                                -ClientQueriesPerSecond $clientQueries
                            $settings = @{ Mode = $mode; ZoneText = $zone; Forwarder = @($argsMap.Forwarder ?? @()); ClientQueriesPerSecond = $clientQueries }
                            $serverType = "$($config.GetType().Namespace).DnsServer" -as [type]
                            $otherListeners = @($runs.Values.Where({ $_.DnsListener -and $_.DnsListener -ne $run.DnsListener }).ForEach({ $_.DnsListener }))
                            if ($action -eq 'apply') {
                                if ($argsMap.Contains('ListenAddress') -or $argsMap.Contains('Port')) {
                                    throw 'Stop the DNS server before changing the listen address or port.'
                                }
                                $serverType::CheckForwarding($run.DnsListener.Endpoint, $config, $otherListeners)
                                $run.DnsListener.Apply($config)
                                $settings.ListenAddress = $run.View.settings.ListenAddress
                                $settings.Port = $run.View.settings.Port
                                $run.View.settings = $settings
                                $applied = if ($agentTicket) { $agent.Tickets[$agentTicket] }
                                if ($applied -and !$applied.RunId -and !$applied.Superseded -and !$applied.Expired -and $applied.Tool -ceq $id) {
                                    $applied.RunId = $run.View.id
                                    $applied.Outcome = 'The user applied the changes to the running DNS server.'
                                    Add-NetworkToolsAgentEvent $agent 'run-updated' ([ordered]@{
                                        run = $run.View.id; tool = $id; tab = $slot; ticket = $applied.Id; summary = $applied.Outcome })
                                }
                            } else {
                                $listenAddress = $argsMap.ListenAddress ?? '127.0.0.1'
                                $ip = ConvertTo-NetworkInput $listenAddress '-ListenAddress'
                                $portValue = $argsMap.Port ?? 53
                                if ($portValue -lt 1 -or $portValue -gt 65535 -or $portValue -ne [math]::Truncate($portValue)) {
                                    throw 'Enter a whole-number port from 1 to 65535.'
                                }
                                $serverType::CheckForwarding([Net.IPEndPoint]::new($ip, [int]$portValue), $config, $otherListeners)
                                $dnsListener = Start-DnsServerListener $ip $portValue $config -ElevationGrant $networkElevation -NoElevationPrompt
                                $settings.ListenAddress = $ip.ToString()
                                $settings.Port = $dnsListener.Endpoint.Port
                                $run = @{ Key = $runKey; DnsListener = $dnsListener; View = @{
                                    id = [guid]::NewGuid().ToString('N'); slot = $slot; tool = $id; settings = $settings
                                    endpoint = $dnsListener.Endpoint.ToString(); status = 'Running'; rows = @(); started = [datetime]::UtcNow.ToString('o')
                                } }
                                $runs[$runKey] = $run
                                Register-NetworkToolsAgentRunStart $agent $run $agentTicket
                            }
                            $run.Version = ++$version
                            $run.View.revision = $version
                            $response.Headers['X-Network-Tools-Revision'] = "$($run.View.id):$($run.View.revision)"
                            $response.StatusCode = 202
                            continue
                        }
                        $runId = [guid]::NewGuid().ToString('N')
                        $dir = $null
                        $stopSource = $null
                        $memoryCsv = $null
                        if ($id -eq 'bandwidth') {
                            $argsMap.NoElevationPrompt = $true
                            if ($networkElevation -and $networkElevation.GetStatus().State -eq 'Active') {
                                $argsMap.ElevationGrant = $networkElevation
                            }
                            if ($argsMap.Interop) {
                                if ($argsMap.Interop -cnotin 'iperf3', 'iperf2', 'btest' -or !$argsMap.InteropArgs -or
                                    $argsMap.Peer -or $argsMap.Multicast -or $argsMap.UseNpcap) {
                                    throw 'Specify protocol arguments for the interoperability test.'
                                }
                            } elseif ($argsMap.InteropArgs -or ((!$argsMap.Peer) -eq (!$argsMap.Multicast))) {
                                throw 'Specify peers or one multicast group.'
                            }
                            if ($argsMap.Contains('InteropUsername') -or $argsMap.Contains('InteropPassword')) {
                                if ($argsMap.Interop -cne 'btest' -or -not $argsMap.InteropUsername -or -not $argsMap.Contains('InteropPassword')) {
                                    throw 'Supply both credential fields for a MikroTik btest.'
                                }
                                $secret = if ($argsMap.InteropPassword.Length) {
                                    ConvertTo-SecureString -String $argsMap.InteropPassword -AsPlainText -Force
                                } else { [System.Security.SecureString]::new() }
                                $argsMap.InteropCredential = [pscredential]::new($argsMap.InteropUsername, $secret)
                                [void]$argsMap.Remove('InteropUsername')
                                [void]$argsMap.Remove('InteropPassword')
                            }
                            $stopSource = [System.Threading.CancellationTokenSource]::new()
                            $argsMap.StopToken = $stopSource.Token
                            $argsMap.LiveSnapshot = $true
                            $argsMap.NoDisplay = $true
                            $argsMap.Csv = $true
                            $argsMap.CheckpointSeconds = 3
                            if ($argsMap.SaveRecordings) {
                                if ($savingOff) { throw $savingOff }
                                $dir = Join-Path $folder ("bwtest-" + [datetime]::UtcNow.ToString('yyyyMMddTHHmmssZ') + '-' + $runId.Substring(0,8))
                                (Get-NetworkToolsUserFiles)::CreateFolder($dir)
                                $argsMap.OutputPath = $dir
                                $argsMap.PlotFile = 'plot.svg'
                                $argsMap.CsvFile = 'samples.csv'
                            } else {
                                $memoryCsv = [IO.StringWriter]::new()
                                $memoryCsv.NewLine = "`n"
                                $memoryCsv.WriteLine($script:BandwidthTestCsvHeader)
                                $argsMap.MemoryCsv = $memoryCsv
                            }
                            [void]$argsMap.Remove('SaveRecordings')
                        }
                        $settings = @{}
                        if ($id -eq 'whois') {
                            $null = ConvertTo-WhoisTarget $argsMap.Target
                            $null = Resolve-WhoisRequestEndpoint $argsMap.Server ($argsMap.Protocol ?? 'Auto') $argsMap.Port $argsMap.TimeoutSeconds
                            foreach ($key in $argsMap.Keys) { $settings[$key] = $argsMap[$key] }
                            $argsMap.AsObject = $true
                            $stopSource = [Threading.CancellationTokenSource]::new()
                            $argsMap.StopToken = $stopSource.Token
                        }
                        if ($id -eq 'snmpserver') {
                            # Synchronize the locked tab after a reload without broadcasting credentials or custom data.
                            $settings.Mode = $argsMap.Mode
                            $settings.AllowWrite = [bool]$argsMap.AllowWrite
                            $settings.AllowFaults = [bool]$argsMap.AllowFaults
                            $settings.ListenAddress = $argsMap.ListenAddress
                            $settings.Port = $requestPort
                            $settings.Version = $argsMap.Version ?? $(if ($argsMap.UserName) { '3' } else { '1/2c' })
                        } elseif ($tlsFile) {
                            $settings.TlsSource = $requestSettings.TlsSource
                            if ($argsMap.Contains('ExpiryWarningDays')) { $settings.ExpiryWarningDays = $argsMap.ExpiryWarningDays }
                            if ($argsMap.Contains('CheckRevocation')) { $settings.CheckRevocation = $argsMap.CheckRevocation }
                        }
                        elseif ($null -ne $tabs -or $owner -or $id -in 'discovery','discovery-sender','tls','syslog') {
                            foreach ($key in $argsMap.Keys) {
                                $definition = if ($tool.overrides -and $tool.overrides[$key]) { $tool.overrides[$key] } else { $catalog.fields[$key] }
                                if ($definition.type -ne 'password') { $settings[$key] = $argsMap[$key] }
                            }
                        }
                        if ($id -eq 'monitor') {
                            $argsMap.AsObject = $true
                            $argsMap.IncludeBarFractions = $true
                        }
                        if ($id -in 'tftpserver','snmpserver') {
                            if ($id -eq 'tftpserver') {
                                $argsMap.Path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($argsMap.Path)
                                if ($argsMap.AllowWrite) { Assert-NetworkToolsOutputPath $argsMap.Path -NewFolder tftp }
                            }
                            $stopSource = [Threading.CancellationTokenSource]::new()
                            $argsMap.StopToken = $stopSource.Token
                        }
                        if ($id -eq 'scan') { $argsMap.StreamLookups = $true }
                        if ($id -in 'ntp','ntpserver','ntpcontrol','ntplistener') { $argsMap.AsObject = $true }
                        if ($id -eq 'ntp') { $argsMap.StreamSamples = $true }
                        if ($id -eq 'ntpserver' -and $argsMap.CertificatePassword) {
                            $argsMap.CertificatePassword = ConvertTo-SecureString -String $argsMap.CertificatePassword -AsPlainText -Force
                        }
                        if ($owner) {
                            if (!$run -and $runs.Values.Where({ $_.Owner }).Count -ge $dhcpTabLimit) {
                                throw 'The DHCP session limit is full. Close a DHCP tab with a session to start another.'
                            }
                            if ($id -eq 'dhcp' -and $xdpPendingRestart) { $argsMap.XdpPendingRestart = $true }
                            if ($granted) { $argsMap.ElevationGrant = $networkElevation }
                            if ($id -eq 'dhcpserver') { $argsMap.NoElevationPrompt = $true }
                        }
                        if ($id -eq 'snmp') { $argsMap.BrowserActions = [Collections.Concurrent.ConcurrentQueue[object]]::new() }
                        if ($owner -or $id -in 'dns','monitor','scan','traceroute','discovery','discovery-sender','tls','snmp','ntp','ntpserver','ntpcontrol','ntplistener','syslog') {
                            $stopSource = [Threading.CancellationTokenSource]::new()
                            $argsMap.StopToken = $stopSource.Token
                        }
                        $sendEarly = $null
                        if ($id -eq 'discovery-sender') {
                            $argsMap.AutomaticXdp = $IsWindows
                            $argsMap.XdpPendingRestart = $xdpPendingRestart
                            $sendEarly = [Threading.AutoResetEvent]::new($false)
                            $argsMap.SendEarly = $sendEarly
                        }
                        if ($id -in 'discovery','discovery-sender','scan','ntpserver','ntplistener','snmpserver','syslog','tftpserver') {
                            $argsMap.NoElevationPrompt = $true
                            if ($networkElevation -and $networkElevation.GetStatus().State -eq 'Active') {
                                $argsMap.ElevationGrant = $networkElevation
                            }
                        }
                        $reuseBoard = $id -eq 'discovery' -and $null -ne $run.DiscoveryEvidence
                        if ($id -eq 'syslog') {
                            if (!$syslogLog) {
                                $syslogLog = ("$(Initialize-Syslog).SyslogLog" -as [type])::new($catalog.syslogLogCapacity)
                            }
                            $argsMap.WebLog = $syslogLog
                        }
                        $resultRows = if ($reuseBoard) { ,$run.View.rows } else { ,[Collections.Generic.Queue[object]]::new() }
                        $workerArgs = @($manifest, $tool.command, $argsMap)
                        $plotWatcher = if ($dir) {
                            try { $wakeup.WatchPlot($dir) } catch { $null }
                        }
                        try { $job = Start-ThreadJob -ScriptBlock $worker -ArgumentList $workerArgs -ThrottleLimit $capacity }
                        catch {
                            if ($plotWatcher) { $plotWatcher.Dispose() }
                            if ($stopSource) { $stopSource.Dispose() }
                            if ($sendEarly) { $sendEarly.Dispose() }
                            if ($tlsFile) {
                                [Array]::Clear($argsMap.CertificateData, 0, $argsMap.CertificateData.Length)
                                if ($argsMap.Password) { $argsMap.Password.Dispose() }
                            }
                            throw
                        }
                        $wakeup.WatchJob($job, $true)
                        $runs[$runKey] = @{
                            Key = $runKey; Job = $job; Folder = $dir; Version = $version + 1; Stamp = 0; Plot = if ($dir) { Join-Path $dir 'plot.svg' }
                            PlotWatcher = $plotWatcher
                            StopSource = $stopSource; Recording = @{}; MemoryCsv = $memoryCsv; RequestSettings = $requestSettings
                            TraceRows = if ($id -eq 'traceroute') { @{} }
                            SendEarly = $sendEarly
                            BrowserActions = $argsMap.BrowserActions
                            DiscoveryEvidence = if ($reuseBoard) { $run.DiscoveryEvidence }
                                elseif ($id -eq 'discovery') { [Collections.Specialized.OrderedDictionary]::new() }
                            DiscoveryPackets = if ($reuseBoard) { ,$run.DiscoveryPackets }
                                elseif ($id -eq 'discovery') { ,[Collections.Generic.Queue[object]]::new() }
                            DiscoveryResetAfter = if ($reuseBoard) { $run.DiscoveryResetAfter } else { [datetime]::MinValue }
                            Owner = $owner; OwnerUntil = [datetime]::UtcNow.AddSeconds(20)
                            RowLimit = if ($owner) { 200 } else { 2000 }
                            ScanRows = if ($id -eq 'scan') { @{} }
                            View = @{ id=$runId; tool=$id; slot=$slot; settings=$settings; status='Running'; started=[datetime]::UtcNow.ToString('o')
                                rows=$resultRows; omitted=if ($reuseBoard) { $run.View.omitted } else { 0 }; message=''; monitor=$null; plot=$null; files=@()
                                sender = if ($id -eq 'discovery-sender') { [ordered]@{} }
                                boardId = if ($reuseBoard) { $run.View.boardId } elseif ($id -eq 'discovery') { [guid]::NewGuid().ToString('N') }
                                discovery = if ($reuseBoard) { ,@($run.DiscoveryEvidence.Values) } elseif ($id -eq 'discovery') { ,@() }
                                packetCount = if ($reuseBoard) { $run.View.packetCount } elseif ($id -eq 'discovery') { 0 }
                                packetNumber = if ($reuseBoard) { $run.View.packetNumber } elseif ($id -eq 'discovery') { 0 }
                            }
                        }
                        if ($id -eq 'syslog') {
                            $null = Update-SyslogWebView $syslogLog $runs[$runKey].View -Force
                        }
                        Register-NetworkToolsAgentRunStart $agent $runs[$runKey] $agentTicket
                        $version++
                    }
                    $response.StatusCode = 202
                } else { $response.StatusCode = 404 }

            } catch {
                try {
                    $response.StatusCode = 400
                    $response.ContentType = 'text/plain; charset=utf-8'
                    $message = $_.Exception.Message
                    if ($path -eq '/trace/peers' -or $path -like '/tools/traceroute/*') { $message = Get-NetworkTraceError $_.Exception }
                    if ($id -eq 'dnsserver' -and $_.Exception -is [Management.Automation.MethodInvocationException] -and
                        $_.Exception.InnerException -is [ArgumentException]) { $message = $_.Exception.InnerException.Message }
                    $body = [Text.Encoding]::UTF8.GetBytes($message)
                    $response.OutputStream.Write($body,0,$body.Length)
                } catch {}
            } finally {
                $argsMap = $null
                $workerArgs = $null
                $v = $null
                if (!$isStream) { try { $response.Close() } catch {} }
            }
        }
        if ($shutdownRequested) { Write-Host 'Network Tools was shut down from the web UI.' }
    } finally {
        if ($traceHub) { $traceHub.Dispose() }
        if ($networkApproval) { $networkApproval.Response.Abort() }
        foreach ($lookup in $traceLookups) { try { $lookup.Response.Abort() } catch {} }
        foreach ($entry in $traceJobs) { Remove-Job $entry.Job -Force -ErrorAction SilentlyContinue }
        foreach ($client in $clients) { try { $client.Response.Abort() } catch {} }
        if ($listener) { $listener.Close() }
        foreach ($batch in $snmpValidations.Values) {
            if ($batch.Job) {
                $batch.Stop.Cancel()
                Remove-Job $batch.Job -Force -ErrorAction SilentlyContinue
                $batch.Stop.Dispose()
            }
        }
        foreach ($load in $certificateLoads) {
            try { $load.Context.Response.Abort() } catch {}
            Remove-Job $load.Job -Force -ErrorAction SilentlyContinue
        }
        if ($hostJob) { Remove-Job $hostJob -Force -ErrorAction SilentlyContinue }
        foreach ($hostResponse in $hostRequests) { try { $hostResponse.Abort() } catch {} }
        if ($ntpDhcp.Watch) { $ntpDhcp.Watch.Dispose() }
        if ($ntpDhcp.Job) { Remove-Job $ntpDhcp.Job -Force -ErrorAction SilentlyContinue }
        foreach ($ntpResponse in $ntpDhcp.Requests) { try { $ntpResponse.Abort() } catch {} }
        foreach ($capabilityRequest in $capabilityRequests) {
            foreach ($reply in $capabilityRequest.Replies) { try { $reply.Response.Abort() } catch {} }
            Remove-Job $capabilityRequest.Job -Force -ErrorAction SilentlyContinue
        }
        $tftpShutdown.Cancel()
        $pendingTftp = @(foreach ($transfer in $tftpTransfers.Values) {
            if ($transfer.Response) { try { $transfer.Response.Abort() } catch {} }
            if ($transfer.Task) { $transfer.Task }
        })
        if ($pendingTftp.Count) {
            try { [void][Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]$pendingTftp, 1500) } catch {}
        }
        foreach ($transfer in $tftpTransfers.Values) {
            if ($transfer.Stop) { $transfer.Stop.Dispose() }
        }
        $tftpShutdown.Dispose()
        if ($xdpInstall) {
            $xdpInstall.Response.Abort()
            Remove-Job $xdpInstall.Job -Force -ErrorAction SilentlyContinue
        }
        foreach ($wait in $agentWaits) { try { $wait.Response.Abort() } catch {} }
        foreach ($stream in $agentStreams) { try { $stream.Response.Abort() } catch {} }
        $cancelOnClose = @($runs.Values.Where({ $_.StopSource -and ($_.Owner -or $_.View.tool -in 'dns','monitor','tftpserver','scan','traceroute','discovery','discovery-sender','tls','snmpserver','snmp','ntp','ntpserver','ntplistener','syslog','bandwidth','ntpcontrol','whois') }))
        foreach ($r in $cancelOnClose) { $r.StopSource.Cancel() }
        foreach ($r in $runs.Values) {
            if ($r.DnsListener) { $r.DnsListener.Dispose() }
            if ($r.PlotWatcher) { $r.PlotWatcher.Dispose() }
            if ($r.Job) {
                if ($r -in $cancelOnClose) {
                    $grace = switch ($r.View.tool) {
                        'scan' { 5000 }
                        'discovery-sender' { 4500 }
                        default { 1000 }
                    }
                    [void]$r.Job.Finished.WaitOne($grace)
                }
                Remove-Job $r.Job -Force -ErrorAction SilentlyContinue
            }
            if ($r.StopSource) { $r.StopSource.Dispose() }
            if ($r.SendEarly) { $r.SendEarly.Dispose() }
        }
        if ($networkElevation) { $networkElevation.Dispose() }
        if ($syslogLog) {
            $syslogLog.FinishRecording()
            $lastLog = $syslogLog.TakeChanges()
            if ($lastLog.Error) { Write-Warning "Syslog recording stopped. $($lastLog.Error)" }
        }
        foreach ($download in $downloads) {
            $download.Response.Abort()
            if ($download.File) { $download.File.Dispose() }
        }
        foreach ($download in $packetDownloads) {
            $download.Response.Abort()
            Remove-Job $download.Job -Force -ErrorAction SilentlyContinue
        }
    }
}
