#region SNMP browser

function Get-SnmpMibDirectory {
    $base = [Environment]::GetFolderPath('LocalApplicationData', 'DoNotVerify')
    if (!$base) { $base = Join-Path $HOME '.local/share' }
    Join-Path $base 'Network-Tools/mibs'
}

function Get-SnmpMibSources {
    $paths = @(
        if ($IsWindows) {
            Join-Path $env:SystemRoot 'System32/wbem/snmp'
            Join-Path $env:SystemDrive 'usr/share/snmp/mibs'
        } else {
            '/usr/share/snmp/mibs', '/usr/local/share/snmp/mibs', '/var/lib/snmp/mibs'
        }
        Join-Path $HOME '.snmp/mibs'
        if ($env:MIBDIRS) { $env:MIBDIRS.TrimStart('+','-').Split([IO.Path]::PathSeparator) }
        Join-Path (Get-SnmpMibDirectory) 'registry'
        Get-SnmpMibDirectory
    )
    if ($IsWindows) {
        Get-ChildItem -LiteralPath ([Environment]::SystemDirectory) -Filter '*.mib' -File -ErrorAction SilentlyContinue
    }
    foreach ($path in ($paths | Select-Object -Unique)) {
        if (!$path -or ![IO.Directory]::Exists($path)) { continue }
        # Net-SNMP distributions split IETF, IANA and vendor files into subdirectories.
        $depth = if ($path -eq (Get-SnmpMibDirectory)) { 0 } else { 2 }
        Get-ChildItem -LiteralPath $path -Depth $depth -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Extension -in '.mib','.txt','.my','.asn','.asn1','' } | Sort-Object FullName
    }
}

function Get-SnmpMibCatalogType {
    if ($script:SnmpMibCatalogType) { return $script:SnmpMibCatalogType }
    $source = [IO.File]::ReadAllText((Join-Path $script:NetworkToolsRoot 'src/SnmpMibCatalog.cs'))
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $digest = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($source))).Replace('-', '') }
    finally { $sha.Dispose() }
    $namespace = 'NetworkTools.Snmp.N' + $digest.Substring(0,16)
    $typeName = "$namespace.MibCatalog"
    [Threading.Monitor]::Enter([string]::Intern($typeName))
    try {
        if (!($typeName -as [type])) { Import-NetworkToolsCompiledType -Engine snmp-mib -TypeName $typeName -TypeDefinition ($source.Replace('__NAMESPACE__',$namespace)) }
        $script:SnmpMibCatalogType = $typeName -as [type]
    } finally { [Threading.Monitor]::Exit([string]::Intern($typeName)) }
    $script:SnmpMibCatalogType
}

function Get-SnmpBrowserLabels {
    param ([IO.FileInfo[]]$Files = @(Get-SnmpMibSources), [switch]$SkipVendors)
    $labels = @{
        '1'='iso'; '1.3'='org'; '1.3.6'='dod'; '1.3.6.1'='internet'
        '1.0'='standard'; '1.0.8802'='iso8802'; '1.0.8802.1.1.2'='lldpMIB'
        '1.3.111'='ieee'
        '1.3.111.2.802'='lan-man-stds'; '1.3.111.2.802.1'='ieee802dot1'
        '1.3.111.2.802.1.1'='ieee802dot1mibs'; '1.3.111.2.802.1.1.2'='ieee8021BridgeMib'
        '1.3.6.1.1'='directory'; '1.3.6.1.2'='mgmt'; '1.3.6.1.2.1'='mib-2'
        '1.3.6.1.3'='experimental'; '1.3.6.1.4'='private'; '1.3.6.1.4.1'='enterprises'
        '1.3.6.1.5'='security'; '1.3.6.1.6'='snmpV2'; '1.3.6.1.6.3'='snmpModules'
        '1.3.6.1.2.1.1'='system'; '1.3.6.1.2.1.2'='interfaces'; '1.3.6.1.2.1.2.1'='ifNumber'
        '1.3.6.1.2.1.2.2'='ifTable'; '1.3.6.1.2.1.2.2.1'='ifEntry'
        '1.3.6.1.2.1.4'='ip'; '1.3.6.1.2.1.5'='icmp'; '1.3.6.1.2.1.6'='tcp'; '1.3.6.1.2.1.7'='udp'
        '1.3.6.1.2.1.11'='snmp'; '1.3.6.1.2.1.25'='host'; '1.3.6.1.2.1.31'='ifMIB'
        '1.3.6.1.2.1.31.1'='ifMIBObjects'; '1.3.6.1.2.1.31.1.1'='ifXTable'; '1.3.6.1.2.1.31.1.1.1'='ifXEntry'
    }
    $groups = @{
        '1.3.6.1.2.1.1'='sysDescr sysObjectID sysUpTime sysContact sysName sysLocation sysServices sysORLastChange sysORTable'
        '1.3.6.1.2.1.2.2.1'='ifIndex ifDescr ifType ifMtu ifSpeed ifPhysAddress ifAdminStatus ifOperStatus ifLastChange ifInOctets ifInUcastPkts ifInNUcastPkts ifInDiscards ifInErrors ifInUnknownProtos ifOutOctets ifOutUcastPkts ifOutNUcastPkts ifOutDiscards ifOutErrors ifOutQLen ifSpecific'
        '1.3.6.1.2.1.31.1.1.1'='ifName ifInMulticastPkts ifInBroadcastPkts ifOutMulticastPkts ifOutBroadcastPkts ifHCInOctets ifHCInUcastPkts ifHCInMulticastPkts ifHCInBroadcastPkts ifHCOutOctets ifHCOutUcastPkts ifHCOutMulticastPkts ifHCOutBroadcastPkts ifLinkUpDownTrapEnable ifHighSpeed ifPromiscuousMode ifConnectorPresent ifAlias ifCounterDiscontinuityTime'
    }
    foreach ($root in $groups.Keys) {
        $index = 0
        foreach ($name in $groups[$root].Split(' ')) { $index++; $labels["$root.$index"] = $name }
    }
    $type = Get-SnmpMibCatalogType
    $catalog = $type::new()
    $bytes = 0
    foreach ($file in $Files) {
        if ($file.Length -gt 64MB -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) { continue }
        $bytes += $file.Length
        if ($bytes -gt 512MB) { break }
        try { [void]$catalog.Add([IO.File]::ReadAllText($file.FullName)) }
        catch { continue }
    }
    $catalog.Resolve($labels)
    # The legacy LLDP hierarchy reuses the IEEE names. Add its display
    # labels after resolving imports so each seed symbol has just one OID.
    $labels['1.0.8802.1'] ??= 'ieee802dot1'
    $labels['1.0.8802.1.1'] ??= 'ieee802dot1mibs'
    $archive = Join-Path (Get-SnmpMibDirectory) 'librenms.zip'
    if (!$SkipVendors -and [IO.File]::Exists($archive)) {
        try { $type::LoadArchive($archive,$labels) }
        catch { Write-Warning 'Could not read the LibreNMS index. Use Update-SnmpMib -IncludeVendorMibs to rebuild it.' }
    }
    $labels
}

function Save-SnmpMib {
    param (
        [string]$Text,
        [switch]$Registry,
        [Threading.CancellationToken]$StopToken = [Threading.CancellationToken]::None
    )
    if ([Text.Encoding]::UTF8.GetByteCount($Text) -gt 2MB -or $Text.Contains([char]0)) { throw 'Choose a text MIB up to 2 MiB.' }
    $type = Get-SnmpMibCatalogType
    $name = $type::new().Add($Text)
    $directory = Get-SnmpMibDirectory
    if ($Registry) { $directory = Join-Path $directory 'registry' }
    $path = Join-Path $directory "module-$name.mib"
    $StopToken.ThrowIfCancellationRequested()
    Save-NetworkToolsUserFile $path $Text
    $name
}

function Save-SnmpVendorMibs {
    param ([Threading.CancellationToken]$StopToken)
    $directory = Get-SnmpMibDirectory
    Assert-NetworkToolsUserFolder $directory
    $files = Get-NetworkToolsUserFiles
    $files::CreateFolder($directory)
    $archive = Join-Path $directory 'librenms.zip'
    $inputPath = $files::TemporaryPath($archive)
    $outputPath = $files::TemporaryPath($archive)
    $client = [Net.Http.HttpClient]::new()
    $limit = [Threading.CancellationTokenSource]::CreateLinkedTokenSource($StopToken)
    $limit.CancelAfter([timespan]::FromMinutes(10))
    try {
        $url = 'https://codeload.github.com/librenms/librenms/zip/refs/heads/master'
        $response = $client.GetAsync($url, [Net.Http.HttpCompletionOption]::ResponseHeadersRead, $limit.Token).GetAwaiter().GetResult()
        try {
            [void]$response.EnsureSuccessStatusCode()
            $stream = $response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
            $file = [IO.File]::Open($inputPath, 'CreateNew', 'Write')
            try {
                $buffer = [byte[]]::new(128KB)
                while (($n = $stream.ReadAsync($buffer, 0, $buffer.Length, $limit.Token).GetAwaiter().GetResult()) -gt 0) {
                    if ($file.Length + $n -gt 512MB) { throw 'LibreNMS download exceeded 512 MiB.' }
                    $file.Write($buffer, 0, $n)
                }
            } finally { $file.Dispose() }
        } finally { $response.Dispose() }
        $type = Get-SnmpMibCatalogType
        $seeds = Get-SnmpBrowserLabels -Files @() -SkipVendors
        $count = $type::BuildArchive($inputPath, $outputPath, $seeds, $StopToken)
        $StopToken.ThrowIfCancellationRequested()
        $files::Publish($outputPath, $archive)
        "LibreNMS ($count vendor files)"
    } finally {
        $client.Dispose()
        $limit.Dispose()
        [IO.File]::Delete($inputPath)
        [IO.File]::Delete($outputPath)
    }
}

function Read-SnmpMibResponse {
    param ([Net.Http.HttpClient]$Client, [string]$Url, [Threading.CancellationToken]$Token, [ref]$Downloaded)
    # HttpClient.Timeout stops at the headers with ResponseHeadersRead, so bound the body too.
    $limit = [Threading.CancellationTokenSource]::CreateLinkedTokenSource($Token)
    $limit.CancelAfter([timespan]::FromSeconds(15))
    try {
        $response = $Client.GetAsync($Url, [Net.Http.HttpCompletionOption]::ResponseHeadersRead, $limit.Token).GetAwaiter().GetResult()
        try {
            $response.EnsureSuccessStatusCode() | Out-Null
            $streamRead = $response.Content.ReadAsStreamAsync()
            $streamRead.Wait($limit.Token)
            $input = $streamRead.GetAwaiter().GetResult()
            try {
                $output = [IO.MemoryStream]::new()
                try {
                    $buffer = [byte[]]::new(8192)
                    while ($true) {
                        # Read one byte past either limit only to distinguish EOF from overflow.
                        $remaining = [Math]::Min(2MB - $output.Length, 64MB - $Downloaded.Value)
                        $length = [int][Math]::Min($buffer.Length, $remaining + 1)
                        $count = $input.ReadAsync($buffer, 0, $length, $limit.Token).GetAwaiter().GetResult()
                        if (!$count) { break }
                        $Downloaded.Value += $count
                        if ($output.Length + $count -gt 2MB) { throw [IO.InvalidDataException]::new('A MIB download exceeded 2 MiB.') }
                        if ($Downloaded.Value -gt 64MB) {
                            throw [IO.InvalidDataException]::new('The MIB update download budget was exceeded. Previous copies were retained.')
                        }
                        $output.Write($buffer, 0, $count)
                    }
                    $output.ToArray()
                } finally { $output.Dispose() }
            } finally { $input.Dispose() }
        } finally { $response.Dispose() }
    } finally { $limit.Dispose() }
}

function Update-SnmpMib {
    <#
    .SYNOPSIS
    Download IANA-maintained modules and common Net-SNMP MIBs for the SNMP browser.
    .DESCRIPTION
    Updates the registry subfolder under %LOCALAPPDATA%\Network-Tools\mibs on Windows
    or $XDG_DATA_HOME/Network-Tools/mibs (default ~/.local/share/Network-Tools/mibs)
    on Linux. Manually added text MIBs in the parent folder are preserved.
    .PARAMETER IncludeVendorMibs
    Also download the LibreNMS project archive and index thousands of vendor MIBs
    (about 400 MiB uncompressed). Each file retains its own license terms.
    .EXAMPLE
    Update-SnmpMib
    .EXAMPLE
    Update-SnmpMib -IncludeVendorMibs
    #>
    [CmdletBinding()]
    param (
        [switch]$IncludeVendorMibs,
        [Parameter(DontShow)][Threading.CancellationToken]$StopToken = [Threading.CancellationToken]::None,
        [Parameter(DontShow)][Net.Http.HttpClient]$HttpClient
    )
    Assert-NetworkToolsUserFolder (Get-SnmpMibDirectory)
    if (!$IncludeVendorMibs) {
        Write-Information 'Vendor download skipped. Run Update-SnmpMib -IncludeVendorMibs to download LibreNMS and index 4,700+ vendor files (about 400 MiB uncompressed). Vendor license terms vary.' -InformationAction Continue
    }
    $pipelineStopToken = Get-NetworkToolsPipelineStopToken $PSCmdlet
    $cancel = [Threading.CancellationTokenSource]::CreateLinkedTokenSource($StopToken, $pipelineStopToken)
    $client = $HttpClient
    if (!$client) { $client = [Net.Http.HttpClient]::new() }
    $client.Timeout = [timespan]::FromSeconds(15)
    try {
        $token = $cancel.Token
        $token.ThrowIfCancellationRequested()
        $iana = 'https://www.iana.org/assignments'
        [long]$downloaded = 0
        $indexBytes = Read-SnmpMibResponse $client "$iana/mib-modules/mib-modules.xml" $token ([ref]$downloaded)
        $index = [Text.Encoding]::UTF8.GetString($indexBytes)
        $files = [regex]::Matches($index, '<file type="mib">([a-z0-9-]+)</file>')
        if (!$files.Count) { throw 'No modules found in the IANA registry.' }
        if ($files.Count -gt 500) { throw 'The IANA registry lists too many MIB modules.' }
        $urls = @(
            foreach ($file in $files) { "$iana/$($file.Groups[1].Value)/$($file.Groups[1].Value)" }
            foreach ($name in 'SNMPv2-SMI','SNMPv2-MIB','IF-MIB','IP-MIB','TCP-MIB','UDP-MIB','HOST-RESOURCES-MIB','BRIDGE-MIB') {
                "https://raw.githubusercontent.com/net-snmp/net-snmp/master/mibs/$name.txt"
            }
        )
        $failures = @()
        foreach ($url in $urls) {
            $token.ThrowIfCancellationRequested()
            if ($downloaded -ge 64MB) { throw 'The MIB update download budget was exceeded. Previous copies were retained.' }
            try {
                $body = Read-SnmpMibResponse $client $url $token ([ref]$downloaded)
                $text = [Text.Encoding]::UTF8.GetString($body)
            }
            catch [IO.InvalidDataException] { throw }
            catch {
                if ($token.IsCancellationRequested) { $token.ThrowIfCancellationRequested() }
                $failures += $url.Split('/')[-1]
                continue
            }
            $token.ThrowIfCancellationRequested()
            try { Save-SnmpMib -Registry -Text $text -StopToken $token }
            catch {
                if ($token.IsCancellationRequested) { $token.ThrowIfCancellationRequested() }
                $failures += $url.Split('/')[-1]
            }
        }
        if ($IncludeVendorMibs) { Save-SnmpVendorMibs $token }
        if ($failures.Count) { throw "Could not update these MIBs: $($failures -join ', '). Previous copies were retained." }
    } finally {
        if (!$HttpClient) { $client.Dispose() }
        $cancel.Dispose()
    }
}


function New-SnmpBrowserState {
    param ($Session, $Labels, [int]$IntervalSeconds = 5)
    $root = @{ Oid = '1'; Open = $true; Children = [Collections.Generic.List[string]]::new() }
    @{
        Session = $Session; Labels = $Labels; Root = $root.Oid; Nodes = @{ ($root.Oid) = $root }; Interval = $IntervalSeconds
        Queue = [Collections.Generic.Queue[object]]::new(); Active = $null; Message = ''; ReadMessage = ''
        Watch = [ordered]@{}; NextPoll = 0; Dirty = $true; ValueBytes = 0; Compact = $true
    }
}

function Set-SnmpBrowserValue {
    param ($State, $Node, $Binding)
    $value = $Binding.Value
    if ($value -is [byte[]]) {
        $text = [Text.Encoding]::UTF8.GetString($value)
        if ($Binding.Type -eq 'Opaque' -or $text -match '[\p{Cc}\p{Cf}\uFFFD]') {
            $text = '0x' + [BitConverter]::ToString($value).Replace('-', '')
        }
    } else { $text = [string]$value }
    $bytes = $State.ValueBytes + 2 * ($text.Length - $Node.Value.Length)
    if ($bytes -gt 4MB) { throw 'Value cache full. Restart the browser to explore another branch.' }
    $State.ValueBytes = $bytes
    $Node.Value = $text
    $Node.Type = $Binding.Type
    $Node.Time = [datetime]::Now.ToString('HH:mm:ss')
    $Node.ReadError = $null
    $State.ReadMessage = ''
}

function Remove-SnmpBrowserNode {
    param ($State, $Oid)
    $node = $State.Nodes[$Oid]
    foreach ($child in $node.Children) { Remove-SnmpBrowserNode $State $child }
    $State.ValueBytes -= 2 * $node.Value.Length
    $State.Nodes.Remove($Oid)
    $State.Watch.Remove($Oid)
}

function Request-SnmpBrowserRead {
    param ($State, [string]$Oid, [switch]$More, [switch]$Follow, [string]$AutoRoot, $FirstBinding)
    if ($State.Queue.Count -ge 4096) { throw 'Too many pending reads.' }
    $State.Queue.Enqueue(@{ Oid = $Oid; More = $More.IsPresent; Follow = $Follow.IsPresent; AutoRoot = $AutoRoot; FirstBinding = $FirstBinding })
    $State.Dirty = $true
}

function Invoke-SnmpBrowserAction {
    param ($State, $Action)
    $State.Dirty = $true
    $oid = if ($Action.kind -in 'compact','import','update','clear-watches') { $State.Root } else { $Action.oid }
    $node = $State.Nodes[$oid]
    if (!$node) { throw 'That OID is no longer in the tree.' }
    switch ($Action.kind) {
        'open' {
            if (!$node.Type) {
                $node.Open = $true
                if (!$node.Loaded) { Request-SnmpBrowserRead $State $oid -Follow }
            }
        }
        'close' { $node.Open = $false }
        'more' { if ($node.More) { Request-SnmpBrowserRead $State $oid -More } }
        'refresh' {
            $first = !$node.Type -and !$node.Loaded
            if ($first) { $node.Open = $true }
            Request-SnmpBrowserRead $State $oid -Follow:$first
        }
        'watch' {
            if ($State.Watch.Contains($oid)) { $State.Watch.Remove($oid) }
            else { $State.Watch[$oid] = $true }
        }
        'unwatch' { $State.Watch.Remove($oid) }
        'clear-watches' { $State.Watch.Clear() }
        'compact' { $State.Compact = !$State.Compact }
        'import' {
            $name = Save-SnmpMib $Action.text -StopToken ($State.StopToken ?? [Threading.CancellationToken]::None)
            $State.Labels = Get-SnmpBrowserLabels
            $State.Message = "Loaded $name."
        }
        'update' {
            if ($State.Updater) { return }
            $worker = [powershell]::Create()
            try {
                [void]$worker.AddCommand('Import-Module').AddParameter('Name',(Join-Path $script:NetworkToolsRoot 'Network-Tools.psd1')).AddStatement()
                [void]$worker.AddCommand('Update-SnmpMib').AddParameter('StopToken',$State.StopToken).
                    AddParameter('IncludeVendorMibs',[bool]$Action.vendors)
                $State.Updater = @{ Worker = $worker; Result = $worker.BeginInvoke() }
                $State.Message = 'Updating MIBs…'
            } catch { $worker.Dispose(); throw }
        }
    }
}

function Add-SnmpBrowserChild {
    param ($State, $Task, $Oid, $Binding)
    $root = $Task.Oid
    $node = $State.Nodes[$root]
    $leaf = $binding.Oid -eq $oid
    $child = $State.Nodes[$oid]
    if ($child -and [bool]$child.Type -ne $leaf) {
        Remove-SnmpBrowserNode $State $oid
        [void]$node.Children.Remove($oid)
        $child = $null
    }
    if (!$child) {
        if ($State.Nodes.Count -ge 4096) { throw 'Tree limit reached (4096 nodes). Restart to explore another branch.' }
        $child = @{ Oid = $oid; Parent = $root; Children = [Collections.Generic.List[string]]::new() }
        $State.Nodes[$oid] = $child
        $node.Children.Add($oid)
    }
    $task.Seen.Add($oid)
    if ($leaf) {
        try { Set-SnmpBrowserValue $State $child $binding }
        catch {
            if (!$child.Type) {
                [void]$node.Children.Remove($oid)
                Remove-SnmpBrowserNode $State $oid
            }
            throw
        }
    }
}

function Update-SnmpBrowser {
    param ($State)
    try { Step-SnmpBrowserRead $State }
    catch [OperationCanceledException] { throw }
    catch {
        if (!$State.Active) { throw }
        $oid = $State.Active.Oid
        $State.Nodes[$oid].ReadError = $_.Exception.Message
        $State.ReadMessage = if ($_.Exception -is [TimeoutException]) {
            "Timed out reading $oid."
        } else { "$oid — $($_.Exception.Message)" }
        $State.Active = $null
        $State.Dirty = $true
    }
}

function Move-SnmpBrowserPastChild {
    # Start GETNEXT at the next sibling. A synthetic index of 4294967295
    # can make an agent wrap to the first row or prematurely end the table.
    param ($Task, [string]$Child)
    if ($Task.InternetOnly) {
        # The ISO probe failed. Skip the siblings of org, dod and internet.
        $Task.Cursor = $null
        return
    }
    $arc = [long]$Child.Substring($Task.Oid.Length + 1)
    # The first two arcs share a BER subidentifier. 1.40 would encode as 2.0.
    $Task.Boundary = if ($Task.Oid -eq '1') { $arc -lt 39 } else { $arc -lt [uint32]::MaxValue }
    $Task.Cursor = if ($Task.Boundary) { "$($Task.Oid).$($arc + 1)" }
}

function Step-SnmpBrowserRead {
    # Advance one exchange per tick. A .0 instance needs one lookahead to
    # distinguish a scalar from a table whose first index happens to be zero.
    param ($State)
    $session = $State.Session
    if (!$State.Active -and !$State.Queue.Count) {
        if ($session.Clock.ElapsedMilliseconds -lt $State.NextPoll) { return }
        $State.NextPoll = $session.Clock.ElapsedMilliseconds + 1000 * $State.Interval
        foreach ($oid in $State.Watch.Keys) {
            $parent = $State.Nodes[$oid].Parent
            while ($parent -and !$State.Watch.Contains($parent)) { $parent = $State.Nodes[$parent].Parent }
            if (!$parent) { Request-SnmpBrowserRead $State $oid -AutoRoot $oid }
        }
        if (!$State.Queue.Count) { return }
    }
    $State.Dirty = $true
    if ($State.Active.AutoRoot -and !$State.Watch.Contains($State.Active.AutoRoot)) { $State.Active = $null }
    while ($State.Queue.Count -and $State.Queue.Peek().AutoRoot -and !$State.Watch.Contains($State.Queue.Peek().AutoRoot)) {
        [void]$State.Queue.Dequeue()
    }
    if (!$State.Active) {
        if (!$State.Queue.Count) { return }
        $task = $State.Queue.Dequeue()
        $node = $State.Nodes[$task.Oid]
        if (!$node) { return }
        $State.Active = $task
        if ($node.Type) {
            $result = Invoke-SnmpGet $session @($node.Oid)
            $binding = $result[$node.Oid]
            if ($binding.Type -in 'NoSuchName','NoSuchObject','NoSuchInstance','EndOfMibView') {
                throw "The agent no longer reports this value ($($binding.Type))."
            }
            Set-SnmpBrowserValue $State $node $binding
            $State.Active = $null
            return
        }
        if ($task.More -and !$node.More) { $State.Active = $null; return }
        # iso is a logical root. A wire OID needs at least two arcs.
        $task.InternetOnly = $State.InternetOnly -and $node.Oid -in '1.3','1.3.6'
        $task.Cursor = if ($task.More) { $node.More.Cursor }
            elseif ($node.Oid -eq '1') { '1.0' }
            elseif ($task.InternetOnly) { '1.3.6.1' }
            else { $node.Oid }
        $task.Boundary = $task.More -and $node.More.Boundary
        $task.Seen = [Collections.Generic.List[string]]::new()
        if ($task.More) { $task.Seen.AddRange($node.Children) }
        $task.Limit = if ($task.More) { $node.Children.Count + 64 } else { [math]::Max(64, $node.Children.Count) }
        $task.Deadline = @{ AtMs = $session.Clock.ElapsedMilliseconds + 60000; Message = 'Branch read timed out. Refresh to retry.' }
    }
    $task = $State.Active
    $root = $task.Oid
    $node = $State.Nodes[$root]
    $resumeExact = $false
    if ($task.Pending) {
        # GETNEXT excludes the cursor itself. When it skips the sibling
        # entirely, check for a direct leaf there before consuming the reply.
        $request = @{ PduType = $script:SnmpPduTypes.Get; Oids = @($task.Cursor) }
        $exact = (Invoke-SnmpExchange $session @($request) -Deadline $task.Deadline)[0]
        if ($exact.ErrorStatus -notin 0,2) {
            throw "SNMP agent returned $(Get-SnmpErrorName $exact.ErrorStatus) for $($task.Cursor)."
        }
        if (!$exact.ErrorStatus -and $exact.Varbinds[0].Type -notin 'NoSuchObject','NoSuchInstance','EndOfMibView') {
            if ($task.Seen.Count -lt $task.Limit) {
                Add-SnmpBrowserChild $State $task $task.Cursor $exact.Varbinds[0]
            } else { $resumeExact = $true }
        }
        $reply = $task.Pending
        $task.Pending = $null
        $task.Boundary = $false
    } elseif ($task.FirstBinding -and !$task.Seen.Count -and !$task.Scalar) {
        # The parent's first reply also starts its only child. Reuse it as
        # we follow a single path instead of requesting the same OID again.
        $reply = @{ ErrorStatus = 0; Varbinds = @($task.FirstBinding) }
    } elseif ($task.Cursor) {
        $request = @{ PduType = $script:SnmpPduTypes.GetNext; Oids = @($task.Cursor) }
        $startIso = $root -eq '1' -and $task.Cursor -eq '1.0'
        try { $reply = (Invoke-SnmpExchange $session @($request) -Deadline $task.Deadline)[0] }
        catch [TimeoutException] {
            if (!$startIso) { throw }
            $reply = $null
        }
        # Some agents only answer when GETNEXT begins in the internet subtree.
        if ($startIso -and (!$reply -or $reply.ErrorStatus -eq 2 -or $reply.Varbinds[0].Type -in 'EndOfMibView','NoSuchObject','NoSuchInstance')) {
            $task.InternetOnly = $true
            $task.Cursor = '1.3.6.1'
            return
        }
    } else {
        # A child with the maximum subidentifier has no possible sibling.
        $reply = @{ ErrorStatus = 0; Varbinds = @(@{ Type = 'EndOfMibView' }) }
    }
    $binding = $reply.Varbinds[0]
    # Some agents send the v1 noSuchName status instead of endOfMibView
    # after the last subtree, even in a v2c response.
    $atEnd = $reply.ErrorStatus -eq 2 -and ($session.Version -eq 0 -or $task.Seen.Count -or $task.Scalar)
    if ($reply.ErrorStatus -and !$atEnd) {
        throw "SNMP agent returned $(Get-SnmpErrorName $reply.ErrorStatus) after $($task.Cursor)."
    }
    $end = $reply.ErrorStatus -or $binding.Type -in 'EndOfMibView','NoSuchObject','NoSuchInstance'
    # Some devices wrap or repeat the last OID instead of sending an end marker.
    # Stop without accepting that binding or pruning previously read descendants.
    $stalled = !$end -and $binding -and (Compare-SnmpOid (ConvertTo-SnmpOidArcs $binding.Oid) (ConvertTo-SnmpOidArcs $task.Cursor)) -le 0
    # A healthy reply clears the session notice. Keep the warning on the
    # affected object until its own read completes, including on parent refresh.
    if (!$stalled) { $State.ReadMessage = '' }
    if ($stalled) { $end = $true }
    if (!$end -and !$binding.Oid.StartsWith("$root.")) { $end = $true }
    if (!$end -and $root -eq '1' -and !$task.Seen.Count) {
        $State.InternetOnly = $task.InternetOnly -and $binding.Oid.StartsWith('1.3.6.1.')
        $task.InternetOnly = $State.InternetOnly
    }
    if ($task.Boundary -and ($end -or !$binding.Oid.StartsWith("$($task.Cursor)."))) {
        $task.Pending = $reply
        return
    }
    $task.Boundary = $false
    if ($task.Scalar) {
        $scalar = $task.Scalar
        $task.Scalar = $null
        if (!$end -and $binding.Oid.StartsWith("$scalar.")) {
            Add-SnmpBrowserChild $State $task $scalar $binding
            Move-SnmpBrowserPastChild $task $scalar
            return
        }
        Add-SnmpBrowserChild $State $task "$scalar.0" $task.Sample
    }
    if ($end -or $task.Seen.Count -ge $task.Limit) {
        $node.More = if (!$end -or $resumeExact) { @{ Cursor = $task.Cursor; Boundary = [bool]$resumeExact } }
        if (!$stalled) {
            $node.ReadError = $null
            foreach ($old in $node.Children) {
                if (!$task.Seen.Contains($old)) { Remove-SnmpBrowserNode $State $old }
            }
            $node.Children = $task.Seen
        }
        $node.Loaded = $true
        $node.LastRead = [datetime]::Now.ToString('HH:mm:ss')
        if (!$stalled -and $root -eq $State.Root -and !$node.Children.Count) {
            $State.ReadMessage = 'No readable objects under iso (1).'
        }
        $State.Active = $null
        foreach ($child in $node.Children) {
            $item = $State.Nodes[$child]
            if ($item.Type -or $task.More) { continue }
            if ($task.Follow -and $node.Children.Count -eq 1) {
                $item.Open = $true
                Request-SnmpBrowserRead $State $child -Follow -FirstBinding $task.FirstBinding
            } elseif ($item.Loaded) { Request-SnmpBrowserRead $State $child -AutoRoot $task.AutoRoot }
        }
        return
    }
    if ($task.Follow -and !$task.FirstBinding) { $task.FirstBinding = $binding }
    $part = $binding.Oid.Substring($root.Length + 1).Split('.')[0]
    $oid = "$root.$part"
    if ($binding.Oid -eq "$oid.0") {
        $task.Scalar = $oid
        $task.Sample = $binding
        $task.Cursor = $binding.Oid
        return
    }
    Add-SnmpBrowserChild $State $task $oid $binding
    if ($binding.Oid -eq $oid) {
        $task.Cursor = $oid
    } else {
        Move-SnmpBrowserPastChild $task $oid
    }
}


function Get-SnmpBrowserRows {
    param ($State, [string]$Oid = $State.Root, [int]$Depth = 0, [string]$Parent = '')
    $node = $State.Nodes[$Oid]
    $parts = @()
    do {
        $label = if ($node.Oid -eq $State.Root) { 'iso' } else { $State.Labels[$node.Oid] }
        if (!$label) {
            $suffix = $node.Oid.Substring($node.Parent.Length + 1)
            $label = if ($suffix.EndsWith('.0') -and $State.Labels[$node.Oid.Substring(0,$node.Oid.Length-2)]) {
                $State.Labels[$node.Oid.Substring(0,$node.Oid.Length-2)] + '.0'
            } else { $suffix }
        }
        $parts += $label
        if (!$State.Compact -or $node.ReadError -or $node.Oid -eq '1.3.6.1' -or !$node.Open -or !$node.Loaded -or
            $node.More -or $node.Children.Count -ne 1 -or $State.Watch.Contains($node.Oid)) { break }
        $next = $State.Nodes[$node.Children[0]]
        if ($next.Type) { break }
        $node = $next
    } while ($true)
    # Copy only display fields. Job output can outlive any mutable node.
    [pscustomobject]@{
        Oid = $node.Oid; Parent = $Parent; Depth = $Depth; Label = $parts -join '.'
        Type = $node.Type; Value = $node.Value; Time = $node.Time; ReadError = $node.ReadError
        Open = [bool]$node.Open; More = [bool]$node.More; Watch = $State.Watch.Contains($node.Oid)
    }
    if ($node.Open) {
        foreach ($child in $node.Children) { Get-SnmpBrowserRows $State $child ($Depth + 1) $node.Oid }
    }
}

function Get-SnmpBrowserPins {
    # A collapsed parent omits its descendants from Rows. Read watched nodes
    # directly from the same cache, without scheduling any extra SNMP requests.
    param ($State)
    foreach ($oid in $State.Watch.Keys) {
        $node = $State.Nodes[$oid]
        $prefix = $oid
        $path = ''
        $label = $null
        while ($prefix -ne $State.Root) {
            $dot = $prefix.LastIndexOf('.')
            $name = $State.Labels[$prefix]
            if (!$label -and $name) { $label = $name + $oid.Substring($prefix.Length) }
            $part = $name ?? $prefix.Substring($dot + 1)
            $path = ".$part$path"
            $prefix = $prefix.Substring(0,$dot)
        }
        [pscustomobject]@{
            Oid = $oid; Label = $label ?? "iso$path"; Path = "iso$path"
            Type = $node.Type; Value = $node.Value; Time = $node.Time ?? $node.LastRead; ReadError = $node.ReadError
        }
    }
}

function Get-SnmpBrowserFrame {
    param ($State)
    @{
        Rows = @(Get-SnmpBrowserRows $State); Pins = @(Get-SnmpBrowserPins $State)
        Message = (@($State.ReadMessage, $State.Message) -ne '') -join ' · '
        Busy = [bool]($State.Active -or $State.Queue.Count); Compact = $State.Compact
        Interval = $State.Interval; Watches = $State.Watch.Count; Updating = [bool]$State.Updater
    }
}

function Select-SnmpBrowserRows {
    param ($Rows, [string]$Filter, [string]$Type)
    if (!$Filter -and !$Type) { return $Rows }
    $keep = @{ ($Rows[0].Oid) = $true }
    for ($i = $Rows.Count - 1; $i -ge 0; $i--) {
        $row = $Rows[$i]
        if ($keep[$row.Oid] -or ((!$Type -or $Type -eq $row.Type) -and
            "$($row.Label) $($row.Oid) $($row.Type) $($row.Value)".Contains($Filter, [StringComparison]::OrdinalIgnoreCase))) {
            $keep[$row.Oid] = $true
            $keep[$row.Parent] = $true
        }
    }
    foreach ($row in $Rows) { if ($keep[$row.Oid]) { $row } }
}

function Format-SnmpBrowserFrame {
    param ($State, $Screen, [int]$Width, [int]$Height, [switch]$NoColor)

    $usable = [math]::Max(0,$Width - 1)
    $frame = Get-SnmpBrowserFrame $State
    if (!$frame.Watches -and $Screen.Pins) {
        $Screen.Pins = $false
        $Screen.Index = $Screen.TreeIndex
    }
    $rows = if ($Screen.Pins) { ,$frame.Pins } else { ,@(Select-SnmpBrowserRows $frame.Rows $Screen.Filter $Screen.Type) }
    $Screen.Rows = $rows
    $Screen.Index = [math]::Clamp([int]$Screen.Index, 0, $rows.Count - 1)
    $selected = $rows[$Screen.Index]
    $errorText = $selected.ReadError ?? $frame.Message
    $extra = if ($errorText -and !$Screen.Editing -and $Height -gt 6) { 1 } else { 0 }
    $Screen.PageSize = [math]::Max(1, $Height - 5 - $extra)
    $minTop = [math]::Max(0,$Screen.Index - $Screen.PageSize + 1)
    $maxTop = [math]::Min($Screen.Index,[math]::Max(0,$rows.Count - $Screen.PageSize))
    $Screen.Top = [math]::Clamp([int]$Screen.Top,$minTop,$maxTop)
    if ($Height -lt 6 -or $usable -lt 28) {
        return ,@((Get-SnmpFitText ' q quit  Enlarge terminal' $usable))
    }

    $escape = [char]27
    $sgr = { param ($code) if ($NoColor) { '' } else { "$escape[${code}m" } }
    $reset = & $sgr '0'
    $reverse = & $sgr '7'
    $dim = & $sgr '2'
    $lines = [Collections.Generic.List[string]]::new()
    $target = $State.Session.ComputerName -replace '[\p{Cc}\p{Cf}]',' '
    $view = if ($Screen.Pins) { 'pins' } elseif ($frame.Compact) { 'compact' } else { 'tree' }
    $left = @(
        New-BandwidthSegment @(New-BandwidthPart (Get-SnmpFitText $target ([math]::Min($target.Length,$usable-2))) '1') 0
        New-BandwidthSegment @(New-BandwidthPart "SNMP $($State.Session.VersionLabel)") 2
    )
    $right = @(
        New-BandwidthSegment @(New-BandwidthPart $view '1') 3
        New-BandwidthSegment @(New-BandwidthPart "auto $($frame.Watches) / $($frame.Interval)s") 1
    )
    $lines.Add((Join-BandwidthHeader -Left $left -Right $right -Width $usable -BaseCode '30;46' -NoColor:$NoColor))
    $left = @(
        New-BandwidthSegment @(New-BandwidthPart "$($State.Nodes.Count - 1) objects" '1') 1
        if ($frame.Busy) { New-BandwidthSegment @(New-BandwidthPart 'reading…' '93') 0 }
        if (!$Screen.Pins) {
            $type = if ($Screen.Type) { $Screen.Type } else { 'all' }
            New-BandwidthSegment @(New-BandwidthPart "type $type" '96') 2
            if ($Screen.Filter) { New-BandwidthSegment @(New-BandwidthPart ("/$($Screen.Filter)" -replace '[\p{Cc}\p{Cf}]',' ') '93') 3 }
        }
    )
    $position = New-BandwidthSegment @(New-BandwidthPart "$($Screen.Index + 1)/$($rows.Count)" '2') 1
    $lines.Add((Join-BandwidthHeader -Left $left -Right @($position) -Width $usable -NoColor:$NoColor))

    $keys = if ($Screen.Editing) { 'Enter apply  Esc clear' }
        elseif ($Screen.Pins) { 'q quit  ? keys  Tab tree  a unpin  r refresh  o copy OID  v copy value  +/- rate' }
        else { 'q quit  ? keys  Enter toggle  r refresh  a auto  Tab pins  / find  t type  c compact  m more  o copy OID  v copy value  +/- rate' }
    if ($Screen.Help) {
        $lines.Add($reverse + (Get-SnmpFitText ' Keyboard shortcuts' $usable) + $reset)
        $keys += '  ↑↓ move  PgUp/PgDn page  Home/End first/last'
        if (!$Screen.Pins) { $keys += '  → open  ← close/parent  Esc clear filters' }
    }
    # Keep shortcuts whole on narrow screens. The help view wraps the list.
    $footer = ''
    foreach ($key in ($keys -split '  ')) {
        if ($footer.Length + $key.Length + 2 -gt $usable) {
            if (!$Screen.Help -or $lines.Count -ge $Height - 1) { break }
            $lines.Add($footer)
            $footer = ''
        }
        $footer += $(if ($footer) { '  ' } else { ' ' }) + $key
    }
    if ($Screen.Help) {
        if ($lines.Count -lt $Height - 1) { $lines.Add($footer) }
        while ($lines.Count -lt $Height - 1) { $lines.Add('') }
        $lines.Add($reverse + (Get-SnmpFitText ' ? back  q quit' $usable) + $reset)
        return ,$lines.ToArray()
    }

    # Drop the timestamp and then the type on narrow terminals.
    $timeWidth = if ($usable -ge 87) { 10 } else { 0 }
    $typeWidth = if ($usable -ge 60) { 16 } else { 0 }
    $autoWidth = if ($usable -ge 45) { 6 } else { 2 }
    $available = $usable - $typeWidth - $timeWidth - $autoWidth
    $nameWidth = [math]::Min(56,[int]($available * 0.53))
    $valueWidth = $available - $nameWidth
    $heading = (Get-SnmpFitText '    Object' $nameWidth) + (Get-SnmpFitText 'Type' $typeWidth) +
        (Get-SnmpFitText 'Value' $valueWidth) + (Get-SnmpFitText '  Read' $timeWidth) + $(if ($autoWidth -eq 6) { ' Auto ' } else { ' A' })
    $lines.Add($reverse + $heading + $reset)
    for ($i = $Screen.Top; $i -lt [math]::Min($rows.Count,$Screen.Top + $Screen.PageSize); $i++) {
        $row = $rows[$i]
        $focus = $i -eq $Screen.Index
        $prefix = if ($focus) { '>' } else { ' ' }
        $marker = if ($row.ReadError) { '!' } elseif ($row.Type -or $Screen.Pins) { ' ' } elseif ($row.Open) { '▾' } else { '▸' }
        $indent = '  ' * [math]::Min([int]$row.Depth,[int]($nameWidth / 6))
        $name = "$prefix $indent$marker $($row.Label)"
        if ($row.More) { $name += ' [more]' }
        $object = Get-SnmpFitText ($name -replace '[\p{Cc}\p{Cf}]',' ') ($nameWidth - 1)
        $kind = Get-SnmpFitText $row.Type $typeWidth
        $value = Get-SnmpFitText ($row.Value -replace '[\p{Cc}\p{Cf}]',' ') $valueWidth
        $read = Get-SnmpFitText $row.Time $timeWidth -AlignRight
        $auto = if ($row.Watch -or $Screen.Pins) { if ($autoWidth -eq 6) { '  *   ' } else { ' *' } } else { ' ' * $autoWidth }
        if ($focus) {
            $lines.Add($reverse + $object + ' ' + $kind + $value + $read + $auto + $reset)
        } else {
            $color = if ($row.ReadError) { & $sgr '1;91' } elseif (!$row.Type) { & $sgr '1;96' } else { $reset }
            $lines.Add($color + $object + ' ' + $reset + $dim + $kind + $reset + $value + $dim + $read + $reset + (& $sgr '92') + $auto + $reset)
        }
    }
    while ($lines.Count -lt $Height - 2 - $extra) { $lines.Add('') }
    if ($extra) { $lines.Add((& $sgr '1;91') + (Get-SnmpFitText (" ! $errorText" -replace '[\p{Cc}\p{Cf}]',' ') $usable) + $reset) }
    $detail = if ($Screen.Editing) { " /$($Screen.Filter)_" }
        elseif ($Screen.Notice) { " $($Screen.Notice)" }
        else { " $($selected.Oid)  $($selected.Type)  $($selected.Value)" }
    $lines.Add((& $sgr '96') + (Get-SnmpFitText ($detail -replace '[\p{Cc}\p{Cf}]',' ') $usable) + $reset)
    $lines.Add($reverse + (Get-SnmpFitText $footer $usable) + $reset)
    return ,$lines.ToArray()
}

function Invoke-SnmpBrowserKey {
    param ($State, $Screen, $Key)
    $Screen.Notice = ''
    $State.Dirty = $true
    if ($Key.Key -eq 'C' -and ($Key.Modifiers -band [ConsoleModifiers]::Control)) { $Screen.Quit = $true; return }
    if ($Screen.Editing) {
        switch ($Key.Key) {
            'Enter' { $Screen.Editing = $false }
            'Escape' { $Screen.Filter = ''; $Screen.Editing = $false }
            'Backspace' { if ($Screen.Filter) { $Screen.Filter = $Screen.Filter.Substring(0,$Screen.Filter.Length - 1) } }
            default { if (![char]::IsControl($Key.KeyChar)) { $Screen.Filter += $Key.KeyChar } }
        }
        $Screen.Index = 0
        return
    }
    $row = $Screen.Rows[$Screen.Index]
    if ($Key.KeyChar -eq '?') { $Screen.Help = !$Screen.Help; return }
    if ($Screen.Help) {
        $Screen.Help = $false
        if ($Key.Key -ne 'Q') { return }
    }
    if ($Key.KeyChar -in '+','=','-','_') {
        $steps = $script:BandwidthIntervalSteps.Where({ $_ -ge 1 })
        $State.Interval = Get-BandwidthNextStep $steps $State.Interval -Down:($Key.KeyChar -in '-','_')
        $State.NextPoll = 0
        return
    }
    if ($Screen.Pins -and $Key.Key -in 'RightArrow','LeftArrow','Enter','M','C','T') { return }
    $kind = switch ([string]$Key.Key) {
        'UpArrow' { $Screen.Index--; return }
        'DownArrow' { $Screen.Index++; return }
        'PageUp' { $Screen.Index -= $Screen.PageSize; return }
        'PageDown' { $Screen.Index += $Screen.PageSize; return }
        'Tab' {
            if ($Screen.Pins) { $Screen.Pins = $false; $Screen.Index = $Screen.TreeIndex }
            elseif ($State.Watch.Count) { $Screen.TreeIndex = $Screen.Index; $Screen.Index = 0; $Screen.Pins = $true }
            else { $Screen.Notice = 'Press a to pin a metric or branch.' }
            return
        }
        'Home' { $Screen.Index = 0; return }
        'End' { $Screen.Index = $Screen.Rows.Count - 1; return }
        'RightArrow' { 'open' }
        'LeftArrow' {
            if ($row.Open) { 'close' }
            elseif ($row.Parent) { $Screen.Index = [array]::IndexOf($Screen.Rows.Oid,$row.Parent); return }
        }
        'Enter' { if ($row.Open) { 'close' } else { 'open' } }
        'R' { 'refresh' }
        'M' { 'more' }
        'A' { 'watch' }
        'C' { 'compact' }
        'T' {
            $types = @('') + @($script:SnmpTypeTags.Keys | Where-Object { $_ -notin 'Sequence','NoSuchObject','NoSuchInstance','EndOfMibView' } | Sort-Object)
            $Screen.Type = $types[([array]::IndexOf($types,$Screen.Type) + 1) % $types.Count]
            $Screen.Index = 0
            return
        }
        'O' { Set-Clipboard -Value $row.Oid -ErrorAction Stop; $Screen.Notice = 'Copied OID'; return }
        'V' { if ($row.Type) { Set-Clipboard -Value $row.Value -ErrorAction Stop; $Screen.Notice = 'Copied value' }; return }
        'Q' { $Screen.Quit = $true; return }
        'Escape' {
            if ($Screen.Pins) { $Screen.Pins = $false; $Screen.Index = $Screen.TreeIndex }
            elseif ($Screen.Filter -or $Screen.Type) { $Screen.Filter = ''; $Screen.Type = '' }
            else { $Screen.Quit = $true }
            return
        }
        default { if (!$Screen.Pins -and $Key.KeyChar -eq '/') { $Screen.Editing = $true }; return }
    }
    if ($kind) { Invoke-SnmpBrowserAction $State @{ kind = $kind; oid = $row.Oid } }
}

function Invoke-SnmpBrowser {
    <#
    .SYNOPSIS
    Browse a device's readable SNMP tree from iso (1) in an interactive terminal (Beta).
    .DESCRIPTION
    Uses the same v1, v2c and v3 credentials as Get-SnmpInterface. Use arrows
    to navigate, Enter to expand or collapse, R to refresh, A to toggle periodic
    refresh, M for the next page, C to toggle compact paths, / to search loaded
    rows and T to cycle data types. Tab switches between the tree and pinned
    readings. +/- adjusts the interval. O and V copy the OID and value. Q exits.
    Press Ctrl+C or select Stop in the web UI to cancel a pending SNMP read.

    Place text MIBs in %LOCALAPPDATA%\Network-Tools\mibs on Windows or
    $XDG_DATA_HOME/Network-Tools/mibs (default ~/.local/share/Network-Tools/mibs)
    on Linux. MIBDIRS and common system MIB directories are also read. Run
    Update-SnmpMib to refresh registry files, then reopen the browser.
    .PARAMETER IntervalSeconds
    Minimum interval between automatic refresh cycles, in seconds. Defaults to 5.
    .PARAMETER NoColor
    Disable ANSI colours in the terminal.
    .EXAMPLE
    Invoke-SnmpBrowser -ComputerName router.example.net -Version 2c
    .LINK
    Update-SnmpMib
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory,Position=0)][string]$ComputerName,
        [Parameter(Position=1)][string]$Community = 'public',
        [ValidateSet('1','2','2c','3')][string]$Version,
        [switch]$V1, [switch]$V2c, [switch]$V3,
        [string]$UserName, [string]$AuthProtocol, [object]$AuthPassword,
        [string]$PrivProtocol, [object]$PrivPassword, [string]$Context,
        [ValidateRange(1,65535)][int]$Port = 161,
        [ValidateRange(100,60000)][int]$TimeoutMs = 2000,
        [ValidateRange(0,10)][int]$Retries = 2,
        [ValidateRange(1,86400)][int]$IntervalSeconds = 5,
        [switch]$NoColor,
        [Parameter(DontShow)][Collections.Concurrent.ConcurrentQueue[object]]$BrowserActions,
        [Parameter(DontShow)][Threading.CancellationToken]$StopToken = [Threading.CancellationToken]::None
    )
    $pipelineStopToken = Get-NetworkToolsPipelineStopToken $PSCmdlet
    $ErrorActionPreference = 'Stop'
    $web = $null -ne $BrowserActions
    if (!$web -and ([Console]::IsInputRedirected -or [Console]::IsOutputRedirected)) { throw 'Use an interactive terminal for Invoke-SnmpBrowser.' }
    $parameters = Get-SnmpSessionParameter $PSBoundParameters
    $session = $state = $null
    $escape = [char]27
    $screenActive = $false
    $cancel = [Threading.CancellationTokenSource]::CreateLinkedTokenSource($StopToken, $pipelineStopToken)
    try {
        if ($cancel.IsCancellationRequested) { return }
        $session = New-SnmpSession @parameters -StopToken $cancel.Token
        $state = New-SnmpBrowserState $session (Get-SnmpBrowserLabels) $IntervalSeconds
        $state.StopToken = $cancel.Token
        Request-SnmpBrowserRead $state $state.Root -Follow
        $screen = @{ Index = 0; Top = 0; Filter = ''; Type = ''; Editing = $false; Quit = $false }
        if (!$web) {
            $savedEncoding = [Console]::OutputEncoding
            $savedTreatControlC = [Console]::TreatControlCAsInput
            $screenActive = $true
            [Console]::OutputEncoding = [Text.Encoding]::UTF8
            # Let the host stop the pipeline even while a read is in progress.
            [Console]::TreatControlCAsInput = $false
            [Console]::Write("$escape[?1049h$escape[?25l$escape[2J")
        }
        $nextFrame = 0
        while (!$cancel.IsCancellationRequested -and !$screen.Quit) {
            try {
                $action = $null
                if ($state.Updater.Result.IsCompleted) {
                    $update = $state.Updater
                    $state.Updater = $null
                    $state.Dirty = $true
                    try {
                        $names = $update.Worker.EndInvoke($update.Result)
                        if ($update.Worker.HadErrors) { throw $update.Worker.Streams.Error[0] }
                        $state.Message = "Updated $($names.Count) MIB sources."
                    } finally {
                        $update.Worker.Dispose()
                        $state.Labels = Get-SnmpBrowserLabels
                    }
                } elseif ($web -and $BrowserActions.TryDequeue([ref]$action)) {
                    Invoke-SnmpBrowserAction $state $action
                } elseif (!$web -and (!$screen.Rows -or [Console]::KeyAvailable)) {
                    if ($screen.Rows) { Invoke-SnmpBrowserKey $state $screen ([Console]::ReadKey($true)) }
                    if ($screen.Quit) { break }
                    $nextFrame = 0
                } else {
                    Update-SnmpBrowser $state
                }
            } catch {
                if ($cancel.IsCancellationRequested) { break }
                $state.Message = $_.Exception.Message
                $state.Dirty = $true
            }
            if ($cancel.IsCancellationRequested) { break }
            $idle = !$state.Active -and !$state.Queue.Count
            if (!$web -and ($screen.Width -ne [Console]::WindowWidth -or $screen.Height -ne [Console]::WindowHeight)) {
                $screen.Width = [Console]::WindowWidth
                $screen.Height = [Console]::WindowHeight
                [Console]::Write("$escape[2J")
                $state.Dirty = $true
                $nextFrame = 0
            }
            if ($state.Dirty -and ($idle -or $session.Clock.ElapsedMilliseconds -ge $nextFrame)) {
                if ($web) { Get-SnmpBrowserFrame $state }
                else {
                    $lines = Format-SnmpBrowserFrame $state $screen $screen.Width $screen.Height -NoColor:$NoColor
                    Write-NetworkToolsTerminalFrame $lines $screen.Height
                }
                $state.Dirty = $false
                $nextFrame = $session.Clock.ElapsedMilliseconds + 150
            }
            if ($idle -and ($web -or ![Console]::KeyAvailable)) { Start-Sleep -Milliseconds 50 }
        }
    } catch [OperationCanceledException] {
        if (!$cancel.IsCancellationRequested) { throw }
    } finally {
        $cancel.Cancel()
        if ($screenActive) {
            [Console]::Write("$escape[0m$escape[?25h$escape[?1049l")
            [Console]::TreatControlCAsInput = $savedTreatControlC
            [Console]::OutputEncoding = $savedEncoding
        }
        Close-SnmpSession $session
        try { if ($state.Updater) { $state.Updater.Worker.Dispose() } }
        finally { $cancel.Dispose() }
    }
}

#endregion SNMP browser
