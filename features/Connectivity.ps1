function Send-Stimulus {
    <#
    .SYNOPSIS
    Sends UDP broadcast stimulus frames from a specific local interface and optional local port.

    .DESCRIPTION
    Binds a UDP socket to the local interface IP address and sends a configurable number of
    broadcast UDP frames. This is useful for generating deterministic traffic for
    switch port tests, capture validation, and basic path stimulation in lab or field networks.

    .PARAMETER InterfaceIP
    IPv4 address of the local interface to bind for outbound stimulus traffic.

    .PARAMETER LocalPort
    Local UDP source port used when binding the socket. Use 0 for an ephemeral OS-assigned port.

    .PARAMETER Count
    Number of stimulus frames to send.

    .PARAMETER DelayMs
    Delay in milliseconds between each transmitted frame.

    .EXAMPLE
    Send-Stimulus -InterfaceIP 192.168.1.10 -LocalPort 40000 -Count 50 -DelayMs 10
    Sends 50 broadcast frames from interface 192.168.1.10 using source port 40000.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$InterfaceIP,

        [ValidateRange(0, 65535)]
        [int]$LocalPort = 0,

        [ValidateRange(1, 1000000)]
        [int]$Count = 100,

        [ValidateRange(0, 60000)]
        [int]$DelayMs = 50
    )

    $target = [System.Net.IPAddress]::Broadcast
    $port = 9
    $payload = [System.Text.Encoding]::ASCII.GetBytes("STIMULUS")

    $client = $null
    $portLease = $null
    $sent = 0
    try {
        $sourceAddress = ConvertTo-NetworkInput $InterfaceIP '-InterfaceIP' -IPv4Only
        $linuxLoopback = $IsLinux -and $sourceAddress.AddressFamily -eq 'InterNetwork' -and
            [System.Net.IPAddress]::IsLoopback($sourceAddress)
        if ($sourceAddress -ne [System.Net.IPAddress]::Any -and !$linuxLoopback) {
            $localAddresses = @(
                foreach ($adapter in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
                    foreach ($unicast in $adapter.GetIPProperties().UnicastAddresses) {
                        if ($unicast.Address.AddressFamily -eq 'InterNetwork') { $unicast.Address.IPAddressToString }
                    }
                }
            )
            if ($sourceAddress.IPAddressToString -notin $localAddresses) {
                $guidance = if ($localAddresses.Count) {
                    "Choose a local IPv4 address for -InterfaceIP from $($localAddresses | Sort-Object -Unique | Join-String -Separator ', ')."
                } else {
                    'Assign an IPv4 address to a local interface and try again.'
                }
                throw [System.ArgumentException]::new("'$InterfaceIP' is not assigned as an IPv4 address to any local interface. $guidance")
            }
        }

        $localEndPoint = [System.Net.IPEndPoint]::new($sourceAddress, $LocalPort)
        $portLease = New-NetworkToolsProtectedPortLease $LocalPort
        $client = if ($portLease) { New-NetworkToolsBoundUdpClient $localEndPoint $portLease -Broadcast }
            else { [System.Net.Sockets.UdpClient]::new($localEndPoint) }
        $targetEndPoint = [System.Net.IPEndPoint]::new($target, $port)

        for ($frame = 1; $frame -le $Count; $frame++) {
            if ($portLease -and $portLease.StopRequested.IsCancellationRequested) { throw $portLease.StopReason }
            [void]$client.Send($payload, $payload.Length, $targetEndPoint)
            $sent++
            Write-Verbose "Frame $frame sent from $InterfaceIP"
            if ($DelayMs -gt 0) {
                Start-Sleep -Milliseconds $DelayMs
            }
        }

        [PSCustomObject]@{
            InterfaceIP = $InterfaceIP
            LocalPort   = $client.Client.LocalEndPoint.Port
            Count       = $Count
            Target      = $target.IPAddressToString
            Port        = $port
            PayloadSize = $payload.Length
        }
    }
    catch {
        $_.ErrorDetails = [System.Management.Automation.ErrorDetails]::new(
            "Send-Stimulus failed after sending $sent of $Count frames. $($_.Exception.Message)"
        )
        $PSCmdlet.WriteError($_)
    }
    finally {
        if ($null -ne $client) {
            $client.Close()
        }
        if ($portLease) { $portLease.Dispose() }
    }
}

function Resolve-TcpPortAddress {
    param ([string]$ComputerName)

    [System.Net.Dns]::GetHostAddresses($ComputerName)
}

function Test-TcpPort {
    <#
    .SYNOPSIS
    Tests TCP connectivity to one or more ports on a target host.

    .DESCRIPTION
    Attempts a TCP connection using .NET sockets so behavior is consistent across Windows and Linux.
    Returns reachability and latency details for each tested port.

    .PARAMETER ComputerName
    Hostname or IP address of the remote target.

    .PARAMETER Port
    One or more TCP ports to test.

    .PARAMETER TimeoutMs
    Connection timeout in milliseconds for each TCP probe.

    .PARAMETER Quiet
    Returns only boolean reachability values instead of detailed objects.

    .PARAMETER ResolveDns
    Resolves the target once before probing its ports. Latency excludes DNS resolution.
    Includes the first IPv4 address in the output when available.

    .EXAMPLE
    Test-TcpPort -ComputerName 192.168.1.20 -Port 22,443 -TimeoutMs 800
    Tests SSH and HTTPS reachability and returns latency details.

    .EXAMPLE
    'server01' | Test-TcpPort -Port 3389 -Quiet
    Returns True or False for TCP 3389 reachability on server01.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('Host', 'IPAddress')]
        [ValidateNotNullOrEmpty()]
        [string]$ComputerName,

        [Parameter(Mandatory = $true, Position = 1)]
        [ValidateRange(1, 65535)]
        [int[]]$Port,

        [ValidateRange(50, 60000)]
        [int]$TimeoutMs = 1000,

        [switch]$Quiet,

        [switch]$ResolveDns
    )

    process {
        $ComputerName = $ComputerName.Trim()
        $address = ConvertTo-NetworkInput $ComputerName '-ComputerName' -AllowHostname
        $connectTarget = if ($address) { $address } else { $ComputerName }
        $resolvedAddress = $null
        $resolutionError = $null
        if ($ResolveDns) {
            try {
                $addresses = [System.Net.IPAddress[]]@(Resolve-TcpPortAddress -ComputerName $ComputerName)
                if ($addresses.Count -eq 0) {
                    throw "No IP addresses found for '$ComputerName'."
                }
                $resolvedAddress = $addresses |
                    Where-Object AddressFamily -eq ([System.Net.Sockets.AddressFamily]::InterNetwork) |
                    Select-Object -ExpandProperty IPAddressToString -First 1
                $connectTarget = $addresses
            }
            catch {
                $resolutionError = $_.Exception.Message
            }
        }

        foreach ($targetPort in $Port) {
            $stopwatch = [System.Diagnostics.Stopwatch]::new()
            $reachable = $false
            $errorMessage = $resolutionError

            if ($null -eq $resolutionError) {
                $client = [System.Net.Sockets.TcpClient]::new()
                try {
                    $stopwatch.Start()
                    $connectTask = $client.ConnectAsync($connectTarget, $targetPort)
                    if ($connectTask.Wait($TimeoutMs) -and $client.Connected) {
                        $reachable = $true
                    } else {
                        $errorMessage = 'Timed out'
                    }
                }
                catch {
                    $errorMessage = $_.Exception.Message
                }
                finally {
                    $stopwatch.Stop()
                    $client.Dispose()
                }
            }

            if ($Quiet) {
                $reachable
            } else {
                [PSCustomObject]@{
                    ComputerName    = $ComputerName
                    Port            = $targetPort
                    Reachable       = $reachable
                    LatencyMs       = [int]$stopwatch.ElapsedMilliseconds
                    ResolvedAddress = $resolvedAddress
                    Error           = if ($reachable) { $null } else { $errorMessage }
                }
            }
        }
    }
}
