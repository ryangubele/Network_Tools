function Get-NetworkTraceProfilePath {
    Join-Path ([Environment]::GetFolderPath('LocalApplicationData','DoNotVerify')) 'NetworkTools/TracePeers'
}

function Initialize-NetworkTraceHub {
    $sources = foreach ($file in 'TraceTransport.cs', 'TraceHub.cs', 'TraceRecording.cs', 'TraceAgent.cs', 'TraceTrust.cs', 'TraceDns.cs', 'TraceGraph.cs') {
        [IO.File]::ReadAllText((Join-Path $script:NetworkToolsRoot "src/$file"))
    }
    $sources += $script:UserFilesSource.Replace('namespace NetworkTools', 'namespace NetworkTools.Traces')
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $digest = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(($sources -join "`n"))), 0, 8).Replace('-', '') }
    finally { $sha.Dispose() }
    $namespace = "NetworkTools.Traces.N$digest"
    $lock = [string]::Intern($namespace)
    [Threading.Monitor]::Enter($lock)
    try {
        if (!("$namespace.TraceHub" -as [type])) {
            # Keep the using directives inside their respective namespaces.
            $code = foreach ($source in $sources) {
                $parts = $source -split 'namespace NetworkTools\.Traces\s*\{', 2
                "namespace $namespace {`n" + $parts[0] + $parts[1]
            }
            Import-NetworkToolsCompiledType -Engine trace-hub -TypeName "$namespace.TraceHub" -TypeDefinition ($code -join "`n")
        }
    } finally { [Threading.Monitor]::Exit($lock) }
    $namespace
}

function New-NetworkTraceDns {
    ("$(Initialize-NetworkTraceHub).TraceDns" -as [type])::new($null)
}

function New-NetworkTraceHub {
    param ([switch]$Temporary)
    $namespace = Initialize-NetworkTraceHub
    $profilePath = if (!$Temporary) { Get-NetworkTraceProfilePath }
    ("$namespace.TraceHub" -as [type])::new($profilePath)
}

function Get-NetworkToolsPeer {
    <#
    .SYNOPSIS
    List saved verified Network Tools peers.
    .DESCRIPTION
    Read the verified peers saved by the current OS user, including offline peers.
    Each result has a Fingerprint and an AutoAccept flag for saved auto-accept.
    .PARAMETER Fingerprint
    Filter by one or more full SHA-256 fingerprints of 64 hexadecimal digits.
    Accepts fingerprints or objects with a Fingerprint property from the pipeline.
    .PARAMETER Local
    Show this profile's public certificate fingerprint and verification words.
    The first call creates the identity without opening a network connection.
    .EXAMPLE
    Get-NetworkToolsPeer
    .EXAMPLE
    Get-NetworkToolsPeer | Where-Object AutoAccept
    .EXAMPLE
    Get-NetworkToolsPeer -Local
    #>
    [CmdletBinding(DefaultParameterSetName='Saved')]
    [OutputType([pscustomobject])]
    param (
        [Parameter(Mandatory,ParameterSetName='Local')][switch]$Local,
        [Parameter(ParameterSetName='Saved',Position = 0, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [ValidateNotNullOrEmpty()][ValidatePattern('\A[0-9a-fA-F]{64}\z', ErrorMessage = 'A fingerprint must contain exactly 64 hexadecimal digits.')]
        [string[]]$Fingerprint
    )

    begin {
        $hub = New-NetworkTraceHub
        try {
            if ($Local) {
                $key = $hub.LocalFingerprint()
                [pscustomobject]@{
                    Fingerprint = $key
                    Words = $hub.VerificationWords($key,(Join-Path $script:NetworkToolsRoot 'src/TraceWords.txt')).GetAwaiter().GetResult()
                }
                $peers = @()
            } else { $peers = $hub.SavedPeers() }
        }
        finally { $hub.Dispose() }
    }
    process {
        foreach ($peer in $peers) {
            if (!$Fingerprint -or $peer.Fingerprint -in $Fingerprint) {
                [pscustomobject]@{ Fingerprint = $peer.Fingerprint; AutoAccept = $peer.AutoAccept }
            }
        }
    }
}

function Set-NetworkToolsPeer {
    <#
    .SYNOPSIS
    Change saved auto-accept for a verified Network Tools peer.
    .DESCRIPTION
    Allow or withdraw automatic approval of non-loopback trace requests from a
    verified identity. Turning it off stops traces started under that permission.
    .PARAMETER Fingerprint
    One or more saved SHA-256 fingerprints of 64 hexadecimal digits.
    .PARAMETER AutoAccept
    Use $true to allow requests or $false to withdraw permission.
    .EXAMPLE
    Set-NetworkToolsPeer -Fingerprint $fingerprint -AutoAccept $true
    .EXAMPLE
    Get-NetworkToolsPeer | Where-Object AutoAccept | Set-NetworkToolsPeer -AutoAccept $false
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param (
        [Parameter(Mandatory,Position=0,ValueFromPipeline,ValueFromPipelineByPropertyName)]
        [ValidateNotNullOrEmpty()][ValidatePattern('\A[0-9a-fA-F]{64}\z', ErrorMessage = 'A fingerprint must contain exactly 64 hexadecimal digits.')]
        [string[]]$Fingerprint,
        [Parameter(Mandatory)][bool]$AutoAccept
    )
    process {
        foreach ($key in $Fingerprint) {
            $key = $key.ToUpperInvariant()
            if (!$PSCmdlet.ShouldProcess($key, "Set saved trace auto-accept to $AutoAccept")) { continue }
            $hub = New-NetworkTraceHub
            try { $hub.SetAutoAccept($key,$AutoAccept) }
            finally { $hub.Dispose() }
        }
    }
}

function Remove-NetworkToolsPeer {
    <#
    .SYNOPSIS
    Forget a saved verified Network Tools peer.
    .DESCRIPTION
    Remove the saved key and its auto-accept permission from the current OS user's
    profile. Running copies using the same profile disconnect verified sessions
    with that key and end sharing. Pair again to reconnect.
    .PARAMETER Fingerprint
    One or more full SHA-256 fingerprints of 64 hexadecimal digits. Pipe strings
    or objects with a Fingerprint property, such as Get-NetworkToolsPeer results.
    .EXAMPLE
    Get-NetworkToolsPeer | Where-Object AutoAccept | Remove-NetworkToolsPeer -WhatIf
    .EXAMPLE
    Remove-NetworkToolsPeer -Fingerprint $fingerprint
    Forget the peer whose full SHA-256 fingerprint is in $fingerprint.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param (
        [Parameter(Mandatory, Position = 0, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [ValidateNotNullOrEmpty()][ValidatePattern('\A[0-9a-fA-F]{64}\z', ErrorMessage = 'A fingerprint must contain exactly 64 hexadecimal digits.')]
        [string[]]$Fingerprint
    )

    process {
        foreach ($key in $Fingerprint) {
            $key = $key.ToUpperInvariant()
            if (!$PSCmdlet.ShouldProcess($key, 'Forget verified Network Tools peer')) { continue }
            $hub = New-NetworkTraceHub
            try {
                if ($key -notin $hub.SavedPeers().Fingerprint) {
                    Write-Error "No saved peer has fingerprint $key." -Category ObjectNotFound -TargetObject $key
                    continue
                }
                $hub.Change('', 'forget', '', $key)
            }
            finally { $hub.Dispose() }
        }
    }
}
