$script:NetworkInputSource = [IO.File]::ReadAllText((Join-Path $script:NetworkToolsRoot 'src/StrictNetworkInput.cs'))

function ConvertTo-NetworkInput {
    param ([string]$Value, [string]$Field = 'Address', [switch]$AllowHostname,
        [switch]$IPv4Only, [switch]$NoScope, [switch]$NormalizeHostname, [switch]$Uri)

    if (!$script:NetworkInputType) {
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $digest = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($script:NetworkInputSource)), 0, 8).Replace('-', '') }
        finally { $sha.Dispose() }
        $namespace = "NetworkTools.Input.N$digest"
        $typeName = "$namespace.StrictNetworkInput"
        $compileLock = [string]::Intern($namespace)
        [Threading.Monitor]::Enter($compileLock)
        try {
            if (!($typeName -as [type])) {
                Add-Type -TypeDefinition ($script:NetworkInputSource.Replace('namespace NetworkTools', "namespace $namespace")) -ErrorAction Stop
            }
        } finally { [Threading.Monitor]::Exit($compileLock) }
        $script:NetworkInputType = $typeName -as [type]
    }
    try {
        if ($Uri) { return $script:NetworkInputType::ParseUri($Value.Trim(), $Field) }
        $address = $script:NetworkInputType::Parse($Value, $Field, $AllowHostname.IsPresent, $IPv4Only.IsPresent, !$NoScope)
        if ($null -eq $address -and $NormalizeHostname) { return $script:NetworkInputType::Hostname($Value, $Field) }
        $address
    } catch [Management.Automation.MethodInvocationException] {
        throw $_.Exception.GetBaseException()
    }
}

function Get-NetworkToolsCachePath {
    param ([string]$FileName)

    $directory = $env:NETWORK_TOOLS_CACHE_DIR
    if (!$directory) {
        $base = if ($IsWindows -and $env:LOCALAPPDATA) { $env:LOCALAPPDATA }
        elseif ($env:XDG_CACHE_HOME) { $env:XDG_CACHE_HOME }
        elseif ($HOME) { Join-Path $HOME '.cache' }
        else { [IO.Path]::GetTempPath() }
        $directory = Join-Path $base 'Network-Tools'
    }
    Join-Path $directory $FileName
}
