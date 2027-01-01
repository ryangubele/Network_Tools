$script:NetworkInputSource = [IO.File]::ReadAllText((Join-Path $script:NetworkToolsRoot 'src/StrictNetworkInput.cs'))
$script:UserFilesSource = [IO.File]::ReadAllText((Join-Path $script:NetworkToolsRoot 'src/UserFiles.cs'))

function Initialize-NetworkToolsCommon {
    # Compile the small shared types together, because most commands need both.
    if ($script:NetworkInputType) { return }
    $source = $script:NetworkInputSource + [Environment]::NewLine + $script:UserFilesSource
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $digest = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($source)), 0, 8).Replace('-', '') }
    finally { $sha.Dispose() }
    $namespace = "NetworkTools.Common.N$digest"
    $compileLock = [string]::Intern($namespace)
    [Threading.Monitor]::Enter($compileLock)
    try {
        if (!("$namespace.StrictNetworkInput" -as [type])) {
            Import-NetworkToolsCompiledType -Engine common -TypeName "$namespace.StrictNetworkInput" -TypeDefinition ($source.Replace('namespace NetworkTools', "namespace $namespace"))
        }
    } finally { [Threading.Monitor]::Exit($compileLock) }
    $script:UserFilesType = "$namespace.UserFiles" -as [type]
    $script:NetworkInputType = "$namespace.StrictNetworkInput" -as [type]
}

function Get-NetworkToolsPipelineStopToken {
    param ([Management.Automation.PSCmdlet]$Cmdlet)

    if ($Cmdlet.PSObject.Properties['PipelineStopToken']) { return $Cmdlet.PipelineStopToken }
    [Threading.CancellationToken]::None
}

function Get-NetworkToolsUserFiles {
    Initialize-NetworkToolsCommon
    $script:UserFilesType
}

function ConvertTo-NetworkInput {
    param ([string]$Value, [string]$Field = 'Address', [switch]$AllowHostname,
        [switch]$IPv4Only, [switch]$NoScope, [switch]$NormalizeHostname, [switch]$Uri)

    Initialize-NetworkToolsCommon
    try {
        if ($Uri) { return $script:NetworkInputType::ParseUri($Value.Trim(), $Field) }
        $address = $script:NetworkInputType::Parse($Value, $Field, $AllowHostname.IsPresent, $IPv4Only.IsPresent, !$NoScope)
        if ($null -eq $address -and $NormalizeHostname) { return $script:NetworkInputType::Hostname($Value, $Field) }
        $address
    } catch [Management.Automation.MethodInvocationException] {
        throw $_.Exception.GetBaseException()
    }
}

function Split-NetworkEndpoint {
    # Split only the endpoint syntax. Callers own whitespace, host validation,
    # default ports and the error for an invalid explicit port.
    param ([string]$Text, [switch]$AllowBracketsInHost, [switch]$UnicodePortDigits)

    $hostPattern = if ($AllowBracketsInHost) { '[^:]+' } else { '[^:\[\]]+' }
    $digits = if ($UnicodePortDigits) { '\d+' } else { '[0-9]+' }
    if ($Text -match ('^(?:\[(?<bracketed>[^\]]+)\](?::(?<port>{0}))?|(?<plain>{1}):(?<port>{0}))$' -f $digits, $hostPattern)) {
        return @{ Host = $Matches.bracketed ?? $Matches.plain; PortText = $Matches.port; Bracketed = $Matches.ContainsKey('bracketed') }
    }
    @{ Host = $Text; PortText = $null; Bracketed = $false }
}

function Test-NetworkAdapterUp {
    param ($Adapter)

    # .NET Core 3.1 reports Unknown for Linux loopback, VPN and other virtual adapters that are up.
    $Adapter.OperationalStatus -eq 'Up' -or
        ($IsLinux -and [Environment]::Version.Major -lt 5 -and $Adapter.OperationalStatus -eq 'Unknown')
}

function Get-NetworkAddressPrefixLength {
    # Takes one of an adapter's UnicastAddresses. .NET Core 3.1 has no PrefixLength on Linux.
    param ($Address, [string]$Ipv6Table = '/proc/net/if_inet6')

    $length = $Address.PrefixLength
    if ($null -ne $length) { return $length }
    if ($Address.Address.AddressFamily -eq 'InterNetwork') {
        if ($Address.IPv4Mask) { return Get-SubnetMaskPrefixLength $Address.IPv4Mask.ToString() }
        return
    }
    $hex = [BitConverter]::ToString($Address.Address.GetAddressBytes()).Replace('-', '')
    # Each line has the address, interface index and prefix length in hexadecimal. Two adapters can
    # have the same link-local address, and its scope is the interface index.
    $scope = $Address.Address.ScopeId
    foreach ($line in [IO.File]::ReadLines($Ipv6Table)) {
        $fields = -split $line
        if ($fields[0] -eq $hex -and (!$scope -or [Convert]::ToInt64($fields[1], 16) -eq $scope)) {
            return [Convert]::ToInt32($fields[2], 16)
        }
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

function Get-NetworkToolsModuleFolder {
    $module = $script:NetworkToolsRoot
    $parent = Split-Path -Parent $module
    if ((Split-Path -Leaf $module) -as [version] -and (Split-Path -Leaf $parent) -eq 'Network-Tools') { return $parent }
    $module
}

function Test-NetworkToolsCompileCacheAccess {
    # The per-user cache is writable without elevation. A checksum cannot authenticate the assembly.
    try {
        if ($IsWindows) {
            # A thread can impersonate a less privileged account inside an elevated process.
            $impersonation = [Security.Principal.WindowsIdentity]::GetCurrent($true)
            if ($impersonation) { $impersonation.Dispose(); return $false }
            $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
            try {
                $principal = [Security.Principal.WindowsPrincipal]::new($identity)
                return !$identity.IsSystem -and !$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
            } finally { $identity.Dispose() }
        }
        if ($IsLinux) {
            foreach ($path in '/proc/self/status', '/proc/thread-self/status') {
                $status = [IO.File]::ReadAllText($path)
                if ($status -notmatch '(?m)^Uid:[ \t]+([1-9]\d*)(?:[ \t]+\1){3}$' -or
                    $status -notmatch '(?m)^Gid:[ \t]+([1-9]\d*)(?:[ \t]+\1){3}$' -or
                    $status -notmatch '(?m)^CapPrm:[ \t]+0+$' -or $status -notmatch '(?m)^CapEff:[ \t]+0+$') { return $false }
            }
            return $true
        }
    } catch { Write-Debug "Compiled cache privilege check failed: $_" }
    return $false
}

function Clear-NetworkToolsCompileCache {
    param ([string]$Directory)

    $now = [datetime]::UtcNow
    if ($script:CompileCacheCleanupDirectory -eq $Directory -and $script:CompileCacheCleanupAfter -gt $now) { return }
    $script:CompileCacheCleanupAfter = $now.AddHours(1)
    $script:CompileCacheCleanupDirectory = $Directory
    $pattern = '^[a-z][a-z0-9-]*\.ps[0-9]+\.[0-9]+-(?:win|linux|osx)-[a-z0-9]+\.ntc(?<temp>\.[a-f0-9]{32}\.(?:tmp|dll))?$'
    foreach ($item in [IO.Directory]::EnumerateFiles($Directory)) {
        if ([IO.Path]::GetFileName($item) -cmatch $pattern) {
            $cutoff = if ($Matches.temp) { $now.AddDays(-1) } else { $now.AddDays(-180) }
            try { if ([IO.File]::GetLastWriteTimeUtc($item) -lt $cutoff) { [IO.File]::Delete($item) } }
            catch [UnauthorizedAccessException], [IO.IOException] { }
        }
    }
}

function New-NetworkToolsCompiledImage {
    param ([string]$TypeDefinition, [string[]]$ReferencedAssemblies, [string[]]$CompilerOptions)

    if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { return }

    if (!('Microsoft.CodeAnalysis.CSharp.CSharpCompilation' -as [type])) {
        $compiler = 'Microsoft.CodeAnalysis.dll', 'Microsoft.CodeAnalysis.CSharp.dll' | ForEach-Object { Join-Path $PSHOME $_ }
        Add-Type -LiteralPath $compiler -ErrorAction Stop
    }

    $references = $script:CompileCacheDefaultReferences
    if ($ReferencedAssemblies -or !$references) {
        $referenceFolder = Join-Path $PSHOME 'ref'
        # Keep caller-supplied paths first so an implicit reference cannot replace one.
        $paths = if ($ReferencedAssemblies) {
            $ReferencedAssemblies + (Join-Path $referenceFolder 'System.Runtime.dll') +
                (Join-Path $referenceFolder 'System.Runtime.InteropServices.dll')
        } else {
            @([psobject].Assembly.Location) + [IO.Directory]::GetFiles($referenceFolder, '*.dll')
        }
        $references = [Collections.Generic.List[Microsoft.CodeAnalysis.MetadataReference]]::new()
        $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($path in $paths) {
            if (![IO.Path]::IsPathFullyQualified($path)) { return }
            if ($names.Add([IO.Path]::GetFileName($path))) {
                $references.Add([Microsoft.CodeAnalysis.MetadataReference]::CreateFromFile($path))
            }
        }
        if (!$ReferencedAssemblies) { $script:CompileCacheDefaultReferences = $references }
    }

    $emitOptions = $null
    if ($CompilerOptions) {
        $sdk = [IO.Path]::GetDirectoryName([object].Assembly.Location)
        $arguments = [Microsoft.CodeAnalysis.CSharp.CSharpCommandLineParser]::Default.Parse(
            $CompilerOptions, $ExecutionContext.SessionState.Path.CurrentLocation.Path, $sdk)
        # Add-Type supplies its own source and output, so it ignores the parser's missing-input diagnostics.
        foreach ($diagnostic in $arguments.Errors) {
            if (!$diagnostic.IsSuppressed -and $diagnostic.DefaultSeverity -ne 'Hidden' -and
                $diagnostic.Id -notin 'CS2008','CS1562','BC2008') { return }
        }
        $parseOptions = $arguments.ParseOptions
        $options = $arguments.CompilationOptions.WithOutputKind('DynamicallyLinkedLibrary')
        $emitOptions = $arguments.EmitOptions
    } else {
        $parseOptions = [Microsoft.CodeAnalysis.CSharp.CSharpParseOptions]::Default.WithLanguageVersion('Latest')
        $options = [Microsoft.CodeAnalysis.CSharp.CSharpCompilationOptions]::new('DynamicallyLinkedLibrary')
    }
    $options = $options.WithGeneralDiagnosticOption('Error')
    $syntax = [Microsoft.CodeAnalysis.SyntaxTree[]]@([Microsoft.CodeAnalysis.CSharp.CSharpSyntaxTree]::ParseText($TypeDefinition, $parseOptions))
    $compilation = [Microsoft.CodeAnalysis.CSharp.CSharpCompilation]::Create([IO.Path]::GetRandomFileName(), $syntax, $references, $options)
    $stream = [IO.MemoryStream]::new()
    try {
        $result = $compilation.Emit($stream, $null, $null, $null, $null, $emitOptions)
        if (!$result.Success) { return }
        foreach ($diagnostic in $result.Diagnostics) {
            if (!$diagnostic.IsSuppressed -and $diagnostic.DefaultSeverity -ne 'Hidden') { return }
        }
        return ,$stream.ToArray()
    } finally { $stream.Dispose() }
}

function Use-NetworkToolsCompiledImage {
    param ([byte[]]$Image, [int]$Offset, [string]$OutputAssembly)

    $length = $Image.Length - $Offset
    if ($OutputAssembly) {
        $stream = [IO.FileStream]::new($OutputAssembly, [IO.FileMode]::CreateNew)
        try { $stream.Write($Image, $Offset, $length) } finally { $stream.Dispose() }
    } else {
        $stream = [IO.MemoryStream]::new($Image, $Offset, $length)
        try { [void][Runtime.Loader.AssemblyLoadContext]::Default.LoadFromStream($stream) } finally { $stream.Dispose() }
    }
}

function Import-NetworkToolsCompiledType {
    [CmdletBinding()]
    param ([string]$Engine, [string]$TypeName, [string]$TypeDefinition,
        [string[]]$ReferencedAssemblies, [string[]]$CompilerOptions, [string]$OutputAssembly)

    # Add-Type's in-memory compiler state is process-wide. A cached assembly must obey the same rule.
    $gate = [string]::Intern("NetworkTools.Compile.$Engine")
    [Threading.Monitor]::Enter($gate)
    try {
        if ($TypeName -and ($TypeName -as [type])) { return }
        $compile = @{ ErrorAction = 'Stop'; TypeDefinition = $TypeDefinition }
        if ($ReferencedAssemblies) { $compile.ReferencedAssemblies = $ReferencedAssemblies }
        if ($CompilerOptions) { $compile.CompilerOptions = $CompilerOptions }
        if ($OutputAssembly) { $compile.OutputAssembly = $OutputAssembly }
        if ($env:NETWORK_TOOLS_NO_COMPILE_CACHE -eq '1' -or !(Test-NetworkToolsCompileCacheAccess)) {
            Add-Type @compile
            return
        }

        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            $path = $null
            $key = $null
            $data = $null
            $offset = 0
            $maximum = 32MB
            $header = 64 # Cache key and checksum, each 32 bytes, followed by the PE image.
            try {
                $directory = [IO.Path]::GetFullPath((Get-NetworkToolsCachePath 'compiled'))
                $root = [IO.Path]::GetFullPath((Get-NetworkToolsModuleFolder)).TrimEnd([IO.Path]::DirectorySeparatorChar)
                $comparison = if ($IsWindows) { [StringComparison]::OrdinalIgnoreCase } else { [StringComparison]::Ordinal }
                if ($directory.Equals($root, $comparison) -or $directory.StartsWith($root + [IO.Path]::DirectorySeparatorChar, $comparison)) {
                    throw [IO.IOException]::new('The compiled cache must be outside the module folder.')
                }
                $version = $PSVersionTable.PSVersion
                $platform = if ($IsWindows) { 'win' } else { 'linux' }
                $arch = [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture.ToString().ToLowerInvariant()
                $file = "$Engine.ps$($version.Major).$($version.Minor)-$platform-$arch.ntc"
                $references = @(foreach ($reference in $ReferencedAssemblies) {
                    $info = [IO.FileInfo]::new($reference)
                    if (!$info.Exists) { throw [IO.FileNotFoundException]::new('Cannot identify a compiler reference.', $reference) }
                    "$($info.FullName)`0$($info.Length)`0$($info.LastWriteTimeUtc.Ticks)"
                })
                $identity = @('1', $file, "$version", [Runtime.InteropServices.RuntimeInformation]::FrameworkDescription,
                    [psobject].Assembly.ManifestModule.ModuleVersionId, $CompilerOptions.Count) + @($CompilerOptions) +
                    @($references.Count) + $references + @($TypeDefinition)
                $key = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(($identity -join "`0")))
                $path = [IO.Path]::Combine($directory, $file)
                if ([IO.File]::Exists($path)) {
                    $stream = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'Read, Delete')
                    try {
                        if ($stream.Length -gt $header -and $stream.Length -le $maximum) {
                            $reader = [IO.BinaryReader]::new($stream)
                            $record = $reader.ReadBytes([int]$stream.Length)
                            if ($record.Length -gt $header -and
                                [BitConverter]::ToString($record, 0, 32) -ceq [BitConverter]::ToString($key) -and
                                [BitConverter]::ToString($record, 32, 32) -ceq [BitConverter]::ToString($sha.ComputeHash($record, $header, $record.Length - $header))) {
                                $data = $record
                                $offset = $header
                            }
                        }
                    } finally { $stream.Dispose() }
                }
                if ($data) {
                    Use-NetworkToolsCompiledImage $data $offset $OutputAssembly
                    try {
                        $now = [datetime]::UtcNow
                        if ([IO.File]::GetLastWriteTimeUtc($path) -lt $now.AddDays(-30)) {
                            [IO.File]::SetLastWriteTimeUtc($path, $now)
                        }
                    } catch { Write-Debug "Compiled cache timestamp update for $Engine failed: $_" }
                    try { Clear-NetworkToolsCompileCache $directory }
                    catch { Write-Debug "Compiled cache maintenance for $Engine failed: $_" }
                    return
                }
            } catch { Write-Debug "Compiled cache read for $Engine failed: $_" }

            if ($path) {
                $temp = $null
                try {
                    [void][IO.Directory]::CreateDirectory($directory)
                    $bytes = New-NetworkToolsCompiledImage $TypeDefinition $ReferencedAssemblies $CompilerOptions
                    if ($bytes) {
                        Use-NetworkToolsCompiledImage $bytes 0 $OutputAssembly
                        try {
                            if ($bytes.Length -le $maximum - $header) {
                                $record = [byte[]]::new($header + $bytes.Length)
                                $key.CopyTo($record, 0)
                                $sha.ComputeHash($bytes).CopyTo($record, 32)
                                $bytes.CopyTo($record, $header)
                                $temp = "$path.$([guid]::NewGuid().ToString('N')).tmp"
                                [IO.File]::WriteAllBytes($temp, $record)
                                [IO.File]::Move($temp, $path, $true)
                                Clear-NetworkToolsCompileCache $directory
                            }
                        } catch { Write-Debug "Compiled cache publication for $Engine failed: $_" }
                        return
                    }
                } catch { Write-Debug "Compiled cache creation for $Engine failed: $_" }
                finally {
                    if ($temp) { try { [IO.File]::Delete($temp) } catch { } }
                }
            }
            Add-Type @compile
        } finally { $sha.Dispose() }
    } finally { [Threading.Monitor]::Exit($gate) }
}
