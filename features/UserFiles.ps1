# People's files stay out of the folders that hold Network Tools' own files. A command that writes a
# file, for the user or for another machine, checks the path with Assert-NetworkToolsOutputPath first.

function Get-NetworkToolsOwnFolder {
    # An installed module keeps each version in a subfolder.
    $module = $script:NetworkToolsRoot
    $parent = Split-Path -Parent $module
    if ((Split-Path -Leaf $module) -as [version] -and (Split-Path -Leaf $parent) -eq 'Network-Tools') { $module = $parent }
    $module
    Split-Path -Parent (Get-NetworkToolsCachePath 'cache')
    Get-SnmpMibDirectory
    Get-NetworkTraceProfilePath
    # With sudo, the folders above can be root's. Include those of the person who ran it.
    $invokingHome = (Get-NetworkToolsUserFiles)::InvokingHome()
    if ($invokingHome) {
        foreach ($folder in '.cache/Network-Tools', '.local/share/Network-Tools/mibs', '.local/share/NetworkTools/TracePeers') {
            Join-Path $invokingHome $folder
        }
    }
}

function Find-NetworkToolsOwnFolder {
    param ([Parameter(Mandatory)][string]$Path, [string[]]$OwnFolder = @(Get-NetworkToolsOwnFolder))

    try { (Get-NetworkToolsUserFiles)::FindFolder($Path, $OwnFolder) }
    catch [Management.Automation.MethodInvocationException] { throw $_.Exception.GetBaseException().Message }
}

function Get-NetworkToolsSaveFolder {
    # A folder to suggest for the user's files. A redirected Documents folder can be on a network drive.
    $documents = [Environment]::GetFolderPath('MyDocuments')
    foreach ($folder in $documents, $HOME, [IO.Path]::GetTempPath()) {
        if ($folder -and !$folder.StartsWith('\\') -and [IO.Directory]::Exists($folder) -and
            !(Find-NetworkToolsOwnFolder $folder)) { return $folder }
    }
}

function ConvertTo-NetworkToolsArgument {
    param ([string]$Name, $Value)

    if ($Value -is [switch]) { if ($Value) { return "-$Name" } else { return "-${Name}:`$false" } }
    $items = foreach ($item in $Value) {
        if ($item -is [string] -or $item -is [enum]) {
            "'" + [Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent([string]$item) + "'"
        } elseif ($item -is [bool]) { "`$$item".ToLowerInvariant() }
        elseif ($item -is [ValueType]) { ([IFormattable]$item).ToString($null, [cultureinfo]::InvariantCulture) }
        elseif ($item -is [securestring]) { '(Read-Host -AsSecureString)' }
        elseif ($item -is [pscredential]) { '(Get-Credential)' }
        else { "`$$Name"; break }
    }
    "-$Name $($items -join ',')"
}

function Assert-NetworkToolsOutputPath {
    <#
    .DESCRIPTION
    Throws if Path is in one of Network Tools' own folders. Call it before a run starts or writes anything.
    For a command, pass its name, its bound parameters, and the parameter to change, and the message gives
    the same command with a folder that works. Use -Folder when that parameter takes a folder.
    Example is the start of a command that ends with the file's path. NewFolder suggests a folder with this
    name, for a command that would open the suggested folder to other machines. OtherFile holds the paths of
    the command's other output files by parameter, so the suggested command changes those too if needed.
    #>
    param ([Parameter(Mandatory)][string]$Path, [string]$Command, [Collections.IDictionary]$Bound,
        [string]$Parameter, [switch]$Folder, [string]$NewFolder, [string]$Example,
        [Collections.IDictionary]$OtherFile = @{})

    $own = Find-NetworkToolsOwnFolder $Path
    if (!$own) { return }
    $suggested = Get-NetworkToolsSaveFolder
    $message = "$own holds Network Tools' own files, so yours can't be saved there. Choose another folder"
    if (!$suggested -or ($NewFolder -and !$Command)) { throw "$message." }
    if (!$Command -and !$Example) { throw "$message, such as $suggested." }
    $saveFolder = $suggested
    if ($NewFolder) { $suggested = Join-Path $suggested $NewFolder }
    elseif (!$Folder) { $suggested = Join-Path $suggested ([IO.Path]::GetFileName($Path)) }
    if ($Command) {
        $hidden = 'StopToken', 'MemoryCsv', 'WebLog', 'BindIdentity', 'OwnFolder', 'InitialTool'
        $arguments = @(
            foreach ($name in $Bound.Keys) {
                if ($name -in $hidden -or $name -eq $Parameter) { continue }
                $value = $Bound[$name]
                if ($OtherFile[$name] -and (Find-NetworkToolsOwnFolder $OtherFile[$name])) {
                    $value = Join-Path $saveFolder ([IO.Path]::GetFileName($OtherFile[$name]))
                }
                ConvertTo-NetworkToolsArgument $name $value
            }
            if ($NewFolder) { "-$Parameter (New-Item $((ConvertTo-NetworkToolsArgument 'Path' $suggested)) -ItemType Directory -Force)" }
            else { ConvertTo-NetworkToolsArgument $Parameter $suggested }
        )
        $Example = "$Command $($arguments -join ' ')"
    } else { $Example = "$Example '$($suggested.Replace("'", "''"))'" }
    throw "$message, for example: $Example"
}

function Get-NetworkToolsOutputProblem {
    # The reason a file can't be saved here, or nothing. For forms that check a path before it's used.
    param ([Parameter(Mandatory)][string]$Path)

    try { Assert-NetworkToolsOutputPath $Path } catch { $_.Exception.Message }
}

# Files the module keeps in the user's own folders.

function Assert-NetworkToolsUserFolder {
    param ([Parameter(Mandatory)][string]$Path)

    if ((Get-NetworkToolsUserFiles)::OtherOwner($Path)) {
        throw "$Path belongs to another user, who couldn't delete files that root saves there. Run this again without sudo."
    }
}

function Save-NetworkToolsUserFile {
    # Replaces a file in one step, creating its folder if needed. Root doesn't write in someone else's folder,
    # so a cache update has to treat this error as "not saved".
    param ([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Text)

    Assert-NetworkToolsUserFolder (Split-Path -Parent $Path)
    (Get-NetworkToolsUserFiles)::Save($Path, $Text)
}
