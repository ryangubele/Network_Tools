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
