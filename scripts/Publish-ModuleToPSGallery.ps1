<#
.SYNOPSIS
    Publishes the module to a PowerShell repository, or builds the package folder without uploading it.
.DESCRIPTION
    Copies the module's files to a new folder, checks that copy and publishes it. Only files that git
    tracks under the paths in $packagePaths are copied, with any uncommitted changes to them.
.PARAMETER Repository
    The repository to publish to.
.PARAMETER CredentialPath
    The credential saved by scripts/Set-PSGalleryCredential.ps1.
.PARAMETER OutputPath
    Builds and checks the package in a new Network-Tools folder here, then stops. Nothing is uploaded,
    and no credential is needed.
#>
[CmdletBinding(DefaultParameterSetName = 'Publish')]
param(
    [Parameter(ParameterSetName = 'Publish', Position = 0)]
    [string]$Repository = 'PSGallery',
    [Parameter(ParameterSetName = 'Publish', Position = 1)]
    [string]$CredentialPath = (Join-Path $HOME '.config/Network-Tools/psgallery-api.xml'),
    [Parameter(ParameterSetName = 'Build', Mandatory = $true)]
    [string]$OutputPath
)

$ErrorActionPreference = 'Stop'

# Everything the published module contains. Add new runtime files and folders here.
$packagePaths = @(
    'Network-Tools.psd1'
    'Network-Tools.psm1'
    'Network-Tools.Format.ps1xml'
    'README.md'
    'data'
    'docs'
    'features'
    'src'
    'web'
)

$moduleRoot = Split-Path -Parent $PSScriptRoot

function Get-TrackedFile {
    param([string[]]$GitArguments)
    # -z keeps git from quoting unusual file names.
    $output = & git -C $moduleRoot ls-files -z @GitArguments -- $packagePaths
    if ($LASTEXITCODE -ne 0) { throw "git couldn't list the module's files in $moduleRoot. Run this script from a git clone of the repository." }
    @(($output -join "`n").Split([char]0, [StringSplitOptions]::RemoveEmptyEntries))
}

function New-ModulePackage {
    param([string]$Path)

    if (-not (Get-Command git -CommandType Application -ErrorAction SilentlyContinue)) {
        throw 'git is required to choose the files to publish. Install git and run this script again.'
    }
    $files = Get-TrackedFile
    foreach ($entry in $packagePaths) {
        if (-not ($files -ceq $entry) -and -not ($files -clike "$entry/*")) {
            throw "git doesn't track '$entry' in $moduleRoot. Add it to git, or update `$packagePaths in this script."
        }
    }
    foreach ($file in Get-TrackedFile '--others', '--exclude-standard') {
        Write-Warning "Not included because git doesn't track it: $file"
    }

    foreach ($file in $files) {
        $source = Join-Path $moduleRoot $file
        if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw "A file that git tracks is missing: $source" }
        $target = Join-Path $Path $file
        [void][System.IO.Directory]::CreateDirectory((Split-Path -Parent $target))
        Copy-Item -LiteralPath $source -Destination $target
    }
}

function Test-ModulePackage {
    param([string]$Path)

    $unwanted = @(Get-ChildItem -LiteralPath $Path -Recurse -Force | Where-Object { $_.Name -in '.git', 'node_modules' })
    if ($unwanted) { throw "The package contains files that must not be published: $($unwanted.FullName -join ', ')" }

    # Use a new process, because this one may already have the module loaded.
    $manifest = [System.Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent((Join-Path $Path 'Network-Tools.psd1'))
    # Before PowerShell 7.2, 'Stop' turns redirected native error output into an exception.
    $ErrorActionPreference = 'Continue'
    $output = & (Get-Process -Id $PID).Path -NoLogo -NoProfile -NonInteractive -Command "`$ErrorActionPreference = 'Stop'; Import-Module '$manifest'" 2>&1
    if ($LASTEXITCODE -ne 0) { throw "The module can't be imported from the package:`n$(($output | Out-String).Trim())" }
}

if ($PSCmdlet.ParameterSetName -eq 'Build') {
    $buildRoot = $PSCmdlet.GetUnresolvedProviderPathFromPSPath($OutputPath)
} else {
    if (-not (Test-Path -LiteralPath $CredentialPath)) {
        throw "No saved gallery credential found at $CredentialPath. Run scripts/Set-PSGalleryCredential.ps1 first."
    }

    $credential = Import-Clixml -Path $CredentialPath
    $apiKey = [System.Net.NetworkCredential]::new(
        $credential.UserName,
        $credential.Password
    ).Password

    $manifest = Test-ModuleManifest -Path (Join-Path $moduleRoot 'Network-Tools.psd1')
    $moduleName = [string]$manifest.Name
    $moduleVersion = [version]$manifest.Version

    $published = Find-Module -Name $moduleName -Repository $Repository -ErrorAction SilentlyContinue
    if ($null -ne $published) {
        $publishedVersion = [version]$published.Version
        if ($moduleVersion -le $publishedVersion) {
            throw "Manifest version $moduleVersion must be greater than published version $publishedVersion"
        }
    }
    $buildRoot = Join-Path ([System.IO.Path]::GetTempPath()) "network-tools-publish-$([guid]::NewGuid().ToString('N'))"
}

$packageRoot = Join-Path $buildRoot 'Network-Tools'
if (Test-Path -LiteralPath $packageRoot) { throw "$packageRoot already exists. Remove it or choose another -OutputPath." }

# On failure, remove only the package from a folder the user chose.
$cleanupPath = if ($PSCmdlet.ParameterSetName -eq 'Build') { $packageRoot } else { $buildRoot }
try {
    New-ModulePackage $packageRoot
    Test-ModulePackage $packageRoot

    if ($PSCmdlet.ParameterSetName -eq 'Build') {
        $cleanupPath = $null
        Get-Item -LiteralPath $packageRoot
    } else {
        Set-PSResourceRepository -Name $Repository -Trusted
        Publish-PSResource -Path $packageRoot -Repository $Repository -ApiKey $apiKey -Verbose
        Write-Host "Published $moduleName $moduleVersion to $Repository"
    }
} finally {
    if ($cleanupPath -and (Test-Path -LiteralPath $cleanupPath)) {
        Remove-Item -LiteralPath $cleanupPath -Recurse -Force -ErrorAction Continue
    }
}
