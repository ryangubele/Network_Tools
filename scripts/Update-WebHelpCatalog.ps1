#Requires -Version 7.0
[CmdletBinding()]
param ([switch]$Check)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$manifest = Join-Path $root 'Network-Tools.psd1'
$web = Join-Path $root 'web'
$module = Import-Module $manifest -Force -PassThru
$tools = Get-Content (Join-Path $web 'tools.json') -Raw | ConvertFrom-Json -AsHashtable
$topics = Get-Content (Join-Path $web 'help-topics.json') -Raw | ConvertFrom-Json -AsHashtable
$catalog = & $module { param ($tools, $topics) Get-NetworkToolsWebHelp $tools $topics } $tools $topics
# One value per line, so branches that change different help topics rarely conflict.
$json = (ConvertTo-Json -InputObject $catalog -Depth 12).Replace("`r`n", "`n") + "`n"
$destination = Join-Path $web 'help-catalog.json'

if ($Check) {
    if (![IO.File]::Exists($destination) -or [IO.File]::ReadAllText($destination).Replace("`r`n", "`n") -cne $json) {
        throw 'The web Help catalog is stale. Run ./scripts/Update-WebHelpCatalog.ps1 and commit web/help-catalog.json.'
    }
} else {
    [IO.File]::WriteAllText($destination, $json)
}
