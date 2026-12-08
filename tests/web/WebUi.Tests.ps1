Describe 'Web UI shared controls' -Tag 'WebUi' {
    It 'requires a header description for every web tool' {
        $catalogPath = Join-Path $PSScriptRoot '../../web/tools.json'
        $catalog = Get-Content -LiteralPath $catalogPath -Raw -Encoding utf8 | ConvertFrom-Json
        $missingDescriptions = foreach ($tool in $catalog.tools) {
            if ($tool.description -isnot [string] -or [string]::IsNullOrWhiteSpace($tool.description)) {
                $tool.id
            }
        }
        if ($missingDescriptions) {
            throw "Add a non-blank header description in web/tools.json for: $($missingDescriptions -join ', ')."
        }
    }

    It 'uses shared tool descriptions, copy controls, and Npcap help' {
        $output = & node (Join-Path $PSScriptRoot 'ui-fixture.cjs') 2>&1
        if ($LASTEXITCODE -ne 0) { throw ($output -join [Environment]::NewLine) }
    }
}
