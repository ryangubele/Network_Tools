# Pester expands display names during execution. Discovery and skipped tests may
# only have the template, so the identity includes the original data at each level.
function ConvertTo-CaseData {
    param($Data)
    if ($null -eq $Data) { return 'null' }
    if ($Data -is [Collections.IDictionary] -or $Data.GetType() -eq [System.Management.Automation.PSCustomObject]) {
        if ($Data -is [Collections.IDictionary]) {
            $properties = $Data
        } else {
            $properties = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
            foreach ($property in $Data.PSObject.Properties) { $properties.Add($property.Name, $property.Value) }
        }
        [string[]]$entries = @(foreach ($entry in $properties.GetEnumerator()) {
            (ConvertTo-CaseData $entry.Key) + ':' + (ConvertTo-CaseData $entry.Value)
        })
        [Array]::Sort($entries, [StringComparer]::Ordinal)
        return '{' + ($entries -join ',') + '}'
    }
    if ($Data -is [string]) { return (ConvertTo-Json -InputObject $Data -Compress) }
    if ($Data -is [Collections.IEnumerable]) {
        $elements = foreach ($element in $Data) { ConvertTo-CaseData $element }
        return '[' + ($elements -join ',') + ']'
    }
    if ($Data -is [scriptblock]) {
        return 'script:' + (ConvertTo-Json -InputObject ($Data.ToString().Replace("`r`n", "`n")) -Compress)
    }
    if ($Data -is [Security.SecureString]) { return "secure-length:$($Data.Length)" }
    if ($Data -is [version]) { return "version:$Data" }
    if ($Data -is [ipaddress]) { return "ip:$Data" }
    if ($Data -is [bool]) { return "bool:$Data" }
    if ($Data -is [ValueType] -and $Data -is [IFormattable]) {
        $format = if ($Data -is [datetime] -or $Data -is [datetimeoffset]) { 'o' }
            elseif ($Data -is [double] -or $Data -is [float]) { 'R' }
            else { $null }
        $value = $Data.ToString($format, [Globalization.CultureInfo]::InvariantCulture)
        return "$($Data.GetType().FullName):$value"
    }
    throw "Unsupported CI case data type $($Data.GetType().FullName)."
}

function Get-CaseInventory {
    param($Tests, [switch]$Interop)
    $cases = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    $hash = [Security.Cryptography.SHA256]::Create()
    try {
        foreach ($test in $Tests) {
            $source = [IO.Path]::GetRelativePath($root, $test.ScriptBlock.File).Replace('\', '/')
            $data = @(
                ConvertTo-CaseData $test.Data
                for ($block = $test.Block; $block -and !$block.IsRoot; $block = $block.Parent) {
                    if ($Interop -and $block.Name -ceq 'Bandwidth interoperability with <Protocol>') {
                        # The installed executables live at job-local paths. The profile
                        # selects the executable, while the case identity describes its workload.
                        ConvertTo-CaseData @{ Protocol = $block.Data.Protocol }
                    } else {
                        ConvertTo-CaseData $block.Data
                    }
                }
            )
            $identity = ConvertTo-Json -InputObject @($source, $test.ScriptBlock.StartPosition.StartLine, $test.Path, $data) -Compress
            $id = [BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($identity))).Replace('-', '')
            if (!$cases.TryAdd($id, $test)) {
                throw "Duplicate Pester case identity in $source at line $($test.ScriptBlock.StartPosition.StartLine): $($test.Path -join '.')."
            }
        }
    } finally { $hash.Dispose() }
    return ,$cases
}

function Assert-CaseInventory {
    param($Expected, $Actual, [string]$Label)
    if ($Actual.Count -ne $Expected.Count) {
        throw "$Label has $($Actual.Count) cases, expected $($Expected.Count)."
    }
    foreach ($id in $Expected.Keys) {
        if (!$Actual.ContainsKey($id)) {
            throw "$Label is missing the expected case $($Expected[$id].Path -join '.')."
        }
    }
}
