function Get-SnmpFitText {
    param ([string]$Text, [int]$Width, [switch]$AlignRight)

    $Text = $Text ?? ''
    if ($Width -le 0) {
        return ''
    }
    if ($Text.Length -gt $Width) {
        return $Text.Substring(0, [Math]::Max(0, $Width - 1)) + [char]0x2026
    }
    if ($AlignRight) {
        return $Text.PadLeft($Width)
    }
    return $Text.PadRight($Width)
}

function New-BandwidthPart {
    param ([string]$Text, [string]$Code = '')

    [PSCustomObject]@{ Text = $Text; Code = $Code }
}

function New-BandwidthSegment {
    # One header item made of coloured parts. On narrow terminals segments with the highest
    # Priority number are dropped first.
    param ([object[]]$Parts, [double]$Priority = 5)

    [PSCustomObject]@{
        Parts    = $Parts
        Priority = $Priority
        Length   = [int](($Parts | ForEach-Object { $_.Text.Length } | Measure-Object -Sum).Sum)
    }
}

function Join-BandwidthHeader {
    # Lays out header segments on one line of $Width visible characters (one space of padding at
    # each end): left segments from the left, right segments flush right. Segments are admitted
    # in priority order and admission stops at the first one that does not fit, so a less
    # important item never displaces a more important one.
    param (
        [object[]]$Left = @(),
        [object[]]$Right = @(),
        [int]$Width,
        [string]$BaseCode = '',
        [string]$Separator = '  ',
        [switch]$NoColor
    )

    if ($Width -lt 2) { return (' ' * [Math]::Max(0, $Width)) }
    $inner = $Width - 2
    $all = @($Left) + @($Right)
    $order = @{}
    for ($i = 0; $i -lt $all.Count; $i++) { $order[$all[$i]] = $i }
    $kept = [System.Collections.Generic.HashSet[object]]::new()
    $used = 0
    foreach ($segment in ($all | Sort-Object -Property Priority, @{ Expression = { $order[$_] } })) {
        $extra = $segment.Length + $(if ($kept.Count -gt 0) { $Separator.Length } else { 0 })
        if ($used + $extra -gt $inner) {
            break
        }
        [void]$kept.Add($segment)
        $used += $extra
    }

    $escape = [char]27
    $render = {
        param ([object[]]$Segments)
        $builder = [System.Text.StringBuilder]::new()
        $visible = 0
        $first = $true
        foreach ($segment in $Segments) {
            if (-not $kept.Contains($segment)) { continue }
            if (-not $first) {
                if (-not $NoColor) { [void]$builder.Append("$escape[0;$(if ($BaseCode) { $BaseCode } else { '0' })m") }
                [void]$builder.Append($Separator)
                $visible += $Separator.Length
            }
            $first = $false
            foreach ($part in $segment.Parts) {
                if (-not $NoColor) {
                    $code = (@($BaseCode, $part.Code) | Where-Object { $_ }) -join ';'
                    [void]$builder.Append("$escape[0;$(if ($code) { $code } else { '0' })m")
                }
                [void]$builder.Append($part.Text)
                $visible += $part.Text.Length
            }
        }
        [PSCustomObject]@{ Text = $builder.ToString(); Length = $visible }
    }

    $leftText = & $render $Left
    $rightText = & $render $Right
    $gap = [Math]::Max(0, $inner - $leftText.Length - $rightText.Length)
    $base = if ($NoColor) { '' } else { "$escape[0;$(if ($BaseCode) { $BaseCode } else { '0' })m" }
    $end = if ($NoColor) { '' } else { "$escape[0m" }
    return $base + ' ' + $leftText.Text + $base + (' ' * $gap) + $rightText.Text + $base + ' ' + $end
}

function Write-NetworkToolsTerminalFrame {
    param ([string[]]$Lines, [int]$Height)
    $escape = [char]27
    $frame = [System.Text.StringBuilder]::new()
    for ($i = 0; $i -lt [Math]::Min($Lines.Count, $Height); $i++) {
        [void]$frame.Append("$escape[$($i + 1);1H").Append($Lines[$i]).Append("$escape[0m$escape[K")
    }
    [void]$frame.Append("$escape[J")
    [Console]::Write($frame.ToString())
}

function Get-BandwidthNextStep {
    # Next/previous value in a list of steps relative to $Current (which may not be in the list).
    param ([double[]]$Steps, [double]$Current, [switch]$Down)

    if ($Down) {
        $lower = @($Steps | Where-Object { $_ -lt $Current - 1e-9 })
        if ($lower.Count -gt 0) { return $lower[-1] }
        return $Steps[0]
    }
    $higher = @($Steps | Where-Object { $_ -gt $Current + 1e-9 })
    if ($higher.Count -gt 0) { return $higher[0] }
    return $Steps[-1]
}

function Invoke-NetworkToolsScrollKey {
    # Returns false to quit, true for a scroll key, or nothing for other keys.
    param ([hashtable]$State, [System.ConsoleKeyInfo]$Key)

    $control = ($Key.Modifiers -band [System.ConsoleModifiers]::Control) -ne 0
    if ($control -and $Key.Key -eq [System.ConsoleKey]::C) {
        return $false
    }

    switch ($Key.Key) {
        'Escape' { return $false }
        'Q' { return $false }
        'UpArrow' { $State.Scroll-- }
        'DownArrow' { $State.Scroll++ }
        'PageUp' { $State.Scroll -= [Math]::Max(1, $State.PageSize) }
        'PageDown' { $State.Scroll += [Math]::Max(1, $State.PageSize) }
        'Home' { $State.Scroll = 0 }
        'End' { $State.Scroll = [int]::MaxValue }
        default { return }
    }
    return $true
}

function Test-BandwidthMonitorTerminal {
    return (-not ([Console]::IsInputRedirected -or [Console]::IsOutputRedirected))
}
