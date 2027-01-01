# Host helpers that decide what may be copied to the Tenant Allow/Block List, shared by the launcher and the Review Inbox.
# Values come only from Get-QraBlockTargetSet and the entry checks in QraUi.ps1. Nothing here opens a package: it is hashed.
# ASCII only. Windows PowerShell 5.1 and PowerShell 7.6+.

function Get-IncomingPackages([string]$directory) {
    Get-ChildItem -LiteralPath $directory -File -Force -ErrorAction Stop |
        Where-Object { $_.Name -ne 'PLACE_ZIP_HERE.txt' } | Sort-Object LastWriteTime -Descending
}

function Get-DecisionInputHash($d) {
    if ($d.record_complete -is [bool] -and $d.record_complete -and
        $d.input_sha256 -is [string] -and $d.input_sha256 -match '\A[0-9a-f]{64}\z' -and
        $d.final_decision -is [string] -and $d.final_decision.Trim()) { return $d.input_sha256 }
}

# Every complete decision record in $directory as a map input_sha256 -> newest record for that hash. Records that are
# unreadable, malformed or incomplete (Get-DecisionInputHash) are ignored. Each record carries qra_source (file name, size
# and write time) so a re-recorded decision can be told from an older one. $cache (sig -> record) spares re-reading old files.
function Read-DecisionMap([string]$directory, [hashtable]$cache = $null) {
    $map = @{}
    try {
        $files = @(Get-ChildItem -LiteralPath $directory -File -Filter 'Decision-*.json' -ErrorAction Stop |
            Where-Object { $_.Name -notlike '*-report.json' -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } |
            Sort-Object LastWriteTimeUtc, Name)
        $seen = @{}
        foreach ($f in $files) {
            $sig = '{0}|{1}|{2}' -f $f.Name, $f.Length, $f.LastWriteTimeUtc.Ticks
            $seen[$sig] = $true
            if ($cache -and $cache.ContainsKey($sig)) { $record = $cache[$sig] }
            else {
                $record = $null
                try {
                    $r = [IO.File]::ReadAllText($f.FullName) | ConvertFrom-Json -ErrorAction Stop
                    if ($r -is [pscustomobject] -and (Get-DecisionInputHash $r)) {
                        Add-Member -InputObject $r -NotePropertyName qra_source -NotePropertyValue $sig -Force
                        $record = $r
                    }
                } catch { $null = $_ } # unreadable or malformed decision JSON is ignored
                if ($cache) { $cache[$sig] = $record }
            }
            if ($record) { $map[[string]$record.input_sha256] = $record }
        }
        if ($cache) { foreach ($k in @($cache.Keys)) { if (-not $seen.ContainsKey($k)) { $cache.Remove($k) } } }
    } catch { $null = $_ } # an unreadable Reports folder means no decisions
    return $map
}

# Timestamps identify when to discard work. Only a hash of the bytes can match a record.
function Get-IncomingFileKey($f) {
    if ($f.Extension -in '.zip', '.eml' -and -not ($f.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        return '{0}|{1}|{2}|{3}' -f $f.FullName, $f.Length, $f.CreationTimeUtc.Ticks, $f.LastWriteTimeUtc.Ticks
    }
}
# One key for every package in Incoming (.zip/.eml, not a reparse point), in a fixed order. Nothing when there is none.
function Get-IncomingPackageKey($files) {
    $keys = @(@($files) | Where-Object { $_ } | Sort-Object FullName | ForEach-Object { Get-IncomingFileKey $_ })
    if ($keys.Count) { return ($keys -join ';') }
}

# The current record of every displayed decision (input hash -> record), or nothing. Each one must still match a package in
# Incoming, hashed while the packages are locked against writes, and the folder must not change while we look.
function Get-QraVerifiedDecision([string]$directory, [string]$reportsDir, $displayed) {
    $shown = @($displayed | Where-Object { $_ })
    if (-not $shown.Count) { return }
    foreach ($d in $shown) { if (-not (Get-DecisionInputHash $d)) { return } }
    $streams = New-Object System.Collections.Generic.List[IO.Stream]
    try {
        $files = @(Get-IncomingPackages $directory)
        $key = Get-IncomingPackageKey $files
        if (-not $key) { return }
        # Deny writes and replacement while checking the packages and rereading the displayed decisions.
        $hashes = @{}
        foreach ($f in $files) {
            if (-not (Get-IncomingFileKey $f)) { continue }
            $stream = [IO.File]::OpenRead($f.FullName)
            $streams.Add($stream)
            $hashes[[string](Get-FileHash -InputStream $stream -Algorithm SHA256 -ErrorAction Stop).Hash] = $true
        }
        $map = Read-DecisionMap $reportsDir
        $current = [ordered]@{}
        foreach ($d in $shown) {
            $h = [string](Get-DecisionInputHash $d)
            if (-not $hashes.ContainsKey($h) -or -not $map.ContainsKey($h)) { return }
            $current[$h.ToLowerInvariant()] = $map[$h]
        }
        if ($key -ne (Get-IncomingPackageKey @(Get-IncomingPackages $directory))) { return }
        return $current
    } catch { $null = $_ } finally { foreach ($s in $streams) { $s.Dispose() } } # a hash or read failure gives nothing
}

# What the block screen shows and copies for one record: the three Defender tabs in batches of 20, and what was left out.
# Nothing for another decision. Signature is every value exactly, to tell whether the screen is still true.
function Get-QraBlockModel($Record, [string]$ConfigPath) {
    if (-not $Record -or $Record.final_decision -ne 'Delete and block') { return }
    $target = Get-QraBlockTargetSet $Record.iocs $ConfigPath
    $set = if ($target) { Get-QraBlockEntrySet @($target) }
    $groups = @(foreach ($pair in @(@('Domains and addresses', 'Addresses'), @('URLs', 'Urls'), @('Files', 'Files'))) {
        $values = [string[]]@($set.($pair[1]) | Where-Object { $_ })
        if (-not $values.Count) { continue }
        $batches = @(for ($i = 0; $i -lt $values.Count; $i += 20) {
            $last = [Math]::Min($i + 20, $values.Count) - 1
            [pscustomobject]@{ Label = $(if ($values.Count -le 20) { 'Copy' } else { "Copy $($i + 1)-$($last + 1)" }); Values = [string[]]@($values[$i..$last]) }
        })
        [pscustomobject]@{ Name = $pair[0]; Values = $values; Shown = [string[]]@($values | ForEach-Object { Format-QraLeftOutValue $_ }); Batches = $batches }
    })
    $leftOut = @($set.LeftOut | Where-Object { $_ })
    $reason = if ($groups.Count) { '' } elseif ($target) { 'No blockable values (all protected or none found).' } else { [string](Get-QraBlockReason $Record $ConfigPath) }
    $signature = @(@($groups | ForEach-Object { $_.Name; $_.Values }) + @($leftOut | ForEach-Object { "$($_.Group) $($_.Value) $($_.Reason)" }) + $reason) -join "`n"
    [pscustomobject]@{ Groups = $groups; LeftOut = $leftOut; Reason = $reason; Signature = $signature }
}

# The model as the files, the record and the organization settings say now. Run it off the UI thread before every copy.
function Get-QraVerifiedBlockModel([string]$Incoming, [string]$Reports, [string]$ConfigPath, [string]$InputHash) {
    $current = Get-QraVerifiedDecision $Incoming $Reports @([pscustomobject]@{ record_complete = $true; input_sha256 = $InputHash; final_decision = 'Delete and block' })
    if ($current) { Get-QraBlockModel $current[$InputHash] $ConfigPath }
}

function Get-QraBlockHelpText {
    @('In Microsoft Defender, open Tenant Allow/Block Lists.'
        'Choose the tab for the group, then add a block entry.'
        'Paste one copied batch, at most 20 values, and submit it yourself.') -join "`n"
}

$script:QraBlockFunctions = 'Get-QraConfiguredDomain', 'Get-QraBlockTargetSet', 'Get-QraBlockEntrySet', 'Get-QraUrlEntryProblem', 'Format-QraLeftOutValue',
    'Get-QraBlockReason', 'Get-IncomingPackages', 'Get-DecisionInputHash', 'Read-DecisionMap', 'Get-IncomingFileKey', 'Get-IncomingPackageKey',
    'Get-QraVerifiedDecision', 'Get-QraBlockModel', 'Get-QraVerifiedBlockModel'
