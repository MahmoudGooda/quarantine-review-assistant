# Host response tools. Functions only: no tenant connection or write at load time.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions','',Scope='Function',Target='New-RpState|New-RpManifest',Justification='Creates in-memory response objects; no external state is changed.')]
param()
$script:RpRoot = $PSScriptRoot
$script:RpReportsDir = ''   # the host sets its Reports folder before any response file is read or written
function Get-RpDecision([string]$Label, [string]$Locale = 'en') {
    if ($Locale -notmatch '\A[a-z]{2}(?:-[A-Z]{2})?\z') { throw 'Invalid notice locale.' }
    if ($Label -eq 'Delete') { $Label = 'Delete (unwanted, no block)' }
    # Historical authenticated-release label uses the same confirmed-message workflow.
    if ($Label -in 'Release this confirmed message','Release this confirmed message only') { $Label = 'Release (false positive, submitted to Microsoft)' }
    $data = [IO.File]::ReadAllText((Join-Path $script:RpRoot "locales/$Locale.json")) | ConvertFrom-Json
    if ([string]$data.direction -cnotin 'ltr','rtl') { throw "Notice locale '$Locale' has no text direction. Set `"direction`" to ltr or rtl in locales/$Locale.json." }
    $item = $data.decisions.PSObject.Properties[$Label]
    if (-not $item) { throw 'This decision is not supported. Review the message again.' }
    [pscustomobject]@{ Label=$Label; Notice=[string]$item.Value.Notice; Steps=@($item.Value.Steps); Direction=[string]$data.direction }
}
function Get-RpDigest([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() }
function Get-RpFolder([string]$RecordPath) {
    # Responses is the sibling of the configured Reports folder, never inside it: Reports is the Sandbox's only writable mapping.
    if (-not $script:RpReportsDir) { throw 'The Reports folder is not configured.' }
    $reports = [IO.Path]::GetFullPath($script:RpReportsDir).TrimEnd('\')
    $responses = Join-Path (Split-Path -Parent $reports) 'Responses'
    if (($responses + '\').StartsWith($reports + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'The response folder would be inside Reports, which the Sandbox can write to.' }
    Join-Path $responses ([IO.Path]::GetFileNameWithoutExtension($RecordPath))
}
function New-RpState([string]$RecordPath) {
    $record=[IO.File]::ReadAllText($RecordPath)|ConvertFrom-Json -ErrorAction Stop
    [pscustomobject]@{ RecordDigest=(Get-RpDigest $RecordPath); DecisionLabel=[string]$record.final_decision; Checklist=@((Get-RpDecision $record.final_decision).Steps); Steps=@{}; UpdatedUtc=''; Stale=$false }
}
function Read-RpState([string]$RecordPath) {
    $state = New-RpState $RecordPath
    $path = Join-Path (Get-RpFolder $RecordPath) 'progress.json'
    if (Test-Path -LiteralPath $path) {
        try {
            $saved = [IO.File]::ReadAllText($path) | ConvertFrom-Json -ErrorAction Stop
            $state.Stale = $saved.RecordDigest -cne $state.RecordDigest
            if (-not $state.Stale) {
                foreach ($p in $saved.Steps.PSObject.Properties) { $state.Steps[$p.Name] = ($p.Value -eq $true) }
                $state.UpdatedUtc = [string]$saved.UpdatedUtc
            }
        } catch { $state.Stale = $true }
    }
    $state
}
function Save-RpState([string]$RecordPath, $State) {
    if ($State.RecordDigest -cne (Get-RpDigest $RecordPath)) { throw 'The decision changed. Reopen the response step.' }
    $folder = Get-RpFolder $RecordPath
    [void][IO.Directory]::CreateDirectory($folder)
    $State.UpdatedUtc = [DateTime]::UtcNow.ToString('o')
    $State.Stale = $false
    $path = Join-Path $folder 'progress.json'
    [IO.File]::WriteAllText($path, ($State | ConvertTo-Json -Depth 8), (New-Object Text.UTF8Encoding($false)))
    $path
}
# PowerShell also ends a single-quoted string at U+2018, U+2019, U+201A and U+201B, so use its own escaper.
function ConvertTo-RpLiteral([string]$Value) { "'" + [Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent($Value) + "'" }
function Get-RpTextDigest([string]$Text) {
    $sha=[Security.Cryptography.SHA256]::Create()
    try { ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)))).Replace('-','').ToLowerInvariant() } finally { $sha.Dispose() }
}
function Get-RpOutboundWarning {
    'Warning: a sender or sender-domain block also rejects outbound mail to it; the whole message fails for all recipients, even if only one recipient is blocked.'
}
function Get-RpDomainOption($Verified) {
    if ($Verified.Record.final_decision -ne 'Delete and block') { return }
    $options = @()
    if ($Verified.Targets.sender_domain) { $options += [pscustomobject]@{Type='Sender';Value=[string]$Verified.Targets.sender_domain} }
    foreach($value in @($Verified.Targets.domains | Where-Object { $_ })) { $options += [pscustomobject]@{Type='Url';Value=[string]$value} }
    foreach($option in $options) {
        $effect = if ($option.Type -eq 'Sender') { 'Sender domain: blocks all mail from any address at this domain, and outbound mail to it' } else { 'Link domain: blocks every URL on this host and its paths' }
        [pscustomobject]@{Type=$option.Type;Value=$option.Value;Key=($option.Type+':'+$option.Value);Label=((Format-RpExcludedValue $option.Value)+' - '+$effect)}
    }
}
# How an excluded value is written down: one printable line, without credentials or mail addresses from links.
function Format-RpExcludedValue([string]$Value) {
    $text = $Value -replace '(?<=://)[^/?#]*@', '<credentials removed>@' -replace '\A(mailto:).+', '$1<address removed>'
    $text = [regex]::Replace($text, '[^\x20-\x7e]', [Text.RegularExpressions.MatchEvaluator] { param($m) '<U+{0:X4}>' -f [int][char]$m.Value })
    if ($text.Length -gt 300) { $text = $text.Substring(0, 300) + '...' }
    $text
}
# TABL URL syntax. Returns why a live URL cannot be listed, or '' when it can. Never rewrites it into something broader.
function Get-RpUrlProblem([string]$Url) {
    if ($Url -match '[^\x20-\x7e]') { return 'not printable ASCII' }
    if ($Url -match '["'']') { return 'contains a quote' }
    if ($Url -notmatch '\Ahttps?://') { return 'only http and https URLs can be listed' }
    if ($Url.Contains(' ')) { return 'contains a space' }
    if ($Url -notmatch '\Ahttps?://([^/?#]*)([^#]*)') { return 'not a URL' }
    $authority = $Matches[1]; $rest = $Matches[2]
    if ($authority.Contains('@')) { return 'contains credentials' }
    if ($authority -match ':[0-9]*\z') { return 'includes a port' }
    if (($authority + $rest) -match '[*~]') { return 'contains a wildcard character (* or ~)' }
    if ($authority -notmatch '\A([a-z0-9._-]+|\[[0-9a-f:.]+\])\z') { return 'the host is not a plain host name' }
    if (($authority + $rest).Length -gt 250) { return 'longer than 250 characters without the protocol' }
    ''
}
function Get-RpExcludedText($Manifest) {
    @($Manifest.Excluded | ForEach-Object {
        $list = switch ($_.Type) { Sender { 'Sender' } Url { 'URL' } FileHash { 'File hash' } }
        "$list`: $($_.Value) - $($_.Reason)"
    }) -join "`r`n"
}
function New-RpManifest($Verified, [string[]]$DomainChoices = @()) {
    if (-not $Verified.RecordPath -or -not $Verified.RecordDigest) { throw 'A verified decision record is required.' }
    $id=[IO.Path]::GetFileNameWithoutExtension($Verified.RecordPath)
    if ($id -notmatch '\ADecision-[a-zA-Z0-9-]+\z') { throw 'Invalid decision file name.' }
    $entries=New-Object System.Collections.Generic.List[object]
    $excluded=New-Object System.Collections.Generic.List[object]
    $exclude = {
        param($type,[string]$value,[string]$reason)
        $shown=Format-RpExcludedValue $value
        if (-not @($excluded | Where-Object { $_.Type -eq $type -and $_.Value -ceq $shown }).Count) {
            $excluded.Add([pscustomobject]@{Type=$type;Value=$shown;Reason=$reason})
        }
    }
    $add = {
        param($type,[string]$value)
        if (-not $value) { return }
        $reason = if ($value -match '\[redacted\]') { 'contains redacted text' }
            elseif ($value -match '[^\x20-\x7e]') { 'not printable ASCII' }
            elseif ($value -match '[*~]') { 'contains a wildcard character (* or ~)' }
            elseif ($type -eq 'Url' -and $value.Length -gt 250) { 'longer than 250 characters without the protocol' }
        if ($reason) { & $exclude $type $value $reason; return }
        if (-not @($entries | Where-Object { $_.Type -eq $type -and $_.Value -ceq $value }).Count) {
            $entries.Add([pscustomobject]@{Type=$type;Value=$value})
        }
    }
    if ($Verified.Record.final_decision -eq 'Delete and block') {
        $io=$Verified.Targets
        if ($io.sender) {
            if (([string]$io.sender).Contains('@')) { & $add 'Sender' ([string]$io.sender) }
            else { & $exclude 'Sender' ([string]$io.sender) 'not an email address' }
        }
        foreach($url in @($io.urls)) {
            if (-not $url) { continue }
            $live=[string]$url -replace '^hxxp','http' -replace '\[\.\]','.'
            $problem=Get-RpUrlProblem $live
            if ($problem) { & $exclude 'Url' ([string]$url) $problem; continue }
            # Keep the stored path literally; URI normalization would change case/escaping.
            if ($live -match '\Ahttps?://([^/?#]+)([^#]*)') { & $add 'Url' ($Matches[1].ToLowerInvariant()+$Matches[2]) }
        }
        foreach($hash in @($io.sha256)) {
            $value=([string]$hash).Split(' ')[0]
            if (-not $value) { continue }
            if ($value -match '\A[0-9a-fA-F]{64}\z') { & $add 'FileHash' $value.ToLowerInvariant() }
            else { & $exclude 'FileHash' $value 'not a SHA256 hash' }
        }
        # A choice names the list type as well as the value, so choosing one kind of block never adds the other.
        $options=@(Get-RpDomainOption $Verified)
        foreach($choice in $DomainChoices) {
            $selectedOptions=@($options | Where-Object { $_.Key -ceq $choice })
            if (-not $selectedOptions.Count) { throw 'Domain choice is not in this verified target set.' }
            foreach($option in $selectedOptions) { & $add $option.Type $option.Value }
        }
    }
    $m=[ordered]@{Schema=1;DecisionId=$id;DecisionLabel=[string]$Verified.Record.final_decision;RecordDigest=[string]$Verified.RecordDigest;
        ExpiryDays=30;Notes=($id+'; '+[string]$Verified.Record.final_decision);DomainChoices=@($DomainChoices);Entries=@($entries.ToArray());Excluded=@($excluded.ToArray())}
    $digest=Get-RpTextDigest ($m|ConvertTo-Json -Depth 8 -Compress)
    $m.ManifestDigest=$digest
    [pscustomobject]$m
}
function Get-RpPortalSection($Manifest, [ValidateSet('Sender','Url','FileHash')][string]$Type) {
    $tab=switch($Type){Sender {'Domains & addresses'} Url {'URLs'} FileHash {'Files'}}
    $field=switch($Type){Sender {'Domains & addresses'} Url {'Add URLs with wildcards'} FileHash {'Add file hashes'}}
    $url=switch($Type){Sender {'https://learn.microsoft.com/en-us/defender-office-365/tenant-allow-block-list-email-spoof-configure'} Url {'https://learn.microsoft.com/en-us/defender-office-365/tenant-allow-block-list-urls-configure'} FileHash {'https://learn.microsoft.com/en-us/defender-office-365/tenant-allow-block-list-files-configure'}}
    $lines=@("$tab - block entries",'')
    if($Type -eq 'Sender'){$lines+=(Get-RpOutboundWarning);$lines+=''}
    $lines+=@('1. Open Microsoft Defender on the host at security.microsoft.com.',
        '2. Open Email & collaboration.', '3. Open Policies & rules.', '4. Open Threat policies.',
        '5. Under Rules, open Tenant Allow/Block Lists.', "6. Select $tab.",
        '7. Select Add.', '8. Select Block.',
        "9. Paste one value below into $field (repeat these steps for each value).",
        '10. Set Remove block entry after to 30 days.', "11. Paste this into Optional note: $($Manifest.Notes)",
        '12. Select Add.', '13. Confirm the exact value appears with Action Block and the expected removal date.',
        'To undo: select only the row you created, check its value and note, and select Delete. Do not remove a pre-existing row.',
        "Learn: $url",'', 'Values:')
    $values=@($Manifest.Entries | Where-Object Type -eq $Type | ForEach-Object {$_.Value})
    $lines+=if($values.Count){$values}else{'(none)'}
    $skipped=@($Manifest.Excluded | Where-Object Type -eq $Type)
    if($skipped.Count){
        $lines+=@('','Excluded from this pack (not blocked; do not paste these or add a broader entry in their place):')
        $lines+=@($skipped | ForEach-Object {"$($_.Value) - $($_.Reason)"})
    }
    $lines -join "`r`n"
}
function Save-RpPack($Verified, $Manifest) {
    if ((Get-RpDigest $Verified.RecordPath) -cne $Verified.RecordDigest -or $Manifest.RecordDigest -cne $Verified.RecordDigest) { throw 'The decision changed. Reopen the response step.' }
    if (-not @($Manifest.Entries).Count) { throw 'No block entries to save.' }
    # A fresh directory preserves earlier execution journals and never overwrites a reviewed script.
    $folder=Join-Path (Get-RpFolder $Verified.RecordPath) ('block-'+[DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss')+'-'+[guid]::NewGuid().ToString('N').Substring(0,8))
    [void][IO.Directory]::CreateDirectory($folder)
    $scriptPath=Join-Path $folder 'block.ps1';$portalPath=Join-Path $folder 'portal-steps.txt';$manifestPath=Join-Path $folder 'manifest.json'
    $calls=@(foreach($e in $Manifest.Entries){
        $value=ConvertTo-RpLiteral $e.Value
        "    @{ Type='$($e.Type)'; Value=$value; Create={ New-TenantAllowBlockListItems -ListType $($e.Type) -Block -Entries $value -ExpirationDate `$expires -Notes `$note -ErrorAction Stop } }"
    }) -join ",`r`n"
    $template=[IO.File]::ReadAllText((Join-Path $script:RpRoot 'BlockScript.template.txt'))
    $text=$template.Replace('@@ID@@',$Manifest.DecisionId).Replace('@@RECORD@@',$Manifest.RecordDigest).Replace('@@MANIFEST@@',$Manifest.ManifestDigest).Replace('@@NOTE@@',(ConvertTo-RpLiteral $Manifest.Notes)).Replace('@@ENTRIES@@',$calls)
    [IO.File]::WriteAllText($scriptPath,($text -replace '\r?\n',"`r`n"),(New-Object Text.UTF8Encoding($true)))
    $portal=(@('Sender','Url','FileHash')|ForEach-Object {Get-RpPortalSection $Manifest $_}) -join "`r`n`r`n"
    [IO.File]::WriteAllText($portalPath,$portal,(New-Object Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText($manifestPath,($Manifest|ConvertTo-Json -Depth 8),(New-Object Text.UTF8Encoding($false)))
    # Fixed pointer is data only; the UI recomputes validity from the current record.
    [IO.File]::WriteAllText((Join-Path (Get-RpFolder $Verified.RecordPath) 'latest-block.json'),(@{RecordDigest=$Manifest.RecordDigest;Folder=$folder;ManifestDigest=$Manifest.ManifestDigest;ScriptDigest=(Get-RpDigest $scriptPath);PortalDigest=(Get-RpDigest $portalPath)}|ConvertTo-Json),(New-Object Text.UTF8Encoding($false)))
    [pscustomobject]@{Script=$scriptPath;Portal=$portalPath;Manifest=$manifestPath;Folder=$folder}
}
function Test-RpPackStale([string]$RecordPath, $Verified=$null) {
    $folder=Get-RpFolder $RecordPath
    $path=Join-Path $folder 'latest-block.json'
    if(-not (Test-Path -LiteralPath $path)){return [pscustomobject]@{Exists=$false;Stale=$false}}
    $stale=$true;$packFolder=''
    try {
        $saved=[IO.File]::ReadAllText($path)|ConvertFrom-Json -ErrorAction Stop
        $root=[IO.Path]::GetFullPath($folder).TrimEnd('\')+'\'
        $pack=[IO.Path]::GetFullPath([string]$saved.Folder)
        if(-not $pack.StartsWith($root,[StringComparison]::OrdinalIgnoreCase)){throw 'Invalid saved pack path.'}
        $packFolder=$pack
        $manifest=[IO.File]::ReadAllText((Join-Path $pack 'manifest.json'))|ConvertFrom-Json -ErrorAction Stop
        $digest=Get-RpTextDigest (($manifest|Select-Object * -ExcludeProperty ManifestDigest)|ConvertTo-Json -Depth 8 -Compress)
        $stale=($saved.RecordDigest -cne (Get-RpDigest $RecordPath) -or $digest -cne $saved.ManifestDigest -or $manifest.ManifestDigest -cne $digest -or
            $saved.ScriptDigest -cne (Get-RpDigest (Join-Path $pack 'block.ps1')) -or $saved.PortalDigest -cne (Get-RpDigest (Join-Path $pack 'portal-steps.txt')))
        if($Verified){$current=New-RpManifest $Verified @($manifest.DomainChoices);$stale=$stale -or $current.ManifestDigest -cne $digest}
    } catch { $stale=$true }
    [pscustomobject]@{Exists=$true;Stale=$stale;Folder=$packFolder}
}
