# Host response tools. Functions only: no tenant connection or write at load time.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions','',Scope='Function',Target='New-RpState|New-RpManifest',Justification='Creates in-memory response objects; no external state is changed.')]
param()
$script:RpRoot = $PSScriptRoot
function Get-RpDecision([string]$Label, [string]$Locale = 'en') {
    if ($Locale -notmatch '\A[a-z]{2}(?:-[A-Z]{2})?\z') { throw 'Invalid notice locale.' }
    if ($Label -eq 'Delete') { $Label = 'Delete (unwanted, no block)' }
    # Historical authenticated-release label uses the same confirmed-message workflow.
    if ($Label -in 'Release this confirmed message','Release this confirmed message only') { $Label = 'Release (false positive, submitted to Microsoft)' }
    $data = [IO.File]::ReadAllText((Join-Path $script:RpRoot "locales/$Locale.json")) | ConvertFrom-Json
    $item = $data.decisions.PSObject.Properties[$Label]
    if (-not $item) { throw 'This decision is not supported. Review the message again.' }
    [pscustomobject]@{ Label=$Label; Notice=[string]$item.Value.Notice; Steps=@($item.Value.Steps); Direction=[string]$data.direction }
}
function Get-RpDigest([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() }
function Get-RpFolder([string]$RecordPath) {
    Join-Path (Join-Path (Split-Path -Parent $RecordPath) 'Responses') ([IO.Path]::GetFileNameWithoutExtension($RecordPath))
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
function ConvertTo-RpLiteral([string]$Value) { "'" + $Value.Replace("'", "''") + "'" }
function Get-RpTextDigest([string]$Text) {
    $sha=[Security.Cryptography.SHA256]::Create()
    try { ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)))).Replace('-','').ToLowerInvariant() } finally { $sha.Dispose() }
}
function Get-RpOutboundWarning {
    'Warning: a sender or domain block also rejects outbound mail to it; the whole message fails for all recipients, even if only one recipient is blocked.'
}
function Get-RpDomainOption($Verified) {
    if ($Verified.Record.final_decision -ne 'Delete and block') { return }
    if ($Verified.Targets.sender_domain) { [pscustomobject]@{Type='Sender';Value=[string]$Verified.Targets.sender_domain} }
    foreach($value in @($Verified.Targets.domains | Where-Object { $_ })) { [pscustomobject]@{Type='Url';Value=[string]$value} }
}
function New-RpManifest($Verified, [string[]]$DomainChoices = @()) {
    if (-not $Verified.RecordPath -or -not $Verified.RecordDigest) { throw 'A verified decision record is required.' }
    $id=[IO.Path]::GetFileNameWithoutExtension($Verified.RecordPath)
    if ($id -notmatch '\ADecision-[a-zA-Z0-9-]+\z') { throw 'Invalid decision file name.' }
    $entries=New-Object System.Collections.Generic.List[object]
    $add = {
        param($type,[string]$value)
        if (-not $value -or $value -match '[\r\n\x00-\x1f*~]' -or $value -match '\[redacted\]') { return }
        if (-not @($entries | Where-Object { $_.Type -eq $type -and $_.Value -ceq $value }).Count) {
            $entries.Add([pscustomobject]@{Type=$type;Value=$value})
        }
    }
    if ($Verified.Record.final_decision -eq 'Delete and block') {
        $io=$Verified.Targets
        if ($io.sender -and ([string]$io.sender).Contains('@')) { & $add 'Sender' ([string]$io.sender) }
        foreach($url in @($io.urls)) {
            $live=[string]$url -replace '^hxxp','http' -replace '\[\.\]','.'
            # Keep the stored path literally; URI normalization would change case/escaping.
            if ($live -match '\Ahttps?://([^/?#]+)([^#]*)(?:#.*)?\z' -and -not $Matches[1].Contains('@')) {
                & $add 'Url' ($Matches[1].ToLowerInvariant()+$Matches[2])
            }
        }
        foreach($hash in @($io.sha256)) {
            $value=([string]$hash).Split(' ')[0]
            if ($value -match '\A[0-9a-fA-F]{64}\z') { & $add 'FileHash' $value.ToLowerInvariant() }
        }
        $options=@(Get-RpDomainOption $Verified)
        foreach($choice in $DomainChoices) {
            $selectedOptions=@($options | Where-Object { $_.Value -ceq $choice -and $_.Value -notmatch '[*~]' })
            if (-not $selectedOptions.Count) { throw 'Domain choice is not in this verified target set.' }
            foreach($option in $selectedOptions) { & $add $option.Type $option.Value }
        }
    }
    $m=[ordered]@{Schema=1;DecisionId=$id;DecisionLabel=[string]$Verified.Record.final_decision;RecordDigest=[string]$Verified.RecordDigest;
        ExpiryDays=30;Notes=($id+'; '+[string]$Verified.Record.final_decision);DomainChoices=@($DomainChoices);Entries=@($entries.ToArray())}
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
    $lines+=@($Manifest.Entries | Where-Object Type -eq $Type | ForEach-Object {$_.Value})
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
