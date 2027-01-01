# Pure inbox state model and State\inbox.json persistence for the host launcher.
# No window, no Exchange call, no network. Windows PowerShell 5.1 and PowerShell 7. ASCII only.

$script:QraInboxVerdicts = @('problems', 'look_closer', 'no_flags')

function Get-QraIdentityHash([string]$Identity) {
    if ([string]::IsNullOrWhiteSpace($Identity)) { return '' }
    Get-QraTextHash $Identity.Trim().ToLowerInvariant()
}

# SHA-256 of a Message-ID without spaces and angle brackets. The ID stays in memory; only this hash is saved.
function Get-QraMessageIdHash([string]$MessageId) {
    $id = $MessageId -replace '[\s<>]', ''
    if ($id) { Get-QraTextHash $id } else { '' }
}

# What the Review window records for automatic linking. Nothing for several senders or a cut Message-ID.
function Get-QraReviewMessageIdHash($Message) {
    $id = [string]$Message.headers.'Message-ID'
    $from = [string]$Message.headers.From -replace '"(?:\\.|[^"\\])*"', '' -replace '\([^()]*\)', ''
    if ($Message.from_repeated -or $id.EndsWith('...[truncated]') -or $from.Split('@').Count -ne 2) { return '' }
    Get-QraMessageIdHash $id
}

function Get-QraTextHash([string]$Text) {
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash($bytes)
        ([System.BitConverter]::ToString($hash)).Replace('-', '').ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

function Format-QraInboxDate($Value, [switch]$DateOnly) {
    if ($null -eq $Value -or "$Value" -eq '') { return '' }
    try {
        $dt = [datetime]$Value
        if ($dt.Kind -eq [System.DateTimeKind]::Utc) { $dt = $dt.ToLocalTime() }
        $fmt = if ($DateOnly) { 'dd-MM' } else { 'dd-MM HH:mm' }
        $dt.ToString($fmt, [System.Globalization.CultureInfo]::InvariantCulture)
    } catch {
        ''
    }
}

function Get-QraInboxHeaderChip([string]$Verdict) {
    switch ($Verdict) {
        'problems'     { return [pscustomobject]@{ Code = 'problems';     Symbol = 'X'; Label = 'Problems';        Tone = 'Danger' } }
        'look_closer'  { return [pscustomobject]@{ Code = 'look_closer';  Symbol = '!'; Label = 'Look closer';     Tone = 'Warning' } }
        'no_flags'     { return [pscustomobject]@{ Code = 'no_flags';     Symbol = '-'; Label = 'No header flags'; Tone = 'Neutral' } }
        'sandbox_only' { return [pscustomobject]@{ Code = 'sandbox_only'; Symbol = '';  Label = 'Sandbox only';    Tone = 'Neutral' } }
        default        { return [pscustomobject]@{ Code = 'not_checked';  Symbol = '';  Label = 'Not checked';     Tone = 'Neutral' } }
    }
}

# One fixed priority decides what the bar shows.
function Get-QraBarState {
    param($Running, $Warning, $Result, $Sandbox)
    foreach ($pair in @(@('Running', $Running), @('Warning', $Warning), @('Result', $Result), @('Sandbox', $Sandbox))) {
        if ($pair[1] -and $pair[1].Text) {
            return [pscustomobject]@{ Kind = $pair[0]; Text = [string]$pair[1].Text; Actions = @($pair[1].Actions | Where-Object { $_ }) }
        }
    }
    [pscustomobject]@{ Kind = 'None'; Text = ''; Actions = @() }
}

function Read-QraInboxState {
    param([Parameter(Mandatory)][string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return @()
    }
    try {
        $raw = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
        if ([string]::IsNullOrWhiteSpace($raw)) { return @() }
        $doc = $raw | ConvertFrom-Json -ErrorAction Stop
        if ($null -eq $doc -or $doc -isnot [pscustomobject]) { return @() }
        if (-not $doc.PSObject.Properties['items'] -or $doc.items -is [string]) { return @() }
        $list = New-Object System.Collections.Generic.List[object]
        foreach ($item in @($doc.items)) {
            if ($null -eq $item -or $item -isnot [pscustomobject]) { continue }
            $idHash = ([string]$item.identity_hash).ToLowerInvariant()
            $sha = ([string]$item.sha256).ToLowerInvariant()
            $verdict = [string]$item.header_verdict
            $fileName = [string]$item.file_name
            $idOk = (-not $idHash) -or ($idHash -cmatch '\A[0-9a-f]{64}\z')
            $shaOk = (-not $sha) -or ($sha -cmatch '\A[0-9a-f]{64}\z')
            $vOk = (-not $verdict) -or (@('problems','look_closer','no_flags') -ccontains $verdict)
            if (-not $idOk -or -not $shaOk -or -not $vOk) { continue }
            if (-not $idHash -and -not $sha) { continue }
            $entry = [pscustomobject]@{
                identity_hash  = $idHash
                file_name      = $fileName
                sha256         = $sha
                header_verdict = $verdict
            }
            $replaced = @($item.replaced | Where-Object { [string]$_ -cmatch '\A[0-9a-f]{64}\z' })
            if ($replaced.Count) { $entry | Add-Member -NotePropertyName replaced -NotePropertyValue $replaced }
            if ($item.linked -is [bool] -and $item.linked) { $entry | Add-Member -NotePropertyName linked -NotePropertyValue $true }
            $list.Add($entry)
        }
        $list.ToArray()
    } catch {
        @()
    }
}

function Write-QraInboxState {
    param(
        [Parameter(Mandatory)][string]$Path,
        [object[]]$Entries = @()
    )
    if ([string]::IsNullOrWhiteSpace($Path) -or $Path.Trim() -match '^(?i)(?:\$?true|\$?false)\z' -or $Path -match '[\x00-\x1F"<>|*?]') {
        throw "Invalid inbox state path: '$Path'."
    }
    $clean = New-Object System.Collections.Generic.List[object]
    foreach ($item in @($Entries)) {
        if ($null -eq $item) { continue }
        $idHash = ([string]$item.identity_hash).ToLowerInvariant()
        $sha = ([string]$item.sha256).ToLowerInvariant()
        $verdict = [string]$item.header_verdict
        $fileName = if ($item.file_name) { [System.IO.Path]::GetFileName([string]$item.file_name) } else { '' }
        if ($idHash -and $idHash -cnotmatch '\A[0-9a-f]{64}\z') { continue }
        if ($sha -and $sha -cnotmatch '\A[0-9a-f]{64}\z') { continue }
        if ($verdict -and ($script:QraInboxVerdicts -cnotcontains $verdict)) { $verdict = '' }
        if (-not $idHash -and -not $sha) { continue }
        if (-not $idHash) {
            $clean.Add([pscustomobject]@{ sha256 = $sha })
            continue
        }
        # Allow-list fields strictly: no subjects, senders, recipients, or raw header text on disk.
        $entry = [pscustomobject][ordered]@{
            identity_hash  = $idHash
            file_name      = $fileName
            sha256         = $sha
            header_verdict = $verdict
        }
        # Hashes of files that Download again superseded.
        $replaced = @($item.replaced | Where-Object { [string]$_ -cmatch '\A[0-9a-f]{64}\z' })
        if ($replaced.Count) { $entry | Add-Member -NotePropertyName replaced -NotePropertyValue $replaced }
        # The file was added by hand and linked by its decision record.
        if ($item.linked -is [bool] -and $item.linked) { $entry | Add-Member -NotePropertyName linked -NotePropertyValue $true }
        $clean.Add($entry)
    }
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir -PathType Container)) {
        [void][System.IO.Directory]::CreateDirectory($dir)
    }
    $payload = [pscustomobject][ordered]@{
        version = 1
        items   = $clean.ToArray()
    } | ConvertTo-Json -Depth 4
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $tmp = $Path + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    try {
        [IO.File]::WriteAllText($tmp, $payload, $utf8NoBom)
        if ([IO.File]::Exists($Path)) { [IO.File]::Replace($tmp, $Path, [NullString]::Value) }
        else { [IO.File]::Move($tmp, $Path) }
    } finally { [IO.File]::Delete($tmp) }
}

function Get-QraInboxRowStatus {
    param(
        [string]$QueueStatus = '',
        [string]$Decision = '',
        [bool]$HeaderChecked = $false,
        [bool]$ExportOn = $true
    )
    if (-not $ExportOn) {
        if ($QueueStatus -eq 'Starting') { return 'Starting' }
        if ($QueueStatus -in @('Open', 'Ready', 'Analyzing', 'Waiting')) { return 'Open' }
        if ($QueueStatus -eq 'Closed') { return 'Not reviewed' }
        if ($HeaderChecked) { return 'Headers checked' }
        return 'New'
    }
    if ($Decision) { return 'Decided' }
    switch ($QueueStatus) {
        'Starting'  { return 'Starting' }
        'Analyzing' { return 'Analyzing' }
        'Waiting'   { return 'Waiting' }
        'Ready'     { return 'Ready' }
        'Open'      { return 'Open' }
        'Closed'    { return 'Not reviewed' }
    }
    if ($HeaderChecked) { return 'Headers checked' }
    'New'
}

function Format-QraMessageText([string]$Text) {
    [regex]::Replace($Text, '[\u061C\u200E\u200F\u202A-\u202E\u2066-\u206F]', {
        param($match)
        '[U+{0:X4}]' -f [int][char]$match.Value
    })
}

# Added files that can now be linked to a loaded request. The decision record is untrusted input: a link needs its
# Message-ID hash, sender and subject to match exactly one request and exactly one added file. Anything else: no link.
function Get-QraAutoLink {
    param([object[]]$Requests = @(), [object[]]$LocalFiles = @(), [hashtable]$Decisions = @{}, [object[]]$InboxState = @())
    $linkedRequests = @{}; $heldHashes = @{}; $heldNames = @{}
    foreach ($entry in @($InboxState | Where-Object { $_ })) {
        if ($entry.sha256 -or $entry.file_name) { $linkedRequests[[string]$entry.identity_hash] = $true }
        foreach ($hash in @($entry.sha256) + @($entry.replaced)) { if ($hash) { $heldHashes[[string]$hash] = $true } }
        if ($entry.file_name -and -not $entry.sha256) { $heldNames[[string]$entry.file_name] = $true }
    }
    # Sender and subject are compared as the host shows them.
    $textKey = {
        param($address, $subject)
        $from = (Format-QraMessageText $address).Trim(); $title = (Format-QraMessageText $subject).Trim()
        if ($from -and $title -and $from -notmatch '[,;\s]') { $from.ToLowerInvariant() + "`n" + $title }
    }
    $files = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
    foreach ($file in @($LocalFiles | Where-Object { $_ -and $_.Name -and $_.Name -ne 'PLACE_ZIP_HERE.txt' })) {
        $sha = ([string]$file.Sha256).ToLowerInvariant()
        if (-not $sha) { return }   # a second matching file may still be unread
        if ($heldHashes.ContainsKey($sha) -or $heldNames.ContainsKey([string]$file.Name) -or -not $Decisions.ContainsKey($sha)) { continue }
        $record = $Decisions[$sha]
        $id = $record.message_id_sha256
        if ($id -isnot [string] -or $id -cnotmatch '\A[0-9a-f]{64}\z' -or $record.sender -isnot [string] -or $record.subject -isnot [string]) { continue }
        $text = & $textKey $record.sender $record.subject
        if (-not $text) { continue }
        if (-not $files.ContainsKey($text)) { $files[$text] = New-Object System.Collections.Generic.List[object] }
        $files[$text].Add(@{ Id = $id; Name = [string]$file.Name; Sha = $sha })
    }
    if (-not $files.Count) { return }
    $found = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
    foreach ($request in @($Requests | Where-Object { $_ })) {
        $text = & $textKey $request.Sender $request.Subject
        if (-not $text -or -not $files.ContainsKey($text)) { continue }
        $key = (Get-QraMessageIdHash $request.MessageId) + "`n" + $text
        if (-not $found.ContainsKey($key)) { $found[$key] = New-Object System.Collections.Generic.List[object] }
        $found[$key].Add($request)
    }
    foreach ($text in $files.Keys) {
        foreach ($group in @($files[$text] | Group-Object { $_.Id })) {
            $key = $group.Name + "`n" + $text
            if ($group.Count -ne 1 -or -not $found.ContainsKey($key) -or $found[$key].Count -ne 1) { continue }
            $identity = [string]$found[$key][0].ExportIdentity
            $hash = Get-QraIdentityHash $identity
            if (-not $hash -or $linkedRequests.ContainsKey($hash)) { continue }
            [pscustomobject]@{ identity_hash = $hash; identity = $identity; file_name = $group.Group[0].Name; sha256 = $group.Group[0].Sha }
        }
    }
}

function Merge-QraInboxRow {
    param(
        [object[]]$Requests = @(),
        [object[]]$LocalFiles = @(),
        [hashtable]$Decisions = @{},
        [object[]]$InboxState = @(),
        [hashtable]$QueueState = @{},
        [bool]$ExportOn = $true,
        [string]$ConfigPath = '',
        [string[]]$ConfiguredDomains,
        [hashtable]$Transfer = @{}
    )
    if ($ConfigPath -and -not $PSBoundParameters.ContainsKey('ConfiguredDomains') -and (Get-Command Get-QraConfiguredDomain -ErrorAction SilentlyContinue)) {
        $ConfiguredDomains = @(Get-QraConfiguredDomain $ConfigPath)
    }
    $stateById = @{}
    foreach ($s in @($InboxState)) {
        if ($null -eq $s) { continue }
        if ($s.identity_hash) { $stateById[[string]$s.identity_hash.ToLowerInvariant()] = $s }
    }
    $localByName = @{}
    $localBySha = @{}
    $realLocals = New-Object System.Collections.Generic.List[object]
    foreach ($f in @($LocalFiles)) {
        if ($null -eq $f) { continue }
        $nm = [string]$f.Name
        if (-not $nm -or [string]::Equals($nm, 'PLACE_ZIP_HERE.txt', [StringComparison]::OrdinalIgnoreCase)) { continue }
        $realLocals.Add($f)
        $localByName[$nm.ToLowerInvariant()] = $f
        if ($f.Sha256) { $localBySha[([string]$f.Sha256).ToLowerInvariant()] = $f }
    }
    $superseded = @{}
    foreach ($entry in $stateById.Values) { foreach ($old in @($entry.replaced)) { if ($old) { $superseded[[string]$old] = $true } } }
    $matchedLocal = @{}
    $rows = New-Object System.Collections.Generic.List[object]

    foreach ($req in @($Requests)) {
        if ($null -eq $req) { continue }
        $id = [string]$req.ExportIdentity
        $idHash = Get-QraIdentityHash $id
        $stEntry = if ($idHash -and $stateById.ContainsKey($idHash)) { $stateById[$idHash] } else { $null }
        $sha = ''
        $fileName = ''
        if ($stEntry) {
            $sha = ([string]$stEntry.sha256).ToLowerInvariant()
            $fileName = [string]$stEntry.file_name
        }
        $localMatch = $null
        if ($sha -and $localBySha.ContainsKey($sha)) { $localMatch = $localBySha[$sha] }
        elseif ($fileName -and $localByName.ContainsKey($fileName.ToLowerInvariant())) {
            $candidate = $localByName[$fileName.ToLowerInvariant()]
            if ($candidate.Sha256 -and -not $sha) { $localMatch = $candidate }
            else { $fileName = '' }
        }
        if ($localMatch) {
            $matchedLocal[([string]$localMatch.Name).ToLowerInvariant()] = $true
            if (-not $sha -and $localMatch.Sha256) { $sha = ([string]$localMatch.Sha256).ToLowerInvariant() }
            $fileName = [string]$localMatch.Name
        }
        $decision = ''
        $decRec = $null
        if ($ExportOn -and $sha -and $Decisions -and $Decisions.ContainsKey($sha)) {
            $decRec = $Decisions[$sha]
            $decision = [string]$decRec.final_decision
        }
        $canBlock = ($decision -eq 'Delete and block')
        $blockReason = ''
        if ($canBlock -and $ConfigPath -and (Get-Command Get-QraBlockTargetSet -ErrorAction SilentlyContinue)) {
            $canBlock = [bool](Get-QraBlockTargetSet $decRec.iocs $ConfigPath -ConfiguredDomains $ConfiguredDomains)
            if (-not $canBlock -and (Get-Command Get-QraBlockReason -ErrorAction SilentlyContinue)) {
                $blockReason = [string](Get-QraBlockReason $decRec $ConfigPath -ConfiguredDomains $ConfiguredDomains)
            }
        }
        $verdict = if ($stEntry -and $stEntry.header_verdict) { [string]$stEntry.header_verdict } else { 'not_checked' }
        $qState = if ($id -and $QueueState -and $QueueState.ContainsKey($id)) { [string]$QueueState[$id] }
                  elseif ($fileName -and $QueueState -and $QueueState.ContainsKey($fileName)) { [string]$QueueState[$fileName] }
                  else { '' }
        $handled = $req.Status -in 'Released','Denied'
        $status = if ($handled) { $req.Status } else {
            Get-QraInboxRowStatus -QueueStatus $qState -Decision $decision -HeaderChecked ($verdict -in $script:QraInboxVerdicts) -ExportOn $ExportOn
        }
        # A linked file that is not queued or decided reads "Saved"; a running or failed download says so.
        if ($localMatch -and $status -in 'New', 'Headers checked') { $status = 'Saved' }
        $move = if ($idHash -and -not $handled) { $Transfer[$idHash] }
        if ($move) { $status = [string]$move.Status }
        $rows.Add([pscustomobject]@{
            Key          = if ($id) { $id } else { $fileName }
            Identity     = $id
            IdentityHash = $idHash
            FileName     = $fileName
            Sha256       = $sha
            IsLocal      = $false
            HasLocalPackage = [bool]$localMatch
            Linked       = [bool]$stEntry.linked
            Received     = $req.Received
            ReceivedText = Format-QraInboxDate $req.Received
            Expires      = $req.Expires
            ExpiresText  = Format-QraInboxDate $req.Expires -DateOnly
            Sender       = Format-QraMessageText $req.Sender
            Subject      = Format-QraMessageText $req.Subject
            Type         = Format-QraMessageText $req.QuarantineTypes
            Recipients   = @($req.Recipients | Where-Object { $_ })
            CopiesText  = if ($handled) { '' } else { [string]$req.CopiesText }
            HeaderChip   = Get-QraInboxHeaderChip $verdict
            Status       = $status
            Note         = [string]$move.Note
            Decision     = $decision
            CanCopyBlock = $canBlock
            BlockReason  = $blockReason
        })
    }

    foreach ($lf in $realLocals) {
        $nm = [string]$lf.Name
        if ($matchedLocal.ContainsKey($nm.ToLowerInvariant())) { continue }
        if ($lf.Sha256 -and $superseded.ContainsKey(([string]$lf.Sha256).ToLowerInvariant())) { continue }
        $sha = if ($lf.Sha256) { ([string]$lf.Sha256).ToLowerInvariant() } else { '' }
        $decision = ''
        $decRec = $null
        if ($ExportOn -and $sha -and $Decisions -and $Decisions.ContainsKey($sha)) {
            $decRec = $Decisions[$sha]
            $decision = [string]$decRec.final_decision
        }
        $canBlock = ($decision -eq 'Delete and block')
        $blockReason = ''
        if ($canBlock -and $ConfigPath -and (Get-Command Get-QraBlockTargetSet -ErrorAction SilentlyContinue)) {
            $canBlock = [bool](Get-QraBlockTargetSet $decRec.iocs $ConfigPath -ConfiguredDomains $ConfiguredDomains)
            if (-not $canBlock -and (Get-Command Get-QraBlockReason -ErrorAction SilentlyContinue)) {
                $blockReason = [string](Get-QraBlockReason $decRec $ConfigPath -ConfiguredDomains $ConfiguredDomains)
            }
        }
        $qState = if ($QueueState -and $QueueState.ContainsKey($nm)) { [string]$QueueState[$nm] } else { '' }
        $status = Get-QraInboxRowStatus -QueueStatus $qState -Decision $decision -HeaderChecked $false -ExportOn $ExportOn
        $rows.Add([pscustomobject]@{
            Key          = "local:$nm"
            Identity     = ''
            IdentityHash = ''
            FileName     = $nm
            Sha256       = $sha
            IsLocal      = $true
            HasLocalPackage = $true
            Received     = $lf.LastWriteTime
            ReceivedText = Format-QraInboxDate $lf.LastWriteTime
            Expires      = $null
            ExpiresText  = ''
            Sender       = if ($decRec.sender -is [string]) { Format-QraMessageText $decRec.sender } else { '' }
            Subject      = if ($decRec.subject -is [string] -and $decRec.subject) { Format-QraMessageText $decRec.subject } else { Format-QraMessageText $nm }
            Type         = 'Added file'
            Recipients   = @()
            CopiesText  = ''
            HeaderChip   = Get-QraInboxHeaderChip 'sandbox_only'
            Status       = $status
            Decision     = $decision
            CanCopyBlock = $canBlock
            BlockReason  = $blockReason
        })
    }
    $rows.ToArray()
}

function Measure-QraWordCount([string]$Text) {
    if ([string]::IsNullOrWhiteSpace($Text)) { return 0 }
    @($Text -split '\s+' | Where-Object { $_ -match '[A-Za-z0-9]' }).Count
}

function Format-QraShortReason([string]$Text, [int]$MaxWords = 20) {
    if ([string]::IsNullOrWhiteSpace($Text)) { return [pscustomobject]@{ Text = ''; Full = '' } }
    if ((Measure-QraWordCount $Text) -le $MaxWords) { return [pscustomobject]@{ Text = $Text; Full = '' } }
    [pscustomobject]@{ Text = 'No block entries available for this message.'; Full = $Text }
}

function Get-QraQueueableSelection {
    param(
        [object[]]$SelectedRows = @(),
        [bool]$CanExport = $true
    )
    $inSandboxStatuses = @('Starting', 'Waiting', 'Analyzing', 'Ready', 'Open')
    $queueable = New-Object System.Collections.Generic.List[object]
    $alreadyQueued = New-Object System.Collections.Generic.List[object]
    $alreadyDecided = New-Object System.Collections.Generic.List[object]
    $cannotExport = New-Object System.Collections.Generic.List[object]
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($row in @($SelectedRows | Where-Object { $_ })) {
        $key = [string]$row.Key
        if ($key -and -not $seen.Add($key)) { continue }
        if ($inSandboxStatuses -contains [string]$row.Status) { $alreadyQueued.Add($row); continue }
        if ([string]$row.Status -in 'Decided','Released','Denied') { $alreadyDecided.Add($row); continue }
        if (-not $row.IsLocal -and -not $row.HasLocalPackage -and -not $CanExport) { $cannotExport.Add($row); continue }
        $queueable.Add($row)
    }
    [pscustomobject]@{
        Queueable      = $queueable.ToArray()
        AlreadyQueued  = $alreadyQueued.ToArray()
        AlreadyDecided = $alreadyDecided.ToArray()
        CannotExport   = $cannotExport.ToArray()
    }
}

function Get-QraInboxViewState {
    param(
        [bool]$SignedIn = $false,
        [bool]$ModuleInstalled = $true,
        $Capabilities = $null,
        [string]$Phase = 'Ready',
        [bool]$SetupBlocking = $false,
        [bool]$SandboxRunning = $false,
        [bool]$ExportOn = $true,
        [object[]]$Rows = @(),
        [string[]]$SelectedKeys = @(),
        [int]$Days = 16,
        [int]$RawPending = 0
    )
    $caps = if ($Capabilities) { $Capabilities } else {
        [pscustomobject]@{ List = $SignedIn; Header = $SignedIn; Export = $SignedIn; AcceptedDomains = $SignedIn }
    }
    $spanDays = if ($Days -eq 0) { 16 } else { [Math]::Min(30, [Math]::Max(1, $Days)) }
    $dayWord = if ($spanDays -eq 1) { 'day' } else { 'days' }
    $rowList = @($Rows | Where-Object { $_ })
    $selected = @($rowList | Where-Object { $SelectedKeys -contains $_.Key })
    $primary = ''
    $secondary = New-Object System.Collections.Generic.List[string]
    $details = New-Object System.Collections.Generic.List[string]
    $heading = ''
    $detailTip = ''
    $hideHeaderSignIn = $false
    $headerCheckEnabled = [bool]($SignedIn -and ($Phase -ne 'SessionExpired') -and $ModuleInstalled -and $caps.Header)
    $localEnabled = $true
    $showColumns = ($rowList.Count -gt 0)
    $queueableKeys = @()
    $noList = [bool]($SignedIn -and -not $caps.List)
    $capNotice = if ($RawPending -ge 1000) { 'Showing the first 1000 requests.' } else { '' }
    $localSelected = ($selected.Count -eq 1 -and $selected[0].IsLocal) -or ($selected.Count -gt 1 -and @($selected | Where-Object { -not $_.IsLocal }).Count -eq 0)
    if ($localSelected -and $Phase -in @('SigningIn', 'SignInFailed', 'SessionExpired')) { $hideHeaderSignIn = $true }

    if ($Phase -eq 'Loading' -and $rowList.Count -eq 0) {
        $details.Add('Checking quarantine for release requests...')
    } elseif (-not $localSelected -and $Phase -eq 'ListFailed' -and $rowList.Count -eq 0) {
        $details.Add('No messages to show.')
    } elseif (-not $localSelected -and $Phase -eq 'SessionExpired' -and -not ($selected.Count -eq 1 -and $selected[0].HasLocalPackage)) {
        $hideHeaderSignIn = $true
        $details.Add($(if ($selected.Count) { 'Sign in to download this message.' } else { 'Sign in to see release requests.' }))
    } elseif (-not $localSelected -and $Phase -eq 'SigningIn') {
        $hideHeaderSignIn = $true
        $details.Add('Complete sign-in in the Microsoft window.')
        if ($rowList.Count -eq 0) { $showColumns = $false }
    } elseif (-not $localSelected -and $Phase -eq 'SignInFailed') {
        $details.Add('Sign in to see release requests.')
        if ($rowList.Count -eq 0) { $hideHeaderSignIn = $true; $secondary.Add('Add files'); $showColumns = $false }
    } elseif ($selected.Count -gt 1) {
        $canExport = [bool]($SignedIn -and $caps.Export -and $Phase -ne 'SessionExpired')
        $split = Get-QraQueueableSelection -SelectedRows $selected -CanExport $canExport
        $queueableKeys = @($split.Queueable | ForEach-Object { [string]$_.Key })
        $heading = '{0} messages selected' -f $selected.Count
        if ($split.Queueable.Count -gt 0) {
            $primary = 'Analyze in Sandbox'
            if ($noList) {
                $secondary.Add('Open Defender quarantine')
                $secondary.Add('Add files')
            }
            if ($split.Queueable.Count -eq $selected.Count) {
                $details.Add($(if ($SandboxRunning) { 'Adds them to the open Sandbox queue.' } else { 'Selected messages open in one Sandbox.' }))
            } else {
                $qCount = $split.Queueable.Count
                $qWord = if ($qCount -eq 1) { 'message' } else { 'messages' }
                $details.Add($(if ($SandboxRunning) { "Adds $qCount $qWord to the open Sandbox queue." } else { "Opens $qCount $qWord in one Sandbox." }))
                $skipParts = New-Object System.Collections.Generic.List[string]
                if ($split.AlreadyQueued.Count -gt 0) { $skipParts.Add(('{0} already in Sandbox' -f $split.AlreadyQueued.Count)) }
                if ($split.AlreadyDecided.Count -gt 0) { $skipParts.Add(('{0} already decided' -f $split.AlreadyDecided.Count)) }
                if ($split.CannotExport.Count -gt 0) {
                    $skipParts.Add(('{0} cannot download here' -f $split.CannotExport.Count))
                }
                if ($skipParts.Count -gt 0) { $details.Add(($skipParts -join ', ') + ': skipped.') }
            }
        } elseif ($split.CannotExport.Count -gt 0) {
            $primary = 'Open Defender quarantine'
            $secondary.Add('Add files')
            $details.Add('Your role cannot download here. Download it in Defender, then choose Add files.')
        } else {
            if ($noList) {
                $secondary.Add('Open Defender quarantine')
                $secondary.Add('Add files')
            }
            if ($split.AlreadyQueued.Count -gt 0 -and $split.AlreadyDecided.Count -gt 0) {
                $details.Add('Selected messages are already in the Sandbox or decided.')
            } elseif ($split.AlreadyQueued.Count -gt 0) {
                $details.Add('Selected messages are already in the Sandbox.')
            } else {
                $details.Add('Selected messages are already decided. Select one to act.')
            }
        }
    } elseif ($selected.Count -eq 1) {
        $row = $selected[0]
        $eligible = Get-QraQueueableSelection -SelectedRows $selected -CanExport ([bool]($SignedIn -and $caps.Export -and $Phase -ne 'SessionExpired'))
        if ($row.Status -in 'Released','Denied') {
            $details.Add("Request already $($row.Status.ToLowerInvariant()).")
            if ($SignedIn -and -not $caps.Header) { $details.Add('Your role cannot read message headers.') }
            $primary = 'Open Defender quarantine'
            # A handled request still needs its block list when the decision asked for one.
            if ($row.Decision -eq 'Delete and block') {
                if ($row.CanCopyBlock) { $secondary.Add('Copy block list') }
                else {
                    $short = Format-QraShortReason $(if ($row.BlockReason) { [string]$row.BlockReason } else { 'No blockable values (all protected or none found).' })
                    $details.Add($short.Text); $detailTip = $short.Full
                }
            }
        } elseif ($row.Status -eq 'Open' -and $ExportOn) {
            $details.Add('This message is already open in the Sandbox.')
        } elseif (-not $ExportOn -and $row.Status -eq 'Open') {
            $details.Add('Decisions made in the Sandbox will not appear here.')
        } elseif ($row.Status -eq 'Not reviewed') {
            $primary = 'Reopen Sandbox'
            $queueableKeys = @($eligible.Queueable | ForEach-Object { [string]$_.Key })
        } elseif ($row.Status -eq 'Starting') {
            if (-not $SandboxRunning -and $row.FileName -notlike '*.eml') { $details.Add('Type the same password in the Sandbox.') }
        } elseif ($row.Status -in 'Analyzing', 'Downloading', 'Queued') {
            # the bar and the Status column say it
        } elseif ($row.Status -eq 'Waiting') {
            $details.Add('Opens after the messages before it.')
        } elseif ($row.Status -eq 'Ready') {
            $details.Add('Record your decision in the Sandbox.')
        } elseif ($row.Status -eq 'Decided') {
            if ($row.Decision -eq 'Delete and block') {
                if ($row.PSObject.Properties['CanCopyBlock'] -and -not $row.CanCopyBlock) {
                    $primary = 'Open Defender quarantine'
                    $rawReason = if ($row.BlockReason) { [string]$row.BlockReason } else { 'No blockable values (all protected or none found).' }
                    $short = Format-QraShortReason $rawReason
                    $details.Add($short.Text)
                    if ($short.Full) { $detailTip = $short.Full }
                } else {
                    $primary = 'Copy block list'
                }
            } else {
                $primary = 'Open Defender quarantine'
                $details.Add('Act on this message in Defender.')
            }
        } elseif ($row.Status -eq 'Not saved') {
            $primary = 'Analyze in Sandbox'
            $queueableKeys = @($eligible.Queueable | ForEach-Object { [string]$_.Key })
            if ((Measure-QraWordCount $row.Note) -le 20) { $details.Add([string]$row.Note) }
            else { $details.Add('Point here to see why this message was not saved.'); $detailTip = [string]$row.Note }
        } elseif ($row.IsLocal -or $row.HasLocalPackage) {
            $primary = 'Analyze in Sandbox'
            $queueableKeys = @($eligible.Queueable | ForEach-Object { [string]$_.Key })
            $details.Add($(if ($SandboxRunning) { 'Adds this file to the open Sandbox queue.' } else { 'Local files are checked only in the Sandbox.' }))
        } elseif (-not $SignedIn) {
            $primary = 'Sign in'
            $details.Add('Sign in to see release requests.')
        } elseif (-not $caps.Export) {
            $primary = 'Open Defender quarantine'
            $secondary.Add('Add files')
            if ($caps.Header) { $secondary.Add('Check headers') }
            $details.Add('Your role cannot download here. Download it in Defender, then choose Add files.')
        } elseif (-not $caps.Header) {
            $primary = 'Analyze in Sandbox'
            $queueableKeys = @($eligible.Queueable | ForEach-Object { [string]$_.Key })
            $details.Add('Your role cannot read message headers.')
        } elseif ($row.HeaderChip.Code -eq 'not_checked') {
            $primary = 'Check headers'
            $details.Add('Headers have not been checked.')
        } else {
            $primary = 'Analyze in Sandbox'
            $queueableKeys = @($eligible.Queueable | ForEach-Object { [string]$_.Key })
            $details.Add('Header analysis only. Message content was not inspected.')
        }
        # A read-only header check is offered for any one remote request with a usable identity, handled or not,
        # but not while the message is on its way into the Sandbox or open there.
        $checkable = $headerCheckEnabled -and -not $row.IsLocal -and $row.Identity -and $row.Status -notin 'Starting', 'Waiting', 'Analyzing', 'Ready' -and
            (-not (Get-Command Test-RrIdentity -ErrorAction SilentlyContinue) -or (Test-RrIdentity ([string]$row.Identity)))
        if (-not $checkable) {
            if ($primary -eq 'Check headers') {
                $primary = 'Analyze in Sandbox'
                $queueableKeys = @($eligible.Queueable | ForEach-Object { [string]$_.Key })
                $details.Clear()
            }
            [void]$secondary.Remove('Check headers')
        } elseif ($primary -ne 'Check headers' -and $secondary -notcontains 'Check headers') {
            $secondary.Add('Check headers')
        }
        # Unchecked headers: Check headers stays first, and the message can still go straight to the Sandbox.
        if ($primary -eq 'Check headers' -and -not $SetupBlocking -and $eligible.Queueable.Count) {
            $secondary.Add('Analyze in Sandbox')
            $queueableKeys = @($eligible.Queueable | ForEach-Object { [string]$_.Key })
        }
        if ($noList) {
            if ($primary -ne 'Open Defender quarantine') { $secondary.Add('Open Defender quarantine') }
            if ($secondary -notcontains 'Add files') { $secondary.Add('Add files') }
        }
        # The card shows two lines: say why an added file row became this one.
        if ($row.Linked) {
            if ($details.Count -ge 2) { $details[0] = "$($details[0]) $($details[1])"; $details.RemoveAt(1) }
            $details.Add('Linked to a file you added.')
        }
    } elseif (-not $SignedIn) {
        if (-not $ModuleInstalled) {
            $primary = 'Open setup'
            $details.Add('Signing in needs the Exchange module. Install it in Setup.')
            if ($rowList.Count -eq 0) {
                $hideHeaderSignIn = $true
                $secondary.Add('Add files')
                $showColumns = $false
            } else {
                $details.Add('Local files are checked only in the Sandbox.')
            }
        } elseif ($rowList.Count -eq 0) {
            $hideHeaderSignIn = $true
            $primary = 'Sign in'
            $secondary.Add('Add files')
            $details.Add('Sign in to see release requests.')
            $showColumns = $false
        } else {
            $primary = 'Sign in'
            $details.Add('Local files are checked only in the Sandbox.')
        }
    } elseif ($noList) {
        $primary = 'Open Defender quarantine'
        $secondary.Add('Add files')
    } elseif ($rowList.Count -eq 0) {
        $primary = 'Refresh'
        $details.Add("No release requests in the last $spanDays $dayWord.")
        $details.Add('Only messages with a release request are shown.')
    }

    if ($SetupBlocking -and -not $SandboxRunning -and $primary -in 'Analyze in Sandbox','Reopen Sandbox' -and $queueableKeys.Count) {
        $primary = 'Open setup'
        $queueableKeys = @()
        $details.Clear()
        $details.Add('Finish setup before you analyze messages.')
    }

    if ($SandboxRunning -and -not $ExportOn -and $details -notcontains 'Decisions made in the Sandbox will not appear here.') {
        if ($details.Count -gt 1) { $details[1] = 'Decisions made in the Sandbox will not appear here.' }
        else { $details.Add('Decisions made in the Sandbox will not appear here.') }
    }

    # While something runs, the bar holds the only action.
    if ($Phase -in 'Loading', 'HeaderLoading', 'Downloading') { $primary = ''; $secondary.Clear(); $queueableKeys = @() }

    # Count visible UI words (shell chrome + toolbar + columns + unique visible chips + actions + detail lines).
    $parts = New-Object System.Collections.Generic.List[string]
    $parts.Add('Inbox')
    $parts.Add($(if ($Phase -eq 'SessionExpired') { 'Session expired' } elseif ($SignedIn) { 'Signed in' } else { 'Not signed in' }))
    $parts.Add('Setup')
    $parts.Add('Refresh'); $parts.Add('Add files'); $parts.Add('More')
    $parts.Add('QRA changes nothing in Microsoft 365.')
    if ($showColumns) {
        foreach ($col in 'Received', 'Sender', 'Subject', 'Type', 'Expires', 'Headers', 'Status') { $parts.Add($col) }
        $seen = New-Object 'System.Collections.Generic.HashSet[string]'
        foreach ($row in $rowList) {
            foreach ($tok in @($row.Type, $row.HeaderChip.Label, $row.Status)) {
                if ($tok -and $seen.Add([string]$tok)) { $parts.Add([string]$tok) }
            }
        }
    }
    if ($heading) { $parts.Add($heading) }
    if ($primary) { $parts.Add($primary) }
    foreach ($s in $secondary) { $parts.Add($s) }
    foreach ($d in $details) { $parts.Add($d) }
    if ($capNotice) { $parts.Add($capNotice) }
    $wordCount = 0
    foreach ($p in $parts) { $wordCount += (Measure-QraWordCount $p) }

    [pscustomobject]@{
        Heading            = $heading
        PrimaryAction      = $primary
        SecondaryActions   = $secondary.ToArray()
        DetailLines        = $details.ToArray()
        DetailTooltip      = $detailTip
        CapNotice          = $capNotice
        HideHeaderSignIn   = $hideHeaderSignIn
        HeaderCheckEnabled = $headerCheckEnabled
        LocalFilesEnabled  = $localEnabled
        QueueableKeys      = $queueableKeys
        Rows               = $rowList
        WordCount          = $wordCount
    }
}
