# Quarantine Review Assistant - Download from the Review Inbox: the password screen and the batch.
# The download password lives in a SecureString in this process only. It is never written, copied, logged or sent to the Sandbox.
# ASCII only. Windows PowerShell 5.1 and PowerShell 7.6+.

# A request without a file that this account may export right now.
function Test-InboxDownloadable($Ctx, $Row) {
    [bool]($Row -and -not $Row.IsLocal -and -not $Row.HasLocalPackage -and $Ctx.SignedIn -and $Ctx.Session -and $Ctx.Capabilities.Export -and
        $Ctx.Phase -ne 'SessionExpired' -and (Test-RrIdentity ([string]$Row.Identity)))
}

function Request-InboxDownload($Ctx, [object[]]$Rows, [switch]$Again) {
    if ($Ctx.Work) { Show-InboxWaitTip $Ctx 'Wait for the current request to finish.'; return }
    $items = @(foreach ($row in $Rows) {
        if ($row.HasLocalPackage -and -not $Again) { continue }
        $known = @($Ctx.InboxState | Where-Object { $_.identity_hash -eq $row.IdentityHash }) | Select-Object -First 1
        @{ Identity = [string]$row.Identity; IdentityHash = [string]$row.IdentityHash; Received = $row.Received; Subject = [string]$row.Subject
           KnownName = $(if ($Again) { '' } else { [string]$known.file_name }); KnownHash = $(if ($Again) { '' } else { [string]$known.sha256 })
           Replaces = $(if ($Again) { [string]$row.Sha256 } else { '' }) }
    })
    $local = @(foreach ($row in $Rows) { if ($row.HasLocalPackage -and -not $Again) { [pscustomobject]@{ file_name = $row.FileName; sha256 = $row.Sha256 } } })
    if ($Ctx.HeaderVisible) { Clear-InboxHeader $Ctx }
    $Ctx.DownloadPlan = @{ Items = $items; Local = $local; Again = [bool]$Again }
    if ($Ctx.DownloadPassword) { Invoke-InboxDownloadStart $Ctx; return }
    Show-InboxPasswordScreen $Ctx ''
}

function Show-InboxPasswordScreen($Ctx, [string]$Line) {
    if (-not $Ctx.DownloadUi) { Initialize-InboxDownloadView $Ctx }
    $v = $Ctx.DownloadUi
    if ($Ctx.SetupVisible) { Hide-InboxSetup $Ctx }
    if ($Ctx.HeaderVisible) { Clear-InboxHeader $Ctx }
    if ($Ctx.BlockVisible) { Hide-InboxBlockView $Ctx }
    $Ctx.PasswordVisible = $true
    Clear-InboxPasswordBox $Ctx
    $v.ShowPassword.Checked = $false
    $v.Mismatch.Text = $Line
    Show-InboxDownloadScreen $Ctx 'Download password'
    [void]$v.Password.Focus()
}

function Clear-InboxPasswordBox($Ctx) {
    foreach ($box in $Ctx.DownloadUi.Password, $Ctx.DownloadUi.Repeat) { $box.Clear(); $box.ClearUndo() }
}

# The host cannot check the password, so a typing mistake is caught by typing it twice.
function Test-InboxPasswordMatch($Ctx) {
    $v = $Ctx.DownloadUi
    [bool]($v.Password.Text.Length -and [string]::Equals($v.Password.Text, $v.Repeat.Text, [StringComparison]::Ordinal))
}

function Sync-InboxPasswordMatch($Ctx) {
    $v = $Ctx.DownloadUi
    $match = Test-InboxPasswordMatch $Ctx
    $v.Continue.Enabled = $match
    $v.Mismatch.Text = if (-not $match -and $v.Repeat.Text.Length) { 'The two passwords differ.' } else { '' }
    if ($Ctx.PasswordVisible) { Sync-InboxDownloadLayout $Ctx }
}

function Confirm-InboxPassword($Ctx) {
    if (-not (Test-InboxPasswordMatch $Ctx) -or -not $Ctx.DownloadPlan) { return }
    $secret = New-Object System.Security.SecureString
    foreach ($character in $Ctx.DownloadUi.Password.Text.ToCharArray()) { $secret.AppendChar($character) }
    $secret.MakeReadOnly()
    Clear-InboxPasswordBox $Ctx
    $Ctx.DownloadPassword = $secret
    Hide-InboxDownloadScreen $Ctx
    Invoke-InboxDownloadStart $Ctx
}

function Invoke-InboxDownloadStart($Ctx) {
    $plan = $Ctx.DownloadPlan
    $Ctx.DownloadPlan = $null
    $Ctx.Download = @{ Items = $plan.Items; Local = $plan.Local; Again = $plan.Again; Index = 0; Saved = @($plan.Saved | Where-Object { $_ }); Failed = @($plan.Failed | Where-Object { $_ }); Stop = [hashtable]::Synchronized(@{ Stopped = $false; Saved = $null }) }
    $Ctx.Result = $null; $Ctx.Phase = 'Downloading'
    foreach ($item in $plan.Items) { $Ctx.NotSaved.Remove($item.IdentityHash) }
    Invoke-InboxDownloadStep $Ctx
}

function Invoke-InboxDownloadStep($Ctx) {
    $batch = $Ctx.Download
    $item = $batch.Items[$batch.Index]
    $Ctx.DownloadText = 'Downloading {0} of {1} {2}...' -f ($batch.Index + 1), $batch.Items.Count, $(if ($batch.Items.Count -eq 1) { 'message' } else { 'messages' })
    $variables = @{
        RrIdentity = $item.Identity; RrReceived = [datetime]$item.Received; RrPassword = $Ctx.DownloadPassword; RrIncoming = [string]$Ctx.Incoming
        RrKnownName = $item.KnownName; RrKnownHash = $item.KnownHash; RrStop = $batch.Stop; RrSubject = $item.Subject
    }
    try {
        $Ctx.Work = Invoke-RrStep $Ctx.Session {
            Save-RrDownload -Identity $RrIdentity -Received $RrReceived -Password $RrPassword -Incoming $RrIncoming -KnownName $RrKnownName -KnownHash $RrKnownHash -Stop $RrStop -Subject $RrSubject
        } $variables
        $Ctx.WorkKind = 'download'; $Ctx.WorkSessionGen = $Ctx.SessionGen
    } catch {
        Close-InboxDownload $Ctx
        Add-InboxWarning $Ctx 'start' 'Could not start the download. Sign in again.' 'Sign in'
    }
    Sync-InboxRow $Ctx
}

# The request and its file stay one row: identity hash, file name and SHA-256 are saved, and the file is known at once.
function Add-InboxDownloadLink($Ctx, $Item, $Result) {
    $path = Join-Path $Ctx.StateDir 'inbox.json'
    try {
        $entries = @(Read-QraInboxState -Path $path)
        $entry = @($entries | Where-Object { $_.identity_hash -eq $Item.IdentityHash }) | Select-Object -First 1
        if (-not $entry) { $entry = [pscustomobject]@{ identity_hash = $Item.IdentityHash; file_name = ''; sha256 = ''; header_verdict = '' }; $entries += $entry }
        $entry.file_name = $Result.FileName; $entry.sha256 = $Result.Sha256
        $entry.PSObject.Properties.Remove('linked')   # this file came from QRA itself
        # Download again: the old file stays in Incoming, but it is no longer a row or a queued file.
        if ($Item.Replaces -and $Item.Replaces -ne $Result.Sha256) {
            $replaced = @(@($entry.replaced) + $Item.Replaces | Where-Object { $_ } | Select-Object -Unique)
            $entry | Add-Member -NotePropertyName replaced -NotePropertyValue $replaced -Force
            $queue = Read-QraQueue $Ctx.QueuePaths.Queue
            if ($queue.Valid) { Write-QraQueueFile $Ctx.QueuePaths.Queue @($queue.Items | Where-Object { $_.sha256 -ne $Item.Replaces }) }
        }
        Write-QraInboxState -Path $path -Entries $entries
        $Ctx.InboxState = @(Read-QraInboxState -Path $path)
        $Ctx.InboxStateSig = Get-InboxFileSig $path
    } catch { Add-InboxWarning $Ctx 'link' 'Could not link the download to its request.' }
    $Ctx.LocalFiles = @(Get-InboxLocalFile $Ctx.Incoming)
    $file = @($Ctx.LocalFiles | Where-Object { $_.Name -eq $Result.FileName }) | Select-Object -First 1
    if ($file) { $Ctx.FileHashes[$file.FullName.ToLowerInvariant()] = @{ Sig = '{0}|{1}' -f $file.Length, $file.LastWriteTimeUtc.Ticks; Hash = $Result.Sha256 } }
    # An older background scan must not remove the new file.
    $Ctx.ScanBeforeImport = [bool]$Ctx.ScanWork
    $Ctx.LocalDirty = $true
}

function Complete-InboxDownload($Ctx, $Result) {
    $batch = $Ctx.Download
    if (-not $batch) { return }
    $item = $batch.Items[$batch.Index]
    $answer = @($Result.Output | Where-Object { $_ -and $_.PSObject.Properties['Sha256'] }) | Select-Object -Last 1
    if ($Result.SessionExpired -or $answer.Status -eq 'Expired') {
        Close-InboxDownload $Ctx
        $Ctx.Phase = 'SessionExpired'
        Sync-InboxRow $Ctx; return
    }
    if ($Result.AccessDenied -or $answer.Status -eq 'Denied') {
        Close-InboxDownload $Ctx
        $Ctx.Capabilities.Export = $false
        Add-InboxWarning $Ctx 'role' 'Download refused for your role.'
        Sync-InboxRow $Ctx; return
    }
    $batch.Stop.Saved = $null   # this item's result is handled below
    if ($answer.Status -eq 'Password') {
        # Refused by Exchange: forget it and ask again, then go on with this message.
        $Ctx.DownloadPlan = @{ Items = @($batch.Items[$batch.Index..($batch.Items.Count - 1)]); Local = $batch.Local; Again = $batch.Again; Saved = $batch.Saved; Failed = $batch.Failed }
        $Ctx.Download = $null; $Ctx.DownloadText = ''; $Ctx.Phase = 'Ready'
        $Ctx.DownloadPassword.Dispose(); $Ctx.DownloadPassword = $null
        Sync-InboxRow $Ctx
        Show-InboxPasswordScreen $Ctx 'Exchange did not accept that password. Type another one.'
        return
    }
    if ($answer.Status -in 'Saved', 'Present') {
        Add-InboxDownloadSaved $Ctx $batch $item $answer
    } else {
        $reason = if ($answer.Message) { [string]$answer.Message } elseif ($Result.Error) { [string]$Result.Error } else { 'The download returned no result.' }
        $batch.Failed += @{ Subject = $item.Subject; Reason = $reason }
        $Ctx.NotSaved[$item.IdentityHash] = $reason
    }
    $batch.Index++
    if ($batch.Index -lt $batch.Items.Count) { Invoke-InboxDownloadStep $Ctx; return }

    $Ctx.Download = $null; $Ctx.DownloadText = ''; $Ctx.Phase = 'Ready'
    $queue = @($batch.Local) + @($batch.Saved | ForEach-Object { $_.Entry })
    # Download again only downloads: the reviewer opens the Sandbox.
    if ($batch.Again) { if ($batch.Saved.Count) { Write-InboxResult $Ctx 'Saved again. Use the new password.' } }
    elseif ($queue.Count) { $Ctx.QueuePending = $queue; $Ctx.QueueNeedsSetup = $false }
    Add-InboxNotSavedWarning $Ctx $batch
    Sync-InboxRow $Ctx
}

# After a batch: say how many were not saved. A retry that saved every failed message solves the warning.
function Add-InboxNotSavedWarning($Ctx, $Batch) {
    $failed = $Batch.Failed.Count
    if (-not $failed) { if (-not $Ctx.NotSaved.Count) { Clear-InboxWarning $Ctx 'download' }; return }
    $total = $Batch.Saved.Count + $failed
    Add-InboxWarning $Ctx 'download' ('{0} of {1} {2} not saved. Select {3} and try again.' -f $failed, $total,
        $(if ($total -eq 1) { 'message' } else { 'messages' }), $(if ($failed -eq 1) { 'it' } else { 'them' }))
}

function Add-InboxDownloadSaved($Ctx, $Batch, $Item, $Answer) {
    $Ctx.NotSaved.Remove($Item.IdentityHash)
    Add-InboxDownloadLink $Ctx $Item $Answer
    $Batch.Saved += @{ Subject = $Item.Subject; Entry = [pscustomobject]@{ file_name = $Answer.FileName; sha256 = $Answer.Sha256 } }
}

# Stops a running batch. Saved files stay; the worker writes nothing after the stop flag.
# A file it renamed just before the flag is linked to its request here, because its result is now ignored.
function Close-InboxDownload($Ctx) {
    $batch = $Ctx.Download
    if (-not $batch) { return }
    $stop = $batch.Stop
    [System.Threading.Monitor]::Enter($stop.SyncRoot)
    try { $stop.Stopped = $true; $late = $stop.Saved; $stop.Saved = $null } finally { [System.Threading.Monitor]::Exit($stop.SyncRoot) }
    if ($late) { Add-InboxDownloadSaved $Ctx $batch $batch.Items[$batch.Index] $late }
    $work = $Ctx.Work
    if ($Ctx.WorkKind -eq 'download' -and $work -and -not $work.Cancelled) {
        $work.Cancelled = $true
        try { [void]$work.PowerShell.BeginStop($null, $null) } catch { $null = $_ } # already finished
    }
    $Ctx.Download = $null; $Ctx.DownloadText = ''
    if ($Ctx.Phase -eq 'Downloading') { $Ctx.Phase = 'Ready' }
}

function Invoke-InboxDownloadCancel($Ctx) {
    $batch = $Ctx.Download
    if (-not $batch) { return }
    Close-InboxDownload $Ctx
    $count = $batch.Saved.Count
    Write-InboxResult $Ctx ('Download cancelled. {0} {1} saved to Incoming.' -f $count, $(if ($count -eq 1) { 'file' } else { 'files' }))
    if ($batch.Failed.Count) { Add-InboxNotSavedWarning $Ctx $batch }
    Sync-InboxRow $Ctx
}

# Sign-out, sign-in (account or tenant change) and close.
function Clear-InboxPassword($Ctx) {
    Close-InboxDownload $Ctx
    $Ctx.DownloadPlan = $null
    if ($Ctx.PasswordVisible) { Hide-InboxDownloadScreen $Ctx }
    if ($Ctx.DownloadPassword) { $Ctx.DownloadPassword.Dispose(); $Ctx.DownloadPassword = $null }
}

# Recovery for a forgotten password: one selected request whose file is here and not decided.
function Get-InboxAgainRow($Ctx) {
    $rows = @($Ctx.Rows | Where-Object { $Ctx.SelectedKeys -contains $_.Key })
    if ($rows.Count -ne 1) { return }
    $row = $rows[0]
    if (-not $row.IsLocal -and $row.HasLocalPackage -and $row.Status -notin 'Decided', 'Released', 'Denied' -and
        $Ctx.SignedIn -and $Ctx.Session -and $Ctx.Capabilities.Export -and $Ctx.Phase -ne 'SessionExpired' -and (Test-RrIdentity ([string]$row.Identity))) { $row }
}

function Sync-InboxAgainItem($Ctx) {
    $item = $Ctx.Ctl.MenuAgain
    if (-not $item) { return }
    $item.Available = [bool](Get-InboxAgainRow $Ctx)
    $reason = if ($Ctx.SandboxSession.Running -or $Ctx.SandboxSession.Starting -or $Ctx.QueuePending -or $Ctx.QueueRefreshPending) { 'Close Windows Sandbox first.' }
        elseif ($Ctx.Work) { 'Wait for the current request to finish.' }
    $item.Enabled = -not $reason
    $item.ToolTipText = [string]$reason
}

function Invoke-InboxDownloadAgain($Ctx) {
    Sync-InboxAgainItem $Ctx
    $row = Get-InboxAgainRow $Ctx
    if (-not $row -or -not $Ctx.Ctl.MenuAgain.Enabled) { return }
    if ($Ctx.DownloadPassword) { $Ctx.DownloadPassword.Dispose(); $Ctx.DownloadPassword = $null }
    Request-InboxDownload $Ctx @($row) -Again
}

# Temporary files left by a download that was killed. Only QRA's own names, and never through a linked folder.
function Clear-QraPartialFile([string]$Directory) {
    try {
        $root = [IO.DirectoryInfo]::new($Directory)
        if (-not $root.Exists) { return }
        for ($folder = $root; $folder; $folder = $folder.Parent) {
            if ($folder.Attributes -band [IO.FileAttributes]::ReparsePoint) { return }
        }
        foreach ($file in $root.GetFiles('*.qra-part')) {
            if ($file.Name -cnotmatch '\A(?:qra-|\d{8}-\d{4}-[0-9a-f]{10}(?:-[2-9])?\.zip\.)[0-9a-f]{32}\.qra-part\z' -or
                ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) { continue }
            try { $file.Delete() } catch { $null = $_ } # in use: it goes next time
        }
    } catch { $null = $_ }
}

# ---- The password screen. One panel over the inbox with one card.
function Initialize-InboxDownloadView($Ctx) {
    $panel = [Windows.Forms.Panel]::new(); $panel.BackColor = $C.Surface; $panel.Visible = $false
    $card = New-QraCard
    $panel.Controls.Add($card)
    $v = @{ Panel = $panel; Card = $card }
    $label = {
        param($parent, $text, $size, $style, $color)
        $new = Add-QraHeaderLabel $parent $size $style $color
        $new.Text = $text; $new.AccessibleName = $text
        $new
    }
    $v.Ask = & $label $card 'Choose a download password.' 12 'Bold' $C.Text
    $v.NotSignIn = & $label $card 'Do not use your sign-in password.' 9.5 'Bold' $C.Warning
    $v.Caption = & $label $card 'Password' 9.5 'Regular' $C.Text
    $box = {
        param($name)
        $new = [Windows.Forms.TextBox]::new(); $new.UseSystemPasswordChar = $true; $new.MaxLength = 256
        $new.AccessibleName = $name; $new.Font = New-Font 9.5
        $new
    }
    $password = & $box 'Download password'
    $show = [Windows.Forms.CheckBox]::new(); $show.Text = 'Show'; $show.BackColor = $C.Card; $show.ForeColor = $C.Text; $show.Font = New-Font 9.5
    $card.Controls.AddRange(@($password, $show))
    $v.RepeatCaption = & $label $card 'Type it again' 9.5 'Regular' $C.Text
    $repeat = & $box 'Type the download password again'
    $card.Controls.Add($repeat)
    $v.Mismatch = & $label $card '' 9.5 'Bold' $C.Warning
    $v.Again = & $label $card 'Type the same password once in the Sandbox.' 9.5 'Regular' $C.Text
    $v.Memory = & $label $card 'Kept in memory until sign-out or close.' 8.5 'Regular' $C.TextMuted
    $continue = New-QraButton 'Continue' 'Primary'; $cancel = New-QraButton 'Cancel' 'Secondary'
    $continue.Enabled = $false
    $card.Controls.AddRange(@($continue, $cancel))

    $v.Password = $password; $v.Repeat = $repeat; $v.ShowPassword = $show; $v.Continue = $continue; $v.Cancel = $cancel
    $show.Add_CheckedChanged({ param($s); $ctx = $s.FindForm().Tag; foreach ($field in $ctx.DownloadUi.Password, $ctx.DownloadUi.Repeat) { $field.UseSystemPasswordChar = -not $s.Checked } })
    foreach ($field in $password, $repeat) { $field.Add_TextChanged({ param($s); $ctx = $s.FindForm().Tag; Invoke-InboxSafe $ctx { Sync-InboxPasswordMatch $ctx } }) }
    $continue.Add_Click({ param($s); $ctx = $s.FindForm().Tag; Invoke-InboxSafe $ctx { Confirm-InboxPassword $ctx } })
    $cancel.Add_Click({ param($s); $ctx = $s.FindForm().Tag; Invoke-InboxSafe $ctx { Hide-InboxDownloadScreen $ctx; $ctx.DownloadPlan = $null } })
    Add-QraDpiControl $Ctx.Form $panel
    $Ctx.Form.Controls.Add($panel)
    $Ctx.DownloadUi = $v
}

function Show-InboxDownloadScreen($Ctx, [string]$Title) {
    $v = $Ctx.DownloadUi
    Close-InboxDomainView $Ctx
    $v.Card.Visible = [bool]$Ctx.PasswordVisible
    $Ctx.Ctl.Title.Text = $Title; $Ctx.Ctl.Title.AutoSize = $false
    $Ctx.Form.Text = "Quarantine Review Assistant $script:InboxVersion - $Title"
    $v.Panel.Visible = $true; $v.Panel.BringToFront()
    Sync-InboxLayout $Ctx
}

function Hide-InboxDownloadScreen($Ctx) {
    $Ctx.PasswordVisible = $false
    $v = $Ctx.DownloadUi
    if (-not $v) { return }
    $v.Panel.Visible = $false
    Clear-InboxPasswordBox $Ctx
    $Ctx.Form.Text = "Quarantine Review Assistant $script:InboxVersion - Inbox"
    $Ctx.Ctl.Title.Text = 'Inbox'
    foreach ($name in 'BtnRefresh', 'BtnMore', 'BtnAddFiles', 'LblAuth', 'LinkSetup') { $Ctx.Ctl[$name].Visible = $true }
    Sync-InboxView $Ctx
    if ($Ctx.Ctl.List.Visible) { [void]$Ctx.Ctl.List.Focus() }
}

function Sync-InboxDownloadLayout($Ctx) {
    $v = $Ctx.DownloadUi
    $cw = $Ctx.Form.ClientSize.Width; $ch = $Ctx.Form.ClientSize.Height
    $top = S 52
    $v.Panel.SetBounds(0, $top, $cw, [Math]::Max((S 80), ($ch - $top - (S 30))))
    # The password screen has no account line or Setup link, as approved.
    $Ctx.Ctl.LblAuth.Visible = -not $Ctx.PasswordVisible; $Ctx.Ctl.LinkSetup.Visible = -not $Ctx.PasswordVisible
    if ($Ctx.PasswordVisible) { $Ctx.Ctl.BtnHdrSignIn.Visible = $false }
    $x = S 24
    $w = [Math]::Min((S 466), ($cw - (S 32))); $inner = $w - (S 48)
    $y = Move-QraHeaderLine $v.Ask $x (S 20) $inner
    $y = Move-QraHeaderLine $v.NotSignIn $x ($y + (S 6)) $inner
    $y = Move-QraHeaderLine $v.Caption $x ($y + (S 10)) $inner
    $v.Password.SetBounds($x, ($y + (S 2)), ($inner - (S 90)), (S 24))
    $v.ShowPassword.SetBounds(($x + $inner - (S 72)), ($y + (S 2)), (S 72), (S 26))
    $y = Move-QraHeaderLine $v.RepeatCaption $x ($v.Password.Bottom + (S 8)) $inner
    $v.Repeat.SetBounds($x, ($y + (S 2)), ($inner - (S 90)), (S 24))
    $y = $v.Repeat.Bottom
    $v.Mismatch.Visible = [bool]$v.Mismatch.Text
    if ($v.Mismatch.Visible) { $y = Move-QraHeaderLine $v.Mismatch $x ($y + (S 6)) $inner }
    $y = Move-QraHeaderLine $v.Again $x ($y + (S 14)) $inner
    $y = Move-QraHeaderLine $v.Memory $x ($y + (S 2)) $inner
    $y += S 18
    $v.Continue.SetBounds($x, $y, (S 118), (S 36)); $v.Cancel.SetBounds(($x + (S 130)), $y, (S 100), (S 36))
    $card = $v.Card; $h = $y + (S 58)
    $h = [Math]::Min($h, $v.Panel.Height)
    $card.SetBounds([int](($cw - $w) / 2), [Math]::Max(0, [int](($v.Panel.Height - $h) / 2)), $w, $h)
}
