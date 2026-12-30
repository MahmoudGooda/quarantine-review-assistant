# Quarantine Review Assistant - Download from the Review Inbox: the password screen, the batch and the Downloaded panel.
# The download password lives in a SecureString in this process only. It is never written, copied, logged or sent to the Sandbox.
# ASCII only. Windows PowerShell 5.1 and PowerShell 7.6+.

# A request without a file that this account may export right now.
function Test-InboxDownloadable($Ctx, $Row) {
    [bool]($Row -and -not $Row.IsLocal -and -not $Row.HasLocalPackage -and $Ctx.SignedIn -and $Ctx.Session -and $Ctx.Capabilities.Export -and
        $Ctx.Phase -ne 'SessionExpired' -and (Test-RrIdentity ([string]$Row.Identity)))
}

function Request-InboxDownload($Ctx, [object[]]$Rows) {
    if ($Ctx.Work) { $Ctx.BannerText = 'Wait for the current request to finish.'; Sync-InboxDetail $Ctx; return }
    $items = @(foreach ($row in $Rows) {
        if ($row.HasLocalPackage) { continue }
        $known = @($Ctx.InboxState | Where-Object { $_.identity_hash -eq $row.IdentityHash }) | Select-Object -First 1
        @{ Identity = [string]$row.Identity; IdentityHash = [string]$row.IdentityHash; Received = $row.Received; Subject = [string]$row.Subject
           KnownName = [string]$known.file_name; KnownHash = [string]$known.sha256 }
    })
    $local = @(foreach ($row in $Rows) { if ($row.HasLocalPackage) { [pscustomobject]@{ file_name = $row.FileName; sha256 = $row.Sha256 } } })
    if ($Ctx.HeaderVisible) { Clear-InboxHeader $Ctx }
    $Ctx.DownloadPlan = @{ Items = $items; Local = $local }
    if ($Ctx.DownloadPassword) { Invoke-InboxDownloadStart $Ctx; return }
    if (-not $Ctx.DownloadUi) { Initialize-InboxDownloadView $Ctx }
    $Ctx.PasswordVisible = $true
    $Ctx.DownloadUi.Password.Clear(); $Ctx.DownloadUi.ShowPassword.Checked = $false
    Show-InboxDownloadScreen $Ctx 'Download password'
    [void]$Ctx.DownloadUi.Password.Focus()
}

function Confirm-InboxPassword($Ctx) {
    $box = $Ctx.DownloadUi.Password
    if (-not $box.Text.Length -or -not $Ctx.DownloadPlan) { return }
    $secret = New-Object System.Security.SecureString
    foreach ($character in $box.Text.ToCharArray()) { $secret.AppendChar($character) }
    $secret.MakeReadOnly()
    $box.Clear(); $box.ClearUndo()
    $Ctx.DownloadPassword = $secret
    Hide-InboxDownloadScreen $Ctx
    Invoke-InboxDownloadStart $Ctx
}

function Invoke-InboxDownloadStart($Ctx) {
    $plan = $Ctx.DownloadPlan
    $Ctx.DownloadPlan = $null
    $Ctx.Download = @{ Items = $plan.Items; Local = $plan.Local; Index = 0; Saved = @(); Failed = @(); Stop = [hashtable]::Synchronized(@{ Stopped = $false }) }
    $Ctx.BannerText = ''; $Ctx.Phase = 'Downloading'
    Invoke-InboxDownloadStep $Ctx
}

function Invoke-InboxDownloadStep($Ctx) {
    $batch = $Ctx.Download
    $item = $batch.Items[$batch.Index]
    $Ctx.DownloadText = 'Downloading {0} of {1}...' -f ($batch.Index + 1), $batch.Items.Count
    $variables = @{
        RrIdentity = $item.Identity; RrReceived = [datetime]$item.Received; RrPassword = $Ctx.DownloadPassword; RrIncoming = [string]$Ctx.Incoming
        RrKnownName = $item.KnownName; RrKnownHash = $item.KnownHash; RrStop = $batch.Stop
    }
    try {
        $Ctx.Work = Invoke-RrStep $Ctx.Session {
            Save-RrDownload -Identity $RrIdentity -Received $RrReceived -Password $RrPassword -Incoming $RrIncoming -KnownName $RrKnownName -KnownHash $RrKnownHash -Stop $RrStop
        } $variables
        $Ctx.WorkKind = 'download'; $Ctx.WorkSessionGen = $Ctx.SessionGen
    } catch {
        Close-InboxDownload $Ctx
        $Ctx.BannerText = 'Could not start the download. Sign in again.'
    }
    Sync-InboxDetail $Ctx
}

# The request and its file stay one row: identity hash, file name and SHA-256 are saved, and the file is known at once.
function Add-InboxDownloadLink($Ctx, $Item, $Result) {
    $path = Join-Path $Ctx.StateDir 'inbox.json'
    try {
        $entries = @(Read-QraInboxState -Path $path)
        $entry = @($entries | Where-Object { $_.identity_hash -eq $Item.IdentityHash }) | Select-Object -First 1
        if ($entry) { $entry.file_name = $Result.FileName; $entry.sha256 = $Result.Sha256 }
        else { $entries += [pscustomobject]@{ identity_hash = $Item.IdentityHash; file_name = $Result.FileName; sha256 = $Result.Sha256; header_verdict = '' } }
        Write-QraInboxState -Path $path -Entries $entries
        $Ctx.InboxState = @(Read-QraInboxState -Path $path)
        $Ctx.InboxStateSig = Get-InboxFileSig $path
    } catch { $Ctx.BannerText = 'Could not link the download to its request.' }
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
        $Ctx.BannerText = 'Your role cannot download here. Download it in Defender, then choose Add files.'
        Sync-InboxRow $Ctx; return
    }
    if ($answer.Status -in 'Saved', 'Present') {
        Add-InboxDownloadLink $Ctx $item $answer
        $batch.Saved += @{ Subject = $item.Subject; Entry = [pscustomobject]@{ file_name = $answer.FileName; sha256 = $answer.Sha256 } }
    } else {
        $reason = if ($answer.Message) { [string]$answer.Message } elseif ($Result.Error) { [string]$Result.Error } else { 'The download returned no result.' }
        $batch.Failed += @{ Subject = $item.Subject; Reason = $reason }
    }
    $batch.Index++
    if ($batch.Index -lt $batch.Items.Count) { Sync-InboxRow $Ctx; Invoke-InboxDownloadStep $Ctx; return }

    $Ctx.Download = $null; $Ctx.DownloadText = ''; $Ctx.Phase = 'Ready'
    $queue = @($batch.Local) + @($batch.Saved | ForEach-Object { $_.Entry })
    if ($queue.Count) { $Ctx.QueuePending = $queue; $Ctx.QueueNeedsSetup = $false }
    Sync-InboxRow $Ctx
    if (Test-QraShowDownloadedPanel -SavedCount $batch.Saved.Count -FailedCount $batch.Failed.Count) { Show-InboxDownloaded $Ctx $batch }
}

# Stops a running batch. Saved files stay; the worker writes nothing after the stop flag.
function Close-InboxDownload($Ctx) {
    if (-not $Ctx.Download) { return }
    $Ctx.Download.Stop.Stopped = $true
    $work = $Ctx.Work
    if ($Ctx.WorkKind -eq 'download' -and $work -and -not $work.Cancelled) {
        $work.Cancelled = $true
        try { [void]$work.PowerShell.BeginStop($null, $null) } catch { $null = $_ } # already finished
    }
    $Ctx.Download = $null; $Ctx.DownloadText = ''
    if ($Ctx.Phase -eq 'Downloading') { $Ctx.Phase = 'Ready' }
}

function Invoke-InboxDownloadCancel($Ctx) {
    if (-not $Ctx.Download) { return }
    $count = $Ctx.Download.Saved.Count
    Close-InboxDownload $Ctx
    $Ctx.BannerText = 'Download cancelled. {0} {1} saved to Incoming.' -f $count, $(if ($count -eq 1) { 'file' } else { 'files' })
    Sync-InboxRow $Ctx
}

# Sign-out, sign-in (account or tenant change) and close.
function Clear-InboxPassword($Ctx) {
    Close-InboxDownload $Ctx
    $Ctx.DownloadPlan = $null
    if ($Ctx.PasswordVisible -or $Ctx.DownloadedVisible) { Hide-InboxDownloadScreen $Ctx }
    if ($Ctx.DownloadPassword) { $Ctx.DownloadPassword.Dispose(); $Ctx.DownloadPassword = $null }
}

function Show-InboxDownloaded($Ctx, $Batch) {
    if ($Ctx.SetupVisible) { Hide-InboxSetup $Ctx }
    if ($Ctx.HeaderVisible) { Clear-InboxHeader $Ctx }
    if ($Ctx.BlockVisible) { Hide-InboxBlockView $Ctx }
    if (-not $Ctx.DownloadUi) { Initialize-InboxDownloadView $Ctx }
    $v = $Ctx.DownloadUi
    $total = $Batch.Saved.Count + $Batch.Failed.Count
    $v.Heading.Text = 'Saved {0} of {1} {2}' -f $Batch.Saved.Count, $total, $(if ($total -eq 1) { 'message' } else { 'messages' })
    $shown = @($Batch.Saved | Select-Object -First 8 | ForEach-Object { $_.Subject })
    if ($Batch.Saved.Count -gt 8) { $shown += "and $($Batch.Saved.Count - 8) more" }
    $v.Names.Text = $shown -join "`r`n"
    $failed = $Batch.Failed.Count
    $v.Warning.Text = if ($failed) { "$([char]0x26A0)  Warning: $failed $(if ($failed -eq 1) { 'message was' } else { 'messages were' }) not saved." } else { '' }
    $v.Reasons = @($Batch.Failed | Select-Object -First 8 | ForEach-Object { "$($_.Subject): $($_.Reason)" }) -join "`r`n"
    $v.Detail.Text = ''
    $v.Note.Visible = [bool]$Batch.Saved.Count
    $v.ShowFailed = $failed -gt 0
    $Ctx.DownloadedVisible = $true
    Show-InboxDownloadScreen $Ctx 'Downloaded'
    [void]$v.Done.Focus()
}

# ---- The two screens. One panel over the inbox with one card each.
function Initialize-InboxDownloadView($Ctx) {
    $panel = [Windows.Forms.Panel]::new(); $panel.BackColor = $C.Surface; $panel.Visible = $false
    $card = New-QraCard; $doneCard = New-QraCard
    $panel.Controls.AddRange(@($card, $doneCard))
    $v = @{ Panel = $panel; Card = $card; DoneCard = $doneCard; Reasons = ''; ShowFailed = $false }
    $label = {
        param($parent, $text, $size, $style, $color)
        $new = Add-QraHeaderLabel $parent $size $style $color
        $new.Text = $text; $new.AccessibleName = $text
        $new
    }
    $v.Ask = & $label $card 'Choose a download password.' 12 'Bold' $C.Text
    $v.NotSignIn = & $label $card 'Do not use your sign-in password.' 9.5 'Bold' $C.Warning
    $v.Caption = & $label $card 'Password' 9.5 'Regular' $C.Text
    $password = [Windows.Forms.TextBox]::new(); $password.UseSystemPasswordChar = $true; $password.MaxLength = 256
    $password.AccessibleName = 'Download password'; $password.Font = New-Font 9.5
    $show = [Windows.Forms.CheckBox]::new(); $show.Text = 'Show'; $show.BackColor = $C.Card; $show.ForeColor = $C.Text; $show.Font = New-Font 9.5
    $card.Controls.AddRange(@($password, $show))
    $v.Again = & $label $card 'Type the same password once in the Sandbox.' 9.5 'Regular' $C.Text
    $v.Memory = & $label $card 'Kept in memory until sign-out or close.' 8.5 'Regular' $C.TextMuted
    $continue = New-QraButton 'Continue' 'Primary'; $cancel = New-QraButton 'Cancel' 'Secondary'
    $card.Controls.AddRange(@($continue, $cancel))

    $v.Heading = & $label $doneCard '' 12 'Bold' $C.Text
    $v.Names = & $label $doneCard '' 9.5 'Regular' $C.Text
    $v.Warning = & $label $doneCard '' 9.5 'Bold' $C.Warning
    $details = New-QraButton 'Details' 'Link'
    $v.Detail = & $label $doneCard '' 9.5 'Regular' $C.Text
    $v.Note = & $label $doneCard 'Type the same password in the Sandbox.' 9.5 'Regular' $C.TextMuted
    $done = New-QraButton 'Done' 'Primary'
    $doneCard.Controls.AddRange(@($details, $done))

    $v.Password = $password; $v.ShowPassword = $show; $v.Continue = $continue; $v.Cancel = $cancel; $v.Details = $details; $v.Done = $done
    $show.Add_CheckedChanged({ param($s); $ctx = $s.FindForm().Tag; $ctx.DownloadUi.Password.UseSystemPasswordChar = -not $s.Checked })
    $continue.Add_Click({ param($s); $ctx = $s.FindForm().Tag; Invoke-InboxSafe $ctx { Confirm-InboxPassword $ctx } })
    $cancel.Add_Click({ param($s); $ctx = $s.FindForm().Tag; Invoke-InboxSafe $ctx { Hide-InboxDownloadScreen $ctx; $ctx.DownloadPlan = $null } })
    $done.Add_Click({ param($s); $ctx = $s.FindForm().Tag; Invoke-InboxSafe $ctx { Hide-InboxDownloadScreen $ctx } })
    $details.Add_Click({ param($s); $ctx = $s.FindForm().Tag; Invoke-InboxSafe $ctx {
        $view = $ctx.DownloadUi
        $view.Detail.Text = $view.Reasons
        $view.ShowFailed = $false
        Sync-InboxDownloadLayout $ctx
    } })
    Add-QraDpiControl $Ctx.Form $panel
    $Ctx.Form.Controls.Add($panel)
    $Ctx.DownloadUi = $v
}

function Show-InboxDownloadScreen($Ctx, [string]$Title) {
    $v = $Ctx.DownloadUi
    $v.Card.Visible = [bool]$Ctx.PasswordVisible; $v.DoneCard.Visible = [bool]$Ctx.DownloadedVisible
    $Ctx.Ctl.Title.Text = $Title; $Ctx.Ctl.Title.AutoSize = $false
    $Ctx.Form.Text = "Quarantine Review Assistant $script:InboxVersion - $Title"
    $v.Panel.Visible = $true; $v.Panel.BringToFront()
    Sync-InboxLayout $Ctx
}

function Hide-InboxDownloadScreen($Ctx) {
    $Ctx.PasswordVisible = $false; $Ctx.DownloadedVisible = $false
    $v = $Ctx.DownloadUi
    if (-not $v) { return }
    $v.Panel.Visible = $false
    $v.Password.Clear(); $v.Names.Text = ''; $v.Detail.Text = ''; $v.Reasons = ''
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
    if ($Ctx.PasswordVisible) {
        $w = [Math]::Min((S 466), ($cw - (S 32))); $inner = $w - (S 48)
        $y = Move-QraHeaderLine $v.Ask $x (S 20) $inner
        $y = Move-QraHeaderLine $v.NotSignIn $x ($y + (S 6)) $inner
        $y = Move-QraHeaderLine $v.Caption $x ($y + (S 10)) $inner
        $v.Password.SetBounds($x, ($y + (S 2)), ($inner - (S 90)), (S 24))
        $v.ShowPassword.SetBounds(($x + $inner - (S 72)), ($y + (S 2)), (S 72), (S 26))
        $y = Move-QraHeaderLine $v.Again $x ($v.Password.Bottom + (S 14)) $inner
        $y = Move-QraHeaderLine $v.Memory $x ($y + (S 2)) $inner
        $y += S 18
        $v.Continue.SetBounds($x, $y, (S 118), (S 36)); $v.Cancel.SetBounds(($x + (S 130)), $y, (S 100), (S 36))
        $card = $v.Card; $h = $y + (S 58)
    } else {
        $w = [Math]::Min((S 516), ($cw - (S 32))); $inner = $w - (S 48)
        $y = Move-QraHeaderLine $v.Heading $x (S 24) $inner
        $y = Move-QraHeaderLine $v.Names $x ($y + (S 12)) $inner
        $v.Warning.Visible = [bool]$v.Warning.Text
        $v.Details.Visible = $v.ShowFailed
        if ($v.Warning.Visible) {
            $next = Move-QraHeaderLine $v.Warning $x ($y + (S 10)) ($inner - (S 80))
            $v.Details.SetBounds(($x + $inner - (S 76)), ($y + (S 6)), (S 76), (S 28))
            $y = $next
        }
        $v.Detail.Visible = [bool]$v.Detail.Text
        if ($v.Detail.Visible) { $y = Move-QraHeaderLine $v.Detail $x ($y + (S 6)) $inner }
        if ($v.Note.Visible) { $y = Move-QraHeaderLine $v.Note $x ($y + (S 16)) $inner }
        $y += S 26
        $v.Done.SetBounds($x, $y, (S 124), (S 36))
        $card = $v.DoneCard; $h = $y + (S 58)
    }
    $h = [Math]::Min($h, $v.Panel.Height)
    $card.SetBounds([int](($cw - $w) / 2), [Math]::Max(0, [int](($v.Panel.Height - $h) / 2)), $w, $h)
}
