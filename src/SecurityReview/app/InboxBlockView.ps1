# Quarantine Review Assistant - Block list screen of the Review Inbox: one Delete and block decision.
# Previews are defanged. The clipboard gets only the values of one batch, after the file, record and policy are checked again.
# ASCII only. Windows PowerShell 5.1 and PowerShell 7.6+.
. (Join-Path $PSScriptRoot 'BlockList.ps1')

function Add-QraBlockLabel($Parent, [string]$Text = '', [string]$Style = 'Regular', $Color = $C.Text, [double]$Size = 9.5) {
    $label = [Windows.Forms.Label]::new()
    $label.UseMnemonic = $false; $label.BackColor = $C.Card; $label.ForeColor = $Color; $label.Font = New-Font $Size $Style
    $label.Text = $Text; $label.AccessibleName = $Text; $label.AutoEllipsis = $true
    Add-QraDpiControl $Parent.FindForm() $label
    $Parent.Controls.Add($label)
    $label
}

function Add-QraBlockBox($Parent, [string[]]$Lines, [string]$Name) {
    $box = [Windows.Forms.TextBox]::new()
    $box.Multiline = $true; $box.ReadOnly = $true; $box.BorderStyle = 'FixedSingle'; $box.BackColor = $C.Surface; $box.ForeColor = $C.Text
    $box.Font = [Drawing.Font]::new('Consolas', [single](S 12), [Drawing.FontStyle]::Regular, [Drawing.GraphicsUnit]::Pixel)
    $box.MaxLength = 0; $box.Text = $Lines -join "`r`n"; $box.AccessibleName = $Name; $box.Select(0, 0)
    Add-QraDpiControl $Parent.FindForm() $box
    $Parent.Controls.Add($box)
    $box
}

function Initialize-InboxBlockView($Ctx) {
    $panel = [Windows.Forms.Panel]::new(); $panel.BackColor = $C.Surface; $panel.Visible = $false
    $back = New-QraButton 'Back to inbox' 'Link'; $back.AccessibleName = 'Back to inbox'; $back.Font = New-Font 9.5
    $card = New-QraCard
    $body = [Windows.Forms.Panel]::new(); $body.BackColor = $C.Card; $body.AutoScroll = $true
    $defender = New-QraButton 'Open Defender quarantine' 'Secondary'; $defender.AccessibleName = $defender.Text; $defender.Font = New-Font 9.5
    $refresh = New-QraButton 'Refresh' 'Secondary' $QraGlyph.Refresh; $refresh.AccessibleName = 'Refresh'; $refresh.Font = New-Font 9.5
    $panel.Controls.AddRange(@($back, $card))
    $card.Controls.AddRange(@($body, $defender, $refresh))
    $v = @{ Panel = $panel; Back = $back; Card = $card; Body = $body; Defender = $defender; Refresh = $refresh; Groups = @(); Dynamic = @()
        AllText = "$([char]0x2713) All copied." }
    $v.Status = Add-QraBlockLabel $card '' 'Regular' $C.TextMuted; $v.Status.AutoEllipsis = $false; $v.Status.TextAlign = 'MiddleLeft'
    $v.AllCopied = Add-QraBlockLabel $card $v.AllText 'Bold' $C.TextMuted; $v.AllCopied.TextAlign = 'MiddleRight'
    $back.Add_Click({ param($s); $ctx = $s.FindForm().Tag; Invoke-InboxSafe $ctx { Invoke-InboxBlockClose $ctx } })
    $defender.Add_Click({ param($s); $ctx = $s.FindForm().Tag; Invoke-InboxSafe $ctx { Invoke-InboxAction $ctx 'Open Defender quarantine' } })
    $refresh.Add_Click({ param($s); $ctx = $s.FindForm().Tag; Invoke-InboxSafe $ctx { Invoke-InboxBlockRefresh $ctx } })
    Add-QraDpiControl $Ctx.Form $panel
    $Ctx.Form.Controls.Add($panel)
    $Ctx.BlockUi = $v
}

# The controls that depend on the model: rebuilt when the values change.
function Initialize-InboxBlockRow($Ctx) {
    $v = $Ctx.BlockUi; $body = $v.Body; $model = $Ctx.Block.Model
    foreach ($control in $v.Dynamic) { $control.Dispose() }
    $v.Groups = @(); $v.Note = $null; $v.LeftHead = $null; $v.LeftList = $null
    $v.Subject = Add-QraBlockLabel $body $Ctx.Block.Subject 'Bold' -Size 12
    $v.Sender = Add-QraBlockLabel $body $Ctx.Block.Sender 'Regular' $C.TextMuted; $v.Sender.TextAlign = 'MiddleRight'
    $v.Instruction = Add-QraBlockLabel $body 'Copy each group into the matching Defender tab.' 'Regular' $C.TextMuted
    $v.How = New-QraButton 'How?' 'Link'; $v.How.AccessibleName = 'How to add block entries'; $v.How.Font = New-Font 9.5
    $v.How.Add_Click({ param($s); [void][Windows.Forms.MessageBox]::Show($s.FindForm(), (Get-QraBlockHelpText), 'Block entries') })
    Add-QraDpiControl $Ctx.Form $v.How
    $body.Controls.Add($v.How)
    $index = 0
    $v.Groups = @(foreach ($group in $model.Groups) {
        $label = Add-QraBlockLabel $body "$($group.Name) ($($group.Values.Count))" 'Bold'
        $box = Add-QraBlockBox $body $group.Shown $group.Name
        $buttons = @(for ($i = 0; $i -lt $group.Batches.Count; $i++) {
            $button = New-QraButton $group.Batches[$i].Label 'Secondary'; $button.Font = New-Font 9.5
            $button.Tag = @{ Key = "$index/$i"; Name = $group.Name; Label = $group.Batches[$i].Label; Values = $group.Batches[$i].Values }
            $button.Add_Click({ param($s); $ctx = $s.FindForm().Tag; Invoke-InboxSafe $ctx { Invoke-InboxBlockCopy $ctx $s } })
            Add-QraDpiControl $Ctx.Form $button
            $body.Controls.Add($button)
            $button
        })
        $index++
        @{ Name = $group.Name; Label = $label; Box = $box; Buttons = $buttons; Lines = $group.Shown.Count }
    })
    if ($model.Groups.Name -contains 'Domains and addresses') { $v.Note = Add-QraBlockLabel $body 'Blocking a sender also blocks mail your users send to them.' 'Regular' $C.TextMuted }
    if ($model.LeftOut.Count) {
        $count = $model.LeftOut.Count
        $what = if ($count -eq 1) { 'value was' } else { 'values were' }
        $v.LeftHead = Add-QraBlockLabel $body "$([char]0x26A0) Warning:`n$count $what left out." 'Bold' $C.Warning
        $v.LeftList = Add-QraBlockBox $body @($model.LeftOut | ForEach-Object { "$($_.Value)  -  $($_.Reason)" }) 'Left out'
    }
    $v.Dynamic = @($v.Subject, $v.Sender, $v.Instruction, $v.How, $v.Note, $v.LeftHead, $v.LeftList) + @($v.Groups | ForEach-Object { $_.Label; $_.Box; $_.Buttons }) | Where-Object { $_ }
    $tab = 1
    foreach ($group in $v.Groups) { foreach ($control in @($group.Box) + $group.Buttons) { $control.TabIndex = $tab++ } }
}

# Marks, enabled state, the one primary action and the status line.
function Sync-InboxBlockState($Ctx) {
    $v = $Ctx.BlockUi; $b = $Ctx.Block
    $canCopy = $b.State -in 'ready', 'busy' -and $b.Model.Groups.Count -gt 0
    $next = $null; $left = 0
    foreach ($button in @($v.Groups | ForEach-Object { $_.Buttons })) {
        $tag = $button.Tag
        $done = $b.Copied.ContainsKey($tag.Key)
        $text = if (-not $done) { $tag.Label } elseif ($tag.Label -eq 'Copy') { "$([char]0x2713) Copied" } else { "$([char]0x2713) " + ($tag.Label -replace '^Copy ') }
        if ($button.Text -ne $text) { $button.Text = $text }
        $button.AccessibleName = "Copy $($tag.Name) $($tag.Label -replace '^Copy ?')".TrimEnd() + $(if ($done) { ', copied' })
        $button.Enabled = $canCopy
        $button.Variant = 'Secondary'
        if (-not $done) { $left++; if (-not $next) { $next = $button } }
    }
    if ($canCopy -and $next) { $next.Variant = 'Primary' }
    $v.Refresh.Enabled = $b.State -ne 'checking'
    $v.Refresh.Variant = if ($b.State -in 'stale', 'missing') { 'Primary' } else { 'Secondary' }
    $v.Defender.Variant = if ($b.State -eq 'ready' -and -not $b.Model.Groups.Count) { 'Primary' } else { 'Secondary' }
    $v.AllCopied.Visible = $canCopy -and -not $left
    $v.Status.Text = switch ($b.State) {
        'checking' { 'Checking the file...' }
        'missing'  { 'Add the file again to copy its block list.' }
        'stale'    { 'Something changed, so nothing was copied. Refresh to check again.' }
        'busy'     { 'Clipboard busy. Try again.' }
        default    { if ($b.Model.Groups.Count) { 'Delete the message in Defender.' } else { $b.Model.Reason } }
    }
    $v.Status.AccessibleName = $v.Status.Text
    $v.Status.ForeColor = if ($b.State -eq 'stale') { $C.Warning } else { $C.TextMuted }
}

function Sync-InboxBlockLayout($Ctx) {
    $v = $Ctx.BlockUi
    $cw = $Ctx.Form.ClientSize.Width; $ch = $Ctx.Form.ClientSize.Height
    $top = S 52
    $v.Panel.SetBounds(0, $top, $cw, [Math]::Max((S 80), ($ch - $top - (S 30))))
    $v.Back.SetBounds((S 10), (S 4), (S 106), (S 30))
    $v.Card.SetBounds((S 16), (S 40), ($cw - (S 32)), [Math]::Max((S 80), ($v.Panel.Height - (S 44))))
    $inner = $v.Card.ClientSize
    $foot = $inner.Height - (S 46)
    $v.Defender.SetBounds((S 18), $foot, (S 232), (S 36))
    $v.Status.SetBounds((S 262), $foot, [Math]::Max((S 120), ($inner.Width - (S 262) - (S 256))), (S 38))
    $v.Refresh.SetBounds(($inner.Width - (S 128)), $foot, (S 112), (S 36))
    $v.AllCopied.SetBounds(($inner.Width - (S 248)), $foot, (S 112), (S 36))
    $body = $v.Body
    $body.SetBounds((S 8), (S 6), ($inner.Width - (S 16)), [Math]::Max((S 40), ($foot - (S 10))))
    $body.SuspendLayout()
    $body.AutoScrollPosition = [Drawing.Point]::new(0, 0)
    $x = S 12; $labelW = S 200; $buttonsW = S 222
    $width = $body.Width - (S 24)
    $boxX = $x + $labelW
    $boxW = [Math]::Max((S 160), ($width - $labelW - $buttonsW - (S 12)))
    $senderW = [Math]::Min((S 340), [int]($width / 2))
    $v.Subject.SetBounds($x, 0, ($width - $senderW - (S 8)), (S 24))
    $v.Sender.SetBounds(($x + $width - $senderW), 0, $senderW, (S 24))
    $instructionW = (Get-InboxTextWidth $v.Instruction.Text $v.Instruction.Font) + (S 12)
    $v.Instruction.SetBounds($x, (S 28), $instructionW, (S 22))
    $v.How.SetBounds(($x + $instructionW + (S 8)), (S 26), (S 60), (S 26))
    $y = S 56

    # Each preview gets what it needs; long ones share the room that is left and scroll.
    $line = $v.Subject.Font.Height - (S 4)
    $leftH = if ($v.LeftList) { [Math]::Max((S 40), [Math]::Min(3, $Ctx.Block.Model.LeftOut.Count) * $line + (S 12)) } else { 0 }
    $room = $body.Height - $y - $(if ($v.Note) { S 20 } else { 0 }) - $leftH - $v.Groups.Count * (S 6)
    $heights = @{}; $open = $v.Groups.Count
    foreach ($group in @($v.Groups | Sort-Object { $_.Lines })) {
        $need = [Math]::Max((S 36), $group.Lines * $line + (S 10))
        $need = [Math]::Max($need, [Math]::Ceiling($group.Buttons.Count / 2) * (S 36))
        $h = [Math]::Min($need, [Math]::Max((S 54), [int]($room / $open)))
        $heights[$group.Name] = $h; $room -= $h; $open--
    }
    foreach ($group in $v.Groups) {
        $h = $heights[$group.Name]
        $group.Label.SetBounds($x, ($y + (S 6)), ($labelW - (S 6)), (S 22))
        $scrolls = $group.Lines * $line + (S 8) -gt $h
        $bars = if ($scrolls) { 'Vertical' } else { 'None' }
        if ([string]$group.Box.ScrollBars -ne $bars) { $group.Box.ScrollBars = $bars }
        $group.Box.SetBounds($boxX, $y, $boxW, $h)
        $single = $group.Buttons.Count -eq 1
        for ($i = 0; $i -lt $group.Buttons.Count; $i++) {
            $group.Buttons[$i].SetBounds(($boxX + $boxW + (S 12) + ($i % 2) * (S 112)), ($y + [int][Math]::Floor($i / 2) * (S 36)), $(if ($single) { S 118 } else { S 106 }), (S 32))
        }
        $y += $h
        if ($group.Name -eq 'Domains and addresses' -and $v.Note) { $v.Note.SetBounds($boxX, $y, $boxW, (S 20)); $y += S 20 }
        $y += S 6
    }
    if ($v.LeftList) {
        $v.LeftHead.SetBounds($x, $y, ($labelW - (S 6)), (S 40))
        $bars = if ($Ctx.Block.Model.LeftOut.Count -gt 3) { 'Vertical' } else { 'None' }
        if ([string]$v.LeftList.ScrollBars -ne $bars) { $v.LeftList.ScrollBars = $bars }
        $v.LeftList.SetBounds($boxX, $y, ($boxW + $buttonsW), $leftH)
    }
    $body.ResumeLayout()
}

function Show-InboxBlockView($Ctx) {
    $row = @($Ctx.Rows | Where-Object { $Ctx.SelectedKeys -contains $_.Key })
    if ($row.Count -ne 1 -or -not $row[0].CanCopyBlock) { return }
    $row = $row[0]
    $record = $Ctx.DecisionMap[[string]$row.Sha256]
    $model = Get-QraBlockModel $record $Ctx.ConfigFile
    if (-not $model) { return }
    Clear-InboxHeader $Ctx
    if (-not $Ctx.BlockUi) { Initialize-InboxBlockView $Ctx }
    $subject = if ($record.subject) { [string]$record.subject } else { [string]$row.Subject }
    $from = if ($record.sender) { [string]$record.sender } else { [string]$record.iocs.sender }
    $present = @($Ctx.LocalItems | Where-Object { $_.Sha256 -eq $row.Sha256 }).Count
    $Ctx.Block = @{ Key = [string]$row.Key; Hash = [string]$row.Sha256; Model = $model; Copied = @{}; State = $(if ($present) { 'ready' } else { 'missing' })
        Work = $null; Button = $null; Timer = $null
        Subject = Format-QraMessageText $subject; Sender = $(if ($from) { Format-QraLeftOutValue $from } else { '' }) }
    $Ctx.BlockVisible = $true
    $v = $Ctx.BlockUi
    $Ctx.Ctl.Title.Text = 'Decision: Delete and block'; $Ctx.Ctl.Title.AutoSize = $false
    $Ctx.Form.Text = "Quarantine Review Assistant $script:InboxVersion - Block list"
    Initialize-InboxBlockRow $Ctx
    $v.Panel.Visible = $true; $v.Panel.BringToFront()
    Sync-InboxLayout $Ctx
    Sync-InboxBlockState $Ctx
    [void]$v.Back.Focus()
}

function Clear-InboxBlockWork($Ctx) {
    $b = $Ctx.Block
    if (-not $b) { return }
    if ($b.Timer) { $b.Timer.Stop(); $b.Timer.Dispose(); $b.Timer = $null }
    if ($b.Work) { Stop-QraWork $b.Work; $b.Work = $null }
}

function Hide-InboxBlockView($Ctx) {
    Clear-InboxBlockWork $Ctx
    $Ctx.BlockVisible = $false; $Ctx.Block = $null
    $v = $Ctx.BlockUi
    if (-not $v) { return }
    $v.Panel.Visible = $false
    foreach ($control in $v.Dynamic) { $control.Dispose() }
    $v.Dynamic = @(); $v.Groups = @()
    $Ctx.Form.Text = "Quarantine Review Assistant $script:InboxVersion - Inbox"
    $Ctx.Ctl.Title.Text = 'Inbox'
    foreach ($name in 'BtnRefresh', 'BtnMore', 'BtnAddFiles') { $Ctx.Ctl[$name].Visible = $true }
    Sync-InboxView $Ctx
}

function Invoke-InboxBlockClose($Ctx) {
    Hide-InboxBlockView $Ctx
    if ($Ctx.Ctl.List.Visible) { [void]$Ctx.Ctl.List.Focus() }
}

# The check runs on its own runspace; $Button is the batch to copy afterwards, or nothing to refresh the screen.
function Invoke-InboxBlockCheck($Ctx, $Button) {
    $b = $Ctx.Block
    if ($b.Work) { return }
    $b.Button = $Button; $b.State = 'checking'
    Sync-InboxBlockState $Ctx
    $b.Work = Start-QraWork -Variables @{ BvIncoming = $Ctx.Incoming; BvReports = $Ctx.Reports; BvConfig = $Ctx.ConfigFile; BvHash = $b.Hash } -Functions $script:QraBlockFunctions -Script {
        Get-QraVerifiedBlockModel $BvIncoming $BvReports $BvConfig $BvHash
    }
    $timer = [Windows.Forms.Timer]::new(); $timer.Interval = 100; $timer.Tag = $Ctx
    $timer.Add_Tick({ param($s); $ctx = $s.Tag; Invoke-InboxSafe $ctx { Step-InboxBlockWork $ctx } })
    $b.Timer = $timer; $timer.Start()
}

function Invoke-InboxBlockCopy($Ctx, $Button) {
    if ($Ctx.Block -and $Ctx.Block.State -in 'ready', 'busy') { Invoke-InboxBlockCheck $Ctx $Button }
}

function Invoke-InboxBlockRefresh($Ctx) {
    $Ctx.DecisionMap = Read-InboxDecisionMap $Ctx.Reports
    $record = $Ctx.DecisionMap[$Ctx.Block.Hash]
    if (-not $record -or $record.final_decision -ne 'Delete and block') {
        Invoke-InboxBlockClose $Ctx
        Write-InboxResult $Ctx 'The decision for this message changed.'
        Sync-InboxRow $Ctx
        return
    }
    Invoke-InboxBlockCheck $Ctx $null
}

function Step-InboxBlockWork($Ctx) {
    $b = $Ctx.Block
    if (-not $b -or -not $b.Work -or -not (Test-QraWork $b.Work)) { return }
    $b.Timer.Stop(); $b.Timer.Dispose(); $b.Timer = $null
    $result = Complete-QraWork $b.Work
    $b.Work = $null
    $model = if (-not $result.Error) { @($result.Output | Where-Object { $_ -and $_.PSObject.Properties['Signature'] }) | Select-Object -Last 1 }
    if (-not $b.Button) {
        if (-not $model -or $model.Signature -cne $b.Model.Signature) { $b.Copied = @{} }
        if ($model) { $b.Model = $model; $b.State = 'ready'; Initialize-InboxBlockRow $Ctx; Sync-InboxBlockLayout $Ctx }
        else { $b.State = 'missing' }
    } elseif (-not $model -or $model.Signature -cne $b.Model.Signature -or @($Ctx.SelectedKeys).Count -ne 1 -or $Ctx.SelectedKeys[0] -ne $b.Key) {
        $b.Copied = @{}; $b.State = 'stale'
    } else {
        try {
            $text = $b.Button.Tag.Values -join "`r`n"
            if ($Ctx.ClipboardWriter) { & $Ctx.ClipboardWriter $text } else { [Windows.Forms.Clipboard]::SetText($text) }
            $b.Copied[$b.Button.Tag.Key] = $true; $b.State = 'ready'
        } catch { $b.State = 'busy' }
    }
    Sync-InboxBlockState $Ctx
}
