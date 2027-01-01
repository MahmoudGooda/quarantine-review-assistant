# Quarantine Review Assistant - Header check screen of the Review Inbox.
# Header text is untrusted and stays in memory: shown as plain text, never written, copied or linked.
# ASCII only. Windows PowerShell 5.1 and PowerShell 7.6+.
. (Join-Path $PSScriptRoot 'HeaderAnalysis.ps1')

$script:QraHeaderSections = @('Authentication', 'Sender addresses', 'Microsoft filtering', 'Delivery path', 'Full header')
$script:QraHeaderCategories = @{
    HPHISH = 'high confidence phishing'; HPHSH = 'high confidence phishing'; PHSH = 'phishing'; INTOS = 'phishing'; SPOOF = 'spoofing'
    DIMP = 'impersonation'; UIMP = 'impersonation'; GIMP = 'impersonation'; BIMP = 'impersonation'; MALW = 'malware'; AMP = 'malware'; SAP = 'malware'
    SPM = 'spam'; HSPM = 'high confidence spam'; OSPM = 'outbound spam'; BULK = 'bulk'; NONE = 'no category'
}

function Get-QraHeaderShortText([string]$Value) {
    $text = ConvertTo-QraHaVisible $Value
    if (-not $text) { return 'not recorded' }
    if ($text.Length -gt 200) { $text = $text.Substring(0, 200) + '...' }
    $text
}

function Get-QraHeaderHost([string]$Value) { (Get-QraHeaderShortText $Value).Replace('.', '[.]') }

function Get-QraHeaderWordCount([string[]]$Lines) { @(($Lines -join ' ') -split '\s+' | Where-Object { $_ -match '\w' }).Count }

# The wording of the screen: verdict, short reasons within the word limit, what was not checked and the five sections.
function Get-QraHeaderViewModel {
    param([Parameter(Mandatory)]$Analysis, [string]$Header, [bool]$HasDomains = $true)
    $a = $Analysis
    $flag = @{}; foreach ($f in @($a.flags)) { $flag[$f] = $true }
    $domain = if ($a.from.domain) { Get-QraHeaderHost $a.from.domain } else { 'the sender domain' }
    $address = [string]$a.from.address
    $at = $address.LastIndexOf([char]'@')
    $shownFrom = if ($at -ge 0) { $address.Substring(0, $at + 1) + $address.Substring($at + 1).Replace('.', '[.]') } elseif ($address) { $address.Replace('.', '[.]') } else { '(no sender address)' }

    $category = ([string]$a.filtering.CAT).ToUpperInvariant()
    $verdictWord = if (-not $category) { 'not recorded' } elseif ($script:QraHeaderCategories.ContainsKey($category)) { $script:QraHeaderCategories[$category] } else { 'another category' }
    $microsoft = "Microsoft verdict at receipt: $verdictWord."
    $owner = switch ($a.ownership) {
        'external' { 'Sender is outside your organization domains.' }
        'internal' { 'Sender uses one of your organization domains.' }
        default    { if ($HasDomains) { 'Sender ownership is unknown.' } else { 'Sender ownership unknown: add organization domains in Setup.' } }
    }

    # Signs that set the verdict first, so it is never shown without its reason. Each entry is one sign; a sign that does not fit the word limit is counted instead of shown.
    $signs = New-Object System.Collections.Generic.List[object]
    if ($flag.DMARC_FAIL) { $signs.Add(@("DMARC failed for $domain.")) }
    elseif ($flag.COMPAUTH_FAIL) { $signs.Add(@('Composite authentication failed.')) }
    if ($flag.GATEWAY_IN_FRONT) { $signs.Add(@('Another gateway handled this message first.', "Microsoft checked the gateway's address, not the original sender's.")) }
    if ($flag.DISPLAY_SPOOF) { $signs.Add(@('The display name shows a different domain.')) }
    if ($flag.LOOKALIKE_SENDER) { $signs.Add(@('The sender domain resembles yours.')) }
    if ($flag.REPLYTO_MISMATCH) { $signs.Add(@("Replies go to $(Get-QraHeaderHost $a.replyToDomain).")) }
    if ($flag.FROM_AMBIGUOUS) { $signs.Add(@('The From line is unclear.')) }
    if ($flag.AUTH_NOT_MICROSOFT) {
        # Without a server name this can be ordinary internal Microsoft 365 mail: claim only what is missing.
        $signs.Add(@($(if ($a.auth.source) { "Results were written by $(Get-QraHeaderHost $a.auth.source), not Microsoft 365." } else { "Microsoft's combined result is missing." })))
    }
    if ($flag.NO_AUTH) { $signs.Add(@('No authentication results are recorded.')) }
    $combined = $flag.DMARC_FAIL -or $flag.COMPAUTH_FAIL   # already covers the single methods
    if ($flag.SPF_FAIL -and -not $combined) { $signs.Add(@('SPF failed for the sending server.')) }
    if ($flag.DKIM_FAIL -and -not $combined) { $signs.Add(@('The DKIM signature check failed.')) }
    if ($flag.IDN_SENDER) { $signs.Add(@('The sender domain uses international characters.')) }
    if ($flag.FIRST_CONTACT) { $signs.Add(@('Microsoft marked this as first contact.')) }
    if ($flag.MS_PHISH -and $verdictWord -notmatch 'phishing|spoofing|impersonation') { $signs.Add(@('Microsoft added a phishing warning.')) }
    if ($flag.HEADER_UNREADABLE) { $signs.Add(@('Part of the header is unreadable.')) }

    $reasons = New-Object System.Collections.Generic.List[string]
    if ($a.truncated) { $reasons.Add('Header incomplete. Some checks could not run.') }
    $budget = 34 - (Get-QraHeaderWordCount @($microsoft, $owner))
    $used = Get-QraHeaderWordCount $reasons.ToArray()
    $left = 0
    for ($i = 0; $i -lt $signs.Count; $i++) {
        $words = Get-QraHeaderWordCount $signs[$i]
        $reserve = if ($i -lt $signs.Count - 1) { 4 } else { 0 }
        if ($left -or $used + $words + $reserve -gt $budget) { $left++; continue }
        $used += $words
        foreach ($line in $signs[$i]) { $reasons.Add($line) }
    }
    if ($left) { $reasons.Add("More signs below: $left.") }
    $reasons.Add($microsoft); $reasons.Add($owner)

    $rows = { param($pairs) @(for ($i = 0; $i -lt $pairs.Count; $i += 2) { [pscustomobject]@{ Name = $pairs[$i]; Value = $pairs[$i + 1] } }) }
    $auth = @('SPF', (Get-QraHeaderShortText $a.auth.spf), 'DKIM', (Get-QraHeaderShortText $a.auth.dkim),
        'DMARC', ((Get-QraHeaderShortText $a.auth.dmarc) + $(if ($a.auth.dmarcAction) { " (action: $(Get-QraHeaderShortText $a.auth.dmarcAction))" })),
        'Composite', $(if ([string]$a.auth.reasonText -like "$($a.auth.compauth):*") { [string]$a.auth.reasonText }
            else { (Get-QraHeaderShortText $a.auth.compauth) + $(if ($a.auth.reasonText) { ": $($a.auth.reasonText)" }) }))
    if ($a.auth.arc) { $auth += 'ARC', (Get-QraHeaderShortText $a.auth.arc) }
    if ($a.auth.source) { $auth += 'Written by', (Get-QraHeaderHost $a.auth.source) }
    if ($flag.GATEWAY_IN_FRONT) { $auth += 'Gateway', "handled it first $(if ($a.auth.gatewaySource) { '(' + (Get-QraHeaderHost $a.auth.gatewaySource) + ')' })".Trim() }
    if ($a.auth.otherCopies) { $auth += 'Other copies', "$($a.auth.otherCopies) lower, not used" }
    $addresses = @('From', $shownFrom, 'Display name', (Get-QraHeaderShortText $a.from.name), 'Reply-To domain', (Get-QraHeaderHost $a.replyToDomain),
        'Return-Path domain', (Get-QraHeaderHost $a.returnPathDomain), 'Sender domain', (Get-QraHeaderHost $a.senderDomain))
    $filtering = @(foreach ($p in $a.filtering.PSObject.Properties) { $p.Name; (Get-QraHeaderHost ([string]$p.Value)) })
    if (-not $filtering.Count) { $filtering = @('Filtering', 'not recorded') }
    $path = @()
    $number = 0
    foreach ($hop in @($a.hops)) {
        $number++
        $when = 'time not recorded'
        if ($hop.timeUtc) {
            $utc = [datetime]::ParseExact(([string]$hop.timeUtc), "yyyy-MM-dd HH:mm:ss 'UTC'", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AssumeUniversal')
            $when = $utc.ToString('dd-MM HH:mm', [Globalization.CultureInfo]::InvariantCulture)
        }
        $note = if ($hop.clockSkew) { ', clocks disagree' } elseif ($null -ne $hop.delaySeconds) { ", after $($hop.delaySeconds) s" } else { '' }
        $path += "Hop $number", "from $(Get-QraHeaderHost $hop.from) by $(Get-QraHeaderHost $hop.by), $when$note"
    }
    if (-not $path.Count) { $path = @('Path', 'not recorded') }
    $full = @(([string]$Header) -split '\r\n|\n|\r' | ForEach-Object { ConvertTo-QraHaVisible $_ }) -join "`r`n"

    $mark = switch ($a.verdict) { 'problems' { "$([char]0x2715) Problems" } 'look_closer' { '! Look closer' } default { "$([char]0x2022) No header flags" } }
    [pscustomobject]@{
        Verdict = [string]$a.verdict; VerdictText = $mark; Sender = $shownFrom; Reasons = $reasons.ToArray()
        NotChecked = 'Not checked: links, attachments.'
        Sections = @(
            [pscustomobject]@{ Title = 'Authentication'; Rows = (& $rows $auth); Text = '' }
            [pscustomobject]@{ Title = 'Sender addresses'; Rows = (& $rows $addresses); Text = '' }
            [pscustomobject]@{ Title = 'Microsoft filtering'; Rows = (& $rows $filtering); Text = '' }
            [pscustomobject]@{ Title = 'Delivery path'; Rows = (& $rows $path); Text = '' }
            [pscustomobject]@{ Title = 'Full header'; Rows = @(); Text = $full }
        )
    }
}

# ---- The window part. Uses the UI kit and the inbox context of InboxWindow.ps1.
function Add-QraHeaderLabel($Parent, [double]$Size = 9.5, [string]$Style = 'Regular', $Color = $C.Text) {
    $label = [Windows.Forms.Label]::new()
    $label.UseMnemonic = $false; $label.BackColor = $C.Card; $label.ForeColor = $Color; $label.Font = New-Font $Size $Style
    Add-QraDpiControl $Parent.FindForm() $label
    $Parent.Controls.Add($label)
    $label
}

function Initialize-InboxHeaderView($Ctx) {
    $panel = [Windows.Forms.Panel]::new(); $panel.BackColor = $C.Surface; $panel.Visible = $false
    $back = New-QraButton 'Back to inbox' 'Link'; $back.AccessibleName = 'Back to inbox'
    $card = New-QraCard
    $body = [Windows.Forms.Panel]::new(); $body.BackColor = $C.Card; $body.AutoScroll = $true
    $analyze = New-QraButton 'Analyze in Sandbox' 'Primary' $QraGlyph.Play; $analyze.Font = New-Font 9.5 'Bold'
    $analyze.AccessibleName = 'Analyze in Sandbox'
    $panel.Controls.AddRange(@($back, $card))
    $queueHint = Add-QraHeaderLabel $card 9 'Regular' $C.TextMuted
    $queueHint.AccessibleName = 'Sandbox availability'
    $card.Controls.AddRange(@($body, $analyze))
    $analyze.Add_Click({ param($s); $ctx = $s.FindForm().Tag; Invoke-InboxSafe $ctx { Request-InboxSandbox $ctx @($ctx.HeaderKey) } })
    $v = @{ Panel = $panel; Back = $back; Card = $card; Body = $body; Analyze = $analyze; QueueHint = $queueHint; Rows = @(); Reasons = @(); Toggles = [ordered]@{}; Model = $null }
    $v.Subject = Add-QraHeaderLabel $body 12 'Bold'
    $v.Sender = Add-QraHeaderLabel $body 9.5 'Regular' $C.TextMuted
    $v.Verdict = Add-QraHeaderLabel $body 12 'Bold'
    $v.Scope = Add-QraHeaderLabel $body 9.5 'Bold'; $v.Scope.Text = 'Header analysis only. Message content was not inspected.'
    $v.Skipped = Add-QraHeaderLabel $body 9.5 'Regular' $C.TextMuted
    $v.Line = [Windows.Forms.Label]::new(); $v.Line.BackColor = $C.Border; $body.Controls.Add($v.Line)
    $index = 1
    foreach ($title in $script:QraHeaderSections) {
        $button = New-QraButton $title 'Link'; $button.Tag = $title; $button.TabIndex = $index++
        $button.Add_Click({ param($s); $ctx = $s.FindForm().Tag; $ctx.HeaderOpen = if ($ctx.HeaderOpen -eq $s.Tag) { '' } else { [string]$s.Tag }; Invoke-InboxSafe $ctx { Sync-InboxHeaderLayout $ctx -Reveal $ctx.HeaderOpen } })
        $body.Controls.Add($button)
        $v.Toggles[$title] = $button
    }
    $full = [Windows.Forms.TextBox]::new()
    $full.Multiline = $true; $full.ReadOnly = $true; $full.ScrollBars = 'Both'; $full.WordWrap = $false
    $full.MaxLength = 0; $full.BackColor = $C.Card; $full.ForeColor = $C.Text; $full.AccessibleName = 'Full header'
    $full.Font = [Drawing.Font]::new('Consolas', [single](S 12), [Drawing.FontStyle]::Regular, [Drawing.GraphicsUnit]::Pixel)
    $full.TabIndex = $index; $full.Visible = $false
    $body.Controls.Add($full)
    $v.Full = $full
    $back.TabIndex = 0
    $back.Add_Click({ param($s); $ctx = $s.FindForm().Tag; Invoke-InboxSafe $ctx { Invoke-InboxHeaderCancel $ctx } })
    foreach ($parent in $card, $body) {
        $parent.Add_MouseMove({ param($s, $e); $ctx = $s.FindForm().Tag; Sync-InboxDisabledTipHover $ctx $s $e.X $e.Y })
        $parent.Add_MouseLeave({ param($s); $ctx = $s.FindForm().Tag; Clear-InboxDisabledTip $ctx $s })
    }
    Add-QraDpiControl $Ctx.Form $panel
    $Ctx.Form.Controls.Add($panel)
    $Ctx.HeaderUi = $v
}

# The one reason the reviewer can act on leads to where it is fixed.
function Add-InboxSetupLink($Ctx, $Parent, [string]$Text) {
    $link = New-QraButton $Text 'Link'
    $link.Font = New-Font 9.5; $link.AccessibleName = $Text
    $link.Add_Click({ param($s); $ctx = $s.FindForm().Tag; Invoke-InboxSafe $ctx { Show-InboxSetup $ctx } })
    Add-QraDpiControl $Ctx.Form $link
    $Parent.Controls.Add($link)
    $link
}

function Show-InboxHeaderView($Ctx) {
    $row = @($Ctx.Rows | Where-Object { $_.Key -eq $Ctx.HeaderView.Key }) | Select-Object -First 1
    if (-not $row) { return }
    if (-not $Ctx.HeaderUi) { Initialize-InboxHeaderView $Ctx }
    $v = $Ctx.HeaderUi
    $has = if ($Ctx.HeaderView.ContainsKey('HasDomains')) { [bool]$Ctx.HeaderView.HasDomains } else { $true }
    $model = Get-QraHeaderViewModel -Analysis $Ctx.HeaderView.Analysis -Header $Ctx.HeaderView.Header -HasDomains $has
    $v.Model = $model
    foreach ($label in $v.Reasons) { $label.Dispose() }
    $v.Reasons = @(foreach ($reason in $model.Reasons) {
        if ($reason -like '*add organization domains in Setup.') { Add-InboxSetupLink $Ctx $v.Body $reason }
        else { $l = Add-QraHeaderLabel $v.Body; $l.Text = $reason; $l }
    })
    $v.Subject.Text = if ($row.Subject) { [string]$row.Subject } else { '(no subject)' }
    $v.Sender.Text = $model.Sender
    $v.Verdict.Text = $model.VerdictText
    $v.Verdict.ForeColor = if ($model.Verdict -eq 'problems') { $C.Danger } elseif ($model.Verdict -eq 'look_closer') { $C.Warning } else { $C.Text }
    $v.Skipped.Text = $model.NotChecked
    $v.Full.Text = $model.Sections[4].Text
    $v.Full.Select(0, 0)
    $v.ShowAnalyze = $row.Status -notin 'Released', 'Denied'
    $Ctx.HeaderOpen = ''; $Ctx.HeaderVisible = $true
    $Ctx.Ctl.Title.Text = 'Header check'
    $Ctx.Form.Text = "Quarantine Review Assistant $script:InboxVersion - Header check"
    $v.Panel.Visible = $true; $v.Panel.BringToFront()
    $v.Body.AutoScrollPosition = [Drawing.Point]::new(0, 0)
    Sync-InboxLayout $Ctx
    [void]$v.Back.Focus()
}

function Hide-InboxHeaderView($Ctx) {
    $v = $Ctx.HeaderUi
    $Ctx.HeaderVisible = $false
    if (-not $v) { return }
    $v.Panel.Visible = $false
    $v.Full.Clear(); $v.Model = $null
    foreach ($label in @($v.Reasons) + @($v.Rows)) { $label.Dispose() }
    $v.Reasons = @(); $v.Rows = @()
    $v.Subject.Text = ''; $v.Sender.Text = ''
    $Ctx.Form.Text = "Quarantine Review Assistant $script:InboxVersion - Inbox"
    $Ctx.Ctl.Title.Text = 'Inbox'
    foreach ($name in 'BtnRefresh', 'BtnMore', 'BtnAddFiles') { $Ctx.Ctl[$name].Visible = $true }
    Sync-InboxView $Ctx
    if ($Ctx.Ctl.List.Visible) { [void]$Ctx.Ctl.List.Focus() }
}

function Move-QraHeaderLine($Label, [int]$X, [int]$Y, [int]$Width) {
    $height = [Math]::Max((S 20), (Measure-Wrapped $Label.Text $Label.Font $Width) + (S 2))
    $Label.AccessibleName = $Label.Text
    $Label.SetBounds($X, $Y, $Width, $height)
    $Y + $height
}

function Sync-InboxHeaderLayout($Ctx, [string]$Reveal = '') {
    $v = $Ctx.HeaderUi
    $row = $Ctx.Rows | Where-Object { $_.Key -eq $Ctx.HeaderKey } | Select-Object -First 1
    $hasFile = $row.HasLocalPackage -and $row.Sha256
    $canDownload = Test-InboxDownloadable $Ctx $row
    $v.Analyze.Enabled = [bool](($hasFile -or $canDownload) -and $row.Status -in 'New','Headers checked','Not reviewed' -and -not $Ctx.QueuePending -and -not $Ctx.QueueRefreshPending)
    $v.Analyze.Text = if ($row.Status -eq 'Not reviewed') { 'Reopen Sandbox' } else { 'Analyze in Sandbox' }
    $v.Analyze.AccessibleName = $v.Analyze.Text
    $v.QueueHint.Text = if (-not $hasFile -and -not $canDownload) { 'Add a file to Incoming before opening the Sandbox.' } else { '' }
    Sync-InboxTip -Ctx $Ctx -Ctl $v.Analyze -Text $v.QueueHint.Text
    $cw = $Ctx.Form.ClientSize.Width; $ch = $Ctx.Form.ClientSize.Height
    $top = S 52
    $v.Panel.SetBounds(0, $top, $cw, [Math]::Max((S 80), ($ch - $top - (S 30))))
    $v.Back.SetBounds((S 10), (S 4), (S 106), (S 30))   # where the Setup screen has it
    $v.Card.SetBounds((S 16), (S 40), ($cw - (S 32)), [Math]::Max((S 80), ($v.Panel.Height - (S 44))))
    $inner = $v.Card.ClientSize
    $v.Analyze.Visible = [bool]$v.ShowAnalyze
    $footer = if ($v.ShowAnalyze) { S 56 } else { S 6 }
    $v.Analyze.SetBounds((S 18), ($inner.Height - (S 48)), (S 210), (S 38))
    $v.QueueHint.Visible = $v.ShowAnalyze -and [bool]$v.QueueHint.Text
    $v.QueueHint.SetBounds((S 238), ($inner.Height - (S 38)), [Math]::Max(0, $inner.Width - (S 246)), (S 24))
    $body = $v.Body
    $body.SetBounds((S 8), (S 8), ($inner.Width - (S 16)), [Math]::Max((S 40), ($inner.Height - $footer - (S 8))))
    $body.SuspendLayout()
    $scroll = -$body.AutoScrollPosition.Y   # a refresh behind this screen must not move the reader
    $body.AutoScrollPosition = [Drawing.Point]::new(0, 0)
    $x = S 12; $width = [Math]::Max((S 120), ($body.Width - (S 40) - [Windows.Forms.SystemInformation]::VerticalScrollBarWidth))
    $y = Move-QraHeaderLine $v.Subject $x (S 8) $width
    $y = Move-QraHeaderLine $v.Sender $x $y $width
    $y = Move-QraHeaderLine $v.Verdict $x ($y + (S 6)) $width
    $y = Move-QraHeaderLine $v.Scope $x $y $width
    $y = Move-QraHeaderLine $v.Skipped $x $y $width
    $v.Line.SetBounds($x, ($y + (S 6)), $width, (S 1))
    $y += S 14
    foreach ($label in $v.Reasons) {
        $y = (Move-QraHeaderLine $label $x $y $width) + (S 2)
        if ($label -is [Windows.Forms.Button]) { $label.Width = [Math]::Min($width, (Get-InboxTextWidth $label.Text $label.Font) + (S 16)) }
    }
    $y += S 4

    foreach ($label in $v.Rows) { $label.Dispose() }
    $v.Rows = @()
    $v.Full.Visible = $false
    $rowX = $x; $revealTop = -1; $revealBottom = 0
    foreach ($title in $script:QraHeaderSections) {
        $button = $v.Toggles[$title]
        $open = $Ctx.HeaderOpen -eq $title
        $button.Text = "$([char]$(if ($open) { 0x25BE } else { 0x25B8 })) $title"
        $button.AccessibleName = "$title, $(if ($open) { 'expanded' } else { 'collapsed' })"
        $w = (Get-InboxTextWidth $button.Text $button.Font) + (S 28)
        if ($rowX -gt $x -and ($open -or $rowX + $w -gt $x + $width)) { $y += S 30; $rowX = $x }
        $button.SetBounds($rowX, $y, $w, (S 28))
        $rowX += $w + (S 8)
        if (-not $open) { continue }
        $openTop = $y
        $y += S 30; $rowX = $x
        $section = @($v.Model.Sections | Where-Object Title -eq $title)[0]
        foreach ($row in $section.Rows) {
            $name = Add-QraHeaderLabel $body 9.5 'Regular' $C.TextMuted; $name.Text = $row.Name
            $value = Add-QraHeaderLabel $body; $value.Text = $row.Value
            $v.Rows += $name, $value
            $bottom = Move-QraHeaderLine $value ($x + (S 180)) $y ($width - (S 180))
            $name.AccessibleName = $row.Name; $name.SetBounds(($x + (S 20)), $y, (S 156), (S 20))
            $value.AccessibleName = "$($row.Name): $($row.Value)"
            $y = [Math]::Max($bottom, $y + (S 20)) + (S 2)
        }
        if ($title -eq 'Full header') {
            $v.Full.Visible = $true
            $v.Full.SetBounds($x, $y, $width, [Math]::Max((S 200), ($body.Height - (S 40))))   # one screenful once scrolled to
            $y = $v.Full.Bottom + (S 4)
        }
        if ($title -eq $Reveal) { $revealTop = $openTop; $revealBottom = $y }
    }
    $body.ResumeLayout()
    # A section that was just opened comes into view, as much of it as fits below its own heading.
    if ($revealTop -ge 0) { $scroll = [Math]::Min($revealTop, [Math]::Max($scroll, $revealBottom - $body.ClientSize.Height)) }
    $body.AutoScrollPosition = [Drawing.Point]::new(0, $scroll)
}
