# Quarantine Review Assistant - Organization domains screen of the Review Inbox, opened from Setup.
# Nothing is written without Save domains, and Save domains writes only org_domains in organization.json.
# ASCII only. Windows PowerShell 5.1 and PowerShell 7.6+.

function Initialize-InboxDomainsView($Ctx) {
    $panel = [Windows.Forms.Panel]::new(); $panel.BackColor = $C.Surface; $panel.Visible = $false
    $back = New-QraButton 'Back to setup' 'Link'; $card = New-QraCard
    $panel.Controls.AddRange(@($back, $card))
    $v = @{ Panel = $panel; Back = $back; Card = $card; Checks = @() }
    $v.Heading = Add-QraHeaderLabel $card 12 'Bold'
    $v.Line = Add-QraHeaderLabel $card 9.5 'Regular' $C.TextMuted
    $v.Get = New-QraButton 'Get domains from Microsoft 365' 'Secondary' $QraGlyph.Refresh
    $v.Box = [Windows.Forms.Panel]::new(); $v.Box.BackColor = $C.Surface; $v.Box.AutoScroll = $true; $v.Box.AccessibleName = 'Domains'
    $v.Effect = Add-QraHeaderLabel $card
    $v.Differs = Add-QraHeaderLabel $card 9.5 'Bold' $C.Warning
    $v.Unchecked = Add-QraHeaderLabel $card 9.5 'Regular' $C.Warning
    $v.Message = Add-QraHeaderLabel $card 9.5 'Bold' $C.Warning
    $v.Primary = New-QraButton 'Save domains' 'Primary'; $v.Cancel = New-QraButton 'Cancel' 'Secondary'
    $card.Controls.AddRange(@($v.Get, $v.Box, $v.Primary, $v.Cancel))
    foreach ($button in $back, $v.Get, $v.Primary, $v.Cancel) { $button.AccessibleName = $button.Text; $button.Font = New-Font 9.5 }
    $back.Add_Click({ param($s); $ctx = $s.FindForm().Tag; Invoke-InboxSafe $ctx { Invoke-InboxDomainCancel $ctx } })
    $v.Cancel.Add_Click({ param($s); $ctx = $s.FindForm().Tag; Invoke-InboxSafe $ctx { Invoke-InboxDomainCancel $ctx } })
    $v.Get.Add_Click({ param($s); $ctx = $s.FindForm().Tag; Invoke-InboxSafe $ctx { Invoke-InboxDomainLoad $ctx } })
    $v.Primary.Add_Click({ param($s); $ctx = $s.FindForm().Tag; $t = $s.Text; Invoke-InboxSafe $ctx { Invoke-InboxDomainAction $ctx $t } })
    Add-QraDpiControl $Ctx.Form $panel
    $Ctx.Form.Controls.Add($panel)
    $Ctx.DomainsUi = $v
}

function Show-InboxDomainView($Ctx) {
    Save-InboxReviewerName $Ctx
    if (-not $Ctx.DomainsUi) { Initialize-InboxDomainsView $Ctx }
    $Ctx.SetupVisible = $false
    $Ctx.Setup.Panel.Visible = $false
    Clear-InboxDomainResult $Ctx
    $Ctx.DomainsVisible = $true
    $Ctx.Ctl.Title.Text = 'Organization domains'; $Ctx.Ctl.Title.AutoSize = $false
    $Ctx.Form.Text = "Quarantine Review Assistant $script:InboxVersion - Organization domains"
    $Ctx.DomainsUi.Panel.Visible = $true; $Ctx.DomainsUi.Panel.BringToFront()
    Sync-InboxDetail $Ctx
    [void]$Ctx.DomainsUi.Back.Focus()
}

# Drops the loaded list. Sign-out, a new sign-in and leaving the screen all come here.
function Clear-InboxDomainResult($Ctx) {
    $Ctx.DomainsResult = $null; $Ctx.DomainsPlan = $null; $Ctx.DomainsStamp = ''; $Ctx.DomainsSaved = @(); $Ctx.DomainsMessage = ''
    if (-not $Ctx.DomainsUi) { return }
    foreach ($box in $Ctx.DomainsUi.Checks) { $box.Dispose() }
    $Ctx.DomainsUi.Checks = @()
}

function Close-InboxDomainView($Ctx) {
    if (-not $Ctx.DomainsVisible) { return }
    if ($Ctx.WorkKind -eq 'domains' -and $Ctx.Work -and -not $Ctx.Work.Cancelled) {
        $Ctx.Work.Cancelled = $true
        try { [void]$Ctx.Work.PowerShell.BeginStop($null, $null) } catch { $null = $_ } # already finished
    }
    $Ctx.DomainsVisible = $false
    Clear-InboxDomainResult $Ctx
    $Ctx.DomainsUi.Panel.Visible = $false
}

function Invoke-InboxDomainCancel($Ctx) {
    if ($Ctx.WorkKind -eq 'connect') { Invoke-InboxConnectCancel $Ctx }
    Show-InboxSetup $Ctx
}

function Invoke-InboxDomainAction($Ctx, [string]$Text) {
    switch ($Text) {
        'Sign in'      { Invoke-InboxConnect $Ctx }
        'Try again'    { Invoke-InboxDomainLoad $Ctx }
        'Save domains' { Save-InboxDomainList $Ctx }
        'Edit'         {
            if (-not (Test-Path -LiteralPath $Ctx.ConfigFile)) { Write-QraTextFile $Ctx.ConfigFile (Get-QraOrgConfigTemplate) }
            Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\notepad.exe') -ArgumentList ('"' + $Ctx.ConfigFile + '"')
        }
    }
}

function Invoke-InboxDomainLoad($Ctx) {
    if ($Ctx.Work -or -not $Ctx.SignedIn -or -not $Ctx.Session -or -not $Ctx.Capabilities.AcceptedDomains) { return }
    Clear-InboxDomainResult $Ctx
    try {
        $Ctx.Work = Invoke-RrStep $Ctx.Session { Get-RrAcceptedDomain } @{}
        $Ctx.WorkKind = 'domains'; $Ctx.WorkSessionGen = $Ctx.SessionGen
    } catch { $Ctx.DomainsMessage = 'Could not load domains. Try again.' }
    Sync-InboxDetail $Ctx
}

function Complete-InboxDomain($Ctx, $Result) {
    if (-not $Ctx.DomainsVisible) { return }
    $answer = @($Result.Output | Where-Object { $_ -and $_.PSObject.Properties['Domains'] }) | Select-Object -Last 1
    if ($Result.SessionExpired) { $Ctx.Phase = 'SessionExpired' }
    elseif ($Result.AccessDenied -or $answer.Denied) { $Ctx.Capabilities.AcceptedDomains = $false }
    elseif ($Result.Error -or -not $answer) { $Ctx.DomainsMessage = 'Could not load domains. Try again.' }
    else {
        $Ctx.DomainsResult = @($answer.Domains)
        Build-InboxDomainList $Ctx
    }
    Sync-InboxDetail $Ctx
}

# The list from the loaded answer and organization.json as it is now.
function Build-InboxDomainList($Ctx) {
    $v = $Ctx.DomainsUi
    foreach ($box in $v.Checks) { $box.Dispose() }
    $v.Checks = @()
    $file = Get-QraOrgFile $Ctx.ConfigFile
    $Ctx.DomainsStamp = $file.Stamp; $Ctx.DomainsSaved = @($file.Saved)
    $plan = Get-QraDomainPlan -Returned $Ctx.DomainsResult -Saved $file.Saved
    $Ctx.DomainsPlan = $plan
    if (-not $plan.Rows.Count) {
        $Ctx.DomainsResult = $null; $Ctx.DomainsPlan = $null
        $Ctx.DomainsMessage = 'Microsoft 365 returned no domains. Nothing changed.'
        return
    }
    $v.Box.AutoScrollPosition = [Drawing.Point]::new(0, 0)
    $v.Checks = @(foreach ($row in $plan.Rows) {
        $check = New-QraCheckBox $(if ($row.Note) { "$($row.Domain) ($($row.Note))" } else { $row.Domain })
        $check.UseMnemonic = $false; $check.BackColor = $C.Surface; $check.Font = New-Font 9.5
        $check.AccessibleName = $check.Text; $check.Tag = $row.Domain
        $check.Checked = $row.Checked
        # A name that is not a domain is shown, and cannot be checked.
        if (-not $row.Valid) { $check.ForeColor = $C.Danger; $check.AutoCheck = $false }
        $check.Add_CheckedChanged({ param($s); $ctx = $s.FindForm().Tag; Invoke-InboxSafe $ctx { Sync-InboxDomainLayout $ctx } })
        Add-QraDpiControl $Ctx.Form $check
        $v.Box.Controls.Add($check)
        $check
    })
}

function Get-InboxCheckedDomain($Ctx) {
    @($Ctx.DomainsUi.Checks | Where-Object { $_.Checked } | ForEach-Object { [string]$_.Tag })
}

function Save-InboxDomainList($Ctx) {
    $domains = @(Get-InboxCheckedDomain $Ctx)
    if (-not $Ctx.DomainsPlan -or $Ctx.DomainsPlan.Invalid -or -not $domains.Count) { return }
    try { $outcome = Save-QraOrgDomain -Path $Ctx.ConfigFile -Domains $domains -Stamp $Ctx.DomainsStamp }
    catch { $Ctx.DomainsMessage = 'Could not save. Check folder permissions.'; Sync-InboxDomainLayout $Ctx; return }
    if ($outcome -eq 'Saved') {
        # Inbox, Header check and Block list read the new domains without a restart.
        $Ctx.Domains = @(Get-QraConfiguredDomain $Ctx.ConfigFile)
        $Ctx.LocalDirty = $true
        Show-InboxSetup $Ctx
        Sync-InboxRow $Ctx
        return
    }
    if ($outcome -eq 'Changed') {
        Build-InboxDomainList $Ctx
        $Ctx.DomainsMessage = 'The settings file changed. Check the list again.'
    }
    Sync-InboxDomainLayout $Ctx
}

# Texts and buttons for the state the session, the file and the loaded list are in.
function Sync-InboxDomainText($Ctx) {
    $v = $Ctx.DomainsUi
    $loading = $Ctx.WorkKind -eq 'domains' -and $Ctx.Work -and -not $Ctx.Work.Cancelled
    $signedOut = -not $Ctx.SignedIn -or $Ctx.Phase -in 'SigningIn', 'SessionExpired'
    $badFile = (Get-QraOrgFile $Ctx.ConfigFile).State -eq 'Invalid'
    $plan = $Ctx.DomainsPlan
    $heading = 'Load your domains'; $line = 'International domains convert to ASCII.'; $primary = ''; $get = $false
    $message = [string]$Ctx.DomainsMessage; $invalid = $false
    if ($badFile) { $line = 'organization.json is not valid. Nothing changed.'; $primary = 'Edit'; $message = '' }
    elseif ($Ctx.Phase -eq 'SigningIn') { $line = 'Complete sign-in in the Microsoft window.' }
    elseif ($signedOut) { $line = 'Sign in to load domains from Microsoft 365.'; $primary = 'Sign in'; $message = '' }
    elseif ($loading) { $line = 'Loading domains...' }
    elseif (-not $Ctx.Capabilities.AcceptedDomains) { $line = 'Your role cannot load organization domains.'; $primary = 'Edit'; $message = '' }
    else {
        $get = $true
        if ($plan) {
            $heading = 'Save these domains?'
            if ($plan.Invalid) {
                $invalid = $true; $primary = 'Try again'
                $name = [string]$plan.Invalid
                if ($name.Length -gt 60) { $name = $name.Substring(0, 60) + '...' }
                $message = "! Nothing saved: $name is not a valid domain."
            } else { $primary = 'Save domains' }
        } elseif ($message -like 'Could not load*') { $primary = 'Try again' }
    }
    $list = [bool]($plan -and $get)
    $effect = if ($list -and -not $invalid) { Get-QraDomainEffect $plan.Rows $Ctx.DomainsSaved (Get-InboxCheckedDomain $Ctx) }
    $v.Heading.Text = $heading; $v.Line.Text = $line
    $v.Effect.Text = [string]$effect.Line
    $v.Differs.Text = if ($effect.Differs) { 'These domains differ from all saved ones.' } else { '' }
    $v.Unchecked.Text = if ($effect.Unchecked) { 'Unchecked domains can appear in block lists.' } else { '' }
    $v.Message.Text = $message
    $v.Message.ForeColor = if ($invalid) { $C.Danger } else { $C.Warning }
    $v.Box.Visible = $list
    $v.Get.Visible = $get
    $v.Get.Enabled = -not $Ctx.Work
    Sync-InboxTip -Ctx $Ctx -Ctl $v.Get -Text $(if ($Ctx.Work) { 'Wait for the current request to finish.' } else { '' })
    # With no list yet, loading is the one action on the screen.
    $v.Get.Variant = if ($get -and -not $primary) { 'Primary' } else { 'Secondary' }
    $v.Primary.Visible = [bool]$primary
    if ($primary) { $v.Primary.Text = $primary; $v.Primary.AccessibleName = $primary }
    $v.Primary.Enabled = if ($primary -eq 'Save domains') { [bool]$effect.Domains.Count }
        elseif ($primary -eq 'Sign in') { [bool]$Ctx.ModuleInstalled }
        elseif ($primary -eq 'Try again') { -not $Ctx.Work }
        else { $true }
    $Ctx.Ctl.BtnHdrSignIn.Visible = $signedOut -and $Ctx.Phase -ne 'SigningIn'
}

function Sync-InboxDomainLayout($Ctx) {
    $v = $Ctx.DomainsUi
    Sync-InboxDomainText $Ctx
    $Ctx.Ctl.LinkSetup.Visible = $false
    $cw = $Ctx.Form.ClientSize.Width; $ch = $Ctx.Form.ClientSize.Height
    $top = S 52
    $v.Panel.SetBounds(0, $top, $cw, [Math]::Max((S 80), ($ch - $top - (S 30))))
    $v.Back.SetBounds((S 10), (S 4), (S 106), (S 30))
    $w = [Math]::Min((S 576), ($cw - (S 32))); $inner = $w - (S 48); $x = S 24
    $y = Move-QraHeaderLine $v.Heading $x (S 20) $inner
    $y = Move-QraHeaderLine $v.Line $x ($y + (S 6)) $inner
    if ($v.Get.Visible) {
        $getW = [Math]::Min($inner, (Get-InboxTextWidth $v.Get.Text $v.Get.Font) + (S 64))
        $v.Get.SetBounds($x, ($y + (S 6)), $getW, (S 32))
        $y = $v.Get.Bottom
    }
    $after = @($v.Effect, $v.Differs, $v.Unchecked, $v.Message | Where-Object { $_.Text })
    $afterH = 0
    foreach ($label in $after) { $afterH += [Math]::Max((S 20), (Measure-Wrapped $label.Text $label.Font $inner) + (S 2)) + (S 2) }
    # The list takes what is left, and scrolls, so the buttons stay on screen.
    $room = $v.Panel.Height - (S 44)
    if ($v.Box.Visible) {
        $boxH = [Math]::Max((S 46), [Math]::Min((S ($v.Checks.Count * 30 + 16)), ($room - $y - $afterH - (S 88))))
        $v.Box.SetBounds($x, ($y + (S 10)), $inner, $boxH)
        $v.Box.AutoScrollPosition = [Drawing.Point]::new(0, 0)
        $rowW = $inner - (S 24) - [Windows.Forms.SystemInformation]::VerticalScrollBarWidth
        $rowY = S 8
        foreach ($check in $v.Checks) { $check.SetBounds((S 12), $rowY, $rowW, (S 26)); $rowY += S 30 }
        $y = $v.Box.Bottom
    }
    $y += S 6
    foreach ($label in $v.Effect, $v.Differs, $v.Unchecked, $v.Message) {
        $label.Visible = [bool]$label.Text
        if ($label.Text) { $y = (Move-QraHeaderLine $label $x $y $inner) + (S 2) }
    }
    $h = [Math]::Max((S 260), ($y + (S 68)))
    $h = [Math]::Min($h, $room)
    $buttonY = $h - (S 54)
    $priW = [Math]::Max((S 124), (Get-InboxTextWidth $v.Primary.Text $v.Primary.Font) + (S 40))
    $v.Primary.SetBounds($x, $buttonY, $priW, (S 36))
    $v.Cancel.SetBounds(($x + $inner - (S 100)), $buttonY, (S 100), (S 36))
    $v.Card.SetBounds([int](($cw - $w) / 2), [Math]::Max((S 40), [int](($v.Panel.Height - $h) / 2)), $w, $h)
}
