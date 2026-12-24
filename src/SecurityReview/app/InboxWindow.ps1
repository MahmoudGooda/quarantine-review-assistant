# Quarantine Review Assistant - Review Inbox window (host).
# Reuses InboxState.ps1, QraUi.ps1, ReleaseRequests.ps1, and PowerShellEngine.ps1.
# ASCII only. Windows PowerShell 5.1 and PowerShell 7.6+.
param(
    [string]$Incoming = '',
    [string]$Reports = '',
    [string]$StateDir = '',
    [string]$ConfigFile = '',
    [string]$Screenshot = '',
    [int]$ScreenshotDpi = 0,
    [string]$ScreenshotSize = '',
    [switch]$NoAutoStart
)

$script:InboxVersion = '2.3.5'
$script:InboxQuarantineUrl = 'https://security.microsoft.com/quarantine'
$script:QraDeferredHelp = @{
    Session       = 'Sign-in and live list loading are deferred until Step 4b-2.'
    Setup         = 'Setup view is deferred until Step 4c.'
    CheckHeaders  = 'Header check is deferred until Step 5.'
    CopyBlockList = 'Block list view is deferred until Step 5.'
    Sandbox       = 'Sandbox launch and queue are deferred until Step 6.'
}

function Test-InboxBadPath([string]$Value, [string]$ParamName) {
    if ([string]::IsNullOrWhiteSpace($Value) -or $Value.Trim() -match '^(?i)(?:\$?true|\$?false)\z' -or $Value -match '[\x00-\x1F"<>|*?]') {
        throw "Invalid -$ParamName path: '$Value'. Pass a folder path, not a boolean."
    }
}
foreach ($pair in @(@('Incoming', $Incoming), @('Reports', $Reports), @('StateDir', $StateDir), @('ConfigFile', $ConfigFile), @('Screenshot', $Screenshot))) {
    if ($pair[1]) { Test-InboxBadPath $pair[1] $pair[0] }
}

$script:InboxRoot = Split-Path -Parent $PSScriptRoot
if (-not $Incoming) { $Incoming = Join-Path $script:InboxRoot 'Incoming' }
if (-not $Reports) { $Reports = Join-Path $script:InboxRoot 'Reports' }
if (-not $StateDir) { $StateDir = Join-Path $script:InboxRoot 'State' }
if (-not $ConfigFile) { $ConfigFile = Join-Path $script:InboxRoot 'config\organization.json' }

. (Join-Path $PSScriptRoot 'PowerShellEngine.ps1')
$script:InboxDirect = (-not $NoAutoStart) -and (-not $Screenshot) -and ($env:USERNAME -ne 'WDAGUtilityAccount')
if ($script:InboxDirect) {
    $handoff = Invoke-QraEngineHandoff -ScriptPath $PSCommandPath
    if (-not $handoff.Continue) { exit $handoff.ExitCode }
}

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
try { [System.Windows.Forms.Application]::SetCompatibleTextRenderingDefault($false) } catch { $null = $_ }
if ($Screenshot) { $env:QRA_DPI_MODE = 'system' }
. (Join-Path $PSScriptRoot 'QraUi.ps1')
. (Join-Path $PSScriptRoot 'ReleaseRequests.ps1')
. (Join-Path $PSScriptRoot 'InboxState.ps1')

if ($ScreenshotDpi -gt 0) { Set-QraEmulatedDpi $ScreenshotDpi }
elseif ($script:QraPerMonitor -and -not $NoAutoStart) { Set-QraEmulatedDpi (Get-QraMonitorDpi) }

function Get-InboxLocalFile([string]$Directory) {
    if (-not $Directory -or -not (Test-Path -LiteralPath $Directory -PathType Container)) { return @() }
    try {
        @(Get-ChildItem -LiteralPath $Directory -File -Force -ErrorAction Stop |
            Where-Object { $_.Name -ne 'PLACE_ZIP_HERE.txt' -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } |
            Sort-Object LastWriteTime -Descending)
    } catch { @() }
}

function Read-InboxDecisionMap([string]$Directory, [hashtable]$Cache = $null) {
    $map = @{}
    if (-not $Directory -or -not (Test-Path -LiteralPath $Directory -PathType Container)) { return $map }
    try {
        $files = @(Get-ChildItem -LiteralPath $Directory -File -Filter 'Decision-*.json' -ErrorAction Stop |
            Where-Object { $_.Name -notlike '*-report.json' -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } |
            Sort-Object LastWriteTimeUtc, Name)
        $seen = @{}
        foreach ($f in $files) {
            $sig = '{0}|{1}|{2}' -f $f.Name, $f.Length, $f.LastWriteTimeUtc.Ticks
            $seen[$sig] = $true
            if ($Cache -and $Cache.ContainsKey($sig)) { $rec = $Cache[$sig] } else {
                $rec = $null
                try {
                    $r = [IO.File]::ReadAllText($f.FullName) | ConvertFrom-Json -ErrorAction Stop
                    if ($r -is [pscustomobject] -and $r.record_complete -is [bool] -and $r.record_complete -and
                        $r.input_sha256 -is [string] -and $r.input_sha256 -match '\A[0-9a-f]{64}\z' -and
                        $r.final_decision -is [string] -and $r.final_decision.Trim()) { $rec = $r }
                } catch { $null = $_ }
                if ($Cache) { $Cache[$sig] = $rec }
            }
            if ($rec) { $map[([string]$rec.input_sha256).ToLowerInvariant()] = $rec }
        }
        if ($Cache) { foreach ($k in @($Cache.Keys)) { if (-not $seen.ContainsKey($k)) { $Cache.Remove($k) } } }
    } catch { $null = $_ }
    $map
}

function Get-InboxTextWidth([string]$Text, $Font) {
    $fl = [System.Windows.Forms.TextFormatFlags]::NoPadding -bor [System.Windows.Forms.TextFormatFlags]::SingleLine -bor [System.Windows.Forms.TextFormatFlags]::NoPrefix
    [System.Windows.Forms.TextRenderer]::MeasureText($Text, $Font, (New-Object System.Drawing.Size(4000, 100)), $fl).Width
}

function Get-InboxDeferredReason([string]$Action) {
    switch ($Action) {
        { $_ -in 'Sign in', 'Try again', 'Cancel' } { return $script:QraDeferredHelp.Session }
        'Open setup'                                { return $script:QraDeferredHelp.Setup }
        { $_ -in 'Check headers' }                  { return $script:QraDeferredHelp.CheckHeaders }
        'Copy block list'                           { return $script:QraDeferredHelp.CopyBlockList }
        { $_ -in 'Analyze in Sandbox', 'Reopen Sandbox' } { return $script:QraDeferredHelp.Sandbox }
        default                                     { return '' }
    }
}

function Invoke-InboxSafe($Ctx, [scriptblock]$Action) {
    try { & $Action } catch {
        $Ctx.BannerText = 'Warning: Could not complete that action.'
        $Ctx.BannerTone = 'Neutral'
        if ($Ctx.Ctl -and $Ctx.Ctl.LblDetail2) { $Ctx.Ctl.LblDetail2.Text = $Ctx.BannerText }
        if ($Ctx.Ctl -and $Ctx.Ctl.BtnAddFiles) { $Ctx.Ctl.BtnAddFiles.Enabled = $true }
        if ($Ctx.Ctl -and $Ctx.Ctl.BtnMore) { $Ctx.Ctl.BtnMore.Enabled = $true }
    }
}

function Sync-InboxHashResult($Ctx) {
    if (-not $Ctx.HashWork -or -not (Test-QraWork $Ctx.HashWork)) { return }
    $res = Complete-QraWork $Ctx.HashWork
    $Ctx.HashWork = $null
    if ($res.Error) { return }
    $map = @{}
    foreach ($o in @($res.Output)) { if ($o -and $o.Path -and $o.Hash) { $map[[string]$o.Path] = ([string]$o.Hash).ToLowerInvariant() } }
    if ($Ctx.HashKey -and $Ctx.HashKey -eq $Ctx.ExpectedHashKey) { $Ctx.IncomingHashes = $map }
}

function Sync-InboxLocal($Ctx) {
    $files = @(Get-InboxLocalFile $Ctx.Incoming)
    $Ctx.LocalFiles = $files
    $Ctx.DecisionMap = Read-InboxDecisionMap $Ctx.Reports $Ctx.DecisionCache
    $key = (@($files | Sort-Object FullName | ForEach-Object { '{0}|{1}|{2}' -f $_.FullName, $_.Length, $_.LastWriteTimeUtc.Ticks }) -join ';')
    if ($key -ne $Ctx.ExpectedHashKey) {
        $Ctx.ExpectedHashKey = $key
        $Ctx.IncomingHashes = @{}
        if ($files.Count -gt 0 -and -not $Ctx.HashWork -and -not $Ctx.NoAutoStart) {
            try {
                $Ctx.HashKey = $key
                $paths = @($files | ForEach-Object { [string]$_.FullName })
                $Ctx.HashWork = Start-QraWork {
                    foreach ($p in $packagePaths) {
                        [pscustomobject]@{ Path = $p; Hash = (Get-FileHash -LiteralPath $p -Algorithm SHA256 -ErrorAction Stop).Hash }
                    }
                } -Variables @{ packagePaths = $paths }
            } catch { $Ctx.HashWork = $null }
        }
    }
    $enriched = @(foreach ($f in $files) {
        $sha = if ($Ctx.IncomingHashes.ContainsKey([string]$f.FullName)) { [string]$Ctx.IncomingHashes[[string]$f.FullName] } else { '' }
        [pscustomobject]@{ Name = [string]$f.Name; LastWriteTime = $f.LastWriteTime; Sha256 = $sha }
    })
    $Ctx.LocalItems = $enriched
    $inboxState = @(Read-QraInboxState -Path (Join-Path $Ctx.StateDir 'inbox.json'))
    $Ctx.Rows = @(Merge-QraInboxRow -Requests @($Ctx.RemoteRows) -LocalFiles $enriched -Decisions $Ctx.DecisionMap -InboxState $inboxState -QueueState @{} -ExportOn $true -ConfigPath $Ctx.ConfigFile)
}

function Sync-InboxLayout($Ctx) {
    if (-not $Ctx -or -not $Ctx.Form -or $Ctx.Form.IsDisposed -or $script:QraDpiBusy) { return }
    Use-QraFormDpi $Ctx.Form
    $k = $Ctx.Ctl
    $cw = $Ctx.Form.ClientSize.Width
    $ch = $Ctx.Form.ClientSize.Height
    $pad = S 16
    $hh = S 52
    $k.Header.SetBounds(0, 0, $cw, $hh)
    $k.Title.SetBounds((S 20), (S 10), (S 200), (S 32))
    $setupW = S 56
    $k.LinkSetup.SetBounds(($cw - $setupW - $pad), (S 13), $setupW, (S 26))
    $hdrBtnW = S 84
    $k.BtnHdrSignIn.SetBounds(($k.LinkSetup.Left - $hdrBtnW - (S 12)), (S 11), $hdrBtnW, (S 30))
    $authRight = if ($k.BtnHdrSignIn.Visible) { $k.BtnHdrSignIn.Left - (S 12) } else { $k.LinkSetup.Left - (S 12) }
    $authW = [Math]::Max((S 120), (S 260))
    $k.LblAuth.SetBounds(($authRight - $authW), (S 14), $authW, (S 24))

    $tbY = $hh + (S 8)
    $btnH = S 32
    $k.BtnRefresh.SetBounds($pad, $tbY, (S 102), $btnH)
    $k.BtnAddFiles.SetBounds(($k.BtnRefresh.Right + (S 8)), $tbY, (S 116), $btnH)
    $k.BtnMore.SetBounds(($cw - $pad - (S 80)), $tbY, (S 80), $btnH)

    $footH = S 24
    $k.LblFooter.SetBounds((S 20), ($ch - $footH), ($cw - (S 40)), (S 20))
    $contentTop = $tbY + $btnH + (S 8)
    if ($k.NoticeBar.Visible) {
        $nbH = S 46
        $k.NoticeBar.SetBounds($pad, $contentTop, ($cw - 2 * $pad), $nbH)
        $nbBtnW = S 226
        $k.BtnNotice.SetBounds(($k.NoticeBar.Width - $nbBtnW - (S 10)), (S 6), $nbBtnW, (S 34))
        $k.LblNotice.SetBounds((S 14), (S 11), ($k.BtnNotice.Left - (S 24)), (S 24))
        $contentTop += $nbH + (S 8)
    }

    $areaBottom = $ch - $footH - (S 6)
    if ($k.EmptyCard.Visible) {
        $ecW = [Math]::Min((S 500), ($cw - 2 * $pad))
        $ecH = S 184
        $k.EmptyCard.SetBounds([int](($cw - $ecW) / 2), ($contentTop + [Math]::Max((S 12), [int](($areaBottom - $contentTop - $ecH) / 2))), $ecW, $ecH)
        $k.LblEmpty.SetBounds((S 24), (S 36), ($ecW - (S 48)), (S 44))
        $ebW1 = S 124; $ebW2 = S 116
        $gap = S 12
        $startX = [int](($ecW - $(if ($k.BtnEmptySec.Visible) { $ebW1 + $gap + $ebW2 } else { $ebW1 })) / 2)
        $k.BtnEmptyPri.SetBounds($startX, (S 108), $ebW1, (S 38))
        $k.BtnEmptySec.SetBounds(($k.BtnEmptyPri.Right + $gap), (S 108), $ebW2, (S 38))
        return
    }

    $dw = $cw - 2 * $pad
    $priW = if ($k.BtnPrimary.Visible) { [Math]::Max((S 140), [Math]::Min((S 232), (Get-InboxTextWidth $k.BtnPrimary.Text $k.BtnPrimary.Font) + (S 48))) } else { 0 }
    $secW = if ($k.BtnSec1.Visible) { [Math]::Max((S 120), [Math]::Min((S 226), (Get-InboxTextWidth $k.BtnSec1.Text $k.BtnSec1.Font) + (S 42))) } else { 0 }
    $rightEdge = $dw - (S 16)
    if ($k.BtnPrimary.Visible) { $rightEdge -= $priW + (S 10) }
    if ($k.BtnSec1.Visible) { $rightEdge -= $secW + (S 10) }
    $textW = [Math]::Max((S 120), ($rightEdge - (S 16)))
    $d1H = if ($k.LblDetail1.Text) { [Math]::Max((S 20), (Measure-Wrapped $k.LblDetail1.Text $k.LblDetail1.Font $textW) + (S 2)) } else { 0 }
    $d2H = if ($k.LblDetail2.Text) { [Math]::Max((S 20), (Measure-Wrapped $k.LblDetail2.Text $k.LblDetail2.Font $textW) + (S 2)) } else { 0 }
    $needDetH = (S 62) + $d1H + $(if ($d2H -gt 0) { (S 2) + $d2H } else { 0 }) + (S 10)
    $detH = [Math]::Max((S 122), $needDetH)
    $listH = [Math]::Max((S 80), ($areaBottom - $contentTop - $detH - (S 8)))
    $k.List.SetBounds($pad, $contentTop, $dw, $listH)
    $avail = $k.List.ClientSize.Width - (S 2)
    if ($avail -gt 0 -and $k.List.Columns.Count -eq 7) {
        $wRec = S 96; $wSend = S 184; $wType = S 146; $wExp = S 62; $wHdr = S 122; $wStat = S 120
        $wSubj = [Math]::Max((S 120), ($avail - ($wRec + $wSend + $wType + $wExp + $wHdr + $wStat)))
        $widths = @($wRec, $wSend, $wSubj, $wType, $wExp, $wHdr, $wStat)
        for ($i = 0; $i -lt 7; $i++) { $k.List.Columns[$i].Width = $widths[$i] }
    }
    $k.DetailCard.SetBounds($pad, ($k.List.Bottom + (S 8)), $dw, $detH)
    $btnEdge = $k.DetailCard.ClientSize.Width - (S 16)
    if ($k.BtnPrimary.Visible) {
        $k.BtnPrimary.SetBounds(($btnEdge - $priW), (S 40), $priW, (S 38))
        $btnEdge = $k.BtnPrimary.Left - (S 10)
    }
    if ($k.BtnSec1.Visible) { $k.BtnSec1.SetBounds(($btnEdge - $secW), (S 40), $secW, (S 38)) }
    $k.LblDetTitle.SetBounds((S 16), (S 12), $textW, (S 24))
    $k.LblDetSub.SetBounds((S 16), (S 38), $textW, (S 20))
    $k.LblDetail1.Visible = ($d1H -gt 0)
    if ($d1H -gt 0) { $k.LblDetail1.SetBounds((S 16), (S 62), $textW, $d1H) }
    $k.LblDetail2.Visible = ($d2H -gt 0)
    if ($d2H -gt 0) { $k.LblDetail2.SetBounds((S 16), ((S 62) + $d1H + (S 2)), $textW, $d2H) }
}

function Format-InboxChipText($Chip) {
    $sym = switch ($Chip.Symbol) { 'X' { [string][char]0x2715 } '!' { '!' } '-' { [string][char]0x2022 } default { '' } }
    if ($sym) { "$sym $($Chip.Label)" } else { [string]$Chip.Label }
}

function Invoke-InboxSort($Ctx, [int]$ColIndex) {
    $cols = @('Received', 'Sender', 'Subject', 'Type', 'Expires', 'Headers', 'Status')
    if ($ColIndex -lt 0 -or $ColIndex -ge $cols.Count) { return }
    $name = $cols[$ColIndex]
    if ($Ctx.SortCol -eq $name) { $Ctx.SortDesc = -not $Ctx.SortDesc } else { $Ctx.SortCol = $name; $Ctx.SortDesc = $false }
    $prop = @{ Received = 'Received'; Sender = 'Sender'; Subject = 'Subject'; Type = 'Type'; Expires = 'ExpiresText'; Headers = 'HeaderText'; Status = 'Status' }[$name]
    $rows = @($Ctx.Rows | Where-Object { $_ })
    if ($rows.Count -gt 1) {
        $Ctx.Rows = @($rows | Sort-Object -Property @{ Expression = { if ($prop -eq 'HeaderText') { $_.HeaderChip.Label } else { $_.$prop } }; Descending = [bool]$Ctx.SortDesc })
    }
    $arrow = if ($Ctx.SortDesc) { [char]0x25BC } else { [char]0x25B2 }
    for ($i = 0; $i -lt $cols.Count; $i++) { $Ctx.Ctl.List.Columns[$i].Text = if ($cols[$i] -eq $name) { "$($cols[$i]) $arrow" } else { $cols[$i] } }
    Invoke-InboxListFill $Ctx
}

function Invoke-InboxListFill($Ctx) {
    $lv = $Ctx.Ctl.List
    $keep = @{}
    foreach ($sel in $Ctx.SelectedKeys) { $keep[[string]$sel] = $true }
    $Ctx.Populating = $true
    $lv.BeginUpdate()
    try {
        $lv.Items.Clear()
        foreach ($r in @($Ctx.Rows)) {
            $it = New-Object System.Windows.Forms.ListViewItem -ArgumentList ([string]$r.ReceivedText)
            $hdrText = Format-InboxChipText $r.HeaderChip
            foreach ($cell in @($r.Sender, $r.Subject, $r.Type, $r.ExpiresText, $hdrText, $r.Status)) {
                [void]$it.SubItems.Add([string]$cell)
            }
            $it.UseItemStyleForSubItems = $false
            if ($r.HeaderChip.Tone -eq 'Danger') { $it.SubItems[5].ForeColor = $C.Danger }
            elseif ($r.HeaderChip.Tone -eq 'Warning') { $it.SubItems[5].ForeColor = $C.Warning }
            if ($r.Status -eq 'Not reviewed') { $it.SubItems[6].ForeColor = $C.Warning }
            $it.Tag = $r
            if ($keep.ContainsKey([string]$r.Key)) { $it.Selected = $true }
            [void]$lv.Items.Add($it)
        }
    } finally {
        $lv.EndUpdate()
        $Ctx.Populating = $false
    }
}

function Sync-InboxActionBtn($Ctx, $Btn, [string]$Text, [bool]$Visible) {
    $Btn.Visible = $Visible
    $Btn.Text = $Text
    if (-not $Visible) { $Ctx.Tip.SetToolTip($Btn, ''); return }
    $Btn.AccessibleName = $Text
    $reason = Get-InboxDeferredReason $Text
    if ($reason) {
        $Btn.Enabled = $false
        $Ctx.Tip.SetToolTip($Btn, $reason)
    } else {
        $Btn.Enabled = $true
        $Ctx.Tip.SetToolTip($Btn, '')
    }
}

function Sync-InboxView($Ctx) {
    $k = $Ctx.Ctl
    $view = Get-QraInboxViewState -SignedIn $Ctx.SignedIn -ModuleInstalled $Ctx.ModuleInstalled -Capabilities $Ctx.Capabilities -Phase $Ctx.Phase -Rows @($Ctx.Rows) -SelectedKeys @($Ctx.SelectedKeys) -Days $Ctx.Days
    $Ctx.LastView = $view
    $k.LblAuth.Text = if ($Ctx.SignedIn) { $(if ($Ctx.TenantDomain) { "Signed in to $($Ctx.TenantDomain)" } else { 'Signed in' }) } else { 'Not signed in' }
    $k.BtnHdrSignIn.Visible = (-not $Ctx.SignedIn) -and (-not $view.HideHeaderSignIn)
    $k.BtnRefresh.Enabled = ($Ctx.SignedIn -and $Ctx.Capabilities.List -and $Ctx.Phase -ne 'Loading')
    $k.BtnAddFiles.Enabled = $true
    $k.MenuSignOut.Enabled = [bool]$Ctx.SignedIn

    $emptyMode = ($Ctx.Rows.Count -eq 0 -and (-not $Ctx.SignedIn -or $Ctx.Phase -in @('Loading', 'ListFailed', 'SignInFailed', 'SigningIn')))
    $noListBar = ($Ctx.SignedIn -and -not $Ctx.Capabilities.List)
    $k.NoticeBar.Visible = $noListBar
    $sel = @($Ctx.Rows | Where-Object { $Ctx.SelectedKeys -contains $_.Key })
    if ($noListBar) {
        $k.LblNotice.Text = 'Your role cannot list messages here.'
        $k.BtnNotice.Text = 'Open Defender quarantine'
        $k.BtnNotice.AccessibleName = 'Open Defender quarantine'
        $k.BtnNotice.Variant = if ($view.PrimaryAction -eq 'Open Defender quarantine' -and $sel.Count -eq 0) { 'Primary' } else { 'Secondary' }
        $k.BtnNotice.Visible = $true
    }
    $k.EmptyCard.Visible = $emptyMode
    $k.List.Visible = (-not $emptyMode)
    $k.DetailCard.Visible = (-not $emptyMode)
    if ($emptyMode) {
        $k.LblEmpty.Text = ($view.DetailLines -join ' ')
        Sync-InboxActionBtn $Ctx $k.BtnEmptyPri $view.PrimaryAction ([bool]$view.PrimaryAction)
        $hasSec = ($view.SecondaryActions -contains 'Add files')
        Sync-InboxActionBtn $Ctx $k.BtnEmptySec 'Add files' $hasSec
        Sync-InboxLayout $Ctx
        return
    }
    Invoke-InboxListFill $Ctx
    if ($sel.Count -eq 1) {
        $r = $sel[0]
        $k.LblDetTitle.Text = if ($r.Subject) { [string]$r.Subject } else { [string]$r.FileName }
        $sub = if ($r.IsLocal) { '' } else {
            $rcpt = if ($r.Recipients.Count -gt 0) { " to $($r.Recipients[0])" } else { '' }
            "$($r.Sender)$rcpt"
        }
        $k.LblDetSub.Text = $sub
    } else {
        $k.LblDetTitle.Text = if ($view.Heading) { $view.Heading } else { 'Inbox' }
        $k.LblDetSub.Text = ''
    }
    $lines = @($view.DetailLines | Where-Object { $_ -and (-not $noListBar -or $_ -ne 'Your role cannot list messages here.') })
    $k.LblDetail1.Text = if ($lines.Count -ge 1) { [string]$lines[0] } else { '' }
    $k.LblDetail2.Text = if ($lines.Count -ge 2) { [string]$lines[1] } else { '' }
    $showDetPri = [bool]$view.PrimaryAction -and (-not ($noListBar -and $sel.Count -eq 0 -and $view.PrimaryAction -eq 'Open Defender quarantine'))
    Sync-InboxActionBtn $Ctx $k.BtnPrimary $view.PrimaryAction $showDetPri
    $secBtnText = @($view.SecondaryActions | Where-Object { $_ -ne 'Add files' -and (-not $noListBar -or $_ -ne 'Open Defender quarantine') }) | Select-Object -First 1
    Sync-InboxActionBtn $Ctx $k.BtnSec1 ([string]$secBtnText) ([bool]$secBtnText)
    Sync-InboxLayout $Ctx
}

function Initialize-InboxWindow {
    param([string]$Incoming, [string]$Reports, [string]$StateDir, [string]$ConfigFile = '', [switch]$NoAutoStart)
    $form = New-Object System.Windows.Forms.Form
    $form.Text = "Quarantine Review Assistant $script:InboxVersion - Inbox"
    $form.ClientSize = New-Object System.Drawing.Size((S 1120), (S 620))
    $form.MinimumSize = New-Object System.Drawing.Size((S 860), (S 500))
    $form.StartPosition = 'CenterScreen'
    $form.BackColor = $C.Surface
    $form.KeyPreview = $true
    Set-QraWindowChrome $form -NoAppId:([bool]$NoAutoStart)

    $tip = New-Object System.Windows.Forms.ToolTip
    $header = New-Object System.Windows.Forms.Panel; $header.BackColor = $C.Header
    $title = New-Object System.Windows.Forms.Label; $title.Text = 'Inbox'; $title.Font = New-Font 15 'Bold' 'Display'; $title.ForeColor = $C.HeaderText; $title.BackColor = $C.Header; $title.TextAlign = 'MiddleLeft'
    $lblAuth = New-Object System.Windows.Forms.Label; $lblAuth.Font = New-Font 9.5; $lblAuth.ForeColor = $C.HeaderSub; $lblAuth.BackColor = $C.Header; $lblAuth.TextAlign = 'MiddleRight'
    $btnHdrSignIn = New-QraButton 'Sign in' 'Secondary'; $btnHdrSignIn.Font = New-Font 9.5; $btnHdrSignIn.AccessibleName = 'Sign in'; $btnHdrSignIn.Enabled = $false
    $tip.SetToolTip($btnHdrSignIn, $script:QraDeferredHelp.Session)
    $linkSetup = New-Object System.Windows.Forms.Label; $linkSetup.Text = 'Setup'; $linkSetup.Font = New-Font 9.5 'Underline'; $linkSetup.ForeColor = $C.HeaderSub; $linkSetup.BackColor = $C.Header; $linkSetup.TextAlign = 'MiddleCenter'; $linkSetup.Enabled = $false; $linkSetup.AccessibleName = 'Setup'
    $hdrBack = $C.Header; $hdrSub = $C.HeaderSub
    $linkSetup.Add_Paint({ param($s, $e); $fl = [System.Windows.Forms.TextFormatFlags]::HorizontalCenter -bor [System.Windows.Forms.TextFormatFlags]::VerticalCenter -bor [System.Windows.Forms.TextFormatFlags]::NoPrefix; $e.Graphics.Clear($hdrBack); [System.Windows.Forms.TextRenderer]::DrawText($e.Graphics, $s.Text, $s.Font, $s.ClientRectangle, $hdrSub, $fl) }.GetNewClosure())
    $tip.SetToolTip($linkSetup, $script:QraDeferredHelp.Setup)
    $header.Controls.AddRange(@($title, $lblAuth, $btnHdrSignIn, $linkSetup))

    $btnRefresh = New-QraButton 'Refresh' 'Secondary' $QraGlyph.Refresh; $btnRefresh.Font = New-Font 9.5; $btnRefresh.AccessibleName = 'Refresh'
    $btnAddFiles = New-QraButton 'Add files' 'Secondary' $QraGlyph.Folder; $btnAddFiles.Font = New-Font 9.5; $btnAddFiles.AccessibleName = 'Add files'
    $btnMore = New-QraButton 'More' 'Secondary'; $btnMore.Font = New-Font 9.5; $btnMore.AccessibleName = 'More'
    $menu = New-Object System.Windows.Forms.ContextMenuStrip
    $miSignOut = $menu.Items.Add('Sign out')

    $greySoft = [System.Drawing.Color]::FromArgb(236, 238, 242)
    $noticeBar = New-Object System.Windows.Forms.Panel; $noticeBar.BackColor = $greySoft; $noticeBar.Visible = $false
    $lblNotice = New-Object System.Windows.Forms.Label; $lblNotice.Font = New-Font 9.5; $lblNotice.ForeColor = $C.Text; $lblNotice.BackColor = $greySoft; $lblNotice.TextAlign = 'MiddleLeft'
    $btnNotice = New-QraButton 'Open Defender quarantine' 'Secondary'; $btnNotice.Font = New-Font 9.5; $btnNotice.AccessibleName = 'Open Defender quarantine'
    $noticeBar.Controls.AddRange(@($lblNotice, $btnNotice))

    $emptyCard = New-QraCard; $emptyCard.Visible = $false
    $lblEmpty = New-Object System.Windows.Forms.Label; $lblEmpty.Font = New-Font 11 'Bold'; $lblEmpty.ForeColor = $C.Text; $lblEmpty.BackColor = $C.Card; $lblEmpty.TextAlign = 'MiddleCenter'
    $btnEmptyPri = New-QraButton 'Sign in' 'Primary'; $btnEmptyPri.Font = New-Font 9.5 'Bold'; $btnEmptyPri.AccessibleName = 'Sign in'
    $btnEmptySec = New-QraButton 'Add files' 'Secondary' $QraGlyph.Folder; $btnEmptySec.Font = New-Font 9.5; $btnEmptySec.AccessibleName = 'Add files'
    $emptyCard.Controls.AddRange(@($lblEmpty, $btnEmptyPri, $btnEmptySec))

    $lv = New-Object System.Windows.Forms.ListView
    $lv.View = 'Details'; $lv.FullRowSelect = $true; $lv.HideSelection = $false; $lv.MultiSelect = $true; $lv.BorderStyle = 'FixedSingle'
    $lv.Font = New-Font 9.5; $lv.BackColor = $C.Card; $lv.ForeColor = $C.Text; $lv.AccessibleName = 'Messages'
    foreach ($colName in 'Received', 'Sender', 'Subject', 'Type', 'Expires', 'Headers', 'Status') { [void]$lv.Columns.Add($colName, (S 100)) }

    $detCard = New-QraCard
    $lblDetTitle = New-Object System.Windows.Forms.Label; $lblDetTitle.Font = New-Font 12 'Bold'; $lblDetTitle.ForeColor = $C.Text; $lblDetTitle.BackColor = $C.Card; $lblDetTitle.Tag = 'data'; $lblDetTitle.AutoEllipsis = $true
    $lblDetSub = New-Object System.Windows.Forms.Label; $lblDetSub.Font = New-Font 9.5; $lblDetSub.ForeColor = $C.TextMuted; $lblDetSub.BackColor = $C.Card; $lblDetSub.Tag = 'data'; $lblDetSub.AutoEllipsis = $true
    $lblDet1 = New-Object System.Windows.Forms.Label; $lblDet1.Font = New-Font 9.5; $lblDet1.ForeColor = $C.TextMuted; $lblDet1.BackColor = $C.Card; $lblDet1.Tag = 'wrap'
    $lblDet2 = New-Object System.Windows.Forms.Label; $lblDet2.Font = New-Font 9.5; $lblDet2.ForeColor = $C.TextMuted; $lblDet2.BackColor = $C.Card; $lblDet2.Tag = 'wrap'
    $btnPri = New-QraButton '' 'Primary'; $btnPri.Font = New-Font 9.5 'Bold'; $btnPri.AccessibleName = 'Primary action'
    $btnSec1 = New-QraButton '' 'Secondary'; $btnSec1.Font = New-Font 9.5; $btnSec1.AccessibleName = 'Secondary action'
    $btnSec2 = New-QraButton '' 'Secondary'; $btnSec2.Visible = $false; $btnSec2.AccessibleName = 'Additional action'
    $detCard.Controls.AddRange(@($lblDetTitle, $lblDetSub, $lblDet1, $lblDet2, $btnPri, $btnSec1, $btnSec2))

    $lblFooter = New-Object System.Windows.Forms.Label; $lblFooter.Text = 'QRA changes nothing in Microsoft 365.'; $lblFooter.Font = New-Font 8.5; $lblFooter.ForeColor = $C.TextMuted; $lblFooter.BackColor = $C.Surface
    $form.Controls.AddRange(@($header, $btnRefresh, $btnAddFiles, $btnMore, $noticeBar, $emptyCard, $lv, $detCard, $lblFooter))

    $ctx = @{
        Form = $form; Tip = $tip; MoreMenu = $menu; NoAutoStart = [bool]$NoAutoStart
        Incoming = $Incoming; Reports = $Reports; StateDir = $StateDir; ConfigFile = $ConfigFile
        SignedIn = $false; ModuleInstalled = (Get-RrModuleState).Installed; TenantDomain = ''; TenantKey = ''
        Capabilities = [pscustomobject]@{ List = $false; Header = $false; Export = $false; AcceptedDomains = $false }
        Phase = 'Ready'; Days = 16; Rows = @(); RemoteRows = @(); LocalFiles = @(); LocalItems = @()
        SelectedKeys = @(); DecisionMap = @{}; DecisionCache = @{}; IncomingHashes = @{}
        ExpectedHashKey = ''; HashKey = ''; HashWork = $null; LastView = $null; Populating = $false
        SortCol = 'Received'; SortDesc = $true; LocalTimer = $null
        Session = $null; Work = $null; WorkKind = ''; BannerText = ''; BannerTone = 'Neutral'
        Ctl = @{
            Header = $header; Title = $title; LblAuth = $lblAuth; BtnHdrSignIn = $btnHdrSignIn; LinkSetup = $linkSetup
            BtnRefresh = $btnRefresh; BtnAddFiles = $btnAddFiles; BtnMore = $btnMore; MenuSignOut = $miSignOut
            NoticeBar = $noticeBar; LblNotice = $lblNotice; BtnNotice = $btnNotice
            EmptyCard = $emptyCard; LblEmpty = $lblEmpty; BtnEmptyPri = $btnEmptyPri; BtnEmptySec = $btnEmptySec
            List = $lv; DetailCard = $detCard; LblDetTitle = $lblDetTitle; LblDetSub = $lblDetSub
            LblDetail1 = $lblDet1; LblDetail2 = $lblDet2; BtnPrimary = $btnPri; BtnSec1 = $btnSec1; BtnSec2 = $btnSec2
            LblFooter = $lblFooter
        }
    }
    $lv.Add_ColumnClick({ param($s, $e); $null = $s; $col = $e.Column; Invoke-InboxSafe $ctx { Invoke-InboxSort $ctx $col } }.GetNewClosure())
    $lv.Add_SelectedIndexChanged({
        if ($ctx.Populating) { return }
        $ctx.SelectedKeys = @($lv.SelectedItems | ForEach-Object { [string]$_.Tag.Key })
        Invoke-InboxSafe $ctx { Sync-InboxView $ctx }
    }.GetNewClosure())
    $btnAddFiles.Add_Click({ Invoke-InboxSafe $ctx { New-Item -ItemType Directory -Force -Path $ctx.Incoming | Out-Null; Start-Process explorer.exe -ArgumentList ('"' + $ctx.Incoming + '"') } }.GetNewClosure())
    $btnEmptySec.Add_Click({ Invoke-InboxSafe $ctx { New-Item -ItemType Directory -Force -Path $ctx.Incoming | Out-Null; Start-Process explorer.exe -ArgumentList ('"' + $ctx.Incoming + '"') } }.GetNewClosure())
    $btnMore.Add_Click({ $ctx.MoreMenu.Show($btnMore, 0, $btnMore.Height) }.GetNewClosure())
    $btnNotice.Add_Click({ Invoke-InboxSafe $ctx { Start-Process $script:InboxQuarantineUrl } }.GetNewClosure())
    $btnPri.Add_Click({ Invoke-InboxSafe $ctx { if ($btnPri.Text -eq 'Open Defender quarantine') { Start-Process $script:InboxQuarantineUrl } } }.GetNewClosure())
    $form.Add_Resize({ Sync-InboxLayout $ctx }.GetNewClosure())
    $form.Add_KeyDown({
        param($s, $e)
        $null = $s
        if ($e.KeyCode -eq 'Escape' -and $ctx.MoreMenu.Visible) { $ctx.MoreMenu.Close(); $e.Handled = $true }
        elseif ($e.KeyCode -eq 'Enter' -and $ctx.Ctl.BtnPrimary.Visible -and $ctx.Ctl.BtnPrimary.Enabled) { $ctx.Ctl.BtnPrimary.PerformClick(); $e.Handled = $true }
    }.GetNewClosure())
    if (-not $NoAutoStart) {
        $tm = New-Object System.Windows.Forms.Timer; $tm.Interval = 500
        $tm.Add_Tick({ Invoke-InboxSafe $ctx { Sync-InboxHashResult $ctx; Sync-InboxLocal $ctx; Sync-InboxView $ctx } }.GetNewClosure())
        $ctx.LocalTimer = $tm; $tm.Start()
    }
    Sync-InboxView $ctx
    $ctx
}

function Close-InboxContext($Ctx) {
    if (-not $Ctx) { return }
    if ($Ctx.LocalTimer) { try { $Ctx.LocalTimer.Stop(); $Ctx.LocalTimer.Dispose() } catch { $null = $_ }; $Ctx.LocalTimer = $null }
    if ($Ctx.HashWork) { try { Stop-QraWork $Ctx.HashWork } catch { $null = $_ }; $Ctx.HashWork = $null }
    if ($Ctx.Session) { try { Close-RrSession $Ctx.Session } catch { $null = $_ }; $Ctx.Session = $null }
    if ($Ctx.MoreMenu) { try { $Ctx.MoreMenu.Dispose() } catch { $null = $_ } }
    if ($Ctx.Tip) { try { $Ctx.Tip.Dispose() } catch { $null = $_ } }
}

function Sync-InboxDemoState($Ctx, [string]$StateName) {
    $allCaps = [pscustomobject]@{ List = $true; Header = $true; Export = $true; AcceptedDomains = $true }
    $noExpCaps = [pscustomobject]@{ List = $true; Header = $true; Export = $false; AcceptedDomains = $true }
    $noListCaps = [pscustomobject]@{ List = $false; Header = $true; Export = $false; AcceptedDomains = $true }
    $r1 = [pscustomobject]@{ ExportIdentity = '11111111-1111-4111-8111-111111111111\aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'; Received = [datetime]'2026-12-24 09:47'; Expires = [datetime]'2027-01-08'; Sender = 'billing@invoice-pay.example'; Subject = 'Invoice 4471 - action required'; QuarantineTypes = 'High confidence phish'; Recipients = @('p.nguyen@corp.example'); CopySummary = '1 pending' }
    $r2 = [pscustomobject]@{ ExportIdentity = '22222222-2222-4222-8222-222222222222\bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'; Received = [datetime]'2026-12-24 08:12'; Expires = [datetime]'2027-01-08'; Sender = 'ship@parcel-track.example'; Subject = 'Parcel on hold'; QuarantineTypes = 'Spam'; Recipients = @('p.nguyen@corp.example'); CopySummary = '1 pending' }
    $r3 = [pscustomobject]@{ ExportIdentity = '33333333-3333-4333-8333-333333333333\cccccccc-cccc-4ccc-8ccc-cccccccccccc'; Received = [datetime]'2026-12-23 16:40'; Expires = [datetime]'2027-01-07'; Sender = 'news@weekly-digest.example'; Subject = 'Weekly digest'; QuarantineTypes = 'Bulk'; Recipients = @('p.nguyen@corp.example'); CopySummary = '1 pending' }
    $st = @(
        [pscustomobject]@{ identity_hash = (Get-QraIdentityHash $r2.ExportIdentity); file_name = ''; sha256 = ''; header_verdict = 'look_closer' }
        [pscustomobject]@{ identity_hash = (Get-QraIdentityHash $r3.ExportIdentity); file_name = ''; sha256 = ''; header_verdict = 'no_flags' }
    )
    $l1 = [pscustomobject]@{ Name = 'reported-invoice.eml'; LastWriteTime = [datetime]'2026-12-23 14:15'; Sha256 = '' }
    $Ctx.TenantDomain = 'corp.example'; $Ctx.Phase = 'Ready'; $Ctx.ModuleInstalled = $true
    switch ($StateName) {
        'signedout'      { $Ctx.SignedIn = $false; $Ctx.RemoteRows = @(); $Ctx.Rows = @(Merge-QraInboxRow -LocalFiles @($l1)); $Ctx.SelectedKeys = @($Ctx.Rows[0].Key) }
        'module-missing' { $Ctx.SignedIn = $false; $Ctx.ModuleInstalled = $false; $Ctx.RemoteRows = @(); $Ctx.Rows = @(); $Ctx.SelectedKeys = @() }
        'full'           { $Ctx.SignedIn = $true; $Ctx.Capabilities = $allCaps; $Ctx.Rows = @(Merge-QraInboxRow -Requests @($r1, $r2, $r3) -InboxState $st); $Ctx.SelectedKeys = @($Ctx.Rows[0].Key) }
        'no-export'      { $Ctx.SignedIn = $true; $Ctx.Capabilities = $noExpCaps; $Ctx.Rows = @(Merge-QraInboxRow -Requests @($r1, $r2, $r3) -InboxState $st); $Ctx.SelectedKeys = @($Ctx.Rows[0].Key) }
        'no-list'        { $Ctx.SignedIn = $true; $Ctx.Capabilities = $noListCaps; $Ctx.Rows = @(Merge-QraInboxRow -LocalFiles @($l1)); $Ctx.SelectedKeys = @($Ctx.Rows[0].Key) }
        'loading'        { $Ctx.SignedIn = $true; $Ctx.Capabilities = $allCaps; $Ctx.Phase = 'Loading'; $Ctx.Rows = @(); $Ctx.SelectedKeys = @() }
        'error'          { $Ctx.SignedIn = $true; $Ctx.Capabilities = $allCaps; $Ctx.Phase = 'ListFailed'; $Ctx.Rows = @(); $Ctx.SelectedKeys = @() }
    }
    Sync-InboxView $Ctx
}

if ($MyInvocation.InvocationName -ne '.') {
    if ($env:QRA_INBOX_PROBE_OUT) {
        $probeObj = [ordered]@{
            Window  = 'Inbox'
            Engine  = $(if ($PSVersionTable.PSVersion.Major -ge 6) { 'PowerShell7' } else { 'WindowsPowerShell' })
            Version = [string]$PSVersionTable.PSVersion
            Major   = [int]$PSVersionTable.PSVersion.Major
        } | ConvertTo-Json -Compress
        [IO.File]::WriteAllText($env:QRA_INBOX_PROBE_OUT, $probeObj, (New-Object Text.UTF8Encoding($false)))
        exit 0
    }
    if ($Screenshot) {
        New-Item -ItemType Directory -Force -Path $Screenshot | Out-Null
        $w = 1120; $h = 620
        if ($ScreenshotSize -match '^(\d+)[,x](\d+)$') { $w = [int]$Matches[1]; $h = [int]$Matches[2] }
        $ctx = Initialize-InboxWindow -Incoming $Incoming -Reports $Reports -StateDir $StateDir -ConfigFile $ConfigFile -NoAutoStart
        $ctx.Form.AutoScaleMode = 'None'; $ctx.Form.ShowInTaskbar = $false; $ctx.Form.Opacity = 0
        $ctx.Form.StartPosition = 'Manual'; $ctx.Form.Location = New-Object System.Drawing.Point(-32000, -32000)
        $ctx.Form.ClientSize = New-Object System.Drawing.Size((S $w), (S $h))
        $ctx.Form.Show()
        $tag = if ($ScreenshotSize) { '1366-125' } else { [string]($(if ($ScreenshotDpi -gt 0) { $ScreenshotDpi } else { 96 })) }
        foreach ($st in 'signedout', 'full', 'no-export', 'no-list', 'loading', 'error', 'module-missing') {
            Sync-InboxDemoState $ctx $st
            [System.Windows.Forms.Application]::DoEvents()
            $bmp = New-Object System.Drawing.Bitmap($ctx.Form.Width, $ctx.Form.Height)
            $ctx.Form.DrawToBitmap($bmp, (New-Object System.Drawing.Rectangle(0, 0, $ctx.Form.Width, $ctx.Form.Height)))
            $bmp.Save((Join-Path $Screenshot "inbox-$st-$tag.png"), [System.Drawing.Imaging.ImageFormat]::Png)
            $bmp.Dispose()
        }
        Close-InboxContext $ctx; $ctx.Form.Dispose()
        exit 0
    }
    $mutex = $null; $mine = $true
    try {
        $isNew = $false
        $mutex = New-Object System.Threading.Mutex($true, 'Local\QuarantineReviewAssistant.Launcher', [ref]$isNew)
        if (-not $isNew) { $mine = $false; $mutex.Dispose(); $mutex = $null }
    } catch { $mine = $true }
    if (-not $mine) {
        try {
            $other = @(Get-Process -Name 'powershell', 'pwsh' -ErrorAction SilentlyContinue | Where-Object { $_.Id -ne $PID -and ($_.MainWindowTitle -like 'Quarantine Review Assistant * - Host Launcher' -or $_.MainWindowTitle -like 'Quarantine Review Assistant * - Inbox') })[0]
            if ($other -and $other.MainWindowHandle -ne [IntPtr]::Zero -and (Get-QraCompileDecision) -eq 'compile') {
                if (-not ('QRA.Wake' -as [type])) {
                    Add-Type -Namespace QRA -Name Wake -ErrorAction Stop -MemberDefinition '[DllImport("user32.dll")] public static extern bool ShowWindow(System.IntPtr h, int n); [DllImport("user32.dll")] public static extern bool SetForegroundWindow(System.IntPtr h); [DllImport("user32.dll")] public static extern bool IsIconic(System.IntPtr h);'
                }
                if ([QRA.Wake]::IsIconic($other.MainWindowHandle)) { [void][QRA.Wake]::ShowWindow($other.MainWindowHandle, 9) }
                [void][QRA.Wake]::SetForegroundWindow($other.MainWindowHandle)
            }
        } catch { $null = $_ }
        exit 0
    }
    try {
        $ctx = Initialize-InboxWindow -Incoming $Incoming -Reports $Reports -StateDir $StateDir -ConfigFile $ConfigFile
        [void](Register-QraDpiWindow -Form $ctx.Form -Relayout { Sync-InboxLayout $ctx }.GetNewClosure())
        Sync-InboxLocal $ctx; Sync-InboxView $ctx
        [void]$ctx.Form.ShowDialog()
    } finally {
        Close-InboxContext $ctx
        if ($mutex) { try { $mutex.ReleaseMutex() } catch { $null = $_ }; $mutex.Dispose() }
    }
}
