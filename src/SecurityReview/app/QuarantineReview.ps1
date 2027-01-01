# Quarantine Review Assistant v2 - review window that runs INSIDE Windows Sandbox.
# Sends no network traffic, renders no email content and never launches attachments.
# The analysis itself is done by inspect_eml.py (offline, in memory).
param([switch]$AllowHost, [string]$Screenshot, [int]$ScreenshotDpi = 0, [switch]$ScreenshotMinSize, [string]$ScreenshotResult, [string]$ScreenshotSize, [switch]$InboxQueue)

if ($PSBoundParameters.ContainsKey('Screenshot') -and ([string]::IsNullOrWhiteSpace($Screenshot) -or $Screenshot.Trim() -match '^(?i)(?:\$?true|\$?false)\z' -or $Screenshot -match '[\x00-\x1F"<>|*?]' )) {
    [Console]::Error.WriteLine("Invalid -Screenshot path: '$Screenshot'. Pass a folder path, not a boolean.")
    exit 1
}

. (Join-Path $PSScriptRoot 'PowerShellEngine.ps1')
if (-not $Screenshot -and $env:USERNAME -ne 'WDAGUtilityAccount') {
    $handoffArgs = if ($AllowHost) { @('-AllowHost') } else { @() }
    $handoff = Invoke-QraEngineHandoff -ScriptPath $PSCommandPath -ScriptArgs $handoffArgs
    if (-not $handoff.Continue) { exit $handoff.ExitCode }
}

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
# Labels, check boxes and buttons draw their text with GDI (crisp ClearType) like the kit's painted text, not the .NET Framework GDI+ default.
# Only allowed before the first control exists, so it runs first.
try { [System.Windows.Forms.Application]::SetCompatibleTextRenderingDefault($false) } catch { $null = $_ } # too late if a control already exists: keep the default

# Shared UI kit: DPI helpers (S, SPad, SSize, SPoint), design tokens ($C), fonts, painted controls (with plain fallbacks).
$env:QRA_DPI_MODE = 'system'   # this window keeps the system-aware scaling; only the host launcher and its dialog follow each screen
. (Join-Path $PSScriptRoot 'QraUi.ps1')
. (Join-Path $PSScriptRoot 'SandboxQueue.ps1')
. (Join-Path $PSScriptRoot 'InboxState.ps1')   # Format-QraMessageText: direction controls stay visible in file names
# -ScreenshotDpi: emulate another display scale. Must run before any window exists.
if ($ScreenshotDpi -gt 0) { Set-QraEmulatedDpi $ScreenshotDpi }
$script:LayoutReady = $false
$script:StepUiReady = $false
[System.Windows.Forms.Application]::EnableVisualStyles()
trap {
    if ($Screenshot) { [Console]::Error.WriteLine($_.Exception.Message + "`n" + $_.InvocationInfo.PositionMessage + "`n" + $_.ScriptStackTrace); exit 1 }   # headless: never wait on a dialog
    [System.Windows.Forms.MessageBox]::Show("The review window hit an unexpected error:`r`n`r`n$($_.Exception.Message)`r`n`r`nKeep the message quarantined. You can run C:\Review\Start-Review.cmd to see details.", 'Quarantine Review Assistant', 'OK', 'Error') | Out-Null
    break
}

$AppVersion = '2.3.5'
$ReviewRoot = 'C:\Review'
$AppDir     = $PSScriptRoot
$Incoming   = Join-Path $ReviewRoot 'Incoming'
$PythonExe  = Join-Path $ReviewRoot 'Tools\Python\python.exe'
$Backend    = Join-Path $AppDir 'inspect_eml.py'
$ExportDir  = 'C:\Reports'
$ConfigFile = Join-Path $ReviewRoot 'config\organization.json'
$InSandbox  = ($env:USERNAME -eq 'WDAGUtilityAccount')
$QueuePath  = Join-Path $ReviewRoot 'State\queue.json'
$script:ReviewQueue = @()
$script:ReviewQueueActive = $false
$script:CompletedQueueHashes = @{}
$script:ReviewQueueSig = ''
$script:QueueStale = $false   # the last read failed: the previous valid queue is still shown
$Work       = if ($InSandbox) { 'C:\Work' } else { Join-Path $env:TEMP 'QuarantineReview' }
if (-not $InSandbox -and -not (Test-Path -LiteralPath $PythonExe)) {
    # host test mode: look for the runtime next to the app folder
    $PythonExe = Join-Path (Split-Path -Parent $AppDir) 'Tools\Python\python.exe'
    $Incoming = Join-Path (Split-Path -Parent $AppDir) 'Incoming'
    $ConfigFile = Join-Path (Split-Path -Parent $AppDir) 'config\organization.json'
}
if (-not $Screenshot) { New-Item -ItemType Directory -Force -Path $Work | Out-Null }

# ---------------------------------------------------------------- style
# Design tokens, fonts and the icon glyphs come from the kit. The domain colours below are tuned for contrast on their own backgrounds.
$Sev = @{
    high   = @{ Fore = [System.Drawing.Color]::FromArgb(168, 30, 20);  Back = [System.Drawing.Color]::FromArgb(253, 231, 229); Rank = 3; Label = 'HIGH' }
    medium = @{ Fore = [System.Drawing.Color]::FromArgb(150, 85, 0);   Back = [System.Drawing.Color]::FromArgb(255, 243, 205); Rank = 2; Label = 'MEDIUM' }
    low    = @{ Fore = [System.Drawing.Color]::FromArgb(0, 80, 150);   Back = [System.Drawing.Color]::FromArgb(234, 242, 251); Rank = 1; Label = 'LOW' }
    info   = @{ Fore = [System.Drawing.Color]::FromArgb(90, 100, 115); Back = [System.Drawing.Color]::White;                   Rank = 0; Label = 'INFO' }
}
$Levels = @{
    'HIGH RISK'            = @{ Back = [System.Drawing.Color]::FromArgb(176, 32, 22);  Fore = [System.Drawing.Color]::White }
    'SUSPICIOUS'           = @{ Back = [System.Drawing.Color]::FromArgb(160, 82, 0);   Fore = [System.Drawing.Color]::White }
    'INCOMPLETE'           = @{ Back = [System.Drawing.Color]::FromArgb(92, 99, 112);  Fore = [System.Drawing.Color]::White }
    'NO STRONG INDICATORS' = @{ Back = [System.Drawing.Color]::FromArgb(32, 96, 140);  Fore = [System.Drawing.Color]::White }
}
$Sym = @{ OK = [string][char]0x2714; BAD = [string][char]0x2716; WARN = [string][char]0x25B2; MAIL = [string][char]0x2709; DOT = [string][char]0x25CF; ARROW = [string][char]0x2192 }
function Fmt-Size($n) {
    if ($null -eq $n) { return '' }
    $n = [double]$n
    if ($n -lt 1024) { return ('{0:N0} bytes' -f $n) }
    if ($n -lt 1MB) { return ('{0:N1} KB' -f ($n / 1KB)) }
    return ('{0:N1} MB' -f ($n / 1MB))
}

# ---------------------------------------------------------------- environment status
function Get-EnvStatus {
    $s = [ordered]@{}
    $s.Sandbox = $InSandbox
    $s.Offline = -not [System.Net.NetworkInformation.NetworkInterface]::GetIsNetworkAvailable()
    $ro = $false
    if (Test-Path -LiteralPath $ReviewRoot) {
        $probe = Join-Path $ReviewRoot ('.write-test-' + [guid]::NewGuid().ToString('N'))
        try { [System.IO.File]::WriteAllText($probe, 'x'); Remove-Item -LiteralPath $probe -Force -ErrorAction SilentlyContinue } catch { $ro = $true }
    }
    $s.ReadOnly = $ro
    $s.Export = $false
    if (Test-Path -LiteralPath $ExportDir) {
        $probe = Join-Path $ExportDir ('.write-test-' + [guid]::NewGuid().ToString('N'))
        try { [System.IO.File]::WriteAllText($probe, 'x'); Remove-Item -LiteralPath $probe -Force; $s.Export = $true } catch { $null = $_ } # unwritable export dir leaves $s.Export = $false
    }
    return $s
}
# -Screenshot never probes the machine: every chip is faked green.
$EnvStatus = if ($Screenshot) { @{ Sandbox = $true; Offline = $true; ReadOnly = $true; Export = $true } } else { Get-EnvStatus }

# ================================================================= UI skeleton
$form = New-Object System.Windows.Forms.Form
$form.SuspendLayout()
Initialize-QraForm $form
$form.Text = "Quarantine Review Assistant $AppVersion - Offline Sandbox"
$form.Size = New-Object System.Drawing.Size(1320, 860)
$form.MinimumSize = New-Object System.Drawing.Size(1100, 720)
$form.StartPosition = 'CenterScreen'
$form.BackColor = $C.Surface
$form.KeyPreview = $true
Set-QraWindowChrome $form -AppId 'QuarantineReviewAssistant.Review' -NoAppId:([bool]$Screenshot)   # app icon, own taskbar button, navy title bar (Windows 11)

# ---- header with environment pills (the pills are added after scaling: they size themselves from their font)
$header = New-Object System.Windows.Forms.Panel
$header.Dock = 'Top'; $header.Height = 72; $header.BackColor = $C.Header
$hTitle = New-Object System.Windows.Forms.Label
$hTitle.Text = 'Quarantine Review Assistant'; $hTitle.Font = New-Font 16 'Bold' 'Display'; $hTitle.ForeColor = $C.HeaderText
$hTitle.AutoSize = $true; $hTitle.Location = New-Object System.Drawing.Point(20, 10)
$hSub = New-Object System.Windows.Forms.Label
$hSub.Text = 'Offline metadata review  |  nothing is opened, rendered or executed'
$hSub.ForeColor = $C.HeaderSub; $hSub.AutoSize = $true; $hSub.Location = New-Object System.Drawing.Point(22, 44)
$chips = New-Object System.Windows.Forms.FlowLayoutPanel
$chips.Dock = 'Right'; $chips.Width = 560; $chips.FlowDirection = 'RightToLeft'; $chips.WrapContents = $false
$chips.Padding = New-Object System.Windows.Forms.Padding(0, 22, 16, 0); $chips.BackColor = $C.Header
function Add-Chip([string]$text, [bool]$good, [string]$tip) {
    $l = New-QraPill $(if ($good) { 'OK' } else { 'FAIL' }) $text
    $l.Margin = (SPad 6 0 0 0)
    if (-not $script:UiNative) { $l.BackColor = $C.Card; $l.Padding = (SPad 8 2 8 2) }   # plain label: needs its own light background on the navy header
    Set-Access $l ('Status: ' + $text + $(if ($good) { ' (OK)' } else { ' (problem)' })) $tip
    $tt = New-Object System.Windows.Forms.ToolTip; $tt.SetToolTip($l, $tip)
    $chips.Controls.Add($l)
}
$header.Controls.AddRange(@($hTitle, $hSub, $chips))

# ---- warning banner (environment problems)
$envProblems = @()
if (-not $EnvStatus.Sandbox) { $envProblems += 'This window is not running inside Windows Sandbox. Close it and use Start-Here.cmd > Launch Sandbox review on the host.' }
elseif (-not $EnvStatus.Offline) { $envProblems += 'Networking is ON in this Sandbox. Close it and relaunch from the host launcher (it disables networking).' }
if ($EnvStatus.Sandbox -and -not $EnvStatus.ReadOnly) { $envProblems += 'The tool folder is writable from the Sandbox. Relaunch from the host launcher so it is mapped read-only.' }
$warnBar = New-Object System.Windows.Forms.Label
$warnBar.Dock = 'Top'; $warnBar.Height = 34; $warnBar.TextAlign = 'MiddleLeft'
$warnBar.BackColor = $C.DangerSoft; $warnBar.ForeColor = $C.Danger; $warnBar.Font = New-Font 9.5 'Bold'
$warnBar.Padding = New-Object System.Windows.Forms.Padding(20, 0, 0, 0)
$warnBar.Text = "$($Sym.WARN)  " + ($envProblems -join '   ')
$warnBar.Visible = ($envProblems.Count -gt 0)

# ---- main split
$split = New-Object System.Windows.Forms.SplitContainer
$split.Dock = 'Fill'; $split.FixedPanel = 'Panel1'; $split.SplitterWidth = 6
$split.BackColor = $C.Surface
$split.Panel1.Padding = New-Object System.Windows.Forms.Padding(14, 12, 4, 12)
$split.Panel2.Padding = New-Object System.Windows.Forms.Padding(4, 12, 14, 12)

# ================= LEFT: accordion stepper (four step cards)
# Each step is a card (badge, title, one-line summary). The current step is expanded, finished steps collapse to their summary with
# a Change link, later steps are dimmed but can be opened. Nothing is anchored: Update-LeftLayout sets every bound from the real width.
$leftCard = New-Object System.Windows.Forms.Panel
$leftCard.Dock = 'Fill'; $leftCard.BackColor = $C.Surface; $leftCard.AutoScroll = $true
$split.Panel1.Controls.Add($leftCard)

$script:StepUi = @()
$script:StepState = $null
$script:Expanded = 1
$script:IsBusy = $false
$script:CapsOn = $false
$script:PwdUsed = $false
$script:LastElapsed = 0
$script:RecordedDecision = $null
# Password check. PasswordState: '' not checked, checking, ok, none, deferred (checked during analysis), open, needed, wrong.
$script:PasswordState = ''
$script:Check = $null
$script:CheckedFile = $null
$script:SettingPassword = $false
$script:ProvenPassword = ''   # memory only, this queue only: tried on the next file, cleared when the window closes
$script:OfferSkip = $false
$script:NextShown = $false
$script:SkippedHashes = @{}
function New-StepCard([int]$num, [string]$title) {
    $card = New-QraCard
    $card.Tag = $num
    $badge = New-QraStepBadge $num
    Set-QraBadgeState $badge 'Pending'
    $ttl = New-Object System.Windows.Forms.Label
    $ttl.Text = $title; $ttl.Font = New-Font 11 'Bold'; $ttl.ForeColor = $C.TextMuted; $ttl.BackColor = $C.Card
    $ttl.AutoSize = $false; $ttl.UseMnemonic = $false
    $sum = New-Object System.Windows.Forms.Label
    $sum.Font = New-Font 9.5; $sum.ForeColor = $C.TextMuted; $sum.BackColor = $C.Card
    $sum.AutoSize = $false; $sum.UseMnemonic = $false; $sum.AutoEllipsis = $true
    $link = New-QraButton 'Open' 'Link'
    $link.Size = New-Object System.Drawing.Size(72, 28); $link.Visible = $false
    $card.Controls.AddRange(@($badge, $ttl, $sum, $link))
    foreach ($kid in @($badge, $ttl, $sum)) { $kid.Cursor = [System.Windows.Forms.Cursors]::Hand; $kid.Add_Click({ Open-ReviewStep ([int]$this.Parent.Tag) }) }
    $link.Add_Click({ Open-ReviewStep ([int]$this.Parent.Tag) })
    $card.Add_Click({ Open-ReviewStep ([int]$this.Tag) })
    $leftCard.Controls.Add($card)
    $script:StepUi += @{ Card = $card; Badge = $badge; Title = $ttl; Summary = $sum; Link = $link; Body = @() }
}
function Add-StepBody([int]$num, $controls) {
    $entry = $script:StepUi[$num - 1]
    foreach ($ctl in @($controls)) { $entry.Card.Controls.Add($ctl); $entry.Body += $ctl }
}
function New-Hint([string]$text, [int]$num) {
    $l = New-Object System.Windows.Forms.Label
    $l.Text = $text; $l.ForeColor = $C.TextMuted; $l.AutoSize = $false; $l.UseMnemonic = $false
    Add-StepBody $num $l
    return $l
}
New-StepCard 1 'Choose the package'
New-StepCard 2 'Enter the download password'
New-StepCard 3 'Analyze'
New-StepCard 4 'Decide'

# ---- step 1: choose the package
$hint1 = New-Hint 'Select a package from Incoming, then click OK.' 1
$fileList = New-Object System.Windows.Forms.ListView
$fileList.View = 'Details'; $fileList.FullRowSelect = $true; $fileList.HideSelection = $false; $fileList.MultiSelect = $false
$fileList.HeaderStyle = 'Nonclickable'
$fileList.Size = New-Object System.Drawing.Size(330, 110)
[void]$fileList.Columns.Add('File', (S 200)); [void]$fileList.Columns.Add('Size', (S 60)); [void]$fileList.Columns.Add('Saved', (S 80))
$bBrowse = New-QraButton 'Browse...' 'Secondary' $QraGlyph.Folder
$bBrowse.Size = New-Object System.Drawing.Size(112, 30)
$bRefresh = New-QraButton 'Refresh' 'Secondary' $QraGlyph.Refresh
$bRefresh.Size = New-Object System.Drawing.Size(100, 30)
$bPackageOK = New-QraButton 'OK' 'Primary'
$bPackageOK.Size = New-Object System.Drawing.Size(88, 30); $bPackageOK.Enabled = $false
Add-StepBody 1 @($fileList, $bBrowse, $bRefresh, $bPackageOK)
# The message subject under the file name, once an analysis has read it. Plain text from the message: direction controls are shown.
$script:SubjectLabel = New-Object System.Windows.Forms.Label
$script:SubjectLabel.AutoSize = $false; $script:SubjectLabel.UseMnemonic = $false; $script:SubjectLabel.AutoEllipsis = $true
$script:SubjectLabel.ForeColor = $C.Text; $script:SubjectLabel.Visible = $false
$script:StepUi[0].Card.Controls.Add($script:SubjectLabel)
$script:SubjectLabel.Cursor = [System.Windows.Forms.Cursors]::Hand
$script:SubjectLabel.Add_Click({ Open-ReviewStep 1 })

# ---- step 2: the download password
$hint2 = New-Hint 'The password you typed in Defender > Download message (not your account password).' 2
$pwdBox = New-Object System.Windows.Forms.TextBox
$pwdBox.UseSystemPasswordChar = $true; $pwdBox.Size = New-Object System.Drawing.Size(230, 26)
$showPwd = New-Object System.Windows.Forms.CheckBox
$showPwd.Text = 'Show'; $showPwd.AutoSize = $true
$bContinue = New-QraButton 'Continue' 'Primary' $QraGlyph.Check
$bContinue.Size = New-Object System.Drawing.Size(130, 34); $bContinue.Enabled = $false
$capsLbl = New-Object System.Windows.Forms.Label
$capsLbl.Text = "$($Sym.WARN) Caps Lock is on"; $capsLbl.ForeColor = $C.Warning; $capsLbl.AutoSize = $true; $capsLbl.Visible = $false
$attLbl = New-Object System.Windows.Forms.Label
$attLbl.Text = 'Attachment passwords (optional, one per line)'; $attLbl.Font = New-Font 9 'Bold'; $attLbl.ForeColor = $C.Text
$attLbl.AutoSize = $false; $attLbl.UseMnemonic = $false
$attPwd = New-Object System.Windows.Forms.TextBox
$attPwd.Multiline = $true; $attPwd.ScrollBars = 'Vertical'; $attPwd.Size = New-Object System.Drawing.Size(330, 46)
$hint3 = New-Hint 'For password-protected ZIPs attached by the sender. Passwords written in the email body are tried automatically.' 2
$pwdMsg = New-Object System.Windows.Forms.Label
$pwdMsg.AutoSize = $false; $pwdMsg.UseMnemonic = $false
$bCheckCancel = New-QraButton 'Cancel' 'Secondary' $QraGlyph.Cancel
$bCheckCancel.Size = New-Object System.Drawing.Size(100, 34); $bCheckCancel.Visible = $false
$bSkip = New-QraButton 'Skip this file' 'Secondary'
$bSkip.Size = New-Object System.Drawing.Size(130, 34); $bSkip.Visible = $false
Add-StepBody 2 @($pwdBox, $showPwd, $capsLbl, $pwdMsg, $bContinue, $bCheckCancel, $bSkip, $attLbl, $attPwd)

# ---- step 3: analyze (button, Cancel while running, stage tracker with a fixed-width elapsed label so the ticking number never moves anything)
$bAnalyze = New-QraButton 'Analyze' 'Primary' $QraGlyph.Play
$bAnalyze.Font = New-Font 11 'Bold'
$bAnalyze.Size = New-Object System.Drawing.Size(330, 40)
$bCancel = New-QraButton 'Cancel' 'Secondary' $QraGlyph.Cancel
$bCancel.Size = New-Object System.Drawing.Size(100, 40); $bCancel.Visible = $false
Add-StepBody 3 @($bAnalyze, $bCancel)
$script:StageRows = @()
$stageNames = @('Reading file', 'Opening package', 'Analysing message', 'Building report')
for ($i = 0; $i -lt 4; $i++) {
    $sb = New-QraStepBadge ($i + 1)
    Set-QraBadgeState $sb 'Pending'
    $sb.Size = New-Object System.Drawing.Size(22, 22)
    $sl = New-Object System.Windows.Forms.Label
    $sl.Text = $stageNames[$i]; $sl.ForeColor = $C.TextMuted; $sl.AutoSize = $false; $sl.TextAlign = 'MiddleLeft'; $sl.UseMnemonic = $false
    $sl.Size = New-Object System.Drawing.Size(220, 22)
    Add-StepBody 3 @($sb, $sl)
    $script:StageRows += @{ Badge = $sb; Label = $sl }
}
$elapsedLbl = New-Object System.Windows.Forms.Label
$elapsedLbl.Text = '0 s'; $elapsedLbl.ForeColor = $C.TextMuted; $elapsedLbl.AutoSize = $false; $elapsedLbl.TextAlign = 'MiddleRight'
$elapsedLbl.Size = New-Object System.Drawing.Size(80, 22)
Add-StepBody 3 $elapsedLbl

# ---- step 4: decide (the text follows the verdict)
$decision = New-Object System.Windows.Forms.Label
$decision.AutoSize = $false; $decision.UseMnemonic = $false; $decision.Size = New-Object System.Drawing.Size(330, 100)
$decision.ForeColor = $C.TextMuted
$decision.Text = 'Results appear on the right. Then go back to Defender on the host to release, keep or delete the message. Close this Sandbox window when finished: everything in it is destroyed.'
Add-StepBody 4 $decision

# ---- status line under the cards (always visible: errors, "No .zip or .eml in...", "Finished in ...")
$status = New-Object System.Windows.Forms.Label
$status.AutoSize = $false; $status.UseMnemonic = $false; $status.ForeColor = $C.TextMuted; $status.Size = New-Object System.Drawing.Size(330, 20)
$leftCard.Controls.Add($status)

# ================= RIGHT: results
$rightCard = New-Object System.Windows.Forms.Panel
$rightCard.Dock = 'Fill'; $rightCard.BackColor = $C.Card
$split.Panel2.Controls.Add($rightCard)

# Verdict banner: a rounded panel in the decision colour inside a host that gives it a margin. The four count pills are added after scaling.
$verdictHost = New-Object System.Windows.Forms.Panel
$verdictHost.Dock = 'Top'; $verdictHost.Height = 112; $verdictHost.BackColor = $C.Card
$verdictHost.Padding = New-Object System.Windows.Forms.Padding(8, 8, 8, 8)
if ($script:UiNative) { $verdict = New-Object QraUi.RoundPanel; $verdict.Radius = (S 10); $verdict.ShadowSize = 0; $verdict.Stroke = [float](S 1) }
else { $verdict = New-Object System.Windows.Forms.Panel }
$verdict.Dock = 'Fill'
function Set-VerdictColor([System.Drawing.Color]$color) {
    if ($script:UiNative) { $verdict.FillColor = $color; $verdict.BorderColor = $color } else { $verdict.BackColor = $color }
    foreach ($lbl in @($vLevel, $vHead, $vAdvice)) { $lbl.BackColor = $color }
    if ($script:VerdictPills) { $script:VerdictPills.BackColor = $color; foreach ($pl in $script:VerdictPills.Controls) { if (-not $script:UiNative) { $pl.BackColor = $C.Card } } }
}
$vLevel = New-Object System.Windows.Forms.Label
$vLevel.Font = New-Font 17 'Bold' 'Display'; $vLevel.AutoSize = $true; $vLevel.Location = New-Object System.Drawing.Point(18, 10)
$vLevel.Text = 'No analysis yet'; $vLevel.ForeColor = $C.TextMuted;
$vHead = New-Object System.Windows.Forms.Label
$vHead.Font = New-Font 10.5 'Bold'; $vHead.Location = New-Object System.Drawing.Point(20, 44); $vHead.Size = New-Object System.Drawing.Size(860, 22)
$vHead.Text = 'Select a package on the left and click Analyze.'; $vHead.ForeColor = $C.TextMuted;
$vAdvice = New-Object System.Windows.Forms.Label
$vAdvice.Location = New-Object System.Drawing.Point(20, 66); $vAdvice.Size = New-Object System.Drawing.Size(860, 28)
$verdict.Controls.AddRange(@($vLevel, $vHead, $vAdvice))
$verdictHost.Controls.Add($verdict)
Set-VerdictColor $C.Surface
$verdict.Add_Resize({ if ($script:LayoutReady) { Update-HeaderLayout } })

$tabs = New-Object System.Windows.Forms.TabControl
$tabs.Dock = 'Fill'; $tabs.Multiline = $true; $tabs.Padding = New-Object System.Drawing.Point((S 14), (S 5)); $tabs.Font = New-Font 9.5

function New-ListView([string[]]$cols, [int[]]$widths) {
    $lv = New-Object System.Windows.Forms.ListView
    $lv.View = 'Details'; $lv.FullRowSelect = $true; $lv.GridLines = $false; $lv.Dock = 'Fill'; $lv.HideSelection = $false
    $lv.BorderStyle = 'None'
    for ($i = 0; $i -lt $cols.Count; $i++) { [void]$lv.Columns.Add($cols[$i], (S $widths[$i])) }
    return $lv
}
function New-Tab([string]$title) { $t = New-Object System.Windows.Forms.TabPage; $t.Text = $title; $t.BackColor = $C.Card; $t.Padding = New-Object System.Windows.Forms.Padding(8); [void]$tabs.TabPages.Add($t); return $t }
function New-ReadOnlyText([bool]$mono = $false) {
    $tb = New-Object System.Windows.Forms.TextBox
    $tb.Multiline = $true; $tb.ReadOnly = $true; $tb.ScrollBars = 'Both'; $tb.WordWrap = (-not $mono); $tb.Dock = 'Fill'
    $tb.BackColor = $C.Card; $tb.BorderStyle = 'None'
    if ($mono) { $tb.Font = New-Font 9 'Regular' 'Mono' }
    if (-not $mono) { $tb.ScrollBars = 'Vertical' }
    return $tb
}

$tDecision = New-Tab 'Decision'
$decPanel = New-Object System.Windows.Forms.FlowLayoutPanel
$decPanel.Dock = 'Fill'; $decPanel.FlowDirection = 'TopDown'; $decPanel.WrapContents = $false; $decPanel.AutoScroll = $true
$decPanel.Padding = New-Object System.Windows.Forms.Padding(6, 6, 6, 20); $decPanel.BackColor = $C.Card
$tDecision.Controls.Add($decPanel)
$decRecorded = New-Object System.Windows.Forms.Label
$decRecorded.AutoSize = $true; $decRecorded.Font = New-Font 10.5 'Bold'; $decRecorded.Tag = 'wrap'
$decRecorded.ForeColor = $C.TextMuted; $decRecorded.Margin = (SPad 0 8 0 4)
$decCheckResult = New-Object System.Windows.Forms.Label
$decCheckResult.AutoSize = $true; $decCheckResult.Font = New-Font 10.5 'Bold'; $decCheckResult.Tag = 'wrap'
$decCheckResult.Margin = (SPad 0 8 0 4)
$decSteps = New-Object System.Windows.Forms.TextBox
$decSteps.Multiline = $true; $decSteps.ReadOnly = $true; $decSteps.BorderStyle = 'None'; $decSteps.BackColor = $C.Surface
$decSteps.Font = New-Font 10; $decSteps.ScrollBars = 'None'
# The record panel is pinned to the bottom of the left pane (not part of this tab), so it stays in view however far the results are scrolled.
# NOTE: it joins the form tree after ResumeLayout (so AutoScale never touches it) and Fit-RecordPanel sets every bound with S().
$decRecordPanel = New-QraCard
$decRecordPanel.Dock = 'Bottom'; $decRecordPanel.Visible = $false
$decRecTitle = New-Object System.Windows.Forms.Label
$decRecTitle.Text = 'Record your decision'; $decRecTitle.Font = New-Font 11 'Bold'
$decChoiceLbl = New-Object System.Windows.Forms.Label
$decChoiceLbl.Text = 'Final decision'
$decChoice = New-Object System.Windows.Forms.ComboBox
$decChoice.DropDownStyle = 'DropDownList'
[void]$decChoice.Items.AddRange(@('Delete and block', 'Release (false positive, submitted to Microsoft)', 'Release to user (bulk / marketing)', 'Delete (unwanted, no block)', 'Keep quarantined (pending verification)'))
$decRevLbl = New-Object System.Windows.Forms.Label
$decRevLbl.Text = 'Reviewer'
$decReviewer = New-Object System.Windows.Forms.TextBox
# The name saved in Setup, only into an empty box. The Sandbox reads it and never writes it back.
function Initialize-ReviewReviewerName($Box, [string]$SettingsPath) {
    if (-not $Box.Text) { $Box.Text = Read-QraReviewerName $SettingsPath }
}
$decNoteLbl = New-Object System.Windows.Forms.Label
$decNoteLbl.Text = 'Note'
$decNote = New-Object System.Windows.Forms.TextBox
$bRecord = New-QraButton 'Record decision' 'Primary' $QraGlyph.Check
foreach ($lbl in @($decRecTitle, $decChoiceLbl, $decRevLbl, $decNoteLbl)) { $lbl.AutoSize = $true; $lbl.BackColor = $C.Card; $lbl.ForeColor = $C.Text }
$decRecordPanel.Controls.AddRange(@($decRecTitle, $decChoiceLbl, $decChoice, $decRevLbl, $decReviewer, $decNoteLbl, $decNote, $bRecord))

$tSummary = New-Tab 'Summary'
$lvSummary = New-ListView @('Item', 'Value') @(190, 760)
$tSummary.Controls.Add($lvSummary)

$tFindings = New-Tab 'Findings'
$findingSplit = New-Object Windows.Forms.SplitContainer
$findingSplit.Dock = 'Fill'
$findingSplit.Add_SizeChanged({
    if (-not $findingSplit.Tag -and $findingSplit.Width -gt (S 380)) {
        $findingSplit.SplitterDistance = [int]($findingSplit.Width * 0.36)
        $findingSplit.Tag = 'Initialized'
    }
})
$tFindings.Controls.Add($findingSplit)
$lvFindings = New-ListView @('Finding', 'Severity', 'Where') @(220, 80, 200)
$lvFindings.View = 'Tile'; $lvFindings.MultiSelect = $false
$lvFindings.Add_SizeChanged({
    if ($lvFindings.ClientSize.Width -gt (S 100)) {
        $lvFindings.TileSize = New-Object Drawing.Size(($lvFindings.ClientSize.Width - (S 24)), (S 68))
    }
})
$findDetail = New-Object Windows.Forms.FlowLayoutPanel
$findDetail.FlowDirection = 'TopDown'; $findDetail.WrapContents = $false; $findDetail.AutoScroll = $true; $findDetail.Padding = SPad 12 8 12 8
$findDetail.Add_SizeChanged({ if ($script:LayoutReady) { Set-WrapIn $findDetail $findDetail.ClientSize.Width } })
$findDetail.Text = 'Select a finding to see its full location and details.'
$findingSplit.Panel1.Controls.Add($lvFindings)
$findDetail.Dock = 'Fill'
$findingSplit.Panel2.Controls.Add($findDetail)

$explainToolbar = New-Object System.Windows.Forms.TableLayoutPanel
$explainToolbar.Dock = 'Top'; $explainToolbar.AutoSize = $true; $explainToolbar.ColumnCount = 2
[void]$explainToolbar.ColumnStyles.Add((New-Object Windows.Forms.ColumnStyle('Percent', 100)))
[void]$explainToolbar.ColumnStyles.Add((New-Object Windows.Forms.ColumnStyle('AutoSize')))
$explainSelector = New-Object System.Windows.Forms.ComboBox
$explainSelector.Dock = 'Fill'; $explainSelector.DropDownStyle = 'DropDownList'; $explainSelector.DisplayMember = 'Label'
$explainSelector.Anchor = 'Left,Right'; $explainSelector.TabIndex = 0; $explainSelector.Enabled = $false
$bExplain = New-QraButton 'Explain this attachment' 'Secondary'
$bExplain.Size = New-Object Drawing.Size(190, 34); $bExplain.TabIndex = 1; $bExplain.Enabled = $false
$explainToolbar.Controls.Add($explainSelector, 0, 0); $explainToolbar.Controls.Add($bExplain, 1, 0)

$explainPanel = New-Object System.Windows.Forms.Panel
$explainPanel.Dock = 'Fill'; $explainPanel.Visible = $false; $explainPanel.TabIndex = 2
$explainBody = New-Object Windows.Forms.FlowLayoutPanel
$explainBody.Dock = 'Fill'; $explainBody.FlowDirection = 'TopDown'; $explainBody.WrapContents = $false
$explainBody.AutoScroll = $true; $explainBody.Padding = SPad 10 4 10 12
$explainBody.Add_SizeChanged({ if ($script:LayoutReady) { Resize-Explanation } })
$script:ExplanationCopy = ''
$explainFooter = New-Object System.Windows.Forms.FlowLayoutPanel
$explainFooter.Dock = 'Bottom'; $explainFooter.AutoSize = $true; $explainFooter.WrapContents = $true; $explainFooter.TabIndex = 1
$bExplainCopy = New-QraButton 'Copy (Sandbox only)' 'Secondary'
$bExplainCopy.Size = New-Object Drawing.Size(175, 34); $bExplainCopy.TabIndex = 0
$bExplainClose = New-QraButton 'Close' 'Secondary'
$bExplainClose.Size = New-Object Drawing.Size(90, 34); $bExplainClose.TabIndex = 1
$explainHint = New-Object System.Windows.Forms.Label
$explainHint.TextAlign = 'MiddleLeft'; $explainHint.AutoSize = $true; $explainHint.Dock = 'Bottom'; $explainHint.ForeColor = $C.TextMuted
$explainHint.Text = 'Ctrl+S saves the report.'
$bExplainCopy.Enabled = $InSandbox -or [bool]$Screenshot
$explainCopyStatus = New-Object System.Windows.Forms.Label
$explainCopyStatus.AutoSize = $true; $explainCopyStatus.ForeColor = $C.Text; $explainCopyStatus.Anchor = 'Left'
$explainFooter.Controls.AddRange(@($bExplainCopy, $bExplainClose, $explainCopyStatus))
$explainPanel.Controls.AddRange(@($explainBody, $explainFooter, $explainHint))
$findingSplit.Panel2.Controls.Add($explainPanel); $tFindings.Controls.Add($explainToolbar)
$explainToolbar.TabIndex = 0; $lvFindings.TabIndex = 1; $findDetail.TabIndex = 2
$script:ExplainOpen = $false; $script:ExplainReturnFocus = $null; $script:FirstNewHigh = $null

Set-Access $explainToolbar 'Attachment explanation controls'
Set-Access $explainSelector 'Attachments' 'Select an attachment and press Enter to see its explanation.'
Set-Access $bExplain 'Explain this attachment'; Set-Access $explainPanel 'Attachment explanation panel'
Set-Access $explainBody 'Attachment explanation'; Set-Access $explainFooter 'Explanation actions'
Set-Access $bExplainCopy 'Copy (Sandbox only)'; Set-Access $bExplainClose 'Close attachment explanation'
Set-Access $explainHint 'Saving an explanation'; Set-Access $explainCopyStatus 'Copy status'

$tAttach = New-Tab 'Attachments'
$attSplit = New-Object System.Windows.Forms.SplitContainer
$attSplit.Dock = 'Fill'
$tree = New-Object System.Windows.Forms.TreeView
$tree.Dock = 'Fill'; $tree.BorderStyle = 'None'; $tree.HideSelection = $false; $tree.Font = New-Font 10; $tree.ItemHeight = (S 24); $tree.ShowNodeToolTips = $true
$nodeDetails = New-ReadOnlyText $true
$attSplit.Panel1.Controls.Add($tree); $attSplit.Panel2.Controls.Add($nodeDetails)
$tAttach.Controls.Add($attSplit)
# The split has no real width until the Attachments tab is shown (a hidden tab page keeps the default 150 px), so the 45 % distance is applied
# whenever the split is laid out at a usable width, unless the user dragged the splitter.
$script:AttSplitMoved = $false
$script:AttSplitApplying = $false
function Set-AttachmentSplit {
    if ($script:AttSplitMoved -or $script:AttSplitApplying) { return }
    $min1 = S 200; $min2 = S 280
    $w = $attSplit.Width
    if ($w -le ($min1 + $min2 + $attSplit.SplitterWidth)) { return }   # not laid out yet (or too narrow for both panes)
    $script:AttSplitApplying = $true
    try {
        $attSplit.Panel1MinSize = $min1; $attSplit.Panel2MinSize = $min2
        $want = [int]($w * 0.45)
        $attSplit.SplitterDistance = [Math]::Max($min1, [Math]::Min($want, $w - $min2 - $attSplit.SplitterWidth))
    } catch { $null = $_ } # ignore if the window is too narrow for the requested splitter distance
    finally { $script:AttSplitApplying = $false }
}
$attSplit.Add_SplitterMoving({ if (-not $script:AttSplitApplying) { $script:AttSplitMoved = $true } })   # raised only while the user drags
$attSplit.Add_SizeChanged({ Set-AttachmentSplit })
$tabs.Add_SelectedIndexChanged({ if ($tabs.SelectedTab -eq $tAttach) { Set-AttachmentSplit } })

$tLinks = New-Tab 'URLS'
$lvLinks = New-ListView @('Risk', 'Link (defanged - not clickable)', 'Why flagged', 'Found in') @(70, 460, 330, 260)
$tLinks.Controls.Add($lvLinks)

$tHeaders = New-Tab 'Headers'
$lvHeaders = New-ListView @('Header / check', 'Value') @(240, 900)
$tHeaders.Controls.Add($lvHeaders)

$tBody = New-Tab 'Message body'
$bodyNote = New-Object System.Windows.Forms.Label
$bodyNote.Dock = 'Top'; $bodyNote.Height = 24; $bodyNote.ForeColor = $C.TextMuted
$bodyNote.UseMnemonic = $false; $bodyNote.AutoEllipsis = $true
$bodySubject = New-Object Windows.Forms.Label
$bodySubject.Dock = 'Top'; $bodySubject.Height = 28; $bodySubject.Font = New-Font 11 'Bold'
$bodySubject.UseMnemonic = $false; $bodySubject.AutoEllipsis = $true
$bodyText = New-ReadOnlyText $false
$bodyText.Font = New-Font 10
$tBody.Controls.Add($bodyText); $tBody.Controls.Add($bodyNote); $tBody.Controls.Add($bodySubject)

$urlDetail = New-ReadOnlyText $false
$urlDetail.Dock = 'Bottom'; $urlDetail.Height = S 105; $urlDetail.Font = New-Font 10; $urlDetail.BackColor = $C.Surface
Set-Access $urlDetail 'Selected URL evidence and location'
$tLinks.Controls.Add($urlDetail)
foreach ($pair in @(@($lvSummary,$tSummary),@($lvHeaders,$tHeaders))) {
    $detailBox = New-ReadOnlyText $false
    $detailBox.Dock = 'Bottom'; $detailBox.Height = S 80; $detailBox.Font = New-Font 10; $detailBox.BackColor = $C.Surface
    Set-Access $detailBox ('Selected ' + $pair[1].Text + ' value')
    $pair[1].Controls.Add($detailBox)
    $pair[0].Tag = $detailBox
    $pair[0].Add_SelectedIndexChanged({
        $this.Tag.Clear()
        if ($this.SelectedItems.Count) {
            $selected = $this.SelectedItems[0]
            $this.Tag.Text = $selected.Text + [Environment]::NewLine + $selected.SubItems[1].Text
            if ($this -eq $lvHeaders) {
                $meaning = switch ($selected.Text) {
                    'auth: spf' { 'Checks whether the sending server was authorized for the envelope sender.' }
                    'auth: dkim' { 'Checks the signature applied by the signing domain.' }
                    'auth: dmarc' { 'Checks whether an authenticated domain aligns with the visible From domain.' }
                    'auth: compauth' { 'Microsoft combines authentication and other signals to assess sender identity.' }
                }
                if ($meaning) { $this.Tag.AppendText([Environment]::NewLine + $meaning) }
            }
        }
    })
}
$lvLinks.Add_SelectedIndexChanged({
    $urlDetail.Clear()
    if ($lvLinks.SelectedItems.Count) {
        $u = $lvLinks.SelectedItems[0].Tag
        $urlDetail.Text = @("Destination   $($u.defanged)", "Risk   $($u.severity)", "Evidence   $(@($u.flags) -join ', ')", "Where   $(@($u.sources) -join ', ')") -join [Environment]::NewLine
    }
})
foreach ($view in @(@($tSummary,'Message overview'),@($tHeaders,'Sender and authentication'),@($tLinks,'URL destinations'),@($tBody,'Message body preview'))) {
    $heading = New-Object Windows.Forms.Label
    $heading.Text = $view[1]; $heading.Font = New-Font 14 'Bold'; $heading.ForeColor = $C.Text
    $heading.Dock = 'Top'; $heading.Height = S 39; $heading.TextAlign = 'MiddleLeft'
    $view[0].Controls.Add($heading)
}
$bodyText.Font = New-Font 11; $bodyText.BackColor = $C.Surface


# ---- results stage: shown instead of the tabs while there is no result (empty prompt, or the large spinner while analysing).
# Its content is created after scaling (Initialize-ResultsStage), so it can use S().
$resultsStage = New-Object System.Windows.Forms.Panel
$resultsStage.Dock = 'Fill'; $resultsStage.BackColor = $C.Card; $resultsStage.Visible = $false
$resultsStage.Add_Resize({ if ($script:LayoutReady) { Update-StageLayout } })

# ---- bottom action bar
$actions = New-Object System.Windows.Forms.Panel
$actions.Dock = 'Bottom'; $actions.Height = 52; $actions.BackColor = $C.Card
$bSave = New-QraButton 'Save report' 'Secondary'
$bSave.Size = New-Object System.Drawing.Size(130, 32); $bSave.Location = New-Object System.Drawing.Point(14, 10); $bSave.Enabled = $false
$bClear = New-QraButton 'New review' 'Secondary' $QraGlyph.Refresh
$bClear.Size = New-Object System.Drawing.Size(124, 32); $bClear.Location = New-Object System.Drawing.Point(152, 10)
$saveInfo = New-Object System.Windows.Forms.Label
$saveInfo.Location = New-Object System.Drawing.Point(290, 16); $saveInfo.Size = New-Object System.Drawing.Size(700, 22); $saveInfo.ForeColor = $C.TextMuted
$saveInfo.Text = if ($EnvStatus.Export) { 'Saves .txt + .json to C:\Work and to the host Reports folder.' } else { 'Saves to C:\Work inside this Sandbox only (lost when it closes).' }
$actions.Controls.AddRange(@($bSave, $bClear, $saveInfo))
$actions.Add_Resize({ if ($script:LayoutReady) { Update-HeaderLayout } })

$rightCard.Controls.Add($tabs)
$rightCard.Controls.Add($resultsStage)
$rightCard.Controls.Add($actions)
$rightCard.Controls.Add($verdictHost)
$contextBar = New-Object Windows.Forms.Panel
$contextBar.Dock = 'Top'; $contextBar.Height = 46; $contextBar.Padding = SPad 8 5 8 5
$contextBar.Visible = $false; $contextBar.BackColor = $C.Surface
$bDecision = New-QraButton 'Back to Decision' 'Secondary'
$bDecision.Dock = 'Right'; $bDecision.Width = S 145
$contextTitle = New-Object Windows.Forms.Label
$contextTitle.Dock = 'Fill'; $contextTitle.TextAlign = 'MiddleLeft'; $contextTitle.Font = New-Font 10 'Bold'
$contextBar.Controls.AddRange(@($contextTitle,$bDecision))
$rightCard.Controls.Add($contextBar)
$bDecision.Add_Click({
    Close-AttachmentExplanation -SkipFocus
    $tabs.SelectedTab = $tDecision
    if ($script:DecisionOrigin -and $script:DecisionOrigin.CanFocus) { [void]$script:DecisionOrigin.Focus() } else { [void]$decChoice.Focus() }
})
$tabs.Add_SelectedIndexChanged({
    if ($script:ResultsMode -eq 'Result') {
        $contextBar.Visible = $tabs.SelectedTab -ne $tDecision
        $verdictHost.Visible = -not $contextBar.Visible
        if ($tabs.SelectedTab -eq $tAttach -and $tree.SelectedNode) {
            $item = Get-ExplanationChoice $tree.SelectedNode.Tag
            if ($item) { Open-AttachmentExplanation $item $tree }
        }
        if ($tabs.SelectedTab -eq $tFindings -and $explainPanel.Parent -eq $attSplit.Panel2) { Close-AttachmentExplanation -SkipFocus }
    }
})

$form.Controls.Add($split)
$form.Controls.Add($warnBar)
$form.Controls.Add($header)

$footer = New-Object System.Windows.Forms.Label
$footer.Dock = 'Bottom'; $footer.Height = 26; $footer.TextAlign = 'MiddleLeft'; $footer.Padding = New-Object System.Windows.Forms.Padding(20, 0, 0, 0)
$footer.ForeColor = $C.Danger; $footer.BackColor = $C.DangerSoft
$footer.Text = 'Not a malware scanner. "No strong indicators" is never a safe verdict. Verify the sender through a known channel before releasing.'
$form.Controls.Add($footer)

# ================================================================= Decision tab (recommendation, scorecard, checks, steps, record)
# Decision colours. Back = banner fill, OnBack = text on it, Soft = row fill, Text = coloured text on Soft.
# In high contrast every fill and text colour is a system colour (no fixed pastels): the user's theme decides.
function New-DecisionColors([bool]$HighContrast = [bool]$script:QraHighContrast) {
    if ($HighContrast) {
        $sc = [System.Drawing.SystemColors]
        $one = @{ Back = $sc::Highlight; OnBack = $sc::HighlightText; Soft = $sc::Window; Text = $sc::WindowText }
        $set = @{}
        foreach ($k in 'red', 'amber', 'green', 'blue', 'grey') { $set[$k] = $one.Clone() }
        return $set
    }
    $set = @{
        red   = @{ Back = [System.Drawing.Color]::FromArgb(176, 32, 22);  Soft = [System.Drawing.Color]::FromArgb(253, 231, 229) }
        amber = @{ Back = [System.Drawing.Color]::FromArgb(160, 82, 0);  Soft = [System.Drawing.Color]::FromArgb(255, 243, 205) }
        green = @{ Back = [System.Drawing.Color]::FromArgb(22, 120, 52);  Soft = [System.Drawing.Color]::FromArgb(226, 244, 230) }
        blue  = @{ Back = [System.Drawing.Color]::FromArgb(24, 92, 160);  Soft = [System.Drawing.Color]::FromArgb(228, 238, 250) }
        grey  = @{ Back = [System.Drawing.Color]::FromArgb(92, 99, 112);  Soft = [System.Drawing.Color]::FromArgb(236, 238, 242) }
    }
    # Text colour for coloured text on the Soft background (amber needs a darker shade than its banner colour).
    foreach ($k in @($set.Keys)) { $set[$k].Text = $set[$k].Back; $set[$k].OnBack = [System.Drawing.Color]::White }
    $set.amber.Text = [System.Drawing.Color]::FromArgb(150, 85, 0)
    return $set
}
$DecColors = New-DecisionColors
$script:CheckRows = @()
$script:EffectiveOutcome = $null

function New-WrapLabel([string]$text, [float]$size = 9.5, [string]$style = 'Regular', $color = $null) {
    $l = New-Object System.Windows.Forms.Label
    $l.UseMnemonic = $false; $l.Text = $text; $l.AutoSize = $true; $l.Font = New-Font $size $style
    $l.MaximumSize = New-Object System.Drawing.Size([Math]::Max((S 180), $decPanel.ClientSize.Width - (S 40)), 0)
    $l.Margin = (SPad 0 2 0 2)
    $l.Tag = 'wrap'
    if ($color) { $l.ForeColor = $color }
    return $l
}
function New-Section([string]$title) {
    $l = New-WrapLabel $title 11.5 'Bold' $C.Text
    $l.Margin = (SPad 0 16 0 6)
    [void]$decPanel.Controls.Add($l)
}
function Set-WrapIn($ctl, [int]$w) {
    foreach ($inner in $ctl.Controls) {
        if ($inner -is [System.Windows.Forms.Label] -and $inner.Tag -eq 'wrap') {
            $inner.MaximumSize = New-Object System.Drawing.Size([Math]::Max((S 40), $w - $inner.Left - (S 12)), 0)
        } elseif ($inner.Controls.Count) { Set-WrapIn $inner $w }
    }
}
$script:InDecWidths = $false
function Sync-DecScrollExtent {
    if (-not $decPanel -or -not $decPanel.Controls.Count) { return }
    # AutoScrollPosition.Y is negative when scrolled down; subtract it to get document coordinates.
    $scrollY = $decPanel.AutoScrollPosition.Y
    $maxBot = 0
    foreach ($ctl in $decPanel.Controls) {
        if (-not $ctl.Visible) { continue }
        $b = ($ctl.Bottom - $scrollY) + $ctl.Margin.Bottom
        if ($b -gt $maxBot) { $maxBot = $b }
    }
    $padB = [Math]::Max((S 20), $decPanel.Padding.Bottom)
    $decPanel.HorizontalScroll.Maximum = 0
    $decPanel.HorizontalScroll.Visible = $false
    $decPanel.AutoScrollMinSize = New-Object System.Drawing.Size(0, ($maxBot + $padB))
}
function Set-DecWidths {
    if ($script:InDecWidths) { return }
    $script:InDecWidths = $true
    $w = [Math]::Max((S 120), $decPanel.ClientSize.Width - (S 28))
    $decPanel.SuspendLayout()
    try {
        foreach ($ctl in $decPanel.Controls) {
            if ($ctl -is [System.Windows.Forms.Label] -and $ctl.Tag -eq 'wrap') { $ctl.MaximumSize = New-Object System.Drawing.Size(($w - (S 10)), 0); continue }
            if ($ctl -is [System.Windows.Forms.Panel] -and $ctl.AutoSize) {
                $ctl.MinimumSize = New-Object System.Drawing.Size($w, 0); $ctl.MaximumSize = New-Object System.Drawing.Size($w, 0)
                Set-WrapIn $ctl ($w - (S 30))
            } elseif ($ctl -is [System.Windows.Forms.Panel] -or $ctl -is [System.Windows.Forms.TextBox]) {
                $ctl.Width = $w
                Set-WrapIn $ctl $w
                $lbl = @($ctl.Controls | Where-Object { $_ -is [System.Windows.Forms.Label] -and $_.Tag -eq 'wrap' }) | Select-Object -First 1
                if ($lbl -and @($ctl.Controls | Where-Object { $_ -is [System.Windows.Forms.RadioButton] }).Count) {
                    $ctl.Height = [Math]::Max((S 40), $lbl.Top + $lbl.PreferredHeight + (S 10))
                }
            }
        }
        Fit-StepsBox
    } finally {
        $decPanel.ResumeLayout($true)
        $decPanel.PerformLayout()
        Sync-DecScrollExtent
        $script:InDecWidths = $false
    }
}

$decPanel.Add_Resize({ Set-DecWidths })   # registered here: the handler needs the function above to exist

# Left card: nothing is anchored. Every bound comes from the real card width: cards stack top-down, the expanded card's height comes from
# its content (Measure-Wrapped for the texts), collapsed cards are one header tall.
function Set-LeftBounds([int]$W) {
    $ins = if ($script:UiNative) { [int]$script:StepUi[0].Card.ShadowSize } else { 0 }
    $pad = S 14; $y = S 2
    for ($n = 1; $n -le 4; $n++) {
        $e = $script:StepUi[$n - 1]
        $open = ($n -eq $script:Expanded)
        $stp = if ($script:StepState) { $script:StepState.Steps[$n - 1] } else { $null }
        $hasSum = [bool]$e.Summary.Text -and -not ($open -and $n -eq 2)   # step 2 shows its message inside the card
        $tx = $ins + $pad + $e.Badge.Width + (S 10)
        $linkW = S 76
        $tw = [Math]::Max((S 60), $W - $tx - $ins - $pad - $(if ($open) { 0 } else { $linkW }))
        $titleH = $e.Title.Font.Height + (S 2)
        $sumH = if ($hasSum) { $e.Summary.Font.Height + (S 2) } else { 0 }
        $hdrH = [Math]::Max($e.Badge.Height, $titleH + $sumH)
        $top = $ins + (S 12)
        $e.Badge.Location = New-Object System.Drawing.Point(($ins + $pad), ($top + [int](($hdrH - $e.Badge.Height) / 2)))
        $e.Title.SetBounds($tx, ($top + [int](($hdrH - $titleH - $sumH) / 2)), $tw, $titleH)
        $e.Summary.SetBounds($tx, $e.Title.Bottom, $tw, $sumH); $e.Summary.Visible = $hasSum
        if ($n -eq 1) {
            $subjectH = if ($script:SubjectLabel.Text) { $e.Summary.Font.Height + (S 2) } else { 0 }
            $script:SubjectLabel.SetBounds($tx, ($top + $hdrH), $tw, $subjectH); $script:SubjectLabel.Visible = [bool]$subjectH
            $hdrH += $subjectH
        }
        $e.Link.Size = New-Object System.Drawing.Size($linkW, (S 28))
        $e.Link.Location = New-Object System.Drawing.Point(($W - $ins - $pad - $linkW + (S 6)), ($top + [int](($hdrH - (S 28)) / 2)))
        $e.Link.Visible = -not $open
        $e.Title.ForeColor = if ($stp -and $stp.State -eq 'Pending') { $C.TextMuted } else { $C.Text }
        if ($script:UiNative) { $e.Card.BorderColor = if ($stp -and $stp.State -in 'Current', 'Working') { $C.Primary } else { $C.Border } }
        foreach ($ctl in $e.Body) { $ctl.Visible = $open }
        $bx = $tx; $bw = [Math]::Max((S 160), $W - $tx - $ins - $pad)
        $by = $top + $hdrH + (S 10)
        if ($open) {
            switch ($n) {
                1 {
                    $h = (Measure-Wrapped $hint1.Text $hint1.Font $bw) + (S 2)
                    $hint1.SetBounds($bx, $by, $bw, $h); $by += $h + (S 6)
                    $fileList.SetBounds($bx, $by, $bw, (S 110)); $by += (S 110) + (S 8)
                    $fw = [Math]::Max((S 80), $bw - (S 64) - (S 84) - (S 6))
                    $fileList.Columns[0].Width = $fw; $fileList.Columns[1].Width = (S 64); $fileList.Columns[2].Width = (S 84)
                    $bBrowse.Visible = -not $script:ReviewQueueActive
                    $bBrowse.Location = New-Object System.Drawing.Point($bx, $by)
                    $refreshX = if ($script:ReviewQueueActive) { $bx } else { $bBrowse.Right + (S 8) }
                    $bRefresh.Location = New-Object System.Drawing.Point($refreshX, $by)
                    $okX = $bRefresh.Right + (S 8)
                    if ($okX + $bPackageOK.Width -gt $bx + $bw) { $okX = $bx; $by += $bRefresh.Height + (S 4) }
                    $bPackageOK.Location = New-Object System.Drawing.Point($okX, $by)
                    $by += $bPackageOK.Height
                }
                2 {
                    $h = (Measure-Wrapped $hint2.Text $hint2.Font $bw) + (S 2)
                    $hint2.SetBounds($bx, $by, $bw, $h); $by += $h + (S 6)
                    $showW = $showPwd.PreferredSize.Width
                    $pwdBox.SetBounds($bx, $by, [Math]::Max((S 100), $bw - $showW - (S 8)), $pwdBox.Height)
                    $showPwd.Location = New-Object System.Drawing.Point(($bx + $bw - $showW), ($by + [int](($pwdBox.Height - $showPwd.Height) / 2)))
                    $by += $pwdBox.Height + (S 4)
                    $capsLbl.Visible = $script:CapsOn
                    if ($script:CapsOn) { $capsLbl.Location = New-Object System.Drawing.Point($bx, $by); $by += $capsLbl.Height + (S 2) }
                    $pwdMsg.Visible = [bool]$pwdMsg.Text
                    if ($pwdMsg.Text) { $h = (Measure-Wrapped $pwdMsg.Text $pwdMsg.Font $bw) + (S 2); $pwdMsg.SetBounds($bx, $by, $bw, $h); $by += $h }
                    $by += (S 6)
                    $bContinue.Location = New-Object System.Drawing.Point($bx, $by)
                    $bCheckCancel.Visible = $script:PasswordState -eq 'checking'
                    $bSkip.Visible = $script:OfferSkip -and $script:PasswordState -ne 'checking' -and [bool]$InboxQueue -and $script:ReviewQueueActive
                    foreach ($side in @($bCheckCancel, $bSkip)) {
                        if (-not $side.Visible) { continue }
                        $sx = $bContinue.Right + (S 8)
                        if ($sx + $side.Width -gt $bx + $bw) { $sx = $bx; $by += $bContinue.Height + (S 4) }
                        $side.Location = New-Object System.Drawing.Point($sx, $by)
                    }
                    $by += $bContinue.Height + (S 12)
                    $attLbl.SetBounds($bx, $by, $bw, ($attLbl.Font.Height + (S 2))); $by += $attLbl.Height + (S 2)
                    $attPwd.SetBounds($bx, $by, $bw, (S 46)); $by += (S 46) + (S 6)
                    $h = (Measure-Wrapped $hint3.Text $hint3.Font $bw) + (S 2)
                    $hint3.SetBounds($bx, $by, $bw, $h); $by += $h
                }
                3 {
                    $bAnalyze.Location = New-Object System.Drawing.Point($bx, $by)
                    if ($script:IsBusy) {
                        $bCancel.Visible = $true
                        $bAnalyze.Width = [Math]::Max((S 100), $bw - $bCancel.Width - (S 8))
                        $bCancel.Location = New-Object System.Drawing.Point(($bx + $bAnalyze.Width + (S 8)), $by)
                    } else { $bCancel.Visible = $false; $bAnalyze.Width = $bw }
                    $by += $bAnalyze.Height + (S 12)
                    $rowH = S 26
                    $ew = [System.Windows.Forms.TextRenderer]::MeasureText('600 s', $elapsedLbl.Font).Width + (S 6)
                    $elapsedLbl.SetBounds(($bx + $bw - $ew), $by, $ew, $rowH)
                    for ($k = 0; $k -lt $script:StageRows.Count; $k++) {
                        $row = $script:StageRows[$k]; $ry = $by + $k * $rowH
                        $row.Badge.SetBounds($bx, ($ry + [int](($rowH - (S 22)) / 2)), (S 22), (S 22))
                        $row.Label.SetBounds(($bx + (S 30)), $ry, [Math]::Max((S 80), $elapsedLbl.Left - $bx - (S 30) - (S 8)), $rowH)
                    }
                    $by += $rowH * $script:StageRows.Count
                }
                4 {
                    $h = (Measure-Wrapped $decision.Text $decision.Font $bw) + (S 2)
                    $decision.SetBounds($bx, $by, $bw, $h); $by += $h
                }
            }
            $cardH = $by + (S 14) + $ins
        } else {
            $cardH = $top + $hdrH + (S 12) + $ins
        }
        $e.Card.SetBounds(0, $y, $W, $cardH)
        $y += $cardH + (S 2)
    }
    $sx = $ins + (S 6); $sw = [Math]::Max((S 100), $W - 2 * $sx)
    if ($status.Text) {
        $status.SetBounds($sx, ($y + (S 4)), $sw, ((Measure-Wrapped $status.Text $status.Font $sw) + (S 2))); $status.Visible = $true
    } else { $status.Visible = $false }
}
function Update-LeftLayout {
    if (-not $script:LayoutReady -or -not $script:StepUiReady -or $script:InLeftLayout) { return }
    $script:InLeftLayout = $true
    try {
        for ($pass = 0; $pass -lt 2; $pass++) {
            $used = $leftCard.ClientSize.Width
            $leftCard.SuspendLayout()
            Set-LeftBounds $used
            $leftCard.ResumeLayout($true)
            if ($leftCard.ClientSize.Width -eq $used) { break }   # a scroll bar appeared or went away: lay out once more at the new width
        }
    } finally { $script:InLeftLayout = $false }
}

# Keeps the tab headers on one row: when they would wrap (large display scale), the side padding of each header shrinks.
function Fit-TabPadding {
    if (-not $script:LayoutReady -or $tabs.TabCount -eq 0 -or $tabs.ClientSize.Width -lt 100) { return }
    $fl = [System.Windows.Forms.TextFormatFlags]::NoPadding -bor [System.Windows.Forms.TextFormatFlags]::SingleLine -bor [System.Windows.Forms.TextFormatFlags]::NoPrefix
    $sum = 0
    foreach ($tp in $tabs.TabPages) { $sum += [System.Windows.Forms.TextRenderer]::MeasureText($tp.Text, $tabs.Font, (New-Object System.Drawing.Size(10000, 100)), $fl).Width }
    $room = $tabs.ClientSize.Width - $sum - (S 6)
    $padX = [Math]::Max((S 4), [Math]::Min((S 14), [int][Math]::Floor($room / (2 * $tabs.TabCount))))
    # a change of 1 px is ignored: the control's own width moves by a pixel when the padding changes, which would loop
    if ([Math]::Abs($tabs.Padding.X - $padX) -ge 2 -and -not $script:InTabFit) {
        $script:InTabFit = $true
        try { $tabs.Padding = New-Object System.Drawing.Point($padX, (S 5)) } finally { $script:InTabFit = $false }
    }
}
$tabs.Add_Resize({ Fit-TabPadding })
# Header: the verdict texts and the save-bar text follow the window width; status pills are never cut off.
function Update-HeaderLayout {
    $vHead.Width = [Math]::Max((S 100), $verdict.Width - $vHead.Left - (S 20))
    $vAdvice.Width = [Math]::Max((S 100), $verdict.Width - $vAdvice.Left - (S 20))
    $vAdvice.Height = [Math]::Max((S 28), (Measure-Wrapped $vAdvice.Text $vAdvice.Font $vAdvice.Width) + (S 2))   # a second line must not be cut off
    $pw = if ($script:VerdictPills) { $script:VerdictPills.PreferredSize.Width } else { 0 }
    # The count pills sit at the top right. When a long title (or a narrow window) would run into them, they move under the advice text.
    if ($script:VerdictPills -and $vLevel.Right + (S 16) -gt ($verdict.Width - $pw - (S 16))) {
        $script:VerdictPills.Location = New-Object System.Drawing.Point((S 20), ($vAdvice.Bottom + (S 4)))
        $inner = $vAdvice.Bottom + (S 4) + $script:VerdictPills.PreferredSize.Height + (S 10)
    } else {
        if ($script:VerdictPills) { $script:VerdictPills.Location = New-Object System.Drawing.Point(($verdict.Width - $pw - (S 16)), (S 12)) }
        $inner = $vAdvice.Bottom + (S 6)
    }
    $verdictHost.Height = [Math]::Max((S 96), $inner) + $verdictHost.Padding.Vertical
    $verdictHost.PerformLayout()
    $saveInfo.Width = [Math]::Max((S 100), $actions.Width - $saveInfo.Left - (S 14))
    $saveInfo.Height = [Math]::Max((S 22), (Measure-Wrapped $saveInfo.Text $saveInfo.Font ($saveInfo.Width - (S 8))) + (S 2))   # measured a little narrower: the label may wrap a word earlier than the measurement
    $actions.Height = [Math]::Max((S 52), $saveInfo.Top + $saveInfo.Height + (S 12))
}

# Record panel: label above box, boxes as wide as the left pane, and the panel as tall as its content.
function Fit-RecordPanel {
    $ins = if ($script:UiNative) { [int]$decRecordPanel.ShadowSize } else { 0 }
    # width from the pane, not from the panel: setting Height from the panel's own resize (inside the dock pass) leaves its Top stale
    $x = $ins + (S 14); $w = [Math]::Max((S 160), $split.Panel1.ClientSize.Width - $split.Panel1.Padding.Horizontal - 2 * $x)
    $y = $ins + (S 10)
    $decRecTitle.Location = New-Object System.Drawing.Point($x, $y); $y += $decRecTitle.PreferredHeight + (S 8)
    foreach ($pair in @(@($decChoiceLbl, $decChoice), @($decRevLbl, $decReviewer), @($decNoteLbl, $decNote))) {
        $pair[0].Location = New-Object System.Drawing.Point($x, $y); $y += $pair[0].PreferredHeight + (S 2)
        $pair[1].SetBounds($x, $y, $w, $pair[1].Height); $y += $pair[1].Height + (S 6)
    }
    $bRecord.SetBounds($x, ($y + (S 4)), $w, (S 32))
    $decRecordPanel.Height = $bRecord.Bottom + (S 10) + $ins
}
$split.Panel1.Add_SizeChanged({ if ($script:LayoutReady) { Fit-RecordPanel } })
function Fit-Chips {
    $need = $chips.Padding.Horizontal
    foreach ($chip in $chips.Controls) { $need += $chip.PreferredSize.Width + $chip.Margin.Horizontal }
    if ($need -gt $chips.Width) { $chips.Width = $need }
}
$leftCard.Add_Resize({ Update-LeftLayout })
$vAdvice.Add_TextChanged({ if ($script:LayoutReady) { Update-HeaderLayout } })
$vLevel.Add_TextChanged({ if ($script:LayoutReady) { Update-HeaderLayout } })
$status.Add_TextChanged({ Update-LeftLayout })
$decision.Add_TextChanged({ Update-LeftLayout })

# The Defender-steps box is as tall as its text (no empty space, no inner scrollbar).
function Fit-StepsBox {
    if (-not $decSteps.Text) { $decSteps.Height = (S 40); return }
    $wText = [Math]::Max((S 100), $decSteps.ClientSize.Width - (S 6))
    $flags = [System.Windows.Forms.TextFormatFlags]::WordBreak -bor [System.Windows.Forms.TextFormatFlags]::NoPadding -bor [System.Windows.Forms.TextFormatFlags]::TextBoxControl
    $sz = [System.Windows.Forms.TextRenderer]::MeasureText($decSteps.Text, $decSteps.Font, (New-Object System.Drawing.Size($wText, 0)), $flags)
    $decSteps.Height = [Math]::Max((S 40), $sz.Height + (S 12))
    if (-not $script:InDecWidths -and $decPanel.Controls.Contains($decSteps)) {
        $decPanel.PerformLayout()
        Sync-DecScrollExtent
    }
}

# Size a list view's columns to their text (header or content), within a minimum and a maximum (96-dpi pixels).
function Fit-Columns($lv, [int[]]$min, [int[]]$max) {
    $font = $lv.Font
    for ($i = 0; $i -lt $lv.Columns.Count; $i++) {
        $w = [System.Windows.Forms.TextRenderer]::MeasureText([string]$lv.Columns[$i].Text, $font).Width
        foreach ($it in $lv.Items) {
            $txt = if ($i -eq 0) { $it.Text } elseif ($i -lt $it.SubItems.Count) { $it.SubItems[$i].Text } else { '' }
            $tw = [System.Windows.Forms.TextRenderer]::MeasureText([string]$txt, $font).Width
            if ($tw -gt $w) { $w = $tw }
        }
        $lv.Columns[$i].Width = [Math]::Min((S $max[$i]), [Math]::Max((S $min[$i]), $w + (S 20)))
    }
}

# Hover tooltip for list cells: the full text of the cell under the mouse, only when its column cuts it off.
# Shown by hand because ListView item tooltips are unreliable over sub-item cells.
$script:RowTip = New-Object System.Windows.Forms.ToolTip
$script:RowTip.AutoPopDelay = 30000; $script:RowTip.ReshowDelay = 0
$script:RowTipKey = $null
function Get-RowTipText($lv, $point) {
    $none = @{ Key = $null; Text = '' }
    $hit = $lv.HitTest($point)
    if (-not $hit.Item -or -not $hit.SubItem) { return $none }
    $col = $hit.Item.SubItems.IndexOf($hit.SubItem)
    if ($col -lt 0 -or $col -ge $lv.Columns.Count) { return $none }
    $key = '{0}:{1}' -f $hit.Item.Index, $col
    $text = [string]$hit.SubItem.Text
    # the cell padding is about 6 px on each side at 96 dpi
    $need = [System.Windows.Forms.TextRenderer]::MeasureText($text, $lv.Font).Width + (S 12)
    if (-not $text -or $need -le $lv.Columns[$col].Width) { return @{ Key = $key; Text = '' } }
    return @{ Key = $key; Text = $text }
}
function Enable-RowTips($lv) {
    $lv.Add_MouseMove({ param($s, $e)
        $t = Get-RowTipText $s $e.Location
        if ($t.Key -ne $script:RowTipKey) {
            $script:RowTipKey = $t.Key
            $script:RowTip.Hide($s)
            if ($t.Text) { $script:RowTip.Show($t.Text, $s, ($e.X + (S 16)), ($e.Y + (S 22)), 30000) }
        }
    })
    $lv.Add_MouseLeave({ param($s, $e) $script:RowTipKey = $null; $script:RowTip.Hide($s) })
}

function Show-FindingDetail {
    $f = $null
    if ($lvFindings.SelectedItems.Count) { $f = $lvFindings.SelectedItems[0].Tag }
    $findDetail.SuspendLayout()
    try {
        while ($findDetail.Controls.Count) { $findDetail.Controls[0].Dispose() }
        if (-not $f) { Add-ReadingLine $findDetail 'Select a finding to read its evidence.'; return }
        Add-ReadingChip $findDetail $Sev[$f.severity].Label $Sev[$f.severity]
        Add-ReadingLine $findDetail $f.title 14 'Bold'
        Add-ReadingLine $findDetail ($f.detail -replace 'Links tab','URLS tab') 11
        Add-ReadingLine $findDetail 'Where' 11 'Bold'
        Add-ReadingLine $findDetail $f.where
        if ($f.attack) { Add-ReadingLine $findDetail ('ATT&CK  ' + $f.attack) 9 }
        $file = Get-ExplanationChoice $null $f.where
        if ($file) {
            $open = New-QraButton 'Explain attachment' 'Secondary'
            $open.Size = SSize 155 32; $open.Tag = $file
            $open.Add_Click({ Open-AttachmentExplanation $this.Tag $this })
            $findDetail.Controls.Add($open)
        }
        Set-WrapIn $findDetail $findDetail.ClientSize.Width
    } finally { $findDetail.ResumeLayout($true) }
}

# Save helper: try every target on its own and report exactly which one failed and why.
function Invoke-SaveTargets([scriptblock]$Action) {
    $targets = @($Work); if ($EnvStatus.Export) { $targets += $ExportDir }
    $saved = New-Object System.Collections.Generic.List[string]
    $failed = New-Object System.Collections.Generic.List[string]
    foreach ($t in $targets) {
        $label = if ($t -eq $ExportDir) { "$t  (host Reports folder)" } else { "$t  (inside Sandbox - deleted on close)" }
        try { & $Action $t; [void]$saved.Add($label) } catch {
            $why = if ($_.Exception.InnerException) { $_.Exception.InnerException.Message } else { $_.Exception.Message }   # the real reason, not the .NET wrapper text
            [void]$failed.Add("$label`r`n      $why")
        }
    }
    return [pscustomobject]@{ Saved = @($saved); Failed = @($failed) }
}
function Show-SaveOutcome($res, [string]$okTitle, [string]$okText, [string]$tail, [switch]$Quiet) {
    $mb = [System.Windows.Forms.MessageBox]
    if (-not $res.Saved.Count) {
        [void]$mb::Show("No destination completed the save.`r`n`r`nFailed:`r`n  " + ($res.Failed -join "`r`n  ") + "`r`n`r`nFix the problem above and try again.", 'Not saved', 'OK', 'Error')
        return $false
    }
    if ($res.Failed.Count) {
        # Partly saved: do not say "recorded" and do not send the reviewer on to Defender as if the record were complete.
        $msg = "NOT FULLY SAVED. This was written only to:`r`n  " + ($res.Saved -join "`r`n  ")
        $msg += "`r`n`r`nCould NOT save to:`r`n  " + ($res.Failed -join "`r`n  ")
        $msg += "`r`n`r`nFix the problem at the failed destination (for example close a locked file) and use the button again."
        [void]$mb::Show($msg, ($okTitle -replace ' recorded', '') + ' - NOT fully saved', 'OK', 'Warning')
        return $false
    } elseif (-not $Quiet) {
        $msg = "$okText`r`n`r`nSaved to:`r`n  " + ($res.Saved -join "`r`n  ")
        [void]$mb::Show($msg + "`r`n`r`n$tail", $okTitle, 'OK', 'Information')
    }
    return $true   # fully saved: the caller may mark the step as done
}

function Get-StepsFor([string]$outcome) {
    $d = $script:Result.decision
    if ($outcome -eq 'DISCARD') { return @('Delete it (or leave it to expire). No blocking is needed for unwanted marketing.', 'Optionally tell the user they can unsubscribe from the sender.') }
    $p = $d.steps.PSObject.Properties[$outcome]
    if ($p) { return @($p.Value) } else { return @() }
}

function Test-IncompleteReview($r) {
    return (($null -ne $r.complete -and -not $r.complete) -or $r.decision.outcome -eq 'RERUN' -or $r.assessment.level -eq 'INCOMPLETE')
}

function Update-DecisionOutcome {
    $d = $script:Result.decision
    if (-not $d) { return }
    $answered = 0; $no = 0; $total = @($script:CheckRows).Count
    foreach ($row in $script:CheckRows) {
        if ($row.Yes.Checked) { $answered++ } elseif ($row.No.Checked) { $answered++; $no++ }
        $row.Panel.BackColor = if ($row.No.Checked) { $DecColors.red.Soft } elseif ($row.Yes.Checked) { $DecColors.green.Soft } else { $C.Surface }
    }
    $eff = [string]$d.outcome
    $incomplete = Test-IncompleteReview $script:Result
    $decChoice.Enabled = -not $incomplete
    if ($incomplete) {
        $eff = 'RERUN'
    } elseif ($total -gt 0) {
        if ($no -gt 0) {
            $eff = if ($d.outcome -eq 'BULK') { 'DISCARD' } elseif ($d.auth_only) { 'VERIFY' } else { 'DELETE' }
            $decCheckResult.Text = "$($Sym.BAD)  A check failed: " + [string]$d.if_any_no
            $decCheckResult.ForeColor = $DecColors.red.Text
        } elseif ($answered -eq $total) {
            $eff = if ($d.outcome -eq 'BULK') { 'BULK' } else { 'RELEASE' }
            $decCheckResult.Text = "$($Sym.OK)  All confirmed: " + [string]$d.if_all_yes
            $decCheckResult.ForeColor = $DecColors.green.Text
        } else {
            $eff = 'VERIFY'
            $decCheckResult.Text = "Answer all $total checks ($answered done). Until then: keep it in quarantine."
            $decCheckResult.ForeColor = $C.TextMuted
        }
    }
    $script:EffectiveOutcome = $eff
    $steps = @(Get-StepsFor $eff)
    $n = 0
    $decSteps.Text = (($steps | ForEach-Object { $n++; "$n.  $_" }) -join "`r`n`r`n")
    Fit-StepsBox
    $map = @{ DELETE = 0; RELEASE = 1; BULK = 2; DISCARD = 3; VERIFY = 4; RERUN = 4 }
    if ($map.ContainsKey($eff)) { $decChoice.SelectedIndex = $map[$eff] }
}

function Show-ButtonEmphasis($button, [bool]$primary) {
    if ($script:UiNative) {
        $button.Variant = if ($primary) { [QraUi.ButtonVariant]::Primary } else { [QraUi.ButtonVariant]::Secondary }
        $button.Invalidate()
    } else {
        $button.BackColor = if ($primary) { $C.Primary } else { $C.Surface }
        $button.ForeColor = if ($primary) { $C.OnPrimary } else { $C.Text }
    }
}
function Set-RecordEmphasis([bool]$primary) { Show-ButtonEmphasis $bRecord $primary }

function Show-Decision($r) {
    $d = $r.decision
    $incomplete = Test-IncompleteReview $r
    $decPanel.SuspendLayout()
    $decPanel.Controls.Clear()
    $decPanel.AutoScrollMinSize = [System.Drawing.Size]::Empty
    $decPanel.AutoScrollPosition = [System.Drawing.Point]::Empty
    $decRecorded.Text = ''
    [void]$decPanel.Controls.Add($decRecorded)
    $script:CheckRows = @()
    $decRecordPanel.Visible = [bool]$d
    if (-not $d) { $decPanel.ResumeLayout(); return }
    $decChoice.Items[1] = if ($d.auth_only) { 'Release this confirmed message only' } else { 'Release (false positive, submitted to Microsoft)' }
    $decNote.Text = ''
    Set-RecordEmphasis (-not $script:FirstNewHigh -and -not $incomplete)
    Fit-RecordPanel
    New-Section 'Why QRA recommends this'
    Add-ReadingLine $decPanel $d.why 11
    if ($d.possible_cause) {
        New-Section 'Possible cause'
        Add-ReadingLine $decPanel $d.possible_cause 11
    }
    if ($d.microsoft_note) { Add-ReadingLine $decPanel $d.microsoft_note }
    foreach ($reason in $d.scorecard) {
        if ($reason.status -notin 'red','amber' -and -not ($d.auth_only -and $reason.id -eq 'links')) { continue }
        $subjects = @{sender='Sender identity';files='Attachments';links='URLS';ask='Message content';microsoft='Microsoft verdict'}
        if ($subjects.ContainsKey([string]$reason.id)) { Add-ReadingLine $decPanel $subjects[[string]$reason.id] 10 'Bold' }
        Add-ReadingLine $decPanel ($reason.answer -replace 'Links tab','URLS tab') 10
        $matchesReason = @($r.findings | Where-Object { $reason.evidence -contains ('[{0}] {1}' -f $_.severity.ToUpperInvariant(), $_.title) })
        if ($matchesReason.Count) {
            $linkedFile = if ($reason.id -eq 'files') { Get-ExplanationChoice $null $matchesReason[0].where }
            $caption = if ($linkedFile) { 'View attachment' } else { 'View finding' }
            $link = New-QraButton $caption 'Secondary'
            $link.Size = SSize 145 30; $link.Tag = $matchesReason[0]
            $link.Add_Click({
                $script:DecisionOrigin = $this
                if ($this.Text -eq 'View attachment') {
                    Open-AttachmentExplanation (Get-ExplanationChoice $null $this.Tag.where) $this
                    return
                }
                $tabs.SelectedTab = $tFindings
                Close-AttachmentExplanation -SkipFocus
                foreach ($entry in $lvFindings.Items) {
                    if ([object]::ReferenceEquals($entry.Tag,$this.Tag)) {
                        $entry.Selected = $true; $entry.Focused = $true; $entry.EnsureVisible(); break
                    }
                }
                Show-FindingDetail
                [void]$lvFindings.Focus()
            })
            $decPanel.Controls.Add($link)
        } elseif ($reason.id -in 'sender','links','ask','microsoft') {
            $target = switch ($reason.id) { 'links' { $tLinks }; 'ask' { $tBody }; default { $tHeaders } }
            $caption = 'Review ' + ($target.Text -replace ' \(\d+\)$','')
            $link = New-QraButton $caption 'Secondary'
            $link.Size = SSize 170 30; $link.Tag = $target
            $link.Add_Click({ $script:DecisionOrigin = $this; $tabs.SelectedTab = $this.Tag; [void]$bDecision.Focus() })
            $decPanel.Controls.Add($link)
        }
    }

    if ($script:FirstNewHigh) {
        $newHigh = 0
        foreach ($item in $explainSelector.Items) { $newHigh += [int]$item.Node.explain.new_high_count }
        $notice = New-WrapLabel "Explain this attachment found $newHigh high-severity observations that this recommendation does not use yet. Review them before releasing." 9.5 'Regular' $C.Text
        Set-Access $notice 'Additional high-severity attachment observations'
        $jump = New-QraButton 'Review attachment' 'Primary'
        $jump.Size = New-Object Drawing.Size((S 195), (S 34))
        Set-Access $jump 'Open first high-severity attachment observation'
        $jump.Add_Click({
            param($sourceControl, $clickEvent)
            Open-AttachmentExplanation $script:FirstNewHigh $sourceControl -FirstHigh
            if (-not $script:RecordedDecision) {
                Set-RecordEmphasis $true
                if ($script:UiNative) { $sourceControl.Variant = [QraUi.ButtonVariant]::Secondary; $sourceControl.Invalidate() }
                $decision.Text = 'Return to Decision, complete any verification checks, and record your choice.'
            }
        })
        $decPanel.Controls.AddRange(@($notice, $jump))
    }
    if ($incomplete -and $r.container.password_status -in 'wrong','missing') {
        $retry = New-QraButton 'Re-enter password' 'Primary'
        $retry.Size = SSize 170 34; $retry.Add_Click({ Open-ReviewStep 2; [void]$pwdBox.Focus() })
        $decPanel.Controls.Add($retry)
    } elseif ($incomplete) {
        $gap = New-QraButton 'Review coverage' 'Primary'
        $gap.Size = SSize 155 32
        $gap.Add_Click({
            $script:DecisionOrigin = $this
            $tabs.SelectedTab = $tSummary
            $entry = $lvSummary.Items | Where-Object Text -in 'ERROR','Coverage' | Select-Object -First 1
            if ($entry) { $entry.Selected = $true; $entry.EnsureVisible() }
            [void]$lvSummary.Focus()
        })
        $decPanel.Controls.Add($gap)
    }

    # --- scorecard
    $allChecks = Add-Disclosure $decPanel 'All checks'
    $allChecks.AccessibleName = 'All checks'; $allChecks.AccessibleDescription = 'Collapsed. Show the five review questions.'
    foreach ($sc in @($d.scorecard)) {
        if (-not $sc) { continue }
        $sCol = $DecColors[[string]$sc.status]; if (-not $sCol) { $sCol = $DecColors.grey }
        $row = New-Object System.Windows.Forms.Panel
        $row.BackColor = $sCol.Soft; $row.Margin = (SPad 0 0 0 4)
        $row.Padding = (SPad 8 6 8 6); $row.AutoSize = $true; $row.AutoSizeMode = 'GrowAndShrink'
        $rf = New-Object System.Windows.Forms.FlowLayoutPanel
        $rf.FlowDirection = 'TopDown'; $rf.WrapContents = $false; $rf.AutoSize = $true; $rf.Dock = 'Fill'; $rf.BackColor = $sCol.Soft
        $head = New-WrapLabel ("$($Sym.DOT)  " + [string]$sc.question + '   ' + ([string]$sc.answer -replace 'Links tab','URLS tab')) 10 'Bold' $sCol.Text
        $rf.Controls.Add($head)
        foreach ($ev in @($sc.evidence | Select-Object -First 4)) { if ($ev) { $rf.Controls.Add((New-WrapLabel ("      - " + [string]$ev) 9 'Regular' $C.TextMuted)) } }
        $row.Controls.Add($rf)
        $allChecks.Tag.Controls.Add($row)
    }

    # --- human checks
    if (-not $incomplete -and @($d.checks).Count -gt 0) {
        New-Section 'Confirm before releasing (only you can check these)'
        foreach ($ck in @($d.checks)) {
            if (-not $ck) { continue }
            $p = New-Object System.Windows.Forms.Panel
            $p.Height = (S 40); $p.BackColor = $C.Surface; $p.Margin = (SPad 0 0 0 4)
            $yes = New-Object System.Windows.Forms.RadioButton
            $yes.Text = 'Yes'; $yes.Location = (SPoint 8 10); $yes.Size = (SSize 52 22); Set-Access $yes ('Yes: ' + [string]$ck.text)
            $no = New-Object System.Windows.Forms.RadioButton
            $no.Text = 'No'; $no.Location = (SPoint 62 10); $no.Size = (SSize 48 22); Set-Access $no ('No: ' + [string]$ck.text)
            $lt = New-WrapLabel ([string]$ck.text) 9.5 'Regular' $C.Text
            $lt.Location = (SPoint 118 11)
            $p.Controls.AddRange(@($yes, $no, $lt))
            $yes.Add_CheckedChanged({ Update-DecisionOutcome; Sync-NextEmphasis })
            $no.Add_CheckedChanged({ Update-DecisionOutcome; Sync-NextEmphasis })
            $script:CheckRows += @{ Id = [string]$ck.id; Text = [string]$ck.text; Yes = $yes; No = $no; Panel = $p }
            [void]$decPanel.Controls.Add($p)
        }
        [void]$decPanel.Controls.Add($decCheckResult)
    }

    # --- steps
    New-Section 'What to do in Defender'
    [void]$decPanel.Controls.Add($decSteps)

    # --- block list
    $io = if (-not $incomplete) { Get-QraBlockTargetSet $d.iocs $ConfigFile }
    $lines = @()
    if ($io.sender) { $lines += "Sender:        $($io.sender)" }
    if ($io.sender_domain) { $lines += "Sender domain: $($io.sender_domain)" }
    foreach ($x in @($io.domains)) { if ($x) { $lines += "Link domain:   $x" } }
    foreach ($x in @($io.urls)) { if ($x) { $lines += "URL:           $x" } }
    foreach ($x in @($io.sha256)) { if ($x) { $lines += "SHA256:        $x" } }
    foreach ($x in @($io.not_blocked)) { if ($x) { $lines += "NOT blocked:   $x  (shared service - blocking would stop legitimate mail)" } }
    if ($lines.Count) {
        New-Section 'Block list (Tenant Allow/Block List - only if you block)'
        $bl = New-Object System.Windows.Forms.TextBox
        $bl.Multiline = $true; $bl.ReadOnly = $true; $bl.ScrollBars = 'Vertical'; $bl.Font = New-Font 9 'Regular' 'Mono'
        $bl.Height = (S ([Math]::Min(200, 20 * $lines.Count + 10))); $bl.BackColor = $C.Card; Set-Access $bl 'Block list' 'Sender, domains, URLs and file hashes to add to the Tenant Allow/Block List'
        $bl.Text = ($lines -join "`r`n")
        [void]$decPanel.Controls.Add($bl)
        [void]$decPanel.Controls.Add((New-WrapLabel ($(if ($EnvStatus.Export) { 'Recording the decision also saves this list to the Reports folder on the host, ready to copy from the launcher.' } else { 'Enable report export in the launcher to save this list on the host.' })) 9 'Regular' $C.TextMuted))
    }

    [void]$decPanel.Controls.Add((New-WrapLabel ([string]$d.disclaimer) 8.5 'Italic' $C.TextMuted))
    $decPanel.ResumeLayout()
    Update-DecisionOutcome
    Set-DecWidths
    $decPanel.AutoScrollPosition = [System.Drawing.Point]::Empty
}

function Get-ReviewRestriction($r) {
    $messages = @($r.messages | Where-Object { $_ })
    if ($r.container.requires_individual_review -or $r.container.messages -gt 1 -or $messages.Count -gt 1) {
        return 'Keep this package quarantined. Download and analyze each message separately before recording a decision.'
    }
    # Older analyzers copied credentials into the tree and body preview. Their text report may contain them too.
    $legacy = 'This report used an older password format. Analyze the original package again to view its results.'
    foreach ($entry in $r.unlocked) { if ($entry.password) { return $legacy } }
    $nodes = New-Object System.Collections.Stack
    foreach ($node in @($messages) + @($r.other)) { if ($node) { $nodes.Push($node) } }
    while ($nodes.Count) {
        $node = $nodes.Pop()
        if ($node.password_hints -or $node.unlocked_with) { return $legacy }
        foreach ($child in $node.children) { if ($child) { $nodes.Push($child) } }
    }
}

function Write-DecisionTarget([string]$target, [string]$id, $record) {
    $stem = Join-Path $target "Decision-$id"
    $staged = Join-Path $target ".$id.pending"
    $created = New-Object System.Collections.Generic.List[string]
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    try {
        foreach ($ext in 'txt', 'json') {
            $source = if ($ext -eq 'txt') { $script:LastText } else { $script:LastJson }
            $dest = "$stem-report.$ext"
            $inputStream = [IO.File]::OpenRead($source)
            try {
                $outputStream = [IO.File]::Open($dest, 'CreateNew', 'Write', 'None')
                try {
                    $created.Add($dest)
                    $inputStream.CopyTo($outputStream)
                    $outputStream.Flush($true)
                } finally { $outputStream.Dispose() }
            } finally { $inputStream.Dispose() }
        }
        $stageStream = [IO.File]::Open($staged, 'CreateNew', 'Write', 'None')
        try {
            $created.Add($staged)
            $bytes = $utf8.GetBytes(($record | ConvertTo-Json -Depth 6))
            $stageStream.Write($bytes, 0, $bytes.Length)
            $stageStream.Flush($true)
        } finally { $stageStream.Dispose() }

        $fields = 'recorded_local', 'reviewer', 'final_decision', 'tool_recommendation', 'confidence', 'message_type', 'microsoft_verdict', 'sender', 'subject', 'input_sha256', 'note'
        $cells = foreach ($field in $fields) {
            $value = [string]$record[$field]
            if ($value -match '^[\t\r\n]|^[\s\p{Cc}\p{Cf}]*[=+@\-\uFF1D\uFF0B\uFF0D\uFF20]') { $value = "'" + $value }
            '"' + ($value -replace '\r\n|[\r\n]', ' ' -replace '"', '""') + '"'
        }
        # Hold the log exclusively through publication so rollback cannot truncate another reviewer's row.
        $csv = [IO.File]::Open((Join-Path $target 'decisions-log.csv'), 'OpenOrCreate', 'ReadWrite', 'None')
        try {
            $length = $csv.Length
            $csv.Position = $length
            try {
                if ($length -eq 0) {
                    $header = [char]0xFEFF + "Recorded,Reviewer,Final decision,Tool recommendation,Confidence,Type,Microsoft verdict,Sender,Subject,Input SHA256,Note`r`n"
                    $bytes = $utf8.GetBytes($header)
                    $csv.Write($bytes, 0, $bytes.Length)
                }
                $bytes = $utf8.GetBytes(($cells -join ',') + "`r`n")
                $csv.Write($bytes, 0, $bytes.Length)
                $csv.Flush($true)
                [IO.File]::Move($staged, "$stem.json")
            } catch {
                $csv.SetLength($length)
                $csv.Flush($true)
                throw
            }
            $created.Clear()
        } finally { $csv.Dispose() }
    } finally {
        foreach ($path in $created) { Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue }
    }
}

function Save-DecisionRecord {
    $r = $script:Result
    if (-not $r -or (Get-ReviewRestriction $r)) { return }
    $d = $r.decision
    $incomplete = Test-IncompleteReview $r
    if ($incomplete -and $decChoice.SelectedItem -ne 'Keep quarantined (pending verification)') { return }
    $m = @($r.messages | Where-Object { $_ }) | Select-Object -First 1
    $answers = [ordered]@{}
    foreach ($row in $script:CheckRows) { $answers[$row.Id] = if ($row.Yes.Checked) { 'yes' } elseif ($row.No.Checked) { 'no' } else { 'unanswered' } }
    if ($d.auth_only -and [string]$decChoice.SelectedItem -like 'Release*') {
        if (-not $d.checks -or @($d.checks | Where-Object { $answers[$_.id] -ne 'yes' }).Count) {
            $decCheckResult.Text = 'Confirm every verification check before recording release.'
            $tabs.SelectedTab = $tDecision
            $decPanel.ScrollControlIntoView($decCheckResult)
            return
        }
    }
    $recordIocs = $null
    $blockReason = ''
    if (-not $incomplete -and $decChoice.SelectedItem -eq 'Delete and block') {
        $targets = if ($d.iocs) { $d.iocs.PSObject.Copy() } else { $null }
        if ($targets -and $d.auth_only -and $null -ne $m.sender_block_labels) {
            $targets.sender = [string]$m.from_address
            $labels = @(([string]$m.from_domain).TrimEnd('.').Split('.'))
            $count = [int]$m.sender_block_labels
            if ($count -gt 0 -and $count -le $labels.Count) {
                $targets.sender_domain = ($labels | Select-Object -Last $count) -join '.'
            }
        }
        $recordIocs = Get-QraBlockTargetSet $targets $ConfigFile ([ref]$blockReason)
    }
    $record = [ordered]@{
        record_complete  = $true
        reviewer         = $decReviewer.Text
        final_decision   = [string]$decChoice.SelectedItem
        note             = $decNote.Text
        tool_recommendation = [string]$d.title
        confidence       = [string]$d.confidence
        message_type     = [string]$d.message_type
        microsoft_verdict = if ($m) { [string]$m.eop_category } else { '' }
        sender           = if ($m) { [string]$m.from_address } else { '' }
        subject          = if ($m -and $m.headers) { [string]$m.headers.Subject } else { '' }
        input_file       = [string]$r.input.name
        input_sha256     = [string]$r.input.hashes.sha256
        checks           = $answers
        iocs             = $recordIocs
        spoof_pair       = if (-not $incomplete) { [string]$d.spoof_pair } else { '' }
    }
    if ($blockReason) { $record.block_entries_reason = $blockReason }
    $messageHash = Get-QraReviewMessageIdHash $m
    if ($messageHash) { $record.message_id_sha256 = $messageHash }
    # Preserve the original timestamp and skip already-published targets on a retry of the same decision.
    $key = $record | ConvertTo-Json -Depth 6 -Compress
    if (-not $script:PendingDecision -or $key -cne $script:PendingDecision.Key) {
        $now = Get-Date
        $script:PendingDecision = @{
            Key = $key; Id = $now.ToString('yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N')
            Time = $now.ToString('yyyy-MM-dd HH:mm:ss'); Published = @{}
        }
    }
    $pending = $script:PendingDecision
    $record.recorded_local = $pending.Time
    $res = Invoke-SaveTargets {
        param($t)
        if (-not $pending.Published[$t]) {
            Write-DecisionTarget $t $pending.Id $record
            $pending.Published[$t] = $true
        }
    }
    $queued = [bool]($InboxQueue -and $script:ReviewQueueActive -and $script:ConfirmedPackage.Name)
    if (Show-SaveOutcome $res 'Decision recorded' "Decision recorded: $($record.final_decision)" 'Now carry it out in the Defender portal on the host.' -Quiet:$queued) {
        $script:RecordedDecision = [string]$record.final_decision
        if ($InboxQueue -and $script:ConfirmedPackage.Name) {
            $script:CompletedQueueHashes[$script:ConfirmedPackage.Name] = $true
            if ($queued) { $script:RecordedInput = Get-RecordInput; $script:NextShown = $true }
            Refresh-Files $null
        }
        $decRecorded.Text = Get-QraRecordedMessage $record
        if ($record.block_entries_reason -eq 'organization_domains_not_configured') {
            $tabs.SelectedTab = $tDecision
            $decPanel.ScrollControlIntoView($decRecorded)
        }
        if ($decision) { $decision.Text = $decRecorded.Text }
        Update-ReviewStepper
        if ($queued) {
            $tabs.SelectedTab = $tDecision
            Show-NextPanel
            $decPanel.AutoScrollPosition = [System.Drawing.Point]::Empty
        }
    }
}

# ================================================================= stepper state
# Pure: turns the facts the window can observe into the four step states. The password itself is never part of the facts,
# so a summary can never contain it.
function Get-ReviewStepState([hashtable]$Facts) {
    $titles = @('Choose the package', 'Enter the download password', 'Analyze', 'Decide')
    $fileName = [string]$Facts.FileName
    $fileSize = [string]$Facts.FileSize
    $analyzing = [bool]$Facts.Analyzing
    $result = [bool]$Facts.ResultShown
    $recorded = [string]$Facts.RecordedDecision
    $check = [string]$Facts.PasswordState
    $rejected = [string]$Facts.PasswordRejected
    # Green only for a proven password (or none needed). A password left for the analysis stays neutral until it reports ok.
    $proven = $check -in 'ok', 'none' -or ($result -and $rejected -eq 'ok')
    $done = @((-not [string]::IsNullOrEmpty($fileName)), ($proven -or $check -eq 'deferred' -or $result), $result, (-not [string]::IsNullOrEmpty($recorded)))
    $summary = @('', '', '', '')
    if ($done[0]) { $summary[0] = if ($fileSize) { "$fileName ($fileSize)" } else { $fileName } }
    $summary[1] = if ($check -eq 'none') { 'No password needed' }
        elseif ($proven) { 'Password checked' }
        elseif ($done[1]) { 'Checked during analysis' }
        elseif ($check -eq 'checking') { 'Checking the password...' }
        elseif ($check -eq 'wrong') { 'Wrong password for this file.' }
        else { '' }
    if ($done[2]) { $summary[2] = 'Finished in {0} s' -f [int]$Facts.ElapsedSeconds }
    if ($done[3]) { $summary[3] = $recorded }
    # A later phase means the earlier steps are over: a running analysis or a result implies the file and password were used.
    $reached = if ($done[3]) { 3 } elseif ($result) { 2 } elseif ($analyzing) { 2 } else { 0 }
    for ($i = 0; $i -lt $reached; $i++) { $done[$i] = $true }
    $steps = @(); $current = 0
    for ($i = 0; $i -lt 4; $i++) {
        if ($current -ne 0) { $state = 'Pending' }
        elseif ($i -eq 2 -and $analyzing -and -not $result) { $state = 'Working'; $current = $i + 1 }
        elseif ($done[$i]) { $state = 'Done' }
        else { $state = 'Current'; $current = $i + 1 }
        $steps += [pscustomobject]@{ Index = $i + 1; Title = $titles[$i]; State = $state; Summary = $summary[$i] }
    }
    if ($current -eq 0) { $current = 4 }
    if ($steps[1].State -eq 'Done' -and -not $proven) { $steps[1].State = 'Neutral' }
    if ($check -eq 'wrong' -and -not $result) { $steps[1].State = 'Warning' }
    # The package was opened but its password was refused (or absent): the next thing to do is step 2 again, not the decision.
    if ($result -and $rejected -in 'wrong', 'missing') {
        if ($check -in 'ok', 'deferred') {
            # A new password passed the check since the refused run: the next thing to do is to analyze again.
            $steps[2].State = 'Current'; $steps[2].Summary = ''
            $steps[3].State = 'Pending'
            $current = 3
        } else {
            $typed = [bool]$Facts.NewPassword   # typed but not checked yet
            $steps[1].State = if ($typed) { 'Current' } else { 'Warning' }
            foreach ($i in 2, 3) { if ($steps[$i].State -eq 'Current') { $steps[$i].State = 'Pending' } }   # the step after a refused password waits
            $steps[1].Summary = if ($typed) { '' } elseif ($rejected -eq 'wrong') { 'Wrong password for this file.' } else { 'Password missing - enter it' }
            $current = 2
        }
    }
    [pscustomobject]@{ Steps = $steps; Current = $current }
}

function Get-ReviewFacts {
    $name = $null; $size = ''
    if ($script:ConfirmedPackage) {
        $it = $script:ConfirmedPackage; $name = $it.Text
        if ($it.SubItems.Count -gt 1) { $size = $it.SubItems[1].Text }
    }
    @{ FileName = $name; FileSize = $size; PasswordState = $script:PasswordState; NewPassword = ($pwdBox.Text.Length -gt 0); Analyzing = [bool]$script:Run
       ResultShown = [bool]$script:Result; PasswordRejected = $(if ($script:Result) { [string]$script:Result.container.password_status } else { $null }); ElapsedSeconds = [int]$script:LastElapsed; RecordedDecision = $script:RecordedDecision }
}

# Re-reads the facts and restyles the four cards. The expanded card follows the current step, except while the user is typing the
# password (-Keep): the password card must not fold away under their hands.
function Update-ReviewStepper([switch]$Keep) {
    if (-not $script:StepUiReady) { return }
    $leaf = Get-FocusLeaf
    $state = Get-ReviewStepState (Get-ReviewFacts)
    $script:StepState = $state
    if (-not $Keep) { $script:Expanded = $state.Current }
    for ($i = 0; $i -lt 4; $i++) {
        $entry = $script:StepUi[$i]; $stp = $state.Steps[$i]
        Set-QraBadgeState $entry.Badge $(if ($stp.State -eq 'Neutral') { 'Pending' } else { $stp.State })
        $entry.Summary.Text = $stp.Summary
        if ($i -eq 0) {
            $message = @($script:Result.messages | Where-Object { $_ }) | Select-Object -First 1
            $subject = if ($message -and $message.headers) { Format-QraMessageText (([string]$message.headers.Subject) -replace '\p{Cc}+', ' ') } else { '' }
            $script:SubjectLabel.Text = $subject
        }
        $entry.Link.Text = if ($stp.State -in 'Done', 'Neutral') { 'Change' } else { 'Open' }
        $desc = "Step $($stp.Index) of 4, $($stp.Title), " + $(if ($stp.Summary) { $stp.Summary } else { $stp.State.ToLowerInvariant() })
        Set-Access $entry.Card $desc
        Set-Access $entry.Link ("$($entry.Link.Text) step $($stp.Index): $($stp.Title)")
    }
    Update-LeftLayout
    if ($leaf -and -not $leaf.Visible) { Set-ReviewStepFocus $script:Expanded }   # the focused control was folded away: keep the keyboard user going
}
# The control of the left column that has the keyboard focus (a card link or a control inside a card), or $null.
function Get-FocusLeaf {
    foreach ($entry in $script:StepUi) { foreach ($ctl in (@($entry.Link) + $entry.Body)) { if ($ctl.Focused) { return $ctl } } }
    return $null
}
function Set-ReviewStepFocus([int]$num) {
    switch ($num) {
        1 { [void]$fileList.Focus() }
        2 { [void]$pwdBox.Focus() }
        3 { if ($bCancel.Visible) { [void]$bCancel.Focus() } elseif ($bAnalyze.Enabled) { [void]$bAnalyze.Focus() } }
    }
}
function Open-ReviewStep([int]$num) {
    if ($script:IsBusy -or $script:Expanded -eq $num -or ($script:Expanded -eq 1 -and $num -gt 1)) { return }
    $script:Expanded = $num
    Update-LeftLayout
    Set-ReviewStepFocus $num
    try { $leftCard.ScrollControlIntoView($script:StepUi[$num - 1].Card) } catch { $null = $_ } # best-effort scroll
}

# ================================================================= data -> UI
$script:Result = $null
$script:Run = $null
$script:LastJson = Join-Path $Work 'last-report.json'
$script:LastText = Join-Path $Work 'last-report.txt'
$script:ProgressFile = Join-Path $Work 'progress.txt'

function Sync-ReviewQueueStatus([string]$ActiveHash, [string]$Status) {
    if (-not $InboxQueue -or -not $InSandbox -or -not $EnvStatus.Export -or $envProblems.Count) { return }
    $items = @(foreach ($entry in $script:ReviewQueue) {
        if ($script:CompletedQueueHashes.ContainsKey($entry.sha256)) { continue }
        $value = if ($entry.sha256 -eq $ActiveHash) { $Status } else { 'Waiting' }
        [pscustomobject]@{ sha256 = $entry.sha256; status = $value }
    })
    try { Write-QraQueueFile (Join-Path $ExportDir 'queue-status.json') $items } catch { $null = $_ }
}

function Refresh-Files([string]$select) {
    if ($script:IsBusy) { return }
    if (-not $select) { $select = Get-SelectedFile }
    $wasEmptyQueue = $script:ReviewQueueActive -and -not $fileList.Items.Count
    $fileList.BeginUpdate(); $fileList.Items.Clear()
    $files = @()
    $queued = if ($InboxQueue -and $InSandbox) { Read-QraQueue $QueuePath }
    # A queue that cannot be read for a moment keeps the last valid one. Incoming is listed only if there never was one.
    $script:QueueStale = [bool]($queued -and -not $queued.Valid -and $script:ReviewQueueActive)
    if ($script:QueueStale) { $queued = [pscustomobject]@{ Valid = $true; Items = $script:ReviewQueue } }
    $script:ReviewQueue = @()
    $expected = @{}
    $script:ReviewQueueActive = [bool]$queued.Valid
    if (-not $queued.Valid) { $script:ProvenPassword = '' }
    if ($queued.Valid) {
        $script:ReviewQueue = @($queued.Items)
        $files = @(foreach ($entry in $queued.Items) {
            if ($script:CompletedQueueHashes.ContainsKey($entry.sha256)) { continue }
            $file = Get-QraQueueFile $Incoming $entry
            if ($file) { $expected[$file.FullName] = $entry.sha256; $file }
        })
    } elseif (Test-Path -LiteralPath $Incoming) {
        $files = @(Get-ChildItem -LiteralPath $Incoming -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.zip', '.eml' } | Sort-Object LastWriteTime -Descending)
    }
    $emptyQueue = $script:ReviewQueueActive -and -not $files.Count
    $hint1.Text = if ($emptyQueue) { 'No queued files left.' }
        elseif ($script:ReviewQueueActive) { 'Select a file from the queue, then click OK.' }
        else { 'Select a package from Incoming, then click OK.' }
    $highlight = $null
    foreach ($f in $files) {
        $it = New-Object System.Windows.Forms.ListViewItem((Format-QraMessageText $f.Name))
        $dateFormat = if ($queued.Valid) { 'dd-MM HH:mm' } else { 'HH:mm dd/MM' }
        [void]$it.SubItems.Add((Fmt-Size $f.Length)); [void]$it.SubItems.Add($f.LastWriteTime.ToString($dateFormat))
        $it.Tag = $f.FullName; $it.ToolTipText = $f.FullName
        if ($queued.Valid) { $it.Name = $expected[$f.FullName] }
        [void]$fileList.Items.Add($it)
        if ($it.Tag -eq $select) { $highlight = $it }
    }
    if (-not $queued.Valid -and $select -and -not $highlight -and (Test-Path -LiteralPath $select -PathType Leaf)) {
        $highlight = New-Object System.Windows.Forms.ListViewItem((Format-QraMessageText ([System.IO.Path]::GetFileName($select))))
        [void]$highlight.SubItems.Add(''); [void]$highlight.SubItems.Add('browsed'); $highlight.Tag = $select
        [void]$fileList.Items.Insert(0, $highlight)
    }
    $fileList.EndUpdate()
    if (-not $highlight -and $fileList.Items.Count) { $highlight = $fileList.Items[0] }
    if ($highlight) { $highlight.Selected = $true }
    $bPackageOK.Enabled = $fileList.SelectedItems.Count -gt 0
    if ($fileList.Items.Count -and $script:Expanded -eq 1) { $status.Text = Get-EmptyPrompt $false }
    if (-not $fileList.Items.Count) {
        $status.Text = if ($queued.Valid) { '' }
            else { "No .zip or .eml in $Incoming. Save the Defender download there on the host (Sandbox sees it immediately), then click Refresh." }
    }
    if ($queued.Valid) {
        $readyHash = if ($script:Result -and -not $script:RecordedDecision -and $script:Result.container.password_status -notin 'wrong','missing') { $script:ConfirmedPackage.Name }
        Sync-ReviewQueueStatus $readyHash 'Ready'
    }
    if ($script:ResultsMode -eq 'Empty' -and ($emptyQueue -or $wasEmptyQueue)) {
        $script:stText.Text = if ($emptyQueue) { 'Add more in the inbox or close the Sandbox.' }
            else { Get-EmptyPrompt ([bool]$script:ConfirmedPackage) }
        Update-StageLayout
    }
    if (Test-CheckedFileChanged) { Clear-PasswordCheck; Update-ReviewStepper }   # back to step 2: the file is no longer the checked one
    if ($script:NextShown) { Show-NextPanel }
    if ($script:StepUiReady) { Update-LeftLayout }
}
function Get-SelectedFile { if ($fileList.SelectedItems.Count) { return [string]$fileList.SelectedItems[0].Tag } return $null }

$script:DecisionDefault = 'Results appear on the right. Then go back to Defender on the host to release, keep or delete the message. Close this Sandbox window when finished: everything in it is destroyed.'
function Clear-Results {
    $script:Result = $null
    $script:DecisionOrigin = $null
    $script:PendingDecision = $null
    $script:RecordedDecision = $null; $script:PwdUsed = $false; $script:LastElapsed = 0
    if ($script:NextShown) { $script:NextShown = $false; Show-NextPanel }
    $decision.Text = $script:DecisionDefault; $decision.ForeColor = $C.TextMuted
    foreach ($lv in @($lvSummary, $lvFindings, $lvLinks, $lvHeaders)) { $lv.Items.Clear() }
    $tree.Nodes.Clear(); $nodeDetails.Text = ''; $bodyText.Text = ''; $findDetail.Text = 'Select a finding to see its full location and details.'
    if ($explainSelector) { Set-ExplanationChoices $null }
    Set-VerdictColor $C.Surface
    $vLevel.Text = 'No analysis yet'; $vLevel.ForeColor = $C.TextMuted
    $vHead.Text = 'Select a package on the left and click Analyze.'; $vHead.ForeColor = $C.TextMuted
    $vAdvice.Text = ''; Set-VerdictPills $null
    $tFindings.Text = 'Findings'; $tAttach.Text = 'Attachments'; $tLinks.Text = 'URLS'
    $decPanel.Controls.Clear(); $script:CheckRows = @()
    $decRecordPanel.Visible = $false
    $bSave.Enabled = $false
    Reset-StageTracker
    Set-ResultsMode 'Empty'
    Update-ReviewStepper
}

function Add-Row($lv, [string[]]$cells, $sevKey = $null, [bool]$bold = $false) {
    $it = New-Object System.Windows.Forms.ListViewItem($cells[0])
    for ($i = 1; $i -lt $cells.Count; $i++) { [void]$it.SubItems.Add([string]$cells[$i]) }
    if (-not $script:QraHighContrast -and $sevKey -and $Sev.ContainsKey($sevKey)) { $it.BackColor = $Sev[$sevKey].Back; $it.ForeColor = $Sev[$sevKey].Fore; $it.UseItemStyleForSubItems = $true }
    if ($bold) { $it.Font = New-Font 9.5 'Bold' }
    [void]$lv.Items.Add($it)
    return $it
}

function Get-WorstSeverity([string]$where, [bool]$subtree) {
    $best = $null; $rank = -1
    foreach ($f in @($script:Result.findings)) {
        if (-not $f) { continue }
        $w = [string]$f.where
        $hit = ($w -eq $where) -or ($subtree -and $w.StartsWith($where + ' > '))
        if ($hit -and $Sev[$f.severity].Rank -gt $rank) { $rank = $Sev[$f.severity].Rank; $best = [string]$f.severity }
    }
    return $best
}

function Get-NodeText($n) {
    if ($n.kind -eq 'message') {
        $subj = ''
        if ($n.headers -and $n.headers.Subject) { $subj = [string]$n.headers.Subject }
        return "$($Sym.MAIL)  Email: " + $(if ($subj) { $subj } else { '(no subject)' })
    }
    $bits = @()
    if ($n.signature) { $bits += $n.signature }
    if ($null -ne $n.size) { $bits += (Fmt-Size $n.size) }
    if ($n.encryption -and $n.encryption -ne 'none') { $bits += ('encrypted:' + $n.encryption) }
    $tagList = @($n.tags | Where-Object { $_ })
    if ($tagList -contains 'unlocked with candidate password') { $bits += 'unlocked' }
    $label = [string]$n.name
    if ($bits.Count) { $label += '   (' + ($bits -join ', ') + ')' }
    return $label
}

function Add-TreeNode($parentCollection, $n, [switch]$FoundByExplain) {
    $where = [string]$n.where
    $worst = if ($where) { Get-WorstSeverity $where $true } else { $null }
    $label = if ($FoundByExplain) { [string]$n.explain.identity.name + ' (found by Explain)' } else { Get-NodeText $n }
    $tn = New-Object System.Windows.Forms.TreeNode($label)
    $tn.Tag = $n
    if ($worst) {
        $tn.ForeColor = $Sev[$worst].Fore
        if ($worst -in 'high', 'medium') { $tn.Text = "[$($Sev[$worst].Label)]  " + $tn.Text }
    }
    if ($n.note) { $tn.ToolTipText = [string]$n.note }
    [void]$parentCollection.Add($tn)
    foreach ($ch in @($n.children)) { if ($ch) { [void](Add-TreeNode $tn.Nodes $ch -FoundByExplain:$FoundByExplain) } }
    foreach ($ch in @($n.explain.children)) { if ($ch) { [void](Add-TreeNode $tn.Nodes $ch -FoundByExplain) } }
    return $tn
}

function Get-ExplanationChoices($node, [switch]$FoundByExplain) {
    if (-not $node) { return }
    if ($node.explain) {
        $label = [string]$node.explain.coverage.where
        if ($FoundByExplain) { $label += ' (found by Explain)' }
        [pscustomobject]@{ Label = $label; Node = $node }
    }
    foreach ($child in @($node.children)) { Get-ExplanationChoices $child -FoundByExplain:$FoundByExplain }
    foreach ($child in @($node.explain.children)) { Get-ExplanationChoices $child -FoundByExplain }
}

function Set-ExplanationChoices($report) {
    Close-AttachmentExplanation -SkipFocus
    $script:FirstNewHigh = $null
    $explainSelector.BeginUpdate()
    try {
        $explainSelector.Items.Clear()
        $roots = @($report.messages) + @($report.other)
        foreach ($root in $roots) {
            foreach ($item in @(Get-ExplanationChoices $root)) {
                [void]$explainSelector.Items.Add($item)
                if (-not $script:FirstNewHigh -and $item.Node.explain.new_high_count) { $script:FirstNewHigh = $item }
            }
        }
        $explainSelector.Enabled = $explainSelector.Items.Count -gt 0
        if ($explainSelector.Enabled) { $explainSelector.SelectedIndex = 0 }
        $bExplain.Enabled = $explainSelector.Enabled
    } finally { $explainSelector.EndUpdate() }
}

function ConvertTo-ExplanationDisplayText($explain) {
    return ([string]$explain.text -replace '\r?\n', "`r`n")
}

function Add-ReadingLine($parent, [string]$text, [float]$size = 10, [string]$style = 'Regular') {
    $line = New-WrapLabel $text $size $style $C.Text
    $line.Margin = SPad 0 3 0 4
    if ($style -eq 'Bold' -and $size -ge 12) { $line.Margin = SPad 0 12 0 4 }
    $parent.Controls.Add($line)
}

function Add-ReadingChip($parent, [string]$text, $tone) {
    $chip = New-WrapLabel $text 9 'Bold' $tone.Fore
    $chip.BackColor = $tone.Back; $chip.Padding = SPad 7 2 7 2; $chip.Margin = SPad 0 3 5 2
    if ($script:QraHighContrast) { $chip.ForeColor = [Drawing.SystemColors]::HighlightText; $chip.BackColor = [Drawing.SystemColors]::Highlight }
    $parent.Controls.Add($chip)
}

function Add-Disclosure($parent, [string]$title) {
    $button = New-QraButton $title 'Secondary'
    $button.Size = SSize 155 30
    $content = New-Object Windows.Forms.FlowLayoutPanel
    $content.AutoSize = $true; $content.AutoSizeMode = 'GrowAndShrink'
    $content.FlowDirection = 'TopDown'; $content.WrapContents = $false; $content.Visible = $false
    $content.Margin = SPad 4 0 0 6
    $button.Tag = $content
    Set-Access $button $title 'Collapsed'
    $button.Add_Click({
        $this.Tag.Visible = -not $this.Tag.Visible
        $this.AccessibleDescription = if ($this.Tag.Visible) { 'Expanded' } else { 'Collapsed' }
        if ($this.AccessibleName -eq 'All checks') { Set-DecWidths }
        if ($this.AccessibleName -eq 'Show evidence') {
            $this.Text = if ($this.Tag.Visible) { 'Hide evidence' } else { 'Show evidence' }
        }
        Resize-Explanation
    })
    $parent.Controls.AddRange(@($button,$content))
    return $button
}

function Resize-Explanation {
    $width = [Math]::Max((S 100), $explainBody.ClientSize.Width - $explainBody.Padding.Horizontal - (S 28))
    foreach ($ctl in $explainBody.Controls) {
        if ($ctl -is [Windows.Forms.Label]) { $ctl.MaximumSize = New-Object Drawing.Size($width,0) }
        if ($ctl -is [Windows.Forms.FlowLayoutPanel]) {
            $ctl.MaximumSize = New-Object Drawing.Size($width,0)
            Set-WrapIn $ctl $width
        }
    }
}

function Add-ObservationEvidence($parent, $row) {
    Add-ReadingLine $parent ([string]$row.evidence)
    $location = [string]$row.where
    if ($row.part) { $location += ' > ' + $row.part }
    foreach ($field in @('chunk_offset','offset','stream_offset','target_offset','text_offset','option_text_offset')) {
        $prop = $row.PSObject.Properties[$field]
        if ($prop) { $location += '   ' + $field.Replace('_',' ') + ' ' + $prop.Value }
    }
    Add-ReadingLine $parent $location 9
}

function Show-ExplanationContent($node, [switch]$FirstHigh) {
    $ex = $node.explain
    $explainBody.SuspendLayout()
    try {
        while ($explainBody.Controls.Count) { $explainBody.Controls[0].Dispose() }
        Add-ReadingLine $explainBody $ex.identity.name 15 'Bold'
        $chipsRow = New-Object Windows.Forms.FlowLayoutPanel
        $chipsRow.AutoSize = $true; $chipsRow.AutoSizeMode = 'GrowAndShrink'
        $explainBody.Controls.Add($chipsRow)
        Add-ReadingChip $chipsRow $ex.identity.detected_type $Sev.info
        Add-ReadingChip $chipsRow $ex.coverage.status $Sev.low
        if ($ex.identity.mismatch) { Add-ReadingChip $chipsRow 'Type mismatch' $Sev.high }
        Add-ReadingLine $explainBody $ex.coverage.where 9
        Add-ReadingLine $explainBody 'What this means' 13 'Bold'
        foreach ($row in $ex.summary) { Add-ReadingLine $explainBody $row.sentence 11 }
        Add-ReadingLine $explainBody 'Observations' 13 'Bold'
        $observations = @($ex.indicators | Where-Object severity -ne Info)
        if (-not $observations.Count) { Add-ReadingLine $explainBody 'No High, Medium or Low observations.' }
        $first = $null
        foreach ($row in $observations) {
            Add-ReadingChip $explainBody $row.severity $Sev[$row.severity]
            Add-ReadingLine $explainBody $row.sentence
            if ($row.attack) { Add-ReadingLine $explainBody ('ATT&CK  ' + $row.attack) 9 }
            $button = Add-Disclosure $explainBody 'Show evidence'
            Add-ObservationEvidence $button.Tag $row
            if ($FirstHigh -and -not $first -and $row.id -eq $ex.first_new_high) { $first = $button }
        }
        Add-ReadingLine $explainBody 'What QRA could not check' 13 'Bold'
        foreach ($row in $ex.limitations) { Add-ReadingLine $explainBody ([string][char]0x2022 + '  ' + $row.sentence) }
        $technical = (Add-Disclosure $explainBody 'Technical details').Tag
        foreach ($row in $ex.indicators) {
            if ($row.severity -eq 'Info') {
                Add-ReadingLine $technical $row.sentence 10 'Bold'
                Add-ObservationEvidence $technical $row
            }
        }
        Add-ReadingLine $technical 'Identity' 12 'Bold'
        Add-ReadingLine $technical ('Size  ' + $(if ($null -ne $ex.identity.size) { Fmt-Size $ex.identity.size } else { 'Unavailable' }))
        Add-ReadingLine $technical ('Declared  ' + $ex.identity.declared_extension + '   ' + $node.mime)
        Add-ReadingLine $technical ('Detected  ' + $ex.identity.detected_type)
        if ($ex.identity.sha256) {
            Add-ReadingLine $technical ('SHA-256  ' + $ex.identity.sha256)
            $copy = New-QraButton 'Copy SHA-256' 'Secondary'
            $copy.Size = SSize 145 30; $copy.Tag = $ex.identity.sha256
            $copy.Enabled = $InSandbox -or [bool]$Screenshot
            $copy.Add_Click({ try { [Windows.Forms.Clipboard]::SetText([string]$this.Tag); $explainCopyStatus.Text = 'Hash copied' } catch { $explainCopyStatus.Text = 'Clipboard busy. Try again.' } })
            $technical.Controls.Add($copy)
        }
        Resize-Explanation
    } finally { $explainBody.ResumeLayout($true) }
    $explainBody.AutoScrollPosition = [Drawing.Point]::Empty
    if ($first) { $first.PerformClick(); [void]$first.Focus(); $explainBody.ScrollControlIntoView($first) }
}

function Open-AttachmentExplanation($item, $origin, [switch]$FirstHigh) {
    if (-not $item) { return }
    if ($origin -and $origin.Parent -eq $decPanel) { $script:DecisionOrigin = $origin }
    if (-not $script:ExplainOpen -or $origin.Parent -eq $decPanel) { $script:ExplainReturnFocus = $origin }
    $hostPane = $findingSplit.Panel2
    if ($origin -eq $tree) { $hostPane = $attSplit.Panel2 } else { $tabs.SelectedTab = $tFindings }
    if ($explainPanel.Parent -ne $hostPane) { $hostPane.Controls.Add($explainPanel) }
    $explainPanel.BringToFront()
    if ($explainSelector.SelectedItem -ne $item) { $explainSelector.SelectedItem = $item }
    $script:ExplainOpen = $true
    if (-not $script:ExplainReturnFocus) { $script:ExplainReturnFocus = $origin }
    $findDetail.Visible = $hostPane -ne $findingSplit.Panel2
    $nodeDetails.Visible = $hostPane -ne $attSplit.Panel2
    $explainPanel.Visible = $true
    $script:ExplanationCopy = ConvertTo-ExplanationDisplayText $item.Node.explain
    $explainCopyStatus.Text = ''
    Show-ExplanationContent $item.Node -FirstHigh:$FirstHigh
}

function Close-AttachmentExplanation([switch]$SkipFocus) {
    $script:ExplainOpen = $false
    $explainPanel.Visible = $false; $lvFindings.Visible = $true; $findDetail.Visible = $true; $nodeDetails.Visible = $true
    $script:ExplanationCopy = ''; $explainCopyStatus.Text = ''
    $origin = $script:ExplainReturnFocus; $script:ExplainReturnFocus = $null
    if (-not $SkipFocus -and $origin) {
        if ($origin -is [Windows.Forms.TreeView]) { $tabs.SelectedTab = $tAttach }
        if ($origin.Parent -eq $decPanel) { $tabs.SelectedTab = $tDecision }
        if ($origin.CanFocus) { [void]$origin.Focus() } elseif ($bExplain.CanFocus) { [void]$bExplain.Focus() }
    }
}

function Get-ExplanationChoice($node, [string]$where) {
    foreach ($item in $explainSelector.Items) {
        if ($node -and [object]::ReferenceEquals($item.Node, $node)) { return $item }
        if (-not $node -and $where -and [string]$item.Node.where -ceq $where) { return $item }
    }
}

function Show-NodeDetails($n) {
    if (-not $n) { $nodeDetails.Text = ''; return }
    $L = New-Object System.Collections.Generic.List[string]
    if ($n.kind -eq 'message') {
        $L.Add('EMAIL MESSAGE'); $L.Add('')
        foreach ($k in 'From', 'Reply-To', 'Return-Path', 'To', 'Cc', 'Subject', 'Date', 'Message-ID') { if ($n.headers.$k) { $L.Add(('{0,-12} {1}' -f ($k + ':'), $n.headers.$k)) } }
        $L.Add('')
        $L.Add(('{0,-12} {1}' -f 'Size:', (Fmt-Size $n.size)))
        $L.Add(('{0,-12} {1}' -f 'Attachments:', $n.attachment_count))
    } else {
        $L.Add([string]$n.name); $L.Add('')
        $L.Add(('{0,-14} {1}' -f 'Location:', $n.where))
        $L.Add(('{0,-14} {1}' -f 'Content type:', $(if ($n.signature) { $n.signature } else { 'not recognised' })))
        if ($n.mime) { $L.Add(('{0,-14} {1}' -f 'Declared MIME:', $n.mime)) }
        if ($null -ne $n.size) { $L.Add(('{0,-14} {1}' -f 'Size:', (Fmt-Size $n.size))) }
        if ($n.encryption -and $n.encryption -ne 'none') { $L.Add(('{0,-14} {1}' -f 'Encryption:', $n.encryption)) }
        switch ($n.unlock_source) {
            'operator' { $L.Add('Password source: operator') }
            'message_body' { $L.Add('Password source: message body') }
        }
        $tags = @($n.tags | Where-Object { $_ })
        if ($tags.Count) { $L.Add(('{0,-14} {1}' -f 'Tags:', ($tags -join ', '))) }
        if ($n.note) { $L.Add(('{0,-14} {1}' -f 'Note:', $n.note)) }
        if ($n.pdf) { $L.Add(('{0,-14} {1}' -f 'PDF objects:', (($n.pdf.PSObject.Properties | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join '  '))) }
    }
    if ($n.hashes) {
        $L.Add(''); $L.Add('HASHES (look these up on the HOST - never upload the file)')
        $L.Add(('SHA256  {0}' -f $n.hashes.sha256)); $L.Add(('SHA1    {0}' -f $n.hashes.sha1)); $L.Add(('MD5     {0}' -f $n.hashes.md5))
    }
    $own = @($script:Result.findings | Where-Object { $_ -and ([string]$_.where -eq [string]$n.where) })
    if ($own.Count) {
        $L.Add(''); $L.Add('FINDINGS HERE')
        foreach ($f in $own) { $L.Add(('  [{0}] {1}' -f $Sev[$f.severity].Label, $f.title)); if ($f.detail) { $L.Add('         ' + $f.detail) } }
    }
    $nodeDetails.Text = ($L -join "`r`n")
}

function Show-Result($r) {
    $restriction = Get-ReviewRestriction $r
    if ($restriction) {
        Clear-Results
        $script:stText.Text = $restriction
        $decision.Text = $restriction
        $status.Text = $restriction
        $status.ForeColor = $C.Danger
        Update-StageLayout
        return
    }
    $script:Result = $r
    Set-ExplanationChoices $r
    $asm = $r.assessment
    $lvl = [string]$asm.level
    $dd = $r.decision
    $dcol = if ($dd) { $DecColors[[string]$dd.color] } else { $null }
    $style = @{ Back = $(if ($dcol) { $dcol.Back } else { $Levels['INCOMPLETE'].Back }); Fore = $(if ($dcol) { $dcol.OnBack } else { [System.Drawing.Color]::White }) }
    if ($script:QraHighContrast) { $style = @{ Back = [System.Drawing.SystemColors]::Highlight; Fore = [System.Drawing.SystemColors]::HighlightText } }
    Set-VerdictColor $style.Back
    $vLevel.Text = if ($dd) { [string]$dd.title } else { $lvl }; $vLevel.ForeColor = $style.Fore
    $vHead.Text = if ($dd) { "Confidence: $($dd.confidence)   |   $($dd.message_type)" } else { [string]$asm.headline }; $vHead.ForeColor = $style.Fore
    $vAdvice.Text = if ($dd) { [string]$dd.summary } else { [string]$asm.advice }; $vAdvice.ForeColor = $style.Fore
    $contextTitle.Text = 'Message recommendation   ' + $vLevel.Text
    Set-VerdictPills $asm
    $decision.Text = switch ($lvl) {
        'HIGH RISK' { "$($Sym.BAD) Do NOT release. In Defender: keep quarantined or delete; block sender/URLs if appropriate; search for the same message in other mailboxes (Threat Explorer)." }
        'SUSPICIOUS' { "$($Sym.WARN) Confirm with the sender through a known channel (phone/Teams, not by replying). Release only if the business reason and attachment are confirmed." }
        'INCOMPLETE' { "$($Sym.WARN) The review did not finish. Fix the error shown (often the password) and analyze again. Until then: keep quarantined." }
        default { 'No strong indicators - still verify the sender and context before releasing. Static checks cannot see everything (e.g. QR images, zero-days).' }
    }
    if ($dd) { $decision.Text = if ($r.container.password_status -in 'wrong','missing') { 'Re-enter the package password and analyze again.' }
        elseif (Test-IncompleteReview $r) { 'Keep the message quarantined. Review the coverage gaps in Summary.' }
        elseif ($script:FirstNewHigh) { 'Review the additional attachment observation before recording your decision.' }
        elseif (@($dd.checks | Where-Object { $_ }).Count) { 'Complete the verification checks on Decision, then record your choice.' }
        else { 'Review the reasons, then record your decision.' } }
    $decision.ForeColor = $C.Text
    Show-Decision $r

    # ---- summary
    $lvSummary.BeginUpdate(); $lvSummary.Items.Clear()
    foreach ($e in @($r.errors)) { if ($e) { [void](Add-Row $lvSummary @('ERROR', [string]$e) 'high' $true) } }
    $inp = $r.input
    [void](Add-Row $lvSummary @('Input file', ("$($inp.name)   ($(Fmt-Size $inp.size))")))
    if ($r.container.kind) {
        $pkg = "$($r.container.kind)"
        if ($r.container.encryption) { $pkg += ", encryption: $($r.container.encryption)" }
        if ($r.container.password_status) { $pkg += ", password: $($r.container.password_status)" }
        if ($null -ne $r.container.messages) { $pkg += ", messages: $($r.container.messages)" }
        [void](Add-Row $lvSummary @('Package', $pkg))
    }
    $mi = 0
    foreach ($m in @($r.messages)) {
        if (-not $m) { continue }
        $mi++
        $h = $m.headers
        [void](Add-Row $lvSummary @("--- Email $mi", '') $null $true)
        [void](Add-Row $lvSummary @('From', [string]$h.From))
        if ($h.'Reply-To') { [void](Add-Row $lvSummary @('Reply-To', [string]$h.'Reply-To')) }
        [void](Add-Row $lvSummary @('To', [string]$h.To))
        [void](Add-Row $lvSummary @('Subject', [string]$h.Subject))
        [void](Add-Row $lvSummary @('Date', [string]$h.Date))
        $au = $m.auth
        if ($au) {
            $authTxt = "SPF $($au.spf)   DKIM $($au.dkim)   DMARC $($au.dmarc)   compauth $($au.compauth)"
            $authSev = if ($au.dmarc -eq 'fail') { 'high' } elseif ($au.spf -in 'fail', 'softfail' -or $au.compauth -eq 'fail') { 'medium' } else { $null }
            [void](Add-Row $lvSummary @('Authentication', $authTxt) $authSev)
        }
        if ($m.alignment) {
            $alTxt = "SPF aligned: $(if ($m.alignment.spf_aligned) { 'yes' } else { 'no' })   DKIM aligned: $(if ($m.alignment.dkim_aligned) { 'yes' } else { 'no' })"
            [void](Add-Row $lvSummary @('DMARC alignment', $alTxt) $(if (-not $m.alignment.aligned) { 'medium' }))
        }
        if ($m.compauth_meaning) { [void](Add-Row $lvSummary @('compauth reason', ("$($m.auth_full.reason): $($m.compauth_meaning)"))) }
        if ($m.sfty) { foreach ($p in $m.sfty.PSObject.Properties) { [void](Add-Row $lvSummary @("Safety tip $($p.Name)", [string]$p.Value) 'low') } }
        if ($m.bulk -and $m.bulk.is_bulk) {
            $bt = "Bulk sender$(if ($m.bulk.esp) { " via $($m.bulk.esp)" })$(if ($m.bulk.bcl) { ", BCL $($m.bulk.bcl) ($($m.bulk.bcl_meaning))" }); meets 2024-25 sender requirements: $(if ($m.bulk.meets_sender_requirements) { 'yes' } else { 'no' })"
            [void](Add-Row $lvSummary @('Bulk mail', $bt))
        }
        if ($m.phones) { [void](Add-Row $lvSummary @('Phone numbers', ((@($m.phones) | Where-Object { $_ }) -join ', ')) 'medium') }
        if ($m.ibans) { [void](Add-Row $lvSummary @('Bank accounts (IBAN)', ((@($m.ibans) | Where-Object { $_ }) -join ', ')) 'medium') }
        if ($m.eop_category) { [void](Add-Row $lvSummary @('Microsoft verdict', ("$($m.eop_category)   (SFV $($m.eop.SFV), SCL $($m.eop.SCL)$(if ($m.bcl) { ", BCL $($m.bcl)" }))")) $(if ($m.eop_category -match 'Malware|phish|impersonation|Spoof') { 'high' } else { $null })) }
        if ($m.origin_ip) { [void](Add-Row $lvSummary @('Origin IP', ("$($m.origin_ip)$(if ($m.eop.CTRY) { "   country: $($m.eop.CTRY)" })"))) }
        if ($m.password_hint_count -gt 0) { [void](Add-Row $lvSummary @('Password hints in message body', [string]$m.password_hint_count) 'medium') }
        $atts = @($m.children | Where-Object { $_ })
        [void](Add-Row $lvSummary @('Attachments', ("$($atts.Count)")))
        foreach ($att in $atts) {
            $w = Get-WorstSeverity ([string]$att.where) $true
            $chain = Get-NodeText $att
            $inner = @($att.children | Where-Object { $_ -and $_.kind -ne 'dir' })
            if ($inner.Count) { $chain += "   $($Sym.ARROW) contains: " + (($inner | Select-Object -First 6 | ForEach-Object { [string]$_.name }) -join ', ') + $(if ($inner.Count -gt 6) { ', ...' }) }
            [void](Add-Row $lvSummary @(("   " + $(if ($w) { $Sev[$w].Label } else { 'attachment' })), $chain) $w)
        }
    }
    if ($r.other) { [void](Add-Row $lvSummary @('Archive contents', ((@($r.other.children) | Where-Object { $_ } | ForEach-Object { [string]$_.name }) -join ', '))) }
    [void](Add-Row $lvSummary @('Input SHA256', [string]$inp.hashes.sha256))
    $lvSummary.Groups.Clear()
    foreach ($entry in $lvSummary.Items) {
        $section = switch -Regex ($entry.Text) {
            '^(ERROR|Package|Input)' { 'Package and coverage'; break }
            '^(From|Reply-To|To|Subject|Date|---)' { 'Message identity'; break }
            '^(Attachments|Archive| )' { 'Attachments'; break }
            default { 'Sender and message checks' }
        }
        if (-not $lvSummary.Groups[$section]) { [void]$lvSummary.Groups.Add($section,$section) }
        $entry.Group = $lvSummary.Groups[$section]
    }
    $lvSummary.EndUpdate()
    if ($r.complete -eq $false) {
        $coverage = Add-Row $lvSummary @('Coverage','Incomplete review. Select an error above for the full detail.') 'medium'
        $coverage.Group = $lvSummary.Groups['Package and coverage']
    }

    # ---- findings
    $lvFindings.BeginUpdate(); $lvFindings.Items.Clear()
    $fs = @($r.findings | Where-Object { $_ })
    $lvFindings.Groups.Clear()
    foreach ($severity in 'high','medium','low','info') {
        $rows = @($fs | Where-Object severity -eq $severity)
        if (-not $rows.Count) { continue }
        $group = $lvFindings.Groups.Add($severity, ("{0} ({1})" -f $Sev[$severity].Label, $rows.Count))
        foreach ($f in $rows) {
            $it = Add-Row $lvFindings @([string]$f.title, $Sev[$severity].Label, [string]$f.where) $severity
            $it.Tag = $f; $it.Group = $group; $it.ToolTipText = [string]$f.where
        }
    }
    if (-not $fs.Count) { [void](Add-Row $lvFindings @('', 'No findings. This is not a safe verdict.', '', '')) }
    $lvFindings.EndUpdate()
    if ($lvFindings.Items.Count) { $lvFindings.Items[0].Selected = $true }
    Show-FindingDetail
    $tFindings.Text = "Findings ($($fs.Count))"

    # ---- attachment tree
    $tree.BeginUpdate(); $tree.Nodes.Clear()
    foreach ($m in @($r.messages)) { if ($m) { $tn = Add-TreeNode $tree.Nodes $m; $tn.ExpandAll() } }
    if ($r.other) { $tn = Add-TreeNode $tree.Nodes $r.other; $tn.ExpandAll() }
    $tree.EndUpdate()
    if ($tree.Nodes.Count) { $tree.SelectedNode = $tree.Nodes[0] }
    $attCount = 0; foreach ($m in @($r.messages)) { if ($m) { $attCount += [int]$m.attachment_count } }
    $tAttach.Text = "Attachments ($attCount)"

    # ---- links
    $lvLinks.BeginUpdate(); $lvLinks.Items.Clear()
    $us = @($r.urls | Where-Object { $_ })
    foreach ($u in $us) { $it = Add-Row $lvLinks @($Sev[$u.severity].Label, [string]$u.defanged, ((@($u.flags) | Where-Object { $_ }) -join '; '), ((@($u.sources) | Where-Object { $_ }) -join '; ')) $(if ($u.severity -ne 'info') { $u.severity }); $it.ToolTipText = [string]$u.defanged; $it.Tag = $u }
    $lvLinks.EndUpdate()
    $urlDetail.Text = 'No URLs found.'
    if ($lvLinks.Items.Count) { $lvLinks.Items[0].Selected = $true }
    Fit-Columns $lvLinks @(70, 300, 260, 200) @(100, 760, 560, 420)
    $tLinks.Text = "URLS ($($us.Count))"

    # ---- headers
    $lvHeaders.BeginUpdate(); $lvHeaders.Items.Clear()
    $mi = 0
    foreach ($m in @($r.messages)) {
        if (-not $m) { continue }
        $mi++
        [void](Add-Row $lvHeaders @("--- Email $mi", [string]$m.where) $null $true)
        if ($m.auth) { foreach ($p in $m.auth.PSObject.Properties) { [void](Add-Row $lvHeaders @("auth: $($p.Name)", [string]$p.Value) $(if ($p.Value -in 'fail', 'softfail') { 'medium' })) } }
        if ($m.eop) { foreach ($p in $m.eop.PSObject.Properties) { [void](Add-Row $lvHeaders @("EOP: $($p.Name)", [string]$p.Value)) } }
        if ($m.eop_sfv) { [void](Add-Row $lvHeaders @('EOP: SFV meaning', [string]$m.eop_sfv)) }
        foreach ($p in $m.headers.PSObject.Properties) { [void](Add-Row $lvHeaders @($p.Name, [string]$p.Value)) }
        $hop = 0
        foreach ($rcv in @($m.received)) { if ($rcv) { $hop++; [void](Add-Row $lvHeaders @("Received hop $hop", ("from $($rcv.from)  by $($rcv.by)  [$($rcv.ip)]"))) } }
    }
    $lvHeaders.Groups.Clear()
    foreach ($entry in $lvHeaders.Items) {
        $section = if ($entry.Text -like 'auth:*') { 'Authentication results' } elseif ($entry.Text -like 'EOP:*') { 'Microsoft checks' } else { 'Message headers and routing' }
        if (-not $lvHeaders.Groups[$section]) { [void]$lvHeaders.Groups.Add($section,$section) }
        $entry.Group = $lvHeaders.Groups[$section]
    }
    $lvHeaders.EndUpdate()
    if ($lvHeaders.Items.Count -gt 1) { $lvHeaders.Items[1].Selected = $true }
    if ($lvSummary.Items.Count) { $lvSummary.Items[0].Selected = $true }

    # ---- message body preview
    $message = $r.messages | Select-Object -First 1
    $bodyNote.Text = (@($message.headers.From, $message.headers.Date) | Where-Object { $_ }) -join '   |   '
    $bodySubject.Text = if ($message.headers.Subject) { [string]$message.headers.Subject } else { '(No subject)' }
    $excerpt = if ($message -and $message.PSObject.Properties['body_excerpt']) {
        [string]$message.body_excerpt
    } else {
        # Older reports escaped the CR in CRLF. Keep other literal escapes visible.
        [string]$message.body_preview -replace '\\u000d(?=\r?\n)', ''
    }
    $bodyText.Text = if ($excerpt) { $excerpt -replace '\r\n|\r|\n', [Environment]::NewLine } else { 'No readable message body was available.' }
    $bodyText.Select(0,0)
    $bSave.Enabled = $true
    $tabs.SelectedTab = $tDecision
    Fit-TabPadding
    Set-ResultsMode 'Result'
    Update-ReviewStepper
}

# ================================================================= analysis run (asynchronous)
# Continue (step 2) needs a password in the box and no analysis running.
function Update-ContinueState { $bContinue.Enabled = (-not $script:IsBusy) -and $script:PasswordState -ne 'checking' -and ($pwdBox.Text.Length -gt 0) }
# Analyze needs a password that passed the check (still in the box), or a file that needs none. Never a refused one.
function Sync-AnalyzeState {
    $ready = $script:PasswordState -in 'none', 'open' -or ($script:PasswordState -in 'ok', 'deferred' -and $pwdBox.Text.Length -gt 0)
    $bAnalyze.Enabled = -not $script:IsBusy -and $ready -and -not ($envProblems.Count -and -not $AllowHost)
}
function Set-Busy([bool]$busy) {
    $script:IsBusy = $busy
    Update-ContinueState
    Sync-AnalyzeState
    $bBrowse.Enabled = -not $busy; $bRefresh.Enabled = -not $busy; $fileList.Enabled = -not $busy
    $bPackageOK.Enabled = -not $busy -and $fileList.SelectedItems.Count -gt 0
    $bClear.Enabled = -not $busy   # a new review would wipe the screen under a running analysis
    $bAnalyze.Text = if ($busy) { 'Analyzing...' } else { 'Analyze' }
    Update-ReviewStepper
}

# Maps the analyzer's progress text to a stage of the tracker. Index -1 means "not a known stage": the Label is then the text itself.
function ConvertTo-AnalysisStage([string]$text) {
    $t = if ($null -eq $text) { '' } else { $text.Trim() }
    $index = -1; $label = if ($t) { $t } else { 'Starting offline analysis...' }
    if ($t -match '^Reading input file') { $index = 0; $label = 'Reading file' }
    elseif ($t -match '^(Parsing message|Opening quarantine package)') { $index = 1; $label = 'Opening package' }
    elseif ($t -match '^(Analysing message|Inspecting archive)') { $index = 2; $label = $t }
    elseif ($t -match '^Building report') { $index = 3; $label = 'Building report' }
    elseif ($t -match '^Done') { $index = 4; $label = 'Done' }
    [pscustomobject]@{ Index = $index; Label = $label }
}

# The four tracker rows: rows below the Index are Done, the row at the Index is Working, the rest are Pending. Index 4 (Done) completes all rows.
$script:StageDefaultNames = @('Reading file', 'Opening package', 'Analysing message', 'Building report')
$script:StageKey = ''
function Set-StageTracker([int]$index, [string]$label = '') {
    $key = "$index|$label"
    if ($key -eq $script:StageKey) { return }
    $script:StageKey = $key
    for ($i = 0; $i -lt $script:StageRows.Count; $i++) {
        $row = $script:StageRows[$i]
        $state = if ($i -lt $index) { 'Done' } elseif ($i -eq $index) { 'Working' } else { 'Pending' }
        Set-QraBadgeState $row.Badge $state
        $row.Label.ForeColor = if ($state -eq 'Pending') { $C.TextMuted } else { $C.Text }
        $row.Label.Text = if ($i -eq 2 -and $index -eq 2 -and $label) { $label -replace '\.+$', '' } else { $script:StageDefaultNames[$i] }
    }
}
function Reset-StageTracker {
    $script:StageKey = ''
    Set-StageTracker -1
    $elapsedLbl.Text = '0 s'
}
function Set-WorkingStageWarning {
    # The row that was still working did not finish (cancelled, timed out or no report).
    foreach ($row in $script:StageRows) {
        if ($row.Badge.GetType().FullName -eq 'QraUi.StepBadge' -and $row.Badge.State -eq 'Working') { Set-QraBadgeState $row.Badge 'Warning' }
    }
}

# ---- results area modes: Empty (prompt), Analysing (large spinner + stage), Result (the tabs)
$script:ResultsMode = 'Empty'
$script:StageUiReady = $false
function Initialize-ResultsStage {
    # Created after scaling, so sizes and fonts here use S() and the real fonts.
    $script:stIcon = New-Object System.Windows.Forms.Label
    $script:stIcon.AutoSize = $false; $script:stIcon.TextAlign = 'MiddleCenter'; $script:stIcon.Font = Get-IconFont 48
    $script:stIcon.ForeColor = $C.TextMuted; $script:stIcon.Text = $QraGlyph.Shield; $script:stIcon.AccessibleName = 'Shield'
    $script:stText = New-Object System.Windows.Forms.Label
    $script:stText.AutoSize = $false; $script:stText.TextAlign = 'MiddleCenter'; $script:stText.Font = New-Font 12
    $script:stText.ForeColor = $C.TextMuted; $script:stText.Text = 'Choose a package and click OK.'
    $script:stSpin = New-QraSpinner 56   # the factory takes the unscaled diameter (it scales the stroke itself)
    $script:stSpin.Size = New-Object System.Drawing.Size((S 56), (S 56))   # created after scaling, so the size goes through S()
    if (-not $script:UiNative) { $script:stSpin.Font = New-Font 28 'Bold' }   # the fallback spinner is three dots: make them readable at this size
    $script:stStage = New-Object System.Windows.Forms.Label
    $script:stStage.AutoSize = $false; $script:stStage.TextAlign = 'MiddleCenter'; $script:stStage.Font = New-Font 12 'Bold'
    $script:stStage.ForeColor = $C.Text; $script:stStage.Text = 'Starting offline analysis...'
    $script:stSub = New-Object System.Windows.Forms.Label
    $script:stSub.AutoSize = $false; $script:stSub.TextAlign = 'MiddleCenter'
    $script:stSub.ForeColor = $C.TextMuted; $script:stSub.Text = 'Offline analysis. Nothing is opened, rendered or executed.'
    $resultsStage.Controls.AddRange(@($script:stIcon, $script:stText, $script:stSpin, $script:stStage, $script:stSub))
    $script:StageUiReady = $true
}
function Update-StageLayout {
    if (-not $script:StageUiReady) { return }
    $w = $resultsStage.ClientSize.Width; $h = $resultsStage.ClientSize.Height
    $gap = S 12
    $tw = [Math]::Max((S 100), [Math]::Min((S 620), $w - (S 40)))
    if ($script:ResultsMode -eq 'Analysing') {
        $items = @(@{ C = $script:stSpin; W = $script:stSpin.Width; H = $script:stSpin.Height },
                   @{ C = $script:stStage; W = $tw; H = (Measure-Wrapped $script:stStage.Text $script:stStage.Font $tw) + (S 6) },
                   @{ C = $script:stSub; W = $tw; H = (Measure-Wrapped $script:stSub.Text $script:stSub.Font $tw) + (S 4) })
    } else {
        $items = @(@{ C = $script:stIcon; W = $tw; H = $script:stIcon.Font.Height + (S 8) },
                   @{ C = $script:stText; W = $tw; H = (Measure-Wrapped $script:stText.Text $script:stText.Font $tw) + (S 6) })
    }
    $finished = $script:nextPanel -and $script:nextPanel.Parent -eq $resultsStage
    $script:stText.Visible = $script:ResultsMode -eq 'Empty' -and -not $finished
    if ($finished) {
        Set-WrapIn $script:nextPanel $tw
        $size = $script:nextPanel.PreferredSize
        $items = @($items[0], @{ C = $script:nextPanel; W = $size.Width; H = $size.Height })
    }
    $total = $gap * ($items.Count - 1)
    foreach ($it in $items) { $total += $it.H }
    $y = [Math]::Max((S 16), [int](($h - $total) / 2) - (S 24))
    foreach ($it in $items) {
        $it.C.SetBounds([int](($w - $it.W) / 2), $y, $it.W, $it.H)
        $y += $it.H + $gap
    }
}
# The empty-state prompt follows the selection: with a package chosen the next thing to do is the password.
function Get-EmptyPrompt([bool]$HasSelection) {
    if ($HasSelection) { return 'Enter the download password, then click Continue.' }
    return 'Choose a package and click OK.'
}
function Set-ResultsMode([ValidateSet('Empty', 'Analysing', 'Result')][string]$mode) {
    $script:ResultsMode = $mode
    $isResult = ($mode -eq 'Result')
    $tabs.Visible = $isResult
    $resultsStage.Visible = -not $isResult
    $contextBar.Visible = $isResult -and $tabs.SelectedTab -ne $tDecision
    $verdictHost.Visible = $isResult -and $tabs.SelectedTab -eq $tDecision
    if ($script:StageUiReady) {
        $script:stIcon.Visible = ($mode -eq 'Empty'); $script:stText.Visible = ($mode -eq 'Empty')
        if ($mode -eq 'Empty') { $script:stText.Text = Get-EmptyPrompt ([bool]$script:ConfirmedPackage) }
        $script:stSpin.Visible = ($mode -eq 'Analysing'); $script:stStage.Visible = ($mode -eq 'Analysing'); $script:stSub.Visible = ($mode -eq 'Analysing')
        Set-QraSpinner $script:stSpin ($mode -eq 'Analysing') $script:stStage.Text
        Update-StageLayout
    }
}
# The big spinner shows the current stage and announces changes to screen readers (no focus change).
function Set-AnalysisStageText([string]$text) {
    if ($script:stStage.Text -eq $text) { return }
    $script:stStage.Text = $text
    Set-QraSpinner $script:stSpin ($script:ResultsMode -eq 'Analysing') $text
    Update-StageLayout
}

# Verdict count pills (High / Medium / Low / Risky links), created after scaling.
$script:VerdictPills = $null
function Initialize-VerdictPills {
    $flow = New-Object System.Windows.Forms.FlowLayoutPanel
    $flow.AutoSize = $true; $flow.AutoSizeMode = 'GrowAndShrink'; $flow.WrapContents = $false; $flow.FlowDirection = 'LeftToRight'
    $flow.BackColor = $verdict.BackColor; $flow.Margin = (SPad 0 0 0 0); $flow.Visible = $false
    foreach ($name in @('High', 'Medium', 'Low', 'Risky links')) {
        $pl = New-QraPill 'INFO' $name
        $pl.Font = New-Font 9.5 'Bold'
        $pl.Margin = (SPad 0 0 8 0); $pl.Tag = $name
        if (-not $script:UiNative) { $pl.BackColor = $C.Card; $pl.Padding = (SPad 8 2 8 2) }
        $flow.Controls.Add($pl)
    }
    $verdict.Controls.Add($flow)
    $script:VerdictPills = $flow
}
function Set-VerdictPills($asm) {
    if (-not $script:VerdictPills) { return }
    if (-not $asm) { $script:VerdictPills.Visible = $false; Update-HeaderLayout; return }
    $cnt = $asm.counts
    $vals = @([int]$cnt.high, [int]$cnt.medium, [int]$cnt.low, [int]$asm.suspicious_links)
    $kinds = @('FAIL', 'WARN', 'INFO', 'WARN')
    $i = 0
    foreach ($pl in @($script:VerdictPills.Controls)) {
        Set-QraPill $pl $(if ($vals[$i] -gt 0) { $kinds[$i] } else { 'INFO' }) ("$($pl.Tag) $($vals[$i])")
        Set-Access $pl ("$($pl.Tag): $($vals[$i])")
        $i++
    }
    $script:VerdictPills.Visible = $true
    Update-HeaderLayout
}

# Stops a running analysis (Cancel button, the 10-minute limit, closing the window). Safe to call when nothing is running.
function Stop-Analysis([string]$reason) {
    $run = $script:Run
    if (-not $run) { return }
    $script:Run = $null
    try { if (-not $run.Proc.HasExited) { $run.Proc.Kill() } } catch { $null = $_ } # process may have already exited
    if ($run.QueueInput) { $run.QueueInput.Dispose() }
    if ($InboxQueue) { Sync-ReviewQueueStatus '' 'Waiting' }
    $runTimer.Stop()
    $script:PwdUsed = $false   # the password box was cleared when the run started: the step asks for it again
    Show-PasswordState ''
    Set-Busy $false
    Set-WorkingStageWarning
    $status.Text = $reason; $status.ForeColor = $C.Danger
    Set-ResultsMode 'Empty'
    try { $leftCard.ScrollControlIntoView($status) } catch { $null = $_ } # best-effort scroll
}

function ConvertTo-JsonString([string]$s) {
    if ($null -eq $s) { return '""' }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    foreach ($ch in $s.ToCharArray()) {
        $code = [int]$ch
        if ($ch -eq '"') { [void]$sb.Append('\"') }
        elseif ($ch -eq '\') { [void]$sb.Append('\\') }
        elseif ($code -lt 32 -or $code -gt 126) { [void]$sb.Append(('\u{0:x4}' -f $code)) }
        else { [void]$sb.Append($ch) }
    }
    [void]$sb.Append('"')
    return $sb.ToString()
}

# One lock and hash check for the password check and the analysis. A queued file must still match the queue.
function Open-ReviewInput([string]$path) {
    $expected = if ($InboxQueue) { $script:ConfirmedPackage.Name }
    if ($expected) {
        $file = Get-QraQueueFile $Incoming @{ file_name = [IO.Path]::GetFileName($path); sha256 = $expected }
        if (-not $file -or $file.FullName -ne $path) { throw 'Queued file unavailable.' }
    }
    $stream = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        $hash = (Get-FileHash -InputStream $stream -Algorithm SHA256 -ErrorAction Stop).Hash
        if ($expected -and $hash -ne $expected) { throw 'Queued file changed.' }
    } catch { $stream.Dispose(); throw }
    @{ Stream = $stream; Hash = $hash; Expected = $expected }
}

# Starts the analyzer with the secrets on stdin (never an argument or a file). Throws when it cannot start.
function Open-QraBackend([string]$arguments, [string]$secret) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $PythonExe
    $psi.Arguments = $arguments
    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8; $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    try {
        # The redirected writer can emit its encoding preamble before the raw byte write.
        $savedInputEncoding = $null
        try {
            if ($psi.PSObject.Properties['StandardInputEncoding']) {
                $psi.StandardInputEncoding = [System.Text.UTF8Encoding]::new($false)
            } elseif ([Console]::InputEncoding.GetPreamble().Length) {
                # Framework uses the console encoding when it creates the stdin writer.
                $savedInputEncoding = [Console]::InputEncoding
                [Console]::InputEncoding = [System.Text.UTF8Encoding]::new($false)
            }
            $started = $proc.Start()
        } finally {
            if ($savedInputEncoding) { [Console]::InputEncoding = $savedInputEncoding }
        }
        if (-not $started) { throw 'Python did not start.' }
        $outTask = $proc.StandardOutput.ReadToEndAsync()
        $errTask = $proc.StandardError.ReadToEndAsync()
        $bytes = [System.Text.Encoding]::ASCII.GetBytes($secret + "`n")
        $proc.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
        $proc.StandardInput.BaseStream.Flush()
        $proc.StandardInput.Close()
    } catch {
        try { if (-not $proc.HasExited) { $proc.Kill() } } catch { $null = $_ }
        $proc.Dispose()
        throw
    }
    @{ Proc = $proc; Out = $outTask; Err = $errTask }
}

function ConvertTo-ArgumentText([string]$value) { '"' + ($value -replace '(\\*)"', '$1$1\"' -replace '(\\+)$', '$1$1') + '"' }

# ================================================================= password check (step 2)
function Show-PasswordState([string]$state, [string]$message = '', [switch]$Warn) {
    $script:PasswordState = $state
    $pwdMsg.Text = if ($Warn) { "$($Sym.WARN) $message" } else { $message }
    $pwdMsg.ForeColor = if ($Warn) { $C.Warning } else { $C.TextMuted }
    if ($state -eq 'wrong') { $script:OfferSkip = $true } elseif ($state -in 'ok', 'none') { $script:OfferSkip = $false }
    Update-ContinueState
    Sync-AnalyzeState
}
# Changes the box without counting as typing.
function Write-PasswordText([string]$value) {
    $script:SettingPassword = $true
    try { $pwdBox.Text = $value } finally { $script:SettingPassword = $false }
}
function Close-PasswordCheck {
    $check = $script:Check
    if (-not $check) { return }
    $script:Check = $null
    $checkTimer.Stop()
    try { if (-not $check.Proc.HasExited) { $check.Proc.Kill() } } catch { $null = $_ } # process may have already exited
    $check.Lock.Dispose(); $check.Proc.Dispose()
    if ($script:PasswordState -eq 'checking') { Show-PasswordState '' }
}
function Clear-PasswordCheck {
    Close-PasswordCheck
    $script:CheckedFile = $null
    Show-PasswordState ''
}
function Test-CheckedFileChanged {
    $checked = $script:CheckedFile
    if (-not $checked) { return $false }
    $file = Get-Item -LiteralPath $checked.Path -ErrorAction SilentlyContinue
    return (-not $file -or ('{0}|{1}' -f $file.Length, $file.LastWriteTimeUtc.Ticks) -ne $checked.Sig)
}
function Invoke-PasswordCheck {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', 'password', Justification = 'Read from the password box and sent on standard input only; a SecureString would be unwrapped at once.')]
    param([string]$password, [switch]$Carried)
    Close-PasswordCheck
    if (-not $script:ConfirmedPackage) { return }
    $path = [string]$script:ConfirmedPackage.Tag
    if ($path -like '*.eml') { Complete-CheckResult 'not_needed' $password; return }
    # Never read a package outside the Sandbox, and leave a missing runtime for Analyze to report.
    if (-not (Test-Path -LiteralPath $PythonExe) -or -not ($EnvStatus.Sandbox -or $AllowHost)) { Complete-CheckResult 'cannot_check' $password -Carried:$Carried; return }
    $lock = $null
    try {
        $lock = Open-ReviewInput $path
        $file = Get-Item -LiteralPath $path -ErrorAction Stop
        $arguments = '-I -B -X utf8 ' + (ConvertTo-ArgumentText $Backend) + ' --input ' + (ConvertTo-ArgumentText $path) + ' --check-password --secrets-stdin'
        $run = Open-QraBackend $arguments ('{"zip_password":' + (ConvertTo-JsonString $password) + ',"attachment_passwords":[]}')
    } catch {
        if ($lock) { $lock.Stream.Dispose() }
        Show-PasswordState '' 'The file changed or cannot be read. Refresh and try again.' -Warn
        Update-ReviewStepper -Keep
        return
    }
    $script:CheckedFile = @{ Path = $path; Hash = $lock.Hash; Sig = '{0}|{1}' -f $file.Length, $file.LastWriteTimeUtc.Ticks }
    $script:Check = @{ Proc = $run.Proc; Out = $run.Out; Lock = $lock.Stream; Path = $path; Hash = $lock.Hash; Password = $password; Carried = [bool]$Carried; Started = Get-Date }
    Show-PasswordState 'checking' $(if ($password) { 'Checking the password...' } else { 'Checking the file...' })
    Update-ReviewStepper -Keep
    $checkTimer.Start()
}
function Complete-PasswordCheck($check) {
    if (-not $check -or -not [object]::ReferenceEquals($check, $script:Check)) { return }   # a late result never applies
    if (-not $check.Proc.HasExited) {
        if (((Get-Date) - $check.Started).TotalSeconds -lt 120) { return }
        try { $check.Proc.Kill() } catch { $null = $_ }
    }
    $script:Check = $null
    $checkTimer.Stop()
    $answer = ''
    try { $answer = ([string]$check.Out.Result).Trim() } catch { $null = $_ } # killed or faulted: cannot check
    $check.Lock.Dispose(); $check.Proc.Dispose()
    $same = $false
    try { $same = (Get-FileHash -LiteralPath $check.Path -Algorithm SHA256 -ErrorAction Stop).Hash -eq $check.Hash } catch { $null = $_ }
    if (-not $same) {
        $script:CheckedFile = $null
        Show-PasswordState '' 'The file changed during the check. Check it again.' -Warn
        Update-ReviewStepper -Keep
        return
    }
    if ($answer -cnotin 'ok', 'wrong', 'not_needed') { $answer = 'cannot_check' }
    Complete-CheckResult $answer $check.Password -Carried:$check.Carried
}
function Complete-CheckResult {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', 'password', Justification = 'Read from the password box and sent on standard input only; a SecureString would be unwrapped at once.')]
    param([string]$answer, [string]$password, [switch]$Carried)
    switch ($answer) {
        'not_needed' { Write-PasswordText ''; Show-PasswordState 'none' 'No password needed' }
        'ok' {
            if ($InboxQueue -and $script:ReviewQueueActive) { $script:ProvenPassword = $password }
            Show-PasswordState 'ok' 'Password checked'
        }
        'wrong' {
            if (-not $password) { Show-PasswordState 'needed' }
            elseif ($Carried) { Write-PasswordText ''; Show-PasswordState 'needed' 'Enter the password for this file.' }
            else { Write-PasswordText ''; Show-PasswordState 'wrong' 'Wrong password for this file.' -Warn }
        }
        default { if ($password) { Show-PasswordState 'deferred' 'Checked during analysis' } else { Show-PasswordState 'open' } }
    }
    if ($script:PasswordState -in 'ok', 'none', 'deferred' -and $script:Expanded -eq 2) {
        Update-ReviewStepper
        if ($script:ResultsMode -eq 'Empty') { $script:stText.Text = 'Click Analyze.'; Update-StageLayout }
        if (-not $status.Text.StartsWith('Analysis')) { $status.Text = 'Click Analyze.'; $status.ForeColor = $C.TextMuted }
        Set-ReviewStepFocus $script:Expanded
        if ($script:Expanded -eq 3 -and $bAnalyze.Enabled) { [void]$bAnalyze.Select() }
    } else {
        Update-ReviewStepper -Keep
        if ($script:Expanded -eq 2) { Set-ReviewStepFocus 2 }
    }
}

# ================================================================= next message (queue mode only)
function Get-QueueRemaining {
    foreach ($entry in $script:ReviewQueue) {
        if ($script:CompletedQueueHashes.ContainsKey($entry.sha256) -or $script:SkippedHashes.ContainsKey($entry.sha256)) { continue }
        if (Get-QraQueueFile $Incoming $entry) { $entry }
    }
}
function Initialize-NextPanel {
    # Created after scaling, like the results stage.
    $script:nextPanel = New-Object System.Windows.Forms.FlowLayoutPanel
    $script:nextPanel.FlowDirection = 'TopDown'; $script:nextPanel.WrapContents = $false; $script:nextPanel.AutoSize = $true; $script:nextPanel.AutoSizeMode = 'GrowAndShrink'
    $script:nextPanel.Visible = $false; $script:nextPanel.Margin = (SPad 0 4 0 12)
    foreach ($name in 'nextTitle', 'nextDetail', 'nextName') {
        $label = New-Object System.Windows.Forms.Label
        $label.AutoSize = $true; $label.UseMnemonic = $false; $label.Tag = 'wrap'; $label.ForeColor = $C.Text; $label.Margin = (SPad 0 3 0 3)
        $script:nextPanel.Controls.Add($label)
        Set-Variable -Name $name -Scope Script -Value $label
    }
    $script:nextTitle.Font = New-Font 13 'Bold'; $script:nextName.Font = New-Font 10.5 'Bold'
    $script:bNext = New-QraButton 'Next message' 'Primary' $QraGlyph.Play
    $script:bNext.Size = New-Object System.Drawing.Size((S 180), (S 36)); $script:bNext.Margin = (SPad 0 8 0 0)
    $script:bNext.Add_Click({ Open-NextQueueFile })
    $script:nextPanel.Controls.Add($script:bNext)
    Set-Access $script:bNext 'Next message' 'Opens the next undecided file in queue order.'
}
# Shown after a saved decision (inside the Decision tab) or when nothing is left after a skip (in the empty results area).
function Show-NextPanel {
    if (-not $script:nextPanel) { return }
    if (-not $script:NextShown -or -not $script:ReviewQueueActive) {
        $script:nextPanel.Visible = $false
        if ($script:nextPanel.Parent) { $script:nextPanel.Parent.Controls.Remove($script:nextPanel); Update-StageLayout }
        return
    }
    $left = @(Get-QueueRemaining)
    $reviewed = $script:CompletedQueueHashes.Count
    $skipped = @($script:SkippedHashes.Keys | Where-Object { -not $script:CompletedQueueHashes.ContainsKey($_) }).Count
    $script:nextTitle.Text = if ($script:RecordedDecision) { "$($Sym.OK)  Decision recorded" } else { 'Review finished' }
    if ($left.Count) {
        $script:nextName.Text = 'Next: ' + (Format-QraMessageText $left[0].file_name)
        $script:nextDetail.Text = if ($left.Count -eq 1) { '1 message left' } else { "$($left.Count) messages left" }
    } else {
        $script:nextName.Text = ''
        $total = $reviewed + $skipped
        $counts = "$reviewed of $total " + $(if ($total -eq 1) { 'message' } else { 'messages' }) + ' reviewed.'
        if ($skipped) { $counts += " $skipped skipped." }
        $script:nextDetail.Text = "$counts`r`nClose the Sandbox or add more in the inbox."
    }
    $parent = if ($script:Result) { $decPanel } else { $resultsStage }
    if ($script:nextPanel.Parent -ne $parent) { $parent.Controls.Add($script:nextPanel) }
    $script:nextPanel.Visible = $true
    $script:nextName.Visible = [bool]$left.Count
    $script:bNext.Visible = [bool]$left.Count
    Sync-NextEmphasis
    if ($script:Result) {
        $decPanel.Controls.SetChildIndex($script:nextPanel, 0)
        foreach ($other in $decPanel.Controls) { if ($other -is [System.Windows.Forms.Button]) { Show-ButtonEmphasis $other $false } }
        Set-DecWidths
    } else { Update-StageLayout }
}
# The values the analyst can change that are saved in the record.
function Get-RecordInput {
    $answers = @(foreach ($row in $script:CheckRows) { '{0}={1}{2}' -f $row.Id, [int]$row.Yes.Checked, [int]$row.No.Checked })
    ConvertTo-Json -Compress -InputObject @([string]$decReviewer.Text, [string]$decChoice.SelectedItem, [string]$decNote.Text, $answers)
}
# Changing any of them after recording makes Record decision the primary action until it is saved.
function Sync-NextEmphasis {
    if (-not $script:NextShown -or -not $script:nextPanel) { return }
    $dirty = [bool]$script:RecordedDecision -and (Get-RecordInput) -cne $script:RecordedInput
    Set-RecordEmphasis $dirty
    Show-ButtonEmphasis $script:bNext (-not $dirty)
}
# Clears the current review and opens the next undecided file, without going back to the file list.
function Open-NextQueueFile {
    if ($script:IsBusy) { return }
    Clear-PasswordCheck
    $script:ConfirmedPackage = $null
    Clear-Results
    Write-PasswordText ''; $attPwd.Clear(); $showPwd.Checked = $false
    $script:OfferSkip = $false
    Refresh-Files $null
    $left = @(Get-QueueRemaining)
    $item = if ($left.Count) { $fileList.Items | Where-Object { $_.Name -eq $left[0].sha256 } | Select-Object -First 1 }
    if (-not $item) {
        $script:Expanded = 1
        $script:NextShown = $true
        Update-ReviewStepper -Keep
        $status.Text = ''
        Show-NextPanel
        return
    }
    $item.Selected = $true
    Confirm-Package $item
    if ($script:ProvenPassword -and $item.Tag -like '*.zip') {
        Write-PasswordText $script:ProvenPassword
        Invoke-PasswordCheck $script:ProvenPassword -Carried
    } else { Invoke-PasswordCheck '' }
}
function Skip-CurrentFile {
    if ($script:IsBusy -or -not $script:ConfirmedPackage.Name) { return }
    $script:SkippedHashes[$script:ConfirmedPackage.Name] = $true
    Open-NextQueueFile
}
# Step 1 -> step 2 for a chosen list item.
function Confirm-Package($choice) {
    $script:ConfirmedPackage = $choice
    $script:Expanded = 2
    Update-ReviewStepper -Keep
    if ($script:ResultsMode -eq 'Empty') { Set-ResultsMode 'Empty' }
    $status.Text = 'Enter the download password, then click Continue.'; $status.ForeColor = $C.TextMuted
    Set-ReviewStepFocus 2
}

function Start-Analysis {
    if ($script:Run -or -not $bAnalyze.Enabled) { return }   # Enter in the password box must not bypass a disabled Analyze button
    if (-not (Test-Path -LiteralPath $PythonExe)) {
        [System.Windows.Forms.MessageBox]::Show("The analysis runtime is missing:`r`n$PythonExe`r`n`r`nClose this Sandbox, open Start-Here.cmd on the host and click 'Download' next to 'Analysis runtime'.", 'Setup incomplete', 'OK', 'Warning') | Out-Null
        return
    }
    if (-not $EnvStatus.Sandbox -and -not $AllowHost) {
        [System.Windows.Forms.MessageBox]::Show('For safety, analysis only runs inside Windows Sandbox. Use Start-Here.cmd on the host to launch it.', 'Not in Sandbox', 'OK', 'Warning') | Out-Null
        return
    }
    $path = if ($script:ConfirmedPackage) { [string]$script:ConfirmedPackage.Tag }
    if (-not $path -or -not (Test-Path -LiteralPath $path -PathType Leaf)) {
        [System.Windows.Forms.MessageBox]::Show('Select a .zip or .eml file first (step 1).', 'Nothing selected', 'OK', 'Information') | Out-Null
        return
    }
    if ([System.IO.Path]::GetExtension($path).ToLowerInvariant() -notin '.zip', '.eml') {
        [System.Windows.Forms.MessageBox]::Show('Only .zip and .eml files are accepted.', 'Unsupported file', 'OK', 'Warning') | Out-Null
        return
    }
    if ($path.ToLowerInvariant().EndsWith('.zip') -and -not $pwdBox.Text -and $script:PasswordState -ne 'none') {
        $ans = [System.Windows.Forms.MessageBox]::Show("No download password entered.`r`n`r`nDefender quarantine downloads are always password-protected. Continue without a password? (Only for ZIPs that are not Defender downloads.)", 'Password missing', 'YesNo', 'Question')
        if ($ans -ne 'Yes') { $pwdBox.Focus(); return }
    }
    Close-PasswordCheck
    Clear-Results
    foreach ($f in @($script:LastJson, $script:LastText, $script:ProgressFile)) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }

    $attList = @($attPwd.Lines | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $secret = '{"zip_password":' + (ConvertTo-JsonString $pwdBox.Text) + ',"attachment_passwords":[' + (($attList | ForEach-Object { ConvertTo-JsonString $_ }) -join ',') + ']}'
    $arguments = '-I -B -X utf8 ' + (ConvertTo-ArgumentText $Backend) + ' --input ' + (ConvertTo-ArgumentText $path) + ' --secrets-stdin --json-out ' + (ConvertTo-ArgumentText $script:LastJson) + ' --text-out ' + (ConvertTo-ArgumentText $script:LastText) + ' --progress-file ' + (ConvertTo-ArgumentText $script:ProgressFile) + $(if (Test-Path -LiteralPath $ConfigFile) { ' --config ' + (ConvertTo-ArgumentText $ConfigFile) } else { '' })
    $lock = $null
    try {
        $lock = Open-ReviewInput $path
        if ($script:CheckedFile -and $script:CheckedFile.Path -eq $path -and $script:CheckedFile.Hash -ne $lock.Hash) { throw 'Changed since the password check.' }
    } catch {
        if ($lock) { $lock.Stream.Dispose() }
        Clear-PasswordCheck; Update-ReviewStepper
        $status.Text = 'The file changed or cannot be read. Refresh the inbox and add it again, or check the password again.'
        $status.ForeColor = $C.Danger
        return
    }
    $expectedHash = $lock.Expected
    try { $run = Open-QraBackend $arguments $secret }
    catch {
        $lock.Stream.Dispose()
        $status.Text = 'Could not start the analysis: ' + $_.Exception.Message
        return
    } finally { $secret = $null }
    $script:PwdUsed = ($pwdBox.Text.Length -gt 0)
    $script:Run = @{ Proc = $run.Proc; Out = $run.Out; Err = $run.Err; Started = Get-Date; Input = $path; QueueInput = $lock.Stream; Password = $pwdBox.Text }
    Write-PasswordText ''
    if ($expectedHash) { Sync-ReviewQueueStatus $expectedHash 'Analyzing' }
    Set-Busy $true
    $status.Text = 'Starting offline analysis...'; $status.ForeColor = $C.TextMuted
    $script:stStage.Text = ''
    Set-ResultsMode 'Analysing'
    Set-AnalysisStageText 'Starting offline analysis...'
    try { $leftCard.ScrollControlIntoView($status) } catch { $null = $_ }   # keep the stage tracker in view on a short window
    $runTimer.Start()
}

$runTimer = New-Object System.Windows.Forms.Timer
$runTimer.Interval = 300
$runTimer.Add_Tick({
    $run = $script:Run
    if (-not $run) { $runTimer.Stop(); return }
    $elapsed = [int]((Get-Date) - $run.Started).TotalSeconds
    $elapsedLbl.Text = "$elapsed s"
    if (-not $run.Proc.HasExited) {
        $msg = ''
        try { $msg = [System.IO.File]::ReadAllText($script:ProgressFile) } catch { $null = $_ } # progress file may be locked mid-write; retried next tick
        $stage = ConvertTo-AnalysisStage $msg
        Set-StageTracker $stage.Index $stage.Label
        Set-AnalysisStageText $stage.Label
        $status.Text = $stage.Label
        if ($elapsed -gt 600) { Stop-Analysis 'Stopped after 10 minutes. The file is unusually large or complex - keep it quarantined and escalate.' }
        return
    }
    $runTimer.Stop()
    $script:Run = $null
    Set-Busy $false
    $code = $run.Proc.ExitCode
    if ($run.QueueInput) { $run.QueueInput.Dispose() }
    $run.Proc.Dispose()
    $stderr = ''
    try { $stderr = $run.Err.Result } catch { $null = $_ } # stderr task may be faulted/cancelled on abort
    $r = $null
    if (Test-Path -LiteralPath $script:LastJson) {
        try { $r = Get-Content -LiteralPath $script:LastJson -Raw -Encoding UTF8 | ConvertFrom-Json } catch { $stderr += "`r`nCould not read JSON: " + $_.Exception.Message }
    }
    if ($InboxQueue) {
        $readyHash = if ($r -and $r.container.password_status -notin 'wrong','missing') { $script:ConfirmedPackage.Name }
        Sync-ReviewQueueStatus $readyHash 'Ready'
    }
    if ($r) {
        Set-StageTracker 4
        $script:LastElapsed = $elapsed
        # The analysis is the last guard: its answer replaces what the check said.
        switch ([string]$r.container.password_status) {
            'wrong' { Show-PasswordState 'wrong' 'Wrong password for this file.' -Warn }
            'missing' { Show-PasswordState 'needed' 'Password missing - enter it' }
            'ok' {
                if ($InboxQueue -and $script:ReviewQueueActive -and $run.Password) { $script:ProvenPassword = $run.Password }
                Show-PasswordState 'ok' 'Password checked'
            }
        }
        Show-Result $r
        if ($script:Result) {
            $status.Text = if ($code -eq 0) { "Finished in $elapsed s. Review the recommendation on Decision." } else { 'Finished with errors - see the red rows in Summary.' }
            $status.ForeColor = if ($code -eq 0) { $C.TextMuted } else { $C.Danger }
        }
        if ($r.container.password_status -in 'wrong', 'missing') { $pwdBox.Focus() }
    } else {
        $script:PwdUsed = $false
        Set-WorkingStageWarning
        $status.Text = 'The analysis failed to produce a report. Keep the message quarantined.'
        $status.ForeColor = $C.Danger
        Set-ResultsMode 'Empty'
        $script:stText.Text = "Analysis failed (exit code $code). Check the package and password, then analyze again."
        if ($stderr) {
            $detail = ($stderr.Trim() -split '\r?\n')[-1]
            $script:stText.Text += [Environment]::NewLine + $detail.Substring(0,[Math]::Min(240,$detail.Length))
        }
        Update-StageLayout
        Update-ReviewStepper
    }
})

# ================================================================= events
$showPwd.Add_CheckedChanged({ $pwdBox.UseSystemPasswordChar = -not $showPwd.Checked })
$pwdBox.Add_KeyUp({ $script:CapsOn = [System.Windows.Forms.Control]::IsKeyLocked('CapsLock'); Update-LeftLayout })
$pwdBox.Add_Enter({ $script:CapsOn = [System.Windows.Forms.Control]::IsKeyLocked('CapsLock'); Update-LeftLayout })
$pwdBox.Add_TextChanged({
    if ($script:SettingPassword) { return }
    Clear-PasswordCheck   # editing the password cancels a running check and clears its result
    Update-ReviewStepper -Keep
})
$checkTimer = New-Object System.Windows.Forms.Timer
$checkTimer.Interval = 150
$checkTimer.Add_Tick({ Complete-PasswordCheck $script:Check })
$bCheckCancel.Add_Click({ Clear-PasswordCheck; Update-ReviewStepper -Keep; Set-ReviewStepFocus 2 })
$bSkip.Add_Click({ Skip-CurrentFile })
$decChoice.Add_SelectedIndexChanged({ Sync-NextEmphasis })
$decNote.Add_TextChanged({ Sync-NextEmphasis })
$decReviewer.Add_TextChanged({ Sync-NextEmphasis })
$fileList.Add_SelectedIndexChanged({ $bPackageOK.Enabled = -not $script:IsBusy -and $fileList.SelectedItems.Count -gt 0 })
$bPackageOK.Add_Click({
    if ($script:IsBusy -or -not $fileList.SelectedItems.Count) { return }
    $choice = $fileList.SelectedItems[0]
    $same = $script:ConfirmedPackage -and $script:ConfirmedPackage.Tag -eq $choice.Tag
    if (-not $same) {
        if ($script:ConfirmedPackage) { Clear-Results; $attPwd.Clear(); $pwdBox.Clear() }
        if ($script:NextShown) { $script:NextShown = $false; Show-NextPanel }
        Clear-PasswordCheck
        $script:OfferSkip = $false
    }
    Confirm-Package $choice
    if (-not $same -or -not $script:PasswordState) { Invoke-PasswordCheck $pwdBox.Text }
})
# When the keyboard focus leaves a card for something other than a card link (or the user clicks elsewhere), the stepper moves on.
$script:AdvanceTimer = New-Object System.Windows.Forms.Timer
$script:AdvanceTimer.Interval = 120
$script:AdvanceTimer.Add_Tick({
    $script:AdvanceTimer.Stop()
    if ($script:Expanded -eq 1) { return }
    foreach ($entry in $script:StepUi) { if ($entry.Link.Focused) { return } }
    if ($script:StepUi[$script:Expanded - 1].Card.ContainsFocus) { return }
    Update-ReviewStepper
})
foreach ($entry in $script:StepUi) { $entry.Card.Add_Leave({ $script:AdvanceTimer.Stop(); $script:AdvanceTimer.Start() }) }
# Step 2 -> step 3: the password is entered, so the stepper moves on and the Analyze button gets the focus. Nothing is analyzed yet:
# Enter in the box (or Continue) = go to Analyze, Enter on the Analyze button = analyze.
function Complete-PasswordStep {
    if (-not $bContinue.Enabled) { return }
    if ($script:PasswordState -notin 'ok', 'deferred') { Invoke-PasswordCheck $pwdBox.Text; return }
    Update-ReviewStepper
    Set-ReviewStepFocus $script:Expanded
    if ($script:Expanded -eq 3 -and $bAnalyze.Enabled) { [void]$bAnalyze.Select() }   # also makes it the active control when the window is not foreground yet
}
$pwdBox.Add_KeyDown({ param($s, $e) if ($e.KeyCode -eq 'Enter') { $e.SuppressKeyPress = $true; Complete-PasswordStep } })
$bContinue.Add_Click({ Complete-PasswordStep })
$bAnalyze.Add_Click({ Start-Analysis })
$bCancel.Add_Click({ Stop-Analysis 'Analysis cancelled - keep the message quarantined.' })
$bRecord.Add_Click({ Save-DecisionRecord })
$bRefresh.Add_Click({ Refresh-Files $null })

$bBrowse.Add_Click({
    if ($script:ReviewQueueActive) { return }
    $dlg = New-Object System.Windows.Forms.OpenFileDialog
    $dlg.Title = 'Choose the Defender quarantine download (.zip) or a saved .eml'
    $dlg.Filter = 'Quarantine package or email (*.zip;*.eml)|*.zip;*.eml'
    $dlg.InitialDirectory = if (Test-Path -LiteralPath $Incoming) { $Incoming } else { $ReviewRoot }
    if ($dlg.ShowDialog() -eq 'OK') { Refresh-Files $dlg.FileName }
})
$tree.Add_AfterSelect({ param($s, $e)
    Show-NodeDetails $e.Node.Tag
    if ($tabs.SelectedTab -eq $tAttach) {
        $item = Get-ExplanationChoice $e.Node.Tag
        if ($item) { Open-AttachmentExplanation $item $s } else { Close-AttachmentExplanation -SkipFocus }
    }
})
$tree.Add_NodeMouseDoubleClick({ param($s, $e) Open-AttachmentExplanation (Get-ExplanationChoice $e.Node.Tag) $s })
$tree.Add_KeyDown({ param($s, $e)
    if ($e.KeyCode -ne 'Enter' -or -not $s.SelectedNode) { return }
    $item = Get-ExplanationChoice $s.SelectedNode.Tag
    if ($item) { $e.SuppressKeyPress = $true; Open-AttachmentExplanation $item $s }
})
$lvFindings.Add_SelectedIndexChanged({
    if ($lvFindings.Focused -and $lvFindings.SelectedItems.Count -and $tabs.SelectedTab -eq $tFindings) { Close-AttachmentExplanation -SkipFocus }
    Show-FindingDetail
})
$lvFindings.Add_DoubleClick({ param($s, $e)
    if ($s.SelectedItems.Count) { Open-AttachmentExplanation (Get-ExplanationChoice $null $s.SelectedItems[0].Tag.where) $s }
})
$lvFindings.Add_KeyDown({ param($s, $e)
    if ($e.KeyCode -ne 'Enter' -or -not $s.SelectedItems.Count) { return }
    $item = Get-ExplanationChoice $null $s.SelectedItems[0].Tag.where
    if ($item) { $e.SuppressKeyPress = $true; Open-AttachmentExplanation $item $s }
})
$bExplain.Add_Click({ param($s, $e) Open-AttachmentExplanation $explainSelector.SelectedItem $s })
$explainSelector.Add_DoubleClick({ param($s, $e) Open-AttachmentExplanation $s.SelectedItem $s })
$explainSelector.Add_KeyDown({ param($s, $e)
    if ($e.KeyCode -eq 'Enter' -and -not $s.DroppedDown -and $s.SelectedItem) {
        $e.SuppressKeyPress = $true; Open-AttachmentExplanation $s.SelectedItem $s
    }
})
$explainSelector.Add_SelectionChangeCommitted({ param($s, $e)
    if ($script:ExplainOpen) { Open-AttachmentExplanation $s.SelectedItem $s }
})
$bExplainClose.Add_Click({ Close-AttachmentExplanation })
$bExplainCopy.Add_Click({
    try {
        [Windows.Forms.Clipboard]::SetText($script:ExplanationCopy)
        $explainCopyStatus.Text = 'Copied'
    } catch { $explainCopyStatus.Text = 'Clipboard busy. Try again.' }
})
Enable-RowTips $lvFindings
Enable-RowTips $lvLinks
$bClear.Add_Click({ $script:ConfirmedPackage = $null; Clear-Results; Clear-PasswordCheck; $script:OfferSkip = $false; $attPwd.Clear(); $pwdBox.Clear(); $status.Text = ''; Refresh-Files $null })
$bSave.Add_Click({
    if (-not (Test-Path -LiteralPath $script:LastText)) { return }
    $stem = 'QuarantineReview-' + (Get-Date -Format 'yyyyMMdd-HHmmss')
    if ($script:Result -and $script:Result.input.name) { $stem += '-' + (([string]$script:Result.input.name) -replace '[^\w.-]', '_' -replace '\.(zip|eml)$', '') }
    $res = Invoke-SaveTargets {
        param($t)
        Copy-Item -LiteralPath $script:LastText -Destination (Join-Path $t ($stem + '.txt')) -Force -ErrorAction Stop
        Copy-Item -LiteralPath $script:LastJson -Destination (Join-Path $t ($stem + '.json')) -Force -ErrorAction Stop
    }
    [void](Show-SaveOutcome $res 'Report saved' "Saved $stem (.txt and .json)" 'The report contains email metadata and hashes. Treat it as confidential.')
})
$form.Add_KeyDown({ param($s, $e)
    if ($e.KeyCode -eq 'F5') { Refresh-Files $null; return }
    if (-not $e.Control -or $e.Alt) { return }
    $k = [int]$e.KeyCode
    $idx = -1
    if ($k -ge 49 -and $k -le 55) { $idx = $k - 49 } elseif ($k -ge 97 -and $k -le 103) { $idx = $k - 97 }   # Ctrl+1..7 (top row or keypad)
    if ($idx -ge 0 -and $idx -lt $tabs.TabCount) { $tabs.SelectedIndex = $idx; $e.Handled = $true; $e.SuppressKeyPress = $true; return }
    if ($e.KeyCode -eq 'S' -and -not $e.Shift) { if ($bSave.Enabled) { $bSave.PerformClick() }; $e.Handled = $true; $e.SuppressKeyPress = $true }
})
function Use-ReviewWorkArea($Window, [Drawing.Rectangle]$WorkArea) {
    $minimum = $Window.MinimumSize
    $Window.MinimumSize = [Drawing.Size]::new(
        [Math]::Min($minimum.Width, $WorkArea.Width), [Math]::Min($minimum.Height, $WorkArea.Height))
    $width = [Math]::Min($Window.Width, $WorkArea.Width)
    $height = [Math]::Min($Window.Height, $WorkArea.Height)
    $left = [Math]::Max($WorkArea.Left, [Math]::Min($Window.Left, $WorkArea.Right - $width))
    $top = [Math]::Max($WorkArea.Top, [Math]::Min($Window.Top, $WorkArea.Bottom - $height))
    $Window.SetBounds($left, $top, $width, $height)
}

# One timer tick: a changed or previously unreadable queue file, or a changed checked file, rebuilds the list.
function Sync-ReviewQueue {
    if ($script:IsBusy) { return }
    $file = Get-Item -LiteralPath $QueuePath -ErrorAction SilentlyContinue
    $sig = if ($file) { '{0}|{1}' -f $file.Length, $file.LastWriteTimeUtc.Ticks } else { '' }
    if ($sig -ne $script:ReviewQueueSig -or ($script:QueueStale -and (Read-QraQueue $QueuePath).Valid)) {
        $script:ReviewQueueSig = $sig
        Refresh-Files $null
    } elseif (Test-CheckedFileChanged) { Refresh-Files $null }
}

if (-not $Screenshot) { $form.Add_Shown({
    if ($InboxQueue -and $InSandbox) { Use-ReviewWorkArea $form ([Windows.Forms.Screen]::FromControl($form).WorkingArea) }
    try { $split.SplitterDistance = (S 420) } catch { $null = $_ } # ignore if window is too narrow for the requested splitter distance
    Update-LeftLayout; Update-HeaderLayout
    Set-AttachmentSplit   # a no-op while the Attachments tab is hidden: the tab's own events apply it when it appears
    Refresh-Files $null
    if ($envProblems.Count -and -not $AllowHost) { $bAnalyze.Enabled = $false; $status.Text = 'Analysis disabled: see the red warning at the top.'; $status.ForeColor = $C.Danger }
    elseif ($fileList.Items.Count) { [void]$fileList.Focus(); $status.Text = Get-EmptyPrompt $false }
    if (-not (Test-Path -LiteralPath $PythonExe)) { $status.Text = 'Analysis runtime missing - run Start-Here.cmd on the host and click Download.'; $status.ForeColor = $C.Danger }
}) }
if ($InboxQueue -and $InSandbox -and -not $Screenshot) {
    $queueTimer = [Windows.Forms.Timer]::new()
    $queueTimer.Interval = 2500
    $queueTimer.Add_Tick({ Sync-ReviewQueue })
    $form.Add_Shown({ $queueTimer.Start() })
    $form.Add_FormClosed({ $queueTimer.Dispose() })
}
$form.Add_FormClosing({ Stop-Analysis 'Analysis cancelled - keep the message quarantined.'; Close-PasswordCheck; $script:ProvenPassword = '' })

# ================================================================= accessibility, tab order, shortcuts
Set-Access $fileList 'Downloaded packages' 'Files in the Incoming folder. Select the package to analyze.'
Set-Access $bPackageOK 'OK' 'Confirm the highlighted package and enter its download password.'
Set-Access $bBrowse 'Browse for a package'
Set-Access $bRefresh 'Refresh the file list' 'Shortcut F5'
Set-Access $pwdBox 'Download password' 'The password typed in the Defender Download message dialog. Press Enter or Continue to go to the Analyze step.'
Set-Access $bContinue 'Continue' 'Moves to the Analyze step. Nothing is analyzed until you click Analyze.'
Set-Access $showPwd 'Show password'
Set-Access $pwdMsg 'Password check'; Set-Access $bCheckCancel 'Cancel the password check'
Set-Access $bSkip 'Skip this file' 'Opens the next file. This one stays not reviewed.'
Set-Access $attPwd 'Attachment passwords' 'Optional. One password per line.'
Set-Access $bAnalyze 'Analyze' 'Starts the offline analysis.'
Set-Access $bCancel 'Cancel the analysis' 'Stops the analysis and keeps the message quarantined.'
Set-Access $elapsedLbl 'Elapsed seconds'
Set-Access $tabs 'Result tabs' 'Ctrl+1 to Ctrl+7 switch tabs'
Set-Access $lvSummary 'Summary table'; Set-Access $lvFindings 'Findings table' 'One row per finding, with the severity word in the first column'
Set-Access $findDetail 'Selected finding: full details'; Set-Access $tree 'Attachment tree'; Set-Access $nodeDetails 'Selected attachment details'
Set-Access $lvLinks 'URLS table'; Set-Access $lvHeaders 'Headers table'; Set-Access $bodyText 'Message body preview, plain text'
Set-Access $decSteps 'What to do in Defender'
Set-Access $decChoice 'Final decision'; Set-Access $decReviewer 'Reviewer name'; Set-Access $decNote 'Decision note'; Set-Access $bRecord 'Record decision'
Set-Access $bSave 'Save report' 'Shortcut Ctrl+S'; Set-Access $bClear 'New review'
$ti = 0; foreach ($tabCtl in @($fileList, $bBrowse, $bRefresh, $bPackageOK, $pwdBox, $showPwd, $bContinue, $bCheckCancel, $bSkip, $attPwd, $bAnalyze, $bCancel)) { $tabCtl.TabIndex = $ti++ }
$split.Panel1.TabIndex = 0; $split.Panel2.TabIndex = 1
$leftCard.TabIndex = 0; $decRecordPanel.TabIndex = 1
for ($i = 0; $i -lt 4; $i++) { $script:StepUi[$i].Card.TabIndex = $i; $script:StepUi[$i].Link.TabIndex = 0 }
$status.TabIndex = 4
$tabs.TabIndex = 0; $actions.TabIndex = 1; $bSave.TabIndex = 0; $bClear.TabIndex = 1
$ti = 0; foreach ($tabCtl in @($decChoice, $decReviewer, $decNote, $bRecord)) { $tabCtl.TabIndex = $ti++ }
$ttKeys = New-Object System.Windows.Forms.ToolTip
$ttKeys.SetToolTip($tabs, 'Ctrl+1 ... Ctrl+7 switch tabs')
$ttKeys.SetToolTip($bSave, 'Save report (Ctrl+S)')
$ttKeys.SetToolTip($bRefresh, 'Refresh (F5)')

$form.ResumeLayout($false)
# The form font is applied AFTER ResumeLayout: setting it earlier makes every control without its own Font scale twice
# (an ambient-font change during AutoScale), e.g. labels would be 2.25x too big at 150 %.
$form.Font = New-Font 9.5
Limit-FormToScreen $form
$split.Panel1.Controls.Add($decRecordPanel)   # added after leftCard, so it docks first and the step cards take the space above it
# Created after scaling (they size themselves from their font): environment pills, results stage content, verdict count pills.
Add-Chip $(if ($EnvStatus.Export) { 'Report export on' } else { 'No host export' }) $true $(if ($EnvStatus.Export) { 'Reports can be saved to the host Reports folder (C:\Reports).' } else { 'Reports stay inside this Sandbox (C:\Work) and are deleted when it closes.' })
Add-Chip $(if ($EnvStatus.ReadOnly) { 'Host files read-only' } else { 'Host files WRITABLE' }) $EnvStatus.ReadOnly 'C:\Review (your tool folder) must be mapped read-only.'
Add-Chip $(if ($EnvStatus.Offline) { 'Offline' } else { 'NETWORK ON' }) $EnvStatus.Offline 'The Sandbox profile disables networking.'
Add-Chip $(if ($EnvStatus.Sandbox) { 'Windows Sandbox' } else { 'NOT IN SANDBOX' }) $EnvStatus.Sandbox 'Must run inside Windows Sandbox.'
Initialize-ResultsStage
Initialize-VerdictPills
Initialize-NextPanel
Initialize-ReviewReviewerName $decReviewer (Join-Path $ReviewRoot 'State\settings.json')
Show-PasswordState ''
Reset-StageTracker
Set-ResultsMode 'Empty'
$script:StepUiReady = $true
$script:LayoutReady = $true   # resize handlers do nothing while the form is still being built and scaled
Fit-Chips
Update-HeaderLayout
Update-ReviewStepper
Update-StageLayout

# ================================================================= -Screenshot <folder>
# Headless: applies each state from built-in fake data and renders the window to <folder>\review-<state>.png.
# Never reads Incoming, never starts Python or the Sandbox and never shows the window. States: empty, analysing and, when
# -ScreenshotResult <report.json> is given, result, decision-recorded and result-findings.
if ($Screenshot) {
    New-Item -ItemType Directory -Force -Path $Screenshot | Out-Null
    $shotTime = [datetime]'2026-11-25 10:42'
    $shotData = $null
    if ($ScreenshotResult) { $shotData = Get-Content -LiteralPath $ScreenshotResult -Raw -Encoding UTF8 | ConvertFrom-Json }
    $script:LastText = Join-Path $Screenshot 'no-report.txt'
    if ($ScreenshotMinSize) { $form.Size = $form.MinimumSize } elseif ($ScreenshotSize) { $form.Size = [System.Drawing.Size]$ScreenshotSize }
    # DrawToBitmap needs a created, shown form (WM_PRINT only reaches existing child windows), so it is shown off screen at Opacity 0 for the render only
    $form.ShowInTaskbar = $false; $form.Opacity = 0; $form.StartPosition = 'Manual'; $form.Location = New-Object System.Drawing.Point(-32000, -32000)
    $form.Show()
    try { $split.SplitterDistance = (S 420) } catch { $null = $_ } # ignore if window is too narrow for the requested splitter distance
    $shotItem = New-Object System.Windows.Forms.ListViewItem('Quarantined Messages.zip')
    [void]$shotItem.SubItems.Add((Fmt-Size 49152)); [void]$shotItem.SubItems.Add($shotTime.ToString('HH:mm dd/MM'))
    $shotItem.Tag = 'C:\Review\Incoming\Quarantined Messages.zip'
    [void]$fileList.Items.Add($shotItem); $shotItem.Selected = $true
    [System.Windows.Forms.Application]::DoEvents()
    function Save-ShotImage([string]$state) {
        Update-HeaderLayout; Update-LeftLayout; Update-StageLayout; Fit-TabPadding
        [System.Windows.Forms.Application]::DoEvents()
        $bmp = New-Object System.Drawing.Bitmap($form.Width, $form.Height)
        $form.DrawToBitmap($bmp, (New-Object System.Drawing.Rectangle(0, 0, $form.Width, $form.Height)))
        $bmp.Save((Join-Path $Screenshot "review-$state.png"), [System.Drawing.Imaging.ImageFormat]::Png)
        $bmp.Dispose()
    }
    # empty: a package is selected, nothing typed yet
    Clear-Results
    $status.Text = Get-EmptyPrompt $false; $status.ForeColor = $C.TextMuted
    Update-ReviewStepper
    Save-ShotImage 'empty'
    $bPackageOK.PerformClick()
    # password: a (fake) password is in the box, so Continue is enabled and step 2 stays open
    $pwdBox.Text = 'sample-pass'
    Update-ReviewStepper -Keep
    Save-ShotImage 'password'
    $pwdBox.Clear()
    Update-ReviewStepper
    # analysing: a fake run at the "Analysing message" stage (no process); the large spinner is forced visible
    Clear-Results
    $script:PwdUsed = $true
    $script:Run = @{ Started = (Get-Date); Input = 'fake' }
    Set-Busy $true
    $shotStage = ConvertTo-AnalysisStage 'Analysing message 1 of 1...'
    Set-StageTracker $shotStage.Index $shotStage.Label
    Set-ResultsMode 'Analysing'
    Set-AnalysisStageText $shotStage.Label
    $elapsedLbl.Text = '7 s'
    $status.Text = $shotStage.Label; $status.ForeColor = $C.TextMuted
    if ($script:UiNative) { $script:stSpin.ShowNow() } else { $script:stSpin.Text = ([string][char]0x00B7) * 3 }
    Update-ReviewStepper
    Save-ShotImage 'analysing'
    $script:Run = $null
    Set-Busy $false
    if ($shotData) {
        Clear-Results
        $script:PwdUsed = $true; $script:LastElapsed = 12
        Set-StageTracker 4
        Show-Result $shotData
        if (-not $script:Result) { Save-ShotImage 'result'; $form.Dispose(); exit 0 }
        $status.Text = 'Finished in 12 s. Review the recommendation on Decision.'; $status.ForeColor = $C.Success
        Update-ReviewStepper
        Save-ShotImage 'result'
        if ($explainSelector.Items.Count) {
            Open-AttachmentExplanation $explainSelector.SelectedItem $bExplain
            Save-ShotImage 'guided-evidence'
            Close-AttachmentExplanation -SkipFocus
            $tabs.SelectedTab = $tDecision
        }
        if (Test-IncompleteReview $shotData) {
            $decChoice.SelectedIndex = 4
            $decNote.Text = 'Kept quarantined pending a fresh analysis.'
        } else {
            $decChoice.SelectedIndex = 0
            $decNote.Text = 'Blocked sender and SHA256; no other copies found.'
        }
        $script:RecordedDecision = [string]$decChoice.SelectedItem
        $decision.Text = 'Recorded: ' + $script:RecordedDecision + '. Carry out this choice in Defender on the host.'
        $decReviewer.Text = 'J. Analyst'
        Update-ReviewStepper
        Save-ShotImage 'decision-recorded'
        $decRecorded.Text = Get-QraRecordedMessage @{final_decision='Delete and block';block_entries_reason='organization_domains_not_configured'}
        $decision.Text = $decRecorded.Text
        $decNote.Text = 'Decision saved without block entries; configure domains and review again.'
        $tabs.SelectedTab = $tDecision
        $decPanel.ScrollControlIntoView($decRecorded)
        Save-ShotImage 'block-unconfigured'
        $decRecorded.Text = ''
        $tabs.SelectedTab = $tFindings
        Save-ShotImage 'result-findings'
        if ($explainSelector.Items.Count) {
            Open-AttachmentExplanation $explainSelector.SelectedItem $bExplain
            Save-ShotImage 'result-explanation'
            Close-AttachmentExplanation -SkipFocus
        }
        $tabs.SelectedTab = $tAttach
        [System.Windows.Forms.Application]::DoEvents()
        Save-ShotImage 'result-attachments'
    }
    $form.Dispose()
    exit 0
}

[void]$form.ShowDialog()
