#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
# Pester 5. Inbox window (src/SecurityReview/app/InboxWindow.ps1) tests on the active engine (PS 7.6 and PS 5.1).

BeforeAll {
    $script:EngineExe = (Get-Process -Id $PID).Path
    $script:Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $script:AppDir = Join-Path $script:Repo 'src\SecurityReview\app'
    $script:InboxWinPath = Join-Path $script:AppDir 'InboxWindow.ps1'
    $script:LauncherPath = Join-Path $script:AppDir 'Launcher.ps1'

    function Invoke-InboxChild([string]$Body) {
        $tmp = Join-Path ([IO.Path]::GetTempPath()) ('qra-iw-test-' + [guid]::NewGuid().ToString('N') + '.ps1')
        try {
            [IO.File]::WriteAllText($tmp, $Body, (New-Object Text.UTF8Encoding($true)))
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = $script:EngineExe
            $psi.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$tmp`""
            $psi.UseShellExecute = $false
            $psi.CreateNoWindow = $true
            $psi.RedirectStandardOutput = $true
            $psi.RedirectStandardError = $true
            $proc = [System.Diagnostics.Process]::Start($psi)
            try {
                $outText = $proc.StandardOutput.ReadToEnd()
                $errText = $proc.StandardError.ReadToEnd()
                $proc.WaitForExit()
                if ($proc.ExitCode -ne 0) { throw "Child exited $($proc.ExitCode): $errText $outText" }
                @($outText -split '\r?\n' | Where-Object { $_ })
            } finally { $proc.Dispose() }
        } finally { Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue }
    }

    function Get-InboxChildJson($lines) {
        $json = @($lines | Where-Object { $_ -like '{*' }) | Select-Object -Last 1
        if (-not $json) { throw ('Child printed no JSON: ' + ($lines -join ' | ')) }
        $json | ConvertFrom-Json
    }
}

Describe 'InboxWindow: layout, DPI, deferred controls, and local files' {
    It 'renders every state without clipping, overlap, or overflow at 96, 120, 144 DPI and 1366x768 125%' {
        $body = @"
`$ErrorActionPreference = 'Stop'
`$env:QRA_DPI_MODE = 'system'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
. '$script:InboxWinPath' -NoAutoStart

`$modes = @(
    @{ Name = '96';       Dpi = 96;  W = 1120; H = 620 }
    @{ Name = '120';      Dpi = 120; W = 1120; H = 620 }
    @{ Name = '144';      Dpi = 144; W = 1120; H = 620 }
    @{ Name = '1366-125'; Dpi = 120; W = 1092; H = 534 }
)
`$states = @('signedout', 'full', 'no-export', 'no-list', 'loading', 'error', 'module-missing')
`$issues = New-Object System.Collections.Generic.List[string]
`$maxWords = 0
`$noAccess = 0
`$deferredBad = 0
`$flSingle = [System.Windows.Forms.TextFormatFlags]::NoPadding -bor [System.Windows.Forms.TextFormatFlags]::SingleLine -bor [System.Windows.Forms.TextFormatFlags]::NoPrefix

foreach (`$m in `$modes) {
    Set-QraEmulatedDpi `$m.Dpi
    `$ctx = Initialize-InboxWindow -Incoming (Join-Path `$env:TEMP 'qra-iw-none') -Reports (Join-Path `$env:TEMP 'qra-iw-none') -StateDir (Join-Path `$env:TEMP 'qra-iw-none') -NoAutoStart
    `$f = `$ctx.Form
    `$f.AutoScaleMode = 'None'
    `$f.ShowInTaskbar = `$false; `$f.Opacity = 0; `$f.StartPosition = 'Manual'; `$f.Location = New-Object System.Drawing.Point(-32000, -32000)
    `$f.ClientSize = New-Object System.Drawing.Size((S `$m.W), (S `$m.H))
    `$f.Show()
    foreach (`$st in `$states) {
        Sync-InboxDemoState `$ctx `$st
        Sync-InboxLayout `$ctx
        [System.Windows.Forms.Application]::DoEvents()
        if (`$ctx.LastView.WordCount -gt `$maxWords) { `$maxWords = `$ctx.LastView.WordCount }
        if (`$ctx.LastView.WordCount -gt 70) { `$issues.Add("`$(`$m.Name)/`${st}: WORDS `$(`$ctx.LastView.WordCount)>70") }
        foreach (`$ctl in @(`$ctx.Ctl.BtnRefresh, `$ctx.Ctl.BtnAddFiles, `$ctx.Ctl.BtnMore, `$ctx.Ctl.BtnPrimary, `$ctx.Ctl.BtnSec1, `$ctx.Ctl.BtnSec2, `$ctx.Ctl.List, `$ctx.Ctl.LinkSetup)) {
            if (-not `$ctl.AccessibleName) { `$noAccess++ }
        }
        if (`$ctx.Ctl.LinkSetup.Enabled) { `$deferredBad++ }
        if (-not `$ctx.Tip.GetToolTip(`$ctx.Ctl.LinkSetup)) { `$deferredBad++ }
        if (`$ctx.Ctl.BtnPrimary.Visible -and `$ctx.Ctl.BtnPrimary.Text -in @('Sign in', 'Try again', 'Cancel', 'Check headers', 'Copy block list', 'Analyze in Sandbox', 'Reopen Sandbox', 'Open setup')) {
            if (`$ctx.Ctl.BtnPrimary.Enabled) { `$deferredBad++ }
            if (-not `$ctx.Tip.GetToolTip(`$ctx.Ctl.BtnPrimary)) { `$deferredBad++ }
        }
        if (`$ctx.Ctl.BtnEmptyPri.Visible -and `$ctx.Ctl.BtnEmptyPri.Text -in @('Sign in', 'Try again', 'Cancel', 'Open setup')) {
            if (`$ctx.Ctl.BtnEmptyPri.Enabled) { `$deferredBad++ }
            if (-not `$ctx.Tip.GetToolTip(`$ctx.Ctl.BtnEmptyPri)) { `$deferredBad++ }
        }
        if (`$ctx.Ctl.BtnHdrSignIn.Enabled -or -not `$ctx.Tip.GetToolTip(`$ctx.Ctl.BtnHdrSignIn)) { `$deferredBad++ }
        if (`$st -eq 'full' -and `$ctx.Ctl.List.Items.Count -ge 3) {
            `$chips = @(`$ctx.Ctl.List.Items | ForEach-Object { `$_.SubItems[5].Text })
            if (-not (`$chips -contains ([string][char]0x2022 + ' No header flags'))) { `$issues.Add("`$(`$m.Name)/`${st}: MISSING_DOT_CHIP") }
            if (-not (`$chips -contains '! Look closer')) { `$issues.Add("`$(`$m.Name)/`${st}: MISSING_BANG_CHIP") }
            Invoke-InboxSort `$ctx 1
            if (`$ctx.Ctl.List.Columns[1].Text -notmatch '^Sender ') { `$issues.Add("`$(`$m.Name)/`${st}: SORT_HEADER") }
            `$ctx.SortCol = 'Received'; `$ctx.SortDesc = `$true
            for (`$ci = 0; `$ci -lt 7; `$ci++) { `$ctx.Ctl.List.Columns[`$ci].Text = @('Received','Sender','Subject','Type','Expires','Headers','Status')[`$ci] }
        }
        if (`$st -eq 'no-list') {
            `$ctx.SelectedKeys = @()
            Sync-InboxView `$ctx
            if (`$ctx.Ctl.BtnNotice.Variant.ToString() -ne 'Primary') { `$issues.Add("`$(`$m.Name)/`${st}: NOTICE_NOT_PRIMARY") }
            if (`$ctx.Ctl.BtnPrimary.Visible) { `$issues.Add("`$(`$m.Name)/`${st}: DUP_PRIMARY") }
            Sync-InboxDemoState `$ctx 'no-list'
        }
        `$queue = New-Object System.Collections.Queue
        `$queue.Enqueue(`$f)
        while (`$queue.Count -gt 0) {
            `$par = `$queue.Dequeue()
            `$cw = `$par.ClientSize.Width; `$ch = `$par.ClientSize.Height
            `$kids = @(`$par.Controls | Where-Object { `$_.Visible })
            foreach (`$k in `$kids) {
                if (`$k.Left -lt 0 -or `$k.Top -lt 0 -or `$k.Right -gt `$cw -or `$k.Bottom -gt `$ch) {
                    `$issues.Add("`$(`$m.Name)/`${st}: OUT `$(`$k.GetType().Name) '`$(`$k.Text)' (`$(`$k.Left),`$(`$k.Top),`$(`$k.Right),`$(`$k.Bottom)) vs `$(`$cw)x`$(`$ch)")
                }
                if (`$k -is [System.Windows.Forms.Label] -and `$k.Text -and `$k.Tag -ne 'data') {
                    if (`$k.Tag -eq 'wrap') {
                        `$flWrap = [System.Windows.Forms.TextFormatFlags]::WordBreak -bor [System.Windows.Forms.TextFormatFlags]::NoPrefix
                        `$needH = [System.Windows.Forms.TextRenderer]::MeasureText(`$k.Text, `$k.Font, (New-Object System.Drawing.Size([Math]::Max(10, `$k.Width), 0)), `$flWrap).Height
                        if (`$needH -gt (`$k.Height + 2)) {
                            `$issues.Add("`$(`$m.Name)/`${st}: CLIP_WRAP '`$(`$k.Text)' needH=`$needH hasH=`$(`$k.Height)")
                        }
                    } else {
                        `$need = [System.Windows.Forms.TextRenderer]::MeasureText(`$k.Text, `$k.Font, (New-Object System.Drawing.Size(10000, 100)), `$flSingle).Width
                        if (`$need -gt (`$k.Width + 2)) {
                            `$issues.Add("`$(`$m.Name)/`${st}: CLIP_LBL '`$(`$k.Text)' need=`$need has=`$(`$k.Width)")
                        }
                    }
                }
                if (`$k.GetType().FullName -eq 'QraUi.ModernButton' -and `$k.Text) {
                    `$gw = if (`$k.Glyph) { S 26 } else { S 10 }
                    `$need = [System.Windows.Forms.TextRenderer]::MeasureText(`$k.Text, `$k.Font, (New-Object System.Drawing.Size(10000, 100)), `$flSingle).Width
                    if (`$need -gt (`$k.Width - `$gw)) {
                        `$issues.Add("`$(`$m.Name)/`${st}: CLIP_BTN '`$(`$k.Text)' need=`$need has=`$(`$k.Width - `$gw)")
                    }
                }
                if (`$k.Controls.Count -gt 0) { `$queue.Enqueue(`$k) }
            }
            for (`$i = 0; `$i -lt `$kids.Count; `$i++) {
                for (`$j = `$i + 1; `$j -lt `$kids.Count; `$j++) {
                    `$inter = [System.Drawing.Rectangle]::Intersect(`$kids[`$i].Bounds, `$kids[`$j].Bounds)
                    if (`$inter.Width -gt 1 -and `$inter.Height -gt 1) {
                        `$issues.Add("`$(`$m.Name)/`${st}: OVERLAP `$(`$kids[`$i].Name)/`$(`$kids[`$j].Name)")
                    }
                }
            }
        }
    }
    Close-InboxContext `$ctx
    `$f.Dispose()
}
[pscustomobject]@{ Issues = @(`$issues | Select-Object -Unique); MaxWords = `$maxWords; NoAccess = `$noAccess; DeferredBad = `$deferredBad } | ConvertTo-Json -Compress -Depth 4
"@
        $r = Get-InboxChildJson (Invoke-InboxChild $body)
        $r.Issues | Should -BeNullOrEmpty -Because ($r.Issues -join '; ')
        $r.MaxWords | Should -BeLessOrEqual 70
        $r.NoAccess | Should -Be 0
        $r.DeferredBad | Should -Be 0
    }

    It 'rescales live across 96 -> 120 -> 144 -> 96 DPI without errors' {
        $body = @"
`$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
. '$script:InboxWinPath' -NoAutoStart
`$ctx = Initialize-InboxWindow -Incoming (Join-Path `$env:TEMP 'qra-iw-none') -Reports (Join-Path `$env:TEMP 'qra-iw-none') -StateDir (Join-Path `$env:TEMP 'qra-iw-none') -NoAutoStart
`$f = `$ctx.Form
`$f.ShowInTaskbar = `$false; `$f.Opacity = 0; `$f.StartPosition = 'Manual'; `$f.Location = New-Object System.Drawing.Point(-32000, -32000)
`$f.Show()
[void](Register-QraDpiWindow -Form `$f -Dpi 96 -Relayout { Sync-InboxLayout `$ctx }.GetNewClosure())
Invoke-QraDpiChange `$f 120 `$null
Invoke-QraDpiChange `$f 144 `$null
Invoke-QraDpiChange `$f 96 `$null
`$err = `$script:QraDpiLastError
Close-InboxContext `$ctx
`$f.Dispose()
[pscustomobject]@{ Error = [string]`$err; PerMonitor = [bool]`$script:QraPerMonitor } | ConvertTo-Json -Compress
"@
        $r = Get-InboxChildJson (Invoke-InboxChild $body)
        $r.Error | Should -BeNullOrEmpty
    }

    It 'reads local files, survives corrupt Decision JSON and hash errors, enforces Get-QraBlockTargetSet, and handles keyboard' {
        $work = Join-Path $TestDrive ('iw-local-' + [guid]::NewGuid().ToString('N'))
        $inc = Join-Path $work 'Incoming'
        $rep = Join-Path $work 'Reports'
        $st = Join-Path $work 'State'
        $cfg = Join-Path $work 'config\organization.json'
        New-Item -ItemType Directory -Force -Path $inc, $rep, $st, (Split-Path -Parent $cfg) | Out-Null
        [IO.File]::WriteAllText((Join-Path $inc 'PLACE_ZIP_HERE.txt'), 'placeholder', (New-Object Text.UTF8Encoding($false)))
        $samplePath = Join-Path $inc 'sample-a.eml'
        [IO.File]::WriteAllText($samplePath, 'From: a@b.example', (New-Object Text.UTF8Encoding($false)))
        $sha = (Get-FileHash -LiteralPath $samplePath -Algorithm SHA256).Hash.ToLowerInvariant()
        [IO.File]::WriteAllText((Join-Path $rep 'Decision-corrupt.json'), '{not-valid-json', (New-Object Text.UTF8Encoding($false)))
        [IO.File]::WriteAllText($cfg, '{"org_domains":["corp.example"]}', (New-Object Text.UTF8Encoding($false)))
        $decObj = @{
            record_complete = $true
            input_sha256    = $sha
            final_decision  = 'Delete and block'
            iocs            = @{ sender = 'user@corp.example'; sender_domain = 'corp.example'; domains = @('corp.example'); urls = @(); sha256 = @() }
        } | ConvertTo-Json -Depth 4
        [IO.File]::WriteAllText((Join-Path $rep 'Decision-valid.json'), $decObj, (New-Object Text.UTF8Encoding($false)))

        $body = @"
`$ErrorActionPreference = 'Stop'
`$env:QRA_DPI_MODE = 'system'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
. '$script:InboxWinPath' -NoAutoStart
`$ctx = Initialize-InboxWindow -Incoming '$inc' -Reports '$rep' -StateDir '$st' -ConfigFile '$cfg' -NoAutoStart
`$ctx.Form.ShowInTaskbar = `$false; `$ctx.Form.Opacity = 0; `$ctx.Form.StartPosition = 'Manual'; `$ctx.Form.Location = New-Object System.Drawing.Point(-32000, -32000)
`$ctx.Form.Show()
Sync-InboxLocal `$ctx
`$ctx.IncomingHashes = @{ '$samplePath' = '$sha' }
Sync-InboxLocal `$ctx
`$ctx.SelectedKeys = @(`$ctx.Rows[0].Key)
Sync-InboxView `$ctx
`$rowCount = `$ctx.Ctl.List.Items.Count
`$primaryProtected = `$ctx.Ctl.BtnPrimary.Text
`$detailProtected = (`$ctx.LastView.DetailLines -join ' ')
# Simulate hash worker failure and verify controls stay enabled
`$ctx.HashWork = Start-QraWork { throw 'boom-hash' }
`$sw = [Diagnostics.Stopwatch]::StartNew()
while (-not (Test-QraWork `$ctx.HashWork) -and `$sw.ElapsedMilliseconds -lt 5000) { Start-Sleep -Milliseconds 30 }
Sync-InboxHashResult `$ctx
`$addEnabled = [bool]`$ctx.Ctl.BtnAddFiles.Enabled
`$moreEnabled = [bool]`$ctx.Ctl.BtnMore.Enabled
# Keyboard Esc closes More menu
`$ctx.MoreMenu.Show(`$ctx.Ctl.BtnMore, 0, `$ctx.Ctl.BtnMore.Height)
`$onKey = [System.Windows.Forms.Control].GetMethod('OnKeyDown', [Reflection.BindingFlags]'NonPublic,Instance')
`$ke = [System.Windows.Forms.KeyEventArgs]::new([System.Windows.Forms.Keys]::Escape)
[void]`$onKey.Invoke(`$ctx.Form, @(`$ke))
`$escHandled = [bool]`$ke.Handled
Close-InboxContext `$ctx
`$ctx.Form.Dispose()
[pscustomobject]@{ Rows = `$rowCount; PrimaryProtected = `$primaryProtected; DetailProtected = `$detailProtected; AddEnabled = `$addEnabled; MoreEnabled = `$moreEnabled; EscHandled = `$escHandled } | ConvertTo-Json -Compress
"@
        $r = Get-InboxChildJson (Invoke-InboxChild $body)
        $r.Rows | Should -Be 1
        $r.PrimaryProtected | Should -Be 'Open Defender quarantine'
        $r.DetailProtected | Should -Match 'No blockable values'
        $r.AddEnabled | Should -BeTrue
        $r.MoreEnabled | Should -BeTrue
        $r.EscHandled | Should -BeTrue
    }

    It 'shares the single-instance mutex with the launcher and exits cleanly when held' {
        $created = $false
        $m = New-Object System.Threading.Mutex($true, 'Local\QuarantineReviewAssistant.Launcher', [ref]$created)
        try {
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = $script:EngineExe
            $psi.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$script:InboxWinPath`""
            $psi.UseShellExecute = $false
            $psi.CreateNoWindow = $true
            $p = [System.Diagnostics.Process]::Start($psi)
            try {
                $exited = $p.WaitForExit(15000)
                $exited | Should -BeTrue
                $p.ExitCode | Should -Be 0
            } finally {
                if (-not $p.HasExited) { $p.Kill() }
                $p.Dispose()
            }
        } finally {
            if ($created) { try { $m.ReleaseMutex() } catch { $null = $_ } }
            $m.Dispose()
        }
    }

    It 'preserves -Inbox across the Windows PowerShell 5.1 to PowerShell 7.6 handoff' {
        $winPs = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $pwsh7 = Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe'
        if (-not (Test-Path -LiteralPath $winPs) -or -not (Test-Path -LiteralPath $pwsh7)) {
            Set-ItResult -Skipped -Because 'Requires both Windows PowerShell 5.1 and MSI PowerShell 7.6.'
            return
        }
        $probe = Join-Path $TestDrive ('handoff-' + [guid]::NewGuid().ToString('N') + '.json')
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $winPs
        $psi.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$script:LauncherPath`" -Inbox"
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.EnvironmentVariables.Remove('QRA_USE_PS51') | Out-Null
        $psi.EnvironmentVariables.Remove('QRA_ENGINE_HANDOFF') | Out-Null
        $psi.EnvironmentVariables['QRA_INBOX_PROBE_OUT'] = $probe
        $p = [System.Diagnostics.Process]::Start($psi)
        try {
            $null = $p.WaitForExit(15000)
            $sw = [Diagnostics.Stopwatch]::StartNew()
            while (-not (Test-Path -LiteralPath $probe) -and $sw.ElapsedMilliseconds -lt 15000) { Start-Sleep -Milliseconds 100 }
        } finally { $p.Dispose() }
        Test-Path -LiteralPath $probe -PathType Leaf | Should -BeTrue -Because '5.1 handoff must launch InboxWindow on PowerShell 7.6'
        $data = [IO.File]::ReadAllText($probe) | ConvertFrom-Json
        $data.Window | Should -Be 'Inbox'
        $data.Engine | Should -Be 'PowerShell7'
        [int]$data.Major | Should -BeGreaterOrEqual 7
    }
}
