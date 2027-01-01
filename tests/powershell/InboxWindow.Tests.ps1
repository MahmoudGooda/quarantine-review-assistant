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
                $stdout = $proc.StandardOutput.ReadToEndAsync()
                $stderr = $proc.StandardError.ReadToEndAsync()
                if (-not $proc.WaitForExit(90000)) { $proc.Kill(); throw "Inbox child timed out. $($stderr.GetAwaiter().GetResult())" }
                $outText = $stdout.GetAwaiter().GetResult()
                $errText = $stderr.GetAwaiter().GetResult()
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
`$states = @('signedout', 'full', 'no-export', 'no-list', 'loading', 'error', 'module-missing', 'session-expired', 'signin-failed', 'signing-in')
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
        if (`$ctx.Ctl.SpNotice.Visible -ne (`$st -in 'signing-in', 'loading')) { `$issues.Add("Spinner: `$st") }
        if (`$st -eq 'signing-in' -and (-not `$ctx.Ctl.BtnNotice.Visible -or -not `$ctx.Ctl.BtnNotice2.Visible -or `$ctx.Ctl.BtnEmptyPri.Visible)) { `$issues.Add('Missing or duplicate sign-in controls') }
        if (`$st -eq 'loading' -and (-not `$ctx.Ctl.BtnNotice.Visible -or `$ctx.Ctl.BtnNotice.Text -ne 'Cancel')) { `$issues.Add('Missing loading cancel') }
        if (`$ctx.LastView.WordCount -gt `$maxWords) { `$maxWords = `$ctx.LastView.WordCount }
        if (`$ctx.LastView.WordCount -gt 70) { `$issues.Add("`$(`$m.Name)/`${st}: WORDS `$(`$ctx.LastView.WordCount)>70") }
        foreach (`$ctl in @(`$ctx.Ctl.BtnRefresh, `$ctx.Ctl.BtnAddFiles, `$ctx.Ctl.BtnMore, `$ctx.Ctl.BtnPrimary, `$ctx.Ctl.BtnSec1, `$ctx.Ctl.BtnSec2, `$ctx.Ctl.List, `$ctx.Ctl.LinkSetup)) {
            if (-not `$ctl.AccessibleName) { `$noAccess++ }
        }
        if (-not `$ctx.Ctl.LinkSetup.Enabled) { `$deferredBad++ }
        if (-not `$ctx.Tip.GetToolTip(`$ctx.Ctl.LinkSetup)) { `$deferredBad++ }
        if (`$ctx.Ctl.BtnPrimary.Visible -and `$ctx.Ctl.BtnPrimary.Text -in @('Analyze in Sandbox', 'Reopen Sandbox')) {
            if (`$ctx.Ctl.BtnPrimary.Enabled -ne [bool]`$ctx.LastView.QueueableKeys.Count) { `$deferredBad++ }
            if (-not `$ctx.Ctl.BtnPrimary.Enabled -and -not `$ctx.Tip.GetToolTip(`$ctx.Ctl.BtnPrimary)) { `$deferredBad++ }
        }
        if (`$ctx.Ctl.BtnEmptyPri.Visible -and `$ctx.Ctl.BtnEmptyPri.Text -eq 'Open setup') {
            if (-not `$ctx.Ctl.BtnEmptyPri.Enabled) { `$deferredBad++ }
        }
        if (`$ctx.ModuleInstalled -and `$ctx.Phase -ne 'SigningIn' -and -not `$ctx.Ctl.BtnHdrSignIn.Enabled) { `$deferredBad++ }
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
            if (`$ctx.Ctl.BtnNotice.Visible) { `$issues.Add("`$(`$m.Name)/`${st}: BAR_BUTTON") }
            if (-not `$ctx.Ctl.BtnPrimary.Visible) { `$issues.Add("`$(`$m.Name)/`${st}: NO_PRIMARY") }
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
            # A 5.1 handoff exits before the 7.x child reaches the mutex. Keep the
            # mutex test on the engine under test. The next case tests handoff.
            if ($PSVersionTable.PSVersion.Major -eq 5) { $psi.EnvironmentVariables['QRA_USE_PS51'] = '1' }
            else { $psi.EnvironmentVariables.Remove('QRA_USE_PS51') | Out-Null }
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
        [version]$data.Version | Should -BeGreaterOrEqual ([version]'7.6.0')
        $data.Executable | Should -Be $pwsh7
    }
}

Describe 'InboxWindow: live timer, sorting, hashing, errors, keyboard, and scale' {
    It 'keeps selection, multi-selection, focus, scroll, sort, and tooltips across live ticks and handles file/lock/decision updates' {
        $work = Join-Path $TestDrive ('iw-live-' + [guid]::NewGuid().ToString('N'))
        $inc = Join-Path $work 'Incoming'
        $rep = Join-Path $work 'Reports'
        $st = Join-Path $work 'State'
        $cfg = Join-Path $work 'config\organization.json'
        New-Item -ItemType Directory -Force -Path $inc, $rep, $st, (Split-Path -Parent $cfg) | Out-Null
        [IO.File]::WriteAllText($cfg, '{"org_domains":["corp.example"]}', (New-Object Text.UTF8Encoding($false)))
        for ($i = 1; $i -le 22; $i++) {
            $fp = Join-Path $inc ('msg-{0:D2}.eml' -f $i)
            [IO.File]::WriteAllText($fp, "From: s$i@x.example`r`nSubject: Local $i", (New-Object Text.UTF8Encoding($false)))
            [IO.File]::SetLastWriteTime($fp, ([datetime]'2026-12-20 08:00').AddHours($i * 2))
        }
        $lockPath = Join-Path $inc 'locked-sample.eml'
        [IO.File]::WriteAllText($lockPath, 'From: lock@x.example', (New-Object Text.UTF8Encoding($false)))
        [IO.File]::SetLastWriteTime($lockPath, [datetime]'2026-12-24 07:00')
        $goodPath = Join-Path $inc 'good-sample.eml'
        [IO.File]::WriteAllText($goodPath, 'From: good@x.example', (New-Object Text.UTF8Encoding($false)))
        [IO.File]::SetLastWriteTime($goodPath, [datetime]'2026-12-24 09:00')
        $goodSha = (Get-FileHash -LiteralPath $goodPath -Algorithm SHA256).Hash.ToLowerInvariant()
        $lockSha = (Get-FileHash -LiteralPath $lockPath -Algorithm SHA256).Hash.ToLowerInvariant()
        $mkDec = {
            param([string]$Sha, [string]$DecName)
            $d = @{ record_complete = $true; input_sha256 = $Sha; final_decision = 'Release'; iocs = @{ sender = 'a@b.example'; sender_domain = 'b.example'; domains = @(); urls = @(); sha256 = @() } } | ConvertTo-Json -Depth 4
            [IO.File]::WriteAllText((Join-Path $rep $DecName), $d, (New-Object Text.UTF8Encoding($false)))
        }
        & $mkDec $goodSha 'Decision-good.json'
        & $mkDec $lockSha 'Decision-lock.json'

        $body = @"
`$ErrorActionPreference = 'Stop'
`$env:QRA_DPI_MODE = 'system'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
. '$script:InboxWinPath' -NoAutoStart

[System.Windows.Forms.Application]::SetUnhandledExceptionMode('ThrowException')
function Pump-Ms([int]`$Ms) {
    `$sw = [Diagnostics.Stopwatch]::StartNew()
    while (`$sw.ElapsedMilliseconds -lt `$Ms) {
        [System.Windows.Forms.Application]::DoEvents()
        Start-Sleep -Milliseconds 25
    }
}

`$lockStream = [IO.File]::Open('$lockPath', [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
try {
    `$ctx = Initialize-InboxWindow -Incoming '$inc' -Reports '$rep' -StateDir '$st' -ConfigFile '$cfg'
    `$f = `$ctx.Form
    `$f.ShowInTaskbar = `$false; `$f.Opacity = 0; `$f.StartPosition = 'Manual'; `$f.Location = New-Object System.Drawing.Point(-32000, -32000)
    `$f.ClientSize = New-Object System.Drawing.Size(1120, 460)
    # Seed 2 remote rows crossing the year boundary and interleaved with local dates
    `$rOld = [pscustomobject]@{ ExportIdentity = '11111111-1111-4111-8111-111111111111\aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'; Received = [datetime]'2026-12-23 12:00'; Expires = [datetime]'2026-12-24'; Sender = 'exp-soon@x.example'; Subject = 'Expires soon'; QuarantineTypes = 'Spam'; Recipients = @('u@corp.example'); CopiesText = '1 pending' }
    `$rNew = [pscustomobject]@{ ExportIdentity = '22222222-2222-4222-8222-222222222222\bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'; Received = [datetime]'2026-12-24 10:00'; Expires = [datetime]'2027-01-08'; Sender = 'exp-later@x.example'; Subject = 'Expires later'; QuarantineTypes = 'Phish'; Recipients = @('u@corp.example'); CopiesText = '1 pending' }
    `$ctx.RemoteRows = @(`$rOld, `$rNew)
    `$f.Show()
    Sync-InboxLocal `$ctx
    Sync-InboxView `$ctx
    for (`$attempt=0; `$attempt -lt 60; `$attempt++) {
        Pump-Ms 100
        if (@(`$ctx.Rows | Where-Object { `$_.FileName -eq 'good-sample.eml' -and `$_.Status -eq 'Decided' }).Count) { break }
    }

    `$lv = `$ctx.Ctl.List
    `$defaultFirst = [string]`$lv.Items[0].Tag.Key
    `$defaultArrow = [string]`$lv.Columns[0].Text
    `$goodStatusWhileLocked = [string](@(`$lv.Items | Where-Object { `$_.Tag.FileName -eq 'good-sample.eml' })[0].Tag.Status)
    `$lockStatusWhileLocked = [string](@(`$lv.Items | Where-Object { `$_.Tag.FileName -eq 'locked-sample.eml' })[0].Tag.Status)

    # Sort by Expires ascending: 2026-12-24 (24-12) must come before 2027-01-08 (08-01)
    Invoke-InboxSort `$ctx 4
    `$expRows = @(`$lv.Items | Where-Object { -not `$_.Tag.IsLocal } | ForEach-Object { [string]`$_.Tag.ExpiresText })
    `$expHeaderBefore = [string]`$lv.Columns[4].Text

    # Multi-select 2 rows, focus one, scroll TopItem down, then measure refills over idle ticks and selection change
    `$lv.SelectedItems.Clear()
    `$lv.Items[10].Selected = `$true
    `$lv.Items[12].Selected = `$true
    `$lv.FocusedItem = `$lv.Items[12]
    `$lv.TopItem = `$lv.Items[8]
    Pump-Ms 120
    `$selBefore = @(`$lv.SelectedItems | ForEach-Object { [string]`$_.Tag.Key } | Sort-Object)
    `$focusBefore = [string]`$lv.FocusedItem.Tag.Key
    `$topKeyBefore = `$lv.TopItem.Tag.Key
    `$topBefore = [int]`$lv.TopItem.Index
    `$refills0 = [int]`$ctx.ListRefillCount
    `$tipBefore = `$ctx.Tip.GetToolTip(`$ctx.Ctl.LinkSetup)

    # Selection change must not refill list
    `$lv.Items[14].Selected = `$true
    Pump-Ms 100
    `$lv.Items[14].Selected = `$false
    Pump-Ms 1600
    `$refillsAfterIdle = [int]`$ctx.ListRefillCount
    `$selAfterIdle = @(`$lv.SelectedItems | ForEach-Object { [string]`$_.Tag.Key } | Sort-Object)
    `$focusAfterIdle = [string]`$lv.FocusedItem.Tag.Key
    `$topAfterIdle = [int]`$lv.TopItem.Index
    `$expHeaderAfter = [string]`$lv.Columns[4].Text
    `$tipAfter = `$ctx.Tip.GetToolTip(`$ctx.Ctl.LinkSetup)

    # Add a new file + decision, modify a file, remove a file, and release the lock
    `$addedPath = Join-Path '$inc' 'added-mid.eml'
    [IO.File]::WriteAllText(`$addedPath, 'From: mid@x.example', (New-Object Text.UTF8Encoding(`$false)))
    `$addedSha = (Get-FileHash -LiteralPath `$addedPath -Algorithm SHA256).Hash.ToLowerInvariant()
    `$midDec = @{ record_complete = `$true; input_sha256 = `$addedSha; final_decision = 'Release'; iocs = @{ sender = 'a@b.example'; sender_domain = 'b.example'; domains = @(); urls = @(); sha256 = @() } } | ConvertTo-Json -Depth 4
    [IO.File]::WriteAllText((Join-Path '$rep' 'Decision-mid.json'), `$midDec, (New-Object Text.UTF8Encoding(`$false)))
    [IO.File]::WriteAllText((Join-Path '$inc' 'msg-01.eml'), 'From: changed@x.example', (New-Object Text.UTF8Encoding(`$false)))
    Remove-Item -LiteralPath (Join-Path '$inc' 'msg-02.eml') -Force
    `$lockStream.Dispose()
    `$lockStream = `$null
    `$swWait = [Diagnostics.Stopwatch]::StartNew()
    while (`$swWait.ElapsedMilliseconds -lt 5000) {
        [System.Windows.Forms.Application]::DoEvents()
        Start-Sleep -Milliseconds 30
        `$aRow = @(`$lv.Items | Where-Object { `$_.Tag.FileName -eq 'added-mid.eml' })[0]
        `$lRow = @(`$lv.Items | Where-Object { `$_.Tag.FileName -eq 'locked-sample.eml' })[0]
        if (`$aRow -and `$aRow.Tag.Status -eq 'Decided' -and `$lRow -and `$lRow.Tag.Status -eq 'Decided') { break }
    }

    if ((@(`$lv.SelectedItems | ForEach-Object { `$_.Tag.Key } | Sort-Object) -join ',') -ne (`$selBefore -join ',')) { throw 'Selection changed after updates' }
    if (`$focusBefore -ne `$lv.FocusedItem.Tag.Key) { throw 'Focus changed after updates' }
    if (`$topKeyBefore -ne `$lv.TopItem.Tag.Key) { throw 'Scroll changed after updates' }
    `$addedRow = @(`$lv.Items | Where-Object { `$_.Tag.FileName -eq 'added-mid.eml' })[0]
    `$lockRowAfter = @(`$lv.Items | Where-Object { `$_.Tag.FileName -eq 'locked-sample.eml' })[0]
    `$removedCount = @(`$lv.Items | Where-Object { `$_.Tag.FileName -eq 'msg-02.eml' }).Count

    Close-InboxContext `$ctx
    `$f.Dispose()
    [pscustomobject]@{
        DefaultFirst = `$defaultFirst
        DefaultArrow = `$defaultArrow
        GoodLocked = `$goodStatusWhileLocked
        LockLocked = `$lockStatusWhileLocked
        ExpRows = `$expRows
        ExpHeaderBefore = `$expHeaderBefore
        ExpHeaderAfter = `$expHeaderAfter
        RefillsDelta = (`$refillsAfterIdle - `$refills0)
        SelMatch = ((`$selBefore -join ',') -eq (`$selAfterIdle -join ','))
        FocusMatch = (`$focusBefore -eq `$focusAfterIdle)
        TopMatch = (`$topBefore -eq `$topAfterIdle)
        TopBefore = `$topBefore
        TipMatch = (`$tipBefore -eq `$tipAfter -and [bool]`$tipAfter)
        AddedStatus = if (`$addedRow) { [string]`$addedRow.Tag.Status } else { '' }
        LockAfter = if (`$lockRowAfter) { [string]`$lockRowAfter.Tag.Status } else { '' }
        RemovedCount = `$removedCount
    } | ConvertTo-Json -Compress
} finally {
    if (`$lockStream) { `$lockStream.Dispose() }
}
"@
        $r = Get-InboxChildJson (Invoke-InboxChild $body)
        $r.DefaultFirst | Should -Be '22222222-2222-4222-8222-222222222222\bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'
        $r.DefaultArrow | Should -Match '^Received '
        $r.GoodLocked | Should -Be 'Decided'
        $r.LockLocked | Should -Be 'New'
        $r.ExpRows | Should -Be @('24-12', '08-01')
        $r.ExpHeaderBefore | Should -Match '^Expires '
        $r.ExpHeaderAfter | Should -Be $r.ExpHeaderBefore
        $r.RefillsDelta | Should -Be 0
        $r.SelMatch | Should -BeTrue
        $r.FocusMatch | Should -BeTrue
        $r.TopBefore | Should -BeGreaterThan 0
        $r.TopMatch | Should -BeTrue
        $r.TipMatch | Should -BeTrue
        $r.AddedStatus | Should -Be 'Decided'
        $r.LockAfter | Should -Be 'Decided'
        $r.RemovedCount | Should -Be 0
    }

    It 'keeps hashing when a file is added while HashWork is already running' {
        $work = Join-Path $TestDrive ('iw-midhash-' + [guid]::NewGuid().ToString('N'))
        $inc = Join-Path $work 'Incoming'
        $rep = Join-Path $work 'Reports'
        $st = Join-Path $work 'State'
        New-Item -ItemType Directory -Force -Path $inc, $rep, $st | Out-Null
        $f1 = Join-Path $inc 'first.eml'
        $f2 = Join-Path $inc 'second.eml'
        [IO.File]::WriteAllText($f1, 'From: one@x.example', (New-Object Text.UTF8Encoding($false)))
        [IO.File]::WriteAllText($f2, 'From: two@x.example', (New-Object Text.UTF8Encoding($false)))
        $sha2 = (Get-FileHash -LiteralPath $f2 -Algorithm SHA256).Hash.ToLowerInvariant()
        $d2 = @{ record_complete = $true; input_sha256 = $sha2; final_decision = 'Release'; iocs = @{ sender = 'a@b.example'; sender_domain = 'b.example'; domains = @(); urls = @(); sha256 = @() } } | ConvertTo-Json -Depth 4
        [IO.File]::WriteAllText((Join-Path $rep 'Decision-two.json'), $d2, (New-Object Text.UTF8Encoding($false)))

        $body = @"
`$ErrorActionPreference = 'Stop'
`$env:QRA_DPI_MODE = 'system'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
. '$script:InboxWinPath' -NoAutoStart
`$ctx = Initialize-InboxWindow -Incoming '$inc' -Reports '$rep' -StateDir '$st'
`$f = `$ctx.Form
`$f.ShowInTaskbar = `$false; `$f.Opacity = 0; `$f.StartPosition = 'Manual'; `$f.Location = New-Object System.Drawing.Point(-32000, -32000)
# Inject an in-flight HashWork to simulate a change arriving mid-run
`$ctx.HashWork = Start-QraWork { Start-Sleep -Milliseconds 350 }
`$f.Show()
`$sw = [Diagnostics.Stopwatch]::StartNew()
`$status2 = ''
while (`$sw.ElapsedMilliseconds -lt 4000) {
    [System.Windows.Forms.Application]::DoEvents()
    Start-Sleep -Milliseconds 30
    `$row = @(`$ctx.Rows | Where-Object { `$_.FileName -eq 'second.eml' })[0]
    if (`$row -and `$row.Status -eq 'Decided') { `$status2 = 'Decided'; break }
}
Close-InboxContext `$ctx
`$f.Dispose()
[pscustomobject]@{ Status2 = `$status2 } | ConvertTo-Json -Compress
"@
        $r = Get-InboxChildJson (Invoke-InboxChild $body)
        $r.Status2 | Should -Be 'Decided'
    }

    It 'handles 500 decision files off the UI thread without stalling ticks' {
        $work = Join-Path $TestDrive ('iw-500-' + [guid]::NewGuid().ToString('N'))
        $inc = Join-Path $work 'Incoming'
        $rep = Join-Path $work 'Reports'
        $st = Join-Path $work 'State'
        New-Item -ItemType Directory -Force -Path $inc, $rep, $st | Out-Null
        $sample = Join-Path $inc 'target.eml'
        [IO.File]::WriteAllText($sample, 'From: target@x.example', (New-Object Text.UTF8Encoding($false)))
        $sha = (Get-FileHash -LiteralPath $sample -Algorithm SHA256).Hash.ToLowerInvariant()
        for ($i = 1; $i -le 499; $i++) {
            $fakeSha = ('{0:x64}' -f $i)
            $d = '{"record_complete":true,"input_sha256":"' + $fakeSha + '","final_decision":"Release","iocs":{}}'
            [IO.File]::WriteAllText((Join-Path $rep ('Decision-{0:D4}.json' -f $i)), $d, (New-Object Text.UTF8Encoding($false)))
        }
        $dHit = '{"record_complete":true,"input_sha256":"' + $sha + '","final_decision":"Release","iocs":{}}'
        [IO.File]::WriteAllText((Join-Path $rep 'Decision-0500.json'), $dHit, (New-Object Text.UTF8Encoding($false)))

        $body = @"
`$ErrorActionPreference = 'Stop'
`$env:QRA_DPI_MODE = 'system'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
. '$script:InboxWinPath' -NoAutoStart
`$paint = [Diagnostics.Stopwatch]::StartNew()
`$ctx = New-InboxStartup '$inc' '$rep' '$st' ''
`$f = `$ctx.Form
`$f.ShowInTaskbar = `$false; `$f.StartPosition = 'Manual'; `$f.Location = New-Object System.Drawing.Point(-32000, -32000)
`$f.Add_Paint({ if (`$paint.IsRunning) { `$paint.Stop() } })
`$f.Show()
`$f.Refresh()
`$maxGap = 0
`$scanPumps = 0
`$status = ''
`$total = [Diagnostics.Stopwatch]::StartNew()
while (`$total.ElapsedMilliseconds -lt 6000) {
    `$t0 = [Diagnostics.Stopwatch]::StartNew()
    [System.Windows.Forms.Application]::DoEvents()
    `$t0.Stop()
    if (`$ctx.ScanWork) { `$scanPumps++ }
    if (`$t0.ElapsedMilliseconds -gt `$maxGap) { `$maxGap = `$t0.ElapsedMilliseconds }
    `$row = @(`$ctx.Rows | Where-Object { `$_.FileName -eq 'target.eml' })[0]
    if (`$row -and `$row.Status -eq 'Decided') { `$status = 'Decided'; break }
    Start-Sleep -Milliseconds 15
}
Close-InboxContext `$ctx
`$f.Dispose()
[pscustomobject]@{ PaintMs = `$paint.ElapsedMilliseconds; DecidedMs = `$total.ElapsedMilliseconds; Status = `$status; MaxGapMs = [int]`$maxGap; ScanPumps = [int]`$scanPumps } | ConvertTo-Json -Compress
"@
        $r = Get-InboxChildJson (Invoke-InboxChild $body)
        $r.Status | Should -Be 'Decided'
        Write-Information -InformationAction Continue "500 decisions. First paint $($r.PaintMs) ms, decided after paint $($r.DecidedMs) ms, longest pump $($r.MaxGapMs) ms"
        $r.PaintMs | Should -BeGreaterThan 0
        $r.ScanPumps | Should -BeGreaterOrEqual 1
        $r.MaxGapMs | Should -BeLessThan 750
    }

    It 'persists error text across timer ticks in both list and empty-card layouts until dismissed' {
        $work = Join-Path $TestDrive ('iw-err-' + [guid]::NewGuid().ToString('N'))
        $inc = Join-Path $work 'Incoming'
        $rep = Join-Path $work 'Reports'
        $st = Join-Path $work 'State'
        New-Item -ItemType Directory -Force -Path $inc, $rep, $st | Out-Null

        $body = @"
`$ErrorActionPreference = 'Stop'
`$env:QRA_DPI_MODE = 'system'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
. '$script:InboxWinPath' -NoAutoStart
`$ctx = Initialize-InboxWindow -Incoming '$inc' -Reports '$rep' -StateDir '$st'
`$f = `$ctx.Form
`$f.ShowInTaskbar = `$false; `$f.Opacity = 0; `$f.StartPosition = 'Manual'; `$f.Location = New-Object System.Drawing.Point(-32000, -32000)
`$f.Show()
# Empty-card mode error persistence
Invoke-InboxSafe `$ctx { throw 'boom-empty' }
`$sw = [Diagnostics.Stopwatch]::StartNew()
while (`$sw.ElapsedMilliseconds -lt 1200) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 25 }
`$emptyErr = [string]`$ctx.Ctl.LblNotice.Text
`$emptyErrVis = [bool]`$ctx.Ctl.NoticeBar.Visible
# Switch to list mode with 2 rows and test error persistence + clear on selection change
`$ctx.RemoteRows = @(
    [pscustomobject]@{ ExportIdentity = '11111111-1111-4111-8111-111111111111\aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'; Received = [datetime]'2026-12-24 09:00'; Expires = [datetime]'2027-01-08'; Sender = 'a@x.example'; Subject = 'One'; QuarantineTypes = 'Spam'; Recipients = @('u@corp.example'); CopiesText = '1 pending' }
    [pscustomobject]@{ ExportIdentity = '22222222-2222-4222-8222-222222222222\bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'; Received = [datetime]'2026-12-24 08:00'; Expires = [datetime]'2027-01-08'; Sender = 'b@x.example'; Subject = 'Two'; QuarantineTypes = 'Spam'; Recipients = @('u@corp.example'); CopiesText = '1 pending' }
)
Sync-InboxRow `$ctx
Invoke-InboxSafe `$ctx { throw 'boom-list' }
`$sw.Restart()
while (`$sw.ElapsedMilliseconds -lt 1200) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 25 }
`$listErr = [string]`$ctx.Ctl.LblNotice.Text
# A warning outlives a selection change and goes with Dismiss
`$ctx.Ctl.List.Items[0].Selected = `$true
[System.Windows.Forms.Application]::DoEvents()
`$listErrAfterSel = [string]`$ctx.Ctl.LblNotice.Text
`$ctx.Ctl.BtnNotice.PerformClick()
`$afterDismiss = [string]`$ctx.Ctl.LblNotice.Text
Close-InboxContext `$ctx
`$f.Dispose()
[pscustomobject]@{ EmptyErr = `$emptyErr; EmptyErrVis = `$emptyErrVis; ListErr = `$listErr; ListErrAfterSel = `$listErrAfterSel; AfterDismiss = `$afterDismiss } | ConvertTo-Json -Compress
"@
        $r = Get-InboxChildJson (Invoke-InboxChild $body)
        $r.EmptyErrVis | Should -BeTrue
        $r.EmptyErr | Should -Match 'Could not complete'
        $r.ListErr | Should -Match 'Could not complete'
        $r.ListErrAfterSel | Should -Match 'Could not complete'
        $r.AfterDismiss | Should -Not -Match 'Could not complete'
    }

    It 'routes Enter to a focused button instead of Primary, and to Primary when List is focused' {
        $body = @"
`$ErrorActionPreference = 'Stop'
`$env:QRA_DPI_MODE = 'system'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
. '$script:InboxWinPath' -NoAutoStart
`$ctx = Initialize-InboxWindow -Incoming (Join-Path `$env:TEMP 'qra-iw-none') -Reports (Join-Path `$env:TEMP 'qra-iw-none') -StateDir (Join-Path `$env:TEMP 'qra-iw-none') -NoAutoStart
`$f = `$ctx.Form
`$f.ShowInTaskbar = `$false; `$f.Opacity = 0; `$f.StartPosition = 'Manual'; `$f.Location = New-Object System.Drawing.Point(-32000, -32000)
Sync-InboxDemoState `$ctx 'no-export'
`$f.Show()
`$script:priHits = 0; `$script:otherHits = 0
`$btnOther = New-QraButton 'Test' 'Secondary'
`$btnOther.SetBounds(10, 10, 80, 30)
`$btnOther.Add_Click({ `$script:otherHits++ })
`$f.Controls.Add(`$btnOther)
`$btnOther.BringToFront()
`$ctx.Ctl.BtnPrimary.Add_Click({ `$script:priHits++ })
`$onKey = [System.Windows.Forms.Control].GetMethod('OnKeyDown', [Reflection.BindingFlags]'NonPublic,Instance')
`$procKey = [System.Windows.Forms.Control].GetMethod('ProcessDialogKey', [Reflection.BindingFlags]'NonPublic,Instance')
function Start-Process([string]`$FilePath) { `$script:opened = `$FilePath }
# Focus non-primary button and press Enter
`$null = `$btnOther.Focus()
`$ke1 = [System.Windows.Forms.KeyEventArgs]::new([System.Windows.Forms.Keys]::Enter)
[void]`$onKey.Invoke(`$f, @(`$ke1))
[void]`$procKey.Invoke(`$btnOther, @([System.Windows.Forms.Keys]::Enter))
`$afterBtn = [pscustomobject]@{ Pri = `$script:priHits; Other = `$script:otherHits }
# Focus list and press Enter
`$null = `$ctx.Ctl.List.Focus()
`$ke2 = [System.Windows.Forms.KeyEventArgs]::new([System.Windows.Forms.Keys]::Enter)
[void]`$onKey.Invoke(`$f, @(`$ke2))
`$afterList = [pscustomobject]@{ Pri = `$script:priHits; Other = `$script:otherHits }
Close-InboxContext `$ctx
`$f.Dispose()
[pscustomobject]@{ Opened = `$script:opened; BtnPri = `$afterBtn.Pri; BtnOther = `$afterBtn.Other; ListPri = `$afterList.Pri; ListOther = `$afterList.Other } | ConvertTo-Json -Compress
"@
        $r = Get-InboxChildJson (Invoke-InboxChild $body)
        $r.Opened | Should -Be 'https://security.microsoft.com/quarantine'
        $r.BtnPri | Should -Be 0
        $r.BtnOther | Should -Be 1
        $r.ListPri | Should -Be 1
        $r.ListOther | Should -Be 1
    }

    It 'displays shortened BlockReason under 20 words with full reason in tooltip' {
        $longReason = 'No block entries could be built because all candidate sender domains and attachment hashes matched protected internal rules in the configured host policy file today.'
        $body = @"
`$ErrorActionPreference = 'Stop'
`$env:QRA_DPI_MODE = 'system'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
. '$script:InboxWinPath' -NoAutoStart
`$ctx = Initialize-InboxWindow -Incoming (Join-Path `$env:TEMP 'qra-iw-none') -Reports (Join-Path `$env:TEMP 'qra-iw-none') -StateDir (Join-Path `$env:TEMP 'qra-iw-none') -NoAutoStart
`$l1 = [pscustomobject]@{ Name = 'blk.eml'; LastWriteTime = [datetime]'2026-12-24 09:00'; Sha256 = ('a' * 64) }
`$dec = @{ ('a' * 64) = [pscustomobject]@{ final_decision = 'Delete and block' } }
`$ctx.Rows = @(Merge-QraInboxRow -LocalFiles @(`$l1) -Decisions `$dec)
`$ctx.Rows[0].CanCopyBlock = `$false
`$ctx.Rows[0].BlockReason = '$longReason'
`$ctx.SelectedKeys = @(`$ctx.Rows[0].Key)
Sync-InboxView `$ctx
`$shown = [string]`$ctx.Ctl.LblDetail1.Text
`$words = Measure-QraWordCount `$shown
`$tip = [string]`$ctx.Tip.GetToolTip(`$ctx.Ctl.LblDetail1)
Close-InboxContext `$ctx
`$ctx.Form.Dispose()
[pscustomobject]@{ Shown = `$shown; Words = `$words; Tip = `$tip } | ConvertTo-Json -Compress
"@
        $r = Get-InboxChildJson (Invoke-InboxChild $body)
        $r.Words | Should -BeLessOrEqual 20
        $r.Tip | Should -Be $longReason
    }
}

Describe 'InboxWindow: live Exchange session, cancel, expiry, tenant switch, and sign-out' {
    It 'handles cancel, policy-block failure, capability probes, live loading, cancel discard, session expiry, tenant switch, sign-out, and list exception' {
        $work = Join-Path $TestDrive ('iw-sess-' + [guid]::NewGuid().ToString('N'))
        $inc = Join-Path $work 'Incoming'
        $rep = Join-Path $work 'Reports'
        $st = Join-Path $work 'State'
        New-Item -ItemType Directory -Force -Path $inc, $rep, $st | Out-Null
        [IO.File]::WriteAllText((Join-Path $inc 'keep-local.eml'), 'From: loc@x.example', (New-Object Text.UTF8Encoding($false)))
        for ($i = 1; $i -le 18; $i++) {
            [IO.File]::WriteAllText((Join-Path $inc ('pad-{0:D2}.eml' -f $i)), "From: p$i@x.example", (New-Object Text.UTF8Encoding($false)))
        }

        $body = @"
`$ErrorActionPreference = 'Stop'
`$env:QRA_DPI_MODE = 'system'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
. '$script:InboxWinPath' -NoAutoStart

function Wait-Until([scriptblock]`$Cond, [int]`$Ms = 6000) {
    `$sw = [Diagnostics.Stopwatch]::StartNew()
    while (`$sw.ElapsedMilliseconds -lt `$Ms) {
        [System.Windows.Forms.Application]::DoEvents()
        if (& `$Cond) { return `$true }
        Start-Sleep -Milliseconds 25
    }
    `$false
}

`$ctx = Initialize-InboxWindow -Incoming '$inc' -Reports '$rep' -StateDir '$st'
`$ctx.ModuleInstalled = `$true
`$f = `$ctx.Form
`$f.ShowInTaskbar = `$false; `$f.Opacity = 0; `$f.StartPosition = 'Manual'; `$f.Location = New-Object System.Drawing.Point(-32000, -32000)
`$f.ClientSize = New-Object System.Drawing.Size(1120, 440)
`$f.Show()
`$null = Wait-Until { `$ctx.Rows.Count -eq 19 }

# 1. Sign-in cancelled returns quietly to signed out
`$ctx.ConnectScript = { throw 'authentication_canceled: User canceled authentication.' }
Invoke-InboxConnect `$ctx
`$null = Wait-Until { -not `$ctx.Work }
`$afterCancel = [pscustomobject]@{ SignedIn = `$ctx.SignedIn; Phase = `$ctx.Phase; Banner = `$ctx.Warning.Text }

# 2. Sign-in blocked by policy (AADSTS53003) -> SignInFailed (NOT SessionExpired)
`$ctx.ConnectScript = { throw 'AADSTS53003: Access blocked by Conditional Access.' }
Invoke-InboxConnect `$ctx
`$null = Wait-Until { -not `$ctx.Work }
`$afterPolicy = [pscustomobject]@{ SignedIn = `$ctx.SignedIn; Phase = `$ctx.Phase; Msg = `$ctx.LastBar.Text; Pri = `$ctx.Ctl.BtnNotice.Text }

# 3. Sign-in success (tenant A, Full caps) + list load merges with local files while preserving sort, multi-select, and scroll
`$lv = `$ctx.Ctl.List
Invoke-InboxSort `$ctx 2
`$lv.SelectedItems.Clear()
`$lv.Items[8].Selected = `$true; `$lv.Items[10].Selected = `$true
`$lv.TopItem = `$lv.Items[6]
[System.Windows.Forms.Application]::DoEvents()
`$keepSelBefore = @(`$lv.SelectedItems | ForEach-Object { [string]`$_.Tag.Key } | Sort-Object) -join ','
`$keepSortBefore = [string]`$lv.Columns[2].Text
`$topBeforeLoad = [int]`$lv.TopItem.Index

`$ctx.ConnectScript = {
    [pscustomobject]@{
        Capabilities = [pscustomobject]@{ List = `$true; Header = `$true; Export = `$true; AcceptedDomains = `$true }
        TenantDomain = 'alpha.example'
        TenantKey    = '11111111-1111-4111-8111-111111111111'
    }
}
`$ctx.ListScript = {
    param(`$Days)
    `$null = `$Days
    Start-Sleep -Milliseconds 350
    [pscustomobject]@{
        Messages = @(
            [pscustomobject]@{ ExportIdentity = '11111111-1111-4111-8111-111111111111\aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'; Received = [datetime]'2026-12-24 10:00'; Expires = [datetime]'2027-01-08'; Sender = 'a@alpha.example'; Subject = 'Alpha One'; QuarantineTypes = 'Phish'; Recipients = @('u@alpha.example'); CopiesText = '1 pending' }
            [pscustomobject]@{ ExportIdentity = '22222222-2222-4222-8222-222222222222\bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'; Received = [datetime]'2026-12-24 09:00'; Expires = [datetime]'2027-01-08'; Sender = 'b@alpha.example'; Subject = 'Alpha Two'; QuarantineTypes = 'Spam'; Recipients = @('u@alpha.example'); CopiesText = '1 pending' }
        )
        RawPending = 2; Handled = `$false
    }
}
Invoke-InboxConnect `$ctx
`$null = Wait-Until { `$ctx.SignedIn -and -not `$ctx.Work -and `$ctx.RemoteRows.Count -eq 2 }
`$hdrAlpha = [string]`$ctx.Ctl.LblAuth.Text
`$rowsAlpha = `$ctx.Rows.Count
`$keepSelAfter = @(`$lv.SelectedItems | ForEach-Object { [string]`$_.Tag.Key } | Sort-Object) -join ','
`$keepSortAfter = [string]`$lv.Columns[2].Text
`$topAfterLoad = [int]`$lv.TopItem.Index
# Keep multi-selection during refresh + cancel mid-load (late result discarded)
`$localRow = @(`$ctx.Rows | Where-Object { `$_.FileName -eq 'keep-local.eml' })[0]
`$ctx.SelectedKeys = @(`$localRow.Key)
Sync-InboxList `$ctx
`$ctx.ListScript = {
    Start-Sleep -Milliseconds 600
    [pscustomobject]@{ Messages = @([pscustomobject]@{ ExportIdentity = '99999999-9999-4999-8999-999999999999\99999999-9999-4999-8999-999999999999'; Received = [datetime]'2026-12-24 12:00'; Expires = [datetime]'2027-01-08'; Sender = 'late@alpha.example'; Subject = 'Should Discard'; QuarantineTypes = 'Spam'; Recipients = @(); CopiesText = '1 pending' }); RawPending = 1; Handled = `$false }
}
Invoke-InboxListLoad `$ctx
`$selDuringLoad = @(`$ctx.SelectedKeys) -join ','
Start-Sleep -Milliseconds 80
Invoke-InboxListCancel `$ctx
Start-Sleep -Milliseconds 850
[System.Windows.Forms.Application]::DoEvents()
`$hasLateCancel = @(`$ctx.RemoteRows | Where-Object { `$_.Subject -eq 'Should Discard' }).Count

# 4. List exception leaves controls enabled
`$ctx.ListScript = { throw 'Transient network error.' }
Invoke-InboxListLoad `$ctx
`$null = Wait-Until { -not `$ctx.Work }
`$afterListErr = [pscustomobject]@{ Phase = `$ctx.Phase; AddOn = `$ctx.Ctl.BtnAddFiles.Enabled; RefOn = `$ctx.Ctl.BtnRefresh.Enabled }

# 5. Session expiry keeps same-tenant rows and asks to sign in again
`$ctx.ListScript = { throw 'HTTP 401 Unauthorized: access token has expired.' }
Invoke-InboxListLoad `$ctx
`$null = Wait-Until { -not `$ctx.Work }
`$afterExpiry = [pscustomobject]@{ Phase = `$ctx.Phase; Msg = [string]`$ctx.LastBar.Text; KeptRows = `$ctx.RemoteRows.Count }

# 6. Tenant switch to tenant B clears tenant A rows immediately before tenant B loads
`$ctx.ConnectScript = {
    [pscustomobject]@{
        Capabilities = [pscustomobject]@{ List = `$false; Header = `$true; Export = `$false; AcceptedDomains = `$true }
        TenantDomain = ''
        TenantKey    = '22222222-2222-4222-8222-222222222222'
    }
}
`$ctx.SelectedKeys = @(`$ctx.RemoteRows[0].ExportIdentity)
Invoke-InboxConnect `$ctx
`$null = Wait-Until { -not `$ctx.Work }
`$afterSwitch = [pscustomobject]@{ Remote = `$ctx.RemoteRows.Count; Sel = `$ctx.SelectedKeys.Count; Auth = `$ctx.Ctl.LblAuth.Text; NoticeVis = `$ctx.Ctl.NoticeBar.Visible; RefOn = `$ctx.Ctl.BtnRefresh.Enabled }

# 7. Sign out clears remote rows, keeps local files, and discards in-flight list result
`$ctx.Capabilities.List = `$true
`$ctx.ListScript = {
    Start-Sleep -Milliseconds 500
    [pscustomobject]@{ Messages = @([pscustomobject]@{ ExportIdentity = '88888888-8888-4888-8888-888888888888\88888888-8888-4888-8888-888888888888'; Received = [datetime]'2026-12-24 12:00'; Expires = [datetime]'2027-01-08'; Sender = 'late@beta.example'; Subject = 'After SignOut'; QuarantineTypes = 'Spam'; Recipients = @(); CopiesText = '1 pending' }); RawPending = 1; Handled = `$false }
}
Invoke-InboxListLoad `$ctx
Start-Sleep -Milliseconds 80
Invoke-InboxSignOut `$ctx
Start-Sleep -Milliseconds 700
[System.Windows.Forms.Application]::DoEvents()
`$afterSignOut = [pscustomobject]@{ SignedIn = `$ctx.SignedIn; Remote = `$ctx.RemoteRows.Count; Local = @(`$ctx.Rows | Where-Object { `$_.IsLocal }).Count }

Close-InboxContext `$ctx
`$f.Dispose()
[pscustomobject]@{
    Cancel = `$afterCancel; Policy = `$afterPolicy; HdrAlpha = `$hdrAlpha; RowsAlpha = `$rowsAlpha
    SelMatch = (`$keepSelBefore -eq `$keepSelAfter); SortMatch = (`$keepSortBefore -eq `$keepSortAfter -and `$keepSortBefore -match '^Subject ')
    TopBefore = `$topBeforeLoad; TopAfter = `$topAfterLoad
    SelDuringLoad = `$selDuringLoad; LocalKey = `$localRow.Key; LateCancel = `$hasLateCancel
    ListErr = `$afterListErr; Expiry = `$afterExpiry; Switch = `$afterSwitch; SignOut = `$afterSignOut
} | ConvertTo-Json -Compress -Depth 4
"@
        $r = Get-InboxChildJson (Invoke-InboxChild $body)
        $r.Cancel.SignedIn | Should -BeFalse
        $r.Cancel.Phase | Should -Be 'Ready'
        $r.Cancel.Banner | Should -BeNullOrEmpty
        $r.Policy.SignedIn | Should -BeFalse
        $r.Policy.Phase | Should -Be 'SignInFailed'
        $r.Policy.Msg | Should -Match 'Could not sign in. Try again.'
        $r.Policy.Pri | Should -Be 'Sign in'
        $r.HdrAlpha | Should -Be 'Signed in to alpha.example'
        $r.RowsAlpha | Should -Be 21
        $r.SelMatch | Should -BeTrue
        $r.SortMatch | Should -BeTrue
        $r.TopBefore | Should -BeGreaterThan 0
        $r.TopAfter | Should -BeGreaterThan 0
        $r.SelDuringLoad | Should -Be $r.LocalKey
        $r.LateCancel | Should -Be 0
        $r.ListErr.Phase | Should -Be 'ListFailed'
        $r.ListErr.AddOn | Should -BeTrue
        $r.ListErr.RefOn | Should -BeTrue
        $r.Expiry.Phase | Should -Be 'SessionExpired'
        $r.Expiry.Msg | Should -Match 'Your sign-in session expired'
        $r.Expiry.KeptRows | Should -Be 2
        $r.Switch.Remote | Should -Be 0
        $r.Switch.Sel | Should -Be 0
        $r.Switch.Auth | Should -Be 'Signed in'
        $r.Switch.NoticeVis | Should -BeTrue
        $r.Switch.RefOn | Should -BeFalse
        $r.SignOut.SignedIn | Should -BeFalse
        $r.SignOut.Remote | Should -Be 0
        $r.SignOut.Local | Should -Be 19
    }

    It 'supports SigningIn cancel and Esc, keeps local file controls during session phases, shows 1000-row cap, clears remote rows strictly on sign-in, and clears header/Refresh on expiry' {
        $work = Join-Path $TestDrive ('iw-fixes-' + [guid]::NewGuid().ToString('N'))
        $inc = Join-Path $work 'Incoming'
        $rep = Join-Path $work 'Reports'
        $st = Join-Path $work 'State'
        New-Item -ItemType Directory -Force -Path $inc, $rep, $st | Out-Null
        $fLoc = Join-Path $inc 'loc-item.eml'
        [IO.File]::WriteAllText($fLoc, 'From: loc@x.example', (New-Object Text.UTF8Encoding($false)))
        $sha = (Get-FileHash -LiteralPath $fLoc -Algorithm SHA256).Hash.ToLowerInvariant()
        $dObj = @{ record_complete = $true; input_sha256 = $sha; final_decision = 'Release'; iocs = @{ sender = 'a@b.example'; sender_domain = 'b.example'; domains = @(); urls = @(); sha256 = @() } } | ConvertTo-Json -Depth 4
        [IO.File]::WriteAllText((Join-Path $rep 'Decision-loc.json'), $dObj, (New-Object Text.UTF8Encoding($false)))

        $body = @"
`$ErrorActionPreference = 'Stop'
`$env:QRA_DPI_MODE = 'system'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
. '$script:InboxWinPath' -NoAutoStart

function Wait-Until([scriptblock]`$Cond, [int]`$Ms = 6000) {
    `$sw = [Diagnostics.Stopwatch]::StartNew()
    while (`$sw.ElapsedMilliseconds -lt `$Ms) {
        [System.Windows.Forms.Application]::DoEvents()
        if (& `$Cond) { return `$true }
        Start-Sleep -Milliseconds 25
    }
    `$false
}
function Count-Primary([System.Windows.Forms.Control]`$Root) {
    `$cnt = 0; `$q = New-Object System.Collections.Queue; `$q.Enqueue(`$Root)
    while (`$q.Count -gt 0) {
        `$par = `$q.Dequeue()
        foreach (`$k in @(`$par.Controls)) {
            if (-not `$k.Visible) { continue }
            if (`$k.GetType().FullName -eq 'QraUi.ModernButton' -and `$k.Variant.ToString() -eq 'Primary') { `$cnt++ }
            if (`$k.Controls.Count -gt 0) { `$q.Enqueue(`$k) }
        }
    }
    `$cnt
}

`$ctx = Initialize-InboxWindow -Incoming '$inc' -Reports '$rep' -StateDir '$st'
`$ctx.ModuleInstalled = `$true
`$f = `$ctx.Form
`$f.ShowInTaskbar = `$false; `$f.Opacity = 0; `$f.StartPosition = 'Manual'; `$f.Location = New-Object System.Drawing.Point(-32000, -32000)
`$f.Show()
`$null = Wait-Until { `$ctx.Rows.Count -eq 1 -and `$ctx.Rows[0].Status -eq 'Decided' }

# Fix 1: SigningIn offers Show sign-in window (Primary) + Cancel (Secondary); Cancel and Esc restore previous state & discard late result
`$ctx.ConnectScript = { Start-Sleep -Milliseconds 650; [pscustomobject]@{ Capabilities = [pscustomobject]@{ List = `$true; Header = `$true; Export = `$true; AcceptedDomains = `$true }; TenantDomain = 'late.example'; TenantKey = '99999999-9999-4999-8999-999999999999' } }
Invoke-InboxConnect `$ctx
`$firstWork = `$ctx.Work
Invoke-InboxConnect `$ctx
if (`$firstWork -ne `$ctx.Work) { throw 'A second sign-in started.' }
`$siPri = `$ctx.Ctl.BtnNotice.Text; `$siSec = `$ctx.Ctl.BtnNotice2.Text
`$siPriOn = `$ctx.Ctl.BtnNotice.Enabled -and `$ctx.Ctl.BtnNotice.Visible
`$siSecOn = `$ctx.Ctl.BtnNotice2.Enabled -and `$ctx.Ctl.BtnNotice2.Visible
# Select local file while SigningIn -> window stays usable, local file keeps its own Primary, NoticeBar has Show + Cancel
`$ctx.SelectedKeys = @(`$ctx.Rows[0].Key); Sync-InboxDetail `$ctx
`$locSignInPri = `$ctx.Ctl.BtnPrimary.Text
`$locSignInNotice = `$ctx.Ctl.LblNotice.Text
`$locSignInB1 = `$ctx.Ctl.BtnNotice.Text; `$locSignInB2 = `$ctx.Ctl.BtnNotice2.Text
`$locSignInPriCnt = Count-Primary `$f
Invoke-InboxConnectCancel `$ctx
`$afterSiCancel = [pscustomobject]@{ Phase = `$ctx.Phase; SignedIn = `$ctx.SignedIn }
Start-Sleep -Milliseconds 800; [System.Windows.Forms.Application]::DoEvents()
`$lateDiscarded = (-not `$ctx.SignedIn -and `$ctx.TenantDomain -eq '')

# Esc during SigningIn also cancels cleanly
`$ctx.SelectedKeys = @()
Invoke-InboxConnect `$ctx
`$onKey = [System.Windows.Forms.Control].GetMethod('OnKeyDown', [Reflection.BindingFlags]'NonPublic,Instance')
`$ke = [System.Windows.Forms.KeyEventArgs]::new([System.Windows.Forms.Keys]::Escape)
[void]`$onKey.Invoke(`$f, @(`$ke))
`$afterEscSi = [pscustomobject]@{ Handled = `$ke.Handled; Phase = `$ctx.Phase }
Start-Sleep -Milliseconds 800; [System.Windows.Forms.Application]::DoEvents()

# Fix 3: local file selected in SignInFailed, SessionExpired, ListFailed keeps own Primary + 1 Primary total
`$phaseChecks = @{}
foreach (`$ph in 'SignInFailed', 'SessionExpired', 'ListFailed') {
    `$ctx.SignedIn = (`$ph -ne 'SignInFailed')
    `$ctx.Phase = `$ph
    `$ctx.SelectedKeys = @(`$ctx.Rows[0].Key)
    Sync-InboxDetail `$ctx
    `$phaseChecks[`$ph] = [pscustomobject]@{ Pri = `$ctx.Ctl.BtnPrimary.Text; NoticeVis = `$ctx.Ctl.NoticeBar.Visible; NoticeBtn = `$ctx.Ctl.BtnNotice.Text; PriCnt = (Count-Primary `$f); Auth = `$ctx.Ctl.LblAuth.Text; RefOn = `$ctx.Ctl.BtnRefresh.Enabled }
}

# Fix 2: RawPending = 1000 warning stays visible without replacing selected row detail
`$ctx.SignedIn = `$true; `$ctx.Phase = 'Ready'; `$ctx.TenantDomain = 'a.example'; `$ctx.TenantKey = '11111111-1111-4111-8111-111111111111'
`$ctx.Capabilities = [pscustomobject]@{ List = `$true; Header = `$true; Export = `$true; AcceptedDomains = `$true }
`$ctx.ConnectScript = { [pscustomobject]@{ Capabilities = [pscustomobject]@{ List = `$true; Header = `$true; Export = `$true; AcceptedDomains = `$true }; TenantDomain = 'a.example'; TenantKey = '11111111-1111-4111-8111-111111111111' } }
`$ctx.ListScript = { [pscustomobject]@{ Messages = @([pscustomobject]@{ ExportIdentity = '11111111-1111-4111-8111-111111111111\aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'; Received = [datetime]'2026-12-24 10:00'; Expires = [datetime]'2027-01-08'; Sender = 'a@a.example'; Subject = 'Cap Row'; QuarantineTypes = 'Spam'; Recipients = @(); CopiesText = '1 pending' }); RawPending = 1000; Handled = `$false } }
Invoke-InboxConnect `$ctx
`$null = Wait-Until { -not `$ctx.Work -and `$ctx.RemoteRows.Count -eq 1 }
`$ctx.SelectedKeys = @(`$ctx.RemoteRows[0].ExportIdentity); Sync-InboxDetail `$ctx
`$capVis = `$ctx.Ctl.LblCapNotice.Visible; `$capText = `$ctx.Ctl.LblCapNotice.Text; `$capDet = `$ctx.Ctl.LblDetail1.Text

# Fix 4: strict remote row clearing on sign-in
# 4a: same known tenant + List=true clears old rows while new list is loading
`$ctx.ListScript = { Start-Sleep -Milliseconds 300; [pscustomobject]@{ Messages = @([pscustomobject]@{ ExportIdentity = '11111111-1111-4111-8111-111111111111\aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'; Received = [datetime]'2026-12-24 10:00'; Expires = [datetime]'2027-01-08'; Sender = 'a@a.example'; Subject = 'Kept'; QuarantineTypes = 'Spam'; Recipients = @(); CopiesText = '1 pending' }); RawPending = 1; Handled = `$false } }
`$ctx.RemoteRows = @([pscustomobject]@{ ExportIdentity = '11111111-1111-4111-8111-111111111111\aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'; Received = [datetime]'2026-12-24 10:00'; Expires = [datetime]'2027-01-08'; Sender = 'a@a.example'; Subject = 'Old'; QuarantineTypes = 'Spam'; Recipients = @(); CopiesText = '1 pending' })
Invoke-InboxConnect `$ctx
`$null = Wait-Until { `$ctx.WorkKind -eq 'list' }
`$keptSame = `$ctx.RemoteRows.Count
`$null = Wait-Until { -not `$ctx.Work }
# 4b: same known tenant + List=false clears old rows
`$ctx.ConnectScript = { [pscustomobject]@{ Capabilities = [pscustomobject]@{ List = `$false; Header = `$true; Export = `$false; AcceptedDomains = `$true }; TenantDomain = 'a.example'; TenantKey = '11111111-1111-4111-8111-111111111111' } }
Invoke-InboxConnect `$ctx; `$null = Wait-Until { -not `$ctx.Work }
`$clearedNoList = `$ctx.RemoteRows.Count
# 4c: old tenant known, new tenant unknown + List=true clears old rows immediately
`$ctx.RemoteRows = @([pscustomobject]@{ ExportIdentity = '11111111-1111-4111-8111-111111111111\aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'; Received = [datetime]'2026-12-24 10:00'; Expires = [datetime]'2027-01-08'; Sender = 'a@a.example'; Subject = 'Old'; QuarantineTypes = 'Spam'; Recipients = @(); CopiesText = '1 pending' })
`$ctx.TenantDomain = 'a.example'; `$ctx.TenantKey = '11111111-1111-4111-8111-111111111111'
`$ctx.ConnectScript = { [pscustomobject]@{ Capabilities = [pscustomobject]@{ List = `$true; Header = `$true; Export = `$true; AcceptedDomains = `$true }; TenantDomain = ''; TenantKey = '' } }
`$ctx.ListScript = { Start-Sleep -Milliseconds 350; [pscustomobject]@{ Messages = @(); RawPending = 0; Handled = `$false } }
Invoke-InboxConnect `$ctx; `$null = Wait-Until { `$ctx.WorkKind -eq 'list' }
`$clearedNewUnk = `$ctx.RemoteRows.Count
`$null = Wait-Until { -not `$ctx.Work }
# 4d: old tenant unknown, new tenant known + List=true clears old rows immediately
`$ctx.RemoteRows = @([pscustomobject]@{ ExportIdentity = '11111111-1111-4111-8111-111111111111\aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'; Received = [datetime]'2026-12-24 10:00'; Expires = [datetime]'2027-01-08'; Sender = 'a@a.example'; Subject = 'Old'; QuarantineTypes = 'Spam'; Recipients = @(); CopiesText = '1 pending' })
`$ctx.TenantDomain = ''; `$ctx.TenantKey = ''
`$ctx.ConnectScript = { [pscustomobject]@{ Capabilities = [pscustomobject]@{ List = `$true; Header = `$true; Export = `$true; AcceptedDomains = `$true }; TenantDomain = 'b.example'; TenantKey = '22222222-2222-4222-8222-222222222222' } }
Invoke-InboxConnect `$ctx; `$null = Wait-Until { `$ctx.WorkKind -eq 'list' }
`$clearedOldUnk = `$ctx.RemoteRows.Count
`$null = Wait-Until { -not `$ctx.Work }

Close-InboxContext `$ctx; `$f.Dispose()
[pscustomobject]@{
    SiPri = `$siPri; SiSec = `$siSec; SiPriOn = `$siPriOn; SiSecOn = `$siSecOn
    LocSiPri = `$locSignInPri; LocSiNotice = `$locSignInNotice; LocSiB1 = `$locSignInB1; LocSiB2 = `$locSignInB2; LocSiPriCnt = `$locSignInPriCnt
    AfterSiCancel = `$afterSiCancel; LateDiscarded = `$lateDiscarded; AfterEscSi = `$afterEscSi
    Phases = `$phaseChecks; CapVis = `$capVis; CapText = `$capText; CapDet = `$capDet
    KeptSame = `$keptSame; ClearedNoList = `$clearedNoList; ClearedNewUnk = `$clearedNewUnk; ClearedOldUnk = `$clearedOldUnk
} | ConvertTo-Json -Compress -Depth 4
"@
        $r = Get-InboxChildJson (Invoke-InboxChild $body)
        $r.SiPri | Should -Be 'Show sign-in window'
        $r.SiSec | Should -Be 'Cancel'
        $r.SiPriOn | Should -BeTrue
        $r.SiSecOn | Should -BeTrue
        $r.LocSiPri | Should -Be 'Open Defender quarantine'
        $r.LocSiNotice | Should -Be 'Waiting for you to sign in...'
        $r.LocSiB1 | Should -Be 'Show sign-in window'
        $r.LocSiB2 | Should -Be 'Cancel'
        $r.LocSiPriCnt | Should -Be 1
        $r.AfterSiCancel.Phase | Should -Be 'Ready'
        $r.AfterSiCancel.SignedIn | Should -BeFalse
        $r.LateDiscarded | Should -BeTrue
        $r.AfterEscSi.Handled | Should -BeTrue
        $r.AfterEscSi.Phase | Should -Be 'Ready'
        foreach ($ph in 'SignInFailed', 'SessionExpired', 'ListFailed') {
            $pc = $r.Phases.$ph
            $pc.Pri | Should -Be 'Open Defender quarantine' -Because $ph
            $pc.NoticeVis | Should -BeTrue -Because $ph
            $pc.PriCnt | Should -Be 1 -Because $ph
        }
        $r.Phases.SessionExpired.Auth | Should -Be 'Session expired'
        $r.Phases.SessionExpired.RefOn | Should -BeFalse
        $r.CapVis | Should -BeTrue
        $r.CapText | Should -Be 'Showing the first 1000 requests.'
        $r.CapDet | Should -Not -Match 'first 1000'
        $r.KeptSame | Should -Be 0
        $r.ClearedNoList | Should -Be 0
        $r.ClearedNewUnk | Should -Be 0
        $r.ClearedOldUnk | Should -Be 0
    }

    It 'raises zero thread exceptions when loaded in a non-global child scope' {
        $work = Join-Path $TestDrive ('iw-scope-' + [guid]::NewGuid().ToString('N'))
        $inc = Join-Path $work 'Incoming'
        $rep = Join-Path $work 'Reports'
        $st = Join-Path $work 'State'
        New-Item -ItemType Directory -Force -Path $inc, $rep, $st | Out-Null
        [IO.File]::WriteAllText((Join-Path $inc 'scope-1.eml'), 'From: s1@x.example', (New-Object Text.UTF8Encoding($false)))

        $body = @"
`$ErrorActionPreference = 'Stop'
`$env:QRA_DPI_MODE = 'system'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::SetUnhandledExceptionMode([System.Windows.Forms.UnhandledExceptionMode]::CatchException)
`$errs = New-Object System.Collections.Generic.List[string]
[AppDomain]::CurrentDomain.SetData('QraTestThreadErrs', `$errs)
[System.Windows.Forms.Application]::add_ThreadException({
    param(`$s, `$e)
    `$null = `$s
    `$list = [AppDomain]::CurrentDomain.GetData('QraTestThreadErrs')
    if (`$list) { `$list.Add([string]`$e.Exception.Message) }
})
& {
    . '$script:InboxWinPath' -NoAutoStart
    `$ctx = Initialize-InboxWindow -Incoming '$inc' -Reports '$rep' -StateDir '$st'
    `$f = `$ctx.Form
    `$f.ShowInTaskbar = `$false; `$f.Opacity = 0; `$f.StartPosition = 'Manual'; `$f.Location = New-Object System.Drawing.Point(-32000, -32000)
    `$f.Show()
    [System.Windows.Forms.Application]::DoEvents()
    # Resize triggers Add_Resize
    `$f.ClientSize = New-Object System.Drawing.Size(1020, 560)
    [System.Windows.Forms.Application]::DoEvents()
    # Wait for live 500ms timer ticks and initial scan
    `$sw = [Diagnostics.Stopwatch]::StartNew()
    while (`$sw.ElapsedMilliseconds -lt 1200) {
        [System.Windows.Forms.Application]::DoEvents()
        Start-Sleep -Milliseconds 25
    }
    # ColumnClick via non-public OnColumnClick
    `$onCol = [System.Windows.Forms.ListView].GetMethod('OnColumnClick', [Reflection.BindingFlags]'NonPublic,Instance')
    [void]`$onCol.Invoke(`$ctx.Ctl.List, @([System.Windows.Forms.ColumnClickEventArgs]::new(1)))
    # Select row triggers SelectedIndexChanged
    if (`$ctx.Ctl.List.Items.Count -gt 0) {
        `$ctx.Ctl.List.Items[0].Selected = `$true
        [System.Windows.Forms.Application]::DoEvents()
    }
    # Trigger FileSystemWatcher with a new file
    [IO.File]::WriteAllText((Join-Path '$inc' 'scope-2.eml'), 'From: s2@x.example', (New-Object Text.UTF8Encoding(`$false)))
    `$sw.Restart()
    while (`$sw.ElapsedMilliseconds -lt 900) {
        [System.Windows.Forms.Application]::DoEvents()
        Start-Sleep -Milliseconds 25
    }
    # Click More, then KeyDown Esc
    `$ctx.Ctl.BtnMore.PerformClick()
    [System.Windows.Forms.Application]::DoEvents()
    `$onKey = [System.Windows.Forms.Control].GetMethod('OnKeyDown', [Reflection.BindingFlags]'NonPublic,Instance')
    `$ke = [System.Windows.Forms.KeyEventArgs]::new([System.Windows.Forms.Keys]::Escape)
    [void]`$onKey.Invoke(`$f, @(`$ke))
    [System.Windows.Forms.Application]::DoEvents()
    if (`$ctx.MoreMenu.Visible) { `$ctx.MoreMenu.Close() }
    # Paint LinkSetup
    `$bmp = New-Object System.Drawing.Bitmap(120, 40)
    `$g = [System.Drawing.Graphics]::FromImage(`$bmp)
    `$onPaint = [System.Windows.Forms.Control].GetMethod('OnPaint', [Reflection.BindingFlags]'NonPublic,Instance')
    [void]`$onPaint.Invoke(`$ctx.Ctl.LinkSetup, @([System.Windows.Forms.PaintEventArgs]::new(`$g, `$ctx.Ctl.LinkSetup.ClientRectangle)))
    `$g.Dispose(); `$bmp.Dispose()
    # DPI relayout callback
    [void](Register-QraDpiWindow -Form `$f -Dpi 96 -Relayout { param(`$frm) Sync-InboxLayout `$frm.Tag })
    Invoke-QraDpiChange `$f 120 `$null
    Invoke-QraDpiChange `$f 96 `$null
    Close-InboxContext `$ctx
    `$f.Dispose()
}
[pscustomobject]@{ Errors = @(`$errs) } | ConvertTo-Json -Compress -Depth 4
"@
        $r = Get-InboxChildJson (Invoke-InboxChild $body)
        $r.Errors | Should -BeNullOrEmpty -Because ($r.Errors -join '; ')
    }

    It 'registers the fonts of screens built after the window, so another monitor cannot shrink them' {
        $body = @"
`$ErrorActionPreference = 'Stop'
. '$script:InboxWinPath' -NoAutoStart
`$ctx = Initialize-InboxWindow -Incoming '$TestDrive\Incoming' -Reports '$TestDrive\Reports' -StateDir '$TestDrive\State' -NoAutoStart
`$f = `$ctx.Form
try {
    `$f.ShowInTaskbar = `$false; `$f.Opacity = 0; `$f.StartPosition = 'Manual'; `$f.Location = New-Object System.Drawing.Point(-32000, -32000)
    `$registered = [bool](Register-QraDpiWindow -Form `$f -Relayout { param(`$frm) Sync-InboxLayout `$frm.Tag })
    `$f.Show()
    Initialize-InboxSetup `$ctx
    Initialize-InboxHeaderView `$ctx
    Initialize-InboxBlockView `$ctx
    `$ctx.Block = @{ Subject = 'Invoice'; Sender = 'a@bad[.]example'; Model = [pscustomobject]@{
        Groups = @([pscustomobject]@{ Name = 'URLs'; Values = @('l.bad.example'); Shown = @('l[.]bad[.]example'); Batches = @([pscustomobject]@{ Label = 'Copy'; Values = @('l.bad.example') }) })
        LeftOut = @([pscustomobject]@{ Value = 'x'; Reason = 'contains a space' }) } }
    Initialize-InboxBlockRow `$ctx
    `$known = `$script:QraDpiForms[`$f].BaseFonts
    `$missing = @(foreach (`$view in `$ctx.Setup.Panel, `$ctx.HeaderUi.Panel, `$ctx.BlockUi.Panel) {
        Get-QraControlList `$view | Where-Object { (Test-QraFontExplicit `$_) -and -not `$known.ContainsKey(`$_) } | ForEach-Object { "`$(`$_.GetType().Name) `$(`$_.Text)" } })
    [pscustomobject]@{ Registered = `$registered; Missing = `$missing; Subject = [Math]::Round(`$ctx.BlockUi.Subject.Font.Size / `$ctx.BlockUi.Instruction.Font.Size, 2)
        Kept = [Math]::Round([double]`$known[`$ctx.BlockUi.Subject].Size96 / [Math]::Max(0.001, [double]`$known[`$ctx.BlockUi.Instruction].Size96), 2) } | ConvertTo-Json -Compress
} finally { Close-InboxContext `$ctx; `$f.Dispose() }
"@
        $r = Get-InboxChildJson (Invoke-InboxChild $body)
        $r.Registered | Should -BeTrue
        @($r.Missing) | Should -BeNullOrEmpty
        $r.Kept | Should -Be $r.Subject -Because 'the remembered size is the size on screen'
    }

    It 'renders mixed recipients and copies supported files without overwriting existing inputs' {
        $body = @"
`$ErrorActionPreference = 'Stop'
. '$script:InboxWinPath' -NoAutoStart
`$ctx = Initialize-InboxWindow -Incoming '$TestDrive\Incoming' -Reports '$TestDrive\Reports' -StateDir '$TestDrive\State' -NoAutoStart
try {
    Sync-InboxDemoState `$ctx 'no-export'
    `$ctx.Rows[0].Recipients = @([pscustomobject]@{ Address = 'a@example.org'; Kind = 'Pending' }, 'b@example.org')
    Sync-InboxDetail `$ctx
    `$sub = `$ctx.Ctl.LblDetSub.Text
    Sync-InboxDemoState `$ctx 'signedout'
    `$paths = @('$TestDrive\one.zip', '$TestDrive\two.eml', '$TestDrive\three.txt')
    foreach (`$path in `$paths) { [IO.File]::WriteAllText(`$path, 'original') }
    Import-InboxFile `$ctx `$paths
    `$count = `$ctx.Rows.Count
    [IO.File]::WriteAllText(`$paths[0], 'changed')
    Import-InboxFile `$ctx @(`$paths[0])
    [pscustomobject]@{ Sub = `$sub; Count = `$count; Copy = [IO.File]::ReadAllText('$TestDrive\Incoming\one.zip'); Warning = `$ctx.Warning.Text } | ConvertTo-Json -Compress
} finally { Close-InboxContext `$ctx; `$ctx.Form.Dispose() }
"@
        $r = Get-InboxChildJson (Invoke-InboxChild $body)
        $r.Sub | Should -Be 'billing@invoice-pay.example to a@example.org, b@example.org - 1 pending'
        $r.Count | Should -Be 2
        $r.Copy | Should -Be 'original'
        $r.Warning | Should -Match 'Skipped 1'
    }

    It 'contains no GetNewClosure calls in InboxWindow.ps1' {
        $src = [IO.File]::ReadAllText($script:InboxWinPath)
        @([regex]::Matches($src, 'GetNewClosure\s*\(')).Count | Should -Be 0 -Because 'GetNewClosure detaches event handlers from child script scope when launched via & from Launcher.ps1'
    }

    It 'requests close only for a unique new owned prompt via Cancel and Esc' {
        $body = @"
`$ErrorActionPreference = 'Stop'
. '$script:InboxWinPath' -NoAutoStart
`$ctx = Initialize-InboxWindow -Incoming '$TestDrive\Incoming' -Reports '$TestDrive\Reports' -StateDir '$TestDrive\State' -NoAutoStart
`$ctx.Form.ShowInTaskbar = `$false; `$ctx.Form.Opacity = 0; `$ctx.Form.Show()
`$script:prompts = @()
function New-TestPrompt(`$owner) {
    `$p = New-Object System.Windows.Forms.Form
    `$p.ShowInTaskbar = `$false; `$p.Opacity = 0
    if (`$owner) { `$p.Show(`$owner) } else { `$p.Show() }
    `$script:prompts += `$p
    `$p
}
try {
    `$script:RrFrameFinder = { foreach (`$p in `$script:prompts) { if (`$p.Visible) { `$p.Handle.ToInt64() } } }
    `$ctx.ConnectScript = { Start-Sleep -Seconds 15 }
    `$old = New-TestPrompt `$ctx.Form
    Invoke-InboxConnect `$ctx
    `$first = New-TestPrompt `$ctx.Form
    `$other = New-TestPrompt `$null
    `$ctx.Ctl.BtnNotice2.PerformClick()
    [System.Windows.Forms.Application]::DoEvents()
    if (-not `$first.IsDisposed) { throw 'Cancel did not close the new owned prompt' }
    for (`$i=0; `$ctx.Disconnect -and `$i -lt 100; `$i++) { Step-InboxSessionWork `$ctx; Start-Sleep -Milliseconds 30 }
    Invoke-InboxConnect `$ctx
    `$second = New-TestPrompt `$ctx.Form
    `$onKey = [System.Windows.Forms.Control].GetMethod('OnKeyDown', [Reflection.BindingFlags]'NonPublic,Instance')
    [void]`$onKey.Invoke(`$ctx.Form, @([System.Windows.Forms.KeyEventArgs]::new([System.Windows.Forms.Keys]::Escape)))
    [System.Windows.Forms.Application]::DoEvents()
    if (-not `$second.IsDisposed) { throw 'Esc did not close the new owned prompt' }
    for (`$i=0; `$ctx.Disconnect -and `$i -lt 100; `$i++) { Step-InboxSessionWork `$ctx; Start-Sleep -Milliseconds 30 }
    Invoke-InboxConnect `$ctx
    `$a = New-TestPrompt `$ctx.Form
    `$b = New-TestPrompt `$ctx.Form
    Invoke-InboxConnectCancel `$ctx
    [System.Windows.Forms.Application]::DoEvents()
    [pscustomobject]@{ Old = `$old.Visible; Other = `$other.Visible; Ambiguous = `$a.Visible -and `$b.Visible; Idle = -not `$ctx.Work } | ConvertTo-Json -Compress
} finally {
    foreach (`$p in `$script:prompts) { `$p.Dispose() }
    Close-InboxContext `$ctx; `$ctx.Form.Dispose()
}
"@
        $r = Get-InboxChildJson (Invoke-InboxChild $body)
        $r.Old | Should -BeTrue
        $r.Other | Should -BeTrue
        $r.Ambiguous | Should -BeTrue
        $r.Idle | Should -BeTrue
    }

    It 'raises only the previous sign-in frame on retry and clears its progress bar after close' {
        $body = @"
`$ErrorActionPreference = 'Stop'
. '$script:InboxWinPath' -NoAutoStart
`$ctx = Initialize-InboxWindow -Incoming '$TestDrive\Incoming' -Reports '$TestDrive\Reports' -StateDir '$TestDrive\State' -NoAutoStart
`$ctx.Form.ShowInTaskbar = `$false; `$ctx.Form.Opacity = 0; `$ctx.Form.Show()
try {
    `$script:frames = @(11)
    `$script:RrFrameFinder = { `$script:frames }
    `$script:RrFrameBringer = { param(`$h); `$script:raised = `$h; `$true }
    `$ctx.ConnectScript = { Start-Sleep -Milliseconds 500 }
    Invoke-InboxConnect `$ctx
    `$script:frames = @(11,22)
    Invoke-InboxConnectCancel `$ctx
    Invoke-InboxConnect `$ctx
    `$shown = `$ctx.Ctl.SpNotice.Visible -and `$ctx.Ctl.BtnNotice.Visible -and -not `$ctx.Work
    `$label = `$ctx.Ctl.LblNotice.Text
    `$script:frames = @(11)
    for (`$i=0; `$ctx.WaitingForClose -and `$i -lt 300; `$i++) { Step-InboxSessionWork `$ctx; Start-Sleep -Milliseconds 30 }
    [pscustomobject]@{ Raised = `$script:raised; Shown = `$shown; Label = `$label; Cleared = -not `$ctx.Ctl.NoticeBar.Visible } | ConvertTo-Json -Compress
} finally { Close-InboxContext `$ctx; `$ctx.Form.Dispose() }
"@
        $r = Get-InboxChildJson (Invoke-InboxChild $body)
        $r.Raised | Should -Be 22
        $r.Shown | Should -BeTrue
        $r.Label | Should -Match '^Close the previous Microsoft'
        $r.Cleared | Should -BeTrue
    }

    It 'shows disabled hover help only for Analyze in Sandbox and keeps Setup active' {
        $body = @"
`$ErrorActionPreference = 'Stop'
`$env:QRA_DPI_MODE = 'system'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
. '$script:InboxWinPath' -NoAutoStart
`$ctx = Initialize-InboxWindow -Incoming (Join-Path `$env:TEMP 'qra-iw-none') -Reports (Join-Path `$env:TEMP 'qra-iw-none') -StateDir (Join-Path `$env:TEMP 'qra-iw-none') -NoAutoStart
`$f = `$ctx.Form
`$f.ShowInTaskbar = `$false; `$f.Opacity = 0; `$f.StartPosition = 'Manual'; `$f.Location = New-Object System.Drawing.Point(-32000, -32000)
Sync-InboxDemoState `$ctx 'full'
`$f.Show()
foreach (`$item in `$ctx.Ctl.List.Items) { `$item.Selected = (`$item.Tag.HeaderChip.Code -eq 'look_closer') }
[System.Windows.Forms.Application]::DoEvents()
`$ctx.HoverTip.Dispose()
`$ctx.HoverTip = [pscustomobject]@{ Message = '' }
`$ctx.HoverTip | Add-Member ScriptMethod Show { param(`$message, `$parent, `$x, `$y); `$this.Message = `$message }
`$ctx.HoverTip | Add-Member ScriptMethod Hide { `$this.Message = '' }
`$ctx.HoverTip | Add-Member ScriptMethod Dispose {}
# An exporter can analyze a request without a file, so a pending launch is what disables the button here.
`$ctx.QueuePending = @([pscustomobject]@{ file_name = 'a.zip'; sha256 = '' }); Sync-InboxDetail `$ctx
`$onMove = [System.Windows.Forms.Control].GetMethod('OnMouseMove', [Reflection.BindingFlags]'NonPublic,Instance')
`$onLeave = [System.Windows.Forms.Control].GetMethod('OnMouseLeave', [Reflection.BindingFlags]'NonPublic,Instance')
`$sx = [int](`$ctx.Ctl.LinkSetup.Left + `$ctx.Ctl.LinkSetup.Width / 2)
`$sy = [int](`$ctx.Ctl.LinkSetup.Top + `$ctx.Ctl.LinkSetup.Height / 2)
[void]`$onMove.Invoke(`$ctx.Ctl.Header, @([System.Windows.Forms.MouseEventArgs]::new([System.Windows.Forms.MouseButtons]::None, 0, `$sx, `$sy, 0)))
`$setupActive = (`$ctx.ActiveDisabledTipCtl -eq `$ctx.Ctl.LinkSetup)
`$setupTip = `$ctx.HoverTip.Message
[void]`$onMove.Invoke(`$ctx.Ctl.Header, @([System.Windows.Forms.MouseEventArgs]::new([System.Windows.Forms.MouseButtons]::None, 0, 1, 1, 0)))
`$setupCleared = (`$null -eq `$ctx.ActiveDisabledTipCtl)
`$px = [int](`$ctx.Ctl.BtnPrimary.Left + `$ctx.Ctl.BtnPrimary.Width / 2)
`$py = [int](`$ctx.Ctl.BtnPrimary.Top + `$ctx.Ctl.BtnPrimary.Height / 2)
[void]`$onMove.Invoke(`$ctx.Ctl.DetailCard, @([System.Windows.Forms.MouseEventArgs]::new([System.Windows.Forms.MouseButtons]::None, 0, `$px, `$py, 0)))
`$priText = [string]`$ctx.Ctl.BtnPrimary.Text
`$priActive = (`$ctx.ActiveDisabledTipCtl -eq `$ctx.Ctl.BtnPrimary)
`$priTip = `$ctx.HoverTip.Message
[void]`$onLeave.Invoke(`$ctx.Ctl.DetailCard, @([EventArgs]::Empty))
`$priCleared = (`$null -eq `$ctx.ActiveDisabledTipCtl -and -not `$ctx.HoverTip.Message)
Close-InboxContext `$ctx
`$f.Dispose()
[pscustomobject]@{ SetupActive = `$setupActive; SetupTip = `$setupTip; SetupCleared = `$setupCleared; PriText = `$priText; PriActive = `$priActive; PriTip = `$priTip; PriCleared = `$priCleared } | ConvertTo-Json -Compress
"@
        $r = Get-InboxChildJson (Invoke-InboxChild $body)
        $r.SetupActive | Should -BeFalse
        $r.SetupTip | Should -BeNullOrEmpty
        $r.SetupCleared | Should -BeTrue
        $r.PriText | Should -Be 'Analyze in Sandbox'
        $r.PriActive | Should -BeTrue
        $r.PriTip | Should -Match 'Wait for Windows Sandbox'
        $r.PriCleared | Should -BeTrue
    }

    It 'signals the launcher splash from the child script while the Inbox is still open' {
        $body = @"
`$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
`$shared = @{ State = [hashtable]::Synchronized(@{ Close = `$false; Status = '' }); Form = `$null }
`$timer = New-Object System.Windows.Forms.Timer
`$timer.Interval = 250
`$timer.Tag = `$shared
`$timer.Add_Tick({
    param(`$sender)
    `$window = [System.Windows.Forms.Application]::OpenForms | Select-Object -First 1
    if (`$window -and `$window.Visible) {
        # Queued ticks can run before Shown: wait for the signal, with a deadline, while the Inbox is still open.
        if (-not `$sender.Tag.Deadline) { `$sender.Tag.Deadline = [DateTime]::UtcNow.AddSeconds(20) }
        if (-not `$sender.Tag.State.Close -and [DateTime]::UtcNow -lt `$sender.Tag.Deadline) { return }
        `$sender.Stop()
        `$sender.Tag.ClosedWhenVisible = `$sender.Tag.State.Close
        `$window.Close()
    }
})
`$timer.Start()
try {
    & '$script:InboxWinPath' -NoAutoStart -SkipMutex -LauncherSplash `$shared -Incoming '$TestDrive\Incoming' -Reports '$TestDrive\Reports' -StateDir '$TestDrive\State'
} finally { `$timer.Dispose() }
`$shared | ConvertTo-Json -Compress
"@
        $r = Get-InboxChildJson (Invoke-InboxChild $body)
        $r.ClosedWhenVisible | Should -BeTrue
    }

    It 'starts Launcher splash before invoking InboxWindow, sets AutoScaleMode None, and preserves console HWND across handoff' {
        $launcherSrc = [IO.File]::ReadAllText($script:LauncherPath)
        $splashPos = $launcherSrc.IndexOf('Start-LauncherSplash')
        $inboxMatch = [regex]::Match($launcherSrc, '(?m)^if \(\$Inbox\) \{')
        $inboxMatch.Success | Should -BeTrue
        $inboxPos = $inboxMatch.Index
        $splashPos | Should -BeGreaterThan 0
        $inboxPos | Should -BeGreaterThan $splashPos -Because 'Launcher.ps1 -Inbox must start the splash before launching InboxWindow.ps1'

        $inboxSrc = [IO.File]::ReadAllText($script:InboxWinPath)
        $inboxSrc | Should -Match '\$form\.AutoScaleMode\s*=\s*''None'''
        $inboxSrc | Should -Match '\[switch\]\$SkipMutex'

        $engSrc = [IO.File]::ReadAllText((Join-Path $script:AppDir 'PowerShellEngine.ps1'))
        $engSrc | Should -Not -Match 'CreateNoWindow\s*=\s*\$true'
        $engSrc | Should -Match 'WindowStyle\s*=\s*\[System\.Diagnostics\.ProcessWindowStyle\]::Minimized'
    }

    It 'keeps sanitized sign-in error in tooltip without changing the SignInFailed message' {
        $work = Join-Path $TestDrive ('iw-sitip-' + [guid]::NewGuid().ToString('N'))
        $inc = Join-Path $work 'Incoming'
        $rep = Join-Path $work 'Reports'
        $st = Join-Path $work 'State'
        New-Item -ItemType Directory -Force -Path $inc, $rep, $st | Out-Null
        [IO.File]::WriteAllText((Join-Path $inc 'only.eml'), 'From: a@x.example', (New-Object Text.UTF8Encoding($false)))

        $body = @"
`$ErrorActionPreference = 'Stop'
`$env:QRA_DPI_MODE = 'system'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
. '$script:InboxWinPath' -NoAutoStart
function Wait-Until([scriptblock]`$Cond, [int]`$Ms = 5000) {
    `$sw = [Diagnostics.Stopwatch]::StartNew()
    while (`$sw.ElapsedMilliseconds -lt `$Ms) {
        [System.Windows.Forms.Application]::DoEvents()
        if (& `$Cond) { return `$true }
        Start-Sleep -Milliseconds 25
    }
    `$false
}
`$ctx = Initialize-InboxWindow -Incoming '$inc' -Reports '$rep' -StateDir '$st'
`$ctx.ModuleInstalled = `$true
`$f = `$ctx.Form
`$f.ShowInTaskbar = `$false; `$f.Opacity = 0; `$f.StartPosition = 'Manual'; `$f.Location = New-Object System.Drawing.Point(-32000, -32000)
`$f.Show()
`$null = Wait-Until { `$ctx.Rows.Count -eq 1 }
`$ctx.SelectedKeys = @(`$ctx.Rows[0].Key)
`$ctx.ConnectScript = { throw 'WAM_WINDOW_HANDLE_MISSING: no console handle' }
Invoke-InboxConnect `$ctx
`$null = Wait-Until { -not `$ctx.Work }
`$noticeTip = [string]`$ctx.Tip.GetToolTip(`$ctx.Ctl.LblNotice)
`$noticeTxt = [string]`$ctx.Ctl.LblNotice.Text
`$lastErr = [string]`$ctx.LastConnectError
Close-InboxContext `$ctx
`$f.Dispose()
[pscustomobject]@{ NoticeText = `$noticeTxt; NoticeTip = `$noticeTip; LastErr = `$lastErr } | ConvertTo-Json -Compress
"@
        $r = Get-InboxChildJson (Invoke-InboxChild $body)
        $r.NoticeText | Should -Match 'Could not sign in\. Try again\.$'
        $r.LastErr | Should -Match 'WAM_WINDOW_HANDLE_MISSING'
        $r.NoticeTip | Should -Match 'WAM_WINDOW_HANDLE_MISSING'
    }
}
