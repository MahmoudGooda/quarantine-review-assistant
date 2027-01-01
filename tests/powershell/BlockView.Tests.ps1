#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
# Pester 5. The block list screen of the Review Inbox (5b-2): the real window, synthetic files and a fake clipboard.

BeforeAll {
    $script:EngineExe = (Get-Process -Id $PID).Path
    $script:Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $script:AppDir = Join-Path $script:Repo 'src\SecurityReview\app'
    $work = Join-Path $TestDrive ('bv-' + [guid]::NewGuid().ToString('N'))
    $inc = Join-Path $work 'Incoming'; $rep = Join-Path $work 'Reports'
    New-Item -ItemType Directory -Force -Path $inc, $rep, (Join-Path $work 'State') | Out-Null
    '{"org_domains":["corp.example"]}' | Set-Content -LiteralPath (Join-Path $work 'org.json')
    $file = Join-Path $inc 'invoice.eml'
    [IO.File]::WriteAllText($file, 'synthetic invoice')
    $record = [ordered]@{
        record_complete = $true; input_sha256 = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
        final_decision = 'Delete and block'; recorded_local = '2026-12-24 10:00'
        sender = 'billing@invoice-pay.example'; subject = 'Invoice 4471 - action required'
        iocs = @{ sender = 'billing@invoice-pay.example'; sender_domain = 'invoice-pay.example'; not_blocked = @()
            domains = @(1..22 | ForEach-Object { "l$_.invoice-pay.example" })
            urls = @('hxxps://files[.]invoice-pay[.]example/inv/4471', 'hxxp://files[.]invoice-pay[.]example:8443/inv')
            sha256 = @('9f2c1b7e4a0d5c8836f1a2b94e7d6035c1a8f0b2d9e4c7a61358bd02ef94ac17') }
    }
    $record | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $rep 'Decision-invoice.json') -Encoding UTF8

    $body = @"
`$ErrorActionPreference = 'Stop'
`$env:QRA_DPI_MODE = 'system'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
. '$script:AppDir\InboxWindow.ps1' -NoAutoStart

`$script:writes = New-Object System.Collections.Generic.List[string]
`$out = @{}
`$issues = New-Object System.Collections.Generic.List[string]
function Open-Window(`$dpi, `$w, `$h) {
    Set-QraEmulatedDpi `$dpi
    `$script:ctx = Initialize-InboxWindow -Incoming '$inc' -Reports '$rep' -StateDir '$work\State' -ConfigFile '$work\org.json' -NoAutoStart
    `$f = `$ctx.Form
    `$f.AutoScaleMode = 'None'; `$f.ShowInTaskbar = `$false; `$f.Opacity = 0; `$f.StartPosition = 'Manual'; `$f.Location = New-Object System.Drawing.Point(-32000, -32000)
    `$f.ClientSize = New-Object System.Drawing.Size((S `$w), (S `$h))
    `$f.Show()
    `$ctx.IncomingHashes = @{ '$file' = '$($record.input_sha256)' }
    `$ctx.ClipboardWriter = { param(`$t) `$script:writes.Add(`$t) }
    `$ctx.SelectedKeys = @('local:invoice.eml')
    Sync-InboxLocal `$ctx
    [System.Windows.Forms.Application]::DoEvents()
}
function Wait-Copy {
    `$sw = [Diagnostics.Stopwatch]::StartNew()
    while (`$ctx.Block.Work -and `$sw.ElapsedMilliseconds -lt 10000) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 25 }
    if (`$ctx.Block.Work) { throw 'copy did not finish' }
}
function Get-Buttons { @(`$ctx.BlockUi.Groups | ForEach-Object { `$_.Buttons }) }
function Press(`$i) { (Get-Buttons)[`$i].PerformClick(); Wait-Copy }
function Get-Snap {
    `$v = `$ctx.BlockUi
    [pscustomobject]@{
        Writes = `$script:writes.Count
        Buttons = @(Get-Buttons | ForEach-Object { `$_.Text.Replace([string][char]0x2713, 'ok') }) -join ','
        Enabled = @(Get-Buttons | Where-Object Enabled).Count
        Primary = @(@(Get-Buttons) + `$v.Defender + `$v.Refresh | Where-Object { `$_.Visible -and `$_.Enabled -and [string]`$_.Variant -eq 'Primary' } | ForEach-Object Text) -join ','
        Status = [string]`$v.Status.Text; All = [bool]`$v.AllCopied.Visible; Refresh = [bool]`$v.Refresh.Visible
        Amber = `$v.Status.ForeColor.ToArgb() -eq `$C.Warning.ToArgb()
    }
}
function Test-Fit(`$name) {
    `$v = `$ctx.BlockUi; `$client = `$ctx.Form.ClientSize
    foreach (`$c in @(`$v.Back, `$v.Card, `$ctx.Ctl.LblFooter)) { if (`$c.Right -gt `$client.Width -or `$c.Bottom -gt `$client.Height) { `$issues.Add("`$name outside window: `$(`$c.Text)") } }
    if (`$v.Defender.Bottom -gt `$v.Card.ClientSize.Height -or `$v.Defender.Top -lt `$v.Body.Bottom) { `$issues.Add("`$name footer covered") }
    foreach (`$parent in `$v.Body, `$v.Card) {
        `$kids = @(`$parent.Controls | Where-Object Visible)
        for (`$i = 0; `$i -lt `$kids.Count; `$i++) {
            if (`$kids[`$i].Right -gt `$parent.ClientSize.Width) { `$issues.Add("`$name too wide: `$(`$kids[`$i].Text)") }
            for (`$j = `$i + 1; `$j -lt `$kids.Count; `$j++) { if (`$kids[`$i].Bounds.IntersectsWith(`$kids[`$j].Bounds)) { `$issues.Add("`$name overlap: `$(`$kids[`$i].Text) / `$(`$kids[`$j].Text)") } }
        }
    }
    if (`$v.Body.VerticalScroll.Visible) { `$issues.Add("`$name scrolls") }
}
foreach (`$m in @(@{D=96;W=1120;H=620}, @{D=120;W=1120;H=620}, @{D=144;W=1120;H=620}, @{D=120;W=1092;H=534})) {
    Open-Window `$m.D `$m.W `$m.H
    Invoke-InboxAction `$ctx 'Copy block list'
    [System.Windows.Forms.Application]::DoEvents()
    Test-Fit "`$(`$m.D)x`$(`$m.H)"
    Close-InboxContext `$ctx; `$ctx.Form.Dispose()
}

Open-Window 96 1120 620
`$out.RowStatus = [string]`$ctx.Rows[0].Status
Invoke-InboxAction `$ctx 'Copy block list'
`$v = `$ctx.BlockUi
`$out.Title = [string]`$ctx.Ctl.Title.Text
`$out.ListHidden = -not `$ctx.Ctl.List.Visible -and -not `$ctx.Ctl.DetailCard.Visible
`$out.Subject = [string]`$v.Subject.Text; `$out.Sender = [string]`$v.Sender.Text
`$out.Headings = @(`$v.Groups | ForEach-Object { `$_.Label.Text }) -join '|'
`$out.Preview = @(`$v.Groups | ForEach-Object { `$_.Box.Text }) -join "``n"
`$out.ReadOnly = @(`$v.Groups | Where-Object { -not `$_.Box.ReadOnly }).Count -eq 0
`$out.Note = [string]`$v.Note.Text
`$out.LeftOut = [string]`$v.LeftHead.Text + ' / ' + `$v.LeftList.Text
`$fixed = 'Signed in to corp.example', 'Setup', `$v.Refresh.Text, `$ctx.Ctl.Title.Text, `$v.Back.Text, `$v.Instruction.Text, `$v.How.Text, `$v.Note.Text, `$v.LeftHead.Text, `$v.Defender.Text, `$v.Status.Text, `$v.AllText, `$ctx.Ctl.LblFooter.Text
`$fixed += @(`$v.Groups | ForEach-Object { `$_.Label.Text }) + @(Get-Buttons | ForEach-Object Text)
`$out.Words = @(`$fixed -join ' ' -split '\s+' | Where-Object { `$_ -match '\w' }).Count
`$out.LongLines = @(`$fixed | Where-Object { @(`$_ -split '\s+').Count -gt 20 }).Count
`$out.Start = Get-Snap
Press 0; `$out.First = Get-Snap; `$out.Clip0 = `$script:writes[0]
Press 1; Press 2; `$out.Partly = Get-Snap
Press 3; `$out.All = Get-Snap
`$v.Refresh.PerformClick(); Wait-Copy; `$out.Recheck = Get-Snap
`$out.Clip1 = `$script:writes[1]; `$out.Clip2 = `$script:writes[2]; `$out.Clip3 = `$script:writes[3]
# A double click writes once.
(Get-Buttons)[0].PerformClick(); Invoke-InboxBlockCopy `$ctx (Get-Buttons)[0]; Wait-Copy
`$out.Double = Get-Snap

# The file changed: nothing is written, the marks go, and Refresh is asked for.
`$n = `$script:writes.Count
Add-Content -LiteralPath '$file' -Value 'x'
Press 0; `$out.Changed = Get-Snap; `$out.ChangedWrites = `$script:writes.Count - `$n
`$v.Refresh.PerformClick(); Wait-Copy; `$out.Missing = Get-Snap
[IO.File]::WriteAllText('$file', 'synthetic invoice')
`$v.Refresh.PerformClick(); Wait-Copy; `$out.Back = Get-Snap

`$lock = [IO.File]::Open('$file', 'Open', 'ReadWrite', 'None')
try { Press 0; `$out.Locked = Get-Snap } finally { `$lock.Dispose() }
`$v.Refresh.PerformClick(); Wait-Copy
'{"org_domains":["corp.example","invoice-pay.example"]}' | Set-Content -LiteralPath '$work\org.json'
Press 0; `$out.Policy = Get-Snap; `$out.PolicyWrites = `$script:writes.Count - `$n
`$v.Refresh.PerformClick(); Wait-Copy; `$out.PolicyAfter = Get-Snap; `$out.PolicyHeadings = @(`$ctx.BlockUi.Groups | ForEach-Object { `$_.Label.Text }) -join '|'
'{"org_domains":["corp.example"]}' | Set-Content -LiteralPath '$work\org.json'
Press 0   # the restored settings also differ from the screen
`$v.Refresh.PerformClick(); Wait-Copy

`$ctx.ClipboardWriter = { throw 'busy' }
Press 1; `$out.Busy = Get-Snap
`$ctx.ClipboardWriter = { param(`$t) `$script:writes.Add(`$t) }

# Leaving while a copy is being checked writes nothing.
`$n = `$script:writes.Count
(Get-Buttons)[1].PerformClick()
`$onKey = `$ctx.Form.GetType().GetMethod('OnKeyDown', [Reflection.BindingFlags]'Instance,NonPublic')
[void]`$onKey.Invoke(`$ctx.Form, [object[]]@([System.Windows.Forms.KeyEventArgs]::new([System.Windows.Forms.Keys]::Escape)))
1..40 | ForEach-Object { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 25 }
`$out.LeftWrites = `$script:writes.Count - `$n
`$out.AfterEsc = [pscustomobject]@{ Title = `$ctx.Ctl.Title.Text; List = `$ctx.Ctl.List.Visible; Sel = (`$ctx.SelectedKeys[0] -eq 'local:invoice.eml'); Focus = (`$ctx.Form.ActiveControl -eq `$ctx.Ctl.List); Panel = `$ctx.BlockUi.Panel.Visible; Held = [bool]`$ctx.Block }

# Setup does not open over this screen, and opening it by hand closes the screen.
Invoke-InboxAction `$ctx 'Copy block list'
`$ctx.SetupBlocking = `$true; `$ctx.PendingSetup = `$true; Show-PendingSetup `$ctx
`$out.SetupOver = [bool]`$ctx.SetupVisible
`$ctx.SetupBlocking = `$false; `$ctx.PendingSetup = `$false
Invoke-InboxBlockClose `$ctx

# A released request whose file is in Incoming opens with Copy; without the file it cannot.
`$id = '11111111-1111-4111-8111-111111111111\aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
`$req = [pscustomobject]@{ ExportIdentity = `$id; Received = [datetime]'2026-12-24 10:00'; Expires = [datetime]'2027-01-08'; Sender = 'billing@invoice-pay.example'; Subject = 'Invoice'; QuarantineTypes = 'Phish'; Recipients = @(); CopiesText = ''; Status = 'Released' }
`$ctx.SignedIn = `$true; `$ctx.Capabilities = [pscustomobject]@{ List = `$true; Header = `$true; Export = `$true; AcceptedDomains = `$true }
`$ctx.InboxState = @([pscustomobject]@{ identity_hash = (Get-QraIdentityHash `$id); file_name = 'invoice.eml'; sha256 = '$($record.input_sha256)'; header_verdict = '' })
`$ctx.RemoteRows = @(`$req); `$ctx.SelectedKeys = @(`$id); Sync-InboxRow `$ctx
`$out.RequestPrimary = [string]`$ctx.LastView.PrimaryAction
Invoke-InboxAction `$ctx 'Copy block list'
`$out.Request = Get-Snap
Clear-InboxRemote `$ctx
`$out.SignOutClosed = -not [bool]`$ctx.BlockVisible
`$ctx.SignedIn = `$true; `$ctx.Capabilities = [pscustomobject]@{ List = `$true; Header = `$true; Export = `$true; AcceptedDomains = `$true }
Remove-Item -LiteralPath '$file'
`$ctx.LocalFiles = @(); `$ctx.RemoteRows = @(`$req); `$ctx.SelectedKeys = @(`$id); Sync-InboxRow `$ctx
Invoke-InboxAction `$ctx 'Copy block list'
`$out.NoFile = Get-Snap
Close-InboxContext `$ctx; `$ctx.Form.Dispose()
`$out.Issues = `$issues.ToArray()
`$out | ConvertTo-Json -Compress -Depth 4
"@
    $tmp = Join-Path $work 'child.ps1'
    [IO.File]::WriteAllText($tmp, $body, (New-Object Text.UTF8Encoding($true)))
    $raw = @(& $script:EngineExe -NoProfile -ExecutionPolicy Bypass -File $tmp 2>&1 | ForEach-Object { [string]$_ })
    $json = @($raw | Where-Object { $_ -like '{*' }) | Select-Object -Last 1
    if (-not $json) { throw ('Child printed no JSON: ' + ($raw -join ' | ')) }
    $script:R = $json | ConvertFrom-Json
}

Describe 'Block list screen' {
    It 'replaces the inbox with one decision, three groups and defanged previews' {
        $R.RowStatus | Should -Be 'Decided'
        $R.Title | Should -Be 'Decision: Delete and block'
        $R.ListHidden | Should -BeTrue
        $R.Subject | Should -Be 'Invoice 4471 - action required'
        $R.Sender | Should -Be 'billing@invoice-pay[.]example'
        $R.Headings | Should -Be 'Domains and addresses (2)|URLs (23)|Files (1)'
        $R.Preview | Should -Match 'l1\[\.\]invoice-pay\[\.\]example'
        $R.Preview | Should -Not -Match 'invoice-pay\.example'
        $R.ReadOnly | Should -BeTrue
        $R.Note | Should -Match 'also blocks mail your users send'
        $R.LeftOut | Should -Match '1 value was left out'
        $R.LeftOut | Should -Match '8443.*includes a port'
    }

    It 'fits at 96, 120, 144 DPI and 1366x768 125% within 80 words' {
        $R.Issues | Should -BeNullOrEmpty
        $R.Words | Should -BeLessOrEqual 80
        $R.LongLines | Should -Be 0
    }

    It 'copies only the values of one batch and marks it, with the next one primary' {
        $R.Start.Buttons | Should -Be 'Copy,Copy 1-20,Copy 21-23,Copy'
        $R.Start.Primary | Should -Be 'Copy'
        $R.Start.Status | Should -Be 'Delete the message in Defender.'
        $R.Clip0 | Should -BeExactly "billing@invoice-pay.example`r`ninvoice-pay.example"
        $R.First.Buttons | Should -Be 'ok Copied,Copy 1-20,Copy 21-23,Copy'
        $R.First.Primary | Should -Be 'Copy 1-20'
        $first = $R.Clip1 -split "`r`n"
        $first.Count | Should -Be 20
        $first[0] | Should -BeExactly 'l1.invoice-pay.example'
        $R.Clip2 -split "`r`n" | Should -HaveCount 3
        $R.Clip2 | Should -Match 'files\.invoice-pay\.example/inv/4471\z'
        ($R.Clip1 + $R.Clip2 + $R.Clip3) | Should -Not -Match '8443|#|\[\.\]'
        $R.Partly.All | Should -BeFalse
        $R.All.All | Should -BeTrue
        $R.All.Primary | Should -BeNullOrEmpty
        $R.Double.Writes | Should -Be 5
    }

    It 'can be refreshed at any time and keeps the marks when nothing changed' {
        $R.Start.Refresh | Should -BeTrue
        $R.Start.Primary | Should -Be 'Copy'
        $R.Recheck.Buttons | Should -Be $R.All.Buttons
        $R.Recheck.All | Should -BeTrue
    }

    It 'shows the changed message in amber and no other state' {
        $R.Changed.Amber | Should -BeTrue
        $R.Start.Amber | Should -BeFalse
        $R.Back.Amber | Should -BeFalse
    }

    It 'writes nothing and clears the marks when the file changed, then says to add it again' {
        $R.ChangedWrites | Should -Be 0
        $R.Changed.Enabled | Should -Be 0
        $R.Changed.Buttons | Should -Be 'Copy,Copy 1-20,Copy 21-23,Copy'
        $R.Changed.All | Should -BeFalse
        $R.Changed.Refresh | Should -BeTrue
        $R.Changed.Primary | Should -Be 'Refresh'
        $R.Changed.Status | Should -Match 'nothing was copied'
        $R.Missing.Status | Should -Be 'Add the file again to copy its block list.'
        $R.Missing.Enabled | Should -Be 0
        $R.Back.Enabled | Should -Be 4
    }

    It 'writes nothing when the file is locked or the organization settings changed' {
        $R.Locked.Enabled | Should -Be 0
        $R.Locked.Status | Should -Match 'nothing was copied'
        $R.PolicyWrites | Should -Be 0
        $R.Policy.Status | Should -Match 'nothing was copied'
        $R.PolicyHeadings | Should -Not -Match 'Domains and addresses'
    }

    It 'keeps the batch unmarked when the clipboard is busy' {
        $R.Busy.Status | Should -Be 'Clipboard busy. Try again.'
        $R.Busy.Buttons | Should -Match 'Copy 1-20'
    }

    It 'goes back with Esc, writes nothing afterwards and restores the selection and focus' {
        $R.LeftWrites | Should -Be 0
        $R.AfterEsc.Title | Should -Be 'Inbox'
        $R.AfterEsc.List | Should -BeTrue
        $R.AfterEsc.Sel | Should -BeTrue
        $R.AfterEsc.Focus | Should -BeTrue
        $R.AfterEsc.Panel | Should -BeFalse
        $R.AfterEsc.Held | Should -BeFalse
        $R.SetupOver | Should -BeFalse
    }

    It 'opens for a released request, closes on sign-out and cannot copy without the file' {
        $R.RequestPrimary | Should -Be 'Open Defender quarantine'
        $R.Request.Enabled | Should -Be 4
        $R.SignOutClosed | Should -BeTrue
        $R.NoFile.Enabled | Should -Be 0
        $R.NoFile.Status | Should -Be 'Add the file again to copy its block list.'
        $R.NoFile.Primary | Should -Be 'Refresh'
    }
}
