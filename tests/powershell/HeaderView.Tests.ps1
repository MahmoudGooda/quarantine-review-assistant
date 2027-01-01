#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
# Pester 5. The Header check screen (5a-2): its wording, what it did not check, and the real window.

BeforeDiscovery {
    $dir = Join-Path (Split-Path -Parent $PSScriptRoot) 'vectors\headers'
    $script:Vectors = @(Get-ChildItem -LiteralPath $dir -Filter *.json | ForEach-Object { @{ Name = $_.BaseName; Path = $_.FullName } })
}

BeforeAll {
    $script:EngineExe = (Get-Process -Id $PID).Path
    $script:Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $script:AppDir = Join-Path $script:Repo 'src\SecurityReview\app'
    . (Join-Path $script:AppDir 'InboxHeaderView.ps1')

    $script:Phish = @(
        'Received: from mx.invoice-pay.example (203.0.113.9) by inbound.corp.example; Thu, 24 Dec 2026 09:46:58 +0000'
        'Authentication-Results: spf=pass smtp.mailfrom=invoice-pay.example; dkim=none; dmarc=fail action=quarantine header.from=invoice-pay.example; compauth=fail reason=000'
        'X-Forefront-Antispam-Report: CIP:203.0.113.9;CTRY:US;SCL:8;CAT:HPHISH;'
        'From: Billing <billing@invoice-pay.example>'
        'Reply-To: desk@pay-desk.example'
        'Subject: Invoice 4471'
    ) -join "`r`n"
    function Get-Model([string]$Header, [string[]]$Domains = @('corp.example'), [switch]$Truncated) {
        $a = Get-QraHeaderAnalysis -Header $Header -OrgDomains $Domains -Truncated:$Truncated
        Get-QraHeaderViewModel -Analysis $a -Header $Header -HasDomains ([bool]$Domains.Count)
    }
    function Get-WordTotal($Model) {
        # Fixed chrome plus everything the closed screen says; the subject and address are the message's own text.
        $fixed = 'Header check', 'Back to inbox', 'Signed in to corp.example', 'Setup', $Model.VerdictText,
            'Header analysis only. Message content was not inspected.', $Model.NotChecked,
            'Authentication', 'Sender addresses', 'Microsoft filtering', 'Delivery path', 'Full header',
            'Analyze in Sandbox', 'QRA changes nothing in Microsoft 365.'
        @(($fixed + $Model.Reasons) -join ' ' -split '\s+' | Where-Object { $_ -match '\w' }).Count
    }
}

Describe 'Header check wording' {
    It 'says what failed, what Microsoft decided and who the sender is' {
        $m = Get-Model $script:Phish
        $m.VerdictText | Should -Match 'Problems$'
        $m.Sender | Should -Be 'billing@invoice-pay[.]example'
        $m.Reasons | Should -Contain 'DMARC failed for invoice-pay[.]example.'
        $m.Reasons | Should -Contain 'Replies go to pay-desk[.]example.'
        $m.Reasons | Should -Contain 'Microsoft verdict at receipt: high confidence phishing.'
        $m.Reasons | Should -Contain 'Sender is outside your organization domains.'
        $m.NotChecked | Should -Be 'Not checked: links, attachments.'
        @($m.Sections.Title) -join ',' | Should -Be 'Authentication,Sender addresses,Microsoft filtering,Delivery path,Full header'
    }

    It 'gives the authentication methods and reasons when expanded' {
        $rows = (Get-Model $script:Phish).Sections[0].Rows
        ($rows | Where-Object Name -eq 'DMARC').Value | Should -Be 'fail (action: quarantine)'
        ($rows | Where-Object Name -eq 'Composite').Value | Should -Be 'fail: explicit authentication failed (000)'
    }

    It 'claims another server wrote the results only when one is named' {
        $none = Get-Model "Authentication-Results: spf=pass; dkim=pass; dmarc=pass`r`nFrom: a@vendor.example"
        $none.Reasons | Should -Contain "Microsoft's combined result is missing."
        ($none.Reasons -join ' ') | Should -Not -Match 'another server|not Microsoft 365'
        $none.VerdictText | Should -Match 'Look closer$'
        $named = Get-Model "Authentication-Results: gateway.example.net; spf=pass; dmarc=pass`r`nFrom: a@vendor.example"
        $named.Reasons | Should -Contain 'Results were written by gateway[.]example[.]net, not Microsoft 365.'
    }

    It 'explains whose address Microsoft checked behind a gateway' {
        $m = Get-Model "Authentication-Results: spf=fail; dmarc=none; compauth=fail reason=001`r`nAuthentication-Results-Original: gateway.example.net; spf=pass; dmarc=pass`r`nFrom: a@vendor.example"
        $m.Reasons | Should -Contain 'Another gateway handled this message first.'
        $m.Reasons | Should -Contain "Microsoft checked the gateway's address, not the original sender's."
        $m.VerdictText | Should -Match 'Problems$'
        $m.Reasons | Should -Contain 'Composite authentication failed.'
    }

    It 'says when the header was cut and never calls it unflagged' {
        $m = Get-Model "From: a@vendor.example`r`nAuthentication-Results: spf=pass; compauth=pass reason=100" -Truncated
        $m.Reasons[0] | Should -Be 'Header incomplete. Some checks could not run.'
        $m.VerdictText | Should -Match 'Look closer$'
        $m.Reasons | Should -Contain 'Sender ownership is unknown.'
    }

    It 'says that ownership was not checked without organization domains' {
        (Get-Model $script:Phish @()).Reasons | Should -Contain 'Sender ownership unknown: add organization domains in Setup.'
    }

    It 'shows direction controls as text' {
        $m = Get-Model ("From: `"a$([char]0x202E)b`" <a@vendor.example>`r`nSubject: x")
        $text = @($m.Sections[1].Rows.Value) + $m.Sections[4].Text
        ($text -join '') | Should -Match '<U\+202E>'
        ($text -join '') | Should -Not -Match ([string][char]0x202E)
    }

    It 'keeps <Name> within the word and line limits and never calls it safe or clean' -ForEach $script:Vectors {
        $v = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
        $lines = @($v.header)
        if ($v.pad) { $lines += @(1..$v.pad.count | ForEach-Object { $v.pad.line }); $lines += @($v.pad.then) }
        $m = Get-Model ($lines -join "`r`n") @($v.orgDomains | Where-Object { $_ })
        Get-WordTotal $m | Should -BeLessOrEqual 75
        foreach ($line in @($m.Reasons) + $m.NotChecked) { @($line -split '\s+').Count | Should -BeLessOrEqual 20 }
        (@($m.VerdictText) + $m.Reasons + $m.NotChecked) -join ' ' | Should -Not -Match '(?i)\b(safe|clean)\b'
    }

    It 'keeps the worst case within 75 words and says how many signs are below' {
        $h = @(
            'Authentication-Results: spf=fail; dkim=fail; dmarc=fail; compauth=fail reason=000'
            'Authentication-Results-Original: gateway.example.net; spf=pass'
            'X-Forefront-Antispam-Report: CAT:HPHISH;SFTY:9.25;'
            'From: "pay@other.example" <a@c0rp.example>'
            'Reply-To: b@third.example'
        ) -join "`r`n"
        $m = Get-Model $h -Truncated
        Get-WordTotal $m | Should -BeLessOrEqual 75
        ($m.Reasons -join ' ') | Should -Match 'More signs below: \d+\.'
    }
}

Describe 'Header check window' {
    BeforeAll {
        $body = @"
`$ErrorActionPreference = 'Stop'
`$env:QRA_DPI_MODE = 'system'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
. '$script:AppDir\InboxWindow.ps1' -NoAutoStart
`$header = @'
$script:Phish
'@
`$issues = New-Object System.Collections.Generic.List[string]
`$out = @{}
foreach (`$m in @(@{N='96';Dpi=96;W=1120;H=620}, @{N='120';Dpi=120;W=1120;H=620}, @{N='144';Dpi=144;W=1120;H=620}, @{N='1366';Dpi=120;W=1092;H=534})) {
    Set-QraEmulatedDpi `$m.Dpi
    `$ctx = Initialize-InboxWindow -Incoming '$TestDrive\none' -Reports '$TestDrive\none' -StateDir '$TestDrive\none' -NoAutoStart
    `$f = `$ctx.Form
    `$f.AutoScaleMode = 'None'; `$f.ShowInTaskbar = `$false; `$f.Opacity = 0; `$f.StartPosition = 'Manual'; `$f.Location = New-Object System.Drawing.Point(-32000, -32000)
    `$f.ClientSize = New-Object System.Drawing.Size((S `$m.W), (S `$m.H))
    `$f.Show()
    Sync-InboxDemoState `$ctx 'full'
    `$row = `$ctx.Rows[0]
    `$ctx.HeaderKey = `$row.Key
    `$ctx.HeaderView = @{ Key = `$row.Key; Header = `$header; Truncated = `$false; Analysis = (Get-QraHeaderAnalysis -Header `$header -OrgDomains 'corp.example') }
    Show-InboxHeaderView `$ctx
    [System.Windows.Forms.Application]::DoEvents()
    `$v = `$ctx.HeaderUi
    foreach (`$title in @('', 'Authentication', 'Sender addresses', 'Microsoft filtering', 'Delivery path', 'Full header')) {
        if (`$title) { `$v.Toggles[`$title].PerformClick() }
        [System.Windows.Forms.Application]::DoEvents()
        `$client = `$f.ClientSize
        foreach (`$ctl in @(`$v.Back, `$v.Card, `$ctx.Ctl.LblFooter)) {
            if (`$ctl.Left -lt 0 -or `$ctl.Right -gt `$client.Width -or `$ctl.Bottom -gt `$client.Height) { `$issues.Add("`$(`$m.N) `$title outside window: `$(`$ctl.Text)") }
        }
        if (`$v.Analyze.Bottom -gt `$v.Card.ClientSize.Height -or `$v.Analyze.Top -lt `$v.Body.Bottom) { `$issues.Add("`$(`$m.N) `$title button clipped or covered") }
        `$kids = @(`$v.Body.Controls | Where-Object Visible)
        for (`$i = 0; `$i -lt `$kids.Count; `$i++) {
            `$a = `$kids[`$i]
            if (`$a.Right -gt `$v.Body.ClientSize.Width) { `$issues.Add("`$(`$m.N) `$title too wide: `$(`$a.Text)") }
            for (`$j = `$i + 1; `$j -lt `$kids.Count; `$j++) { if (`$a.Bounds.IntersectsWith(`$kids[`$j].Bounds)) { `$issues.Add("`$(`$m.N) `$title overlap: `$(`$a.Text) / `$(`$kids[`$j].Text)") } }
        }
        if (`$title) {
            # Opening a section brings it into view, and the full header gets a usable height.
            `$toggle = `$v.Toggles[`$title]
            if (`$toggle.Top -lt 0 -or `$toggle.Bottom + (S 40) -gt `$v.Body.ClientSize.Height) { `$issues.Add("`$(`$m.N) `$title not scrolled into view: `$(`$toggle.Top)") }
        }
        if (`$title -eq 'Full header' -and (`$v.Full.Top -lt 0 -or `$v.Full.Bottom -gt `$v.Body.ClientSize.Height -or `$v.Full.Height -lt (S 200))) { `$issues.Add("`$(`$m.N) full header not usable: top `$(`$v.Full.Top) height `$(`$v.Full.Height) view `$(`$v.Body.ClientSize.Height)") }
        `$open = @(`$v.Toggles.Values | Where-Object { `$_.AccessibleName -like '*, expanded' }).Count
        if (`$open -ne [int][bool]`$title) { `$issues.Add("`$(`$m.N) `$title open sections: `$open") }
        if (`$title -eq 'Full header') {
            `$out.ReadOnly = `$v.Full.ReadOnly; `$out.Scroll = [string]`$v.Full.ScrollBars; `$out.FullVisible = `$v.Full.Visible; `$out.FullText = `$v.Full.Text -like '*pay-desk.example*'
        }
    }
    if (`$m.N -eq '1366') {
        `$v.Body.AutoScrollPosition = [System.Drawing.Point]::new(0, 60)
        `$before = `$v.Body.AutoScrollPosition.Y
        Sync-InboxView `$ctx
        `$out.Scrolled = `$before -lt 0; `$out.KeptScroll = `$v.Body.AutoScrollPosition.Y -eq `$before
    }
    if (`$m.N -ne '96') { Close-InboxContext `$ctx; `$f.Dispose(); continue }
    `$out.Title = `$ctx.Ctl.Title.Text
    `$out.ListHidden = -not `$ctx.Ctl.List.Visible -and -not `$ctx.Ctl.DetailCard.Visible -and -not `$ctx.Ctl.BtnRefresh.Visible
    `$out.Order = @(`$v.Toggles.Values | Sort-Object TabIndex | ForEach-Object { `$_.AccessibleName -replace ', \w+$' }) -join ','
    `$out.Analyze = `$v.Analyze.Text; `$out.AnalyzeOn = `$v.Analyze.Enabled; `$out.AnalyzeShown = `$v.Analyze.Visible
    `$onKey = `$f.GetType().GetMethod('OnKeyDown', [Reflection.BindingFlags]'Instance,NonPublic')
    [void]`$onKey.Invoke(`$f, [object[]]@([System.Windows.Forms.KeyEventArgs]::new([System.Windows.Forms.Keys]::Escape)))
    `$out.AfterEsc = [pscustomobject]@{ Title = `$ctx.Ctl.Title.Text; Held = [bool]`$ctx.HeaderView; List = `$ctx.Ctl.List.Visible; Sel = (`$ctx.SelectedKeys[0] -eq `$row.Key); Focus = (`$f.ActiveControl -eq `$ctx.Ctl.List); Ui = `$v.Panel.Visible; Text = `$v.Full.Text }
    `$row.Status = 'Released'
    `$ctx.HeaderKey = `$row.Key
    `$ctx.HeaderView = @{ Key = `$row.Key; Header = `$header; Truncated = `$false; Analysis = (Get-QraHeaderAnalysis -Header `$header) }
    Show-InboxHeaderView `$ctx
    `$out.HandledAnalyze = `$ctx.HeaderUi.Analyze.Visible
    `$headerBack = `$ctx.HeaderUi.Back.Bounds.ToString()
    Show-InboxSetup `$ctx
    `$out.HeaderBack = `$headerBack; `$out.SetupBack = `$ctx.Setup.Back.Bounds.ToString()

    Close-InboxContext `$ctx; `$f.Dispose()
}
`$out.Issues = `$issues.ToArray()
`$out | ConvertTo-Json -Compress -Depth 4
"@
        $tmp = Join-Path $TestDrive 'view.ps1'
        [IO.File]::WriteAllText($tmp, $body, (New-Object Text.UTF8Encoding($true)))
        $raw = @(& $script:EngineExe -NoProfile -ExecutionPolicy Bypass -File $tmp 2>&1 | ForEach-Object { [string]$_ })
        $json = @($raw | Where-Object { $_ -like '{*' }) | Select-Object -Last 1
        if (-not $json) { throw ('Child printed no JSON: ' + ($raw -join ' | ')) }
        $script:R = $json | ConvertFrom-Json
    }

    It 'fits every section at 96, 120, 144 DPI and 1366x768 125% without clipping or overlap' {
        $R.Issues | Should -BeNullOrEmpty
    }

    It 'replaces the inbox with five keyboard sections and a deferred Sandbox button' {
        $R.Title | Should -Be 'Header check'
        $R.ListHidden | Should -BeTrue
        $R.Order | Should -Be 'Authentication,Sender addresses,Microsoft filtering,Delivery path,Full header'
        $R.Analyze | Should -Be 'Analyze in Sandbox'
        $R.AnalyzeShown | Should -BeTrue
        $R.AnalyzeOn | Should -BeFalse
        $R.HandledAnalyze | Should -BeFalse
    }

    It 'puts Back to inbox where the Setup screen has it' {
        $R.HeaderBack | Should -Be $R.SetupBack
    }

    It 'keeps the scroll position when the inbox refreshes behind it' {
        $R.Scrolled | Should -BeTrue
        $R.KeptScroll | Should -BeTrue
    }

    It 'shows the header read-only and scrollable' {
        $R.ReadOnly | Should -BeTrue
        $R.Scroll | Should -Be 'Both'
        $R.FullVisible | Should -BeTrue
        $R.FullText | Should -BeTrue
    }

    It 'goes back with Esc, discards the header and restores the selection and focus' {
        $R.AfterEsc.Title | Should -Be 'Inbox'
        $R.AfterEsc.Held | Should -BeFalse
        $R.AfterEsc.Ui | Should -BeFalse
        $R.AfterEsc.Text | Should -BeNullOrEmpty
        $R.AfterEsc.List | Should -BeTrue
        $R.AfterEsc.Sel | Should -BeTrue
        $R.AfterEsc.Focus | Should -BeTrue
    }
}
