#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
# Pester 5. Check headers in the Review Inbox (5a-1): offers, the session worker with stubbed Exchange, saved verdict.

BeforeAll {
    $script:EngineExe = (Get-Process -Id $PID).Path
    $script:Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $script:AppDir = Join-Path $script:Repo 'src\SecurityReview\app'
    . (Join-Path $script:AppDir 'ReleaseRequests.ps1')
    . (Join-Path $script:AppDir 'InboxState.ps1')

    $script:Id = '11111111-1111-4111-8111-111111111111\aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
    function Get-TestRow([string]$Status = 'Pending', [string]$Verdict = '', [string]$Decision = '') {
        $req = [pscustomobject]@{ ExportIdentity = $script:Id; Received = [datetime]'2026-12-24 10:00'; Expires = [datetime]'2027-01-08'; Sender = 'a@x.example'; Subject = 'One'; QuarantineTypes = 'Phish'; Recipients = @('u@corp.example'); CopiesText = '1 pending'; Status = $Status }
        $row = @(Merge-QraInboxRow -Requests @($req))[0]
        if ($Verdict) { $row.HeaderChip = Get-QraInboxHeaderChip $Verdict }
        $row.Decision = $Decision
        $row
    }
    function Get-View($Row, $Header = $true, $Export = $true, $Phase = 'Ready', [switch]$Blocking, [switch]$Shape) {
        $caps = [pscustomobject]@{ List = $true; Header = $Header; Export = $Export; AcceptedDomains = $true }
        Get-QraInboxViewState -SignedIn $true -Capabilities $caps -Phase $Phase -Rows @($Row) -SelectedKeys @($Row.Key) -SetupBlocking ([bool]$Blocking) -HeaderShape ([bool]$Shape)
    }
}

Describe 'Check headers offers' {
    It 'is primary for an unchecked request and stays available while Setup blocks the Sandbox' {
        (Get-View (Get-TestRow) -Blocking).PrimaryAction | Should -Be 'Check headers'
    }

    It 'stays as a secondary action beside Open setup for a checked request' {
        $v = Get-View (Get-TestRow -Verdict 'look_closer') -Blocking
        $v.PrimaryAction | Should -Be 'Open setup'
        $v.SecondaryActions | Should -Contain 'Check headers'
    }

    It 'is secondary for a handled request and never offers analysis' {
        $v = Get-View (Get-TestRow -Status 'Released')
        $v.PrimaryAction | Should -Be 'Open Defender quarantine'
        $v.SecondaryActions | Should -Contain 'Check headers'
        $v.SecondaryActions | Should -Not -Contain 'Analyze in Sandbox'
    }

    It 'is not offered without the header role' {
        $v = Get-View (Get-TestRow -Status 'Released') -Header $false
        $v.SecondaryActions | Should -Not -Contain 'Check headers'
        (Get-View (Get-TestRow) -Header $false).PrimaryAction | Should -Not -Be 'Check headers'
    }

    It 'is not offered for a request with an unusable identity' {
        $row = Get-TestRow
        $row.Identity = 'not-an-identity'
        $v = Get-View $row
        $v.PrimaryAction | Should -Not -Be 'Check headers'
        $v.SecondaryActions | Should -Not -Contain 'Check headers'
    }

    It 'shows Cancel while reading and Try again after a failure' {
        (Get-View (Get-TestRow) -Phase 'HeaderLoading').PrimaryAction | Should -Be 'Cancel'
        $v = Get-View (Get-TestRow) -Phase 'HeaderFailed'
        $v.PrimaryAction | Should -Be 'Try again'
        $v.SecondaryActions | Should -Not -Contain 'Copy report'
        (Get-View (Get-TestRow) -Phase 'HeaderFailed' -Shape).SecondaryActions | Should -Contain 'Copy report'
    }
}

Describe 'Unexpected header object' {
    It 'reports property names and types, never values' {
        function Get-QuarantineMessageHeader { param($Identity, $ErrorAction) $null = $ErrorAction; [pscustomobject]@{ Identity = $Identity; HeaderLines = @('SENTINEL-VALUE'); Organization = 'SENTINEL-ORG' } }
        $r = Get-RrMessageHeader -Identity $script:Id
        $r.Ok | Should -BeFalse
        $r.Message | Should -Be 'Warning: Could not get this header.'
        $r.Shape | Should -Match 'HeaderLines: System\.Object\[\]'
        $r.Shape | Should -Match 'Identity: System\.String'
        $r.Shape | Should -Not -Match 'SENTINEL|aaaaaaaa'
    }

    It 'gives no report for a normal failure' {
        function Get-QuarantineMessageHeader { param($Identity, $ErrorAction) $null = $Identity, $ErrorAction }
        (Get-RrMessageHeader -Identity $script:Id).Shape | Should -BeNullOrEmpty
    }
}

Describe 'Check headers on the session worker' {
    BeforeAll {
        $work = Join-Path $TestDrive ('hc-' + [guid]::NewGuid().ToString('N'))
        foreach ($d in 'Incoming', 'Reports', 'State', 'Temp') { New-Item -ItemType Directory -Force -Path (Join-Path $work $d) | Out-Null }
        $script:StateFile = Join-Path $work 'State\inbox.json'
        $script:Work = $work
        $body = @"
`$ErrorActionPreference = 'Stop'
`$env:QRA_DPI_MODE = 'system'
`$env:TEMP = `$env:TMP = '$work\Temp'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
. '$script:AppDir\InboxWindow.ps1' -NoAutoStart

function Wait-Until([scriptblock]`$Cond, [int]`$Ms = 8000) {
    `$sw = [Diagnostics.Stopwatch]::StartNew()
    while (`$sw.ElapsedMilliseconds -lt `$Ms) {
        [System.Windows.Forms.Application]::DoEvents()
        Step-InboxSessionWork `$ctx
        if (& `$Cond) { return `$true }
        Start-Sleep -Milliseconds 25
    }
    throw "timeout: `$Cond"
}
`$ctx = Initialize-InboxWindow -Incoming '$work\Incoming' -Reports '$work\Reports' -StateDir '$work\State' -ConfigFile '$work\org.json' -NoAutoStart
`$ctx.ModuleInstalled = `$true
`$f = `$ctx.Form
`$f.ShowInTaskbar = `$false; `$f.Opacity = 0; `$f.StartPosition = 'Manual'; `$f.Location = New-Object System.Drawing.Point(-32000, -32000)
`$f.Show()

`$connect = {
    `$global:StubMode = 'ok'; `$global:StubCalls = 0
    function global:Get-QuarantineMessageHeader {
        param(`$Identity, `$ErrorAction)
        `$global:StubCalls++
        `$header = "Authentication-Results: spf=pass; dmarc=fail action=quarantine header.from=invoice-pay.example; compauth=fail reason=000``r``nFrom: SENTINELNAME <sentinel-addr@invoice-pay.example>``r``nSubject: SENTINELSUBJECT``r``n"
        switch (`$global:StubMode) {
            'expired'  { throw 'AggregateException: HTTP 401 the access token has expired.' }
            'denied'   { throw 'You don''t have permissions to run this. SENTINELERROR' }
            'transient'{ throw 'Transient network error SENTINELERROR' }
            'zero'     { }
            'two'      { 1..2 | ForEach-Object { [pscustomobject]@{ Identity = `$Identity; Organization = ''; Header = `$header } } }
            'other'    { [pscustomobject]@{ Identity = '00000000-0000-4000-8000-000000000000\00000000-0000-4000-8000-000000000000'; Organization = ''; Header = `$header } }
            'org'      { [pscustomobject]@{ Identity = `$Identity; Organization = '99999999-9999-4999-8999-999999999999'; Header = `$header } }
            'shape'    { [pscustomobject]@{ Identity = `$Identity; Lines = 'SENTINELNAME' } }
            'slow'     { Start-Sleep -Milliseconds 900; [pscustomobject]@{ Identity = `$Identity; Organization = ''; Header = `$header } }
            default    { [pscustomobject]@{ Identity = `$Identity; Organization = ''; Header = `$header } }
        }
    }
    [pscustomobject]@{
        Capabilities = [pscustomobject]@{ List = `$true; Header = `$true; Export = `$true; AcceptedDomains = `$true }
        TenantDomain = 'corp.example'; TenantKey = '11111111-1111-4111-8111-111111111111'
    }
}
`$ctx.ConnectScript = `$connect
`$ctx.ListScript = {
    [pscustomobject]@{ Messages = @(
        [pscustomobject]@{ ExportIdentity = '11111111-1111-4111-8111-111111111111\aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'; Received = [datetime]'2026-12-24 10:00'; Expires = [datetime]'2027-01-08'; Sender = 'a@x.example'; Subject = 'One'; QuarantineTypes = 'Phish'; Recipients = @(); CopiesText = '1 pending' }
        [pscustomobject]@{ ExportIdentity = '22222222-2222-4222-8222-222222222222\bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'; Received = [datetime]'2026-12-24 09:00'; Expires = [datetime]'2027-01-08'; Sender = 'b@x.example'; Subject = 'Two'; QuarantineTypes = 'Spam'; Recipients = @(); CopiesText = '1 pending' }
    ); RawPending = 2; Handled = `$false }
}
Invoke-InboxConnect `$ctx
`$null = Wait-Until { `$ctx.RemoteRows.Count -eq 2 -and -not `$ctx.Work }
`$one = [string]`$ctx.Rows[0].Key; `$two = [string]`$ctx.Rows[1].Key
function Select-TestRow(`$key) { `$ctx.SelectedKeys = @(`$key); Sync-InboxList `$ctx; Sync-InboxDetail `$ctx }
function Set-Mode(`$m) { `$ctx.Session.Runspace.SessionStateProxy.SetVariable('StubMode', `$m) }
function Get-Calls { if (-not `$ctx.Work) { `$ctx.Session.Runspace.SessionStateProxy.GetVariable('StubCalls') } }
function Get-Snap {
    [pscustomobject]@{
        Phase = [string]`$ctx.Phase; Pri = [string]`$ctx.LastView.PrimaryAction; Sec = @(`$ctx.LastView.SecondaryActions) -join ','
        Chip = [string]@(`$ctx.Rows | Where-Object { `$_.Key -eq `$one })[0].HeaderChip.Code
        Detail = @(`$ctx.LastView.DetailLines) -join ' '; Held = [bool]`$ctx.HeaderView; Calls = Get-Calls
    }
}
function Invoke-Check(`$mode) {
    Set-Mode `$mode; Select-TestRow `$one
    Invoke-InboxHeaderCheck `$ctx
    `$null = Wait-Until { -not `$ctx.Work }
    Get-Snap
}
`$out = @{}
Select-TestRow `$one
`$out.Before = Get-Snap
# A double click makes one request.
Set-Mode 'slow'
Invoke-InboxAction `$ctx 'Check headers'
`$out.During = Get-Snap
Invoke-InboxHeaderCheck `$ctx
`$null = Wait-Until { -not `$ctx.Work }
`$out.Ok = Get-Snap
`$out.Verdict = [string]`$ctx.HeaderView.Analysis.verdict
# Selecting another row drops the header from memory.
Select-TestRow `$two
`$out.Moved = [bool]`$ctx.HeaderView
# A selection change while reading discards the late result.
Set-Mode 'slow'; Select-TestRow `$two
Invoke-InboxHeaderCheck `$ctx
Select-TestRow `$one
`$null = Wait-Until { -not `$ctx.Work }
`$out.Late = Get-Snap
`$out.LateChipTwo = [string]@(`$ctx.Rows | Where-Object { `$_.Key -eq `$two })[0].HeaderChip.Code
# Cancel, then Check again while the old request drains.
Set-Mode 'slow'; Invoke-InboxHeaderCheck `$ctx
Invoke-InboxAction `$ctx 'Cancel'
`$out.Cancelled = Get-Snap
Invoke-InboxHeaderCheck `$ctx   # the cancelled request may still be draining
`$null = Wait-Until { -not `$ctx.Work -and `$ctx.HeaderView }
`$out.AfterCancel = Get-Snap
# Refresh while reading: one list load after the header request drains.
Set-Mode 'slow'; Invoke-InboxHeaderCheck `$ctx
Invoke-InboxListLoad `$ctx
`$out.RefreshKind = [string]`$ctx.WorkKind
`$null = Wait-Until { -not `$ctx.Work -and -not `$ctx.RefreshPending }
`$out.Refreshed = Get-Snap
foreach (`$m in 'zero', 'two', 'other', 'org', 'transient', 'shape') { `$out[`$m] = Invoke-Check `$m }
`$ctx.ClipboardWriter = { param(`$t) `$script:clip = `$t }
Invoke-InboxAction `$ctx 'Copy report'
`$out.Clip = [string]`$script:clip
Set-Mode 'ok'; Select-TestRow `$one
Invoke-InboxHeaderCheck `$ctx
`$null = Wait-Until { -not `$ctx.Work }
`$out.Retry = Get-Snap
`$out.State = [IO.File]::ReadAllText('$work\State\inbox.json')
# The role disappears between paint and click.
`$ctx.Session.Runspace.SessionStateProxy.InvokeProvider.Item.Remove('Function:\Get-QuarantineMessageHeader', `$false)
Select-TestRow `$one
Invoke-InboxHeaderCheck `$ctx
`$null = Wait-Until { -not `$ctx.Work }
`$out.Gone = Get-Snap
`$out.GoneRefresh = [bool]`$ctx.Ctl.BtnRefresh.Enabled
# Denied by the service.
Invoke-InboxSignOut `$ctx
`$out.SignedOut = [bool]`$ctx.HeaderView
`$null = Wait-Until { -not `$ctx.Disconnect }
Invoke-InboxConnect `$ctx
`$null = Wait-Until { `$ctx.RemoteRows.Count -eq 2 -and -not `$ctx.Work }
`$out.Denied = Invoke-Check 'denied'
`$out.DeniedCaps = [bool]`$ctx.Capabilities.Header
`$ctx.Capabilities.Header = `$true
`$out.Expired = Invoke-Check 'expired'
`$out.ExpiredAuth = [string]`$ctx.Ctl.LblAuth.Text
Close-InboxContext `$ctx
`$f.Dispose()
`$out | ConvertTo-Json -Compress -Depth 4
"@
        $tmp = Join-Path $work 'child.ps1'
        [IO.File]::WriteAllText($tmp, $body, (New-Object Text.UTF8Encoding($true)))
        $raw = @(& $script:EngineExe -NoProfile -ExecutionPolicy Bypass -File $tmp 2>&1 | ForEach-Object { [string]$_ })
        Remove-Item -LiteralPath $tmp
        $json = @($raw | Where-Object { $_ -like '{*' }) | Select-Object -Last 1
        if (-not $json) { throw ('Child printed no JSON: ' + ($raw -join ' | ')) }
        $script:R = $json | ConvertFrom-Json
    }

    It 'reads once, shows progress, and saves the verdict' {
        $R.Before.Pri | Should -Be 'Check headers'
        $R.During.Phase | Should -Be 'HeaderLoading'
        $R.During.Pri | Should -Be 'Cancel'
        $R.Ok.Calls | Should -Be 1
        $R.Ok.Phase | Should -Be 'Ready'
        $R.Ok.Chip | Should -Be 'problems'
        $R.Verdict | Should -Be 'problems'
        $R.Ok.Held | Should -BeTrue
    }

    It 'drops header data on selection change and discards late or cancelled results' {
        $R.Moved | Should -BeFalse
        $R.Late.Held | Should -BeFalse
        $R.LateChipTwo | Should -Be 'not_checked'
        $R.Cancelled.Phase | Should -Be 'Ready'
        $R.AfterCancel.Held | Should -BeTrue
    }

    It 'drains the header request before one refresh' {
        $R.RefreshKind | Should -Be 'header'
        $R.Refreshed.Phase | Should -Be 'Ready'
        $R.Refreshed.Held | Should -BeFalse
    }

    It 'fails closed on <_> results' -ForEach 'zero', 'two', 'other', 'org', 'transient', 'shape' {
        $R.$_.Phase | Should -Be 'HeaderFailed'
        $R.$_.Pri | Should -Be 'Try again'
        $R.$_.Held | Should -BeFalse
        $R.$_.Detail | Should -Not -Match 'SENTINEL'
    }

    It 'offers a names-and-types report only for an unexpected object' {
        $R.shape.Sec | Should -Match 'Copy report'
        $R.transient.Sec | Should -Not -Match 'Copy report'
        $R.Clip | Should -Match 'Lines: System\.String'
        $R.Clip | Should -Not -Match 'SENTINEL|aaaaaaaa'
        $R.Retry.Phase | Should -Be 'Ready'
    }

    It 'keeps only identity hash and verdict on disk' {
        $R.State | Should -Match '"header_verdict":\s*"problems"'
        $R.State | Should -Not -Match 'SENTINEL|invoice-pay|corp\.example|aaaaaaaa'
        $hits = @(Get-ChildItem -LiteralPath $script:Work -Recurse -File | Select-String -Pattern 'SENTINELSUBJECT|sentinel-addr' -List)
        $hits.Count | Should -Be 0
    }

    It 'handles a missing command, a denial and an expired session' {
        $R.Gone.Detail | Should -Match 'Your role cannot read message headers\.'
        $R.Gone.Held | Should -BeFalse
        $R.GoneRefresh | Should -BeTrue
        $R.SignedOut | Should -BeFalse
        $R.DeniedCaps | Should -BeFalse
        $R.Denied.Detail | Should -Match 'Your role cannot read message headers\.'
        $R.Expired.Phase | Should -Be 'SessionExpired'
        $R.Expired.Pri | Should -Be 'Sign in'
        $R.Expired.Held | Should -BeFalse
        $R.ExpiredAuth | Should -Be 'Session expired'
    }

    It 'restores the chip after a restart' {
        $req = [pscustomobject]@{ ExportIdentity = $script:Id; Status = 'Pending' }
        @(Merge-QraInboxRow -Requests @($req) -InboxState @(Read-QraInboxState -Path $script:StateFile))[0].HeaderChip.Code | Should -Be 'problems'
    }
}

Describe 'Pending work after a cancelled request drains' {
    BeforeAll {
        $work = Join-Path $TestDrive ('pw-' + [guid]::NewGuid().ToString('N'))
        foreach ($d in 'Incoming', 'Reports', 'State') { New-Item -ItemType Directory -Force -Path (Join-Path $work $d) | Out-Null }
        $body = @"
`$ErrorActionPreference = 'Stop'
`$env:QRA_DPI_MODE = 'system'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
. '$script:AppDir\InboxWindow.ps1' -NoAutoStart

function Wait-Settled([int]`$Ms = 5000) {
    `$sw = [Diagnostics.Stopwatch]::StartNew()
    while (`$sw.ElapsedMilliseconds -lt `$Ms) {
        [System.Windows.Forms.Application]::DoEvents()
        Step-InboxSessionWork `$ctx
        if (-not `$ctx.Work -and -not `$ctx.HeaderPending -and -not `$ctx.RefreshPending) { return `$true }
        Start-Sleep -Milliseconds 25
    }
    `$false
}
`$ctx = Initialize-InboxWindow -Incoming '$work\Incoming' -Reports '$work\Reports' -StateDir '$work\State' -ConfigFile '$work\org.json' -NoAutoStart
`$ctx.ModuleInstalled = `$true
`$f = `$ctx.Form
`$f.ShowInTaskbar = `$false; `$f.Opacity = 0; `$f.StartPosition = 'Manual'; `$f.Location = New-Object System.Drawing.Point(-32000, -32000)
`$f.Show()
`$ctx.ConnectScript = {
    `$global:StubCalls = 0
    function global:Get-QuarantineMessageHeader {
        param(`$Identity, `$ErrorAction)
        `$null = `$ErrorAction
        `$global:StubCalls++
        Start-Sleep -Milliseconds 600
        [pscustomobject]@{ Identity = `$Identity; Organization = ''; Header = "From: a@vendor.example``r``n" }
    }
    [pscustomobject]@{ Capabilities = [pscustomobject]@{ List = `$true; Header = `$true; Export = `$true; AcceptedDomains = `$true }; TenantDomain = 'corp.example'; TenantKey = '11111111-1111-4111-8111-111111111111' }
}
`$ctx.ListScript = {
    Start-Sleep -Milliseconds 600
    [pscustomobject]@{ Messages = @([pscustomobject]@{ ExportIdentity = '11111111-1111-4111-8111-111111111111\aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'; Received = [datetime]'2026-12-24 10:00'; Expires = [datetime]'2027-01-08'; Sender = 'a@x.example'; Subject = 'One'; QuarantineTypes = 'Phish'; Recipients = @(); CopiesText = '1 pending' }); RawPending = 1; Handled = `$false }
}
Invoke-InboxConnect `$ctx
`$null = Wait-Settled
`$ctx.SelectedKeys = @(`$ctx.Rows[0].Key); Sync-InboxList `$ctx; Sync-InboxDetail `$ctx
function Invoke-Case([string[]]`$Steps) {
    `$ctx.HeaderView = `$null; `$ctx.Phase = 'Ready'; Invoke-InboxHeaderCancel `$ctx
    `$ctx.Session.Runspace.SessionStateProxy.SetVariable('StubCalls', 0)
    `$lists = `$ctx.ListGen
    foreach (`$step in `$Steps) {
        switch (`$step) {
            'refresh'      { Invoke-InboxListLoad `$ctx }
            'check'        { Invoke-InboxHeaderCheck `$ctx }
            'cancelList'   { Invoke-InboxListCancel `$ctx }
            'cancelHeader' { Invoke-InboxHeaderCancel `$ctx }
        }
    }
    `$settled = Wait-Settled
    [pscustomobject]@{ Settled = `$settled; Phase = [string]`$ctx.Phase; Held = [bool]`$ctx.HeaderView
        Calls = if (`$settled) { `$ctx.Session.Runspace.SessionStateProxy.GetVariable('StubCalls') }; Lists = `$ctx.ListGen - `$lists }
    if (`$ctx.HeaderVisible) { Invoke-InboxHeaderCancel `$ctx }
}
`$out = @{}
`$out.ListThenHeader = Invoke-Case 'refresh', 'cancelList', 'check'
`$out.HeaderThenList = Invoke-Case 'check', 'cancelHeader', 'refresh'
`$out.HeaderWins = Invoke-Case 'refresh', 'cancelList', 'refresh', 'check'
`$out.RefreshWins = Invoke-Case 'refresh', 'cancelList', 'check', 'refresh'
# Setup does not open by itself while headers load.
`$ctx.SetupBlocking = `$true; `$ctx.PendingSetup = `$true
Invoke-InboxHeaderCheck `$ctx
Show-PendingSetup `$ctx
`$out.SetupDuring = [bool]`$ctx.SetupVisible
`$null = Wait-Settled
Invoke-InboxHeaderCancel `$ctx
Show-PendingSetup `$ctx
`$out.SetupAfter = [bool]`$ctx.SetupVisible
Close-InboxContext `$ctx
`$f.Dispose()
`$out | ConvertTo-Json -Compress -Depth 4
"@
        $tmp = Join-Path $work 'child.ps1'
        [IO.File]::WriteAllText($tmp, $body, (New-Object Text.UTF8Encoding($true)))
        $raw = @(& $script:EngineExe -NoProfile -ExecutionPolicy Bypass -File $tmp 2>&1 | ForEach-Object { [string]$_ })
        $json = @($raw | Where-Object { $_ -like '{*' }) | Select-Object -Last 1
        if (-not $json) { throw ('Child printed no JSON: ' + ($raw -join ' | ')) }
        $script:P = $json | ConvertFrom-Json
    }

    It 'starts the header check that waited for a cancelled list' {
        $P.ListThenHeader.Settled | Should -BeTrue
        $P.ListThenHeader.Held | Should -BeTrue
        $P.ListThenHeader.Calls | Should -Be 1
        $P.ListThenHeader.Phase | Should -Be 'Ready'
    }

    It 'starts the list that waited for a cancelled header check' {
        $P.HeaderThenList.Settled | Should -BeTrue
        $P.HeaderThenList.Lists | Should -Be 1
        $P.HeaderThenList.Held | Should -BeFalse
        $P.HeaderThenList.Phase | Should -Be 'Ready'
    }

    It 'keeps only the last action when both are waiting' {
        $P.HeaderWins.Settled | Should -BeTrue
        $P.HeaderWins.Held | Should -BeTrue
        $P.HeaderWins.Lists | Should -Be 2 -Because 'one load and its cancel, no second load'
        $P.RefreshWins.Settled | Should -BeTrue
        $P.RefreshWins.Held | Should -BeFalse
        $P.RefreshWins.Calls | Should -Be 0
        $P.RefreshWins.Lists | Should -Be 3
        $P.RefreshWins.Phase | Should -Be 'Ready'
    }

    It 'does not open Setup by itself while headers load' {
        $P.SetupDuring | Should -BeFalse
        $P.SetupAfter | Should -BeTrue
    }
}

Describe 'Two secondary actions on the detail card' {
    It 'shows Copy block list and Check headers for a handled block decision, without overlap' {
        $body = @"
`$ErrorActionPreference = 'Stop'
`$env:QRA_DPI_MODE = 'system'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
. '$script:AppDir\InboxWindow.ps1' -NoAutoStart
Set-QraEmulatedDpi 120
`$ctx = Initialize-InboxWindow -Incoming '$TestDrive\none' -Reports '$TestDrive\none' -StateDir '$TestDrive\none' -NoAutoStart
`$f = `$ctx.Form
`$f.AutoScaleMode = 'None'; `$f.ShowInTaskbar = `$false; `$f.Opacity = 0; `$f.StartPosition = 'Manual'; `$f.Location = New-Object System.Drawing.Point(-32000, -32000)
`$f.ClientSize = New-Object System.Drawing.Size((S 1092), (S 534))
`$f.Show()
Sync-InboxDemoState `$ctx 'full'
`$row = `$ctx.Rows[0]
`$row.Status = 'Released'; `$row.Decision = 'Delete and block'; `$row.CanCopyBlock = `$true
Sync-InboxView `$ctx
[System.Windows.Forms.Application]::DoEvents()
`$k = `$ctx.Ctl
[pscustomobject]@{
    One = `$k.BtnSec1.Text; OneOn = `$k.BtnSec1.Enabled; Two = `$k.BtnSec2.Text; TwoOn = `$k.BtnSec2.Enabled; TwoShown = `$k.BtnSec2.Visible
    Apart = (`$k.BtnSec2.Right -le `$k.BtnSec1.Left -and `$k.BtnSec1.Right -le `$k.BtnPrimary.Left -and `$k.BtnSec2.Left -ge `$k.LblDetail1.Right)
} | ConvertTo-Json -Compress
"@
        $tmp = Join-Path $TestDrive 'two.ps1'
        [IO.File]::WriteAllText($tmp, $body, (New-Object Text.UTF8Encoding($true)))
        $raw = @(& $script:EngineExe -NoProfile -ExecutionPolicy Bypass -File $tmp 2>&1 | ForEach-Object { [string]$_ })
        $json = @($raw | Where-Object { $_ -like '{*' }) | Select-Object -Last 1
        if (-not $json) { throw ('Child printed no JSON: ' + ($raw -join ' | ')) }
        $r = $json | ConvertFrom-Json
        $r.One | Should -Be 'Copy block list'
        $r.OneOn | Should -BeFalse
        $r.TwoShown | Should -BeTrue
        $r.Two | Should -Be 'Check headers'
        $r.TwoOn | Should -BeTrue
        $r.Apart | Should -BeTrue
    }
}
