#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
# Pester 5. Download from the inbox (6c): the window, its session worker and stubbed Exchange cmdlets. No tenant, no Sandbox.

BeforeAll {
    $script:EngineExe = (Get-Process -Id $PID).Path
    $script:Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $script:AppDir = Join-Path $script:Repo 'src\SecurityReview\app'
    $script:Secret = 'Stub-Download-Pass-9'

    $work = Join-Path $TestDrive ('dl-' + [guid]::NewGuid().ToString('N'))
    foreach ($d in 'Incoming', 'Reports', 'State', 'Temp') { New-Item -ItemType Directory -Force -Path (Join-Path $work $d) | Out-Null }
    $script:Work = $work

    $body = @"
`$ErrorActionPreference = 'Stop'
`$env:QRA_DPI_MODE = 'system'
`$env:TEMP = `$env:TMP = '$work\Temp'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
. '$script:AppDir\InboxWindow.ps1' -NoAutoStart
`$secretText = '$script:Secret'
`$incoming = '$work\Incoming'
"@ + @'

function New-StubZip([string]$Content) {
    # One encrypted entry: local header, central directory, end record. Each message has its own bytes, as real exports do.
    $name = [Text.Encoding]::ASCII.GetBytes('m.eml'); $data = [Text.Encoding]::ASCII.GetBytes($Content)
    $ms = New-Object IO.MemoryStream; $bw = New-Object IO.BinaryWriter($ms)
    $bw.Write([uint32]0x04034b50); foreach ($v in 20, 1, 0, 0, 0) { $bw.Write([uint16]$v) }
    $bw.Write([uint32]0); $bw.Write([uint32]$data.Length); $bw.Write([uint32]$data.Length); $bw.Write([uint16]$name.Length); $bw.Write([uint16]0); $bw.Write($name); $bw.Write($data)
    $start = [int]$ms.Position
    $bw.Write([uint32]0x02014b50); foreach ($v in 63, 20, 1, 0, 0, 0) { $bw.Write([uint16]$v) }
    $bw.Write([uint32]0); $bw.Write([uint32]$data.Length); $bw.Write([uint32]$data.Length); $bw.Write([uint16]$name.Length)
    foreach ($v in 0, 0, 0, 0) { $bw.Write([uint16]$v) }; $bw.Write([uint32]0); $bw.Write([uint32]0); $bw.Write($name)
    $size = [int]$ms.Position - $start
    $bw.Write([uint32]0x06054b50); foreach ($v in 0, 0, 1, 1) { $bw.Write([uint16]$v) }; $bw.Write([uint32]$size); $bw.Write([uint32]$start); $bw.Write([uint16]0)
    [Convert]::ToBase64String($ms.ToArray())
}

function Get-Id([int]$n) { '{0:d8}-1111-4111-8111-111111111111\aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa' -f $n }
$requests = @(foreach ($n in 1..14) {
    [pscustomobject]@{ ExportIdentity = (Get-Id $n); Received = [datetime]'2026-12-24 10:00'; Expires = [datetime]'2027-01-08'; Sender = "s$n@x.example"; Subject = "Subject $n"; QuarantineTypes = 'Phish'; Recipients = @('u@corp.example'); CopiesText = '1 pending' }
})

function Wait-Until([scriptblock]$Cond, [int]$Ms = 15000) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $Ms) {
        [System.Windows.Forms.Application]::DoEvents()
        Step-InboxSessionWork $ctx
        if (& $Cond) { return }
        Start-Sleep -Milliseconds 20
    }
    throw "timeout: $Cond"
}
function Wait-Idle { Wait-Until { -not $ctx.Work -and -not $ctx.Download -and -not $ctx.Disconnect } }
function Pump([int]$Ms) { $sw = [Diagnostics.Stopwatch]::StartNew(); while ($sw.ElapsedMilliseconds -lt $Ms) { [System.Windows.Forms.Application]::DoEvents(); Step-InboxSessionWork $ctx; Start-Sleep -Milliseconds 20 } }

function New-ConnectScript([bool]$Export, [string]$Tenant) {
    [scriptblock]::Create(@"
    `$State.Calls = [System.Collections.ArrayList]::Synchronized((New-Object System.Collections.ArrayList))
    `$State.Modes = [hashtable]::Synchronized(@{})
    function global:Get-QuarantineMessage {
        param(`$Identity, `$ErrorAction)
        [void]`$State.Calls.Add("get `$Identity")
        `$mode = `$State.Modes[`$Identity]
        if (`$mode -eq 'none') { return }
        `$one = [pscustomobject]@{ Identity = `$Identity }
        if (`$mode -eq 'two') { return `$one, `$one }
        if (`$mode -eq 'other') { return [pscustomobject]@{ Identity = 'someone-else' } }
        `$one
    }
    function global:Export-QuarantineMessage {
        param(`$Identity, [switch]`$CompressOutput, [securestring]`$Password, `$ReasonForExport, `$ErrorAction)
        [void]`$State.Calls.Add("export `$Identity `$(`$Password.Length)")
        switch (`$State.Modes[`$Identity]) {
            'fail'    { throw 'Transient export error.' }
            'denied'  { throw 'You don''t have permissions to run this.' }
            'expired' { throw 'HTTP 401 the access token has expired.' }
            'slow'    { Start-Sleep -Milliseconds 1200 }
        }
        [pscustomobject]@{ Eml = `$State.Zips[`$Identity] }
    }
    function global:Get-QuarantineMessageHeader { param(`$Identity, `$ErrorAction) [pscustomobject]@{ Identity = `$Identity; Organization = ''; Header = "From: a@x.example``r``n" } }
    function global:Get-AcceptedDomain { }
    function global:Disconnect-ExchangeOnline { param(`$ConnectionId, [switch]`$Confirm, `$ErrorAction) }
    [pscustomobject]@{
        Capabilities = [pscustomobject]@{ List = `$true; Header = `$true; Export = `$$Export; AcceptedDomains = `$true }
        TenantDomain = '$Tenant.example'; TenantKey = '$Tenant'
    }
"@)
}

$ctx = Initialize-InboxWindow -Incoming $incoming -Reports "$incoming\..\Reports" -StateDir "$incoming\..\State" -ConfigFile "$incoming\..\org.json" -NoAutoStart
$ctx.ModuleInstalled = $true
$f = $ctx.Form
$f.ShowInTaskbar = $false; $f.Opacity = 0; $f.StartPosition = 'Manual'; $f.Location = New-Object System.Drawing.Point(-32000, -32000)
$f.Show()
$ctx.ListScript = [scriptblock]::Create('[pscustomobject]@{ Messages = @($State.Rows); RawPending = 0; Handled = $false }')

function Connect-Stub([bool]$Export = $true, [string]$Tenant = 'corp') {
    $ctx.ConnectScript = New-ConnectScript $Export $Tenant
    Invoke-InboxConnect $ctx
    Wait-Until { $ctx.Session }
    $ctx.Session.State.Rows = $requests
    Wait-Until { $ctx.SignedIn -and -not $ctx.Work }
    if ($ctx.RemoteRows.Count -ne $requests.Count) { Invoke-InboxListLoad $ctx; Wait-Until { -not $ctx.Work } }
    $zips = @{}
    foreach ($request in $requests) { $zips[$request.ExportIdentity] = New-StubZip $request.ExportIdentity }
    $ctx.Session.State.Zips = $zips
}
function Set-Mode([int]$n, [string]$mode) { $ctx.Session.State.Modes[(Get-Id $n)] = $mode }
function Get-CallLog { if ($ctx.Session) { @($ctx.Session.State.Calls) } }
function Get-Exports { @(Get-CallLog | Where-Object { $_ -like 'export *' }).Count }
function Get-Row([int]$n) { @($ctx.Rows | Where-Object { $_.Identity -eq (Get-Id $n) })[0] }
function Get-FileName([int]$n) { Get-RrFileName ([datetime]'2026-12-24 10:00') (Get-Id $n) }
function Request-Rows([int[]]$n) {
    $ctx.QueuePending = @(); Sync-InboxRow $ctx   # as after a launch: nothing is waiting to start
    $ctx.SelectedKeys = @($n | ForEach-Object { Get-Id $_ }); Sync-InboxList $ctx; Sync-InboxDetail $ctx
    Request-InboxSandbox $ctx $ctx.SelectedKeys
}
function Enter-Password { $ctx.DownloadUi.Password.Text = $secretText; $ctx.DownloadUi.Continue.PerformClick() }
# A method call, because PowerShell hides the exception of a property read on a disposed object.
function Get-Disposed($secure) { if (-not $secure) { return 'none' }; try { $secure.Copy().Dispose(); $false } catch { $true } }
function Get-Snap {
    $ui = $ctx.DownloadUi
    [ordered]@{
        Phase = $ctx.Phase; Password = [bool]$ctx.PasswordVisible; Panel = [bool]$ctx.DownloadedVisible
        Kept = [bool]$ctx.DownloadPassword; Exports = (Get-Exports); Queue = @($ctx.QueuePending | ForEach-Object { $_.file_name })
        Banner = $ctx.BannerText; Title = $ctx.Ctl.Title.Text
        Heading = [string]$ui.Heading.Text; Names = [string]$ui.Names.Text; Warning = $(if ($ctx.DownloadedVisible -and $ui.Warning.Visible) { $ui.Warning.Text } else { '' })
        Files = @(Get-ChildItem -LiteralPath $incoming -File | Sort-Object Name | ForEach-Object { $_.Name })
        Primary = [string]$ctx.LastView.PrimaryAction; Notice = [string]$ctx.Ctl.LblNotice.Text; NoticeAction = [string]$ctx.Ctl.BtnNotice.Text
    }
}
$o = [ordered]@{ Ids = @{} }
foreach ($n in 1..14) { $o.Ids["n$n"] = Get-FileName $n }

# A role without export
Connect-Stub $false
Request-Rows 1
$o.NoExport = Get-Snap
$o.NoExport.Secondary = @($ctx.LastView.SecondaryActions)
Invoke-InboxSignOut $ctx; Wait-Idle
Connect-Stub

# One file; the password screen comes first
Request-Rows 1
$o.Ask = Get-Snap
$o.Ask.Text = @($ctx.DownloadUi.Card.Controls | Where-Object { $_ -is [Windows.Forms.Label] -and $_.Visible } | ForEach-Object { $_.Text }) -join ' | '
$ctx.DownloadUi.Continue.PerformClick()
$o.Empty = Get-Snap
$ctx.DownloadUi.Cancel.PerformClick()
$o.AskCancelled = Get-Snap
Request-Rows 1
Enter-Password
$o.Downloading = Get-Snap
$o.Downloading.Box = $ctx.DownloadUi.Password.Text
Wait-Idle
$o.One = Get-Snap
$o.One.RowsFor1 = @($ctx.Rows | Where-Object { $_.Identity -eq (Get-Id 1) -or $_.FileName -eq (Get-FileName 1) }).Count
$o.One.Status = (Get-Row 1).Status
$o.One.State = [IO.File]::ReadAllText("$incoming\..\State\inbox.json")
$o.One.Sha = (Get-FileHash (Join-Path $incoming (Get-FileName 1))).Hash.ToLowerInvariant()
$o.One.Log = @(Get-CallLog)

# Present and unchanged: not downloaded again
Request-Rows 1
$o.Present = Get-Snap

# Several files; the password is not asked again
Request-Rows 2, 3
Wait-Idle
$o.Several = Get-Snap
$ctx.DownloadUi.Done.PerformClick()
$o.Done = Get-Snap

# One failure among several, then a retry without typing the password
Set-Mode 4 'fail'
Request-Rows 4, 5
Wait-Idle
$o.Partial = Get-Snap
$ctx.DownloadUi.Details.PerformClick()
$o.Partial.DetailText = [string]$ctx.DownloadUi.Detail.Text
$o.Partial.DetailBelow = [bool]($ctx.DownloadUi.Detail -and $ctx.DownloadUi.Detail.Top -ge $ctx.DownloadUi.Warning.Bottom)
$ctx.DownloadUi.Done.PerformClick()
Set-Mode 4 ''
Request-Rows 4
$o.RetryAsked = [bool]$ctx.PasswordVisible
Wait-Idle
$o.Retry = Get-Snap

# Zero, several or another message for one identity: nothing is exported
Set-Mode 6 'none'; Set-Mode 7 'two'; Set-Mode 8 'other'
$before = Get-Exports
Request-Rows 6, 7, 8
Wait-Idle
$o.Match = Get-Snap
$o.Match.NewExports = (Get-Exports) - $before
$ctx.DownloadUi.Done.PerformClick()

# Cancel in the middle
Set-Mode 10 'slow'
Request-Rows 9, 10, 11
Wait-Until { $ctx.Download -and $ctx.Download.Index -eq 1 }
$o.Progress = Get-Snap
$ctx.Ctl.BtnNotice.PerformClick()
Wait-Idle; Pump 1500
$o.Cancel = Get-Snap
$o.Cancel.Status9 = [bool](Get-Row 9).HasLocalPackage
$o.Cancel.Status10 = [bool](Get-Row 10).HasLocalPackage

# Present but changed: downloaded again beside it, never over it
$first = Join-Path $incoming (Get-FileName 1)
[IO.File]::AppendAllText($first, 'changed')
$changed = (Get-FileHash $first).Hash
Sync-InboxLocal $ctx
Request-Rows 1
Wait-Idle
$o.Changed = Get-Snap
$o.Changed.Untouched = (Get-FileHash $first).Hash -eq $changed
$o.Changed.Linked = (Get-Row 1).FileName

# A file with that name already in Incoming that no request is linked to
$taken = Join-Path $incoming (Get-FileName 12)
[IO.File]::WriteAllText($taken, 'mine')
Request-Rows 12
Wait-Idle
$o.Taken = Get-Snap
$o.Taken.Original = [IO.File]::ReadAllText($taken)

# The role loses export between sign-in and download
Set-Mode 13 'denied'
Request-Rows 13
Wait-Idle
$o.Denied = Get-Snap
$o.Denied.Export = [bool]$ctx.Capabilities.Export

# Sign-out during a download
Invoke-InboxSignOut $ctx; Wait-Idle
Connect-Stub
Set-Mode 13 'slow'
Request-Rows 13
$o.AfterSignIn = Get-Snap
Enter-Password
Pump 200
$kept = $ctx.DownloadPassword
Invoke-InboxSignOut $ctx; Wait-Idle; Pump 1500
$o.SignOut = [ordered]@{ Disposed = (Get-Disposed $kept); Kept = [bool]$ctx.DownloadPassword; Files = @(Get-ChildItem -LiteralPath $incoming -File | ForEach-Object { $_.Name }); Queue = @($ctx.QueuePending).Count; Phase = $ctx.Phase }

# Account change during a download
Connect-Stub
Set-Mode 13 'slow'
Request-Rows 13
Enter-Password
Pump 200
$kept = $ctx.DownloadPassword
Connect-Stub $true 'other'
Wait-Idle; Pump 1500
$o.Account = [ordered]@{ Disposed = (Get-Disposed $kept); Kept = [bool]$ctx.DownloadPassword; Files = @(Get-ChildItem -LiteralPath $incoming -File | ForEach-Object { $_.Name }); Queue = @($ctx.QueuePending).Count }

# Expired session
Set-Mode 13 'expired'
Request-Rows 13
Enter-Password
Wait-Idle
$o.Expired = Get-Snap

# Headers checked on a request without a file: the header screen offers the download
Invoke-InboxSignOut $ctx; Wait-Idle
Connect-Stub
$ctx.SelectedKeys = @(Get-Id 14); Sync-InboxList $ctx; Sync-InboxDetail $ctx
Invoke-InboxHeaderCheck $ctx
Wait-Until { $ctx.HeaderVisible }
$o.Header = [ordered]@{ Enabled = $ctx.HeaderUi.Analyze.Enabled; Hint = $ctx.HeaderUi.QueueHint.Text }
$ctx.HeaderUi.Analyze.PerformClick()
$o.Header.Asked = [bool]$ctx.PasswordVisible
Enter-Password
Wait-Idle
$o.Header.Queue = @($ctx.QueuePending | ForEach-Object { $_.file_name })

# The Sandbox cannot start: the file stays and the row offers Analyze again
$ctx.QueuePending = @()
Request-Rows 14
$iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
$iss.Commands.Add((New-Object System.Management.Automation.Runspaces.SessionStateFunctionEntry('Invoke-InboxSandboxLaunch', "@{ Error = 'Close the other Windows Sandbox first.' }")))
$ctx.BgRs = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace($iss); $ctx.BgRs.Open()
Wait-Until { Step-InboxSandbox $ctx; -not $ctx.QueuePending -and -not $ctx.QueueWork }
$ctx.QueueRefreshPending = $false; Sync-InboxRow $ctx
$o.NoStart = Get-Snap
$o.NoStart.Local = [bool](Get-Row 14).HasLocalPackage
$ctx.BgRs.Dispose(); $ctx.BgRs = $null

# Close clears the password
$kept = $ctx.DownloadPassword
$o.Close = [ordered]@{ Before = [bool]$kept }
Close-InboxContext $ctx
$o.Close.Disposed = Get-Disposed $kept
$f.Dispose()

# Reopened: the request and its file are still one row
$NoAutoStart = $false
$ctx = Initialize-InboxWindow -Incoming $incoming -Reports "$incoming\..\Reports" -StateDir "$incoming\..\State" -ConfigFile "$incoming\..\org.json"
$ctx.ModuleInstalled = $true
$f = $ctx.Form
$f.ShowInTaskbar = $false; $f.Opacity = 0; $f.StartPosition = 'Manual'; $f.Location = New-Object System.Drawing.Point(-32000, -32000)
$f.Show()
$ctx.ListScript = [scriptblock]::Create('[pscustomobject]@{ Messages = @($State.Rows); RawPending = 0; Handled = $false }')
Connect-Stub
Wait-Until { (Get-Row 5).HasLocalPackage -and (Get-Row 14).HasLocalPackage }
$o.Reopen = [ordered]@{ Rows5 = @($ctx.Rows | Where-Object { $_.FileName -eq (Get-FileName 5) }).Count; Rows14 = @($ctx.Rows | Where-Object { $_.FileName -eq (Get-FileName 14) }).Count }
Close-InboxContext $ctx
$f.Dispose()
($o | ConvertTo-Json -Depth 5 -Compress)
exit 0
'@
    $path = Join-Path $work 'probe.ps1'
    [IO.File]::WriteAllText($path, $body, (New-Object Text.UTF8Encoding($true)))
    $out = @(& $script:EngineExe -NoProfile -STA -ExecutionPolicy Bypass -File $path 2>&1 | ForEach-Object { "$_" })
    $script:Out = $out -join "`n"
    $json = @($out | Where-Object { $_ -like '{*' }) | Select-Object -Last 1
    $script:R = if ($json) { $json | ConvertFrom-Json }
}

Describe 'Download from the inbox: who and what' {
    It 'runs the probe' { $script:R | Should -Not -BeNullOrEmpty -Because $script:Out }
    It 'keeps Defender and Add files for a role that cannot export' {
        $s = $script:R.NoExport
        $s.Primary | Should -Be 'Open Defender quarantine'
        $s.Secondary | Should -Contain 'Add files'
        $s.Password | Should -BeFalse
        $s.Exports | Should -Be 0
        $s.Queue | Should -BeNullOrEmpty
    }
    It 'asks for the password first and says where it is typed again' {
        $s = $script:R.Ask
        $s.Password | Should -BeTrue
        $s.Title | Should -BeExactly 'Download password'
        $s.Text | Should -Match 'Do not use your sign-in password\.'
        $s.Text | Should -Match 'Type the same password once in the Sandbox\.'
        $s.Exports | Should -Be 0
        $script:R.Empty.Password | Should -BeTrue -Because 'an empty box does nothing'
        $script:R.AskCancelled.Password | Should -BeFalse
        $script:R.AskCancelled.Kept | Should -BeFalse
        $script:R.AskCancelled.Title | Should -BeExactly 'Inbox'
    }
    It 'shows progress with Cancel and empties the box' {
        $s = $script:R.Downloading
        $s.Phase | Should -Be 'Downloading'
        $s.Notice | Should -BeExactly 'Downloading 1 of 1...'
        $s.NoticeAction | Should -BeExactly 'Cancel'
        $s.Box | Should -BeExactly ''
    }
    It 'saves one message, links one row and goes straight to Starting' {
        $s = $script:R.One
        $name = $script:R.Ids.n1
        $s.Panel | Should -BeFalse
        $s.Files | Should -Be @($name)
        $s.Queue | Should -Be @($name)
        $s.Status | Should -Be 'Starting'
        $s.RowsFor1 | Should -Be 1
        $s.State | Should -Match ([regex]::Escape($name))
        $s.State | Should -Match $s.Sha
        $s.Kept | Should -BeTrue
        $s.Log | Should -HaveCount 2
        $s.Log[0] | Should -Match '^get 00000001-'
        $s.Log[1] | Should -Match ('^export 00000001-.* {0}$' -f $script:Secret.Length)
    }
    It 'does not download a present and unchanged file again' {
        $script:R.Present.Exports | Should -Be 1
        $script:R.Present.Queue | Should -Be @($script:R.Ids.n1)
    }
    It 'shows the Downloaded panel for several files' {
        $s = $script:R.Several
        $s.Panel | Should -BeTrue
        $s.Title | Should -BeExactly 'Downloaded'
        $s.Heading | Should -BeExactly 'Saved 2 of 2 messages'
        $s.Names | Should -Match 'Subject 2'
        $s.Names | Should -Match 'Subject 3'
        $s.Warning | Should -BeExactly ''
        $s.Queue | Should -HaveCount 2
        $script:R.Done.Panel | Should -BeFalse
        $script:R.Done.Title | Should -BeExactly 'Inbox'
    }
    It 'keeps the saved files when one of several fails, and retries without the password screen' {
        $s = $script:R.Partial
        $s.Heading | Should -BeExactly 'Saved 1 of 2 messages'
        $s.Warning | Should -Match '1 message was not saved\.$'
        $s.DetailText | Should -Match 'Subject 4: .*Transient export error'
        $s.DetailBelow | Should -BeTrue -Because 'the reason follows the warning it explains'
        $s.Queue | Should -Be @($script:R.Ids.n5)
        $s.Kept | Should -BeTrue
        $script:R.RetryAsked | Should -BeFalse
        $script:R.Retry.Queue | Should -Be @($script:R.Ids.n4)
    }
    It 'exports nothing unless exactly the selected message is found once' {
        $s = $script:R.Match
        $s.NewExports | Should -Be 0
        $s.Heading | Should -BeExactly 'Saved 0 of 3 messages'
        $s.Queue | Should -BeNullOrEmpty
    }
}

Describe 'Download from the inbox: files' {
    It 'keeps what was saved before Cancel and nothing of the rest' {
        $script:R.Progress.Notice | Should -BeExactly 'Downloading 2 of 3...'
        $s = $script:R.Cancel
        $s.Files | Should -Contain $script:R.Ids.n9
        $s.Files | Should -Not -Contain $script:R.Ids.n10
        $s.Files | Should -Not -Contain $script:R.Ids.n11
        $s.Status9 | Should -BeTrue
        $s.Status10 | Should -BeFalse
        $s.Queue | Should -BeNullOrEmpty
        $s.Banner | Should -BeExactly 'Download cancelled. 1 file saved to Incoming.'
        $s.Kept | Should -BeTrue
    }
    It 'never overwrites a changed file' {
        $s = $script:R.Changed
        $second = $script:R.Ids.n1 -replace '\.zip$', '-2.zip'
        $s.Untouched | Should -BeTrue
        $s.Linked | Should -BeExactly $second
        $s.Queue | Should -Be @($second)
    }
    It 'never overwrites a file that already has the name' {
        $s = $script:R.Taken
        $s.Original | Should -BeExactly 'mine'
        $s.Queue | Should -Be @(($script:R.Ids.n12 -replace '\.zip$', '-2.zip'))
    }
    It 'leaves no temporary file' {
        @($script:R.SignOut.Files | Where-Object { $_ -notmatch '\.zip$' }) | Should -BeNullOrEmpty
    }
    It 'still shows one row after the inbox is reopened' {
        $script:R.Reopen.Rows5 | Should -Be 1
        $script:R.Reopen.Rows14 | Should -Be 1
    }
    It 'keeps the files when the Sandbox cannot start and offers Analyze again' {
        $s = $script:R.NoStart
        $s.Local | Should -BeTrue
        $s.Banner | Should -BeExactly 'Close the other Windows Sandbox first.'
        $s.Primary | Should -Be 'Analyze in Sandbox'
    }
}

Describe 'Download from the inbox: the session and the password' {
    It 'stops offering export when the role loses it, and keeps the password' {
        $s = $script:R.Denied
        $s.Export | Should -BeFalse
        $s.Kept | Should -BeTrue
        $s.Queue | Should -BeNullOrEmpty
        $s.Banner | Should -Match 'Your role cannot download here'
    }
    It 'asks again after a new sign-in' { $script:R.AfterSignIn.Password | Should -BeTrue }
    It 'stops at sign-out and disposes the password' {
        $s = $script:R.SignOut
        $s.Disposed | Should -BeTrue
        $s.Kept | Should -BeFalse
        $s.Queue | Should -Be 0
        $s.Phase | Should -Be 'Ready'
        $s.Files | Should -Not -Contain $script:R.Ids.n13
    }
    It 'stops at an account change, ignores the old result and disposes the password' {
        $s = $script:R.Account
        $s.Disposed | Should -BeTrue
        $s.Kept | Should -BeFalse
        $s.Queue | Should -Be 0
        $s.Files | Should -Not -Contain $script:R.Ids.n13
    }
    It 'stops at an expired session' {
        $s = $script:R.Expired
        $s.Phase | Should -Be 'SessionExpired'
        $s.Queue | Should -BeNullOrEmpty
        $s.Files | Should -Not -Contain $script:R.Ids.n13
    }
    It 'offers the download from the header screen' {
        $s = $script:R.Header
        $s.Enabled | Should -BeTrue
        $s.Hint | Should -BeExactly ''
        $s.Asked | Should -BeTrue
        $s.Queue | Should -Be @($script:R.Ids.n14)
    }
    It 'disposes the password on close' {
        $script:R.Close.Before | Should -BeTrue
        $script:R.Close.Disposed | Should -BeTrue
    }
    It 'writes the password to no file' {
        $hits = @(Get-ChildItem -LiteralPath $script:Work -Recurse -File | Where-Object { $_.Name -ne 'probe.ps1' } |
            Where-Object { [IO.File]::ReadAllText($_.FullName).Contains($script:Secret) })
        $hits | Should -BeNullOrEmpty
        $script:Out | Should -Not -Match ([regex]::Escape($script:Secret))
    }
}
