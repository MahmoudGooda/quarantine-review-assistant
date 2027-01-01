#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
# Pester 5. One bar for progress and results. Synthetic data, no tenant, no Sandbox.

BeforeAll {
    $script:Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $script:AppDir = Join-Path $script:Repo 'src\SecurityReview\app'
    . (Join-Path $script:AppDir 'InboxWindow.ps1') -NoAutoStart

    function Get-TestFolder { (New-Item -ItemType Directory -Force -Path (Join-Path $TestDrive ([guid]::NewGuid().ToString('N')))).FullName }
    function Get-Id([int]$n) { '{0:d8}-1111-4111-8111-111111111111\aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa' -f $n }
    function Get-Request([int]$n, [string]$Status = '') {
        [pscustomobject]@{ ExportIdentity = (Get-Id $n); Received = ([datetime]'2026-12-24 10:00').AddMinutes(-$n); Expires = [datetime]'2027-01-08'; Sender = "s$n@x.example"
            Subject = "Subject $n"; QuarantineTypes = 'Phish'; Recipients = @('u@corp.example'); CopiesText = '1 pending'; Status = $Status }
    }
    function Open-Window([int]$Count = 5, [switch]$Live) {
        $root = Get-TestFolder
        foreach ($d in 'Incoming', 'Reports', 'State') { New-Item -ItemType Directory -Force -Path (Join-Path $root $d) | Out-Null }
        $ctx = Initialize-InboxWindow -Incoming "$root\Incoming" -Reports "$root\Reports" -StateDir "$root\State" -ConfigFile "$root\org.json" -NoAutoStart:(-not $Live)
        $ctx.ModuleInstalled = $true
        $f = $ctx.Form
        $f.ShowInTaskbar = $false; $f.Opacity = 0; $f.StartPosition = 'Manual'; $f.Location = New-Object System.Drawing.Point(-32000, -32000)
        $f.Show()
        $ctx.SignedIn = $true; $ctx.TenantDomain = 'corp.example'
        $ctx.Capabilities = [pscustomobject]@{ List = $true; Header = $true; Export = $true; AcceptedDomains = $true }
        $ctx.RemoteRows = @(if ($Count) { 1..$Count | ForEach-Object { Get-Request $_ } })
        Sync-InboxRow $ctx
        $ctx
    }
    function Close-Window($ctx) { Close-InboxContext $ctx; $ctx.Form.Dispose() }
    function Select-Row($ctx, [int[]]$n) { $ctx.SelectedKeys = @($n | ForEach-Object { Get-Id $_ }); $ctx.RowSig = ''; Sync-InboxView $ctx }
    function Get-Card($ctx) {
        @($ctx.Ctl.LblDetail1.Text, $ctx.Ctl.LblDetail2.Text, $(if ($ctx.Ctl.EmptyCard.Visible) { $ctx.Ctl.LblEmpty.Text })) | Where-Object { $_ }
    }
    function Get-Status($ctx, [int]$n) { @($ctx.Rows | Where-Object { $_.Identity -eq (Get-Id $n) })[0].Status }
    $script:Warn = @{ Source = 'download'; Text = '1 of 3 messages not saved. Select it and try again.'; Actions = @('Dismiss') }
}

Describe 'Bar: one fixed priority' {
    It 'shows <Kind> for running=<R> warning=<W> result=<Res> sandbox=<S>' -ForEach @(
        @{ R = 1; W = 1; Res = 1; S = 1; Kind = 'Running' }
        @{ R = 0; W = 1; Res = 1; S = 1; Kind = 'Warning' }
        @{ R = 0; W = 0; Res = 1; S = 1; Kind = 'Result' }
        @{ R = 0; W = 0; Res = 0; S = 1; Kind = 'Sandbox' }
        @{ R = 0; W = 0; Res = 0; S = 0; Kind = 'None' }
    ) {
        $item = { param($on, $name) if ($on) { @{ Text = $name; Actions = @('Dismiss') } } }
        $bar = Get-QraBarState -Running (& $item $R 'run') -Warning (& $item $W 'warn') -Result (& $item $Res 'result') -Sandbox (& $item $S 'box')
        $bar.Kind | Should -BeExactly $Kind
        if ($Kind -eq 'None') { $bar.Text | Should -BeExactly ''; @($bar.Actions).Count | Should -Be 0 }
    }
    It 'brings a warning back when the running operation ends, and shows the next item after Dismiss' {
        $ctx = Open-Window
        try {
            $ctx.Warning = $script:Warn
            $ctx.SandboxSession = @{ Managed = $true; Running = $true; Export = $true; Starting = $false }
            $ctx.Phase = 'Loading'; Sync-InboxView $ctx
            $ctx.LastBar.Kind | Should -BeExactly 'Running'
            $ctx.Phase = 'Ready'; Sync-InboxView $ctx
            $ctx.LastBar.Text | Should -BeExactly $script:Warn.Text
            $ctx.Result = @{ Text = 'Download cancelled. 1 file saved to Incoming.'; Actions = @('Dismiss') }
            Invoke-InboxAction $ctx 'Dismiss'
            $ctx.LastBar.Kind | Should -BeExactly 'Result'
            Invoke-InboxAction $ctx 'Dismiss'
            $ctx.LastBar.Kind | Should -BeExactly 'Sandbox'
            $ctx.LastBar.Text | Should -BeExactly 'Sandbox open.'
        } finally { Close-Window $ctx }
    }
}

Describe 'Bar: status column' {
    It 'shows Queued, Downloading and Not saved, and Saved for a linked file' {
        $requests = @(1..5 | ForEach-Object { Get-Request $_ })
        $sha = 'a' * 64
        $files = @([pscustomobject]@{ Name = 'one.zip'; LastWriteTime = [datetime]'2026-12-24'; Sha256 = $sha })
        $state = @([pscustomobject]@{ identity_hash = (Get-QraIdentityHash (Get-Id 1)); file_name = 'one.zip'; sha256 = $sha; header_verdict = 'no_flags' })
        $transfer = @{}
        $transfer[(Get-QraIdentityHash (Get-Id 2))] = @{ Status = 'Downloading' }
        $transfer[(Get-QraIdentityHash (Get-Id 3))] = @{ Status = 'Queued' }
        $transfer[(Get-QraIdentityHash (Get-Id 4))] = @{ Status = 'Not saved'; Note = 'Exchange did not return this message.' }
        $rows = @(Merge-QraInboxRow -Requests $requests -LocalFiles $files -InboxState $state -Transfer $transfer)
        ($rows.Status -join ',') | Should -BeExactly 'Saved,Downloading,Queued,Not saved,New'
        $rows[3].Note | Should -BeExactly 'Exchange did not return this message.'
        # After a restart only State\inbox.json and the file are left.
        (@(Merge-QraInboxRow -Requests $requests -LocalFiles $files -InboxState $state)[0]).Status | Should -BeExactly 'Saved'
        (@(Merge-QraInboxRow -Requests $requests -LocalFiles $files -InboxState $state -QueueState @{ 'one.zip' = 'Starting' })[0]).Status | Should -BeExactly 'Starting'
    }
    It 'keeps Not saved until the list is read again' {
        $ctx = Open-Window
        try {
            $ctx.NotSaved[(Get-QraIdentityHash (Get-Id 2))] = 'Exchange did not return this message.'
            Sync-InboxRow $ctx; Select-Row $ctx 2
            Get-Status $ctx 2 | Should -BeExactly 'Not saved'
            $ctx.LastView.PrimaryAction | Should -BeExactly 'Analyze in Sandbox'
            Get-Card $ctx | Should -Contain 'Exchange did not return this message.'
            @($ctx.Ctl.List.Items | Where-Object { $_.SubItems[6].Text -eq "$([char]0x26A0) Not saved" }).Count | Should -Be 1
            Clear-InboxNotSaved $ctx; Sync-InboxRow $ctx
            Get-Status $ctx 2 | Should -BeExactly 'New'
        } finally { Close-Window $ctx }
    }
}

Describe 'Bar: every state of the message table' {
    It '<Case>: the bar says <Text> and the card does not repeat it' -ForEach @(
        @{ Case = 'sign-in'; Set = { $ctx.Phase = 'SigningIn'; $ctx.SignedIn = $false }; Kind = 'Running'; Text = 'Waiting for you to sign in...'; Buttons = 'Show sign-in window,Cancel' }
        @{ Case = 'sign-in, empty list'; Count = 0; Set = { $ctx.Phase = 'SigningIn'; $ctx.SignedIn = $false }; Kind = 'Running'; Text = 'Waiting for you to sign in...'; Buttons = 'Show sign-in window,Cancel' }
        @{ Case = 'previous window'; Set = { $ctx.WaitingForClose = $true; $ctx.PreviousFrame = 1 }; Kind = 'Running'; Text = 'Close the previous Microsoft sign-in window to try again.'; Buttons = 'Show sign-in window' }
        @{ Case = 'previous closing'; Set = { $ctx.WaitingForClose = $true }; Kind = 'Running'; Text = 'Waiting for the previous Microsoft sign-in to finish closing...'; Buttons = '' }
        @{ Case = 'sign-in failed'; Set = { $ctx.Phase = 'SignInFailed'; $ctx.SignedIn = $false }; Kind = 'Warning'; Text = 'Could not sign in. Try again.'; Buttons = 'Sign in' }
        @{ Case = 'sign-in failed, empty'; Count = 0; Set = { $ctx.Phase = 'SignInFailed'; $ctx.SignedIn = $false }; Kind = 'Warning'; Text = 'Could not sign in. Try again.'; Buttons = 'Sign in' }
        @{ Case = 'expired'; Set = { $ctx.Phase = 'SessionExpired' }; Kind = 'Warning'; Text = 'Your sign-in session expired.'; Buttons = 'Sign in' }
        @{ Case = 'expired, empty'; Count = 0; Set = { $ctx.Phase = 'SessionExpired' }; Kind = 'Warning'; Text = 'Your sign-in session expired.'; Buttons = 'Sign in' }
        @{ Case = 'loading'; Set = { $ctx.Phase = 'Loading' }; Kind = 'Running'; Text = 'Loading messages...'; Buttons = 'Cancel' }
        @{ Case = 'loading, empty'; Count = 0; Set = { $ctx.Phase = 'Loading' }; Kind = 'Running'; Text = 'Loading messages...'; Buttons = 'Cancel' }
        @{ Case = 'list failed'; Set = { $ctx.Phase = 'ListFailed' }; Kind = 'Warning'; Text = 'Could not load messages.'; Buttons = 'Try again' }
        @{ Case = 'list failed, empty'; Count = 0; Set = { $ctx.Phase = 'ListFailed' }; Kind = 'Warning'; Text = 'Could not load messages.'; Buttons = 'Try again' }
        @{ Case = 'no list role'; Count = 0; Set = { $ctx.Capabilities.List = $false }; Kind = 'Warning'; Text = 'Your role cannot list messages here.'; Buttons = '' }
        @{ Case = 'headers'; Set = { $ctx.Phase = 'HeaderLoading' }; Kind = 'Running'; Text = 'Reading headers...'; Buttons = 'Cancel' }
        @{ Case = 'header failed'; Set = { $ctx.Phase = 'HeaderFailed'; $ctx.HeaderShape = 'x' }; Kind = 'Warning'; Text = 'Could not get this header.'; Buttons = 'Try again,Copy report' }
        @{ Case = 'downloading'; Set = { $ctx.Phase = 'Downloading'; $ctx.DownloadText = 'Downloading 1 of 2 messages...' }; Kind = 'Running'; Text = 'Downloading 1 of 2 messages...'; Buttons = 'Cancel' }
        @{ Case = 'starting'; Set = { $ctx.QueueRows = @{}; $ctx.QueuePending = @([pscustomobject]@{ file_name = 'a.zip'; sha256 = 'a' * 64 }) }; Kind = 'Running'; Text = 'Starting Windows Sandbox...'; Buttons = '' }
        @{ Case = 'adding'; Set = { $ctx.SandboxSession = @{ Managed = $true; Export = $true }; $ctx.QueuePending = @([pscustomobject]@{ file_name = 'a.zip'; sha256 = 'a' * 64 }) }; Kind = 'Running'; Text = 'Adding to the Sandbox queue...'; Buttons = '' }
        @{ Case = 'sandbox, export off'; Set = { $ctx.SandboxSession = @{ Managed = $true; Export = $false } }; Kind = 'Sandbox'; Text = 'Sandbox open.'; Buttons = '' }
        @{ Case = 'warning'; Set = { $ctx.Warning = $script:Warn }; Kind = 'Warning'; Text = '1 of 3 messages not saved. Select it and try again.'; Buttons = 'Dismiss' }
    ) {
        $ctx = Open-Window $(if ($null -ne $Count) { $Count } else { 3 })
        try {
            . $Set
            Sync-InboxView $ctx
            if ($ctx.Rows.Count) { Select-Row $ctx 1 }
            $ctx.LastBar.Kind | Should -BeExactly $Kind
            $ctx.LastBar.Text | Should -BeExactly $Text
            (@($ctx.LastBar.Actions) -join ',') | Should -BeExactly $Buttons
            foreach ($line in @(Get-Card $ctx)) {
                $line.Contains($Text.TrimEnd('.')) | Should -BeFalse -Because "card line '$line'"
                $Text.Contains($line.TrimEnd('.')) | Should -BeFalse -Because "card line '$line'"
            }
        } finally { Close-Window $ctx }
    }
    It 'counts the open Sandbox and reports a closed one once' {
        $ctx = Open-Window
        try {
            $ctx.SandboxSession = @{ Managed = $true; Export = $true }
            $ctx.Rows[0].Status = 'Analyzing'; $ctx.Rows[1].Status = 'Waiting'; $ctx.Rows[2].Status = 'Waiting'
            Sync-InboxDetail $ctx
            $ctx.LastBar.Text | Should -BeExactly 'Sandbox open. 1 analyzing, 2 waiting.'
            $ctx.SandboxSession = @{}
            $ctx.Rows[0].Status = 'Not reviewed'; $ctx.Rows[1].Status = 'Not reviewed'; $ctx.Rows[2].Status = 'New'
            Sync-InboxDetail $ctx
            $ctx.LastBar.Kind | Should -BeExactly 'Result'
            $ctx.LastBar.Text | Should -BeExactly 'Sandbox closed with 2 messages left.'
            Invoke-InboxAction $ctx 'Dismiss'
            $ctx.LastBar.Kind | Should -BeExactly 'None'
        } finally { Close-Window $ctx }
    }
    It 'reports a second closed Sandbox with the same messages left' {
        $ctx = Open-Window
        try {
            foreach ($round in 1, 2) {
                Invoke-InboxAction $ctx 'Reopen Sandbox'
                $ctx.SandboxSession = @{ Managed = $true; Export = $true }
                $ctx.Rows[0].Status = 'Analyzing'; Sync-InboxDetail $ctx
                $ctx.SandboxSession = @{}
                $ctx.Rows[0].Status = 'Not reviewed'; Sync-InboxDetail $ctx
                $ctx.LastBar.Text | Should -BeExactly 'Sandbox closed with 1 message left.' -Because "round $round"
            }
        } finally { Close-Window $ctx }
    }
    It 'makes Sign in the only primary button' {
        $ctx = Open-Window
        try {
            $ctx.Phase = 'SessionExpired'; Sync-InboxView $ctx; Select-Row $ctx 1
            $ctx.Ctl.BtnNotice.Variant.ToString() | Should -BeExactly 'Primary'
            $ctx.Ctl.BtnPrimary.Visible | Should -BeFalse
            Get-Card $ctx | Should -Contain 'Sign in to download this message.'
        } finally { Close-Window $ctx }
    }
}

Describe 'Bar: place, reading aloud and a steady list' {
    It 'keeps a 40 pixel place so the list does not move' {
        $ctx = Open-Window
        try {
            $top = $ctx.Ctl.List.Top; $height = $ctx.Ctl.List.Height
            $ctx.LastBar.Kind | Should -BeExactly 'None'
            $ctx.Warning = $script:Warn; Sync-InboxView $ctx
            $ctx.Ctl.NoticeBar.Visible | Should -BeTrue
            $ctx.Ctl.NoticeBar.Height | Should -Be (S 40)
            $ctx.Ctl.BtnNotice.Bottom | Should -BeLessOrEqual (S 40)
            $ctx.Ctl.NoticeBar.Bottom | Should -BeLessOrEqual $ctx.Ctl.List.Top
            $ctx.Ctl.List.Top | Should -Be $top
            $ctx.Ctl.List.Height | Should -Be $height
        } finally { Close-Window $ctx }
    }
    It 'shows the filter in the toolbar row' {
        $ctx = Open-Window
        try {
            $top = $ctx.Ctl.List.Top
            $ctx.Days = 3; Sync-InboxView $ctx
            $ctx.Ctl.Filter.Visible | Should -BeTrue
            $ctx.Ctl.Filter.Top | Should -BeLessThan $ctx.Ctl.BtnRefresh.Bottom
            $ctx.Ctl.ClearFilter.Right | Should -BeLessOrEqual $ctx.Ctl.BtnMore.Left
            $ctx.Ctl.List.Top | Should -Be $top
        } finally { Close-Window $ctx }
    }
    It 'is a live region and names a warning in words' {
        $ctx = Open-Window
        try {
            $ctx.Ctl.LblNotice.LiveSetting.ToString() | Should -BeExactly 'Polite'
            $ctx.Warning = $script:Warn; Sync-InboxView $ctx
            $ctx.Ctl.LblNotice.Text | Should -BeExactly "$([char]0x26A0)  $($script:Warn.Text)"
            $ctx.Ctl.LblNotice.AccessibleName | Should -BeExactly "Warning: $($script:Warn.Text)"
        } finally { Close-Window $ctx }
    }
    It 'keeps selection, scroll position and row positions while the live timer runs' {
        $ctx = Open-Window 60 -Live
        try {
            Select-Row $ctx 40
            $ctx.Ctl.List.TopItem = $ctx.Ctl.List.Items[30]
            $pump = { $sw = [Diagnostics.Stopwatch]::StartNew(); while ($sw.ElapsedMilliseconds -lt 900) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 20 } }
            & $pump
            $place = { '{0}|{1}|{2}' -f $ctx.Ctl.List.TopItem.Index, $ctx.Ctl.List.Items[$ctx.Ctl.List.TopItem.Index].Position.Y, (@($ctx.Ctl.List.SelectedIndices) -join ',') }
            $before = & $place
            $ctx.Warning = $script:Warn; Sync-InboxDetail $ctx; & $pump
            & $place | Should -BeExactly $before
            $ctx.Warning = $null; Sync-InboxDetail $ctx; & $pump
            & $place | Should -BeExactly $before
        } finally { Close-Window $ctx }
    }
    It 'no longer has the Downloaded panel' {
        $text = (Get-ChildItem $script:AppDir -Filter 'Inbox*.ps1' | ForEach-Object { [IO.File]::ReadAllText($_.FullName) }) -join "`n"
        $text | Should -Not -Match 'Downloaded panel|DoneCard|DownloadedVisible|Test-QraShowDownloadedPanel'
    }
}
