BeforeAll {
    $app = Join-Path (Split-Path (Split-Path $PSScriptRoot)) 'src/SecurityReview/app'
    . "$app/InboxWindow.ps1" -NoAutoStart
    function Get-RenderedLabel($container) {
        foreach ($c in $container.Controls) {
            if (!$c.Visible) { continue }
            if ($c.Text) { $c }
            if ($c.HasChildren) { Get-RenderedLabel $c }
        }
    }
}
Describe 'More' {
    BeforeEach {
        $dir=Join-Path $TestDrive ([guid]::NewGuid().ToString())
        $ctx = Initialize-InboxWindow "$dir\Incoming" "$dir\Reports" "$dir\State" -NoAutoStart
        $ctx.Form.StartPosition='Manual'
        $ctx.Form.Location=[Drawing.Point]::new(-32000,-32000)
        $ctx.Form.ShowInTaskbar=$false
        $ctx.Form.Show()
    }
    AfterEach { Close-InboxContext $ctx; $ctx.Form.Dispose() }
    It 'renders all actions and gates remote queries' {
        Sync-InboxDemoState $ctx signedout
        ($ctx.MoreMenu.Items.Text -join '|') | Should -Be 'Show released and denied|Days and recipient filter|Decisions log|Reports folder|Download again||Delete downloads|Sign out'
        $ctx.Ctl.MenuFilter.Enabled | Should -BeFalse
        Sync-InboxDemoState $ctx no-list
        $ctx.Ctl.MenuHandled.Enabled | Should -BeFalse
        Sync-InboxDemoState $ctx full
        $ctx.Ctl.MenuFilter.Enabled | Should -BeTrue
        $d=New-InboxDialog $ctx Filter
        try {
            $d.Tag.Days.Value | Should -Be 16
            $d.Tag.Days.Minimum | Should -Be 1
            $d.Tag.Days.Maximum | Should -Be 30
        } finally { $d.Dispose() }
    }
    It 'measures visible header, information, buttons, errors and dynamic text' {
        foreach ($stateName in 'signedout','module-missing','full','no-export','no-list','loading','error','session-expired','signin-failed','signing-in') {
            Add-InboxWarning $ctx 'action' 'Synthetic error'
            Sync-InboxDemoState $ctx $stateName
            $shown=@(Get-RenderedLabel $ctx.Form)
            foreach ($ctl in $shown) {
                $ctl.AccessibleName | Should -Not -BeNullOrEmpty -Because $ctl.Text
                (Measure-QraWordCount $ctl.Text) | Should -BeLessOrEqual 20
            }
            $words=@($shown.Text)
            if ($ctx.Ctl.List.Visible) {
                $words+=@($ctx.Ctl.List.Columns.Text)
                foreach ($row in $ctx.Rows) { $words+=@($row.Type,$row.HeaderChip.Label,$row.Status) }
            }
            (Measure-QraWordCount ($words -join ' ')) | Should -BeLessOrEqual 70 -Because $stateName
        }
    }
    It 'keeps handled rows out of analysis and pending counts' {
        Sync-InboxDemoState $ctx full
        foreach ($status in 'Released','Denied') {
            $ctx.RemoteRows=@([pscustomobject]@{ExportIdentity='x';Status=$status;CopiesText='1 pending'})
            Sync-InboxRow $ctx
            $ctx.Rows[0].Status | Should -Be $status
            $ctx.SelectedKeys=@($ctx.Rows[0].Key)
            Sync-InboxDetail $ctx
            $ctx.Ctl.LblDetSub.Text | Should -Not -Match 'pending'
            $ctx.LastView.PrimaryAction | Should -Not -Be 'Analyze in Sandbox'
            $ctx.LastView.QueueableKeys | Should -BeNullOrEmpty
            (Get-QraQueueableSelection $ctx.Rows $true).Queueable.Count | Should -Be 0
        }
    }
    It 'drains once for repeated changes, shows empty filtered results and clears on sign out' {
        Sync-InboxDemoState $ctx full
        $ctx.Session=New-RrSession
        $ctx.ListScript={ Start-Sleep -Milliseconds 500 }
        Invoke-InboxListLoad $ctx
        $old=$ctx.Work
        $ctx.ListScript={ [pscustomobject]@{Messages=@();RawPending=if ($RrDays -eq 7 -and $RrHandled -and $RrRecipient -eq 'a@corp.example'){42}else{0}} }
        Set-InboxFilter $ctx 7 'a@corp.example' $false
        Set-InboxFilter $ctx 7 'a@corp.example' $true
        $ctx.Work | Should -Be $old
        for ($i=0; $ctx.Work -and $i -lt 200; $i++) { Step-InboxSessionWork $ctx; Start-Sleep -Milliseconds 10 }
        $ctx.RawPending | Should -Be 42
        $ctx.ListGen | Should -Be 3
        $ctx.Ctl.Filter.Text | Should -Match 'a@corp.example'
        $ctx.Ctl.ClearFilter.Visible | Should -BeTrue
        $ctx.Ctl.LblDetail1.Text | Should -Match 'filter'
        Invoke-InboxSignOut $ctx
        $ctx.Recipient | Should -BeNullOrEmpty
        $ctx.Ctl.Filter.Text | Should -BeNullOrEmpty
        $ctx.Ctl.ClearFilter.Visible | Should -BeFalse
    }
    It 'forgets on account change and close' {
        $ctx.Recipient='a@corp.example'
        Clear-InboxRemote $ctx
        $ctx.Recipient | Should -BeNullOrEmpty
        $ctx.Recipient='b@corp.example'
        Close-InboxContext $ctx
        $ctx.Recipient | Should -BeNullOrEmpty
    }
    It 'counts reviewed files, refuses Sandbox twice and skips replaced, modified, locked and new files' {
        foreach ($dir in $ctx.Incoming,$ctx.Reports,$ctx.StateDir) { [void][IO.Directory]::CreateDirectory($dir) }
        $inDir=$ctx.Incoming
        foreach ($name in 'PLACE_ZIP_HERE.txt','replace','change','locked','reviewed','keep') { [io.file]::WriteAllText("$inDir\$name",$name) }
        $sha=(Get-FileHash "$inDir\reviewed").Hash
        $decision="$($ctx.Reports)\Decision-A.json"
        [IO.File]::WriteAllText($decision,(@{input_sha256=$sha;record_complete=$true;final_decision='DELETE'}|ConvertTo-Json))
        $history="$($ctx.StateDir)\inbox.json"
        [IO.File]::WriteAllText($history,'[]')
        function Get-SandboxProcess { $true }
        { Invoke-InboxCleanup $inDir $ctx.Reports $ctx.StateDir } | Should -Throw
        function Get-SandboxProcess {}
        $snapshot=Invoke-InboxCleanup $inDir $ctx.Reports $ctx.StateDir
        $snapshot.Files.Count | Should -Be 5
        $snapshot.Unreviewed | Should -Be 4
        $d=New-InboxDialog $ctx Delete $snapshot
        try {
            $d.AcceptButton.Text | Should -Be Cancel
            $d.CancelButton.Text | Should -Be Cancel
        } finally { $d.Dispose() }
        function Get-SandboxProcess { $true }
        { Invoke-InboxCleanup $inDir $ctx.Reports $ctx.StateDir $snapshot } | Should -Throw
        function Get-SandboxProcess {}
        [IO.File]::Move("$inDir\replace","$inDir\new")
        [IO.File]::Copy("$inDir\new","$inDir\replace")
        [IO.File]::WriteAllText("$inDir\change",'edited')
        $lock=[IO.File]::Open("$inDir\locked",'Open','Read','None')
        try {
            $result=Invoke-InboxCleanup $inDir $ctx.Reports $ctx.StateDir $snapshot
            $result.Locked | Should -Be 1
            $result.Deleted | Should -Be 2
        } finally { $lock.Dispose() }
        foreach ($name in 'PLACE_ZIP_HERE.txt','replace','change','locked','new') { "$inDir\$name" | Should -Exist }
        $history | Should -Exist
        $decision | Should -Exist
    }
    It 'opens a keyboard menu, toggles handled requests and clears filters without saving recipient data' {
        Sync-InboxDemoState $ctx full
        $ctx.Ctl.BtnMore.PerformClick()
        $menu=$ctx.MoreMenu
        try {
            $menu.Visible | Should -BeTrue
            $menu.Location=[Drawing.Point]::new(-30000,-30000)
            $ctx.Ctl.MenuHandled.Select()
            $key=$menu.GetType().GetMethod('ProcessDialogKey',[Reflection.BindingFlags]'NonPublic,Instance')
            [void]$key.Invoke($menu,@([Windows.Forms.Keys]::Down))
            $ctx.Ctl.MenuFilter.Selected | Should -BeTrue
            [void]$key.Invoke($menu,@([Windows.Forms.Keys]::Escape))
            $menu.Visible | Should -BeFalse
        } finally { $menu.Close() }
        $ctx.Ctl.MenuHandled.PerformClick()
        $ctx.Handled | Should -BeTrue
        $ctx.Ctl.MenuHandled.Checked | Should -BeTrue
        Set-InboxFilter $ctx 1 'never-store@corp.example' $true
        $ctx.Ctl.Filter.AccessibleName | Should -Match 'never-store'
        $ctx.Ctl.ClearFilter.PerformClick()
        $ctx.Recipient | Should -BeNullOrEmpty
        $ctx.Days | Should -Be 16
        $ctx.Handled | Should -BeFalse
        (Get-ChildItem $TestDrive -File -Recurse | Select-String -SimpleMatch 'never-store') | Should -BeNullOrEmpty
    }
    It 'runs both file passes in workers and preserves a file locked before counting' {
        function Get-SandboxProcess {}
        [void][IO.Directory]::CreateDirectory($ctx.Incoming)
        $one=Join-Path $ctx.Incoming 'sample.txt'
        $two=Join-Path $ctx.Incoming 'busy.txt'
        [IO.File]::WriteAllText($one,'sample')
        $lock=[IO.File]::Open($two,'Create','Write','None')
        try {
            $snap=$null
            foreach ($phase in 'count','delete') {
                Start-InboxCleanup $ctx $snap
                $ctx.CleanupWork.Handle.AsyncWaitHandle.WaitOne(10000) | Should -BeTrue
                $done=Complete-QraWork $ctx.CleanupWork
                $ctx.CleanupWork=$null
                $done.Error | Should -BeNullOrEmpty
                $snap=$done.Output[0]
                $snap.Locked | Should -Be 1
                if ($phase -eq 'count') { $snap.Files.Count | Should -Be 1 }
                else { $snap.Deleted | Should -Be 1 }
            }
            $one | Should -Not -Exist
            $two | Should -Exist
        } finally { $lock.Dispose() }
    }
    It 'rejects empty explicit paths and quotes custom paths for engine handoff' {
        foreach ($key in 'Incoming','StateDir','ConfigFile','Reports','Screenshot') {
            $arg=@{}; $arg[$key]=''
            { & "$app/InboxWindow.ps1" @arg -NoAutoStart } | Should -Throw "*Invalid -$key*"
        }
        (Get-InboxScriptArgument @{Reports='C:\new kit\';Incoming='C:\two';StateDir='C:\state';ConfigFile='C:\org.json'} ) -join ' ' |
            Should -Be '-Incoming "C:\two" -Reports "C:\new kit\\" -StateDir "C:\state" -ConfigFile "C:\org.json"'
        foreach ($line in ((Get-StoreInstallHelpText) -split '\r?\n')) { (Measure-QraWordCount $line) | Should -BeLessOrEqual 20 }
    }
}
