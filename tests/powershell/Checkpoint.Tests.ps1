BeforeAll {
    $app = Join-Path (Split-Path (Split-Path $PSScriptRoot)) 'src/SecurityReview/app'
    . "$app/InboxWindow.ps1" -NoAutoStart
    $script:syntheticIdentity = '11111111-1111-4111-8111-111111111111\aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
}
Describe 'Inbox checkpoint' {
    It 'drains cancelled and completed stale work before one immediate refresh' {
        function Sync-InboxDetail {}
        function Sync-InboxRow {}
        foreach ($late in $false,$true) {
            $ctx = @{ Session=New-RrSession; SignedIn=$true; Capabilities=@{List=$true}; ListGen=0; SessionGen=0
                ListScript={ Start-Sleep -Milliseconds 250; [pscustomobject]@{ Messages=@('old') } } }
            try {
                Invoke-InboxListLoad $ctx
                $old = $ctx.Work
                if ($late) { $old.Handle.AsyncWaitHandle.WaitOne(5000) | Should -BeTrue }
                Invoke-InboxListCancel $ctx
                $ctx.ListScript = { [pscustomobject]@{ Messages=@('fresh') } }
                Invoke-InboxListLoad $ctx
                Invoke-InboxListLoad $ctx
                $ctx.Work | Should -Be $old
                for ($i=0; $ctx.Work -and $i -lt 200; $i++) { Step-InboxSessionWork $ctx; Start-Sleep -Milliseconds 10 }
                $old.Disposed | Should -BeTrue
                $ctx.RemoteRows | Should -Be @('fresh')
                $ctx.ListGen | Should -Be 3
            } finally { Close-RrSession $ctx.Session }
        }
    }
    It 'resets remote data on same tenant, empty result, failure and lost list permission' {
        function Sync-InboxDetail {}
        function Sync-InboxRow {}
        function Invoke-InboxListLoad {}
        foreach ($case in 'same','empty','failure','lost','cancel') {
            $ctx = @{Session=New-RrSession; SignedIn=$true; TenantKey='a'; RawPending=1000; RemoteRows=@('old'); SelectedKeys=@('remote','local:a')
                PrevConnectState=@{Phase='SessionExpired';SignedIn=$true;TenantKey='a'}; Capabilities=@{List=$true}; WorkKind='connect' }
            $op = switch ($case) {
                same { { [pscustomobject]@{Capabilities=@{List=$true};TenantKey='a'} } }
                empty { {} }
                failure { {throw 'failed'} }
                lost { $ctx.WorkKind='list'; {throw 'access denied'} }
                cancel { {throw 'authentication_canceled'} }
            }
            $session = $ctx.Session
            try {
                $ctx.Work = Invoke-RrStep $session $op
                $ctx.Work.Handle.AsyncWaitHandle.WaitOne(5000) | Should -BeTrue
                Step-InboxSessionWork $ctx
                if ($case -eq 'cancel') { $ctx.Phase | Should -Be 'SessionExpired'; continue }
                $ctx.RemoteRows | Should -BeNullOrEmpty -Because $case
                $ctx.SelectedKeys | Should -Be @('local:a')
                $ctx.RawPending | Should -Be 0
                if ($case -ne 'same') { $ctx.TenantKey | Should -BeNullOrEmpty; $ctx.Capabilities.List | Should -BeFalse }
            } finally {
                if ($ctx.Session) { Close-RrSession $ctx.Session }
                if ($ctx.Disconnect) {
                    $ctx.Disconnect.Handle.AsyncWaitHandle.WaitOne(10000) | Should -BeTrue
                    (Complete-QraWork $ctx.Disconnect).Error | Should -BeNullOrEmpty
                }
                $session.Closed | Should -BeTrue
            }
        }
    }
    It 'starts the production window without synchronous scan or teardown waits' {
        $source = Get-Content "$app/InboxWindow.ps1" -Raw
        $source | Should -Not -Match 'Sync-InboxLocal \$ctx; Sync-InboxView'
        (Get-Command Close-InboxContext).Definition | Should -Not -Match 'WaitOne|Close-RrSession'
    }
    It 'keeps replacements and pending hashes separate from saved decisions' {
        $a = 'a' * 64
        $entry = @{ identity_hash = Get-QraIdentityHash $script:syntheticIdentity; file_name = 'file.zip'; sha256 = $a }
        foreach ($hash in @(('b' * 64), '')) {
            $rows = @(Merge-QraInboxRow -Requests @(@{ExportIdentity=$script:syntheticIdentity}) -InboxState @($entry) -Decisions @{$a=@{final_decision='Release'}} -LocalFiles @(@{Name='file.zip';Sha256=$hash}))
            $rows.Count | Should -Be 2
            $rows[1].Decision | Should -BeNullOrEmpty
            $rows[0].FileName | Should -BeNullOrEmpty
        }
    }
    It 'stores only hashes for manual files and replaces state' {
        $p = Join-Path $TestDrive 'state.json'
        foreach ($c in 'a','b') {
            Write-QraInboxState $p @(@{sha256=$c*64;file_name='private.zip';header_verdict='problems'})
            $item = (Get-Content $p -Raw | ConvertFrom-Json).items[0]
            @($item.PSObject.Properties.Name) | Should -Be @('sha256')
            $item.sha256 | Should -Be ($c*64)
        }
    }
    It 'marks newly watched directories dirty and reconciles missed events independently' {
        $ctx = @{ Incoming=$TestDrive; Watchers=@{}; Form=New-Object Windows.Forms.Form; DecisionCache=@{}; StateDir=$TestDrive }
        try {
            [void]$ctx.Form.Handle
            $ctx.Form.Tag = $ctx
            Sync-InboxWatcher $ctx
            $ctx.LocalDirty | Should -BeTrue
            $ctx.LocalDirty = $false
            $ctx.NextPollAt = [datetime]::MaxValue
            $ctx.NextRescan = [datetime]::MinValue
            function Invoke-InboxScan { $ctx.Rescanned = $true }
            function Invoke-InboxPendingHash {}
            Step-InboxLiveTick $ctx
            $ctx.Rescanned | Should -BeTrue
        } finally { Close-InboxContext $ctx; $ctx.Form.Dispose() }
    }
    It 'refreshes changed decision sources even if the verdict stays the same' {
        $ctx = @{ StateDir=$TestDrive; DecisionCache=@{}; Incoming=$TestDrive; Reports=$TestDrive }
        try {
            Sync-InboxBgRunspace $ctx
            foreach ($name in 'A','B') {
                $entry = @{record_complete=$true;input_sha256='c'*64;final_decision='Delete and block';iocs=@{domains=@("$name.example")}}
                $path = Join-Path $TestDrive "Decision-$name.json"
                [IO.File]::WriteAllText($path, ($entry | ConvertTo-Json -Depth 4))
                for ($i=0; $i -lt 150 -and -not $ctx.ScanWork; $i++) { Invoke-InboxScan $ctx; Start-Sleep -Milliseconds 20 }
                $ctx.ScanWork.Handle.AsyncWaitHandle.WaitOne(5000) | Should -BeTrue
                Step-InboxScanResult $ctx | Should -BeTrue
                $ctx.DecisionMap[('c'*64)].iocs.domains[0] | Should -BeExactly "$name.example"
            }
        } finally { Close-InboxContext $ctx }
    }
    It 'reloads every verdict in the actual background scanner' {
        $ctx = @{ StateDir=$TestDrive; DecisionCache=@{}; Incoming=$TestDrive; Reports=$TestDrive }
        $entries = foreach ($v in 'problems','look_closer','no_flags') { @{identity_hash=Get-QraIdentityHash $v; header_verdict=$v} }
        Write-QraInboxState (Join-Path $TestDrive 'inbox.json') $entries
        try {
            Sync-InboxBgRunspace $ctx
            for ($i=0; $i -lt 150; $i++) {
                Invoke-InboxScan $ctx
                if (Step-InboxScanResult $ctx) { break }
                Start-Sleep -Milliseconds 30
            }
            $ctx.InboxState.header_verdict | Should -Be @('problems','look_closer','no_flags')
        } finally { Close-InboxContext $ctx }
    }
    It 'classifies nested exceptions and prioritizes non-expiry AADSTS codes' {
        function Get-NestedRecord([string]$message, [string]$outer='wrapper') {
            $inner = [Exception]::new($message)
            $wrapped = [AggregateException]::new($outer, [Exception]::new('middle', $inner))
            [Management.Automation.ErrorRecord]::new($wrapped,'Test','NotSpecified',$null)
        }
        Test-RrSessionError (Get-NestedRecord 'AADSTS50105' 'invalid_grant token expired') | Should -BeFalse
        Test-RrSessionError (Get-NestedRecord 'access token is expired') | Should -BeTrue
        Test-RrSessionError (Get-NestedRecord 'AADSTS70043') | Should -BeTrue
        Test-RrAccessError (Get-NestedRecord 'access denied') | Should -BeTrue
        Test-RrSignInCancel (Get-NestedRecord 'authentication_canceled') | Should -BeTrue
    }
    It 'classifies full errors before display and gives policy priority' {
        Test-RrSessionError 'access token is expired' | Should -BeTrue
        Test-RrSessionError 'AADSTS53003 invalid_grant' | Should -BeFalse
        $session = New-RrSession @()
        try {
            $work = Invoke-RrStep $session { throw (('x'*600)+' token expired') }
            (Complete-RrStep $work).SessionExpired | Should -BeTrue
        } finally { Close-RrSession $session }
    }
    It 'does not choose a tenant from ambiguous connections' {
        function Get-ConnectionInformation { @{Organization='a.example'}; @{Organization='b.example'} }
        (Get-RrConnectionTenant).TenantDomain | Should -BeNullOrEmpty
    }
    It 'never queues Open local files alone or in groups' {
        $rows = @(Merge-QraInboxRow -LocalFiles @(@{Name='a.zip'},@{Name='b.zip'}) -QueueState @{'a.zip'='Open';'b.zip'='Open'} -ExportOn $true)
        foreach ($keys in @(, $rows.Key) + @($rows[0].Key)) {
            (Get-QraInboxViewState -Rows $rows -SelectedKeys $keys -SignedIn $false).QueueableKeys | Should -BeNullOrEmpty
        }
    }
    It 'retains production copy counts and reveals direction controls' {
        $msg = Group-RrMessages @([pscustomobject]@{Identity=$script:syntheticIdentity;MessageId='a@example.invalid';Subject=('A&B'+[char]0x202e);ReleaseStatus='Requested';ReceivedTime=[datetime]'2026-01-01';RecipientAddress=@('a@example.invalid')})
        $row = Merge-QraInboxRow -Requests @($msg)
        $row.CopiesText | Should -Not -BeNullOrEmpty
        $row.CopiesText | Should -Be $msg.CopiesText
        $row.Subject | Should -Be 'A&B[U+202E]'
    }
}
