#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
# Pester 5. 6f: a file added by hand links to its release request after analysis. Synthetic data, no tenant, no Sandbox.

BeforeAll {
    $script:Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $script:AppDir = Join-Path $script:Repo 'src\SecurityReview\app'
    . (Join-Path $script:AppDir 'InboxWindow.ps1') -NoAutoStart

    function Get-Id([int]$n) { '{0:d8}-1111-4111-8111-111111111111\aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa' -f $n }
    function Get-Request([int]$n, [string]$MessageId = "<m$n@x.example>", [string]$From = "s$n@x.example", [string]$Subject = "Subject $n", [string]$Status = 'Pending') {
        [pscustomobject]@{ ExportIdentity = (Get-Id $n); MessageId = $MessageId; Received = [datetime]'2026-12-24 10:00'; Expires = [datetime]'2027-01-08'; Sender = $From
            Subject = $Subject; QuarantineTypes = 'Phish'; Recipients = @('u@corp.example'); CopiesText = '1 pending'; Status = $Status }
    }
    function Get-Sha([string]$c) { ($c * 64).Substring(0, 64) }
    function Get-Local([string]$Name, [string]$Sha) { [pscustomobject]@{ Name = $Name; Sha256 = $Sha } }
    function Get-Record([string]$Sha, [int]$n = 1, [hashtable]$Change = @{}) {
        $record = [ordered]@{ record_complete = $true; input_sha256 = $Sha; final_decision = 'Delete and block'; sender = "s$n@x.example"; subject = "Subject $n"
            message_id_sha256 = (Get-QraMessageIdHash "<m$n@x.example>") }
        foreach ($k in $Change.Keys) { $record[$k] = $Change[$k] }
        [pscustomobject]$record
    }
    function Get-Link([object[]]$Requests, [object[]]$Files, [object[]]$Records, [object[]]$State = @()) {
        $map = @{}
        foreach ($r in $Records) { $map[[string]$r.input_sha256] = $r }
        @(Get-QraAutoLink -Requests $Requests -LocalFiles $Files -Decisions $map -InboxState $State)
    }

    function Open-Window([string]$Root) {
        $ctx = Initialize-InboxWindow -Incoming "$Root\Incoming" -Reports "$Root\Reports" -StateDir "$Root\State" -ConfigFile "$Root\org.json" -NoAutoStart
        $ctx.ModuleInstalled = $true
        $f = $ctx.Form
        $f.ShowInTaskbar = $false; $f.Opacity = 0; $f.StartPosition = 'Manual'; $f.Location = New-Object System.Drawing.Point(-32000, -32000)
        $f.Show()
        $ctx
    }
    function Close-Window($ctx) { Close-InboxContext $ctx; $ctx.Form.Dispose() }
    function Connect-Window($ctx, [object[]]$Requests) {
        $ctx.SignedIn = $true; $ctx.TenantDomain = 'corp.example'
        $ctx.Capabilities = [pscustomobject]@{ List = $true; Header = $true; Export = $false; AcceptedDomains = $true }
        $ctx.RemoteRows = @($Requests)
        Get-ChildItem -LiteralPath $ctx.Incoming -File | ForEach-Object { $ctx.IncomingHashes[$_.FullName] = (Get-FileHash -LiteralPath $_.FullName).Hash.ToLowerInvariant() }
        Sync-InboxLocal $ctx
    }
    function Get-Case([string]$Change = '') {
        $root = (New-Item -ItemType Directory -Force -Path (Join-Path $TestDrive ([guid]::NewGuid().ToString('N')))).FullName
        foreach ($d in 'Incoming', 'Reports', 'State') { New-Item -ItemType Directory -Force -Path (Join-Path $root $d) | Out-Null }
        [IO.File]::WriteAllText("$root\org.json", '{"org_domains":["corp.example"]}')
        $file = "$root\Incoming\download.zip"
        [IO.File]::WriteAllText($file, "synthetic package $root")
        $sha = (Get-FileHash -LiteralPath $file).Hash.ToLowerInvariant()
        $record = Get-Record $sha 1 @{ iocs = @{ sender = 's1@x.example'; sender_domain = 'x.example'; domains = @(); urls = @(); sha256 = @() } }
        [IO.File]::WriteAllText("$root\Reports\Decision-1.json", ($record | ConvertTo-Json -Depth 5))
        @{ Root = $root; File = $file; Sha = $sha; State = "$root\State\inbox.json" }
    }
    function Get-Row($ctx, [int]$n) { @($ctx.Rows | Where-Object { $_.Identity -eq (Get-Id $n) })[0] }
    function Select-Row($ctx, [int]$n) { $ctx.SelectedKeys = @(Get-Id $n); $ctx.RowSig = ''; Sync-InboxView $ctx }
    function Get-Card($ctx) { @($ctx.Ctl.LblDetail1.Text, $ctx.Ctl.LblDetail2.Text) -join ' ' }
    $script:Note = 'Linked to a file you added.'
}

Describe 'Link: Message-ID hash' {
    It 'ignores spaces and angle brackets' {
        $plain = Get-QraMessageIdHash 'a@b.example'
        $plain | Should -Match '\A[0-9a-f]{64}\z'
        Get-QraMessageIdHash ' < a@b.example > ' | Should -BeExactly $plain
        Get-QraMessageIdHash 'A@b.example' | Should -Not -BeExactly $plain
        Get-QraMessageIdHash '<>' | Should -BeExactly ''
        Get-QraMessageIdHash $null | Should -BeExactly ''
    }
    It 'is recorded by the Review window only for one sender: <Case>' -ForEach @(
        @{ Case = 'plain'; From = 'Pay <a@b.example>'; Id = '<i@b.example>'; Repeated = $false; Kept = $true }
        @{ Case = 'address in the quoted name'; From = '"x@y.example" <a@b.example>'; Id = '<i@b.example>'; Repeated = $false; Kept = $true }
        @{ Case = 'two mailboxes'; From = 'a@b.example, c@d.example'; Id = '<i@b.example>'; Repeated = $false; Kept = $false }
        @{ Case = 'two From headers'; From = 'a@b.example'; Id = '<i@b.example>'; Repeated = $true; Kept = $false }
        @{ Case = 'no Message-ID'; From = 'a@b.example'; Id = ''; Repeated = $false; Kept = $false }
        @{ Case = 'truncated Message-ID'; From = 'a@b.example'; Id = '<iiii...[truncated]'; Repeated = $false; Kept = $false }
    ) {
        $message = [pscustomobject]@{ headers = [pscustomobject]@{ From = $From; 'Message-ID' = $Id }; from_repeated = $Repeated }
        $hash = Get-QraReviewMessageIdHash $message
        if ($Kept) { $hash | Should -BeExactly (Get-QraMessageIdHash $Id) } else { $hash | Should -BeExactly '' }
    }
}

Describe 'Link: exactly one request and exactly one added file' {
    It 'links one match' {
        $sha = Get-Sha 'a'
        $links = Get-Link @((Get-Request 1), (Get-Request 2)) @((Get-Local 'a.zip' $sha)) @((Get-Record $sha))
        $links | Should -HaveCount 1
        $links[0].identity_hash | Should -BeExactly (Get-QraIdentityHash (Get-Id 1))
        $links[0].file_name | Should -BeExactly 'a.zip'
        $links[0].sha256 | Should -BeExactly $sha
    }
    It 'compares the sender without regard to case' {
        $sha = Get-Sha 'a'
        Get-Link @(Get-Request 1 -From 'S1@X.example') @((Get-Local 'a.zip' $sha)) @((Get-Record $sha)) | Should -HaveCount 1
    }
    It 'does not link: <Case>' -ForEach @(
        @{ Case = 'no matching request'; Requests = { Get-Request 2 }; Change = @{} }
        @{ Case = 'two requests with one Message-ID'; Requests = { Get-Request 1; Get-Request 9 -MessageId '<m1@x.example>' -From 's1@x.example' -Subject 'Subject 1' }; Change = @{} }
        @{ Case = 'wrong sender'; Requests = { Get-Request 1 -From 'other@x.example' }; Change = @{} }
        @{ Case = 'wrong subject'; Requests = { Get-Request 1 -Subject 'subject 1' }; Change = @{} }
        @{ Case = 'request without a Message-ID'; Requests = { Get-Request 1 -MessageId '' }; Change = @{} }
        @{ Case = 'several senders on the request'; Requests = { Get-Request 1 -From 's1@x.example; b@x.example' }; Change = @{ sender = 's1@x.example; b@x.example' } }
        @{ Case = 'empty subject'; Requests = { Get-Request 1 -Subject '' }; Change = @{ subject = '' } }
        @{ Case = 'record without the field'; Requests = { Get-Request 1 }; Change = @{ message_id_sha256 = $null } }
        @{ Case = 'short hash'; Requests = { Get-Request 1 }; Change = @{ message_id_sha256 = 'abc' } }
        @{ Case = 'huge hash'; Requests = { Get-Request 1 }; Change = @{ message_id_sha256 = ('a' * 100000) } }
        @{ Case = 'nested hash'; Requests = { Get-Request 1 }; Change = @{ message_id_sha256 = @{ value = ('a' * 64) } } }
        @{ Case = 'hash in a list'; Requests = { Get-Request 1 }; Change = @{ message_id_sha256 = @(('a' * 64), ('b' * 64)) } }
        @{ Case = 'sender is not text'; Requests = { Get-Request 1 }; Change = @{ sender = @('s1@x.example') } }
        @{ Case = 'subject is not text'; Requests = { Get-Request 1 }; Change = @{ subject = @{ value = 'Subject 1' } } }
    ) {
        $sha = Get-Sha 'a'
        Get-Link @(& $Requests) @((Get-Local 'a.zip' $sha)) @((Get-Record $sha 1 $Change)) | Should -HaveCount 0
    }
    It 'does not link two records that name one Message-ID for different files' {
        $a = Get-Sha 'a'; $b = Get-Sha 'b'
        Get-Link @(Get-Request 1) @((Get-Local 'a.zip' $a), (Get-Local 'b.zip' $b)) @((Get-Record $a), (Get-Record $b)) | Should -HaveCount 0
    }
    It 'does not link two copies of one file' {
        $a = Get-Sha 'a'
        Get-Link @(Get-Request 1) @((Get-Local 'a.zip' $a), (Get-Local 'a-copy.zip' $a)) @((Get-Record $a)) | Should -HaveCount 0
    }
    It 'ignores a record for a file that is not in Incoming' {
        Get-Link @(Get-Request 1) @((Get-Local 'a.zip' (Get-Sha 'a'))) @((Get-Record (Get-Sha 'b'))) | Should -HaveCount 0
    }
    It 'waits until every file is hashed' {
        $a = Get-Sha 'a'
        Get-Link @(Get-Request 1) @((Get-Local 'a.zip' $a), (Get-Local 'new.zip' '')) @((Get-Record $a)) | Should -HaveCount 0
    }
    It 'never links to a request that already has a file, even a deleted one' {
        $a = Get-Sha 'a'
        $state = @([pscustomobject]@{ identity_hash = (Get-QraIdentityHash (Get-Id 1)); file_name = 'old.zip'; sha256 = (Get-Sha 'c'); header_verdict = '' })
        Get-Link @(Get-Request 1) @((Get-Local 'a.zip' $a)) @((Get-Record $a)) $state | Should -HaveCount 0
    }
    It 'links a request whose headers were only checked' {
        $a = Get-Sha 'a'
        $state = @([pscustomobject]@{ identity_hash = (Get-QraIdentityHash (Get-Id 1)); file_name = ''; sha256 = ''; header_verdict = 'no_flags' })
        Get-Link @(Get-Request 1) @((Get-Local 'a.zip' $a)) @((Get-Record $a)) $state | Should -HaveCount 1
    }
    It 'does not link a file that another request already holds, in this tenant or another' {
        $a = Get-Sha 'a'
        $state = @([pscustomobject]@{ identity_hash = (Get-QraIdentityHash (Get-Id 7)); file_name = 'a.zip'; sha256 = $a; header_verdict = '' })
        Get-Link @(Get-Request 1) @((Get-Local 'a.zip' $a)) @((Get-Record $a)) $state | Should -HaveCount 0
    }
}

Describe 'Link: the inbox' {
    It 'shows the request as Decided with no extra row, says why and saves no Message-ID' {
        $case = Get-Case
        $ctx = Open-Window $case.Root
        try {
            Connect-Window $ctx @((Get-Request 1), (Get-Request 2))
            $ctx.Rows | Should -HaveCount 2
            (Get-Row $ctx 1).Status | Should -BeExactly 'Decided'
            Select-Row $ctx 1
            Get-Card $ctx | Should -Match ([regex]::Escape($script:Note))
            $ctx.Ctl.BtnPrimary.Text | Should -BeExactly 'Copy block list'
            $saved = [IO.File]::ReadAllText($case.State)
            $saved | Should -Match $case.Sha
            $saved | Should -Not -Match 'm1@x\.example'
            $saved | Should -Not -Match (Get-QraMessageIdHash '<m1@x.example>')
            $saved | Should -Not -Match 's1@x\.example|Subject 1'
            $model = Get-QraVerifiedBlockModel $ctx.Incoming $ctx.Reports $ctx.ConfigFile (Get-Row $ctx 1).Sha256
            @($model.Groups | ForEach-Object { $_.Values }) | Should -Contain 's1@x.example'
        } finally { Close-Window $ctx }
    }
    It 'keeps the link after a restart, a refresh, a filter and another sign-in' {
        $case = Get-Case
        $ctx = Open-Window $case.Root
        try { Connect-Window $ctx @(Get-Request 1) } finally { Close-Window $ctx }
        $ctx = Open-Window $case.Root
        try {
            Sync-InboxLocal $ctx
            $ctx.Rows | Should -HaveCount 1
            $ctx.Rows[0].IsLocal | Should -BeTrue -Because 'signed out, the file is an added file'
            foreach ($round in 'after restart', 'after refresh') {
                Connect-Window $ctx @(Get-Request 1)
                (Get-Row $ctx 1).Status | Should -BeExactly 'Decided' -Because $round
                $ctx.Rows | Should -HaveCount 1 -Because $round
            }
            Clear-InboxRemote $ctx; $ctx.SignedIn = $false; Sync-InboxRow $ctx
            Connect-Window $ctx @(Get-Request 1)
            Select-Row $ctx 1
            Get-Card $ctx | Should -Match ([regex]::Escape($script:Note))
        } finally { Close-Window $ctx }
    }
    It 'is not applied to a request of another tenant' {
        $case = Get-Case
        $ctx = Open-Window $case.Root
        try {
            Connect-Window $ctx @(Get-Request 1)
            Clear-InboxRemote $ctx
            # the same message quarantined in a second tenant has another identity
            Connect-Window $ctx @(Get-Request 8 -MessageId '<m1@x.example>' -From 's1@x.example' -Subject 'Subject 1')
            (Get-Row $ctx 8).Status | Should -BeExactly 'New'
            @($ctx.Rows | Where-Object { $_.IsLocal }) | Should -HaveCount 1
        } finally { Close-Window $ctx }
    }
    It 'keeps the decision on the row when the linked file is deleted' {
        $case = Get-Case
        $ctx = Open-Window $case.Root
        try {
            Connect-Window $ctx @(Get-Request 1)
            Remove-Item -LiteralPath $case.File
            Sync-InboxLocal $ctx
            $ctx.Rows | Should -HaveCount 1
            (Get-Row $ctx 1).Status | Should -BeExactly 'Decided'
        } finally { Close-Window $ctx }
    }
    It 'moves the selection from the added file to the linked row' {
        $case = Get-Case
        $ctx = Open-Window $case.Root
        try {
            Connect-Window $ctx @()
            $ctx.SelectedKeys = @('local:download.zip'); $ctx.RowSig = ''; Sync-InboxView $ctx
            Connect-Window $ctx @(Get-Request 1)
            @($ctx.SelectedKeys) | Should -Be @(Get-Id 1)
        } finally { Close-Window $ctx }
    }
    It 'leaves a file with no matching request as an added file' {
        $case = Get-Case
        $ctx = Open-Window $case.Root
        try {
            Connect-Window $ctx @(Get-Request 2)
            $ctx.Rows | Should -HaveCount 2
            @($ctx.Rows | Where-Object { $_.IsLocal })[0].Type | Should -BeExactly 'Added file'
            (Get-Row $ctx 2).Status | Should -BeExactly 'New'
            Test-Path -LiteralPath $case.State | Should -BeFalse
        } finally { Close-Window $ctx }
    }
}
