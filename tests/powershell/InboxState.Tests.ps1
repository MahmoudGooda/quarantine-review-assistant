#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
# Pester 5. Pure inbox state model, State\inbox.json persistence, and word-budget contract tests.

BeforeAll {
    $script:Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $script:InboxPath = Join-Path $script:Repo 'src\SecurityReview\app\InboxState.ps1'
    . $script:InboxPath

    function Measure-UiWords([string]$Text) {
        if ([string]::IsNullOrWhiteSpace($Text)) { return 0 }
        @($Text -split '\s+' | Where-Object { $_ -match '[A-Za-z0-9]' }).Count
    }

    $script:AllCaps = [pscustomobject]@{ List = $true; Header = $true; Export = $true; AcceptedDomains = $true }
    $script:NoExportCaps = [pscustomobject]@{ List = $true; Header = $true; Export = $false; AcceptedDomains = $true }
    $script:NoListCaps = [pscustomobject]@{ List = $false; Header = $true; Export = $false; AcceptedDomains = $true }
    $script:NoHeaderCaps = [pscustomobject]@{ List = $true; Header = $false; Export = $true; AcceptedDomains = $true }
    $script:SampleId = '11111111-2222-4333-8444-555555555555\aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'
    $script:SampleId2 = '22222222-2222-4333-8444-555555555555\bbbbbbbb-bbbb-4ccc-8ddd-eeeeeeeeeeee'
    $script:HashA = 'a' * 64
    $script:HashB = 'b' * 64
}

Describe 'InboxState: date formatting, identity hashing, and Downloaded panel rule' {
    It 'formats dates as DD-MM HH:mm and expires as DD-MM' {
        $dt = [datetime]::new(2026, 12, 24, 10, 5, 0, [DateTimeKind]::Local)
        Format-QraInboxDate $dt | Should -Be '24-12 10:05'
        Format-QraInboxDate $dt -DateOnly | Should -Be '24-12'
        Format-QraInboxDate $null | Should -Be ''
        Format-QraInboxDate '' | Should -Be ''
    }
    It 'hashes identities deterministically with lowercase SHA-256 hex' {
        $h1 = Get-QraIdentityHash $script:SampleId
        $h2 = Get-QraIdentityHash ($script:SampleId.ToUpperInvariant())
        $h1 | Should -Match '^[0-9a-f]{64}$'
        $h1 | Should -Be $h2
        Get-QraIdentityHash '' | Should -Be ''
    }
    It 'uses neutral tone (never green) for No header flags' {
        $chip = Get-QraInboxHeaderChip 'no_flags'
        $chip.Label | Should -Be 'No header flags'
        $chip.Tone | Should -Be 'Neutral'
        $chip.Tone | Should -Not -BeIn @('Green', 'Success', 'OK')
        $chip.Symbol | Should -Not -BeNullOrEmpty

        $prob = Get-QraInboxHeaderChip 'problems'
        $prob.Label | Should -Be 'Problems'
        $prob.Tone | Should -Be 'Danger'

        $look = Get-QraInboxHeaderChip 'look_closer'
        $look.Label | Should -Be 'Look closer'
        $look.Tone | Should -Be 'Warning'
    }
    It 'shows the Downloaded panel only for multiple saved messages or any failure' {
        Test-QraShowDownloadedPanel -SavedCount 1 -FailedCount 0 | Should -BeFalse
        Test-QraShowDownloadedPanel -SavedCount 0 -FailedCount 0 | Should -BeFalse
        Test-QraShowDownloadedPanel -SavedCount 2 -FailedCount 0 | Should -BeTrue
        Test-QraShowDownloadedPanel -SavedCount 1 -FailedCount 1 | Should -BeTrue
        Test-QraShowDownloadedPanel -SavedCount 0 -FailedCount 1 | Should -BeTrue
    }
}

Describe 'InboxState: State\inbox.json persistence' {
    It 'stores only identity_hash, file_name, sha256, and header_verdict as UTF-8 without BOM' {
        $stateFile = Join-Path $TestDrive 'State\inbox.json'
        $entries = @(
            [pscustomobject]@{
                identity_hash  = (Get-QraIdentityHash $script:SampleId)
                file_name      = '20261224-1005-abcdef0123.zip'
                sha256         = $script:HashA
                header_verdict = 'problems'
                subject        = 'SECRET-SUBJECT-MUST-NOT-BE-STORED'
                sender         = 'secret@sender.example'
                recipient      = 'vip@corp.example'
                header         = 'Authentication-Results: spf=fail'
            }
        )
        Write-QraInboxState -Path $stateFile -Entries $entries
        Test-Path -LiteralPath $stateFile -PathType Leaf | Should -BeTrue
        $bytes = [IO.File]::ReadAllBytes($stateFile)
        ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) | Should -BeFalse
        $raw = [Text.Encoding]::UTF8.GetString($bytes)
        $raw | Should -Not -Match 'SECRET-SUBJECT-MUST-NOT-BE-STORED'
        $raw | Should -Not -Match 'secret@sender\.example'
        $raw | Should -Not -Match 'vip@corp\.example'
        $raw | Should -Not -Match 'Authentication-Results'
        $parsed = $raw | ConvertFrom-Json
        @($parsed.items[0].PSObject.Properties.Name | Sort-Object) | Should -Be @('file_name', 'header_verdict', 'identity_hash', 'sha256')

        $loaded = @(Read-QraInboxState -Path $stateFile)
        $loaded.Count | Should -Be 1
        $loaded[0].file_name | Should -Be '20261224-1005-abcdef0123.zip'
        $loaded[0].sha256 | Should -Be $script:HashA
        $loaded[0].header_verdict | Should -Be 'problems'
    }
    It 'never throws on missing, empty, corrupt, or non-object State\inbox.json' {
        $missing = Join-Path $TestDrive 'missing-dir\inbox.json'
        @(Read-QraInboxState -Path $missing).Count | Should -Be 0

        $cases = @('', '{truncated', '["not","object"]', '{"items":"wrong"}', '{"items":[{"identity_hash":"not-a-hash","sha256":"bad"}]}')
        for ($i = 0; $i -lt $cases.Count; $i++) {
            $p = Join-Path $TestDrive "bad-$i.json"
            [IO.File]::WriteAllText($p, $cases[$i], (New-Object Text.UTF8Encoding($false)))
            { @(Read-QraInboxState -Path $p) } | Should -Not -Throw
            @(Read-QraInboxState -Path $p).Count | Should -Be 0
        }
    }
}

Describe 'InboxState: merging rows and single-row view states' {
    BeforeAll {
        $script:Req1 = [pscustomobject]@{
            ExportIdentity  = $script:SampleId
            Received        = [datetime]::new(2026, 12, 24, 9, 47, 0)
            Expires         = [datetime]::new(2027, 1, 8, 9, 47, 0)
            Sender          = 'billing@invoice-pay.example'
            Subject         = 'Invoice 4471'
            QuarantineTypes = 'High confidence phish'
            Recipients      = @('p.nguyen@corp.example')
            CopySummary     = '1 pending'
        }
        $script:Req2 = [pscustomobject]@{
            ExportIdentity  = $script:SampleId2
            Received        = [datetime]::new(2026, 12, 24, 8, 12, 0)
            Expires         = [datetime]::new(2027, 1, 8, 8, 12, 0)
            Sender          = 'it@contoso-mail.example'
            Subject         = 'Password expires'
            QuarantineTypes = 'Phish'
            Recipients      = @('a@corp.example')
            CopySummary     = '1 pending'
        }
        $script:Local1 = [pscustomobject]@{
            Name          = 'reported-invoice.eml'
            LastWriteTime = [datetime]::new(2026, 12, 23, 14, 15, 0)
            Sha256        = $script:HashB
        }
        $script:Placeholder = [pscustomobject]@{
            Name          = 'PLACE_ZIP_HERE.txt'
            LastWriteTime = [datetime]::new(2026, 12, 1, 10, 0, 0)
            Sha256        = 'c' * 64
        }
    }
    It 'merges requests, local files (skipping PLACE_ZIP_HERE.txt), inbox state, and decisions' {
        $state = @(
            [pscustomobject]@{
                identity_hash  = (Get-QraIdentityHash $script:SampleId)
                file_name      = '20261224-0947-1111111111.zip'
                sha256         = $script:HashA
                header_verdict = 'problems'
            }
        )
        $localExport = [pscustomobject]@{
            Name          = '20261224-0947-1111111111.zip'
            LastWriteTime = [datetime]::new(2026, 12, 24, 9, 50, 0)
            Sha256        = $script:HashA
        }
        $decisions = @{
            $script:HashA = [pscustomobject]@{ final_decision = 'Delete and block'; input_sha256 = $script:HashA }
        }
        $rows = @(Merge-QraInboxRow -Requests @($script:Req1, $script:Req2) -LocalFiles @($localExport, $script:Local1, $script:Placeholder) -Decisions $decisions -InboxState $state -QueueState @{})
        $rows.Count | Should -Be 3
        $r1 = @($rows | Where-Object { $_.Identity -eq $script:SampleId })[0]
        $r1.ReceivedText | Should -Be '24-12 09:47'
        $r1.ExpiresText | Should -Be '08-01'
        $r1.HeaderChip.Label | Should -Be 'Problems'
        $r1.Status | Should -Be 'Decided'
        $r1.Decision | Should -Be 'Delete and block'

        $r2 = @($rows | Where-Object { $_.Identity -eq $script:SampleId2 })[0]
        $r2.HeaderChip.Label | Should -Be 'Not checked'
        $r2.Status | Should -Be 'New'

        $rl = @($rows | Where-Object { $_.IsLocal })[0]
        $rl.FileName | Should -Be 'reported-invoice.eml'
        $rl.HeaderChip.Label | Should -Be 'Sandbox only'
        $rl.Status | Should -Be 'New'
    }
    It 'covers every required state, capability fallback, queue status, and export-off rule' {
        $localRow = @(Merge-QraInboxRow -LocalFiles @($script:Local1))
        $reqRows = @(Merge-QraInboxRow -Requests @($script:Req1, $script:Req2))
        $checkedRows = @(Merge-QraInboxRow -Requests @($script:Req1) -InboxState @([pscustomobject]@{ identity_hash = (Get-QraIdentityHash $script:SampleId); file_name = ''; sha256 = ''; header_verdict = 'look_closer' }))
        $decBlock = @(Merge-QraInboxRow -Requests @($script:Req1) -LocalFiles @([pscustomobject]@{ Name = 'a.zip'; LastWriteTime = $script:Req1.Received; Sha256 = $script:HashA }) -InboxState @([pscustomobject]@{ identity_hash = (Get-QraIdentityHash $script:SampleId); file_name = 'a.zip'; sha256 = $script:HashA; header_verdict = 'problems' }) -Decisions @{ $script:HashA = [pscustomobject]@{ final_decision = 'Delete and block' } })
        $decKeep = @(Merge-QraInboxRow -Requests @($script:Req1) -LocalFiles @([pscustomobject]@{ Name = 'a.zip'; LastWriteTime = $script:Req1.Received; Sha256 = $script:HashA }) -InboxState @([pscustomobject]@{ identity_hash = (Get-QraIdentityHash $script:SampleId); file_name = 'a.zip'; sha256 = $script:HashA; header_verdict = 'no_flags' }) -Decisions @{ $script:HashA = [pscustomobject]@{ final_decision = 'Keep quarantined (pending verification)' } })
        $queueClosed = @(Merge-QraInboxRow -Requests @($script:Req1, $script:Req2) -QueueState @{ ($script:SampleId) = 'Closed'; ($script:SampleId2) = 'Closed' })
        $queueAnalyzing = @(Merge-QraInboxRow -Requests @($script:Req1, $script:Req2) -QueueState @{ ($script:SampleId) = 'Analyzing'; ($script:SampleId2) = 'Waiting' })
        $queueStarting = @(Merge-QraInboxRow -Requests @($script:Req1) -QueueState @{ ($script:SampleId) = 'Starting' })
        $queueReady = @(Merge-QraInboxRow -Requests @($script:Req1) -QueueState @{ ($script:SampleId) = 'Ready' })
        $noExportRows = @(Merge-QraInboxRow -Requests @($script:Req1) -LocalFiles @([pscustomobject]@{ Name = 'a.zip'; LastWriteTime = $script:Req1.Received; Sha256 = $script:HashA }) -InboxState @([pscustomobject]@{ identity_hash = (Get-QraIdentityHash $script:SampleId); file_name = 'a.zip'; sha256 = $script:HashA; header_verdict = 'problems' }) -Decisions @{ $script:HashA = [pscustomobject]@{ final_decision = 'Delete and block' } } -QueueState @{ ($script:SampleId) = 'Open' } -ExportOn:$false)

        $allStates = @(
            @{ Name = 'signedout-local';  View = (Get-QraInboxViewState -SignedIn $false -ModuleInstalled $false -Rows $localRow -SelectedKeys @($localRow[0].Key)); Primary = 'Analyze in Sandbox' }
            @{ Name = 'signedout-empty';  View = (Get-QraInboxViewState -SignedIn $false -ModuleInstalled $false -Rows @()); Primary = 'Sign in' }
            @{ Name = 'no-module-local';  View = (Get-QraInboxViewState -SignedIn $false -ModuleInstalled $false -Rows $localRow -SelectedKeys @($localRow[0].Key)); Primary = 'Analyze in Sandbox' }
            @{ Name = 'no-list';          View = (Get-QraInboxViewState -SignedIn $true -Capabilities $script:NoListCaps -Rows $localRow -SelectedKeys @()); Primary = 'Open Defender quarantine' }
            @{ Name = 'no-export';        View = (Get-QraInboxViewState -SignedIn $true -Capabilities $script:NoExportCaps -Rows $reqRows -SelectedKeys @($reqRows[0].Key)); Primary = 'Open Defender quarantine' }
            @{ Name = 'no-header';        View = (Get-QraInboxViewState -SignedIn $true -Capabilities $script:NoHeaderCaps -Rows $reqRows -SelectedKeys @($reqRows[0].Key)); Primary = 'Analyze in Sandbox' }
            @{ Name = 'loading';          View = (Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Phase 'Loading'); Primary = 'Cancel' }
            @{ Name = 'list-failed';      View = (Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Phase 'ListFailed'); Primary = 'Try again' }
            @{ Name = 'header-failed';    View = (Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Phase 'HeaderFailed' -Rows $reqRows -SelectedKeys @($reqRows[0].Key)); Primary = 'Try again' }
            @{ Name = 'setup-blocking';   View = (Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -SetupBlocking $true -Rows $reqRows -SelectedKeys @($reqRows[0].Key)); Primary = 'Open setup' }
            @{ Name = 'single-new';       View = (Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Rows $reqRows -SelectedKeys @($reqRows[0].Key)); Primary = 'Check headers' }
            @{ Name = 'single-checked';   View = (Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Rows $checkedRows -SelectedKeys @($checkedRows[0].Key)); Primary = 'Analyze in Sandbox' }
            @{ Name = 'single-starting';  View = (Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Rows $queueStarting -SelectedKeys @($queueStarting[0].Key)); Primary = '' }
            @{ Name = 'single-analyzing'; View = (Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Rows $queueAnalyzing -SelectedKeys @($queueAnalyzing[0].Key)); Primary = '' }
            @{ Name = 'single-ready';     View = (Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Rows $queueReady -SelectedKeys @($queueReady[0].Key)); Primary = '' }
            @{ Name = 'decided-block';    View = (Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Rows $decBlock -SelectedKeys @($decBlock[0].Key)); Primary = 'Copy block list' }
            @{ Name = 'decided-other';    View = (Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Rows $decKeep -SelectedKeys @($decKeep[0].Key)); Primary = 'Open Defender quarantine' }
            @{ Name = 'sandbox-closed';   View = (Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Rows $queueClosed -SelectedKeys @($queueClosed[0].Key)); Primary = 'Reopen Sandbox' }
            @{ Name = 'multi-select';     View = (Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Rows $reqRows -SelectedKeys @($reqRows[0].Key, $reqRows[1].Key)); Primary = 'Analyze in Sandbox' }
            @{ Name = 'multi-running';    View = (Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Rows $reqRows -SelectedKeys @($reqRows[0].Key, $reqRows[1].Key) -SandboxRunning $true); Primary = 'Analyze in Sandbox' }
            @{ Name = 'export-off';       View = (Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Rows $noExportRows -SelectedKeys @($noExportRows[0].Key) -ExportOn $false); Primary = '' }
        )

        foreach ($case in $allStates) {
            $v = $case.View
            $v.PrimaryAction | Should -Be $case.Primary -Because $case.Name
            @($v.PrimaryAction | Where-Object { $_ }).Count | Should -BeLessOrEqual 1 -Because $case.Name
            $v.WordCount | Should -BeLessOrEqual 70 -Because "$($case.Name) exceeded 70-word inbox budget (got $($v.WordCount))"
            foreach ($line in @($v.DetailLines | Where-Object { $_ })) {
                (Measure-UiWords $line) | Should -BeLessOrEqual 20 -Because "$($case.Name) line '$line' exceeded 20 words"
                $line | Should -Not -Match '(?i)\b(compauth|TABL|EOP|MSIX|IDNA|SecureString)\b' -Because "$($case.Name) leaked internal term"
            }
        }

        # Specific exact wording & capability checks
        $empty = Get-QraInboxViewState -SignedIn $false -ModuleInstalled $false -Rows @()
        $empty.HideHeaderSignIn | Should -BeTrue

        $noList = Get-QraInboxViewState -SignedIn $true -Capabilities $script:NoListCaps -Rows $localRow
        $noList.DetailLines | Should -Contain 'Your role cannot list messages here.'
        $noList.SecondaryActions | Should -Contain 'Add files'
        $noList.LocalFilesEnabled | Should -BeTrue

        $noListSel = Get-QraInboxViewState -SignedIn $true -Capabilities $script:NoListCaps -Rows $localRow -SelectedKeys @($localRow[0].Key)
        $noListSel.PrimaryAction | Should -Be 'Open Defender quarantine'
        $noListSel.SecondaryActions | Should -Contain 'Add files'
        $noListSel.SecondaryActions | Should -Contain 'Analyze in Sandbox'
        $noListSel.WordCount | Should -BeLessOrEqual 70

        $noExp = Get-QraInboxViewState -SignedIn $true -Capabilities $script:NoExportCaps -Rows $reqRows -SelectedKeys @($reqRows[0].Key)
        $noExp.DetailLines | Should -Contain 'Your role cannot download here. Download it in Defender, then choose Add files.'
        $noExp.SecondaryActions | Should -Contain 'Check headers'
        $noExp.HeaderCheckEnabled | Should -BeTrue

        $noHdr = Get-QraInboxViewState -SignedIn $true -Capabilities $script:NoHeaderCaps -Rows $reqRows -SelectedKeys @($reqRows[0].Key)
        $noHdr.DetailLines | Should -Contain 'Your role cannot read message headers.'
        $noHdr.HeaderCheckEnabled | Should -BeFalse

        $starting = Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Rows $queueStarting -SelectedKeys @($queueStarting[0].Key)
        $starting.DetailLines | Should -Contain 'Type the same password in the Sandbox.'

        $closed = Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Rows $queueClosed -SelectedKeys @($queueClosed[0].Key)
        $closed.Rows[0].Status | Should -Be 'Not reviewed'

        $expOff = Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Rows $noExportRows -SelectedKeys @($noExportRows[0].Key) -ExportOn $false
        $expOff.Rows[0].Status | Should -Be 'Open'
        $expOff.DetailLines | Should -Contain 'Decisions made in the Sandbox will not appear here.'
    }
}
