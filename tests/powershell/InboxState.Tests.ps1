#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
# Pester 5. Pure inbox state model, State\inbox.json persistence, and word-budget contract tests.

BeforeAll {
    $script:Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $script:UiPath = Join-Path $script:Repo 'src\SecurityReview\app\QraUi.ps1'
    $script:InboxPath = Join-Path $script:Repo 'src\SecurityReview\app\InboxState.ps1'
    Add-Type -AssemblyName System.Drawing
    . $script:UiPath
    . $script:InboxPath

    function Measure-UiWord([string]$Text) {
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
            @{ Name = 'signedout-empty';  View = (Get-QraInboxViewState -SignedIn $false -ModuleInstalled $true -Rows @()); Primary = 'Sign in' }
            @{ Name = 'no-module-empty';  View = (Get-QraInboxViewState -SignedIn $false -ModuleInstalled $false -Rows @()); Primary = 'Open setup' }
            @{ Name = 'no-module-local-unsel'; View = (Get-QraInboxViewState -SignedIn $false -ModuleInstalled $false -Rows $localRow -SelectedKeys @()); Primary = 'Open setup' }
            @{ Name = 'no-module-local';  View = (Get-QraInboxViewState -SignedIn $false -ModuleInstalled $false -Rows $localRow -SelectedKeys @($localRow[0].Key)); Primary = 'Analyze in Sandbox' }
            @{ Name = 'signing-in';       View = (Get-QraInboxViewState -SignedIn $false -ModuleInstalled $true -Phase 'SigningIn' -Rows @()); Primary = 'Show sign-in window' }
            @{ Name = 'signin-failed';    View = (Get-QraInboxViewState -SignedIn $false -ModuleInstalled $true -Phase 'SignInFailed' -Rows @()); Primary = 'Sign in' }
            @{ Name = 'no-list';          View = (Get-QraInboxViewState -SignedIn $true -Capabilities $script:NoListCaps -Rows $localRow -SelectedKeys @()); Primary = 'Open Defender quarantine' }
            @{ Name = 'no-export';        View = (Get-QraInboxViewState -SignedIn $true -Capabilities $script:NoExportCaps -Rows $reqRows -SelectedKeys @($reqRows[0].Key)); Primary = 'Open Defender quarantine' }
            @{ Name = 'no-header';        View = (Get-QraInboxViewState -SignedIn $true -Capabilities $script:NoHeaderCaps -Rows $reqRows -SelectedKeys @($reqRows[0].Key)); Primary = 'Analyze in Sandbox' }
            @{ Name = 'loading';          View = (Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Phase 'Loading'); Primary = 'Cancel' }
            @{ Name = 'list-failed';      View = (Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Phase 'ListFailed'); Primary = 'Try again' }
            @{ Name = 'header-failed';    View = (Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Phase 'HeaderFailed' -Rows $reqRows -SelectedKeys @($reqRows[0].Key)); Primary = 'Try again' }
            @{ Name = 'setup-blocking';   View = (Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -SetupBlocking $true -Rows $reqRows -SelectedKeys @($reqRows[0].Key)); Primary = 'Check headers' }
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
                (Measure-UiWord $line) | Should -BeLessOrEqual 20 -Because "$($case.Name) line '$line' exceeded 20 words"
                $line | Should -Not -Match '(?i)\b(compauth|TABL|EOP|MSIX|IDNA|SecureString)\b' -Because "$($case.Name) leaked internal term"
            }
        }

        # Specific exact wording & capability checks
        $empty = Get-QraInboxViewState -SignedIn $false -ModuleInstalled $true -Rows @()
        $empty.HideHeaderSignIn | Should -BeTrue

        $noModEmpty = Get-QraInboxViewState -SignedIn $false -ModuleInstalled $false -Rows @()
        $noModEmpty.HideHeaderSignIn | Should -BeTrue
        $noModEmpty.PrimaryAction | Should -Be 'Open setup'
        $noModEmpty.SecondaryActions | Should -Contain 'Add files'
        $noModEmpty.DetailLines | Should -Contain 'Signing in needs the Exchange module. Install it in Setup.'

        $noModLocalUnsel = Get-QraInboxViewState -SignedIn $false -ModuleInstalled $false -Rows $localRow -SelectedKeys @()
        $noModLocalUnsel.PrimaryAction | Should -Be 'Open setup'
        $noModLocalUnsel.DetailLines | Should -Contain 'Signing in needs the Exchange module. Install it in Setup.'

        $signInFail = Get-QraInboxViewState -SignedIn $false -ModuleInstalled $true -Phase 'SignInFailed' -Rows @()
        $signInFail.HideHeaderSignIn | Should -BeTrue
        $signInFail.PrimaryAction | Should -Be 'Sign in'
        $signInFail.SecondaryActions | Should -Contain 'Add files'
        $signInFail.DetailLines | Should -Contain 'Could not sign in. Try again.'

        $signingIn = Get-QraInboxViewState -SignedIn $false -ModuleInstalled $true -Phase 'SigningIn' -Rows @()
        $signingIn.PrimaryAction | Should -Be 'Show sign-in window'
        $signingIn.SecondaryActions | Should -Contain 'Cancel'
        $signingIn.DetailLines | Should -Contain 'Waiting for you to sign in...'

        $noList = Get-QraInboxViewState -SignedIn $true -Capabilities $script:NoListCaps -Rows $localRow
        $noList.DetailLines | Should -Contain 'Your role cannot list messages here.'
        $noList.SecondaryActions | Should -Contain 'Add files'
        $noList.LocalFilesEnabled | Should -BeTrue

        $noListSel = Get-QraInboxViewState -SignedIn $true -Capabilities $script:NoListCaps -Rows $localRow -SelectedKeys @($localRow[0].Key)
        $noListSel.PrimaryAction | Should -Be 'Analyze in Sandbox'
        $noListSel.SecondaryActions | Should -Contain 'Open Defender quarantine'
        $noListSel.SecondaryActions | Should -Contain 'Add files'
        $noListSel.DetailLines | Should -Contain 'Your role cannot list messages here.'
        $noListSel.DetailLines | Should -Contain 'Local files are checked only in the Sandbox.'
        $noListSel.WordCount | Should -BeLessOrEqual 70

        $noListBlock = @(Merge-QraInboxRow -LocalFiles @($script:Local1) -Decisions @{ $script:HashB = [pscustomobject]@{ final_decision = 'Delete and block' } })
        $noListBlockSel = Get-QraInboxViewState -SignedIn $true -Capabilities $script:NoListCaps -Rows $noListBlock -SelectedKeys @($noListBlock[0].Key)
        $noListBlockSel.PrimaryAction | Should -Be 'Copy block list'
        $noListBlockSel.SecondaryActions | Should -Contain 'Open Defender quarantine'
        $noListBlockSel.WordCount | Should -BeLessOrEqual 70

        $noListOther = @(Merge-QraInboxRow -LocalFiles @($script:Local1) -Decisions @{ $script:HashB = [pscustomobject]@{ final_decision = 'Keep quarantined (pending verification)' } })
        $noListOtherSel = Get-QraInboxViewState -SignedIn $true -Capabilities $script:NoListCaps -Rows $noListOther -SelectedKeys @($noListOther[0].Key)
        $noListOtherSel.PrimaryAction | Should -Be 'Open Defender quarantine'
        $noListOtherSel.SecondaryActions | Should -Not -Contain 'Open Defender quarantine'
        $noListOtherSel.WordCount | Should -BeLessOrEqual 70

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

    It 'treats every local-file status identically across SignedOut, NoList, NoExport, and Full sign-in states' {
        $signInStates = @(
            @{ Name = 'SignedOut'; SignedIn = $false; ModuleInstalled = $false; Caps = $null }
            @{ Name = 'NoList';    SignedIn = $true;  ModuleInstalled = $true;  Caps = $script:NoListCaps }
            @{ Name = 'NoExport';  SignedIn = $true;  ModuleInstalled = $true;  Caps = $script:NoExportCaps }
            @{ Name = 'Full';      SignedIn = $true;  ModuleInstalled = $true;  Caps = $script:AllCaps }
        )
        $cases = @(
            @{ Name = 'New';            Queue = @{};                                Decisions = @{};                                                                              ExportOn = $true;  Expected = 'Analyze in Sandbox' }
            @{ Name = 'Starting';       Queue = @{ 'reported-invoice.eml' = 'Starting' }; Decisions = @{};                                                                        ExportOn = $true;  Expected = '' }
            @{ Name = 'Analyzing';      Queue = @{ 'reported-invoice.eml' = 'Analyzing' }; Decisions = @{};                                                                       ExportOn = $true;  Expected = '' }
            @{ Name = 'Waiting';        Queue = @{ 'reported-invoice.eml' = 'Waiting' }; Decisions = @{};                                                                         ExportOn = $true;  Expected = '' }
            @{ Name = 'Ready';          Queue = @{ 'reported-invoice.eml' = 'Ready' }; Decisions = @{};                                                                           ExportOn = $true;  Expected = '' }
            @{ Name = 'Open-ExportOff'; Queue = @{ 'reported-invoice.eml' = 'Open' }; Decisions = @{};                                                                            ExportOn = $false; Expected = '' }
            @{ Name = 'Not reviewed';   Queue = @{ 'reported-invoice.eml' = 'Closed' }; Decisions = @{};                                                                          ExportOn = $true;  Expected = 'Reopen Sandbox' }
            @{ Name = 'Decided-Block';  Queue = @{}; Decisions = @{ $script:HashB = [pscustomobject]@{ final_decision = 'Delete and block' } };                                   ExportOn = $true;  Expected = 'Copy block list' }
            @{ Name = 'Decided-Keep';   Queue = @{}; Decisions = @{ $script:HashB = [pscustomobject]@{ final_decision = 'Keep quarantined (pending verification)' } };            ExportOn = $true;  Expected = 'Open Defender quarantine' }
            @{ Name = 'Decided-Rel';    Queue = @{}; Decisions = @{ $script:HashB = [pscustomobject]@{ final_decision = 'Release' } };                                            ExportOn = $true;  Expected = 'Open Defender quarantine' }
        )
        foreach ($c in $cases) {
            $rows = @(Merge-QraInboxRow -LocalFiles @($script:Local1) -Decisions $c.Decisions -QueueState $c.Queue -ExportOn $c.ExportOn)
            foreach ($st in $signInStates) {
                $v = Get-QraInboxViewState -SignedIn $st.SignedIn -ModuleInstalled $st.ModuleInstalled -Capabilities $st.Caps -Rows $rows -SelectedKeys @($rows[0].Key) -ExportOn $c.ExportOn
                $label = "$($c.Name) / $($st.Name)"
                $v.PrimaryAction | Should -Be $c.Expected -Because $label
                $v.WordCount | Should -BeLessOrEqual 70 -Because "$label exceeded 70 words ($($v.WordCount))"
                foreach ($line in @($v.DetailLines | Where-Object { $_ })) {
                    (Measure-UiWord $line) | Should -BeLessOrEqual 20 -Because "$label line '$line' exceeded 20 words"
                }
            }
        }
    }

    It 'filters multi-select rows so decided, waiting, analyzing, or starting messages are never queued twice' {
        $mkReq = {
            param([string]$Id, [string]$SenderAddr)
            [pscustomobject]@{
                ExportIdentity = $Id; Received = $script:Req1.Received; Expires = $script:Req1.Expires
                Sender = $SenderAddr; Subject = "Subj $SenderAddr"; QuarantineTypes = 'Phish'
                Recipients = @('a@corp.example'); CopySummary = '1 pending'
            }
        }
        $id3 = '33333333-2222-4333-8444-555555555555\cccccccc-bbbb-4ccc-8ddd-eeeeeeeeeeee'
        $id4 = '44444444-2222-4333-8444-555555555555\dddddddd-bbbb-4ccc-8ddd-eeeeeeeeeeee'
        $rNew = & $mkReq $script:SampleId 'new@x.example'
        $rChecked = & $mkReq $script:SampleId2 'chk@x.example'
        $rWait = & $mkReq $id3 'wait@x.example'
        $rDec = & $mkReq $id4 'dec@x.example'

        $state = @(
            [pscustomobject]@{ identity_hash = (Get-QraIdentityHash $script:SampleId2); file_name = ''; sha256 = ''; header_verdict = 'look_closer' }
            [pscustomobject]@{ identity_hash = (Get-QraIdentityHash $id4); file_name = 'd.zip'; sha256 = $script:HashA; header_verdict = 'problems' }
        )
        $localD = [pscustomobject]@{ Name = 'd.zip'; LastWriteTime = $script:Req1.Received; Sha256 = $script:HashA }
        $decs = @{ $script:HashA = [pscustomobject]@{ final_decision = 'Delete and block' } }

        # Helper unit test: duplicate keys deduplicated
        $dupRows = @(Merge-QraInboxRow -Requests @($rNew, $rChecked))
        $dupSplit = Get-QraQueueableSelection -SelectedRows @($dupRows[0], $dupRows[0], $dupRows[1]) -CanExport $true
        @($dupSplit.Queueable | ForEach-Object { $_.Key }) | Should -Be @($script:SampleId, $script:SampleId2)

        # All queueable (New + Headers checked + Not reviewed)
        $allQ = @(Merge-QraInboxRow -Requests @($rNew, $rChecked, $rWait) -InboxState @($state[0]) -QueueState @{ ($id3) = 'Closed' })
        $vAllStop = Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Rows $allQ -SelectedKeys @($script:SampleId, $script:SampleId2, $id3)
        $vAllStop.PrimaryAction | Should -Be 'Analyze in Sandbox'
        @($vAllStop.QueueableKeys) | Should -Be @($script:SampleId, $script:SampleId2, $id3)
        $vAllStop.DetailLines | Should -Contain 'Selected messages open in one Sandbox.'

        $vAllRun = Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Rows $allQ -SelectedKeys @($script:SampleId, $script:SampleId2, $id3) -SandboxRunning $true
        $vAllRun.PrimaryAction | Should -Be 'Analyze in Sandbox'
        @($vAllRun.QueueableKeys) | Should -Be @($script:SampleId, $script:SampleId2, $id3)
        $vAllRun.DetailLines | Should -Contain 'Adds them to the open Sandbox queue.'

        # Mixed: 1 New + 1 Decided
        $mixDec = @(Merge-QraInboxRow -Requests @($rNew, $rDec) -LocalFiles @($localD) -InboxState $state -Decisions $decs)
        $vMixDec = Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Rows $mixDec -SelectedKeys @($script:SampleId, $id4)
        $vMixDec.PrimaryAction | Should -Be 'Analyze in Sandbox'
        @($vMixDec.QueueableKeys) | Should -Be @($script:SampleId)
        ($vMixDec.DetailLines -join ' ') | Should -Match '1 message'
        ($vMixDec.DetailLines -join ' ') | Should -Match '1 already decided'

        # Mixed: 1 New + 1 Waiting + 1 Analyzing
        $mixRun = @(Merge-QraInboxRow -Requests @($rNew, $rChecked, $rWait) -QueueState @{ ($script:SampleId2) = 'Analyzing'; ($id3) = 'Waiting' })
        $vMixRun = Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Rows $mixRun -SelectedKeys @($script:SampleId, $script:SampleId2, $id3)
        $vMixRun.PrimaryAction | Should -Be 'Analyze in Sandbox'
        @($vMixRun.QueueableKeys) | Should -Be @($script:SampleId)
        ($vMixRun.DetailLines -join ' ') | Should -Match '2 already in Sandbox'

        # Mixed: 1 New + 1 Starting + 1 Decided
        $mixStartDec = @(Merge-QraInboxRow -Requests @($rNew, $rWait, $rDec) -LocalFiles @($localD) -InboxState $state -Decisions $decs -QueueState @{ ($id3) = 'Starting' })
        $vMixStartDec = Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Rows $mixStartDec -SelectedKeys @($script:SampleId, $id3, $id4)
        $vMixStartDec.PrimaryAction | Should -Be 'Analyze in Sandbox'
        @($vMixStartDec.QueueableKeys) | Should -Be @($script:SampleId)

        # All already in Sandbox (Analyzing + Waiting)
        $allRunRows = @(Merge-QraInboxRow -Requests @($rChecked, $rWait) -QueueState @{ ($script:SampleId2) = 'Analyzing'; ($id3) = 'Waiting' })
        $vNoneRun = Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Rows $allRunRows -SelectedKeys @($script:SampleId2, $id3)
        $vNoneRun.PrimaryAction | Should -Be ''
        @($vNoneRun.QueueableKeys).Count | Should -Be 0

        # All already Decided
        $localD2 = [pscustomobject]@{ Name = 'd2.zip'; LastWriteTime = $script:Req1.Received; Sha256 = $script:HashB }
        $decs2 = @{ $script:HashA = [pscustomobject]@{ final_decision = 'Delete and block' }; $script:HashB = [pscustomobject]@{ final_decision = 'Release' } }
        $allDecRows = @(Merge-QraInboxRow -LocalFiles @($localD, $localD2) -Decisions $decs2)
        $vNoneDec = Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Rows $allDecRows -SelectedKeys @($allDecRows[0].Key, $allDecRows[1].Key)
        $vNoneDec.PrimaryAction | Should -Be ''
        @($vNoneDec.QueueableKeys).Count | Should -Be 0

        # Mix of Analyzing + Decided (0 queueable)
        $mixNone = @(Merge-QraInboxRow -Requests @($rWait, $rDec) -LocalFiles @($localD) -InboxState $state -Decisions $decs -QueueState @{ ($id3) = 'Analyzing' })
        $vMixNone = Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Rows $mixNone -SelectedKeys @($id3, $id4)
        $vMixNone.PrimaryAction | Should -Be ''
        @($vMixNone.QueueableKeys).Count | Should -Be 0

        # Duplicate keys in SelectedKeys
        $vDup = Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Rows $dupRows -SelectedKeys @($script:SampleId, $script:SampleId, $script:SampleId2)
        @($vDup.QueueableKeys) | Should -Be @($script:SampleId, $script:SampleId2)

        # Signed out with 2 local files (1 New, 1 Decided)
        $soLocals = @(Merge-QraInboxRow -LocalFiles @($localD, $script:Local1) -Decisions $decs)
        $vSoLoc = Get-QraInboxViewState -SignedIn $false -ModuleInstalled $false -Rows $soLocals -SelectedKeys @($soLocals[0].Key, $soLocals[1].Key)
        $vSoLoc.PrimaryAction | Should -Be 'Analyze in Sandbox'
        @($vSoLoc.QueueableKeys) | Should -Be @($script:Local1 | ForEach-Object { "local:$($_.Name)" })

        # NoExport: 1 remote New + 1 local New -> only local queued
        $neMix = @(Merge-QraInboxRow -Requests @($rNew) -LocalFiles @($script:Local1))
        $vNeMix = Get-QraInboxViewState -SignedIn $true -Capabilities $script:NoExportCaps -Rows $neMix -SelectedKeys @($neMix[0].Key, $neMix[1].Key)
        $vNeMix.PrimaryAction | Should -Be 'Analyze in Sandbox'
        @($vNeMix.QueueableKeys) | Should -Be @('local:reported-invoice.eml')
        ($vNeMix.DetailLines -join ' ') | Should -Match '1 cannot download here'

        # NoExport: 2 remote New -> Open Defender quarantine, 0 queueable
        $neRemote = @(Merge-QraInboxRow -Requests @($rNew, $rChecked))
        $vNeRem = Get-QraInboxViewState -SignedIn $true -Capabilities $script:NoExportCaps -Rows $neRemote -SelectedKeys @($neRemote[0].Key, $neRemote[1].Key)
        $vNeRem.PrimaryAction | Should -Be 'Open Defender quarantine'
        @($vNeRem.QueueableKeys).Count | Should -Be 0

        foreach ($v in @($vAllStop, $vAllRun, $vMixDec, $vMixRun, $vMixStartDec, $vNoneRun, $vNoneDec, $vMixNone, $vDup, $vSoLoc, $vNeMix, $vNeRem)) {
            $v.WordCount | Should -BeLessOrEqual 70 -Because "multi-select '$($v.Heading)' exceeded 70 words ($($v.WordCount))"
            foreach ($line in @($v.DetailLines | Where-Object { $_ })) {
                (Measure-UiWord $line) | Should -BeLessOrEqual 20 -Because "line '$line' exceeded 20 words"
            }
        }
    }

    It 'shows SessionExpired phase with Sign in primary and asks to sign in again' {
        $v = Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Phase 'SessionExpired'
        $v.PrimaryAction | Should -Be 'Sign in'
        $v.DetailLines | Should -Contain 'Your sign-in session expired. Sign in again.'
        $v.WordCount | Should -BeLessOrEqual 70
        (Measure-UiWord 'Your sign-in session expired. Sign in again.') | Should -BeLessOrEqual 20
    }

    It 'uses the real number of days in the empty release-requests message' {
        (Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Rows @()).DetailLines | Should -Contain 'No release requests in the last 16 days.'
        (Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Rows @() -Days 7).DetailLines | Should -Contain 'No release requests in the last 7 days.'
        (Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Rows @() -Days 1).DetailLines | Should -Contain 'No release requests in the last 1 day.'
        (Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Rows @() -Days 30).DetailLines | Should -Contain 'No release requests in the last 30 days.'
        (Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Rows @() -Days 0).DetailLines | Should -Contain 'No release requests in the last 16 days.'
        (Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Rows @() -Days 45).DetailLines | Should -Contain 'No release requests in the last 30 days.'
    }

    It 'follows Get-QraBlockTargetSet for Delete and block decisions' {
        $cfgCorp = Join-Path $TestDrive 'org-corp.json'
        [IO.File]::WriteAllText($cfgCorp, '{"org_domains":["corp.example"]}', (New-Object Text.UTF8Encoding($false)))
        $cfgPlaceholder = Join-Path $TestDrive 'org-placeholder.json'
        [IO.File]::WriteAllText($cfgPlaceholder, '{"org_domains":["example.com"]}', (New-Object Text.UTF8Encoding($false)))
        $cfgMissing = Join-Path $TestDrive 'org-missing.json'

        $extDec = @{
            $script:HashB = [pscustomobject]@{
                final_decision = 'Delete and block'
                iocs           = [pscustomobject]@{ sender = 'billing@invoice-pay.example'; sender_domain = 'invoice-pay.example'; domains = @('invoice-pay.example'); urls = @(); sha256 = @() }
            }
        }
        $ownDec = @{
            $script:HashB = [pscustomobject]@{
                final_decision = 'Delete and block'
                iocs           = [pscustomobject]@{ sender = 'user@corp.example'; sender_domain = 'corp.example'; domains = @('corp.example'); urls = @(); sha256 = @() }
            }
        }

        $rowExt = @(Merge-QraInboxRow -LocalFiles @($script:Local1) -Decisions $extDec -ConfigPath $cfgCorp)
        $rowExt[0].CanCopyBlock | Should -BeTrue
        $vExt = Get-QraInboxViewState -SignedIn $false -ModuleInstalled $false -Rows $rowExt -SelectedKeys @($rowExt[0].Key)
        $vExt.PrimaryAction | Should -Be 'Copy block list'

        foreach ($badCfg in @($cfgPlaceholder, $cfgMissing)) {
            $rowUnc = @(Merge-QraInboxRow -LocalFiles @($script:Local1) -Decisions $extDec -ConfigPath $badCfg)
            $rowUnc[0].CanCopyBlock | Should -BeFalse
            $vUnc = Get-QraInboxViewState -SignedIn $false -ModuleInstalled $false -Rows $rowUnc -SelectedKeys @($rowUnc[0].Key)
            $vUnc.PrimaryAction | Should -Be 'Open Defender quarantine'
            ($vUnc.DetailLines -join ' ') | Should -Match 'organization domains not configured'
            $vUnc.WordCount | Should -BeLessOrEqual 70
        }

        $rowOwn = @(Merge-QraInboxRow -LocalFiles @($script:Local1) -Decisions $ownDec -ConfigPath $cfgCorp)
        $rowOwn[0].CanCopyBlock | Should -BeFalse
        $vOwn = Get-QraInboxViewState -SignedIn $false -ModuleInstalled $false -Rows $rowOwn -SelectedKeys @($rowOwn[0].Key)
        $vOwn.PrimaryAction | Should -Be 'Open Defender quarantine'
        $vOwn.DetailLines | Should -Contain 'No blockable values (all protected or none found).'
        $vOwn.WordCount | Should -BeLessOrEqual 70
    }

    It 'exposes raw Expires datetime on request rows and null on local rows' {
        $rows = @(Merge-QraInboxRow -Requests @($script:Req1) -LocalFiles @($script:Local1))
        $reqRow = @($rows | Where-Object { -not $_.IsLocal })[0]
        $locRow = @($rows | Where-Object { $_.IsLocal })[0]
        $reqRow.PSObject.Properties['Expires'] | Should -Not -BeNullOrEmpty
        [datetime]$reqRow.Expires | Should -Be ([datetime]$script:Req1.Expires)
        $locRow.PSObject.Properties['Expires'] | Should -Not -BeNullOrEmpty
        $locRow.Expires | Should -BeNullOrEmpty
    }

    It 'shortens a BlockReason over 20 words and exposes full text in DetailTooltip' {
        $longReason = 'No block entries could be built because all candidate sender domains and attachment hashes matched protected internal rules in the configured host policy file today.'
        (Measure-UiWord $longReason) | Should -BeGreaterThan 20
        $rows = @(Merge-QraInboxRow -LocalFiles @($script:Local1) -Decisions @{ $script:HashB = [pscustomobject]@{ final_decision = 'Delete and block' } })
        $rows[0].CanCopyBlock = $false
        $rows[0].BlockReason = $longReason
        $v = Get-QraInboxViewState -SignedIn $false -Rows $rows -SelectedKeys @($rows[0].Key)
        $v.PrimaryAction | Should -Be 'Open Defender quarantine'
        ($v.DetailLines | Measure-Object).Count | Should -BeGreaterOrEqual 1
        foreach ($line in @($v.DetailLines | Where-Object { $_ })) {
            (Measure-UiWord $line) | Should -BeLessOrEqual 20 -Because "line '$line' exceeded 20 words"
        }
        $v.PSObject.Properties['DetailTooltip'] | Should -Not -BeNullOrEmpty
        $v.DetailTooltip | Should -Be $longReason
    }

    It 'offers Show sign-in window and Cancel during SigningIn' {
        $vEmpty = Get-QraInboxViewState -SignedIn $false -Phase 'SigningIn' -Rows @()
        $vEmpty.PrimaryAction | Should -Be 'Show sign-in window'
        @($vEmpty.SecondaryActions) | Should -Be @('Cancel')
        $vEmpty.HideHeaderSignIn | Should -BeTrue
        $vEmpty.WordCount | Should -BeLessOrEqual 70
        foreach ($line in @($vEmpty.DetailLines | Where-Object { $_ })) { (Measure-UiWord $line) | Should -BeLessOrEqual 20 }
        $vRows = Get-QraInboxViewState -SignedIn $false -Phase 'SigningIn' -Rows @(Merge-QraInboxRow -LocalFiles @($script:Local1))
        $vRows.PrimaryAction | Should -Be 'Show sign-in window'
        @($vRows.SecondaryActions) | Should -Be @('Cancel')
        $vRows.HideHeaderSignIn | Should -BeTrue
        $vRows.WordCount | Should -BeLessOrEqual 70
    }

    It 'emits CapNotice only when RawPending reaches 1000' {
        $v999 = Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -RawPending 999
        $v999.PSObject.Properties['CapNotice'] | Should -Not -BeNullOrEmpty
        $v999.CapNotice | Should -Be ''
        $v1000 = Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -RawPending 1000
        $v1000.CapNotice | Should -Be 'Showing the first 1000 requests.'
        $v1000.WordCount | Should -BeLessOrEqual 70
        $v1005 = Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -RawPending 1005
        $v1005.CapNotice | Should -Be 'Showing the first 1000 requests.'
    }

    It 'keeps selected local file primary and detail during SignInFailed, SessionExpired, ListFailed, and SigningIn' {
        $phases = @(
            @{ Phase = 'SigningIn';      Notice = 'Waiting for you to sign in...';              Actions = @('Show sign-in window', 'Cancel') }
            @{ Phase = 'SignInFailed';   Notice = 'Could not sign in. Try again.';                Actions = @('Sign in') }
            @{ Phase = 'SessionExpired'; Notice = 'Your sign-in session expired. Sign in again.'; Actions = @('Sign in') }
            @{ Phase = 'ListFailed';     Notice = 'Warning: Could not load messages.';            Actions = @('Try again') }
        )
        $cases = @(
            @{ Name = 'New';          Queue = @{};                                        Decs = @{};                                                                             Exp = 'Analyze in Sandbox' }
            @{ Name = 'Not reviewed'; Queue = @{ 'reported-invoice.eml' = 'Closed' };     Decs = @{};                                                                             Exp = 'Reopen Sandbox' }
            @{ Name = 'Waiting';      Queue = @{ 'reported-invoice.eml' = 'Waiting' };    Decs = @{};                                                                             Exp = '' }
            @{ Name = 'Analyzing';    Queue = @{ 'reported-invoice.eml' = 'Analyzing' };  Decs = @{};                                                                             Exp = '' }
            @{ Name = 'Dec-Block';    Queue = @{};                                        Decs = @{ $script:HashB = [pscustomobject]@{ final_decision = 'Delete and block' } };   Exp = 'Copy block list' }
            @{ Name = 'Dec-Release';  Queue = @{};                                        Decs = @{ $script:HashB = [pscustomobject]@{ final_decision = 'Release' } };            Exp = 'Open Defender quarantine' }
        )
        foreach ($p in $phases) {
            foreach ($c in $cases) {
                $rows = @(Merge-QraInboxRow -LocalFiles @($script:Local1) -Decisions $c.Decs -QueueState $c.Queue)
                $v = Get-QraInboxViewState -SignedIn ($p.Phase -in @('SessionExpired', 'ListFailed')) -Capabilities $script:AllCaps -Phase $p.Phase -Rows $rows -SelectedKeys @($rows[0].Key)
                $lbl = "$($p.Phase)/$($c.Name)"
                $v.PrimaryAction | Should -Be $c.Exp -Because $lbl
                $v.NoticeText | Should -Be $p.Notice -Because $lbl
                @($v.NoticeActions) | Should -Be $p.Actions -Because $lbl
                $v.WordCount | Should -BeLessOrEqual 70 -Because "$lbl words=$($v.WordCount)"
                foreach ($line in @($v.DetailLines | Where-Object { $_ })) { (Measure-UiWord $line) | Should -BeLessOrEqual 20 -Because "$lbl line '$line'" }
            }
        }
        $vExp = Get-QraInboxViewState -SignedIn $true -Capabilities $script:AllCaps -Phase 'SessionExpired'
        $vExp.HeaderCheckEnabled | Should -BeFalse
        $vExp.HideHeaderSignIn | Should -BeTrue
    }
}

Describe 'Handled requests with a block decision' {
    It 'keeps Copy block list beside Open Defender for a <Status> request' -ForEach @(@{ Status = 'Released' }, @{ Status = 'Denied' }) {
        $row = @{ Key = 'a'; IsLocal = $false; Status = $Status; Decision = 'Delete and block'; CanCopyBlock = $true; BlockReason = ''; HeaderChip = @{ Code = 'not_checked' } }
        $view = Get-QraInboxViewState -SignedIn $true -Rows @($row) -SelectedKeys @('a')
        $view.PrimaryAction | Should -Be 'Open Defender quarantine'
        $view.SecondaryActions | Should -Contain 'Copy block list'
        (@($view.PrimaryAction) + @($view.SecondaryActions)) | Should -Not -Contain 'Analyze in Sandbox'
        $row.CanCopyBlock = $false
        $blocked = Get-QraInboxViewState -SignedIn $true -Rows @($row) -SelectedKeys @('a')
        $blocked.SecondaryActions | Should -Not -Contain 'Copy block list'
        $blocked.DetailLines | Should -Contain 'No blockable values (all protected or none found).'
    }
}

Describe 'InboxState: a single request with unchecked headers' {
    BeforeAll {
        $script:Caps = [pscustomobject]@{ List = $true; Header = $true; Export = $true; AcceptedDomains = $true }
        $script:One = [pscustomobject]@{ ExportIdentity = $script:SampleId; Received = [datetime]'2026-12-24 09:47'; Expires = [datetime]'2027-01-08'; Sender = 'a@x.example'; Subject = 'S'; QuarantineTypes = 'Phish'; Recipients = @('u@corp.example') }
        function Get-View($Queue = '', $Caps = $script:Caps, [switch]$Blocking) {
            $state = @{}; if ($Queue) { $state[$script:SampleId] = $Queue }
            $rows = @(Merge-QraInboxRow -Requests @($script:One) -QueueState $state)
            Get-QraInboxViewState -SignedIn $true -Capabilities $Caps -Rows $rows -SelectedKeys @($rows[0].Key) -SetupBlocking ([bool]$Blocking)
        }
    }
    It 'keeps Check headers first and offers Analyze in Sandbox second' {
        $v = Get-View
        $v.PrimaryAction | Should -Be 'Check headers'
        $v.SecondaryActions | Should -Contain 'Analyze in Sandbox'
        $v.QueueableKeys | Should -Be @($script:SampleId)
    }
    It 'offers no Analyze without export, or before setup is finished' {
        $noExport = [pscustomobject]@{ List = $true; Header = $true; Export = $false; AcceptedDomains = $true }
        (Get-View -Caps $noExport).SecondaryActions | Should -Not -Contain 'Analyze in Sandbox'
        (Get-View -Blocking).SecondaryActions | Should -Not -Contain 'Analyze in Sandbox'
    }
    It 'offers no Check headers while the message is <_>' -ForEach 'Starting', 'Waiting', 'Analyzing', 'Ready' {
        $v = Get-View -Queue $_
        @($v.PrimaryAction) + @($v.SecondaryActions) | Should -Not -Contain 'Check headers'
    }
}

Describe 'InboxState: an empty list after sign-in' {
    It 'says that only requested messages are listed, in one short line' {
        $caps = [pscustomobject]@{ List = $true; Header = $true; Export = $true; AcceptedDomains = $true }
        $v = Get-QraInboxViewState -SignedIn $true -Capabilities $caps -Rows @()
        $v.DetailLines[1] | Should -BeExactly 'Only messages with a release request are shown.'
        Measure-QraWordCount $v.DetailLines[1] | Should -BeLessOrEqual 20
    }
}

Describe 'InboxState: a file that was downloaded again' {
    BeforeAll {
        $script:Old = 'd' * 64; $script:New = 'e' * 64
        $script:Request = [pscustomobject]@{ ExportIdentity = $script:SampleId; Received = [datetime]'2026-12-24 09:47'; Expires = $null; Sender = 'a@x.example'; Subject = 'S'; QuarantineTypes = 'Phish'; Recipients = @() }
        $script:Path = Join-Path $TestDrive 'replaced\inbox.json'
        Write-QraInboxState -Path $script:Path -Entries @([pscustomobject]@{ identity_hash = (Get-QraIdentityHash $script:SampleId); file_name = 'new.zip'; sha256 = $script:New; header_verdict = ''; replaced = @($script:Old, 'not-a-hash') })
    }
    It 'saves the replaced hashes and reads them back' {
        $entry = @(Read-QraInboxState -Path $script:Path)[0]
        @($entry.replaced) | Should -Be @($script:Old)
    }
    It 'shows one row and no row for the old file' {
        $files = @(
            [pscustomobject]@{ Name = 'new.zip'; LastWriteTime = Get-Date; Sha256 = $script:New }
            [pscustomobject]@{ Name = 'old.zip'; LastWriteTime = Get-Date; Sha256 = $script:Old }
        )
        $rows = @(Merge-QraInboxRow -Requests @($script:Request) -LocalFiles $files -InboxState @(Read-QraInboxState -Path $script:Path))
        $rows.Count | Should -Be 1
        $rows[0].FileName | Should -Be 'new.zip'
    }
}
