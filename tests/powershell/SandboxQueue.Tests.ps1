BeforeAll {
    $script:QueueModule = Join-Path $PSScriptRoot '../../src/SecurityReview/app/SandboxQueue.ps1'
    if (Test-Path $script:QueueModule) { . $script:QueueModule }
    $script:FirstHash = 'a' * 64
    $script:SecondHash = 'b' * 64
    $app = Split-Path -Parent $script:QueueModule
    . (Join-Path $app 'InboxSandbox.ps1')
    . (Join-Path $app 'InboxState.ps1')
    . (Join-Path $app 'HostSetup.ps1')
    function Read-InboxDecisionMap { @{} }
}
Describe 'Inbox launch and follow' {
    BeforeEach {
        $root = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $paths = @{ Root = $root; Incoming = Join-Path $root 'Incoming'; State = Join-Path $root 'State'; Reports = Join-Path $root 'Reports'
            Profile = Join-Path $root 'Profiles\QuarantineReview.wsb'; Queue = Join-Path $root 'State\queue.json'; Status = Join-Path $root 'Reports\queue-status.json' }
        [void][IO.Directory]::CreateDirectory($paths.Incoming)
        $path = Join-Path $paths.Incoming 'sample.eml'
        [IO.File]::WriteAllText($path, "From: sender@example.invalid")
        $entry = [pscustomobject]@{ file_name = 'sample.eml'; sha256 = (Get-FileHash -LiteralPath $path).Hash }
        Mock Start-Process { throw 'The process is a stub.' }
    }
    It 'refuses an unknown feature and writes no queue' {
        Mock Get-InboxSandboxSession { @{ Running = $false } }
        Mock Get-SandboxFeatureState { 'Unknown' }
        (Invoke-InboxSandboxLaunch $paths @($entry) $false).Error | Should -Match 'confirm'
        Test-Path -LiteralPath $paths.Queue | Should -BeFalse
        Should -Invoke Start-Process -Times 0 -Exactly
    }
    It 'refuses another Sandbox session and writes no queue' {
        Mock Get-InboxSandboxSession { @{ Running = $true; Managed = $false } }
        (Invoke-InboxSandboxLaunch $paths @($entry) $false).Error | Should -Match 'other'
        Test-Path -LiteralPath $paths.Queue | Should -BeFalse
        Should -Invoke Start-Process -Times 0 -Exactly
    }
    It 'appends to a running inbox Sandbox without starting a process' {
        Mock Get-InboxSandboxSession { @{ Running = $true; Managed = $true; Export = $true } }
        $first = Join-Path $paths.Incoming 'first.eml'
        [IO.File]::WriteAllText($first, 'Subject: first')
        $prior = [pscustomobject]@{ file_name = 'first.eml'; sha256 = (Get-FileHash -LiteralPath $first).Hash }
        Write-QraQueueFile $paths.Queue @($prior)
        (Invoke-InboxSandboxLaunch $paths @($entry) $false).Error | Should -BeNullOrEmpty
        ((Read-QraQueue $paths.Queue).Items.file_name -join ',') | Should -Be 'first.eml,sample.eml'
        Should -Invoke Start-Process -Times 0 -Exactly
    }
    It 'refuses a replaced file during an append and keeps the existing queue' {
        Mock Get-InboxSandboxSession { @{ Running = $true; Managed = $true } }
        Write-QraQueueFile $paths.Queue @($entry)
        [IO.File]::WriteAllText($path, 'Subject: replaced')
        (Invoke-InboxSandboxLaunch $paths @($entry) $false).Error | Should -Match 'changed'
        (Read-QraQueue $paths.Queue).Items[0].sha256 | Should -Be $entry.sha256
        Should -Invoke Start-Process -Times 0 -Exactly
    }
    It 'suppresses saved progress with export off and after early close' {
        Write-QraQueueFile $paths.Queue @($entry)
        Write-QraQueueFile $paths.Status @([pscustomobject]@{ sha256 = $entry.sha256; status = 'Ready' })
        Mock Get-InboxSandboxSession { @{ Running = $true; Managed = $true; Export = $false } }
        $file = Get-Item -LiteralPath $path
        (Get-InboxSandboxSnapshot $paths @($file) @{} @{}).Rows[$entry.file_name].Status | Should -Be 'Open'
        Mock Get-InboxSandboxSession { @{ Running = $false; Managed = $false; Export = $true } }
        (Get-InboxSandboxSnapshot $paths @($file) @{} @{}).Rows[$entry.file_name].Status | Should -Be 'Closed'
    }
    It 'removes a queue entry when a complete decision is available' {
        Write-QraQueueFile $paths.Queue @($entry)
        Mock Get-InboxSandboxSession { @{ Running = $true; Managed = $true; Export = $true } }
        $map = @{}
        $map[$entry.sha256] = @{ final_decision = 'Keep quarantined' }
        (Get-InboxSandboxSnapshot $paths @(Get-Item -LiteralPath $path) $map @{}).Rows.Count | Should -Be 0
        (Read-QraQueue $paths.Queue).Items.Count | Should -Be 0
    }
    It 'prunes a replaced queued file even when the timestamp and length match' {
        $file = Get-Item -LiteralPath $path
        $stamp = $file.LastWriteTimeUtc
        $old = @{ Hash = $entry.sha256; Sig = '{0}|{1}' -f $file.Length, $stamp.Ticks }
        [IO.File]::WriteAllText($path, 'From: change@example.invalid')
        [IO.File]::SetLastWriteTimeUtc($path, $stamp)
        Write-QraQueueFile $paths.Queue @($entry)
        Mock Get-InboxSandboxSession { @{ Running = $false } }
        $hashes = @{}; $hashes[$path] = $old
        $snapshot = Get-InboxSandboxSnapshot $paths @(Get-Item -LiteralPath $path) @{} $hashes $true
        $snapshot.Rows.Count | Should -Be 0
        (Read-QraQueue $paths.Queue).Items.Count | Should -Be 0
    }
    It 'displays decided local metadata with direction controls visible' {
        $map = @{}
        $map[$entry.sha256] = @{ final_decision = 'Keep quarantined'; sender = 'sender@example.invalid'; subject = 'Example' + [char]0x202E }
        $row = Merge-QraInboxRow -LocalFiles @(@{ Name = $entry.file_name; Sha256 = $entry.sha256 }) -Decisions $map
        $row.Status | Should -Be 'Decided'
        $row.Sender | Should -Be 'sender@example.invalid'
        $row.Subject | Should -Be 'Example[U+202E]'
    }
}
Describe 'Sandbox queue exchange' {
    It 'writes only ordered names and hashes and replaces the prior queue' {
        $path = Join-Path $TestDrive 'queue.json'
        Write-QraQueueFile $path @([pscustomobject]@{ file_name = 'old.eml'; sha256 = $FirstHash })
        Write-QraQueueFile $path @(
            [pscustomobject]@{ file_name = 'first.zip'; sha256 = $SecondHash }
            [pscustomobject]@{ file_name = 'second.eml'; sha256 = $FirstHash }
        )
        $result = Read-QraQueue $path
        $result.Valid | Should -BeTrue
        ($result.Items.file_name -join ',') | Should -Be 'first.zip,second.eml'
        ($result.Items[0].PSObject.Properties.Name -join ',') | Should -Be 'file_name,sha256'
        $result.Items[0].sha256 | Should -Be $SecondHash
    }
    It 'distinguishes a valid empty queue from malformed or missing input' {
        $path = Join-Path $TestDrive 'empty.json'
        (Read-QraQueue $path).Valid | Should -BeFalse
        Write-QraQueueFile $path @()
        $result = Read-QraQueue $path
        $result.Valid | Should -BeTrue
        $result.Items.Count | Should -Be 0
        [IO.File]::WriteAllText($path, '{}')
        (Read-QraQueue $path).Valid | Should -BeFalse
    }
    It 'refuses a path rather than treating it as a name: <Name>' -TestCases @(
        @{ Name = '..\outside.eml' }, @{ Name = 'C:\outside.eml' },
        @{ Name = 'message.eml:stream' }, @{ Name = 'sub/message.eml' }, @{ Name = 'CON.eml' }
    ) {
        param($Name)
        $path = Join-Path $TestDrive 'bad.json'
        Write-QraQueueFile $path @([pscustomobject]@{ file_name = $Name; sha256 = $FirstHash })
        (Read-QraQueue $path).Valid | Should -BeFalse
    }
    It 'caps queue input size before parsing' {
        $path = Join-Path $TestDrive 'large.json'
        [IO.File]::WriteAllText($path, '[]' + (' ' * 65536))
        (Read-QraQueue $path).Valid | Should -BeFalse
    }
    It 'accepts only known hashes and allowed statuses with exactly two fields' {
        $path = Join-Path $TestDrive 'status.json'
        Write-QraQueueFile $path @(
            [pscustomobject]@{ sha256 = $FirstHash; status = 'Decided' }
            [pscustomobject]@{ sha256 = $FirstHash; status = 'Waiting'; final_decision = 'Delete' }
            [pscustomobject]@{ sha256 = $FirstHash; status = 'Analyzing' }
            [pscustomobject]@{ sha256 = $SecondHash; status = 'Ready' }
        )
        $result = Read-QraQueueStatus $path @($FirstHash)
        $result.Count | Should -Be 1
        $result[$FirstHash] | Should -Be 'Analyzing'
    }
    It 'detects changed contents even with the original filename' {
        $path = Join-Path $TestDrive 'message.eml'
        [IO.File]::WriteAllText($path, 'Subject: original')
        $entry = [pscustomobject]@{ file_name = 'message.eml'; sha256 = (Get-FileHash $path).Hash }
        (Get-QraVerifiedQueueFile $TestDrive $entry).Name | Should -Be 'message.eml'
        [IO.File]::WriteAllText($path, 'Subject: replaced')
        Get-QraVerifiedQueueFile $TestDrive $entry | Should -BeNullOrEmpty
    }
}
