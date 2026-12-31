#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
# Pester 5. The review window's password check and Next message, driven in a child process against real synthetic packages.

BeforeAll {
    $script:EngineExe = (Get-Process -Id $PID).Path
    $script:Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)

    $maker = @'
import random, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import make_samples as ms
out = Path(sys.argv[2]); out.mkdir(parents=True, exist_ok=True)
name = '00000000-0000-4000-8000-000000000001.eml'
for stem, password in (('a', 'Sample-Pass-123'), ('b', 'Sample-Pass-123'), ('c', 'Other-Pass-456'), ('e', 'Third-Pass-789')):
    (out / (stem + '.zip')).write_bytes(ms.zipcrypto_zip([(name, ms.build_eml('Case ' + stem, 'Synthetic'))], password))
(out / 'd.eml').write_bytes(ms.case_benign())
(out / 'f.eml').write_bytes(ms.build_eml('Invoice \u202eexe.pdf & more', 'Synthetic'))
(out / 'aes.zip').write_bytes(ms.package(ms.case_benign(), 'aes'))
(out / 'plain.zip').write_bytes(ms.zipcrypto_free_zip([(name, ms.case_benign())]))
(out / 'large.zip').write_bytes(ms.zipcrypto_zip([(name, random.Random(3).randbytes(11 * 1024 * 1024))], 'Sample-Pass-123'))
'@

    # Shared by both probes: host paths, a "Sandbox" that allows analysis, and helpers that wait for the child processes.
    $script:Prelude = @'
$form.ShowInTaskbar = $false; $form.Opacity = 0; $form.StartPosition = 'Manual'; $form.Location = New-Object System.Drawing.Point(-32000, -32000)
$form.Show(); [System.Windows.Forms.Application]::DoEvents()
$root = Split-Path -Parent $PSScriptRoot
$AllowHost = $true; $envProblems = @()
$PythonExe = (Get-Command python -ErrorAction Stop).Source
$Incoming = Join-Path $root 'Incoming'; $Work = Join-Path $root 'work'; $ExportDir = Join-Path $root 'reports'; $QueuePath = Join-Path $root 'queue.json'
foreach ($dir in $Work, $ExportDir) { [void][IO.Directory]::CreateDirectory($dir) }
$script:LastJson = Join-Path $Work 'last-report.json'; $script:LastText = Join-Path $Work 'last-report.txt'; $script:ProgressFile = Join-Path $Work 'progress.txt'
$ConfigFile = Join-Path $root 'none.json'
$EnvStatus.Export = $true
$o = [ordered]@{}
$script:Boxes = 0
function Show-SaveOutcome($res, [string]$okTitle, [string]$okText, [string]$tail, [switch]$Quiet) {
    if ($res.Failed.Count -or -not $Quiet) { $script:Boxes++ }
    return ($res.Saved.Count -gt 0 -and -not $res.Failed.Count)
}
function Wait-Check { if ($script:Check) { [void]$script:Check.Proc.WaitForExit(60000); Complete-PasswordCheck $script:Check }; [System.Windows.Forms.Application]::DoEvents() }
function Wait-Run {
    $until = (Get-Date).AddSeconds(90)
    while ($script:Run -and (Get-Date) -lt $until) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 50 }
}
function Select-File([string]$name) {
    foreach ($item in $fileList.Items) { if ($item.Text -eq $name) { $item.Selected = $true; $script:Expanded = 1; Update-LeftLayout; $bPackageOK.PerformClick(); return } }
    throw "No list item $name"
}
function Get-Snapshot {
    [ordered]@{
        File = [string]$script:ConfirmedPackage.Text; State = $script:PasswordState; Message = $pwdMsg.Text; Expanded = $script:Expanded
        Step2 = [string]$script:StepState.Steps[1].State; Summary2 = [string]$script:StepState.Steps[1].Summary
        Analyze = $bAnalyze.Enabled; Box = $pwdBox.Text; Skip = $bSkip.Visible; Warn = ($pwdMsg.ForeColor -eq $C.Warning)
    }
}
function Get-NextSnapshot {
    [ordered]@{
        Shown = [bool]($script:NextShown -and $script:nextPanel.Parent); InStage = ($script:nextPanel.Parent -eq $resultsStage)
        Title = $script:nextTitle.Text; Name = $script:nextName.Text; Detail = $script:nextDetail.Text
        Next = $script:bNext.Visible
        Buttons = @($script:nextPanel.Controls | Where-Object { $_ -is [System.Windows.Forms.Button] -and $_.Visible } | ForEach-Object { $_.Text })
        RecordPrimary = [string]$bRecord.Variant; NextPrimary = [string]$script:bNext.Variant
    }
}
function Invoke-Analyze { $bAnalyze.PerformClick(); Wait-Run }
function Invoke-Record { $decReviewer.Text = 'J. Analyst'; $decChoice.SelectedIndex = 4; Save-DecisionRecord; [System.Windows.Forms.Application]::DoEvents() }
'@

    $queueProbe = @'
$InSandbox = $true
function Set-TestQueue([string[]]$names) {
    Write-QraQueueFile $QueuePath @(foreach ($n in $names) { [pscustomobject]@{ file_name = $n; sha256 = (Get-FileHash (Join-Path $Incoming $n)).Hash.ToLowerInvariant() } })
}
Refresh-Files $null
$o.NeverValid = [ordered]@{ Active = $script:ReviewQueueActive; Count = $fileList.Items.Count }
Set-TestQueue 'a.zip', 'b.zip', 'c.zip', 'd.eml'
Refresh-Files $null

Select-File 'a.zip'; Wait-Check
$o.Probe = Get-Snapshot
$pwdBox.Text = 'not-the-password'; $bContinue.PerformClick()
$o.Checking = Get-Snapshot; $o.CancelShown = $bCheckCancel.Visible; $o.ContinueWhileChecking = $bContinue.Enabled
Wait-Check
$o.Wrong = Get-Snapshot; $o.WrongFocus = $pwdBox.Focused
Open-ReviewStep 3
$o.WrongOpenStep3 = $bAnalyze.Enabled
Open-ReviewStep 2

$pwdBox.Text = 'Sample-Pass-123'; $bContinue.PerformClick()
$process = $script:Check.Proc
$bCheckCancel.PerformClick()
$o.Cancelled = Get-Snapshot; $o.CancelledGone = ($null -eq $script:Check)

$bContinue.PerformClick()
$pwdBox.Text = 'Sample-Pass-124'
$o.EditCancels = ($null -eq $script:Check) -and $script:PasswordState -eq ''

$pwdBox.Text = 'Sample-Pass-123'; $bContinue.PerformClick()
$late = $script:Check
Select-File 'b.zip'; Wait-Check
Complete-PasswordCheck $late
$o.Late = Get-Snapshot

Select-File 'a.zip'; Wait-Check
$pwdBox.Text = 'Sample-Pass-123'; $bContinue.PerformClick()
$script:Check.Lock.Dispose()
$bytes = [IO.File]::ReadAllBytes((Join-Path $Incoming 'a.zip'))
[IO.File]::WriteAllBytes((Join-Path $Incoming 'a.zip'), [byte[]]($bytes + [byte]0))
Wait-Check
$o.ChangedDuring = Get-Snapshot
[IO.File]::WriteAllBytes((Join-Path $Incoming 'a.zip'), $bytes)

$bContinue.PerformClick(); Wait-Check
$o.Right = Get-Snapshot
$script:CheckedFile.Sig = 'stale'; Refresh-Files $null
$o.ChangedAfter = Get-Snapshot
$pwdBox.Text = ''; $pwdBox.Text = 'Sample-Pass-123'; $bContinue.PerformClick(); Wait-Check

# One failed read between two good ones: the queue file is held by a writer while the timer ticks.
function Get-QueueView {
    [ordered]@{ Active = $script:ReviewQueueActive; Names = (@($fileList.Items | ForEach-Object { $_.Text }) -join ','); Proven = $script:ProvenPassword; Browse = $bBrowse.Visible; State = $script:PasswordState }
}
Sync-ReviewQueue
$o.GoodBefore = Get-QueueView
$bytes = [IO.File]::ReadAllBytes($QueuePath)
Set-TestQueue 'a.zip', 'b.zip', 'c.zip', 'd.eml', 'e.zip'
$newBytes = [IO.File]::ReadAllBytes($QueuePath)
[IO.File]::WriteAllBytes($QueuePath, $bytes)
$writer = [IO.File]::Open($QueuePath, 'Open', 'ReadWrite', 'None')
try { $writer.Write($newBytes, 0, $newBytes.Length); $writer.Flush(); Sync-ReviewQueue; $o.Unreadable = Get-QueueView } finally { $writer.Dispose() }
Sync-ReviewQueue
$o.GoodAfter = Get-QueueView
Set-TestQueue 'a.zip', 'b.zip', 'c.zip', 'd.eml'
Sync-ReviewQueue

Invoke-Analyze
$o.Analyzed = Get-Snapshot
$csv = Join-Path $ExportDir 'decisions-log.csv'
$locked = [IO.File]::Open($csv, 'OpenOrCreate', 'Write', 'None')
try { Invoke-Record } finally { $locked.Dispose() }
$o.Partial = Get-NextSnapshot; $o.PartialBoxes = $script:Boxes
Invoke-Record
$o.Recorded = Get-NextSnapshot; $o.QuietBoxes = $script:Boxes
$decNote.Text = 'changed'
$o.Dirty = Get-NextSnapshot
$decNote.Text = ''
$o.Clean = Get-NextSnapshot
$decReviewer.Text = 'Another Analyst'
$o.DirtyReviewer = Get-NextSnapshot
$decReviewer.Text = 'J. Analyst'
$o.CleanReviewer = Get-NextSnapshot
$o.CheckCount = @($script:CheckRows).Count
if ($o.CheckCount) {
    $script:CheckRows[0].Yes.Checked = $true; $decChoice.SelectedIndex = 4
    $o.DirtyAnswer = Get-NextSnapshot
    $script:CheckRows[0].Yes.Checked = $false; $decChoice.SelectedIndex = 4
    $o.CleanAnswer = Get-NextSnapshot
}

$attPwd.Text = 'attachment-secret'
$script:bNext.PerformClick(); $o.CarryChecking = $script:PasswordState; Wait-Check
$o.Carried = Get-Snapshot; $o.CarriedAtt = $attPwd.Text; $o.CarriedResult = [bool]$script:Result
Invoke-Analyze; Invoke-Record
$script:bNext.PerformClick(); Wait-Check
$o.Different = Get-Snapshot
$pwdBox.Text = 'still-wrong'; $bContinue.PerformClick(); Wait-Check
$o.DifferentWrong = Get-Snapshot
$bSkip.PerformClick(); Wait-Check
$o.Skipped = Get-Snapshot
$o.StatusFile = [IO.File]::ReadAllText((Join-Path $ExportDir 'queue-status.json'))
$o.SkippedHash = (Get-FileHash (Join-Path $Incoming 'c.zip')).Hash.ToLowerInvariant()

Invoke-Analyze; Invoke-Record
$o.Finished = Get-NextSnapshot
Set-TestQueue 'c.zip', 'e.zip'
Refresh-Files $null
$o.Added = Get-NextSnapshot
$script:bNext.PerformClick(); Wait-Check
$o.AfterAdd = Get-Snapshot
$pwdBox.Text = 'still-wrong'; $bContinue.PerformClick(); Wait-Check
$bSkip.PerformClick(); Wait-Check
$o.SkippedLast = Get-NextSnapshot
($o | ConvertTo-Json -Depth 4 -Compress)
$script:ProvenPassword = 'x'; $form.Close()
'PROVEN_AFTER_CLOSE=[' + $script:ProvenPassword + ']'
$form.Dispose(); exit 0
'@

    $plainProbe = @'
Refresh-Files $null
Select-File 'plain.zip'; Wait-Check
$o.Plain = Get-Snapshot
Select-File 'd.eml'; Wait-Check
$o.Eml = Get-Snapshot
Select-File 'aes.zip'; Wait-Check
$pwdBox.Text = 'not-the-password'; $bContinue.PerformClick(); Wait-Check
$o.AesWrong = Get-Snapshot
$pwdBox.Text = 'Sample-Pass-123'; $bContinue.PerformClick(); Wait-Check
$o.Aes = Get-Snapshot
Select-File 'large.zip'; Wait-Check
$pwdBox.Text = 'Sample-Pass-123'; $bContinue.PerformClick(); Wait-Check
$o.Large = Get-Snapshot
Select-File 'a.zip'; Wait-Check
$pwdBox.Text = 'Sample-Pass-123'; $bContinue.PerformClick(); Wait-Check
Invoke-Analyze; Invoke-Record
$o.NoQueue = Get-NextSnapshot; $o.NoQueueBoxes = $script:Boxes; $o.NoQueueCarried = $script:ProvenPassword
function Get-Subject { $sum = $script:StepUi[0].Summary; [ordered]@{ Text = [string]$script:SubjectLabel.Text; Shown = $script:SubjectLabel.Visible; Below = $script:SubjectLabel.Top -ge $sum.Bottom; Inside = $script:SubjectLabel.Bottom -le $script:StepUi[0].Card.Height } }
Select-File 'f.eml'; Wait-Check
$o.SubjectBefore = Get-Subject
Invoke-Analyze
$o.Subject = Get-Subject
($o | ConvertTo-Json -Depth 4 -Compress)
$form.Dispose(); exit 0
'@

    function Invoke-Probe([string]$name, [string]$probe, [string[]]$arguments) {
        $root = Join-Path $TestDrive $name
        [void][IO.Directory]::CreateDirectory($root)
        Copy-Item -LiteralPath (Join-Path $script:Repo 'src\SecurityReview\app') -Destination (Join-Path $root 'app') -Recurse
        [IO.File]::WriteAllText((Join-Path $root 'make.py'), $maker)
        & python -B (Join-Path $root 'make.py') (Join-Path $script:Repo 'tests') (Join-Path $root 'Incoming')
        if ($LASTEXITCODE) { throw 'Could not build the test packages.' }
        $copy = Join-Path $root 'app\QuarantineReview.ps1'
        # A modal box would hang the run: print it instead.
        $text = [IO.File]::ReadAllText($copy).Replace('[System.Windows.Forms.MessageBox]::Show(', 'Show-TestBox(').Replace("`r`ntrap {", "`r`nfunction Show-TestBox { [Console]::WriteLine('BOX: ' + ((`$args | ForEach-Object { `$_ }) -join ' | ')); 'No' }`r`ntrap {")
        $idx = $text.LastIndexOf('[void]$form.ShowDialog()')
        [IO.File]::WriteAllText($copy, ($text.Substring(0, $idx) + $script:Prelude + "`r`n" + $probe), (New-Object Text.UTF8Encoding($true)))
        $previous = $env:QRA_USE_PS51
        if ($PSVersionTable.PSVersion.Major -eq 5) { $env:QRA_USE_PS51 = '1' }
        try { $out = @(& $script:EngineExe -NoProfile -STA -ExecutionPolicy Bypass -File $copy @arguments 2>&1 | ForEach-Object { "$_" }) }
        finally { if ($null -eq $previous) { Remove-Item Env:\QRA_USE_PS51 -ErrorAction SilentlyContinue } else { $env:QRA_USE_PS51 = $previous } }
        $json = @($out | Where-Object { $_ -like '{*' }) | Select-Object -Last 1
        @{ Text = ($out -join "`n"); Data = $(if ($json) { $json | ConvertFrom-Json }) }
    }
    $script:Queue = Invoke-Probe 'queue' $queueProbe @('-InboxQueue')
    $script:Plain = Invoke-Probe 'plain' $plainProbe @()
}

Describe 'Review window: password check in step 2' {
    It 'runs both probes' {
        $script:Queue.Data | Should -Not -BeNullOrEmpty -Because $script:Queue.Text
        $script:Plain.Data | Should -Not -BeNullOrEmpty -Because $script:Plain.Text
    }
    It 'a locked file waits on step 2 with Analyze off and no error' {
        $s = $script:Queue.Data.Probe
        $s.State | Should -Be 'needed'
        $s.Expanded | Should -Be 2
        $s.Analyze | Should -BeFalse
        $s.Message | Should -BeExactly ''
    }
    It 'shows the check running, with Cancel, before any answer' {
        $s = $script:Queue.Data.Checking
        $s.State | Should -Be 'checking'
        $s.Message | Should -BeExactly 'Checking the password...'
        $s.Analyze | Should -BeFalse
        $s.Step2 | Should -Not -Be 'Done'
        $script:Queue.Data.CancelShown | Should -BeTrue
        $script:Queue.Data.ContinueWhileChecking | Should -BeFalse
    }
    It 'refuses a wrong password: step 2, warning, empty focused box, Analyze off' {
        $s = $script:Queue.Data.Wrong
        $s.State | Should -Be 'wrong'
        $s.Expanded | Should -Be 2
        $s.Message | Should -Match 'Wrong password for this file\.$'
        $s.Warn | Should -BeTrue
        $s.Step2 | Should -Be 'Warning'
        $s.Box | Should -BeExactly ''
        $s.Analyze | Should -BeFalse
        $s.Skip | Should -BeTrue
        $script:Queue.Data.WrongOpenStep3 | Should -BeFalse -Because 'the Open link of step 3 must not get around it'
    }
    It 'turns green only for a proven password' {
        $s = $script:Queue.Data.Right
        $s.State | Should -Be 'ok'
        $s.Expanded | Should -Be 3
        $s.Step2 | Should -Be 'Done'
        $s.Summary2 | Should -BeExactly 'Password checked'
        $s.Analyze | Should -BeTrue
        $s.Skip | Should -BeFalse
    }
    It 'Cancel, editing, another file and a changed file all drop the check' {
        $script:Queue.Data.Cancelled.State | Should -BeExactly ''
        $script:Queue.Data.Cancelled.Analyze | Should -BeFalse
        $script:Queue.Data.CancelledGone | Should -BeTrue
        $script:Queue.Data.EditCancels | Should -BeTrue
        $late = $script:Queue.Data.Late
        $late.File | Should -Be 'b.zip'
        $late.State | Should -Not -Be 'ok' -Because 'a late result never applies to another file'
        $late.Analyze | Should -BeFalse
        $script:Queue.Data.ChangedDuring.State | Should -BeExactly ''
        $script:Queue.Data.ChangedDuring.Message | Should -Match 'changed'
        $script:Queue.Data.ChangedDuring.Analyze | Should -BeFalse
        $script:Queue.Data.ChangedAfter.State | Should -BeExactly ''
        $script:Queue.Data.ChangedAfter.Analyze | Should -BeFalse
    }
    It 'shows the subject under the file name after analysis, with direction controls visible' {
        $script:Plain.Data.SubjectBefore.Text | Should -BeExactly ''
        $s = $script:Plain.Data.Subject
        $s.Text | Should -BeExactly 'Invoice \u202eexe.pdf & more' -Because 'the analyzer writes the control as text'
        $s.Text | Should -Not -Match '[\u202A-\u202E\u2066-\u2069]'
        $s.Shown | Should -BeTrue
        $s.Below | Should -BeTrue
        $s.Inside | Should -BeTrue
    }
    It 'needs no password for an unencrypted ZIP or an .eml' {
        foreach ($s in $script:Plain.Data.Plain, $script:Plain.Data.Eml) {
            $s.State | Should -Be 'none'
            $s.Summary2 | Should -BeExactly 'No password needed'
            $s.Expanded | Should -Be 3
            $s.Analyze | Should -BeTrue
        }
    }
    It 'checks AES, and leaves a large ZipCrypto entry neutral' {
        $script:Plain.Data.AesWrong.State | Should -Be 'wrong'
        $script:Plain.Data.Aes.State | Should -Be 'ok'
        $large = $script:Plain.Data.Large
        $large.State | Should -Be 'deferred'
        $large.Step2 | Should -Be 'Neutral'
        $large.Summary2 | Should -BeExactly 'Checked during analysis'
        $large.Expanded | Should -Be 3
        $large.Analyze | Should -BeTrue
    }
    It 'keeps the password accepted by analysis' {
        $script:Queue.Data.Analyzed.State | Should -Be 'ok'
        $script:Queue.Data.Analyzed.Step2 | Should -Be 'Done'
    }
}

Describe 'Review window: unreadable queue file' {
    It 'lists Incoming while there was never a valid queue' {
        $script:Queue.Data.NeverValid.Active | Should -BeFalse
        $script:Queue.Data.NeverValid.Count | Should -BeGreaterThan 4
    }
    It 'keeps the last valid queue and the proven password through one failed read' {
        $good = $script:Queue.Data.GoodBefore; $bad = $script:Queue.Data.Unreadable
        $bad.Active | Should -BeTrue
        $bad.Names | Should -BeExactly $good.Names
        $bad.Proven | Should -BeExactly 'Sample-Pass-123'
        $bad.Browse | Should -BeFalse
        $bad.State | Should -Be 'ok'
    }
    It 'reads the queue again on the next tick' {
        $script:Queue.Data.GoodAfter.Names | Should -Match 'e\.zip'
        $script:Queue.Data.GoodAfter.Proven | Should -BeExactly 'Sample-Pass-123'
    }
}

Describe 'Review window: Next message' {
    It 'a partial save keeps its message box and offers no Next message' {
        $script:Queue.Data.Partial.Shown | Should -BeFalse
        $script:Queue.Data.PartialBoxes | Should -Be 1
    }
    It 'a full save shows the next file, the count and Next message as the primary action, without a box' {
        $n = $script:Queue.Data.Recorded
        $n.Shown | Should -BeTrue
        $n.Title | Should -Match 'Decision recorded$'
        $n.Name | Should -BeExactly 'Next: b.zip'
        $n.Detail | Should -BeExactly '3 messages left'
        $n.Next | Should -BeTrue
        $n.Buttons | Should -Be @('Next message')
        $n.RecordPrimary | Should -Be 'Secondary'
        $n.NextPrimary | Should -Be 'Primary'
        $script:Queue.Data.QuietBoxes | Should -Be 1
    }
    It 'a changed note makes Record decision primary until it is saved' {
        $script:Queue.Data.Dirty.RecordPrimary | Should -Be 'Primary'
        $script:Queue.Data.Dirty.NextPrimary | Should -Be 'Secondary'
        $script:Queue.Data.Clean.RecordPrimary | Should -Be 'Secondary'
    }
    It 'a changed reviewer name or check answer does the same' {
        $script:Queue.Data.CheckCount | Should -BeGreaterThan 0
        foreach ($s in $script:Queue.Data.DirtyReviewer, $script:Queue.Data.DirtyAnswer) {
            $s.RecordPrimary | Should -Be 'Primary'
            $s.NextPrimary | Should -Be 'Secondary'
        }
        $script:Queue.Data.CleanReviewer.RecordPrimary | Should -Be 'Secondary'
        $script:Queue.Data.CleanAnswer.RecordPrimary | Should -Be 'Secondary'
    }
    It 'opens the next file and reuses the proven password, not the attachment passwords' {
        $script:Queue.Data.CarryChecking | Should -Be 'checking'
        $s = $script:Queue.Data.Carried
        $s.File | Should -Be 'b.zip'
        $s.State | Should -Be 'ok'
        $s.Expanded | Should -Be 3
        $s.Analyze | Should -BeTrue
        $script:Queue.Data.CarriedAtt | Should -BeExactly ''
        $script:Queue.Data.CarriedResult | Should -BeFalse
    }
    It 'asks without an error when the next file has a different password' {
        $s = $script:Queue.Data.Different
        $s.File | Should -Be 'c.zip'
        $s.State | Should -Be 'needed'
        $s.Message | Should -BeExactly 'Enter the password for this file.'
        $s.Warn | Should -BeFalse
        $s.Box | Should -BeExactly ''
        $s.Expanded | Should -Be 2
        $script:Queue.Data.DifferentWrong.State | Should -Be 'wrong'
    }
    It 'Skip opens the following file and leaves the skipped one undecided' {
        $s = $script:Queue.Data.Skipped
        $s.File | Should -Be 'd.eml'
        $s.State | Should -Be 'none'
        $script:Queue.Data.StatusFile | Should -Match ($script:Queue.Data.SkippedHash + '","status":"Waiting"')
    }
    It 'the last file shows the counts and no Next message' {
        $n = $script:Queue.Data.Finished
        $n.Next | Should -BeFalse
        $n.Buttons | Should -BeNullOrEmpty -Because 'closing this window would leave an empty Sandbox'
        $n.Detail | Should -Match '^3 of 4 messages reviewed\. 1 skipped\.'
        $n.Detail | Should -Match 'Close the Sandbox or add more in the inbox\.$'
    }
    It 'offers Next message when a file is added afterwards' {
        $n = $script:Queue.Data.Added
        $n.Next | Should -BeTrue
        $n.Name | Should -BeExactly 'Next: e.zip'
        $n.Detail | Should -BeExactly '1 message left'
        $script:Queue.Data.AfterAdd.File | Should -Be 'e.zip'
        $script:Queue.Data.AfterAdd.Message | Should -BeExactly 'Enter the password for this file.'
    }
    It 'skipping the last file shows the finished counts in the empty results area' {
        $n = $script:Queue.Data.SkippedLast
        $n.Shown | Should -BeTrue
        $n.InStage | Should -BeTrue
        $n.Title | Should -BeExactly 'Review finished'
        $n.Next | Should -BeFalse
    }
    It 'forgets the proven password when the window closes' {
        $script:Queue.Text | Should -Match 'PROVEN_AFTER_CLOSE=\[\]'
    }
    It 'has no Next message and keeps the message box without a queue' {
        $script:Plain.Data.NoQueue.Shown | Should -BeFalse
        $script:Plain.Data.NoQueueBoxes | Should -Be 1
        $script:Plain.Data.NoQueueCarried | Should -BeExactly ''
    }
}
