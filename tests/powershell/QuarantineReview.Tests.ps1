#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
# Pester 5. Sandbox review window (src/SecurityReview/app/QuarantineReview.ps1). The script runs UI code at top level,
# so it is never dot-sourced here: only its function definitions are extracted with the parser and defined.

BeforeAll {
    $script:EngineExe = (Get-Process -Id $PID).Path   # GUI child processes use the engine under test, so the suite covers both
    $script:Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $script:ReviewPath = Join-Path $script:Repo 'src\SecurityReview\app\QuarantineReview.ps1'
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    . (Join-Path $script:Repo 'src\SecurityReview\app\QraUi.ps1')

    $tokens = $null; $errs = $null
    $script:ReviewAst = [System.Management.Automation.Language.Parser]::ParseFile($script:ReviewPath, [ref]$tokens, [ref]$errs)
    $script:ReviewFunctions = @{}
    foreach ($fd in $script:ReviewAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
        $script:ReviewFunctions[$fd.Name] = $fd
    }
    function Import-ReviewFunction([string[]]$names) {
        foreach ($n in $names) {
            $fd = $script:ReviewFunctions[$n]
            if (-not $fd) { throw "Function $n not found in QuarantineReview.ps1" }
            . ([scriptblock]::Create(($fd.Extent.Text -replace '^function\s+', 'function global:')))
        }
    }
}

Describe 'Review window: analysis stage mapping' {
    BeforeAll { Import-ReviewFunction 'ConvertTo-AnalysisStage' }

    It "maps '<Text>' to stage <Index>" -ForEach @(
        @{ Text = 'Reading input file...'; Index = 0; Label = 'Reading file' }
        @{ Text = 'Opening quarantine package...'; Index = 1; Label = 'Opening package' }
        @{ Text = 'Parsing message...'; Index = 1; Label = 'Opening package' }
        @{ Text = 'Analysing message 2 of 3...'; Index = 2; Label = 'Analysing message 2 of 3...' }
        @{ Text = 'Inspecting archive...'; Index = 2; Label = 'Inspecting archive...' }
        @{ Text = 'Building report...'; Index = 3; Label = 'Building report' }
        @{ Text = 'Done.'; Index = 4; Label = 'Done' }
        @{ Text = ''; Index = -1; Label = 'Starting offline analysis...' }
        @{ Text = 'Something new'; Index = -1; Label = 'Something new' }
    ) {
        $s = ConvertTo-AnalysisStage $Text
        $s.Index | Should -Be $Index
        $s.Label | Should -Be $Label
    }

    It 'trims surrounding whitespace and line breaks from the progress text' {
        $s = ConvertTo-AnalysisStage "  Analysing message 1 of 2...`r`n"
        $s.Index | Should -Be 2
        $s.Label | Should -Be 'Analysing message 1 of 2...'
    }
    It 'treats null like empty text' {
        (ConvertTo-AnalysisStage $null).Index | Should -Be -1
    }
}

Describe 'Review window: empty-state prompt' {
    BeforeAll { Import-ReviewFunction 'Get-EmptyPrompt' }
    It 'asks for a package when none is selected' {
        Get-EmptyPrompt $false | Should -Be 'Choose a package and click OK.'
    }
    It 'asks for the password when a package is selected' {
        Get-EmptyPrompt $true | Should -Be 'Enter the download password, then click Continue.'
    }
}

Describe 'Review window: source conventions' {
    BeforeAll { $script:Bytes = [IO.File]::ReadAllBytes($script:ReviewPath); $script:Text = [IO.File]::ReadAllText($script:ReviewPath) }
    It 'has a UTF-8 BOM and CRLF line endings' {
        $script:Bytes[0..2] | Should -Be @(0xEF, 0xBB, 0xBF)
        ($script:Text -split "(?<!`r)`n").Count | Should -Be 1
    }
    It 'uses the shared kit and no local copies of its helpers' {
        ($script:Text -match 'QraUi\.ps1') | Should -BeTrue
        $script:ReviewFunctions.ContainsKey('S') | Should -BeFalse
        $script:ReviewFunctions.ContainsKey('New-Font') | Should -BeFalse
        $script:ReviewFunctions.ContainsKey('Set-FocusRing') | Should -BeFalse
    }
    It 'stays system-aware: it opts out of the per-monitor mode before it loads the kit' {
        $i = $script:Text.IndexOf("`$env:QRA_DPI_MODE = 'system'")
        $i | Should -BeGreaterThan 0
        $i | Should -BeLessThan $script:Text.IndexOf("(Join-Path `$PSScriptRoot 'QraUi.ps1')")
        $script:Text | Should -Not -Match 'Register-QraDpiWindow|Invoke-QraDpiChange|Use-QraFormDpi' -Because 'the review window has no live rescale'
    }
    It 'defines the helpers Task 5 builds on' {
        foreach ($n in 'ConvertTo-AnalysisStage', 'Stop-Analysis', 'Set-ResultsMode') { $script:ReviewFunctions.ContainsKey($n) | Should -BeTrue }
    }
    It 'invokes the engine hand-off guard before Add-Type and creating windows (skipping inside Sandbox)' {
        $srcIdx = $script:Text.IndexOf("PowerShellEngine.ps1")
        $hoIdx = $script:Text.IndexOf("Invoke-QraEngineHandoff")
        $atIdx = $script:Text.IndexOf("Add-Type -AssemblyName System.Windows.Forms")
        $srcIdx | Should -BeGreaterThan 0
        $hoIdx | Should -BeGreaterThan $srcIdx
        $hoIdx | Should -BeLessThan $atIdx
        $script:Text.Substring($srcIdx, $atIdx - $srcIdx) | Should -Match "WDAGUtilityAccount"
    }
}

Describe 'Review window: explanations for newly reached files' {
    BeforeAll { Import-ReviewFunction 'Get-ExplanationChoices', 'Add-TreeNode', 'Get-NodeText', 'Get-WorstSeverity' }

    It 'shows an Explain child in both the selector and attachment tree' {
        $child = [pscustomobject]@{
            name = 'one file'; kind = 'text'; where = ''
            explain = [pscustomobject]@{ identity = @{ name = '"one file"' }; coverage = @{ where = 'Message 1 > "wrapper" > "one file"' } }
        }
        $parent = [pscustomobject]@{
            name = 'wrapper'; kind = 'iso'; where = ''
            explain = [pscustomobject]@{ coverage = @{ where = 'Message 1 > "wrapper"' }; children = @($child) }
        }
        $entries = @(Get-ExplanationChoices $parent)
        $entries.Count | Should -Be 2
        $entries[1].Label | Should -Be 'Message 1 > "wrapper" > "one file" (found by Explain)'
        [object]::ReferenceEquals($entries[1].Node, $child) | Should -BeTrue
        $view = New-Object Windows.Forms.TreeView
        try {
            $branch = Add-TreeNode $view.Nodes $parent
            $branch.Nodes.Count | Should -Be 1
            $branch.Nodes[0].Text | Should -Be '"one file" (found by Explain)'
            [object]::ReferenceEquals($branch.Nodes[0].Tag, $child) | Should -BeTrue
        } finally { $view.Dispose() }
    }
}

Describe 'Review window: step state' {
    BeforeAll { Import-ReviewFunction 'Get-ReviewStepState' }

    It 'nothing selected' {
        $s = Get-ReviewStepState @{ FileName = $null; FileSize = ''; PasswordEntered = $false; Analyzing = $false; ResultShown = $false; ElapsedSeconds = 0; RecordedDecision = $null }
        $s.Current | Should -Be 1
        $s.Steps.Count | Should -Be 4
        $s.Steps[0].State | Should -Be 'Current'
        $s.Steps[1].State | Should -Be 'Pending'
        ($s.Steps | ForEach-Object { $_.Title }) -join '|' | Should -Be 'Choose the package|Enter the download password|Analyze|Decide'
    }
    It 'file and password' {
        $s = Get-ReviewStepState @{ FileName = 'Quarantined Messages.zip'; FileSize = '48.0 KB'; PasswordState = 'ok'; Analyzing = $false; ResultShown = $false; ElapsedSeconds = 0; RecordedDecision = $null }
        $s.Steps[0].State | Should -Be 'Done'
        $s.Steps[0].Summary | Should -Be 'Quarantined Messages.zip (48.0 KB)'
        $s.Steps[1].State | Should -Be 'Done'
        $s.Current | Should -Be 3
        $s.Steps[2].State | Should -Be 'Current'
        $s.Steps[3].State | Should -Be 'Pending'
    }
    It 'password summary never contains the password' {
        $s = Get-ReviewStepState @{ PasswordState = 'ok' }
        $s.Steps[1].Summary | Should -BeExactly 'Password checked'
    }
    It "state '<Check>' shows step 2 as <Step> with '<Text>'" -ForEach @(
        @{ Check = ''; Step = 'Current'; Text = ''; Current = 2 }
        @{ Check = 'open'; Step = 'Current'; Text = ''; Current = 2 }
        @{ Check = 'needed'; Step = 'Current'; Text = ''; Current = 2 }
        @{ Check = 'checking'; Step = 'Current'; Text = 'Checking the password...'; Current = 2 }
        @{ Check = 'wrong'; Step = 'Warning'; Text = 'Wrong password for this file.'; Current = 2 }
        @{ Check = 'ok'; Step = 'Done'; Text = 'Password checked'; Current = 3 }
        @{ Check = 'none'; Step = 'Done'; Text = 'No password needed'; Current = 3 }
        @{ Check = 'deferred'; Step = 'Neutral'; Text = 'Checked during analysis'; Current = 3 }
    ) {
        $s = Get-ReviewStepState @{ FileName = 'a.zip'; PasswordState = $Check }
        $s.Steps[1].State | Should -Be $Step
        $s.Steps[1].Summary | Should -BeExactly $Text
        $s.Current | Should -Be $Current
    }
    It 'analysing' {
        $s = Get-ReviewStepState @{ FileName = 'a.zip'; FileSize = '1 KB'; PasswordState = 'ok'; Analyzing = $true }
        $s.Steps[2].State | Should -Be 'Working'
        $s.Current | Should -Be 3
    }
    It 'result shown' {
        $s = Get-ReviewStepState @{ FileName = 'a.zip'; FileSize = '1 KB'; PasswordState = 'ok'; ResultShown = $true; ElapsedSeconds = 12 }
        $s.Steps[1].Summary | Should -Be 'Password checked'
        $s.Steps[2].Summary | Should -Be 'Finished in 12 s'
        $s.Steps[2].State | Should -Be 'Done'
        $s.Current | Should -Be 4
    }
    It 'decision recorded' {
        $s = Get-ReviewStepState @{ FileName = 'a.zip'; FileSize = '1 KB'; PasswordState = 'ok'; ResultShown = $true; ElapsedSeconds = 3; RecordedDecision = 'Delete and block' }
        ($s.Steps | Where-Object { $_.State -eq 'Done' }).Count | Should -Be 4
        $s.Steps[3].Summary | Should -Be 'Delete and block'
    }
}

Describe 'Review window: refused password' {
    BeforeAll { Import-ReviewFunction 'Get-ReviewStepState' }
    It "'<Status>' makes step 2 the current step with a warning and the exact summary" -ForEach @(
        @{ Status = 'wrong'; Text = 'Wrong password for this file.' }
        @{ Status = 'missing'; Text = 'Password missing - enter it' }
    ) {
        $s = Get-ReviewStepState @{ FileName = 'a.zip'; FileSize = '1 KB'; PasswordEntered = $false; ResultShown = $true; ElapsedSeconds = 4; PasswordRejected = $Status }
        $s.Current | Should -Be 2
        $s.Steps[1].State | Should -Be 'Warning'
        $s.Steps[1].Summary | Should -BeExactly $Text
        $s.Steps[2].Summary | Should -Be 'Finished in 4 s'
        $s.Steps[3].State | Should -Be 'Pending'
    }
    It "'ok', null and empty leave the normal result state" {
        foreach ($v in 'ok', $null, '') {
            $s = Get-ReviewStepState @{ FileName = 'a.zip'; FileSize = '1 KB'; ResultShown = $true; ElapsedSeconds = 4; PasswordRejected = $v }
            $s.Current | Should -Be 4
            $s.Steps[1].Summary | Should -Be $(if ($v -eq 'ok') { 'Password checked' } else { 'Checked during analysis' })
        }
    }
    It "'<Status>' with a new password that passed the check makes step 3 current" -ForEach @(
        @{ Status = 'wrong' }
        @{ Status = 'missing' }
    ) {
        $s = Get-ReviewStepState @{ FileName = 'a.zip'; FileSize = '1 KB'; PasswordState = 'ok'; NewPassword = $true; ResultShown = $true; ElapsedSeconds = 4; PasswordRejected = $Status }
        $s.Current | Should -Be 3
        $s.Steps[1].State | Should -Be 'Done'
        $s.Steps[1].Summary | Should -BeExactly 'Password checked'
        $s.Steps[2].State | Should -Be 'Current'
        $s.Steps[2].Summary | Should -BeExactly ''
        $s.Steps[3].State | Should -Be 'Pending'
    }
    It 'a typed but unchecked password stays on step 2 and is never green' {
        $s = Get-ReviewStepState @{ FileName = 'a.zip'; NewPassword = $true; ResultShown = $true; PasswordRejected = 'wrong' }
        $s.Current | Should -Be 2
        $s.Steps[1].State | Should -Be 'Current'
    }
    It "'wrong' with an empty box stays on step 2" {
        $s = Get-ReviewStepState @{ FileName = 'a.zip'; FileSize = '1 KB'; NewPassword = $false; ResultShown = $true; ElapsedSeconds = 4; PasswordRejected = 'wrong' }
        $s.Current | Should -Be 2
        $s.Steps[1].State | Should -Be 'Warning'
    }
    It 'a new password changes nothing when the last one was accepted' {
        (Get-ReviewStepState @{ FileName = 'a.zip'; NewPassword = $true; ResultShown = $true; PasswordRejected = 'ok' }).Current | Should -Be 4
    }
    It 'a rejection is only meaningful once a result is shown' {
        (Get-ReviewStepState @{ FileName = 'a.zip'; PasswordState = 'ok'; PasswordRejected = 'wrong' }).Current | Should -Be 3
    }
}

Describe 'Review window: high contrast colours' {
    BeforeAll {
        Import-ReviewFunction 'New-DecisionColors'
        $script:HcAllowedFore = @('WindowText', 'HighlightText', 'GrayText')
        $script:HcAllowedBack = @('Window', 'Highlight')
        # every system colour name this colour equals (Window and HighlightText are both white in the default theme)
        function Get-SysName($color) { @(foreach ($n in 'WindowText', 'HighlightText', 'GrayText', 'Window', 'Highlight', 'WindowFrame') { if ($color.ToArgb() -eq [System.Drawing.SystemColors]::$n.ToArgb()) { $n } }) -join '+' }
        function Test-AnyIn([string]$names, [string[]]$allowed) { [bool](@($names -split '\+' | Where-Object { $_ -in $allowed }).Count) }
    }
    It 'every fill and text colour of the decision colours is a system colour pair in high contrast' {
        $dc = New-DecisionColors $true
        foreach ($k in 'red', 'amber', 'green', 'blue', 'grey') {
            Test-AnyIn (Get-SysName $dc[$k].Soft) $script:HcAllowedBack | Should -BeTrue
            Test-AnyIn (Get-SysName $dc[$k].Back) $script:HcAllowedBack | Should -BeTrue
            Test-AnyIn (Get-SysName $dc[$k].Text) $script:HcAllowedFore | Should -BeTrue
            Test-AnyIn (Get-SysName $dc[$k].OnBack) $script:HcAllowedFore | Should -BeTrue
        }
    }
    It 'the normal colours are unchanged outside high contrast' {
        $dc = New-DecisionColors $false
        $dc.red.Soft.ToArgb() | Should -Be ([System.Drawing.Color]::FromArgb(253, 231, 229).ToArgb())
        $dc.amber.Text.ToArgb() | Should -Be ([System.Drawing.Color]::FromArgb(150, 85, 0).ToArgb())
        $dc.green.OnBack.ToArgb() | Should -Be ([System.Drawing.Color]::White.ToArgb())
    }
    It 'footer, warning bar, scorecard and check rows resolve to system colour pairs in high contrast (child process)' {
        $kit = Join-Path $script:Repo 'src\SecurityReview\app\QraUi.ps1'
        $fn = $script:ReviewFunctions['New-DecisionColors'].Extent.Text
        $tmp = Join-Path $TestDrive 'hc.ps1'
        $body = @"
`$env:QRA_UI_HIGHCONTRAST = '1'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
. '$kit'
$fn
`$dc = New-DecisionColors
function N(`$col) { (@(foreach (`$n in 'WindowText','HighlightText','GrayText','Window','Highlight','WindowFrame') { if (`$col.ToArgb() -eq [System.Drawing.SystemColors]::`$n.ToArgb()) { `$n } }) -join '+') + '' }
'footer=' + (N `$C.Danger) + '/' + (N `$C.DangerSoft)
'warnbar=' + (N `$C.Danger) + '/' + (N `$C.DangerSoft)
'evidence=' + (N `$C.TextMuted) + '/' + (N `$dc.red.Soft)
'checkrow=' + (N `$C.Text) + '/' + (N `$C.Surface)
'checkresult=' + (N `$dc.green.Text) + '/' + (N `$C.Surface)
'answered=' + (N `$dc.red.Text) + '/' + (N `$dc.red.Soft) + ',' + (N `$dc.green.Text) + '/' + (N `$dc.green.Soft)
"@
        [IO.File]::WriteAllText($tmp, $body, (New-Object Text.UTF8Encoding($true)))
        $out = @(& $script:EngineExe -NoProfile -ExecutionPolicy Bypass -File $tmp 2>&1 | ForEach-Object { "$_" })
        $pairs = @($out | Where-Object { $_ -match '^(footer|warnbar|evidence|checkrow|checkresult|answered)=' })
        $pairs.Count | Should -Be 6 -Because ($out -join "`n")
        foreach ($line in $pairs) {
            foreach ($m in [regex]::Matches(($line -replace '^[a-z]+=', ''), '([\w+]*)/([\w+]*)')) {
                Test-AnyIn $m.Groups[1].Value $script:HcAllowedFore | Should -BeTrue -Because $line
                Test-AnyIn $m.Groups[2].Value $script:HcAllowedBack | Should -BeTrue -Because $line
            }
        }
    }
}

Describe 'Review window: list hover tips' {
    It 'shows the full text of the hovered cell only, and only when the column cuts it off (child process)' {
        $kit = Join-Path $script:Repo 'src\SecurityReview\app\QraUi.ps1'
        $fn = $script:ReviewFunctions['Get-RowTipText'].Extent.Text
        $tmp = Join-Path $TestDrive 'tips.ps1'
        $body = @"
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
. '$kit'
$fn
`$form = New-Object System.Windows.Forms.Form
`$form.ShowInTaskbar = `$false; `$form.Opacity = 0; `$form.Size = New-Object System.Drawing.Size(900, 300)
`$lv = New-Object System.Windows.Forms.ListView
`$lv.View = 'Details'; `$lv.FullRowSelect = `$true; `$lv.Dock = 'Fill'
foreach (`$w in 80, 120, 120) { [void]`$lv.Columns.Add('c', `$w) }
`$it = New-Object System.Windows.Forms.ListViewItem('HIGH')
[void]`$it.SubItems.Add('A finding title that is much too long for a narrow column')
[void]`$it.SubItems.Add('Message 1 > Weekly-schedule.zip > Schedule-demo.exe')
`$it.ToolTipText = 'Message 1 > Weekly-schedule.zip > Schedule-demo.exe'
[void]`$lv.Items.Add(`$it)
`$form.Controls.Add(`$lv); `$form.Show(); [System.Windows.Forms.Application]::DoEvents()
`$y = `$it.Bounds.Top + 3
'sev=' + (Get-RowTipText `$lv (New-Object System.Drawing.Point(20, `$y))).Text
'title=' + (Get-RowTipText `$lv (New-Object System.Drawing.Point(140, `$y))).Text
'where=' + (Get-RowTipText `$lv (New-Object System.Drawing.Point(260, `$y))).Text
'empty=' + (Get-RowTipText `$lv (New-Object System.Drawing.Point(20, 250))).Text
`$form.Close()
"@
        [IO.File]::WriteAllText($tmp, $body, (New-Object Text.UTF8Encoding($true)))
        $out = @(& $script:EngineExe -NoProfile -STA -ExecutionPolicy Bypass -File $tmp 2>&1 | ForEach-Object { "$_" })
        $all = $out -join "`n"
        $out | Should -Contain 'sev=' -Because $all
        $out | Should -Contain 'title=A finding title that is much too long for a narrow column' -Because $all
        $out | Should -Contain 'where=Message 1 > Weekly-schedule.zip > Schedule-demo.exe' -Because $all
        $out | Should -Contain 'empty=' -Because $all
    }
}

Describe 'Review window: decision publication' {
    BeforeAll {
        . (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'src\SecurityReview\app\InboxState.ps1')
        foreach ($name in 'Save-DecisionRecord', 'Invoke-SaveTargets', 'Write-DecisionTarget', 'Get-ReviewRestriction', 'Show-NodeDetails', 'Test-IncompleteReview', 'Update-DecisionOutcome', 'Get-StepsFor') {
            if ($script:ReviewFunctions.ContainsKey($name)) { Import-ReviewFunction $name }
        }
        function Show-SaveOutcome($res) { $res.Failed.Count -eq 0 }
        function Update-ReviewStepper {}
        function Fit-StepsBox {}
        function Get-Records($dir) { Get-ChildItem $dir -Filter 'Decision-*.json' | Where-Object Name -NotLike '*-report.json' }
    }
    BeforeEach {
        $Work = (New-Item -ItemType Directory (Join-Path $TestDrive ([guid]::NewGuid()))).FullName
        $ExportDir = (New-Item -ItemType Directory (Join-Path $TestDrive ([guid]::NewGuid()))).FullName
        $EnvStatus = @{ Export = $true }
        $script:PendingDecision = $null
        $script:RecordedDecision = $null
        $script:CheckRows = @()
        $script:LastText = Join-Path $Work 'last-report.txt'
        $script:LastJson = Join-Path $Work 'last-report.json'
        [IO.File]::WriteAllText($script:LastText, 'Example report')
        [IO.File]::WriteAllText($script:LastJson, '{}')
        $decReviewer = @{ Text = '@example' }
        $script:decRecorded = @{ Text = '' }
        $script:tabs = @{ SelectedTab = 'Findings' }
        $script:tDecision = 'Decision'
        $script:decPanel = [pscustomobject]@{LastShown=$null}
        $decPanel | Add-Member -MemberType ScriptMethod -Name ScrollControlIntoView -Value { param($control) $this.LastShown = $control }
        $decChoice = @{ SelectedItem = 'Keep quarantined (pending verification)' }
        $decNote = @{ Text = "-quoted, `"example`"`r`nsecond line" }
        $script:Result = @{
            messages = @(@{ from_address = '+example'; headers = @{ Subject = "`t=Example" } })
            decision = @{ title = 'Verify'; message_type = 'Mail'; confidence = 'Low' }
            input = @{ name = 'example.eml'; hashes = @{ sha256 = 'abc' } }
        }
    }
    It 'records the Message-ID as a hash only, for automatic linking' {
        $script:Result.messages = @(@{ from_address = 'a@b.example'; headers = @{ From = 'a@b.example'; Subject = 'Delivery'; 'Message-ID' = '<id-1@b.example>' } })
        Save-DecisionRecord
        $text = Get-Content (@(Get-Records $ExportDir)[0].FullName) -Raw
        ($text | ConvertFrom-Json).message_id_sha256 | Should -BeExactly (Get-QraMessageIdHash '<id-1@b.example>')
        $text | Should -Not -Match 'id-1@'
    }
    It 'writes no Message-ID field when the message has none' {
        Save-DecisionRecord
        (Get-Content (@(Get-Records $ExportDir)[0].FullName) -Raw | ConvertFrom-Json).PSObject.Properties['message_id_sha256'] | Should -BeNullOrEmpty
    }
    It 'keeps original evidence in JSON and prefixes spreadsheet-sensitive cells in the audit CSV' {
        Save-DecisionRecord
        $records = @(Get-Records $ExportDir)
        $records.Count | Should -Be 1
        $record = Get-Content $records[0].FullName -Raw | ConvertFrom-Json
        $record.reviewer | Should -BeExactly '@example'
        $record.subject | Should -BeExactly "`t=Example"
        $record.note | Should -BeExactly $decNote.Text
        $row = Import-Csv (Join-Path $ExportDir 'decisions-log.csv')
        $row.Reviewer | Should -BeExactly "'@example"
        $row.Subject | Should -BeExactly "'`t=Example"
        $row.Sender | Should -BeExactly "'+example"
        $row.Note | Should -BeExactly "'-quoted, `"example`" second line"
        $record.record_complete | Should -BeTrue
        Get-Content (Join-Path $ExportDir ($records[0].BaseName + '-report.txt')) | Should -BeExactly 'Example report'
        Get-Content (Join-Path $ExportDir ($records[0].BaseName + '-report.json')) | Should -BeExactly '{}'
    }
    It 'publishes only successful targets when the host CSV is locked and retries without duplicating the local decision' {
        $csv = Join-Path $ExportDir 'decisions-log.csv'
        $locked = [IO.File]::Open($csv, 'CreateNew', 'Write', 'None')
        try {
            Save-DecisionRecord
            @(Get-Records $ExportDir).Count | Should -Be 0
            @(Get-Records $Work).Count | Should -Be 1
            $script:RecordedDecision | Should -BeNullOrEmpty
        } finally { $locked.Dispose() }
        Save-DecisionRecord
        $script:RecordedDecision | Should -Be $decChoice.SelectedItem
        (Get-Records $Work).Name | Should -BeExactly (Get-Records $ExportDir).Name
        @(Import-Csv (Join-Path $Work 'decisions-log.csv')).Count | Should -Be 1
        @(Import-Csv $csv).Count | Should -Be 1
    }
    It 'keeps successive decisions with independent companion reports' {
        Save-DecisionRecord
        $decNote.Text = 'Second review'
        Save-DecisionRecord
        @(Get-Records $Work).Count | Should -Be 2
        @(Get-ChildItem $Work -Filter 'Decision-*-report.json').Count | Should -Be 2
    }
    It 'requires separate review for multi-message packages including old reports' {
        $script:Result.container = @{ requires_individual_review = $true; messages = 2 }
        Save-DecisionRecord
        @(Get-Records $Work).Count | Should -Be 0
        $script:Result.container = @{}
        $script:Result.messages += @{ from_address = 'second@example.test' }
        Save-DecisionRecord
        @(Get-Records $Work).Count | Should -Be 0
    }
    It 'requires a fresh analysis before displaying legacy reports with password-bearing nodes' {
        $script:Result.messages[0].children = @(@{ children = @(@{ unlocked_with = 'legacy sample' }) })
        Get-ReviewRestriction $script:Result | Should -Match 'analy'
        Save-DecisionRecord
        @(Get-Records $Work).Count | Should -Be 0
    }
    It 'shows only the provenance of an attachment password' {
        $nodeDetails = @{ Text = '' }
        Show-NodeDetails @{ kind = 'file'; unlock_source = 'operator'; unlocked_with = 'legacy sample' }
        $nodeDetails.Text | Should -Match 'operator'
        $nodeDetails.Text | Should -Not -Match 'legacy sample'
        Show-NodeDetails @{ kind = 'file'; unlock_source = 'message_body' }
        $nodeDetails.Text | Should -Match 'message body'
    }
    It 'keeps incomplete analysis on hold even when an old report includes confirmed checks' {
        $script:Result.complete = $false
        $script:Result.decision.outcome = 'RERUN'
        $script:Result.decision.steps = [pscustomobject]@{ RERUN = @('Analyze again'); RELEASE = @('Release') }
        $script:Result.decision.iocs = @{ sender = 'example' }
        $script:CheckRows = @(@{ Id = 'expected'; Yes = @{ Checked = $true }; No = @{ Checked = $false }; Panel = @{} })
        $decSteps = @{}
        $decCheckResult = @{}
        $decChoice.Enabled = $true
        Update-DecisionOutcome
        $script:EffectiveOutcome | Should -Be 'RERUN'
        $decSteps.Text | Should -Match 'Analyze again'
        $decChoice.Enabled | Should -BeFalse
        $decChoice.SelectedItem = 'Release (false positive, submitted to Microsoft)'
        Save-DecisionRecord
        @(Get-Records $Work).Count | Should -Be 0
        $decChoice.SelectedItem = 'Keep quarantined (pending verification)'
        Save-DecisionRecord
        $record = Get-Content (Get-Records $Work).FullName -Raw | ConvertFrom-Json
        $record.final_decision | Should -Be $decChoice.SelectedItem
        $record.iocs.sender | Should -BeNullOrEmpty
    }
    It 'shows verification steps while release checks are unanswered' {
        $script:Result.complete = $true
        $script:Result.decision.outcome = 'RELEASE'
        $script:Result.decision.steps = [pscustomobject]@{ VERIFY = @('Verify sender'); RELEASE = @('Release') }
        $script:CheckRows = @(@{ Id = 'expected'; Yes = @{ Checked = $false }; No = @{ Checked = $false }; Panel = @{} })
        $decSteps = @{}
        $decCheckResult = @{}
        Update-DecisionOutcome
        $decSteps.Text | Should -Match 'Verify sender'
        $decChoice.SelectedIndex | Should -Be 4
    }
    It 'records sender IOCs only on Delete for synthetic case <Case> with configured domains <Configured>' -ForEach @(
        @{Case='0';Configured=$true}, @{Case='0';Configured=$false}, @{Case='d';Configured=$true}
    ) {
        $launcherPath = Join-Path $script:Repo 'src/SecurityReview/app/Launcher.ps1'
        $tokens = $null; $parseErrors = $null
        $launcher = [Management.Automation.Language.Parser]::ParseFile($launcherPath,[ref]$tokens,[ref]$parseErrors)
        foreach ($fn in $launcher.FindAll({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -in 'Get-CopyBlockState','Test-DecisionHasIocs','Format-BlockTime','Format-BlockListText','Get-BlockListText'},$true)) {
            . ([scriptblock]::Create($fn.Extent.Text))
        }
        $ConfigFile = Join-Path $Work 'organization.json'
        $config = if ($Configured) { '{"org_domains":["office.example"]}' } else { '{}' }
        Set-Content -LiteralPath $ConfigFile -Value $config
        $path = Join-Path $Work 'fixture.eml'
        $body = if ($Case -eq '0') { 'Fax https://vendor.invalid/document' } else { 'Meeting minutes' }
        @('From: dispatch@vendor.invalid','To: team@office.example, archive@vendor.invalid',
          'Authentication-Results: dkim=fail; dmarc=fail action=oreject; compauth=fail reason=000',
          'X-Forefront-Antispam-Report: CAT:SPOOF;SCL:9;', '', $body) | Set-Content -LiteralPath $path -Encoding ascii
        & python (Join-Path $script:Repo 'src/SecurityReview/app/inspect_eml.py') --input $path --config $ConfigFile --json-out $script:LastJson --text-out $script:LastText
        $script:Result = Get-Content -LiteralPath $script:LastJson -Raw | ConvertFrom-Json
        $script:Result.decision.outcome | Should -Be 'VERIFY'
        Save-DecisionRecord
        $keep = Get-Content (Get-Records $Work).FullName -Raw | ConvertFrom-Json
        $keep.iocs.sender | Should -BeNullOrEmpty
        $keep.iocs.sender_domain | Should -BeNullOrEmpty
        (Get-CopyBlockState (Test-DecisionHasIocs $keep) $true $true).Enabled | Should -BeFalse
        Get-BlockListText $keep | Should -BeNullOrEmpty
        $decChoice.SelectedItem = 'Delete and block'
        Save-DecisionRecord
        $delete = Get-Records $Work | ForEach-Object { Get-Content $_.FullName -Raw | ConvertFrom-Json } | Where-Object final_decision -eq 'Delete and block'
        if ($Configured) {
            $delete.iocs.sender | Should -Be 'dispatch@vendor.invalid'
            $delete.iocs.sender_domain | Should -Be 'vendor.invalid'
            (Get-CopyBlockState (Test-DecisionHasIocs $delete) $true $true).Enabled | Should -BeTrue
            Get-BlockListText $delete | Should -Match 'dispatch@vendor.invalid'
        } else {
            $delete.iocs | Should -BeNullOrEmpty
            $delete.block_entries_reason | Should -BeExactly 'organization_domains_not_configured'
            $tabs.SelectedTab | Should -Be $tDecision
            $decPanel.LastShown | Should -Be $decRecorded
            $decRecorded.Text | Should -BeExactly 'Decision recorded. No block entries: organization domains are not configured. Set org_domains on the host, then review this message again to get block entries.'
            (Get-CopyBlockState (Test-DecisionHasIocs $delete) $true $true).Enabled | Should -BeFalse
            Get-BlockListText $delete | Should -BeNullOrEmpty
        }
        $script:Result.decision.iocs.sender | Should -BeNullOrEmpty
    }
    It 'requires independent confirmation before recording an authentication-only release' {
        $script:Result.decision.auth_only = $true
        $script:Result.decision.checks = @(@{ id = 'system' })
        $decChoice.SelectedItem = 'Release this confirmed message only'
        $decCheckResult = @{}
        # The record button is visible on every tab, so a refusal has to bring its reason into view.
        $tDecision = 'Decision'
        $tabs = @{ SelectedTab = 'Findings' }
        $shown = [System.Collections.Generic.List[object]]::new()
        $decPanel = [pscustomobject]@{} | Add-Member -MemberType ScriptMethod -Name ScrollControlIntoView -Value { param($c) $shown.Add($c) } -PassThru
        Save-DecisionRecord
        $decCheckResult.Text | Should -Match 'Confirm every verification check'
        $tabs.SelectedTab | Should -Be $tDecision
        $shown.Count | Should -Be 1
        @(Get-Records $Work).Count | Should -Be 0
        $script:CheckRows = @(@{ Id = 'system'; Yes = @{ Checked = $true }; No = @{ Checked = $false } })
        Save-DecisionRecord
        @(Get-Records $Work).Count | Should -Be 1
    }
}

Describe 'Review window: -Screenshot' -Tag 'Screenshot' {
    BeforeAll {
        $script:HavePython = [bool](Get-Command python -ErrorAction SilentlyContinue)
        if ($script:HavePython) {
            Push-Location $script:Repo
            try {
                & python tests/make_samples.py *> $null
                if ($LASTEXITCODE -ne 0) { throw "Could not generate screenshot fixtures (Python exit $LASTEXITCODE)." }
                $script:ResultJson = Join-Path $TestDrive 'r.json'
                $secrets = '{"zip_password":"Sample-Pass-123","attachment_passwords":[]}'
                $secrets | & python -I src/SecurityReview/app/inspect_eml.py --input tests/.samples/exe_in_zip.zip --secrets-stdin --json-out $script:ResultJson *> $null
                if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $script:ResultJson -PathType Leaf)) {
                    throw "Could not create the screenshot analysis report (Python exit $LASTEXITCODE)."
                }
            } finally { Pop-Location }
        }
        $script:ReviewStates = 'empty', 'password', 'analysing', 'result', 'decision-recorded', 'result-findings', 'result-attachments', 'result-explanation'
        function Invoke-ReviewShots([string]$dir) {
            New-Item -ItemType Directory -Force -Path $dir | Out-Null
            $psArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $script:ReviewPath, '-Screenshot', $dir, '-ScreenshotResult', $script:ResultJson)
            $out = & $script:EngineExe @psArgs 2>&1
            [pscustomobject]@{ Exit = $LASTEXITCODE; Output = ($out | Out-String) }
        }
    }
    It 'screenshot mode writes every state' {
        if (-not $script:HavePython) { Set-ItResult -Skipped -Because 'python is not on PATH'; return }
        $dir = Join-Path $TestDrive 'shots-native'
        $r = Invoke-ReviewShots $dir
        $r.Exit | Should -Be 0 -Because $r.Output
        foreach ($s in $script:ReviewStates) { Test-Path -LiteralPath (Join-Path $dir "review-$s.png") | Should -BeTrue -Because $s }
    }
    It 'screenshot mode creates no Incoming folder' {
        if (-not $script:HavePython) { Set-ItResult -Skipped -Because 'python is not on PATH'; return }
        $root = Join-Path $TestDrive 'tool-root'
        New-Item -ItemType Directory -Force -Path $root | Out-Null
        Copy-Item -LiteralPath (Join-Path $script:Repo 'src\SecurityReview\app') -Destination (Join-Path $root 'app') -Recurse
        $out = & $script:EngineExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'app\QuarantineReview.ps1') -Screenshot (Join-Path $TestDrive 'shots-noio') -ScreenshotResult $script:ResultJson 2>&1
        $LASTEXITCODE | Should -Be 0 -Because ($out | Out-String)
        Test-Path -LiteralPath (Join-Path $root 'Incoming') | Should -BeFalse
    }
    It 'screenshot mode writes every state in fallback display mode' {
        if (-not $script:HavePython) { Set-ItResult -Skipped -Because 'python is not on PATH'; return }
        $dir = Join-Path $TestDrive 'shots-fallback'
        $env:QRA_UI_FALLBACK = '1'
        try { $r = Invoke-ReviewShots $dir } finally { Remove-Item Env:\QRA_UI_FALLBACK -ErrorAction SilentlyContinue }
        $r.Exit | Should -Be 0 -Because $r.Output
        foreach ($s in $script:ReviewStates) { Test-Path -LiteralPath (Join-Path $dir "review-$s.png") | Should -BeTrue -Because $s }
    }

    It 'opens the first additional High observation and copies exactly the explanation in the saved report' {
        if (-not $script:HavePython) { Set-ItResult -Skipped -Because 'python is not on PATH'; return }
        $app = Join-Path $TestDrive 'explain-app'
        Copy-Item -LiteralPath (Split-Path -Parent $script:ReviewPath) -Destination $app -Recurse
        $copy = Join-Path $app 'QuarantineReview.ps1'
        $source = [IO.File]::ReadAllText($copy)
        # Substitute the clipboard sink only. The real WinForms button and its click handler still run.
        $source = $source.Replace('[Windows.Forms.Clipboard]::SetText($script:ExplanationCopy)', '$script:CapturedCopy = $script:ExplanationCopy')
        $probe = @'
        if ($tabs.TabCount -ne 7 -or $tBody.Text -ne 'Message body') { throw 'Unexpected result navigation' }
        $shotData.messages[0] | Add-Member -Force NoteProperty body_excerpt ("Current reply." + [char]10 + [char]10 + '> Earlier reply. Literal \u000d.')
        Show-Result $shotData
        $expectedBody = "Current reply.`r`n`r`n> Earlier reply. Literal \u000d."
        if ($bodyText.Text -cne $expectedBody) { throw 'Message body lost paragraphs, quoting or literal escape text' }
        if (-not $bSave.Enabled) { throw 'Full report export is unavailable' }
        $notice = $decPanel.Controls | Where-Object AccessibleName -eq 'Additional high-severity attachment observations'
        $jump = $decPanel.Controls | Where-Object AccessibleName -eq 'Open first high-severity attachment observation'
        if ($notice.Text -ne 'Explain this attachment found 1 high-severity observations that this recommendation does not use yet. Review them before releasing.') { throw 'Unexpected Decision notice' }
        $tabs.SelectedTab = $tDecision
        $checks = $decPanel.Controls | Where-Object Text -eq 'All checks'
        $checks.PerformClick()
        if (-not $checks.Tag.Visible -or -not $checks.Tag.Controls.Count) { throw 'All checks did not expand' }
        $checks.PerformClick()
        $decNote.Text = 'Synthetic reviewer note'
        $jump.PerformClick()
        if ($tLinks.Text -notlike 'URLS*') { throw 'URLS tab missing' }
        if (-not $lvFindings.Visible -or $lvFindings.Groups.Count -lt 1) { throw 'Grouped findings lost during drill-down' }
        $toggle = $explainBody.Controls | Where-Object Text -eq 'Technical details' | Select-Object -First 1
        if (-not $toggle -or $toggle.Tag.Visible) { throw 'Technical details must start collapsed' }
        $toggle.PerformClick()
        if (-not $toggle.Tag.Visible) { throw 'Technical details did not expand' }
        if ($tabs.SelectedTab -ne $tFindings -or -not $script:ExplainOpen) { throw 'Observation button did not open the Evidence panel' }
        if ($script:ExplanationCopy -notmatch '\[High\] LNK_ENCODED_COMMAND') { throw 'Observation evidence missing from the panel' }
        if (-not $script:ExplanationCopy.Contains('Synthetic observation placeholder')) { throw 'Neutral renderer evidence missing from the panel' }
        $bExplainCopy.PerformClick()
        if ($script:CapturedCopy -cne $script:ExplanationCopy) { throw 'Copy changed the shown panel text' }
        [IO.File]::WriteAllText((Join-Path $Screenshot 'copied.txt'), $script:CapturedCopy)
        $explainSelector.SelectedIndex = 1
        $bExplain.PerformClick()
        $quoted = [string]$explainSelector.SelectedItem.Node.explain.identity.name
        if ($quoted.Contains([char]0x202E) -or -not $quoted.Contains('\u202e')) { throw 'Bidi formatting was lost' }
        if (-not $quoted.Contains('https://files.invalid')) { throw 'Filename punctuation changed' }
        if ($quoted.Length -gt 120 -or -not $quoted.EndsWith(([string][char]0x2026 + '"'))) { throw 'Filename cap was lost' }
        if (-not ($explainBody.Controls | Where-Object Text -eq $quoted)) { throw 'Panel did not display the formatted filename' }
        $bExplainClose.PerformClick()
        if ($decNote.Text -ne 'Synthetic reviewer note') { throw 'Decision note lost during navigation' }
        $tabs.SelectedTab = $tAttach
        $tree.SelectedNode = $tree.Nodes[0].Nodes[0]
        if ($tabs.SelectedTab -ne $tAttach -or $explainPanel.Parent -ne $attSplit.Panel2 -or -not $explainPanel.Visible) { throw 'Selecting a file must explain it beside the tree' }
        $bDecision.PerformClick()
        if ($tabs.SelectedTab -ne $tDecision) { throw 'Close did not return to Decision' }
        [void]$form.Close()
        exit 0
'@
        $source = $source.Replace("        Save-ShotImage 'result'", $probe)
        [IO.File]::WriteAllText($copy, $source, [Text.UTF8Encoding]::new($true))
        $fixture = Join-Path $TestDrive 'explain-renderer.zip'
        $json = Join-Path $TestDrive 'explain-renderer.json'
        $report = Join-Path $TestDrive 'explain-renderer.txt'
        $dir = Join-Path $TestDrive 'explain-probe'
        Push-Location $script:Repo
        try {
            & python -B tests/make_samples.py --explain-renderer-input --out $TestDrive
            $LASTEXITCODE | Should -Be 0 -Because 'the renderer input package must be generated successfully'
            & python -B tests/make_samples.py --explain-renderer $fixture --out $TestDrive
            $LASTEXITCODE | Should -Be 0 -Because 'the isolated analyzer must succeed before the neutral evidence is applied'
        } finally { Pop-Location }
        $result = Get-Content -LiteralPath $json -Raw -Encoding UTF8 | ConvertFrom-Json
        $result.container.password_status | Should -Be 'ok'
        $out = & $script:EngineExe -NoProfile -ExecutionPolicy Bypass -File $copy -Screenshot $dir -ScreenshotResult $json 2>&1
        $LASTEXITCODE | Should -Be 0 -Because ($out | Out-String)
        $copied = [IO.File]::ReadAllText((Join-Path $dir 'copied.txt'))
        $saved = [IO.File]::ReadAllText($report)
        $saved.Contains($copied) | Should -BeTrue
    }
}

Describe 'Review window: production analyzer input' {
    It 'sends the package password and one LF without a BOM on <Version>' -ForEach @(
        @{ Version = '5.1'; Program = 'powershell.exe' }
        @{ Version = '7'; Program = 'pwsh.exe' }
    ) {
        $dir = Join-Path $TestDrive "stdin-$Version"
        Push-Location $script:Repo
        try {
            & python -B tests/make_samples.py --explain-renderer-input --out $dir
            $LASTEXITCODE | Should -Be 0
        } finally { Pop-Location }
        Copy-Item -LiteralPath (Join-Path $script:Repo 'src\SecurityReview\app') -Destination (Join-Path $dir 'app') -Recurse
        $copy = Join-Path $dir 'app\QuarantineReview.ps1'
        $probe = @'
    $shotItem.Tag = Join-Path $Screenshot 'explain-renderer.zip'
    $bPackageOK.PerformClick()
    $PythonExe = (Get-Command python -ErrorAction Stop).Source
    $script:LastJson = Join-Path $Screenshot 'result.json'
    $script:LastText = Join-Path $Screenshot 'result.txt'
    $script:ProgressFile = Join-Path $Screenshot 'progress.txt'
    function Invoke-AnalyzerInputProbe {
        $pwdBox.Text = 'Sample-Pass-123'
        $bAnalyze.Enabled = $true
        Start-Analysis
        $runTimer.Stop()
        $child = $script:Run.Proc
        if (-not $child) { throw "Analysis did not start. $($status.Text)" }
        try {
            if (-not $child.WaitForExit(30000)) { $child.Kill(); throw 'Analyzer did not exit' }
            if ($child.ExitCode -ne 0) { throw "Analyzer failed. $($script:Run.Err.Result)" }
            return (Get-Content -LiteralPath $script:LastJson -Raw -Encoding UTF8 | ConvertFrom-Json)
        } finally {
            $child.Dispose()
            $script:Run = $null
            Set-Busy $false
        }
    }
    $originalEncoding = [Console]::InputEncoding
    try {
        [Console]::InputEncoding = [Text.UTF8Encoding]::new($true)
        $analyzed = Invoke-AnalyzerInputProbe
        if ($analyzed.container.password_status -ne 'ok') { throw 'The real analyzer did not accept the package password' }
        if ([Console]::InputEncoding.GetPreamble().Length -ne 3) { throw 'The sender changed the ambient input encoding' }
        $Backend = Join-Path $Screenshot 'observe-stdin.py'
        $observed = Invoke-AnalyzerInputProbe
        if ($observed.has_bom) { throw 'The production sender added a UTF-8 BOM' }
        if (-not $observed.single_lf) { throw 'The production sender did not send exactly one trailing LF' }
    } finally { [Console]::InputEncoding = $originalEncoding }
    [void]$form.Close()
    exit 0
'@
        # The backend substitute observes the wire format without storing or printing the password.
        $observer = @'
import json
import sys
from pathlib import Path

data = sys.stdin.buffer.read()
result = {"has_bom": data.startswith(b"\xef\xbb\xbf"),
          "single_lf": data.count(b"\n") == 1 and data.endswith(b"\n") and not data.endswith(b"\r\n")}
Path(sys.argv[sys.argv.index("--json-out") + 1]).write_text(json.dumps(result), encoding="ascii")
'@
        [IO.File]::WriteAllText((Join-Path $dir 'observe-stdin.py'), $observer)
        $source = [IO.File]::ReadAllText($copy).Replace("    Save-ShotImage 'empty'", $probe)
        [IO.File]::WriteAllText($copy, $source, [Text.UTF8Encoding]::new($true))
        $probeOutput = & $Program -NoProfile -ExecutionPolicy Bypass -File $copy -Screenshot $dir 2>&1
        $LASTEXITCODE | Should -Be 0 -Because ($probeOutput | Out-String)
    }
}

Describe 'Review window: Inbox queue chooser' {
    It 'offers Browse only until there is a valid queue, then keeps the queue' {
        $root = Join-Path $TestDrive 'queue-chooser'
        [void][IO.Directory]::CreateDirectory($root)
        Copy-Item -LiteralPath (Split-Path -Parent $script:ReviewPath) -Destination (Join-Path $root 'app') -Recurse
        $copy = Join-Path $root 'app/QuarantineReview.ps1'
        $probe = @(
            '    $InSandbox = $true'
            '    $EnvStatus.Export = $false'
            '    $Incoming = Join-Path $Screenshot "Incoming"'
            '    [void][IO.Directory]::CreateDirectory($Incoming)'
            '    $QueuePath = Join-Path $Screenshot "queue.json"'
            '    [IO.File]::WriteAllText($QueuePath, "{}")'
            '    Refresh-Files $null'
            '    Update-LeftLayout'
            '    if (-not $bBrowse.Visible) { throw "Browse is hidden in the fallback chooser." }'
            '    Write-QraQueueFile $QueuePath @()'
            '    Refresh-Files $null'
            '    Update-LeftLayout'
            '    if ($bBrowse.Visible) { throw "Browse is visible with a valid empty queue." }'
            '    if ($hint1.Text -ne "No queued files left.") { throw "The visible picker hint does not explain the empty queue." }'
            '    [IO.File]::WriteAllText($QueuePath, "{}")'
            '    Refresh-Files $null'
            '    Update-LeftLayout'
            '    if ($bBrowse.Visible) { throw "Browse returned after one unreadable queue." }'
            '    $form.MinimumSize = [Drawing.Size]::new(1370,888)'
            '    $workArea = [Drawing.Rectangle]::new(0,0,1366,728)'
            '    Use-ReviewWorkArea $form $workArea'
            '    if (-not $workArea.Contains($form.Bounds)) { throw "Review window exceeds the work area." }'
            '    $form.Dispose()'
            '    exit 0'
        ) -join [Environment]::NewLine
        $source = [IO.File]::ReadAllText($copy).Replace("    Save-ShotImage 'empty'", $probe)
        [IO.File]::WriteAllText($copy, $source, [Text.UTF8Encoding]::new($true))
        $output = & $script:EngineExe -NoProfile -ExecutionPolicy Bypass -File $copy -InboxQueue -Screenshot $root 2>&1
        $LASTEXITCODE | Should -Be 0 -Because ($output | Out-String)
    }
}

Describe 'Review window: step 2 Continue button (child Windows PowerShell 5.1)' {
    BeforeAll {
        $root = Join-Path $TestDrive 'cont-root'
        New-Item -ItemType Directory -Force -Path $root | Out-Null
        Copy-Item -LiteralPath (Join-Path $script:Repo 'src\SecurityReview\app') -Destination (Join-Path $root 'app') -Recurse
        $script:ContScript = Join-Path $root 'app\QuarantineReview.ps1'
        $text = [IO.File]::ReadAllText($script:ContScript)
        $probe = @'
$form.ShowInTaskbar = $false; $form.Opacity = 0; $form.StartPosition = 'Manual'; $form.Location = New-Object System.Drawing.Point(-32000, -32000)
$form.Show(); [System.Windows.Forms.Application]::DoEvents()
$script:AnalysisCalls = 0
$envProblems = @()   # outside a Sandbox the window disables Analyze; the probe needs it live
function Get-ActiveLeaf { $ac = $form.ActiveControl; while ($ac -is [System.Windows.Forms.ContainerControl] -and $ac.ActiveControl) { $ac = $ac.ActiveControl }; $ac }
function Start-Analysis { $script:AnalysisCalls++ }   # a probe: the real one would start the analyzer
$Incoming = Join-Path $PSScriptRoot 'synthetic-incoming'
[void][IO.Directory]::CreateDirectory($Incoming)
[IO.File]::WriteAllText((Join-Path $Incoming 'probe.zip'), 'Synthetic')
Refresh-Files $null
$o = [ordered]@{}
$o.HighlightStep = $script:Expanded
[IO.File]::WriteAllText((Join-Path $Incoming 'another.zip'), 'Synthetic')
$bRefresh.PerformClick()
$o.RefreshedCount = $fileList.Items.Count
$o.RefreshStep = $script:Expanded
$o.RefreshName = $fileList.SelectedItems[0].Text
$fileList.Items[1].Selected = $true
[System.Windows.Forms.Control].GetMethod('OnDoubleClick', [Reflection.BindingFlags]'NonPublic,Instance').Invoke($fileList, @([EventArgs]::Empty))
Open-ReviewStep 2
$o.DoubleClickStep = $script:Expanded
if ($bPackageOK) { $bPackageOK.PerformClick() }
$pwdBox.Clear(); Update-ReviewStepper; [System.Windows.Forms.Application]::DoEvents()
$o.EmptyEnabled = $bContinue.Enabled
$o.EmptyText = $bContinue.Text
$o.EmptyCurrent = $script:StepState.Current
$pwdBox.Text = 'probe-secret'
$o.TypedEnabled = $bContinue.Enabled
$o.TypedExpanded = $script:Expanded
$o.TypedCurrent = $script:StepState.Current
$bContinue.PerformClick(); [System.Windows.Forms.Application]::DoEvents()
$o.ClickExpanded = $script:Expanded
$o.ClickCurrent = $script:StepState.Current
$o.ClickStep3State = [string]$script:StepState.Steps[2].State
$o.ClickStep2State = [string]$script:StepState.Steps[1].State
$o.ClickStep2Text = [string]$script:StepState.Steps[1].Summary
$o.ClickActiveIsAnalyze = [bool]((Get-ActiveLeaf) -eq $bAnalyze)
$o.ClickAnalyzeVisible = $bAnalyze.Visible
$o.ClickCalls = $script:AnalysisCalls
$o.PwdKept = ($pwdBox.Text -eq 'probe-secret')
# back to step 2, then Enter in the box does the same as Continue
Open-ReviewStep 2; [void]$pwdBox.Focus(); [System.Windows.Forms.Application]::DoEvents()
$o.ReopenedExpanded = $script:Expanded
$ke = [System.Windows.Forms.KeyEventArgs]::new([System.Windows.Forms.Keys]::Enter)
[System.Windows.Forms.Control].GetMethod('OnKeyDown', [Reflection.BindingFlags]'NonPublic,Instance').Invoke($pwdBox, @($ke))
[System.Windows.Forms.Application]::DoEvents()
$o.EnterExpanded = $script:Expanded
$o.EnterCurrent = $script:StepState.Current
$o.EnterActiveIsAnalyze = [bool]((Get-ActiveLeaf) -eq $bAnalyze)
$o.EnterSuppressed = $ke.SuppressKeyPress
$o.EnterCalls = $script:AnalysisCalls
# the Analyze button keeps its role
$bAnalyze.PerformClick()
$o.AnalyzeCalls = $script:AnalysisCalls
# an empty box: Continue is off again and Enter does nothing
$pwdBox.Clear(); Open-ReviewStep 2; [void]$pwdBox.Focus()
$o.ClearedEnabled = $bContinue.Enabled
$ke2 = [System.Windows.Forms.KeyEventArgs]::new([System.Windows.Forms.Keys]::Enter)
[System.Windows.Forms.Control].GetMethod('OnKeyDown', [Reflection.BindingFlags]'NonPublic,Instance').Invoke($pwdBox, @($ke2))
$o.EmptyEnterExpanded = $script:Expanded
# tab order and neighbours
$o.TabPwd = $pwdBox.TabIndex; $o.TabShow = $showPwd.TabIndex; $o.TabContinue = $bContinue.TabIndex; $o.TabAtt = $attPwd.TabIndex
Open-ReviewStep 2; [System.Windows.Forms.Application]::DoEvents()
$o.ContinueBelowPwd = ($bContinue.Top -gt $pwdBox.Bottom)
$o.ContinueAboveAtt = ($bContinue.Bottom -lt $attLbl.Top)
$o.ContinueVisible = $bContinue.Visible
$o.AccessName = $bContinue.AccessibleName
# a refused password, then a new one: Continue and Enter must both reach Analyze again
$script:Result = [pscustomobject]@{ container = [pscustomobject]@{ password_status = 'wrong' } }
$script:PwdUsed = $true; $pwdBox.Clear(); Update-ReviewStepper; [System.Windows.Forms.Application]::DoEvents()
$o.RefusedCurrent = $script:StepState.Current
$pwdBox.Text = 'probe-retry'
$bContinue.PerformClick(); [System.Windows.Forms.Application]::DoEvents()
$o.RetryClickExpanded = $script:Expanded
$o.RetryClickAnalyzeVisible = $bAnalyze.Visible
$o.RetryClickActiveIsAnalyze = [bool]((Get-ActiveLeaf) -eq $bAnalyze)
Open-ReviewStep 2; [void]$pwdBox.Focus(); [System.Windows.Forms.Application]::DoEvents()
$ke3 = [System.Windows.Forms.KeyEventArgs]::new([System.Windows.Forms.Keys]::Enter)
[System.Windows.Forms.Control].GetMethod('OnKeyDown', [Reflection.BindingFlags]'NonPublic,Instance').Invoke($pwdBox, @($ke3))
[System.Windows.Forms.Application]::DoEvents()
$o.RetryEnterExpanded = $script:Expanded
$script:Result = $null
($o | ConvertTo-Json -Compress)
$form.Dispose(); exit 0
'@
        $idx = $text.LastIndexOf('[void]$form.ShowDialog()')
        $idx | Should -BeGreaterThan 0
        [IO.File]::WriteAllText($script:ContScript, ($text.Substring(0, $idx) + $probe), (New-Object Text.UTF8Encoding($true)))
        $prevOverride = $env:QRA_USE_PS51
        if ($PSVersionTable.PSVersion.Major -eq 5) { $env:QRA_USE_PS51 = '1' }
        try {
            $out = @(& $script:EngineExe -NoProfile -STA -ExecutionPolicy Bypass -File $script:ContScript 2>&1 | ForEach-Object { "$_" })
        } finally {
            if ($null -eq $prevOverride) { Remove-Item Env:\QRA_USE_PS51 -ErrorAction SilentlyContinue } else { $env:QRA_USE_PS51 = $prevOverride }
        }
        $script:ContOut = $out -join "`n"
        $json = @($out | Where-Object { $_ -like '{*' }) | Select-Object -Last 1
        if ($json) { $script:ContR = $json | ConvertFrom-Json }
    }
    It 'runs the probe' {
        $script:ContR | Should -Not -BeNullOrEmpty -Because $script:ContOut
    }
    It 'requires OK before opening the password step' {
        $script:ContR.HighlightStep | Should -Be 1
        $script:ContR.RefreshStep | Should -Be 1
        $script:ContR.RefreshedCount | Should -Be 2
        $script:ContR.RefreshName | Should -Be 'probe.zip'
        $script:ContR.DoubleClickStep | Should -Be 1
        $script:ContR.EmptyCurrent | Should -Be 2
    }
    It 'disables Continue while the box is empty and enables it once text is entered' {
        $script:ContR.EmptyText | Should -Be 'Continue'
        $script:ContR.EmptyEnabled | Should -BeFalse -Because $script:ContOut
        $script:ContR.TypedEnabled | Should -BeTrue -Because $script:ContOut
        $script:ContR.TypedExpanded | Should -Be 2   # still on step 2 while typing
        $script:ContR.ClearedEnabled | Should -BeFalse
    }
    It 'Continue moves the stepper to Analyze and focuses the Analyze button without analyzing' {
        $script:ContR.ClickExpanded | Should -Be 3 -Because $script:ContOut
        $script:ContR.ClickCurrent | Should -Be 3
        $script:ContR.ClickStep2State | Should -Be 'Neutral' -Because 'nothing proved this password'
        $script:ContR.ClickStep2Text | Should -Be 'Checked during analysis'
        $script:ContR.ClickStep3State | Should -Be 'Current'
        $script:ContR.ClickAnalyzeVisible | Should -BeTrue
        $script:ContR.ClickActiveIsAnalyze | Should -BeTrue -Because $script:ContOut
        $script:ContR.ClickCalls | Should -Be 0
        $script:ContR.PwdKept | Should -BeTrue
    }
    It 'Enter in the password box does the same as Continue; only the Analyze button analyzes' {
        $script:ContR.ReopenedExpanded | Should -Be 2
        $script:ContR.EnterExpanded | Should -Be 3
        $script:ContR.EnterCurrent | Should -Be 3
        $script:ContR.EnterActiveIsAnalyze | Should -BeTrue -Because $script:ContOut
        $script:ContR.EnterSuppressed | Should -BeTrue
        $script:ContR.EnterCalls | Should -Be 0
        $script:ContR.AnalyzeCalls | Should -Be 1
        $script:ContR.EmptyEnterExpanded | Should -Be 2   # Enter with an empty box does nothing
    }
    It 'after a refused password, a new one plus Continue or Enter reaches Analyze' {
        $script:ContR.RefusedCurrent | Should -Be 2 -Because $script:ContOut
        $script:ContR.RetryClickExpanded | Should -Be 3 -Because $script:ContOut
        $script:ContR.RetryClickAnalyzeVisible | Should -BeTrue
        $script:ContR.RetryClickActiveIsAnalyze | Should -BeTrue -Because $script:ContOut
        $script:ContR.RetryEnterExpanded | Should -Be 3 -Because $script:ContOut
    }
    It 'keeps the tab order password box, Show, Continue and places Continue under the box and above the attachment passwords' {
        $script:ContR.TabPwd | Should -BeLessThan $script:ContR.TabShow
        $script:ContR.TabShow | Should -BeLessThan $script:ContR.TabContinue
        $script:ContR.TabContinue | Should -BeLessThan $script:ContR.TabAtt
        $script:ContR.ContinueVisible | Should -BeTrue
        $script:ContR.ContinueBelowPwd | Should -BeTrue
        $script:ContR.ContinueAboveAtt | Should -BeTrue
        $script:ContR.AccessName | Should -Be 'Continue'
    }
    It 'no longer starts the analysis from Enter in the box and has no stale hint wording' {
        $t = [IO.File]::ReadAllText($script:ReviewPath)
        $t.Contains("if (`$e.KeyCode -eq 'Enter') { `$e.SuppressKeyPress = `$true; Start-Analysis }") | Should -BeFalse
        $t.Contains('press Enter.') | Should -BeFalse
        $t.Contains('Enter the download password and click Analyze.') | Should -BeFalse
        $t.Contains('Enter the download password, then click Continue.') | Should -BeTrue
    }
}

Describe 'Review window: Attachments split' {
    It 'gives the details pane a usable width once the Attachments tab is shown, keeps 45 % and respects a dragged splitter (child process)' {
        # Runs the real script with its final ShowDialog replaced by a probe, so the real tab and size events are exercised.
        $root = Join-Path $TestDrive 'att-root'
        New-Item -ItemType Directory -Force -Path $root | Out-Null
        Copy-Item -LiteralPath (Join-Path $script:Repo 'src\SecurityReview\app') -Destination (Join-Path $root 'app') -Recurse
        $script = Join-Path $root 'app\QuarantineReview.ps1'
        $text = [IO.File]::ReadAllText($script)
        $probe = @'
$form.ShowInTaskbar = $false; $form.Opacity = 0; $form.StartPosition = 'Manual'; $form.Location = New-Object System.Drawing.Point(-32000, -32000)
$form.Show(); [System.Windows.Forms.Application]::DoEvents()
$resultsStage.Visible = $false; $tabs.Visible = $true
$tabs.SelectedTab = $tAttach; [System.Windows.Forms.Application]::DoEvents()
'p2=' + $attSplit.Panel2.Width
'width=' + $attSplit.Width
'dist=' + $attSplit.SplitterDistance
'min2=' + (S 280)
'min1=' + (S 200)
'minsizes=' + $attSplit.Panel1MinSize + '/' + $attSplit.Panel2MinSize
# Drag to a position the minimum pane widths allow on any screen (CI runners have small screens), away from the 45 % point.
$lo = $attSplit.Panel1MinSize; $hi = $attSplit.Width - $attSplit.Panel2MinSize - $attSplit.SplitterWidth
$target = $(if (($attSplit.SplitterDistance - $lo) -gt 10) { $lo } else { $hi })
$attSplit.SplitterDistance = $target; $script:AttSplitMoved = $true
Set-AttachmentSplit
'afterdrag=' + $attSplit.SplitterDistance + '/' + $target
$form.Dispose(); exit 0
'@
        $idx = $text.LastIndexOf('[void]$form.ShowDialog()')
        $idx | Should -BeGreaterThan 0
        [IO.File]::WriteAllText($script, ($text.Substring(0, $idx) + $probe), (New-Object Text.UTF8Encoding($true)))
        $prevOverride = $env:QRA_USE_PS51
        if ($PSVersionTable.PSVersion.Major -eq 5) { $env:QRA_USE_PS51 = '1' }
        try {
            $out = @(& $script:EngineExe -NoProfile -STA -ExecutionPolicy Bypass -File $script 2>&1 | ForEach-Object { "$_" })
        } finally {
            if ($null -eq $prevOverride) { Remove-Item Env:\QRA_USE_PS51 -ErrorAction SilentlyContinue } else { $env:QRA_USE_PS51 = $prevOverride }
        }
        $all = $out -join "`n"
        function Get-Probe([string]$key) { [int](($out | Where-Object { $_ -like "$key=*" } | Select-Object -First 1) -replace '^[^=]+=', '') }
        $w = Get-Probe 'width'; $d = Get-Probe 'dist'
        $w | Should -BeGreaterThan 0 -Because $all
        (Get-Probe 'p2') | Should -BeGreaterOrEqual (Get-Probe 'min2') -Because $all
        $d | Should -BeGreaterThan ([int]($w * 0.45) - 8) -Because $all
        $d | Should -BeLessThan ([int]($w * 0.45) + 8) -Because $all
        ($out | Where-Object { $_ -like 'minsizes=*' }) | Should -Be ('minsizes=' + (Get-Probe 'min1') + '/' + (Get-Probe 'min2')) -Because $all
        ($out | Where-Object { $_ -like 'afterdrag=*' }) | Should -Match '^afterdrag=(\d+)/\1$' -Because 'a splitter the user moved is not reset'
    }
    It 'applies the split from the tab and size events, not only from Shown' {
        $t = [IO.File]::ReadAllText($script:ReviewPath)
        $t.Contains('$attSplit.Add_SizeChanged({ Set-AttachmentSplit })') | Should -BeTrue
        $t.Contains('$tabs.Add_SelectedIndexChanged({ if ($tabs.SelectedTab -eq $tAttach) { Set-AttachmentSplit } })') | Should -BeTrue
        $t.Contains('$attSplit.Add_SplitterMoving(') | Should -BeTrue
    }
}

Describe 'Review window: record panel pinned in the left pane (child process)' {
    BeforeAll {
        $root = Join-Path $TestDrive 'rec-root'
        New-Item -ItemType Directory -Force -Path $root | Out-Null
        Copy-Item -LiteralPath (Join-Path $script:Repo 'src\SecurityReview\app') -Destination (Join-Path $root 'app') -Recurse
        $file = Join-Path $root 'app\QuarantineReview.ps1'
        $text = [IO.File]::ReadAllText($file)
        $probe = @'
$form.ShowInTaskbar = $false; $form.Opacity = 0; $form.StartPosition = 'Manual'; $form.Location = New-Object System.Drawing.Point(-32000, -32000)
$form.Size = $form.MinimumSize
$form.Show(); [System.Windows.Forms.Application]::DoEvents()
$o = [ordered]@{}
$o.InLeftPane = ($decRecordPanel.Parent -eq $split.Panel1)
$o.VisibleBefore = $decRecordPanel.Visible
$script:Result = [pscustomobject]@{ complete = $true; decision = [pscustomobject]@{ outcome = 'VERIFY'; color = 'amber'; title = 'Verify'; summary = 'Check first'; steps = [pscustomobject]@{ VERIFY = @('Verify sender') } } }
Show-Decision $script:Result
Set-ResultsMode 'Result'
[System.Windows.Forms.Application]::DoEvents()
$o.VisibleAfter = $decRecordPanel.Visible
$o.BottomInside = ($decRecordPanel.Bottom -le $split.Panel1.ClientSize.Height)
$o.StepsAbove = ($leftCard.Bottom -le $decRecordPanel.Top)
$o.Outside = @($decRecordPanel.Controls | Where-Object { $_.Left -lt 0 -or $_.Top -lt 0 -or $_.Right -gt $decRecordPanel.ClientSize.Width -or $_.Bottom -gt $decRecordPanel.ClientSize.Height } | ForEach-Object { $_.GetType().Name + ':' + $_.Text }) -join ','
$tabs.SelectedTab = $tFindings; [System.Windows.Forms.Application]::DoEvents()
$o.VisibleOnOtherTab = $decRecordPanel.Visible
Clear-Results; [System.Windows.Forms.Application]::DoEvents()
$o.VisibleCleared = $decRecordPanel.Visible
($o | ConvertTo-Json -Compress)
$form.Dispose(); exit 0
'@
        $idx = $text.LastIndexOf('[void]$form.ShowDialog()')
        [IO.File]::WriteAllText($file, ($text.Substring(0, $idx) + $probe), (New-Object Text.UTF8Encoding($true)))
        $prevOverride = $env:QRA_USE_PS51
        if ($PSVersionTable.PSVersion.Major -eq 5) { $env:QRA_USE_PS51 = '1' }
        try {
            $out = @(& $script:EngineExe -NoProfile -STA -ExecutionPolicy Bypass -File $file 2>&1 | ForEach-Object { "$_" })
        } finally {
            if ($null -eq $prevOverride) { Remove-Item Env:\QRA_USE_PS51 -ErrorAction SilentlyContinue } else { $env:QRA_USE_PS51 = $prevOverride }
        }
        $script:RecOut = $out -join "`n"
        $json = @($out | Where-Object { $_ -like '{*' }) | Select-Object -Last 1
        if ($json) { $script:RecR = $json | ConvertFrom-Json }
    }
    It 'sits in the left pane, under the steps, fully on screen at the minimum window size' {
        $script:RecR.InLeftPane | Should -BeTrue -Because $script:RecOut
        $script:RecR.BottomInside | Should -BeTrue -Because $script:RecOut
        $script:RecR.StepsAbove | Should -BeTrue -Because $script:RecOut
        $script:RecR.Outside | Should -BeNullOrEmpty -Because $script:RecOut
    }
    It 'shows only while there is a result, whichever tab is open' {
        $script:RecR.VisibleBefore | Should -BeFalse -Because $script:RecOut
        $script:RecR.VisibleAfter | Should -BeTrue -Because $script:RecOut
        $script:RecR.VisibleOnOtherTab | Should -BeTrue -Because $script:RecOut
        $script:RecR.VisibleCleared | Should -BeFalse -Because $script:RecOut
    }
}

Describe 'Review window: icon and taskbar identity' {
    It 'applies the chrome with the Review app id (not in -Screenshot)' {
        $t = [IO.File]::ReadAllText($script:ReviewPath)
        $t.Contains("Set-QraWindowChrome `$form -AppId 'QuarantineReviewAssistant.Review' -NoAppId:([bool]`$Screenshot)") | Should -BeTrue
    }
}

Describe 'Review window: GDI text rendering for standard controls' {
    It 'switches labels and buttons to GDI text before the first control exists' {
        $t = [IO.File]::ReadAllText($script:ReviewPath)
        $call = $t.IndexOf('SetCompatibleTextRenderingDefault($false)')
        $call | Should -BeGreaterThan 0
        $call | Should -BeLessThan $t.IndexOf('New-Object System.Windows.Forms.') -Because 'it is only allowed before the first control exists'
        $call | Should -BeGreaterThan $t.IndexOf('Add-Type -AssemblyName System.Windows.Forms')
    }
}

Describe 'Review window: Decision tab scroll reachability (child process)' {
    BeforeAll {
        $script:DecHavePython = [bool](Get-Command python -ErrorAction SilentlyContinue)
        $script:DecScrollRows = @()
        $script:DecScrollOut = ''
        if ($script:DecHavePython) {
            $sampleDir = Join-Path $TestDrive 'dec-scroll-samples'
            New-Item -ItemType Directory -Force -Path $sampleDir | Out-Null
            Push-Location $script:Repo
            try {
                & python tests/make_samples.py *> $null
                if ($LASTEXITCODE -ne 0) { throw "Could not generate Decision scroll fixtures (Python exit $LASTEXITCODE)." }
                $secrets = '{"zip_password":"Sample-Pass-123","attachment_passwords":[]}'
                foreach ($name in 'benign_plain', 'exe_in_zip') {
                    $outJson = Join-Path $sampleDir "$name.json"
                    $secrets | & python -I src/SecurityReview/app/inspect_eml.py --input "tests/.samples/$name.zip" --secrets-stdin --json-out $outJson *> $null
                    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $outJson -PathType Leaf)) {
                        throw "Could not create Decision scroll report for $name (Python exit $LASTEXITCODE)."
                    }
                }
            } finally { Pop-Location }

            $root = Join-Path $TestDrive 'dec-scroll-root'
            New-Item -ItemType Directory -Force -Path $root | Out-Null
            Copy-Item -LiteralPath (Join-Path $script:Repo 'src\SecurityReview\app') -Destination (Join-Path $root 'app') -Recurse
            $file = Join-Path $root 'app\QuarantineReview.ps1'
            $text = [IO.File]::ReadAllText($file)
            $probe = @'
function Find-RightOverflows($parent) {
    $hits = New-Object System.Collections.Generic.List[string]
    $pw = $parent.ClientSize.Width
    foreach ($c in $parent.Controls) {
        if (-not $c.Visible) { continue }
        if ($c.Right -gt $pw) {
            $t = ([string]$c.Text -replace '\r?\n', ' ')
            if ($t.Length -gt 24) { $t = $t.Substring(0, 24) }
            [void]$hits.Add("$($parent.GetType().Name)($pw)->$($c.GetType().Name)(L=$($c.Left),W=$($c.Width),R=$($c.Right),T=$t)")
        }
        if ($c.Controls.Count -gt 0) {
            foreach ($sub in (Find-RightOverflows $c)) { [void]$hits.Add($sub) }
        }
    }
    return $hits.ToArray()
}
$warnBar.Visible = $false
$form.ShowInTaskbar = $false; $form.Opacity = 0; $form.StartPosition = 'Manual'; $form.Location = New-Object System.Drawing.Point(-32000, -32000)
$form.MinimumSize = New-Object System.Drawing.Size(600, 400)
$form.Show(); [System.Windows.Forms.Application]::DoEvents()
$rows = @()
foreach ($sz in @(@(1366, 768), @(1024, 768))) {
    $form.Size = New-Object System.Drawing.Size($sz[0], $sz[1])
    [System.Windows.Forms.Application]::DoEvents()
    foreach ($sp in @('benign_plain.json', 'exe_in_zip.json')) {
        $r = Get-Content -LiteralPath (Join-Path $env:QRA_DEC_SAMPLES $sp) -Raw | ConvertFrom-Json
        $script:Result = $r
        Show-Decision $r
        Set-ResultsMode 'Result'
        $tabs.SelectedTab = $tDecision
        [System.Windows.Forms.Application]::DoEvents()
        $initY = $decPanel.VerticalScroll.Value
        $decPanel.AutoScrollPosition = New-Object System.Drawing.Point(0, 99999)
        [System.Windows.Forms.Application]::DoEvents()
        $disc = @($decPanel.Controls | Where-Object { $_.Text -like 'Confidence reflects*' })[0]
        $ovs = @(Find-RightOverflows $decPanel)
        $rows += [pscustomobject]@{
            Win         = "$($sz[0])x$($sz[1])"
            Sample      = $sp
            InitScrollY = $initY
            DiscFound   = [bool]$disc
            DiscRight   = if ($disc) { $disc.Right } else { -1 }
            DiscBottom  = if ($disc) { $disc.Bottom } else { -1 }
            ClientW     = $decPanel.ClientSize.Width
            ClientH     = $decPanel.ClientSize.Height
            HScroll     = [bool]$decPanel.HorizontalScroll.Visible
            Overflows   = $ovs
        }
    }
}
($rows | ConvertTo-Json -Compress -Depth 4)
$form.Dispose(); exit 0
'@
            $idx = $text.LastIndexOf('[void]$form.ShowDialog()')
            [IO.File]::WriteAllText($file, ($text.Substring(0, $idx) + $probe), (New-Object Text.UTF8Encoding($true)))
            $prevSamples = $env:QRA_DEC_SAMPLES
            $prevOverride = $env:QRA_USE_PS51
            $env:QRA_DEC_SAMPLES = $sampleDir
            if ($PSVersionTable.PSVersion.Major -eq 5) { $env:QRA_USE_PS51 = '1' }
            try {
                foreach ($dpi in @(96, 120, 144)) {
                    $psi = New-Object System.Diagnostics.ProcessStartInfo
                    $psi.FileName = $script:EngineExe
                    $psi.Arguments = ('-NoProfile -STA -ExecutionPolicy Bypass -File "{0}" -ScreenshotDpi {1}' -f $file, $dpi)
                    $psi.UseShellExecute = $false
                    $psi.CreateNoWindow = $true
                    $psi.RedirectStandardOutput = $true
                    $psi.RedirectStandardError = $true
                    $proc = [System.Diagnostics.Process]::Start($psi)
                    try {
                        $stdout = $proc.StandardOutput.ReadToEnd()
                        $stderr = $proc.StandardError.ReadToEnd()
                        $proc.WaitForExit()
                    } finally { $proc.Dispose() }
                    $out = @($stdout -split '\r?\n')
                    $script:DecScrollOut += "DPI $dpi`: $stdout`n$stderr`n"
                    $json = @($out | Where-Object { $_ -match '^[\[{]' }) | Select-Object -Last 1
                    if ($json) {
                        $parsed = $json | ConvertFrom-Json
                        foreach ($row in $parsed) {
                            $script:DecScrollRows += [pscustomobject]@{
                                Dpi         = $dpi
                                Win         = [string]$row.Win
                                Sample      = [string]$row.Sample
                                InitScrollY = [int]$row.InitScrollY
                                DiscFound   = [bool]$row.DiscFound
                                DiscRight   = [int]$row.DiscRight
                                DiscBottom  = [int]$row.DiscBottom
                                ClientW     = [int]$row.ClientW
                                ClientH     = [int]$row.ClientH
                                HScroll     = [bool]$row.HScroll
                                Overflows   = @($row.Overflows | Where-Object { $_ })
                            }
                        }
                    }
                }
            } finally {
                if ($null -eq $prevSamples) { Remove-Item Env:\QRA_DEC_SAMPLES -ErrorAction SilentlyContinue } else { $env:QRA_DEC_SAMPLES = $prevSamples }
                if ($null -eq $prevOverride) { Remove-Item Env:\QRA_USE_PS51 -ErrorAction SilentlyContinue } else { $env:QRA_USE_PS51 = $prevOverride }
            }
        }
    }

    It 'starts scrolled to the top and scrolls all the way past the disclaimer without horizontal overflow at 96, 120 and 144 DPI' {
        if (-not $script:DecHavePython) { Set-ItResult -Skipped -Because 'python is not on PATH'; return }
        $script:DecScrollRows.Count | Should -Be 12 -Because $script:DecScrollOut
        foreach ($row in $script:DecScrollRows) {
            $ctx = "$($row.Sample) @ $($row.Win) $($row.Dpi) DPI"
            $row.InitScrollY | Should -Be 0 -Because "$ctx should start at the top"
            $row.DiscFound | Should -BeTrue -Because "$ctx disclaimer label must exist"
            $row.DiscRight | Should -BeLessOrEqual $row.ClientW -Because "$ctx disclaimer right ($($row.DiscRight)) must fit inside ClientSize.Width ($($row.ClientW))"
            if ($row.ClientH -gt 0) {
                $row.DiscBottom | Should -BeGreaterThan 0 -Because "$ctx disclaimer bottom must be positive when ClientSize.Height ($($row.ClientH)) > 0"
            }
            $row.DiscBottom | Should -BeLessOrEqual $row.ClientH -Because "$ctx disclaimer bottom ($($row.DiscBottom)) must fit inside ClientSize.Height ($($row.ClientH))"
            $row.HScroll | Should -BeFalse -Because "$ctx must not show a horizontal scrollbar"
            $row.Overflows.Count | Should -Be 0 -Because "$ctx nested right-edge overflows: $($row.Overflows -join '; ')"
        }
    }
}
