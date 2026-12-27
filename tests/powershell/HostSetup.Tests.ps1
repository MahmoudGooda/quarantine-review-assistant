BeforeAll {
    . (Join-Path (Split-Path (Split-Path $PSScriptRoot)) 'src/SecurityReview/app/InboxWindow.ps1') -NoAutoStart
}
Describe 'Host setup' {
    It 'loads safe defaults and saves only the two durable booleans' {
        $path = Join-Path $TestDrive 'State/settings.json'
        (Read-QraHostSettings $path).save_reports | Should -BeTrue
        Write-QraHostSettings $path $false $true
        $r = Read-QraHostSettings $path
        $r.protected_client | Should -BeTrue
        $r.save_reports | Should -BeFalse
        (Get-Content $path -Raw) | Should -Not -Match 'compat'
        foreach ($bad in '{','{"version":1,"save_reports":"false","protected_client":"true"}') {
            Set-Content $path $bad
            (Read-QraHostSettings $path).protected_client | Should -BeFalse
            (Read-QraHostSettings $path).save_reports | Should -BeTrue
        }
    }
    It 'says that only the Sandbox uses 5.1 with the Store version' {
        $ctx = Initialize-InboxWindow $TestDrive $TestDrive $TestDrive -NoAutoStart
        try {
            Show-InboxSetup $ctx
            Sync-InboxReadiness $ctx @((New-Check 'psengine' 'PowerShell' 'WARN' 'Store' 'How?'))
            $ctx.Setup.Rows[0].Status.Text | Should -Be '! Store version. Sandbox uses 5.1.'
        } finally { Close-InboxContext $ctx; $ctx.Form.Dispose() }
    }
    It 'leaves sign-in and decided rows usable when setup blocks analysis' {
        $row = @{Key='local:a';IsLocal=$true;Status='Decided';Decision='Release'}
        (Get-QraInboxViewState -SetupBlocking $true -Rows @($row) -SelectedKeys @('local:a')).PrimaryAction | Should -Be 'Open Defender quarantine'
        (Get-QraInboxViewState -SetupBlocking $true -SignedIn $false -ModuleInstalled $true).PrimaryAction | Should -Be 'Sign in'
        $row.Status = 'Not reviewed'
        (Get-QraInboxViewState -SetupBlocking $true -Rows @($row) -SelectedKeys @('local:a')).PrimaryAction | Should -Be 'Open setup'
    }
    It 'opens automatically only on blocking checks and never persists compatibility' {
        $ctx = Initialize-InboxWindow $TestDrive $TestDrive $TestDrive -NoAutoStart
        try {
            $ctx.Form.ShowInTaskbar = $false
            $ctx.Form.StartPosition = 'Manual'
            $ctx.Form.Location = [Drawing.Point]::new(-32000,-32000)
            $ctx.Form.Show()
            Sync-InboxReadiness $ctx @((New-Check 'psengine' 'PowerShell' 'WARN' 'Store' 'How?')) -Automatic
            $ctx.SetupVisible | Should -BeFalse
            Sync-InboxReadiness $ctx @((New-Check 'python' 'Python' 'FAIL' 'Missing' 'Download' $true)) -Automatic
            $ctx.SetupVisible | Should -BeTrue
            Sync-InboxDetail $ctx
            $ctx.Ctl.EmptyCard.Visible | Should -BeFalse
            $ctx.Ctl.BtnMore.Visible | Should -BeFalse
            $ctx.Setup.Rows[0].Action.Text | Should -Be Download
            $ctx.Setup.Rows[0].Action.Visible | Should -BeTrue
            $ctx.Setup.Protected.Checked = $true
            $ctx.Setup.Compat.Checked = $true
            $ctx.Setup.Protected.Checked | Should -BeFalse
            $ctx.Setup.Protected.Enabled | Should -BeFalse
            (Get-Content (Join-Path $TestDrive 'settings.json') -Raw) | Should -Not -Match 'compat'
            Sync-InboxReadiness $ctx @((New-Check 'python' 'Python' 'OK' 'Ready'))
            $ctx.SetupBlocking | Should -BeFalse
            Hide-InboxSetup $ctx
            $ctx.Ctl.BtnMore.Visible | Should -BeTrue
            $ctx.SetupVisible | Should -BeFalse
        } finally { Close-InboxContext $ctx; $ctx.Form.Dispose() }
    }
}

Describe 'Setup work and display' {
    It 'reads module state again after the install process and refreshes the view' {
        function Get-RrModuleState { [pscustomobject]@{ Installed=$true } }
        function Get-ReadinessChecks { New-Check 'python' 'Python' 'OK' 'Ready' }
        $ctx = Initialize-InboxWindow $TestDrive $TestDrive $TestDrive -NoAutoStart
        try {
            $ctx.ModuleInstalled=$false
            $ctx.SetupWork=Start-QraWork { 'Done' }
            $ctx.SetupTask='Install'
            foreach ($step in 1,2) {
                $ctx.SetupWork.Handle.AsyncWaitHandle.WaitOne(15000) | Should -BeTrue
                Step-InboxSetup $ctx
            }
            $ctx.ModuleInstalled | Should -BeTrue
            $ctx.Checks[0].Id | Should -Be python
            $ctx.SetupBlocking | Should -BeFalse
        } finally { Close-InboxContext $ctx; $ctx.Form.Dispose() }
    }
    It 'fits the four approved Setup sizes and scrolls on smaller desktops' {
        foreach ($size in '96','120','144','1366','compact') {
            $dpi = if ($size -eq '1366') {120} elseif ($size -eq 'compact') {144} else {[int]$size}
            Set-QraEmulatedDpi $dpi
            $ctx = Initialize-InboxWindow $TestDrive $TestDrive $TestDrive -NoAutoStart
            try {
                $f = $ctx.Form
                $f.ShowInTaskbar=$false; $f.StartPosition='Manual'; $f.Location=[Drawing.Point]::new(-32000,-32000)
                if ($size -eq '1366') { $f.ClientSize=[Drawing.Size]::new((S 1064),(S 534)) }
                if ($size -eq 'compact') { $f.MinimumSize=[Drawing.Size]::Empty; $f.ClientSize=[Drawing.Size]::new(1024,710) }
                $f.Show()
                $ctx.ModuleInstalled=$false
                $rows = @(foreach ($id in 'edition','virt','res') { New-Check $id $id OK Ready })
                $rows += New-Check 'sandbox' 'Windows Sandbox' FAIL Missing Install $true
                $rows += New-Check 'python' 'Python' FAIL Missing Download $true
                $rows += New-Check 'psengine' 'PowerShell' WARN Store 'How?'
                Sync-InboxReadiness $ctx $rows -Automatic
                $ctx.Setup.Rows.Count | Should -Be 7
                if ($size -eq 'compact') { $ctx.Setup.Panel.HorizontalScroll.Visible | Should -BeTrue }
                if ($f.ClientSize.Width -ge (S 1000) -and $f.ClientSize.Height -ge (S 530)) {
                    $ctx.Setup.Panel.HorizontalScroll.Visible | Should -BeFalse
                    $ctx.Setup.Panel.VerticalScroll.Visible | Should -BeFalse
                }
                $ctx.Setup.Rows[3].Action.Text | Should -Be 'Enable Sandbox'
                $ctx.Setup.Rows[5].Action.Text | Should -Be 'How?'
                $labels = foreach ($card in $ctx.Setup.Left,$ctx.Setup.Right) {
                    foreach ($control in $card.Controls) {
                        if (-not $control.Visible -or -not $control.Text) { continue }
                        if (-not $card.ClientRectangle.Contains($control.Bounds)) { throw "Outside card at $size" }
                        if (-not $control.AccessibleName) { throw "Missing accessible name at $size" }
                        if ($control.Text.Split(' ').Count -gt 20) { throw "Long line at $size" }
                        if ($control -is [Windows.Forms.Label] -and (Get-InboxTextWidth $control.Text $control.Font) -gt $control.Width) { throw "Clipped $($control.Text) at $size" }
                        $control.Text
                    }
                }
                ($labels -join ' ') | Should -Not -Match 'Reviewer name|Organization domains|Configure'
                (($labels -join ' ') -split '\s+').Count | Should -BeLessOrEqual 80
            } finally { Close-InboxContext $ctx; $ctx.Form.Dispose(); Set-QraEmulatedDpi 96 }
        }
    }
}

Describe 'Setup follow-up' {
    BeforeEach { $ctx = Initialize-InboxWindow $TestDrive $TestDrive $TestDrive -NoAutoStart }
    AfterEach { Close-InboxContext $ctx; $ctx.Form.Dispose() }
    It 'restores the saved protection choice after compatibility and restart' {
        $ctx.Checks=@()
        Show-InboxSetup $ctx
        $ctx.Setup.Protected.Checked=$true
        $ctx.Setup.Compat.Checked=$true
        $ctx.Setup.Reports.Checked=$false
        (Read-QraHostSettings $ctx.SettingsPath).protected_client | Should -BeTrue
        $ctx.Setup.Compat.Checked=$false
        $ctx.Setup.Protected.Checked | Should -BeTrue
        $ctx.Setup.Compat.Checked=$true
        Close-InboxContext $ctx; $ctx.Form.Dispose()
        $ctx=Initialize-InboxWindow $TestDrive $TestDrive $TestDrive -NoAutoStart
        Show-InboxSetup $ctx
        $ctx.Setup.Compat.Checked | Should -BeFalse
        $ctx.Setup.Protected.Checked | Should -BeTrue
        $ctx.Setup.Reports.Checked | Should -BeFalse
    }
    It 'distinguishes unconfirmed Sandbox and shows restart' {
        Sync-InboxReadiness $ctx @((New-Check sandbox Sandbox WARN Unknown Install),(New-Check reboot Restart WARN Pending 'Restart now'))
        Show-InboxSetup $ctx
        $ctx.Setup.Rows[0].Status.Text | Should -Match 'Could not confirm'
        $ctx.Setup.Rows[0].Action.Text | Should -Be 'Enable Sandbox'
        $ctx.Setup.Rows[1].Status.Text | Should -Match 'pending'
    }
    It 'explains blockers and warnings within the word budget' {
        $ctx.ModuleInstalled=$false
        Sync-InboxReadiness $ctx @(
            New-Check edition Windows FAIL 'Windows Home' $null $true
            New-Check virt Virtualization FAIL 'Disabled in BIOS/UEFI' $null $true
            New-Check res Resources WARN '2 GB RAM, 4 logical CPUs, 21 GB free'
            New-Check sandbox Sandbox WARN Unknown Install
            New-Check python Python FAIL Missing Download $true
            New-Check psengine PowerShell WARN Store 'How?'
            New-Check reboot Restart WARN Pending 'Restart now'
            New-Check folder Folder FAIL 'Inside a cloud-synced folder' $null $true
        )
        Show-InboxSetup $ctx
        $text=($ctx.Setup.Rows.Status.Text -join ' ')
        foreach ($term in 'BIOS','Pro','Low memory','cloud') { $text | Should -Match $term }
        $all = @($ctx.Setup.Left.Controls.Text)+@($ctx.Setup.Right.Controls.Text)+@($ctx.Ctl.LblFooter.Text,'Setup Back to inbox Not signed in Sign in')
        ([regex]::Matches(($all -join ' '),'\S*[\p{L}\d]\S*')).Count | Should -BeLessOrEqual 90
    }
    It 'defers automatic Setup during <phase> and rechecks blockers' -ForEach @('SigningIn','Loading' | ForEach-Object { @{phase=$_} }) {
        $ctx.Phase=$phase
        Sync-InboxReadiness $ctx @((New-Check python Python FAIL Missing Download $true)) -Automatic
        $ctx.SetupVisible | Should -BeFalse
        $ctx.Phase='Ready'
        Step-InboxSetup $ctx
        $ctx.SetupVisible | Should -BeTrue
        Hide-InboxSetup $ctx
        $ctx.Phase=$phase
        Sync-InboxReadiness $ctx @((New-Check python Python FAIL Missing Download $true)) -Automatic
        Sync-InboxReadiness $ctx @((New-Check python Python OK Ready))
        $ctx.Phase='Ready'
        Step-InboxSetup $ctx
        $ctx.SetupVisible | Should -BeFalse
    }
}
