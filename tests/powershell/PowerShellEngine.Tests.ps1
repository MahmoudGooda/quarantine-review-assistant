#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
# Pester 5. Shared PowerShell engine selection and hand-off rules (src/SecurityReview/app/PowerShellEngine.ps1).

BeforeAll {
    $script:Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $script:Src = Join-Path $script:Repo 'src\SecurityReview'
    $script:EnginePath = Join-Path $script:Src 'app\PowerShellEngine.ps1'
    if (Test-Path -LiteralPath $script:EnginePath) { . $script:EnginePath }
}

Describe 'PowerShellEngine: override and version parsing' {
    It 'recognises only 1 and true (case-insensitive) for QRA_USE_PS51' {
        Test-QraUseWindowsPowerShellOverride '1' | Should -BeTrue
        Test-QraUseWindowsPowerShellOverride 'true' | Should -BeTrue
        Test-QraUseWindowsPowerShellOverride 'TRUE' | Should -BeTrue
        Test-QraUseWindowsPowerShellOverride ' True ' | Should -BeTrue
        Test-QraUseWindowsPowerShellOverride '' | Should -BeFalse
        Test-QraUseWindowsPowerShellOverride $null | Should -BeFalse
        Test-QraUseWindowsPowerShellOverride '0' | Should -BeFalse
        Test-QraUseWindowsPowerShellOverride 'false' | Should -BeFalse
        Test-QraUseWindowsPowerShellOverride 'C:\evil\pwsh.exe' | Should -BeFalse
        Test-QraUseWindowsPowerShellOverride 'powershell.exe' | Should -BeFalse
    }

    It 'parses PowerShell version strings and rejects invalid text' {
        (ConvertTo-QraPowerShellVersion '7.6.11 SHA: 92361602910a28ceb04441f0f0c158ffd07bfd81').ToString() | Should -Be '7.6.11'
        (ConvertTo-QraPowerShellVersion '7.6.0').ToString() | Should -Be '7.6.0'
        (ConvertTo-QraPowerShellVersion '7.6.11.500').ToString() | Should -Be '7.6.11'
        (ConvertTo-QraPowerShellVersion '7.6.0-preview.1').ToString() | Should -Be '7.6.0'
        (ConvertTo-QraPowerShellVersion '7.5.4').ToString() | Should -Be '7.5.4'
        ConvertTo-QraPowerShellVersion '' | Should -BeNullOrEmpty
        ConvertTo-QraPowerShellVersion 'not-a-version' | Should -BeNullOrEmpty
    }

    It 'detects WindowsApps paths as Store (MSIX) installs' {
        Test-QraStorePowerShellPath 'C:\Users\alice\AppData\Local\Microsoft\WindowsApps\pwsh.exe' | Should -BeTrue
        Test-QraStorePowerShellPath 'C:\Program Files\WindowsApps\Microsoft.PowerShell_7.6.11.0_x64__8wekyb3d8bbwe\pwsh.exe' | Should -BeTrue
        Test-QraStorePowerShellPath 'C:\Program Files\PowerShell\7\pwsh.exe' | Should -BeFalse
    }
}

Describe 'PowerShellEngine: Get-QraPowerShellEngine' {
    BeforeAll {
        $script:WinPsExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $script:Msi76 = [pscustomobject]@{ Path = 'C:\Program Files\PowerShell\7\pwsh.exe'; Version = [version]'7.6.11'; InstallKind = 'MSI' }
        $script:Msi760 = [pscustomobject]@{ Path = 'C:\Program Files\PowerShell\7\pwsh.exe'; Version = [version]'7.6.0'; InstallKind = 'MSI' }
        $script:Old75 = [pscustomobject]@{ Path = 'C:\Program Files\PowerShell\7\pwsh.exe'; Version = [version]'7.5.9'; InstallKind = 'MSI' }
        $script:Old74 = [pscustomobject]@{ Path = 'C:\Program Files\PowerShell\7\pwsh.exe'; Version = [version]'7.4.6'; InstallKind = 'MSI' }
        $script:Store76 = [pscustomobject]@{ Path = 'C:\Users\alice\AppData\Local\Microsoft\WindowsApps\pwsh.exe'; Version = [version]'7.6.11'; InstallKind = 'Store' }
    }

    It 'discovers installed PowerShell 7 candidates without throwing on either engine' {
        { $null = @(Get-QraInstalledPowerShell7Candidates) } | Should -Not -Throw
        { $null = Get-QraPowerShellEngine } | Should -Not -Throw
    }

    It 'selects MSI PowerShell 7.6+ on both host and Sandbox' {
        $e = Get-QraPowerShellEngine -Candidates @($script:Msi76) -WindowsPowerShellAvailable $true -OverrideValue ''
        $e.Supported | Should -BeTrue
        $e.Engine | Should -Be 'PowerShell7'
        $e.HostExe | Should -Be 'C:\Program Files\PowerShell\7\pwsh.exe'
        $e.Version | Should -Be '7.6.11'
        $e.InstallKind | Should -Be 'MSI'
        $e.SandboxEngine | Should -Be 'PowerShell7'
        $e.SandboxExe | Should -Be 'C:\Pwsh\pwsh.exe'
        $e.SandboxPwshHostDir | Should -Be 'C:\Program Files\PowerShell\7'
        $e.StoreDetected | Should -BeFalse
        $e.ForcedWindowsPowerShell | Should -BeFalse
    }

    It 'treats PowerShell 7 older than 7.6 as not installed and falls back to 5.1' {
        $e = Get-QraPowerShellEngine -Candidates @($script:Old75) -WindowsPowerShellAvailable $true -OverrideValue ''
        $e.Supported | Should -BeTrue
        $e.Engine | Should -Be 'WindowsPowerShell'
        $e.HostExe | Should -Be $script:WinPsExe
        $e.SandboxEngine | Should -Be 'WindowsPowerShell'
        $e.SandboxExe | Should -Be 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
        $e.SandboxPwshHostDir | Should -BeNullOrEmpty
        $e.IgnoredOlderPowerShell7Version | Should -Be '7.5.9'
    }

    It 'detects Store (MSIX) PowerShell 7.6+ and keeps Sandbox on built-in 5.1' {
        $e = Get-QraPowerShellEngine -Candidates @($script:Store76) -WindowsPowerShellAvailable $true -OverrideValue ''
        $e.Supported | Should -BeTrue
        $e.Engine | Should -Be 'PowerShell7'
        $e.InstallKind | Should -Be 'Store'
        $e.StoreDetected | Should -BeTrue
        $e.SandboxEngine | Should -Be 'WindowsPowerShell'
        $e.SandboxExe | Should -Be 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
        $e.SandboxPwshHostDir | Should -BeNullOrEmpty
    }

    It 'prefers MSI 7.6+ over Store 7.6+ when both are installed' {
        $e = Get-QraPowerShellEngine -Candidates @($script:Store76, $script:Msi760) -WindowsPowerShellAvailable $true -OverrideValue ''
        $e.Supported | Should -BeTrue
        $e.Engine | Should -Be 'PowerShell7'
        $e.InstallKind | Should -Be 'MSI'
        $e.Version | Should -Be '7.6.0'
        $e.SandboxEngine | Should -Be 'PowerShell7'
        $e.SandboxPwshHostDir | Should -Be 'C:\Program Files\PowerShell\7'
        $e.StoreDetected | Should -BeFalse
    }

    It 'uses Windows PowerShell 5.1 when no PowerShell 7 is installed' {
        $e = Get-QraPowerShellEngine -Candidates @() -WindowsPowerShellAvailable $true -OverrideValue ''
        $e.Supported | Should -BeTrue
        $e.Engine | Should -Be 'WindowsPowerShell'
        $e.HostExe | Should -Be $script:WinPsExe
        $e.SandboxEngine | Should -Be 'WindowsPowerShell'
        $e.StoreDetected | Should -BeFalse
    }

    It 'runs on MSI PowerShell 7.6+ even when Windows PowerShell 5.1 is removed' {
        $e = Get-QraPowerShellEngine -Candidates @($script:Msi76) -WindowsPowerShellAvailable $false -OverrideValue ''
        $e.Supported | Should -BeTrue
        $e.Engine | Should -Be 'PowerShell7'
        $e.SandboxEngine | Should -Be 'PowerShell7'
    }

    It 'reports unsupported with a clear message when 5.1 is removed and only older 7.x exists' {
        $e = Get-QraPowerShellEngine -Candidates @($script:Old74) -WindowsPowerShellAvailable $false -OverrideValue ''
        $e.Supported | Should -BeFalse
        $e.ErrorMessage | Should -Match '7\.6'
        $e.ErrorMessage | Should -Match '7\.4\.6'
    }

    It 'forces built-in Windows PowerShell 5.1 when QRA_USE_PS51 is 1 or true' {
        foreach ($val in '1', 'true') {
            $e = Get-QraPowerShellEngine -Candidates @($script:Msi76) -WindowsPowerShellAvailable $true -OverrideValue $val
            $e.Supported | Should -BeTrue
            $e.Engine | Should -Be 'WindowsPowerShell'
            $e.HostExe | Should -Be $script:WinPsExe
            $e.SandboxEngine | Should -Be 'WindowsPowerShell'
            $e.SandboxExe | Should -Be 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
            $e.SandboxPwshHostDir | Should -BeNullOrEmpty
            $e.ForcedWindowsPowerShell | Should -BeTrue
        }
    }

    It 'ignores non-boolean QRA_USE_PS51 values that try to pass a path' {
        $e = Get-QraPowerShellEngine -Candidates @($script:Msi76) -WindowsPowerShellAvailable $true -OverrideValue 'C:\evil\powershell.exe'
        $e.Engine | Should -Be 'PowerShell7'
        $e.HostExe | Should -Be 'C:\Program Files\PowerShell\7\pwsh.exe'
        $e.ForcedWindowsPowerShell | Should -BeFalse
    }

    It 'reports unsupported with a clear message when QRA_USE_PS51=1 is set and 5.1 is removed' {
        $e = Get-QraPowerShellEngine -Candidates @($script:Msi76) -WindowsPowerShellAvailable $false -OverrideValue '1'
        $e.Supported | Should -BeFalse
        $e.ErrorMessage | Should -Match 'QRA_USE_PS51'
    }
}

Describe 'PowerShellEngine: relaunch guard (Get-QraEngineHandoffDecision)' {
    BeforeAll {
        $script:WinPsExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $script:Msi76 = [pscustomobject]@{ Path = 'C:\Program Files\PowerShell\7\pwsh.exe'; Version = [version]'7.6.11'; InstallKind = 'MSI' }
        $script:Old74 = [pscustomobject]@{ Path = 'C:\Program Files\PowerShell\7\pwsh.exe'; Version = [version]'7.4.6'; InstallKind = 'MSI' }
    }

    It 'hands off once from older PowerShell 7.4 to Windows PowerShell 5.1' {
        $e = Get-QraPowerShellEngine -Candidates @($script:Old74) -WindowsPowerShellAvailable $true -OverrideValue ''
        $d = Get-QraEngineHandoffDecision -Engine $e -CurrentMajor 7 -CurrentVersion ([version]'7.4.6') -AlreadyHandedOff $false
        $d.Action | Should -Be 'Relaunch'
        $d.TargetExe | Should -Be $script:WinPsExe
    }

    It 'never loops when AlreadyHandedOff is true' {
        $e = Get-QraPowerShellEngine -Candidates @($script:Old74) -WindowsPowerShellAvailable $true -OverrideValue ''
        $d = Get-QraEngineHandoffDecision -Engine $e -CurrentMajor 7 -CurrentVersion ([version]'7.4.6') -AlreadyHandedOff $true
        $d.Action | Should -Be 'Fail'
        $d.Message | Should -Not -BeNullOrEmpty
    }

    It 'fails with one clear message and no relaunch when 5.1 is removed and only older 7.4 exists' {
        $e = Get-QraPowerShellEngine -Candidates @($script:Old74) -WindowsPowerShellAvailable $false -OverrideValue ''
        $d = Get-QraEngineHandoffDecision -Engine $e -CurrentMajor 7 -CurrentVersion ([version]'7.4.6') -AlreadyHandedOff $false
        $d.Action | Should -Be 'Fail'
        $d.Message | Should -Match '7\.6'
        $d.Message | Should -Match '7\.4\.6'
        $d.TargetExe | Should -BeNullOrEmpty
    }

    It 'hands off once from PowerShell 7.6 to 5.1 when QRA_USE_PS51=1 is set' {
        $e = Get-QraPowerShellEngine -Candidates @($script:Msi76) -WindowsPowerShellAvailable $true -OverrideValue '1'
        $d1 = Get-QraEngineHandoffDecision -Engine $e -CurrentMajor 7 -CurrentVersion ([version]'7.6.11') -AlreadyHandedOff $false
        $d1.Action | Should -Be 'Relaunch'
        $d1.TargetExe | Should -Be $script:WinPsExe
        $d2 = Get-QraEngineHandoffDecision -Engine $e -CurrentMajor 7 -CurrentVersion ([version]'7.6.11') -AlreadyHandedOff $true
        $d2.Action | Should -Be 'Fail'
    }

    It 'continues when already running the selected engine' {
        $e5 = Get-QraPowerShellEngine -Candidates @() -WindowsPowerShellAvailable $true -OverrideValue ''
        (Get-QraEngineHandoffDecision -Engine $e5 -CurrentMajor 5 -CurrentVersion ([version]'5.1.26100.1') -AlreadyHandedOff $false).Action | Should -Be 'Continue'
        $e7 = Get-QraPowerShellEngine -Candidates @($script:Msi76) -WindowsPowerShellAvailable $true -OverrideValue ''
        (Get-QraEngineHandoffDecision -Engine $e7 -CurrentMajor 7 -CurrentVersion ([version]'7.6.11') -AlreadyHandedOff $false).Action | Should -Be 'Continue'
    }
}

Describe 'Launch batch scripts: Start-Here.cmd and Start-Review.cmd' {
    BeforeAll {
        $script:StartHere = [System.IO.File]::ReadAllText((Join-Path $script:Src 'Start-Here.cmd'))
        $script:StartReview = [System.IO.File]::ReadAllText((Join-Path $script:Src 'Start-Review.cmd'))
        $script:EngineSource = [System.IO.File]::ReadAllText($script:EnginePath)
    }

    It 'Start-Here.cmd checks only fixed install locations and never uses where' {
        $script:StartHere | Should -Match 'QRA_USE_PS51'
        $script:StartHere | Should -Match 'ProgramFiles%\\PowerShell\\7\\pwsh\.exe'
        $script:StartHere | Should -Match 'LOCALAPPDATA%\\Microsoft\\WindowsApps\\pwsh\.exe'
        $script:StartHere | Should -Match 'System32\\WindowsPowerShell\\v1\.0\\powershell\.exe'
        $script:StartHere | Should -Not -Match '(?i)\bwhere(\.exe)?\b'
        $script:StartHere | Should -Not -Match '(?i)-WindowStyle'
        $script:StartHere | Should -Not -Match '(?i)\bhidden\b'
    }

    It 'Start-Review.cmd checks only fixed install locations and never uses where' {
        $script:StartReview | Should -Match 'QRA_USE_PS51'
        $script:StartReview | Should -Match 'C:\\Pwsh\\pwsh\.exe'
        $script:StartReview | Should -Match 'ProgramFiles%\\PowerShell\\7\\pwsh\.exe'
        $script:StartReview | Should -Match 'LOCALAPPDATA%\\Microsoft\\WindowsApps\\pwsh\.exe'
        $script:StartReview | Should -Match 'System32\\WindowsPowerShell\\v1\.0\\powershell\.exe'
        $script:StartReview | Should -Not -Match '(?i)\bwhere(\.exe)?\b'
    }

    It 'never selects a pwsh.exe planted in the tool folder or on PATH' {
        $script:EngineSource | Should -Not -Match 'Get-Command\s+[''"]?pwsh'

        $plantedCwd = Join-Path $TestDrive 'planted-cwd'
        $plantedPath = Join-Path $TestDrive 'planted-path'
        $emptyPf = Join-Path $TestDrive 'empty-pf'
        $emptyLocal = Join-Path $TestDrive 'empty-local'
        foreach ($d in $plantedCwd, $plantedPath, $emptyPf, $emptyLocal) {
            New-Item -ItemType Directory -Force -Path $d | Out-Null
        }
        $realPwsh = Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe'
        foreach ($d in $plantedCwd, $plantedPath) {
            $dst = Join-Path $d 'pwsh.exe'
            if (Test-Path -LiteralPath $realPwsh) { Copy-Item -LiteralPath $realPwsh -Destination $dst -Force }
            else { Set-Content -LiteralPath $dst -Value 'stub' -Encoding Ascii }
        }
        $winPsExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

        $prevPath = $env:PATH
        $prevPf = $env:ProgramFiles
        $prevLocal = $env:LOCALAPPDATA
        $prevOverride = $env:QRA_USE_PS51
        Push-Location -LiteralPath $plantedCwd
        try {
            $env:PATH = "$plantedPath;$prevPath"
            $env:ProgramFiles = $emptyPf
            $env:LOCALAPPDATA = $emptyLocal
            Remove-Item Env:\QRA_USE_PS51 -ErrorAction SilentlyContinue

            $candidates = @(Get-QraInstalledPowerShell7Candidates)
            foreach ($c in $candidates) {
                $c.Path | Should -Not -BeLike "$plantedCwd*"
                $c.Path | Should -Not -BeLike "$plantedPath*"
            }

            foreach ($pair in @(
                @{ Name = 'Start-Here.cmd'; Text = $script:StartHere; Launch = '^start "" /min "%QRA_PS%"' },
                @{ Name = 'Start-Review.cmd'; Text = $script:StartReview; Launch = '^"%QRA_PS%" -NoProfile' }
            )) {
                $lines = @($pair.Text -split '\r?\n')
                $outLines = New-Object System.Collections.Generic.List[string]
                foreach ($line in $lines) {
                    if ($line -match $pair.Launch) {
                        $outLines.Add('echo QRA_PS=%QRA_PS%')
                        break
                    }
                    $outLines.Add($line)
                    if ($line -eq 'setlocal') {
                        # cmd.exe re-reads ProgramFiles from the registry at startup, so override it inside the probe batch.
                        $outLines.Add(('set "ProgramFiles={0}"' -f $emptyPf))
                        $outLines.Add(('set "LOCALAPPDATA={0}"' -f $emptyLocal))
                    }
                }
                $outLines.Add('endlocal')
                $probePath = Join-Path $plantedCwd ('probe-' + $pair.Name)
                [System.IO.File]::WriteAllText($probePath, ($outLines -join "`r`n") + "`r`n", [System.Text.Encoding]::ASCII)
                $cmdOut = @(& cmd.exe /c "`"$probePath`"" 2>&1 | ForEach-Object { "$_" })
                $selected = (@($cmdOut | Where-Object { $_ -like 'QRA_PS=*' }) | Select-Object -Last 1) -replace '^QRA_PS=', ''
                $selected | Should -Be $winPsExe -Because "$($pair.Name) must ignore pwsh.exe in CWD and PATH (output: $($cmdOut -join ' | '))"
            }
        } finally {
            Pop-Location
            $env:PATH = $prevPath
            $env:ProgramFiles = $prevPf
            $env:LOCALAPPDATA = $prevLocal
            if ($null -eq $prevOverride) { Remove-Item Env:\QRA_USE_PS51 -ErrorAction SilentlyContinue } else { $env:QRA_USE_PS51 = $prevOverride }
        }
    }
}
