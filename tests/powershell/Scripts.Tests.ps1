#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
# Pester 5. Run from the repo root:  Invoke-Pester tests/powershell

BeforeDiscovery {
    $repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $ps1Files = Get-ChildItem -LiteralPath $repo -Recurse -Filter '*.ps1' -File |
        Where-Object { $_.FullName -notmatch '[\\/](\.venv|dist|\.git|node_modules|\.superpowers)[\\/]' } |
        ForEach-Object { @{ Name = $_.FullName.Substring($repo.Length + 1); Path = $_.FullName } }
    $runtimeCmd = Get-ChildItem -LiteralPath (Join-Path $repo 'src\SecurityReview') -Filter '*.cmd' -File |
        ForEach-Object { @{ Name = $_.FullName.Substring($repo.Length + 1); Path = $_.FullName } }
}

BeforeAll {
    $script:Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $script:Src = Join-Path $script:Repo 'src\SecurityReview'
}

Describe 'PowerShell scripts' {
    It '<Name> parses without errors' -ForEach $ps1Files {
        $tokens = $null; $errors = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors)
        $errors | Should -BeNullOrEmpty
    }
}

Describe 'Analyzer runtime imports' {
    It 'imports only standard library or repository modules' {
        $output = & python -I -B (Join-Path $script:Repo 'tests\check_stdlib.py') $script:Src 2>&1
        $LASTEXITCODE | Should -Be 0 -Because ($output -join "`n")
    }
}

Describe 'Runtime file encoding (the launcher and Windows PowerShell 5.1 depend on it)' {
    It '<Name> has CRLF line endings and a UTF-8 BOM' -ForEach $ps1Files {
        $bytes = [System.IO.File]::ReadAllBytes($Path)
        $bytes[0..2] | Should -Be @(0xEF, 0xBB, 0xBF)
        $text = [System.Text.Encoding]::UTF8.GetString($bytes)
        $text | Should -Not -Match "(?<!`r)`n"
    }
    It '<Name> has CRLF line endings' -ForEach $runtimeCmd {
        $text = [System.IO.File]::ReadAllText($Path)
        $text | Should -Not -Match "(?<!`r)`n"
    }
}

Describe 'Version numbers' {
    BeforeAll {
        function Get-AppVersion($file) {
            $m = Select-String -LiteralPath $file -Pattern "^\`$AppVersion\s*=\s*'([^']+)'" | Select-Object -First 1
            if ($m) { $m.Matches[0].Groups[1].Value }
        }
        $script:Versions = [ordered]@{
            'InboxWindow.ps1 version' = (Select-String -LiteralPath (Join-Path $script:Src 'app\InboxWindow.ps1') -Pattern "InboxVersion\s*=\s*'([^']+)'").Matches[0].Groups[1].Value
            'Launcher.ps1 $AppVersion'         = Get-AppVersion (Join-Path $script:Src 'app\Launcher.ps1')
            'QuarantineReview.ps1 $AppVersion' = Get-AppVersion (Join-Path $script:Src 'app\QuarantineReview.ps1')
            'inspect_eml.py VERSION'           = (Select-String -LiteralPath (Join-Path $script:Src 'app\inspect_eml.py') -Pattern "^VERSION = '([^']+)'").Matches[0].Groups[1].Value
            'src README.md title'              = (Select-String -LiteralPath (Join-Path $script:Src 'README.md') -Pattern '^# Quarantine Review Assistant v(\S+)').Matches[0].Groups[1].Value
            'root README.md title'             = (Select-String -LiteralPath (Join-Path $script:Repo 'README.md') -Pattern '^# Quarantine Review Assistant v(\S+)').Matches[0].Groups[1].Value
            'CHANGELOG.md latest entry'        = (Select-String -LiteralPath (Join-Path $script:Repo 'CHANGELOG.md') -Pattern '^## \[(\d+\.\d+\.\d+)\]' | Select-Object -First 1).Matches[0].Groups[1].Value
        }
    }
    It 'every version source can be read' {
        foreach ($k in $script:Versions.Keys) { $script:Versions[$k] | Should -Not -BeNullOrEmpty -Because $k }
    }
    It 'all version numbers are identical' {
        $distinct = @($script:Versions.Values | Sort-Object -Unique)
        $detail = ($script:Versions.GetEnumerator() | ForEach-Object { "$($_.Key) = $($_.Value)" }) -join '; '
        $distinct.Count | Should -Be 1 -Because $detail
    }
}

Describe 'build-release.ps1' {
    BeforeAll {
        $script:Out = Join-Path ([System.IO.Path]::GetTempPath()) ('qra-build-' + [guid]::NewGuid().ToString('N'))
        $script:OutProd = Join-Path ([System.IO.Path]::GetTempPath()) ('qra-build-prod-' + [guid]::NewGuid().ToString('N'))
        $script:Result = & (Join-Path $script:Repo 'tools\build-release.ps1') -OutDir $script:Out -TestBuild
    }
    AfterAll {
        Remove-Item -LiteralPath $script:Out -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $script:OutProd -Recurse -Force -ErrorAction SilentlyContinue
    }

    It 'allows permanent step comments and replaces mutable Incoming content' {
        $root = Join-Path $TestDrive 'clean'
        $src = Join-Path $root 'src'
        $tools = Join-Path $root 'tools'
        [void](New-Item -Type Directory -Path $src,$tools -Force)
        [IO.Compression.ZipFile]::ExtractToDirectory($script:Result.Zip, $src)
        Copy-Item (Join-Path $script:Repo 'tools/build-release.ps1') $tools
        foreach ($file in 'LICENSE','THIRD_PARTY_NOTICES.md') { Copy-Item (Join-Path $script:Repo $file) $root }
        $build = Join-Path $tools 'build-release.ps1'
        $app = Join-Path $src 'SecurityReview/app'
        $placeholder = Join-Path $src 'SecurityReview/Incoming/PLACE_ZIP_HERE.txt'
        [IO.File]::WriteAllText($placeholder, 'mutable fixture')
        $bom = New-Object Text.UTF8Encoding($true)
        foreach ($name in 'Launcher','InboxWindow') {
            $p = Join-Path $app "$name.ps1"
            $text = [IO.File]::ReadAllText($p) -replace '(?m)^# QRA-TEMP:[^\r\n]*\r?\n', ''
            [IO.File]::WriteAllText($p,$text,$bom)
        }
        $clean = & $build
        $archive = [IO.Compression.ZipFile]::OpenRead($clean.Zip)
        try {
            $reader = New-Object IO.StreamReader($archive.GetEntry('SecurityReview/Incoming/PLACE_ZIP_HERE.txt').Open())
            try { $reader.ReadToEnd() | Should -Match '^Save Defender quarantine downloads' } finally { $reader.Dispose() }
        } finally { $archive.Dispose() }
        foreach ($marker in 'Inbox','DeferredActions') {
            $p = Join-Path $app 'Launcher.ps1'
            $original = [IO.File]::ReadAllText($p)
            [IO.File]::WriteAllText($p,"# QRA-TEMP: $marker`r`n$original",$bom)
            try { { & $build } | Should -Throw '*temporary*' } finally { [IO.File]::WriteAllText($p,$original,$bom) }
        }
    }
    It 'refuses a release build while temporary markers exist' {
        { & (Join-Path $script:Repo 'tools\build-release.ps1') -OutDir $script:OutProd } | Should -Throw '*temporary*'
        Test-Path -LiteralPath $script:OutProd | Should -BeFalse
    }
    It 'writes a test-marked ZIP and its SHA256 file when -TestBuild is passed' {
        $script:Result.Zip | Should -Exist
        (Split-Path -Leaf $script:Result.Zip) | Should -Match '-test\.zip$'
        ($script:Result.Zip + '.sha256') | Should -Exist
        (Get-Content -LiteralPath ($script:Result.Zip + '.sha256') -Raw) | Should -Match $script:Result.Sha256
    }
    It 'contains only the runtime files and distribution notices' {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [System.IO.Compression.ZipFile]::OpenRead($script:Result.Zip)
        try { $names = @($zip.Entries | ForEach-Object { $_.FullName } | Sort-Object) } finally { $zip.Dispose() }
        $expected = @('SecurityReview/Start-Here.cmd', 'SecurityReview/Start-Review.cmd', 'SecurityReview/README.md',
            'SecurityReview/LICENSE', 'SecurityReview/THIRD_PARTY_NOTICES.md',
            'SecurityReview/app/Launcher.ps1', 'SecurityReview/app/HostSetup.ps1', 'SecurityReview/app/QuarantineReview.ps1', 'SecurityReview/app/Enable-Sandbox.ps1', 'SecurityReview/app/QraUi.ps1', 'SecurityReview/app/ReleaseRequests.ps1', 'SecurityReview/app/PowerShellEngine.ps1', 'SecurityReview/app/InboxState.ps1', 'SecurityReview/app/InboxWindow.ps1', 'SecurityReview/app/InboxHeaderView.ps1', 'SecurityReview/app/InboxBlockView.ps1', 'SecurityReview/app/InboxDownload.ps1', 'SecurityReview/app/BlockList.ps1', 'SecurityReview/app/SandboxQueue.ps1', 'SecurityReview/app/InboxSandbox.ps1', 'SecurityReview/app/InboxDomainsView.ps1', 'SecurityReview/app/InboxBar.ps1',
            'SecurityReview/app/inspect_eml.py', 'SecurityReview/app/attachment_explain.py', 'SecurityReview/app/header_analysis.py', 'SecurityReview/app/HeaderAnalysis.ps1', 'SecurityReview/app/assets/splash.jpg', 'SecurityReview/Incoming/PLACE_ZIP_HERE.txt') | Sort-Object
        $names | Should -Be $expected
    }
    It 'ships the repository license and third-party notices verbatim' {
        $zip = [System.IO.Compression.ZipFile]::OpenRead($script:Result.Zip)
        try {
            foreach ($name in 'LICENSE', 'THIRD_PARTY_NOTICES.md') {
                $entry = $zip.GetEntry("SecurityReview/$name")
                $entry | Should -Not -BeNullOrEmpty
                $stream = $entry.Open()
                $memory = New-Object System.IO.MemoryStream
                try {
                    $stream.CopyTo($memory)
                    [Convert]::ToBase64String($memory.ToArray()) | Should -BeExactly ([Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $script:Repo $name))))
                } finally { $memory.Dispose(); $stream.Dispose() }
            }
        } finally { $zip.Dispose() }
    }
}

Describe 'Start-Here.cmd' {
    BeforeAll {
        $script:CmdPath = Join-Path $script:Src 'Start-Here.cmd'
        $script:CmdText = [System.IO.File]::ReadAllText($script:CmdPath)
        $script:StartLine = 'start "" /min "%QRA_PS%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0app\Launcher.ps1"'
    }
    It 'starts the launcher with the exact minimised start line' {
        @($script:CmdText -split '\r?\n' | Where-Object { $_ -eq $script:StartLine }).Count | Should -Be 1
    }
    It 'never hides the window with -WindowStyle Hidden (a classic malware indicator)' {
        $script:CmdText | Should -Not -Match '(?i)-WindowStyle'
        $script:CmdText | Should -Not -Match '(?i)\bhidden\b' -Because 'the comment lines do not promise a hidden window either'
    }
    It 'keeps its comment lines accurate: they describe /min, not a hidden window' {
        $script:CmdText | Should -Match 'start /min'
        $script:CmdText | Should -Match 'minimised'
    }
}

Describe 'Directory path parameters reject boolean values' {
    BeforeAll {
        $script:EngineExe = (Get-Process -Id $PID).Path
    }
    It '<Name> rejects -<Param> <Value> without creating a folder named True or False' -ForEach @(
        @{ Name = 'Launcher.ps1'; Script = 'src\SecurityReview\app\Launcher.ps1'; Param = 'Screenshot'; Value = 'True'; Extra = @() }
        @{ Name = 'Launcher.ps1'; Script = 'src\SecurityReview\app\Launcher.ps1'; Param = 'Screenshot'; Value = 'False'; Extra = @() }
        @{ Name = 'QuarantineReview.ps1'; Script = 'src\SecurityReview\app\QuarantineReview.ps1'; Param = 'Screenshot'; Value = 'True'; Extra = @() }
        @{ Name = 'QuarantineReview.ps1'; Script = 'src\SecurityReview\app\QuarantineReview.ps1'; Param = 'Screenshot'; Value = 'False'; Extra = @() }
        @{ Name = 'ReleaseRequests.ps1'; Script = 'src\SecurityReview\app\ReleaseRequests.ps1'; Param = 'Screenshot'; Value = 'True'; Extra = @() }
        @{ Name = 'ReleaseRequests.ps1'; Script = 'src\SecurityReview\app\ReleaseRequests.ps1'; Param = 'Screenshot'; Value = 'False'; Extra = @() }
        @{ Name = 'ReleaseRequests.ps1'; Script = 'src\SecurityReview\app\ReleaseRequests.ps1'; Param = 'Incoming'; Value = 'True'; Extra = @('-Screenshot', 'shot') }
        @{ Name = 'build-release.ps1'; Script = 'tools\build-release.ps1'; Param = 'OutDir'; Value = 'True'; Extra = @() }
        @{ Name = 'build-release.ps1'; Script = 'tools\build-release.ps1'; Param = 'OutDir'; Value = 'False'; Extra = @() }
    ) {
        $cwd = Join-Path $TestDrive ('pg-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Force -Path $cwd | Out-Null
        $target = Join-Path $script:Repo $Script
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $script:EngineExe
        $psi.WorkingDirectory = $cwd
        $psi.Arguments = ('-NoProfile -ExecutionPolicy Bypass -File "{0}" -{1} {2}' -f $target, $Param, $Value) + $(if ($Extra.Count) { ' ' + ($Extra -join ' ') } else { '' })
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $proc = [System.Diagnostics.Process]::Start($psi)
        try {
            $stderr = $proc.StandardError.ReadToEnd()
            $stdout = $proc.StandardOutput.ReadToEnd()
            $proc.WaitForExit()
            $code = $proc.ExitCode
        } finally { $proc.Dispose() }
        $expectedMessage = "Invalid -$Param path: '$Value'. Pass a folder path, not a boolean."
        $code | Should -Not -Be 0 -Because "expected $Name -$Param $Value to fail, stdout: $stdout, stderr: $stderr"
        $stderr | Should -Match ([regex]::Escape($expectedMessage))
        Test-Path -LiteralPath (Join-Path $cwd 'True') | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $cwd 'False') | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $cwd 'shot') | Should -BeFalse
    }
}

Describe 'Runtime files: no dynamic P/Invoke or assembly emission' {
    # Reflection.Emit P/Invoke is the PSReflect/PowerSploit pattern: AMSI, Defender and EDR products flag it, which a security tool must never trigger. Use Add-Type.
    It '<Name> contains none of DefinePInvokeMethod, DefineDynamicAssembly, AssemblyBuilder, TypeBuilder, Reflection.Emit' -ForEach (Get-ChildItem -LiteralPath (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'src') -Recurse -File | Where-Object { $_.Extension -in '.ps1', '.cmd', '.py' } | ForEach-Object { @{ Name = $_.Name; Path = $_.FullName } }) {
        [System.IO.File]::ReadAllText($Path) | Should -Not -Match 'DefinePInvokeMethod|DefineDynamicAssembly|AssemblyBuilder|TypeBuilder|Reflection\.Emit'
    }
}
Describe 'Exchange cmdlet allow-list across all runtime scripts' {
    BeforeAll {
        $script:AllowedExchange = @('Connect-ExchangeOnline', 'Disconnect-ExchangeOnline', 'Get-ConnectionInformation', 'Get-QuarantineMessage', 'Get-QuarantineMessageHeader', 'Export-QuarantineMessage', 'Get-AcceptedDomain')
        function Get-UnapprovedCommand($Tree) {
            $known = $script:AllowedExchange + @(
                'Add-Type','ForEach-Object','Get-ChildItem','Get-Command','Get-Date','Get-Item','Get-Module','Get-Process',
                'Get-Variable','Import-Module','Join-Path','New-Object','Out-Null','Remove-Item','Select-Object','Sort-Object',
                'Split-Path','Start-Process','Start-Sleep','Test-Path','Where-Object'
            )
            foreach ($file in 'QraUi','PowerShellEngine','ReleaseRequests') {
                $path = Join-Path $script:Src "app/$file.ps1"
                $unit = [Management.Automation.Language.Parser]::ParseFile($path,[ref]$null,[ref]$null)
                $known += $unit.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] },$true).Name
            }
            foreach ($cmd in $Tree.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] },$true)) {
                $name = $cmd.GetCommandName()
                if ($name -and $known -contains $name) { continue }
                # The only nonliteral calls in this file are UI callbacks and the two fixed imports.
                if ($cmd.Extent.Text -cin @(
                    '& $dd.PlaceFooter $dd.Ctl.Footer $null','& $placeFooter $footer $null',
                    '& $script:RrFrameBringer $handle','& $script:RrFrameFinder',
                    ". (Join-Path `$PSScriptRoot 'PowerShellEngine.ps1')", ". (Join-Path `$PSScriptRoot 'QraUi.ps1')"
                )) { continue }
                $cmd.Extent.Text
            }
            foreach ($call in $Tree.FindAll({param($n) $n -is [Management.Automation.Language.InvokeMemberExpressionAst]},$true)) {
                if ($call.Member.Value -in 'AddScript','AddCommand','CreatePipeline' -and
                    $call.Extent.Text -cnotin @('$ps.AddScript($Script.ToString(), $true)','$ps.AddScript($disconnect.ToString())')) {
                    $call.Extent.Text
                }
            }
        }
        $script:MutatingPattern = '\b(Release|Delete|Remove|New|Set|Enable|Disable|Add|Update)-(Quarantine|Tenant|Mailbox|Transport|Hosted|Exchange|AcceptedDomain|MessageTrace)[A-Za-z0-9]*\b'
        $script:ExchangePattern = '\b[A-Za-z]+-(QuarantineMessage[A-Za-z0-9]*|ExchangeOnline[A-Za-z0-9]*|AcceptedDomain[A-Za-z0-9]*|MessageTrace[A-Za-z0-9]*|TenantAllowBlock[A-Za-z0-9]*|ConnectionInformation[A-Za-z0-9]*)\b'
    }
    It 'checks the entire Exchange command inventory and rejects unresolved calls' {
        foreach ($sample in 'Get-DistributionGroup','& $unknown','Invoke-Expression $unknown','$ps.AddCommand($name)') {
            $tree = [Management.Automation.Language.Parser]::ParseInput($sample,[ref]$null,[ref]$null)
            @(Get-UnapprovedCommand $tree) | Should -Contain $sample
        }
        $path = Join-Path $script:Src 'app/ReleaseRequests.ps1'
        $tree = [Management.Automation.Language.Parser]::ParseFile($path,[ref]$null,[ref]$null)
        @(Get-UnapprovedCommand $tree) | Should -BeNullOrEmpty
    }
    It '<Name> uses only allow-listed Exchange cmdlets and no tenant-mutating cmdlets' -ForEach (Get-ChildItem -LiteralPath (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'src\SecurityReview') -Recurse -File -Filter '*.ps1' | ForEach-Object { @{ Name = $_.Name; Path = $_.FullName } }) {
        $tokens = $null; $errs = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errs)
        $errs | Should -BeNullOrEmpty
        $bad = New-Object System.Collections.Generic.List[string]
        $cmds = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true))
        foreach ($cmd in $cmds) {
            $name = $cmd.GetCommandName()
            if (-not $name) { continue }
            if ($name -match $script:MutatingPattern) { $bad.Add("mutating command: $name") }
            elseif ($name -match $script:ExchangePattern -and ($script:AllowedExchange -notcontains $name)) { $bad.Add("disallowed command: $name") }
        }
        $strs = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst] }, $true))
        foreach ($s in $strs) {
            foreach ($m in [regex]::Matches($s.Value, $script:MutatingPattern)) { $bad.Add("mutating ref: $($m.Value)") }
            foreach ($m in [regex]::Matches($s.Value, $script:ExchangePattern)) {
                if ($script:AllowedExchange -notcontains $m.Value) { $bad.Add("disallowed ref: $($m.Value)") }
            }
        }
        @($bad | Sort-Object -Unique) | Should -BeNullOrEmpty -Because "$Name contains non-allow-listed Exchange cmdlets"
    }
}
