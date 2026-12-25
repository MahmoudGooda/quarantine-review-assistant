#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
# Pester 5. Run from the repo root:  Invoke-Pester tests/powershell/Docs.Tests.ps1

BeforeAll {
    $script:Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $script:Src = Join-Path $script:Repo 'src\SecurityReview'
    $script:Doc = Join-Path $script:Repo 'docs\for-security-teams.md'

    # URLs that appear in runtime files but are NOT network calls made by the tool. Each needs a reason.
    $script:DocumentationLinksOnly = @(
        # Microsoft Learn page shown as help text in the intake dialog; the user opens it in a browser.
        'https://learn.microsoft.com/defender-office-365/quarantine-admin-manage-messages-files'
        # The Defender quarantine page the Start-Process call opens in the user's browser (also listed in the doc).
        'https://security.microsoft.com/quarantine'
    )

    function Get-NetworkSection([string]$text) {
        $m = [regex]::Match($text, '(?ms)^## Network calls\s*$(.*?)(?=^## |\z)')
        if ($m.Success) { $m.Groups[1].Value } else { '' }
    }

    function Get-RuntimeUrls {
        $files = Get-ChildItem -LiteralPath $script:Src -Recurse -File |
            Where-Object { $_.Extension -in '.ps1', '.py', '.cmd' -and $_.FullName -notmatch '[\\/]__pycache__[\\/]' }
        foreach ($f in $files) {
            $text = [System.IO.File]::ReadAllText($f.FullName)
            foreach ($m in [regex]::Matches($text, 'https?://[A-Za-z0-9][^\s''"`<>)\]}]*')) {
                [pscustomobject]@{ File = $f.Name; Url = $m.Value.TrimEnd('.', ',', ';') }
            }
        }
    }
}

Describe 'Security-team documentation' {
    It 'docs/for-security-teams.md exists' {
        Test-Path -LiteralPath $script:Doc | Should -BeTrue
    }

    It 'README.md and SECURITY.md link to it' {
        foreach ($name in 'README.md', 'SECURITY.md') {
            $text = [System.IO.File]::ReadAllText((Join-Path $script:Repo $name))
            $text | Should -Match ([regex]::Escape('docs/for-security-teams.md'))
        }
    }

    It 'has a parseable "## Network calls" section with backticked URLs or hosts' {
        $section = Get-NetworkSection ([System.IO.File]::ReadAllText($script:Doc))
        $section | Should -Not -BeNullOrEmpty
        @($section -split '\r?\n' | Where-Object { $_ -match '^- .*`[^`\n]+`' }).Count | Should -BeGreaterThan 2
    }

    It 'Network URLs are documented' {
        $section = Get-NetworkSection ([System.IO.File]::ReadAllText($script:Doc))
        $undocumented = @(Get-RuntimeUrls | Where-Object {
            $url = $_.Url
            -not $section.Contains($url) -and ($script:DocumentationLinksOnly -notcontains $url)
        } | ForEach-Object { "$($_.File): $($_.Url)" } | Sort-Object -Unique)
        $undocumented | Should -BeNullOrEmpty -Because 'every URL in a runtime file must be listed under "## Network calls" in docs/for-security-teams.md or in $DocumentationLinksOnly with a reason'
    }

    It 'pins the reviewed Exchange and inbox network description' {
        $section = (Get-NetworkSection ([IO.File]::ReadAllText($script:Doc))) -replace '\r\n', "`n"
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            $actual = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($section.Trim())))
            $actual.Replace('-', '').ToLowerInvariant() | Should -Be '1fcdd50c25b5bbe15bdfdf366d1e8f9517008c298599457df4ed5598737d9eb1'
        } finally { $sha.Dispose() }
    }

    It 'quotes the Start-Here.cmd start line exactly' {
        $cmdLines = @([System.IO.File]::ReadAllText((Join-Path $script:Src 'Start-Here.cmd')) -split '\r?\n' | Where-Object { $_ -match '^start ' })
        $cmdLines.Count | Should -Be 1
        $text = [System.IO.File]::ReadAllText($script:Doc)
        $fence = [regex]::Match($text, '(?ms)Start-Here\.cmd` contains this line:\s*```\r?\n(.*?)\r?\n```')
        $fence.Success | Should -BeTrue
        $fence.Groups[1].Value | Should -Be $cmdLines[0]
    }

    It 'the documented download URL is still the one the launcher uses' {
        $launcher = [System.IO.File]::ReadAllText((Join-Path $script:Src 'app\HostSetup.ps1'))
        $m = [regex]::Match($launcher, "\`$PyUrl\s*=\s*'([^']+)'")
        $m.Success | Should -BeTrue
        (Get-NetworkSection ([System.IO.File]::ReadAllText($script:Doc))).Contains($m.Groups[1].Value) | Should -BeTrue
    }

    It 'docs/for-security-teams.md documents PowerShell engines, Sandbox mapping, module minimum, and one-session override' {
        $text = [System.IO.File]::ReadAllText($script:Doc)
        foreach ($term in '7\.6', '5\.1', 'C:\\Pwsh', 'Microsoft Store', 'MSI', '\.NET 8/10', 'ExchangeOnlineManagement', '3\.7\.0', 'QRA_USE_PS51', 'one session', 'WindowsApps\\pwsh\.exe', 'PATH') {
            $text | Should -Match $term -Because "docs/for-security-teams.md should document $term"
        }
    }

    It 'README.md documents PowerShell engines, Store/MSI note, and one-session override' {
        $text = [System.IO.File]::ReadAllText((Join-Path $script:Repo 'README.md'))
        foreach ($term in '7\.6', '5\.1', 'Microsoft Store', 'MSI', 'QRA_USE_PS51', '3\.7\.0') {
            $text | Should -Match $term -Because "README.md should document $term"
        }
    }

    It 'README.md and docs/for-security-teams.md document portal vs PowerShell permission differences accurately' {
        foreach ($path in (Join-Path $script:Repo 'README.md'), $script:Doc) {
            $text = ([System.IO.File]::ReadAllText($path) -replace '\s+', ' ')
            $text | Should -Match 'No release rights are needed\.' -Because "$path must keep the no-release-rights statement"
            $text | Should -Match 'portal rights and PowerShell cmdlets differ' -Because "$path must explain that portal rights differ from PowerShell cmdlets"
            $text | Should -Match 'Security Reader' -Because "$path must recommend Security Reader as least privilege"
            $text | Should -Match 'least[- ]privilege' -Because "$path must state the least-privilege recommendation"
            $text | Should -Match 'Export-QuarantineMessage' -Because "$path must note Export-QuarantineMessage availability"
            $text | Should -Match 'Security Administrator' -Because "$path must name Security Administrator as an export role group"
            $text | Should -Match 'Hygiene Management' -Because "$path must name Hygiene Management as an export role group"
            $text | Should -Match 'Organization Management' -Because "$path must name Organization Management as an export role group"
            $text | Should -Match 'change settings' -Because "$path must warn that export role groups can also change settings"
            $text | Should -Match 'Security Operator' -Because "$path must document Security Operator"
            $text | Should -Match 'no quarantine cmdlet' -Because "$path must state Security Operator carries no quarantine cmdlet"
            $text | Should -Match '2026-12-24' -Because "$path must record the tenant test date"
            $text | Should -Match 'verify.*your.*tenant' -Because "$path must tell readers to verify in their own tenant"
            $text | Should -Match 'Add files' -Because "$path must explain the Defender download and Add files fallback"
            $text | Should -Not -Match 'downloading quarantined messages for all users needs.*Global Reader.*Security Reader.*Security Operator' -Because "$path must not claim those roles can all export via PowerShell"
            $text | Should -Not -Match 'View-Only Organization Management|Data Loss Prevention' -Because "$path must not name an unverified export role group"
        }
    }
}
