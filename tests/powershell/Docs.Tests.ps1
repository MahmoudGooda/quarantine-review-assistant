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
        # Response-pack help links are browser navigation only, never tenant calls.
        'https://learn.microsoft.com/en-us/defender-office-365/tenant-allow-block-list-email-spoof-configure'
        'https://learn.microsoft.com/en-us/defender-office-365/tenant-allow-block-list-urls-configure'
        'https://learn.microsoft.com/en-us/defender-office-365/tenant-allow-block-list-files-configure'
        'https://learn.microsoft.com/en-us/purview/edisc-search-mailbox-data'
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

    It 'keeps the existing service endpoints when adding read-only response lookup' {
        $section = Get-NetworkSection ([IO.File]::ReadAllText($script:Doc))
        foreach ($hostName in 'login.microsoftonline.com','outlook.office365.com','www.powershellgallery.com','https://security.microsoft.com/quarantine') {
            $section | Should -Match ([regex]::Escape($hostName))
        }
        $section | Should -Match 'response lookup'
        $section | Should -Not -Match 'graph.microsoft.com'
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
        $launcher = [System.IO.File]::ReadAllText((Join-Path $script:Src 'app\Launcher.ps1'))
        $m = [regex]::Match($launcher, "\`$PyUrl\s*=\s*'([^']+)'")
        $m.Success | Should -BeTrue
        (Get-NetworkSection ([System.IO.File]::ReadAllText($script:Doc))).Contains($m.Groups[1].Value) | Should -BeTrue
    }
}

Describe 'QRA is read-only toward the tenant' {
    BeforeAll {
        # Every Exchange Online cmdlet the runtime may name. All read, or open and close the reviewer's own session.
        $script:ReadOnlyCmdlets = 'Connect-ExchangeOnline', 'Disconnect-ExchangeOnline', 'Export-QuarantineMessage',
            'Get-ConnectionInformation', 'Get-MessageTraceV2', 'Get-QuarantineMessage'
        $script:CmdletPattern = '\b[A-Z][A-Za-z]+-(?:Quarantine\w*|MessageTrace\w*|TenantAllowBlockList\w*|ExchangeOnline\w*|IPPSSession|Compliance\w+|ConnectionInformation|Mailbox\w*|TransportRule\w*|InboxRule\w*|HostedContentFilter\w*|HostedOutboundSpam\w*|AntiPhish\w*|SafeLinks\w*|SafeAttachment\w*|EXO\w+)\b'
        $script:RuntimeText = @(Get-ChildItem -LiteralPath $script:Src -Recurse -File |
            Where-Object { $_.Extension -notin '.jpg', '.png', '.ico', '.zip', '.pyc' -and $_.FullName -notmatch '[\\/](__pycache__|Reports|Responses|Tools|Profiles|config|Incoming)[\\/]' } |
            ForEach-Object { [pscustomobject]@{ Name = $_.Name; Text = [IO.File]::ReadAllText($_.FullName) } })
    }
    It 'has no call that creates, changes or removes a Tenant Allow/Block List entry' {
        $script:RuntimeText.Count | Should -BeGreaterThan 10
        $found = @($script:RuntimeText | Where-Object { $_.Text -match '(?i)\b(New|Set|Remove)-TenantAllowBlockList(Items)?\b' } | ForEach-Object Name)
        $found | Should -BeNullOrEmpty
    }
    It 'names only the documented read-only Exchange Online cmdlets, plus connect and disconnect' {
        $used = @($script:RuntimeText | ForEach-Object { [regex]::Matches($_.Text, $script:CmdletPattern) | ForEach-Object Value } | Sort-Object -Unique)
        ($used -join ', ') | Should -BeExactly (@($script:ReadOnlyCmdlets | Sort-Object) -join ', ')
        $doc = [IO.File]::ReadAllText($script:Doc)
        foreach ($name in $script:ReadOnlyCmdlets) { $doc | Should -Match ([regex]::Escape($name)) }
        $named = @([regex]::Matches($doc, $script:CmdletPattern) | ForEach-Object Value | Sort-Object -Unique)
        @($named | Where-Object { $_ -notin $script:ReadOnlyCmdlets }) | Should -BeNullOrEmpty
    }
    It 'documents no write role and no generated script' {
        foreach ($name in 'docs\for-security-teams.md', 'src\SecurityReview\README.md', 'README.md', 'CHANGELOG.md', 'docs\v24-demo-tenant-check.md') {
            $text = [IO.File]::ReadAllText((Join-Path $script:Repo $name))
            $text | Should -Not -Match '(?i)Tenant AllowBlockList Manager|block\.ps1|block scripts?\b|generated script|writer role' -Because $name
        }
        $doc = [IO.File]::ReadAllText($script:Doc)
        $doc | Should -Match 'QRA never writes to the tenant and never generates scripts or files that change it'
        $doc | Should -Match 'by hand in the Defender portal with their own portal access'
    }
}
