#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeAll {
    $repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $names = @('Get-QraConfiguredDomain', 'Get-QraBlockTargetSet', 'Get-QraBlockReason', 'New-Check', 'Get-OrgConfigCheck', 'Test-DecisionHasIocs',
        'Get-QraUrlEntryProblem', 'Format-QraLeftOutValue', 'Get-QraBlockEntrySet', 'Format-BlockTime','Format-BlockListText',
        'Get-BlockListText', 'Get-CombinedBlockListText', 'Get-VerifiedBlockList',
        'Get-DecisionInputHash', 'Read-DecisionMap', 'Get-IncomingPackages',
        'Get-IncomingPackageKey', 'Get-IncomingFileKey', 'Get-QraVerifiedDecision')
    foreach ($file in 'QraUi.ps1', 'HostSetup.ps1', 'Launcher.ps1', 'BlockList.ps1') {
        $tokens = $null; $errors = $null
        $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $repo "src/SecurityReview/app/$file"), [ref]$tokens, [ref]$errors)
        foreach ($fn in $ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
            if ($fn.Name -in $names) { . ([scriptblock]::Create($fn.Extent.Text)) }
        }
    }
}

Describe 'Block protection: configuration must authorize targets' {
    BeforeEach {
        $script:ConfigFile = Join-Path $TestDrive 'organization.json'
        $script:iocs = [pscustomobject]@{
            sender = 'sender@outside.example'; sender_domain = 'outside.example'
            domains = @('outside.example'); urls = @('hxxps://outside[.]example/path')
            sha256 = @('a' * 64); origin_ip = '192.0.2.1'; not_blocked = @()
        }
    }
    It 'builds single and combined headings without report controls' {
        '{"org_domains":["corp.example"]}' | Set-Content $ConfigFile
        $bad = @{final_decision='Delete and block'; recorded_local="2026-11-25 10:58:23`r`nextra.invalid"; iocs=$iocs}
        Get-BlockListText $bad | Should -Not -Match 'extra.invalid'
        Get-CombinedBlockListText @($bad,$bad) | Should -Not -Match 'extra.invalid'
        $bad.recorded_local = '2026-02-31 00:00'
        Get-BlockListText $bad | Should -Not -Match '2026-02-31'
    }
    It 'returns no targets when the configuration file is missing' {
        Get-QraBlockTargetSet $iocs (Join-Path $TestDrive 'missing.json') | Should -BeNullOrEmpty
    }
    It 'returns no targets when the configuration file is unreadable' {
        '{"org_domains":["office.example"]}' | Set-Content -LiteralPath $ConfigFile
        $locked = [IO.File]::Open($ConfigFile, 'Open', 'ReadWrite', 'None')
        try { Get-QraBlockTargetSet $iocs $ConfigFile | Should -BeNullOrEmpty } finally { $locked.Dispose() }
    }
    It 'returns no targets when the configuration is malformed JSON' {
        '{invalid' | Set-Content -LiteralPath $ConfigFile
        Get-QraBlockTargetSet $iocs $ConfigFile | Should -BeNullOrEmpty
    }
    It 'returns no targets when org_domains is empty' {
        '{"org_domains":[]}' | Set-Content -LiteralPath $ConfigFile
        Get-QraBlockTargetSet $iocs $ConfigFile | Should -BeNullOrEmpty
    }
    It 'returns no targets when org_domains contains only the shipped placeholder' {
        '{"org_domains":[" EXAMPLE.COM. "]}' | Set-Content -LiteralPath $ConfigFile
        Get-QraBlockTargetSet $iocs $ConfigFile | Should -BeNullOrEmpty
    }
    It 'fails closed for unusable domain data: <Name>' -ForEach @(
        @{Name='missing property'; Json='{}'},
        @{Name='wrong property type'; Json='{"org_domains":"office.example"}'},
        @{Name='non-string item'; Json='{"org_domains":[42]}'},
        @{Name='blank item'; Json='{"org_domains":[" "]}'},
        @{Name='invalid domain'; Json='{"org_domains":["not a domain"]}'},
        @{Name='mixed malformed data'; Json='{"org_domains":["office.example",42]}'},
        @{Name='wrong root type'; Json='[{"org_domains":["office.example"]}]'}
    ) {
        $Json | Set-Content -LiteralPath $ConfigFile
        Get-QraBlockTargetSet $iocs $ConfigFile | Should -BeNullOrEmpty
    }
    It 'protects each configured domain and its subdomains without excluding suffix lookalikes' {
        '{"org_domains":[" Office.Example. ","second.example"]}' | Set-Content -LiteralPath $ConfigFile
        foreach ($hostName in 'office.example','sub.office.example','second.example','sub.second.example') {
            $protected = @{sender="user@$hostName"; sender_domain=$hostName; domains=@($hostName); urls=@("https://$hostName/path"); sha256=@()}
            Get-QraBlockTargetSet $protected $ConfigFile | Should -BeNullOrEmpty
        }
        $outside = Get-QraBlockTargetSet @{sender='user@notoffice.example'; domains=@('office.example.invalid'); sha256=@()} $ConfigFile
        $outside.sender | Should -Be 'user@notoffice.example'
        $outside.domains | Should -Contain 'office.example.invalid'
        (Get-QraBlockTargetSet $iocs $ConfigFile).sha256 | Should -Contain ('a' * 64)
    }
    It 'does not treat the shipped placeholder as a protected domain when real domains are configured' {
        '{"org_domains":["example.com","office.example"]}' | Set-Content -LiteralPath $ConfigFile
        (Get-QraBlockTargetSet @{sender='user@example.com'} $ConfigFile).sender | Should -Be 'user@example.com'
    }
    It 'tells the reviewer how to get block entries for <Name>' -ForEach @(
        @{Name='missing config'; Json=$null}, @{Name='empty config'; Json='{"org_domains":[]}'},
        @{Name='placeholder config'; Json='{"org_domains":["example.com"]}'},
        @{Name='malformed config'; Json='{invalid'}
    ) {
        $script:ConfigFile = Join-Path $TestDrive ([guid]::NewGuid().ToString('N') + '.json')
        if ($null -ne $Json) { $Json | Set-Content -LiteralPath $ConfigFile }
        $check = Get-OrgConfigCheck
        $check.Status | Should -Be 'WARN'
        $check.Detail | Should -Match 'Set org_domains to get block entries'
    }
}

Describe 'Block protection: only the explicit block decision authorizes host output' {
    BeforeEach {
        $script:ConfigFile = Join-Path $TestDrive 'host-organization.json'
        '{"org_domains":["office.example"]}' | Set-Content -LiteralPath $ConfigFile
        $script:legacy = [pscustomobject]@{final_decision='Delete'; recorded_local='2026-11-30 12:00'; iocs=@{sender='legacy@outside.example'}}
        $script:current = [pscustomobject]@{final_decision='Delete and block'; recorded_local='2026-11-30 12:01'; iocs=@{sender='current@outside.example'}}
    }
    It 'does not enable copying for a legacy Delete record' {
        Test-DecisionHasIocs $legacy | Should -BeFalse
        Test-DecisionHasIocs $current | Should -BeTrue
    }
    It 'does not format targets for a legacy Delete record' {
        Get-BlockListText $legacy | Should -BeNullOrEmpty
    }
    It 'does not combine targets from legacy Delete records' {
        Get-CombinedBlockListText @($legacy) | Should -BeNullOrEmpty
        $combined = Get-CombinedBlockListText @($legacy,$current)
        $combined | Should -Not -Match 'legacy@outside.example'
        $combined | Should -Match 'current@outside.example'
    }
    It 'does not copy a legacy record even when its package and completed record match' {
        $inbox = Join-Path $TestDrive 'Incoming'; $reports = Join-Path $TestDrive 'Reports'
        New-Item -ItemType Directory -Force -Path $inbox,$reports | Out-Null
        $package = Join-Path $inbox 'synthetic.zip'
        [IO.File]::WriteAllText($package,'synthetic package bytes')
        $record = @{final_decision='Delete';record_complete=$true;input_sha256=(Get-FileHash $package).Hash.ToLowerInvariant();iocs=@{sender='legacy@outside.example'}}
        $record | ConvertTo-Json | Set-Content (Join-Path $reports 'Decision-demo.json')
        Get-VerifiedBlockList $inbox $reports $record | Should -BeNullOrEmpty
        $record.final_decision='Delete and block'
        $record | ConvertTo-Json | Set-Content (Join-Path $reports 'Decision-demo.json')
        Get-VerifiedBlockList $inbox $reports $record | Should -Match 'legacy@outside.example'
        Remove-Item -LiteralPath $ConfigFile
        Get-VerifiedBlockList $inbox $reports $record | Should -BeNullOrEmpty
    }
}

Describe 'Block feedback' {
    It 'identifies the invalid entry by its one-based position' {
        $script:ConfigFile = Join-Path $TestDrive 'invalid.json'
        '{"org_domains":["office.example","not a domain"]}' | Set-Content $ConfigFile
        (Get-OrgConfigCheck).Detail | Should -BeExactly 'org_domains entry 2 is not a valid domain; no block entries until it is fixed'
    }
    It 'retains the unconfigured reason after configuration is fixed without generating targets' {
        $script:ConfigFile = Join-Path $TestDrive 'configured.json'
        '{"org_domains":["office.example"]}' | Set-Content $ConfigFile
        $record = @{final_decision='Delete and block';iocs=$null;block_entries_reason='organization_domains_not_configured'}
        Get-QraBlockReason $record $ConfigFile | Should -BeExactly 'No block entries: organization domains not configured. Set org_domains on the host, then review this message again.'
        Get-BlockListText $record | Should -BeNullOrEmpty
    }
    It 'explains a decision with no blockable values' {
        $script:ConfigFile = Join-Path $TestDrive 'configured.json'
        '{"org_domains":["office.example"]}' | Set-Content $ConfigFile
        Get-QraBlockReason @{final_decision='Delete and block';iocs=$null} $ConfigFile | Should -BeExactly 'No blockable values (all protected or none found).'
    }
}

Describe 'Block list: Tenant Allow/Block List entry syntax' {
    BeforeAll {
        function Get-UrlEntrySet([string[]]$Urls) { Get-QraBlockEntrySet @([pscustomobject]@{ sender = ''; sender_domain = ''; domains = @(); urls = $Urls; sha256 = @() }) }
    }
    It 'leaves out <Name> and says why' -ForEach @(
        @{ Name = 'ftp'; Url = 'fxp://outside[.]example/a'; Reason = 'http' }
        @{ Name = 'mailto'; Url = 'mailto:someone@outside.example'; Reason = 'http' }
        @{ Name = 'a port'; Url = 'hxxps://outside[.]example:8443/a'; Reason = 'port' }
        @{ Name = 'a default port'; Url = 'https://outside.example:443/a'; Reason = 'port' }
        @{ Name = 'credentials'; Url = 'https://user:secret@outside.example/a'; Reason = 'credentials' }
        @{ Name = 'an apostrophe'; Url = "https://outside.example/O'a"; Reason = 'quote' }
        @{ Name = 'a double quote'; Url = 'https://outside.example/"a'; Reason = 'quote' }
        @{ Name = 'non-ASCII'; Url = ('https://outside.example/' + [char]0x00E9); Reason = 'printable ASCII' }
        @{ Name = 'a line break'; Url = "https://outside.example/a`nb"; Reason = 'printable ASCII' }
        @{ Name = 'a space'; Url = 'https://outside.example/a b'; Reason = 'space' }
        @{ Name = 'a wildcard'; Url = 'https://outside.example/*'; Reason = 'wildcard' }
        @{ Name = 'a tilde'; Url = 'https://outside.example/~a'; Reason = 'wildcard' }
        @{ Name = 'an odd host'; Url = 'https://outside.example\a'; Reason = 'host name' }
        @{ Name = '251 characters'; Url = ('https://outside.example/' + ('a' * 235)); Reason = '250' }
        @{ Name = 'redacted text'; Url = 'https://outside.example/[redacted]'; Reason = 'redacted' }
    ) {
        $set = Get-UrlEntrySet @($Url)
        @($set.Urls).Count | Should -Be 0 -Because 'nothing broader or rewritten replaces it'
        @($set.LeftOut).Count | Should -Be 1
        $set.LeftOut[0].Group | Should -BeExactly 'URLs'
        $set.LeftOut[0].Reason | Should -Match $Reason
        $set.LeftOut[0].Value | Should -Not -Match 'secret|someone|[^\x20-\x7e]|(?i)https?://|outside\.example' -Because 'a left-out value is shown defanged and printable'
    }
    It 'lists URLs without the protocol or fragment, once, with exactly 250 characters allowed' {
        $long = 'outside.example/' + ('a' * 234)
        $set = Get-UrlEntrySet @("https://$long", 'hxxp://OTHER[.]example/Path?q=1&r=%27#frag', 'https://other.example/Path?q=1&r=%27', 'https://other.example/path?q=1&r=%27')
        $set.Urls.Count | Should -Be 3
        $set.Urls[0] | Should -BeExactly $long
        $set.Urls[1] | Should -BeExactly 'other.example/Path?q=1&r=%27'
        $set.Urls[2] | Should -BeExactly 'other.example/path?q=1&r=%27' -Because 'a path keeps its case'
        @($set.LeftOut).Count | Should -Be 0
    }
    It 'groups values by the Defender tab they go into' {
        $set = Get-QraBlockEntrySet @([pscustomobject]@{ sender = 'sender@outside.example'; sender_domain = 'outside.example'; domains = @('link.example', 'LINK.example.')
                urls = @('hxxps://link[.]example'); sha256 = @((('A' * 64) + '  invoice.exe'), 'not-a-hash') })
        $set.Addresses | Should -Be @('sender@outside.example', 'outside.example')
        $set.Urls | Should -Be @('link.example') -Because 'one form must not get the same value twice'
        $set.Files | Should -Be @('a' * 64)
        $set.LeftOut.Count | Should -Be 1
        $set.LeftOut[0].Group | Should -BeExactly 'Files'
    }
    It 'leaves out an unusable sender: <Name>' -ForEach @(
        @{ Name = 'smart quote'; Sender = ('a' + [char]0x2019 + 'b@outside.example'); Reason = 'printable ASCII' }
        @{ Name = 'line break'; Sender = "a`nb@outside.example"; Reason = 'printable ASCII' }
        @{ Name = 'space'; Sender = '"a b"@outside.example'; Reason = 'space' }
        @{ Name = 'wildcard'; Sender = 'a*@outside.example'; Reason = 'wildcard' }
        @{ Name = 'no at sign'; Sender = 'outside.example'; Reason = 'email address' }
    ) {
        $set = Get-QraBlockEntrySet @([pscustomobject]@{ sender = $Sender; sender_domain = ''; domains = @(); urls = @(); sha256 = @() })
        @($set.Addresses).Count | Should -Be 0
        $set.LeftOut[0].Group | Should -BeExactly 'Domains and addresses'
        $set.LeftOut[0].Reason | Should -Match $Reason
        $set.LeftOut[0].Value | Should -Not -Match '[^\x20-\x7e]'
    }
    It 'keeps a sender with an apostrophe' {
        (Get-QraBlockEntrySet @([pscustomobject]@{ sender = "o'brien@outside.example" })).Addresses | Should -Be "o'brien@outside.example"
    }
    It 'puts left-out values in the copied list as comments, never as values' {
        $script:ConfigFile = Join-Path $TestDrive 'tabl.json'
        '{"org_domains":["office.example"]}' | Set-Content -LiteralPath $ConfigFile
        $record = [pscustomobject]@{ final_decision = 'Delete and block'; recorded_local = '2026-12-01 09:00'
            iocs = [pscustomobject]@{ sender = 'a@outside.example'; urls = @('hxxps://outside[.]example:8443/a', 'hxxps://outside[.]example/ok') } }
        $lines = (Get-BlockListText $record) -split "`r`n"
        $lines | Should -Contain 'outside.example/ok'
        $lines | Should -Contain '# Left out - add nothing for these'
        $lines | Should -Contain '# URLs: hxxps://outside[.]example:8443/a - includes a port'
        @($lines | Where-Object { $_ -and -not $_.StartsWith('#') -and $_ -match '8443' }).Count | Should -Be 0
        $second = [pscustomobject]@{ final_decision = 'Delete and block'; recorded_local = '2026-12-01 09:05'; iocs = $record.iocs }
        $both = Get-CombinedBlockListText @($record, $second)
        @($both -split "`r`n" | Where-Object { $_ -match '8443' }).Count | Should -Be 1
    }
    It 'still explains a list where every value was left out' {
        $script:ConfigFile = Join-Path $TestDrive 'tabl-all.json'
        '{"org_domains":["office.example"]}' | Set-Content -LiteralPath $ConfigFile
        $record = [pscustomobject]@{ final_decision = 'Delete and block'; iocs = [pscustomobject]@{ urls = @('hxxps://outside[.]example:8443/a') } }
        Get-BlockListText $record | Should -Match 'includes a port'
    }
}

Describe 'Block list: characters that only look like ASCII' {
    It 'leaves out a value that holds U+<Hex>' -ForEach @(@{ Hex = '212A' }, @{ Hex = '0130' }, @{ Hex = '200B' }) {
        $c = [string][char][Convert]::ToInt32($Hex, 16)
        $set = Get-QraBlockEntrySet @([pscustomobject]@{ sender = "a$c@outside.example"; sender_domain = "outside$c.example"; domains = @("link$c.example"); urls = @("https://outside.example/$c"); sha256 = @() })
        @($set.Addresses).Count | Should -Be 0
        @($set.Urls).Count | Should -Be 0
        @($set.LeftOut).Count | Should -Be 4
        @($set.LeftOut | Where-Object { $_.Reason -ne 'not printable ASCII' }).Count | Should -Be 0
    }
}

Describe 'Block protection: ordinal comparison and punycode (A-label) matching' {
    BeforeEach {
        $script:ConfigFile = Join-Path $TestDrive ('idn-' + [guid]::NewGuid().ToString('N') + '.json')
    }
    It 'protects an organization internationalized domain in both Unicode and punycode directions' {
        '{"org_domains":["xn--bro-hoa.example","office.example"]}' | Set-Content -LiteralPath $ConfigFile
        $unicodeHost = 'b' + [char]0x00FC + 'ro.example'
        foreach ($h in $unicodeHost, "sub.$unicodeHost", 'xn--bro-hoa.example', 'sub.xn--bro-hoa.example', ($unicodeHost -replace 'example', 'office.example')) {
            $t = [pscustomobject]@{ sender = "user@$h"; sender_domain = $h; domains = @($h); urls = @("https://$h/login"); sha256 = @() }
            Get-QraBlockTargetSet $t $ConfigFile | Should -BeNullOrEmpty -Because "$h matches configured org_domains"
        }
        $outside = Get-QraBlockTargetSet ([pscustomobject]@{ sender = 'user@other.example'; sender_domain = 'other.example'; domains = @('other.example'); urls = @(); sha256 = @() }) $ConfigFile
        $outside.sender_domain | Should -BeExactly 'other.example'
    }
    It 'checks every equivalent host and skips failed conversions' {
        foreach ($domain in 'corp.example','korp.example','fass.example','xn--fa-hia.example') {
            ('{"org_domains":["' + $domain + '"]}') | Set-Content $ConfigFile
            $hosts = switch ($domain) {
                'corp.example' { 'corp.exa' + [char]0x200B + 'mple'; 'co' + [char]0x00AD + 'rp.example'; [string][char]0xff43 + 'orp.example'; 'corp' + [char]0x3002 + 'example' }
                'korp.example' { [string][char]0x212A + 'orp.example' }
                default { 'fa' + [char]0xdf + '.example' }
            }
            foreach ($h in @($hosts) + @(('bad' + [char]0xd800 + '.example'))) {
                Get-QraBlockTargetSet @{sender="a@$h";sender_domain=$h;domains=@($h);urls=@("https://$h/path")} $ConfigFile | Should -BeNullOrEmpty
            }
        }
    }
    It 'rejects a non-ASCII Kelvin sign entry in Get-QraConfiguredDomain' {
        $kelvin = [string][char]0x212A + 'orp.example'
        ('{"org_domains":["' + $kelvin + '"]}') | Set-Content -LiteralPath $ConfigFile -Encoding UTF8
        $issue = ''
        Get-QraConfiguredDomain $ConfigFile ([ref]$issue) | Should -BeNullOrEmpty
        $issue | Should -Match 'org_domains entry 1'
    }
}
