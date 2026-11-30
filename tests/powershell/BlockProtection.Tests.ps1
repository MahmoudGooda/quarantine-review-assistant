#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeAll {
    $repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $names = @('Get-QraConfiguredDomain', 'Get-QraBlockTargetSet', 'Get-QraBlockReason', 'New-Check', 'Get-OrgConfigCheck', 'Test-DecisionHasIocs',
        'Get-BlockListText', 'Get-CombinedBlockListText', 'Get-VerifiedBlockList',
        'Get-DecisionInputHash', 'Read-DecisionMap', 'Get-IncomingPackages',
        'Get-IncomingPackageKey', 'Get-IncomingFileKey')
    foreach ($file in 'QraUi.ps1', 'Launcher.ps1') {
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
