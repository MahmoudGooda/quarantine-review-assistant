#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
# Pester 5. The shared block list helpers (5b-1): old launcher parity, the batch model and the verification before a copy.

BeforeAll {
    $repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $names = @('Get-QraConfiguredDomain', 'Get-QraBlockTargetSet', 'Get-QraBlockReason', 'Get-QraUrlEntryProblem', 'Format-QraLeftOutValue',
        'Get-QraBlockEntrySet', 'Format-BlockTime', 'Format-BlockListText', 'Get-BlockListText', 'Get-CombinedBlockListText', 'Get-VerifiedBlockList',
        'Get-DecisionInputHash', 'Read-DecisionMap', 'Get-IncomingPackages', 'Get-IncomingPackageKey', 'Get-IncomingFileKey',
        'Get-QraVerifiedDecision', 'Get-QraBlockModel', 'Get-QraVerifiedBlockModel', 'Get-QraBlockHelpText')
    foreach ($file in 'QraUi.ps1', 'Launcher.ps1', 'BlockList.ps1') {
        $path = Join-Path $repo "src/SecurityReview/app/$file"
        if (-not (Test-Path -LiteralPath $path)) { continue }
        $ast = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$null)
        foreach ($fn in $ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
            if ($fn.Name -in $names) { . ([scriptblock]::Create($fn.Extent.Text)) }
        }
    }

    function Get-TestCase([hashtable]$Iocs, [string]$Name = 'one.eml', [string]$Decision = 'Delete and block', [string]$Root = '') {
        if (-not $Root) { $Root = Join-Path $TestDrive ([guid]::NewGuid().ToString('N')) }
        $inc = Join-Path $Root 'Incoming'; $rep = Join-Path $Root 'Reports'
        New-Item -ItemType Directory -Force -Path $inc, $rep | Out-Null
        $file = Join-Path $inc $Name
        [IO.File]::WriteAllText($file, "synthetic $Name")
        $hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
        $record = [ordered]@{ record_complete = $true; input_sha256 = $hash; final_decision = $Decision; recorded_local = '2026-12-24 10:00'; iocs = $Iocs }
        $record | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $rep "Decision-$Name.json") -Encoding UTF8
        [pscustomobject]@{ Root = $Root; Incoming = $inc; Reports = $rep; File = $file; Hash = $hash; Record = (Read-DecisionMap $rep)[$hash] }
    }
    function Get-TestIoc([int]$Links = 1, [int]$Hashes = 1) {
        @{ sender = 'billing@invoice-pay.example'; sender_domain = 'invoice-pay.example'
           domains = @(if ($Links) { 1..$Links | ForEach-Object { "l$_.bad.example" } }); urls = @()
           sha256 = @(if ($Hashes) { 1..$Hashes | ForEach-Object { '{0:x64}' -f $_ } }); not_blocked = @() }
    }
}

Describe 'Old launcher output' {
    BeforeAll {
        $script:ConfigFile = Join-Path $TestDrive 'org.json'
        '{"org_domains":["corp.example"]}' | Set-Content -LiteralPath $ConfigFile
    }
    It 'is unchanged for two verified decisions with a left-out value' {
        $a = Get-TestCase @{ sender = 'Billing@invoice-pay.example'; sender_domain = 'invoice-pay.example'; domains = @('files.invoice-pay.example', 'corp.example')
            urls = @('hxxps://files[.]invoice-pay[.]example/inv', 'hxxp://files[.]invoice-pay[.]example:8443/inv'); sha256 = @('A' * 64); not_blocked = @() }
        $b = Get-TestCase @{ sender = 'ship@parcel.example'; sender_domain = 'parcel.example'; domains = @(); urls = @(); sha256 = @(); not_blocked = @() } 'two.eml' 'Delete and block' $a.Root
        $expected = @(
            '# Block list from Quarantine Review Assistant - 2 decisions, newest recorded 2026-12-24 10:00'
            '# Paste into Defender > Policies & rules > Threat policies > Tenant Allow/Block Lists (block).', ''
            '# Sender', 'billing@invoice-pay.example', 'ship@parcel.example', ''
            '# Sender domain', 'invoice-pay.example', 'parcel.example', ''
            '# Link domains (URLs tab)', 'files.invoice-pay.example', ''
            '# Full URLs (live - do not click)', 'files.invoice-pay.example/inv', ''
            '# File SHA256 (Files tab)', ('a' * 64), ''
            '# Left out - add nothing for these'
            '# URLs: hxxp://files[.]invoice-pay[.]example:8443/inv - includes a port'
        ) -join "`r`n"
        Get-VerifiedBlockList $a.Incoming $a.Reports @($a.Record, $b.Record) | Should -BeExactly $expected
    }
}

Describe 'Block model' {
    BeforeAll {
        $script:ConfigFile = Join-Path $TestDrive 'org.json'
        '{"org_domains":["corp.example"]}' | Set-Content -LiteralPath $ConfigFile
    }
    It 'splits <Count> URL values into batches <Labels>' -ForEach @(
        @{ Count = 0; Labels = '' }, @{ Count = 1; Labels = 'Copy' }, @{ Count = 20; Labels = 'Copy' }, @{ Count = 21; Labels = 'Copy 1-20,Copy 21-21' },
        @{ Count = 23; Labels = 'Copy 1-20,Copy 21-23' }, @{ Count = 40; Labels = 'Copy 1-20,Copy 21-40' }, @{ Count = 41; Labels = 'Copy 1-20,Copy 21-40,Copy 41-41' }
    ) {
        $m = Get-QraBlockModel (Get-TestCase (Get-TestIoc -Links $Count)).Record $ConfigFile
        $urls = @($m.Groups | Where-Object Name -eq 'URLs')
        @($urls.Batches.Label) -join ',' | Should -Be $Labels
        @($urls | ForEach-Object Batches | ForEach-Object Values).Count | Should -Be $Count
        foreach ($batch in @($urls | ForEach-Object Batches)) { @($batch.Values).Count | Should -BeLessOrEqual 20 }
    }

    It 'batches each tab on its own and keeps the order' {
        $m = Get-QraBlockModel (Get-TestCase (Get-TestIoc -Links 2 -Hashes 23)).Record $ConfigFile
        @($m.Groups.Name) -join ',' | Should -Be 'Domains and addresses,URLs,Files'
        @($m.Groups[0].Batches.Label) -join ',' | Should -Be 'Copy'
        @($m.Groups[2].Batches.Label) -join ',' | Should -Be 'Copy 1-20,Copy 21-23'
        $m.Groups[2].Batches[1].Values[0] | Should -Be ('{0:x64}' -f 21)
    }

    It 'holds exactly the values of the old launcher text, shows them defanged and never offers a left-out value' {
        $iocs = Get-TestIoc -Links 2
        $iocs.urls = @('hxxp://l1[.]bad[.]example:8443/x', 'hxxps://l1[.]bad[.]example/Path')
        $iocs.domains += 'mail.corp.example'
        $case = Get-TestCase $iocs
        $m = Get-QraBlockModel $case.Record $ConfigFile
        $copied = @($m.Groups | ForEach-Object { $_.Batches } | ForEach-Object { $_.Values })
        $legacy = @((Get-BlockListText $case.Record) -split "`r`n" | Where-Object { $_ -and $_ -notlike '#*' })
        ($copied | Sort-Object) -join '|' | Should -BeExactly (($legacy | Sort-Object) -join '|')
        $copied -join ' ' | Should -Not -Match '#|\[\.\]|8443|corp\.example'
        $m.Groups[0].Shown[0] | Should -Be 'billing@invoice-pay[.]example'
        ($m.Groups.Shown -join ' ') | Should -Not -Match 'bad\.example|invoice-pay\.example'
        $m.LeftOut.Count | Should -Be 1
        $m.LeftOut[0].Reason | Should -Be 'includes a port'
    }

    It 'gives the reason and no groups when nothing may be blocked' {
        $m = Get-QraBlockModel (Get-TestCase @{ sender = 'a@corp.example'; sender_domain = 'corp.example'; domains = @(); urls = @(); sha256 = @() }).Record $ConfigFile
        $m.Groups.Count | Should -Be 0
        $m.Reason | Should -Be 'No blockable values (all protected or none found).'
    }

    It 'is nothing for another decision' {
        Get-QraBlockModel (Get-TestCase (Get-TestIoc) 'keep.eml' 'Keep in quarantine').Record $ConfigFile | Should -BeNullOrEmpty
    }

    It 'explains the Defender steps in short lines and never says to submit for you' {
        foreach ($line in (Get-QraBlockHelpText) -split "`n") { @($line.Trim() -split '\s+').Count | Should -BeLessOrEqual 20 }
        Get-QraBlockHelpText | Should -Match 'Tenant Allow/Block'
    }
}

Describe 'Verification before a copy' {
    BeforeEach {
        $script:ConfigFile = Join-Path $TestDrive 'org.json'
        '{"org_domains":["corp.example"]}' | Set-Content -LiteralPath $ConfigFile
        $script:case = Get-TestCase (Get-TestIoc -Links 3)
        $script:shown = (Get-QraBlockModel $case.Record $ConfigFile).Signature
        function Get-Now { Get-QraVerifiedBlockModel $case.Incoming $case.Reports $ConfigFile $case.Hash }
    }
    It 'gives the same values while nothing changed' { (Get-Now).Signature | Should -BeExactly $shown }
    It 'gives nothing when the file is gone' { Remove-Item -LiteralPath $case.File; Get-Now | Should -BeNullOrEmpty }
    It 'gives nothing when the file changed' { Add-Content -LiteralPath $case.File -Value 'x'; Get-Now | Should -BeNullOrEmpty }
    It 'gives nothing when the file is locked' {
        $lock = [IO.File]::Open($case.File, 'Open', 'ReadWrite', 'None')
        try { Get-Now | Should -BeNullOrEmpty } finally { $lock.Dispose() }
    }
    It 'gives nothing when the record is gone or incomplete' {
        Get-ChildItem -LiteralPath $case.Reports | ForEach-Object { '{"record_complete":false}' | Set-Content -LiteralPath $_.FullName }
        Get-Now | Should -BeNullOrEmpty
    }
    It 'gives other values or nothing when the policy changed' {
        '{"org_domains":["corp.example","invoice-pay.example"]}' | Set-Content -LiteralPath $ConfigFile
        (Get-Now).Signature | Should -Not -BeExactly $shown
        Remove-Item -LiteralPath $ConfigFile
        (Get-Now).Groups.Count | Should -Be 0
    }
    It 'gives nothing when a newer decision replaces the block decision' {
        $r = [ordered]@{ record_complete = $true; input_sha256 = $case.Hash; final_decision = 'Keep in quarantine' }
        $r | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $case.Reports 'Decision-zz.json')
        (Get-Item -LiteralPath (Join-Path $case.Reports 'Decision-zz.json')).LastWriteTimeUtc = [datetime]::UtcNow.AddMinutes(1)
        Get-Now | Should -BeNullOrEmpty
    }
}
