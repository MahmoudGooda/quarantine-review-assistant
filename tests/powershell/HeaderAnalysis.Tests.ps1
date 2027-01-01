#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
# Pester 5. Host header analysis (app/HeaderAnalysis.ps1): the same vectors as tests/test_header_vectors.py.

BeforeDiscovery {
    $dir = Join-Path (Split-Path -Parent $PSScriptRoot) 'vectors\headers'
    $script:VectorCases = @(Get-ChildItem -LiteralPath $dir -Filter *.json | Sort-Object Name | ForEach-Object { @{ Name = $_.BaseName; Path = $_.FullName } })
}

BeforeAll {
    $script:Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $script:App = Join-Path $script:Repo 'src\SecurityReview\app'
    Add-Type -AssemblyName System.Drawing
    . (Join-Path $script:App 'QraUi.ps1')
    . (Join-Path $script:App 'HeaderAnalysis.ps1')

    function Get-VectorText($v) {
        $lines = @($v.header)
        if ($v.pad) { $lines += @(1..$v.pad.count | ForEach-Object { $v.pad.line }); $lines += @($v.pad.then) }
        $lines -join "`r`n"
    }
    # The domains reach the parser the way they do on the host: through the validated config loader.
    function Get-VectorDomain($v) {
        $config = Join-Path $TestDrive ('org-' + [guid]::NewGuid().ToString('N') + '.json')
        $settings = [ordered]@{}
        if ($null -ne $v.orgDomains) { $settings.org_domains = @($v.orgDomains) }
        [IO.File]::WriteAllText($config, (ConvertTo-Json -InputObject $settings -Depth 4), (New-Object Text.UTF8Encoding($false)))
        Get-QraConfiguredDomain $config
    }
    function Assert-Subset($expected, $actual, [string]$path) {
        if ($null -eq $expected) { ($null -eq $actual) | Should -BeTrue -Because "$path should be null but was '$actual'"; return }
        if ($expected -is [array]) {
            @($actual).Count | Should -Be $expected.Count -Because "$path was: $(@($actual) -join ', ')"
            for ($i = 0; $i -lt $expected.Count; $i++) { Assert-Subset $expected[$i] @($actual)[$i] "$path[$i]" }
            return
        }
        if ($expected -is [pscustomobject]) {
            foreach ($p in $expected.PSObject.Properties) {
                $actual.PSObject.Properties[$p.Name] | Should -Not -BeNullOrEmpty -Because "$path.$($p.Name) is missing"
                Assert-Subset $p.Value $actual.($p.Name) "$path.$($p.Name)"
            }
            return
        }
        ($null -ne $actual) | Should -BeTrue -Because "$path should be '$expected' but was null"
        ($actual -is [bool]) | Should -Be ($expected -is [bool]) -Because "$path type"
        "$actual" | Should -BeExactly "$expected" -Because $path
    }
}

Describe 'Header analysis: shared vectors' {
    It 'there are vectors' {
        @(Get-ChildItem -LiteralPath (Join-Path (Split-Path -Parent $PSScriptRoot) 'vectors\headers') -Filter *.json).Count | Should -BeGreaterOrEqual 28
    }
    It '<Name>' -ForEach $script:VectorCases {
        $v = [IO.File]::ReadAllText($Path) | ConvertFrom-Json
        $result = Get-QraHeaderAnalysis -Header (Get-VectorText $v) -OrgDomains @(Get-VectorDomain $v)
        Assert-Subset $v.expected $result $Name
    }
    It 'maps compauth reason code <code>' -ForEach @(
        @{ code = '';    expected = '' }
        @{ code = '000'; expected = 'fail: explicit authentication failed (000)' }
        @{ code = '001'; expected = 'fail: implicit authentication failed (001)' }
        @{ code = '002'; expected = 'fail: spoofed sender prohibited by organization policy (002)' }
        @{ code = '010'; expected = 'fail: DMARC failed for an accepted domain in your organization (010)' }
        @{ code = '100'; expected = 'pass: SPF or DKIM passed with aligned domains (100)' }
        @{ code = '130'; expected = 'pass: trusted ARC sealer overrode DMARC failure (130)' }
        @{ code = '199'; expected = 'pass: passed explicit or implicit authentication (199)' }
        @{ code = '201'; expected = 'softpass: From domain PTR aligns with connecting IP PTR subnet (201)' }
        @{ code = '299'; expected = 'softpass: soft-passed implicit authentication (299)' }
        @{ code = '301'; expected = 'none: not checked for composite authentication (301)' }
        @{ code = '401'; expected = 'none: bypassed composite authentication (401)' }
        @{ code = '501'; expected = 'none: valid NDR with prior sender-recipient contact (501)' }
        @{ code = '601'; expected = 'fail: intra-org spoofing of an accepted domain (601)' }
        @{ code = '699'; expected = 'fail: implicit authentication failed (699)' }
        @{ code = '701'; expected = 'pass: organization has history of legitimate mail from this infrastructure (701)' }
        @{ code = '799'; expected = 'pass: passed implicit authentication (799)' }
        @{ code = '905'; expected = 'none: DMARC not enforced due to complex routing (905)' }
        @{ code = '999'; expected = 'none: bypassed composite authentication (999)' }
        @{ code = '099'; expected = 'not documented (099)' }
        @{ code = '599'; expected = 'not documented (599)' }
        @{ code = '888'; expected = 'not documented (888)' }
    ) {
        Get-QraHaCompauthReason $code | Should -BeExactly $expected
    }
    It 'turns a clean header marked -Truncated into look_closer with HEADER_CUT' {
        $clean = @(
            'From: sender@corp.example'
            'Subject: Quarterly update'
            'Authentication-Results: spf=pass; dkim=pass; dmarc=pass; compauth=pass reason=100'
        ) -join "`r`n"
        $normal = Get-QraHeaderAnalysis -Header $clean -OrgDomains @('corp.example')
        $normal.verdict | Should -Be 'no_flags'
        $normal.truncated | Should -BeFalse

        $cut = Get-QraHeaderAnalysis -Header $clean -OrgDomains @('corp.example') -Truncated
        $cut.verdict | Should -Be 'look_closer'
        $cut.truncated | Should -BeTrue
        $cut.ownership | Should -Be 'unknown'
        $cut.flags | Should -Contain 'HEADER_CUT'

        $bad = @(
            'From: billing@invoice-pay.example'
            'Subject: Urgent invoice'
            'Authentication-Results: mx.example; spf=fail; dmarc=fail; compauth=fail reason=000'
        ) -join "`r`n"
        $badCut = Get-QraHeaderAnalysis -Header $bad -OrgDomains @('corp.example') -Truncated
        $badCut.verdict | Should -Be 'problems'
        $badCut.truncated | Should -BeTrue
        $badCut.flags | Should -Contain 'HEADER_CUT'
    }
}

Describe 'Header analysis: boundary' {
    It 'is pure: no window, no Exchange, no network, no process' {
        $text = [IO.File]::ReadAllText((Join-Path $script:App 'HeaderAnalysis.ps1'))
        $text | Should -Not -Match '(?i)System\.Windows|Invoke-(WebRequest|RestMethod|Expression)|Net\.(WebClient|Http|Sockets|Dns)|Resolve-DnsName|Start-Process|Set-Content|Out-File|WriteAll|-Quarantine|ExchangeOnline|Add-Type'
    }
    It 'is ASCII with a UTF-8 BOM and CRLF' {
        $bytes = [IO.File]::ReadAllBytes((Join-Path $script:App 'HeaderAnalysis.ps1'))
        $bytes[0..2] -join ',' | Should -Be '239,187,191'
        @($bytes[3..($bytes.Count - 1)] | Where-Object { $_ -gt 127 }).Count | Should -Be 0
        [Text.Encoding]::ASCII.GetString($bytes) | Should -Not -Match "(?<!`r)`n"
    }
}
