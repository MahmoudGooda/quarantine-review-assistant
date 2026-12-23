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
