#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
# Pester 5. Step 7: reviewer name and organization domains. Stubbed Exchange cmdlets, synthetic data, no tenant, no Sandbox.

BeforeAll {
    $script:Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $script:AppDir = Join-Path $script:Repo 'src\SecurityReview\app'
    . (Join-Path $script:AppDir 'InboxWindow.ps1') -NoAutoStart

    function Get-TestFolder { (New-Item -ItemType Directory -Force -Path (Join-Path $TestDrive ([guid]::NewGuid().ToString('N')))).FullName }
    function Write-TestText([string]$Path, [string]$Text) { [IO.File]::WriteAllText($Path, $Text, (New-Object Text.UTF8Encoding($false))) }
    function Get-Text([string]$Path) { [IO.File]::ReadAllText($Path) }
    function Get-Returned([string]$Name, [string]$Type = 'Authoritative') { [pscustomobject]@{ DomainName = $Name; DomainType = $Type } }
    $script:Aumlaut = 'm' + [char]0xFC + 'nchen.example'
    $script:Arabic = -join [char[]](0x0645, 0x062B, 0x0627, 0x0644)
}

Describe 'Reviewer name: storage' {
    It 'keeps at most 100 characters and removes control and direction characters' {
        ConvertTo-QraReviewerName ('  P.' + [char]9 + [char]0x202E + ' Nguyen' + [char]13 + [char]10 + '  ') | Should -BeExactly 'P. Nguyen'
        (ConvertTo-QraReviewerName ('a' * 150)).Length | Should -Be 100
        ConvertTo-QraReviewerName (('a' * 99) + [char]::ConvertFromUtf32(0x1F600)) | Should -BeExactly ('a' * 99)
        ConvertTo-QraReviewerName '   ' | Should -BeExactly ''
    }
    It 'round-trips through settings.json and survives an option save' {
        $path = Join-Path (Get-TestFolder) 'settings.json'
        Write-QraHostSettings $path $false $true -ReviewerName 'P. Nguyen'
        Read-QraReviewerName $path | Should -BeExactly 'P. Nguyen'
        Write-QraHostSettings $path $true $false
        Read-QraReviewerName $path | Should -BeExactly 'P. Nguyen'
        (Read-QraHostSettings $path).save_reports | Should -BeTrue
        (Get-Text $path | ConvertFrom-Json).version | Should -Be 1
    }
    It 'reads an old settings file as an empty name' {
        $path = Join-Path (Get-TestFolder) 'settings.json'
        Write-TestText $path '{"version":1,"save_reports":false,"protected_client":true}'
        Read-QraReviewerName $path | Should -BeExactly ''
        (Read-QraHostSettings $path).protected_client | Should -BeTrue
    }
    It 'treats a bad settings file as an empty name, never as an error: <Case>' -ForEach @(
        @{ Case = 'broken'; Text = '{' }
        @{ Case = 'array root'; Text = '[{"reviewer_name":"x"}]' }
        @{ Case = 'number'; Text = '{"reviewer_name":5}' }
        @{ Case = 'list'; Text = '{"reviewer_name":["x"]}' }
        @{ Case = 'object'; Text = '{"reviewer_name":{"a":"x"}}' }
        @{ Case = 'over the size cap'; Text = ('{"reviewer_name":"x","pad":"' + ('y' * 20000) + '"}') }
    ) {
        $path = Join-Path (Get-TestFolder) 'settings.json'
        Write-TestText $path $Text
        Read-QraReviewerName $path | Should -BeExactly ''
        Read-QraReviewerName (Join-Path (Get-TestFolder) 'missing.json') | Should -BeExactly ''
    }
    It 'cleans and limits a name read from the file' {
        $path = Join-Path (Get-TestFolder) 'settings.json'
        Write-TestText $path ('{"reviewer_name":"A\u202e\u0007' + ('b' * 150) + '"}')
        $name = Read-QraReviewerName $path
        $name.Length | Should -Be 100
        $name | Should -BeExactly ('A' + ('b' * 99))
    }
}

Describe 'Reviewer name: Review window' {
    BeforeAll {
        $script:ReviewText = Get-Text (Join-Path $script:AppDir 'QuarantineReview.ps1')
        $ast = [Management.Automation.Language.Parser]::ParseInput($script:ReviewText, [ref]$null, [ref]$null)
        $fd = @($ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Initialize-ReviewReviewerName' }, $true))[0]
        if ($fd) { . ([scriptblock]::Create(($fd.Extent.Text -replace '^function\s+', 'function global:'))) }
        $script:Settings = Join-Path (Get-TestFolder) 'settings.json'
        Write-QraHostSettings $script:Settings $true $false -ReviewerName 'P. Nguyen'
    }
    It 'fills an empty reviewer box and never overwrites a typed name' {
        $box = @{ Text = '' }
        Initialize-ReviewReviewerName $box $script:Settings
        $box.Text | Should -BeExactly 'P. Nguyen'
        $box.Text = 'Someone else'
        Initialize-ReviewReviewerName $box $script:Settings
        $box.Text | Should -BeExactly 'Someone else'
    }
    It 'fills the box at start from the read-only tool folder and never writes settings' {
        $script:ReviewText | Should -Match 'Initialize-ReviewReviewerName \$decReviewer \(Join-Path \$ReviewRoot ''State\\settings\.json''\)'
        $script:ReviewText | Should -Not -Match 'Write-QraHostSettings'
        $script:ReviewText | Should -Match 'reviewer\s+= \$decReviewer\.Text'
    }
}

Describe 'Organization domains: checking a name' {
    It 'converts <Name> to <Expected>' -ForEach @(
        @{ Name = 'Corp.EXAMPLE'; Expected = 'corp.example' }
        @{ Name = ' corp.example. '; Expected = 'corp.example' }
        @{ Name = '*.corp.example'; Expected = 'corp.example' }
        @{ Name = 'contoso.onmicrosoft.com'; Expected = 'contoso.onmicrosoft.com' }
    ) { ConvertTo-QraDomainName $Name | Should -BeExactly $Expected }
    It 'converts a German and an Arabic name to A-labels' {
        ConvertTo-QraDomainName $script:Aumlaut | Should -BeExactly 'xn--mnchen-3ya.example'
        ConvertTo-QraDomainName "$script:Arabic.example" | Should -Match '\Axn--[a-z0-9-]+\.example\z'
    }
    It 'never maps a sharp s, final sigma or joiner to another name' {
        foreach ($char in [char]0xDF, [char]0x3C2, [char]0x200C, [char]0x200D) {
            $got = ConvertTo-QraDomainName "stra${char}e.example"
            if ($null -ne $got) { $got | Should -Match '\Axn--' }
        }
    }
    It 'refuses <Case>' -ForEach @(
        @{ Case = 'an underscore'; Name = 'corp_example' }
        @{ Case = 'a single label'; Name = 'localhost' }
        @{ Case = 'a space'; Name = 'corp .example' }
        @{ Case = 'an empty name'; Name = '' }
        @{ Case = 'a long name'; Name = ((('a' * 63) + '.') * 4) + 'example' }
        @{ Case = 'a leading hyphen'; Name = '-corp.example' }
    ) { ConvertTo-QraDomainName $Name | Should -BeNullOrEmpty }
}

Describe 'Organization domains: the list and its effect' {
    It 'checks every returned domain, marks external relay and ignores duplicates and example.com' {
        $plan = Get-QraDomainPlan -Returned @((Get-Returned 'Corp.Example'), (Get-Returned 'corp.example.'), (Get-Returned 'relay.example' 'ExternalRelay'), (Get-Returned 'example.com')) -Saved @()
        @($plan.Rows | ForEach-Object { $_.Domain }) | Should -Be @('corp.example', 'relay.example')
        @($plan.Rows | Where-Object { $_.Checked }).Count | Should -Be 2
        $plan.Rows[1].Note | Should -BeExactly 'external relay'
        $plan.Invalid | Should -BeExactly ''
    }
    It 'keeps a saved domain that was not returned, checked and marked' {
        $plan = Get-QraDomainPlan -Returned @((Get-Returned 'corp.example')) -Saved @('old.example', 'Corp.Example', 'example.com')
        @($plan.Rows | ForEach-Object { '{0}|{1}|{2}' -f $_.Domain, $_.Note, $_.Checked }) | Should -Be @('corp.example||True', 'old.example|saved earlier|True')
    }
    It 'shows a saved entry that is not a domain, unchecked and unusable' {
        $plan = Get-QraDomainPlan -Returned @((Get-Returned 'corp.example')) -Saved @('bad_entry')
        $bad = @($plan.Rows | Where-Object { $_.Domain -eq 'bad_entry' })[0]
        $bad.Checked | Should -BeFalse
        $bad.Valid | Should -BeFalse
        $plan.Invalid | Should -BeExactly ''
    }
    It 'names a returned entry that is not a domain' {
        $plan = Get-QraDomainPlan -Returned @((Get-Returned 'corp.example'), (Get-Returned 'corp_example')) -Saved @()
        $plan.Invalid | Should -BeExactly 'corp_example'
        @($plan.Rows | Where-Object { -not $_.Valid }).Count | Should -Be 1
    }
    It 'returns no rows when Microsoft 365 returns nothing' {
        @((Get-QraDomainPlan -Returned @() -Saved @('old.example')).Rows).Count | Should -Be 0
    }
    It 'states what is added and removed, and warns when all saved ones differ' {
        $plan = Get-QraDomainPlan -Returned @((Get-Returned 'a.example'), (Get-Returned 'b.example')) -Saved @('old.example')
        $e = Get-QraDomainEffect $plan.Rows @('old.example') @('a.example', 'b.example')
        $e.Line | Should -BeExactly 'Adds 2, removes 1.'
        $e.Differs | Should -BeTrue
        $e.Domains | Should -Be @('a.example', 'b.example')
        $e = Get-QraDomainEffect $plan.Rows @('old.example') @('a.example', 'old.example')
        $e.Line | Should -BeExactly 'Adds 1, removes 0.'
        $e.Unchecked | Should -BeTrue
    }
}

Describe 'Organization domains: the file' {
    It 'keeps every other field and writes one domain as an array' {
        $path = Join-Path (Get-TestFolder) 'organization.json'
        Write-TestText $path '{"_help":"h","org_domains":["old.example","two.example"],"vip_display_names":["A Person"],"extra":{"deep":{"deeper":[1,2]}}}'
        Save-QraOrgDomain -Path $path -Domains @('corp.example') -Stamp (Get-QraOrgFile $path).Stamp | Should -BeExactly 'Saved'
        $text = Get-Text $path
        $text | Should -Match '"org_domains":\s*\[\s*"corp\.example"\s*\]'
        $json = $text | ConvertFrom-Json
        $json.'_help' | Should -BeExactly 'h'
        @($json.vip_display_names) | Should -Be @('A Person')
        @($json.extra.deep.deeper) | Should -Be @(1, 2)
        @(Get-QraConfiguredDomain $path) | Should -Be @('corp.example')
        [IO.File]::ReadAllBytes($path)[0] | Should -Be 0x7B
    }
    It 'creates a missing file from the template' {
        $path = Join-Path (Get-TestFolder) 'config\organization.json'
        $file = Get-QraOrgFile $path
        $file.State | Should -BeExactly 'Missing'
        Save-QraOrgDomain -Path $path -Domains @('corp.example') -Stamp $file.Stamp | Should -BeExactly 'Saved'
        $json = Get-Text $path | ConvertFrom-Json
        @($json.org_domains) | Should -Be @('corp.example')
        @($json.m365_tenant_names) | Should -Be @('example')
    }
    It 'writes nothing over a file that is not valid JSON' -ForEach @(@{ Text = '{ "org_domains": [' }, @{ Text = '["a.example"]' }) {
        $path = Join-Path (Get-TestFolder) 'organization.json'
        Write-TestText $path $Text
        (Get-QraOrgFile $path).State | Should -BeExactly 'Invalid'
        Save-QraOrgDomain -Path $path -Domains @('corp.example') -Stamp (Get-QraOrgFile $path).Stamp | Should -BeExactly 'Invalid'
        Get-Text $path | Should -BeExactly $Text
    }
    It 'does not overwrite a file that changed since the list was loaded' {
        $path = Join-Path (Get-TestFolder) 'organization.json'
        Write-TestText $path '{"org_domains":["old.example"]}'
        $stamp = (Get-QraOrgFile $path).Stamp
        Write-TestText $path '{"org_domains":["new.example"]}'
        Save-QraOrgDomain -Path $path -Domains @('corp.example') -Stamp $stamp | Should -BeExactly 'Changed'
        @(Get-QraConfiguredDomain $path) | Should -Be @('new.example')
    }
    It 'never saves an empty list' {
        $path = Join-Path (Get-TestFolder) 'organization.json'
        Write-TestText $path '{"org_domains":["old.example"]}'
        { Save-QraOrgDomain -Path $path -Domains @() -Stamp (Get-QraOrgFile $path).Stamp } | Should -Throw
        @(Get-QraConfiguredDomain $path) | Should -Be @('old.example')
    }
}

Describe 'Organization domains: the window' {
    BeforeAll {
        function Wait-Until([scriptblock]$Cond, [int]$Ms = 20000) {
            $sw = [Diagnostics.Stopwatch]::StartNew()
            while ($sw.ElapsedMilliseconds -lt $Ms) {
                [System.Windows.Forms.Application]::DoEvents()
                Step-InboxSessionWork $script:Ctx
                if (& $Cond) { return }
                Start-Sleep -Milliseconds 20
            }
            throw "timeout: $Cond"
        }
        function Wait-Idle { Wait-Until { -not $script:Ctx.Work -and -not $script:Ctx.Disconnect } }
        function Connect-Stub([bool]$CanLoad = $true) {
            $script:Ctx.ConnectScript = [scriptblock]::Create(@"
    function global:Get-QuarantineMessage { }
    function global:Disconnect-ExchangeOnline { param(`$ConnectionId, [switch]`$Confirm, `$ErrorAction) }
    function global:Get-AcceptedDomain {
        param(`$ErrorAction)
        switch (`$State.Mode) {
            'fail'    { throw 'Transient error.' }
            'expired' { throw 'HTTP 401 the access token has expired.' }
            'denied'  { throw 'You don''t have permissions to run this.' }
            'slow'    { Start-Sleep -Milliseconds 1500 }
        }
        foreach (`$d in `$State.Domains) { [pscustomobject]@{ DomainName = `$d; DomainType = `$(if (`$d -like 'relay*') { 'ExternalRelay' } else { 'Authoritative' }) } }
    }
    if (-not `$State.ContainsKey('Domains')) { `$State.Domains = @('corp.example', 'relay.example'); `$State.Mode = '' }
    [pscustomobject]@{
        Capabilities = [pscustomobject]@{ List = `$false; Header = `$true; Export = `$false; AcceptedDomains = `$$CanLoad }
        TenantDomain = 'corp.example'; TenantKey = 'one'
    }
"@)
            Invoke-InboxConnect $script:Ctx
            Wait-Idle
        }
        function Open-Window {
            $script:Dir = Get-TestFolder
            $script:Org = Join-Path $script:Dir 'organization.json'
            $script:Ctx = Initialize-InboxWindow -Incoming (Join-Path $script:Dir 'Incoming') -Reports (Join-Path $script:Dir 'Reports') -StateDir (Join-Path $script:Dir 'State') -ConfigFile $script:Org -NoAutoStart
            $script:Ctx.ModuleInstalled = $true
            $f = $script:Ctx.Form
            $f.ShowInTaskbar = $false; $f.Opacity = 0; $f.StartPosition = 'Manual'; $f.Location = New-Object System.Drawing.Point(-32000, -32000)
            $f.Show()
        }
        function Close-Window { Close-InboxContext $script:Ctx; $script:Ctx.Form.Dispose() }
        function Open-DomainView { Show-InboxSetup $script:Ctx; $script:Ctx.Setup.Configure.PerformClick() }
        function Get-DomainList { Open-DomainView; $script:Ctx.DomainsUi.Get.PerformClick(); Wait-Idle }
        function Get-Shown { @($script:Ctx.DomainsUi.Checks | ForEach-Object { '{0}|{1}' -f $_.Text, $_.Checked }) }
    }
    BeforeEach { Open-Window }
    AfterEach { Close-Window }

    It 'shows the name and domains rows in Setup' {
        Write-TestText $script:Org '{"org_domains":["corp.example","two.example"]}'
        Write-QraHostSettings $script:Ctx.SettingsPath $true $false -ReviewerName 'P. Nguyen'
        Show-InboxSetup $script:Ctx
        $script:Ctx.Setup.Name.Text | Should -BeExactly 'P. Nguyen'
        $script:Ctx.Setup.Name.AccessibleName | Should -BeExactly 'Reviewer name'
        $script:Ctx.Setup.Name.MaxLength | Should -Be 100
        $script:Ctx.Setup.DomainsLine.Text | Should -BeExactly 'corp.example, two.example'
    }
    It 'saves the name when Setup closes, and when the window closes on Setup' {
        Show-InboxSetup $script:Ctx
        $script:Ctx.Setup.Name.Text = ' P. Nguyen '
        Hide-InboxSetup $script:Ctx
        Read-QraReviewerName $script:Ctx.SettingsPath | Should -BeExactly 'P. Nguyen'
        Show-InboxSetup $script:Ctx
        $script:Ctx.Setup.Name.Text = 'A. Rivera'
        Close-InboxContext $script:Ctx
        Read-QraReviewerName $script:Ctx.SettingsPath | Should -BeExactly 'A. Rivera'
    }
    It 'asks for sign-in when signed out' {
        Open-DomainView
        $script:Ctx.DomainsVisible | Should -BeTrue
        $script:Ctx.Ctl.Title.Text | Should -BeExactly 'Organization domains'
        $script:Ctx.DomainsUi.Heading.Text | Should -BeExactly 'Load your domains'
        $script:Ctx.DomainsUi.Primary.Text | Should -BeExactly 'Sign in'
        $script:Ctx.DomainsUi.Get.Visible | Should -BeFalse
        $script:Ctx.Ctl.List.Visible | Should -BeFalse
    }
    It 'says when the role cannot load domains, without a sign-in loop' {
        Connect-Stub $false
        Open-DomainView
        $script:Ctx.DomainsUi.Line.Text | Should -BeExactly 'Your role cannot load organization domains.'
        $script:Ctx.DomainsUi.Primary.Text | Should -BeExactly 'Edit'
        $script:Ctx.DomainsUi.Get.Visible | Should -BeFalse
    }
    It 'loads the list, writes nothing until Save domains, then uses it without a restart' {
        Write-TestText $script:Org '{"org_domains":["old.example"],"vip_display_names":[]}'
        Connect-Stub
        Get-DomainList
        Get-Shown | Should -Be @('corp.example|True', 'relay.example (external relay)|True', 'old.example (saved earlier)|True')
        $script:Ctx.DomainsUi.Effect.Text | Should -BeExactly 'Adds 2, removes 0.'
        $script:Ctx.DomainsUi.Differs.Visible | Should -BeTrue
        $script:Ctx.DomainsUi.Unchecked.Visible | Should -BeFalse
        @(Get-QraConfiguredDomain $script:Org) | Should -Be @('old.example')
        $script:Ctx.DomainsUi.Checks[2].Checked = $false
        $script:Ctx.DomainsUi.Unchecked.Text | Should -BeExactly 'Unchecked domains can appear in block lists.'
        $script:Ctx.DomainsUi.Unchecked.Visible | Should -BeTrue
        $script:Ctx.DomainsUi.Effect.Text | Should -BeExactly 'Adds 2, removes 1.'
        $script:Ctx.DomainsUi.Primary.Text | Should -BeExactly 'Save domains'
        $script:Ctx.DomainsUi.Primary.PerformClick()
        @(Get-QraConfiguredDomain $script:Org) | Should -Be @('corp.example', 'relay.example')
        @($script:Ctx.Domains) | Should -Be @('corp.example', 'relay.example')
        $script:Ctx.SetupVisible | Should -BeTrue
        $script:Ctx.DomainsVisible | Should -BeFalse
        $script:Ctx.Setup.DomainsLine.Text | Should -BeExactly 'corp.example, relay.example'
    }
    It 'turns Save domains off when nothing is checked' {
        Connect-Stub
        Get-DomainList
        foreach ($box in $script:Ctx.DomainsUi.Checks) { $box.Checked = $false }
        $script:Ctx.DomainsUi.Primary.Enabled | Should -BeFalse
    }
    It 'reloads the list instead of overwriting a file changed meanwhile' {
        Write-TestText $script:Org '{"org_domains":["old.example"]}'
        Connect-Stub
        Get-DomainList
        Write-TestText $script:Org '{"org_domains":["new.example"]}'
        $script:Ctx.DomainsUi.Primary.PerformClick()
        @(Get-QraConfiguredDomain $script:Org) | Should -Be @('new.example')
        $script:Ctx.DomainsVisible | Should -BeTrue
        $script:Ctx.DomainsUi.Message.Text | Should -BeExactly 'The settings file changed. Check the list again.'
        Get-Shown | Should -Contain 'new.example (saved earlier)|True'
    }
    It 'saves nothing when one entry is not a domain' {
        Connect-Stub
        $script:Ctx.Session.State.Domains = @('corp.example', 'corp_example')
        Get-DomainList
        $script:Ctx.DomainsUi.Message.Text | Should -BeExactly '! Nothing saved: corp_example is not a valid domain.'
        $script:Ctx.DomainsUi.Primary.Text | Should -BeExactly 'Try again'
        Test-Path -LiteralPath $script:Org | Should -BeFalse
    }
    It 'keeps saved domains and says so when the answer is <Mode>' -ForEach @(
        @{ Mode = 'empty'; Text = 'Microsoft 365 returned no domains. Nothing changed.' }
        @{ Mode = 'fail'; Text = 'Could not load domains. Try again.' }
    ) {
        Write-TestText $script:Org '{"org_domains":["old.example"]}'
        Connect-Stub
        if ($Mode -eq 'empty') { $script:Ctx.Session.State.Domains = @() } else { $script:Ctx.Session.State.Mode = $Mode }
        Get-DomainList
        $script:Ctx.DomainsUi.Message.Text | Should -BeExactly $Text
        @($script:Ctx.DomainsUi.Checks).Count | Should -Be 0
        @(Get-QraConfiguredDomain $script:Org) | Should -Be @('old.example')
    }
    It 'stops a loading call on Cancel and discards its answer' {
        Connect-Stub
        $script:Ctx.Session.State.Mode = 'slow'
        Open-DomainView
        $script:Ctx.DomainsUi.Get.PerformClick()
        $script:Ctx.DomainsUi.Line.Text | Should -BeExactly 'Loading domains...'
        $script:Ctx.DomainsUi.Cancel.PerformClick()
        $script:Ctx.SetupVisible | Should -BeTrue
        Wait-Idle
        $script:Ctx.DomainsResult | Should -BeNullOrEmpty
        $script:Ctx.DomainsVisible | Should -BeFalse
    }
    It 'discards the answer after sign-out during the call' {
        Connect-Stub
        $script:Ctx.Session.State.Mode = 'slow'
        Open-DomainView
        $script:Ctx.DomainsUi.Get.PerformClick()
        Invoke-InboxSignOut $script:Ctx
        Wait-Idle
        $script:Ctx.DomainsResult | Should -BeNullOrEmpty
        $script:Ctx.DomainsUi.Heading.Text | Should -BeExactly 'Load your domains'
    }
    It 'goes back to sign-in when the session expired' {
        Connect-Stub
        $script:Ctx.Session.State.Mode = 'expired'
        Get-DomainList
        $script:Ctx.Phase | Should -BeExactly 'SessionExpired'
        $script:Ctx.DomainsUi.Primary.Text | Should -BeExactly 'Sign in'
    }
    It 'records that the role cannot load when Exchange refuses the call' {
        Connect-Stub
        $script:Ctx.Session.State.Mode = 'denied'
        Get-DomainList
        $script:Ctx.Capabilities.AcceptedDomains | Should -BeFalse
        $script:Ctx.DomainsUi.Line.Text | Should -BeExactly 'Your role cannot load organization domains.'
    }
    It 'leaves an invalid settings file alone and offers to open it' {
        Write-TestText $script:Org '{ broken'
        Connect-Stub
        Open-DomainView
        $script:Ctx.DomainsUi.Line.Text | Should -BeExactly 'organization.json is not valid. Nothing changed.'
        $script:Ctx.DomainsUi.Primary.Text | Should -BeExactly 'Edit'
        Get-Text $script:Org | Should -BeExactly '{ broken'
    }
    It 'keeps Save domains on screen with a long list at 1366x768 125%' {
        Connect-Stub
        $script:Ctx.Session.State.Domains = @(1..40 | ForEach-Object { "d$_.example" })
        $script:Ctx.Form.ClientSize = New-Object Drawing.Size((S 1076), (S 561))
        Get-DomainList
        $ui = $script:Ctx.DomainsUi
        @($ui.Checks).Count | Should -Be 40
        $ui.Box.AutoScroll | Should -BeTrue
        $ui.Box.VerticalScroll.Visible | Should -BeTrue
        $ui.Primary.Bottom | Should -BeLessOrEqual $ui.Card.ClientSize.Height
        $ui.Card.Bottom | Should -BeLessOrEqual $ui.Panel.Height
    }
    It 'leads from the Header check line to Setup' {
        Connect-Stub
        $analysis = Get-QraHeaderAnalysis -Header "From: a@x.example`r`n" -OrgDomains @()
        $model = Get-QraHeaderViewModel -Analysis $analysis -Header 'From: a@x.example' -HasDomains $false
        @($model.Reasons) | Should -Contain 'Sender ownership unknown: add organization domains in Setup.'
        $script:Ctx.Rows = @([pscustomobject]@{ Key = 'k'; Subject = 's'; Status = 'New'; HasLocalPackage = $false; Sha256 = ''; Identity = ''; IsLocal = $false })
        $script:Ctx.HeaderView = @{ Key = 'k'; HasDomains = $false; Analysis = $analysis; Header = 'From: a@x.example'; Truncated = $false }
        $script:Ctx.HeaderKey = 'k'
        Show-InboxHeaderView $script:Ctx
        $link = @($script:Ctx.HeaderUi.Reasons | Where-Object { $_.Text -eq 'Sender ownership unknown: add organization domains in Setup.' })[0]
        $link | Should -BeOfType ([Windows.Forms.Button])
        $link.PerformClick()
        $script:Ctx.SetupVisible | Should -BeTrue
        $script:Ctx.HeaderVisible | Should -BeFalse
    }
}
