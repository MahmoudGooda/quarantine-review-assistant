#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter','',Scope='Function',Target='Get-TenantAllowBlockListItems|New-TenantAllowBlockListItems|Remove-TenantAllowBlockListItems',Justification='Mock cmdlet signature must match the service API; no tenant calls are made.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns','',Scope='Function',Target='Get-TenantAllowBlockListItems|New-TenantAllowBlockListItems|Remove-TenantAllowBlockListItems',Justification='Mock cmdlet signature must match the service API; no tenant calls are made.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions','',Scope='Function',Target='Get-TenantAllowBlockListItems|New-TenantAllowBlockListItems|Remove-TenantAllowBlockListItems',Justification='Mock cmdlet signature must match the service API; no tenant calls are made.')]
param()
BeforeAll {
    $script:Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    . (Join-Path $script:Repo 'src/SecurityReview/app/QraUi.ps1')
    $response = Join-Path $script:Repo 'src/SecurityReview/app/ResponsePack.ps1'
    if (Test-Path $response) { . $response }
    $script:RpReportsDir = Join-Path $TestDrive 'Reports'
    $script:Labels = @('Delete and block','Release (false positive, submitted to Microsoft)','Release to user (bulk / marketing)','Delete (unwanted, no block)','Keep quarantined (pending verification)')
}
Describe 'Response feedback' {
    It 'does not require another review when saved targets exist and host config is unusable' {
        $record = @{final_decision='Delete and block';iocs=@{sender='sender@outside.example'}}
        Get-QraBlockReason $record (Join-Path $TestDrive 'missing.json') | Should -BeExactly 'No block entries: organization domains not configured. Set org_domains on the host.'
    }
    It 'uses warning color for both no-block messages' {
        $review = Get-Content (Join-Path $script:Repo 'src/SecurityReview/app/QuarantineReview.ps1') -Raw
        $hostUi = Get-Content (Join-Path $script:Repo 'src/SecurityReview/app/Launcher.ps1') -Raw
        $review | Should -Match '\$decRecorded.ForeColor = .*\$C.Warning'
        $hostUi | Should -Match '\$blockCopyReason = .*\$C.Warning'
    }
}
Describe 'Response decisions and state' {
    It 'provides a notice and checklist for every exact dropdown key' {
        foreach ($label in $Labels) {
            $response = Get-RpDecision $label
            $response.Notice | Should -Match '\{recipient\}'
            $response.Notice | Should -Match 'clicked or replied'
            @($response.Steps).Count | Should -BeGreaterThan 2
            foreach ($step in $response.Steps) {
                if ($step.Id -in 'notify','record') { $step.Url | Should -BeNullOrEmpty -Because "$label/$($step.Id) is a QRA action" }
                else { $step.Url | Should -Match '^https://learn.microsoft.com/' }
            }
            @($response.Steps | Where-Object Id -eq 'block').Count | Should -Be $(if($label -eq 'Delete and block'){1}else{0})
        }
    }
    It 'maps legacy Delete to unwanted without a block step' {
        (Get-RpDecision 'Delete').Label | Should -BeExactly 'Delete (unwanted, no block)'
        @((Get-RpDecision 'Delete').Steps | Where-Object Id -eq 'block').Count | Should -Be 0
    }
    It 'refuses unknown labels' { {Get-RpDecision 'unexpected'} | Should -Throw }
    It 'orders Delete and block: submit, block, quarantine, copies, notify, record' {
        ((Get-RpDecision 'Delete and block').Steps.Id -join ',') | Should -BeExactly 'submit,block,quarantine,copies,notify,record'
    }
    It 'declares a direction in the English locale and refuses a locale without one' {
        (Get-RpDecision 'Delete and block').Direction | Should -BeExactly 'ltr'
        $real = $script:RpRoot
        try {
            $script:RpRoot = Join-Path $TestDrive 'nodirection'
            New-Item -ItemType Directory -Force (Join-Path $script:RpRoot 'locales') | Out-Null
            '{"decisions":{"Delete and block":{"Notice":"n","Steps":[]}}}' | Set-Content (Join-Path $script:RpRoot 'locales/xx.json')
            { Get-RpDecision 'Delete and block' 'xx' } | Should -Throw "*locale 'xx'*direction*ltr*rtl*"
        } finally { $script:RpRoot = $real }
    }
    It 'keeps response files beside the configured Reports folder, even for a record in a subfolder of it' {
        $real = $script:RpReportsDir
        try {
            $script:RpReportsDir = Join-Path $TestDrive 'tool\Reports'
            foreach ($record in 'tool\Reports\Decision-demo.json', 'tool\Reports\older\2026\Decision-demo.json') {
                Get-RpFolder (Join-Path $TestDrive $record) | Should -BeExactly (Join-Path $TestDrive 'tool\Responses\Decision-demo')
            }
        } finally { $script:RpReportsDir = $real }
    }
    It 'saves a pack for a record in a subfolder of Reports outside Reports' {
        $path = Join-Path $TestDrive 'Reports\older\Decision-nested.json'
        New-Item -ItemType Directory -Force (Split-Path $path) | Out-Null
        [IO.File]::WriteAllText($path,'{"final_decision":"Delete and block"}')
        $v = [pscustomobject]@{Record=[pscustomobject]@{final_decision='Delete and block'};RecordPath=$path;RecordDigest=(Get-RpDigest $path);Targets=[pscustomobject]@{sha256=@('a'*64)}}
        (Save-RpPack $v (New-RpManifest $v)).Folder | Should -BeLike (Join-Path $TestDrive 'Responses\Decision-nested\block-*')
        (Save-RpState $path (New-RpState $path)) | Should -BeExactly (Join-Path $TestDrive 'Responses\Decision-nested\progress.json')
        @(Get-ChildItem (Join-Path $TestDrive 'Reports') -Recurse -Include 'block.ps1','progress.json','latest-block.json').Count | Should -Be 0
    }
    It 'refuses a response folder inside Reports, or no configured Reports folder' {
        $real = $script:RpReportsDir
        try {
            $script:RpReportsDir = Join-Path $TestDrive 'tool\Responses'
            { Get-RpFolder (Join-Path $script:RpReportsDir 'Decision-demo.json') } | Should -Throw '*inside Reports*'
            $script:RpReportsDir = ''
            { Get-RpFolder (Join-Path $TestDrive 'Reports\Decision-demo.json') } | Should -Throw '*Reports folder is not configured*'
        } finally { $script:RpReportsDir = $real }
    }
    It 'is given the Reports folder by the launcher' {
        [IO.File]::ReadAllText((Join-Path $script:Repo 'src/SecurityReview/app/Launcher.ps1')) | Should -Match '(?m)^\$script:RpReportsDir = \$Reports\r?$'
    }
    It 'writes progress separately without touching the decision and without a BOM' {
        $path = Join-Path $TestDrive 'Reports\Decision-demo.json'
        New-Item -ItemType Directory -Force (Split-Path $path) | Out-Null
        [IO.File]::WriteAllText($path,'{"final_decision":"Delete and block"}')
        $before = (Get-FileHash $path).Hash
        $state = New-RpState $path
        $state.Checklist.Count | Should -BeGreaterThan 2
        $state.Checklist[0].Url | Should -Match '^https://learn.microsoft.com/'
        $state.Steps['notify'] = $true
        $saved = Save-RpState $path $state
        $saved | Should -BeExactly (Join-Path $TestDrive 'Responses\Decision-demo\progress.json')
        (Get-FileHash $path).Hash | Should -Be $before
        $bytes = [IO.File]::ReadAllBytes($saved)
        ($bytes[0..2] -join ',') | Should -Not -Be '239,187,191'
        (Read-RpState $path).Steps['notify'] | Should -BeTrue
        [IO.File]::WriteAllText($path,'{"final_decision":"Delete"}')
        (Read-RpState $path).Stale | Should -BeTrue
    }
}
Describe 'Response manifest and generated script' {
    BeforeEach {
        $script:RpConfig = Join-Path $TestDrive 'org.json'
        '{"org_domains":["office.example"]}' | Set-Content $RpConfig
        $script:RpRecordPath = Join-Path $TestDrive 'Reports\Decision-demo.json'
        New-Item -ItemType Directory -Force (Split-Path $RpRecordPath) | Out-Null
        $script:RpRecord = [pscustomobject]@{final_decision='Delete and block';record_complete=$true;input_sha256=('b'*64);iocs=@{
            sender="o'cash`$``;@outside.example"; sender_domain='outside.example';domains=@('tenant.hosting.example');
            urls=@("hxxps://outside[.]example/Cash`$``;",'https://sub.office.example/private','https://tenant.hosting.example/exact');
            sha256=@('a'*64);origin_ip='192.0.2.1';not_blocked=@('hosting.example') }}
        [IO.File]::WriteAllText($RpRecordPath,($RpRecord | ConvertTo-Json -Depth 8))
        $script:RpVerified = [pscustomobject]@{Record=$RpRecord;RecordPath=$RpRecordPath;RecordDigest=(Get-RpDigest $RpRecordPath);Targets=(Get-QraBlockTargetSet $RpRecord.iocs $RpConfig)}
    }
    It 'uses only exact sender, URL host/path and hash by default' {
        $m=New-RpManifest $RpVerified
        @($m.Entries).Count | Should -Be 4
        @($m.Entries|Where-Object Type -eq 'Sender').Count | Should -Be 1
        ($m.Entries.Value -join ',') | Should -Not -Match 'office.example|192.0.2.1'
        $m.Entries.Value | Should -Contain 'tenant.hosting.example/exact'
        $m.Entries.Value | Should -Not -Contain 'hosting.example'
        $m.Entries.Value | Should -Not -Contain 'outside.example'
        $m.Entries.Value | Should -Contain "outside.example/Cash`$``;"
    }
    It 'requires explicit validated per-decision domain choices' {
        $m=New-RpManifest $RpVerified @('Sender:outside.example','Url:tenant.hosting.example')
        @($m.Entries).Count | Should -Be 6
        {New-RpManifest $RpVerified @('Url:hosting.example')} | Should -Throw
        {New-RpManifest $RpVerified @('Sender:*.outside.example')} | Should -Throw
        {New-RpManifest $RpVerified @('Url:outside.example')} | Should -Throw -Because 'a choice never switches list type'
    }
    It 'refuses all non-block decisions including legacy Delete' {
        foreach($label in @($Labels|Where-Object {$_ -ne 'Delete and block'}) + @('Delete')) {
            $RpVerified.Record.final_decision=$label
            @( (New-RpManifest $RpVerified).Entries ).Count | Should -Be 0
        }
    }
    It 'adds only the chosen list type when sender and link domain are the same name' {
        $RpVerified.Targets.domains = @('outside.example')
        $m=New-RpManifest $RpVerified @('Url:outside.example')
        @($m.Entries|Where-Object {$_.Value -ceq 'outside.example'}).Type | Should -Be 'Url'
    }
    It 'saves under <tool>\Responses and checks staleness there' {
        $saved=Save-RpPack $RpVerified (New-RpManifest $RpVerified)
        $saved.Folder | Should -BeLike (Join-Path $TestDrive 'Responses\Decision-demo\block-*')
        Join-Path $TestDrive 'Responses\Decision-demo\latest-block.json' | Should -Exist
        Join-Path $TestDrive 'Reports\Responses' | Should -Not -Exist
        $check=Test-RpPackStale $RpRecordPath $RpVerified
        $check.Stale | Should -BeFalse
        $check.Folder | Should -BeExactly $saved.Folder
    }
    It 'writes matching portal and script entries with digests and safe literal quoting' {
        $m=New-RpManifest $RpVerified
        $saved=Save-RpPack $RpVerified $m
        $scriptText=[IO.File]::ReadAllText($saved.Script)
        $scriptText | Should -Match ([regex]::Escape($m.RecordDigest))
        $scriptText | Should -Match ([regex]::Escape($m.ManifestDigest))
        $scriptText | Should -Match 'whole message fails for all recipients'
        ([IO.File]::ReadAllBytes($saved.Script)[0..2] -join ',') | Should -Be '239,187,191'
        foreach($path in $saved.Portal,$saved.Manifest) {([IO.File]::ReadAllBytes($path)[0..2] -join ',') | Should -Not -Be '239,187,191'}
        $preview=@(& $saved.Script -Mode Preview)
        @($preview).Count | Should -Be 4
        $preview.Value | Should -Contain "o'cash`$``;@outside.example"
        $preview.Value | Should -Contain "outside.example/Cash`$``;"
        foreach($e in $m.Entries) {[IO.File]::ReadAllText($saved.Portal) | Should -Match ([regex]::Escape($e.Value))}
        (Test-RpPackStale $RpRecordPath).Stale | Should -BeFalse
        [IO.File]::AppendAllText($RpRecordPath,' ')
        (Test-RpPackStale $RpRecordPath).Stale | Should -BeTrue
    }
    It 'marks modified manifest, missing script and changed protected targets stale' {
        $m=New-RpManifest $RpVerified
        $saved=Save-RpPack $RpVerified $m
        $changed=[IO.File]::ReadAllText($saved.Manifest)|ConvertFrom-Json
        $changed.Entries[0].Value='different@outside.example'
        [IO.File]::WriteAllText($saved.Manifest,($changed|ConvertTo-Json -Depth 8))
        (Test-RpPackStale $RpRecordPath $RpVerified).Stale | Should -BeTrue
        $saved=Save-RpPack $RpVerified $m
        Remove-Item -LiteralPath $saved.Script
        (Test-RpPackStale $RpRecordPath $RpVerified).Stale | Should -BeTrue
        $saved=Save-RpPack $RpVerified $m
        $RpVerified.Targets=$null
        (Test-RpPackStale $RpRecordPath $RpVerified).Stale | Should -BeTrue
    }
    It 'does not save if the record changes after verification' {
        $m=New-RpManifest $RpVerified
        [IO.File]::AppendAllText($RpRecordPath,' ')
        {Save-RpPack $RpVerified $m} | Should -Throw
    }
}
Describe 'Reviewer-operated create script (mock tenant only)' {
    BeforeAll {
        function Get-ConnectionInformation { }
        function Get-TenantAllowBlockListItems { param($ListType,$Entry,[switch]$Block) }
        function New-TenantAllowBlockListItems { param($ListType,$Entries,$ExpirationDate,$Notes,[switch]$Block) }
        function Remove-TenantAllowBlockListItems { param($ListType,$Ids) }
    }
    BeforeEach {
        $script:CreateRecordPath=Join-Path $TestDrive 'Reports\Decision-create.json'
        New-Item -ItemType Directory -Force (Split-Path $CreateRecordPath) | Out-Null
        $record=@{final_decision='Delete and block';iocs=@{sender='user@outside.example';urls=@('https://HOST.example/Path');sha256=@('a'*64)}}
        [IO.File]::WriteAllText($CreateRecordPath,($record|ConvertTo-Json -Depth 8))
        $v=[pscustomobject]@{Record=$record;RecordPath=$CreateRecordPath;RecordDigest=(Get-RpDigest $CreateRecordPath);Targets=$record.iocs}
        $script:CreatePack=Save-RpPack $v (New-RpManifest $v)
        Mock Get-ConnectionInformation { [pscustomobject]@{State='Connected';UserPrincipalName='reviewer@office.example';TenantID='demo-tenant'} }
        Mock Get-TenantAllowBlockListItems { @() }
        Mock New-TenantAllowBlockListItems { [pscustomobject]@{Identity='created-demo-id'} }
        Mock Remove-TenantAllowBlockListItems { throw 'Never run undo automatically' }
    }
    It 'preserves earlier created IDs if staging the next journal fails' {
        $tokens=$null;$errors=$null
        $ast=[Management.Automation.Language.Parser]::ParseFile($CreatePack.Script,[ref]$tokens,[ref]$errors)
        $fn=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Write-ResultJournal'},$true)
        $fn | Should -Not -BeNullOrEmpty
        . ([scriptblock]::Create($fn.Extent.Text))
        $journal=Join-Path $TestDrive 'durable.json'
        [IO.File]::WriteAllText($journal,'[{"Status":"Created","CreatedId":"earlier"}]')
        $lock=[IO.File]::Open(($journal+'.tmp'),'CreateNew','Write','None')
        try {{Write-ResultJournal $journal @(@{Status='Created';CreatedId='later'})} | Should -Throw}
        finally {$lock.Dispose()}
        [IO.File]::ReadAllText($journal) | Should -Match 'earlier'
        Write-ResultJournal $journal @(@{Status='Created';CreatedId='earlier'},@{Status='Created';CreatedId='later'})
        ([IO.File]::ReadAllText($journal)|ConvertFrom-Json).Count | Should -Be 2
    }
    It 'preview never touches the connection or TABL' {
        & $CreatePack.Script -Mode Preview | Out-Null
        Should -Invoke Get-ConnectionInformation -Times 0
        Should -Invoke New-TenantAllowBlockListItems -Times 0
    }
    It 'stops before any entry when disconnected' {
        Mock Get-ConnectionInformation { @() }
        { & $CreatePack.Script -Mode Create } | Should -Throw '*not connected*'
        Should -Invoke New-TenantAllowBlockListItems -Times 0
    }
    It 'skips case-insensitive sender/hash/host matches without removing existing entries' {
        Mock Get-TenantAllowBlockListItems {
            switch($ListType){ Sender {[pscustomobject]@{Value='USER@OUTSIDE.EXAMPLE'}} Url {[pscustomobject]@{Value='host.example/Path'}} FileHash {[pscustomobject]@{Value=('A'*64)}} }
        }
        $rows=@(& $CreatePack.Script -Mode Create)
        @($rows|Where-Object Status -ne 'Existing').Count | Should -Be 0
        Should -Invoke Get-ConnectionInformation -Times 1 -Exactly
        Should -Invoke New-TenantAllowBlockListItems -Times 0
        Should -Invoke Remove-TenantAllowBlockListItems -Times 0
    }
    It 'preserves URL path case, continues per-entry failures, and journals only created IDs for undo' {
        Mock Get-TenantAllowBlockListItems { if($ListType -eq 'Url'){[pscustomobject]@{Value='HOST.example/path'}} }
        Mock New-TenantAllowBlockListItems { if($ListType -eq 'Sender'){throw 'synthetic rejection'};[pscustomobject]@{Identity=('id-'+$ListType)} }
        $rows=@(& $CreatePack.Script -Mode Create)
        @($rows|Where-Object Status -eq 'Failed').Count | Should -Be 1
        @($rows|Where-Object Status -eq 'Created').Count | Should -Be 2
        $result=Get-ChildItem (Split-Path $CreatePack.Script) -Filter '*.results-*.json' | Select-Object -Last 1
        $result | Should -Not -BeNullOrEmpty
        ([IO.File]::ReadAllBytes($result.FullName)[0..2] -join ',') | Should -Not -Be '239,187,191'
        $journal=[IO.File]::ReadAllText($result.FullName)|ConvertFrom-Json
        @($journal|Where-Object CreatedId).Count | Should -Be 2
        foreach($row in $journal){([datetime]$row.Utc).ToUniversalTime().ToString('o') | Should -Match 'Z$'}
        Should -Invoke Remove-TenantAllowBlockListItems -Times 0
    }
}
Describe 'Response verified-record boundary' {
    BeforeAll {
        $names='Get-VerifiedBlockList','Get-BlockListText','Get-CombinedBlockListText','Read-DecisionMap','Get-DecisionInputHash','Get-IncomingPackages','Get-IncomingPackageKey','Get-IncomingFileKey'
        $tokens=$null;$errors=$null
        $ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $script:Repo 'src/SecurityReview/app/Launcher.ps1'),[ref]$tokens,[ref]$errors)
        foreach($fn in $ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst]},$true)){if($fn.Name -in $names){. ([scriptblock]::Create($fn.Extent.Text))}}
    }
    It 'returns a structured protected set only through the existing verified path' {
        $inbox=Join-Path $TestDrive 'Incoming';$reports=Join-Path $TestDrive 'Reports'
        New-Item -ItemType Directory -Force $inbox,$reports | Out-Null
        $ConfigFile=Join-Path $TestDrive 'org.json';'{"org_domains":["office.example"]}'|Set-Content $ConfigFile
        $pkg=Join-Path $inbox 'synthetic.zip';[IO.File]::WriteAllText($pkg,'synthetic bytes')
        $record=@{record_complete=$true;input_sha256=(Get-FileHash $pkg).Hash.ToLowerInvariant();final_decision='Delete and block';iocs=@{sender='sender@outside.example';urls=@('https://office.example/no')}}
        $path=Join-Path $reports 'Decision-verified.json';[IO.File]::WriteAllText($path,($record|ConvertTo-Json -Depth 8))
        $v=@(Get-VerifiedBlockList $inbox $reports @($record) -AsRecord)
        $v.Count | Should -Be 1
        $v[0].Targets.sender | Should -Be 'sender@outside.example'
        $v[0].Targets.urls | Should -BeNullOrEmpty
        $v[0].RecordDigest | Should -Be (Get-RpDigest $path)
        [IO.File]::AppendAllText($pkg,'changed')
        @(Get-VerifiedBlockList $inbox $reports @($record) -AsRecord).Count | Should -Be 0
    }
}
Describe 'Response dialog' {
    BeforeAll {
        Add-Type -AssemblyName System.Windows.Forms
        Add-Type -AssemblyName System.Drawing
        $ui=Join-Path $script:Repo 'src/SecurityReview/app/ResponsePackUi.ps1'
        if(Test-Path $ui){. $ui}
    }
    It 'aligns checklist columns, shows warning before save and offers one Copy per value' {
        $path=Join-Path $TestDrive 'Reports\Decision-ui.json'
        New-Item -ItemType Directory -Force (Split-Path $path) | Out-Null
        $record=@{final_decision='Delete and block';sender='sender@outside.example';subject='Synthetic review';iocs=@{sender='sender@outside.example';urls=@('https://outside.example/path');sha256=@('a'*64)}}
        [IO.File]::WriteAllText($path,($record|ConvertTo-Json -Depth 8))
        $v=[pscustomobject]@{Record=$record;RecordPath=$path;RecordDigest=(Get-RpDigest $path);Targets=$record.iocs}
        $d=New-RpDialog @($v) -NoAutoStart
        try {
            $d.Checklist.ColumnCount | Should -Be 2
            $d.PortalCopies.Count | Should -Be 3
            $d.SaveBlock.Enabled | Should -BeTrue
            $d.Notice.Text | Should -Match '\{recipient\}'
            $d.Form.Text | Should -Match 'Response'
            $v.Record.final_decision='Delete'
            Set-RpContext $d
            $d.Tabs.TabPages.Contains($d.Portal) | Should -BeFalse
        } finally {$d.Form.Dispose()}
    }
}
Describe 'Response generated-script quoting' {
    BeforeAll {
        function Get-RpParsed([string]$Text) {
            $tokens=$null;$errors=$null
            $ast=[Management.Automation.Language.Parser]::ParseInput($Text,[ref]$tokens,[ref]$errors)
            [pscustomobject]@{Ast=$ast;Errors=@($errors);Commands=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.CommandAst]},$true))}
        }
        function Get-RpHostileValue([int]$Code) { 'a'+[char]$Code+';Remove-Item x;#@outside.example' }
        function Get-RpHostileContext([string]$Address) {
            $path=Join-Path $TestDrive 'Reports\Decision-quote.json'
            New-Item -ItemType Directory -Force (Split-Path $path) | Out-Null
            [IO.File]::WriteAllText($path,'{"final_decision":"Delete and block"}')
            [pscustomobject]@{Record=[pscustomobject]@{final_decision='Delete and block'};RecordPath=$path;RecordDigest=(Get-RpDigest $path)
                Targets=[pscustomobject]@{sender=$Address;urls=@();sha256=@('a'*64)}}
        }
    }
    It 'keeps U+<Hex> inside one single-quoted literal' -ForEach @(@{Hex='0027'},@{Hex='2018'},@{Hex='2019'},@{Hex='201A'},@{Hex='201B'},@{Hex='0024'},@{Hex='0060'},@{Hex='003B'},@{Hex='000A'}) {
        $value=Get-RpHostileValue ([Convert]::ToInt32($Hex,16))
        $parsed=Get-RpParsed ('$x='+(ConvertTo-RpLiteral $value))
        $parsed.Errors.Count | Should -Be 0
        $parsed.Commands.Count | Should -Be 0
        $strings=@($parsed.Ast.FindAll({param($n)$n -is [Management.Automation.Language.StringConstantExpressionAst]},$true))
        $strings.Count | Should -Be 1
        $strings[0].Value | Should -BeExactly $value
    }
    It 'quotes or excludes a sender containing U+<Hex>, with one command per entry and no others' -ForEach @(
        @{Hex='0027';Included=$true},@{Hex='0024';Included=$true},@{Hex='0060';Included=$true},@{Hex='003B';Included=$true},
        @{Hex='2018';Included=$false},@{Hex='2019';Included=$false},@{Hex='201A';Included=$false},@{Hex='201B';Included=$false},
        @{Hex='000A';Included=$false},@{Hex='00E9';Included=$false}
    ) {
        $value=Get-RpHostileValue ([Convert]::ToInt32($Hex,16))
        $context=Get-RpHostileContext $value
        $m=New-RpManifest $context
        @($m.Entries|Where-Object Type -eq 'Sender').Count | Should -Be $(if($Included){1}else{0})
        @($m.Excluded|Where-Object Type -eq 'Sender').Count | Should -Be $(if($Included){0}else{1})
        if(-not $Included){
            $m.Excluded[0].Reason | Should -Match 'printable ASCII'
            $m.Excluded[0].Value | Should -Not -Match '[^\x20-\x7e]' -Because 'the listed form cannot break a line or hide a character'
        }
        $saved=Save-RpPack $context $m
        $template=[IO.File]::ReadAllText((Join-Path $script:Repo 'src/SecurityReview/app/BlockScript.template.txt'))
        $base=Get-RpParsed ($template.Replace('@@NOTE@@',"''").Replace('@@ENTRIES@@',''))
        $made=Get-RpParsed ([IO.File]::ReadAllText($saved.Script))
        $made.Errors.Count | Should -Be 0
        $expected=@($base.Commands|ForEach-Object {[string]$_.GetCommandName()})+@(@($m.Entries)|ForEach-Object {'New-TenantAllowBlockListItems'})
        (@($made.Commands|ForEach-Object {[string]$_.GetCommandName()}|Sort-Object) -join ',') | Should -BeExactly (@($expected|Sort-Object) -join ',')
    }
    It 'stays one command per entry even if a hostile value reaches the script writer' {
        $context=Get-RpHostileContext 'plain@outside.example'
        $m=New-RpManifest $context
        $values=@(0x27,0x2018,0x2019,0x201A,0x201B,0x24,0x60,0x3B,0x0A|ForEach-Object {Get-RpHostileValue $_})
        $m.Entries=@($values|ForEach-Object {[pscustomobject]@{Type='Sender';Value=$_}})
        $made=Get-RpParsed ([IO.File]::ReadAllText((Save-RpPack $context $m).Script))
        $made.Errors.Count | Should -Be 0
        @($made.Commands|Where-Object {$_.GetCommandName() -eq 'New-TenantAllowBlockListItems'}).Count | Should -Be $values.Count
        @($made.Commands|Where-Object {$_.GetCommandName() -eq 'Remove-Item'}).Count | Should -Be 0
    }
}
Describe 'Response URL entry syntax' {
    BeforeAll {
        function Get-RpUrlContext([string[]]$Urls) {
            $path=Join-Path $TestDrive 'Reports\Decision-url.json'
            New-Item -ItemType Directory -Force (Split-Path $path) | Out-Null
            [IO.File]::WriteAllText($path,'{"final_decision":"Delete and block"}')
            [pscustomobject]@{Record=[pscustomobject]@{final_decision='Delete and block'};RecordPath=$path;RecordDigest=(Get-RpDigest $path)
                Targets=[pscustomobject]@{sender='';urls=$Urls;sha256=@('a'*64)}}
        }
    }
    It 'excludes <Name> and says why' -ForEach @(
        @{Name='ftp';Url='fxp://outside[.]example/a';Reason='http'},
        @{Name='mailto';Url='mailto:someone@outside.example';Reason='http'},
        @{Name='a port';Url='hxxps://outside[.]example:8443/a';Reason='port'},
        @{Name='a default port';Url='https://outside.example:443/a';Reason='port'},
        @{Name='credentials';Url='https://user:secret@outside.example/a';Reason='credentials'},
        @{Name='an apostrophe';Url="https://outside.example/O'a";Reason='quote'},
        @{Name='a double quote';Url='https://outside.example/"a';Reason='quote'},
        @{Name='non-ASCII';Url=('https://outside.example/'+[char]0x00E9);Reason='printable ASCII'},
        @{Name='a line break';Url="https://outside.example/a`nb";Reason='printable ASCII'},
        @{Name='a space';Url='https://outside.example/a b';Reason='space'},
        @{Name='a wildcard';Url='https://outside.example/*';Reason='wildcard'},
        @{Name='a tilde';Url='https://outside.example/~a';Reason='wildcard'},
        @{Name='an odd host';Url='https://outside.example\a';Reason='host'},
        @{Name='251 characters';Url=('https://outside.example/'+('a'*235));Reason='250'}
    ) {
        $m=New-RpManifest (Get-RpUrlContext @($Url))
        @($m.Entries|Where-Object Type -eq 'Url').Count | Should -Be 0 -Because 'nothing broader or rewritten replaces it'
        @($m.Excluded).Count | Should -Be 1
        $m.Excluded[0].Type | Should -BeExactly 'Url'
        $m.Excluded[0].Reason | Should -Match $Reason
        $m.Excluded[0].Value | Should -Not -Match 'secret|[^\x20-\x7e]'
    }
    It 'accepts http, https and exactly 250 characters without the protocol' {
        $long='outside.example/'+('a'*234)
        $long.Length | Should -Be 250
        $m=New-RpManifest (Get-RpUrlContext @("https://$long",'http://outside.example/p?q=1&r=%27','hxxps://other[.]example'))
        @($m.Entries|Where-Object Type -eq 'Url').Count | Should -Be 3
        @($m.Excluded).Count | Should -Be 0
    }
    It 'lists exclusions in the manifest and the saved portal steps, covered by the digest' {
        $context=Get-RpUrlContext @('https://outside.example:8443/signin','https://outside.example/ok')
        $m=New-RpManifest $context
        $saved=Save-RpPack $context $m
        $stored=[IO.File]::ReadAllText($saved.Manifest)|ConvertFrom-Json
        $stored.Excluded[0].Value | Should -BeExactly 'https://outside.example:8443/signin'
        $stored.Excluded[0].Reason | Should -Match 'port'
        $portal=[IO.File]::ReadAllText($saved.Portal)
        $portal | Should -Match 'Excluded from this pack'
        $portal | Should -Match ([regex]::Escape('https://outside.example:8443/signin - '+$m.Excluded[0].Reason))
        [IO.File]::ReadAllText($saved.Script) | Should -Not -Match '8443'
        $stored.Excluded=@()
        [IO.File]::WriteAllText($saved.Manifest,($stored|ConvertTo-Json -Depth 8))
        (Test-RpPackStale $context.RecordPath $context).Stale | Should -BeTrue
    }
}
Describe 'Response dialog choices and exclusions' {
    BeforeAll {
        . (Join-Path $script:Repo 'src/SecurityReview/app/ResponsePackUi.ps1')
        function Get-RpChoiceDialog($Targets) {
            $record=[pscustomobject]@{final_decision='Delete and block';iocs=$Targets}
            $context=[pscustomobject]@{Record=$record;RecordPath=(Join-Path $TestDrive 'Reports\Decision-choice.json');RecordDigest=('b'*64);Targets=$Targets}
            New-RpDialog @($context) -NoAutoStart
        }
    }
    It 'labels each optional domain by type and warns about outbound mail beside sender domains' {
        $d=Get-RpChoiceDialog ([pscustomobject]@{sender='s@outside.example';sender_domain='outside.example';domains=@('tenant.hosting.example');urls=@();sha256=@()})
        try {
            $d.DomainChecks.Count | Should -Be 2
            $d.DomainChecks[0].Text | Should -BeExactly 'outside.example - Sender domain: blocks all mail from any address at this domain, and outbound mail to it'
            $d.DomainChecks[1].Text | Should -BeExactly 'tenant.hosting.example - Link domain: blocks every URL on this host and its paths'
            @($d.DomainChecks|Where-Object Checked).Count | Should -Be 0
            $d.DomainTitle.Text | Should -Not -Match 'exact'
            $warnings=@($d.Domains.Controls|Where-Object {$_ -is [Windows.Forms.Label] -and $_ -isnot [Windows.Forms.LinkLabel] -and $_.Text -match 'outbound'})
            $warnings.Count | Should -Be 1
            $d.Domains.GetRow($warnings[0]) | Should -Be ($d.Domains.GetRow($d.DomainChecks[0])+1)
            $warnings[0].ForeColor | Should -Be $C.Warning
            $d.Outbound.Text | Should -BeExactly (Get-RpOutboundWarning) -Because 'the default sender address is a Sender entry'
            $d.DomainChecks[1].Checked=$true
            (@($d.Manifest.Entries|Where-Object Type -eq 'Url').Value) | Should -Be 'tenant.hosting.example'
            @($d.Manifest.Entries|Where-Object {$_.Value -ceq 'outside.example'}).Count | Should -Be 0
        } finally {$d.Form.Dispose()}
    }
    It 'warns about outbound mail whenever the pack has a sender <Kind> entry' -ForEach @(
        @{Kind='address';Address='s@outside.example';Domain='';Tick=$false},
        @{Kind='domain';Address='';Domain='outside.example';Tick=$true}
    ) {
        $d=Get-RpChoiceDialog ([pscustomobject]@{sender=$Address;sender_domain=$Domain;domains=@();urls=@();sha256=@('a'*64)})
        try {
            if($Tick){
                $d.Outbound.Text | Should -BeNullOrEmpty -Because 'no Sender entry yet'
                $d.DomainChecks[0].Checked=$true
            }
            $d.Outbound.Text | Should -BeExactly (Get-RpOutboundWarning)
            $d.Outbound.ForeColor | Should -Be $C.Warning
            $d.Outbound.Parent | Should -Be $d.Tabs.TabPages[0] -Because 'outside the scrolling panel'
            $d.Warning.Text | Should -BeNullOrEmpty -Because 'the warning is not repeated inside the scroll area'
            if($Tick){$d.DomainChecks[0].Checked=$false;$d.Outbound.Text | Should -BeNullOrEmpty}
        } finally {$d.Form.Dispose()}
    }
    # Emulated, so the result does not depend on the DPI of the machine that runs the test.
    It 'keeps the warning and buttons visible and wrapped text unclipped at minimum size and <Dpi> DPI' -ForEach @(@{Dpi=96},@{Dpi=120},@{Dpi=144}) {
        Set-QraEmulatedDpi $Dpi
        $d=Get-RpChoiceDialog ([pscustomobject]@{sender='s@outside.example';sender_domain='outside.example';domains=@('tenant.hosting.example');urls=@('https://outside.example:8443/signin');sha256=@('a'*64)})
        try {
            $d.Form.Size=$d.Form.MinimumSize
            $d.Form.ShowInTaskbar=$false;$d.Form.Opacity=0;$d.Form.StartPosition='Manual';$d.Form.Location=New-Object Drawing.Point(-32000,-32000)
            $d.Form.Show();[Windows.Forms.Application]::DoEvents()
            $page=$d.Tabs.TabPages[0]
            # Nothing here scrolls: the warning sits between the scrolling panel and the buttons.
            $d.Outbound.Text | Should -BeExactly (Get-RpOutboundWarning)
            $d.Outbound.Parent | Should -Be $page
            $d.Actions.Parent | Should -Be $page
            $d.Panel.Bottom | Should -BeLessOrEqual $d.Outbound.Top
            $d.Outbound.Bottom | Should -Be $d.Actions.Top -Because 'directly above the buttons'
            foreach($control in $d.Outbound,$d.SaveBlock,$d.PortalButton,$d.OpenPack){
                $control.Visible | Should -BeTrue -Because $control.Text
                $shown=$page.RectangleToClient($control.RectangleToScreen($control.ClientRectangle))
                $page.ClientRectangle.Contains($shown) | Should -BeTrue -Because "$($control.Text) must be on screen"
            }
            $d.DomainChecks[0].Checked=$true
            [Windows.Forms.Application]::DoEvents()
            # CheckBox.GetPreferredSize ignores wrapping: measure the text in the width it has (less the box of a CheckBox).
            $wrapped=$d.Checks.ToArray()+$d.DomainChecks.ToArray()+@($d.Outbound)+@($d.Domains.Controls|Where-Object {$_ -is [Windows.Forms.Label]})
            $wrapped.Count | Should -Be 10
            foreach($control in $wrapped){
                $box=if($control -is [Windows.Forms.CheckBox]){S 18}else{0}
                $room=New-Object Drawing.Size(($control.Width-$box-$control.Padding.Horizontal),0)
                $needed=[Windows.Forms.TextRenderer]::MeasureText($control.Text,$control.Font,$room,[Windows.Forms.TextFormatFlags]::WordBreak).Height
                ($control.Height-$control.Padding.Vertical) | Should -BeGreaterOrEqual $needed -Because $control.Text
            }
        } finally {$d.Form.Close();$d.Form.Dispose();Set-QraEmulatedDpi ([int]$script:DeviceDpi)}
    }
    It 'shows no action strip for a decision without a block' {
        $d=Get-RpChoiceDialog ([pscustomobject]@{sender='s@outside.example';urls=@();sha256=@()})
        try {
            $d.Context.Record.final_decision='Delete';Set-RpContext $d
            $d.Actions.Height | Should -BeGreaterThan 0
            $d.Actions.Controls.Count | Should -Be 3
            $d.Outbound.Text | Should -BeNullOrEmpty
            $d.Warning.Text | Should -BeNullOrEmpty
        } finally {$d.Form.Dispose()}
    }
    It 'shows no outbound warning when only link domains can be chosen' {
        $d=Get-RpChoiceDialog ([pscustomobject]@{sender='';sender_domain='';domains=@('tenant.hosting.example');urls=@();sha256=@('a'*64)})
        try {
            $d.DomainChecks.Count | Should -Be 1
            $d.Outbound.Text | Should -BeNullOrEmpty
            @($d.Domains.Controls|Where-Object {$_.Text -match 'warning'}).Count | Should -Be 0
        } finally {$d.Form.Dispose()}
    }
    It 'shows excluded values and reasons on the Response tab' {
        $d=Get-RpChoiceDialog ([pscustomobject]@{sender='';sender_domain='';domains=@();urls=@('https://outside.example:8443/signin');sha256=@('a'*64)})
        try {
            $d.Excluded.Text | Should -Match ([regex]::Escape('https://outside.example:8443/signin'))
            $d.Excluded.Text | Should -Match 'port'
            $d.Excluded.Parent.Parent.Text | Should -BeExactly 'Response'
        } finally {$d.Form.Dispose()}
    }
    It 'says that every value was excluded when nothing can be saved' {
        $d=Get-RpChoiceDialog ([pscustomobject]@{sender='';sender_domain='';domains=@();urls=@('https://outside.example:8443/signin');sha256=@()})
        try {
            $d.SaveBlock.Enabled | Should -BeFalse
            $d.Warning.Text | Should -Match 'every value was excluded'
        } finally {$d.Form.Dispose()}
    }
    It 'labels notify and record as QRA actions without a Microsoft link' {
        $d=Get-RpChoiceDialog ([pscustomobject]@{sender='s@outside.example';urls=@();sha256=@()})
        try {
            foreach($check in $d.Checks){
                $beside=$d.Checklist.GetControlFromPosition(1,$d.Checklist.GetRow($check))
                if($check.Tag -in 'notify','record'){
                    $beside.Text | Should -BeExactly 'QRA action'
                    $beside -is [Windows.Forms.LinkLabel] | Should -BeFalse
                } else { $beside -is [Windows.Forms.LinkLabel] | Should -BeTrue }
            }
        } finally {$d.Form.Dispose()}
    }
}
