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
    It 'provides a notice and linked checklist for every exact dropdown key' {
        foreach ($label in $Labels) {
            $response = Get-RpDecision $label
            $response.Notice | Should -Match '\{recipient\}'
            $response.Notice | Should -Match 'clicked or replied'
            @($response.Steps).Count | Should -BeGreaterThan 2
            foreach ($step in $response.Steps) { $step.Url | Should -Match '^https://learn.microsoft.com/' }
            @($response.Steps | Where-Object Id -eq 'block').Count | Should -Be $(if($label -eq 'Delete and block'){1}else{0})
        }
    }
    It 'maps legacy Delete to unwanted without a block step' {
        (Get-RpDecision 'Delete').Label | Should -BeExactly 'Delete (unwanted, no block)'
        @((Get-RpDecision 'Delete').Steps | Where-Object Id -eq 'block').Count | Should -Be 0
    }
    It 'refuses unknown labels' { {Get-RpDecision 'unexpected'} | Should -Throw }
    It 'writes progress separately without touching the decision and without a BOM' {
        $path = Join-Path $TestDrive 'Decision-demo.json'
        [IO.File]::WriteAllText($path,'{"final_decision":"Delete and block"}')
        $before = (Get-FileHash $path).Hash
        $state = New-RpState $path
        $state.Checklist.Count | Should -BeGreaterThan 2
        $state.Checklist[0].Url | Should -Match '^https://learn.microsoft.com/'
        $state.Steps['notify'] = $true
        $saved = Save-RpState $path $state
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
        $script:RpRecordPath = Join-Path $TestDrive 'Decision-demo.json'
        $script:RpRecord = [pscustomobject]@{final_decision='Delete and block';record_complete=$true;input_sha256=('b'*64);iocs=@{
            sender="o'cash`$``;@outside.example"; sender_domain='outside.example';domains=@('tenant.hosting.example');
            urls=@("hxxps://outside[.]example/O'Cash`$``;",'https://sub.office.example/private','https://tenant.hosting.example/exact');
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
        $m.Entries.Value | Should -Contain "outside.example/O'Cash`$``;"
    }
    It 'requires explicit validated per-decision domain choices' {
        $m=New-RpManifest $RpVerified @('outside.example','tenant.hosting.example')
        @($m.Entries).Count | Should -Be 6
        {New-RpManifest $RpVerified @('hosting.example')} | Should -Throw
        {New-RpManifest $RpVerified @('*.outside.example')} | Should -Throw
    }
    It 'refuses all non-block decisions including legacy Delete' {
        foreach($label in @($Labels|Where-Object {$_ -ne 'Delete and block'}) + @('Delete')) {
            $RpVerified.Record.final_decision=$label
            @( (New-RpManifest $RpVerified).Entries ).Count | Should -Be 0
        }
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
        $preview.Value | Should -Contain "outside.example/O'Cash`$``;"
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
        $script:CreateRecordPath=Join-Path $TestDrive 'Decision-create.json'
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
        $path=Join-Path $TestDrive 'Decision-ui.json'
        $record=@{final_decision='Delete and block';sender='sender@outside.example';subject='Synthetic review';iocs=@{sender='sender@outside.example';urls=@('https://outside.example/path');sha256=@('a'*64)}}
        [IO.File]::WriteAllText($path,($record|ConvertTo-Json -Depth 8))
        $v=[pscustomobject]@{Record=$record;RecordPath=$path;RecordDigest=(Get-RpDigest $path);Targets=$record.iocs}
        $d=New-RpDialog @($v) -NoAutoStart
        try {
            $d.Checklist.ColumnCount | Should -Be 2
            $d.Warning.Text | Should -Match 'whole message fails for all recipients'
            $d.Warning.ForeColor | Should -Be $C.Warning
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
