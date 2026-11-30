#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter','',Scope='Function',Target='Get-QuarantineMessage|Get-MessageTraceV2',Justification='Mock cmdlet signature must match the service API; no tenant calls are made.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns','',Scope='Function',Target='Get-QuarantineMessage|Get-MessageTraceV2',Justification='Mock cmdlet signature must match the service API; no tenant calls are made.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions','',Scope='Function',Target='Get-QuarantineMessage|Get-MessageTraceV2',Justification='Mock cmdlet signature must match the service API; no tenant calls are made.')]
param()
BeforeAll {
    $script:Repo=Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $file=Join-Path $script:Repo 'src/SecurityReview/app/ResponseLookup.ps1'
    if(Test-Path $file){. $file}
    function Get-QuarantineMessage {param($Page,$PageSize,$StartReceivedDate,$EndReceivedDate,$SenderAddress,$Subject,$Type)}
    function Get-MessageTraceV2 {param($StartDate,$EndDate,$SenderAddress,$ResultSize,$StartingRecipientAddress,$Subject,$SubjectFilterType)}
}
Describe 'Response lookup module matrix' {
    It 'enforces <PS> with module <Module>' -ForEach @(
        @{PS='5.1';Module='3.7.0';Good=$true},@{PS='5.1';Module='3.10.0';Good=$true},
        @{PS='7.4';Module='3.7.0';Good=$true},@{PS='7.5';Module='3.9.2';Good=$true},
        @{PS='7.4';Module='3.10.0';Good=$false},@{PS='7.5';Module='3.10.0';Good=$false},
        @{PS='7.6';Module='3.10.0';Good=$true},@{PS='7.4';Module='3.6.0';Good=$false},@{PS='7.3';Module='3.7.0';Good=$false}
    ) {(Test-RpModuleVersion ([version]$PS) ([version]$Module)).Allowed | Should -Be $Good}
}
Describe 'Response read-only search' {
    BeforeEach {
        Mock Get-QuarantineMessage {@()}
        Mock Get-MessageTraceV2 {@()}
        Mock Wait-RpLookupSlot {}
        $script:LookupState=[hashtable]::Synchronized(@{Cancelled=$false;Rows=[Collections.ArrayList]::Synchronized((New-Object Collections.ArrayList));Scanned=0;StopReason='';LastRequest=[datetime]::MinValue})
    }
    It 'pages quarantine and continues trace with documented recipient/time cursor' {
        Mock Get-QuarantineMessage {if($Page -eq 1){1..2|ForEach-Object {[pscustomobject]@{Identity="q$_";SenderAddress='s@outside.example';RecipientAddress="r$_@office.example";Subject='Match';ReceivedTime=[datetime]'2026-11-29Z'}}}}
        Mock Get-MessageTraceV2 {if(-not $StartingRecipientAddress){1..2|ForEach-Object {[pscustomobject]@{MessageTraceId="t$_";SenderAddress='s@outside.example';RecipientAddress="r$_@office.example";Subject='Match';Status='Delivered';Received=[datetime]'2026-11-29Z'}}}}
        $result=Invoke-RpLookup -Key Sender -Value 's@outside.example' -Start ([datetime]'2026-11-28Z') -End ([datetime]'2026-11-30Z') -State $LookupState -PageSize 2
        $result.Rows.Count | Should -Be 4
        Should -Invoke Get-QuarantineMessage -Times 1 -ParameterFilter {$Page -eq 2}
        Should -Invoke Get-MessageTraceV2 -Times 1 -ParameterFilter {$StartingRecipientAddress -eq 'r2@office.example' -and $EndDate -eq [datetime]'2026-11-29Z'}
        ($result.Rows.Source|Sort-Object -Unique) | Should -Be @('Delivered','Quarantined')
    }
    It 'sends the subject to message trace as StartsWith and still compares the whole subject locally' {
        Mock Get-MessageTraceV2 {'Match','Match again'|ForEach-Object {[pscustomobject]@{MessageTraceId=$_;SenderAddress='s@outside.example';RecipientAddress='r@office.example';Subject=$_;Status='Delivered';Received=[datetime]'2026-11-29Z'}}}
        $r=Invoke-RpLookup -Key Subject -Value 'Match' -Start ([datetime]'2026-11-28Z') -End ([datetime]'2026-11-30Z') -State $LookupState
        Should -Invoke Get-MessageTraceV2 -Times 1 -Exactly -ParameterFilter {$Subject -ceq 'Match' -and $SubjectFilterType -eq 'StartsWith'}
        $r.Rows.Count | Should -Be 1
        $r.Rows[0].Subject | Should -BeExactly 'Match'
    }
    It 'does not send subject filters for a sender search' {
        $null=Invoke-RpLookup -Key Sender -Value 's@outside.example' -Start ([datetime]'2026-11-28Z') -End ([datetime]'2026-11-30Z') -State $LookupState
        Should -Invoke Get-MessageTraceV2 -Times 1 -Exactly -ParameterFilter {-not $Subject -and -not $SubjectFilterType}
    }
    It 'limits quarantine to 30 days, keeps trace at 90, and says so' {
        $end=[datetime]::SpecifyKind([datetime]'2026-11-30',[DateTimeKind]::Utc);$start=$end.AddDays(-90)
        $r=Invoke-RpLookup -Key Sender -Value 's@outside.example' -Start $start -End $end -State $LookupState
        Should -Invoke Get-QuarantineMessage -Times 1 -Exactly -ParameterFilter {$StartReceivedDate -eq $end.AddDays(-30) -and $EndReceivedDate -eq $end}
        Should -Invoke Get-MessageTraceV2 -Times 9 -Exactly
        Should -Invoke Get-MessageTraceV2 -Times 1 -ParameterFilter {$StartDate -eq $start}
        $r.StopReason | Should -Match 'Quarantine searched for the last 30 days only'
        $r.StopReason | Should -Match 'not proof'
    }
    It 'adds no clamp note at 30 days or less' {
        $r=Invoke-RpLookup -Key Sender -Value 's@outside.example' -Start ([datetime]'2026-11-01Z') -End ([datetime]'2026-11-30Z') -State $LookupState
        $r.StopReason | Should -Not -Match '30 days only'
    }
    It 'shows the quarantine limit in the dialog status before a long search' {
        Add-Type -AssemblyName System.Windows.Forms,System.Drawing
        . (Join-Path $script:Repo 'src/SecurityReview/app/QraUi.ps1')
        . (Join-Path $script:Repo 'src/SecurityReview/app/ResponsePackUi.ps1')
        $d=New-RpLookupDialog @{sender='s@outside.example';subject='x'} -NoAutoStart
        try {
            $d.Days.Value=60
            $d.Status.Text | Should -Match 'Quarantine searched for the last 30 days only'
        } finally {$d.Form.Dispose()}
        Get-RpLookupFunctionName | Should -Contain 'Get-RpQuarantineNote'
    }
    It 'caps scanned rows even when a domain search has no matches' {
        Mock Get-QuarantineMessage {1..2|ForEach-Object {[pscustomobject]@{Identity="q$_";SenderAddress='s@other.example';RecipientAddress='r@office.example'}}}
        $r=Invoke-RpLookup -Key Domain -Value 'outside.example' -Start ([datetime]'2026-11-28Z') -End ([datetime]'2026-11-30Z') -State $LookupState -PageSize 2 -MaxRows 3
        $r.Scanned | Should -Be 3
        $r.Rows.Count | Should -Be 0
        $r.StopReason | Should -Match 'cap'
    }
    It 'stops before any calls when cancelled or timed out' {
        $LookupState.Cancelled=$true
        $r=Invoke-RpLookup -Key Subject -Value 'Match' -Start ([datetime]'2026-11-28Z') -End ([datetime]'2026-11-30Z') -State $LookupState
        $r.StopReason | Should -Match 'cancel'
        Should -Invoke Get-QuarantineMessage -Times 0
        $LookupState.Cancelled=$false
        $r=Invoke-RpLookup -Key Subject -Value 'Match' -Start ([datetime]'2026-11-28Z') -End ([datetime]'2026-11-30Z') -State $LookupState -Deadline ([datetime]::UtcNow.AddSeconds(-1))
        $r.StopReason | Should -Match 'time'
        Should -Invoke Get-MessageTraceV2 -Times 0
    }
    It 'stops on a repeated trace cursor and does not claim completeness' {
        Mock Get-MessageTraceV2 {1..2|ForEach-Object {[pscustomobject]@{MessageTraceId="t$_";SenderAddress='s@outside.example';RecipientAddress="r$_@office.example";Received=[datetime]'2026-11-29Z';Status='Delivered'}}}
        $r=Invoke-RpLookup -Key Sender -Value 's@outside.example' -Start ([datetime]'2026-11-28Z') -End ([datetime]'2026-11-30Z') -State $LookupState -PageSize 2
        $r.StopReason | Should -Match 'cursor'
        $r.Rows.Count | Should -Be 2
    }
}
Describe 'Manual URL search guidance' {
    It 'uses only saved link evidence and does not imply automatic URL matching' {
        $text=Get-RpManualSearchText @{iocs=@{domains=@('tenant.hosting.example');urls=@('hxxps://tenant.hosting[.]example/exact')}}
        $text | Should -Match 'tenant.hosting'
        $text | Should -Match 'Preview'
        $text | Should -Match 'not searched automatically'
        $text | Should -Match "Follow Microsoft's linked"
    }
}
