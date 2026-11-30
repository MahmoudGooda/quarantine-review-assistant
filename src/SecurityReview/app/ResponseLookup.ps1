# Read-only, host-only related-message lookup. Functions only.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions','',Scope='Function',Target='Update-RpLookupRow|New-RpLookupDialog',Justification='Updates local WinForms controls only; never writes to a tenant.')]
param()
function Test-RpModuleVersion([version]$PowerShellVersion,[version]$ModuleVersion) {
    $ok=$ModuleVersion -ge [version]'3.7.0'
    if($PowerShellVersion.Major -eq 5){$ok=$ok -and $PowerShellVersion -ge [version]'5.1'}
    elseif($PowerShellVersion -ge [version]'7.6'){$ok=$ok}
    elseif($PowerShellVersion -ge [version]'7.4'){$ok=$ok -and $ModuleVersion -le [version]'3.9.2'}
    else{$ok=$false}
    [pscustomobject]@{Allowed=$ok;Detail=$(if($ok){"ExchangeOnlineManagement $ModuleVersion on PowerShell $PowerShellVersion is compatible."}else{'Lookup requires ExchangeOnlineManagement 3.7.0+. On PowerShell 7.4/7.5 use 3.7.0 through 3.9.2; module 3.10+ requires PowerShell 7.6. Windows PowerShell 5.1 supports any 3.7.0+. Install or select a compatible version yourself; QRA makes no module changes.'})}
}
function Get-RpLookupModule {
    $loaded=Get-Module ExchangeOnlineManagement | Select-Object -First 1
    if($loaded){$check=Test-RpModuleVersion $PSVersionTable.PSVersion $loaded.Version;return [pscustomobject]@{Allowed=$check.Allowed;Version=$loaded.Version;Detail=$check.Detail}}
    $modules=@(Get-Module -ListAvailable ExchangeOnlineManagement | Sort-Object Version -Descending)
    foreach($module in $modules){$check=Test-RpModuleVersion $PSVersionTable.PSVersion $module.Version;if($check.Allowed){return [pscustomobject]@{Allowed=$true;Version=$module.Version;Detail=$check.Detail}}}
    [pscustomobject]@{Allowed=$false;Version=$null;Detail=(Test-RpModuleVersion $PSVersionTable.PSVersion ([version]'0.0')).Detail}
}
function Test-RpLookupStop($State,[datetime]$Deadline,[int]$MaxRows) {
    if($State.Cancelled){$State.StopReason='Cancelled; results are partial.';return $true}
    if([datetime]::UtcNow -ge $Deadline){$State.StopReason='Five-minute time cap reached; results are partial.';return $true}
    if($State.Scanned -ge $MaxRows){$State.StopReason='Row cap reached; results are partial. Narrow the search.';return $true}
    return $false
}
function Wait-RpLookupSlot($State,[datetime]$Deadline) {
    # At least 3.1 seconds between calls: below 100 requests per rolling five minutes.
    while(([datetime]::UtcNow-$State.LastRequest).TotalMilliseconds -lt 3100){
        if($State.Cancelled -or [datetime]::UtcNow -ge $Deadline){return}
        Start-Sleep -Milliseconds 100
    }
    $State.LastRequest=[datetime]::UtcNow
}
function Test-RpLookupMatch($Message,[string]$Key,[string]$Value) {
    switch($Key){
        Sender {return [string]::Equals([string]$Message.SenderAddress,$Value,[StringComparison]::OrdinalIgnoreCase)}
        Domain {return [string]::Equals((([string]$Message.SenderAddress -split '@')[-1]),$Value,[StringComparison]::OrdinalIgnoreCase)}
        Subject {return [string]::Equals([string]$Message.Subject,$Value,[StringComparison]::OrdinalIgnoreCase)}
    }
    return $false
}
function Get-RpQuarantineNote([datetime]$Start,[datetime]$End) {
    if(($End-$Start).TotalDays -gt 30){return 'Quarantine searched for the last 30 days only (message trace searches the full window).'}
    ''
}
function Invoke-RpLookup {
    param([ValidateSet('Sender','Domain','Subject')][string]$Key,[string]$Value,[datetime]$Start,[datetime]$End,$State,
        [ValidateRange(1,1000)][int]$PageSize=1000,[ValidateRange(1,10000)][int]$MaxRows=10000,
        [datetime]$Deadline=([datetime]::UtcNow.AddMinutes(5)),[string]$QuarantineType='')
    if(-not $Value -or $Start -ge $End -or ($End-$Start).TotalDays -gt 90){throw 'Choose a search value and a window of 1 to 90 days.'}
    $seen=@{}
    $collect={
        param($batch,[string]$source)
        foreach($message in $batch){
            if(Test-RpLookupStop $State $Deadline $MaxRows){return}
            $State.Scanned++
            if(-not (Test-RpLookupMatch $message $Key $Value)){continue}
            $recipients=@($message.RecipientAddress|Where-Object {$_})
            $id=if($source -eq 'Quarantined'){[string]$message.Identity}else{[string]$message.MessageTraceId}
            $keyText=$source+'|'+$id+'|'+($recipients -join ';')
            if($seen.ContainsKey($keyText)){continue};$seen[$keyText]=$true
            $label=$source
            if($source -eq 'Quarantined' -and $message.Released -eq $true){$label='Quarantine history (released)'}
            if($source -eq 'Trace'){$label=if($message.Status -eq 'Delivered'){'Delivered'}else{'Trace: '+[string]$message.Status}}
            $received=if($source -eq 'Quarantined'){$message.ReceivedTime}else{$message.Received}
            $count=[Math]::Max(1,$recipients.Count)
            if($source -eq 'Quarantined' -and $message.RecipientCount){$count=[Math]::Max($count,[int]$message.RecipientCount)}
            [void]$State.Rows.Add([pscustomobject]@{Source=$label;Received=$received;Sender=[string]$message.SenderAddress;Subject=[string]$message.Subject;RecipientCount=$count;Recipients=($recipients -join '; ');Identity=$id})
        }
    }
    $quarantineStart=$End.AddDays(-30);if($quarantineStart -lt $Start){$quarantineStart=$Start}
    try {
        $page=1
        do {
            if(Test-RpLookupStop $State $Deadline $MaxRows){break}
            Wait-RpLookupSlot $State $Deadline
            if(Test-RpLookupStop $State $Deadline $MaxRows){break}
            $q=@{Page=$page;PageSize=$PageSize;StartReceivedDate=$quarantineStart;EndReceivedDate=$End;ErrorAction='Stop'}
            if($Key -eq 'Sender'){$q.SenderAddress=$Value}
            if($Key -eq 'Subject'){$q.Subject=$Value}
            if($QuarantineType){$q.Type=$QuarantineType}
            $batch=@(Get-QuarantineMessage @q)
            & $collect $batch 'Quarantined'
            $page++
        }while($batch.Count -eq $PageSize)
        $windowEnd=$End
        while($windowEnd -gt $Start -and -not (Test-RpLookupStop $State $Deadline $MaxRows)){
            $windowStart=$windowEnd.AddDays(-10);if($windowStart -lt $Start){$windowStart=$Start}
            $cursorEnd=$windowEnd;$cursorRecipient='';$previousCursor=''
            do {
                if(Test-RpLookupStop $State $Deadline $MaxRows){break}
                Wait-RpLookupSlot $State $Deadline
                if(Test-RpLookupStop $State $Deadline $MaxRows){break}
                $p=@{StartDate=$windowStart;EndDate=$cursorEnd;ResultSize=$PageSize;ErrorAction='Stop'}
                if($Key -eq 'Sender'){$p.SenderAddress=$Value}
                # The service narrows by prefix; Test-RpLookupMatch still compares the whole subject.
                if($Key -eq 'Subject'){$p.Subject=$Value;$p.SubjectFilterType='StartsWith'}
                if($cursorRecipient){$p.StartingRecipientAddress=$cursorRecipient}
                $batch=@(Get-MessageTraceV2 @p)
                & $collect $batch 'Trace'
                if($batch.Count -lt $PageSize){break}
                $last=$batch[-1]
                if(-not $last.Received -or -not $last.RecipientAddress){$State.StopReason='Trace cursor unavailable; results are partial.';break}
                $cursorEnd=[datetime]$last.Received;$cursorRecipient=[string]$last.RecipientAddress
                $cursor=$cursorEnd.ToUniversalTime().ToString('o')+'|'+$cursorRecipient
                if($cursor -ceq $previousCursor){$State.StopReason='Repeated trace cursor; results are partial. Narrow the window.';break}
                $previousCursor=$cursor
            }while($true)
            if($State.StopReason){break}
            $windowEnd=$windowStart
        }
    }catch{$State.StopReason='Lookup stopped: '+$_.Exception.Message+' Results are partial; narrow the window or retry after throttling clears.'}
    if(-not $State.StopReason){$State.StopReason='Window queried. This is not proof that no other copies exist.'}
    $note=Get-RpQuarantineNote $Start $End
    if($note){$State.StopReason+=' '+$note}
    [pscustomobject]@{Rows=@($State.Rows.ToArray());Scanned=$State.Scanned;StopReason=$State.StopReason}
}
function Get-RpLookupFunctionName {
    'Test-RpModuleVersion','Get-RpLookupModule','Test-RpLookupStop','Wait-RpLookupSlot','Test-RpLookupMatch','Get-RpQuarantineNote','Invoke-RpLookup'
}
function Update-RpLookupRow($d) {
    $rows=@($d.Session.State.Rows.ToArray())
    if($rows.Count -eq $d.ShownRows){return}
    $d.List.BeginUpdate()
    foreach($row in @($rows | Select-Object -Skip $d.ShownRows)){
        $item=New-Object Windows.Forms.ListViewItem([string]$row.Source)
        foreach($value in @([string]$row.Received,[string]$row.Sender,[string]$row.Subject,[string]$row.RecipientCount,[string]$row.Recipients)){[void]$item.SubItems.Add($value)}
        [void]$d.List.Items.Add($item)
    }
    $d.ShownRows=$rows.Count;$d.List.EndUpdate()
}
function New-RpLookupDialog($Record,[switch]$NoAutoStart) {
    $f=New-Object Windows.Forms.Form;$f.SuspendLayout();Initialize-QraForm $f
    $f.Text='Find other copies - read-only';$f.Size=New-Object Drawing.Size(1120,760);$f.MinimumSize=New-Object Drawing.Size(850,600);$f.StartPosition='CenterParent'
    $root=New-Object Windows.Forms.TableLayoutPanel;$root.Dock='Fill';$root.ColumnCount=1;$root.RowCount=5;$root.Padding=New-Object Windows.Forms.Padding(12)
    foreach($h in 85,55,60){[void]$root.RowStyles.Add((New-Object Windows.Forms.RowStyle('Absolute',$h)))}
    [void]$root.RowStyles.Add((New-Object Windows.Forms.RowStyle('Percent',100)))
    [void]$root.RowStyles.Add((New-Object Windows.Forms.RowStyle('Absolute',70)))
    $module=if($NoAutoStart){[pscustomobject]@{Allowed=$false;Detail='Synthetic lookup preview. No connection.'}}else{Get-RpLookupModule}
    $info=New-RpLabel $module.Detail;$info.AutoSize=$false;$info.Dock='Fill';$info.ForeColor=$C.Warning
    $controls=New-Object Windows.Forms.FlowLayoutPanel;$controls.Dock='Fill'
    $key=New-Object Windows.Forms.ComboBox;$key.DropDownStyle='DropDownList';$key.Width=110;[void]$key.Items.AddRange(@('Sender','Domain','Subject'));Set-Access $key 'Search key'
    $value=New-Object Windows.Forms.TextBox;$value.Width=370;Set-Access $value 'Search value from decision (editable on host)'
    $days=New-Object Windows.Forms.NumericUpDown;$days.Minimum=1;$days.Maximum=90;$days.Value=7;$days.Width=55;Set-Access $days 'Days to search, maximum 90'
    $dayLabel=New-RpLabel 'days'
    $type=New-Object Windows.Forms.ComboBox;$type.DropDownStyle='DropDownList';$type.Width=135;[void]$type.Items.AddRange(@('All types','Spam','Phish','HighConfPhish','Malware'));$type.SelectedIndex=0;Set-Access $type 'Quarantine type'
    $controls.Controls.AddRange(@($key,$value,$days,$dayLabel,$type))
    $buttons=New-Object Windows.Forms.FlowLayoutPanel;$buttons.Dock='Fill'
    $connect=New-QraButton 'Sign in for read-only lookup' 'Primary';$connect.AutoSize=$true;$connect.Enabled=$module.Allowed
    $search=New-QraButton 'Search' 'Secondary';$search.Enabled=$false
    $cancel=New-QraButton 'Cancel' 'Secondary';$cancel.Enabled=$false
    $manual=New-Object Windows.Forms.LinkLabel;$manual.Text='Manual URL-content search';$manual.AutoSize=$true;$manual.Margin=New-Object Windows.Forms.Padding(10)
    Set-Access $manual 'Microsoft manual content search instructions'
    $manual.Add_LinkClicked({
        $dialog=$this.FindForm().Tag
        [void][Windows.Forms.MessageBox]::Show((Get-RpManualSearchText $dialog.Record),'Manual URL-content search','OK','Information')
        Start-Process 'https://learn.microsoft.com/en-us/purview/edisc-search-mailbox-data'
    })
    $buttons.Controls.AddRange(@($connect,$search,$cancel,$manual))
    $list=New-Object Windows.Forms.ListView;$list.View='Details';$list.FullRowSelect=$true;$list.Dock='Fill';$list.Font=New-Font 10
    foreach($name in 'Location / status','Received UTC','Sender','Subject','Recipients','Addresses (host only)'){[void]$list.Columns.Add($name)}
    $widths=@(140,150,170,220,80,260);for($i=0;$i -lt $widths.Count;$i++){$list.Columns[$i].Width=S $widths[$i]}
    Set-Access $list 'Other copies - host-only recipient details'
    $intro='Select a key and time window. Limits: 10,000 scanned rows / five minutes. Domain and subject trace searches may scan the whole window. Trace history: 90 days; the quarantine query covers at most 30 days. URL content is not searched automatically.'
    $status=New-RpLabel $intro
    $status.AutoSize=$false;$status.Dock='Fill'
    $root.Controls.Add($info,0,0);$root.Controls.Add($controls,0,1);$root.Controls.Add($buttons,0,2);$root.Controls.Add($list,0,3);$root.Controls.Add($status,0,4);$f.Controls.Add($root)
    $d=[pscustomobject]@{Form=$f;Record=$Record;Info=$info;Key=$key;Value=$value;Days=$days;Type=$type;Connect=$connect;Search=$search;Cancel=$cancel;List=$list;Status=$status;Module=$module;Session=$null;Work=$null;Timer=$null;Query=$false;ShownRows=0;Deadline=[datetime]::MaxValue;Stopping=$false;Intro=$intro;Note=''}
    $f.Tag=$d
    $key.Add_SelectedIndexChanged({$dialog=$this.FindForm().Tag;$dialog.Value.Text=switch([string]$dialog.Key.SelectedItem){Sender{[string]$dialog.Record.sender} Domain{(([string]$dialog.Record.sender -split '@')[-1])} Subject{[string]$dialog.Record.subject}}})
    $key.SelectedIndex=0
    $days.Add_ValueChanged({
        $dialog=$this.FindForm().Tag
        if($dialog.Work){return}
        $end=[datetime]::UtcNow
        $dialog.Status.Text=($dialog.Intro+' '+(Get-RpQuarantineNote $end.AddDays(-[int]$dialog.Days.Value) $end)).Trim()
    })
    $connect.Add_Click({
        $dialog=$this.FindForm().Tag
        $dialog.Session=New-RrSession (Get-RpLookupFunctionName)
        $dialog.Session.State.Rows=[Collections.ArrayList]::Synchronized((New-Object Collections.ArrayList))
        $dialog.Session.State.Cancelled=$false;$dialog.Session.State.Scanned=0;$dialog.Session.State.StopReason='';$dialog.Session.State.LastRequest=[datetime]::MinValue
        $dialog.Work=Invoke-RrStep $dialog.Session {
            $check=Test-RpModuleVersion $PSVersionTable.PSVersion ([version]$ModuleVersion)
            if(-not $check.Allowed){throw $check.Detail}
            Import-Module ExchangeOnlineManagement -RequiredVersion $ModuleVersion -ErrorAction Stop
            Connect-ExchangeOnline -ShowBanner:$false -CommandName Get-QuarantineMessage,Get-MessageTraceV2 -ErrorAction Stop
            $connection=@(Get-ConnectionInformation|Where-Object State -eq 'Connected')
            if($connection.Count -ne 1){throw 'No single connected tenant.'}
            [pscustomobject]@{Tenant=$connection[0].TenantID;Account=$connection[0].UserPrincipalName}
        } @{ModuleVersion=[string]$dialog.Module.Version}
        $dialog.Query=$false;$dialog.Connect.Enabled=$false;$dialog.Cancel.Enabled=$true;$dialog.Status.Text='Sign in to the demo or intended tenant for read-only lookup.';$dialog.Timer.Start()
    })
    $search.Add_Click({
        $dialog=$this.FindForm().Tag
        if(-not $dialog.Value.Text.Trim()){$dialog.Status.Text='Enter a search value.';return}
        $dialog.List.Items.Clear();$dialog.ShownRows=0;$dialog.Session.State.Rows.Clear();$dialog.Session.State.Cancelled=$false;$dialog.Session.State.Scanned=0;$dialog.Session.State.StopReason=''
        $dialog.Stopping=$false;$dialog.Deadline=[datetime]::UtcNow.AddMinutes(5);$dialog.Query=$true
        $end=[datetime]::UtcNow;$start=$end.AddDays(-[int]$dialog.Days.Value)
        $dialog.Note=Get-RpQuarantineNote $start $end
        $vars=@{SearchKey=[string]$dialog.Key.SelectedItem;SearchValue=$dialog.Value.Text.Trim();StartTime=$start;EndTime=$end;Deadline=$dialog.Deadline;FilterType=$(if($dialog.Type.SelectedIndex -gt 0){[string]$dialog.Type.SelectedItem}else{''})}
        $dialog.Work=Invoke-RrStep $dialog.Session {Invoke-RpLookup -Key $SearchKey -Value $SearchValue -Start $StartTime -End $EndTime -State $State -Deadline $Deadline -QuarantineType $FilterType} $vars
        $dialog.Search.Enabled=$false;$dialog.Cancel.Enabled=$true;$dialog.Status.Text=('Searching; recipient details stay on this host. '+$dialog.Note).Trim();$dialog.Timer.Start()
    })
    $cancel.Add_Click({$dialog=$this.FindForm().Tag;if($dialog.Session){$dialog.Session.State.Cancelled=$true};if($dialog.Work -and -not $dialog.Stopping){$dialog.Stopping=$true;[void]$dialog.Work.PowerShell.BeginStop($null,$null)};$dialog.Status.Text='Cancelled; displayed results are partial.'})
    $timer=New-Object Windows.Forms.Timer;$timer.Interval=300;$timer.Tag=$d;$d.Timer=$timer
    $timer.Add_Tick({
        $dialog=$this.Tag
        if(-not $dialog.Work){return}
        if($dialog.Query){
            Update-RpLookupRow $dialog
            if([datetime]::UtcNow -ge $dialog.Deadline -and -not $dialog.Stopping){$dialog.Stopping=$true;$dialog.Session.State.StopReason='Five-minute time cap reached; results are partial.';[void]$dialog.Work.PowerShell.BeginStop($null,$null)}
        }
        if($dialog.Work.Handle.IsCompleted){
            $result=Complete-RrStep $dialog.Work;$dialog.Work=$null;$dialog.Timer.Stop();$dialog.Cancel.Enabled=$false
            if($dialog.Query){
                Update-RpLookupRow $dialog
                $reason=$dialog.Session.State.StopReason;if($dialog.Session.State.Cancelled){$reason='Cancelled; results are partial.'}
                if($result.Error -and -not $reason){$reason=$result.Error}
                if($dialog.Note -and -not ([string]$reason).Contains($dialog.Note)){$reason="$reason $($dialog.Note)"}
                $dialog.Status.Text="$($dialog.List.Items.Count) matching rows; $($dialog.Session.State.Scanned) scanned. $reason Recipient counts are per row, not a distinct-person total."
                $dialog.Search.Enabled=$true
            }elseif($result.Error){$dialog.Status.Text=$result.Error;$dialog.Connect.Enabled=$true}
            else{$who=@($result.Output)[0];$dialog.Info.Text="Connected tenant: $($who.Tenant); account: $($who.Account). Read-only lookup.";$dialog.Search.Enabled=$true;$dialog.Status.Text='Signed in. Review the key and date range, then select Search.'}
        }
    })
    $f.Add_FormClosed({$dialog=$this.Tag;$dialog.Timer.Stop();$dialog.Timer.Dispose();if($dialog.Session){$dialog.Session.State.Cancelled=$true;Close-RrSession $dialog.Session}})
    $f.ResumeLayout($true);$d
}
function Show-RpLookup($Record,$Owner) {
    $dialog=New-RpLookupDialog $Record
    try{[void]$dialog.Form.ShowDialog($Owner)}finally{$dialog.Form.Dispose()}
}

function Get-RpManualSearchText($Record) {
    $values=@($Record.iocs.domains|Where-Object {$_})+@($Record.iocs.urls|Where-Object {$_})
    $evidence=if($values.Count){$values -join "`r`n"}else{'No link values were saved with this decision. Consult the recorded review evidence.'}
    "URL contents are not searched automatically. In Microsoft Purview, create a content search using the saved link host/path as a search term. Preview matches and verify the link in each message before taking action; rewritten or shortened URLs can differ. Follow Microsoft's linked search/removal procedure and use its required roles. QRA does not run that procedure.`r`n`r`nSaved link evidence:`r`n$evidence"
}
