# Host-only response dialog. No tenant writes and no generated-script execution.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions','',Scope='Function',Target='New-RpLabel|Set-RpPortal|Update-RpManifest|Set-RpContext|Update-RpOpenCount|New-RpDialog',Justification='Updates local WinForms controls and in-memory models only.')]
param()
function New-RpLabel([string]$Text, [bool]$Bold=$false) {
    $l=New-Object Windows.Forms.Label
    $l.Text=$Text;$l.AutoSize=$true;$l.Dock='Top';$l.ForeColor=$C.Text
    $l.Font=New-Font 10 $(if($Bold){'Bold'}else{'Regular'})
    $l.Margin=New-Object Windows.Forms.Padding(6)
    Set-Access $l $Text
    $l
}
function Set-RpPortal($d) {
    $d.PortalCopies.Clear()
    foreach($tab in @($d.PortalTabs.TabPages)){$tab.Dispose()}
    $d.PortalTabs.TabPages.Clear()
    foreach($type in 'Sender','Url','FileHash'){
        $page=New-Object Windows.Forms.TabPage
        $page.Text=switch($type){Sender{'Sender'} Url{'URLs'} FileHash{'Files'}}
        $page.BackColor=$C.Card
        $layout=New-Object Windows.Forms.TableLayoutPanel
        $layout.Dock='Fill';$layout.ColumnCount=1;$layout.RowCount=2
        [void]$layout.RowStyles.Add((New-Object Windows.Forms.RowStyle('Percent',65)))
        [void]$layout.RowStyles.Add((New-Object Windows.Forms.RowStyle('Percent',35)))
        $steps=New-Object Windows.Forms.TextBox
        $steps.Multiline=$true;$steps.ReadOnly=$true;$steps.ScrollBars='Vertical';$steps.Dock='Fill';$steps.Font=New-Font 10
        $steps.BackColor=$C.Card;$steps.ForeColor=if($type -eq 'Sender'){$C.Warning}else{$C.Text}
        $steps.Text=Get-RpPortalSection $d.Manifest $type
        Set-Access $steps ($page.Text+' portal steps')
        $values=New-Object Windows.Forms.TableLayoutPanel
        $values.Dock='Fill';$values.AutoScroll=$true;$values.ColumnCount=2
        [void]$values.ColumnStyles.Add((New-Object Windows.Forms.ColumnStyle('Percent',80)))
        [void]$values.ColumnStyles.Add((New-Object Windows.Forms.ColumnStyle('Percent',20)))
        $row=0
        foreach($entry in @($d.Manifest.Entries|Where-Object Type -eq $type)){
            [void]$values.RowStyles.Add((New-Object Windows.Forms.RowStyle('Absolute',(S 42))))
            $value=New-Object Windows.Forms.TextBox;$value.ReadOnly=$true;$value.Dock='Fill';$value.Text=$entry.Value
            Set-Access $value 'Exact block value'
            $copy=New-QraButton 'Copy value' 'Secondary';$copy.Dock='Fill';$copy.Tag=$entry.Value
            Set-Access $copy ('Copy '+$entry.Type+' value')
            $copy.Add_Click({[Windows.Forms.Clipboard]::SetText([string]$this.Tag);Show-QraCopied $this})
            $values.Controls.Add($value,0,$row);$values.Controls.Add($copy,1,$row);$row++
            [void]$d.PortalCopies.Add($copy)
        }
        $values.RowCount=$row+1
        [void]$values.RowStyles.Add((New-Object Windows.Forms.RowStyle('Percent',100)))
        $layout.Controls.Add($steps,0,0);$layout.Controls.Add($values,0,1);$page.Controls.Add($layout)
        [void]$d.PortalTabs.TabPages.Add($page)
    }
}
function Update-RpManifest($d) {
    $choices=@($d.Domains.CheckedItems|ForEach-Object {[string]$_})
    $d.Manifest=New-RpManifest $d.Context $choices
    $d.SaveBlock.Enabled=(@($d.Manifest.Entries).Count -gt 0)
    $d.Warning.Text=Get-RpOutboundWarning
    if(-not $d.SaveBlock.Enabled){$d.Warning.Text=(Get-QraBlockReason $d.Context.Record $d.ConfigPath)}
    Set-RpPortal $d
}
function Set-RpContext($d) {
    if($d.Selector.SelectedIndex -lt 0){return}
    $d.Context=$d.Records[$d.Selector.SelectedIndex]
    if($d.Verify){
        $verified=@(& $d.Verify $d.Context)
        if($verified.Count -eq 1){$d.Context=$verified[0]}else{$d.Context.Targets=$null}
    }
    $d.State=if($d.NoAutoStart){[pscustomobject]@{RecordDigest=$d.Context.RecordDigest;Steps=@{};Stale=$false}}else{Read-RpState $d.Context.RecordPath}
    $decision=Get-RpDecision $d.Context.Record.final_decision $d.Locale
    $d.Notice.Text=$decision.Notice
    $blocking=$d.Context.Record.final_decision -eq 'Delete and block'
    foreach($control in @($d.SaveBlock,$d.DomainTitle,$d.Domains,$d.PortalButton,$d.OpenPack)){$control.Visible=$blocking}
    if($blocking){if(-not $d.Tabs.TabPages.Contains($d.Portal)){[void]$d.Tabs.TabPages.Add($d.Portal)}}else{$d.Tabs.TabPages.Remove($d.Portal)}
    $d.Checklist.Controls.Clear();$d.Checks.Clear()
    $row=0
    $d.Checklist.RowStyles.Clear()
    foreach($step in $decision.Steps){
        [void]$d.Checklist.RowStyles.Add((New-Object Windows.Forms.RowStyle('Absolute',(S 36))))
        $check=New-Object Windows.Forms.CheckBox
        $check.Text=$step.Title;$check.AutoSize=$false;$check.Dock='Fill';$check.Font=New-Font 10
        $check.Checked=($d.State.Steps[$step.Id] -eq $true);$check.Tag=$step.Id
        Set-Access $check $step.Title
        $check.Add_CheckedChanged({$dialog=$this.FindForm().Tag; $dialog.State.Steps[[string]$this.Tag]=$this.Checked;Update-RpOpenCount $dialog})
        $link=New-Object Windows.Forms.LinkLabel;$link.Text='Microsoft steps';$link.AutoSize=$false;$link.Dock='Fill';$link.TextAlign='MiddleLeft';$link.Tag=$step.Url
        Set-Access $link ('Microsoft steps: '+$step.Title)
        if($step.Id -eq 'block'){
            $link.Text='Script + portal steps'
            $link.Add_LinkClicked({$dialog=$this.FindForm().Tag;$dialog.Tabs.SelectedTab=$dialog.Portal})
        }else{$link.Add_LinkClicked({Start-Process ([string]$this.Tag)})}
        $d.Checklist.Controls.Add($check,0,$row);$d.Checklist.Controls.Add($link,1,$row);$row++
        [void]$d.Checks.Add($check)
    }
    $d.Checklist.RowCount=$row+1
    [void]$d.Checklist.RowStyles.Add((New-Object Windows.Forms.RowStyle('Percent',100)))
    $d.Domains.Items.Clear()
    foreach($option in @(Get-RpDomainOption $d.Context)){
        if(-not $d.Domains.Items.Contains($option.Value)){[void]$d.Domains.Items.Add($option.Value,$false)}
    }
    $d.Domains.Enabled=($d.Domains.Items.Count -gt 0)
    $d.Status.Text=if($d.State.Stale){'Saved checklist is stale. The decision changed; review the steps again.'}else{'Progress is saved separately from the decision. QRA does not carry out these actions.'}
    if(-not $d.NoAutoStart){
        $saved=Test-RpPackStale $d.Context.RecordPath $d.Context
        if($saved.Stale){$d.Status.Text='Saved block script is stale: the decision changed. Save a new response pack.'}
    }
    $d.ConfigDigest=if($d.ConfigPath -and (Test-Path -LiteralPath $d.ConfigPath -PathType Leaf)){Get-RpDigest $d.ConfigPath}else{''}
    Update-RpManifest $d
    Update-RpOpenCount $d
}
function Update-RpOpenCount($d) {
    $open=@($d.Checks|Where-Object {-not $_.Checked}).Count
    $d.OpenCount.Text="$open checklist steps still open"
}
function New-RpDialog {
    param([object[]]$Records,[scriptblock]$Verify=$null,[string]$ConfigPath='', [string]$Locale='en',[switch]$NoAutoStart)
    $f=New-Object Windows.Forms.Form
    $f.SuspendLayout();Initialize-QraForm $f
    $f.Text='Response pack - Quarantine Review Assistant';$f.Size=New-Object Drawing.Size(1100,850)
    $f.MinimumSize=New-Object Drawing.Size(800,650);$f.StartPosition='CenterParent';$f.BackColor=$C.Surface
    Set-QraWindowChrome $f -NoAppId:([bool]$NoAutoStart)
    $root=New-Object Windows.Forms.TableLayoutPanel;$root.Dock='Fill';$root.ColumnCount=1;$root.RowCount=4;$root.Padding=New-Object Windows.Forms.Padding(16)
    [void]$root.RowStyles.Add((New-Object Windows.Forms.RowStyle('Absolute',36)))
    [void]$root.RowStyles.Add((New-Object Windows.Forms.RowStyle('Absolute',40)))
    [void]$root.RowStyles.Add((New-Object Windows.Forms.RowStyle('Percent',100)))
    [void]$root.RowStyles.Add((New-Object Windows.Forms.RowStyle('Absolute',58)))
    $selector=New-Object Windows.Forms.ComboBox;$selector.DropDownStyle='DropDownList';$selector.Dock='Fill';$selector.Font=New-Font 10
    Set-Access $selector 'Recorded decision for this response'
    foreach($r in $Records){[void]$selector.Items.Add(([IO.Path]::GetFileNameWithoutExtension($r.RecordPath)+' | '+$r.Record.final_decision))}
    $status=New-RpLabel 'Review the recorded decision';$status.ForeColor=$C.Warning
    $tabs=New-Object Windows.Forms.TabControl;$tabs.Dock='Fill';$tabs.Font=New-Font 10
    Set-Access $tabs 'Response sections'
    $response=New-Object Windows.Forms.TabPage;$response.Text='Response';$response.BackColor=$C.Card
    $panel=New-Object Windows.Forms.TableLayoutPanel;$panel.Dock='Fill';$panel.ColumnCount=1;$panel.RowCount=6
    foreach($height in 32,240,58,32,90,52){[void]$panel.RowStyles.Add((New-Object Windows.Forms.RowStyle('Absolute',$height)))}
    $panel.AutoScroll=$true
    $openCount=New-RpLabel '' $true
    $checklist=New-Object Windows.Forms.TableLayoutPanel;$checklist.Dock='Fill';$checklist.AutoScroll=$true;$checklist.ColumnCount=2
    [void]$checklist.ColumnStyles.Add((New-Object Windows.Forms.ColumnStyle('Percent',80)))
    [void]$checklist.ColumnStyles.Add((New-Object Windows.Forms.ColumnStyle('Percent',20)))
    $warning=New-RpLabel (Get-RpOutboundWarning) $true;$warning.AutoSize=$false;$warning.Dock='Fill';$warning.ForeColor=$C.Warning
    $domainTitle=New-RpLabel 'Optional: also block these exact domains for this decision (unchecked by default)'
    $domains=New-Object Windows.Forms.CheckedListBox;$domains.Dock='Fill';$domains.CheckOnClick=$true;$domains.Font=New-Font 10
    Set-Access $domains 'Explicit domain block choices'
    $actions=New-Object Windows.Forms.FlowLayoutPanel;$actions.Dock='Fill'
    $save=New-QraButton 'Save script + portal steps' 'Primary';$save.AutoSize=$true
    $portalButton=New-QraButton 'View portal steps' 'Secondary';$portalButton.AutoSize=$true
    $openPack=New-QraButton 'Open saved pack folder' 'Secondary';$openPack.AutoSize=$true
    $actions.Controls.AddRange(@($save,$portalButton,$openPack))
    $panel.Controls.Add($openCount,0,0);$panel.Controls.Add($checklist,0,1);$panel.Controls.Add($warning,0,2)
    $panel.Controls.Add($domainTitle,0,3);$panel.Controls.Add($domains,0,4);$panel.Controls.Add($actions,0,5)
    $response.Controls.Add($panel)
    $portal=New-Object Windows.Forms.TabPage;$portal.Text='Portal steps'
    $portalTabs=New-Object Windows.Forms.TabControl;$portalTabs.Dock='Fill';Set-Access $portalTabs 'Block list types';$portal.Controls.Add($portalTabs)
    $noticePage=New-Object Windows.Forms.TabPage;$noticePage.Text='User notice'
    $notice=New-Object Windows.Forms.TextBox;$notice.Multiline=$true;$notice.ScrollBars='Vertical';$notice.Dock='Fill';$notice.Font=New-Font 11
    Set-Access $notice 'Notice template - fill placeholders only on this host'
    $copyNotice=New-QraButton 'Copy notice to host clipboard' 'Secondary';$copyNotice.Dock='Bottom';$copyNotice.Height=40
    $localePick=New-Object Windows.Forms.ComboBox;$localePick.DropDownStyle='DropDownList';$localePick.Dock='Top'
    Set-Access $localePick 'Notice language'
    foreach($file in Get-ChildItem (Join-Path $script:RpRoot 'locales') -Filter '*.json'){[void]$localePick.Items.Add($file.BaseName)}
    $localePick.SelectedItem=$Locale
    $localePick.Add_SelectedIndexChanged({$dialog=$this.FindForm().Tag;if($dialog -and $dialog.Context){$dialog.Locale=[string]$this.SelectedItem;$template=Get-RpDecision $dialog.Context.Record.final_decision $dialog.Locale;$dialog.Notice.Text=$template.Notice;$dialog.Notice.RightToLeft=if($template.Direction -eq 'rtl'){'Yes'}else{'No'}}})
    $noticePage.Controls.Add($notice);$noticePage.Controls.Add($copyNotice);$noticePage.Controls.Add($localePick)
    $tabs.TabPages.AddRange(@($response,$portal,$noticePage))
    $bottom=New-Object Windows.Forms.FlowLayoutPanel;$bottom.Dock='Fill'
    $saveProgress=New-QraButton 'Save checklist progress' 'Secondary';$saveProgress.AutoSize=$true
    $find=New-QraButton 'Find other copies' 'Secondary';$find.AutoSize=$true
    $bottom.Controls.AddRange(@($saveProgress,$find))
    $root.Controls.Add($selector,0,0);$root.Controls.Add($status,0,1);$root.Controls.Add($tabs,0,2);$root.Controls.Add($bottom,0,3);$f.Controls.Add($root)
    $d=[pscustomobject]@{Form=$f;Records=$Records;Verify=$Verify;ConfigPath=$ConfigPath;Locale=$Locale;NoAutoStart=[bool]$NoAutoStart;Selector=$selector;Status=$status;
        Tabs=$tabs;Portal=$portal;PortalTabs=$portalTabs;PortalCopies=(New-Object Collections.Generic.List[object]);Checklist=$checklist;Checks=(New-Object Collections.Generic.List[object]);
        OpenCount=$openCount;DomainTitle=$domainTitle;PortalButton=$portalButton;OpenPack=$openPack;Warning=$warning;Domains=$domains;SaveBlock=$save;Notice=$notice;Find=$find;Context=$null;State=$null;Manifest=$null;Timer=$null;ConfigDigest='' }
    $f.Tag=$d
    $selector.Add_SelectedIndexChanged({Set-RpContext $this.FindForm().Tag})
    $domains.Add_ItemCheck({$dialog=$this.FindForm().Tag;[void]$dialog.Form.BeginInvoke([Action]{Update-RpManifest $dialog}.GetNewClosure())})
    $openPack.Add_Click({
        $dialog=$this.FindForm().Tag
        $saved=Test-RpPackStale $dialog.Context.RecordPath $dialog.Context
        if($saved.Exists -and $saved.Folder){Start-Process explorer.exe -ArgumentList ('"'+$saved.Folder+'"')}
        else{$dialog.Status.Text='No saved block pack. Review entries and select Save script + portal steps.'}
    })
    $portalButton.Add_Click({$dialog=$this.FindForm().Tag;$dialog.Tabs.SelectedTab=$dialog.Portal})
    $copyNotice.Add_Click({$dialog=$this.FindForm().Tag;[Windows.Forms.Clipboard]::SetText($dialog.Notice.Text);Show-QraCopied $this})
    $saveProgress.Add_Click({
        $dialog=$this.FindForm().Tag
        try{[void](Save-RpState $dialog.Context.RecordPath $dialog.State);$dialog.Status.Text='Checklist saved. The recorded decision is unchanged.'}
        catch{$dialog.Status.Text=$_.Exception.Message}
    })
    $save.Add_Click({
        $dialog=$this.FindForm().Tag
        try{
            if(-not $dialog.Verify){throw 'Reopen this response from the launcher to verify the record.'}
            $fresh=@(& $dialog.Verify $dialog.Context)
            if($fresh.Count -ne 1 -or $fresh[0].RecordDigest -cne $dialog.Context.RecordDigest){throw 'Decision or package changed. Reopen the response step.'}
            $choices=@($dialog.Domains.CheckedItems|ForEach-Object {[string]$_})
            $manifest=New-RpManifest $fresh[0] $choices
            if($manifest.ManifestDigest -cne $dialog.Manifest.ManifestDigest){throw 'Block entries changed. Reopen and review them before saving.'}
            $saved=Save-RpPack $fresh[0] $manifest
            $dialog.Status.Text='Saved script and portal steps. Review them; QRA never runs the script.'
            Start-Process explorer.exe -ArgumentList ('"'+$saved.Folder+'"')
        }catch{$dialog.Status.Text=$_.Exception.Message}
    })
    $find.Add_Click({$dialog=$this.FindForm().Tag;Show-RpLookup $dialog.Context.Record $dialog.Form})
    $f.ResumeLayout($true)
    if($Records.Count){$selector.SelectedIndex=0}
    if(-not $NoAutoStart){
        $timer=New-Object Windows.Forms.Timer;$timer.Interval=1500;$timer.Tag=$d;$d.Timer=$timer
        $timer.Add_Tick({
            $dialog=$this.Tag
            try{
                if((Get-RpDigest $dialog.Context.RecordPath) -cne $dialog.Context.RecordDigest){throw 'Decision changed.'}
                $configDigest=if($dialog.ConfigPath -and (Test-Path -LiteralPath $dialog.ConfigPath -PathType Leaf)){Get-RpDigest $dialog.ConfigPath}else{''}
                if($configDigest -cne $dialog.ConfigDigest){throw 'Organization settings changed.'}
                if((Test-RpPackStale $dialog.Context.RecordPath $dialog.Context).Stale){$dialog.Status.Text='Saved block pack is stale or modified. Review and save a new pack.'}
            }catch{$dialog.Status.Text='Saved response is stale: '+$_.Exception.Message+' Reopen this response.';$dialog.SaveBlock.Enabled=$false}
        })
        $timer.Start();$f.Add_FormClosed({$dialog=$this.Tag;if($dialog.Timer){$dialog.Timer.Stop();$dialog.Timer.Dispose()}})
    }
    $d
}
