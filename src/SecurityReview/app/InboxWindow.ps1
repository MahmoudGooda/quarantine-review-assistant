# Quarantine Review Assistant - Review Inbox window (host).
# Reuses InboxState.ps1, QraUi.ps1, ReleaseRequests.ps1, and PowerShellEngine.ps1.
# ASCII only. Windows PowerShell 5.1 and PowerShell 7.6+.
param(
    [string]$Incoming = '',
    [string]$Reports = '',
    [string]$StateDir = '',
    [string]$ConfigFile = '',
    [string]$Screenshot = '',
    [int]$ScreenshotDpi = 0,
    [string]$ScreenshotSize = '',
    [switch]$NoAutoStart,
    [switch]$SkipMutex,
    [hashtable]$LauncherSplash
)

$script:InboxVersion = '2.3.5'
$script:InboxQuarantineUrl = 'https://security.microsoft.com/quarantine'

function Test-InboxBadPath([string]$Value, [string]$ParamName) {
    if ([string]::IsNullOrWhiteSpace($Value) -or $Value.Trim() -match '^(?i)(?:\$?true|\$?false)\z' -or $Value -match '[\x00-\x1F"<>|*?]') {
        throw "Invalid -$ParamName path: '$Value'. Pass a folder path, not a boolean."
    }
}
foreach ($pair in @(@('Incoming', $Incoming), @('Reports', $Reports), @('StateDir', $StateDir), @('ConfigFile', $ConfigFile), @('Screenshot', $Screenshot))) {
    if ($PSBoundParameters.ContainsKey($pair[0])) { Test-InboxBadPath $pair[1] $pair[0] }
}

function Get-InboxScriptArgument($Bound) {
    foreach ($key in 'Incoming','Reports','StateDir','ConfigFile') {
        if ($Bound.ContainsKey($key)) {
            "-$key"
            '"' + ($Bound[$key] -replace '(\\+)$','$1$1') + '"'
        }
    }
    if ($Bound.SkipMutex) { '-SkipMutex' }
}

$script:InboxRoot = Split-Path -Parent $PSScriptRoot
$script:InboxAppDir = $PSScriptRoot
if (-not $Incoming) { $Incoming = Join-Path $script:InboxRoot 'Incoming' }
if (-not $Reports) { $Reports = Join-Path $script:InboxRoot 'Reports' }
if (-not $StateDir) { $StateDir = Join-Path $script:InboxRoot 'State' }
if (-not $ConfigFile) { $ConfigFile = Join-Path $script:InboxRoot 'config\organization.json' }

. (Join-Path $PSScriptRoot 'PowerShellEngine.ps1')
$script:InboxDirect = (-not $NoAutoStart) -and (-not $Screenshot) -and ($env:USERNAME -ne 'WDAGUtilityAccount')
if ($script:InboxDirect) {
    $handoff = Invoke-QraEngineHandoff -ScriptPath $PSCommandPath -ScriptArgs @(Get-InboxScriptArgument $PSBoundParameters)
    if (-not $handoff.Continue) { exit $handoff.ExitCode }
}

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
try { [System.Windows.Forms.Application]::SetCompatibleTextRenderingDefault($false) } catch { $null = $_ }
if ($Screenshot) { $env:QRA_DPI_MODE = 'system' }
if ($LauncherSplash.State) { $LauncherSplash.State.Status = 'Loading the interface...' }
. (Join-Path $PSScriptRoot 'QraUi.ps1')
. (Join-Path $PSScriptRoot 'ReleaseRequests.ps1')
. (Join-Path $PSScriptRoot 'HostSetup.ps1')
. (Join-Path $PSScriptRoot 'InboxState.ps1')
. (Join-Path $PSScriptRoot 'SandboxQueue.ps1')
. (Join-Path $PSScriptRoot 'InboxSandbox.ps1')
. (Join-Path $PSScriptRoot 'InboxHeaderView.ps1')
. (Join-Path $PSScriptRoot 'InboxBlockView.ps1')
. (Join-Path $PSScriptRoot 'InboxDownload.ps1')
. (Join-Path $PSScriptRoot 'InboxDomainsView.ps1')

if ($ScreenshotDpi -gt 0) { Set-QraEmulatedDpi $ScreenshotDpi }
elseif ($script:QraPerMonitor -and -not $NoAutoStart) { Set-QraEmulatedDpi (Get-QraMonitorDpi) }
if ($script:InboxDirect -and -not $env:QRA_INBOX_PROBE_OUT) { Enable-QraForeground; Hide-QraConsole }

function Get-InboxLocalFile([string]$Directory) {
    if (-not $Directory -or -not (Test-Path -LiteralPath $Directory -PathType Container)) { return @() }
    try {
        @(Get-ChildItem -LiteralPath $Directory -File -Force -ErrorAction Stop |
            Where-Object { $_.Name -ne 'PLACE_ZIP_HERE.txt' -and $_.Extension -ne '.qra-part' -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } |
            Sort-Object LastWriteTime -Descending)
    } catch { @() }
}

function Read-InboxDecisionMap([string]$Directory, [hashtable]$Cache = $null) {
    $map = @{}
    if (-not $Directory -or -not (Test-Path -LiteralPath $Directory -PathType Container)) { return $map }
    try {
        $files = @(Get-ChildItem -LiteralPath $Directory -File -Filter 'Decision-*.json' -ErrorAction Stop |
            Where-Object { $_.Name -notlike '*-report.json' -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } |
            Sort-Object LastWriteTimeUtc, Name)
        $seen = @{}
        foreach ($f in $files) {
            $sig = '{0}|{1}|{2}' -f $f.Name, $f.Length, $f.LastWriteTimeUtc.Ticks
            $seen[$sig] = $true
            if ($Cache -and $Cache.ContainsKey($sig)) { $rec = $Cache[$sig] } else {
                $rec = $null
                try {
                    $r = [IO.File]::ReadAllText($f.FullName) | ConvertFrom-Json -ErrorAction Stop
                    if ($r -is [pscustomobject] -and $r.record_complete -is [bool] -and $r.record_complete -and
                        $r.input_sha256 -is [string] -and $r.input_sha256 -match '\A[0-9a-f]{64}\z' -and
                        $r.final_decision -is [string] -and $r.final_decision.Trim()) {
                        $r | Add-Member -NotePropertyName SourceSignature -NotePropertyValue $sig -Force
                        $rec = $r
                    }
                } catch { $null = $_ }
                if ($Cache) { $Cache[$sig] = $rec }
            }
            if ($rec) { $map[([string]$rec.input_sha256).ToLowerInvariant()] = $rec }
        }
        if ($Cache) { foreach ($k in @($Cache.Keys)) { if (-not $seen.ContainsKey($k)) { $Cache.Remove($k) } } }
    } catch { $null = $_ }
    $map
}

function Get-InboxTextWidth([string]$Text, $Font) {
    $fl = [System.Windows.Forms.TextFormatFlags]::NoPadding -bor [System.Windows.Forms.TextFormatFlags]::SingleLine -bor [System.Windows.Forms.TextFormatFlags]::NoPrefix
    [System.Windows.Forms.TextRenderer]::MeasureText($Text, $Font, (New-Object System.Drawing.Size(4000, 100)), $fl).Width
}


function Get-InboxFileSig([string]$Path) {
    if (-not $Path -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return '' }
    try { $fi = [IO.FileInfo]::new($Path); '{0}|{1}' -f $fi.Length, $fi.LastWriteTimeUtc.Ticks } catch { '' }
}

function Sync-InboxTip($Ctx, $Ctl, [string]$Text) {
    if (-not $Ctl -or -not $Ctx.Tip) { return }
    if (-not [string]::Equals($Ctx.Tip.GetToolTip($Ctl), $Text, [StringComparison]::Ordinal)) { $Ctx.Tip.SetToolTip($Ctl, $Text) }
    if ($Ctx.DisabledTips) {
        if ($Ctx.ActiveDisabledTipCtl -eq $Ctl -and ($Ctl.Enabled -or -not $Text -or $Ctx.DisabledTips[$Ctl] -ne $Text)) {
            Clear-InboxDisabledTip $Ctx $Ctl.Parent
        }
        if ($Text -and -not $Ctl.Enabled) { $Ctx.DisabledTips[$Ctl] = $Text }
        else { [void]$Ctx.DisabledTips.Remove($Ctl) }
    }
}

function Sync-InboxDisabledTipHover($Ctx, $Parent, [int]$X, [int]$Y) {
    if (-not $Ctx -or -not $Parent -or -not $Ctx.Tip -or -not $Ctx.DisabledTips) { return }
    $hit = $Parent.GetChildAtPoint((New-Object System.Drawing.Point($X, $Y)), [System.Windows.Forms.GetChildAtPointSkip]::Invisible)
    if ($hit -and -not $hit.Enabled -and $Ctx.DisabledTips.ContainsKey($hit)) {
        $msg = [string]$Ctx.DisabledTips[$hit]
        if (-not [object]::ReferenceEquals($Ctx.ActiveDisabledTipCtl, $hit)) {
            if ($Ctx.ActiveDisabledTipCtl) { Clear-InboxDisabledTip $Ctx $Ctx.ActiveDisabledTipCtl.Parent }
            $Ctx.ActiveDisabledTipCtl = $hit
            $Ctx.HoverTip.Show($msg, $Parent, $hit.Left, ($hit.Bottom + (S 4)))
        }
        return
    }
    Clear-InboxDisabledTip $Ctx $Parent
}

function Clear-InboxDisabledTip($Ctx, $Parent) {
    if (-not $Ctx -or -not $Parent -or -not $Ctx.Tip) { return }
    if ($Ctx.ActiveDisabledTipCtl -and [object]::ReferenceEquals($Ctx.ActiveDisabledTipCtl.Parent, $Parent)) {
        $Ctx.HoverTip.Hide($Parent)
        $Ctx.ActiveDisabledTipCtl = $null
    }
}

function Get-InboxDateTick($Val) {
    if ($null -eq $Val -or "$Val" -eq '') { return [long]0 }
    try {
        $dt = [datetime]$Val
        if ($dt.Kind -eq [DateTimeKind]::Unspecified) { $dt = [DateTime]::SpecifyKind($dt, [DateTimeKind]::Local) }
        $dt.ToUniversalTime().Ticks
    } catch { [long]0 }
}

function Invoke-InboxSafe($Ctx, [scriptblock]$Action) {
    try { & $Action } catch {
        $Ctx.BannerText = 'Warning: Could not complete that action.'
        $Ctx.BannerTone = 'Neutral'
        if ($Ctx.Ctl -and $Ctx.Ctl.BtnAddFiles) { $Ctx.Ctl.BtnAddFiles.Enabled = $true }
        if ($Ctx.Ctl -and $Ctx.Ctl.BtnMore) { $Ctx.Ctl.BtnMore.Enabled = $true }
        if ($Ctx.Ctl -and $Ctx.Ctl.LblDetail2) { Sync-InboxDetail $Ctx }
    }
}

function Sync-InboxBgRunspace($Ctx) {
    if ($Ctx.BgRs -or $Ctx.NoAutoStart) { return }
    $iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    $functions = @('Get-InboxLocalFile', 'Read-InboxDecisionMap', 'Read-QraInboxState', 'Get-InboxFileSig',
        'Read-QraQueueArray', 'Read-QraQueue', 'Read-QraQueueStatus', 'Test-QraQueueName', 'Write-QraQueueFile',
        'Get-QraQueueFile', 'Get-QraVerifiedQueueFile', 'Get-InboxSandboxSession', 'Get-InboxSandboxSnapshot',
        'Invoke-InboxSandboxLaunch', 'Read-QraHostSettings', 'Write-SandboxProfile') + $ReadinessFunctions
    foreach ($fn in $functions) {
        $iss.Commands.Add((New-Object System.Management.Automation.Runspaces.SessionStateFunctionEntry($fn, (Get-Item -LiteralPath "function:$fn").ScriptBlock.ToString())))
    }
    $rs = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace($iss)
    $rs.ThreadOptions = [System.Management.Automation.Runspaces.PSThreadOptions]::ReuseThread
    $Ctx.BgRs = $rs
    $rs.OpenAsync()
}

function Invoke-InboxBgWork($Ctx, [scriptblock]$Script, [hashtable]$Variables = @{}) {
    if (-not $Ctx.BgRs -or $Ctx.BgRs.RunspaceStateInfo.State -ne 'Opened' -or $Ctx.BgRs.RunspaceAvailability -ne 'Available') { return $null }
    foreach ($k in $Variables.Keys) { $Ctx.BgRs.SessionStateProxy.SetVariable([string]$k, $Variables[$k]) }
    $ps = [powershell]::Create(); $ps.Runspace = $Ctx.BgRs
    [void]$ps.AddScript($Script.ToString(), $true)
    [pscustomobject]@{ PowerShell = $ps; Handle = $ps.BeginInvoke(); Disposed = $false; Result = $null; Shared = $true }
}

function Complete-InboxAnyWork($Work) {
    if (-not $Work) { return [pscustomobject]@{ Output = @(); Error = $null } }
    if (-not $Work.PSObject.Properties['Shared']) { return (Complete-QraWork $Work) }
    $out = @(); $err = $null
    try { $out = @($Work.PowerShell.EndInvoke($Work.Handle)) } catch { $err = $_.Exception.Message }
    if (-not $err -and $Work.PowerShell.Streams.Error.Count -gt 0) { $err = [string]$Work.PowerShell.Streams.Error[0] }
    try { $Work.PowerShell.Dispose() } catch { $null = $_ }
    $Work.Disposed = $true
    [pscustomobject]@{ Output = $out; Error = $err }
}

function Sync-InboxHashResult($Ctx) {
    if (-not $Ctx.HashWork -or -not (Test-QraWork $Ctx.HashWork)) { return $false }
    $res = Complete-InboxAnyWork $Ctx.HashWork
    $Ctx.HashWork = $null
    $retryAt = [DateTime]::UtcNow.AddMilliseconds(1500)
    $changed = $false
    if ($res.Error) {
        foreach ($item in @($Ctx.HashBatchKeys)) { if ($item -and $item.Key) { $Ctx.HashRetryAt[$item.Key] = $retryAt } }
        $Ctx.HashBatchKeys = @()
        return $false
    }
    foreach ($o in @($res.Output)) {
        if (-not $o -or -not $o.Key) { continue }
        $k = [string]$o.Key
        if ($o.Failed -or -not $o.Hash) { $Ctx.HashRetryAt[$k] = $retryAt; continue }
        $prev = $Ctx.FileHashes[$k]
        if (-not $prev -or $prev.Sig -ne $o.Sig -or $prev.Hash -ne $o.Hash) {
            $Ctx.FileHashes[$k] = @{ Sig = [string]$o.Sig; Hash = [string]$o.Hash }
            $changed = $true
        }
        $Ctx.HashRetryAt.Remove($k)
    }
    $Ctx.HashBatchKeys = @()
    $changed
}

function Invoke-InboxPendingHash($Ctx) {
    if ($Ctx.HashWork -or $Ctx.NoAutoStart) { return }
    $now = [DateTime]::UtcNow
    $live = @{}; $batch = New-Object System.Collections.Generic.List[object]
    foreach ($f in @($Ctx.LocalFiles)) {
        $k = ([string]$f.FullName).ToLowerInvariant(); $sig = '{0}|{1}' -f $f.Length, $f.LastWriteTimeUtc.Ticks
        $live[$k] = $true
        $have = $Ctx.FileHashes[$k]
        if ($have -and $have.Sig -eq $sig) { continue }
        $retry = $Ctx.HashRetryAt[$k]
        if ($retry -and $now -lt $retry) { continue }
        $batch.Add([pscustomobject]@{ Key = $k; Path = [string]$f.FullName; Sig = $sig })
    }
    foreach ($k in @($Ctx.FileHashes.Keys)) { if (-not $live.ContainsKey($k)) { $Ctx.FileHashes.Remove($k) } }
    foreach ($k in @($Ctx.HashRetryAt.Keys)) { if (-not $live.ContainsKey($k)) { $Ctx.HashRetryAt.Remove($k) } }
    if ($batch.Count -eq 0) { return }
    $Ctx.HashBatchKeys = $batch.ToArray()
    try {
        $Ctx.HashWork = Invoke-InboxBgWork -Ctx $Ctx -Script {
            foreach ($item in $hashBatch) {
                try {
                    $h = (Get-FileHash -LiteralPath $item.Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
                    [pscustomobject]@{ Key = $item.Key; Sig = $item.Sig; Hash = $h; Failed = $false }
                } catch {
                    [pscustomobject]@{ Key = $item.Key; Sig = $item.Sig; Hash = ''; Failed = $true }
                }
            }
        } -Variables @{ hashBatch = $Ctx.HashBatchKeys }
    } catch {
        $Ctx.HashWork = $null
        $when = [DateTime]::UtcNow.AddMilliseconds(1500)
        foreach ($item in $Ctx.HashBatchKeys) { $Ctx.HashRetryAt[$item.Key] = $when }
    }
}

function Build-InboxLocalItem($Ctx) {
    @(foreach ($f in @($Ctx.LocalFiles)) {
        $k = ([string]$f.FullName).ToLowerInvariant(); $sig = '{0}|{1}' -f $f.Length, $f.LastWriteTimeUtc.Ticks
        $entry = $Ctx.FileHashes[$k]
        $sha = if ($entry -and $entry.Sig -eq $sig) { [string]$entry.Hash }
               elseif ($Ctx.IncomingHashes -and $Ctx.IncomingHashes.ContainsKey([string]$f.FullName)) { [string]$Ctx.IncomingHashes[[string]$f.FullName] }
               else { '' }
        [pscustomobject]@{ Name = [string]$f.Name; FullName = [string]$f.FullName; Length = $f.Length; LastWriteTime = $f.LastWriteTime; LastWriteTimeUtc = $f.LastWriteTimeUtc; Sha256 = $sha }
    })
}

function Get-InboxSortedRow($Ctx, [object[]]$Rows) {
    $list = @($Rows | Where-Object { $_ })
    if ($list.Count -le 1) { return $list }
    $col = $Ctx.SortCol; $desc = [bool]$Ctx.SortDesc
    if ($col -notin 'Received','Expires','Headers') {
        [array]::Sort($list, [Comparison[object]]{
            param($left, $right)
            $cmp = [string]::CompareOrdinal([string]$left.$col, [string]$right.$col)
            if (-not $cmp) { return [string]::CompareOrdinal($left.Key, $right.Key) }
            if ($desc) { return -$cmp }
            $cmp
        })
        return $list
    }
    $expr = switch ($col) {
        'Received' { { Get-InboxDateTick $_.Received } }
        'Expires'  { { if (-not $_.Expires) { if ($desc) { [long]0 } else { [long]::MaxValue } } else { Get-InboxDateTick $_.Expires } } }
        'Headers'  { { [string]$_.HeaderChip.Label } }
        default    { { ([string]$_.$col).ToLowerInvariant() } }
    }
    @($list | Sort-Object -Property @{ Expression = $expr; Descending = $desc }, @{ Expression = { [string]$_.Key }; Descending = $false })
}

function Sync-InboxSortHeader($Ctx) {
    $cols = @('Received', 'Sender', 'Subject', 'Type', 'Expires', 'Headers', 'Status')
    $arrow = if ($Ctx.SortDesc) { [char]0x25BC } else { [char]0x25B2 }
    for ($i = 0; $i -lt $cols.Count; $i++) {
        $txt = if ($cols[$i] -eq $Ctx.SortCol) { "$($cols[$i]) $arrow" } else { $cols[$i] }
        if ($Ctx.Ctl.List.Columns[$i].Text -ne $txt) { $Ctx.Ctl.List.Columns[$i].Text = $txt }
    }
}

function Sync-InboxRow($Ctx) {
    $Ctx.LocalItems = Build-InboxLocalItem $Ctx
    $queue = @{}
    foreach ($file in $Ctx.LocalItems) {
        $item = $Ctx.QueueRows[$file.Name]
        if ($item -and $item.Hash -eq $file.Sha256) { $queue[$file.Name] = $item.Status }
    }
    foreach ($item in $Ctx.QueuePending) { $queue[$item.file_name] = 'Starting' }
    $merged = @(Merge-QraInboxRow -Requests @($Ctx.RemoteRows) -LocalFiles $Ctx.LocalItems -Decisions $Ctx.DecisionMap -InboxState @($Ctx.InboxState) -QueueState $queue -ConfigPath $Ctx.ConfigFile -ConfiguredDomains $Ctx.Domains)
    $Ctx.Rows = @(Get-InboxSortedRow $Ctx $merged)
    Sync-InboxView $Ctx
}

function Sync-InboxLocal($Ctx) {
    $Ctx.LocalFiles = @(Get-InboxLocalFile $Ctx.Incoming)
    $Ctx.DecisionMap = Read-InboxDecisionMap $Ctx.Reports $Ctx.DecisionCache
    $Ctx.InboxState = @(Read-QraInboxState -Path (Join-Path $Ctx.StateDir 'inbox.json'))
    $Ctx.InboxStateSig = Get-InboxFileSig (Join-Path $Ctx.StateDir 'inbox.json')
    $Ctx.ConfigSig = Get-InboxFileSig $Ctx.ConfigFile
    $Ctx.Domains = @(Get-QraConfiguredDomain $Ctx.ConfigFile)
    Invoke-InboxPendingHash $Ctx
    Sync-InboxRow $Ctx
}

function Sync-InboxWatcher($Ctx) {
    if ($Ctx.NoAutoStart -or -not $Ctx.Form.IsHandleCreated) { return }
    $dirs = @($Ctx.Incoming, $Ctx.Reports, $Ctx.StateDir, $(if ($Ctx.ConfigFile) { Split-Path -Parent $Ctx.ConfigFile } else { '' }))
    foreach ($d in $dirs) {
        if (-not $d -or $Ctx.Watchers.ContainsKey($d) -or -not (Test-Path -LiteralPath $d -PathType Container)) { continue }
        try {
            $w = New-Object System.IO.FileSystemWatcher($d)
            $w.IncludeSubdirectories = $false
            $w.NotifyFilter = [IO.NotifyFilters]'FileName, LastWrite, Size'
            $w.SynchronizingObject = $Ctx.Form
            $onDirty = { param($s) if ($s -and $s.SynchronizingObject -and $s.SynchronizingObject.Tag) { $s.SynchronizingObject.Tag.LocalDirty = $true } }
            $w.Add_Created($onDirty); $w.Add_Changed($onDirty); $w.Add_Deleted($onDirty); $w.Add_Renamed($onDirty)
            $w.Add_Error({
                param($eventSource)
                $owner = $eventSource.SynchronizingObject.Tag
                if ($owner) {
                    $owner.LocalDirty = $true
                    $owner.Watchers.Remove($eventSource.Path)
                    $eventSource.Dispose()
                }
            })
            $w.EnableRaisingEvents = $true
            $Ctx.Watchers[$d] = $w
            $Ctx.LocalDirty = $true
        } catch { $null = $_ }
    }
}

function Invoke-InboxScan($Ctx) {
    if ($Ctx.ScanWork -or $Ctx.NoAutoStart) { return }
    $cacheCopy = @{}
    foreach ($k in @($Ctx.DecisionCache.Keys)) { $cacheCopy[$k] = $Ctx.DecisionCache[$k] }
    $vars = @{
        ScanQueue = $Ctx.QueuePaths; ScanVerifyQueue = [bool]$Ctx.VerifyQueue; ScanSeenProfile = $Ctx.SeenProfileTicks; ScanHashes = $(if ($Ctx.FileHashes) { $Ctx.FileHashes.Clone() } else { @{} })
        ScanInc = $Ctx.Incoming; ScanRep = $Ctx.Reports; ScanState = (Join-Path $Ctx.StateDir 'inbox.json')
        ScanCfg = $Ctx.ConfigFile; ScanCache = $cacheCopy; PrevStateSig = $Ctx.InboxStateSig; PrevCfgSig = $Ctx.ConfigSig
    }
    try {
        $Ctx.ScanWork = Invoke-InboxBgWork -Ctx $Ctx -Script {
            $files = @(Get-InboxLocalFile $ScanInc)
            $decMap = Read-InboxDecisionMap $ScanRep $ScanCache
            $stSig = Get-InboxFileSig $ScanState
            $stChanged = ($stSig -ne $PrevStateSig)
            $stItems = if ($stChanged) { @(Read-QraInboxState -Path $ScanState) } else { $null }
            $cfgSig = Get-InboxFileSig $ScanCfg
            $domains = if ($cfgSig -ne $PrevCfgSig) { Get-QraConfiguredDomain $ScanCfg }
            $fSig = (@($files | Sort-Object FullName | ForEach-Object { '{0}|{1}|{2}' -f $_.Name, $_.Length, $_.LastWriteTimeUtc.Ticks }) -join ';')
            $dSig = (@($decMap.Keys | Sort-Object | ForEach-Object { '{0}={1}|{2}' -f $_, $decMap[$_].final_decision, $decMap[$_].SourceSignature }) -join ';')
            $sandbox = if ($ScanQueue) { Get-InboxSandboxSnapshot $ScanQueue $files $decMap $ScanHashes $ScanVerifyQueue $ScanSeenProfile }
            [pscustomobject]@{ Sandbox = $sandbox; Domains = @($domains); Files = $files; DecMap = $decMap; DecCache = $ScanCache; StateSig = $stSig; StateChanged = $stChanged; StateItems = $stItems; CfgSig = $cfgSig; CfgChanged = ($cfgSig -ne $PrevCfgSig); AllSig = "$fSig#$dSig#$stSig#$cfgSig#$($sandbox.Signature)" }
        } -Variables $vars
    } catch { $Ctx.ScanWork = $null }
}

function Step-InboxScanResult($Ctx) {
    if (-not $Ctx.ScanWork -or -not (Test-QraWork $Ctx.ScanWork)) { return $false }
    $res = Complete-InboxAnyWork $Ctx.ScanWork
    $Ctx.ScanWork = $null
    if ($Ctx.ScanBeforeImport) {
        $Ctx.ScanBeforeImport = $false
        $Ctx.LocalDirty = $true
        return $false
    }
    if ($res.Error) { $Ctx.LocalDirty = $true; return $false }
    $out = @($res.Output | Where-Object { $_ -and $_.PSObject.Properties['Files'] }) | Select-Object -Last 1
    if (-not $out) { $Ctx.LocalDirty = $true; return $false }
    $Ctx.LocalFiles = @($out.Files)
    if ($out.Sandbox) {
        $Ctx.QueueRows = $out.Sandbox.Rows
        $Ctx.SandboxSession = $out.Sandbox.Session
        if ($Ctx.SandboxSession.Managed) { $Ctx.SeenProfileTicks = $Ctx.SandboxSession.ProfileTicks }
        foreach ($path in $out.Sandbox.Verified.Keys) { $Ctx.FileHashes[$path] = $out.Sandbox.Verified[$path] }
    }
    $queueRefreshed = $Ctx.QueueRefreshPending
    $Ctx.QueueRefreshPending = $false
    $Ctx.DecisionMap = $out.DecMap
    $Ctx.DecisionCache = $out.DecCache
    if ($out.StateChanged) { $Ctx.InboxState = @($out.StateItems); $Ctx.InboxStateSig = [string]$out.StateSig }
    $cfgChanged = [bool]$out.CfgChanged
    if ($cfgChanged) { $Ctx.Domains = @($out.Domains) }
    $Ctx.ConfigSig = [string]$out.CfgSig
    if ([string]::Equals($out.AllSig, $Ctx.ScanSig, [StringComparison]::Ordinal) -and -not $cfgChanged -and -not $queueRefreshed) { return $false }
    $Ctx.ScanSig = [string]$out.AllSig
    $true
}

function Step-InboxLiveTick($Ctx) {
    Step-InboxSetup $Ctx
    Step-InboxCleanup $Ctx
    Step-InboxSessionWork $Ctx
    Sync-InboxBgRunspace $Ctx
    Sync-InboxWatcher $Ctx
    $needUpdate = [bool](Sync-InboxHashResult $Ctx)
    if (Step-InboxScanResult $Ctx) { $needUpdate = $true }
    Step-InboxSandbox $Ctx
    $now = [DateTime]::UtcNow
    if ($now -ge $Ctx.NextRescan) {
        $Ctx.NextRescan = $now.AddSeconds(30)
        $Ctx.VerifyQueue = $true
        $Ctx.LocalDirty = $true
    }
    if ($now -ge $Ctx.NextPollAt) {
        $Ctx.NextPollAt = $now.AddMilliseconds(2500)
        $Ctx.LocalDirty = $true
        $dirs = @($Ctx.Incoming, $Ctx.Reports, $Ctx.StateDir, $(if ($Ctx.ConfigFile) { Split-Path -Parent $Ctx.ConfigFile } else { '' }))
        foreach ($d in $dirs) { if ($d -and -not $Ctx.Watchers.ContainsKey($d) -and (Test-Path -LiteralPath $d -PathType Container)) { $Ctx.LocalDirty = $true } }
    }
    if ($Ctx.LocalDirty -and -not $Ctx.ScanWork -and -not $Ctx.HashWork -and -not $Ctx.QueuePending -and -not $Ctx.CleanupWork) {
        Invoke-InboxScan $Ctx
        if ($Ctx.ScanWork) { $Ctx.LocalDirty = $false; $Ctx.VerifyQueue = $false }
    }
    if ($needUpdate) { Sync-InboxRow $Ctx }
    elseif (-not $Ctx.HashWork -and -not $Ctx.ScanWork -and -not $Ctx.QueuePending) { Invoke-InboxPendingHash $Ctx }
}

function Sync-InboxLayout($Ctx) {
    if (-not $Ctx -or -not $Ctx.Form -or $Ctx.Form.IsDisposed -or $script:QraDpiBusy) { return }
    Use-QraFormDpi $Ctx.Form
    $k = $Ctx.Ctl
    foreach ($label in $k.Values) {
        if ($label -is [Windows.Forms.Label]) { $label.AccessibleName = $label.Text; $label.UseMnemonic = $false }
    }
    $cw = $Ctx.Form.ClientSize.Width
    $ch = $Ctx.Form.ClientSize.Height
    $pad = S 16
    $hh = S 52
    if ($Ctx.SetupVisible) {
        if (-not $Ctx.SignedIn -and $Ctx.ModuleInstalled -and $Ctx.Phase -ne 'SigningIn') { $k.BtnHdrSignIn.Visible = $true }
        foreach ($name in 'BtnRefresh','BtnMore','BtnAddFiles','LblCapNotice','EmptyCard','List','DetailCard','NoticeBar') {
            $k[$name].Visible = $false
        }
        Sync-SetupLayout $Ctx
    }
    if ($Ctx.HeaderVisible) {
        foreach ($name in 'BtnRefresh','BtnMore','BtnAddFiles','LblCapNotice','EmptyCard','List','DetailCard','NoticeBar') { $k[$name].Visible = $false }
        Sync-InboxHeaderLayout $Ctx
    }
    if ($Ctx.BlockVisible) {
        foreach ($name in 'BtnRefresh','BtnMore','BtnAddFiles','LblCapNotice','EmptyCard','List','DetailCard','NoticeBar') { $k[$name].Visible = $false }
        Sync-InboxBlockLayout $Ctx
    }
    if ($Ctx.PasswordVisible -or $Ctx.DownloadedVisible) {
        foreach ($name in 'BtnRefresh','BtnMore','BtnAddFiles','LblCapNotice','EmptyCard','List','DetailCard','NoticeBar') { $k[$name].Visible = $false }
        Sync-InboxDownloadLayout $Ctx
    }
    if ($Ctx.DomainsVisible) {
        foreach ($name in 'BtnRefresh','BtnMore','BtnAddFiles','LblCapNotice','EmptyCard','List','DetailCard','NoticeBar') { $k[$name].Visible = $false }
        Sync-InboxDomainLayout $Ctx
    }
    $k.Header.SetBounds(0, 0, $cw, $hh)
    $k.Title.SetBounds((S 20), (S 10), (S $(if ($Ctx.BlockVisible -or $Ctx.PasswordVisible -or $Ctx.DomainsVisible) { 320 } else { 200 })), (S 32))
    $setupW = S 56
    $k.LinkSetup.SetBounds(($cw - $setupW - $pad), (S 13), $setupW, (S 26))
    $hdrBtnW = S 84
    $k.BtnHdrSignIn.SetBounds(($k.LinkSetup.Left - $hdrBtnW - (S 12)), (S 11), $hdrBtnW, (S 30))
    $authRight = if ($k.BtnHdrSignIn.Visible) { $k.BtnHdrSignIn.Left - (S 12) } else { $k.LinkSetup.Left - (S 12) }
    $authW = [Math]::Max((S 120), (S 260))
    $k.LblAuth.SetBounds(($authRight - $authW), (S 14), $authW, (S 24))

    $tbY = $hh + (S 8)
    $btnH = S 32
    $k.BtnRefresh.SetBounds($pad, $tbY, (S 102), $btnH)
    $k.BtnAddFiles.SetBounds(($k.BtnRefresh.Right + (S 8)), $tbY, (S 116), $btnH)
    $k.BtnMore.SetBounds(($cw - $pad - (S 80)), $tbY, (S 80), $btnH)
    $capLeft = $k.BtnAddFiles.Right + (S 12)
    $capW = [Math]::Max(0, $k.BtnMore.Left - $capLeft - (S 12))
    $k.LblCapNotice.SetBounds($capLeft, ($tbY + (S 4)), $capW, (S 24))

    $footH = S 24
    $k.LblFooter.SetBounds((S 20), ($ch - $footH), ($cw - (S 40)), (S 20))
    $contentTop = $tbY + $btnH + (S 8)
    $filtered = !$Ctx.SetupVisible -and [bool]$k.Filter.Text
    $k.Filter.Visible = $filtered; $k.ClearFilter.Visible = $filtered
    if ($filtered) {
        $k.ClearFilter.SetBounds(($cw - $pad - (S 106)), $contentTop, (S 106), (S 28))
        $k.Filter.SetBounds($pad,$contentTop,($k.ClearFilter.Left - $pad - (S 8)),(S 28))
        $contentTop += S 34
    }
    if ($k.NoticeBar.Visible) {
        $nbH = S 46
        $k.NoticeBar.SetBounds($pad, $contentTop, ($cw - 2 * $pad), $nbH)
        $nbEdge = $k.NoticeBar.Width - (S 10)
        if ($k.BtnNotice2.Visible) {
            $nbW2 = [Math]::Max((S 80), (Get-InboxTextWidth $k.BtnNotice2.Text $k.BtnNotice2.Font) + (S 28))
            $k.BtnNotice2.SetBounds(($nbEdge - $nbW2), (S 6), $nbW2, (S 34))
            $nbEdge = $k.BtnNotice2.Left - (S 8)
        }
        $nbW1 = if ($k.BtnNotice.Visible) { [Math]::Max((S 96), (Get-InboxTextWidth $k.BtnNotice.Text $k.BtnNotice.Font) + (S 28)) } else { 0 }
        if ($k.BtnNotice.Visible) {
            $k.BtnNotice.SetBounds(($nbEdge - $nbW1), (S 6), $nbW1, (S 34))
            $nbEdge = $k.BtnNotice.Left - (S 12)
        }
        $k.SpNotice.SetBounds((S 12), (S 11), (S 24), (S 24))
        $left = if ($k.SpNotice.Visible) { S 46 } else { S 14 }
        $k.LblNotice.SetBounds($left, (S 11), [Math]::Max((S 80), ($nbEdge - $left)), (S 24))
        $contentTop += $nbH + (S 8)
    }

    $areaBottom = $ch - $footH - (S 6)
    if ($k.EmptyCard.Visible) {
        $ecW = [Math]::Min((S 500), ($cw - 2 * $pad))
        $errH = if ($k.LblEmptyErr.Visible -and $k.LblEmptyErr.Text) { [Math]::Max((S 20), (Measure-Wrapped $k.LblEmptyErr.Text $k.LblEmptyErr.Font ($ecW - (S 48))) + (S 2)) } else { 0 }
        $ecH = if ($errH -gt 0) { (S 162) + $errH } else { S 184 }
        $k.EmptyCard.SetBounds([int](($cw - $ecW) / 2), ($contentTop + [Math]::Max((S 12), [int](($areaBottom - $contentTop - $ecH) / 2))), $ecW, $ecH)
        $labelTop = if ($k.BtnEmptyPri.Visible) { S 36 } else { S 66 }
        $k.LblEmpty.SetBounds((S 24), $labelTop, ($ecW - (S 48)), (S 52))
        $ebW1 = [Math]::Max((S 124), (Get-InboxTextWidth $k.BtnEmptyPri.Text $k.BtnEmptyPri.Font) + (S 36))
        $ebW2 = if ($k.BtnEmptySec.Visible) { [Math]::Max((S 116), (Get-InboxTextWidth $k.BtnEmptySec.Text $k.BtnEmptySec.Font) + (S 32)) } else { 0 }
        $gap = S 12
        $startX = [int](($ecW - $(if ($k.BtnEmptySec.Visible) { $ebW1 + $gap + $ebW2 } else { $ebW1 })) / 2)
        $k.BtnEmptyPri.SetBounds($startX, (S 108), $ebW1, (S 38))
        $k.BtnEmptySec.SetBounds(($k.BtnEmptyPri.Right + $gap), (S 108), $ebW2, (S 38))
        if ($errH -gt 0) { $k.LblEmptyErr.SetBounds((S 24), (S 154), ($ecW - (S 48)), $errH) }
        return
    }

    $dw = $cw - 2 * $pad
    $priW = if ($k.BtnPrimary.Visible) { [Math]::Max((S 140), [Math]::Min((S 232), (Get-InboxTextWidth $k.BtnPrimary.Text $k.BtnPrimary.Font) + (S 48))) } else { 0 }
    $secW = if ($k.BtnSec1.Visible) { [Math]::Max((S 120), [Math]::Min((S 226), (Get-InboxTextWidth $k.BtnSec1.Text $k.BtnSec1.Font) + (S 42))) } else { 0 }
    $sec2W = if ($k.BtnSec2.Visible) { [Math]::Max((S 120), [Math]::Min((S 226), (Get-InboxTextWidth $k.BtnSec2.Text $k.BtnSec2.Font) + (S 42))) } else { 0 }
    $rightEdge = $dw - (S 16)
    if ($k.BtnSec2.Visible) { $rightEdge -= $sec2W + (S 10) }
    if ($k.BtnPrimary.Visible) { $rightEdge -= $priW + (S 10) }
    if ($k.BtnSec1.Visible) { $rightEdge -= $secW + (S 10) }
    $textW = [Math]::Max((S 120), ($rightEdge - (S 16)))
    $d1H = if ($k.LblDetail1.Text) { [Math]::Max((S 20), (Measure-Wrapped $k.LblDetail1.Text $k.LblDetail1.Font $textW) + (S 2)) } else { 0 }
    $d2H = if ($k.LblDetail2.Text) { [Math]::Max((S 20), (Measure-Wrapped $k.LblDetail2.Text $k.LblDetail2.Font $textW) + (S 2)) } else { 0 }
    $needDetH = (S 62) + $d1H + $(if ($d2H -gt 0) { (S 2) + $d2H } else { 0 }) + (S 10)
    $detH = [Math]::Max((S 122), $needDetH)
    $listH = [Math]::Max((S 80), ($areaBottom - $contentTop - $detH - (S 8)))
    $k.List.SetBounds($pad, $contentTop, $dw, $listH)
    $avail = $k.List.ClientSize.Width - (S 2)
    if ($avail -gt 0 -and $k.List.Columns.Count -eq 7) {
        $wRec = S 96; $wSend = S 184; $wType = S 146; $wExp = S 62; $wHdr = S 122; $wStat = S 120
        $wSubj = [Math]::Max((S 120), ($avail - ($wRec + $wSend + $wType + $wExp + $wHdr + $wStat)))
        $widths = @($wRec, $wSend, $wSubj, $wType, $wExp, $wHdr, $wStat)
        for ($i = 0; $i -lt 7; $i++) { $k.List.Columns[$i].Width = $widths[$i] }
    }
    $k.DetailCard.SetBounds($pad, ($k.List.Bottom + (S 8)), $dw, $detH)
    $btnEdge = $k.DetailCard.ClientSize.Width - (S 16)
    if ($k.BtnPrimary.Visible) {
        $k.BtnPrimary.SetBounds(($btnEdge - $priW), (S 40), $priW, (S 38))
        $btnEdge = $k.BtnPrimary.Left - (S 10)
    }
    if ($k.BtnSec1.Visible) {
        $k.BtnSec1.SetBounds(($btnEdge - $secW), (S 40), $secW, (S 38))
        $btnEdge = $k.BtnSec1.Left - (S 10)
    }
    if ($k.BtnSec2.Visible) { $k.BtnSec2.SetBounds(($btnEdge - $sec2W), (S 40), $sec2W, (S 38)) }
    $k.LblDetTitle.SetBounds((S 16), (S 12), $textW, (S 24))
    $k.LblDetSub.SetBounds((S 16), (S 38), $textW, (S 20))
    $k.LblDetail1.Visible = ($d1H -gt 0)
    if ($d1H -gt 0) { $k.LblDetail1.SetBounds((S 16), (S 62), $textW, $d1H) }
    $k.LblDetail2.Visible = ($d2H -gt 0)
    if ($d2H -gt 0) { $k.LblDetail2.SetBounds((S 16), ((S 62) + $d1H + (S 2)), $textW, $d2H) }
}

function Format-InboxChipText($Chip) {
    $sym = switch ($Chip.Symbol) { 'X' { [string][char]0x2715 } '!' { '!' } '-' { [string][char]0x2022 } default { '' } }
    if ($sym) { "$sym $($Chip.Label)" } else { [string]$Chip.Label }
}

function Invoke-InboxSort($Ctx, [int]$ColIndex) {
    $cols = @('Received', 'Sender', 'Subject', 'Type', 'Expires', 'Headers', 'Status')
    if ($ColIndex -lt 0 -or $ColIndex -ge $cols.Count) { return }
    $name = $cols[$ColIndex]
    if ($Ctx.SortCol -eq $name) { $Ctx.SortDesc = -not $Ctx.SortDesc } else { $Ctx.SortCol = $name; $Ctx.SortDesc = $false }
    $Ctx.Rows = @(Get-InboxSortedRow $Ctx $Ctx.Rows)
    Sync-InboxSortHeader $Ctx
    Sync-InboxList $Ctx
}

function Get-InboxRowSig([object[]]$Rows) {
    (@($Rows | ForEach-Object { '{0}|{1}|{2}|{3}|{4}|{5}|{6}|{7}|{8}|{9}|{10}' -f $_.Key, $_.ReceivedText, $_.Sender, $_.Subject, $_.Type, $_.ExpiresText, $_.HeaderChip.Label, $_.HeaderChip.Tone, $_.Status, $_.Decision, $_.CanCopyBlock }) -join "`n")
}

function Sync-InboxListItem($It, $Row) {
    $hdr = Format-InboxChipText $Row.HeaderChip
    $statusText = if ($Row.Status -eq 'Not reviewed') { "$([char]0x26A0) Not reviewed" } else { [string]$Row.Status }
    $vals = @([string]$Row.ReceivedText, [string]$Row.Sender, [string]$Row.Subject, [string]$Row.Type, [string]$Row.ExpiresText, $hdr, $statusText)
    for ($col = 0; $col -lt 7; $col++) { if (-not [string]::Equals($It.SubItems[$col].Text, $vals[$col], [StringComparison]::Ordinal)) { $It.SubItems[$col].Text = $vals[$col] } }
    $hc = if ($Row.HeaderChip.Tone -eq 'Danger') { $C.Danger } elseif ($Row.HeaderChip.Tone -eq 'Warning') { $C.Warning } else { $C.Text }
    $sc = switch ($Row.Status) {
        'Not reviewed' { $C.Warning }
        'Analyzing' { $C.Primary }
        default { $C.Text }
    }
    if ($It.SubItems[5].ForeColor -ne $hc) { $It.SubItems[5].ForeColor = $hc }
    if ($It.SubItems[6].ForeColor -ne $sc) { $It.SubItems[6].ForeColor = $sc }
    $It.Tag = $Row
}

function Sync-InboxList($Ctx) {
    $lv = $Ctx.Ctl.List
    $rows = @($Ctx.Rows | Where-Object { $_ })
    $sig = Get-InboxRowSig $rows
    if ([string]::Equals($sig, $Ctx.RowSig, [StringComparison]::Ordinal) -and $lv.Items.Count -eq $rows.Count) { return }
    $Ctx.RowSig = $sig
    $Ctx.ListRefillCount++
    $keep = @{}; foreach ($s in @($Ctx.SelectedKeys)) { if ($s) { $keep[[string]$s] = $true } }
    $focusKey = if ($lv.FocusedItem -and $lv.FocusedItem.Tag) { [string]$lv.FocusedItem.Tag.Key } else { '' }
    $topIdx = if ($lv.Items.Count -gt 0 -and $lv.TopItem) { $lv.TopItem.Index } else { -1 }
    $topKey = if ($topIdx -ge 0 -and $lv.TopItem.Tag) { [string]$lv.TopItem.Tag.Key } else { '' }
    $newKeys = @{}; foreach ($r in $rows) { $newKeys[[string]$r.Key] = $true }
    $existing = @{}
    $Ctx.Populating = $true
    $lv.BeginUpdate()
    try {
        for ($i = $lv.Items.Count - 1; $i -ge 0; $i--) {
            $it = $lv.Items[$i]; $k = if ($it.Tag) { [string]$it.Tag.Key } else { '' }
            if (-not $k -or -not $newKeys.ContainsKey($k)) { $lv.Items.RemoveAt($i) } else { $existing[$k] = $it }
        }
        for ($i = 0; $i -lt $rows.Count; $i++) {
            $r = $rows[$i]; $k = [string]$r.Key
            if ($existing.ContainsKey($k)) {
                $it = $existing[$k]; Sync-InboxListItem $it $r
                if ($it.Index -ne $i) { $lv.Items.RemoveAt($it.Index); [void]$lv.Items.Insert($i, $it) }
            } else {
                $it = New-Object System.Windows.Forms.ListViewItem -ArgumentList ([string]$r.ReceivedText)
                for ($sub = 0; $sub -lt 6; $sub++) { [void]$it.SubItems.Add('') }
                $it.UseItemStyleForSubItems = $false; Sync-InboxListItem $it $r
                [void]$lv.Items.Insert($i, $it); $existing[$k] = $it
            }
            $wantSel = $keep.ContainsKey($k)
            if ($it.Selected -ne $wantSel) { $it.Selected = $wantSel }
        }
        if ($focusKey -and $existing.ContainsKey($focusKey)) { $lv.FocusedItem = $existing[$focusKey] }
    } finally {
        $lv.EndUpdate()
        $Ctx.Populating = $false
    }
    $Ctx.SelectedKeys = @($rows | Where-Object { $keep.ContainsKey([string]$_.Key) } | ForEach-Object { [string]$_.Key })
    if ($lv.Items.Count -gt 0 -and $topIdx -ge 0) {
        $targetTop = if ($topKey -and $existing.ContainsKey($topKey)) { $existing[$topKey] } elseif ($topIdx -lt $lv.Items.Count) { $lv.Items[$topIdx] } else { $null }
        if ($targetTop) { try { $lv.TopItem = $targetTop } catch { $null = $_ } }
    }
}

function Sync-InboxActionBtn($Ctx, $Btn, [string]$Text, [bool]$Visible) {
    if ($Btn.Visible -ne $Visible) { $Btn.Visible = $Visible }
    if ($Btn.Text -ne $Text) { $Btn.Text = $Text }
    if (-not $Visible) { Sync-InboxTip -Ctx $Ctx -Ctl $Btn -Text ''; return }
    if ($Btn.AccessibleName -ne $Text) { $Btn.AccessibleName = $Text }
    $reason = ''
    if ($Text -in 'Analyze in Sandbox', 'Reopen Sandbox') {
        if (-not $Ctx.LastView.QueueableKeys.Count) { $reason = 'Add a file to Incoming before opening the Sandbox.' }
        elseif ($Ctx.QueuePending -or $Ctx.QueueRefreshPending) { $reason = 'Wait for Windows Sandbox to finish starting.' }
    }
    $wantOn = (-not [bool]$reason)
    if ($Btn.Enabled -ne $wantOn) { $Btn.Enabled = $wantOn }
    Sync-InboxTip -Ctx $Ctx -Ctl $Btn -Text $reason
}

function Test-InboxPreviousSignIn($Ctx) {
    if (-not $Ctx.StoppingConnect) { return $false }
    if ($Ctx.PreviousFrame -and @(Get-RrSignInFrames) -notcontains $Ctx.PreviousFrame) {
        $Ctx.PreviousFrame = 0
    }
    if ($Ctx.PreviousFrame -or -not $Ctx.StoppingConnect.IsCompleted) { return $true }
    $Ctx.StoppingConnect = $null
    $Ctx.WaitingForClose = $false
    return $false
}

function Clear-InboxFilter($Ctx) {
    $Ctx.Days = 16; $Ctx.Recipient = ''; $Ctx.Handled = $false
    if ($Ctx.Ctl.Filter) {
        $Ctx.Ctl.Filter.Text = ''; $Ctx.Ctl.Filter.AccessibleName = ''
        $Ctx.Tip.SetToolTip($Ctx.Ctl.Filter,'')
    }
}

# ---- Check headers. The header stays in memory only; only the identity hash and the verdict are saved.
function Clear-InboxHeader($Ctx) {
    $w = $Ctx.Work
    if ($Ctx.WorkKind -eq 'header' -and $w -and -not $w.Cancelled) {
        $w.Cancelled = $true
        try { [void]$w.PowerShell.BeginStop($null, $null) } catch { $null = $_ }
    }
    $Ctx.HeaderView = $null; $Ctx.HeaderKey = ''; $Ctx.HeaderShape = ''; $Ctx.HeaderPending = $false
    if ($Ctx.Phase -in 'HeaderLoading', 'HeaderFailed') { $Ctx.Phase = 'Ready' }
    if ($Ctx.HeaderVisible) { Hide-InboxHeaderView $Ctx }
}

function Invoke-InboxHeaderCheck($Ctx) {
    if ($Ctx.Phase -notin 'Ready', 'HeaderFailed' -or -not $Ctx.SignedIn -or -not $Ctx.Session -or -not $Ctx.Capabilities.Header) { return }
    $sel = @($Ctx.Rows | Where-Object { $Ctx.SelectedKeys -contains $_.Key })
    if ($sel.Count -ne 1 -or $sel[0].IsLocal -or -not (Test-RrIdentity ([string]$sel[0].Identity))) { return }
    $row = $sel[0]
    Clear-InboxHeader $Ctx
    $Ctx.HeaderKey = [string]$row.Key; $Ctx.Phase = 'HeaderLoading'; $Ctx.BannerText = ''
    # One pipeline at a time: a cancelled request drains first, then this one starts. The last action wins.
    if ($Ctx.Work) { $Ctx.HeaderPending = $true; $Ctx.RefreshPending = $false } else { Invoke-InboxHeaderStep $Ctx $row }
    Sync-InboxDetail $Ctx
}

function Invoke-InboxHeaderStep($Ctx, $Row) {
    $step = {
        . $RrModule
        $response = if (-not (Get-RrCapabilitySet).Header) { [pscustomobject]@{ Ok = $false; AccessDenied = $true; SessionExpired = $false } }
                    else { Get-RrMessageHeader -Identity $RrIdentity }
        $analysis = if ($response.Ok) { Get-QraHeaderAnalysis -Header $response.Header -Truncated:$response.Truncated -OrgDomains $RrDomains }
        [pscustomobject]@{ Response = $response; Analysis = $analysis }
    }
    $domains = [string[]]@(Get-QraConfiguredDomain $Ctx.ConfigFile)
    try {
        $work = Invoke-RrStep $Ctx.Session $step @{
            RrModule = (Join-Path $script:InboxAppDir 'HeaderAnalysis.ps1'); RrIdentity = [string]$Row.Identity
            RrDomains = $domains
        }
    } catch { $Ctx.Phase = 'HeaderFailed'; return }
    $work | Add-Member -NotePropertyName Target -NotePropertyValue @{ HasDomains = [bool]$domains.Count; Key = [string]$Row.Key; IdentityHash = [string]$Row.IdentityHash; TenantKey = [string]$Ctx.TenantKey }
    $Ctx.Work = $work; $Ctx.WorkKind = 'header'; $Ctx.WorkSessionGen = $Ctx.SessionGen
}

function Invoke-InboxHeaderCancel($Ctx) {
    Clear-InboxHeader $Ctx
    Sync-InboxDetail $Ctx
}

# Saves the verdict beside the request's identity hash, keeping its file link. An empty verdict withdraws only an earlier no-flags result.
function Save-InboxHeaderVerdict($Ctx, [string]$IdentityHash, [string]$Verdict) {
    $path = Join-Path $Ctx.StateDir 'inbox.json'
    try {
        $entries = @(Read-QraInboxState -Path $path)
        $entry = @($entries | Where-Object { $_.identity_hash -eq $IdentityHash }) | Select-Object -First 1
        if (-not $Verdict -and (-not $entry -or $entry.header_verdict -ne 'no_flags')) { return }
        if ($entry) { $entry.header_verdict = $Verdict }
        else { $entries += [pscustomobject]@{ identity_hash = $IdentityHash; file_name = ''; sha256 = ''; header_verdict = $Verdict } }
        Write-QraInboxState -Path $path -Entries $entries
        $Ctx.InboxState = @(Read-QraInboxState -Path $path)
        $Ctx.InboxStateSig = Get-InboxFileSig $path
    } catch { $Ctx.BannerText = 'Could not save the header result.' }
}

function Complete-InboxHeader($Ctx, $Work, $Result) {
    $target = $Work.Target
    $sel = @($Ctx.Rows | Where-Object { $Ctx.SelectedKeys -contains $_.Key })
    if ($Ctx.TenantKey -ne $target.TenantKey -or $sel.Count -ne 1 -or $sel[0].IdentityHash -ne $target.IdentityHash) { Clear-InboxHeader $Ctx; return }
    $payload = @($Result.Output | Where-Object { $_ -and $_.PSObject.Properties['Response'] }) | Select-Object -Last 1
    $response = $payload.Response
    if ($Result.SessionExpired -or $response.SessionExpired) {
        Clear-InboxHeader $Ctx; $Ctx.Phase = 'SessionExpired'
        Sync-InboxRow $Ctx; return
    }
    if ($Result.AccessDenied -or $response.AccessDenied) {
        Clear-InboxHeader $Ctx
        $Ctx.Capabilities.Header = $false
        if ($sel[0].Status -in 'Released', 'Denied') { $Ctx.BannerText = 'Your role cannot read message headers.' }
        Sync-InboxRow $Ctx; return
    }
    # Reject another organization's answer when both sides name it the same way (tenant id, or onmicrosoft.com domain).
    $org = ([string]$response.Organization).Trim()
    $conflict = ($org -match '^[0-9a-fA-F-]{36}$' -and $Ctx.TenantKey -and $org -ne $Ctx.TenantKey) -or
        ($org -like '*.onmicrosoft.com' -and $Ctx.TenantDomain -like '*.onmicrosoft.com' -and $org -ne $Ctx.TenantDomain)
    if ($Result.Error -or -not $response.Ok -or $conflict -or -not $payload.Analysis) {
        $Ctx.HeaderView = $null; $Ctx.HeaderShape = [string]$response.Shape; $Ctx.Phase = 'HeaderFailed'
        Save-InboxHeaderVerdict $Ctx $target.IdentityHash ''
    } else {
        $Ctx.Phase = 'Ready'; $Ctx.HeaderShape = ''
        $Ctx.HeaderView = @{ Key = $target.Key; HasDomains = $target.HasDomains; Analysis = $payload.Analysis; Header = [string]$response.Header; Truncated = [bool]$response.Truncated }
        Save-InboxHeaderVerdict $Ctx $target.IdentityHash ([string]$payload.Analysis.verdict)
    }
    Sync-InboxRow $Ctx
    if ($Ctx.HeaderView -and -not $Ctx.SetupVisible) { Show-InboxHeaderView $Ctx }
}

function Clear-InboxRemote($Ctx) {
    Clear-InboxPassword $Ctx
    Clear-InboxHeader $Ctx
    Clear-InboxDomainResult $Ctx
    if ($Ctx.BlockVisible -and $Ctx.Block.Key -notlike 'local:*') { Hide-InboxBlockView $Ctx }
    Clear-InboxFilter $Ctx
    $Ctx.RemoteRows = @()
    $Ctx.SelectedKeys = @($Ctx.SelectedKeys | Where-Object { $_ -like 'local:*' })
    $Ctx.Capabilities = [pscustomobject]@{ List=$false; Header=$false; Export=$false; AcceptedDomains=$false }
    $Ctx.TenantDomain = ''; $Ctx.TenantKey = ''; $Ctx.RawPending = 0
    $Ctx.BannerText = ''; $Ctx.RefreshPending = $false
}

function Start-InboxDisconnect($Ctx) {
    $session = $Ctx.Session
    if (-not $session) { return }
    $Ctx.Session = $null
    $Ctx.RefreshPending = $false
    $Ctx.Disconnect = Start-QraWork -Variables @{ OldSession=$session } -Functions @('Close-RrSession') -Script {
        Close-RrSession $OldSession
        while ($OldSession.Runspace.RunspaceStateInfo.State -eq 'Closing') { Start-Sleep -Milliseconds 25 }
    }
}

function Restore-InboxAttempt($Ctx) {
    $prev = $Ctx.PrevConnectState
    $Ctx.PrevConnectState = $null
    $Ctx.ConnectState = 'idle'
    $Ctx.Phase = if ($prev) { $prev.Phase } else { 'Ready' }
    $Ctx.SignedIn = [bool]$prev.SignedIn
    $Ctx.BannerText = [string]$prev.BannerText
    $Ctx.LastConnectError = [string]$prev.LastConnectError
}

function Invoke-InboxConnect($Ctx) {
    if ($Ctx.ConnectState -eq 'working' -or $Ctx.WorkKind -eq 'connect') { return }
    if (Test-InboxPreviousSignIn $Ctx) {
        $Ctx.WaitingForClose = $true
        Sync-InboxDetail $Ctx
        $Ctx.Form.Update()
        if ($Ctx.PreviousFrame) { [void](Invoke-RrBringToFront $Ctx.PreviousFrame) }
        return
    }
    if ($Ctx.Work -and $Ctx.WorkKind -eq 'list') { Invoke-InboxListCancel $Ctx }
    Close-InboxDownload $Ctx
    $Ctx.PrevConnectState = @{ SignedIn = [bool]$Ctx.SignedIn; Phase = [string]$Ctx.Phase; BannerText = $Ctx.BannerText; LastConnectError = $Ctx.LastConnectError }
    Start-InboxDisconnect $Ctx
    $Ctx.Work = $null
    $Ctx.SessionGen++; $Ctx.WorkSessionGen = $Ctx.SessionGen; $Ctx.ConnectState = 'working'; $Ctx.Phase = 'SigningIn'; $Ctx.BannerText = ''; $Ctx.LastConnectError = ''; $Ctx.WorkKind = 'connect'
    Sync-InboxDetail $Ctx
    $Ctx.Form.Update()
    if ($Ctx.Disconnect) {
        $Ctx.Work = @{ Waiting = $true }
        return
    }
    Start-InboxAttempt $Ctx
}

function Start-InboxAttempt($Ctx) {
    try {
        if (-not $Ctx.Session) {
            Start-RrSignInWatch $Ctx; Enable-RrForeground
            $Ctx.Session = New-RrSession (Get-RrSessionFunctionNames) -Async
            if ($Ctx.Session.Runspace.RunspaceStateInfo.State -eq 'Opening') {
                $Ctx.Work = @{ Opening=$true; Handle=@{IsCompleted=$false} }
                return
            }
        }
        $script = if ($Ctx.ConnectScript) { $Ctx.ConnectScript } else {
            $cs = Get-RrConnectScript
            [scriptblock]::Create($cs.ToString() + "`r`n`$caps = Get-RrCapabilitySet; `$ten = Get-RrConnectionTenant; [pscustomobject]@{ Capabilities = `$caps; TenantDomain = `$ten.TenantDomain; TenantKey = `$ten.TenantKey }")
        }
        $Ctx.Work = Invoke-RrStep $Ctx.Session $script @{}
    } catch {
        $Ctx.Work = $null; $Ctx.WorkKind = ''; $Ctx.ConnectState = 'idle'
        Start-InboxDisconnect $Ctx
        Clear-InboxRemote $Ctx
        $Ctx.PrevConnectState = $null; $Ctx.SignedIn = $false; $Ctx.Phase = 'SignInFailed'
        Reset-InboxSignInWatch $Ctx
        Sync-InboxRow $Ctx
        throw
    }
}

function Reset-InboxSignInWatch($Ctx) {
    $Ctx.SignInUntil = $null
    $Ctx.SignInLatest = [int64]0
    $Ctx.SignInOld = @{}
    $Ctx.SignInSeen = @{}
    # The broker owns its prompts. Restore Inbox focus without closing other apps' windows.
    if ($Ctx.Form.Visible -and $Ctx.Form.WindowState -ne 'Minimized') { $Ctx.Form.Activate() }
}

function Invoke-InboxConnectCancel($Ctx) {
    if ($Ctx.WorkKind -ne 'connect') { return }
    $w = $Ctx.Work
    if ($w -and -not $w.Waiting) {
        $w.Cancelled = $true
        $Ctx.StoppingConnect = if ($w.Opening) { @{ IsCompleted=$true } } else { $w.Handle }
        # A fast cancel can precede the first watcher tick. Never fall back to a pre-existing prompt.
        $fresh = @(Get-RrSignInFrames | Where-Object { -not $Ctx.SignInOld.ContainsKey([string]$_) })
        $Ctx.PreviousFrame = if ($fresh -contains $Ctx.SignInLatest) { $Ctx.SignInLatest }
            elseif ($fresh.Count -eq 1) { $fresh[0] } else { 0 }
        if ($script:UiNative -and $fresh.Count -and $Ctx.Form.IsHandleCreated -and -not $w.Handle.IsCompleted) {
            try {
                $inbox = $Ctx.Form.Handle
                $owned = @($fresh | Where-Object { [QraUi.Native]::IsInboxPrompt([IntPtr]$_, $inbox) })
                if ($owned.Count -eq 1) {
                    $Ctx.PreviousFrame = $owned[0]
                    [void][QraUi.Native]::RequestInboxPromptClose([IntPtr]$owned[0], $inbox)
                }
            } catch { $null = $_ } # Still cancel the pipeline and retain the retry notice.
        }
    }
    $Ctx.SessionGen++; $Ctx.Work = $null; $Ctx.WorkKind = ''; $Ctx.ConnectState = 'idle'
    Start-InboxDisconnect $Ctx
    Reset-InboxSignInWatch $Ctx
    Restore-InboxAttempt $Ctx
    Sync-InboxDetail $Ctx
}

function Invoke-InboxListLoad($Ctx) {
    # A request that is still draining goes first; a header check that was waiting for it is dropped.
    if ($Ctx.WorkKind -eq 'header' -or ($Ctx.WorkKind -in 'list', 'download', 'domains' -and $Ctx.Work.Cancelled)) { Clear-InboxHeader $Ctx; $Ctx.RefreshPending = $true; Sync-InboxDetail $Ctx; return }
    if ($Ctx.Work -or -not $Ctx.SignedIn -or -not $Ctx.Capabilities.List -or -not $Ctx.Session) { return }
    $Ctx.ListGen++; $Ctx.WorkSessionGen = $Ctx.SessionGen; $Ctx.WorkListGen = $Ctx.ListGen; $Ctx.Phase = 'Loading'; $Ctx.BannerText = ''; $Ctx.WorkKind = 'list'
    $script = if ($Ctx.ListScript) { $Ctx.ListScript } else { { Get-RrMessages -Days $RrDays -Recipient $RrRecipient -IncludeHandled:$RrHandled } }
    $Ctx.Work = Invoke-RrStep $Ctx.Session $script @{ RrDays = [int]$Ctx.Days; RrRecipient=[string]$Ctx.Recipient; RrHandled=[bool]$Ctx.Handled }
    Sync-InboxDetail $Ctx
}

function Invoke-InboxListCancel($Ctx) {
    if (-not $Ctx.Work -or $Ctx.WorkKind -ne 'list') { return }
    $w = $Ctx.Work; $w.Cancelled = $true; $Ctx.ListGen++; $Ctx.RefreshPending = $false
    try { [void]$w.PowerShell.BeginStop($null, $null) } catch { $null = $_ }
    $Ctx.Phase = 'Ready'
    Sync-InboxDetail $Ctx
}

function Invoke-InboxSignOut($Ctx) {
    $Ctx.SessionGen++; $Ctx.ListGen++
    Start-InboxDisconnect $Ctx
    $Ctx.Work = $null; $Ctx.WorkKind = ''; $Ctx.PrevConnectState = $null
    $Ctx.SignedIn = $false; $Ctx.ConnectState = 'idle'; $Ctx.Phase = 'Ready'; $Ctx.LastConnectError = ''
    Clear-InboxRemote $Ctx
    Sync-InboxRow $Ctx
}

# A cancelled or superseded request has drained: start what the user asked for meanwhile.
function Invoke-InboxPending($Ctx) {
    if ($Ctx.RefreshPending) { $Ctx.RefreshPending = $false; Invoke-InboxListLoad $Ctx }
    elseif ($Ctx.HeaderPending) {
        $Ctx.HeaderPending = $false
        $row = @($Ctx.Rows | Where-Object { $_.Key -eq $Ctx.HeaderKey }) | Select-Object -First 1
        if ($row) { Invoke-InboxHeaderStep $Ctx $row } else { Clear-InboxHeader $Ctx }
        Sync-InboxDetail $Ctx
    }
}

function Step-InboxSessionWork($Ctx) {
    if ($Ctx.Disconnect) {
        if (-not (Test-QraWork $Ctx.Disconnect)) { return }
        $closed = Complete-QraWork $Ctx.Disconnect
        $Ctx.Disconnect = $null
        if ($Ctx.Work.Waiting) {
            $Ctx.Work = $null
            if ($closed.Error) { Invoke-InboxSignOut $Ctx; return }
            Start-InboxAttempt $Ctx
        }
    }
    if ($Ctx.WaitingForClose) {
        $oldFrame = $Ctx.PreviousFrame
        if (-not (Test-InboxPreviousSignIn $Ctx) -or $oldFrame -ne $Ctx.PreviousFrame) { Sync-InboxDetail $Ctx }
    }
    $w = $Ctx.Work
    if (-not $w) { return }
    if ($w.Opening) {
        if ($Ctx.Session.Runspace.RunspaceStateInfo.State -ne 'Opening') { Start-InboxAttempt $Ctx }
        return
    }
    if (-not $w.Handle.IsCompleted) { if ($Ctx.WorkKind -eq 'connect') { Step-RrSignInWatch $Ctx }; return }
    $kind = $Ctx.WorkKind; $ws = $Ctx.WorkSessionGen; $wl = $Ctx.WorkListGen
    $Ctx.Work = $null; $Ctx.WorkKind = ''
    $res = Complete-RrStep $w
    if ($kind -eq 'list' -and $w.Session.Runspace.RunspaceStateInfo.State -eq 'Opened') {
        $w.Session.Runspace.SessionStateProxy.SetVariable('RrRecipient','')
    }
    if ($kind -eq 'header') {
        $w.Result = $null   # the window keeps the only reference to the header
        if ($w.Session.Runspace.RunspaceStateInfo.State -eq 'Opened') { $w.Session.Runspace.SessionStateProxy.SetVariable('RrIdentity','') }
        if (-not $w.Cancelled -and $ws -eq $Ctx.SessionGen) { Complete-InboxHeader $Ctx $w $res }
        else { Invoke-InboxPending $Ctx }
        return
    }
    if ($kind -eq 'download') {
        if ($w.Session.Runspace.RunspaceStateInfo.State -eq 'Opened') { $w.Session.Runspace.SessionStateProxy.SetVariable('RrPassword', $null) }
        if (-not $w.Cancelled -and $ws -eq $Ctx.SessionGen) { Complete-InboxDownload $Ctx $res }
        else { Invoke-InboxPending $Ctx }
        return
    }
    if ($kind -eq 'domains' -and -not $w.Cancelled -and $ws -eq $Ctx.SessionGen) { Complete-InboxDomain $Ctx $res; return }
    if ($w.Cancelled -or $ws -ne $Ctx.SessionGen -or ($kind -eq 'list' -and $wl -ne $Ctx.ListGen)) {
        Invoke-InboxPending $Ctx
        if ($Ctx.DomainsVisible) { Sync-InboxDetail $Ctx }
        return
    }
    if ($kind -eq 'connect') {
        $Ctx.ConnectState = 'done'
        Reset-InboxSignInWatch $Ctx
        $info = @($res.Output | Where-Object { $_ -and $_.PSObject.Properties['Capabilities'] }) | Select-Object -Last 1
        if ($res.Error -or -not $info.Capabilities) {
            Start-InboxDisconnect $Ctx
            if ($res.SignInCancelled) { Restore-InboxAttempt $Ctx }
            else {
                Clear-InboxRemote $Ctx
                $Ctx.SignedIn = $false; $Ctx.Phase = 'SignInFailed'; $Ctx.PrevConnectState = $null
                $Ctx.LastConnectError = if ($res.Error) { $res.Error } else { 'No session details returned.' }
            }
            Sync-InboxRow $Ctx
            return
        }
        Clear-InboxRemote $Ctx
        $Ctx.PrevConnectState = $null; $Ctx.LastConnectError = ''
        $Ctx.SignedIn = $true; $Ctx.Capabilities = $info.Capabilities; $Ctx.TenantDomain = [string]$info.TenantDomain; $Ctx.TenantKey = [string]$info.TenantKey; $Ctx.Phase = 'Ready'
        Sync-InboxRow $Ctx
        if ($Ctx.Capabilities.List) { Invoke-InboxListLoad $Ctx }
    } elseif ($kind -eq 'list') {
        $payload = @($res.Output | Where-Object { $_ -and $_.PSObject.Properties['Messages'] }) | Select-Object -Last 1
        if ($res.Error -or -not $payload) {
            if ($res.SessionExpired) { $Ctx.Phase = 'SessionExpired' }
            elseif ($res.AccessDenied) { Clear-InboxRemote $Ctx; $Ctx.Phase = 'Ready' }
            else { $Ctx.Phase = 'ListFailed' }
            Sync-InboxRow $Ctx; return
        }
        $Ctx.RawPending = if ($payload.PSObject.Properties['RawPending']) { [int]$payload.RawPending } else { 0 }
        $Ctx.RemoteRows = @($payload.Messages); $Ctx.Phase = 'Ready'
        Sync-InboxRow $Ctx
    }
}

function Import-InboxFile($Ctx, [string[]]$Paths) {
    $dir = [IO.Directory]::CreateDirectory($Ctx.Incoming)
    if ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Incoming must be a regular folder.' }
    $skipped = 0
    foreach ($path in $Paths) {
        try {
            $file = [IO.FileInfo]::new($path)
            if (-not $file.Exists -or $file.Extension -notin '.zip', '.eml' -or
                ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                $skipped++
                continue
            }
            # Copy without opening the package or replacing a previous review input.
            [IO.File]::Copy($file.FullName, [IO.Path]::Combine($dir.FullName, $file.Name), $false)
        } catch { $skipped++ }
    }
    $Ctx.BannerText = if ($skipped) { "Skipped $skipped file(s). Check for duplicate names, unsupported files or access errors." } else { '' }
    # An older background scan must not remove the newly imported rows.
    $Ctx.ScanBeforeImport = [bool]$Ctx.ScanWork
    $Ctx.LocalDirty = $true
    if ($Ctx.NoAutoStart) { Sync-InboxLocal $Ctx } else { Sync-InboxDetail $Ctx }
}

function Show-InboxFilePicker($Ctx) {
    $picker = New-Object System.Windows.Forms.OpenFileDialog
    try {
        $picker.Title = 'Copy quarantine files to Incoming'
        $picker.Filter = 'Quarantine files (*.zip, *.eml)|*.zip;*.eml'
        $picker.Multiselect = $true
        $picker.RestoreDirectory = $true
        $picker.DereferenceLinks = $false
        if ($picker.ShowDialog($Ctx.Form) -eq [Windows.Forms.DialogResult]::OK) {
            Import-InboxFile $Ctx $picker.FileNames
        }
    } finally { $picker.Dispose() }
}

function Invoke-InboxAction($Ctx, [string]$Text) {
    $Ctx.BannerText = ''
    switch ($Text) {
        'Open setup'               { Show-InboxSetup $Ctx }
        'Sign in'                  { Invoke-InboxConnect $Ctx }
        'Try again'                { if ($Ctx.Phase -eq 'HeaderFailed') { Invoke-InboxHeaderCheck $Ctx } else { Invoke-InboxListLoad $Ctx } }
        'Check headers'            { Invoke-InboxHeaderCheck $Ctx }
        'Copy block list'          { Show-InboxBlockView $Ctx }
        { $_ -in 'Analyze in Sandbox', 'Reopen Sandbox' } { Request-InboxSandbox $Ctx $Ctx.LastView.QueueableKeys }
        'Copy report'              {
            if ($Ctx.ClipboardWriter) { & $Ctx.ClipboardWriter $Ctx.HeaderShape } else { [Windows.Forms.Clipboard]::SetText($Ctx.HeaderShape) }
            $Ctx.BannerText = 'Report copied. It holds names and types only.'
            Sync-InboxDetail $Ctx
        }
        'Refresh'                  { Invoke-InboxListLoad $Ctx }
        'Cancel'                   { if ($Ctx.WorkKind -eq 'connect') { Invoke-InboxConnectCancel $Ctx } elseif ($Ctx.Phase -eq 'HeaderLoading') { Invoke-InboxHeaderCancel $Ctx } elseif ($Ctx.Phase -eq 'Downloading') { Invoke-InboxDownloadCancel $Ctx } else { Invoke-InboxListCancel $Ctx } }
        'Open Defender quarantine' { Start-Process $script:InboxQuarantineUrl }
        'Show sign-in window'      {
            if ($Ctx.WaitingForClose) {
                if ((Test-InboxPreviousSignIn $Ctx) -and $Ctx.PreviousFrame) { [void](Invoke-RrBringToFront $Ctx.PreviousFrame) }
                Sync-InboxDetail $Ctx
            }
            elseif ($Ctx.WorkKind -eq 'connect') { [void](Show-RrSignIn $Ctx) }
        }
        'Add files'                { Show-InboxFilePicker $Ctx }
    }
}

function Sync-InboxDetail($Ctx) {
    $k = $Ctx.Ctl
    if ($Ctx.HeaderKey -and (@($Ctx.SelectedKeys).Count -ne 1 -or $Ctx.SelectedKeys[0] -ne $Ctx.HeaderKey)) { Clear-InboxHeader $Ctx }
    $view = Get-QraInboxViewState -SetupBlocking ([bool]$Ctx.SetupBlocking) -SignedIn $Ctx.SignedIn -ModuleInstalled $Ctx.ModuleInstalled -Capabilities $Ctx.Capabilities -Phase $Ctx.Phase -Rows @($Ctx.Rows) -SelectedKeys @($Ctx.SelectedKeys) -Days $Ctx.Days -RawPending $Ctx.RawPending -HeaderShape ([bool]$Ctx.HeaderShape) -ProgressText ([string]$Ctx.DownloadText) -SandboxRunning ([bool]$Ctx.SandboxSession.Managed) -ExportOn (-not $Ctx.SandboxSession.Managed -or [bool]$Ctx.SandboxSession.Export)
    if ($Ctx.QueueNeedsSetup -and $view.PrimaryAction -in 'Analyze in Sandbox','Reopen Sandbox') { $view.PrimaryAction = 'Open setup' }
    $Ctx.LastView = $view
    $expired = ($Ctx.Phase -eq 'SessionExpired')
    $k.LblAuth.Text = if ($Ctx.Phase -eq 'SigningIn') { 'Signing in...' }
        elseif ($expired) { 'Session expired' }
        elseif ($Ctx.SignedIn -and $Ctx.TenantDomain) { "Signed in to $($Ctx.TenantDomain)" }
        elseif ($Ctx.SignedIn) { 'Signed in' }
        else { 'Not signed in' }
    $k.BtnHdrSignIn.Visible = ((-not $Ctx.SignedIn) -or $expired) -and (-not $view.HideHeaderSignIn)
    $k.BtnHdrSignIn.Enabled = ($Ctx.ModuleInstalled -and $Ctx.Phase -ne 'SigningIn')
    $k.BtnRefresh.Enabled = ($Ctx.SignedIn -and (-not $expired) -and $Ctx.Capabilities.List -and $Ctx.Phase -notin @('Loading', 'SigningIn', 'Downloading'))
    $k.BtnAddFiles.Enabled = $true
    Sync-InboxFilter $Ctx
    Sync-InboxAgainItem $Ctx
    $k.MenuSignOut.Enabled = $Ctx.SignedIn -and $Ctx.Phase -ne 'SigningIn'
    $k.LblCapNotice.Text = [string]$view.CapNotice
    $k.LblCapNotice.Visible = [bool]$view.CapNotice

    $emptyMode = ($Ctx.Rows.Count -eq 0 -and (-not $Ctx.SignedIn -or $Ctx.Phase -in @('Loading', 'ListFailed', 'SignInFailed', 'SigningIn', 'SessionExpired')))
    $noListBar = ($Ctx.SignedIn -and (-not $expired) -and (-not $Ctx.Capabilities.List))
    $busy = $Ctx.Phase -in @('SigningIn', 'Loading', 'HeaderLoading', 'Downloading')
    $moveActions = $busy -and -not $view.NoticeText
    $notice = [string]$view.NoticeText
    $na = @($view.NoticeActions)
    if ($moveActions) {
        $notice = [string]$view.DetailLines[0]
        $na = @($view.PrimaryAction) + @($view.SecondaryActions)
    }
    if ($Ctx.WaitingForClose) {
        $busy = $true
        $notice = 'Close the previous Microsoft sign-in window to try again.'
        $na = @('Show sign-in window')
        if (-not $Ctx.PreviousFrame) {
            $notice = 'Waiting for the previous Microsoft sign-in to finish closing...'
            $na = @()
        }
    }
    $k.SpNotice.Visible = $busy
    Set-QraSpinner $k.SpNotice $busy $notice
    $k.NoticeBar.BackColor = if ($script:QraHighContrast) { $C.Card }
        elseif ($busy) { [Drawing.Color]::FromArgb(226, 239, 255) }
        else { [Drawing.Color]::FromArgb(236, 238, 242) }
    $k.SpNotice.BackColor = $k.NoticeBar.BackColor
    $k.LblNotice.BackColor = $k.NoticeBar.BackColor
    $hasPhaseNotice = [bool]$notice
    $k.NoticeBar.Visible = ($hasPhaseNotice -or $noListBar)
    $sel = @($Ctx.Rows | Where-Object { $Ctx.SelectedKeys -contains $_.Key })
    $connectTip = if ($Ctx.Phase -eq 'SignInFailed' -and $Ctx.LastConnectError) { [string]$Ctx.LastConnectError } else { '' }
    if ($hasPhaseNotice) {
        $k.LblNotice.Text = $notice
        Sync-InboxTip -Ctx $Ctx -Ctl $k.LblNotice -Text $connectTip
        $k.BtnNotice.Variant = if ($moveActions) { 'Primary' } else { 'Secondary' }
        Sync-InboxActionBtn -Ctx $Ctx -Btn $k.BtnNotice -Text ([string]$na[0]) -Visible ($na.Count -ge 1)
        Sync-InboxActionBtn -Ctx $Ctx -Btn $k.BtnNotice2 -Text ([string]$na[1]) -Visible ($na.Count -ge 2)
    } elseif ($noListBar) {
        $k.LblNotice.Text = 'Your role cannot list messages here.'
        Sync-InboxTip -Ctx $Ctx -Ctl $k.LblNotice -Text ''
        $k.BtnNotice.Text = 'Open Defender quarantine'
        $k.BtnNotice.AccessibleName = 'Open Defender quarantine'
        $k.BtnNotice.Variant = if ($view.PrimaryAction -eq 'Open Defender quarantine' -and $sel.Count -eq 0) { 'Primary' } else { 'Secondary' }
        $k.BtnNotice.Visible = $true; $k.BtnNotice.Enabled = $true
        $k.BtnNotice2.Visible = $false
    } else {
        Sync-InboxTip -Ctx $Ctx -Ctl $k.LblNotice -Text ''
        $k.BtnNotice2.Visible = $false
    }
    $k.EmptyCard.Visible = $emptyMode
    $k.List.Visible = (-not $emptyMode)
    $k.DetailCard.Visible = (-not $emptyMode)
    if ($emptyMode) {
        $k.LblEmpty.Text = if ($Ctx.Phase -eq 'SigningIn') { 'Complete sign-in in the Microsoft window.' }
            elseif ($Ctx.Phase -eq 'Loading') { 'Checking quarantine for release requests...' }
            else { $view.DetailLines -join ' ' }
        Sync-InboxTip -Ctx $Ctx -Ctl $k.LblEmpty -Text $connectTip
        $k.LblEmptyErr.Text = [string]$Ctx.BannerText
        $k.LblEmptyErr.Visible = [bool]$Ctx.BannerText
        Sync-InboxActionBtn -Ctx $Ctx -Btn $k.BtnEmptyPri -Text $view.PrimaryAction -Visible ([bool]$view.PrimaryAction -and -not $moveActions)
        $emptySec = @($view.SecondaryActions) | Select-Object -First 1
        $k.BtnEmptySec.Glyph = if ($emptySec -eq 'Add files') { $QraGlyph.Folder } else { '' }
        Sync-InboxActionBtn -Ctx $Ctx -Btn $k.BtnEmptySec -Text ([string]$emptySec) -Visible ([bool]$emptySec -and -not $moveActions)
        Sync-InboxLayout $Ctx
        return
    }
    $k.LblEmptyErr.Visible = $false
    if ($sel.Count -eq 1) {
        $r = $sel[0]
        $k.LblDetTitle.Text = if ($r.Subject) { [string]$r.Subject } else { Format-QraMessageText $r.FileName }
        $sub = if ($r.IsLocal) { [string]$r.Sender } else {
            $addresses = @(foreach ($recipient in $r.Recipients) {
                if ($recipient -is [string]) { $recipient }
                elseif ($recipient.Address) { [string]$recipient.Address }
            })
            $rcpt = if ($addresses.Count) { " to $($addresses -join ', ')" } else { '' }
            $copies = if ($r.CopiesText) { " - $($r.CopiesText)" } else { '' }
            Format-QraMessageText "$($r.Sender)$rcpt$copies"
        }
        $k.LblDetSub.Text = $sub
    } else {
        $k.LblDetTitle.Text = if ($view.Heading) { $view.Heading } else { 'Inbox' }
        $k.LblDetSub.Text = ''
    }
    Sync-InboxTip $Ctx $k.LblDetSub $k.LblDetSub.Text
    $lines = @($view.DetailLines | Where-Object { $_ -and (-not $noListBar -or $_ -ne 'Your role cannot list messages here.') })
    $d1 = if ($lines.Count -ge 1) { [string]$lines[0] } else { '' }
    $d2 = if ($lines.Count -ge 2) { [string]$lines[1] } else { '' }
    if ($Ctx.BannerText) { if ($d1) { $d2 = [string]$Ctx.BannerText } else { $d1 = [string]$Ctx.BannerText } }
    if ($k.Filter.Text -and !$Ctx.RemoteRows.Count -and !$sel.Count -and $Ctx.Phase -eq 'Ready') {
        $d1 = 'No requests match this filter.'
    }
    $k.LblDetail1.Text = $d1; $k.LblDetail2.Text = $d2
    $k.LblDetail1.ForeColor = if ($sel.Count -eq 1 -and $sel[0].Status -eq 'Not reviewed') { $C.Warning }
        elseif ($sel.Count -eq 1 -and $sel[0].Status -in 'Starting','Analyzing') { $C.Primary } else { $C.TextMuted }
    Sync-InboxTip -Ctx $Ctx -Ctl $k.LblDetail1 -Text $(if ($view.DetailTooltip) { [string]$view.DetailTooltip } else { $connectTip })
    $showDetPri = [bool]$view.PrimaryAction -and (-not ($noListBar -and $sel.Count -eq 0 -and $view.PrimaryAction -eq 'Open Defender quarantine'))
    Sync-InboxActionBtn -Ctx $Ctx -Btn $k.BtnPrimary -Text $view.PrimaryAction -Visible ($showDetPri -and -not $moveActions)
    $secBtn = @($view.SecondaryActions | Where-Object { $_ -ne 'Add files' -and (-not $noListBar -or $_ -ne 'Open Defender quarantine') })
    Sync-InboxActionBtn -Ctx $Ctx -Btn $k.BtnSec1 -Text ([string]$secBtn[0]) -Visible ($secBtn.Count -ge 1 -and -not $moveActions)
    Sync-InboxActionBtn -Ctx $Ctx -Btn $k.BtnSec2 -Text ([string]$secBtn[1]) -Visible ($secBtn.Count -ge 2 -and -not $moveActions)
    Sync-InboxLayout $Ctx
}

function Sync-InboxView($Ctx) {
    Sync-InboxList $Ctx
    Sync-InboxDetail $Ctx
}

function Set-InboxFilter($Ctx, [int]$Days, [string]$Recipient, [bool]$Handled) {
    if ($Days -lt 1 -or $Days -gt 30 -or $Ctx.Phase -eq 'SigningIn') { return }
    $Recipient = $Recipient.Trim()
    if ($Days -eq $Ctx.Days -and $Recipient -ceq [string]$Ctx.Recipient -and $Handled -eq [bool]$Ctx.Handled) { return }
    $Ctx.Days = $Days; $Ctx.Recipient = $Recipient; $Ctx.Handled = $Handled
    $Ctx.RemoteRows = @(); $Ctx.RawPending = 0
    $Ctx.SelectedKeys = @($Ctx.SelectedKeys | Where-Object { $_ -like 'local:*' })
    if ($Ctx.WorkKind -eq 'list' -and !$Ctx.Work.Cancelled) { Invoke-InboxListCancel $Ctx }
    Sync-InboxRow $Ctx
    Invoke-InboxListLoad $Ctx
}

function Sync-InboxFilter($Ctx) {
    $k = $Ctx.Ctl
    $reason = if (!$Ctx.SignedIn -or $Ctx.Phase -in 'SigningIn','SessionExpired') { 'Sign in to filter release requests.' }
        elseif (!$Ctx.Capabilities.List) { 'Your role cannot list messages here.' }
        elseif ($Ctx.Phase -eq 'Downloading') { 'Wait for the download to finish.' }
    foreach ($item in $k.MenuHandled,$k.MenuFilter) {
        $item.Enabled = !$reason
        $item.ToolTipText = [string]$reason
    }
    $k.MenuHandled.Checked = [bool]$Ctx.Handled
    $parts = @(
        if ($Ctx.Days -ne 16) { "Last $($Ctx.Days) day$(if ($Ctx.Days -ne 1) {'s'})" }
        if ($Ctx.Handled) { 'Includes released and denied' }
        if ($Ctx.Recipient) { "To $($Ctx.Recipient)" }
    )
    $k.Filter.Text = if ($parts.Count) { 'Filter: ' + ($parts -join '  |  ') } else { '' }
    $Ctx.Tip.SetToolTip($k.Filter,$k.Filter.Text)
    $k.ClearFilter.Enabled = $Ctx.Phase -ne 'SigningIn'
}

function New-InboxDialog($Ctx, $Kind, $Snapshot) {
    $d = [Windows.Forms.Form]::new()
    $d.AutoScaleMode = 'None'; $d.Font = New-Font 9.5
    $d.StartPosition = 'CenterParent'; $d.ShowInTaskbar = $false
    $d.FormBorderStyle = 'FixedDialog'; $d.MaximizeBox = $false; $d.MinimizeBox = $false
    $d.BackColor = $C.Card; $d.Tag = @{}
    $delete = $Kind -eq 'Delete'
    $d.Text = if ($delete) { 'Delete downloads?' } else { 'Days and recipient filter' }
    $heading = Add-SetupLabel $d $d.Text 13 Bold
    $heading.SetBounds((S 22),(S 14),(S 430),(S 30))
    $cancel = New-QraButton 'Cancel'
    if ($delete) {
        $heading.ForeColor = $C.Danger
        $count = $Snapshot.Files.Count
        $note = if ($Snapshot.Unreviewed) { " ($($Snapshot.Unreviewed) not reviewed yet)" }
        $message = Add-SetupLabel $d "Deletes $count saved file$(if ($count -ne 1) {'s'}) from Incoming$note. Reports and decisions are kept."
        $message.SetBounds((S 22),(S 46),(S 430),(S 48))
        $skips = Add-SetupLabel $d "Locked: $($Snapshot.Locked). Unavailable: $($Snapshot.Unavailable)."
        $skips.Visible = ($Snapshot.Locked + $Snapshot.Unavailable -gt 0)
        $skips.SetBounds((S 22),(S 94),(S 430),(S 24))
        $go = New-QraButton 'Delete files' Danger $QraGlyph.Delete
        $y = 130
    } else {
        $days = [Windows.Forms.NumericUpDown]::new()
        $days.Minimum = 1; $days.Maximum = 30; $days.Value = $Ctx.Days
        $days.AccessibleName = 'Days'; $d.Tag.Days = $days
        $recipient = [Windows.Forms.TextBox]::new()
        $recipient.Text = $Ctx.Recipient; $recipient.MaxLength = 320
        $recipient.AccessibleName = 'Recipient (optional)'; $d.Tag.Recipient = $recipient
        $d.Controls.AddRange(@($days,$recipient))
        (Add-SetupLabel $d 'Days (1-30)').SetBounds((S 22),(S 56),(S 130),(S 24))
        $days.SetBounds((S 164),(S 56),(S 80),(S 26))
        (Add-SetupLabel $d $recipient.AccessibleName).SetBounds((S 22),(S 94),(S 140),(S 24))
        $recipient.SetBounds((S 164),(S 94),(S 284),(S 26))
        $go = New-QraButton 'Apply' Primary
        $y = 144
    }
    $d.ClientSize = [Drawing.Size]::new((S 472),(S ($y + 58)))
    $go.SetBounds((S 20),(S $y),(S 136),(S 36))
    $cancel.SetBounds((S 170),(S $y),(S 108),(S 36))
    $go.DialogResult = 'OK'; $cancel.DialogResult = 'Cancel'
    foreach ($b in $go,$cancel) { $b.AccessibleName = $b.Text; $b.Font = New-Font 9.5 Bold }
    $d.Controls.AddRange(@($go,$cancel))
    $d.CancelButton = $cancel
    if ($delete) { $d.AcceptButton = $cancel; $d.ActiveControl = $cancel }
    else { $d.AcceptButton = $go; $d.ActiveControl = $days }
    $d
}

function Invoke-InboxCleanup($Directory,$ReportsPath,$StatePath,$Snapshot) {
    if (Get-SandboxProcess) { throw 'Close Windows Sandbox before deleting downloads.' }
    $root = [IO.DirectoryInfo]::new($Directory)
    foreach ($protected in $ReportsPath,$StatePath) {
        if ($protected -and ($root.FullName.TrimEnd('\') + '\').StartsWith(
            [IO.Path]::GetFullPath($protected).TrimEnd('\') + '\',[StringComparison]::OrdinalIgnoreCase)) {
            throw 'Incoming must be separate from Reports and State.'
        }
    }
    $result = @{ Files=@{}; Locked=0; Unavailable=0; Changed=0; Deleted=0; Unreviewed=0 }
    if (!$root.Exists) { return $result }
    for ($parent=$root; $parent; $parent=$parent.Parent) {
        if ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Cannot delete through a linked folder.' }
    }
    if (-not $Snapshot) { Clear-QraPartialFile $Directory }
    if ($Snapshot) {
        $result.Locked = $Snapshot.Locked; $result.Unavailable = $Snapshot.Unavailable
        $paths = $Snapshot.Files.Keys
    } else {
        $map = Read-InboxDecisionMap $ReportsPath
        $paths = @(Get-InboxLocalFile $Directory | ForEach-Object { $_.FullName })
    }
    foreach ($path in $paths) {
        $expected = if ($Snapshot) { $Snapshot.Files[$path] }
        try { $stamp = [QraUi.DownloadFile]::Check($path,$expected) } catch { $stamp = 'Unavailable' }
        if ($stamp -match '^[A-F0-9]{64}\|') {
            $result.Files[$path] = $stamp
            if (!$map.ContainsKey($stamp.Substring(0,64))) { $result.Unreviewed++ }
        } else { $result[$stamp]++ }
    }
    $result
}

function Start-InboxCleanup($Ctx,$Snapshot) {
    if ($Ctx.CleanupWork) { return }
    if ($Ctx.SandboxSession.Running -or $Ctx.SandboxSession.Starting -or $Ctx.QueuePending -or $Ctx.QueueRefreshPending -or $Ctx.Download) {
        [void][Windows.Forms.MessageBox]::Show($Ctx.Form,'Close Windows Sandbox before deleting downloads.','Delete downloads')
        return
    }
    $Ctx.CleanupWork = Start-QraWork {
        Invoke-InboxCleanup $Dir $LogDir $HistoryDir $Batch
    } @{Dir=$Ctx.Incoming; LogDir=$Ctx.Reports; HistoryDir=$Ctx.StateDir; Batch=$Snapshot} @(
        'Invoke-InboxCleanup','Get-SandboxProcess','Get-InboxLocalFile','Read-InboxDecisionMap','Clear-QraPartialFile')
    $Ctx.Ctl.MenuDelete.Enabled = $false
    $Ctx.Deleting = [bool]$Snapshot
}

function Step-InboxCleanup($Ctx) {
    if (!$Ctx.CleanupWork -or !(Test-QraWork $Ctx.CleanupWork)) { return }
    $done = Complete-QraWork $Ctx.CleanupWork
    $Ctx.CleanupWork = $null; $Ctx.Ctl.MenuDelete.Enabled = $true
    $batch = $done.Output[0]
    if ($Ctx.Deleting) { $Ctx.LocalDirty = $true; $Ctx.NextPollAt = [datetime]::UtcNow }
    if ($done.Error) { $message = $done.Error }
    elseif (!$Ctx.Deleting -and $batch.Files.Count) {
        $d = New-InboxDialog $Ctx Delete $batch
        try { if ($d.ShowDialog($Ctx.Form) -eq 'OK') { Start-InboxCleanup $Ctx $batch } }
        finally { $d.Dispose() }
        return
    } else {
        $message = "Deleted: $($batch.Deleted). Locked: $($batch.Locked). Changed: $($batch.Changed). Unavailable: $($batch.Unavailable)."
    }
    [void][Windows.Forms.MessageBox]::Show($Ctx.Form,$message,'Delete downloads')
}

function Invoke-InboxMore($Ctx,$Item) {
    switch ($Item.Text) {
        'Show released and denied' { Set-InboxFilter $Ctx $Ctx.Days $Ctx.Recipient (!$Ctx.Handled) }
        'Days and recipient filter' {
            $d = New-InboxDialog $Ctx Filter
            try {
                if ($d.ShowDialog($Ctx.Form) -eq 'OK' -and $Ctx.Ctl.MenuFilter.Enabled) {
                    Set-InboxFilter $Ctx $d.Tag.Days.Value $d.Tag.Recipient.Text $Ctx.Handled
                }
            } finally { $d.Tag.Recipient.Clear(); $d.Dispose() }
        }
        'Decisions log' { Open-DecisionLog $Ctx.Reports }
        'Reports folder' {
            $folder = [IO.Directory]::CreateDirectory($Ctx.Reports)
            Start-Process -FilePath (Join-Path $env:SystemRoot 'explorer.exe') -ArgumentList ('"' + $folder.FullName + '"')
        }
        'Download again' { Invoke-InboxDownloadAgain $Ctx }
        'Delete downloads' { Start-InboxCleanup $Ctx }
    }
}

function Initialize-InboxWindow {
    param([string]$Incoming, [string]$Reports, [string]$StateDir, [string]$ConfigFile = '', [switch]$NoAutoStart)
    $form = New-Object System.Windows.Forms.Form
    $form.AutoScaleMode = 'None'
    $form.Font = New-Font 9.5
    $form.Text = "Quarantine Review Assistant $script:InboxVersion - Inbox"
    $form.ClientSize = New-Object System.Drawing.Size((S 1120), (S 620))
    $form.MinimumSize = New-Object System.Drawing.Size((S 860), (S 500))
    $form.StartPosition = 'CenterScreen'
    $form.BackColor = $C.Surface
    $form.KeyPreview = $true
    Set-QraWindowChrome $form -NoAppId:([bool]$NoAutoStart)

    $tip = New-Object System.Windows.Forms.ToolTip
    $tip.AutoPopDelay = 10000
    $hoverTip = New-Object System.Windows.Forms.ToolTip
    $hoverTip.ShowAlways = $true
    $header = New-Object System.Windows.Forms.Panel; $header.BackColor = $C.Header
    $title = New-Object System.Windows.Forms.Label; $title.Text = 'Inbox'; $title.Font = New-Font 15 'Bold' 'Display'; $title.ForeColor = $C.HeaderText; $title.BackColor = $C.Header; $title.TextAlign = 'MiddleLeft'
    $lblAuth = New-Object System.Windows.Forms.Label; $lblAuth.Font = New-Font 9.5; $lblAuth.ForeColor = $C.HeaderSub; $lblAuth.BackColor = $C.Header; $lblAuth.TextAlign = 'MiddleRight'
    $btnHdrSignIn = New-QraButton 'Sign in' 'Secondary'; $btnHdrSignIn.Font = New-Font 9.5; $btnHdrSignIn.AccessibleName = 'Sign in'; $btnHdrSignIn.Enabled = $true
    $linkSetup = New-Object System.Windows.Forms.LinkLabel; $linkSetup.Text = 'Setup'; $linkSetup.Font = New-Font 9.5 'Underline'; $linkSetup.ForeColor = $C.HeaderSub; $linkSetup.BackColor = $C.Header; $linkSetup.TextAlign = 'MiddleCenter'; $linkSetup.Enabled = $true; $linkSetup.LinkColor = $C.HeaderSub; $linkSetup.ActiveLinkColor = $C.HeaderText; $linkSetup.Cursor = 'Hand'; $linkSetup.AccessibleName = 'Setup'
    $linkSetup.Tag = @{ Back = $C.Header; Sub = $C.HeaderSub }
    $linkSetup.Add_Paint({ param($s, $e); $fl = [System.Windows.Forms.TextFormatFlags]::HorizontalCenter -bor [System.Windows.Forms.TextFormatFlags]::VerticalCenter -bor [System.Windows.Forms.TextFormatFlags]::NoPrefix; $e.Graphics.Clear($s.Tag.Back); [System.Windows.Forms.TextRenderer]::DrawText($e.Graphics, $s.Text, $s.Font, $s.ClientRectangle, $s.Tag.Sub, $fl) })
    $tip.SetToolTip($linkSetup, 'Check this PC and change Sandbox options')
    $header.Controls.AddRange(@($title, $lblAuth, $btnHdrSignIn, $linkSetup))

    $btnRefresh = New-QraButton 'Refresh' 'Secondary' $QraGlyph.Refresh; $btnRefresh.Font = New-Font 9.5; $btnRefresh.AccessibleName = 'Refresh'
    $btnAddFiles = New-QraButton 'Add files' 'Secondary' $QraGlyph.Folder; $btnAddFiles.Font = New-Font 9.5; $btnAddFiles.AccessibleName = 'Add files'
    $btnMore = New-QraButton 'More' 'Secondary'; $btnMore.Font = New-Font 9.5; $btnMore.AccessibleName = 'More'
    $lblCapNotice = New-Object System.Windows.Forms.Label; $lblCapNotice.Font = New-Font 9; $lblCapNotice.ForeColor = $C.Warning; $lblCapNotice.BackColor = $C.Surface; $lblCapNotice.TextAlign = 'MiddleRight'; $lblCapNotice.Visible = $false
    $menu = New-Object System.Windows.Forms.ContextMenuStrip
    $menu.Font = New-Font 9.5; $menu.ShowImageMargin = $false; $menu.ShowCheckMargin = $true
    $miHandled = $menu.Items.Add('Show released and denied')
    $miFilter = $menu.Items.Add('Days and recipient filter')
    $miLog = $menu.Items.Add('Decisions log')
    $miReports = $menu.Items.Add('Reports folder')
    $miAgain = $menu.Items.Add('Download again'); $miAgain.Available = $false
    [void]$menu.Items.Add([Windows.Forms.ToolStripSeparator]::new())
    $miDelete = $menu.Items.Add('Delete downloads'); $miDelete.ForeColor = $C.Danger
    $filterLabel = Add-SetupLabel $form ''
    $filterLabel.AutoEllipsis = $true; $filterLabel.BackColor = $C.Surface
    $clearFilter = New-QraButton 'Clear filter' Link
    $clearFilter.AccessibleName = $clearFilter.Text; $clearFilter.Font = New-Font 9.5
    $form.Controls.Add($clearFilter)
    $miSignOut = $menu.Items.Add('Sign out')

    $noticeBar = New-Object System.Windows.Forms.Panel; $noticeBar.Visible = $false
    $lblNotice = New-Object System.Windows.Forms.Label; $lblNotice.Font = New-Font 10 'Bold'; $lblNotice.ForeColor = $C.Text; $lblNotice.TextAlign = 'MiddleLeft'
    $btnNotice = New-QraButton 'Open Defender quarantine' 'Secondary'; $btnNotice.Font = New-Font 9.5; $btnNotice.AccessibleName = 'Open Defender quarantine'
    $btnNotice2 = New-QraButton '' 'Secondary'; $btnNotice2.Font = New-Font 9.5; $btnNotice2.AccessibleName = 'Notice action'; $btnNotice2.Visible = $false
    $spNotice = New-QraSpinner 24
    $noticeBar.Controls.AddRange(@($spNotice, $lblNotice, $btnNotice, $btnNotice2))

    $emptyCard = New-QraCard; $emptyCard.Visible = $false
    $lblEmpty = New-Object System.Windows.Forms.Label; $lblEmpty.Font = New-Font 11 'Bold'; $lblEmpty.ForeColor = $C.Text; $lblEmpty.BackColor = $C.Card; $lblEmpty.TextAlign = 'MiddleCenter'
    $lblEmptyErr = New-Object System.Windows.Forms.Label; $lblEmptyErr.Font = New-Font 9.5; $lblEmptyErr.ForeColor = $C.Danger; $lblEmptyErr.BackColor = $C.Card; $lblEmptyErr.TextAlign = 'MiddleCenter'; $lblEmptyErr.Tag = 'wrap'; $lblEmptyErr.Visible = $false
    $btnEmptyPri = New-QraButton 'Sign in' 'Primary'; $btnEmptyPri.Font = New-Font 9.5 'Bold'; $btnEmptyPri.AccessibleName = 'Sign in'
    $btnEmptySec = New-QraButton 'Add files' 'Secondary' $QraGlyph.Folder; $btnEmptySec.Font = New-Font 9.5; $btnEmptySec.AccessibleName = 'Add files'
    $emptyCard.Controls.AddRange(@($lblEmpty, $lblEmptyErr, $btnEmptyPri, $btnEmptySec))

    $lv = New-Object System.Windows.Forms.ListView
    $lv.View = 'Details'; $lv.FullRowSelect = $true; $lv.HideSelection = $false; $lv.MultiSelect = $true; $lv.BorderStyle = 'FixedSingle'
    $lv.Font = New-Font 9.5; $lv.BackColor = $C.Card; $lv.ForeColor = $C.Text; $lv.AccessibleName = 'Messages'
    foreach ($colName in 'Received', 'Sender', 'Subject', 'Type', 'Expires', 'Headers', 'Status') { [void]$lv.Columns.Add($colName, (S 100)) }

    $detCard = New-QraCard
    $lblDetTitle = New-Object System.Windows.Forms.Label; $lblDetTitle.Font = New-Font 12 'Bold'; $lblDetTitle.ForeColor = $C.Text; $lblDetTitle.BackColor = $C.Card; $lblDetTitle.Tag = 'data'; $lblDetTitle.AutoEllipsis = $true
    $lblDetSub = New-Object System.Windows.Forms.Label; $lblDetSub.Font = New-Font 9.5; $lblDetSub.ForeColor = $C.TextMuted; $lblDetSub.BackColor = $C.Card; $lblDetSub.Tag = 'data'; $lblDetSub.AutoEllipsis = $true
    $lblDet1 = New-Object System.Windows.Forms.Label; $lblDet1.Font = New-Font 9.5; $lblDet1.ForeColor = $C.TextMuted; $lblDet1.BackColor = $C.Card; $lblDet1.Tag = 'wrap'
    $lblDet2 = New-Object System.Windows.Forms.Label; $lblDet2.Font = New-Font 9.5; $lblDet2.ForeColor = $C.TextMuted; $lblDet2.BackColor = $C.Card; $lblDet2.Tag = 'wrap'
    $btnPri = New-QraButton '' 'Primary'; $btnPri.Font = New-Font 9.5 'Bold'; $btnPri.AccessibleName = 'Primary action'
    $btnSec1 = New-QraButton '' 'Secondary'; $btnSec1.Font = New-Font 9.5; $btnSec1.AccessibleName = 'Secondary action'
    $btnSec2 = New-QraButton '' 'Secondary'; $btnSec2.Visible = $false; $btnSec2.AccessibleName = 'Additional action'
    $detCard.Controls.AddRange(@($lblDetTitle, $lblDetSub, $lblDet1, $lblDet2, $btnPri, $btnSec1, $btnSec2))

    foreach ($label in $lblDetTitle,$lblDetSub,$lblDet1,$lblDet2,$lblAuth,$lblNotice,$lblEmptyErr) { $label.UseMnemonic = $false }
    $lblFooter = New-Object System.Windows.Forms.Label; $lblFooter.Text = 'QRA changes nothing in Microsoft 365.'; $lblFooter.Font = New-Font 8.5; $lblFooter.ForeColor = $C.TextMuted; $lblFooter.BackColor = $C.Surface
    $form.Controls.AddRange(@($header, $btnRefresh, $btnAddFiles, $lblCapNotice, $btnMore, $noticeBar, $emptyCard, $lv, $detCard, $lblFooter))

    $ctx = @{
        Form = $form; Tip = $tip; MoreMenu = $menu; NoAutoStart = [bool]$NoAutoStart
        Incoming = $Incoming; Reports = $Reports; StateDir = $StateDir; ConfigFile = $ConfigFile
        SignedIn = $false; ModuleInstalled = (Get-RrModuleState).Installed; TenantDomain = ''; TenantKey = ''
        Capabilities = [pscustomobject]@{ List = $false; Header = $false; Export = $false; AcceptedDomains = $false }
        Phase = 'Ready'; Days = 16; RawPending = 0; Rows = @(); RemoteRows = @(); LocalFiles = @(); LocalItems = @()
        SelectedKeys = @(); DecisionMap = @{}; DecisionCache = @{}; IncomingHashes = @{}
        QueueRows = @{}; QueuePending = @(); QueueWork = $null; QueueNeedsSetup = $false; QueueRefreshPending = $false
        SandboxSession = @{}; SeenProfileTicks = 0L
        QueuePaths = @{
            Root = $script:InboxRoot; Incoming = $Incoming; State = $StateDir; Reports = $Reports
            Queue = Join-Path $StateDir 'queue.json'; Status = Join-Path $Reports 'queue-status.json'
            Profile = Join-Path $script:InboxRoot 'Profiles\QuarantineReview.wsb'
        }
        FileHashes = @{}; HashRetryAt = @{}; HashBatchKeys = @(); HashWork = $null; ScanWork = $null; BgRs = $null
        InboxState = @(); InboxStateSig = ''; ConfigSig = ''; ScanSig = ''; RowSig = ''; ListRefillCount = 0
        Watchers = @{}; LocalDirty = $true; NextPollAt = [DateTime]::UtcNow; LastView = $null; Populating = $false
        SortCol = 'Received'; SortDesc = $true; LocalTimer = $null
        Session = $null; Work = $null; WorkKind = ''; BannerText = ''; BannerTone = 'Neutral'
        DisabledTips = @{}; ActiveDisabledTipCtl = $null; HoverTip = $hoverTip; LastConnectError = ''
        StoppingConnect = $null; PreviousFrame = 0; WaitingForClose = $false
        SessionGen = 0; ListGen = 0; WorkSessionGen = 0; WorkListGen = 0; ConnectState = 'idle'; PrevConnectState = $null
        SignInOld = @{}; SignInSeen = @{}; SignInLatest = [int64]0; SignInUntil = $null
        ConnectScript = $null; ListScript = $null; ClipboardWriter = $null
        BlockUi = $null; Block = $null; BlockVisible = $false
        DomainsUi = $null; DomainsVisible = $false; DomainsResult = $null; DomainsPlan = $null; DomainsStamp = ''; DomainsSaved = @(); DomainsMessage = ''; ReviewerName = ''
        DownloadUi = $null; Download = $null; DownloadPlan = $null; DownloadPassword = $null; DownloadText = ''; PasswordVisible = $false; DownloadedVisible = $false
        HeaderView = $null; HeaderKey = ''; HeaderShape = ''; HeaderPending = $false; HeaderUi = $null; HeaderVisible = $false; HeaderOpen = ''
        Ctl = @{
            Header = $header; Title = $title; LblAuth = $lblAuth; BtnHdrSignIn = $btnHdrSignIn; LinkSetup = $linkSetup
            BtnRefresh = $btnRefresh; BtnAddFiles = $btnAddFiles; LblCapNotice = $lblCapNotice; BtnMore = $btnMore; MenuSignOut = $miSignOut
            MenuHandled=$miHandled; MenuFilter=$miFilter; MenuDelete=$miDelete; MenuAgain=$miAgain; Filter=$filterLabel; ClearFilter=$clearFilter
            NoticeBar = $noticeBar; SpNotice = $spNotice; LblNotice = $lblNotice; BtnNotice = $btnNotice; BtnNotice2 = $btnNotice2
            EmptyCard = $emptyCard; LblEmpty = $lblEmpty; LblEmptyErr = $lblEmptyErr; BtnEmptyPri = $btnEmptyPri; BtnEmptySec = $btnEmptySec
            List = $lv; DetailCard = $detCard; LblDetTitle = $lblDetTitle; LblDetSub = $lblDetSub
            LblDetail1 = $lblDet1; LblDetail2 = $lblDet2; BtnPrimary = $btnPri; BtnSec1 = $btnSec1; BtnSec2 = $btnSec2
            LblFooter = $lblFooter
        }
    }
    $form.Tag = $ctx
    $miSignOut.Tag = $ctx
    foreach ($mi in $miFilter,$miHandled,$miLog,$miReports,$miAgain,$miDelete) {
        $mi.Tag = $ctx
        $mi.Add_Click({param($s) $ctx=$s.Tag; Invoke-InboxSafe $ctx { Invoke-InboxMore $ctx $s } })
    }
    $clearFilter.Add_Click({param($s) $ctx=$s.FindForm().Tag; Invoke-InboxSafe $ctx { Set-InboxFilter $ctx 16 '' $false } })
    $linkSetup.Add_LinkClicked({param($s) Show-InboxSetup $s.FindForm().Tag})
    $ctx.SettingsPath = Join-Path $(if ($StateDir) { $StateDir } else { Join-Path $script:InboxRoot 'State' }) 'settings.json'
    $ctx.Settings = Read-QraHostSettings $ctx.SettingsPath
    $ctx.CompatibilityMode = $false
    $ctx.SetupBlocking = $false; $ctx.SetupVisible = $false
    foreach ($par in @($header, $detCard, $emptyCard, $noticeBar)) {
        $par.Add_MouseMove({ param($s, $e); $ctx = $s.FindForm().Tag; Sync-InboxDisabledTipHover $ctx $s $e.X $e.Y })
        $par.Add_MouseLeave({ param($s); $ctx = $s.FindForm().Tag; Clear-InboxDisabledTip $ctx $s })
    }
    Sync-InboxSortHeader $ctx
    $lv.Add_ColumnClick({ param($s, $e); $ctx = $s.FindForm().Tag; $col = $e.Column; Invoke-InboxSafe $ctx { $ctx.BannerText = ''; Invoke-InboxSort $ctx $col } })
    $lv.Add_SelectedIndexChanged({
        param($s)
        $ctx = $s.FindForm().Tag
        if (-not $ctx -or $ctx.Populating) { return }
        $newSel = @($s.SelectedItems | ForEach-Object { [string]$_.Tag.Key })
        if (($newSel -join "`n") -eq (@($ctx.SelectedKeys) -join "`n")) { return }
        $ctx.SelectedKeys = $newSel
        $ctx.BannerText = ''
        Invoke-InboxSafe $ctx { Sync-InboxDetail $ctx }
    })
    $btnHdrSignIn.Add_Click({ param($s); $ctx = $s.FindForm().Tag; if ($ctx.SetupVisible) { Hide-InboxSetup $ctx }; Invoke-InboxSafe $ctx { Invoke-InboxConnect $ctx } })
    $btnRefresh.Add_Click({ param($s); $ctx = $s.FindForm().Tag; Invoke-InboxSafe $ctx { Invoke-InboxListLoad $ctx } })
    $miSignOut.Add_Click({ param($s); $ctx = $s.Tag; Invoke-InboxSafe $ctx { Invoke-InboxSignOut $ctx } })
    $btnAddFiles.Add_Click({ param($s); $ctx = $s.FindForm().Tag; Invoke-InboxSafe $ctx { Invoke-InboxAction $ctx 'Add files' } })
    $btnEmptySec.Add_Click({ param($s); $ctx = $s.FindForm().Tag; $t = $s.Text; Invoke-InboxSafe $ctx { Invoke-InboxAction $ctx $t } })
    $btnMore.Add_Click({ param($s); $ctx = $s.FindForm().Tag; $menu=$ctx.MoreMenu
        $menu.Font = New-Font 9.5
        foreach ($item in $menu.Items) { if ($item.Text) { $item.Padding = [Windows.Forms.Padding]::new((S 6),(S 5),(S 6),(S 5)) } }
        $menu.Show($s,[Drawing.Point]::new($s.Width,($s.Height+(S 4))),'BelowLeft') })
    $btnNotice.Add_Click({ param($s); $ctx = $s.FindForm().Tag; $t = $s.Text; Invoke-InboxSafe $ctx { Invoke-InboxAction $ctx $t } })
    $btnNotice2.Add_Click({ param($s); $ctx = $s.FindForm().Tag; $t = $s.Text; Invoke-InboxSafe $ctx { Invoke-InboxAction $ctx $t } })
    $btnPri.Add_Click({ param($s); $ctx = $s.FindForm().Tag; $t = $s.Text; Invoke-InboxSafe $ctx { Invoke-InboxAction $ctx $t } })
    $btnSec1.Add_Click({ param($s); $ctx = $s.FindForm().Tag; $t = $s.Text; Invoke-InboxSafe $ctx { Invoke-InboxAction $ctx $t } })
    $btnSec2.Add_Click({ param($s); $ctx = $s.FindForm().Tag; $t = $s.Text; Invoke-InboxSafe $ctx { Invoke-InboxAction $ctx $t } })
    $btnEmptyPri.Add_Click({ param($s); $ctx = $s.FindForm().Tag; $t = $s.Text; Invoke-InboxSafe $ctx { Invoke-InboxAction $ctx $t } })
    $form.Add_Resize({ param($s); if ($s.Tag) { Sync-InboxLayout $s.Tag } })
    $form.Add_KeyDown({
        param($s, $e)
        $ctx = $s.Tag
        if ($ctx.DomainsVisible) {
            if ($e.KeyCode -eq 'Escape') { $ctx.DomainsUi.Cancel.PerformClick(); $e.SuppressKeyPress = $true }
            return
        }
        if ($ctx.SetupVisible) {
            if ($e.KeyCode -eq 'Escape') { Hide-InboxSetup $ctx; $e.SuppressKeyPress = $true }
            if ($e.KeyCode -eq 'F5') { $ctx.Setup.Check.PerformClick(); $e.SuppressKeyPress = $true }
            return
        }
        if ($ctx.PasswordVisible -or $ctx.DownloadedVisible) {
            if ($e.KeyCode -eq 'Escape') { if ($ctx.PasswordVisible) { $ctx.DownloadUi.Cancel.PerformClick() } else { $ctx.DownloadUi.Done.PerformClick() }; $e.SuppressKeyPress = $true }
            elseif ($e.KeyCode -eq 'Enter' -and $ctx.PasswordVisible -and $ctx.Form.ActiveControl -ne $ctx.DownloadUi.Cancel) { Confirm-InboxPassword $ctx; $e.SuppressKeyPress = $true }
            return
        }
        if ($ctx.BlockVisible) {
            if ($e.KeyCode -eq 'Escape') { Invoke-InboxBlockClose $ctx; $e.SuppressKeyPress = $true }
            return
        }
        if ($ctx.HeaderVisible) {
            if ($e.KeyCode -eq 'Escape') { Invoke-InboxHeaderCancel $ctx; $e.SuppressKeyPress = $true }
            return
        }
        if ($e.KeyCode -eq 'Escape' -and $ctx.MoreMenu.Visible) { $ctx.MoreMenu.Close(); $e.Handled = $true }
        elseif ($e.KeyCode -eq 'Escape' -and ($ctx.WorkKind -eq 'connect' -or $ctx.Phase -eq 'SigningIn')) { Invoke-InboxConnectCancel $ctx; $e.Handled = $true }
        elseif ($e.KeyCode -eq 'Escape' -and $ctx.Phase -eq 'Downloading') { Invoke-InboxDownloadCancel $ctx; $e.Handled = $true }
        elseif ($e.KeyCode -eq 'Escape' -and $ctx.Phase -eq 'HeaderLoading') { Invoke-InboxHeaderCancel $ctx; $e.Handled = $true }
        elseif ($e.KeyCode -eq 'Escape' -and ($ctx.WorkKind -eq 'list' -or $ctx.Phase -eq 'Loading')) { Invoke-InboxListCancel $ctx; $e.Handled = $true }
        elseif ($e.KeyCode -eq 'F5' -and $ctx.Ctl.BtnRefresh.Enabled) { $ctx.Ctl.BtnRefresh.PerformClick(); $e.Handled = $true }
        elseif ($e.KeyCode -eq 'Enter' -and $ctx.Form.ActiveControl -eq $ctx.Ctl.List -and $ctx.Ctl.BtnPrimary.Visible -and $ctx.Ctl.BtnPrimary.Enabled) { $ctx.Ctl.BtnPrimary.PerformClick(); $e.Handled = $true }
    })
    if (-not $NoAutoStart) {
        Sync-InboxBgRunspace $ctx
        $tm = New-Object System.Windows.Forms.Timer; $tm.Interval = 500
        $tm.Tag = $ctx
        $tm.Add_Tick({ param($s); if ($s.Tag) { $ctx = $s.Tag; Invoke-InboxSafe $ctx { Step-InboxLiveTick $ctx } } })
        $ctx.LocalTimer = $tm; $tm.Start()
    }
    Clear-QraPartialFile $Incoming   # nothing is downloading yet
    Sync-InboxView $ctx
    $ctx
}

function Close-InboxContext($Ctx) {
    if (-not $Ctx) { return }
    if ($Ctx.SetupVisible) { Save-InboxReviewerName $Ctx }
    $Ctx.HeaderView = $null; $Ctx.HeaderShape = ''
    Clear-InboxPassword $Ctx
    Clear-InboxBlockWork $Ctx
    Clear-InboxFilter $Ctx
    if ($Ctx.CleanupWork -and $script:UiNative) {
        [QraUi.Native]::FinishWorker($Ctx.CleanupWork.Handle,$Ctx.CleanupWork.PowerShell,$Ctx.CleanupWork.PowerShell.Runspace)
    }
    if ($Ctx.SetupWork -and $script:UiNative) {
        [QraUi.Native]::FinishWorker($Ctx.SetupWork.Handle,$Ctx.SetupWork.PowerShell,$Ctx.SetupWork.PowerShell.Runspace)
    }
    if ($Ctx.LocalTimer) { try { $Ctx.LocalTimer.Stop(); $Ctx.LocalTimer.Dispose() } catch { $null = $_ }; $Ctx.LocalTimer = $null }
    if ($Ctx.Watchers) {
        foreach ($w in @($Ctx.Watchers.Values)) { try { $w.EnableRaisingEvents = $false; $w.SynchronizingObject = $null; $w.Dispose() } catch { $null = $_ } }
        $Ctx.Watchers.Clear()
    }
    Start-InboxDisconnect $Ctx
    $Ctx.Work = $null; $Ctx.WorkKind = ''
    if ($Ctx.Disconnect -and $script:UiNative) {
        [QraUi.Native]::FinishWorker($Ctx.Disconnect.Handle, $Ctx.Disconnect.PowerShell, $Ctx.Disconnect.PowerShell.Runspace)
        $Ctx.Disconnect = $null
    }
    if ($Ctx.BgRs) {
        if ($script:UiNative) { [QraUi.Native]::DisposeLater($Ctx.BgRs) }
        else { $dispose = [Delegate]::CreateDelegate([Action], $Ctx.BgRs, 'Dispose')
            [void][Threading.Tasks.Task]::Run($dispose) }
        $Ctx.BgRs = $null
    }
    if ($Ctx.MoreMenu) { try { $Ctx.MoreMenu.Dispose() } catch { $null = $_ } }
    if ($Ctx.HoverTip) { $Ctx.HoverTip.Dispose() }
    if ($Ctx.Tip) { try { $Ctx.Tip.Dispose() } catch { $null = $_ } }
}

function Sync-InboxDemoState($Ctx, [string]$StateName) {
    $allCaps = [pscustomobject]@{ List = $true; Header = $true; Export = $true; AcceptedDomains = $true }
    $noExpCaps = [pscustomobject]@{ List = $true; Header = $true; Export = $false; AcceptedDomains = $true }
    $noListCaps = [pscustomobject]@{ List = $false; Header = $true; Export = $false; AcceptedDomains = $true }
    $r1 = [pscustomobject]@{ ExportIdentity = '11111111-1111-4111-8111-111111111111\aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'; Received = [datetime]'2026-12-24 09:47'; Expires = [datetime]'2027-01-08'; Sender = 'billing@invoice-pay.example'; Subject = 'Invoice 4471 - action required'; QuarantineTypes = 'High confidence phish'; Recipients = @('p.nguyen@corp.example'); CopiesText = '1 pending' }
    $r2 = [pscustomobject]@{ ExportIdentity = '22222222-2222-4222-8222-222222222222\bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'; Received = [datetime]'2026-12-24 08:12'; Expires = [datetime]'2027-01-08'; Sender = 'ship@parcel-track.example'; Subject = 'Parcel on hold'; QuarantineTypes = 'Spam'; Recipients = @('p.nguyen@corp.example'); CopiesText = '1 pending' }
    $r3 = [pscustomobject]@{ ExportIdentity = '33333333-3333-4333-8333-333333333333\cccccccc-cccc-4ccc-8ccc-cccccccccccc'; Received = [datetime]'2026-12-23 16:40'; Expires = [datetime]'2027-01-07'; Sender = 'news@weekly-digest.example'; Subject = 'Weekly digest'; QuarantineTypes = 'Bulk'; Recipients = @('p.nguyen@corp.example'); CopiesText = '1 pending' }
    $st = @(
        [pscustomobject]@{ identity_hash = (Get-QraIdentityHash $r2.ExportIdentity); file_name = ''; sha256 = ''; header_verdict = 'look_closer' }
        [pscustomobject]@{ identity_hash = (Get-QraIdentityHash $r3.ExportIdentity); file_name = ''; sha256 = ''; header_verdict = 'no_flags' }
    )
    $l1 = [pscustomobject]@{ Name = 'reported-invoice.eml'; LastWriteTime = [datetime]'2026-12-23 14:15'; Sha256 = '' }
    $Ctx.TenantDomain = 'corp.example'; $Ctx.Phase = 'Ready'; $Ctx.ModuleInstalled = $true
    switch ($StateName) {
        'signedout'      { $Ctx.SignedIn = $false; $Ctx.RemoteRows = @(); $Ctx.Rows = @(Merge-QraInboxRow -LocalFiles @($l1)); $Ctx.SelectedKeys = @($Ctx.Rows[0].Key) }
        'module-missing' { $Ctx.SignedIn = $false; $Ctx.ModuleInstalled = $false; $Ctx.RemoteRows = @(); $Ctx.Rows = @(); $Ctx.SelectedKeys = @() }
        'full'           { $Ctx.SignedIn = $true; $Ctx.Capabilities = $allCaps; $Ctx.Rows = @(Merge-QraInboxRow -Requests @($r1, $r2, $r3) -InboxState $st); $Ctx.SelectedKeys = @($Ctx.Rows[0].Key) }
        'no-export'      { $Ctx.SignedIn = $true; $Ctx.Capabilities = $noExpCaps; $Ctx.Rows = @(Merge-QraInboxRow -Requests @($r1, $r2, $r3) -InboxState $st); $Ctx.SelectedKeys = @($Ctx.Rows[0].Key) }
        'no-list'        { $Ctx.SignedIn = $true; $Ctx.Capabilities = $noListCaps; $Ctx.Rows = @(Merge-QraInboxRow -LocalFiles @($l1)); $Ctx.SelectedKeys = @($Ctx.Rows[0].Key) }
        'loading'        { $Ctx.SignedIn = $true; $Ctx.Capabilities = $allCaps; $Ctx.Phase = 'Loading'; $Ctx.Rows = @(); $Ctx.SelectedKeys = @() }
        'error'           { $Ctx.SignedIn = $true; $Ctx.Capabilities = $allCaps; $Ctx.Phase = 'ListFailed'; $Ctx.Rows = @(); $Ctx.SelectedKeys = @() }
        'session-expired' { $Ctx.SignedIn = $true; $Ctx.Capabilities = $allCaps; $Ctx.Phase = 'SessionExpired'; $Ctx.Rows = @(); $Ctx.SelectedKeys = @() }
        'signin-failed'   { $Ctx.SignedIn = $false; $Ctx.Phase = 'SignInFailed'; $Ctx.RemoteRows = @(); $Ctx.Rows = @(); $Ctx.SelectedKeys = @() }
        'signing-in'      { $Ctx.SignedIn = $false; $Ctx.Phase = 'SigningIn'; $Ctx.RemoteRows = @(); $Ctx.Rows = @(); $Ctx.SelectedKeys = @() }
    }
    Sync-InboxView $Ctx
}

function Add-SetupLabel($Parent, $Text, $Size=9.5, $Style='Regular') {
    $label = [Windows.Forms.Label]::new()
    $label.UseMnemonic = $false
    $label.Text = $Text; $label.AccessibleName = $Text
    $label.TextAlign = 'MiddleLeft'; $label.ForeColor = $C.Text
    $label.BackColor = $C.Card; $label.Font = New-Font $Size $Style
    Add-QraDpiControl $Parent.FindForm() $label
    $Parent.Controls.Add($label)
    $label
}

function Initialize-InboxSetup($Ctx) {
    $panel = [Windows.Forms.Panel]::new()
    $panel.BackColor = $C.Surface
    $panel.Visible = $false
    $v = @{ Panel=$panel; Left=New-QraCard; Right=New-QraCard; Rows=@()
        Back=New-QraButton 'Back to inbox' 'Link'
        Check=New-QraButton 'Check again' 'Secondary' $QraGlyph.Refresh
        Shortcut=New-QraButton 'Create desktop shortcut' 'Secondary' $QraGlyph.Link
        Reports=New-QraCheckBox 'Save reports'
        Protected=New-QraCheckBox 'Protected Client mode'
        Compat=New-QraCheckBox 'Compatibility mode (weaker isolation)'
        Progress=[Windows.Forms.ProgressBar]::new() }
    $v.Name = [Windows.Forms.TextBox]::new(); $v.Name.MaxLength = 100; $v.Name.AccessibleName = 'Reviewer name'; $v.Name.Font = New-Font 9.5
    $v.Configure = New-QraButton 'Configure' 'Secondary'; $v.Configure.AccessibleName = 'Configure organization domains'; $v.Configure.Font = New-Font 9.5
    $v.Rule = [Windows.Forms.Panel]::new(); $v.Rule.BackColor = $C.Border
    $Ctx.Setup = $v
    $panel.Controls.AddRange(@($v.Back,$v.Left,$v.Right))
    $v.Left.Controls.AddRange(@($v.Check,$v.Progress))
    $v.Progress.Visible = $false
    $v.Right.Controls.AddRange(@($v.Name,$v.Configure,$v.Rule,$v.Shortcut,$v.Reports,$v.Protected,$v.Compat))
    $v.Pc = Add-SetupLabel $v.Left 'This PC' 12 Bold
    $v.Settings = Add-SetupLabel $v.Right 'Settings' 12 Bold
    $v.NameLabel = Add-SetupLabel $v.Right 'Reviewer name' 9.5 Bold
    $v.DomainsLabel = Add-SetupLabel $v.Right 'Organization domains' 9.5 Bold
    $v.DomainsLine = Add-SetupLabel $v.Right '' 8.5
    $v.DomainsLine.AutoEllipsis = $true
    $v.Options = Add-SetupLabel $v.Right 'Sandbox options' 9.5 Bold
    $v.Summary = Add-SetupLabel $v.Left 'Checking this PC...' 9.5 Bold
    $v.Error = Add-SetupLabel $v.Right ''
    $v.Error.ForeColor = $C.Danger
    $v.Error.AccessibleName = 'Setup error'
    foreach ($b in $v.Back,$v.Shortcut,$v.Check,$v.Reports,$v.Protected,$v.Compat) {
        $b.AccessibleName = $b.Text; $b.Font = New-Font 9.5
    }
    foreach ($option in $v.Reports,$v.Protected,$v.Compat) { $option.BackColor = $C.Card }
    $v.Compat.ForeColor = $C.Warning
    $Ctx.Tip.SetToolTip($v.Reports,'Let the Sandbox save reports and the decision log to the Reports folder on this PC')
    $Ctx.Tip.SetToolTip($v.Protected,'Extra hardening; turn off if the Sandbox fails to start. Disabled when Compatibility mode is on.')
    $Ctx.Tip.SetToolTip($v.Compat,'Only if the Sandbox will not start; weaker isolation (uses the Windows default for clipboard sharing).')
    $v.Reports.Checked = $Ctx.Settings.save_reports
    $v.Protected.Checked = $Ctx.Settings.protected_client
    foreach ($option in $v.Reports,$v.Protected,$v.Compat) {
        $option.Add_CheckedChanged({param($s) Save-InboxOption $s.FindForm().Tag})
    }
    $v.Back.Add_Click({param($s) Hide-InboxSetup $s.FindForm().Tag})
    $v.Name.Add_Leave({ param($s); $ctx = $s.FindForm().Tag; if ($ctx) { Invoke-InboxSafe $ctx { Save-InboxReviewerName $ctx } } })
    $v.Configure.Add_Click({ param($s); $ctx = $s.FindForm().Tag; Invoke-InboxSafe $ctx { Show-InboxDomainView $ctx } })
    $v.Check.Add_Click({param($s) Invoke-SetupAction $s.FindForm().Tag 'Check again'})
    $v.Shortcut.Add_Click({param($s)
        $Root = $script:InboxRoot
        $bShortcut = $s
        if ($bShortcut.Enabled -and $Root) { Invoke-CreateDesktopShortcut }
    })
    Add-QraDpiControl $Ctx.Form $panel
    $Ctx.Form.Controls.Add($panel)
}

function Save-InboxOption($Ctx) {
    if ($Ctx.SavingOptions) { return }
    $Ctx.SavingOptions = $true
    $v = $Ctx.Setup
    try {
        if ($Ctx.CompatibilityMode -ne $v.Compat.Checked) {
            $Ctx.CompatibilityMode = $v.Compat.Checked
            $v.Protected.Enabled = -not $Ctx.CompatibilityMode
            $v.Protected.Checked = $v.Protected.Enabled -and $Ctx.Settings.protected_client
            return
        }
        $Ctx.Settings.save_reports = $v.Reports.Checked
        if (-not $Ctx.CompatibilityMode) { $Ctx.Settings.protected_client = $v.Protected.Checked }
        Write-QraHostSettings $Ctx.SettingsPath $v.Reports.Checked $Ctx.Settings.protected_client
        $v.Error.Text = ''
    } catch { $v.Error.Text = 'Could not save settings. Check folder permissions.' }
    finally { $Ctx.SavingOptions = $false }
}

# The name is saved when its box loses focus and again when Setup closes.
function Save-InboxReviewerName($Ctx) {
    if (-not $Ctx.Setup) { return }
    $v = $Ctx.Setup
    $name = ConvertTo-QraReviewerName $v.Name.Text
    if ($v.Name.Text -cne $name) { $v.Name.Text = $name }
    if ($name -ceq $Ctx.ReviewerName) { return }
    try {
        Write-QraHostSettings $Ctx.SettingsPath $Ctx.Settings.save_reports $Ctx.Settings.protected_client -ReviewerName $name
        $Ctx.ReviewerName = $name
        $v.Error.Text = ''
    } catch { $v.Error.Text = 'Could not save settings. Check folder permissions.' }
}

function Sync-SetupSetting($Ctx) {
    $v = $Ctx.Setup
    $Ctx.ReviewerName = Read-QraReviewerName $Ctx.SettingsPath
    $v.Name.Text = $Ctx.ReviewerName
    $issue = ''
    $domains = @(Get-QraConfiguredDomain $Ctx.ConfigFile ([ref]$issue))
    $v.DomainsLine.Text = if ($issue) { 'Invalid entry. Configure to fix.' } elseif ($domains.Count) { $domains -join ', ' } else { 'Not configured' }
    $v.DomainsLine.ForeColor = if ($issue -or -not $domains.Count) { $C.Warning } else { $C.TextMuted }
    $v.DomainsLine.AccessibleName = $v.DomainsLine.Text
    $Ctx.Tip.SetToolTip($v.DomainsLine, $(if ($issue) { $issue } else { $v.DomainsLine.Text }))
}

function Sync-SetupLayout($Ctx) {
    $v = $Ctx.Setup
    $w = $Ctx.Form.ClientSize.Width; $h = $Ctx.Form.ClientSize.Height
    $v.Panel.SetBounds(0,(S 52),$w,($h - (S 79)))
    # A remote desktop can constrain the form below its minimum at high DPI.
    $v.Panel.AutoScroll = $true
    $v.Panel.AutoScrollMinSize = [Drawing.Size]::new((S 980),(S 427))
    $offset = $v.Panel.AutoScrollPosition
    $w = [math]::Max($v.Panel.ClientSize.Width,(S 980))
    $v.Back.SetBounds(($offset.X + (S 10)),($offset.Y + (S 4)),(S 106),(S 30))
    $left = [int](($w - (S 48)) * 0.57)
    $right = $w - $left - (S 48)
    $height = [math]::Max($v.Panel.ClientSize.Height,(S 427)) - (S 41)
    $top = $offset.Y + (S 38)
    $v.Left.SetBounds(($offset.X + (S 16)),$top,$left,$height)
    $v.Right.SetBounds(($offset.X + $left + (S 32)),$top,$right,$height)
    $v.Pc.SetBounds((S 18),(S 12),($left - (S 36)),(S 24))
    $v.Settings.SetBounds((S 18),(S 12),($right - (S 36)),(S 24))
    $v.NameLabel.SetBounds((S 18),(S 42),($right - (S 36)),(S 20))
    $v.Name.SetBounds((S 18),(S 64),($right - (S 36)),(S 26))
    $v.Configure.SetBounds(($right - (S 122)),(S 98),(S 104),(S 28))
    $v.DomainsLabel.SetBounds((S 18),(S 100),($right - (S 146)),(S 24))
    $v.DomainsLine.SetBounds((S 18),(S 128),($right - (S 36)),(S 20))
    $v.Rule.SetBounds((S 18),(S 154),($right - (S 36)),1)
    $v.Options.SetBounds((S 18),(S 162),($right - (S 36)),(S 22))
    $y = 188
    foreach ($b in $v.Reports,$v.Protected,$v.Compat) {
        $b.SetBounds((S 18),(S $y),($right - (S 36)),(S 28)); $y += 30
    }
    $v.Error.SetBounds((S 18),(S 280),($right - (S 36)),(S 52))
    $v.Shortcut.SetBounds((S 18),($height - (S 48)),(S 226),(S 32))
    $v.Check.SetBounds(($left - (S 138)),($height - (S 48)),(S 120),(S 32))
    $v.Summary.SetBounds((S 18),($height - (S 48)),($left - (S 162)),(S 32))
    $v.Progress.SetBounds((S 18),($height - (S 15)),($left - (S 162)),(S 6))
    $step = [math]::Floor(($height - (S 104)) / [math]::Max(1,$v.Rows.Count))
    $y = S 42
    foreach ($row in $v.Rows) {
        $start = S 162
        $action = if ($row.Action.Text) { if ($row.Action.Text -eq 'How?') { S 62 } elseif ($row.Action.Text -eq 'Enable Sandbox') { S 142 } else { S 118 } } else { 0 }
        $row.Name.SetBounds((S 18),$y,($start - (S 20)),($step - (S 5)))
        $row.Status.SetBounds($start,$y,($left - $start - $action - (S 22)),($step - (S 5)))
        $bh = [math]::Min((S 30),[int]($step - (S 4)))
        $row.Action.SetBounds(($left - $action - (S 18)),($y + [int](($step - $bh - (S 4))/2)),$action,$bh)
        $y += $step
        $row.Rule.SetBounds((S 18),($y - (S 3)),($left - (S 36)),1)
    }
}

function Show-InboxSetup($Ctx) {
    $Ctx.QueueNeedsSetup = $false
    if ($Ctx.HeaderVisible) { Clear-InboxHeader $Ctx }
    if ($Ctx.BlockVisible) { Hide-InboxBlockView $Ctx }
    if ($Ctx.PasswordVisible -or $Ctx.DownloadedVisible) { $Ctx.DownloadPlan = $null; Hide-InboxDownloadScreen $Ctx }
    $Ctx.PendingSetup = $false
    if (-not $Ctx.Setup) { Initialize-InboxSetup $Ctx; Sync-SetupRow $Ctx }
    Close-InboxDomainView $Ctx
    if (-not $Ctx.SetupVisible) { Sync-SetupSetting $Ctx }
    $Ctx.SetupVisible = $true
    $Ctx.Ctl.Title.Text = 'Setup'; $Ctx.Ctl.LinkSetup.Visible = $false
    $Ctx.Setup.Panel.Visible = $true; $Ctx.Setup.Panel.BringToFront()
    $Ctx.Form.Text = "Quarantine Review Assistant $script:InboxVersion - Setup"
    Sync-InboxLayout $Ctx
    [void]$Ctx.Setup.Back.Focus()
}

function Hide-InboxSetup($Ctx) {
    Save-InboxReviewerName $Ctx
    $Ctx.SetupVisible = $false
    $Ctx.Setup.Panel.Visible = $false
    $Ctx.Form.Text = "Quarantine Review Assistant $script:InboxVersion - Inbox"
    foreach ($name in 'BtnRefresh','BtnMore','BtnAddFiles') { $Ctx.Ctl[$name].Visible = $true }
    $Ctx.Ctl.Title.Text = 'Inbox'; $Ctx.Ctl.LinkSetup.Visible = $true
    Sync-InboxView $Ctx
    [void]$Ctx.Ctl.LinkSetup.Focus()
}

function Sync-InboxReadiness($Ctx, $Checks, [switch]$Automatic) {
    $Ctx.Checks = @($Checks | Where-Object { $_ -and $_.Id -notin 'orgcfg','running' })
    $Ctx.Blockers = @($Ctx.Checks | Where-Object Blocking).Count
    $Ctx.SetupBlocking = $Ctx.Blockers -gt 0
    if ($Ctx.Setup) { Sync-SetupRow $Ctx }
    Sync-InboxDetail $Ctx
    if ($Automatic) { $Ctx.PendingSetup = $Ctx.SetupBlocking }
    Show-PendingSetup $Ctx
}

function Show-PendingSetup($Ctx) {
    if (-not $Ctx.PendingSetup -or $Ctx.BlockVisible -or $Ctx.DomainsVisible -or $Ctx.Phase -in 'SigningIn','Loading','HeaderLoading' -or $Ctx.WorkKind -in 'connect','list','header') { return }
    $Ctx.PendingSetup = $false
    if ($Ctx.SetupBlocking -and -not $Ctx.SetupVisible) { Show-InboxSetup $Ctx }
}

function Sync-SetupRow($Ctx) {
    $v = $Ctx.Setup
    foreach ($row in $v.Rows) { foreach ($control in $row.Values) { $control.Dispose() } }
    $v.Rows = @()
    $names = @{edition='Windows';virt='Virtualization';res='Resources';sandbox='Windows Sandbox';python='Python';psengine='PowerShell';module='Exchange module';folder='Tool folder';reboot='Windows';display='Display'}
    $rows = @($Ctx.Checks | Where-Object { $_ -and ($_.Id -ne 'folder' -or $_.Status -ne 'OK') })
    if ($rows.Count) {
        $rows += if ($Ctx.ModuleInstalled) { New-Check 'module' '' OK 'Optional, ready' }
            else { New-Check 'module' '' INFO 'Missing (optional)' 'Install' }
    }
    $hasPrimary = $false
    foreach ($item in $rows) {
        $name = $names[$item.Id]; if (-not $name) { $name = $item.Name }
        $action = [string]$item.Action
        $text = 'Ready'
        if ($item.Status -ne 'OK') { $text = 'Could not confirm' }
        if ($item.Blocking) { $text = 'Check failed' }
        switch ($item.Id) {
            module { $text = $item.Detail }
            python { if ($item.Blocking) { $text = 'Missing' } }
            sandbox {
                if ($action -eq 'Install') { $action = 'Enable Sandbox'; $text = if ($item.Status -eq 'WARN') { 'Could not confirm' } else { 'Not enabled' } }
                elseif ($action) { $text = 'Restart pending' }
                elseif ($item.Blocking) { $text = 'Unavailable' }
            }
            reboot { $text = 'Restart pending' }
            checks { $text = 'Checks incomplete. Retry.' }
            running { $text = 'Already open' }
            display { $text = 'Basic display mode' }
            folder { $text = if ($item.Blocking) { 'Cloud-synced folder' } else { 'Network folder' } }
            edition {
                if ($item.Detail -match '1903') { $text = 'Needs Windows 10 1903 or later' }
                elseif ($item.Blocking) { $text = 'Needs Pro, Enterprise or Education' }
            }
            virt {
                if ($item.Detail -match 'nested') { $text = 'Needs nested virtualization' }
                elseif ($item.Blocking) { $text = 'Turned off in BIOS/UEFI' }
            }
            res {
                if ($item.Status -eq 'WARN') {
                    $low = @(
                        if ($item.Detail -match '^([0-9.,]+) GB RAM' -and [double]$Matches[1].Replace(',','.') -lt 4) { 'Low memory' }
                        if ($item.Detail -match '(\d+) logical CPUs' -and [int]$Matches[1] -lt 2) { 'One CPU' }
                        if ($item.Detail -match '([0-9.,]+) GB free' -and [double]$Matches[1].Replace(',','.') -lt 1) { 'Low disk' }
                    )
                    if ($low.Count) { $text = $low -join ', ' }
                }
            }
            psengine {
                if ($item.Blocking) { $text = 'No supported engine' }
                elseif ($action -eq 'How?') { $text = 'Store version. Sandbox uses 5.1.' }
                elseif ($item.Detail -match '([\d.]+) is below') { $text = "$($Matches[1]) is older than 7.6. Using 5.1." }
                elseif ($item.Status -eq 'OK') { $text = if ($item.Detail -match 'PowerShell ([\d.]+) ') { "$($Matches[1]) ready" } else { '5.1 ready' } }
            }
        }
        $mark = if ($item.Blocking) { [char]0x2715 } elseif ($item.Status -eq 'INFO') { [char]0x2022 } elseif ($item.Status -eq 'WARN' -or $text -like '*older*') { '!' } else { [char]0x2713 }
        $row = @{ Name=Add-SetupLabel $v.Left $name 9.5 Bold
            Status=Add-SetupLabel $v.Left "$mark $text" 9
            Rule=[Windows.Forms.Panel]::new()
            Action=New-QraButton $action $(if ($action -eq 'How?') {'Link'} elseif ($item.Blocking -and -not $hasPrimary) {'Primary'} else {'Secondary'}) }
        if ($action -and $item.Blocking) { $hasPrimary = $true }
        $row.Rule.BackColor = $C.Border
        $row.Status.ForeColor = if ($item.Blocking) { $C.Danger } elseif ($mark -eq '!') { $C.Warning } else { $C.Text }
        $Ctx.Tip.SetToolTip($row.Status,$item.Detail)
        $Ctx.Tip.SetToolTip($row.Name,$item.Detail)
        $row.Action.Visible = [bool]$action; $row.Action.AccessibleName = $action
        $row.Action.Font = New-Font 9
        $row.Action.Add_Click({param($s) Invoke-SetupAction $s.FindForm().Tag $s.Text})
        Add-QraDpiControl $Ctx.Form $row.Action
        $v.Left.Controls.AddRange(@($row.Action,$row.Rule))
        $v.Rows += $row
    }
    Sync-SetupLayout $Ctx
    Sync-SetupProgress $Ctx
}

function Sync-SetupProgress($Ctx) {
    $v = $Ctx.Setup
    if (-not $v) { return }
    $busy = [bool]$Ctx.SetupWork
    $v.Check.Enabled = -not $busy
    foreach ($row in $v.Rows) { $row.Action.Enabled = -not $busy }
    $v.Progress.Visible = $busy
    if ($v.Progress.Style -ne 'Marquee' -and $Ctx.SetupTask -ne 'Download') { $v.Progress.Style = 'Marquee' }
    $v.Summary.ForeColor = $C.Text
    $n = $Ctx.Blockers
    $msg = if ($busy -and $Ctx.SetupTask -eq 'Download') {
        $state = $Ctx.SetupWork.State
        if ($state.BytesTotal -gt 0) {
            $v.Progress.Style = 'Continuous'
            $v.Progress.Value = [int][math]::Min(100.0,100.0*$state.BytesDone/$state.BytesTotal)
        }
        "$($state.Stage) Python..."
    } elseif ($busy) { $Ctx.SetupMessage }
    elseif ($n) {
        $v.Summary.ForeColor = $C.Danger
        "$n blocking issue$(if ($n -gt 1) {'s'})"
    } elseif ($null -eq $Ctx.Checks) { 'Checking this PC...' }
    else { 'Ready to analyze.' }
    $v.Summary.Text = $msg; $v.Summary.AccessibleName = $msg
}

function Invoke-SetupAction($Ctx, [string]$Action, [switch]$Automatic) {
    if ($Ctx.SetupWork) { return }
    $Ctx.SetupTask = $Action
    $Ctx.AutoSetup = [bool]$Automatic
    if ($Ctx.Setup) { $Ctx.Setup.Error.Text = '' }
    $Root = $script:InboxRoot
    $AppDir = Join-Path $Root 'app'
    $PyDir = Join-Path $Root 'Tools\Python'
    try {
        switch ($Action) {
            'Check again' {
                $Ctx.SetupMessage = 'Checking this PC...'
                $vars = @{Root=$Root;PyExe=Join-Path $PyDir 'python.exe';PyVersion=$PyVersion;ConfigFile=$Ctx.ConfigFile;SandboxFeature=$SandboxFeature}
                $vars.RrMinModuleVersion = $script:RrMinModuleVersion
                $Ctx.SetupWork = Start-QraWork {
                    $State.Module = Get-RrModuleState
                    Get-ReadinessChecks
                } -Variables $vars -Functions ($ReadinessFunctions + @('Get-RrModuleState','Find-RrOtherEngineModule','Get-RrInstallCommand'))
            }
            'Download' { $Ctx.SetupWork = Start-PythonDownload -Url $PyUrl -Sha $PySha256 -Dest $PyDir }
            'Install' {
                $Ctx.SetupMessage = 'Finish installation and close PowerShell.'
                $Ctx.SetupWork = Start-QraWork {
                    $proc = Start-RrModuleInstall
                    try { $proc.WaitForExit() } finally { $proc.Dispose() }
                } -Variables @{RrMinModuleVersion=$script:RrMinModuleVersion} -Functions ($ReadinessFunctions + @('Start-RrModuleInstall','Get-RrInstallCommand'))
            }
            'Enable Sandbox' {
                if ([Windows.Forms.MessageBox]::Show($Ctx.Form,'Enable Windows Sandbox? Administrator approval and a restart are required.','Enable Sandbox','OKCancel','Information') -ne 'OK') { return }
                $Ctx.SetupMessage = 'Enabling Windows Sandbox...'
                $Ctx.SetupWork = Start-QraWork {
                    $ErrorActionPreference = 'Stop'
                    $file = Join-Path $env:TEMP ('qra-enable-' + [guid]::NewGuid().ToString('N') + '.json')
                    try {
                        $spec = Get-SandboxEnableStartSpec $file
                        $proc = Start-Process -FilePath $spec.FilePath -Verb RunAs -ArgumentList $spec.ArgumentList -PassThru
                        try { $proc.WaitForExit() } finally { $proc.Dispose() }
                        $outcome = Get-Content -LiteralPath $file -Raw -Encoding UTF8 | ConvertFrom-Json
                        if (-not $outcome.ok) { throw 'Windows could not enable Sandbox.' }
                    } finally { if ([IO.File]::Exists($file)) { [IO.File]::Delete($file) } }
                } -Variables @{AppDir=$AppDir} -Functions ($ReadinessFunctions + 'Get-SandboxEnableStartSpec')
            }
            'How?' { [void][Windows.Forms.MessageBox]::Show($Ctx.Form,(Get-StoreInstallHelpText),'PowerShell MSI') }
            'Restart now' {
                if ([Windows.Forms.MessageBox]::Show($Ctx.Form,'Save your work first. Restart Windows in 30 seconds?','Restart required','YesNo','Warning','Button2') -eq 'Yes') {
                    Start-Process -FilePath "$env:SystemRoot\System32\shutdown.exe" -ArgumentList '/r','/t','30' -WindowStyle Hidden
                    $Ctx.Form.Close()
                }
            }
        }
    } catch {
        if ($Automatic) { Sync-InboxReadiness $Ctx @((New-Check 'checks' 'Readiness' FAIL 'Check again.' $null $true)) -Automatic }
        if ($Ctx.Setup) { $Ctx.Setup.Error.Text = 'Could not start this task. Check permissions and try again.' }
    }
    Sync-SetupProgress $Ctx
}

function Step-InboxSetup($Ctx) {
    Show-PendingSetup $Ctx
    $work = $Ctx.SetupWork
    if (-not $work) { return }
    if (-not (Test-QraWork $work)) { Sync-SetupProgress $Ctx; return }
    $result = Complete-QraWork $work
    $Ctx.SetupWork = $null
    if ($Ctx.SetupTask -eq 'Check again') {
        if ($work.State.Module) { $Ctx.ModuleInstalled = $work.State.Module.Installed }
        $checks = @(ConvertTo-ReadinessResult $result) + @(Get-DisplayCheck)
        Sync-InboxReadiness $Ctx $checks -Automatic:$Ctx.AutoSetup
    } else {
        Invoke-SetupAction $Ctx 'Check again'
        if ($result.Error -and $Ctx.Setup) {
            $Ctx.Setup.Error.Text = 'Setup did not finish. Check permissions and connectivity, then retry.'
            $Ctx.Tip.SetToolTip($Ctx.Setup.Error,[string]$result.Error)
        }
    }
}

function New-InboxStartup($Incoming, $Reports, $StateDir, $ConfigFile) {
    $ctx = Initialize-InboxWindow -Incoming $Incoming -Reports $Reports -StateDir $StateDir -ConfigFile $ConfigFile
    [void](Register-QraDpiWindow -Form $ctx.Form -Relayout { param($f) Sync-InboxLayout $f.Tag })
    $ctx
}

if ($MyInvocation.InvocationName -ne '.') {
    if ($env:QRA_INBOX_PROBE_OUT) {
        $probeObj = [ordered]@{
            Window  = 'Inbox'
            Engine  = $(if ($PSVersionTable.PSVersion.Major -ge 6) { 'PowerShell7' } else { 'WindowsPowerShell' })
            Version = [string]$PSVersionTable.PSVersion
            Executable = (Get-Process -Id $PID).Path
            Major   = [int]$PSVersionTable.PSVersion.Major
        } | ConvertTo-Json -Compress
        [IO.File]::WriteAllText($env:QRA_INBOX_PROBE_OUT, $probeObj, (New-Object Text.UTF8Encoding($false)))
        exit 0
    }
    if ($Screenshot) {
        New-Item -ItemType Directory -Force -Path $Screenshot | Out-Null
        $w = 1120; $h = 620
        if ($ScreenshotSize -match '^(\d+)[,x](\d+)$') { $w = [int]$Matches[1]; $h = [int]$Matches[2] }
        $ctx = Initialize-InboxWindow -Incoming $Incoming -Reports $Reports -StateDir $StateDir -ConfigFile $ConfigFile -NoAutoStart
        $ctx.Form.AutoScaleMode = 'None'; $ctx.Form.ShowInTaskbar = $false; $ctx.Form.Opacity = 0
        $ctx.Form.StartPosition = 'Manual'; $ctx.Form.Location = New-Object System.Drawing.Point(-32000, -32000)
        $ctx.Form.ClientSize = New-Object System.Drawing.Size((S $w), (S $h))
        $ctx.Form.Show()
        $tag = if ($ScreenshotSize) { '1366-125' } else { [string]($(if ($ScreenshotDpi -gt 0) { $ScreenshotDpi } else { 96 })) }
        foreach ($st in 'signedout', 'full', 'no-export', 'no-list', 'loading', 'error', 'module-missing', 'session-expired', 'signin-failed', 'signing-in') {
            Sync-InboxDemoState $ctx $st
            if ($ctx.Ctl.SpNotice.Visible -and $script:UiNative) { $ctx.Ctl.SpNotice.ShowNow() }
            [System.Windows.Forms.Application]::DoEvents()
            $bmp = New-Object System.Drawing.Bitmap($ctx.Form.Width, $ctx.Form.Height)
            $ctx.Form.DrawToBitmap($bmp, (New-Object System.Drawing.Rectangle(0, 0, $ctx.Form.Width, $ctx.Form.Height)))
            $bmp.Save((Join-Path $Screenshot "inbox-$st-$tag.png"), [System.Drawing.Imaging.ImageFormat]::Png)
            $bmp.Dispose()
        }
        Close-InboxContext $ctx; $ctx.Form.Dispose()
        exit 0
    }
    $mutex = $null; $mine = $true
    if (-not $SkipMutex) {
        try {
            $isNew = $false
            $mutex = New-Object System.Threading.Mutex($true, 'Local\QuarantineReviewAssistant.Launcher', [ref]$isNew)
            if (-not $isNew) { $mine = $false; $mutex.Dispose(); $mutex = $null }
        } catch { $mine = $true }
    }
    if (-not $mine) {
        try {
            $other = @(Get-Process -Name 'powershell', 'pwsh' -ErrorAction SilentlyContinue | Where-Object { $_.Id -ne $PID -and ($_.MainWindowTitle -like 'Quarantine Review Assistant * - Host Launcher' -or $_.MainWindowTitle -like 'Quarantine Review Assistant * - Inbox') })[0]
            if ($other -and $other.MainWindowHandle -ne [IntPtr]::Zero -and (Get-QraCompileDecision) -eq 'compile') {
                if (-not ('QRA.Wake' -as [type])) {
                    Add-Type -Namespace QRA -Name Wake -ErrorAction Stop -MemberDefinition '[DllImport("user32.dll")] public static extern bool ShowWindow(System.IntPtr h, int n); [DllImport("user32.dll")] public static extern bool SetForegroundWindow(System.IntPtr h); [DllImport("user32.dll")] public static extern bool IsIconic(System.IntPtr h);'
                }
                if ([QRA.Wake]::IsIconic($other.MainWindowHandle)) { [void][QRA.Wake]::ShowWindow($other.MainWindowHandle, 9) }
                [void][QRA.Wake]::SetForegroundWindow($other.MainWindowHandle)
            }
        } catch { $null = $_ }
        exit 0
    }
    try {
        if ($LauncherSplash.State) { $LauncherSplash.State.Status = 'Building the window...' }
        $ctx = New-InboxStartup $Incoming $Reports $StateDir $ConfigFile
        $ctx.Form.Add_Shown({
            param($s)
            if ($LauncherSplash.State) { $LauncherSplash.State.Close = $true }
            if ($LauncherSplash.Form) { $LauncherSplash.Form.Close() }
            if ($s.Tag) { Sync-InboxLayout $s.Tag; Invoke-SetupAction $s.Tag 'Check again' -Automatic }
            try { $s.Activate(); $s.TopMost = $true; $s.TopMost = $false; $s.BringToFront() } catch { $null = $_ }
        })
        $noOwner = $null
        try { $noOwner = New-Object System.Windows.Forms.NativeWindow } catch { $noOwner = $null }
        if ($noOwner) { [void]$ctx.Form.ShowDialog($noOwner) } else {
            [void]$ctx.Form.ShowDialog()
        }
    } finally {
        Close-InboxContext $ctx
        if ($mutex) { try { $mutex.ReleaseMutex() } catch { $null = $_ }; $mutex.Dispose() }
    }
}
