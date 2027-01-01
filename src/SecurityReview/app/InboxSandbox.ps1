# Host queue operations run on the same background runspace as the inbox scan.
function Get-InboxSandboxSession($Paths, [long]$SeenProfileTicks = 0) {
    $processes = @(Get-Process -ErrorAction Stop | Where-Object {
        $_.ProcessName -in 'WindowsSandbox', 'WindowsSandboxClient', 'WindowsSandboxRemoteSession', 'WindowsSandboxServer'
    })
    $managed = $false
    $export = $false
    $starting = $false
    $profileTicks = 0L
    if (Test-Path -LiteralPath $Paths.Profile -PathType Leaf) {
        try {
            $profileFile = Get-Item -LiteralPath $Paths.Profile -ErrorAction Stop
            $xml = [IO.File]::ReadAllText($profileFile.FullName)
            if ($xml.Contains(' -InboxQueue</Command>')) {
                $profileTicks = $profileFile.LastWriteTimeUtc.Ticks
                $starting = -not $processes.Count -and $profileTicks -ne $SeenProfileTicks -and
                    [DateTime]::UtcNow -lt $profileFile.LastWriteTimeUtc.AddSeconds(15)
                foreach ($process in $processes) {
                    try { if ($process.StartTime.ToUniversalTime().Ticks -ge $profileTicks) { $managed = $true; break } } catch { $null = $_ }
                }
                $export = $xml.Contains('<SandboxFolder>C:\Reports</SandboxFolder>')
            }
        } catch { $null = $_ }
    }
    @{ Running = [bool]$processes.Count; Managed = $managed; Export = $export; Starting = $starting; ProfileTicks = $profileTicks }
}

function Get-InboxSandboxSnapshot($Paths, $Files, $Decisions, $Hashes, [bool]$VerifyContents = $false, [long]$SeenProfileTicks = 0) {
    $session = Get-InboxSandboxSession $Paths $SeenProfileTicks
    $queue = Read-QraQueue $Paths.Queue
    $byName = @{}
    $verified = @{}
    foreach ($file in $Files) { $byName[$file.Name] = $file }
    $remaining = @(foreach ($entry in $queue.Items) {
        if ($Decisions.ContainsKey($entry.sha256)) { continue }
        $file = $byName[$entry.file_name]
        if (-not $file) { continue }
        $cache = $Hashes[$file.FullName]
        if ($cache -and $cache.Sig -eq ('{0}|{1}' -f $file.Length, $file.LastWriteTimeUtc.Ticks) -and $cache.Hash -ne $entry.sha256) { continue }
        if ($VerifyContents) {
            try {
                $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256 -ErrorAction Stop).Hash
                if ($hash -ne $entry.sha256) {
                    $verified[$file.FullName] = @{ Sig = '{0}|{1}' -f $file.Length, $file.LastWriteTimeUtc.Ticks; Hash = $hash.ToLowerInvariant() }
                    continue
                }
            } catch { $null = $_ }
        }
        $entry
    })
    if ($queue.Valid -and $remaining.Count -ne $queue.Items.Count) {
        try { Write-QraQueueFile $Paths.Queue $remaining } catch { $null = $_ }
    }
    $progress = if ($session.Managed -and $session.Export) { Read-QraQueueStatus $Paths.Status @($remaining | ForEach-Object { $_.sha256 }) } else { @{} }
    $rows = @{}
    foreach ($entry in $remaining) {
        if ($session.Starting) { $state = 'Starting' }
        elseif (-not $session.Managed) { $state = 'Closed' }
        elseif ($progress.ContainsKey($entry.sha256)) { $state = $progress[$entry.sha256] }
        else { $state = 'Open' }
        $rows[$entry.file_name] = @{ Hash = $entry.sha256; Status = $state }
    }
    $sig = (@($remaining | ForEach-Object { '{0}|{1}|{2}' -f $_.file_name, $_.sha256, $rows[$_.file_name].Status }) -join ';')
    [pscustomobject]@{ Session = $session; Rows = $rows; Verified = $verified; Signature = "$($session.Running)|$($session.Managed)|$($session.Export)|$sig" }
}

function Invoke-InboxSandboxLaunch($Paths, $Selected, [bool]$Compat, [long]$SeenProfileTicks = 0) {
    $ErrorActionPreference = 'Stop'
    $session = Get-InboxSandboxSession $Paths $SeenProfileTicks
    if ($session.Starting) { return @{ Error = 'Windows Sandbox is starting. Try again when it opens.' } }
    if ($session.Running -and -not $session.Managed) { return @{ Error = 'Close the other Windows Sandbox first.' } }

    $Root = $Paths.Root
    foreach ($folder in 'Incoming', 'State', 'Reports') {
        $directory = Get-Item -LiteralPath $Paths[$folder] -Force -ErrorAction SilentlyContinue
        if ([IO.Path]::GetFullPath($Paths[$folder]).TrimEnd('\') -ne (Join-Path $Root $folder) -or
            ($directory -and ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint))) {
            return @{ Error = 'Use the Incoming, State and Reports folders next to the app.' }
        }
    }
    $allowReports = $session.Export
    if (-not $session.Running) {
        $feature = Get-SandboxFeatureState -Strict -Feature 'Containers-DisposableClientVM'
        $exe = Join-Path $env:windir 'System32\WindowsSandbox.exe'
        if ($feature -eq 'Disabled') { return @{ Error = 'Windows Sandbox is off. Enable it in Setup.'; Setup = $true } }
        if ($feature -ne 'Enabled') { return @{ Error = 'Could not confirm that Windows Sandbox is enabled.' } }
        if (-not (Test-SandboxClient)) { return @{ Error = 'Restart Windows to finish enabling Sandbox.'; Setup = $true } }
        if (-not (Test-Path -LiteralPath (Join-Path $Root 'Tools\Python\python.exe') -PathType Leaf)) {
            return @{ Error = 'Python is missing. Download it in Setup.'; Setup = $true }
        }
        $settings = Read-QraHostSettings (Join-Path $Paths.State 'settings.json')
        $allowReports = [bool]$settings.save_reports
    }

    $old = Read-QraQueue $Paths.Queue
    $decisions = Read-InboxDecisionMap $Paths.Reports
    $merged = [ordered]@{}
    foreach ($entry in @($old.Items) + @($Selected)) {
        if (-not $decisions.ContainsKey($entry.sha256) -and -not $merged.Contains($entry.file_name)) { $merged[$entry.file_name] = $entry }
    }
    foreach ($entry in $merged.Values) {
        if (-not (Get-QraVerifiedQueueFile $Paths.Incoming $entry)) {
            return @{ Error = 'A queued file is missing, changed or unreadable. Refresh the inbox.' }
        }
    }
    if (-not $merged.Count) { return @{ Error = 'The selected files already have decisions.' } }
    if (-not $session.Running) {
        try {
            # Writing the real profile checks the destination, including an existing read-only profile.
            $profilePath = Write-SandboxProfile $allowReports ([bool]$settings.protected_client) $Compat -InboxQueue -HostRoot $Root -ProfileDirectory (Split-Path -Parent $Paths.Profile) -ReportDirectory $Paths.Reports
        } catch { return @{ Error = 'Could not write the Sandbox profile. Check the tool folder permissions.' } }
    }
    try { Write-QraQueueFile $Paths.Queue @($merged.Values) }
    catch {
        if ($profilePath) { try { [IO.File]::SetLastWriteTimeUtc($profilePath, [DateTime]::UtcNow.AddMinutes(-1)) } catch { $null = $_ } }
        return @{ Error = 'Could not save the Sandbox queue. Check the State folder.' }
    }
    if (-not $session.Running) {
        try {
            if ($allowReports -and [IO.File]::Exists($Paths.Status)) { [IO.File]::Delete($Paths.Status) }
            if ((Get-InboxSandboxSession $Paths).Running) { throw 'Windows Sandbox opened while checking.' }
            if (Test-Path -LiteralPath $exe -PathType Leaf) {
                Start-Process -FilePath $exe -ArgumentList ('"' + $profilePath + '"') -ErrorAction Stop
            } else {
                Start-Process -FilePath $profilePath -ErrorAction Stop
            }
        } catch {
            # Remove the start marker on a failed launch. Keep the queue so it can be reopened.
            try { [IO.File]::SetLastWriteTimeUtc($profilePath, [DateTime]::UtcNow.AddMinutes(-1)) } catch { $null = $_ }
            return @{ Error = 'Windows Sandbox could not start. Close any open Sandbox and try again.' }
        }
    }
    @{ Error = '' }
}

function Request-InboxSandbox($Ctx, [string[]]$Keys) {
    if ($Ctx.QueuePending -or $Ctx.QueueWork -or $Ctx.CleanupWork -or $Ctx.Download) { return }
    $rows = @($Ctx.Rows | Where-Object { $_.Key -in $Keys -and $_.Status -in 'New', 'Headers checked', 'Saved', 'Not saved', 'Not reviewed' -and
        ($_.HasLocalPackage -or (Test-InboxDownloadable $Ctx $_)) })
    if (-not $rows.Count) { return }
    $Ctx.Result = $null
    if (@($rows | Where-Object { $_.HasLocalPackage -and ($_.Sha256 -notmatch '\A[0-9a-f]{64}\z' -or -not (Test-QraQueueName $_.FileName)) }).Count) {
        Show-InboxWaitTip $Ctx 'Wait for the inbox to finish checking the selected files.'
        return
    }
    if (@($rows | Where-Object { -not $_.HasLocalPackage }).Count) { Request-InboxDownload $Ctx $rows; return }
    $Ctx.QueuePending = @(foreach ($row in $rows) { [pscustomobject]@{ file_name = $row.FileName; sha256 = $row.Sha256 } })
    $Ctx.QueueNeedsSetup = $false
    if ($Ctx.HeaderVisible) { Clear-InboxHeader $Ctx }
    Sync-InboxRow $Ctx
}

function Step-InboxSandbox($Ctx) {
    if ($Ctx.QueueWork -and (Test-QraWork $Ctx.QueueWork)) {
        $result = Complete-InboxAnyWork $Ctx.QueueWork
        $outcome = $result.Output | Select-Object -Last 1
        $Ctx.QueueWork = $null
        $Ctx.QueuePending = @()
        $Ctx.QueueNeedsSetup = [bool]$outcome.Setup
        $problem = if ($result.Error -or -not $outcome) { 'Could not check Windows Sandbox. Try again.' } else { [string]$outcome.Error }
        if ($problem) { Add-InboxWarning $Ctx 'sandbox' $problem $(if ($outcome.Setup) { 'Open setup' }) }
        else { Clear-InboxWarning $Ctx 'sandbox' }
        $Ctx.LocalDirty = $true
        $Ctx.QueueRefreshPending = $true
        Sync-InboxDetail $Ctx
    }
    if ($Ctx.QueuePending -and -not $Ctx.QueueWork -and -not $Ctx.ScanWork -and -not $Ctx.HashWork) {
        $Ctx.QueueWork = Invoke-InboxBgWork $Ctx { Invoke-InboxSandboxLaunch $QueuePaths $QueueSelection $QueueCompatibility $QueueSeenProfile } @{
            QueuePaths = $Ctx.QueuePaths; QueueSelection = $Ctx.QueuePending; QueueCompatibility = $Ctx.CompatibilityMode; QueueSeenProfile = $Ctx.SeenProfileTicks
        }
    }
}
