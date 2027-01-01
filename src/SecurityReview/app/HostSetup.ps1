# Shared Windows host readiness, installation, shortcut and profile helpers.
$PyVersion    = '3.14.8'
$PyUrl        = 'https://www.python.org/ftp/python/3.14.8/python-3.14.8-embed-amd64.zip'
$PySha256     = 'a93abe456ab01bd96d7a085b3cdb6566b3063f4241360d114142fbdb07f0a310'
$SandboxFeature = 'Containers-DisposableClientVM'
$script:ReadinessFunctions = @('Get-ReadinessChecks', 'New-Check', 'Get-SandboxFeatureState', 'Test-SandboxClient', 'Test-RebootPending', 'Get-OrgConfigCheck', 'Get-QraConfiguredDomain', 'Get-SandboxProcess', 'Get-PowerShellEngineCheck', 'Test-QraUseWindowsPowerShellOverride', 'Test-QraStorePowerShellPath', 'ConvertTo-QraPowerShellVersion', 'Get-QraWindowsPowerShellExe', 'Get-QraPwshFileVersion', 'Get-QraInstalledPowerShell7Candidates', 'Get-QraPowerShellEngine')

function Open-DecisionLog([string]$directory) {
    $csv = Join-Path $directory 'decisions-log.csv'
    if (Test-Path -LiteralPath $csv -PathType Leaf) {
        Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\notepad.exe') -ArgumentList ('"' + $csv + '"')
    } else { [System.Windows.Forms.MessageBox]::Show('No decisions recorded yet.', 'Decisions log', 'OK', 'Information') | Out-Null }
}

function Get-SandboxProcess {
    Get-Process -Name 'WindowsSandbox', 'WindowsSandboxClient', 'WindowsSandboxRemoteSession', 'WindowsSandboxServer' -ErrorAction SilentlyContinue
}

function Test-RebootPending {
    $keys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    )
    foreach ($k in $keys) { if (Test-Path -LiteralPath $k) { return $true } }
    return $false
}

function Get-SandboxFeatureState([switch]$Strict, [string]$Feature = $SandboxFeature) {
    # Win32_OptionalFeature is readable without admin rights. InstallState: 1 Enabled, 2 Disabled, 3 Absent.
    try {
        $f = Get-CimInstance -ClassName Win32_OptionalFeature -Filter "Name='$Feature'" -ErrorAction Stop
        if ($null -eq $f) { return 'Absent' }
        switch ([int]$f.InstallState) { 1 { return 'Enabled' } 2 { return 'Disabled' } 3 { return 'Absent' } default { return 'Unknown' } }
    } catch {
        if (-not $Strict -and (Test-SandboxClient)) { return 'Enabled' }
        return 'Unknown'
    }
}

function Test-SandboxClient {
    if (Test-Path -LiteralPath (Join-Path $env:windir 'System32\WindowsSandbox.exe')) { return $true }
    if (Get-Command 'WindowsSandbox.exe', 'wsb.exe' -ErrorAction SilentlyContinue) { return $true }
    return (Test-Path -LiteralPath 'Registry::HKEY_CLASSES_ROOT\.wsb')
}

function New-Check($id, $name, $status, $detail, $actionText = $null, $blocking = $false) {
    [pscustomobject]@{ Id = $id; Name = $name; Status = $status; Detail = $detail; Action = $actionText; Blocking = $blocking }
}

function Get-StoreInstallHelpText {
    @(
        'Windows Sandbox cannot run PowerShell 7 installed from the Microsoft Store.',
        'Until you switch to the MSI, Sandbox reviews use built-in Windows PowerShell 5.1.',
        '',
        '1. Open the official PowerShell releases page from Microsoft.',
        '2. Download the Windows x64 MSI installer for PowerShell 7.6 or later.',
        '3. Run the MSI and keep the default folder (C:\Program Files\PowerShell\7).',
        '4. Close this launcher and start Start-Here.cmd again.'
    ) -join "`r`n"
}

function Get-PowerShellEngineCheck($engine = $null) {
    if ($null -eq $engine) { $engine = Get-QraPowerShellEngine }
    if (-not $engine.Supported) {
        return (New-Check 'psengine' 'PowerShell engine' 'FAIL' ([string]$engine.ErrorMessage) $null $true)
    }
    if ($engine.StoreDetected) {
        return (New-Check 'psengine' 'PowerShell engine' 'WARN' 'PowerShell 7 from Microsoft Store cannot run in Sandbox; install PowerShell 7 from the MSI.' 'How?')
    }
    if ($engine.ForcedWindowsPowerShell) {
        return (New-Check 'psengine' 'PowerShell engine' 'OK' 'Windows PowerShell 5.1 (forced by QRA_USE_PS51).')
    }
    if ($engine.Engine -eq 'PowerShell7') {
        return (New-Check 'psengine' 'PowerShell engine' 'OK' "PowerShell $($engine.Version) (MSI) on host and in Sandbox.")
    }
    if ($engine.IgnoredOlderPowerShell7Version) {
        return (New-Check 'psengine' 'PowerShell engine' 'OK' "Windows PowerShell 5.1 (PowerShell $($engine.IgnoredOlderPowerShell7Version) is below 7.6 and ignored).")
    }
    return (New-Check 'psengine' 'PowerShell engine' 'OK' 'Windows PowerShell 5.1.')
}

function Get-SandboxEnableStartSpec([Parameter(Mandatory = $true)][string]$ResultFile, $Engine = $null) {
    if ($null -eq $Engine) { $Engine = Get-QraPowerShellEngine }
    if (-not $Engine.Supported -or -not $Engine.HostExe) {
        throw ([string]$(if ($Engine.ErrorMessage) { $Engine.ErrorMessage } else { 'No supported PowerShell engine was found.' }))
    }
    [pscustomobject]@{
        FilePath     = if ([string]::Equals([string]$Engine.HostExe, (Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe'), [StringComparison]::OrdinalIgnoreCase)) {
            [string]$Engine.HostExe
        } else { Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe' }
        ArgumentList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + (Join-Path $AppDir 'Enable-Sandbox.ps1') + '"'), '-ResultFile', ('"' + $ResultFile + '"'))
    }
}

function Get-ReadinessChecks {
    $checks = New-Object System.Collections.Generic.List[object]
    $os = $null; $cs = $null; $cpu = $null
    try { $os = Get-CimInstance Win32_OperatingSystem } catch { $null = $_ } # callers handle $null CIM results
    try { $cs = Get-CimInstance Win32_ComputerSystem } catch { $null = $_ } # callers handle $null CIM results
    try { $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1 } catch { $null = $_ } # callers handle $null CIM results

    # 1. Windows edition / build
    if ($os) {
        $caption = [string]$os.Caption
        $build = [int]$os.BuildNumber
        if ($caption -match 'Home') {
            $checks.Add((New-Check 'edition' 'Windows edition' 'FAIL' "$caption - Windows Sandbox needs Pro, Enterprise or Education. Use another PC or upgrade the edition." $null $true))
        } elseif ($build -lt 18362) {
            $checks.Add((New-Check 'edition' 'Windows edition' 'FAIL' "$caption (build $build) - needs Windows 10 1903 or later." $null $true))
        } else {
            $checks.Add((New-Check 'edition' 'Windows edition' 'OK' "$caption, build $build"))
        }
    } else {
        $checks.Add((New-Check 'edition' 'Windows edition' 'WARN' 'Could not read OS information.'))
    }

    # 2. Virtualization
    $virtStatus = 'WARN'; $virtDetail = 'Could not determine virtualization support.'
    $isVm = $cs -and ([string]$cs.Model -match 'Virtual|VMware|KVM|HVM domU|Parallels')
    if ($cs -and $cs.HypervisorPresent) {
        $virtStatus = 'OK'; $virtDetail = 'Hardware virtualization active (hypervisor running).'
    } elseif ($cpu -and $null -ne $cpu.VirtualizationFirmwareEnabled) {
        if ($cpu.VirtualizationFirmwareEnabled) { $virtStatus = 'OK'; $virtDetail = 'Enabled in BIOS/UEFI.' }
        else {
            $virtStatus = 'FAIL'
            $virtDetail = 'Disabled in BIOS/UEFI. Restart, open firmware setup and enable Intel VT-x / AMD-V (SVM), then try again.'
        }
    }
    if ($isVm -and $virtStatus -ne 'OK') { $virtDetail += ' This PC is a virtual machine: the host must expose nested virtualization.' }
    $checks.Add((New-Check 'virt' 'CPU virtualization' $virtStatus $virtDetail $null ($virtStatus -eq 'FAIL')))

    # 3. Resources
    if ($cs) {
        $ramGb = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
        $cores = [int]$cs.NumberOfLogicalProcessors
        $sysDrive = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$($env:SystemDrive)'" -ErrorAction SilentlyContinue
        $freeGb = if ($sysDrive) { [math]::Round($sysDrive.FreeSpace / 1GB, 1) } else { 0 }
        $st = if ($ramGb -ge 4 -and $cores -ge 2 -and $freeGb -ge 1) { 'OK' } else { 'WARN' }
        $checks.Add((New-Check 'res' 'Memory / CPU / disk' $st "$ramGb GB RAM, $cores logical CPUs, $freeGb GB free on $($env:SystemDrive) (minimum 4 GB, 2 CPUs, 1 GB)."))
    }

    # 4. Windows Sandbox feature
    $state = Get-SandboxFeatureState
    $pending = Test-RebootPending
    $exe = Test-SandboxClient
    switch ($state) {
        'Enabled' {
            if (-not $exe) {
                $checks.Add((New-Check 'sandbox' 'Windows Sandbox' 'WARN' 'Turned on, but Windows must RESTART before it can be used.' 'Restart now' $true))
            } elseif ($pending) {
                $checks.Add((New-Check 'sandbox' 'Windows Sandbox' 'WARN' 'Installed. Windows has a pending restart - restart first if the Sandbox fails to open.' 'Restart now'))
            } else {
                $checks.Add((New-Check 'sandbox' 'Windows Sandbox' 'OK' 'Installed and ready.'))
            }
        }
        'Disabled' {
            $checks.Add((New-Check 'sandbox' 'Windows Sandbox' 'FAIL' 'Not installed. Click "Install" (asks for administrator approval). A RESTART of this PC is required afterwards.' 'Install' $true))
        }
        'Absent' {
            $checks.Add((New-Check 'sandbox' 'Windows Sandbox' 'FAIL' 'Not available on this Windows installation (edition or virtualization requirement not met).' $null $true))
        }
        default {
            if ($exe) { $checks.Add((New-Check 'sandbox' 'Windows Sandbox' 'OK' 'WindowsSandbox.exe found.')) }
            else { $checks.Add((New-Check 'sandbox' 'Windows Sandbox' 'WARN' 'Could not confirm the feature state. Click "Install" to enable it (admin + restart).' 'Install')) }
        }
    }
    if ($pending -and $state -ne 'Enabled') {
        $checks.Add((New-Check 'reboot' 'Pending restart' 'WARN' 'Windows has a pending restart. Restart before installing or using Sandbox.' 'Restart now'))
    }

    # 5. Python runtime
    if (Test-Path -LiteralPath $PyExe) {
        $checks.Add((New-Check 'python' 'Analysis runtime' 'OK' "Portable Python found in Tools\Python (used only inside the Sandbox)."))
    } else {
        $checks.Add((New-Check 'python' 'Analysis runtime' 'FAIL' "Portable Python $PyVersion is missing (about 12 MB from python.org, SHA256-verified, no install)." 'Download' $true))
    }

    # 6. Tool folder location
    $cloudRoots = @($env:OneDrive, $env:OneDriveCommercial, $env:OneDriveConsumer) | Where-Object { $_ }
    $synced = ($cloudRoots | Where-Object { $Root.StartsWith($_, [StringComparison]::OrdinalIgnoreCase) }) -or ($Root -match '\\(OneDrive|Dropbox|Google Drive|iCloudDrive|Box)( |\\|$)')
    if ($Root.StartsWith('\\')) {
        $checks.Add((New-Check 'folder' 'Tool folder' 'WARN' "Network path ($Root). Copy the tool to a local folder such as D:\SecurityReview."))
    } elseif ($synced) {
        $checks.Add((New-Check 'folder' 'Tool folder' 'FAIL' "Inside a cloud-synced folder ($Root): downloaded samples would be uploaded. Move the tool to a local folder such as D:\SecurityReview." $null $true))
    } else {
        $checks.Add((New-Check 'folder' 'Tool folder' 'OK' $Root))
    }

    # 7. Organisation settings
    $checks.Add((Get-OrgConfigCheck))

    # 8. PowerShell engine
    $checks.Add((Get-PowerShellEngineCheck))

    # 9. Running sandbox
    if (Get-SandboxProcess) {
        $checks.Add((New-Check 'running' 'Sandbox session' 'INFO' 'A Windows Sandbox window is already open. Only one session can run at a time - close it before launching a new review.'))
    }
    return $checks
}

function Get-ReadinessVariables {
    @{ Root = $Root; PyExe = $PyExe; PyVersion = $PyVersion; ConfigFile = $ConfigFile; SandboxFeature = $SandboxFeature }
}

function ConvertTo-ReadinessResult($result) {
    $rows = @(@($result.Output) | Where-Object { $_ })
    if (-not $result.Error) { return $rows }
    if ($rows.Count -gt 0) {
        # A non-terminating error in the checks: keep every row the checks produced and add a warning that says so.
        return @($rows) + @(New-Check 'checks' 'Readiness checks' 'WARN' "Some checks reported an error: $($result.Error). Click Check again.")
    }
    # Nothing came back at all: the PC cannot be called ready, so Launch stays disabled.
    return @(New-Check 'checks' 'Readiness checks' 'WARN' "Could not complete the checks: $($result.Error). Click Check again." $null $true)
}

function Get-DisplayCheck([bool]$native = $script:UiNative, [string]$reason = $script:QraDisplayReason) {
    if ($native) { return }
    return (New-Check 'display' 'Display: basic' 'INFO' "Basic ($reason)")
}

function Get-OrgConfigCheck {
    $missing = New-Check 'orgcfg' 'Organization domains not configured' 'WARN' 'Set org_domains to get block entries. In config\organization.json, replace example.com with your organization domains. Missing, unreadable, malformed or empty settings give no block entries; review can still run.' 'Edit'
    $issue = ''
    $doms = @(Get-QraConfiguredDomain $ConfigFile ([ref]$issue))
    if ($issue) { return (New-Check 'orgcfg' 'Invalid organization domain' 'WARN' $issue 'Edit') }
    if (-not $doms.Count) { return $missing }
    try {
        $cfg = Get-Content -LiteralPath $ConfigFile -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    } catch {
        return $missing
    }
    $vips = @($cfg.vip_display_names | Where-Object { $_ -and $_ -notmatch '^First Last' })
    if (-not $doms.Count) { return $missing }
    return (New-Check 'orgcfg' 'Organisation settings' 'OK' "$($doms.Count) domain(s): $(($doms | Select-Object -First 3) -join ', ')$(if ($doms.Count -gt 3) { '...' }); $($vips.Count) executive name(s)." 'Edit')
}

function Write-SandboxProfile([bool]$allowReports, [bool]$protected, [bool]$compat, $engine = $null, [switch]$InboxQueue,
    [string]$HostRoot = $Root, [string]$ProfileDirectory = $ProfilesDir, [string]$ReportDirectory = $Reports) {
    if ($null -eq $engine) { $engine = Get-QraPowerShellEngine }
    New-Item -ItemType Directory -Force -Path $ProfileDirectory | Out-Null
    $mappedRoot = [System.Security.SecurityElement]::Escape($HostRoot)
    $hostReports = [System.Security.SecurityElement]::Escape($ReportDirectory)
    $usePwsh = ($engine -and $engine.SandboxEngine -eq 'PowerShell7' -and $engine.SandboxPwshHostDir)
    $sandboxExe = if ($usePwsh) { 'C:\Pwsh\pwsh.exe' } else { 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' }
    $cmd = "$sandboxExe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File C:\Review\app\QuarantineReview.ps1"
    if ($InboxQueue) { $cmd += ' -InboxQueue' }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('<Configuration>')
    [void]$sb.AppendLine('  <Networking>Disable</Networking>')
    if (-not $compat) {
        foreach ($opt in 'vGPU', 'ClipboardRedirection', 'PrinterRedirection', 'AudioInput', 'VideoInput') {
            [void]$sb.AppendLine("  <$opt>Disable</$opt>")
        }
        if ($protected) { [void]$sb.AppendLine('  <ProtectedClient>Enable</ProtectedClient>') }
    }
    [void]$sb.AppendLine('  <MappedFolders>')
    [void]$sb.AppendLine("    <MappedFolder><HostFolder>$mappedRoot</HostFolder><SandboxFolder>C:\Review</SandboxFolder><ReadOnly>true</ReadOnly></MappedFolder>")
    if ($usePwsh) {
        $hostPwsh = [System.Security.SecurityElement]::Escape([string]$engine.SandboxPwshHostDir)
        [void]$sb.AppendLine("    <MappedFolder><HostFolder>$hostPwsh</HostFolder><SandboxFolder>C:\Pwsh</SandboxFolder><ReadOnly>true</ReadOnly></MappedFolder>")
    }
    if ($allowReports) {
        New-Item -ItemType Directory -Force -Path $ReportDirectory | Out-Null
        [void]$sb.AppendLine("    <MappedFolder><HostFolder>$hostReports</HostFolder><SandboxFolder>C:\Reports</SandboxFolder><ReadOnly>false</ReadOnly></MappedFolder>")
    }
    [void]$sb.AppendLine('  </MappedFolders>')
    [void]$sb.AppendLine("  <LogonCommand><Command>$cmd</Command></LogonCommand>")
    [void]$sb.AppendLine('</Configuration>')
    $path = Join-Path $ProfileDirectory 'QuarantineReview.wsb'
    [System.IO.File]::WriteAllText($path, $sb.ToString(), (New-Object System.Text.UTF8Encoding($false)))
    return $path
}

function Invoke-CreateDesktopShortcut {
    $title = 'Quarantine Review Assistant'
    try {
        $desktop = [Environment]::GetFolderPath('Desktop')
        $lnkPath = Join-Path $desktop 'Quarantine Review Assistant.lnk'
        $force = $false
        if (Test-Path -LiteralPath $lnkPath) {
            if ([System.Windows.Forms.MessageBox]::Show('Replace the existing desktop shortcut?', $title, 'YesNo', 'Question') -ne 'Yes') { return }
            $force = $true
        }
        $icoPath = Join-Path $Root 'QuarantineReviewAssistant.ico'
        if (-not (Test-Path -LiteralPath $icoPath)) {
            try { if (-not (Write-QraIcoFile $icoPath)) { $icoPath = '' } } catch { $icoPath = '' }   # no icon file: the shortcut still works, with the default icon
        }
        $res = New-QraDesktopShortcut -ShortcutPath $lnkPath -Target (Join-Path $Root 'Start-Here.cmd') -WorkingDirectory $Root -IconPath $icoPath -Force:$force
        if ($res.Status -in 'Created', 'Replaced') { Show-QraCopied $bShortcut 'Shortcut created'; return }
        [System.Windows.Forms.MessageBox]::Show("The desktop shortcut could not be created.`r`n`r`n$($res.Message)", $title, 'OK', 'Warning') | Out-Null
    } catch {
        [System.Windows.Forms.MessageBox]::Show("The desktop shortcut could not be created.`r`n`r`n$($_.Exception.Message)", $title, 'OK', 'Warning') | Out-Null
    }
}

function Start-PythonDownload([string]$Url = $PyUrl, [string]$Sha = $PySha256, [string]$Dest = $PyDir) {
    Start-QraWork {
        $ErrorActionPreference = 'Stop'
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $zip = Join-Path $env:TEMP ('qra-python-' + [guid]::NewGuid().ToString('N') + '.zip')
        $State.Stage = 'Downloading'; $State.BytesDone = [long]0; $State.BytesTotal = [long]0
        try {
            $req = [System.Net.WebRequest]::Create($url)
            if ($req -is [System.Net.HttpWebRequest]) { $req.Method = 'GET'; $req.Timeout = 30000; $req.ReadWriteTimeout = 30000 }
            $resp = $req.GetResponse()
            try {
                if ($resp.ContentLength -gt 0) { $State.BytesTotal = [long]$resp.ContentLength }
                $inStream = $resp.GetResponseStream()
                $outStream = [System.IO.File]::Create($zip)
                try {
                    $buf = New-Object byte[] 65536
                    while (($n = $inStream.Read($buf, 0, $buf.Length)) -gt 0) {
                        $outStream.Write($buf, 0, $n)
                        $State.BytesDone = [long]($State.BytesDone + $n)
                    }
                } finally { $outStream.Dispose(); $inStream.Dispose() }
            } finally { $resp.Close() }
            $State.Stage = 'Verifying'
            $h = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($h -ne $sha) { throw "SHA256 mismatch (expected $sha, got $h). Nothing was installed." }
            $State.Stage = 'Extracting'
            New-Item -ItemType Directory -Force -Path $dest | Out-Null
            Expand-Archive -LiteralPath $zip -DestinationPath $dest -Force
            if (-not (Test-Path -LiteralPath (Join-Path $dest 'python.exe'))) { throw 'python.exe missing after extraction.' }
            'OK'
        } finally { Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue }
    } -Variables @{ url = $Url; sha = $Sha; dest = $Dest }
}

function Read-QraHostSettings([string]$Path) {
    try {
        $s = [IO.File]::ReadAllText($Path) | ConvertFrom-Json -ErrorAction Stop
        if ($s.version -eq 1 -and $s.save_reports -is [bool] -and $s.protected_client -is [bool]) {
            return @{save_reports=$s.save_reports; protected_client=$s.protected_client}
        }
    } catch { $null = $_ }
    @{save_reports=$true; protected_client=$false}
}

# Version stays 1: older builds ignore reviewer_name, and a new version would reset their options.
function Write-QraHostSettings([string]$Path, [bool]$SaveReports, [bool]$ProtectedClient, [string]$ReviewerName) {
    $name = if ($PSBoundParameters.ContainsKey('ReviewerName')) { ConvertTo-QraReviewerName $ReviewerName } else { Read-QraReviewerName $Path }
    $values = @{version=1;save_reports=$SaveReports;protected_client=$ProtectedClient}
    if ($name) { $values.reviewer_name = $name }
    Write-QraTextFile $Path ($values | ConvertTo-Json)
}

# UTF-8 without BOM, written beside the file and then moved over it.
function Write-QraTextFile([string]$Path, [string]$Text) {
    [void][IO.Directory]::CreateDirectory((Split-Path $Path))
    $tmp = $Path + '.' + [guid]::NewGuid().ToString('N')
    try {
        [IO.File]::WriteAllText($tmp,$Text)
        if ([IO.File]::Exists($Path)) { [IO.File]::Replace($tmp,$Path,[NullString]::Value) }
        else { [IO.File]::Move($tmp,$Path) }
    } finally { if ([IO.File]::Exists($tmp)) { [IO.File]::Delete($tmp) } }
}

# ================================================================= organization domains
function Get-QraOrgConfigTemplate {
    @'
{
  "_help": "Edit the lists below, save, and close Notepad. Used to detect look-alike domains, executive impersonation and external SharePoint tenants. Read-only inside the Sandbox.",
  "org_domains": ["example.com"],
  "m365_tenant_names": ["example"],
  "vip_display_names": ["First Last (CEO)", "First Last (CFO)"],
  "trusted_partner_domains": []
}
'@
}

# The A-label form of one domain, or nothing. The pattern is the one Get-QraConfiguredDomain reads back.
function ConvertTo-QraDomainName([string]$Name) {
    $text = $Name.Trim().TrimEnd('.')
    if ($text.StartsWith('*.')) { $text = $text.Substring(2) }
    if (-not $text) { return }
    if ($text -cmatch '[^\x00-\x7F]') {
        try {
            $idn = New-Object System.Globalization.IdnMapping
            $labels = @(foreach ($label in $text.ToLowerInvariant().Split('.')) {
                $ascii = if ($label -cmatch '[^\x00-\x7F]') { $idn.GetAscii($label) } else { $label }
                # Sharp s, final sigma and joiners differ between 5.1 and 7: accept only a form that converts back unchanged.
                if ($label -cmatch '[\u00DF\u1E9E\u03C2\u200C\u200D]' -and
                    -not ($ascii.StartsWith('xn--') -and [string]::Equals($idn.GetUnicode($ascii), $label, [StringComparison]::Ordinal))) { return }
                $ascii
            })
            if ($labels.Count -ne $text.Split('.').Count) { return }
            $text = $labels -join '.'
        } catch { return }
    }
    $text = $text.ToLowerInvariant()
    if ($text.Length -le 253 -and $text -cmatch '^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z') { $text }
}

# organization.json as it is now: its state, a stamp of its bytes and the saved entries.
function Get-QraOrgFile([string]$Path) {
    $file = @{ State = 'Missing'; Stamp = ''; Saved = @(); Settings = $null }
    if (-not (Test-Path -LiteralPath $Path)) { return $file }
    try {
        $json = [IO.File]::ReadAllText($Path)
        $file.Stamp = [Convert]::ToBase64String([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($json)))
        if (-not $json.TrimStart().StartsWith('{')) { throw 'Not an object.' }
        $file.Settings = $json | ConvertFrom-Json -ErrorAction Stop
        if ($file.Settings -isnot [pscustomobject]) { throw 'Not an object.' }
        $file.Saved = @($file.Settings.org_domains | Where-Object { $_ -is [string] -and $_.Trim() })
        $file.State = 'Ok'
    } catch { $file.State = 'Invalid' }
    $file
}

function ConvertTo-QraDomainRow([string]$Domain, [bool]$Valid, [string]$Note) {
    [pscustomobject]@{ Domain = $Domain; Valid = $Valid; Checked = $Valid; Note = $Note }
}

# The checkbox list: what Microsoft 365 returned, then saved domains it did not return.
function Get-QraDomainPlan($Returned, [string[]]$Saved) {
    $rows = New-Object System.Collections.Generic.List[object]
    $seen = @{ 'example.com' = $true }
    $invalid = ''
    foreach ($item in @($Returned | Where-Object { $_ })) {
        $name = ConvertTo-QraDomainName ([string]$item.DomainName)
        if (-not $name) {
            if (-not $invalid) { $invalid = [string]$item.DomainName }
            $rows.Add((ConvertTo-QraDomainRow ([string]$item.DomainName) $false ''))
        } elseif (-not $seen.ContainsKey($name)) {
            $seen[$name] = $true
            $rows.Add((ConvertTo-QraDomainRow $name $true $(if ([string]$item.DomainType -eq 'ExternalRelay') { 'external relay' } else { '' })))
        }
    }
    if ($rows.Count) {
        foreach ($entry in @($Saved | Where-Object { $_ })) {
            $name = ConvertTo-QraDomainName $entry
            $key = if ($name) { $name } else { $entry }
            if ($seen.ContainsKey($key)) { continue }
            $seen[$key] = $true
            $rows.Add((ConvertTo-QraDomainRow $key ([bool]$name) $(if ($name) { 'saved earlier' } else { 'saved, not valid' })))
        }
    }
    [pscustomobject]@{ Rows = $rows.ToArray(); Invalid = $invalid }
}

# What saving the checked domains would change.
function Get-QraDomainEffect($Rows, [string[]]$Saved, [string[]]$Checked) {
    $old = @($Saved | ForEach-Object { $name = ConvertTo-QraDomainName $_; if ($name) { $name } else { $_ } } | Where-Object { $_ -ne 'example.com' } | Select-Object -Unique)
    $new = @($Checked | Where-Object { $_ })
    $adds = @($new | Where-Object { $old -notcontains $_ }).Count
    $removes = @($old | Where-Object { $new -notcontains $_ }).Count
    $returned = @($Rows | Where-Object { $_.Note -notlike 'saved*' } | ForEach-Object { $_.Domain })
    [pscustomobject]@{
        Domains   = $new
        Line      = "Adds $adds, removes $removes."
        Differs   = [bool]($old.Count -and -not @($old | Where-Object { $returned -contains $_ }).Count)
        Unchecked = [bool]@($Rows | Where-Object { $_.Valid -and $new -notcontains $_.Domain }).Count
    }
}

# Replaces org_domains only. Returns Saved, Changed (the file is not the one the list was built from) or Invalid.
function Save-QraOrgDomain([string]$Path, [string[]]$Domains, [string]$Stamp) {
    if (-not @($Domains).Count) { throw 'An empty domain list is never saved.' }
    $file = Get-QraOrgFile $Path
    if ($file.State -eq 'Invalid') { return 'Invalid' }
    if (-not [string]::Equals($file.Stamp, $Stamp, [StringComparison]::Ordinal)) { return 'Changed' }
    $settings = if ($file.State -eq 'Ok') { $file.Settings } else { Get-QraOrgConfigTemplate | ConvertFrom-Json }
    $settings | Add-Member -NotePropertyName org_domains -NotePropertyValue ([string[]]$Domains) -Force
    Write-QraTextFile $Path (ConvertTo-Json -InputObject $settings -Depth 50)
    'Saved'
}
