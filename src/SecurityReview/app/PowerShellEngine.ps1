# Quarantine Review Assistant - shared PowerShell engine selection.
# Keeps engine choice (PowerShell 7.6+ preferred, Windows PowerShell 5.1 fallback, Store/MSIX detection,
# and the harmless QRA_USE_PS51=1 override) in one place for the launcher, review window, Sandbox profile,
# Sandbox setup, and ExchangeOnlineManagement module install.
# Windows PowerShell 5.1 compatible. ASCII only.

$script:QraMinPowerShell7Version = [version]'7.6.0'

<#
.SYNOPSIS
Tests whether the one-session QRA_USE_PS51 override forces built-in Windows PowerShell 5.1.
.DESCRIPTION
Accepts only "1" or "true" (case-insensitive) so the variable can never redirect execution to an arbitrary binary.
#>
function Test-QraUseWindowsPowerShellOverride {
    param([AllowNull()][string]$Value = $env:QRA_USE_PS51)
    if ($null -eq $Value) { return $false }
    $v = $Value.Trim()
    return ($v -eq '1' -or $v.Equals('true', [StringComparison]::OrdinalIgnoreCase))
}

<#
.SYNOPSIS
Returns true when a PowerShell executable path belongs to a Microsoft Store (MSIX) install.
.DESCRIPTION
WindowsApps aliases and packages cannot be mapped into Windows Sandbox as a host folder.
#>
function Test-QraStorePowerShellPath {
    param([AllowNull()][string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    return ($Path -match '(?i)\\WindowsApps\\')
}

<#
.SYNOPSIS
Extracts the major.minor.build version from a PowerShell version or FileVersionInfo string.
.DESCRIPTION
FileVersionInfo.ProductVersion includes a commit SHA suffix and FileVersion has a fourth component; comparing
major.minor.build keeps the 7.6.0 minimum check consistent across both sources.
#>
function ConvertTo-QraPowerShellVersion {
    param([AllowNull()][string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    if ($Text -match '(?<!\d)(\d+)\.(\d+)\.(\d+)') {
        try { return [version]('{0}.{1}.{2}' -f $Matches[1], $Matches[2], $Matches[3]) } catch { return $null }
    }
    if ($Text -match '(?<!\d)(\d+)\.(\d+)') {
        try { return [version]('{0}.{1}.0' -f $Matches[1], $Matches[2]) } catch { return $null }
    }
    return $null
}

<#
.SYNOPSIS
Gets the path of the built-in Windows PowerShell 5.1 executable.
.DESCRIPTION
Uses the fixed System32 location so PATH tampering cannot substitute another executable.
#>
function Get-QraWindowsPowerShellExe {
    Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
}

<#
.SYNOPSIS
Reads the version of a candidate pwsh.exe without spawning a child process when possible.
.DESCRIPTION
Uses $PSVersionTable when inspecting the active process, FileVersionInfo for MSI binaries, and AppX metadata
for zero-byte WindowsApps AppExecAliases.
#>
function Get-QraPwshFileVersion {
    param([Parameter(Mandatory = $true)][string]$ExePath)
    $currentExe = ''
    try { $currentExe = (Get-Process -Id $PID).Path } catch { $null = $_ }
    if ($currentExe -and $currentExe.Equals($ExePath, [StringComparison]::OrdinalIgnoreCase) -and $PSVersionTable.PSVersion.Major -ge 6) {
        return (ConvertTo-QraPowerShellVersion ([string]$PSVersionTable.PSVersion))
    }
    try {
        $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($ExePath)
        $v = ConvertTo-QraPowerShellVersion $vi.ProductVersion
        if ($v) { return $v }
        $v = ConvertTo-QraPowerShellVersion $vi.FileVersion
        if ($v) { return $v }
    } catch { $null = $_ } # alias or unreadable binary falls through to AppX lookup
    if (Test-QraStorePowerShellPath $ExePath) {
        try {
            $pkg = Get-AppxPackage -Name 'Microsoft.PowerShell' -ErrorAction SilentlyContinue | Sort-Object { [version]$_.Version } -Descending | Select-Object -First 1
            if ($pkg) { return (ConvertTo-QraPowerShellVersion ([string]$pkg.Version)) }
        } catch { $null = $_ } # AppX cmdlet may be unavailable on stripped environments
    }
    return $null
}

<#
.SYNOPSIS
Discovers installed PowerShell 7 candidates on this machine.
.DESCRIPTION
Checks only fixed install locations (the standard MSI folder and the per-user Microsoft Store alias) so a
pwsh.exe placed in the tool folder or in a writable PATH directory is never selected.
#>
function Get-QraInstalledPowerShell7Candidates {
    $seen = @{}
    $candidates = New-Object System.Collections.Generic.List[object]
    $paths = New-Object System.Collections.Generic.List[string]
    if ($env:ProgramFiles) { $paths.Add((Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe')) }
    if ($env:LOCALAPPDATA) { $paths.Add((Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\pwsh.exe')) }
    foreach ($p in $paths) {
        if ([string]::IsNullOrWhiteSpace($p)) { continue }
        $key = $p.ToLowerInvariant()
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        if (-not (Test-Path -LiteralPath $p)) { continue }
        $ver = Get-QraPwshFileVersion -ExePath $p
        if (-not $ver -or $ver.Major -lt 7) { continue }
        $kind = if (Test-QraStorePowerShellPath $p) { 'Store' } else { 'MSI' }
        $candidates.Add([pscustomobject]@{ Path = $p; Version = $ver; InstallKind = $kind })
    }
    # If AppX reports Microsoft.PowerShell even when the alias path was missing, still surface it as Store.
    if (-not @($candidates | Where-Object { $_.InstallKind -eq 'Store' }).Count) {
        try {
            $pkg = Get-AppxPackage -Name 'Microsoft.PowerShell' -ErrorAction SilentlyContinue | Sort-Object { [version]$_.Version } -Descending | Select-Object -First 1
            if ($pkg -and $pkg.InstallLocation) {
                $ver = ConvertTo-QraPowerShellVersion ([string]$pkg.Version)
                $alias = Join-Path $pkg.InstallLocation 'pwsh.exe'
                if ($ver -and $ver.Major -ge 7) {
                    $candidates.Add([pscustomobject]@{ Path = $alias; Version = $ver; InstallKind = 'Store' })
                }
            }
        } catch { $null = $_ } # AppX lookup is best effort
    }
    return $candidates.ToArray()
}

<#
.SYNOPSIS
Selects the PowerShell engine for the host and for Windows Sandbox under one shared rule.
.DESCRIPTION
Uses PowerShell 7.6 or later when available (preferring MSI over Store so the host folder can be mapped
read-only into Windows Sandbox). Treats PowerShell 7 older than 7.6 as not installed and falls back to
Windows PowerShell 5.1. QRA_USE_PS51=1 or true forces built-in Windows PowerShell 5.1 only.
#>
function Get-QraPowerShellEngine {
    param(
        $Candidates = $null,
        $WindowsPowerShellAvailable = $null,
        [AllowNull()][string]$OverrideValue = $env:QRA_USE_PS51
    )
    $winPsExe = Get-QraWindowsPowerShellExe
    $hasWinPs = if ($null -eq $WindowsPowerShellAvailable) { Test-Path -LiteralPath $winPsExe } else { [bool]$WindowsPowerShellAvailable }
    $forced = Test-QraUseWindowsPowerShellOverride -Value $OverrideValue

    if ($forced) {
        if (-not $hasWinPs) {
            return [pscustomobject]@{
                Supported                     = $false
                Engine                        = 'WindowsPowerShell'
                HostExe                       = ''
                Version                       = ''
                InstallKind                   = 'BuiltIn'
                SandboxEngine                 = 'WindowsPowerShell'
                SandboxExe                    = 'powershell.exe'
                SandboxPwshHostDir            = $null
                StoreDetected                 = $false
                ForcedWindowsPowerShell       = $true
                IgnoredOlderPowerShell7Version = ''
                ErrorMessage                  = 'QRA_USE_PS51 is set, but Windows PowerShell 5.1 is not installed on this PC. Clear QRA_USE_PS51 to use PowerShell 7.6 or later.'
            }
        }
        return [pscustomobject]@{
            Supported                     = $true
            Engine                        = 'WindowsPowerShell'
            HostExe                       = $winPsExe
            Version                       = '5.1'
            InstallKind                   = 'BuiltIn'
            SandboxEngine                 = 'WindowsPowerShell'
            SandboxExe                    = 'powershell.exe'
            SandboxPwshHostDir            = $null
            StoreDetected                 = $false
            ForcedWindowsPowerShell       = $true
            IgnoredOlderPowerShell7Version = ''
            ErrorMessage                  = ''
        }
    }

    $list = if ($null -eq $Candidates) { @(Get-QraInstalledPowerShell7Candidates) } else { @($Candidates | Where-Object { $_ }) }
    $min = if ($script:QraMinPowerShell7Version) { $script:QraMinPowerShell7Version } else { [version]'7.6.0' }
    $older = @($list | Where-Object { $_.Version -and $_.Version.Major -eq 7 -and $_.Version -lt $min } | Sort-Object Version -Descending)
    $olderVer = if ($older.Count -gt 0) { [string]$older[0].Version } else { '' }
    $supportedMsi = @($list | Where-Object { $_.InstallKind -eq 'MSI' -and $_.Version -and $_.Version -ge $min } | Sort-Object Version -Descending)
    $supportedStore = @($list | Where-Object { $_.InstallKind -eq 'Store' -and $_.Version -and $_.Version -ge $min } | Sort-Object Version -Descending)

    if ($supportedMsi.Count -gt 0) {
        $best = $supportedMsi[0]
        return [pscustomobject]@{
            Supported                     = $true
            Engine                        = 'PowerShell7'
            HostExe                       = [string]$best.Path
            Version                       = [string]$best.Version
            InstallKind                   = 'MSI'
            SandboxEngine                 = 'PowerShell7'
            SandboxExe                    = 'C:\Pwsh\pwsh.exe'
            SandboxPwshHostDir            = (Split-Path -Parent ([string]$best.Path))
            StoreDetected                 = $false
            ForcedWindowsPowerShell       = $false
            IgnoredOlderPowerShell7Version = ''
            ErrorMessage                  = ''
        }
    }

    if ($supportedStore.Count -gt 0) {
        $best = $supportedStore[0]
        return [pscustomobject]@{
            Supported                     = $true
            Engine                        = 'PowerShell7'
            HostExe                       = [string]$best.Path
            Version                       = [string]$best.Version
            InstallKind                   = 'Store'
            SandboxEngine                 = 'WindowsPowerShell'
            SandboxExe                    = 'powershell.exe'
            SandboxPwshHostDir            = $null
            StoreDetected                 = $true
            ForcedWindowsPowerShell       = $false
            IgnoredOlderPowerShell7Version = ''
            ErrorMessage                  = ''
        }
    }

    if ($hasWinPs) {
        return [pscustomobject]@{
            Supported                     = $true
            Engine                        = 'WindowsPowerShell'
            HostExe                       = $winPsExe
            Version                       = '5.1'
            InstallKind                   = 'BuiltIn'
            SandboxEngine                 = 'WindowsPowerShell'
            SandboxExe                    = 'powershell.exe'
            SandboxPwshHostDir            = $null
            StoreDetected                 = $false
            ForcedWindowsPowerShell       = $false
            IgnoredOlderPowerShell7Version = $olderVer
            ErrorMessage                  = ''
        }
    }

    $msg = if ($olderVer) {
        "PowerShell $olderVer is too old (minimum is 7.6) and Windows PowerShell 5.1 is not installed. Install PowerShell 7.6 or later from the MSI."
    } else {
        'No supported PowerShell engine was found. Install PowerShell 7.6 or later from the MSI.'
    }
    return [pscustomobject]@{
        Supported                     = $false
        Engine                        = 'None'
        HostExe                       = ''
        Version                       = ''
        InstallKind                   = 'None'
        SandboxEngine                 = 'None'
        SandboxExe                    = ''
        SandboxPwshHostDir            = $null
        StoreDetected                 = $false
        ForcedWindowsPowerShell       = $false
        IgnoredOlderPowerShell7Version = $olderVer
        ErrorMessage                  = $msg
    }
}

<#
.SYNOPSIS
Decides whether the currently running script should continue, relaunch once, or fail without looping.
.DESCRIPTION
Separating the decision from process creation lets tests verify older-7 hand-off, 5.1-removed failures,
QRA_USE_PS51 overrides, and loop prevention deterministically.
#>
function Get-QraEngineHandoffDecision {
    param(
        [Parameter(Mandatory = $true)]$Engine,
        [int]$CurrentMajor = $PSVersionTable.PSVersion.Major,
        [version]$CurrentVersion = (ConvertTo-QraPowerShellVersion ([string]$PSVersionTable.PSVersion)),
        [bool]$AlreadyHandedOff = ($env:QRA_ENGINE_HANDOFF -eq '1')
    )
    if (-not $Engine.Supported) {
        return [pscustomobject]@{ Action = 'Fail'; TargetExe = ''; Message = [string]$Engine.ErrorMessage }
    }
    $min = if ($script:QraMinPowerShell7Version) { $script:QraMinPowerShell7Version } else { [version]'7.6.0' }
    $onCorrectEngine = (
        ($Engine.Engine -eq 'WindowsPowerShell' -and $CurrentMajor -eq 5) -or
        ($Engine.Engine -eq 'PowerShell7' -and $CurrentMajor -ge 7 -and $CurrentVersion -and $CurrentVersion -ge $min)
    )
    if ($onCorrectEngine) {
        return [pscustomobject]@{ Action = 'Continue'; TargetExe = ''; Message = '' }
    }
    if ($AlreadyHandedOff) {
        return [pscustomobject]@{
            Action    = 'Fail'
            TargetExe = ''
            Message   = "Could not switch to the required PowerShell engine ($($Engine.Engine)). Close this window and start from Start-Here.cmd."
        }
    }
    return [pscustomobject]@{ Action = 'Relaunch'; TargetExe = [string]$Engine.HostExe; Message = '' }
}

<#
.SYNOPSIS
Applies the engine hand-off decision before any window, mutex, or splash is created.
.DESCRIPTION
Sets QRA_ENGINE_HANDOFF=1 in the child process environment only so a relaunch can happen at most once.
#>
function Invoke-QraEngineHandoff {
    param(
        [Parameter(Mandatory = $true)][string]$ScriptPath,
        [string[]]$ScriptArgs = @(),
        [switch]$NoDialog
    )
    $engine = Get-QraPowerShellEngine
    $decision = Get-QraEngineHandoffDecision -Engine $engine
    if ($decision.Action -eq 'Continue') {
        return [pscustomobject]@{ Continue = $true; ExitCode = 0; Decision = $decision }
    }
    if ($decision.Action -eq 'Relaunch') {
        $argParts = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $ScriptPath + '"'))
        foreach ($a in @($ScriptArgs)) { if ($a) { $argParts += $a } }
        $prevHandoff = $env:QRA_ENGINE_HANDOFF
        try {
            $env:QRA_ENGINE_HANDOFF = '1'
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = $decision.TargetExe
            $psi.Arguments = ($argParts -join ' ')
            $psi.UseShellExecute = $true
            $psi.WindowStyle = [System.Diagnostics.ProcessWindowStyle]::Minimized
            [void][System.Diagnostics.Process]::Start($psi)
        } finally {
            if ($null -eq $prevHandoff) { Remove-Item Env:QRA_ENGINE_HANDOFF -ErrorAction SilentlyContinue }
            else { $env:QRA_ENGINE_HANDOFF = $prevHandoff }
        }
        return [pscustomobject]@{ Continue = $false; ExitCode = 0; Decision = $decision }
    }
    [Console]::Error.WriteLine($decision.Message)
    if (-not $NoDialog) {
        try {
            Add-Type -AssemblyName System.Windows.Forms
            [System.Windows.Forms.MessageBox]::Show($decision.Message, 'Quarantine Review Assistant', 'OK', 'Error') | Out-Null
        } catch { $null = $_ } # stderr already carries the message if WinForms is unavailable
    }
    return [pscustomobject]@{ Continue = $false; ExitCode = 1; Decision = $decision }
}
