# Builds dist\QuarantineReviewAssistant-<version>.zip from src\SecurityReview and writes its SHA256.
# The ZIP contains the runtime files and distribution notices under a top-level "SecurityReview" folder.
# Works in Windows PowerShell 5.1 and PowerShell 7. Entry names always use "/" and timestamps are fixed,
# so the same sources give the same ZIP when built with the same PowerShell version.
[CmdletBinding()]
param(
    [string]$OutDir = (Join-Path (Split-Path -Parent $PSScriptRoot) 'dist'),
    [switch]$TestBuild
)
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($OutDir) -or $OutDir.Trim() -match '^(?i)(?:\$?true|\$?false)\z' -or $OutDir -match '[\x00-\x1F"<>|*?]') {
    throw "Invalid -OutDir path: '$OutDir'. Pass a folder path, not a boolean."
}
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$repo = Split-Path -Parent $PSScriptRoot
$src = Join-Path $repo 'src\SecurityReview'

# The release allow-list: nothing else is ever packed (no reports, profiles, tools, samples or caches).
$runtimeFiles = @(
    'Start-Here.cmd', 'Start-Review.cmd', 'README.md',
    'app\Launcher.ps1', 'app\HostSetup.ps1', 'app\QuarantineReview.ps1', 'app\Enable-Sandbox.ps1', 'app\QraUi.ps1', 'app\ReleaseRequests.ps1', 'app\PowerShellEngine.ps1', 'app\InboxState.ps1', 'app\InboxWindow.ps1', 'app\InboxHeaderView.ps1', 'app\InboxBlockView.ps1', 'app\BlockList.ps1', 'app\SandboxQueue.ps1', 'app\InboxSandbox.ps1', 'app\InboxDownload.ps1', 'app\InboxDomainsView.ps1', 'app\InboxBar.ps1',
    'app\inspect_eml.py', 'app\attachment_explain.py', 'app\header_analysis.py', 'app\HeaderAnalysis.ps1', 'app\assets\splash.jpg',
    'Incoming\PLACE_ZIP_HERE.txt'
)
$placeholder = 'Incoming\PLACE_ZIP_HERE.txt'
$placeholderText = "Save Defender quarantine downloads (Quarantined Messages.zip) here.`r`nDo NOT open or extract them on this PC. Delete them after you have decided.`r`n"
$releaseFiles = [ordered]@{}
foreach ($rel in $runtimeFiles) { $releaseFiles[$rel] = Join-Path $src $rel }
foreach ($rel in 'LICENSE', 'THIRD_PARTY_NOTICES.md') { $releaseFiles[$rel] = Join-Path $repo $rel }

$version = $null
foreach ($line in Get-Content -LiteralPath (Join-Path $src 'app\Launcher.ps1') -Encoding UTF8) {
    if ($line -match "^\`$AppVersion\s*=\s*'([^']+)'") { $version = $Matches[1]; break }
}
if (-not $version) { throw 'Could not read $AppVersion from Launcher.ps1.' }

# Line endings and BOMs are part of the contract (Windows PowerShell 5.1 needs the BOM for non-ASCII text).
foreach ($rel in $releaseFiles.Keys) {
    if ($rel -eq $placeholder) { continue }
    $path = $releaseFiles[$rel]
    if (-not (Test-Path -LiteralPath $path)) { throw "Missing release file: $rel" }
    $bytes = [System.IO.File]::ReadAllBytes($path)
    $text = [System.Text.Encoding]::UTF8.GetString($bytes)
    $hasLf = $text -match "(?<!`r)`n"
    $hasCrlf = $text.Contains("`r`n")
    if ($rel -match '\.(cmd|ps1)$' -and ($hasLf -or -not $hasCrlf)) { throw "$rel must use CRLF line endings." }
    if (($rel -eq 'LICENSE' -or $rel -match '\.(py|md)$') -and $hasCrlf) { throw "$rel must use LF line endings." }
    if ($rel -match '\.ps1$') {
        $bom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
        if (-not $bom) { throw "$rel lost its UTF-8 BOM." }
    }
}

# Only explicit temporary markers prevent a production build.
if (-not $TestBuild) {
    $tempHits = New-Object System.Collections.Generic.List[string]
    foreach ($rel in $runtimeFiles | Where-Object { $_ -match '\.ps1$' }) {
        $content = [System.IO.File]::ReadAllText((Join-Path $src $rel), [System.Text.Encoding]::UTF8)
        if ($content -match '(?m)^# QRA-TEMP: [^\r\n]+') { $tempHits.Add($rel) }
    }
    if ($tempHits.Count -gt 0) {
        throw ("Release build blocked: temporary scaffolding remains (" + ($tempHits -join ', ') + "). Pass -TestBuild for a test-marked ZIP.")
    }
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$zipName = if ($TestBuild) { "QuarantineReviewAssistant-$version-test.zip" } else { "QuarantineReviewAssistant-$version.zip" }
$zipPath = Join-Path $OutDir $zipName
if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }

$stamp = New-Object System.DateTimeOffset(2026, 1, 1, 0, 0, 0, [TimeSpan]::Zero)
$fs = [System.IO.File]::Open($zipPath, [System.IO.FileMode]::CreateNew)
try {
    $zip = New-Object System.IO.Compression.ZipArchive($fs, [System.IO.Compression.ZipArchiveMode]::Create, $false)
    try {
        foreach ($rel in $releaseFiles.Keys) {
            $entry = $zip.CreateEntry('SecurityReview/' + ($rel -replace '\\', '/'), [System.IO.Compression.CompressionLevel]::Optimal)
            $entry.LastWriteTime = $stamp
            if ($rel -eq $placeholder) {
                $out = $entry.Open()
                try {
                    $data = [Text.Encoding]::UTF8.GetBytes($placeholderText)
                    $out.Write($data, 0, $data.Length)
                } finally { $out.Dispose() }
                continue
            }
            $in = [System.IO.File]::OpenRead($releaseFiles[$rel])
            $out = $entry.Open()
            try { $in.CopyTo($out) } finally { $out.Dispose(); $in.Dispose() }
        }
    }
    finally { $zip.Dispose() }
}
finally { $fs.Dispose() }

$hash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
$shaPath = $zipPath + '.sha256'
[System.IO.File]::WriteAllText($shaPath, "$hash  $(Split-Path -Leaf $zipPath)`n", (New-Object System.Text.UTF8Encoding($false)))

[pscustomobject]@{ Version = $version; Zip = $zipPath; Sha256 = $hash; Files = $releaseFiles.Count }
