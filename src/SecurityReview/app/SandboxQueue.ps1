# The host writes the queue. Only the Sandbox writes progress, through the existing Reports mapping.
function Read-QraQueueArray([string]$Path) {
    try {
        $file = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return }
        $share = [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete
        $stream = [IO.File]::Open($file.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, $share)
        try {
            $length = $stream.Length
            if ($length -gt 64KB) { return }
            $bytes = [byte[]]::new([int]$length)
            $offset = 0
            while ($offset -lt $bytes.Length) {
                $read = $stream.Read($bytes, $offset, $bytes.Length - $offset)
                if ($read -eq 0) { return }
                $offset += $read
            }
            if ($stream.ReadByte() -ne -1) { return }
        } finally { $stream.Dispose() }
        $json = [Text.UTF8Encoding]::new($false, $true).GetString($bytes).Trim()
        if ($json -notmatch '\A\[' -or $json -notmatch '\]\z') { return }
        $doc = ConvertFrom-Json -InputObject ('{"items":' + $json + '}') -ErrorAction Stop
        if (@($doc.PSObject.Properties).Count -eq 1 -and $doc.items -is [array]) { $doc }
    } catch { return }
}

function Test-QraQueueName($Name) {
    $Name -is [string] -and $Name.Length -le 255 -and
        $Name -match '\.(zip|eml)\z' -and $Name -notmatch '[\\/:*?"<>|\x00-\x1F]' -and
        $Name -notmatch '\A(?:CON|PRN|AUX|NUL|COM[0-9\u00b9\u00b2\u00b3]|LPT[0-9\u00b9\u00b2\u00b3])\s*\.'
}

function Read-QraQueue([string]$Path) {
    $invalid = [pscustomobject]@{ Valid = $false; Items = @() }
    $array = Read-QraQueueArray $Path
    if (-not $array) { return $invalid }
    $names = @{}
    foreach ($entry in $array.Items) {
        if ($entry -isnot [pscustomobject] -or @($entry.PSObject.Properties).Count -ne 2 -or
            -not (Test-QraQueueName $entry.file_name) -or $entry.sha256 -isnot [string] -or
            $entry.sha256 -notmatch '\A[0-9a-f]{64}\z' -or $names.ContainsKey($entry.file_name)) { return $invalid }
        $names[$entry.file_name] = $true
    }
    [pscustomobject]@{ Valid = $true; Items = $array.Items }
}

function Read-QraQueueStatus([string]$Path, [string[]]$KnownHashes) {
    $known = @{}
    foreach ($hash in $KnownHashes) { $known[$hash] = $true }
    $status = @{}
    if ($known.Count -eq 0) { return $status }
    $array = Read-QraQueueArray $Path
    foreach ($entry in $array.Items) {
        if ($entry -is [pscustomobject] -and @($entry.PSObject.Properties).Count -eq 2 -and
            $entry.sha256 -is [string] -and $known.ContainsKey($entry.sha256) -and
            $entry.status -is [string] -and $entry.status -cin 'Analyzing', 'Waiting', 'Ready') {
            $status[$entry.sha256] = $entry.status
        }
    }
    $status
}

function Write-QraQueueFile([string]$Path, [object[]]$Items) {
    $json = ConvertTo-Json -InputObject @($Items) -Depth 3 -Compress
    $encoding = [Text.UTF8Encoding]::new($false)
    if ($encoding.GetByteCount($json) -gt 64KB) { throw 'Too many files in the Sandbox queue.' }
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Path))
    $temp = $Path + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    try {
        [IO.File]::WriteAllText($temp, $json, $encoding)
        if ([IO.File]::Exists($Path)) { [IO.File]::Replace($temp, $Path, [NullString]::Value) }
        else { [IO.File]::Move($temp, $Path) }
    } finally { [IO.File]::Delete($temp) }
}

function Get-QraQueueFile([string]$Incoming, $Entry) {
    if (-not (Test-QraQueueName $Entry.file_name)) { return }
    try {
        $dir = Get-Item -LiteralPath $Incoming -Force -ErrorAction Stop
        if (-not $dir.PSIsContainer -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return }
        $file = Get-Item -LiteralPath (Join-Path $dir.FullName $Entry.file_name) -Force -ErrorAction Stop
        if (-not $file.PSIsContainer -and -not ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) { $file }
    } catch { return }
}

function Get-QraVerifiedQueueFile([string]$Incoming, $Entry) {
    $file = Get-QraQueueFile $Incoming $Entry
    if (-not $file) { return }
    try {
        if ((Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256 -ErrorAction Stop).Hash -eq $Entry.sha256) { $file }
    } catch { return }
}
