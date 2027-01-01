# Message header analysis on the host. Pure: header text in, values out. No window, no tenant call, no network.
# app/header_analysis.py does the same in the Sandbox. Both are tested on tests/vectors/headers: change them together.
# Structure is read before RFC 2047 decoding, and only the topmost authentication and antispam headers count.
# The header text is attacker-controlled: nothing here executes, resolves or renders it. Windows PowerShell 5.1 and PowerShell 7. ASCII only.

$script:HaMaxChars = 256KB
$script:HaMaxFields = 1000
$script:HaMaxHops = 100
$script:HaDomain = '^(?:[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?\z'
$script:HaAddress = '^(?:"(?:\\.|[^"\\])*"|[^\s<>"(),;:\\@\[\]]+)@[^\s<>"(),;:\\@\[\]]+\z'
$script:HaQuoted = '"(?:\\.|[^"\\])*"'
$script:HaQuotedHere = [regex]'\G"(?:\\.|[^"\\])*"'
$script:HaWord = '=\?([^?\s]+)\?([bBqQ])\?([^?\s]*)\?='
$script:HaCharsets = @('utf-8', 'us-ascii', 'iso-8859-1', 'iso-8859-6', 'iso-8859-15') + @(0..8 | ForEach-Object { "windows-125$_" })
$script:HaHidden = '[\x00-\x08\x0A-\x1F\x7F-\x9F\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]'
$script:HaReceivedIp = '\[(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]{6,})\]'
$script:HaMonths = @('jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec')
$script:HaDate = '(?i)^\s*(?:(?:mon|tue|wed|thu|fri|sat|sun),\s*)?(\d{1,2})\s+(' + ($script:HaMonths -join '|') + ')\s+(\d{4})\s+(\d{2}):(\d{2})(?::(\d{2}))?\s+(?:([+-])(\d{2})(\d{2})|GMT|UTC|UT)(?![\w+-])'
$script:HaForefrontKeys = @('CIP', 'CTRY', 'LANG', 'SCL', 'SRV', 'IPV', 'SFV', 'PTR', 'CAT', 'SFTY', 'DIR', 'H', 'ARC')
$script:HaMalware = @('MALW', 'AMP', 'SAP')
$script:HaPhish = @('HPHSH', 'HPHISH', 'PHSH', 'SPOOF', 'DIMP', 'UIMP', 'GIMP', 'BIMP', 'INTOS')
$script:HaSpam = @('SPM', 'HSPM', 'OSPM')
$script:HaProblemFlags = @('DMARC_FAIL', 'COMPAUTH_FAIL', 'MS_MALWARE', 'MS_PHISH', 'DISPLAY_SPOOF')
$script:HaCompauthReasons = @{
    '000' = 'fail: explicit authentication failed (000)'
    '001' = 'fail: implicit authentication failed (001)'
    '002' = 'fail: spoofed sender prohibited by organization policy (002)'
    '010' = 'fail: DMARC failed for an accepted domain in your organization (010)'
    '100' = 'pass: SPF or DKIM passed with aligned domains (100)'
    '101' = 'pass: DKIM signed by the From domain (101)'
    '102' = 'pass: MAIL FROM and From aligned and SPF passed (102)'
    '103' = 'pass: From domain aligns with source IP PTR record (103)'
    '104' = 'pass: source IP PTR record aligns with From domain (104)'
    '108' = 'pass: DKIM broken by legitimate earlier hops (108)'
    '109' = 'pass: no DMARC record, but message would pass (109)'
    '111' = 'pass: DMARC error, but SPF or DKIM aligns with From domain (111)'
    '112' = 'pass: DMARC DNS lookup timed out (112)'
    '115' = 'pass: sent from a Microsoft 365 organization owning the From domain (115)'
    '116' = 'pass: From domain MX aligns with connecting IP PTR record (116)'
    '130' = 'pass: trusted ARC sealer overrode DMARC failure (130)'
    '201' = 'softpass: From domain PTR aligns with connecting IP PTR subnet (201)'
    '202' = 'softpass: From domain aligns with connecting IP PTR domain (202)'
    '501' = 'none: valid NDR with prior sender-recipient contact (501)'
    '502' = 'none: valid NDR for a message sent from your organization (502)'
    '601' = 'fail: intra-org spoofing of an accepted domain (601)'
    '701' = 'pass: organization has history of legitimate mail from this infrastructure (701)'
    '702' = 'pass: organization has history of legitimate mail from this infrastructure (702)'
    '703' = 'pass: organization has history of legitimate mail from this infrastructure (703)'
    '704' = 'pass: organization has history of legitimate mail from this infrastructure (704)'
    '905' = 'none: DMARC not enforced due to complex routing (905)'
}
$script:HaCompauthFamilies = @{
    '1' = 'pass: passed explicit or implicit authentication'
    '2' = 'softpass: soft-passed implicit authentication'
    '3' = 'none: not checked for composite authentication'
    '4' = 'none: bypassed composite authentication'
    '6' = 'fail: implicit authentication failed'
    '7' = 'pass: passed implicit authentication'
    '9' = 'none: bypassed composite authentication'
}

function Get-QraHaCompauthReason([string]$Code) {
    # Plain-language compauth reason from Microsoft Learn with the code in brackets.
    $clean = ([string]$Code).Trim()
    if (-not $clean) { return '' }
    if ($script:HaCompauthReasons.ContainsKey($clean)) { return $script:HaCompauthReasons[$clean] }
    if ($clean -match '^[0-9]{3}\z' -and $script:HaCompauthFamilies.ContainsKey($clean.Substring(0, 1))) {
        return "$($script:HaCompauthFamilies[$clean.Substring(0, 1)]) ($clean)"
    }
    "not documented ($clean)"
}

function Get-QraHaGateway {
    # Detect a gateway in front of Microsoft 365 without reading lower headers as auth evidence.
    param([string[]]$Results, [string[]]$OriginalResults, [bool]$SkipListed, [string]$Compauth, [string]$Reason)
    $source = ''; $hasLower = $false
    foreach ($raw in @($OriginalResults | Where-Object { $_ })) {
        $clean = ConvertTo-QraHaPlainText ([string]$raw)
        $first = $clean.Split(';')[0].Trim()
        if (-not $first) { continue }
        $hasLower = $true
        if (-not $first.Contains('=')) { $source = ($first -split '\s+')[0]; break }
    }
    if (-not $hasLower -and @($Results).Count -gt 1) {
        for ($i = 1; $i -lt @($Results).Count; $i++) {
            $clean = ConvertTo-QraHaPlainText ([string]$Results[$i])
            $first = $clean.Split(';')[0].Trim()
            if ($first -and -not $first.Contains('=') -and $clean -notmatch '(?i)(?<![^\s;])compauth\s*=') {
                $hasLower = $true; $source = ($first -split '\s+')[0]; break
            }
        }
    }
    $inFront = [bool]$Compauth -and -not $SkipListed -and ((Test-QraHaSame $Reason '905') -or $hasLower)
    [pscustomobject]@{ InFront = $inFront; Source = (ConvertTo-QraHaVisible $source) }
}

# ---------------------------------------------------------------- exact comparisons
# -eq and -contains compare by culture: PowerShell 7 then ignores zero-width and soft-hyphen characters, so a look-alike would
# equal an organization domain or a header key. Everything read from a header is compared code point by code point.
function Test-QraHaSame([string]$First, [string]$Second) { [string]::Equals($First, $Second, [StringComparison]::Ordinal) }
function Test-QraHaListed([object[]]$List, [string]$Value) { $List.Count -gt 0 -and [Array]::IndexOf($List, [object]$Value) -ge 0 }
# Only A-Z is folded: some non-ASCII letters (the Kelvin sign) would otherwise lower-case into ASCII ones.
function ConvertTo-QraHaLower([string]$Value) { [regex]::Replace($Value, '[A-Z]', [System.Text.RegularExpressions.MatchEvaluator] { param($m) $m.Value.ToLowerInvariant() }) }

# ---------------------------------------------------------------- domains
function Get-QraHaRegistrableDomain([string]$Domain) {
    # Rough registrable-domain guess (no public-suffix list offline).
    $d = (ConvertTo-QraHaLower $Domain).Trim('.')
    if ($d -match '^[\d.]+\z' -or $d.Contains(':')) { return $d }
    $parts = $d.Split('.')
    if ($parts.Count -le 2) { return $d }
    $twoLevel = @('co', 'com', 'net', 'org', 'gov', 'edu', 'ac', 'or', 'ne', 'go', 'ltd', 'plc', 'sch')
    $take = if ((Test-QraHaListed $twoLevel $parts[-2]) -and $parts[-1].Length -eq 2) { 3 } else { 2 }
    $parts[($parts.Count - $take)..($parts.Count - 1)] -join '.'
}

function Get-QraHaAddressDomain([string]$Address) {
    $a = $Address.Trim().Trim('<', '>')
    $at = $a.LastIndexOf([char]'@')
    if ($at -lt 0) { return '' }
    (ConvertTo-QraHaLower $a.Substring($at + 1)).Trim('.', '>', ' ')
}

function Get-QraHaEditDistance([string]$First, [string]$Second) {
    if (Test-QraHaSame $First $Second) { return 0 }
    $prev = @(0..$Second.Length)
    for ($i = 1; $i -le $First.Length; $i++) {
        $cur = New-Object int[] ($Second.Length + 1)
        $cur[0] = $i
        for ($j = 1; $j -le $Second.Length; $j++) {
            $cost = if ([int]$First[$i - 1] -eq [int]$Second[$j - 1]) { 0 } else { 1 }
            $cur[$j] = [Math]::Min([Math]::Min($prev[$j] + 1, $cur[$j - 1] + 1), $prev[$j - 1] + $cost)
        }
        $prev = $cur
    }
    $prev[$Second.Length]
}

# ---------------------------------------------------------------- fields
function Split-QraHaHeader([string]$Text) {
    # Name and unfolded value of every field up to the first empty line, plus Cut and Unreadable.
    $cut = $Text.Length -gt $script:HaMaxChars
    if ($cut) {
        $Text = $Text.Substring(0, $script:HaMaxChars)
        $Text = $Text.Substring(0, $Text.LastIndexOf([char]10) + 1)
    }
    $names = New-Object System.Collections.Generic.List[string]
    $values = New-Object System.Collections.Generic.List[System.Text.StringBuilder]
    $unreadable = $false
    $open = $false
    foreach ($raw in $Text.Split("`n")) {
        $line = $raw.TrimEnd("`r")
        if (-not $line) { break }
        if ($line[0] -eq ' ' -or $line[0] -eq "`t") {
            if ($open) { [void]$values[$values.Count - 1].Append($line) } else { $unreadable = $true }
            continue
        }
        $m = [regex]::Match($line, '^([!-9;-~]+):(.*)\z', 'Singleline')
        $open = $m.Success
        if (-not $m.Success) { $unreadable = $true }
        elseif ($names.Count -ge $script:HaMaxFields) { $cut = $true; break }
        else {
            $names.Add($m.Groups[1].Value)
            $values.Add((New-Object System.Text.StringBuilder($m.Groups[2].Value)))
        }
    }
    $fields = @{}
    for ($i = 0; $i -lt $names.Count; $i++) {
        $key = $names[$i].ToLowerInvariant()
        if (-not $fields.ContainsKey($key)) { $fields[$key] = New-Object System.Collections.Generic.List[string] }
        $fields[$key].Add($values[$i].ToString().Trim(' ', "`t"))
    }
    [pscustomobject]@{ Fields = $fields; Cut = $cut; Unreadable = ($unreadable -or -not $names.Count) }
}

# ---------------------------------------------------------------- addresses
function Split-QraHaMailbox([string]$Value) {
    # The mailboxes (raw display name, address) of one address field, and whether its structure is broken or a group.
    $segments = New-Object System.Collections.Generic.List[string]
    $buf = New-Object System.Text.StringBuilder
    $quote = $false; $angle = $false; $group = $false; $escaped = $false; $depth = 0
    foreach ($c in $Value.ToCharArray()) {
        if ($escaped) { $escaped = $false; if (-not $depth) { [void]$buf.Append($c) }; continue }
        if ($c -eq '\' -and ($quote -or $depth)) { $escaped = $true; if (-not $depth) { [void]$buf.Append($c) }; continue }
        if ($quote) { [void]$buf.Append($c); $quote = $c -ne '"'; continue }
        if ($depth) { if ($c -eq '(') { $depth++ } elseif ($c -eq ')') { $depth-- }; continue }
        if ($c -eq '"') { $quote = $true }
        elseif ($c -eq '(') { $depth = 1; continue }
        elseif ($c -eq '<') { $angle = $true }
        elseif ($c -eq '>') { $angle = $false }
        elseif ($c -eq ',' -and -not $angle) { $segments.Add($buf.ToString()); [void]$buf.Clear(); continue }
        elseif (($c -eq ':' -or $c -eq ';') -and -not $angle) { $group = $true }
        [void]$buf.Append($c)
    }
    $segments.Add($buf.ToString())
    $boxes = @(foreach ($item in $segments) {
            $segment = $item.Trim()
            if (-not $segment) { continue }
            $masked = [regex]::Replace($segment, $script:HaQuoted, [System.Text.RegularExpressions.MatchEvaluator] { param($m) 'q' * $m.Length })
            $name = ''; $address = ''
            $lt = $masked.IndexOf([char]'<'); $gt = $masked.IndexOf([char]'>')
            if ($lt -lt 0 -and $gt -lt 0) { $address = $segment }
            elseif ($lt -ge 0 -and $lt -lt $gt -and $lt -eq $masked.LastIndexOf([char]'<') -and $gt -eq $masked.LastIndexOf([char]'>') -and $gt -eq $masked.Length - 1) {
                $name = $segment.Substring(0, $lt).Trim()
                $address = $segment.Substring($lt + 1, $segment.Length - $lt - 2).Trim()
            } else { $name = $segment }
            if ($name.Length -gt 1 -and $name[0] -eq '"' -and $name[$name.Length - 1] -eq '"') { $name = [regex]::Replace($name.Substring(1, $name.Length - 2), '\\(.)', '$1') }
            $hostPart = ($address -split '@')[-1] -replace '\.\z',''
            if ($address -notmatch $script:HaAddress) { $address = '' }
            $invalidHost = $hostPart.Length -gt 253 -or
                ($hostPart -cmatch '^[\x00-\x7F]*$' -and $hostPart -notmatch $script:HaDomain) -or
                $hostPart -match '(?:^|\.)($|\.|-|[^.]{64})|-(?:\.|$)'
            [pscustomobject]@{ Name = $name; Address = $address; InvalidHost = $invalidHost }
        })
    [pscustomobject]@{ Boxes = $boxes; Broken = [bool]($quote -or $depth -or $angle -or $group) }
}

function Get-QraHaOwnership([string[]]$FromValues, [string[]]$Domains) {
    # internal only for an exact configured domain, with exactly one From header holding exactly one mailbox.
    if (-not @($Domains).Count -or @($FromValues).Count -ne 1) { return 'unknown' }
    $parsed = Split-QraHaMailbox $FromValues[0]
    $domain = ''
    if ($parsed.Boxes.Count -eq 1 -and -not $parsed.Broken -and -not $parsed.Boxes[0].InvalidHost) { $domain = Get-QraHaAddressDomain $parsed.Boxes[0].Address }
    if (-not $domain) { return 'unknown' }
    $written = $parsed.Boxes[0].Address.Substring($parsed.Boxes[0].Address.LastIndexOf([char]'@') + 1)
    if ($written -cmatch '[^\x00-\x7F]') { return 'unknown' }   # configured domains are ASCII: a non-ASCII domain is never internal or assumed external
    if (Test-QraHaListed $Domains $domain) { 'internal' } else { 'external' }
}

# ---------------------------------------------------------------- text
function ConvertFrom-QraHaWord([System.Text.RegularExpressions.Match]$Word) {
    # One RFC 2047 encoded word. An unknown charset or broken data stays as it is, never guessed.
    $charset = $Word.Groups[1].Value.Split('*')[0].ToLowerInvariant()
    if (-not (Test-QraHaListed $script:HaCharsets $charset)) { return $Word.Value }
    $data = $Word.Groups[3].Value
    if ($Word.Groups[2].Value -eq 'B') {
        $bare = $data.TrimEnd('=')
        if ($data -cnotmatch '^[A-Za-z0-9+/]*={0,2}\z' -or $bare.Length % 4 -eq 1) { return $Word.Value }
        $bytes = [Convert]::FromBase64String($bare + ('=' * ((4 - $bare.Length % 4) % 4)))
    } else {
        $list = New-Object System.Collections.Generic.List[byte]
        for ($i = 0; $i -lt $data.Length; $i++) {
            if ($data[$i] -eq '=' -and $i + 2 -lt $data.Length -and $data.Substring($i + 1, 2) -match '^[0-9A-Fa-f]{2}\z') {
                $list.Add([Convert]::ToByte($data.Substring($i + 1, 2), 16)); $i += 2; continue
            }
            if ([int]$data[$i] -gt 255) { return $Word.Value }
            if ($data[$i] -eq '_') { $list.Add([byte]32) } else { $list.Add([byte][int]$data[$i]) }
        }
        $bytes = $list.ToArray()
    }
    try {
        $codec = [System.Text.Encoding]::GetEncoding($charset, [System.Text.EncoderFallback]::ExceptionFallback, [System.Text.DecoderFallback]::ExceptionFallback)
        $decoded = $codec.GetString([byte[]]@($bytes))
    } catch { return $Word.Value }   # never guessed
    # Some single-byte code pages map their undefined bytes to control, private-use or (windows-1255) one Hebrew character instead of failing.
    if (($charset -ne 'utf-8' -and $decoded -match '[\uE000-\uF8FF]') -or
        ($charset.StartsWith('windows-') -and $decoded -match '[\x80-\x9F]') -or
        ($charset -eq 'windows-1255' -and $decoded.Contains([string][char]0x05BA))) { return $Word.Value }
    $decoded
}

function ConvertFrom-QraHaEncodedText([string]$Value) {
    $out = New-Object System.Text.StringBuilder
    $last = 0; $previousWord = $false
    foreach ($m in [regex]::Matches($Value, $script:HaWord)) {
        $gap = $Value.Substring($last, $m.Index - $last)
        if (-not ($previousWord -and -not $gap.Trim())) { [void]$out.Append($gap) }
        [void]$out.Append((ConvertFrom-QraHaWord $m))
        $last = $m.Index + $m.Length; $previousWord = $true
    }
    [void]$out.Append($Value.Substring($last))
    $out.ToString()
}

function ConvertTo-QraHaVisible([string]$Value) {
    [regex]::Replace($Value.Replace("`t", ' '), $script:HaHidden, [System.Text.RegularExpressions.MatchEvaluator] { param($m) '<U+{0:X4}>' -f [int][char]$m.Value })
}

function ConvertTo-QraHaPlainText([string]$Value) {
    # Removes comments (nested) and closed quoted strings, so text inside them is never read as a result.
    $out = New-Object System.Text.StringBuilder
    $depth = 0
    for ($i = 0; $i -lt $Value.Length; $i++) {
        $c = $Value[$i]
        if ($depth) {
            if ($c -eq '\') { $i++ } elseif ($c -eq '(') { $depth++ } elseif ($c -eq ')') { $depth-- }
            continue
        }
        if ($c -eq '"') {
            $quoted = $script:HaQuotedHere.Match($Value, $i)
            if ($quoted.Success) { [void]$out.Append(' '); $i += $quoted.Length - 1; continue }
        }
        if ($c -eq '(') { $depth = 1; [void]$out.Append(' ') } else { [void]$out.Append($c) }
    }
    $out.ToString()
}

# ---------------------------------------------------------------- authentication and filtering
function Get-QraHaAuthResult([string]$Value) {
    # Results from the one (topmost) Authentication-Results value it is given.
    $clean = ConvertTo-QraHaPlainText $Value
    $out = @{ spf = ''; dkim = ''; dmarc = ''; dmarcAction = ''; compauth = ''; reason = ''; arc = ''; source = '' }
    $allowed = @{
        spf = 'pass','fail','softfail','neutral','none','temperror','permerror'
        dkim = 'pass','fail','none','neutral','policy','temperror','permerror'
        dmarc = 'pass','fail','none','bestguesspass','temperror','permerror'
        compauth = 'pass','fail','softpass','none'
        arc = 'pass','fail','none'
    }
    foreach ($clause in $clean.Split(';')) {
        $m = [regex]::Match($clause, '^\s*([A-Za-z]+)\s*=\s*([A-Za-z]+)(?=\s|$)')
        if (-not $m.Success) { continue }
        $key = $m.Groups[1].Value.ToLowerInvariant()
        $value = $m.Groups[2].Value.ToLowerInvariant()
        if (-not $allowed.ContainsKey($key) -or $allowed[$key] -cnotcontains $value -or $out[$key]) { continue }
        $out[$key] = $value
        $properties = $clause.Substring($m.Length)
        if ($key -eq 'dmarc' -and $properties -match '(?<!\S)action\s*=\s*([\w.-]+)(?=\s|$)') {
            $out.dmarcAction = $Matches[1].ToLowerInvariant()
        }
        if ($key -eq 'compauth' -and $properties -match '(?<!\S)reason\s*=\s*([0-9]{3})(?=\s|$)') {
            $out.reason = $Matches[1]
        }
    }
    $out.microsoft = [bool]($out.compauth -and $clean -match '^\s*(spf|dkim|dmarc|compauth|arc)\s*=')
    $first = $clean.Split(';')[0].Trim()
    if ($first -and -not $first.Contains('=')) { $out.source = ($first -split '\s+')[0] }
    $out
}

function Get-QraHaFiltering([string]$Report, [string]$Antispam) {
    $out = [ordered]@{}
    foreach ($part in $Report.Split(';')) {
        $colon = $part.IndexOf([char]':')
        if ($colon -lt 0) { continue }
        $key = $part.Substring(0, $colon).Trim()
        if ($key -cmatch '[^\x00-\x7F]') { continue }
        $key = $key.ToUpperInvariant()
        if (Test-QraHaListed $script:HaForefrontKeys $key) { $out[$key] = $part.Substring($colon + 1).Trim() }
    }
    $bulk = [regex]::Match($Antispam, '(?i)(?:^|;)\s*BCL\s*:\s*(\d+)')
    if ($bulk.Success) { $out['BCL'] = $bulk.Groups[1].Value }
    $out
}

# ---------------------------------------------------------------- delivery path
function ConvertFrom-QraHaDate([string]$Value) {
    $m = [regex]::Match($Value, $script:HaDate)
    if (-not $m.Success) { return $null }
    $g = $m.Groups
    try {
        $second = 0; if ($g[6].Success) { $second = [int]$g[6].Value }
        $month = [array]::IndexOf($script:HaMonths, $g[2].Value.ToLowerInvariant()) + 1
        $stamp = New-Object DateTime ([int]$g[3].Value), $month, ([int]$g[1].Value), ([int]$g[4].Value), ([int]$g[5].Value), $second
        if ($g[7].Success) {
            $offset = New-Object TimeSpan ([int]$g[8].Value), ([int]$g[9].Value), 0
            if ($g[7].Value -eq '+') { $stamp = $stamp.Subtract($offset) } else { $stamp = $stamp.Add($offset) }
        }
        $stamp
    } catch { $null }
}

function Get-QraHaDeliveryPath([string[]]$Received) {
    # Hops oldest first. A delay is only given between two neighbouring hops that both carry a readable time.
    $newest = @($Received | Select-Object -First $script:HaMaxHops)
    $previous = $null
    for ($i = $newest.Count - 1; $i -ge 0; $i--) {
        $flat = ($newest[$i].Trim() -split '\s+') -join ' '
        $origin = [regex]::Match($flat, '(?i)(?<!\S)from\s+([^\s;]+)')
        $server = [regex]::Match($flat, '(?i)(?<!\S)by\s+([^\s;]+)')
        $address = [regex]::Match($flat, $script:HaReceivedIp)
        $stamp = $null
        $semi = $flat.LastIndexOf([char]';')
        if ($semi -ge 0) { $stamp = ConvertFrom-QraHaDate $flat.Substring($semi + 1) }
        $delay = $null; $skew = $false
        if ($null -ne $stamp -and $null -ne $previous) {
            $delay = [long][Math]::Truncate(($stamp - $previous).TotalSeconds)
            if ($delay -lt 0) { $delay = 0; $skew = $true }
        }
        $time = $null
        if ($null -ne $stamp) { $time = $stamp.ToString("yyyy-MM-dd HH:mm:ss 'UTC'", [Globalization.CultureInfo]::InvariantCulture) }
        [pscustomobject]@{ from = (ConvertTo-QraHaVisible $origin.Groups[1].Value); by = (ConvertTo-QraHaVisible $server.Groups[1].Value)
            ip = $address.Groups[1].Value; timeUtc = $time; delaySeconds = $delay; clockSkew = $skew }
        $previous = $stamp
    }
}

# ---------------------------------------------------------------- the whole header
function Get-QraHeaderAnalysis {
    # -OrgDomains takes the validated list of Get-QraConfiguredDomain: empty means ownership is unknown.
    param([string]$Header, [string[]]$OrgDomains = @(), [switch]$Truncated)
    $split = Split-QraHaHeader ([string]$Header)
    $fields = $split.Fields
    $all = { param($name) if ($fields.ContainsKey($name)) { $fields[$name].ToArray() } }
    $top = { param($name) if ($fields.ContainsKey($name)) { $fields[$name][0] } else { '' } }
    $firstDomain = {
        param($name)
        $boxes = (Split-QraHaMailbox (& $top $name)).Boxes
        if ($boxes.Count) { Get-QraHaAddressDomain $boxes[0].Address } else { '' }
    }
    $domains = @($OrgDomains | Where-Object { $_ })
    $senders = @(& $all 'from')
    $parsed = Split-QraHaMailbox $(if ($senders.Count) { $senders[0] } else { '' })
    $rawName = ''; $address = ''
    if ($parsed.Boxes.Count) { $rawName = $parsed.Boxes[0].Name; $address = $parsed.Boxes[0].Address }
    $name = ConvertFrom-QraHaEncodedText $rawName
    $fromDomain = if ($address) { (ConvertTo-QraHaLower ($address -split '@')[-1]) -replace '\.\z','' } else { '' }
    $replyDomain = & $firstDomain 'reply-to'

    $results = @(& $all 'authentication-results')
    $auth = Get-QraHaAuthResult $(if ($results.Count) { $results[0] } else { '' })
    $filtering = Get-QraHaFiltering (& $top 'x-forefront-antispam-report') (& $top 'x-microsoft-antispam')
    $category = ([string]$filtering['CAT']).ToUpperInvariant()
    $safety = @([regex]::Matches([string]$filtering['SFTY'], '9\.\d+') | ForEach-Object { $_.Value })

    $embedded = [regex]::Match($name, '[\w.+-]+@([\w-]+\.[\w.-]+)')
    $lookalike = $false
    if ($fromDomain -and -not (Test-QraHaListed $domains $fromDomain)) {
        foreach ($domain in $domains) {
            if (Test-QraHaSame (Get-QraHaRegistrableDomain $fromDomain) (Get-QraHaRegistrableDomain $domain)) { continue }
            $ours = (Get-QraHaRegistrableDomain $domain).Split('.')[0]
            $theirs = (Get-QraHaRegistrableDomain $fromDomain).Split('.')[0]
            if ($theirs.Length -le 63 -and $ours.Length -ge 4) { $distance = Get-QraHaEditDistance $theirs $ours; if ($distance -gt 0 -and $distance -le 2) { $lookalike = $true } }
        }
    }

    $received = @(& $all 'received')
    $cut = [bool]($Truncated -or $split.Cut -or $received.Count -gt $script:HaMaxHops)
    $originalResults = @(& $all 'authentication-results-original')
    $skipListed = [bool](@(& $all 'x-ms-exchange-externaloriginalinternetsender' | Where-Object { $_.Trim() }).Count)
    $gateway = Get-QraHaGateway -Results $results -OriginalResults $originalResults -SkipListed $skipListed -Compauth $(if ($auth.microsoft) { $auth.compauth } else { '' }) -Reason $auth.reason
    $answered = [bool]($auth.spf -or $auth.dkim -or $auth.dmarc -or $auth.compauth)
    $checks = [ordered]@{
        DMARC_FAIL         = $auth.dmarc -ceq 'fail'
        COMPAUTH_FAIL      = $auth.compauth -ceq 'fail'
        MS_MALWARE         = Test-QraHaListed $script:HaMalware $category
        MS_PHISH           = (Test-QraHaListed $script:HaPhish $category) -or (Test-QraHaListed $safety '9.19') -or (Test-QraHaListed $safety '9.20')
        DISPLAY_SPOOF      = $embedded.Success -and $fromDomain -and -not (Test-QraHaSame (Get-QraHaRegistrableDomain $embedded.Groups[1].Value.TrimEnd('.')) (Get-QraHaRegistrableDomain $fromDomain))
        SPF_FAIL           = @('fail', 'softfail') -ccontains $auth.spf
        DKIM_FAIL          = $auth.dkim -ceq 'fail'
        REPLYTO_MISMATCH   = $replyDomain -and $fromDomain -and -not (Test-QraHaSame (Get-QraHaRegistrableDomain $replyDomain) (Get-QraHaRegistrableDomain $fromDomain))
        LOOKALIKE_SENDER   = $lookalike
        IDN_SENDER         = $fromDomain.Contains('xn--') -or $fromDomain -cmatch '[^\x00-\x7F]'
        MS_SPAM            = Test-QraHaListed $script:HaSpam $category
        MS_BULK            = Test-QraHaSame $category 'BULK'
        FIRST_CONTACT      = Test-QraHaListed $safety '9.25'
        NO_AUTH            = -not $answered
        AUTH_NOT_MICROSOFT = $answered -and -not $auth.microsoft
        GATEWAY_IN_FRONT   = $gateway.InFront
        FROM_AMBIGUOUS     = $senders.Count -ne 1 -or $parsed.Boxes.Count -ne 1 -or $parsed.Broken -or -not $address -or $parsed.Boxes[0].InvalidHost
        HEADER_CUT         = $cut
        HEADER_UNREADABLE  = $split.Unreadable
    }
    $flags = @($checks.Keys | Where-Object { $checks[$_] })
    $verdict = 'no_flags'
    if ($flags.Count) { $verdict = 'look_closer' }
    if (@($flags | Where-Object { Test-QraHaListed $script:HaProblemFlags $_ }).Count) { $verdict = 'problems' }
    $shown = [ordered]@{}
    foreach ($key in $filtering.Keys) { $shown[$key] = ConvertTo-QraHaVisible $filtering[$key] }
    $hops = @(Get-QraHaDeliveryPath $received)

    [pscustomobject]@{
        ownership        = if ($cut) { 'unknown' } else { Get-QraHaOwnership $senders $domains }
        fromHeaders      = $senders.Count
        fromMailboxes    = $parsed.Boxes.Count
        from             = [pscustomobject]@{ address = (ConvertTo-QraHaVisible $address); domain = (ConvertTo-QraHaVisible $fromDomain); name = (ConvertTo-QraHaVisible $name) }
        subject          = ConvertTo-QraHaVisible (ConvertFrom-QraHaEncodedText (& $top 'subject'))
        replyToDomain    = ConvertTo-QraHaVisible $replyDomain
        returnPathDomain = ConvertTo-QraHaVisible (& $firstDomain 'return-path')
        senderDomain     = ConvertTo-QraHaVisible (& $firstDomain 'sender')
        auth             = [pscustomobject]@{ spf = $auth.spf; dkim = $auth.dkim; dmarc = $auth.dmarc; dmarcAction = $auth.dmarcAction; compauth = $auth.compauth
            reason = $auth.reason; reasonText = (Get-QraHaCompauthReason $auth.reason); arc = $auth.arc; source = (ConvertTo-QraHaVisible $auth.source)
            microsoft = $auth.microsoft; gatewaySource = $gateway.Source; skipListed = $skipListed; otherCopies = [Math]::Max(0, $results.Count - 1) }
        filtering        = [pscustomobject]$shown
        hops             = $hops
        hopCount         = $hops.Count
        flags            = $flags
        verdict          = $verdict
        truncated        = $cut
    }
}
