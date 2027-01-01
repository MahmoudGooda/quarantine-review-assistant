#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
# Pester 5. Release-request intake (src/SecurityReview/app/ReleaseRequests.ps1). The Exchange Online cmdlets are stubbed as global
# functions (CI has no ExchangeOnlineManagement module) and mocked. Dialog behaviour runs in a child Windows PowerShell 5.1 process.

BeforeAll {
    $script:EngineExe = (Get-Process -Id $PID).Path   # GUI child processes use the engine under test, so the suite covers both
    $script:Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $script:RrPath = Join-Path $script:Repo 'src\SecurityReview\app\ReleaseRequests.ps1'
    $script:KitPath = Join-Path $script:Repo 'src\SecurityReview\app\QraUi.ps1'
    $script:TestPath = $PSCommandPath
    $script:Sentinel = 'SENTINEL-7f3a'
    $script:PwSentinel = 'Sentinel-Pw-7f3a'
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    Add-Type -AssemblyName System.IO.Compression
    . $script:KitPath

    # The EXO cmdlets do not exist on CI: global stubs first, so Mock has something to replace.
    function global:Initialize-RrStubs {
        function global:Get-QuarantineMessage { [CmdletBinding()] param($ReleaseStatus, $PageSize, $StartReceivedDate, $EndReceivedDate, $RecipientAddress, $MessageId) }
        function global:Export-QuarantineMessage { [CmdletBinding()] param($Identity, [switch]$CompressOutput, [securestring]$Password, $ReasonForExport) }
        function global:Connect-ExchangeOnline { [CmdletBinding()] param([switch]$ShowBanner, [string[]]$CommandName) $null = $CommandName }
        function global:Disconnect-ExchangeOnline { [CmdletBinding()] param([switch]$Confirm) }
    }
    Initialize-RrStubs
    . $script:RrPath

    # Runs a script text in a fresh Windows PowerShell 5.1 child process and returns its output lines.
    function Invoke-ChildPs([string]$Body) {
        $tmp = Join-Path ([IO.Path]::GetTempPath()) ('qra-rr-test-' + [guid]::NewGuid().ToString('N') + '.ps1')
        try {
            [IO.File]::WriteAllText($tmp, $Body, (New-Object Text.UTF8Encoding($true)))
            $out = & $script:EngineExe -NoProfile -ExecutionPolicy Bypass -File $tmp 2>&1
            @($out | ForEach-Object { "$_" })
        } finally { Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue }
    }
    function Get-ChildJson($lines) {
        $json = @($lines | Where-Object { $_ -like '{*' }) | Select-Object -Last 1
        if (-not $json) { throw ('child printed no JSON: ' + ($lines -join ' | ')) }
        $json | ConvertFrom-Json
    }

    # A hand-made ZIP: local headers, central directory, end record. Flags are the general-purpose bit flags per entry.
    function New-TestZip {
        param([int[]]$Flags = @(1), [switch]$Aes, [switch]$NoEocd, [string]$EntryName = 'SENTINEL-7f3a-entry-name.eml',
            [string]$Comment = 'SENTINEL-7f3a-entry-comment', [string]$Content = 'SENTINEL-7f3a-content-bytes', [string]$ZipComment = 'SENTINEL-7f3a-zip-comment')
        $enc = [System.Text.Encoding]::ASCII
        $name = $enc.GetBytes($EntryName); $com = $enc.GetBytes($Comment); $data = $enc.GetBytes($Content)
        $extra = New-Object byte[] 0
        $method = 0
        if ($Aes) { $extra = [byte[]](0x01, 0x99, 0x07, 0x00, 0x02, 0x00, 0x41, 0x45, 0x03, 0x08, 0x00); $method = 99 }
        $ms = New-Object System.IO.MemoryStream
        $bw = New-Object System.IO.BinaryWriter($ms)
        $offsets = @()
        foreach ($fl in $Flags) {
            $offsets += [int]$ms.Position
            $bw.Write([uint32]0x04034b50); $bw.Write([uint16]20); $bw.Write([uint16]$fl); $bw.Write([uint16]$method)
            $bw.Write([uint16]0); $bw.Write([uint16]0); $bw.Write([uint32]0); $bw.Write([uint32]$data.Length); $bw.Write([uint32]$data.Length)
            $bw.Write([uint16]$name.Length); $bw.Write([uint16]$extra.Length); $bw.Write($name); $bw.Write($extra); $bw.Write($data)
        }
        $cdStart = [int]$ms.Position
        for ($i = 0; $i -lt $Flags.Count; $i++) {
            $bw.Write([uint32]0x02014b50); $bw.Write([uint16]63); $bw.Write([uint16]20); $bw.Write([uint16]$Flags[$i]); $bw.Write([uint16]$method)
            $bw.Write([uint16]0); $bw.Write([uint16]0); $bw.Write([uint32]0); $bw.Write([uint32]$data.Length); $bw.Write([uint32]$data.Length)
            $bw.Write([uint16]$name.Length); $bw.Write([uint16]$extra.Length); $bw.Write([uint16]$com.Length)
            $bw.Write([uint16]0); $bw.Write([uint16]0); $bw.Write([uint32]0); $bw.Write([uint32]$offsets[$i])
            $bw.Write($name); $bw.Write($extra); $bw.Write($com)
        }
        $cdSize = [int]$ms.Position - $cdStart
        if (-not $NoEocd) {
            $zc = $enc.GetBytes($ZipComment)
            $bw.Write([uint32]0x06054b50); $bw.Write([uint16]0); $bw.Write([uint16]0); $bw.Write([uint16]$Flags.Count); $bw.Write([uint16]$Flags.Count)
            $bw.Write([uint32]$cdSize); $bw.Write([uint32]$cdStart); $bw.Write([uint16]$zc.Length); $bw.Write($zc)
        }
        $bw.Flush()
        , $ms.ToArray()
    }
    function New-PlainZip {
        $ms = New-Object System.IO.MemoryStream
        $zip = New-Object System.IO.Compression.ZipArchive($ms, [System.IO.Compression.ZipArchiveMode]::Create, $true)
        $entry = $zip.CreateEntry('SENTINEL-7f3a-plain.eml')
        $sw = New-Object System.IO.StreamWriter($entry.Open())
        $sw.Write('From: a@b.example'); $sw.Dispose(); $zip.Dispose()
        , $ms.ToArray()
    }
    function New-SecurePw([string]$text) {
        $ss = New-Object System.Security.SecureString
        foreach ($ch in $text.ToCharArray()) { $ss.AppendChar($ch) }
        $ss.MakeReadOnly()
        $ss
    }
    function New-FakeMessage([int]$n) {
        [pscustomobject]@{
            Identity = "00000000-0000-4000-8000-00000000000$n\00000000-0000-4000-8000-0000000000a$n"; MessageId = "<m$n@invoice-pay.example>"
            ReleaseStatus = 'REQUESTED'; Released = $false
            ReceivedTime = ([datetime]'2026-11-25 08:10').AddMinutes($n); SenderAddress = "billing$n@invoice-pay.example"
            RecipientAddress = @('a@corp.example', 'b@corp.example'); Subject = "Invoice $n"; QuarantineTypes = 'HighConfPhish'
            Expires = [datetime]'2026-12-25'
        }
    }
    function New-Copy([string]$Identity, [string]$Status = 'REQUESTED', [string]$MessageId = '', [string]$At = '08:10', $Released = $false) {
        [pscustomobject]@{
            Identity = $Identity; MessageId = $MessageId; ReleaseStatus = $Status; Released = $Released
            Received = ([datetime]('2026-11-25 ' + $At)); Sender = 'billing@invoice-pay.example'; Recipient = ''; Subject = "Subject of $MessageId"
            QuarantineTypes = 'Phish'; Expires = [datetime]'2026-12-25'
        }
    }
    function Start-RrWatch([string[]]$Paths) {
        $id = [guid]::NewGuid().ToString('N')
        $ws = @()
        foreach ($p in $Paths) {
            $w = New-Object System.IO.FileSystemWatcher $p
            $w.IncludeSubdirectories = $true
            foreach ($ev in 'Created', 'Renamed') { [void](Register-ObjectEvent -InputObject $w -EventName $ev -SourceIdentifier "rrw-$id-$ev-$($ws.Count)") }
            $w.EnableRaisingEvents = $true
            $ws += $w
        }
        @{ Id = $id; Watchers = $ws }
    }
    function Stop-RrWatch($watch) {
        Start-Sleep -Milliseconds 800
        $names = @(Get-Event | Where-Object { $_.SourceIdentifier -like "rrw-$($watch.Id)-*" } | ForEach-Object { [string]$_.SourceEventArgs.Name })
        foreach ($e in @(Get-Event | Where-Object { $_.SourceIdentifier -like "rrw-$($watch.Id)-*" })) { Remove-Event -EventIdentifier $e.EventIdentifier -ErrorAction SilentlyContinue }
        foreach ($sub in @(Get-EventSubscriber | Where-Object { $_.SourceIdentifier -like "rrw-$($watch.Id)-*" })) { Unregister-Event -SubscriptionId $sub.SubscriptionId -ErrorAction SilentlyContinue }
        foreach ($w in $watch.Watchers) { $w.Dispose() }
        , $names
    }
}

AfterAll {
    foreach ($n in 'Get-QuarantineMessage', 'Export-QuarantineMessage', 'Connect-ExchangeOnline', 'Disconnect-ExchangeOnline', 'Initialize-RrStubs') {
        Remove-Item "function:global:$n" -ErrorAction SilentlyContinue
    }
}

Describe 'ReleaseRequests: listing' {
    It 'asks for requested releases, page size 1000, with the date window and no recipient by default' {
        Mock Get-QuarantineMessage { }
        $now = [datetime]'2026-11-26 12:00'
        $p = Get-RrQuarantineParams -Days 0 -Recipient '' -Now $now
        $p.ReleaseStatus | Should -Be 'Requested'
        $p.PageSize | Should -Be 1000
        $p.EndReceivedDate | Should -Be $now
        $p.StartReceivedDate | Should -Be $now.AddDays(-16)
        $p.ContainsKey('RecipientAddress') | Should -BeFalse
        $null = @(Get-RrRequests -Now $now)
        Should -Invoke Get-QuarantineMessage -Times 1 -Exactly -ParameterFilter {
            $ReleaseStatus -eq 'Requested' -and $PageSize -eq 1000 -and $StartReceivedDate -eq $now.AddDays(-16) -and $EndReceivedDate -eq $now -and -not $RecipientAddress
        }
    }
    It 'clamps the window to 1..30 days and defaults to 16' {
        Get-RrWindowDays 0 | Should -Be 16
        Get-RrWindowDays 1 | Should -Be 1
        Get-RrWindowDays 30 | Should -Be 30
        Get-RrWindowDays 31 | Should -Be 30
        Get-RrWindowDays 400 | Should -Be 30
        Get-RrWindowDays -5 | Should -Be 1
        $now = [datetime]'2026-11-26 12:00'
        (Get-RrQuarantineParams -Days 99 -Recipient '' -Now $now).StartReceivedDate | Should -Be $now.AddDays(-30)
    }
    It 'adds the recipient filter only when it is not blank, trimmed' {
        Mock Get-QuarantineMessage { }
        $now = [datetime]'2026-11-26 12:00'
        (Get-RrQuarantineParams -Days 5 -Recipient '   ' -Now $now).ContainsKey('RecipientAddress') | Should -BeFalse
        (Get-RrQuarantineParams -Days 5 -Recipient '  a.rivera@corp.example ' -Now $now).RecipientAddress | Should -Be 'a.rivera@corp.example'
        $null = @(Get-RrRequests -Days 5 -Recipient ' a.rivera@corp.example ' -Now $now)
        Should -Invoke Get-QuarantineMessage -Times 1 -Exactly -ParameterFilter { $RecipientAddress -eq 'a.rivera@corp.example' }
    }
    It 'maps a message to the dialog row' {
        Mock Get-QuarantineMessage { New-FakeMessage 1; New-FakeMessage 2 }
        $rows = @(Get-RrRequests -Days 3)
        $rows.Count | Should -Be 2
        $rows[0].Identity | Should -Be '00000000-0000-4000-8000-000000000001\00000000-0000-4000-8000-0000000000a1'
        $rows[0].Received | Should -Be ([datetime]'2026-11-25 08:11')
        $rows[0].Sender | Should -Be 'billing1@invoice-pay.example'
        $rows[0].Recipient | Should -Be 'a@corp.example; b@corp.example'
        $rows[0].Subject | Should -Be 'Invoice 1'
        $rows[0].QuarantineTypes | Should -Be 'HighConfPhish'
        $rows[0].Expires | Should -Be ([datetime]'2026-12-25')
        $rows[0].MessageId | Should -Be '<m1@invoice-pay.example>'
        $rows[0].ReleaseStatus | Should -Be 'REQUESTED'
        $rows[0].Released | Should -BeFalse
    }
    It 'writes the list note: empty, nothing selected, some selected, capped, with and without the handled view' {
        function New-NoteMsg([string]$Status, [int]$Pending, [int]$Released = 0) {
            [pscustomobject]@{ Status = $Status; Counts = [pscustomobject]@{ Pending = $Pending; Released = $Released } }
        }
        $three = @((New-NoteMsg 'Pending' 2 2), (New-NoteMsg 'Pending' 1), (New-NoteMsg 'Pending' 2))
        Get-RrListNote @() 0 | Should -Be 'No pending release requests in this period.'
        Get-RrListNote @() 0 $true | Should -Be 'No messages in this period.'
        Get-RrListNote $three 0 | Should -Be '3 messages with pending requests (5 recipient copies). Nothing is selected yet.'
        Get-RrListNote $three 2 | Should -Be '3 messages with pending requests (5 recipient copies). 2 selected.'
        Get-RrListNote @((New-NoteMsg 'Pending' 1)) 0 | Should -Be '1 message with a pending request (1 recipient copy). Nothing is selected yet.'
        $mixed = @((New-NoteMsg 'Pending' 1), (New-NoteMsg 'Released' 0 3), (New-NoteMsg 'Denied' 0), (New-NoteMsg 'Released' 0 1))
        Get-RrListNote $mixed 0 $true | Should -Be '4 messages (1 with a pending request). Nothing is selected yet.'
        Get-RrListNote $mixed 1 $true | Should -Be '4 messages (1 with a pending request). 1 selected.'
        Get-RrListNote @($mixed[0], $mixed[1], $three[2]) 0 $true | Should -Be '3 messages (2 with pending requests). Nothing is selected yet.'
        Get-RrListNote @((New-NoteMsg 'Released' 0 2)) 0 $true | Should -Be '1 message (0 with pending requests). Nothing is selected yet.'
        $cap = 'Showing the first 1000. Narrow the date range or filter by recipient.'
        Get-RrListNote $three 0 $false 1000 | Should -Be "$cap 3 messages with pending requests (5 recipient copies). Nothing is selected yet."
        Get-RrListNote $three 3 $false 1000 | Should -Be "$cap 3 messages with pending requests (5 recipient copies). 3 selected."
        Get-RrListNote $three 0 $false 999 | Should -Not -BeLike 'Showing*'
    }
    It 'shows the cap message only at 1000 rows or more' {
        Get-RrCapMessage 999 | Should -Be ''
        Get-RrCapMessage 1000 | Should -Be 'Showing the first 1000. Narrow the date range or filter by recipient.'
        Get-RrCapMessage 1500 | Should -Be 'Showing the first 1000. Narrow the date range or filter by recipient.'
    }
}

Describe 'ReleaseRequests: message key and copy counts' {
    It 'uses the MessageId when it is there, otherwise the Identity before the first backslash' {
        Get-RrMessageKey ([pscustomobject]@{ MessageId = '<abc@mail.example>'; Identity = 'g1\a1' }) | Should -Be '<abc@mail.example>'
        Get-RrMessageKey ([pscustomobject]@{ MessageId = '  <abc@mail.example> '; Identity = 'g1\a1' }) | Should -Be '<abc@mail.example>'
        Get-RrMessageKey ([pscustomobject]@{ MessageId = ''; Identity = '11111111-aaaa\22222222-bbbb\33' }) | Should -Be '11111111-aaaa'
        Get-RrMessageKey ([pscustomobject]@{ Identity = 'g1\a1' }) | Should -Be 'g1'
        Get-RrMessageKey ([pscustomobject]@{ MessageId = $null; Identity = 'g1\a1' }) | Should -Be 'g1'
        Get-RrMessageKey ([pscustomobject]@{ Identity = 'no-backslash' }) | Should -Be 'no-backslash'
        # two copies of one message share a key, whichever way it is found
        (Get-RrMessageKey (New-Copy 'g1\a1')) | Should -Be (Get-RrMessageKey (New-Copy 'g1\a2'))
    }
    It 'classifies a copy without regard to the case of the status text' {
        Get-RrCopyKind (New-Copy 'g\1' 'REQUESTED') | Should -Be 'Pending'
        Get-RrCopyKind (New-Copy 'g\1' 'requested') | Should -Be 'Pending'
        Get-RrCopyKind (New-Copy 'g\1' 'Requested') | Should -Be 'Pending'
        Get-RrCopyKind (New-Copy 'g\1' 'RELEASED') | Should -Be 'Released'
        Get-RrCopyKind (New-Copy 'g\1' 'released') | Should -Be 'Released'
        Get-RrCopyKind (New-Copy 'g\1' 'APPROVED') | Should -Be 'Released'
        Get-RrCopyKind (New-Copy 'g\1' 'DENIED') | Should -Be 'Denied'
        Get-RrCopyKind (New-Copy 'g\1' 'denied') | Should -Be 'Denied'
        Get-RrCopyKind (New-Copy 'g\1' 'NOTRELEASED') | Should -Be 'NotRequested'
        Get-RrCopyKind (New-Copy 'g\1' 'notreleased') | Should -Be 'NotRequested'
        Get-RrCopyKind (New-Copy 'g\1' 'PREPARINGTORELEASE') | Should -Be 'NotRequested'
        Get-RrCopyKind (New-Copy 'g\1' 'ERROR') | Should -Be 'NotRequested'
        Get-RrCopyKind (New-Copy 'g\1' '') | Should -Be 'NotRequested'
        # Released = $true wins over a REQUESTED status: that copy is not pending any more
        Get-RrCopyKind (New-Copy 'g\1' 'REQUESTED' '' '08:10' $true) | Should -Be 'Released'
        Get-RrCopyKind (New-Copy 'g\1' 'REQUESTED' '' '08:10' $false) | Should -Be 'Pending'
    }
    It 'counts pending, released, denied and not requested copies' {
        $copies = @(
            (New-Copy 'g\1' 'REQUESTED'), (New-Copy 'g\2' 'requested'), (New-Copy 'g\3' 'RELEASED'), (New-Copy 'g\4' 'REQUESTED' '' '08:10' $true),
            (New-Copy 'g\5' 'DENIED'), (New-Copy 'g\6' 'NOTRELEASED'), (New-Copy 'g\7' 'notreleased'), (New-Copy 'g\8' 'ERROR')
        )
        $n = Get-RrCopyCounts $copies
        $n.Pending | Should -Be 2
        $n.Released | Should -Be 2
        $n.Denied | Should -Be 1
        $n.NotRequested | Should -Be 3
        $n.Total | Should -Be 8
        $n.Unknown | Should -BeFalse
        (Get-RrCopyCounts @()).Total | Should -Be 0
        (Get-RrCopyCounts $null).Total | Should -Be 0
    }
    It 'formats the copies with a middle dot and leaves zero parts out' {
        $dot = [string][char]0x00B7
        function New-Counts($p, $r, $dn, $nr, $u = $false) { [pscustomobject]@{ Pending = $p; Released = $r; Denied = $dn; NotRequested = $nr; Unknown = $u } }
        Format-RrCopies (New-Counts 2 2 0 3) | Should -Be "2 pending $dot 2 released $dot 3 not requested"
        Format-RrCopies (New-Counts 1 0 0 3) | Should -Be "1 pending $dot 3 not requested"
        Format-RrCopies (New-Counts 1 0 0 0) | Should -Be '1 pending'
        Format-RrCopies (New-Counts 0 0 2 0) | Should -Be '2 denied'
        Format-RrCopies (New-Counts 0 4 1 0) | Should -Be "4 released $dot 1 denied"
        Format-RrCopies (New-Counts 1 0 0 0 $true) | Should -Be "1 pending $dot other copies unknown"
        Format-RrCopies (New-Counts 0 0 0 0 $true) | Should -Be 'other copies unknown'
        Format-RrCopies (New-Counts 0 0 0 0) | Should -Be ''
    }
}

Describe 'ReleaseRequests: one row per message' {
    BeforeAll {
        $script:M1 = '<m1@invoice-pay.example>'; $script:M2 = '<m2@parcel-track.example>'
        $script:Dot = [string][char]0x00B7
        $script:PendingRows = @(
            (New-Copy 'g1\a1' 'REQUESTED' $script:M1 '08:12'), (New-Copy 'g1\a2' 'REQUESTED' $script:M1 '08:10'),
            (New-Copy 'g2\b1' 'REQUESTED' $script:M2 '09:00'),
            (New-Copy 'g3\c1' 'REQUESTED' '' '10:00'), (New-Copy 'g3\c2' 'REQUESTED' '' '10:05')
        )
        $script:Lookup1 = @(
            (New-Copy 'g1\a1' 'REQUESTED' $script:M1 '08:12'), (New-Copy 'g1\a2' 'REQUESTED' $script:M1 '08:10'),
            (New-Copy 'g1\a3' 'RELEASED' $script:M1 '08:11' $true), (New-Copy 'g1\a4' 'RELEASED' $script:M1 '08:11' $true),
            (New-Copy 'g1\a5' 'NOTRELEASED' $script:M1 '08:11'), (New-Copy 'g1\a6' 'NOTRELEASED' $script:M1 '08:11'), (New-Copy 'g1\a7' 'NOTRELEASED' $script:M1 '08:11')
        )
        $script:Lookup2 = @((New-Copy 'g2\b1' 'REQUESTED' $script:M2 '09:00'), (New-Copy 'g2\b2' 'NOTRELEASED' $script:M2 '09:00'), (New-Copy 'g2\b3' 'NOTRELEASED' $script:M2 '09:00'), (New-Copy 'g2\b4' 'NOTRELEASED' $script:M2 '09:00'))
    }
    It 'groups 5 rows into 3 messages with the earliest Received and a pending ExportIdentity' {
        $g = @(Group-RrMessages $script:PendingRows @{ $script:M1 = $script:Lookup1; $script:M2 = $script:Lookup2 })
        $g.Count | Should -Be 3
        $g[0].Key | Should -Be $script:M1
        $g[0].Received | Should -Be ([datetime]'2026-11-25 08:10')
        $g[0].ExportIdentity | Should -Be 'g1\a1'
        $g[0].CopiesText | Should -Be "2 pending $($script:Dot) 2 released $($script:Dot) 3 not requested"
        $g[0].HasReleasedCopy | Should -BeTrue
        $g[0].RecipientCount | Should -Be 7
        $g[0].Status | Should -Be 'Pending'
        $g[0].Counts.Pending | Should -Be 2
        $g[1].Key | Should -Be $script:M2
        $g[1].CopiesText | Should -Be "1 pending $($script:Dot) 3 not requested"
        $g[1].HasReleasedCopy | Should -BeFalse
        $g[1].RecipientCount | Should -Be 4
        # no MessageId: the key is the identity before the backslash, and only the rows already returned are used
        $g[2].Key | Should -Be 'g3'
        $g[2].Received | Should -Be ([datetime]'2026-11-25 10:00')
        $g[2].CopiesText | Should -Be '2 pending'
        $g[2].RecipientCount | Should -Be 2
        $g[2].Sender | Should -Be 'billing@invoice-pay.example'
        $g[2].Subject | Should -Be 'Subject of '
        $g[2].QuarantineTypes | Should -Be 'Phish'
        $g[2].Expires | Should -Be ([datetime]'2026-12-25')
        @($g | ForEach-Object { $_.PSObject.Properties.Name } | Select-Object -Unique) | Should -Be @('Key', 'ExportIdentity', 'MessageId', 'Received', 'Sender', 'Recipients', 'Subject', 'QuarantineTypes', 'Expires', 'Counts', 'CopiesText', 'Status', 'HasReleasedCopy', 'RecipientCount')
    }
    It 'carries the Message-ID of the rows already returned, for automatic linking' {
        $look = @((New-Copy 'g9\x1' 'REQUESTED' '<m9@x.example>' '08:00'))
        @(Group-RrMessages @((New-Copy 'g9\x1' 'REQUESTED' '<m9@x.example>' '08:00')) @{ '<m9@x.example>' = $look })[0].MessageId | Should -BeExactly '<m9@x.example>'
        @(Group-RrMessages @((New-Copy 'g3\x1' 'REQUESTED' '' '08:00')) @{})[0].MessageId | Should -BeExactly ''
    }
    It 'prefers a pending copy for the export, even when the first row is not pending' {
        $rows = @((New-Copy 'g9\x1' 'RELEASED' '<m9@x.example>' '08:00' $true))
        $look = @((New-Copy 'g9\x1' 'RELEASED' '<m9@x.example>' '08:00' $true), (New-Copy 'g9\x2' 'REQUESTED' '<m9@x.example>' '08:05'))
        $g = @(Group-RrMessages $rows @{ '<m9@x.example>' = $look })
        $g[0].ExportIdentity | Should -Be 'g9\x2'
        $g[0].Status | Should -Be 'Pending'
        $g[0].Received | Should -Be ([datetime]'2026-11-25 08:00')
    }
    It 'gives Released or Denied for a message with no pending copy, by the larger count, and the first copy to export' {
        $rel = @(Group-RrMessages @((New-Copy 'g5\1' 'RELEASED' '<m5@x.example>' '08:00'), (New-Copy 'g5\2' 'RELEASED' '<m5@x.example>' '08:01')) @{})
        $rel[0].Status | Should -Be 'Released'
        $rel[0].ExportIdentity | Should -Be 'g5\1'
        $rel[0].HasReleasedCopy | Should -BeTrue
        $den = @(Group-RrMessages @((New-Copy 'g6\1' 'DENIED' '<m6@x.example>'), (New-Copy 'g6\2' 'DENIED' '<m6@x.example>')) @{})
        $den[0].Status | Should -Be 'Denied'
        $den[0].HasReleasedCopy | Should -BeFalse
        $mix = @(Group-RrMessages @((New-Copy 'g7\1' 'DENIED' '<m7@x.example>'), (New-Copy 'g7\2' 'RELEASED' '<m7@x.example>'), (New-Copy 'g7\3' 'RELEASED' '<m7@x.example>')) @{})
        $mix[0].Status | Should -Be 'Released'
    }
    It 'marks the copies unknown when the lookup failed, and keeps the group' {
        $g = @(Group-RrMessages $script:PendingRows @{ $script:M1 = $script:Lookup1; $script:M2 = $null })
        $g.Count | Should -Be 3
        $g[1].Counts.Unknown | Should -BeTrue
        $g[1].CopiesText | Should -Be "1 pending $($script:Dot) other copies unknown"
        $g[1].ExportIdentity | Should -Be 'g2\b1'
        $g[0].Counts.Unknown | Should -BeFalse
    }
    It 'builds the Copies cell with a leading mark only when a copy was released, and the tooltip text' {
        $g = @(Group-RrMessages $script:PendingRows @{ $script:M1 = $script:Lookup1; $script:M2 = $script:Lookup2 })
        Get-RrCopiesCell $g[0] | Should -Be "! 2 pending $($script:Dot) 2 released $($script:Dot) 3 not requested"
        Get-RrCopiesCell $g[1] | Should -Be "1 pending $($script:Dot) 3 not requested"
        Get-RrRowTip $g[0] | Should -Be 'Released to 2 recipient(s) already. Decide for all copies in Defender.'
        Get-RrRowTip $g[1] | Should -Be ''
    }
}

Describe 'ReleaseRequests: Get-RrMessages (the listing step)' {
    BeforeAll {
        $script:Now = [datetime]'2026-11-26 12:00'
        function New-Msg($c) {
            [pscustomobject]@{
                Identity = $c.Identity; MessageId = $c.MessageId; ReleaseStatus = $c.ReleaseStatus; Released = $c.Released; ReceivedTime = $c.Received
                SenderAddress = $c.Sender; RecipientAddress = @('r@corp.example'); Subject = $c.Subject; QuarantineTypes = $c.QuarantineTypes; Expires = $c.Expires
            }
        }
        $script:Q1 = '<q1@invoice-pay.example>'; $script:Q2 = '<q2@parcel-track.example>'
        $script:PendingCopies = @((New-Copy 'q1\a1' 'REQUESTED' $script:Q1 '08:12'), (New-Copy 'q1\a2' 'REQUESTED' $script:Q1 '08:10'), (New-Copy 'q2\b1' 'REQUESTED' $script:Q2 '09:00'))
        $script:AllQ1 = @($script:PendingCopies[0], $script:PendingCopies[1], (New-Copy 'q1\a3' 'RELEASED' $script:Q1 '08:11' $true), (New-Copy 'q1\a4' 'NOTRELEASED' $script:Q1 '08:11'))
        $script:AllQ2 = @($script:PendingCopies[2], (New-Copy 'q2\b2' 'NOTRELEASED' $script:Q2 '09:00'))
    }
    It 'toggle off: one -ReleaseStatus Requested query plus one -MessageId lookup per message, nothing else' {
        Mock Get-QuarantineMessage { @($script:PendingCopies | ForEach-Object { New-Msg $_ }) } -ParameterFilter { $ReleaseStatus -eq 'Requested' }
        Mock Get-QuarantineMessage { @($script:AllQ1 | ForEach-Object { New-Msg $_ }) } -ParameterFilter { $MessageId -eq $script:Q1 }
        Mock Get-QuarantineMessage { @($script:AllQ2 | ForEach-Object { New-Msg $_ }) } -ParameterFilter { $MessageId -eq $script:Q2 }
        $res = Get-RrMessages -Days 5 -Now $script:Now
        Should -Invoke Get-QuarantineMessage -Times 1 -Exactly -ParameterFilter { $ReleaseStatus }
        Should -Invoke Get-QuarantineMessage -Times 1 -Exactly -ParameterFilter {
            $ReleaseStatus -eq 'Requested' -and $PageSize -eq 1000 -and $StartReceivedDate -eq $script:Now.AddDays(-5) -and $EndReceivedDate -eq $script:Now -and -not $RecipientAddress
        }
        Should -Invoke Get-QuarantineMessage -Times 0 -ParameterFilter { $ReleaseStatus -eq 'Released' -or $ReleaseStatus -eq 'Denied' }
        Should -Invoke Get-QuarantineMessage -Times 2 -Exactly -ParameterFilter { $MessageId }
        Should -Invoke Get-QuarantineMessage -Times 1 -Exactly -ParameterFilter { $MessageId -eq $script:Q1 }
        Should -Invoke Get-QuarantineMessage -Times 1 -Exactly -ParameterFilter { $MessageId -eq $script:Q2 }
        Should -Invoke Get-QuarantineMessage -Times 0 -ParameterFilter { $ReleaseStatus -and $MessageId }
        $res.RawPending | Should -Be 3
        $res.Handled | Should -BeFalse
        @($res.Messages).Count | Should -Be 2
        $res.Messages[0].CopiesText | Should -Be "2 pending $([char]0x00B7) 1 released $([char]0x00B7) 1 not requested"
        $res.Messages[0].HasReleasedCopy | Should -BeTrue
        $res.Messages[1].CopiesText | Should -Be "1 pending $([char]0x00B7) 1 not requested"
    }
    It 'toggle on: also queries Released and Denied with the same window and recipient' {
        $released = @((New-Copy 'q3\r1' 'RELEASED' '<q3@x.example>' '07:00' $true))
        $denied = @((New-Copy 'q4\d1' 'DENIED' '<q4@x.example>' '07:30'))
        Mock Get-QuarantineMessage { @($script:PendingCopies | ForEach-Object { New-Msg $_ }) } -ParameterFilter { $ReleaseStatus -eq 'Requested' }
        Mock Get-QuarantineMessage { @($released | ForEach-Object { New-Msg $_ }) } -ParameterFilter { $ReleaseStatus -eq 'Released' }
        Mock Get-QuarantineMessage { @($denied | ForEach-Object { New-Msg $_ }) } -ParameterFilter { $ReleaseStatus -eq 'Denied' }
        Mock Get-QuarantineMessage { @($script:AllQ1 | ForEach-Object { New-Msg $_ }) } -ParameterFilter { $MessageId -eq $script:Q1 }
        Mock Get-QuarantineMessage { @($script:AllQ2 | ForEach-Object { New-Msg $_ }) } -ParameterFilter { $MessageId -eq $script:Q2 }
        Mock Get-QuarantineMessage { @($released | ForEach-Object { New-Msg $_ }) } -ParameterFilter { $MessageId -eq '<q3@x.example>' }
        Mock Get-QuarantineMessage { @($denied | ForEach-Object { New-Msg $_ }) } -ParameterFilter { $MessageId -eq '<q4@x.example>' }
        $res = Get-RrMessages -Days 5 -Recipient ' r@corp.example ' -IncludeHandled -Now $script:Now
        foreach ($st in 'Requested', 'Released', 'Denied') {
            Should -Invoke Get-QuarantineMessage -Times 1 -Exactly -ParameterFilter {
                $ReleaseStatus -eq $st -and $PageSize -eq 1000 -and $StartReceivedDate -eq $script:Now.AddDays(-5) -and $EndReceivedDate -eq $script:Now -and $RecipientAddress -eq 'r@corp.example'
            }
        }
        Should -Invoke Get-QuarantineMessage -Times 4 -Exactly -ParameterFilter { $MessageId }
        $res.Handled | Should -BeTrue
        @($res.Messages).Count | Should -Be 4
        @($res.Messages | ForEach-Object { $_.Status }) | Should -Be @('Pending', 'Pending', 'Released', 'Denied')
        $res.Messages[2].ExportIdentity | Should -Be 'q3\r1'
    }
    It 'a copy with REQUESTED but Released = true is not pending, and the cap counts the raw query rows' {
        Mock Get-QuarantineMessage { @((New-Copy 'q8\a1' 'REQUESTED' '<q8@x.example>' '08:00' $true), (New-Copy 'q9\a1' 'REQUESTED' '<q9@x.example>' '08:00') | ForEach-Object { New-Msg $_ }) } -ParameterFilter { $ReleaseStatus -eq 'Requested' }
        Mock Get-QuarantineMessage { } -ParameterFilter { $MessageId }
        $res = Get-RrMessages -Days 5 -Now $script:Now
        @($res.Messages).Count | Should -Be 1
        $res.Messages[0].Key | Should -Be '<q9@x.example>'
        $res.RawPending | Should -Be 2
        Mock Get-QuarantineMessage { 1..1000 | ForEach-Object { New-Msg (New-Copy "qc$_\a" 'REQUESTED' '') } } -ParameterFilter { $ReleaseStatus -eq 'Requested' }
        (Get-RrMessages -Days 5 -Now $script:Now).RawPending | Should -Be 1000
    }
    It 'skips the lookup when there is no MessageId and uses the rows already returned' {
        Mock Get-QuarantineMessage { @((New-Copy 'n1\a1' 'REQUESTED' ''), (New-Copy 'n1\a2' 'REQUESTED' '')) | ForEach-Object { New-Msg $_ } } -ParameterFilter { $ReleaseStatus -eq 'Requested' }
        Mock Get-QuarantineMessage { throw 'must not be called' } -ParameterFilter { $MessageId }
        $res = Get-RrMessages -Days 5 -Now $script:Now
        Should -Invoke Get-QuarantineMessage -Times 0 -ParameterFilter { $MessageId }
        @($res.Messages).Count | Should -Be 1
        $res.Messages[0].CopiesText | Should -Be '2 pending'
        $res.Messages[0].Counts.Unknown | Should -BeFalse
    }
    It 'surfaces session expiry during copy lookups' {
        Mock Get-QuarantineMessage { @($script:PendingCopies | ForEach-Object { New-Msg $_ }) } -ParameterFilter { $ReleaseStatus -eq 'Requested' }
        Mock Get-QuarantineMessage { throw 'access token is expired' } -ParameterFilter { $MessageId }
        { Get-RrMessages -Days 5 -Now $script:Now } | Should -Throw '*access token is expired*'
    }
    It 'a failed -MessageId lookup keeps the message and marks other copies unknown' {
        Mock Get-QuarantineMessage { @($script:PendingCopies | ForEach-Object { New-Msg $_ }) } -ParameterFilter { $ReleaseStatus -eq 'Requested' }
        Mock Get-QuarantineMessage { @($script:AllQ1 | ForEach-Object { New-Msg $_ }) } -ParameterFilter { $MessageId -eq $script:Q1 }
        Mock Get-QuarantineMessage { throw 'throttled: simulated' } -ParameterFilter { $MessageId -eq $script:Q2 }
        $res = Get-RrMessages -Days 5 -Now $script:Now
        @($res.Messages).Count | Should -Be 2
        $res.Messages[1].CopiesText | Should -Be "1 pending $([char]0x00B7) other copies unknown"
        $res.Messages[1].Counts.Unknown | Should -BeTrue
        $res.Messages[1].ExportIdentity | Should -Be 'q2\b1'
        $res.Messages[0].Counts.Unknown | Should -BeFalse
    }
    It 'a failing main query throws, so the dialog shows the error' {
        Mock Get-QuarantineMessage { throw 'no access: simulated' } -ParameterFilter { $ReleaseStatus -eq 'Requested' }
        { Get-RrMessages -Days 5 -Now $script:Now } | Should -Throw '*no access: simulated*'
    }
    It 'reports the lookup progress through $State' {
        $State = [hashtable]::Synchronized(@{})
        Mock Get-QuarantineMessage { @($script:PendingCopies | ForEach-Object { New-Msg $_ }) } -ParameterFilter { $ReleaseStatus -eq 'Requested' }
        Mock Get-QuarantineMessage { @($script:AllQ1 | ForEach-Object { New-Msg $_ }) } -ParameterFilter { $MessageId -eq $script:Q1 }
        Mock Get-QuarantineMessage { @($script:AllQ2 | ForEach-Object { New-Msg $_ }) } -ParameterFilter { $MessageId -eq $script:Q2 }
        $null = Get-RrMessages -Days 5 -Now $script:Now
        $State.Progress | Should -Be 'Checking other copies (2 of 2)...'
    }
    It 'exports one copy per selected message: the pending ExportIdentity, one ZIP each' {
        $inc = Join-Path $TestDrive 'per-message-incoming'
        Mock Get-QuarantineMessage { @($script:PendingCopies | ForEach-Object { New-Msg $_ }) } -ParameterFilter { $ReleaseStatus -eq 'Requested' }
        Mock Get-QuarantineMessage { @($script:AllQ1 | ForEach-Object { New-Msg $_ }) } -ParameterFilter { $MessageId -eq $script:Q1 }
        Mock Get-QuarantineMessage { @($script:AllQ2 | ForEach-Object { New-Msg $_ }) } -ParameterFilter { $MessageId -eq $script:Q2 }
        $b64 = [Convert]::ToBase64String((New-TestZip -Flags 1 -Aes))
        Mock Export-QuarantineMessage { [pscustomobject]@{ Eml = $b64 } }
        $msgs = @((Get-RrMessages -Days 5 -Now $script:Now).Messages)
        $msgs.Count | Should -Be 2
        foreach ($m in $msgs) {
            (Save-RrExport -Identity $m.ExportIdentity -Received $m.Received -Password (New-SecurePw 'x') -Incoming $inc).Status | Should -Be 'Saved'
        }
        Should -Invoke Export-QuarantineMessage -Times 2 -Exactly
        Should -Invoke Export-QuarantineMessage -Times 1 -Exactly -ParameterFilter { $Identity -eq 'q1\a1' }
        Should -Invoke Export-QuarantineMessage -Times 1 -Exactly -ParameterFilter { $Identity -eq 'q2\b1' }
        Should -Invoke Export-QuarantineMessage -Times 0 -ParameterFilter { $Identity -eq 'q1\a2' -or $Identity -eq 'q1\a3' }
        $files = @(Get-ChildItem -LiteralPath $inc -File | ForEach-Object { $_.Name } | Sort-Object)
        $files.Count | Should -Be 2
        $files | Should -Be @((Get-RrFileName $msgs[0].Received 'q1\a1'), (Get-RrFileName $msgs[1].Received 'q2\b1') | Sort-Object)
        $files[0] | Should -Match '^20261125-08\d\d-[0-9a-f]{10}\.zip$'
    }
}

Describe 'ReleaseRequests: aggregated and per-recipient shapes' {
    It 'weights an aggregated row by RecipientCount or the address list, and a per-recipient row as one' {
        $agg = New-Copy 'a1\1' 'REQUESTED' '<agg@x.example>'
        $agg | Add-Member RecipientCount 5
        Get-RrCopyWeight $agg | Should -Be 5
        $addr = New-Copy 'a1\2' 'REQUESTED' '<agg2@x.example>'
        $addr | Add-Member RecipientAddress @('a@corp.example', 'b@corp.example', 'c@corp.example')
        Get-RrCopyWeight $addr | Should -Be 3
        Get-RrCopyWeight (New-Copy 'p\1') | Should -Be 1
        $zero = New-Copy 'p\2'; $zero | Add-Member RecipientCount 0; $zero | Add-Member RecipientAddress @()
        Get-RrCopyWeight $zero | Should -Be 1
        (ConvertTo-RrRow ([pscustomobject]@{ Identity = 'a\b'; RecipientCount = 5; RecipientAddress = @('x@corp.example') })).RecipientCount | Should -Be 5
        (ConvertTo-RrRow ([pscustomobject]@{ Identity = 'a\b'; RecipientAddress = @() })).RecipientCount | Should -Be 1
    }
    It '(a) aggregated: one row with RecipientCount 5 and REQUESTED is one message with 5 pending' {
        $agg = New-Copy 'ag\1' 'REQUESTED' '<agg@x.example>'
        $agg | Add-Member RecipientCount 5
        $g = @(Group-RrMessages @($agg) @{})
        $g.Count | Should -Be 1
        $g[0].Counts.Pending | Should -Be 5
        $g[0].RecipientCount | Should -Be 5
        $g[0].CopiesText | Should -Be '5 pending'
        $g[0].ExportIdentity | Should -Be 'ag\1'
    }
    It '(b) per-recipient: 3 rows with one MessageId, one with an empty RecipientAddress, are one message' {
        $rows = @(
            (New-Copy 'pr\a' 'REQUESTED' '<pr@x.example>'), (New-Copy 'pr\b' 'REQUESTED' '<pr@x.example>'), (New-Copy 'pr\c' 'REQUESTED' '<pr@x.example>')
        )
        $rows[0] | Add-Member RecipientAddress @('a@corp.example'); $rows[1] | Add-Member RecipientAddress @('b@corp.example'); $rows[2] | Add-Member RecipientAddress @()
        $g = @(Group-RrMessages $rows @{})
        $g.Count | Should -Be 1
        $g[0].CopiesText | Should -Be '3 pending'
        $g[0].RecipientCount | Should -Be 3
    }
    It '(c) mixed: an aggregated released entry and per-recipient pending ones add up' {
        $rel = New-Copy 'mx\r' 'RELEASED' '<mx@x.example>' '08:00' $true
        $rel | Add-Member RecipientCount 4
        $look = @($rel, (New-Copy 'mx\p1' 'REQUESTED' '<mx@x.example>' '08:05'), (New-Copy 'mx\p2' 'REQUESTED' '<mx@x.example>' '08:06'))
        $g = @(Group-RrMessages @($look[1], $look[2]) @{ '<mx@x.example>' = $look })
        $g.Count | Should -Be 1
        $g[0].CopiesText | Should -Be "2 pending $([char]0x00B7) 4 released"
        $g[0].HasReleasedCopy | Should -BeTrue
        $g[0].ExportIdentity | Should -Be 'mx\p1'
    }
    BeforeAll { function New-Msg($c) { [pscustomobject]@{ Identity = $c.Identity; MessageId = $c.MessageId; ReleaseStatus = $c.ReleaseStatus; Released = $c.Released; ReceivedTime = $c.Received; SenderAddress = $c.Sender; RecipientAddress = @(); Subject = $c.Subject; QuarantineTypes = $c.QuarantineTypes; Expires = $c.Expires } } }
    It 'passes the MessageId, angle brackets included, to -MessageId unchanged' {
        $mid = '<CAF=weird+id.1@mail.example.com>'
        Mock Get-QuarantineMessage { New-Msg (New-Copy 'br\1' 'REQUESTED' $mid) } -ParameterFilter { $ReleaseStatus -eq 'Requested' }
        Mock Get-QuarantineMessage { New-Msg (New-Copy 'br\1' 'REQUESTED' $mid) } -ParameterFilter { $MessageId }
        $null = Get-RrMessages -Days 5
        Should -Invoke Get-QuarantineMessage -Times 1 -Exactly -ParameterFilter { $MessageId -ceq $mid }
    }
}

Describe 'ReleaseRequests: ZIP checks' {
    It 'decodes the Base64 export back to the same bytes' {
        $zip = New-TestZip -Flags 1
        $b64 = [Convert]::ToBase64String($zip)
        $back = [Convert]::FromBase64String($b64)
        $back.Length | Should -Be $zip.Length
        (Test-RrZipBytes $back).Ok | Should -BeTrue
        $eml = [Convert]::FromBase64String([Convert]::ToBase64String([System.Text.Encoding]::ASCII.GetBytes('From: a@b.example')))
        [System.Text.Encoding]::ASCII.GetString($eml) | Should -Be 'From: a@b.example'
    }
    It 'accepts an encrypted archive (flag bit 0) and the AES variant (method 99, extra 0x9901)' {
        $r = Test-RrZipBytes (New-TestZip -Flags 1)
        $r.Ok | Should -BeTrue
        $r.Reason | Should -Be ''
        (Test-RrZipBytes (New-TestZip -Flags 1 -Aes)).Ok | Should -BeTrue
        (Test-RrZipBytes (New-TestZip -Flags 1, 9 -Aes)).Ok | Should -BeTrue
    }
    It 'rejects an unencrypted ZIP' {
        $r = Test-RrZipBytes (New-PlainZip)
        $r.Ok | Should -BeFalse
        $r.Reason | Should -Match 'not password-protected'
        (Test-RrZipBytes (New-TestZip -Flags 0)).Ok | Should -BeFalse
    }
    It 'rejects a non-ZIP, an eml text, a truncated archive, an empty input and null' {
        (Test-RrZipBytes ([System.Text.Encoding]::ASCII.GetBytes('From: a@b.example'))).Ok | Should -BeFalse
        $zip = New-TestZip -Flags 1
        $cut = New-Object byte[] ($zip.Length - 30)
        [Array]::Copy($zip, $cut, $cut.Length)
        $r = Test-RrZipBytes $cut
        $r.Ok | Should -BeFalse
        $r.Reason | Should -Match 'incomplete'
        (Test-RrZipBytes (New-TestZip -Flags 1 -NoEocd)).Ok | Should -BeFalse
        (Test-RrZipBytes (New-Object byte[] 0)).Ok | Should -BeFalse
        (Test-RrZipBytes $null).Ok | Should -BeFalse
        $junk = New-Object byte[] 200
        [Array]::Copy([byte[]](0x50, 0x4B, 3, 4), $junk, 4)
        (Test-RrZipBytes $junk).Ok | Should -BeFalse
    }
    It 'rejects an archive where one entry is not encrypted' {
        $r = Test-RrZipBytes (New-TestZip -Flags 1, 0)
        $r.Ok | Should -BeFalse
        $r.Reason | Should -Match 'not password-protected'
    }
    It 'summarizes structure only' {
        $s = Get-RrZipSummary (New-TestZip -Flags 1, 9 -Aes)
        $s.Signature | Should -Be '504b0304'
        $s.IsZip | Should -BeTrue
        $s.EocdFound | Should -BeTrue
        $s.EntryCount | Should -Be 2
        $s.Entries[0].Flag | Should -Be '0x0001'
        $s.Entries[1].Flag | Should -Be '0x0009'
        $s.Entries[0].Method | Should -Be 99
        $s.Entries[0].AesExtra | Should -BeTrue
        $s.Entries[0].CompressedSize | Should -BeGreaterThan 0
        $s.Entries[0].UncompressedSize | Should -BeGreaterThan 0
        (Get-RrZipSummary (New-TestZip -Flags 1)).Entries[0].AesExtra | Should -BeFalse
        (Get-RrZipSummary (New-TestZip -Flags 1)).Entries[0].Method | Should -Be 0
        $names = @($s.PSObject.Properties.Name)
        $names | Should -Be @('Signature', 'Length', 'IsZip', 'EocdFound', 'EntryCount', 'Entries')
        @($s.Entries[0].PSObject.Properties.Name) | Should -Be @('Flag', 'Method', 'CompressedSize', 'UncompressedSize', 'AesExtra')
    }
    It 'never returns entry names, comments or content bytes' {
        $zip = New-TestZip -Flags 1 -Aes
        $s = Get-RrZipSummary $zip
        $json = $s | ConvertTo-Json -Depth 6
        $text = (Format-RrZipSummary $s) + $json + (($s | Out-String))
        $text | Should -Not -Match 'SENTINEL'
        $text | Should -Not -Match '7f3a'
        $text | Should -Not -Match 'entry-name'
        $text | Should -Not -Match 'content-bytes'
        $text | Should -Not -Match 'zip-comment'
        (Get-RrZipSummary (New-PlainZip) | ConvertTo-Json -Depth 6) | Should -Not -Match 'SENTINEL'
    }
    It 'returns only signature, length and "not a ZIP" for other input, and survives garbage' {
        $s = Get-RrZipSummary ([System.Text.Encoding]::ASCII.GetBytes('From: a@b.example'))
        @($s.PSObject.Properties.Name) | Should -Be @('Signature', 'Length', 'IsZip', 'Note')
        $s.IsZip | Should -BeFalse
        $s.Note | Should -Be 'not a ZIP'
        $s.Length | Should -Be 17
        $s.Signature | Should -Be '46726f6d'
        (Get-RrZipSummary (New-Object byte[] 0)).Note | Should -Be 'not a ZIP'
        (Get-RrZipSummary $null).Length | Should -Be 0
        $rand = New-Object byte[] 5000
        (New-Object System.Random 7).NextBytes($rand)
        [Array]::Copy([byte[]](0x50, 0x4B, 3, 4), $rand, 4)
        { Get-RrZipSummary $rand } | Should -Not -Throw
        (Get-RrZipSummary $rand).EocdFound | Should -BeFalse
        $half = [byte[]](New-TestZip -Flags 1)[0..60]
        (Get-RrZipSummary $half).EocdFound | Should -BeFalse
    }
    It 'formats the summary as plain text for the Copy button' {
        $text = Format-RrZipSummary (Get-RrZipSummary (New-TestZip -Flags 1 -Aes))
        $text | Should -Match 'Signature \(first 4 bytes\): 504b0304'
        $text | Should -Match 'Entry 1: flag 0x0001, method 99'
        $text | Should -Match 'AES extra field yes'
        (Format-RrZipSummary (Get-RrZipSummary ([byte[]](1, 2, 3, 4, 5)))) | Should -Match 'not a ZIP'
    }
}

Describe 'ReleaseRequests: file names' {
    It 'is yyyyMMdd-HHmm plus 10 hex chars of the SHA-256 of the identity' {
        $id = '00000000-0000-4000-8000-000000000001\00000000-0000-4000-8000-0000000000a1'
        $name = Get-RrFileName ([datetime]'2026-11-25 08:12') $id
        $name | Should -Match '^\d{8}-\d{4}-[0-9a-f]{10}\.zip$'
        $name | Should -Match '^20261125-0812-'
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $hex = (($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($id)) | ForEach-Object { $_.ToString('x2') }) -join '').Substring(0, 10)
        $sha.Dispose()
        $name | Should -Be "20261125-0812-$hex.zip"
    }
    It 'differs when only the second GUID differs, and carries no sender or subject text' {
        $a = Get-RrFileName ([datetime]'2026-11-25 08:12') '00000000-0000-4000-8000-000000000001\00000000-0000-4000-8000-0000000000a1'
        $b = Get-RrFileName ([datetime]'2026-11-25 08:12') '00000000-0000-4000-8000-000000000001\00000000-0000-4000-8000-0000000000a2'
        $a | Should -Not -Be $b
        $a | Should -Not -Match 'billing|invoice|example'
    }
    It 'uses the invariant culture for the date' {
        $old = [System.Threading.Thread]::CurrentThread.CurrentCulture
        try {
            [System.Threading.Thread]::CurrentThread.CurrentCulture = [System.Globalization.CultureInfo]::GetCultureInfo('ar-SA')
            (Get-RrFileName ([datetime]'2026-11-25 08:12') 'x') | Should -Match '^20261125-0812-'
        } finally { [System.Threading.Thread]::CurrentThread.CurrentCulture = $old }
    }
}

Describe 'ReleaseRequests: Save-RrExport' {
    BeforeEach {
        $script:OldTemp = $env:TEMP; $script:OldTmp = $env:TMP
        $script:Case = [guid]::NewGuid().ToString('N')
        $script:FakeTemp = Join-Path $TestDrive ('redirected-temp-' + $script:Case)
        $script:Inc = Join-Path $TestDrive ('Incoming-' + $script:Case)
        [void][System.IO.Directory]::CreateDirectory($script:FakeTemp)
        [void][System.IO.Directory]::CreateDirectory($script:Inc)
        $env:TEMP = $script:FakeTemp; $env:TMP = $script:FakeTemp
        $script:Id = '00000000-0000-4000-8000-000000000001\00000000-0000-4000-8000-0000000000a1'
        $script:Rec = [datetime]'2026-11-25 08:12'
    }
    AfterEach {
        $env:TEMP = $script:OldTemp; $env:TMP = $script:OldTmp
    }
    It 'saves a valid encrypted ZIP once, as the only file anywhere (Incoming and TEMP)' {
        $b64 = [Convert]::ToBase64String((New-TestZip -Flags 1 -Aes))
        Mock Export-QuarantineMessage { [pscustomobject]@{ Eml = $b64 } }
        $watch = Start-RrWatch @($script:Inc, $script:FakeTemp)
        $res = Save-RrExport -Identity $script:Id -Received $script:Rec -Password (New-SecurePw 'x') -Incoming $script:Inc
        $names = Stop-RrWatch $watch
        $res.Status | Should -Be 'Saved'
        $res.FileName | Should -Match '^\d{8}-\d{4}-[0-9a-f]{10}\.zip$'
        $names.Count | Should -BeGreaterThan 0
        foreach ($n in $names) { $n | Should -Match '(\.zip|\Aqra-[0-9a-f]{32}\.qra-part)\z' -Because 'it is written under a temporary name, then renamed' }
        @(Get-ChildItem -LiteralPath $script:FakeTemp -Recurse -File).Count | Should -Be 0
        @(Get-ChildItem -LiteralPath $script:Inc -File).Name | Should -Be @($res.FileName)
        (Test-RrZipBytes ([IO.File]::ReadAllBytes((Join-Path $script:Inc $res.FileName)))).Ok | Should -BeTrue
        Should -Invoke Export-QuarantineMessage -Times 1 -Exactly -ParameterFilter {
            $Identity -eq $script:Id -and $CompressOutput -and $Password -is [securestring] -and $ReasonForExport -eq 'Offline review with Quarantine Review Assistant'
        }
    }
    It 'writes nothing when the export is not an encrypted ZIP (plain ZIP, eml text, junk)' {
        foreach ($bad in @((New-PlainZip), [System.Text.Encoding]::ASCII.GetBytes('From: a@b.example'), (New-Object byte[] 0))) {
            $b64 = [Convert]::ToBase64String($bad)
            Mock Export-QuarantineMessage { [pscustomobject]@{ Eml = $b64 } }
            $watch = Start-RrWatch @($script:Inc, $script:FakeTemp)
            $res = Save-RrExport -Identity $script:Id -Received $script:Rec -Password (New-SecurePw 'x') -Incoming $script:Inc
            $names = Stop-RrWatch $watch
            $res.Status | Should -BeIn @('Rejected', 'Failed')
            $names.Count | Should -Be 0
            @(Get-ChildItem -LiteralPath $script:Inc -Force).Count | Should -Be 0
            @(Get-ChildItem -LiteralPath $script:FakeTemp -Force).Count | Should -Be 0
        }
        $b64 = [Convert]::ToBase64String((New-PlainZip))
        Mock Export-QuarantineMessage { [pscustomobject]@{ Eml = $b64 } }
        $res = Save-RrExport -Identity $script:Id -Received $script:Rec -Password (New-SecurePw 'x') -Incoming $script:Inc
        $res.Status | Should -Be 'Rejected'
        $res.Summary.IsZip | Should -BeTrue
        ($res.Summary | ConvertTo-Json -Depth 6) | Should -Not -Match 'SENTINEL'
    }
    It 'rejects text that is not Base64 and an empty export' {
        Mock Export-QuarantineMessage { [pscustomobject]@{ Eml = '***not base64***' } }
        (Save-RrExport -Identity $script:Id -Received $script:Rec -Password (New-SecurePw 'x') -Incoming $script:Inc).Status | Should -Be 'Rejected'
        Mock Export-QuarantineMessage { [pscustomobject]@{ Eml = '' } }
        (Save-RrExport -Identity $script:Id -Received $script:Rec -Password (New-SecurePw 'x') -Incoming $script:Inc).Status | Should -Be 'Failed'
        Mock Export-QuarantineMessage { throw 'service unavailable' }
        $res = Save-RrExport -Identity $script:Id -Received $script:Rec -Password (New-SecurePw 'x') -Incoming $script:Inc
        $res.Status | Should -Be 'Failed'
        $res.Message | Should -Match 'service unavailable'
        @(Get-ChildItem -LiteralPath $script:Inc -Force).Count | Should -Be 0
    }
    It 'skips a message whose file is already in Incoming and leaves that file alone' {
        $b64 = [Convert]::ToBase64String((New-TestZip -Flags 1))
        Mock Export-QuarantineMessage { [pscustomobject]@{ Eml = $b64 } }
        $target = Join-Path $script:Inc (Get-RrFileName $script:Rec $script:Id)
        [IO.File]::WriteAllText($target, 'existing')
        $res = Save-RrExport -Identity $script:Id -Received $script:Rec -Password (New-SecurePw 'x') -Incoming $script:Inc
        $res.Status | Should -Be 'Exists'
        $res.FileName | Should -Be (Split-Path -Leaf $target)
        [IO.File]::ReadAllText($target) | Should -Be 'existing'
        @(Get-ChildItem -LiteralPath $script:Inc -Force).Count | Should -Be 1
    }
    It 'creates the Incoming folder only when there is something to save' {
        $missing = Join-Path $TestDrive 'not-there-yet'
        Mock Export-QuarantineMessage { [pscustomobject]@{ Eml = [Convert]::ToBase64String((New-PlainZip)) } }
        (Save-RrExport -Identity $script:Id -Received $script:Rec -Password (New-SecurePw 'x') -Incoming $missing).Status | Should -Be 'Rejected'
        Test-Path -LiteralPath $missing | Should -BeFalse
        $b64 = [Convert]::ToBase64String((New-TestZip -Flags 1))
        Mock Export-QuarantineMessage { [pscustomobject]@{ Eml = $b64 } }
        (Save-RrExport -Identity $script:Id -Received $script:Rec -Password (New-SecurePw 'x') -Incoming $missing).Status | Should -Be 'Saved'
        Test-Path -LiteralPath $missing | Should -BeTrue
    }
    It 'rejects boolean-like Incoming folder path <Bad> without calling Exchange or creating a folder' -ForEach @(
        @{ Bad = 'True' }
        @{ Bad = 'False' }
        @{ Bad = '$true' }
        @{ Bad = '  ' }
    ) {
        $cwd = Join-Path $TestDrive ('rr-bad-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Force -Path $cwd | Out-Null
        Mock Export-QuarantineMessage { throw 'must not call Export-QuarantineMessage' }
        Push-Location -LiteralPath $cwd
        try {
            $res = Save-RrExport -Identity $script:Id -Received $script:Rec -Password (New-SecurePw 'x') -Incoming $Bad
        } finally { Pop-Location }
        $res.Status | Should -Be 'Failed'
        $res.Message | Should -Match 'Invalid Incoming folder path'
        Test-Path -LiteralPath (Join-Path $cwd 'True') | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $cwd 'False') | Should -BeFalse
    }
}

Describe 'ReleaseRequests: password handling' {
    It 'never shows the password in any output stream or in a transcript during list and export' {
        $b64 = [Convert]::ToBase64String((New-TestZip -Flags 1))
        Mock Export-QuarantineMessage { [pscustomobject]@{ Eml = $b64 } }
        Mock Get-QuarantineMessage { New-FakeMessage 1 }
        $inc = Join-Path $TestDrive 'pw-incoming'
        $log = Join-Path $TestDrive 'transcript.txt'
        $pw = New-SecurePw $script:PwSentinel
        Start-Transcript -LiteralPath $log | Out-Null
        try {
            $all = & {
                $rows = @(Get-RrRequests -Days 4)
                $VerbosePreference = 'Continue'; $DebugPreference = 'Continue'; $InformationPreference = 'Continue'
                $r = Save-RrExport -Identity $rows[0].Identity -Received $rows[0].Received -Password $pw -Incoming $inc
                $r
                $r | Format-List | Out-String
            } *>&1
        } finally { Stop-Transcript | Out-Null }
        ($all | Out-String) | Should -Not -Match $script:PwSentinel
        ($all | ConvertTo-Json -Depth 5 -WarningAction SilentlyContinue) | Should -Not -Match $script:PwSentinel
        [IO.File]::ReadAllText($log) | Should -Not -Match $script:PwSentinel
        Mock Export-QuarantineMessage { throw 'boom' }
        $r2 = Save-RrExport -Identity 'a\b' -Received ([datetime]'2026-11-25 08:12') -Password $pw -Incoming $inc
        ($r2 | Out-String) | Should -Not -Match $script:PwSentinel
    }
    It 'passes the password to the runspace as a variable, not as script text' {
        $src = [IO.File]::ReadAllText($script:RrPath)
        $src | Should -Match 'RrPassword = \$b\.Password'
        $src | Should -Match 'SetVariable\(\[string\]\$key'
        # the step script only refers to the variable
        $src | Should -Match 'Save-RrExport -Identity \$RrIdentity -Received \$RrReceived -Password \$RrPassword -Incoming \$RrIncoming'
    }
}

Describe 'ReleaseRequests: module state and install' {
    It 'reports a missing module with the install command' {
        Mock Get-Module { $null }
        Mock Find-RrOtherEngineModule { '' }
        $s = Get-RrModuleState
        $s.Installed | Should -BeFalse
        $s.Outdated | Should -BeFalse
        $s.OtherEngine | Should -Be ''
        $s.MinVersion | Should -Be '3.7.0'
        $s.Version | Should -Be ''
        $s.InstallCommand | Should -Be (Get-RrInstallCommand)
        $s.InstallCommand | Should -Match '^Install-Module ExchangeOnlineManagement -MinimumVersion 3\.7\.0 -Scope CurrentUser;'
        $s.InstallCommand | Should -Match '3\.7\.0'
        $s.InstallCommand | Should -Match 'Installed\. Close this window to return to Quarantine Review Assistant\.'
        $s.InstallCommand | Should -Match 'The install did not finish\. Read the message above, then close this window\.'
    }
    It 'treats a module older than 3.7.0 as not installed and reports it as outdated' {
        Mock Get-Module { [pscustomobject]@{ Name = 'ExchangeOnlineManagement'; Version = [version]'3.6.9' } }
        Mock Find-RrOtherEngineModule { '' }
        $s = Get-RrModuleState
        $s.Installed | Should -BeFalse
        $s.Outdated | Should -BeTrue
        $s.Version | Should -Be '3.6.9'
        $s.MinVersion | Should -Be '3.7.0'
    }
    It 'reports the highest installed version when 3.7.0 or later is present' {
        Mock Get-Module {
            [pscustomobject]@{ Name = 'ExchangeOnlineManagement'; Version = [version]'3.7.0' }
            [pscustomobject]@{ Name = 'ExchangeOnlineManagement'; Version = [version]'3.11.1' }
        }
        $s = Get-RrModuleState
        $s.Installed | Should -BeTrue
        $s.Outdated | Should -BeFalse
        $s.Version | Should -Be '3.11.1'
        (Get-RrConnectScript).ToString() | Should -Match '-MinimumVersion 3\.7\.0'
    }
    It 'accepts exactly version 3.7.0' {
        Mock Get-Module { [pscustomobject]@{ Name = 'ExchangeOnlineManagement'; Version = [version]'3.7.0' } }
        $s = Get-RrModuleState
        $s.Installed | Should -BeTrue
        $s.Outdated | Should -BeFalse
        $s.Version | Should -Be '3.7.0'
    }
    It 'detects ExchangeOnlineManagement installed only for the other PowerShell engine' {
        $otherRoot = Join-Path $TestDrive 'other-modules'
        $modDir = Join-Path $otherRoot 'ExchangeOnlineManagement\3.7.0'
        New-Item -ItemType Directory -Force -Path $modDir | Out-Null
        Set-Content -LiteralPath (Join-Path $modDir 'ExchangeOnlineManagement.psd1') -Value "@{ ModuleVersion = '3.7.0' }"
        Find-RrOtherEngineModule -CurrentEngine 'WindowsPowerShell' -SearchRoots @($otherRoot) | Should -Be 'PowerShell 7'
        Find-RrOtherEngineModule -CurrentEngine 'PowerShell7' -SearchRoots @($otherRoot) | Should -Be 'Windows PowerShell 5.1'
        Find-RrOtherEngineModule -CurrentEngine 'PowerShell7' -SearchRoots @(Join-Path $TestDrive 'empty-modules') | Should -Be ''
    }
    It 'starts a visible window using the engine returned by Get-QraPowerShellEngine without waiting' {
        foreach ($exe in @(
            'C:\Program Files\PowerShell\7\pwsh.exe',
            (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe')
        )) {
            $script:MockEngineExe = $exe
            Mock Get-QraPowerShellEngine { [pscustomobject]@{ Supported = $true; HostExe = $script:MockEngineExe; Engine = 'Test'; ErrorMessage = '' } }
            Mock Start-Process { [pscustomobject]@{ Id = 1; HasExited = $false } }
            $proc = Start-RrModuleInstall
            $proc.Id | Should -Be 1
            Should -Invoke Start-Process -Times 1 -Exactly -ParameterFilter {
                $FilePath -eq $exe -and $PassThru -and -not $Wait -and $ArgumentList.Count -eq 4 -and
                $ArgumentList[0] -eq '-NoProfile' -and $ArgumentList[1] -eq '-NoExit' -and $ArgumentList[2] -eq '-Command' -and $ArgumentList[3] -eq (Get-RrInstallCommand)
            }
            Should -Invoke Start-Process -Times 0 -ParameterFilter { $WindowStyle -or $Verb }
        }
    }
    It 'the install command and the script carry no forbidden switch' {
        $cmd = Get-RrInstallCommand
        $src = [IO.File]::ReadAllText($script:RrPath)
        foreach ($bad in '-Force', '-AllowClobber', '-SkipPublisherCheck', 'Set-PSRepository', '-InstallationPolicy', 'SecurityProtocol', 'Set-ExecutionPolicy', '-ExecutionPolicy', '-WindowStyle') {
            $cmd.Contains($bad) | Should -BeFalse -Because "install command contains $bad"
            $src.Contains($bad) | Should -BeFalse -Because "ReleaseRequests.ps1 contains $bad"
        }
    }
    It 'dot-sourcing opens no window and keeps the launcher variables' {
        $out = & {
            $Incoming = 'keep-incoming'; $Screenshot = 'keep-shot'
            . $script:RrPath
            "$Incoming|$Screenshot|$([System.Windows.Forms.Application]::OpenForms.Count)|$([bool](Get-Command Show-ReleaseRequestDialog -ErrorAction SilentlyContinue))"
        }
        $out | Should -Be 'keep-incoming|keep-shot|0|True'
    }
}

Describe 'ReleaseRequests: session' {
    BeforeEach { Initialize-RrStubs }
    AfterAll { Initialize-RrStubs }
    It 'runs steps in an STA runspace with variables set outside the script text' {
        $s = New-RrSession
        try {
            $s.Runspace.ApartmentState | Should -Be 'STA'
            $work = Invoke-RrStep $s { "$([System.Threading.Thread]::CurrentThread.GetApartmentState())|$Rr1" } @{ Rr1 = 'value-1' }
            $deadline = [DateTime]::UtcNow.AddSeconds(30)
            while (-not $work.Handle.IsCompleted -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 50 }
            $res = Complete-RrStep $work
            $res.Error | Should -BeNullOrEmpty
            @($res.Output)[0] | Should -Be 'STA|value-1'
            $res2 = Complete-RrStep $work
            $res2 | Should -Be $res
            $bad = Invoke-RrStep $s { throw 'step failed: simulated' } @{}
            while (-not $bad.Handle.IsCompleted) { Start-Sleep -Milliseconds 20 }
            (Complete-RrStep $bad).Error | Should -Match 'step failed: simulated'
        } finally { Close-RrSession $s }
    }
    It 'Close-RrSession calls Disconnect-ExchangeOnline in the runspace and is idempotent' {
        function global:Disconnect-ExchangeOnline { [CmdletBinding()] param([switch]$Confirm) $State.Disconnected = $true; $State.Calls = 1 + [int]$State.Calls }
        $s = New-RrSession -Functions @('Disconnect-ExchangeOnline')
        Close-RrSession $s
        $s.Closed | Should -BeTrue
        $s.State.Disconnected | Should -BeTrue
        Close-RrSession $s
        $s.State.Calls | Should -Be 1
        { Close-RrSession $null } | Should -Not -Throw
    }
    It 'Close-RrSession gives up after its timeout when Disconnect hangs' {
        function global:Disconnect-ExchangeOnline { [CmdletBinding()] param([switch]$Confirm) Start-Sleep -Seconds 30 }
        $s = New-RrSession -Functions @('Disconnect-ExchangeOnline')
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        Close-RrSession $s 1000
        $sw.Stop()
        $sw.ElapsedMilliseconds | Should -BeLessThan 3000
        $s.Closed | Should -BeTrue
    }
    It 'Close-RrSession stops a step that is still running (window closed during sign-in)' {
        function global:Disconnect-ExchangeOnline { [CmdletBinding()] param([switch]$Confirm) $State.Disconnected = $true }
        function global:Connect-ExchangeOnline { [CmdletBinding()] param([switch]$ShowBanner, [string[]]$CommandName) $null = $CommandName; Start-Sleep -Seconds 30 }
        $s = New-RrSession -Functions @('Connect-ExchangeOnline', 'Disconnect-ExchangeOnline')
        $null = Invoke-RrStep $s (Get-RrConnectScript) @{}
        Start-Sleep -Milliseconds 300
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        Close-RrSession $s 1500
        $sw.Stop()
        $sw.ElapsedMilliseconds | Should -BeLessThan 6000
        $s.State.Disconnected | Should -BeTrue
    }
    It 'a failing connect gives an error and no listing is requested' {
        function global:Connect-ExchangeOnline { [CmdletBinding()] param([switch]$ShowBanner, [string[]]$CommandName) $null = $CommandName; throw 'sign-in cancelled: simulated' }
        function global:Get-QuarantineMessage { [CmdletBinding()] param($ReleaseStatus, $PageSize, $StartReceivedDate, $EndReceivedDate, $RecipientAddress, $MessageId) $State.Listed = $true }
        $s = New-RrSession -Functions (@('Connect-ExchangeOnline', 'Get-QuarantineMessage') + (Get-RrSessionFunctionNames))
        try {
            $work = Invoke-RrStep $s (Get-RrConnectScript) @{}
            while (-not $work.Handle.IsCompleted) { Start-Sleep -Milliseconds 20 }
            $res = Complete-RrStep $work
            $res.Error | Should -Match 'sign-in cancelled: simulated'
            $s.State.ContainsKey('Listed') | Should -BeFalse
        } finally { Close-RrSession $s }
    }
    It 'lists and exports through the session functions' {
        $b64 = [Convert]::ToBase64String((New-TestZip -Flags 1))
        Invoke-Expression ("function global:Get-QuarantineMessage { [CmdletBinding()] param(`$ReleaseStatus, `$PageSize, `$StartReceivedDate, `$EndReceivedDate, `$RecipientAddress, `$MessageId) [pscustomobject]@{ Identity = 'a\b'; MessageId = ''; ReleaseStatus = 'REQUESTED'; Released = `$false; ReceivedTime = [datetime]'2026-11-25 08:11'; SenderAddress = 's@x.example'; RecipientAddress = @('r@corp.example'); Subject = 'S'; QuarantineTypes = 'Phish'; Expires = [datetime]'2026-12-25' } }")
        Invoke-Expression ("function global:Export-QuarantineMessage { [CmdletBinding()] param(`$Identity, [switch]`$CompressOutput, `$Password, `$ReasonForExport) [pscustomobject]@{ Eml = '$b64' } }")
        $s = New-RrSession -Functions (@('Get-QuarantineMessage', 'Export-QuarantineMessage') + (Get-RrSessionFunctionNames))
        $inc = Join-Path $TestDrive 'session-incoming'
        try {
            $w = Invoke-RrStep $s { Get-RrMessages -Days $RrDays -Recipient $RrRecipient -IncludeHandled:$RrHandled } @{ RrDays = 7; RrRecipient = ''; RrHandled = $false }
            while (-not $w.Handle.IsCompleted) { Start-Sleep -Milliseconds 20 }
            $payload = @((Complete-RrStep $w).Output | Where-Object { $_.PSObject.Properties['Messages'] })[-1]
            $rows = @($payload.Messages)
            $rows.Count | Should -Be 1
            $rows[0].Sender | Should -Be 's@x.example'
            $rows[0].CopiesText | Should -Be '1 pending'
            $s.State.Progress | Should -Be 'Checking other copies (1 of 1)...'
            $vars = @{ RrIdentity = [string]$rows[0].ExportIdentity; RrReceived = [datetime]$rows[0].Received; RrPassword = (New-SecurePw $script:PwSentinel); RrIncoming = $inc }
            $w2 = Invoke-RrStep $s { Save-RrExport -Identity $RrIdentity -Received $RrReceived -Password $RrPassword -Incoming $RrIncoming } $vars
            while (-not $w2.Handle.IsCompleted) { Start-Sleep -Milliseconds 20 }
            $r2 = Complete-RrStep $w2
            $r2.Error | Should -BeNullOrEmpty
            @($r2.Output)[-1].Status | Should -Be 'Saved'
            @(Get-ChildItem -LiteralPath $inc -File).Count | Should -Be 1
        } finally { Close-RrSession $s }
    }
}

Describe 'ReleaseRequests: dialog (child Windows PowerShell 5.1)' {
    BeforeAll {
        $script:ChildHead = @"
`$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
. '$($script:KitPath)'
[System.Windows.Forms.Application]::EnableVisualStyles()
. '$($script:RrPath)'
function Show-Offscreen(`$form) {
    `$form.ShowInTaskbar = `$false; `$form.Opacity = 0; `$form.StartPosition = 'Manual'
    `$form.Location = New-Object System.Drawing.Point(-32000, -32000)
    `$form.Show(); [System.Windows.Forms.Application]::DoEvents()
}
function Wait-Until([scriptblock]`$cond, [int]`$seconds = 40) {
    `$end = [DateTime]::UtcNow.AddSeconds(`$seconds)
    while (-not (& `$cond) -and [DateTime]::UtcNow -lt `$end) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 50 }
}
"@
    }
    It 'FormClosing signs out of the session and unhooks the install watcher; an exited install window re-checks the module' {
        $body = $script:ChildHead + @'
function Disconnect-ExchangeOnline { [CmdletBinding()] param([switch]$Confirm) $State.Disconnected = $true }
$script:Missing = $true
function Get-RrModuleState { [pscustomobject]@{ Installed = (-not $script:Missing); Version = '3.11.1'; InstallCommand = 'x' } }
$d = New-RrDialog -Incoming (Join-Path $env:TEMP 'qra-rr-none') -SessionFunctions @('Disconnect-ExchangeOnline') -NoAutoStart
Show-Offscreen $d.Form
$d.Module = Get-RrModuleState
Update-RrView $d
$sess = Get-RrDialogSession $d
# 1. the install window exits and the module is still missing
$p1 = [pscustomobject]@{ HasExited = $true; Disposed = $false }
$p1 | Add-Member ScriptMethod Dispose { $this.Disposed = $true }
$d.InstallProc = $p1; $d.InstallState = 'waiting'; $d.InstallWatch.Start()
Wait-Until { -not $d.InstallWatch.Enabled } 10
$after1 = @{ State = $d.InstallState; Msg = $d.InstallMsg; WatchOn = $d.InstallWatch.Enabled; Disposed = $p1.Disposed; ProcNull = ($null -eq $d.InstallProc) }
# 2. the window is still open when the dialog closes
$p2 = [pscustomobject]@{ HasExited = $false; Disposed = $false }
$p2 | Add-Member ScriptMethod Dispose { $this.Disposed = $true }
$d.InstallProc = $p2; $d.InstallState = 'waiting'; $d.InstallWatch.Start()
$d.Form.Close()
[pscustomobject]@{
    After1 = $after1; Disconnected = [bool]$sess.State.Disconnected; SessionClosed = $sess.Closed
    WatchOnAfterClose = $d.InstallWatch.Enabled; ProcNullAfterClose = ($null -eq $d.InstallProc); P2Disposed = $p2.Disposed; PollOn = $d.Poll.Enabled
} | ConvertTo-Json -Compress -Depth 4
'@
        $r = Get-ChildJson (Invoke-ChildPs $body)
        $r.After1.State | Should -Be 'failed'
        $r.After1.Msg | Should -Be 'The install did not complete. Check the PowerShell window output.'
        $r.After1.WatchOn | Should -BeFalse
        $r.After1.Disposed | Should -BeTrue
        $r.After1.ProcNull | Should -BeTrue
        $r.Disconnected | Should -BeTrue
        $r.SessionClosed | Should -BeTrue
        $r.WatchOnAfterClose | Should -BeFalse
        $r.ProcNullAfterClose | Should -BeTrue
        $r.P2Disposed | Should -BeTrue
        $r.PollOn | Should -BeFalse
    }
    It 'shows one-line Step 1 summaries for other-engine-only and outdated module states' {
        $body = $script:ChildHead + @'
$d = New-RrDialog -Incoming (Join-Path $env:TEMP 'qra-rr-none') -NoAutoStart
Show-Offscreen $d.Form
$d.Module = [pscustomobject]@{ Installed = $false; Outdated = $false; OtherEngine = 'Windows PowerShell 5.1'; Version = ''; MinVersion = '3.7.0'; InstallCommand = 'x' }
Update-RrView $d
$otherText = $d.Steps[0].Sum.Text
$d.Module = [pscustomobject]@{ Installed = $false; Outdated = $true; OtherEngine = ''; Version = '3.6.9'; MinVersion = '3.7.0'; InstallCommand = 'x' }
Update-RrView $d
$outdatedText = $d.Steps[0].Sum.Text
$d.Form.Close()
[pscustomobject]@{ Other = $otherText; Outdated = $outdatedText } | ConvertTo-Json -Compress
'@
        $r = Get-ChildJson (Invoke-ChildPs $body)
        $r.Other | Should -Be 'Installed for Windows PowerShell 5.1 only. Install it for this PowerShell engine (your account only, no admin rights).'
        $r.Outdated | Should -Be 'ExchangeOnlineManagement 3.6.9 is installed, but 3.7.0 or later is required.'
    }
    It 'a failed sign-in shows the error and a Retry button and never lists' {
        $body = $script:ChildHead + @'
function Connect-ExchangeOnline { [CmdletBinding()] param([switch]$ShowBanner, [string[]]$CommandName) throw 'sign-in cancelled: simulated' }
function Disconnect-ExchangeOnline { [CmdletBinding()] param([switch]$Confirm) $State.Disconnected = $true }
function Get-QuarantineMessage { [CmdletBinding()] param($ReleaseStatus, $PageSize, $StartReceivedDate, $EndReceivedDate, $RecipientAddress, $MessageId) $State.Listed = $true }
$d = New-RrDialog -Incoming (Join-Path $env:TEMP 'qra-rr-none') -SessionFunctions @('Connect-ExchangeOnline', 'Disconnect-ExchangeOnline', 'Get-QuarantineMessage') -NoAutoStart
Show-Offscreen $d.Form
$d.Module = [pscustomobject]@{ Installed = $true; Version = '9.9.9'; InstallCommand = '' }
Update-RrView $d
$d.Ctl.BSignIn.PerformClick()
Wait-Until { $d.ConnectState -ne 'working' }
$sess = $d.Session
$out = [pscustomobject]@{
    ConnectState = $d.ConnectState; Msg = $d.ConnectMsg; ButtonText = $d.Ctl.BSignIn.Text; ButtonVisible = $d.Ctl.BSignIn.Visible
    ErrLabel = $d.Ctl.LblConnectErr.Text; Listed = $sess.State.ContainsKey('Listed'); ListItems = $d.Ctl.List.Items.Count; ListState = $d.ListState
}
$d.Form.Close()
$out | Add-Member Disconnected ([bool]$sess.State.Disconnected)
$out | ConvertTo-Json -Compress
'@
        $r = Get-ChildJson (Invoke-ChildPs $body)
        $r.ConnectState | Should -Be 'failed'
        $r.Msg | Should -Match 'sign-in cancelled: simulated'
        $r.ErrLabel | Should -Match 'sign-in cancelled: simulated'
        $r.ButtonText | Should -Be 'Retry'
        $r.Listed | Should -BeFalse
        $r.ListItems | Should -Be 0
        $r.ListState | Should -Be 'idle'
        $r.Disconnected | Should -BeTrue
    }
    It 'signs in, lists with nothing ticked, saves only the ticked message and clears the password box' {
        $b64 = [Convert]::ToBase64String((New-TestZip -Flags 1 -Aes))
        $inc = Join-Path $TestDrive 'dialog-incoming'
        $head = $script:ChildHead + "`r`n`$b64 = '$b64'`r`n`$inc = '$inc'`r`n"
        $body = $head + @'
function Connect-ExchangeOnline { [CmdletBinding()] param([switch]$ShowBanner, [string[]]$CommandName) }
function Disconnect-ExchangeOnline { [CmdletBinding()] param([switch]$Confirm) $State.Disconnected = $true }
function Get-QuarantineMessage {
    [CmdletBinding()] param($ReleaseStatus, $PageSize, $StartReceivedDate, $EndReceivedDate, $RecipientAddress, $MessageId)
    foreach ($n in 1, 2) {
        [pscustomobject]@{ Identity = "00000000-0000-4000-8000-00000000000$n\00000000-0000-4000-8000-0000000000a$n"; ReleaseStatus = 'REQUESTED'; Released = $false; ReceivedTime = ([datetime]'2026-11-25 08:10').AddMinutes($n)
            SenderAddress = "billing$n@invoice-pay.example"; RecipientAddress = @('a@corp.example'); Subject = "Invoice $n"; QuarantineTypes = 'Phish'; Expires = [datetime]'2026-12-25' }
    }
}
$exportCode = 'function Export-QuarantineMessage { [CmdletBinding()] param($Identity, [switch]$CompressOutput, $Password, $ReasonForExport) $State.ExportIds = @($State.ExportIds | Where-Object { $_ }) + $Identity; [pscustomobject]@{ Eml = ''' + $b64 + ''' } }'
Invoke-Expression $exportCode
$d = New-RrDialog -Incoming $inc -SessionFunctions @('Connect-ExchangeOnline', 'Disconnect-ExchangeOnline', 'Get-QuarantineMessage', 'Export-QuarantineMessage') -NoAutoStart
Show-Offscreen $d.Form
$d.Module = [pscustomobject]@{ Installed = $true; Version = '9.9.9'; InstallCommand = '' }
Update-RrView $d
$d.Ctl.BSignIn.PerformClick()
Wait-Until { $d.ListState -eq 'loaded' -or $d.ListState -eq 'failed' }
$sess = $d.Session
$listed = @{ State = $d.ListState; Items = $d.Ctl.List.Items.Count; Ticked = $d.Ctl.List.CheckedItems.Count; Note = $d.ListMsg; SaveEnabledEarly = $d.Ctl.BSave.Enabled; Connect = $d.ConnectState
    Columns = (@($d.Ctl.List.Columns | ForEach-Object { $_.Text }) -join '|').Replace([string][char]0x25BC, '[desc]'); Cells = (@($d.Ctl.List.Items[0].SubItems | ForEach-Object { $_.Text }) -join '|'); HScroll = ($d.Ctl.List.Columns | Measure-Object Width -Sum).Sum -gt $d.Ctl.List.ClientSize.Width }
$d.Ctl.List.Items[0].Checked = $true
$enabledNoPw = $d.Ctl.BSave.Enabled
$d.Ctl.Pw.Text = 'Sentinel-Pw-7f3a'
$enabledWithPw = $d.Ctl.BSave.Enabled
$d.Ctl.BSave.PerformClick()
$pwAfterClick = $d.Ctl.Pw.Text
Wait-Until { $d.SaveState -eq 'done' }
$files = @(Get-ChildItem -LiteralPath $inc -File -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
$out = [pscustomobject]@{
    Listed = $listed; EnabledNoPw = $enabledNoPw; EnabledWithPw = $enabledWithPw; PwAfterClick = $pwAfterClick
    Summary = $d.SaveSummary; Problems = $d.SaveProblems; Files = $files; TickedAfter = $d.Ctl.List.CheckedItems.Count; SaveEnabledAfter = $d.Ctl.BSave.Enabled
    PwBox = $d.Ctl.Pw.Text; ExportIds = @($sess.State.ExportIds)
}
$d.Form.Close()
$out | Add-Member Disconnected ([bool]$sess.State.Disconnected)
$out | ConvertTo-Json -Compress -Depth 4
'@
        $r = Get-ChildJson (Invoke-ChildPs $body)
        $r.Listed.State | Should -Be 'loaded'
        $r.Listed.Items | Should -Be 2
        $r.Listed.Ticked | Should -Be 0
        $r.Listed.Note | Should -Be '2 messages with pending requests (2 recipient copies). Nothing is selected yet.'
        $r.Listed.Columns | Should -Be 'Received [desc]|Sender|Recipients|Subject|Quarantine type|Copies|Expires'
        $r.Listed.Cells | Should -Be '2026-11-25 08:12|billing2@invoice-pay.example|a@corp.example|Invoice 2|Phish|1 pending|2026-12-25'
        $r.Listed.HScroll | Should -BeFalse
        $r.Listed.SaveEnabledEarly | Should -BeFalse
        $r.EnabledNoPw | Should -BeFalse
        $r.EnabledWithPw | Should -BeTrue
        $r.PwAfterClick | Should -Be ''
        $r.PwBox | Should -Be ''
        $r.Summary | Should -Be 'Saved 1 of 1 to Incoming'
        @($r.Files).Count | Should -Be 1
        @($r.Files)[0] | Should -Match '^20261125-0812-[0-9a-f]{10}\.zip$'
        @($r.ExportIds) | Should -Be @('00000000-0000-4000-8000-000000000002\00000000-0000-4000-8000-0000000000a2')
        $r.TickedAfter | Should -Be 0
        $r.SaveEnabledAfter | Should -BeFalse
        $r.Disconnected | Should -BeTrue
    }
    It 'a rejected export shows its structure summary and saves nothing' {
        $b64 = [Convert]::ToBase64String((New-PlainZip))
        $inc = Join-Path $TestDrive 'dialog-incoming-rejected'
        $head = $script:ChildHead + "`r`n`$b64 = '$b64'`r`n`$inc = '$inc'`r`n"
        $body = $head + @'
function Connect-ExchangeOnline { [CmdletBinding()] param([switch]$ShowBanner, [string[]]$CommandName) }
function Disconnect-ExchangeOnline { [CmdletBinding()] param([switch]$Confirm) }
function Get-QuarantineMessage {
    [CmdletBinding()] param($ReleaseStatus, $PageSize, $StartReceivedDate, $EndReceivedDate, $RecipientAddress, $MessageId)
    [pscustomobject]@{ Identity = '00000000-0000-4000-8000-000000000001\00000000-0000-4000-8000-0000000000a1'; ReleaseStatus = 'REQUESTED'; Released = $false; ReceivedTime = [datetime]'2026-11-25 08:11'
        SenderAddress = 'billing@invoice-pay.example'; RecipientAddress = @('a@corp.example'); Subject = 'Invoice'; QuarantineTypes = 'Phish'; Expires = [datetime]'2026-12-25' }
}
Invoke-Expression ('function Export-QuarantineMessage { [CmdletBinding()] param($Identity, [switch]$CompressOutput, $Password, $ReasonForExport) [pscustomobject]@{ Eml = ''' + $b64 + ''' } }')
$d = New-RrDialog -Incoming $inc -SessionFunctions @('Connect-ExchangeOnline', 'Disconnect-ExchangeOnline', 'Get-QuarantineMessage', 'Export-QuarantineMessage') -NoAutoStart
Show-Offscreen $d.Form
$d.Module = [pscustomobject]@{ Installed = $true; Version = '9.9.9'; InstallCommand = '' }
Update-RrView $d
$d.Ctl.BSignIn.PerformClick()
Wait-Until { $d.ListState -eq 'loaded' -or $d.ListState -eq 'failed' }
$d.Ctl.List.Items[0].Checked = $true
$d.Ctl.Pw.Text = 'Sentinel-Pw-7f3a'
$d.Ctl.BSave.PerformClick()
Wait-Until { $d.SaveState -eq 'done' }
$out = [pscustomobject]@{
    Summary = $d.SaveSummary; Problems = $d.SaveProblems; Rejected = $d.RejectedText; BoxText = $d.Ctl.Rej.Text; CopyVisible = $d.Ctl.BCopyDet.Visible
    Files = @(Get-ChildItem -LiteralPath $inc -Force -ErrorAction SilentlyContinue).Count; TickedAfter = $d.Ctl.List.CheckedItems.Count
}
$d.Form.Close()
$out | ConvertTo-Json -Compress
'@
        $r = Get-ChildJson (Invoke-ChildPs $body)
        $r.Summary | Should -Be 'Saved 0 of 1 to Incoming'
        $r.Problems | Should -Match 'not password-protected'
        $r.Rejected | Should -Match 'Signature \(first 4 bytes\): 504b0304'
        $r.Rejected | Should -Not -Match 'SENTINEL|plain\.eml'
        $r.BoxText | Should -Be $r.Rejected
        $r.CopyVisible | Should -BeTrue
        $r.Files | Should -Be 0
        $r.TickedAfter | Should -Be 1
    }
}

Describe 'ReleaseRequests: dialog, handled view and screenshot data (child Windows PowerShell 5.1)' {
    BeforeAll {
        $script:ChildHead2 = @"
`$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
. '$($script:KitPath)'
[System.Windows.Forms.Application]::EnableVisualStyles()
. '$($script:RrPath)'
function Show-Offscreen(`$form) {
    `$form.ShowInTaskbar = `$false; `$form.Opacity = 0; `$form.StartPosition = 'Manual'
    `$form.Location = New-Object System.Drawing.Point(-32000, -32000)
    `$form.Show(); [System.Windows.Forms.Application]::DoEvents()
}
function Wait-Until([scriptblock]`$cond, [int]`$seconds = 40) {
    `$end = [DateTime]::UtcNow.AddSeconds(`$seconds)
    while (-not (& `$cond) -and [DateTime]::UtcNow -lt `$end) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 50 }
}
function Out-AsciiJson(`$obj) {
    `$j = `$obj | ConvertTo-Json -Compress -Depth 5
    [regex]::Replace(`$j, '[^\x00-\x7F]', { param(`$m) ('\u{0:x4}' -f [int][char]`$m.Value) })
}
"@
    }
    It 'the checkbox is off by default, its note is shown, and turning it on adds the released and denied queries' {
        $body = $script:ChildHead2 + @'
function Connect-ExchangeOnline { [CmdletBinding()] param([switch]$ShowBanner, [string[]]$CommandName) }
function Disconnect-ExchangeOnline { [CmdletBinding()] param([switch]$Confirm) }
function Get-QuarantineMessage {
    [CmdletBinding()] param($ReleaseStatus, $PageSize, $StartReceivedDate, $EndReceivedDate, $RecipientAddress, $MessageId)
    $State.Calls = @($State.Calls | Where-Object { $_ }) + ("status=$ReleaseStatus;mid=$MessageId")
    function Row($id, $status, $rel) { [pscustomobject]@{ Identity = $id; MessageId = '<m1@invoice-pay.example>'; ReleaseStatus = $status; Released = $rel; ReceivedTime = [datetime]'2026-11-25 08:11'
        SenderAddress = 'billing@invoice-pay.example'; RecipientAddress = @('a@corp.example'); Subject = 'Invoice'; QuarantineTypes = 'Phish'; Expires = [datetime]'2026-12-25' } }
    function Denied { [pscustomobject]@{ Identity = 'g2\d1'; MessageId = '<m2@invoice-pay.example>'; ReleaseStatus = 'DENIED'; Released = $false; ReceivedTime = [datetime]'2026-11-25 07:00'
        SenderAddress = 'old@invoice-pay.example'; RecipientAddress = @('a@corp.example'); Subject = 'Old'; QuarantineTypes = 'Spam'; Expires = [datetime]'2026-12-25' } }
    if ($MessageId -eq '<m1@invoice-pay.example>') { Row 'g1\a1' 'REQUESTED' $false; Row 'g1\a2' 'RELEASED' $true; Row 'g1\a3' 'NOTRELEASED' $false; return }
    if ($MessageId -eq '<m2@invoice-pay.example>') { Denied; return }
    if ($ReleaseStatus -eq 'Requested') { Row 'g1\a1' 'REQUESTED' $false }
    if ($ReleaseStatus -eq 'Denied') { Denied }
}
$d = New-RrDialog -Incoming (Join-Path $env:TEMP 'qra-rr-none') -SessionFunctions @('Connect-ExchangeOnline', 'Disconnect-ExchangeOnline', 'Get-QuarantineMessage') -NoAutoStart
Show-Offscreen $d.Form
$d.Module = [pscustomobject]@{ Installed = $true; Version = '9.9.9'; InstallCommand = '' }
Update-RrView $d
$d.Ctl.BSignIn.PerformClick()
Wait-Until { $d.ListState -eq 'loaded' -or $d.ListState -eq 'failed' }
$sess = $d.Session
$first = @{ Checked = $d.Ctl.ChkHandled.Checked; Visible = $d.Ctl.ChkHandled.Visible; Text = $d.Ctl.ChkHandled.Text; Note = $d.Ctl.LblHandled.Text; NoteVisible = $d.Ctl.LblHandled.Visible
    Hint = $d.Ctl.LblListHint.Text; HintVisible = $d.Ctl.LblListHint.Visible; Items = $d.Ctl.List.Items.Count; Calls = (@($sess.State.Calls) -join ' | '); ListNote = $d.ListMsg
    Copies = $d.Ctl.List.Items[0].SubItems[5].Text; Tip = $d.Ctl.List.Items[0].ToolTipText; ShowTips = $d.Ctl.List.ShowItemToolTips; Flag = ($d.Ctl.List.Items[0].SubItems[5].ForeColor -eq $C.Warning) }
$sess.State.Calls = @()
$d.Ctl.ChkHandled.Checked = $true   # refreshes by itself, no Refresh click
Wait-Until { $d.ListState -eq 'loaded' -or $d.ListState -eq 'failed' }
$second = @{ Items = $d.Ctl.List.Items.Count; Calls = (@($sess.State.Calls) -join ' | '); ListNote = $d.ListMsg
    MutedSecond = ($d.Ctl.List.Items[1].SubItems[2].ForeColor -eq $C.TextMuted); Status = @($d.Rows | ForEach-Object { $_.Status }) -join ',' }
$d.Form.Close()
Out-AsciiJson ([pscustomobject]@{ First = $first; Second = $second })
'@
        $r = Get-ChildJson (Invoke-ChildPs $body)
        $dot = [string][char]0x00B7
        $r.First.Checked | Should -BeFalse
        $r.First.Visible | Should -BeTrue
        $r.First.Text | Should -Be 'Also show released and denied messages'
        $r.First.Note | Should -Be 'Includes messages released by an admin without a request.'
        $r.First.NoteVisible | Should -BeTrue
        $r.First.Hint | Should -Be 'One row per message. Saving exports one copy; decide for all copies in Defender.'
        $r.First.HintVisible | Should -BeTrue
        $r.First.Items | Should -Be 1
        $r.First.Calls | Should -Be 'status=Requested;mid= | status=;mid=<m1@invoice-pay.example>'
        $r.First.ListNote | Should -Be '1 message with a pending request (1 recipient copy). Nothing is selected yet.'
        $r.First.Copies | Should -Be "! 1 pending $dot 1 released $dot 1 not requested"
        $r.First.Tip | Should -BeLike 'Released to 1 recipient(s) already. Decide for all copies in Defender.*Recipients:*a@corp.example (pending)*'
        $r.First.ShowTips | Should -BeTrue
        $r.First.Flag | Should -BeTrue
        $r.Second.Items | Should -Be 2
        $r.Second.Calls | Should -Be 'status=Requested;mid= | status=Released;mid= | status=Denied;mid= | status=;mid=<m1@invoice-pay.example> | status=;mid=<m2@invoice-pay.example>'
        $r.Second.ListNote | Should -Be '2 messages (1 with a pending request). Nothing is selected yet.'
        $r.Second.Status | Should -Be 'Pending,Denied'
        $r.Second.MutedSecond | Should -BeTrue
    }
    It 'the screenshot data is three synthetic messages, two selected, saved 2 of 2' {
        $body = $script:ChildHead2 + @'
$d = New-RrDialog -Incoming 'D:\SecurityReview\Incoming' -NoAutoStart
Show-Offscreen $d.Form
Set-RrScreenshotState $d 'results'
$items = $d.Ctl.List.Items
[pscustomobject]@{
    Count = $items.Count; Rows = @($items | ForEach-Object { ($_.SubItems | ForEach-Object { $_.Text }) -join '|' }); Checked = $d.Ctl.List.CheckedItems.Count
    Saved = $d.SaveSummary; Note = $d.ListMsg; Header = $d.Ctl.List.Columns[0].Text; Flags = @($d.Rows | ForEach-Object { $_.HasReleasedCopy })
    Json = ($d.Rows | ConvertTo-Json -Depth 5 -Compress)
} | ForEach-Object { Out-AsciiJson $_ }
$d.Form.Close()
'@
        $r = Get-ChildJson (Invoke-ChildPs $body)
        $dot = [string][char]0x00B7
        $r.Count | Should -Be 3
        $r.Checked | Should -Be 2
        $r.Saved | Should -Be 'Saved 2 of 2 to Incoming'
        # newest first by default
        $r.Rows[0] | Should -BeLike "2026-11-25 09:47|shipping@parcel-track.example|p.nguyen@corp.example|*|Spam|1 pending|2026-12-25"
        $r.Rows[1] | Should -BeLike "2026-11-25 09:03|*|a.rivera@corp.example (+3)|*|Phish|1 pending $dot 3 not requested|2026-12-25"
        $r.Rows[2] | Should -BeLike "2026-11-25 08:12|billing@invoice-pay.example|7 recipients|*|HighConfPhish|! 2 pending $dot 2 released $dot 3 not requested|2026-12-25"
        @($r.Flags) | Should -Be @($false, $false, $true)
        $r.Header | Should -Be ("Received " + [char]0x25BC)
        $r.Json | Should -Not -Match '(?i)@(?!\w[\w.-]*\.example)'
        $r.Json | Should -Match '00000000-0000-4000-8000'
    }
}

Describe 'ReleaseRequests: Recipients column' {
    BeforeAll {
        function New-RcCopy([string]$Identity, [string]$Status, [string]$Who, [string]$MessageId = '<r1@invoice-pay.example>') {
            $cp = New-Copy $Identity $Status $MessageId '08:10' ($Status -eq 'RELEASED')
            $cp.Recipient = $Who
            $cp
        }
        $script:RcMid = '<r1@invoice-pay.example>'
        $script:RcAll = @(
            (New-RcCopy 'r1\c1' 'NOTRELEASED' 'z.last@corp.example'), (New-RcCopy 'r1\c2' 'REQUESTED' 'a.rivera@corp.example'),
            (New-RcCopy 'r1\c3' 'RELEASED' 'm.haddad@corp.example'), (New-RcCopy 'r1\c4' 'REQUESTED' 'k.novak@corp.example')
        )
    }
    It 'lists the pending copies first, then the rest, and shows the first address with (+N) when two do not fit' {
        $g = @(Group-RrMessages @($script:RcAll[1], $script:RcAll[3]) @{ $script:RcMid = $script:RcAll })
        @($g[0].Recipients | ForEach-Object { $_.Address }) | Should -Be @('a.rivera@corp.example', 'k.novak@corp.example', 'z.last@corp.example', 'm.haddad@corp.example')
        @($g[0].Recipients | ForEach-Object { $_.Kind }) | Should -Be @('Pending', 'Pending', 'NotRequested', 'Released')
        Get-RrRecipientsCell $g[0] 40 | Should -Be 'a.rivera@corp.example (+3)'
        Get-RrRecipientsCell $g[0] 80 | Should -Be 'a.rivera@corp.example, k.novak@corp.example (+2)'
    }
    It 'shows one address with no suffix for a single recipient and two addresses without (+N) when that is all there is' {
        $one = @(Group-RrMessages @((New-RcCopy 'r2\c1' 'REQUESTED' 'p.nguyen@corp.example' '<r2@x.example>')) @{})
        Get-RrRecipientsCell $one[0] 40 | Should -Be 'p.nguyen@corp.example'
        $two = @(Group-RrMessages @((New-RcCopy 'r3\c1' 'REQUESTED' 'a@corp.example' '<r3@x.example>'), (New-RcCopy 'r3\c2' 'REQUESTED' 'b@corp.example' '<r3@x.example>')) @{})
        Get-RrRecipientsCell $two[0] 40 | Should -Be 'a@corp.example, b@corp.example'
    }
    It 'falls back to the recipient count when no address is known' {
        $copies = @(1..7 | ForEach-Object { New-RcCopy "r4\c$_" $(if ($_ -eq 1) { 'REQUESTED' } else { 'NOTRELEASED' }) '' '<r4@x.example>' })
        $g = @(Group-RrMessages @($copies[0]) @{ '<r4@x.example>' = $copies })
        @($g[0].Recipients).Count | Should -Be 0
        Get-RrRecipientsCell $g[0] | Should -Be '7 recipients'
        Get-RrRecipientsTip $g[0] | Should -Be ''
        $solo = @(Group-RrMessages @((New-RcCopy 'r5\c1' 'REQUESTED' '' '<r5@x.example>')) @{})
        Get-RrRecipientsCell $solo[0] | Should -Be '1 recipient'
    }
    It 'uses the addresses of the -MessageId lookup when the list rows left them empty' {
        $rows = @((New-RcCopy 'r1\c2' 'REQUESTED' '' $script:RcMid))
        $g = @(Group-RrMessages $rows @{ $script:RcMid = $script:RcAll })
        @($g[0].Recipients).Count | Should -Be 4
        $g[0].Recipients[0].Address | Should -Be 'a.rivera@corp.example'
    }
    It 'reads the address array of an aggregated row and drops duplicates without regard to case' {
        $raw = [pscustomobject]@{
            Identity = 'ag\1'; MessageId = '<ag@x.example>'; ReleaseStatus = 'REQUESTED'; Released = $false; RecipientCount = 3
            ReceivedTime = [datetime]'2026-11-25 08:10'; SenderAddress = 's@x.example'; RecipientAddress = @('x@corp.example', 'Y@corp.example', 'x@CORP.example'); Subject = 'agg'; QuarantineTypes = 'Spam'; Expires = [datetime]'2026-12-25'
        }
        $g = @(Group-RrMessages @(ConvertTo-RrRow $raw) @{})
        @($g[0].Recipients | ForEach-Object { $_.Address }) | Should -Be @('x@corp.example', 'Y@corp.example')
        $g[0].Counts.Total | Should -Be 3
        Get-RrRecipientsCell $g[0] 80 | Should -Be 'x@corp.example, Y@corp.example (+1)'
        Get-RrRecipientsCell $g[0] 20 | Should -Be 'x@corp.example (+2)'
    }
    It 'lists every known recipient with its status in the tooltip, and says when Exchange named only some' {
        $g = @(Group-RrMessages @($script:RcAll[1]) @{ $script:RcMid = $script:RcAll })
        Get-RrRecipientsTip $g[0] | Should -Be "Recipients:`r`na.rivera@corp.example (pending)`r`nk.novak@corp.example (pending)`r`nz.last@corp.example (not requested)`r`nm.haddad@corp.example (released)"
        $part = @(Group-RrMessages @((New-RcCopy 'r6\c1' 'REQUESTED' 'a@corp.example' '<r6@x.example>'), (New-RcCopy 'r6\c2' 'REQUESTED' '' '<r6@x.example>'), (New-RcCopy 'r6\c3' 'REQUESTED' '' '<r6@x.example>')) @{})
        Get-RrRecipientsTip $part[0] | Should -Be "Recipients:`r`na@corp.example (pending)`r`n+ 2 more not listed by Exchange"
        Get-RrRecipientsCell $part[0] 40 | Should -Be 'a@corp.example (+2)'
    }
}

Describe 'ReleaseRequests: Sort-RrMessages' {
    BeforeAll {
        function New-SortMsg([string]$Key, $Received, [string]$Sender, [string]$Subject, [string]$Type, [int]$Pending, [int]$Total, $Expires, [string]$Who = '') {
            $rc = @(); if ($Who) { $rc = @([pscustomobject]@{ Address = $Who; Kind = 'Pending' }) }
            [pscustomobject]@{
                Key = $Key; Received = $Received; Sender = $Sender; Subject = $Subject; QuarantineTypes = $Type; Expires = $Expires; Recipients = $rc
                Counts = [pscustomobject]@{ Pending = $Pending; Total = $Total }
            }
        }
        $script:SortSet = @(
            (New-SortMsg 'A' ([datetime]'2026-11-25 09:00') 'bob@x.example' 'beta' 'Spam' 1 3 ([datetime]'2026-12-20') 'm@corp.example'),
            (New-SortMsg 'B' ([datetime]'2026-11-24 10:00') 'Alice@x.example' 'Alpha' 'Phish' 2 2 ([datetime]'2026-12-30') 'a@corp.example'),
            (New-SortMsg 'C' ([datetime]'2026-11-26 08:00') 'carol@x.example' 'gamma' 'HighConfPhish' 1 7 ([datetime]'2026-12-05') ''),
            (New-SortMsg 'D' $null 'dave@x.example' 'Delta' 'Bulk' 1 1 $null 'z@corp.example')
        )
        function Get-SortKeys($col, [bool]$desc) { (@(Sort-RrMessages $script:SortSet $col $desc) | ForEach-Object { $_.Key }) -join '' }
    }
    It 'sorts Received as dates (a missing date first when ascending)' {
        Get-SortKeys 'Received' $false | Should -Be 'DBAC'
        Get-SortKeys 'Received' $true | Should -Be 'CABD'
    }
    It 'sorts Expires as dates' {
        Get-SortKeys 'Expires' $false | Should -Be 'DCAB'
        Get-SortKeys 'Expires' $true | Should -Be 'BACD'
    }
    It 'sorts Copies by pending count, then total' {
        Get-SortKeys 'Copies' $false | Should -Be 'DACB'
        Get-SortKeys 'Copies' $true | Should -Be 'BCAD'
    }
    It 'sorts Sender, Subject and Quarantine type as case-insensitive text' {
        Get-SortKeys 'Sender' $false | Should -Be 'BACD'
        Get-SortKeys 'Sender' $true | Should -Be 'DCAB'
        Get-SortKeys 'Subject' $false | Should -Be 'BADC'
        Get-SortKeys 'Subject' $true | Should -Be 'CDAB'
        Get-SortKeys 'Quarantine type' $false | Should -Be 'DCBA'
        Get-SortKeys 'Quarantine type' $true | Should -Be 'ABCD'
    }
    It 'sorts Recipients by the first known address, messages with none first when ascending' {
        Get-SortKeys 'Recipients' $false | Should -Be 'CBAD'
        Get-SortKeys 'Recipients' $true | Should -Be 'DABC'
    }
    It 'keeps equal rows in their original order and copes with empty input' {
        $same = @((New-SortMsg 'X' ([datetime]'2026-11-25') 's' 'same' 'Spam' 1 1 $null), (New-SortMsg 'Y' ([datetime]'2026-11-25') 's' 'same' 'Spam' 1 1 $null), (New-SortMsg 'Z' ([datetime]'2026-11-25') 's' 'same' 'Spam' 1 1 $null))
        (@(Sort-RrMessages $same 'Subject' $false) | ForEach-Object { $_.Key }) -join '' | Should -Be 'XYZ'
        (@(Sort-RrMessages $same 'Subject' $true) | ForEach-Object { $_.Key }) -join '' | Should -Be 'XYZ'
        @(Sort-RrMessages @() 'Received' $true).Count | Should -Be 0
        @(Sort-RrMessages $null 'Received' $true).Count | Should -Be 0
    }
}

Describe 'ReleaseRequests: dialog sorting, selection and auto-refresh (child Windows PowerShell 5.1)' {
    BeforeAll {
        $script:ChildHead3 = @"
`$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
. '$($script:KitPath)'
[System.Windows.Forms.Application]::EnableVisualStyles()
. '$($script:RrPath)'
function Show-Offscreen(`$form) {
    `$form.ShowInTaskbar = `$false; `$form.Opacity = 0; `$form.StartPosition = 'Manual'
    `$form.Location = New-Object System.Drawing.Point(-32000, -32000)
    `$form.Show(); [System.Windows.Forms.Application]::DoEvents()
}
function Wait-Until([scriptblock]`$cond, [int]`$seconds = 40) {
    `$end = [DateTime]::UtcNow.AddSeconds(`$seconds)
    while (-not (& `$cond) -and [DateTime]::UtcNow -lt `$end) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 50 }
}
function Out-AsciiJson(`$obj) {
    `$j = `$obj | ConvertTo-Json -Compress -Depth 5
    [regex]::Replace(`$j, '[^\x00-\x7F]', { param(`$m) ('\u{0:x4}' -f [int][char]`$m.Value) })
}
"@
    }
    It 'sorts by header click, reverses on a second click, keeps the checked messages, and refreshes without losing them' {
        $b64 = [Convert]::ToBase64String((New-TestZip -Flags 1 -Aes))
        $inc = Join-Path $TestDrive 'dialog-incoming-sort'
        $head = $script:ChildHead3 + "`r`n`$b64 = '$b64'`r`n`$inc = '$inc'`r`n"
        $body = $head + @'
function Connect-ExchangeOnline { [CmdletBinding()] param([switch]$ShowBanner, [string[]]$CommandName) }
function Disconnect-ExchangeOnline { [CmdletBinding()] param([switch]$Confirm) }
function Get-QuarantineMessage {
    [CmdletBinding()] param($ReleaseStatus, $PageSize, $StartReceivedDate, $EndReceivedDate, $RecipientAddress, $MessageId)
    $State.Calls = @($State.Calls | Where-Object { $_ }) + "status=$ReleaseStatus"
    function Row($n, $at, $who, $subject, $status) { [pscustomobject]@{ Identity = "g$n\a$n"; ReleaseStatus = $status; Released = $false; ReceivedTime = [datetime]("2026-11-25 $at")
        SenderAddress = "$who@invoice-pay.example"; RecipientAddress = @("r$n@corp.example"); Subject = $subject; QuarantineTypes = 'Phish'; Expires = [datetime]'2026-12-25' } }
    if ($ReleaseStatus -eq 'Requested') { Row 1 '08:10' 'ccc' 'one' 'REQUESTED'; Row 2 '09:00' 'aaa' 'two' 'REQUESTED'; Row 3 '10:00' 'bbb' 'three' 'REQUESTED' }
    if ($ReleaseStatus -eq 'Denied') { Row 4 '07:00' 'ddd' 'four' 'DENIED' }
}
Invoke-Expression ('function Export-QuarantineMessage { [CmdletBinding()] param($Identity, [switch]$CompressOutput, $Password, $ReasonForExport) Start-Sleep -Milliseconds 1500; [pscustomobject]@{ Eml = ''' + $b64 + ''' } }')
$d = New-RrDialog -Incoming $inc -SessionFunctions @('Connect-ExchangeOnline', 'Disconnect-ExchangeOnline', 'Get-QuarantineMessage', 'Export-QuarantineMessage') -NoAutoStart
Show-Offscreen $d.Form
$d.Module = [pscustomobject]@{ Installed = $true; Version = '9.9.9'; InstallCommand = '' }
Update-RrView $d
$d.Ctl.BSignIn.PerformClick()
Wait-Until { $d.ListState -eq 'loaded' -or $d.ListState -eq 'failed' }
$sess = $d.Session
function Keys { (@($d.Ctl.List.Items | ForEach-Object { $_.Tag.Key }) -join ',') }
function Ticked { (@($d.Ctl.List.CheckedItems | ForEach-Object { $_.Tag.Key } | Sort-Object) -join ',') }
function Heads { (@($d.Ctl.List.Columns | ForEach-Object { $_.Text }) -join '|') }
function Requested { @($sess.State.Calls | Where-Object { $_ -eq 'status=Requested' }).Count }
$out = @{ HeaderStyle = [string]$d.Ctl.List.HeaderStyle; Default = (Keys); DefaultHeads = (Heads); Recipients = (@($d.Ctl.List.Items | ForEach-Object { $_.SubItems[2].Text }) -join ',') }
foreach ($it in $d.Ctl.List.Items) { if ($it.Tag.Key -eq 'g1' -or $it.Tag.Key -eq 'g2') { $it.Checked = $true } }
$out.TickedStart = (Ticked)
Invoke-RrSort $d 1
$out.BySender = (Keys); $out.BySenderTicked = (Ticked); $out.BySenderHeads = (Heads)
Invoke-RrSort $d 1
$out.BySenderRev = (Keys); $out.BySenderRevTicked = (Ticked); $out.BySenderRevHeads = (Heads)
Invoke-RrSort $d 0
$out.ByReceived = (Keys); $out.ByReceivedHeads = (Heads)
Invoke-RrSort $d 0
$out.ByReceivedRev = (Keys)
$sess.State.Calls = @()
$d.Ctl.BRefresh.PerformClick()
Wait-Until { $d.ListState -eq 'loaded' }
$out.AfterRefreshKeys = (Keys); $out.AfterRefreshTicked = (Ticked); $out.RefreshCalls = (Requested); $out.AfterRefreshHeads = (Heads)
# the checkbox refreshes at once, exactly one list step, and keeps the ticks
$sess.State.Calls = @()
$d.Ctl.ChkHandled.Checked = $true
$out.ToggleLoading = ($d.ListState -eq 'loading')
Wait-Until { $d.ListState -eq 'loaded' }
$out.ToggleKeys = (Keys); $out.ToggleTicked = (Ticked); $out.ToggleRequested = (Requested); $out.ToggleCalls = (@($sess.State.Calls) -join ',')
# a change while an export runs is remembered and runs when the export ends
$sess.State.Calls = @()
foreach ($it in $d.Ctl.List.Items) { $it.Checked = ($it.Tag.Key -eq 'g1' -or $it.Tag.Key -eq 'g2') }
$d.Ctl.Pw.Text = 'Sentinel-Pw-7f3a'
$d.Ctl.BSave.PerformClick()
foreach ($it in $d.Ctl.List.Items) { if ($it.Tag.Key -eq 'g3') { $it.Checked = $true } }
$out.BusyKind = $d.WorkKind
$d.Ctl.ChkHandled.Checked = $false
$out.PendingFlag = [bool]$d.PendingRefresh
$out.RequestedWhileBusy = (Requested)
Wait-Until { $d.SaveState -eq 'done' -and $d.ListState -eq 'loaded' -and -not $d.PendingRefresh } 60
$out.AfterBusyRequested = (Requested); $out.AfterBusyKeys = (Keys); $out.AfterBusyTicked = (Ticked); $out.PendingAfter = [bool]$d.PendingRefresh
$out.Saved = $d.SaveSummary
$d.Form.Close()
Out-AsciiJson ([pscustomobject]$out)
'@
        $r = Get-ChildJson (Invoke-ChildPs $body)
        $up = [string][char]0x25B2; $down = [string][char]0x25BC
        $r.HeaderStyle | Should -Be 'Clickable'
        $r.Default | Should -Be 'g3,g2,g1'
        $r.DefaultHeads | Should -Be "Received $down|Sender|Recipients|Subject|Quarantine type|Copies|Expires"
        $r.Recipients | Should -Be 'r3@corp.example,r2@corp.example,r1@corp.example'
        $r.TickedStart | Should -Be 'g1,g2'
        $r.BySender | Should -Be 'g2,g3,g1'
        $r.BySenderTicked | Should -Be 'g1,g2'
        $r.BySenderHeads | Should -Be "Received|Sender $up|Recipients|Subject|Quarantine type|Copies|Expires"
        $r.BySenderRev | Should -Be 'g1,g3,g2'
        $r.BySenderRevTicked | Should -Be 'g1,g2'
        $r.BySenderRevHeads | Should -Be "Received|Sender $down|Recipients|Subject|Quarantine type|Copies|Expires"
        $r.ByReceived | Should -Be 'g1,g2,g3'
        $r.ByReceivedHeads | Should -Be "Received $up|Sender|Recipients|Subject|Quarantine type|Copies|Expires"
        $r.ByReceivedRev | Should -Be 'g3,g2,g1'
        $r.AfterRefreshKeys | Should -Be 'g3,g2,g1'
        $r.AfterRefreshTicked | Should -Be 'g1,g2'
        $r.RefreshCalls | Should -Be 1
        $r.AfterRefreshHeads | Should -Be "Received $down|Sender|Recipients|Subject|Quarantine type|Copies|Expires"
        $r.ToggleLoading | Should -BeTrue
        $r.ToggleRequested | Should -Be 1
        $r.ToggleCalls | Should -Be 'status=Requested,status=Released,status=Denied'
        $r.ToggleKeys | Should -Be 'g3,g2,g1,g4'
        $r.ToggleTicked | Should -Be 'g1,g2'
        $r.BusyKind | Should -Be 'export'
        $r.PendingFlag | Should -BeTrue
        $r.RequestedWhileBusy | Should -Be 0
        $r.AfterBusyRequested | Should -Be 1
        $r.PendingAfter | Should -BeFalse
        $r.AfterBusyKeys | Should -Be 'g3,g2,g1'
        $r.Saved | Should -Be 'Saved 2 of 2 to Incoming'
        $r.AfterBusyTicked | Should -Be 'g3'
    }
}

Describe 'ReleaseRequests: -Screenshot' -Tag 'Screenshot' {
    It 'standalone screenshot mode writes release-requests.png and exits 0' {
        $dir = Join-Path $TestDrive 'shots-rr'
        $out = & $script:EngineExe -NoProfile -ExecutionPolicy Bypass -File $script:RrPath -Screenshot $dir 2>&1
        $LASTEXITCODE | Should -Be 0 -Because ($out | Out-String)
        (Get-Item -LiteralPath (Join-Path $dir 'release-requests.png')).Length | Should -BeGreaterThan 10000
        Test-Path -LiteralPath (Join-Path $dir 'release-requests-missing.png') | Should -BeTrue
    }
    It 'screenshot mode touches no Incoming folder' {
        $root = Join-Path $TestDrive 'tool-root-rr'
        [void][System.IO.Directory]::CreateDirectory($root)
        Copy-Item -LiteralPath (Join-Path $script:Repo 'src\SecurityReview\app') -Destination (Join-Path $root 'app') -Recurse
        $out = & $script:EngineExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'app\ReleaseRequests.ps1') -Screenshot (Join-Path $TestDrive 'shots-rr2') 2>&1
        $LASTEXITCODE | Should -Be 0 -Because ($out | Out-String)
        Test-Path -LiteralPath (Join-Path $root 'Incoming') | Should -BeFalse
    }
}

Describe 'ReleaseRequests: Show sign-in window link (child Windows PowerShell 5.1)' {
    BeforeAll {
        $script:SiHold = Join-Path ([IO.Path]::GetTempPath()) ('qra-rr-hold-' + [guid]::NewGuid().ToString('N'))
        $script:SiHead = @"
`$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
. '$($script:KitPath)'
[System.Windows.Forms.Application]::EnableVisualStyles()
. '$($script:RrPath)'
`$holdFile = '$($script:SiHold)'
function Show-Offscreen(`$form) {
    `$form.ShowInTaskbar = `$false; `$form.Opacity = 0; `$form.StartPosition = 'Manual'
    `$form.Location = New-Object System.Drawing.Point(-32000, -32000)
    `$form.Show(); [System.Windows.Forms.Application]::DoEvents()
}
function Wait-Until([scriptblock]`$cond, [int]`$seconds = 40) {
    `$end = [DateTime]::UtcNow.AddSeconds(`$seconds)
    while (-not (& `$cond) -and [DateTime]::UtcNow -lt `$end) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 25 }
}
function Pump([int]`$ms) { `$end = [DateTime]::UtcNow.AddMilliseconds(`$ms); while ([DateTime]::UtcNow -lt `$end) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 20 } }
"@ + "`r`n"
        # The stub connect waits while the hold file exists (about 30 seconds at most), so the dialog stays in 'working'.
        $script:SiStubs = @'
function Connect-ExchangeOnline { [CmdletBinding()] param([switch]$ShowBanner, [string[]]$CommandName) for ($i = 0; $i -lt 300 -and (Test-Path -LiteralPath $using:holdFile); $i++) { Start-Sleep -Milliseconds 100 } }
function Disconnect-ExchangeOnline { [CmdletBinding()] param([switch]$Confirm) }
function Get-QuarantineMessage { [CmdletBinding()] param($ReleaseStatus, $PageSize, $StartReceivedDate, $EndReceivedDate, $RecipientAddress, $MessageId) }
'@
    }
    AfterAll { Remove-Item -LiteralPath $script:SiHold -Force -ErrorAction SilentlyContinue }
    It 'shows the link above the waiting text while connecting, ignores existing windows, brings a new one forward once, and hides the link when connected' {
        New-Item -ItemType File -Path $script:SiHold -Force | Out-Null
        # the runspace of the dialog does not see $using:, so the hold file path is written into the stub itself
        $stubs = $script:SiStubs.Replace('$using:holdFile', "'" + $script:SiHold + "'")
        $r = Get-ChildJson (Invoke-ChildPs ($script:SiHead + $stubs + @'
$script:Brought = @()
$script:Frames = @([int64]111)
$script:RrFrameFinder = { $script:Frames }
$script:RrFrameBringer = { param($h) $script:Brought += [int64]$h; $true }
$d = New-RrDialog -Incoming (Join-Path $env:TEMP 'qra-rr-signin') -SessionFunctions @('Connect-ExchangeOnline', 'Disconnect-ExchangeOnline', 'Get-QuarantineMessage') -NoAutoStart
Show-Offscreen $d.Form
$d.Module = [pscustomobject]@{ Installed = $true; Version = '9.9.9'; InstallCommand = '' }
Update-RrView $d
$out = [ordered]@{ hiddenIdle = (-not $d.Ctl.BShowSignIn.Visible); linkType = $d.Ctl.BShowSignIn.GetType().FullName; variant = [string]$d.Ctl.BShowSignIn.Variant; linkText = $d.Ctl.BShowSignIn.Text }
$d.Ctl.BSignIn.PerformClick()
$out.state = $d.ConnectState
$out.linkVisible = [bool]$d.Ctl.BShowSignIn.Visible
$out.hint = $d.Ctl.LblConnect.Text
$par = $d.Ctl.BShowSignIn.Parent
$out.linkAboveLabel = ($par.Controls.GetChildIndex($d.Ctl.BShowSignIn) -lt $par.Controls.GetChildIndex($d.Ctl.LblConnect))
$out.linkInside = ($d.Ctl.BShowSignIn.Right -le $par.ClientSize.Width)
Pump 700
$out.broughtLeftover = @($script:Brought).Count
$script:Frames = @([int64]111, [int64]222)
Pump 700
$out.broughtNew = (@($script:Brought) -join ',')
Pump 700
$out.broughtOnce = @($script:Brought).Count
$d.Ctl.BShowSignIn.PerformClick()
$out.afterClick = (@($script:Brought) -join ',')
Remove-Item -LiteralPath $holdFile -Force
Wait-Until { $d.ConnectState -eq 'done' }
Pump 300
$out.connected = $d.ConnectState
$out.linkHiddenAfter = (-not $d.Ctl.BShowSignIn.Visible)
$n = @($script:Brought).Count
$script:Frames = @([int64]111, [int64]222, [int64]333)
Pump 700
$out.noMoreAfterConnect = (@($script:Brought).Count -eq $n)
$d.Form.Close()
$out | ConvertTo-Json -Compress
'@))
        $r.hiddenIdle | Should -BeTrue
        $r.linkType | Should -Be 'QraUi.ModernButton'
        $r.variant | Should -Be 'Link'
        $r.linkText | Should -Be 'Show sign-in window'
        $r.state | Should -Be 'working'
        $r.linkVisible | Should -BeTrue
        $r.hint | Should -Be 'Waiting for you to sign in... If the sign-in window is not in front, click Show sign-in window.'
        $r.linkAboveLabel | Should -BeTrue -Because 'the full-width waiting text must not paint over the link'
        $r.linkInside | Should -BeTrue
        $r.broughtLeftover | Should -Be 0 -Because 'windows that existed before Sign in are leftovers'
        $r.broughtNew | Should -Be '222'
        $r.broughtOnce | Should -Be 1
        $r.afterClick | Should -Be '222,222'
        $r.connected | Should -Be 'done'
        $r.linkHiddenAfter | Should -BeTrue
        $r.noMoreAfterConnect | Should -BeTrue
    }
    It 'in fallback mode (no compiled C#) hides the link and keeps the old hint' {
        $r = Get-ChildJson (Invoke-ChildPs (@"
`$env:QRA_UI_FALLBACK = '1'
"@ + "`r`n" + $script:SiHead + $script:SiStubs.Replace('$using:holdFile', "'" + $script:SiHold + "'") + @'
$d = New-RrDialog -Incoming (Join-Path $env:TEMP 'qra-rr-signin') -SessionFunctions @('Connect-ExchangeOnline', 'Disconnect-ExchangeOnline', 'Get-QuarantineMessage') -NoAutoStart
Show-Offscreen $d.Form
$d.Module = [pscustomobject]@{ Installed = $true; Version = '9.9.9'; InstallCommand = '' }
Update-RrView $d
$d.Ctl.BSignIn.PerformClick()
$out = [ordered]@{ native = [bool]$script:UiNative; state = $d.ConnectState; linkHidden = (-not $d.Ctl.BShowSignIn.Visible); hint = $d.Ctl.LblConnect.Text; frames = @(Get-RrSignInFrames).Count }
$d.Form.Close()
$out | ConvertTo-Json -Compress
'@))
        $r.native | Should -BeFalse
        $r.state | Should -Be 'working'
        $r.linkHidden | Should -BeTrue
        $r.hint | Should -Be "Waiting for you to sign in... If you don't see the sign-in window, check the taskbar."
        $r.frames | Should -Be 0
    }
    It 'has the hint, the link and the 30 second limit in the source, and changes nothing about the connect call' {
        $t = [IO.File]::ReadAllText($script:RrPath)
        $t.Contains("'Waiting for you to sign in... If the sign-in window is not in front, click Show sign-in window.'") | Should -BeTrue
        $t.Contains("New-RrButton 'Show sign-in window' 'Link'") | Should -BeTrue
        $t.Contains('$script:RrSignInSeconds = 30') | Should -BeTrue
        $t.Contains("Connect-ExchangeOnline -CommandName @('Get-QuarantineMessage', 'Get-QuarantineMessageHeader', 'Export-QuarantineMessage', 'Get-AcceptedDomain') -ShowBanner:`$false -ErrorAction Stop") | Should -BeTrue
    }
}

Describe 'ReleaseRequests: source scans' {
    BeforeAll { $script:RrSource = [IO.File]::ReadAllText($script:RrPath) }
    It 'is read-only: no release, delete, block-list or Set-* Exchange cmdlets' {
        $script:RrSource | Should -Not -Match 'Release-QuarantineMessage'
        $script:RrSource | Should -Not -Match 'Delete-QuarantineMessage'
        $script:RrSource | Should -Not -Match 'New-TenantAllowBlockList'
        $script:RrSource | Should -Not -Match 'Remove-(Quarantine|Tenant)'
        # only the UI kit's Set-Qra* and Set-Access helpers and this file's own Set-Rr* helpers may start with Set-
        [regex]::Matches($script:RrSource, '\bSet-(?!Qra|Rr|Access\b)[A-Za-z]+').Count | Should -Be 0
        # the only Exchange cmdlets used
        $used = [regex]::Matches($script:RrSource, '\b(Get|Export|Connect|Disconnect)-(Quarantine|Exchange|AcceptedDomain|MessageTrace)[A-Za-z0-9]*') | ForEach-Object { $_.Value } | Sort-Object -Unique
        $used | Should -Be @('Connect-ExchangeOnline', 'Disconnect-ExchangeOnline', 'Export-QuarantineMessage', 'Get-AcceptedDomain', 'Get-QuarantineMessage', 'Get-QuarantineMessageHeader')
        $script:RrSource | Should -Not -Match 'Get-MessageTraceV2'
    }
    It 'contains none of the forbidden strings' {
        $forbidden = '-Force', '-AllowClobber', '-SkipPublisherCheck', 'Set-PSRepository', '-InstallationPolicy', 'SecurityProtocol', 'Set-ExecutionPolicy', '-ExecutionPolicy',
        '-WindowStyle', 'ConvertFrom-SecureString', 'AsPlainText', 'PasswordV2', 'DisableWAM', 'Device'
        foreach ($f in $forbidden) { $script:RrSource.Contains($f) | Should -BeFalse -Because "found '$f'" }
    }
    It 'writes only through the checked path and never to TEMP or non-zip files' {
        $script:RrSource | Should -Not -Match 'GetTempPath|\$env:TEMP|\$env:TMP|New-TemporaryFile'
        $script:RrSource | Should -Not -Match '\.eml''|\.partial|WriteAllText|WriteAllBytes|Set-Content|Out-File'
    }
    It 'has a UTF-8 BOM and CRLF line endings (both new files)' {
        foreach ($path in @($script:RrPath, $script:TestPath)) {
            $bytes = [IO.File]::ReadAllBytes($path)
            $bytes[0..2] | Should -Be @(0xEF, 0xBB, 0xBF) -Because $path
            ([System.Text.Encoding]::UTF8.GetString($bytes)) | Should -Not -Match "(?<!`r)`n" -Because $path
        }
    }
    It 'is plain ASCII after the BOM' {
        $bytes = [IO.File]::ReadAllBytes($script:RrPath)
        @($bytes[3..($bytes.Length - 1)] | Where-Object { $_ -gt 127 }).Count | Should -Be 0
    }
}

Describe 'Release requests: wording and window chrome' {
    It 'has no tick/ticked/unticked in any user-facing string' {
        $tokens = $null; $errs = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:RrPath, [ref]$tokens, [ref]$errs)
        $strings = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst] }, $true)
        @($strings | Where-Object { $_.Value -match '(?i)\b(un)?tick(ed)?\b' } | ForEach-Object { $_.Value }) | Should -BeNullOrEmpty
    }
    It 'uses select wording in the step summaries' {
        $t = [IO.File]::ReadAllText($script:RrPath)
        $t.Contains("'Nothing is selected by default. Select the messages to save.'") | Should -BeTrue
        $t.Contains("'Saves each selected message as a password-protected ZIP.'") | Should -BeTrue
    }
    It 'wires the header click, the checkbox refresh and Enter in the recipient box, and not the keystroke or the days control' {
        $t = [IO.File]::ReadAllText($script:RrPath)
        $t.Contains('$k.List.Add_ColumnClick(') | Should -BeTrue
        $t.Contains('$k.ChkHandled.Add_CheckedChanged(') | Should -BeTrue
        $t.Contains('$k.Recip.Add_KeyDown(') | Should -BeTrue
        $t.Contains('$k.Recip.Add_TextChanged(') | Should -BeFalse
        $t.Contains('$k.Days.Add_ValueChanged(') | Should -BeFalse
    }
    It 'gives the dialog the app icon and the taskbar identity (not for the screenshot build)' {
        $t = [IO.File]::ReadAllText($script:RrPath)
        $t.Contains('Set-QraWindowChrome $form -NoAppId:([bool]$NoAutoStart)') | Should -BeTrue
    }
}

Describe 'ReleaseRequests: per-monitor DPI (child Windows PowerShell 5.1)' {
    BeforeAll {
        $script:DpiHead = @"
`$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
"@ + "`r`n"
        $script:DpiTail = @"
. '$($script:KitPath)'
[System.Windows.Forms.Application]::EnableVisualStyles()
. '$($script:RrPath)'
function Show-Offscreen(`$form) {
    `$form.ShowInTaskbar = `$false; `$form.Opacity = 0; `$form.StartPosition = 'Manual'
    `$form.Location = New-Object System.Drawing.Point(-32000, -32000)
    `$form.Show(); [System.Windows.Forms.Application]::DoEvents()
}
"@ + "`r`n"
    }
    It 'registers the dialog; a change of DPI rescales its fonts, columns and form, and Update-RrView runs again' {
        $out = Invoke-ChildPs ($script:DpiHead + $script:DpiTail + @'
$d = New-RrDialog -Incoming (Join-Path $env:TEMP 'qra-rr-none') -NoAutoStart
Set-RrScreenshotState $d 'results'   # not shown: there is no window, so Windows sends no DPI message of its own
$base = Get-QraFormDpi $d.Form
$lv = $d.Ctl.List
$before = [ordered]@{ w = $d.Form.Width; h = $d.Form.Height; body = $d.Fonts.Body.Size; list = $lv.Font.Size }
$target = [int]($base * 0.75)
Invoke-QraDpiChange $d.Form $target (New-Object System.Drawing.Rectangle(10, 10, [int]($before.w * 0.75), [int]($before.h * 0.75)))
$colSum = ($lv.Columns | Measure-Object -Property Width -Sum).Sum
[ordered]@{ base = $base; stored = (Get-QraFormDpi $d.Form); err = $script:QraDpiLastError; bodyRatio = [Math]::Round($d.Fonts.Body.Size / $before.body, 3); listRatio = [Math]::Round($lv.Font.Size / $before.list, 3)
    colsFit = ($colSum -le $lv.ClientSize.Width); colsUsed = ($colSum -gt ($lv.ClientSize.Width * 0.8)); width = $d.Form.Width; expectWidth = [int]($before.w * 0.75); rows = $lv.Items.Count } | ConvertTo-Json -Compress
$d.Form.Dispose()
'@)
        $r = ($out | Where-Object { $_ -like '{*' } | Select-Object -Last 1) | ConvertFrom-Json
        $r.base | Should -BeGreaterThan 0
        $r.stored | Should -Be ([int]($r.base * 0.75))
        $r.err | Should -BeNullOrEmpty
        $r.bodyRatio | Should -BeGreaterThan 0.74; $r.bodyRatio | Should -BeLessThan 0.76
        $r.listRatio | Should -BeGreaterThan 0.74; $r.listRatio | Should -BeLessThan 0.76
        $r.colsFit | Should -BeTrue -Because 'Set-RrListColumns ran again for the new size'
        $r.colsUsed | Should -BeTrue
        $r.width | Should -Be $r.expectWidth
        $r.rows | Should -Be 3
    }
    It 'in system mode the dialog is not registered and nothing rescales' {
        $out = Invoke-ChildPs ($script:DpiHead + "`$env:QRA_DPI_MODE = 'system'`r`n" + $script:DpiTail + @'
$d = New-RrDialog -Incoming (Join-Path $env:TEMP 'qra-rr-none') -NoAutoStart
[ordered]@{ stored = (Get-QraFormDpi $d.Form); perMonitor = $script:QraPerMonitor; unit = [string]$d.Fonts.Body.Unit } | ConvertTo-Json -Compress
$d.Form.Dispose()
'@)
        $r = ($out | Where-Object { $_ -like '{*' } | Select-Object -Last 1) | ConvertFrom-Json
        $r.stored | Should -Be 0
        $r.perMonitor | Should -BeFalse
        $r.unit | Should -Be 'Point'
    }
    It 'opens at the DPI of its owner and gives the owner''s scale back when it closes' {
        $src = [IO.File]::ReadAllText($script:RrPath)
        $src.Contains('New-RrDialog -Incoming $Incoming -Owner $Owner') | Should -BeTrue
        $src | Should -Match 'Get-QraWindowDpi \$Owner'
        $src.Contains('Limit-FormToScreen $form $Owner') | Should -BeTrue
        $closing = $src.Substring($src.IndexOf('function Show-ReleaseRequestDialog'), 700)
        $closing | Should -Match 'finally \{[\s\S]*Use-QraFormDpi \$Owner'
    }
    It 'Update-RrView, Set-RrRows and the footer layout take the dialog''s own scale first' {
        foreach ($fn in 'Update-RrView', 'Set-RrRows') { (Get-Command $fn).ScriptBlock.ToString() | Should -Match 'Use-QraFormDpi \$d\.Form' }
        (Get-Command Update-RrView).ScriptBlock.ToString() | Should -Match '\$script:QraDpiBusy'
        [IO.File]::ReadAllText($script:RrPath) | Should -Match 'Use-QraFormDpi \$dd\.Form'
    }
}

Describe 'ReleaseRequests: cancelling a list load and the painted check boxes (child Windows PowerShell 5.1)' {
    BeforeAll {
        $script:CancelHead = @"
`$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
Add-Type -Namespace CancelTest -Name Win -MemberDefinition '[DllImport("user32.dll")] public static extern System.IntPtr SendMessage(System.IntPtr h, int msg, System.IntPtr w, System.IntPtr l);'
. '$($script:KitPath)'
[System.Windows.Forms.Application]::EnableVisualStyles()
. '$($script:RrPath)'
function Show-Offscreen(`$form) {
    `$form.ShowInTaskbar = `$false; `$form.Opacity = 0; `$form.StartPosition = 'Manual'
    `$form.Location = New-Object System.Drawing.Point(-32000, -32000)
    `$form.Show(); [System.Windows.Forms.Application]::DoEvents()
}
function Wait-Until([scriptblock]`$cond, [int]`$seconds = 40) {
    `$end = [DateTime]::UtcNow.AddSeconds(`$seconds)
    while (-not (& `$cond) -and [DateTime]::UtcNow -lt `$end) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 25 }
}
function Pump([int]`$ms) { `$end = [DateTime]::UtcNow.AddMilliseconds(`$ms); while ([DateTime]::UtcNow -lt `$end) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 20 } }
function Out-AsciiJson(`$obj) {
    `$j = `$obj | ConvertTo-Json -Compress -Depth 5
    [regex]::Replace(`$j, '[^\x00-\x7F]', { param(`$m) ('\u{0:x4}' -f [int][char]`$m.Value) })
}
"@ + "`r`n"
        # The stub listing cmdlet runs in the dialog's session. While $State.Slow is set it takes about 30 seconds (in short sleeps, so a stop reaches it quickly).
        $script:CancelStubs = @'
function Connect-ExchangeOnline { [CmdletBinding()] param([switch]$ShowBanner, [string[]]$CommandName) }
function Disconnect-ExchangeOnline { [CmdletBinding()] param([switch]$Confirm) }
function Get-QuarantineMessage {
    [CmdletBinding()] param($ReleaseStatus, $PageSize, $StartReceivedDate, $EndReceivedDate, $RecipientAddress, $MessageId)
    $State.Calls = @($State.Calls | Where-Object { $_ }) + "status=$ReleaseStatus"
    if ($State.Slow) { for ($i = 0; $i -lt 300; $i++) { Start-Sleep -Milliseconds 100 } }
    function Row($n, $at, $who, $subject, $status) { [pscustomobject]@{ Identity = "g$n\a$n"; ReleaseStatus = $status; Released = $false; ReceivedTime = [datetime]("2026-11-25 $at")
        SenderAddress = "$who@invoice-pay.example"; RecipientAddress = @("r$n@corp.example"); Subject = $subject; QuarantineTypes = 'Phish'; Expires = [datetime]'2026-12-25' } }
    if ($ReleaseStatus -eq 'Requested') { Row 1 '08:10' 'ccc' 'one' 'REQUESTED'; Row 2 '09:00' 'aaa' 'two' 'REQUESTED'; Row 3 '10:00' 'bbb' 'three' 'REQUESTED' }
    if ($ReleaseStatus -eq 'Denied') { Row 4 '07:00' 'ddd' 'four' 'DENIED' }
}
$d = New-RrDialog -Incoming (Join-Path $env:TEMP 'qra-rr-cancel') -SessionFunctions @('Connect-ExchangeOnline', 'Disconnect-ExchangeOnline', 'Get-QuarantineMessage') -NoAutoStart
Show-Offscreen $d.Form
$d.Module = [pscustomobject]@{ Installed = $true; Version = '9.9.9'; InstallCommand = '' }
Update-RrView $d
$d.Ctl.BSignIn.PerformClick()
Wait-Until { $d.ListState -eq 'loaded' -or $d.ListState -eq 'failed' }
$sess = $d.Session
function Keys { (@($d.Ctl.List.Items | ForEach-Object { $_.Tag.Key }) -join ',') }
function Ticked { (@($d.Ctl.List.CheckedItems | ForEach-Object { $_.Tag.Key } | Sort-Object) -join ',') }
function Requested { @($sess.State.Calls | Where-Object { $_ -eq 'status=Requested' }).Count }
'@
    }
    It 'shows a Cancel link while a list loads, cancels without blocking, keeps rows and ticks, reverts the checkbox, and the next list works' {
        $r = Get-ChildJson (Invoke-ChildPs ($script:CancelHead + $script:CancelStubs + @'
$out = [ordered]@{ kind = $d.Ctl.ChkHandled.GetType().FullName; listKeys = (Keys); loadedState = $d.ListState; cancelHiddenIdle = (-not $d.Ctl.BCancel.Visible); cancelType = $d.Ctl.BCancel.GetType().FullName; cancelVariant = [string]$d.Ctl.BCancel.Variant }
foreach ($it in $d.Ctl.List.Items) { if ($it.Tag.Key -eq 'g1' -or $it.Tag.Key -eq 'g2') { $it.Checked = $true } }
$out.tickBefore = (Ticked); $out.msgBefore = $d.ListMsg
$sess.State.Slow = $true
$sess.State.Calls = @()
$d.Ctl.ChkHandled.Checked = $true
$out.loading = $d.ListState; $out.cancelShown = [bool]$d.Ctl.BCancel.Visible; $out.cancelText = $d.Ctl.BCancel.Text; $out.byCheckbox = [bool]$d.ListByCheckbox
$out.cancelRightOfNote = ($d.Ctl.BCancel.Left -gt $d.Ctl.LblList.Left)
$out.cancelAboveNote = ($d.Ctl.BCancel.Parent.Controls.GetChildIndex($d.Ctl.BCancel) -lt $d.Ctl.LblList.Parent.Controls.GetChildIndex($d.Ctl.LblList))   # lower index = drawn on top; the full-width note must not cover the link on screen
# the window keeps pumping while the step sleeps
$ticks = 0; $end = [DateTime]::UtcNow.AddMilliseconds(600); while ([DateTime]::UtcNow -lt $end) { [System.Windows.Forms.Application]::DoEvents(); $ticks++; Start-Sleep -Milliseconds 20 }
$out.pumped = $ticks
$work = $d.Work
$sw = [Diagnostics.Stopwatch]::StartNew()
$d.Ctl.BCancel.PerformClick()
$out.clickMs = [int]$sw.ElapsedMilliseconds
$out.afterState = $d.ListState; $out.afterChecked = [bool]$d.Ctl.ChkHandled.Checked; $out.noteShown = [bool]$d.Ctl.LblCancelNote.Visible; $out.noteText = $d.Ctl.LblCancelNote.Text
$out.cancelGone = (-not $d.Ctl.BCancel.Visible); $out.spinnerOff = (-not $d.Ctl.SpList.Visible)
$out.keysAfter = (Keys); $out.tickAfter = (Ticked); $out.msgAfter = $d.ListMsg; $out.cancelledFlag = [bool]$work.Cancelled
$out.workHeld = [bool]$d.Work     # the stopping step still owns the session until it has ended
$out.refreshDisabledWhileStopping = (-not $d.Ctl.BRefresh.Enabled)
Wait-Until { -not $d.Work } 30
$out.stoppedMs = [int]$sw.ElapsedMilliseconds; $out.workCleared = (-not $d.Work); $out.sessionCurrentCleared = ($null -eq $sess.Current)
Pump 300
$out.keysSettled = (Keys); $out.tickSettled = (Ticked); $out.stateSettled = $d.ListState; $out.noteStill = [bool]$d.Ctl.LblCancelNote.Visible; $out.requestedOnce = (Requested); $out.pending = [bool]$d.PendingRefresh
$out.connect = $d.ConnectState; $out.refreshEnabledAfter = [bool]$d.Ctl.BRefresh.Enabled
# the session and the connection are still usable: a following list step works (and its result is applied)
$sess.State.Slow = $false
$sess.State.Calls = @()
$d.Ctl.ChkHandled.Checked = $true
Wait-Until { $d.ListState -eq 'loaded' }
$out.nextState = $d.ListState; $out.nextKeys = (Keys); $out.nextTicked = (Ticked); $out.nextChecked = [bool]$d.Ctl.ChkHandled.Checked; $out.nextNote = [bool]$d.Ctl.LblCancelNote.Visible; $out.nextHandled = [bool]$d.IncludeHandled
$d.Ctl.BRefresh.PerformClick()
Wait-Until { $d.ListState -eq 'loaded' -and -not $d.Work }
$out.refreshKeys = (Keys); $out.refreshState = $d.ListState
$d.Form.Close()
Out-AsciiJson ([pscustomobject]$out)
'@))
        $r.kind | Should -Be 'QraUi.CheckBox'
        $r.listKeys | Should -Be 'g3,g2,g1'
        $r.cancelHiddenIdle | Should -BeTrue
        $r.cancelType | Should -Be 'QraUi.ModernButton'
        $r.cancelVariant | Should -Be 'Link'
        $r.tickBefore | Should -Be 'g1,g2'
        $r.loading | Should -Be 'loading'
        $r.cancelShown | Should -BeTrue
        $r.cancelText | Should -Be 'Cancel'
        $r.byCheckbox | Should -BeTrue
        $r.cancelRightOfNote | Should -BeTrue
        $r.cancelAboveNote | Should -BeTrue -Because 'the opaque full-width note label painted over the link on a real screen (DrawToBitmap hid this)'
        $r.pumped | Should -BeGreaterThan 10 -Because 'the UI thread is free while the list step runs'
        $r.clickMs | Should -BeLessThan 1500 -Because 'Cancel does not wait for the pipeline'
        $r.afterState | Should -Be 'loaded' -Because 'back to the state before the load'
        $r.afterChecked | Should -BeFalse -Because 'the checkbox goes back to its previous state'
        $r.noteShown | Should -BeTrue
        $r.noteText | Should -Be 'Loading cancelled.'
        $r.cancelGone | Should -BeTrue
        $r.spinnerOff | Should -BeTrue
        $r.keysAfter | Should -Be 'g3,g2,g1'
        $r.tickAfter | Should -Be 'g1,g2'
        $r.msgAfter | Should -Be $r.msgBefore
        $r.cancelledFlag | Should -BeTrue
        $r.workHeld | Should -BeTrue
        $r.refreshDisabledWhileStopping | Should -BeTrue
        $r.workCleared | Should -BeTrue
        $r.stoppedMs | Should -BeLessThan 15000
        $r.sessionCurrentCleared | Should -BeTrue
        $r.keysSettled | Should -Be 'g3,g2,g1' -Because 'the cancelled step applies no rows'
        $r.tickSettled | Should -Be 'g1,g2'
        $r.stateSettled | Should -Be 'loaded'
        $r.noteStill | Should -BeTrue
        $r.requestedOnce | Should -Be 1
        $r.pending | Should -BeFalse
        $r.connect | Should -Be 'done'
        $r.refreshEnabledAfter | Should -BeTrue
        $r.nextState | Should -Be 'loaded'
        $r.nextKeys | Should -Be 'g3,g2,g1,g4'
        $r.nextTicked | Should -Be 'g1,g2'
        $r.nextChecked | Should -BeTrue
        $r.nextHandled | Should -BeTrue
        $r.nextNote | Should -BeFalse -Because 'the note goes away with the next load'
        $r.refreshKeys | Should -Be 'g3,g2,g1,g4'
        $r.refreshState | Should -Be 'loaded'
    }
    It 'toggling the checkbox again while its own load runs cancels and reverts it, and queues no second load' {
        $r = Get-ChildJson (Invoke-ChildPs ($script:CancelHead + $script:CancelStubs + @'
$sess.State.Slow = $true
$sess.State.Calls = @()
$out = [ordered]@{ keysBefore = (Keys) }
$d.Ctl.ChkHandled.Checked = $true
$out.loading = $d.ListState
$work = $d.Work
Pump 400
$d.Ctl.ChkHandled.Checked = $false       # the same checkbox again
$out.afterState = $d.ListState; $out.afterChecked = [bool]$d.Ctl.ChkHandled.Checked; $out.cancelled = [bool]$work.Cancelled; $out.pending = [bool]$d.PendingRefresh; $out.note = [bool]$d.Ctl.LblCancelNote.Visible
Wait-Until { -not $d.Work } 30
Pump 1200
$out.workCleared = (-not $d.Work); $out.requested = @($sess.State.Calls | Where-Object { $_ -eq 'status=Requested' }).Count; $out.allCalls = (@($sess.State.Calls) -join ',')
$out.stateEnd = $d.ListState; $out.keysEnd = (Keys); $out.checkedEnd = [bool]$d.Ctl.ChkHandled.Checked; $out.pendingEnd = [bool]$d.PendingRefresh
# a third toggle starts a normal load again
$sess.State.Slow = $false
$d.Ctl.ChkHandled.Checked = $true
Wait-Until { $d.ListState -eq 'loaded' }
$out.thirdKeys = (Keys)
$d.Form.Close()
Out-AsciiJson ([pscustomobject]$out)
'@))
        $r.keysBefore | Should -Be 'g3,g2,g1'
        $r.loading | Should -Be 'loading'
        $r.cancelled | Should -BeTrue
        $r.afterState | Should -Be 'loaded'
        $r.afterChecked | Should -BeFalse
        $r.pending | Should -BeFalse -Because 'a toggle of the checkbox''s own load is a cancel, not a queued refresh'
        $r.note | Should -BeTrue
        $r.workCleared | Should -BeTrue
        $r.requested | Should -Be 1 -Because 'exactly the first load ran; no second load was queued'
        $r.stateEnd | Should -Be 'loaded'
        $r.keysEnd | Should -Be 'g3,g2,g1'
        $r.checkedEnd | Should -BeFalse
        $r.pendingEnd | Should -BeFalse
        $r.thirdKeys | Should -Be 'g3,g2,g1,g4'
    }
    It 'Esc cancels a list load (only then); a Refresh-button load is cancelled without touching the checkbox' {
        $r = Get-ChildJson (Invoke-ChildPs ($script:CancelHead + $script:CancelStubs + @'
$form = $d.Form
$onKey = [System.Windows.Forms.Control].GetMethod('OnKeyDown', [Reflection.BindingFlags]'NonPublic,Instance')
function Press-Esc { $ke = [System.Windows.Forms.KeyEventArgs]::new([System.Windows.Forms.Keys]::Escape); [void]$onKey.Invoke($form, @($ke)); $ke }
$out = [ordered]@{ keyPreview = [bool]$form.KeyPreview }
$idle = Press-Esc
$out.idleHandled = [bool]$idle.Handled; $out.idleState = $d.ListState; $out.idleNote = [bool]$d.Ctl.LblCancelNote.Visible
$sess.State.Slow = $true
$d.Ctl.BRefresh.PerformClick()
$out.loading = $d.ListState; $out.byCheckbox = [bool]$d.ListByCheckbox
Pump 300
$esc = Press-Esc
$out.escHandled = [bool]$esc.Handled; $out.escState = $d.ListState; $out.escNote = [bool]$d.Ctl.LblCancelNote.Visible; $out.escChecked = [bool]$d.Ctl.ChkHandled.Checked
Wait-Until { -not $d.Work } 30
$out.keys = (Keys)
$second = Press-Esc
$out.secondHandled = [bool]$second.Handled
# a real key message reaches the form handler too
$sess.State.Slow = $true
$d.Ctl.BRefresh.PerformClick(); Pump 300
[void][CancelTest.Win]::SendMessage($form.Handle, 0x100, [IntPtr]0x1B, [IntPtr]0x00010001)
[System.Windows.Forms.Application]::DoEvents()
$out.messageCancelled = ($d.ListState -eq 'loaded')
Wait-Until { -not $d.Work } 30
$d.Form.Close()
Out-AsciiJson ([pscustomobject]$out)
'@))
        $r.keyPreview | Should -BeTrue
        $r.idleHandled | Should -BeFalse -Because 'Esc does nothing when no list is loading'
        $r.idleState | Should -Be 'loaded'
        $r.idleNote | Should -BeFalse
        $r.loading | Should -Be 'loading'
        $r.byCheckbox | Should -BeFalse
        $r.escHandled | Should -BeTrue
        $r.escState | Should -Be 'loaded'
        $r.escNote | Should -BeTrue
        $r.escChecked | Should -BeFalse
        $r.keys | Should -Be 'g3,g2,g1'
        $r.secondHandled | Should -BeFalse
        $r.messageCancelled | Should -BeTrue
    }
    It 'an export is not cancellable: the link stays hidden, Esc and Stop-RrListLoad do nothing, and the checkbox still queues a refresh (PendingRefresh)' {
        $r = Get-ChildJson (Invoke-ChildPs ($script:CancelHead + $script:CancelStubs + @'
$sess.State.Calls = @()
# a stand-in for a running export step (the real one is covered by the sorting test)
$fake = Invoke-RrStep $sess { Start-Sleep -Seconds 4; 'x' } @{}
$d.Batch = @{ Items = @(); Index = 0; Results = @(); Password = (New-Object System.Security.SecureString) }
$d.Work = $fake; $d.WorkKind = 'export'; $d.SaveState = 'saving'; $d.SaveProgress = 'Saving 1 of 1...'; $d.Poll.Start()
Update-RrView $d
$out = [ordered]@{ cancelHidden = (-not $d.Ctl.BCancel.Visible) }
$out.stopReturned = [bool](Stop-RrListLoad $d); $out.cancelledFlag = [bool]$fake.Cancelled
$onKey = [System.Windows.Forms.Control].GetMethod('OnKeyDown', [Reflection.BindingFlags]'NonPublic,Instance')
$ke = [System.Windows.Forms.KeyEventArgs]::new([System.Windows.Forms.Keys]::Escape); [void]$onKey.Invoke($d.Form, @($ke)); $out.escHandled = [bool]$ke.Handled
$d.Ctl.ChkHandled.Checked = $true
$out.pendingFlag = [bool]$d.PendingRefresh; $out.requestedWhileBusy = @($sess.State.Calls | Where-Object { $_ -eq 'status=Requested' }).Count; $out.stillExport = $d.WorkKind
Wait-Until { $d.ListState -eq 'loaded' -and -not $d.PendingRefresh -and -not $d.Work } 40
$out.pendingAfter = [bool]$d.PendingRefresh; $out.requestedAfter = @($sess.State.Calls | Where-Object { $_ -eq 'status=Requested' }).Count; $out.keysAfter = (Keys); $out.handledAfter = [bool]$d.IncludeHandled
$out.checkedAfter = [bool]$d.Ctl.ChkHandled.Checked
$d.Form.Close()
Out-AsciiJson ([pscustomobject]$out)
'@))
        $r.cancelHidden | Should -BeTrue
        $r.stopReturned | Should -BeFalse
        $r.cancelledFlag | Should -BeFalse
        $r.escHandled | Should -BeFalse
        $r.pendingFlag | Should -BeTrue
        $r.requestedWhileBusy | Should -Be 0
        $r.stillExport | Should -Be 'export'
        $r.pendingAfter | Should -BeFalse
        $r.requestedAfter | Should -Be 1
        $r.keysAfter | Should -Be 'g3,g2,g1,g4'
        $r.handledAfter | Should -BeTrue
        $r.checkedAfter | Should -BeTrue
    }
    It 'the dialog uses the painted check box and row check images, and rebuilds the row images when it is rescaled' {
        $r = Get-ChildJson (Invoke-ChildPs ($script:CancelHead + @'
Set-QraEmulatedDpi 96
$d = New-RrDialog -Incoming (Join-Path $env:TEMP 'qra-rr-none') -NoAutoStart
Set-RrScreenshotState $d 'results'
$lv = $d.Ctl.List
$base = Get-QraFormDpi $d.Form
Invoke-QraDpiChange $d.Form 96 $null
$img1 = $lv.StateImageList
$ck = $d.Ctl.ChkHandled
$b0 = [ordered]@{ box = $ck.BoxSize; images = $img1.Images.Count; size = $img1.ImageSize.Width; compat = $lv.UseCompatibleStateImageBehavior; ticked = $lv.CheckedItems.Count }
Invoke-QraDpiChange $d.Form 144 $null
$img2 = $lv.StateImageList
[ordered]@{ err = $script:QraDpiLastError; type = $ck.GetType().FullName; base = $base; before = $b0; box144 = $ck.BoxSize; size144 = $img2.ImageSize.Width; images144 = $img2.Images.Count
    rebuilt = -not [object]::ReferenceEquals($img1, $img2); ticked144 = $lv.CheckedItems.Count; rows = $lv.Items.Count; layoutWidth = $ck.Width } | ConvertTo-Json -Compress -Depth 4
$d.Form.Dispose()
'@))
        $r.err | Should -BeNullOrEmpty
        $r.type | Should -Be 'QraUi.CheckBox'
        $r.before.images | Should -Be 2
        $r.before.compat | Should -BeFalse
        $r.before.ticked | Should -Be 2
        $r.before.size | Should -Be ([int]$r.before.box) -Because 'the row check boxes are drawn at the same size as the stand-alone one at 16 px'
        $r.box144 | Should -Be 24
        $r.size144 | Should -Be 24
        $r.images144 | Should -Be 2
        $r.rebuilt | Should -BeTrue
        $r.ticked144 | Should -Be 2
        $r.rows | Should -Be 3
    }
}
Describe 'ReleaseRequests: sign-in CommandName' {
    It 'rejects an older loaded module before sign-in even when the command exists' {
        function Get-Module { [pscustomobject]@{ Version=[version]'3.6.9' } }
        function Connect-ExchangeOnline { throw 'must not connect' }
        { & (Get-RrConnectScript) } | Should -Throw '*3.7.0*'
    }
    It 'limits Connect-ExchangeOnline to the four read/export cmdlets and excludes Get-MessageTraceV2' {
        $allowed = @(Get-RrAllowedCommand)
        $allowed | Should -Be @('Get-QuarantineMessage', 'Get-QuarantineMessageHeader', 'Export-QuarantineMessage', 'Get-AcceptedDomain')
        $script:CapturedCmds = $null
        function global:Connect-ExchangeOnline {
            [CmdletBinding()]
            param([switch]$ShowBanner, [string[]]$CommandName)
            $null = $ShowBanner
            $script:CapturedCmds = @($CommandName)
        }
        try {
            & (Get-RrConnectScript)
            $script:CapturedCmds | Should -Be $allowed
            $script:CapturedCmds | Should -Not -Contain 'Get-MessageTraceV2'
        } finally {
            Remove-Item 'function:global:Connect-ExchangeOnline' -ErrorAction SilentlyContinue
        }
    }
}

Describe 'ReleaseRequests: capability check and runtime access errors' {
    It 'detects available commands without inspecting role names' {
        function Get-Command { param($Name) if ($Name -in $availableCommands) { $Name } }
        $availableCommands = @(Get-RrAllowedCommand)
        $all = Get-RrCapabilitySet
        $all.List | Should -BeTrue
        $all.Header | Should -BeTrue
        $all.Export | Should -BeTrue
        $all.AcceptedDomains | Should -BeTrue

        $availableCommands = @($availableCommands | Where-Object { $_ -ne 'Export-QuarantineMessage' })
        $reader = Get-RrCapabilitySet
        $reader.List | Should -BeTrue
        $reader.Header | Should -BeTrue
        $reader.Export | Should -BeFalse
        $reader.AcceptedDomains | Should -BeTrue

        $availableCommands = @('Get-AcceptedDomain')
        $operator = Get-RrCapabilitySet
        $operator.List | Should -BeFalse
        $operator.Header | Should -BeFalse
        $operator.Export | Should -BeFalse
        $operator.AcceptedDomains | Should -BeTrue
    }
    It 'classifies access errors separately from transient and expired-session errors' {
        Test-RrAccessError "The term 'Export-QuarantineMessage' is not recognized as a name of a cmdlet." | Should -BeTrue
        Test-RrAccessError 'Access denied: insufficient permissions for this cmdlet.' | Should -BeTrue
        Test-RrAccessError 'Unauthorized: RBAC role does not allow this command.' | Should -BeTrue
        Test-RrAccessError 'The remote server timed out after 30 seconds.' | Should -BeFalse
        Test-RrAccessError 'Temporary network failure.' | Should -BeFalse

        $sessionErrors = @(
            'HTTP 401 Unauthorized: access token has expired.'
            'AADSTS50173: Fresh credentials needed.'
            'AADSTS700082: The refresh token has expired.'
            'The Exchange Online session has expired. Run Connect-ExchangeOnline.'
            'Session is closed or broken.'
            'Not connected to Exchange Online.'
            'invalid_grant: interaction_required'
        )
        foreach ($se in $sessionErrors) {
            Test-RrSessionError $se | Should -BeTrue -Because "should detect session error: $se"
            Test-RrAccessError $se | Should -BeFalse -Because "session error must not be classified as permission error: $se"
        }
        Test-RrSessionError 'Access denied: insufficient permissions for this cmdlet.' | Should -BeFalse
        Test-RrSessionError 'Unauthorized: RBAC role does not allow this command.' | Should -BeFalse
        Test-RrSessionError 'The remote server timed out after 30 seconds.' | Should -BeFalse
        # Policy/access blocks are sign-in failures, never expired sessions
        foreach ($pb in @('AADSTS53003: Access has been blocked by Conditional Access policies.', 'AADSTS50105: Your administrator has configured the application to block users.', 'AADSTS53000: Device is not in required device state.', 'Authentication failed due to policy.')) {
            Test-RrSessionError $pb | Should -BeFalse -Because "policy block must not look like session expiry: $pb"
        }
    }
    It 'detects user-cancelled sign-in separately from failures' {
        foreach ($c in @('authentication_canceled: The user canceled authentication.', 'User canceled sign-in.', 'AADSTS65004: User declined to consent.', 'System.OperationCanceledException')) {
            Test-RrSignInCancel $c | Should -BeTrue -Because "should detect cancel: $c"
        }
        Test-RrSignInCancel 'AADSTS53003: Blocked by policy.' | Should -BeFalse
        Test-RrSignInCancel 'Network connection failed.' | Should -BeFalse
    }
    It 'identifies and disconnects only the connection created by this session' {
        function Get-ConnectionInformation {
            [pscustomobject]@{ ConnectionId='old'; Organization='old.example'; State='Connected' }
            [pscustomobject]@{ ConnectionId='new'; Organization='new.example'; State='Connected' }
        }
        function Disconnect-ExchangeOnline {
            [CmdletBinding(SupportsShouldProcess)] param([string]$ConnectionId)
            $State.ClosedId = $ConnectionId
        }
        $session = New-RrSession @('Get-ConnectionInformation','Get-RrConnectionTenant','Disconnect-ExchangeOnline')
        $session.State.PriorConnections = @('old')
        try {
            $work = Invoke-RrStep $session { Get-RrConnectionTenant }
            $result = Complete-RrStep $work
        } finally { Close-RrSession $session }
        $result.Output[0].TenantDomain | Should -Be 'new.example'
        $session.State.ClosedId | Should -Be 'new'
    }
    It 'extracts tenant domain and key from Get-ConnectionInformation without exposing user name' {
        function Get-ConnectionInformation { @([pscustomobject]@{ Organization = 'contoso.example'; UserPrincipalName = 'analyst@other.example'; TenantID = '11111111-1111-4111-8111-111111111111'; State = 'Connected' }) }
        $t1 = Get-RrConnectionTenant
        $t1.TenantDomain | Should -Be 'contoso.example'
        $t1.TenantKey | Should -Be '11111111-1111-4111-8111-111111111111'
        function Get-ConnectionInformation { @([pscustomobject]@{ Organization = ''; UserPrincipalName = 'secret-user@corp.example'; TenantID = '22222222-2222-4222-8222-222222222222'; State = 'Connected' }) }
        $t2 = Get-RrConnectionTenant
        $t2.TenantDomain | Should -Be 'corp.example'
        $t2.TenantDomain | Should -Not -Match 'secret-user'
        $t2.TenantKey | Should -Be '22222222-2222-4222-8222-222222222222'
        function Get-ConnectionInformation { @() }
        $t3 = Get-RrConnectionTenant
        $t3.TenantDomain | Should -Be ''
        $t3.TenantKey | Should -Be ''
    }
    It 'asks to sign in again instead of disabling capabilities on an expired or lost session' {
        $caps = [pscustomobject]@{ List = $true; Header = $true; Export = $true; AcceptedDomains = $true }
        $rSess = Resolve-RrCapabilityOnError -Capabilities $caps -Action 'List' -ErrorRecord 'HTTP 401 Unauthorized: access token has expired.'
        $rSess.Disabled | Should -BeFalse
        $rSess.SessionExpired | Should -BeTrue
        $rSess.Capabilities.List | Should -BeTrue
        $rSess.Capabilities.Header | Should -BeTrue
        $rSess.Capabilities.Export | Should -BeTrue
        $rSess.Capabilities.AcceptedDomains | Should -BeTrue
        $rSess.Message | Should -Be 'Your sign-in session expired. Sign in again.'
        $rSess.Message | Should -Not -Match 'Your role cannot'

        $rLost = Resolve-RrCapabilityOnError -Capabilities $caps -Action 'Export' -ErrorRecord "The term 'Export-QuarantineMessage' is not recognized." -SessionConnected $false
        $rLost.Disabled | Should -BeFalse
        $rLost.SessionExpired | Should -BeTrue
        $rLost.Capabilities.Export | Should -BeTrue
        $rLost.Message | Should -Be 'Your sign-in session expired. Sign in again.'
    }
    It 'turns off only the failing action with the approved one-line message' {
        $caps = [pscustomobject]@{ List = $true; Header = $true; Export = $true; AcceptedDomains = $true }
        $r1 = Resolve-RrCapabilityOnError -Capabilities $caps -Action 'Export' -ErrorRecord "The term 'Export-QuarantineMessage' is not recognized."
        $r1.Disabled | Should -BeTrue
        $r1.Capabilities.Export | Should -BeFalse
        $r1.Capabilities.List | Should -BeTrue
        $r1.Capabilities.Header | Should -BeTrue
        $r1.Capabilities.AcceptedDomains | Should -BeTrue
        $r1.Message | Should -Be 'Your role cannot download here. Download it in Defender, then choose Add files.'

        $r2 = Resolve-RrCapabilityOnError -Capabilities $caps -Action 'List' -ErrorRecord 'Access denied.'
        $r2.Disabled | Should -BeTrue
        $r2.Capabilities.List | Should -BeFalse
        $r2.Message | Should -Be 'Your role cannot list messages here.'

        $r3 = Resolve-RrCapabilityOnError -Capabilities $caps -Action 'Header' -ErrorRecord 'Unauthorized.'
        $r3.Disabled | Should -BeTrue
        $r3.Capabilities.Header | Should -BeFalse
        $r3.Message | Should -Be 'Your role cannot read message headers.'

        $r4 = Resolve-RrCapabilityOnError -Capabilities $caps -Action 'AcceptedDomains' -ErrorRecord 'Access denied.'
        $r4.Disabled | Should -BeTrue
        $r4.Capabilities.AcceptedDomains | Should -BeFalse
        $r4.Message | Should -Be 'Your role cannot load organization domains.'

        $r5 = Resolve-RrCapabilityOnError -Capabilities $caps -Action 'Header' -ErrorRecord 'Network timeout.'
        $r5.Disabled | Should -BeFalse
        $r5.Capabilities.Header | Should -BeTrue
    }
}

Describe 'ReleaseRequests: header fetch and identity guard' {
    BeforeAll {
        $script:GoodId = '11111111-2222-4333-8444-555555555555\aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'
        $script:OtherId = '99999999-2222-4333-8444-555555555555\aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'
        if (-not (Get-Command Get-QuarantineMessageHeader -ErrorAction SilentlyContinue)) {
            function global:Get-QuarantineMessageHeader { [CmdletBinding()] param([string]$Identity) $null = $Identity }
        }
    }
    AfterAll {
        Remove-Item 'function:global:Get-QuarantineMessageHeader' -ErrorAction SilentlyContinue
    }
    It 'accepts only GUID\GUID identities' {
        Test-RrIdentity $script:GoodId | Should -BeTrue
        Test-RrIdentity ($script:GoodId.ToUpperInvariant()) | Should -BeTrue
        foreach ($bad in @('', '   ', $null, '11111111-2222-4333-8444-555555555555', 'not-a-guid\also-bad', ($script:GoodId + '\extra'))) {
            Test-RrIdentity $bad | Should -BeFalse -Because "value='$bad'"
        }
    }
    It 'rejects invalid identity without calling Get-QuarantineMessageHeader' {
        Mock Get-QuarantineMessageHeader { throw 'must not be called' }
        $hr = Get-RrMessageHeader -Identity 'bad-id'
        $hr.Ok | Should -BeFalse
        $hr.Header | Should -Be ''
        Should -Invoke Get-QuarantineMessageHeader -Times 0 -Exactly
    }
    It 'requires exactly one result whose Identity matches the requested identity' {
        Mock Get-QuarantineMessageHeader { @() }
        (Get-RrMessageHeader -Identity $script:GoodId).Ok | Should -BeFalse

        Mock Get-QuarantineMessageHeader {
            @(
                [pscustomobject]@{ Identity = $script:GoodId; Header = 'From: a@b.example'; Organization = 'corp.example' },
                [pscustomobject]@{ Identity = $script:GoodId; Header = 'From: c@d.example'; Organization = 'corp.example' }
            )
        }
        (Get-RrMessageHeader -Identity $script:GoodId).Ok | Should -BeFalse

        Mock Get-QuarantineMessageHeader { [pscustomobject]@{ Identity = $script:OtherId; Header = 'From: a@b.example'; Organization = 'corp.example' } }
        (Get-RrMessageHeader -Identity $script:GoodId).Ok | Should -BeFalse
    }
    It 'returns Header, Identity, Organization in memory only without writing files' {
        $fakeTemp = Join-Path $TestDrive ('hdr-temp-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Force -Path $fakeTemp | Out-Null
        $oldTemp = $env:TEMP; $oldTmp = $env:TMP
        $env:TEMP = $fakeTemp; $env:TMP = $fakeTemp
        try {
            Mock Get-QuarantineMessageHeader {
                [pscustomobject]@{ Identity = $script:GoodId; Header = "From: a@b.example`r`nSubject: Hello"; Organization = 'corp.example' }
            }
            $res = Get-RrMessageHeader -Identity $script:GoodId
            $res.Ok | Should -BeTrue
            $res.Identity | Should -Be $script:GoodId
            $res.Organization | Should -Be 'corp.example'
            $res.Header | Should -Match 'Subject: Hello'
            $res.Truncated | Should -BeFalse
            @(Get-ChildItem -LiteralPath $fakeTemp -Force).Count | Should -Be 0
        } finally {
            $env:TEMP = $oldTemp; $env:TMP = $oldTmp
        }
    }
    It 'caps raw header size at 256 KB, fields at 1000, and Received hops at 100' {
        Mock Get-QuarantineMessageHeader {
            [pscustomobject]@{ Identity = $script:GoodId; Header = ('X-Pad: ' + ('a' * 270000)); Organization = 'corp.example' }
        }
        $rSize = Get-RrMessageHeader -Identity $script:GoodId
        $rSize.Ok | Should -BeTrue
        $rSize.Truncated | Should -BeTrue
        $rSize.Header.Length | Should -BeLessOrEqual 262144

        Mock Get-QuarantineMessageHeader {
            $lines = 1..1050 | ForEach-Object { "X-F$_`: val" }
            [pscustomobject]@{ Identity = $script:GoodId; Header = ($lines -join "`r`n"); Organization = 'corp.example' }
        }
        $rFields = Get-RrMessageHeader -Identity $script:GoodId
        $rFields.Ok | Should -BeTrue
        $rFields.Truncated | Should -BeTrue
        @($rFields.Header -split '\r?\n' | Where-Object { $_ -match '^X-F\d+:' }).Count | Should -BeLessOrEqual 1000

        Mock Get-QuarantineMessageHeader {
            $lines = 1..120 | ForEach-Object { "Received: from h$_.example by m.example" }
            [pscustomobject]@{ Identity = $script:GoodId; Header = ($lines -join "`r`n"); Organization = 'corp.example' }
        }
        $rHops = Get-RrMessageHeader -Identity $script:GoodId
        $rHops.Ok | Should -BeTrue
        $rHops.Truncated | Should -BeTrue
        @($rHops.Header -split '\r?\n' | Where-Object { $_ -match '^Received:' }).Count | Should -BeLessOrEqual 100
    }
    It 'flags access errors from Get-QuarantineMessageHeader without exposing raw stack text' {
        Mock Get-QuarantineMessageHeader { throw 'Access denied: role cannot read headers.' }
        $res = Get-RrMessageHeader -Identity $script:GoodId
        $res.Ok | Should -BeFalse
        $res.AccessDenied | Should -BeTrue
        $res.SessionExpired | Should -BeFalse
        $res.Message | Should -Be 'Your role cannot read message headers.'
    }
    It 'flags expired-session errors from Get-QuarantineMessageHeader separately from access denied' {
        Mock Get-QuarantineMessageHeader { throw 'HTTP 401 Unauthorized: access token has expired.' }
        $res = Get-RrMessageHeader -Identity $script:GoodId
        $res.Ok | Should -BeFalse
        $res.AccessDenied | Should -BeFalse
        $res.SessionExpired | Should -BeTrue
        $res.Message | Should -Be 'Your sign-in session expired. Sign in again.'
        $res.Message | Should -Not -Match 'Your role cannot'
    }
    It 'preserves folds and stops before the body' {
        $id = '11111111-1111-4111-8111-111111111111\aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
        function Get-QuarantineMessageHeader { param($Identity) [pscustomobject]@{ Identity=$Identity; Header="Subject: hi`r`n`tthere`r`n`r`nX-Test: body" } }
        (Get-RrMessageHeader $id).Header | Should -BeExactly "Subject: hi`r`n`tthere"
    }
    It 'carries Truncated from Get-RrMessageHeader into HeaderAnalysis and InboxState as Look closer' {
        . (Join-Path $script:Repo 'src\SecurityReview\app\HeaderAnalysis.ps1')
        . (Join-Path $script:Repo 'src\SecurityReview\app\InboxState.ps1')
        $cleanBase = @(
            'From: sender@corp.example'
            'Subject: Clean message'
            'Authentication-Results: mx.example; spf=pass; dkim=pass; dmarc=pass; compauth=pass reason=100'
        )
        $cases = @(
            @{ Name = 'over 256 KB';        Header = (($cleanBase + @('X-Pad: ' + ('a' * 270000))) -join "`r`n") }
            @{ Name = 'over 1000 fields';   Header = (($cleanBase + @(1..1050 | ForEach-Object { "X-F$_`: val" })) -join "`r`n") }
            @{ Name = 'over 100 Received';  Header = (($cleanBase + @(1..120 | ForEach-Object { "Received: from h$_.example by m.example" })) -join "`r`n") }
        )
        foreach ($c in $cases) {
            Mock Get-QuarantineMessageHeader {
                [pscustomobject]@{ Identity = $script:GoodId; Header = $c.Header; Organization = 'corp.example' }
            }
            $hr = Get-RrMessageHeader -Identity $script:GoodId
            $hr.Ok | Should -BeTrue -Because $c.Name
            $hr.Truncated | Should -BeTrue -Because $c.Name
            $analysis = Get-QraHeaderAnalysis -Header $hr.Header -OrgDomains @('corp.example') -Truncated:$hr.Truncated
            $analysis.truncated | Should -BeTrue -Because $c.Name
            $analysis.flags | Should -Contain 'HEADER_CUT' -Because $c.Name
            $analysis.verdict | Should -Be 'look_closer' -Because $c.Name
            (Get-QraInboxHeaderChip $analysis.verdict).Label | Should -Be 'Look closer' -Because $c.Name
        }
    }
}
