# The bar above the list: progress, warnings, results and the open Sandbox. Get-QraBarState decides which one it shows.
# ASCII only. Windows PowerShell 5.1 and PowerShell 7.6+.

# A warning stays until it is dismissed or solved. Source says which operation can solve it.
function Add-InboxWarning($Ctx, [string]$Source, [string]$Text, [string[]]$Actions = @()) {
    $Ctx.Warning = @{ Source = $Source; Text = $Text; Actions = @($Actions) + 'Dismiss' }
}
function Clear-InboxWarning($Ctx, [string]$Source) { if ($Ctx.Warning -and $Ctx.Warning.Source -eq $Source) { $Ctx.Warning = $null } }
# A result stays until the next action or Dismiss.
function Write-InboxResult($Ctx, [string]$Text) { $Ctx.Result = @{ Text = $Text; Actions = @('Dismiss') } }

function Get-InboxClosedMark($Ctx) { @($Ctx.Rows | Where-Object { $_.Status -eq 'Not reviewed' } | ForEach-Object { [string]$_.Key } | Sort-Object) -join ';' }

# "Not saved" lasts until the message is tried again or the list is read again.
function Clear-InboxNotSaved($Ctx) { $Ctx.NotSaved = @{}; Clear-InboxWarning $Ctx 'download' }

function Get-InboxBarRunning($Ctx) {
    if ($Ctx.WaitingForClose) {
        if ($Ctx.PreviousFrame) { return @{ Text = 'Close the previous Microsoft sign-in window to try again.'; Actions = @('Show sign-in window') } }
        return @{ Text = 'Waiting for the previous Microsoft sign-in to finish closing...' }
    }
    switch ($Ctx.Phase) {
        'SigningIn'     { return @{ Text = 'Waiting for you to sign in...'; Actions = @('Show sign-in window', 'Cancel') } }
        'Loading'       { return @{ Text = 'Loading messages...'; Actions = @('Cancel') } }
        'HeaderLoading' { return @{ Text = 'Reading headers...'; Actions = @('Cancel') } }
        'Downloading'   { return @{ Text = [string]$Ctx.DownloadText; Actions = @('Cancel') } }
    }
    if ($Ctx.QueuePending -or @($Ctx.Rows | Where-Object { $_.Status -eq 'Starting' }).Count) {
        return @{ Text = $(if ($Ctx.SandboxSession.Managed) { 'Adding to the Sandbox queue...' } else { 'Starting Windows Sandbox...' }) }
    }
}

# Failures that stop the work come before a stored warning; the missing list role comes after it.
function Get-InboxBarWarning($Ctx) {
    switch ($Ctx.Phase) {
        'SignInFailed'   { return @{ Text = 'Could not sign in. Try again.'; Actions = @('Sign in') } }
        'SessionExpired' { return @{ Text = 'Your sign-in session expired.'; Actions = @('Sign in') } }
        'ListFailed'     { return @{ Text = 'Could not load messages.'; Actions = @('Try again') } }
        'HeaderFailed'   { return @{ Text = 'Could not get this header.'; Actions = @('Try again') + @(if ($Ctx.HeaderShape) { 'Copy report' }) } }
    }
    if ($Ctx.Warning) { return $Ctx.Warning }
    if ($Ctx.SignedIn -and -not $Ctx.Capabilities.List) { return @{ Text = 'Your role cannot list messages here.' } }
}

function Get-InboxBarResult($Ctx) {
    if ($Ctx.Result) { return $Ctx.Result }
    $mark = Get-InboxClosedMark $Ctx
    if (-not $mark -or $mark -eq $Ctx.ClosedSeen) { return }
    $left = @($Ctx.Rows | Where-Object { $_.Status -eq 'Not reviewed' }).Count
    @{ Text = 'Sandbox closed with {0} {1} left.' -f $left, $(if ($left -eq 1) { 'message' } else { 'messages' }); Actions = @('Dismiss') }
}

function Get-InboxBarSandbox($Ctx) {
    if (-not $Ctx.SandboxSession.Managed) { return }
    $text = 'Sandbox open.'
    if ($Ctx.SandboxSession.Export) {
        $analyzing = @($Ctx.Rows | Where-Object { $_.Status -eq 'Analyzing' }).Count
        $waiting = @($Ctx.Rows | Where-Object { $_.Status -eq 'Waiting' }).Count
        if ($analyzing + $waiting) { $text = "Sandbox open. $analyzing analyzing, $waiting waiting." }
    }
    @{ Text = $text }
}

function Invoke-InboxDismiss($Ctx) {
    if ($Ctx.LastBar.Kind -eq 'Warning') { $Ctx.Warning = $null }
    elseif ($Ctx.Result) { $Ctx.Result = $null }
    else { $Ctx.ClosedSeen = Get-InboxClosedMark $Ctx }
    Sync-InboxDetail $Ctx
}

# A tooltip on the button that was pressed, for "not now".
function Show-InboxWaitTip($Ctx, [string]$Text) {
    $button = $Ctx.Ctl.BtnPrimary
    $Ctx.WaitTip = $Text
    if ($Ctx.HoverTip -and $button.Visible) { $Ctx.HoverTip.Show($Text, $button.Parent, $button.Left, ($button.Bottom + (S 4)), 4000) }
}

function Sync-InboxBar($Ctx) {
    $k = $Ctx.Ctl
    # A new Sandbox may close with the same messages left: that is news again.
    if ($Ctx.SandboxSession.Managed -or $Ctx.SandboxSession.Starting) { $Ctx.ClosedSeen = '' }
    $bar = Get-QraBarState -Running (Get-InboxBarRunning $Ctx) -Warning (Get-InboxBarWarning $Ctx) -Result (Get-InboxBarResult $Ctx) -Sandbox (Get-InboxBarSandbox $Ctx)
    $Ctx.LastBar = $bar
    $busy = $bar.Kind -eq 'Running'
    $warn = $bar.Kind -eq 'Warning'
    $text = if ($warn) { "$([char]0x26A0)  $($bar.Text)" } else { $bar.Text }
    $back = if ($script:QraHighContrast) { $C.Card } elseif ($warn) { [Drawing.Color]::FromArgb(255, 243, 205) }
            elseif ($bar.Kind -eq 'Result') { [Drawing.Color]::FromArgb(236, 238, 242) } else { [Drawing.Color]::FromArgb(226, 239, 255) }
    foreach ($control in $k.NoticeBar, $k.SpNotice, $k.LblNotice) { $control.BackColor = $back }
    $k.LblNotice.ForeColor = if ($warn) { $C.Warning } else { $C.Text }
    $k.SpNotice.Visible = $busy
    Set-QraSpinner $k.SpNotice $busy $bar.Text
    $k.NoticeBar.Visible = $bar.Kind -ne 'None'
    $changed = -not [string]::Equals($k.LblNotice.Text, $text, [StringComparison]::Ordinal)
    $k.LblNotice.Text = $text
    $k.LblNotice.AccessibleName = if ($warn) { "Warning: $($bar.Text)" } else { $bar.Text }
    if ($changed -and $text) { try { $k.LblNotice.AccessibilityObject.RaiseLiveRegionChanged() | Out-Null } catch { $null = $_ } } # no screen reader support: the name is still set
    Sync-InboxTip -Ctx $Ctx -Ctl $k.LblNotice -Text $(if ($Ctx.Phase -eq 'SignInFailed') { [string]$Ctx.LastConnectError } else { '' })
    $buttons = $k.BtnNotice, $k.BtnNotice2
    for ($i = 0; $i -lt 2; $i++) {
        $action = [string]@($bar.Actions)[$i]
        if ($action) { $buttons[$i].Variant = if ($action -eq 'Sign in' -and -not $Ctx.LastView.PrimaryAction) { 'Primary' } else { 'Secondary' } }
        Sync-InboxActionBtn -Ctx $Ctx -Btn $buttons[$i] -Text $action -Visible ([bool]$action)
    }
}

# 40 pixels, buttons included.
function Sync-InboxBarLayout($Ctx, [int]$Left, [int]$Top, [int]$Width) {
    $k = $Ctx.Ctl
    $k.NoticeBar.SetBounds($Left, $Top, $Width, (S 40))
    $edge = $Width - (S 4)
    $count = @($Ctx.LastBar.Actions).Count
    foreach ($index in 1, 0) {
        $button = @($k.BtnNotice, $k.BtnNotice2)[$index]
        if ($count -le $index) { continue }
        $w = [Math]::Max((S 96), (Get-InboxTextWidth $button.Text $button.Font) + (S 28))
        $button.SetBounds(($edge - $w), (S 4), $w, (S 32))
        $edge = $button.Left - (S 8)
    }
    $k.SpNotice.SetBounds((S 10), (S 10), (S 20), (S 20))
    $textLeft = if ($Ctx.LastBar.Kind -eq 'Running') { S 40 } else { S 12 }
    $k.LblNotice.SetBounds($textLeft, (S 8), [Math]::Max((S 80), ($edge - $textLeft)), (S 24))
}
