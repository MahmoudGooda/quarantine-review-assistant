# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/), and the version number is
the same in `Launcher.ps1`, `QuarantineReview.ps1`, `inspect_eml.py` and both READMEs (a Pester test enforces that).

## [Unreleased]

### Test inbox: link a file added by hand to its request
- For accounts that cannot export: after a file added with **Add files** is analyzed and recorded, it moves to the row of its release request. The card says "Linked to a file you added."
- A link needs the Message-ID, sender and subject to match exactly one listed request and exactly one added file. Records made before this change do not link.
- Decision records gain `message_id_sha256`, a hash of the Message-ID.
- **Download again** only downloads. The row reads **Saved** and the bar says to use the new password.
- "Sandbox closed with N messages left." now also appears after a second Sandbox with the same messages left.

### Test inbox: one bar for progress and results
- One slim bar above the list shows progress, then warnings, then results, then the open Sandbox. Its place is reserved, so rows do not move.
- Warnings and results stay until **Dismiss**, a result also until the next action. A warning hidden by running work comes back afterwards.
- The Status column shows **Queued**, **Downloading**, **Saved** and **Not saved**. **Saved** also shows after a restart.
- A message that was not saved shows the reason in its card until it is tried again or the list is refreshed.
- The card no longer repeats the bar. Sign-in, loading, header and download actions are in the bar.
- The Downloaded panel is removed. The inbox stays in view after a download.
- The filter line moved into the toolbar row, so the list does not move when a filter is set.
- The bar is announced to screen readers. A warning carries a symbol and the word "Warning", not only a color.

### Setup: reviewer name and organization domains
- Setup has a **Reviewer name** box. It is saved when the box loses focus and when Setup closes. The Review window starts with it.
- **Organization domains** in Setup loads the accepted domains of the signed-in tenant. Nothing is written until **Save domains**.
- All returned domains start checked. External relay domains are marked. Saved domains that Microsoft 365 did not return stay, marked **saved earlier**.
- One invalid domain blocks the save. An empty or failed answer changes nothing. A file that changed meanwhile is read again, not overwritten.
- Saved domains apply without a restart. The Header check line about missing domains opens Setup.

### Test inbox: download
- With an account that can export, **Analyze in Sandbox** on a request without a file downloads it first. Several requests can be selected.
- The download password is asked once and kept in memory until sign-out or close. The same password is typed once in the Sandbox.
- A download shows its progress and can be cancelled. Saved files stay. A failed message does not stop the others.
- Saved files go straight to Starting.
- A downloaded file and its request stay one row, also after the inbox is reopened. An unchanged file is not downloaded again.
- A file already in Incoming is never overwritten. A new download gets a numbered name.
- A downloaded file is named with the received date and time, the cleaned subject and a short identity hash. Older files keep their names.
- The password is typed twice. If Exchange refuses it, it is cleared and asked again.
- **Download again** in More saves a new file for a request whose password was forgotten. The old file stays until **Delete downloads**.
- A file saved just as a download stops is still linked to its request and counted.
- Temporary files left by an interrupted download are removed when the inbox starts and in **Delete downloads**.

### Review window
- **Continue** checks the download password before Analyze opens. A wrong password stays on step 2. Green means the password was proven. Large ZipCrypto files show **Checked during analysis**.
- Unencrypted ZIPs and `.eml` files show **No password needed**.
- In a Sandbox queue, a saved decision shows the next file and **Next message**. The last accepted password is tried on that file.
- A wrong password offers **Skip this file**. A skipped file stays not reviewed.
- After recording, changing the decision, note, reviewer name or a check answer makes **Record decision** primary again.
- The finished view has no **Close window** button. Close the Sandbox or add more in the inbox.
- A queue file that cannot be read for a moment keeps the last queue and the proven password, and is read again.
- After an analysis, step 1 shows the message subject under the file name.

### Test inbox
- A request with unchecked headers offers **Analyze in Sandbox** beside **Check headers**.
- Messages that are starting, waiting, analyzing or ready no longer offer **Check headers**.
- An empty list says that only messages with a release request are shown.

### Fixed
- On PowerShell 7, a window moved between screens with different scaling is resized too, not only its text.
- On PowerShell 7, Setup, Header check and Block list opened on a second monitor no longer use smaller text.
- The Block list screen always offers Refresh, so a corrected organization setting can be checked again.
- The "Something changed" message on the Block list screen is amber.
- Check headers right after a cancelled refresh no longer stays on "Reading headers". The last action wins.
- Setup no longer opens by itself while a header check runs.
- Opening a section on the Header check screen scrolls it into view. Full header fills the screen on small desktops.
- Back to inbox sits in the same place on the Header check and Setup screens.
- A message without Microsoft's combined authentication result no longer says another server wrote the results unless one is named.
- On PCs where PowerShell 7 starts as system aware, the windows still follow each monitor's scale.
- Setup says that only the Sandbox uses 5.1 when PowerShell is the Store version.
- A released or denied request with a block decision keeps Copy block list beside Open Defender.
- The inbox rejects empty path arguments and keeps custom folders when switching PowerShell versions.
- Screen readers can identify inbox labels and messages. PowerShell setup instructions use shorter lines.
- Compatibility mode leaves your saved Protected Client choice intact and restores it when you switch back.
- Setup distinguishes an unconfirmed Sandbox installation from a disabled one.
- Setup shows the cause of warnings and blockers, including pending Windows restarts.
- Automatic Setup waits for sign-in and message loading to finish and opens only if analysis is still blocked.
- Sender domains with an underscore inside a label keep their look-alike and reply-address warnings.
- Malformed sender domains remain visible for review. They cannot establish ownership or alignment.
- Exchange errors inside nested exceptions now identify expired sessions, permission failures and cancelled sign-ins. Other AADSTS codes take priority over generic token text.
- Turning on Windows Sandbox uses the standard MSI PowerShell installation or built-in Windows PowerShell. It never elevates a Store alias.
- The Sandbox starts built-in Windows PowerShell by its full path when the MSI engine is unavailable.
- Engine discovery no longer selects the Store package folder.
- Sign-in checks the Exchange module version in the connecting session, even when the command is already loaded.
- Release builds check dedicated temporary markers so permanent step comments no longer prevent a clean build.
- The ZIP builder writes the standard Incoming instructions even if the local placeholder was edited or removed.
- The inbox clears old requests and their selection on every sign-in, failed connection, loss of list access and sign-out. Local files stay available.
- Sign-in waits for the previous session to close. Cancelling in either window restores the prior view, including an expired session.
- The inbox identifies the new Exchange connection and disconnects only that connection. If it cannot identify one, the organization stays blank.
- Refresh waits for a cancelled list to finish and combines repeated refresh requests into one.
- The inbox opens before reading local files and saved decisions. It reads organization settings once per change.
- Cancel, sign-out and close leave cleanup to a background worker.
- Replacing a file with another of the same name no longer transfers the previous decision. Files awaiting a hash show no decision.
- Background reloads keep all three header verdicts.
- The inbox checks full errors before shortening them and distinguishes policy blocks from expired sessions.
- If sign-in expires while checking other copies, the inbox asks you to sign in again.
- The inbox scans newly watched folders immediately and retries missed changes every 30 seconds.
- A replacement decision refreshes the inbox even when its verdict is unchanged.
- Files already open in the Sandbox cannot be queued again, alone or in a group.
- The inbox replaces its state file in one operation and stores only a hash for manually added files.
- Message details include copy counts next to recipients.
- The inbox shows direction controls as character codes, displays ampersands literally and refreshes case-only changes.
- Cancel and Esc ask only a newly opened sign-in prompt owned by the inbox to close.
- Retry brings the previous sign-in window forward while it closes. The progress bar disappears once it closes.
- Add files opens a picker and copies supported files into Incoming without overwriting existing files.
- The selected message shows its recipients in the inbox detail card.
- The launcher dismisses its splash when the inbox opens.
- In v2.3.5, a report could add extra lines to a copied block list. In v2.5, single and combined lists use fixed headings and checked dates and times.
- In v2.3.5, the app could suggest blocking your own domain when it used different characters, such as full-width letters. In v2.5, the host and Sandbox check equivalent spellings and skip names they cannot convert.
- Header checks stop at the first empty line and preserve wrapped lines until parsing.
- Both analyzers use only recognized results in the top authentication header. Each reason belongs to its own check.
- An empty filtering field no longer hides a gateway warning.
- The Sandbox no longer treats another server's results as evidence for a green sender check or a release recommendation.
- Incomplete headers and malformed sender domains leave ownership unknown. Overlong domains skip look-alike checks.
- The Sandbox checks organization settings for non-ASCII characters before converting uppercase letters.
- Review window: after a wrong or missing download password, typing a new one and pressing Continue or Enter now moves to Analyze again.
- Review window: the Decision tab now scrolls to its last line and wraps on small screens.
- Inbox window (`app/InboxWindow.ps1`, Step 4b-1b): live timer ticks now scan `Incoming`, `Reports`, `State\inbox.json`, and `organization.json` off the UI thread with `FileSystemWatcher` + reusable async `Runspace` (`BgRs`), update the `ListView` in place by `Key` (preserving selection, multi-selection, focus, scroll position, and tooltips), sort `Received`/`Expires` by date value across requests and local files together, hash per file with retry and mid-run continuation, persist error text in both list and empty-card layouts, route `Enter` only to a focused button or to Primary when the list is focused, and cap `Get-QraBlockReason` lines at 20 words with full text in tooltip.
- Inbox window (`app/InboxWindow.ps1`): replaced all `.GetNewClosure()` event handlers with `.Tag` lookups so `Launcher.ps1 -Inbox` no longer throws unhandled `Sync-InboxLayout` or `Invoke-InboxSafe` errors when invoked in a child scope.
- Inbox window and PowerShell 7.6 handoff (`app/Launcher.ps1`, `app/InboxWindow.ps1`, `app/PowerShellEngine.ps1`, `app/QraUi.ps1`): show the launch splash when opening `-Inbox`, preserve a minimized console HWND across the 5.1 -> 7.6 handoff (hiding it with `Hide-QraConsole`) so Exchange WAM sign-in works, restore explicit control fonts shrunk by .NET 10 `HandleHighDpi` on lower-DPI secondary monitors, show hover tooltips for disabled controls via their parent containers, and expose sanitized sign-in errors in the `SignInFailed` tooltip.
- PowerShell 7: the UI kit now builds, so both windows look as they do on Windows PowerShell 5.1 instead of falling back to plain controls.

### Changed
- Only the topmost Authentication-Results header counts. A lower copy no longer fills a missing value, and ARC-Authentication-Results is not read as a result. Text inside comments or quoted strings is not a result.
- One invalid org_domains entry now makes sender ownership unknown in the Sandbox too, as it already did for block targets on the host. A From header that is not exactly one mailbox is also unknown.
- A non-ASCII sender domain is reported as unknown ownership instead of external. Block protection compares exact ASCII (ordinal) names and punycode (A-label) equivalents against org_domains, so an organization's internationalized domain written in Unicode is never proposed as a block target, and Get-QraConfiguredDomain rejects non-ASCII entries.
- Copy block list applies the Tenant Allow/Block List entry syntax: URLs are listed without protocol or fragment; values with ports, credentials, quotes, spaces, wildcard characters, non-ASCII text or more than 250 characters, and anything that is not a SHA256 hash, are left out and listed with the reason.
- Exchange Online sign-in now passes `-CommandName` with only `Get-QuarantineMessage`, `Get-QuarantineMessageHeader`, `Export-QuarantineMessage` and `Get-AcceptedDomain` (never `Get-MessageTraceV2`), checks live cmdlet availability instead of role names, guards header fetch to `GUID\GUID` identities with in-memory header caps, and disables only the affected action on a runtime access error.
- Permission docs (`README.md`, `docs/for-security-teams.md`) now reflect the 2026-12-24 tenant role tests: portal rights and PowerShell cmdlets differ; Security Reader is recommended as the least-privilege setup (with Defender download and Add files); Security Administrator, Hygiene Management and Organization Management carry PowerShell export but can also change settings; Security Operator carries no quarantine cmdlet.
- Inbox state model (`app/InboxState.ps1`): local files now apply queue status and decision before `Analyze in Sandbox` in every sign-in state; when listing is unavailable and a local file is selected, `Analyze in Sandbox` is primary and `Open Defender quarantine` is secondary; multi-selection skips decided, waiting, analyzing, starting, or unexportable rows via `Get-QraQueueableSelection` so nothing is queued twice; empty-list wording uses the actual day window (`-Days`).
- Exchange session errors (expired token or lost connection) are now separated from missing permissions via `Test-RrSessionError`, keeping capabilities intact and asking the reviewer to sign in again (`SessionExpired` phase) instead of showing "Your role cannot...".
- Header analysis (`app/HeaderAnalysis.ps1`, `app/header_analysis.py`): a shortened (`Truncated`) header now preserves `HEADER_CUT` and always reaches `Look closer` (or `Problems`), never `No header flags`.

### Added
- Analyze files in Incoming from the test Inbox or a Header check with a matching local file. Requests without a file keep their current action.
- The Inbox checks Sandbox readiness and queued file hashes in the background before launch. It uses the saved Sandbox options and the current session's Compatibility mode.
- The Review window limits the picker to queued files in order and rechecks the hash before analysis. Without a usable queue it lists Incoming.
- The queued Review window fits the display work area when it opens.
- The Inbox follows an open Sandbox in the background, including after reopening the Inbox. Add files to its queue without starting another Sandbox.
- Close early to mark remaining files Not reviewed. Reopen Sandbox resumes the queue. Delete downloads stays blocked while the Sandbox runs.
- With Save reports on, the Inbox shows queue progress and picks up complete decisions. With reports off, the Inbox explains that decisions stay in the Sandbox.
- Decided added files show the saved sender and subject, with direction controls visible as character codes.
- **Copy block list** in the inbox opens one decision with defanged previews, grouped by Defender tab, in batches of 20.
- Each copy rechecks the file, the decision and the organization domains. If anything changed, nothing is copied.
- The block screen lists left-out values with their reason and never copies them.
- A Header check screen shows the verdict, short reasons, what was not checked and five expandable sections.
- The inbox can check the headers of one release request. It reads them with your sign-in and changes nothing.
- Only the request's identity hash and the header verdict are saved.
- A request with an unexpected header object offers a report of property names and types, never values.
- More can include released and denied requests. Their status is visible and they stay out of the analysis queue.
- Filter requests by days or recipient and clear the filter above the list. Recipient filters stay in memory for this account.
- Changing filters during loading cancels the old request and refreshes once with the latest choices.
- Open the decisions log or Reports folder from More.
- Delete downloads counts unreviewed files and skips locked, changed and new files. Close Windows Sandbox first. Reports and history stay.
- Open Setup in the inbox to check this PC. Press F5 to check again or Esc to return to the inbox.
- On small high-DPI desktops, the Setup cards scroll so status text and actions remain accessible.
- Setup opens automatically only when a problem blocks Sandbox analysis. You can still sign in and use decided rows.
- Setup can download and verify Python, enable Windows Sandbox with administrator approval and create a desktop shortcut.
- Setup checks the optional Exchange module again after its installation window closes.
- Setup saves the report and Protected Client options in `State\settings.json`.
- Compatibility mode starts off every time. Turning it on clears and disables Protected Client mode.
- Step 4b-1 review inbox window (`src/SecurityReview/app/InboxWindow.ps1`, behind temporary `Launcher.ps1 -Inbox` switch that survives the Windows PowerShell 5.1 to PowerShell 7.6 handoff and shares the single-instance lock with the current launcher).
- Step 4b-2 live Exchange session in `app/InboxWindow.ps1`: `Sign in`, live capability check, cancellable list load (`Cancel`/`Esc`), `Refresh`/`F5`, tenant domain via local `Get-ConnectionInformation` (never user name), tenant-switch clearing, `Sign out`, narrowed `Test-RrSessionError` (so policy blocks like `AADSTS53003` map to `SignInFailed` instead of `SessionExpired`), user-cancel detection (`Test-RrSignInCancel`), and late-result discarding via session/list generations.
- Step 4b-2 follow-ups (`app/InboxState.ps1`, `app/InboxWindow.ps1`): `SigningIn` now offers **Show sign-in window** (Primary) and **Cancel** (Secondary; `Esc` also cancels, closes the attempt session, restores the prior state, and discards late results); `RawPending >= 1000` shows **Showing the first 1000 requests.** in the toolbar without displacing selected-row text; selecting a local file during `SigningIn`, `SignInFailed`, `SessionExpired`, or `ListFailed` keeps the local file's own status, detail, and Primary action while surfacing the session notice and buttons in the notice bar (one Primary total); post-sign-in clears all previous remote rows; `SessionExpired` now shows `Session expired` in the header and disables `Refresh`.
- `tools/build-release.ps1` now blocks release builds while dedicated `# QRA-TEMP:` markers exist; pass `-TestBuild` to build a `-test.zip`.

### Internal
- Header rules moved to app/header_analysis.py, with the matching host module app/HeaderAnalysis.ps1 (not used by a window yet). Both are tested on tests/vectors/headers.
- `app/InboxState.ps1`: added `ModuleInstalled=$false` (`Open setup` with Exchange module notice), `SigningIn` and `SignInFailed` phases, and `Get-QraBlockTargetSet`/`Get-QraBlockReason` checks on decided `Delete and block` rows via `-ConfigPath`.
- Pester runs its window tests on the engine under test, so PowerShell 7 and 5.1 are both covered.
- Shared PowerShell engine selection (`app/PowerShellEngine.ps1`): prefers PowerShell 7.6+ (mapping MSI read-only into Sandbox as `C:\Pwsh`), falls back to Windows PowerShell 5.1 (including for older 7.x, Store installs with a readiness notice, and one-session `QRA_USE_PS51=1`), enforces `ExchangeOnlineManagement` 3.7.0+ in the active engine, and checks UTF-8 BOM + CRLF on all `.ps1` files.
- Pure inbox state model and `State\inbox.json` persistence (`app/InboxState.ps1`, not used by a window yet), with word-budget, 20-word line-limit, and static Exchange cmdlet allow-list tests.

## [2.3.5] - 2026-11-30

### Fixed
- Decisions saved without usable organization domains now explain why no block entries were recorded and require a new review after configuration. The launcher shows the saved reason beside disabled copying; invalid configuration entries are identified by position.
- Block targets now fail closed when organization settings are missing, unreadable, malformed, empty or contain only the shipped `example.com` placeholder. The placeholder means not configured; it is not a protected domain. The launcher explains how to configure block entries.
- Every host block-list path requires the exact `Delete and block` decision. Legacy `Delete` records no longer enable copying or contribute targets to single or combined lists.
- Organization-domain validation is shared between launcher readiness and target protection. Configured domains and all their subdomains remain protected, including synthetic `.example` domains. Analyzer findings and frozen baseline fields are unchanged.

### Documentation
- Documented the intentional UTF-8 BOM in `decisions-log.csv` for Excel; new response JSON/text will be BOM-free.

## [2.3.4] - 2026-11-30

### Added
- `FORM_ACTION_OVERRIDE` (Medium): a submit button in a password form sends to a different host than the form's `action`.

### Changed
- A form `action` that every submit button overrides is still listed, marked as overridden, and the form no longer makes it a block candidate.
- Form destinations are now checked for look-alike domains and look-alike characters.

### Fixed
- Read the destination a button sets with `formaction`, including buttons outside the form linked by `form="id"`. Before, it was missing from
  the URL list and the block list, and a decoy `action` could be listed in its place.
- Resolve relative form destinations against `<base href>`, keep the first of a repeated attribute, ignore a nested `<form>` and keep a self-closed `<form />` open, as a browser
  does. A destination that cannot be resolved is mentioned in the `CRED_FORM` detail.
- Recording a release that still has unanswered verification checks now switches to the Decision tab and shows why nothing was recorded.
  Before, the message was written there even when another tab was open.

## [2.3.3] - 2026-11-30

### Changed
- Verify internal sender claims against explicitly configured domains. Report ambiguous recipient matches separately, with their header location and relationship.
- Require a DMARC enforcement action in the DMARC result for a High DMARC finding. `compauth reason=000` no longer counts as enforcement.
- Distinguish sender verification, document lures, credential forms and deceptive destinations in recommendations and reports.
- Keep authentication-only messages quarantined pending independent confirmation. Release guidance applies to the confirmed message only, and
  recording a release requires every verification check to be confirmed.
- Record block targets only for a **Delete and block** decision. **Copy block list** is no longer offered for **Delete (unwanted, no block)**,
  release or keep-quarantined decisions.
- Never propose a configured organization domain or its subdomains as a block target. Offer no targets when the organization settings file cannot be read.
- List credential-form destinations and look-alike links as block candidates.
- Flag missing organization domains in the launcher. The readiness list shows a display line only when the basic display is in use.

### Removed
- The spoof allow pair, in the review window and in the block list. The report's `spoof_pair` field is kept and is always empty.

## [2.3.2] - 2026-11-28

### Added

- **Explain this attachment** in Findings and in saved reports. Inspect file identity, static evidence, and coverage at each attachment level. Includes bounded reads of PE, shortcut, Office, PDF, script and markup files, ISO/Joliet and OneNote objects.
- The Decision tab points to the first additional High observation when the recommendation does not use it. Existing recommendation inputs and audit records retain their previous behavior.
- Windows CI runs the full Pester suite under both Windows PowerShell 5.1 and PowerShell 7. Tests pin the network-call list and verify that the analyzer imports only the Python standard library and repository modules.

## [2.3.1] - 2026-11-27

### Added
- **Cancel a release-request load.** While the list loads, a **Cancel** link (or Esc) stops it without waiting: the rows and the selection stay as they were, **Also show released and denied messages** goes back to its previous state, and the Exchange session stays ready for the next list or export (exports cannot be cancelled).

### Changed
- **The decision record is always in view in the Sandbox.** **Record your decision** moved from the end of the Decision tab to the bottom of
  the left column, so it no longer needs scrolling and stays there on every tab. It appears once there is a result to record.
- **Step 5 shows each recorded decision as a card.** One card per message with the decision as a coloured badge (red for delete or block, green for release, amber for keep quarantined), its confidence and time, the subject, the sender and file name, and the tool and Microsoft verdicts. A message without a decision gets a muted "Not reviewed yet" card, a long list scrolls above the buttons, and the intro and the clean-up step use the plural when there are several messages.

### Fixed
- **The Microsoft sign-in window now comes to the front.** In the release-requests dialog the sign-in window could open behind other windows. The dialog now brings it forward itself as soon as it appears, and a **Show sign-in window** link next to the waiting text does it on demand.
- **Check boxes are in proportion on scaled screens.** The launcher options and the release-request dialog use a Windows 11 style check box, and the message list uses matching row check boxes, drawn at the scale of the screen the window is on (the standard ones stayed small next to the text at 125 %).
- **Sharp text on PCs with screens of different scaling.** The launcher and the release-request dialog followed one scale for the whole PC, so
  Windows stretched them (soft text) on a screen with another scale. They now follow the screen they are on: they open at the scale of the screen
  with the mouse (the dialog at the scale of the launcher) and rescale as soon as they are dragged to another screen. The start-up splash is
  sized for that screen too and drawn at its real size. The Sandbox review window is unchanged.
- **The launcher reads the display scale from the screen.** Before, the start-up splash could leave the graphics library with a stale 96 dpi,
  so the layout was computed at 100 % on a scaled PC.
- **No PowerShell window when the launcher starts.** `Start-Here.cmd` now starts PowerShell minimised (`start "" /min`), so no PowerShell
  window appears before the splash. A double-click on a `.cmd` file still shows the small `cmd` window for a moment; the desktop shortcut
  (created by **Create desktop shortcut**) starts minimised and shows nothing.
- **Several messages in Incoming.** Reviewing more than one saved message no longer ends on "The Sandbox closed before a decision reached this PC". The launcher now checks every package in Incoming against every recorded decision (by the SHA256 of the file), shows "1 of 2 messages reviewed" with a **Continue with N decision(s)** button while some are still open, and lists every decision in step 5. **Copy block list** then holds the combined, de-duplicated list of all reviewed messages. A closed Sandbox is reported as failed only when that run left no new decision.
- **The Sandbox review window uses the same crisp GDI text as the launcher** (labels, check boxes and buttons).

## [2.3.0] - 2026-11-27

### Added
- **Animated start-up splash.** The launcher opens with an image splash (product picture, name, version and a calm progress bar). It runs
  on its own thread, so it keeps moving while the window is built. If the picture is missing, a plain navy splash with the same animation is used.
- **Create desktop shortcut** button in step 1, next to **Check again**. It writes one shortcut to your Desktop and one icon file to the tool
  folder, only when clicked, and asks before replacing an existing shortcut.
- **Release-request intake (optional).** A **Fetch release requests** button in step 3 of the launcher opens a dialog that lists
  quarantined messages with a pending release request through read-only Exchange Online PowerShell. Exchange keeps one row per
  recipient copy, so the list shows **one row per message** (Received, Sender, Recipients, Subject, Quarantine type, Copies, Expires). **Copies**
  summarises the recipient copies by status (for example `2 pending · 2 released · 3 not requested`) and flags a message that was
  already released to some recipients. An optional **Also show released and denied messages** view is off by default. Every checkbox
  starts unselected and saving exports one copy per selected message. The default window is 16 days (maximum 30) and the query returns
  up to 1000 rows.
- **Recipients column, sorting and automatic refresh.** **Recipients** shows the first known address with `(+N)` for the rest (or
  `7 recipients` when Exchange gave no address) and lists everyone in the tooltip, from data the listing already returned. A click on a
  column header sorts the list (again to reverse; newest first by default). Turning **Also show released and denied messages**
  on or off refreshes the list by itself, and the selection is kept across sorting and refreshing.
- **Encrypted ZIP only.** An export is written to `Incoming` as a password-protected ZIP only after its bytes pass a check: ZIP
  signature, a readable central directory, at least one entry, and the encryption flag on every entry. A rejected export writes
  nothing and shows a summary that contains no entry names or content.
- **Install button.** If the `ExchangeOnlineManagement` module is missing, a button installs it for the current user in a visible
  Windows PowerShell 5.1 window (`Install-Module ExchangeOnlineManagement -Scope CurrentUser`). Nothing is installed without the click.
- `docs/for-security-teams.md`: a one-page description for an approver (what runs where, the complete list of network calls,
  permissions, retention, how to verify a release, known limits), with a Pester test that every URL in the runtime files is documented.

### Security
- The download password is typed once per batch in a masked box, held as a SecureString, passed to the Exchange Online session
  without appearing in any script text or argument, and cleared. It is never logged or written.
- The tool never writes an `.eml` or any file other than the `.zip`, and nothing goes to TEMP.
- The intake is read-only: it uses no release, delete, `Set-*` or Tenant Allow/Block List cmdlet.
- The Exchange Online session is disconnected when the dialog closes (including when the launcher closes). The `-DisableWAM`
  switch is not used.

### Changed
- Sandbox review window, step 2: a **Continue** button (or Enter in the password box) moves on to the Analyze step. Analysis starts only
  when you click **Analyze**.
- Roadmap: code signing moved from v3.0 to v2.8 (Enterprise readiness), and v3.0 is now "Playbook and training lab".

## [2.2.0] - 2026-11-25

First release from the public repository.

### Fixed
- Uninspected nested content prevents a release recommendation. Packages containing several messages require individual review before the tool offers sender or blocking actions.
- Attachment-password reporting records the source of a successful password. Legacy reports with password fields require reanalysis.
- Spreadsheet-sensitive fields are escaped in the decision CSV. Each save target publishes its completed decision after the reports and audit entry succeed. The launcher checks the incoming file's SHA-256 before offering its block list.
- The release ZIP includes the license and third-party notices. CI installs the Windows test dependencies and runs ScriptAnalyzer on each source directory. Git ignores mail files and ZIP archives inside the tests directory.
- **A failed save was silent.** `Save-DecisionRecord` and **Save report** wrapped every target in an empty `catch {}`.
  *Repro (v2.1.1):* tick "save reports to this PC", open `Reports\decisions-log.csv` in Excel on the host (it locks the file), then click
  **Record decision** in the Sandbox. The write to the host folder fails, nothing says so, and the dialog lists only `C:\Work (inside Sandbox -
  deleted on close)`. If every target fails, the dialog says "Saved to:" followed by nothing.
  *Now:* every target is tried on its own, the dialog names each target that failed with the reason, and if nothing could be written it shows
  an error ("NOT SAVED") and never says "Saved".
- **Contrast (WCAG 2.1 AA, 4.5:1).** Amber question text was 3.24:1, white on the amber banner and cards was 3.02:1 to 3.59:1, and the warning
  colour was 3.58:1 to 3.87:1. The amber banner is now `(160, 82, 0)` (5.67:1 with white), and amber text on light backgrounds and the warning
  colour are `(150, 85, 0)` (5.27:1 or more). The `SUSPICIOUS` entry of the old `$Levels` table was never used: the banner users see is the
  amber decision colour, and that is what changed.
- **High-DPI displays.** Both windows are now DPI-aware, scale their layout at 125 %, 150 % and 175 %, and never open larger than the screen.
  The review window reduces horizontal tab padding at narrower widths so all eight labels fit at 175% scaling at the minimum window size.
- **Findings tab:** the "Where" column no longer hides the path. Columns are sized to their text, hovering a cell that is cut off shows its full text, and a box
  under the list shows the selected finding's title, severity, full location, ATT&CK ID and details.
- **Defender steps box** is as tall as its text instead of a fixed, mostly empty rectangle.

### Added
- Keyboard: `Ctrl+1` ... `Ctrl+8` switch tabs, `Ctrl+S` saves the report, a visible focus ring on buttons, and a logical tab order.
- Accessible names on every input, button, list and status chip, and a status word for every launcher check.
- Tests: a synthetic sample generator (ZipCrypto and AES-256 Defender-style packages), analyzer tests through the CLI, Pester tests for
  script syntax, file encoding and version numbers, a release build script, and CI.
- **Guided step rail in both windows.** The launcher shows five steps (Prepare this PC, Check it in Defender, Download the message, Analyze in
  the Sandbox, Act in Defender and clean up) with a status for each; the review window is a four-step accordion (Choose the package, Enter the
  download password, Analyze, Decide) that opens the step you are on and folds finished steps to a one-line summary. Step 1 of the launcher
  now lists what to do (wait, fix the red item, check again).
- **Loading states.** A readiness spinner while the launcher checks the PC, a determinate progress bar for the Python download, tracking of the
  Sandbox launch (starting, review in progress), and in the review window a stage tracker (Reading file, Opening package, Analysing, Building
  report) with a large spinner, an elapsed time and a **Cancel** button. The painted spinner appears only after 300 ms, so quick work never flashes (the plain fallback spinner shows at once).
- **-Screenshot <folder>** for both scripts (with -ScreenshotDpi <n> and -ScreenshotMinSize, and -ScreenshotResult <report.json> for the
  review window): renders every step state from built-in fake data to PNG files, headless, without reading Incoming or starting Python or
  the Sandbox. Used for the layout checks at emulated display scales (`-ScreenshotDpi` 96, 120, 144 and 168), not on real 125 %, 150 % or 175 % displays.

### Changed
- The version number is `2.2.0` everywhere, including `inspect_eml.py`.
- `.py` and `.md` files use LF line endings. `.cmd` and `.ps1` files keep CRLF, and the runtime `.ps1` files keep their UTF-8 BOM.
- **Shared UI kit `app/QraUi.ps1`** (packaged with the release): DPI helpers, one set of colour tokens (every text pair is at least 4.5:1,
  control borders and the focus ring at least 3:1), Windows 11 fonts with a Windows 10 fallback, and painted controls (rounded cards,
  spinner, step badges, status pills, buttons with hover, pressed and focus states) written in C# and compiled once. If the compile fails,
  the language mode is not Full Language, or `QRA_UI_FALLBACK=1` is set, plain WinForms controls are used instead (in Constrained Language Mode
  WinForms itself cannot load, so the windows cannot start there: allow the tool folder through AppLocker/WDAC so it runs in Full Language). With high contrast on, the
  painted controls stay but use system colours and draw no shadow or gradient.
  Also a background-work helper (`Start-QraWork`) that keeps the window responsive.
- **Premium restyle of both windows**: rounded cards on a light surface, a navy header with status pills, painted buttons with hover, pressed
  and focus states, one type scale, and consistent spacing.

### Removed
- A duplicated `$optReports.Checked = $true` line in the launcher, and an empty loop in `assess()` of the analyzer (it had no side effects,
  and the reports for all test samples are identical without it).

## 2.1.1 - internal release

Used internally before the repository was published. It was never released publicly; it is listed only because the 2.2.0 fixes refer to it.

[Unreleased]: https://github.com/MahmoudGooda/quarantine-review-assistant/compare/v2.3.5...HEAD
[2.3.5]: https://github.com/MahmoudGooda/quarantine-review-assistant/compare/v2.3.4...v2.3.5
[2.3.4]: https://github.com/MahmoudGooda/quarantine-review-assistant/compare/v2.3.3...v2.3.4
[2.3.3]: https://github.com/MahmoudGooda/quarantine-review-assistant/compare/v2.3.2...v2.3.3
[2.3.2]: https://github.com/MahmoudGooda/quarantine-review-assistant/compare/v2.3.1...v2.3.2
[2.3.1]: https://github.com/MahmoudGooda/quarantine-review-assistant/compare/v2.3.0...v2.3.1
[2.3.0]: https://github.com/MahmoudGooda/quarantine-review-assistant/compare/v2.2.0...v2.3.0
[2.2.0]: https://github.com/MahmoudGooda/quarantine-review-assistant/releases/tag/v2.2.0
