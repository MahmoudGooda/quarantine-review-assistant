# For security teams: what Quarantine Review Assistant does

This page is for the person who approves software. You do not need to have seen the tool before. It is one page on purpose. The
README and [architecture.md](architecture.md) have the detail.

## What it is, and what it never does

Quarantine Review Assistant helps an IT admin look inside a suspicious message that Microsoft 365 has quarantined. The admin
downloads the message as a password-protected ZIP, and the tool inspects it inside a disposable Windows Sandbox that has no
network. It then gives a recommendation (delete, keep, release after checks). The admin still acts in Microsoft Defender.

Version 2.3.2 adds static attachment explanations with no new dependencies, network calls or execution of sample content.
Version 2.3.3 reads `org_domains` offline from the existing configuration and adds no dependencies, network calls or execution of message content.
Version 2.3.4 reads more of the form markup already in the message to find where a password form sends. It adds no dependencies, network calls
or execution of message content, and never submits a form.
Version 2.3.5 requires a readable, valid `org_domains` array with at least one configured domain before producing any block targets, including file hashes.
Missing, unreadable, malformed or empty settings, or settings containing only the shipped `example.com` placeholder, return no targets.
The placeholder means not configured and is not itself a protected domain. All other configured domains and their subdomains are protected,
including `.example` domains used in synthetic tests. Invalid items cause the entire list to fail closed. Invalid entries are identified by their one-based position. The launcher says "Set org_domains to get block entries".
A new decision saved while configuration is unusable records no IOCs and a `block_entries_reason` of `organization_domains_not_configured`.
This reason is feedback only: configuring domains later never regenerates that decision's targets. Review the message again.
For a valid configuration with only protected values or no values, the reason is `no_blockable_values`. Older records are not rewritten; when they lack this metadata, the host can only use the current configuration and saved targets to explain disabled copying.
Only records labeled `Delete and block` authorize host block output; legacy `Delete` records do not. There are no new cmdlets, roles, endpoints or tenant writes.
The analyzer reads the file structure in memory. A reviewer can consider Submissions in the Microsoft Defender portal when the explanation identifies an inspection gap.

It never:

- **executes** anything from a message or attachment (the analyzer imports only the standard library and repository modules, starts no process, and `tests/test_analyzer.py::test_case` analyzes the synthetic regression samples through the CLI).
- **renders** HTML, opens attachments or loads remote content (no dedicated test; the analyzer only reads text and bytes, and the review window shows text only).
- **extracts to disk on the host**. Archives are read in memory, and message parsing runs only inside the Sandbox (no dedicated analyzer test; the analyzer writes only the report files it is told to). For the optional intake (`tests/powershell/ReleaseRequests.Tests.ps1`, "ReleaseRequests: Save-RrExport" > "saves a valid encrypted ZIP once, as the only file anywhere (Incoming and TEMP)"): only encrypted `*.zip` files are ever written.
- **uploads** anything. The only network calls are the ones listed under [Network calls](#network-calls) (`tests/powershell/Docs.Tests.ps1`: Network URLs are documented).
- **changes anything in your tenant**. The optional intake reads and exports only. Release, deny, delete and block-list changes stay in Defender (`tests/powershell/ReleaseRequests.Tests.ps1`, "ReleaseRequests: source scans" > "is read-only: no release, delete, block-list or Set-* Exchange cmdlets").
- **puts a password on a command line or in a report** (`tests/test_analyzer.py::test_password_is_not_in_the_reports`; the password goes to the analyzer on standard input).
- **says a message is safe.** "No strong indicators" is never a safe verdict.

## What runs where

| Part | Where | What it is |
|---|---|---|
| Launcher | Your PC (host) | PowerShell 7.6+ (preferred) or Windows PowerShell 5.1, and WinForms. Checks the PC, downloads Python once, writes the Sandbox profile, starts the Sandbox. |
| Review window | Inside Windows Sandbox | PowerShell (`C:\Pwsh\pwsh.exe` mapped read-only from host MSI PowerShell 7.6+, or built-in `powershell.exe` 5.1) showing the analyzer report. |
| Analyzer | Inside Windows Sandbox only | `inspect_eml.py` and `attachment_explain.py`, using the Python standard library. |

**How PowerShell is started.** `Start-Here.cmd` contains this line:

```
start "" /min "%QRA_PS%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0app\Launcher.ps1"
```

`/min` starts PowerShell minimised, so its console never appears on screen (the launcher then hides it from the taskbar too). The window
style is not set to hidden. `-ExecutionPolicy Bypass` applies to that one PowerShell process only (process scope). It does not change any machine or user
policy, and it ends when the launcher closes. `Start-Here.cmd`, `Start-Review.cmd`, and `PowerShellEngine.ps1` check only fixed locations (`%ProgramFiles%\PowerShell\7\pwsh.exe`, `%LOCALAPPDATA%\Microsoft\WindowsApps\pwsh.exe`, `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`, and `C:\Pwsh\pwsh.exe` inside Sandbox); they never search `PATH` or the tool folder for `pwsh.exe`. PowerShell 7.6+ is preferred (older 7.x counts as not installed, so 5.1 is used), recommended, and required if Windows PowerShell 5.1 is removed; Windows 10 editions where Microsoft does not support .NET 8/10 stay on Windows PowerShell 5.1. This is not a breaking change. A Microsoft Store (MSIX) install cannot be mapped into Windows Sandbox, so Sandbox reviews stay on built-in 5.1 with a one-line readiness notice suggesting the MSI. For `ExchangeOnlineManagement`, both engines require version `3.7.0` or later, installed visibly for the current user in the active engine. To test the 5.1 path on a PC with PowerShell 7.6 installed, set `QRA_USE_PS51=1` (or `true`) for one session only; it can only choose built-in Windows PowerShell 5.1, never another executable.

**The Sandbox profile** (`Profiles\QuarantineReview.wsb`, written by the launcher):

| Setting | Default mode | Compatibility mode |
|---|---|---|
| Networking | Disabled | Disabled |
| Clipboard redirection | Disabled | Windows Sandbox default (clipboard sharing allowed) |
| Printer redirection | Disabled | Windows Sandbox default |
| Audio input, video input, vGPU | Disabled | Windows Sandbox default |
| Protected Client | Off unless the reviewer ticks it | Windows Sandbox default |
| Tool folder (`C:\Review`) | Mapped read-only | Mapped read-only |
| PowerShell 7 (`C:\Pwsh`) | Mapped read-only when host uses MSI PowerShell 7.6+; omitted otherwise | Same |
| `Reports` folder (`C:\Reports`) | Writable, only if the reviewer allows it | Same |

Compatibility mode exists for PCs where the Sandbox will not start. It is weaker: the clipboard and the other redirections keep
the Windows defaults. Networking stays off in both modes.

`tests/powershell/Launcher.Tests.ps1` ("Launcher: sandbox profile settings") writes the profile for the default, Protected and Compatibility combinations and checks the generated XML against this table. It checks what the file asks for. Windows Sandbox itself enforces it, and no test starts a Sandbox.

## Network calls

This is the complete list. A test fails the build if a runtime file contains a URL that is not listed here or marked as a plain link.

Calls the tool makes:

- `https://www.python.org/ftp/python/3.14.8/python-3.14.8-embed-amd64.zip`: the official Python embeddable package, downloaded **once** by the launcher on the host when the reviewer clicks **Download**. The file is checked against a pinned SHA-256 in `Launcher.ps1` and nothing is installed if it does not match.
- Optional Exchange intake and the test inbox use `login.microsoftonline.com` for sign-in and `outlook.office365.com` for Exchange Online. After sign-in the inbox requests list metadata and recipient-copy counts. The intake dialog can also export selected encrypted ZIPs. In the test inbox, **Get domains from Microsoft 365** in Setup reads the accepted domains (`Get-AcceptedDomain`), **Check headers** fetches one selected header into memory, and **Analyze in Sandbox** can export the selected messages that have no file yet. The module selects the endpoints for the tenant's cloud.
- For optional Exchange setup, only if the reviewer clicks the install button: `www.powershellgallery.com` (PowerShell Gallery, to install the `ExchangeOnlineManagement` module for the current user).

Nothing else. The Sandbox has no network at all.

### Links the tool opens in your browser

These are links the reviewer's browser opens. The tool itself makes no request to them.

- `https://security.microsoft.com/quarantine`: the Defender quarantine page, opened by the **Open Defender quarantine** button.

## What the host shows during intake

The test inbox opens with `Launcher.ps1 -Inbox`. Local EML and ZIP files appear without sign-in. The host hashes files and joins them to saved decisions. It displays message metadata, recipients and copy counts after sign-in. Refresh reads Exchange again. Sign-out removes remote rows and keeps local files.

The header reader checks the returned identity, stops before the body and limits each result to 262,144 characters, 1,000 fields and 100 Received hops. The host analyzes headers in memory and shows them on the Header check screen as plain text. **Back to inbox**, another selection, sign-out and closing drop them. Only the request identity hash and the verdict are saved. If Exchange returns an unexpected object, **Copy report** puts property names and types on the clipboard, never values. Sandbox analysis of downloaded mail remains separate.

**Download from the test inbox.** It is offered only to a signed-in account that can run `Export-QuarantineMessage`. **Analyze in Sandbox** then exports only the selected messages, one at a time, as password-protected ZIPs. Before each export the capability is checked again, and `Get-QuarantineMessage` must return exactly that one message. Each ZIP is saved in `Incoming\` under a temporary name ending in `.qra-part` and renamed when complete. The final name holds the received date and time, the subject and a short hash of the request identity. Only letters, digits, spaces, hyphens and underscores of the subject are kept, at most 50 characters. A temporary file left by a killed process is removed when the inbox next starts, or in **Delete downloads**. An existing file is never overwritten. The host does not open the ZIP and cannot test the password. **Cancel**, sign-out, a new sign-in, an expired session and closing stop the download. Files already saved stay.

The download password is chosen on the host and typed once more in the Sandbox. On the host it is held only in memory, as a `SecureString`, and passed to the export cmdlet. It is never written to a file, a log or the clipboard, and is not sent to the Sandbox. It is typed twice, because the host cannot test it. If Exchange refuses it, it is disposed and asked again; other failures keep it. **Download again**, in the More menu, asks for a new password and saves a new file; the old file stays in `Incoming\`. Sign-out, a new sign-in (another account or tenant) and closing dispose of it. The text box is cleared when **Continue** is chosen.

The intake list shows one row per message (Exchange keeps one quarantine row per recipient copy, and the tool groups them). It has seven columns: **Received, Sender, Recipients, Subject, Quarantine type, Copies, Expires**. **Recipients** is built only from what the list and the `-MessageId` lookups already returned (Microsoft documents that the recipient address can be empty in list results), so the tool runs no extra lookup for it; with no known address it shows the recipient count. Clicking a column header sorts the list in the window and sends nothing to Exchange. **Copies** summarises the recipient copies by status, for example `2 pending · 2 released · 3 not requested`. No message body and
no attachment is opened or shown on the host. The reviewer selects the messages to export; none is selected by default. Saving exports one copy per selected message. The release decision for all copies stays in Defender. Microsoft lists quarantined messages either once per message or once per recipient (per-recipient since early 2026); the dialog groups both into one row per message. An optional view, **Also show released and denied messages** (off by default), adds messages that were already released or denied. To count the copies, the tool runs one more read-only `Get-QuarantineMessage -MessageId` lookup per listed message.

## Permissions

- **Local administrator:** only to turn on the Windows Sandbox feature, once, with a Windows UAC prompt (and a restart). Everything else runs as a normal user.
- **Module install:** `ExchangeOnlineManagement` installs for the current user only (`-Scope CurrentUser`), without admin rights, and only when the reviewer clicks the install button.
- **Microsoft 365 roles for the intake:** per [Microsoft Learn](https://learn.microsoft.com/defender-office-365/quarantine-admin-manage-messages-files), Global Reader, Security Reader and Security Operator cover previewing and downloading in the Defender portal, but portal rights and PowerShell cmdlets differ. **Recommended least-privilege setup: Security Reader**, which can list messages (`Get-QuarantineMessage`), read headers (`Get-QuarantineMessageHeader`) and read accepted domains (`Get-AcceptedDomain`), paired with downloading the message in the Defender portal and choosing **Add files** in QRA. Role groups that carry `Export-QuarantineMessage` in PowerShell are **Security Administrator**, **Hygiene Management** and **Organization Management**; they can also change settings, so nobody should receive a higher role just for QRA. Carrying the cmdlet does not prove access to all users' messages: in one test, **Hygiene Management** on its own did not list them. The cause is not confirmed. **Security Operator** carries no quarantine cmdlet in PowerShell (it can still preview and download in the Defender portal). Tested in one tenant (without Defender for Office 365, PowerShell 7.6.11 and Windows PowerShell 5.1) on **2026-12-24**; verify permissions in your own tenant, because roles and quarantine policies differ. In one test tenant on **2026-12-31**, an account with **Security Administrator** listed the messages and exported them through the inbox. Keep **Security Reader** plus **Add files** as the recommended setup. **No release rights are needed.**
- **Review with Security Reader (test inbox):** download the message in the Defender portal, choose **Add files**, analyze it and record a decision. The row of its release request then reads **Decided** and the added file row is gone; the card says "Linked to a file you added." To make this possible the Review window adds `message_id_sha256` to the decision record: the SHA-256 of the message's Message-ID without spaces and angle brackets. The inbox computes the same hash for each listed request, in memory. A link needs that hash, the sender and the subject to match exactly one listed request and exactly one added file, and a request that has no file or decision yet; otherwise nothing changes. A message with several senders or an empty subject does not link, and older records have no hash. The record is treated as untrusted input: it can only attach a file to a request that matches all three values, and it never changes what the row shows as sender or subject.
- **Sign-in metadata:** the inbox window reads `Get-ConnectionInformation` locally (no network call) to show the tenant domain only, never the user name.
- The sign-in is the standard interactive Microsoft sign-in (with MFA). There are no stored credentials, no app registration and no secrets.

## Data flow and retention

| What | Where | Notes |
|---|---|---|
| Downloads and added files | `Incoming\` | Exchange exports encrypted ZIPs, from the intake dialog or the test inbox. Add files copies selected ZIP or EML files here. The original stays in place. Names of files downloaded in the test inbox contain the message subject, so anyone who can list the folder can read it. Delete them when their retention period ends. |
| Download password (test inbox) | Memory of the inbox process | Kept from **Continue** until sign-out, a new sign-in or close. Never on disk. |
| Analysis reports and saved decisions | `C:\Work` inside the Sandbox and optionally `Reports\` on the host | Saved decisions include sender and subject, and `message_id_sha256` (a hash of the Message-ID, used to link an added file to its request). Reports can include message details and findings, including the headers of the message. Turn off report saving before analysis to keep these files inside the Sandbox. Closing it removes its working files. |
| Audit log | `Reports\decisions-log.csv` | Saved rows include sender, subject, reviewer, decision, recommendation, Microsoft verdict and input SHA-256. Formula-like fields are escaped. |
| Review queue | `State\queue.json` | The host writes ordered Incoming file names (which can contain subjects) and SHA-256 hashes atomically. Inside the Sandbox, the tool mapping is read-only. The review window checks the input hash before analysis. A missing, invalid or oversized queue falls back to the Incoming list. |
| Queue progress | `Reports\queue-status.json` | The Sandbox writes this file only with Save reports on. The host reads up to 64 KiB and accepts only queued SHA-256 hashes paired with Analyzing, Waiting or Ready. Only a complete existing decision record can mark a row Decided or supply block values. |
| Password check in the Sandbox | Memory of the review window and its analyzer process | **Continue** checks the download password against the chosen file. The password goes to the analyzer on standard input, never in an argument, file or log. The check parses no message and writes no report. ZipCrypto entries over 10 MB are only rejected on their one-byte header check and are otherwise proven by the analysis. In a queue, the last accepted password is kept in memory, tried on the next file and dropped when the window closes. Attachment passwords are not carried over. |
| Inbox settings | `State\settings.json` | Stores a format version, the Save reports and Protected Client options and, if set, the reviewer name (at most 100 characters). Only Setup on the host writes it. The Review window reads the name through the read-only tool mapping; it treats the file as input and never writes it. Compatibility mode is never saved. |
| Organization domains | `config\organization.json`, field `org_domains` | Written on the host only after **Save domains** in Setup, or by the user in Notepad. Other fields are kept. The host and the Sandbox read it; the Sandbox cannot write it. |
| Inbox state | `State\inbox.json` | When written, request entries can hold the hashed request identity, downloaded file name (which contains the subject), SHA-256, header verdict and the SHA-256 of files that **Download again** replaced. A manually added file stores only SHA-256, until it is linked to its request: then the entry also holds its file name, the request identity hash and a `linked` flag. No Message-ID, raw headers or recipient filters are saved here. |
| Python runtime | `Tools\Python\` in the tool folder | Downloaded once. |
| Sandbox profile | `Profiles\QuarantineReview.wsb` | Rewritten at each launch. |
| Desktop shortcut (optional) | One `Quarantine Review Assistant.lnk` on the user's Desktop, and one `QuarantineReviewAssistant.ico` in the tool folder | Written only when the user clicks **Create desktop shortcut** in Setup or launcher step 1. The shortcut starts `Start-Here.cmd`. Delete both files to remove it. |

- **Disconnect** ends the intake dialog’s Exchange Online session. In the inbox, use Sign out before closing for the most reliable cleanup. Closing the inbox starts disconnect in the background. The process can exit before it finishes. The Windows account stays signed in to Windows, as with any other Microsoft sign-in, so a later sign-in in the same Windows session is faster.
- **Encoding:** runtime PowerShell scripts use UTF-8 with BOM. `decisions-log.csv` intentionally keeps its UTF-8 BOM for Excel and is the data-file exception; existing logs are not rewritten. New response JSON and text in the planned response pack will be UTF-8 without BOM, including on Windows PowerShell 5.1.
- **Clean-up:** after acting in Defender, close the Sandbox and click **Delete Incoming...** in the launcher (step 5). Remove saved reports, the CSV, `State\queue.json` and `State\inbox.json` separately when their retention period ends. The tool sends nothing off the PC.

## How to verify a release

1. Compare the SHA-256 of the downloaded ZIP with the `.sha256` file next to it on the [Releases](https://github.com/MahmoudGooda/quarantine-review-assistant/releases) page.
2. Check that the CI run for the release tag passed.
3. Compare the ZIP's contents with the tagged source. The runtime scripts are plain-text PowerShell and Python.

**Releases are not code-signed yet (planned for v2.8).**

## What to allow if your policy blocks it

- The tool folder, as a **path rule** (AppLocker or WDAC), so the scripts run there.
- Host PowerShell engine (fixed paths only, never searched on `PATH` or in the tool folder): `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe` for Windows PowerShell 5.1, `%ProgramFiles%\PowerShell\7\pwsh.exe` for PowerShell 7.6+ MSI, or `%LOCALAPPDATA%\Microsoft\WindowsApps\pwsh.exe` for a Microsoft Store install (and `C:\Pwsh\pwsh.exe` inside the Sandbox when mapped read-only from the host MSI folder).
- `https://www.python.org/ftp/python/3.14.8/python-3.14.8-embed-amd64.zip` once, or place the same Python embeddable package in `Tools\Python` yourself.
- PowerShell script execution for that folder only.
- For the optional intake: the Microsoft sign-in and Exchange Online hosts above, and the PowerShell Gallery only if you want the install button to work.

Please do not weaken a policy globally to run this tool.

## Known limits

- Needs Windows 10 (1903 or later) or Windows 11 **Pro, Enterprise or Education**, with CPU virtualization on. Home has no Windows Sandbox.
- **Constrained Language Mode: not supported.** The launcher loads WinForms and compiles its painted controls with `Add-Type`. In Constrained Language Mode `Add-Type` is refused and the WinForms types cannot be found, so the launcher does not open a window. We tested a PowerShell session set to Constrained Language Mode: the launcher stopped with "Unable to find type [System.Windows.Forms.MessageBox]" (its error dialog cannot load either) and showed no window. The tool does not detect this case or show a friendlier message. Allow the tool folder so it runs in Full Language Mode. The intake also needs the `ExchangeOnlineManagement` module, which we have not verified under Constrained Language Mode, so treat it as unsupported there.
- It is **not an antivirus**. It reads metadata and structure. It cannot see zero-day exploits, text inside images or QR codes, or links that turn malicious later.
- **"No strong indicators" is not a safe verdict.** The tool never says a message is safe. It tells the reviewer what to verify before releasing.
