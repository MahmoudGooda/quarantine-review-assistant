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
Only records labeled `Delete and block` authorize host block output; legacy `Delete` records do not. Version 2.3.5 introduced no new cmdlets, roles, endpoints or tenant writes; v2.4 additions are documented below.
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
| Launcher | Your PC (host) | Windows PowerShell 5.1 and WinForms. Checks the PC, downloads Python once, writes the Sandbox profile, starts the Sandbox. |
| Review window | Inside Windows Sandbox | A PowerShell window that sends the password to the analyzer and shows its report. |
| Analyzer | Inside Windows Sandbox only | `inspect_eml.py` and `attachment_explain.py`, using the Python standard library. |

**How PowerShell is started.** `Start-Here.cmd` contains this line:

```
start "" /min powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0app\Launcher.ps1"
```

`/min` starts PowerShell minimised, so its console never appears on screen (the launcher then hides it from the taskbar too). The window
style is not set to hidden. `-ExecutionPolicy Bypass` applies to that one PowerShell process only (process scope). It does not change any machine or user
policy, and it ends when the launcher closes. `Start-Review.cmd` is a fallback that runs only inside the Sandbox, and it starts
`QuarantineReview.ps1` the same way (`powershell.exe -NoProfile -ExecutionPolicy Bypass -File`). The Sandbox profile starts the
review window with that same command plus `-WindowStyle Hidden`.

**The Sandbox profile** (`Profiles\QuarantineReview.wsb`, written by the launcher):

| Setting | Default mode | Compatibility mode |
|---|---|---|
| Networking | Disabled | Disabled |
| Clipboard redirection | Disabled | Windows Sandbox default (clipboard sharing allowed) |
| Printer redirection | Disabled | Windows Sandbox default |
| Audio input, video input, vGPU | Disabled | Windows Sandbox default |
| Protected Client | Off unless the reviewer ticks it | Windows Sandbox default |
| Tool folder (`C:\Review`) | Mapped read-only | Mapped read-only |
| `Reports` folder (`C:\Reports`) | Writable, only if the reviewer allows it | Same |

The tool-folder mapping includes `Responses\` (the response pack's output), so it is visible **read-only** inside the Sandbox. The
Sandbox cannot write there: its only writable mapping is `Reports`, and `Responses` is beside `Reports`, never inside it. Nothing in
`Responses` is secret, and recipient details are never saved. The same test class checks the writable mapping.

Compatibility mode exists for PCs where the Sandbox will not start. It is weaker: the clipboard and the other redirections keep
the Windows defaults. Networking stays off in both modes.

`tests/powershell/Launcher.Tests.ps1` ("Launcher: sandbox profile settings") writes the profile for the default, Protected and Compatibility combinations and checks the generated XML against this table. It checks what the file asks for. Windows Sandbox itself enforces it, and no test starts a Sandbox.

## Network calls

This is the complete list. A test fails the build if a runtime file contains a URL that is not listed here or marked as a plain link.

Calls the tool makes:

- `https://www.python.org/ftp/python/3.14.8/python-3.14.8-embed-amd64.zip`: the official Python embeddable package, downloaded **once** by the launcher on the host when the reviewer clicks **Download**. The file is checked against a pinned SHA-256 in `Launcher.ps1` and nothing is installed if it does not match.
- Optional intake (v2.3) and response lookup (v2.4), only after the reviewer signs in: `login.microsoftonline.com` (the standard Microsoft sign-in) and `outlook.office365.com` (Exchange Online: quarantine/trace metadata, plus encrypted ZIP bytes only for intake selections). The module chooses the exact endpoints for your cloud.
- Optional intake only, and only if the reviewer clicks the install button: `www.powershellgallery.com` (PowerShell Gallery, to install the `ExchangeOnlineManagement` module for the current user).

Nothing else. The Sandbox has no network at all.

### Links the tool opens in your browser

These are links the reviewer's browser opens. The tool itself makes no request to them.

- `https://security.microsoft.com/quarantine`: the Defender quarantine page, opened by the **Open Defender quarantine** button.

## What the host shows during intake

The intake list shows one row per message (Exchange keeps one quarantine row per recipient copy, and the tool groups them). It has seven columns: **Received, Sender, Recipients, Subject, Quarantine type, Copies, Expires**. **Recipients** is built only from what the list and the `-MessageId` lookups already returned (Microsoft documents that the recipient address can be empty in list results), so the tool runs no extra lookup for it; with no known address it shows the recipient count. Clicking a column header sorts the list in the window and sends nothing to Exchange. **Copies** summarises the recipient copies by status, for example `2 pending · 2 released · 3 not requested`. No message body and
no attachment is opened or shown on the host. The reviewer selects the messages to export; none is selected by default. Saving exports one copy per selected message. The release decision for all copies stays in Defender. Microsoft lists quarantined messages either once per message or once per recipient (per-recipient since early 2026); the dialog groups both into one row per message. An optional view, **Also show released and denied messages** (off by default), adds messages that were already released or denied. To count the copies, the tool runs one more read-only `Get-QuarantineMessage -MessageId` lookup per listed message.

## Permissions

- **Local administrator:** only to turn on the Windows Sandbox feature, once, with a Windows UAC prompt (and a restart). Everything else runs as a normal user.
- **Module install:** `ExchangeOnlineManagement` installs for the current user only (`-Scope CurrentUser`), without admin rights, and only when the reviewer clicks the install button.
- **Microsoft 365 roles for the intake:** per [Microsoft Learn](https://learn.microsoft.com/defender-office-365/quarantine-admin-manage-messages-files), previewing and downloading quarantined messages for all users needs Global Reader, Security Reader or Security Operator. Verify this in your tenant. **No release rights are needed.**
- The sign-in is the standard interactive Microsoft sign-in (with MFA). There are no stored credentials, no app registration and no secrets.

## Data flow and retention

| What | Where | Notes |
|---|---|---|
| Downloaded ZIPs | `Incoming\` in the tool folder | Password-protected ZIPs only. The intake never writes any other file type. |
| Analysis report and decision | `C:\Work` inside the Sandbox, and `Reports\` on the host if allowed | `C:\Work` is deleted when the Sandbox closes. |
| Response pack | `Responses\Decision-<id>\` in the tool folder | Checklist progress, block script, portal steps and manifest. Visible read-only inside the Sandbox, never writable there. No recipient details. Delete it yourself when no longer needed. |
| Audit log | `Reports\decisions-log.csv` | One row per recorded decision: reviewer, decision, recommendation, Microsoft's verdict, input SHA-256. Formula-like fields are escaped. |
| Python runtime | `Tools\Python\` in the tool folder | Downloaded once. |
| Sandbox profile | `Profiles\QuarantineReview.wsb` | Rewritten at each launch. |
| Desktop shortcut (optional) | One `Quarantine Review Assistant.lnk` on the user's Desktop, and one `QuarantineReviewAssistant.ico` in the tool folder | Written only when the user clicks **Create desktop shortcut** in step 1. The shortcut starts `Start-Here.cmd`. Delete both files to remove it. |

- **Disconnect** (when the intake dialog closes) ends the Exchange Online session in that window. The Windows account stays signed in to Windows, as with any other Microsoft sign-in, so a later sign-in in the same Windows session is faster.
- **Encoding:** runtime PowerShell scripts use UTF-8 with BOM. `decisions-log.csv` intentionally keeps its UTF-8 BOM for Excel and is the data-file exception; existing logs are not rewritten. New response JSON and text in the response pack are UTF-8 without BOM, including on Windows PowerShell 5.1.
- **Clean-up:** after acting in Defender, close the Sandbox and click **Delete Incoming...** in the launcher (step 5). Delete `Reports\` yourself when you no longer need the history. The tool sends nothing off the PC.

## How to verify a release

1. Compare the SHA-256 of the downloaded ZIP with the `.sha256` file next to it on the [Releases](https://github.com/MahmoudGooda/quarantine-review-assistant/releases) page.
2. Check that the CI run for the release tag passed.
3. Compare the ZIP's contents with the tagged source. The runtime scripts are plain-text PowerShell and Python.

**Releases are not code-signed yet (planned for v2.8).**

## What to allow if your policy blocks it

- The tool folder, as a **path rule** (AppLocker or WDAC), so the scripts run there.
- `https://www.python.org/ftp/python/3.14.8/python-3.14.8-embed-amd64.zip` once, or place the same Python embeddable package in `Tools\Python` yourself.
- PowerShell script execution for that folder only.
- For the optional intake: the Microsoft sign-in and Exchange Online hosts above, and the PowerShell Gallery only if you want the install button to work.

Please do not weaken a policy globally to run this tool.

## Known limits

- Needs Windows 10 (1903 or later) or Windows 11 **Pro, Enterprise or Education**, with CPU virtualization on. Home has no Windows Sandbox.
- **Constrained Language Mode: not supported.** The launcher loads WinForms and compiles its painted controls with `Add-Type`. In Constrained Language Mode `Add-Type` is refused and the WinForms types cannot be found, so the launcher does not open a window. We tested a PowerShell session set to Constrained Language Mode: the launcher stopped with "Unable to find type [System.Windows.Forms.MessageBox]" (its error dialog cannot load either) and showed no window. The tool does not detect this case or show a friendlier message. Allow the tool folder so it runs in Full Language Mode. The intake also needs the `ExchangeOnlineManagement` module, which we have not verified under Constrained Language Mode, so treat it as unsupported there.
- It is **not an antivirus**. It reads metadata and structure. It cannot see zero-day exploits, text inside images or QR codes, or links that turn malicious later.
- **"No strong indicators" is not a safe verdict.** The tool never says a message is safe. It tells the reviewer what to verify before releasing.

## v2.4 response pack: authority and local data

QRA never writes to a tenant, runs its generated block script, purges messages, or sends notices. Saving a response opens its folder. The reviewer chooses whether to run the script outside QRA, or follow the matching portal steps. The generated script needs a write role that the read-only intake does not need or request.

Only `Delete and block` enters the existing `Get-VerifiedBlockList` path, extended to return a locked record digest and the `Get-QraBlockTargetSet` result. No target is reconstructed from report content. Sender maps to an exact **Sender** entry; URLs map to **Url** host/path entries without adding wildcards or tilde syntax; SHA256 maps to **FileHash**. Sender-domain and link-domain entries are unchecked, explicit per-decision choices from the same protected set, each labelled by type: a sender domain blocks all mail from any address at that domain and outbound mail to it; a link domain blocks every URL on that host and its paths.

Every value must be printable ASCII without wildcard characters. A URL must also be `http` or `https`, at most 250 characters without the protocol, and have a plain host name with no port, credentials, quotes or spaces. A value that fails is left out and listed with its reason in the manifest, the saved portal steps and the Response tab (credentials and `mailto:` addresses are removed from that listing). It is never replaced by a shorter or broader entry. A URL `#fragment` is removed from the entry; the fragment is never sent to the server, so the block is not broader in effect. The script quotes values with PowerShell's own single-quote escaper. `origin_ip` and `not_blocked` are never exported. Organization domains/subdomains, redacted evidence and shared-host widening remain excluded.

The script and portal guidance use one manifest. Notes contain only decision ID and decision label. A documented maximum note length was **not found**; record accepted length in the demo check. Scripts are UTF-8 with BOM; all new response JSON/text, including result journals, are BOM-free on both engines. `decisions-log.csv` intentionally retains its Excel BOM as the one data exception.

Response files live under `Responses\Decision-<id>\`, the sibling of the configured `Reports` folder in the tool folder (refused if that would fall inside `Reports`): `progress.json` stores checkbox state and UTC update time separately from the immutable decision. Each save creates a new block folder with `manifest.json`, `block.ps1` and `portal-steps.txt`. `latest-block.json` identifies the latest save. Both digests appear in the script header. Changed decisions invalidate saved progress/scripts; the dialog disables saving until reopened. Missing host configuration does not require another review if the record already contains targets. Records saved without targets still require a fresh review after configuration.

Notices are resources in `app/locales/<locale>.json`. Add a locale resource, with its required `direction` (`ltr` or `rtl`), to offer another language without code changes. The five dropdown labels have separate notices and checklists; historical `Delete` maps only to unwanted/no-block, and the existing confirmed-message-only release label maps to the confirmed-release workflow. Filled notice text and lookup recipient addresses stay on the host and are never saved in response reports.

## v2.4 cmdlets, roles and endpoints

| Operation | Cmdlets | Required permission and execution boundary |
|---|---|---|
| Sign in/out and connection display | `Connect-ExchangeOnline`, `Disconnect-ExchangeOnline`, `Get-ConnectionInformation` | Interactive reviewer identity, read-only commands imported into a dedicated host lookup session. Same authentication and Exchange endpoints listed above; no Graph or new service endpoint. |
| Delivered-copy metadata | `Get-MessageTraceV2` | Least-privilege Exchange **Message Tracking** role, scoped by the tenant administrator. Validate effective cmdlet access in the demo tenant using Microsoft's permissions procedure; QRA does not assign roles or fall back to an administrator role. |
| Quarantined-copy metadata | `Get-QuarantineMessage` | Reuses intake **Security Reader** (Global Reader or Security Operator also documented). No release/delete permission requested. |
| Existing block entries | `Get-TenantAllowBlockListItems` | Runs only in the reviewer-operated generated script, never in QRA. TABL read access is included with the writer role below. |
| Create block entries | `New-TenantAllowBlockListItems` | Runs only in the reviewer-operated script. Least-privilege **Tenant AllowBlockList Manager**, via **Security Operator assigned directly in EAC > Roles > Admin Roles**. Organization Management or Security Administrator also have broader write access. |
| Undo guidance only | `Remove-TenantAllowBlockListItems` | Same TABL write role; the reviewer supplies only IDs recorded as Created. QRA and the generated script never invoke removal. |
| Manual delivered-message removal only | `Connect-IPPSSession`, `New-ComplianceSearch`, `Start-ComplianceSearch`, `Get-ComplianceSearch`, `New-ComplianceSearchAction` | Checklist only: **Compliance Search** for searching and **Search And Purge** for removal. Separate Security & Compliance PowerShell connection with `EnableSearchOnlySession`, module 3.9.0+. Never imported or invoked by QRA. |

Sources: [Exchange roles](https://learn.microsoft.com/en-us/exchange/permissions-exo/permissions-exo), [effective cmdlet permissions](https://learn.microsoft.com/en-us/powershell/exchange/find-exchange-cmdlet-permissions), [quarantine permissions](https://learn.microsoft.com/en-us/defender-office-365/quarantine-admin-manage-messages-files), [TABL permissions and sender effects](https://learn.microsoft.com/en-us/defender-office-365/tenant-allow-block-list-email-spoof-configure), [manual search/purge connection and roles](https://learn.microsoft.com/en-us/purview/edisc-search-mailbox-data).

### Module matrix and lookup limits

| Host engine | ExchangeOnlineManagement accepted for lookup |
|---|---|
| Windows PowerShell 5.1 | Any 3.7.0+ |
| PowerShell 7.4 / 7.5 | 3.7.0 through 3.9.2 |
| PowerShell 7.6+ | 3.7.0+ (3.10+ requires 7.6+) |

The dialog detects installed/loaded versions, explains incompatibility and never installs or upgrades. See [module compatibility](https://learn.microsoft.com/en-us/powershell/exchange/exchange-online-powershell-v2) and [trace module minimum](https://learn.microsoft.com/en-us/exchange/monitoring/trace-an-email-message/message-trace-modern-eac). Legacy trace cmdlets are not used; Microsoft announced deprecation beginning September 1, 2025 ([Exchange announcement](https://techcommunity.microsoft.com/blog/Exchange/announcing-general-availability-ga-of-the-new-message-trace-in-exchange-online/4420243)).

The host defaults to seven days and permits 1–90 days. Sender, sender domain and subject come from the recorded decision, with an editable host-side search value. Exact sender filters are sent to both services. Subject uses the quarantine subject filter, and in trace `-Subject` with `-SubjectFilterType StartsWith`; both are followed by an exact local comparison. Trace domain searches use bounded local filtering. The quarantine query covers at most the last 30 days of the chosen window (trace covers all of it), and the status text says so. Link domains and URL contents require the manual Content Search procedure; trace does not supply message bodies. No automated URL matching occurs.

[Message trace](https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/get-messagetracev2) supports 90-day history, ten days per query, 1000 default/5000 maximum rows, and 100 requests per rolling five minutes. QRA uses 1000-row batches, ten-day windows and the documented last-recipient/received-time continuation. It spaces requests at least 3.1 seconds apart and stops on a repeated cursor or a service/throttling error. [Quarantine](https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/get-quarantinemessage) uses Page/PageSize, SenderAddress or Subject, StartReceivedDate/EndReceivedDate and optional Type. Retention can be shorter than the requested period.

Both sources share a hard **10,000 scanned-row / five-minute cap**. Cancel interrupts the worker; partial matches stay visible. Counts are per returned row, not a distinct-person total. Addresses exist only in host memory/UI. Older mail, expired/deleted quarantine items, unindexed/new trace data, permission-scoped recipients and results beyond caps are not visible. Sender identity in trace may differ from the message's visible From field. Messages with very large recipient lists can require a manual MessageTraceId-specific investigation. A zero-result search never establishes that no other copies exist.

### TABL behavior and portal procedure

Use Defender > Email & collaboration > Policies & rules > Threat policies > Rules > Tenant Allow/Block Lists. Each tab uses Add, then Block: **Domains & addresses**, **URLs**, **Files**. Paste one exact value, select 30 days, add the short decision note, then confirm Action Block. The generated panels provide numbered actions and one Copy button per value. QRA adds no wildcard or tilde forms; the service's syntax and matching rules still apply. Sender/domain blocks also reject outbound messages to those addresses, and one blocked recipient causes the whole message to fail for all recipients.

The approved 30-day expiration matches Microsoft's default. Learn documents 1, 7 and 30 days, never expire and a specific date up to 90 days for these block forms. Values and roles: [sender entries](https://learn.microsoft.com/en-us/defender-office-365/tenant-allow-block-list-email-spoof-configure), [URL entries](https://learn.microsoft.com/en-us/defender-office-365/tenant-allow-block-list-urls-configure), [file hashes](https://learn.microsoft.com/en-us/defender-office-365/tenant-allow-block-list-files-configure). Review license-specific capacity on those pages before bulk use; capacity failures are reported per entry, without raising limits or deleting existing entries.

The generated script defaults to Preview (no tenant calls). Create checks the required cmdlets and a single connected tenant/account once, then compares existing values: Sender/FileHash case-insensitively, URL host case-insensitively and path literally. A failed existence lookup prevents that entry's creation. Each successful creation is journaled with its returned ID and UTC time; Existing rows are never undo candidates. Separate result files preserve earlier runs. Demo validation must confirm the actual returned fields and URL representation.

For [Submissions](https://learn.microsoft.com/en-us/defender-office-365/submissions-admin), use Actions & submissions > Submissions, choose the appropriate email/URL/attachment tab and submit the item as a confirmed threat or false positive. Submissions can also create block entries, but QRA's response manifest is the reviewed source for its paired outputs. Do not add allow entries or spoof allow pairs. A false-positive submission is a reporting action, not permission for QRA to allow a sender.

Demo validation and the December 8 cut decision are tracked in [the release gate](v24-demo-tenant-check.md). The automated lookup is the cut item; checklist/notices and generated blocking remain independent. The PR stays draft until the demo check passes.
