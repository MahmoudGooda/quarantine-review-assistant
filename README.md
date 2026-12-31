# Quarantine Review Assistant v2.3.5

[![License: MIT](https://img.shields.io/github/license/MahmoudGooda/quarantine-review-assistant)](LICENSE)
[![Release](https://img.shields.io/github/v/release/MahmoudGooda/quarantine-review-assistant?display_name=tag)](https://github.com/MahmoudGooda/quarantine-review-assistant/releases)
[![CI](https://github.com/MahmoudGooda/quarantine-review-assistant/actions/workflows/ci.yml/badge.svg)](https://github.com/MahmoudGooda/quarantine-review-assistant/actions/workflows/ci.yml)
![Language: PowerShell + Python](https://img.shields.io/badge/language-PowerShell%20%2B%20Python-blue)
![Platform: Windows 10/11 Pro, Enterprise, Education](https://img.shields.io/badge/platform-Windows%2010%2F11%20Pro%20%7C%20Enterprise%20%7C%20Education-0078D4)
[![Last commit](https://img.shields.io/github/last-commit/MahmoudGooda/quarantine-review-assistant)](https://github.com/MahmoudGooda/quarantine-review-assistant/commits/main)

**Offline, sandboxed review of suspicious quarantined emails (attachments, links and payment fraud) for Microsoft 365 tenants without Defender for Office 365 Safe Attachments.**

https://github.com/user-attachments/assets/250907c1-6d98-4e65-a4bd-1fb413a2e85a

## Why this exists

Tenants that only have Exchange Online Protection (EOP) can download a quarantined message, but they get no detonation and
no Safe Attachments. Admins end up with a password-protected ZIP and no safe place to look inside it. Unknown archives should not be opened on any production machine, and certainly not on one used for administration.

This tool gives them that safe place: a disposable Windows Sandbox with no network, where the message, its attachments and
anything nested inside them are inventoried, hashed and checked, and where nothing is ever executed or rendered.

## When you don't need this

If you have **Defender for Office 365 Plan 1 or 2**, use Safe Attachments, Safe Links and Threat Explorer first. This tool
can still give you a second, offline opinion, for example on a message you do not want to detonate in the cloud.

## Features

- **Decision tab.** One clear recommendation per message, with a confidence level and a one-line reason:
  **DELETE AND BLOCK**, **KEEP QUARANTINED, VERIFY FIRST**, **RELEASE AFTER QUICK CHECKS**, **BULK / MARKETING**, or
  **ANALYSIS INCOMPLETE**.
  - If any content could not be inspected, keep the message quarantined. For ZIPs containing several messages, download and review each message separately.
  - **Five questions** in traffic-light colours: is the sender who they claim to be, are the attachments dangerous, do the
    links lead somewhere dangerous, does it try to trick someone into acting, and what did Microsoft decide?
  - It says plainly whether the tool **agrees** with Microsoft, **disagrees** (a possible false positive) or **found more**.
  - Yes/No checks that only a person can answer, with step-by-step actions in Defender.
- **Guided step rail.** The launcher shows five steps (Prepare this PC, Check it in Defender, Download the message, Analyze in the
  Sandbox, Act in Defender and clean up), each with a status. The review window is a four-step accordion (Choose the package, Enter the
  download password, Analyze, Decide) that opens the step you are on and folds finished steps to a one-line summary.
- **Loading states.** A spinner while the launcher checks the PC, a progress bar for the one-time Python download, and, during the
  analysis, a stage tracker (Reading file, Opening package, Analysing, Building report) with an elapsed time and a **Cancel** button.
- **Nested inspection.** ZIP, then email, then attached ZIP, then files, with hashes and findings at every level.
  Defender ZipCrypto and AES-256 packages are opened in memory.
- **Explain this attachment.** Select a file in Findings to see its detected format, evidence, and what QRA could examine. Ctrl+S saves
  the explanation with the report. The Decision tab remains the source of the recommendation. [Attachment explanation guide](docs/explain-attachment.md)
- **Block list.** Sender, domain, URLs and file hashes for the Tenant Allow/Block List. Shared services such as
  `google.com` or `sharepoint.com` are never proposed for blocking, and neither are your configured organization domains. The launcher offers the
  list only after a **Delete and block** decision.
- **Audit log.** The CSV records the reviewer, final decision, tool recommendation, Microsoft's verdict and input SHA-256. The companion decision JSON also preserves the reviewer's answers. Enable host report export to keep these files after the Sandbox closes.
- **MITRE ATT&CK tags** on findings (T1566.001/.002/.004, T1598.003, T1657, T1027.006 and others).
- **Accessible and high-DPI.** Keyboard shortcuts (`Ctrl+1` ... `Ctrl+7`, `Ctrl+S`), named controls for screen readers, WCAG AA
  contrast (4.5:1), support for Windows high contrast and reduced motion, and layouts that hold at 100 % to 175 % scaling. On a PC with screens of
  different scaling, the launcher and its dialog stay sharp on each screen, also after being dragged from one to the other.

### What it checks

- Nested attachments within the inspection limits, including password-protected archives, risky and disguised file types, HTML/SVG smuggling, PDF and Office active content.
- Attachment explanations for PE headers and imports, shortcut targets, Office and PDF structure, script markers, and embedded files in ISO, Joliet, OneNote and base64 blocks.
- Messages with no attachment: business email compromise and payment-change requests (IBANs checksum-validated), callback scams, credential and document-share lures, look-alike characters and domains.
- Links: deceptive link text, trusted-site redirects, shorteners, IP/punycode hosts, links that carry the recipient's address.
- Sender and authentication: SPF, DKIM, DMARC (RFC 9989) alignment, compauth reasons, Reply-To and display-name tricks, Microsoft's verdict decoded.

## How it works

```mermaid
flowchart LR
  subgraph Host["Host PC"]
    A["Start-Here.cmd"] --> B["Launcher.ps1<br/>readiness checks"]
    B --> C["Profiles/QuarantineReview.wsb"]
    I[("Incoming/<br/>password-protected ZIP")]
    R[("Reports/<br/>decisions-log.csv, JSON, TXT")]
  end
  C --> S
  subgraph S["Windows Sandbox (networking disabled in both profiles)"]
    G["QuarantineReview.ps1<br/>review window"] -- "password via stdin" --> P["inspect_eml.py<br/>Python standard library"]
    P --> J["JSON + text report"]
    J --> G
  end
  I -. "read-only" .-> G
  G -- "optional" --> R
```

The full diagram and a description of each step are in [docs/architecture.md](docs/architecture.md).

## Requirements and quick start

**Requirements:** Windows 10 (1903 or later) or Windows 11, **Pro, Enterprise or Education** (Home has no Windows Sandbox),
CPU virtualization turned on, 4 GB RAM, and access to the Microsoft Defender quarantine page. Supported engines: **Windows PowerShell 5.1** and **PowerShell 7.6+** (recommended, and required if 5.1 is removed; older 7.x counts as not installed and falls back to 5.1; not a breaking change). Windows 10 editions where Microsoft does not support .NET 8/10 stay on 5.1. PowerShell 7 from the Microsoft Store cannot run in Sandbox and requires the MSI installer. To test the 5.1 path on a PC with 7.6 installed, set `QRA_USE_PS51=1` (or `true`) for one session only (selects built-in 5.1 only). The only download is the
official Python embeddable package from python.org, once, checked against a pinned SHA256. The optional release-request intake
(below) is the only other network use.

1. Download `QuarantineReviewAssistant-<version>.zip` from the [Releases](https://github.com/MahmoudGooda/quarantine-review-assistant/releases) page
   and check its `.sha256`. Extract the `SecurityReview` folder to a **local, non-synced** drive, for example `D:\SecurityReview`.
2. Double-click **`Start-Here.cmd`**. Step 1, **Prepare this PC**, checks the PC and offers buttons to install Windows Sandbox and to
   download the analysis runtime.
   Optional: **Create desktop shortcut** (next to **Check again**) puts a launcher shortcut on your Desktop. If you move the folder,
   create the shortcut again. Start from the shortcut for the cleanest start: a double-click on `Start-Here.cmd` shows the small `cmd`
   window for a moment, the shortcut starts minimised and shows nothing but the splash.
3. Steps 2 and 3 of the launcher cover Defender: open the quarantined message and choose **Download message** with a password. Save
   the ZIP into `Incoming` without opening it, then click **Launch Sandbox review** (step 4, **Analyze in the Sandbox**).
4. In the Sandbox window, choose the package, type the password, click **Continue**, then click **Analyze**. Read the **Decision** tab, then in step 5,
   **Act in Defender and clean up**, act in Defender, close the Sandbox and click **Delete Incoming...**.

| Decision | Evidence | Reviewer action |
|---|---|---|
| ![The Decision tab](docs/screenshots/decision.png) | ![The Findings tab](docs/screenshots/evidence.png) | ![Recording a decision](docs/screenshots/reviewer-action.png) |

![Explain this attachment with a synthetic shortcut](docs/screenshots/explain.png)

### Configure organization domains

In launcher step 1, choose **Edit** on the organization settings row. Set `org_domains` in
`config/organization.json` to a JSON array such as `["office.example", "mail.office.example", "alias.example"]`.
List every accepted sending domain, alias and subdomain explicitly. The Sandbox compares the visible
From mailbox domain with this list offline. Missing settings or the unchanged template leave ownership unknown.

## Release-request intake (optional)

Instead of downloading each message by hand in the Defender portal, the launcher can list the quarantined messages that have a
**pending release request** and save the ones you choose into `Incoming`. Click **Fetch release requests** in step 3 of the
launcher. Manual download from the portal still works and stays the default.

- **One row per message, and you choose.** Exchange keeps one quarantine row per recipient copy, so a message sent to seven people is
  seven rows. The list groups them and shows one row per message with Received, Sender, Recipients, Subject, Quarantine type, Copies and Expires. Click a column header
  to sort (click again to reverse). **Recipients** shows the first known address and `(+N)` for the rest, or `7 recipients` when
  Exchange did not list the addresses; hover the cell for the full list. Turning **Also show released and denied messages** on or
  off refreshes the list at once and keeps your selection.
  **Copies** summarises the recipient copies by status, for example `2 pending · 2 released · 3 not requested`, and a message that was
  already released to some recipients is flagged. Every checkbox starts unselected. Nothing is downloaded automatically and there is
  no select-all by default.
  Microsoft lists quarantined messages either once per message or once per recipient (per-recipient since early 2026); the dialog groups both into one row per message.
- **Optional view.** Select **Also show released and denied messages** to include messages that were released or denied (for example
  released by an admin without a request). It is off by default.
- **Each selected message is saved as one password-protected ZIP** in `Incoming`, one copy per message. The whole message goes into
  one ZIP and its attachments stay inside the encrypted ZIP. Decide for all copies in Defender. The launcher checks the ZIP signature and that every entry is encrypted before it writes
  the file, and it never writes an `.eml` or any other file type.
- **Use the same download password in the Sandbox.** You type it once per batch in the dialog (it is not stored or shown again), then
  type it again in the Sandbox review window.
- **Window and limits.** The default window is 16 days (maximum 30). The list shows up to 1000 rows, and says so when it hits that
  limit.

**What it connects to.** The dialog connects **this PC** to Exchange Online but opens no message content. It reads the list and
exports the encrypted ZIPs. Release, deny and delete stay in Defender: the intake uses no cmdlet that changes anything.

**Sign-in.** It is the standard interactive Microsoft sign-in (a Windows account sign-in window, with MFA). There are no stored
credentials, no app registration and no secrets. The tool disconnects when the dialog closes. The Windows account itself stays signed in to Windows, so a second sign-in
in the same Windows session is usually faster.

**The module.** The intake needs `ExchangeOnlineManagement` **3.7.0 or later** in the engine QRA runs on. If missing or older, the dialog shows a button that opens a visible window in that engine and runs:

```powershell
Install-Module ExchangeOnlineManagement -MinimumVersion 3.7.0 -Scope CurrentUser
```

You answer the prompts in that window. It installs for your account only and needs no admin rights.

### Permissions

Per [Microsoft Learn](https://learn.microsoft.com/defender-office-365/quarantine-admin-manage-messages-files), previewing and
downloading quarantined messages in the Defender portal covers Global Reader, Security Reader and Security Operator. However,
portal rights and PowerShell cmdlets differ. **Recommended least-privilege setup: Security Reader**, which can list messages
(`Get-QuarantineMessage`), read headers (`Get-QuarantineMessageHeader`) and read accepted domains (`Get-AcceptedDomain`), paired
with downloading the message in the Defender portal and choosing **Add files** in QRA. Role groups that carry
`Export-QuarantineMessage` in PowerShell are **Security Administrator**, **Hygiene Management** and **Organization Management**;
they can also change settings, so nobody should receive a higher role just for QRA. Carrying the cmdlet does not prove access to
all users' messages: in one test, **Hygiene Management** on its own did not list them. The cause is not confirmed. **Security Operator** carries no quarantine
cmdlet in PowerShell (it can still preview and download in the Defender portal). **No release rights are needed.** Tested in one
tenant (without Defender for Office 365, PowerShell 7.6.11 and Windows PowerShell 5.1) on **2026-12-24**; verify permissions in
your own tenant, because roles and quarantine policies differ.

Manual check before you rely on it:

- [ ] Confirm with your least-privileged reviewer account which PowerShell cmdlets are available (list, headers, export).

The one-page description for an approver, with the full list of network calls, is in [docs/for-security-teams.md](docs/for-security-teams.md).

## Security design

- For an approver who has never seen this tool: [docs/for-security-teams.md](docs/for-security-teams.md) (what runs where, the complete list of network calls, permissions, retention and how to verify a release).
- Both Sandbox profiles disable **networking**. The default profile also disables clipboard and printer redirection, microphone and camera input, and vGPU. **Compatibility mode** leaves those settings and Protected Client at their Windows Sandbox defaults.
- The tool folder is mapped **read-only**. Only the `Reports` folder can be written to, and only if you allow it.
- **Nothing is executed, rendered or extracted to disk.** HTML is never rendered, attachments are never opened, and archives are
  read in memory.
- **Passwords go through stdin**, never on a command line.
- **ZIP-bomb limits** on size, depth and compression ratio, and a **10-minute timeout** on the analysis.
- **Nothing is uploaded anywhere.** The report tells you which hashes to look up on the host.
- The runtime scripts are plain-text PowerShell and Python. The analyzer uses the Python standard library.

**Honest limits.** This is **not an antivirus**. It reads metadata and structure; it cannot see zero-day exploits, text inside
images or QR codes, or links that turn malicious later. **"No strong indicators" is not a safe verdict**, and the tool never says
a message is safe: it tells you what to verify before you release.

## Command-line usage

The review window runs the analyzer for you. To run it by hand inside the Sandbox:

```powershell
& C:\Review\Tools\Python\python.exe -I -B -X utf8 C:\Review\app\inspect_eml.py `
    --input "C:\Review\Incoming\Quarantined Messages.zip" --password-stdin --json-out C:\Work\report.json
```

| Option | Meaning |
|---|---|
| `--input`, `-i` | The quarantine `.zip` or a raw `.eml` (required) |
| `--password-stdin` | Read the download password from the first line of stdin |
| `--secrets-stdin` | Read one JSON line `{"zip_password": "...", "attachment_passwords": ["..."]}` |
| `--json-out`, `--text-out` | Write the JSON report, the text report (default: stdout) |
| `--progress-file`, `--config` | Progress messages for the GUI; `organization.json` with your domains and executives |

Exit codes: `0` complete, `3` finished but incomplete (for example a wrong password), `2` the input could not be processed.
The same Python file also runs on Linux and macOS for testing. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Troubleshooting

- **Sandbox will not start:** untick *Protected Client*, then try *Compatibility mode* (weaker isolation).
- **Sandbox window looks blurry after moving to another monitor:** Windows Sandbox keeps the display scaling of the monitor it opened on and scales the image on monitors with a different scale; use it on the monitor where it opened or match both monitors' scaling.
- **Review window did not appear:** in the Sandbox, run `C:\Review\Start-Review.cmd`.
- **"Wrong password":** use the password typed in Defender's *Download message* dialog. Check Caps Lock, or download the message again.
- **PowerShell scripts blocked by policy:** ask IT security to allow the tool folder. Do not weaken policy globally.
- **The window is too big or text is cut off on a high-DPI screen:** please open an issue with the Windows scaling value and a screenshot
  (blur anything real).

## Roadmap

### Toward a triage kit

The review tool covers one step. The plan is a small kit for the whole life of a suspicious message, for tenants without Defender for Office 365:

| Version | Component | Status |
|---|---|---|
| v2.3 | **Release-request intake.** List pending release requests using read-only Exchange Online PowerShell and export password-protected messages to `Incoming`. | Released |
| v2.3.2 | Explain this attachment: plain-language, evidence-backed explanation per attachment (static, standard library only) | Released |
| v2.3.3 | Verify sender ownership against configured domains, distinguish authentication failures from credential evidence, and release only independently confirmed messages. | Released |
| v2.3.4 | Follow where a password form really sends: button `formaction`, `<base>` and form ownership, as a browser applies them. | Released |
| v2.3.5 | Block protection: require usable organization domains, protect their subdomains, and reject legacy `Delete` records as block sources. | Released |
| v2.4 | **Response pack.** The tool is read-only by design, and the existing **Copy block list** covers the blocking workflow. | Dropped |
| v2.5 | Review inbox: local header analysis, Analyze in Sandbox, Copy block list with TABL validation, Windows PowerShell 5.1 and PowerShell 7.6. | In progress |
| v2.6 | **Decisions dashboard.** Summarize monthly review volume, malicious messages, false positives and common message types from `decisions-log.csv`. | Planned |
| v2.7 | **Quarantine posture check.** Review quarantine policies for malware and high-confidence phishing, release-request alerts and reviewer roles. For general mail-protection settings, see [ORCA](https://github.com/cammurray/orca). | Planned |
| v2.8 | **Enterprise readiness.** Allow-list guidance in readiness checks, run the analyzer in any isolated VM with an HTML report, Intune deployment notes, code signing. | Planned |
| v3.0 | **Playbook and training lab.** Publish a one-page release-request procedure and synthetic practice cases. | Planned |

## Contributing

Pull requests are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) first, and never attach real quarantined mail to an
issue or a pull request. To report a vulnerability, see [SECURITY.md](SECURITY.md). Changes are listed in [CHANGELOG.md](CHANGELOG.md).

Provided as-is. Issues and pull requests are welcome; there is no guaranteed support.

## License

[MIT](LICENSE). Third-party notes are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Credits

Built by Mahmoud.

*Disclaimer: this project is not affiliated with or endorsed by Microsoft. Microsoft, Microsoft 365, Defender and Windows are
trademarks of Microsoft Corporation.*
