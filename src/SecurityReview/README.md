# Quarantine Review Assistant v2.3.5

Offline review of emails held in **Microsoft Defender / EOP quarantine**, done inside a disposable,
network-less **Windows Sandbox**. It inventories the message, its attachments and anything nested in them
(ZIP → email → attached ZIP → files), with hashes and risk findings. Nothing is executed, rendered or
extracted to disk.

> This is **not** an antivirus. "No strong indicators" is never a safe verdict.

## Quick start

1. Extract the `SecurityReview` folder to a **local, non-synced** drive, e.g. `D:\SecurityReview`
   (not OneDrive or Desktop if that is synced).
2. Double-click **`Start-Here.cmd`**. The launcher checks this PC and fixes what it can:

   | Check | What happens if it fails |
   |---|---|
   | Windows edition | Home is not supported: use a Pro/Enterprise/Education PC |
   | CPU virtualization | Tells you to enable Intel VT-x / AMD-V in BIOS/UEFI |
   | Windows Sandbox feature | **Install** button: asks for admin approval (UAC), then **restarts the PC** |
   | Pending restart | **Restart now** button |
   | Analysis runtime | **Download** button: official Python embeddable package from python.org, SHA256-verified, no install |
   | Tool folder | Warns if the folder is cloud-synced or on a network share |
   | PowerShell engine | Uses PowerShell 7.6+ (MSI in Sandbox) or Windows PowerShell 5.1; warns on Store installs with a **How?** guide |

3. Follow the five steps in the rail on the left of the launcher. The current step opens by itself, a green check marks
   each finished step, and you can click any step to look back at it:
   1. **Prepare this PC.** The readiness checks above (the **Check again** button re-runs them). The PC, Python and
      Sandbox status chips at the top of the window summarise them.
   2. **Check it in Defender.** Click **Open Defender quarantine** and look at the reason, sender and preview there
      first. Do not release. Then click **I've checked it - next**.
   3. **Download the message.** In the portal choose **... More > Download message** with a password, and save the ZIP
      into `Incoming` without opening it. The step finishes by itself when the file appears.
      Optional: **Fetch release requests** lists the messages with a pending release request (read-only, through Exchange Online
      PowerShell) and saves the ones you select as password-protected ZIPs in `Incoming`. The manual portal download above still works.
      See `docs/for-security-teams.md` in the repository for what it connects to.
   4. **Analyze in the Sandbox.** Click **Launch Sandbox review**. The review window opens by itself inside the
      Sandbox. Follow the four steps in the left column: pick the file, type the download password, click **Continue**, then click **Analyze**. If you turned off saving reports to this PC,
      click **I've recorded my decision - next** when you are done.
   5. **Act in Defender and clean up.** Carry the decision out in Defender, close the Sandbox, then click
      **Delete Incoming...**. When everything is done, **Review the next message** starts over at step 2.

## The Decision tab: one clear answer per message

After **Analyze**, the review opens on **Decision**:

1. **Recommendation**, which is one of the following:

   | Recommendation | Meaning |
   |---|---|
   | **DELETE AND BLOCK** | Malicious or fraudulent |
   | **KEEP QUARANTINED, VERIFY FIRST** | Warning signs, not proven |
   | **RELEASE AFTER QUICK CHECKS** | Likely a false positive |
   | **BULK / MARKETING** | Not phishing; the user decides |
   | **ANALYSIS INCOMPLETE** | Keep quarantined and read the reason. Supply a missing password or review messages in a multi-message ZIP individually. |

   Each recommendation comes with a **confidence** level, the **type of message** (attachment malware, credential
   phishing, BEC/payment fraud, callback/phone scam, impersonation, bulk, ordinary) and a one-line **why**.
2. **Five questions** in traffic-light colours:
   * Is the sender who they claim to be?
   * Are the attachments dangerous?
   * Do the links lead somewhere dangerous?
   * Does it try to trick someone into acting?
   * What did Microsoft decide?

   The first four come from this tool's own checks. Microsoft's verdict is shown next to them, and the tool says
   plainly whether the two **agree**, **disagree** (a possible false positive) or whether the tool **found more**
   than Microsoft did.
3. **Confirm before releasing:** Yes/No checks that only a person can answer, such as "the recipient expected it" or
   "confirmed by phone using contact details you already had". The recommendation updates as you answer: all Yes
   means release; any No means delete. When only sender authentication
   failed, any No keeps the message quarantined instead.
4. **What to do in Defender:** numbered steps for the outcome, following Microsoft guidance:
   * False positives go through admin Submissions, which can add a temporary allow.
   * Do not allow-list senders in anti-spam policies, and do not add mail-flow rules that bypass filtering.
   * After a real attack, find other copies of the message and secure any account that was exposed.
5. **Block list:** sender, domain, URLs and file hashes, ready for the Tenant Allow/Block List. Shared services such as
   google.com, web.app and sharepoint.com are never proposed for blocking; only the exact site is listed. Your configured organization domains and
   their subdomains are never proposed, and no targets are offered if `organization.json` cannot be read. Targets are saved only with a
   **Delete and block** decision. When only sender authentication failed, the Sandbox window does not list the sender; recording that decision adds the sender to the saved block list.
6. **Record decision** (bottom of the left column, in view on every tab): saves the decision, your answers, a note and the full report, and adds a line to
   `Reports\decisions-log.csv` as an audit trail. **Copy block list** on the host requires a completed decision matching the SHA-256 of the single incoming package.
   The test inbox copies one tab and batch at a time, values only, after the same check.
   **Open decisions log** opens the CSV in Notepad. Older rows may contain spreadsheet formulas. Use the text view for logs carried over from earlier versions.

Confidence shows how strongly the offline evidence and Microsoft's verdict agree. No static review can be 100%;
the human checks close that gap.

### When only sender authentication fails

Keep the message quarantined until the sending system and this message are independently confirmed. For an internal domain, contact the service owner. For an external sender, use contact details you already have. Confirmation releases this message only. Ask the service owner to correct SPF or DKIM alignment.

### Organisation settings (recommended)

Launcher > *Organisation settings* > **Edit** opens `config\organization.json`. Fill in:

| Setting | Used for |
|---|---|
| `org_domains` | JSON array of accepted sending domains, including each alias and subdomain explicitly. For example, `["office.example", "mail.office.example"]`. An exact match establishes internal ownership. Blocking protects every configured domain and its subdomains. Missing, unreadable, malformed or empty settings, or only the shipped `example.com` placeholder, give no block targets. The placeholder means not configured and is not itself a protected domain. |
| `vip_display_names` | Executives, for impersonation detection |
| `m365_tenant_names` | Your tenants, to flag documents hosted in other organisations' Microsoft 365 |
| `trusted_partner_domains` | Context in the decision |

## The review window (inside the Sandbox)

The left column is a four-step guide. The current step is open; a finished step folds into one line with a summary
and a **Change** link; confirm the package before opening the later steps.

1. **Choose the package.** Highlight the downloaded file or use **Browse...** to locate it. **Refresh** checks Incoming for new files. Click **OK** to confirm the highlighted file and open the password step.
2. **Enter the download password.** The one you typed in Defender > Download message. Attachment passwords are
   optional. Click **Continue** (or press **Enter** in the box) to move on. The step summary only ever says *Password entered*; the password is never shown in the summary, logged or saved.
3. **Analyze.** Click **Analyze**. A stage tracker shows *Reading file*,
   *Opening package*, *Analysing message n of m* and *Building report* with a running seconds counter, and the
   results area shows a spinner with the current stage. **Cancel** stops the analysis at any time; the message
   stays quarantined.
4. **Decide.** Follow the **Decision** tab, record your decision in the panel below the steps, then carry it out in Defender on the host.

* **Status chips** confirm *Windows Sandbox / Offline / Host files read-only*. Analysis is disabled if any of
  these is wrong.
* **Decision** opens after analysis. Read the recommendation and reasons, inspect linked evidence, then record your choice. **All checks** expands the five review questions. Carry out the recorded choice in Defender on the host.
* **Summary** groups message identity, package coverage, attachment inventory and sender checks.
* **Findings** groups findings by severity with a count. Select a row for its location, evidence and ATT&CK mapping.
* **Attachments** opens a file explanation beside the tree. **Show evidence** expands an observation. **Technical details** contains informational observations and file identity, including SHA-256.
* **URLS** lists defanged destinations. Select a row to see its flags and sources.
* **Headers** groups authentication results, Microsoft checks and message headers. Select a row to read the full value.
* **Message body** shows the subject, sender, date and a plain-text preview with paragraph and quoted-reply breaks. **Save report** exports the full text and JSON.
* **Back to Decision** returns to the review and preserves your note. **Copy (Sandbox only)** copies the explanation. **Ctrl+S** saves the report.
* **Keyboard:** Ctrl+1 through Ctrl+7 switch tabs. F5 refreshes Incoming. Enter in the password box continues to the Analyze step. Tab moves through controls in reading order.
* **High-DPI screens:** both windows are DPI-aware (100 % to 175 % and above) and never open larger than the screen. The launcher and its release-request
  dialog follow the scale of the screen they are on, also when dragged to another screen.
* **Save report** writes `.txt` and `.json` files. By default they also go to the host `Reports` folder, so you
  can look up hashes on the host. Untick that option in the launcher to keep reports inside the Sandbox only.

## What it checks

* **Package:** Defender ZipCrypto and AES-256 ZIPs are decrypted in memory; no 7-Zip needed. A wrong password
  is reported as a wrong password and not mixed up with other errors. The email is found by its content, so the
  ZIP entry does not need an `.eml` name.
* **Sender:** DMARC/SPF/compauth failures, Microsoft verdict (phish/malware/impersonation), Reply-To going to
  another domain, a display name that contains a different email address, brand or role impersonation, and
  look-alike domains of the recipient's domain.
* **Nested attachments within inspection limits:**
  * Archives: password-protected archives are unlocked with passwords written in the email body or ones you
    enter. RAR/7z/ISO/VHD/IMG are flagged.
  * Risky file types: executables, scripts, LNK, OneNote, CHM.
  * Disguised files: double extensions, right-to-left-override names, and content that doesn't match the
    extension.
  * HTML and SVG: HTML smuggling, password forms, redirects, obfuscated script.
  * PDF: auto-run JavaScript, /Launch, embedded files, link lures.
  * Office: VBA macros, remote template injection, DDE, embedded OLE, Equation Editor exploits.
  * Also: RTF objects, attached emails and .msg files.
* **Messages without attachments:**
  * Business email compromise: payment or bank-detail changes (IBANs are checksum-validated), gift cards,
    secrecy, "are you available?" openers, executive names on external or free-webmail senders, Reply-To going to
    free webmail.
  * Callback scams (call this number about a charge).
  * Credential and document-share lures: a brand is mentioned, but no link goes to that brand.
  * Look-alike characters (Cyrillic or Greek letters mixed into Latin text).
  * Trusted-site redirects (google.com/url, bing, LinkedIn) that hide the real destination.
  * Documents hosted in another organisation's Microsoft 365, image-only messages and QR lures.
* **Microsoft verdict decoded** from the official Microsoft documentation: CAT, SFV, SFTY (9.19, 9.20 and 9.25
  first contact), the meaning of every compauth reason code, BCL, and filter bypasses (allow lists, mail-flow rules).
* **DMARC alignment** ([RFC 9989](https://www.rfc-editor.org/rfc/rfc9989)) for SPF and DKIM, ARC, and bulk-sender requirements: SPF, DKIM, DMARC, and RFC 8058
  one-click unsubscribe, as required by Gmail/Yahoo since 2024 and Outlook.com since May 2025.
* **MITRE ATT&CK** technique IDs on findings (T1566.001/.002/.004, T1598.003, T1657, T1027.006 and others).
* **Links:** link text that shows one domain but points to another, IP or punycode hosts, shorteners,
  commonly abused free hosting, links that carry the recipient's own email address, file downloads,
  `javascript:`/`data:`/`file:` links.

## Safety design

* Both profiles disable networking and map the tool folder **read-only**. The default profile also disables clipboard and printer redirection, microphone and camera input, and vGPU. Compatibility mode leaves these settings and Protected Client at their Windows Sandbox defaults. The optional `Reports` mapping gives the Sandbox write access to that folder.
* Size, depth and decompression-ratio limits protect against ZIP bombs. Analysis is stopped after 10 minutes.
* Passwords reach the analyzer through stdin, never through command-line arguments.
* Everything is plain-text PowerShell and one standard-library Python file, so it can be audited.

## Command line (inside the Sandbox)

Run it the same way the review window does. Exit codes: `0` finished, `3` finished but incomplete (for example a wrong
password), `2` the input could not be processed.

```powershell
& C:\Review\Tools\Python\python.exe -I -B -X utf8 C:\Review\app\inspect_eml.py `
    --input "C:\Review\Incoming\Quarantined Messages.zip" --password-stdin
```

Options: `--json-out <file>`, `--text-out <file>`, `--secrets-stdin` (one JSON line:
`{"zip_password": "...", "attachment_passwords": ["..."]}`).

## Troubleshooting

* **Sandbox will not start:** untick *Protected Client*, then try *Compatibility mode*.
* **Sandbox window looks blurry after moving to another monitor:** Windows Sandbox keeps the display scaling of the monitor it opened on and scales the image on monitors with a different scale; use it on the monitor where it opened or match both monitors' scaling.
* **Review window did not appear:** in the Sandbox, run `C:\Review\Start-Review.cmd`.
* **"Wrong password":** the password is the one typed in Defender's *Download message* dialog. Check Caps Lock,
  or download the message again with a new password.
* **PowerShell scripts blocked by policy:** ask IT security to allow this folder. Do not weaken policy globally.

## Files

| Path | Purpose |
|---|---|
| `Start-Here.cmd` | Host launcher (readiness, install, download, launch, clean up) |
| `Start-Review.cmd` | Fallback that opens the review window inside the Sandbox |
| `app\Launcher.ps1` | Host GUI |
| `app\Enable-Sandbox.ps1` | Elevated helper, only used for the Install button |
| `app\QraUi.ps1` | Shared UI kit for both windows (scaling, colours, fonts, painted controls) |
| `app\PowerShellEngine.ps1` | Shared PowerShell 7.6+ / 5.1 engine selection and relaunch guard |
| `app\InboxState.ps1` | Pure inbox state model, `State\inbox.json` persistence, linking of added files to requests, and word-budget logic |
| `app\QuarantineReview.ps1` | Review GUI (Sandbox) |
| `app\inspect_eml.py` | Offline analyzer (standard library only) |
| `app\attachment_explain.py` | Static attachment evidence and explanation formatting (standard library only) |
| `app\header_analysis.py` | Header, authentication and sender ownership rules (standard library only) |
| `app\HeaderAnalysis.ps1` | The same header rules for the host, used by the inbox header check |
| `app\BlockList.ps1` | Verifies a decision and prepares block values for the host |
| `app\InboxBlockView.ps1` | The block list screen of the test inbox |
| `app\InboxHeaderView.ps1` | The Header check screen of the test inbox |
| `app\InboxBar.ps1` | The test inbox bar for progress, warnings, results and the open Sandbox |
| `app\InboxDownload.ps1` | Download from the test inbox: password screen and download |
| `Incoming\` | Put Defender downloads here; nothing else |
| `config\organization.json` | Your domains, executives, tenants, partners (created by the launcher) |
| `Reports\`, `Profiles\`, `Tools\Python\` | Created by the launcher |
