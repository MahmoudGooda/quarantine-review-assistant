# v2.4 demo-tenant gate

Status: **NOT RUN — PR must remain draft.** Only the owner's demo tenant is permitted. No customer tenant. QRA itself never creates, changes or removes tenant entries. No writer account is needed for QRA: block entries in part (a) are added by hand in the Defender portal with the reviewer's own portal access.

## Setup

1. Generate the synthetic package: `python tests/make_samples.py`. It writes `tests/.samples/v24_demo_block.zip`; the password is the generator's `OUTER_PASSWORD`.
2. In `config\organization.json` set `"org_domains": ["recipient.example"]`.
3. Copy the ZIP into `Incoming\`, review it in the Sandbox with report export on, and record **Delete and block**.
4. Open the response pack: launcher step 5 (**Act in Defender and clean up**) > **Response pack**. Keep the package in `Incoming\` while you use it; the launcher verifies the decision against it.

Expected targets: sender `qra-demo@sender.example`; URLs `login.sender.example/qra-demo` and `qra-demo-synthetic.web.app/qra-demo`; one file hash for `qra-demo.js`; the port URL listed as excluded; nothing for the organization-domain link. `web.app` is a real shared-hosting suffix with a made-up site name. **If the portal rejects a reserved `.example` value, stop and ask the owner for a demo-owned substitute. Do not choose a real domain yourself.**

## (a) Portal steps by hand

1. Leave the domain choices unchecked and select **Save portal steps**.
2. Confirm the excluded port URL is shown with its reason on the Response tab, in `manifest.json` and in `portal-steps.txt`.
3. Follow the portal steps for one **Sender**, one **Url** and one **FileHash** value, copying the value and note with their Copy buttons. If a value is already listed, leave that row as it is and use another demo value.
4. For each form confirm it accepts the value, the note and the 30-day expiry as written. Record the accepted note length and how the portal displays the URL.
5. Remove only the rows you created, and verify they are gone.

## (b) Read-only lookup

1. With read roles only, run **Find other copies**: quarantine and delivered rows, module rejection, recipient counts, cancel and bounded partial results.
2. Run a subject search (trace accepts `-SubjectFilterType StartsWith`) and a window over 30 days (quarantine is clamped and the status says so).
3. Check effective access to message trace with the Message Tracking role; do not broaden roles silently.
4. Verify no recipient addresses are saved in response files.

### December 8 cut decision

- [ ] Review the lookup's tests, permissions and demo results on December 8.
- [ ] If lookup is not ready, cut it and hide Find other copies. Keep manual search guidance, checklist, notices and portal steps for December 12.
- [ ] Record the decision and reason here. The current build includes lookup; no cut has been taken.

## (c) Offline checks

1. Change a copy of the decision record and confirm the saved portal steps are marked stale.
2. Confirm progress stays separate from `decisions-log.csv` and the original decision.
3. Exercise all five notices and the legacy `Delete` checklist (no block step).
4. Capture synthetic screenshots at 96 and 144 DPI, free of tenant, account and customer data.

Only after all required checks pass may the owner approve changing the PR out of draft. No merge, tag or release is authorized by this checklist. Never commit tenant identifiers.

## Evidence to fill after the run

- Date / reviewer:
- Engine / module versions:
- Read roles validated:
- Value, note and expiry accepted per form (Sender / Url / FileHash):
- Excluded URL shown with its reason:
- Rows removed:
- Read-only lookup / cancellation / caps:
- Offline checks:
- Reserved-value rejection and owner-approved substitute, if any:
- Pass/fail and remaining issues:

Learn: [Tenant Allow/Block List](https://learn.microsoft.com/en-us/defender-office-365/tenant-allow-block-list-about), [message trace](https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/get-messagetracev2), [manual delivered-message removal](https://learn.microsoft.com/en-us/purview/edisc-search-mailbox-data).
