# v2.4 demo-tenant gate

Status: **NOT RUN — PR must remain draft.** Only the owner's demo tenant is permitted. No customer tenant. QRA itself never creates or removes tenant entries.

## Dec 8 cut decision

- [ ] Review the automated copy lookup's tests, permissions and demo results on December 8.
- [ ] If lookup is not ready, cut it and hide Find other copies. Keep manual search guidance, checklist/notices and generated block outputs for December 12.
- [ ] Record the decision and reason here. Current build includes lookup; no cut has been taken.

## Reviewer procedure

1. Record the demo tenant/account, engine/module versions, effective read-only roles and separately assigned TABL writer role in a host-only test log. Never commit tenant identifiers.
2. Configure a demo organization domain on the host and review a synthetic single-message package with Delete and block. Use `qra-demo@sender.example`, `login.sender.example/qra-demo` and a SHA256 of synthetic bytes. Include one protected organization URL and one exact shared-host URL in the fixture; verify protected omission and narrow host/path retention. Add one URL with a port and confirm it is listed as excluded on the Response tab, in the manifest and in the portal steps.
3. Open Response pack, leave domain choices unchecked, and save. Inspect the script, manifest and portal steps for identical values, short notes, 30 days and outbound warnings.
4. Run Preview yourself. Confirm no tenant calls or result journal and exactly the reviewed entries.
5. In a separate reviewer-owned Exchange Online session, run Create. Record the tenant/account preflight, created IDs, accepted note length and stored URL spelling/path escaping. **If a reserved .example value is rejected, stop and ask the owner for a demo-owned substitute. Do not choose a real domain yourself.**
6. Rerun Create and confirm Existing statuses, no new entries, and unchanged expiry/notes. Check host-insensitive/path-literal comparison against actual returned data. Record raw field names for Value and Identity/Id locally.
7. Remove only the newly Created IDs using the documented removal procedure. Leave every Existing row alone. Keep the results journals.
8. Follow the saved portal steps by hand for at least one of those now-removed values. Confirm the same list type, exact value, action, expiry choice and notes as the generated script. Remove that manually created row afterwards and record cleanup.
9. With read-only roles, test related-message lookup: quarantine and delivered rows, module rejection, recipient counts, cancel, bounded partial results, a subject search (trace accepts `-SubjectFilterType StartsWith`) and a window over 30 days (quarantine is clamped and the status says so). Verify no recipient addresses are saved in response files. Check effective access to Get-MessageTraceV2 with the Message Tracking role; do not broaden roles silently.
10. Change a copy of the decision record and confirm the saved script is marked stale. Confirm progress remains separate from decisions-log.csv and the original decision. Exercise all five notices and the legacy Delete checklist.
11. Capture synthetic screenshots at 96 and 144 DPI. Record pass/fail and service observations below; keep screenshots free of tenant/account/customer data.
12. Only after all required checks pass may the owner approve changing the PR out of draft. No merge, tag or release is authorized by this checklist.

## Evidence to fill after the run

- Date / reviewer:
- Engine / module versions:
- Effective roles validated:
- Created entry response fields and URL normalization:
- Notes length/value accepted:
- Script/portal equality:
- Existing-entry skip and created-ID-only cleanup:
- Read-only lookup / cancellation / caps:
- Reserved-value rejection and owner-approved substitute, if any:
- Cleanup verified:
- Pass/fail and remaining issues:

Learn: [TABL](https://learn.microsoft.com/en-us/defender-office-365/tenant-allow-block-list-about), [message trace](https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/get-messagetracev2), [manual delivered-message removal](https://learn.microsoft.com/en-us/purview/edisc-search-mailbox-data).
