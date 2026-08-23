# Restore WU Setting v2 — fix package

Upgrade plan for Automox policy **501110 "Restore WU Setting"**, based on the 2026-08-20
investigation (see memory note `autopatch-neutered-by-noautoupdate`). Root cause recap: the
Automox group setting "Windows and macOS Patch Management = Disable OS automatic updates" had the
agent writing `NoAutoUpdate=1` + `AUOptions=2` (event `system.group.action -c=off`; 412-device
wave 5/27–28, enforcement off since ~early June). The v1 worklet's removals were correct, but it
was unscheduled, always exited 0, and its one fleet blast raced the -c=off wave and silently lost
on part of the fleet.

## What v2 changes (remediation.ps1 in this folder; evaluation is UNCHANGED)

| v1 failure (observed) | v2 fix |
| --- | --- |
| Always `exit 0` — failed removals looked like success | `Add-Failure` tracking; any failed registry/service op → `exit 1` |
| Re-tattooed 18 s after cleanup with no signal (Anton's box, 5/27) | Tripwire: after any removal, wait 30 s, re-read AU key; values back → loud message + `exit 1` |
| No write-time evidence in run output | Logs AU key LastWriteTime (RegQueryInfoKey) before and after |
| Cleaned boxes stayed scan-frozen until USO got around to it | Optional `UsoClient StartScan` after a verified cleanup (`$TriggerScanAfterFix`, default on). Scan only — installs/reboots stay governed by the Intune ring |
| Never ran (unscheduled; 4 device-runs total June–Aug) | Deploy step gives the policy a weekdays 12:00 schedule (`missed_patch_window` already true, catches offline stragglers) |

Detection/removal surface is byte-identical to v1 (64-bit registry view throughout — the worklet
host is 32-bit).

## Deployment (production writes — each step needs explicit approval)

0. **Console prereq (2 min, no API):** verify all 6 server groups' *OS Patch Management*
   dropdowns show **Keep Device's Setting** (Default "(unnamed)" 388085, Ring 0 500000,
   Test_Pilot 394851, Ring 1 500111, Ring 2 500222, Intune-Pilot 525992). The API does not expose
   this field. If any group still says "Disable OS automatic updates," STOP — the tripwire will
   fail fleet-wide until it is flipped.
1. **Export current policy:** `GET /api/policies/501110?o=100001` → save JSON (rollback copy).
2. **Update:** fetch-modify-PUT with `remediation_code` = this folder's `remediation.ps1`.
   Known traps (verified in this org):
   - The name-uniqueness check includes the policy itself — the PUT **must change `name`**
     (use `Restore WU Setting v2`).
   - Send the full body (`name, policy_type_name, organization_id, schedule_*, notes,
     server_groups, configuration` with the complete notify/reboot flag set).
   - Automox strips one trailing newline from stored scripts — expect a 1-byte diff on verify.
   - Update `notes` with date + change ticket ID.
3. **Pilot (before scheduling):** `execute_policy_now(501110, remediateServer, device_id)` on:
   - 7062124 WKS-SN0064 (Anton — known tattooed): expect `Legacy NoAutoUpdate removed`,
     tripwire PASS, scan requested, exit 0. Next day: WU "Last checked" is current.
   - One clean box: expect `Changes: 0`-equivalent output, exit 0, no scan.
   - Remember `remediateServer` skips evaluation — the eval only gets exercised on a scheduled
     run, so budget one scheduled cycle before calling it done.
4. **Schedule:** weekdays 12:00 (`schedule_days=62`, `schedule_time="12:00"`) — org-standard slot
   when laptops are online. First cycle doubles as the fleet census: `policy_compliance_stats`
   noncompliant count = devices still tattooed. (Today that stat reads "129 compliant /
   0 noncompliant / 275 pending" — meaningless, since nothing has evaluated since May.)
5. **Watch week 1:** `policy_compliance_stats` trend → 100 % with real evaluations;
   `policy_run_results` for any exit-1 (either a real failure or the tripwire naming a box where
   something still enforces).

## Rollback

PUT the step-1 JSON back (change `name` again — e.g. `Restore WU Setting v1r`); clear the
schedule (`schedule_days=0`). No endpoint state to undo: the worklet only removes blocker values,
never sets them.

## Companion changes (separate approvals)

- **Intune Settings Catalog: `MDMWinsOverGP = 1`** (Control Policy Conflict CSP) on all Windows
  devices — makes the ring win even if a legacy GP value ever reappears. This is the durable
  backstop; the worklet is the cleanup.
- **Retire policy 501221 "Reset Windows Update Settings"** (zero lifetime executions, redundant):
  set `server_groups: []`, all schedule fields 0, rename `zz-RETIRED Reset Windows Update
  Settings` (status is read-only via API — inert-ing it is the retirement).
- **CU ownership decision:** once WU wakes up on ~400 boxes, both Autopatch rings and any Automox
  Windows-CU campaign policy (e.g. 502553-style) would patch. Recommendation: Autopatch ring owns
  Windows CUs; Automox owns third-party, definitions, and worklets; keep Automox CU campaigns as
  break-glass only.
- **CAB:** fleet-wide change → normal change ticket per IT-CHG-STD-001 (attach this folder's
  script + pilot evidence).

## Ambient guardrail

The enforcement fingerprint is queryable: Automox events `system.group.action` with data
`-c=off`. Zero events since 6/2 = enforcement off. Any new event of that name = someone flipped a
group dropdown back; re-check step 0 before trusting the worklet's compliance numbers.
