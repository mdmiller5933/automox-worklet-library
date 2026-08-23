// Deploy the READ-ONLY Local Administrators Audit worklet to Automox.
//
// Reads evaluation.ps1 / remediation.ps1 VERBATIM off disk so the PowerShell is never mangled by
// JSON escaping. Dry-run by default: prints the exact payload shape + a sha256 of each script and
// exits. Pass --commit to actually POST (production change - needs Avery's approval first).
//
// Run wrapped for credentials. The wrapper takes the command as bare $args - it declares only
// [switch]$Check, so a -Command flag is NOT bound and fails with "The term '-Command' is not
// recognized". (Corrected 2026-08-16; the previous form documented here never worked.)
//   pwsh -File ..\Invoke-WithKsmEnv.ps1 node deploy.mjs            # dry run
//   pwsh -File ..\Invoke-WithKsmEnv.ps1 node deploy.mjs --commit   # real create
//
// Phase 1 targets ONLY "Ring 0 - IT group" (25 devices) so one scheduled cycle exercises the
// evaluation exit codes before any fleet-wide expansion. Widen SERVER_GROUPS for phase 2.

import fs from 'node:fs';
import crypto from 'node:crypto';
import path from 'node:path';

const HERE = path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'));
const COMMIT = process.argv.includes('--commit');

const KEY = process.env.AUTOMOX_API_KEY;
const ORG = process.env.AUTOMOX_ORG_ID || '100001';
if (!KEY) { console.error('AUTOMOX_API_KEY not in env - run via Invoke-WithKsmEnv.ps1'); process.exit(1); }

const evaluation_code = fs.readFileSync(path.join(HERE, 'evaluation.ps1'), 'utf8');
const remediation_code = fs.readFileSync(path.join(HERE, 'remediation.ps1'), 'utf8');

// Refuse to ship anything that can change endpoint state. Cheap guard, catches a bad edit later.
// Strip PowerShell comments first: both scripts name the forbidden cmdlets in prose to document
// that they do NOT call them, and scanning raw text flags those descriptions as real calls.
// Known limit: a '#' inside a string literal truncates the rest of that line from the scan.
const stripComments = (s) => s.split(/\r?\n/).map(l => l.replace(/#.*$/, '')).join('\n');
const FORBIDDEN = /Remove-LocalGroupMember|Add-LocalGroupMember|Set-LocalUser|New-LocalUser|net\s+localgroup|Remove-Item|Set-ItemProperty|New-ItemProperty|Restart-Computer|Stop-Service|DeleteSubKey|SetValue/i;
for (const [n, c] of [['evaluation', evaluation_code], ['remediation', remediation_code]]) {
  const m = stripComments(c).match(FORBIDDEN);
  if (m) { console.error(`ABORT: ${n}.ps1 contains a state-changing call: ${m[0]}`); process.exit(1); }
}

const SERVER_GROUPS = [500000];           // Ring 0 - IT group (25 devices). Phase 2: all 6 groups.
const ALL_GROUPS = [388085, 500000, 394851, 500111, 500222, 525992]; // for reference, 413 devices

const body = {
  name: 'Contoso IT - Local Administrators Audit (READ-ONLY)',
  policy_type_name: 'custom',
  organization_id: Number(ORG),
  notes: [
    'READ-ONLY AUDIT. Makes no changes to any endpoint.',
    'Evaluation enumerates the local Administrators group and exits 1 when a member falls outside',
    'the approved set (AZ-PROD-EUC-Z_Users, the Global Administrator role SID, the Azure AD Joined',
    'Device Local Administrator role SID, and the built-in RID-500 account). The remediation slot',
    'is a REPORTER ONLY - it re-enumerates and prints one JSON line for policy_run_results, and',
    'contains no write/add/remove/set call. Non-compliant here means "has an unapproved local',
    'admin", not "something needs fixing automatically".',
    'Purpose: measure historical local-admin drift that the Intune policy PROD_Workstation Admins',
    'cannot see, because its action is Add/Update and it never evicts an existing member.',
    'Owner: Avery Operator / EUC.',
  ].join(' '),
  // Shape copied verbatim from working worklet 502220. The notify_*/reboot_* flags are NOT
  // optional: omitting them returns HTTP 500 "An unexpected error occurred". Every one is false,
  // which is what makes this silent - notify_user:false in particular means no end-user prompt.
  configuration: {
    os_family: 'Windows',
    auto_reboot: false,
    notify_user: false,
    evaluation_code,
    remediation_code,
    notify_reboot_user: false,
    missed_patch_window: false,
    device_filters_enabled: false,
    install_deferral_enabled: false,
    notify_deferred_reboot_user: false,
    reboot_do_not_disturb_honored: false,
    install_do_not_disturb_honored: false,
    pending_reboot_deferral_enabled: false,
    notify_deferred_reboot_user_auto_deferral_enabled: false,
  },
  // Bit 0 is UNUSED in the jarvis/months masks (verified against 502220: jarvis=62, months=8190).
  // The intuitive all-bits-set values (31 / 4095) are shifted by one and rejected with a 500.
  schedule_days: 62,           // bits 1-5 = Mon-Fri; laptops are online at midday
  schedule_jarvis_of_month: 62, // bits 1-5 = every week incl. a 5th
  schedule_months: 8190,       // bits 1-12 = all months
  schedule_time: '12:00',
  server_groups: SERVER_GROUPS,
};

const sha = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex').slice(0, 16);

console.log('--- payload ---');
console.log('name           :', body.name);
console.log('policy_type    :', body.policy_type_name);
console.log('os_family      :', body.configuration.os_family);
console.log('schedule       : weekdays', body.schedule_time, `(days=${body.schedule_days})`);
console.log('server_groups  :', JSON.stringify(SERVER_GROUPS), '(phase 1 = Ring 0 - IT group, 25 devices)');
console.log('phase 2 groups :', JSON.stringify(ALL_GROUPS), '(413 devices)');
console.log('evaluation.ps1 :', evaluation_code.length, 'bytes  sha256:' + sha(evaluation_code));
console.log('remediation.ps1:', remediation_code.length, 'bytes  sha256:' + sha(remediation_code));
console.log('state-change guard: PASS (no mutating cmdlet in either script)');

if (!COMMIT) {
  console.log('\nDRY RUN - nothing sent. Re-run with --commit to create the policy.');
  process.exit(0);
}

const r = await fetch(`https://console.automox.com/api/policies?o=${ORG}`, {
  method: 'POST',
  headers: { Authorization: `Bearer ${KEY}`, 'Content-Type': 'application/json' },
  body: JSON.stringify(body),
});
const txt = await r.text();
console.log('\nHTTP', r.status);
console.log(txt.slice(0, 1200));
if (!r.ok) process.exit(1);
try { console.log('\nCREATED policy id:', JSON.parse(txt).id); } catch { }
