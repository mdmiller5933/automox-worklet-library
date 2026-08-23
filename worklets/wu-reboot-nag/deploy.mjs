// Deploy the Contoso WU Reboot Nag worklet to Automox.
//
// Port of Intune remediation TEST_Windows_Update_Notification
// (2a318178-60c9-6990-1747-761823800c61). Reads evaluation.ps1 / remediation.ps1
// VERBATIM off disk so the PowerShell is never mangled by JSON escaping.
//
// Dry-run by default. Run wrapped for credentials:
//   pwsh -File ..\..\scripts\Invoke-WithKsmEnv.ps1 node deploy.mjs
//   pwsh -File ..\..\scripts\Invoke-WithKsmEnv.ps1 node deploy.mjs --commit
// (the wrapper takes the command as bare $args - a -Command flag is NOT bound)
//
// --groups=<csv>  server groups to target. Default is NONE (inert), so the policy
//                 can be validated with a per-device remediateServer push before
//                 any group is exposed. Ring 1 - Early Access = 500111 (88 devices).

import fs from 'node:fs';
import crypto from 'node:crypto';
import path from 'node:path';

const HERE = path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'));
const COMMIT = process.argv.includes('--commit');
const groupArg = process.argv.find(a => a.startsWith('--groups='));
const SERVER_GROUPS = groupArg
  ? groupArg.split('=')[1].split(',').filter(Boolean).map(Number)
  : [];

const KEY = process.env.AUTOMOX_API_KEY;
const ORG = process.env.AUTOMOX_ORG_ID || '100001';
if (!KEY) { console.error('AUTOMOX_API_KEY not in env - run via Invoke-WithKsmEnv.ps1'); process.exit(1); }

const evaluation_code = fs.readFileSync(path.join(HERE, 'evaluation.ps1'), 'utf8');
const remediation_code = fs.readFileSync(path.join(HERE, 'remediation.ps1'), 'utf8');

// Guard the promise this worklet actually makes. It DOES write files and register a
// scheduled task, so a blanket "no writes" scan is wrong here. What it must never do:
// reboot the machine, or touch any Windows Update policy surface (the Intune original
// is explicitly READ-ONLY against those, and that must survive the port).
// Comments are stripped first - both scripts describe these surfaces in prose.
const stripComments = (s) => s.split(/\r?\n/).map(l => l.replace(/#.*$/, '')).join('\n');
const FORBIDDEN = [
  [/Restart-Computer|Stop-Computer|shutdown(\.exe)?\s|Restart-Service/i, 'reboot/restart call'],
  [/usoclient|UsoClient/i, 'Windows Update orchestrator invocation'],
  [/SetValue\s*\(|Set-ItemProperty\s+.*(WindowsUpdate|PolicyManager)/i, 'write to a Windows Update policy key'],
  [/Policies\\Microsoft\\Windows\\WindowsUpdate/i, 'reference to the WU GP policy hive'],
];
for (const [n, c] of [['evaluation', evaluation_code], ['remediation', remediation_code]]) {
  const stripped = stripComments(c);
  for (const [rx, what] of FORBIDDEN) {
    const m = stripped.match(rx);
    if (m) { console.error(`ABORT: ${n}.ps1 contains a ${what}: ${m[0]}`); process.exit(1); }
  }
}

// The remediation must carry the payload; a stale template would deploy a literal placeholder.
if (remediation_code.includes('@@PAYLOAD_B64@@')) {
  console.error('ABORT: remediation.ps1 still contains the placeholder - run build-remediation.ps1'); process.exit(1);
}

const body = {
  name: 'Contoso IT - Windows Update Restart Reminder',
  policy_type_name: 'custom',
  organization_id: Number(ORG),
  notes: [
    'Port of Intune remediation TEST_Windows_Update_Notification (2a318178-60c9-6990-1747-761823800c61).',
    'Installs and maintains the scheduled task \\Contoso\\WU Reboot Nag, which runs HOURLY in the',
    'logged-on user session and shows a toast when Windows Update has a pending restart, at most',
    'once every 4 hours, standing down once Windows own final warning takes over.',
    'The task exists because the Intune original ran as the logged-on user; an Automox worklet runs',
    'as SYSTEM in session 0 where HKCU is the SYSTEM profile and a WinRT toast reaches nobody, and',
    'the Automox scan cadence (240 min) is too coarse to drive a 4-hour nag.',
    'READ-ONLY against all Windows Update policy surfaces. Never reboots.',
    'ONE DELIBERATE FIX vs the Intune original: the deadline estimate no longer anchors on the',
    'NEWEST Windows Update install event. That let any Microsoft Store app update slide the',
    'advertised restart time forward a full grantham period - observed live 2026-08-13/14, one pending',
    'reboot advertised four different deadlines while Windows actually restarted at Fri 5:06 PM.',
    'It now anchors on CurrentRebootRecognitionTime, falling back to the OLDEST qualifying install',
    'since boot with Store-app events filtered out. All other behaviour is unchanged.',
    'Owner: Avery Operator / EUC.',
  ].join(' '),
  // Shape copied from working worklet 502220. The notify_*/reboot_* flags are NOT optional:
  // omitting them returns HTTP 500. All false = silent; notify_user:false suppresses the
  // Automox end-user prompt (the toast this worklet installs is the only user-facing output).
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
  // Bit 0 is UNUSED in the jarvis/months masks: every week = 62, all months = 8190.
  schedule_days: 62,           // bits 1-5 = Mon-Fri
  schedule_jarvis_of_month: 62,
  schedule_months: 8190,
  schedule_time: '12:00',
  server_groups: SERVER_GROUPS,
};

const sha = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex').slice(0, 16);

console.log('--- payload ---');
console.log('name           :', body.name);
console.log('schedule       : weekdays', body.schedule_time, `(days=${body.schedule_days})`);
console.log('server_groups  :', JSON.stringify(SERVER_GROUPS), SERVER_GROUPS.length ? '' : '(INERT - targets nothing)');
console.log('evaluation.ps1 :', evaluation_code.length, 'bytes  sha256:' + sha(evaluation_code));
console.log('remediation.ps1:', remediation_code.length, 'bytes  sha256:' + sha(remediation_code));
console.log('guard          : PASS (no reboot, no WU policy write)');

if (!COMMIT) {
  console.log('\nDRY RUN - nothing sent. Re-run with --commit.');
  process.exit(0);
}

const r = await fetch(`https://console.automox.com/api/policies?o=${ORG}`, {
  method: 'POST',
  headers: { Authorization: `Bearer ${KEY}`, 'Content-Type': 'application/json' },
  body: JSON.stringify(body),
});
const txt = await r.text();
console.log('\nHTTP', r.status, txt.slice(0, 600));
if (!r.ok) process.exit(1);

// POST returns 201 with an EMPTY body - locate the new policy by name.
const list = await fetch(`https://console.automox.com/api/policies?o=${ORG}&limit=500`, {
  headers: { Authorization: `Bearer ${KEY}` },
});
const all = await list.json();
const mine = (Array.isArray(all) ? all : all.data || []).filter(p => p.name === body.name);
for (const p of mine) {
  console.log('\nCREATED policy id:', p.id, '| uuid:', p.uuid, '| groups:', JSON.stringify(p.server_groups));
  // Automox strips the trailing newline when storing script bodies - allow exactly that.
  const cmp = (stored, disk) => stored === disk || stored === disk.replace(/\r?\n$/, '');
  console.log('  evaluation stored intact :', cmp(p.configuration?.evaluation_code ?? '', evaluation_code));
  console.log('  remediation stored intact:', cmp(p.configuration?.remediation_code ?? '', remediation_code));
}
if (!mine.length) console.log('\nWARNING: could not locate the created policy by name.');
