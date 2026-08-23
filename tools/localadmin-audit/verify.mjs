// Verify the deployed audit policy: locate by name, confirm scope/schedule/silence flags, and
// prove the stored PowerShell is byte-identical to the reviewed files on disk.
import fs from 'node:fs';
import crypto from 'node:crypto';
import path from 'node:path';
const HERE = path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'));
const KEY = process.env.AUTOMOX_API_KEY, ORG = process.env.AUTOMOX_ORG_ID || '100001';
const H = { Authorization: `Bearer ${KEY}` };
const sha = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex').slice(0, 16);

const list = await (await fetch(`https://console.automox.com/api/policies?o=${ORG}&limit=500`, { headers: H })).json();
const hits = (Array.isArray(list) ? list : list.data || []).filter(p => /Local Administrators Audit/i.test(p.name));
console.log('matching policies:', hits.length);
for (const h of hits) console.log(`  id=${h.id} name="${h.name}" status=${h.status} servers=${h.server_count}`);
if (hits.length !== 1) { console.log('expected exactly 1 - inspect before proceeding'); process.exit(1); }

const p = await (await fetch(`https://console.automox.com/api/policies/${hits[0].id}?o=${ORG}`, { headers: H })).json();
const c = p.configuration;
const localEval = fs.readFileSync(path.join(HERE, 'evaluation.ps1'), 'utf8');
const localRem = fs.readFileSync(path.join(HERE, 'remediation.ps1'), 'utf8');

console.log('\n--- stored policy ---');
console.log('id                :', p.id);
console.log('type              :', p.policy_type_name);
console.log('status            :', p.status);
console.log('server_groups     :', JSON.stringify(p.server_groups), '-> server_count =', p.server_count);
console.log('schedule          :', `days=${p.schedule_days} jarvis=${p.schedule_jarvis_of_month} months=${p.schedule_months} time=${p.schedule_time}`);
console.log('next_remediation  :', p.next_remediation);
console.log('\n--- silence flags (all must be false) ---');
for (const k of ['notify_user', 'auto_reboot', 'notify_reboot_user', 'notify_deferred_reboot_user',
  'install_deferral_enabled', 'pending_reboot_deferral_enabled']) {
  console.log(`  ${k.padEnd(32)} ${c[k]}`);
}
console.log('\n--- stored code integrity ---');
// Automox strips the trailing newline on store, so an exact compare is off by one byte and looks
// like truncation. Classify the difference instead of just flagging it.
function cmp(label, stored, local) {
  let verdict;
  if (stored === local) verdict = 'IDENTICAL';
  else if (stored === local.replace(/\r?\n$/, '')) verdict = 'IDENTICAL apart from stripped trailing newline (benign)';
  else verdict = `REAL MISMATCH - stored is not a trailing-newline trim of local (delta ${local.length - stored.length}B)`;
  console.log(`${label.padEnd(11)} stored ${stored.length}B sha:${sha(stored)} | local ${local.length}B sha:${sha(local)}`);
  console.log(`${''.padEnd(11)} => ${verdict}`);
}
cmp('evaluation', c.evaluation_code, localEval);
cmp('remediation', c.remediation_code, localRem);
