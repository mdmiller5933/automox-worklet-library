// Read an existing custom worklet to copy its exact payload shape (skill: model a new worklet
// on a working one). Prints structure only - script bodies are truncated.
const KEY = process.env.AUTOMOX_API_KEY, ORG = process.env.AUTOMOX_ORG_ID || '100001';
const id = process.argv[2] || '502220';
const r = await fetch(`https://console.automox.com/api/policies/${id}?o=${ORG}`, {
  headers: { Authorization: `Bearer ${KEY}` },
});
console.log('HTTP', r.status);
const j = await r.json();
const redact = (o) => JSON.parse(JSON.stringify(o, (k, v) =>
  (typeof v === 'string' && v.length > 160) ? `<<${v.length} bytes>>` : v));
console.log(JSON.stringify(redact(j), null, 1));
