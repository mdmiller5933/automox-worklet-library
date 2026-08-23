#!/usr/bin/env node
// READ-ONLY census: which online Windows endpoints still carry the legacy GP values
// HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU : NoAutoUpdate / AUOptions
// (the Automox "Disable OS automatic updates" tattoo — see memory note
// autopatch-neutered-by-noautoupdate and worklets/restore-wu-setting/README.md).
// Sends an inline reg-read to every currently-connected Windows Access session and
// aggregates. Nothing is written or changed on the endpoints.
import fs from "node:fs";
import path from "node:path";
import os from "node:os";

const POLL_INTERVAL_MS = 8000;
const POLL_BUDGET_MS = 6 * 60 * 1000;
const SEND_CHUNK = 25;

function cfg() {
  const e = process.env;
  const missing = ["SCREENCONNECT_BASE_URI", "SCREENCONNECT_EXTENSION_ID", "SCREENCONNECT_RESTFUL_AUTHENTICATION_SECRET"]
    .filter((k) => !e[k]);
  if (missing.length) throw new Error(`Missing: ${missing.join(", ")}`);
  return {
    baseUri: e.SCREENCONNECT_BASE_URI.replace(/\/$/, ""),
    extensionId: e.SCREENCONNECT_EXTENSION_ID,
    secret: e.SCREENCONNECT_RESTFUL_AUTHENTICATION_SECRET,
  };
}

async function rest(c, method, args) {
  const r = await fetch(`${c.baseUri}/App_Extensions/${c.extensionId}/Service.ashx/${method}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json", CTRLAuthHeader: c.secret, Origin: c.baseUri },
    body: JSON.stringify(args),
  });
  const t = await r.text();
  if (!r.ok) throw new Error(`${method} ${r.status}: ${t.slice(0, 300)}`);
  return t ? JSON.parse(t) : null;
}

const norm = (v) => String(v || "").trim().toUpperCase();
const online = (s) => (s.ActiveConnections || []).length > 0;

// Marker is emitted by CONCATENATION on the endpoint so the contiguous marker string
// never appears in the command text; the shared report LIKE filter and the BEGIN/END
// extraction therefore only ever match real command OUTPUT, not the queued command.
function buildPayload(runId, idx) {
  return `#!ps
#timeout=60000
#maxlength=4000
$m = 'WUAU' + '${runId}N${idx}'
$o = [ordered]@{ cn = $env:COMPUTERNAME; ex = $false; na = $null; ao = $null; err = $null }
try {
  $k = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine','Registry64').OpenSubKey('SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU')
  if ($k) { $o.ex = $true; $o.na = $k.GetValue('NoAutoUpdate'); $o.ao = $k.GetValue('AUOptions'); $k.Close() }
} catch { $o.err = $_.Exception.Message }
Write-Output ('BEGIN ' + $m)
$o | ConvertTo-Json -Compress
Write-Output ('END ' + $m)
`;
}

function loadOwnerJoin() {
  const p = path.join(os.tmpdir(), "codex-endpoint-cache", "endpoint-inventory-join.json");
  try {
    const j = JSON.parse(fs.readFileSync(p, "utf8"));
    const map = new Map();
    for (const ep of j.endpoints || []) {
      const users = [...(ep.screenconnect_logged_on_users || []), ...(ep.automox_last_logged_in_users || [])]
        .map((u) => String(u).replace(/^.*[\\\/]/, "").trim()).filter((u) => u && !/^(SYSTEM|defaultuser\d*)$/i.test(u));
      if (users.length) map.set(norm(ep.host_key || ep.host_name), users[0]);
    }
    console.log(`ownerJoin: loaded ${map.size} host->user rows (cache generated ${j.generatedAt})`);
    return map;
  } catch {
    console.log("ownerJoin: cache unavailable, using live session users only");
    return new Map();
  }
}

async function main() {
  const c = cfg();
  const ownerJoin = loadOwnerJoin();
  const runId = Date.now().toString(36).toUpperCase();

  const sessions = await rest(c, "GetSessionsByFilter", ["SessionType = 'Access'"]);
  const windowsSessions = sessions.filter((s) => /windows/i.test(s.GuestInfo?.OperatingSystemName || ""));

  // Dedupe by machine name, preferring a connected session.
  const byMachine = new Map();
  for (const s of windowsSessions) {
    const key = norm(s.GuestInfo?.MachineName || s.Name);
    if (!key) continue;
    const prev = byMachine.get(key);
    if (!prev || (online(s) && !online(prev))) byMachine.set(key, s);
  }
  const all = [...byMachine.values()];
  const targets = all.filter(online);
  console.log(`sessions=${sessions.length} windowsMachines=${all.length} onlineNow=${targets.length} runId=${runId}`);

  // Queue the read-only probe to every online machine, in small chunks.
  const meta = new Map(); // marker -> target info
  let idx = 0;
  for (let i = 0; i < targets.length; i += SEND_CHUNK) {
    const chunk = targets.slice(i, i + SEND_CHUNK);
    await Promise.all(chunk.map((s) => {
      const myIdx = ++idx;
      const marker = `WUAU${runId}N${myIdx}`;
      meta.set(marker, {
        machine: s.GuestInfo?.MachineName || s.Name,
        sessionId: s.SessionID,
        serial: s.GuestInfo?.MachineSerialNumber || "",
        osName: s.GuestInfo?.OperatingSystemName || "",
        loggedOnUser: s.GuestInfo?.LoggedOnUserName || "",
      });
      return rest(c, "SendCommandToSession", [s.SessionID, buildPayload(runId, myIdx)])
        .catch((e) => { meta.get(marker).sendError = e.message; });
    }));
    process.stdout.write(`queued ${Math.min(i + SEND_CHUNK, targets.length)}/${targets.length}\r`);
  }
  console.log(`\nqueued all ${targets.length}; polling shared report...`);

  // One shared report query per cycle for the whole fleet.
  const results = new Map(); // marker -> parsed
  const started = Date.now();
  while (Date.now() - started < POLL_BUDGET_MS && results.size < meta.size) {
    await new Promise((r) => setTimeout(r, POLL_INTERVAL_MS));
    let rep;
    try {
      rep = await rest(c, "GetReport", [{
        ReportType: "SessionEvent",
        SelectFieldNames: ["SessionID", "Time", "EventType", "Data"],
        FilterExpression: `EventType = 'RanCommand' AND Data LIKE '%WUAU${runId}%'`,
        ItemLimit: 4000,
        TimeZoneOffsetMinutes: -300,
      }]);
    } catch (e) { console.log(`poll error (retrying): ${e.message}`); continue; }
    const f = rep.FieldNames || [];
    const iData = f.indexOf("Data");
    for (const row of rep.Items || []) {
      const data = String(row[iData] || "");
      for (const m of data.matchAll(/BEGIN (WUAU[A-Z0-9]+N\d+)/g)) {
        const marker = m[1];
        if (results.has(marker) || !meta.has(marker)) continue;
        const b = data.indexOf(`BEGIN ${marker}`), e2 = data.indexOf(`END ${marker}`);
        if (b < 0 || e2 < 0) continue;
        const body = data.slice(b + `BEGIN ${marker}`.length, e2).trim();
        const j = body.indexOf("{");
        if (j < 0) { results.set(marker, { parse: "noJson", raw: body.slice(0, 200) }); continue; }
        try { results.set(marker, JSON.parse(body.slice(j))); }
        catch (err) { results.set(marker, { parse: "fail", raw: body.slice(0, 200) }); }
      }
    }
    process.stdout.write(`responded ${results.size}/${meta.size}  (${Math.round((Date.now() - started) / 1000)}s)\r`);
  }
  console.log(`\nresponded ${results.size}/${meta.size} within budget`);

  // Aggregate.
  const rows = [];
  for (const [marker, t] of meta) {
    const r = results.get(marker);
    const userFromSession = String(t.loggedOnUser || "").replace(/^.*[\\\/]/, "").trim();
    const user = userFromSession || ownerJoin.get(norm(t.machine)) || "";
    const row = {
      machine: t.machine, serial: t.serial, osName: t.osName, user,
      userSource: userFromSession ? "session" : (user ? "cacheJoin" : "unknown"),
      isServer: /server/i.test(t.osName),
      status: t.sendError ? "sendError" : (r ? (r.parse ? "unparseable" : "ok") : "noResponse"),
      auKeyExists: r && !r.parse ? !!r.ex : null,
      NoAutoUpdate: r && !r.parse ? (r.na ?? null) : null,
      AUOptions: r && !r.parse ? (r.ao ?? null) : null,
      probeError: r && !r.parse ? (r.err ?? null) : (r?.raw ?? t.sendError ?? null),
    };
    row.hasBoth = row.status === "ok" && row.NoAutoUpdate === 1 && row.AUOptions === 2;
    row.hasNoAutoUpdate1 = row.status === "ok" && row.NoAutoUpdate === 1;
    rows.push(row);
  }

  const ok = rows.filter((r) => r.status === "ok");
  const both = ok.filter((r) => r.hasBoth);
  const naOnly = ok.filter((r) => r.hasNoAutoUpdate1 && !r.hasBoth);
  const partial = ok.filter((r) => !r.hasNoAutoUpdate1 && (r.NoAutoUpdate !== null || r.AUOptions !== null));
  const keyNoVals = ok.filter((r) => r.auKeyExists && r.NoAutoUpdate === null && r.AUOptions === null);
  const clean = ok.filter((r) => !r.auKeyExists);
  const distinctUsers = (list) => [...new Set(list.map((r) => r.user).filter(Boolean))];

  const summary = {
    generatedAt: new Date().toISOString(),
    runId,
    definition: "hasBoth = NoAutoUpdate=1 AND AUOptions=2 under HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU (64-bit view)",
    onlineWindowsMachines: targets.length,
    responded: ok.length,
    noResponseOrError: rows.length - ok.length,
    withBothValues: both.length,
    pctOfResponded: ok.length ? Math.round((both.length / ok.length) * 1000) / 10 : null,
    pctOfOnline: targets.length ? Math.round((both.length / targets.length) * 1000) / 10 : null,
    noAutoUpdate1_only: naOnly.length,
    otherAuValues: partial.length,
    auKeyEmptyShell: keyNoVals.length,
    cleanNoAuKey: clean.length,
    affectedServers: both.filter((r) => r.isServer).length,
    affectedWorkstations: both.filter((r) => !r.isServer).length,
    distinctUsersAffected: distinctUsers(both).length,
    usersAffected: distinctUsers(both).sort(),
    distinctUsersOnline: distinctUsers(ok).length,
  };

  const outDir = "C:\\automox-mcp-main\\reports";
  fs.mkdirSync(outDir, { recursive: true });
  const out = path.join(outDir, `wu-au-census-${new Date().toISOString().replace(/[:.]/g, "-")}.json`);
  fs.writeFileSync(out, JSON.stringify({ summary, rows }, null, 2));

  console.log("\n===== SUMMARY =====");
  console.log(JSON.stringify(summary, null, 2));
  console.log("\naffected (both values):");
  for (const r of both.sort((a, b) => a.machine.localeCompare(b.machine))) {
    console.log(`  ${r.machine.padEnd(20)} user=${r.user || "(none)"}${r.isServer ? "  [SERVER]" : ""}`);
  }
  console.log(`\nreport=${out}`);
}

main().catch((e) => { console.error(e.stack || e.message); process.exitCode = 1; });
