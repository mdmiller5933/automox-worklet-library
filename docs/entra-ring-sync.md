# Entra ID → Automox ring sync (Power Automate)

Deployment-ring membership lived in two places: Entra ID security groups (the source of truth people actually manage) and Automox server groups (what patch policies target). Keeping them aligned by hand meant drift, and drift meant devices patching on the wrong cadence. This flow made Entra authoritative.

## Design

An hourly Power Automate cloud flow:

1. **Read** the ring groups from Microsoft Graph (`AZ-Ring0-Devices`, `AZ-Ring1-Devices`, `AZ-Ring2-Devices` pattern), expanding device members.
2. **Join** to Automox device records on `azureADDeviceId`. Serial number is the fallback join key; hostname is never used, because hostnames rename.
3. **Compute** the target state per device: which single exclusive server group it belongs in, plus which ring tag it should carry.
4. **Diff** against current Automox state. Membership is recomputed live every run rather than accumulated, so a device moved between Entra groups converges within the hour.
5. **Write** via the Automox API (`POST /api/servers/batch`), with two safety properties:
   - **Additive tags are preserved.** The sync owns only its ring tags; any tag a human added stays.
   - **Exclusive group moves are batched** and applied as a set, so a device is never left group-less mid-run.

## The rollout discipline

The flow shipped with `commitWrites: false`. In that mode it computes everything and emails a dry-run report of what it *would* change: adds, moves, removals, and any device it could not join confidently. The flow ran dry for its review period and writes were only enabled as a separate, deliberate approval after the reports came back clean.

That pattern — dry-run first, human reviews the diff, writes enabled as an explicit second decision — is how every fleet-affecting automation here rolls out.

## Failure handling

- A device present in Entra but unmatched in Automox is reported, not guessed at.
- A device in multiple ring groups is an error surfaced to a human, not resolved by precedence silently.
- API failures leave the previous state in place; the next hourly run reconverges.

## Why Power Automate

It was already licensed, its connectors handle Graph auth and scheduling for free, and the flow's run history doubles as an audit log of every membership change with timestamps. For an hourly reconciliation loop with modest data volume, that beats owning a scheduled script host.
