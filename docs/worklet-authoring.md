# Worklet authoring guide

Conventions that kept 43 production worklets maintainable by one person.

## The contract

An Automox worklet is two PowerShell scripts:

- **Evaluation** runs on schedule against every device in policy scope. Exit `0` = compliant, leave me alone. Any non-zero exit = flag for remediation. Evaluations must be pure reads; no side effects, ever.
- **Remediation** runs when evaluation said so (or on demand). It does the work, verifies its own result, and exits 0 on success.

This is the same polarity as Intune remediations. It is also easy to invert by accident, and an inverted evaluation "remediates" your entire compliant fleet. Test the exit codes on one device before scoping wide.

## Execution context

Worklets run as **SYSTEM in session 0**. That means:

- No visible UI. `msg.exe`, toast APIs, and WinForms all fail silently or land nowhere.
- If the user must see something, install a **user-context scheduled task** from the worklet and let the task render the UI inside the user's session. `wu-reboot-nag` is the worked example: SYSTEM installs the task once; the task runs hourly as the logged-on user and shows the restart toast with the real deadline.
- 64-bit awareness: check the process bitness and relaunch via `Sysnative` if a 32-bit host grabbed you, or your registry and filesystem reads quietly hit the WOW64 views.

## Idempotence and stamping

Every remediation:

1. Checks whether the work is already done (same check the evaluation used)
2. Does the work
3. Verifies the result independently — do not trust the command's exit code alone
4. Stamps a registry key (`HKLM\SOFTWARE\<org>\<worklet>` with a timestamp) so both scripts and any later census can see what happened

## Output discipline

Automox captures stdout. Emit one structured line (JSON if the consumer is a script, a short sentence if it's a human) and keep noise out. Never echo secrets, tokens, or full user paths.

## Deploying from code

The UI and the API disagree about policy shape. Two flags in particular (`notify_*` and `reboot_*` families) must be present with exact values or the policy behaves differently from its UI twin. The reliable path: read a known-good policy's JSON from the API, template it, and create new policies from that shape. `wu-reboot-nag/deploy.mjs` does exactly this.

Also learned in production: policy-level `auto_reboot` does what it says on the whole scope. If a ring's patch policy has it on, mid-day reboots follow. Reboot behavior belongs in the deliberate, user-facing lane (the nag worklet with a deadline), not as a side effect of a patch policy flag.

## Scoping

- New worklets pilot on one known device, then a ring, then the fleet.
- Device targeting by group and saved search, never by hostname string-match; hostnames rename, serials don't.
- Anything that could touch a server or a special-role machine (license hosts, lab VMs) gets an explicit exclusion list before first run.
