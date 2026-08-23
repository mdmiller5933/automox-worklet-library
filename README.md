# automox-worklet-library

Production Automox worklets and fleet tools from managing patch compliance across a ~500-endpoint Windows fleet organized in three deployment rings. A worklet is a paired PowerShell script set: an **evaluation** that decides whether a device needs work (exit 0 = compliant, non-zero = remediate) and a **remediation** that does the work. I wrote 43 of them in production; this repo carries the ones that teach something.

Employer identifiers are anonymized (see [ANONYMIZATION.md](ANONYMIZATION.md)). The code is real.

```mermaid
flowchart LR
    EV["evaluation runs<br>on schedule<br>(pure read)"] -->|"exit 0"| OK(["compliant.<br>nothing happens"])
    EV -->|"exit &ne; 0"| REM["remediation<br>runs"]
    REM --> VER["verify result<br>independently"]
    VER --> ST["stamp registry key<br>(idempotence)"]
    ST -->|"next cycle re-evaluates"| EV
```

*The worklet contract: evaluate cheaply and often, remediate only when needed, verify independently, and stamp so the next cycle is a no-op.*

## The worklets

| Worklet | The problem it solves |
|---|---|
| `wu-reboot-nag/` | The one I'm proudest of. Worklets run as SYSTEM in session 0, which cannot show UI, so "nag users to reboot" is structurally impossible from a worklet. This one installs an **hourly user-context scheduled task** that shows the toast from inside the user's session, with a deadline anchored to when the update actually landed. Includes its `deploy.mjs` so the whole policy ships from code |
| `restore-wu-setting/` | Cleanup for a nasty self-inflicted fleet wound: an RMM group setting ("Disable OS automatic updates") tattooed `NoAutoUpdate=1` into registry policy on hundreds of devices, silently neutering the Windows Update ring policy that was supposed to manage them. Turning the setting off does not clean up the tattoo. This worklet finds and reverts it |
| `wu-restart-notification/` | Earlier iteration of the restart-notification problem; kept because the delta between it and `wu-reboot-nag` shows the session-0 lesson being learned |
| `oracle-java/` | Detects and remediates vulnerable Oracle Java installs bundled inside third-party apps that regular patch policies never see |
| `oracle-weblogic/` | Same pattern for WebLogic components |

## Fleet tools

| Tool | What it does |
|---|---|
| `tools/run-wu-au-registry-census.mjs` | Sweeps the fleet for the `NoAutoUpdate` tattoo and reports the split: how many devices are still carrying the broken policy vs clean. This census is what sized the cleanup (roughly 40% of online devices were affected when first measured) |
| `tools/localadmin-audit/` | Audits local Administrators membership fleet-wide. The subtle part: `net localgroup` silently hides Entra ID SIDs, so naive audits miss cloud-identity admins entirely. This one reads the group properly and reports grants-by-reference so a central join can expand role members |

## Authoring rules I follow

```mermaid
flowchart TB
    subgraph S0["session 0 &mdash; SYSTEM (where worklets run)"]
        W["wu-reboot-nag<br>remediation"]
    end
    subgraph S1["user session (where UI is possible)"]
        T["user-context scheduled task<br>runs hourly as the logged-on user"] --> N["restart toast with the<br>real update deadline"]
    end
    W -->|"installs, once"| T
    W x-. "cannot draw UI across<br>this boundary" .-x N
```

*The library's central trick: SYSTEM cannot draw UI, so the worklet installs a user-context task once and the task owns the toast.*

The full guide is in [docs/worklet-authoring.md](docs/worklet-authoring.md), but the rules that matter most:

- Evaluation scripts are pure reads. All change lives in remediation.
- Exit codes are the contract: evaluation exit 0 means compliant, anything else queues remediation. Same convention as Intune remediations, and easy to get backwards.
- Idempotence always. Every remediation can run twice safely and stamps its work so the evaluation can see it.
- Anything user-visible comes from a user-context task, never from the SYSTEM worklet itself.
- Deploy from code. `wu-reboot-nag/deploy.mjs` creates the policy through the Automox API with the exact flag shape a working policy uses, because the API silently accepts flag combinations the UI would never produce.

## Ring model

Ring 0 (IT) takes everything first, Ring 1 (early adopters) follows, Ring 2 (general population) gets what survived. Ring membership syncs from Entra ID group membership hourly through a Power Automate flow, documented in [docs/entra-ring-sync.md](docs/entra-ring-sync.md): additive tags preserved, exclusive server-group moves batched, and a dry-run report emailed before any write mode was ever enabled.

## Stack

PowerShell 5.1 (endpoint), Node.js (deploy and census tooling), Automox API, Power Automate + Microsoft Graph for ring sync.
