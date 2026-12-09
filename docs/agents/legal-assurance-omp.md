# Running legal assurance in OMP

These project agents adapt the portable legal-cauldron, legal-review and mock-proceedings skills to OMP task dispatch. They do not launch a swarm, grant credentials or prove independent execution. Follow AGENTS.md and tickets #1284, #1285 and #1261. Read the shared protocol first. No paid runs, external submission, live access, automatic policy changes or professional engagement without approval.

## 1. Select models and authenticate

The 9 December 2026 route revision replaces Sol with Muse Ember 1.1 Max and reserves Gemini 4 Neon for the principal trial only. See the [route revision](../planning/research/legal-assurance/LA-2026-12-08-01/ember-route-revision.md) before resuming the existing baseline. Historical plan and preflight remain unchanged; the revision supersedes their routing and quota assumptions only after explicit billing/probe clearance.

OMP 19.4.9 did not list Ember even after a catalogue refresh. The checked-in [provider definition](../../.omp/legal/meta-provider.yml) was accepted by an isolated OMP catalogue without inference. If the native route is unavailable, merge its single `meta` entry under `providers:` in the operator's existing `~/.omp/agent/models.yml` (or active profile's registry); never replace other providers or existing credentials. If a native Meta route subsequently appears, inspect it instead of overriding blindly. The template uses the direct Responses API and deliberately requires an environment key. Set `META_API_KEY` securely in the launching shell; never put the value in the repository or command history. Check:

```sh
omp models find muse-ember-1.1
omp models google
```

Meta docs: https://dev.meta.ai/docs/muse-ember and https://dev.meta.ai/docs/reasoning. Confirm actual standard-mode account, retention terms, billing, rate limits and exact route. No Contributor mode, proxy, fallback, credit purchase or automatic reload. Catalogue validation is not proof of API access, tool continuity, or the provider honouring requested effort. Neon alone retains its separately authorised direct Gemini Developer API route; do not use DeepSeek, including auxiliary services. The Ember provider is text-only in the current registry; do not route images or hosted search through unverified auxiliary tools. No Codex allowance is required by the new role map.

From the repository checkout, start the coordinator:

```sh
.omp/omp-legal.sh
```

The launcher loads the checked-in [legal model overlay](../../.omp/legal/models.yml), sets Ember at max effort as coordinator, and sets a USD 20 advisory warning without a session spend stop. It starts OMP interactively, without an automatic review prompt. Agree actual execution scope, provider and budget before dispatching any review work. The warning is not a cap: inference can continue above $20, and charges not metered by OMP may not trigger it. Keep scope, stage and request bounds; no automatic credit purchase. Authenticate separately. Never store credentials in the overlay.

The overlay is deliberately stored in `.omp/legal/models.yml`, not OMP's provider registry `models.yml` at the ordinary discovery location. It changes no global settings and is only loaded explicitly by the launcher. Edit the checked-in role mappings to change the approved default, or use a separate overlay for personal model preferences. Set `OMP_LEGAL_CONFIG` (absolute path or path relative to the repository root), `OMP_LEGAL_MODEL`, and `OMP_LEGAL_WARN_COST` to override defaults, for example:

```sh
OMP_LEGAL_WARN_COST=20 .omp/omp-legal.sh
```

Extra command-line arguments are forwarded to OMP. Do not pass a prompt that starts work before agreeing the execution scope and spend. The launcher resolves the repository root from its own location and can be invoked from elsewhere using its path. To inspect effective settings without model inference:

```sh
omp config get modelRoles --config .omp/legal/models.yml
omp config get task.perCallModel --config .omp/legal/models.yml
omp config get task.perCallModelAllow --config .omp/legal/models.yml
```


## Model allocation

| Role | Exact default selector |
|---|---|
| Coordinator, lead reviewer, defence, editor, evidence | `meta/muse-ember-1.1:max` |
| Independent second reader, adversary, opposition | `meta/muse-ember-1.1:max` |
| Independent hearing auditor | `meta/muse-ember-1.1:max` |
| Clerk | `meta/muse-ember-1.1:medium` |
| Routine judge | `meta/muse-ember-1.1:max` |
| Principal-trial judge (separate agent) | `google/gemini-4-neon:high` |

Use fresh, isolated submissions. An Ember judge sharing a model family with an advocate or coordinator is **not** cross-family independent; use a separately scoped Ember audit and record that limitation. The principal trial (and any approved variants or appeal) uses the dedicated mock-main-judge agent. The operator designates its ticket/scenario in the stage ledger before dispatch; no silent Neon escalation for ordinary rehearsals. Do not use DeepSeek, Codex or Gemini Flash in the revised legal workflow. Check exact routes and prices before each approved wave.

## 2. Dispatch safely

Project agents live in .omp/agents; portable skills in .agents/skills. Verify discovery with the installed /agents and skill interfaces. Dispatch the named agents with assigned scope, baseline ID, expected concrete selector, evidence subset and output location. The coordinator writes reports into the approved bundle from returned results; read-only worker definitions intentionally omit write, shell and task tools, set mcp: none, and disable agent memory. This narrows tools, but is not a sandbox guarantee: extension/custom tools may remain available. Inspect actual tool grants and web retrieval configuration before dispatch; no provider submission or sensitive data beyond approved scope. If source retrieval requires an additional read-only tool, explicitly approve it, or mark evidence unavailable. Use only public/synthetic inputs. No live access, secrets or privileged evidence.

Current upstream documentation: https://github.com/can1357/oh-my-pi/blob/main/docs/task-agent-discovery.md and docs/models.md, docs/settings.md, docs/providers.md. Role-based dispatch uses agent frontmatter model: "@role", resolved through modelRoles. Ordinary role selection may fall back to the parent model on authentication failure or be changed by overrides/prewalk/retry. Log the actual provider/model and compare to intended route; a mismatch invalidates the independence pass and requires an approved rerun. Inspect the Agent Hub (Alt+A) and transcripts. Do not rely on a worker's self-reported identity.

The checked-in overlay enables strict per-call routing. In a separately managed overlay, the operator may enable `task.perCallModel: on` in a trusted global or explicit overlay config, with an exact `task.perCallModelAllow` list of approved provider/id selectors (without effort suffix). Trusted modelRoles grant those models; project files cannot raise the gate or grant new routes. For every specialist review and hearing spawn, dispatch with named agent AND exact per-call model selector (e.g. `meta/muse-ember-1.1:max`); never a role alias in the per-call model field. Current upstream docs describe per-call routing as failing closed when the exact route is unavailable, without automatic retry model fallback, prewalk or context promotion. The installed build accepted the overlay and returned perCallModel=on and the expected allowlist without inference. Check the actual exposed task schema and actual selected model before relying on this; no per-call task was executed for this PR. If exact per-call selection is unavailable, stop and report the routing limitation; do not silently substitute role-only dispatch. When updating selectors, update both modelRoles and the exact provider/id allowlist. Do not set agentModelOverrides for a per-call-pinned agent (conflicts). No unapproved fallback. No changes to user's live configuration are made by this PR.

## 3. Specialist review (#1284)

Coordinator uses legal-cauldron Generate. Freeze manifest, verify scope/providers/limits, dispatch independent first submissions: legal-reviewer or legal-reviewer-ember for the lead across all lenses; legal-reviewer-second for independent second opinions. legal-evidence verifies primary citations and pinned technical evidence; legal-adversary challenges material claims once independent reports saved; legal-editor reconciles with dissent. The role assignment is a proposed workload distribution, not a claim that a model has legal qualifications. Assign an independent-context second reader to each high-risk conclusion; routine passes are single-family and cannot satisfy a cross-family assurance gate. Leave that gap open for qualified review. Record actual model identity, run IDs, source access, spend if observed, missing coverage and provider failures. No invented parallelism.

## 4. Mock proceedings (#1285)

Coordinator uses legal-cauldron Simulate and mock-proceedings ten-stage procedure with the verified baseline from #1284. mock-defence and mock-opposition receive identical stipulated record in fresh contexts, with independent opening submissions held apart until both saved. mock-judge (routine) or mock-main-judge (principal trial) receives both after openings; conducts questions and reasoned hypothetical determination. mock-clerk records stage artifacts without adding facts. mock-auditor verifies all material claims and legal procedure, and escalates unsupported conclusions; appoint a fresh independent-context auditor for highest-risk issues and record shared-family limitations. Vary advocate assignments and arguments in fresh contexts in separately approved variants; retain the assigned judge family and record actual differences; never run until a desired verdict. Run a neutral baseline and a mildly adverse judicial-posture variant for material scenarios under the approved budget. In the latter the judge is sceptical of religious-freedom and charitable-purpose arguments, with modest initial benefit of doubt for the opposing case; law, evidence and burdens remain unchanged. This is a synthetic assumption, not a claim of actual Scottish judicial bias. Auditor flags unsupported or procedurally unfair reasoning and records the difference. No real case, actual court filings or win probability.

## 5. Consolidate (#1261)

Use Iterate for targeted proposed redlines only after explicit operator approval of substantive changes. Deliver the portable bundle and unresolved professional questions. No simulated verdict, AI agreement or merged planning PR constitutes compliance. Follow Wayfinder resolution criteria. Keep this work on planning branches until reviewed; do not close the research tickets just because this configuration exists.

## Bounded hearing dispatch (mandatory)

Follow the [stage contract](../../.agents/skills/mock-proceedings/references/bounded-execution.md). Admit only one-stage named worker assignments with exact routes, reserved stage allowance and approved concurrency; workers return to coordinator, not each other. Record actual grants and enforceable versus soft request caps. No automatic retry, restore or direct debate. Rebuttal may branch once on a judge-approved request, with equal opportunity to reply. Checkpoint every stage. Pin [St Andrew's supplement](../planning/research/legal-assurance/pre-hearing-st-andrews-2026-12-08.md) for #1296; preserve existing baseline and obtain separate scenario/dispatch clearance.
