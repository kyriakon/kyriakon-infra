# Running legal assurance in OMP

These project agents adapt the portable legal-cauldron, legal-review and mock-proceedings skills to OMP task dispatch. They do not launch a swarm, grant credentials or prove independent execution. Follow AGENTS.md and tickets #1284, #1285 and #1261. Read the shared protocol first. No paid runs, external submission, live access, automatic policy changes or professional engagement without approval.

## 1. Select models and authenticate

The operator's OMP 19.4.5 catalogue was inspected on 2026-12-08; selectors and supported effort below appeared in that catalogue. Availability in a catalogue is not proof of authentication, quota, subscription entitlement or successful inference. Verify with the local picker and an approved minimal probe. No probe was run while preparing this document.

Use `omp models openai-codex`, `omp models deepseek`, `omp models google` and `omp models --kind chat`. Use `/login openai-codex` for supported ChatGPT/Codex account authentication, `/login deepseek` or `DEEPSEEK_API_KEY` for DeepSeek, and `/login google` or the Google API credential route offered by your installed build. Verify which account/provider and billing arrangement is selected; do not assume a ChatGPT subscription covers API calls or every catalogued model. Never commit credentials.

Copy the example below into your own `~/.omp/agent/config.yml` (merge existing keys, do not overwrite unrelated settings), or save it as a user-controlled overlay outside the repository and launch `omp --config /absolute/path/to/legal-models.yml --model openai-codex/gpt-6.2-sol:high`. Do not put secrets in the overlay. With an approved metered budget, the installed OMP build exposes e.g. --warn-cost=15 --max-cost=20; confirm actual billing and model usage separately. This is a session-level stop threshold, not a guaranteed provider hard cap (in-flight requests and unmetered charges can exceed it). Do not rely on it instead of explicit spend approval. `/model` Roles view is another way to assign roles. Project role settings can affect routing; inspect effective settings and overrides before running. The example is deliberately not an active project config.

```yaml
modelRoles:
  legal-openai: "openai-codex/gpt-6.2-sol:high"
  legal-specialist: "deepseek/deepseek-flash:max"
  legal-evidence: "deepseek/deepseek-flash:high"
  legal-gemini: "google/gemini-3.8-flash:high"
  mock-defence: "openai-codex/gpt-6.2-sol:high"
  mock-opposition: "deepseek/deepseek-flash:max"
  mock-judge: "google/gemini-4-neon:high"
  mock-auditor: "deepseek/deepseek-flash:high"
  mock-clerk: "deepseek/deepseek-flash:low"
```

Sol is the default proposed coordinator and OpenAI specialist; Astra (openai-codex/gpt-6.2-astra:high) is an optional upgrade if entitled. Gemini 3.8 Flash is the economical third-family reviewer; Neon is reserved for difficult conclusions or a neutral hearing. Use DeepSeek V4.1 Flash at high effort for evidence work, max effort for substantive specialist interpretation and opposing counsel, and low effort for recording. DeepSeek's current API documentation identifies deepseek-flash as V4.1-Flash-1017; the September 2026 release announcement and subsequently amended changelog differ on continued V4 Pro service. Do not depend on the legacy Pro selector or count it as a separate model family. Check the live provider documentation and catalogue before each run; if a new flagship becomes available, explicitly approve its model identity, pricing and role mapping before use. Sources: https://api-docs.deepseek.com/ and https://api-docs.deepseek.com/updates/ (checked 2026-12-08). Set exact selectors based on approved budget. Switch hearing roles without rewriting agent prompts: remap mock-defence, mock-opposition and mock-judge independently. The mock-auditor must independently check the actual claims, not merely agree with a same-family advocate; use a different family/second reader for consequential findings. Clerk is a recorder, not a deciding role.

## 2. Dispatch safely

Project agents live in .omp/agents; portable skills in .agents/skills. Verify discovery with the installed /agents and skill interfaces. Dispatch the named agents with assigned scope, baseline ID, expected concrete selector, evidence subset and output location. The coordinator writes reports into the approved bundle from returned results; read-only worker definitions intentionally omit write, shell and task tools, set mcp: none, and disable agent memory. This narrows tools, but is not a sandbox guarantee: extension/custom tools may remain available. Inspect actual tool grants and web retrieval configuration before dispatch; no provider submission or sensitive data beyond approved scope. If source retrieval requires an additional read-only tool, explicitly approve it, or mark evidence unavailable. Use only public/synthetic inputs. No live access, secrets or privileged evidence.

Current upstream documentation: https://github.com/can1357/oh-my-pi/blob/main/docs/task-agent-discovery.md and docs/models.md, docs/settings.md, docs/providers.md. Role-based dispatch uses agent frontmatter model: "@role", resolved through modelRoles. Ordinary role selection may fall back to the parent model on authentication failure or be changed by overrides/prewalk/retry. Log the actual provider/model and compare to intended route; a mismatch invalidates the independence pass and requires an approved rerun. Inspect the Agent Hub (Alt+A) and transcripts. Do not rely on a worker's self-reported identity.

For stricter pinning, where installed version supports it, operator may enable `task.perCallModel: on` in a trusted global or explicit overlay config, with an exact `task.perCallModelAllow` list of approved provider/id selectors (without effort suffix). Trusted modelRoles grant those models; project files cannot raise the gate or grant new routes. Then dispatch with named agent AND exact per-call model selector (e.g. `google/gemini-3.8-flash:high`); never a role alias in the per-call model field. Current upstream docs describe per-call routing as failing closed when the exact route is unavailable, without automatic retry model fallback, prewalk or context promotion. Check the installed build and actual exposed task schema before relying on this; no per-call task was executed for this PR. Do not set agentModelOverrides for a per-call-pinned agent (conflicts). No unapproved fallback. No changes to user's live configuration are made by this PR.

## 3. Specialist review (#1284)

Coordinator uses legal-cauldron Generate. Freeze manifest, verify scope/providers/limits, dispatch independent first submissions: legal-reviewer for finance, commercial, Press and technical lenses; legal-reviewer-openai for privacy and other high-risk issues; legal-reviewer-gemini for governance and second opinions. legal-evidence verifies primary citations and pinned technical evidence; legal-adversary challenges material claims once independent reports saved; legal-editor reconciles with dissent. The role assignment is a proposed workload distribution, not a claim that a model has legal qualifications. Assign independent second-family reader to each high-risk conclusion. Record actual model identity, run IDs, source access, spend if observed, missing coverage and provider failures. No invented parallelism.

## 4. Mock proceedings (#1285)

Coordinator uses legal-cauldron Simulate and mock-proceedings ten-stage procedure with the verified baseline from #1284. mock-defence and mock-opposition receive identical stipulated record in fresh contexts, with independent opening submissions held apart until both saved. mock-judge receives both after openings; conducts questions and reasoned hypothetical determination. mock-clerk records stage artifacts without adding facts. mock-auditor verifies all material claims and legal procedure, and escalates unsupported conclusions; appoint second-family auditor for highest-risk issues. Swap advocate and judge role selectors in later runs and record actual differences; never run until a desired verdict. Run a neutral baseline and a mildly adverse judicial-posture variant for material scenarios under the approved budget. In the latter the judge is sceptical of religious-freedom and charitable-purpose arguments, with modest initial benefit of doubt for the opposing case; law, evidence and burdens remain unchanged. This is a synthetic assumption, not a claim of actual Scottish judicial bias. Auditor flags unsupported or procedurally unfair reasoning and records the difference. No real case, actual court filings or win probability.

## 5. Consolidate (#1261)

Use Iterate for targeted proposed redlines only after explicit operator approval of substantive changes. Deliver the portable bundle and unresolved professional questions. No simulated verdict, AI agreement or merged planning PR constitutes compliance. Follow Wayfinder resolution criteria. Keep this work on planning branches until reviewed; do not close the research tickets just because this configuration exists.
