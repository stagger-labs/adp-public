# ADP (Agentic Development Platform) architecture

ADP is designed as a software factory for one Product Owner. A coding agent is meant to take one labelled Issue, edit code in a locked-down sandbox, and return a non-draft Pull Request with green required checks. The Product Owner merges by click.

**Status:** Second generation. In the first version, inside the product repository, 150 of 258 merged pull requests carried commits co-authored with Claude or Codex (July to November 2026, counted by co-authorship trailers). This repository is its rebuilt core: the delivery path is built and covered by tests; its first run on a host is the next step.

This file holds the current system, its known gaps and the target. Rules live
in `AGENTS.md`; the ordered plan lives in `ROADMAP.md`. The records this file
condenses are in the first consumer, a private repository (see "Sources" and `docs/decisions.md`).

## Principles

Carried over from Axiom ADR-014 and ADR-017, condensed to what still applies.

1. **GitHub is the system of record.** Issues, Pull Requests, checks and the
   merge are authoritative. ADP's own state is operational and never grants
   approval.
2. **Deterministic validation decides.** Required CI checks decide whether a
   change is good, not an agent's report. Model-graded evaluation only advises
   (ADR-018 D1, D12).
3. **Provider output is untrusted data.** Issue text, agent summaries and CI
   logs are quoted inertly and never create authority.
4. **No host credential can merge.** Git and API writes use separate,
   non-merge-capable credentials. The Product Owner's credential never makes
   an agent write.
5. **Bounds live outside the model.** Turns, deadlines, file and patch limits,
   repair counts and the push target are enforced in code. Counters come from
   GitHub, never from fields an agent reports.
6. **Every link of execution is replaceable** (see "Execution chain").
7. **One runtime per repository**, and a separate approval before any runtime
   acts on any repository.
8. **Remove before adding.** A new mechanism, record type or rule first retires
   one (see "Lessons from Axiom").

## Logical model: seven planes

The software-factory model from an approved plan in the first consumer's private records (never written into an ADR). Planes are responsibilities, not services.

| Plane | Responsibility | In this repository today |
|---|---|---|
| 1. Factory definition | Versioned workflows, roles, policies, budgets, profiles | `AGENTS.md`, driver settings, `implement` profile allowlist |
| 2. Intake and surfaces | Where work enters | GitHub Issues with the `adp-ready` label |
| 3. Context and knowledge | Task context packs | Issue body plus fixed instructions; failing log tails on repair |
| 4. Deterministic control plane | Pick, order, route, recover | `internal/adp/driver`, GitHub as state |
| 5. Execution and compute | Run one attempt in a bounded sandbox | `providertransport`, `agentcontract` |
| 6. Verification, evidence, authority | Checks, review, the merge | `change`, `writeguard`, required checks, Product Owner merge |
| 7. Data, evaluation, learning | Records and outcome metrics | `runrecord` (JSON Lines) |

LLMs never own workflow state, transitions or authority; plane 4 is
deterministic code.

## Execution chain

`role → compute runner → sandbox → agent harness → model → inference source`

Each link is a separate, replaceable choice. Choosing a link never changes the
role, the authority, the evidence standard or a gate. Capability is never
permission at any link, and no harness, model or gateway holds a merge or
Product Owner credential. This is the frame for provider fallback (Claude Code
and Codex) and for any gateway.

Today: role Implementer → compute runner: one Linux host, rootless engine →
sandbox: hardened container plus the task `ExecutionGrant` → harness: pinned
Claude Code CLI → model: not recorded → inference source: a dedicated
Anthropic API key served through `apiKeyHelper`.

## Current system

```
labelled Issue ─▶ driver ─▶ sandboxed agent ─▶ change executor ─▶ push guard
 (adp-ready)     one at a time  (implement:      (validate, commit)   (one refspec,
                                 edit tools,                           deploy key)
                                 no shell)                                │
                                                                          ▼
   Product Owner merges ◀── required checks ◀── Pull Request (GitHub App)
                            go + secrets
                            ≤1 repair with failing log tails
```

| Package | Role | Status |
|---|---|---|
| `cmd/adp-driver` | One-shot entry for a systemd timer; `capture` prints the boundary proofs | built |
| `internal/adp/driver` | Oldest eligible Issue → implement → push → Pull Request → checks → at most one repair | built |
| `internal/adp/providertransport` | Pinned CLI in a rootless container: non-root, read-only root, no capabilities, held start, nonces, boundary proof; `observe` and `implement` profiles | seeded; live suite on x86_64 |
| `internal/adp/agentcontract` | Provider-neutral task contract | seeded |
| `internal/adp/change` | `git archive` work tree in, validated `commit-tree` out | built |
| `internal/adp/writeguard` | Repository constant, `feature/<issue>-<topic>`, the one refspec | built |
| `internal/adp/ghapp` | `adp-orchestrator` App client behind an exact method and path allowlist | built |
| `internal/adp/runrecord` | Append-only JSON Lines, one line per attempt state | built |
| `infra/adp/provider-runtime`, `scripts/adp-provider-init` | Pinned image and protected PID-1 init | seeded |

**State.** A labelled Issue with neither an open Pull Request nor a remote
branch is eligible; anything else is delivered or waits for a person. The host
keeps only the run record and the sandbox state directory, so a re-run finds
its own work from GitHub.

**Credentials.**

| Credential | Used for | Cannot |
|---|---|---|
| Deploy key `adp-seed-deploy` | git push to `feature/*` | call the API; push `main` (ruleset, no bypass) |
| App `adp-orchestrator` | read Issues, checks and logs; open Pull Requests; comment | merge, review or change settings |
| Provider API key | the agent's model calls, mounted read-only | leave the container except through the key helper |

**Trust boundaries.**

1. *Agent → host.* The agent edits files in a fresh work tree with no `.git`.
   The host reads it through git plumbing, never executes repository code, and
   refuses boundary paths (CI, the sandbox, the init, the push guard, the change
   executor, `.gitleaksignore`), symlinks, gitlinks and oversize changes.
2. *Host → GitHub.* One refspec per push, an expected-head check and a
   read-back; the App client refuses anything outside its allowlist.
3. *GitHub → main.* A Pull Request and the `go` and `secrets` checks are
   required; force push and deletion are blocked; a human merges.

## Known gaps

* **Provider key readable by the agent's user id (open item).** The key is staged in a tmpfs file with mode 0400 and the agent runs as the same user id; the design relies on the CLI's tool restrictions, not on file permissions. No test proves the agent's Read tool cannot reach the key path.
* **Who may merge is governed by repository access, not by a ruleset.**
* **Control code outside the hard-denied list.** `internal/adp/driver/`, `ghapp/`, `agentcontract/`, `provider/`, `runrecord/`, `cmd/`, `AGENTS.md`, `CLAUDE.md`, `go.mod` and `.gitignore` are not refused by the change executor; the required CI checks, the host not running the pull request's code and the human merge are what protect them.
* **No bound on retries across runs.** An attempt that stops before the push leaves no branch and no pull request, so `pick` selects the same Issue on the next run.
* **Not activated.** The host has no `adp` user, rootless engine or key custody
  yet, and sharing the host with Paperclip is an open decision. No real
  delivery has happened.
* **Sandbox egress is open** within the bridge network. ADR-014 lists
  restricted egress in the minimum baseline for autonomous code changes.
* **No approved-path scope.** The delivery plan and ADR-023 call for approved paths only; the
  change executor enforces only the hard-denied list and bounds.
* **No pre-CI feedback.** Without a shell the agent cannot run `gofmt`, build or
  tests; errors surface in CI and one repair is the whole budget.
* **Interventions are not counted.** The run record has the field; nothing
  sets it, and the delivery plan needs the count.
* **No backup of ADP state**, against ADR-014 principle 10.
* **arm64 untested.** The live sandbox suite runs on x86_64 runners only.

## Target

### Agent graph

The target shape from the first consumer's October 2026 architecture assessment, adjusted to the 2026-11-06 reset: the
Product Owner merges by click, and there is no Authority merge.

```
Issue ─▶ [Planner] ─▶ <PlanGate: PO approves plan digest D>
      ─▶ [Implementer] ─▶ (ScopeCheck: diff ⊆ D) ─▶ (CI @ head H)
      ─▶ {Reviewers per profile, each bound to H} ─▶ (Join)
      ─▶ <MergeGate: PO merges H by click>
rework:  CI fail ~~▶ Implementer (≤ N) · changes required ~~▶ Implementer (≤ N)
         scope breach or ceiling hit ~~▶ Planner ─▶ PlanGate
         new head H' ⇒ every H-bound artifact is stale
```

* The graph is an evaluator over GitHub evidence, not an engine: read, compute
  the frontier, take one action, record, read again.
* The spine is compiled. Profiles may only add reviewer branches above a
  compiled floor and narrow bounds within compiled bands.
* Implementer and Reviewer provider sets are disjoint per workflow, or
  separation of duties collapses.
* Rework edges never target a gate.
* Today only `Implementer → CI → MergeGate` exists, with one CI repair.
  PlanGate, ScopeCheck and the reviewers are later steps.

### Next components, in roadmap order (all target)

1. **Run events.** Ordered events keyed by Issue, attempt, seat, message and
   artifact, so the Mesh and a later Paperclip adapter read one stream.
   Reference: the first consumer's frozen runtime package (private).
2. **Mesh Explorer.** A read-only, loopback-bound console over GitHub and the
   run events: per-Issue graph and replay; every fact names its source; a
   missing value reads "not reported"; it writes nothing.
3. **Independent reviewer.** An agent from another vendor reviews and comments
   on the exact head. It never approves or merges.
4. **Paperclip and cross-provider fallback** (the fifth step of the roadmap).
   The ADP plugin for Paperclip (execution-mesh view, a "where you're needed"
   inbox, an activity feed), and task continuation across providers: stable
   task identity across failures, restarts and Claude Code or Codex attempts,
   with provider sessions kept separate. Reference: the disabled Codex adapter
   in the first consumer's frozen provider package (private).
5. **Evaluation.** Versioned, advisory evaluation evidence; deterministic
   checks stay the only blocking layer (ADR-018).
6. **Supervised self-improvement.** Run evidence and retrospectives propose
   changes to rules, prompts and profiles; nothing is promoted without human
   review. Removal first: a proposal must retire a mechanism or turn a rule into
   an automated check, because the first version's loop only ever added
   mechanisms.
7. **Dual-LLM split for the Planner.** Partly in place by construction: the
   agent that reads untrusted text (Issues, code, CI logs) holds no write
   credential and no tool that acts beyond editing a copy, and the privileged
   side is deterministic code, not another model. Target: a quarantined model
   reads raw untrusted text and returns only typed, schema-validated values,
   which the Planner treats as opaque references. Prompt-injection tests come
   first.
8. **Egress allowlist** for the sandbox: the provider API host only.

### Paperclip boundary

ADP is designed as the delivery plane beneath Paperclip, an open-source agent control plane; the author plans to contribute upstream, and no contribution is claimed here. ADP works without Paperclip. Later, Paperclip may own scheduling, organization,
budgets and multi-project coordination; ADP keeps code delivery, the GitHub
review and merge boundary, provider-neutral task continuity and the Mesh. Data
flows from ADP to Paperclip, read-only. Letting Paperclip start ADP work, or
reach ADP's keys or engine, is a separate Product Owner decision.

### Not targets

Left out on purpose (ADR-025, the 2026-11-06 reset). Bringing one back needs a
new decision.

* The free-text workflow resolver, plan grammar and per-step approval records. The gates here are the pull request, the required checks and the human merge.
* The Authority Service, automatic merge, autonomy grants and the cutover of the first consumer's integration branch (paused). An Authority merge conflicts with the rule that a human merges.
* Tested-merge parallel merges (ADR-021) and decision-triggered continuation
  (ADR-022), which both assume an Authority merge.
* A dedicated Postgres, until a measured need replaces JSON Lines.

## Lessons from Axiom

From the first consumer's architect assessment (2026-10-29), which preceded the
extraction:

* **Governance became the product.** About 104k lines of ADP Go against 34.5k of
  product code; 38 process Pull Requests merged against 12 product ones in two
  months.
* **The learning loop only added.** Seven of fifteen sampled retros added a
  mechanism; none removed one. Hence principle 8.
* **Free-text authority is expensive.** Most resolver code parsed hand-written
  comments from one shared account. Authority should come from typed data that
  GitHub or an App writes, not from prose.
* **Copied rules drift.** Three parsers disagreed on approvals. Keep one
  definition and derive the rest.
* **Branch syncs multiply work.** With strict up-to-date checks, every merge
  invalidated every other open Pull Request. Test the merge result instead;
  this matters once delivery runs in parallel.

## Sources

Records of the first consumer, a private repository (summaries in `docs/decisions.md`), at seed commit `5ed871c` unless noted:

* ADR-014 (principles, evidence contract), ADR-017 (orchestration, host
  boundary, threat model), ADR-018 (evaluation), ADR-023 (`implement`
  profile), ADR-024 and ADR-025 (extraction, seed, invariants).
* The roadmap epic (see `ROADMAP.md`).
* The seven planes and the execution chain (approved plan, never written into an ADR).
* The architect assessment: agent graph and lessons.

This repository's own decisions are recorded in the private working repository. Two examples: the App and host decision (2026-11-09: a repository-scoped GitHub App for Pull Requests and CI observation, the deploy key for git, a dedicated host) and the rules policy (2026-11-16: all rules in `AGENTS.md` under a line budget; not yet in this snapshot).
