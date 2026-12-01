# ADP (Agentic Development Platform) roadmap

The ordered plan for ADP. It continues the roadmap epic of the Product Owner reset on 2026-11-06, which lives in the first consumer's private repository together with its full history. A roadmap entry authorizes nothing: every step still starts from its own Issue, and credentials, hosts and activation need their own Product Owner decisions.

## Goal

A fast, good-looking software factory for one Product Owner. A reliable
delivery loop and shipped work outrank gate ceremony, generic agent-OS
features and platform completeness. The Product Owner makes the few decisions
that matter and does not relay work between providers.

## Differentiators

Three, not six. Evidence-gated completion, a decision inbox and execution
packages already exist in Paperclip, so they are not rebuilt as ADP
differentiators.

1. **Mesh and replay.** A per-Issue execution graph of agent seats, messages,
   runs and outcomes, with replay, from real run events only.
2. **GitHub as the review and merge system of record.** No ADP or Paperclip
   projection becomes a competing approval or merge authority.
3. **Task continuation across providers.** Stable task identity and evidence
   across failures, restarts and Claude Code or Codex attempts. Cross-provider task continuation is being discussed upstream in Paperclip, and I plan to test it; it is not claimed as exclusive to ADP.

## Steps

### 0. First generation, then reset — done

From July to November 2026, 140 of 244 merged pull requests in the product
repository, releases excluded, carried commits co-authored with Claude or Codex.
In November 2026 the platform was reset to a 25-file seed in its own
repository, with a protected `main` and required checks. Axiom stays a product
repository; its ADP copy is frozen.

### 1. Host activation — in progress

Rebuilt delivery path merged. Next: provision the host, deliver three real Issues unattended.

One host, one low-risk Issue at a time, no manual hand-offs.

* Done: push guard, change executor, App client, run record, driver.
* Open: host provisioning (`adp` user, rootless engine, key custody,
  resource limits) and the Product Owner decision on sharing the host with Paperclip; App
  private-key deployment; activation.
* Exit: three real Issues delivered this way, each with a code change, an open
  Pull Request with green required checks, a run record and a recorded count of
  manual interventions. Mock data or an agent's own report does not count.

### 2. Mesh Explorer — design first, real events first

Starts once step 1 produces real run events.

* Several materially different visual directions; the Product Owner picks
  one; build and iterate on screenshots of the real product.
* Driven by real run events from step 1. Fixtures are for tests only.
* The read side is modelled as run events with stable Issue, task, attempt,
  seat, message and artifact identifiers, so a later adapter can also read
  Paperclip events.
* Exit: the chosen design running over real execution events, with replay.

### 3. Independent review — later; the human still merges

Covers the reviewer parts of the first consumer's autonomous-delivery epic: other-vendor review and a bounded rework loop.

* A separately authorized reviewer agent may review and comment on Pull
  Requests. It gets no Product Owner authority and no merge capability.
* No unattended or delegated merge: a human merges by click.
* Not prerequisites: the autonomy grant, Authority merge, the agent council and the Authority cutover (paused, with no plan to resume).
* Exit: independent reviewer input on a real Pull Request.

### 4. Paperclip and cross-provider fallback — target

The fifth step. Designed, not built.

* The ADP plugin for Paperclip: an execution-mesh view, a "where you're needed"
  inbox across projects and an activity feed, all read-only over the run events
  from step 2.
* Task continuation across providers: Claude Code and Codex attempts share one
  task identity and one history (differentiator 3).
* ADP is designed as the delivery plane beneath Paperclip; the author plans to
  contribute upstream, and no contribution is claimed here. See the boundary in
  `ARCHITECTURE.md`.

### Later, unordered (all target)

* Evaluation and benchmarking (four planned increments, EV1 to EV4), advisory
  only.
* Supervised self-improvement, removal first.
* A dual-LLM split for the Planner, preceded by prompt-injection tests.
* An egress allowlist for the sandbox.

## Weekly proof

Reported once a week from GitHub and run records:

1. **Tasks merged**, with Pull Request links.
2. **Share delivered without manual intervention:** items that reached a green
   Pull Request with no human relay or repair between dispatch and green,
   divided by all items that reached a green Pull Request. Report both counts.
   A Product Owner merge click is not an intervention.
3. **Median Issue → green Pull Request time**, with the sample size and every
   excluded task.
4. **One short demo video** of the working factory. Label anything not built
   yet as unavailable; never fill it with fictional data.

Token counts, agent status messages, animations and governance artifacts do
not count as deliveries.

## Platform choice

Stay on GitHub. A desk review on 2026-11-11 (recorded in the first consumer's private roadmap) found no
demonstrated net benefit from moving to GitLab. Revisit if entitlements,
measured operator effort or cost, or required capabilities change.
