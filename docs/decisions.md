# Decisions this repository rests on

Short public summaries of architecture decisions recorded in the first
consumer, a private repository. They are paraphrased from the decision records,
which cannot be opened from here. The numbering is the consumer's. Where a
decision no longer applies to this repository, the summary says so.

## ADR-014: the Agentic Development Platform

ADP is an engineering platform architecture, not a tool policy for one AI
provider: providers are replaceable implementation details, and engineering
knowledge, governance and decisions belong to the platform. The records on
GitHub (Issues, Pull Requests, reviews, CI) are authoritative; labels and
status fields are only coordination. Progress is proven by deterministic checks
the agent cannot tamper with, work runs isolated and least-privilege, and an
implementing agent is never the only reviewer, approver or merger of its own
work. Autonomy grows by gated steps; the minimum baseline before an autonomous
code change is an isolated non-root workspace, no standing secrets, restricted
network egress, validation outside the agent, budgets outside the model and an
append-only evidence record. Extraction into a separate repository was deferred
with criteria (changed later by ADR-024).

## ADR-017: orchestration runtime and authority boundary

Designs an orchestration MVP of two logical services: an Orchestrator (events,
task attempts, minimal context packs, guarded feature-branch operations) and an
Authority Service that alone holds a merge-capable credential and makes at most
one exact-head merge call. GitHub stays authoritative; runtime state is
recoverable and can never grant approval. Provider processes never receive
Product Owner or merge credentials. It defines the provider-neutral task
contract (`adp.agent-contract/v1`, which separates what an adapter can do from
what a task is allowed to do) and the host boundary for running a provider in a
container: pinned CLI and image, held start, per-attempt mount nonces,
credential fingerprint, read-only root, dropped capabilities. This repository
keeps the contract and the container boundary; the Authority Service and its
cutover are not part of it and were paused in the consumer.

## ADR-018: evaluation and benchmarking

Native deterministic checks (build, lint, tests, schema validation) are the only
blocking layer. Model-graded evaluation is advisory by default and can never
approve, merge or create authority. Evaluation records are versioned and carry
dataset, rubric, evaluator and model versions and digests, and stay separate
from the outcome of the work they evaluate. A model judge counts only after
calibration against human-labelled references. Tools are replaceable adapters
behind ADP-owned interfaces; no hosted service is a core dependency.

## ADR-021: tested merge result for parallel merges

Adds a per-branch mode in which a merge may proceed on the evidence that
GitHub's test merge of the approved head with the current base tip passed CI,
instead of requiring the pull request branch to be synced. The approved head
never changes, so review and approval stay valid. It is switched on only for a
branch after the Authority cutover, and the release branch is refused. It
assumes an Authority merge path and is not built here.

## ADR-022: decision-triggered Authority continuation

After the cutover and a separate activation authorization, a merge approval the
Product Owner signs "for execution" leads to an Authority merge with no further
human step. A new signed statement version carries an explicit execution field,
and the trigger applies only to branches listed in trusted policy. It assumes
the Authority Service and is not built here.

## ADR-023: writable Implementer execution

Adds an `implement` execution profile next to the read-only `observe` profile.
The agent gets one fresh per-attempt work tree, extracted with `git archive` so
it holds no `.git`, plus the edit, write and multi-edit tools and nothing that
runs a command; the permission mode is `acceptEdits`, never a bypass. The host
validates the finished tree with git plumbing before anything is pushed: no
denied path, no symlink or gitlink, bounded files and patch size, non-empty. It
commits with an App bot identity and pushes one refspec to one branch per
Issue. The host never executes repository code. The git credential is a deploy
key (no API access), the API credential is a GitHub App, and no Product Owner
identity exists on the host.

## ADR-024: extraction of ADP into its own repository

Moves ADP development out of the product repository into a separate private
repository, replacing the "second consumer" criterion with a Product Owner
roadmap decision. The consumer keeps a frozen copy of its tooling (security fixes
and blocking defects only, ported here within the week). At most one ADP
runtime acts on a repository, and a runtime built here acts on nothing until a
separately approved Issue names its target and activation. The new repository
runs a lean process: Issue, coding agent, Pull Request, green CI, Product Owner
merge; no secrets in Git; nothing exposed publicly. Its seeding procedure was
superseded by ADR-025.

## ADR-025: minimal seed and self-governance

Seeds this repository with exactly 25 files (the provider sandbox and the task
contract), copied byte for byte apart from the Go import prefix, and lets the
repository govern its own content, CI and further porting. The boundary
invariants stay decided in the consumer and are listed in `AGENTS.md`: a private
working repository with no public endpoint; no secrets in Git with a required
scan; agent credentials never merge-capable and the Product Owner's credential
never used for an agent write; a protected `main` with required checks; a human merging, today the Product Owner; one runtime per repository with separate
approval before it acts.

## Decision for the public snapshot

This repository is a public snapshot of a private working repository. The
ADR-025 invariant "a private repository" applies to the working repository,
which stays private: it alone takes writes from agents and holds Issues,
decision records and credentials. The snapshot is code and documents only, with
no credentials, Issues, pull requests or history from the working repository.
It has no listener and is not a runtime, no ADP runtime acts on it, and the push
guard targets only the working repository. The other invariants apply to it too,
including a protected `main`. Only the owner refreshes it: an export of the
working repository's `main` that passes the secret scans, an identifier check
and a manual review, merged as a pull request. Automation or agent writes to the
snapshot need a new decision. Revisit if the snapshot accepts outside
contributions, if the working repository becomes public, or if any other
invariant changes.
