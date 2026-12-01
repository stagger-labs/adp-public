# ADP (Agentic Development Platform)

ADP is a design, with working parts, for a governed delivery path for AI coding agents: a labelled GitHub Issue is meant to go in and a Pull Request with green required checks to come out. A coding agent edits a copy of the code inside a locked-down container; deterministic host code validates the change, pushes it and opens the Pull Request.
A human merges. ADP is designed as the delivery plane beneath Paperclip, an open-source agent control plane; I plan to contribute upstream, and nothing here integrates with Paperclip yet.

**This is a public snapshot** of a private working repository, exported on 2026-12-01. History starts here. The Go module path and the push-guard constant refer to the private working repository; this snapshot is for reading and for running the tests.

**Status:** Second generation. In the first version, inside the product repository, 140 of 244 merged pull requests carried commits co-authored with Claude or Codex (July to November 2026, releases excluded). This repository is its rebuilt core: the delivery path is built and covered by tests; its first run on a host is the next step.

Architecture, built versus target, drawn: [docs/architecture.html](docs/architecture.html) (open the file locally, or serve `/docs` with GitHub Pages). Prose: [ARCHITECTURE.md](ARCHITECTURE.md) and [ROADMAP.md](ROADMAP.md). The decisions behind it: [docs/decisions.md](docs/decisions.md).

## What works today

The tests are unit and golden; in this repository the full path has not yet run against the real CLI, GitHub and a host. Each item below exists in code and has tests. The tests use fakes and a canary container image: the real agent CLI and a real GitHub are never contacted. The live suite runs the canary on a real container engine in CI. The Sandbox and Task contract rows were carried over from the first generation of this same project (the 25-file seed listed in `PROVENANCE.md`, with one later fix in `claudecode.go`).

| Piece | What it does | Code |
|---|---|---|
| Driver | Takes the oldest labelled Issue that has neither an open Pull Request nor a remote branch, runs one attempt, opens the Pull Request, waits for the required checks, repairs once with the failing log tails, comments on the Issue when a run stops short of green | `internal/adp/driver`, `cmd/adp-driver` |
| Sandbox | Starts the pinned agent CLI in a container: non-root, read-only root, all capabilities dropped, resource limits, held start, per-attempt mount nonces, credential fingerprint. Two profiles: read-only `observe`, and `implement` with one writable work tree | `internal/adp/providertransport`, `scripts/adp-provider-init`, `infra/adp/provider-runtime` |
| Task contract | Versioned, provider-neutral request, handle, observation and error shapes | `internal/adp/agentcontract` |
| Change executor | Extracts the work tree with `git archive` (no `.git`), refuses symlinks, gitlinks and hard-denied paths, bounds files and patch size, builds the commit with git plumbing | `internal/adp/change` |
| Push guard | One repository constant, one branch shape, one non-forced refspec; the push is checked against the expected head and read back | `internal/adp/writeguard`, `change.Push` |
| GitHub App client | Reads Issues, checks and job logs, opens Pull Requests, comments; every request is checked against an exact method and path allowlist, and merge, review and edit calls are refused | `internal/adp/ghapp` |
| Run record | One append-only JSON Lines record per attempt state | `internal/adp/runrecord` |
| CI | A `go` job (gofmt, vet, build, `go test -race`, no third-party module) and a `secrets` job (gitleaks over every introduced commit and the tree) | `.github/workflows/ci.yml` |

## Design principles

Each principle has a pointer to the code and, where one exists, the test that proves it.

1. **Held-start verification before the agent runs.** The agent's container is created frozen with only a protected init running; the host checks the mounts, per-attempt nonces, credential fingerprint and boundary, and releases it only after that. *Built.* Code: `scripts/adp-provider-init/main.go`, `internal/adp/providertransport/container.go`. Tests: `TestHeldInitPresentsTheHandshakeAndStartsNothingOnEOF` and `TestAWrongByteOrNonceFileRefusesTheRelease` (the init), `TestStartProtocolOrdersEveryStepBeforeTheRelease` (against a fake engine); `TestLiveHeldContainerRunsOnlyTheInitUntilReleased` runs a canary image on a real engine in CI.
2. **The agent cannot edit the sandbox, the push guard, the change executor or CI.** The host refuses a change that touches CI, the sandbox (image recipe, init and transport), the push guard, the change executor or `.gitleaksignore`, and refuses symlinks, nested repositories, attribute files and oversize changes. *Built.* Code: `HardDenied`, `scanWorktree` and `validate` in `internal/adp/change/change.go`. Test: `TestPrepareRefusals` covers the CI, sandbox and `.gitleaksignore` paths and the structural and size refusals; the other denied prefixes are in code only. The rest of the control code (`internal/adp/driver/`, `ghapp/`, `agentcontract/`, `provider/`, `runrecord/`, `cmd/`, `AGENTS.md`, `CLAUDE.md`, `go.mod`, `.gitignore`) is not on that list, and today it is protected only by the required CI checks, by the host not running the pull request's code, and by the human merge, which no agent credential can perform (review before the merge is policy, not a ruleset rule).
3. **Three credentials, none able to merge.** A deploy key for git, a GitHub App for pull requests and CI reads, and an inference key mounted read-only; the App client refuses merge, review and edit requests. *Built, with a limit:* the App-client refusal is tested; that the deploy key cannot call the API, and the ruleset on `main`, are repository settings that no test covers. Code: `allowed` in `internal/adp/ghapp/ghapp.go`. Test: `TestTheAllowlistRefusesMergesReviewsAndEdits`.
4. **GitHub is the only state.** An Issue is eligible only if it has neither an open pull request nor a remote branch, and the driver keeps nothing but the run record, so a re-run finds its own work. *Built.* Code: `pick` in `internal/adp/driver/driver.go`. Test: `TestPickSkipsIssuesAlreadyInFlight`.
5. **Removal-first governance.** The first version's ADP code was about 104,000 lines, tests included (a figure from a private October 2026 assessment; it cannot be checked here); this repository's Go code is 13,804 lines, tests included. The rules live in one file, `AGENTS.md`. *Built:* the reset. *Target:* a CI-enforced line budget for `AGENTS.md`. No test proves this one; the count is `find . -name '*.go' | xargs cat | wc -l`.

## What does not exist yet

* Evaluations of agent output (the design: deterministic checks block, model-graded evaluation only advises).
* Step-level tracing of an attempt; only per-attempt run records exist.
* Memory across attempts or Issues.
* Prompt-injection tests. Untrusted text reaches the agent in the Issue and in CI log tails; no test tries to subvert it.
* An egress allowlist: the container's network is a named bridge, not a restricted one.
* Packaged deployment: there is an example configuration (`cmd/adp-driver/example.json`) and a runtime image recipe, no installer and no service files.
* A run on a host: no unattended delivery has happened.
* **Open item:** no test proves the agent's Read tool cannot reach the provider key path. The key is staged in a tmpfs file with mode 0400 and the agent runs as the same user id, so the design relies on the CLI's tool restrictions, not on file permissions.
* Planner and reviewer agents, the agent graph, run events, the execution-mesh view, a second provider (Codex) and task continuation across providers, the Paperclip plugin.
* An approved-path check: the change executor enforces a hard-denied list and bounds, not a per-Issue file scope.
* No bound on retries across runs: an attempt that stops before the push leaves no branch and no pull request, so `pick` selects the same Issue on the next run.
* A count of manual interventions: the run record has the field, nothing sets it.
* A run on arm64: the live sandbox suite runs on x86_64 CI runners only.

## Safety model

| Boundary | How it is enforced | Where to read it |
|---|---|---|
| The agent has no shell | The implement profile adds only `Edit`, `Write` and `MultiEdit` to the read-only allowlist; shell, task, web fetch and search tools are refused; permission mode is `acceptEdits`, never a bypass | `claudecode.go`: `implementEditTools`, `mutationTools`, `implementPermissionArgs` |
| The container is confined | `--read-only`, `--cap-drop ALL`, `no-new-privileges`, non-root user, pid, memory and cpu limits, private ipc and cgroup namespaces, a closed environment | `container.go`: `confinementArgs` |
| Nothing starts unverified | The container is created held; the init reports mount nonces, the credential fingerprint and the boundary before a single release byte is written; a lost driver closes stdin and the container dies | `providertransport/doc.go`, `scripts/adp-provider-init/main.go` |
| The agent cannot edit the sandbox, the push guard, the change executor or CI | The host refuses changes to CI, the sandbox (image recipe, init and transport), the push guard, the change executor and `.gitleaksignore`; the rest of the control code is not on this list (see Design principles) | `change.go`: `HardDenied` |
| The host runs no repository code | The work tree is read through git plumbing; tests run only in CI | `change.go`: `scanWorktree`, `stage`, `validate` |
| One way to push | Exactly one refspec form, never forced; the remote head is checked before the push and read back after | `writeguard.go`: `Refspec`; `change.go`: `Push` |
| Main branch | Pull request and two checks required, no force push, no bypass; no agent credential can merge; a human merges | `ghapp.go`: `allowed`; `ghapp_test.go`: `TestTheAllowlistRefusesMergesReviewsAndEdits`; repository settings |
| No secrets in Git | gitleaks over every introduced commit and the whole tree, as a required check | `.github/workflows/ci.yml` |

The provider API key is mounted read-only and served to the CLI through a helper; it is kept out of the child's environment, arguments and records. No test shows what an agent's own read tool can reach inside the container; see the missing prompt-injection tests above.

## How to verify this in ten minutes

Needs Go 1.26 or later and a checkout of this repository.

1. Run the checks (about 30 seconds):

```bash
gofmt -l .                               # prints nothing
go vet ./...
go test -race -count=1 ./...             # every package ok
go test -list . ./... | grep -c '^Test'  # 139: the tests that run by default
find . -name '*.go' | xargs cat | wc -l  # 13804
```

2. Run the proofs from "Design principles" one by one:

```bash
go test -race -count=1 -run 'TestHeldInit|TestAWrongByteOrNonceFile' ./scripts/adp-provider-init/
go test -race -count=1 -run TestStartProtocolOrdersEveryStepBeforeTheRelease ./internal/adp/providertransport/
go test -race -count=1 -run TestPrepareRefusals ./internal/adp/change/
go test -race -count=1 -run TestTheAllowlistRefusesMergesReviewsAndEdits ./internal/adp/ghapp/
go test -race -count=1 -run TestPickSkipsIssuesAlreadyInFlight ./internal/adp/driver/
```

3. Read these five files first, in this order:
   1. `internal/adp/writeguard/writeguard.go`: the push guard.
   2. `internal/adp/change/change.go`: `HardDenied`, `validate` and `Push`.
   3. `internal/adp/ghapp/ghapp.go`: the request allowlist.
   4. `internal/adp/driver/driver.go`: the loop and the single repair.
   5. `internal/adp/providertransport/doc.go`: the sandbox design, in prose.

## Run the tests

Go 1.26 or later. There are no third-party modules.

```bash
gofmt -l .
go vet ./...
go build ./...
go test -race ./...
```

`go test` runs 139 tests; 14 more sit behind the `adp_live_host` tag and need a rootless container engine (see `.github/workflows/provider-host.yml` for the setup CI uses):

```bash
go test -tags adp_live_host -run TestLive ./internal/adp/providertransport/
```

## Built and target, by layer

The seven planes of the target design. Built exists in code; target is designed, not built. Details and the agent graph are in [ARCHITECTURE.md](ARCHITECTURE.md).

| Plane | Built | Target |
|---|---|---|
| 1. Factory definition | `AGENTS.md` rules, `implement` profile allowlist, driver bounds | Rules under a CI-enforced line budget; a compiled spine where profiles may only add reviewers and narrow bounds |
| 2. Intake and surfaces | A labelled GitHub Issue | Tasks scheduled by Paperclip (needs a decision) |
| 3. Context and knowledge | Issue text, rules and failing CI log tails, quoted with no authority | A dual-LLM split for a future Planner; linked-document context packs |
| 4. Deterministic control plane | Driver: one Issue at a time, GitHub as state, one repair | Agent-graph evaluator: Planner, plan gate, Implementer, reviewers |
| 5. Execution and compute | Hardened sandbox with held start, Claude Code harness, provider-neutral task contract | Codex lane, task continuation across providers, egress allowlist |
| 6. Verification and authority | Host change validation, push guard, required CI, Product Owner merge | Scope check against an approved plan, other-vendor reviewers, plan gate |
| 7. Data, evaluation, learning | Append-only run record per attempt | Run events, mesh replay, advisory evaluation, supervised self-improvement, outcome metrics |

## Glossary

**Product Owner.** The one human who decides what is built. Here: the repository owner. A human merges; no credential used by an agent or the host can merge or act as the Product Owner.

**Gates (in this repository).** The pull request, the required checks and the human merge. There are no other approval records.

**Held start.** The container is created frozen, with only a protected init process running. The host verifies the mounts, the per-attempt nonces, the credential fingerprint and the container boundary, and only then writes one release byte; if the driver disappears first, the container's stdin closes and nothing starts.

**Network policy `none`.** A field of the task grant, and the only value the transport accepts. It means the task is granted no network tool (no web fetch or search); it does not cut the container's network. The container runs on a dedicated bridge with open egress, which the model API needs, and an egress allowlist is not built.

## How this was built

The decisions and the acceptance criteria are mine. The code was written with AI coding agents. The tests and the write guard are the acceptance bar: nothing counts as done unless the tests pass in CI and every push goes through the guard.

**How the first-generation count is made.** The count in Status is taken from co-authorship trailers and the Codex author identity. The 14 release pull requests, which promote the development branch to `main`, are left out because they repeat commits already counted. Two of the 244 are branch-sync pull requests whose commits are also counted in other pull requests; without them the count is 138 of 242. The first Claude trailer appears on 8 July 2026, so earlier pull requests are undercounted. "Co-authored" means the agent is named as co-author of a commit.

## License

MIT, see [LICENSE](LICENSE).
