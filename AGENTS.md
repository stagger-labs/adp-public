# AGENTS.md

> This is a public snapshot. The rules below govern the private working repository.


Rules for every coding agent working in `stagger-labs/adp`.

ADP (Agentic Development Platform) is Stagger Labs' minimal code-delivery tool. This repository governs itself
through the lean process below. Its boundary was set by ADR-024 and ADR-025 in the first consumer, a private repository (summarised in `docs/decisions.md`; see `PROVENANCE.md`).

## How work is done

1. Every change starts from an Issue in this repository.
2. A coding agent implements it on a short-lived branch and opens a Pull Request
   into `main`.
3. CI must be green. The required checks are `go` and `secrets`.
4. The Product Owner reviews; a human merges, by click.

There are no plan revisions or separate approval records here: the gates are the pull request, the required checks and the human merge. Keep
changes small and focused: one Issue, one Pull Request.

Some changes need a separate Product Owner decision Issue before any work starts:

* adding or changing a credential;
* letting a runtime act on any repository;
* exposing anything to a network;
* changing a boundary invariant below.

## Boundary invariants

These are decided in the first consumer, a private repository (ADR-025, section 4; see `docs/decisions.md`). Changing one needs a new decision there, not a Pull Request here.

* a private repository, and no public control-plane endpoint;
* no secrets in Git, with a required CI scan over every introduced commit and
  over the tree;
* credentials used by agents or hosts for repository writes are never
  merge-capable or Product Owner-capable;
* the Product Owner's own credential is never used for an agent write;
* `main` is protected: a Pull Request is required, force push and deletion are
  blocked, and checks are required;
* a human merges, and today that is the Product Owner;
* one ADP runtime per repository;
* a separate approval before any ADP runtime acts on any repository;
* a separate approved Axiom consumer Issue before anything acts on, or is activated against, the first consumer's repository.

## Writing to this repository

* Agents push with git only, through the repository deploy key
  `adp-seed-deploy`. It has write access to this repository and no API access.
* Never push to `main` and never force push.
* Before every push, run both secret scans and stop on any finding:
  * `gitleaks git . --redact --log-opts="origin/main..HEAD"`;
  * `gitleaks dir . --redact`.
* `.gitleaksignore` holds exact, reviewed fingerprints only. Never add a rule-
  or path-wide exclusion.
* If a real secret is ever pushed, stop. The secret is rotated before anything
  else.
* Every automated push goes through `internal/adp/writeguard`. It allows only
  `stagger-labs/adp` and `feature/<issue>-<topic>` branches, and it builds the
  one allowed refspec `<commit>:refs/heads/<branch>`. Never build a refspec by
  hand.

## Code

* Go, standard library first. A new module dependency needs a reason in its
  Pull Request.
* Run `gofmt`, `go vet ./...` and `go test -race ./...` before opening a Pull
  Request.
* Comments explain why, not what.
* The provider sandbox (`internal/adp/providertransport`) is a security
  boundary. Do not weaken any of these without a Product Owner decision Issue:
  * no shell in the child;
  * a read-only root;
  * dropped capabilities;
  * the nonces and the held start;
  * the `implement` profile allowlist.
