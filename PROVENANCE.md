# Provenance

This repository was seeded from the first consumer (Axiom), a private repository, under ADR-025. Git history was not imported; the first consumer keeps it. This public snapshot starts a new history; the seed commit below cannot be opened from here.

| Item | Value |
|---|---|
| Source repository | the first consumer, a private repository |
| Seed commit | `5ed871c4d41923352247ca0eabdda29167623e82` (in the source repository; contains the ADR-025 merge) |
| Seeded files | 25, listed below |
| Rewrite | Go import prefix only: `"github.com/stagger-labs/axiom/` → `"github.com/stagger-labs/adp/` |
| Files changed by the rewrite | 6, listed below; the other 19 are byte-identical |

Architecture decisions: ADR-014, ADR-017, ADR-023, ADR-024 and ADR-025, summarised in
[docs/decisions.md](docs/decisions.md).

`https://github.com/stagger-labs/axiom/...` URLs inside tests and fixtures are
data about records of the private source repository. They cannot be opened from
here and were left unchanged.

## After the seed

The seeded files were byte-identical to the source at the seed commit. Since
then one seeded file changed (`internal/adp/providertransport/claudecode.go`:
the deadline cause is recorded before the child is killed) and these were
added: `internal/adp/writeguard`, `internal/adp/change`, `internal/adp/ghapp`,
`internal/adp/runrecord`, `internal/adp/driver` and `cmd/adp-driver`.

## Seeded files

* `infra/adp/provider-runtime/Dockerfile`
* `infra/adp/provider-runtime/managed-settings.json`
* `internal/adp/agentcontract/contract.go`
* `internal/adp/agentcontract/contract_test.go`
* `internal/adp/agentcontract/testdata/interrupted-v1.json`
* `internal/adp/agentcontract/testdata/unsupported-error-v1.json`
* `internal/adp/agentcontract/testdata/valid-v1.json`
* `internal/adp/provider/adapter.go`
* `internal/adp/provider/doc.go`
* `internal/adp/providertransport/claudecode.go`
* `internal/adp/providertransport/claudecode_test.go`
* `internal/adp/providertransport/conformance_test.go`
* `internal/adp/providertransport/container.go`
* `internal/adp/providertransport/container_test.go`
* `internal/adp/providertransport/doc.go`
* `internal/adp/providertransport/host.go`
* `internal/adp/providertransport/host_test.go`
* `internal/adp/providertransport/live_host_test.go`
* `internal/adp/providertransport/lock_unix.go`
* `internal/adp/providertransport/lock_windows.go`
* `internal/adp/providertransport/marker.go`
* `internal/adp/providertransport/marker_test.go`
* `internal/adp/providertransport/testdata/canary/main.go`
* `scripts/adp-provider-init/main.go`
* `scripts/adp-provider-init/main_test.go`

## Changed by the rewrite

* `internal/adp/provider/adapter.go`
* `internal/adp/providertransport/claudecode.go`
* `internal/adp/providertransport/claudecode_test.go`
* `internal/adp/providertransport/conformance_test.go`
* `internal/adp/providertransport/container.go`
* `internal/adp/providertransport/live_host_test.go`

## Not seeded

* The 38 tests of `internal/adp/provider` depend on helpers in packages that
  were not seeded: `workflow`, `githubcontext` and `runtime`. Only `doc.go` and
  `adapter.go` were seeded. They hold the adapter contract, the feature
  constants and the `Backing` type, and the `providertransport` tests exercise
  them.
* Not seeded, and staying frozen in the first consumer:
  * the `workflow` resolver, the Authority Service, `cutover` and Postgres
    persistence;
  * `githubread`, `ghretrieve`, `orchestrator`, `runtime` and `writeguard`;
  * `adp-continue`, `workflow-handoff`, `adp-decide`, `adp-reviewer-publish`
    and `adp-authority-shadow`;
  * `repository-write-guard`, `apps/adp-authority` and `database/adp`.

## Test parity at the seed commit

| Package | Source | adp |
|---|---:|---:|
| `internal/adp/agentcontract` | 6 | 6 |
| `internal/adp/providertransport` | 87 | 87 |
| `scripts/adp-provider-init` (Linux only) | 15 test functions | 15 test functions |
| `internal/adp/provider` | 38 | 0 (see above) |

## Verify

Run from the root of this repository, with a clone of the private source repository at `$SOURCE` (not available in this
public snapshot; kept as a record of how the seed was verified; byte identity holds
only at the seed commit):

```bash
SEED=5ed871c4d41923352247ca0eabdda29167623e82
# V-3 byte identity: every seeded file equals the source after the import rewrite.
grep '^\* `' PROVENANCE.md | sed -n '/^\* `infra/,/^\* `scripts\/adp-provider-init\/main_test.go`/p' | tr -d '*` ' | sort -u | while read -r f; do
  git -C "$SOURCE" show "$SEED:$f" | sed 's#"github.com/stagger-labs/axiom/#"github.com/stagger-labs/adp/#g' | cmp -s - "$f" || echo "DIFF $f"
done
# V-1 import closure and modules.
go list -deps ./... | grep stagger-labs/axiom   # prints nothing
go list -m all                                   # prints only github.com/stagger-labs/adp
```
