// Package driver is ADP's thin orchestrator: one Issue at a time, from a labelled
// Issue to a non-draft Pull Request with green required checks, with at most
// one repair. It holds no state of its own beyond the run record; GitHub (the
// Issue, the branch, the Pull Request) is the state, so a re-run finds its own
// work. The Product Owner merges; nothing here can.
package driver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/stagger-labs/adp/internal/adp/agentcontract"
	"github.com/stagger-labs/adp/internal/adp/change"
	"github.com/stagger-labs/adp/internal/adp/ghapp"
	"github.com/stagger-labs/adp/internal/adp/providertransport"
	"github.com/stagger-labs/adp/internal/adp/runrecord"
	"github.com/stagger-labs/adp/internal/adp/writeguard"
)

// Provider is the sandboxed coding agent (providertransport.Adapter).
type Provider interface {
	StageContext(taskID, authorityDigest, workspace, outputContract string, artifact providertransport.ContextArtifact) error
	StartTask(ctx context.Context, request agentcontract.TaskRequest) (agentcontract.TaskHandle, error)
	ObserveTask(ctx context.Context, handle agentcontract.TaskHandle, cursor int64) (agentcontract.Observation, error)
	CancelTask(ctx context.Context, handle agentcontract.TaskHandle) (agentcontract.TaskSnapshot, error)
	Deliverable(taskID string) (string, bool)
}

// GitHub is the App client (ghapp.Client).
type GitHub interface {
	OpenIssues(ctx context.Context, label string) ([]ghapp.Issue, error)
	FindOpenPullRequest(ctx context.Context, issue int, branch string) (ghapp.PullRequest, bool, error)
	OpenPullRequest(ctx context.Context, issue int, branch, title, body string) (ghapp.PullRequest, error)
	CheckRuns(ctx context.Context, sha string) ([]ghapp.CheckRun, error)
	JobLogTail(ctx context.Context, jobID int64) (string, error)
	Comment(ctx context.Context, number int, body string) error
}

// Changes is the host-side change executor (change.Executor).
type Changes interface {
	Fetch(ctx context.Context) (string, error)
	RemoteHead(ctx context.Context, branch string) (string, error)
	Materialize(ctx context.Context, sha, attempt string) (string, error)
	Prepare(ctx context.Context, request change.Request) (change.Prepared, error)
	Push(ctx context.Context, issue int, branch, commit, expectedHead string) error
}

// Records is the run record (runrecord.Store).
type Records interface {
	Append(record runrecord.Record) error
}

// Settings bound one run.
type Settings struct {
	// Label marks the Issues the driver may take. The Product Owner sets it.
	Label string
	// Topic names every branch: feature/<issue>-<topic>.
	Topic        string
	Provider     string
	MaxTurns     int
	TaskDeadline time.Duration
	CheckTimeout time.Duration
	PollInterval time.Duration
}

// RequiredChecks are the checks main requires.
var RequiredChecks = []string{"go", "secrets"}

// Driver runs one delivery per RunOnce.
type Driver struct {
	settings Settings
	provider Provider
	github   GitHub
	changes  Changes
	records  Records
	now      func() time.Time
	sleep    func(context.Context, time.Duration) error
}

// New wires a driver.
func New(settings Settings, provider Provider, github GitHub, changes Changes, records Records) (*Driver, error) {
	if settings.Label == "" || settings.Provider == "" || settings.MaxTurns <= 0 ||
		settings.TaskDeadline <= 0 || settings.CheckTimeout <= 0 || settings.PollInterval <= 0 {
		return nil, errors.New("driver settings are incomplete")
	}
	if _, err := writeguard.BranchFor(1, settings.Topic); err != nil {
		return nil, fmt.Errorf("branch topic: %w", err)
	}
	return &Driver{
		settings: settings, provider: provider, github: github, changes: changes, records: records,
		now: time.Now, sleep: sleepContext,
	}, nil
}

func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// Outcome of one RunOnce.
type Outcome struct {
	// Issue is 0 when there was nothing to do.
	Issue   int
	Pull    int
	Outcome runrecord.Outcome
	Code    string
}

// Failure is a typed stop. Code is stable for the run record.
type Failure struct {
	Code   string
	Detail string
}

func (f *Failure) Error() string { return f.Code + ": " + f.Detail }

func fail(code, detail string) error { return &Failure{Code: code, Detail: detail} }

func codeOf(err error) string {
	var failure *Failure
	if errors.As(err, &failure) {
		return failure.Code
	}
	if code := change.CodeOf(err); code != "" {
		return code
	}
	var adapterErr *agentcontract.AdapterError
	if errors.As(err, &adapterErr) {
		return adapterErr.Envelope.Code
	}
	return "driver_error"
}

// attempt is one delivery in flight; it accumulates the run record.
type attempt struct {
	record runrecord.Record
	issue  ghapp.Issue
}

// RunOnce takes the oldest eligible Issue, delivers it, and returns. It does
// nothing when no labelled Issue is waiting.
func (d *Driver) RunOnce(ctx context.Context) (Outcome, error) {
	issue, branch, err := d.pick(ctx)
	if err != nil || issue.Number == 0 {
		return Outcome{}, err
	}
	a := &attempt{issue: issue, record: runrecord.Record{
		Issue: issue.Number, Attempt: fmt.Sprintf("i%d-%s", issue.Number, d.now().UTC().Format("20060102T150405Z")),
		Provider: d.settings.Provider, Branch: branch, Outcome: runrecord.Running,
	}}
	if err := d.records.Append(a.record); err != nil {
		return Outcome{}, err
	}
	outcome, runErr := d.deliver(ctx, a)
	a.record.Outcome = outcome
	if runErr != nil {
		a.record.Code = codeOf(runErr)
	}
	a.record.Time = time.Time{}
	if err := d.records.Append(a.record); err != nil && runErr == nil {
		runErr = err
	}
	if outcome != runrecord.Green {
		// The Product Owner learns of a stop where they look: on the Issue.
		_ = d.github.Comment(context.WithoutCancel(ctx), issue.Number, fmt.Sprintf(
			"ADP attempt `%s` stopped: `%s` (outcome `%s`). Nothing was merged.", a.record.Attempt, a.record.Code, outcome))
	}
	return Outcome{Issue: issue.Number, Pull: a.record.Pull, Outcome: outcome, Code: a.record.Code}, runErr
}

// pick returns the oldest labelled Issue whose branch has neither an open Pull
// Request nor a remote head: those are delivered or need a person.
func (d *Driver) pick(ctx context.Context) (ghapp.Issue, string, error) {
	issues, err := d.github.OpenIssues(ctx, d.settings.Label)
	if err != nil {
		return ghapp.Issue{}, "", err
	}
	for _, issue := range issues {
		branch, err := writeguard.BranchFor(issue.Number, d.settings.Topic)
		if err != nil {
			continue
		}
		if _, found, err := d.github.FindOpenPullRequest(ctx, issue.Number, branch); err != nil {
			return ghapp.Issue{}, "", err
		} else if found {
			continue
		}
		if head, err := d.changes.RemoteHead(ctx, branch); err != nil {
			return ghapp.Issue{}, "", err
		} else if head != "" {
			continue
		}
		return issue, branch, nil
	}
	return ghapp.Issue{}, "", nil
}

func (d *Driver) deliver(ctx context.Context, a *attempt) (runrecord.Outcome, error) {
	base, err := d.changes.Fetch(ctx)
	if err != nil {
		return runrecord.Failed, err
	}
	a.record.Base = base
	commit, summary, err := d.implement(ctx, a, base, a.record.Attempt, nil)
	if err != nil {
		return blockedOrFailed(err), err
	}
	if err := d.changes.Push(ctx, a.issue.Number, a.record.Branch, commit, ""); err != nil {
		return runrecord.Blocked, err
	}
	a.record.Commits = append(a.record.Commits, commit)
	pull, err := d.github.OpenPullRequest(ctx, a.issue.Number, a.record.Branch, pullTitle(a.issue), pullBody(a, summary))
	if err != nil {
		return runrecord.Failed, err
	}
	a.record.Pull, a.record.PullURL = pull.Number, pull.URL
	if err := d.records.Append(a.record); err != nil {
		return runrecord.Failed, err
	}

	verdict, runs, err := d.waitChecks(ctx, a, commit)
	if err != nil || verdict == ghapp.Green {
		return outcomeOf(verdict), err
	}

	// One repair: the same agent, on the Pull Request head, with the failing
	// checks' log tails as context.
	a.record.Repairs++
	logs := d.failureContext(ctx, runs)
	repaired, _, err := d.implement(ctx, a, commit, a.record.Attempt+"-r1", logs)
	if err != nil {
		return blockedOrFailed(err), err
	}
	if err := d.changes.Push(ctx, a.issue.Number, a.record.Branch, repaired, commit); err != nil {
		return runrecord.Blocked, err
	}
	a.record.Commits = append(a.record.Commits, repaired)
	verdict, _, err = d.waitChecks(ctx, a, repaired)
	if err != nil {
		return runrecord.Failed, err
	}
	if verdict != ghapp.Green {
		return runrecord.Red, fail("checks_red", "the required checks failed after one repair")
	}
	return runrecord.Green, nil
}

func outcomeOf(v ghapp.Verdict) runrecord.Outcome {
	if v == ghapp.Green {
		return runrecord.Green
	}
	return runrecord.Failed
}

// blockedOrFailed separates a boundary refusal (the change or the guard said
// no: a person should look) from an execution failure.
func blockedOrFailed(err error) runrecord.Outcome {
	if change.CodeOf(err) != "" && change.CodeOf(err) != change.CodeGit {
		return runrecord.Blocked
	}
	return runrecord.Failed
}

// waitChecks polls the required checks on sha until they settle or time out.
func (d *Driver) waitChecks(ctx context.Context, a *attempt, sha string) (ghapp.Verdict, []ghapp.CheckRun, error) {
	deadline := d.now().Add(d.settings.CheckTimeout)
	for {
		runs, err := d.github.CheckRuns(ctx, sha)
		if err != nil {
			return "", nil, err
		}
		verdict, _ := ghapp.Required(runs, RequiredChecks...)
		a.record.Checks = map[string]string{}
		for _, name := range RequiredChecks {
			a.record.Checks[name] = "pending"
			for _, run := range runs {
				if run.Name == name {
					if run.Status == "completed" {
						a.record.Checks[name] = run.Conclusion
					}
					break
				}
			}
		}
		if verdict != ghapp.Pending {
			return verdict, runs, nil
		}
		if !d.now().Before(deadline) {
			return "", nil, fail("checks_timeout", "the required checks did not settle in time")
		}
		if err := d.sleep(ctx, d.settings.PollInterval); err != nil {
			return "", nil, err
		}
	}
}

func (d *Driver) failureContext(ctx context.Context, runs []ghapp.CheckRun) []providertransport.ContextSection {
	var sections []providertransport.ContextSection
	for _, name := range RequiredChecks {
		for _, run := range runs {
			if run.Name != name {
				continue
			}
			if run.Status == "completed" && run.Conclusion != "success" {
				tail, err := d.github.JobLogTail(ctx, run.ID)
				if err != nil {
					tail = "(the job log could not be read)"
				}
				sections = append(sections, providertransport.ContextSection{
					Title:       fmt.Sprintf("Failed required check %q (log tail)", name),
					Pointer:     fmt.Sprintf("https://github.com/%s/actions/runs/jobs/%d", writeguard.Repository, run.ID),
					Attribution: "retrieved " + d.now().UTC().Format(time.RFC3339) + " via adp-orchestrator (read-only), untrusted log text",
					Body:        tail,
				})
			}
			break
		}
	}
	return sections
}

// implement runs the agent once on parent and returns the prepared commit and
// the agent's summary.
func (d *Driver) implement(ctx context.Context, a *attempt, parent, taskID string, extra []providertransport.ContextSection) (string, string, error) {
	dir, err := d.changes.Materialize(ctx, parent, taskID)
	if err != nil {
		return "", "", err
	}
	defer func() { _ = os.RemoveAll(dir) }()

	issueURL := fmt.Sprintf("https://github.com/%s/issues/%d", writeguard.Repository, a.issue.Number)
	sections := append([]providertransport.ContextSection{{
		Title:       fmt.Sprintf("Issue #%d: %s", a.issue.Number, a.issue.Title),
		Pointer:     issueURL,
		Attribution: "retrieved " + d.now().UTC().Format(time.RFC3339) + " via adp-orchestrator (read-only)",
		Body:        a.issue.Body,
	}, {
		Title:       "How to work",
		Pointer:     "adp:driver/instructions",
		Attribution: "ADP driver",
		Body:        instructions,
	}}, extra...)
	digest := evidenceDigest(parent, sections)
	artifact := providertransport.ContextArtifact{EvidenceDigest: digest, Sections: sections}
	if err := d.provider.StageContext(taskID, digest, dir, outputContract, artifact); err != nil {
		return "", "", err
	}
	request := agentcontract.TaskRequest{
		SchemaVersion: agentcontract.SchemaVersion,
		TaskID:        taskID,
		Workflow:      agentcontract.WorkflowRef{ID: fmt.Sprintf("issue-%d", a.issue.Number), Pointer: issueURL},
		Role:          "Implementer",
		Inputs:        []agentcontract.ResourcePointer{{URI: issueURL, Digest: digest}},
		ExecutionGrant: agentcontract.ExecutionGrant{
			AllowedOperations: []string{providertransport.OperationImplement}, WorkspaceRoots: []string{dir}, NetworkPolicy: "none",
		},
		Budget:         agentcontract.Budget{MaxTurns: d.settings.MaxTurns, MaxDurationSeconds: int64(d.settings.TaskDeadline / time.Second)},
		Deadline:       d.now().Add(d.settings.TaskDeadline).UTC().Format(time.RFC3339),
		IdempotencyKey: "start-" + taskID,
	}
	handle, err := d.provider.StartTask(ctx, request)
	if err != nil {
		return "", "", err
	}
	snapshot, err := d.finish(ctx, handle)
	if err != nil {
		return "", "", err
	}
	if snapshot.State != agentcontract.TaskStateCompleted {
		code := "provider_" + string(snapshot.State)
		if snapshot.TerminalError != nil {
			code = snapshot.TerminalError.Code
		}
		return "", "", fail(code, "the agent did not complete")
	}
	summary, _ := d.provider.Deliverable(taskID)
	prepared, err := d.changes.Prepare(ctx, change.Request{
		Parent: parent, Worktree: dir, Message: commitMessage(a.issue, parent != a.record.Base),
	})
	if err != nil {
		return "", "", err
	}
	return prepared.Commit, summary, nil
}

// finish polls the attempt to a terminal state. The transport enforces its own
// deadline on this path; the context bounds the driver's wait.
func (d *Driver) finish(ctx context.Context, handle agentcontract.TaskHandle) (agentcontract.TaskSnapshot, error) {
	for {
		observation, err := d.provider.ObserveTask(ctx, handle, 0)
		if err != nil {
			return agentcontract.TaskSnapshot{}, err
		}
		switch observation.Snapshot.State {
		case agentcontract.TaskStateCompleted, agentcontract.TaskStateFailed,
			agentcontract.TaskStateCancelled, agentcontract.TaskStateRejected:
			return observation.Snapshot, nil
		}
		if err := d.sleep(ctx, time.Second); err != nil {
			_, _ = d.provider.CancelTask(context.WithoutCancel(ctx), handle)
			return agentcontract.TaskSnapshot{}, err
		}
	}
}

func evidenceDigest(parent string, sections []providertransport.ContextSection) string {
	hash := sha256.New()
	hash.Write([]byte(parent))
	for _, s := range sections {
		for _, field := range []string{s.Title, s.Pointer, s.Body} {
			hash.Write([]byte{0})
			hash.Write([]byte(field))
		}
	}
	return "sha256:" + hex.EncodeToString(hash.Sum(nil))
}

const instructions = `You are working on one GitHub Issue of stagger-labs/adp, a Go repository.
The repository is checked out in your working directory without git metadata.
Edit files to resolve the Issue. Follow AGENTS.md in the repository.
Keep the change small and focused on this Issue. Run nothing: you have no shell.
You cannot change .github/, the provider sandbox, the provider runtime or init,
the write guard, the change executor or .gitleaksignore; a change there is refused.
Go code must be gofmt-formatted and pass go vet and go test -race.`

const outputContract = `When you are done, reply with a short plain-text summary of what you changed
and why, at most ten lines. It becomes part of the Pull Request description.`

func pullTitle(issue ghapp.Issue) string {
	title := strings.TrimSpace(strings.ReplaceAll(issue.Title, "\n", " "))
	if len(title) > 200 {
		title = title[:200]
	}
	return fmt.Sprintf("%s (#%d)", title, issue.Number)
}

func commitMessage(issue ghapp.Issue, repair bool) string {
	subject := pullTitle(issue)
	if repair {
		subject = fmt.Sprintf("Repair required checks (#%d)", issue.Number)
	}
	return fmt.Sprintf("%s\n\nCloses #%d\n", subject, issue.Number)
}

// pullBody quotes the agent's summary: it is provider text, so it is bounded
// and rendered inert rather than trusted as markup.
func pullBody(a *attempt, summary string) string {
	summary = strings.TrimSpace(summary)
	if len(summary) > 4000 {
		summary = summary[:4000] + "\n[truncated]"
	}
	var quoted strings.Builder
	for _, line := range strings.Split(summary, "\n") {
		quoted.WriteString("> " + strings.ReplaceAll(line, "@", "@​") + "\n")
	}
	if summary == "" {
		quoted.WriteString("> (the agent gave no summary)\n")
	}
	return fmt.Sprintf("Closes #%d\n\nAgent summary:\n\n%s\n---\nDelivered by the ADP driver, attempt `%s`. The Product Owner reviews and merges.\n",
		a.issue.Number, quoted.String(), a.record.Attempt)
}
