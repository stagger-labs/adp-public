package driver

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stagger-labs/adp/internal/adp/agentcontract"
	"github.com/stagger-labs/adp/internal/adp/change"
	"github.com/stagger-labs/adp/internal/adp/ghapp"
	"github.com/stagger-labs/adp/internal/adp/providertransport"
	"github.com/stagger-labs/adp/internal/adp/runrecord"
)

const (
	base    = "1111111111111111111111111111111111111111"
	commit1 = "2222222222222222222222222222222222222222"
	commit2 = "3333333333333333333333333333333333333333"
)

type fakeProvider struct {
	staged   []providertransport.ContextArtifact
	requests []agentcontract.TaskRequest
	state    agentcontract.TaskState
}

func (p *fakeProvider) StageContext(taskID, digest, workspace, contract string, artifact providertransport.ContextArtifact) error {
	if digest != artifact.EvidenceDigest || contract == "" || workspace == "" {
		return errors.New("bad stage")
	}
	p.staged = append(p.staged, artifact)
	return nil
}
func (p *fakeProvider) StartTask(_ context.Context, r agentcontract.TaskRequest) (agentcontract.TaskHandle, error) {
	p.requests = append(p.requests, r)
	return agentcontract.TaskHandle{TaskID: r.TaskID}, nil
}
func (p *fakeProvider) ObserveTask(context.Context, agentcontract.TaskHandle, int64) (agentcontract.Observation, error) {
	return agentcontract.Observation{Snapshot: agentcontract.TaskSnapshot{State: p.state}}, nil
}
func (p *fakeProvider) CancelTask(context.Context, agentcontract.TaskHandle) (agentcontract.TaskSnapshot, error) {
	return agentcontract.TaskSnapshot{}, nil
}
func (p *fakeProvider) Deliverable(string) (string, bool) { return "Changed X.\n@someone ping", true }

type fakeGitHub struct {
	issues   []ghapp.Issue
	openPull map[string]bool
	opened   []string
	body     string
	checks   map[string][][]ghapp.CheckRun // per sha, one answer per poll
	comments []string
}

func (g *fakeGitHub) OpenIssues(context.Context, string) ([]ghapp.Issue, error) { return g.issues, nil }
func (g *fakeGitHub) FindOpenPullRequest(_ context.Context, _ int, branch string) (ghapp.PullRequest, bool, error) {
	return ghapp.PullRequest{}, g.openPull[branch], nil
}
func (g *fakeGitHub) OpenPullRequest(_ context.Context, _ int, branch, title, body string) (ghapp.PullRequest, error) {
	g.opened = append(g.opened, branch+"|"+title)
	g.body = body
	return ghapp.PullRequest{Number: 50, URL: "https://github.com/stagger-labs/adp/pull/50"}, nil
}
func (g *fakeGitHub) CheckRuns(_ context.Context, sha string) ([]ghapp.CheckRun, error) {
	answers := g.checks[sha]
	if len(answers) == 0 {
		return nil, nil
	}
	answer := answers[0]
	if len(answers) > 1 {
		g.checks[sha] = answers[1:]
	}
	return answer, nil
}
func (g *fakeGitHub) JobLogTail(context.Context, int64) (string, error) {
	return "--- FAIL: TestX", nil
}
func (g *fakeGitHub) Comment(_ context.Context, _ int, body string) error {
	g.comments = append(g.comments, body)
	return nil
}

type fakeChanges struct {
	t        *testing.T
	remote   map[string]string
	commits  []string
	parents  []string
	pushes   []string
	prepErr  error
	workRoot string
}

func (c *fakeChanges) Fetch(context.Context) (string, error) { return base, nil }
func (c *fakeChanges) RemoteHead(_ context.Context, branch string) (string, error) {
	return c.remote[branch], nil
}
func (c *fakeChanges) Materialize(_ context.Context, _, attempt string) (string, error) {
	dir := filepath.Join(c.workRoot, attempt)
	return dir, os.Mkdir(dir, 0o700)
}
func (c *fakeChanges) Prepare(_ context.Context, r change.Request) (change.Prepared, error) {
	if c.prepErr != nil {
		return change.Prepared{}, c.prepErr
	}
	c.parents = append(c.parents, r.Parent)
	next := c.commits[0]
	c.commits = c.commits[1:]
	return change.Prepared{Commit: next}, nil
}
func (c *fakeChanges) Push(_ context.Context, issue int, branch, commit, expected string) error {
	if c.remote[branch] != expected {
		return &change.Error{Code: change.CodeExpectedHead}
	}
	c.remote[branch] = commit
	c.pushes = append(c.pushes, branch+"@"+commit)
	return nil
}

type memRecords struct{ all []runrecord.Record }

func (m *memRecords) Append(r runrecord.Record) error {
	m.all = append(m.all, r)
	return nil
}

func green() []ghapp.CheckRun {
	return []ghapp.CheckRun{{Name: "go", Status: "completed", Conclusion: "success"}, {Name: "secrets", Status: "completed", Conclusion: "success"}}
}
func red() []ghapp.CheckRun {
	return []ghapp.CheckRun{{ID: 9, Name: "go", Status: "completed", Conclusion: "failure"}, {Name: "secrets", Status: "completed", Conclusion: "success"}}
}
func pending() []ghapp.CheckRun { return []ghapp.CheckRun{{Name: "go", Status: "in_progress"}} }

type rig struct {
	d   *Driver
	p   *fakeProvider
	g   *fakeGitHub
	c   *fakeChanges
	rec *memRecords
}

func newRig(t *testing.T) *rig {
	p := &fakeProvider{state: agentcontract.TaskStateCompleted}
	g := &fakeGitHub{
		issues:   []ghapp.Issue{{Number: 7, Title: "Add X", Body: "please"}},
		openPull: map[string]bool{},
		checks:   map[string][][]ghapp.CheckRun{},
	}
	c := &fakeChanges{t: t, remote: map[string]string{}, commits: []string{commit1, commit2}, workRoot: t.TempDir()}
	rec := &memRecords{}
	d, err := New(Settings{
		Label: "adp-ready", Topic: "adp", Provider: "claude-code", MaxTurns: 40,
		TaskDeadline: time.Hour, CheckTimeout: time.Hour, PollInterval: time.Second,
	}, p, g, c, rec)
	if err != nil {
		t.Fatal(err)
	}
	d.sleep = func(context.Context, time.Duration) error { return nil }
	return &rig{d: d, p: p, g: g, c: c, rec: rec}
}

func TestADeliveryGoesGreenWithoutRepair(t *testing.T) {
	r := newRig(t)
	r.g.checks[commit1] = [][]ghapp.CheckRun{pending(), green()}
	out, err := r.d.RunOnce(context.Background())
	if err != nil || out.Outcome != runrecord.Green || out.Issue != 7 || out.Pull != 50 {
		t.Fatalf("out=%+v err=%v", out, err)
	}
	if strings.Join(r.c.pushes, ",") != "feature/7-adp@"+commit1 {
		t.Fatalf("pushes = %v", r.c.pushes)
	}
	if r.g.opened[0] != "feature/7-adp|Add X (#7)" {
		t.Fatalf("opened = %v", r.g.opened)
	}
	if !strings.HasPrefix(r.g.body, "Closes #7") || strings.Contains(r.g.body, "@someone") {
		t.Fatalf("body = %q", r.g.body)
	}
	grant := r.p.requests[0].ExecutionGrant
	if len(grant.AllowedOperations) != 1 || grant.AllowedOperations[0] != providertransport.OperationImplement || grant.NetworkPolicy != "none" {
		t.Fatalf("grant = %+v", grant)
	}
	last := r.rec.all[len(r.rec.all)-1]
	if last.Outcome != runrecord.Green || last.Pull != 50 || last.Checks["go"] != "success" || last.Repairs != 0 || last.Base != base {
		t.Fatalf("record = %+v", last)
	}
	if len(r.g.comments) != 0 {
		t.Fatalf("a green delivery commented: %v", r.g.comments)
	}
	entries, _ := os.ReadDir(r.c.workRoot)
	if len(entries) != 0 {
		t.Fatal("the work tree was left behind")
	}
}

func TestRedChecksGetExactlyOneRepairOnThePullRequestHead(t *testing.T) {
	r := newRig(t)
	r.g.checks[commit1] = [][]ghapp.CheckRun{red()}
	r.g.checks[commit2] = [][]ghapp.CheckRun{green()}
	out, err := r.d.RunOnce(context.Background())
	if err != nil || out.Outcome != runrecord.Green {
		t.Fatalf("out=%+v err=%v", out, err)
	}
	if strings.Join(r.c.parents, ",") != base+","+commit1 {
		t.Fatalf("parents = %v", r.c.parents)
	}
	if strings.Join(r.c.pushes, ",") != "feature/7-adp@"+commit1+",feature/7-adp@"+commit2 {
		t.Fatalf("pushes = %v", r.c.pushes)
	}
	repairContext := r.p.staged[1].Sections
	if body := repairContext[len(repairContext)-1].Body; body != "--- FAIL: TestX" {
		t.Fatalf("repair context = %q", body)
	}
	if len(r.g.opened) != 1 {
		t.Fatal("a repair opened a second Pull Request")
	}
	if last := r.rec.all[len(r.rec.all)-1]; last.Repairs != 1 || len(last.Commits) != 2 {
		t.Fatalf("record = %+v", last)
	}
}

func TestStillRedAfterTheRepairStopsAndTellsTheIssue(t *testing.T) {
	r := newRig(t)
	r.g.checks[commit1] = [][]ghapp.CheckRun{red()}
	r.g.checks[commit2] = [][]ghapp.CheckRun{red()}
	out, err := r.d.RunOnce(context.Background())
	if out.Outcome != runrecord.Red || codeOf(err) != "checks_red" {
		t.Fatalf("out=%+v err=%v", out, err)
	}
	if len(r.p.requests) != 2 {
		t.Fatalf("%d agent runs, want 2", len(r.p.requests))
	}
	if len(r.g.comments) != 1 || !strings.Contains(r.g.comments[0], "checks_red") {
		t.Fatalf("comments = %v", r.g.comments)
	}
}

func TestARefusedChangeIsBlockedAndPushesNothing(t *testing.T) {
	r := newRig(t)
	r.c.prepErr = &change.Error{Code: change.CodeHardDenied, Detail: ".github/x"}
	out, err := r.d.RunOnce(context.Background())
	if out.Outcome != runrecord.Blocked || out.Code != change.CodeHardDenied || err == nil {
		t.Fatalf("out=%+v err=%v", out, err)
	}
	if len(r.c.pushes) != 0 || len(r.g.opened) != 0 {
		t.Fatal("a refused change was pushed or opened")
	}
}

func TestAFailedAgentStops(t *testing.T) {
	r := newRig(t)
	r.p.state = agentcontract.TaskStateFailed
	out, _ := r.d.RunOnce(context.Background())
	if out.Outcome != runrecord.Failed || len(r.c.pushes) != 0 {
		t.Fatalf("out=%+v pushes=%v", out, r.c.pushes)
	}
}

func TestPickSkipsIssuesAlreadyInFlight(t *testing.T) {
	r := newRig(t)
	r.g.issues = []ghapp.Issue{{Number: 3, Title: "a"}, {Number: 4, Title: "b"}, {Number: 5, Title: "c"}}
	r.g.openPull["feature/3-adp"] = true
	r.c.remote["feature/4-adp"] = commit2
	r.g.checks[commit1] = [][]ghapp.CheckRun{green()}
	out, err := r.d.RunOnce(context.Background())
	if err != nil || out.Issue != 5 {
		t.Fatalf("out=%+v err=%v", out, err)
	}

	idle := newRig(t)
	idle.g.issues = nil
	if out, err := idle.d.RunOnce(context.Background()); err != nil || out.Issue != 0 || len(idle.rec.all) != 0 {
		t.Fatalf("idle run: out=%+v err=%v records=%d", out, err, len(idle.rec.all))
	}
}

func TestChecksThatNeverSettleTimeOut(t *testing.T) {
	r := newRig(t)
	r.d.settings.CheckTimeout = time.Minute
	clock := time.Now()
	r.d.now = func() time.Time { clock = clock.Add(20 * time.Second); return clock }
	r.g.checks[commit1] = [][]ghapp.CheckRun{pending()}
	out, err := r.d.RunOnce(context.Background())
	if codeOf(err) != "checks_timeout" || out.Outcome != runrecord.Failed {
		t.Fatalf("out=%+v err=%v", out, err)
	}
}
