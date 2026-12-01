package providertransport

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stagger-labs/adp/internal/adp/agentcontract"
)

// plantedSecret stands in for a provider-side credential. Every durable surface
// this transport produces is scanned for it: it must appear in none of them.
const plantedSecret = "ghp_PLANTEDSECRETVALUE0123456789abcd"

// --- fixtures --------------------------------------------------------------

func testRig(t *testing.T) *rig {
	t.Helper()
	return newRigFor(t, HostLinux, nil)
}

func testArtifact() ContextArtifact {
	return ContextArtifact{
		EvidenceDigest: "sha256:" + strings.Repeat("d", 64),
		Sections: []ContextSection{{
			Title:       "Issue #402",
			Pointer:     "https://github.com/stagger-labs/axiom/issues/402",
			Attribution: "retrieved 2026-09-04T12:00:00Z (read-only)",
			Body:        "Bounded provider execution.",
		}},
	}
}

func testRequest(config Config) agentcontract.TaskRequest {
	return agentcontract.TaskRequest{
		SchemaVersion: agentcontract.SchemaVersion,
		TaskID:        "task-1",
		Workflow: agentcontract.WorkflowRef{
			ID: "issue-402", Pointer: "https://github.com/stagger-labs/axiom/issues/402",
		},
		Role:           "Implementer",
		Inputs:         []agentcontract.ResourcePointer{{URI: "https://github.com/stagger-labs/axiom/issues/402", Digest: "sha256:authority"}},
		ExecutionGrant: agentcontract.ExecutionGrant{AllowedOperations: []string{"observe"}, WorkspaceRoots: config.WorkspaceRoots, NetworkPolicy: "none"},
		Budget:         agentcontract.Budget{MaxTurns: 3, MaxDurationSeconds: 600},
		Deadline:       time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		IdempotencyKey: "start-task-1",
	}
}

func stage(t *testing.T, adapter *Adapter, config Config) {
	t.Helper()
	artifact := testArtifact()
	if err := adapter.StageContext("task-1", artifact.EvidenceDigest, config.WorkspaceRoots[0], testOutputContract, artifact); err != nil {
		t.Fatalf("stage context: %v", err)
	}
}

// testOutputContract stands in for the parent-generated deliverable contract.
const testOutputContract = "Expected output: one fenced json block with kind=implementation_report."

func codeOf(err error) string {
	var adapterErr *agentcontract.AdapterError
	if errors.As(err, &adapterErr) {
		return adapterErr.Envelope.Code
	}
	return ""
}

func (r *rig) start(t *testing.T) agentcontract.TaskHandle {
	t.Helper()
	stage(t, r.adapter, r.config)
	handle, err := r.adapter.StartTask(context.Background(), testRequest(r.config))
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	return handle
}

func waitDone(t *testing.T, adapter *Adapter, handle agentcontract.TaskHandle) agentcontract.Observation {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		observation, err := adapter.ObserveTask(context.Background(), handle, 0)
		if err != nil {
			t.Fatalf("observe: %v", err)
		}
		if observation.Snapshot.State == agentcontract.TaskStateCompleted ||
			observation.Snapshot.State == agentcontract.TaskStateFailed {
			return observation
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the attempt never reached a terminal state")
	return agentcontract.Observation{}
}

func startStreaming(t *testing.T, lines ...string) (*rig, agentcontract.TaskHandle) {
	t.Helper()
	r := testRig(t)
	handle := r.start(t)
	r.engine.emit(lines...)
	return r, handle
}

// --- activation and isolation ----------------------------------------------

// TestConstructionFailsClosedOnEveryActivationDefect walks each field of the
// activation contract and proves a defective activation yields no transport at
// all. A partially specified activation is not a weaker bound, it is none.
func TestConstructionFailsClosedOnEveryActivationDefect(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*Config)
	}{
		{"no host class", func(c *Config) { c.Host = "" }},
		{"unknown host class", func(c *Config) { c.Host = "freebsd" }},
		{"no CLI path", func(c *Config) { c.DockerCLIPath = "" }},
		{"relative CLI path", func(c *Config) { c.DockerCLIPath = "docker" }},
		{"no CLI digest", func(c *Config) { c.DockerCLIDigest = "" }},
		{"malformed CLI digest", func(c *Config) { c.DockerCLIDigest = "deadbeef" }},
		{"no endpoint", func(c *Config) { c.DockerHost = "" }},
		{"remote tcp endpoint", func(c *Config) { c.DockerHost = "tcp://10.0.0.5:2375" }},
		{"remote ssh endpoint", func(c *Config) { c.DockerHost = "ssh://operator@host" }},
		{"no engine id", func(c *Config) { c.EngineID = "" }},
		{"malformed image id", func(c *Config) { c.ImageID = "latest" }},
		{"malformed network id", func(c *Config) { c.NetworkID = "bridge" }},
		{"no key file", func(c *Config) { c.ProviderKeyFile = "" }},
		{"relative key file", func(c *Config) { c.ProviderKeyFile = "key" }},
		{"key file inside a workspace root", func(c *Config) { c.ProviderKeyFile = filepath.Join(c.WorkspaceRoots[0], "key") }},
		{"key file inside the state directory", func(c *Config) { c.ProviderKeyFile = filepath.Join(c.StateDir, "key") }},
		{"no credential fingerprint", func(c *Config) { c.CredentialFingerprint = "" }},
		{"malformed credential fingerprint", func(c *Config) { c.CredentialFingerprint = "abc" }},
		{"no rotate-by date", func(c *Config) { c.KeyRotateBy = time.Time{} }},
		{"no process limit", func(c *Config) { c.PidsLimit = 0 }},
		{"no memory limit", func(c *Config) { c.MemoryBytes = 0 }},
		{"no cpu limit", func(c *Config) { c.CPULimit = 0 }},
		{"no boundary proof digest", func(c *Config) { c.BoundaryProofDigest = "" }},
		{"no tool allowlist", func(c *Config) { c.ToolAllowlist = nil }},
		{"allowlist contains a file-mutation tool", func(c *Config) { c.ToolAllowlist = []string{"Read", "Write"} }},
		{"allowlist contains a command-running tool", func(c *Config) { c.ToolAllowlist = []string{"Read", "Bash"} }},
		{"no dispatchable roles", func(c *Config) { c.DispatchableRoles = nil }},
		{"no workspace roots", func(c *Config) { c.WorkspaceRoots = nil }},
		{"relative workspace root", func(c *Config) { c.WorkspaceRoots = []string{"workspace"} }},
		{"no state directory", func(c *Config) { c.StateDir = "" }},
		{"state inside the workspace", func(c *Config) { c.StateDir = filepath.Join(c.WorkspaceRoots[0], "state") }},
		{"a workspace root the mount syntax cannot carry", func(c *Config) { c.WorkspaceRoots = []string{c.WorkspaceRoots[0] + ",target=/etc"} }},
		{"a state directory the mount syntax cannot carry", func(c *Config) { c.StateDir += ",x" }},
		{"a key file the mount syntax cannot carry", func(c *Config) { c.ProviderKeyFile += ",readonly=false" }},
		{"no per-task deadline", func(c *Config) { c.PerTaskDeadline = 0 }},
		{"no output cap", func(c *Config) { c.MaxOutputBytes = 0 }},
		{"no context cap", func(c *Config) { c.MaxContextBytes = 0 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg, engine := testConfigFor(t, HostLinux)
			test.mutate(&cfg)
			if _, err := newAdapter(cfg, newTestController(cfg, engine), time.Now); err == nil {
				t.Fatal("a defective activation produced a live transport")
			}
		})
	}
}

// TestContainerCLIDigestDriftFailsClosed proves the pinned CLI is re-verified
// rather than trusted from approval time: at construction and again before
// every spawn.
func TestContainerCLIDigestDriftFailsClosed(t *testing.T) {
	cfg, engine := testConfigFor(t, HostLinux)
	drifted := newTestController(cfg, engine)
	drifted.digestOf = func(string) (string, error) { return "sha256:" + strings.Repeat("e", 64), nil }
	if _, err := newAdapter(cfg, drifted, time.Now); codeOf(err) != CodeExecutableDrift {
		t.Fatalf("construction err=%v, want %q", err, CodeExecutableDrift)
	}

	r := testRig(t)
	stage(t, r.adapter, r.config)
	r.control.digestOf = func(string) (string, error) { return "sha256:" + strings.Repeat("e", 64), nil }
	if _, err := r.adapter.StartTask(context.Background(), testRequest(r.config)); codeOf(err) != CodeExecutableDrift {
		t.Fatalf("start err=%v, want %q", err, CodeExecutableDrift)
	}
	if r.engine.runStarts != 0 {
		t.Fatal("a drifted CLI was used to launch a container")
	}
}

// TestLiveActivationIsRefusedWithoutRealHostEvidence proves New, the live
// constructor, never yields a transport from test-shaped activation input, and
// never leaves the state-root lock held after a refusal.
func TestLiveActivationIsRefusedWithoutRealHostEvidence(t *testing.T) {
	cfg, _ := testConfigFor(t, HostLinux)
	if _, err := New(cfg); err == nil {
		t.Fatal("live activation succeeded without a real engine")
	}
	release, err := acquireStateLock(cfg.StateDir)
	if err != nil {
		t.Fatalf("a refused activation left the state lock held: %v", err)
	}
	release()

	other := HostWindows
	if hostMatchesRuntime(HostWindows) {
		other = HostLinux
	}
	cfg.Host = other
	if _, err := New(cfg); codeOf(err) != CodeHostCapability {
		t.Fatalf("a host class that is not this host: err=%v, want %q", err, CodeHostCapability)
	}
}

// TestAbsentContainerCLIRefusesActivation covers the production constructor on
// a host class that matches this machine but names no pinned CLI.
func TestAbsentContainerCLIRefusesActivation(t *testing.T) {
	cfg, _ := testConfigFor(t, HostLinux)
	cfg.Host = map[string]HostClass{"linux": HostLinux, "darwin": HostMacOS, "windows": HostWindows}[goosName()]
	cfg.DockerCLIPath = filepath.Join(t.TempDir(), "docker-missing")
	if _, err := New(cfg); codeOf(err) != CodeExecutableDrift {
		t.Fatalf("err=%v, want %q", err, CodeExecutableDrift)
	}
}

// TestChildEnvironmentIsConstructedNotInherited asserts the child environment
// key by key. It is an allowlist, so a credential cannot reach the child by
// being forgotten in a filter.
func TestChildEnvironmentIsConstructedNotInherited(t *testing.T) {
	r := testRig(t)
	t.Setenv("GH_TOKEN", plantedSecret)
	t.Setenv("GITHUB_TOKEN", plantedSecret)
	t.Setenv("SSH_AUTH_SOCK", "/tmp/agent.sock")
	t.Setenv("ANTHROPIC_API_KEY", plantedSecret)
	r.start(t)
	keys := map[string]bool{}
	for _, entry := range r.engine.lastContainer().doc.Config.Env {
		key, value, found := strings.Cut(entry, "=")
		if !found {
			t.Fatalf("malformed environment entry %q", entry)
		}
		keys[key] = true
		if strings.Contains(value, plantedSecret) {
			t.Fatalf("a host credential reached the child environment: %s", key)
		}
		if excludedEnvironment(key) {
			t.Fatalf("the child environment carries excluded variable %q", key)
		}
	}
	for _, forbidden := range []string{"GH_TOKEN", "GITHUB_TOKEN", "SSH_AUTH_SOCK", "ANTHROPIC_API_KEY", "USERPROFILE"} {
		if keys[forbidden] {
			t.Fatalf("the child environment inherited %q", forbidden)
		}
	}
	for _, required := range []string{"GH_CONFIG_DIR", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "HOME", "ADP_ATTEMPT_ID"} {
		if !keys[required] {
			t.Fatalf("the child environment is missing the sandboxing key %q", required)
		}
	}
}

// TestLaunchIsPinnedAndCarriesNoSecret proves the fixed flag prefix is applied,
// the child is reduced by the CLI's own capability flags, and neither argv nor
// the container configuration carries the key.
func TestLaunchIsPinnedAndCarriesNoSecret(t *testing.T) {
	r := testRig(t)
	handle := r.start(t)
	doc := r.engine.lastContainer().doc
	joined := strings.Join(doc.Config.Cmd, " ")
	for _, required := range []string{"--print", "--output-format stream-json", "--verbose", "--safe-mode", "--restricted", "--tools Read,Grep,Glob", "--session-id", "--add-dir=/context"} {
		if !strings.Contains(joined, required) {
			t.Fatalf("argv is missing the pinned flag %q: %s", required, joined)
		}
	}
	if strings.Contains(joined, "--bare") {
		t.Fatal("--bare would make the CLI ignore its managed settings")
	}
	if strings.Count(joined, "--add-dir") != 1 {
		t.Fatalf("exactly one --add-dir is permitted: %s", joined)
	}
	for _, command := range r.engine.commands() {
		if strings.Contains(command, testKeyBytes) {
			t.Fatalf("key material reached a docker invocation: %s", command)
		}
	}
	if doc.Image != r.config.ImageID || doc.Config.User != containerUser {
		t.Fatalf("the container is not the pinned image as the fixed user: %s %s", doc.Image, doc.Config.User)
	}
	if got := doc.Config.Cmd[len(doc.Config.Cmd)-2]; got != "--add-dir="+contextMount {
		t.Fatalf("the per-task suffix moved: %q", got)
	}
	if !strings.Contains(joined, providerSessionID(handle.ProviderTaskID)) {
		t.Fatalf("--session-id is not the derived version-5 UUID: %s", joined)
	}
	if strings.Contains(joined, handle.ProviderTaskID) {
		t.Fatal("the raw 64-hex marker id reached --session-id")
	}
	if doc.Config.WorkingDir != workspaceMount {
		t.Fatalf("working directory = %q, want the mounted workspace", doc.Config.WorkingDir)
	}
}

// TestRoleOutsideTheActivationPolicyIsRefused proves the dispatchable set is
// enforced at the transport too, not only by the driver that chose the role.
func TestRoleOutsideTheActivationPolicyIsRefused(t *testing.T) {
	r := testRig(t)
	stage(t, r.adapter, r.config)
	request := testRequest(r.config)
	request.Role = "Merge Executor"
	if _, err := r.adapter.StartTask(context.Background(), request); codeOf(err) != CodeActivationInvalid {
		t.Fatalf("err=%v, want %q", err, CodeActivationInvalid)
	}
	if r.engine.runStarts != 0 {
		t.Fatal("a role outside the activation policy reached a spawn")
	}
}

// TestPastRotateByDateRefusesEverySpawn proves custody has an end: a key past
// its rotate-by date cannot be used until a new activation binds a new one.
func TestPastRotateByDateRefusesEverySpawn(t *testing.T) {
	r := testRig(t)
	stage(t, r.adapter, r.config)
	r.adapter.now = func() time.Time { return r.config.KeyRotateBy.Add(time.Second) }
	if _, err := r.adapter.StartTask(context.Background(), testRequest(r.config)); codeOf(err) != CodeActivationInvalid {
		t.Fatalf("err=%v, want %q", err, CodeActivationInvalid)
	}
	if r.engine.runStarts != 0 {
		t.Fatal("an expired key reached a spawn")
	}
}

// --- context artifact ------------------------------------------------------

// TestContextArtifactIsDigestBoundRedactedAndCapped covers the delivery
// contract: stale evidence is refused before any execution, credential-shaped
// content never reaches the filesystem, an oversized artifact fails closed
// rather than truncating, and every section is attributed.
func TestContextArtifactIsDigestBoundRedactedAndCapped(t *testing.T) {
	r := testRig(t)
	adapter, config := r.adapter, r.config
	artifact := testArtifact()

	t.Run("stale evidence is refused", func(t *testing.T) {
		if err := adapter.StageContext("task-1", "sha256:"+strings.Repeat("f", 64), config.WorkspaceRoots[0], testOutputContract, artifact); codeOf(err) != CodeContextStale {
			t.Fatalf("err=%v, want %q", err, CodeContextStale)
		}
	})

	t.Run("an unattributed section is refused", func(t *testing.T) {
		bad := testArtifact()
		bad.Sections[0].Attribution = ""
		if err := adapter.StageContext("task-1", bad.EvidenceDigest, config.WorkspaceRoots[0], testOutputContract, bad); codeOf(err) != CodeContextMissing {
			t.Fatalf("err=%v, want %q", err, CodeContextMissing)
		}
	})

	t.Run("an oversized artifact fails closed", func(t *testing.T) {
		big := testArtifact()
		big.Sections[0].Body = strings.Repeat("x", config.MaxContextBytes+1)
		if err := adapter.StageContext("task-1", big.EvidenceDigest, config.WorkspaceRoots[0], testOutputContract, big); codeOf(err) != CodeContextTooLarge {
			t.Fatalf("err=%v, want %q", err, CodeContextTooLarge)
		}
	})

	t.Run("a workspace outside every root is refused", func(t *testing.T) {
		if err := adapter.StageContext("task-1", artifact.EvidenceDigest, t.TempDir(), testOutputContract, artifact); codeOf(err) != CodeActivationInvalid {
			t.Fatalf("err=%v, want %q", err, CodeActivationInvalid)
		}
	})

	t.Run("content is redacted before it is written", func(t *testing.T) {
		planted := testArtifact()
		planted.Sections[0].Body = "token: " + plantedSecret
		rendered := planted.render()
		if strings.Contains(rendered, plantedSecret) {
			t.Fatal("a credential-shaped value survived into the artifact body")
		}
		if !strings.Contains(rendered, Redacted) {
			t.Fatal("the planted credential was not redacted")
		}
		if !strings.Contains(rendered, planted.Sections[0].Pointer) {
			t.Fatal("the artifact section lost its source pointer")
		}
	})
}

// TestSpawnRequiresAFreshMaterializedContextArtifact proves the two halves the
// review required: no spawn without an artifact, and the artifact is
// materialized read-only into the single mounted directory and removed on
// terminalization.
func TestSpawnRequiresAFreshMaterializedContextArtifact(t *testing.T) {
	r := testRig(t)
	if _, err := r.adapter.StartTask(context.Background(), testRequest(r.config)); codeOf(err) != CodeContextMissing {
		t.Fatalf("unstaged start err=%v, want %q", err, CodeContextMissing)
	}
	if r.engine.runStarts != 0 {
		t.Fatal("a spawn happened without a context artifact")
	}

	handle := r.start(t)
	contextDir := filepath.Join(r.config.StateDir, "context", handle.ProviderTaskID)
	entries, err := os.ReadDir(contextDir)
	if err != nil {
		t.Fatalf("context directory err=%v", err)
	}
	names := map[string]bool{}
	for _, entry := range entries {
		names[entry.Name()] = true
	}
	if len(names) != 2 || !names[contextFileName] || !names[contextNonceName] {
		t.Fatalf("context directory holds %v, want the artifact and its own nonce", names)
	}
	for _, root := range r.config.WorkspaceRoots {
		if within(root, contextDir) {
			t.Fatal("the context artifact was materialized inside a checkout")
		}
	}
	mounted := r.engine.lastContainer().mounts[contextMount]
	if mounted != contextDir {
		t.Fatalf("the mounted context directory = %q, want %q", mounted, contextDir)
	}

	r.engine.emit(`{"type":"assistant"}`, `{"type":"result","subtype":"success"}`)
	waitDone(t, r.adapter, handle)
	if _, err := os.Stat(contextDir); !os.IsNotExist(err) {
		t.Fatalf("the ephemeral context artifact survived terminalization: %v", err)
	}
}

// --- stream handling -------------------------------------------------------

// TestStreamCompletesAndCountsTurns proves turn boundaries are counted from the
// observed stream, since the pinned CLI has no turns flag to delegate to.
func TestStreamCompletesAndCountsTurns(t *testing.T) {
	r, handle := startStreaming(t,
		`{"type":"system","subtype":"init"}`,
		`{"type":"assistant"}`,
		`{"type":"assistant"}`,
		`{"type":"result","subtype":"success"}`,
	)
	observation := waitDone(t, r.adapter, handle)
	if observation.Snapshot.State != agentcontract.TaskStateCompleted {
		t.Fatalf("state = %q, want completed", observation.Snapshot.State)
	}
	run, err := r.adapter.execution(handle)
	if err != nil {
		t.Fatal(err)
	}
	if run.turns != 2 {
		t.Fatalf("turns = %d, want 2", run.turns)
	}
	// Events are contiguous from 1 and the snapshot cursor is the total, which
	// is what the runtime's observation validation requires.
	for i, event := range observation.Events {
		if event.Cursor != int64(i+1) {
			t.Fatalf("event %d has cursor %d", i, event.Cursor)
		}
	}
	if observation.Snapshot.EventCursor != int64(len(observation.Events)) {
		t.Fatalf("snapshot cursor %d, events %d", observation.Snapshot.EventCursor, len(observation.Events))
	}
}

// TestTurnBudgetIsEnforcedAtExactlyMaxTurns proves the budget kills at the
// boundary rather than one turn late.
func TestTurnBudgetIsEnforcedAtExactlyMaxTurns(t *testing.T) {
	// MaxTurns is 3 in the fixture; a fourth assistant turn must terminate.
	r, handle := startStreaming(t,
		`{"type":"assistant"}`, `{"type":"assistant"}`, `{"type":"assistant"}`,
		`{"type":"assistant"}`,
		`{"type":"result","subtype":"success"}`,
	)
	observation := waitDone(t, r.adapter, handle)
	if observation.Snapshot.State != agentcontract.TaskStateFailed ||
		observation.Snapshot.TerminalError == nil ||
		observation.Snapshot.TerminalError.Code != CodeTurnBudgetExceeded {
		t.Fatalf("snapshot = %+v, want the typed turn-budget failure", observation.Snapshot)
	}
	if r.engine.liveCount() != 0 {
		t.Fatal("exceeding the turn budget left the container running")
	}
}

// TestOversizedAndMalformedStreamsFailClosed proves the byte cap flags rather
// than silently truncating, and that unparseable output is a typed failure
// rather than a partially believed observation.
func TestOversizedAndMalformedStreamsFailClosed(t *testing.T) {
	t.Run("byte cap", func(t *testing.T) {
		r := testRig(t)
		handle := r.start(t)
		big := fmt.Sprintf(`{"type":"assistant","filler":%q}`, strings.Repeat("x", r.config.MaxOutputBytes+1))
		r.engine.emit(big)
		observation := waitDone(t, r.adapter, handle)
		if observation.Snapshot.State != agentcontract.TaskStateFailed {
			t.Fatalf("state = %q, want failed", observation.Snapshot.State)
		}
		run, _ := r.adapter.execution(handle)
		if !run.truncated {
			t.Fatal("the byte cap did not flag truncation")
		}
	})

	t.Run("malformed stream", func(t *testing.T) {
		r, handle := startStreaming(t, `this is not json`)
		observation := waitDone(t, r.adapter, handle)
		if observation.Snapshot.TerminalError == nil || observation.Snapshot.TerminalError.Code != CodeStreamMalformed {
			t.Fatalf("terminal error = %+v, want %q", observation.Snapshot.TerminalError, CodeStreamMalformed)
		}
	})

	t.Run("stream ends without a result", func(t *testing.T) {
		r, handle := startStreaming(t, `{"type":"assistant"}`)
		r.engine.exit()
		observation := waitDone(t, r.adapter, handle)
		if observation.Snapshot.State != agentcontract.TaskStateFailed {
			t.Fatal("a stream that ended with no terminal result was not failed")
		}
	})
}

// TestNothingProviderControlledReachesDurableOutput plants a credential-shaped
// value in the provider's own error text and proves no durable field carries it.
func TestNothingProviderControlledReachesDurableOutput(t *testing.T) {
	r, handle := startStreaming(t, `{"type":"result","subtype":"error_`+plantedSecret+`"}`)
	observation := waitDone(t, r.adapter, handle)
	rendered := fmt.Sprintf("%+v", observation)
	if strings.Contains(rendered, plantedSecret) {
		t.Fatalf("a planted credential reached durable output: %s", rendered)
	}
}

// --- read-only workspace ---------------------------------------------------

// TestCompletedAttemptRequiresACleanWorkspaceReadBack is the third independent
// enforcement of the read-only workspace: even a provider that completed
// successfully cannot terminalize completed if tracked content changed.
func TestCompletedAttemptRequiresACleanWorkspaceReadBack(t *testing.T) {
	r := testRig(t)
	handle := r.start(t)
	r.control.gitStatus = func(string) (string, error) { return " M tracked.go\n", nil }
	r.engine.emit(`{"type":"assistant"}`, `{"type":"result","subtype":"success"}`)
	observation := waitDone(t, r.adapter, handle)
	if observation.Snapshot.State != agentcontract.TaskStateFailed ||
		observation.Snapshot.TerminalError == nil ||
		observation.Snapshot.TerminalError.Code != CodeWorkspaceMutated {
		t.Fatalf("snapshot = %+v, want the typed workspace-mutation failure", observation.Snapshot)
	}
}

// TestTheToolAllowlistCannotContainAMutationTool restates the allowlist half of
// the read-only workspace as an explicit contract over the vocabulary.
func TestTheToolAllowlistCannotContainAMutationTool(t *testing.T) {
	for _, tool := range []string{"Write", "Edit", "MultiEdit", "NotebookEdit", "Bash", "Task", "WebFetch"} {
		cfg, engine := testConfigFor(t, HostLinux)
		cfg.ToolAllowlist = []string{"Read", tool}
		if _, err := newAdapter(cfg, newTestController(cfg, engine), time.Now); err == nil {
			t.Fatalf("allowlist containing %q produced a live transport", tool)
		}
	}
}

// --- start protocol and recovery -------------------------------------------

// TestStartProtocolOrdersEveryStepBeforeTheRelease proves the container is
// created held, its identity is durable before the provider can run, the probe
// precedes the release, and the release is last.
func TestStartProtocolOrdersEveryStepBeforeTheRelease(t *testing.T) {
	r := testRig(t)
	handle := r.start(t)

	var order []string
	for _, command := range r.engine.commands() {
		fields := strings.Fields(command)
		switch {
		case fields[0] == "ps":
			order = append(order, "sweep")
		case fields[0] == "run" && fields[1] == "--interactive":
			order = append(order, "held-run")
		case fields[0] == "run" && fields[len(fields)-1] == "probe":
			order = append(order, "probe")
		case fields[0] == "inspect":
			order = append(order, "inspect")
		}
	}
	wantPrefix := []string{"info", "sweep", "held-run", "inspect"}
	_ = wantPrefix
	indexOf := func(name string) int {
		for i, entry := range order {
			if entry == name {
				return i
			}
		}
		return -1
	}
	if !(indexOf("sweep") < indexOf("held-run") && indexOf("held-run") < indexOf("inspect") && indexOf("inspect") < indexOf("probe")) {
		t.Fatalf("start order = %v, want sweep, held run, inspect, probe", order)
	}

	record, found, err := r.adapter.markers.load(handle.ProviderTaskID)
	if err != nil || !found {
		t.Fatalf("marker found=%v err=%v", found, err)
	}
	if record.State != markerRunning || record.ContainerID == "" || record.EngineID != r.config.EngineID {
		t.Fatalf("marker after start = %+v, want a running marker bound to its container and engine", record)
	}
	if record.ContainerID != r.engine.lastContainer().doc.ID {
		t.Fatal("the marker names a different container than the one that was started")
	}
	if record.ArgvDigest == "" {
		t.Fatalf("marker lost its argv digest: %+v", record)
	}
	if !r.engine.lastContainer().wasReleasedWithin(2 * time.Second) {
		t.Fatal("the provider was never released")
	}
}

// TestSecondSpawnForTheSameAttemptIsRefused proves the durable marker, not
// in-memory state, is what prevents a duplicate provider attempt.
func TestSecondSpawnForTheSameAttemptIsRefused(t *testing.T) {
	r := testRig(t)
	r.start(t)
	before := r.engine.runStarts
	stage(t, r.adapter, r.config)
	if _, err := r.adapter.StartTask(context.Background(), testRequest(r.config)); codeOf(err) != CodeSecondSpawnRefused {
		t.Fatalf("err=%v, want %q", err, CodeSecondSpawnRefused)
	}
	if r.engine.runStarts != before {
		t.Fatal("the refused start still created a container")
	}
}

// TestUnclaimedContainerBlocksEverySpawn proves the labeled-container invariant:
// a leaked container is removed, and no attempt proceeds until the engine reads
// back clean on a later pass.
func TestUnclaimedContainerBlocksEverySpawn(t *testing.T) {
	r := testRig(t)
	stage(t, r.adapter, r.config)
	r.engine.plant(strings.Repeat("9", 64))
	if _, err := r.adapter.StartTask(context.Background(), testRequest(r.config)); codeOf(err) != CodeUnclaimedProcess {
		t.Fatalf("err=%v, want %q", err, CodeUnclaimedProcess)
	}
	if r.engine.runStarts != 0 {
		t.Fatal("a spawn proceeded while an unclaimed container existed")
	}
	if r.engine.hasContainer(attemptName(strings.Repeat("9", 64))) {
		t.Fatal("the leaked container was not removed")
	}
	// The engine now reads back clean, so the attempt may proceed.
	if _, err := r.adapter.StartTask(context.Background(), testRequest(r.config)); err != nil {
		t.Fatalf("start after a clean sweep: %v", err)
	}
}

// TestFailedStartStepsLeaveNothingRunning walks the injected fault points of the
// start protocol and proves each one removes what it created and refuses.
func TestFailedStartStepsLeaveNothingRunning(t *testing.T) {
	for _, test := range []struct {
		name   string
		break_ func(*rig)
	}{
		{"docker run fails", func(r *rig) { r.engine.runErr = errors.New("run failed") }},
		{"the init never presents its handshake", func(r *rig) {
			r.engine.holdSilently = true
			r.control.handshakeTimeout = 50 * time.Millisecond
		}},
		{"the handshake is malformed", func(r *rig) { r.engine.badHandshake = true }},
		{"the boundary drifts", func(r *rig) { r.engine.drift = func(d *inspectDoc) { d.HostConfig.UsernsMode = "host" } }},
		{"the managed-state probe fails", func(r *rig) { r.engine.probeErr = errors.New("probe failed") }},
		{"the managed-state probe reports a remote policy", func(r *rig) { r.engine.probeRemote = "loaded" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := testRig(t)
			stage(t, r.adapter, r.config)
			test.break_(r)
			handle, err := r.adapter.StartTask(context.Background(), testRequest(r.config))
			if err == nil {
				t.Fatal("a broken start step still produced a handle")
			}
			if len(r.engine.containers) > 0 && r.engine.liveCount() != 0 {
				t.Fatal("a created container was left running after the failure")
			}
			if r.engine.hasContainer(attemptName(handle.ProviderTaskID)) {
				t.Fatal("a failed start left its container behind")
			}
			if c := r.engine.lastContainerOrNil(); c != nil && c.wasReleased() {
				t.Fatal("a failed start released the provider")
			}
			id := markerID("task-1", "start-task-1", "start-task-1")
			if _, statErr := os.Stat(filepath.Join(r.config.WorkspaceRoots[0], workspaceNonceName(id))); !os.IsNotExist(statErr) {
				t.Fatalf("a failed start left its workspace nonce: %v", statErr)
			}
		})
	}
}

// TestRecoveryResolvesMarkersWithoutSpawning proves recovery is exactly that:
// it resolves every durable marker to a disposition from the bound engine,
// removes the resolved ones, keeps the unprovable one, and never launches.
func TestRecoveryResolvesMarkersWithoutSpawning(t *testing.T) {
	r := testRig(t)
	engineID := r.config.EngineID
	intent := testMarker(markerID("task-a", "a", "k-a"), markerIntent, engineID)
	spawned := testMarker(markerID("task-b", "b", "k-b"), markerSpawned, engineID)
	live := testMarker(markerID("task-c", "c", "k-c"), markerRunning, engineID)
	gone := testMarker(markerID("task-d", "d", "k-d"), markerRunning, engineID)
	foreign := testMarker(markerID("task-e", "e", "k-e"), markerRunning, "another-engine")
	for _, record := range []marker{intent, spawned, live, gone, foreign} {
		if err := r.adapter.markers.create(record); err != nil {
			t.Fatal(err)
		}
	}
	r.engine.plant(live.ID)
	r.engine.plant(strings.Repeat("7", 64)) // a leaked container with no marker

	outcomes, err := r.adapter.Recover()
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	for id, want := range map[string]disposition{
		intent.ID:  dispositionAbortedBeforeSpawn,
		spawned.ID: dispositionNeverExecuted,
		live.ID:    dispositionTerminated, // swept first: a lost driver's container is already dying
		gone.ID:    dispositionTerminated,
		foreign.ID: dispositionReconcileOnly, // another engine is never evidence of absence
	} {
		if outcomes[id] != string(want) {
			t.Fatalf("disposition of %s = %q, want %q", id[:8], outcomes[id], want)
		}
	}
	if r.engine.runStarts != 0 {
		t.Fatal("recovery launched a container")
	}
	if r.engine.liveCount() != 0 {
		t.Fatal("recovery left containers running")
	}
	if _, found, _ := r.adapter.markers.load(foreign.ID); !found {
		t.Fatal("recovery removed a marker whose state it could not prove")
	}
	for _, record := range []marker{intent, spawned, live, gone} {
		if _, found, _ := r.adapter.markers.load(record.ID); found {
			t.Fatalf("a resolved marker survived recovery: %s", record.ID[:8])
		}
	}
}

// TestUnreachableEngineResolvesNothing proves recovery fails closed when the
// bound engine cannot answer: absence is never inferred from silence.
func TestUnreachableEngineResolvesNothing(t *testing.T) {
	r := testRig(t)
	record := testMarker(markerID("task-a", "a", "k-a"), markerRunning, r.config.EngineID)
	if err := r.adapter.markers.create(record); err != nil {
		t.Fatal(err)
	}
	r.engine.inspectErr = errors.New("cannot connect to the engine")
	if _, err := r.adapter.Recover(); err == nil {
		t.Fatal("recovery resolved a marker while the engine was unreachable")
	}
	if _, found, _ := r.adapter.markers.load(record.ID); !found {
		t.Fatal("an unreachable engine removed a marker")
	}
	handle := agentcontract.TaskHandle{TaskID: "task", AttemptID: "attempt", ProviderTaskID: record.ID}
	if _, err := r.adapter.ObserveTask(context.Background(), handle, 0); err == nil {
		t.Fatal("observation resolved an attempt while the engine was unreachable")
	}
	r.engine.infoErr = errors.New("daemon down")
	r.engine.inspectErr = nil
	if _, err := r.adapter.CancelTask(context.Background(), handle); codeOf(err) != CodeHostCapability {
		t.Fatalf("cancel err=%v, want %q while the engine is unreachable", err, CodeHostCapability)
	}
}

// TestTerminalizationRequiresTheZeroProof proves an attempt cannot settle while
// the bound engine still reports its container running.
func TestTerminalizationRequiresTheZeroProof(t *testing.T) {
	r := testRig(t)
	handle := r.start(t)
	r.engine.ignoreKill = true
	r.engine.emit(`{"type":"assistant"}`, `{"type":"result","subtype":"success"}`)
	var err error
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		_, err = r.adapter.ObserveTask(context.Background(), handle, 0)
		if err != nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if codeOf(err) != CodeUnclaimedProcess {
		t.Fatalf("err=%v, want %q while the container still runs", err, CodeUnclaimedProcess)
	}
}

// TestObservePathEnforcesTheActivationDeadline proves the transport bounds a
// child that never terminates, independently of the runtime's own deadline.
func TestObservePathEnforcesTheActivationDeadline(t *testing.T) {
	r := newRigFor(t, HostLinux, func(c *Config, _ *fakeEngine) { c.PerTaskDeadline = time.Millisecond })
	handle := r.start(t)
	time.Sleep(10 * time.Millisecond)
	observation, err := r.adapter.ObserveTask(context.Background(), handle, 0)
	if err != nil {
		t.Fatalf("observe: %v", err)
	}
	if observation.Snapshot.TerminalError == nil || observation.Snapshot.TerminalError.Code != CodeDeadlineExceeded {
		t.Fatalf("terminal error = %+v, want %q", observation.Snapshot.TerminalError, CodeDeadlineExceeded)
	}
	if r.engine.liveCount() != 0 {
		t.Fatal("the expired attempt was not killed")
	}
}

// TestTransportKeepsNoResumableInteraction records the deliberate absence: a
// fresh non-interactive container per attempt means recovery never depends on
// provider-side session state.
func TestTransportKeepsNoResumableInteraction(t *testing.T) {
	r := testRig(t)
	result, err := r.adapter.CloseInteraction(context.Background(), agentcontract.InteractionRef{Provider: "claude-code", ID: "x"})
	if err != nil || result.Closed || result.Error == nil || result.Error.Code != CodeInteractionUnsupport {
		t.Fatalf("close result = %+v err=%v", result, err)
	}
	descriptor, err := r.adapter.Describe(context.Background())
	if err != nil || descriptor.ResumeSupported {
		t.Fatalf("descriptor = %+v err=%v", descriptor, err)
	}
	if !r.adapter.Enabled() {
		t.Fatal("a constructed live transport must report itself enabled")
	}
}

// TestSpawnEnforcesTheTaskGrantNotOnlyTheActivation is the regression for the
// widened-grant defect: a workspace that is activated but NOT granted to this
// task must not be staged or executed. Activation bounds what the transport may
// ever touch; the task grant bounds what this attempt may touch, and only the
// second one is task-specific.
func TestSpawnEnforcesTheTaskGrantNotOnlyTheActivation(t *testing.T) {
	var ungranted string
	r := newRigFor(t, HostLinux, func(c *Config, _ *fakeEngine) {
		ungranted = filepath.Join(filepath.Dir(c.WorkspaceRoots[0]), "other-workspace")
		if err := os.MkdirAll(ungranted, 0o755); err != nil {
			t.Fatal(err)
		}
		// Both workspaces are activated; only one is granted to the task.
		c.WorkspaceRoots = []string{c.WorkspaceRoots[0], ungranted}
	})
	config, adapter := r.config, r.adapter
	granted := config.WorkspaceRoots[0]

	artifact := testArtifact()
	if err := adapter.StageContext("task-1", artifact.EvidenceDigest, granted, testOutputContract, artifact); err != nil {
		t.Fatalf("stage granted workspace: %v", err)
	}
	request := testRequest(config)
	request.ExecutionGrant.WorkspaceRoots = []string{ungranted}
	if _, err := adapter.StartTask(context.Background(), request); codeOf(err) != CodeGrantMismatch {
		t.Fatalf("err=%v, want %q", err, CodeGrantMismatch)
	}
	if r.engine.runStarts != 0 {
		t.Fatal("an ungranted workspace reached a spawn")
	}

	// An activation-wide grant is refused too: the grant must name exactly the
	// one workspace this task may read.
	request.ExecutionGrant.WorkspaceRoots = config.WorkspaceRoots
	if _, err := adapter.StartTask(context.Background(), request); codeOf(err) != CodeGrantMismatch {
		t.Fatalf("activation-wide grant err=%v, want %q", err, CodeGrantMismatch)
	}

	// The profile's other properties travel with the grant.
	for _, mutate := range []func(*agentcontract.TaskRequest){
		func(r *agentcontract.TaskRequest) { r.ExecutionGrant.NetworkPolicy = "egress" },
		func(r *agentcontract.TaskRequest) { r.ExecutionGrant.AllowedOperations = []string{"observe", "mutate"} },
	} {
		widened := testRequest(config)
		widened.ExecutionGrant.WorkspaceRoots = []string{granted}
		mutate(&widened)
		if _, err := adapter.StartTask(context.Background(), widened); codeOf(err) != CodeGrantMismatch {
			t.Fatalf("widened grant err=%v, want %q", err, CodeGrantMismatch)
		}
	}

	// The exact granted workspace still runs.
	request.ExecutionGrant.WorkspaceRoots = []string{granted}
	if _, err := adapter.StartTask(context.Background(), request); err != nil {
		t.Fatalf("the granted workspace was refused: %v", err)
	}
}

// TestContainersAndNoncesAreRemovedOnEverySettlement is the regression for the
// leak class: normal completion, cancellation, and a failed start must each
// remove the container and the attempt's own nonce files, and never before the
// zero proof.
func TestContainersAndNoncesAreRemovedOnEverySettlement(t *testing.T) {
	assertClean := func(t *testing.T, r *rig, id string) {
		t.Helper()
		if r.engine.hasContainer(attemptName(id)) {
			t.Fatal("the settled attempt's container survived")
		}
		if _, err := os.Stat(filepath.Join(r.config.WorkspaceRoots[0], workspaceNonceName(id))); !os.IsNotExist(err) {
			t.Fatalf("the workspace nonce survived settlement: %v", err)
		}
	}
	t.Run("normal completion", func(t *testing.T) {
		r := testRig(t)
		handle := r.start(t)
		r.engine.emit(`{"type":"assistant"}`, `{"type":"result","subtype":"success","result":"done"}`)
		waitDone(t, r.adapter, handle)
		assertClean(t, r, handle.ProviderTaskID)
	})

	t.Run("cancellation", func(t *testing.T) {
		r := testRig(t)
		handle := r.start(t)
		if _, err := r.adapter.CancelTask(context.Background(), handle); err != nil {
			t.Fatalf("cancel: %v", err)
		}
		assertClean(t, r, handle.ProviderTaskID)
	})

	t.Run("failed start", func(t *testing.T) {
		r := testRig(t)
		stage(t, r.adapter, r.config)
		r.engine.drift = func(d *inspectDoc) { d.HostConfig.Privileged = true }
		if _, err := r.adapter.StartTask(context.Background(), testRequest(r.config)); err == nil {
			t.Fatal("a drifted boundary still produced a handle")
		}
		assertClean(t, r, markerID("task-1", "start-task-1", "start-task-1"))
	})
}

// TestRestartGivesEveryPersistedAttemptOneDisposition is the regression for the
// unwired-recovery defect.
//
// A fresh adapter over the same durable state, exactly what a driver restart
// produces, must not answer "task not found" for an attempt the runtime still
// holds. A provably ended attempt terminalizes typed so the runtime can record
// it; an unprovable one refuses, so nothing is guessed and nothing respawns.
func TestRestartGivesEveryPersistedAttemptOneDisposition(t *testing.T) {
	r := testRig(t)
	handle := r.start(t)

	t.Run("a live container refuses rather than guessing", func(t *testing.T) {
		live := r.restart(t)
		if _, err := live.ObserveTask(context.Background(), handle, 0); codeOf(err) != CodeAttemptUnrecoverable {
			t.Fatalf("err=%v, want %q for an unprovable attempt", err, CodeAttemptUnrecoverable)
		}
	})

	t.Run("a marker from another engine is never evidence of absence", func(t *testing.T) {
		record, _, _ := r.adapter.markers.load(handle.ProviderTaskID)
		record.EngineID = "another-engine"
		if err := r.adapter.markers.update(record); err != nil {
			t.Fatal(err)
		}
		foreign := r.restart(t)
		r.engine.exit()
		if _, err := foreign.ObserveTask(context.Background(), handle, 0); codeOf(err) != CodeAttemptUnrecoverable {
			t.Fatalf("err=%v, want %q for another engine's marker", err, CodeAttemptUnrecoverable)
		}
		record.EngineID = r.config.EngineID
		if err := r.adapter.markers.update(record); err != nil {
			t.Fatal(err)
		}
	})

	// The driver restarts after the container is gone: a new adapter over the
	// same state directory, with an empty in-memory execution map.
	r.engine.exit()
	restarted := r.restart(t)

	t.Run("a provably ended attempt terminalizes typed", func(t *testing.T) {
		observation, err := restarted.ObserveTask(context.Background(), handle, 0)
		if err != nil {
			t.Fatalf("observe after restart: %v", err)
		}
		if observation.Snapshot.State != agentcontract.TaskStateFailed {
			t.Fatalf("state = %q, want a typed terminal failure", observation.Snapshot.State)
		}
		if observation.Snapshot.TerminalError == nil ||
			observation.Snapshot.TerminalError.Code != "provider_attempt_terminated" {
			t.Fatalf("terminal error = %+v", observation.Snapshot.TerminalError)
		}
		// The observation must validate against the persisted attempt: no
		// events, and the runtime's own cursor preserved.
		if len(observation.Events) != 0 || observation.Snapshot.EventCursor != 0 {
			t.Fatalf("recovered observation carries events or moved the cursor: %+v", observation)
		}
	})

	t.Run("recovery resolved the marker and its own nonce so it does not repeat", func(t *testing.T) {
		if _, found, _ := restarted.markers.load(handle.ProviderTaskID); found {
			t.Fatal("the resolved marker survived recovery")
		}
		if _, err := os.Stat(filepath.Join(r.config.WorkspaceRoots[0], workspaceNonceName(handle.ProviderTaskID))); !os.IsNotExist(err) {
			t.Fatalf("recovery left the resolved attempt's workspace nonce: %v", err)
		}
	})
}

// TestCompletedAttemptExposesItsDeliverableToTheParent proves the seam that
// makes a dispatched step produce its effect: the child's composed output is
// available to the parent, bounded and redacted, and only for an attempt that
// actually completed.
func TestCompletedAttemptExposesItsDeliverableToTheParent(t *testing.T) {
	r := testRig(t)
	handle := r.start(t)
	if _, ok := r.adapter.Deliverable("task-1"); ok {
		t.Fatal("a running attempt exposed a deliverable")
	}
	r.engine.emit(
		`{"type":"assistant","message":{"content":[{"type":"text","text":"draft"}]}}`,
		`{"type":"result","subtype":"success","result":"kind=implementation_report token: `+plantedSecret+`"}`,
	)
	waitDone(t, r.adapter, handle)

	deliverable, ok := r.adapter.Deliverable("task-1")
	if !ok || deliverable == "" {
		t.Fatalf("completed attempt exposed no deliverable (ok=%v)", ok)
	}
	if !strings.Contains(deliverable, "implementation_report") {
		t.Fatalf("the result text was not carried: %q", deliverable)
	}
	// The deliverable crosses the boundary redacted, like everything else.
	if strings.Contains(deliverable, plantedSecret) {
		t.Fatal("a credential-shaped value survived into the deliverable")
	}
	if _, ok := r.adapter.Deliverable("task-unknown"); ok {
		t.Fatal("an unknown task exposed a deliverable")
	}
}

// TestFailedAttemptExposesNoDeliverable keeps the parent from recording work
// that did not succeed.
func TestFailedAttemptExposesNoDeliverable(t *testing.T) {
	r := testRig(t)
	handle := r.start(t)
	r.engine.emit(
		`{"type":"assistant","message":{"content":[{"type":"text","text":"partial"}]}}`,
		`{"type":"result","subtype":"error_during_execution"}`,
	)
	waitDone(t, r.adapter, handle)
	if _, ok := r.adapter.Deliverable("task-1"); ok {
		t.Fatal("a failed attempt exposed a deliverable the parent could record")
	}
}

// TestCancelAfterRestartResolvesFromTheDurableMarker is the regression for the
// deadline-recovery defect.
//
// The runtime's deadline path cancels an expired attempt BEFORE it records
// anything, so cancellation is what must resolve after a restart.
func TestCancelAfterRestartResolvesFromTheDurableMarker(t *testing.T) {
	r := testRig(t)
	handle := r.start(t)

	t.Run("an unprovable attempt refuses rather than reporting it cancelled", func(t *testing.T) {
		stillRunning := r.restart(t)
		if _, err := stillRunning.CancelTask(context.Background(), handle); codeOf(err) != CodeAttemptUnrecoverable {
			t.Fatalf("err=%v, want %q for a container that may still be running", err, CodeAttemptUnrecoverable)
		}
	})

	r.engine.exit()

	t.Run("a provably ended attempt cancels successfully", func(t *testing.T) {
		restarted := r.restart(t)
		snapshot, err := restarted.CancelTask(context.Background(), handle)
		if err != nil {
			t.Fatalf("cancel after restart: %v", err)
		}
		if snapshot.State != agentcontract.TaskStateFailed || snapshot.TerminalError == nil {
			t.Fatalf("snapshot = %+v, want a typed terminal state the runtime can record", snapshot)
		}
	})

	t.Run("cancellation with the marker already cleared still succeeds", func(t *testing.T) {
		// This is the exact reported shape: startup Recover clears provably
		// ended markers, so the later cancel finds none. A container that does
		// not exist needs no killing.
		cleared := r.restart(t)
		if _, found, _ := cleared.markers.load(handle.ProviderTaskID); found {
			t.Fatal("the previous subtest should have resolved the marker")
		}
		if _, err := cleared.CancelTask(context.Background(), handle); err != nil {
			t.Fatalf("cancel with no marker: %v", err)
		}
	})
}

// TestLiveRequestCarriesTheDeliverableContract is the prompt-level regression
// for the undiscoverable-envelope defect: the contract must reach the actual
// launch specification, not just the parent's expectations.
func TestLiveRequestCarriesTheDeliverableContract(t *testing.T) {
	r := testRig(t)
	contract := "Expected output: end your response with one fenced json block containing exactly this envelope.\n" +
		"{\n  \"kind\": \"implementation_report\",\n  \"changes\": <required>\n}"
	artifact := testArtifact()
	if err := r.adapter.StageContext("task-1", artifact.EvidenceDigest, r.config.WorkspaceRoots[0], contract, artifact); err != nil {
		t.Fatal(err)
	}
	if _, err := r.adapter.StartTask(context.Background(), testRequest(r.config)); err != nil {
		t.Fatal(err)
	}
	cmd := r.engine.lastContainer().doc.Config.Cmd
	prompt := cmd[len(cmd)-1]
	for _, line := range strings.Split(strings.TrimRight(contract, "\n"), "\n") {
		if !strings.Contains(prompt, line) {
			t.Fatalf("the launch specification omits a contract line %q:\n%s", line, prompt)
		}
	}
	if !strings.Contains(prompt, "Role: "+testRequest(r.config).Role) {
		t.Fatal("the prompt lost its role binding")
	}
	if !strings.Contains(prompt, contextMount+"/"+contextFileName) {
		t.Fatalf("the prompt does not point at the mounted context artifact:\n%s", prompt)
	}
}

// TestSpawnRequiresTheDeliverableContract proves the transport refuses to
// dispatch a task whose deliverable contract was never supplied, rather than
// launching a child that cannot produce a recordable result.
func TestSpawnRequiresTheDeliverableContract(t *testing.T) {
	r := testRig(t)
	artifact := testArtifact()
	for _, contract := range []string{"", "   ", "\n"} {
		err := r.adapter.StageContext("task-1", artifact.EvidenceDigest, r.config.WorkspaceRoots[0], contract, artifact)
		if codeOf(err) != CodeOutputContractMissing {
			t.Fatalf("staging with contract %q gave err=%v, want %q", contract, err, CodeOutputContractMissing)
		}
	}
	if _, err := r.adapter.StartTask(context.Background(), testRequest(r.config)); codeOf(err) != CodeContextMissing {
		t.Fatalf("start without a staged contract err=%v", err)
	}
	if r.engine.runStarts != 0 {
		t.Fatal("a container was launched without a deliverable contract")
	}
}

// --- the writable implement profile (ADR-023) ----------------------------------

// implementRig builds an activation that enables the implement profile with its
// own captured boundary proof, exactly as `-capture-probe -profile implement`
// would, and returns the rig plus one fresh work tree under the implement root.
func implementRig(t *testing.T, mutate func(*Config, *fakeEngine)) (*rig, string) {
	t.Helper()
	var worktree string
	r := newRigFor(t, HostLinux, func(c *Config, e *fakeEngine) {
		root := filepath.Join(filepath.Dir(c.WorkspaceRoots[0]), "worktrees")
		if err := os.MkdirAll(root, 0o755); err != nil {
			t.Fatal(err)
		}
		worktree = filepath.Join(root, "attempt-1")
		if err := os.MkdirAll(worktree, 0o755); err != nil {
			t.Fatal(err)
		}
		c.Implement = ImplementConfig{Enabled: true, WorkspaceRoot: root}
		report, err := newTestController(*c, e).captureProfile(ProfileImplement)
		if err != nil {
			t.Fatalf("capture the implement profile: %v", err)
		}
		c.Implement.BoundaryProofDigest = report.BoundaryProofDigest
		e.reset()
		if mutate != nil {
			mutate(c, e)
		}
	})
	return r, worktree
}

func implementRequest(config Config, worktree string) agentcontract.TaskRequest {
	request := testRequest(config)
	request.ExecutionGrant = agentcontract.ExecutionGrant{
		AllowedOperations: []string{OperationImplement}, WorkspaceRoots: []string{worktree}, NetworkPolicy: "none",
	}
	return request
}

func stageAt(t *testing.T, adapter *Adapter, workspace string) {
	t.Helper()
	artifact := testArtifact()
	if err := adapter.StageContext("task-1", artifact.EvidenceDigest, workspace, testOutputContract, artifact); err != nil {
		t.Fatalf("stage context: %v", err)
	}
}

// TestImplementProfileIsSelectedOnlyByActivationRoleAndExactGrant is T-2.
func TestImplementProfileIsSelectedOnlyByActivationRoleAndExactGrant(t *testing.T) {
	r, worktree := implementRig(t, nil)
	observeWorkspace := r.config.WorkspaceRoots[0]
	cases := []struct {
		name      string
		workspace string
		mutate    func(*agentcontract.TaskRequest)
	}{
		{"reviewer role", worktree, func(q *agentcontract.TaskRequest) { q.Role = "Reviewer" }},
		{"implement plus observe", worktree, func(q *agentcontract.TaskRequest) {
			q.ExecutionGrant.AllowedOperations = []string{OperationImplement, "observe"}
		}},
		{"observe plus implement", worktree, func(q *agentcontract.TaskRequest) {
			q.ExecutionGrant.AllowedOperations = []string{"observe", OperationImplement}
		}},
		{"implement twice", worktree, func(q *agentcontract.TaskRequest) {
			q.ExecutionGrant.AllowedOperations = []string{OperationImplement, OperationImplement}
		}},
		{"observe grant on a work tree", worktree, func(q *agentcontract.TaskRequest) {
			q.ExecutionGrant.AllowedOperations = []string{"observe"}
		}},
		{"implement grant on an observe workspace", observeWorkspace, func(q *agentcontract.TaskRequest) {
			q.ExecutionGrant.WorkspaceRoots = []string{observeWorkspace}
		}},
		{"implement grant with egress", worktree, func(q *agentcontract.TaskRequest) {
			q.ExecutionGrant.NetworkPolicy = "egress"
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stageAt(t, r.adapter, tc.workspace)
			request := implementRequest(r.config, worktree)
			tc.mutate(&request)
			if _, err := r.adapter.StartTask(context.Background(), request); codeOf(err) != CodeGrantMismatch {
				t.Fatalf("err=%v, want %q", err, CodeGrantMismatch)
			}
			if r.engine.runStarts != 0 {
				t.Fatal("a refused grant reached a spawn")
			}
		})
	}

	// The exact combination runs.
	stageAt(t, r.adapter, worktree)
	if _, err := r.adapter.StartTask(context.Background(), implementRequest(r.config, worktree)); err != nil {
		t.Fatalf("the exact implement combination was refused: %v", err)
	}
}

// TestImplementGrantIsRefusedWhenTheActivationDoesNotEnableIt is the transport
// half of T-15: with the profile off, an implement grant is refused and the
// observe behavior is unchanged.
func TestImplementGrantIsRefusedWhenTheActivationDoesNotEnableIt(t *testing.T) {
	r := testRig(t)
	stage(t, r.adapter, r.config)
	request := testRequest(r.config)
	request.ExecutionGrant.AllowedOperations = []string{OperationImplement}
	if _, err := r.adapter.StartTask(context.Background(), request); codeOf(err) != CodeGrantMismatch {
		t.Fatalf("err=%v, want %q", err, CodeGrantMismatch)
	}
	if r.engine.runStarts != 0 {
		t.Fatal("a disabled profile reached a spawn")
	}
	stage(t, r.adapter, r.config)
	if _, err := r.adapter.StartTask(context.Background(), testRequest(r.config)); err != nil {
		t.Fatalf("the observe profile stopped working: %v", err)
	}
}

// TestImplementProfileToolsAndPermissionFlagAreExactlyTheEditTools is T-3.
func TestImplementProfileToolsAndPermissionFlagAreExactlyTheEditTools(t *testing.T) {
	r, worktree := implementRig(t, nil)
	stageAt(t, r.adapter, worktree)
	if _, err := r.adapter.StartTask(context.Background(), implementRequest(r.config, worktree)); err != nil {
		t.Fatal(err)
	}
	doc := r.engine.lastContainer().doc
	joined := strings.Join(doc.Config.Cmd, " ")
	for _, required := range []string{
		"--safe-mode", "--restricted", "--permission-mode acceptEdits", "--tools Read,Grep,Glob,Edit,Write,MultiEdit",
	} {
		if !strings.Contains(joined, required) {
			t.Fatalf("implement argv is missing %q: %s", required, joined)
		}
	}
	lowered := strings.ToLower(joined)
	for _, forbidden := range []string{"bypass", "dangerously", "skip-permissions", "bash", "webfetch", "websearch", "notebookedit", "task,", "--bare"} {
		if strings.Contains(lowered, forbidden) {
			t.Fatalf("implement argv carries %q: %s", forbidden, joined)
		}
	}
	if strings.Count(joined, "--permission-mode") != 1 {
		t.Fatalf("exactly one permission flag is permitted: %s", joined)
	}
	if strings.Contains(joined, "read-only") {
		t.Fatalf("the implement prompt must not claim a read-only workspace: %s", joined)
	}

	for _, tool := range []string{"Bash", "Task", "WebFetch", "WebSearch", "NotebookEdit"} {
		cfg := r.config
		cfg.ToolAllowlist = []string{"Read", tool}
		if _, err := newAdapter(cfg, newTestController(cfg, r.engine), time.Now); err == nil {
			t.Fatalf("an allowlist containing %q produced a live implement transport", tool)
		}
		for _, derived := range implementToolAllowlist([]string{"Read"}) {
			if strings.EqualFold(derived, tool) {
				t.Fatalf("the implement tool list contains %q", tool)
			}
		}
	}
}

// TestImplementProfileMountsAndEnvironmentCarryNoCredential is the fake-engine
// half of T-4; the live-host suite repeats it against a real engine.
func TestImplementProfileMountsAndEnvironmentCarryNoCredential(t *testing.T) {
	r, worktree := implementRig(t, nil)
	stageAt(t, r.adapter, worktree)
	if _, err := r.adapter.StartTask(context.Background(), implementRequest(r.config, worktree)); err != nil {
		t.Fatal(err)
	}
	doc := r.engine.lastContainer().doc
	if len(doc.Mounts) != 3 {
		t.Fatalf("mounts = %d, want exactly workspace, context and key", len(doc.Mounts))
	}
	for _, mount := range doc.Mounts {
		wantWritable := mount.Destination == workspaceMount
		if mount.RW != wantWritable {
			t.Fatalf("mount %s writable=%v, want %v", mount.Destination, mount.RW, wantWritable)
		}
		if mount.Destination == workspaceMount && mount.Source != worktree {
			t.Fatalf("the writable mount is %s, not the granted work tree", mount.Source)
		}
	}
	for _, entry := range doc.Config.Env {
		name, _, _ := strings.Cut(entry, "=")
		for _, prefix := range []string{"GH_TOKEN", "GITHUB_", "SSH_", "ANTHROPIC_", "CLAUDE_CODE_", "GIT_SSH"} {
			if strings.HasPrefix(name, prefix) {
				t.Fatalf("the implement container carries %s", name)
			}
		}
	}
	if _, err := os.Stat(filepath.Join(worktree, ".git")); err == nil {
		t.Fatal("the work tree carries git metadata")
	}
}

// TestImplementCompletionNeedsNoCleanWorkspaceButObserveStillDoes proves the
// post-run rule is per profile: the implement profile's change is validated by
// the host executor, and the observe profile's read-back is untouched.
func TestImplementCompletionNeedsNoCleanWorkspaceButObserveStillDoes(t *testing.T) {
	r, worktree := implementRig(t, nil)
	stageAt(t, r.adapter, worktree)
	handle, err := r.adapter.StartTask(context.Background(), implementRequest(r.config, worktree))
	if err != nil {
		t.Fatal(err)
	}
	r.control.gitStatus = func(string) (string, error) { return " M changed.go\n", nil }
	r.engine.emit(`{"type":"assistant"}`, `{"type":"result","subtype":"success","result":"done"}`)
	if observation := waitDone(t, r.adapter, handle); observation.Snapshot.State != agentcontract.TaskStateCompleted {
		t.Fatalf("snapshot = %+v, want completed", observation.Snapshot)
	}
	// The attempt's nonce is gone once it settled, so the host never diffs it.
	if matches, _ := filepath.Glob(filepath.Join(worktree, ".adp-attempt-*.nonce")); len(matches) != 0 {
		t.Fatalf("a nonce survived settlement: %v", matches)
	}
}

// TestImplementActivationRefusesEveryDefect covers the per-profile activation.
func TestImplementActivationRefusesEveryDefect(t *testing.T) {
	base, engine := testConfigFor(t, HostLinux)
	root := filepath.Join(filepath.Dir(base.WorkspaceRoots[0]), "wt")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	digest := "sha256:" + strings.Repeat("e", 64)
	cases := map[string]Config{}
	add := func(name string, mutate func(*Config)) {
		cfg := base
		mutate(&cfg)
		cases[name] = cfg
	}
	add("residue while disabled", func(c *Config) { c.Implement = ImplementConfig{WorkspaceRoot: root} })
	add("relative root", func(c *Config) {
		c.Implement = ImplementConfig{Enabled: true, WorkspaceRoot: "wt", BoundaryProofDigest: digest}
	})
	add("missing digest", func(c *Config) { c.Implement = ImplementConfig{Enabled: true, WorkspaceRoot: root} })
	add("root inside an observe root", func(c *Config) {
		inner := filepath.Join(c.WorkspaceRoots[0], "inner")
		_ = os.MkdirAll(inner, 0o755)
		c.Implement = ImplementConfig{Enabled: true, WorkspaceRoot: inner, BoundaryProofDigest: digest}
	})
	add("root equal to the state dir", func(c *Config) {
		c.Implement = ImplementConfig{Enabled: true, WorkspaceRoot: c.StateDir, BoundaryProofDigest: digest}
	})
	add("root containing the key", func(c *Config) {
		c.Implement = ImplementConfig{Enabled: true, WorkspaceRoot: filepath.Dir(c.ProviderKeyFile), BoundaryProofDigest: digest}
	})
	for name, cfg := range cases {
		if _, err := newAdapter(cfg, newTestController(cfg, engine), time.Now); err == nil {
			t.Fatalf("%s: a defective implement activation produced a transport", name)
		}
	}
	good := base
	good.Implement = ImplementConfig{Enabled: true, WorkspaceRoot: root, BoundaryProofDigest: digest}
	if err := good.Validate(); err != nil {
		t.Fatalf("a valid implement activation was refused: %v", err)
	}
}

// TestImplementBoundaryProofIsItsOwnAndGatesTheRelease proves the implement
// profile cannot ride the observe proof, nor the observe profile the implement
// proof.
func TestImplementBoundaryProofIsItsOwnAndGatesTheRelease(t *testing.T) {
	r, worktree := implementRig(t, nil)
	if r.config.Implement.BoundaryProofDigest == r.config.BoundaryProofDigest {
		t.Fatal("the implement proof equals the observe proof")
	}
	// Swapping the digests must refuse both profiles before the release.
	swapped := r.config
	swapped.BoundaryProofDigest, swapped.Implement.BoundaryProofDigest = r.config.Implement.BoundaryProofDigest, r.config.BoundaryProofDigest
	control := newTestController(swapped, r.engine)
	adapter, err := newAdapter(swapped, control, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	stageAt(t, adapter, worktree)
	if _, err := adapter.StartTask(context.Background(), implementRequest(swapped, worktree)); codeOf(err) != CodeCredentialProbe {
		t.Fatalf("implement under the observe proof: err=%v, want %q", err, CodeCredentialProbe)
	}
	r.engine.reset()
	stage(t, adapter, swapped)
	second := testRequest(swapped)
	second.IdempotencyKey = "start-task-2"
	if _, err := adapter.StartTask(context.Background(), second); codeOf(err) != CodeCredentialProbe {
		t.Fatalf("observe under the implement proof: err=%v, want %q", err, CodeCredentialProbe)
	}
}
