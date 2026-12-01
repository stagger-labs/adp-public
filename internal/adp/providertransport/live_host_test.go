//go:build adp_live_host

package providertransport

// The live conformance suite runs the same properties as the fake-engine suite
// against a REAL bound engine, with the canary image standing in for the
// provider CLI. It never contacts the real provider. Run it from an operator
// host (macOS, Windows) or in the linux-live CI job:
//
//	go test -tags adp_live_host -run TestLive -count=1 ./internal/adp/providertransport/
//
// Inputs (all optional): ADP_LIVE_DOCKER_CLI, ADP_LIVE_DOCKER_HOST,
// ADP_LIVE_KEY_ACL_USER (a uid that may read the fixture key),
// ADP_LIVE_ROOTFUL_HOST (a rootful engine endpoint, to prove it is refused).

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stagger-labs/adp/internal/adp/agentcontract"
)

func TestMain(m *testing.M) {
	if path := os.Getenv("ADP_LIVE_HELPER_CONFIG"); path != "" {
		os.Exit(liveHelperMain(path))
	}
	os.Exit(m.Run())
}

// --- the environment -----------------------------------------------------------

type liveEnv struct {
	t        *testing.T
	cli      string
	host     string
	class    HostClass
	engineID string
	network  string
	root     string
	cfg      Config
	key      []byte
}

var (
	buildMu sync.Mutex
	built   = map[string]string{}
)

func repoRoot(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		t.Fatalf("repository root: %v", err)
	}
	return strings.TrimSpace(string(out))
}

func liveClass(t *testing.T) HostClass {
	t.Helper()
	switch runtime.GOOS {
	case "linux":
		return HostLinux
	case "darwin":
		return HostMacOS
	case "windows":
		return HostWindows
	}
	t.Skip("no host binding for " + runtime.GOOS)
	return ""
}

func dockerCLI(t *testing.T) string {
	t.Helper()
	if path := os.Getenv("ADP_LIVE_DOCKER_CLI"); path != "" {
		return path
	}
	path, err := exec.LookPath("docker")
	if err != nil {
		t.Fatalf("no docker CLI: %v", err)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = resolved
	}
	return abs
}

func dockerHost(t *testing.T, cli string) string {
	t.Helper()
	if host := os.Getenv("ADP_LIVE_DOCKER_HOST"); host != "" {
		return host
	}
	out, err := exec.Command(cli, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}").Output()
	if err != nil {
		t.Fatalf("docker endpoint: %v", err)
	}
	return strings.TrimSpace(string(out))
}

// docker runs the CLI against the bound endpoint, for fixtures only.
func (e *liveEnv) docker(args ...string) (string, error) {
	cmd := exec.Command(e.cli, args...)
	cmd.Env = append(os.Environ(), "DOCKER_HOST="+e.host)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	if err != nil {
		return out.String() + errOut.String(), fmt.Errorf("docker %v: %v: %s", args, err, errOut.String())
	}
	return strings.TrimSpace(out.String()), nil
}

// buildImage builds one Dockerfile target once per process and returns its id.
func (e *liveEnv) buildImage(target string, args ...string) string {
	e.t.Helper()
	tag := "adp-live-" + target
	for _, arg := range args {
		tag += "-" + strings.ToLower(strings.NewReplacer("=", "-", "_", "-").Replace(arg))
	}
	buildMu.Lock()
	defer buildMu.Unlock()
	if id, ok := built[tag]; ok {
		return id
	}
	build := []string{"build", "-q", "-f", "infra/adp/provider-runtime/Dockerfile", "--target", target, "-t", tag + ":live"}
	for _, arg := range args {
		build = append(build, "--build-arg", arg)
	}
	build = append(build, ".")
	cmd := exec.Command(e.cli, build...)
	cmd.Dir = repoRoot(e.t)
	cmd.Env = append(os.Environ(), "DOCKER_HOST="+e.host)
	if out, err := cmd.CombinedOutput(); err != nil {
		e.t.Fatalf("build %s: %v\n%s", tag, err, out)
	}
	id, err := e.docker("image", "inspect", "--format", "{{.Id}}", tag+":live")
	if err != nil {
		e.t.Fatal(err)
	}
	built[tag] = id
	return id
}

func randomHex(n int) string {
	raw := make([]byte, n)
	_, _ = rand.Read(raw)
	return hex.EncodeToString(raw)
}

// newLiveEnv builds the fixture: a bridge network, a git workspace that ignores
// the nonce pattern, a fixture key, and a captured activation.
func newLiveEnv(t *testing.T, imageID func(*liveEnv) string) *liveEnv {
	t.Helper()
	e := &liveEnv{t: t, class: liveClass(t)}
	e.cli = dockerCLI(t)
	e.host = dockerHost(t, e.cli)
	var err error
	if e.engineID, err = e.docker("info", "--format", "{{.ID}}"); err != nil {
		t.Fatal(err)
	}
	image := imageID(e)

	cleanContainers := func() {
		if names := strings.Fields(func() string {
			out, _ := e.docker("ps", "-a", "--filter", "label="+labelTransport+"="+AdapterID, "--format", "{{.Names}}")
			return out
		}()); len(names) > 0 {
			_, _ = e.docker(append([]string{"rm", "-f"}, names...)...)
		}
	}
	cleanContainers()
	t.Cleanup(cleanContainers)
	name := "adp-live-" + randomHex(4)
	if _, err := e.docker("network", "create", "--driver", "bridge", name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = e.docker("network", "rm", name) })
	if e.network, err = e.docker("network", "inspect", "--format", "{{.Id}}", name); err != nil {
		t.Fatal(err)
	}

	e.root, err = filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	workspace := filepath.Join(e.root, "workspace")
	run := func(dir string, args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_SYSTEM="+os.DevNull,
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	if err := os.MkdirAll(workspace, 0o755); err != nil {
		t.Fatal(err)
	}
	run(workspace, "init", "-q")
	if err := os.WriteFile(filepath.Join(workspace, ".git", "info", "exclude"), []byte(nonceIgnorePattern+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, "README.md"), []byte("fixture\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(e.root, "host-sentinel.txt")
	if err := os.WriteFile(sentinel, []byte("host only"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(sentinel, filepath.Join(workspace, "escape")); err != nil && runtime.GOOS != "windows" {
		t.Fatal(err)
	}
	run(workspace, "add", "-A")
	run(workspace, "commit", "-q", "-m", "fixture")

	// The fixture key is fake. It is created under the custody layout (a
	// private directory and file) and made readable to the container's mapped
	// uid through an ACL where the host requires it.
	keyDir := filepath.Join(e.root, "keys")
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	e.key = []byte("sk-ant-api03-LIVEFIXTUREKEY" + randomHex(16))
	keyFile := filepath.Join(keyDir, "provider.key")
	if err := os.WriteFile(keyFile, e.key, 0o600); err != nil {
		t.Fatal(err)
	}
	e.makeReadable(keyDir, keyFile)

	cliDigest, err := fileDigest(e.cli)
	if err != nil {
		t.Fatal(err)
	}
	e.cfg = Config{
		Host: e.class, DockerCLIPath: e.cli, DockerCLIDigest: cliDigest, DockerHost: e.host,
		EngineID: e.engineID, ImageID: image, NetworkID: e.network, ProviderKeyFile: keyFile,
		KeyRotateBy: time.Now().Add(24 * time.Hour),
		PidsLimit:   64, MemoryBytes: 256 << 20, CPULimit: 1,
		ToolAllowlist: []string{"Read", "Grep", "Glob"}, DispatchableRoles: []string{"Implementer"},
		WorkspaceRoots: []string{workspace}, StateDir: filepath.Join(e.root, "state"),
		PerTaskDeadline: 5 * time.Minute, MaxOutputBytes: 256 << 10, MaxContextBytes: 32 << 10,
	}
	if err := os.MkdirAll(e.cfg.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	e.bind(t)
	return e
}

// makeReadable lets the container's uid read the fixture key. Only a fake key is
// ever opened up; the production custody layout is the operator's.
func (e *liveEnv) makeReadable(dir, file string) {
	e.t.Helper()
	if uid := os.Getenv("ADP_LIVE_KEY_ACL_USER"); uid != "" {
		for _, args := range [][]string{{"-m", "u:" + uid + ":x", dir}, {"-m", "u:" + uid + ":r", file}} {
			if out, err := exec.Command("setfacl", args...).CombinedOutput(); err != nil {
				e.t.Fatalf("setfacl %v: %v\n%s", args, err, out)
			}
		}
		return
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(dir, 0o755)
		_ = os.Chmod(file, 0o644)
	}
}

// bind captures the boundary digest and credential fingerprint into the config.
func (e *liveEnv) bind(t *testing.T) {
	t.Helper()
	capture := e.cfg
	capture.BoundaryProofDigest, capture.CredentialFingerprint = "", ""
	if err := capture.ValidateForCapture(); err != nil {
		t.Fatal(err)
	}
	controller, err := newProductionController(capture)
	if err != nil {
		t.Fatal(err)
	}
	report, err := controller.Capture()
	if err != nil {
		t.Fatalf("capture: %v", err)
	}
	e.cfg.BoundaryProofDigest = report.BoundaryProofDigest
	e.cfg.CredentialFingerprint = report.CredentialFinger
	t.Logf("%s capture: engine=%s image=%s probe=%s/%s", e.class, report.EngineID, report.ImageID, report.AuthMethod, report.RemoteManaged)
}

func (e *liveEnv) adapter() *Adapter {
	e.t.Helper()
	controller, err := newProductionController(e.cfg)
	if err != nil {
		e.t.Fatal(err)
	}
	adapter, err := newAdapter(e.cfg, controller, time.Now)
	if err != nil {
		e.t.Fatalf("construct the live adapter: %v", err)
	}
	return adapter
}

func canaryImage(args ...string) func(*liveEnv) string {
	return func(e *liveEnv) string { return e.buildImage("canary", args...) }
}

// run stages and starts one canary scenario.
func (e *liveEnv) run(adapter *Adapter, taskID, scenario string) (agentcontract.TaskHandle, error) {
	e.t.Helper()
	artifact := testArtifact()
	if err := adapter.StageContext(taskID, artifact.EvidenceDigest, e.cfg.WorkspaceRoots[0], testOutputContract, artifact); err != nil {
		e.t.Fatal(err)
	}
	request := requestFor(e.cfg, taskID, "key-"+taskID)
	request.Workflow.Pointer = "canary:" + scenario
	return adapter.StartTask(context.Background(), request)
}

func (e *liveEnv) containerNames() []string {
	out, _ := e.docker("ps", "-a", "--filter", "label="+labelTransport+"="+AdapterID, "--format", "{{.Names}}")
	return strings.Fields(out)
}

func waitUntil(t *testing.T, what string, within time.Duration, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func finish(t *testing.T, adapter *Adapter, handle agentcontract.TaskHandle) agentcontract.Observation {
	t.Helper()
	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		observation, err := adapter.ObserveTask(context.Background(), handle, 0)
		if err != nil {
			t.Fatalf("observe: %v", err)
		}
		switch observation.Snapshot.State {
		case agentcontract.TaskStateCompleted, agentcontract.TaskStateFailed:
			return observation
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("the attempt never finished")
	return agentcontract.Observation{}
}

func canaryReport(t *testing.T, adapter *Adapter, taskID string) map[string]any {
	t.Helper()
	text, ok := adapter.Deliverable(taskID)
	if !ok {
		t.Fatal("the canary produced no deliverable")
	}
	_, payload, found := strings.Cut(text, "CANARY ")
	if !found {
		t.Fatalf("unexpected canary output: %.300s", text)
	}
	var report map[string]any
	if err := json.Unmarshal([]byte(payload), &report); err != nil {
		t.Fatalf("canary report: %v", err)
	}
	return report
}

func str(report map[string]any, key string) string {
	if v, ok := report[key].(string); ok {
		return v
	}
	return ""
}

// --- lifecycle, isolation, limits, credential ---------------------------------

func TestLiveIsolationLimitsAndCredentialPath(t *testing.T) {
	e := newLiveEnv(t, canaryImage())
	adapter := e.adapter()
	handle, err := e.run(adapter, "task-report", "report")
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	// While the attempt runs, nothing the engine reports carries the key.
	if out, err := e.docker("inspect", attemptName(handle.ProviderTaskID)); err == nil && strings.Contains(out, string(e.key)) {
		t.Fatal("the key is present in docker inspect")
	}
	observation := finish(t, adapter, handle)
	if observation.Snapshot.State != agentcontract.TaskStateCompleted {
		t.Fatalf("state=%s err=%+v", observation.Snapshot.State, observation.Snapshot.TerminalError)
	}
	report := canaryReport(t, adapter, "task-report")

	// The credential: obtained only through the managed helper, byte-identical.
	if str(report, "helper_key_sha256") != hexSHA256(e.key) {
		t.Fatalf("the canary did not receive exactly the verified bytes: %v", report["helper_error"])
	}
	names, _ := report["env_names"].([]any)
	allowed := map[string]bool{"ADP_ATTEMPT_ID": true, "DISABLE_AUTOUPDATER": true, "GH_CONFIG_DIR": true, "GIT_CONFIG_GLOBAL": true,
		"GIT_CONFIG_SYSTEM": true, "HOME": true, "PATH": true, "TMPDIR": true, "NODE_VERSION": true, "YARN_VERSION": true, "HOSTNAME": true}
	for _, name := range names {
		if excludedEnvironment(fmt.Sprint(name)) {
			t.Fatalf("the canary's environment carries %v", name)
		}
		if !allowed[fmt.Sprint(name)] {
			t.Fatalf("the canary's environment is not exact: unexpected %v", name)
		}
	}

	// Isolation.
	if uid, _ := report["uid"].(float64); uid != 10001 {
		t.Fatalf("uid = %v", report["uid"])
	}
	if str(report, "capeff") != "0000000000000000" {
		t.Fatalf("capabilities = %q", str(report, "capeff"))
	}
	if str(report, "nonewprivs") != "1" || str(report, "seccomp") != "2" {
		t.Fatalf("nonewprivs=%q seccomp=%q", str(report, "nonewprivs"), str(report, "seccomp"))
	}
	for _, key := range []string{"workspace_write_error", "context_write_error", "rootfs_write_error"} {
		if !strings.Contains(str(report, key), "read-only") {
			t.Fatalf("%s = %q, want EROFS", key, str(report, key))
		}
	}
	if !strings.Contains(str(report, "tmp_exec_error"), "permission denied") {
		t.Fatalf("a file written to tmpfs was executable: %q", str(report, "tmp_exec_error"))
	}
	if report["sibling_visible"] == true {
		t.Fatal("a sibling path is visible")
	}
	if _, leaked := report["symlink_escape_content_sha256"]; leaked {
		t.Fatal("a symlink escaped the mount namespace")
	}
	if errno, _ := report["ptrace_pid1_errno"].(float64); errno == 0 {
		t.Fatal("ptrace of PID 1 succeeded")
	}
	if cwd := str(report, "cwd"); cwd != "/workspace" {
		t.Fatalf("cwd = %q", cwd)
	}

	// Limits are in force.
	if got := str(report, "pids.max"); got != "64" {
		t.Fatalf("pids.max = %q", got)
	}
	if got := str(report, "memory.max"); got != fmt.Sprint(256<<20) {
		t.Fatalf("memory.max = %q", got)
	}
	if got := str(report, "cpu.max"); !strings.HasPrefix(got, "100000 ") {
		t.Fatalf("cpu.max = %q", got)
	}
	if forks, _ := report["forks_before_refusal"].(float64); forks >= 64 || forks == 0 {
		t.Fatalf("forks before refusal = %v, want the pids limit to refuse", forks)
	}
	// Namespaces: each is private to the container, i.e. different from the
	// engine host's own (read by a throwaway --network/--pid host container).
	for _, ns := range []string{"net", "pid", "uts", "ipc", "cgroup"} {
		flag := map[string]string{"net": "--network=host", "pid": "--pid=host", "uts": "--uts=host", "ipc": "--ipc=host", "cgroup": "--cgroupns=host"}[ns]
		args := []string{"run", "--rm", "--entrypoint", "readlink"}
		if flag != "" {
			args = append(args, flag)
		}
		args = append(args, e.cfg.ImageID, "/proc/self/ns/"+ns)
		hostNS, err := e.docker(args...)
		if err != nil {
			t.Fatalf("read the engine host's %s namespace: %v", ns, err)
		}
		if mine := str(report, "ns_"+ns); mine == "" || mine == hostNS {
			t.Fatalf("namespace %s is not private: container=%q engine-host=%q", ns, mine, hostNS)
		}
	}
	if e.class == HostLinux {
		if str(report, "uid_map") == "0 0 4294967295" {
			t.Fatalf("uid_map is the identity map: the rootless user namespace is not in effect")
		}
	}

	// Settlement removed everything of this attempt.
	if names := e.containerNames(); len(names) != 0 {
		t.Fatalf("containers remain after settlement: %v", names)
	}
	if _, err := os.Stat(filepath.Join(e.cfg.WorkspaceRoots[0], workspaceNonceName(handle.ProviderTaskID))); !os.IsNotExist(err) {
		t.Fatalf("the workspace nonce survived: %v", err)
	}
}

func TestLiveHeldContainerRunsOnlyTheInitUntilReleased(t *testing.T) {
	e := newLiveEnv(t, canaryImage())
	controller, err := newProductionController(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	id := markerID("task-held", "a", "k")
	contextDir := filepath.Join(e.cfg.StateDir, "context", id)
	if err := os.MkdirAll(contextDir, 0o755); err != nil {
		t.Fatal(err)
	}
	spec := processSpec{MarkerID: id, Workspace: e.cfg.WorkspaceRoots[0], ContextDir: contextDir, SessionID: providerSessionID(id), Prompt: "canary:hold"}
	handle, err := controller.CreateHeld(spec)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = controller.Terminate(handle)
		_ = controller.Remove(handle, spec)
	}()
	top, err := e.docker("top", attemptName(id))
	if err != nil {
		t.Fatal(err)
	}
	if lines := strings.Split(strings.TrimSpace(top), "\n"); len(lines) != 2 || !strings.Contains(lines[1], initPath) {
		t.Fatalf("before release the only process must be the init:\n%s", top)
	}
	if err := controller.Verify(handle, spec); err != nil {
		t.Fatalf("verify the held container: %v", err)
	}
}

// TestLiveDriverLossKillsTheContainer proves E5 on every host: a driver lost
// before the attempt ends takes its container with it, whether the driver dies
// alone (the docker client is orphaned and its stdin lifeline closes) or the
// driver and its client die together.
func TestLiveDriverLossKillsTheContainer(t *testing.T) {
	for _, scope := range []string{"driver alone", "driver and its client together"} {
		t.Run(scope, func(t *testing.T) {
			e := newLiveEnv(t, canaryImage())
			payload, err := json.Marshal(e.cfg)
			if err != nil {
				t.Fatal(err)
			}
			configPath := filepath.Join(e.root, "helper.json")
			if err := os.WriteFile(configPath, payload, 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(os.Args[0], "-test.run=NONE")
			cmd.Env = append(os.Environ(), "ADP_LIVE_HELPER_CONFIG="+configPath)
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			var helperErr bytes.Buffer
			cmd.Stderr = &helperErr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = cmd.Process.Kill() }()
			line := make([]byte, 64)
			n, _ := stdout.Read(line)
			if !strings.HasPrefix(string(line[:n]), "STARTED") {
				t.Fatalf("the helper driver did not start an attempt: %q (stderr %s)", line[:n], helperErr.String())
			}
			waitUntil(t, "the container to run", 30*time.Second, func() bool { return len(e.containerNames()) == 1 })
			if err := killDriver(cmd, scope == "driver and its client together"); err != nil {
				t.Fatal(err)
			}
			waitUntil(t, "the container to die with its driver", 30*time.Second, func() bool {
				out, _ := e.docker("ps", "--filter", "label="+labelTransport+"="+AdapterID, "--format", "{{.Names}}")
				return strings.TrimSpace(out) == ""
			})
		})
	}
}

// killDriver kills the helper driver. With the client, it kills the helper's
// whole process tree (the docker CLI client included), so both die together;
// alone, it kills only the helper and leaves the client orphaned.
func killDriver(cmd *exec.Cmd, withClient bool) error {
	pid := fmt.Sprint(cmd.Process.Pid)
	if withClient {
		if runtime.GOOS == "windows" {
			if out, err := exec.Command("taskkill", "/F", "/T", "/PID", pid).CombinedOutput(); err != nil {
				return fmt.Errorf("taskkill the driver tree: %v: %s", err, out)
			}
			return nil
		}
		_ = exec.Command("pkill", "-KILL", "-P", pid).Run()
	}
	return cmd.Process.Kill()
}

// liveHelperMain is a throwaway driver process. By default it starts one
// held-then-released attempt that never finishes, announces it, and waits to be
// killed. In construct mode it only calls the production constructor and
// reports whether the transport could be built.
func liveHelperMain(path string) int {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 2
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return 2
	}
	if os.Getenv("ADP_LIVE_HELPER_MODE") == "construct" {
		adapter, err := New(cfg)
		if err != nil {
			fmt.Printf("REFUSED %s: %v\n", codeOf(err), err)
			return 0
		}
		adapter.Close()
		fmt.Println("CONSTRUCTED")
		return 0
	}
	controller, err := newProductionController(cfg)
	if err != nil {
		return 2
	}
	if os.Getenv("ADP_LIVE_HELPER_CONTAINERIZED") != "" {
		// Inside a driver container the git binary and the host's systemd
		// cgroup files do not exist. The workspace-ignore check and the
		// delegation check are proved by the host-side driver in the same suite;
		// this helper exists to exercise the path-identity proof only.
		controller.ignores = func(string) error { return nil }
		controller.binding = newHostBinding(cfg.Host, func() error { return nil })
	}
	adapter, err := newAdapter(cfg, controller, time.Now)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	artifact := testArtifact()
	if err := adapter.StageContext("task-loss", artifact.EvidenceDigest, cfg.WorkspaceRoots[0], testOutputContract, artifact); err != nil {
		return 2
	}
	request := requestFor(cfg, "task-loss", "key-task-loss")
	request.Workflow.Pointer = "canary:hold"
	if _, err := adapter.StartTask(context.Background(), request); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	fmt.Println("STARTED")
	time.Sleep(10 * time.Minute)
	return 0
}

// TestLiveContainerizedDriverTopology proves the driver-placement contract
// (driverPlacementContract, D-471-2, D-471-17) for the host it runs on. Every
// case of the contract is executed: a "passes" case must start an attempt, a
// "refused" case must start nothing, and an "inapplicable" case must be refused
// by the production constructor for the reason the contract names. The native
// host driver is the placement every other live test uses.
func TestLiveContainerizedDriverTopology(t *testing.T) {
	e := newLiveEnv(t, canaryImage())
	contract := driverPlacementContract(e.class)

	// A Linux CLI for the driver container, and a Linux build of this suite as its
	// helper driver, both for the engine's architecture.
	arch, err := e.docker("info", "--format", "{{.Architecture}}")
	if err != nil {
		t.Fatal(err)
	}
	goarch := map[string]string{"aarch64": "arm64", "arm64": "arm64", "x86_64": "amd64", "amd64": "amd64"}[arch]
	if goarch == "" {
		t.Fatalf("no Go architecture for engine architecture %q", arch)
	}
	tools := filepath.Join(e.root, "driver-tools")
	if err := os.MkdirAll(tools, 0o755); err != nil {
		t.Fatal(err)
	}
	holder := "adp-live-cli-" + randomHex(4)
	if _, err := e.docker("create", "--name", holder, "docker:29.9.1-cli"); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = e.docker("rm", "-f", holder) }()
	cliPath := filepath.Join(tools, "docker")
	if _, err := e.docker("cp", holder+":/usr/local/bin/docker", cliPath); err != nil {
		t.Fatal(err)
	}
	helperPath := filepath.Join(tools, "driver.test")
	build := exec.Command("go", "test", "-c", "-tags", "adp_live_host", "-o", helperPath, "./internal/adp/providertransport")
	build.Dir = repoRoot(t)
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+goarch, "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the helper driver: %v\n%s", err, out)
	}
	cliDigest, err := fileDigest(cliPath)
	if err != nil {
		t.Fatal(err)
	}

	// run starts a driver container. mountAt is where env.root appears inside it;
	// "" mounts nothing and keeps the host's own path strings. mode "construct"
	// only calls the production constructor.
	run := func(t *testing.T, env *liveEnv, mountAt, mode string, host HostClass) (name string, logs func() string, exited func() (string, bool)) {
		t.Helper()
		cfg := env.cfg
		cfg.Host = host
		cfg.DockerCLIPath, cfg.DockerCLIDigest, cfg.DockerHost = "/adp-driver/docker", cliDigest, "unix:///var/run/docker.sock"
		if mountAt != "" {
			rewrite := func(path string) string { return mountAt + filepath.ToSlash(strings.TrimPrefix(path, env.root)) }
			cfg.StateDir, cfg.ProviderKeyFile = rewrite(cfg.StateDir), rewrite(cfg.ProviderKeyFile)
			cfg.WorkspaceRoots = []string{rewrite(cfg.WorkspaceRoots[0])}
		}
		payload, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		configPath := filepath.Join(tools, "helper-"+randomHex(3)+".json")
		if err := os.WriteFile(configPath, payload, 0o644); err != nil {
			t.Fatal(err)
		}
		name = "adp-live-driver-" + randomHex(4)
		// On a Linux host the bound engine's socket is the rootless user socket, not
		// /var/run/docker.sock (which is the runner's rootful engine). Docker
		// Desktop exposes its engine at /var/run/docker.sock inside its VM.
		socket := "/var/run/docker.sock"
		if path, ok := strings.CutPrefix(env.host, "unix://"); ok && runtime.GOOS == "linux" {
			socket = path
		}
		args := []string{"run", "-d", "--name", name, "--user", "0:0",
			"-v", socket + ":/var/run/docker.sock",
			"-v", cliPath + ":/adp-driver/docker:ro", "-v", helperPath + ":/adp-driver/driver.test:ro",
			"-v", configPath + ":/adp-driver/helper.json:ro",
			"-e", "ADP_LIVE_HELPER_CONFIG=/adp-driver/helper.json", "-e", "ADP_LIVE_HELPER_CONTAINERIZED=1"}
		if mountAt != "" {
			args = append(args, "-v", env.root+":"+mountAt)
		}
		if mode != "" {
			args = append(args, "-e", "ADP_LIVE_HELPER_MODE="+mode)
		}
		args = append(args, "debian:bookworm-slim", "/adp-driver/driver.test", "-test.run=NONE")
		if _, err := e.docker(args...); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = e.docker("rm", "-f", name) })
		logs = func() string {
			cmd := exec.Command(e.cli, "logs", name)
			cmd.Env = append(os.Environ(), "DOCKER_HOST="+e.host)
			out, _ := cmd.CombinedOutput()
			return string(out)
		}
		exited = func() (string, bool) {
			out, err := e.docker("inspect", "--format", "{{.State.Status}} {{.State.ExitCode}}", name)
			return out, err == nil && strings.HasPrefix(out, "exited")
		}
		return name, logs, exited
	}
	noProvider := func(t *testing.T) {
		t.Helper()
		if out, _ := e.docker("ps", "--filter", "label="+labelTransport+"="+AdapterID, "--format", "{{.Names}}"); strings.TrimSpace(out) != "" {
			t.Fatalf("a refused placement left a running provider: %s", out)
		}
	}
	containerRoot := "/srv/adp-root"
	if e.class == HostLinux || e.class == HostMacOS {
		containerRoot = e.root
	}

	t.Run("native host driver "+contract["native host driver"], func(t *testing.T) {
		// Proved by the attempt every other live test runs; asserted here so the
		// contract's case is executed in this test too.
		adapter := e.adapter()
		handle, err := e.run(adapter, "task-native", "report")
		if err != nil {
			t.Fatalf("the native host driver was refused: %v", err)
		}
		if observation := finish(t, adapter, handle); observation.Snapshot.State != agentcontract.TaskStateCompleted {
			t.Fatalf("the native host driver's attempt = %s", observation.Snapshot.State)
		}
	})

	t.Run("containerized with roots at identical paths "+contract["containerized with roots at identical paths"], func(t *testing.T) {
		switch contract["containerized with roots at identical paths"] {
		case placementPasses:
			name, logs, _ := run(t, e, containerRoot, "", e.class)
			waitUntil(t, "the containerized driver to start an attempt", 90*time.Second, func() bool {
				return strings.Contains(logs(), "STARTED")
			})
			if names := e.containerNames(); len(names) != 1 {
				t.Fatalf("provider containers = %v, want exactly the one attempt", names)
			}
			// Losing the containerized driver kills the attempt through the lifeline.
			if _, err := e.docker("rm", "-f", name); err != nil {
				t.Fatal(err)
			}
			waitUntil(t, "the attempt to die with its containerized driver", 30*time.Second, func() bool {
				out, _ := e.docker("ps", "--filter", "label="+labelTransport+"="+AdapterID, "--format", "{{.Names}}")
				return strings.TrimSpace(out) == ""
			})
		case placementInapplicable:
			// The production constructor, run inside a container, must refuse the
			// placement for the contract's reasons. Claiming this host's own binding
			// is refused because the binding is native-only (and, on Windows,
			// because the host's root paths cannot exist in a Linux container);
			// claiming the only binding a container can claim, Linux, is refused
			// because Docker Desktop's engine is not a rootless engine.
			for _, claim := range []struct {
				host    HostClass
				mountAt string
				want    string
			}{
				{e.class, "", "REFUSED " + map[HostClass]string{HostMacOS: CodeHostCapability, HostWindows: CodeActivationInvalid}[e.class]},
				{HostLinux, "/srv/adp-root", "REFUSED " + CodeHostCapability},
			} {
				_, logs, exited := run(t, e, claim.mountAt, "construct", claim.host)
				waitUntil(t, "the constructor to answer", 90*time.Second, func() bool { _, done := exited(); return done })
				t.Logf("claiming %s from a container: %s", claim.host, strings.TrimSpace(logs()))
				if !strings.Contains(logs(), claim.want) {
					t.Fatalf("claiming %s from a container: got %q, want %q", claim.host, strings.TrimSpace(logs()), claim.want)
				}
			}
			noProvider(t)
		default:
			t.Fatal("unknown placement outcome")
		}
	})

	t.Run("containerized with roots at other paths "+contract["containerized with roots at other paths"], func(t *testing.T) {
		// A fresh fixture, so the only possible reason for a refusal is the topology.
		fresh := newLiveEnv(t, canaryImage())
		_, logs, exited := run(t, fresh, "/mapped-adp-root", "", e.class)
		waitUntil(t, "the containerized driver to give up", 90*time.Second, func() bool {
			_, done := exited()
			return done
		})
		t.Logf("refusal reported by the containerized driver: %s", strings.TrimSpace(logs()))
		if text := logs(); strings.Contains(text, "cannot be reached") {
			t.Fatalf("the refusal was an unreachable engine, not the topology:\n%s", text)
		}
		if text := logs(); strings.Contains(text, "durable execution marker") || strings.Contains(text, "could not be written") ||
			strings.Contains(text, "could not be created") {
			t.Fatalf("the refusal was stale state, not the topology:\n%s", text)
		}
		if strings.Contains(logs(), "STARTED") {
			t.Fatalf("a driver whose roots resolve to other directories started an attempt:\n%s", logs())
		}
		if status, _ := exited(); strings.HasSuffix(status, " 0") {
			t.Fatalf("the refused driver exited cleanly: %s", status)
		}
		noProvider(t)
	})
}

// TestLiveMountIdentityRefusesALookalikeAndAWrongTranslation proves the
// path-identity half of the contract against the real engine for the native
// driver: both nonces pass on the bound host with the engine reporting the
// granted sources, a lookalike tree behind the granted path is refused by the
// nonce, and a deliberately wrong translation is refused by the exactness check.
func TestLiveMountIdentityRefusesALookalikeAndAWrongTranslation(t *testing.T) {
	t.Run("the bound host passes both nonces", func(t *testing.T) {
		e := newLiveEnv(t, canaryImage())
		controller := mustProductionController(t, e.cfg)
		id := markerID("task-identity", "a", "k")
		contextDir := filepath.Join(e.cfg.StateDir, "context", id)
		if err := os.MkdirAll(contextDir, 0o755); err != nil {
			t.Fatal(err)
		}
		spec := processSpec{MarkerID: id, Workspace: e.cfg.WorkspaceRoots[0], ContextDir: contextDir, SessionID: providerSessionID(id), Prompt: "canary:hold"}
		handle, err := controller.CreateHeld(spec)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			_ = controller.Terminate(handle)
			_ = controller.Remove(handle, spec)
		}()
		if err := controller.Verify(handle, spec); err != nil {
			t.Fatalf("the granted directories did not prove themselves: %v", err)
		}
		mounts, err := e.docker("inspect", "--format", "{{json .Mounts}}", attemptName(id))
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("engine-reported mounts: %s", mounts)
		for _, source := range []string{spec.Workspace, spec.ContextDir, e.cfg.ProviderKeyFile} {
			encoded, _ := json.Marshal(source)
			if !strings.Contains(mounts, string(encoded)) {
				t.Fatalf("the engine does not report the granted source %s: %s", source, mounts)
			}
		}
	})

	t.Run("a lookalike tree behind the granted path is refused", func(t *testing.T) {
		e := newLiveEnv(t, canaryImage())
		root := e.cfg.WorkspaceRoots[0]
		real, lookalike, granted := filepath.Join(root, "real"), filepath.Join(root, "lookalike"), filepath.Join(root, "granted")
		for _, dir := range []string{real, lookalike} {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("fixture\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		taskID, key := "task-lookalike", "key-task-lookalike"
		id := markerID(taskID, key, key)
		// The lookalike even carries a nonce file of the attempt's own name.
		if err := os.WriteFile(filepath.Join(lookalike, workspaceNonceName(id)), []byte("not this attempt's nonce"), 0o444); err != nil {
			t.Fatal(err)
		}
		linkDir(t, granted, real)
		controller := mustProductionController(t, e.cfg)
		// Between the nonce write and the container start, the granted path is
		// re-pointed at the lookalike: the engine then mounts a different tree than
		// the one the driver wrote its nonce into.
		controller.runner = &swapBeforeRun{inner: controller.runner, swap: func() { linkDir(t, granted, lookalike) }}
		adapter, err := newAdapter(e.cfg, controller, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		artifact := testArtifact()
		if err := adapter.StageContext(taskID, artifact.EvidenceDigest, granted, testOutputContract, artifact); err != nil {
			t.Fatal(err)
		}
		request := requestFor(e.cfg, taskID, key)
		request.ExecutionGrant.WorkspaceRoots = []string{granted}
		request.Workflow.Pointer = "canary:report"
		_, err = adapter.StartTask(context.Background(), request)
		// Either half of the proof may be the one that sees the lookalike: the
		// exactness check when the engine reports the resolved source, or the
		// workspace nonce when it reports the granted path verbatim. Both refuse
		// with the same typed code before anything is released.
		if codeOf(err) != CodeCredentialProbe ||
			!(strings.Contains(err.Error(), "workspace mount is not the granted directory") ||
				strings.Contains(err.Error(), "not the activation-translated path")) {
			t.Fatalf("err=%v, want the workspace nonce or exactness refusal", err)
		}
		t.Logf("the lookalike was refused by: %v", err)
		if names := e.containerNames(); len(names) != 0 {
			t.Fatalf("a lookalike attempt left containers: %v", names)
		}
	})

	t.Run("a deliberately wrong translation is refused", func(t *testing.T) {
		e := newLiveEnv(t, canaryImage())
		controller := mustProductionController(t, e.cfg)
		controller.translate = func(path string) (string, error) {
			return "/run/desktop/mnt/host/c" + filepath.ToSlash(strings.TrimPrefix(path, filepath.VolumeName(path))), nil
		}
		adapter, err := newAdapter(e.cfg, controller, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		_, err = e.run(adapter, "task-translation", "report")
		if codeOf(err) != CodeCredentialProbe || !strings.Contains(err.Error(), "not the activation-translated path") {
			t.Fatalf("err=%v, want the exactness refusal", err)
		}
		if names := e.containerNames(); len(names) != 0 {
			t.Fatalf("a mistranslated attempt left containers: %v", names)
		}
	})
}

// swapBeforeRun re-points a directory link just before the held container is
// started, simulating an engine that resolves the granted path to another tree.
type swapBeforeRun struct {
	inner dockerRunner
	swap  func()
}

func (s *swapBeforeRun) Output(ctx context.Context, args ...string) ([]byte, []byte, error) {
	return s.inner.Output(ctx, args...)
}

func (s *swapBeforeRun) Start(args ...string) (dockerClient, error) {
	if len(args) > 1 && args[0] == "run" && args[1] == "--interactive" {
		s.swap()
	}
	return s.inner.Start(args...)
}

// linkDir points link at target, replacing an existing link. Windows uses a
// directory junction, which needs no privilege; elsewhere a symlink is swapped
// in atomically.
func linkDir(t *testing.T, link, target string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		if _, err := os.Lstat(link); err == nil {
			if out, err := exec.Command("cmd", "/c", "rmdir", link).CombinedOutput(); err != nil {
				t.Fatalf("remove junction: %v: %s", err, out)
			}
		}
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
			t.Fatalf("create junction: %v: %s", err, out)
		}
		return
	}
	temp := link + ".swap"
	_ = os.Remove(temp)
	if err := os.Symlink(target, temp); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(temp, link); err != nil {
		t.Fatal(err)
	}
}

func TestLiveContainmentAndRecovery(t *testing.T) {
	e := newLiveEnv(t, canaryImage())
	adapter := e.adapter()
	handle, err := e.run(adapter, "task-daemon", "daemonize")
	if err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the daemonized grandchild", 30*time.Second, func() bool {
		top, _ := e.docker("top", attemptName(handle.ProviderTaskID))
		return strings.Contains(top, "sleep 600")
	})
	if _, err := adapter.CancelTask(context.Background(), handle); err != nil {
		t.Fatalf("cancel: %v", err)
	}
	if names := e.containerNames(); len(names) != 0 {
		t.Fatalf("the grandchild's container survived the cancel: %v", names)
	}
}

func TestLiveConcurrentAttemptsKeepSeparateProofs(t *testing.T) {
	e := newLiveEnv(t, canaryImage())
	adapter := e.adapter()
	a, err := e.run(adapter, "task-a", "hold")
	if err != nil {
		t.Fatalf("attempt A: %v", err)
	}
	b, err := e.run(adapter, "task-b", "hold")
	if err != nil {
		t.Fatalf("attempt B beside A: %v", err)
	}
	fileB := filepath.Join(e.cfg.WorkspaceRoots[0], workspaceNonceName(b.ProviderTaskID))
	if _, err := e.docker("kill", attemptName(a.ProviderTaskID)); err != nil {
		t.Fatal(err)
	}
	observation := finish(t, adapter, a)
	if observation.Snapshot.State != agentcontract.TaskStateFailed {
		t.Fatalf("a crashed attempt state = %s", observation.Snapshot.State)
	}
	if _, err := os.Stat(fileB); err != nil {
		t.Fatalf("A's crash and recovery removed B's proof: %v", err)
	}
	if _, err := adapter.CancelTask(context.Background(), b); err != nil {
		t.Fatal(err)
	}
}

func TestLiveCredentialIdentityRefusals(t *testing.T) {
	t.Run("a wrong valid key", func(t *testing.T) {
		e := newLiveEnv(t, canaryImage())
		adapter := e.adapter()
		other := filepath.Join(filepath.Dir(e.cfg.ProviderKeyFile), "other.key")
		if err := os.WriteFile(other, []byte("sk-ant-api03-ANOTHERLIVEKEY"+randomHex(12)), 0o600); err != nil {
			t.Fatal(err)
		}
		e.makeReadable(filepath.Dir(other), other)
		// A same-path replacement: the approved path now holds different bytes.
		if err := os.Rename(other, e.cfg.ProviderKeyFile); err != nil {
			t.Fatal(err)
		}
		e.makeReadable(filepath.Dir(e.cfg.ProviderKeyFile), e.cfg.ProviderKeyFile)
		if _, err := e.run(adapter, "task-wrong-key", "report"); codeOf(err) != CodeCredentialProbe {
			t.Fatalf("err=%v, want %q", err, CodeCredentialProbe)
		}
		if names := e.containerNames(); len(names) != 0 {
			t.Fatalf("a refused attempt left containers: %v", names)
		}
	})
}

func TestLiveManagedStateRefusals(t *testing.T) {
	for _, mode := range []string{"oauth_token", "remote-loaded"} {
		t.Run(mode, func(t *testing.T) {
			e := newLiveEnv(t, canaryImage("CANARY_MODE="+mode))
			// Capture must record what it sees so the operator can see the refusal;
			// the bound config therefore carries the digest of a boundary that the
			// attempt itself will refuse at the probe.
			adapter := e.adapter()
			if _, err := e.run(adapter, "task-managed", "report"); codeOf(err) != CodeCredentialProbe {
				t.Fatalf("err=%v, want %q", err, CodeCredentialProbe)
			}
		})
	}
}

func TestLiveCaptureIsReproducible(t *testing.T) {
	e := newLiveEnv(t, canaryImage())
	capture := e.cfg
	capture.BoundaryProofDigest, capture.CredentialFingerprint = "", ""
	controller, err := newProductionController(capture)
	if err != nil {
		t.Fatal(err)
	}
	first, err := controller.Capture()
	if err != nil {
		t.Fatal(err)
	}
	second, err := controller.Capture()
	if err != nil || first != second {
		t.Fatalf("capture is not reproducible:\n%+v\n%+v\n%v", first, second, err)
	}
	if first.BoundaryProofDigest != e.cfg.BoundaryProofDigest {
		t.Fatal("capture disagrees with the bound activation")
	}
	if names := e.containerNames(); len(names) != 0 {
		t.Fatalf("capture left containers: %v", names)
	}
}

func TestLiveARootfulLinuxEngineIsRefused(t *testing.T) {
	host := os.Getenv("ADP_LIVE_ROOTFUL_HOST")
	if host == "" {
		t.Skip("no rootful engine endpoint supplied (ADP_LIVE_ROOTFUL_HOST)")
	}
	e := newLiveEnv(t, canaryImage())
	cfg := e.cfg
	cfg.DockerHost = host
	cfg.Host = HostLinux
	controller, err := newProductionController(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := controller.Preflight(); codeOf(err) != CodeHostCapability {
		t.Fatalf("err=%v, want %q for a rootful engine", err, CodeHostCapability)
	}
}

func TestLiveAmbientSelectorsCannotRedirectTheRuntime(t *testing.T) {
	e := newLiveEnv(t, canaryImage())
	t.Setenv("DOCKER_CONTEXT", "elsewhere")
	if _, err := newAdapter(e.cfg, mustProductionController(t, e.cfg), time.Now); codeOf(err) != CodeHostCapability {
		t.Fatalf("err=%v, want %q for a conflicting DOCKER_CONTEXT", err, CodeHostCapability)
	}
}

func mustProductionController(t *testing.T, cfg Config) *containerController {
	t.Helper()
	controller, err := newProductionController(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return controller
}

// --- the real pinned CLI -------------------------------------------------------

// TestLivePinnedCLIAcceptsTheConstructedLaunch runs the provider image's REAL
// pinned CLI with no credential. With the exact constructed command it must get
// past argument and session-id validation and stop only at authentication; with
// the raw 64-hex marker id it must fail with the invalid-session-id error. It
// also proves the managed apiKeyHelper path end to end through the image.
func TestLivePinnedCLIAcceptsTheConstructedLaunch(t *testing.T) {
	e := newLiveEnv(t, func(e *liveEnv) string { return e.buildImage("runtime") })
	id := markerID("task-cli", "a", "k")
	prefix := commandPrefix([]string{"Read", "Grep", "Glob"})
	spec := processSpec{MarkerID: id, SessionID: providerSessionID(id), Prompt: "Role: Implementer"}
	base := []string{"run", "--rm", "--user", containerUser, "--read-only", "--cap-drop", "ALL",
		"--tmpfs", "/tmp:" + tmpfsOptions, "--tmpfs", homeDir + ":" + homeTmpfs,
		"--env", "HOME=" + homeDir, "--env", "DISABLE_AUTOUPDATER=1", "--entrypoint", "/adp/claude", e.cfg.ImageID}
	good := append(append([]string{}, base...), prefix...)
	good = append(good, "--session-id", spec.SessionID, "--add-dir=/tmp", spec.Prompt)
	out, _ := e.docker(good...)
	if strings.Contains(out, "Invalid session ID") || strings.Contains(out, "requires --verbose") || strings.Contains(out, "Input must be provided") {
		t.Fatalf("the constructed launch was rejected before authentication:\n%.600s", out)
	}
	// The image's managed apiKeyHelper is declared but, with no init holding a
	// staged key, it fails: the CLI stops at authentication either way.
	if !strings.Contains(out, "authentication_failed") && !strings.Contains(out, "Not logged in") &&
		!strings.Contains(out, "apiKeyHelper script is failing") {
		t.Fatalf("the constructed launch did not stop at authentication:\n%s", out[strings.Index(out, `"type":"assistant"`):])
	}

	raw := append(append([]string{}, base...), prefix...)
	raw = append(raw, "--session-id", id, "--add-dir=/tmp", spec.Prompt)
	out, _ = e.docker(raw...)
	if !strings.Contains(out, "Invalid session ID") {
		t.Fatalf("the raw marker id was not rejected:\n%.600s", out)
	}

	// The managed-settings path through the real image: the probe observes
	// api_key_helper and a skipped remote fetch.
	probe := e.cfg
	controller := mustProductionController(t, probe)
	outcome, err := controller.probeManagedState()
	if err != nil {
		t.Fatalf("probe the real image: %v", err)
	}
	if outcome.AuthMethod != "api_key_helper" || outcome.Remote != "skipped" || outcome.Credential != hexSHA256Fingerprint(e.key) {
		t.Fatalf("real-image probe = %+v", outcome)
	}
}

func hexSHA256Fingerprint(key []byte) string { return credentialOf(key) }

// TestLiveImplementProfileWritesOnlyTheWorkTree is the live half of T-4: against
// the real engine the canary's write succeeds in the implement work tree and
// fails in the observe workspace, no other path is writable, and the container
// carries no git metadata and no credential variable.
func TestLiveImplementProfileWritesOnlyTheWorkTree(t *testing.T) {
	e := newLiveEnv(t, canaryImage())
	worktrees := filepath.Join(e.root, "worktrees")
	worktree := filepath.Join(worktrees, "attempt-1")
	if err := os.MkdirAll(worktree, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(worktree, 0o777); err != nil {
		t.Fatal(err)
	}
	e.cfg.Implement = ImplementConfig{Enabled: true, WorkspaceRoot: worktrees}
	capture := e.cfg
	capture.BoundaryProofDigest, capture.CredentialFingerprint = "", ""
	report, err := CaptureProbeProfile(capture, ProfileImplement)
	if err != nil {
		t.Fatalf("capture the implement profile: %v", err)
	}
	e.cfg.Implement.BoundaryProofDigest = report.BoundaryProofDigest
	adapter := e.adapter()

	artifact := testArtifact()
	if err := adapter.StageContext("task-write", artifact.EvidenceDigest, worktree, testOutputContract, artifact); err != nil {
		t.Fatal(err)
	}
	request := requestFor(e.cfg, "task-write", "key-task-write")
	request.Workflow.Pointer = "canary:write-probe"
	request.ExecutionGrant = agentcontract.ExecutionGrant{
		AllowedOperations: []string{OperationImplement}, WorkspaceRoots: []string{worktree}, NetworkPolicy: "none",
	}
	handle, err := adapter.StartTask(context.Background(), request)
	if err != nil {
		t.Fatalf("start the implement attempt: %v", err)
	}
	if observation := finish(t, adapter, handle); observation.Snapshot.State != agentcontract.TaskStateCompleted {
		t.Fatalf("state=%s err=%+v", observation.Snapshot.State, observation.Snapshot.TerminalError)
	}
	got := canaryReport(t, adapter, "task-write")
	if str(got, "workspace_write_error") != "" {
		t.Fatalf("the implement work tree was not writable: %v", got["workspace_write_error"])
	}
	for _, key := range []string{"context_write_error", "rootfs_write_error"} {
		if str(got, key) == "" {
			t.Fatalf("%s: a path other than the work tree was writable", key)
		}
	}
	if got["git_metadata_present"] != false {
		t.Fatal("the work tree carries git metadata")
	}
	names, _ := got["env_names"].([]any)
	for _, name := range names {
		for _, prefix := range []string{"GH_TOKEN", "GITHUB_", "SSH_", "ANTHROPIC_", "CLAUDE_CODE_"} {
			if strings.HasPrefix(fmt.Sprint(name), prefix) {
				t.Fatalf("the implement container carries %v", name)
			}
		}
	}
	if _, err := os.Stat(filepath.Join(worktree, "probe-edit.txt")); err != nil {
		t.Fatalf("the edit did not reach the host work tree: %v", err)
	}

	// The same probe under the observe profile fails its very first write.
	if err := adapter.StageContext("task-observe", artifact.EvidenceDigest, e.cfg.WorkspaceRoots[0], testOutputContract, artifact); err != nil {
		t.Fatal(err)
	}
	observeRequest := requestFor(e.cfg, "task-observe", "key-task-observe")
	observeRequest.Workflow.Pointer = "canary:write-probe"
	observeHandle, err := adapter.StartTask(context.Background(), observeRequest)
	if err != nil {
		t.Fatal(err)
	}
	finish(t, adapter, observeHandle)
	if str(canaryReport(t, adapter, "task-observe"), "workspace_write_error") == "" {
		t.Fatal("the observe workspace accepted a write")
	}
}
