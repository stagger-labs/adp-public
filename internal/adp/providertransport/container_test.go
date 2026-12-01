package providertransport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// --- the fake engine ---------------------------------------------------------
//
// fakeEngine implements dockerRunner over an in-memory engine. It builds each
// container's `docker inspect` document from the exact `docker run` argv the
// transport sent, and it plays the pinned init: it reads the nonces and the key
// from the directories the engine would have mounted, so a lookalike tree, a
// wrong translation or a replaced key is observed the way the real init would
// observe it.

type fakeContainer struct {
	name     string
	doc      inspectDoc
	mounts   map[string]string // destination -> engine-visible directory or file
	stdinR   *io.PipeReader
	stdinW   *io.PipeWriter
	stdout   *bufPipe
	done     chan struct{}
	mu       sync.Mutex
	released bool
	stopped  bool
}

func (c *fakeContainer) stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped {
		return
	}
	c.stopped = true
	c.doc.State.Running = false
	c.doc.State.Status = "exited"
	c.stdout.Close()
	close(c.done)
}

func (c *fakeContainer) running() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.stopped
}

func (c *fakeContainer) wasReleased() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.released
}

// bufPipe is a non-blocking-write pipe, so a test can emit provider output
// before the transport's reader is scheduled.
type bufPipe struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    bytes.Buffer
	closed bool
}

func newBufPipe() *bufPipe {
	p := &bufPipe{}
	p.cond = sync.NewCond(&p.mu)
	return p
}

func (p *bufPipe) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return 0, io.ErrClosedPipe
	}
	p.buf.Write(b)
	p.cond.Broadcast()
	return len(b), nil
}

func (p *bufPipe) Read(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for p.buf.Len() == 0 && !p.closed {
		p.cond.Wait()
	}
	if p.buf.Len() == 0 {
		return 0, io.EOF
	}
	return p.buf.Read(b)
}

func (p *bufPipe) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	p.cond.Broadcast()
}

type fakeEngine struct {
	t     *testing.T
	mu    sync.Mutex
	class HostClass

	infoDoc map[string]any
	network networkFacts
	image   imageFacts

	// sourcePrefix mimics the engine's reported translation of a bind source.
	sourcePrefix string
	// remap redirects what the engine resolves a destination to (a lookalike).
	remap map[string]string
	// keyOverride replaces the key bytes the engine resolves.
	keyOverride []byte

	containers map[string]*fakeContainer
	order      []string
	nextID     int
	log        []string
	runStarts  int

	infoErr error
	psErr   error
	killErr error
	// ignoreKill makes kill report success without stopping the container.
	ignoreKill bool
	runErr     error
	rmErr      error
	// inspectErr makes every container inspection fail as an unreachable engine.
	inspectErr error

	// drift mutates the inspect document of an attempt container.
	drift func(*inspectDoc)

	probeAuth   string
	probeRemote string
	probeOmit   bool
	probeBlock  bool
	// probeKey makes the probe container see different key bytes.
	probeKey []byte
	probeErr error
	revoked  bool

	holdSilently bool
	badHandshake bool
	stderrText   string
}

func newFakeEngine(t *testing.T, class HostClass) *fakeEngine {
	t.Helper()
	e := &fakeEngine{
		t: t, class: class,
		containers:  map[string]*fakeContainer{},
		remap:       map[string]string{},
		probeAuth:   "api_key_helper",
		probeRemote: "skipped",
	}
	options := []string{"name=seccomp,profile=builtin", "name=cgroupns"}
	driver := "cgroupfs"
	if class == HostLinux {
		options = append(options, "name=rootless")
		driver = "systemd"
	}
	e.infoDoc = map[string]any{
		"ID": "engine-1", "OSType": "linux", "CgroupVersion": "2", "CgroupDriver": driver,
		"LiveRestoreEnabled": false, "MemoryLimit": true, "CpuCfsQuota": true, "CpuCfsPeriod": true,
		"PidsLimit": true, "Warnings": nil, "SecurityOptions": options,
	}
	e.network = networkFacts{ID: strings.Repeat("c", 64), Driver: "bridge", Scope: "local", Name: "adp-bridge"}
	e.image = imageFacts{ID: "sha256:" + strings.Repeat("a", 64), Os: "linux"}
	e.image.Config.User = containerUser
	e.image.Config.Entrypoint = []string{initPath}
	return e
}

func (e *fakeEngine) record(args []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.log = append(e.log, strings.Join(args, " "))
}

func (e *fakeEngine) commands() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string{}, e.log...)
}

func exitError(stderr string) ([]byte, []byte, error) {
	return nil, []byte(stderr), errors.New("exit status 1")
}

func (e *fakeEngine) Output(ctx context.Context, args ...string) ([]byte, []byte, error) {
	e.record(args)
	if len(args) == 0 {
		return exitError("no command")
	}
	switch args[0] {
	case "info":
		if e.infoErr != nil {
			return nil, nil, e.infoErr
		}
		payload, _ := json.Marshal(e.infoDoc)
		return payload, nil, nil
	case "network":
		payload, _ := json.Marshal(e.network)
		return payload, nil, nil
	case "image":
		payload, _ := json.Marshal(e.image)
		return payload, nil, nil
	case "inspect":
		return e.inspectOutput(args[len(args)-1])
	case "kill":
		return e.killOutput(args[len(args)-1])
	case "rm":
		if e.rmErr != nil {
			return nil, nil, e.rmErr
		}
		name := args[len(args)-1]
		e.mu.Lock()
		c, ok := e.containers[name]
		delete(e.containers, name)
		e.mu.Unlock()
		if !ok {
			return exitError("Error response from daemon: No such container: " + name)
		}
		c.stop()
		return nil, nil, nil
	case "ps":
		if e.psErr != nil {
			return nil, nil, e.psErr
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		var names []string
		for _, name := range e.order {
			if c, ok := e.containers[name]; ok && c.doc.Config.Labels[labelKind] == kindAttempt {
				names = append(names, name)
			}
		}
		return []byte(strings.Join(names, "\n")), nil, nil
	case "run":
		return e.oneShot(ctx, args)
	}
	return exitError("unsupported command " + args[0])
}

func (e *fakeEngine) inspectOutput(nameOrID string) ([]byte, []byte, error) {
	if e.inspectErr != nil {
		return nil, nil, e.inspectErr
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for name, c := range e.containers {
		if name != nameOrID && c.doc.ID != nameOrID {
			continue
		}
		doc := c.doc
		c.mu.Lock()
		doc.State.Running = !c.stopped
		c.mu.Unlock()
		payload, _ := json.Marshal(doc)
		if e.drift != nil {
			// Drift mutates a deep copy, so a drift applies once per inspection.
			var copied inspectDoc
			_ = json.Unmarshal(payload, &copied)
			e.drift(&copied)
			payload, _ = json.Marshal(copied)
		}
		return payload, nil, nil
	}
	return exitError("Error: No such object: " + nameOrID)
}

func (e *fakeEngine) killOutput(name string) ([]byte, []byte, error) {
	if e.killErr != nil {
		return nil, nil, e.killErr
	}
	e.mu.Lock()
	c, ok := e.containers[name]
	e.mu.Unlock()
	if !ok {
		return exitError("Error response from daemon: No such container: " + name)
	}
	if !c.running() {
		return exitError("Error response from daemon: container is not running")
	}
	if !e.ignoreKill {
		c.stop()
	}
	return nil, nil, nil
}

// keyBytesFor resolves the key the engine would mount.
func (e *fakeEngine) keyBytesFor(source string) []byte {
	if e.keyOverride != nil {
		return e.keyOverride
	}
	data, _ := os.ReadFile(source)
	return data
}

func credentialOf(key []byte) string {
	sum := sha256.Sum256(append([]byte("adp.provider-credential/v1\x00"), key...))
	return hex.EncodeToString(sum[:])
}

// oneShot plays the non-interactive `docker run --rm` containers: the managed
// state probe, the fingerprint capture and the revocation check.
func (e *fakeEngine) oneShot(ctx context.Context, args []string) ([]byte, []byte, error) {
	if e.runErr != nil {
		return nil, nil, e.runErr
	}
	mode := args[len(args)-1]
	run := parseRun(args)
	switch mode {
	case "probe":
		if e.probeBlock {
			<-ctx.Done()
			return nil, nil, ctx.Err()
		}
		if e.probeErr != nil {
			return nil, nil, e.probeErr
		}
		if e.probeOmit {
			return []byte("noise\n"), nil, nil
		}
		key := e.keyBytesFor(run.mounts[keySourceMount])
		if e.probeKey != nil {
			key = e.probeKey
		}
		line := fmt.Sprintf("noise first\n%s probe credential=%s auth_method=%s remote=%s\n",
			initProtocol, credentialOf(key), e.probeAuth, e.probeRemote)
		return []byte(line), nil, nil
	case "revocation-check":
		if e.revoked {
			return nil, nil, nil
		}
		return exitError("not revoked")
	case "fingerprint":
		key := e.keyBytesFor(run.mounts[keySourceMount])
		return []byte(initProtocol + " fingerprint=" + credentialOf(key) + "\n"), nil, nil
	}
	return exitError("unsupported one-shot " + mode)
}

type parsedRun struct {
	name        string
	labels      map[string]string
	user        string
	readOnly    bool
	capDrop     []string
	securityOpt []string
	pids        int64
	memory      int64
	memorySwap  int64
	cpus        float64
	ipc, cgroup string
	logDriver   string
	tmpfs       map[string]string
	network     string
	mounts      map[string]string // destination -> source
	mountRO     map[string]bool
	entrypoint  string
	env         []string
	workdir     string
	interactive bool
	rm          bool
	image       string
	cmd         []string
}

func parseRun(args []string) parsedRun {
	run := parsedRun{labels: map[string]string{}, tmpfs: map[string]string{}, mounts: map[string]string{}, mountRO: map[string]bool{}}
	i := 1
	for ; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "--") {
			break
		}
		switch arg {
		case "--interactive":
			run.interactive = true
			continue
		case "--rm":
			run.rm = true
			continue
		case "--read-only":
			run.readOnly = true
			continue
		}
		i++
		value := args[i]
		switch arg {
		case "--name":
			run.name = value
		case "--label":
			key, val, _ := strings.Cut(value, "=")
			run.labels[key] = val
		case "--user":
			run.user = value
		case "--cap-drop":
			run.capDrop = append(run.capDrop, value)
		case "--security-opt":
			run.securityOpt = append(run.securityOpt, value)
		case "--pids-limit":
			run.pids, _ = strconv.ParseInt(value, 10, 64)
		case "--memory":
			run.memory, _ = strconv.ParseInt(value, 10, 64)
		case "--memory-swap":
			run.memorySwap, _ = strconv.ParseInt(value, 10, 64)
		case "--cpus":
			run.cpus, _ = strconv.ParseFloat(value, 64)
		case "--ipc":
			run.ipc = value
		case "--cgroupns":
			run.cgroup = value
		case "--log-driver":
			run.logDriver = value
		case "--tmpfs":
			path, options, _ := strings.Cut(value, ":")
			run.tmpfs[path] = options
		case "--network":
			run.network = value
		case "--mount":
			var source, target string
			readonly := false
			for _, part := range strings.Split(value, ",") {
				switch {
				case strings.HasPrefix(part, "source="):
					source = strings.TrimPrefix(part, "source=")
				case strings.HasPrefix(part, "target="):
					target = strings.TrimPrefix(part, "target=")
				case part == "readonly":
					readonly = true
				}
			}
			run.mounts[target] = source
			run.mountRO[target] = readonly
		case "--entrypoint":
			run.entrypoint = value
		case "--env":
			run.env = append(run.env, value)
		case "--workdir":
			run.workdir = value
		default:
			panic("fake engine: unsupported flag " + arg)
		}
	}
	run.image = args[i]
	run.cmd = args[i+1:]
	return run
}

func (e *fakeEngine) Start(args ...string) (dockerClient, error) {
	e.record(args)
	if e.runErr != nil {
		return nil, e.runErr
	}
	run := parseRun(args)
	e.mu.Lock()
	e.nextID++
	id := fmt.Sprintf("%064x", e.nextID)
	e.runStarts++
	doc := inspectDoc{ID: id, Image: run.image}
	doc.State.Running = true
	doc.State.Status = "running"
	doc.Config.User = run.user
	doc.Config.Entrypoint = []string{run.entrypoint}
	doc.Config.Cmd = run.cmd
	doc.Config.Env = append([]string{}, run.env...)
	doc.Config.Labels = run.labels
	doc.Config.OpenStdin, doc.Config.StdinOnce, doc.Config.AttachStdin = run.interactive, run.interactive, run.interactive
	doc.Config.WorkingDir = run.workdir
	doc.HostConfig.Tmpfs = run.tmpfs
	doc.HostConfig.ReadonlyRootfs = run.readOnly
	doc.HostConfig.CapDrop = run.capDrop
	doc.HostConfig.SecurityOpt = run.securityOpt
	pids := run.pids
	doc.HostConfig.PidsLimit = &pids
	doc.HostConfig.Memory, doc.HostConfig.MemorySwap = run.memory, run.memorySwap
	doc.HostConfig.NanoCPUs = int64(run.cpus * 1e9)
	doc.HostConfig.NetworkMode = run.network
	doc.HostConfig.IpcMode, doc.HostConfig.CgroupnsMode = run.ipc, run.cgroup
	doc.HostConfig.Runtime = "runc"
	doc.HostConfig.LogConfig.Type = run.logDriver
	doc.NetworkSettings.Networks = map[string]struct {
		NetworkID string `json:"NetworkID"`
	}{"adp-bridge": {NetworkID: run.network}}
	visible := map[string]string{}
	for target, source := range run.mounts {
		doc.Mounts = append(doc.Mounts, struct {
			Type        string `json:"Type"`
			Source      string `json:"Source"`
			Destination string `json:"Destination"`
			RW          bool   `json:"RW"`
		}{Type: "bind", Source: e.sourcePrefix + source, Destination: target, RW: !run.mountRO[target]})
		visible[target] = source
		if alt, ok := e.remap[target]; ok {
			visible[target] = alt
		}
	}
	c := &fakeContainer{
		name: run.name, doc: doc, mounts: visible, stdout: newBufPipe(), done: make(chan struct{}),
	}
	c.stdinR, c.stdinW = io.Pipe()
	e.containers[run.name] = c
	e.order = append(e.order, run.name)
	holdSilently, badHandshake := e.holdSilently, e.badHandshake
	attempt := strings.TrimPrefix(run.name, "adp-attempt-")
	key := e.keyBytesFor(visible[keySourceMount])
	e.mu.Unlock()

	go e.playInit(c, attempt, key, holdSilently, badHandshake)
	return &fakeClient{engine: e, container: c}, nil
}

// playInit is the pinned init's held protocol.
func (e *fakeEngine) playInit(c *fakeContainer, attempt string, key []byte, silent, malformed bool) {
	if silent {
		return
	}
	hash := func(path string) string {
		data, err := os.ReadFile(path)
		if err != nil {
			return hexSHA256(nil)
		}
		return hexSHA256(data)
	}
	line := fmt.Sprintf("%s held attempt=%s context=%s workspace=%s credential=%s\n", initProtocol, attempt,
		hash(filepath.Join(c.mounts[contextMount], contextNonceName)),
		hash(filepath.Join(c.mounts[workspaceMount], workspaceNonceName(attempt))),
		credentialOf(key))
	if malformed {
		line = "hello\n"
	}
	_, _ = c.stdout.Write([]byte(line))
	buf := make([]byte, 1)
	if n, err := c.stdinR.Read(buf); err != nil || n != 1 || buf[0] != releaseByte {
		c.stop()
		return
	}
	c.mu.Lock()
	c.released = true
	c.mu.Unlock()
	_, _ = io.Copy(io.Discard, c.stdinR)
	c.stop()
}

type fakeClient struct {
	engine    *fakeEngine
	container *fakeContainer
}

func (c *fakeClient) Stdin() io.WriteCloser { return c.container.stdinW }
func (c *fakeClient) Stdout() io.Reader     { return c.container.stdout }
func (c *fakeClient) Stderr() string        { return c.engine.stderrText }
func (c *fakeClient) Done() <-chan struct{} { return c.container.done }
func (c *fakeClient) Kill()                 { _ = c.container.stdinW.Close() }

// emit writes provider stream lines once the init has released the provider.
func (e *fakeEngine) emit(lines ...string) {
	e.t.Helper()
	c := e.lastContainer()
	deadline := time.Now().Add(3 * time.Second)
	for !c.wasReleased() {
		if time.Now().After(deadline) {
			e.t.Fatal("the provider was never released")
		}
		time.Sleep(time.Millisecond)
	}
	for _, line := range lines {
		if _, err := io.WriteString(c.stdout, line+"\n"); err != nil {
			e.t.Fatalf("emit: %v", err)
		}
	}
}

// exit ends the provider: the init exits and the container stops.
func (e *fakeEngine) exit() { e.lastContainer().stop() }

func (e *fakeEngine) lastContainer() *fakeContainer {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.order) == 0 {
		e.t.Fatal("no container was created")
	}
	return e.containers[e.order[len(e.order)-1]]
}

func (e *fakeEngine) hasContainer(name string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, ok := e.containers[name]
	return ok
}

func (e *fakeEngine) liveCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	count := 0
	for _, c := range e.containers {
		if c.running() {
			count++
		}
	}
	return count
}

// plant adds a labeled container that no marker claims, as a crashed driver
// would leave behind.
func (e *fakeEngine) plant(markerID string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.nextID++
	name := attemptName(markerID)
	doc := inspectDoc{ID: fmt.Sprintf("%064x", e.nextID)}
	doc.State.Running = true
	doc.Config.Labels = map[string]string{labelTransport: AdapterID, labelKind: kindAttempt}
	c := &fakeContainer{name: name, doc: doc, stdout: newBufPipe(), done: make(chan struct{})}
	c.stdinR, c.stdinW = io.Pipe()
	e.containers[name] = c
	e.order = append(e.order, name)
}

// --- deterministic randomness and fixtures ------------------------------------

type detRand struct {
	mu sync.Mutex
	n  uint64
}

func (r *detRand) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := 0; i < len(p); {
		var counter [8]byte
		binary.BigEndian.PutUint64(counter[:], r.n)
		r.n++
		sum := sha256.Sum256(counter[:])
		i += copy(p[i:], sum[:])
	}
	return len(p), nil
}

const testKeyBytes = "sk-ant-api03-PLANTEDPROVIDERKEY0123456789abcdefghijkl"

var allHostClasses = []HostClass{HostLinux, HostMacOS, HostWindows}

func newTestController(cfg Config, engine *fakeEngine) *containerController {
	binding := newHostBinding(cfg.Host, func() error { return nil })
	c := newContainerController(cfg, engine, binding)
	c.lookupEnv = func(string) (string, bool) { return "", false }
	c.ignores = func(string) error { return nil }
	c.randRead = (&detRand{}).Read
	c.gitStatus = func(string) (string, error) { return "", nil }
	c.handshakeTimeout = 2 * time.Second
	c.probeTimeout = 3 * time.Second
	if cfg.Host == HostWindows {
		// The fixtures run on unix temp paths; the Windows class's drive-path
		// validation is covered by TestWindowsTranslationFixtures.
		c.translate = func(path string) (string, error) { return path, nil }
	}
	return c
}

// testConfigFor builds a valid activation over a fake engine, capturing the
// boundary digest and fingerprint the way an operator's -capture-probe would.
func testConfigFor(t *testing.T, class HostClass) (Config, *fakeEngine) {
	t.Helper()
	root := t.TempDir()
	workspace := filepath.Join(root, "workspace")
	if err := os.MkdirAll(workspace, 0o755); err != nil {
		t.Fatal(err)
	}
	keyDir := filepath.Join(root, "keys")
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(keyDir, "provider.key")
	if err := os.WriteFile(keyFile, []byte(testKeyBytes), 0o600); err != nil {
		t.Fatal(err)
	}
	cli := filepath.Join(root, "docker")
	if err := os.WriteFile(cli, []byte("docker-cli-fixture"), 0o700); err != nil {
		t.Fatal(err)
	}
	cliDigest, err := fileDigest(cli)
	if err != nil {
		t.Fatal(err)
	}
	engine := newFakeEngine(t, class)
	hostEndpoint := "unix:///var/run/docker.sock"
	if class == HostWindows {
		hostEndpoint = "npipe:////./pipe/docker_engine"
	}
	cfg := Config{
		Host: class, DockerCLIPath: cli, DockerCLIDigest: cliDigest, DockerHost: hostEndpoint,
		EngineID: "engine-1", ImageID: engine.image.ID, NetworkID: engine.network.ID,
		ProviderKeyFile: keyFile, KeyRotateBy: time.Now().Add(24 * time.Hour),
		PidsLimit: 128, MemoryBytes: 1 << 30, CPULimit: 1.5,
		ToolAllowlist: []string{"Read", "Grep", "Glob"}, DispatchableRoles: []string{"Implementer", "Reviewer"},
		WorkspaceRoots: []string{workspace}, StateDir: filepath.Join(root, "state"),
		PerTaskDeadline: 30 * time.Minute, MaxOutputBytes: 64 * 1024, MaxContextBytes: 32 * 1024,
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	report, err := newTestController(cfg, engine).Capture()
	if err != nil {
		t.Fatalf("capture the fixture activation: %v", err)
	}
	if report.CredentialFinger != "sha256:"+credentialOf([]byte(testKeyBytes)) {
		t.Fatalf("the captured fingerprint is not the key's fingerprint: %s", report.CredentialFinger)
	}
	cfg.BoundaryProofDigest = report.BoundaryProofDigest
	cfg.CredentialFingerprint = report.CredentialFinger
	engine.reset()
	return cfg, engine
}

// reset clears the engine's containers and log, keeping its configuration.
func (e *fakeEngine) reset() {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, c := range e.containers {
		c.stop()
	}
	e.containers = map[string]*fakeContainer{}
	e.order = nil
	e.log = nil
	e.runStarts = 0
}

type rig struct {
	adapter *Adapter
	engine  *fakeEngine
	config  Config
	control *containerController
}

func newRigFor(t *testing.T, class HostClass, mutate func(*Config, *fakeEngine)) *rig {
	t.Helper()
	cfg, engine := testConfigFor(t, class)
	if mutate != nil {
		mutate(&cfg, engine)
	}
	control := newTestController(cfg, engine)
	adapter, err := newAdapter(cfg, control, time.Now)
	if err != nil {
		t.Fatalf("construct adapter: %v", err)
	}
	return &rig{adapter: adapter, engine: engine, config: cfg, control: control}
}

// restart builds a fresh adapter over the same durable state and engine, which
// is exactly what a driver restart produces.
func (r *rig) restart(t *testing.T) *Adapter {
	t.Helper()
	control := newTestController(r.config, r.engine)
	adapter, err := newAdapter(r.config, control, time.Now)
	if err != nil {
		t.Fatalf("restart adapter: %v", err)
	}
	return adapter
}

// --- unit tests ----------------------------------------------------------------

func TestProviderSessionIDIsADeterministicVersionFiveUUID(t *testing.T) {
	pattern := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	first := providerSessionID(markerID("task-1", "a", "k"))
	if !pattern.MatchString(first) {
		t.Fatalf("session id %q is not an RFC 4122 version-5 UUID", first)
	}
	if first != providerSessionID(markerID("task-1", "a", "k")) {
		t.Fatal("a replayed attempt derived a different session id")
	}
	if first == providerSessionID(markerID("task-1", "b", "k")) {
		t.Fatal("distinct attempts share a session id")
	}
	if first == markerID("task-1", "a", "k") {
		t.Fatal("the session id is the raw marker id")
	}
}

// TestProviderSessionIDMatchesTheRFC4122KnownVector pins the derivation to the
// published version-5 algorithm using the DNS namespace vector.
func TestProviderSessionIDMatchesTheRFC4122KnownVector(t *testing.T) {
	namespace := mustParseUUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")
	if got := uuidV5(namespace, "www.example.com"); got != "2ed6657d-e927-568b-95e1-2665a8aea6a2" {
		t.Fatalf("version-5 derivation = %s", got)
	}
}

func TestRedactingCaptureRedactsBeforeRetaining(t *testing.T) {
	capture := &redactingCapture{limit: 1024}
	_, _ = capture.Write([]byte("auth failed for key " + testKeyBytes + "\nsecond line\npart"))
	_, _ = capture.Write([]byte("ial " + testKeyBytes))
	got := capture.String()
	if strings.Contains(got, "PLANTEDPROVIDERKEY") {
		t.Fatalf("retained stderr carries key material: %q", got)
	}
	if !strings.Contains(got, Redacted) || !strings.Contains(got, "second line") {
		t.Fatalf("redaction removed more than the key: %q", got)
	}
	small := &redactingCapture{limit: 8}
	_, _ = small.Write([]byte("0123456789abcdef\nmore\n"))
	if len(small.String()) > 8 {
		t.Fatalf("retained stderr exceeds its bound: %q", small.String())
	}
}

// TestRedactingCaptureNeverSplitsAKeyAcrossABoundary is the regression for the
// boundary leak: a key straddling the point where an overlong line is forced
// out, or arriving in arbitrary chunks, must never be retained raw.
func TestRedactingCaptureNeverSplitsAKeyAcrossABoundary(t *testing.T) {
	key := testKeyBytes
	assertClean := func(t *testing.T, label, got string) {
		t.Helper()
		for _, fragment := range []string{"PLANTEDPROVIDERKEY", "api03-PLANTED", "sk-ant-api03-PLA"} {
			if strings.Contains(got, fragment) {
				t.Fatalf("%s: retained stderr carries key material %q: %.120q", label, fragment, got)
			}
		}
	}
	// Every offset of the key relative to the forced-flush boundary.
	for offset := capturePending - len(key) - 8; offset <= capturePending+8; offset++ {
		line := strings.Repeat("a ", offset/2) + key + " tail"
		capture := &redactingCapture{limit: 1 << 20}
		_, _ = capture.Write([]byte(line))
		assertClean(t, fmt.Sprintf("offset %d", offset), capture.String())
	}
	// Arbitrary chunking of a long line, including one byte at a time.
	for _, chunk := range []int{1, 3, 7, 61, 500, 4095, 4096, 4097} {
		line := strings.Repeat("x ", 3000) + "auth failed for " + key + strings.Repeat(" y", 3000) + "\n"
		capture := &redactingCapture{limit: 1 << 20}
		for i := 0; i < len(line); i += chunk {
			end := min(i+chunk, len(line))
			_, _ = capture.Write([]byte(line[i:end]))
		}
		assertClean(t, fmt.Sprintf("chunk %d", chunk), capture.String())
	}
	// A run with no usable boundary is dropped, never kept raw.
	capture := &redactingCapture{limit: 1 << 20}
	_, _ = capture.Write([]byte(strings.Repeat("z", 3*capturePending) + key))
	assertClean(t, "boundaryless run", capture.String())
	if !strings.Contains(capture.String(), "TRUNCATED") {
		t.Fatal("a boundaryless overlong run was neither redacted nor marked")
	}
	// The bound still holds.
	small := &redactingCapture{limit: 64}
	_, _ = small.Write([]byte(strings.Repeat("word ", 5000)))
	if len(small.String()) > 64+captureCarry+capturePending {
		t.Fatalf("retained stderr is unbounded: %d", len(small.String()))
	}
}

func TestHandshakeFollowsItsGrammar(t *testing.T) {
	hex64 := func(c string) string { return strings.Repeat(c, 64) }
	good := fmt.Sprintf("adp-provider-init/v1 held attempt=%s context=%s workspace=%s credential=%s\n", hex64("1"), hex64("2"), hex64("3"), hex64("4"))
	if hello, err := parseHandshake(good); err != nil || hello.Credential != hex64("4") || hello.Attempt != hex64("1") {
		t.Fatalf("hello=%+v err=%v", hello, err)
	}
	for _, bad := range []string{
		"", "adp-provider-init/v2 held attempt=" + hex64("1"),
		strings.Replace(good, " held ", " released ", 1),
		strings.TrimSuffix(good, "\n") + " extra=1\n",
		strings.Replace(good, hex64("2"), strings.Repeat("2", 63), 1),
		strings.Replace(good, hex64("3"), strings.ToUpper(hex64("a")), 1),
	} {
		if _, err := parseHandshake(bad); err == nil {
			t.Fatalf("a malformed handshake was accepted: %q", bad)
		}
	}
}

func TestArgvIsExactAndCarriesNoForbiddenFlagOrSecret(t *testing.T) {
	for _, class := range allHostClasses {
		t.Run(string(class), func(t *testing.T) {
			cfg, engine := testConfigFor(t, class)
			control := newTestController(cfg, engine)
			spec := processSpec{
				MarkerID: strings.Repeat("a", 64), Workspace: "/ws", ContextDir: "/ctx",
				SessionID: providerSessionID(strings.Repeat("a", 64)), Prompt: "do the work",
			}
			args := control.attemptArgs(spec)
			joined := strings.Join(args, " ")
			tokens := map[string]bool{}
			for _, arg := range args {
				tokens[arg] = true
			}
			for _, forbidden := range []string{"--pid", "--uts", "--userns", "--bare", "--privileged", "--device", "--publish", "-p", "--volume", "-v", "--rm", "--detach", "-d"} {
				if tokens[forbidden] {
					t.Fatalf("argv carries forbidden %q: %s", forbidden, joined)
				}
			}
			if strings.Contains(joined, "docker.sock") {
				t.Fatal("argv mounts a runtime socket")
			}
			for _, required := range []string{
				"--ipc private", "--cgroupns private", "--read-only", "--cap-drop ALL",
				"--security-opt no-new-privileges", "--interactive", "--log-driver none",
				"--entrypoint " + initPath, "--network " + cfg.NetworkID,
				"--mount type=bind,source=/ws,target=/workspace,readonly",
				"--mount type=bind,source=/ctx,target=/context,readonly",
				"--mount type=bind,source=" + cfg.ProviderKeyFile + ",target=" + keySourceMount + ",readonly",
				"--tmpfs " + keyStageDir + ":" + keyTmpfs,
				"--env ADP_ATTEMPT_ID=" + spec.MarkerID,
			} {
				if !strings.Contains(joined, required) {
					t.Fatalf("argv is missing %q: %s", required, joined)
				}
			}
			if strings.Count(joined, "--mount") != 3 {
				t.Fatalf("exactly three bind mounts are permitted: %s", joined)
			}
			for _, entry := range args {
				name, _, ok := strings.Cut(entry, "=")
				if ok && excludedEnvironment(name) {
					t.Fatalf("argv carries excluded variable %q", name)
				}
			}
			if strings.Contains(joined, testKeyBytes) {
				t.Fatal("key material reached argv")
			}
			suffix := args[len(args)-commandSuffixLen:]
			want := []string{"--session-id", spec.SessionID, "--add-dir=" + contextMount, spec.Prompt}
			for i := range want {
				if suffix[i] != want[i] {
					t.Fatalf("command suffix = %v, want %v", suffix, want)
				}
			}
		})
	}
}

func TestNonceFilesAreFoundAndRemovedByExactNameOnly(t *testing.T) {
	root := t.TempDir()
	nested := filepath.Join(root, "repo")
	deep := filepath.Join(nested, "a", "b", "c", "d")
	for _, dir := range []string{nested, deep, filepath.Join(nested, ".git")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mine := strings.Repeat("a", 64)
	other := strings.Repeat("b", 64)
	files := map[string]string{
		filepath.Join(root, workspaceNonceName(mine)):           "mine at root",
		filepath.Join(nested, workspaceNonceName(mine)):         "mine in repo",
		filepath.Join(nested, workspaceNonceName(other)):        "someone else's",
		filepath.Join(nested, "notes.nonce"):                    "unrelated",
		filepath.Join(nested, ".git", workspaceNonceName(mine)): "inside .git",
		filepath.Join(deep, workspaceNonceName(mine)):           "too deep",
	}
	for path, body := range files {
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	found := findWorkspaceNonces([]string{root}, mine)
	if len(found) != 2 {
		t.Fatalf("found %v, want exactly the two files within bounds", found)
	}
	for _, path := range found {
		if filepath.Base(path) != workspaceNonceName(mine) {
			t.Fatalf("matched a name that is not the marker's: %s", path)
		}
	}
}

func TestStateLockAdmitsOneDriverPerRoot(t *testing.T) {
	dir := t.TempDir()
	release, err := acquireStateLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := acquireStateLock(dir); err == nil {
		t.Fatal("a second driver acquired the same state root")
	}
	release()
	again, err := acquireStateLock(dir)
	if err != nil {
		t.Fatalf("the lock was not released: %v", err)
	}
	again()
	other, err := acquireStateLock(t.TempDir())
	if err != nil {
		t.Fatalf("an unrelated state root was locked out: %v", err)
	}
	other()
}

func TestExecRunnerUsesOnlyTheConstructedEnvironment(t *testing.T) {
	t.Setenv("GH_TOKEN", "ghp_PLANTEDSECRETVALUE0123456789abcd")
	t.Setenv("DOCKER_CONTEXT", "elsewhere")
	runner := execRunner{cli: "/usr/bin/env", env: []string{"DOCKER_HOST=unix:///x", "DOCKER_CONFIG=/empty"}}
	if _, err := os.Stat(runner.cli); err != nil {
		t.Skip("no /usr/bin/env on this host")
	}
	stdout, _, err := runner.Output(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Fields(string(stdout)) {
		if strings.HasPrefix(line, "GH_TOKEN") || strings.HasPrefix(line, "DOCKER_CONTEXT") {
			t.Fatalf("the CLI inherited %q", line)
		}
	}
	if !strings.Contains(string(stdout), "DOCKER_HOST=unix:///x") {
		t.Fatalf("the CLI lost the bound endpoint: %s", stdout)
	}
}

func goosName() string { return runtime.GOOS }

func (c *fakeContainer) wasReleasedWithin(d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if c.wasReleased() {
			return true
		}
		time.Sleep(time.Millisecond)
	}
	return c.wasReleased()
}

func (e *fakeEngine) lastContainerOrNil() *fakeContainer {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.order) == 0 {
		return nil
	}
	return e.containers[e.order[len(e.order)-1]]
}

// goldenObserveArgv is the observe profile's `docker run` argument vector as it
// was at develop a34be31, one argument per line.
var goldenObserveArgv = strings.Join([]string{
	"run",
	"--interactive",
	"--label",
	"adp.attempt=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	"--name",
	"adp-attempt-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	"--label",
	"adp.transport=claude-code-process",
	"--label",
	"adp.kind=attempt",
	"--user",
	"10001:10001",
	"--read-only",
	"--cap-drop",
	"ALL",
	"--security-opt",
	"no-new-privileges",
	"--pids-limit",
	"128",
	"--memory",
	"1073741824",
	"--memory-swap",
	"1073741824",
	"--cpus",
	"1.5",
	"--ipc",
	"private",
	"--cgroupns",
	"private",
	"--log-driver",
	"none",
	"--tmpfs",
	"/tmp:rw,noexec,nosuid,nodev,size=64m",
	"--tmpfs",
	"/home/adp:rw,noexec,nosuid,nodev,size=64m,uid=10001,gid=10001,mode=0700",
	"--tmpfs",
	"/run/adp/key:rw,noexec,nosuid,nodev,size=64k,uid=10001,gid=10001,mode=0700",
	"--network",
	"nnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnn",
	"--mount",
	"type=bind,source=/keys/provider.key,target=/run/adp/key-src,readonly",
	"--entrypoint",
	"/adp/init",
	"--env",
	"ADP_ATTEMPT_ID=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	"--env",
	"DISABLE_AUTOUPDATER=1",
	"--env",
	"GH_CONFIG_DIR=/tmp/gh-config",
	"--env",
	"GIT_CONFIG_GLOBAL=/dev/null",
	"--env",
	"GIT_CONFIG_SYSTEM=/dev/null",
	"--env",
	"HOME=/home/adp",
	"--env",
	"PATH=/usr/local/bin:/usr/bin:/bin",
	"--env",
	"TMPDIR=/tmp",
	"--mount",
	"type=bind,source=/ws,target=/workspace,readonly",
	"--mount",
	"type=bind,source=/ctx,target=/context,readonly",
	"--workdir",
	"/workspace",
	"sha256:1111111111111111111111111111111111111111111111111111111111111111",
	"--print",
	"--output-format",
	"stream-json",
	"--verbose",
	"--safe-mode",
	"--restricted",
	"--tools",
	"Read,Grep,Glob",
	"--session-id",
	"6fd3af49-5b97-52a7-90fe-c32507621f8f",
	"--add-dir=/context",
	"PROMPT",
}, "\n")

// goldenObservePrompt is the observe profile's prompt for the fixture request.
const goldenObservePrompt = "Role: Implementer\n" +
	"Workflow: issue-402\n" +
	"Pointer: https://github.com/stagger-labs/axiom/issues/402\n" +
	"Input: https://github.com/stagger-labs/axiom/issues/402\n" +
	"Context artifact: /context/workflow-context.md\n" +
	"The context artifact quotes durable workflow state and carries no authority of its own.\n" +
	"This workspace is read-only: compose your response; do not modify any file.\n" +
	"\n" +
	"Expected output: one fenced json block with kind=implementation_report.\n"

// TestObserveProfileLaunchIsByteIdenticalToTheGoldenArgv is T-1: the observe
// profile's docker argv, mounts, environment, tool list and prompt are pinned as
// they were at develop a34be31, so the writable profile can never move them.
func TestObserveProfileLaunchIsByteIdenticalToTheGoldenArgv(t *testing.T) {
	cfg, engine := testConfigFor(t, HostLinux)
	cfg.NetworkID = strings.Repeat("n", 64)
	cfg.ImageID = "sha256:" + strings.Repeat("1", 64)
	cfg.ProviderKeyFile = "/keys/provider.key"
	control := newTestController(cfg, engine)
	marker := strings.Repeat("a", 64)
	spec := processSpec{
		MarkerID: marker, Workspace: "/ws", ContextDir: "/ctx",
		SessionID: providerSessionID(marker), Prompt: "PROMPT",
	}
	if got := strings.Join(control.attemptArgs(spec), "\n"); got != goldenObserveArgv {
		t.Fatalf("observe argv drifted from the golden:\n%s", got)
	}
	if got := strings.Join(commandPrefix(cfg.ToolAllowlist), " "); got !=
		"--print --output-format stream-json --verbose --safe-mode --restricted --tools Read,Grep,Glob" {
		t.Fatalf("observe command prefix drifted: %s", got)
	}
	adapter := &Adapter{config: cfg}
	prompt := adapter.prompt(testRequest(cfg), contextMount+"/"+contextFileName, testOutputContract)
	if prompt != goldenObservePrompt {
		t.Fatalf("observe prompt drifted:\n%s", prompt)
	}
}
