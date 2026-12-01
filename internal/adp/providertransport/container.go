package providertransport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 4122 version 5 is defined over SHA-1
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/stagger-labs/adp/internal/adp/agentcontract"
)

// The fixed container layout. Every value here is pinned by the boundary
// digest the activation records, so a drift in any of them refuses a spawn.
const (
	containerUser  = "10001:10001"
	initPath       = "/adp/init"
	workspaceMount = "/workspace"
	contextMount   = "/context"
	keySourceMount = "/run/adp/key-src"
	keyStageDir    = "/run/adp/key"
	homeDir        = "/home/adp"
	ghConfigDir    = "/tmp/gh-config"

	labelTransport = "adp.transport"
	labelKind      = "adp.kind"
	labelAttempt   = "adp.attempt"
	kindAttempt    = "attempt"
	kindProbe      = "probe"

	// initProtocol is the grammar version the held init speaks.
	initProtocol = "adp-provider-init/v1"
	// releaseByte is the single byte that releases the held provider.
	releaseByte = 'R'

	contextNonceName = ".adp-attempt-nonce"
)

// sessionNamespace is the fixed ADP provider-session namespace (D-471-19). It
// is declared once; changing it would change every derived session id.
const sessionNamespace = "6f1d4a52-8c3e-4f0a-9b57-2e1a7c9d3b84"

// providerSessionID derives the provider's session identity from the attempt
// identity. It is an RFC 4122 version-5 UUID: deterministic for a replayed
// attempt, distinct for distinct attempts, and accepted by every strict
// validator. The marker id stays the ADP attempt identity.
func providerSessionID(markerID string) string {
	return uuidV5(mustParseUUID(sessionNamespace), markerID)
}

// uuidV5 is the RFC 4122 name-based (SHA-1) UUID.
func uuidV5(namespace [16]byte, name string) string {
	sum := sha1.Sum(append(namespace[:], []byte(name)...))
	var id [16]byte
	copy(id[:], sum[:16])
	id[6] = (id[6] & 0x0f) | 0x50
	id[8] = (id[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[0:4], id[4:6], id[6:8], id[8:10], id[10:16])
}

func mustParseUUID(value string) [16]byte {
	raw, err := hex.DecodeString(strings.ReplaceAll(value, "-", ""))
	if err != nil || len(raw) != 16 {
		panic("providertransport: malformed session namespace")
	}
	var out [16]byte
	copy(out[:], raw)
	return out
}

// excludedEnvironment reports whether an environment variable could select a
// credential, redirect the endpoint, or open a higher-precedence managed
// source (E7). The init applies the identical rule.
func excludedEnvironment(name string) bool {
	switch name {
	case "XDG_CONFIG_HOME", "CLAUDE_CONFIG_DIR":
		return true
	}
	for _, prefix := range []string{"ANTHROPIC_", "CLAUDE_CODE_", "AWS_", "AZURE_", "GOOGLE_", "CLOUD_ML_"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// --- the Docker CLI boundary -----------------------------------------------

// dockerClient is one attached `docker run --interactive` client: the
// container's stdin lifeline and its stream.
type dockerClient interface {
	Stdin() io.WriteCloser
	Stdout() io.Reader
	// Stderr returns the bounded, redacted stderr retained so far.
	Stderr() string
	// Done is closed when the client process exits.
	Done() <-chan struct{}
	Kill()
}

// dockerRunner is the only way this transport touches the engine. The
// production runner execs the pinned CLI with a constructed environment; the
// suites substitute a fake engine.
type dockerRunner interface {
	Output(ctx context.Context, args ...string) (stdout, stderr []byte, err error)
	Start(args ...string) (dockerClient, error)
}

type execRunner struct {
	cli string
	env []string
}

func (r execRunner) Output(ctx context.Context, args ...string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, r.cli, args...)
	cmd.Env = r.env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

type execClient struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout io.Reader
	stderr *redactingCapture
	done   chan struct{}
}

func (r execRunner) Start(args ...string) (dockerClient, error) {
	cmd := exec.Command(r.cli, args...)
	cmd.Env = r.env
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	capture := &redactingCapture{limit: 16 * 1024}
	cmd.Stderr = capture
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	client := &execClient{cmd: cmd, stdin: stdin, stdout: stdout, stderr: capture, done: make(chan struct{})}
	go func() {
		_ = cmd.Wait()
		close(client.done)
	}()
	return client, nil
}

func (c *execClient) Stdin() io.WriteCloser { return c.stdin }
func (c *execClient) Stdout() io.Reader     { return c.stdout }
func (c *execClient) Stderr() string        { return c.stderr.String() }
func (c *execClient) Done() <-chan struct{} { return c.done }
func (c *execClient) Kill()                 { _ = c.cmd.Process.Kill() }

// redactingCapture retains a bounded amount of stderr, redacted BEFORE any byte
// is retained (CR20): a credential-shaped string printed by the provider or a
// helper never sits in the retained buffer unredacted.
//
// Redaction needs the whole credential in view, so output is only ever processed
// at a boundary no credential can straddle: a newline, or, for an overlong line,
// a whitespace boundary with captureCarry bytes held back. A chunk boundary
// therefore never splits a key. An overlong run with no usable boundary is
// dropped and replaced by a marker rather than retained raw.
type redactingCapture struct {
	mu      sync.Mutex
	limit   int
	partial []byte
	kept    []byte
}

const (
	captureCarry   = 1024
	capturePending = 4096
	captureDropped = "[TRUNCATED]\n"
)

func (c *redactingCapture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.partial = append(c.partial, p...)
	for {
		index := bytes.IndexByte(c.partial, '\n')
		if index < 0 {
			break
		}
		c.keepLocked(string(c.partial[:index+1]))
		c.partial = c.partial[index+1:]
	}
	if len(c.partial) > capturePending {
		safe := len(c.partial) - captureCarry
		cut := bytes.LastIndexAny(c.partial[:safe], " \t\r")
		if cut < 0 {
			// No boundary a credential cannot straddle: nothing of this run is
			// retained.
			c.keepLocked(captureDropped)
			c.partial = append([]byte{}, c.partial[safe:]...)
		} else {
			c.keepLocked(string(c.partial[:cut+1]))
			c.partial = append([]byte{}, c.partial[cut+1:]...)
		}
	}
	return len(p), nil
}

func (c *redactingCapture) keepLocked(line string) {
	if len(c.kept) >= c.limit {
		return
	}
	redacted := Redact(line)
	if room := c.limit - len(c.kept); len(redacted) > room {
		redacted = redacted[:room]
	}
	c.kept = append(c.kept, redacted...)
}

func (c *redactingCapture) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return string(c.kept) + Redact(string(c.partial))
}

func isNoSuchObject(stderr []byte) bool {
	lower := strings.ToLower(string(stderr))
	return strings.Contains(lower, "no such container") || strings.Contains(lower, "no such object")
}

// --- the controller ----------------------------------------------------------

// containerIdentity is the exact, engine-bound identity of one attempt's
// container (E6).
type containerIdentity struct {
	EngineID    string
	ContainerID string
}

// processSpec is the four per-task slots plus the attempt identity. Everything
// else comes from the activation (E2).
type processSpec struct {
	MarkerID   string
	Workspace  string
	ContextDir string
	SessionID  string
	Prompt     string
	// Profile selects the execution profile. The zero value is the observe
	// profile, so a spec that predates ADR-023 keeps its exact behavior.
	Profile Profile
}

// profile returns the spec's profile, defaulting the zero value to observe.
func (s processSpec) profile() Profile {
	if s.Profile == ProfileImplement {
		return ProfileImplement
	}
	return ProfileObserve
}

type processHandle interface {
	Identity() containerIdentity
	Stdout() io.Reader
}

// presence is what the bound engine reports about one attempt's container.
type presence int

const (
	presenceAbsent presence = iota
	presenceExited
	presenceRunning
)

// processController is the engine boundary of the held-start protocol. It is an
// interface so the protocol, the marker transitions and the crash dispositions
// are testable without an engine, while the one implementation is the OS-
// independent container controller.
type processController interface {
	// Preflight proves the runtime binding and every capability (D-471-2). It
	// runs before every spawn, sweep and recovery pass.
	Preflight() error
	// CheckWorkspaces proves every workspace root ignores the nonce pattern.
	CheckWorkspaces() error
	// Sweep kills and removes every labeled attempt container no claimed
	// attempt owns, and reports how many it removed.
	Sweep(claimed map[string]bool) (int, error)
	// CreateHeld creates the container with only the pinned init running,
	// reads its handshake and binds its engine-reported identity.
	CreateHeld(spec processSpec) (processHandle, error)
	// Verify proves the boundary, the exactness, both mount nonces, the
	// credential identity and the managed state. Nothing runs before it passes.
	Verify(handle processHandle, spec processSpec) error
	// Start releases the held provider.
	Start(handle processHandle) error
	// Terminate kills the container.
	Terminate(handle processHandle) error
	// ProcessCount is the zero proof from the bound engine.
	ProcessCount(handle processHandle) (int, error)
	// Remove deletes the container and the attempt's own two nonce files.
	Remove(handle processHandle, spec processSpec) error
	// Presence reports what the bound engine says about one marker's
	// container.
	Presence(markerID string) (presence, error)
	// RemoveAttempt removes a recovered marker's container and its two nonce
	// files by exact name.
	RemoveAttempt(markerID, contextDir string) error
	// WorkspaceClean reads the workspace back through a bounded git command.
	WorkspaceClean(workspace string) (bool, error)
	// EngineID is the bound engine's id.
	EngineID() string
}

type attemptNonces struct {
	contextPath   string
	workspacePath string
	contextHash   string
	workspaceHash string
}

type containerController struct {
	cfg     Config
	runner  dockerRunner
	binding hostBinding

	lookupEnv func(string) (string, bool)
	digestOf  func(string) (string, error)
	ignores   func(string) error
	randRead  func([]byte) (int, error)
	gitStatus func(string) (string, error)
	translate func(string) (string, error)

	handshakeTimeout time.Duration
	probeTimeout     time.Duration

	mu     sync.Mutex
	nonces map[string]attemptNonces
}

func newContainerController(cfg Config, runner dockerRunner, binding hostBinding) *containerController {
	return &containerController{
		cfg: cfg, runner: runner, binding: binding,
		lookupEnv: os.LookupEnv, digestOf: fileDigest, ignores: gitIgnoresNonce,
		randRead: rand.Read, gitStatus: gitPorcelain,
		translate:        func(path string) (string, error) { return translateSource(cfg.Host, path) },
		handshakeTimeout: 90 * time.Second, probeTimeout: 4 * time.Minute,
		nonces: map[string]attemptNonces{},
	}
}

// newProductionController binds the pinned CLI and the real host.
func newProductionController(cfg Config) (*containerController, error) {
	configDir := filepath.Join(cfg.StateDir, "docker-config")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		return nil, transportError(CodeActivationInvalid, agentcontract.ErrorInternal,
			"the container CLI configuration directory could not be created")
	}
	runner := execRunner{cli: cfg.DockerCLIPath, env: dockerEnvironment(cfg.DockerHost, configDir)}
	binding := newHostBinding(cfg.Host, rootlessDelegation(os.Getuid(), os.ReadFile))
	return newContainerController(cfg, runner, binding), nil
}

func fileDigest(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(hash.Sum(nil)), nil
}

func gitPorcelain(workspace string) (string, error) {
	out, err := exec.Command("git", "-C", workspace, "status", "--porcelain").Output()
	return string(out), err
}

func (c *containerController) EngineID() string { return c.cfg.EngineID }

func capabilityError(message string) error {
	return transportError(CodeHostCapability, agentcontract.ErrorPreconditionFailed, message)
}

// Preflight is the runtime binding of D-471-2: the CLI digest, the endpoint,
// the ambient selectors, the engine, the network and the image.
func (c *containerController) Preflight() error {
	if err := checkEndpoint(c.cfg.DockerHost); err != nil {
		return capabilityError(err.Error())
	}
	if err := checkAmbientSelectors(c.lookupEnv, c.cfg.DockerHost); err != nil {
		return capabilityError(err.Error())
	}
	digest, err := c.digestOf(c.cfg.DockerCLIPath)
	if err != nil {
		return transportError(CodeExecutableDrift, agentcontract.ErrorPreconditionFailed,
			"the activation-pinned container CLI cannot be read")
	}
	if digest != c.cfg.DockerCLIDigest {
		return transportError(CodeExecutableDrift, agentcontract.ErrorPreconditionFailed,
			"the container CLI does not match the activation-pinned digest")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	stdout, _, err := c.runner.Output(ctx, "info", "--format", "{{json .}}")
	if err != nil {
		return capabilityError("the bound engine cannot be reached")
	}
	info, err := parseDockerInfo(stdout)
	if err != nil {
		return capabilityError(err.Error())
	}
	if err := c.binding.checkEngine(info, c.cfg.EngineID); err != nil {
		return capabilityError(err.Error())
	}
	stdout, _, err = c.runner.Output(ctx, "network", "inspect", c.cfg.NetworkID, "--format", "{{json .}}")
	if err != nil {
		return capabilityError("the activation network cannot be inspected")
	}
	var network networkFacts
	if err := json.Unmarshal(stdout, &network); err != nil {
		return capabilityError("the activation network description is not the expected form")
	}
	if err := checkNetwork(network, c.cfg.NetworkID); err != nil {
		return capabilityError(err.Error())
	}
	stdout, _, err = c.runner.Output(ctx, "image", "inspect", c.cfg.ImageID, "--format", "{{json .}}")
	if err != nil {
		return capabilityError("the activation image cannot be inspected")
	}
	var image imageFacts
	if err := json.Unmarshal(stdout, &image); err != nil {
		return capabilityError("the activation image description is not the expected form")
	}
	if err := checkImage(image, c.cfg.ImageID); err != nil {
		return capabilityError(err.Error())
	}
	return nil
}

func (c *containerController) CheckWorkspaces() error {
	for _, root := range c.cfg.WorkspaceRoots {
		if err := c.ignores(root); err != nil {
			return capabilityError(err.Error())
		}
	}
	return nil
}

func attemptName(markerID string) string { return "adp-attempt-" + markerID }

// --- the docker run specification ------------------------------------------

// commandPrefix is the fixed provider flag prefix. It never includes --bare,
// which would make the CLI ignore its managed settings (CR12). --verbose is
// required by the pinned CLI for stream-json under --print, and the suffix
// spells --add-dir with "=" because the flag is variadic and would otherwise
// consume the prompt (both observed against the real CLI 2.1.257).
func (c *containerController) commandPrefix() []string { return commandPrefix(c.cfg.ToolAllowlist) }

// profilePrefix is the fixed flag prefix of one profile. The observe prefix is
// exactly commandPrefix; the implement prefix adds the single permission flag
// and the edit tools, and nothing else.
func profilePrefix(cfg Config, profile Profile) []string {
	if profile != ProfileImplement {
		return commandPrefix(cfg.ToolAllowlist)
	}
	return []string{
		"--print", "--output-format", "stream-json", "--verbose", "--safe-mode", "--restricted",
		implementPermissionArgs[0], implementPermissionArgs[1],
		"--tools", strings.Join(implementToolAllowlist(cfg.ToolAllowlist), ","),
	}
}

// boundaryDigestFor is the activation-captured boundary proof of one profile.
func (c *containerController) boundaryDigestFor(profile Profile) string {
	if profile == ProfileImplement {
		return c.cfg.Implement.BoundaryProofDigest
	}
	return c.cfg.BoundaryProofDigest
}

func commandPrefix(tools []string) []string {
	return []string{
		"--print", "--output-format", "stream-json", "--verbose", "--safe-mode", "--restricted",
		"--tools", strings.Join(tools, ","),
	}
}

func commandSuffix(spec processSpec) []string {
	return []string{"--session-id", spec.SessionID, "--add-dir=" + contextMount, spec.Prompt}
}

func containerEnvironment(markerID string) []string {
	return []string{
		"ADP_ATTEMPT_ID=" + markerID,
		"DISABLE_AUTOUPDATER=1",
		"GH_CONFIG_DIR=" + ghConfigDir,
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_SYSTEM=/dev/null",
		"HOME=" + homeDir,
		"PATH=/usr/local/bin:/usr/bin:/bin",
		"TMPDIR=/tmp",
	}
}

const (
	tmpfsOptions = "rw,noexec,nosuid,nodev,size=64m"
	keyTmpfs     = "rw,noexec,nosuid,nodev,size=64k,uid=10001,gid=10001,mode=0700"
	homeTmpfs    = "rw,noexec,nosuid,nodev,size=64m,uid=10001,gid=10001,mode=0700"
)

// confinementArgs are the flags common to the attempt container and the probe
// container. Neither --pid, --uts, --userns nor --bare is ever passed.
func (c *containerController) confinementArgs(markerID, name, kind string) []string {
	args := []string{
		"--name", name,
		"--label", labelTransport + "=" + AdapterID,
		"--label", labelKind + "=" + kind,
		"--user", containerUser,
		"--read-only", "--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--pids-limit", strconv.FormatInt(c.cfg.PidsLimit, 10),
		"--memory", strconv.FormatInt(c.cfg.MemoryBytes, 10),
		"--memory-swap", strconv.FormatInt(c.cfg.MemoryBytes, 10),
		"--cpus", strconv.FormatFloat(c.cfg.CPULimit, 'f', -1, 64),
		"--ipc", "private", "--cgroupns", "private",
		"--log-driver", "none",
		"--tmpfs", "/tmp:" + tmpfsOptions,
		"--tmpfs", homeDir + ":" + homeTmpfs,
		"--tmpfs", keyStageDir + ":" + keyTmpfs,
		"--network", c.cfg.NetworkID,
		"--mount", "type=bind,source=" + c.cfg.ProviderKeyFile + ",target=" + keySourceMount + ",readonly",
		"--entrypoint", initPath,
	}
	for _, entry := range containerEnvironment(markerID) {
		args = append(args, "--env", entry)
	}
	return args
}

func (c *containerController) attemptArgs(spec processSpec) []string {
	args := []string{"run", "--interactive", "--label", labelAttempt + "=" + spec.MarkerID}
	args = append(args, c.confinementArgs(spec.MarkerID, attemptName(spec.MarkerID), kindAttempt)...)
	workspaceMountSpec := "type=bind,source=" + spec.Workspace + ",target=" + workspaceMount + ",readonly"
	if spec.profile() == ProfileImplement {
		// The one writable mount of the writable profile: the fresh per-attempt
		// work tree, which holds no version-control metadata.
		workspaceMountSpec = "type=bind,source=" + spec.Workspace + ",target=" + workspaceMount
	}
	args = append(args,
		"--mount", workspaceMountSpec,
		"--mount", "type=bind,source="+spec.ContextDir+",target="+contextMount+",readonly",
		"--workdir", workspaceMount,
		c.cfg.ImageID,
	)
	args = append(args, profilePrefix(c.cfg, spec.profile())...)
	return append(args, commandSuffix(spec)...)
}

func (c *containerController) probeArgs(probeID string) []string {
	args := []string{"run", "--rm"}
	args = append(args, c.confinementArgs(probeID, "adp-probe-"+probeID[:16], kindProbe)...)
	return append(args, "--workdir", "/", c.cfg.ImageID, "probe")
}

// --- nonces ------------------------------------------------------------------

func workspaceNonceName(markerID string) string { return ".adp-attempt-" + markerID + ".nonce" }

func (c *containerController) writeNonces(spec processSpec) (attemptNonces, error) {
	contextNonce := make([]byte, 32)
	workspaceNonce := make([]byte, 32)
	if _, err := c.randRead(contextNonce); err != nil {
		return attemptNonces{}, err
	}
	if _, err := c.randRead(workspaceNonce); err != nil {
		return attemptNonces{}, err
	}
	nonces := attemptNonces{
		contextPath:   filepath.Join(spec.ContextDir, contextNonceName),
		workspacePath: filepath.Join(spec.Workspace, workspaceNonceName(spec.MarkerID)),
		contextHash:   hexSHA256(contextNonce),
		workspaceHash: hexSHA256(workspaceNonce),
	}
	// Each attempt writes only its own files and nothing else (E9, D4). The
	// files are world-readable because the container's user is not the
	// operator's; they hold only random bytes.
	if err := writeExclusive(nonces.contextPath, contextNonce); err != nil {
		return attemptNonces{}, err
	}
	if err := writeExclusive(nonces.workspacePath, workspaceNonce); err != nil {
		_ = os.Remove(nonces.contextPath)
		return attemptNonces{}, err
	}
	return nonces, nil
}

func writeExclusive(path string, payload []byte) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o444)
	if err != nil {
		return err
	}
	if _, err := file.Write(payload); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	return file.Close()
}

func hexSHA256(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// removeNonces removes exactly the attempt's own two files by exact name.
func removeNonces(nonces attemptNonces) {
	_ = os.Remove(nonces.contextPath)
	_ = os.Remove(nonces.workspacePath)
}

// findWorkspaceNonces locates one marker's workspace nonce by exact name under
// the activated roots. It is bounded in depth, follows no symlink, and matches
// only that marker's file, so recovery can never touch another attempt's proof.
func findWorkspaceNonces(roots []string, markerID string) []string {
	name := workspaceNonceName(markerID)
	var found []string
	for _, root := range roots {
		base := strings.Count(filepath.Clean(root), string(filepath.Separator))
		_ = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if entry.IsDir() {
				if entry.Name() == ".git" || strings.Count(filepath.Clean(path), string(filepath.Separator))-base > 3 {
					return filepath.SkipDir
				}
				return nil
			}
			if entry.Name() == name {
				found = append(found, path)
			}
			return nil
		})
	}
	return found
}

// --- the held start ----------------------------------------------------------

type containerHandle struct {
	identity containerIdentity
	name     string
	client   dockerClient
	reader   *bufio.Reader
	hello    initHandshake
}

func (h *containerHandle) Identity() containerIdentity { return h.identity }
func (h *containerHandle) Stdout() io.Reader           { return h.reader }

type initHandshake struct {
	Attempt    string
	Context    string
	Workspace  string
	Credential string
}

var handshakePattern = regexp.MustCompile(
	`^adp-provider-init/v1 held attempt=([0-9a-f]{64}) context=([0-9a-f]{64}) workspace=([0-9a-f]{64}) credential=([0-9a-f]{64})$`)

func parseHandshake(line string) (initHandshake, error) {
	match := handshakePattern.FindStringSubmatch(strings.TrimRight(line, "\r\n"))
	if match == nil {
		return initHandshake{}, errors.New("the init handshake does not follow its grammar")
	}
	return initHandshake{Attempt: match[1], Context: match[2], Workspace: match[3], Credential: match[4]}, nil
}

func readLineWithin(reader *bufio.Reader, timeout time.Duration) (string, error) {
	type result struct {
		line string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		line, err := reader.ReadSlice('\n')
		done <- result{string(line), err}
	}()
	select {
	case res := <-done:
		return res.line, res.err
	case <-time.After(timeout):
		return "", errors.New("timed out waiting for the init handshake")
	}
}

func (c *containerController) CreateHeld(spec processSpec) (processHandle, error) {
	nonces, err := c.writeNonces(spec)
	if err != nil {
		return nil, transportError(CodeActivationInvalid, agentcontract.ErrorInternal,
			"the attempt's mount-identity nonces could not be written")
	}
	c.mu.Lock()
	c.nonces[spec.MarkerID] = nonces
	c.mu.Unlock()

	fail := func(message string) (processHandle, error) {
		c.forceRemove(spec.MarkerID)
		removeNonces(nonces)
		c.mu.Lock()
		delete(c.nonces, spec.MarkerID)
		c.mu.Unlock()
		return nil, transportError(CodeActivationInvalid, agentcontract.ErrorInternal, message)
	}

	client, err := c.runner.Start(c.attemptArgs(spec)...)
	if err != nil {
		return fail("the held container could not be started")
	}
	reader := bufio.NewReaderSize(client.Stdout(), 64*1024)
	line, err := readLineWithin(reader, c.handshakeTimeout)
	if err != nil {
		client.Kill()
		return fail("the held container did not present its init handshake")
	}
	hello, err := parseHandshake(line)
	if err != nil {
		client.Kill()
		return fail("the held container's init handshake is malformed")
	}
	inspected, err := c.inspect(attemptName(spec.MarkerID))
	if err != nil || inspected.ID == "" {
		client.Kill()
		return fail("the held container's identity cannot be bound")
	}
	return &containerHandle{
		identity: containerIdentity{EngineID: c.cfg.EngineID, ContainerID: inspected.ID},
		name:     attemptName(spec.MarkerID), client: client, reader: reader, hello: hello,
	}, nil
}

// --- inspection and the boundary proof -------------------------------------

type inspectDoc struct {
	ID    string `json:"Id"`
	Image string `json:"Image"`
	State struct {
		Running bool   `json:"Running"`
		Status  string `json:"Status"`
	} `json:"State"`
	Config struct {
		User        string            `json:"User"`
		Entrypoint  []string          `json:"Entrypoint"`
		Cmd         []string          `json:"Cmd"`
		Env         []string          `json:"Env"`
		Labels      map[string]string `json:"Labels"`
		OpenStdin   bool              `json:"OpenStdin"`
		StdinOnce   bool              `json:"StdinOnce"`
		AttachStdin bool              `json:"AttachStdin"`
		Tty         bool              `json:"Tty"`
		WorkingDir  string            `json:"WorkingDir"`
	} `json:"Config"`
	HostConfig struct {
		Tmpfs           map[string]string `json:"Tmpfs"`
		ReadonlyRootfs  bool              `json:"ReadonlyRootfs"`
		CapDrop         []string          `json:"CapDrop"`
		CapAdd          []string          `json:"CapAdd"`
		SecurityOpt     []string          `json:"SecurityOpt"`
		Privileged      bool              `json:"Privileged"`
		Devices         []json.RawMessage `json:"Devices"`
		PidsLimit       *int64            `json:"PidsLimit"`
		Memory          int64             `json:"Memory"`
		MemorySwap      int64             `json:"MemorySwap"`
		NanoCPUs        int64             `json:"NanoCpus"`
		NetworkMode     string            `json:"NetworkMode"`
		PidMode         string            `json:"PidMode"`
		UTSMode         string            `json:"UTSMode"`
		UsernsMode      string            `json:"UsernsMode"`
		IpcMode         string            `json:"IpcMode"`
		CgroupnsMode    string            `json:"CgroupnsMode"`
		Runtime         string            `json:"Runtime"`
		AutoRemove      bool              `json:"AutoRemove"`
		PublishAllPorts bool              `json:"PublishAllPorts"`
		PortBindings    map[string]any    `json:"PortBindings"`
		VolumesFrom     []string          `json:"VolumesFrom"`
		ExtraHosts      []string          `json:"ExtraHosts"`
		GroupAdd        []string          `json:"GroupAdd"`
		Sysctls         map[string]string `json:"Sysctls"`
		LogConfig       struct {
			Type string `json:"Type"`
		} `json:"LogConfig"`
		Init *bool `json:"Init"`
	} `json:"HostConfig"`
	Mounts []struct {
		Type        string `json:"Type"`
		Source      string `json:"Source"`
		Destination string `json:"Destination"`
		RW          bool   `json:"RW"`
	} `json:"Mounts"`
	NetworkSettings struct {
		Networks map[string]struct {
			NetworkID string `json:"NetworkID"`
		} `json:"Networks"`
	} `json:"NetworkSettings"`
}

// inspect returns the engine's description of one container. An absent
// container returns the zero document and no error; an unreachable engine
// returns an error, so absence is never inferred from a failure.
func (c *containerController) inspect(nameOrID string) (inspectDoc, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	stdout, stderr, err := c.runner.Output(ctx, "inspect", "--type", "container", "--format", "{{json .}}", nameOrID)
	if err != nil {
		if isNoSuchObject(stderr) {
			return inspectDoc{}, nil
		}
		return inspectDoc{}, fmt.Errorf("the engine could not inspect the container")
	}
	var doc inspectDoc
	if err := json.Unmarshal(stdout, &doc); err != nil {
		return inspectDoc{}, fmt.Errorf("the container description is not the expected form")
	}
	return doc, nil
}

type mountFact struct {
	Type        string `json:"type"`
	Destination string `json:"destination"`
	ReadOnly    bool   `json:"read_only"`
}

// boundaryFacts is the canonical, per-task-value-free projection the boundary
// digest covers. Per-task values (sources, the session id, the prompt, the
// attempt id) are checked by the exactness check instead.
type boundaryFacts struct {
	Image          string            `json:"image"`
	User           string            `json:"user"`
	Entrypoint     []string          `json:"entrypoint"`
	CommandPrefix  []string          `json:"command_prefix"`
	Env            []string          `json:"env"`
	Mounts         []mountFact       `json:"mounts"`
	Tmpfs          map[string]string `json:"tmpfs"`
	ReadonlyRootfs bool              `json:"readonly_rootfs"`
	CapDrop        []string          `json:"cap_drop"`
	CapAdd         []string          `json:"cap_add"`
	SecurityOpt    []string          `json:"security_opt"`
	Privileged     bool              `json:"privileged"`
	Devices        int               `json:"devices"`
	PidsLimit      int64             `json:"pids_limit"`
	Memory         int64             `json:"memory"`
	MemorySwap     int64             `json:"memory_swap"`
	NanoCPUs       int64             `json:"nano_cpus"`
	Network        string            `json:"network"`
	PidMode        string            `json:"pid_mode"`
	UTSMode        string            `json:"uts_mode"`
	UsernsMode     string            `json:"userns_mode"`
	IpcMode        string            `json:"ipc_mode"`
	CgroupnsMode   string            `json:"cgroupns_mode"`
	Runtime        string            `json:"runtime"`
	AutoRemove     bool              `json:"auto_remove"`
	Ports          int               `json:"ports"`
	VolumesFrom    int               `json:"volumes_from"`
	ExtraHosts     int               `json:"extra_hosts"`
	GroupAdd       int               `json:"group_add"`
	Sysctls        int               `json:"sysctls"`
	LogDriver      string            `json:"log_driver"`
	Init           bool              `json:"init"`
	OpenStdin      bool              `json:"open_stdin"`
	StdinOnce      bool              `json:"stdin_once"`
	AttachStdin    bool              `json:"attach_stdin"`
	Tty            bool              `json:"tty"`
	WorkingDir     string            `json:"working_dir"`
	TransportLabel string            `json:"transport_label"`
}

const commandSuffixLen = 4

func (c *containerController) boundaryFacts(doc inspectDoc) (boundaryFacts, error) {
	if len(doc.Config.Cmd) < commandSuffixLen {
		return boundaryFacts{}, errors.New("the container command is shorter than its fixed shape")
	}
	if doc.HostConfig.PidsLimit == nil {
		return boundaryFacts{}, errors.New("the container reports no process limit")
	}
	if len(doc.NetworkSettings.Networks) != 1 {
		return boundaryFacts{}, errors.New("the container is not attached to exactly one network")
	}
	network := ""
	for _, attached := range doc.NetworkSettings.Networks {
		network = attached.NetworkID
	}
	env := make([]string, 0, len(doc.Config.Env))
	for _, entry := range doc.Config.Env {
		if strings.HasPrefix(entry, "ADP_ATTEMPT_ID=") {
			continue
		}
		env = append(env, entry)
	}
	sort.Strings(env)
	mounts := make([]mountFact, 0, len(doc.Mounts))
	for _, mount := range doc.Mounts {
		mounts = append(mounts, mountFact{Type: mount.Type, Destination: mount.Destination, ReadOnly: !mount.RW})
	}
	sort.Slice(mounts, func(i, j int) bool { return mounts[i].Destination < mounts[j].Destination })
	initFlag := doc.HostConfig.Init != nil && *doc.HostConfig.Init
	return boundaryFacts{
		Image: doc.Image, User: doc.Config.User, Entrypoint: doc.Config.Entrypoint,
		CommandPrefix: doc.Config.Cmd[:len(doc.Config.Cmd)-commandSuffixLen],
		Env:           env, Mounts: mounts, Tmpfs: doc.HostConfig.Tmpfs,
		ReadonlyRootfs: doc.HostConfig.ReadonlyRootfs,
		CapDrop:        sortedStrings(doc.HostConfig.CapDrop), CapAdd: sortedStrings(doc.HostConfig.CapAdd),
		SecurityOpt: sortedStrings(doc.HostConfig.SecurityOpt), Privileged: doc.HostConfig.Privileged,
		Devices:   len(doc.HostConfig.Devices),
		PidsLimit: *doc.HostConfig.PidsLimit, Memory: doc.HostConfig.Memory,
		MemorySwap: doc.HostConfig.MemorySwap, NanoCPUs: doc.HostConfig.NanoCPUs,
		Network: network, PidMode: doc.HostConfig.PidMode, UTSMode: doc.HostConfig.UTSMode,
		UsernsMode: doc.HostConfig.UsernsMode, IpcMode: doc.HostConfig.IpcMode,
		CgroupnsMode: doc.HostConfig.CgroupnsMode, Runtime: doc.HostConfig.Runtime,
		AutoRemove: doc.HostConfig.AutoRemove, Ports: len(doc.HostConfig.PortBindings),
		VolumesFrom: len(doc.HostConfig.VolumesFrom), ExtraHosts: len(doc.HostConfig.ExtraHosts),
		GroupAdd: len(doc.HostConfig.GroupAdd), Sysctls: len(doc.HostConfig.Sysctls),
		LogDriver: doc.HostConfig.LogConfig.Type, Init: initFlag,
		OpenStdin: doc.Config.OpenStdin, StdinOnce: doc.Config.StdinOnce,
		AttachStdin: doc.Config.AttachStdin, Tty: doc.Config.Tty,
		WorkingDir: doc.Config.WorkingDir, TransportLabel: doc.Config.Labels[labelTransport],
	}, nil
}

func sortedStrings(values []string) []string {
	out := append([]string{}, values...)
	sort.Strings(out)
	return out
}

func digestBoundary(facts boundaryFacts) (string, error) {
	payload, err := json.Marshal(facts)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(payload)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// fingerprintHex returns the bound credential fingerprint without its prefix.
func (c *containerController) fingerprintHex() string {
	return strings.TrimPrefix(c.cfg.CredentialFingerprint, "sha256:")
}

// checkExactness proves the per-task values: exactly three bind mounts at
// their translated sources, the exact command suffix, and the attempt id.
func (c *containerController) checkExactness(doc inspectDoc, spec processSpec) error {
	want := map[string]string{}
	for destination, source := range map[string]string{
		workspaceMount: spec.Workspace, contextMount: spec.ContextDir, keySourceMount: c.cfg.ProviderKeyFile,
	} {
		translated, err := c.translate(source)
		if err != nil {
			return err
		}
		want[destination] = translated
	}
	binds := 0
	for _, mount := range doc.Mounts {
		if mount.Type != "bind" {
			return fmt.Errorf("the container carries a mount that is not a bind mount")
		}
		binds++
		source, ok := want[mount.Destination]
		if !ok {
			return fmt.Errorf("the container carries an unexpected mount")
		}
		if mount.Source != source {
			return fmt.Errorf("a mount source is not the activation-translated path")
		}
		writableAllowed := mount.Destination == workspaceMount && spec.profile() == ProfileImplement
		if mount.RW && !writableAllowed {
			return fmt.Errorf("a bind mount is writable")
		}
		if !mount.RW && writableAllowed {
			return fmt.Errorf("the implement work tree is not mounted writable")
		}
	}
	if binds != 3 {
		return fmt.Errorf("the container does not carry exactly three bind mounts")
	}
	if len(doc.Config.Cmd) < commandSuffixLen {
		return fmt.Errorf("the container command is shorter than its fixed shape")
	}
	got := doc.Config.Cmd[len(doc.Config.Cmd)-commandSuffixLen:]
	for index, expected := range commandSuffix(spec) {
		if got[index] != expected {
			return fmt.Errorf("the container command suffix is not the exact per-task arguments")
		}
	}
	attempt := ""
	for _, entry := range doc.Config.Env {
		if name, value, ok := strings.Cut(entry, "="); ok {
			if excludedEnvironment(name) {
				return fmt.Errorf("the container environment carries an excluded variable")
			}
			if name == "ADP_ATTEMPT_ID" {
				attempt = value
			}
		}
	}
	if attempt != spec.MarkerID {
		return fmt.Errorf("the container's attempt id is not the marker id")
	}
	return nil
}

// Verify is the per-spawn proof. It runs while the container is held, so a
// failure at any step leaves the provider never started (E3).
func (c *containerController) Verify(handle processHandle, spec processSpec) error {
	held, ok := handle.(*containerHandle)
	if !ok {
		return credentialProbeError("the handle is not a container handle")
	}
	c.mu.Lock()
	nonces, ok := c.nonces[spec.MarkerID]
	c.mu.Unlock()
	if !ok {
		return credentialProbeError("the attempt's mount-identity nonces are not recorded")
	}
	doc, err := c.inspect(held.name)
	if err != nil || doc.ID == "" || doc.ID != held.identity.ContainerID {
		return credentialProbeError("the held container's identity does not match the bound identity")
	}
	if !doc.State.Running {
		return credentialProbeError("the held container is not running")
	}
	facts, err := c.boundaryFacts(doc)
	if err != nil {
		return credentialProbeError(err.Error())
	}
	if facts.Image != c.cfg.ImageID {
		return credentialProbeError("the container image is not the activation image")
	}
	if facts.Network != c.cfg.NetworkID {
		return credentialProbeError("the container network is not the activation network")
	}
	digest, err := digestBoundary(facts)
	if err != nil || digest != c.boundaryDigestFor(spec.profile()) {
		return credentialProbeError("the container boundary does not match the activation proof")
	}
	if err := c.checkBoundaryInvariants(facts); err != nil {
		return credentialProbeError(err.Error())
	}
	if err := c.checkExactness(doc, spec); err != nil {
		return credentialProbeError(err.Error())
	}
	hello := held.hello
	switch {
	case hello.Attempt != spec.MarkerID:
		return credentialProbeError("the init reports a different attempt")
	case hello.Context != nonces.contextHash:
		return credentialProbeError("the context mount is not the granted directory")
	case hello.Workspace != nonces.workspaceHash:
		return credentialProbeError("the workspace mount is not the granted directory")
	case hello.Credential != c.fingerprintHex():
		return credentialProbeError("the mounted key is not the approved credential")
	}
	outcome, err := c.probeManagedState()
	if err != nil {
		return credentialProbeError(err.Error())
	}
	if outcome.Credential != c.fingerprintHex() {
		return credentialProbeError("the probe's key is not the approved credential")
	}
	return gateManagedState(outcome)
}

// checkBoundaryInvariants restates, in code, the properties the digest pins, so
// a digest recorded from a weaker capture can never be accepted.
func (c *containerController) checkBoundaryInvariants(f boundaryFacts) error {
	switch {
	case f.Privileged, f.Devices != 0, len(f.CapAdd) != 0:
		return errors.New("the container carries extra privilege")
	case f.PidMode != "" || f.UTSMode != "" || f.UsernsMode != "":
		return errors.New("a namespace is shared with the host")
	case f.IpcMode != "private" || f.CgroupnsMode != "private":
		return errors.New("the ipc or cgroup namespace is not private")
	case !f.ReadonlyRootfs || len(f.CapDrop) != 1 || f.CapDrop[0] != "ALL":
		return errors.New("the root filesystem or capabilities are not locked down")
	case !f.OpenStdin || !f.StdinOnce || !f.AttachStdin || f.Tty:
		return errors.New("the stdin lifeline is not configured")
	case f.AutoRemove || f.Ports != 0 || f.VolumesFrom != 0 || f.Init:
		return errors.New("the container carries an unexpected runtime option")
	case f.PidsLimit != c.cfg.PidsLimit || f.Memory != c.cfg.MemoryBytes:
		return errors.New("the resource limits are not the activation limits")
	}
	return nil
}

func credentialProbeError(message string) error {
	return transportError(CodeCredentialProbe, agentcontract.ErrorForbidden, message)
}

// --- the managed-state and credential-selection probe (D-471-18) ------------

type probeOutcome struct {
	Credential string
	AuthMethod string
	Remote     string
}

var probePattern = regexp.MustCompile(
	`^adp-provider-init/v1 probe credential=([0-9a-f]{64}) auth_method=([a-z_.]{1,32}) remote=(skipped|none|loaded|failed|missing)$`)

// probeManagedState runs one short-lived container with the attempt's exact
// image, environment, key mounts and HOME layout, and no workspace. Only the
// single result line is parsed; everything else is discarded unread (CR18).
func (c *containerController) probeManagedState() (probeOutcome, error) {
	id := make([]byte, 32)
	if _, err := c.randRead(id); err != nil {
		return probeOutcome{}, errors.New("the probe cannot be identified")
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.probeTimeout)
	defer cancel()
	stdout, _, err := c.runner.Output(ctx, c.probeArgs(hex.EncodeToString(id))...)
	if err != nil {
		return probeOutcome{}, errors.New("the managed-state probe did not complete")
	}
	var last string
	for _, line := range strings.Split(string(stdout), "\n") {
		if strings.HasPrefix(line, initProtocol+" probe ") {
			last = strings.TrimRight(line, "\r")
		}
	}
	match := probePattern.FindStringSubmatch(last)
	if match == nil {
		return probeOutcome{}, errors.New("the managed-state probe reported no result line")
	}
	return probeOutcome{Credential: match[1], AuthMethod: match[2], Remote: match[3]}, nil
}

// gateManagedState releases only for api_key_helper together with a skipped or
// absent remote policy. Anything else, including a loaded or failed policy and
// every other credential method, refuses.
func gateManagedState(outcome probeOutcome) error {
	if outcome.AuthMethod != "api_key_helper" {
		return credentialProbeError("the provider CLI selects a credential other than the managed helper")
	}
	if outcome.Remote != "skipped" && outcome.Remote != "none" {
		return credentialProbeError("a remote managed policy applies to the provider CLI")
	}
	return nil
}

// --- release, termination, settlement --------------------------------------

func (c *containerController) Start(handle processHandle) error {
	held, ok := handle.(*containerHandle)
	if !ok {
		return errors.New("not a container handle")
	}
	_, err := held.client.Stdin().Write([]byte{releaseByte})
	return err
}

func (c *containerController) Terminate(handle processHandle) error {
	held, ok := handle.(*containerHandle)
	if !ok {
		return errors.New("not a container handle")
	}
	return c.kill(held.name)
}

// kill is idempotent: killing an absent or already-stopped container succeeds,
// while an unreachable engine does not.
func (c *containerController) kill(name string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, stderr, err := c.runner.Output(ctx, "kill", name)
	if err == nil || isNoSuchObject(stderr) || strings.Contains(strings.ToLower(string(stderr)), "is not running") {
		return nil
	}
	return errors.New("the container could not be killed")
}

func (c *containerController) forceRemove(markerID string) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_ = c.kill(attemptName(markerID))
	_, _, _ = c.runner.Output(ctx, "rm", "-f", attemptName(markerID))
}

func (c *containerController) ProcessCount(handle processHandle) (int, error) {
	held, ok := handle.(*containerHandle)
	if !ok {
		return 0, errors.New("not a container handle")
	}
	doc, err := c.inspect(held.name)
	if err != nil {
		return 0, err
	}
	if doc.ID != "" && doc.State.Running {
		return 1, nil
	}
	return 0, nil
}

// Remove completes settlement after the zero proof: rm -f, then the attempt's
// own two nonce files, then the client.
func (c *containerController) Remove(handle processHandle, spec processSpec) error {
	held, ok := handle.(*containerHandle)
	if !ok {
		return errors.New("not a container handle")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, stderr, err := c.runner.Output(ctx, "rm", "-f", held.name)
	if err != nil && !isNoSuchObject(stderr) {
		return errors.New("the container could not be removed")
	}
	_ = held.client.Stdin().Close()
	held.client.Kill()
	c.mu.Lock()
	nonces, had := c.nonces[spec.MarkerID]
	delete(c.nonces, spec.MarkerID)
	c.mu.Unlock()
	if had {
		removeNonces(nonces)
	}
	return nil
}

func (c *containerController) Presence(markerID string) (presence, error) {
	doc, err := c.inspect(attemptName(markerID))
	if err != nil {
		return presenceAbsent, err
	}
	switch {
	case doc.ID == "":
		return presenceAbsent, nil
	case doc.State.Running:
		return presenceRunning, nil
	default:
		return presenceExited, nil
	}
}

func (c *containerController) RemoveAttempt(markerID, contextDir string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, stderr, err := c.runner.Output(ctx, "rm", "-f", attemptName(markerID))
	if err != nil && !isNoSuchObject(stderr) {
		return errors.New("the container could not be removed")
	}
	_ = os.Remove(filepath.Join(contextDir, contextNonceName))
	for _, path := range findWorkspaceNonces(c.cfg.WorkspaceRoots, markerID) {
		_ = os.Remove(path)
	}
	return nil
}

func (c *containerController) Sweep(claimed map[string]bool) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	stdout, _, err := c.runner.Output(ctx, "ps", "-a", "--no-trunc",
		"--filter", "label="+labelTransport+"="+AdapterID,
		"--filter", "label="+labelKind+"="+kindAttempt,
		"--format", "{{.Names}}")
	if err != nil {
		return 0, errors.New("the labeled containers cannot be enumerated")
	}
	removed := 0
	for _, name := range strings.Fields(string(stdout)) {
		markerID := strings.TrimPrefix(name, "adp-attempt-")
		if markerID == name || claimed[markerID] {
			continue
		}
		if err := c.kill(name); err != nil {
			return removed, err
		}
		doc, err := c.inspect(name)
		if err != nil {
			return removed, err
		}
		if doc.ID != "" && doc.State.Running {
			return removed, errors.New("an unclaimed container is still running after the kill")
		}
		if _, stderr, err := c.runner.Output(ctx, "rm", "-f", name); err != nil && !isNoSuchObject(stderr) {
			return removed, errors.New("an unclaimed container could not be removed")
		}
		removed++
	}
	return removed, nil
}

func (c *containerController) WorkspaceClean(workspace string) (bool, error) {
	out, err := c.gitStatus(workspace)
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(out) == "", nil
}

// --- activation capture and deactivation -----------------------------------

// CaptureReport is every bound fact the activation record binds. It is printed
// by `-capture-probe` and is reproducible for an unchanged host.
type CaptureReport struct {
	Host                string `json:"host"`
	EngineID            string `json:"engine_id"`
	ImageID             string `json:"image_id"`
	NetworkID           string `json:"network_id"`
	BoundaryProofDigest string `json:"boundary_proof_digest"`
	CredentialFinger    string `json:"provider_credential_fingerprint"`
	AuthMethod          string `json:"probe_auth_method"`
	RemoteManaged       string `json:"probe_remote_managed_outcome"`
}

// Capture runs a held placeholder container and records the bound facts. It
// never releases the provider.
func (c *containerController) Capture() (CaptureReport, error) {
	return c.captureProfile(ProfileObserve)
}

// captureProfile is Capture for one profile; each profile has its own proof.
func (c *containerController) captureProfile(profile Profile) (CaptureReport, error) {
	if err := c.Preflight(); err != nil {
		return CaptureReport{}, err
	}
	root, err := os.MkdirTemp(c.cfg.StateDir, "capture-")
	if err != nil {
		return CaptureReport{}, errors.New("the capture directory could not be created")
	}
	defer func() { _ = os.RemoveAll(root) }()
	workspace := filepath.Join(root, "workspace")
	contextDir := filepath.Join(root, "context")
	for _, dir := range []string{workspace, contextDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return CaptureReport{}, err
		}
	}
	raw := make([]byte, 32)
	if _, err := c.randRead(raw); err != nil {
		return CaptureReport{}, err
	}
	markerID := hex.EncodeToString(raw)
	spec := processSpec{
		MarkerID: markerID, Workspace: workspace, ContextDir: contextDir,
		SessionID: providerSessionID(markerID), Prompt: "capture", Profile: profile,
	}
	handle, err := c.CreateHeld(spec)
	if err != nil {
		return CaptureReport{}, err
	}
	defer func() {
		_ = c.Terminate(handle)
		_ = c.Remove(handle, spec)
	}()
	held := handle.(*containerHandle)
	doc, err := c.inspect(held.name)
	if err != nil || doc.ID == "" {
		return CaptureReport{}, errors.New("the capture container cannot be inspected")
	}
	facts, err := c.boundaryFacts(doc)
	if err != nil {
		return CaptureReport{}, err
	}
	digest, err := digestBoundary(facts)
	if err != nil {
		return CaptureReport{}, err
	}
	outcome, err := c.probeManagedState()
	if err != nil {
		return CaptureReport{}, err
	}
	return CaptureReport{
		Host: string(c.cfg.Host), EngineID: c.cfg.EngineID, ImageID: facts.Image, NetworkID: facts.Network,
		BoundaryProofDigest: digest, CredentialFinger: "sha256:" + held.hello.Credential,
		AuthMethod: outcome.AuthMethod, RemoteManaged: outcome.Remote,
	}, nil
}

// RevocationCheck is the executable half of deactivation (D-471-15). Revocation
// is proved only by a 401 authentication_error; a 403, any other status, a
// network failure or a timeout leaves deactivation incomplete.
func (c *containerController) RevocationCheck() (bool, error) {
	if err := c.Preflight(); err != nil {
		return false, err
	}
	id := make([]byte, 32)
	if _, err := c.randRead(id); err != nil {
		return false, err
	}
	args := c.probeArgs(hex.EncodeToString(id))
	args[len(args)-1] = "revocation-check"
	ctx, cancel := context.WithTimeout(context.Background(), c.probeTimeout)
	defer cancel()
	_, _, err := c.runner.Output(ctx, args...)
	return err == nil, nil
}

// CaptureProbe is the public activation-capture entry. It takes the same state
// lock a driver takes, so it can never run beside one, and it never releases a
// provider.
func CaptureProbe(config Config) (CaptureReport, error) {
	return CaptureProbeProfile(config, ProfileObserve)
}

// CaptureProbeProfile is CaptureProbe for one profile. The implement profile is
// capturable only from an activation that enables it, because its boundary
// differs from the observe boundary.
func CaptureProbeProfile(config Config, profile Profile) (CaptureReport, error) {
	if profile == ProfileImplement && !config.Implement.Enabled {
		return CaptureReport{}, transportError(CodeActivationInvalid, agentcontract.ErrorInvalidRequest,
			"the implement profile cannot be captured from an activation that does not enable it")
	}
	if err := config.ValidateForCapture(); err != nil {
		return CaptureReport{}, transportError(CodeActivationInvalid, agentcontract.ErrorInvalidRequest, err.Error())
	}
	if !hostMatchesRuntime(config.Host) {
		return CaptureReport{}, capabilityError("the activation host class is not the host this tool runs on")
	}
	if err := os.MkdirAll(config.StateDir, 0o700); err != nil {
		return CaptureReport{}, transportError(CodeActivationInvalid, agentcontract.ErrorInternal,
			"the transport state directory could not be created")
	}
	unlock, err := acquireStateLock(config.StateDir)
	if err != nil {
		return CaptureReport{}, transportError(CodeActivationInvalid, agentcontract.ErrorConflict, err.Error())
	}
	defer unlock()
	controller, err := newProductionController(config)
	if err != nil {
		return CaptureReport{}, err
	}
	return controller.captureProfile(profile)
}

// RevocationCheck reports whether the provider key is proved revoked.
func RevocationCheck(config Config) (bool, error) {
	if err := config.ValidateForCapture(); err != nil {
		return false, transportError(CodeActivationInvalid, agentcontract.ErrorInvalidRequest, err.Error())
	}
	if !hostMatchesRuntime(config.Host) {
		return false, capabilityError("the activation host class is not the host this tool runs on")
	}
	controller, err := newProductionController(config)
	if err != nil {
		return false, err
	}
	return controller.RevocationCheck()
}
