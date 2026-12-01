package providertransport

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/stagger-labs/adp/internal/adp/agentcontract"
	"github.com/stagger-labs/adp/internal/adp/provider"
)

const (
	// AdapterID identifies this transport in adapter descriptors and health.
	AdapterID = "claude-code-process"
	// AdapterVersion is this transport's implementation version. It is
	// independent from the persisted contract schema version.
	AdapterVersion = "1.0.0"
	// SupportedCLIVersion is the provider CLI this transport was verified
	// against. The pinned version has no turns flag, which is why MaxTurns is
	// enforced here rather than delegated (D-402-11).
	SupportedCLIVersion = "2.1.257"
)

// Typed transport codes. Each names one refusal so an operator reading durable
// evidence can tell exactly which boundary refused, without any provider text.
const (
	CodeUnsupportedHost       = unsupportedHostCode
	CodeHostCapability        = "provider_host_capability_unavailable"
	CodeActivationInvalid     = "provider_activation_invalid"
	CodeExecutableDrift       = "provider_executable_digest_drift"
	CodeCredentialProbe       = "provider_credential_probe_failed"
	CodeContextMissing        = "provider_context_artifact_missing"
	CodeContextStale          = "provider_context_artifact_stale"
	CodeContextTooLarge       = "provider_context_artifact_too_large"
	CodeUnclaimedProcess      = "provider_unclaimed_process_present"
	CodeSecondSpawnRefused    = "provider_second_spawn_refused"
	CodeStreamMalformed       = "provider_stream_malformed"
	CodeTurnBudgetExceeded    = "provider_turn_budget_exceeded"
	CodeDeadlineExceeded      = "provider_deadline_exceeded"
	CodeWorkspaceMutated      = "provider_workspace_mutated"
	CodeTaskNotFound          = "provider_task_not_found"
	CodeGrantMismatch         = "provider_task_grant_mismatch"
	CodeOutputContractMissing = "provider_output_contract_missing"
	CodeAttemptUnrecoverable  = "provider_attempt_unrecoverable"
	CodeInteractionUnsupport  = "provider_interaction_unsupported"
)

// digestPattern is the canonical content-digest form used by the activation
// record for the CLI, the image and the boundary proof.
var digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// credentialPatterns are the fixed shapes redacted out of anything leaving this
// adapter. Redaction happens here, upstream of the provider package's own
// redaction boundary, so raw child output is sanitized before it becomes an
// event, an artifact, an error, or a context artifact on disk.
var credentialPatterns = []*regexp.Regexp{
	regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{16,}`),
	regexp.MustCompile(`github_pat_[A-Za-z0-9_]{20,}`),
	regexp.MustCompile(`sk-ant-[A-Za-z0-9_\-]{16,}`),
	regexp.MustCompile(`(?i)\b(?:authorization|token|secret|password|api[_-]?key)\b\s*[:=]\s*\S+`),
	regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`),
}

// Redacted is the fixed replacement for every credential-shaped match.
const Redacted = "[REDACTED]"

// Config is the operator-host activation configuration. Construction fails
// closed on any missing or invalid field: there is no default that yields a
// usable live transport.
type Config struct {
	// Host selects the binding only; it changes no protocol and no authority.
	Host HostClass
	// DockerCLIPath is the dedicated pinned container CLI and DockerCLIDigest its
	// sha256, re-verified before every spawn, sweep and recovery pass.
	DockerCLIPath   string
	DockerCLIDigest string
	// DockerHost is the one local endpoint (a unix socket, or a named pipe on
	// Windows). Remote schemes are refused.
	DockerHost string
	// EngineID, ImageID and NetworkID bind the engine, the pinned image (which
	// also pins the managed-settings file) and the activation-created bridge.
	EngineID  string
	ImageID   string
	NetworkID string
	// ProviderKeyFile is the dedicated provider API key, mounted read-only.
	// CredentialFingerprint binds its exact bytes, and KeyRotateBy bounds its
	// custody. The raw key is never in this configuration.
	ProviderKeyFile       string
	CredentialFingerprint string
	KeyRotateBy           time.Time
	// PidsLimit, MemoryBytes and CPULimit are the enforced container limits.
	PidsLimit   int64
	MemoryBytes int64
	CPULimit    float64
	// BoundaryProofDigest is the digest `-capture-probe` recorded.
	BoundaryProofDigest string
	// ToolAllowlist pins the child's remaining tools. It may contain no
	// file-mutation tool: the workspace is read-only in the observe profile. The
	// implement profile derives its own list from this one (Implement).
	ToolAllowlist []string
	// DispatchableRoles is the activation policy's role set.
	DispatchableRoles []string
	// WorkspaceRoots bounds the Issue-linked workspaces a task may name.
	WorkspaceRoots []string
	// StateDir holds markers, the driver lock and ephemeral context artifacts.
	StateDir string
	// PerTaskDeadline bounds one task; MaxOutputBytes caps captured output.
	PerTaskDeadline time.Duration
	MaxOutputBytes  int
	MaxContextBytes int
	// Implement is the optional writable Implementer profile (ADR-023). The zero
	// value leaves the transport exactly the read-only observe transport.
	Implement ImplementConfig
}

// Profile names one execution profile of the transport. A profile is selected
// per attempt from the activation, the task role and the task grant together;
// nothing the provider says can select or widen it.
type Profile string

const (
	// ProfileObserve is the read-only profile: it is byte-identical to the
	// transport before ADR-023 and is pinned by a golden test.
	ProfileObserve Profile = "observe"
	// ProfileImplement mounts one fresh per-attempt work tree read-write and
	// adds exactly the edit, write and multiedit tools.
	ProfileImplement Profile = "implement"
)

// OperationImplement is the only grant operation that selects the writable
// profile.
const OperationImplement = "implement"

// ImplementConfig activates the writable Implementer profile. Every field is
// required when Enabled, and the profile has its own captured boundary proof
// because its mount and command differ from the observe profile.
type ImplementConfig struct {
	Enabled bool
	// WorkspaceRoot is the absolute directory under which the host creates each
	// attempt's work tree. It is disjoint from every observe workspace root, the
	// state directory and the key file.
	WorkspaceRoot string
	// BoundaryProofDigest is the digest `-capture-probe -profile implement`
	// recorded for this profile.
	BoundaryProofDigest string
}

// implementEditTools are the only tools the implement profile adds to the
// observe allowlist. No tool that runs a command or reaches the network is ever
// added.
var implementEditTools = []string{"Edit", "Write", "MultiEdit"}

// implementToolAllowlist is the observe allowlist plus the edit tools.
func implementToolAllowlist(observe []string) []string {
	out := append([]string{}, observe...)
	have := map[string]bool{}
	for _, tool := range out {
		have[strings.ToLower(tool)] = true
	}
	for _, tool := range implementEditTools {
		if !have[strings.ToLower(tool)] {
			out = append(out, tool)
		}
	}
	return out
}

// implementPermissionArgs is the only permission flag the implement profile may
// add. A bypass or skip-permissions mode is never emitted.
var implementPermissionArgs = []string{"--permission-mode", "acceptEdits"}

// mutationTools are refused in the allowlist. The child composes and decides;
// it never mutates repository content in this profile, and the allowlist is one
// of the three independent enforcements of that (D-402-9 layer 1).
var mutationTools = map[string]bool{
	"write": true, "edit": true, "notebookedit": true, "multiedit": true,
	"bash": true, "task": true, "webfetch": true, "websearch": true,
}

// Validate returns the first reason this activation configuration cannot
// produce a bounded transport. It is deliberately exhaustive rather than
// permissive: a partially specified activation is not a weaker activation, it
// is an unbounded one.
func (c Config) Validate() error { return c.validate(false) }

// ValidateForCapture is Validate without the two facts `-capture-probe` exists
// to record: the boundary proof digest and the credential fingerprint.
func (c Config) ValidateForCapture() error { return c.validate(true) }

func (c Config) validate(capture bool) error {
	if !c.Host.Valid() {
		return fmt.Errorf("activation requires a supported host class")
	}
	if strings.TrimSpace(c.DockerCLIPath) == "" || !filepath.IsAbs(c.DockerCLIPath) {
		return fmt.Errorf("activation requires an absolute container CLI path")
	}
	if !digestPattern.MatchString(c.DockerCLIDigest) {
		return fmt.Errorf("activation requires the container CLI sha256 digest")
	}
	if err := checkEndpoint(c.DockerHost); err != nil {
		return err
	}
	if strings.TrimSpace(c.EngineID) == "" {
		return fmt.Errorf("activation requires the bound engine id")
	}
	if !digestPattern.MatchString(c.ImageID) {
		return fmt.Errorf("activation requires the pinned image id")
	}
	if !networkIDPattern.MatchString(c.NetworkID) {
		return fmt.Errorf("activation requires the bridge network id")
	}
	if strings.TrimSpace(c.ProviderKeyFile) == "" || !filepath.IsAbs(c.ProviderKeyFile) {
		return fmt.Errorf("activation requires an absolute provider key file")
	}
	if !capture && !digestPattern.MatchString(c.CredentialFingerprint) {
		return fmt.Errorf("activation requires the provider credential fingerprint")
	}
	if c.KeyRotateBy.IsZero() {
		return fmt.Errorf("activation requires the provider key rotate-by date")
	}
	if c.PidsLimit <= 0 || c.MemoryBytes <= 0 || c.CPULimit <= 0 {
		return fmt.Errorf("activation requires positive process, memory and cpu limits")
	}
	if !capture && !digestPattern.MatchString(c.BoundaryProofDigest) {
		return fmt.Errorf("activation requires the boundary proof digest")
	}
	if len(c.ToolAllowlist) == 0 {
		return fmt.Errorf("activation requires an explicit tool allowlist")
	}
	for _, tool := range c.ToolAllowlist {
		if mutationTools[strings.ToLower(strings.TrimSpace(tool))] {
			return fmt.Errorf("tool allowlist contains a mutation or command-running tool")
		}
	}
	if len(c.DispatchableRoles) == 0 {
		return fmt.Errorf("activation requires an explicit dispatchable role set")
	}
	if len(c.WorkspaceRoots) == 0 {
		return fmt.Errorf("activation requires at least one workspace root")
	}
	for _, root := range c.WorkspaceRoots {
		if !filepath.IsAbs(root) {
			return fmt.Errorf("workspace roots must be absolute")
		}
	}
	if strings.TrimSpace(c.StateDir) == "" || !filepath.IsAbs(c.StateDir) {
		return fmt.Errorf("activation requires an absolute transport state directory")
	}
	for _, path := range append([]string{c.StateDir, c.ProviderKeyFile}, c.WorkspaceRoots...) {
		if err := checkBindSource(path); err != nil {
			return err
		}
	}
	for _, root := range c.WorkspaceRoots {
		if within(root, c.StateDir) || within(c.StateDir, root) {
			return fmt.Errorf("the state directory and every workspace root must be disjoint")
		}
		if within(root, c.ProviderKeyFile) {
			return fmt.Errorf("the provider key file must lie outside every workspace root")
		}
	}
	if within(c.StateDir, c.ProviderKeyFile) {
		return fmt.Errorf("the provider key file must lie outside the state directory")
	}
	if err := c.validateImplement(capture); err != nil {
		return err
	}
	if c.PerTaskDeadline <= 0 {
		return fmt.Errorf("activation requires a positive per-task deadline")
	}
	if c.MaxOutputBytes <= 0 || c.MaxContextBytes <= 0 {
		return fmt.Errorf("activation requires positive output and context caps")
	}
	return nil
}

// validateImplement checks the writable profile's activation. A disabled profile
// must carry no residue, so a half-filled block cannot be mistaken for off.
func (c Config) validateImplement(capture bool) error {
	impl := c.Implement
	if !impl.Enabled {
		if impl.WorkspaceRoot != "" || impl.BoundaryProofDigest != "" {
			return fmt.Errorf("a disabled implement profile must carry no configuration")
		}
		return nil
	}
	if strings.TrimSpace(impl.WorkspaceRoot) == "" || !filepath.IsAbs(impl.WorkspaceRoot) {
		return fmt.Errorf("the implement profile requires an absolute work-tree root")
	}
	if !capture && !digestPattern.MatchString(impl.BoundaryProofDigest) {
		return fmt.Errorf("the implement profile requires its own boundary proof digest")
	}
	if err := checkBindSource(impl.WorkspaceRoot); err != nil {
		return err
	}
	for _, other := range append([]string{c.StateDir}, c.WorkspaceRoots...) {
		if within(impl.WorkspaceRoot, other) || within(other, impl.WorkspaceRoot) {
			return fmt.Errorf("the implement work-tree root must be disjoint from the state directory and every observe root")
		}
	}
	if within(impl.WorkspaceRoot, c.ProviderKeyFile) {
		return fmt.Errorf("the provider key file must lie outside the implement work-tree root")
	}
	return nil
}

// networkIDPattern is the engine's 64-hex network id.
var networkIDPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Redact removes every fixed credential shape. It is applied to all child
// output before it becomes an event, artifact or error, and to context artifact
// content before it is written.
func Redact(value string) string {
	for _, pattern := range credentialPatterns {
		value = pattern.ReplaceAllString(value, Redacted)
	}
	return value
}

// within reports whether path is root or lies inside it.
func within(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	return rel == "." || (!strings.HasPrefix(rel, "..") && !filepath.IsAbs(rel))
}

// contextFileName is the single file the mounted context directory holds.
const contextFileName = "workflow-context.md"

// ContextSection is one quoted piece of durable workflow state. Every section
// carries the pointer it came from and how it was retrieved, so the artifact
// quotes durable state rather than replacing it as an authority.
type ContextSection struct {
	Title       string
	Pointer     string
	Attribution string
	Body        string
}

// ContextArtifact is the bounded, redacted, digest-bound context the parent
// materializes for one attempt. EvidenceDigest is the authority digest of the
// evidence it was built from; a spawn is refused when it does not match the
// pack being dispatched.
type ContextArtifact struct {
	EvidenceDigest string
	Sections       []ContextSection
}

// render produces the artifact's on-disk form with every section attributed and
// the whole body redacted. Redaction happens before the write, so credential
// material never reaches the filesystem even briefly.
func (a ContextArtifact) render() string {
	var builder strings.Builder
	builder.WriteString("# Workflow context (ephemeral, read-only)\n\n")
	builder.WriteString("Evidence digest: " + a.EvidenceDigest + "\n\n")
	builder.WriteString("This artifact quotes durable workflow state at one instant. " +
		"It carries no authority of its own: the pointers below are authoritative.\n")
	for _, section := range a.Sections {
		builder.WriteString("\n## " + section.Title + "\n\n")
		builder.WriteString("Source: " + section.Pointer + "\n")
		builder.WriteString("Retrieved: " + section.Attribution + "\n\n")
		builder.WriteString(section.Body)
		builder.WriteString("\n")
	}
	return Redact(builder.String())
}

// Adapter is the live Claude Code container transport.
type Adapter struct {
	config     Config
	controller processController
	markers    *markerStore
	now        func() time.Time
	unlock     func()

	mu         sync.Mutex
	staged     map[string]stagedContext
	executions map[string]*execution
	// starting holds attempts between their marker and their registered
	// execution, so a concurrent start's sweep never reaps them (D4).
	starting map[string]bool
}

type stagedContext struct {
	authorityDigest string
	artifact        ContextArtifact
	workspace       string
	outputContract  string
}

var (
	_ agentcontract.Adapter = (*Adapter)(nil)
)

// New constructs the live transport from an explicit activation configuration.
//
// It fails closed on every one of: an invalid configuration, a host class that
// is not this host, a second driver on the same state root, a container CLI
// that has drifted, an engine, network or image that is not the bound one, an
// engine that cannot prove a limit, and a workspace root that does not ignore
// the nonce pattern. There is no weaker transport to fall back to.
func New(config Config) (*Adapter, error) {
	if err := config.Validate(); err != nil {
		return nil, transportError(CodeActivationInvalid, agentcontract.ErrorInvalidRequest, err.Error())
	}
	if !hostMatchesRuntime(config.Host) {
		return nil, transportError(CodeHostCapability, agentcontract.ErrorPreconditionFailed,
			"the activation host class is not the host this driver runs on")
	}
	if err := os.MkdirAll(config.StateDir, 0o700); err != nil {
		return nil, transportError(CodeActivationInvalid, agentcontract.ErrorInternal,
			"the transport state directory could not be created")
	}
	unlock, err := acquireStateLock(config.StateDir)
	if err != nil {
		return nil, transportError(CodeActivationInvalid, agentcontract.ErrorConflict, err.Error())
	}
	controller, err := newProductionController(config)
	if err != nil {
		unlock()
		return nil, err
	}
	adapter, err := newAdapter(config, controller, time.Now)
	if err != nil {
		unlock()
		return nil, err
	}
	adapter.unlock = unlock
	return adapter, nil
}

// Close releases the state-root lock. It stops no attempt: containment already
// belongs to the containers' stdin lifeline.
func (a *Adapter) Close() {
	if a.unlock != nil {
		a.unlock()
		a.unlock = nil
	}
}

// hostMatchesRuntime admits a host class only from a driver built for that
// operating system. It is half of the driver-placement contract: the macOS and
// Windows bindings are only ever constructed by a driver running natively on
// that host, so a containerized (Linux) driver can claim only the Linux binding,
// whose rootless-engine checks Docker Desktop does not satisfy.
func hostMatchesRuntime(class HostClass) bool { return hostMatchesGOOS(runtime.GOOS, class) }

func hostMatchesGOOS(goos string, class HostClass) bool {
	switch goos {
	case "linux":
		return class == HostLinux
	case "darwin":
		return class == HostMacOS
	case "windows":
		return class == HostWindows
	}
	return false
}

func newAdapter(config Config, controller processController, now func() time.Time) (*Adapter, error) {
	if err := config.Validate(); err != nil {
		return nil, transportError(CodeActivationInvalid, agentcontract.ErrorInvalidRequest, err.Error())
	}
	if err := controller.Preflight(); err != nil {
		return nil, err
	}
	if err := controller.CheckWorkspaces(); err != nil {
		return nil, err
	}
	markers, err := newMarkerStore(filepath.Join(config.StateDir, "markers"))
	if err != nil {
		return nil, transportError(CodeActivationInvalid, agentcontract.ErrorInternal, err.Error())
	}
	return &Adapter{
		config: config, controller: controller, markers: markers, now: now,
		staged: map[string]stagedContext{}, executions: map[string]*execution{},
		starting: map[string]bool{},
	}, nil
}

func transportError(code string, category agentcontract.ErrorCategory, message string) error {
	return &agentcontract.AdapterError{Envelope: agentcontract.ErrorEnvelope{
		Code: code, Category: category, SafeMessage: message,
	}}
}

// Describe advertises what this transport can execute. Advertised features
// never grant permission; each task still carries its own ExecutionGrant.
func (a *Adapter) Describe(context.Context) (agentcontract.AdapterDescriptor, error) {
	return agentcontract.AdapterDescriptor{
		SchemaVersion:         agentcontract.SchemaVersion,
		AdapterID:             AdapterID,
		Version:               AdapterVersion,
		Features:              []string{provider.FeaturePlan, provider.FeatureImplement, provider.FeatureReview},
		InputMediaTypes:       []string{"text/markdown", "text/uri-list"},
		OutputMediaTypes:      []string{"text/markdown", "application/json"},
		AuthenticationMethods: []string{"managed_api_key_helper"},
		ResumeSupported:       false,
	}, nil
}

// Enabled reports that a live transport is attached. Registry health duck-probes
// this, which is how a truthful capability status is derived.
func (a *Adapter) Enabled() bool { return true }

// Backing reports that this transport executes a provider process, here
// inside a container.
func (a *Adapter) Backing() provider.Backing { return provider.BackingProcess }

// StageContext stages the redacted, digest-bound context artifact the next
// dispatch of this task will mount read-only. The parent builds it from the
// same fresh evidence it resolved and routed on; the adapter refuses to stage
// an artifact built from different evidence, and refuses to spawn without one.
func (a *Adapter) StageContext(taskID, authorityDigest, workspace, outputContract string, artifact ContextArtifact) error {
	if strings.TrimSpace(taskID) == "" || strings.TrimSpace(authorityDigest) == "" {
		return transportError(CodeContextMissing, agentcontract.ErrorInvalidRequest,
			"a staged context artifact requires its task and authority digest")
	}
	// The child must be told the exact deliverable contract the parent will
	// accept. Without it a task can complete successfully and then stop dead at
	// an unmapped output, because the envelope was never discoverable.
	if strings.TrimSpace(outputContract) == "" {
		return transportError(CodeOutputContractMissing, agentcontract.ErrorInvalidRequest,
			"a dispatched task requires the parent-generated deliverable contract for its role")
	}
	if artifact.EvidenceDigest != authorityDigest {
		return transportError(CodeContextStale, agentcontract.ErrorPreconditionFailed,
			"context artifact was built from evidence other than the dispatched authority")
	}
	if len(artifact.Sections) == 0 {
		return transportError(CodeContextMissing, agentcontract.ErrorInvalidRequest,
			"a staged context artifact must carry at least one attributed section")
	}
	for _, section := range artifact.Sections {
		if strings.TrimSpace(section.Pointer) == "" || strings.TrimSpace(section.Attribution) == "" {
			return transportError(CodeContextMissing, agentcontract.ErrorInvalidRequest,
				"every context section must carry its source pointer and retrieval attribution")
		}
	}
	if size := len(artifact.render()); size > a.config.MaxContextBytes {
		return transportError(CodeContextTooLarge, agentcontract.ErrorPreconditionFailed,
			"context artifact exceeds the activation size cap")
	}
	if _, ok := a.workspaceProfile(workspace); !ok {
		return transportError(CodeActivationInvalid, agentcontract.ErrorForbidden,
			"task workspace lies outside every activated workspace root")
	}
	if err := checkBindSource(workspace); err != nil {
		return transportError(CodeActivationInvalid, agentcontract.ErrorInvalidRequest, err.Error())
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.staged[taskID] = stagedContext{
		authorityDigest: authorityDigest, artifact: artifact,
		workspace: workspace, outputContract: outputContract,
	}
	return nil
}

// enforceTaskGrant fails closed unless the workspace about to be mounted is the
// one THIS task was granted.
//
// The activation roots bound what the transport may ever touch; the task's own
// ExecutionGrant bounds what this attempt may touch, and the two are not the
// same check. Without this, a workspace that is merely activated — rather than
// granted to the task being dispatched — would be staged and executed, and the
// grant would be decoration. The profile's other properties travel with it: an
// operation beyond observation, or any network policy other than none, is
// refused here rather than left to the child.
func enforceTaskGrant(grant agentcontract.ExecutionGrant, workspace string) error {
	return enforceProfileGrant(ProfileObserve, grant, workspace)
}

// enforceProfileGrant is enforceTaskGrant for one profile. The observe profile
// admits only observation; the implement profile admits exactly one operation,
// "implement", and nothing else.
func enforceProfileGrant(profile Profile, grant agentcontract.ExecutionGrant, workspace string) error {
	if len(grant.WorkspaceRoots) != 1 {
		return transportError(CodeGrantMismatch, agentcontract.ErrorForbidden,
			"the task grant must name exactly the one workspace this attempt may read")
	}
	if !sameWorkspace(grant.WorkspaceRoots[0], workspace) {
		return transportError(CodeGrantMismatch, agentcontract.ErrorForbidden,
			"the staged workspace is not the workspace this task was granted")
	}
	if grant.NetworkPolicy != "none" {
		return transportError(CodeGrantMismatch, agentcontract.ErrorForbidden,
			"this activation profile grants no network policy other than none")
	}
	if profile == ProfileImplement {
		if len(grant.AllowedOperations) != 1 || grant.AllowedOperations[0] != OperationImplement {
			return transportError(CodeGrantMismatch, agentcontract.ErrorForbidden,
				"the implement profile requires a grant of exactly the implement operation")
		}
		return nil
	}
	for _, operation := range grant.AllowedOperations {
		if operation != "observe" {
			return transportError(CodeGrantMismatch, agentcontract.ErrorForbidden,
				"this activation profile grants no operation beyond observation")
		}
	}
	return nil
}

// selectProfile derives the profile of one attempt from the activation, the
// task role and the task grant together. The implement profile is reachable
// only when all three agree: the activation enables it, the role is Implementer
// and the grant's operations are exactly ["implement"]. Any other mention of the
// implement operation is refused rather than downgraded to observe.
func (a *Adapter) selectProfile(role string, grant agentcontract.ExecutionGrant) (Profile, error) {
	mentionsImplement := false
	for _, operation := range grant.AllowedOperations {
		if operation == OperationImplement {
			mentionsImplement = true
		}
	}
	if !mentionsImplement {
		return ProfileObserve, nil
	}
	if !a.config.Implement.Enabled {
		return "", transportError(CodeGrantMismatch, agentcontract.ErrorForbidden,
			"the implement profile is not activated")
	}
	if role != "Implementer" {
		return "", transportError(CodeGrantMismatch, agentcontract.ErrorForbidden,
			"only the Implementer role may hold an implement grant")
	}
	if len(grant.AllowedOperations) != 1 {
		return "", transportError(CodeGrantMismatch, agentcontract.ErrorForbidden,
			"an implement grant must be exactly the implement operation")
	}
	return ProfileImplement, nil
}

// workspaceProfile reports which profile's roots a workspace lies under, or
// false when it lies under neither.
func (a *Adapter) workspaceProfile(workspace string) (Profile, bool) {
	if strings.TrimSpace(workspace) == "" || !filepath.IsAbs(workspace) {
		return "", false
	}
	if a.config.Implement.Enabled {
		root := a.config.Implement.WorkspaceRoot
		if within(root, workspace) && filepath.Clean(workspace) != filepath.Clean(root) {
			return ProfileImplement, true
		}
	}
	for _, root := range a.config.WorkspaceRoots {
		if within(root, workspace) {
			return ProfileObserve, true
		}
	}
	return "", false
}

// sameWorkspace compares two workspace paths as paths rather than as strings,
// so a trailing separator or an uncleaned spelling of the same directory does
// not read as a different grant. The comparison is exact rather than
// case-insensitive: a stricter match can only refuse a legitimate spawn, never
// admit an ungranted one.
func sameWorkspace(left, right string) bool {
	leftAbs, leftErr := filepath.Abs(filepath.Clean(left))
	rightAbs, rightErr := filepath.Abs(filepath.Clean(right))
	return leftErr == nil && rightErr == nil && leftAbs == rightAbs
}

// StartTask runs the held-start protocol of D-402-12 on the container backend.
//
// The order is the contract: preflight the bound runtime, prove no labeled
// container is unclaimed, create the durable intent (whose atomic creation is
// the no-second-spawn guard), materialize the context artifact, create the
// container HELD with only the pinned init running, bind its identity durably,
// verify the boundary, both mount nonces, the credential identity and the
// managed state, record running, and only then release the provider. Every step
// before the release is reversible by recovery; a driver lost before the
// release means the provider never runs.
func (a *Adapter) StartTask(_ context.Context, request agentcontract.TaskRequest) (agentcontract.TaskHandle, error) {
	if err := a.controller.Preflight(); err != nil {
		return agentcontract.TaskHandle{}, err
	}
	if !a.now().Before(a.config.KeyRotateBy) {
		return agentcontract.TaskHandle{}, transportError(CodeActivationInvalid, agentcontract.ErrorPreconditionFailed,
			"the provider key is past its rotate-by date and needs a new activation")
	}
	if !a.roleDispatchable(request.Role) {
		return agentcontract.TaskHandle{}, transportError(CodeActivationInvalid, agentcontract.ErrorForbidden,
			"task role is outside the activation policy's dispatchable set")
	}
	a.mu.Lock()
	staged, ok := a.staged[request.TaskID]
	a.mu.Unlock()
	if !ok {
		return agentcontract.TaskHandle{}, transportError(CodeContextMissing, agentcontract.ErrorPreconditionFailed,
			"no context artifact is staged for this task")
	}
	profile, err := a.selectProfile(request.Role, request.ExecutionGrant)
	if err != nil {
		return agentcontract.TaskHandle{}, err
	}
	// The workspace class must be the profile's: an implement attempt may only
	// mount a work tree under the implement root, and an observe attempt may
	// never mount one.
	if class, _ := a.workspaceProfile(staged.workspace); class != profile {
		return agentcontract.TaskHandle{}, transportError(CodeGrantMismatch, agentcontract.ErrorForbidden,
			"the staged workspace does not belong to the selected execution profile")
	}
	if err := enforceProfileGrant(profile, request.ExecutionGrant, staged.workspace); err != nil {
		return agentcontract.TaskHandle{}, err
	}

	attemptID := request.IdempotencyKey
	id := markerID(request.TaskID, attemptID, request.IdempotencyKey)
	handle := agentcontract.TaskHandle{TaskID: request.TaskID, AttemptID: attemptID, ProviderTaskID: id}

	a.mu.Lock()
	a.starting[id] = true
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		delete(a.starting, id)
		a.mu.Unlock()
	}()

	if err := a.sweepUnclaimed(); err != nil {
		return agentcontract.TaskHandle{}, err
	}

	// The launch specification is derived before anything durable is written:
	// the context directory follows deterministically from the marker id, and the
	// provider session id is derived from it, so the argv digest the intent
	// marker records can be computed without yet materializing anything.
	contextDir := filepath.Join(a.config.StateDir, "context", id)
	contextPath := filepath.Join(contextDir, contextFileName)
	spec := a.buildSpec(request, staged, contextDir, contextPath, id)
	spec.Profile = profile
	if profile == ProfileImplement {
		spec.Prompt = a.promptFor(profile, request, contextMount+"/"+contextFileName, staged.outputContract)
	}
	argvDigest := digestStrings(append(append([]string{a.config.ImageID}, profilePrefix(a.config, profile)...), commandSuffix(spec)...))

	now := a.now().UTC()
	record := marker{
		ID: id, TaskID: request.TaskID, AttemptID: attemptID, IdempotencyKey: request.IdempotencyKey,
		State: markerIntent, ArgvDigest: argvDigest, EngineID: a.controller.EngineID(),
		CreatedAt: nowStamp(now), UpdatedAt: nowStamp(now),
	}
	// The atomic exclusive create IS the no-second-spawn guard, and it is the
	// first durable effect of the whole protocol: an existing marker in any
	// state means this attempt has been started before, whatever else on disk
	// may or may not have been created.
	if err := a.markers.create(record); err != nil {
		if errors.Is(err, errMarkerExists) {
			return agentcontract.TaskHandle{}, transportError(CodeSecondSpawnRefused, agentcontract.ErrorConflict,
				"this attempt already has a durable execution marker and will not be spawned again")
		}
		return agentcontract.TaskHandle{}, transportError(CodeActivationInvalid, agentcontract.ErrorInternal,
			"the execution marker could not be created")
	}

	if _, err := a.materializeContext(contextDir, staged.artifact); err != nil {
		_ = os.RemoveAll(contextDir)
		return agentcontract.TaskHandle{}, err
	}

	process, err := a.controller.CreateHeld(spec)
	if err != nil {
		_ = os.RemoveAll(contextDir)
		return agentcontract.TaskHandle{}, err
	}
	// From here a container exists: every failure path below must terminate it
	// and remove it with its nonces, or a failed start leaks both.
	abandonHeld := func(err error) error {
		_ = a.controller.Terminate(process)
		_ = a.controller.Remove(process, spec)
		_ = os.RemoveAll(contextDir)
		var adapterErr *agentcontract.AdapterError
		if errors.As(err, &adapterErr) {
			return err
		}
		return transportError(CodeActivationInvalid, agentcontract.ErrorInternal, err.Error())
	}
	identity := process.Identity()
	record.State, record.ContainerID, record.UpdatedAt = markerSpawned, identity.ContainerID, nowStamp(a.now().UTC())
	if err := a.markers.update(record); err != nil {
		return agentcontract.TaskHandle{}, abandonHeld(errors.New("the spawned execution marker could not be recorded"))
	}
	if err := a.controller.Verify(process, spec); err != nil {
		return agentcontract.TaskHandle{}, abandonHeld(err)
	}
	record.State, record.UpdatedAt = markerRunning, nowStamp(a.now().UTC())
	if err := a.markers.update(record); err != nil {
		return agentcontract.TaskHandle{}, abandonHeld(errors.New("the running execution marker could not be recorded"))
	}
	if err := a.controller.Start(process); err != nil {
		return agentcontract.TaskHandle{}, abandonHeld(errors.New("the provider could not be released"))
	}

	started := a.now().UTC()
	run := &execution{
		handle: handle, marker: record, process: process, spec: spec, workspace: staged.workspace,
		contextDir: contextDir, state: agentcontract.TaskStateWorking,
		deadline: started.Add(a.config.PerTaskDeadline), maxTurns: request.Budget.MaxTurns,
		maxBytes: a.config.MaxOutputBytes, submittedAt: started,
	}
	a.mu.Lock()
	a.executions[id] = run
	a.mu.Unlock()
	go run.consume(process.Stdout())
	return handle, nil
}

func (a *Adapter) roleDispatchable(role string) bool {
	for _, allowed := range a.config.DispatchableRoles {
		if allowed == role {
			return true
		}
	}
	return false
}

// claimedMarkers is every attempt this driver currently owns: running
// executions and attempts still being started. A labeled container outside it
// is a leak.
func (a *Adapter) claimedMarkers() map[string]bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	claimed := make(map[string]bool, len(a.executions)+len(a.starting))
	for id := range a.executions {
		claimed[id] = true
	}
	for id := range a.starting {
		claimed[id] = true
	}
	return claimed
}

// sweepUnclaimed enforces the labeled-container reconciliation invariant: every
// attempt container belongs to a claimed attempt on the bound engine, so any
// other one is a leak from an earlier crash window. Nothing spawns while one
// exists.
func (a *Adapter) sweepUnclaimed() error {
	removed, err := a.controller.Sweep(a.claimedMarkers())
	if err != nil {
		return transportError(CodeUnclaimedProcess, agentcontract.ErrorPreconditionFailed,
			"the labeled containers could not be reconciled before spawning")
	}
	if removed > 0 {
		// The sweep did its job, but the attempt does not proceed on the same
		// pass: the next pass must observe a provably clean engine.
		return transportError(CodeUnclaimedProcess, agentcontract.ErrorConflict,
			"an unclaimed attempt container was removed; the engine must read back clean before a spawn")
	}
	return nil
}

// materializeContext writes the redacted artifact into a per-attempt directory
// outside every checkout. The directory is mounted read-only as the single
// --add-dir the child receives, and it is removed when the attempt terminalizes.
// It is world-readable because the container's user is not the operator's; it
// holds only the redacted, pointer-only artifact.
func (a *Adapter) materializeContext(dir string, artifact ContextArtifact) (string, error) {
	body := artifact.render()
	if len(body) > a.config.MaxContextBytes {
		return "", transportError(CodeContextTooLarge, agentcontract.ErrorPreconditionFailed,
			"context artifact exceeds the activation size cap")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", transportError(CodeContextMissing, agentcontract.ErrorInternal,
			"the context artifact directory could not be created")
	}
	path := filepath.Join(dir, contextFileName)
	if err := os.WriteFile(path, []byte(body), 0o444); err != nil {
		return "", transportError(CodeContextMissing, agentcontract.ErrorInternal,
			"the context artifact could not be written")
	}
	return path, nil
}

// buildSpec constructs the four per-task slots. The provider session id is
// derived from the attempt identity, never reused (D-471-19); the marker id
// stays the ADP attempt identity and the ProviderTaskID. The prompt is
// pointer-only: the authoritative state reaches the child solely through the
// mounted context artifact.
func (a *Adapter) buildSpec(request agentcontract.TaskRequest, staged stagedContext, contextDir, contextPath, markerID string) processSpec {
	return processSpec{
		MarkerID: markerID, Workspace: staged.workspace, ContextDir: contextDir,
		SessionID: providerSessionID(markerID),
		Prompt:    a.prompt(request, contextMount+"/"+contextFileName, staged.outputContract),
	}
}

// prompt is pointer-only: the workflow pointer, the role, the expected output,
// and where the quoted context is mounted. It carries no durable body, because
// the artifact does, and no secret of any kind.
func (a *Adapter) prompt(request agentcontract.TaskRequest, contextPath, outputContract string) string {
	return a.promptFor(ProfileObserve, request, contextPath, outputContract)
}

// promptFor is prompt for one profile. The observe text is unchanged; the
// implement text differs only in the workspace sentence.
func (a *Adapter) promptFor(profile Profile, request agentcontract.TaskRequest, contextPath, outputContract string) string {
	var builder strings.Builder
	builder.WriteString("Role: " + request.Role + "\n")
	builder.WriteString("Workflow: " + request.Workflow.ID + "\n")
	builder.WriteString("Pointer: " + request.Workflow.Pointer + "\n")
	for _, input := range request.Inputs {
		builder.WriteString("Input: " + input.URI + "\n")
	}
	builder.WriteString("Context artifact: " + contextPath + "\n")
	builder.WriteString("The context artifact quotes durable workflow state and carries no authority of its own.\n")
	if profile == ProfileImplement {
		builder.WriteString("This workspace is a writable work tree without version-control metadata: change files only with the edit, write and multiedit tools. " +
			"Run no command. The host validates your change, commits it and runs no test; the required check is the test authority.\n")
	} else {
		builder.WriteString("This workspace is read-only: compose your response; do not modify any file.\n")
	}
	// The parent-generated deliverable contract is carried verbatim. The parent
	// accepts exactly this envelope and nothing else, so a child that cannot
	// see the contract cannot produce a recordable result — it would complete
	// successfully and then stop dead at an unmapped output.
	builder.WriteString("\n" + strings.TrimRight(outputContract, "\n") + "\n")
	return builder.String()
}

func digestStrings(values []string) string {
	sum := sha256.Sum256([]byte(strings.Join(values, "\x00")))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// execution is the in-memory state of one running attempt. Raw output is held
// only here, bounded and redacted, and never written to disk or logs.
type execution struct {
	mu         sync.Mutex
	handle     agentcontract.TaskHandle
	marker     marker
	process    processHandle
	spec       processSpec
	workspace  string
	contextDir string
	settled    bool

	state       agentcontract.TaskState
	events      []agentcontract.TaskEvent
	turns       int
	bytes       int
	truncated   bool
	terminal    *agentcontract.ErrorEnvelope
	deadline    time.Time
	maxTurns    int
	maxBytes    int
	submittedAt time.Time
	finished    bool
	// deliverable is the child's composed role output, bounded and redacted.
	// It is held here and handed to the parent on request; it is never written
	// to disk, never logged, and never turned into a durable effect by this
	// adapter, which holds no write capability of any kind.
	deliverable string
}

// streamRecord is the bounded projection of one stream-json line. Only the
// structural fields are read: message content is never decoded into durable
// state, and unknown fields are ignored.
type streamRecord struct {
	Type    string `json:"type"`
	Subtype string `json:"subtype"`
	IsError bool   `json:"is_error"`
	// Result carries the CLI's final composed text on a result record.
	Result string `json:"result"`
	// Message carries an assistant turn's content blocks.
	Message struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	} `json:"message"`
}

// text returns the composed text this record carries, if any.
func (r streamRecord) text() string {
	if strings.TrimSpace(r.Result) != "" {
		return r.Result
	}
	var builder strings.Builder
	for _, block := range r.Message.Content {
		if block.Type == "text" {
			builder.WriteString(block.Text)
		}
	}
	return builder.String()
}

// consume parses the child's stream-json output incrementally, enforcing the
// byte cap and the turn budget as it goes. The pinned CLI has no turns flag, so
// this counter is the only place MaxTurns is enforced.
func (e *execution) consume(stdout io.Reader) {
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if e.recordBytes(len(line) + 1) {
			e.fail(CodeDeadlineExceeded, agentcontract.ErrorPreconditionFailed,
				"provider output exceeded the activation byte cap")
			return
		}
		var record streamRecord
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			e.fail(CodeStreamMalformed, agentcontract.ErrorInternal,
				"provider output is not the expected stream-json form")
			return
		}
		switch record.Type {
		case "assistant":
			e.compose(record.text())
			// One assistant message is one externally observable turn.
			if e.turn() {
				e.fail(CodeTurnBudgetExceeded, agentcontract.ErrorPreconditionFailed,
					"provider exceeded the task turn budget")
				return
			}
		case "result":
			if record.IsError || record.Subtype != "success" {
				e.fail(CodeStreamMalformed, agentcontract.ErrorInternal,
					"provider reported a non-successful result")
				return
			}
			e.compose(record.text())
			e.complete()
			return
		}
	}
	if err := scanner.Err(); err != nil {
		e.fail(CodeStreamMalformed, agentcontract.ErrorInternal, "provider output could not be read")
		return
	}
	// The stream ended without a result record: the attempt produced no
	// terminal outcome and must not be reported as completed.
	e.fail(CodeStreamMalformed, agentcontract.ErrorInternal,
		"provider output ended before a terminal result was reported")
}

// recordBytes accumulates the bounded byte count and reports whether the cap is
// now exceeded. Excess is flagged rather than silently dropped.
func (e *execution) recordBytes(n int) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.bytes += n
	if e.bytes > e.maxBytes {
		e.truncated = true
		return true
	}
	return false
}

// turn increments the turn counter and reports whether the budget is exceeded.
func (e *execution) turn() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.turns++
	if e.maxTurns > 0 && e.turns > e.maxTurns {
		return true
	}
	e.appendEventLocked(agentcontract.TaskEvent{
		Kind:     agentcontract.EventProgress,
		Progress: &agentcontract.Progress{Completed: int64(e.turns), Total: int64(e.maxTurns), Unit: "turns"},
	})
	return false
}

// compose records the child's latest composed output as the deliverable,
// redacted at this boundary and bounded by the same output cap. The last
// non-empty composition wins: the result record supersedes the turns that
// built it.
func (e *execution) compose(text string) {
	if strings.TrimSpace(text) == "" {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	redacted := Redact(text)
	if len(redacted) > e.maxBytes {
		redacted = redacted[:e.maxBytes]
		e.truncated = true
	}
	e.deliverable = redacted
}

func (e *execution) appendEventLocked(event agentcontract.TaskEvent) {
	event.Cursor = int64(len(e.events) + 1)
	event.Timestamp = time.Now().UTC().Format(time.RFC3339)
	e.events = append(e.events, event)
}

func (e *execution) complete() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.finished {
		return
	}
	e.state = agentcontract.TaskStateCompleted
	e.finished = true
	e.appendEventLocked(agentcontract.TaskEvent{Kind: agentcontract.EventStatus, State: agentcontract.TaskStateCompleted})
}

func (e *execution) fail(code string, category agentcontract.ErrorCategory, message string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.finished {
		return
	}
	e.state = agentcontract.TaskStateFailed
	e.finished = true
	e.terminal = &agentcontract.ErrorEnvelope{Code: code, Category: category, SafeMessage: Redact(message)}
	e.appendEventLocked(agentcontract.TaskEvent{Kind: agentcontract.EventStatus, State: agentcontract.TaskStateFailed})
}

// ObserveTask returns the bounded observation after cursor. It enforces the
// per-task deadline on the observe path and, for a completed attempt, requires
// the read-only workspace to read back unmodified before the attempt may
// terminalize as completed.
func (a *Adapter) ObserveTask(_ context.Context, handle agentcontract.TaskHandle, cursor int64) (agentcontract.Observation, error) {
	run, err := a.execution(handle)
	if err != nil {
		// No live execution for a handle the runtime still holds: this is a
		// restart. The durable marker — not an in-memory map that did not
		// survive — decides what became of the attempt.
		return a.observeRecovered(handle, cursor)
	}
	if a.now().UTC().After(run.deadlineAt()) && !run.done() {
		// Record the cause before the kill: the kill closes the child's stdout,
		// and the first terminal write wins, so killing first lets the stream
		// reader report a deadline overrun as a malformed stream.
		run.fail(CodeDeadlineExceeded, agentcontract.ErrorPreconditionFailed,
			"the attempt exceeded its activation deadline and was terminated")
		_ = a.controller.Terminate(run.process)
	}
	if run.done() && run.completed() && run.spec.profile() == ProfileObserve {
		clean, err := a.controller.WorkspaceClean(run.workspace)
		if err != nil || !clean {
			run.forceFail(CodeWorkspaceMutated, agentcontract.ErrorPreconditionFailed,
				"the read-only workspace did not read back unmodified after the attempt")
		}
	}
	if run.done() {
		if err := a.settle(run); err != nil {
			return agentcontract.Observation{}, err
		}
	}
	return run.observation(cursor), nil
}

// resolveRecovered gives a persisted attempt with no live execution exactly one
// deterministic disposition after a driver or host restart.
//
// Without this, a restarted driver reported provider_task_not_found for every
// persisted attempt, so the runtime could neither resume it nor terminalize it
// and the task was stranded. The durable marker plus the BOUND engine's report
// decide: absence is proved only by an inspection of the engine whose id the
// marker names, a marker from another engine is never evidence of absence, and
// an unreachable engine resolves nothing.
func (a *Adapter) resolveRecovered(handle agentcontract.TaskHandle) (marker, agentcontract.ErrorEnvelope, bool, error) {
	record, found, err := a.markers.load(handle.ProviderTaskID)
	if err != nil {
		return marker{}, agentcontract.ErrorEnvelope{}, false, transportError(CodeAttemptUnrecoverable, agentcontract.ErrorConflict,
			"the attempt's execution marker cannot be read, so its state cannot be proved")
	}
	if err := a.controller.Preflight(); err != nil {
		return marker{}, agentcontract.ErrorEnvelope{}, false, err
	}
	if !found {
		// Recovery already resolved and cleared this attempt, so its container is
		// provably absent.
		return marker{}, agentcontract.ErrorEnvelope{
			Code:        "provider_attempt_terminated",
			Category:    agentcontract.ErrorPreconditionFailed,
			SafeMessage: "the attempt is no longer running and produced no terminal result",
		}, false, nil
	}
	outcome, err := a.dispositionOf(record)
	if err != nil {
		return marker{}, agentcontract.ErrorEnvelope{}, false, err
	}
	envelope, terminalizable := RecoveryEnvelope(outcome)
	if !terminalizable {
		return marker{}, agentcontract.ErrorEnvelope{}, false, transportError(CodeAttemptUnrecoverable, agentcontract.ErrorConflict,
			"the attempt's state cannot be proved and must be reconciled before it is resolved")
	}
	return record, envelope, true, nil
}

// dispositionOf resolves one marker against the bound engine.
func (a *Adapter) dispositionOf(record marker) (disposition, error) {
	if record.EngineID == "" || record.EngineID != a.controller.EngineID() {
		return dispositionReconcileOnly, nil
	}
	seen, err := a.controller.Presence(record.ID)
	if err != nil {
		return "", transportError(CodeHostCapability, agentcontract.ErrorPreconditionFailed,
			"the bound engine cannot report on the attempt, so nothing is resolved")
	}
	return resolveDisposition(record, seen == presenceRunning), nil
}

// clearRecovered removes a resolved attempt's container and its own two nonce
// files by exact name, then its context and marker.
func (a *Adapter) clearRecovered(record marker) {
	contextDir := filepath.Join(a.config.StateDir, "context", record.ID)
	_ = a.controller.RemoveAttempt(record.ID, contextDir)
	_ = os.RemoveAll(contextDir)
	_ = a.markers.remove(record.ID)
}

func (a *Adapter) observeRecovered(handle agentcontract.TaskHandle, cursor int64) (agentcontract.Observation, error) {
	record, envelope, resolved, err := a.resolveRecovered(handle)
	if err != nil {
		return agentcontract.Observation{}, err
	}
	if resolved {
		a.clearRecovered(record)
	}
	return terminalObservation(handle, cursor, envelope), nil
}

// terminalObservation projects one typed terminal failure for an attempt that
// has no live execution. It carries no events and keeps the runtime's own
// cursor, so the observation validates against the persisted attempt.
func terminalObservation(handle agentcontract.TaskHandle, cursor int64, envelope agentcontract.ErrorEnvelope) agentcontract.Observation {
	now := time.Now().UTC().Format(time.RFC3339)
	return agentcontract.Observation{Snapshot: agentcontract.TaskSnapshot{
		SchemaVersion: agentcontract.SchemaVersion,
		Handle:        handle,
		State:         agentcontract.TaskStateFailed,
		EventCursor:   cursor,
		TerminalError: &envelope,
		SubmittedAt:   now,
		UpdatedAt:     now,
		CompletedAt:   now,
	}}
}

// settle kills the container, requires the zero proof from the bound engine,
// removes the container and then the attempt's own two nonce files, and finally
// requires a clean labeled-container sweep. A container that is still running
// is not settled: terminalization would then leave a grandchild running.
func (a *Adapter) settle(run *execution) error {
	if run.isSettled() {
		return nil
	}
	if err := a.controller.Terminate(run.process); err != nil {
		return transportError(CodeUnclaimedProcess, agentcontract.ErrorInternal,
			"the attempt's container could not be killed")
	}
	count, err := a.controller.ProcessCount(run.process)
	if err != nil || count != 0 {
		return transportError(CodeUnclaimedProcess, agentcontract.ErrorPreconditionFailed,
			"the attempt's container is not proved stopped")
	}
	if err := a.controller.Remove(run.process, run.spec); err != nil {
		return transportError(CodeUnclaimedProcess, agentcontract.ErrorInternal,
			"the attempt's container could not be removed")
	}
	if err := a.sweepUnclaimed(); err != nil {
		return err
	}
	_ = os.RemoveAll(run.contextDir)
	_ = a.markers.remove(run.marker.ID)
	run.markSettled()
	return nil
}

func (e *execution) isSettled() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.settled
}

func (e *execution) markSettled() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.settled = true
}

func (a *Adapter) execution(handle agentcontract.TaskHandle) (*execution, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	run, ok := a.executions[handle.ProviderTaskID]
	if !ok {
		return nil, transportError(CodeTaskNotFound, agentcontract.ErrorNotFound,
			"no live attempt matches this provider task identity")
	}
	return run, nil
}

func (e *execution) deadlineAt() time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.deadline
}

func (e *execution) done() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.finished
}

func (e *execution) completed() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state == agentcontract.TaskStateCompleted
}

// forceFail replaces an already-recorded completion with a failure. It is the
// one path allowed to overwrite a terminal state, because the workspace
// read-back is a precondition of completing, not an observation after it.
func (e *execution) forceFail(code string, category agentcontract.ErrorCategory, message string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.state = agentcontract.TaskStateFailed
	e.finished = true
	e.terminal = &agentcontract.ErrorEnvelope{Code: code, Category: category, SafeMessage: Redact(message)}
	e.appendEventLocked(agentcontract.TaskEvent{Kind: agentcontract.EventStatus, State: agentcontract.TaskStateFailed})
}

// observation projects the bounded events after cursor plus the current
// snapshot. Events are contiguous and monotonic by construction, and the
// snapshot cursor is the total emitted, as the runtime's validation requires.
func (e *execution) observation(cursor int64) agentcontract.Observation {
	e.mu.Lock()
	defer e.mu.Unlock()
	var events []agentcontract.TaskEvent
	for _, event := range e.events {
		if event.Cursor > cursor {
			events = append(events, event)
		}
	}
	snapshot := agentcontract.TaskSnapshot{
		SchemaVersion: agentcontract.SchemaVersion,
		Handle:        e.handle,
		State:         e.state,
		EventCursor:   int64(len(e.events)),
		TerminalError: e.terminal,
		SubmittedAt:   e.submittedAt.Format(time.RFC3339),
		UpdatedAt:     time.Now().UTC().Format(time.RFC3339),
	}
	if e.finished {
		snapshot.CompletedAt = snapshot.UpdatedAt
	}
	return agentcontract.Observation{Snapshot: snapshot, Events: events}
}

// Deliverable returns the bounded, redacted role output the child composed for
// one completed attempt.
//
// This is the seam that makes the profile work: the child produces a
// deliverable and holds no write capability, and the PARENT decides whether
// that output maps to an approved typed record and writes it through its own
// gated recorder. Returning the text here confers nothing — the adapter cannot
// publish it, and a caller that ignores it simply has no record to write.
//
// It is available only for an attempt that completed: a failed, cancelled or
// still-running attempt has no deliverable to act on.
func (a *Adapter) Deliverable(taskID string) (string, bool) {
	a.mu.Lock()
	var run *execution
	for _, candidate := range a.executions {
		if candidate.handle.TaskID == taskID {
			run = candidate
			break
		}
	}
	a.mu.Unlock()
	if run == nil {
		return "", false
	}
	run.mu.Lock()
	defer run.mu.Unlock()
	if !run.finished || run.state != agentcontract.TaskStateCompleted {
		return "", false
	}
	return run.deliverable, strings.TrimSpace(run.deliverable) != ""
}

// CancelTask terminates the whole containment job and reports the resulting
// snapshot. Cancellation is a real kill, not a request the child may ignore.
func (a *Adapter) CancelTask(_ context.Context, handle agentcontract.TaskHandle) (agentcontract.TaskSnapshot, error) {
	run, err := a.execution(handle)
	if err != nil {
		// No live execution: this is a restart, and cancellation must resolve
		// against the durable marker exactly as observation does.
		//
		// Without this, an attempt that expired while the driver was down could
		// never terminalize: the runtime's deadline path cancels before it
		// records, cancellation returned "task not found" for every persisted
		// attempt, and the task stayed in flight forever — the marker-based
		// recovery on the observe path alone was not enough, because the
		// expiry path never reaches it.
		return a.cancelRecovered(handle)
	}
	if err := a.controller.Terminate(run.process); err != nil {
		return agentcontract.TaskSnapshot{}, transportError(CodeUnclaimedProcess, agentcontract.ErrorInternal,
			"the attempt's containment job could not be terminated")
	}
	run.cancel()
	if err := a.settle(run); err != nil {
		return agentcontract.TaskSnapshot{}, err
	}
	return run.observation(0).Snapshot, nil
}

func (e *execution) cancel() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.finished {
		return
	}
	e.state = agentcontract.TaskStateCancelled
	e.finished = true
	e.appendEventLocked(agentcontract.TaskEvent{Kind: agentcontract.EventStatus, State: agentcontract.TaskStateCancelled})
}

// cancelRecovered resolves a cancellation for an attempt with no live
// execution, from the same durable marker and engine evidence observation uses.
//
// A provably ended attempt needs no killing, so cancellation succeeds and
// reports the terminal snapshot: the runtime may then record it. A state that
// cannot be proved refuses, so an attempt whose container might still be
// running is never reported as cancelled.
//
// The snapshot carries no events and a zero cursor, because a restarted
// transport observed none; a caller that validates against a persisted attempt
// cursor therefore fails closed rather than accepting a cursor this transport
// cannot substantiate.
func (a *Adapter) cancelRecovered(handle agentcontract.TaskHandle) (agentcontract.TaskSnapshot, error) {
	record, envelope, resolved, err := a.resolveRecovered(handle)
	if err != nil {
		return agentcontract.TaskSnapshot{}, err
	}
	if resolved {
		a.clearRecovered(record)
	}
	return terminalObservation(handle, 0, envelope).Snapshot, nil
}

// CloseInteraction reports that this transport keeps no resumable provider
// interaction: every attempt is a fresh non-interactive process, so there is
// nothing whose closure recovery could depend on.
func (a *Adapter) CloseInteraction(context.Context, agentcontract.InteractionRef) (agentcontract.CloseResult, error) {
	envelope := agentcontract.ErrorEnvelope{
		Code:        CodeInteractionUnsupport,
		Category:    agentcontract.ErrorUnsupported,
		SafeMessage: "this transport keeps no resumable provider interaction",
	}
	return agentcontract.CloseResult{Closed: false, Error: &envelope}, nil
}

// Recover resolves every durable marker left by an earlier process, returning
// one disposition per attempt. It never spawns: a state that cannot be proved
// resolves reconcile-only, an unreachable engine resolves nothing, and every
// labeled container no live attempt owns is removed first, because a lost
// driver's containers are already dying on their closed stdin.
func (a *Adapter) Recover() (map[string]string, error) {
	if err := a.controller.Preflight(); err != nil {
		return nil, err
	}
	records, err := a.markers.list()
	if err != nil {
		return nil, transportError(CodeUnclaimedProcess, agentcontract.ErrorInternal,
			"the execution markers cannot be enumerated")
	}
	if _, err := a.controller.Sweep(a.claimedMarkers()); err != nil {
		return nil, transportError(CodeUnclaimedProcess, agentcontract.ErrorPreconditionFailed,
			"the labeled containers could not be reconciled")
	}
	out := make(map[string]string, len(records))
	var resolved []marker
	for _, record := range records {
		outcome, err := a.dispositionOf(record)
		if err != nil {
			return nil, err
		}
		out[record.ID] = string(outcome)
		if outcome != dispositionReconcileOnly {
			resolved = append(resolved, record)
		}
	}
	for _, record := range resolved {
		a.clearRecovered(record)
	}
	return out, nil
}

// DispositionReconcileOnly is the disposition a consumer must refuse to run
// on: the attempt's state could not be proved, so an operator reconciles it
// before anything else happens.
const DispositionReconcileOnly = string(dispositionReconcileOnly)

// RecoveryEnvelope converts a resolved disposition into the typed terminal
// failure the runtime persists. reconcile-only yields none by construction.
func RecoveryEnvelope(outcome disposition) (agentcontract.ErrorEnvelope, bool) {
	envelope, ok := terminalEnvelope(outcome)
	if !ok {
		return agentcontract.ErrorEnvelope{}, false
	}
	return agentcontract.ErrorEnvelope{
		Code:        envelope.Code,
		Category:    agentcontract.ErrorPreconditionFailed,
		SafeMessage: envelope.SafeMessage,
	}, true
}
