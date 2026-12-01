package providertransport

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// HostClass selects only the binding of the one container backend: its
// capability checks and its bind-source translation. It never selects a
// different protocol, different durable semantics, or a different authority
// (D-471-1, E11).
type HostClass string

const (
	// HostLinux binds a rootless engine under a systemd user session.
	HostLinux HostClass = "linux"
	// HostMacOS binds Docker Desktop's Linux VM.
	HostMacOS HostClass = "macos"
	// HostWindows binds Docker Desktop's Linux-containers mode.
	HostWindows HostClass = "windows"
)

// Valid reports whether the class is one of the supported host bindings.
func (h HostClass) Valid() bool {
	return h == HostLinux || h == HostMacOS || h == HostWindows
}

// dockerInfo is the bounded projection of `docker info` the capability checks
// read. Unknown fields are ignored; an absent field reads as its zero value,
// which every check treats as a refusal rather than as a default.
type dockerInfo struct {
	ID                 string   `json:"ID"`
	OSType             string   `json:"OSType"`
	CgroupVersion      string   `json:"CgroupVersion"`
	CgroupDriver       string   `json:"CgroupDriver"`
	LiveRestoreEnabled bool     `json:"LiveRestoreEnabled"`
	MemoryLimit        bool     `json:"MemoryLimit"`
	CPUCfsQuota        bool     `json:"CpuCfsQuota"`
	CPUCfsPeriod       bool     `json:"CpuCfsPeriod"`
	PidsLimit          bool     `json:"PidsLimit"`
	Warnings           []string `json:"Warnings"`
	SecurityOptions    []string `json:"SecurityOptions"`
}

func parseDockerInfo(raw []byte) (dockerInfo, error) {
	var info dockerInfo
	if err := json.Unmarshal(raw, &info); err != nil {
		return dockerInfo{}, fmt.Errorf("the engine description is not the expected form")
	}
	return info, nil
}

// hostBinding is the per-host half of the capability contract. It is a value of
// pure functions over recorded facts, so every refusal is testable over
// fixtures on any machine.
type hostBinding struct {
	class HostClass
	// delegated reports whether the operator's systemd user slice delegates the
	// cpu, memory and pids controllers. It is consulted on Linux only.
	delegated func() error
}

func newHostBinding(class HostClass, delegated func() error) hostBinding {
	return hostBinding{class: class, delegated: delegated}
}

// checkEngine proves the bound engine can enforce every property the
// equivalence contract needs. Any failure is a typed refusal: a host that
// cannot prove a property does not run (E12).
func (b hostBinding) checkEngine(info dockerInfo, engineID string) error {
	if strings.TrimSpace(info.ID) == "" || info.ID != engineID {
		return fmt.Errorf("the engine id does not match the activation-bound engine")
	}
	if info.OSType != "linux" {
		return fmt.Errorf("the engine is not in Linux-containers mode")
	}
	if info.CgroupVersion != "2" {
		return fmt.Errorf("the engine does not use cgroup v2")
	}
	if info.LiveRestoreEnabled {
		return fmt.Errorf("live-restore would let containers outlive their lifeline")
	}
	if !info.MemoryLimit || !info.CPUCfsQuota || !info.CPUCfsPeriod || !info.PidsLimit {
		return fmt.Errorf("the engine cannot enforce the memory, cpu and process limits")
	}
	for _, warning := range info.Warnings {
		lower := strings.ToLower(warning)
		if strings.Contains(lower, "limit") || strings.Contains(lower, "cgroup") || strings.Contains(lower, "swap") {
			return fmt.Errorf("the engine reports a resource-limit warning")
		}
	}
	if !hasSeccompBuiltin(info.SecurityOptions) {
		return fmt.Errorf("the engine does not report its builtin seccomp profile")
	}
	if b.class == HostLinux {
		if !hasOption(info.SecurityOptions, "name=rootless") {
			return fmt.Errorf("a Linux engine must be rootless")
		}
		if info.CgroupDriver != "systemd" {
			return fmt.Errorf("a rootless engine must use the systemd cgroup driver")
		}
		if b.delegated == nil {
			return fmt.Errorf("controller delegation cannot be verified")
		}
		if err := b.delegated(); err != nil {
			return err
		}
	}
	return nil
}

func hasOption(options []string, want string) bool {
	for _, option := range options {
		if option == want || strings.HasPrefix(option, want+",") {
			return true
		}
	}
	return false
}

func hasSeccompBuiltin(options []string) bool {
	for _, option := range options {
		if strings.HasPrefix(option, "name=seccomp") && strings.Contains(option, "profile=builtin") {
			return true
		}
	}
	return false
}

// networkFacts and imageFacts are the bounded projections of `docker network
// inspect` and `docker image inspect`.
type networkFacts struct {
	ID     string `json:"Id"`
	Driver string `json:"Driver"`
	Scope  string `json:"Scope"`
	Name   string `json:"Name"`
}

type imageFacts struct {
	ID     string `json:"Id"`
	Config struct {
		User       string   `json:"User"`
		Entrypoint []string `json:"Entrypoint"`
		Volumes    map[string]struct{}
	} `json:"Config"`
	Os string `json:"Os"`
}

// checkNetwork requires the activation-created bridge network: never host,
// none, a container's namespace, or a non-local scope (the closed network set).
func checkNetwork(facts networkFacts, networkID string) error {
	if facts.ID != networkID {
		return fmt.Errorf("the network id does not match the activation")
	}
	if facts.Driver != "bridge" || facts.Scope != "local" {
		return fmt.Errorf("the activation network must be a local bridge")
	}
	switch facts.Name {
	case "host", "none", "bridge":
		return fmt.Errorf("the activation network must be dedicated, not %q", facts.Name)
	}
	if strings.HasPrefix(facts.Name, "container:") {
		return fmt.Errorf("the activation network may not join a container namespace")
	}
	return nil
}

// checkImage requires the exact pinned image id, a non-root numeric user, the
// fixed entrypoint, and no declared volume (an anonymous volume would be a
// fourth mount).
func checkImage(facts imageFacts, imageID string) error {
	if facts.ID != imageID {
		return fmt.Errorf("the image id does not match the activation")
	}
	if facts.Os != "linux" {
		return fmt.Errorf("the image is not a Linux image")
	}
	if facts.Config.User != containerUser {
		return fmt.Errorf("the image does not run as the fixed non-root user")
	}
	if len(facts.Config.Entrypoint) != 1 || facts.Config.Entrypoint[0] != initPath {
		return fmt.Errorf("the image entrypoint is not the pinned init")
	}
	if len(facts.Config.Volumes) != 0 {
		return fmt.Errorf("the image declares volumes")
	}
	return nil
}

// conflictingDockerSelectors are the ambient variables that could redirect the
// Docker CLI to another engine. DOCKER_HOST may be present only when it equals
// the bound endpoint; the rest may not be present at all.
var conflictingDockerSelectors = []string{
	"DOCKER_CONTEXT", "DOCKER_CONFIG", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH",
}

func checkAmbientSelectors(lookup func(string) (string, bool), boundHost string) error {
	if value, ok := lookup("DOCKER_HOST"); ok && value != boundHost {
		return fmt.Errorf("the ambient DOCKER_HOST conflicts with the bound endpoint")
	}
	for _, name := range conflictingDockerSelectors {
		if value, ok := lookup(name); ok && value != "" {
			return fmt.Errorf("the ambient %s could redirect the container runtime", name)
		}
	}
	return nil
}

// dockerEnvironment is the Docker CLI's whole environment: the bound endpoint,
// an empty transport-owned configuration directory, a fixed PATH, and nothing
// inherited. Windows additionally needs SystemRoot for the CLI's own sockets; it
// carries no credential and selects nothing.
func dockerEnvironment(host, configDir string) []string {
	env := []string{"DOCKER_HOST=" + host, "DOCKER_CONFIG=" + configDir}
	if runtime.GOOS == "windows" {
		env = append(env, "PATH="+os.Getenv("SystemRoot")+`\System32`, "SystemRoot="+os.Getenv("SystemRoot"))
	} else {
		env = append(env, "PATH=/usr/bin:/bin")
	}
	return env
}

// checkEndpoint requires a local endpoint: a unix socket, or a named pipe on
// Windows. Remote schemes are never accepted.
func checkEndpoint(host string) error {
	switch {
	case strings.HasPrefix(host, "unix:///") && len(host) > len("unix:///"):
		return nil
	case strings.HasPrefix(host, "npipe:////./pipe/") && len(host) > len("npipe:////./pipe/"):
		return nil
	}
	return fmt.Errorf("the container endpoint must be a local unix socket or named pipe")
}

// translateSource maps a driver-side path to the Source string the bound engine
// reports for that bind mount. It is the identity on every host class: Docker
// Desktop on Windows reports the bind source verbatim (C:\Users\x stays
// C:\Users\x, observed on Docker Desktop 4.91), so no drive-letter rewriting is
// done. What the Windows class adds is validation: only an absolute drive path
// is a bind source it can prove, so anything else (a UNC path, a relative path)
// refuses. It is a pure function, tested over fixtures; the per-spawn nonces
// prove the resolution against the live engine.
func translateSource(class HostClass, path string) (string, error) {
	if class != HostWindows {
		return path, nil
	}
	if len(path) < 3 || path[1] != ':' || (path[2] != '\\' && path[2] != '/') {
		return "", fmt.Errorf("a Windows bind source must be an absolute drive path")
	}
	letter := path[0] | 0x20
	if letter < 'a' || letter > 'z' {
		return "", fmt.Errorf("a Windows bind source must begin with a drive letter")
	}
	return path, nil
}

// checkBindSource refuses a path the docker --mount syntax cannot carry
// verbatim. --mount is a comma-separated key=value list, so a comma (or a quote,
// or a line break) in a source would split it into further mount options. The
// exactness check would still refuse the result, but a source is refused before
// it is ever written into an argument.
func checkBindSource(path string) error {
	if strings.ContainsAny(path, ",\"\r\n") {
		return fmt.Errorf("a bind-mount source may not contain a comma, a quote or a line break")
	}
	return nil
}

// nonceIgnorePattern is the single bounded pattern a workspace repository must
// ignore; it covers exactly the per-attempt proof files and nothing else.
const nonceIgnorePattern = "/.adp-attempt-*.nonce"

// nonceProbeName is a name of the same shape as a real per-attempt nonce.
const nonceProbeName = ".adp-attempt-" + "0000000000000000000000000000000000000000000000000000000000000000" + ".nonce"

// gitIgnoresNonce is the production read-only ignore check.
func gitIgnoresNonce(root string) error {
	cmd := exec.Command("git", "-C", root, "check-ignore", "-q", "--", nonceProbeName)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("workspace root %s does not ignore %s", root, nonceIgnorePattern)
	}
	return nil
}

// rootlessDelegation reads the operator's systemd user slice and requires the
// cpu, memory and pids controllers to be delegated.
func rootlessDelegation(uid int, read func(string) ([]byte, error)) func() error {
	return func() error {
		path := fmt.Sprintf("/sys/fs/cgroup/user.slice/user-%d.slice/user@%d.service/cgroup.controllers", uid, uid)
		raw, err := read(path)
		if err != nil {
			return fmt.Errorf("cgroup controller delegation cannot be read")
		}
		have := map[string]bool{}
		for _, controller := range strings.Fields(string(raw)) {
			have[controller] = true
		}
		for _, need := range []string{"cpu", "memory", "pids"} {
			if !have[need] {
				return fmt.Errorf("the %s controller is not delegated to the rootless engine", need)
			}
		}
		return nil
	}
}
