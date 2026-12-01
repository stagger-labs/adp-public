package providertransport

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func baseInfo(class HostClass) dockerInfo {
	options := []string{"name=seccomp,profile=builtin", "name=cgroupns"}
	driver := "cgroupfs"
	if class == HostLinux {
		options = append(options, "name=rootless")
		driver = "systemd"
	}
	return dockerInfo{
		ID: "engine-1", OSType: "linux", CgroupVersion: "2", CgroupDriver: driver,
		MemoryLimit: true, CPUCfsQuota: true, CPUCfsPeriod: true, PidsLimit: true, SecurityOptions: options,
	}
}

func TestCheckEngineAcceptsEachHostBindingAndRefusesEveryGap(t *testing.T) {
	for _, class := range allHostClasses {
		binding := newHostBinding(class, func() error { return nil })
		if err := binding.checkEngine(baseInfo(class), "engine-1"); err != nil {
			t.Fatalf("%s: a conforming engine was refused: %v", class, err)
		}
		for name, mutate := range map[string]func(*dockerInfo){
			"engine id mismatch":      func(i *dockerInfo) { i.ID = "engine-2" },
			"empty engine id":         func(i *dockerInfo) { i.ID = "" },
			"windows containers mode": func(i *dockerInfo) { i.OSType = "windows" },
			"cgroup v1":               func(i *dockerInfo) { i.CgroupVersion = "1" },
			"live restore":            func(i *dockerInfo) { i.LiveRestoreEnabled = true },
			"no memory limit":         func(i *dockerInfo) { i.MemoryLimit = false },
			"no cpu quota":            func(i *dockerInfo) { i.CPUCfsQuota = false },
			"no cpu period":           func(i *dockerInfo) { i.CPUCfsPeriod = false },
			"no pids limit":           func(i *dockerInfo) { i.PidsLimit = false },
			"a limit warning":         func(i *dockerInfo) { i.Warnings = []string{"WARNING: No memory limit support"} },
			"a swap warning":          func(i *dockerInfo) { i.Warnings = []string{"WARNING: No swap limit support"} },
			"no seccomp":              func(i *dockerInfo) { i.SecurityOptions = []string{"name=cgroupns", "name=rootless"} },
			"unconfined seccomp":      func(i *dockerInfo) { i.SecurityOptions = []string{"name=seccomp,profile=unconfined", "name=rootless"} },
		} {
			info := baseInfo(class)
			mutate(&info)
			if err := binding.checkEngine(info, "engine-1"); err == nil {
				t.Fatalf("%s: engine with %s was accepted", class, name)
			}
		}
	}
}

func TestLinuxBindingRequiresARootlessSystemdEngineWithDelegation(t *testing.T) {
	linux := func(delegated func() error) hostBinding { return newHostBinding(HostLinux, delegated) }
	ok := func() error { return nil }
	rootful := baseInfo(HostLinux)
	rootful.SecurityOptions = []string{"name=seccomp,profile=builtin", "name=cgroupns"}
	if err := linux(ok).checkEngine(rootful, "engine-1"); err == nil {
		t.Fatal("a rootful Linux engine was accepted")
	}
	cgroupfs := baseInfo(HostLinux)
	cgroupfs.CgroupDriver = "cgroupfs"
	if err := linux(ok).checkEngine(cgroupfs, "engine-1"); err == nil {
		t.Fatal("a rootless engine without the systemd driver was accepted")
	}
	if err := linux(func() error { return errors.New("cpu not delegated") }).checkEngine(baseInfo(HostLinux), "engine-1"); err == nil {
		t.Fatal("an engine without delegated controllers was accepted")
	}
	if err := linux(nil).checkEngine(baseInfo(HostLinux), "engine-1"); err == nil {
		t.Fatal("delegation that cannot be verified was accepted")
	}
	// macOS and Windows never need the rootless basis.
	if err := newHostBinding(HostMacOS, nil).checkEngine(baseInfo(HostMacOS), "engine-1"); err != nil {
		t.Fatalf("Docker Desktop was refused: %v", err)
	}
}

func TestRootlessDelegationReadsTheUserSlice(t *testing.T) {
	read := func(content string, err error) func(string) ([]byte, error) {
		return func(path string) ([]byte, error) {
			if !strings.Contains(path, "user-1000.slice/user@1000.service") {
				t.Fatalf("read an unexpected path %s", path)
			}
			return []byte(content), err
		}
	}
	if err := rootlessDelegation(1000, read("cpuset cpu io memory pids\n", nil))(); err != nil {
		t.Fatalf("full delegation was refused: %v", err)
	}
	for _, content := range []string{"cpu memory\n", "memory pids\n", "cpu pids\n", ""} {
		if err := rootlessDelegation(1000, read(content, nil))(); err == nil {
			t.Fatalf("partial delegation %q was accepted", content)
		}
	}
	if err := rootlessDelegation(1000, read("", errors.New("no such file")))(); err == nil {
		t.Fatal("unreadable delegation was accepted")
	}
}

func TestNetworkMustBeTheDedicatedLocalBridge(t *testing.T) {
	good := networkFacts{ID: strings.Repeat("c", 64), Driver: "bridge", Scope: "local", Name: "adp-bridge"}
	if err := checkNetwork(good, good.ID); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*networkFacts){
		"another id":       func(n *networkFacts) { n.ID = strings.Repeat("d", 64) },
		"host driver":      func(n *networkFacts) { n.Driver = "host" },
		"null driver":      func(n *networkFacts) { n.Driver = "null" },
		"overlay":          func(n *networkFacts) { n.Driver = "overlay" },
		"swarm scope":      func(n *networkFacts) { n.Scope = "swarm" },
		"named host":       func(n *networkFacts) { n.Name = "host" },
		"named none":       func(n *networkFacts) { n.Name = "none" },
		"the default":      func(n *networkFacts) { n.Name = "bridge" },
		"a container join": func(n *networkFacts) { n.Name = "container:abc" },
	} {
		facts := good
		mutate(&facts)
		if err := checkNetwork(facts, good.ID); err == nil {
			t.Fatalf("network with %s was accepted", name)
		}
	}
}

func TestImageMustBeThePinnedNonRootInit(t *testing.T) {
	good := newFakeEngine(t, HostLinux).image
	if err := checkImage(good, good.ID); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*imageFacts){
		"another id":        func(i *imageFacts) { i.ID = "sha256:" + strings.Repeat("b", 64) },
		"root user":         func(i *imageFacts) { i.Config.User = "" },
		"a different user":  func(i *imageFacts) { i.Config.User = "0:0" },
		"another entry":     func(i *imageFacts) { i.Config.Entrypoint = []string{"/bin/sh"} },
		"a wrapped entry":   func(i *imageFacts) { i.Config.Entrypoint = []string{initPath, "--extra"} },
		"a declared volume": func(i *imageFacts) { i.Config.Volumes = map[string]struct{}{"/data": {}} },
		"a non-linux image": func(i *imageFacts) { i.Os = "windows" },
	} {
		facts := good
		facts.Config.Volumes = nil
		mutate(&facts)
		if err := checkImage(facts, good.ID); err == nil {
			t.Fatalf("image with %s was accepted", name)
		}
	}
}

func TestAmbientSelectorsCannotRedirectTheRuntime(t *testing.T) {
	env := func(pairs map[string]string) func(string) (string, bool) {
		return func(name string) (string, bool) { v, ok := pairs[name]; return v, ok }
	}
	const bound = "unix:///var/run/docker.sock"
	if err := checkAmbientSelectors(env(nil), bound); err != nil {
		t.Fatal(err)
	}
	if err := checkAmbientSelectors(env(map[string]string{"DOCKER_HOST": bound}), bound); err != nil {
		t.Fatalf("an ambient DOCKER_HOST equal to the binding was refused: %v", err)
	}
	for name, value := range map[string]string{
		"DOCKER_HOST": "tcp://evil:2375", "DOCKER_CONTEXT": "remote", "DOCKER_CONFIG": "/home/op/.docker",
		"DOCKER_TLS_VERIFY": "1", "DOCKER_CERT_PATH": "/certs",
	} {
		if err := checkAmbientSelectors(env(map[string]string{name: value}), bound); err == nil {
			t.Fatalf("a conflicting %s was accepted", name)
		}
	}
}

func TestEndpointMustBeLocal(t *testing.T) {
	for _, ok := range []string{"unix:///var/run/docker.sock", "unix:///run/user/1000/docker.sock", "npipe:////./pipe/docker_engine"} {
		if err := checkEndpoint(ok); err != nil {
			t.Fatalf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "tcp://127.0.0.1:2375", "ssh://op@host", "fd://", "unix://", "unix://relative.sock", "npipe://", "http://localhost"} {
		if err := checkEndpoint(bad); err == nil {
			t.Fatalf("%q was accepted as a local endpoint", bad)
		}
	}
}

func TestDockerEnvironmentIsConstructedOnly(t *testing.T) {
	env := dockerEnvironment("unix:///x", "/empty")
	joined := strings.Join(env, " ")
	if !strings.Contains(joined, "DOCKER_HOST=unix:///x") || !strings.Contains(joined, "DOCKER_CONFIG=/empty") || !strings.Contains(joined, "PATH=") {
		t.Fatalf("environment = %v", env)
	}
	for _, entry := range env {
		name, _, _ := strings.Cut(entry, "=")
		switch name {
		case "DOCKER_HOST", "DOCKER_CONFIG", "PATH", "SystemRoot":
		default:
			t.Fatalf("the CLI environment carries %q", name)
		}
	}
}

// TestWindowsTranslationFixtures pins the observed Docker Desktop behavior: the
// engine reports a bind source verbatim, so translation is the identity and the
// Windows class only validates that the source is an absolute drive path. The
// observation is from `docker inspect` on Docker Desktop 4.91 for Windows:
// --mount source=C:\src\axiom is reported as "C:\\src\\axiom".
func TestWindowsTranslationFixtures(t *testing.T) {
	for _, in := range []string{`C:\src\axiom`, `d:\work\repo\`, `C:/Users/op/state/ctx`, `E:\a b\c`} {
		got, err := translateSource(HostWindows, in)
		if err != nil || got != in {
			t.Fatalf("translate(%q) = %q, %v; want the path verbatim", in, got, err)
		}
	}
	for _, bad := range []string{``, `ws`, `\\server\share\x`, `C:`, `1:\x`, `/home/op`, `C:rel`} {
		if _, err := translateSource(HostWindows, bad); err == nil {
			t.Fatalf("translate(%q) was accepted", bad)
		}
	}
	for _, class := range []HostClass{HostLinux, HostMacOS} {
		if got, err := translateSource(class, "/Users/op/ws"); err != nil || got != "/Users/op/ws" {
			t.Fatalf("%s translation must be the identity, got %q %v", class, got, err)
		}
	}
}

func TestGitIgnoreCheckRequiresTheBoundedNoncePattern(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not available")
	}
	repo := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run("init", "-q")
	t.Setenv("GIT_CONFIG_GLOBAL", "/dev/null")
	t.Setenv("GIT_CONFIG_SYSTEM", "/dev/null")
	if err := gitIgnoresNonce(repo); err == nil {
		t.Fatal("a repository that does not ignore the nonce pattern was accepted")
	}
	exclude := filepath.Join(repo, ".git", "info", "exclude")
	if err := os.WriteFile(exclude, []byte(nonceIgnorePattern+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := gitIgnoresNonce(repo); err != nil {
		t.Fatalf("a repository ignoring the bounded pattern was refused: %v", err)
	}
	// A broader pattern is not the bounded one, but still ignores the probe; the
	// pattern is bounded by what the activation adds, so only the probe name is
	// asserted here. An unrelated ignore must not satisfy the check.
	if err := os.WriteFile(exclude, []byte("*.log\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := gitIgnoresNonce(repo); err == nil {
		t.Fatal("an unrelated ignore satisfied the nonce check")
	}
	if err := gitIgnoresNonce(t.TempDir()); err == nil {
		t.Fatal("a directory that is not a repository was accepted")
	}
}

func TestBindSourcesTheMountSyntaxCannotCarryAreRefused(t *testing.T) {
	for _, ok := range []string{"/srv/adp/ws", `C:\Users\op\ws`, "/a b/c", "/a=b"} {
		if err := checkBindSource(ok); err != nil {
			t.Fatalf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"/srv/a,target=/etc", "/srv/a,readonly=false", `/srv/"x"`, "/srv/a\nb", "/srv/a\rb"} {
		if err := checkBindSource(bad); err == nil {
			t.Fatalf("%q was accepted as a bind source", bad)
		}
	}
}
