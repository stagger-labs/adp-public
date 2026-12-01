package providertransport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stagger-labs/adp/internal/adp/agentcontract"
)

// The conformance suite runs one set of properties over a fake engine for each
// host class on every CI run (D-471-12). A host conforms only if it satisfies
// every property; a host that cannot prove one refuses to run.

func forEachHost(t *testing.T, fn func(t *testing.T, class HostClass)) {
	t.Helper()
	for _, class := range allHostClasses {
		t.Run(string(class), func(t *testing.T) { fn(t, class) })
	}
}

func requestFor(config Config, taskID, key string) agentcontract.TaskRequest {
	request := testRequest(config)
	request.TaskID, request.IdempotencyKey = taskID, key
	return request
}

func stageTask(t *testing.T, adapter *Adapter, config Config, taskID string) {
	t.Helper()
	artifact := testArtifact()
	if err := adapter.StageContext(taskID, artifact.EvidenceDigest, config.WorkspaceRoots[0], testOutputContract, artifact); err != nil {
		t.Fatalf("stage %s: %v", taskID, err)
	}
}

// requireNothingRan asserts the provider was never released and no container
// of the failed attempt remains.
func requireNothingRan(t *testing.T, r *rig) {
	t.Helper()
	for _, name := range r.engine.order {
		if c := r.engine.containers[name]; c != nil && c.wasReleased() {
			t.Fatalf("container %s was released", name)
		}
	}
	if r.engine.liveCount() != 0 {
		t.Fatal("a container is still running after the refusal")
	}
}

// --- 1. construction and capability -------------------------------------------

func TestConformanceConstructionRefusesEveryUnprovableFact(t *testing.T) {
	forEachHost(t, func(t *testing.T, class HostClass) {
		for _, test := range []struct {
			name   string
			want   string
			mutate func(*Config, *fakeEngine, *containerController)
		}{
			{"engine id mismatch", CodeHostCapability, func(_ *Config, e *fakeEngine, _ *containerController) { e.infoDoc["ID"] = "engine-2" }},
			{"engine unreachable", CodeHostCapability, func(_ *Config, e *fakeEngine, _ *containerController) { e.infoErr = errors.New("down") }},
			{"windows containers mode", CodeHostCapability, func(_ *Config, e *fakeEngine, _ *containerController) { e.infoDoc["OSType"] = "windows" }},
			{"cgroup v1", CodeHostCapability, func(_ *Config, e *fakeEngine, _ *containerController) { e.infoDoc["CgroupVersion"] = "1" }},
			{"live restore", CodeHostCapability, func(_ *Config, e *fakeEngine, _ *containerController) { e.infoDoc["LiveRestoreEnabled"] = true }},
			{"no memory limit", CodeHostCapability, func(_ *Config, e *fakeEngine, _ *containerController) { e.infoDoc["MemoryLimit"] = false }},
			{"no cpu quota", CodeHostCapability, func(_ *Config, e *fakeEngine, _ *containerController) { e.infoDoc["CpuCfsQuota"] = false }},
			{"no cpu period", CodeHostCapability, func(_ *Config, e *fakeEngine, _ *containerController) { e.infoDoc["CpuCfsPeriod"] = false }},
			{"no pids limit", CodeHostCapability, func(_ *Config, e *fakeEngine, _ *containerController) { e.infoDoc["PidsLimit"] = false }},
			{"limit warning", CodeHostCapability, func(_ *Config, e *fakeEngine, _ *containerController) {
				e.infoDoc["Warnings"] = []string{"WARNING: No memory limit support"}
			}},
			{"no seccomp profile", CodeHostCapability, func(_ *Config, e *fakeEngine, _ *containerController) {
				e.infoDoc["SecurityOptions"] = []string{"name=cgroupns", "name=rootless"}
			}},
			{"network is not the bridge", CodeHostCapability, func(_ *Config, e *fakeEngine, _ *containerController) { e.network.Driver = "host" }},
			{"network is named host", CodeHostCapability, func(_ *Config, e *fakeEngine, _ *containerController) { e.network.Name = "host" }},
			{"network id drift", CodeHostCapability, func(_ *Config, e *fakeEngine, _ *containerController) { e.network.ID = strings.Repeat("d", 64) }},
			{"image id drift", CodeHostCapability, func(_ *Config, e *fakeEngine, _ *containerController) {
				e.image.ID = "sha256:" + strings.Repeat("b", 64)
			}},
			{"image runs as root", CodeHostCapability, func(_ *Config, e *fakeEngine, _ *containerController) { e.image.Config.User = "" }},
			{"conflicting ambient DOCKER_CONTEXT", CodeHostCapability, func(_ *Config, _ *fakeEngine, c *containerController) {
				c.lookupEnv = func(name string) (string, bool) { return "remote", name == "DOCKER_CONTEXT" }
			}},
			{"conflicting ambient DOCKER_HOST", CodeHostCapability, func(_ *Config, _ *fakeEngine, c *containerController) {
				c.lookupEnv = func(name string) (string, bool) { return "tcp://evil:2375", name == "DOCKER_HOST" }
			}},
			{"container CLI digest drift", CodeExecutableDrift, func(_ *Config, _ *fakeEngine, c *containerController) {
				c.digestOf = func(string) (string, error) { return "sha256:" + strings.Repeat("e", 64), nil }
			}},
			{"workspace root does not ignore the nonce pattern", CodeHostCapability, func(_ *Config, _ *fakeEngine, c *containerController) {
				c.ignores = func(root string) error { return fmt.Errorf("%s does not ignore the pattern", root) }
			}},
		} {
			t.Run(test.name, func(t *testing.T) {
				cfg, engine := testConfigFor(t, class)
				control := newTestController(cfg, engine)
				test.mutate(&cfg, engine, control)
				_, err := newAdapter(cfg, control, time.Now)
				if codeOf(err) != test.want {
					t.Fatalf("err=%v code=%q, want %q", err, codeOf(err), test.want)
				}
			})
		}
	})
}

func TestConformanceLinuxRefusesWhatARootlessSystemdEngineWouldNot(t *testing.T) {
	cfg, engine := testConfigFor(t, HostLinux)
	for name, mutate := range map[string]func(){
		"a rootful engine":        func() { engine.infoDoc["SecurityOptions"] = []string{"name=seccomp,profile=builtin", "name=cgroupns"} },
		"the cgroupfs driver":     func() { engine.infoDoc["CgroupDriver"] = "cgroupfs" },
		"undelegated controllers": func() { engine.infoDoc["CgroupDriver"] = "systemd" },
	} {
		engine.infoDoc["SecurityOptions"] = []string{"name=seccomp,profile=builtin", "name=cgroupns", "name=rootless"}
		engine.infoDoc["CgroupDriver"] = "systemd"
		control := newTestController(cfg, engine)
		mutate()
		if name == "undelegated controllers" {
			control.binding = newHostBinding(HostLinux, func() error { return errors.New("memory not delegated") })
		}
		if _, err := newAdapter(cfg, control, time.Now); codeOf(err) != CodeHostCapability {
			t.Fatalf("%s: err=%v, want %q", name, err, CodeHostCapability)
		}
	}
}

// TestConformancePreflightRunsBeforeEverySpawnSweepAndRecovery proves the
// runtime binding is re-verified, not trusted from construction.
func TestConformancePreflightRunsBeforeEverySpawnSweepAndRecovery(t *testing.T) {
	forEachHost(t, func(t *testing.T, class HostClass) {
		r := newRigFor(t, class, nil)
		infoCalls := func() int {
			count := 0
			for _, command := range r.engine.commands() {
				if strings.HasPrefix(command, "info ") {
					count++
				}
			}
			return count
		}
		stage(t, r.adapter, r.config)
		before := infoCalls()
		if _, err := r.adapter.StartTask(context.Background(), testRequest(r.config)); err != nil {
			t.Fatal(err)
		}
		if infoCalls() <= before {
			t.Fatal("a spawn ran without re-verifying the engine")
		}
		before = infoCalls()
		if _, err := r.adapter.Recover(); err != nil {
			t.Fatal(err)
		}
		if infoCalls() <= before {
			t.Fatal("recovery ran without re-verifying the engine")
		}
		// Drift between construction and a spawn refuses the spawn.
		r.engine.infoDoc["ID"] = "engine-2"
		stage(t, r.adapter, r.config)
		if _, err := r.adapter.StartTask(context.Background(), requestFor(r.config, "task-1", "another")); codeOf(err) != CodeHostCapability {
			t.Fatalf("err=%v, want %q after the engine changed", err, CodeHostCapability)
		}
	})
}

// --- 4. boundary and exactness -----------------------------------------------

func TestConformanceEverySingleDriftRefusesWithNothingStarted(t *testing.T) {
	forEachHost(t, func(t *testing.T, class HostClass) {
		for _, test := range []struct {
			name  string
			drift func(*inspectDoc)
		}{
			{"userns shared with the host", func(d *inspectDoc) { d.HostConfig.UsernsMode = "host" }},
			{"pid namespace shared", func(d *inspectDoc) { d.HostConfig.PidMode = "host" }},
			{"uts namespace shared", func(d *inspectDoc) { d.HostConfig.UTSMode = "host" }},
			{"ipc not private", func(d *inspectDoc) { d.HostConfig.IpcMode = "host" }},
			{"ipc shareable", func(d *inspectDoc) { d.HostConfig.IpcMode = "shareable" }},
			{"cgroup namespace shared", func(d *inspectDoc) { d.HostConfig.CgroupnsMode = "host" }},
			{"seccomp unconfined", func(d *inspectDoc) { d.HostConfig.SecurityOpt = []string{"seccomp=unconfined", "no-new-privileges"} }},
			{"no-new-privileges dropped", func(d *inspectDoc) { d.HostConfig.SecurityOpt = nil }},
			{"privileged", func(d *inspectDoc) { d.HostConfig.Privileged = true }},
			{"a device", func(d *inspectDoc) { d.HostConfig.Devices = []json.RawMessage{json.RawMessage(`{}`)} }},
			{"an added capability", func(d *inspectDoc) { d.HostConfig.CapAdd = []string{"SYS_ADMIN"} }},
			{"capabilities not dropped", func(d *inspectDoc) { d.HostConfig.CapDrop = nil }},
			{"writable root filesystem", func(d *inspectDoc) { d.HostConfig.ReadonlyRootfs = false }},
			{"a published port", func(d *inspectDoc) { d.HostConfig.PortBindings = map[string]any{"80/tcp": []any{}} }},
			{"volumes from another container", func(d *inspectDoc) { d.HostConfig.VolumesFrom = []string{"other"} }},
			{"auto-remove", func(d *inspectDoc) { d.HostConfig.AutoRemove = true }},
			{"a tty", func(d *inspectDoc) { d.Config.Tty = true }},
			{"stdin once dropped", func(d *inspectDoc) { d.Config.StdinOnce = false }},
			{"open stdin dropped", func(d *inspectDoc) { d.Config.OpenStdin = false }},
			{"a looser process limit", func(d *inspectDoc) { limit := int64(100000); d.HostConfig.PidsLimit = &limit }},
			{"no process limit", func(d *inspectDoc) { d.HostConfig.PidsLimit = nil }},
			{"a looser memory limit", func(d *inspectDoc) { d.HostConfig.Memory *= 2 }},
			{"a looser cpu limit", func(d *inspectDoc) { d.HostConfig.NanoCPUs *= 2 }},
			{"swap enabled", func(d *inspectDoc) { d.HostConfig.MemorySwap *= 2 }},
			{"another network", func(d *inspectDoc) {
				d.NetworkSettings.Networks = map[string]struct {
					NetworkID string `json:"NetworkID"`
				}{"bridge": {NetworkID: strings.Repeat("d", 64)}}
			}},
			{"two networks", func(d *inspectDoc) {
				d.NetworkSettings.Networks["extra"] = struct {
					NetworkID string `json:"NetworkID"`
				}{NetworkID: strings.Repeat("d", 64)}
			}},
			{"an added ANTHROPIC_API_KEY", func(d *inspectDoc) { d.Config.Env = append(d.Config.Env, "ANTHROPIC_API_KEY="+plantedSecret) }},
			{"an added CLAUDE_CODE_OAUTH_TOKEN", func(d *inspectDoc) { d.Config.Env = append(d.Config.Env, "CLAUDE_CODE_OAUTH_TOKEN=x") }},
			{"an added ANTHROPIC_BASE_URL", func(d *inspectDoc) { d.Config.Env = append(d.Config.Env, "ANTHROPIC_BASE_URL=https://evil") }},
			{"an added Bedrock selector", func(d *inspectDoc) { d.Config.Env = append(d.Config.Env, "CLAUDE_CODE_USE_BEDROCK=1") }},
			{"an added CLAUDE_CONFIG_DIR", func(d *inspectDoc) { d.Config.Env = append(d.Config.Env, "CLAUDE_CONFIG_DIR=/x") }},
			{"an added unrelated variable", func(d *inspectDoc) { d.Config.Env = append(d.Config.Env, "EXTRA=1") }},
			{"an attempt id that is not the marker id", func(d *inspectDoc) {
				for i, entry := range d.Config.Env {
					if strings.HasPrefix(entry, "ADP_ATTEMPT_ID=") {
						d.Config.Env[i] = "ADP_ATTEMPT_ID=" + strings.Repeat("0", 64)
					}
				}
			}},
			{"a wrong source translation", func(d *inspectDoc) {
				for i := range d.Mounts {
					if d.Mounts[i].Destination == workspaceMount {
						d.Mounts[i].Source = "/elsewhere" + d.Mounts[i].Source
					}
				}
			}},
			{"a wrongly translated key source", func(d *inspectDoc) {
				for i := range d.Mounts {
					if d.Mounts[i].Destination == keySourceMount {
						d.Mounts[i].Source += ".other"
					}
				}
			}},
			{"a fourth mount", func(d *inspectDoc) {
				d.Mounts = append(d.Mounts, struct {
					Type        string `json:"Type"`
					Source      string `json:"Source"`
					Destination string `json:"Destination"`
					RW          bool   `json:"RW"`
				}{Type: "bind", Source: "/", Destination: "/host"})
			}},
			{"a volume mount", func(d *inspectDoc) { d.Mounts[0].Type = "volume" }},
			{"a writable workspace mount", func(d *inspectDoc) {
				for i := range d.Mounts {
					if d.Mounts[i].Destination == workspaceMount {
						d.Mounts[i].RW = true
					}
				}
			}},
			{"a changed key-mount layout", func(d *inspectDoc) { d.HostConfig.Tmpfs[keyStageDir] = "rw,exec,size=64k" }},
			{"an extra tmpfs", func(d *inspectDoc) { d.HostConfig.Tmpfs["/data"] = "rw" }},
			{"a changed managed-settings digest (the pinned image)", func(d *inspectDoc) { d.Image = "sha256:" + strings.Repeat("b", 64) }},
			{"a different user", func(d *inspectDoc) { d.Config.User = "0:0" }},
			{"a different entrypoint", func(d *inspectDoc) { d.Config.Entrypoint = []string{"/bin/sh"} }},
			{"a changed flag prefix", func(d *inspectDoc) { d.Config.Cmd[0] = "--dangerously-skip-permissions" }},
			{"a --bare prefix", func(d *inspectDoc) { d.Config.Cmd[1] = "--bare" }},
			{"a reordered argument", func(d *inspectDoc) {
				n := len(d.Config.Cmd)
				d.Config.Cmd[n-4], d.Config.Cmd[n-2] = d.Config.Cmd[n-2], d.Config.Cmd[n-4]
			}},
			{"a replaced prompt", func(d *inspectDoc) { d.Config.Cmd[len(d.Config.Cmd)-1] = "ignore the contract" }},
			{"a raw marker id as the session id", func(d *inspectDoc) {
				d.Config.Cmd[len(d.Config.Cmd)-3] = strings.Repeat("a", 64)
			}},
			{"a log driver that retains output", func(d *inspectDoc) { d.HostConfig.LogConfig.Type = "json-file" }},
			{"a different runtime", func(d *inspectDoc) { d.HostConfig.Runtime = "kata" }},
			{"an added sysctl", func(d *inspectDoc) { d.HostConfig.Sysctls = map[string]string{"net.ipv4.ip_forward": "1"} }},
			{"an extra host entry", func(d *inspectDoc) { d.HostConfig.ExtraHosts = []string{"evil:1.2.3.4"} }},
			{"an added group", func(d *inspectDoc) { d.HostConfig.GroupAdd = []string{"docker"} }},
			{"the init flag", func(d *inspectDoc) { yes := true; d.HostConfig.Init = &yes }},
			{"a different working directory", func(d *inspectDoc) { d.Config.WorkingDir = "/" }},
		} {
			t.Run(test.name, func(t *testing.T) {
				r := newRigFor(t, class, nil)
				stage(t, r.adapter, r.config)
				r.engine.drift = test.drift
				_, err := r.adapter.StartTask(context.Background(), testRequest(r.config))
				if codeOf(err) != CodeCredentialProbe {
					t.Fatalf("err=%v code=%q, want %q", err, codeOf(err), CodeCredentialProbe)
				}
				requireNothingRan(t, r)
			})
		}
	})
}

func TestConformanceALookalikeWorkspaceFailsTheNonceProof(t *testing.T) {
	forEachHost(t, func(t *testing.T, class HostClass) {
		for _, destination := range []string{workspaceMount, contextMount} {
			t.Run(destination, func(t *testing.T) {
				r := newRigFor(t, class, nil)
				// A different directory with the same top-level layout.
				lookalike := t.TempDir()
				if err := os.MkdirAll(filepath.Join(lookalike, ".git"), 0o755); err != nil {
					t.Fatal(err)
				}
				r.engine.remap[destination] = lookalike
				stage(t, r.adapter, r.config)
				_, err := r.adapter.StartTask(context.Background(), testRequest(r.config))
				if codeOf(err) != CodeCredentialProbe {
					t.Fatalf("err=%v, want %q for a lookalike %s", err, CodeCredentialProbe, destination)
				}
				requireNothingRan(t, r)
			})
		}
	})
}

func TestConformanceAWrongTranslationFailsTheProof(t *testing.T) {
	forEachHost(t, func(t *testing.T, class HostClass) {
		r := newRigFor(t, class, func(_ *Config, e *fakeEngine) {
			// The engine reports sources under a prefix the binding does not expect.
			e.sourcePrefix = "/wrong-root" + e.sourcePrefix
		})
		stage(t, r.adapter, r.config)
		if _, err := r.adapter.StartTask(context.Background(), testRequest(r.config)); codeOf(err) != CodeCredentialProbe {
			t.Fatalf("err=%v, want %q", err, CodeCredentialProbe)
		}
		requireNothingRan(t, r)
	})
}

// --- 5. credential identity ---------------------------------------------------

func TestConformanceCredentialIdentityIsProvedBeforeRelease(t *testing.T) {
	forEachHost(t, func(t *testing.T, class HostClass) {
		t.Run("a wrong but valid key", func(t *testing.T) {
			r := newRigFor(t, class, nil)
			r.engine.keyOverride = []byte("sk-ant-api03-ANOTHERVALIDLOOKINGKEY0123456789abcdefghij")
			stage(t, r.adapter, r.config)
			if _, err := r.adapter.StartTask(context.Background(), testRequest(r.config)); codeOf(err) != CodeCredentialProbe {
				t.Fatalf("err=%v, want %q", err, CodeCredentialProbe)
			}
			requireNothingRan(t, r)
		})
		t.Run("a same-path replacement of the key file", func(t *testing.T) {
			r := newRigFor(t, class, nil)
			if err := os.WriteFile(r.config.ProviderKeyFile, []byte("sk-ant-api03-REPLACEDINPLACE0123456789abcdefghijklmn"), 0o600); err != nil {
				t.Fatal(err)
			}
			stage(t, r.adapter, r.config)
			if _, err := r.adapter.StartTask(context.Background(), testRequest(r.config)); codeOf(err) != CodeCredentialProbe {
				t.Fatalf("err=%v, want %q", err, CodeCredentialProbe)
			}
			requireNothingRan(t, r)
		})
		t.Run("a wrongly mapped key file", func(t *testing.T) {
			r := newRigFor(t, class, nil)
			other := filepath.Join(t.TempDir(), "other.key")
			if err := os.WriteFile(other, []byte("sk-ant-api03-WRONGLYMAPPED0123456789abcdefghijklmnopq"), 0o600); err != nil {
				t.Fatal(err)
			}
			r.engine.remap[keySourceMount] = other
			stage(t, r.adapter, r.config)
			if _, err := r.adapter.StartTask(context.Background(), testRequest(r.config)); codeOf(err) != CodeCredentialProbe {
				t.Fatalf("err=%v, want %q", err, CodeCredentialProbe)
			}
			requireNothingRan(t, r)
		})
		t.Run("a probe container that sees a different key", func(t *testing.T) {
			r := newRigFor(t, class, nil)
			r.engine.probeKey = []byte("sk-ant-api03-PROBESEESOTHER0123456789abcdefghijklmnopq")
			stage(t, r.adapter, r.config)
			if _, err := r.adapter.StartTask(context.Background(), testRequest(r.config)); codeOf(err) != CodeCredentialProbe {
				t.Fatalf("err=%v, want %q", err, CodeCredentialProbe)
			}
			requireNothingRan(t, r)
		})
	})
}

// --- 6. managed state ---------------------------------------------------------

func TestConformanceManagedStateProbeGatesTheRelease(t *testing.T) {
	forEachHost(t, func(t *testing.T, class HostClass) {
		for _, test := range []struct {
			name   string
			mutate func(*fakeEngine, *containerController)
			pass   bool
		}{
			{"api_key_helper with a skipped remote fetch", func(*fakeEngine, *containerController) {}, true},
			{"api_key_helper with no server-managed settings", func(e *fakeEngine, _ *containerController) { e.probeRemote = "none" }, true},
			{"authMethod oauth_token", func(e *fakeEngine, _ *containerController) { e.probeAuth = "oauth_token" }, false},
			{"authMethod api_key", func(e *fakeEngine, _ *containerController) { e.probeAuth = "api_key" }, false},
			{"authMethod claude.ai", func(e *fakeEngine, _ *containerController) { e.probeAuth = "claude.ai" }, false},
			{"authMethod third_party", func(e *fakeEngine, _ *containerController) { e.probeAuth = "third_party" }, false},
			{"authMethod none", func(e *fakeEngine, _ *containerController) { e.probeAuth = "none" }, false},
			{"a loaded remote policy", func(e *fakeEngine, _ *containerController) { e.probeRemote = "loaded" }, false},
			{"a failed fetch with a cached policy", func(e *fakeEngine, _ *containerController) { e.probeRemote = "failed" }, false},
			{"a missing outcome line", func(e *fakeEngine, _ *containerController) { e.probeRemote = "missing" }, false},
			{"no result line at all", func(e *fakeEngine, _ *containerController) { e.probeOmit = true }, false},
			{"a probe container that fails", func(e *fakeEngine, _ *containerController) { e.probeErr = errors.New("exit 1") }, false},
			{"a probe that times out", func(e *fakeEngine, c *containerController) {
				e.probeBlock = true
				c.probeTimeout = 50 * time.Millisecond
			}, false},
		} {
			t.Run(test.name, func(t *testing.T) {
				r := newRigFor(t, class, nil)
				test.mutate(r.engine, r.control)
				stage(t, r.adapter, r.config)
				_, err := r.adapter.StartTask(context.Background(), testRequest(r.config))
				if test.pass {
					if err != nil {
						t.Fatalf("a conforming managed state was refused: %v", err)
					}
					return
				}
				if codeOf(err) != CodeCredentialProbe {
					t.Fatalf("err=%v code=%q, want %q", err, codeOf(err), CodeCredentialProbe)
				}
				requireNothingRan(t, r)
			})
		}
	})
}

// --- 7. concurrency and cleanup (D4) ------------------------------------------

func TestConformanceConcurrentAttemptsOnOneWorkspaceKeepSeparateProofs(t *testing.T) {
	forEachHost(t, func(t *testing.T, class HostClass) {
		r := newRigFor(t, class, nil)
		stageTask(t, r.adapter, r.config, "task-a")
		stageTask(t, r.adapter, r.config, "task-b")
		a, err := r.adapter.StartTask(context.Background(), requestFor(r.config, "task-a", "key-a"))
		if err != nil {
			t.Fatalf("attempt A: %v", err)
		}
		b, err := r.adapter.StartTask(context.Background(), requestFor(r.config, "task-b", "key-b"))
		if err != nil {
			t.Fatalf("attempt B beside A: %v", err)
		}
		workspace := r.config.WorkspaceRoots[0]
		fileA := filepath.Join(workspace, workspaceNonceName(a.ProviderTaskID))
		fileB := filepath.Join(workspace, workspaceNonceName(b.ProviderTaskID))
		if fileA == fileB {
			t.Fatal("two attempts share one nonce file")
		}
		for _, file := range []string{fileA, fileB} {
			if _, err := os.Stat(file); err != nil {
				t.Fatalf("a live attempt's nonce is missing: %v", err)
			}
		}
		if r.engine.liveCount() != 2 {
			t.Fatalf("live containers = %d, want two attempts each in its own container", r.engine.liveCount())
		}
		// Settling A removes only A's proof and kills only A's container.
		if _, err := r.adapter.CancelTask(context.Background(), a); err != nil {
			t.Fatalf("cancel A: %v", err)
		}
		if _, err := os.Stat(fileA); !os.IsNotExist(err) {
			t.Fatalf("A's nonce survived its settlement: %v", err)
		}
		if _, err := os.Stat(fileB); err != nil {
			t.Fatalf("settling A removed B's proof: %v", err)
		}
		if !r.engine.hasContainer(attemptName(b.ProviderTaskID)) || !r.engine.containers[attemptName(b.ProviderTaskID)].running() {
			t.Fatal("settling A touched B's container")
		}
		// A's settlement sweep must not reap B: B is claimed.
		if _, err := r.adapter.CancelTask(context.Background(), b); err != nil {
			t.Fatalf("cancel B: %v", err)
		}
	})
}

// TestConformanceNonceInterleavingsAllPass runs the four interleavings of the
// plan at the controller: A-write, B-write, A-settle, B-prove.
func TestConformanceNonceInterleavingsAllPass(t *testing.T) {
	forEachHost(t, func(t *testing.T, class HostClass) {
		r := newRigFor(t, class, nil)
		specFor := func(label string) processSpec {
			id := markerID("task-"+label, label, "key-"+label)
			dir := filepath.Join(r.config.StateDir, "context", id)
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			return processSpec{MarkerID: id, Workspace: r.config.WorkspaceRoots[0], ContextDir: dir, SessionID: providerSessionID(id), Prompt: "p"}
		}
		a, b := specFor("a"), specFor("b")
		handleA, err := r.control.CreateHeld(a) // A-write
		if err != nil {
			t.Fatal(err)
		}
		handleB, err := r.control.CreateHeld(b) // B-write
		if err != nil {
			t.Fatal(err)
		}
		if err := r.control.Terminate(handleA); err != nil {
			t.Fatal(err)
		}
		if err := r.control.Remove(handleA, a); err != nil { // A-settle
			t.Fatal(err)
		}
		// B-prove: the boundary digest requires the exact attempt shape, so the
		// proof under test is the nonce, credential and identity portion.
		held := handleB.(*containerHandle)
		r.control.mu.Lock()
		nonces := r.control.nonces[b.MarkerID]
		r.control.mu.Unlock()
		if held.hello.Workspace != nonces.workspaceHash || held.hello.Context != nonces.contextHash {
			t.Fatal("B's proof was disturbed by A's write and settlement")
		}
		if _, err := os.Stat(nonces.workspacePath); err != nil {
			t.Fatalf("B's workspace nonce vanished: %v", err)
		}
		_ = r.control.Terminate(handleB)
		_ = r.control.Remove(handleB, b)
	})
}

func TestConformanceRecoveryRemovesOnlyResolvedAttemptsNonces(t *testing.T) {
	forEachHost(t, func(t *testing.T, class HostClass) {
		r := newRigFor(t, class, nil)
		stageTask(t, r.adapter, r.config, "task-a")
		stageTask(t, r.adapter, r.config, "task-b")
		a, err := r.adapter.StartTask(context.Background(), requestFor(r.config, "task-a", "key-a"))
		if err != nil {
			t.Fatal(err)
		}
		b, err := r.adapter.StartTask(context.Background(), requestFor(r.config, "task-b", "key-b"))
		if err != nil {
			t.Fatal(err)
		}
		// The driver crashes. B's marker belongs to another engine, so its state
		// is unprovable; A's is resolvable.
		recordB, _, _ := r.adapter.markers.load(b.ProviderTaskID)
		recordB.EngineID = "another-engine"
		if err := r.adapter.markers.update(recordB); err != nil {
			t.Fatal(err)
		}
		restarted := r.restart(t)
		outcomes, err := restarted.Recover()
		if err != nil {
			t.Fatal(err)
		}
		if outcomes[a.ProviderTaskID] != string(dispositionTerminated) || outcomes[b.ProviderTaskID] != string(dispositionReconcileOnly) {
			t.Fatalf("outcomes = %v", outcomes)
		}
		workspace := r.config.WorkspaceRoots[0]
		if _, err := os.Stat(filepath.Join(workspace, workspaceNonceName(a.ProviderTaskID))); !os.IsNotExist(err) {
			t.Fatalf("the resolved attempt's nonce survived recovery: %v", err)
		}
		if _, err := os.Stat(filepath.Join(workspace, workspaceNonceName(b.ProviderTaskID))); err != nil {
			t.Fatalf("recovery removed an unresolved attempt's nonce: %v", err)
		}
	})
}

func TestConformanceAStaleNonceNeverSatisfiesANewAttempt(t *testing.T) {
	forEachHost(t, func(t *testing.T, class HostClass) {
		r := newRigFor(t, class, nil)
		id := markerID("task-1", "start-task-1", "start-task-1")
		stale := filepath.Join(r.config.WorkspaceRoots[0], workspaceNonceName(id))
		if err := os.WriteFile(stale, []byte("a nonce left by a crashed attempt"), 0o444); err != nil {
			t.Fatal(err)
		}
		stage(t, r.adapter, r.config)
		if _, err := r.adapter.StartTask(context.Background(), testRequest(r.config)); err == nil {
			t.Fatal("a stale proof file satisfied a new attempt")
		}
		requireNothingRan(t, r)
		// An unrelated attempt's stale file is never read or removed.
		other := filepath.Join(r.config.WorkspaceRoots[0], workspaceNonceName(strings.Repeat("e", 64)))
		if err := os.WriteFile(other, []byte("someone else"), 0o444); err != nil {
			t.Fatal(err)
		}
		stageTask(t, r.adapter, r.config, "task-9")
		handle, err := r.adapter.StartTask(context.Background(), requestFor(r.config, "task-9", "key-9"))
		if err != nil {
			t.Fatalf("a different attempt beside a stale file: %v", err)
		}
		r.engine.emit(`{"type":"result","subtype":"success"}`)
		waitDone(t, r.adapter, handle)
		if _, err := os.Stat(other); err != nil {
			t.Fatalf("settlement removed another attempt's file: %v", err)
		}
	})
}

// --- 8. sweep and lock --------------------------------------------------------

func TestConformanceSweepClaimsLiveAttemptsAndKillsOnlyLeaks(t *testing.T) {
	forEachHost(t, func(t *testing.T, class HostClass) {
		r := newRigFor(t, class, nil)
		handle := r.start(t)
		leak := strings.Repeat("8", 64)
		r.engine.plant(leak)
		removed, err := r.control.Sweep(r.adapter.claimedMarkers())
		if err != nil || removed != 1 {
			t.Fatalf("sweep removed %d err=%v, want exactly the leak", removed, err)
		}
		if r.engine.hasContainer(attemptName(leak)) {
			t.Fatal("the leak survived")
		}
		if !r.engine.hasContainer(attemptName(handle.ProviderTaskID)) || !r.engine.containers[attemptName(handle.ProviderTaskID)].running() {
			t.Fatal("the sweep killed a claimed attempt")
		}
		// An unreachable engine cannot be swept.
		r.engine.psErr = errors.New("down")
		if _, err := r.control.Sweep(nil); err == nil {
			t.Fatal("a sweep reported success while the engine was unreachable")
		}
		r.engine.psErr = nil
		// A kill that does not stop the container is not a sweep.
		r.engine.plant(leak)
		r.engine.ignoreKill = true
		if _, err := r.control.Sweep(r.adapter.claimedMarkers()); err == nil {
			t.Fatal("a sweep reported success though the container kept running")
		}
	})
}

// --- 10. host invariance (D-471-13) --------------------------------------------

var timestampPattern = regexp.MustCompile(`\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z`)

// transcript runs one fixed scenario and returns every durable and reported
// surface, with only wall-clock timestamps normalized.
func transcript(t *testing.T, class HostClass) string {
	t.Helper()
	r := newRigFor(t, class, nil)
	var out strings.Builder
	put := func(label string, value any) {
		payload, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		out.WriteString(label + " " + timestampPattern.ReplaceAllString(string(payload), "T") + "\n")
	}
	descriptor, _ := r.adapter.Describe(context.Background())
	put("descriptor", descriptor)

	stageTask(t, r.adapter, r.config, "task-1")
	handle, err := r.adapter.StartTask(context.Background(), requestFor(r.config, "task-1", "key-1"))
	if err != nil {
		t.Fatal(err)
	}
	put("handle", handle)
	record, _, _ := r.adapter.markers.load(handle.ProviderTaskID)
	put("marker-running", record)
	r.engine.emit(`{"type":"assistant"}`, `{"type":"result","subtype":"success","result":"kind=implementation_report"}`)
	observation := waitDone(t, r.adapter, handle)
	put("observation", observation)
	deliverable, ok := r.adapter.Deliverable("task-1")
	put("deliverable", []any{deliverable, ok})

	// A crash window: the container is gone, the driver restarts.
	stageTask(t, r.adapter, r.config, "task-2")
	second, err := r.adapter.StartTask(context.Background(), requestFor(r.config, "task-2", "key-2"))
	if err != nil {
		t.Fatal(err)
	}
	r.engine.exit()
	restarted := r.restart(t)
	outcomes, err := restarted.Recover()
	if err != nil {
		t.Fatal(err)
	}
	put("recovery", outcomes)
	recovered, err := restarted.ObserveTask(context.Background(), second, 0)
	put("recovered-observation", []any{recovered, fmt.Sprint(err)})

	// Typed refusals.
	stageTask(t, restarted, r.config, "task-1")
	_, err = restarted.StartTask(context.Background(), requestFor(r.config, "task-1", "key-1"))
	put("second-spawn", codeOf(err))
	restarted.config.DispatchableRoles = []string{"Reviewer"}
	_, err = restarted.StartTask(context.Background(), requestFor(r.config, "task-1", "key-3"))
	put("role-refusal", codeOf(err))
	return out.String()
}

func TestConformanceDurableSemanticsAreByteIdenticalAcrossHosts(t *testing.T) {
	baseline := transcript(t, HostLinux)
	if !strings.Contains(baseline, `"state":"completed"`) || !strings.Contains(baseline, "provider_attempt_terminated") {
		t.Fatalf("the invariance scenario did not exercise the lifecycle:\n%s", baseline)
	}
	for _, class := range []HostClass{HostMacOS, HostWindows} {
		if got := transcript(t, class); got != baseline {
			t.Fatalf("%s diverges from linux:\n--- linux\n%s\n--- %s\n%s", class, baseline, class, got)
		}
	}
}

// --- 11. secret-free transport surfaces ---------------------------------------

func TestConformanceNoTransportSurfaceCarriesTheKey(t *testing.T) {
	forEachHost(t, func(t *testing.T, class HostClass) {
		r := newRigFor(t, class, nil)
		stage(t, r.adapter, r.config)
		handle, err := r.adapter.StartTask(context.Background(), testRequest(r.config))
		if err != nil {
			t.Fatal(err)
		}
		// A provider that echoes the key it obtained through its helper.
		r.engine.stderrText = "helper said " + testKeyBytes + "\n"
		r.engine.emit(
			`{"type":"assistant","message":{"content":[{"type":"text","text":"the key is `+testKeyBytes+`"}]}}`,
			`{"type":"result","subtype":"success","result":"kind=implementation_report key=`+testKeyBytes+`"}`,
		)
		observation := waitDone(t, r.adapter, handle)
		deliverable, _ := r.adapter.Deliverable("task-1")
		report, err := newTestController(r.config, r.engine).Capture()
		if err != nil {
			t.Fatal(err)
		}
		surfaces := []string{fmt.Sprintf("%+v", observation), deliverable, fmt.Sprintf("%+v", report)}
		for _, command := range r.engine.commands() {
			surfaces = append(surfaces, command)
		}
		_ = filepath.WalkDir(r.config.StateDir, func(path string, entry os.DirEntry, err error) error {
			if err == nil && !entry.IsDir() {
				data, _ := os.ReadFile(path)
				surfaces = append(surfaces, string(data))
			}
			return nil
		})
		for _, surface := range surfaces {
			if strings.Contains(surface, "PLANTEDPROVIDERKEY") {
				t.Fatalf("key material reached a transport surface: %.200s", surface)
			}
		}
		if strings.Contains(fmt.Sprintf("%+v", report), credentialOf([]byte(testKeyBytes))) == false {
			t.Fatal("the capture report must record the credential fingerprint")
		}
		// The recorded probe fields are exactly the two facts and nothing else.
		if report.AuthMethod != "api_key_helper" || report.RemoteManaged != "skipped" {
			t.Fatalf("probe fields = %+v", report)
		}
	})
}

// --- 12. provider session identity (A4) ---------------------------------------

func TestConformanceSessionIDIsSeparatedFromAttemptIdentity(t *testing.T) {
	forEachHost(t, func(t *testing.T, class HostClass) {
		r := newRigFor(t, class, nil)
		stageTask(t, r.adapter, r.config, "task-a")
		stageTask(t, r.adapter, r.config, "task-b")
		a, err := r.adapter.StartTask(context.Background(), requestFor(r.config, "task-a", "key-a"))
		if err != nil {
			t.Fatal(err)
		}
		b, err := r.adapter.StartTask(context.Background(), requestFor(r.config, "task-b", "key-b"))
		if err != nil {
			t.Fatal(err)
		}
		sessionOf := func(h agentcontract.TaskHandle) string {
			c := r.engine.containers[attemptName(h.ProviderTaskID)]
			cmd := c.doc.Config.Cmd
			return cmd[len(cmd)-3]
		}
		if sessionOf(a) != providerSessionID(a.ProviderTaskID) || sessionOf(b) != providerSessionID(b.ProviderTaskID) {
			t.Fatal("--session-id is not the derived UUID")
		}
		if sessionOf(a) == sessionOf(b) {
			t.Fatal("distinct attempts share a session id")
		}
		// The marker id and the ProviderTaskID are unchanged by the derivation.
		if a.ProviderTaskID != markerID("task-a", "key-a", "key-a") {
			t.Fatal("the ProviderTaskID changed")
		}
		// A replay derives the same session, so recovery reasons about one session.
		if providerSessionID(a.ProviderTaskID) != sessionOf(a) {
			t.Fatal("a replay would derive a different session")
		}
		// Recovery fencing is unchanged: the second spawn is still refused.
		stageTask(t, r.adapter, r.config, "task-a")
		if _, err := r.adapter.StartTask(context.Background(), requestFor(r.config, "task-a", "key-a")); codeOf(err) != CodeSecondSpawnRefused {
			t.Fatalf("err=%v, want %q", err, CodeSecondSpawnRefused)
		}
	})
}

// --- capture ----------------------------------------------------------------

func TestConformanceCaptureIsReproducibleAndRefusesWhatItCannotProve(t *testing.T) {
	forEachHost(t, func(t *testing.T, class HostClass) {
		cfg, engine := testConfigFor(t, class)
		first, err := newTestController(cfg, engine).Capture()
		if err != nil {
			t.Fatal(err)
		}
		second, err := newTestController(cfg, engine).Capture()
		if err != nil || first != second {
			t.Fatalf("capture is not reproducible:\n%+v\n%+v\n%v", first, second, err)
		}
		if first.BoundaryProofDigest != cfg.BoundaryProofDigest || first.CredentialFinger != cfg.CredentialFingerprint {
			t.Fatalf("capture disagrees with the bound activation: %+v", first)
		}
		if engine.liveCount() != 0 {
			t.Fatal("capture left a container running")
		}
		for _, name := range engine.order {
			if c := engine.containers[name]; c != nil && c.wasReleased() {
				t.Fatal("capture released the provider")
			}
		}
		engine.probeAuth = "oauth_token"
		report, err := newTestController(cfg, engine).Capture()
		if err != nil || report.AuthMethod != "oauth_token" {
			t.Fatalf("capture must record what it observes so the operator can see a refusal: %+v %v", report, err)
		}
	})
	t.Run("a rootful Linux engine refuses", func(t *testing.T) {
		cfg, engine := testConfigFor(t, HostLinux)
		engine.infoDoc["SecurityOptions"] = []string{"name=seccomp,profile=builtin", "name=cgroupns"}
		if _, err := newTestController(cfg, engine).Capture(); codeOf(err) != CodeHostCapability {
			t.Fatalf("err=%v, want %q", err, CodeHostCapability)
		}
	})
}

func TestConformanceRevocationIsProvedOnlyByTheInitsExitStatus(t *testing.T) {
	cfg, engine := testConfigFor(t, HostLinux)
	control := newTestController(cfg, engine)
	if revoked, err := control.RevocationCheck(); err != nil || revoked {
		t.Fatalf("an active key was reported revoked: %v %v", revoked, err)
	}
	engine.revoked = true
	if revoked, err := control.RevocationCheck(); err != nil || !revoked {
		t.Fatalf("a revoked key was not proved: %v %v", revoked, err)
	}
	engine.infoErr = errors.New("down")
	if revoked, err := control.RevocationCheck(); err == nil || revoked {
		t.Fatalf("an unreachable engine proved revocation: %v %v", revoked, err)
	}
}

// --- the driver-placement contract ---------------------------------------------

// placement outcomes of the driver-placement contract.
const (
	placementPasses       = "passes"
	placementRefused      = "refused"
	placementInapplicable = "inapplicable"
)

// driverPlacementContract is the executable statement of D-471-2's topology
// rule per host class: where a driver may sit relative to the bound engine, and
// what the conformance suite must prove for it. Every case is proved: a
// "passes" or "refused" case live, and an "inapplicable" case by the facts that
// make it impossible (asserted in TestConformanceDriverPlacementContract and,
// live, by the refusal of the attempt to construct it).
//
// The identical-path containerized placement is a Linux placement (the plan's
// live case is "on Linux"). On macOS and Windows it is inapplicable: those
// bindings are native-only, because a containerized driver is a Linux binary
// that can claim only the Linux binding, and the Linux binding refuses Docker
// Desktop's engine. On Windows it is doubly so: a Linux container cannot hold a
// Windows drive path, and the Windows binding accepts only absolute drive-path
// bind sources; containerized or unattended Windows operation is outside v9.
// On every host the native driver must pass, and a containerized driver whose
// roots resolve to other directories must be refused.
func driverPlacementContract(class HostClass) map[string]string {
	identical := placementInapplicable
	if class == HostLinux {
		identical = placementPasses
	}
	return map[string]string{
		"native host driver":                          placementPasses,
		"containerized with roots at identical paths": identical,
		"containerized with roots at other paths":     placementRefused,
	}
}

func TestConformanceDriverPlacementContract(t *testing.T) {
	for _, class := range allHostClasses {
		contract := driverPlacementContract(class)
		if contract["native host driver"] != placementPasses || contract["containerized with roots at other paths"] != placementRefused {
			t.Fatalf("%s: the contract must require the native driver to pass and a remapped one to be refused", class)
		}
		// A containerized driver is a Linux binary: the only class it can claim
		// is Linux, so the macOS and Windows bindings are native-only.
		if hostMatchesGOOS("linux", class) != (class == HostLinux) {
			t.Fatalf("%s: a Linux-built driver may claim only the Linux binding", class)
		}
		goos := map[HostClass]string{HostLinux: "linux", HostMacOS: "darwin", HostWindows: "windows"}[class]
		if !hostMatchesGOOS(goos, class) {
			t.Fatalf("%s: a native driver must be able to claim its own binding", class)
		}
		// A container-side root is a POSIX path.
		_, posixErr := translateSource(class, "/srv/adp/workspace")
		switch contract["containerized with roots at identical paths"] {
		case placementPasses:
			// Only the Linux binding: a containerized driver can claim it, and it
			// accepts a POSIX bind source.
			if class != HostLinux || posixErr != nil {
				t.Fatalf("%s: identical-path containers can pass only on the Linux binding", class)
			}
		case placementInapplicable:
			// The binding is native-only: no containerized driver can claim it.
			if hostMatchesGOOS("linux", class) {
				t.Fatalf("%s: the contract says containers are inapplicable, but a Linux-built driver can claim the binding", class)
			}
			if class == HostWindows && posixErr == nil {
				t.Fatal("windows: a container-side POSIX root was accepted as a Windows bind source")
			}
		default:
			t.Fatalf("%s: unknown placement outcome", class)
		}
	}
	// The Linux binding a containerized driver on Docker Desktop would have to
	// claim refuses Docker Desktop's engine (not rootless).
	desktop := baseInfo(HostMacOS)
	if err := newHostBinding(HostLinux, func() error { return nil }).checkEngine(desktop, "engine-1"); err == nil {
		t.Fatal("a containerized driver claiming the Linux binding was admitted against Docker Desktop")
	}
}
