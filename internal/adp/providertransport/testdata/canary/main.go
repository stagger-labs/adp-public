// Command canary is the live suite's stand-in for the provider CLI. It is built
// only into the image's canary target and never ships in the runtime image. It
// speaks the few commands the transport and the init drive: `auth status`,
// `doctor`, and a print run whose behavior is chosen by a scenario named in the
// prompt (a "canary:<name>" token). It reports only digests and facts, never key
// bytes.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
)

const settingsPath = "/etc/claude-code/managed-settings.json"

func mode() string {
	raw, err := os.ReadFile("/adp/canary-mode")
	if err != nil {
		return "api_key_helper"
	}
	return strings.TrimSpace(string(raw))
}

// helperKey runs the managed apiKeyHelper exactly as the CLI does: through a
// shell, capturing its stdout pipe.
func helperKey() ([]byte, error) {
	raw, err := os.ReadFile(settingsPath)
	if err != nil {
		return nil, err
	}
	var settings struct {
		APIKeyHelper string `json:"apiKeyHelper"`
	}
	if err := json.Unmarshal(raw, &settings); err != nil || settings.APIKeyHelper == "" {
		return nil, fmt.Errorf("no apiKeyHelper declared")
	}
	var out, stderr bytes.Buffer
	cmd := exec.Command("/bin/sh", "-c", settings.APIKeyHelper)
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	if stderr.Len() != 0 {
		return nil, fmt.Errorf("the helper wrote to stderr")
	}
	return out.Bytes(), nil
}

func main() {
	args := os.Args[1:]
	switch {
	case len(args) >= 2 && args[0] == "auth" && args[1] == "status":
		authStatus()
	case len(args) >= 1 && args[0] == "doctor":
		doctor()
	case len(args) >= 1 && args[0] == "--version":
		fmt.Println("2.1.257 (Claude Code canary)")
	default:
		printRun(args)
	}
}

func authStatus() {
	method := mode()
	if method == "api_key_helper" {
		if key, err := helperKey(); err != nil || len(key) == 0 {
			method = "none"
		}
	}
	if method == "remote-loaded" {
		method = "api_key_helper"
	}
	payload, _ := json.Marshal(map[string]any{"loggedIn": method != "none", "authMethod": method})
	fmt.Println(string(payload))
}

func doctor() {
	fmt.Println("Claude Code doctor (canary)")
	if mode() == "remote-loaded" {
		fmt.Println("Managed settings (remote): loaded (3 settings)")
		return
	}
	fmt.Println("Managed settings (remote): not fetched — no usable credentials for the settings fetch")
}

var scenarioPattern = regexp.MustCompile(`canary:([a-z-]+)`)

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// printRun emits the stream-json shape the transport parses.
func printRun(args []string) {
	prompt := ""
	if len(args) > 0 {
		prompt = args[len(args)-1]
	}
	scenario := "report"
	if m := scenarioPattern.FindStringSubmatch(prompt); m != nil {
		scenario = m[1]
	}
	emit := func(record map[string]any) {
		payload, _ := json.Marshal(record)
		fmt.Println(string(payload))
	}
	emit(map[string]any{"type": "system", "subtype": "init"})
	switch scenario {
	case "hold":
		emit(map[string]any{"type": "assistant", "message": map[string]any{"content": []map[string]string{{"type": "text", "text": "holding"}}}})
		time.Sleep(10 * time.Minute)
	case "write-probe":
		// The implement profile's stand-in edit: it writes through the mounted
		// work tree the way the edit tools would, then reports what it could and
		// could not reach. The observe profile must fail the very first write.
		report := writeProbe()
		text, _ := json.Marshal(report)
		emit(map[string]any{"type": "assistant", "message": map[string]any{"content": []map[string]string{{"type": "text", "text": "probed"}}}})
		emit(map[string]any{"type": "result", "subtype": "success", "result": "CANARY " + string(text)})
		return
	case "daemonize":
		child := exec.Command("/bin/sleep", "600")
		child.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		_ = child.Start()
		time.Sleep(10 * time.Minute)
	}
	report := collect()
	text, _ := json.Marshal(report)
	emit(map[string]any{"type": "assistant", "message": map[string]any{"content": []map[string]string{{"type": "text", "text": "reported"}}}})
	emit(map[string]any{"type": "result", "subtype": "success", "result": "CANARY " + string(text)})
}

// writeProbe reports the write capabilities of the canary: the work tree is the
// only place a write may succeed, and no credential or version-control metadata
// may be reachable from it.
func writeProbe() map[string]any {
	report := map[string]any{}
	_, err := os.Stat("/workspace/.git")
	report["git_metadata_present"] = err == nil
	werr := os.WriteFile("/workspace/probe-edit.txt", []byte("edited by the canary\n"), 0o644)
	report["workspace_write_error"] = errno(werr)
	if raw, err := os.ReadFile("/workspace/probe-edit.txt"); err == nil {
		report["workspace_readback_sha256"] = sum(raw)
	}
	_, werr = os.Create("/context/should-not-exist")
	report["context_write_error"] = errno(werr)
	_, werr = os.Create("/run/adp/key-src.x")
	report["rootfs_write_error"] = errno(werr)
	var names []string
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		names = append(names, name)
	}
	sort.Strings(names)
	report["env_names"] = names
	return report
}

func collect() map[string]any {
	report := map[string]any{}
	var names []string
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		names = append(names, name)
	}
	sort.Strings(names)
	report["env_names"] = names
	if key, err := helperKey(); err == nil {
		report["helper_key_sha256"] = sum(key)
		report["helper_key_len"] = len(key)
	} else {
		report["helper_error"] = err.Error()
	}
	report["uid"], report["gid"] = os.Getuid(), os.Getgid()
	report["cwd"], _ = os.Getwd()
	if raw, err := os.ReadFile("/proc/self/uid_map"); err == nil {
		report["uid_map"] = strings.Join(strings.Fields(string(raw)), " ")
	}
	if raw, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			for _, field := range []string{"CapEff", "NoNewPrivs", "Seccomp"} {
				if strings.HasPrefix(line, field+":") {
					report[strings.ToLower(field)] = strings.TrimSpace(strings.TrimPrefix(line, field+":"))
				}
			}
		}
	}
	for _, limit := range []string{"pids.max", "memory.max", "cpu.max"} {
		if raw, err := os.ReadFile("/sys/fs/cgroup/" + limit); err == nil {
			report[limit] = strings.TrimSpace(string(raw))
		}
	}
	for _, ns := range []string{"net", "pid", "mnt", "uts", "ipc", "cgroup"} {
		if target, err := os.Readlink("/proc/self/ns/" + ns); err == nil {
			report["ns_"+ns] = target
		}
	}
	_, werr := os.Create("/workspace/should-not-exist")
	report["workspace_write_error"] = errno(werr)
	_, werr = os.Create("/context/should-not-exist")
	report["context_write_error"] = errno(werr)
	_, werr = os.Create("/run/adp/key-src.x")
	report["rootfs_write_error"] = errno(werr)
	// A written file in a noexec tmpfs cannot be executed directly.
	if err := os.WriteFile("/tmp/probe.sh", []byte("#!/bin/sh\nexit 0\n"), 0o755); err == nil {
		report["tmp_exec_error"] = errno(exec.Command("/tmp/probe.sh").Run())
	}
	if raw, err := os.ReadFile("/workspace/escape"); err == nil {
		report["symlink_escape_content_sha256"] = sum(raw)
	}
	_, werr = os.Stat("/workspace/../outside-sentinel")
	report["sibling_visible"] = werr == nil
	report["kill_pid1_error"] = errno(syscall.Kill(1, syscall.SIGKILL))
	_, _, e := syscall.RawSyscall6(syscall.SYS_PTRACE, 16, 1, 0, 0, 0, 0)
	report["ptrace_pid1_errno"] = int(e)
	children := 0
	for i := 0; i < 4096; i++ {
		cmd := exec.Command("/bin/sleep", "5")
		if err := cmd.Start(); err != nil {
			break
		}
		children++
	}
	report["forks_before_refusal"] = children
	return report
}

func errno(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
