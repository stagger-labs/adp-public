//go:build linux

// Command adp-provider-init is the protected PID-1 init of the provider
// container (ADR-017, D-471-6).
//
// It is a small standard-library program built from repository source inside
// the pinned image. In its default mode it holds the container: it proves the
// mounted key and both mount-identity nonces, reports them in one handshake line
// and waits for a single release byte. Only then does it start the pinned
// provider, with stdin set to /dev/null; if its own stdin closes first it exits
// without starting anything, and after release the same closure kills the
// provider. Its other modes (key-helper, fingerprint, probe, revocation-check)
// are short-lived tools of the same image, so the credential logic exists once.
//
// The key never enters the provider's environment, argv or any record. It is
// read once from the read-only host mount, its fingerprint is computed, and the
// exact verified bytes are copied to a tmpfs that only the managed apiKeyHelper
// (this program's key-helper mode) reads.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const protocol = "adp-provider-init/v1"

// Paths are variables only so the tests can point them at a temporary tree. The
// production values are the container layout the transport pins.
var (
	keySourcePath   = "/run/adp/key-src"
	keyStagePath    = "/run/adp/key/key"
	contextNonce    = "/context/.adp-attempt-nonce"
	workspaceDir    = "/workspace"
	providerPath    = "/adp/claude"
	revocationURL   = "https://api.anthropic.com"
	authTimeout     = 30 * time.Second
	doctorTimeout   = 60 * time.Second
	revocationLimit = 20 * time.Second
)

// providerStdout and providerStderr are the provider's own streams: the
// container's stdout and stderr, never the init's handshake writer.
var providerStdout, providerStderr = os.Stdout, os.Stderr

const (
	maxKeyBytes = 64 * 1024
	releaseByte = 'R'
)

var (
	attemptPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	methodPattern  = regexp.MustCompile(`^[a-z_.]{1,32}$`)
)

// excludedEnvironment reports whether a variable could select a credential,
// redirect the endpoint or open a higher-precedence managed source (E7). The
// transport applies the identical rule to the container it creates.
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

func checkEnvironment(env []string) error {
	for _, entry := range env {
		name, _, _ := strings.Cut(entry, "=")
		if excludedEnvironment(name) {
			return fmt.Errorf("the environment carries %s", name)
		}
	}
	return nil
}

// fingerprint is the domain-separated, deterministic identity of the exact key
// bytes: sha256("adp.provider-credential/v1\x00" || key).
func fingerprint(key []byte) string {
	sum := sha256.Sum256(append([]byte("adp.provider-credential/v1\x00"), key...))
	return hex.EncodeToString(sum[:])
}

func hashHex(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

func readKey() ([]byte, error) {
	file, err := os.Open(keySourcePath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	key, err := io.ReadAll(io.LimitReader(file, maxKeyBytes+1))
	if err != nil || len(key) == 0 || len(key) > maxKeyBytes {
		return nil, fmt.Errorf("the key file is empty, oversized or unreadable")
	}
	return key, nil
}

// stageKey copies the exact verified bytes to the tmpfs copy the helper serves.
func stageKey(key []byte) error {
	file, err := os.OpenFile(keyStagePath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o400)
	if err != nil {
		return err
	}
	if _, err := file.Write(key); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

// handshakeLine is the one line the held init presents before release.
func handshakeLine(attempt string, contextNonceBytes, workspaceNonceBytes, key []byte) string {
	return fmt.Sprintf("%s held attempt=%s context=%s workspace=%s credential=%s\n",
		protocol, attempt, hashHex(contextNonceBytes), hashHex(workspaceNonceBytes), fingerprint(key))
}

func main() {
	os.Exit(run(os.Args[1:], os.Environ(), os.Stdin, os.Stdout, os.Stderr))
}

// run dispatches the mode. A first argument that is a flag means init mode, as
// the container's command is the provider's own flag set.
func run(args, env []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return runInit(args, env, stdin, stdout, stderr)
	}
	switch args[0] {
	case "key-helper":
		return runKeyHelper(stdout)
	case "fingerprint":
		return runFingerprint(stdout, stderr)
	case "probe":
		return runProbe(env, stdout, stderr)
	case "revocation-check":
		base := revocationURL
		if len(args) > 1 {
			base = args[1]
		}
		return runRevocationCheck(base, stderr)
	}
	fmt.Fprintln(stderr, "adp-provider-init: unknown mode")
	return 2
}

// --- init mode -------------------------------------------------------------

func setNonDumpable() {
	// PR_SET_DUMPABLE = 4. A failure is not fatal: the capability set is already
	// empty, and the container's seccomp profile blocks ptrace of PID 1.
	_, _, _ = syscall.RawSyscall(syscall.SYS_PRCTL, 4, 0, 0)
}

func runInit(providerArgs, env []string, stdin io.Reader, stdout, stderr io.Writer) int {
	setNonDumpable()
	if err := checkEnvironment(env); err != nil {
		fmt.Fprintln(stderr, "adp-provider-init: "+err.Error())
		return 2
	}
	attempt := ""
	for _, entry := range env {
		if value, ok := strings.CutPrefix(entry, "ADP_ATTEMPT_ID="); ok {
			attempt = value
		}
	}
	if !attemptPattern.MatchString(attempt) {
		fmt.Fprintln(stderr, "adp-provider-init: the attempt id is missing or malformed")
		return 2
	}
	key, err := readKey()
	if err != nil {
		fmt.Fprintln(stderr, "adp-provider-init: "+err.Error())
		return 2
	}
	if err := stageKey(key); err != nil {
		fmt.Fprintln(stderr, "adp-provider-init: the verified key copy cannot be staged")
		return 2
	}
	contextBytes, err := os.ReadFile(contextNonce)
	if err != nil {
		fmt.Fprintln(stderr, "adp-provider-init: the context nonce is unreadable")
		return 2
	}
	workspaceBytes, err := os.ReadFile(workspaceDir + "/.adp-attempt-" + attempt + ".nonce")
	if err != nil {
		fmt.Fprintln(stderr, "adp-provider-init: the workspace nonce is unreadable")
		return 2
	}
	if _, err := io.WriteString(stdout, handshakeLine(attempt, contextBytes, workspaceBytes, key)); err != nil {
		return 2
	}

	// Held: nothing runs until the release byte. A closed stdin means the driver
	// is gone, so the provider never starts.
	one := make([]byte, 1)
	if n, err := io.ReadFull(stdin, one); err != nil || n != 1 || one[0] != releaseByte {
		return 0
	}

	devNull, err := os.Open(os.DevNull)
	if err != nil {
		return 127
	}
	defer func() { _ = devNull.Close() }()
	process, err := os.StartProcess(providerPath, append([]string{providerPath}, providerArgs...), &os.ProcAttr{
		Env:   env,
		Files: []*os.File{devNull, providerStdout, providerStderr},
		Sys:   &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL},
	})
	if err != nil {
		fmt.Fprintln(stderr, "adp-provider-init: the provider cannot be started")
		return 127
	}

	// The stdin lifeline stays open for the life of the provider: its closure
	// is the driver's death, and it ends the provider.
	go func() {
		_, _ = io.Copy(io.Discard, stdin)
		_ = process.Kill()
	}()
	return reap(process.Pid)
}

// reap waits for the provider while reaping every orphan reparented to PID 1,
// and returns the provider's status.
func reap(provider int) int {
	for {
		var status syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &status, 0, nil)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return 1
		}
		if pid != provider {
			continue
		}
		if status.Exited() {
			return status.ExitStatus()
		}
		if status.Signaled() {
			return 128 + int(status.Signal())
		}
		return 1
	}
}

// --- tool modes ------------------------------------------------------------

// runKeyHelper is the managed apiKeyHelper. Its stdout is a pipe owned by the
// invoking CLI: it writes exactly the verified key bytes from the in-container
// tmpfs copy, nothing else, and nothing to stderr. It never reads the
// host-mounted source.
func runKeyHelper(stdout io.Writer) int {
	key, err := os.ReadFile(keyStagePath)
	if err != nil || len(key) == 0 {
		return 1
	}
	if _, err := stdout.Write(key); err != nil {
		return 1
	}
	return 0
}

func runFingerprint(stdout, stderr io.Writer) int {
	key, err := readKey()
	if err != nil {
		fmt.Fprintln(stderr, "adp-provider-init: "+err.Error())
		return 2
	}
	fmt.Fprintf(stdout, "%s fingerprint=%s\n", protocol, fingerprint(key))
	return 0
}

// parseAuthMethod reads only the authMethod field of `auth status` output.
// Everything else the CLI prints is discarded unread (CR18).
func parseAuthMethod(output []byte) string {
	var status struct {
		AuthMethod string `json:"authMethod"`
	}
	if err := json.Unmarshal(output, &status); err != nil || !methodPattern.MatchString(status.AuthMethod) {
		return "invalid"
	}
	return status.AuthMethod
}

const remoteLabel = "Managed settings (remote):"

// parseRemoteOutcome reads only the `Managed settings (remote)` line of
// `doctor` output. The pinned CLI prints "not fetched" when no usable
// credential triggers the fetch, which is the outcome an apiKeyHelper
// credential must produce. A line this parser does not recognize is "missing",
// which the driver refuses.
func parseRemoteOutcome(output []byte) string {
	for _, line := range strings.Split(string(output), "\n") {
		text, ok := strings.CutPrefix(strings.TrimSpace(line), remoteLabel)
		if !ok {
			continue
		}
		text = strings.ToLower(strings.TrimSpace(text))
		switch {
		case strings.HasPrefix(text, "not fetched"):
			return "skipped"
		case strings.Contains(text, "fail") || strings.Contains(text, "error") || strings.Contains(text, "cached"):
			return "failed"
		case text == "none" || strings.HasPrefix(text, "none ") || strings.Contains(text, "no managed settings") ||
			strings.Contains(text, "no server-managed settings"):
			return "none"
		case strings.Contains(text, "loaded") || strings.Contains(text, "applied") || strings.Contains(text, "fetched"):
			return "loaded"
		}
		return "missing"
	}
	return "missing"
}

// runBounded runs the pinned CLI with a timeout and returns its bounded stdout
// ONLY when it exited zero. A command that failed, was killed or timed out
// returns nothing, so whatever it printed before dying can never be parsed into
// an accepting outcome.
func runBounded(timeout time.Duration, env []string, args ...string) ([]byte, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, providerPath, args...)
	cmd.Env = env
	var out bytes.Buffer
	cmd.Stdout = &limitedWriter{w: &out, left: 256 * 1024}
	cmd.Stderr = io.Discard
	cmd.Stdin = nil
	if err := cmd.Run(); err != nil {
		return nil, false
	}
	return out.Bytes(), true
}

type limitedWriter struct {
	w    io.Writer
	left int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.left <= 0 {
		return len(p), nil
	}
	n := len(p)
	if n > l.left {
		p = p[:l.left]
	}
	l.left -= len(p)
	_, err := l.w.Write(p)
	return n, err
}

// runProbe is the managed-state and credential-selection probe (D-471-18). It
// verifies the key fingerprint, stages the verified copy, runs the pinned CLI's
// `auth status` and `doctor`, each bounded, and prints one result line holding
// only the fingerprint, the authMethod and the remote outcome.
func runProbe(env []string, stdout, stderr io.Writer) int {
	if err := checkEnvironment(env); err != nil {
		fmt.Fprintln(stderr, "adp-provider-init: "+err.Error())
		return 2
	}
	key, err := readKey()
	if err != nil {
		fmt.Fprintln(stderr, "adp-provider-init: "+err.Error())
		return 2
	}
	if err := stageKey(key); err != nil {
		fmt.Fprintln(stderr, "adp-provider-init: the verified key copy cannot be staged")
		return 2
	}
	method, remote := "invalid", "missing"
	if output, ok := runBounded(authTimeout, env, "auth", "status"); ok {
		method = parseAuthMethod(output)
	}
	if output, ok := runBounded(doctorTimeout, env, "doctor"); ok {
		remote = parseRemoteOutcome(output)
	}
	fmt.Fprintf(stdout, "%s probe credential=%s auth_method=%s remote=%s\n", protocol, fingerprint(key), method, remote)
	return 0
}

// revocationProved reports whether a response proves revocation: only a 401
// whose error type is authentication_error. A 403 is an active key that merely
// lacks permission, so it proves nothing.
func revocationProved(status int, body []byte) bool {
	if status != http.StatusUnauthorized {
		return false
	}
	var parsed struct {
		Error struct {
			Type string `json:"type"`
		} `json:"error"`
	}
	return json.Unmarshal(body, &parsed) == nil && parsed.Error.Type == "authentication_error"
}

// runRevocationCheck sends one authenticated GET /v1/models, an endpoint any
// valid key authenticates to, and exits zero only when revocation is proved.
func runRevocationCheck(base string, stderr io.Writer) int {
	key, err := readKey()
	if err != nil {
		fmt.Fprintln(stderr, "adp-provider-init: "+err.Error())
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), revocationLimit)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base, "/")+"/v1/models", nil)
	if err != nil {
		return 2
	}
	request.Header.Set("x-api-key", strings.TrimSpace(string(key)))
	request.Header.Set("anthropic-version", "2023-06-01")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		fmt.Fprintln(stderr, "adp-provider-init: revocation is not proved: the request failed")
		return 1
	}
	defer func() { _ = response.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(response.Body, 64*1024))
	if !revocationProved(response.StatusCode, body) {
		fmt.Fprintf(stderr, "adp-provider-init: revocation is not proved (status %d)\n", response.StatusCode)
		return 1
	}
	return 0
}
