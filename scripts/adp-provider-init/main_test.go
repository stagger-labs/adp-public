//go:build linux

package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	testAttempt = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testKey     = "sk-ant-api03-PLANTEDPROVIDERKEY0123456789abcdefghijkl"
)

type tree struct {
	root string
}

// newTree points the init's paths at a temporary container layout and installs
// a provider script that records what it was given.
func newTree(t *testing.T, providerScript string) tree {
	t.Helper()
	root := t.TempDir()
	for _, dir := range []string{"key", "context", "workspace", "bin"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path, body string, mode os.FileMode) {
		if err := os.WriteFile(filepath.Join(root, path), []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}
	write("key-src", testKey, 0o600)
	write("context/.adp-attempt-nonce", "context-nonce-bytes", 0o444)
	write("workspace/.adp-attempt-"+testAttempt+".nonce", "workspace-nonce-bytes", 0o444)
	write("bin/claude", providerScript, 0o755)

	oldKeySrc, oldStage, oldCtx, oldWs, oldProv := keySourcePath, keyStagePath, contextNonce, workspaceDir, providerPath
	oldOut, oldErr := providerStdout, providerStderr
	keySourcePath = filepath.Join(root, "key-src")
	keyStagePath = filepath.Join(root, "key", "key")
	contextNonce = filepath.Join(root, "context", ".adp-attempt-nonce")
	workspaceDir = filepath.Join(root, "workspace")
	providerPath = filepath.Join(root, "bin", "claude")
	t.Cleanup(func() {
		keySourcePath, keyStagePath, contextNonce, workspaceDir, providerPath = oldKeySrc, oldStage, oldCtx, oldWs, oldProv
		providerStdout, providerStderr = oldOut, oldErr
	})
	return tree{root: root}
}

func (tr tree) cleanEnv(extra ...string) []string {
	return append([]string{"HOME=" + tr.root, "PATH=/usr/bin:/bin", "ADP_ATTEMPT_ID=" + testAttempt}, extra...)
}

func TestFingerprintIsDomainSeparatedAndDeterministic(t *testing.T) {
	if fingerprint([]byte("k")) != fingerprint([]byte("k")) {
		t.Fatal("not deterministic")
	}
	if fingerprint([]byte("k")) == fingerprint([]byte("k2")) {
		t.Fatal("distinct keys share a fingerprint")
	}
	if fingerprint([]byte("k")) == hashHex([]byte("k")) {
		t.Fatal("the fingerprint is the bare hash: it is not domain separated")
	}
	if got := fingerprint([]byte("k")); len(got) != 64 {
		t.Fatalf("fingerprint = %q", got)
	}
}

func TestEveryExcludedVariableRefusesInitAndProbe(t *testing.T) {
	for _, name := range []string{
		"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "ANTHROPIC_PROFILE",
		"CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY",
		"CLAUDE_CONFIG_DIR", "XDG_CONFIG_HOME", "AWS_ACCESS_KEY_ID", "AZURE_CLIENT_ID", "GOOGLE_APPLICATION_CREDENTIALS",
		"ANTHROPIC_FEDERATION_RULE_ID",
	} {
		tr := newTree(t, "#!/bin/sh\nexit 0\n")
		var out, errOut bytes.Buffer
		if code := run(nil, tr.cleanEnv(name+"=x"), strings.NewReader(""), &out, &errOut); code != 2 {
			t.Fatalf("%s: init exit %d, want a refusal", name, code)
		}
		if out.Len() != 0 {
			t.Fatalf("%s: init printed a handshake despite the refusal", name)
		}
		out.Reset()
		if code := run([]string{"probe"}, tr.cleanEnv(name+"=x"), nil, &out, &errOut); code != 2 || out.Len() != 0 {
			t.Fatalf("%s: probe exit %d out %q", name, code, out.String())
		}
	}
	if excludedEnvironment("ADP_ATTEMPT_ID") || excludedEnvironment("HOME") || excludedEnvironment("DISABLE_AUTOUPDATER") {
		t.Fatal("an allowlisted variable is excluded")
	}
}

func TestHeldInitPresentsTheHandshakeAndStartsNothingOnEOF(t *testing.T) {
	marker := "started"
	tr := newTree(t, "#!/bin/sh\ntouch "+filepath.Join(os.TempDir(), "adp-init-test-"+marker)+"\n")
	_ = os.Remove(filepath.Join(os.TempDir(), "adp-init-test-"+marker))
	var out, errOut bytes.Buffer
	code := run([]string{"--print"}, tr.cleanEnv(), strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	want := "adp-provider-init/v1 held attempt=" + testAttempt +
		" context=" + hashHex([]byte("context-nonce-bytes")) +
		" workspace=" + hashHex([]byte("workspace-nonce-bytes")) +
		" credential=" + fingerprint([]byte(testKey)) + "\n"
	if out.String() != want {
		t.Fatalf("handshake = %q\nwant       %q", out.String(), want)
	}
	if _, err := os.Stat(filepath.Join(os.TempDir(), "adp-init-test-"+marker)); err == nil {
		t.Fatal("the provider started although stdin closed before the release")
	}
	if strings.Contains(out.String(), testKey) || strings.Contains(errOut.String(), testKey) {
		t.Fatal("the key reached the handshake or stderr")
	}
	// The verified copy is staged byte for byte with mode 0400.
	staged, err := os.ReadFile(keyStagePath)
	if err != nil || string(staged) != testKey {
		t.Fatalf("staged key = %q err=%v", staged, err)
	}
	info, _ := os.Stat(keyStagePath)
	if info.Mode().Perm() != 0o400 {
		t.Fatalf("staged key mode = %v", info.Mode().Perm())
	}
}

func TestAWrongByteOrNonceFileRefusesTheRelease(t *testing.T) {
	tr := newTree(t, "#!/bin/sh\nexit 0\n")
	var out, errOut bytes.Buffer
	if code := run([]string{"--print"}, tr.cleanEnv(), strings.NewReader("X"), &out, &errOut); code != 0 {
		t.Fatalf("exit %d", code)
	}
	// Missing nonce files, a malformed attempt id and a missing key all refuse.
	for name, mutate := range map[string]func(){
		"missing context nonce":   func() { _ = os.Remove(contextNonce) },
		"missing workspace nonce": func() { _ = os.Remove(filepath.Join(workspaceDir, ".adp-attempt-"+testAttempt+".nonce")) },
		"missing key":             func() { _ = os.Remove(keySourcePath) },
		"empty key":               func() { _ = os.WriteFile(keySourcePath, nil, 0o600) },
	} {
		tr := newTree(t, "#!/bin/sh\nexit 0\n")
		_ = tr
		mutate()
		out.Reset()
		if code := run([]string{"--print"}, tr.cleanEnv(), strings.NewReader("R"), &out, &errOut); code != 2 || out.Len() != 0 {
			t.Fatalf("%s: exit %d out %q", name, code, out.String())
		}
	}
	tr = newTree(t, "#!/bin/sh\nexit 0\n")
	out.Reset()
	env := append([]string{"HOME=/h"}, "ADP_ATTEMPT_ID=not-hex")
	if code := run([]string{"--print"}, env, strings.NewReader("R"), &out, &errOut); code != 2 {
		t.Fatalf("malformed attempt id exit %d", code)
	}
}

func TestReleaseStartsOnlyTheProviderWithoutAnyCredentialInItsEnvironment(t *testing.T) {
	dump := filepath.Join(t.TempDir(), "provider.out")
	tr := newTree(t, "#!/bin/sh\n{ echo \"args=$*\"; env | sort; echo \"stdin=$(cat)\"; } > "+dump+"\nexit 7\n")
	var out, errOut bytes.Buffer
	reader, writer := io.Pipe()
	go func() { _, _ = writer.Write([]byte{releaseByte}) }()
	code := run([]string{"--print", "--session-id", "sid"}, tr.cleanEnv(), reader, &out, &errOut)
	if code != 7 {
		t.Fatalf("exit %d, want the provider's status 7 (%s)", code, errOut.String())
	}
	body, err := os.ReadFile(dump)
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	if !strings.Contains(text, "args=--print --session-id sid") {
		t.Fatalf("provider args = %q", text)
	}
	if strings.Contains(text, testKey) || strings.Contains(text, fingerprint([]byte(testKey))) {
		t.Fatal("key material reached the provider's environment")
	}
	for _, line := range strings.Split(text, "\n") {
		name, _, _ := strings.Cut(line, "=")
		if excludedEnvironment(name) {
			t.Fatalf("the provider environment carries %s", name)
		}
	}
	if !strings.Contains(text, "stdin=\n") && !strings.HasSuffix(text, "stdin=") {
		t.Fatalf("the provider's stdin was not /dev/null: %q", text)
	}
	_ = writer.Close()
}

func TestStdinEOFAfterReleaseEndsTheProvider(t *testing.T) {
	tr := newTree(t, "#!/bin/sh\nexec sleep 30\n")
	reader, writer := io.Pipe()
	done := make(chan int, 1)
	go func() {
		var out, errOut bytes.Buffer
		done <- run([]string{"--print"}, tr.cleanEnv(), reader, &out, &errOut)
	}()
	_, _ = writer.Write([]byte{releaseByte})
	time.Sleep(300 * time.Millisecond)
	_ = writer.Close()
	select {
	case code := <-done:
		if code != 128+int(syscall.SIGKILL) {
			t.Fatalf("exit %d, want the provider killed", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the provider outlived its lifeline")
	}
}

func TestKeyHelperWritesExactlyTheVerifiedBytesAndNothingElse(t *testing.T) {
	tr := newTree(t, "#!/bin/sh\nexit 0\n")
	var out, errOut bytes.Buffer
	// Stage through the probe path, then replace the host source: the helper
	// must keep serving the verified copy and must never read the source.
	if err := stageKey([]byte(testKey)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keySourcePath, []byte("sk-ant-api03-REPLACEDAFTERVERIFICATION000000000"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"key-helper"}, tr.cleanEnv(), nil, &out, &errOut); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if out.String() != testKey {
		t.Fatalf("helper wrote %q, want the verified bytes exactly", out.String())
	}
	if errOut.Len() != 0 {
		t.Fatalf("helper wrote to stderr: %q", errOut.String())
	}
	_ = os.Remove(keyStagePath)
	out.Reset()
	if code := run([]string{"key-helper"}, tr.cleanEnv(), nil, &out, &errOut); code == 0 || out.Len() != 0 || errOut.Len() != 0 {
		t.Fatalf("helper with no staged copy: exit %d out %q err %q", code, out.String(), errOut.String())
	}
}

func TestFingerprintModePrintsOnlyTheFingerprint(t *testing.T) {
	tr := newTree(t, "#!/bin/sh\nexit 0\n")
	var out, errOut bytes.Buffer
	if code := run([]string{"fingerprint"}, tr.cleanEnv(), nil, &out, &errOut); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if out.String() != "adp-provider-init/v1 fingerprint="+fingerprint([]byte(testKey))+"\n" {
		t.Fatalf("output = %q", out.String())
	}
}

func TestParsersRecordOnlyTheTwoFactsAndRefuseWhatTheyDoNotKnow(t *testing.T) {
	for in, want := range map[string]string{
		`{"loggedIn":true,"authMethod":"api_key_helper","apiKeySource":"apiKeyHelper"}`: "api_key_helper",
		`{"authMethod":"oauth_token"}`:                               "oauth_token",
		`{"authMethod":"none"}`:                                      "none",
		`{"authMethod":"has space"}`:                                 "invalid",
		`{"authMethod":""}`:                                          "invalid",
		`not json at all sk-ant-api03-LEAKYDIAGNOSTIC00000000000000`: "invalid",
		``: "invalid",
	} {
		if got := parseAuthMethod([]byte(in)); got != want {
			t.Fatalf("parseAuthMethod(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{
		"Managed settings (remote): not fetched — no usable credentials for the settings fetch": "skipped",
		"x\nManaged settings (remote): none\ny":                                                 "none",
		"Managed settings (remote): no managed settings for this organization":                  "none",
		"Managed settings (remote): loaded (3 settings)":                                        "loaded",
		"Managed settings (remote): fetched and applied":                                        "loaded",
		"Managed settings (remote): fetch failed, using cached policy":                          "failed",
		"Managed settings (remote): ???":                                                        "missing",
		"No such line anywhere":                                                                 "missing",
		"":                                                                                      "missing",
	} {
		if got := parseRemoteOutcome([]byte(in)); got != want {
			t.Fatalf("parseRemoteOutcome(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestProbePrintsOneLineWithOnlyThreeFacts(t *testing.T) {
	script := "#!/bin/sh\ncase \"$1\" in\nauth) echo '{\"authMethod\":\"api_key_helper\",\"secret\":\"" + testKey + "\"}';;\n" +
		"doctor) echo 'Claude Code doctor'; echo '" + testKey + "'; echo 'Managed settings (remote): not fetched — no usable credentials for the settings fetch';;\nesac\n"
	tr := newTree(t, script)
	var out, errOut bytes.Buffer
	if code := run([]string{"probe"}, tr.cleanEnv(), nil, &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	want := "adp-provider-init/v1 probe credential=" + fingerprint([]byte(testKey)) + " auth_method=api_key_helper remote=skipped\n"
	if out.String() != want {
		t.Fatalf("probe output = %q, want %q", out.String(), want)
	}
	if strings.Contains(out.String()+errOut.String(), "PLANTEDPROVIDERKEY") {
		t.Fatal("diagnostics the CLI printed reached the probe's output")
	}
}

// TestAFailedCommandsOutputIsNeverTrusted is the regression for the probe
// accepting what a failing command printed before it died: an exit status other
// than zero yields the refusing outcomes whatever the output said.
func TestAFailedCommandsOutputIsNeverTrusted(t *testing.T) {
	good := "echo '{\"authMethod\":\"api_key_helper\"}'"
	doctor := "echo 'Managed settings (remote): not fetched — no usable credentials for the settings fetch'"
	for name, script := range map[string]string{
		"auth status prints success then fails": "#!/bin/sh\ncase \"$1\" in auth) " + good + "; exit 3;; doctor) " + doctor + ";; esac\n",
		"doctor prints skipped then fails":      "#!/bin/sh\ncase \"$1\" in auth) " + good + ";; doctor) " + doctor + "; exit 1;; esac\n",
		"both print success then fail":          "#!/bin/sh\ncase \"$1\" in auth) " + good + "; exit 1;; doctor) " + doctor + "; exit 1;; esac\n",
		"killed by a signal after printing":     "#!/bin/sh\ncase \"$1\" in auth) " + good + "; kill -KILL $$;; doctor) " + doctor + ";; esac\n",
	} {
		tr := newTree(t, script)
		var out, errOut bytes.Buffer
		if code := run([]string{"probe"}, tr.cleanEnv(), nil, &out, &errOut); code != 0 {
			t.Fatalf("%s: exit %d", name, code)
		}
		line := out.String()
		if strings.Contains(line, "auth_method=api_key_helper remote=skipped") {
			t.Fatalf("%s: a failed command produced the accepting outcome: %q", name, line)
		}
		if strings.Contains(name, "auth status") && !strings.Contains(line, "auth_method=invalid") {
			t.Fatalf("%s: %q", name, line)
		}
		if strings.Contains(name, "doctor") && !strings.Contains(line, "remote=missing") {
			t.Fatalf("%s: %q", name, line)
		}
	}
	// And the same commands succeeding still pass.
	tr := newTree(t, "#!/bin/sh\ncase \"$1\" in auth) "+good+";; doctor) "+doctor+";; esac\n")
	var out, errOut bytes.Buffer
	_ = run([]string{"probe"}, tr.cleanEnv(), nil, &out, &errOut)
	if !strings.Contains(out.String(), "auth_method=api_key_helper remote=skipped") {
		t.Fatalf("a clean probe was refused: %q", out.String())
	}
}

func TestProbeTimeoutYieldsRefusingOutcomes(t *testing.T) {
	tr := newTree(t, "#!/bin/sh\nexec sleep 30\n")
	authTimeout, doctorTimeout = 200*time.Millisecond, 200*time.Millisecond
	defer func() { authTimeout, doctorTimeout = 30*time.Second, 60*time.Second }()
	var out, errOut bytes.Buffer
	if code := run([]string{"probe"}, tr.cleanEnv(), nil, &out, &errOut); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(out.String(), "auth_method=invalid remote=missing") {
		t.Fatalf("a timed-out probe reported %q", out.String())
	}
}

func TestRevocationIsProvedOnlyBy401AuthenticationError(t *testing.T) {
	tr := newTree(t, "#!/bin/sh\nexit 0\n")
	for _, test := range []struct {
		name   string
		status int
		body   string
		want   int
	}{
		{"revoked key", 401, `{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}`, 0},
		{"active, permission-restricted key", 403, `{"type":"error","error":{"type":"permission_error"}}`, 1},
		{"active key", 200, `{"data":[]}`, 1},
		{"401 with another error type", 401, `{"type":"error","error":{"type":"invalid_request_error"}}`, 1},
		{"401 with an unparseable body", 401, `<html>`, 1},
		{"rate limited", 429, `{"type":"error","error":{"type":"rate_limit_error"}}`, 1},
		{"server error", 500, `{}`, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			var seenKey, seenPath string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				seenKey, seenPath = r.Header.Get("x-api-key"), r.URL.Path
				w.WriteHeader(test.status)
				_, _ = io.WriteString(w, test.body)
			}))
			defer server.Close()
			var errOut bytes.Buffer
			if code := run([]string{"revocation-check", server.URL}, tr.cleanEnv(), nil, io.Discard, &errOut); code != test.want {
				t.Fatalf("exit %d, want %d (%s)", code, test.want, errOut.String())
			}
			if seenPath != "/v1/models" || seenKey != testKey {
				t.Fatalf("request path=%q key-sent=%v", seenPath, seenKey == testKey)
			}
			if strings.Contains(errOut.String(), testKey) {
				t.Fatal("the key reached stderr")
			}
		})
	}
	// A network failure and a timeout leave deactivation incomplete.
	if code := run([]string{"revocation-check", "http://127.0.0.1:1"}, tr.cleanEnv(), nil, io.Discard, io.Discard); code == 0 {
		t.Fatal("a network failure proved revocation")
	}
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { time.Sleep(2 * time.Second) }))
	defer slow.Close()
	revocationLimit = 100 * time.Millisecond
	defer func() { revocationLimit = 20 * time.Second }()
	if code := run([]string{"revocation-check", slow.URL}, tr.cleanEnv(), nil, io.Discard, io.Discard); code == 0 {
		t.Fatal("a timeout proved revocation")
	}
}

func TestUnknownModeIsRefused(t *testing.T) {
	var errOut bytes.Buffer
	if code := run([]string{"shell"}, nil, nil, io.Discard, &errOut); code != 2 {
		t.Fatalf("exit %d", code)
	}
}

// TestTheOnlyExecTargetIsTheProvider scans the source: the init starts exactly
// one program in init mode, the provider path, and the tool modes run only the
// same pinned provider.
func TestTheOnlyExecTargetIsTheProvider(t *testing.T) {
	source, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	if strings.Count(text, "os.StartProcess(") != 1 || strings.Count(text, "exec.CommandContext(") != 1 {
		t.Fatal("the init starts more programs than the provider")
	}
	for _, forbidden := range []string{`"/bin/sh"`, `"sh"`, `"bash"`, "syscall.Exec(", "exec.Command("} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("the init references %s", forbidden)
		}
	}
	if !strings.Contains(text, "os.StartProcess(providerPath") || !strings.Contains(text, "exec.CommandContext(ctx, providerPath") {
		t.Fatal("an exec target is not the provider path")
	}
}
