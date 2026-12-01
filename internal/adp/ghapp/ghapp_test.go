package ghapp

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeGitHub records every request and answers the few the driver makes.
type fakeGitHub struct {
	t        *testing.T
	key      *rsa.PublicKey
	mu       sync.Mutex
	requests []string
	minted   int
	revoked  int
	scope    map[string]any
	pullBody map[string]any
}

func (f *fakeGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.Method+" "+r.URL.RequestURI())
	auth := r.Header.Get("Authorization")
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/app/installations/222222/access_tokens":
		f.verifyJWT(strings.TrimPrefix(auth, "Bearer "))
		_ = json.NewDecoder(r.Body).Decode(&f.scope)
		f.minted++
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"token":"ghs_test","expires_at":"`+time.Now().Add(time.Hour).UTC().Format(time.RFC3339)+`"}`)
	case auth != "token ghs_test":
		w.WriteHeader(http.StatusUnauthorized)
	case r.Method == http.MethodDelete && r.URL.Path == "/installation/token":
		f.revoked++
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost && r.URL.Path == "/repos/stagger-labs/adp/pulls":
		_ = json.NewDecoder(r.Body).Decode(&f.pullBody)
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"number":12,"html_url":"https://github.com/stagger-labs/adp/pull/12","draft":false,"head":{"ref":"`+f.pullBody["head"].(string)+`","sha":"`+strings.Repeat("a", 40)+`"}}`)
	case r.Method == http.MethodGet && r.URL.Path == "/repos/stagger-labs/adp/pulls":
		_, _ = io.WriteString(w, `[]`)
	case r.Method == http.MethodGet && r.URL.Path == "/repos/stagger-labs/adp/issues":
		_, _ = io.WriteString(w, `[{"number":3,"title":"t","state":"open"},{"number":4,"title":"pr","state":"open","pull_request":{}}]`)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/repos/stagger-labs/adp/issues/"):
		_, _ = io.WriteString(w, `{"number":3,"title":"t","body":"b","state":"open"}`)
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/comments"):
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{}`)
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/actions/jobs/42/logs"):
		_, _ = io.WriteString(w, strings.Repeat("noise\n", 4000)+"--- FAIL: TestX\n")
	case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/check-runs"):
		_, _ = io.WriteString(w, `{"check_runs":[{"name":"go","status":"completed","conclusion":"success"}]}`)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeGitHub) verifyJWT(token string) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		f.t.Errorf("jwt has %d parts", len(parts))
		return
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	signature, _ := base64.RawURLEncoding.DecodeString(parts[2])
	if err := rsa.VerifyPKCS1v15(f.key, crypto.SHA256, digest[:], signature); err != nil {
		f.t.Errorf("jwt signature: %v", err)
	}
	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var claims struct {
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
		Iss string `json:"iss"`
	}
	_ = json.Unmarshal(payload, &claims)
	if claims.Iss != "111111" || claims.Exp-claims.Iat > 600 || claims.Iat > time.Now().Unix() {
		f.t.Errorf("jwt claims = %+v", claims)
	}
}

func newClient(t *testing.T) (*Client, *fakeGitHub) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	client, err := New(Config{AppID: 111111, InstallationID: 222222, PrivateKeyPEM: pemBytes})
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeGitHub{t: t, key: &key.PublicKey}
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)
	client.base = server.URL
	return client, fake
}

func TestTheTokenIsScopedCachedAndRevoked(t *testing.T) {
	client, fake := newClient(t)
	ctx := context.Background()
	if _, err := client.GetIssue(ctx, 3); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CheckRuns(ctx, strings.Repeat("b", 40)); err != nil {
		t.Fatal(err)
	}
	if fake.minted != 1 {
		t.Fatalf("minted %d tokens, want 1", fake.minted)
	}
	repos, _ := fake.scope["repositories"].([]any)
	perms, _ := fake.scope["permissions"].(map[string]any)
	if len(repos) != 1 || repos[0] != "adp" || perms["contents"] != "read" || perms["administration"] != nil {
		t.Fatalf("token scope = %v", fake.scope)
	}
	if err := client.Close(ctx); err != nil || fake.revoked != 1 {
		t.Fatalf("close: %v, revoked %d", err, fake.revoked)
	}
	if err := client.Close(ctx); err != nil || fake.revoked != 1 {
		t.Fatal("a second close revoked again")
	}
}

func TestOpenPullRequestIsNonDraftFromAnIssueBranch(t *testing.T) {
	client, fake := newClient(t)
	ctx := context.Background()
	pull, err := client.OpenPullRequest(ctx, 7, "feature/7-change", "title (#7)", "body")
	if err != nil || pull.Number != 12 {
		t.Fatalf("pull = %+v, err = %v", pull, err)
	}
	if fake.pullBody["base"] != "main" || fake.pullBody["draft"] != false || fake.pullBody["head"] != "feature/7-change" {
		t.Fatalf("request = %v", fake.pullBody)
	}
	for _, branch := range []string{"main", "feature/8-other", "claude/x", "feature/7-UP"} {
		if _, err := client.OpenPullRequest(ctx, 7, branch, "t", "b"); err == nil {
			t.Fatalf("opened from %q", branch)
		}
	}
	if _, found, err := client.FindOpenPullRequest(ctx, 7, "feature/7-change"); err != nil || found {
		t.Fatalf("find: found=%v err=%v", found, err)
	}
}

func TestOpenIssuesDropsPullRequests(t *testing.T) {
	client, _ := newClient(t)
	issues, err := client.OpenIssues(context.Background(), "adp-ready")
	if err != nil || len(issues) != 1 || issues[0].Number != 3 {
		t.Fatalf("issues = %+v, err = %v", issues, err)
	}
	if _, err := client.OpenIssues(context.Background(), "x&state=closed"); err == nil {
		t.Fatal("a label smuggled query parameters")
	}
}

func TestTheAllowlistRefusesMergesReviewsAndEdits(t *testing.T) {
	for _, request := range [][2]string{
		{http.MethodPut, "/repos/stagger-labs/adp/pulls/1/merge"},
		{http.MethodPost, "/repos/stagger-labs/adp/pulls/1/reviews"},
		{http.MethodPatch, "/repos/stagger-labs/adp/pulls/1"},
		{http.MethodPatch, "/repos/stagger-labs/adp/issues/1"},
		{http.MethodPost, "/repos/stagger-labs/adp/issues/1/labels"},
		{http.MethodDelete, "/repos/stagger-labs/adp/git/refs/heads/main"},
		{http.MethodPost, "/repos/example/other/pulls"},
		{http.MethodGet, "/repos/example/other/issues/1"},
		{http.MethodPost, "/repos/stagger-labs/adp/pulls/1/merge"},
	} {
		if permitted(request[0], request[1]) {
			t.Fatalf("permitted %s %s", request[0], request[1])
		}
	}
	client, fake := newClient(t)
	err := client.send(context.Background(), http.MethodPut, "/repos/stagger-labs/adp/pulls/1/merge", "token x", nil, 200, nil)
	if !errors.Is(err, ErrNotPermitted) || len(fake.requests) != 0 {
		t.Fatalf("err = %v, requests = %v", err, fake.requests)
	}
}

func TestJobLogTailKeepsTheEnd(t *testing.T) {
	client, _ := newClient(t)
	tail, err := client.JobLogTail(context.Background(), 42)
	if err != nil {
		t.Fatal(err)
	}
	if len(tail) > maxLogTail || !strings.HasSuffix(tail, "--- FAIL: TestX\n") {
		t.Fatalf("tail is %d bytes, ends %q", len(tail), tail[len(tail)-20:])
	}
}

func TestRequiredChecks(t *testing.T) {
	run := func(name, status, conclusion string) CheckRun {
		return CheckRun{Name: name, Status: status, Conclusion: conclusion}
	}
	cases := []struct {
		runs []CheckRun
		want Verdict
	}{
		{nil, Pending},
		{[]CheckRun{run("go", "completed", "success")}, Pending},
		{[]CheckRun{run("go", "completed", "success"), run("secrets", "in_progress", "")}, Pending},
		{[]CheckRun{run("go", "completed", "success"), run("secrets", "completed", "success"), run("other", "completed", "failure")}, Green},
		{[]CheckRun{run("go", "completed", "failure"), run("secrets", "in_progress", "")}, Red},
		// The newest run of a name comes first and supersedes an older one.
		{[]CheckRun{run("go", "completed", "success"), run("go", "completed", "failure"), run("secrets", "completed", "success")}, Green},
	}
	for i, c := range cases {
		if got, _ := Required(c.runs, "go", "secrets"); got != c.want {
			t.Fatalf("case %d: %s, want %s", i, got, c.want)
		}
	}
}

func TestNewRefusesBadKeysAndIDs(t *testing.T) {
	if _, err := New(Config{AppID: 1, InstallationID: 1, PrivateKeyPEM: []byte("nope")}); err == nil {
		t.Fatal("accepted a non-PEM key")
	}
	if _, err := New(Config{AppID: 0, InstallationID: 1}); err == nil {
		t.Fatal("accepted a zero App id")
	}
}
