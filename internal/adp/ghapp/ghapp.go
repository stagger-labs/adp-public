// Package ghapp is the driver's only GitHub API path: the adp-orchestrator App,
// installed on stagger-labs/adp alone.
//
// The App can open Pull Requests and comment, and it cannot merge (contents:
// read). The Product Owner's decision for this driver asks it to refuse review
// publication, merges and unrelated Pull Request mutations even where GitHub
// would allow them, so every request passes an allowlist of exact methods and
// paths before it is sent. There is no generic request method.
package ghapp

import (
	"bytes"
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
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/stagger-labs/adp/internal/adp/writeguard"
)

const (
	apiBase    = "https://api.github.com"
	apiVersion = "2022-11-28"
	// The installation token is asked only for what the driver uses.
	repoName = "adp"
	// Responses are small JSON documents; anything larger is refused.
	maxResponseBytes = 4 << 20
)

// Config names the App installation and its private key.
type Config struct {
	AppID          int64
	InstallationID int64
	// PrivateKeyPEM is the App private key (PKCS#1 or PKCS#8).
	PrivateKeyPEM []byte
}

// Client talks to GitHub as the App installation. It holds at most one
// installation token and refreshes it before expiry.
type Client struct {
	appID          int64
	installationID int64
	key            *rsa.PrivateKey
	http           *http.Client
	base           string
	now            func() time.Time

	mu      sync.Mutex
	token   string
	expires time.Time
}

// New parses the key and returns a client. It makes no request.
func New(cfg Config) (*Client, error) {
	if cfg.AppID <= 0 || cfg.InstallationID <= 0 {
		return nil, errors.New("app and installation ids must be positive")
	}
	key, err := parseKey(cfg.PrivateKeyPEM)
	if err != nil {
		return nil, err
	}
	return &Client{
		appID: cfg.AppID, installationID: cfg.InstallationID, key: key,
		http: &http.Client{Timeout: 30 * time.Second}, base: apiBase, now: time.Now,
	}, nil
}

func parseKey(data []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("the App private key is not PEM")
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("the App private key is neither PKCS#1 nor PKCS#8")
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("the App private key is not RSA")
	}
	return key, nil
}

// jwt signs the App's short-lived identity. iat is backdated a minute for clock
// drift, and the lifetime stays under GitHub's ten-minute cap.
func (c *Client) jwt() (string, error) {
	now := c.now().Unix()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	claims, err := json.Marshal(map[string]any{"iat": now - 60, "exp": now + 540, "iss": strconv.FormatInt(c.appID, 10)})
	if err != nil {
		return "", err
	}
	signing := header + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signing))
	signature, err := rsa.SignPKCS1v15(rand.Reader, c.key, crypto.SHA256, digest[:])
	if err != nil {
		return "", errors.New("the App identity could not be signed")
	}
	return signing + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

// installationToken returns a cached token or mints one scoped to this one
// repository and to the permissions the driver uses.
func (c *Client) installationToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && c.now().Before(c.expires.Add(-5*time.Minute)) {
		return c.token, nil
	}
	jwt, err := c.jwt()
	if err != nil {
		return "", err
	}
	body, _ := json.Marshal(map[string]any{
		"repositories": []string{repoName},
		"permissions": map[string]string{
			"contents": "read", "pull_requests": "write", "issues": "write", "checks": "read", "metadata": "read",
		},
	})
	var out struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	path := fmt.Sprintf("/app/installations/%d/access_tokens", c.installationID)
	if err := c.send(ctx, http.MethodPost, path, "Bearer "+jwt, body, http.StatusCreated, &out); err != nil {
		return "", err
	}
	if out.Token == "" {
		return "", errors.New("GitHub returned no installation token")
	}
	c.token, c.expires = out.Token, out.ExpiresAt
	return c.token, nil
}

// Close revokes the installation token, so nothing usable outlives the run.
func (c *Client) Close(ctx context.Context) error {
	c.mu.Lock()
	token := c.token
	c.token = ""
	c.mu.Unlock()
	if token == "" {
		return nil
	}
	return c.send(ctx, http.MethodDelete, "/installation/token", "token "+token, nil, http.StatusNoContent, nil)
}

// --- allowlist ------------------------------------------------------------------

var repoPrefix = "/repos/" + writeguard.Repository

// allowed lists every request the driver may make, as method and path pattern.
// Merges (PUT .../merge), reviews, PR edits, label and branch changes are
// absent on purpose.
var allowed = []struct {
	method string
	path   *regexp.Regexp
}{
	{http.MethodPost, regexp.MustCompile(`^/app/installations/[0-9]+/access_tokens$`)},
	{http.MethodDelete, regexp.MustCompile(`^/installation/token$`)},
	{http.MethodGet, regexp.MustCompile(`^` + regexp.QuoteMeta(repoPrefix) + `/issues/[0-9]+$`)},
	{http.MethodGet, regexp.MustCompile(`^` + regexp.QuoteMeta(repoPrefix) + `/issues\?labels=[a-z0-9-]+&state=open&sort=created&direction=asc&per_page=[0-9]+$`)},
	{http.MethodPost, regexp.MustCompile(`^` + regexp.QuoteMeta(repoPrefix) + `/issues/[0-9]+/comments$`)},
	{http.MethodPost, regexp.MustCompile(`^` + regexp.QuoteMeta(repoPrefix) + `/pulls$`)},
	{http.MethodGet, regexp.MustCompile(`^` + regexp.QuoteMeta(repoPrefix) + `/pulls\?head=stagger-labs:feature/[a-z0-9-]+&state=open$`)},
	{http.MethodGet, regexp.MustCompile(`^` + regexp.QuoteMeta(repoPrefix) + `/commits/[0-9a-f]{40}/check-runs\?per_page=100$`)},
	{http.MethodGet, regexp.MustCompile(`^` + regexp.QuoteMeta(repoPrefix) + `/actions/jobs/[0-9]+/logs$`)},
}

func permitted(method, path string) bool {
	for _, rule := range allowed {
		if rule.method == method && rule.path.MatchString(path) {
			return true
		}
	}
	return false
}

// ErrNotPermitted means a request is outside the driver's allowlist. It is a
// programming error, never a GitHub answer.
var ErrNotPermitted = errors.New("request outside the driver's GitHub allowlist")

// StatusError is a non-expected GitHub status. It carries no response body,
// which can quote request content.
type StatusError struct {
	Method string
	Path   string
	Status int
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("GitHub %s %s returned %d", e.Method, e.Path, e.Status)
}

func (c *Client) send(ctx context.Context, method, path, auth string, body []byte, want int, out any) error {
	if !permitted(method, path) {
		return fmt.Errorf("%w: %s %s", ErrNotPermitted, method, path)
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(ctx, method, c.base+path, reader)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", auth)
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("X-GitHub-Api-Version", apiVersion)
	request.Header.Set("User-Agent", "adp-driver")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := c.http.Do(request)
	if err != nil {
		return fmt.Errorf("GitHub %s %s: transport failure", method, strings.SplitN(path, "?", 2)[0])
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil || len(data) > maxResponseBytes {
		return fmt.Errorf("GitHub %s %s: unreadable or oversized response", method, strings.SplitN(path, "?", 2)[0])
	}
	if response.StatusCode != want {
		return &StatusError{Method: method, Path: strings.SplitN(path, "?", 2)[0], Status: response.StatusCode}
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("GitHub %s %s: malformed response", method, strings.SplitN(path, "?", 2)[0])
		}
	}
	return nil
}

func (c *Client) do(ctx context.Context, method, path string, body any, want int, out any) error {
	token, err := c.installationToken(ctx)
	if err != nil {
		return err
	}
	var payload []byte
	if body != nil {
		if payload, err = json.Marshal(body); err != nil {
			return err
		}
	}
	return c.send(ctx, method, path, "token "+token, payload, want, out)
}

// --- operations -----------------------------------------------------------------

// Issue is the part of an Issue the driver reads.
type Issue struct {
	Number int    `json:"number"`
	Title  string `json:"title"`
	Body   string `json:"body"`
	State  string `json:"state"`
	// PullRequest is set when the "Issue" is a Pull Request.
	PullRequest *struct{} `json:"pull_request"`
}

// GetIssue reads one Issue.
func (c *Client) GetIssue(ctx context.Context, number int) (Issue, error) {
	if number <= 0 {
		return Issue{}, errors.New("issue must be positive")
	}
	var issue Issue
	err := c.do(ctx, http.MethodGet, fmt.Sprintf("%s/issues/%d", repoPrefix, number), nil, http.StatusOK, &issue)
	return issue, err
}

var labelPattern = regexp.MustCompile(`^[a-z0-9-]+$`)

// OpenIssues lists open Issues carrying label, oldest first. Pull Requests,
// which the Issues API also returns, are dropped.
func (c *Client) OpenIssues(ctx context.Context, label string) ([]Issue, error) {
	if !labelPattern.MatchString(label) {
		return nil, errors.New("label must be lowercase words joined by hyphens")
	}
	var issues []Issue
	path := fmt.Sprintf("%s/issues?labels=%s&state=open&sort=created&direction=asc&per_page=50", repoPrefix, label)
	if err := c.do(ctx, http.MethodGet, path, nil, http.StatusOK, &issues); err != nil {
		return nil, err
	}
	kept := issues[:0]
	for _, issue := range issues {
		if issue.PullRequest == nil {
			kept = append(kept, issue)
		}
	}
	return kept, nil
}

// Comment posts one comment on an Issue or Pull Request.
func (c *Client) Comment(ctx context.Context, number int, body string) error {
	if number <= 0 || strings.TrimSpace(body) == "" {
		return errors.New("a comment needs an Issue and a body")
	}
	return c.do(ctx, http.MethodPost, fmt.Sprintf("%s/issues/%d/comments", repoPrefix, number),
		map[string]string{"body": body}, http.StatusCreated, nil)
}

// PullRequest is the part of a Pull Request the driver reads.
type PullRequest struct {
	Number int    `json:"number"`
	URL    string `json:"html_url"`
	Draft  bool   `json:"draft"`
	Head   struct {
		Ref string `json:"ref"`
		SHA string `json:"sha"`
	} `json:"head"`
}

// OpenPullRequest opens a non-draft Pull Request from an Issue branch into
// main. The branch must pass the write guard for that Issue.
func (c *Client) OpenPullRequest(ctx context.Context, issue int, branch, title, body string) (PullRequest, error) {
	if err := branchFor(issue, branch); err != nil {
		return PullRequest{}, err
	}
	if strings.TrimSpace(title) == "" {
		return PullRequest{}, errors.New("a Pull Request needs a title")
	}
	var pull PullRequest
	err := c.do(ctx, http.MethodPost, repoPrefix+"/pulls", map[string]any{
		"title": title, "body": body, "head": branch, "base": "main", "draft": false,
		"maintainer_can_modify": false,
	}, http.StatusCreated, &pull)
	if err == nil && (pull.Head.Ref != branch || pull.Draft) {
		return PullRequest{}, errors.New("the opened Pull Request does not read back as requested")
	}
	return pull, err
}

// FindOpenPullRequest returns the open Pull Request from branch, if any, so a
// re-run finds its own work instead of opening a second one.
func (c *Client) FindOpenPullRequest(ctx context.Context, issue int, branch string) (PullRequest, bool, error) {
	if err := branchFor(issue, branch); err != nil {
		return PullRequest{}, false, err
	}
	var pulls []PullRequest
	path := fmt.Sprintf("%s/pulls?head=stagger-labs:%s&state=open", repoPrefix, branch)
	if err := c.do(ctx, http.MethodGet, path, nil, http.StatusOK, &pulls); err != nil {
		return PullRequest{}, false, err
	}
	if len(pulls) == 0 {
		return PullRequest{}, false, nil
	}
	if len(pulls) > 1 || pulls[0].Head.Ref != branch {
		return PullRequest{}, false, errors.New("the branch has an ambiguous open Pull Request")
	}
	return pulls[0], true, nil
}

func branchFor(issue int, branch string) error {
	// Validate with a placeholder commit: only the repository, Issue and
	// branch matter here.
	return writeguard.Validate(writeguard.Push{
		Repository: writeguard.Repository, Issue: issue, Branch: branch, Commit: strings.Repeat("0", 40),
	})
}

// CheckRun is one check on a commit.
type CheckRun struct {
	// ID is also the Actions job id for checks GitHub Actions runs.
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	Status     string `json:"status"`
	Conclusion string `json:"conclusion"`
}

var fullSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)

// CheckRuns lists the check runs on one commit.
func (c *Client) CheckRuns(ctx context.Context, sha string) ([]CheckRun, error) {
	if !fullSHA.MatchString(sha) {
		return nil, errors.New("check runs need one full commit sha")
	}
	var out struct {
		CheckRuns []CheckRun `json:"check_runs"`
	}
	err := c.do(ctx, http.MethodGet, fmt.Sprintf("%s/commits/%s/check-runs?per_page=100", repoPrefix, sha), nil, http.StatusOK, &out)
	return out.CheckRuns, err
}

// maxLogTail is how much of a failed job's log a repair attempt sees: the end
// of a Go CI log holds the failing test or vet line.
const maxLogTail = 8 << 10

// JobLogTail returns the last bytes of one Actions job's log. The log is
// untrusted text and goes to the provider only as context.
func (c *Client) JobLogTail(ctx context.Context, jobID int64) (string, error) {
	if jobID <= 0 {
		return "", errors.New("a job log needs a job id")
	}
	path := fmt.Sprintf("%s/actions/jobs/%d/logs", repoPrefix, jobID)
	if !permitted(http.MethodGet, path) {
		return "", fmt.Errorf("%w: GET %s", ErrNotPermitted, path)
	}
	token, err := c.installationToken(ctx)
	if err != nil {
		return "", err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return "", err
	}
	request.Header.Set("Authorization", "token "+token)
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("X-GitHub-Api-Version", apiVersion)
	request.Header.Set("User-Agent", "adp-driver")
	// GitHub answers with a redirect to signed blob storage; the client
	// follows it and drops Authorization on the cross-host hop.
	response, err := c.http.Do(request)
	if err != nil {
		return "", errors.New("GitHub job log: transport failure")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", &StatusError{Method: http.MethodGet, Path: path, Status: response.StatusCode}
	}
	ring := make([]byte, 0, maxLogTail)
	buf := make([]byte, 32<<10)
	var total int64
	for total < 64<<20 {
		n, readErr := response.Body.Read(buf)
		total += int64(n)
		ring = append(ring, buf[:n]...)
		if len(ring) > maxLogTail {
			ring = append(ring[:0], ring[len(ring)-maxLogTail:]...)
		}
		if readErr != nil {
			break
		}
	}
	return string(ring), nil
}

// Verdict is the state of the required checks on a commit.
type Verdict string

const (
	Pending Verdict = "pending"
	Green   Verdict = "green"
	Red     Verdict = "red"
)

// Required evaluates the named required checks. A missing required check is
// pending, not green: GitHub creates runs asynchronously.
func Required(runs []CheckRun, names ...string) (Verdict, []string) {
	var failed []string
	pending := false
	for _, name := range names {
		// GitHub lists the newest run of a name first; a re-run supersedes.
		var found *CheckRun
		for i := range runs {
			if runs[i].Name == name {
				found = &runs[i]
				break
			}
		}
		switch {
		case found == nil || found.Status != "completed":
			pending = true
		case found.Conclusion != "success":
			failed = append(failed, name)
		}
	}
	if len(failed) > 0 {
		return Red, failed
	}
	if pending {
		return Pending, nil
	}
	return Green, nil
}
