// Package writeguard decides whether an automated git push to this repository
// is allowed, and builds the only refspec the driver may use. It performs no
// I/O and holds no credential: the caller must still push and read back.
//
// The rules follow AGENTS.md and ADR-025 section 4 (summarised in docs/decisions.md): the
// target is exactly stagger-labs/adp, every write lands on one Issue-linked
// short-lived branch, main is never written, and nothing is forced or deleted.
package writeguard

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Repository is the only repository this guard allows. It is a constant on
// purpose: a different target is a separate decision, not a configuration.
const Repository = "stagger-labs/adp"

// BranchPrefix is the only branch category automated writes may use.
const BranchPrefix = "feature/"

// MaxBranchLength bounds the branch name, including BranchPrefix.
const MaxBranchLength = 100

var (
	commitPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
	topicPattern  = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)
	tailPattern   = regexp.MustCompile(`^([1-9][0-9]*)-([a-z0-9]+(?:-[a-z0-9]+)*)$`)
)

// Push is one requested automated push: a commit to a branch, for an Issue.
type Push struct {
	Repository string
	Issue      int
	Branch     string
	Commit     string
}

// Error is a typed refusal. Code is stable for callers and tests.
type Error struct {
	Code    string
	Message string
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

func refuse(code, format string, args ...any) error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// BranchFor returns the canonical branch for an Issue and a topic, so the
// driver never assembles branch names by hand.
func BranchFor(issue int, topic string) (string, error) {
	if issue <= 0 {
		return "", refuse("invalid_issue", "issue must be a positive integer")
	}
	if !topicPattern.MatchString(topic) {
		return "", refuse("invalid_topic", "topic must be lowercase words joined by single hyphens")
	}
	branch := BranchPrefix + strconv.Itoa(issue) + "-" + topic
	if len(branch) > MaxBranchLength {
		return "", refuse("invalid_topic", "branch would exceed %d characters", MaxBranchLength)
	}
	return branch, nil
}

// Validate refuses every push that is not exactly an allowed target. A nil
// error means the push may proceed with Refspec.
func Validate(p Push) error {
	if p.Repository != Repository {
		return refuse("invalid_repository", "repository must be exactly %q", Repository)
	}
	if p.Issue <= 0 {
		return refuse("invalid_issue", "issue must be a positive integer")
	}
	if !commitPattern.MatchString(p.Commit) {
		return refuse("invalid_commit", "commit must be a full lowercase 40-character SHA")
	}
	branch := p.Branch
	if branch == "" {
		return refuse("missing_branch", "branch must be explicit")
	}
	if strings.ContainsAny(branch, " \t\r\n\\:+*?[^~") || strings.Contains(branch, "..") ||
		strings.Contains(branch, "//") || strings.Contains(branch, "@{") ||
		strings.HasSuffix(branch, "/") || strings.HasSuffix(branch, ".lock") {
		return refuse("malformed_branch", "branch contains characters or sequences git or the guard reject")
	}
	if strings.HasPrefix(branch, "refs/") || strings.HasPrefix(branch, "heads/") {
		return refuse("malformed_branch", "branch must be a bare name, not a ref path")
	}
	if branch == "main" || branch == "HEAD" {
		return refuse("protected_branch", "main and HEAD are never written")
	}
	if len(branch) > MaxBranchLength {
		return refuse("malformed_branch", "branch exceeds %d characters", MaxBranchLength)
	}
	if !strings.HasPrefix(branch, BranchPrefix) {
		return refuse("unsupported_category", "automated writes use only %q branches", BranchPrefix)
	}
	match := tailPattern.FindStringSubmatch(strings.TrimPrefix(branch, BranchPrefix))
	if match == nil {
		return refuse("malformed_branch", "branch must be %s<issue>-<topic> in lowercase", BranchPrefix)
	}
	if n, err := strconv.Atoi(match[1]); err != nil || n != p.Issue {
		return refuse("issue_mismatch", "branch issue number does not match the Issue")
	}
	return nil
}

// Refspec validates the push and returns its only allowed refspec:
// "<commit>:refs/heads/<branch>". It never returns a forced, deleting or
// wildcard refspec, because Validate refuses every input that could form one.
func Refspec(p Push) (string, error) {
	if err := Validate(p); err != nil {
		return "", err
	}
	return p.Commit + ":refs/heads/" + p.Branch, nil
}
