// Package change is the host-side half of the writable implement profile: it
// turns a finished provider work tree into one pushed commit.
//
// The provider edits files in a directory with no version-control metadata.
// Everything that touches git or the remote happens here, with plumbing only,
// after the change is validated. The host never executes repository code: it
// runs git against a host-owned bare clone and reads the work tree only through
// that plumbing. Ported in part from the first consumer's frozen copy, a
// private repository (scripts/adp-continue/mutation.go); its plan grammar is not.
package change

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/stagger-labs/adp/internal/adp/writeguard"
)

// Refusal codes. Each names exactly one boundary, so the run record and the
// operator can tell what stopped an attempt without any provider text.
const (
	CodeUnsafeArchive  = "unsafe_archive"
	CodeWorktreeUnsafe = "worktree_unsafe"
	CodeUnsafeMode     = "change_unsafe_mode"
	CodeHardDenied     = "change_hard_denied"
	CodeTooLarge       = "change_too_large"
	CodeEmpty          = "change_empty"
	CodeGuardBlocked   = "write_guard_blocked"
	CodeExpectedHead   = "expected_head_mismatch"
	CodePushReadBack   = "push_readback_mismatch"
	CodeInvalidConfig  = "invalid_config"
	CodeGit            = "git_failed"
)

// Error is a typed refusal. Detail never carries provider text or a credential.
type Error struct {
	Code   string
	Detail string
}

func (e *Error) Error() string { return e.Code + ": " + e.Detail }

func refuse(code, detail string) error { return &Error{Code: code, Detail: detail} }

// CodeOf returns the refusal code of err, or "" if it is not a refusal.
func CodeOf(err error) string {
	var typed *Error
	if errors.As(err, &typed) {
		return typed.Code
	}
	return ""
}

// Remote is the only remote this package pushes to. It is derived from the
// write guard's constant so a second target cannot be configured.
const Remote = "git@github.com:" + writeguard.Repository + ".git"

// Archive bounds. A source tree over these is not something one attempt edits.
const (
	maxArchiveFileBytes = 8 << 20
	maxArchiveBytes     = 256 << 20
	maxCapturedOutput   = 8 << 20
)

var (
	fullSHA     = regexp.MustCompile(`^[0-9a-f]{40}$`)
	safePath    = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)
	botIdentity = regexp.MustCompile(`^[0-9]+\+[a-z0-9-]+\[bot\]@users\.noreply\.github\.com$`)
)

// HardDenied reports whether the factory may never write a path, whatever the
// Issue asks: its own sandbox, write path, CI and secret-scan exceptions. A
// change there goes through a person, because an agent rewriting its own
// boundary is not reviewable by reading its diff alone.
func HardDenied(repositoryPath string) bool {
	lowered := strings.ToLower(repositoryPath)
	for _, prefix := range []string{
		".github/",
		"infra/adp/provider-runtime/",
		"scripts/adp-provider-init/",
		"internal/adp/providertransport/",
		"internal/adp/writeguard/",
		"internal/adp/change/",
	} {
		if strings.HasPrefix(lowered, prefix) {
			return true
		}
	}
	if lowered == ".gitleaksignore" {
		return true
	}
	for _, segment := range strings.Split(lowered, "/") {
		if segment == ".git" || segment == ".gitmodules" || segment == ".gitattributes" {
			return true
		}
	}
	return false
}

// Identity is the commit author and committer: the App's bot identity, so a
// commit never claims a person.
type Identity struct {
	Name  string
	Email string
}

// Config is the host-side setup of one executor.
type Config struct {
	// GitDir is a host-owned bare clone of Remote. The caller fetches it; this
	// package only reads objects from it and writes new ones into it.
	GitDir string
	// WorkRoot holds one directory per attempt.
	WorkRoot string
	// SSHKey is the deploy key; KnownHosts pins github.com. Both are absolute.
	SSHKey     string
	KnownHosts string
	Identity   Identity
	// MaxFiles and MaxPatchBytes bound one change.
	MaxFiles      int
	MaxPatchBytes int
}

func (c Config) validate() error {
	for _, p := range []string{c.GitDir, c.WorkRoot, c.SSHKey, c.KnownHosts} {
		// GIT_SSH_COMMAND goes through a shell, so paths must need no quoting.
		if !safePath.MatchString(p) || strings.Contains(p, "..") {
			return refuse(CodeInvalidConfig, "paths must be absolute and need no shell quoting")
		}
	}
	if !strings.HasSuffix(c.Identity.Name, "[bot]") || !botIdentity.MatchString(c.Identity.Email) {
		return refuse(CodeInvalidConfig, "the commit identity must be a GitHub App bot identity")
	}
	if c.MaxFiles <= 0 || c.MaxPatchBytes <= 0 {
		return refuse(CodeInvalidConfig, "change bounds must be positive")
	}
	return nil
}

// Executor turns work trees into pushed commits.
type Executor struct {
	cfg    Config
	git    runner
	remote string
}

// New validates cfg and returns an executor that runs the real git binary.
func New(cfg Config) (*Executor, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	bin, err := exec.LookPath("git")
	if err != nil {
		return nil, refuse(CodeInvalidConfig, "git is not installed")
	}
	ssh := "ssh -i " + cfg.SSHKey + " -o IdentitiesOnly=yes -o BatchMode=yes" +
		" -o StrictHostKeyChecking=yes -o UserKnownHostsFile=" + cfg.KnownHosts
	return &Executor{cfg: cfg, git: execGit{bin: bin, sshCommand: ssh}, remote: Remote}, nil
}

// --- git runner ----------------------------------------------------------------

type gitCall struct {
	Args  []string
	Dir   string
	Env   []string
	Stdin []byte
	// Out receives stdout when set; otherwise stdout is captured, bounded.
	Out io.Writer
}

type runner interface {
	Run(ctx context.Context, call gitCall) ([]byte, error)
}

// execGit runs git with a constructed environment, so no user or system config,
// credential helper or hook can join in. Errors name the git verb only, because
// stderr can quote paths and remote text.
type execGit struct {
	bin        string
	sshCommand string
}

func (g execGit) Run(ctx context.Context, call gitCall) ([]byte, error) {
	command := exec.CommandContext(ctx, g.bin, call.Args...)
	command.Dir = call.Dir
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.TempDir(),
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_ATTR_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_OPTIONAL_LOCKS=0",
	}
	if g.sshCommand != "" {
		env = append(env, "GIT_SSH_COMMAND="+g.sshCommand)
	}
	command.Env = append(env, call.Env...)
	if call.Stdin != nil {
		command.Stdin = bytes.NewReader(call.Stdin)
	}
	captured := &limitedBuffer{limit: maxCapturedOutput}
	if call.Out != nil {
		command.Stdout = call.Out
	} else {
		command.Stdout = captured
	}
	if err := command.Run(); err != nil {
		return nil, refuse(CodeGit, "git "+verb(call.Args)+" failed")
	}
	if captured.overflow {
		return nil, refuse(CodeGit, "git "+verb(call.Args)+" output exceeds the capture bound")
	}
	return captured.Bytes(), nil
}

func verb(args []string) string {
	for i := 0; i < len(args); i++ {
		if args[i] == "-c" {
			i++
			continue
		}
		if !strings.HasPrefix(args[i], "-") {
			return args[i]
		}
	}
	return "?"
}

type limitedBuffer struct {
	bytes.Buffer
	limit    int
	overflow bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > b.limit {
		b.overflow = true
		return len(p), nil
	}
	return b.Buffer.Write(p)
}

// hardened are the -c settings every call carries: no hooks, no fsmonitor, no
// attribute or exclude files from outside the tree, no background gc.
var hardened = []string{
	"-c", "core.hooksPath=/dev/null",
	"-c", "core.fsmonitor=false",
	"-c", "core.attributesFile=/dev/null",
	"-c", "core.excludesFile=/dev/null",
	"-c", "core.fileMode=false",
	"-c", "credential.helper=",
	"-c", "gc.auto=0",
}

func (e *Executor) call(env []string, args ...string) gitCall {
	full := append([]string{"--git-dir=" + e.cfg.GitDir}, hardened...)
	return gitCall{Args: append(full, args...), Env: env}
}

func (e *Executor) run(ctx context.Context, args ...string) ([]byte, error) {
	return e.git.Run(ctx, e.call(nil, args...))
}

// --- work tree ------------------------------------------------------------------

// Materialize extracts one commit's tree into a fresh attempt directory under
// WorkRoot. The directory holds no .git, and extraction is confined to it.
func (e *Executor) Materialize(ctx context.Context, sha, attempt string) (string, error) {
	if !fullSHA.MatchString(sha) {
		return "", refuse(CodeUnsafeArchive, "a work tree requires one full commit sha")
	}
	if attempt == "" || attempt == "." || attempt == ".." || strings.ContainsAny(attempt, `/\`) {
		return "", refuse(CodeUnsafeArchive, "the attempt name is not a single path component")
	}
	// A symlink or gitlink in the source refuses the attempt before any byte
	// is extracted.
	listing, err := e.run(ctx, "ls-tree", "-r", "-z", sha)
	if err != nil {
		return "", err
	}
	for _, record := range strings.Split(string(listing), "\x00") {
		mode, _, _ := strings.Cut(record, " ")
		if mode == "120000" || mode == "160000" {
			return "", refuse(CodeUnsafeArchive, "the source tree carries a symlink or gitlink")
		}
	}
	dir := filepath.Join(e.cfg.WorkRoot, attempt)
	// 0777: the child runs under another uid of the rootless engine and must
	// be able to write the tree; WorkRoot itself is what keeps others out.
	if err := os.Mkdir(dir, 0o777); err != nil {
		return "", refuse(CodeUnsafeArchive, "the attempt directory could not be created exclusively")
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		_ = os.RemoveAll(dir)
		return "", refuse(CodeUnsafeArchive, "the attempt directory could not be opened for the child")
	}
	var archive bytes.Buffer
	if _, err := e.git.Run(ctx, gitCall{Args: e.call(nil, "archive", "--format=tar", sha).Args, Out: &archive}); err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	if err := extractTar(&archive, dir); err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	return dir, nil
}

// extractTar writes a tar stream into dest and refuses everything that could
// land outside it or smuggle a link: absolute paths, `..`, links, devices,
// oversized entries and a .git segment.
func extractTar(reader io.Reader, dest string) error {
	root := filepath.Clean(dest)
	tarReader := tar.NewReader(reader)
	var total int64
	for {
		header, err := tarReader.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return refuse(CodeUnsafeArchive, "the archive stream is malformed")
		}
		switch header.Typeflag {
		case tar.TypeXGlobalHeader:
			continue
		case tar.TypeReg, tar.TypeDir:
		default:
			return refuse(CodeUnsafeArchive, "the archive carries a link, device or other non-file entry")
		}
		name := header.Name
		if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, `\`) || strings.ContainsRune(name, 0) {
			return refuse(CodeUnsafeArchive, "the archive carries an absolute or malformed path")
		}
		clean := path.Clean(strings.TrimSuffix(name, "/"))
		for _, segment := range strings.Split(clean, "/") {
			if segment == ".." || strings.EqualFold(segment, ".git") {
				return refuse(CodeUnsafeArchive, "the archive carries a traversing or git-metadata path")
			}
		}
		target := filepath.Join(root, filepath.FromSlash(clean))
		if !within(root, target) || (target == root && header.Typeflag != tar.TypeDir) {
			return refuse(CodeUnsafeArchive, "an archive entry resolves outside the attempt directory")
		}
		if header.Typeflag == tar.TypeDir {
			if err := os.MkdirAll(target, 0o777); err != nil {
				return refuse(CodeUnsafeArchive, "an archive directory could not be created")
			}
			_ = os.Chmod(target, 0o777)
			continue
		}
		if header.Size < 0 || header.Size > maxArchiveFileBytes {
			return refuse(CodeUnsafeArchive, "an archive file exceeds the size bound")
		}
		total += header.Size
		if total > maxArchiveBytes {
			return refuse(CodeUnsafeArchive, "the archive exceeds the size bound")
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o777); err != nil {
			return refuse(CodeUnsafeArchive, "an archive parent directory could not be created")
		}
		mode := os.FileMode(0o666)
		if header.Mode&0o111 != 0 {
			mode = 0o777
		}
		file, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
		if err != nil {
			return refuse(CodeUnsafeArchive, "an archive file could not be created exclusively")
		}
		if _, err := io.CopyN(file, tarReader, header.Size); err != nil {
			_ = file.Close()
			return refuse(CodeUnsafeArchive, "an archive file could not be written")
		}
		if err := file.Close(); err != nil {
			return refuse(CodeUnsafeArchive, "an archive file could not be closed")
		}
		_ = os.Chmod(target, mode)
	}
}

func within(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	return rel == "." || (!strings.HasPrefix(rel, "..") && !filepath.IsAbs(rel))
}

// scanWorktree walks the finished tree before anything stages it: git add would
// otherwise follow a symlink, descend into a nested repository or obey a new
// attributes file.
func scanWorktree(dir string) error {
	return filepath.WalkDir(dir, func(current string, entry os.DirEntry, err error) error {
		if err != nil {
			return refuse(CodeWorktreeUnsafe, "the work tree could not be read")
		}
		if current == dir {
			return nil
		}
		name := strings.ToLower(entry.Name())
		if matched, _ := path.Match(".adp-attempt-*.nonce", entry.Name()); matched {
			// The attempt's own mount-identity nonce is not part of the change.
			return os.Remove(current)
		}
		switch {
		case name == ".git":
			return refuse(CodeWorktreeUnsafe, "the work tree carries a .git entry")
		case entry.Type()&os.ModeSymlink != 0:
			return refuse(CodeWorktreeUnsafe, "the work tree carries a symlink")
		case !entry.IsDir() && !entry.Type().IsRegular():
			return refuse(CodeWorktreeUnsafe, "the work tree carries a device, socket or pipe")
		case name == ".gitattributes" || name == ".gitmodules":
			return refuse(CodeWorktreeUnsafe, "the work tree carries a git-metadata file")
		}
		return nil
	})
}

// --- change ---------------------------------------------------------------------

// Request is one finished attempt to turn into a commit.
type Request struct {
	// Parent is the commit the change is built on and measured against.
	Parent   string
	Worktree string
	Message  string
}

// Prepared is a validated, committed change that has not been pushed.
type Prepared struct {
	Commit string
	Files  []string
}

// Prepare validates the finished work tree and commits it on Parent. It pushes
// nothing; every refusal happens before anything leaves the host.
func (e *Executor) Prepare(ctx context.Context, request Request) (Prepared, error) {
	if !fullSHA.MatchString(request.Parent) {
		return Prepared{}, refuse(CodeInvalidConfig, "the parent must be one full commit sha")
	}
	if strings.TrimSpace(request.Message) == "" {
		return Prepared{}, refuse(CodeInvalidConfig, "the commit message is empty")
	}
	if err := scanWorktree(request.Worktree); err != nil {
		return Prepared{}, err
	}
	tree, err := e.stage(ctx, request.Parent, request.Worktree)
	if err != nil {
		return Prepared{}, err
	}
	files, err := e.validate(ctx, request.Parent, tree)
	if err != nil {
		return Prepared{}, err
	}
	commit, err := e.commit(ctx, tree, request.Parent, request.Message)
	if err != nil {
		return Prepared{}, err
	}
	return Prepared{Commit: commit, Files: files}, nil
}

// stage builds the tree of the work tree on top of parent with a temporary
// index inside GitDir, never inside the work tree.
func (e *Executor) stage(ctx context.Context, parent, dir string) (string, error) {
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		return "", refuse(CodeGit, "a temporary index name could not be generated")
	}
	index := filepath.Join(e.cfg.GitDir, "adp-index-"+hex.EncodeToString(suffix))
	defer func() { _ = os.Remove(index) }()
	env := []string{"GIT_INDEX_FILE=" + index}
	stage := func(args ...string) ([]byte, error) {
		call := e.call(env, append([]string{"--work-tree=" + dir}, args...)...)
		call.Dir = dir
		return e.git.Run(ctx, call)
	}
	if _, err := stage("read-tree", parent); err != nil {
		return "", err
	}
	if _, err := stage("add", "-A", "--", "."); err != nil {
		return "", err
	}
	out, err := stage("write-tree")
	if err != nil {
		return "", err
	}
	tree := strings.TrimSpace(string(out))
	if !fullSHA.MatchString(tree) {
		return "", refuse(CodeGit, "the staged tree is not a full object id")
	}
	return tree, nil
}

// validate applies the change bounds to the staged tree and returns the changed
// paths, sorted.
func (e *Executor) validate(ctx context.Context, parent, tree string) ([]string, error) {
	out, err := e.run(ctx, "diff-tree", "-r", "-z", "--raw", "--no-renames", "--no-abbrev", parent+"^{tree}", tree)
	if err != nil {
		return nil, err
	}
	fields := strings.Split(string(out), "\x00")
	var files []string
	for i := 0; i+1 < len(fields); i += 2 {
		meta := strings.Fields(strings.TrimPrefix(fields[i], ":"))
		if len(meta) != 5 {
			return nil, refuse(CodeGit, "a diff record is malformed")
		}
		name, newMode := fields[i+1], meta[1]
		if newMode == "120000" || newMode == "160000" {
			return nil, refuse(CodeUnsafeMode, "the change carries a symlink or gitlink")
		}
		if HardDenied(name) {
			return nil, refuse(CodeHardDenied, "the change touches a path the factory may never write: "+name)
		}
		files = append(files, name)
	}
	if len(files) == 0 {
		return nil, refuse(CodeEmpty, "the attempt changed nothing")
	}
	if len(files) > e.cfg.MaxFiles {
		return nil, refuse(CodeTooLarge, fmt.Sprintf("the change touches %d files, over the bound of %d", len(files), e.cfg.MaxFiles))
	}
	var size countingWriter
	if _, err := e.git.Run(ctx, gitCall{
		Args: e.call(nil, "diff-tree", "-r", "-p", "--binary", "--no-renames", "--no-abbrev", parent+"^{tree}", tree).Args,
		Out:  &size,
	}); err != nil {
		return nil, err
	}
	if size.n > e.cfg.MaxPatchBytes {
		return nil, refuse(CodeTooLarge, fmt.Sprintf("the change is %d patch bytes, over the bound of %d", size.n, e.cfg.MaxPatchBytes))
	}
	sort.Strings(files)
	return files, nil
}

type countingWriter struct{ n int }

func (c *countingWriter) Write(p []byte) (int, error) {
	c.n += len(p)
	return len(p), nil
}

func (e *Executor) commit(ctx context.Context, tree, parent, message string) (string, error) {
	id := e.cfg.Identity
	call := e.call([]string{
		"GIT_AUTHOR_NAME=" + id.Name, "GIT_AUTHOR_EMAIL=" + id.Email,
		"GIT_COMMITTER_NAME=" + id.Name, "GIT_COMMITTER_EMAIL=" + id.Email,
	}, "commit-tree", tree, "-p", parent, "-F", "-")
	call.Stdin = []byte(message)
	out, err := e.git.Run(ctx, call)
	if err != nil {
		return "", err
	}
	commit := strings.TrimSpace(string(out))
	if !fullSHA.MatchString(commit) {
		return "", refuse(CodeGit, "the commit is not a full object id")
	}
	return commit, nil
}

// --- remote ---------------------------------------------------------------------

// Fetch updates the bare clone's main from Remote and returns its head. Only
// main is fetched: feature branches are read with RemoteHead, never trusted
// from a local copy.
func (e *Executor) Fetch(ctx context.Context) (string, error) {
	if _, err := e.run(ctx, "fetch", "--no-tags", "--quiet", e.remote, "+refs/heads/main:refs/heads/main"); err != nil {
		return "", err
	}
	out, err := e.run(ctx, "rev-parse", "--verify", "refs/heads/main^{commit}")
	if err != nil {
		return "", err
	}
	head := strings.TrimSpace(string(out))
	if !fullSHA.MatchString(head) {
		return "", refuse(CodeGit, "main is not a full object id")
	}
	return head, nil
}

// --- push -----------------------------------------------------------------------

// RemoteHead returns the remote branch head, or "" when the branch is absent.
func (e *Executor) RemoteHead(ctx context.Context, branch string) (string, error) {
	out, err := e.run(ctx, "ls-remote", "--heads", e.remote, "refs/heads/"+branch)
	if err != nil {
		return "", err
	}
	line := strings.TrimSpace(string(out))
	if line == "" {
		return "", nil
	}
	sha, ref, ok := strings.Cut(line, "\t")
	if !ok || ref != "refs/heads/"+branch || !fullSHA.MatchString(sha) || strings.Contains(ref, "\n") {
		return "", refuse(CodeGit, "the remote head listing is malformed")
	}
	return sha, nil
}

// Push sends commit to the Issue's branch through the write guard's one
// refspec. expectedHead is "" for a first push and the current Pull Request
// head for a repair; anything else on the remote stops the push. The refspec
// carries no force marker, so the remote also refuses a non-fast-forward. The
// pushed head is read back before Push reports success.
func (e *Executor) Push(ctx context.Context, issue int, branch, commit, expectedHead string) error {
	spec, err := writeguard.Refspec(writeguard.Push{
		Repository: writeguard.Repository, Issue: issue, Branch: branch, Commit: commit,
	})
	if err != nil {
		return refuse(CodeGuardBlocked, err.Error())
	}
	current, err := e.RemoteHead(ctx, branch)
	if err != nil {
		return err
	}
	if current != expectedHead {
		return refuse(CodeExpectedHead, "the remote branch is not at the expected head")
	}
	if _, err := e.run(ctx, "push", "--no-verify", e.remote, spec); err != nil {
		return err
	}
	pushed, err := e.RemoteHead(ctx, branch)
	if err != nil {
		return err
	}
	if pushed != commit {
		return refuse(CodePushReadBack, "the remote branch does not read back as the pushed commit")
	}
	return nil
}
