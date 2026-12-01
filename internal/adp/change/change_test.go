package change

import (
	"archive/tar"
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var testIdentity = Identity{Name: "adp-orchestrator[bot]", Email: "354363490+adp-orchestrator[bot]@users.noreply.github.com"}

// rig is a real git setup: a source repository, the host's bare clone, and a
// bare "remote" standing in for GitHub. Real git, because the executor's
// guarantees are about what git actually does with these trees.
type rig struct {
	exec   *Executor
	source string
	remote string
	base   string
	root   string
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func write(t *testing.T, name, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func newRig(t *testing.T) *rig {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	root := t.TempDir()
	source := filepath.Join(root, "source")
	git(t, root, "init", "-q", "-b", "main", source)
	write(t, filepath.Join(source, "README.md"), "hello\n")
	write(t, filepath.Join(source, "internal/app/app.go"), "package app\n")
	write(t, filepath.Join(source, ".github/workflows/ci.yml"), "name: ci\n")
	git(t, source, "add", "-A")
	git(t, source, "commit", "-q", "-m", "base")
	base := git(t, source, "rev-parse", "HEAD")

	remote := filepath.Join(root, "remote.git")
	git(t, root, "clone", "-q", "--bare", source, remote)
	mirror := filepath.Join(root, "mirror.git")
	git(t, root, "clone", "-q", "--bare", remote, mirror)
	work := filepath.Join(root, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}

	cfg := Config{
		GitDir: mirror, WorkRoot: work, SSHKey: "/nonexistent/key", KnownHosts: "/nonexistent/known_hosts",
		Identity: testIdentity, MaxFiles: 5, MaxPatchBytes: 4096,
	}
	executor, err := New(cfg)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	// Tests push to a local bare repository; production cannot change Remote.
	executor.remote = remote
	return &rig{exec: executor, source: source, remote: remote, base: base, root: root}
}

func (r *rig) materialize(t *testing.T, attempt string) string {
	t.Helper()
	dir, err := r.exec.Materialize(context.Background(), r.base, attempt)
	if err != nil {
		t.Fatalf("materialize: %v", err)
	}
	return dir
}

func (r *rig) prepare(t *testing.T, dir string) (Prepared, error) {
	t.Helper()
	return r.exec.Prepare(context.Background(), Request{Parent: r.base, Worktree: dir, Message: "change\n\nRefs #7\n"})
}

func TestMaterializeExtractsTheTreeWithoutGitMetadata(t *testing.T) {
	r := newRig(t)
	dir := r.materialize(t, "a1")
	if got, _ := os.ReadFile(filepath.Join(dir, "internal/app/app.go")); string(got) != "package app\n" {
		t.Fatalf("file content = %q", got)
	}
	if _, err := os.Stat(filepath.Join(dir, ".git")); !os.IsNotExist(err) {
		t.Fatal("the work tree carries .git")
	}
	if _, err := r.exec.Materialize(context.Background(), r.base, "a1"); CodeOf(err) != CodeUnsafeArchive {
		t.Fatalf("a reused attempt directory: err=%v", err)
	}
	for _, bad := range []string{"", ".", "..", "a/b"} {
		if _, err := r.exec.Materialize(context.Background(), r.base, bad); CodeOf(err) != CodeUnsafeArchive {
			t.Fatalf("attempt %q: err=%v", bad, err)
		}
	}
	if _, err := r.exec.Materialize(context.Background(), "main", "a2"); CodeOf(err) != CodeUnsafeArchive {
		t.Fatalf("a symbolic revision: err=%v", err)
	}
}

func TestMaterializeRefusesASourceSymlink(t *testing.T) {
	r := newRig(t)
	if err := os.Symlink("README.md", filepath.Join(r.source, "link")); err != nil {
		t.Fatal(err)
	}
	git(t, r.source, "add", "-A")
	git(t, r.source, "commit", "-q", "-m", "link")
	sha := git(t, r.source, "rev-parse", "HEAD")
	git(t, r.source, "push", "-q", r.exec.cfg.GitDir, "main")
	if _, err := r.exec.Materialize(context.Background(), sha, "a1"); CodeOf(err) != CodeUnsafeArchive {
		t.Fatalf("err=%v, want %q", err, CodeUnsafeArchive)
	}
	if _, err := os.Stat(filepath.Join(r.exec.cfg.WorkRoot, "a1")); !os.IsNotExist(err) {
		t.Fatal("a refused attempt left its directory")
	}
}

func TestPrepareCommitsTheChangeAsTheBot(t *testing.T) {
	r := newRig(t)
	dir := r.materialize(t, "a1")
	write(t, filepath.Join(dir, "internal/app/app.go"), "package app\n\nconst X = 1\n")
	write(t, filepath.Join(dir, "internal/app/new.go"), "package app\n")
	if err := os.Remove(filepath.Join(dir, "README.md")); err != nil {
		t.Fatal(err)
	}
	// The attempt's own nonce never reaches the commit.
	write(t, filepath.Join(dir, ".adp-attempt-a1.nonce"), "n")
	prepared, err := r.prepare(t, dir)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	want := []string{"README.md", "internal/app/app.go", "internal/app/new.go"}
	if strings.Join(prepared.Files, ",") != strings.Join(want, ",") {
		t.Fatalf("files = %v, want %v", prepared.Files, want)
	}
	mirror := r.exec.cfg.GitDir
	if parent := git(t, mirror, "rev-parse", prepared.Commit+"^"); parent != r.base {
		t.Fatalf("parent = %s, want %s", parent, r.base)
	}
	if author := git(t, mirror, "log", "-1", "--format=%an <%ae>|%cn <%ce>", prepared.Commit); author !=
		"adp-orchestrator[bot] <354363490+adp-orchestrator[bot]@users.noreply.github.com>|adp-orchestrator[bot] <354363490+adp-orchestrator[bot]@users.noreply.github.com>" {
		t.Fatalf("identity = %s", author)
	}
	if git(t, mirror, "ls-tree", "-r", "--name-only", prepared.Commit) != ".github/workflows/ci.yml\ninternal/app/app.go\ninternal/app/new.go" {
		t.Fatal("the committed tree is not the work tree")
	}
}

func TestPrepareRefusals(t *testing.T) {
	cases := []struct {
		name string
		edit func(t *testing.T, dir string)
		code string
	}{
		{"nothing changed", func(*testing.T, string) {}, CodeEmpty},
		{"hard-denied CI", func(t *testing.T, dir string) {
			write(t, filepath.Join(dir, ".github/workflows/ci.yml"), "name: pwned\n")
		}, CodeHardDenied},
		{"hard-denied sandbox", func(t *testing.T, dir string) {
			write(t, filepath.Join(dir, "internal/adp/providertransport/x.go"), "package providertransport\n")
		}, CodeHardDenied},
		{"hard-denied secret-scan exceptions", func(t *testing.T, dir string) {
			write(t, filepath.Join(dir, ".gitleaksignore"), "x\n")
		}, CodeHardDenied},
		{"symlink", func(t *testing.T, dir string) {
			if err := os.Symlink("/etc/passwd", filepath.Join(dir, "leak")); err != nil {
				t.Fatal(err)
			}
		}, CodeWorktreeUnsafe},
		{"nested repository", func(t *testing.T, dir string) {
			write(t, filepath.Join(dir, "sub/.git/HEAD"), "ref: refs/heads/main\n")
		}, CodeWorktreeUnsafe},
		{"attributes file", func(t *testing.T, dir string) {
			write(t, filepath.Join(dir, "internal/.gitattributes"), "* filter=x\n")
		}, CodeWorktreeUnsafe},
		{"too many files", func(t *testing.T, dir string) {
			for _, n := range []string{"a", "b", "c", "d", "e", "f"} {
				write(t, filepath.Join(dir, "internal/app", n+".go"), "package app\n")
			}
		}, CodeTooLarge},
		{"too many bytes", func(t *testing.T, dir string) {
			write(t, filepath.Join(dir, "internal/app/big.go"), strings.Repeat("// x\n", 2000))
		}, CodeTooLarge},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			dir := r.materialize(t, "a1")
			c.edit(t, dir)
			if _, err := r.prepare(t, dir); CodeOf(err) != c.code {
				t.Fatalf("err=%v, want %q", err, c.code)
			}
		})
	}
}

func TestPushGoesThroughTheGuardAndReadsBack(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	dir := r.materialize(t, "a1")
	write(t, filepath.Join(dir, "internal/app/app.go"), "package app\n\nconst X = 1\n")
	prepared, err := r.prepare(t, dir)
	if err != nil {
		t.Fatal(err)
	}

	for _, refused := range []struct {
		issue  int
		branch string
	}{{7, "main"}, {7, "feature/8-other"}, {7, "claude/x"}, {7, "+feature/7-x"}, {0, "feature/0-x"}} {
		if err := r.exec.Push(ctx, refused.issue, refused.branch, prepared.Commit, ""); CodeOf(err) != CodeGuardBlocked {
			t.Fatalf("push %d %q: err=%v", refused.issue, refused.branch, err)
		}
	}

	if err := r.exec.Push(ctx, 7, "feature/7-change", prepared.Commit, ""); err != nil {
		t.Fatalf("push: %v", err)
	}
	if head := git(t, r.remote, "rev-parse", "refs/heads/feature/7-change"); head != prepared.Commit {
		t.Fatalf("remote head = %s", head)
	}
	// A second first-push finds the branch already there and stops.
	if err := r.exec.Push(ctx, 7, "feature/7-change", prepared.Commit, ""); CodeOf(err) != CodeExpectedHead {
		t.Fatalf("repeat first push: err=%v", err)
	}

	// A repair builds on the Pull Request head and names it as expected.
	repair := r.materialize(t, "a2")
	write(t, filepath.Join(repair, "internal/app/app.go"), "package app\n\nconst X = 2\n")
	fixed, err := r.exec.Prepare(ctx, Request{Parent: prepared.Commit, Worktree: repair, Message: "repair\n"})
	if err != nil {
		t.Fatalf("repair prepare: %v", err)
	}
	if err := r.exec.Push(ctx, 7, "feature/7-change", fixed.Commit, "0000000000000000000000000000000000000000"); CodeOf(err) != CodeExpectedHead {
		t.Fatalf("stale expected head: err=%v", err)
	}
	if err := r.exec.Push(ctx, 7, "feature/7-change", fixed.Commit, prepared.Commit); err != nil {
		t.Fatalf("repair push: %v", err)
	}
	if head := git(t, r.remote, "rev-parse", "refs/heads/feature/7-change"); head != fixed.Commit {
		t.Fatalf("remote head after repair = %s", head)
	}
	if main := git(t, r.remote, "rev-parse", "refs/heads/main"); main != r.base {
		t.Fatal("main moved")
	}
}

func TestFetchReturnsTheRemoteMain(t *testing.T) {
	r := newRig(t)
	write(t, filepath.Join(r.source, "README.md"), "moved\n")
	git(t, r.source, "commit", "-q", "-am", "move")
	git(t, r.source, "push", "-q", r.remote, "main")
	head, err := r.exec.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if want := git(t, r.source, "rev-parse", "HEAD"); head != want || head == r.base {
		t.Fatalf("fetched %s, want %s", head, want)
	}
}

func TestExtractTarRefusesEscapes(t *testing.T) {
	entry := func(h tar.Header, body string) []byte {
		var buf bytes.Buffer
		w := tar.NewWriter(&buf)
		h.Size = int64(len(body))
		if h.Mode == 0 {
			h.Mode = 0o644
		}
		if err := w.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(body))
		_ = w.Close()
		return buf.Bytes()
	}
	for name, archive := range map[string][]byte{
		"traversal":     entry(tar.Header{Name: "../escape", Typeflag: tar.TypeReg}, "x"),
		"absolute":      entry(tar.Header{Name: "/etc/x", Typeflag: tar.TypeReg}, "x"),
		"git directory": entry(tar.Header{Name: "a/.GIT/config", Typeflag: tar.TypeReg}, "x"),
		"symlink":       entry(tar.Header{Name: "l", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}, ""),
		"hard link":     entry(tar.Header{Name: "h", Typeflag: tar.TypeLink, Linkname: "x"}, ""),
	} {
		if err := extractTar(bytes.NewReader(archive), t.TempDir()); CodeOf(err) != CodeUnsafeArchive {
			t.Fatalf("%s: err=%v", name, err)
		}
	}
}

func TestConfigRefusesUnsafeSettings(t *testing.T) {
	good := Config{GitDir: "/a", WorkRoot: "/b", SSHKey: "/c", KnownHosts: "/d", Identity: testIdentity, MaxFiles: 1, MaxPatchBytes: 1}
	if err := good.validate(); err != nil {
		t.Fatalf("good config: %v", err)
	}
	for name, mutate := range map[string]func(*Config){
		"relative path":    func(c *Config) { c.SSHKey = "key" },
		"shell in path":    func(c *Config) { c.SSHKey = "/k; rm -rf /" },
		"space in path":    func(c *Config) { c.GitDir = "/a b" },
		"person identity":  func(c *Config) { c.Identity = Identity{Name: "Staggerr", Email: "x@example.com"} },
		"zero file bound":  func(c *Config) { c.MaxFiles = 0 },
		"zero patch bound": func(c *Config) { c.MaxPatchBytes = 0 },
	} {
		c := good
		mutate(&c)
		if CodeOf(c.validate()) != CodeInvalidConfig {
			t.Fatalf("%s: accepted", name)
		}
	}
}
