package writeguard

import (
	"errors"
	"strings"
	"testing"
)

const sha = "19b601d9ad375ed54c1eb3e7d41f0ae54d9039d6"

func valid() Push {
	return Push{Repository: Repository, Issue: 2, Branch: "feature/2-thin-driver", Commit: sha}
}

func TestRefspecAllowsTheCanonicalPush(t *testing.T) {
	got, err := Refspec(valid())
	if err != nil {
		t.Fatalf("unexpected refusal: %v", err)
	}
	want := sha + ":refs/heads/feature/2-thin-driver"
	if got != want {
		t.Fatalf("refspec = %q, want %q", got, want)
	}
}

func TestValidateRefusesEveryOtherTarget(t *testing.T) {
	cases := []struct {
		name string
		edit func(*Push)
		code string
	}{
		{"other repository", func(p *Push) { p.Repository = "example/other" }, "invalid_repository"},
		{"repository case", func(p *Push) { p.Repository = "Stagger-Labs/adp" }, "invalid_repository"},
		{"empty repository", func(p *Push) { p.Repository = "" }, "invalid_repository"},
		{"zero issue", func(p *Push) { p.Issue = 0 }, "invalid_issue"},
		{"negative issue", func(p *Push) { p.Issue = -2 }, "invalid_issue"},
		{"short commit", func(p *Push) { p.Commit = "19b601d" }, "invalid_commit"},
		{"uppercase commit", func(p *Push) { p.Commit = strings.ToUpper(sha) }, "invalid_commit"},
		{"empty commit means delete", func(p *Push) { p.Commit = "" }, "invalid_commit"},
		{"symbolic commit", func(p *Push) { p.Commit = "HEAD" }, "invalid_commit"},
		{"missing branch", func(p *Push) { p.Branch = "" }, "missing_branch"},
		{"main", func(p *Push) { p.Branch = "main" }, "protected_branch"},
		{"HEAD", func(p *Push) { p.Branch = "HEAD" }, "protected_branch"},
		{"ref path main", func(p *Push) { p.Branch = "refs/heads/main" }, "malformed_branch"},
		{"heads path", func(p *Push) { p.Branch = "heads/feature/2-x" }, "malformed_branch"},
		{"force marker", func(p *Push) { p.Branch = "+feature/2-x" }, "malformed_branch"},
		{"refspec colon", func(p *Push) { p.Branch = "feature/2-x:main" }, "malformed_branch"},
		{"wildcard", func(p *Push) { p.Branch = "feature/2-*" }, "malformed_branch"},
		{"dot dot", func(p *Push) { p.Branch = "feature/2-a..b" }, "malformed_branch"},
		{"double slash", func(p *Push) { p.Branch = "feature//2-x" }, "malformed_branch"},
		{"trailing slash", func(p *Push) { p.Branch = "feature/2-x/" }, "malformed_branch"},
		{"lock suffix", func(p *Push) { p.Branch = "feature/2-x.lock" }, "malformed_branch"},
		{"reflog syntax", func(p *Push) { p.Branch = "feature/2-x@{1}" }, "malformed_branch"},
		{"whitespace", func(p *Push) { p.Branch = "feature/2-x " }, "malformed_branch"},
		{"backslash", func(p *Push) { p.Branch = `feature\2-x` }, "malformed_branch"},
		{"other category", func(p *Push) { p.Branch = "bugfix/2-x" }, "unsupported_category"},
		{"release", func(p *Push) { p.Branch = "release/2-x" }, "unsupported_category"},
		{"uppercase topic", func(p *Push) { p.Branch = "feature/2-Thin" }, "malformed_branch"},
		{"no topic", func(p *Push) { p.Branch = "feature/2" }, "malformed_branch"},
		{"nested topic", func(p *Push) { p.Branch = "feature/2-a/b" }, "malformed_branch"},
		{"leading zero issue", func(p *Push) { p.Branch = "feature/02-x" }, "malformed_branch"},
		{"issue mismatch", func(p *Push) { p.Branch = "feature/3-thin-driver" }, "issue_mismatch"},
		{"too long", func(p *Push) { p.Branch = "feature/2-" + strings.Repeat("a", MaxBranchLength) }, "malformed_branch"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := valid()
			tc.edit(&p)
			err := Validate(p)
			var guardErr *Error
			if !errors.As(err, &guardErr) {
				t.Fatalf("Validate(%+v) = %v, want refusal %q", p, err, tc.code)
			}
			if guardErr.Code != tc.code {
				t.Fatalf("code = %q, want %q (%v)", guardErr.Code, tc.code, err)
			}
			if spec, err := Refspec(p); err == nil || spec != "" {
				t.Fatalf("Refspec returned %q, %v for a refused push", spec, err)
			}
		})
	}
}

func TestBranchForBuildsAValidBranch(t *testing.T) {
	branch, err := BranchFor(2, "thin-driver")
	if err != nil {
		t.Fatalf("unexpected refusal: %v", err)
	}
	if branch != "feature/2-thin-driver" {
		t.Fatalf("branch = %q", branch)
	}
	if err := Validate(Push{Repository: Repository, Issue: 2, Branch: branch, Commit: sha}); err != nil {
		t.Fatalf("BranchFor output does not validate: %v", err)
	}
}

func TestBranchForRefusesBadInput(t *testing.T) {
	for _, tc := range []struct {
		issue int
		topic string
	}{
		{0, "x"}, {2, ""}, {2, "Thin"}, {2, "a--b"}, {2, "-a"}, {2, "a/b"}, {2, strings.Repeat("a", MaxBranchLength)},
	} {
		if branch, err := BranchFor(tc.issue, tc.topic); err == nil {
			t.Fatalf("BranchFor(%d, %q) = %q, want refusal", tc.issue, tc.topic, branch)
		}
	}
}
