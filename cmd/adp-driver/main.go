// Command adp-driver runs ADP's thin driver on its host.
//
//	adp-driver capture -config FILE   print the implement-profile boundary proof
//	adp-driver run     -config FILE   deliver at most one labelled Issue, then exit
//
// run is meant for a systemd timer under the dedicated adp user. It exits 0
// when there was nothing to do or the delivery went green, and non-zero
// otherwise; the run record and a comment on the Issue say why.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/stagger-labs/adp/internal/adp/change"
	"github.com/stagger-labs/adp/internal/adp/driver"
	"github.com/stagger-labs/adp/internal/adp/ghapp"
	"github.com/stagger-labs/adp/internal/adp/providertransport"
	"github.com/stagger-labs/adp/internal/adp/runrecord"
)

// duration reads "30m"-style JSON strings.
type duration time.Duration

func (d *duration) UnmarshalJSON(data []byte) error {
	var text string
	if err := json.Unmarshal(data, &text); err != nil {
		return err
	}
	parsed, err := time.ParseDuration(text)
	*d = duration(parsed)
	return err
}

// config is the host's activation file. It names files, never holds secrets.
type config struct {
	Transport struct {
		Host                  string   `json:"host"`
		DockerCLIPath         string   `json:"docker_cli_path"`
		DockerCLIDigest       string   `json:"docker_cli_digest"`
		DockerHost            string   `json:"docker_host"`
		EngineID              string   `json:"engine_id"`
		ImageID               string   `json:"image_id"`
		NetworkID             string   `json:"network_id"`
		ProviderKeyFile       string   `json:"provider_key_file"`
		CredentialFingerprint string   `json:"credential_fingerprint"`
		KeyRotateBy           string   `json:"key_rotate_by"`
		PidsLimit             int64    `json:"pids_limit"`
		MemoryBytes           int64    `json:"memory_bytes"`
		CPULimit              float64  `json:"cpu_limit"`
		BoundaryProofDigest   string   `json:"boundary_proof_digest"`
		ToolAllowlist         []string `json:"tool_allowlist"`
		ObserveRoot           string   `json:"observe_root"`
		StateDir              string   `json:"state_dir"`
		WorkRoot              string   `json:"work_root"`
		ImplementProofDigest  string   `json:"implement_boundary_proof_digest"`
		MaxOutputBytes        int      `json:"max_output_bytes"`
		MaxContextBytes       int      `json:"max_context_bytes"`
	} `json:"transport"`
	GitHub struct {
		AppID          int64  `json:"app_id"`
		InstallationID int64  `json:"installation_id"`
		PrivateKeyFile string `json:"private_key_file"`
		BotName        string `json:"bot_name"`
		BotEmail       string `json:"bot_email"`
	} `json:"github"`
	Git struct {
		GitDir        string `json:"git_dir"`
		SSHKey        string `json:"ssh_key"`
		KnownHosts    string `json:"known_hosts"`
		MaxFiles      int    `json:"max_files"`
		MaxPatchBytes int    `json:"max_patch_bytes"`
	} `json:"git"`
	Driver struct {
		Label        string   `json:"label"`
		Topic        string   `json:"topic"`
		MaxTurns     int      `json:"max_turns"`
		TaskDeadline duration `json:"task_deadline"`
		CheckTimeout duration `json:"check_timeout"`
		PollInterval duration `json:"poll_interval"`
	} `json:"driver"`
	RunRecord string `json:"run_record"`
}

func load(path string) (config, error) {
	var cfg config
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("config: %w", err)
	}
	return cfg, nil
}

func (cfg config) transport(forCapture bool) (providertransport.Config, error) {
	t := cfg.Transport
	rotate, err := time.Parse(time.RFC3339, t.KeyRotateBy)
	if err != nil {
		return providertransport.Config{}, errors.New("config: key_rotate_by must be RFC 3339")
	}
	out := providertransport.Config{
		Host: providertransport.HostClass(t.Host), DockerCLIPath: t.DockerCLIPath, DockerCLIDigest: t.DockerCLIDigest,
		DockerHost: t.DockerHost, EngineID: t.EngineID, ImageID: t.ImageID, NetworkID: t.NetworkID,
		ProviderKeyFile: t.ProviderKeyFile, CredentialFingerprint: t.CredentialFingerprint, KeyRotateBy: rotate,
		PidsLimit: t.PidsLimit, MemoryBytes: t.MemoryBytes, CPULimit: t.CPULimit,
		BoundaryProofDigest: t.BoundaryProofDigest, ToolAllowlist: t.ToolAllowlist,
		DispatchableRoles: []string{"Implementer"}, WorkspaceRoots: []string{t.ObserveRoot}, StateDir: t.StateDir,
		PerTaskDeadline: time.Duration(cfg.Driver.TaskDeadline), MaxOutputBytes: t.MaxOutputBytes, MaxContextBytes: t.MaxContextBytes,
		Implement: providertransport.ImplementConfig{Enabled: true, WorkspaceRoot: t.WorkRoot, BoundaryProofDigest: t.ImplementProofDigest},
	}
	if forCapture {
		out.BoundaryProofDigest, out.CredentialFingerprint, out.Implement.BoundaryProofDigest = "", "", ""
	}
	return out, nil
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	flags := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	path := flags.String("config", "", "activation file")
	_ = flags.Parse(os.Args[2:])
	if *path == "" {
		usage()
	}
	cfg, err := load(*path)
	if err != nil {
		fatal(err)
	}
	switch os.Args[1] {
	case "capture":
		capture(cfg)
	case "run":
		os.Exit(run(cfg))
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: adp-driver capture|run -config FILE")
	os.Exit(2)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "adp-driver:", err)
	os.Exit(1)
}

// capture prints both boundary proofs and the credential fingerprint the
// operator records in the activation file. It runs the canary, not the agent.
func capture(cfg config) {
	transport, err := cfg.transport(true)
	if err != nil {
		fatal(err)
	}
	observe, err := providertransport.CaptureProbeProfile(transport, providertransport.ProfileObserve)
	if err != nil {
		fatal(err)
	}
	implement, err := providertransport.CaptureProbeProfile(transport, providertransport.ProfileImplement)
	if err != nil {
		fatal(err)
	}
	_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"observe": observe, "implement": implement})
}

func run(cfg config) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	transport, err := cfg.transport(false)
	if err != nil {
		fatal(err)
	}
	adapter, err := providertransport.New(transport)
	if err != nil {
		fatal(err)
	}
	defer adapter.Close()

	key, err := os.ReadFile(cfg.GitHub.PrivateKeyFile)
	if err != nil {
		fatal(errors.New("the App private key could not be read"))
	}
	github, err := ghapp.New(ghapp.Config{AppID: cfg.GitHub.AppID, InstallationID: cfg.GitHub.InstallationID, PrivateKeyPEM: key})
	if err != nil {
		fatal(err)
	}
	defer func() { _ = github.Close(context.WithoutCancel(ctx)) }()

	changes, err := change.New(change.Config{
		GitDir: cfg.Git.GitDir, WorkRoot: cfg.Transport.WorkRoot, SSHKey: cfg.Git.SSHKey, KnownHosts: cfg.Git.KnownHosts,
		Identity: change.Identity{Name: cfg.GitHub.BotName, Email: cfg.GitHub.BotEmail},
		MaxFiles: cfg.Git.MaxFiles, MaxPatchBytes: cfg.Git.MaxPatchBytes,
	})
	if err != nil {
		fatal(err)
	}

	d, err := driver.New(driver.Settings{
		Label: cfg.Driver.Label, Topic: cfg.Driver.Topic, Provider: "claude-code", MaxTurns: cfg.Driver.MaxTurns,
		TaskDeadline: time.Duration(cfg.Driver.TaskDeadline), CheckTimeout: time.Duration(cfg.Driver.CheckTimeout),
		PollInterval: time.Duration(cfg.Driver.PollInterval),
	}, adapter, github, changes, runrecord.Open(cfg.RunRecord))
	if err != nil {
		fatal(err)
	}
	outcome, err := d.RunOnce(ctx)
	_ = json.NewEncoder(os.Stdout).Encode(outcome)
	if err != nil {
		fmt.Fprintln(os.Stderr, "adp-driver:", err)
		return 1
	}
	if outcome.Issue != 0 && outcome.Outcome != runrecord.Green {
		return 1
	}
	return 0
}
