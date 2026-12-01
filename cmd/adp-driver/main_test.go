package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTheExampleConfigLoadsAndMaps(t *testing.T) {
	cfg, err := load("example.json")
	if err != nil {
		t.Fatal(err)
	}
	transport, err := cfg.transport(false)
	if err != nil {
		t.Fatal(err)
	}
	if !transport.Implement.Enabled || transport.Implement.WorkspaceRoot != "/home/adp/work" ||
		transport.PerTaskDeadline != 30*time.Minute || len(transport.DispatchableRoles) != 1 {
		t.Fatalf("transport = %+v", transport)
	}
	capture, _ := cfg.transport(true)
	if capture.BoundaryProofDigest != "" || capture.Implement.BoundaryProofDigest != "" || capture.CredentialFingerprint != "" {
		t.Fatal("capture kept a recorded proof")
	}
}

func TestUnknownConfigFieldsAreRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.json")
	if err := os.WriteFile(path, []byte(`{"driver":{"lable":"x"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := load(path); err == nil {
		t.Fatal("a misspelt field was accepted")
	}
}
