package providertransport

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testMarker(id string, state markerState, engineID string) marker {
	now := nowStamp(time.Date(2026, 9, 4, 12, 0, 0, 0, time.UTC))
	record := marker{
		ID: id, TaskID: "task-1", AttemptID: "attempt-1", IdempotencyKey: "start-task-1",
		State: state, ArgvDigest: "sha256:" + strings.Repeat("a", 64), EngineID: engineID,
		CreatedAt: now, UpdatedAt: now,
	}
	if state != markerIntent {
		record.ContainerID = strings.Repeat("1", 64)
	}
	return record
}

// TestMarkerCreateIsTheNoSecondSpawnGuard proves the guard is the atomic create
// itself: once any marker exists for an attempt, a second create is refused, in
// every state. Nothing weaker would prevent a duplicate spawn after a crash.
func TestMarkerCreateIsTheNoSecondSpawnGuard(t *testing.T) {
	for _, state := range []markerState{markerIntent, markerSpawned, markerRunning} {
		t.Run(string(state), func(t *testing.T) {
			store, err := newMarkerStore(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			record := testMarker(markerID("task-1", "attempt-1", "start-task-1"), state, "engine-1")
			if err := store.create(record); err != nil {
				t.Fatalf("first create: %v", err)
			}
			if err := store.create(record); !errors.Is(err, errMarkerExists) {
				t.Fatalf("second create err=%v, want errMarkerExists", err)
			}
		})
	}
}

// TestMarkerTransitionsAreAtomicAndDurable walks the held-start protocol and
// proves each state is readable exactly as written, including the engine-bound
// container identity recorded while the provider is still held.
func TestMarkerTransitionsAreAtomicAndDurable(t *testing.T) {
	dir := t.TempDir()
	store, err := newMarkerStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	id := markerID("task-1", "attempt-1", "start-task-1")
	record := testMarker(id, markerIntent, "engine-1")
	if err := store.create(record); err != nil {
		t.Fatal(err)
	}
	loaded, found, err := store.load(id)
	if err != nil || !found || loaded.State != markerIntent || loaded.ContainerID != "" || loaded.EngineID != "engine-1" {
		t.Fatalf("intent marker=%+v found=%v err=%v", loaded, found, err)
	}

	record.State, record.ContainerID = markerSpawned, strings.Repeat("2", 64)
	if err := store.update(record); err != nil {
		t.Fatal(err)
	}
	loaded, _, _ = store.load(id)
	if loaded.State != markerSpawned || loaded.ContainerID != strings.Repeat("2", 64) || loaded.EngineID != "engine-1" {
		t.Fatalf("spawned marker=%+v", loaded)
	}

	record.State = markerRunning
	if err := store.update(record); err != nil {
		t.Fatal(err)
	}
	loaded, _, _ = store.load(id)
	if loaded.State != markerRunning || loaded.ContainerID != strings.Repeat("2", 64) {
		t.Fatalf("running marker=%+v", loaded)
	}

	// No temporary file may survive an update.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".tmp") {
			t.Fatalf("update left a temporary file: %s", entry.Name())
		}
	}
}

// TestMarkerSchemaIsPointerOnlyAndStillDecodesLegacyRecords proves the marker
// carries identity but never a secret, an environment value or argv, and that a
// record written under the retired process-identity schema still decodes.
func TestMarkerSchemaIsPointerOnlyAndStillDecodesLegacyRecords(t *testing.T) {
	record := testMarker("id", markerRunning, "engine-1")
	payload, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	text := string(payload)
	for _, forbidden := range []string{"boot_session", "\"pid\"", "creation_time", "env", "prompt", "token", "secret", "api_key"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("a container marker carries %q: %s", forbidden, text)
		}
	}
	for _, required := range []string{`"engine_id":"engine-1"`, `"container_id":`} {
		if !strings.Contains(text, required) {
			t.Fatalf("marker lost %s: %s", required, text)
		}
	}
	legacy := `{"id":"x","task_id":"t","attempt_id":"a","idempotency_key":"k","state":"running","argv_digest":"d","boot_session":"boot-1","pid":7,"creation_time":9,"created_at":"c","updated_at":"u"}`
	var decoded marker
	if err := json.Unmarshal([]byte(legacy), &decoded); err != nil || decoded.PID != 7 || decoded.EngineID != "" {
		t.Fatalf("legacy decode = %+v err=%v", decoded, err)
	}
}

// TestMarkerUnreadableIsNotAbsent proves the one distinction that keeps the
// guard sound: a marker that exists but cannot be decoded must be reported as
// present-and-broken, because reporting it absent would permit a second spawn.
func TestMarkerUnreadableIsNotAbsent(t *testing.T) {
	dir := t.TempDir()
	store, err := newMarkerStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	id := markerID("task-1", "attempt-1", "start-task-1")
	if err := os.WriteFile(filepath.Join(dir, id+".json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, found, err := store.load(id)
	if !found || err == nil {
		t.Fatalf("unreadable marker found=%v err=%v, want found with an error", found, err)
	}
	if _, err := store.list(); err == nil {
		t.Fatal("listing must fail rather than present a partial view of what may be running")
	}
}

// TestResolveDispositionCoversEveryCrashWindow is the heart of the recovery
// contract: every window of the start protocol resolves to exactly one named
// disposition, and the unprovable states resolve reconcile-only rather than to
// a terminal outcome or a respawn.
func TestResolveDispositionCoversEveryCrashWindow(t *testing.T) {
	for _, test := range []struct {
		name    string
		state   markerState
		running bool
		want    disposition
	}{
		{"intent only, no container was ever held", markerIntent, false, dispositionAbortedBeforeSpawn},
		{"intent with a held container whose identity was never bound", markerIntent, true, dispositionReconcileOnly},
		{"spawned but gone: held, never released", markerSpawned, false, dispositionNeverExecuted},
		{"spawned and still running: unprovable until swept", markerSpawned, true, dispositionReconcileOnly},
		{"running and gone: kill, lifeline or exit", markerRunning, false, dispositionTerminated},
		{"running and live: still this attempt's container", markerRunning, true, dispositionReconcileOnly},
		{"unrecognized state", markerState("weird"), false, dispositionReconcileOnly},
	} {
		t.Run(test.name, func(t *testing.T) {
			record := testMarker("id", test.state, "engine-1")
			if got := resolveDisposition(record, test.running); got != test.want {
				t.Fatalf("disposition = %q, want %q", got, test.want)
			}
		})
	}
}

// TestReconcileOnlyNeverTerminalizes proves the fail-closed half: the two
// unprovable dispositions produce no terminal envelope at all, so no code path
// can terminalize an attempt whose state was never established.
func TestReconcileOnlyNeverTerminalizes(t *testing.T) {
	if _, ok := terminalEnvelope(dispositionReconcileOnly); ok {
		t.Fatal("reconcile-only must not yield a terminal envelope")
	}
	for _, outcome := range []disposition{
		dispositionAbortedBeforeSpawn, dispositionNeverExecuted, dispositionTerminated,
	} {
		envelope, ok := terminalEnvelope(outcome)
		if !ok || envelope.Code == "" || envelope.SafeMessage == "" {
			t.Fatalf("%q must yield a typed terminal envelope, got %+v", outcome, envelope)
		}
		contract, ok := RecoveryEnvelope(outcome)
		if !ok || contract.Code != envelope.Code {
			t.Fatalf("%q contract envelope = %+v", outcome, contract)
		}
	}
	if _, ok := RecoveryEnvelope(dispositionReconcileOnly); ok {
		t.Fatal("reconcile-only must not yield a contract envelope")
	}
}

// TestMarkerIDIsDeterministicPerAttempt proves a replayed start resolves to the
// same marker — which is what makes the create-based guard catch it — and that
// different attempts never collide.
func TestMarkerIDIsDeterministicPerAttempt(t *testing.T) {
	first := markerID("task-1", "attempt-1", "start-task-1")
	if first != markerID("task-1", "attempt-1", "start-task-1") {
		t.Fatal("marker id is not deterministic for one attempt")
	}
	for _, other := range []string{
		markerID("task-2", "attempt-1", "start-task-1"),
		markerID("task-1", "attempt-2", "start-task-1"),
		markerID("task-1", "attempt-1", "start-task-1/retry/2"),
	} {
		if other == first {
			t.Fatal("distinct attempts collided on one marker id")
		}
	}
}
