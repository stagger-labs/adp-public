package providertransport

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// markerState is the durable execution state of one attempt. The three states
// are the held-start protocol: the intent is created before anything else, the
// container identity is bound while only the pinned init is running, and only a
// running marker records that the provider was released.
type markerState string

const (
	// markerIntent is created atomically before any container exists. Its
	// creation is itself the no-second-spawn guard.
	markerIntent markerState = "intent"
	// markerSpawned records the container id while the container is held and the
	// provider has therefore never executed an instruction.
	markerSpawned markerState = "spawned"
	// markerRunning is written after verification and before the provider is
	// released.
	markerRunning markerState = "running"
)

// marker is the durable per-attempt execution record. It is pointer-only: it
// carries identity and an argv digest, never argv itself, environment values,
// prompt content or any secret.
//
// EngineID and ContainerID are the engine-bound identity (E6). The remaining
// process-identity fields belong to the retired Windows controller; they are
// kept so that records written under that schema still decode, and a container
// marker leaves them empty.
type marker struct {
	ID             string      `json:"id"`
	TaskID         string      `json:"task_id"`
	AttemptID      string      `json:"attempt_id"`
	IdempotencyKey string      `json:"idempotency_key"`
	State          markerState `json:"state"`
	ArgvDigest     string      `json:"argv_digest"`
	EngineID       string      `json:"engine_id,omitempty"`
	ContainerID    string      `json:"container_id,omitempty"`
	BootSession    string      `json:"boot_session,omitempty"`
	PID            int         `json:"pid,omitempty"`
	CreationTime   int64       `json:"creation_time,omitempty"`
	CreatedAt      string      `json:"created_at"`
	UpdatedAt      string      `json:"updated_at"`
}

// disposition is the closed vocabulary of recovery outcomes. Every crash window
// of the start protocol resolves to exactly one of these, so no window is left
// to an implicit default.
type disposition string

const (
	// dispositionAbortedBeforeSpawn resolves an intent-only marker: no container
	// was ever running, so the attempt failed before execution.
	dispositionAbortedBeforeSpawn disposition = "aborted-before-spawn"
	// dispositionNeverExecuted resolves a spawned marker whose container is gone
	// or was swept: the container was held and the provider never released.
	dispositionNeverExecuted disposition = "never-executed"
	// dispositionTerminated resolves a running marker whose container is absent:
	// an explicit kill, the stdin lifeline closing, or the provider exiting
	// ended it.
	dispositionTerminated disposition = "terminated"
	// dispositionReconcileOnly is the fail-closed outcome for a state that
	// cannot be proved: a live container the marker does not release, a marker
	// from another engine, or a marker that cannot be read. It never spawns and
	// never terminalizes; the operator reconciles.
	dispositionReconcileOnly disposition = "reconcile-only"
)

// unsupportedHostCode is the typed code retained for hosts whose container
// runtime cannot be bound at all.
const unsupportedHostCode = "provider_transport_unsupported_host"

// errMarkerExists reports that an attempt already has a durable marker, so it
// must never be spawned again.
var errMarkerExists = errors.New("execution marker already exists for this attempt")

// markerStore is the durable marker directory on the operator host. Every
// transition is atomic: the initial state is an exclusive create, and every
// update is a write-temp-then-rename, so a crash can never leave a marker that
// is half-written or that silently regresses.
type markerStore struct{ dir string }

func newMarkerStore(dir string) (*markerStore, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("marker state directory is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create marker state directory: %w", err)
	}
	return &markerStore{dir: dir}, nil
}

// markerID is the deterministic identity of one attempt's marker, and the value
// reported as the provider task id. It is derived from the attempt triple, so a
// replayed start resolves to the same marker rather than creating a second one.
func markerID(taskID, attemptID, idempotencyKey string) string {
	sum := sha256.Sum256([]byte(taskID + "\x00" + attemptID + "\x00" + idempotencyKey))
	return hex.EncodeToString(sum[:])
}

func (s *markerStore) path(id string) string {
	return filepath.Join(s.dir, id+".json")
}

// create writes the initial intent marker with an exclusive create. The
// exclusivity is the guard: if the file already exists, this attempt has been
// started before and must be resolved by recovery, never spawned again.
func (s *markerStore) create(record marker) error {
	payload, err := json.Marshal(record)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(s.path(record.ID), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return errMarkerExists
		}
		return err
	}
	defer func() { _ = file.Close() }()
	if _, err := file.Write(payload); err != nil {
		return err
	}
	return file.Sync()
}

// update atomically replaces a marker. The temporary file is written and synced
// in the same directory before the rename, so the marker is never observed in a
// partially written state.
func (s *markerStore) update(record marker) error {
	payload, err := json.Marshal(record)
	if err != nil {
		return err
	}
	temp, err := os.CreateTemp(s.dir, record.ID+".*.tmp")
	if err != nil {
		return err
	}
	name := temp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err := temp.Write(payload); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(name, s.path(record.ID))
}

// load reads one marker. A marker that exists but cannot be decoded is reported
// as unreadable rather than absent, because "absent" would permit a second
// spawn.
func (s *markerStore) load(id string) (marker, bool, error) {
	data, err := os.ReadFile(s.path(id))
	if errors.Is(err, os.ErrNotExist) {
		return marker{}, false, nil
	}
	if err != nil {
		return marker{}, true, err
	}
	var record marker
	if err := json.Unmarshal(data, &record); err != nil {
		return marker{}, true, fmt.Errorf("execution marker is unreadable: %w", err)
	}
	return record, true, nil
}

// list returns every marker in the state directory, ordered by id so recovery
// is deterministic. An unreadable marker is surfaced as an error: recovery must
// not proceed on a partial view of what may be running.
func (s *markerStore) list() ([]marker, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	var records []marker
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		record, found, err := s.load(id)
		if err != nil {
			return nil, err
		}
		if found {
			records = append(records, record)
		}
	}
	sort.Slice(records, func(i, j int) bool { return records[i].ID < records[j].ID })
	return records, nil
}

func (s *markerStore) remove(id string) error {
	err := os.Remove(s.path(id))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// resolveDisposition decides what a recovered marker means, given whether the
// BOUND engine reports the attempt's container running. It is the single place
// every crash window of the start protocol is answered, so no window can be
// resolved by accident. The boot-session rule of the retired controller never
// applies: a container's absence is proved by the engine, not inferred from a
// restart.
func resolveDisposition(record marker, running bool) disposition {
	switch record.State {
	case markerIntent:
		if running {
			// A held container exists but its identity was never bound. The sweep
			// removes it; until it is gone the state is not provable.
			return dispositionReconcileOnly
		}
		return dispositionAbortedBeforeSpawn
	case markerSpawned:
		if running {
			// The container exists but was never released, so it has executed
			// nothing. The sweep removes it; until it is gone the state is not
			// provable and must not be terminalized.
			return dispositionReconcileOnly
		}
		return dispositionNeverExecuted
	case markerRunning:
		if running {
			// A live container is still the attempt's: observe it, do not
			// terminalize and never spawn a second one.
			return dispositionReconcileOnly
		}
		return dispositionTerminated
	default:
		// An unrecognized state is not a state this protocol can reason about.
		return dispositionReconcileOnly
	}
}

// terminalEnvelope maps a recovery disposition to the typed terminal failure
// the runtime persists. reconcile-only has no envelope by construction: it is
// precisely the outcome that must not terminalize.
func terminalEnvelope(outcome disposition) (agentcontractEnvelope, bool) {
	switch outcome {
	case dispositionAbortedBeforeSpawn:
		return agentcontractEnvelope{
			Code:        "provider_attempt_aborted_before_spawn",
			SafeMessage: "the attempt was interrupted before its container was held",
		}, true
	case dispositionNeverExecuted:
		return agentcontractEnvelope{
			Code:        "provider_attempt_never_executed",
			SafeMessage: "the attempt's container was held and its provider never released",
		}, true
	case dispositionTerminated:
		return agentcontractEnvelope{
			Code:        "provider_attempt_terminated",
			SafeMessage: "the attempt's container is no longer running and produced no terminal result",
		}, true
	default:
		return agentcontractEnvelope{}, false
	}
}

// agentcontractEnvelope is the pointer-only shape marker recovery reports. It
// is converted to the contract envelope at the adapter boundary, which keeps
// this file free of any dependency on observation shapes.
type agentcontractEnvelope struct {
	Code        string
	SafeMessage string
}

func nowStamp(now time.Time) string { return now.UTC().Format(time.RFC3339) }
