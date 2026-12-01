// Package runrecord keeps one durable line per driver attempt, so a delivery
// can be traced from Issue to checks without trusting the agent's own report,
// and a later Mesh view can replay it.
//
// The store is an append-only JSON Lines file. One attempt may append several
// records as it advances; the last record of an attempt is its current state.
package runrecord

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
)

// Outcome is where an attempt ended, or "running".
type Outcome string

const (
	Running Outcome = "running"
	Green   Outcome = "green"
	Red     Outcome = "red"
	Blocked Outcome = "blocked"
	Failed  Outcome = "failed"
)

// Record is one state of one attempt. Fields hold identifiers and typed codes
// only: no provider text, no credential.
type Record struct {
	Time     time.Time `json:"time"`
	Issue    int       `json:"issue"`
	Attempt  string    `json:"attempt"`
	Provider string    `json:"provider,omitempty"`
	Base     string    `json:"base,omitempty"`
	Branch   string    `json:"branch,omitempty"`
	Commits  []string  `json:"commits,omitempty"`
	Pull     int       `json:"pull,omitempty"`
	PullURL  string    `json:"pull_url,omitempty"`
	// Checks maps each required check to its conclusion at record time.
	Checks  map[string]string `json:"checks,omitempty"`
	Repairs int               `json:"repairs"`
	// Interventions counts manual steps a person took for this attempt.
	Interventions int     `json:"interventions"`
	Outcome       Outcome `json:"outcome"`
	// Code is the typed refusal or failure code when Outcome is not green.
	Code string `json:"code,omitempty"`
}

// Store appends records to one file.
type Store struct {
	path string
	mu   sync.Mutex
}

// Open returns a store at path. The file is created on first append, 0600,
// because it names branches and Pull Requests of a private repository.
func Open(path string) *Store { return &Store{path: path} }

// Append writes one record and syncs it before returning, so a crash after
// Append never loses the step the record describes.
func (s *Store) Append(record Record) error {
	if record.Issue <= 0 || record.Attempt == "" || record.Outcome == "" {
		return errors.New("a run record needs an Issue, an attempt and an outcome")
	}
	if record.Time.IsZero() {
		record.Time = time.Now().UTC()
	}
	line, err := json.Marshal(record)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	file, err := os.OpenFile(s.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("the run record could not be opened: %w", err)
	}
	// A crash mid-append leaves a torn line; start on a fresh line so the
	// torn one stays the only casualty.
	if info, err := file.Stat(); err == nil && info.Size() > 0 && !endsWithNewline(s.path, info.Size()) {
		line = append([]byte{'\n'}, line...)
	}
	if _, err := file.Write(append(line, '\n')); err != nil {
		_ = file.Close()
		return fmt.Errorf("the run record could not be written: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("the run record could not be synced: %w", err)
	}
	return file.Close()
}

func endsWithNewline(path string, size int64) bool {
	file, err := os.Open(path)
	if err != nil {
		return true
	}
	defer file.Close()
	last := make([]byte, 1)
	if _, err := file.ReadAt(last, size-1); err != nil {
		return true
	}
	return last[0] == '\n'
}

// Latest returns the last record of every attempt, in first-seen order, and
// the number of malformed lines it skipped. A crash mid-append leaves one torn
// line; the count keeps that visible instead of failing every later read.
func (s *Store) Latest() ([]Record, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	file, err := os.Open(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	defer file.Close()
	var order []string
	latest := map[string]Record{}
	skipped := 0
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for scanner.Scan() {
		var record Record
		if err := json.Unmarshal(scanner.Bytes(), &record); err != nil || record.Issue <= 0 || record.Attempt == "" {
			skipped++
			continue
		}
		key := fmt.Sprintf("%d/%s", record.Issue, record.Attempt)
		if _, seen := latest[key]; !seen {
			order = append(order, key)
		}
		latest[key] = record
	}
	if err := scanner.Err(); err != nil {
		return nil, skipped, err
	}
	records := make([]Record, 0, len(order))
	for _, key := range order {
		records = append(records, latest[key])
	}
	return records, skipped, nil
}
