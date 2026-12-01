package runrecord

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAppendAndLatest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runs.jsonl")
	store := Open(path)
	if records, skipped, err := store.Latest(); err != nil || records != nil || skipped != 0 {
		t.Fatalf("empty store: %v %d %v", records, skipped, err)
	}
	steps := []Record{
		{Issue: 7, Attempt: "a1", Outcome: Running},
		{Issue: 8, Attempt: "a1", Outcome: Running},
		{Issue: 7, Attempt: "a1", Outcome: Green, Pull: 9, Commits: []string{"c1"}, Checks: map[string]string{"go": "success"}},
	}
	for _, step := range steps {
		if err := store.Append(step); err != nil {
			t.Fatal(err)
		}
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, err = %v", info.Mode().Perm(), err)
	}
	records, skipped, err := store.Latest()
	if err != nil || skipped != 0 {
		t.Fatal(err, skipped)
	}
	if len(records) != 2 || records[0].Issue != 7 || records[0].Outcome != Green || records[0].Pull != 9 ||
		records[1].Issue != 8 || records[1].Outcome != Running || records[0].Time.IsZero() {
		t.Fatalf("latest = %+v", records)
	}
}

func TestAppendRefusesAnUnkeyedRecord(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "runs.jsonl"))
	for _, bad := range []Record{{Attempt: "a", Outcome: Running}, {Issue: 1, Outcome: Running}, {Issue: 1, Attempt: "a"}} {
		if store.Append(bad) == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
}

func TestATornLineIsSkippedAndCounted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runs.jsonl")
	store := Open(path)
	if err := store.Append(Record{Issue: 1, Attempt: "a", Outcome: Running}); err != nil {
		t.Fatal(err)
	}
	file, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	_, _ = file.WriteString(`{"issue":1,"att`)
	_ = file.Close()
	// The next append after a crash starts a fresh line, so only the torn
	// line is lost.
	if err := store.Append(Record{Issue: 2, Attempt: "b", Outcome: Running}); err != nil {
		t.Fatal(err)
	}
	records, skipped, err := store.Latest()
	if err != nil || skipped != 1 || len(records) != 2 || records[1].Issue != 2 {
		t.Fatalf("records=%+v skipped=%d err=%v", records, skipped, err)
	}
}
