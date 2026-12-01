package agentcontract

import (
	"encoding/json"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

type contractFixture struct {
	Descriptor  AdapterDescriptor `json:"descriptor"`
	Request     TaskRequest       `json:"request"`
	Observation Observation       `json:"observation"`
}

func TestValidFixturePinsCanonicalContract(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "valid-v1.json"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var fixture contractFixture
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	if fixture.Descriptor.SchemaVersion != SchemaVersion ||
		fixture.Request.SchemaVersion != SchemaVersion ||
		fixture.Observation.Snapshot.SchemaVersion != SchemaVersion {
		t.Fatal("fixture does not use the current agent-contract schema")
	}
	got, err := json.MarshalIndent(fixture, "", "  ")
	if err != nil {
		t.Fatalf("marshal fixture: %v", err)
	}
	got = append(got, '\n')
	if string(got) != string(data) {
		t.Fatalf("fixture is not canonical:\n--- got ---\n%s\n--- want ---\n%s", got, data)
	}
}

func TestStateAndErrorFixturesPinInterruptedAndUnsupportedSemantics(t *testing.T) {
	var snapshot TaskSnapshot
	assertCanonicalJSONFixture(t, "interrupted-v1.json", &snapshot)
	if snapshot.SchemaVersion != SchemaVersion || snapshot.State != TaskStateInputRequired || snapshot.TerminalError != nil {
		t.Fatalf("unexpected interrupted snapshot: %+v", snapshot)
	}
	if snapshot.Interaction == nil || snapshot.Interaction.ID == snapshot.Handle.TaskID {
		t.Fatalf("interaction is missing or replaced task identity: %+v", snapshot)
	}

	var envelope ErrorEnvelope
	assertCanonicalJSONFixture(t, "unsupported-error-v1.json", &envelope)
	if envelope.Category != ErrorUnsupported || envelope.Retryable {
		t.Fatalf("unexpected unsupported error: %+v", envelope)
	}
}

func TestTaskAndErrorVocabulariesArePinned(t *testing.T) {
	assertVocabulary(t, []TaskState{
		TaskStateSubmitted,
		TaskStateWorking,
		TaskStateInputRequired,
		TaskStateAuthRequired,
		TaskStateCompleted,
		TaskStateFailed,
		TaskStateCancelled,
		TaskStateRejected,
	}, []string{
		"submitted", "working", "input_required", "auth_required",
		"completed", "failed", "cancelled", "rejected",
	})
	assertVocabulary(t, []ErrorCategory{
		ErrorInvalidRequest,
		ErrorUnauthenticated,
		ErrorForbidden,
		ErrorNotFound,
		ErrorUnsupported,
		ErrorConflict,
		ErrorPreconditionFailed,
		ErrorCancelled,
		ErrorTransient,
		ErrorInternal,
	}, []string{
		"invalid_request", "unauthenticated", "forbidden", "not_found",
		"unsupported", "conflict", "precondition_failed", "cancelled",
		"transient", "internal",
	})
}

func TestProtocolWrapperConceptsDoNotOwnWorkflowAuthority(t *testing.T) {
	request := TaskRequest{
		SchemaVersion: SchemaVersion,
		TaskID:        "task-1",
		Workflow:      WorkflowRef{ID: "issue-227", Pointer: "https://github.com/stagger-labs/axiom/issues/227"},
		ExecutionGrant: ExecutionGrant{
			AllowedOperations: []string{"repository_read"},
		},
		Interaction: &InteractionRef{Provider: "acp", ID: "session-opaque"},
	}
	descriptor := AdapterDescriptor{
		SchemaVersion:    SchemaVersion,
		AdapterID:        "a2a-wrapper",
		Version:          "1.0.0",
		ExternalProtocol: &ExternalProtocol{Name: "a2a", Version: "1.0"},
		Features:         []string{"streaming", "cancellation"},
	}

	if request.Workflow.ID == request.Interaction.ID {
		t.Fatal("provider interaction identity replaced workflow authority")
	}
	if reflect.DeepEqual(descriptor.Features, request.ExecutionGrant.AllowedOperations) {
		t.Fatal("advertised capabilities became an execution grant")
	}
	if descriptor.ExternalProtocol.Version == SchemaVersion {
		t.Fatal("external protocol version replaced the persisted ADP schema version")
	}
}

func TestMessagesRemainSeparateFromArtifacts(t *testing.T) {
	events := []TaskEvent{
		{Cursor: 1, Kind: EventMessage, Message: "working"},
		{Cursor: 2, Kind: EventArtifactDelta, ArtifactDelta: &Artifact{ID: "result", Revision: "1", Final: true}},
	}
	if events[0].ArtifactDelta != nil || events[1].Message != "" {
		t.Fatal("communication and task output were conflated")
	}
}

func TestContractPackageHasNoRuntimeImports(t *testing.T) {
	forbidden := map[string]bool{
		"net": true, "net/http": true, "os": true, "os/exec": true,
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "contract.go", nil, parser.ImportsOnly)
	if err != nil {
		t.Fatalf("parse contract.go: %v", err)
	}
	for _, spec := range file.Imports {
		path := strings.Trim(spec.Path.Value, `"`)
		if forbidden[path] {
			t.Fatalf("protocol-neutral contract imports runtime package %q", path)
		}
	}
}

func assertVocabulary[T ~string](t *testing.T, got []T, want []string) {
	t.Helper()
	values := make([]string, len(got))
	for i, value := range got {
		values[i] = string(value)
	}
	if !reflect.DeepEqual(values, want) {
		t.Fatalf("vocabulary = %q, want %q", values, want)
	}
	unique := append([]string(nil), values...)
	sort.Strings(unique)
	for i, value := range unique {
		if value == "" || (i > 0 && value == unique[i-1]) {
			t.Fatalf("vocabulary contains empty or duplicate value %q", value)
		}
	}
}

func assertCanonicalJSONFixture(t *testing.T, name string, target any) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	if err := json.Unmarshal(data, target); err != nil {
		t.Fatalf("decode %s: %v", name, err)
	}
	got, err := json.MarshalIndent(target, "", "  ")
	if err != nil {
		t.Fatalf("marshal %s: %v", name, err)
	}
	got = append(got, '\n')
	if string(got) != string(data) {
		t.Fatalf("%s is not canonical:\n--- got ---\n%s\n--- want ---\n%s", name, got, data)
	}
}
