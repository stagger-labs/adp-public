// Package agentcontract defines the provider-neutral boundary between ADP and
// coding-agent execution adapters. It is data-only apart from the Adapter
// interface: transport, provider SDK, process, network, and persistence details
// belong outside this package.
package agentcontract

import "context"

// SchemaVersion identifies the persisted ADP agent-adapter contract.
const SchemaVersion = "adp.agent-contract/v1"

// TaskState is the provider-neutral lifecycle of one logical delegation.
type TaskState string

const (
	TaskStateSubmitted     TaskState = "submitted"
	TaskStateWorking       TaskState = "working"
	TaskStateInputRequired TaskState = "input_required"
	TaskStateAuthRequired  TaskState = "auth_required"
	TaskStateCompleted     TaskState = "completed"
	TaskStateFailed        TaskState = "failed"
	TaskStateCancelled     TaskState = "cancelled"
	TaskStateRejected      TaskState = "rejected"
)

// ErrorCategory is the stable ADP classification exposed to orchestration.
type ErrorCategory string

const (
	ErrorInvalidRequest     ErrorCategory = "invalid_request"
	ErrorUnauthenticated    ErrorCategory = "unauthenticated"
	ErrorForbidden          ErrorCategory = "forbidden"
	ErrorNotFound           ErrorCategory = "not_found"
	ErrorUnsupported        ErrorCategory = "unsupported"
	ErrorConflict           ErrorCategory = "conflict"
	ErrorPreconditionFailed ErrorCategory = "precondition_failed"
	ErrorCancelled          ErrorCategory = "cancelled"
	ErrorTransient          ErrorCategory = "transient"
	ErrorInternal           ErrorCategory = "internal"
)

// TaskEventKind separates communication and progress from durable task output.
type TaskEventKind string

const (
	EventStatus        TaskEventKind = "status"
	EventProgress      TaskEventKind = "progress"
	EventMessage       TaskEventKind = "message"
	EventArtifactDelta TaskEventKind = "artifact_delta"
)

// ExternalProtocol identifies an optional protocol implemented by an adapter.
// Its version is independent from SchemaVersion and AdapterDescriptor.Version.
type ExternalProtocol struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// AdapterDescriptor advertises execution features. Advertised capabilities do
// not grant permission; each TaskRequest carries a separate ExecutionGrant.
type AdapterDescriptor struct {
	SchemaVersion         string            `json:"schema_version"`
	AdapterID             string            `json:"adapter_id"`
	Version               string            `json:"version"`
	ExternalProtocol      *ExternalProtocol `json:"external_protocol,omitempty"`
	Features              []string          `json:"features"`
	InputMediaTypes       []string          `json:"input_media_types"`
	OutputMediaTypes      []string          `json:"output_media_types"`
	AuthenticationMethods []string          `json:"authentication_methods"`
	ResumeSupported       bool              `json:"resume_supported"`
}

// WorkflowRef points to the governed ADP workflow. Provider task or session
// identifiers never replace this durable workflow identity.
type WorkflowRef struct {
	ID      string `json:"id"`
	Pointer string `json:"pointer"`
}

// ResourcePointer identifies input without copying an authoritative body into
// the adapter contract.
type ResourcePointer struct {
	URI       string `json:"uri"`
	MediaType string `json:"media_type,omitempty"`
	Digest    string `json:"digest,omitempty"`
}

// ExecutionGrant is the task-specific permission and resource boundary. It is
// intentionally distinct from provider capabilities.
type ExecutionGrant struct {
	AllowedOperations []string `json:"allowed_operations"`
	WorkspaceRoots    []string `json:"workspace_roots"`
	NetworkPolicy     string   `json:"network_policy"`
}

// Budget is enforced outside provider reasoning.
type Budget struct {
	MaxTurns           int   `json:"max_turns,omitempty"`
	MaxDurationSeconds int64 `json:"max_duration_seconds,omitempty"`
}

// InteractionRef is optional opaque provider context. It is never durable ADP
// workflow authority and recovery must not depend on it.
type InteractionRef struct {
	Provider string `json:"provider"`
	ID       string `json:"id"`
}

// TaskRequest delegates one logical unit of work to an adapter.
type TaskRequest struct {
	SchemaVersion    string            `json:"schema_version"`
	TaskID           string            `json:"task_id"`
	Workflow         WorkflowRef       `json:"workflow"`
	Role             string            `json:"role"`
	Inputs           []ResourcePointer `json:"inputs"`
	RequiredFeatures []string          `json:"required_features"`
	ExecutionGrant   ExecutionGrant    `json:"execution_grant"`
	Budget           Budget            `json:"budget"`
	Deadline         string            `json:"deadline,omitempty"`
	IdempotencyKey   string            `json:"idempotency_key"`
	Interaction      *InteractionRef   `json:"interaction,omitempty"`
}

// TaskHandle binds one logical task to one immutable provider attempt.
type TaskHandle struct {
	TaskID         string `json:"task_id"`
	AttemptID      string `json:"attempt_id"`
	ProviderTaskID string `json:"provider_task_id,omitempty"`
}

// Artifact is task output, distinct from progress or conversational messages.
type Artifact struct {
	ID            string            `json:"id"`
	Revision      string            `json:"revision"`
	MediaType     string            `json:"media_type"`
	URI           string            `json:"uri,omitempty"`
	InlineContent string            `json:"inline_content,omitempty"`
	Digest        string            `json:"digest,omitempty"`
	Final         bool              `json:"final"`
	Metadata      map[string]string `json:"metadata,omitempty"`
}

// ErrorEnvelope is safe for orchestration and durable evidence. Provider
// diagnostics remain behind the redacted pointer.
type ErrorEnvelope struct {
	Code              string        `json:"code"`
	Category          ErrorCategory `json:"category"`
	Retryable         bool          `json:"retryable"`
	SafeMessage       string        `json:"safe_message"`
	ProviderCode      string        `json:"provider_code,omitempty"`
	DiagnosticPointer string        `json:"diagnostic_pointer,omitempty"`
}

// TaskSnapshot is the latest observed state of one attempt.
type TaskSnapshot struct {
	SchemaVersion string          `json:"schema_version"`
	Handle        TaskHandle      `json:"handle"`
	State         TaskState       `json:"state"`
	Interaction   *InteractionRef `json:"interaction,omitempty"`
	EventCursor   int64           `json:"event_cursor"`
	Artifacts     []Artifact      `json:"artifacts"`
	TerminalError *ErrorEnvelope  `json:"terminal_error,omitempty"`
	SubmittedAt   string          `json:"submitted_at"`
	UpdatedAt     string          `json:"updated_at"`
	CompletedAt   string          `json:"completed_at,omitempty"`
}

// Progress is a bounded provider-neutral progress observation.
type Progress struct {
	Completed int64  `json:"completed"`
	Total     int64  `json:"total,omitempty"`
	Unit      string `json:"unit,omitempty"`
}

// TaskEvent is monotonically ordered within an attempt. Message is
// non-authoritative communication; ArtifactDelta carries output changes.
type TaskEvent struct {
	Cursor        int64             `json:"cursor"`
	Kind          TaskEventKind     `json:"kind"`
	Timestamp     string            `json:"timestamp"`
	State         TaskState         `json:"state,omitempty"`
	Progress      *Progress         `json:"progress,omitempty"`
	Message       string            `json:"message,omitempty"`
	ArtifactDelta *Artifact         `json:"artifact_delta,omitempty"`
	ProviderMeta  map[string]string `json:"provider_meta,omitempty"`
}

// Observation composes the latest snapshot with ordered events after a cursor.
type Observation struct {
	Snapshot TaskSnapshot `json:"snapshot"`
	Events   []TaskEvent  `json:"events"`
}

// CloseResult records cleanup of optional provider interaction state.
type CloseResult struct {
	Closed bool           `json:"closed"`
	Error  *ErrorEnvelope `json:"error,omitempty"`
}

// AdapterError preserves a structured ADP error across a transport boundary.
type AdapterError struct {
	Envelope ErrorEnvelope
}

func (e *AdapterError) Error() string {
	return e.Envelope.SafeMessage
}

// Adapter is transport-neutral. Implementations may poll, stream, receive
// callbacks, or observe process output without exposing that choice here.
type Adapter interface {
	Describe(context.Context) (AdapterDescriptor, error)
	StartTask(context.Context, TaskRequest) (TaskHandle, error)
	ObserveTask(context.Context, TaskHandle, int64) (Observation, error)
	CancelTask(context.Context, TaskHandle) (TaskSnapshot, error)
	CloseInteraction(context.Context, InteractionRef) (CloseResult, error)
}
