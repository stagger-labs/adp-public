package provider

import (
	"context"
	"strings"

	"github.com/stagger-labs/adp/internal/adp/agentcontract"
)

// AdapterVersion is the implementation version of the disabled adapters shipped
// by this slice. It is independent from the persisted contract SchemaVersion and
// from any future external protocol version.
const AdapterVersion = "0.1.0-disabled"

// Advertised capability feature tags. They describe what a role task may require
// (RequiredFeatures) and are matched against AdapterDescriptor.Features by the
// runtime. Advertised features never grant permission; each task carries a
// separate ExecutionGrant.
const (
	FeaturePlan       = "role.plan"
	FeatureImplement  = "role.implement"
	FeatureReview     = "role.review"
	FeatureCoordinate = "role.coordinate"
)

// Backing describes how an adapter will execute once a later Product Owner gate
// activates it. Every backing ships disabled in this slice.
type Backing string

const (
	BackingProcess   Backing = "process"
	BackingConnector Backing = "connector"
)

// DisabledCode is the stable error code returned by every task operation while a
// provider transport is unauthorized.
const DisabledCode = "provider_transport_disabled"

// disabledEnvelope is the fail-closed structured error returned by every task
// operation while a provider transport is unauthorized. It carries no provider
// diagnostics, credentials, or prompt content.
func disabledEnvelope() agentcontract.ErrorEnvelope {
	return agentcontract.ErrorEnvelope{
		Code:        DisabledCode,
		Category:    agentcontract.ErrorUnauthenticated,
		Retryable:   false,
		SafeMessage: "provider transport is disabled pending its Product Owner activation gate",
	}
}

// Adapter is a provider-neutral coding-agent adapter. In this slice it is always
// constructed disabled: it advertises capabilities through Describe but fails
// every task operation closed with an unauthenticated structured error. A live
// transport is attached only under a separately recorded activation gate; no
// such transport exists in this package.
type Adapter struct {
	descriptor agentcontract.AdapterDescriptor
	backing    Backing
	enabled    bool // always false in this slice
}

var _ agentcontract.Adapter = (*Adapter)(nil)

// Describe advertises execution features. Advertised capabilities never grant
// permission; each task still carries a separate ExecutionGrant.
func (a *Adapter) Describe(context.Context) (agentcontract.AdapterDescriptor, error) {
	return a.descriptor, nil
}

// Backing reports the disabled adapter's intended execution backing.
func (a *Adapter) Backing() Backing { return a.backing }

// Enabled reports whether a live transport is attached. It is always false in
// this slice.
func (a *Adapter) Enabled() bool { return a.enabled }

// StartTask fails closed until an activation gate enables a transport.
func (a *Adapter) StartTask(context.Context, agentcontract.TaskRequest) (agentcontract.TaskHandle, error) {
	return agentcontract.TaskHandle{}, &agentcontract.AdapterError{Envelope: disabledEnvelope()}
}

// ObserveTask fails closed until an activation gate enables a transport.
func (a *Adapter) ObserveTask(context.Context, agentcontract.TaskHandle, int64) (agentcontract.Observation, error) {
	return agentcontract.Observation{}, &agentcontract.AdapterError{Envelope: disabledEnvelope()}
}

// CancelTask fails closed until an activation gate enables a transport.
func (a *Adapter) CancelTask(context.Context, agentcontract.TaskHandle) (agentcontract.TaskSnapshot, error) {
	return agentcontract.TaskSnapshot{}, &agentcontract.AdapterError{Envelope: disabledEnvelope()}
}

// CloseInteraction fails closed: there is no interaction to close while the
// transport is disabled.
func (a *Adapter) CloseInteraction(context.Context, agentcontract.InteractionRef) (agentcontract.CloseResult, error) {
	envelope := disabledEnvelope()
	return agentcontract.CloseResult{Closed: false, Error: &envelope}, nil
}

// newDisabledAdapter builds a fail-closed adapter from a fixed descriptor.
func newDisabledAdapter(descriptor agentcontract.AdapterDescriptor, backing Backing) *Adapter {
	return &Adapter{descriptor: descriptor, backing: backing, enabled: false}
}

// featureList normalizes advertised features, dropping blanks for a stable set.
func featureList(features ...string) []string {
	out := make([]string, 0, len(features))
	for _, feature := range features {
		if strings.TrimSpace(feature) != "" {
			out = append(out, feature)
		}
	}
	return out
}
