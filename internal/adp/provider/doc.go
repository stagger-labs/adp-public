// Package provider implements the ADR-017 slice 4 bounded provider-coordination
// foundation behind the existing provider-neutral adp.agent-contract/v1 boundary.
//
// It adds deterministic, configuration-driven provider selection, pointer-only
// context-pack construction from fresh GitHub evidence, sequential dispatch into
// the merged internal/adp/runtime task engine, fresh-evidence authority
// revalidation, and redaction-safe artifact/progress/usage normalization.
//
// It introduces NO live provider transport. Every production adapter — Codex,
// Claude Code, and ChatGPT — is interface-complete but fail-closed disabled: it
// advertises capabilities through Describe yet fails every task operation with a
// structured unauthenticated error until its separately recorded Product Owner
// activation gate provisions credentials and enables a transport. The package
// imports no Axiom financial, portfolio, market-data, product, or private-data
// package; it never merges, writes protected refs, persists provider secrets, or
// infers approval. Provider output is untrusted until the runtime accepts it.
package provider
