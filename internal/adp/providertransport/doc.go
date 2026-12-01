// Package providertransport is the live Claude Code container transport.
//
// It is the first adapter in the toolchain that actually executes a provider,
// and it exists behind an activation gate rather than behind configuration: the
// constructor requires an operator-host activation naming the pinned container
// CLI and its content digest, one local engine endpoint and engine id, the
// pinned image, the dedicated bridge network, the provider key file and the
// fingerprint of its exact bytes, the enforced limits, the digest of a captured
// boundary proof, the tool allowlist, the dispatchable roles, and the workspace
// roots. Any missing or inconsistent field yields no transport at all.
//
// One backend serves every host. The provider runs in its own container,
// driven through the Docker CLI against one bound engine; the host class selects
// only the binding (capability checks and bind-source translation) and never a
// different protocol, different durable semantics or a different authority:
// Linux binds a rootless engine, and macOS and Windows bind Docker Desktop's
// Linux VM. A host that cannot prove a property refuses to run.
//
// Two execution profiles share this transport (ADR-023). The observe profile,
// described next, is the default and is pinned byte-for-byte by a golden test.
// The implement profile is selected only when the activation enables it, the
// task role is Implementer and the grant's operations are exactly ["implement"];
// it mounts one fresh per-attempt work tree read-write, with no version-control
// metadata, adds exactly the edit, write and multiedit tools and one
// acceptEdits permission flag, keeps --safe-mode and --restricted, and has its
// own captured boundary proof. It replaces the clean-workspace read-back with
// the host's own change validation, and it never adds a command-running tool.
//
// The isolation model of the observe profile has independent layers, none of
// which is prompt trust. The child performs no durable repository mutation: its workspace is mounted
// read-only, its tool allowlist contains no file-mutation or command-running
// tool, and an attempt cannot terminalize as completed unless the workspace
// reads back unmodified. The CLI's own --restricted and --safe-mode flags remove
// its command-running tools, its web fetch, and every ambient hook, MCP server,
// skill and instruction file. And the container is non-root with every
// capability dropped, a read-only root filesystem, private namespaces, enforced
// limits and a closed environment, with exactly three read-only bind mounts: the
// granted workspace, the context directory and the key file. The residual this
// slice does not close is network egress within the bound bridge, which is named
// in the plan rather than argued away.
//
// Execution follows a held-start protocol whose durable marker transitions give
// every crash window exactly one recovery disposition. The atomic creation of
// the intent marker is itself the no-second-spawn guard; the container is
// created HELD, with only a pinned init running, so its engine-bound identity is
// durable before the provider can execute an instruction; the held container's
// boundary, both mount-identity nonces, the credential fingerprint and the
// managed-state probe are all verified before a single release byte is written;
// and because the container's stdin is the lifeline (StdinOnce), a lost driver
// closes it and the kernel tears the namespace down. Any labeled container no
// claimed attempt owns is a leak and is removed before anything new starts. A
// state that cannot be proved resolves reconcile-only: it never terminalizes and
// never respawns, absence is proved only by the bound engine, and another
// engine is never evidence of absence.
package providertransport
