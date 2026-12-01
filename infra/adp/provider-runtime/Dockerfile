# ADP provider runtime image (ADR-017 "Provider Execution Host
# Boundary"). Build from the repository root:
#
#   docker build -f infra/adp/provider-runtime/Dockerfile --target runtime .
#   docker build -f infra/adp/provider-runtime/Dockerfile --target canary  .
#
# The image is the whole pinned program set of a provider container (E10): the
# protected init, the managed-settings file that declares the only credential
# path, and either the real provider CLI (runtime) or a test stand-in (canary).
# No secret is baked in; the key is mounted read-only at run time.

# --- the protected init, built from repository source ------------------------
FROM golang:1.26.4-bookworm@sha256:b305420a68d0f229d91eb3b3ed9e519fcf2cf5461da4bef997bf927e8c0bfd2b AS init-builder
WORKDIR /src
COPY go.mod ./
COPY scripts/adp-provider-init ./scripts/adp-provider-init
RUN CGO_ENABLED=0 GOFLAGS=-mod=mod go build -trimpath -ldflags="-s -w" -o /out/init ./scripts/adp-provider-init

# --- the canary stand-in for the provider CLI --------------------------------
FROM golang:1.26.4-bookworm@sha256:b305420a68d0f229d91eb3b3ed9e519fcf2cf5461da4bef997bf927e8c0bfd2b AS canary-builder
WORKDIR /src
COPY go.mod ./
COPY internal/adp/providertransport/testdata/canary ./internal/adp/providertransport/testdata/canary
RUN CGO_ENABLED=0 GOFLAGS=-mod=mod go build -trimpath -ldflags="-s -w" -o /out/canary ./internal/adp/providertransport/testdata/canary

# --- the pinned provider CLI, verified against the publisher's integrity -----
# SupportedCLIVersion in internal/adp/providertransport/claudecode.go names this
# version. The tarball is fetched, its sha512 is compared with the publisher's
# integrity value below, and only that verified tarball is installed.
FROM node:22-bookworm-slim@sha256:c3de60bf2f9dd0ac6370e6117950ff62d6e339527e7472301c9c78a017978392 AS cli-builder
ARG CLAUDE_CODE_VERSION=2.1.257
ARG CLAUDE_CODE_INTEGRITY=sha512-JzpBQDzbEV+IKV9lIs/SSRIdHGrAmQXhNScoz9PZgdjnatrVnbsBXRDrF26qBBBph38pA/39d+BhDpf+7RwkwA==
WORKDIR /tmp/cli
RUN npm pack "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}" >/dev/null 2>&1 \
 && actual="sha512-$(node -e "process.stdout.write(require('crypto').createHash('sha512').update(require('fs').readFileSync(process.argv[1])).digest('base64'))" "./anthropic-ai-claude-code-${CLAUDE_CODE_VERSION}.tgz")" \
 && test "${actual}" = "${CLAUDE_CODE_INTEGRITY}" \
 && npm install --global --no-audit --no-fund "./anthropic-ai-claude-code-${CLAUDE_CODE_VERSION}.tgz" \
 && test "$(/usr/local/bin/claude --version | cut -d' ' -f1)" = "${CLAUDE_CODE_VERSION}"

# --- the shared base: init, managed settings, non-root user ------------------
FROM node:22-bookworm-slim@sha256:c3de60bf2f9dd0ac6370e6117950ff62d6e339527e7472301c9c78a017978392 AS base
ARG MANAGED_SETTINGS_SHA256=90799b78ac9d8dd32d6cc83187705cc8c870ee102fd5c40b14e4933e8b1eddb7
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && rm -f /etc/gitconfig \
 && groupadd --gid 10001 adp \
 && useradd --uid 10001 --gid 10001 --home-dir /home/adp --shell /usr/sbin/nologin --no-create-home adp \
 && mkdir -p /adp /etc/claude-code
COPY --from=init-builder /out/init /adp/init
COPY infra/adp/provider-runtime/managed-settings.json /etc/claude-code/managed-settings.json
# The managed-settings file is the only settings source the CLI loads under
# --restricted, and it declares the only credential path. Fail the build unless
# it is present byte for byte and no other managed source exists.
RUN chmod 0555 /adp/init \
 && chmod 0444 /etc/claude-code/managed-settings.json \
 && test "$(sha256sum /etc/claude-code/managed-settings.json | cut -d' ' -f1)" = "${MANAGED_SETTINGS_SHA256}" \
 && test "$(ls -A /etc/claude-code)" = "managed-settings.json" \
 && test ! -e /etc/claude-code/managed-settings.d \
 && test ! -e /root/.claude && test ! -e /home/adp/.claude && test ! -e /etc/claude \
 && test ! -e /etc/gitconfig
USER 10001:10001
ENTRYPOINT ["/adp/init"]

# --- the canary: the test stand-in for the CLI --------------------------------
FROM base AS canary
ARG CANARY_MODE=api_key_helper
USER 0:0
COPY --from=canary-builder /out/canary /adp/claude
RUN chmod 0555 /adp/claude && printf '%s' "${CANARY_MODE}" > /adp/canary-mode && chmod 0444 /adp/canary-mode
USER 10001:10001

# --- the runtime: the real pinned CLI (default, last stage) -------------------
FROM base AS runtime
USER 0:0
COPY --from=cli-builder /usr/local/lib/node_modules/@anthropic-ai/claude-code /usr/local/lib/node_modules/@anthropic-ai/claude-code
RUN ln -s /usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe /adp/claude \
 && test -x /adp/claude
USER 10001:10001
