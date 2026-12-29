<!-- generated-by: gsd-doc-writer -->
# Architecture

`bastion-core` is a layered Rust workspace for embedding governed agent behavior into a host application. The host owns entry points, configuration, identity mapping, business state, and deployment; Core owns reusable contracts and mechanisms for turns, capabilities, policy hooks, memory, cognition, integrations, and extensions.

## System overview

```text
embedding host (CLI, service, channel, application)
                         |
                         v
        bastion-personas / bastion-cognition
                         |
                         v
              bastion-runtime agent loop
          /          |          |          \
   providers      memory    capabilities    agent runtimes
      /              |          |                 \
 bastion-       bastion-     bastion-mcp      Codex / ACP
 providers       memory
          \          |          /
              bastion-types

Optional edges: mesh, extension protocol, and WASM sandbox.
```

The dependency allowlist in `scripts/check-crate-deps.sh` is authoritative. It prevents cycles and prevents substrate crates from depending on the product application.

## Layers and crates

### Contracts

`bastion-types` is the shared vocabulary: messages, provider call configuration, privacy tiers, beliefs, approval outcomes, failure kinds, deployment context, and secret references. It is intentionally a leaf dependency.

### Kernel

`bastion-runtime` owns `AgentLoop`, sessions, capabilities, guardrails, egress checks, structured output, observability hooks, and the ports a host implements. `bastion-memory` supplies the governed belief model and its SQLite implementation.

### Intelligence

`bastion-cognition` builds goals, proactive behavior, evaluation, learning, memory retrieval, and Cabinet deliberation on the kernel. `bastion-personas` adds persona definitions, routing, and response composition.

### Integrations and extensions

- `bastion-providers` implements native model providers.
- `bastion-mcp` supplies MCP clients, registry adapters, OAuth support, and a `ToolSource` implementation.
- `bastion-agent-runtime` defines the external-agent contract and Codex/ACP adapters.
- `bastion-mesh` supplies identity, peer transport, `.af` interop, context, and scheduling.
- `bastion-extension-protocol` defines manifests, permissions, trust tiers, signatures, and lockfiles. It verifies Ed25519 publisher signatures over a manifest's directory content against trust anchors the host injects (`TrustAnchors`); it embeds no key, and the tier it derives is shown to the owner but never consulted by enforcement.
- `bastion-extension-wasm` provides the isolated WASM execution mechanism and does not know product manifests or capabilities.
- `bastion-sandbox` confines host programs Bastion runs (tool CLIs, stdio MCP servers, subprocess extensions, agent harnesses) at the OS level: bubblewrap or Landlock + seccomp on Linux, Seatbelt on macOS, an AppContainer inside a Job Object on Windows. Deny by default; it knows only paths, environment and network, never capabilities.

## A turn through the kernel

1. A host constructs an `AgentLoop` with a provider, session manager, responder, memory store, approval gate, and the optional ports it needs.
2. The host calls `AgentLoop::run_turn_for` with input and a canonical owner identifier, or `AgentLoop::run_turn_with(TurnRequest)` to also name its own session id, mark the input untrusted, or attach an opaque host context.
3. The runtime loads owner-scoped session state and injected context, applies trust and privacy handling, and runs input guardrails.
4. The configured responder produces the model-facing response. Native tool calls enter the runtime tool-dispatch path; registered capabilities use `CapabilityRegistry::invoke` for egress, approval, execution, and trust tagging.
5. The runtime validates output, records session state and usage, emits observer events, and returns text to the host.

## Hosting turns from many requests

The kernel offers mechanisms a host needs to serve concurrent requests; none of them interprets the host's business data.

- **Per-session serialization.** A turn is a read-modify-write over its session's transcript, so turns of one session must not overlap. Every `AgentLoop` serializes its turns through a `SessionLocks` registry (one fair async mutex per session, dropped when unused): turns of the same session run one after the other, turns of different sessions in parallel. Loops over the same database share one registry (`AgentLoop::with_session_locks`). A turn addressed to "the owner's most recent session" holds the owner while it resolves that session, then the session itself, so it also serializes with turns that name the session by id. A session id named by the host is created for its owner on first use and refused with `BastionError::SessionOwnerMismatch` when it belongs to someone else.
- **Shared loops.** `AgentLoopPool` is one clonable handle a host's request handlers share: it runs each turn on a loop kept for that session (built on demand by the host's `AgentLoopFactory`, the least recently used dropped beyond `max_idle_loops`), holds the session lock for the whole turn, and caps concurrent turns with `max_concurrent_turns`. Per-loop state (a `/as` persona, a `/backend` choice, a live harness session) therefore never crosses sessions.
- **Third-party turns.** `TurnRequest::from_counterpart` runs a turn written by someone other than the owner, without the owner's authority, memory or history. See `docs/SECURITY-INVARIANTS.md`.
- **Host context.** `TurnRequest::with_host_context` attaches a JSON value the kernel carries, unread, to every capability the turn dispatches (`InvokeCtx::host_context`), including a dispatch resolved by an approval reply.
- **Trace context.** Every span a turn opens (model calls, tool calls, persona routing) is a child of its `invoke_agent` span, which is itself a child of whatever span the host made current. A capability receives its own `execute_tool` span as `InvokeCtx::trace` (`TraceContext::traceparent` gives the W3C header) and as the current OpenTelemetry context while it runs.
- **Rule delivery.** `PolicyChannel` hands rule revisions to running loops. It keeps a `VersionedContextArtifact` (monotonic versions, `effective_from`, append-only history) and accepts `ContextUpdate`s: a whole revision, or a JSON Merge Patch delta accepted only against the latest version. Each update is answered with a `ContextAck` naming the version in force afterwards (`applied`, `scheduled`, `unchanged` or `rejected` with a reason); an optional `PolicyValidator` can refuse a candidate. A turn takes the revision effective when it starts and keeps it until it ends: capabilities get it as `InvokeCtx::policy`, the `invoke_agent` span carries `<ns>.policy.version`, the `Responder` sees it as `DeploymentContext::policy_revision`, `AgentLoop::last_turn_policy_version` reports it, and context providers assembling the prompt read it through `policy::current_turn_policy()` (a task-local, like `capability::current_approval()`), so a revision published after the turn starts never shows up in that turn's prompt.

An external `AgentRuntime` is a different execution mode: the external harness owns its tool loop. Its descriptor declares which policies Bastion can bridge and which remain harness-owned; see [SUPPORT-MATRIX.md](SUPPORT-MATRIX.md).

## Key abstractions

| Abstraction | Location | Purpose |
| --- | --- | --- |
| `AgentLoop` | `crates/bastion-runtime/src/agent/loop_.rs` | Stateful, owner-aware turn execution |
| `Responder` / `TurnContext` | `crates/bastion-runtime/src/agent/ports.rs` | Host-selected response composition |
| `Provider` | `crates/bastion-runtime/src/provider.rs` | Native model completion boundary |
| `Memory` | `crates/bastion-runtime/src/memory.rs` | Owner-scoped governed memory contract |
| `CapabilityRegistry` | `crates/bastion-runtime/src/capability/registry.rs` | Named capability registration and policy mediation |
| `ApprovalGate` / `PermissionGate` | `crates/bastion-runtime/src/agent/ports.rs` | Typed authorization decisions |
| `TurnContextProvider` | `crates/bastion-runtime/src/agent/context.rs` | Opaque host context injection |
| `TurnRequest` / `AgentLoopPool` | `crates/bastion-runtime/src/agent/turn.rs`, `pool.rs` | One host turn; loops shared between concurrent requests |
| `SessionLocks` | `crates/bastion-runtime/src/session/locks.rs` | Per-session turn serialization |
| `PolicyChannel` | `crates/bastion-runtime/src/policy.rs` | Versioned, acknowledged rule delivery to running loops |
| `AgentRuntime` | `crates/bastion-agent-runtime/src/lib.rs` | External agent-harness contract |
| `SecretResolver` | `crates/bastion-types/src/secret.rs` | Resolution of opaque secret references at a boundary |
| `Pricing` / `CostMeter` | `crates/bastion-runtime/src/pricing/` | Model prices and per-call metering (admission, span, budget) |

## Model pricing and metering

Money budgets (`daily_budget_usd`, a task's `max_cost_usd`, the Reflector's `budget_usd`) are checked before a model is called, so the kernel prices calls itself, offline.

- **Table.** `crates/bastion-runtime/pricing/langfuse-model-prices.json` is an unmodified copy of Langfuse's `default-model-prices.json` (MIT; `LICENSE-langfuse` beside it, upstream commit and version string in `upstream.json`). It is embedded with `include_str!` and parsed once. `scripts/update-model-prices.sh`, run weekly by the `model-prices` workflow, refreshes it through a pull request; nothing is downloaded at run time. No price lives in Rust code.
- **Override.** A host passes an operator file in the same format (`Pricing::with_override_file`); its entries match before the packaged table and are reported as `<version>+override`.
- **Resolution.** The model actually used (the response's model, else the requested one) is matched against `matchPattern`; non-default tiers are tried by ascending priority (all conditions must hold; an unknown input makes a condition false), else the default tier. Usage is normalized into disjoint buckets (`TokenUsage::buckets`: OpenAI-style totals include cache and reasoning tokens, Anthropic-style do not) and each bucket is priced by the first key present, cache and reasoning falling back to the input and output price. A provider-reported cost (`TokenUsage::actual_cost_usd`) wins over the table.
- **Cost basis.** A provider declares `Provider::cost_basis`: `Metered` (default), `Subscription` (Codex, Copilot), `Local` (Ollama) or `Upstream` (an LLM gateway that prices and records every call itself). Only metered calls need a price and draw on the money budget. An `Upstream` call is never priced here: its span carries tokens and `<ns>.owner` but no `<ns>.cost.*` attribute (`CostSource::Upstream`), and its dollars stay unknown locally (`BudgetCoverage::Unknown`), so the gateway remains the single source of the call's cost.
- **Admission and metering.** Every model call of a turn goes through one `CostMeter`: before the call, a metered model with no price fails closed with `BastionError::PriceUnknown` and a spent daily budget with `BudgetExceeded`; after it, one `chat {model}` span carries the GenAI usage attributes and `<ns>.cost.usd`, `<ns>.cost.price_table`, `<ns>.cost.billing`, `<ns>.owner` (namespace `bastion` unless the host sets one), and the same dollar figure is added to the daily budget, the session total (`SessionManager::session_usage`) and the turn total (`AgentLoop::last_turn_usage`). The Responder only ever sees a `MeteredProvider`, so routing, persona dispatch, Cabinet and compaction calls are metered too. Runtime-backed turns and delegated tasks record the harness's tokens as `subscription` with zero dollars.

## Core and product boundary

Core deliberately does not own a daemon, channel adapters, a user-facing configuration schema, mobile clients, Docker composition, or an application's business records. Those belong to an embedding host. `bastion-agent` is the flagship host and contains the Bastion CLI, channels, HTTP surfaces, configuration, sidecars, and mobile application.

This boundary keeps the libraries reusable and makes policy explicit: a host can define its own responder, context provider, authorization policy, tool source, and observability sink without patching the kernel.

## Repository layout

```text
crates/                  published-library-shaped workspace crates
examples/                offline reference compositions
docs/                    active public contracts and guides
docs/api-baseline/       mechanically generated public-item inventories
docs/archive/            historical product documentation
scripts/                 dependency, API, and public-scope checks
.github/workflows/       CI gates
```
