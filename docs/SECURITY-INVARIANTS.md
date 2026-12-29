# Security invariants

These are the security properties implemented by this workspace. An embedding host can add stricter policy, but must not bypass these boundaries when it uses the corresponding Core mechanism.

## 1. Capability names do not grant locality

`Capability::is_local` is typed behavior. `CapabilityRegistry::register` rejects a non-local capability that claims the reserved `cmd:` namespace and refuses duplicate keys.

- **Code:** `crates/bastion-runtime/src/capability/registry.rs`
- **Evidence:** registry tests for namespace impersonation and key overwrite.

## 2. Egress fails closed

`check_egress` accepts cloud-safe context for any destination and local-only context only for the local provider. A missing privacy tier is denied rather than inferred safe.

- **Code:** `crates/bastion-runtime/src/hooks/egress.rs`
- **Evidence:** the full tier/destination unit-test matrix, including `none_tier_blocks_all_providers`.

`McpToolSource` also performs the egress check before remote dispatch. A host that implements a different `ToolSource` must preserve the same contract.

## 3. Approval is a typed capability property

`Capability::needs_approval` is selected by the capability implementation, not by untrusted invocation input. `CapabilityRegistry` always carries an `ApprovalGate`; its default `NullApprovalGate` denies an approval-requiring capability rather than executing it.

- **Code:** `crates/bastion-runtime/src/capability/registry.rs`, `crates/bastion-runtime/src/agent/ports.rs`, and `crates/bastion-runtime/src/capability/approval.rs`
- **Evidence:** `needs_approval_true_without_queue_fails_closed`, queue-before-dispatch, post-approval dispatch, idempotent reuse, and wrong-owner rejection tests.

## 4. Trust follows the result

`CapabilityRegistry::invoke` returns `TaggedValue`. Trust is derived from the capability's typed `is_trusted` property and travels with the value; it is not re-derived from a capability name.

- **Code:** `crates/bastion-runtime/src/capability/registry.rs`
- **Evidence:** local and non-local tagged-value tests.

Direct `ToolSource` paths do not have a `Capability` instance and therefore treat results as untrusted. They cannot claim trusted locality.

The same holds for a turn's input. A turn marked `untrusted` never runs a cockpit command, resolves an approval, or revokes a belief; its text is an ordinary message in a turn with no visible capability. `AgentLoop::handle_command` takes no trust argument, so a host must not call it for untrusted input.

- **Code:** `run_turn_body` in `crates/bastion-runtime/src/agent/loop_.rs`
- **Evidence:** `untrusted_cockpit_commands_are_ordinary_messages`, `untrusted_contestation_in_plain_language_revokes_nothing`, and `untrusted_input_never_answers_a_parked_request`.

### A third party is not the owner

A turn built with `TurnRequest::from_counterpart` is run for the owner but written by someone else. The kernel enforces, without relying on the `Responder`:

- no cockpit command, approval, permission reply or belief contestation;
- only the capabilities in `with_allowed_capabilities`, both listed and invoked; no list means none. A harness backend is refused, because its own tools are outside that list;
- no owner context in the prompt, unless a provider declares `serves_counterpart`, and no belief distilled from the conversation;
- a session stored under its own owner key, so neither side can open the other's history, nor one counterpart another's;
- text framed as untrusted data, including the summary made by compaction.

An approval asked for by a counterpart's turn still goes to the owner's queue, and only the owner can answer it. The counterpart hash in spans is a pseudonym: a short identifier such as a phone number can be recovered by trying them all. The host still has to identify the counterpart and to choose which capabilities are safe to offer.

- **Code:** `crates/bastion-runtime/src/agent/turn.rs`, `run_turn_body` in `agent/loop_.rs`, and `turn_limit` in `capability/registry.rs`
- **Evidence:** `crates/bastion-runtime/src/agent/loop_/tests/counterpart.rs`.

## 5. Owner-scoped state rejects cross-owner access

Session, belief, and approval APIs carry owner identity at their persistence boundaries. Approval resolution checks owner identity, and memory mutation/revocation tests exercise cross-owner denial.

- **Code:** `crates/bastion-runtime/src/session/sqlite.rs`, `crates/bastion-memory/src/sqlite.rs`, and `crates/bastion-runtime/src/capability/approval.rs`
- **Evidence:** owner-scoped pending approvals, wrong-owner approval rejection, and `test_owner_isolation_revoke_and_provenance`.

The product is responsible for mapping an external sender to a canonical owner before calling Core.

## 6. Host context is opaque and tiered

`TurnContextProvider` returns `ContextBlock` values. Core gates each block by its declared privacy tier and otherwise carries its content without parsing it into authority.

- **Code:** `crates/bastion-runtime/src/agent/context.rs` and `crates/bastion-runtime/src/agent/loop_.rs`
- **Evidence:** `context_block_local_only_dropped_on_cloud_provider` and the context assembly unit tests.

## 7. External agent runtimes declare policy coverage

An `AgentRuntime` descriptor distinguishes bridged policy from harness-owned policy. Callers must inspect `PolicyCoverage`; they must not present an external harness as equivalent to the native Core loop.

A runtime that runs on a user's subscription never handles the credential: the `claude` adapter starts the installed, unmodified `claude` binary, which authenticates with its own login; the adapter withholds every Anthropic credential and endpoint variable from it, never reads its credential store, and reports a `Warning` when the binary says it authenticated any other way.

- **Code:** `crates/bastion-agent-runtime/src/lib.rs`, `crates/bastion-agent-runtime/src/codex.rs`, `crates/bastion-agent-runtime/src/acpx.rs`, and `crates/bastion-agent-runtime/src/claude_code.rs` (`is_withheld_env`, `init_warnings`)
- **Evidence:** adapter unit tests, conformance helpers, `tests/claude_code_fake.rs` (`the_binary_gets_no_credential_and_a_governed_command_line`), and the explicitly ignored live suites documented in [SUPPORT-MATRIX.md](SUPPORT-MATRIX.md).

## 8. Business state remains host-owned

Core persists agent sessions, approvals, and governed memory. It does not provide a generic store for a consuming application's orders, tickets, ledgers, or other authoritative business records.

- **Reference compositions:** `examples/embedded-host/` and `examples/embedded-host-slice/`

The host may inject a neutral reference or summary as context, but commits domain changes in its own system of record.

## 9. Persona tool authority is enforced, not advisory

Persona contract v2's `tools:` field (`bastion-personas`'s `PersonaFront`/`Persona`) is an allowlist, not documentation. `CapabilityRegistry::invoke`'s Policy 0 denies any capability name outside the dispatching persona's resolved `allowed_tools` set BEFORE the egress/approval policies run. Two bypass paths have no `Capability`/`InvokeCtx` of their own and apply the identical `check_tool_allowed` gate directly, inline, before dispatch — the same historical blind spot invariant #2's egress check needed extra call sites for: the empty-registry MCP-bypass path in `dispatch_tool_loop`, and `run_provider_fallback` (reached when persona routing produced empty `route_text`, which can still mean a real persona is attributed to the turn — `RespondOutcome.allowed_tools`, resolved by the `Responder` the same way as `RespondOutcome.turn_tier`, threads the gate across the kernel/persona-crate port boundary into this path). `allowed_tools: None` (absent `tools:`, or no persona resolved) stays unrestricted — this is the back-compat default for every pre-contract-v2 SOUL.md, never a silent deny-all.

- **Code:** `crates/bastion-runtime/src/capability/registry.rs` (`InvokeCtx::allowed_tools`, `check_tool_allowed`, Policy 0), `crates/bastion-runtime/src/agent/loop_.rs` (`dispatch_tool_loop`'s registry path and empty-registry bypass, `run_provider_fallback`), `crates/bastion-runtime/src/agent/ports.rs` (`RespondOutcome::allowed_tools`), `crates/bastion-personas/src/persona/responder.rs` (`resolve_allowed_tools`), `crates/bastion-personas/src/persona/soul.rs` (`PersonaFront::tools`, `validate()`).
- **Evidence:** `invoke_denies_tool_not_in_allowed_set`, `invoke_allows_any_tool_when_allowed_tools_is_none`, `invoke_allows_tool_present_in_allowed_set`, and the `check_tool_allowed_*` unit tests in `registry.rs`; new coverage for the fallback path tracked alongside this change.

## 10. Extension trust tiers are derived, never claimed

A manifest cannot set its own trust tier. `TrustAnchors::verify` derives it from a signature checked against keys the host supplies: no signature or an unknown publisher resolves to `Local`; a signature that is present but does not verify is an error, never a downgrade. The signature covers the digest of every file in the manifest's directory, so a modified skill, persona or module invalidates it. The tier is informational: `PermissionSet` enforcement never reads it.

- **Code:** `crates/bastion-extension-protocol/src/trust.rs`, `crates/bastion-extension-protocol/src/content.rs`
- **Evidence:** `tampered_payload_is_rejected`, `signature_from_wrong_key_of_known_publisher_is_rejected`, `unknown_publisher_stays_local_without_rejecting`, `empty_anchors_never_elevate`, `pack_signature_is_not_valid_for_an_extension_with_same_id`, `symlinks_are_refused`.

## Scope of this document

Channel authentication, HTTP authorization, daemon serialization, Docker isolation, and sender-to-owner mapping belong to the embedding product. The `bastion-agent` security documentation is authoritative for those product-level guarantees.
