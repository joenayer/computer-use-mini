# ADR 0003: Deepen Policy Store Interface

- **Status**: Accepted
- **Date**: 2026-12-10
- **Scope**: `src/policy/{mod,eval,isolation}.rs`, `src/policy_tests.rs`

## Context

`src/policy.rs` (~1,325 lines, with a temporary Guardrail #8 ceiling of 1,350 lines) previously carried multiple distinct responsibilities in a single file:

1. Data model and defaults (`ToolLevel`, `PermissionSet`, `AgentProfile`, `VisualIndicatorConfig`, `PolicyConfig`).
2. Thread-safe atomic persistence and hot reload of `policy.json` (`PolicyStore`).
3. Constant-time capability URL resolution (`path_matches_ct`, `resolve_for_request`).
4. Runtime tool and path-scope authorization (`check_path_scope`, `enforce_tool_policy`).
5. OS-level X11 MPX input seat and `xrandr` virtual monitor provisioning/teardown (`provision_input_seat`, `provision_virtual_monitor`).

Because callers inspect raw `PolicyConfig` snapshots and OS display provisioning lived beside persistence and authorization, `src/policy.rs` was close to its size ceiling and mixed pure policy logic with host side effects.

## Decision

Deepen the `PolicyStore` interface into a clean domain boundary and decompose `src/policy.rs` into a cohesive `src/policy/` module directory (every file well below the 1,000-line ceiling):

- `src/policy/mod.rs`: `PolicyConfig`, `AgentProfile`, `PermissionSet`, `ToolLevel`, and `PolicyStore` — exposing high-level, intention-revealing operations for request authentication (`resolve_for_request`), preset application, and agent CRUD/secret rotation, hiding atomic file-swap and normalization mechanics behind the store.
- `src/policy/eval.rs`: Pure path-scope, constant-time capability path matching (`path_matches_ct`), and tool authorization evaluation (`check_path_scope`, `enforce_tool_policy`).
- `src/policy/isolation.rs`: Private OS-specific X11 MPX input seat and `xrandr` virtual monitor provisioning/teardown (`provision_input_seat`, `teardown_input_seat`, `provision_virtual_monitor`, `teardown_virtual_monitor`) alongside `InputSeatConfig`, `VirtualMonitorConfig`, and `VisualIndicatorConfig`, without changing the on-disk `policy.json` schema or external `crate::policy` interface.

## Consequences

- **Positive**: Callers in `src/main.rs`, `src/mcp.rs`, and `src/admin_ui/` depend on a narrow, self-validating policy API rather than mutating raw config structs.
- **Positive**: Policy authorization and path-scope rules can be unit-tested cleanly without X11/xrandr or filesystem side effects.
- **Trade-off**: Preserving backward compatibility with existing `policy.json` files requires keeping serde defaults and `normalize()` migrations intact across any internal module split.
