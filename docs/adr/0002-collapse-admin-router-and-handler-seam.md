# ADR 0002: Collapse Admin Router and Handler Seam

- **Status**: Accepted
- **Date**: 2026-12-10
- **Scope**: `src/admin_ui/`

## Context

The loopback Control Center (`/ui` and `/api/admin/*`) grew across `src/admin_ui/mod.rs` (~824 lines) and `src/admin_ui/handlers.rs` (~829 lines), alongside `tunnel.rs` and the embedded single-file `ui.html`. Routing, loopback peer/header validation, CSRF origin checks, bounded body reading, JSON error serialization, and endpoint business logic were split unevenly across `mod.rs` and `handlers.rs`.

As new endpoints were added (`/api/admin/preset`, `/api/admin/policy`, `/api/admin/agents`, `/api/admin/doctor`, `/api/admin/guard-test`, `/api/admin/reload-extension`), several inconsistencies emerged:

- Some endpoints returned plain-text `400` responses while others returned structured JSON errors.
- Security wrappers (`with_admin_security_headers`, `read_body_with_limit`, CSRF checks) had to be manually remembered at each dispatch branch.
- Both `mod.rs` and `handlers.rs` approached the 1,000-line module size ratchet enforced by Guardrail #8.

## Decision

Collapse the fragmented admin router/handler boundary into a cohesive `AdminControl` seam:

- Enforce all transport-level security invariants once at the admin router entry point: TCP loopback peer check (`127.0.0.1` / `::1`), single local `Host` header, zero proxy-forwarding headers, CSRF origin check on mutating verbs, bounded body reads, and standard security/CSP headers.
- Standardize all `/api/admin/*` error responses on a single structured JSON error helper so `/ui` and CLI/automation callers receive predictable error payloads.
- Keep endpoint handlers focused purely on domain operations (policy updates, agent lifecycle, audit tailing, PTY/rollback management, diagnostics, and `cloudflared` tunnel control) without repeating HTTP plumbing.

## Consequences

- **Positive**: Uniform JSON error contracts and guaranteed loopback/CSRF/CSP enforcement across every `/api/admin/*` route.
- **Positive**: Smaller, clearer modules that stay well within the 1,000-line Guardrail #8 ratchet.
- **Trade-off**: Special-case routes (such as static HTML `/ui` and `/favicon.ico`) must explicitly opt into HTML/SVG content types through the shared header helper.
