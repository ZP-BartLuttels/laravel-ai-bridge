---
type: reference
---
# Decisions

Accepted records are binding; see [AGENTS.md](../../AGENTS.md) for the one-line list.

| # | Title | Status | Date |
|---|---|---|---|
| [0001](0001-additive-protocol-fields-stay-on-0-1.md) | Additive protocol fields stay on protocol version 0.1 | accepted | 2026-09-17 |
| [0002](0002-desired-bridge-version-floor.md) | The desired bridge version is strict semver and never below 0.24.0 | accepted | 2026-10-03 |
| [0003](0003-one-bridge-record.md) | One bridge record: bridge_version remembered offline, self_update live only | accepted | 2026-10-03 |
| [0004](0004-continue-at-0-17-0.md) | After merging a fork's 0.16 back, numbering continues at 0.17.0 | accepted | 2026-10-03 |
| [0005](0005-card-buttons-through-host-doorway.md) | MCP App card buttons go through the host's doorway, never tool calls | accepted | 2026-10-14 |
| [0006](0006-keep-package-name.md) | The package keeps the name tetrixdev/laravel-ai-bridge after merging the fork's 0.18 | accepted | 2026-10-16 |
| [0007](0007-upstream-oauth-via-callback.md) | Upstream OAuth sign-in is relayed through a callback route; tokens stay on the bridge | accepted | 2026-10-16 |
| [0008](0008-mcp-request-pinned-by-tool-call-id.md) | A view's mcp_request is pinned to its server via tool_call_id | accepted | 2026-10-16 |
| [0009](0009-csrf-on-upstream-routes.md) | CSRF enforced by the package on state-changing upstream routes; tool_call_id required on the browser route (supersedes 0008 in part) | accepted | 2026-10-16 |
| [0010](0010-the-repository-names-no-downstream-project.md) | The repository names no downstream project; history is kept and mapped | accepted | 2026-11-21 |
| [0011](0011-machine-secrets-only-with-operator-opt-in.md) | Machine secrets only for a bridge whose operator opted in; the prompt cap negotiated by its own field | accepted | 2026-11-21 |
| [0012](0012-secret-ends-and-explicit-end-on-replace.md) | Secrets may carry an end; a replace must state it (`end_required`) | accepted | 2026-11-25 |
| [0013](0013-relay-the-clis-own-sign-in.md) | The CLI's own sign-in is relayed; the server holds the attempt in memory and never the code | accepted | 2026-12-15 |
| [0014](0014-the-sign-in-for-a-year-is-relayed-like-the-normal-one.md) | The sign-in for a year is relayed like the normal one, and its key never reaches the server | accepted | 2026-12-23 |
