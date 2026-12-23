---
status: accepted
date: 2026-12-23
supersedes:
superseded_by:
revisit_when: the bridge reports the end of a key itself, or a server needs to hold a key
---
# The sign-in for a year is relayed like the normal one, and its key never reaches the server

## Context
The bridge can run a sign-in for about a year (`claude setup-token`) next to the normal one, and
sign the CLI out (bridge `cli_auth` revision 2). A server must be able to ask for either, and to
show how a machine is signed in.

## Decision
- `cli_auth_start` gains `method`; the serve process sends it only when it is not `login`, so a
  frame for the normal sign-in is the same as in revision 1.
- `method: "token"` and the sign-out are refused with 409 `update_needed` for a revision 1 bridge:
  such a bridge ignores `method` and would run the normal sign-in instead of what was asked.
- The sign-out is an attempt of its own (`operation: sign_out`, starts in `checking`), so the same
  state endpoint and the same "one at a time" rule apply.
- `providers[].auth_method` and `auth_expires_at` are kept as the bridge sends them; the package
  does not interpret them.
- The key itself never reaches the server: it stays in the bridge's token file. Nothing in this
  package handles, stores or logs it.

## Consequences
- An application asks `supportsMethod($connection, 'token')` before offering the sign-in for a
  year, and tells the person to update the bridge otherwise.
- `MachineCliAuthAttempted` carries `method` for a start, so a host's audit line says which way.

## Options considered
- **A second endpoint for the sign-in for a year.** Two endpoints for one attempt with the same
  states would only duplicate the rules.
