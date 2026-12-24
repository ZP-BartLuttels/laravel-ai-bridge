---
status: accepted
date: 2026-12-15
supersedes:
superseded_by:
revisit_when: a second CLI needs signing in, or attempts must survive a restart of the serve process
---
# The CLI's own sign-in is relayed; the server holds the attempt in memory and never the code

## Context

A person whose machine runs the bridge but whose CLI is not signed in had to open a terminal on
that machine and run the CLI's sign-in command. Many people who use a web application on top of
this package never open a terminal. The CLI's sign-in is already built for this: it prints a link,
the person signs in at the vendor in any browser, and pastes back a code. ai-bridge can run that
command and relay the link and the code (its `hello.cli_auth`).

## Decision

- The server relays the CLI's own sign-in: `cli_auth_start`, `cli_auth_code` and
  `cli_auth_cancel` out, `cli_auth_required` and `cli_auth_result` in. It never opens the link,
  never signs anyone in and never asks for a password; the person does all of that at the vendor.
- Only a bridge whose hello carries `cli_auth` (revision 1 or newer) is sent these frames; any
  other is answered `cli_auth_unsupported` without a frame being sent.
- The serve process holds the attempt in memory, one per connection. It is not written to the
  database or the cache: it only matters for the minutes the person is signing in, and a restart
  loses it harmlessly (the person starts again, and the bridge then ends the forgotten attempt).
- The link is returned by the state endpoint only while the attempt waits for the code. The code
  is passed to the bridge unchanged and kept nowhere. Neither appears in a log line or an event.
- Every start, code, cancel and sign-out fires `MachineCliAuthAttempted` and writes a log line in
  the web process: an audit trail of who asked for what, not of what succeeded.
- How an attempt ended is a second event, `MachineCliAuthFinished`, fired by the serve process
  once per attempt for any reason. The serve process applies the time limits on its one-second
  timer, so an attempt nobody polls (a closed browser tab) still ends and is still reported.
- An attempt is only called `cancelled` once the cancel went out. When it could not, the answer is
  `send_failed` and the attempt goes on, because the machine goes on with it too.

## Consequences

- A host shows the link, a code field and the outcome; the host decides who may start a sign-in
  for which machine.
- An attempt cannot be followed across serve process restarts, or across several serve processes;
  one that a restart forgets fires no `MachineCliAuthFinished`.
- Listeners of `MachineCliAuthFinished` run in the serve process's event loop. One that throws is
  logged and ignored; a slow one holds up every bridge, so a host queues the work.
- The code travels through Laravel's HTTP client from the web process to the serve process, so a
  host keeps outgoing request recorders away from `/api/cli-auth/code`.
