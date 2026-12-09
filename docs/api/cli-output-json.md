# CLI JSON Output Contract

Request structured output with:

```bash
husker --output json <command> ...
```

The canonical, versioned contract is emitted by `husker schema`. Its command
tree comes from the same Clap definitions as the CLI, while mutation policy,
output field names, and JSON types come from the exhaustive command contract
registry. CI verifies that every command leaf has exactly one contract.

## Conventions

- Most command results are objects with `status: "ok"` and an `action`.
- `exec` and `job` run a guest command and pass its exit code through: their
  `status` is the guest command's result (`ok` for exit code 0, `error`
  otherwise) and the process exits with that code. No error envelope is
  written, since the tool itself did not fail; the absence of an envelope on
  stderr tells a guest exit code apart from a tool error with the same code.
  `husker schema` declares the pass-through under those commands'
  `extensions`.
- Resource payloads remain nested (`vm`, `image`, `service`, and so on) so new
  resource fields can be added without changing the command envelope.
- In clispec v0.2, `output_fields` for a list command describe one item in its
  result array. They do not describe the pagination or command envelope.
- Optional values use union types such as `string|null` and `boolean|null`.
- JSON is the only content written to stdout. Progress and diagnostics go to
  stderr.
- Text output is human-oriented and is not a machine contract.

Some local, interactive, or streaming commands do not define structured
output: `daemon`, `guest-agent`, `shell`, `setup storage`, `completions`,
`preview`, `logs --follow`, and `events --follow`.
Their schema entries have no `output_fields`. An explicit `--output json` on
one of them is refused before any request reaches the daemon, with the
`invalid_usage` kind and a hint naming the supported form (text output, or the
command's non-streaming JSON variant), rather than emitting a partial or mixed
stream. `config check` is structured: it emits one report with a stable overall
status and an array of named checks. Each check carries `name`, `status`
(`ok`, `warn` or `fail`) and `message`, plus `env_override` naming the
`HUSKER_*` variable the checked value came from when one is in effect. The
text rendering is produced from the same report, so both forms list the same
checks in the same order with the same words.

## Examples

### List VMs

`list` is paginated and intentionally distinguishes an unreachable daemon from
a genuinely empty fleet:

```json
{
  "items": [],
  "total": 0,
  "limit": 100,
  "offset": 0,
  "daemon_reachable": true
}
```

### VM details

The `vm` object carries every VM field; this example shows two of them.

```json
{
  "status": "ok",
  "action": "info",
  "vm": {
    "name": "myvm",
    "state": "running"
  }
}
```

### Exec

```json
{
  "status": "ok",
  "action": "exec",
  "vm": "myvm",
  "result": {
    "exit_code": 0,
    "stdout": "hello\n",
    "stderr": ""
  }
}
```

A command that exits nonzero has the same shape with `status: "error"` and
its code in `result.exit_code`, and `husker` exits with that code.

### Job

`job` reports the guest command's result at the top level rather than under
`result`, and passes its exit code through the same way:

```json
{
  "status": "ok",
  "action": "job",
  "vm": "job-1a2b3c4d",
  "exit_code": 0,
  "stdout": "hello\n",
  "stderr": ""
}
```

### Version

```json
{
  "status": "ok",
  "action": "version",
  "client_version": "0.4.53",
  "daemon": {
    "version": "0.4.53",
    "vms_total": 3,
    "vms_running": 1,
    "agent": {
      "sha256": "27871e16a190afea67d957d2fa366e22b067148fff24d9dcbe2422b2b934b8ec",
      "protocol": 8
    }
  }
}
```

`daemon` is `null` when no daemon answered. `vms_total` and `vms_running` are
`null` when the daemon answered but could not read its state store, so a
consumer can tell an unknown fleet size from an empty fleet.

`agent` is the guest agent the daemon injects into VMs: the full sha256 of
the binary, comparable with `sha256sum` of a guest's
`/usr/local/bin/husker-agent`, and its protocol version. It is `null` when the
daemon embeds no agent, and the key is absent when the daemon predates 0.5.3
and does not report one.

## Errors

Structured errors are a single JSON line on stderr:

```json
{
  "error": {
    "kind": "not_found",
    "message": "VM 'ghost' not found",
    "hint": "check the VM name"
  }
}
```

`message` states what failed and `hint`, when present, is the only place a
remedy appears: a message never embeds one, so a consumer that keys on the
message does not have to strip a suffix. A hint the CLI knows for a daemon
refusal is appended to the daemon's own hint, separated by `; `. Text output
prints the hint on its own `hint:` line between the `Error:` line and the
envelope. `husker schema` publishes the finite set of stable CLI error kinds
and their exit codes, and that set is exhaustive: a daemon kind the CLI lists
is reported as that kind, and any other is classified by the HTTP status the
daemon answered with. A 400 is a request argument the daemon rejected and is
reported as `invalid_usage` (exit 2), exactly like a flag the parser refuses;
404 is `not_found`, 409 `conflict`, 401 and 403 `permission_denied`, and
anything else `error`. The daemon's message and hint are preserved in every
case.

Two kinds do not come from a daemon status. `timeout` (exit 1) reports an
operation that did not finish within its deadline: `wait`, `job`, `run --dns`,
a preview handshake, or a command the daemon ended at its run timeout.
`confirmation_declined` (exit 6) reports a `[y/N]` prompt answered with
anything but yes, so a script can tell a declined destructive command from one
that ran.

## Stability policy

- Existing structured-output keys and error kinds are additive-only within a
  major release.
- Consumers must ignore unknown fields.
- A field's JSON type is part of the contract.
- Changes to command syntax, mutation policy, output shape, or errors must
  update the typed registry and its semantic tests in the same change.
