# Agent accounts

An agent account is an identity for a non-human client, such as an automation
job or an AI agent. An administrator creates the account, grants it access
roles and registers its SSH public key. The agent logs in on the SSH listener
with that key, like a person with a key, and reaches the targets of its roles.
A separate API credential lets it file requests and reports. The
`warpgate-agent` command-line client wraps both.

## What an agent can and cannot do

| An agent can | An agent cannot |
| --- | --- |
| Log in on the SSH listener with a registered SSH public key | Log in with a password, OTP, certificate, SSO, ticket-less web approval or user API token |
| Reach the SSH targets of its access roles | Reach targets outside its roles |
| Run many commands over one SSH connection | Sign in to the web interface or hold a cookie session |
| With its API credential: identify itself (`whoami`), list its targets, request a role for a limited time and follow the request, file and read its own reports | Use the API credential to log in over SSH, or reach any API outside the agent API |
| | Hold an admin role or any admin permission |
| | Read other agents' reports |

These properties are enforced by the gateway, not by the client:

* **SSH login is the registered key, alone.** An agent cannot answer a
  second factor, so none is asked of it: on the SSH listener its registered
  public key alone logs it in, whatever MFA enforcement or the per-protocol
  credential requirements say for people. In exchange nothing else ever logs
  an agent in: not a password, one-time code, SSO identity, in-browser
  approval or client certificate, even if one existed for the account, and
  not the web interface or any other listener. Where public keys are not
  offered, an agent cannot log in at all. The account's allowed IP ranges and
  disabled entry points still apply, as for a person.
  The rule is `AgentKeyPolicy` (`warpgate-common/src/auth/policy.rs`),
  chosen for every agent by `get_credential_policy`, with `user_for_login`
  refusing any other credential (`warpgate-core/src/config_providers/db.rs`).
  People's logins are unchanged.
* **Roles decide the targets.** After login the agent selects a target with
  `<agent>:<target>` as the SSH user name, and the gateway checks the agent's
  roles exactly as for a person.
* **Roles decide the commands.** The gateway checks every request in the
  session against the agent's roles, as for a person. A role without "any
  command" lets the agent run only the registered commands assigned to it:
  no shell, terminal, subsystem or forwarding of any kind. See
  [registered commands](registered-commands.md) (Japanese).
* **The API credential stays narrow.** An agent credential (`wgagent_…` in
  the `X-Warpgate-Token` header) reaches only the endpoints under
  `/@warpgate/api/agent/`. The allow-list is one function,
  `warpgate_common::agent_policy::agent_endpoint`, consulted before any
  handler runs. Every other path returns 403 and emits `AgentRequestRefused1`.
  A unit test walks every route registered in the user and admin APIs, so an
  endpoint added later is denied to agents unless it is put on the list. The
  API credential is not an SSH credential.
* The admin API refuses to give an agent a password, OTP, SSO identity,
  client certificate, LDAP link or admin role. It accepts SSH public keys. An
  agent's admin permission set is always empty, and a user API token never
  acts for an agent.
* **Requests ask for a role.** With its API credential an agent can ask for
  one of the roles it may request, for a limited time and with a reason. A
  human approves or denies it. Approval gives the role to the agent's own
  login until the grant ends; there is no ticket or secret to hand over.

Human accounts and their API tokens are unchanged. Note that a user API token
is not subject to the MFA gate, which applies to cookie sessions, and acts with
all of the user's permissions. Restrict it with
`http.user_api_token_allowed_endpoints` where that matters. Use an agent
account, not a user token, for automation.

## Gateway configuration

```yaml
agents:
  # Optional cap on agent credentials. Unset by default: no cap, and a
  # credential may be issued without an expiry. When set, every credential
  # needs an expiry within it.
  # credential_max_lifetime: 30d
  reports:
    # Reports older than this are deleted (default 365 days)
    retention: 365d
    # Most reports one agent may have stored (default 10000). At the limit
    # new reports are refused; nothing is deleted to make room.
    max_per_agent: 10000
```

`credential_max_lifetime` and the two `reports` limits in the file are
defaults: an administrator with the instance settings permission can change
them under *Config → Agents* in the admin interface, and a value saved there
wins over the file (see [operational settings](operational-settings.md)).

> **Changed default.** Agent credentials no longer have to expire:
> `agents.credential_max_lifetime` is unset by default (it was 30 days). An
> installation that upgrades without this key keeps its existing credentials
> as they are, and new ones may be issued without an expiry. Add
> `credential_max_lifetime: 30d` under `agents:` to keep the earlier mandatory
> expiry.

Model the tiers with targets and roles:

| Tier | Agent role |
| --- | --- |
| Read-only | Granted; the target account can only read |
| Change | Granted only while needed, by request and human approval |
| Administrative (root) | Never granted to an agent |

## Setting up an agent

1. **Create the agent.** In the admin interface open *Manage → Agents → Add
   an agent*, or call `POST /@warpgate/admin/api/agents` with
   `{"username": "agent-backup", "description": "…", "allowed_ip_ranges":
   ["100.64.0.0/10"]}`. Names are `agent-` followed by lowercase letters,
   digits and hyphens; the prefix is reserved for agents, so the agent is
   recognisable wherever a username appears, including approval
   notifications. `allowed_ip_ranges` restricts SSH logins and the agent API.
   Agents can also be declared in [`deploy/access`](../deploy/access/README.md).
   The Warpgate GitOps provider does not manage users and therefore not
   agents either.
2. **Grant access roles** on the agent's page (or
   `POST /@warpgate/admin/api/users/<agent id>/roles/<role id>`). Default
   roles are not granted to agents.
3. **Make the key on the agent's machine.** The agent's operator runs, on the
   machine where the agent runs:

   ```sh
   ssh-keygen -t ed25519 -f ~/.config/warpgate-agent/id_ed25519 -C agent-backup
   ```

   The private key never leaves that machine. Warpgate and `warpgate-agent`
   see only the public key and the path to the private key file;
   `warpgate-agent` creates no keys and uses no key agent or keychain.
4. **Register the public key** on the agent's page under *SSH keys*, or
   `POST /@warpgate/admin/api/users/<agent id>/credentials/public-keys` with
   `{"label": "backup host", "openssh_public_key": "ssh-ed25519 AAAA…"}`.
   Delete it there to stop the key at the next login.
5. **Issue an API credential** if the agent files requests or reports: on the
   agent's page under *API credentials*, or
   `POST /@warpgate/admin/api/agents/<agent id>/credentials` with
   `{"label": "ci", "allowed_source_ranges": ["100.64.0.0/10"]}`. By
   default the credential does not expire and works until it is revoked; add
   `"expiry": "<RFC 3339>"` to give it one. When a maximum credential lifetime
   is set (`agents.credential_max_lifetime`, or *Config → Agents*), an expiry
   is required and capped by it.
   The secret is shown once and stored only as a SHA-256 hash; the call needs
   a recent sign-in when made from the web interface. Hand the secret to the
   agent through your secret store. An agent holds at most two usable API
   credentials, so it can rotate: issue a second, switch, revoke the old one.
6. **Revoke** a key or credential, or delete the agent, at any time. Deleting
   the agent also closes its sessions. Its requests (pending or decided) and
   its tickets are deleted with it in the same transaction, as for a person;
   session records stay, but one admitted by such a ticket no longer says
   which ticket admitted it.
7. **Disable** the agent to stop it without deleting anything: *Disable* on
   its page, or `PUT /@warpgate/admin/api/agents/<agent id>/disabled` with
   `{"disabled": true}` (the *users edit* permission). Its sessions close at
   once and a login in progress is refused; its key logs it in nowhere, its
   API credentials reach no part of the agent API, and its pending requests
   cannot be approved (they can be denied). Its keys, credentials, roles and
   reports stay; time-limited roles keep running out. *Enable*
   (`{"disabled": false}`) restores it as it was.
   People's accounts are disabled the same way on their page
   (`PUT /@warpgate/admin/api/users/<user id>/disabled`); nobody can disable
   their own account or the last enabled full administrator.

The gateway's SSH host public key, which the agent pins, is listed under
*Manage → SSH keys* in the admin interface.

## Reports

An agent can file a report with Warpgate: a **periodic check**
(`periodic_check`), a **vulnerability** investigation (`vulnerability`) or a
**work log** (`work_log`). A report has a title (one line, at most 200
characters), a severity (`info`, `low`, `medium`, `high`, `critical`), a
plain-text body (at most 32 KiB of UTF-8, and at most 48 KiB once JSON-encoded,
where control characters such as terminal colour codes take up to six bytes;
the CLI checks both before sending) and, optionally, the target, the
ticket request and the session it is about. The target must be one the
agent's roles grant; the request and the session must be the agent's own.

Warpgate is the record of a report. The body may contain whatever the agent
saw, secrets included, so it stays in Warpgate: notifications to chat carry
only the title, severity and a link to the report in the admin interface.
See [Discord integration](discord.md) (Japanese) for posting them to Discord.
Agents read back only their own reports.

Administrators with the *sessions view* permission find reports under
*Status → Agent reports*, filtered by kind, severity, agent and period. Report
text is untrusted agent output: the interface shows it as plain text and does
not render markup or follow links in it. A report outlives the agent, target,
request or session it mentions; it keeps their names. Reports are deleted at
the first cleanup after they pass the report retention
(`agents.reports.retention`, or *Config → Agents*).

## Audit events

Agent events carry `principal_kind = "agent"`.

| Event | When |
| --- | --- |
| `AgentCreated1` | An administrator created an agent |
| `AgentDeletionStarted1` | An administrator's deletion of an agent passed the checks that refuse it; `AgentDeleted1` or `AgentDeletionFailed1` follows |
| `AgentDeleted1` | The deletion was committed: the agent, its roles and its credentials are gone |
| `AgentDeletionFailed1` | The deletion failed after it started (`reason`: the error's text, one line, at most 500 characters) and was rolled back: the agent, its roles and its credentials are all still there |
| `AgentCredentialCreated1` | A credential was issued (with its expiry and whether it is source-restricted) |
| `AgentCredentialRevoked1` | A credential was revoked |
| `AgentCredentialExpired1` | An expired credential was presented |
| `AgentCredentialSourceRejected1` | A valid credential was presented from outside its allowed source ranges |
| `AgentRequestRefused1` | A valid credential called an endpoint outside the agent API |
| `AgentReportSubmitted1` | An agent filed a report (its id, kind, severity, target and body size; not its title or body) |
| `AgentReportsPurged1` | Reports past `agents.reports.retention` were deleted |
| `UserDeletionStarted1`, `UserDeleted1`, `UserDeletionFailed1` | The same three steps when an administrator deletes a person (`DELETE /users/{id}`); these carry no `principal_kind` |
| `AccountDisabled1`, `AccountEnabled1` | An administrator disabled or enabled the account (also for people, with `is_agent = false`) |
| `EntryPointRefused1` with `account_disabled = true` | A disabled account was refused (`via` says how it came, for example `agent credential`) |

SSH logins and commands produce the existing session events under the
agent's username: one session per SSH connection, an `SshExecRequested1` event
and an exec recording for every command run in it. An agent's role
requests, the refusals at filing and the decisions are in the audit log like
a person's; see [Audit events](ssh-short-lived-access.md#audit-events).

## The `warpgate-agent` client

Build it from the repository for Linux or macOS:

```sh
cargo build --release -p warpgate-agent
```

### Configuration

Settings come from the environment, optionally from a `KEY=VALUE` file
(`--config`, `WARPGATE_AGENT_CONFIG`, or `~/.config/warpgate-agent/config`
when present), with the environment taking precedence. The file must be
owned by the user and not writable by others.

| Setting | Meaning |
| --- | --- |
| `WARPGATE_AGENT_URL` | `https://` URL of the gateway. Plain HTTP is refused. |
| `WARPGATE_AGENT_SSH_KEY_FILE` | Path of the agent's private key; owned by the user, mode 0600. Needed to open an SSH connection. Only the path is used: the client passes it to `ssh`. |
| `WARPGATE_AGENT_SSH_HOST` | SSH listener host (default: the URL's host). |
| `WARPGATE_AGENT_SSH_PORT` | SSH listener port (default 2222). |
| `WARPGATE_AGENT_SSH_HOST_KEY` | The gateway's SSH host public key(s), `ssh-ed25519 AAAA…`; several separated by `;` or newlines. Required for `ssh` and `session`. |
| `WARPGATE_AGENT_SSH_PROGRAM` | The OpenSSH client to run (default `ssh`). |
| `WARPGATE_AGENT_NAME` | The agent's username. Optional: without it, `ssh` asks the agent API (`whoami`, needs the API credential). |
| `WARPGATE_AGENT_STATE_DIR` | Private directory for the SSH control sockets (default `$XDG_RUNTIME_DIR/warpgate-agent`, else `~/.cache/warpgate-agent`). Created with mode 0700; refused if it belongs to someone else or others can access it, or if it is too long for a socket path. |
| `WARPGATE_AGENT_TOKEN_FILE` | File holding the API credential; owned by the user, mode 0600. Needed for the API commands only. |
| `WARPGATE_AGENT_TOKEN` | The API credential itself (environment only, never in the config file). |
| `WARPGATE_AGENT_CA_FILE` | PEM bundle to trust *instead of* the system store, for a private CA. TLS verification cannot be turned off. |

There is no command-line option for the credential or the key. The host key
is pinned from configuration rather than learned on first use; `whoami`
prints its `SHA256:` fingerprint so it can be compared with the admin
interface.

### Commands

Every command accepts `--json`.

| Command | Does |
| --- | --- |
| `ssh <target> [--idle 10m] -- <command…>` | Runs one command on the target over the shared connection, opening it first if needed |
| `session open <target> [--idle 10m]` | Opens the shared connection now |
| `session check <target>` | Tells whether it is open |
| `session close <target>` | Closes it, which ends the Warpgate session |
| `whoami` | Shows the agent and API credential |
| `targets` | Lists the targets the agent's roles give it now |
| `roles` | Lists the roles the agent may request, with their longest duration |
| `requests` | Lists the agent's recent requests |
| `request <role> [--duration <d>] --reason <text>` | Asks for a role for a limited time (the gateway's default duration when none is given) |
| `status <id>` | Shows a request's status (`pending`, `approved` with the end of the grant, `denied`; `activated` only for old ticket requests); for a denied one, `denied_via` says where a human denied it (`admin`, `slack` or `discord`), or `expiry` when nobody decided it in time |
| `wait <id> [--timeout 15m]` | Polls (2 s, growing to 30 s) until a human decides |
| `report --kind <kind> --severity <s> --title <text> --body-file <path\|-> [--target <t>] [--request <id>] [--session <id>]` | Files a report; the body comes from a file or stdin (`-`), never from the command line, is checked against both size limits before sending, and is not printed back |
| `reports` | Lists the agent's recent reports, without bodies |

### One connection, many commands

`ssh` uses OpenSSH connection sharing. The first command for a target starts
a background `ssh` (the *master*) that logs in to Warpgate as
`<agent>:<target>` with the agent's key and stays connected. Each command
then runs as a separate `ssh` client that sends its command over the
master's connection. Warpgate sees one SSH session from the agent; it keeps
one connection to the target for that session, and checks, records and
audits every command in it. The master exits after `--idle` without
commands, or at `session close`.

Every `ssh` run uses a private ssh_config file (mode 0600 in a mode-0700
temporary directory, deleted afterwards), never the user's or the system's
ssh_config. It pins the gateway's host key, offers only the configured key,
and turns off the key agent, password and keyboard-interactive login, agent
forwarding, port forwarding, local commands and the terminal. Only the
master reads the private key; the command clients carry no key. As with plain
`ssh`, the command words are joined with spaces and run by the target
account's shell; quote accordingly.

What the OpenSSH manual pages (`ssh(1)`, `ssh_config(5)`, OpenSSH 10) state,
and what this design relies on:

* `ControlMaster yes` makes the master listen on the control socket;
  `ControlPersist <time>` keeps it in the background until the connection
  has been idle that long.
* With `ControlMaster no`, a client uses an existing master and "falls back
  to connecting normally" if the socket does not exist or is not listening.
* `ControlPath` should include `%C` (a hash of the local host, remote host,
  port, user and jump host) and be in a directory not writable by other
  users.
* `ssh -O check` and `ssh -O exit` ask the master whether it is running and
  tell it to exit; `-M`, `-N` and `-f` start a master without a command in
  the background.
* `IdentityAgent none` keeps ssh from using a key agent; `IdentitiesOnly yes`
  offers only the configured identity; `IdentityFile none` loads none;
  `BatchMode yes` never prompts; `-F` replaces the per-user configuration and
  skips the system-wide one.

What follows from that by inference, not from the manuals:

* Because the command clients have `IdentityFile none`, the fallback above
  cannot log in, so a client never opens a second connection by accident: a
  missing master shows as an `ssh` error (exit code 12).
* Anyone who can connect to the control socket can run commands over the
  agent's connection, which is why the state directory must be private.
* ssh adds a temporary suffix to the socket name while it creates it, and
  socket paths are limited (104 bytes on macOS, 108 on Linux), so the client
  refuses a state directory longer than 46 bytes.

### Output and exit codes

With `--json`, a command prints one JSON object: `{"ok": true, "data": …}` or
`{"ok": false, "error": {"kind", "reason", "message", "hint", "request_id",
"exit_code"}}`. `reason`, when present, is a stable code finer than `kind`
(see below); `hint` says what the agent can do next. For `ssh` the object goes to standard error, because standard
output belongs to the remote command; its `data` has `target`, `connection`
(`opened` or `reused`) and `remote_exit_status`.

| Code | `kind` | Meaning and next step |
| --- | --- | --- |
| 0 | | Success |
| 2 | | Invalid command line |
| 3 | `config` | Missing or unsafe configuration (e.g. a key or credential file readable by others, a shared state directory) |
| 4 | `auth` | API credential unknown, expired, revoked or used from a disallowed address: ask for a new one |
| 5 | `not_allowed` | Role or target unknown or not this agent's, not this agent's request, or outside the agent API; or the gateway refused the SSH command (`reason` says why, see below) |
| 6 | `denied` | A human denied the request; `reason` says where (see below) |
| 7 | `expired` | An old ticket request, already used: request a role instead |
| 8 | `timeout` | Still pending: a human must approve it; `wait` again |
| 9 | `network` | Gateway unreachable or TLS failed |
| 10 | `server` | Unexpected answer from the gateway |
| 11 | `rejected` | The gateway refused the parameters (duration, reason, …); `reason` `already_held` when the agent already holds the role (no request needed) |
| 12 | `ssh` | `ssh` could not connect or log in (unregistered key, no role for the target, disallowed address), or the shared connection went away (exit 255) |

`ssh` otherwise exits with the remote command's status. A remote status can
coincide with the codes above; use `--json` when the difference matters.

`warpgate-agent --help` and the `--help` of each command summarise the
codes and reasons for the agent.

#### Where a request was denied

A denial (exit 6) has one of these `reason`s. The agent API's request
objects carry the same as `denied_via`.

| `reason` | `denied_via` | Denied |
| --- | --- | --- |
| `denied_by_admin` | `admin` | In the Warpgate admin interface, or with the admin API |
| `denied_in_slack` | `slack` | With the Deny button in Slack |
| `denied_in_discord` | `discord` | With the Deny button in Discord |
| `denied` | `expiry` | Automatically: nobody decided it within the pending-request limit (`deny_reason` is `Expired: not decided in time`) |
| `denied` | absent | Before the gateway recorded where (older requests) |

`deny_reason` is the free text an administrator may enter in the admin
interface. The chat buttons set only a fixed text (`Denied from Slack`,
`Denied from Discord`); no text typed in chat reaches the agent.

#### Why the gateway refused a command

When the gateway refuses the command of `ssh` (exec), it writes one line to
the channel's standard error and ends the channel with exit status 255,
without passing the command on to the target. OpenSSH prints the line like
any remote error output and exits with 255:

```text
warpgate: refused: command_not_available: No such command is available to you on this target.
```

The gateway does not answer with an SSH request failure here: OpenSSH drops
standard error that arrives with a failed request, so the reason would never
be shown. A shell or subsystem request (SFTP) the channel policy refuses ends
the same way.

`warpgate-agent ssh` passes ssh's standard error on unchanged. When ssh exits
with 255 and its standard error has such a line, it reports `not_allowed`
(exit 5) with the line's code as `reason`, instead of `ssh` (exit 12). The
line is a fixed text per code: it contains nothing from the request, the
target or the gateway's configuration.

| `reason` | Refused because | What to do |
| --- | --- | --- |
| `channel_not_allowed` | The target's channel policy does not allow this kind of request | Do not retry; ask an administrator or use another target |
| `registered_commands_only` | The agent's roles allow only registered commands on this target, and the request was a shell, terminal, subsystem or forwarding | Send `-- <command> key=value …` |
| `no_access` | The agent no longer holds a role that includes the target (removed, or the grant ended) | Do not retry; request the role again or ask an administrator |
| `check_failed` | The gateway could not read the permissions | Retry later; tell an administrator if it persists |
| `malformed_request` | The request is not `<command> key=value …` | Send a command name and arguments, single spaces |
| `request_too_long` | Longer than the gateway accepts (2048 bytes) | Shorten it |
| `command_not_available` | No such registered command, or one the agent's roles do not assign (the two are not told apart) | Use only the registered commands the roles assign |
| `unknown_argument`, `duplicate_argument`, `missing_argument`, `invalid_value` | The arguments do not match the command's declaration | Give each argument once, with a value of its type |

The permissions are checked before the arguments, so an unassigned command
with wrong arguments is also `command_not_available`. The audit record keeps
the finer reason (`unknown_command`, `not_permitted`, …). See
[registered commands](registered-commands.md) (Japanese) for how roles
assign commands. A refused command does not close the shared connection: the
next command runs as usual.

A refusal line alone is not trusted: the remote command's own output could
contain one, so it counts only when ssh exits with 255. A command on the
target that prints such a line and exits with 255 looks the same to the
client. Exit 255 without such a line stays `ssh` (exit 12): ssh could not
log in (the gateway gives no reason at the SSH listener), or the shared
connection went away.

#### When the access ends

When the access an `ssh` command runs on has an end (a granted role
request, a role assigned until a date, a ticket with an expiry), the gateway
writes one line to the command's standard error before anything from the
target, and nothing on standard output:

```text
warpgate: notice: access_ends: Access to this target ends at 2026-12-06T12:00:00Z unless changed.
```

The time is UTC, written like `grant_expires_at`. It is the end recorded when
the command starts; an administrator or a cancelled approval can still move
it. When the gateway closes the session because the access reached that end,
running commands get `warpgate: notice: access_expired: Session closed:
access to this target expired.` on standard error. `warpgate: notice:` lines
are information only: `warpgate-agent ssh` passes them on and they do not
change its exit code.

### Example

```sh
export WARPGATE_AGENT_URL=https://gateway.example.net
export WARPGATE_AGENT_NAME=agent-backup
export WARPGATE_AGENT_SSH_KEY_FILE=$HOME/.config/warpgate-agent/id_ed25519
export WARPGATE_AGENT_SSH_HOST_KEY='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA…'

warpgate-agent ssh db-replica -- sudo -n /usr/local/bin/replication-status
# replica lag: 0s
warpgate-agent ssh db-replica -- df -h /var/lib/postgresql
# (same connection, same Warpgate session)
warpgate-agent session close db-replica
```

## What remains the operator's job

* **Network reachability.** Expose the gateway's HTTPS and SSH listeners to
  agents only over the private network (for example the tailnet), and limit
  the agent to it. The agent's allowed IP ranges apply to its SSH logins and
  to the agent API. A credential's `allowed_source_ranges` apply only to
  calls made with that API credential.
* **The private key.** It stays on the agent's machine, readable only by the
  account the agent runs as. Delete its public key in Warpgate when the
  machine is retired or the key may have leaked.
* **The target-side account.** The gateway connects to the target as the
  account configured on the target, not as the agent. Give that account only
  what the tier needs: for a read-only tier, no write access; for commands
  that need privileges, narrowly scoped `sudo` rules with `NOPASSWD` limited
  to specific commands, and no shell escapes.
* **Never grant administrative targets to agent roles.** The gateway cannot
  tell which targets are root-equivalent.
* **Approver discipline.** Read the reason, check the requested duration, and
  deny anything unexpected. Approval notifications show the `agent-` name.
* **Process lifetime on the target.** A forced disconnect ends the session,
  but processes deliberately detached on the target can outlive it; use the
  target's service manager or cgroup limits.
* **Secret delivery and storage** of the API credential on the agent's host.
