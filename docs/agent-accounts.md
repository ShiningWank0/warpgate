# Agent accounts

An agent account is an identity for a non-human client, such as an automation
job or an AI agent. An administrator creates the account, gives it access
roles and issues it a credential. With that credential the agent can only ask
for time-boxed access (tickets) and use them. Within the scope its roles allow
(its pre-allowed scope), a request is approved without a human; anything
beyond that waits for a human's approval or is refused. The `warpgate-agent`
command-line client wraps the whole flow.

> **Changed defaults.** Agent requests within the pre-allowed scope are now
> approved without a human by default (`agents.auto_approve` defaults to
> `true`), also when self-service tickets are off for people, and agent
> credentials no longer have to expire (`agents.credential_max_lifetime` is
> unset by default). An installation that upgrades without these keys in its
> configuration file changes behaviour. To keep a human approving every agent
> request, add `auto_approve: false` under `agents:`; to keep the earlier
> mandatory expiry, add `credential_max_lifetime: 30d`. Turning
> `ticket_self_service_enabled` off no longer stops agents; see
> [Stopping an agent](#stopping-an-agent).

## What an agent can and cannot do

| An agent can | An agent cannot |
| --- | --- |
| Identify itself (`whoami`) | Sign in to the web interface or hold a cookie session |
| List the targets its access roles grant | See or request targets outside its roles, even when users may request any target |
| Request a ticket for one of those targets, with a duration and a reason; it is approved without a human unless the target requires approval | Request permanent access, or be approved for it; skip the human on a target that requires approval |
| Read the status of its own requests | Read other identities' requests or any other API |
| Activate its own approved request and receive the ticket once | Log in to SSH or any other listener with a password, key, OTP, certificate, SSO or user API token |
| Use the ticket on the target's listener | Hold an admin role or any admin permission |
| File reports and read its own reports back | Read other agents' reports |

These properties are enforced by the gateway, not by the client:

* An agent credential (`wgagent_…` in the `X-Warpgate-Token` header) reaches
  only nine endpoints under `/@warpgate/api/agent/`. The allow-list is one
  function, `warpgate_common::agent_policy::agent_endpoint`, consulted before
  any handler runs. Every other path returns 403 and emits
  `AgentRequestRefused1`. A unit test walks every route registered in the user
  and admin APIs, so an endpoint added later is denied to agents unless it is
  put on the list.
* An agent credential is never a "full user", so user-scoped and admin
  handlers reject it on their own as well.
* The admin API refuses to give an agent a password, OTP, public key, SSO
  identity, client certificate, LDAP link or admin role. Independently, the
  credential checks of every login path refuse agent accounts, an agent's
  admin permission set is always empty, and a user API token never acts for
  an agent.
* An agent's request is approved automatically only if the same request from
  a human would be (the agent holds a role for the target,
  `ticket_auto_approve_existing_access` is on, the default, and the target
  does not require approval) **and** `agents.auto_approve` is on, the
  default. A target with `ticket_require_approval` always waits for a human.
  Agents and people go through the same rules in
  `warpgate_common::ticket_request_policy`: `may_request_target`,
  `may_request_permanent` and `auto_approves_request` add the agent
  conditions to the human rule. For these three rules (which targets may be
  requested, permanent access, approval without a human) Kani proves an agent
  is never wider than a person (`security/kani/ticket_requests.rs`).
* The one exception is the self-service switch
  (`ticket_self_service_enabled`), which is for people: an agent may request
  tickets also while it is off (`requests_open`). Its requests stay bounded
  by its roles and the target's settings above; Kani proves the switch decides
  a person's requests exactly as before.
* An approval is not a standing grant. Activation decides again, from the
  state at that moment, whether the requester could still request the target
  (`may_request_target`): an agent whose role was removed after approval
  cannot activate it, and gets 403 with `TicketActivationRefused1` in the
  audit log. The same holds for people on a target since limited to role
  holders.
* Agent requests must name a duration. Tickets are capped by the target's and
  the global maximum, and their lifetime starts at activation.
* Admin-issued tickets for an agent need an expiry.

Human accounts and their API tokens are unchanged. Note that a user API token
is not subject to the MFA gate, which applies to cookie sessions, and acts with
all of the user's permissions. Restrict it with
`http.user_api_token_allowed_endpoints` where that matters. Use an agent
account, not a user token, for automation.

## Gateway configuration

```yaml
agents:
  # Requests within the agent's pre-allowed scope (a target its roles grant
  # that does not require approval) skip the human. On by default; set to
  # false to have a human approve every agent request.
  auto_approve: true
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

These limits live in the configuration file rather than in the admin
interface, so a compromised administrator session cannot widen them.

Agents do not need self-service tickets (`ticket_self_service_enabled`) to
be on; that switch is for people. Time limits belong on tickets: agent
requests must name a duration, capped by the target's and the global maximum.
For SSH, the [short-lived access settings](ssh-short-lived-access.md) apply to
agents too; `ssh.ticket_max_ttl` with a single use per ticket is recommended.

Model the tiers with targets and roles:

| Tier | Target setting | Agent role | Approval |
| --- | --- | --- | --- |
| Pre-allowed | `ticket_require_approval: false` | Granted | None: approved without a human |
| Needs approval | `ticket_require_approval: true` | Granted | A human approves each request |
| Out of scope | any | Not granted | Refused (the target looks missing) |

Never give an agent a role for administrative (root) access.

## Setting up an agent

1. **Create the agent.** In the admin interface open *Manage → Agents → Add
   an agent*, or call `POST /@warpgate/admin/api/agents` with
   `{"username": "agent-backup", "description": "…", "allowed_ip_ranges":
   ["100.64.0.0/10"]}`. Names are `agent-` followed by lowercase letters,
   digits and hyphens; the prefix is reserved for agents, so the agent is
   recognisable wherever a username appears, including approval
   notifications. `allowed_ip_ranges` restricts both the agent API and
   ticket use. Agents can also be declared in
   [`deploy/access`](../deploy/access/README.md). The Warpgate GitOps
   provider does not manage users and therefore not agents either.
2. **Grant access roles** on the agent's page (or
   `POST /@warpgate/admin/api/users/<agent id>/roles/<role id>`). Default
   roles are not granted to agents.
3. **Issue a credential** on the agent's page, or
   `POST /@warpgate/admin/api/agents/<agent id>/credentials` with
   `{"label": "ci", "allowed_source_ranges": ["100.64.0.0/10"]}`. By
   default the credential does not expire and works until it is revoked; add
   `"expiry": "<RFC 3339>"` to give it one. When the operator sets
   `agents.credential_max_lifetime`, an expiry is required and capped by it.
   The secret is shown once and stored only as a SHA-256 hash; the call needs
   a recent sign-in when made from the web interface. Hand the secret to the
   agent through your secret store.
4. **Rotate** from time to time: issue a second credential (an agent holds at
   most two usable credentials, counting those that do not expire), switch
   the agent, then revoke the old one. The agent's page shows the last use
   time and source address of each credential.
5. **Revoke** a credential or delete the agent at any time; it stops working
   at the next request. Deleting the agent also closes its sessions.

## Stopping an agent

The self-service switch does not stop agents. To stop one, or all:

* delete it, or revoke its credentials;
* remove its access role, so no target is in its scope (an approved request
  can then no longer be activated either);
* close a target to ticket requests (`ticket_requests_disabled`), or make it
  need a human (`ticket_require_approval`);
* set `agents.auto_approve: false`, so a human approves every agent request.

An installation that has agents with self-service tickets off for people:
after upgrading, those agents can request tickets within their roles.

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
request or session it mentions; it keeps their names. Reports are deleted when
they pass `agents.reports.retention`.

## Audit events

Agent events carry `principal_kind = "agent"`.

| Event | When |
| --- | --- |
| `AgentCreated1`, `AgentDeleted1` | An administrator created or deleted an agent |
| `AgentCredentialCreated1` | A credential was issued (with its expiry and whether it is source-restricted) |
| `AgentCredentialRevoked1` | A credential was revoked |
| `AgentCredentialExpired1` | An expired credential was presented |
| `AgentCredentialSourceRejected1` | A valid credential was presented from outside its allowed source ranges |
| `AgentRequestRefused1` | A valid credential called an endpoint outside the agent API |
| `AgentReportSubmitted1` | An agent filed a report (its id, kind, severity, target and body size; not its title or body) |
| `AgentReportsPurged1` | Reports past `agents.reports.retention` were deleted |
| `TicketActivationRefused1` | An approved request was not activated because its requester may no longer request the target |

Requests, approvals and tickets produce the existing
`TicketApprovalRequested1`, `TicketApprovalDecided1` and `TicketCreated1`
events, and sessions the existing session events, all under the agent's
username.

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
| `WARPGATE_AGENT_TOKEN_FILE` | File holding the agent credential; owned by the user, mode 0600. |
| `WARPGATE_AGENT_TOKEN` | The credential itself (environment only, never in the config file). |
| `WARPGATE_AGENT_CA_FILE` | PEM bundle to trust *instead of* the system store, for a private CA. TLS verification cannot be turned off. |
| `WARPGATE_AGENT_SSH_HOST` | SSH listener host (default: the URL's host). |
| `WARPGATE_AGENT_SSH_PORT` | SSH listener port (default 2222). |
| `WARPGATE_AGENT_SSH_HOST_KEY` | The gateway's SSH host public key(s), `ssh-ed25519 AAAA…`; several separated by `;` or newlines. Required for `ssh`. |
| `WARPGATE_AGENT_SSH_PROGRAM` | The OpenSSH client to run (default `ssh`). |

There is no command-line option for the credential. The host key is pinned
from configuration rather than learned on first use; `whoami` prints its
`SHA256:` fingerprint so it can be compared with the admin interface.

### Commands

Every command accepts `--json`.

| Command | Does |
| --- | --- |
| `whoami` | Shows the agent and credential behind the configured secret |
| `targets` | Lists requestable targets, their maximum duration and whether a human approves |
| `requests` | Lists the agent's recent requests |
| `request <target> --duration <d> --reason <text>` | Files a request |
| `status <id>` | Shows a request's status: `pending`, `approved`, `activated` or `denied` |
| `wait <id> [--timeout 15m]` | Polls (2 s, growing to 30 s) until a human decides |
| `activate <id> --secret-file <path>` | Activates an approved request and writes the ticket secret to a new mode-0600 file (never to standard output) |
| `report --kind <kind> --severity <s> --title <text> --body-file <path\|-> [--target <t>] [--request <id>] [--session <id>]` | Files a report; the body comes from a file or stdin (`-`), never from the command line, is checked against both size limits before sending, and is not printed back |
| `reports` | Lists the agent's recent reports, without bodies |
| `ssh <target> [--duration 10m] [--reason <text> \| --request <id>] [--timeout 15m] -- <command…>` | Requests (or reuses an approved request), waits, activates and runs one command |

`ssh` runs the system OpenSSH client once, without a terminal, agent,
forwarding, or the user's ssh_config. Warpgate reads an SSH ticket from the
user name, so the client writes it into a private ssh_config file (mode 0600
in a mode-0700 temporary directory, deleted afterwards) instead of the
command line, where other local users could see it. As with plain `ssh`, the
command words are joined with spaces and run by the target account's shell;
quote accordingly. A ticket is spent by the connection, so retrying needs a
new request.

### Output and exit codes

With `--json`, a command prints one JSON object: `{"ok": true, "data": …}` or
`{"ok": false, "error": {"kind", "message", "hint", "request_id",
"exit_code"}}`. For `ssh` the object goes to standard error, because standard
output belongs to the remote command; its `data` has `request`,
`remote_exit_status` and `ticket_expires_at`.

| Code | `kind` | Meaning and next step |
| --- | --- | --- |
| 0 | | Success |
| 2 | | Invalid command line |
| 3 | `config` | Missing or unsafe configuration (e.g. a credential file readable by others) |
| 4 | `auth` | Credential unknown, expired, revoked or used from a disallowed address: ask for a new one |
| 5 | `not_allowed` | Target not granted or unknown, or not this agent's request |
| 6 | `denied` | A human denied the request |
| 7 | `expired` | Request already activated, or its target is gone: file a new request |
| 8 | `timeout` | Still pending: a human must approve it; `wait` again |
| 9 | `network` | Gateway unreachable or TLS failed |
| 10 | `server` | Unexpected answer from the gateway |
| 11 | `rejected` | The gateway refused the parameters (duration, reason, …) |
| 12 | `ssh` | `ssh` could not connect or authenticate (exit 255) |

`ssh` otherwise exits with the remote command's status. A remote status can
coincide with the codes above; use `--json` when the difference matters.

### Example

```sh
export WARPGATE_AGENT_URL=https://gateway.example.net
export WARPGATE_AGENT_TOKEN_FILE=$HOME/.config/warpgate-agent/token
export WARPGATE_AGENT_SSH_HOST_KEY='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA…'

warpgate-agent targets
# db-replica   Ssh   max 1800s   human approval

warpgate-agent ssh db-replica --duration 10m \
    --reason "check replication lag for ticket OPS-123" -- \
    sudo -n /usr/local/bin/replication-status
# pending approval: a human must approve request 3f6c… in the Warpgate admin UI; …
# (an administrator approves under Status → Requests)
# replica lag: 0s
```

## What remains the operator's job

* **Network reachability.** Expose the gateway's HTTPS and SSH listeners to
  agents only over the private network (for example the tailnet), and limit
  the agent to it in two places. The agent's own allowed IP ranges apply to
  everything it does, the agent API and the use of its tickets on the
  listeners. A credential's `allowed_source_ranges` apply only to calls to the
  agent API made with that credential (requests, activation); they do not
  restrict where a ticket, once handed out, is used.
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
* **Secret delivery and storage** of the credential on the agent's host.
