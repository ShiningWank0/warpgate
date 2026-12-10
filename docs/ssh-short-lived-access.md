# Short-lived SSH access

```yaml
ssh:
  enable: true
  session_open_timeout: 3m
  session_max_age: 30m
  ticket_max_ttl: 5m
```

| Setting | Starts | Expires |
| --- | --- | --- |
| Ticket expiry | When the ticket was issued | After the configured ticket lifetime or when its single use is spent |
| `session_open_timeout` | When the gateway accepts the incoming connection | Once authentication to the target finishes. Includes target selection, approval and host-key prompts |
| `session_max_age` | When authentication to the target finishes | When the limit elapses, including during commands and file transfers |

The example accepts only finite-lifetime tickets with one use remaining on
the native SSH listener. Web SSH is disabled by this policy so it cannot
open a separate connection under the user's persistent credentials. The
gateway authenticates to the target with its own configured identity.

Warpgate no longer creates tickets for a target, by any path: the admin
API's create operation (`POST /tickets`) answers 403 to every administrator
and is recorded as `TicketCreationRefused1`, and the admin interface has no
control for it. Tickets issued by an earlier version keep working as above
until they expire, are used up or are deleted; administrators list and
delete them under **Tickets**. The admin role permission Tickets → Create
(`tickets_create`) has no effect and is not shown. For access a user does
not normally have, use role requests (below): the user asks for a role for
a limited time, and an approved request grants the role. Require MFA for
gateway web sign-in using Warpgate's TOTP policy or the SSO provider's MFA
policy. Protect a remaining ticket as a secret until redemption and use the
Warpgate host-key fingerprint when connecting.

Automation and AI agents use [agent accounts](agent-accounts.md) instead of
user accounts: they hold no standing login, reach only a small request API,
and request roles through the same approval queue.

Limit what each target lets a ticket holder open with its
[SSH channel policy](ssh-channel-policy.md). For agents, use exec only with no
forwarding.

A forced SSH disconnect ends access through Warpgate. Processes deliberately
detached on the target can outlive the connection. Use the target's service
manager or session cgroup policy when detached processes must also end.

## Administrator notifications

Set either or both environment variables on Warpgate and restart the service.

| Environment variable | Value |
| --- | --- |
| `WARPGATE_TICKET_APPROVAL_SLACK_WEBHOOK` | Incoming webhook URL for the administrators' Slack channel |
| `WARPGATE_TICKET_APPROVAL_DISCORD_WEBHOOK` | Incoming webhook URL for the administrators' Discord channel |
| `WARPGATE_TICKET_APPROVALS_URL` | Optional HTTPS link to the review page, such as `https://gateway.example.net/@warpgate/admin#/status/requests` |

Deploy webhook URLs as secrets. Only requests that go to the approval queue
generate a delivery. Warpgate retries failed deliveries from its database.
Delivery is at least once, so providers may show a duplicate if a worker
restarts after a successful send. The request UUID identifies duplicates.

For a bot that also posts decisions, alerts and agent reports, and lets
administrators decide narrowly allowed requests with buttons, see
[Discord integration](discord.md) (Japanese). To post requests to one Slack
channel and decide them there with buttons, see
[Slack integration](slack.md) (Japanese).

## Role requests

A request asks for a role the requester does not hold, for a limited time.
Approving it grants the role until the time is up; nothing is handed out
and nothing has to be activated. When the time is up the role is removed
and sessions that depended on it end within seconds. People and agents
follow the same rules.

Roles granted in the configuration (users' role assignments, GitOps, SSO
mappings) have no end. Roles granted by an approved request always end.

### Settings

Under **Config → Parameters → Authentication → Tickets**:

| Setting | API / GitOps | Effect |
| --- | --- | --- |
| Allow users and agents to request roles | `ticket_self_service_enabled` | Master switch. Off: listing requestable roles answers 403 and filing a request 400 |
| Require description on ticket requests | `ticket_require_description` | A request without a reason is refused |
| Max request duration | `ticket_max_duration_seconds` | Cap for every role. With a role's own maximum, the smaller applies |
| Default ticket duration | `ticket_default_duration_seconds` | Used when a request names no duration, capped by the maximum (at least 60 s) |
| Pending requests expire after | `ticket_request_expiry_seconds` | Off when blank (the default). A request still pending this long after it was filed is denied automatically (at least 60 s) |
| Roles that can be requested | `GET /requestable-roles`, `GET/PUT /role/{id}/requests` | Per role: requestable or not, its maximum, and the role a requester must hold (anyone when unset) |

A role is requestable only when an administrator says so. Changing that
needs the permission to assign roles and is audited
(`RequestableRoleChanged1`). Deleting a role removes its requests and its
setting; deleting the role named as "requestable by" removes the setting
too, so the role is no longer requestable.

A request needs a duration. When it names none, the default applies, or the
maximum when no default is set; with neither, the request is refused. The
shortest is 60 seconds.

### Filing and deciding

Users file requests on the gateway's **Ticket requests** page or with
`GET /ticket-request-roles` and `POST /ticket-requests`
(`{"role_name": "...", "duration_seconds": 3600, "description": "..."}`).
Agents use `GET /agent/requestable-roles` and `POST /agent/ticket-requests`.
The list shows only roles the requester may ask for: requestable, its
"requestable by" role held if one is set, and not already held. A request
for anything else is answered "not found", whether the role does not
exist, is not requestable or the requester is not eligible; a role already
held answers 409.

Administrators with the ticket-request permission decide in
**Status → Requests**, or with the Slack or Discord buttons. Approval reads
the settings again: a role that is no longer requestable, or a requester
who no longer meets its requirement, is refused, and the duration is capped
by the maximum in force at that moment. A request filed by an account an
administrator has since disabled stays pending and is not approved, here or
in chat, until the account is enabled again; it can be denied. The grant
starts at approval.
Approval never shortens a grant the requester already has and never turns a
standing assignment into a time-limited one. Each decision is audited
(`TicketApprovalDecided1`, and `TicketRoleGranted1` for the grant).

With **Pending requests expire after** set, a request that nobody decides
within that time from its filing is denied automatically: no deciding user,
the reason `Expired: not decided in time`, and `expiry` as where it was
denied (`via` in `TicketApprovalDecided1`). Every node checks at least
every 30 seconds. An approval after the limit is refused even before that
check, and nothing changes: the admin API answers 409, and a chat press
is told the request has expired (audited with the reason `expired`). The
Slack and Discord posts name an automatic expiry as the decider, and the
admin request list and the requester's own list on the gateway say
**Expired: not decided in time** in place of the reason (both APIs'
request views carry `denied_via`). Requests
already approved, denied or cancelled are not touched, and with the setting
blank requests stay pending until someone decides them. Login approvals are
not affected.

The request list and the Slack and Discord posts show whether the role
allows any command and whether it shows secrets unmasked. What was shown
holds at the moment of approval: the approval carries it (the admin API
takes `any_command` and `secrets_unmasked` on the approve call; a chat
button carries it in its value), and a role that allows more by then is
not granted. The admin API answers 409; a chat press is told the request
changed, and the post is updated so the next press decides. A role that
became lighter is approved as usual.

A request for a **heavy** role is marked **⚠️ Heavy request** at the top
of its row in the request list and of its Slack and Discord post, with no
reasons (the marker listed them before). A role is heavy when it allows any
command or shows secrets unmasked, or when an administrator marks it (the
"Heavy role" switch on the role's page, or `PUT /role/{id}/heavy`; audited
as `RoleHeavyChanged1`). While the role allows any command or shows secrets
unmasked, the mark cannot be taken off (409; the switch stays on); with
both off, the administrator's own mark applies again. Whether a role is
heavy is computed (`RequestWeight::of_role`), not stored, so every path
that changes a role agrees. The mark grants nothing; the admin API takes
the `heavy` that was shown and audits it as `shown_heavy`.

A Slack or Discord post also shows what approving would grant: the role's
targets (split into those new for the requester and those already
reachable, the first five of each by name), whether any command may run or
how many registered commands, whether secrets are masked, and the role's
description. A reply under the post lists every target and the full command
line of each registered command, with its parameters as placeholders and
the values each accepts. Text from administrators and requesters passes
through [secret masking](secret-masking.md) before it leaves Warpgate.

A chat approve button carries a digest of what its post showed of the role:
its name and description, target names and which of them the requester
can reach already, commands and their command lines, any command, secrets
unmasked and whether the role is heavy. When the role differs at
the moment of the press, nothing is approved: the presser is told the
request changed, and the post and its reply are rewritten, so the next
press decides on what is shown. Buttons posted before digests existed are
treated the same way. Which targets the requester can reach already is
part of what was shown: when another time-limited role of the requester
ends after the post, a target shown as already reachable becomes new, and
the old button is refused once while the post is rewritten. Approvals in
the admin interface are not affected by
the digest: they check the weight only, as above.

### Audit events

The audit log records who filed which request, with what reason, and how
it was decided. Reasons are written on one line and cut at 2000
characters.

| Event | When | Carries |
| --- | --- | --- |
| `TicketApprovalRequested1` | A request was filed | Request id, requester id and name, whether it is an agent, role, duration, reason, and the role's weight at filing (`any_command`, `secrets_unmasked`, `heavy`) |
| `TicketRequestRefused1` | A request was refused when it was filed | Requester id and name, whether it is an agent, the role name as asked, duration, reason, and why (`disabled`, `unknown_role`, `not_requestable`, `not_eligible`, `already_held`, `already_pending`, `no_role`, `description_required`, `description_too_long`, `invalid_duration`, `duration_above_maximum`, `no_duration`, `ticket_session`) |
| `TicketApprovalDecided1` | A request was approved or denied | Request id, requester, role, decider id and name, approved or not, where (`via`: `admin`, `slack`, `discord`, or `expiry` for an automatic denial), the deny reason, and for an approval the weight the approver was shown (`shown_any_command`, `shown_secrets_unmasked`, `shown_heavy`; the admin interface passes the `heavy` its list showed). For an approval from a chat button, also the target names the post showed (`shown_targets`, a JSON list) and its digest (`shown_digest`) |
| `TicketRoleGranted1` | An approval granted the role | Request id (the same as in `TicketApprovalDecided1`), requester, role, and when the grant ends |

The requester is told less than `TicketRequestRefused1` records: an
unknown role, one that is not requestable and one they may not request all
answer "not found".

### Requests filed before roles

Requests for a target, filed before requests asked for a role, cannot be
approved any more. Pending ones are denied by the upgrade with a reason
that asks the requester to file a new request for a role. Requests approved
but never activated stay inert. Tickets already issued stay valid until
they expire. The per-target request settings (`ticket_requests_disabled`,
`ticket_require_approval`, `ticket_max_duration_seconds`,
`ticket_max_uses`, `ticket_requests_role_holders_only`) and the global
`ticket_auto_approve_existing_access`, `ticket_request_show_all_targets`
and `ticket_max_uses` are kept in the database and API but no longer affect
requests; the admin interface does not show them.
