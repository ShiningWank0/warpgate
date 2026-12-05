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
| Ticket expiry | When Warpgate issues the ticket | After the configured ticket lifetime or when its single use is spent |
| `session_open_timeout` | When the gateway accepts the incoming connection | Once authentication to the target finishes. Includes target selection, approval and host-key prompts |
| `session_max_age` | When authentication to the target finishes | When the limit elapses, including during commands and file transfers |

The example accepts only finite-lifetime tickets with one use remaining on
the native SSH listener. Web SSH is disabled by this policy so it cannot
open a separate connection under the user's persistent credentials. The
gateway authenticates to the target with its own configured identity. Users
receive the access ticket through Warpgate.

Enable self-service tickets, configure one use and a ticket duration at or
below the SSH limit, and enable the relevant targets for ticket requests.
A ticket for a target outside a user's roles needs an administrator's
approval. Warpgate's existing requested-ticket activation flow hands the
bearer credential to the signed-in user. Require MFA for gateway web sign-in
using Warpgate's TOTP policy or the SSO provider's MFA policy. Protect the
ticket as a secret until redemption and use the Warpgate host-key fingerprint
when connecting.

Automation and AI agents use [agent accounts](agent-accounts.md) instead of
user accounts: they hold no standing login, reach only a small request API,
and receive their tickets through the same approval queue.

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

Administrators review the request in Warpgate. Their decision requires the
ticket-request permission and is audited. A pending or denied request
cannot be activated. Configure ticket request visibility to include targets
outside users' existing roles when such escalation requests are needed.

Requesters choose temporary or permanent access, and the duration of
temporary access. The request form starts at the configured default ticket
duration, capped by the maxima. A request through the API that names no
duration gets that default, or the maximum when no default is set. Reviewers
see the requested duration and can change the type before approving. Temporary approval enables self-service activation
of a ticket. If a permanent request is approved as temporary, its ticket
is capped at five minutes as well as the configured maxima.

## Targets only role holders may request

Showing targets outside users' roles for requests applies to every target.
To keep a target, such as one that logs in as `root`, out of that list,
turn on **Only users who hold a role for this target can see it or request
tickets** on the target (`ticket_requests_role_holders_only` in the API and
GitOps). Users without one of the target's roles then do not see it among
the requestable targets, and a request for it is refused with the same
"Target not found" answer as for a target that does not exist. The check
runs on the server for both the list and the request.

Role holders can still request a ticket for it. Combine the option with
**Always require admin approval** (`ticket_require_approval`) so such a
request is never auto-approved, and with `require_approval` if every
connection should be held for an administrator.

Without this option, the only way to get the same visibility with existing
settings is to turn off showing targets outside users' roles globally,
which also hides every other target from users without a role for it.
`ticket_requests_disabled` hides the target from everyone, role holders
included.

Permanent approval records the decision without granting live access.
Reference the request UUID in the user-role change and apply it from the
protected configuration repository after review. The existing role
assignment is the source of truth for ongoing access.
