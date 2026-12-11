# Settings an administrator can change in the admin interface

The settings below come from the configuration file, and an administrator
with the instance settings permission (`config_edit`) can also change them in
the admin interface without touching the server. The file value is the
default. A value saved in the admin interface wins over it; *Use file* removes
the saved value, and the file value applies again. Each setting shows where
the value in force comes from (*Saved here* or *From file*).

| Setting | Page | Accepted values | A change applies |
| --- | --- | --- | --- |
| `agents.credential_max_lifetime` | Config → Agents | Unlimited, or 1h to 3650d | To credentials issued afterwards; existing credentials keep their expiry |
| `agents.reports.retention` | Config → Agents | 1d to 3650d | At the next cleanup |
| `agents.reports.max_per_agent` | Config → Agents | 1 to 1000000 | To the next report |
| `log.retention` | Config → Recordings | 1d to 3650d | At the next cleanup |
| `log.audit_retention` | Config → Recordings | 1d to 3650d | At the next cleanup |
| `ssh.session_open_timeout` | Config → SSH | Unlimited, or 10s to 1d | To new SSH connections |
| `ssh.session_max_age` | Config → SSH | Unlimited, or 1m to 30d | To new SSH connections |
| `ssh.shell_command_detection` | Config → SSH | On or off | To new SSH and web SSH sessions |

Durations are written as `30m`, `12h`, `7d` or `1h 30m` (units `s`, `m`, `h`,
`d`, `w`). No restart is needed. In a cluster every node reads the saved
values from the shared database.

While `ssh.ticket_max_ttl` is set in the file, the SSH listener accepts a
connection only when the session open timeout and the maximum session age are
both limited, so neither can be saved as unlimited then.

## Retention and cleanup

Warpgate deletes old data in a cleanup pass. After each pass it waits a tenth
of the shorter of the two log retentions (16.8 hours with the defaults of 7
and 365 days) before the next one, so a changed retention applies at the
next pass, not at once. At that pass, data older than the retention in force
is deleted for good:

- `log.retention`: log entries other than the audit log, ended sessions with
  their recordings (files included), and ended user sessions that no longer
  have any session recorded under them.
- `log.audit_retention`: audit log entries, session approval requests,
  provider sync records, and ticket requests other than those of tickets
  still in use and those whose approval is still in force. A ticket request
  cannot ask for longer than this retention, and an approval's grant ends
  before the request is deleted. While an approval is in force, a shorter
  value cannot be saved (or reset to a shorter file value) if it would
  delete the audit log of that request before its grant ends; the refusal
  states the shortest value accepted. A longer value is always accepted. A
  shorter value in the configuration file is not checked: it applies when
  the file is read again.
- `agents.reports.retention`: agent reports.

Shortening a retention therefore deletes everything older than the new value
at the next pass.

## Refused saves

A refused save changes nothing and answers `422` with the reason
(`reason`), the setting (`key`), the bounds where the reason has them (`min`,
`max`, written like the values on the page, such as `1d` or `49h`) and the
refusal in English (`message`). The admin interface shows the refusal in the
language it is set to.

## Audit

A change is recorded as `ResourceChanged1` on the parameters
(`kind = Parameters`), with the saved values before and after under
`setting_overrides`.
