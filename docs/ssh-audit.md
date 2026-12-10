# SSH audit correlation

Warpgate sends two environment variables on each target SSH session channel
before starting a shell, exec command, or subsystem. The values are generated
by Warpgate. The SSH proxy ignores client requests to set either name.

| Environment variable | Correlation field |
| --- | --- |
| `WARPGATE_SESSION_ID` | Warpgate audit field `session`, the user-session UUID |
| `WARPGATE_CHANNEL_ID` | Warpgate audit field `channel_id`, the channel UUID |

Configure the target OpenSSH server to accept the two variables. Scope the
listener or target account to connections from Warpgate and restrict access
to the gateway's SSH identity.

```sshconfig
AcceptEnv WARPGATE_SESSION_ID WARPGATE_CHANNEL_ID
```

Use these values in an entry recorded by your target's trusted SSH audit
configuration before handing control to the user. For example, an
administrator can use the sshd log of environment requests at `LogLevel
DEBUG2` to associate the IDs with the sshd process and its connection tuple.
Verify the messages for the installed OpenSSH version and restrict access to
these logs. Debug logging can also contain other environment values. In
production use the narrowest trusted collection available on the target.

When the target authenticates Warpgate with an SSH certificate, its existing
signed key ID has the form `warpgate:<username>:<session UUID>` and appears
in authoritative target authentication logs. Certificate authentication
also supports connection-level correlation for port-forward-only use.

Within Warpgate, the `SshSessionLinked1` audit event maps the user-session
UUID to the `target_session_id` used by its recordings. The
`SshExecRequested1` event records the original exec request.
`SshShellCommandObserved1`, logged only when shell command detection is on,
is an inference from the visible terminal stream.
For exact process execution and file access, collect target OS audit events
and join them through the trusted session-start evidence. Treat environment
values read from an already-running user shell as user-controlled.

## Shell command detection

On channels with a terminal (PTY), Warpgate can infer the commands a user
enters from the terminal stream and log each one as
`SshShellCommandObserved1`. The same setting applies to web SSH sessions.
It is off by default. To switch it on:

```yaml
ssh:
  shell_command_detection: true
```

An administrator can also switch it under *Config → SSH* (*Log shell
commands*) in the admin interface; a value saved there wins over the file and
applies to new sessions (see [operational settings](operational-settings.md)).

When it is on, Warpgate runs a terminal emulator over the output of each PTY
channel and reads the submitted command line from the emulated screen.

When it is off, that emulator does not run and no `SshShellCommandObserved1`
events are logged. Commands typed into an interactive shell are then found by
replaying the session recording. `SshExecRequested1` records exec requests
exactly either way, and recordings are not affected by this setting.

If detection fails on a channel, Warpgate logs one
`SshShellCommandAuditGap1` event with the session ID, the channel ID and a
reason, and stops detecting commands on that channel for the rest of its
life. The traffic, the recording and the SFTP audit of that channel and of
every other channel continue.

Terminal recordings also run a terminal emulator over the session's output, to
store snapshots that let the player seek. If it fails, Warpgate logs one
`TerminalRecordingSnapshotGap1` event with the recording ID, the target
session ID and a reason. The recording keeps every byte of the session, but
stores no further snapshots.

Both emulators receive the session output through a filter that caps the
numeric parameters of control sequences at the largest screen size and the
body of each string sequence (OSC, DCS, SOS, PM, APC) at 1024 bytes. This does
not change what the emulators draw, and the recording itself is not filtered.

`SshChannelDenied1` records a request the target's
[SSH channel policy](ssh-channel-policy.md) refused, with the same session
ID and, for requests on an open channel, the channel ID.

This channel metadata applies to shell, exec and subsystem requests. SSH port
forwarding channels have no session environment. Warpgate's SSH traffic
recordings associate those channels with their target session independently.

## File transfers

OpenSSH `sftp` and current OpenSSH `scp` use the SFTP subsystem. For SFTP
version 3, Warpgate emits `SshSftpOperation1` events with the operation,
paths when available, open flags, byte offset, requested and returned byte
counts, and the server status code. Payload bytes are excluded from these
audit events. Each event has the same session and channel IDs used for
command auditing.

Watch for `SshSftpAuditGap1` when a stream exceeds the parser bounds or uses
an unsupported version. The proxy continues passing traffic in that case.
`SshSftpUnanswered1` indicates that the channel ended before all requests
received a response. The older `scp -O` mode and tools such as rsync use exec
channels. Use target OS file auditing for those tools, for server-side
extensions, and to cover transfers carried inside arbitrary shell commands
or SSH forwarding.
