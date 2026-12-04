# SSH channel policy

Each SSH target has a channel policy. It says which kinds of SSH channel and
channel request a user may open through that target. The gateway checks
every request against the policy before anything is forwarded to the target.
It refuses what the policy does not allow with a normal SSH failure and logs
an audit event. The connection itself stays up.

## What the policy controls

| Switch | SSH request or channel | Typical client use |
| --- | --- | --- |
| `exec` | `exec` request | `ssh target command`, rsync, `scp -O`, Ansible |
| `shell` | `shell` request | `ssh target` with no command |
| `pty` | `pty-req` | `ssh -t`, interactive shells |
| `sftp` | `subsystem` named exactly `sftp` | `sftp`, current OpenSSH `scp` |
| `other_subsystems` | any other `subsystem` | NETCONF and similar |
| `local_port_forwarding` | `direct-tcpip` channel | `ssh -L`, `ssh -W`, `ssh -D`, `ProxyJump` through the target |
| `remote_port_forwarding` | `tcpip-forward` and `cancel-tcpip-forward`, and the `forwarded-tcpip` channels they produce | `ssh -R` |
| `local_socket_forwarding` | `direct-streamlocal@openssh.com` channel | `ssh -L` with a UNIX socket |
| `remote_socket_forwarding` | `streamlocal-forward@openssh.com` and its cancel request, and the `forwarded-streamlocal@openssh.com` channels they produce | `ssh -R` with a UNIX socket |
| `x11_forwarding` | `x11-req`, and the `x11` channels the target opens | `ssh -X`, `ssh -Y` |
| `agent_forwarding` | `auth-agent-req@openssh.com`, and the agent channels the target opens | `ssh -A` |

Each request is checked on its own, so a permitted channel cannot be used to
reach a refused kind. For example, an `exec` channel cannot ask for a
terminal or X11 forwarding when the policy refuses those.

A subsystem name that is `sftp` only after ignoring letter case or
surrounding whitespace (such as `SFTP`) is not treated as SFTP or as another
subsystem. It falls under *unclassified* requests. Any restriction makes the
gateway refuse unclassified requests. The policy also governs channels the
target opens towards the client (forwarded ports and sockets, X11 and agent
channels), so a target cannot open them unasked.

Requests russh does not pass on (unknown channel types, unknown channel
requests, and `x11` or `forwarded-tcpip` channels opened by the client) are
refused by the gateway regardless of the policy. Environment variables
(`env`), signals and window-size changes are not covered by the policy. They
follow the target's own `AcceptEnv` and sshd configuration.

## Default

A target without a stored policy allows everything, exactly as before the
policy existed. Existing targets and configuration files keep working
without changes, and no database migration is involved: the policy is stored
with the target's SSH options.

When a policy is present, it is an allow-list. A switch left out counts as
off, so this GitOps target allows command execution only:

```yaml
apiVersion: warpgate/v1
kind: Target
metadata:
  name: agent-observe
spec:
  roles: [agents]
  options:
    ssh:
      host: target.example.internal
      username: observe
      channel_policy:
        exec: true
```

The admin UI has the same switches under **Allowed channels** on an SSH
target, with an **Exec only, no forwarding** preset. The admin API accepts
the policy as `options.channel_policy`.

## Recommended settings for an agent-facing target

Use **Exec only, no forwarding**: `exec` on and every other switch off.

- An exec request is recorded exactly, as `SshExecRequested1` with the
  command. Input to an interactive shell is only inferred from the terminal
  stream (`SshShellCommandObserved1`), and only when
  `ssh.shell_command_detection` is on (it is off by default). Otherwise it is
  found by replaying the session recording.
- Without a terminal, the target cannot prompt (for example for a `sudo`
  password), and the command's output is not interleaved with terminal
  control sequences.
- Without forwarding, the gateway cannot be used as a tunnel to other hosts
  or services reachable from the target, and the target cannot reach back
  into the agent's machine through a forwarded agent or port.

Turn on `sftp` only on targets where agents must transfer files. SFTP
operations are audited as `SshSftpOperation1`.

Two features need an interactive shell on a terminal and so do not work
with an exec-only target:

- **Web SSH** refuses to open a session for a target whose policy does not
  allow both `shell` and `pty`.
- **The target selection menu** (connecting without a target in the
  username) runs in a shell on a terminal. Selecting a target whose policy
  does not allow what the client already opened is refused and the
  connection is closed. Agents should name the target in the username.

## Audit events

Each refusal produces a `SshChannelDenied1` event with `session`,
`channel_id` (empty for global requests and for channel opens), `target_name`,
`user`, the refused `kind`, `requested_by` (`client`, `target` for a channel
the target tried to open, or `web-ssh`) and, for exec requests, the
`command`. `SshExecRequested1` is logged only for exec requests the policy
allows.

## What the gateway cannot see

The policy decides which kinds of channel may exist. It does not decide what
runs inside them. Commands run through an allowed `exec` or `shell`, files
read or written by those commands, and network connections opened by
programs on the target are the target's to restrict and audit: use a
dedicated account per tier, a `sudo` allow-list, `ForceCommand` or a
restricted shell where appropriate, and the target's OS audit log. See
[SSH audit correlation](ssh-audit.md) to join target-side audit records to
Warpgate sessions.

Also restrict the same features on the target itself (for example
`AllowTcpForwarding no`, `X11Forwarding no`, `AllowAgentForwarding no`,
`PermitTTY no` in a `Match User` block). The gateway policy then is one of
two independent layers.
