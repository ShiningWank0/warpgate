# Redacted configuration views (`warpgate-redact`)

`warpgate-redact` lets an AI agent (or any read-only account) read the
configuration of a host, such as a Docker Compose stack and its `.env` file
or a snapshot of the running containers, without ever seeing secret values
such as domain names, e-mail addresses or passwords.

It is a single binary run by root from a systemd timer and path unit on the
target host. It reads a version-controlled rules file, reads each listed
source, and writes redacted copies into an output directory. The agent's
account on that host is chrooted to that directory by OpenSSH, may only use
read-only `internal-sftp`, and cannot run commands. Warpgate limits the
target to SFTP and audits every file read.

```mermaid
flowchart LR
    S["Sources (root only)<br/>compose files, .env, command output"] --> R["warpgate-redact (root, timer + path unit)"]
    K["Token key and secret list (root only)"] --> R
    U["Rules file (version-controlled)"] --> R
    R -->|"gate passed: atomic rename"| O["Output directory<br/>/srv/redact-view/files"]
    R -->|"any error: copy removed"| M["name.unavailable marker"]
    O --> D["sshd: ChrootDirectory + internal-sftp -R"]
    D --> W["Warpgate SFTP-only target (audited)"]
    W --> A["Agent"]
```

Rules for the rules file are in [redact-rules.md](redact-rules.md).

## Threat model

The agent is untrusted and may be adversarial. It can read every file in the
output directory, as often as it likes, and can see when files change. It
cannot write anything, run commands, or send input to `warpgate-redact`; it
has no shell on the host. Interactive output filtering was rejected because
anyone who can run commands can re-encode output; here the agent never runs
anything, so the whole bypass surface is this program's correctness and the
coverage of its rules.

The administrator who writes the rules is trusted but can make mistakes; the
design limits what a mistake can reveal (default deny, dictionary masking,
and the final gate).

## What is guaranteed

For every byte published in the output directory:

1. **Default deny.** A value appears in clear only if its key path matches an
   allow rule exactly and the value passes the rule's built-in type. A key
   appears in clear only if a rule names it literally or by a typed wildcard
   at that position. Everything else is replaced by an opaque token.
2. **Dictionary masking.** No string shown in clear contains a known secret
   under the [documented transformations](#documented-transformations), even
   when it is on the allow-list. Strings that are exactly a secret become
   `[s:...]` tokens, strings that contain one become `[x:...]` tokens.
3. **Final gate.** The exact bytes of every file, and its name, are scanned
   independently for every dictionary entry and for any byte outside
   printable ASCII and newline. On a hit nothing is written for that source,
   its earlier copy is removed, and the run exits non-zero.
4. **No pass-through.** Comments, anchors, tags, formatting, quoting styles
   and key order never pass through: output is written by our own emitter
   from the redacted tree, with mappings sorted (clear keys, then tokens).
5. **Fail closed.** Any error for a source (unreadable, symbolic link, too
   large, too deep, unparseable, unsupported construct, gate hit, command
   failure or timeout) removes its published copy and leaves
   `name.unavailable` containing only `unavailable`. An error that makes the
   dictionary incomplete (a source holding secrets that cannot be read, a
   secret rule that matches nothing, a secret too short to match safely)
   withdraws every source. Every run republishes or removes every file, so
   nothing published under an earlier dictionary or key survives a run.

How each item is checked is listed in
[`security/README.md`](../security/README.md): Kani proves, for bounded
inputs, the decision combination behind item 1 (default deny), the
path-matching rules and the built-in types except image references and port mappings,
which are checked by exhaustive tests. The string matching and the final
gate of items 2 and 3 are checked exhaustively for all short inputs over a
small alphabet, and the parsers, emitters and file
handling by tests, including a property test that plants secrets in values,
keys, comments, anchors, escapes and the allow-list itself in every format.

## What is not guaranteed

- **It covers only what leaves through the output directory.** A shell
  account on the same host could read the sources directly; the agent account
  must not have one. The built-in self-check refuses to publish if the reader
  account can open any source, the key or the secret list, or create a file
  in the output directory, but it is no substitute for the chroot.
- **Secrets that are not in the dictionary are shown if they are on the
  allow-list.** If an allowed identifier or image name happens to be secret,
  add it to the secret list or narrow the rule.
- **Structure and counts stay visible**: the number of services, keys,
  list elements, which values are equal (equal tokens), which keys are
  secrets, and when files change.
- **Partial secrets** are not matched: if `example.invalid` is a secret,
  `example` alone may still appear. Add the parts you care about as separate
  entries.
- **Encodings other than the documented transformations** of a dictionary
  entry (for example base64 or hex) are not matched. Clear text can only
  contain ASCII letters, digits and `. _ : / @ + -`, so escaped or
  percent-encoded forms cannot appear in clear.
- **Tokens** are keyed MACs: they cannot be reversed or confirmed without the
  key, and all have the same length, but equal values have equal tokens.

## Documented transformations

A dictionary entry is found in a text when some substring of the text equals
the entry after both are folded:

1. ASCII letters are lowercased (other bytes are compared exactly);
2. every `.`, `-` and `_` is removed.

For entries that contain a `.`, the entry with its dot-separated labels in
reverse order is also searched for. So the entry `example.invalid` matches
`Example.Invalid`, `example-invalid`, `EXAMPLE_INVALID`, `exampleinvalid`,
`ex.ample-inv_alid` and `invalid.example`.

Entries whose folded form is shorter than 6 bytes are refused and stop the
run: they would also match unrelated text.

## The dictionary

The dictionary of one run consists of:

- every non-empty scalar at or below a path named in a source's `secret`
  rules (for example the `DOMAIN` key of an env file), and
- every non-empty line of the optional root-only `secret_values_file`.

It never leaves the host and is never written to the output directory or to
logs. Every source holding secrets is read and parsed before anything is
published; if one cannot be read, or one of its secret rules matches
nothing, the run withdraws everything rather than run with an incomplete
dictionary.

## Tokens

`[s:...]` exactly a dictionary entry (the same token for every spelling of
that entry), `[x:...]` contains a dictionary entry, `[r:...]` not on the
allow-list. The 16 characters are the first 80 bits of HMAC-SHA-256 under a
key derived from the root-only token key, in lowercase base32. Rotating the
key changes every token.

## YAML decisions

- At most one document; an empty file is a null.
- Tags (including `!!str`, and Compose's `!reset` and `!override`) are
  refused.
- Anchors and aliases are expanded; expanded nodes count towards the node
  limit, so alias bombs fail. Anchor names are never published.
- Merge keys `<<` are applied as YAML 1.1 and Compose do: explicit keys win,
  earlier merged mappings win over later ones. The value must be a mapping or
  a sequence of mappings.
- Duplicate keys (compared by their text) and non-scalar keys are refused.
- Plain scalars are typed with the YAML 1.2 core schema; the original text is
  kept and checked by the rule's type.

The env format is a strict subset (no `export`, interpolation, escapes,
inline comments or multi-line values), so the value read is always the value
Docker Compose reads. JSON duplicates are refused (instead of keeping the
last). TOML is read with `toml_edit`.

## Command line

```
warpgate-redact generate [--rules PATH]   # 0: all published, 1: some withdrawn, 2: fatal
warpgate-redact check [--rules PATH]      # rules, permissions, key, secret list, self-check
warpgate-redact explain [--rules PATH] [--source NAME]
```

The rules file defaults to `/etc/warpgate-redact/rules.toml`. All commands
must run as root on Linux. `explain` prints every key and value path as it
would be published (keys in clear or as tokens) and why it is shown or
hidden, plus how many values each secret rule found; it never prints a
value. Use it to tune the allow-list.

Logs go to standard error and contain source names, rule positions, line
numbers and error kinds only, never source values or dictionary entries.
Parser messages are not passed through, since they can quote the input.

## Ownership and permissions

`warpgate-redact` refuses to run when:

- the rules file is not owned by root or is writable by group or others;
- the token key or the secret list is not owned by root or is accessible to
  group or others at all;
- the output directory is not owned by root or is writable by group or
  others;
- any directory on the way to these is not owned by root or is writable by
  group or others.

No path is followed through a symbolic link: every path is opened one
component at a time with `O_NOFOLLOW`. Sources must be regular files. The
output directory may only contain files written by `warpgate-redact`; other
files are removed, a subdirectory is an error.

Published files are owned by root with mode `0644`, or by root and the
configured `output.group` with mode `0640`. Each file is written to a
temporary file in the same directory, synced, and renamed into place.

## Recommended setup

Build a static binary (all dependencies are pure Rust):

```sh
cargo build --release --locked -p warpgate-redact --target x86_64-unknown-linux-musl
install -o root -g root -m 0755 target/x86_64-unknown-linux-musl/release/warpgate-redact /usr/local/sbin/
```

Create the key, the reader account and the directories:

```sh
install -d -o root -g root -m 0700 /etc/warpgate-redact
head -c 32 /dev/urandom > /etc/warpgate-redact/token.key
chmod 0600 /etc/warpgate-redact/token.key
useradd --system --no-create-home --home-dir / --shell /usr/sbin/nologin agent-view
install -d -o root -g root -m 0755 /srv/redact-view /srv/redact-view/files
```

### sshd

The chroot directory must be owned by root and not writable by anyone else.
The agent account gets read-only SFTP and nothing else.

```
Match User agent-view
    ChrootDirectory /srv/redact-view
    ForceCommand internal-sftp -R -d /files
    AuthenticationMethods publickey
    PasswordAuthentication no
    PermitTTY no
    PermitTunnel no
    AllowTcpForwarding no
    AllowStreamLocalForwarding no
    AllowAgentForwarding no
    X11Forwarding no
    PermitUserRC no
```

On the Warpgate side, give the target an SFTP-only channel policy so the
agent's connection can only open the `sftp` subsystem.

### systemd

`/etc/systemd/system/warpgate-redact.service` (the same settings as the
Ansible role that deploys it in the HomeLab repository, `redacted_view`):

```ini
[Unit]
Description=Publish redacted configuration views

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/warpgate-redact generate --rules /etc/warpgate-redact/rules.toml
RuntimeMaxSec=120
# Runs as root, systemd's default. Do not write "User=root": see below.
UMask=0022
NoNewPrivileges=yes
PrivateNetwork=yes
IPAddressDeny=any
RestrictAddressFamilies=AF_UNIX
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ReadWritePaths=/srv/redact-view/files
ProtectHome=read-only
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
MemoryMax=256M
TasksMax=32
LimitNOFILE=256
SystemCallArchitectures=native
SystemCallFilter=@system-service @setuid
SystemCallFilter=~@mount @swap @reboot @module @raw-io @debug @cpu-emulation @obsolete @clock
SystemCallErrorNumber=EPERM
CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER CAP_SETUID CAP_SETGID
```

**Do not write `User=root`.** The service must run as root (to read the
sources, and for the self-check), and systemd's default already is root.
The self-check re-executes `warpgate-redact` as a child that calls
`setgroups`, `setresgid` and `setresuid` to become the reader account, which
needs `CAP_SETGID` and `CAP_SETUID`. With an explicit `User=` (even `root`)
and a system call filter that permits dropping privileges, systemd
(`src/core/exec-invoke.c`, v255 and v257: the `keep_seccomp_privileges`
path) calls `setresuid(0, 0, 0)` and then drops `CAP_SETUID` unless it is in
`AmbientCapabilities=`. Without `NoNewPrivileges=`, executing the binary as
root would grant the capability again; with it, the kernel limits the new
process to the capabilities it already had (`security/commoncap.c`,
`LSM_UNSAFE_NO_NEW_PRIVS`). The child's `setresuid` then fails, the run
stops, and nothing is published. With `User=` left out, systemd does not
change the user and `CAP_SETUID` stays. This was found on Debian 13 and
Ubuntu 24.04 in the HomeLab CI by removing one setting at a time; the
explanation above comes from reading the systemd and kernel sources and was
not reproduced separately. The run's log now names the refused step (for
example `setresuid (CAP_SETUID) was refused`).

**`UMask=` does not change what is published.** `warpgate-redact` sets the
owner and mode of every published file and marker itself (`fchown`, then
`fchmod` to 0644, or 0640 with `output.group`), and creates nothing else:
the key, the secret list and the rules are only read. A test runs it under
umask 077 and 000 and checks the modes. `UMask=0022` matches the deployed
unit; a stricter umask is fine too.

Keep `@setuid` allowed and do not deny `@privileged`, which contains these
system calls. If a command snapshot talks to the Docker socket,
`RestrictAddressFamilies=AF_UNIX` already allows it; add the socket's
directory to `ReadWritePaths=` and run `systemd-analyze security
warpgate-redact` to review the result.

`/etc/systemd/system/warpgate-redact.timer`:

```ini
[Unit]
Description=Refresh redacted configuration views

[Timer]
OnBootSec=1min
OnUnitInactiveSec=5min

[Install]
WantedBy=timers.target
```

`/etc/systemd/system/warpgate-redact.path` (list every source, the secret
list and the rules file, so that a change, including a change of a secret,
is republished at once):

```ini
[Unit]
Description=Republish redacted views when a source changes

[Path]
PathChanged=/etc/warpgate-redact/rules.toml
PathChanged=/etc/warpgate-redact/secrets.list
PathChanged=/opt/pangolin/docker-compose.yml
PathChanged=/opt/pangolin/.env
Unit=warpgate-redact.service

[Install]
WantedBy=paths.target
```

A failed run (exit status 1 or 2) leaves the service in the failed state;
alert on it with `OnFailure=` or your monitoring.

## Adding a source safely

1. Add the source with no `allow` rules and run `warpgate-redact explain
   --source NAME`. Everything is a token; the output shows every path.
2. Add `secret` rules for every key that holds a secret (domains, e-mail
   addresses, passwords, tokens, internal hostnames), and put other known
   secrets in the secret list. Check that each secret rule matched values.
3. Add `allow` rules one at a time, with the narrowest type that fits:
   `enum` for a known set, `port`/`port_mapping` for ports, `image` with the
   registries you use, `identifier` only where any short name is harmless.
   Prefer literal keys over typed wildcards.
4. Run `explain` again and read every `clear` line: anything shown there that
   would be sensitive must become a secret or lose its rule.
5. Run `warpgate-redact check`, add the source to the path unit, and run
   `generate`.
