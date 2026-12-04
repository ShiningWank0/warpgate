# `warpgate-redact` rules file reference

The rules file is TOML. It is not secret and belongs in version control. It
must be owned by root and not writable by group or others. Unknown fields
are errors. See [redact.md](redact.md) for the design and the guarantees.

```toml
version = 1
reader = "agent-view"                                  # the account the agent reads with
key_file = "/etc/warpgate-redact/token.key"             # root-only, 32 to 1024 bytes
secret_values_file = "/etc/warpgate-redact/secrets.list"  # optional, root-only

[output]
dir = "/srv/redact-view/files"
# group = 2001   # optional numeric gid: files become root:<gid> 0640 instead of root:root 0644

[limits]          # optional; defaults shown, maxima in parentheses
max_input_bytes = 1048576     # (16 MiB) per source file or command output
max_output_bytes = 4194304    # (64 MiB) per published file
max_depth = 32                # (128) nesting of sequences and mappings
max_nodes = 100000            # (1000000) including expanded YAML aliases
max_scalar_bytes = 65536      # (1 MiB) per scalar or key

[[source]]
name = "exampleapp.env"        # published file name
file = "/opt/exampleapp/.env"
format = "env"
secret = [
  { path = ["DOMAIN"] },
  { path = ["ACME_EMAIL"] },
]
allow = [
  { path = ["DOMAIN"] },       # show the key name only
  { path = ["ACME_EMAIL"] },
  { path = ["TZ"], type = "enum", values = ["UTC"] },
]

[[source]]
name = "docker-compose.yaml"
file = "/opt/exampleapp/docker-compose.yml"
format = "yaml"
allow = [
  { path = ["services", { type = "identifier" }, "image"], type = "image", registries = ["docker.io", "ghcr.io"] },
  { path = ["services", { type = "identifier" }, "restart"], type = "enum", values = ["no", "always", "on-failure", "unless-stopped"] },
  { path = ["services", { type = "identifier" }, "ports", "[]"], type = "port_mapping" },
]

[[source]]
name = "containers.json"
command = ["/usr/bin/docker", "ps", "--all", "--no-trunc", "--format", "json"]
format = "json_lines"
timeout_secs = 10
max_output_bytes = 1048576
allow = [
  { path = ["[]", "Names"], type = "identifier" },
  { path = ["[]", "State"], type = "enum", values = ["created", "running", "paused", "restarting", "exited", "dead"] },
  { path = ["[]", "Image"], type = "image", registries = ["docker.io", "ghcr.io"] },
]
```

## Top level

| Field | Required | Meaning |
| --- | --- | --- |
| `version` | yes | Must be `1`. |
| `reader` | yes | Account name used by the self-check (`[a-z0-9_-]`, at most 32 bytes, not `root`). |
| `key_file` | yes | Absolute path of the token key. Must not be inside the output directory. |
| `secret_values_file` | no | Absolute path of extra secret values, one per line; empty lines are ignored. A line shorter than 6 bytes after folding stops the run. |
| `output.dir` | yes | Absolute path of the output directory. |
| `output.group` | no | Numeric group of published files. |
| `limits.*` | no | See the example. |
| `source` | yes | One or more sources. |

Paths must be absolute, without `.`, `..`, `//` or a trailing `/`.

## Sources

| Field | Meaning |
| --- | --- |
| `name` | Published file name: 1 to 100 ASCII letters, digits, `.`, `_`, `-`, starting with a letter or digit, unique ignoring case, not ending in `.unavailable`. The name is checked by the final gate too. |
| `file` | Absolute path of a regular file (no symbolic links anywhere on the path). Not inside the output directory. |
| `command` | Instead of `file`: argv run without a shell (first element an absolute path), with only `PATH=/usr/sbin:/usr/bin:/sbin:/bin` and `LC_ALL=C` in the environment, no standard input, standard error discarded, in its own process group. |
| `timeout_secs` | Commands only: 1 to 300, default 10. The process group is killed on timeout. |
| `max_output_bytes` | Commands only: 1 B to 16 MiB, default 1 MiB (and at most `limits.max_input_bytes`). |
| `format` | `yaml`, `json`, `json_lines` (one JSON value per non-empty line, read as a list), `toml` or `env`. Commands must use `json` or `json_lines`. |
| `publish` | Default `true`. `false` reads the source only for its `secret` rules. |
| `secret` | List of `{ path = [...] }`. Every non-empty, non-null scalar at or below a matching path joins the dictionary. Each rule must match at least one value, or the run stops. |
| `allow` | List of `{ path = [...], type = "...", ... }`. Without `type`, the rule only names the keys on its path. |

YAML, JSON and TOML sources are published in their own format, `json_lines`
as a JSON list, `env` as `KEY=VALUE` lines.

## Paths

A path is a list of steps from the document root:

| Step | Matches | Key shown in clear? |
| --- | --- | --- |
| `"name"` | the mapping key `name`, byte for byte | yes |
| `"*"` | any mapping key | no, unless another rule names it |
| `{ type = "...", ... }` | any mapping key the type accepts (keys it refuses are not matched) | yes |
| `"[]"` | any list element | (lists have no keys) |

A path matches only a path of the same length. There is no recursive
wildcard. A literal key must be 1 to 128 ASCII letters, digits or
`. _ : / @ + -`, and cannot be `*` or `[]` (such keys can only be matched by
a wildcard).

A **value** is shown in clear when some allow rule's path matches its path
exactly, that rule has a type, the type accepts the value, and no dictionary
entry is found in it. A **key** is shown in clear when some rule's path
continues past the key's mapping, its earlier steps match the path to the
mapping, the step at the key is the literal key or a typed step accepting
it, and no dictionary entry is found in it. Everything else is a token.

## Types

All types refuse nulls (except `null`), and every alphabet below is a subset
of ASCII letters, digits and `. _ : / @ + -`.

| Type | Parameters | Accepts | Alphabet | Length |
| --- | --- | --- | --- | --- |
| `bool` | | `true`, `false` | `a-z` | 4 to 5 |
| `int` | `min`, `max` (required, `min <= max`) | decimal integer without leading zeros or `+`, not `-0`, within `min..=max` | `0-9 -` | 1 to 20 |
| `port` | | decimal `1..=65535` without leading zeros | `0-9` | 1 to 5 |
| `port_mapping` | | `[P[-P]:]P[-P][/tcp\|/udp\|/sctp]` with ports as above, ranges ascending; no host address | `0-9 : - /` and `tcpuds` | 1 to 32 |
| `version` | | `[v]N[.N[.N[.N]]][-X[.X[.X[.X]]]]`, `N` 1 to 9 digits, `X` 1 to 16 letters or digits | `A-Z a-z 0-9 . -` | 1 to 64 |
| `image` | `registries` (required, lowercase `host[:port]`) | `[registry/]path[:tag][@sha256:<64 hex>]`; registry must be listed (no registry means `docker.io`); path components lowercase `[a-z0-9]` separated by `.`, `_`, `-`; tag `[A-Za-z0-9_][A-Za-z0-9_.-]*` up to 128 | `A-Z a-z 0-9 . _ / : @ -` | 1 to 255 |
| `identifier` | `max_len` (1 to 64, default 64) | | `A-Z a-z 0-9 _ -` | 1 to `max_len` |
| `enum` | `values` (required; each 1 to 128 bytes of the clear alphabet) | exactly one of the values | of the values | of the values |
| `duration` | | one or more groups of 1 to 6 digits and a unit `ns us ms s m h d` | `0-9 n s u m h d` | 2 to 32 |
| `null` | | an explicit null (`~`, `null`, empty in YAML; `null` in JSON) | | |

There are no user regular expressions.

## Exit status

| Status | Meaning |
| --- | --- |
| 0 | Every source published. |
| 1 | At least one source withdrawn (its marker is published). |
| 2 | Nothing could be done safely: every source withdrawn where the output directory could be opened. |
| 64 | Usage error. |
