import { TargetKind } from 'gateway/lib/api'

// Per-protocol reference shown on the documentation page (gateway/Docs.svelte).
// Authored as Markdown, rendered with snarkdown. Static text only: it is
// shipped in the build and must never take values from the running instance.
// Facts reflect the proxy implementations; keep in sync when protocol behaviour changes.

export const protocolInfo: Partial<Record<TargetKind, string>> = {
    [TargetKind.Ssh]: `
## Warpgate ↔ target

* Authenticates with a stored password, Warpgate's managed public key, or an IAM role (EC2 Instance Connect).
* Keyboard-interactive prompts from the target are auto-answered empty.

## Warpgate ↔ client

* Client authenticates with a public key, password or keyboard-interactive (for OTP, SSO and web approval).

## SSH protocol

* Only secure kex and encryption is allowed by default.
* Per-target \`Allow insecure algorithms\` re-enables legacy DH-group1/14, 3DES, HMAC-SHA1 and RSA-SHA1 for older targets.
* Minimum target: any SSH2 server; pre-OpenSSH 6.5 (2014) may require \`Allow insecure algorithms\`.

## Supported Warpgate credentials

* Password
* Public key
* OTP
* SSO (browser approval)
* Ticket
`,

    [TargetKind.Http]: `
## Warpgate ↔ target

* No credential injection.
* Basic credentials embedded in the target URL are forwarded as-is.
* Warpgate adds \`X-Warpgate-Username\`, \`X-Warpgate-Authentication-Type\` and \`X-Forwarded-*\`.
* TLS at target is optional.

## Warpgate ↔ client

* Warpgate requires TLS from the client and sets HSTS.
* Target selection: through the menu, \`?warpgate-target=<name>\` or a subdomain bound in the target options.

## HTTP protocol

* HTTP/1.1 and HTTP/2
* HTTP/3 is not supported.

## Supported Warpgate credentials

* Password
* OTP
* SSO
* Ticket
* API token
`,

    [TargetKind.MySql]: `
## Warpgate ↔ target

* Warpgate authenticates against the target using \`caching_sha2_password\`, \`sha256_password\` or \`mysql_native_password\`.
* TLS at target is optional.

## Warpgate ↔ client

* Warpgate requires TLS from the client.
* Client authenticates using cleartext password (must be explicitly enabled) over mandatory TLS.
* The client must support the \`mysql_clear_password\` plugin (for \`caching_sha2_password\` auth).

## MySQL protocol

* Warpgate advertises itself as \`8.0.3-Warpgate\` (configurable).
* Minimum target: MySQL 5.x+ or MariaDB 10.x+.
* Warpgate will emulate MySQL protocol capabilities missing at the target: \`DEPRECATE_EOF\`, \`SESSION_TRACK\`, \`CONNECT_WITH_DB\`.

## Supported Warpgate credentials

* Password
* Ticket
`,

    [TargetKind.Postgres]: `
## Warpgate ↔ target

* Authenticates with a stored password or an IAM role (RDS auth token).
* Auth methods: cleartext, MD5 or SCRAM (SASL).
* TLS at target is optional.

## Warpgate ↔ client

* Warpgate requires TLS from the client.
* Client authenticates using cleartext password over the mandatory TLS.

## PostgreSQL protocol

* Wire protocol 3.0 and 3.2 (configurable).
* Minimum target: PostgreSQL 7.4+
* Warpgate will translate between protocol versions 3.0 and 3.2 in case of a mismatch.

## Supported Warpgate credentials

* Password
* Ticket
* Web approval (browser link prompt)
`,

    [TargetKind.Kubernetes]: `
## Warpgate ↔ target

* Authenticates to the cluster with a client certificate (mTLS), a bearer token, or an IAM role (EKS token).
* TLS at target is optional.

## Warpgate ↔ client

* Client authenticates with a Warpgate-issued client certificate, a Warpgate API token, or an SSO/OIDC id-token (via kubelogin).

## Kubernetes protocol

* WebSocket/SPDY \`exec\`/\`attach\`/\`port-forward\` streams are supported.
* Protobuf streams are not supported.

## Supported Warpgate credentials

* Client certificate
* Warpgate API token as bearer token
* SSO
* Web approval
`,

    [TargetKind.Rdp]: `
## Warpgate ↔ target

* Authenticates over CredSSP/NLA with a username and password.
* TLS at target is required.
* \`Verify TLS certificate\` is off by default (RDP servers commonly self-sign)

## Warpgate ↔ client

* The client connects over NLA/CredSSP.
* Authentication always starts with a password, other credentials (OTP / web approval) are then collected over a visual UI.

## RDP protocol

* CredSSP/NLA logon
* Legacy Standard RDP Security is not supported
* Minimum target: Windows Server 2008 (or any NLA/CredSSP enabled server with TLS support, e.g. xrdp)

## Supported Warpgate credentials

* Password
* OTP
* Web approval
* Ticket
`,

    [TargetKind.Vnc]: `
## Warpgate ↔ target

* Authentication with or without a password.
* No TLS support.

## Warpgate ↔ client

* Mandatory TLS via VeNCrypt (X509Plain) unless Apple-DH authentication is enabled.
* Authentication always starts with a password, other credentials (OTP / web approval) are then collected over a visual UI.
* Optional Apple-DH (ARD) auth does not support TLS and must be enabled in the config file.

## VNC protocol

* RFB 003.008 to the viewer.
* Plain \`None\` and legacy \`VncAuth\` schemes are not supported.
* macOS built-in Screen Sharing client is not supported.
* Minimum target: RFB 3.3+ (e.g. TigerVNC, RealVNC, TightVNC, x11vnc).

## Supported Warpgate credentials

* Password
* OTP
* Web approval
* Ticket
`,
}

// Topics that are not one protocol, by section slug (docs/sections.ts)
export const topicInfo: Partial<Record<string, string>> = {
    'recording-encryption': `
## What is encrypted

* With encryption on, every file of a new recording (terminal, port-forward traffic, desktop, Kubernetes) is an age file encrypted to each registered key. Either private key reads it.
* Warpgate holds only the public keys and cannot read a finished recording. What is encrypted is what would have been written: secret masking happens first.
* The audit log, other logs and the session list are not encrypted. A recording's description (for a port forward, its host and port) stays readable.
* With no key registered, or encryption off, recordings are written unencrypted as before.

## Keys

* Administrators register up to two public keys under Config → Recording encryption; the second is a spare in case a private key is lost.
* The only key type is age's post-quantum hybrid (ML-KEM-768 + X25519), \`age1pq1…\`. Classic X25519 and SSH keys are refused.
* Create the key pair away from Warpgate with an age tool that supports post-quantum keys, and register only the public key.
* The fingerprint is the SHA-256 of the public key text: \`printf %s 'age1pq1…' | sha256sum\`. Each recording keeps the fingerprints it was encrypted to.
* A recording keeps the keys it started with. A key change applies to recordings started later: in an SSH session, a channel opened after the change uses the new keys.
* Every change to the keys or to the switch is in the audit log.

## Never recorded in the clear

* With encryption on, a session whose recording cannot start encrypted (no key, a bad key, storage that cannot be written) is refused.
* SSH and Web SSH also end a session whose recording fails to write later.
* Known limit: RDP, VNC, web desktop and Kubernetes keep a session going after a later write failure, unrecorded, as they do without encryption. Nothing is written in the clear.

## Live view

* A running encrypted recording can be watched from the moment you open it. Nothing earlier is shown: a terminal starts blank.
* A finished encrypted recording cannot be played in the admin UI. Download its files and decrypt them yourself.

## Reading a recording

* Download the files (\`*.age\`) from the recording's page and decrypt them with your key: \`age -d -i key.txt data.ndjson.age > data.ndjson\`.
* \`warpgate-recording text data.ndjson\` prints a terminal recording as plain text, with control sequences removed. \`warpgate-recording replay data.ndjson\` replays it with the original timing. Both read decrypted files only (several in order, if given) and never handle a key.
* Build the command from the Warpgate source: \`cargo build --release -p warpgate-recording-tool\`.
* A traffic recording decrypts to a pcap file for Wireshark.

## If Warpgate stops abruptly

* Recordings are encrypted in 64 KiB chunks. A normal end or a service stop writes the last chunk. If the process is killed, up to the last 64 KiB of each file is lost, and decryption stops with an error after the complete part.

## Before turning it on

* The encryption library (Rust \`age\` 0.13) labels itself beta, and its post-quantum keys follow an IETF draft.
* Check that your own tool decrypts the sample files in \`tests/recording-encryption-sample\` of the Warpgate source before turning encryption on.
`,
}
