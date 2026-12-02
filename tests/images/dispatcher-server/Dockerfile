# SSH target with the named-operations dispatcher installed as
# docs/named-operations.md describes. `make image-dispatcher-server` copies
# the crate into ./crate first.
FROM rust:1-alpine AS build
WORKDIR /src
COPY crate/ .
RUN cargo build --release --bin warpgate-dispatcher

FROM alpine:3.20
# The agent account has no usable password ("*") but is not locked ("!"),
# which OpenSSH would refuse even for key logins
RUN apk add --no-cache openssh sudo \
    && adduser -D -s /bin/sh warpgate-agent \
    && sed -i 's/^warpgate-agent:!/warpgate-agent:*/' /etc/shadow \
    && grep -q '^warpgate-agent:\*:' /etc/shadow \
    && adduser -D -H -s /sbin/nologin warpgate-observe
COPY --from=build /src/target/release/warpgate-dispatcher /usr/local/libexec/warpgate-dispatcher
COPY catalog /etc/warpgate-dispatcher/catalog
COPY sudoers /etc/sudoers.d/warpgate-dispatcher
RUN chown -R root:root /usr/local/libexec/warpgate-dispatcher /etc/warpgate-dispatcher /etc/sudoers.d/warpgate-dispatcher \
    && chmod 0755 /usr/local/libexec/warpgate-dispatcher /etc/warpgate-dispatcher \
    && chmod 0644 /etc/warpgate-dispatcher/catalog \
    && chmod 0440 /etc/sudoers.d/warpgate-dispatcher \
    && (grep -Eq '^[@#]includedir /etc/sudoers.d' /etc/sudoers \
        || echo '@includedir /etc/sudoers.d' >> /etc/sudoers) \
    && visudo -c
ENTRYPOINT ["/usr/sbin/sshd", "-De"]
