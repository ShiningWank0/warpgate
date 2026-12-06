import contextlib
import http.client
import logging
import os
import requests
import select
import socket
import socketserver
import sqlite3
import ssl
import subprocess
import threading
import time

import yaml


# Each xdist worker (gw0, gw1, ...) hands out ports from its own range, so
# workers never race each other for the same port. A serial run is worker 0.
# ponytail: 3000 ports per worker keeps 20 workers under 61234; widen the
# stride if a worker ever runs out.
_worker = int(os.getenv("PYTEST_XDIST_WORKER", "gw0").removeprefix("gw"))
last_port = 1234 + _worker * 3000

# Process listening on each allocated port, so that wait_port fails as soon as
# that process exits instead of waiting out its timeout.
port_owners: dict = {}

mysql_client_ssl_opt = "--ssl"
mysql_client_opts = []
if "GITHUB_ACTION" in os.environ:
    # Github uses MySQL instead of MariaDB
    mysql_client_ssl_opt = "--ssl-mode=REQUIRED"
    mysql_client_opts = ["--enable-cleartext-plugin"]


def read_until(stream, needle: bytes, deadline: float) -> bytes:
    """Read from `stream` (a pipe) until `needle` appears or `deadline` passes."""
    buf = b""
    while time.monotonic() < deadline and needle not in buf:
        ready, _, _ = select.select([stream], [], [], 1)
        if ready:
            buf += os.read(stream.fileno(), 4096)
    return buf


def _port_is_free(port):
    # Warpgate listens on [::] and Docker publishes on 0.0.0.0, so the port
    # must be bindable on both families.
    for family, host in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
        with socket.socket(family, socket.SOCK_STREAM) as s:
            try:
                s.bind((host, port))
            except OSError:
                return False
    return True


def alloc_port():
    # ponytail: free now is not free at bind time; the monotonic counter
    # keeps this process from racing itself, nothing guards other processes.
    global last_port
    last_port += 1
    while not _port_is_free(last_port):
        last_port += 1
    return last_port


def _wait_timeout(fn, msg, timeout=60):
    # A thread that died from an exception is not alive either; capture the
    # exception so the failure is re-raised instead of read as success.
    failure = []

    def run():
        try:
            fn()
        except BaseException as e:  # noqa: BLE001 - re-raised below
            failure.append(e)

    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(timeout=timeout)
    if t.is_alive():
        # Callable so the caller can describe what the wait kept seeing.
        raise Exception(msg() if callable(msg) else msg)
    if failure:
        raise failure[0]


def poll(fn, deadline_s=15):
    deadline = time.monotonic() + deadline_s
    while time.monotonic() < deadline:
        value = fn()
        if value:
            return value
        time.sleep(0.25)
    return fn()


def wait_port(port, recv=True, timeout=60, for_process: subprocess.Popen = None, connect_timeout=5, read_timeout=5):
    logging.debug(f"Waiting for port {port}")
    for_process = for_process or port_owners.get(port)
    # What the last attempt saw, so that a timeout names a symptom.
    last_seen = ["no attempt completed"]

    def wait():
        while True:
            try:
                s = socket.create_connection(("localhost", port), timeout=connect_timeout)
                try:
                    if recv:
                        s.settimeout(read_timeout)
                        answered = bool(s.recv(100))
                    else:
                        answered = True
                finally:
                    s.close()
                if answered:
                    logging.debug(f"Port {port} is up")
                    return
                # Accepted and closed the connection unanswered. A listener
                # that is up but not serving yet is the thing this loop waits
                # for, so record it and keep waiting -- Warpgate's own SSH
                # port does this for the first moments after it binds.
                last_seen[0] = "it accepts connections and closes them unanswered"
            except socket.error as e:
                last_seen[0] = f"connecting to it raised {e!r}"

            if for_process:
                try:
                    for_process.wait(timeout=0.1)
                except subprocess.TimeoutExpired:
                    continue
                raise Exception(
                    f"Process exited with code {for_process.returncode} "
                    f"while waiting for port {port}"
                )
            else:
                time.sleep(0.1)

    _wait_timeout(wait, lambda: f"Port {port} is not up: {last_seen[0]}", timeout=timeout)


def wait_mysql_port(port):
    logging.debug(f"Waiting for MySQL port {port}")

    def wait():
        while True:
            try:
                subprocess.check_call(
                    f'mysql --user=root --password=123 --host=127.0.0.1 --port={port} --execute="show schemas;"',
                    shell=True,
                )
                logging.debug(f"Port {port} is up")
                break
            except subprocess.CalledProcessError:
                time.sleep(1)
                continue

    _wait_timeout(wait, f"Port {port} is not up")


def open_wg_sqlite_db(config_path):
    """A read connection to a node's sqlite database. A sqlite: URL names a
    directory (relative to the config dir) that holds db.sqlite3."""
    config = yaml.safe_load(config_path.open())
    db_url = config["database_url"]
    assert db_url.startswith("sqlite:")
    db_file = config_path.parent / db_url.removeprefix("sqlite:") / "db.sqlite3"
    # busy timeout: the nodes write to the same file concurrently
    return sqlite3.connect(db_file, timeout=5)


#: Each started node's config file by its HTTP port, so that a test holding
#: only an admin API client can reach the node's database
NODE_CONFIGS: dict = {}


def _node_config(node):
    """The config path of a WarpgateProcess, or of the node an admin API
    client talks to"""
    if hasattr(node, "config_path"):
        return node.config_path
    from urllib.parse import urlparse

    return NODE_CONFIGS[urlparse(node.api_client.configuration.host).port]


def seed_ticket(
    node,
    username,
    target_name,
    number_of_uses=None,
    expiry=None,
    description="",
    origin="admin_issued",
):
    """A ticket for a target, written straight into the node's SQLite database.

    Warpgate no longer creates tickets for a target (POST /tickets refuses, and
    no program code writes one). Rows written here stand for tickets made by an
    earlier version, so the tests can check what such a ticket still does.
    The columns are written as Warpgate stores them: ids as 16-byte blobs,
    times as RFC 3339 text. Returns an object with `secret` and `ticket.id`,
    like the create operation used to. `node` is the WarpgateProcess or an
    admin API client of it."""
    import hashlib
    import secrets
    from datetime import datetime, timezone
    from types import SimpleNamespace
    from uuid import UUID, uuid4

    def stored_time(value: datetime) -> str:
        return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    secret = secrets.token_urlsafe(32)
    ticket_id = uuid4()
    with open_wg_sqlite_db(_node_config(node)) as db:
        user = db.execute(
            "SELECT id FROM users WHERE username = ?", (username,)
        ).fetchone()
        target = db.execute(
            "SELECT id FROM targets WHERE name = ?", (target_name,)
        ).fetchone()
        assert user and target, (username, target_name)
        db.execute(
            "INSERT INTO tickets (id, secret_hash, user_id, description, target_id,"
            " uses_left, expiry, created, origin) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                ticket_id.bytes,
                hashlib.sha256(secret.encode()).hexdigest(),
                user[0],
                description,
                target[0],
                number_of_uses,
                stored_time(expiry) if expiry is not None else None,
                stored_time(datetime.now(timezone.utc)),
                origin,
            ),
        )
    return SimpleNamespace(secret=secret, ticket=SimpleNamespace(id=str(UUID(bytes=ticket_id.bytes))))


def post_declaring_length(
    port: int, path: str, length: int, headers=None, method="POST"
):
    """POST to the local HTTPS port with a `Content-Length` but no body.

    A server that honours the declared length before reading answers at once;
    one that reads first waits for bytes that never arrive and times out.
    """
    conn = http.client.HTTPSConnection(
        "localhost", port, timeout=10, context=ssl._create_unverified_context()
    )
    try:
        conn.request(
            method,
            path,
            headers={
                "Content-Type": "application/json",
                "Content-Length": str(length),
                **(headers or {}),
            },
        )
        response = conn.getresponse()
        return response.status, response.read().decode()
    finally:
        conn.close()


@contextlib.contextmanager
def proxy_protocol_relay(target_port, client_address="203.0.113.10"):
    """A stand-in for a TCP load balancer: yields a local port that relays to
    `target_port` behind a PROXY v1 header naming `client_address`."""

    class Relay(socketserver.BaseRequestHandler):
        def handle(self):
            with socket.create_connection(("127.0.0.1", target_port)) as upstream:
                upstream.sendall(
                    f"PROXY TCP4 {client_address} 127.0.0.1 40000 {target_port}\r\n".encode()
                )
                # ponytail: closes both ways on the first EOF, no half-close
                while True:
                    ready, _, _ = select.select([self.request, upstream], [], [])
                    for source in ready:
                        data = source.recv(65536)
                        if not data:
                            return
                        (upstream if source is self.request else self.request).sendall(data)

    class Server(socketserver.ThreadingTCPServer):
        daemon_threads = True

    with Server(("127.0.0.1", 0), Relay) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
