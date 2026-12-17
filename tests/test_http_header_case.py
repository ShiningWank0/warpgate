"""Header names reach an HTTP/1.1 target capitalised (`Content-Length`).

Names are case-insensitive, but some servers match them by case and know only
this form. The target here is a plain socket: an HTTP library would lowercase
the names before the test could see them."""

import socketserver
import threading

import requests

from .api_client import admin_client, sdk
from .approval_util import create_password_user
from .conftest import WarpgateProcess
from .test_http_user_auth_oidc import _create_echo_target

BODY = b"a=1&b=2"


def _read_request(connection) -> bytes:
    """One request with its body, as the bytes that arrived"""
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = connection.recv(65536)
        if not chunk:
            return data
        data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    length = 0
    for line in head.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        if name.lower() == b"content-length":
            length = int(value)
    while len(body) < length:
        chunk = connection.recv(65536)
        if not chunk:
            break
        body += chunk
    return head + b"\r\n\r\n" + body


def _capitalised(name: bytes) -> bytes:
    return b"-".join(part[:1].upper() + part[1:] for part in name.split(b"-"))


class Test:
    def test_header_names_reach_the_target_capitalised(
        self, shared_wg: WarpgateProcess
    ):
        received = []

        class Target(socketserver.BaseRequestHandler):
            def handle(self):
                received.append(_read_request(self.request))
                self.request.sendall(
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: text/plain\r\n"
                    b"Content-Length: 2\r\n"
                    b"Connection: close\r\n"
                    b"\r\n"
                    b"ok"
                )

        class Server(socketserver.ThreadingTCPServer):
            daemon_threads = True

        url = f"https://localhost:{shared_wg.http_port}"
        with Server(("localhost", 0), Target) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                with admin_client(url) as api:
                    user, role = create_password_user(api)
                    target = _create_echo_target(
                        api, server.server_address[1], role.id
                    )

                session = requests.Session()
                session.verify = False
                response = session.post(
                    f"{url}/@warpgate/api/auth/login",
                    json={"username": user.username, "password": "123"},
                )
                assert response.status_code == 201

                response = session.post(
                    f"{url}/submit?warpgate-target={target.name}",
                    data=BODY,
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                )
                assert response.status_code == 200, response.text
                assert response.content == b"ok"
            finally:
                server.shutdown()

        (request,) = received
        head, _, body = request.partition(b"\r\n\r\n")
        request_line, *lines = head.split(b"\r\n")
        assert request_line == b"POST /submit HTTP/1.1"
        assert body == BODY

        names = [line.partition(b":")[0] for line in lines]
        for name in names:
            assert name == _capitalised(name), head
        # From the user's request, from the HTTP client, and added by Warpgate
        for name in (
            b"Content-Length",
            b"Content-Type",
            b"Host",
            b"X-Forwarded-Proto",
            b"X-Warpgate-Username",
        ):
            assert name in names, head
