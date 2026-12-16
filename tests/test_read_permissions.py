"""Who can read what: every read endpoint of the admin API and of the user API
is listed below with what it takes to read it, and each listed kind of viewer
that lacks it is refused.

Viewers: nobody signed in; a user without admin roles (web session and API
token); an agent; an administrator whose roles hold every admin permission but
the one an endpoint needs. A new read endpoint fails `test_every_*_is_listed`
until it is added to a table here.
"""

import base64
import os
import socket
import ssl
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
import requests

from .conftest import ProcessManager, WarpgateProcess
from .util import wait_port

ADMIN_TOKEN = {"X-Warpgate-Token": "token-value"}

PERMISSIONS = [
    "targets_create",
    "targets_edit",
    "targets_delete",
    "users_create",
    "users_edit",
    "users_delete",
    "access_roles_create",
    "access_roles_edit",
    "access_roles_delete",
    "access_roles_assign",
    "sessions_view",
    "sessions_terminate",
    "approve_sessions",
    "recordings_view",
    "tickets_create",
    "tickets_delete",
    "config_edit",
    "admin_roles_manage",
    "ticket_requests_manage",
    "gitops_manage",
    "ssh_keys_create",
    "ssh_keys_edit",
    "ssh_keys_delete",
]

# Any admin role at all
ANY_ADMIN = None

# Admin API reads: (method, path) -> the admin permission it takes. Every
# admin API endpoint needs at least one admin role; ANY_ADMIN means nothing more.
ADMIN_READS = {
    ("GET", "/admin-roles"): ANY_ADMIN,
    ("GET", "/admin-roles/{id}"): ANY_ADMIN,
    ("GET", "/admin-roles/{id}/users"): ANY_ADMIN,
    ("GET", "/agent-reports"): "sessions_view",
    ("GET", "/agent-reports/{id}"): "sessions_view",
    ("GET", "/agents"): ANY_ADMIN,
    ("GET", "/agents/{id}"): ANY_ADMIN,
    ("GET", "/agents/{id}/credentials"): ANY_ADMIN,
    ("GET", "/appearance-marks"): ANY_ADMIN,
    ("GET", "/background-tasks"): "config_edit",
    ("GET", "/command/{id}"): ANY_ADMIN,
    ("GET", "/commands"): ANY_ADMIN,
    ("GET", "/commands/export"): ANY_ADMIN,
    # Ticket request comments here; agent report comments need sessions_view
    # (test_discord_comments_need_the_permission_of_their_item)
    ("GET", "/discord/comments"): "ticket_requests_manage",
    ("GET", "/discord/settings"): "config_edit",
    ("GET", "/discord/user-links"): "admin_roles_manage",
    ("GET", "/gitops/export"): "gitops_manage",
    ("GET", "/gitops/history"): ANY_ADMIN,
    ("GET", "/gitops/history/latest"): ANY_ADMIN,
    ("GET", "/gitops/history/{id}/plan"): "gitops_manage",
    ("GET", "/ldap-servers"): "config_edit",
    ("GET", "/ldap-servers/{id}"): "config_edit",
    ("GET", "/ldap-servers/{id}/users"): "users_create",
    ("GET", "/login-approvals"): "approve_sessions",
    ("GET", "/login-protection/blocked-ips"): ANY_ADMIN,
    ("GET", "/login-protection/locked-users"): ANY_ADMIN,
    ("GET", "/login-protection/status"): ANY_ADMIN,
    ("POST", "/logs"): ANY_ADMIN,
    ("GET", "/masked-secrets"): "config_edit",
    ("GET", "/masked-secrets/state"): "config_edit",
    ("GET", "/network/connection-security"): "config_edit",
    ("GET", "/network/ip-echo"): "config_edit",
    ("GET", "/network/listeners"): "config_edit",
    ("GET", "/operational-settings"): "config_edit",
    ("GET", "/parameters"): ANY_ADMIN,
    ("GET", "/recording-encryption"): "config_edit",
    ("GET", "/recordings/{id}"): "recordings_view",
    ("GET", "/requestable-roles"): ANY_ADMIN,
    ("GET", "/role/{id}"): ANY_ADMIN,
    ("GET", "/role/{id}/commands"): ANY_ADMIN,
    ("GET", "/role/{id}/requests"): ANY_ADMIN,
    ("GET", "/role/{id}/targets"): ANY_ADMIN,
    ("GET", "/role/{id}/users"): ANY_ADMIN,
    ("GET", "/roles"): ANY_ADMIN,
    ("GET", "/secret-backends"): "config_edit",
    ("GET", "/secret-backends/summary"): ANY_ADMIN,
    ("GET", "/secret-backends/{id}"): "config_edit",
    ("GET", "/secret-backends/{id}/usage"): "targets_edit",
    ("GET", "/session-approvals"): "approve_sessions",
    ("GET", "/sessions"): "sessions_view",
    ("GET", "/sessions/{id}"): "sessions_view",
    ("GET", "/sessions/{id}/recordings"): "recordings_view",
    ("GET", "/slack/settings"): "config_edit",
    ("GET", "/slack/user-links"): "admin_roles_manage",
    ("GET", "/ssh/known-hosts"): "config_edit",
    ("GET", "/ssh/own-keys"): ANY_ADMIN,
    ("GET", "/target-groups"): ANY_ADMIN,
    ("GET", "/target-groups/{id}"): ANY_ADMIN,
    ("GET", "/targets"): ANY_ADMIN,
    ("GET", "/targets/{id}"): ANY_ADMIN,
    ("GET", "/targets/{id}/known-ssh-host-keys"): "targets_edit",
    ("GET", "/targets/{id}/roles"): ANY_ADMIN,
    ("GET", "/ticket-requests"): "ticket_requests_manage",
    ("GET", "/ticket-requests/in-force"): "ticket_requests_manage",
    ("GET", "/tickets"): ANY_ADMIN,
    ("GET", "/users"): ANY_ADMIN,
    ("GET", "/users/{id}"): ANY_ADMIN,
    ("GET", "/users/{id}/admin-roles"): ANY_ADMIN,
    ("GET", "/users/{id}/roles"): ANY_ADMIN,
    ("GET", "/users/{id}/roles/{role_id}"): ANY_ADMIN,
    ("GET", "/users/{user_id}/credentials/certificates"): "users_edit",
    ("GET", "/users/{user_id}/credentials/otp"): "users_edit",
    ("GET", "/users/{user_id}/credentials/passwords"): "users_edit",
    ("GET", "/users/{user_id}/credentials/public-keys"): "users_edit",
    ("GET", "/users/{user_id}/credentials/sso"): "users_edit",
}

# Admin API reads outside the OpenAPI description (recording files, and change
# streams that are WebSockets)
ADMIN_RAW_READS = {
    "/recordings/{id}/data": "recordings_view",
    "/recordings/{id}/index": "recordings_view",
    "/recordings/{id}/tcpdump": "recordings_view",
}
ADMIN_WEBSOCKETS = {
    "/recordings/{id}/stream": "recordings_view",
    "/session-approvals/changes": "approve_sessions",
    "/sessions/changes": "sessions_view",
}

# Admin API reads with a request body or query
ADMIN_READ_PARAMS = {
    ("POST", "/logs"): {"json": {"limit": 10}},
    ("GET", "/discord/comments"): {"params": {"kind": "ticket_request", "ref_id": str(uuid4())}},
}

PUBLIC = "public"  # no sign-in
SIGNED_IN = "signed-in user"  # a user (web session or API token), only their own
AGENT = "agent"  # an agent's credential, only its own

# User API reads. Anything not PUBLIC refuses nobody-signed-in; SIGNED_IN
# refuses an agent; AGENT refuses users.
GATEWAY_READS = {
    "/agent/reports": AGENT,
    "/agent/reports/{id}": AGENT,
    "/agent/requestable-roles": AGENT,
    "/agent/targets": AGENT,
    "/agent/ticket-requests": AGENT,
    "/agent/ticket-requests/{id}": AGENT,
    "/agent/whoami": AGENT,
    "/appearance-marks": SIGNED_IN,
    "/auth/state": PUBLIC,  # the caller's own login in progress
    "/auth/state/{id}": SIGNED_IN,
    "/auth/web-auth-requests": SIGNED_IN,
    "/info": PUBLIC,
    "/my-tickets": SIGNED_IN,
    "/profile/api-tokens": SIGNED_IN,
    "/profile/credentials": SIGNED_IN,
    "/sso/kubernetes-configs": SIGNED_IN,
    "/sso/providers": PUBLIC,
    "/sso/providers/{name}/start": PUBLIC,
    "/sso/return": PUBLIC,
    "/targets": SIGNED_IN,
    "/ticket-request-roles": SIGNED_IN,
    "/ticket-requests": SIGNED_IN,
    "/ticket-requests/{id}": SIGNED_IN,
    "/web-desktop/sessions/{session_id}": SIGNED_IN,
    "/web-ssh/sessions/{session_id}": SIGNED_IN,
}


def _api(wg: WarpgateProcess) -> str:
    return f"https://localhost:{wg.http_port}/@warpgate"


def _admin(wg, method, path, **kwargs):
    r = requests.request(
        method, f"{_api(wg)}/admin/api{path}", headers=ADMIN_TOKEN, verify=False, **kwargs
    )
    assert r.status_code // 100 == 2, f"{method} {path}: {r.status_code} {r.text}"
    return r.json() if r.text else None


def _user(wg, name, *admin_role_ids):
    user = _admin(wg, "POST", "/users", json={"username": f"{name}-{uuid4().hex[:8]}"})
    _admin(wg, "POST", f"/users/{user['id']}/credentials/passwords", json={"password": "123"})
    for role_id in admin_role_ids:
        _admin(wg, "POST", f"/users/{user['id']}/admin-roles/{role_id}")
    return user


def _session(wg, user) -> requests.Session:
    session = requests.Session()
    session.verify = False
    r = session.post(
        f"{_api(wg)}/api/auth/login", json={"username": user["username"], "password": "123"}
    )
    assert r.status_code == 201, r.text
    return session


def _token_session(token: str) -> requests.Session:
    session = requests.Session()
    session.verify = False
    session.headers["X-Warpgate-Token"] = token
    return session


def _admin_role(wg, granted: set) -> dict:
    body = {p: p in granted for p in PERMISSIONS}
    body.update(name=f"admin-{uuid4().hex[:8]}", description="")
    return _admin(wg, "POST", "/admin-roles", json=body)


def _websocket_status(wg, path: str, session: requests.Session | None) -> int:
    """The status of a WebSocket handshake (101 when accepted)."""
    cookie = "; ".join(f"{c.name}={c.value}" for c in session.cookies) if session else ""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection(("localhost", wg.http_port), timeout=10) as raw:
        with context.wrap_socket(raw, server_hostname="localhost") as sock:
            origin = f"https://localhost:{wg.http_port}"
            sock.sendall(
                (
                    f"GET /@warpgate/admin/api{path} HTTP/1.1\r\n"
                    f"Host: localhost:{wg.http_port}\r\n"
                    f"Origin: {origin}\r\n"
                    "Connection: Upgrade\r\nUpgrade: websocket\r\n"
                    "Sec-WebSocket-Version: 13\r\n"
                    f"Sec-WebSocket-Key: {base64.b64encode(os.urandom(16)).decode()}\r\n"
                    + (f"Cookie: {cookie}\r\n" if cookie else "")
                    + "\r\n"
                ).encode()
            )
            return int(sock.recv(64).split(b" ")[1])


class World:
    """One instance with something to read at every endpoint, and every kind
    of viewer."""

    def __init__(self, wg: WarpgateProcess):
        self.wg = wg
        params = _admin(wg, "GET", "/parameters")
        params["ticket_self_service_enabled"] = True
        _admin(wg, "PUT", "/parameters", json=params)

        self.role = _admin(wg, "POST", "/roles", json={"name": f"role-{uuid4().hex[:8]}"})
        self.requestable = _admin(
            wg, "POST", "/roles", params={"any_command": "false"},
            json={"name": f"requestable-{uuid4().hex[:8]}"},
        )
        _admin(wg, "PUT", f"/role/{self.requestable['id']}/requests", json={"requestable": True})
        self.target = _admin(
            wg,
            "POST",
            "/targets",
            json={
                "name": f"ssh-{uuid4().hex[:8]}",
                "require_approval": False,
                "ticket_requests_disabled": False,
                "ticket_require_approval": False,
                "options": {
                    "kind": "Ssh",
                    "host": "localhost",
                    "port": 22,
                    "username": "root",
                    "allow_insecure_algos": False,
                    "auth": {"kind": "PublicKey"},
                },
            },
        )
        self.group = _admin(wg, "POST", "/target-groups", json={"name": f"group-{uuid4().hex[:8]}"})

        # Two users without admin roles; the first files a ticket request
        self.requester = _user(wg, "requester")
        self.other = _user(wg, "other")
        self.requester_web = _session(wg, self.requester)
        self.other_web = _session(wg, self.other)
        r = self.requester_web.post(
            f"{_api(wg)}/api/ticket-requests",
            json={
                "role_name": self.requestable["name"],
                "duration_seconds": 600,
                "description": "visible only to its requester and to managers",
            },
        )
        assert r.status_code // 100 == 2, r.text
        self.ticket_request = r.json()["request"]
        r = self.other_web.post(
            f"{_api(wg)}/api/ticket-requests",
            json={
                "role_name": self.requestable["name"],
                "duration_seconds": 600,
                "description": "filed by the other user",
            },
        )
        assert r.status_code // 100 == 2, r.text
        self.other_ticket_request = r.json()["request"]
        # Only the other user holds the role that reaches the target
        _admin(wg, "POST", f"/targets/{self.target['id']}/roles/{self.role['id']}")
        _admin(wg, "POST", f"/users/{self.other['id']}/roles/{self.role['id']}", json={})
        expiry = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        r = self.other_web.post(
            f"{_api(wg)}/api/profile/api-tokens", json={"label": "read", "expiry": expiry}
        )
        assert r.status_code == 201, r.text
        self.other_token = _token_session(r.json()["secret"])

        # An agent with a report
        self.agent = _admin(wg, "POST", "/agents", json={"username": f"agent-read-{uuid4().hex[:8]}"})
        secret = _admin(
            wg,
            "POST",
            f"/agents/{self.agent['id']}/credentials",
            json={"label": "read", "expiry": expiry},
        )["secret"]
        self.agent_client = _token_session(secret)
        r = self.agent_client.post(
            f"{_api(wg)}/api/agent/reports",
            json={"kind": "work_log", "severity": "info", "title": "t", "body": "b"},
        )
        assert r.status_code == 201, r.text
        self.report = r.json()

        # Two agents, each with a ticket request of its own
        self.agent_requests = []
        second_agent = _admin(
            wg, "POST", "/agents", json={"username": f"agent-read-{uuid4().hex[:8]}"}
        )
        self.second_agent_client = _token_session(
            _admin(
                wg,
                "POST",
                f"/agents/{second_agent['id']}/credentials",
                json={"label": "read", "expiry": expiry},
            )["secret"]
        )
        for client in (self.agent_client, self.second_agent_client):
            r = client.post(
                f"{_api(wg)}/api/agent/ticket-requests",
                json={"role": self.requestable["name"], "duration_seconds": 600, "reason": "read"},
            )
            assert r.status_code // 100 == 2, r.text
            self.agent_requests.append(r.json()["id"])

        # Administrators: one with every permission, and per permission one
        # with all others
        [self.builtin] = [r for r in _admin(wg, "GET", "/admin-roles") if r["builtin"]]
        self.full_admin = _session(wg, _user(wg, "full", self.builtin["id"]))
        self.lacking = {
            p: _session(wg, _user(wg, "lacks", _admin_role(wg, set(PERMISSIONS) - {p})["id"]))
            for p in PERMISSIONS
        }
        # An administrator holding one permission that no read needs
        self.one_permission = _session(
            wg, _user(wg, "one", _admin_role(wg, {"tickets_delete"})["id"])
        )
        self.session_id = _admin(wg, "GET", "/sessions")["items"][0]["id"]

    def admin_path(self, template: str) -> str:
        """The template with ids of things that exist (a made-up id where
        nothing of the kind is set up)."""
        made_up = str(uuid4())
        for prefix, value in [
            ("/admin-roles/", self.builtin["id"]),
            ("/agent-reports/", self.report["id"]),
            ("/agents/", self.agent["id"]),
            ("/role/", self.requestable["id"]),
            ("/targets/", self.target["id"]),
            ("/target-groups/", self.group["id"]),
            ("/users/", self.requester["id"]),
            ("/sessions/", self.session_id),
        ]:
            if template.startswith(prefix + "{"):
                template = prefix + value + template[template.index("}") + 1 :]
        return (
            template.replace("{role_id}", self.role["id"])
            .replace("{id}", made_up)
            .replace("{user_id}", made_up)
        )

    def refused_everyone_without_admin_roles(self, call):
        """(viewer, status) for the viewers without any admin role who were
        not refused."""
        viewers = {
            "nobody signed in": requests.Session(),
            "user (web session)": self.other_web,
            "user (API token)": self.other_token,
            "agent": self.agent_client,
        }
        for viewer in viewers.values():
            viewer.verify = False
        return {name: status for name, status in ((n, call(v)) for n, v in viewers.items())
                if status not in (401, 403)}


@pytest.fixture(scope="module")
def world(processes: ProcessManager):
    # Its own instance: self-service ticket requests are turned on here
    wg = processes.start_wg()
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    return World(wg)


def _admin_spec_reads(world) -> set:
    spec = requests.get(
        f"{_api(world.wg)}/admin/api/openapi.json", headers=ADMIN_TOKEN, verify=False
    ).json()
    return {
        (method.upper(), path)
        for path, operations in spec["paths"].items()
        for method in operations
        if method == "get" or (method, path) == ("post", "/logs")
    }


def _gateway_spec_reads(world) -> set:
    spec = requests.get(f"{_api(world.wg)}/api/openapi.json", verify=False).json()
    return {path for path, operations in spec["paths"].items() if "get" in operations}


def test_every_admin_read_is_listed(world):
    assert _admin_spec_reads(world) == set(ADMIN_READS), (
        "list each new admin API read endpoint in ADMIN_READS with what it takes"
    )


def test_every_gateway_read_is_listed(world):
    assert _gateway_spec_reads(world) == set(GATEWAY_READS), (
        "list each new user API read endpoint in GATEWAY_READS with who may read it"
    )


@pytest.mark.parametrize("method,path", sorted(ADMIN_READS), ids=lambda v: str(v))
def test_admin_read_is_refused_without_its_permission(world, method, path):
    url = f"{_api(world.wg)}/admin/api{world.admin_path(path)}"
    kwargs = ADMIN_READ_PARAMS.get((method, path), {})

    def call(session):
        return session.request(method, url, **kwargs).status_code

    # Not vacuous: the endpoint is there and lets a full administrator through
    assert call(world.full_admin) not in (401, 403, 405)
    assert world.refused_everyone_without_admin_roles(call) == {}
    permission = ADMIN_READS[(method, path)]
    if permission is ANY_ADMIN:
        assert call(world.one_permission) not in (401, 403)
    else:
        assert call(world.lacking[permission]) == 403
        assert call(world.lacking[next(p for p in PERMISSIONS if p != permission)]) not in (401, 403)


@pytest.mark.parametrize("path", sorted(ADMIN_RAW_READS))
def test_recording_files_are_refused_without_their_permission(world, path):
    url = f"{_api(world.wg)}/admin/api{world.admin_path(path)}"

    def call(session):
        return session.get(url).status_code

    assert world.refused_everyone_without_admin_roles(call) == {}
    assert call(world.lacking[ADMIN_RAW_READS[path]]) in (401, 403)


@pytest.mark.parametrize("path", sorted(ADMIN_WEBSOCKETS))
def test_admin_streams_are_refused_without_their_permission(world, path):
    path_now = world.admin_path(path)
    assert _websocket_status(world.wg, path_now, None) == 401
    assert _websocket_status(world.wg, path_now, world.other_web) in (401, 403)
    assert _websocket_status(world.wg, path_now, world.lacking[ADMIN_WEBSOCKETS[path]]) in (401, 403)
    if "{id}" not in path:
        assert _websocket_status(world.wg, path_now, world.full_admin) == 101


@pytest.mark.parametrize("path", sorted(GATEWAY_READS))
def test_user_api_read_is_refused_to_the_wrong_viewer(world, path):
    access = GATEWAY_READS[path]
    if access == PUBLIC:
        pytest.skip("readable without signing in")
    url = f"{_api(world.wg)}/api" + (
        path.replace("{id}", world.report["id"] if path.startswith("/agent/") else str(uuid4()))
        .replace("{session_id}", str(uuid4()))
    )
    anonymous = requests.Session()
    anonymous.verify = False
    assert anonymous.get(url).status_code in (401, 403, 404)
    if access == SIGNED_IN:
        assert world.agent_client.get(url).status_code in (401, 403, 404)
    if access == AGENT:
        assert world.other_web.get(url).status_code in (401, 403, 404)
        assert world.other_token.get(url).status_code in (401, 403, 404)


class TestTicketRequestHistory:
    """Ticket requests (asking for a role, then an approval) are seen by their
    requester and by administrators holding "manage ticket requests"."""

    def test_users_without_admin_roles_do_not_see_others_requests(self, world):
        api = f"{_api(world.wg)}/api"
        request_id = world.ticket_request["id"]

        own = world.requester_web.get(f"{api}/ticket-requests")
        assert own.status_code == 200
        assert [r["id"] for r in own.json()] == [request_id]
        assert world.requester_web.get(f"{api}/ticket-requests/{request_id}").status_code == 200

        for viewer in (world.other_web, world.other_token):
            listed = viewer.get(f"{api}/ticket-requests")
            assert listed.status_code == 200
            assert request_id not in listed.text
            assert viewer.get(f"{api}/ticket-requests/{request_id}").status_code == 404

    def test_users_and_agents_see_only_their_own_requests(self, world):
        api = f"{_api(world.wg)}/api"
        users = {
            world.requester_web: world.ticket_request["id"],
            world.other_web: world.other_ticket_request["id"],
        }
        agents = dict(zip((world.agent_client, world.second_agent_client), world.agent_requests))
        everyone = {**users, **agents}
        for viewers, prefix in ((users, "/ticket-requests"), (agents, "/agent/ticket-requests")):
            for viewer, own_id in viewers.items():
                listed = viewer.get(f"{api}{prefix}")
                assert listed.status_code == 200, listed.text
                assert [r["id"] for r in listed.json()] == [own_id]
                assert viewer.get(f"{api}{prefix}/{own_id}").status_code == 200
                for other_id in set(everyone.values()) - {own_id}:
                    r = viewer.get(f"{api}{prefix}/{other_id}")
                    assert r.status_code == 404, (prefix, r.status_code)
                    assert other_id not in r.text

    def test_targets_follow_the_viewers_own_roles(self, world):
        api = f"{_api(world.wg)}/api"
        name = world.target["name"]
        assert name in world.other_web.get(f"{api}/targets").text
        assert name not in world.requester_web.get(f"{api}/targets").text
        for agent in (world.agent_client, world.second_agent_client):
            assert name not in agent.get(f"{api}/agent/targets").text

    def test_the_admin_history_needs_manage_ticket_requests(self, world):
        url = f"{_api(world.wg)}/admin/api/ticket-requests"
        request_id = world.ticket_request["id"]
        assert world.refused_everyone_without_admin_roles(
            lambda session: session.get(url).status_code
        ) == {}
        assert world.lacking["ticket_requests_manage"].get(url).status_code == 403
        assert request_id in world.full_admin.get(url).text

    @pytest.mark.parametrize(
        "kind,permission",
        [("ticket_request", "ticket_requests_manage"), ("agent_report", "sessions_view")],
    )
    def test_discord_comments_need_the_permission_of_their_item(self, world, kind, permission):
        ref_id = world.ticket_request["id"] if kind == "ticket_request" else world.report["id"]
        url = f"{_api(world.wg)}/admin/api/discord/comments"

        def call(session):
            return session.get(url, params={"kind": kind, "ref_id": ref_id}).status_code

        assert call(world.full_admin) == 200
        assert world.refused_everyone_without_admin_roles(call) == {}
        assert call(world.lacking[permission]) == 403
        other = "sessions_view" if permission == "ticket_requests_manage" else "ticket_requests_manage"
        assert call(world.lacking[other]) == 200

    def test_the_audit_log_needs_an_admin_role(self, world):
        url = f"{_api(world.wg)}/admin/api/logs"
        assert world.refused_everyone_without_admin_roles(
            lambda session: session.post(url, json={"limit": 10}).status_code
        ) == {}


def test_users_see_only_their_own_api_tokens(world):
    api = f"{_api(world.wg)}/api"
    own = world.other_web.get(f"{api}/profile/api-tokens").json()
    assert [t["label"] for t in own] == ["read"]
    assert world.requester_web.get(f"{api}/profile/api-tokens").json() == []
