import base64
import json
import ssl
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

import requests
from websocket import WebSocketTimeoutException, create_connection

from .api_client import admin_client, sdk
from .approval_util import wait_for_pending_approval
from .conftest import ProcessManager, WarpgateProcess
from .test_api import _audited
from .test_entry_point_disabled import _set_policy
from .test_ticket_requests import _default_params, _disable_self_service
from .util import wait_port


def _web_ssh_login(processes, wg_c_ed25519_pubkey, shared_wg, require_approval=False):
    """A password user logged in to the gateway, and an SSH target they may reach."""
    return _web_ssh_setup(
        processes, wg_c_ed25519_pubkey, shared_wg, require_approval
    )[:4]


def _web_ssh_setup(
    processes, wg_c_ed25519_pubkey, shared_wg, require_approval=False, any_command=True
):
    """As `_web_ssh_login`, and the role that gives the user the target."""
    ssh_port = processes.start_ssh_server(
        trusted_keys=[wg_c_ed25519_pubkey.read_text()]
    )
    wait_port(ssh_port)

    url = f"https://localhost:{shared_wg.http_port}"
    with admin_client(url) as api:
        role = api.create_role(
            sdk.RoleDataRequest(name=f"role-{uuid4()}"), any_command=any_command
        )
        user = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
        api.create_password_credential(
            user.id, sdk.NewPasswordCredential(password="123")
        )
        api.add_user_role(user.id, role.id)
        ssh_target = api.create_target(
            sdk.TargetDataRequest(
                name=f"ssh-{uuid4()}",
                require_approval=require_approval,
                ticket_requests_disabled=False,
                ticket_require_approval=False,
                options=sdk.TargetOptions(
                    sdk.TargetOptionsTargetSSHOptions(
                        kind="Ssh",
                        allow_insecure_algos=False,
                        host="localhost",
                        port=ssh_port,
                        username="root",
                        auth=sdk.SSHTargetAuth(
                            sdk.SSHTargetAuthSshTargetPublicKeyAuth(kind="PublicKey")
                        ),
                    )
                ),
            )
        )
        api.add_target_role(ssh_target.id, role.id)

    http = requests.Session()
    http.verify = False
    resp = http.post(
        f"{url}/@warpgate/api/auth/login",
        json={"username": user.username, "password": "123"},
    )
    assert resp.status_code // 100 == 2
    return url, http, user, ssh_target, role


def _create_session(url, http, target):
    resp = http.post(
        f"{url}/@warpgate/api/web-ssh/sessions",
        json={"target_id": str(target.id)},
    )
    assert resp.status_code == 201, resp.text
    return resp.json()["session_id"]


def _open_stream(shared_wg, http, session_id):
    cookie = "; ".join(f"{k}={v}" for k, v in http.cookies.get_dict().items())
    return create_connection(
        f"wss://localhost:{shared_wg.http_port}/@warpgate/api/web-ssh/sessions/{session_id}/stream",
        cookie=cookie,
        sslopt={"cert_reqs": ssl.CERT_NONE},
    )


def _set_commands(url, role, any_command, commands):
    with admin_client(url) as api:
        api.update_role_commands(
            role.id,
            sdk.RoleCommandsView(
                any_command=any_command,
                secrets_unmasked=False,
                command_ids=[c.id for c in commands],
            ),
        )


def _web_ssh_denials(url, username, count, timeout=15):
    """Web SSH refusals by the user's command permissions, once `count` are logged"""
    deadline = time.monotonic() + timeout
    while True:
        with admin_client(url) as api:
            reasons = [
                entry.values.get("reason")
                for entry in api.get_logs(
                    sdk.GetLogsRequest(search=username, limit=200)
                )
                if (entry.values or {}).get("_type") == "SshCommandDenied1"
                and entry.values.get("requested_by") == "web-ssh"
                and entry.values.get("user") == username
            ]
        if len(reasons) >= count or time.monotonic() > deadline:
            return reasons
        time.sleep(0.5)


def _wait_for_phase(ws, phase, deadline):
    """Read stream messages until the session reports `phase`. A `closed` phase
    arriving instead fails the test with its reason."""
    while time.time() < deadline:
        msg = json.loads(ws.recv())
        if msg["type"] != "state":
            continue
        if msg["phase"] == phase:
            return msg
        if msg["phase"] == "closed":
            raise AssertionError(f"session closed: {msg}")
    raise TimeoutError(f"did not reach phase {phase!r} in time")


def _wait_for_close(ws, deadline):
    """Read stream messages until the session reports `closed`; returns that message."""
    while time.time() < deadline:
        msg = json.loads(ws.recv())
        if msg["type"] == "state" and msg["phase"] == "closed":
            return msg
    raise TimeoutError("session was not closed in time")


def _phases_until_quiet(ws, quiet=1.0):
    """Every `state` phase received until the stream goes quiet for `quiet` seconds."""
    phases = []
    ws.settimeout(quiet)
    try:
        while True:
            msg = json.loads(ws.recv())
            if msg["type"] == "state":
                phases.append(msg["phase"])
    except WebSocketTimeoutException:
        return phases
    finally:
        ws.settimeout(None)


def _run_shell_roundtrip(ws, deadline):
    ws.send(json.dumps({"type": "open_channel", "cols": 80, "rows": 24}))

    channel_id = None
    while time.time() < deadline:
        msg = json.loads(ws.recv())
        if msg["type"] == "channel_opened":
            channel_id = msg["channel_id"]
            break
        if msg["type"] == "state" and msg["phase"] == "closed":
            raise AssertionError(f"session closed: {msg}")
    else:
        raise TimeoutError("Did not receive channel_opened message in time")

    cmd = "echo webssh_test\n"
    ws.send(
        json.dumps(
            {
                "type": "input",
                "channel_id": channel_id,
                "data": base64.b64encode(cmd.encode()).decode(),
            }
        )
    )

    output = ""
    while time.time() < deadline:
        msg = json.loads(ws.recv())
        if msg["type"] == "output" and msg["channel_id"] == channel_id:
            output += base64.b64decode(msg["data"]).decode(errors="replace")
            if "webssh_test" in output:
                break
        elif msg["type"] == "state" and msg["phase"] == "closed":
            raise AssertionError(f"session closed: {msg}")
    else:
        raise TimeoutError("Did not receive expected output in time")

    ws.send(json.dumps({"type": "close_channel", "channel_id": channel_id}))


class TestWebSsh:
    def test_session_lifecycle(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey: Path,
        timeout,
        shared_wg: WarpgateProcess,
    ):
        url, http, _, ssh_target = _web_ssh_login(
            processes, wg_c_ed25519_pubkey, shared_wg
        )
        session_id = _create_session(url, http, ssh_target)

        resp = http.get(f"{url}/@warpgate/api/web-ssh/sessions/{session_id}")
        assert resp.status_code == 200
        assert resp.json()["target_name"] == ssh_target.name

        ws = _open_stream(shared_wg, http, session_id)
        try:
            deadline = time.time() + timeout
            # The session id comes back before the target is dialled; the stream
            # says when the shell can be opened.
            _wait_for_phase(ws, "connected", deadline)
            _run_shell_roundtrip(ws, deadline)

            resp = http.delete(f"{url}/@warpgate/api/web-ssh/sessions/{session_id}")
            assert resp.status_code == 204
            # An attached viewer is told the session ended before its stream drops.
            assert _wait_for_close(ws, deadline)["reason"] == "disconnected"
        finally:
            ws.close()

        resp = http.get(f"{url}/@warpgate/api/web-ssh/sessions/{session_id}")
        assert resp.status_code == 404

    def test_phase_delivered_once_per_attach(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey: Path,
        timeout,
        shared_wg: WarpgateProcess,
    ):
        url, http, _, ssh_target = _web_ssh_login(
            processes, wg_c_ed25519_pubkey, shared_wg
        )
        session_id = _create_session(url, http, ssh_target)
        # Let the session reach `connected` before anything attaches, so the phase
        # is still queued when the first stream opens.
        time.sleep(3)

        ws = _open_stream(shared_wg, http, session_id)
        try:
            assert _phases_until_quiet(ws).count("connected") == 1
        finally:
            ws.close()

        # A reattaching client is told the current phase again, once.
        ws = _open_stream(shared_wg, http, session_id)
        try:
            assert _phases_until_quiet(ws) == ["connected"]
        finally:
            ws.close()

        resp = http.delete(f"{url}/@warpgate/api/web-ssh/sessions/{session_id}")
        assert resp.status_code == 204

    def test_admin_approval_approved(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey: Path,
        timeout,
        shared_wg: WarpgateProcess,
    ):
        url, http, user, ssh_target = _web_ssh_login(
            processes, wg_c_ed25519_pubkey, shared_wg, require_approval=True
        )
        # Returns at once: the wait for an administrator happens behind the stream.
        session_id = _create_session(url, http, ssh_target)

        ws = _open_stream(shared_wg, http, session_id)
        try:
            deadline = time.time() + timeout
            _wait_for_phase(ws, "awaiting_approval", deadline)

            with admin_client(url) as api:
                approval = wait_for_pending_approval(
                    api, ssh_target.name, user.username
                )
                api.approve_session(
                    approval.id,
                    sdk.ApproveSessionRequest(
                        scope=sdk.ApprovalScope.ONCE, target=approval.target
                    ),
                )

            _wait_for_phase(ws, "connected", deadline)
            _run_shell_roundtrip(ws, deadline)
        finally:
            ws.close()

        resp = http.delete(f"{url}/@warpgate/api/web-ssh/sessions/{session_id}")
        assert resp.status_code == 204

    def test_admin_approval_rejected(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey: Path,
        timeout,
        shared_wg: WarpgateProcess,
    ):
        url, http, user, ssh_target = _web_ssh_login(
            processes, wg_c_ed25519_pubkey, shared_wg, require_approval=True
        )
        session_id = _create_session(url, http, ssh_target)

        ws = _open_stream(shared_wg, http, session_id)
        try:
            deadline = time.time() + timeout
            _wait_for_phase(ws, "awaiting_approval", deadline)

            with admin_client(url) as api:
                approval = wait_for_pending_approval(
                    api, ssh_target.name, user.username
                )
                api.reject_session(
                    approval.id, sdk.RejectSessionRequest(target=approval.target)
                )

            assert _wait_for_close(ws, deadline)["reason"] == "approval_rejected"
        finally:
            ws.close()

        # A refused attempt leaves no session behind.
        for _ in range(timeout * 4):
            resp = http.get(f"{url}/@warpgate/api/web-ssh/sessions/{session_id}")
            if resp.status_code == 404:
                break
            time.sleep(0.25)
        assert resp.status_code == 404

    def test_terminal_needs_any_command(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey: Path,
        timeout,
        shared_wg: WarpgateProcess,
    ):
        url, http, user, ssh_target, role = _web_ssh_setup(
            processes, wg_c_ed25519_pubkey, shared_wg, any_command=False
        )
        with admin_client(url) as api:
            echo = api.create_registered_command(
                sdk.RegisteredCommandData(
                    name=f"echo-{uuid4().hex[:8]}",
                    description="",
                    program="/bin/echo",
                    args="hi",
                    params="",
                )
            )
        _set_commands(url, role, False, [echo])

        # Registered commands only: the browser terminal is a shell, refused
        # as the channel policy refuses one
        resp = http.post(
            f"{url}/@warpgate/api/web-ssh/sessions",
            json={"target_id": str(ssh_target.id)},
        )
        assert resp.status_code == 404, resp.text
        assert _web_ssh_denials(url, user.username, 1) == ["registered_commands_only"]

        # "Any command": the terminal opens
        _set_commands(url, role, True, [])
        session_id = _create_session(url, http, ssh_target)
        ws = _open_stream(shared_wg, http, session_id)
        try:
            deadline = time.time() + timeout
            _wait_for_phase(ws, "connected", deadline)
            _run_shell_roundtrip(ws, deadline)

            # Losing "any command" ends the session and its open terminal,
            # though the role still includes the target
            _set_commands(url, role, False, [echo])
            _wait_for_close(ws, time.time() + timeout)
        finally:
            ws.close()

        # ...and no new session
        resp = http.post(
            f"{url}/@warpgate/api/web-ssh/sessions",
            json={"target_id": str(ssh_target.id)},
        )
        assert resp.status_code == 404, resp.text
        assert _web_ssh_denials(url, user.username, 2) == [
            "registered_commands_only"
        ] * 2

    def test_refused_while_ssh_is_disabled_for_the_user(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey: Path,
        shared_wg: WarpgateProcess,
    ):
        url, http, user, ssh_target = _web_ssh_login(
            processes, wg_c_ed25519_pubkey, shared_wg
        )

        def create():
            return http.post(
                f"{url}/@warpgate/api/web-ssh/sessions",
                json={"target_id": str(ssh_target.id)},
            ).status_code

        assert _set_policy(url, user.id, {"disabled": ["ssh"]}).status_code == 200
        assert create() == 403
        with admin_client(url) as api:
            [refusal] = _audited(
                api,
                1,
                _type="EntryPointRefused1",
                username=user.username,
                via="browser client",
            )
        assert refusal["protocol"] == "SSH"

        assert _set_policy(url, user.id, {}).status_code == 200
        assert create() == 201

    def test_terminal_with_any_command_from_a_requested_role(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey: Path,
        timeout,
        shared_wg: WarpgateProcess,
    ):
        """"Any command" held only through an approved role request opens the
        terminal while the grant lasts, and not after it ends."""
        url, http, user, ssh_target, _ = _web_ssh_setup(
            processes, wg_c_ed25519_pubkey, shared_wg, any_command=False
        )
        with admin_client(url) as api:
            heavy = api.create_role(
                sdk.RoleDataRequest(name=f"role-{uuid4()}"), any_command=True
            )
            api.add_target_role(ssh_target.id, heavy.id)
            api.update_role_request_settings(
                heavy.id, sdk.RoleRequestSettings(requestable=True)
            )
            api.update_parameters(_default_params(ticket_self_service_enabled=True))
        try:
            # Before the request: no "any command", no terminal
            resp = http.post(
                f"{url}/@warpgate/api/web-ssh/sessions",
                json={"target_id": str(ssh_target.id)},
            )
            assert resp.status_code == 404, resp.text

            resp = http.post(
                f"{url}/@warpgate/api/ticket-requests",
                json={"role_name": heavy.name, "duration_seconds": 3600},
            )
            assert resp.status_code == 201, resp.text
            with admin_client(url) as api:
                result = api.approve_ticket_request(
                    resp.json()["request"]["id"], any_command=True
                )
                assert result.status == "Approved"

            # While the grant lasts
            session_id = _create_session(url, http, ssh_target)
            ws = _open_stream(shared_wg, http, session_id)
            try:
                deadline = time.time() + timeout
                _wait_for_phase(ws, "connected", deadline)
                _run_shell_roundtrip(ws, deadline)
            finally:
                ws.close()
            resp = http.delete(f"{url}/@warpgate/api/web-ssh/sessions/{session_id}")
            assert resp.status_code == 204

            # After it ends
            with admin_client(url) as api:
                api.update_user_role(
                    user.id,
                    heavy.id,
                    sdk.UpdateUserRoleRequest(
                        expires_at=(
                            datetime.now(timezone.utc) + timedelta(seconds=2)
                        ).isoformat()
                    ),
                )
            time.sleep(3)
            resp = http.post(
                f"{url}/@warpgate/api/web-ssh/sessions",
                json={"target_id": str(ssh_target.id)},
            )
            assert resp.status_code == 404, resp.text
        finally:
            _disable_self_service(url)
