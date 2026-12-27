"""A disabled account (a person or an agent) is let in nowhere, by nothing.
Disabling ends its sessions; enabling restores it as it was. Refusals look
like a per-entry "Disabled" one, and the audit log tells them apart."""

from base64 import b64decode
from pathlib import Path
from uuid import uuid4

import pyotp
import requests

from .api_client import admin_client, sdk
from .conftest import ProcessManager, WarpgateProcess
from .test_api import _audited, _create_user_api_token
from .test_entry_point_disabled import (
    _admin,
    _login,
    _set_policy,
    _ssh_with_key,
    _url,
    _user_with_ssh_target,
)
from .util import seed_ticket, wait_port


def _set_disabled(url: str, user_id: str, disabled: bool, session=None):
    return _admin(url, "PUT", f"users/{user_id}/disabled", {"disabled": disabled}, session)


def _account_refusals(api, username: str, via: str) -> list[dict]:
    return _audited(
        api,
        1,
        _type="EntryPointRefused1",
        username=username,
        via=via,
        account_disabled="true",
    )


def _signed_in(url: str, username: str) -> requests.Session:
    web = requests.Session()
    web.verify = False
    assert web.post(
        f"{url}/@warpgate/api/auth/login",
        json={"username": username, "password": "123"},
    ).status_code == 201
    return web


def _full_admin(url: str):
    with admin_client(url) as api:
        [builtin] = [r for r in api.get_admin_roles() if r.builtin]
        admin = api.create_user(sdk.CreateUserRequest(username=f"admin-{uuid4()}"))
        api.create_password_credential(admin.id, sdk.NewPasswordCredential(password="123"))
        api.add_user_admin_role(admin.id, builtin.id)
    return admin


class TestPerson:
    def test_every_way_in_is_refused_and_enabling_restores_it(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey: Path,
        timeout,
        shared_wg: WarpgateProcess,
    ):
        ssh_port = processes.start_ssh_server(trusted_keys=[wg_c_ed25519_pubkey.read_text()])
        wait_port(ssh_port)
        url = _url(shared_wg)
        with admin_client(url) as api:
            user, target = _user_with_ssh_target(api, ssh_port)
            policy = {"http": ["Password"], "ssh": ["PublicKey"], "disabled": ["mysql"]}
            assert _set_policy(url, user.id, policy).status_code == 200
            token = _create_user_api_token(url, user.username, "123")
            by_token = {"X-Warpgate-Token": token}
            tokens_url = f"{url}/@warpgate/api/profile/api-tokens"
            secret = seed_ticket(api, target_name=target.name, username=user.username).secret
            before = _admin(url, "GET", f"users/{user.id}").json()["credential_policy"]

            r = _set_disabled(url, user.id, True)
            assert r.status_code == 200, r.text
            assert r.json()["disabled"] is True
            assert [u for u in _admin(url, "GET", "users").json() if u["id"] == user.id][0][
                "disabled"
            ]

            # Password on HTTP: the same plain refusal as a disabled entry point
            assert _login(url, user.username).status_code // 100 != 2
            assert _account_refusals(api, user.username, "login")
            assert requests.get(tokens_url, headers=by_token, verify=False).status_code == 401
            assert _account_refusals(api, user.username, "API token")
            out, code = _ssh_with_key(processes, shared_wg, user, target, timeout)
            assert out == b"" and code != 0
            client = processes.start_ssh_client(
                f"ticket-{secret}@localhost",
                "-p",
                str(shared_wg.ssh_port),
                "-i",
                "/dev/null",
                "-o",
                "PreferredAuthentications=password",
                "ls",
                "/bin/sh",
                password="123",
            )
            assert client.communicate(timeout=timeout)[0] == b""
            assert client.returncode != 0
            assert _account_refusals(api, user.username, "ticket")

            r = _set_disabled(url, user.id, False)
            assert r.status_code == 200, r.text
            assert r.json()["disabled"] is False
            # Nothing else changed: the per-entry settings are as they were
            assert _admin(url, "GET", f"users/{user.id}").json()["credential_policy"] == before
            assert _login(url, user.username).status_code == 201
            assert requests.get(tokens_url, headers=by_token, verify=False).status_code == 200
            assert _ssh_with_key(processes, shared_wg, user, target, timeout) == (b"/bin/sh\n", 0)

            assert _audited(api, 1, _type="AccountDisabled1", username=user.username)
            assert _audited(api, 1, _type="AccountEnabled1", username=user.username)

    def test_disabling_closes_web_and_ssh_sessions(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey: Path,
        timeout,
        shared_wg: WarpgateProcess,
    ):
        ssh_port = processes.start_ssh_server(trusted_keys=[wg_c_ed25519_pubkey.read_text()])
        wait_port(ssh_port)
        url = _url(shared_wg)
        with admin_client(url) as api:
            user, target = _user_with_ssh_target(api, ssh_port)
            assert _set_policy(url, user.id, {"http": ["Password"], "ssh": ["PublicKey"]}).ok
        web = _signed_in(url, user.username)
        client = processes.start_ssh_client(
            f"{user.username}:{target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            "-o",
            "IdentityFile=ssh-keys/id_ed25519",
            "-o",
            "PreferredAuthentications=publickey",
            "echo ready; sleep 120",
        )
        assert client.stdout.readline() == b"ready\n"

        assert _set_disabled(url, user.id, True).status_code == 200
        client.wait(timeout=timeout)
        assert client.returncode != 0
        assert web.get(f"{url}/@warpgate/api/profile/api-tokens").status_code == 401


    def test_disabling_refuses_a_login_in_progress(
        self, otp_key_base32, otp_key_base64, shared_wg: WarpgateProcess
    ):
        url = _url(shared_wg)
        with admin_client(url) as api:
            user = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
            api.create_password_credential(user.id, sdk.NewPasswordCredential(password="123"))
            api.create_otp_credential(
                user.id, sdk.NewOtpCredential(secret_key=list(b64decode(otp_key_base64)))
            )
        assert _set_policy(url, user.id, {"http": ["Password", "Totp"]}).status_code == 200

        def half_way() -> requests.Session:
            web = requests.Session()
            web.verify = False
            r = web.post(
                f"{url}/@warpgate/api/auth/login",
                json={"username": user.username, "password": "123"},
            )
            assert r.status_code == 401 and r.json()["state"] == "OtpNeeded", r.text
            return web

        def finish(web: requests.Session) -> int:
            otp = pyotp.TOTP(otp_key_base32).now()
            return web.post(f"{url}/@warpgate/api/auth/otp", json={"otp": otp}).status_code

        web = half_way()
        assert _set_disabled(url, user.id, True).status_code == 200
        assert finish(web) == 401
        assert web.get(f"{url}/@warpgate/api/profile/api-tokens").status_code == 401

        # The same login does not go on once the account is enabled again
        assert _set_disabled(url, user.id, False).status_code == 200
        assert finish(web) == 401
        assert finish(half_way()) == 201


def test_guards(shared_wg: WarpgateProcess):
    url = _url(shared_wg)
    admin = _full_admin(url)
    other = _full_admin(url)
    web = _signed_in(url, admin.username)

    # Not oneself
    r = _set_disabled(url, admin.id, True, session=web)
    assert r.status_code == 400
    assert not _admin(url, "GET", f"users/{admin.id}").json()["disabled"]
    # Another administrator may
    assert _set_disabled(url, other.id, True, session=web).status_code == 200
    assert _set_disabled(url, other.id, False, session=web).status_code == 200


def test_the_last_enabled_full_admin_cannot_be_disabled(processes: ProcessManager):
    # Its own instance: the count of full administrators is global
    wg = processes.start_wg()
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    url = _url(wg)
    a = _full_admin(url)
    b = _full_admin(url)
    # Only a and b are full administrators
    for existing in _admin(url, "GET", "users").json():
        if existing["id"] not in (a.id, b.id):
            assert _admin(url, "DELETE", f"users/{existing['id']}").status_code // 100 == 2

    assert _set_disabled(url, a.id, True).status_code == 200
    assert _set_disabled(url, b.id, True).status_code == 409
    assert not _admin(url, "GET", f"users/{b.id}").json()["disabled"]
    # A disabled account is no full administrator: b is the last one
    with admin_client(url) as api:
        [builtin] = [r for r in api.get_admin_roles() if r.builtin]
    assert _admin(url, "DELETE", f"users/{b.id}/admin-roles/{builtin.id}").status_code == 409
    assert _set_disabled(url, a.id, False).status_code == 200


def test_a_disabled_agent_reaches_no_agent_api(processes: ProcessManager, tmp_path):
    from .test_agent_cli import _Gateway

    gw = _Gateway(processes, tmp_path, 1)
    agent, token = gw.create_agent()

    def whoami():
        return requests.get(
            f"{gw.url}/@warpgate/api/agent/whoami",
            headers={"X-Warpgate-Token": token},
            verify=False,
        )

    assert whoami().status_code == 200
    r = gw.admin("PUT", f"/agents/{agent['id']}/disabled", json={"disabled": True})
    assert r.status_code == 200, r.text
    assert r.json()["disabled"] is True
    assert [a for a in gw.admin("GET", "/agents").json() if a["id"] == agent["id"]][0][
        "disabled"
    ]
    assert whoami().status_code == 401
    report = requests.post(
        f"{gw.url}/@warpgate/api/agent/reports",
        headers={"X-Warpgate-Token": token},
        json={"kind": "work_log", "severity": "info", "title": "t", "body": "b"},
        verify=False,
    )
    assert report.status_code == 401
    with admin_client(gw.url) as api:
        assert _account_refusals(api, agent["username"], "agent credential")
        assert _audited(
            api, 1, _type="AccountDisabled1", username=agent["username"], is_agent="true"
        )

    r = gw.admin("PUT", f"/agents/{agent['id']}/disabled", json={"disabled": False})
    assert r.status_code == 200, r.text
    assert whoami().status_code == 200
