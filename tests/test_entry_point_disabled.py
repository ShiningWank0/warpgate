"""An entry point set to "Disabled" in a user's credential policy lets them in
with nothing: no credential, ticket or API token. Refusals are audited."""

from pathlib import Path
from uuid import uuid4

import requests

from .api_client import admin_client, sdk
from .conftest import ProcessManager, WarpgateProcess
from .test_api import _audited, _create_user_api_token
from .util import wait_port

ADMIN_HEADERS = {"X-Warpgate-Token": "token-value"}


def _url(wg: WarpgateProcess) -> str:
    return f"https://localhost:{wg.http_port}"


def _admin(url: str, method: str, path: str, body=None, session=None):
    """An admin API call; with `session`, as that signed-in user instead of the
    admin token."""
    client = session or requests
    return client.request(
        method,
        f"{url}/@warpgate/admin/api/{path}",
        json=body,
        headers=None if session else ADMIN_HEADERS,
        verify=False,
    )


def _set_policy(url: str, user_id: str, policy: dict, session=None) -> requests.Response:
    user = _admin(url, "GET", f"users/{user_id}").json()
    user["credential_policy"] = policy
    return _admin(url, "PUT", f"users/{user_id}", user, session=session)


def _login(url: str, username: str, password: str = "123") -> requests.Response:
    return requests.post(
        f"{url}/@warpgate/api/auth/login",
        json={"username": username, "password": password},
        verify=False,
    )


def _user_with_ssh_target(api, ssh_port: int):
    role = api.create_role(sdk.RoleDataRequest(name=f"role-{uuid4()}"))
    user = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
    api.create_password_credential(user.id, sdk.NewPasswordCredential(password="123"))
    api.create_public_key_credential(
        user.id,
        sdk.NewPublicKeyCredential(
            label="Public Key",
            openssh_public_key=open("ssh-keys/id_ed25519.pub").read().strip(),
        ),
    )
    api.add_user_role(user.id, role.id)
    target = api.create_target(
        sdk.TargetDataRequest(
            name=f"ssh-{uuid4()}",
            require_approval=False,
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
    api.add_target_role(target.id, role.id)
    return user, target


def _ssh_with_key(processes, wg, user, target, timeout):
    client = processes.start_ssh_client(
        f"{user.username}:{target.name}@localhost",
        "-p",
        str(wg.ssh_port),
        "-o",
        "IdentityFile=ssh-keys/id_ed25519",
        "-o",
        "PreferredAuthentications=publickey",
        "ls",
        "/bin/sh",
    )
    out = client.communicate(timeout=timeout)[0]
    return out, client.returncode


def _refusals(api, username: str, via: str) -> list[dict]:
    return _audited(api, 1, _type="EntryPointRefused1", username=username, via=via)


class TestSsh:
    def test_valid_key_and_ticket_are_refused_and_http_still_works(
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
            policy = {"http": ["Password"], "ssh": ["PublicKey"]}
            assert _set_policy(url, user.id, policy).status_code == 200

            assert _ssh_with_key(processes, shared_wg, user, target, timeout) == (b"/bin/sh\n", 0)

            r = _set_policy(url, user.id, {**policy, "disabled": ["ssh"]})
            assert r.status_code == 200, r.text
            assert r.json()["credential_policy"]["disabled"] == ["ssh"]

            out, code = _ssh_with_key(processes, shared_wg, user, target, timeout)
            assert out == b"" and code != 0
            refusals = _refusals(api, user.username, "login")
            assert refusals and refusals[0]["protocol"] == "SSH"

            secret = api.create_ticket(
                sdk.CreateTicketRequest(target_name=target.name, username=user.username)
            ).secret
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
            assert _refusals(api, user.username, "ticket")

            # Other entry points are untouched
            assert _login(url, user.username).status_code == 201

            # Enabling it again lets the key in again
            assert _set_policy(url, user.id, policy).status_code == 200
            assert _ssh_with_key(processes, shared_wg, user, target, timeout) == (b"/bin/sh\n", 0)


    def test_an_open_session_is_closed_when_ssh_is_disabled(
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
            policy = {"http": ["Password"], "ssh": ["PublicKey"]}
            assert _set_policy(url, user.id, policy).status_code == 200
            web = requests.Session()
            web.verify = False
            assert web.post(
                f"{url}/@warpgate/api/auth/login",
                json={"username": user.username, "password": "123"},
            ).status_code == 201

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

            assert _set_policy(url, user.id, {**policy, "disabled": ["ssh"]}).status_code == 200
            client.wait(timeout=timeout)
            assert client.returncode != 0

            # The web session, another entry point, stays
            assert web.get(f"{url}/@warpgate/api/profile/api-tokens").status_code == 200


class TestHttp:
    def test_password_and_api_token_are_refused_and_ssh_still_works(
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
            policy = {"http": ["Password"], "ssh": ["PublicKey"]}
            assert _set_policy(url, user.id, policy).status_code == 200
            token = _create_user_api_token(url, user.username, "123")
            by_token = {"X-Warpgate-Token": token}
            tokens_url = f"{url}/@warpgate/api/profile/api-tokens"
            assert requests.get(tokens_url, headers=by_token, verify=False).status_code == 200

            assert _set_policy(url, user.id, {**policy, "disabled": ["http"]}).status_code == 200

            assert _login(url, user.username).status_code // 100 != 2
            assert _refusals(api, user.username, "login")
            assert requests.get(tokens_url, headers=by_token, verify=False).status_code == 401
            assert _refusals(api, user.username, "API token")

            assert _ssh_with_key(processes, shared_wg, user, target, timeout) == (b"/bin/sh\n", 0)

            assert _set_policy(url, user.id, policy).status_code == 200
            assert _login(url, user.username).status_code == 201
            assert requests.get(tokens_url, headers=by_token, verify=False).status_code == 200

    def test_a_signed_in_web_session_ends_when_http_is_disabled(
        self, shared_wg: WarpgateProcess
    ):
        url = _url(shared_wg)
        with admin_client(url) as api:
            [builtin] = [r for r in api.get_admin_roles() if r.builtin]
            user = api.create_user(sdk.CreateUserRequest(username=f"admin-{uuid4()}"))
            api.create_password_credential(user.id, sdk.NewPasswordCredential(password="123"))
            api.add_user_admin_role(user.id, builtin.id)

        web = requests.Session()
        web.verify = False
        assert web.post(
            f"{url}/@warpgate/api/auth/login",
            json={"username": user.username, "password": "123"},
        ).status_code == 201
        assert web.get(f"{url}/@warpgate/admin/api/users").status_code == 200

        # Another administrator (here the admin token) disables HTTP for them
        assert _set_policy(url, user.id, {"disabled": ["http"]}).status_code == 200

        assert web.get(f"{url}/@warpgate/api/profile/api-tokens").status_code == 401
        assert web.get(f"{url}/@warpgate/admin/api/users").status_code == 401
        # So the old cookie cannot turn HTTP back on either
        r = _set_policy(url, user.id, {}, session=web)
        assert r.status_code == 401
        assert _admin(url, "GET", f"users/{user.id}").json()["credential_policy"]["disabled"] == [
            "http"
        ]


def test_admin_cannot_disable_http_for_themself(shared_wg: WarpgateProcess):
    url = _url(shared_wg)
    with admin_client(url) as api:
        [builtin] = [r for r in api.get_admin_roles() if r.builtin]
        admin = api.create_user(sdk.CreateUserRequest(username=f"admin-{uuid4()}"))
        api.create_password_credential(admin.id, sdk.NewPasswordCredential(password="123"))
        api.add_user_admin_role(admin.id, builtin.id)
        other = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))

    session = requests.Session()
    session.verify = False
    assert session.post(
        f"{url}/@warpgate/api/auth/login",
        json={"username": admin.username, "password": "123"},
    ).status_code == 201

    r = _set_policy(url, admin.id, {"disabled": ["http"]}, session=session)
    assert r.status_code == 400
    assert "You cannot disable HTTP for yourself" in r.text
    assert not (_admin(url, "GET", f"users/{admin.id}").json()["credential_policy"] or {}).get(
        "disabled"
    )

    # Other entry points of one's own, and HTTP of others, can be disabled
    assert _set_policy(url, admin.id, {"disabled": ["ssh"]}, session=session).status_code == 200
    assert _set_policy(url, other.id, {"disabled": ["http"]}, session=session).status_code == 200
    # Another administrator can disable it for them
    assert _set_policy(url, admin.id, {"disabled": ["http"]}).status_code == 200


def test_default_policy_with_disabled_applies_to_new_users_only(processes: ProcessManager):
    # Its own instance: the default policy is shared by every test
    wg = processes.start_wg()
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    url = _url(wg)

    existing = _admin(url, "POST", "users", {"username": f"old-{uuid4()}"}).json()
    existing_policy = _admin(url, "GET", f"users/{existing['id']}").json()["credential_policy"]
    assert not (existing_policy or {}).get("disabled")

    parameters = _admin(url, "GET", "parameters").json()
    parameters["default_credential_policy"] = {
        **parameters["default_credential_policy"],
        "disabled": ["ssh", "postgres"],
    }
    assert _admin(url, "PUT", "parameters", parameters).status_code // 100 == 2
    assert _admin(url, "GET", "parameters").json()["default_credential_policy"]["disabled"] == [
        "ssh",
        "postgres",
    ]

    new = _admin(url, "POST", "users", {"username": f"new-{uuid4()}"}).json()
    assert _admin(url, "GET", f"users/{new['id']}").json()["credential_policy"]["disabled"] == [
        "ssh",
        "postgres",
    ]
    assert (
        _admin(url, "GET", f"users/{existing['id']}").json()["credential_policy"]
        == existing_policy
    )
