"""Fork: SSH client keys that belong to one target"""

from uuid import uuid4

import pytest
import requests

from .api_client import admin_client as new_admin_client, sdk
from .conftest import ProcessManager, WarpgateProcess
from .test_api import (
    _create_admin_role,
    _create_user_api_token,
    _create_user_with_role,
    _ssh_target_request,
    make_limited_admin_role_payload,
)
from .util import wait_port


def _key_id(target) -> str | None:
    return target.options.actual_instance.auth.actual_instance.key_id


def _as_admin_with(url, admin_client, **permissions):
    role = _create_admin_role(
        admin_client, make_limited_admin_role_payload(**permissions)
    )
    user = _create_user_with_role(admin_client, role.id)
    return new_admin_client(url, _create_user_api_token(url, user.username, "123"))


def _ssh_target_at(name, port, key_id=None, key_location=None):
    request = _ssh_target_request(name)
    request.options.actual_instance.host = "localhost"
    request.options.actual_instance.port = port
    request.options.actual_instance.username = "root"
    request.options.actual_instance.auth = sdk.SSHTargetAuth(
        sdk.SSHTargetAuthSshTargetPublicKeyAuth(
            kind="PublicKey", key_id=key_id, key_location=key_location
        )
    )
    return request


def _trust_host_key(api, target_id, port):
    """Trusts the host key the target's sshd presents, as an admin does on
    the target's page"""
    key = api.check_ssh_host_key(sdk.CheckSshHostKeyRequest(target_id=target_id))
    known = api.get_ssh_known_hosts()
    if any(
        h.host == "localhost" and h.port == port and h.key_base64 == key.remote_key_base64
        for h in known
    ):
        return
    api.add_ssh_known_host(
        sdk.AddSshKnownHostRequest(
            host="localhost",
            port=port,
            key_type=key.remote_key_type,
            key_base64=key.remote_key_base64,
        )
    )


class Test:
    def test_needs_both_target_and_key_permissions(
        self, shared_wg: WarpgateProcess, admin_client: sdk.DefaultApi
    ):
        url = f"https://localhost:{shared_wg.http_port}"
        target = admin_client.create_target(_ssh_target_request(f"t-{uuid4()}"))
        keys_before = len(admin_client.get_ssh_own_keys())

        for permissions in (
            {"targets_edit": True, "config_edit": True},
            {"ssh_keys_create": True, "config_edit": True},
        ):
            with _as_admin_with(url, admin_client, **permissions) as api:
                with pytest.raises(sdk.ApiException) as e:
                    api.create_target_ssh_own_key(target.id)
                assert e.value.status == 403, permissions

        assert len(admin_client.get_ssh_own_keys()) == keys_before
        assert _key_id(admin_client.get_target(target.id)) is None

        with _as_admin_with(
            url, admin_client, targets_edit=True, ssh_keys_create=True
        ) as api:
            made = api.create_target_ssh_own_key(target.id)
        assert made.key.label == target.name
        assert made.key.is_default is False
        assert made.key.public_key.startswith("ssh-ed25519 ")
        assert _key_id(made.target) == made.key.id
        assert _key_id(admin_client.get_target(target.id)) == made.key.id
        # The response describes the key without its private half
        assert "secret_key" not in made.key.to_dict()

        # A target that already has its own key keeps it
        with pytest.raises(sdk.ApiException) as e:
            admin_client.create_target_ssh_own_key(target.id)
        assert e.value.status == 409
        assert _key_id(admin_client.get_target(target.id)) == made.key.id

    def test_refuses_a_target_that_does_not_use_warpgate_keys(
        self, shared_wg: WarpgateProcess, admin_client: sdk.DefaultApi
    ):
        request = _ssh_target_request(f"t-{uuid4()}")
        request.options.actual_instance.auth = sdk.SSHTargetAuth(
            sdk.SSHTargetAuthSshTargetPasswordAuth(kind="Password", password="x")
        )
        target = admin_client.create_target(request)
        keys_before = len(admin_client.get_ssh_own_keys())
        with pytest.raises(sdk.ApiException) as e:
            admin_client.create_target_ssh_own_key(target.id)
        assert e.value.status == 409
        assert len(admin_client.get_ssh_own_keys()) == keys_before

    def test_a_target_is_created_with_its_key(
        self, shared_wg: WarpgateProcess, admin_client: sdk.DefaultApi
    ):
        url = f"https://localhost:{shared_wg.http_port}"
        name = f"t-{uuid4()}"

        def counts():
            return (
                len(admin_client.get_ssh_own_keys()),
                len(admin_client.get_targets()),
            )

        before = counts()
        for permissions in (
            {"targets_create": True, "config_edit": True},
            {"ssh_keys_create": True, "config_edit": True},
        ):
            with _as_admin_with(url, admin_client, **permissions) as api:
                with pytest.raises(sdk.ApiException) as e:
                    api.create_target_with_ssh_own_key(_ssh_target_request(name))
                assert e.value.status == 403, permissions
        assert counts() == before

        with _as_admin_with(
            url, admin_client, targets_create=True, ssh_keys_create=True
        ) as api:
            made = api.create_target_with_ssh_own_key(_ssh_target_request(name))
        assert made.target.name == name
        assert made.key.label == name
        assert made.key.is_default is False
        assert made.key.public_key.startswith("ssh-ed25519 ")
        assert _key_id(admin_client.get_target(made.target.id)) == made.key.id
        assert counts() == (before[0] + 1, before[1] + 1)

        # The name is taken: neither a second target nor a second key is kept
        with pytest.raises(sdk.ApiException) as e:
            admin_client.create_target_with_ssh_own_key(_ssh_target_request(name))
        assert e.value.status == 409
        assert counts() == (before[0] + 1, before[1] + 1)

        # Only SSH targets that authenticate with Warpgate's keys get one
        request = _ssh_target_request(f"t-{uuid4()}")
        request.options.actual_instance.auth = sdk.SSHTargetAuth(
            sdk.SSHTargetAuthSshTargetPasswordAuth(kind="Password", password="x")
        )
        with pytest.raises(sdk.ApiException) as e:
            admin_client.create_target_with_ssh_own_key(request)
        assert e.value.status == 400
        assert counts() == (before[0] + 1, before[1] + 1)

    def test_the_target_authenticates_with_its_new_key(
        self,
        processes: ProcessManager,
        timeout,
        shared_wg: WarpgateProcess,
        admin_client: sdk.DefaultApi,
    ):
        name = f"ssh-{uuid4()}"
        target = admin_client.create_target(_ssh_target_request(name))
        made = admin_client.create_target_ssh_own_key(target.id)

        # The server trusts only the new key, so logging in proves the target
        # now uses it rather than the shared keys
        ssh_port = processes.start_ssh_server(trusted_keys=[made.key.public_key])
        wait_port(ssh_port)
        request = _ssh_target_request(name)
        request.options.actual_instance.host = "localhost"
        request.options.actual_instance.port = ssh_port
        request.options.actual_instance.username = "root"
        request.options.actual_instance.auth = sdk.SSHTargetAuth(
            sdk.SSHTargetAuthSshTargetPublicKeyAuth(
                kind="PublicKey", key_id=made.key.id
            )
        )
        admin_client.update_target(target.id, request)

        role = admin_client.create_role(sdk.RoleDataRequest(name=f"role-{uuid4()}"))
        user = admin_client.create_user(
            sdk.CreateUserRequest(username=f"user-{uuid4()}")
        )
        admin_client.create_public_key_credential(
            user.id,
            sdk.NewPublicKeyCredential(
                label="Public Key",
                openssh_public_key=open("ssh-keys/id_ed25519.pub").read().strip(),
            ),
        )
        admin_client.add_user_role(user.id, role.id)
        admin_client.add_target_role(target.id, role.id)

        ssh_client = processes.start_ssh_client(
            f"{user.username}:{name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            "-o",
            "IdentityFile=ssh-keys/id_ed25519",
            "-o",
            "PreferredAuthentications=publickey",
            "ls",
            "/bin/sh",
        )
        output, _ = ssh_client.communicate(timeout=timeout)
        assert output == b"/bin/sh\n"
        assert ssh_client.returncode == 0

    def test_the_key_location_is_bounded_and_kept(
        self, shared_wg: WarpgateProcess, admin_client: sdk.DefaultApi
    ):
        location = "/home/deploy/.ssh/authorized_keys; $(rm -rf /) <b>x</b>"
        target = admin_client.create_target(
            _ssh_target_at(f"t-{uuid4()}", 22, key_location=location)
        )
        stored = admin_client.get_target(target.id)
        # Stored and returned as given: a note, never interpreted
        assert stored.options.actual_instance.auth.actual_instance.key_location == location

        # Sent as raw JSON: the SDK refuses the long value before sending it,
        # and the limit to test is the server's
        body = _ssh_target_at(f"t-{uuid4()}", 22, key_location="x").to_dict()
        body["options"]["auth"]["key_location"] = "x" * 513
        response = requests.post(
            f"https://localhost:{shared_wg.http_port}/@warpgate/admin/api/targets",
            json=body,
            headers={"X-Warpgate-Token": "token-value"},
            verify=False,
        )
        assert response.status_code == 400

    def test_users_without_an_admin_role_never_see_the_key_location(
        self, shared_wg: WarpgateProcess, admin_client: sdk.DefaultApi
    ):
        url = f"https://localhost:{shared_wg.http_port}"
        sentinel = f"location-{uuid4()}"
        name = f"t-{uuid4()}"
        made = admin_client.create_target_with_ssh_own_key(
            _ssh_target_at(name, 22, key_location=sentinel)
        )
        role = admin_client.create_role(sdk.RoleDataRequest(name=f"role-{uuid4()}"))
        admin_client.add_target_role(made.target.id, role.id)
        user = _create_user_with_role(admin_client, None)
        admin_client.add_user_role(user.id, role.id)

        session = requests.Session()
        session.verify = False
        session.post(
            f"{url}/@warpgate/api/auth/login",
            json={"username": user.username, "password": "123"},
        ).raise_for_status()

        targets = session.get(f"{url}/@warpgate/api/targets")
        targets.raise_for_status()
        assert name in targets.text, "the user should see the target itself"
        info = session.get(f"{url}/@warpgate/api/info")
        for response in (targets, info):
            assert sentinel not in response.text
            assert made.key.public_key.split()[1] not in response.text

        # The admin API stays closed to the user
        for path in (f"/targets/{made.target.id}", "/targets", "/ssh/own-keys"):
            response = session.get(f"{url}/@warpgate/admin/api{path}")
            assert response.status_code in {401, 403}, path
            assert sentinel not in response.text

    def test_replace_a_key_after_testing_the_new_one(
        self,
        processes: ProcessManager,
        shared_wg: WarpgateProcess,
        admin_client: sdk.DefaultApi,
    ):
        name = f"ssh-{uuid4()}"
        target = admin_client.create_target(_ssh_target_request(name))
        old = admin_client.create_target_ssh_own_key(target.id).key
        old_only = processes.start_ssh_server(trusted_keys=[old.public_key])
        wait_port(old_only)
        admin_client.update_target(
            target.id, _ssh_target_at(name, old_only, old.id, "/root/.ssh/authorized_keys")
        )

        def test(key, port=None):
            if port is not None:
                admin_client.update_target(
                    target.id,
                    _ssh_target_at(name, port, old.id, "/root/.ssh/authorized_keys"),
                )
                _trust_host_key(admin_client, target.id, port)
            return admin_client.test_ssh_client_key(
                sdk.TestSSHClientKeyRequest(target_id=target.id, key_id=key.id)
            )

        # Until the host key is trusted, no key is tried
        untrusted = test(old)
        assert untrusted.accepted is False
        assert "not trusted" in untrusted.reason
        _trust_host_key(admin_client, target.id, old_only)
        assert test(old).accepted is True

        new = admin_client.create_target_ssh_replacement_key(target.id)
        assert new.label == f"{name} (new)"
        assert new.is_default is False
        # The target keeps its key until switched
        assert _key_id(admin_client.get_target(target.id)) == old.id

        # Not yet on the target: refused, with nothing else tried in its place
        result = test(new)
        assert result.accepted is False
        assert result.reason

        both = processes.start_ssh_server(trusted_keys=[old.public_key, new.public_key])
        wait_port(both)
        assert test(new, port=both).accepted is True

        # Someone else's change in between is not overwritten
        with pytest.raises(sdk.ApiException) as e:
            admin_client.switch_target_ssh_own_key(
                target.id, sdk.SwitchTargetSSHKeyRequest(key_id=new.id)
            )
        assert e.value.status == 409

        switched = admin_client.switch_target_ssh_own_key(
            target.id,
            sdk.SwitchTargetSSHKeyRequest(key_id=new.id, previous_key_id=old.id),
        )
        assert switched.previous_key == "Deleted"
        assert switched.previous_public_key == old.public_key
        assert _key_id(switched.target) == new.id
        auth = switched.target.options.actual_instance.auth.actual_instance
        assert auth.key_location == "/root/.ssh/authorized_keys"
        keys = {k.id: k for k in admin_client.get_ssh_own_keys()}
        assert old.id not in keys
        assert keys[new.id].label == old.label

    def test_a_cancelled_replacement_changes_nothing(
        self, shared_wg: WarpgateProcess, admin_client: sdk.DefaultApi
    ):
        target = admin_client.create_target(_ssh_target_request(f"t-{uuid4()}"))
        old = admin_client.create_target_ssh_own_key(target.id).key
        keys_before = {k.id for k in admin_client.get_ssh_own_keys()}
        new = admin_client.create_target_ssh_replacement_key(target.id)
        admin_client.delete_ssh_own_key(new.id)
        assert {k.id for k in admin_client.get_ssh_own_keys()} == keys_before
        assert _key_id(admin_client.get_target(target.id)) == old.id

    def test_a_key_another_target_uses_is_kept(
        self, shared_wg: WarpgateProcess, admin_client: sdk.DefaultApi
    ):
        shared = admin_client.generate_ssh_own_key(
            sdk.GenerateSSHClientKeyRequest(
                label=f"key-{uuid4()}", kind=sdk.SSHClientKeyKind.ED25519
            )
        )
        first = admin_client.create_target(_ssh_target_at(f"a-{uuid4()}", 22, shared.id))
        second = admin_client.create_target(_ssh_target_at(f"b-{uuid4()}", 22, shared.id))
        new = admin_client.create_target_ssh_replacement_key(first.id)
        switched = admin_client.switch_target_ssh_own_key(
            first.id,
            sdk.SwitchTargetSSHKeyRequest(key_id=new.id, previous_key_id=shared.id),
        )
        assert switched.previous_key == "KeptUsedByOtherTargets"
        assert switched.still_used_by == [second.name]
        assert shared.id in {k.id for k in admin_client.get_ssh_own_keys()}
        assert _key_id(admin_client.get_target(second.id)) == shared.id
