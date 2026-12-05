"""Fork: SSH client keys that belong to one target"""

from uuid import uuid4

import pytest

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


class Test:
    def test_needs_both_target_and_key_permissions(
        self, shared_wg: WarpgateProcess, admin_client: sdk.DefaultApi
    ):
        url = f"https://localhost:{shared_wg.http_port}"
        target = admin_client.create_target(_ssh_target_request(f"t-{uuid4()}"))
        keys_before = len(admin_client.get_ssh_own_keys())

        for permissions in ({"targets_edit": True}, {"config_edit": True}):
            with _as_admin_with(url, admin_client, **permissions) as api:
                with pytest.raises(sdk.ApiException) as e:
                    api.create_target_ssh_own_key(target.id)
                assert e.value.status == 403, permissions

        assert len(admin_client.get_ssh_own_keys()) == keys_before
        assert _key_id(admin_client.get_target(target.id)) is None

        with _as_admin_with(
            url, admin_client, targets_edit=True, config_edit=True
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
        for permissions in ({"targets_create": True}, {"config_edit": True}):
            with _as_admin_with(url, admin_client, **permissions) as api:
                with pytest.raises(sdk.ApiException) as e:
                    api.create_target_with_ssh_own_key(_ssh_target_request(name))
                assert e.value.status == 403, permissions
        assert counts() == before

        with _as_admin_with(
            url, admin_client, targets_create=True, config_edit=True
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
