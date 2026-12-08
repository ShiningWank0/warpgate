"""Logging in again on a signed-in browser, and the recent login that
approving one's own login in the browser needs
(`web_approval_login_max_age_seconds`)."""

import asyncio
import os
import time
from pathlib import Path
from uuid import uuid4

import aiohttp
import pytest
import requests

from .api_client import admin_client, sdk
from .conftest import ProcessManager, WarpgateProcess
from .test_ticket_requests import _default_params
from .util import wait_port

COOKIE = "warpgate-http-session"
# The shortest the setting allows
MIN_LOGIN_AGE = 60
DEFAULT_LOGIN_AGE = 300


def _create_user(api, password="123"):
    user = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
    api.create_password_credential(user.id, sdk.NewPasswordCredential(password=password))
    return user


def _login(session: requests.Session, url: str, username: str):
    r = session.post(
        f"{url}/@warpgate/api/auth/login",
        json={"username": username, "password": "123"},
    )
    assert r.status_code // 100 == 2, r.text


def _username(session: requests.Session, url: str):
    return session.get(f"{url}/@warpgate/api/info").json()["username"]


def test_logging_in_again_replaces_the_login(shared_wg: WarpgateProcess):
    url = f"https://localhost:{shared_wg.http_port}"
    with admin_client(url) as api:
        alice = _create_user(api)
        bob = _create_user(api)

    session = requests.Session()
    session.verify = False
    _login(session, url, alice.username)
    assert _username(session, url) == alice.username
    first_cookie = session.cookies[COOKIE]

    # As the same user: a new login, under a new cookie
    _login(session, url, alice.username)
    assert _username(session, url) == alice.username
    second_cookie = session.cookies[COOKIE]
    assert second_cookie != first_cookie

    # As another user: that user's login replaces the first one
    _login(session, url, bob.username)
    assert _username(session, url) == bob.username
    assert session.cookies[COOKIE] != second_cookie

    # The replaced logins are gone
    for cookie in [first_cookie, second_cookie]:
        old = requests.Session()
        old.verify = False
        old.cookies.set(COOKIE, cookie)
        assert _username(old, url) is None


# Answers ssh's "Press Enter when done" prompt only once the test creates
# the file in $WARPGATE_TEST_RELEASE. Without a terminal, ssh would answer at
# once, and the login gives up after a few unapproved answers, long before
# the web login gets old.
HOLD_PROMPT = """#!/bin/sh
while [ ! -e "$WARPGATE_TEST_RELEASE" ]; do sleep 0.2; done
echo
"""


class TestApprovalNeedsRecentLogin:
    @pytest.mark.asyncio
    async def test(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey: Path,
        timeout,
        shared_wg: WarpgateProcess,
        tmp_path: Path,
    ):
        ssh_port = processes.start_ssh_server(
            trusted_keys=[wg_c_ed25519_pubkey.read_text()]
        )
        wait_port(ssh_port)

        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            role = api.create_role(sdk.RoleDataRequest(name=f"role-{uuid4()}"))
            user = _create_user(api)
            api.add_user_role(user.id, role.id)
            api.update_user(
                user.id,
                sdk.UserDataRequest(
                    username=user.username,
                    credential_policy=sdk.UserRequireCredentialsPolicy(
                        ssh=[sdk.CredentialKind.WEBUSERAPPROVAL],
                    ),
                ),
            )
            ssh_target = api.create_target(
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
                                sdk.SSHTargetAuthSshTargetPublicKeyAuth(
                                    kind="PublicKey"
                                )
                            ),
                        )
                    ),
                )
            )
            api.add_target_role(ssh_target.id, role.id)
            api.update_parameters(
                _default_params(web_approval_login_max_age_seconds=MIN_LOGIN_AGE)
            )

        hold_prompt = tmp_path / "hold-prompt.sh"
        hold_prompt.write_text(HOLD_PROMPT)
        hold_prompt.chmod(0o700)

        def start_ssh_client(release: Path):
            return processes.start_ssh_client(
                f"{user.username}:{ssh_target.name}@localhost",
                "-p",
                str(shared_wg.ssh_port),
                "-o",
                "IdentityFile=ssh-keys/id_ed25519",
                "ls",
                "/bin/sh",
                env={
                    **os.environ,
                    "SSH_ASKPASS": str(hold_prompt),
                    "SSH_ASKPASS_REQUIRE": "force",
                    "WARPGATE_TEST_RELEASE": str(release),
                },
            )

        release_approved = tmp_path / "release-approved"
        release_rejected = tmp_path / "release-rejected"

        try:
            async with aiohttp.ClientSession() as session:

                async def login():
                    r = await session.post(
                        f"{url}/@warpgate/api/auth/login",
                        json={"username": user.username, "password": "123"},
                        ssl=False,
                    )
                    assert r.status // 100 == 2

                async def decide(auth_id, decision, **kwargs):
                    r = await session.post(
                        f"{url}/@warpgate/api/auth/state/{auth_id}/{decision}",
                        ssl=False,
                        **kwargs,
                    )
                    return r.status

                async def waiting():
                    r = await session.get(
                        f"{url}/@warpgate/api/auth/web-auth-requests", ssl=False
                    )
                    assert r.status == 200
                    return [x["id"] for x in await r.json()]

                async def pending(count):
                    deadline = time.monotonic() + timeout
                    while time.monotonic() < deadline:
                        ids = await waiting()
                        if len(ids) >= count:
                            return ids
                        await asyncio.sleep(0.5)
                    raise AssertionError("the approval requests never appeared")

                await login()
                logged_in = time.monotonic()

                to_approve = start_ssh_client(release_approved)
                [to_approve_id] = await pending(1)
                to_reject = start_ssh_client(release_rejected)
                [to_reject_id] = [
                    x for x in await pending(2) if x != to_approve_id
                ]

                # A fresh login approves; this one waits until it is too old
                await asyncio.sleep(
                    max(0, logged_in + MIN_LOGIN_AGE + 2 - time.monotonic())
                )

                # Both logins are still waiting for a decision
                assert {to_approve_id, to_reject_id} <= set(await waiting())

                once = {"json": {"scope": "Once"}}
                assert await decide(to_approve_id, "approve", **once) == 401
                # Rejecting needs no recent login
                assert await decide(to_reject_id, "reject") == 200

                # After logging in again, the same request can be approved
                await login()
                assert await decide(to_approve_id, "approve", **once) == 200

            release_approved.touch()
            assert to_approve.communicate(timeout=timeout)[0] == b"/bin/sh\n"
            assert to_approve.returncode == 0

            release_rejected.touch()
            to_reject.communicate(timeout=timeout)
            assert to_reject.returncode != 0
        finally:
            # Never leave a client waiting at the prompt
            release_approved.touch()
            release_rejected.touch()
            with admin_client(url) as api:
                api.update_parameters(
                    _default_params(
                        web_approval_login_max_age_seconds=DEFAULT_LOGIN_AGE
                    )
                )
