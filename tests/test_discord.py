"""The Discord integration's gateway-side behaviour. Nothing here connects to
Discord: no bot token is ever given, so the integration must stay off while
the gateway keeps working. The bot itself is tested against a mock Discord
in warpgate-discord."""

import time
from uuid import uuid4

import requests

from .api_client import admin_client, sdk
from .conftest import ProcessManager
from .util import wait_port

HEADERS = {"X-Warpgate-Token": "token-value"}


def _start(processes: ProcessManager, discord: dict):
    wg = processes.start_wg(
        config_patch={"discord": discord},
        # Never a real token in tests
        env={"WARPGATE_DISCORD_BOT_TOKEN": ""},
    )
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    return wg


def _log_mentions(wg, text, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if wg.log_path.exists() and text in wg.log_path.read_text(errors="replace"):
            return True
        time.sleep(0.2)
    return False


class TestDiscord:
    def test_missing_token_leaves_the_gateway_working(self, processes: ProcessManager):
        wg = _start(
            processes,
            {
                "enabled": True,
                "channels": {"approvals": "100000000000000001"},
                "chat_approval": {"targets": ["anything"], "max_duration": "1h"},
            },
        )
        url = f"https://localhost:{wg.http_port}"
        assert _log_mentions(wg, "Discord integration not started")
        with admin_client(url) as api:
            # The admin API and approvals work as before
            user = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
            assert api.get_user(user.id).username == user.username
            assert api.get_ticket_requests() is not None

    def test_a_token_in_the_config_file_is_refused(self, processes: ProcessManager):
        # With an approvals channel, so that the token is what is checked
        wg = _start(
            processes,
            {
                "enabled": True,
                "bot_token": "not-a-reference",
                "channels": {"approvals": "100000000000000001"},
            },
        )
        assert _log_mentions(wg, "must be a secret:// reference")
        assert "not-a-reference" not in wg.log_path.read_text(errors="replace")

    def test_enabled_without_an_approvals_channel_is_refused(
        self, processes: ProcessManager
    ):
        wg = _start(processes, {"enabled": True})
        assert _log_mentions(wg, "discord.channels.approvals is required")

    def test_discord_accounts_are_linked_by_administrators(self, processes: ProcessManager):
        wg = _start(processes, {"enabled": False})
        url = f"https://localhost:{wg.http_port}"
        api_url = f"{url}/@warpgate/admin/api"
        with admin_client(url) as api:
            user = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))

        def call(method, path, **kwargs):
            return requests.request(
                method, f"{api_url}{path}", headers=HEADERS, verify=False, **kwargs
            )

        resp = call("POST", "/discord/user-links",
                    json={"discord_user_id": "123456789012345678", "user_id": user.id})
        assert resp.status_code == 201, resp.text
        link = resp.json()
        assert link["username"] == user.username
        # One Warpgate user per Discord account
        resp = call("POST", "/discord/user-links",
                    json={"discord_user_id": "123456789012345678", "user_id": user.id})
        assert resp.status_code == 409
        # Not a Discord id
        resp = call("POST", "/discord/user-links",
                    json={"discord_user_id": "alice#1234", "user_id": user.id})
        assert resp.status_code == 400
        # Agents act only through their own API
        resp = call("POST", "/agents", json={"username": f"agent-{uuid4().hex[:8]}"})
        assert resp.status_code == 201, resp.text
        resp = call("POST", "/discord/user-links",
                    json={"discord_user_id": "223456789012345678", "user_id": resp.json()["id"]})
        assert resp.status_code == 400

        assert [l["id"] for l in call("GET", "/discord/user-links").json()] == [link["id"]]
        assert call("DELETE", f"/discord/user-links/{link['id']}").status_code == 204
        assert call("GET", "/discord/user-links").json() == []
        assert call("GET", "/discord/comments",
                    params={"kind": "ticket_request", "ref_id": str(uuid4())}).json() == []
