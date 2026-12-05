"""The Slack integration's gateway-side behaviour. Nothing here connects to
Slack: no token is ever given, so the integration must stay off while the
gateway keeps working. The app itself is tested against a fake Slack (Web
API, Socket Mode and a CONNECT proxy) in warpgate-slack."""

import time
from uuid import uuid4

import requests

from .api_client import admin_client, sdk
from .conftest import ProcessManager
from .util import wait_port

HEADERS = {"X-Warpgate-Token": "token-value"}


def _start(processes: ProcessManager, slack: dict):
    wg = processes.start_wg(
        config_patch={"slack": slack},
        # Never a real token in tests
        env={"WARPGATE_SLACK_BOT_TOKEN": "", "WARPGATE_SLACK_APP_TOKEN": ""},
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


ENABLED = {
    "enabled": True,
    "team_id": "T0123ABCD",
    "channels": {"approvals": "C0123ABCD"},
    "chat_approval": {"targets": ["anything"], "max_duration": "1h"},
}


class TestSlack:
    def test_missing_tokens_leave_the_gateway_working(self, processes: ProcessManager):
        wg = _start(processes, ENABLED)
        url = f"https://localhost:{wg.http_port}"
        assert _log_mentions(wg, "Slack integration not started")
        with admin_client(url) as api:
            user = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
            assert api.get_user(user.id).username == user.username
            assert api.get_ticket_requests() is not None

    def test_a_token_in_the_config_file_is_refused(self, processes: ProcessManager):
        wg = _start(processes, {**ENABLED, "bot_token": "xoxb-not-a-reference"})
        assert _log_mentions(wg, "must be a secret:// reference")
        assert "xoxb-not-a-reference" not in wg.log_path.read_text(errors="replace")

    def test_a_proxy_that_is_not_http_is_refused(self, processes: ProcessManager):
        wg = _start(processes, {**ENABLED, "proxy": "socks5://127.0.0.1:1080"})
        assert _log_mentions(wg, "slack.proxy must be http://host:port")

    def test_slack_accounts_are_linked_by_administrators(self, processes: ProcessManager):
        wg = _start(processes, {"enabled": False})
        url = f"https://localhost:{wg.http_port}"
        api_url = f"{url}/@warpgate/admin/api"
        with admin_client(url) as api:
            user = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))

        def call(method, path, **kwargs):
            return requests.request(
                method, f"{api_url}{path}", headers=HEADERS, verify=False, **kwargs
            )

        new = {"slack_team_id": "T0123ABCD", "slack_user_id": "U0123ABCD", "user_id": user.id}
        resp = call("POST", "/slack/user-links", json=new)
        assert resp.status_code == 201, resp.text
        link = resp.json()
        assert link["username"] == user.username
        # One Warpgate user per Slack account
        resp = call("POST", "/slack/user-links", json=new)
        assert resp.status_code == 409
        # The same member ID in another workspace is another account
        resp = call("POST", "/slack/user-links", json={**new, "slack_team_id": "T0OTHER"})
        assert resp.status_code == 201, resp.text
        other = resp.json()
        # Not Slack IDs
        for bad in [
            {**new, "slack_user_id": "@alice"},
            {**new, "slack_user_id": "C0123ABCD"},
            {**new, "slack_team_id": "my-workspace"},
        ]:
            assert call("POST", "/slack/user-links", json=bad).status_code == 400
        # Agents act only through their own API
        resp = call("POST", "/agents", json={"username": f"agent-{uuid4().hex[:8]}"})
        assert resp.status_code == 201, resp.text
        resp = call("POST", "/slack/user-links", json={**new, "slack_user_id": "U0AGENT", "user_id": resp.json()["id"]})
        assert resp.status_code == 400

        assert [l["id"] for l in call("GET", "/slack/user-links").json()] == [link["id"], other["id"]]
        assert call("DELETE", f"/slack/user-links/{link['id']}").status_code == 204
        assert call("DELETE", f"/slack/user-links/{link['id']}").status_code == 404
        assert [l["id"] for l in call("GET", "/slack/user-links").json()] == [other["id"]]
