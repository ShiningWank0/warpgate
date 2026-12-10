"""Chat integration settings edited in the admin interface: which value is in
force (saved here, else the file), write-only tokens, the permission for
the decision settings, audit entries, refused values, and a change applied
without a restart. Nothing here reaches Discord or Slack: the Slack
integration is pointed at a closed local proxy port, and Discord stays off.
The bots themselves are tested against fakes in their crates."""

import time
from uuid import uuid4

import requests

from .conftest import ProcessManager
from .util import wait_port

HEADERS = {"X-Warpgate-Token": "token-value"}
SECRET = "xoxb-never-shown-0123456789"


def _start(processes: ProcessManager, discord: dict, slack: dict):
    wg = processes.start_wg(
        config_patch={"discord": discord, "slack": slack},
        # Never a real token in tests
        env={
            "WARPGATE_DISCORD_BOT_TOKEN": "",
            "WARPGATE_SLACK_BOT_TOKEN": "",
            "WARPGATE_SLACK_APP_TOKEN": "",
        },
    )
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    return wg


def _caller(wg, headers=HEADERS):
    api_url = f"https://localhost:{wg.http_port}/@warpgate/admin/api"

    def call(method, path, **kwargs):
        return requests.request(
            method, f"{api_url}{path}", headers=headers, verify=False, **kwargs
        )

    return call


def _setting(view, key):
    return next(s for s in view["settings"] if s["key"] == key)


def _token(view, key):
    return next(t for t in view["tokens"] if t["key"] == key)


def _log(wg):
    return wg.log_path.read_text(errors="replace") if wg.log_path.exists() else ""


def _eventually(check, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if check():
            return True
        time.sleep(0.3)
    return False


DISCORD_FILE = {
    "enabled": False,
    "channels": {"approvals": "100000000000000001"},
    # Still parses, but is ignored and not an editable setting
    "chat_approval": {"targets": ["from-file"], "max_duration": "1h"},
}
SLACK_FILE = {
    "enabled": False,
    "team_id": "T0FILE",
    "channels": {"approvals": "C0FILE"},
}


class TestChatSettings:
    def test_saved_values_win_and_reset_returns_to_the_file(
        self, processes: ProcessManager
    ):
        wg = _start(processes, DISCORD_FILE, SLACK_FILE)
        call = _caller(wg)

        view = call("GET", "/discord/settings").json()
        approvals = _setting(view, "channels.approvals")
        assert approvals == {
            "key": "channels.approvals",
            "value": "100000000000000001",
            "source": "file",
        }
        assert view["state"] == "off"

        resp = call(
            "PUT",
            "/discord/settings",
            json={"values": {"channels.approvals": "100000000000000002"}},
        )
        assert resp.status_code == 200, resp.text
        view = resp.json()
        assert _setting(view, "channels.approvals")["value"] == "100000000000000002"
        assert _setting(view, "channels.approvals")["source"] == "web"
        # Untouched settings still come from the file
        assert _setting(view, "channels.alerts")["source"] == "file"
        # Approval limits are not settings any more
        assert all(
            not s["key"].startswith("chat_approval.") for s in view["settings"]
        )

        resp = call(
            "PUT", "/discord/settings", json={"reset": ["channels.approvals"]}
        )
        assert resp.status_code == 200, resp.text
        assert _setting(resp.json(), "channels.approvals") == approvals

        # Who changed which keys is audited, without values
        assert _eventually(lambda: "ChatSettingsChanged1" in _log(wg))
        assert "channels.approvals" in _log(wg)

    def test_kinds_are_switched_per_key(self, processes: ProcessManager):
        wg = _start(processes, DISCORD_FILE, SLACK_FILE)
        call = _caller(wg)

        view = call("GET", "/slack/settings").json()
        # Unset: on exactly when the channel is set
        assert _setting(view, "posts.alerts") == {
            "key": "posts.alerts",
            "value": None,
            "source": "file",
        }
        resp = call(
            "PUT",
            "/slack/settings",
            json={
                "values": {
                    "channels.alerts": "C0ALERTS",
                    "posts.vulnerabilities": False,
                    "alert_events": ["AgentRequestRefused1"],
                }
            },
        )
        assert resp.status_code == 200, resp.text
        view = resp.json()
        assert _setting(view, "channels.alerts")["value"] == "C0ALERTS"
        assert _setting(view, "posts.vulnerabilities")["value"] is False
        assert _setting(view, "posts.vulnerabilities")["source"] == "web"
        assert _eventually(lambda: "posts.vulnerabilities" in _log(wg))

        resp = call(
            "PUT", "/discord/settings", json={"values": {"posts.alerts": False}}
        )
        assert resp.status_code == 200, resp.text
        assert _setting(resp.json(), "posts.alerts")["value"] is False

        # Login approvals: a switch and a channel of their own, as in Slack
        for path, channel in [
            ("/discord/settings", "100000000000000009"),
            ("/slack/settings", "C0LOGINS"),
        ]:
            view = call("GET", path).json()
            assert _setting(view, "posts.login_approvals")["value"] is None
            resp = call(
                "PUT",
                path,
                json={
                    "values": {
                        "channels.login_approvals": channel,
                        "posts.login_approvals": True,
                    }
                },
            )
            assert resp.status_code == 200, resp.text
            view = resp.json()
            assert _setting(view, "channels.login_approvals")["value"] == channel
            assert _setting(view, "posts.login_approvals")["value"] is True
            assert _setting(view, "posts.login_approvals")["source"] == "web"

    def test_tokens_are_write_only(self, processes: ProcessManager):
        wg = _start(processes, DISCORD_FILE, SLACK_FILE)
        call = _caller(wg)

        view = call("GET", "/slack/settings").json()
        assert _token(view, "bot_token") == {
            "key": "bot_token",
            "set": False,
            "source": "none",
        }

        resp = call("PUT", "/slack/settings", json={"tokens": {"bot_token": SECRET}})
        assert resp.status_code == 200, resp.text
        assert SECRET not in resp.text
        assert _token(resp.json(), "bot_token") == {
            "key": "bot_token",
            "set": True,
            "source": "web",
        }
        resp = call("GET", "/slack/settings")
        assert SECRET not in resp.text
        assert _token(resp.json(), "bot_token")["source"] == "web"
        # Nor in the log, the audit entry included
        assert _eventually(lambda: "ChatSettingsChanged1" in _log(wg))
        assert SECRET not in _log(wg)

        # A token of the wrong kind is refused
        resp = call(
            "PUT", "/slack/settings", json={"tokens": {"app_token": "xoxb-wrong-kind"}}
        )
        assert resp.status_code == 400, resp.text

        resp = call("PUT", "/slack/settings", json={"reset_tokens": ["bot_token"]})
        assert resp.status_code == 200, resp.text
        assert _token(resp.json(), "bot_token")["source"] == "none"

    def test_invalid_values_are_refused(self, processes: ProcessManager):
        wg = _start(processes, DISCORD_FILE, SLACK_FILE)
        call = _caller(wg)
        for path, body in [
            ("/discord/settings", {"values": {"enabled": True, "channels.approvals": "general"}}),
            ("/discord/settings", {"values": {"language": "fr"}}),
            ("/discord/settings", {"values": {"bot_token": "abc"}}),
            # Chat approval limits are gone; the key is unknown
            ("/discord/settings", {"values": {"chat_approval.max_duration": "30d"}}),
            ("/slack/settings", {"values": {"chat_approval.targets": ["prod-db"]}}),
            ("/slack/settings", {"reset": ["chat_approval.targets"]}),
            ("/slack/settings", {"values": {"enabled": True, "team_id": "acme"}}),
            ("/slack/settings", {"values": {"enabled": True, "proxy": "socks5://127.0.0.1:1080"}}),
            ("/discord/settings", {"values": {"proxy": "socks5://127.0.0.1:1080"}}),
            ("/slack/settings", {"tokens": {"bot_token": "xoxb- spaces"}}),
            ("/slack/settings", {"reset": ["database_url"]}),
            # A kind switched on needs its channel
            ("/slack/settings", {"values": {"enabled": True, "posts.alerts": True}}),
            (
                "/discord/settings",
                {"values": {"enabled": True, "posts.work_logs": True}},
            ),
            ("/slack/settings", {"values": {"channels.alerts": "#alerts"}}),
            # Login approvals switched on need their channel; ids are checked
            (
                "/discord/settings",
                {"values": {"enabled": True, "posts.login_approvals": True}},
            ),
            ("/discord/settings", {"values": {"channels.login_approvals": "#logins"}}),
            # Enabled without an approvals channel
            (
                "/discord/settings",
                {"values": {"enabled": True, "channels.approvals": None}},
            ),
            # Saved and reset in one go
            (
                "/discord/settings",
                {"values": {"language": "ja"}, "reset": ["language"]},
            ),
            (
                "/slack/settings",
                {
                    "tokens": {"bot_token": "xoxb-1-both"},
                    "reset_tokens": ["bot_token"],
                },
            ),
        ]:
            resp = call("PUT", path, json=body)
            assert resp.status_code == 400, f"{path} {body}: {resp.status_code} {resp.text}"
        # Nothing was saved
        for path in ["/discord/settings", "/slack/settings"]:
            view = call("GET", path).json()
            assert all(s["source"] == "file" for s in view["settings"]), view
            assert all(t["source"] != "web" for t in view["tokens"]), view

    def test_switched_on_without_a_restart(self, processes: ProcessManager):
        wg = _start(processes, DISCORD_FILE, SLACK_FILE)
        call = _caller(wg)
        assert call("GET", "/slack/settings").json()["state"] == "off"
        # Through a proxy port where nothing listens: no connection leaves
        resp = call(
            "PUT",
            "/slack/settings",
            json={
                "values": {"enabled": True, "proxy": "http://127.0.0.1:9"},
                "tokens": {
                    "bot_token": "xoxb-test-only",
                    "app_token": "xapp-test-only",
                },
            },
        )
        assert resp.status_code == 200, resp.text

        def running_with_a_problem():
            view = call("GET", "/slack/settings").json()
            return view["state"] == "running" and "Socket Mode" in (view["reason"] or "")

        assert _eventually(running_with_a_problem, timeout=30)

        # A missing token stops it, with the reason shown
        resp = call("PUT", "/slack/settings", json={"reset_tokens": ["app_token"]})
        assert resp.status_code == 200, resp.text

        def failed():
            view = call("GET", "/slack/settings").json()
            return view["state"] == "failed" and "app-level token" in (view["reason"] or "")

        assert _eventually(failed)

        resp = call("PUT", "/slack/settings", json={"values": {"enabled": False}})
        assert resp.status_code == 200, resp.text
        assert _eventually(lambda: call("GET", "/slack/settings").json()["state"] == "off")
