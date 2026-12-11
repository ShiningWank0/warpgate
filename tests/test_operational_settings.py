"""Configuration-file settings an administrator can also change in the admin
interface (`/operational-settings`): the file value applies until a value is
saved, a saved value wins, removing it brings the file back, refused values
save nothing, the change is audited, and readers use the saved value on
their next use without a restart. The permission check is in test_api.py
(`ADMIN_API_TEST_CASES`)."""

import time
from datetime import datetime, timedelta, timezone

import requests

from .conftest import ProcessManager
from .util import wait_port

HEADERS = {"X-Warpgate-Token": "token-value"}

FILE = {
    "log": {"retention": "10d"},
    "agents": {"reports": {"max_per_agent": 50}},
    "ssh": {
        "session_open_timeout": "3m",
        "session_max_age": "30m",
        "ticket_max_ttl": "5m",
    },
}


def _start(processes: ProcessManager):
    wg = processes.start_wg(config_patch=FILE)
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    return wg


def _caller(wg):
    url = f"https://localhost:{wg.http_port}/@warpgate"

    def call(method, path, **kwargs):
        return requests.request(
            method, f"{url}{path}", headers=HEADERS, verify=False, **kwargs
        )

    return call


def _setting(view, key):
    return next(s for s in view["settings"] if s["key"] == key)


class TestOperationalSettings:
    def test_saved_value_wins_and_reset_returns_to_the_file(
        self, processes: ProcessManager
    ):
        wg = _start(processes)
        call = _caller(wg)

        view = call("GET", "/admin/api/operational-settings").json()
        assert len(view["settings"]) == 8
        assert _setting(view, "log.retention") == {
            "key": "log.retention",
            "value": "10d",
            "file_value": "10d",
            "source": "file",
        }
        assert _setting(view, "ssh.shell_command_detection")["value"] is False

        resp = call(
            "PUT",
            "/admin/api/operational-settings",
            json={"values": {"log.retention": "3d", "log.audit_retention": "30d"}},
        )
        assert resp.status_code == 200, resp.text
        row = _setting(resp.json(), "log.retention")
        assert (row["value"], row["file_value"], row["source"]) == ("3d", "10d", "web")
        assert _setting(resp.json(), "log.audit_retention")["source"] == "web"
        assert _setting(resp.json(), "agents.reports.retention")["source"] == "file"

        resp = call(
            "PUT", "/admin/api/operational-settings", json={"reset": ["log.retention"]}
        )
        assert resp.status_code == 200, resp.text
        row = _setting(resp.json(), "log.retention")
        assert (row["value"], row["source"]) == ("10d", "file")
        # Only the key named is reset
        assert _setting(resp.json(), "log.audit_retention")["source"] == "web"

        # Audited as a change to the parameters, key by key
        def audited():
            entries = call(
                "POST",
                "/admin/api/logs",
                json={"search": "setting_overrides", "limit": 50},
            ).json()
            return [
                e
                for e in entries
                if (e.get("values") or {}).get("_type") == "ResourceChanged1"
                and (e.get("values") or {}).get("kind") == "Parameters"
            ]

        deadline = time.time() + 15
        while not audited() and time.time() < deadline:
            time.sleep(0.5)
        fields = str([e["values"].get("fields") for e in audited()])
        assert "setting_overrides.log_retention" in fields, fields

    def test_refused_values_save_nothing(self, processes: ProcessManager):
        wg = _start(processes)
        call = _caller(wg)

        for body, reason, key, message in [
            (
                {"values": {"log.send_to": "x"}},
                "unknown_setting",
                "log.send_to",
                "unknown setting: log.send_to",
            ),
            (
                {"values": {"log.retention": "1h"}},
                "out_of_range",
                "log.retention",
                "log.retention must be between 1d and 3650d",
            ),
            (
                {"values": {"log.retention": "soon"}},
                "not_a_duration",
                "log.retention",
                "log.retention: not a duration (e.g. 30m, 12h, 7d)",
            ),
            (
                {"values": {"agents.reports.max_per_agent": 0}},
                "out_of_range",
                "agents.reports.max_per_agent",
                "agents.reports.max_per_agent must be between 1 and 1000000",
            ),
            (
                {"values": {"log.retention": None}},
                "cannot_be_unlimited",
                "log.retention",
                "log.retention cannot be unlimited",
            ),
            (
                {"values": {"log.retention": "3d"}, "reset": ["log.retention"]},
                "saved_and_reset",
                "log.retention",
                "log.retention is both saved and reset",
            ),
            # `ssh.ticket_max_ttl` is set in the file
            (
                {"values": {"ssh.session_max_age": None}},
                "unlimited_while_ticket_max_ttl",
                "ssh.session_max_age",
                "ssh.session_max_age cannot be unlimited while ssh.ticket_max_ttl"
                " is set in the configuration file",
            ),
            (
                {"values": {"ssh.session_open_timeout": None}},
                "unlimited_while_ticket_max_ttl",
                "ssh.session_open_timeout",
                "ssh.session_open_timeout cannot be unlimited while"
                " ssh.ticket_max_ttl is set in the configuration file",
            ),
        ]:
            resp = call("PUT", "/admin/api/operational-settings", json=body)
            assert resp.status_code == 422, (body, resp.text)
            refusal = resp.json()
            assert refusal["reason"] == reason, (body, refusal)
            assert refusal["key"] == key, (body, refusal)
            assert refusal["message"] == message, (body, refusal)
        resp = call(
            "PUT",
            "/admin/api/operational-settings",
            json={"values": {"log.retention": "1h"}},
        )
        assert (resp.json()["min"], resp.json()["max"]) == ("1d", "3650d")

        view = call("GET", "/admin/api/operational-settings").json()
        assert all(s["source"] == "file" for s in view["settings"]), view

        # A limited value is fine
        resp = call(
            "PUT",
            "/admin/api/operational-settings",
            json={"values": {"ssh.session_max_age": "1h"}},
        )
        assert resp.status_code == 200, resp.text

    def test_readers_use_the_saved_value_without_a_restart(
        self, processes: ProcessManager
    ):
        wg = _start(processes)
        call = _caller(wg)

        resp = call("POST", "/admin/api/agents", json={"username": "agent-settings-e2e"})
        assert resp.status_code == 201, resp.text
        agent = resp.json()

        # Credential lifetime: without a cap in the file, no expiry is needed
        def credential(expiry=None):
            body = {"label": "t"}
            if expiry:
                body["expiry"] = expiry.isoformat()
            return call(
                "POST", f"/admin/api/agents/{agent['id']}/credentials", json=body
            )

        resp = call(
            "PUT",
            "/admin/api/operational-settings",
            json={"values": {"agents.credential_max_lifetime": "1h"}},
        )
        assert resp.status_code == 200, resp.text
        refused = credential()
        assert refused.status_code == 400, refused.text
        now = datetime.now(timezone.utc)
        assert credential(now + timedelta(hours=2)).status_code == 400
        resp = credential(now + timedelta(minutes=30))
        assert resp.status_code == 201, resp.text
        token = resp.json()["secret"]

        # Reports per agent: the file allows 50, the saved value 1
        resp = call(
            "PUT",
            "/admin/api/operational-settings",
            json={"values": {"agents.reports.max_per_agent": 1}},
        )
        assert resp.status_code == 200, resp.text

        def report():
            return requests.post(
                f"https://localhost:{wg.http_port}/@warpgate/api/agent/reports",
                headers={"X-Warpgate-Token": token},
                json={"kind": "work_log", "severity": "info", "title": "t", "body": "b"},
                verify=False,
            )

        assert report().status_code == 201
        assert report().status_code == 409

        # Back to the file: room again
        resp = call(
            "PUT",
            "/admin/api/operational-settings",
            json={"reset": ["agents.reports.max_per_agent"]},
        )
        assert resp.status_code == 200, resp.text
        assert report().status_code == 201
