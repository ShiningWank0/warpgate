"""Agent reports end to end: filing with `warpgate-agent report`, the agent
seeing only its own reports, and the admin list and detail."""

import subprocess

import requests

from .conftest import ProcessManager
from .test_agent_cli import _Gateway, _agent_binary, _cli, _json

HOSTILE_BODY = (
    "disk /var 91%\n"
    "<script>alert(1)</script> [click](https://example.invalid) @everyone\n"
)


class TestAgentReports:
    def test_reports_are_filed_kept_and_scoped(
        self, processes: ProcessManager, tmp_path
    ):
        # No SSH target is reached in this test
        gw = _Gateway(processes, tmp_path, 1)
        agent, token = gw.create_agent()
        other, other_token = gw.create_agent()
        env = gw.cli_env(token)

        body_file = tmp_path / "body.txt"
        body_file.write_text(HOSTILE_BODY)
        filed = _cli(
            env, "--json", "report",
            "--kind", "periodic-check",
            "--severity", "high",
            "--title", "disk usage on /var",
            "--target", gw.target.name,
            "--body-file", str(body_file),
        )
        assert filed.returncode == 0, filed.stderr
        report = _json(filed.stdout)["data"]
        assert report["kind"] == "periodic_check"
        assert report["severity"] == "high"
        assert report["target"] == gw.target.name
        # The body is never echoed back
        assert b"alert(1)" not in filed.stdout + filed.stderr

        # From stdin
        piped = subprocess.run(
            [str(_agent_binary()), "--json", "report", "--kind", "work-log",
             "--severity", "info", "--title", "rotated logs", "--body-file", "-"],
            env=env, input=b"done\n", capture_output=True, timeout=60,
        )
        assert piped.returncode == 0, piped.stderr

        listed = _cli(env, "--json", "reports")
        assert listed.returncode == 0, listed.stderr
        assert {r["title"] for r in _json(listed.stdout)["data"]} == {
            "disk usage on /var",
            "rotated logs",
        }

        # Another agent sees neither the list entries nor the report itself
        def agent_get(tok, path):
            return requests.get(
                f"{gw.url}/@warpgate/api/agent{path}",
                headers={"X-Warpgate-Token": tok},
                verify=False,
            )

        assert agent_get(token, f"/reports/{report['id']}").json()["body"] == HOSTILE_BODY
        assert agent_get(other_token, f"/reports/{report['id']}").status_code == 404
        assert agent_get(other_token, "/reports").json() == []

        # Refused before anything is sent: too large, and the body never comes from argv
        body_file.write_text("x" * (32 * 1024 + 1))
        big = _cli(env, "--json", "report", "--kind", "work-log", "--severity",
                   "info", "--title", "t", "--body-file", str(body_file))
        assert big.returncode == 11, big.stderr
        # Within 32 KiB but long once JSON-encoded (ANSI escapes): refused by
        # the CLI before sending
        ansi = "\x1b[0m" * (32 * 1024 // 4)
        body_file.write_text(ansi)
        colourful = _cli(env, "--json", "report", "--kind", "work-log", "--severity",
                         "info", "--title", "t", "--body-file", str(body_file))
        assert colourful.returncode == 11, colourful.stderr
        # Over 48 KiB as JSON but under the 64 KiB request limit: a clear 400
        resp = requests.post(
            f"{gw.url}/@warpgate/api/agent/reports",
            headers={"X-Warpgate-Token": token},
            json={"kind": "work_log", "severity": "info", "title": "t", "body": "\x1b" * 8500},
            verify=False,
        )
        assert resp.status_code == 400, resp.status_code
        assert "JSON" in resp.text
        # Refused by the gateway
        body_file.write_text("ok")
        bad_title = _cli(env, "--json", "report", "--kind", "work-log", "--severity",
                         "info", "--title", "two\nlines", "--body-file", str(body_file))
        assert bad_title.returncode == 11, bad_title.stderr
        ungranted = _cli(env, "--json", "report", "--kind", "work-log", "--severity",
                         "info", "--title", "t", "--target", "no-such-target",
                         "--body-file", str(body_file))
        assert ungranted.returncode == 5, ungranted.stderr

        # Administrators see every agent's reports, filtered
        resp = gw.admin("GET", "/agent-reports", params={"agent_id": agent["id"]})
        assert resp.status_code == 200, resp.text
        page = resp.json()
        assert page["total"] == 2
        assert all("body" not in item for item in page["items"])
        resp = gw.admin(
            "GET", "/agent-reports",
            params={"agent_id": agent["id"], "kind": "periodic_check", "severity": "high"},
        )
        assert [i["id"] for i in resp.json()["items"]] == [report["id"]]
        resp = gw.admin("GET", "/agent-reports", params={"agent_id": other["id"]})
        assert resp.json()["total"] == 0
        resp = gw.admin("GET", "/agent-reports", params={"since": "2999-01-01T00:00:00Z"})
        assert resp.json()["total"] == 0

        detail = gw.admin("GET", f"/agent-reports/{report['id']}").json()
        # Stored and returned verbatim, as data
        assert detail["body"] == HOSTILE_BODY
        assert detail["agent_username"] == agent["username"]
        assert detail["target_name"] == gw.target.name

        # The report outlives the agent
        assert gw.admin("DELETE", f"/agents/{agent['id']}").status_code in (200, 204)
        detail = gw.admin("GET", f"/agent-reports/{report['id']}").json()
        assert detail["agent_id"] is None
        assert detail["agent_username"] == agent["username"]
