"""Agent accounts end to end: the admin API, the agent API allow-list and the
`warpgate-agent` CLI running a command over SSH with a human-approved ticket."""

import json
import os
import shutil
import subprocess
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

import pytest
import requests

from .api_client import admin_client, sdk
from .conftest import ProcessManager, cargo_root
from .test_ssh_channel_policy import exec_only
from .util import wait_port

ADMIN_HEADERS = {"X-Warpgate-Token": "token-value"}


def _agent_binary() -> Path:
    binary = cargo_root / "target" / "debug" / "warpgate-agent"
    if not binary.exists():
        subprocess.run(
            ["cargo", "build", "--locked", "-p", "warpgate-agent"],
            cwd=cargo_root,
            check=True,
        )
    return binary


class _Gateway:
    def __init__(
        self, processes: ProcessManager, tmp: Path, ssh_port: int, channel_policy=None
    ):
        self.wg = processes.start_wg()
        wait_port(self.wg.http_port, for_process=self.wg.process, recv=False)
        wait_port(self.wg.ssh_port, for_process=self.wg.process)
        self.url = f"https://localhost:{self.wg.http_port}"
        self.admin_api = f"{self.url}/@warpgate/admin/api"
        self.tmp = tmp

        with admin_client(self.url) as api:
            api.update_parameters(
                sdk.ParameterUpdate(
                    ticket_self_service_enabled=True,
                    ticket_auto_approve_existing_access=True,
                    ticket_max_uses=1,
                    login_protection_enabled=False,
                )
            )
            role = api.create_role(sdk.RoleDataRequest(name=f"role-{uuid4()}"))
            self.target = api.create_target(
                sdk.TargetDataRequest(
                    name=f"ssh-{uuid4()}",
                    require_approval=False,
                    ticket_requests_disabled=False,
                    ticket_require_approval=True,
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
                            channel_policy=channel_policy,
                        )
                    ),
                )
            )
            api.add_target_role(self.target.id, role.id)
            self.role_id = role.id

    def admin(self, method, path, **kwargs):
        return requests.request(
            method,
            f"{self.admin_api}{path}",
            headers=ADMIN_HEADERS,
            verify=False,
            **kwargs,
        )

    def create_agent(self):
        name = f"agent-e2e-{uuid4().hex[:8]}"
        resp = self.admin("POST", "/agents", json={"username": name})
        assert resp.status_code == 201, resp.text
        agent = resp.json()
        with admin_client(self.url) as api:
            api.add_user_role(agent["id"], self.role_id)
        expiry = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        resp = self.admin(
            "POST",
            f"/agents/{agent['id']}/credentials",
            json={"label": "e2e", "expiry": expiry},
        )
        assert resp.status_code == 201, resp.text
        return agent, resp.json()["secret"]

    def pending_request(self, agent_id, timeout):
        deadline = time.time() + timeout
        while time.time() < deadline:
            resp = self.admin("GET", "/ticket-requests", params={"status": "Pending"})
            assert resp.status_code == 200, resp.text
            for request in resp.json():
                if request["user_id"] == agent_id:
                    return request["id"]
            time.sleep(0.5)
        raise AssertionError("no pending request from the agent")

    def cli_env(self, token: str):
        token_file = self.tmp / f"token-{uuid4().hex}"
        token_file.write_text(token)
        token_file.chmod(0o600)
        ca_file = self.tmp / "ca.pem"
        if not ca_file.exists():
            # The self-signed certificate this gateway generated at setup
            shutil.copy(self.wg.config_path.parent / "tls.certificate.pem", ca_file)
            ca_file.chmod(0o644)
        host_key = (cargo_root / "tests" / "ssh-keys" / "wg" / "host-ed25519.pub").read_text()
        env = {k: v for k, v in os.environ.items() if not k.startswith("WARPGATE_AGENT_")}
        env.update(
            {
                "WARPGATE_AGENT_URL": self.url,
                "WARPGATE_AGENT_TOKEN_FILE": str(token_file),
                "WARPGATE_AGENT_CA_FILE": str(ca_file),
                "WARPGATE_AGENT_SSH_HOST": "localhost",
                "WARPGATE_AGENT_SSH_PORT": str(self.wg.ssh_port),
                "WARPGATE_AGENT_SSH_HOST_KEY": host_key.strip(),
                # Keep the test independent of a config file on the machine
                "XDG_CONFIG_HOME": str(self.tmp),
            }
        )
        return env


def _cli(env, *args, timeout=60):
    return subprocess.run(
        [str(_agent_binary()), *args],
        env=env,
        capture_output=True,
        timeout=timeout,
    )


def _json(output: bytes):
    lines = [line for line in output.decode().splitlines() if line.startswith("{")]
    assert lines, output
    return json.loads(lines[-1])


class TestAgentCli:
    @pytest.mark.skip(
        reason="the CLI moves to the role-request API in PR #61, which rewrites this file"
    )
    def test_agent_runs_one_command_after_human_approval(
        self, processes: ProcessManager, wg_c_ed25519_pubkey: Path, timeout, tmp_path
    ):
        ssh_port = processes.start_ssh_server(
            trusted_keys=[wg_c_ed25519_pubkey.read_text()]
        )
        wait_port(ssh_port)
        gw = _Gateway(processes, tmp_path, ssh_port)
        agent, token = gw.create_agent()
        env = gw.cli_env(token)

        who = _cli(env, "--json", "whoami")
        assert who.returncode == 0, who.stderr
        data = _json(who.stdout)["data"]
        assert data["agent"]["username"] == agent["username"]
        assert data["gateway_ssh_host_key_fingerprints"][0].startswith("SHA256:")

        targets = _cli(env, "--json", "targets")
        assert targets.returncode == 0, targets.stderr
        listed = _json(targets.stdout)["data"]
        assert [t["name"] for t in listed] == [gw.target.name]
        assert listed[0]["requires_approval"] is True

        run = subprocess.Popen(
            [
                str(_agent_binary()),
                "--json",
                "ssh",
                gw.target.name,
                "--duration",
                "5m",
                "--reason",
                "e2e: read the shell path",
                "--timeout",
                "2m",
                "--",
                "ls",
                "/bin/sh",
            ],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        request_id = gw.pending_request(agent["id"], timeout)
        resp = gw.admin("POST", f"/ticket-requests/{request_id}/approve")
        assert resp.status_code == 200, resp.text
        stdout, stderr = run.communicate(timeout=timeout)
        assert run.returncode == 0, stderr
        assert stdout == b"/bin/sh\n"
        summary = _json(stderr)
        assert summary["ok"] is True
        assert summary["data"]["remote_exit_status"] == 0
        assert summary["data"]["request"]["id"] == request_id

        # The ticket was spent: the same request cannot be used again
        again = _cli(env, "--json", "ssh", gw.target.name, "--request", request_id, "--", "true")
        assert again.returncode == 7, again.stderr
        assert _json(again.stderr)["error"]["kind"] == "expired"

    @pytest.mark.skip(
        reason="the CLI moves to the role-request API in PR #61, which rewrites this file"
    )
    def test_remote_exit_status_and_denial(
        self, processes: ProcessManager, wg_c_ed25519_pubkey: Path, timeout, tmp_path
    ):
        ssh_port = processes.start_ssh_server(
            trusted_keys=[wg_c_ed25519_pubkey.read_text()]
        )
        wait_port(ssh_port)
        gw = _Gateway(processes, tmp_path, ssh_port)
        agent, token = gw.create_agent()
        env = gw.cli_env(token)

        # Approved first, then used: the remote status comes back unchanged
        filed = _cli(env, "--json", "request", gw.target.name, "--duration", "5m", "--reason", "e2e")
        assert filed.returncode == 0, filed.stderr
        request = _json(filed.stdout)["data"]
        assert request["status"] == "pending"
        assert gw.admin("POST", f"/ticket-requests/{request['id']}/approve").status_code == 200
        failed = _cli(env, "ssh", gw.target.name, "--request", request["id"], "--", "sh", "-c", "'exit 3'")
        assert failed.returncode == 3, failed.stderr

        # A denial is final and has its own exit code
        filed = _cli(env, "--json", "request", gw.target.name, "--duration", "5m", "--reason", "e2e")
        request = _json(filed.stdout)["data"]
        resp = gw.admin("POST", f"/ticket-requests/{request['id']}/deny", json={"reason": "not now"})
        assert resp.status_code == 200, resp.text
        waited = _cli(env, "--json", "wait", request["id"], "--timeout", "10s")
        assert waited.returncode == 6, waited.stderr
        error = _json(waited.stdout)["error"]
        assert error["kind"] == "denied"
        assert "not now" in error["message"]
        # Where a human denied it
        assert error["reason"] == "denied_by_admin"
        assert "admin interface" in error["message"]
        status = _cli(env, "--json", "status", request["id"])
        assert status.returncode == 0, status.stderr
        assert _json(status.stdout)["data"]["denied_via"] == "admin"

        # Still pending at the deadline
        filed = _cli(env, "--json", "request", gw.target.name, "--duration", "5m", "--reason", "e2e")
        request = _json(filed.stdout)["data"]
        waited = _cli(env, "--json", "wait", request["id"], "--timeout", "3s")
        assert waited.returncode == 8
        assert "a human must approve" in _json(waited.stdout)["error"]["hint"]

    @pytest.mark.skip(
        reason="the CLI moves to the role-request API in PR #61, which rewrites this file"
    )
    def test_a_command_the_gateway_refuses_has_its_own_reason(
        self, processes: ProcessManager, wg_c_ed25519_pubkey: Path, timeout, tmp_path
    ):
        ssh_port = processes.start_ssh_server(
            trusted_keys=[wg_c_ed25519_pubkey.read_text()]
        )
        wait_port(ssh_port)
        # This target allows a shell but not exec
        shell_only = {**exec_only(), "exec": False, "shell": True}
        gw = _Gateway(processes, tmp_path, ssh_port, channel_policy=shell_only)
        agent, token = gw.create_agent()
        env = gw.cli_env(token)

        filed = _cli(env, "--json", "request", gw.target.name, "--duration", "5m", "--reason", "e2e")
        assert filed.returncode == 0, filed.stderr
        request = _json(filed.stdout)["data"]
        assert gw.admin("POST", f"/ticket-requests/{request['id']}/approve").status_code == 200
        refused = _cli(
            env, "--json", "ssh", gw.target.name, "--request", request["id"], "--", "echo", "ran"
        )
        # not_allowed, not an ssh connection failure
        assert refused.returncode == 5, refused.stderr
        assert b"ran" not in refused.stdout
        error = _json(refused.stderr)["error"]
        assert error["kind"] == "not_allowed"
        assert error["reason"] == "channel_not_allowed"
        assert error["hint"]
        assert error["request_id"] == request["id"]
        # ssh's own output still reaches the agent, the gateway's line with it
        assert b"warpgate: refused: channel_not_allowed: " in refused.stderr

    def test_agent_credential_is_confined_to_the_agent_api(
        self, processes: ProcessManager, wg_c_ed25519_pubkey: Path, tmp_path
    ):
        gw = _Gateway(processes, tmp_path, 1)
        agent, token = gw.create_agent()
        headers = {"X-Warpgate-Token": token}

        def call(method, path, **kwargs):
            return requests.request(
                method, f"{gw.url}{path}", headers=headers, verify=False,
                allow_redirects=False, **kwargs
            )

        assert call("GET", "/@warpgate/api/agent/whoami").status_code == 200
        for method, path in [
            ("GET", "/@warpgate/admin/api/users"),
            ("POST", "/@warpgate/admin/api/agents"),
            ("GET", "/@warpgate/api/ticket-requests"),
            ("GET", "/@warpgate/api/info"),
            ("GET", "/@warpgate/api/profile/api-tokens"),
            ("GET", "/some/proxied/path"),
        ]:
            assert call(method, path).status_code == 403, f"{method} {path}"

        bad = {"X-Warpgate-Token": token[:-2] + "00"}
        resp = requests.get(
            f"{gw.url}/@warpgate/api/agent/whoami", headers=bad, verify=False
        )
        assert resp.status_code == 401

        # An agent cannot be given an admin role, a password or a user API token
        with admin_client(gw.url) as api:
            admin_role = api.get_admin_roles()[0]
        resp = gw.admin("POST", f"/users/{agent['id']}/admin-roles/{admin_role.id}")
        assert resp.status_code == 400, resp.text
        resp = gw.admin(
            "POST",
            f"/users/{agent['id']}/credentials/passwords",
            json={"password": "123"},
        )
        assert resp.status_code == 400, resp.text

        # Use is recorded
        assert gw.admin("GET", f"/agents/{agent['id']}/credentials").json()[0]["last_used_at"]

        # Revocation takes effect at once
        credential_id = gw.admin("GET", f"/agents/{agent['id']}/credentials").json()[0]["id"]
        resp = gw.admin("DELETE", f"/agents/{agent['id']}/credentials/{credential_id}")
        assert resp.status_code == 204
        assert call("GET", "/@warpgate/api/agent/whoami").status_code == 401
        cli = _cli(gw.cli_env(token), "--json", "whoami")
        assert cli.returncode == 4
        assert _json(cli.stdout)["error"]["kind"] == "auth"
