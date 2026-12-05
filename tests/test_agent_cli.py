"""Agent accounts end to end: the admin API, the agent API allow-list and the
`warpgate-agent` CLI logging in over SSH with the agent's own key and running
several commands over one shared connection."""

import json
import os
import shutil
import subprocess
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

import requests

from .api_client import admin_client, sdk
from .conftest import ProcessManager, cargo_root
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
    def __init__(self, processes: ProcessManager, tmp: Path, ssh_port: int):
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

    def add_agent_key(self, agent):
        """The operator's side: a key pair made with ssh-keygen on the agent's
        machine, and only the public half registered with Warpgate."""
        key_file = self.tmp / f"agent-key-{uuid4().hex[:8]}"
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "e2e", "-f", str(key_file)],
            check=True,
        )
        public_key = Path(f"{key_file}.pub").read_text().strip()
        resp = self.admin(
            "POST",
            f"/users/{agent['id']}/credentials/public-keys",
            json={"label": "e2e", "openssh_public_key": public_key},
        )
        assert resp.status_code == 201, resp.text
        return key_file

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
                # Short enough for SSH control sockets on any system
                "WARPGATE_AGENT_STATE_DIR": tempfile.mkdtemp(prefix="wga-", dir="/tmp"),
            }
        )
        return env

    def agent_sessions(self, agent):
        with admin_client(self.url) as api:
            return api.get_sessions(username=agent["username"]).items

    def exec_recordings(self, session_id):
        with admin_client(self.url) as api:
            return [
                r
                for r in api.get_session_recordings(session_id)
                if json.loads(r.metadata or "{}").get("type") == "ssh-exec"
            ]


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
    def test_commands_share_one_session_and_one_target_connection(
        self, processes: ProcessManager, wg_c_ed25519_pubkey: Path, timeout, tmp_path
    ):
        ssh_port = processes.start_ssh_server(
            trusted_keys=[wg_c_ed25519_pubkey.read_text()]
        )
        wait_port(ssh_port)
        gw = _Gateway(processes, tmp_path, ssh_port)
        agent, token = gw.create_agent()
        env = gw.cli_env(token)
        env["WARPGATE_AGENT_SSH_KEY_FILE"] = str(gw.add_agent_key(agent))

        who = _cli(env, "--json", "whoami")
        assert who.returncode == 0, who.stderr
        data = _json(who.stdout)["data"]
        assert data["agent"]["username"] == agent["username"]
        assert data["gateway_ssh_host_key_fingerprints"][0].startswith("SHA256:")

        targets = _cli(env, "--json", "targets")
        assert targets.returncode == 0, targets.stderr
        assert [t["name"] for t in _json(targets.stdout)["data"]] == [gw.target.name]

        # The first command opens the connection, the others reuse it.
        # sshd sets SSH_CONNECTION to "client-ip client-port server-ip
        # server-port" of the connection it serves (sshd(8)): the same
        # client port means Warpgate reached the target over one connection.
        seen = []
        for i, expected in enumerate(["opened", "reused", "reused"]):
            run = _cli(
                env,
                "--json",
                "ssh",
                gw.target.name,
                "--",
                "sh",
                "-c",
                f"'echo {i} $SSH_CONNECTION'",
                timeout=timeout,
            )
            assert run.returncode == 0, run.stderr
            summary = _json(run.stderr)
            assert summary["ok"] is True
            assert summary["data"]["connection"] == expected
            assert summary["data"]["remote_exit_status"] == 0
            number, *connection = run.stdout.decode().split()
            assert number == str(i)
            seen.append(tuple(connection))
        assert len(set(seen)) == 1, seen

        # The remote exit status comes back unchanged
        failed = _cli(env, "ssh", gw.target.name, "--", "sh", "-c", "'exit 3'")
        assert failed.returncode == 3, failed.stderr

        # One Warpgate session for the agent, every command in it audited
        # with its own exec recording
        [session] = gw.agent_sessions(agent)
        assert session.ended is None
        deadline = time.monotonic() + timeout
        while len(gw.exec_recordings(session.id)) < 4:
            assert time.monotonic() < deadline, gw.exec_recordings(session.id)
            time.sleep(0.5)
        assert len(gw.exec_recordings(session.id)) == 4

        check = _cli(env, "--json", "session", "check", gw.target.name)
        assert _json(check.stdout)["data"]["open"] is True
        closed = _cli(env, "--json", "session", "close", gw.target.name)
        assert closed.returncode == 0, closed.stderr
        assert _json(closed.stdout)["data"]["closed"] is True
        check = _cli(env, "--json", "session", "check", gw.target.name)
        assert _json(check.stdout)["data"]["open"] is False
        deadline = time.monotonic() + timeout
        while gw.agent_sessions(agent)[0].ended is None:
            assert time.monotonic() < deadline
            time.sleep(0.5)

        # The next command opens a new connection, and so a new session
        again = _cli(env, "--json", "ssh", gw.target.name, "--", "true")
        assert again.returncode == 0, again.stderr
        assert _json(again.stderr)["data"]["connection"] == "opened"
        assert len(gw.agent_sessions(agent)) == 2
        _cli(env, "session", "close", gw.target.name)

    def test_only_the_registered_key_logs_an_agent_in(
        self, processes: ProcessManager, wg_c_ed25519_pubkey: Path, timeout, tmp_path
    ):
        ssh_port = processes.start_ssh_server(
            trusted_keys=[wg_c_ed25519_pubkey.read_text()]
        )
        wait_port(ssh_port)
        gw = _Gateway(processes, tmp_path, ssh_port)
        agent, token = gw.create_agent()
        env = gw.cli_env(token)
        gw.add_agent_key(agent)

        # A key that is not registered: refused, with a hint about keys
        stranger = tmp_path / "stranger"
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(stranger)], check=True
        )
        env["WARPGATE_AGENT_SSH_KEY_FILE"] = str(stranger)
        env["WARPGATE_AGENT_NAME"] = agent["username"]
        refused = _cli(env, "--json", "ssh", gw.target.name, "--", "true", timeout=timeout)
        assert refused.returncode != 0
        assert _json(refused.stderr)["error"]["kind"] == "ssh"
        assert "KEY_FILE" in _json(refused.stderr)["error"]["hint"]

        # A private key readable by others is not used at all
        stranger.chmod(0o644)
        loose = _cli(env, "--json", "ssh", gw.target.name, "--", "true")
        assert loose.returncode == 3, loose.stderr

    def test_requests_and_denial(
        self, processes: ProcessManager, wg_c_ed25519_pubkey: Path, timeout, tmp_path
    ):
        gw = _Gateway(processes, tmp_path, 1)
        agent, token = gw.create_agent()
        env = gw.cli_env(token)

        # A denial is final and has its own exit code
        filed = _cli(env, "--json", "request", gw.target.name, "--duration", "5m", "--reason", "e2e")
        assert filed.returncode == 0, filed.stderr
        request = _json(filed.stdout)["data"]
        assert request["status"] == "pending"
        resp = gw.admin("POST", f"/ticket-requests/{request['id']}/deny", json={"reason": "not now"})
        assert resp.status_code == 200, resp.text
        waited = _cli(env, "--json", "wait", request["id"], "--timeout", "10s")
        assert waited.returncode == 6, waited.stderr
        error = _json(waited.stdout)["error"]
        assert error["kind"] == "denied"
        assert "not now" in error["message"]

        # Still pending at the deadline
        filed = _cli(env, "--json", "request", gw.target.name, "--duration", "5m", "--reason", "e2e")
        request = _json(filed.stdout)["data"]
        waited = _cli(env, "--json", "wait", request["id"], "--timeout", "3s")
        assert waited.returncode == 8
        assert "a human must approve" in _json(waited.stdout)["error"]["hint"]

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
        # ...but it may hold an SSH public key: its one login credential
        gw.add_agent_key(agent)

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
