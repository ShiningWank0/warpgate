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

    def create_agent(self, role_id=None):
        name = f"agent-e2e-{uuid4().hex[:8]}"
        resp = self.admin("POST", "/agents", json={"username": name})
        assert resp.status_code == 201, resp.text
        agent = resp.json()
        with admin_client(self.url) as api:
            api.add_user_role(agent["id"], role_id or self.role_id)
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

    def logged(self, agent, event):
        with admin_client(self.url) as api:
            # The session is a column of the entry, not one of its values
            return [
                {**entry.values, "session": str(entry.session_id)}
                for entry in api.get_logs(
                    sdk.GetLogsRequest(username=agent["username"], limit=200)
                )
                if (entry.values or {}).get("_type") == event
            ]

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

    def test_each_command_in_one_connection_is_checked(
        self, processes: ProcessManager, wg_c_ed25519_pubkey: Path, timeout, tmp_path
    ):
        """A role without "any command": in one shared connection, an
        assigned registered command runs, others are refused, the connection
        stays usable, and every command leaves its audit record."""
        ssh_port = processes.start_ssh_server(
            trusted_keys=[wg_c_ed25519_pubkey.read_text()]
        )
        wait_port(ssh_port)
        gw = _Gateway(processes, tmp_path, ssh_port)
        suffix = uuid4().hex[:8]
        echo_name, touch_name = f"echo-{suffix}", f"touch-{suffix}"
        with admin_client(gw.url) as api:
            echo, touch = (
                api.create_registered_command(
                    sdk.RegisteredCommandData(
                        name=name, description="", program=program, args=args, params=params
                    )
                )
                for name, program, args, params in [
                    (echo_name, "/bin/echo", "{word}", "word = enum alpha,beta"),
                    (touch_name, "/bin/touch", "/tmp/changed", ""),
                ]
            )
            role = api.create_role(sdk.RoleDataRequest(name=f"role-{uuid4()}"), any_command=False)
            api.update_role_commands(
                role.id,
                sdk.RoleCommandsView(
                    any_command=False, secrets_unmasked=False, command_ids=[echo.id]
                ),
            )
            api.add_target_role(gw.target.id, role.id)
        agent, token = gw.create_agent(role_id=role.id)
        env = gw.cli_env(token)
        key_file = gw.add_agent_key(agent)
        env["WARPGATE_AGENT_SSH_KEY_FILE"] = str(key_file)
        env["WARPGATE_AGENT_NAME"] = agent["username"]

        def ssh(*command):
            run = _cli(env, "--json", "ssh", gw.target.name, "--", *command, timeout=timeout)
            return run.returncode, run.stdout, _json(run.stderr)

        status, out, summary = ssh(echo_name, "word=alpha")
        assert (status, out) == (0, b"alpha\n"), summary
        assert summary["data"]["connection"] == "opened"

        # Not assigned, and not registered at all: the same refusal, and the
        # shared connection stays open for the next command
        for command in [[touch_name], ["id"]]:
            status, out, summary = ssh(*command)
            assert status == 5 and out == b"", summary
            assert summary["error"]["kind"] == "not_allowed"
            assert summary["error"]["reason"] == "command_not_available"
            check = _cli(env, "--json", "session", "check", gw.target.name)
            assert _json(check.stdout)["data"]["open"] is True

        status, out, summary = ssh(echo_name, "word=beta")
        assert (status, out) == (0, b"beta\n"), summary
        assert summary["data"]["connection"] == "reused"

        [session] = gw.agent_sessions(agent)
        container = processes.ssh_containers[ssh_port]
        changed = subprocess.run(["docker", "exec", container, "test", "-e", "/tmp/changed"])
        assert changed.returncode != 0

        # Every command has its record, all in that one session
        requested = gw.logged(agent, "SshCommandRequested1")
        # (the log lists the newest first)
        assert sorted(e.get("command_line") for e in requested) == [
            "'/bin/echo' 'alpha'",
            "'/bin/echo' 'beta'",
        ], requested
        denied = [e for e in gw.logged(agent, "SshCommandDenied1") if e.get("kind") == "exec"]
        assert sorted(e.get("reason") for e in denied) == ["not_permitted", "unknown_command"], denied
        assert {e.get("session") for e in requested + denied} == {str(session.id)}

        # No shell: an interactive login with the agent's key is refused
        shell = subprocess.run(
            [
                "ssh", "-T", "-F", "/dev/null",
                "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
                "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                "-o", "BatchMode=yes",
                "-i", str(key_file), "-p", str(gw.wg.ssh_port),
                f"{agent['username']}:{gw.target.name}@localhost",
            ],
            input=b"echo shell-ran\n",
            capture_output=True,
            timeout=timeout,
        )
        assert shell.returncode == 255 and b"shell-ran" not in shell.stdout
        assert b"warpgate: refused: registered_commands_only: " in shell.stderr, shell.stderr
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

    def test_an_agent_needs_no_second_factor_where_people_do(
        self, processes: ProcessManager, wg_c_ed25519_pubkey: Path, timeout, tmp_path
    ):
        ssh_port = processes.start_ssh_server(
            trusted_keys=[wg_c_ed25519_pubkey.read_text()]
        )
        wait_port(ssh_port)
        gw = _Gateway(processes, tmp_path, ssh_port)
        with admin_client(gw.url) as api:
            api.update_parameters(
                sdk.ParameterUpdate(mfa_enforcement=sdk.MfaEnforcement.REQUIRE)
            )
            person = api.create_user(
                sdk.CreateUserRequest(username=f"person-{uuid4().hex[:8]}")
            )
            api.add_user_role(person.id, gw.role_id)
        agent, token = gw.create_agent()
        env = gw.cli_env(token)
        env["WARPGATE_AGENT_SSH_KEY_FILE"] = str(gw.add_agent_key(agent))

        # The agent's key alone logs it in
        ran = _cli(env, "ssh", gw.target.name, "--", "echo", "key-alone", timeout=timeout)
        assert (ran.returncode, ran.stdout) == (0, b"key-alone\n"), ran.stderr
        _cli(env, "session", "close", gw.target.name)

        # A person with the same kind of key still needs the second factor
        person_key = gw.add_agent_key({"id": person.id})
        refused = subprocess.run(
            [
                "ssh",
                "-F", "/dev/null",
                "-i", str(person_key),
                "-o", "IdentitiesOnly=yes",
                "-o", "IdentityAgent=none",
                "-o", "BatchMode=yes",
                "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null",
                "-p", str(gw.wg.ssh_port),
                f"{person.username}:{gw.target.name}@localhost",
                "echo", "person-ran",
            ],
            capture_output=True,
            timeout=timeout,
        )
        assert refused.returncode == 255, refused.stderr
        assert b"person-ran" not in refused.stdout

        # No web login for the agent, and no password or OTP to give it
        login = requests.post(
            f"{gw.url}/@warpgate/api/auth/login",
            json={"username": agent["username"], "password": "anything"},
            verify=False,
        )
        assert login.status_code // 100 == 4, login.text
        for path, body in [
            ("passwords", {"password": "Correct-Horse-1"}),
            ("otp", {"secret_key": list(range(20))}),
        ]:
            resp = gw.admin("POST", f"/users/{agent['id']}/credentials/{path}", json=body)
            assert resp.status_code // 100 == 4, (path, resp.text)

    def test_role_requests(
        self, processes: ProcessManager, wg_c_ed25519_pubkey: Path, timeout, tmp_path
    ):
        gw = _Gateway(processes, tmp_path, 1)
        agent, token = gw.create_agent()
        env = gw.cli_env(token)

        # No role is requestable until an administrator makes one so
        roles = _cli(env, "--json", "roles")
        assert roles.returncode == 0, roles.stderr
        assert _json(roles.stdout)["data"] == []
        filed = _cli(env, "--json", "request", "no-such-role", "--reason", "e2e")
        assert filed.returncode == 5, filed.stderr
        error = _json(filed.stdout)["error"]
        assert error["kind"] == "not_allowed"
        assert "warpgate-agent roles" in error["hint"]

        # The ticket activation is gone from the CLI
        assert _cli(env, "activate", "x").returncode == 2

    def test_a_requested_role_works_until_its_grant_ends(
        self, processes: ProcessManager, wg_c_ed25519_pubkey: Path, timeout, tmp_path
    ):
        """The whole path: the role is listed, requested, approved by an
        administrator, its target shows, a command runs, and after the
        grant's end the next command in the same connection is refused."""
        ssh_port = processes.start_ssh_server(
            trusted_keys=[wg_c_ed25519_pubkey.read_text()]
        )
        wait_port(ssh_port)
        gw = _Gateway(processes, tmp_path, ssh_port)
        with admin_client(gw.url) as api:
            # The agent's only standing role gives no target
            standing = api.create_role(sdk.RoleDataRequest(name=f"standing-{uuid4()}"))
            wanted = api.create_role(sdk.RoleDataRequest(name=f"wanted-{uuid4()}"))
            api.update_role_request_settings(
                wanted.id, sdk.RoleRequestSettings(requestable=True)
            )
            api.add_target_role(gw.target.id, wanted.id)
            # Taken off the default role so that only the request gives it
            api.delete_target_role(gw.target.id, gw.role_id)
        agent, token = gw.create_agent(role_id=standing.id)
        env = gw.cli_env(token)
        env["WARPGATE_AGENT_SSH_KEY_FILE"] = str(gw.add_agent_key(agent))
        env["WARPGATE_AGENT_NAME"] = agent["username"]

        assert _json(_cli(env, "--json", "targets").stdout)["data"] == []
        roles = _json(_cli(env, "--json", "roles").stdout)["data"]
        assert [r["name"] for r in roles] == [wanted.name]

        # The shortest grant the gateway accepts
        filed = _cli(
            env, "--json", "request", wanted.name, "--duration", "60s", "--reason", "e2e"
        )
        assert filed.returncode == 0, filed.stderr
        request = _json(filed.stdout)["data"]
        assert request["status"] == "pending" and request["role"] == wanted.name

        # The approver is shown that the role allows any command
        resp = gw.admin(
            "POST",
            f"/ticket-requests/{request['id']}/approve",
            params={"any_command": "true"},
        )
        assert resp.status_code == 200, resp.text
        waited = _cli(env, "--json", "wait", request["id"], "--timeout", "30s")
        assert waited.returncode == 0, waited.stderr
        granted = _json(waited.stdout)["data"]
        assert granted["status"] == "approved"
        grant_end = datetime.fromisoformat(granted["grant_expires_at"].replace("Z", "+00:00"))

        targets = _json(_cli(env, "--json", "targets").stdout)["data"]
        assert [t["name"] for t in targets] == [gw.target.name]
        ran = _cli(env, "ssh", gw.target.name, "--", "echo", "granted", timeout=timeout)
        assert (ran.returncode, ran.stdout) == (0, b"granted\n"), ran.stderr

        # After the end of the grant, the same shared connection refuses
        wait = (grant_end - datetime.now(timezone.utc)).total_seconds() + 2
        assert wait < timeout, wait
        time.sleep(max(wait, 0))
        refused = _cli(env, "--json", "ssh", gw.target.name, "--", "echo", "late")
        assert refused.returncode == 5, refused.stderr
        assert refused.stdout == b""
        assert _json(refused.stderr)["error"]["reason"] == "no_access"
        assert _json(_cli(env, "--json", "targets").stdout)["data"] == []
        _cli(env, "session", "close", gw.target.name)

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

        # A wrong token: the last character replaced by a different one
        wrong = token[:-1] + ("1" if token[-1] == "0" else "0")
        bad = {"X-Warpgate-Token": wrong}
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
