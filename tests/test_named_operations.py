"""Named operations: Warpgate and the dispatcher on the target each refuse
anything that is not a catalog operation with arguments of the right types."""

import os
import subprocess
import time
from pathlib import Path

import pytest

from .api_client import admin_client, sdk
from .conftest import ProcessManager, WarpgateProcess
from .test_ssh_channel_policy import exec_only
from .test_ssh_proto import common_args, setup_user_and_target
from .util import wait_port

CATALOG = (Path(__file__).parent / "images/dispatcher-server/catalog").read_text()
DISPATCHER_CONFIG = """
Match User warpgate-agent
    ForceCommand /usr/local/libexec/warpgate-dispatcher
    PermitTTY no
    AllowTcpForwarding no
    AllowAgentForwarding no
    X11Forwarding no
"""

# Exit codes of the dispatcher
TIMEOUT, OUTPUT_LIMIT, REFUSED = 124, 125, 126


@pytest.fixture(scope="module")
def dispatcher_port(processes: ProcessManager, wg_c_ed25519_pubkey):
    port = processes.start_ssh_server(
        trusted_keys=[
            wg_c_ed25519_pubkey.read_text(),
            Path("ssh-keys/id_ed25519.pub").read_text(),
        ],
        extra_config=DISPATCHER_CONFIG,
        image="warpgate-e2e-dispatcher-server",
        keys_readable_by_users=True,
    )
    wait_port(port)
    return port


def logged(wg: WarpgateProcess, username: str, event: str, timeout=10):
    deadline = time.monotonic() + timeout
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        while True:
            entries = [
                entry.values
                for entry in api.get_logs(sdk.GetLogsRequest(username=username, limit=200))
                if (entry.values or {}).get("_type") == event
            ]
            if entries or time.monotonic() > deadline:
                return entries
            time.sleep(0.2)


def through_warpgate(processes, wg, user, target, request, timeout):
    client = processes.start_ssh_client(
        f"{user.username}:{target.name}@localhost",
        "-p",
        str(wg.ssh_port),
        "-T",
        *common_args,
        request,
        password="123",
        stderr=subprocess.PIPE,
    )
    stdout, stderr = client.communicate(timeout=timeout)
    return client.returncode, stdout, stderr


def direct(port, request, timeout):
    """Straight to the target's sshd, without Warpgate"""
    args = [
        "ssh",
        "-p",
        str(port),
        "-T",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "IdentityFile=ssh-keys/id_ed25519",
        "-o",
        "PreferredAuthentications=publickey",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "warpgate-agent@localhost",
    ]
    if request is not None:
        args.append(request)
    result = subprocess.run(
        args, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout
    )
    return result.returncode, result.stdout, result.stderr


class Test:
    def test_through_warpgate(
        self,
        processes: ProcessManager,
        timeout,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
        dispatcher_port,
    ):
        user, target = setup_user_and_target(
            processes,
            shared_wg,
            wg_c_ed25519_pubkey,
            ssh_port=dispatcher_port,
            username="warpgate-agent",
            channel_policy=exec_only(),
            named_operations={"catalog": CATALOG, "allow_change": []},
        )

        def run(request):
            return through_warpgate(processes, shared_wg, user, target, request, timeout)

        code, out, _ = run("echo-word word=alpha")
        assert (code, out) == (0, b"alpha\n")
        # The operation runs as its own account through the sudo rule
        code, out, _ = run("whoami-observe")
        assert (code, out) == (0, b"warpgate-observe\n")
        assert run("slow seconds=5")[0] == TIMEOUT
        code, out, _ = run("noisy")
        assert code == OUTPUT_LIMIT and len(out) <= 100

        for refused in [
            "echo-word word=gamma",
            "echo-word word=alpha;id",
            "echo-word word=alpha && id",
            "echo-word word=$(id)",
            "echo-word word=--help",
            "echo-word word=alpha word=beta",
            "echo-word",
            "ECHO-WORD word=alpha",
            "id",
            "sh -c id",
            "touch-flag",
        ]:
            code, out, _ = run(refused)
            # Refused at the gateway: the exec request fails, nothing runs
            assert code == 255 and out == b"", refused

        denied = logged(shared_wg, user.username, "SshNamedOperationDenied1")
        assert {"invalid_value", "malformed", "not_permitted"} <= {
            entry.get("reason") for entry in denied
        }
        requested = logged(shared_wg, user.username, "SshNamedOperationRequested1")
        assert "echo-word word=alpha" in {entry.get("request") for entry in requested}
        finished = logged(shared_wg, user.username, "SshNamedOperationFinished1")
        assert any(
            entry.get("operation") == "echo-word" and str(entry.get("exit_code")) == "0"
            for entry in finished
        )

    def test_the_dispatcher_stops_requests_that_skip_warpgate(
        self, processes: ProcessManager, timeout, dispatcher_port
    ):
        code, out, _ = direct(dispatcher_port, "echo-word word=beta", timeout)
        assert (code, out) == (0, b"beta\n")
        for refused in [
            "echo-word word=gamma",
            "echo-word word=alpha;id",
            "echo-word word=alpha\nid",
            "id",
            "sudo -n -u root /bin/sh -c id",
            "/usr/local/libexec/warpgate-dispatcher --stage2 -- touch-flag",
            "touch-flag",
            None,
        ]:
            code, out, _ = direct(dispatcher_port, refused, timeout)
            assert code == REFUSED and out == b"", refused

        container = processes.ssh_containers[dispatcher_port]
        exists = subprocess.run(["docker", "exec", container, "test", "-e", "/tmp/changed"])
        assert exists.returncode != 0
