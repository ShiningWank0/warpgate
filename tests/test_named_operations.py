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

def documented_sshd_config():
    """The sshd settings docs/named-operations.md asks for, used as they are"""
    doc = (Path(__file__).parent.parent / "docs/named-operations.md").read_text()
    blocks = [
        block.split("```", 1)[0]
        for block in doc.split("```sshconfig\n")[1:]
        if block.startswith("Match User warpgate-agent")
    ]
    assert len(blocks) == 1, "the document has one sshd block for the agent account"
    return blocks[0]


DISPATCHER_CONFIG = documented_sshd_config()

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
        # The client's environment variables do not reach the target
        client = processes.start_ssh_client(
            f"{user.username}:{target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            "-T",
            "-o",
            "SetEnv=LD_PRELOAD=/tmp/x.so",
            *common_args,
            "echo-word word=beta",
            password="123",
            stderr=subprocess.PIPE,
        )
        out, _ = client.communicate(timeout=timeout)
        assert (client.returncode, out) == (0, b"beta\n")
        # The operation runs as its own account through the sudo rule
        code, out, _ = run("whoami-observe")
        assert (code, out) == (0, b"warpgate-observe\n")
        assert run("slow seconds=5")[0] == TIMEOUT
        code, out, _ = run("noisy")
        assert code == OUTPUT_LIMIT and len(out) <= 100

        # Each refusal: the request, the reason in the audit record and the
        # code the client is told on stderr
        refusals = [
            ("echo-word word=gamma", "invalid_value", "invalid_value"),
            ("echo-word word=alpha;id", "invalid_value", "invalid_value"),
            ("echo-word word=alpha && id", "malformed", "malformed_request"),
            ("echo-word word=$(id)", "invalid_value", "invalid_value"),
            ("echo-word word=--help", "invalid_value", "invalid_value"),
            ("echo-word word=alpha word=beta", "duplicate_argument", "duplicate_argument"),
            ("echo-word", "missing_argument", "missing_argument"),
            ("ECHO-WORD word=alpha", "malformed", "malformed_request"),
            ("id", "unknown_operation", "operation_not_available"),
            ("sh -c id", "malformed", "malformed_request"),
            # A change operation that is not allowed reads like a missing one,
            # also when its arguments are wrong
            ("touch-flag", "not_permitted", "operation_not_available"),
            ("touch-flag path=/tmp/x", "unknown_argument", "operation_not_available"),
        ]
        notice_of_code = {}
        for refused, _, code in refusals:
            exit_code, out, err = run(refused)
            # Refused at the gateway: the exec request fails, nothing runs
            assert exit_code == 255 and out == b"", refused
            # The reason is one line on stderr
            lines = err.decode("ascii").splitlines()
            notices = [line for line in lines if line.startswith("warpgate: refused: ")]
            assert len(notices) == 1, (refused, err)
            assert notices[0].startswith(f"warpgate: refused: {code}: "), (refused, err)
            assert notices[0].endswith("."), (refused, err)
            # A fixed line per code: nothing of the request is in it
            assert notice_of_code.setdefault(code, notices[0]) == notices[0], (refused, err)

        # Records arrive asynchronously: wait until all expected ones are in.
        # Each refusal still leaves exactly one denial record, with its own
        # finer reason, and no record of a requested or running operation
        deadline = time.monotonic() + 15
        while True:
            denied = logged(shared_wg, user.username, "SshNamedOperationDenied1")
            if len(denied) >= len(refusals) or time.monotonic() > deadline:
                break
            time.sleep(0.5)
        assert len(denied) == len(refusals), denied
        assert sorted(entry.get("reason") for entry in denied) == sorted(
            reason for _, reason, _ in refusals
        )
        requested = logged(shared_wg, user.username, "SshNamedOperationRequested1")
        refused_requests = {request for request, _, _ in refusals}
        assert not refused_requests & {entry.get("request") for entry in requested}
        executed = logged(shared_wg, user.username, "SshExecRequested1")
        assert not refused_requests & {entry.get("command") for entry in executed}, executed
        # One finished record per accepted operation
        deadline = time.monotonic() + 15
        while True:
            requested = logged(shared_wg, user.username, "SshNamedOperationRequested1")
            finished = logged(shared_wg, user.username, "SshNamedOperationFinished1")
            if len(finished) == len(requested) or time.monotonic() > deadline:
                break
            time.sleep(0.5)
        assert len(finished) == len(requested), (finished, requested)
        assert "echo-word word=alpha" in {entry.get("request") for entry in requested}
        assert any(
            entry.get("operation") == "echo-word"
            and entry.get("ended") == "exit_status"
            and str(entry.get("exit_code")) == "0"
            for entry in finished
        )
        deadline = time.monotonic() + 15
        while True:
            env_denied = [
                entry
                for entry in logged(shared_wg, user.username, "SshChannelDenied1")
                if entry.get("kind") == "env"
            ]
            if env_denied or time.monotonic() > deadline:
                break
            time.sleep(0.5)
        assert any(entry.get("variable") == "LD_PRELOAD" for entry in env_denied), env_denied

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
