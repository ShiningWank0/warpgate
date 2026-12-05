"""A target's SSH channel policy is enforced by the gateway."""

import socket
import subprocess
import tempfile
import time

from .api_client import admin_client, sdk
from .conftest import ProcessManager, WarpgateProcess
from .test_ssh_menu_approval import _start_menu_client, _wait_for_menu
from .test_ssh_proto import common_args, setup_user_and_target
from .util import alloc_port, wait_port


def exec_only():
    # A plain dict: the generated SDK wraps the defaulted field in its own
    # model type and renames `exec`, so the wire names are used here
    return {
        "exec": True,
        "shell": False,
        "pty": False,
        "sftp": False,
        "other_subsystems": False,
        "local_port_forwarding": False,
        "remote_port_forwarding": False,
        "local_socket_forwarding": False,
        "remote_socket_forwarding": False,
        "x11_forwarding": False,
        "agent_forwarding": False,
    }


def denied_kinds(wg: WarpgateProcess, username: str, expected: set, timeout=10):
    """Waits until SshChannelDenied1 entries cover `expected` kinds"""
    deadline = time.monotonic() + timeout
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        while True:
            logs = api.get_logs(sdk.GetLogsRequest(username=username, limit=200))
            kinds = {
                entry.values.get("kind")
                for entry in logs
                if (entry.values or {}).get("_type") == "SshChannelDenied1"
            }
            if expected <= kinds:
                return kinds
            assert time.monotonic() < deadline, f"denials logged: {kinds}"
            time.sleep(0.2)


NOTICE = (
    b"warpgate: refused: channel_not_allowed: "
    b"This target's channel policy does not allow this kind of request.\n"
)


class Test:
    def test_exec_only_target(
        self,
        processes: ProcessManager,
        timeout,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
    ):
        user, target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey, channel_policy=exec_only()
        )
        login = f"{user.username}:{target.name}@localhost"

        # exec is allowed
        client = processes.start_ssh_client(
            login,
            "-p",
            str(shared_wg.ssh_port),
            *common_args,
            "echo",
            "allowed",
            password="123",
        )
        stdout, _ = client.communicate(timeout=timeout)
        assert client.returncode == 0
        assert b"allowed" in stdout

        # An interactive shell is refused with exit status 255 and the reason,
        # not a dropped connection, and nothing reaches the target
        client = processes.start_ssh_client(
            login,
            "-p",
            str(shared_wg.ssh_port),
            "-T",
            *common_args,
            password="123",
            stderr=subprocess.PIPE,
        )
        stdout, stderr = client.communicate(input=b"echo shell-ran\n", timeout=timeout)
        assert client.returncode != 0
        assert b"shell-ran" not in stdout
        # The client is told why, in one fixed line on stderr
        assert NOTICE in stderr, stderr

        # A terminal is refused; the exec itself still runs
        client = processes.start_ssh_client(
            login,
            "-p",
            str(shared_wg.ssh_port),
            "-tt",
            *common_args,
            "echo",
            "no-pty",
            password="123",
            stderr=subprocess.PIPE,
        )
        stdout, stderr = client.communicate(timeout=timeout)
        assert b"PTY allocation request failed" in stderr

        # Local port forwarding: the forwarded connection is closed at once
        local_port = alloc_port()
        client = processes.start_ssh_client(
            login,
            "-p",
            str(shared_wg.ssh_port),
            *common_args,
            "-L",
            f"{local_port}:localhost:22",
            "-N",
            password="123",
        )
        try:
            wait_port(local_port, recv=False)
            with socket.create_connection(("localhost", local_port), timeout=timeout) as s:
                s.settimeout(timeout)
                assert s.recv(1024) == b""
        finally:
            client.kill()

        # Remote port forwarding is refused; ExitOnForwardFailure turns that
        # into a client error
        client = processes.start_ssh_client(
            login,
            "-p",
            str(shared_wg.ssh_port),
            *common_args,
            "-o",
            "ExitOnForwardFailure=yes",
            "-R",
            f"{alloc_port()}:localhost:22",
            "-N",
            password="123",
            stderr=subprocess.PIPE,
        )
        client.communicate(timeout=timeout)
        assert client.returncode != 0

        # SFTP is refused
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                [
                    "sftp",
                    "-P",
                    str(shared_wg.ssh_port),
                    "-o",
                    f"User={user.username}:{target.name}",
                    "-o",
                    "IdentitiesOnly=yes",
                    "-o",
                    "IdentityFile=ssh-keys/id_ed25519",
                    "-o",
                    "PreferredAuthentications=publickey",
                    "-o",
                    "StrictHostKeychecking=no",
                    "-o",
                    "UserKnownHostsFile=/dev/null",
                    "localhost:/etc/passwd",
                    directory,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout,
            )
            assert result.returncode != 0
            assert NOTICE in result.stderr, result.stderr

        denied_kinds(
            shared_wg,
            user.username,
            {"shell", "pty", "local_port_forward", "remote_port_forward", "sftp"},
        )

    def test_a_refused_exec_tells_the_client_why(
        self,
        processes: ProcessManager,
        timeout,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
    ):
        shell_only = {**exec_only(), "exec": False, "shell": True}
        user, target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey, channel_policy=shell_only
        )
        client = processes.start_ssh_client(
            f"{user.username}:{target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            "-T",
            *common_args,
            "echo",
            "exec-ran",
            password="123",
            stderr=subprocess.PIPE,
        )
        stdout, stderr = client.communicate(timeout=timeout)
        assert client.returncode == 255
        assert b"exec-ran" not in stdout
        assert stderr.count(b"warpgate: refused: ") == 1, stderr
        assert NOTICE in stderr, stderr
        # The audit record is the same as before: one denial of an exec
        deadline = time.monotonic() + 10
        with admin_client(f"https://localhost:{shared_wg.http_port}") as api:
            while True:
                denied = [
                    entry.values
                    for entry in api.get_logs(
                        sdk.GetLogsRequest(username=user.username, limit=200)
                    )
                    if (entry.values or {}).get("_type") == "SshChannelDenied1"
                ]
                if denied or time.monotonic() > deadline:
                    break
                time.sleep(0.2)
        assert [(entry.get("kind"), entry.get("command")) for entry in denied] == [
            ("exec", "echo exec-ran")
        ], denied

    def test_default_policy_is_unrestricted(
        self,
        processes: ProcessManager,
        timeout,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
    ):
        user, target = setup_user_and_target(processes, shared_wg, wg_c_ed25519_pubkey)
        with admin_client(f"https://localhost:{shared_wg.http_port}") as api:
            stored = api.get_target(target.id).options.actual_instance.channel_policy
        stored = stored.to_dict()
        assert stored["shell"] and stored["exec"] and stored["local_port_forwarding"]

        client = processes.start_ssh_client(
            f"{user.username}:{target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            "-tt",
            *common_args,
            "echo",
            "hello",
            password="123",
        )
        output = client.communicate(timeout=timeout)[0]
        assert b"hello\r\n" in output

    def test_menu_cannot_select_a_target_that_forbids_shells(
        self,
        processes: ProcessManager,
        timeout,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
    ):
        """The selection menu runs in a shell on a terminal, which the
        selected target's policy must allow"""
        user, target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey, channel_policy=exec_only()
        )
        client = _start_menu_client(processes, shared_wg, user.username)
        output, reader = _wait_for_menu(client, target.name, timeout)
        # Enter selects the highlighted (only) target
        client.stdin.write(b"\r")
        client.stdin.flush()
        client.wait(timeout=timeout)
        reader.join(timeout=timeout)
        assert b"Access denied" in output
        denied_kinds(shared_wg, user.username, {"pty"})
