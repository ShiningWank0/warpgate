"""An SSH session on access that has an end is told when it ends, and one
closed because the access reached that end is told so.

Without a terminal the notices are lines on the channel's stderr and stdout
is exactly what the target wrote; on a terminal they are service messages.
"""

import subprocess
from datetime import datetime, timedelta, timezone

import requests

from .conftest import ProcessManager, WarpgateProcess
from .test_ssh_proto import common_args, setup_user_and_target
from .util import wait_port

TOKEN = {"X-Warpgate-Token": "token-value"}
NOTICE = b"warpgate: notice: "
EXPIRED_LINE = (
    b"warpgate: notice: access_expired: Session closed: access to this target expired.\n"
)
EXPIRED_MESSAGE = b"Session closed: access to this target expired"


def _admin(wg: WarpgateProcess, method: str, path: str, body=None):
    r = requests.request(
        method,
        f"https://localhost:{wg.http_port}/@warpgate/admin/api{path}",
        headers=TOKEN,
        json=body,
        verify=False,
        timeout=10,
    )
    assert r.status_code < 300, (method, path, r.status_code, r.text[:200])
    return r.json() if r.text else None


def _end_in(seconds: int) -> str:
    end = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(
        seconds=seconds
    )
    return end.strftime("%Y-%m-%dT%H:%M:%SZ")


def _set_end(wg, user, end: str):
    for role in _admin(wg, "GET", f"/users/{user.id}/roles"):
        _admin(
            wg,
            "PUT",
            f"/users/{user.id}/roles/{role['id']}",
            {"expires_at": end},
        )


def _ssh(processes, wg, user, target, *command, tty=False):
    return processes.start_ssh_client(
        f"{user.username}:{target.name}@localhost",
        "-p",
        str(wg.ssh_port),
        *(["-tt"] if tty else ["-T"]),
        *common_args,
        *command,
        password="123",
        stderr=subprocess.PIPE,
    )


def _notices(stderr: bytes) -> list:
    return [
        line
        for line in stderr.splitlines(keepends=True)
        if line.startswith(NOTICE)
    ]


def _ended_within(proc, seconds) -> bool:
    try:
        proc.wait(timeout=seconds)
        return True
    except subprocess.TimeoutExpired:
        return False


def _start_wg(processes):
    wg = processes.start_wg()
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    wait_port(wg.ssh_port, for_process=wg.process)
    return wg


COMMAND = ["sh", "-c", "'printf \"out\\0put\\n\"; printf target-err >&2'"]


class Test:
    def test_timed_access_is_announced_once_on_stderr(
        self, processes: ProcessManager, timeout, wg_c_ed25519_pubkey
    ):
        wg = _start_wg(processes)
        user, target = setup_user_and_target(processes, wg, wg_c_ed25519_pubkey)
        end = _end_in(600)
        _set_end(wg, user, end)

        client = _ssh(processes, wg, user, target, *COMMAND)
        stdout, stderr = client.communicate(timeout=timeout)

        assert client.returncode == 0, stderr
        assert stdout == b"out\0put\n"
        expected = (
            "warpgate: notice: access_ends: Access to this target ends at "
            f"{end} unless changed.\n"
        ).encode()
        assert _notices(stderr) == [expected], stderr
        assert stderr.index(expected) < stderr.index(b"target-err"), stderr

    def test_standing_access_is_not_announced(
        self, processes: ProcessManager, timeout, wg_c_ed25519_pubkey
    ):
        wg = _start_wg(processes)
        user, target = setup_user_and_target(processes, wg, wg_c_ed25519_pubkey)

        client = _ssh(processes, wg, user, target, *COMMAND)
        stdout, stderr = client.communicate(timeout=timeout)

        assert client.returncode == 0, stderr
        assert stdout == b"out\0put\n"
        assert _notices(stderr) == [], stderr

    def test_a_terminal_gets_a_service_message(
        self, processes: ProcessManager, timeout, wg_c_ed25519_pubkey
    ):
        wg = _start_wg(processes)
        user, target = setup_user_and_target(processes, wg, wg_c_ed25519_pubkey)
        end = _end_in(600)
        _set_end(wg, user, end)

        client = _ssh(processes, wg, user, target, "echo", "marker", tty=True)
        stdout, stderr = client.communicate(timeout=timeout)

        message = f"Access to this target ends at {end} unless changed".encode()
        assert stdout.count(message) == 1, stdout
        assert stdout.index(message) < stdout.index(b"marker"), stdout
        assert _notices(stderr) == [], stderr

    def test_an_expiry_close_says_that_the_access_expired(
        self, processes: ProcessManager, timeout, wg_c_ed25519_pubkey
    ):
        wg = _start_wg(processes)
        user, target = setup_user_and_target(processes, wg, wg_c_ed25519_pubkey)
        _set_end(wg, user, _end_in(15))
        command = _ssh(processes, wg, user, target, "sleep", "120")
        terminal = _ssh(processes, wg, user, target, "sleep", "120", tty=True)
        assert not _ended_within(command, 5), "the session did not start"

        assert _ended_within(command, 40), "the session outlived its access"
        assert _ended_within(terminal, 15), "the session outlived its access"
        _, command_err = command.communicate(timeout=timeout)
        terminal_out, _ = terminal.communicate(timeout=timeout)

        assert _notices(command_err)[-1:] == [EXPIRED_LINE], command_err
        assert EXPIRED_MESSAGE in terminal_out, terminal_out[-400:]
        assert b"closed by admin" not in terminal_out

    def test_an_admin_close_still_says_admin(
        self, processes: ProcessManager, timeout, wg_c_ed25519_pubkey
    ):
        wg = _start_wg(processes)
        user, target = setup_user_and_target(processes, wg, wg_c_ed25519_pubkey)
        _set_end(wg, user, _end_in(600))
        command = _ssh(processes, wg, user, target, "sleep", "120")
        terminal = _ssh(processes, wg, user, target, "sleep", "120", tty=True)
        assert not _ended_within(command, 5), "the session did not start"

        _admin(wg, "DELETE", "/sessions")

        assert _ended_within(command, 20), "the session was not closed"
        assert _ended_within(terminal, 20), "the session was not closed"
        _, command_err = command.communicate(timeout=timeout)
        terminal_out, _ = terminal.communicate(timeout=timeout)

        assert b"Session closed by admin" in terminal_out, terminal_out[-400:]
        assert EXPIRED_MESSAGE not in terminal_out
        # A command gets nothing on an admin close, as before; only the
        # notice from its start
        assert [n for n in _notices(command_err) if b"access_ends" not in n] == []
        assert b"Session closed" not in command_err
