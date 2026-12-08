"""Registered secret values: write-only in the admin API, masked in what an
SSH exec session sends to the client (stdout and stderr, whatever the
chunking), in its recording, and in the logs. A secret is a name with one to
five values."""

import base64
import json
import subprocess
import time

import requests

from .api_client import admin_client, sdk
from .conftest import ProcessManager
from .test_recordings_s3 import _find_completed_terminal_recording
from .test_ssh_proto import common_args, setup_user_and_target
from .util import wait_port

HEADERS = {"X-Warpgate-Token": "token-value"}
SECRET = "Sup3r-Secret-Value-0123456789"
MARKER = "[MASKED]"
# What replaces a value of the secret named "db" that has no replacement text
DB = "[DB]"


def _caller(wg):
    api_url = f"https://localhost:{wg.http_port}/@warpgate/admin/api"

    def call(method, path, **kwargs):
        return requests.request(
            method, f"{api_url}{path}", headers=HEADERS, verify=False, **kwargs
        )

    return call


def _eventually(check, timeout=30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        result = check()
        if result:
            return result
        time.sleep(0.5)
    return None


def _logs_with(call, search, needle):
    """The log entries found by `search`, once one contains `needle`"""

    def found():
        resp = call("POST", "/logs", json={"search": search})
        return resp.text if resp.status_code == 200 and needle in resp.text else None

    return _eventually(found)


def _log(wg):
    return wg.log_path.read_text(errors="replace") if wg.log_path.exists() else ""


class TestSecretMasking:
    def test_the_api_never_returns_a_value(self, processes: ProcessManager):
        wg = processes.start_wg()
        wait_port(wg.http_port, recv=False)
        call = _caller(wg)

        resp = call("POST", "/masked-secrets", json={"name": "db", "values": [SECRET]})
        assert resp.status_code == 201, resp.text
        assert SECRET not in resp.text
        created = resp.json()
        assert set(created) == {"id", "name", "replacement", "values", "created", "updated"}
        assert created["replacement"] is None
        assert [set(value) for value in created["values"]] == [{"id", "created"}]

        listed = call("GET", "/masked-secrets")
        assert listed.status_code == 200
        assert SECRET not in listed.text
        assert [s["name"] for s in listed.json()] == ["db"]

        # Refused: too short, blank, none (empty or left out), six, a name taken
        for body, status in [
            ({"name": "short", "values": ["1234567"]}, 400),
            ({"name": "blank", "values": ["        \n"]}, 400),
            ({"name": "none", "values": []}, 400),
            ({"name": "none"}, 400),
            ({"name": "six", "values": [f"value-{i:04}" for i in range(6)]}, 400),
            ({"name": "db", "values": ["another-value-123"]}, 409),
        ]:
            resp = call("POST", "/masked-secrets", json=body)
            assert resp.status_code == status, (body, resp.text)

        # Rename only, then a new value in place of the old one
        resp = call("PUT", f"/masked-secrets/{created['id']}", json={"name": "db-1"})
        assert resp.status_code == 200, resp.text
        resp = call(
            "PUT",
            f"/masked-secrets/{created['id']}",
            json={
                "name": "db-1",
                "add_values": [SECRET + "-new"],
                "remove_values": [created["values"][0]["id"]],
            },
        )
        assert resp.status_code == 200, resp.text
        assert SECRET not in resp.text
        (value,) = resp.json()["values"]
        assert value["id"] != created["values"][0]["id"]

        resp = call("DELETE", f"/masked-secrets/{created['id']}")
        assert resp.status_code == 204
        assert call("GET", "/masked-secrets").json() == []

        # Every change is audited by name, never with the value
        logs = _logs_with(call, "MaskedSecret", "db-1")
        assert logs, "no audit entry for the masked secret"
        assert SECRET not in logs
        assert SECRET not in _log(wg)

    def test_an_ssh_session_never_shows_a_value(
        self, processes: ProcessManager, timeout, wg_c_ed25519_pubkey
    ):
        wg = processes.start_wg()
        wait_port(wg.http_port, recv=False)
        wait_port(wg.ssh_port)
        url = f"https://localhost:{wg.http_port}"
        call = _caller(wg)
        resp = call("POST", "/masked-secrets", json={"name": "db", "values": [SECRET]})
        assert resp.status_code == 201, resp.text

        user, target = setup_user_and_target(processes, wg, wg_c_ed25519_pubkey)
        head, tail = SECRET[:9], SECRET[9:]
        # The value in the command itself, split across writes (and so
        # across SSH packets), on stderr, and next to bytes that must pass
        command = (
            f"echo 'whole {SECRET}'; "
            f"printf 'before {head}'; sleep 0.5; printf '{tail} after\\n'; "
            f"echo 'err {SECRET}' >&2; "
            f"printf 'ends with {head}'"
        )
        client = processes.start_ssh_client(
            f"{user.username}:{target.name}@localhost",
            "-p",
            str(wg.ssh_port),
            *common_args,
            command,
            password="123",
            stderr=subprocess.PIPE,
        )
        stdout, stderr = client.communicate(timeout=timeout)
        assert client.returncode == 0, stderr
        out = stdout.decode()
        assert SECRET.encode() not in stdout
        assert SECRET.encode() not in stderr
        assert f"whole {DB}\n" in out
        assert f"before {DB} after\n" in out
        assert f"err {DB}" in stderr.decode()
        # A tail that could still have become the value is released at the end
        assert out.endswith(f"ends with {head}")

        # The recording holds the masked output
        recorded = _recorded(url)
        assert SECRET.encode() not in recorded
        assert DB.encode() in recorded

        # So do the logs: the exec request names the command, masked
        logs = _logs_with(call, "SshExecRequested1", DB)
        assert logs, "the exec request is not in the log"
        assert SECRET not in logs
        assert SECRET not in _log(wg)

    def test_a_replacement_text(
        self, processes: ProcessManager, timeout, wg_c_ed25519_pubkey
    ):
        wg = processes.start_wg()
        wait_port(wg.http_port, recv=False)
        wait_port(wg.ssh_port)
        url = f"https://localhost:{wg.http_port}"
        call = _caller(wg)
        other = "Other-Secret-Value-987654"
        short = "abcd1234"

        # Refused: characters, length, a registered value inside
        for replacement in ["<a b>", "\x1b[2J", "a\nb", "x" * 33]:
            resp = call(
                "POST",
                "/masked-secrets",
                json={"name": "bad", "values": [SECRET], "replacement": replacement},
            )
            assert resp.status_code == 400, (replacement, resp.text)
        resp = call(
            "POST",
            "/masked-secrets",
            json={"name": "short", "values": [short], "replacement": "<short-key>"},
        )
        assert resp.status_code == 201, resp.text
        short_id = resp.json()["id"]
        resp = call(
            "POST",
            "/masked-secrets",
            json={"name": "db", "values": [SECRET], "replacement": f"<{short}>"},
        )
        assert resp.status_code == 400, resp.text
        assert short not in resp.text

        resp = call(
            "POST",
            "/masked-secrets",
            json={"name": "db", "values": [SECRET], "replacement": "<db-pw>"},
        )
        assert resp.status_code == 201, resp.text
        created = resp.json()
        assert created["replacement"] == "<db-pw>"
        assert SECRET not in resp.text
        resp = call("POST", "/masked-secrets", json={"name": "other", "values": [other]})
        assert resp.status_code == 201, resp.text
        listed = {s["name"]: s["replacement"] for s in call("GET", "/masked-secrets").json()}
        assert listed == {"db": "<db-pw>", "other": None, "short": "<short-key>"}

        user, target = setup_user_and_target(processes, wg, wg_c_ed25519_pubkey)

        def run(command):
            client = processes.start_ssh_client(
                f"{user.username}:{target.name}@localhost",
                "-p",
                str(wg.ssh_port),
                *common_args,
                command,
                password="123",
                stderr=subprocess.PIPE,
            )
            stdout, stderr = client.communicate(timeout=timeout)
            assert client.returncode == 0, stderr
            return stdout.decode()

        head, tail = SECRET[:9], SECRET[9:]
        out = run(
            f"echo 'one {SECRET}'; "
            f"printf 'split {head}'; sleep 0.5; printf '{tail}{SECRET} end\n'; "
            f"echo 'mixed {SECRET}{other}'; "
            f"echo 'none {other}'"
        )
        assert SECRET not in out and other not in out
        assert "one <db-pw>\n" in out
        assert "split <db-pw> end\n" in out
        assert f"mixed {MARKER}\n" in out
        assert "none [OTHER]\n" in out
        recorded = _recorded(url)
        assert SECRET.encode() not in recorded
        assert b"one <db-pw>" in recorded
        logs = _logs_with(call, "SshExecRequested1", "one <db-pw>")
        assert logs, "the exec request is not in the log"
        assert SECRET not in logs

        # The change is audited with the text; an update without one clears it
        resp = call("PUT", f"/masked-secrets/{created['id']}", json={"name": "db"})
        assert resp.status_code == 200, resp.text
        assert resp.json()["replacement"] is None
        assert _logs_with(call, "MaskedSecret", "<db-pw>"), "no audit entry with the text"
        assert f"one {DB}\n" in run(f"echo 'one {SECRET}'")

        # Refused: a replacement text holding the secret's own new value, and
        # a new value that an existing replacement text holds
        resp = call(
            "PUT",
            f"/masked-secrets/{short_id}",
            json={
                "name": "short",
                "add_values": ["short-xyz"],
                "replacement": "<short-xyz>",
            },
        )
        assert resp.status_code == 400, resp.text
        resp = call("POST", "/masked-secrets", json={"name": "s2", "values": ["short-key"]})
        assert resp.status_code == 400, resp.text

    def test_several_values_under_one_name(
        self, processes: ProcessManager, timeout, wg_c_ed25519_pubkey
    ):
        wg = processes.start_wg()
        wait_port(wg.http_port, recv=False)
        wait_port(wg.ssh_port)
        call = _caller(wg)
        first, second = "Wifi-Main-Value-0001", "Wifi-Guest-Value-0002"

        # The same value twice counts once; one held already is not added
        resp = call("POST", "/masked-secrets", json={"name": "wifi", "values": [first, first]})
        assert resp.status_code == 201, resp.text
        secret = resp.json()
        assert len(secret["values"]) == 1
        resp = call(
            "PUT",
            f"/masked-secrets/{secret['id']}",
            json={"name": "wifi", "add_values": [second, first]},
        )
        assert resp.status_code == 200, resp.text
        values = resp.json()["values"]
        assert len(values) == 2
        assert first not in resp.text and second not in resp.text

        user, target = setup_user_and_target(processes, wg, wg_c_ed25519_pubkey)

        def run(command):
            client = processes.start_ssh_client(
                f"{user.username}:{target.name}@localhost",
                "-p",
                str(wg.ssh_port),
                *common_args,
                command,
                password="123",
                stderr=subprocess.PIPE,
            )
            stdout, stderr = client.communicate(timeout=timeout)
            assert client.returncode == 0, stderr
            return stdout.decode()

        # Every value is replaced by the name, and a run of them is one run
        out = run(f"echo 'a {first}'; echo 'b {second}'; echo 'c {first}{second}'")
        assert first not in out and second not in out
        assert "a [WIFI]\nb [WIFI]\nc [WIFI]\n" in out

        # While both are registered, neither reaches the logs: the server's
        # log holds this session (masked), and no value
        logs = _logs_with(call, "SshExecRequested1", "c [WIFI]")
        assert logs, "the exec request is not in the log"
        assert first not in logs and second not in logs
        assert _eventually(lambda: "c [WIFI]" in _log(wg)), "the session is not in the server log"
        assert first not in _log(wg) and second not in _log(wg)
        logs = _logs_with(call, "MaskedSecret", "values_added")
        assert logs, "no audit entry with the values added"
        assert first not in logs and second not in logs

        # Refused: no value left, more than five
        resp = call(
            "PUT",
            f"/masked-secrets/{secret['id']}",
            json={"name": "wifi", "remove_values": [v["id"] for v in values]},
        )
        assert resp.status_code == 400, resp.text
        resp = call(
            "PUT",
            f"/masked-secrets/{secret['id']}",
            json={"name": "wifi", "add_values": [f"more-value-{i:04}" for i in range(4)]},
        )
        assert resp.status_code == 400, resp.text

        # The oldest value removed is no longer masked; the other still is
        resp = call(
            "PUT",
            f"/masked-secrets/{secret['id']}",
            json={"name": "wifi", "remove_values": [values[0]["id"]]},
        )
        assert resp.status_code == 200, resp.text
        assert [v["id"] for v in resp.json()["values"]] == [values[1]["id"]]
        assert f"d {first} [WIFI]\n" in run(f"echo 'd {first} {second}'")

        # The audit counts the values, and never shows one
        logs = _logs_with(call, "MaskedSecret", "values_removed")
        assert logs, "no audit entry with the values removed"
        assert first not in logs and second not in logs
        # The value still registered stays out of the server's log; the one
        # removed is no longer masked, so the later session shows it there
        assert _eventually(lambda: f"d {first} [WIFI]" in _log(wg)), "the session is not in the server log"
        assert second not in _log(wg)

    def test_a_role_can_show_the_values_to_the_client_only(
        self, processes: ProcessManager, timeout, wg_c_ed25519_pubkey
    ):
        wg = processes.start_wg()
        wait_port(wg.http_port, recv=False)
        wait_port(wg.ssh_port)
        url = f"https://localhost:{wg.http_port}"
        call = _caller(wg)
        resp = call("POST", "/masked-secrets", json={"name": "db", "values": [SECRET]})
        assert resp.status_code == 201, resp.text

        user, target = setup_user_and_target(processes, wg, wg_c_ed25519_pubkey)
        with admin_client(url) as api:
            (role,) = api.get_target_roles(target.id)

        def unmasked(flag):
            with admin_client(url) as api:
                api.update_role_commands(
                    role.id,
                    sdk.RoleCommandsView(
                        any_command=True, secrets_unmasked=flag, command_ids=[]
                    ),
                )

        def run(word):
            client = processes.start_ssh_client(
                f"{user.username}:{target.name}@localhost",
                "-p",
                str(wg.ssh_port),
                *common_args,
                f"echo '{word} {SECRET}'",
                password="123",
                stderr=subprocess.PIPE,
            )
            stdout, stderr = client.communicate(timeout=timeout)
            assert client.returncode == 0, stderr
            return stdout.decode()

        # The role turns masking off: the client gets the value as it is...
        unmasked(True)
        assert f"shown {SECRET}\n" in run("shown")
        # ...while the recording and the logs of the same session keep it masked
        recorded = _recorded(url)
        assert SECRET.encode() not in recorded
        assert f"shown {DB}".encode() in recorded
        logs = _logs_with(call, "SshExecRequested1", f"shown {DB}")
        assert logs, "the exec request is not in the log"
        assert SECRET not in logs
        assert SECRET not in _log(wg)

        # With the flag off again, a new channel is masked
        unmasked(False)
        out = run("hidden")
        assert SECRET not in out
        assert f"hidden {DB}\n" in out


def _recording(url):
    with admin_client(url) as api:
        return _find_completed_terminal_recording(api)


def _recorded(url):
    """The bytes of the latest completed terminal recording"""
    recording = _eventually(lambda: _recording(url))
    assert recording is not None, "no completed terminal recording"
    data = requests.get(
        f"{url}/@warpgate/admin/api/recordings/{recording.id}/data",
        headers=HEADERS,
        verify=False,
    ).text
    return b"".join(
        base64.b64decode(item.get("data") or item.get("snapshot") or "")
        for item in map(json.loads, filter(None, data.splitlines()))
    )
