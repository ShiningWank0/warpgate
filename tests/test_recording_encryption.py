"""Session recordings encrypted to a registered age X25519 public key.

The key is the public half of the published sample under
`recording-encryption-sample/`: no key is made here. The private half is not
used, since there is no age implementation in the test environment; the Rust
tests decrypt what the writer produces.
"""

import hashlib
import io
import json
import tarfile
import time
from pathlib import Path

import requests

from .conftest import ProcessManager
from .test_ssh_proto import common_args, setup_user_and_target
from .util import wait_port

HEADERS = {"X-Warpgate-Token": "token-value"}
SAMPLE = Path(__file__).parent / "recording-encryption-sample"
KIND = "age-x25519"
AGE_HEADER = b"age-encryption.org/v1\n-> X25519 "
# Printed by the shell from two halves, so that the command line (which the
# audit log keeps) does not hold it
MARKER = "recording-encryption-marker-7f3a91"
PRINT_MARKER = f"printf '%s%s\\n' {MARKER[:16]} {MARKER[16:]}"


def _api(url, method, path, **kwargs):
    return requests.request(
        method,
        f"{url}/@warpgate/admin/api{path}",
        headers=HEADERS,
        verify=False,
        **kwargs,
    )


def _completed_terminal_recording(url):
    sessions = _api(url, "get", "/sessions").json()["items"]
    for session in sorted(sessions, key=lambda s: s["started"], reverse=True):
        for recording in _api(url, "get", f"/sessions/{session['id']}/recordings").json():
            if recording["kind"] == "Terminal" and recording.get("ended"):
                return recording
    return None


def _eventually(fn, seconds=30):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = fn()
        if value is not None:
            return value
        time.sleep(0.5)
    return None


class Test:
    def test_switch_needs_a_key(self, processes: ProcessManager, timeout):
        wg = processes.start_wg()
        wait_port(wg.http_port, recv=False)
        url = f"https://localhost:{wg.http_port}"

        state = _api(url, "get", "/recording-encryption").json()
        assert state["enabled"] is False
        assert state["keys"] == []

        resp = _api(url, "put", "/recording-encryption", json={"enabled": True})
        assert resp.status_code == 400, resp.text

        # Other key types are refused
        for other in ["age1pq1" + "q" * 58, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA"]:
            resp = _api(
                url,
                "post",
                "/recording-keys",
                json={"kind": KIND, "label": "other", "public_key": other},
            )
            assert resp.status_code == 400, resp.text

        recipient = (SAMPLE / "recipient.txt").read_text().strip()
        resp = _api(
            url,
            "post",
            "/recording-keys",
            json={"kind": KIND, "label": "sample", "public_key": recipient},
        )
        assert resp.status_code == 201, resp.text
        key = resp.json()
        assert key["fingerprint"] == hashlib.sha256(recipient.encode()).hexdigest()

        resp = _api(
            url,
            "post",
            "/recording-keys",
            json={"kind": KIND, "label": "again", "public_key": recipient},
        )
        assert resp.status_code == 409, resp.text

        resp = _api(url, "put", "/recording-encryption", json={"enabled": True})
        assert resp.status_code == 200, resp.text
        assert resp.json()["enabled"] is True

        resp = _api(url, "delete", f"/recording-keys/{key['id']}")
        assert resp.status_code == 409, resp.text

        resp = _api(url, "put", "/recording-encryption", json={"enabled": False})
        assert resp.status_code == 200, resp.text
        resp = _api(url, "delete", f"/recording-keys/{key['id']}")
        assert resp.status_code == 204, resp.text

    def test_ssh_recording_is_encrypted(
        self,
        processes: ProcessManager,
        timeout,
        wg_c_ed25519_pubkey,
    ):
        wg = processes.start_wg()
        wait_port(wg.http_port, recv=False)
        url = f"https://localhost:{wg.http_port}"

        recipient = (SAMPLE / "recipient.txt").read_text().strip()
        resp = _api(
            url,
            "post",
            "/recording-keys",
            json={"kind": KIND, "label": "sample", "public_key": recipient},
        )
        assert resp.status_code == 201, resp.text
        resp = _api(url, "put", "/recording-encryption", json={"enabled": True})
        assert resp.status_code == 200, resp.text

        user, ssh_target = setup_user_and_target(processes, wg, wg_c_ed25519_pubkey)
        ssh_client = processes.start_ssh_client(
            f"{user.username}:{ssh_target.name}@localhost",
            "-p",
            str(wg.ssh_port),
            "-tt",
            *common_args,
            PRINT_MARKER,
            password="123",
        )
        output, _ = ssh_client.communicate(timeout=timeout)
        assert ssh_client.returncode == 0
        assert MARKER.encode() in output

        recording = _eventually(lambda: _completed_terminal_recording(url))
        assert recording is not None, "no completed terminal recording"
        encryption = json.loads(recording["encryption"])
        assert encryption["format"] == "age-v1"
        assert encryption["kind"] == KIND
        assert encryption["fingerprints"] == [hashlib.sha256(recipient.encode()).hexdigest()]

        for name in ["data", "index"]:
            resp = _api(url, "get", f"/recordings/{recording['id']}/{name}")
            assert resp.status_code == 200, resp.text
            assert resp.headers["content-type"] == "application/x-tar"
            assert f".{name}.ndjson.tar" in resp.headers["content-disposition"]
            assert MARKER.encode() not in resp.content
            # A finished archive of age segments, numbered from 1
            with tarfile.open(fileobj=io.BytesIO(resp.content)) as archive:
                members = archive.getmembers()
                assert [m.name for m in members] == [
                    f"{name}.ndjson.{n:08}.age" for n in range(1, len(members) + 1)
                ]
                for member in members:
                    assert member.isfile()
                    segment = archive.extractfile(member).read()
                    assert segment.startswith(AGE_HEADER), segment[:64]

        files = [
            path
            for path in (wg.config_path.parent / "data/recordings").rglob("*")
            if path.is_file()
        ]
        assert files, "no recording files on disk"
        for path in files:
            content = path.read_bytes()
            assert content[257:263] == b"ustar\x00", path
            assert content[512:].startswith(AGE_HEADER), path
            assert MARKER.encode() not in content, path
