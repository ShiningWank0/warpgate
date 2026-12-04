"""This fork has no usage reporting: an installation whose database still
says yes to it sends nothing, and the API no longer knows the setting."""

import http.server
import threading
import time

import requests

from .conftest import ProcessManager
from .util import open_wg_sqlite_db, wait_port

# The removed reporter started 30 seconds after start-up
WAIT_SECONDS = 40


class _Recorder(http.server.BaseHTTPRequestHandler):
    requests: list = []

    def _record(self):
        type(self).requests.append(f"{self.command} {self.path}")
        self.send_response(502)
        self.end_headers()

    do_GET = do_POST = do_PUT = do_CONNECT = _record

    def log_message(self, *args):
        pass


def test_stored_consent_sends_nothing(processes: ProcessManager, timeout):
    recorder = type("Recorder", (_Recorder,), {"requests": []})
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), recorder)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    address = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        wg = processes.start_wg(
            env={
                # Where the removed reporter could be pointed, and a proxy
                # for every other outgoing HTTP(S) request
                "WARPGATE_ANALYTICS_ENDPOINT": address,
                "HTTP_PROXY": address,
                "HTTPS_PROXY": address,
                "NO_PROXY": "",
            },
        )
        wait_port(wg.http_port, for_process=wg.process, recv=False, timeout=timeout)

        # As left by an earlier version on which reporting was switched on
        with open_wg_sqlite_db(wg.config_path) as db:
            db.execute(
                "UPDATE parameters SET analytics_consent = 'On', analytics_normal = 1"
            )

        session = requests.Session()
        session.verify = False
        session.headers["X-Warpgate-Token"] = "token-value"
        url = f"https://localhost:{wg.http_port}/@warpgate"

        parameters = session.get(f"{url}/admin/api/parameters")
        assert parameters.status_code == 200
        assert not any("analytics" in key for key in parameters.json())
        info = session.get(f"{url}/api/info")
        assert info.status_code == 200
        assert not any("analytics" in key for key in info.json())

        # Older clients may still send the setting; it changes nothing
        response = session.put(
            f"{url}/admin/api/parameters",
            json={"analytics_consent": "On", "analytics_normal": True},
        )
        assert response.status_code == 201
        assert (
            session.get(f"{url}/admin/api/parameters/analytics-preview?normal=true")
            .status_code
            in {404, 405}
        )

        time.sleep(WAIT_SECONDS)
        assert wg.process.poll() is None
        # The cloud metadata check behind /api/info is not usage reporting
        assert [r for r in recorder.requests if "169.254.169.254" not in r] == []
    finally:
        server.shutdown()
