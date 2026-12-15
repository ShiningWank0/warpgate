"""`http.target_listen`: HTTP targets not bound to a host name are served on
a listener of their own, which serves nothing of Warpgate's."""

from uuid import uuid4

import pytest
import requests

from .api_client import admin_client, sdk
from .approval_util import create_password_user
from .conftest import ProcessManager
from .test_http_common import *  # noqa
from .test_http_user_auth_oidc import _create_echo_target, _resolve_hosts_to_localhost
from .util import alloc_port, wait_port

NAVIGATION = {"Accept": "text/html,application/xhtml+xml,*/*;q=0.8"}
# The session cookie is scoped to `external_host` and its subdomains
CONTROL_PLANE = "warpgate.acme.inc"
BOUND_HOST = f"bound.{CONTROL_PLANE}"


def _encode_all(value):
    """Percent-encodes everything but ASCII letters and digits, as the
    login redirect's `next` is encoded"""
    return "".join(
        chr(b) if chr(b).isascii() and chr(b).isalnum() else f"%{b:02X}"
        for b in value.encode()
    )


@pytest.fixture(scope="module")
def wg(processes: ProcessManager):
    target_port = alloc_port()
    wg = processes.start_wg(
        config_patch={
            "external_host": CONTROL_PLANE,
            "http": {"target_listen": f"0.0.0.0:{target_port}"},
        }
    )
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    wait_port(target_port, for_process=wg.process, recv=False)
    wg.target_port = target_port
    with _resolve_hosts_to_localhost(CONTROL_PLANE, BOUND_HOST):
        yield wg


@pytest.fixture(scope="module")
def setup(wg, echo_server_port):
    with admin_client(f"https://{CONTROL_PLANE}:{wg.http_port}") as api:
        user, role = create_password_user(api)
        unbound = _create_echo_target(api, echo_server_port, role.id)
        bound = _create_echo_target(
            api, echo_server_port, role.id, external_host=BOUND_HOST
        )
    return dict(user=user, unbound=unbound, bound=bound)


def _session():
    session = requests.Session()
    session.verify = False
    return session


def _login(wg, setup):
    session = _session()
    resp = session.post(
        f"https://{CONTROL_PLANE}:{wg.http_port}/@warpgate/api/auth/login",
        json={"username": setup["user"].username, "password": "123"},
    )
    assert resp.status_code // 100 == 2, resp.text
    return session


class TestHTTPTargetListener:
    def test_no_warpgate_routes(self, wg, setup):
        session = _login(wg, setup)
        for path in [
            "/@warpgate",
            "/@warpgate/",
            "/@warpgate/api/info",
            "/@warpgate/admin",
            "/_warpgate/api/info",
        ]:
            resp = session.get(
                f"https://{CONTROL_PLANE}:{wg.target_port}{path}",
                headers=NAVIGATION,
                allow_redirects=False,
            )
            assert resp.status_code == 404, path

    def test_unauthenticated_goes_to_main_login(self, wg, setup):
        path = f"/some/path?warpgate-target={setup['unbound'].name}"
        resp = _session().get(
            f"https://{CONTROL_PLANE}:{wg.target_port}{path}",
            headers=NAVIGATION,
            allow_redirects=False,
        )
        assert resp.status_code == 307
        assert resp.headers["location"] == (
            f"https://{CONTROL_PLANE}:{wg.http_port}/@warpgate#/login?next="
            + _encode_all(path)
        )

        # Not a navigation: no redirect
        resp = _session().get(
            f"https://{CONTROL_PLANE}:{wg.target_port}{path}", allow_redirects=False
        )
        assert resp.status_code == 401

    def test_unbound_target_served_on_target_listener(self, wg, setup):
        session = _login(wg, setup)
        path = f"/some/path?warpgate-target={setup['unbound'].name}&a=b"

        # The main listener sends it to the target listener
        resp = session.get(
            f"https://{CONTROL_PLANE}:{wg.http_port}{path}", allow_redirects=False
        )
        assert resp.status_code == 307
        assert resp.headers["location"] == f"https://{CONTROL_PLANE}:{wg.target_port}{path}"

        resp = session.get(
            f"https://{CONTROL_PLANE}:{wg.target_port}{path}", allow_redirects=False
        )
        assert resp.status_code == 200, resp.text
        assert resp.json()["path"] == "/some/path"

    def test_bound_target_stays_on_main_listener(self, wg, setup):
        session = _login(wg, setup)

        resp = session.get(
            f"https://{BOUND_HOST}:{wg.http_port}/some/path",
            allow_redirects=False,
        )
        assert resp.status_code == 200, resp.text
        assert resp.json()["path"] == "/some/path"

        # Not on the target listener: it sends the browser to the target list
        resp = session.get(
            f"https://{BOUND_HOST}:{wg.target_port}/some/path",
            headers=NAVIGATION,
            allow_redirects=False,
        )
        assert resp.status_code == 307
        assert (
            resp.headers["location"]
            == f"https://{BOUND_HOST}:{wg.http_port}/@warpgate"
        )

    def test_target_listener_origin_is_refused_on_main(self, wg, setup):
        session = _login(wg, setup)
        resp = session.post(
            f"https://{CONTROL_PLANE}:{wg.http_port}/@warpgate/api/profile/credentials/password",
            json={"password": f"x-{uuid4()}"},
            headers={"Origin": f"https://{CONTROL_PLANE}:{wg.target_port}"},
        )
        assert resp.status_code == 401

    def test_main_pages_refuse_framing_by_other_origins(self, wg, setup):
        resp = _session().get(f"https://{CONTROL_PLANE}:{wg.http_port}/@warpgate")
        assert resp.status_code == 200
        assert "frame-ancestors 'self'" in resp.headers["content-security-policy"]
        assert resp.headers["x-frame-options"] == "SAMEORIGIN"

    def test_ports_in_server_info(self, wg, setup):
        session = _login(wg, setup)
        info = session.get(
            f"https://{CONTROL_PLANE}:{wg.http_port}/@warpgate/api/info"
        ).json()
        assert info["ports"]["http_targets"] == wg.target_port
