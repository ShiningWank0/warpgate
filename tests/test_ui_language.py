"""The web UI language each user saves for themselves (fork addition).

A user writes only their own choice; nobody else, administrators included,
can read or set it through the API. Agent credentials are refused.
"""

from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

import requests

from .api_client import admin_client, sdk
from .approval_util import create_password_user, grant_admin_role
from .conftest import WarpgateProcess

ADMIN_TOKEN = {"X-Warpgate-Token": "token-value"}
SCHEMAS = Path(__file__).parent.parent / "warpgate-web" / "src"


def _logged_in(url, username, password="123"):
    session = requests.Session()
    session.verify = False
    response = session.post(
        f"{url}/@warpgate/api/auth/login",
        json={"username": username, "password": password},
    )
    assert response.status_code // 100 == 2, response.text
    return session


def _put(client, url, body, headers=None):
    return client.put(
        f"{url}/@warpgate/api/profile/ui-language",
        json=body,
        headers=headers,
        verify=False,
    )


def _language(session, url):
    info = session.get(f"{url}/@warpgate/api/info")
    assert info.status_code == 200, info.text
    return info.json().get("ui_language")


class Test:
    def test_own_language_only(self, shared_wg: WarpgateProcess):
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            alice, _ = create_password_user(api)
            bob, _ = create_password_user(api)
            boss, _ = create_password_user(api)
        grant_admin_role(url, boss.id, users_edit=True, config_edit=True)

        alice_session = _logged_in(url, alice.username)
        bob_session = _logged_in(url, bob.username)

        # No choice yet
        assert _language(alice_session, url) is None

        resp = _put(alice_session, url, {"language": "ja"})
        assert resp.status_code == 200, resp.text
        assert resp.json() == {"language": "ja"}
        assert _language(alice_session, url) == "ja"
        # Another user's choice is untouched and not shown
        assert _language(bob_session, url) is None

        # Only `en` and `ja`, exactly
        for body in [
            {"language": "fr"},
            {"language": "JA"},
            {"language": "ja-JP"},
            {"language": ""},
            {"language": None},
            {},
        ]:
            resp = _put(alice_session, url, body)
            assert resp.status_code == 400, (body, resp.status_code)
        assert _language(alice_session, url) == "ja"

        # The request cannot name a user: the session decides whose row it is
        resp = _put(bob_session, url, {"language": "en", "user_id": alice.id})
        assert resp.status_code == 200, resp.text
        assert _language(alice_session, url) == "ja"
        assert _language(bob_session, url) == "en"

        # An administrator signed in sets their own choice only
        boss_session = _logged_in(url, boss.username)
        resp = _put(boss_session, url, {"language": "ja", "user_id": bob.id})
        assert resp.status_code == 200, resp.text
        assert _language(boss_session, url) == "ja"
        assert _language(bob_session, url) == "en"
        # ...and the admin API has no way to set anyone's
        for method, path in [
            ("PUT", f"/users/{bob.id}/ui-language"),
            ("PUT", "/profile/ui-language"),
            ("PUT", "/ui-language"),
        ]:
            for client in (boss_session, requests):
                resp = client.request(
                    method,
                    f"{url}/@warpgate/admin/api{path}",
                    json={"language": "ja"},
                    headers=ADMIN_TOKEN,
                    verify=False,
                )
                assert resp.status_code in (404, 405), (path, resp.status_code)
        admin_schema = (SCHEMAS / "admin" / "lib" / "openapi-schema.json").read_text()
        assert "ui-language" not in admin_schema
        assert "UiLanguage" not in admin_schema
        assert _language(bob_session, url) == "en"

        # The admin token is no user
        resp = _put(requests, url, {"language": "ja"}, headers=ADMIN_TOKEN)
        assert resp.status_code in (401, 403), resp.status_code

        # Not signed in
        resp = _put(requests, url, {"language": "ja"})
        assert resp.status_code == 401
        info = requests.get(f"{url}/@warpgate/api/info", verify=False).json()
        assert info.get("ui_language") is None

        # A user API token works like the other /profile endpoints
        expiry = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        token = alice_session.post(
            f"{url}/@warpgate/api/profile/api-tokens",
            json={"label": "ui-language", "expiry": expiry},
        ).json()["secret"]
        resp = _put(requests, url, {"language": "en"}, headers={"X-Warpgate-Token": token})
        assert resp.status_code == 200, resp.text
        assert _language(alice_session, url) == "en"

    def test_choice_goes_with_the_user(self, shared_wg: WarpgateProcess):
        url = f"https://localhost:{shared_wg.http_port}"
        name = f"user-{uuid4()}"
        with admin_client(url) as api:
            first = api.create_user(sdk.CreateUserRequest(username=name))
            api.create_password_credential(first.id, sdk.NewPasswordCredential(password="123"))
        session = _logged_in(url, name)
        assert _put(session, url, {"language": "ja"}).status_code == 200

        with admin_client(url) as api:
            api.delete_user(first.id)
            second = api.create_user(sdk.CreateUserRequest(username=name))
            api.create_password_credential(second.id, sdk.NewPasswordCredential(password="123"))
        # A new user of the same name starts without a choice
        assert _language(_logged_in(url, name), url) is None

    def test_agent_credentials_are_refused(self, shared_wg: WarpgateProcess):
        url = f"https://localhost:{shared_wg.http_port}"
        admin_api = f"{url}/@warpgate/admin/api"
        resp = requests.post(
            f"{admin_api}/agents",
            json={"username": f"agent-{uuid4().hex[:8]}"},
            headers=ADMIN_TOKEN,
            verify=False,
        )
        assert resp.status_code == 201, resp.text
        agent = resp.json()
        expiry = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        resp = requests.post(
            f"{admin_api}/agents/{agent['id']}/credentials",
            json={"label": "e2e", "expiry": expiry},
            headers=ADMIN_TOKEN,
            verify=False,
        )
        assert resp.status_code == 201, resp.text
        token = resp.json()["secret"]

        resp = _put(requests, url, {"language": "ja"}, headers={"X-Warpgate-Token": token})
        assert resp.status_code == 403, resp.status_code
