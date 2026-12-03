"""Appearance marks (fork addition): who may set them, which values are
accepted, and what a signed-in user can read through the gateway API.

The gateway must reveal marks only for the caller's own user and for targets
the caller can already see; anything else would leak the existence of
targets, users or roles.
"""

from uuid import uuid4

import requests

from .api_client import admin_client, sdk
from .approval_util import create_http_target, create_password_user, grant_admin_role
from .conftest import WarpgateProcess

ADMIN_TOKEN = {"X-Warpgate-Token": "token-value"}


def _logged_in(url, username, password="123"):
    session = requests.Session()
    session.verify = False
    response = session.post(
        f"{url}/@warpgate/api/auth/login",
        json={"username": username, "password": password},
    )
    assert response.status_code // 100 == 2, response.text
    return session


def _strip(mark):
    """A mark without its empty parts"""
    return {k: v for k, v in (mark or {}).items() if v is not None}


def _put(client, url, kind, object_id, body, headers=None):
    return client.put(
        f"{url}/@warpgate/admin/api/appearance-marks/{kind}/{object_id}",
        json=body,
        headers=headers,
        verify=False,
    )


class Test:
    def test_marks_are_validated_scoped_and_permissioned(
        self, shared_wg: WarpgateProcess
    ):
        url = f"https://localhost:{shared_wg.http_port}"
        admin = requests.Session()
        admin.headers.update(ADMIN_TOKEN)
        admin.verify = False

        with admin_client(url) as api:
            alice, alice_role = create_password_user(api)
            bob, bob_role = create_password_user(api)
            mine = create_http_target(api, alice_role, 1, require_approval=False)
            theirs = create_http_target(api, bob_role, 1, require_approval=False)
            unmarked = create_http_target(api, alice_role, 1, require_approval=False)

        # Setting, by a full administrator
        for kind, object_id, body in [
            ("users", alice.id, {"color": "blue", "icon": "user-tie"}),
            ("users", bob.id, {"color": "red", "icon": "robot"}),
            ("roles", alice_role.id, {"color": "green"}),
            ("targets", mine.id, {"color": "teal", "icon": "database"}),
            ("targets", theirs.id, {"color": "pink", "icon": "server"}),
        ]:
            resp = _put(admin, url, kind, object_id, body)
            assert resp.status_code == 200, (kind, resp.text)
            assert _strip(resp.json()) == body

        # Values outside the fixed lists, and icons on roles, are refused
        for kind, object_id, body in [
            ("users", alice.id, {"color": "magenta"}),
            ("users", alice.id, {"color": "#ff0000"}),
            ("users", alice.id, {"color": "Blue"}),
            ("users", alice.id, {"icon": "fa-server"}),
            ("users", alice.id, {"icon": "<svg/>"}),
            ("users", alice.id, {"colour": "red"}),
            ("targets", mine.id, {"icon": "server", "style": "x"}),
            ("roles", alice_role.id, {"icon": "server"}),
        ]:
            resp = _put(admin, url, kind, object_id, body)
            assert resp.status_code == 400, (kind, body, resp.status_code)

        # Unknown objects, and ids of the wrong kind
        assert _put(admin, url, "targets", str(uuid4()), {"color": "red"}).status_code == 404
        assert _put(admin, url, "users", mine.id, {"color": "red"}).status_code == 404
        assert _put(admin, url, "roles", alice.id, {"color": "red"}).status_code == 404

        # A refused request changed nothing
        listed = admin.get(f"{url}/@warpgate/admin/api/appearance-marks").json()
        assert {e["id"]: e for e in listed["users"]}[alice.id]["color"] == "blue"
        assert {e["id"] for e in listed["roles"]} >= {alice_role.id}
        assert {e["id"] for e in listed["targets"]} >= {mine.id, theirs.id}
        assert unmarked.id not in {e["id"] for e in listed["targets"]}

        # The gateway shows a user their own mark and their own targets' marks only
        alice_session = _logged_in(url, alice.username)
        own = alice_session.get(f"{url}/@warpgate/api/appearance-marks")
        assert own.status_code == 200, own.text
        own = own.json()
        assert _strip(own["user"]) == {"color": "blue", "icon": "user-tie"}
        assert [_strip(t) for t in own["targets"]] == [
            {"id": mine.id, "name": mine.name, "color": "teal", "icon": "database"}
        ]
        assert set(own) == {"user", "targets"}
        text = alice_session.get(f"{url}/@warpgate/api/appearance-marks").text
        for hidden in (theirs.id, theirs.name, bob.id, bob.username, alice_role.id):
            assert hidden not in text

        # Losing access to a target hides its mark
        with admin_client(url) as api:
            api.delete_user_role(alice.id, alice_role.id)
        own = alice_session.get(f"{url}/@warpgate/api/appearance-marks").json()
        assert own["targets"] == []
        assert _strip(own["user"]) == {"color": "blue", "icon": "user-tie"}
        with admin_client(url) as api:
            api.add_user_role(alice.id, alice_role.id)

        # An admin token is no user and sees no targets, as in GET /targets
        resp = admin.get(f"{url}/@warpgate/api/appearance-marks")
        assert resp.status_code == 200
        assert _strip(resp.json()) == {"targets": []}

        # Not signed in: refused
        anonymous = requests.get(f"{url}/@warpgate/api/appearance-marks", verify=False)
        assert anonymous.status_code == 401

        # A user who is no administrator can neither read nor set admin marks
        assert alice_session.get(
            f"{url}/@warpgate/admin/api/appearance-marks"
        ).status_code in (401, 403)
        resp = _put(alice_session, url, "users", alice.id, {"color": "red"})
        assert resp.status_code in (401, 403)
        resp = _put(alice_session, url, "targets", mine.id, {"color": "red"})
        assert resp.status_code in (401, 403)

        # Setting needs the permission that editing the object needs
        with admin_client(url) as api:
            target_editor, _ = create_password_user(api)
        grant_admin_role(url, target_editor.id, targets_edit=True)
        editor = _logged_in(url, target_editor.username)
        assert editor.get(f"{url}/@warpgate/admin/api/appearance-marks").status_code == 200
        assert _put(editor, url, "targets", mine.id, {"color": "orange"}).status_code == 200
        assert _put(editor, url, "users", bob.id, {"color": "orange"}).status_code == 403
        assert _put(editor, url, "roles", bob_role.id, {"color": "orange"}).status_code == 403

        with admin_client(url) as api:
            role_editor, _ = create_password_user(api)
            user_editor, _ = create_password_user(api)
        grant_admin_role(url, role_editor.id, access_roles_edit=True)
        grant_admin_role(url, user_editor.id, users_edit=True)
        roles_only = _logged_in(url, role_editor.username)
        assert _put(roles_only, url, "roles", bob_role.id, {"color": "gray"}).status_code == 200
        assert _put(roles_only, url, "targets", mine.id, {"color": "gray"}).status_code == 403
        users_only = _logged_in(url, user_editor.username)
        assert _put(users_only, url, "users", bob.id, {"color": "gray"}).status_code == 200
        assert _put(users_only, url, "targets", mine.id, {"color": "gray"}).status_code == 403
        # ...and, for users, the same rank check as editing them: an admin
        # with more permissions is out of reach
        assert _put(users_only, url, "users", target_editor.id, {"color": "gray"}).status_code == 403

        # An empty mark removes it
        assert _put(admin, url, "targets", mine.id, {}).status_code == 200
        own = alice_session.get(f"{url}/@warpgate/api/appearance-marks").json()
        assert own["targets"] == []

        # Deleting an object removes its mark
        assert _put(admin, url, "targets", unmarked.id, {"color": "red"}).status_code == 200
        with admin_client(url) as api:
            api.delete_target(unmarked.id)
            api.delete_user(bob.id)
        listed = admin.get(f"{url}/@warpgate/admin/api/appearance-marks").json()
        assert unmarked.id not in {e["id"] for e in listed["targets"]}
        assert bob.id not in {e["id"] for e in listed["users"]}
