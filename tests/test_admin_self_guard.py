"""Administrators cannot remove their own admin standing, and nobody removes the last
user holding every admin permission.

Each test starts its own PostgreSQL-backed instance: the last-administrator rule
depends on who holds the built-in role, and on PostgreSQL the guard serialises
concurrent removals with a row lock that SQLite does not need.
"""

import threading
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
import requests

from .api_client import admin_client, sdk
from .conftest import ProcessManager, WarpgateProcess
from .util import wait_port

ROLE_FIELDS = [
    "targets_create",
    "targets_edit",
    "targets_delete",
    "users_create",
    "users_edit",
    "users_delete",
    "access_roles_create",
    "access_roles_edit",
    "access_roles_delete",
    "access_roles_assign",
    "sessions_view",
    "sessions_terminate",
    "approve_sessions",
    "recordings_view",
    "tickets_create",
    "tickets_delete",
    "config_edit",
    "admin_roles_manage",
    "ticket_requests_manage",
    "gitops_manage",
    "ssh_keys_create",
    "ssh_keys_edit",
    "ssh_keys_delete",
]


@pytest.fixture
def wg(processes: ProcessManager):
    db_port = processes.start_postgres_server()
    wg = processes.start_wg(database_url=f"postgres://user:123@localhost:{db_port}/db")
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    yield wg


def _url(wg: WarpgateProcess) -> str:
    return f"https://localhost:{wg.http_port}"


def _builtin_role(api) -> sdk.AdminRole:
    [builtin] = [r for r in api.get_admin_roles() if r.builtin]
    return builtin


def _setup_admin(api) -> sdk.User:
    [user] = [u for u in api.get_users() if u.username == "admin"]
    return user


def _user(api, role_id=None) -> sdk.User:
    user = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
    api.create_password_credential(user.id, sdk.NewPasswordCredential(password="123"))
    if role_id:
        api.add_user_admin_role(user.id, role_id)
    return user


def _as(wg: WarpgateProcess, user: sdk.User) -> requests.Session:
    """A client acting as `user` through a personal API token."""
    session = requests.Session()
    session.verify = False
    session.post(
        f"{_url(wg)}/@warpgate/api/auth/login",
        json={"username": user.username, "password": "123"},
    ).raise_for_status()
    expiry = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    response = session.post(
        f"{_url(wg)}/@warpgate/api/profile/api-tokens",
        json={"label": "test", "expiry": expiry},
    )
    response.raise_for_status()
    secret = response.json()["secret"]
    client = requests.Session()
    client.verify = False
    client.headers["X-Warpgate-Token"] = secret
    return client


def _admin_api(wg: WarpgateProcess) -> str:
    return f"{_url(wg)}/@warpgate/admin/api"


def _role_body(role: sdk.AdminRole, **changes) -> dict:
    body = {"name": role.name, "description": role.description}
    body.update({field: getattr(role, field) for field in ROLE_FIELDS})
    body.update(changes)
    return body


def _role_holders(api, role_id) -> set:
    return {u.id for u in api.get_admin_role_users(role_id)}


def test_an_admin_cannot_remove_themself_but_another_admin_can(wg):
    with admin_client(_url(wg)) as api:
        builtin = _builtin_role(api)
        partial = api.create_admin_role(
            sdk.AdminRoleDataRequest(
                **{field: False for field in ROLE_FIELDS},
                name=f"partial-{uuid4()}",
                description="",
            )
        )
        partial = api.update_admin_role(
            partial.id,
            sdk.AdminRoleDataRequest(**_role_body(partial, users_edit=True)),
        )
        a = _user(api, builtin.id)
        api.add_user_admin_role(a.id, partial.id)
        b = _user(api, builtin.id)

    as_a = _as(wg, a)
    base = _admin_api(wg)

    response = as_a.delete(f"{base}/users/{a.id}")
    assert response.status_code == 403, response.text
    assert "another administrator" in response.text

    for role in (builtin, partial):
        response = as_a.delete(f"{base}/users/{a.id}/admin-roles/{role.id}")
        assert response.status_code == 403, response.text

    # A role A holds: no shrinking, no deleting, but it may grow and be renamed.
    response = as_a.put(
        f"{base}/admin-roles/{partial.id}", json=_role_body(partial, users_edit=False)
    )
    assert response.status_code == 403, response.text
    response = as_a.delete(f"{base}/admin-roles/{partial.id}")
    assert response.status_code == 403, response.text
    response = as_a.put(
        f"{base}/admin-roles/{partial.id}",
        json=_role_body(partial, name=f"renamed-{uuid4()}", config_edit=True),
    )
    assert response.status_code == 200, response.text
    partial = sdk.AdminRole.from_dict(response.json())

    with admin_client(_url(wg)) as api:
        assert a.id in _role_holders(api, builtin.id)
        assert a.id in _role_holders(api, partial.id)
        assert api.get_user(a.id)

    # Another administrator may do all of it.
    as_b = _as(wg, b)
    response = as_b.put(
        f"{base}/admin-roles/{partial.id}", json=_role_body(partial, config_edit=False)
    )
    assert response.status_code == 200, response.text
    for role in (builtin, partial):
        response = as_b.delete(f"{base}/users/{a.id}/admin-roles/{role.id}")
        assert response.status_code == 204, response.text
    response = as_b.delete(f"{base}/admin-roles/{partial.id}")
    assert response.status_code == 204, response.text
    response = as_b.delete(f"{base}/users/{a.id}")
    assert response.status_code == 204, response.text


def test_the_last_full_admin_cannot_be_removed(wg):
    with admin_client(_url(wg)) as api:
        builtin = _builtin_role(api)
        setup_admin = _setup_admin(api)
        x = _user(api, builtin.id)

        # Two full administrators: either one may go.
        api.delete_user_admin_role(setup_admin.id, builtin.id)
        assert _role_holders(api, builtin.id) == {x.id}

        # Now X is the last one, whoever asks (here: the admin token).
        for call in (
            lambda: api.delete_user_admin_role(x.id, builtin.id),
            lambda: api.delete_user(x.id),
            lambda: api.update_admin_role(
                builtin.id,
                sdk.AdminRoleDataRequest(**_role_body(builtin, config_edit=False)),
            ),
        ):
            with pytest.raises(sdk.ApiException) as error:
                call()
            assert error.value.status == 409, error.value.body
            assert "every admin permission" in error.value.body

        assert _role_holders(api, builtin.id) == {x.id}
        assert api.get_admin_role(builtin.id).config_edit

        # A full administrator made up of two partial roles counts too.
        first = [f for f in ROLE_FIELDS if f != "config_edit"]
        part_one = api.create_admin_role(
            sdk.AdminRoleDataRequest(
                **{field: field in first for field in ROLE_FIELDS},
                name=f"part-one-{uuid4()}",
                description="",
            )
        )
        part_two = api.create_admin_role(
            sdk.AdminRoleDataRequest(
                **{field: field == "config_edit" for field in ROLE_FIELDS},
                name=f"part-two-{uuid4()}",
                description="",
            )
        )
        y = _user(api, part_one.id)
        api.add_user_admin_role(y.id, part_two.id)
        api.delete_user_admin_role(x.id, builtin.id)
        with pytest.raises(sdk.ApiException) as error:
            api.delete_user_admin_role(y.id, part_two.id)
        assert error.value.status == 409

        api.add_user_admin_role(setup_admin.id, builtin.id)


def test_two_admins_removing_each_other_at_once_leave_one(wg):
    base = _admin_api(wg)
    with admin_client(_url(wg)) as api:
        builtin = _builtin_role(api)
        a = _user(api, builtin.id)
        b = _user(api, builtin.id)
        api.delete_user_admin_role(_setup_admin(api).id, builtin.id)
    clients = {a.id: _as(wg, a), b.id: _as(wg, b)}

    for _ in range(10):
        with admin_client(_url(wg)) as api:
            for user in (a, b):
                if user.id not in _role_holders(api, builtin.id):
                    api.add_user_admin_role(user.id, builtin.id)
            assert _role_holders(api, builtin.id) == {a.id, b.id}

        barrier = threading.Barrier(2)
        statuses = {}

        def revoke(actor, target):
            barrier.wait()
            statuses[actor.id] = clients[actor.id].delete(
                f"{base}/users/{target.id}/admin-roles/{builtin.id}"
            ).status_code

        threads = [
            threading.Thread(target=revoke, args=(a, b)),
            threading.Thread(target=revoke, args=(b, a)),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        assert list(statuses.values()).count(204) == 1, statuses
        with admin_client(_url(wg)) as api:
            assert len(_role_holders(api, builtin.id)) == 1, statuses
