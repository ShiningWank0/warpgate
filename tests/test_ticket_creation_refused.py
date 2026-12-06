"""Tickets for a target are no longer issued. The admin API's create operation
refuses every request, from any admin, and records it; no program code writes
a ticket (security/no_ticket_insert.py). Tickets made by an earlier version
keep working: the ticket tests write such tickets with `util.seed_ticket`."""

import time
from uuid import uuid4

import pytest

from .api_client import admin_client, sdk
from .conftest import WarpgateProcess
from .test_api import _create_user_api_token, make_limited_admin_role_payload
from .util import open_wg_sqlite_db


def _http_target(api):
    return api.create_target(
        sdk.TargetDataRequest(
            name=f"ticketless-{uuid4()}",
            require_approval=False,
            ticket_requests_disabled=False,
            ticket_require_approval=False,
            options=sdk.TargetOptions(
                sdk.TargetOptionsTargetHTTPOptions(
                    kind="Http",
                    url="http://127.0.0.1:1",
                    headers={},
                    tls=sdk.Tls(mode=sdk.TlsMode.DISABLED, verify=False),
                )
            ),
        )
    )


def _ticket_rows(wg: WarpgateProcess) -> int:
    with open_wg_sqlite_db(wg.config_path) as db:
        return db.execute("SELECT COUNT(*) FROM tickets").fetchone()[0]


def _refusals(api, search, count, timeout=15):
    """`TicketCreationRefused1` records that mention `search`, once `count`
    are there"""
    deadline = time.monotonic() + timeout
    while True:
        found = [
            entry.values
            for entry in api.get_logs(sdk.GetLogsRequest(search=search, limit=100))
            if (entry.values or {}).get("_type") == "TicketCreationRefused1"
        ]
        if len(found) >= count or time.monotonic() > deadline:
            return found
        time.sleep(0.5)


def _refused(api, request):
    with pytest.raises(sdk.ApiException) as error:
        api.create_ticket(request)
    return error.value.status


class TestTicketCreation:
    def test_security_invariant_admin_api_cannot_create_a_ticket(
        self, shared_wg: WarpgateProcess
    ):
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            user = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
            target = _http_target(api)
            listed = {t.id for t in api.get_tickets()}
            rows = _ticket_rows(shared_wg)

            # By name and by id, with every field the operation used to take
            by_name = sdk.CreateTicketRequest(
                username=user.username,
                target_name=target.name,
                number_of_uses=1,
                description="refused",
            )
            by_id = sdk.CreateTicketRequest(user_id=user.id, target_id=target.id)
            assert _refused(api, by_name) == 403
            assert _refused(api, by_id) == 403

            assert {t.id for t in api.get_tickets()} == listed
            assert _ticket_rows(shared_wg) == rows

            # Each refusal is recorded with what the request named
            [named] = _refusals(api, target.name, 1)
            assert named.get("username") == user.username
            assert named.get("target_name") == target.name
            [by_ids] = _refusals(api, target.id, 1)
            assert by_ids.get("user_id") == user.id
            assert by_ids.get("target_id") == target.id

            # Names from the request are untrusted: logged on one line, at
            # most 200 characters
            marker = f"forged-{uuid4().hex}"
            assert (
                _refused(
                    api,
                    sdk.CreateTicketRequest(
                        username=f"{marker}\nTicketCreated1",
                        target_name=f"{marker}\r\n" + "x" * 500,
                    ),
                )
                == 403
            )
            [forged] = _refusals(api, marker, 1)
            assert forged.get("username") == f"{marker} TicketCreated1"
            shown = forged.get("target_name")
            assert shown.startswith(f"{marker}  x") and len(shown) == 200, shown
            assert _ticket_rows(shared_wg) == rows

    def test_security_invariant_the_create_permission_has_no_effect(
        self, shared_wg: WarpgateProcess
    ):
        """An admin holding every permission, `tickets_create` included,
        is refused like any other"""
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            user = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
            target = _http_target(api)
            everything = {
                key: True
                for key, value in make_limited_admin_role_payload().items()
                if isinstance(value, bool)
            }
            role = api.create_admin_role(
                sdk.AdminRoleDataRequest(
                    **make_limited_admin_role_payload(**everything)
                )
            )
            admin = api.create_user(sdk.CreateUserRequest(username=f"admin-{uuid4()}"))
            api.create_password_credential(
                admin.id, sdk.NewPasswordCredential(password="123")
            )
            api.add_user_admin_role(admin.id, role.id)
            rows = _ticket_rows(shared_wg)

        token = _create_user_api_token(url, admin.username, "123")
        with admin_client(url, token) as holder:
            assert (
                _refused(
                    holder,
                    sdk.CreateTicketRequest(
                        username=user.username, target_name=target.name
                    ),
                )
                == 403
            )
        assert _ticket_rows(shared_wg) == rows
        with admin_client(url) as api:
            [refusal] = _refusals(api, target.name, 1)
            assert refusal.get("actor_user_id") == admin.id
