import pytest
import requests
import time
from uuid import uuid4

from .api_client import admin_client, sdk
from .conftest import WarpgateProcess
from .test_http_common import *  # noqa


def _default_params(**overrides):
    """Build a ParameterUpdate with sensible defaults for self-service tests."""
    defaults = dict(
        allow_own_credential_management=True,
        rate_limit_bytes_per_second=None,
        ssh_client_auth_keyboard_interactive=True,
        ssh_client_auth_password=True,
        ssh_client_auth_publickey=True,
        ticket_self_service_enabled=False,
        ticket_require_description=False,
    )
    defaults.update(overrides)
    return sdk.ParameterUpdate(**defaults)


def _put_parameters(url, **fields):
    """Updates the parameters with raw JSON: unlike the generated client,
    which leaves out a field set to None, a None here is sent as null and
    clears the value."""
    resp = requests.put(
        f"{url}/@warpgate/admin/api/parameters",
        headers={"X-Warpgate-Token": "token-value"},
        json=fields,
        verify=False,
    )
    assert resp.status_code == 201, resp.text


def _disable_self_service(url):
    """Reset self-service to disabled state."""
    with admin_client(url) as api:
        api.update_parameters(_default_params(ticket_self_service_enabled=False))


class TestTicketRequests:
    def _create_user(self, api):
        user = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
        api.create_password_credential(
            user.id, sdk.NewPasswordCredential(password="123")
        )
        return user

    def _create_requestable_role(
        self,
        api,
        *,
        max_duration_seconds=None,
        requestable_by_role_id=None,
    ):
        # A light role (no "any command"), so a plain approval goes through
        role = api.create_role(
            sdk.RoleDataRequest(name=f"role-{uuid4()}"), any_command=False
        )
        api.update_role_request_settings(
            role.id,
            sdk.RoleRequestSettings(
                requestable=True,
                max_duration_seconds=max_duration_seconds,
                requestable_by_role_id=requestable_by_role_id,
            ),
        )
        return role

    def _setup_user_and_role(self, api, **role_kwargs):
        """A user holding nothing and a role they may request."""
        user = self._create_user(api)
        role = self._create_requestable_role(api, **role_kwargs)
        return user, role

    def _login(self, url, username, password="123"):
        session = requests.Session()
        session.verify = False
        resp = session.post(
            f"{url}/@warpgate/api/auth/login",
            json={"username": username, "password": password},
        )
        assert resp.status_code // 100 == 2
        return session

    def _listed_role_ids(self, session, url):
        resp = session.get(f"{url}/@warpgate/api/ticket-request-roles")
        assert resp.status_code == 200, resp.text
        return {item["id"] for item in resp.json()}

    def _held_role_ids(self, api, user):
        return {str(r.id) for r in api.get_user_roles(user.id) if r.is_active}

    def test_self_service_disabled_by_default(
        self,
        shared_wg: WarpgateProcess,
    ):
        """Listing and creating are refused while self-service is off."""
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            user, role = self._setup_user_and_role(api)

        session = self._login(url, user.username)
        resp = session.get(f"{url}/@warpgate/api/ticket-request-roles")
        assert resp.status_code == 403
        resp = session.post(
            f"{url}/@warpgate/api/ticket-requests",
            json={
                "role_name": role.name,
                "duration_seconds": 600,
                "description": "test",
            },
        )
        assert resp.status_code in (400, 403)

    def test_requestable_role_is_listed_for_users_without_it(
        self,
        shared_wg: WarpgateProcess,
    ):
        """A requestable role is offered to a user without it, with its own
        duration cap, and not to one who already holds it."""
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            user, role = self._setup_user_and_role(api, max_duration_seconds=1800)
            holder = self._create_user(api)
            api.add_user_role(holder.id, role.id)
            plain_role = api.create_role(sdk.RoleDataRequest(name=f"role-{uuid4()}"))
            api.update_parameters(_default_params(ticket_self_service_enabled=True))

            requestable = {str(r.role_id) for r in api.get_requestable_roles()}
            assert str(role.id) in requestable
            assert str(plain_role.id) not in requestable

        try:
            session = self._login(url, user.username)
            resp = session.get(f"{url}/@warpgate/api/ticket-request-roles")
            assert resp.status_code == 200
            listed = {item["id"]: item for item in resp.json()}
            assert str(role.id) in listed
            assert listed[str(role.id)]["name"] == role.name
            assert listed[str(role.id)]["max_duration_seconds"] == 1800
            assert str(plain_role.id) not in listed

            holder_session = self._login(url, holder.username)
            assert str(role.id) not in self._listed_role_ids(holder_session, url)
        finally:
            _disable_self_service(url)

    def test_request_approve_grants_the_role(
        self,
        shared_wg: WarpgateProcess,
    ):
        """A request stays pending until an admin approves it; approval grants
        the role until the end of the requested time and issues no ticket."""
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            user, role = self._setup_user_and_role(api)
            api.update_parameters(_default_params(ticket_self_service_enabled=True))

        try:
            session = self._login(url, user.username)
            resp = session.post(
                f"{url}/@warpgate/api/ticket-requests",
                json={
                    "role_name": role.name,
                    "duration_seconds": 3600,
                    "description": "need it for testing",
                },
            )
            assert resp.status_code == 201, resp.text
            data = resp.json()
            assert data["role_name"] == role.name
            assert data["request"]["status"] == "Pending"
            assert data["request"]["role_id"] == str(role.id)
            assert data["request"]["requested_duration_seconds"] == 3600
            assert data["request"]["permanent"] is False
            assert "auto_approved_ticket_secret" not in data
            request_id = data["request"]["id"]

            with admin_client(url) as api:
                assert str(role.id) not in self._held_role_ids(api, user)
                pending = api.get_ticket_requests(
                    status=sdk.TicketRequestStatus.PENDING
                )
                mine = [r for r in pending if r.id == request_id]
                assert len(mine) == 1
                assert str(mine[0].role_id) == str(role.id)
                assert mine[0].role_name == role.name

                result = api.approve_ticket_request(request_id)
                assert result.status == "Approved"
                assert result.ticket_id is None
                assert result.grant_expires_at is not None

                assert str(role.id) in self._held_role_ids(api, user)

            resp = session.get(f"{url}/@warpgate/api/ticket-requests/{request_id}")
            assert resp.status_code == 200
            assert resp.json()["request"]["status"] == "Approved"

            # The list shows when the grant ends
            resp = session.get(f"{url}/@warpgate/api/ticket-requests")
            assert resp.status_code == 200
            mine = [r for r in resp.json() if r["id"] == request_id]
            assert mine[0]["role_name"] == role.name
            assert mine[0]["grant_expires_at"] is not None

            # Now held, so no longer offered and not requestable again
            assert str(role.id) not in self._listed_role_ids(session, url)
            resp = session.post(
                f"{url}/@warpgate/api/ticket-requests",
                json={"role_name": role.name, "duration_seconds": 600},
            )
            assert resp.status_code == 409
        finally:
            _disable_self_service(url)

    def test_requests_and_decisions_are_in_the_audit_log(
        self,
        shared_wg: WarpgateProcess,
    ):
        """Who filed which request with what reason, how it was decided (with
        the heavy mark the list showed), and a request refused at filing, all
        in the stored audit log."""
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            user, role = self._setup_user_and_role(api)
            api.update_parameters(_default_params(ticket_self_service_enabled=True))
        try:
            session = self._login(url, user.username)
            resp = session.post(
                f"{url}/@warpgate/api/ticket-requests",
                json={
                    "role_name": role.name,
                    "duration_seconds": 600,
                    "description": "deploy\nthe fix",
                },
            )
            assert resp.status_code == 201, resp.text
            request_id = resp.json()["request"]["id"]
            with admin_client(url) as api:
                api.update_role_heavy(role.id, sdk.RoleHeavy(heavy=True))
                pending = api.get_ticket_requests(
                    status=sdk.TicketRequestStatus.PENDING
                )
                (listed,) = [r for r in pending if r.id == request_id]
                assert listed.heavy is True
                api.approve_ticket_request(request_id, heavy=listed.heavy)
            # Held now: refused at filing
            resp = session.post(
                f"{url}/@warpgate/api/ticket-requests",
                json={"role_name": role.name, "duration_seconds": 600},
            )
            assert resp.status_code == 409

            def events():
                with admin_client(url) as api:
                    entries = api.get_logs(
                        sdk.GetLogsRequest(related_users=user.id, limit=100)
                    )
                return {
                    (e.values or {}).get("_type"): e.values or {} for e in entries
                }

            deadline = time.time() + 15
            wanted = {
                "TicketApprovalRequested1",
                "TicketApprovalDecided1",
                "TicketRoleGranted1",
                "TicketRequestRefused1",
            }
            while not wanted <= events().keys():
                assert time.time() < deadline, events().keys()
                time.sleep(0.5)
            found = events()

            requested = found["TicketApprovalRequested1"]
            assert requested["request_id"] == request_id
            assert requested["username"] == user.username
            assert str(requested["is_agent"]).lower() == "false"
            assert requested["role_name"] == role.name
            assert requested["description"] == "deploy the fix"
            assert str(requested["any_command"]).lower() == "false"
            assert str(requested["secrets_unmasked"]).lower() == "false"

            decided = found["TicketApprovalDecided1"]
            assert decided["request_id"] == request_id
            assert str(decided["approved"]).lower() == "true"
            assert decided["via"] == "admin"
            assert decided["username"] == user.username
            assert decided["role_name"] == role.name
            # The heavy mark the list showed is what the approval records
            assert str(decided["shown_heavy"]).lower() == "true"
            assert found["TicketRoleGranted1"]["request_id"] == request_id

            refused = found["TicketRequestRefused1"]
            assert refused["reason"] == "already_held"
            assert refused["role_name"] == role.name
        finally:
            _disable_self_service(url)

    def test_approval_refuses_a_role_heavier_than_shown(
        self,
        shared_wg: WarpgateProcess,
    ):
        """The approver says what weight they were shown; a role that allows
        more now is refused with 409 and the request stays pending."""
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            user, role = self._setup_user_and_role(api)
            api.update_parameters(_default_params(ticket_self_service_enabled=True))

        try:
            session = self._login(url, user.username)
            resp = session.post(
                f"{url}/@warpgate/api/ticket-requests",
                json={"role_name": role.name, "duration_seconds": 600},
            )
            assert resp.status_code == 201
            request_id = resp.json()["request"]["id"]

            with admin_client(url) as api:
                # Made heavier after the approver looked
                api.update_role_commands(
                    role.id,
                    sdk.RoleCommandsView(
                        any_command=True, secrets_unmasked=False, command_ids=[]
                    ),
                )
                with pytest.raises(sdk.ApiException) as e:
                    api.approve_ticket_request(request_id)
                assert e.value.status == 409
                with pytest.raises(sdk.ApiException) as e:
                    api.approve_ticket_request(request_id, secrets_unmasked=True)
                assert e.value.status == 409
                assert str(role.id) not in self._held_role_ids(api, user)

                result = api.approve_ticket_request(request_id, any_command=True)
                assert result.status == "Approved"
                assert str(role.id) in self._held_role_ids(api, user)
        finally:
            _disable_self_service(url)

    def test_second_pending_request_for_a_role_is_refused(
        self,
        shared_wg: WarpgateProcess,
    ):
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            user, role = self._setup_user_and_role(api)
            api.update_parameters(_default_params(ticket_self_service_enabled=True))

        try:
            session = self._login(url, user.username)
            body = {"role_name": role.name, "duration_seconds": 600}
            resp = session.post(f"{url}/@warpgate/api/ticket-requests", json=body)
            assert resp.status_code == 201
            resp = session.post(f"{url}/@warpgate/api/ticket-requests", json=body)
            assert resp.status_code == 400
        finally:
            _disable_self_service(url)

    def test_unknown_or_unrequestable_role_looks_the_same(
        self,
        shared_wg: WarpgateProcess,
    ):
        """A missing role and a role nobody may request both answer 404."""
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            user, _ = self._setup_user_and_role(api)
            plain_role = api.create_role(sdk.RoleDataRequest(name=f"role-{uuid4()}"))
            api.update_parameters(_default_params(ticket_self_service_enabled=True))

        try:
            session = self._login(url, user.username)
            for name in (plain_role.name, f"missing-{uuid4()}"):
                resp = session.post(
                    f"{url}/@warpgate/api/ticket-requests",
                    json={"role_name": name, "duration_seconds": 600},
                )
                assert resp.status_code == 404
        finally:
            _disable_self_service(url)

    def test_requestable_by_restricts_who_can_request(
        self,
        shared_wg: WarpgateProcess,
    ):
        """Only holders of the requestable_by role see and may request the
        role; everyone else gets the same answer as for a missing role."""
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            gate = api.create_role(sdk.RoleDataRequest(name=f"gate-{uuid4()}"))
            role = self._create_requestable_role(
                api, requestable_by_role_id=gate.id
            )
            insider = self._create_user(api)
            api.add_user_role(insider.id, gate.id)
            outsider = self._create_user(api)
            api.update_parameters(_default_params(ticket_self_service_enabled=True))

        try:
            body = {"role_name": role.name, "duration_seconds": 600}

            session = self._login(url, outsider.username)
            assert str(role.id) not in self._listed_role_ids(session, url)
            resp = session.post(f"{url}/@warpgate/api/ticket-requests", json=body)
            assert resp.status_code == 404

            session = self._login(url, insider.username)
            assert str(role.id) in self._listed_role_ids(session, url)
            resp = session.post(f"{url}/@warpgate/api/ticket-requests", json=body)
            assert resp.status_code == 201
        finally:
            _disable_self_service(url)

    def test_approval_rechecks_that_the_role_is_still_requestable(
        self,
        shared_wg: WarpgateProcess,
    ):
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            user, role = self._setup_user_and_role(api)
            api.update_parameters(_default_params(ticket_self_service_enabled=True))

        try:
            session = self._login(url, user.username)
            resp = session.post(
                f"{url}/@warpgate/api/ticket-requests",
                json={"role_name": role.name, "duration_seconds": 600},
            )
            assert resp.status_code == 201
            request_id = resp.json()["request"]["id"]

            with admin_client(url) as api:
                api.update_role_request_settings(
                    role.id, sdk.RoleRequestSettings(requestable=False)
                )
                with pytest.raises(sdk.ApiException):
                    api.approve_ticket_request(request_id)
                assert str(role.id) not in self._held_role_ids(api, user)
        finally:
            _disable_self_service(url)

    def test_self_service_deny(
        self,
        shared_wg: WarpgateProcess,
    ):
        """Admin can deny a ticket request with a reason; nothing is granted."""
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            user, role = self._setup_user_and_role(api)
            api.update_parameters(_default_params(ticket_self_service_enabled=True))

        try:
            session = self._login(url, user.username)
            resp = session.post(
                f"{url}/@warpgate/api/ticket-requests",
                json={
                    "role_name": role.name,
                    "duration_seconds": 600,
                    "description": "request that will be denied",
                },
            )
            assert resp.status_code == 201
            request_id = resp.json()["request"]["id"]

            with admin_client(url) as api:
                result = api.deny_ticket_request(
                    request_id,
                    sdk.DenyTicketRequestBody(reason="not authorized for this"),
                )
                assert result.status == "Denied"
                assert result.deny_reason == "not authorized for this"
                assert str(role.id) not in self._held_role_ids(api, user)

            resp = session.get(f"{url}/@warpgate/api/ticket-requests")
            assert resp.status_code == 200
            denied = [r for r in resp.json() if r["id"] == request_id]
            assert len(denied) == 1
            assert denied[0]["status"] == "Denied"
            assert denied[0]["deny_reason"] == "not authorized for this"
        finally:
            _disable_self_service(url)

    def test_description_required(
        self,
        shared_wg: WarpgateProcess,
    ):
        """When require_description is on, requests without description fail."""
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            user, role = self._setup_user_and_role(api)
            api.update_parameters(
                _default_params(
                    ticket_self_service_enabled=True,
                    ticket_require_description=True,
                )
            )

        try:
            session = self._login(url, user.username)
            body = {"role_name": role.name, "duration_seconds": 600}

            resp = session.post(f"{url}/@warpgate/api/ticket-requests", json=body)
            assert resp.status_code == 400

            resp = session.post(
                f"{url}/@warpgate/api/ticket-requests",
                json={**body, "description": "valid reason"},
            )
            assert resp.status_code == 201
        finally:
            _disable_self_service(url)

    def test_admin_list_filter(
        self,
        shared_wg: WarpgateProcess,
    ):
        """Admin can filter ticket requests by status."""
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            user = self._create_user(api)
            first = self._create_requestable_role(api)
            second = self._create_requestable_role(api)
            api.update_parameters(_default_params(ticket_self_service_enabled=True))

        try:
            session = self._login(url, user.username)

            def create_request(role):
                resp = session.post(
                    f"{url}/@warpgate/api/ticket-requests",
                    json={
                        "role_name": role.name,
                        "duration_seconds": 600,
                        "description": "filter test",
                    },
                )
                assert resp.status_code == 201
                return resp.json()["request"]["id"]

            approved_id = create_request(first)
            pending_id = create_request(second)
            with admin_client(url) as api:
                api.approve_ticket_request(approved_id)
                pending = api.get_ticket_requests(
                    status=sdk.TicketRequestStatus.PENDING
                )
            pending_ids = {r.id for r in pending}
            assert pending_id in pending_ids
            assert approved_id not in pending_ids
        finally:
            _disable_self_service(url)

    def test_invalid_durations_rejected(
        self,
        shared_wg: WarpgateProcess,
    ):
        """Negative, zero, below-minimum and above-maximum durations are refused."""
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            user, role = self._setup_user_and_role(api, max_duration_seconds=1800)
            api.update_parameters(
                _default_params(
                    ticket_self_service_enabled=True,
                    ticket_max_duration_seconds=7200,
                )
            )

        try:
            session = self._login(url, user.username)
            for duration in (-100, 0, 30, 59, 1801, 7201):
                resp = session.post(
                    f"{url}/@warpgate/api/ticket-requests",
                    json={
                        "role_name": role.name,
                        "description": "test",
                        "duration_seconds": duration,
                    },
                )
                assert resp.status_code == 400, f"{duration}: {resp.text}"

            # Exactly the role's maximum is fine
            resp = session.post(
                f"{url}/@warpgate/api/ticket-requests",
                json={
                    "role_name": role.name,
                    "description": "test",
                    "duration_seconds": 1800,
                },
            )
            assert resp.status_code == 201
        finally:
            _put_parameters(
                url,
                ticket_self_service_enabled=False,
                ticket_max_duration_seconds=None,
            )

    def test_no_request_asks_for_longer_than_the_audit_retention(
        self,
        shared_wg: WarpgateProcess,
    ):
        """The audit log retention in force caps every request: the list shows
        it as the maximum when nothing smaller is configured, and a longer
        request is refused like one above the maximum."""
        url = f"https://localhost:{shared_wg.http_port}"

        def settings(body):
            resp = requests.put(
                f"{url}/@warpgate/admin/api/operational-settings",
                headers={"X-Warpgate-Token": "token-value"},
                json=body,
                verify=False,
            )
            assert resp.status_code == 200, resp.text

        with admin_client(url) as api:
            # No maximum of its own
            user, role = self._setup_user_and_role(api)
        _put_parameters(
            url,
            ticket_self_service_enabled=True,
            ticket_default_duration_seconds=None,
            ticket_max_duration_seconds=None,
        )
        settings({"values": {"log.audit_retention": "2d"}})

        try:
            session = self._login(url, user.username)

            def listed_maximum():
                resp = session.get(f"{url}/@warpgate/api/ticket-request-roles")
                assert resp.status_code == 200
                listed = {item["id"]: item for item in resp.json()}
                return listed[str(role.id)]["max_duration_seconds"]

            assert listed_maximum() == 2 * 86400
            # A global maximum below the retention is the one shown
            _put_parameters(url, ticket_max_duration_seconds=7200)
            assert listed_maximum() == 7200
            _put_parameters(url, ticket_max_duration_seconds=None)

            resp = session.post(
                f"{url}/@warpgate/api/ticket-requests",
                json={
                    "role_name": role.name,
                    "description": "test",
                    "duration_seconds": 2 * 86400 + 1,
                },
            )
            assert resp.status_code == 400, resp.text
            assert "exceeds maximum of 172800 seconds" in resp.text

            resp = session.post(
                f"{url}/@warpgate/api/ticket-requests",
                json={
                    "role_name": role.name,
                    "description": "test",
                    "duration_seconds": 2 * 86400,
                },
            )
            assert resp.status_code == 201, resp.text
        finally:
            settings({"reset": ["log.audit_retention"]})
            _put_parameters(
                url,
                ticket_self_service_enabled=False,
                ticket_max_duration_seconds=None,
            )

    def test_the_audit_retention_cannot_be_shortened_below_an_approval(
        self,
        shared_wg: WarpgateProcess,
    ):
        """While an approval is in force, the audit log retention cannot be
        saved shorter than the time from the filing to the end of the grant:
        the refusal saves nothing and states the shortest value accepted,
        which is then accepted. Once the approval is cancelled, the shorter
        value is accepted."""
        url = f"https://localhost:{shared_wg.http_port}"

        def settings(body):
            return requests.put(
                f"{url}/@warpgate/admin/api/operational-settings",
                headers={"X-Warpgate-Token": "token-value"},
                json=body,
                verify=False,
            )

        def audit_retention():
            resp = requests.get(
                f"{url}/@warpgate/admin/api/operational-settings",
                headers={"X-Warpgate-Token": "token-value"},
                verify=False,
            )
            assert resp.status_code == 200, resp.text
            row = next(
                s for s in resp.json()["settings"] if s["key"] == "log.audit_retention"
            )
            return row["value"], row["source"]

        with admin_client(url) as api:
            user, role = self._setup_user_and_role(api)
        _put_parameters(
            url,
            ticket_self_service_enabled=True,
            ticket_default_duration_seconds=None,
            ticket_max_duration_seconds=None,
        )
        resp = settings({"reset": ["log.audit_retention"]})
        assert resp.status_code == 200, resp.text
        in_force = audit_retention()
        assert in_force[1] == "file"

        request_id = None
        try:
            session = self._login(url, user.username)
            resp = session.post(
                f"{url}/@warpgate/api/ticket-requests",
                json={
                    "role_name": role.name,
                    "description": "test",
                    "duration_seconds": 2 * 86400,
                },
            )
            assert resp.status_code == 201, resp.text
            request_id = resp.json()["request"]["id"]
            with admin_client(url) as api:
                api.approve_ticket_request(request_id)

            # Filed and approved within the same hour: two days and a few
            # seconds are needed, stated rounded up to 49 hours
            for body in (
                {"values": {"log.audit_retention": "1d"}},
                {"values": {"log.audit_retention": "48h"}},
            ):
                resp = settings(body)
                assert resp.status_code == 422, resp.text
                refusal = resp.json()
                assert refusal["reason"] == "audit_retention_below_approvals"
                assert refusal["key"] == "log.audit_retention"
                assert refusal["min"] == "49h"
                assert refusal["message"] == (
                    "log.audit_retention must be at least 49h"
                    " while ticket request approvals are in force"
                )
                assert audit_retention() == in_force

            resp = settings({"values": {"log.audit_retention": "49h"}})
            assert resp.status_code == 200, resp.text
            assert audit_retention() == ("49h", "web")

            # Saving another setting is not refused
            resp = settings({"values": {"log.retention": "30d"}})
            assert resp.status_code == 200, resp.text
            resp = settings({"reset": ["log.retention"]})
            assert resp.status_code == 200, resp.text

            with admin_client(url) as api:
                api.cancel_ticket_request(request_id)
            request_id = None
            resp = settings({"values": {"log.audit_retention": "1d"}})
            assert resp.status_code == 200, resp.text
        finally:
            if request_id is not None:
                with admin_client(url) as api:
                    api.cancel_ticket_request(request_id)
            resp = settings({"reset": ["log.audit_retention"]})
            assert resp.status_code == 200, resp.text
            _put_parameters(
                url,
                ticket_self_service_enabled=False,
                ticket_max_duration_seconds=None,
            )

    def test_default_duration_fills_an_omitted_one(
        self,
        shared_wg: WarpgateProcess,
    ):
        """A request without a duration gets the configured default, capped by
        the global and the role's maximum. A named duration wins. Without a
        default an omitted duration gets the maximum."""
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            user = self._create_user(api)
            plain = self._create_requestable_role(api)
            capped = self._create_requestable_role(api, max_duration_seconds=600)

        def set_policy(default, maximum):
            response = requests.put(
                f"{url}/@warpgate/admin/api/parameters",
                headers={"X-Warpgate-Token": "token-value"},
                json={
                    "ticket_self_service_enabled": True,
                    "ticket_default_duration_seconds": default,
                    "ticket_max_duration_seconds": maximum,
                },
                verify=False,
            )
            assert response.status_code == 201, response.text

        session = self._login(url, user.username)

        def requested(role, duration=None):
            body = {"role_name": role.name}
            if duration is not None:
                body["duration_seconds"] = duration
            response = session.post(f"{url}/@warpgate/api/ticket-requests", json=body)
            if response.status_code != 201:
                return response.status_code
            request = response.json()["request"]
            assert request["status"] == "Pending"
            with admin_client(url) as api:
                api.deny_ticket_request(
                    request["id"], sdk.DenyTicketRequestBody(reason="test")
                )
            return request["requested_duration_seconds"]

        try:
            set_policy(None, 7200)
            assert requested(plain) == 7200
            assert requested(capped) == 600

            set_policy(300, 7200)
            assert requested(plain) == 300
            assert requested(plain, 120) == 120
            assert requested(capped) == 300

            set_policy(3600, 1800)
            assert requested(plain) == 1800
            assert requested(capped) == 600
            # A named duration above the maximum is refused (HTTP 400)
            assert requested(capped, 900) == 400

            set_policy(3600, None)
            assert requested(plain) == 3600

            # Below the shortest duration a request may name
            response = requests.put(
                f"{url}/@warpgate/admin/api/parameters",
                headers={"X-Warpgate-Token": "token-value"},
                json={"ticket_default_duration_seconds": 59},
                verify=False,
            )
            assert response.status_code == 400
        finally:
            set_policy(None, None)
            _disable_self_service(url)

    def test_removed_endpoints_are_gone(
        self,
        shared_wg: WarpgateProcess,
    ):
        """Targets are no longer requested and nothing is activated."""
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            user, _ = self._setup_user_and_role(api)
            api.update_parameters(_default_params(ticket_self_service_enabled=True))

        try:
            session = self._login(url, user.username)
            resp = session.get(f"{url}/@warpgate/api/ticket-request-targets")
            assert resp.status_code in (404, 405)
            resp = session.post(
                f"{url}/@warpgate/api/ticket-requests/{uuid4()}/activate"
            )
            assert resp.status_code in (404, 405)
            # A target request has no role to ask for
            resp = session.post(
                f"{url}/@warpgate/api/ticket-requests",
                json={"target_name": "anything", "description": "x"},
            )
            assert resp.status_code // 100 == 4
        finally:
            _disable_self_service(url)
