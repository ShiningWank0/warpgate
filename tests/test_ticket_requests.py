import pytest
import requests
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
        ticket_auto_approve_existing_access=True,
        ticket_require_description=False,
    )
    defaults.update(overrides)
    return sdk.ParameterUpdate(**defaults)


def _disable_self_service(url):
    """Reset self-service to disabled state."""
    with admin_client(url) as api:
        api.update_parameters(_default_params(ticket_self_service_enabled=False))


class TestTicketRequests:
    def _setup_user_and_target(
        self,
        api,
        echo_server_port,
        *,
        ticket_max_duration_seconds=None,
    ):
        """Create a user with role-based access to an HTTP target."""
        role = api.create_role(sdk.RoleDataRequest(name=f"role-{uuid4()}"))
        user = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
        api.create_password_credential(
            user.id, sdk.NewPasswordCredential(password="123")
        )
        api.add_user_role(user.id, role.id)
        target = api.create_target(
            sdk.TargetDataRequest(
                name=f"echo-{uuid4()}",
                require_approval=False,
                ticket_requests_disabled=False,
                ticket_require_approval=False,
                ticket_max_duration_seconds=ticket_max_duration_seconds,
                options=sdk.TargetOptions(
                    sdk.TargetOptionsTargetHTTPOptions(
                        kind="Http",
                        headers={},
                        url=f"http://localhost:{echo_server_port}",
                        tls=sdk.Tls(
                            mode=sdk.TlsMode.DISABLED,
                            verify=False,
                        ),
                    )
                ),
            )
        )
        api.add_target_role(target.id, role.id)
        return user, target, role

    def _login(self, url, username, password="123"):
        session = requests.Session()
        session.verify = False
        resp = session.post(
            f"{url}/@warpgate/api/auth/login",
            json={"username": username, "password": password},
        )
        assert resp.status_code // 100 == 2
        return session

    @pytest.mark.parametrize("target_limit", [1800, None])
    def test_request_targets_expose_target_duration_limit(
        self,
        echo_server_port,
        shared_wg: WarpgateProcess,
        target_limit,
    ):
        """The request form gets the target's own cap; null means the global
        one from /info applies."""
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            user, target, _ = self._setup_user_and_target(
                api,
                echo_server_port,
                ticket_max_duration_seconds=target_limit,
            )
            api.update_parameters(
                _default_params(
                    ticket_self_service_enabled=True,
                    ticket_max_duration_seconds=7200,
                )
            )

        try:
            session = self._login(url, user.username)
            response = session.get(f"{url}/@warpgate/api/ticket-request-targets")
            response.raise_for_status()
            returned_target = next(
                item for item in response.json() if item["id"] == str(target.id)
            )
            assert returned_target["ticket_max_duration_seconds"] == target_limit
        finally:
            _disable_self_service(url)

    def test_self_service_disabled_by_default(
        self,
        echo_server_port,
        shared_wg: WarpgateProcess,
    ):
        """Ticket requests should fail when self-service is not enabled."""
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            user, target, role = self._setup_user_and_target(api, echo_server_port)

        session = self._login(url, user.username)
        resp = session.post(
            f"{url}/@warpgate/api/ticket-requests",
            json={
                "target_name": target.name,
                "description": "test",
            },
        )
        assert resp.status_code == 400

    def test_self_service_auto_approve(
        self,
        echo_server_port,
        shared_wg: WarpgateProcess,
    ):
        """When self-service is enabled and user has access, request auto-approves."""
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            user, target, role = self._setup_user_and_target(api, echo_server_port)
            api.update_parameters(_default_params(
                ticket_self_service_enabled=True,
                ticket_auto_approve_existing_access=True,
            ))

        try:
            session = self._login(url, user.username)
            resp = session.post(
                f"{url}/@warpgate/api/ticket-requests",
                json={
                    "target_name": target.name,
                    "description": "auto approve test",
                },
            )
            assert resp.status_code == 201
            data = resp.json()
            assert data["request"]["status"] == "Approved"
            assert data["auto_approved_ticket_secret"] is not None

            # The auto-approved ticket should work for HTTP access
            secret = data["auto_approved_ticket_secret"]
            verify_session = requests.Session()
            verify_session.verify = False
            resp = verify_session.get(
                f"{url}/some/path?warpgate-target={target.name}",
                headers={"Authorization": f"Warpgate {secret}"},
                allow_redirects=False,
            )
            assert resp.status_code // 100 == 2

            # List my requests
            resp = session.get(f"{url}/@warpgate/api/ticket-requests")
            assert resp.status_code == 200
            reqs = resp.json()
            assert any(r["target_name"] == target.name for r in reqs)

            # List my tickets
            resp = session.get(f"{url}/@warpgate/api/my-tickets")
            assert resp.status_code == 200
            tickets = resp.json()
            assert any(t["target_name"] == target.name for t in tickets)
            # Secret should NOT be in list response
            for t in tickets:
                assert "secret" not in t or t.get("secret") is None
        finally:
            _disable_self_service(url)

    def test_self_service_pending_approval(
        self,
        echo_server_port,
        shared_wg: WarpgateProcess,
    ):
        """When auto-approve is off, request stays pending until admin approves.
        Admin approval does NOT create a ticket — the user must activate it."""
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            user, target, role = self._setup_user_and_target(api, echo_server_port)
            api.update_parameters(_default_params(
                ticket_self_service_enabled=True,
                ticket_auto_approve_existing_access=False,
            ))

        try:
            session = self._login(url, user.username)
            resp = session.post(
                f"{url}/@warpgate/api/ticket-requests",
                json={
                    "target_name": target.name,
                    "description": "need access for testing",
                },
            )
            assert resp.status_code == 201
            data = resp.json()
            assert data["request"]["status"] == "Pending"
            assert data["auto_approved_ticket_secret"] is None
            request_id = data["request"]["id"]

            # Admin approves via admin API — returns TicketRequest, no secret
            with admin_client(url) as api:
                result = api.approve_ticket_request(request_id)
                assert result.status == "Approved"
                assert result.ticket_id is None  # no ticket yet

            # User activates the approved request via gateway API
            resp = session.post(
                f"{url}/@warpgate/api/ticket-requests/{request_id}/activate",
            )
            assert resp.status_code == 200
            activate_data = resp.json()
            assert activate_data["secret"] is not None
            assert activate_data["request"]["ticket_id"] is not None
            secret = activate_data["secret"]

            # The activated ticket should work for HTTP access
            verify_session = requests.Session()
            verify_session.verify = False
            resp = verify_session.get(
                f"{url}/some/path?warpgate-target={target.name}",
                headers={"Authorization": f"Warpgate {secret}"},
                allow_redirects=False,
            )
            assert resp.status_code // 100 == 2
        finally:
            _disable_self_service(url)

    def test_activate_double_rejected(
        self,
        echo_server_port,
        shared_wg: WarpgateProcess,
    ):
        """Activating an already-activated request returns 409."""
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            user, target, role = self._setup_user_and_target(api, echo_server_port)
            api.update_parameters(_default_params(
                ticket_self_service_enabled=True,
                ticket_auto_approve_existing_access=False,
            ))

        try:
            session = self._login(url, user.username)
            resp = session.post(
                f"{url}/@warpgate/api/ticket-requests",
                json={
                    "target_name": target.name,
                    "description": "double activate test",
                },
            )
            assert resp.status_code == 201
            request_id = resp.json()["request"]["id"]

            with admin_client(url) as api:
                api.approve_ticket_request(request_id)

            # First activation succeeds
            resp = session.post(
                f"{url}/@warpgate/api/ticket-requests/{request_id}/activate",
            )
            assert resp.status_code == 200

            # Second activation should fail with 409
            resp = session.post(
                f"{url}/@warpgate/api/ticket-requests/{request_id}/activate",
            )
            assert resp.status_code == 409
        finally:
            _disable_self_service(url)

    def test_activate_pending_rejected(
        self,
        echo_server_port,
        shared_wg: WarpgateProcess,
    ):
        """Activating a still-pending request returns 404 (not approved yet)."""
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            user, target, role = self._setup_user_and_target(api, echo_server_port)
            api.update_parameters(_default_params(
                ticket_self_service_enabled=True,
                ticket_auto_approve_existing_access=False,
            ))

        try:
            session = self._login(url, user.username)
            resp = session.post(
                f"{url}/@warpgate/api/ticket-requests",
                json={
                    "target_name": target.name,
                    "description": "not yet approved",
                },
            )
            assert resp.status_code == 201
            request_id = resp.json()["request"]["id"]

            # Try to activate without admin approval — should 404
            resp = session.post(
                f"{url}/@warpgate/api/ticket-requests/{request_id}/activate",
            )
            assert resp.status_code == 404
        finally:
            _disable_self_service(url)

    def test_activate_target_gone(
        self,
        echo_server_port,
        shared_wg: WarpgateProcess,
    ):
        """Activating after the target was deleted returns 404: the request
        is cascade-deleted with the target."""
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            user, target, role = self._setup_user_and_target(api, echo_server_port)
            api.update_parameters(_default_params(
                ticket_self_service_enabled=True,
                ticket_auto_approve_existing_access=False,
            ))

        try:
            session = self._login(url, user.username)
            resp = session.post(
                f"{url}/@warpgate/api/ticket-requests",
                json={
                    "target_name": target.name,
                    "description": "target will be deleted",
                },
            )
            assert resp.status_code == 201
            request_id = resp.json()["request"]["id"]

            # Admin approves, then deletes the target
            with admin_client(url) as api:
                api.approve_ticket_request(request_id)
                api.delete_target(target.id)

            # User tries to activate — request was cascade-deleted with the target
            resp = session.post(
                f"{url}/@warpgate/api/ticket-requests/{request_id}/activate",
            )
            assert resp.status_code == 404
        finally:
            _disable_self_service(url)

    def test_self_service_deny(
        self,
        echo_server_port,
        shared_wg: WarpgateProcess,
    ):
        """Admin can deny a ticket request with a reason."""
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            user, target, role = self._setup_user_and_target(api, echo_server_port)
            api.update_parameters(_default_params(
                ticket_self_service_enabled=True,
                ticket_auto_approve_existing_access=False,
            ))

        try:
            session = self._login(url, user.username)
            resp = session.post(
                f"{url}/@warpgate/api/ticket-requests",
                json={
                    "target_name": target.name,
                    "description": "request that will be denied",
                },
            )
            assert resp.status_code == 201
            request_id = resp.json()["request"]["id"]

            # Admin denies
            with admin_client(url) as api:
                result = api.deny_ticket_request(
                    request_id,
                    sdk.DenyTicketRequestBody(reason="not authorized for this"),
                )
                assert result.status == "Denied"
                assert result.deny_reason == "not authorized for this"

            # User can see the denied status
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
        echo_server_port,
        shared_wg: WarpgateProcess,
    ):
        """When require_description is on, requests without description fail."""
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            user, target, role = self._setup_user_and_target(api, echo_server_port)
            api.update_parameters(_default_params(
                ticket_self_service_enabled=True,
                ticket_auto_approve_existing_access=True,
                ticket_require_description=True,
            ))

        try:
            session = self._login(url, user.username)

            # Empty description should fail with 400
            resp = session.post(
                f"{url}/@warpgate/api/ticket-requests",
                json={
                    "target_name": target.name,
                },
            )
            assert resp.status_code == 400

            # With description should succeed
            resp = session.post(
                f"{url}/@warpgate/api/ticket-requests",
                json={
                    "target_name": target.name,
                    "description": "valid reason",
                },
            )
            assert resp.status_code == 201
        finally:
            _disable_self_service(url)

    def test_admin_list_filter(
        self,
        echo_server_port,
        shared_wg: WarpgateProcess,
    ):
        """Admin can filter ticket requests by status."""
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            user, target, role = self._setup_user_and_target(api, echo_server_port)
            api.update_parameters(_default_params(
                ticket_self_service_enabled=True,
                ticket_auto_approve_existing_access=False,
            ))

        try:
            session = self._login(url, user.username)

            def create_request():
                resp = session.post(
                    f"{url}/@warpgate/api/ticket-requests",
                    json={"target_name": target.name, "description": "filter test"},
                )
                assert resp.status_code == 201
                return resp.json()["request"]["id"]

            # A user can hold only one pending request per target, so the
            # first one is approved before the second is created
            approved_id = create_request()
            with admin_client(url) as api:
                api.approve_ticket_request(approved_id)
            pending_id = create_request()

            with admin_client(url) as api:
                pending = api.get_ticket_requests(status=sdk.TicketRequestStatus.PENDING)
            pending_ids = {r.id for r in pending}
            assert pending_id in pending_ids
            assert approved_id not in pending_ids
        finally:
            _disable_self_service(url)

    def test_revoke_self_service_ticket(
        self,
        echo_server_port,
        shared_wg: WarpgateProcess,
    ):
        """User can revoke their own self-service tickets."""
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            user, target, role = self._setup_user_and_target(api, echo_server_port)
            api.update_parameters(_default_params(
                ticket_self_service_enabled=True,
                ticket_auto_approve_existing_access=True,
            ))

        try:
            session = self._login(url, user.username)

            # Create a ticket
            resp = session.post(
                f"{url}/@warpgate/api/ticket-requests",
                json={"target_name": target.name, "description": "temp access"},
            )
            assert resp.status_code == 201
            secret = resp.json()["auto_approved_ticket_secret"]
            assert secret is not None

            # List my tickets
            resp = session.get(f"{url}/@warpgate/api/my-tickets")
            assert resp.status_code == 200
            tickets = resp.json()
            my_ticket = [t for t in tickets if t["target_name"] == target.name]
            assert len(my_ticket) >= 1
            ticket_id = my_ticket[0]["id"]

            # Revoke it
            resp = session.delete(f"{url}/@warpgate/api/my-tickets/{ticket_id}")
            assert resp.status_code == 204

            # Ticket should no longer work
            verify_session = requests.Session()
            verify_session.verify = False
            resp = verify_session.get(
                f"{url}/some/path?warpgate-target={target.name}",
                headers={"Authorization": f"Warpgate {secret}"},
                allow_redirects=False,
            )
            assert resp.status_code // 100 != 2
        finally:
            _disable_self_service(url)

    def test_negative_duration_rejected(
        self,
        echo_server_port,
        shared_wg: WarpgateProcess,
    ):
        """Negative or zero duration should be rejected."""
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            user, target, role = self._setup_user_and_target(api, echo_server_port)
            api.update_parameters(_default_params(
                ticket_self_service_enabled=True,
                ticket_auto_approve_existing_access=True,
            ))

        try:
            session = self._login(url, user.username)

            # Negative duration
            resp = session.post(
                f"{url}/@warpgate/api/ticket-requests",
                json={
                    "target_name": target.name,
                    "description": "test",
                    "duration_seconds": -100,
                },
            )
            assert resp.status_code == 400

            # Zero duration
            resp = session.post(
                f"{url}/@warpgate/api/ticket-requests",
                json={
                    "target_name": target.name,
                    "description": "test",
                    "duration_seconds": 0,
                },
            )
            assert resp.status_code == 400

            # Too short duration
            resp = session.post(
                f"{url}/@warpgate/api/ticket-requests",
                json={
                    "target_name": target.name,
                    "description": "test",
                    "duration_seconds": 30,
                },
            )
            assert resp.status_code == 400
        finally:
            _disable_self_service(url)

    def test_unsupported_uses_field_is_ignored(
        self,
        echo_server_port,
        shared_wg: WarpgateProcess,
    ):
        """The ticket request API ignores unsupported 'uses' fields."""
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            user, target, role = self._setup_user_and_target(api, echo_server_port)
            api.update_parameters(_default_params(
                ticket_self_service_enabled=True,
                ticket_auto_approve_existing_access=True,
            ))

        try:
            session = self._login(url, user.username)

            resp = session.post(
                f"{url}/@warpgate/api/ticket-requests",
                json={
                    "target_name": target.name,
                    "description": "test",
                    "uses": -1,
                },
            )
            assert resp.status_code == 201

            resp = session.post(
                f"{url}/@warpgate/api/ticket-requests",
                json={
                    "target_name": target.name,
                    "description": "test",
                    "uses": 0,
                },
            )
            assert resp.status_code == 201
        finally:
            _disable_self_service(url)


    def test_default_duration_fills_an_omitted_one(
        self,
        echo_server_port,
        shared_wg: WarpgateProcess,
    ):
        """A request without a duration gets the configured default, capped by
        the global and the target's maximum. A named duration wins. Without a
        default an omitted duration gets the maximum, as before."""
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            user, target, _ = self._setup_user_and_target(api, echo_server_port)
            _, capped, _ = self._setup_user_and_target(
                api, echo_server_port, ticket_max_duration_seconds=600
            )
            role = api.create_role(sdk.RoleDataRequest(name=f"role-{uuid4()}"))
            api.add_user_role(user.id, role.id)
            api.add_target_role(capped.id, role.id)

        def set_policy(default, maximum):
            response = requests.put(
                f"{url}/@warpgate/admin/api/parameters",
                headers={"X-Warpgate-Token": "token-value"},
                json={
                    "ticket_self_service_enabled": True,
                    "ticket_auto_approve_existing_access": False,
                    "ticket_default_duration_seconds": default,
                    "ticket_max_duration_seconds": maximum,
                },
                verify=False,
            )
            assert response.status_code == 201, response.text

        session = self._login(url, user.username)

        def requested(target_name, duration=None):
            body = {"target_name": target_name}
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
            assert requested(target.name) == 7200
            assert requested(capped.name) == 600

            set_policy(300, 7200)
            assert requested(target.name) == 300
            assert requested(target.name, 120) == 120
            assert requested(capped.name) == 300

            set_policy(3600, 1800)
            assert requested(target.name) == 1800
            assert requested(capped.name) == 600
            # A named duration above the maximum is refused (HTTP 400)
            assert requested(capped.name, 900) == 400

            set_policy(3600, None)
            assert requested(target.name) == 3600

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

    @pytest.mark.parametrize("approve_permanent", [True, False])
    def test_permanent_request_approval_does_not_issue_a_ticket(
        self,
        echo_server_port,
        shared_wg: WarpgateProcess,
        approve_permanent,
    ):
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            user, target, _ = self._setup_user_and_target(api, echo_server_port)
            api.update_parameters(
                _default_params(ticket_self_service_enabled=True, ticket_max_uses=1)
            )

        try:
            session = self._login(url, user.username)
            request_url = f"{url}/@warpgate/api/ticket-requests"
            response = session.post(
                request_url,
                json={"target_name": target.name, "permanent": True},
            )
            assert response.status_code == 201
            request = response.json()["request"]
            assert request["permanent"]
            assert request["status"] == "Pending"
            assert request["ticket_id"] is None
            activate_url = f"{request_url}/{request['id']}/activate"
            assert session.post(activate_url).status_code == 404

            with admin_client(url) as api:
                approved = api.approve_ticket_request(
                    request["id"], permanent=approve_permanent
                )
            assert approved.permanent is approve_permanent
            assert approved.ticket_id is None
            result = session.post(activate_url)
            if approve_permanent:
                assert result.status_code == 404
            else:
                assert result.status_code == 200
                assert result.json()["request"]["requested_duration_seconds"] == 300
        finally:
            _disable_self_service(url)

    def test_role_holders_only_target_is_hidden_from_everyone_else(
        self,
        echo_server_port,
        shared_wg: WarpgateProcess,
    ):
        """With all targets shown for requests, a target limited to role
        holders is neither listed nor requestable for a user without its
        role, and the refusal looks like a missing target."""
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            holder, target, _ = self._setup_user_and_target(api, echo_server_port)
            outsider = api.create_user(
                sdk.CreateUserRequest(username=f"user-{uuid4()}")
            )
            api.create_password_credential(
                outsider.id, sdk.NewPasswordCredential(password="123")
            )
            api.update_target(
                target.id,
                sdk.TargetDataRequest(
                    name=target.name,
                    options=target.options,
                    require_approval=False,
                    ticket_requests_disabled=False,
                    ticket_requests_role_holders_only=True,
                    ticket_require_approval=True,
                ),
            )
            api.update_parameters(
                _default_params(
                    ticket_self_service_enabled=True,
                    ticket_request_show_all_targets=True,
                )
            )

        try:
            session = self._login(url, outsider.username)
            listed = session.get(f"{url}/@warpgate/api/ticket-request-targets")
            listed.raise_for_status()
            assert target.name not in {item["name"] for item in listed.json()}
            refused = session.post(
                f"{url}/@warpgate/api/ticket-requests",
                json={"target_name": target.name, "description": "root please"},
            )
            assert refused.status_code == 400
            assert "Target not found" in refused.text

            session = self._login(url, holder.username)
            listed = session.get(f"{url}/@warpgate/api/ticket-request-targets")
            listed.raise_for_status()
            assert target.name in {item["name"] for item in listed.json()}
            created = session.post(
                f"{url}/@warpgate/api/ticket-requests",
                json={"target_name": target.name, "description": "maintenance"},
            )
            assert created.status_code == 201
            assert created.json()["request"]["status"] == "Pending"
        finally:
            with admin_client(url) as api:
                api.update_parameters(
                    _default_params(
                        ticket_self_service_enabled=False,
                        ticket_request_show_all_targets=False,
                    )
                )
