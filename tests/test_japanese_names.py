"""Japanese names and descriptions: stored as given on every database
backend, found by search, and usable for logging in through each protocol."""

import os
import subprocess
from urllib.parse import quote
from uuid import uuid4

import pytest
import requests

from .conftest import ProcessManager, WarpgateProcess
from .test_http_common import *  # noqa
from .util import wait_mysql_port, wait_port, mysql_client_opts, mysql_client_ssl_opt

ADMIN_ROLE_PERMISSIONS = [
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
]


class Admin:
    def __init__(self, wg: WarpgateProcess):
        self.url = f"https://localhost:{wg.http_port}/@warpgate/admin/api"
        self.session = requests.Session()
        self.session.verify = False
        self.session.headers["X-Warpgate-Token"] = "token-value"

    def call(self, method, path, expect, **kwargs):
        response = self.session.request(method, self.url + path, **kwargs)
        assert response.status_code == expect, (method, path, response.text)
        return response.json() if response.content else None

    def get(self, path, **params):
        return self.call("GET", path, 200, params=params)

    def post(self, path, body=None, expect=201):
        return self.call("POST", path, expect, json=body or {})

    def put(self, path, body, expect=200):
        return self.call("PUT", path, expect, json=body)

    def delete(self, path, expect=204):
        return self.call("DELETE", path, expect)


def _suffix():
    return uuid4().hex[:6]


def _ssh_target_options(port):
    return {
        "kind": "Ssh",
        "host": "localhost",
        "port": port,
        "username": "root",
        "allow_insecure_algos": False,
        "auth": {"kind": "PublicKey"},
    }


def _target(name, options, **extra):
    return {
        "name": name,
        "options": options,
        "require_approval": False,
        "ticket_requests_disabled": False,
        "ticket_require_approval": False,
        **extra,
    }


def _user_with_password(admin: Admin, username, password, role_id):
    user = admin.post("/users", {"username": username, "description": "東京オフィス"})
    admin.post(
        f"/users/{user['id']}/credentials/passwords", {"password": password}
    )
    admin.post(f"/users/{user['id']}/roles/{role_id}")
    return user


def _round_trip(admin: Admin):
    """Creates, finds, renames and deletes one of each kind of object"""
    s = _suffix()
    names = {
        "role": f"開発者-{s}",
        "user": f"田中太郎-{s}",
        # Half-width katakana and full-width digits are kept as typed
        "user2": f"ﾀﾅｶ１２３-{s}",
        "group": f"東京拠点-{s}",
        "target": f"本番サーバー-{s}",
        "admin_role": f"監査役-{s}",
    }

    role = admin.post(
        "/roles", {"name": names["role"], "description": "開発チームの役割"}
    )
    assert role["name"] == names["role"]
    assert role["description"] == "開発チームの役割"

    user = admin.post(
        "/users", {"username": names["user"], "description": "東京オフィス勤務"}
    )
    user2 = admin.post("/users", {"username": names["user2"]})
    assert user["username"] == names["user"]
    assert user2["username"] == names["user2"]
    assert admin.get(f"/users/{user['id']}")["description"] == "東京オフィス勤務"
    admin.post(f"/users/{user['id']}/roles/{role['id']}")
    assert [r["name"] for r in admin.get(f"/users/{user['id']}/roles")] == [
        names["role"]
    ]

    # The same name again is refused
    admin.post("/users", {"username": names["user"]}, expect=400)

    group = admin.post(
        "/target-groups", {"name": names["group"], "description": "東京の機器"}
    )
    assert group["name"] == names["group"]

    target = admin.post(
        "/targets",
        _target(
            names["target"],
            _ssh_target_options(22),
            description="本番環境の踏み台",
            group_id=group["id"],
        ),
    )
    assert target["name"] == names["target"]
    assert target["description"] == "本番環境の踏み台"
    admin.post(f"/targets/{target['id']}/roles/{role['id']}")

    admin_role = admin.post(
        "/admin-roles",
        {
            "name": names["admin_role"],
            "description": "閲覧のみ",
            **{p: p == "sessions_view" for p in ADMIN_ROLE_PERMISSIONS},
        },
    )
    assert admin_role["name"] == names["admin_role"]
    admin.post(f"/users/{user['id']}/admin-roles/{admin_role['id']}")

    ticket = admin.post(
        "/tickets",
        {
            "username": names["user"],
            "target_name": names["target"],
            "description": "一時的な作業",
        },
    )["ticket"]
    assert ticket["username"] == names["user"]
    assert ticket["target"] == names["target"]
    assert ticket["description"] == "一時的な作業"
    assert ticket["id"] in [t["id"] for t in admin.get("/tickets")]

    # Search by part of the name, as typed in the admin UI
    assert [u["id"] for u in admin.get("/users", search=f"太郎-{s}")] == [user["id"]]
    assert [u["id"] for u in admin.get("/users", search=f"ﾀﾅｶ１２３-{s}")] == [user2["id"]]
    assert [r["id"] for r in admin.get("/roles", search=f"開発者-{s}")] == [role["id"]]
    assert [t["id"] for t in admin.get("/targets", search=f"サーバー-{s}")] == [
        target["id"]
    ]
    assert [a["id"] for a in admin.get("/admin-roles", search=f"監査役-{s}")] == [
        admin_role["id"]
    ]
    assert group["id"] in [g["id"] for g in admin.get("/target-groups")]

    # Rename, with a space inside the name
    renamed = f"田中 太郎-{s}"
    updated = admin.put(
        f"/users/{user['id']}", {"username": renamed, "description": "名前を変更"}
    )
    assert updated["username"] == renamed
    assert [u["username"] for u in admin.get("/users", search=renamed)] == [renamed]
    admin.put(
        f"/targets/{target['id']}",
        _target(
            f"検証サーバー-{s}",
            _ssh_target_options(22),
            description="名前を変更",
            group_id=group["id"],
        ),
    )
    assert admin.get(f"/targets/{target['id']}")["name"] == f"検証サーバー-{s}"
    admin.put(
        f"/role/{role['id']}", {"name": f"運用担当-{s}", "description": "変更後"}
    )
    assert admin.get(f"/role/{role['id']}")["name"] == f"運用担当-{s}"

    admin.delete(f"/tickets/{ticket['id']}")
    admin.delete(f"/targets/{target['id']}")
    admin.delete(f"/target-groups/{group['id']}")
    admin.delete(f"/users/{user['id']}/admin-roles/{admin_role['id']}")
    admin.delete(f"/admin-roles/{admin_role['id']}")
    admin.delete(f"/users/{user['id']}")
    admin.delete(f"/users/{user2['id']}")
    admin.delete(f"/role/{role['id']}")
    assert admin.get("/users", search=s) == []


class TestStorage:
    def test_sqlite(self, shared_wg: WarpgateProcess):
        _round_trip(Admin(shared_wg))

    @pytest.mark.parametrize("backend", ["postgres", "mariadb", "mysql"])
    def test_other_databases(self, processes: ProcessManager, timeout, backend):
        if backend == "postgres":
            port = processes.start_postgres_server()
            wait_port(port, recv=False)
            database_url = f"postgres://user:123@localhost:{port}/db"
        else:
            port = (
                processes.start_mariadb_server()
                if backend == "mariadb"
                else processes.start_mysql_server()
            )
            wait_mysql_port(port)
            database_url = f"mysql://root:123@localhost:{port}/db"
        wg = processes.start_wg(database_url=database_url)
        wait_port(wg.http_port, for_process=wg.process, recv=False, timeout=timeout)
        _round_trip(Admin(wg))


class TestSearch:
    def test_full_width_capitals(self, shared_wg: WarpgateProcess):
        """SQLite folds only ASCII letters; a name is found as it is spelled"""
        admin = Admin(shared_wg)
        s = _suffix()
        name = f"ＴＡＲＯ-{s}"
        user = admin.post("/users", {"username": name})
        assert [u["id"] for u in admin.get("/users", search=name)] == [user["id"]]
        role = admin.post("/roles", {"name": f"ＯＰＳ-{s}"})
        assert [r["id"] for r in admin.get("/roles", search=f"ＯＰＳ-{s}")] == [
            role["id"]
        ]


@pytest.fixture(scope="module")
def japanese_access(shared_wg: WarpgateProcess):
    """A user and a role, both with Japanese names"""
    admin = Admin(shared_wg)
    s = _suffix()
    role = admin.post("/roles", {"name": f"接続許可-{s}"})
    user = _user_with_password(admin, f"山田花子-{s}", "パスワード-123", role["id"])
    return admin, user, role


class TestLogin:
    def test_web(self, shared_wg: WarpgateProcess, japanese_access):
        admin, user, role = japanese_access
        target = admin.post(
            "/targets", _target(f"踏み台-{_suffix()}", _ssh_target_options(22))
        )
        admin.post(f"/targets/{target['id']}/roles/{role['id']}")

        session = requests.Session()
        session.verify = False
        url = f"https://localhost:{shared_wg.http_port}/@warpgate"
        response = session.post(
            f"{url}/api/auth/login",
            json={"username": user["username"], "password": "パスワード-123"},
        )
        assert response.status_code == 201
        assert session.get(f"{url}/api/info").json()["username"] == user["username"]
        names = [t["name"] for t in session.get(f"{url}/api/targets").json()]
        assert target["name"] in names

    def test_ssh(
        self,
        processes: ProcessManager,
        timeout,
        shared_wg: WarpgateProcess,
        wg_c_ed25519_pubkey,
        japanese_access,
    ):
        admin, user, role = japanese_access
        ssh_port = processes.start_ssh_server(
            trusted_keys=[wg_c_ed25519_pubkey.read_text()]
        )
        wait_port(ssh_port)
        target = admin.post(
            "/targets",
            _target(f"本番サーバー-{_suffix()}", _ssh_target_options(ssh_port)),
        )
        admin.post(f"/targets/{target['id']}/roles/{role['id']}")

        client = processes.start_ssh_client(
            f"{user['username']}:{target['name']}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            "-i",
            "/dev/null",
            "-o",
            "PreferredAuthentications=password",
            "echo",
            "接続できました",
            password="パスワード-123",
        )
        assert client.communicate(timeout=timeout)[0] == "接続できました\n".encode()
        assert client.returncode == 0

        # The session list and its username filter show the names as given
        sessions = admin.get("/sessions", username=user["username"])["items"]
        assert sessions
        assert all(s["username"] == user["username"] for s in sessions)
        assert any(
            t["target"]["name"] == target["name"]
            for s in sessions
            for t in s["target_sessions"]
        )

        # So do the log lines, found by a Japanese search
        logs = admin.post("/logs", {"search": target["name"]}, expect=200)
        assert logs

    def test_http(
        self, echo_server_port, shared_wg: WarpgateProcess, japanese_access
    ):
        admin, user, role = japanese_access
        target = admin.post(
            "/targets",
            _target(
                f"社内ウェブ-{_suffix()}",
                {
                    "kind": "Http",
                    "url": f"http://localhost:{echo_server_port}",
                    "headers": {},
                    "tls": {"mode": "Disabled", "verify": False},
                },
            ),
        )
        admin.post(f"/targets/{target['id']}/roles/{role['id']}")

        session = requests.Session()
        session.verify = False
        url = f"https://localhost:{shared_wg.http_port}"
        response = session.post(
            f"{url}/@warpgate/api/auth/login",
            json={"username": user["username"], "password": "パスワード-123"},
        )
        assert response.status_code == 201
        response = session.get(
            f"{url}/some/path?warpgate-target={quote(target['name'])}",
            allow_redirects=False,
        )
        assert response.status_code == 200
        assert response.json()["path"] == "/some/path"

    def test_mysql(
        self,
        processes: ProcessManager,
        timeout,
        shared_wg: WarpgateProcess,
        japanese_access,
    ):
        admin, user, role = japanese_access
        db_port = processes.start_mysql_server()
        target = admin.post(
            "/targets",
            _target(
                f"本番データベース-{_suffix()}",
                {
                    "kind": "MySql",
                    "host": "localhost",
                    "port": db_port,
                    "username": "root",
                    "auth": {"kind": "Password", "password": "123"},
                    "tls": {"mode": "Preferred", "verify": False},
                },
            ),
        )
        admin.post(f"/targets/{target['id']}/roles/{role['id']}")
        wait_mysql_port(db_port)
        wait_port(shared_wg.mysql_port, recv=False)

        client = processes.start(
            [
                "mysql",
                "--user",
                f"{user['username']}#{target['name']}",
                "-pパスワード-123",
                "--host",
                "127.0.0.1",
                "--port",
                str(shared_wg.mysql_port),
                "--default-character-set=utf8mb4",
                *mysql_client_opts,
                mysql_client_ssl_opt,
                "db",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )
        output = client.communicate(b"select 'marker1';", timeout=timeout)[0]
        assert b"marker1" in output
        assert client.returncode == 0

    def test_postgres(
        self,
        processes: ProcessManager,
        timeout,
        shared_wg: WarpgateProcess,
        japanese_access,
    ):
        admin, user, role = japanese_access
        db_port = processes.start_postgres_server()
        target = admin.post(
            "/targets",
            _target(
                f"分析用データベース-{_suffix()}",
                {
                    "kind": "Postgres",
                    "protocol_version": "3.2",
                    "host": "localhost",
                    "port": db_port,
                    "username": "user",
                    "auth": {"kind": "Password", "password": "123"},
                    "tls": {"mode": "Preferred", "verify": False},
                },
            ),
        )
        admin.post(f"/targets/{target['id']}/roles/{role['id']}")
        wait_port(db_port, recv=False)
        wait_port(shared_wg.postgres_port, recv=False)

        client = processes.start(
            [
                "psql",
                "--user",
                f"{user['username']}#{target['name']}",
                "--host",
                "127.0.0.1",
                "--port",
                str(shared_wg.postgres_port),
                "db",
            ],
            env={"PGPASSWORD": "パスワード-123", "PGCLIENTENCODING": "UTF8", **os.environ},
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )
        output = client.communicate(b"select 'marker' || '1';", timeout=timeout)[0]
        assert b"marker1" in output
        assert client.returncode == 0
