"""Japanese names and descriptions: stored on every database backend, found
by search, usable for logging in through each protocol, and held to one rule
(normalised to NFC, no two names that read the same, no characters that have
no place in a name), without locking out rows written before the rule."""

import os
import subprocess
from urllib.parse import quote
import unicodedata
from uuid import uuid4

import pytest
import requests

from .conftest import ProcessManager, WarpgateProcess
from .test_http_common import *  # noqa
from .util import (
    mysql_client_opts,
    mysql_client_ssl_opt,
    open_wg_sqlite_db,
    wait_mysql_port,
    wait_port,
)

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
    "gitops_manage",
    "ssh_keys_create",
    "ssh_keys_edit",
    "ssh_keys_delete",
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
        if response.status_code >= 400:
            return response.text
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

    # Tickets for a target are no longer issued, whatever the names
    admin.post(
        "/tickets",
        {
            "username": names["user"],
            "target_name": names["target"],
            "description": "一時的な作業",
        },
        expect=403,
    )
    assert names["target"] not in [t["target"] for t in admin.get("/tickets")]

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
        if backend != "postgres":
            _time_columns_are_declared_the_same_way_on_every_server(port)


def _mysql(port, sql):
    """Runs `sql` on the database Warpgate uses, as the test server's root,
    and returns the rows as lists of fields"""
    output = subprocess.run(
        [
            "mysql",
            "--user=root",
            "--password=123",
            "--host=127.0.0.1",
            f"--port={port}",
            "--batch",
            "--skip-column-names",
            "db",
        ],
        input=sql.encode(),
        stdout=subprocess.PIPE,
        check=True,
    ).stdout.decode()
    return [line.split("\t") for line in output.splitlines()]


def _time_columns_are_declared_the_same_way_on_every_server(port):
    """Every time column of the schema is nullable or has a default (not a
    zero date) and is not updated by the server on its own; and a time
    column keeps its value when another column of its row changes"""
    columns = _mysql(
        port,
        "SELECT table_name, column_name, is_nullable, column_default, extra "
        "FROM information_schema.columns "
        "WHERE table_schema = 'db' AND data_type = 'timestamp' "
        "ORDER BY table_name, column_name;",
    )
    assert len(columns) > 50, columns
    for table, column, nullable, default, extra in columns:
        name = f"{table}.{column}"
        # `--batch` prints SQL NULL as NULL
        assert nullable == "YES" or default != "NULL", (name, default)
        assert not default.startswith("0000-00-00"), (name, default)
        assert "on update" not in extra.lower(), (name, extra)

    # Rolled back: nothing stays changed. The pause makes a time the server
    # set itself differ from the one read before.
    unchanged = _mysql(
        port,
        "START TRANSACTION; "
        "SELECT instance_created_at INTO @before FROM parameters LIMIT 1; "
        "DO SLEEP(1.1); "
        "UPDATE parameters SET ticket_default_duration_seconds = "
        "COALESCE(ticket_default_duration_seconds, 0) + 1; "
        "SELECT instance_created_at = @before FROM parameters LIMIT 1; "
        "ROLLBACK;",
    )
    assert unchanged == [["1"]], unchanged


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
    # New roles start with no commands; this one is for an ordinary command
    admin.put(
        f"/role/{role['id']}/commands",
        {"any_command": True, "secrets_unmasked": False, "command_ids": []},
    )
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


def _nfd(text):
    return unicodedata.normalize("NFD", text)


def _nfc(text):
    return unicodedata.normalize("NFC", text)


class TestNameRule:
    """What the admin API accepts and refuses"""

    def test_stored_in_nfc(self, shared_wg: WarpgateProcess):
        admin = Admin(shared_wg)
        s = _suffix()
        # が and ぐ typed as base kana + combining voiced sound mark
        name = f"ながぐつ-{s}"
        assert _nfd(name) != name
        user = admin.post("/users", {"username": _nfd(name), "description": _nfd("説明が")})
        assert user["username"] == name
        assert admin.get(f"/users/{user['id']}")["description"] == "説明が"
        target = admin.post("/targets", _target(_nfd(name), _ssh_target_options(22)))
        assert target["name"] == name
        group = admin.post("/target-groups", {"name": _nfd(name)})
        assert group["name"] == name

    @pytest.mark.parametrize(
        "name",
        [
            "田中\u200b太郎",  # zero-width space
            "abc\u202egpj",  # right-to-left override
            "\ufeff田中",  # byte order mark
            "田中\u3000太郎",  # ideographic space
            " 田中",  # leading space
            "田中\n太郎",  # line break
            "田中\x1b[31m",  # control character
            "田中\ue000",  # private use
            "田中：本番",  # full-width colon
            "田中＃本番",  # full-width number sign
            "田中／本番",  # full-width slash
            "漢" * 86,  # 258 bytes
        ],
    )
    def test_refused_everywhere(self, shared_wg: WarpgateProcess, name):
        admin = Admin(shared_wg)
        name = f"{name}-{_suffix()}" if not name.endswith("漢") else name
        assert admin.post("/users", {"username": name}, expect=400)
        assert admin.post("/roles", {"name": name}, expect=400)
        assert admin.post("/target-groups", {"name": name}, expect=400)
        assert admin.post("/targets", _target(name, _ssh_target_options(22)), expect=400)
        assert admin.post(
            "/admin-roles",
            {"name": name, **{p: False for p in ADMIN_ROLE_PERMISSIONS}},
            expect=400,
        )

    def test_reason_is_given(self, shared_wg: WarpgateProcess):
        admin = Admin(shared_wg)
        reason = admin.post("/targets", _target(f"本番\u200b-{_suffix()}", _ssh_target_options(22)), expect=400)
        assert "U+200B" in reason

    def test_username_separators_and_reserved(self, shared_wg: WarpgateProcess):
        admin = Admin(shared_wg)
        s = _suffix()
        for name in [
            f"tanaka:{s}",
            f"tanaka#{s}",
            f"ａｇｅｎｔ－{s}",
            "ａｄｍｉｎ",
        ]:
            admin.post("/users", {"username": name}, expect=400)
        # Separators stay allowed in other names, as before
        admin.post("/targets", _target(f"host:22-{s}", _ssh_target_options(22)))
        admin.post("/roles", {"name": f"ops#1-{s}"})
        # E-mail style names from SSO/LDAP stay valid
        admin.post("/users", {"username": f"taro.yamada+{s}@example.co.jp"})

    def test_names_that_read_the_same(self, shared_wg: WarpgateProcess):
        admin = Admin(shared_wg)
        s = _suffix()
        admin.post("/users", {"username": f"ＳＡＴＯ-{s}"})
        admin.post("/users", {"username": f"sato-{s}"}, expect=400)
        admin.post("/users", {"username": f"ｓａｔｏ-{s}"}, expect=400)
        admin.post("/roles", {"name": f"ｵﾍﾟﾚｰﾀｰ-{s}"})
        admin.post("/roles", {"name": f"オペレーター-{s}"}, expect=409)
        admin.post("/targets", _target(f"サーバー１-{s}", _ssh_target_options(22)))
        admin.post("/targets", _target(f"サーバー1-{s}", _ssh_target_options(22)), expect=409)
        # Different kana are different names
        admin.post("/roles", {"name": f"はし-{s}"})
        admin.post("/roles", {"name": f"ばし-{s}"})
        admin.post("/roles", {"name": f"ハシ-{s}"})

    def test_descriptions(self, shared_wg: WarpgateProcess):
        admin = Admin(shared_wg)
        s = _suffix()
        role = admin.post("/roles", {"name": f"説明-{s}", "description": "一行目\n二行目"})
        assert role["description"] == "一行目\n二行目"
        admin.post("/roles", {"name": f"説明2-{s}", "description": "a\u202eb"}, expect=400)
        admin.post("/users", {"username": f"説明-{s}", "description": "a\x00b"}, expect=400)


class TestOlderRows:
    """Rows written before the rule, here put straight into the database, keep
    working: their users log in, their targets are selected, and they can
    be edited without renaming them."""

    @pytest.fixture(scope="class")
    def wg(self, processes: ProcessManager, timeout):
        wg = processes.start_wg()
        wait_port(wg.http_port, for_process=wg.process, recv=False, timeout=timeout)
        return wg

    def _login(self, wg, username, password):
        session = requests.Session()
        session.verify = False
        response = session.post(
            f"https://localhost:{wg.http_port}/@warpgate/api/auth/login",
            json={"username": username, "password": password},
        )
        return session, response.status_code

    def _info(self, wg, session):
        return session.get(f"https://localhost:{wg.http_port}/@warpgate/api/info").json()

    def test_nfd_user_and_target(self, wg, echo_server_port):
        admin = Admin(wg)
        s = _suffix()
        role = admin.post("/roles", {"name": f"role-{s}"})
        user = _user_with_password(admin, f"user-{s}", "pw-older-1", role["id"])
        target = admin.post(
            "/targets",
            _target(
                f"target-{s}",
                {
                    "kind": "Http",
                    "url": f"http://localhost:{echo_server_port}",
                    "headers": {},
                    "tls": {"mode": "Disabled", "verify": False},
                },
            ),
        )
        admin.post(f"/targets/{target['id']}/roles/{role['id']}")

        user_name = f"かがみ-{s}"
        target_name = f"ぎんが-{s}"
        with open_wg_sqlite_db(wg.config_path) as db:
            db.execute(
                "UPDATE users SET username = ? WHERE username = ?",
                (_nfd(user_name), f"user-{s}"),
            )
            db.execute(
                "UPDATE targets SET name = ? WHERE name = ?",
                (_nfd(target_name), f"target-{s}"),
            )

        # Typed as an IME types it (NFC), and as stored (NFD)
        for typed in [user_name, _nfd(user_name)]:
            session, status = self._login(wg, typed, "pw-older-1")
            assert status == 201, typed
            assert _nfc(self._info(wg, session)["username"]) == user_name
        response = session.get(
            f"https://localhost:{wg.http_port}/some/path?warpgate-target={quote(target_name)}",
            allow_redirects=False,
        )
        assert response.status_code == 200
        assert response.json()["path"] == "/some/path"

        # Editing without renaming keeps the stored name
        updated = admin.put(
            f"/users/{user['id']}", {"username": _nfd(user_name), "description": "更新"}
        )
        assert updated["username"] == _nfd(user_name)
        # A name that reads the same as the older one is still taken
        admin.post("/users", {"username": user_name}, expect=400)

    def test_name_that_breaks_the_rule_stays_editable(self, wg):
        admin = Admin(wg)
        s = _suffix()
        role = admin.post("/roles", {"name": f"role2-{s}"})
        older = f"旧\u200bロール-{s}"
        with open_wg_sqlite_db(wg.config_path) as db:
            db.execute("UPDATE roles SET name = ? WHERE name = ?", (older, f"role2-{s}"))
        updated = admin.put(f"/role/{role['id']}", {"name": older, "description": "変更"})
        assert updated["name"] == older
        assert updated["description"] == "変更"
        # Renaming it runs the rule
        admin.put(f"/role/{role['id']}", {"name": f"新\u200bロール-{s}"}, expect=400)
        assert admin.put(f"/role/{role['id']}", {"name": f"新ロール-{s}"})["name"] == f"新ロール-{s}"

    def test_names_differing_in_width_each_log_in_as_themselves(self, wg):
        admin = Admin(wg)
        s = _suffix()
        role = admin.post("/roles", {"name": f"role3-{s}"})
        wide = _user_with_password(admin, f"ＫＥＮ-{s}", "pw-wide-1", role["id"])
        narrow = _user_with_password(admin, f"ken-tmp-{s}", "pw-narrow-1", role["id"])
        with open_wg_sqlite_db(wg.config_path) as db:
            db.execute(
                "UPDATE users SET username = ? WHERE username = ?",
                (f"ｋｅｎ-{s}", f"ken-tmp-{s}"),
            )
        for name, password in [(f"ＫＥＮ-{s}", "pw-wide-1"), (f"ｋｅｎ-{s}", "pw-narrow-1")]:
            session, status = self._login(wg, name, password)
            assert status == 201, name
            assert self._info(wg, session)["username"] == name
        assert wide["username"] == f"ＫＥＮ-{s}"

    def test_policy_and_credentials_come_from_the_same_row(self, wg):
        """Two older rows differing only in width, with different credential
        policies and the same password: each spelling gets its own row's
        policy, and a third spelling matching both logs in as neither."""
        admin = Admin(wg)
        s = _suffix()
        role = admin.post("/roles", {"name": f"role4-{s}"})
        wide = _user_with_password(admin, f"ＴＡＲＯ-{s}", "pw-same-1", role["id"])
        admin.post(
            f"/users/{wide['id']}/credentials/otp", {"secret_key": list(range(20))}
        )
        admin.put(
            f"/users/{wide['id']}",
            {
                "username": wide["username"],
                "credential_policy": {"http": ["Password", "Totp"]},
            },
        )
        _user_with_password(admin, f"taro-tmp-{s}", "pw-same-1", role["id"])
        with open_wg_sqlite_db(wg.config_path) as db:
            db.execute(
                "UPDATE users SET username = ? WHERE username = ?",
                (f"ｔａｒｏ-{s}", f"taro-tmp-{s}"),
            )

        # Its own policy: the password is enough
        session, status = self._login(wg, f"ｔａｒｏ-{s}", "pw-same-1")
        assert status == 201
        assert self._info(wg, session)["username"] == f"ｔａｒｏ-{s}"
        # Its own policy: a one-time password is still needed
        _, status = self._login(wg, f"ＴＡＲＯ-{s}", "pw-same-1")
        assert status != 201
        # Matches both rows ignoring case: neither
        _, status = self._login(wg, f"Ｔａｒｏ-{s}", "pw-same-1")
        assert status != 201
